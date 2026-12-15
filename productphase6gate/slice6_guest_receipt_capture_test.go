//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/guestreceipt"
)

// This collector is an E-only attached Docker stdout consumer. The container
// must have log-driver=none, no TTY, and its exact image/config/profile must be
// independently inspected by the caller. No runtime mount or wire endpoint is
// added. Unexpected output is retained only in a private bounded file and is
// never included in diagnostics.
type slice6GuestReceiptCapture struct {
	cmd      *exec.Cmd
	cancel   context.CancelFunc
	file     *os.File
	output   *slice6ReceiptBoundedFile
	done     chan struct{}
	waitErr  error
	path     string
	role     string
	profile  string
	config   string
	image    string
	imageRef string
	id       string
	started  time.Time
	evidence *slice6ReceiptEvidenceRun
	closeErr error
	finalize sync.Once
}

type slice6GuestReceiptPair struct {
	Product []guestreceipt.Record
	Guest   []guestreceipt.Record
}

// The joined PG mutation fixture independently proves the row was revoked.
// These independently captured PID1 streams prove the original accepted
// connection was closed and a fresh signed retry was rejected as revoked.
func (pair slice6GuestReceiptPair) verifyRevoke(generation int64) error {
	if generation < 1 || len(pair.Product) < 2 || len(pair.Guest) < 2 {
		return guestreceipt.ErrUnavailable
	}
	product := make(map[string]map[string]guestreceipt.Record)
	guest := make(map[string]map[string]guestreceipt.Record)
	for _, item := range pair.Product[1 : len(pair.Product)-1] {
		if item.BindingGeneration != generation {
			return guestreceipt.ErrUnavailable
		}
		if product[item.AttemptDigest] == nil {
			product[item.AttemptDigest] = make(map[string]guestreceipt.Record)
		}
		product[item.AttemptDigest][item.Event] = item
	}
	for _, item := range pair.Guest[1 : len(pair.Guest)-1] {
		if item.BindingGeneration != generation {
			return guestreceipt.ErrUnavailable
		}
		if guest[item.AttemptDigest] == nil {
			guest[item.AttemptDigest] = make(map[string]guestreceipt.Record)
		}
		guest[item.AttemptDigest][item.Event] = item
	}
	acceptedDigest := ""
	for digest, events := range product {
		if len(events) != 5 {
			continue
		}
		if _, ok := events["product_auth_accepted"]; !ok {
			continue
		}
		if _, ok := events["product_welcome_written"]; !ok {
			continue
		}
		if _, ok := events["product_peer_installed"]; !ok {
			continue
		}
		if _, ok := events["product_authority_stale"]; !ok {
			continue
		}
		if close, ok := events["product_close_completed"]; !ok || close.Reason != "authority_stale" ||
			events["product_authority_stale"].Sequence >= close.Sequence {
			continue
		}
		if len(guest[digest]) != 3 {
			continue
		}
		if _, ok := guest[digest]["guest_hello_written"]; !ok {
			continue
		}
		if _, ok := guest[digest]["guest_welcome_accepted"]; !ok {
			continue
		}
		if _, ok := guest[digest]["guest_read_terminated"]; !ok {
			continue
		}
		if acceptedDigest != "" {
			return guestreceipt.ErrUnavailable
		}
		acceptedDigest = digest
	}
	if acceptedDigest == "" || len(product) != 2 || len(guest) != 2 {
		return guestreceipt.ErrUnavailable
	}
	rejected := false
	for digest, events := range product {
		if digest == acceptedDigest {
			continue
		}
		if _, ok := events["product_validated_revoked"]; !ok {
			continue
		}
		if len(events) != 1 || len(guest[digest]) != 1 {
			return guestreceipt.ErrUnavailable
		}
		if hello, ok := guest[digest]["guest_hello_written"]; !ok ||
			hello.Sequence <= guest[acceptedDigest]["guest_read_terminated"].Sequence ||
			events["product_validated_revoked"].Sequence <= product[acceptedDigest]["product_close_completed"].Sequence {
			return guestreceipt.ErrUnavailable
		}
		if rejected {
			return guestreceipt.ErrUnavailable
		}
		rejected = true
	}
	if !rejected {
		return guestreceipt.ErrUnavailable
	}
	return nil
}

type slice6ReceiptBoundedFile struct {
	mu       sync.Mutex
	file     *os.File
	written  int
	overflow bool
}

func (output *slice6ReceiptBoundedFile) Write(value []byte) (int, error) {
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.overflow || output.written+len(value) > guestreceipt.MaxTotalBytes {
		output.overflow = true
		return 0, guestreceipt.ErrUnavailable
	}
	n, err := output.file.Write(value)
	output.written += n
	return n, err
}

func slice6ReceiptConfigDigest(document []byte) string {
	sum := sha256.Sum256(document)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func slice6StartGuestReceiptCapture(t *testing.T, parent context.Context, evidence *slice6ReceiptEvidenceRun,
	id, role, profileDigest, configDigest, image, imageRef string) (*slice6GuestReceiptCapture, error) {
	t.Helper()
	if parent == nil || parent.Err() != nil || evidence == nil || evidence.check() != nil ||
		len(id) != 64 || !lowerHexSlice6(id) || !guestRevokeFixtureDigestGate(image) || imageRef == "" ||
		(role != "product" && role != "guest") ||
		!guestRevokeFixtureDigestGate(profileDigest) || !guestRevokeFixtureDigestGate(configDigest) {
		return nil, guestreceipt.ErrUnavailable
	}
	name := slice6ReceiptRawName(role)
	file, err := evidence.createFile(name)
	if err != nil {
		return nil, guestreceipt.ErrUnavailable
	}
	ctx, cancel := context.WithCancel(parent)
	output := &slice6ReceiptBoundedFile{file: file}
	command := exec.CommandContext(ctx, "docker", "start", "-a", id)
	command.Stdout = output
	command.Stderr = io.Discard
	command.WaitDelay = 2 * time.Second
	if err := command.Start(); err != nil {
		cancel()
		file.Close()
		return nil, guestreceipt.ErrUnavailable
	}
	capture := &slice6GuestReceiptCapture{cmd: command, cancel: cancel, file: file,
		output: output, done: make(chan struct{}), path: evidence.root.path + "/" + evidence.id + "/" + name,
		role: role, profile: profileDigest, config: configDigest, image: image, imageRef: imageRef, id: id,
		started: time.Now().UTC(), evidence: evidence}
	go func() {
		capture.waitErr = command.Wait()
		close(capture.done)
	}()
	return capture, nil
}

func (capture *slice6GuestReceiptCapture) abort() {
	if capture == nil {
		return
	}
	capture.cancel()
	<-capture.done
	capture.finalize.Do(func() {
		capture.closeErr = errors.Join(capture.file.Sync(), capture.file.Close())
	})
}

func (capture *slice6GuestReceiptCapture) verifyStopped(ctx context.Context, run slice6DockerRun,
	id string, expectedExit int) ([]guestreceipt.Record, error) {
	if capture == nil || ctx == nil || ctx.Err() != nil || run.id != capture.evidence.id ||
		id != capture.id || expectedExit < 0 || expectedExit > 255 {
		return nil, guestreceipt.ErrUnavailable
	}
	select {
	case <-capture.done:
	case <-ctx.Done():
		capture.abort()
		return nil, guestreceipt.ErrUnavailable
	}
	capture.finalize.Do(func() {
		capture.closeErr = errors.Join(capture.file.Sync(), capture.file.Close())
	})
	defer capture.cancel()
	if capture.closeErr != nil || capture.evidence.check() != nil ||
		capture.output.overflow || capture.output.written == 0 ||
		capture.output.written > guestreceipt.MaxTotalBytes {
		return nil, guestreceipt.ErrUnavailable
	}
	if expectedExit == 0 && capture.waitErr != nil {
		return nil, guestreceipt.ErrUnavailable
	}
	if expectedExit != 0 {
		var exit *exec.ExitError
		if !errors.As(capture.waitErr, &exit) || exit.ExitCode() != expectedExit {
			return nil, guestreceipt.ErrUnavailable
		}
	}
	state, err, overflow := slice6DockerBounded(ctx, 512, nil, "inspect", "--format",
		"{{.Id}} {{.Image}} {{.Config.Image}} {{.HostConfig.LogConfig.Type}} {{.Config.Tty}} {{.State.Running}} {{.State.ExitCode}} {{.State.OOMKilled}}", id)
	defer clear(state)
	fields := strings.Fields(string(state))
	if err != nil || overflow || len(fields) != 8 || fields[0] != id ||
		fields[1] != capture.image || fields[2] != capture.imageRef ||
		fields[3] != "none" || fields[4] != "false" || fields[5] != "false" ||
		fields[6] != strconv.Itoa(expectedExit) || fields[7] != "false" {
		return nil, guestreceipt.ErrUnavailable
	}
	document, err := capture.evidence.readFile(slice6ReceiptRawName(capture.role), guestreceipt.MaxTotalBytes)
	if err != nil || len(document) != capture.output.written {
		clear(document)
		return nil, guestreceipt.ErrUnavailable
	}
	defer clear(document)
	records, err := guestreceipt.Verify(document, capture.role, capture.profile, capture.config)
	if err != nil {
		return nil, err
	}
	if err := capture.evidence.recordRaw(slice6ReceiptRawBinding{Role: capture.role,
		File: slice6ReceiptRawName(capture.role), SHA256: slice6ReceiptSHA256(document),
		Bytes: len(document), ProfileDigest: capture.profile, ConfigDigest: capture.config,
		SelectedImage: capture.image, ActualImage: fields[1], ContainerID: capture.id,
		DockerExitCode: expectedExit, CaptureStartUTC: capture.started.Format(time.RFC3339Nano),
		CaptureFinishUTC: time.Now().UTC().Format(time.RFC3339Nano)}); err != nil {
		return nil, guestreceipt.ErrUnavailable
	}
	return records, nil
}

func slice6StopReceiptContainer(ctx context.Context, run slice6DockerRun, id string) error {
	if ctx == nil || ctx.Err() != nil || len(id) != 64 || !lowerHexSlice6(id) {
		return guestreceipt.ErrUnavailable
	}
	output, err, overflow := slice6DockerBounded(ctx, 128, nil, "stop", "--timeout", "10", id)
	defer clear(output)
	if err != nil || overflow || strings.TrimSpace(string(output)) != id {
		return guestreceipt.ErrUnavailable
	}
	return nil
}
