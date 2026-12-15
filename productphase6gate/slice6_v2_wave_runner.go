//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const slice6V2MaxWaveConcurrency = 8

// slice6V2PrincipalLauncher abstracts live Docker container lifecycle operations
// for the 6-wave orchestrator so the wave DAG, barrier synchronization,
// rollback, and process ledger can be exhaustively race-tested offline and
// driven against real Docker on Linux ARM64.
type slice6V2PrincipalLauncher interface {
	StartPrincipal(ctx context.Context, spec slice6V2ProductionLaunchSpec, mounts []slice6V2VolumeBinding) (containerID string, commandRaw []byte, configDigest string, err error)
	WaitReady(ctx context.Context, spec slice6V2ProductionLaunchSpec, containerID string) error
	InspectPrincipal(ctx context.Context, containerID string) ([]byte, error)
	StopPrincipal(ctx context.Context, containerID string, timeout time.Duration) (exitCode int, err error)
	RemovePrincipal(ctx context.Context, containerID string) error
}

type slice6V2ProcessLedgerEntry struct {
	Evidence   securityprofile.Slice6ProcessEvidence
	CommandRaw []byte
	InspectRaw []byte
}

// slice6V2WaveRunner executes the 6-wave 82-principal startup plan, targeted
// restarts (producing sequence=1 historical + sequence=2 final records), and
// strict reverse-wave shutdown while recording bounded non-secret receipts.
type slice6V2WaveRunner struct {
	profile    securityprofile.ProfileV2
	plan       *slice6V2StartupPlan
	layout     *slice6V2MountLayout
	launcher   slice6V2PrincipalLauncher
	runID      string
	netName    func(string) string
	onWaveDone func(ctx context.Context, wave int) error

	mu            sync.Mutex
	principalBy   map[string]securityprofile.Principal
	activeIDBy    map[string]string
	entriesByName map[string][]slice6V2ProcessLedgerEntry
}

func newSlice6V2WaveRunner(
	profile securityprofile.ProfileV2,
	plan *slice6V2StartupPlan,
	layout *slice6V2MountLayout,
	launcher slice6V2PrincipalLauncher,
	runID string,
	netName func(string) string,
) (*slice6V2WaveRunner, error) {
	if plan == nil || layout == nil || launcher == nil || len(runID) != 32 {
		return nil, errors.New("valid plan, layout, launcher, and 32-char runID required")
	}
	byName := make(map[string]securityprofile.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		byName[p.Name] = p
	}
	return &slice6V2WaveRunner{
		profile:       profile,
		plan:          plan,
		layout:        layout,
		launcher:      launcher,
		runID:         runID,
		netName:       netName,
		principalBy:   byName,
		activeIDBy:    make(map[string]string, len(profile.Principals)),
		entriesByName: make(map[string][]slice6V2ProcessLedgerEntry, len(profile.Principals)),
	}, nil
}

// StartAllWaves launches waves 1..6 sequentially with bounded concurrency
// inside each wave. On any failure, already-started waves are drained in
// reverse order before returning the error.
func (r *slice6V2WaveRunner) StartAllWaves(ctx context.Context) error {
	for _, wave := range r.plan.Waves {
		if err := r.startWave(ctx, wave); err != nil {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			_ = r.ShutdownReverse(cleanCtx, 10*time.Second)
			cancel()
			return fmt.Errorf("wave %d (%s): %w", wave.Wave, wave.Name, err)
		}
		if r.onWaveDone != nil {
			if err := r.onWaveDone(ctx, wave.Wave); err != nil {
				cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				_ = r.ShutdownReverse(cleanCtx, 10*time.Second)
				cancel()
				return fmt.Errorf("after wave %d (%s): %w", wave.Wave, wave.Name, err)
			}
		}
	}
	return nil
}

func (r *slice6V2WaveRunner) startWave(ctx context.Context, wave slice6V2StartupWave) error {
	sem := make(chan struct{}, slice6V2MaxWaveConcurrency)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error

	for _, name := range wave.Principals {
		wg.Add(1)
		go func(depName string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				errMu.Lock()
				if firstErr == nil {
					firstErr = ctx.Err()
				}
				errMu.Unlock()
				return
			}
			if err := r.startOne(ctx, depName, 1); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", depName, err)
				}
				errMu.Unlock()
			}
		}(name)
	}
	wg.Wait()
	return firstErr
}

func (r *slice6V2WaveRunner) startOne(ctx context.Context, name string, sequence int) error {
	principal, ok := r.principalBy[name]
	if !ok {
		return fmt.Errorf("unknown principal %s", name)
	}
	spec, err := buildSlice6V2ProductionLaunchSpec(r.plan, principal, r.runID, r.netName)
	if err != nil {
		return err
	}
	if sequence > 1 {
		spec.ContainerName = fmt.Sprintf("%s-r%d", spec.ContainerName, sequence)
	}
	mounts := r.layout.MountsByPrincipal[name]
	startedAt := time.Now().UTC()
	cid, cmdRaw, cfgDigest, err := r.launcher.StartPrincipal(ctx, spec, mounts)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	if len(cmdRaw) == 0 {
		cmdRaw, _ = json.Marshal(spec)
	}
	if err := r.launcher.WaitReady(ctx, spec, cid); err != nil {
		return fmt.Errorf("ready: %w", err)
	}
	inspectRaw, err := r.launcher.InspectPrincipal(ctx, cid)
	if err != nil {
		return fmt.Errorf("inspect: %w", err)
	}
	startedAtStr := startedAt.Format(time.RFC3339Nano)
	finishedAtStr := ""
	if inspStart, inspFinish := extractSlice6V2InspectTimestamps(inspectRaw); inspStart != "" || inspFinish != "" {
		if inspStart != "" {
			startedAtStr = inspStart
		}
		if inspFinish != "" {
			finishedAtStr = inspFinish
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.activeIDBy[name] = cid
	entry := slice6V2ProcessLedgerEntry{
		Evidence: securityprofile.Slice6ProcessEvidence{
			DeploymentName: name,
			Sequence:       sequence,
			ContainerID:    cid,
			CommandDigest:  securityprofile.Slice6ReceiptDigest(cmdRaw),
			ConfigDigest:   cfgDigest,
			InspectDigest:  securityprofile.Slice6ReceiptDigest(inspectRaw),
			StartedAt:      startedAtStr,
			FinishedAt:     finishedAtStr,
			Final:          true,
		},
		CommandRaw: cmdRaw,
		InspectRaw: inspectRaw,
	}
	r.entriesByName[name] = append(r.entriesByName[name], entry)
	return nil
}

// RestartPrincipal performs a bounded SIGTERM stop, captures the historical
// stopped inspect JSON (sequence=k), removes the old container, and starts a
// distinct replacement container (sequence=k+1).
func (r *slice6V2WaveRunner) RestartPrincipal(ctx context.Context, name string, drainTimeout time.Duration) error {
	r.mu.Lock()
	oldID := r.activeIDBy[name]
	entries := r.entriesByName[name]
	if oldID == "" || len(entries) == 0 {
		r.mu.Unlock()
		return fmt.Errorf("principal %s is not active", name)
	}
	nextSeq := len(entries) + 1
	r.mu.Unlock()

	exitCode, err := r.launcher.StopPrincipal(ctx, oldID, drainTimeout)
	if err != nil {
		return fmt.Errorf("stop %s (%s): %w", name, oldID, err)
	}
	finishedAt := time.Now().UTC().Format(time.RFC3339Nano)
	histInspect, err := r.launcher.InspectPrincipal(ctx, oldID)
	if err != nil {
		return fmt.Errorf("historical inspect %s (%s): %w", name, oldID, err)
	}
	if _, inspFinish := extractSlice6V2InspectTimestamps(histInspect); inspFinish != "" {
		finishedAt = inspFinish
	}
	if err := r.launcher.RemovePrincipal(ctx, oldID); err != nil {
		return fmt.Errorf("remove %s (%s): %w", name, oldID, err)
	}

	r.mu.Lock()
	last := &r.entriesByName[name][len(r.entriesByName[name])-1]
	last.Evidence.FinishedAt = finishedAt
	last.Evidence.ExitCode = exitCode
	last.Evidence.InspectDigest = securityprofile.Slice6ReceiptDigest(histInspect)
	last.Evidence.Final = false
	last.InspectRaw = histInspect
	delete(r.activeIDBy, name)
	r.mu.Unlock()

	if err := r.startOne(ctx, name, nextSeq); err != nil {
		return fmt.Errorf("restart %s seq %d: %w", name, nextSeq, err)
	}
	r.mu.Lock()
	newID := r.activeIDBy[name]
	r.mu.Unlock()
	if newID == oldID {
		return fmt.Errorf("restart %s reused container ID %s", name, oldID)
	}
	return nil
}

// ShutdownReverse drains and removes all active principals in strict reverse
// wave order (Wave 6 -> Wave 1) and records each final container's exit code
// and finish timestamp.
func (r *slice6V2WaveRunner) ShutdownReverse(ctx context.Context, drainTimeout time.Duration) error {
	var firstErr error
	stopOne := func(name string) {
		r.mu.Lock()
		cid := r.activeIDBy[name]
		r.mu.Unlock()
		if cid == "" {
			return
		}
		exitCode, stopErr := r.launcher.StopPrincipal(ctx, cid, drainTimeout)
		finishedAt := time.Now().UTC().Format(time.RFC3339Nano)
		rmErr := r.launcher.RemovePrincipal(ctx, cid)
		r.mu.Lock()
		if list := r.entriesByName[name]; len(list) > 0 {
			last := &list[len(list)-1]
			if last.Evidence.FinishedAt == "" {
				last.Evidence.FinishedAt = finishedAt
			}
			last.Evidence.ExitCode = exitCode
			last.Evidence.Final = true
		}
		delete(r.activeIDBy, name)
		r.mu.Unlock()
		if stopErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("stop %s: %w", name, stopErr)
		}
		if rmErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", name, rmErr)
		}
	}
	for idx := len(r.plan.Waves) - 1; idx >= 0; idx-- {
		wave := r.plan.Waves[idx]
		// Quiesce workload-credential-controller via SIGUSR1 first so it revokes
		// its managed Vault TLS certificate while certificate-controller is still
		// live, while keeping its credential-revoke listener open until SIGTERM.
		// Then stop certificate-controller, then stop workload-credential-controller.
		if wave.Wave == 2 {
			type principalQuiescer interface {
				QuiescePrincipal(ctx context.Context, containerID string) error
			}
			if q, ok := r.launcher.(principalQuiescer); ok {
				r.mu.Lock()
				wccID := r.activeIDBy["workload-credential-controller"]
				r.mu.Unlock()
				if wccID != "" {
					_ = q.QuiescePrincipal(ctx, wccID)
					select {
					case <-time.After(300 * time.Millisecond):
					case <-ctx.Done():
					}
				}
			}
			for _, name := range wave.Principals {
				stopOne(name)
			}
			stopOne("workload-credential-controller")
			continue
		}
		for _, name := range wave.Principals {
			stopOne(name)
		}
	}
	return firstErr
}

// Processes returns the ordered []Slice6ProcessEvidence matching
// profile.Principals order (with sequence 1..k per principal).
func (r *slice6V2WaveRunner) Processes() []securityprofile.Slice6ProcessEvidence {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]securityprofile.Slice6ProcessEvidence, 0, len(r.profile.Principals)+4)
	for _, p := range r.profile.Principals {
		for _, e := range r.entriesByName[p.Name] {
			out = append(out, e.Evidence)
		}
	}
	return out
}

func (r *slice6V2WaveRunner) ActiveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.activeIDBy)
}

// ActiveContainerIDs returns a snapshot copy of currently active container IDs
// keyed by deployment name.
func (r *slice6V2WaveRunner) ActiveContainerIDs() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.activeIDBy))
	for k, v := range r.activeIDBy {
		out[k] = v
	}
	return out
}

// ProcessRawReceipts exports every recorded process command and inspect raw
// receipt keyed by the exact Slice6ReceiptRecorderV2 receipt path:
// `process/<deployment>/<sequence>/command` and `.../inspect`.
func (r *slice6V2WaveRunner) ProcessRawReceipts() map[string][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string][]byte, len(r.profile.Principals)*2+8)
	for _, p := range r.profile.Principals {
		for _, e := range r.entriesByName[p.Name] {
			prefix := fmt.Sprintf("process/%s/%d", e.Evidence.DeploymentName, e.Evidence.Sequence)
			if len(e.CommandRaw) > 0 {
				out[prefix+"/command"] = append([]byte(nil), e.CommandRaw...)
			}
			if len(e.InspectRaw) > 0 {
				out[prefix+"/inspect"] = append([]byte(nil), e.InspectRaw...)
			}
		}
	}
	return out
}

func extractSlice6V2InspectTimestamps(raw []byte) (startedAt, finishedAt string) {
	var arr []struct {
		State struct {
			StartedAt  string `json:"StartedAt"`
			FinishedAt string `json:"FinishedAt"`
		} `json:"State"`
	}
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		s := arr[0].State.StartedAt
		f := arr[0].State.FinishedAt
		if s != "" && s != "0001-01-01T00:00:00Z" {
			startedAt = s
		}
		if f != "" && f != "0001-01-01T00:00:00Z" {
			finishedAt = f
		}
	}
	return startedAt, finishedAt
}

var _ = slices.Contains[[]string, string]
