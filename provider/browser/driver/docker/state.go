package docker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/shell-echo/sandbox/internal/sandboxidentity"
	providerbrowser "github.com/shell-echo/sandbox/provider/browser"
)

const (
	browserStateVersion     = 2
	browserSlotStateVersion = 3
	maxBrowserStateBytes    = 64 << 10
	connectionGeneration    = 1
)

var backendIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type browserState struct {
	Version            int
	Request            providerbrowser.AllocationRequest
	Receipt            providerbrowser.AllocationReceipt
	BackendContainerID string
	Network            NetworkAttachment
	SpecDigest         string
	Ready              bool
	CleanupPending     bool
	// CompletedBound is written only after the unique bound AllocateBound
	// dispatch has returned with a definite result and no future create/start
	// side effects for this attempt. Ready alone is not that proof.
	CompletedBound *boundCompletion
}

type boundCompletion struct {
	Ticket  sandboxidentity.Reservation
	Receipt providerbrowser.AllocationReceipt
}

func newBrowserState(allocation providerbrowser.Allocation, network NetworkAttachment, specDigest string) browserState {
	token := allocationToken(allocation.Request.SandboxID, allocation.Request.BrowserSessionID)
	version := browserStateVersion
	if network.Slot.ID != "" {
		version = browserSlotStateVersion
	}
	return browserState{
		Version: version, Request: allocation.Request,
		Receipt: providerbrowser.AllocationReceipt{
			Reference: "ref:browser/" + token,
			SandboxID: allocation.Request.SandboxID, BrowserSessionID: allocation.Request.BrowserSessionID,
			OperationID: allocation.Request.OperationID, AttemptID: allocation.Request.AttemptID,
			FencingToken: allocation.Request.FencingToken, ExpectedGeneration: allocation.Request.ExpectedGeneration,
			ConnectionGeneration: connectionGeneration, AllocatedAt: allocation.AllocatedAt.UTC(),
			ExpiresAt: allocation.Request.ExpiresAt.UTC(),
		},
		Network: network, SpecDigest: specDigest,
	}
}

func (s browserState) validate(allowedPolicies ...string) error {
	token := allocationToken(s.Request.SandboxID, s.Request.BrowserSessionID)
	if (s.Version != browserStateVersion && s.Version != browserSlotStateVersion) ||
		(s.Version == browserStateVersion && s.Network.Slot != (sandboxidentity.Slot{})) ||
		(s.Version == browserStateVersion && s.CleanupPending) ||
		(s.Version == browserSlotStateVersion && s.Network.Slot.Validate() != nil) ||
		s.Request.Validate(s.Receipt.AllocatedAt) != nil ||
		s.Receipt.Validate() != nil || !s.Receipt.Matches(s.Request) ||
		s.Receipt.Reference != "ref:browser/"+token || s.Receipt.ConnectionGeneration != connectionGeneration ||
		s.Network.PolicyReference != s.Request.NetworkPolicyReference ||
		s.Network.validate(allowedPolicies...) != nil || !digestPattern.MatchString(s.SpecDigest) ||
		(s.BackendContainerID != "" && !backendIDPattern.MatchString(s.BackendContainerID)) ||
		(s.Ready && s.BackendContainerID == "") {
		return ErrInvalidRuntime
	}
	if s.CompletedBound != nil {
		completion := s.CompletedBound
		if s.Version != browserSlotStateVersion || !s.Ready ||
			completion.Ticket.Status != sandboxidentity.Creating ||
			completion.Ticket.Slot != s.Network.Slot ||
			completion.Ticket.SpecDigest != s.SpecDigest ||
			completion.Ticket.Claim.Validate() != nil ||
			!digestPattern.MatchString(completion.Ticket.PlanDigest) ||
			!claimMatchesAllocation(completion.Ticket.Claim,
				providerbrowser.Allocation{Request: s.Request, AllocatedAt: s.Receipt.AllocatedAt}) ||
			!sameReceipt(completion.Receipt, s.Receipt) {
			return ErrInvalidRuntime
		}
	}
	return nil
}

func (s browserState) matchesAllocation(allocation providerbrowser.Allocation) bool {
	return sameAllocationRequest(s.Request, allocation.Request) && s.Receipt.AllocatedAt.Equal(allocation.AllocatedAt)
}

func (s browserState) matchesReceipt(receipt providerbrowser.AllocationReceipt) bool {
	return sameReceipt(s.Receipt, receipt)
}

func sameAllocationRequest(left, right providerbrowser.AllocationRequest) bool {
	return left.SandboxID == right.SandboxID && left.BrowserSessionID == right.BrowserSessionID &&
		left.OperationID == right.OperationID && left.AttemptID == right.AttemptID &&
		left.FencingToken == right.FencingToken && left.ExpectedGeneration == right.ExpectedGeneration &&
		left.RequestDigest == right.RequestDigest && left.NetworkPolicyReference == right.NetworkPolicyReference &&
		left.ExpiresAt.Equal(right.ExpiresAt)
}

func sameReceipt(left, right providerbrowser.AllocationReceipt) bool {
	return left.Reference == right.Reference && left.SandboxID == right.SandboxID &&
		left.BrowserSessionID == right.BrowserSessionID && left.OperationID == right.OperationID &&
		left.AttemptID == right.AttemptID && left.FencingToken == right.FencingToken &&
		left.ExpectedGeneration == right.ExpectedGeneration && left.ConnectionGeneration == right.ConnectionGeneration &&
		left.AllocatedAt.Equal(right.AllocatedAt) && left.ExpiresAt.Equal(right.ExpiresAt)
}

func loadBrowserState(path string, allowedPolicies ...string) (browserState, error) {
	file, err := os.Open(path)
	if err != nil {
		return browserState{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBrowserStateBytes {
		return browserState{}, ErrInvalidRuntime
	}
	decoder := json.NewDecoder(io.LimitReader(file, maxBrowserStateBytes+1))
	decoder.DisallowUnknownFields()
	var state browserState
	if err := decoder.Decode(&state); err != nil {
		return browserState{}, ErrInvalidRuntime
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return browserState{}, ErrInvalidRuntime
	}
	if err := state.validate(allowedPolicies...); err != nil {
		return browserState{}, err
	}
	return state, nil
}

func persistBrowserState(path string, state browserState, allowedPolicies ...string) error {
	if err := state.validate(allowedPolicies...); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".browser-state-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := json.NewEncoder(temporary).Encode(state); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := errors.Join(temporary.Sync(), temporary.Close()); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func prepareDataRoot(configured string) (string, error) {
	absolute, err := filepath.Abs(configured)
	if err != nil {
		return "", ErrInvalidOptions
	}
	clean := filepath.Clean(absolute)
	if clean == string(filepath.Separator) {
		return "", ErrInvalidOptions
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return "", err
	}
	if err := ensureDirectory(clean, 0o700); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", err
	}
	return resolved, nil
}

func ensureDirectory(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, mode); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalidRuntime
	}
	return os.Chmod(path, mode)
}

func countBrowserStates(dataRoot string, allowedPolicies ...string) (int, error) {
	entries, err := os.ReadDir(dataRoot)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, sandbox := range entries {
		if !sandbox.IsDir() {
			continue
		}
		directory := filepath.Join(dataRoot, sandbox.Name(), "browser")
		sessions, err := os.ReadDir(directory)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		for _, session := range sessions {
			if session.IsDir() || filepath.Ext(session.Name()) != ".json" {
				continue
			}
			if _, err := loadBrowserState(filepath.Join(directory, session.Name()), allowedPolicies...); err != nil {
				return 0, err
			}
			total++
		}
	}
	return total, nil
}

func allocationToken(sandboxID, browserSessionID string) string {
	digest := sha256.Sum256([]byte(sandboxID + "\x00" + browserSessionID))
	return hex.EncodeToString(digest[:16])
}

func sandboxToken(sandboxID string) string {
	digest := sha256.Sum256([]byte(sandboxID))
	return hex.EncodeToString(digest[:16])
}

func containerName(sandboxID, browserSessionID string) string {
	return "sandbox-browser-" + allocationToken(sandboxID, browserSessionID)
}
