// Package rollout defines Slice 12 version skew, expand/migrate/contract
// database rollout safety, canary evaluation, rollback limits, and regional
// disaster recovery receipt verification.
package rollout

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"
)

var (
	ErrInvalidRollout = errors.New("invalid rollout plan or observation")
	ErrSkewViolation  = errors.New("version skew exceeds N/N-1 compatibility boundary")
	ErrRollbackUnsafe = errors.New("rollback is unsafe across contract schema phase")
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type SchemaPhase string

const (
	PhaseExpand   SchemaPhase = "expand"
	PhaseMigrate  SchemaPhase = "migrate"
	PhaseContract SchemaPhase = "contract"
)

type SemVer struct {
	Major int `json:"major"`
	Minor int `json:"minor"`
	Patch int `json:"patch"`
}

func (v SemVer) valid() bool {
	return v.Major >= 0 && v.Minor >= 0 && v.Patch >= 0
}

// ValidateUpgradeSkew enforces strict N/N-1 minor version skew during rolling
// upgrades and requires expand or migrate schema phases while mixed versions
// coexist.
func ValidateUpgradeSkew(current, target SemVer, phase SchemaPhase) error {
	if !current.valid() || !target.valid() {
		return ErrInvalidRollout
	}
	if current.Major != target.Major {
		return ErrSkewViolation
	}
	delta := target.Minor - current.Minor
	if delta < 0 || delta > 1 {
		return ErrSkewViolation
	}
	if delta == 0 && target.Patch < current.Patch {
		return ErrSkewViolation
	}
	switch phase {
	case PhaseExpand, PhaseMigrate:
		return nil
	case PhaseContract:
		// Contract phase is only legal once all nodes run the same minor version.
		if delta != 0 {
			return ErrSkewViolation
		}
		return nil
	default:
		return ErrInvalidRollout
	}
}

// ValidateRollback enforces that rolling back from current to target stays
// within N-1 and NEVER crosses a destructive contract schema phase.
func ValidateRollback(current, target SemVer, phase SchemaPhase) error {
	if !current.valid() || !target.valid() {
		return ErrInvalidRollout
	}
	if phase == PhaseContract {
		return ErrRollbackUnsafe
	}
	if phase != PhaseExpand && phase != PhaseMigrate {
		return ErrInvalidRollout
	}
	if current.Major != target.Major {
		return ErrSkewViolation
	}
	delta := current.Minor - target.Minor
	if delta < 0 || delta > 1 {
		return ErrSkewViolation
	}
	if delta == 0 && target.Patch > current.Patch {
		return ErrSkewViolation
	}
	return nil
}

type CanaryDecision string

const (
	CanaryHold    CanaryDecision = "hold"
	CanaryPromote CanaryDecision = "promote"
	CanaryAbort   CanaryDecision = "abort"
)

type CanaryPolicy struct {
	MinRequests          uint64
	MaxErrorRateDelta    float64 // e.g. 0.005 (0.5%)
	MaxP99LatencyRatio   float64 // e.g. 1.25 (25% regression)
	MaxSaturationRejects uint64
}

func FrozenPhase6CanaryPolicy() CanaryPolicy {
	return CanaryPolicy{
		MinRequests:          200,
		MaxErrorRateDelta:    0.005,
		MaxP99LatencyRatio:   1.25,
		MaxSaturationRejects: 5,
	}
}

func (p CanaryPolicy) Validate() error {
	if p.MinRequests == 0 || math.IsNaN(p.MaxErrorRateDelta) || p.MaxErrorRateDelta <= 0 || p.MaxErrorRateDelta >= 1 ||
		math.IsNaN(p.MaxP99LatencyRatio) || p.MaxP99LatencyRatio <= 1.0 {
		return ErrInvalidRollout
	}
	return nil
}

type CanaryMetrics struct {
	Requests          uint64
	Errors            uint64
	P99LatencyMillis  float64
	SaturationRejects uint64
}

func (m CanaryMetrics) valid() bool {
	return m.Errors <= m.Requests && !math.IsNaN(m.P99LatencyMillis) && m.P99LatencyMillis >= 0
}

// EvaluateCanary compares canary metrics against baseline under policy.
// Insufficient samples return CanaryHold; any threshold breach returns
// CanaryAbort immediately so operators abort and roll back before promotion.
func EvaluateCanary(policy CanaryPolicy, baseline, canary CanaryMetrics) (CanaryDecision, error) {
	if err := policy.Validate(); err != nil || !baseline.valid() || !canary.valid() {
		return "", ErrInvalidRollout
	}
	if canary.SaturationRejects > policy.MaxSaturationRejects {
		return CanaryAbort, nil
	}
	if baseline.Requests < policy.MinRequests || canary.Requests < policy.MinRequests {
		return CanaryHold, nil
	}
	baseErr := float64(baseline.Errors) / float64(baseline.Requests)
	canaryErr := float64(canary.Errors) / float64(canary.Requests)
	if canaryErr-baseErr > policy.MaxErrorRateDelta {
		return CanaryAbort, nil
	}
	if baseline.P99LatencyMillis > 0 && canary.P99LatencyMillis/baseline.P99LatencyMillis > policy.MaxP99LatencyRatio {
		return CanaryAbort, nil
	}
	return CanaryPromote, nil
}

// RegionalDRReceipt records a bounded, non-secret forced-drain and regional
// failover/recovery drill receipt for Slice 12.
type RegionalDRReceipt struct {
	Version                       int    `json:"version"`
	RunID                         string `json:"run_id"`
	ObservedAt                    string `json:"observed_at"`
	SourceRegion                  string `json:"source_region"`
	TargetRegion                  string `json:"target_region"`
	DrainDurationMillis           int64  `json:"drain_duration_millis"`
	MaxDrainMillis                int64  `json:"max_drain_millis"`
	LeakedConnections             int    `json:"leaked_connections"`
	LeakedLeases                  int    `json:"leaked_leases"`
	BackupReceiptDigest           string `json:"backup_receipt_digest"`
	PostFailoverAuthorityVerified bool   `json:"post_failover_authority_verified"`
	ReceiptDigest                 string `json:"receipt_digest"`
}

func (r RegionalDRReceipt) CanonicalDigest() string {
	r.ReceiptDigest = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("sandbox-runtime/phase6-slice12/dr-receipt/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r RegionalDRReceipt) Validate() error {
	if r.Version != 1 || strings.TrimSpace(r.RunID) == "" || len(r.RunID) > 64 || strings.ContainsAny(r.RunID, "\x00\r\n") {
		return ErrInvalidRollout
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ObservedAt); err != nil {
		return ErrInvalidRollout
	}
	if strings.TrimSpace(r.SourceRegion) == "" || strings.TrimSpace(r.TargetRegion) == "" || r.SourceRegion == r.TargetRegion {
		return ErrInvalidRollout
	}
	if r.DrainDurationMillis < 0 || r.MaxDrainMillis < 1 || r.DrainDurationMillis > r.MaxDrainMillis {
		return ErrInvalidRollout
	}
	if r.LeakedConnections != 0 || r.LeakedLeases != 0 {
		return ErrInvalidRollout
	}
	if !digestPattern.MatchString(r.BackupReceiptDigest) || !r.PostFailoverAuthorityVerified {
		return ErrInvalidRollout
	}
	if r.ReceiptDigest != r.CanonicalDigest() {
		return ErrInvalidRollout
	}
	return nil
}
