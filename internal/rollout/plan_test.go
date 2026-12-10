package rollout

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVersionSkewAndExpandMigrateContractRollbackLimits(t *testing.T) {
	v10 := SemVer{Major: 1, Minor: 0, Patch: 0}
	v11 := SemVer{Major: 1, Minor: 1, Patch: 0}
	v12 := SemVer{Major: 1, Minor: 2, Patch: 0}
	v20 := SemVer{Major: 2, Minor: 0, Patch: 0}

	// Valid N -> N+1 upgrades during expand/migrate.
	if err := ValidateUpgradeSkew(v10, v11, PhaseExpand); err != nil {
		t.Fatalf("v1.0 -> v1.1 expand rejected: %v", err)
	}
	if err := ValidateUpgradeSkew(v10, v11, PhaseMigrate); err != nil {
		t.Fatalf("v1.0 -> v1.1 migrate rejected: %v", err)
	}
	// Contract phase rejected while mixed minor versions coexist.
	if err := ValidateUpgradeSkew(v10, v11, PhaseContract); !errors.Is(err, ErrSkewViolation) {
		t.Fatalf("mixed minor contract err = %v, want ErrSkewViolation", err)
	}
	// Skipping minor version (N -> N+2) or major version rejected.
	if err := ValidateUpgradeSkew(v10, v12, PhaseExpand); !errors.Is(err, ErrSkewViolation) {
		t.Fatalf("v1.0 -> v1.2 err = %v, want ErrSkewViolation", err)
	}
	if err := ValidateUpgradeSkew(v10, v20, PhaseExpand); !errors.Is(err, ErrSkewViolation) {
		t.Fatalf("v1.0 -> v2.0 err = %v, want ErrSkewViolation", err)
	}

	// Rollback N -> N-1 allowed in expand/migrate, forbidden in contract.
	if err := ValidateRollback(v11, v10, PhaseExpand); err != nil {
		t.Fatalf("v1.1 -> v1.0 expand rollback rejected: %v", err)
	}
	if err := ValidateRollback(v11, v10, PhaseContract); !errors.Is(err, ErrRollbackUnsafe) {
		t.Fatalf("contract rollback err = %v, want ErrRollbackUnsafe", err)
	}
	if err := ValidateRollback(v12, v10, PhaseExpand); !errors.Is(err, ErrSkewViolation) {
		t.Fatalf("v1.2 -> v1.0 rollback err = %v, want ErrSkewViolation", err)
	}
}

func TestEvaluateCanaryPromoteHoldAndAbort(t *testing.T) {
	policy := FrozenPhase6CanaryPolicy()

	// Insufficient samples => hold.
	dec, err := EvaluateCanary(policy, CanaryMetrics{Requests: 100, Errors: 0, P99LatencyMillis: 20}, CanaryMetrics{Requests: 50, Errors: 0, P99LatencyMillis: 20})
	if err != nil || dec != CanaryHold {
		t.Fatalf("low samples = (%q, %v), want hold", dec, err)
	}
	// Healthy canary => promote.
	dec, err = EvaluateCanary(policy, CanaryMetrics{Requests: 1000, Errors: 1, P99LatencyMillis: 40}, CanaryMetrics{Requests: 1000, Errors: 2, P99LatencyMillis: 45})
	if err != nil || dec != CanaryPromote {
		t.Fatalf("healthy canary = (%q, %v), want promote", dec, err)
	}
	// Error spike => abort.
	dec, err = EvaluateCanary(policy, CanaryMetrics{Requests: 1000, Errors: 1, P99LatencyMillis: 40}, CanaryMetrics{Requests: 1000, Errors: 20, P99LatencyMillis: 40})
	if err != nil || dec != CanaryAbort {
		t.Fatalf("error spike = (%q, %v), want abort", dec, err)
	}
	// Latency regression => abort.
	dec, err = EvaluateCanary(policy, CanaryMetrics{Requests: 1000, Errors: 1, P99LatencyMillis: 40}, CanaryMetrics{Requests: 1000, Errors: 1, P99LatencyMillis: 80})
	if err != nil || dec != CanaryAbort {
		t.Fatalf("latency spike = (%q, %v), want abort", dec, err)
	}
	// Saturation rejects => immediate abort even below MinRequests.
	dec, err = EvaluateCanary(policy, CanaryMetrics{Requests: 50}, CanaryMetrics{Requests: 50, SaturationRejects: 6})
	if err != nil || dec != CanaryAbort {
		t.Fatalf("saturation abort = (%q, %v), want abort", dec, err)
	}
}

func TestRegionalDRReceiptValidationAndTamperRejection(t *testing.T) {
	rec := RegionalDRReceipt{
		Version:                       1,
		RunID:                         "slice12-dr-20261210",
		ObservedAt:                    time.Now().UTC().Format(time.RFC3339Nano),
		SourceRegion:                  "ap-southeast-1",
		TargetRegion:                  "ap-northeast-1",
		DrainDurationMillis:           4200,
		MaxDrainMillis:                10000,
		LeakedConnections:             0,
		LeakedLeases:                  0,
		BackupReceiptDigest:           "sha256:" + strings.Repeat("f", 64),
		PostFailoverAuthorityVerified: true,
	}
	rec.ReceiptDigest = rec.CanonicalDigest()
	if err := rec.Validate(); err != nil {
		t.Fatalf("valid DR receipt rejected: %v", err)
	}

	for name, mutate := range map[string]func(*RegionalDRReceipt){
		"same region": func(r *RegionalDRReceipt) { r.TargetRegion = r.SourceRegion; r.ReceiptDigest = r.CanonicalDigest() },
		"drain exceeded": func(r *RegionalDRReceipt) {
			r.DrainDurationMillis = r.MaxDrainMillis + 1
			r.ReceiptDigest = r.CanonicalDigest()
		},
		"leaked connections": func(r *RegionalDRReceipt) { r.LeakedConnections = 1; r.ReceiptDigest = r.CanonicalDigest() },
		"unverified auth": func(r *RegionalDRReceipt) {
			r.PostFailoverAuthorityVerified = false
			r.ReceiptDigest = r.CanonicalDigest()
		},
		"tampered digest": func(r *RegionalDRReceipt) { r.DrainDurationMillis++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := rec
			mutate(&candidate)
			if err := candidate.Validate(); !errors.Is(err, ErrInvalidRollout) {
				t.Fatalf("Validate() err = %v, want ErrInvalidRollout", err)
			}
		})
	}
}
