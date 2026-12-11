package backup

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFrozenPhase6SchedulePolicyAndFailClosed(t *testing.T) {
	policy := FrozenPhase6SchedulePolicy()
	if err := policy.Validate(); err != nil {
		t.Fatalf("frozen schedule policy invalid: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*SchedulePolicy)
	}{
		{"missing object versioning", func(p *SchedulePolicy) { p.ObjectVersioningRequired = false }},
		{"unverified key escrow", func(p *SchedulePolicy) { p.EncryptionKeyEscrowVerified = false }},
		{"wal lag >= backup interval", func(p *SchedulePolicy) { p.WALArchiveMaxLag = p.BaseBackupInterval }},
		{"short retention", func(p *SchedulePolicy) { p.RetentionPeriod = 24 * time.Hour }},
		{"zero RTO", func(p *SchedulePolicy) { p.MaxAllowedRTO = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := FrozenPhase6SchedulePolicy()
			tc.mutate(&p)
			if err := p.Validate(); !errors.Is(err, ErrInvalidSchedule) {
				t.Fatalf("Validate() err = %v, want ErrInvalidSchedule", err)
			}
		})
	}
}

func TestRestoreDrillReceiptValidatesTimedPITRAndRejectsTampering(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	baseDigest := "sha256:" + strings.Repeat("a", 64)
	plan := RestorePlan{
		Manifest: Manifest{
			Version:              1,
			CreatedAt:            now.Add(-5 * time.Minute),
			SourceIdentity:       "pg-prod-source",
			DatabaseBaseBackup:   Artifact{Reference: "s3://backup/base.tar.gz", Digest: baseDigest, Version: "v1"},
			DatabaseWAL:          []Artifact{{Reference: "s3://backup/wal/0004", Digest: "sha256:" + strings.Repeat("b", 64), Version: "v1"}},
			ObjectVersions:       []Artifact{{Reference: "s3://blobs/obj1", Digest: "sha256:" + strings.Repeat("c", 64), Version: "v1"}},
			CoordinationSnapshot: Artifact{Reference: "s3://backup/valkey.rdb", Digest: "sha256:" + strings.Repeat("d", 64), Version: "v1"},
			EncryptionKeyRefs:    []string{"kms://vault/transit/recording-key-v1"},
		},
		TargetIdentity: "pg-isolated-restore-target",
		TargetIsolated: true,
		Cutover:        false,
	}
	steps, err := plan.Steps(now)
	if err != nil {
		t.Fatalf("plan.Steps: %v", err)
	}
	receipt := RestoreDrillReceipt{
		Version:                    1,
		RunID:                      "slice9-pitr-20261210",
		ObservedAt:                 now.Format(time.RFC3339Nano),
		SourceIdentity:             plan.Manifest.SourceIdentity,
		TargetIdentity:             plan.TargetIdentity,
		TargetIsolated:             true,
		CutoverDeferred:            true,
		BaseBackupDigest:           baseDigest,
		BaseBackupDurationMillis:   5612,
		RestoreRTOMillis:           1213,
		MaxAllowedRTOMillis:        FrozenPhase6SchedulePolicy().MaxAllowedRTO.Milliseconds(),
		RPOLostTransactions:        0,
		TamperRejectionVerified:    true,
		PostRestoreAuthorityDigest: "sha256:" + strings.Repeat("e", 64),
		VerifiedSteps:              steps,
	}
	receipt.ReceiptDigest = receipt.CanonicalDigest()

	if err := receipt.Validate(plan, now); err != nil {
		t.Fatalf("valid drill receipt rejected: %v", err)
	}

	// Negative checks: RTO budget exceeded, RPO loss, tamper check skipped, step reordered, digest mismatch.
	negatives := []struct {
		name   string
		mutate func(*RestoreDrillReceipt)
	}{
		{"rto exceeded", func(r *RestoreDrillReceipt) {
			r.RestoreRTOMillis = r.MaxAllowedRTOMillis + 1
			r.ReceiptDigest = r.CanonicalDigest()
		}},
		{"rpo loss", func(r *RestoreDrillReceipt) { r.RPOLostTransactions = 1; r.ReceiptDigest = r.CanonicalDigest() }},
		{"tamper check skipped", func(r *RestoreDrillReceipt) { r.TamperRejectionVerified = false; r.ReceiptDigest = r.CanonicalDigest() }},
		{"out of order steps", func(r *RestoreDrillReceipt) {
			r.VerifiedSteps = []string{"verify_manifest"}
			r.ReceiptDigest = r.CanonicalDigest()
		}},
		{"tampered receipt digest", func(r *RestoreDrillReceipt) { r.BaseBackupDurationMillis++ }},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			r := receipt
			tc.mutate(&r)
			if err := r.Validate(plan, now); !errors.Is(err, ErrInvalidDrillReceipt) {
				t.Fatalf("Validate() err = %v, want ErrInvalidDrillReceipt", err)
			}
		})
	}
}
