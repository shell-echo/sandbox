package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

var (
	ErrInvalidSchedule     = errors.New("invalid backup schedule policy")
	ErrInvalidDrillReceipt = errors.New("invalid backup restore drill receipt")
)

// SchedulePolicy defines the frozen Slice 9 backup/PITR cadence and retention
// requirements. Unsafe schedules (missing object versioning, unverified key
// recovery, or WAL lag exceeding backup interval) fail closed.
type SchedulePolicy struct {
	BaseBackupInterval          time.Duration `json:"base_backup_interval"`
	WALArchiveMaxLag            time.Duration `json:"wal_archive_max_lag"`
	RetentionPeriod             time.Duration `json:"retention_period"`
	MaxAllowedRTO               time.Duration `json:"max_allowed_rto"`
	ObjectVersioningRequired    bool          `json:"object_versioning_required"`
	EncryptionKeyEscrowVerified bool          `json:"encryption_key_escrow_verified"`
}

func FrozenPhase6SchedulePolicy() SchedulePolicy {
	return SchedulePolicy{
		BaseBackupInterval:          24 * time.Hour,
		WALArchiveMaxLag:            5 * time.Minute,
		RetentionPeriod:             30 * 24 * time.Hour,
		MaxAllowedRTO:               30 * time.Minute,
		ObjectVersioningRequired:    true,
		EncryptionKeyEscrowVerified: true,
	}
}

func (s SchedulePolicy) Validate() error {
	if s.BaseBackupInterval <= 0 || s.BaseBackupInterval > 7*24*time.Hour {
		return ErrInvalidSchedule
	}
	if s.WALArchiveMaxLag <= 0 || s.WALArchiveMaxLag >= s.BaseBackupInterval {
		return ErrInvalidSchedule
	}
	if s.RetentionPeriod < 7*24*time.Hour || s.RetentionPeriod < s.BaseBackupInterval {
		return ErrInvalidSchedule
	}
	if s.MaxAllowedRTO <= 0 || s.MaxAllowedRTO > 4*time.Hour {
		return ErrInvalidSchedule
	}
	if !s.ObjectVersioningRequired || !s.EncryptionKeyEscrowVerified {
		return ErrInvalidSchedule
	}
	return nil
}

// RestoreDrillReceipt records the bounded, non-secret measurements and ordered
// step verification of an isolated Slice 9 backup/PITR restore drill.
type RestoreDrillReceipt struct {
	Version                    int      `json:"version"`
	RunID                      string   `json:"run_id"`
	ObservedAt                 string   `json:"observed_at"`
	SourceIdentity             string   `json:"source_identity"`
	TargetIdentity             string   `json:"target_identity"`
	TargetIsolated             bool     `json:"target_isolated"`
	CutoverDeferred            bool     `json:"cutover_deferred"`
	BaseBackupDigest           string   `json:"base_backup_digest"`
	BaseBackupDurationMillis   int64    `json:"base_backup_duration_millis"`
	RestoreRTOMillis           int64    `json:"restore_rto_millis"`
	MaxAllowedRTOMillis        int64    `json:"max_allowed_rto_millis"`
	RPOLostTransactions        int64    `json:"rpo_lost_transactions"`
	TamperRejectionVerified    bool     `json:"tamper_rejection_verified"`
	PostRestoreAuthorityDigest string   `json:"post_restore_authority_digest"`
	VerifiedSteps              []string `json:"verified_steps"`
	ReceiptDigest              string   `json:"receipt_digest"`
}

func (r RestoreDrillReceipt) CanonicalDigest() string {
	r.ReceiptDigest = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("sandbox-runtime/phase6-slice9/drill-receipt/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r RestoreDrillReceipt) Validate(plan RestorePlan, now time.Time) error {
	expectedSteps, err := plan.Steps(now)
	if err != nil {
		return ErrInvalidDrillReceipt
	}
	if r.Version != 1 || strings.TrimSpace(r.RunID) == "" || len(r.RunID) > 64 || strings.ContainsAny(r.RunID, "\x00\r\n") {
		return ErrInvalidDrillReceipt
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ObservedAt); err != nil {
		return ErrInvalidDrillReceipt
	}
	if r.SourceIdentity != plan.Manifest.SourceIdentity || r.TargetIdentity != plan.TargetIdentity ||
		r.TargetIdentity == r.SourceIdentity || !r.TargetIsolated || !r.CutoverDeferred {
		return ErrInvalidDrillReceipt
	}
	if r.BaseBackupDigest != plan.Manifest.DatabaseBaseBackup.Digest || !digestPattern.MatchString(r.PostRestoreAuthorityDigest) {
		return ErrInvalidDrillReceipt
	}
	if r.BaseBackupDurationMillis < 1 || r.RestoreRTOMillis < 1 || r.MaxAllowedRTOMillis < 1 || r.RestoreRTOMillis > r.MaxAllowedRTOMillis {
		return ErrInvalidDrillReceipt
	}
	if r.RPOLostTransactions != 0 || !r.TamperRejectionVerified {
		return ErrInvalidDrillReceipt
	}
	if !slices.Equal(r.VerifiedSteps, expectedSteps) {
		return ErrInvalidDrillReceipt
	}
	if r.ReceiptDigest != r.CanonicalDigest() {
		return ErrInvalidDrillReceipt
	}
	return nil
}
