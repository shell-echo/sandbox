package phase6profilebuilder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/artifactscanner"
	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
)

var ErrInvalidScannerRuleSupply = errors.New("invalid Phase 6 Scanner rule supply")

// Both clean role revisions reproduced Phase6ClamdConfigDigest and reopened
// the original CVD snapshot using the Scanner command's rule verifier.
const (
	scannerRuleOriginalSourceRevision          = "f71ce41304ffc8871d1d4aef991823b4e3c98aef"
	scannerRuleSuccessorSourceRevision         = "23b3ec9ccf78e8c49cde1aa786d9ddbfc5d96073"
	scannerRuleProfileV2AdmittedSourceRevision = "8f354de3c5614b379bd2042ba0289842f14a8e3e"
)

// Slice6V2ScannerRuleInputs selects the retained private snapshot and the
// original operator current-check receipt. The manifest digest comes from
// reviewed acquisition evidence or the proposed Profile.
type Slice6V2ScannerRuleInputs struct {
	Manifest            string `json:"manifest"`
	ManifestDigest      string `json:"manifest_digest"`
	CurrentCheckReceipt string `json:"current_check_receipt"`
	RulesDirectory      string `json:"rules_directory"`
}

// Slice6V2ScannerRuleReview records the held byte and freshness check.
// The caller still needs authenticated acquisition and actual mount/load evidence.
type Slice6V2ScannerRuleReview struct {
	ManifestDigest       string    `json:"manifest_digest"`
	CurrentReceiptDigest string    `json:"current_receipt_digest"`
	EngineManifestDigest string    `json:"engine_manifest_digest"`
	EngineConfigDigest   string    `json:"engine_config_digest"`
	CheckedAt            time.Time `json:"checked_at"`
	DailyVersion         uint64    `json:"daily_version"`
}

// ReviewSlice6V2ScannerRules reopens the snapshot, matching receipt and all
// three rule files at the requested freeze time using the runtime verifier.
func ReviewSlice6V2ScannerRules(ctx context.Context, in Slice6V2ScannerRuleInputs, now time.Time) (Slice6V2ScannerRuleReview, error) {
	if ctx == nil || ctx.Err() != nil || now.IsZero() || in.Manifest == in.CurrentCheckReceipt {
		return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
	}
	for _, path := range []string{in.Manifest, in.CurrentCheckReceipt, in.RulesDirectory} {
		physical, err := filepath.EvalSymlinks(path)
		if !cleanAbsolute(path) || err != nil || physical != path {
			return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
		}
	}
	rawManifest, err := secretfile.Read(in.Manifest, 16<<10)
	if err != nil {
		return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
	}
	verifier, err := artifactscanner.NewRuleVerifierFromDocument(rawManifest, in.RulesDirectory, in.ManifestDigest,
		phase6rolecandidate.ScannerARM64BaseImageDigest, artifactscanner.Phase6ClamdConfigDigest)
	if err != nil {
		return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
	}
	var manifest artifactscanner.RuleManifest
	if json.Unmarshal(rawManifest, &manifest) != nil {
		return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
	}
	rawReceipt, err := secretfile.Read(in.CurrentCheckReceipt, 16<<10)
	if err != nil {
		return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
	}
	receiptHash := sha256.Sum256(rawReceipt)
	var receipt struct {
		CheckedAt              time.Time                  `json:"checked_at"`
		EngineManifestDigest   string                     `json:"engine_manifest_digest"`
		Files                  []artifactscanner.RuleFile `json:"files"`
		OfficialDNSAnswer      string                     `json:"official_dns_answer"`
		OfficialRecordAt       time.Time                  `json:"official_record_at"`
		VerifiedSnapshotDigest string                     `json:"verified_snapshot_receipt_sha256"`
	}
	if manifest.CurrentReceiptDigest != "sha256:"+hex.EncodeToString(receiptHash[:]) ||
		!scannerReceiptShapeMatches(rawReceipt) || json.Unmarshal(rawReceipt, &receipt) != nil ||
		receipt.OfficialDNSAnswer == "" || len(receipt.VerifiedSnapshotDigest) != 64 || !lowerHex(receipt.VerifiedSnapshotDigest) ||
		!receipt.CheckedAt.Equal(manifest.TrustedCheckAt) || receipt.OfficialRecordAt.IsZero() ||
		receipt.OfficialRecordAt.After(receipt.CheckedAt) || receipt.EngineManifestDigest != manifest.EngineImageDigest ||
		!slices.Equal(receipt.Files, manifest.Files) {
		return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
	}
	dailyVersion, err := verifier.VerifiedDailyVersion(ctx, now)
	if err != nil || ctx.Err() != nil {
		return Slice6V2ScannerRuleReview{}, ErrInvalidScannerRuleSupply
	}
	return Slice6V2ScannerRuleReview{ManifestDigest: in.ManifestDigest, CurrentReceiptDigest: manifest.CurrentReceiptDigest,
		EngineManifestDigest: manifest.EngineImageDigest, EngineConfigDigest: manifest.EngineConfigDigest,
		CheckedAt: manifest.TrustedCheckAt, DailyVersion: dailyVersion}, nil
}

func scannerReceiptShapeMatches(raw []byte) bool {
	if rejectSlice6DuplicateJSONKeys(raw) != nil {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 6 {
		return false
	}
	for _, field := range []string{"checked_at", "engine_manifest_digest", "files", "official_dns_answer",
		"official_record_at", "verified_snapshot_receipt_sha256"} {
		if _, ok := fields[field]; !ok {
			return false
		}
	}
	var files []map[string]json.RawMessage
	if json.Unmarshal(fields["files"], &files) != nil || len(files) != 3 {
		return false
	}
	for _, file := range files {
		if len(file) != 4 || file["name"] == nil || file["version"] == nil ||
			file["size_bytes"] == nil || file["digest"] == nil {
			return false
		}
	}
	return true
}
