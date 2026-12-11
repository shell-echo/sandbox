//go:build darwin || linux

package phase6profilebuilder

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/artifactscanner"
	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
)

func TestSlice6V2ScannerRuleSourceRequiresExactReviewedRevision(t *testing.T) {
	for _, tc := range []struct {
		name, revision string
		reviewed       bool
	}{
		{"original", "f71ce41304ffc8871d1d4aef991823b4e3c98aef", true},
		{"successor", "23b3ec9ccf78e8c49cde1aa786d9ddbfc5d96073", true},
		{"prefix", "23b3ec9c", false},
		{"different revision", "23b3ec9ccf78e8c49cde1aa786d9ddbfc5d96074", false},
		{"missing", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := Slice6V2RoleImageInputs{ScannerRules: &Slice6V2ScannerRuleInputs{}}
			in.Control.SourceRevision = tc.revision
			// The empty artifacts must fail even for a reviewed rule source.
			want := ErrInvalidScannerRuleSupply
			if tc.reviewed {
				want = ErrInvalidImageSupply
			}
			if _, err := ReviewSlice6V2RoleImages(t.Context(), in); !errors.Is(err, want) {
				t.Fatalf("rule source result = %v, want %v", err, want)
			}
		})
	}
}

func TestSlice6V2ScannerRuleSupplyReopensOriginals(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	in := Slice6V2ScannerRuleInputs{
		Manifest: filepath.Join(dir, "manifest.json"), CurrentCheckReceipt: filepath.Join(dir, "receipt.json"),
		RulesDirectory: filepath.Join(dir, "rules"),
	}
	if err := os.Mkdir(in.RulesDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	digest := func(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	manifest := artifactscanner.RuleManifest{Protocol: artifactscanner.RuleSnapshotProtocol,
		EngineImageDigest:  phase6rolecandidate.ScannerARM64BaseImageDigest,
		EngineConfigDigest: artifactscanner.Phase6ClamdConfigDigest, TrustedCheckAt: at}
	for i, name := range []string{"bytecode.cvd", "daily.cvd", "main.cvd"} {
		payload := []byte(name)
		write(filepath.Join(in.RulesDirectory, name), payload)
		manifest.Files = append(manifest.Files, artifactscanner.RuleFile{Name: name,
			Version: uint64(10 + i), SizeBytes: int64(len(payload)), Digest: digest(payload)})
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	receipt := map[string]any{
		"checked_at": at, "official_record_at": at.Add(-time.Hour), "official_dns_answer": "fixture",
		"engine_manifest_digest": manifest.EngineImageDigest, "files": manifest.Files,
		"verified_snapshot_receipt_sha256": strings.Repeat("1", 64),
	}
	writeSnapshot := func(raw []byte) {
		write(in.CurrentCheckReceipt, raw)
		manifest.CurrentReceiptDigest = digest(raw)
		raw = encode(manifest)
		write(in.Manifest, raw)
		in.ManifestDigest = digest(raw)
	}
	snapshot := func() { writeSnapshot(encode(receipt)) }
	reject := func(now time.Time) {
		t.Helper()
		got, err := ReviewSlice6V2ScannerRules(t.Context(), in, now)
		if err == nil || got != (Slice6V2ScannerRuleReview{}) {
			t.Fatal("invalid source returned a rule binding")
		}
	}
	snapshot()
	if got, err := ReviewSlice6V2ScannerRules(t.Context(), in, at.Add(72*time.Hour)); err != nil ||
		got.ManifestDigest != in.ManifestDigest || got.DailyVersion != 11 || !got.CheckedAt.Equal(at) {
		t.Fatalf("matching originals did not produce the expected binding: %+v %v", got, err)
	}
	reject(at.Add(72*time.Hour + time.Nanosecond))
	reject(at.Add(-time.Nanosecond))
	write(in.CurrentCheckReceipt, []byte("{}"))
	reject(at)
	writeSnapshot(bytes.Replace(encode(receipt), []byte(`"name":"daily.cvd"`),
		[]byte(`"name":"main.cvd","name":"daily.cvd"`), 1))
	reject(at)
	writeSnapshot(bytes.Replace(encode(receipt), []byte(`"name":"daily.cvd"`),
		[]byte(`"Name":"daily.cvd"`), 1))
	reject(at)
	receipt["checked_at"] = at.Add(-time.Second)
	snapshot()
	reject(at)
	receipt["checked_at"] = at
	manifest.EngineConfigDigest = "sha256:" + strings.Repeat("a", 64)
	snapshot()
	reject(at)
	manifest.EngineConfigDigest = artifactscanner.Phase6ClamdConfigDigest
	snapshot()
	write(filepath.Join(in.RulesDirectory, "daily.cvd"), []byte("Daily.cvd"))
	reject(at)
}
