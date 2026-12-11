//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

func TestSlice6V2FDMaterialVaultValidatesAll58EnvelopesAndZeroizesFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test all 58 phase6-fd-loader envelopes against real frozen ProfileV2")
	}
	profile, err := phase6security.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	vault, err := newSlice6V2FDMaterialVault(profile, plan)
	if err != nil {
		t.Fatalf("newSlice6V2FDMaterialVault: %v", err)
	}
	if vault.Count() != 58 {
		t.Fatalf("vault.Count()=%d want 58", vault.Count())
	}

	runID, err := phase6security.NewSlice6RunID()
	if err != nil {
		t.Fatalf("NewSlice6RunID: %v", err)
	}
	totalFDs := 0
	for _, p := range profile.Principals {
		spec := plan.CatalogByName[p.Name]
		target, files, ok := vault.MaterialFor(p.Name)
		if !spec.UsesFDLoader {
			if ok {
				t.Fatalf("direct principal %s unexpectedly has FD materials", p.Name)
			}
			continue
		}
		if !ok {
			t.Fatalf("fd-loader principal %s missing FD materials", p.Name)
		}
		nonce, err := phase6security.NewSlice6RunID()
		if err != nil {
			t.Fatalf("NewSlice6RunID nonce: %v", err)
		}
		cid := deterministicHex64("fd-test:" + runID + ":" + p.Name)
		proto := phase6fdloader.ProtocolID
		if ctrlProto := phase6fdloader.ControlStartupProtocol(target); ctrlProto != "" {
			proto = ctrlProto
		}
		env := phase6fdloader.Envelope{
			Protocol:    proto,
			RunID:       runID,
			Target:      target,
			ContainerID: cid,
			Nonce:       nonce,
			Config:      []byte(`{"deployment":` + `"` + p.Name + `"}`),
			Files:       files,
		}
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("marshal envelope %s: %v", p.Name, err)
		}
		decoded, err := phase6fdloader.Decode(bytes.NewReader(raw), phase6fdloader.Expected{
			RunID:             runID,
			Target:            target,
			ContainerHostname: cid[:12],
			Nonce:             nonce,
		})
		if err != nil {
			t.Fatalf("phase6fdloader.Decode(%s, target=%s): %v", p.Name, target, err)
		}
		if len(decoded.Files) != len(files) {
			t.Fatalf("decoded files for %s = %d, want %d", p.Name, len(decoded.Files), len(files))
		}
		totalFDs += len(decoded.Files)
		decoded.Destroy()
	}
	if totalFDs != 63 {
		t.Fatalf("total verified private FDs across 58 principals = %d, want 63 (56*1 + 1*3 + 1*4)", totalFDs)
	}

	vault.Zeroize()
	if vault.Count() != 0 {
		t.Fatalf("vault.Count()=%d after Zeroize, want 0", vault.Count())
	}
	t.Logf("verified all 58 phase6-fd-loader principals (%d private FDs) via phase6fdloader.DecodeEnvelope and confirmed Zeroize()", totalFDs)
}
