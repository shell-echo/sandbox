//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

func TestSlice6V2ProductionRoleConfigsDecodeAll54AgentsAndAuthoritiesFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test production role configs against real frozen ProfileV2")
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
	defer vault.Zeroize()

	runID, err := phase6security.NewSlice6RunID()
	if err != nil {
		t.Fatalf("NewSlice6RunID: %v", err)
	}
	ccPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ccPubB64 := base64.StdEncoding.EncodeToString(ccPub)
	peerCRLDigest := sha256HexPrefixed([]byte("peer-crl-sources"))

	protoCounts := make(map[string]int)
	matchedTotal := 0
	for _, p := range profile.Principals {
		rawCfg, ok, err := buildSlice6V2ProductionRoleConfig(
			profile, vault, p.Name, runID, "https://vault:8200", ccPubB64, peerCRLDigest,
		)
		if err != nil {
			t.Fatalf("buildSlice6V2ProductionRoleConfig(%s): %v", p.Name, err)
		}
		if !ok {
			continue
		}
		matchedTotal++
		var header struct {
			Protocol string `json:"protocol"`
		}
		if err := json.Unmarshal(rawCfg, &header); err != nil {
			t.Fatalf("unmarshal header for %s: %v", p.Name, err)
		}
		protoCounts[header.Protocol]++

		// Prove the real production config + FD 3 private key pass phase6fdloader.Decode.
		target, files, matOK := vault.MaterialFor(p.Name)
		if !matOK {
			t.Fatalf("principal %s missing FD material", p.Name)
		}
		nonce, err := phase6security.NewSlice6RunID()
		if err != nil {
			t.Fatalf("NewSlice6RunID nonce: %v", err)
		}
		cid := deterministicHex64("rolecfg:" + runID + ":" + p.Name)
		envProto := phase6fdloader.ProtocolID
		if ctrlProto := phase6fdloader.ControlStartupProtocol(target); ctrlProto != "" {
			envProto = ctrlProto
		}
		env := phase6fdloader.Envelope{
			Protocol:    envProto,
			RunID:       runID,
			Target:      target,
			ContainerID: cid,
			Nonce:       nonce,
			Config:      rawCfg,
			Files:       files,
		}
		envRaw, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("marshal envelope %s: %v", p.Name, err)
		}
		decoded, err := phase6fdloader.Decode(bytes.NewReader(envRaw), phase6fdloader.Expected{
			RunID:             runID,
			Target:            target,
			ContainerHostname: cid[:12],
			Nonce:             nonce,
		})
		if err != nil {
			t.Fatalf("phase6fdloader.Decode(%s, target=%s): %v", p.Name, target, err)
		}
		decoded.Destroy()
	}

	if matchedTotal != 58 {
		t.Fatalf("matched %d production FD-loader configs, want all 58/58", matchedTotal)
	}
	t.Logf("verified all %d/58 production FD-loader role configs via phase6fdloader.Decode: protocols=%v", matchedTotal, protoCounts)

	// Now verify all remaining 24 non-FD-loader principals (22 direct + 2 sandboxes) -> 82/82 total.
	directCounts := make(map[string]int)
	directTotal := 0
	for _, p := range profile.Principals {
		rawCfg, tag, _, ok, err := buildSlice6V2DirectRoleConfig(
			profile, plan, vault, p.Name, runID,
			slice6V2ExternalEndpoints{PostgresAddr: "postgres:5432", ValkeyAddr: "valkey:6379", VaultAddr: "https://vault:8200"},
			peerCRLDigest,
		)
		if err != nil {
			t.Fatalf("buildSlice6V2DirectRoleConfig(%s): %v", p.Name, err)
		}
		if !ok {
			continue
		}
		if len(rawCfg) == 0 || !json.Valid(rawCfg) {
			t.Fatalf("invalid JSON config for direct principal %s", p.Name)
		}
		directTotal++
		directCounts[tag]++
	}
	if directTotal != 24 || matchedTotal+directTotal != 82 {
		t.Fatalf("total production role configs = %d FD + %d direct = %d, want 58 + 24 = 82",
			matchedTotal, directTotal, matchedTotal+directTotal)
	}
	t.Logf("verified all 82/82 production role configs (58 FD-loader + 24 direct/sandbox): direct_schemas=%v", directCounts)
}
