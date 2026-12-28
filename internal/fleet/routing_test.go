package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type staticSource struct {
	desc SourceDescriptor
	snap SourceSnapshot
	err  error
}

func (s *staticSource) Descriptor() SourceDescriptor { return s.desc }
func (s *staticSource) Fetch(_ context.Context) (SourceSnapshot, error) {
	if s.err != nil {
		return SourceSnapshot{}, s.err
	}
	return s.snap, nil
}

func TestRedactorScopedRefsAndKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatalf("rand: %v", err)
	}

	rawPath := filepath.Join(dir, "key.raw")
	if err := os.WriteFile(rawPath, keyBytes, 0o600); err != nil {
		t.Fatalf("write raw key: %v", err)
	}
	hexPath := filepath.Join(dir, "key.hex")
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o600); err != nil {
		t.Fatalf("write hex key: %v", err)
	}

	r1, err := LoadRedactionKeyFile(rawPath)
	if err != nil {
		t.Fatalf("LoadRedactionKeyFile raw: %v", err)
	}
	r2, err := LoadRedactionKeyFile(hexPath)
	if err != nil {
		t.Fatalf("LoadRedactionKeyFile hex: %v", err)
	}

	// Same key across raw and hex produces identical scoped refs.
	wsA := r1.WorkspaceRefScoped("peer-us", "t1", "ws1")
	wsA2 := r2.WorkspaceRefScoped("peer-us", "t1", "ws1")
	if wsA != wsA2 || !IsValidWorkspaceRef(wsA) {
		t.Fatalf("scoped workspace refs mismatch: %q vs %q", wsA, wsA2)
	}

	// Distinct sources with identical raw tenant/workspace IDs never collide.
	wsB := r1.WorkspaceRefScoped("peer-eu", "t1", "ws1")
	if wsA == wsB {
		t.Fatalf("expected distinct workspace refs across sources, got %q", wsA)
	}

	// Length-prefix prevents boundary ambiguity ("a"+"bc" vs "ab"+"c").
	if r1.WorkspaceRefScoped("a", "bc", "d") == r1.WorkspaceRefScoped("ab", "c", "d") {
		t.Fatalf("length-prefix domain separation failed")
	}

	slotA := r1.SlotRefScoped("peer-us", "ws1", "slot1")
	slotB := r1.SlotRefScoped("peer-eu", "ws1", "slot1")
	if slotA == slotB || !IsValidSlotRef(slotA) {
		t.Fatalf("expected distinct valid slot refs: %q vs %q", slotA, slotB)
	}

	recA := r1.RecordingRefScoped("peer-us", "rec1")
	recB := r1.RecordingRefScoped("peer-eu", "rec1")
	if recA == recB || !IsValidRecordingRef(recA) {
		t.Fatalf("expected distinct valid recording refs: %q vs %q", recA, recB)
	}

	if r1.TenantAliasScoped("peer-us", "t1") == r1.TenantAliasScoped("peer-eu", "t1") {
		t.Fatalf("expected distinct tenant aliases across sources")
	}

	// Reject world-readable key file.
	badPerm := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(badPerm, keyBytes, 0o644); err != nil {
		t.Fatalf("write bad perm: %v", err)
	}
	if _, err := LoadRedactionKeyFile(badPerm); err == nil {
		t.Fatalf("expected mode-0644 key file to fail")
	}
	// Reject wrong length.
	badLen := filepath.Join(dir, "short.key")
	if err := os.WriteFile(badLen, []byte("short"), 0o600); err != nil {
		t.Fatalf("write bad len: %v", err)
	}
	if _, err := LoadRedactionKeyFile(badLen); err == nil {
		t.Fatalf("expected short key file to fail")
	}
}

func TestProjectionMultiClusterAtomicRoutingAndFiltering(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	redactor, err := NewRedactorWithKey(make([]byte, 32))
	if err != nil {
		t.Fatalf("redactor: %v", err)
	}

	srcUS := &staticSource{
		desc: SourceDescriptor{
			Name:         "peer-us-east",
			SourceID:     "us-east",
			ClusterAlias: "us-east",
			ScopedRefs:   true,
		},
		snap: SourceSnapshot{
			ObservedAt:  now,
			SourceEpoch: "epoch-us-1",
			Workspaces: []RawWorkspace{{
				TenantID:        "tenant-shared",
				WorkspaceID:     "ws-same",
				WorkspaceHandle: "ws_peer_us_handle",
				Generation:      3,
				State:           "ready",
				CreatedAt:       now.Add(-time.Hour),
				UpdatedAt:       now.Add(-time.Minute),
				Slots: []RawSlot{{
					SlotID:         "slot-same",
					SlotHandle:     "slot_peer_us_handle",
					CapabilityID:   "desktop",
					SlotGeneration: 7,
					State:          "ready",
					CreatedAt:      now.Add(-time.Hour),
					LastActivity:   now.Add(-time.Minute),
				}},
			}},
		},
	}

	srcEU := &staticSource{
		desc: SourceDescriptor{
			Name:         "peer-eu-west",
			SourceID:     "eu-west",
			ClusterAlias: "eu-west",
			ScopedRefs:   true,
		},
		snap: SourceSnapshot{
			ObservedAt:  now,
			SourceEpoch: "epoch-eu-1",
			Workspaces: []RawWorkspace{{
				TenantID:        "tenant-shared",
				WorkspaceID:     "ws-same",
				WorkspaceHandle: "ws_peer_eu_handle",
				Generation:      5,
				State:           "ready",
				CreatedAt:       now.Add(-time.Hour),
				UpdatedAt:       now.Add(-2 * time.Minute),
				Slots: []RawSlot{{
					SlotID:         "slot-same",
					SlotHandle:     "slot_peer_eu_handle",
					CapabilityID:   "browser",
					SlotGeneration: 9,
					State:          "ready",
					CreatedAt:      now.Add(-time.Hour),
					LastActivity:   now.Add(-2 * time.Minute),
				}},
			}},
		},
	}

	proj, err := NewProjection(ProjectionConfig{
		Clock:        func() time.Time { return now },
		StaleAfter:   30 * time.Second,
		FetchTimeout: 2 * time.Second,
	}, []InventorySource{srcUS, srcEU}, redactor, nil)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}
	proj.SyncOnce(context.Background())

	pageAll, err := proj.ListWorkspaces(WorkspaceFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListWorkspaces all: %v", err)
	}
	if len(pageAll.Items) != 2 {
		t.Fatalf("expected 2 workspaces across clusters, got %d", len(pageAll.Items))
	}

	// Filter by ClusterAlias.
	pageUS, err := proj.ListWorkspaces(WorkspaceFilter{ClusterAlias: "us-east", Limit: 10})
	if err != nil {
		t.Fatalf("ListWorkspaces us-east: %v", err)
	}
	if len(pageUS.Items) != 1 || pageUS.Items[0].ClusterAlias != "us-east" {
		t.Fatalf("unexpected us-east result: %+v", pageUS.Items)
	}

	// Invalid cluster_alias rejected.
	if _, err := proj.ListWorkspaces(WorkspaceFilter{ClusterAlias: "BAD_ALIAS!"}); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("expected ErrInvalidFilter for invalid cluster_alias, got %v", err)
	}

	// Atomic target resolution returns exact peer handles and epochs.
	wsRefUS := pageUS.Items[0].ResourceRef
	wsBind, err := proj.ResolveWorkspaceTarget(wsRefUS)
	if err != nil {
		t.Fatalf("ResolveWorkspaceTarget: %v", err)
	}
	if wsBind.SourceID != "us-east" || wsBind.SourceEpoch != "epoch-us-1" || wsBind.WorkspaceHandle != "ws_peer_us_handle" || wsBind.WorkspaceGen != 3 {
		t.Fatalf("unexpected workspace binding: %+v", wsBind)
	}

	detailUS, err := proj.GetWorkspace(wsRefUS)
	if err != nil {
		t.Fatalf("GetWorkspace: %v", err)
	}
	slotBind, err := proj.ResolveSlotTarget(wsRefUS, detailUS.Workspace.Slots[0].SlotRef)
	if err != nil {
		t.Fatalf("ResolveSlotTarget: %v", err)
	}
	if slotBind.SourceID != "us-east" || slotBind.SlotHandle != "slot_peer_us_handle" || slotBind.SlotGen != 7 {
		t.Fatalf("unexpected slot binding: %+v", slotBind)
	}

	// Source becomes stale -> target resolution must fail closed with ErrUnavailable.
	now = now.Add(time.Minute)
	if _, err := proj.ResolveWorkspaceTarget(wsRefUS); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for stale source, got %v", err)
	}
}

func TestProjectionRejectsFutureClockSkewAndConflictingBindings(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	redactor, err := NewRedactorWithKey(make([]byte, 32))
	if err != nil {
		t.Fatalf("redactor: %v", err)
	}

	// Future clock skew (> 30s) marks source degraded and publishes no route.
	skewed := &staticSource{
		desc: SourceDescriptor{
			Name:         "peer-skew",
			SourceID:     "skew",
			ClusterAlias: "skew",
			ScopedRefs:   true,
		},
		snap: SourceSnapshot{
			ObservedAt: now.Add(2 * time.Minute),
			Workspaces: []RawWorkspace{{TenantID: "t1", WorkspaceID: "ws1", Generation: 1, State: "ready"}},
		},
	}
	proj, err := NewProjection(ProjectionConfig{
		Clock: func() time.Time { return now },
	}, []InventorySource{skewed}, redactor, nil)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}
	proj.SyncOnce(context.Background())
	wsRef := redactor.WorkspaceRefScoped("skew", "t1", "ws1")
	if _, err := proj.ResolveWorkspaceTarget(wsRef); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected skewed source binding to be rejected, got %v", err)
	}

	// Duplicate/conflicting WorkspaceHandle within a single scoped source must
	// drop ONLY the conflicting route while preserving healthy siblings (M01).
	conflictSrc := &staticSource{
		desc: SourceDescriptor{Name: "peer-dup", SourceID: "dup", ClusterAlias: "dup", ScopedRefs: true},
		snap: SourceSnapshot{
			ObservedAt: now,
			Workspaces: []RawWorkspace{
				{TenantID: "t1", WorkspaceID: "ws-a", WorkspaceHandle: "shared-handle", Generation: 1, State: "ready"},
				{TenantID: "t2", WorkspaceID: "ws-b", WorkspaceHandle: "shared-handle", Generation: 1, State: "ready"},
				{TenantID: "t3", WorkspaceID: "ws-ok", WorkspaceHandle: "unique-handle", Generation: 2, State: "ready"},
			},
			Quarantined: []RawQuarantinedSlot{{
				SlotID:           "qslot-1",
				Running:          true,
				WorkspaceKeyHash: "ws-ok",
				CapabilityID:     "desktop",
				ObservedAt:       now,
			}},
		},
	}
	projDup, err := NewProjection(ProjectionConfig{
		Clock: func() time.Time { return now },
	}, []InventorySource{conflictSrc}, redactor, nil)
	if err != nil {
		t.Fatalf("NewProjection dup: %v", err)
	}
	projDup.SyncOnce(context.Background())

	refA := redactor.WorkspaceRefScoped("dup", "t1", "ws-a")
	refB := redactor.WorkspaceRefScoped("dup", "t2", "ws-b")
	if _, err := projDup.ResolveWorkspaceTarget(refA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected reverse-handle conflicting binding refA dropped, got %v", err)
	}
	if _, err := projDup.ResolveWorkspaceTarget(refB); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected reverse-handle conflicting binding refB dropped, got %v", err)
	}
	// Source is degraded due to conflict, so ExportAtomicSnapshot captures the
	// atomic workspace + quarantined list cleanly (M04/M06).
	ov, wsList, qItems := projDup.ExportAtomicSnapshot()
	if len(wsList) != 3 || len(qItems) != 1 || ov.QuarantinedSlots != 1 {
		t.Fatalf("unexpected ExportAtomicSnapshot: ws=%d q=%d ovQ=%d", len(wsList), len(qItems), ov.QuarantinedSlots)
	}
	// M05: "none" error category normalizes to ErrorNone (never ErrorUnknown).
	if got := NormalizeErrorCategory("none"); got != ErrorNone {
		t.Fatalf("NormalizeErrorCategory(\"none\") = %q, want %q", got, ErrorNone)
	}
}

func TestOIDCSetPolicyRevisionDeterministicAcrossReloadHistories(t *testing.T) {
	// H05: Two OIDC authenticators with DIFFERENT local key removal/reload
	// histories MUST produce the exact same CredentialGeneration under the same
	// positive PolicyRevision (whether set at init, Reload, or SetPolicyRevision).
	dir := t.TempDir()
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key1: %v", err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key2: %v", err)
	}
	writeJWKS := func(path string, keys []struct {
		kid string
		pub ed25519.PublicKey
	}) {
		type jwk struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			X   string `json:"x"`
		}
		var doc struct {
			Keys []jwk `json:"keys"`
		}
		for _, k := range keys {
			doc.Keys = append(doc.Keys, jwk{
				Kty: "OKP",
				Crv: "Ed25519",
				Alg: "EdDSA",
				Kid: k.kid,
				X:   base64.RawURLEncoding.EncodeToString(k.pub),
			})
		}
		b, _ := json.Marshal(doc)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatalf("write jwks: %v", err)
		}
	}

	jwksA := filepath.Join(dir, "jwks-a.json")
	jwksB := filepath.Join(dir, "jwks-b.json")
	k1 := struct {
		kid string
		pub ed25519.PublicKey
	}{"kid-1", pub1}
	k2 := struct {
		kid string
		pub ed25519.PublicKey
	}{"kid-2", pub2}
	writeJWKS(jwksA, []struct {
		kid string
		pub ed25519.PublicKey
	}{k1})
	writeJWKS(jwksB, []struct {
		kid string
		pub ed25519.PublicKey
	}{k1})

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	authA, err := NewOIDCAdminAuthenticator(OIDCAuthenticatorConfig{
		Issuer:         "https://idp.example.com",
		Audience:       "fleet-hub",
		JWKSFile:       jwksA,
		PolicyRevision: 0,
		Clock:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("authA: %v", err)
	}
	authB, err := NewOIDCAdminAuthenticator(OIDCAuthenticatorConfig{
		Issuer:         "https://idp.example.com",
		Audience:       "fleet-hub",
		JWKSFile:       jwksB,
		PolicyRevision: 5,
		Clock:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("authB: %v", err)
	}

	// Give authA a non-zero local removedEpochs["kid-1"] by removing and re-adding kid-1.
	writeJWKS(jwksA, []struct {
		kid string
		pub ed25519.PublicKey
	}{k2})
	if err := authA.Reload(); err != nil {
		t.Fatalf("reload remove: %v", err)
	}
	writeJWKS(jwksA, []struct {
		kid string
		pub ed25519.PublicKey
	}{k1})
	if err := authA.Reload(); err != nil {
		t.Fatalf("reload re-add: %v", err)
	}
	// Now switch authA to shared PolicyRevision=5 via SetPolicyRevision.
	authA.SetPolicyRevision(5)

	// Mint a valid EdDSA JWT signed by kid-1 and authenticate against both replicas.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"kid-1","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://idp.example.com","sub":"alice","aud":"fleet-hub","jti":"jti-1","role":"fleet_admin","scopes":["fleet:read"],"iat":1798459200,"exp":1798462800}`))
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv1, []byte(hdr+"."+pay)))
	tok := hdr + "." + pay + "." + sig

	pA, okA := authA.Authenticate(tok)
	pB, okB := authB.Authenticate(tok)
	if !okA || !okB {
		t.Fatalf("expected both replicas to authenticate token: okA=%v okB=%v", okA, okB)
	}
	if pA.CredentialGeneration != pB.CredentialGeneration {
		t.Fatalf("OIDC CredentialGeneration drifted across replicas under shared policy_revision=5: A=%d B=%d", pA.CredentialGeneration, pB.CredentialGeneration)
	}
}
