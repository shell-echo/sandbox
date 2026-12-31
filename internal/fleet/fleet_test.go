package fleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestAdminAuthenticatorValidationAndReload(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "fleet-admins.json")
	tok1 := "fleet-secret-token-alpha-1234567890"
	tok2 := "fleet-secret-token-beta-0987654321"

	doc := fmt.Sprintf(`{
		"version": 1,
		"admins": [
			{"subject": "ops-alice", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read"]}
		]
	}`, sha256Hex(tok1))
	if err := os.WriteFile(credPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	auth, err := LoadAdminAuthenticator(credPath)
	if err != nil {
		t.Fatalf("LoadAdminAuthenticator: %v", err)
	}
	p, ok := auth.Authenticate(tok1)
	if !ok || p.Subject != "ops-alice" || p.Role != RoleFleetAdmin || !p.HasScope(ScopeFleetRead) {
		t.Fatalf("unexpected principal: %+v, ok=%v", p, ok)
	}
	if _, ok := auth.Authenticate("wrong-token"); ok {
		t.Fatal("wrong token must fail closed")
	}
	var nilAuth *AdminAuthenticator
	if _, ok := nilAuth.Authenticate(tok1); ok {
		t.Fatal("nil authenticator must fail closed")
	}
	if !auth.HasActiveTokenHash(p.TokenHash) {
		t.Fatal("expected active token hash before reload")
	}

	// Reload rotating tok1 -> tok2 must immediately invalidate tok1's session
	// and re-adding tok1 later must assign a new generation (no session resurrection).
	origGen := p.CredentialGeneration
	if _, ok := auth.ValidateSessionPrincipal(p.TokenHash, p.Subject, origGen); !ok {
		t.Fatal("expected ValidateSessionPrincipal to succeed before reload")
	}
	doc2 := fmt.Sprintf(`{
		"version": 1,
		"admins": [
			{"subject": "ops-bob", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read"]}
		]
	}`, sha256Hex(tok2))
	if err := os.WriteFile(credPath, []byte(doc2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if auth.HasActiveTokenHash(p.TokenHash) {
		t.Fatal("old token hash must be invalidated after reload")
	}
	if _, ok := auth.Authenticate(tok2); !ok {
		t.Fatal("new token must authenticate after reload")
	}
	// Re-add tok1 under the same subject: old session generation MUST stay rejected!
	if err := os.WriteFile(credPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatalf("Reload re-add: %v", err)
	}
	if _, ok := auth.ValidateSessionPrincipal(p.TokenHash, p.Subject, origGen); ok {
		t.Fatal("removed-then-readded token must NOT resurrect old session generation")
	}
	pReadded, ok := auth.Authenticate(tok1)
	if !ok || pReadded.CredentialGeneration == origGen {
		t.Fatalf("expected fresh generation on re-added token, got old=%d new=%d", origGen, pReadded.CredentialGeneration)
	}
	// Reassigning tok1 to a different subject must also reject prior session.
	docReassign := fmt.Sprintf(`{
		"version": 1,
		"admins": [
			{"subject": "ops-charlie", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read"]}
		]
	}`, sha256Hex(tok1))
	if err := os.WriteFile(credPath, []byte(docReassign), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatalf("Reload reassign: %v", err)
	}
	if _, ok := auth.ValidateSessionPrincipal(pReadded.TokenHash, pReadded.Subject, pReadded.CredentialGeneration); ok {
		t.Fatal("subject reassignment must invalidate previous session")
	}

	// World-readable file must be rejected fail-closed.
	badPerm := filepath.Join(dir, "bad-perm.json")
	if err := os.WriteFile(badPerm, []byte(doc2), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAdminAuthenticator(badPerm); err == nil {
		t.Fatal("expected mode-0644 credentials file to be rejected")
	}

	// Distinct credentials file check must catch hardlinks and symlinks.
	hardlink := filepath.Join(dir, "local-auth-hardlink.json")
	if err := os.Link(credPath, hardlink); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if err := CheckDistinctCredentialsFile(credPath, hardlink); err == nil {
		t.Fatal("expected hardlinked local/fleet credentials files to be rejected")
	}
	symlink := filepath.Join(dir, "local-auth-symlink.json")
	if err := os.Symlink(credPath, symlink); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}
	if err := CheckDistinctCredentialsFile(credPath, symlink); err == nil {
		t.Fatal("expected symlinked local/fleet credentials files to be rejected")
	}
}

func TestParseAdminAuthenticatorRejectsBadSchemas(t *testing.T) {
	validHash := sha256Hex("valid-token-value")
	cases := []string{
		`{}`,
		`{"version":2,"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["fleet:read"]}]}`,
		`{"version":1,"admins":[]}`,
		`{"version":1,"admins":[{"subject":"a","role":"tenant_user","token_sha256":"` + validHash + `","scopes":["fleet:read"]}]}`,
		`{"version":1,"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":[]}]}`,
		`{"version":1,"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["composable:rw"]}]}`,
		`{"version":1,"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["fleet:read"],"extra":1}]}`,
		`{"version":1,"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["fleet:read"]}]} trailing`,
		// M2: Duplicate keys and case-folded variants must be rejected fail-closed.
		`{"version":1,"admins":[{"subject":"a","role":"tenant_user","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["fleet:read"]}]}`,
		`{"version":1,"admins":[{"subject":"a","Role":"fleet_admin","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["fleet:read"]}]}`,
		`{"version":1,"admins":[],"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["fleet:read"]}]}`,
	}
	for i, raw := range cases {
		if _, err := ParseAdminAuthenticator([]byte(raw)); err == nil {
			t.Errorf("case %d: expected parse error for %s", i, raw)
		}
	}

	// L3: Sentinel values pasted into wrong fields must NEVER echo in parse errors.
	sentinel := "SUPER_SECRET_RAW_ADMIN_TOKEN_SENTINEL_999"
	for _, raw := range []string{
		`{"version":1,"admins":[{"subject":"a","role":"` + sentinel + `","token_sha256":"` + validHash + `","scopes":["fleet:read"]}]}`,
		`{"version":1,"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["` + sentinel + `"]}]}`,
		`{"version":1,"admins":[{"subject":"a","role":"fleet_admin","token_sha256":"` + validHash + `","scopes":["fleet:read"],"` + sentinel + `":1}]}`,
	} {
		_, err := ParseAdminAuthenticator([]byte(raw))
		if err == nil {
			t.Fatalf("expected parse error for %s", raw)
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Fatalf("credential parse error leaked untrusted value: %v", err)
		}
	}
}

func TestRedactorCrossTenantNonCollision(t *testing.T) {
	r, err := NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	refA := r.WorkspaceRef("tenant-a", "ws-shared-name")
	refB := r.WorkspaceRef("tenant-b", "ws-shared-name")
	if refA == refB {
		t.Fatalf("cross-tenant workspace refs collided: %s", refA)
	}
	if !IsValidWorkspaceRef(refA) || !IsValidWorkspaceRef(refB) {
		t.Fatalf("invalid workspace ref format: %s / %s", refA, refB)
	}
}

type fakeSource struct {
	name    string
	mu      sync.Mutex
	snap    SourceSnapshot
	err     error
	panicOn bool
	fetches atomic.Int64
}

func (f *fakeSource) Descriptor() SourceDescriptor { return SourceDescriptor{Name: f.name} }

func (f *fakeSource) Fetch(ctx context.Context) (SourceSnapshot, error) {
	f.fetches.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panicOn {
		panic("simulated source panic")
	}
	if f.err != nil {
		return SourceSnapshot{}, f.err
	}
	return f.snap, nil
}

func TestProjectionFreshnessCompletenessPaginationAndMetrics(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	key := bytes.Repeat([]byte{0x42}, 32)
	redactor, err := NewRedactorWithKey(key)
	if err != nil {
		t.Fatal(err)
	}

	src1 := &fakeSource{
		name: "solo_primary",
		snap: SourceSnapshot{
			ObservedAt: now,
			Workspaces: []RawWorkspace{
				{
					WorkspaceID:      "ws-ready-1",
					TenantID:         "tenant-alpha",
					Generation:       2,
					State:            "ready",
					IsolationProfile: IsolationStandard,
					NetworkPolicyRef: "public-web",
					CreatedAt:        now.Add(-10 * time.Minute),
					UpdatedAt:        now.Add(-2 * time.Minute),
					Slots: []RawSlot{
						{
							SlotID:           "slot-docker-1234567890abcdef",
							CapabilityID:     "coding",
							SlotGeneration:   1,
							AccessMode:       "control",
							State:            "ready",
							MemoryLimitBytes: 512 << 20,
							LastActivity:     now.Add(-90 * time.Second),
						},
						{
							SlotID:           "slot-custom-999",
							CapabilityID:     "my-custom-plugin",
							SlotGeneration:   1,
							AccessMode:       "view",
							State:            "ready",
							MemoryLimitBytes: 256 << 20,
							LastActivity:     now.Add(-30 * time.Second),
						},
					},
				},
				{
					WorkspaceID:      "ws-failed-1",
					TenantID:         "tenant-beta",
					Generation:       1,
					State:            "failed",
					IsolationProfile: IsolationHardened,
					CreatedAt:        now.Add(-5 * time.Minute),
					Slots: []RawSlot{
						{
							SlotID:        "slot-bad-container",
							CapabilityID:  "browser",
							State:         "failed",
							LastErrorCode: "docker daemon error /var/run/docker.sock container 99aabbccdd",
						},
					},
				},
				{
					WorkspaceID:      "ws-ready-2",
					TenantID:         "tenant-alpha",
					Generation:       1,
					State:            "ready",
					IsolationProfile: IsolationMicroVM,
					CreatedAt:        now.Add(-3 * time.Minute),
				},
			},
			WarmPool: WarmPoolSnapshot{
				Available:      true,
				ReadyByProfile: map[string]int{"coding": 2},
				ClaimHits:      5,
			},
		},
	}
	src2 := &fakeSource{
		name: "secondary_source",
		snap: SourceSnapshot{ObservedAt: now},
	}

	metrics := NewMetrics()
	proj, err := NewProjection(ProjectionConfig{
		SyncInterval:   5 * time.Second,
		MinSyncGap:     50 * time.Millisecond,
		StaleAfter:     15 * time.Second,
		MaxWorkspaces:  10,
		MaxQuarantined: 10,
		MaxEventQueue:  4,
		Clock:          clock,
	}, []InventorySource{src1, src2}, redactor, metrics)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}

	// Before first sync: stale + partial.
	ov0 := proj.Overview()
	if ov0.Projection.Freshness != FreshnessStale || ov0.Projection.Completeness != CompletenessPartial {
		t.Fatalf("pre-sync projection must be stale+partial, got %+v", ov0.Projection)
	}

	proj.SyncOnce(context.Background())
	ov1 := proj.Overview()
	if ov1.Projection.Freshness != FreshnessFresh || ov1.Projection.Completeness != CompletenessComplete {
		t.Fatalf("expected fresh+complete after sync, got %+v", ov1.Projection)
	}
	if ov1.WorkspacesTotal != 3 || ov1.AnomalyWorkspaces != 1 || ov1.WarmPool.TotalReady != 2 {
		t.Fatalf("unexpected overview counts: %+v", ov1)
	}

	// Multi-key pagination across state ranks (failed rank=1 comes before ready rank=4).
	page1, err := proj.ListWorkspaces(WorkspaceFilter{Limit: 1})
	if err != nil || len(page1.Items) != 1 || page1.Items[0].State != WorkspaceFailed || page1.NextCursor == "" {
		t.Fatalf("unexpected page1: %+v, err=%v", page1, err)
	}
	page2, err := proj.ListWorkspaces(WorkspaceFilter{Limit: 1, Cursor: page1.NextCursor})
	if err != nil || len(page2.Items) != 1 || page2.Items[0].State != WorkspaceReady || page2.NextCursor == "" {
		t.Fatalf("unexpected page2: %+v, err=%v", page2, err)
	}
	page3, err := proj.ListWorkspaces(WorkspaceFilter{Limit: 1, Cursor: page2.NextCursor})
	if err != nil || len(page3.Items) != 1 || page3.NextCursor != "" {
		t.Fatalf("unexpected page3: %+v, err=%v", page3, err)
	}
	if page1.Items[0].ResourceRef == page2.Items[0].ResourceRef || page2.Items[0].ResourceRef == page3.Items[0].ResourceRef {
		t.Fatal("pagination returned duplicate workspaces")
	}

	// Filter mismatch on cursor must fail with ErrInvalidCursor.
	if _, err := proj.ListWorkspaces(WorkspaceFilter{State: WorkspaceReady, Limit: 1, Cursor: page1.NextCursor}); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor for filter mismatch, got %v", err)
	}

	// Detail lookup & sanitization check (raw daemon error must NOT appear!).
	failedDetail, err := proj.GetWorkspace(page1.Items[0].ResourceRef)
	if err != nil {
		t.Fatalf("GetWorkspace: %v", err)
	}
	rawJSON, _ := json.Marshal(failedDetail)
	for _, forbidden := range []string{"ws-failed-1", "tenant-beta", "slot-bad-container", "/var/run/docker.sock", "99aabbccdd"} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("detail JSON leaked forbidden string %q: %s", forbidden, string(rawJSON))
		}
	}
	if failedDetail.Workspace.Slots[0].ErrorCategory != ErrorRuntime {
		t.Fatalf("expected normalized error_category=runtime_error, got %q", failedDetail.Workspace.Slots[0].ErrorCategory)
	}

	// Tier 3 Prometheus metrics must NEVER contain tenant/workspace/slot IDs or custom plugin names.
	var promBuf bytes.Buffer
	if err := metrics.WritePrometheus(&promBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	prom := promBuf.String()
	for _, forbidden := range []string{"tenant-alpha", "tenant-beta", "ws-ready-1", "slot-docker", "my-custom-plugin"} {
		if strings.Contains(prom, forbidden) {
			t.Fatalf("Prometheus output leaked high-cardinality value %q:\n%s", forbidden, prom)
		}
	}
	if !strings.Contains(prom, `capability_kind="custom"`) {
		t.Fatalf("expected custom plugin to collapse to capability_kind=custom:\n%s", prom)
	}

	// Staleness transition when clock advances past StaleAfter — both API and
	// Tier 3 Prometheus freshness gauge must reflect stale dynamically (L5).
	advance(20 * time.Second)
	ovStale := proj.Overview()
	if ovStale.Projection.Freshness != FreshnessStale {
		t.Fatalf("expected stale after StaleAfter elapsed, got %q", ovStale.Projection.Freshness)
	}
	promBuf.Reset()
	if err := metrics.WritePrometheus(&promBuf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(promBuf.String(), `sandbox_fleet_projection_fresh{freshness="stale"} 0`) {
		t.Fatalf("expected dynamic Prometheus stale freshness, got:\n%s", promBuf.String())
	}

	// Partial source failure & panic recovery: retains last-known inventory (M8)
	// while marking freshness=stale and completeness=partial.
	src2.mu.Lock()
	src2.panicOn = true
	src2.mu.Unlock()
	src1.mu.Lock()
	src1.snap.ObservedAt = clock()
	src1.mu.Unlock()
	proj.SyncOnce(context.Background())
	ovPartial := proj.Overview()
	if ovPartial.Projection.Completeness != CompletenessPartial || ovPartial.Projection.Freshness != FreshnessStale {
		t.Fatalf("expected stale+partial when one source fails/panics, got %+v", ovPartial.Projection)
	}
	if ovPartial.Projection.Coverage.ExpectedSources != 2 || ovPartial.Projection.Coverage.AvailableSources != 1 {
		t.Fatalf("unexpected coverage: %+v", ovPartial.Projection.Coverage)
	}
	if ovPartial.WorkspacesTotal != 3 {
		t.Fatalf("transient failure must retain last-known workspaces instead of wiping to 0, got %d", ovPartial.WorkspacesTotal)
	}

	// Tombstone on deleted workspace + queue overflow non-blocking drop.
	src2.mu.Lock()
	src2.panicOn = false
	src2.snap.ObservedAt = clock()
	src2.mu.Unlock()
	src1.mu.Lock()
	src1.snap.Workspaces = src1.snap.Workspaces[1:] // remove ws-ready-1
	src1.mu.Unlock()
	for i := 0; i < 20; i++ {
		proj.NotifyChange("solo_primary") // queue size 4 -> drops without blocking
	}
	proj.SyncOnce(context.Background())
	removedRef := redactor.WorkspaceRef("tenant-alpha", "ws-ready-1")
	if _, err := proj.GetWorkspace(removedRef); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for tombstoned workspace, got %v", err)
	}
}

func TestProjectionTruncatesDeterministicallyKeepingAnomaliesFirst(t *testing.T) {
	now := time.Now().UTC()
	src := &fakeSource{
		name: "solo",
		snap: SourceSnapshot{
			ObservedAt: now,
			Workspaces: []RawWorkspace{
				{WorkspaceID: "ws-1", TenantID: "t1", Generation: 1, State: "ready"},
				{WorkspaceID: "ws-2", TenantID: "t1", Generation: 1, State: "ready"},
				{WorkspaceID: "ws-3", TenantID: "t1", Generation: 1, State: "outcome_unknown"},
				{WorkspaceID: "ws-4", TenantID: "t1", Generation: 1, State: "failed"},
			},
		},
	}
	proj, err := NewProjection(ProjectionConfig{MaxWorkspaces: 2}, []InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())
	list, err := proj.ListWorkspaces(WorkspaceFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !list.Projection.Truncated || list.Projection.Completeness != CompletenessPartial {
		t.Fatalf("expected truncated+partial when exceeding MaxWorkspaces, got %+v", list.Projection)
	}
	if len(list.Items) != 2 || list.Items[0].State != WorkspaceOutcomeUnknown || list.Items[1].State != WorkspaceFailed {
		t.Fatalf("truncation must keep anomaly states first, got %+v", list.Items)
	}
	// Empty slices must serialize as JSON [] rather than null.
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), `"capabilities":null`) {
		t.Fatalf("expected empty capabilities array [], got %s", string(raw))
	}
}

func TestProjectionStaleSourceNotMaskedByFreshSource(t *testing.T) {
	now := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	freshSrc := &fakeSource{
		name: "fresh_source",
		snap: SourceSnapshot{ObservedAt: now},
	}
	laggingSrc := &fakeSource{
		name: "lagging_source",
		snap: SourceSnapshot{ObservedAt: now.Add(-5 * time.Minute)},
	}
	proj, err := NewProjection(ProjectionConfig{
		StaleAfter: 15 * time.Second,
		Clock:      func() time.Time { return now },
	}, []InventorySource{freshSrc, laggingSrc}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())
	ov := proj.Overview()
	if ov.Projection.Freshness != FreshnessStale {
		t.Fatalf("expected stale projection when one source lags by 5m, got %q", ov.Projection.Freshness)
	}
}

func TestProjectionQuarantineTruncationPreservesWorkspaceCorrelation(t *testing.T) {
	now := time.Now().UTC()
	src := &fakeSource{
		name: "solo",
		snap: SourceSnapshot{
			ObservedAt: now,
			Workspaces: []RawWorkspace{
				{WorkspaceID: "ws-a", TenantID: "t1", Generation: 1, State: "ready", WorkspaceKeyHash: "hash-a"},
				{WorkspaceID: "ws-b", TenantID: "t1", Generation: 1, State: "ready", WorkspaceKeyHash: "hash-b"},
			},
			Quarantined: []RawQuarantinedSlot{
				{SlotID: "q-1", Running: true, WorkspaceKeyHash: "hash-a"},
				{SlotID: "q-2", Running: true, WorkspaceKeyHash: "hash-b"},
			},
		},
	}
	// MaxQuarantined = 1 < 2 quarantined records: BOTH retained workspaces MUST
	// still be accurately flagged Quarantined=true / HealthStatus=quarantined (M5).
	proj, err := NewProjection(ProjectionConfig{
		MaxWorkspaces:  10,
		MaxQuarantined: 1,
	}, []InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())
	qTrue := true
	list, err := proj.ListWorkspaces(WorkspaceFilter{Quarantined: &qTrue, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("expected both quarantined workspaces to remain correlated under MaxQuarantined=1, got %d", len(list.Items))
	}
	for _, ws := range list.Items {
		if !ws.Quarantined || ws.HealthStatus != HealthQuarantined || !ws.Anomaly {
			t.Fatalf("workspace %s falsely marked non-quarantined: %+v", ws.ResourceRef, ws)
		}
	}
}

func TestProjectionCursorRejectsMissingRankField(t *testing.T) {
	src := &fakeSource{
		name: "solo",
		snap: SourceSnapshot{
			ObservedAt: time.Now().UTC(),
			Workspaces: []RawWorkspace{{WorkspaceID: "ws-1", TenantID: "t1", Generation: 1, State: "ready"}},
		},
	}
	proj, err := NewProjection(ProjectionConfig{}, []InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())
	// Cursor JSON omitting "r" must be rejected as ErrInvalidCursor (L4).
	fDigest := filterDigest(WorkspaceFilter{Limit: 10})
	ref := proj.redactor.WorkspaceRef("t1", "ws-1")
	raw := fmt.Sprintf(`{"id":%q,"f":%q}`, ref, fDigest)
	badCursor := base64.RawURLEncoding.EncodeToString([]byte(raw))
	if _, err := proj.ListWorkspaces(WorkspaceFilter{Limit: 10, Cursor: badCursor}); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor for cursor missing r field, got %v", err)
	}

	// L3: Non-canonical cursor (extra whitespace, duplicate key, or padded base64)
	// must be rejected as ErrInvalidCursor.
	for _, nonCanonical := range []string{
		base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{ "r": 4, "id": %q, "f": %q }`, ref, fDigest))),
		base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"r":4,"r":4,"id":%q,"f":%q}`, ref, fDigest))),
		base64.URLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"r":4,"id":%q,"f":%q}`, ref, fDigest))),
	} {
		if _, err := proj.ListWorkspaces(WorkspaceFilter{Limit: 10, Cursor: nonCanonical}); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("expected ErrInvalidCursor for non-canonical cursor %q, got %v", nonCanonical, err)
		}
	}
}

func TestStrictCanonicalNormalizationAndIdempotentProjectionClose(t *testing.T) {
	// L4: Non-canonical capability and egress inputs must not be silently mutated.
	if got := NormalizeCapabilityType("Coding "); got != "unknown" {
		t.Fatalf("NormalizeCapabilityType(%q) = %q, want unknown", "Coding ", got)
	}
	if got := NormalizeCapabilityType("coding"); got != "coding" {
		t.Fatalf("NormalizeCapabilityType(%q) = %q, want coding", "coding", got)
	}
	if got := NormalizeEgressPolicyAlias("Public-Web"); got != "restricted" {
		t.Fatalf("NormalizeEgressPolicyAlias(%q) = %q, want restricted", "Public-Web", got)
	}
	if got := NormalizeEgressPolicyAlias("public-web"); got != "public-web" {
		t.Fatalf("NormalizeEgressPolicyAlias(%q) = %q, want public-web", "public-web", got)
	}

	// M3: Repeated Close() after Start() must be idempotent and never block.
	src := &fakeSource{name: "solo", snap: SourceSnapshot{ObservedAt: time.Now().UTC()}}
	proj, err := NewProjection(ProjectionConfig{
		SyncInterval: 5 * time.Second,
		CloseTimeout: time.Second,
	}, []InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proj.Start(ctx)
	proj.Close()
	proj.Close()
}

func TestAdminAuthenticatorReloadBumpsGenerationOnScopeChange(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "fleet-admins.json")
	tok := "fleet-scope-change-token-1234567890"
	hash := sha256Hex(tok)

	doc1 := fmt.Sprintf(`{"version":1,"admins":[{"subject":"ops-a","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read","fleet:ops"]}]}`, hash)
	if err := os.WriteFile(credPath, []byte(doc1), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := LoadAdminAuthenticator(credPath)
	if err != nil {
		t.Fatal(err)
	}
	p1, ok := auth.Authenticate(tok)
	if !ok {
		t.Fatal("expected initial auth to succeed")
	}

	// Same token, same subject, narrowed scopes: generation MUST bump so old sessions invalidate (M7)!
	doc2 := fmt.Sprintf(`{"version":1,"admins":[{"subject":"ops-a","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read"]}]}`, hash)
	if err := os.WriteFile(credPath, []byte(doc2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, ok := auth.ValidateSessionPrincipal(p1.TokenHash, p1.Subject, p1.CredentialGeneration); ok {
		t.Fatal("scope change on Reload must bump CredentialGeneration and invalidate prior session")
	}
	p2, ok := auth.Authenticate(tok)
	if !ok || p2.CredentialGeneration == p1.CredentialGeneration || p2.HasScope(ScopeFleetOps) {
		t.Fatalf("unexpected post-reload principal: %+v (old gen=%d)", p2, p1.CredentialGeneration)
	}
}

func TestAuditLedgerRejectsSymlinkAndNon0600AndClosesCleanly(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "audit-link.jsonl")
	if err := os.Symlink(target, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuditLedger(AuditLedgerConfig{FilePath: sym}); err == nil {
		t.Fatal("expected symlink audit_log_file to be rejected (H6)")
	}

	// Non-0600 existing files (both too open 0644 and non-writable 0400) rejected.
	for _, perm := range []os.FileMode{0o644, 0o400} {
		p := filepath.Join(dir, fmt.Sprintf("audit-%o.jsonl", perm))
		if err := os.WriteFile(p, nil, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := NewAuditLedger(AuditLedgerConfig{FilePath: p}); err == nil {
			t.Fatalf("expected mode-%o audit file to be rejected (H6)", perm)
		}
	}

	// Valid new file opens cleanly with mode 0600, records, reports Healthy(), and closes cleanly.
	good := filepath.Join(dir, "good-audit.jsonl")
	l, err := NewAuditLedger(AuditLedgerConfig{MaxEntries: 16, FilePath: good})
	if err != nil {
		t.Fatalf("NewAuditLedger: %v", err)
	}
	if !l.Healthy() {
		t.Fatal("expected Healthy() == true")
	}
	l.Record(AuditEntry{ActorSubject: "ops", Capability: "ops", Action: "workspace.destroy", Reason: "valid audit reason", Outcome: "succeeded"})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fi, err := os.Stat(good)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600 on created audit file, got err=%v mode=%o", err, fi.Mode().Perm())
	}
}

func TestValidateAuditReasonUnicodeAndBidiRejection(t *testing.T) {
	// 8 multibyte Chinese runes MUST pass (L2).
	if got, err := ValidateAuditReason("紧急回收异常工作区"); err != nil || got != "紧急回收异常工作区" {
		t.Fatalf("expected 9 Chinese runes to pass, got %q err=%v", got, err)
	}
	// 7 runes MUST fail even if > 8 UTF-8 bytes!
	if _, err := ValidateAuditReason("紧急回收异常区"); !errors.Is(err, ErrReasonRequired) {
		t.Fatalf("expected 7 Chinese runes to fail ErrReasonRequired, got %v", err)
	}
	// C0/C1/bidi/zero-width control characters MUST fail.
	for _, bad := range []string{
		"incident\nnewline injection",
		"incident\x7fdel char",
		"incident\u202ebidi override",
		"incident\u200bzero width",
	} {
		if _, err := ValidateAuditReason(bad); !errors.Is(err, ErrReasonRequired) {
			t.Errorf("expected control/bidi reason %q to be rejected, got %v", bad, err)
		}
	}
}

func TestMonitoringPlaneSanitizersEnumsAndRedactHelpers(t *testing.T) {
	// Isolation profile fixes across docker, apple_container, and kubernetes.
	if got := NormalizeIsolationProfile("apple_container", ""); got != IsolationMicroVM {
		t.Fatalf("apple_container isolation = %q, want microvm", got)
	}
	if got := NormalizeIsolationProfile("docker", ""); got != IsolationStandard {
		t.Fatalf("docker default isolation = %q, want standard", got)
	}
	if got := NormalizeIsolationProfile("docker", "runsc"); got != IsolationHardened {
		t.Fatalf("docker runsc isolation = %q, want hardened", got)
	}
	if got := NormalizeIsolationProfile("docker", "kata-clh"); got != IsolationMicroVM {
		t.Fatalf("docker kata-clh isolation = %q, want microvm", got)
	}
	if got := NormalizeIsolationProfile("kubernetes", "gvisor"); got != IsolationHardened {
		t.Fatalf("k8s gvisor isolation = %q, want hardened", got)
	}
	if got := NormalizeIsolationProfile("kubernetes", "kata-qemu"); got != IsolationMicroVM {
		t.Fatalf("k8s kata-qemu isolation = %q, want microvm", got)
	}
	if got := NormalizeIsolationProfile("fake", ""); got != IsolationUnknown {
		t.Fatalf("fake isolation = %q, want unknown", got)
	}

	// coding-data must map to coding rather than custom.
	if got := NormalizeCapabilityKind("coding-data"); got != CapKindCoding {
		t.Fatalf("NormalizeCapabilityKind(coding-data) = %q, want coding", got)
	}

	// Strict version & digest scrubbers.
	if got := SanitizeVersion("29.10.1"); got != "29.10.1" {
		t.Fatalf("SanitizeVersion valid = %q", got)
	}
	if got := SanitizeVersion("v1.31.2"); got != "1.31.2" {
		t.Fatalf("SanitizeVersion v-prefix = %q", got)
	}
	for _, badVer := range []string{"29.10.1-ce+ubuntu-host", "1.2.3.4", "linux-6.8.0", ""} {
		if got := SanitizeVersion(badVer); got != "unknown" {
			t.Errorf("SanitizeVersion(%q) = %q, want unknown", badVer, got)
		}
	}
	if got := SanitizeShortDigest("sha256:0123456789abcdef9999"); got != "0123456789ab" {
		t.Fatalf("SanitizeShortDigest valid = %q", got)
	}
	if got := SanitizeShortDigest("ghcr.io/evil/image:latest"); got != "" {
		t.Fatalf("SanitizeShortDigest image ref leaked: %q", got)
	}
	if got := SanitizeEgressBlockReason("policy_denied"); got != "policy_denied" {
		t.Fatalf("SanitizeEgressBlockReason valid = %q", got)
	}
	if got := SanitizeEgressBlockReason("denied 169.254.169.254 internal.corp"); got != "other" {
		t.Fatalf("SanitizeEgressBlockReason raw = %q, want other", got)
	}
	if got := SanitizeFeatureFlag("projected_tmpfs"); got != "projected_tmpfs" {
		t.Fatalf("SanitizeFeatureFlag valid = %q", got)
	}
	if got := SanitizeFeatureFlag("host_root_shell"); got != "" {
		t.Fatalf("SanitizeFeatureFlag unknown = %q, want empty", got)
	}

	// New HMAC redaction helpers & validators.
	r, err := NewRedactorWithKey(bytes.Repeat([]byte{0x7a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	instRef := r.InstanceRef("inst-raw-1")
	instRefScoped := r.InstanceRefScoped("peer-a", "inst-raw-1")
	if !IsValidInstanceRef(instRef) || !IsValidInstanceRef(instRefScoped) || instRef == instRefScoped {
		t.Fatalf("invalid or colliding instance refs: %q vs %q", instRef, instRefScoped)
	}
	jobRef := r.ExecJobRef("ws-1", "job-raw-1")
	jobRefScoped := r.ExecJobRefScoped("peer-a", "ws-1", "job-raw-1")
	if !IsValidExecJobRef(jobRef) || !IsValidExecJobRef(jobRefScoped) || jobRef == jobRefScoped {
		t.Fatalf("invalid or colliding exec job refs: %q vs %q", jobRef, jobRefScoped)
	}
	holder := r.HolderAlias("alice@corp")
	holderScoped := r.HolderAliasScoped("peer-a", "alice@corp")
	if !IsValidHolderAlias(holder) || !IsValidHolderAlias(holderScoped) || holder == holderScoped {
		t.Fatalf("invalid or colliding holder aliases: %q vs %q", holder, holderScoped)
	}
}

func TestProjectionInstancesRuntimesFiltersAndExtendedMetrics(t *testing.T) {
	now := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	exitZero := 0
	fin := now.Add(-5 * time.Second)
	src := &fakeSource{
		name: "solo_primary",
		snap: SourceSnapshot{
			ObservedAt: now,
			Runtime: &RawRuntimeSummary{
				RuntimeKind:      "apple_container",
				IsolationProfile: IsolationMicroVM,
				Healthy:          true,
				Version:          "1.5.2",
				Capabilities:     []string{"file_transfer", "projected_tmpfs", "bogus_flag"},
				ObservedAt:       now,
			},
			Catalog: &RawCatalogSummary{
				Available:    true,
				Revision:     3,
				LastReloadAt: now.Add(-1 * time.Minute),
				BuiltinTotal: 1,
				PluginTotal:  1,
				EnabledTotal: 2,
				Capabilities: []RawCatalogCapability{
					{ID: "coding", Source: "builtin", Version: "1.0.0", Category: "coding", AdapterKind: "exec", Enabled: true, WorkspaceMountMode: "rw", SpecDigestShort: "sha256:abcdef0123456789"},
					{ID: "coding-data", Source: "plugin", Version: "2.1.0", Category: "coding", AdapterKind: "exec", Enabled: true, WorkspaceMountMode: "rw", SpecDigestShort: "sha256:0123456789abcdef"},
				},
			},
			Workspaces: []RawWorkspace{
				{
					WorkspaceID:      "ws-cloud",
					TenantID:         "tenant-1",
					Generation:       1,
					State:            "ready",
					RuntimeKind:      "apple_container",
					IsolationProfile: IsolationMicroVM,
					Storage: &RawStorageSummary{
						Backend:       "s3",
						SyncState:     "hydrated",
						Tier1Tmpfs:    true,
						Tier2Local:    true,
						Tier3Cloud:    true,
						ETagShort:     "sha256:fedcba9876543210",
						SnapshotCount: 2,
						SnapshotBytes: 8192,
					},
					Network: &RawNetworkSummary{
						Mode:              "allowlist",
						PolicyRef:         "dev-web",
						Allowed:           10,
						Denied:            3,
						LastBlockedReason: "policy_denied",
						LastBlockedAt:     now.Add(-10 * time.Second),
					},
					ActiveExecJobs: 1,
					RecentExecJobs: []RawExecJob{
						{JobID: "job-ws-1", SlotID: "slot-1", Capability: "coding-data", State: "exited", ExitCode: &exitZero, OutputBytes: 512, StartedAt: now.Add(-15 * time.Second), FinishedAt: &fin},
					},
					FileSecurity: &FileSecuritySummary{WriteOps: 4, SymlinkBlocked: 2},
					Slots: []RawSlot{
						{
							SlotID:           "slot-1",
							CapabilityID:     "coding-data",
							CapabilitySource: "plugin",
							SlotGeneration:   1,
							AccessMode:       "control",
							State:            "ready",
							ProjectedMount:   &RawProjectedMountSummary{MountMode: "ro", TmpfsBytes: 16 << 20, ReadOnly: true, FileCount: 3},
							Resources:        &RawResourceStats{Available: true, CPUPercent: 22.5, MemoryUsedBytes: 64 << 20, MemoryLimitBytes: 512 << 20, PIDsUsed: 8, PIDsLimit: 256, SampledAt: now},
							ControlLease:     &RawControlLease{Active: true, Holder: "alice@secret.corp", ControlFence: 4, ExpiresAt: now.Add(25 * time.Second)},
						},
					},
				},
			},
			Instances: []RawInstance{
				{InstanceID: "inst-ok-1", RuntimeKind: "apple_container", IsolationProfile: IsolationMicroVM, WorkloadType: "coding-data", State: "running", StorageBackend: "posix", ProjectedMount: &RawProjectedMountSummary{MountMode: "rw", TmpfsBytes: 8 << 20}, ActiveExecJobs: 1, StartedAt: now.Add(-1 * time.Minute)},
				{InstanceID: "inst-bad-1", RuntimeKind: "apple_container", IsolationProfile: IsolationMicroVM, WorkloadType: "shell", State: "failed", StorageBackend: "ephemeral"},
				{InstanceID: "inst-ok-2", RuntimeKind: "docker", IsolationProfile: IsolationStandard, WorkloadType: "coding", State: "running", StorageBackend: "docker_volume"},
			},
			Sessions:     &SessionActivitySummary{ActiveLiveConns: 1, ActiveControlLeases: 1, ActiveGatewayGrants: 1, ActiveRecordings: 1},
			ExecJobs:     &ExecJobsOverview{Active: 2, Exited: 1},
			FileSecurity: &FileSecuritySummary{WriteOps: 4, SymlinkBlocked: 2},
			Snapshots:    &SnapshotOverview{Available: true, TotalCount: 2, TotalArchiveBytes: 8192, EncryptedCount: 1},
		},
	}

	metrics := NewMetrics()
	proj, err := NewProjection(ProjectionConfig{
		StaleAfter:   time.Minute,
		MaxInstances: 2, // force anomaly-first truncation across 3 raw instances
		Clock:        func() time.Time { return now },
	}, []InventorySource{src}, nil, metrics)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())

	// Workspace runtime_kind & storage_backend filters + cursor filter digest.
	wsFiltered, err := proj.ListWorkspaces(WorkspaceFilter{
		RuntimeKind:    RuntimeKindAppleContainer,
		StorageBackend: StorageBackendS3,
		Limit:          10,
	})
	if err != nil || len(wsFiltered.Items) != 1 {
		t.Fatalf("filtered workspaces got %+v err=%v", wsFiltered, err)
	}
	wsNone, err := proj.ListWorkspaces(WorkspaceFilter{StorageBackend: StorageBackendPVC, Limit: 10})
	if err != nil || len(wsNone.Items) != 0 {
		t.Fatalf("expected 0 PVC workspaces, got %+v err=%v", wsNone, err)
	}

	// Instances truncation keeps failed instance first + supports pagination + GetInstance.
	instPage1, err := proj.ListInstances(InstanceFilter{Limit: 1})
	if err != nil || len(instPage1.Items) != 1 || instPage1.Items[0].State != InstanceFailed || instPage1.NextCursor == "" {
		t.Fatalf("unexpected instance page1: %+v err=%v", instPage1, err)
	}
	instPage2, err := proj.ListInstances(InstanceFilter{Limit: 1, Cursor: instPage1.NextCursor})
	if err != nil || len(instPage2.Items) != 1 || instPage2.NextCursor != "" {
		t.Fatalf("unexpected instance page2: %+v err=%v", instPage2, err)
	}
	if _, err := proj.ListInstances(InstanceFilter{State: InstanceRunning, Limit: 1, Cursor: instPage1.NextCursor}); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("expected ErrInvalidCursor on instance filter mismatch, got %v", err)
	}
	instDet, err := proj.GetInstance(instPage1.Items[0].InstanceRef)
	if err != nil || instDet.Instance.InstanceRef != instPage1.Items[0].InstanceRef {
		t.Fatalf("GetInstance failed: %+v err=%v", instDet, err)
	}

	// Runtimes & Catalog endpoint view.
	rtResp := proj.Runtimes()
	if len(rtResp.Runtimes) != 1 || rtResp.Runtimes[0].RuntimeKind != RuntimeKindAppleContainer || len(rtResp.Runtimes[0].Capabilities) != 2 {
		t.Fatalf("unexpected Runtimes(): %+v", rtResp.Runtimes)
	}
	if rtResp.Catalog == nil || rtResp.Catalog.Revision != 3 || len(rtResp.Catalog.Capabilities) != 2 {
		t.Fatalf("unexpected Catalog: %+v", rtResp.Catalog)
	}

	// Verify ControlLease holder was HMAC-redacted and raw subject never appears.
	wsDet, err := proj.GetWorkspace(wsFiltered.Items[0].ResourceRef)
	if err != nil {
		t.Fatal(err)
	}
	if wsDet.Workspace.Slots[0].ControlLease == nil || !IsValidHolderAlias(wsDet.Workspace.Slots[0].ControlLease.HolderAlias) {
		t.Fatalf("expected valid HMAC HolderAlias, got %+v", wsDet.Workspace.Slots[0].ControlLease)
	}
	rawWS, _ := json.Marshal(wsDet)
	if strings.Contains(string(rawWS), "alice@secret.corp") || strings.Contains(string(rawWS), "job-ws-1") {
		t.Fatalf("workspace detail leaked raw holder or job id: %s", string(rawWS))
	}

	// Verify ExportFullAtomicSnapshot returns consistent full snapshot.
	full := proj.ExportFullAtomicSnapshot()
	if len(full.Workspaces) != 1 || len(full.Instances) != 2 || len(full.Runtimes) != 1 || full.Catalog == nil {
		t.Fatalf("unexpected ExportFullAtomicSnapshot: ws=%d inst=%d rt=%d cat=%v", len(full.Workspaces), len(full.Instances), len(full.Runtimes), full.Catalog != nil)
	}

	// Verify extended Prometheus gauges are emitted with strictly closed labels.
	var promBuf bytes.Buffer
	if err := metrics.WritePrometheus(&promBuf); err != nil {
		t.Fatal(err)
	}
	prom := promBuf.String()
	for _, want := range []string{
		`sandbox_fleet_runtimes_healthy{runtime_kind="apple_container"} 1`,
		`sandbox_fleet_instances{runtime_kind="apple_container",state="failed"} 1`,
		`sandbox_fleet_slots_by_source{capability_source="plugin"} 1`,
		`sandbox_fleet_slots_by_runtime{runtime_kind="apple_container",isolation_profile="microvm"} 1`,
		`sandbox_fleet_workspaces_by_storage{storage_backend="s3",sync_state="hydrated"} 1`,
		`sandbox_fleet_projected_mounts{mount_mode="ro"} 1`,
		`sandbox_fleet_active_exec_jobs{surface="composable"} 1`,
		`sandbox_fleet_active_sessions{kind="control_lease"} 1`,
		`sandbox_fleet_security_blocks_observed{kind="symlink_blocked"} 2`,
		`sandbox_fleet_security_blocks_observed{kind="egress_denied"} 3`,
		`sandbox_fleet_snapshots_total 2`,
		`sandbox_fleet_snapshot_bytes_total 8192`,
	} {
		if !strings.Contains(prom, want) {
			t.Errorf("missing expected Prometheus metric %q in:\n%s", want, prom)
		}
	}
	for _, forbidden := range []string{"alice@secret.corp", "inst-ok-1", "ws-cloud", "job-ws-1"} {
		if strings.Contains(prom, forbidden) {
			t.Fatalf("Prometheus output leaked %q:\n%s", forbidden, prom)
		}
	}
}
