//go:build !nofleet

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/option"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

func writeFleetTestCreds(t *testing.T, dir, name, token string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	sum := sha256.Sum256([]byte(token))
	raw := fmt.Sprintf(`{"version":1,"admins":[{"subject":"ops","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read"]}]}`, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeLocalTestCreds(t *testing.T, dir, name, token string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	sum := sha256.Sum256([]byte(token))
	raw := fmt.Sprintf(`{"version":1,"principals":[{"subject":"dev","tenant_id":"t1","token_sha256":%q,"scopes":["composable:read"]}]}`, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFleetDisabledZeroOverheadAndNoAuthRequired(t *testing.T) {
	srv, closeFn, err := newFleetServer(
		context.Background(),
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Host: "127.0.0.1", Port: 8080}},
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.ComposableConfig{Enabled: false},
		nil,
		&config.FleetConfig{Enabled: false},
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("disabled fleet must succeed with zero config: %v", err)
	}
	if srv != nil {
		t.Fatal("disabled fleet must return nil server")
	}
	if err := closeFn(); err != nil {
		t.Fatalf("closeFn: %v", err)
	}
}

func TestFleetPrecheckFailClosedCases(t *testing.T) {
	dir := t.TempDir()
	fleetCreds := writeFleetTestCreds(t, dir, "fleet.json", "fleet-tok-1234567890")
	localCreds := writeLocalTestCreds(t, dir, "local.json", "local-tok-1234567890")
	localSameTok := writeLocalTestCreds(t, dir, "local-same-tok.json", "fleet-tok-1234567890")
	hardlink := filepath.Join(dir, "local-link.json")
	if err := os.Link(fleetCreds, hardlink); err != nil {
		t.Fatal(err)
	}

	validFleet := func() *config.FleetConfig {
		return &config.FleetConfig{
			Enabled:               true,
			Host:                  "127.0.0.1",
			Port:                  8088,
			Auth:                  config.FleetAuthConfig{Mode: config.FleetAuthBearerFile, CredentialsFile: fleetCreds},
			SessionStore:          config.FleetSessionStoreConfig{RedisTLSRequired: true},
			SessionTTLSeconds:     1800,
			IdleTTLSeconds:        900,
			MaxSessions:           64,
			SyncIntervalSeconds:   5,
			MinSyncIntervalMs:     1000,
			StaleAfterSeconds:     15,
			MaxWorkspaces:         512,
			MaxQuarantined:        256,
			MaxEventQueue:         256,
			MaxConcurrentRequests: 32,
		}
	}

	// Production rejects enabled or non-default fleet config.
	if err := validateFleetServePrecheck(
		&config.ApplicationConfig{Mode: config.ApplicationProductionMode},
		&config.ServerConfig{},
		&config.ComposableConfig{},
		nil,
		validFleet(),
	); err == nil || !strings.Contains(err.Error(), "production mode rejects") {
		t.Fatalf("expected production rejection, got %v", err)
	}

	// Solo Fleet supports standalone /instances even when composable.enabled=false
	// as long as server.api_auth.mode="bearer_file" with valid distinct creds.
	if err := validateFleetServePrecheck(
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: localCreds}},
		&config.ComposableConfig{Enabled: false},
		nil,
		validFleet(),
	); err != nil {
		t.Fatalf("expected Solo Fleet standalone /instances precheck to pass, got %v", err)
	}

	// H3: Requires server.api_auth.mode="bearer_file" BEFORE runtime/store mutation.
	if err := validateFleetServePrecheck(
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthNone}},
		&config.ComposableConfig{Enabled: true},
		nil,
		validFleet(),
	); err == nil || !strings.Contains(err.Error(), "server.api_auth.mode") {
		t.Fatalf("expected upfront local bearer_file requirement, got %v", err)
	}

	// Port collision with server.api.port.
	fCollide := validFleet()
	fCollide.Port = 8080
	if err := validateFleetServePrecheck(
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: localCreds}},
		&config.ComposableConfig{Enabled: true},
		nil,
		fCollide,
	); err == nil || !strings.Contains(err.Error(), "server.api.port") {
		t.Fatalf("expected port collision error, got %v", err)
	}

	// Hardlinked credentials file rejected via os.SameFile.
	if err := validateFleetServePrecheck(
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: hardlink}},
		&config.ComposableConfig{Enabled: true},
		nil,
		validFleet(),
	); err == nil || !strings.Contains(err.Error(), "must not alias") {
		t.Fatalf("expected distinct credentials file error, got %v", err)
	}

	// Distinct files sharing the same token_sha256 must be rejected (M1).
	if err := validateFleetServePrecheck(
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: localSameTok}},
		&config.ComposableConfig{Enabled: true},
		nil,
		validFleet(),
	); err == nil || !strings.Contains(err.Error(), "must not share any token_sha256") {
		t.Fatalf("expected overlapping token_sha256 rejection, got %v", err)
	}

	// H6: audit_log_file aliasing fleet or local credentials file (direct or hardlink) MUST be rejected.
	for _, aliasPath := range []string{fleetCreds, localCreds, hardlink} {
		fAlias := validFleet()
		fAlias.AuditLogFile = aliasPath
		if err := validateFleetServePrecheck(
			&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
			&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: localCreds}},
			&config.ComposableConfig{Enabled: true},
			nil,
			fAlias,
		); err == nil || !strings.Contains(err.Error(), "fleet.audit_log_file must not alias") {
			t.Fatalf("expected audit_log_file alias rejection for %s, got %v", aliasPath, err)
		}
	}

	// Happy path assembly wires server with prepared startup and cleans up cleanly.
	reg, err := composable.Compile(composable.CompileInput{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := composable.OpenStore("")
	if err != nil {
		t.Fatal(err)
	}
	alloc, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: newMemoryDirectSlotDriver(),
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithRichAllocator(alloc),
	)
	if err != nil {
		t.Fatal(err)
	}
	localAuth, err := middleware.LoadLocalAuthenticator(localCreds)
	if err != nil {
		t.Fatal(err)
	}
	srv, closeFn, err := newFleetServer(
		context.Background(),
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: localCreds}},
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.ComposableConfig{Enabled: true},
		nil,
		validFleet(),
		&composableAssembly{deps: &router.ComposableDeps{Manager: mgr}, auth: localAuth},
		nil,
	)
	if err != nil {
		t.Fatalf("newFleetServer valid Solo: %v", err)
	}
	defer func() { _ = closeFn() }()
	if srv == nil {
		t.Fatal("expected non-nil Fleet server")
	}

	// H1: Rotating Local API credentials to include an active Fleet admin token
	// digest MUST be rejected pre-commit, preserving the prior Local token!
	collidingRaw := fmt.Sprintf(`{"version":1,"principals":[{"subject":"dev","tenant_id":"t1","token_sha256":%q,"scopes":["composable:read"]}]}`,
		func() string { s := sha256.Sum256([]byte("fleet-tok-1234567890")); return hex.EncodeToString(s[:]) }())
	if err := os.WriteFile(localCreds, []byte(collidingRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := localAuth.Reload(); err == nil || !strings.Contains(err.Error(), "collides with active fleet admin credentials") {
		t.Fatalf("expected Local Auth reload collision rejection, got %v", err)
	}
	if _, ok := localAuth.Authenticate("Bearer local-tok-1234567890"); !ok {
		t.Fatal("failed reload must preserve previous valid Local credentials")
	}
	if _, ok := localAuth.Authenticate("Bearer fleet-tok-1234567890"); ok {
		t.Fatal("rejected colliding token must not become active in Local Auth")
	}

	// Non-colliding Local Auth rotation succeeds normally.
	rotatedLocalRaw := fmt.Sprintf(`{"version":1,"principals":[{"subject":"dev","tenant_id":"t1","token_sha256":%q,"scopes":["composable:read"]}]}`,
		func() string { s := sha256.Sum256([]byte("local-tok-rotated-99999")); return hex.EncodeToString(s[:]) }())
	if err := os.WriteFile(localCreds, []byte(rotatedLocalRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := localAuth.Reload(); err != nil {
		t.Fatalf("expected non-colliding Local Auth reload to succeed, got %v", err)
	}
	if _, ok := localAuth.Authenticate("Bearer local-tok-rotated-99999"); !ok {
		t.Fatal("expected rotated non-colliding Local token to authenticate")
	}

	// Standalone /instances-only Solo Fleet (composable.enabled=false) succeeds when instances service is wired.
	instSvc, err := instance.NewService(memory.NewRepository(), fake.NewDriver())
	if err != nil {
		t.Fatal(err)
	}
	localAuthSolo, err := middleware.LoadLocalAuthenticator(localCreds)
	if err != nil {
		t.Fatal(err)
	}
	soloInstSrv, closeSoloInst, err := newFleetServer(
		context.Background(),
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{API: option.HTTP{Port: 8080}, APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: localCreds}},
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.ComposableConfig{Enabled: false},
		nil,
		validFleet(),
		&composableAssembly{auth: localAuthSolo},
		nil,
		fleetRuntimeDeps{instances: instSvc},
	)
	if err != nil || soloInstSrv == nil {
		t.Fatalf("newFleetServer standalone /instances Solo = (%v, %v)", soloInstSrv, err)
	}
	_ = closeSoloInst()
}
