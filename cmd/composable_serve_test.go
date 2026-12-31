package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/k8sruntime"
	"github.com/shell-echo/sandbox/internal/composable/pgstore"
	"github.com/shell-echo/sandbox/internal/multitenant"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

func TestComposableServeCmdRegistered(t *testing.T) {
	var foundComposable, foundServe bool
	for _, c := range rootCmd.Commands() {
		if c.Name() == "composable" {
			foundComposable = true
			for _, sub := range c.Commands() {
				if sub.Name() == "serve" {
					foundServe = true
				}
			}
		}
	}
	if !foundComposable || !foundServe {
		t.Fatalf("expected `sandbox composable serve` registered on rootCmd (composable=%v serve=%v)", foundComposable, foundServe)
	}
}

func TestValidateComposableServeStartupFailClosed(t *testing.T) {
	validHA := &config.ComposableHAConfig{
		Enabled:   true,
		ReplicaID: "ha-1",
		API: config.ComposableHAAPIConfig{
			Host:                "127.0.0.1",
			Port:                8445,
			AuthCredentialsFile: "/run/sandbox/ha/auth.json",
		},
		Postgres: config.ComposableHAPostgresConfig{
			DSNFile:                 "/run/sandbox/ha/pg.dsn",
			MaxConnections:          16,
			MinConnections:          1,
			StartupTimeoutSeconds:   15,
			OperationTimeoutSeconds: 5,
		},
		SupervisorTLS: config.ComposableHASupervisorTLSConf{
			CAFile:         "/run/sandbox/ha/sup-ca.crt",
			ClientCertFile: "/run/sandbox/ha/sup-client.crt",
			ClientKeyFile:  "/run/sandbox/ha/sup-client.key",
			SecretName:     "sbx-sup-tls",
		},
		DefaultNetworkPolicyRef: "airgapped",
		RuntimeBinaryPath:       "/usr/local/bin/sandbox-pod-runtime",
	}
	validK8s := &config.RuntimeConfig{
		Driver: config.RuntimeKubernetesDriver,
		Kubernetes: config.RuntimeKubernetesConfig{
			VerifyRuntimeClasses: true,
		},
	}

	if err := validateComposableServeStartup(validHA, validK8s); err != nil {
		t.Fatalf("valid composable serve startup rejected: %v", err)
	}
	if err := validateComposableServeStartup(&config.ComposableHAConfig{Enabled: false}, validK8s); err == nil {
		t.Fatal("expected disabled composable_ha to fail")
	}
	if err := validateComposableServeStartup(validHA, &config.RuntimeConfig{Driver: config.RuntimeDockerDriver}); err == nil {
		t.Fatal("expected non-kubernetes runtime to fail")
	}
	noVerify := *validK8s
	noVerify.Kubernetes.VerifyRuntimeClasses = false
	if err := validateComposableServeStartup(validHA, &noVerify); err == nil {
		t.Fatal("expected verify_runtime_classes=false to fail")
	}
}

func TestComposableHAHTTPServerExposesComposableAndMetricsWithoutInstances(t *testing.T) {
	ctx := context.Background()
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding: {Enabled: func() *bool { v := true; return &v }()},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	pg, err := pgstore.NewWithBackend(pgstore.NewMemoryBackend(), pgstore.Config{ReplicaID: "ha-http-1"})
	if err != nil {
		t.Fatalf("pgstore: %v", err)
	}
	defer pg.Close()

	k8sDrv, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:           "sandbox-prod",
		ControllerID:        "ctrl-ha",
		Client:              noopK8sPodClient{},
		RuntimeCapabilities: multitenant.RuntimeCapabilities{K8sRuntimeClasses: []string{"gvisor"}},
	})
	if err != nil {
		t.Fatalf("k8sdriver: %v", err)
	}
	k8sRT, err := k8sruntime.New(k8sruntime.Config{
		Driver:  k8sDrv,
		Secrets: noopSecretProv{},
	})
	if err != nil {
		t.Fatalf("k8sruntime: %v", err)
	}
	runtimeMetrics := telemetry.NewRuntimeMetricsRecorder()
	runtimeMetrics.SetRuntimeInfo("kubernetes", "hardened")
	runtimeMetrics.SetRuntimeHealthy("kubernetes", true)

	haRT, err := NewProductionHAComposableRuntime(ctx, ProductionHAComposableConfig{
		Registry:         reg,
		PGStore:          pg,
		K8sRuntime:       k8sRT,
		IsolationProfile: multitenant.IsolationHardened,
		RuntimeMetrics:   runtimeMetrics,
	})
	if err != nil {
		t.Fatalf("NewProductionHAComposableRuntime: %v", err)
	}
	defer haRT.Close()

	authPath := writeTestAuthFile(t)
	localAuth, err := middleware.LoadLocalAuthenticator(authPath)
	if err != nil {
		t.Fatalf("LoadLocalAuthenticator: %v", err)
	}
	srv, err := newComposableHAHTTPServer(
		false,
		config.ComposableHAAPIConfig{Host: "127.0.0.1", Port: 18445},
		nil,
		localAuth,
		&router.ComposableDeps{Manager: haRT.Manager},
		runtimeMetrics,
	)
	if err != nil {
		t.Fatalf("newComposableHAHTTPServer: %v", err)
	}

	// 1. /health returns 200 without auth.
	rec := httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health = %d, want 200", rec.Code)
	}

	// 2. /composable/capabilities requires auth and returns 200 with bearer token.
	rec = httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/composable/capabilities", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /composable/capabilities = %d, want 401", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/composable/capabilities", nil)
	req.Header.Set("Authorization", "Bearer test-bearer-token")
	rec = httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated GET /composable/capabilities = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// 3. /instances MUST NOT be mounted on HA Composable server (returns 404).
	req = httptest.NewRequest(http.MethodGet, "/instances", nil)
	req.Header.Set("Authorization", "Bearer test-bearer-token")
	rec = httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /instances on HA Composable server = %d, want 404", rec.Code)
	}

	// 4. /metrics exposes sandbox_runtime_info{runtime_kind="kubernetes",isolation_profile="hardened"}.
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer test-bearer-token")
	rec = httptest.NewRecorder()
	srv.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `sandbox_runtime_info{runtime_kind="kubernetes",isolation_profile="hardened"} 1`) {
		t.Fatalf("GET /metrics missing kubernetes runtime info:\n%s", rec.Body.String())
	}
}
