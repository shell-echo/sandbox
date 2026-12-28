package docker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/shell-echo/sandbox/config"
)

type archFakeEngine struct {
	*fakeEngine
	cachedBeforePull bool
	archBeforePull   string
	archAfterPull    string
	pulled           bool
	inspectCalls     int
}

func (a *archFakeEngine) ensureImage(ctx context.Context, image string, policy PullPolicy) error {
	if policy == PullNever {
		return nil
	}
	if policy == PullIfNotPresent && a.cachedBeforePull {
		return nil
	}
	a.pulled = true
	return a.fakeEngine.ensureImage(ctx, image, policy)
}

func (a *archFakeEngine) imageArchitecture(_ context.Context, _ string) (string, error) {
	a.inspectCalls++
	if a.pulled {
		if a.archAfterPull == "" {
			return "", cerrdefs.ErrNotFound
		}
		return a.archAfterPull, nil
	}
	if !a.cachedBeforePull {
		return "", cerrdefs.ErrNotFound
	}
	return a.archBeforePull, nil
}

func TestDriverImageArchitectureVerificationAcrossAllPullPolicies(t *testing.T) {
	t.Run("PullNever startup mismatch rejected via real New constructor with default architecture", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("API-Version", "1.45")
			w.Header().Set("OSType", "linux")
			switch {
			case r.URL.Path == "/_ping" || strings.HasSuffix(r.URL.Path, "/_ping"):
				w.WriteHeader(http.StatusOK)
			case strings.Contains(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"Id":"sha256:1111","Architecture":"arm64"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		opts := testOptions(t)
		opts.Host = srv.URL
		opts.PullPolicy = PullNever
		// M1: Default empty config architecture resolves to amd64 and is verified automatically by New().
		opts.Architecture = config.EffectiveCodingArchitecture("")
		if _, err := New(context.Background(), opts); !errors.Is(err, ErrInvalidRuntime) {
			t.Fatalf("New(PullNever, default amd64 vs arm64) = %v, want ErrInvalidRuntime", err)
		}
	})

	t.Run("engine without architecture inspector fails closed", func(t *testing.T) {
		backend := newFakeEngine()
		opts := testOptions(t)
		opts.PullPolicy = PullNever
		opts.Architecture = "amd64"
		if _, err := newDriverWithStartupVerify(context.Background(), backend, opts); !errors.Is(err, ErrInvalidDriver) {
			t.Fatalf("expected ErrInvalidDriver when engine lacks imageArchitectureEngine, got %v", err)
		}
	})

	t.Run("PullNever Create rejects wrong architecture before ContainerCreate", func(t *testing.T) {
		backend := &archFakeEngine{fakeEngine: newFakeEngine(), cachedBeforePull: true, archBeforePull: "arm64"}
		opts := testOptions(t)
		opts.PullPolicy = PullNever
		opts.Architecture = "amd64"
		drv, err := newDriver(backend, opts)
		if err != nil {
			t.Fatalf("newDriver: %v", err)
		}
		if err := drv.Create(context.Background(), testSandbox(time.Now().UTC())); !errors.Is(err, ErrInvalidRuntime) {
			t.Fatalf("Create error = %v, want ErrInvalidRuntime", err)
		}
		if backend.createCalls != 0 {
			t.Fatalf("ContainerCreate called %d times on wrong arch", backend.createCalls)
		}
	})

	t.Run("PullIfNotPresent cache-hit mismatch rejected before ContainerCreate", func(t *testing.T) {
		backend := &archFakeEngine{fakeEngine: newFakeEngine(), cachedBeforePull: true, archBeforePull: "arm64"}
		opts := testOptions(t)
		opts.PullPolicy = PullIfNotPresent
		opts.Architecture = "amd64"
		drv, err := newDriver(backend, opts)
		if err != nil {
			t.Fatalf("newDriver: %v", err)
		}
		if err := drv.Create(context.Background(), testSandbox(time.Now().UTC())); !errors.Is(err, ErrInvalidRuntime) {
			t.Fatalf("Create error = %v, want ErrInvalidRuntime", err)
		}
		if backend.pulled || backend.createCalls != 0 {
			t.Fatalf("expected cache-hit rejection without pull or create (pulled=%v createCalls=%d)", backend.pulled, backend.createCalls)
		}
	})

	t.Run("PullIfNotPresent cache-miss post-pull mismatch rejected before ContainerCreate", func(t *testing.T) {
		backend := &archFakeEngine{fakeEngine: newFakeEngine(), cachedBeforePull: false, archAfterPull: "arm64"}
		opts := testOptions(t)
		opts.PullPolicy = PullIfNotPresent
		opts.Architecture = "amd64"
		drv, err := newDriver(backend, opts)
		if err != nil {
			t.Fatalf("newDriver: %v", err)
		}
		if err := drv.Create(context.Background(), testSandbox(time.Now().UTC())); !errors.Is(err, ErrInvalidRuntime) {
			t.Fatalf("Create error = %v, want ErrInvalidRuntime", err)
		}
		if !backend.pulled || backend.createCalls != 0 {
			t.Fatalf("expected post-pull rejection before create (pulled=%v createCalls=%d)", backend.pulled, backend.createCalls)
		}
	})

	t.Run("PullAlways post-pull mismatch rejected before ContainerCreate", func(t *testing.T) {
		backend := &archFakeEngine{fakeEngine: newFakeEngine(), cachedBeforePull: true, archBeforePull: "amd64", archAfterPull: "arm64"}
		opts := testOptions(t)
		opts.PullPolicy = PullAlways
		opts.Architecture = "amd64"
		drv, err := newDriver(backend, opts)
		if err != nil {
			t.Fatalf("newDriver: %v", err)
		}
		if err := drv.Create(context.Background(), testSandbox(time.Now().UTC())); !errors.Is(err, ErrInvalidRuntime) {
			t.Fatalf("Create error = %v, want ErrInvalidRuntime", err)
		}
		if !backend.pulled || backend.createCalls != 0 {
			t.Fatalf("expected PullAlways post-pull rejection before create (pulled=%v createCalls=%d)", backend.pulled, backend.createCalls)
		}
	})

	t.Run("matching arm64 architecture succeeds", func(t *testing.T) {
		backend := &archFakeEngine{fakeEngine: newFakeEngine(), cachedBeforePull: true, archBeforePull: "arm64"}
		opts := testOptions(t)
		opts.PullPolicy = PullNever
		opts.Architecture = "arm64"
		drv, err := newDriver(backend, opts)
		if err != nil {
			t.Fatalf("newDriver: %v", err)
		}
		if err := drv.Create(context.Background(), testSandbox(time.Now().UTC())); err != nil {
			t.Fatalf("Create arm64 matching arch: %v", err)
		}
		if backend.createCalls != 1 || backend.inspectCalls < 1 {
			t.Fatalf("createCalls=%d inspectCalls=%d", backend.createCalls, backend.inspectCalls)
		}
	})

	t.Run("N1_pre_upgrade_legacy_specDigest_container_reentry_compatible_and_still_arch_verified", func(t *testing.T) {
		sb := testSandbox(time.Now().UTC())
		backend := &archFakeEngine{fakeEngine: newFakeEngine(), cachedBeforePull: true, archBeforePull: "amd64"}
		opts := testOptions(t)
		opts.PullPolicy = PullNever
		opts.Architecture = "amd64"
		drv, err := newDriver(backend, opts)
		if err != nil {
			t.Fatalf("newDriver: %v", err)
		}
		legacyDigest, err := drv.legacySpecDigest(sb)
		if err != nil {
			t.Fatal(err)
		}
		currentDigest, err := drv.specDigest(sb)
		if err != nil {
			t.Fatal(err)
		}
		if legacyDigest == currentDigest {
			t.Fatal("expected legacySpecDigest to differ from architecture-aware specDigest")
		}
		// Seed a pre-upgrade container carrying legacySpecDigest (without Architecture).
		backend.containers[containerName(sb.ID)] = containerInfo{
			id:      "legacy-cid-1",
			running: false,
			labels: map[string]string{
				managedLabel: "true", ownerLabel: providerOwner, sandboxLabel: sb.ID,
				namespaceLabel: opts.Namespace, controllerLabel: opts.ControllerID,
				runtimeProfileLabel: CodingShellRuntimeProfile, generationLabel: "1",
				specDigestLabel: legacyDigest,
			},
		}
		// Matching architecture re-entry succeeds by starting existing container without recreating.
		if err := drv.Create(context.Background(), sb); err != nil {
			t.Fatalf("N1: legacy container re-entry with matching arch failed: %v", err)
		}
		if backend.createCalls != 0 {
			t.Fatalf("N1: expected existing legacy container reuse (createCalls=0), got %d", backend.createCalls)
		}
		// Mismatched architecture on existing legacy container MUST still fail closed!
		backend.archBeforePull = "arm64"
		if err := drv.Create(context.Background(), sb); !errors.Is(err, ErrInvalidRuntime) {
			t.Fatalf("N1: legacy container re-entry with mismatched arch = %v, want ErrInvalidRuntime", err)
		}
	})
}
