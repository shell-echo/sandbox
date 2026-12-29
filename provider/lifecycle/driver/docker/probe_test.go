package docker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProbeDaemonAndInspectImageArchitectureUsesExactSDKHost(t *testing.T) {
	// Fake Docker API server 1 (explicitly configured host -> arm64).
	var srv1Hits atomic.Int64
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv1Hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("API-Version", "1.47")
		w.Header().Set("OSType", "linux")
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/version"):
			_, _ = w.Write([]byte(`{"Version":"27.5.1","Os":"linux"}`))
		case strings.Contains(r.URL.Path, "/images/") && strings.Contains(r.URL.Path, "missing"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"No such image"}`))
		case strings.Contains(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			_, _ = w.Write([]byte(`{"Id":"sha256:1111","Architecture":"aarch64"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv1.Close()

	// Fake Docker API server 2 (DOCKER_HOST fallback -> amd64).
	var srv2Hits atomic.Int64
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv2Hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("API-Version", "1.47")
		w.Header().Set("OSType", "linux")
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/version"):
			_, _ = w.Write([]byte(`{"Version":"28.0.0","Os":"linux"}`))
		case strings.Contains(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			_, _ = w.Write([]byte(`{"Id":"sha256:2222","Architecture":"x86_64"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv2.Close()

	// Set DOCKER_HOST to srv2 AND set DOCKER_CONTEXT to a bogus CLI context to prove
	// SDK client construction ignores DOCKER_CONTEXT and honors DOCKER_HOST / explicit host.
	t.Setenv("DOCKER_HOST", srv2.URL)
	t.Setenv("DOCKER_CONTEXT", "nonexistent-cli-context")

	ctx := context.Background()

	// 1. Explicit host overrides DOCKER_HOST (hits srv1).
	probe1, err := ProbeDaemon(ctx, srv1.URL)
	if err != nil {
		t.Fatalf("ProbeDaemon(srv1): %v", err)
	}
	if probe1.ServerVersion != "27.5.1" || probe1.OSType != "linux" || srv1Hits.Load() == 0 {
		t.Fatalf("unexpected probe1: %+v hits=%d", probe1, srv1Hits.Load())
	}
	arch1, err := InspectImageArchitecture(ctx, srv1.URL, "ghcr.io/shell-echo/coding@sha256:"+strings.Repeat("a", 64))
	if err != nil || arch1 != "arm64" {
		t.Fatalf("InspectImageArchitecture(srv1) = (%q, %v), want (arm64, nil)", arch1, err)
	}
	if _, err := InspectImageArchitecture(ctx, srv1.URL, "missing"); !errors.Is(err, ErrImageNotFound) {
		t.Fatalf("expected ErrImageNotFound, got %v", err)
	}

	// 2. Empty host uses DOCKER_HOST (hits srv2, ignores DOCKER_CONTEXT).
	probe2, err := ProbeDaemon(ctx, "")
	if err != nil {
		t.Fatalf("ProbeDaemon(env): %v", err)
	}
	if probe2.ServerVersion != "28.0.0" || srv2Hits.Load() == 0 {
		t.Fatalf("unexpected probe2: %+v hits=%d", probe2, srv2Hits.Load())
	}
	arch2, err := InspectImageArchitecture(ctx, "", "ghcr.io/shell-echo/coding@sha256:"+strings.Repeat("b", 64))
	if err != nil || arch2 != "amd64" {
		t.Fatalf("InspectImageArchitecture(env) = (%q, %v), want (amd64, nil)", arch2, err)
	}

	// 3. Whitespace-only host must NOT be trimmed into an implicit DOCKER_HOST fallback (matches New()).
	if _, err := ProbeDaemon(ctx, "   "); err == nil {
		t.Fatal("expected whitespace-only host to fail rather than falling back to DOCKER_HOST")
	}
	if _, err := InspectImageArchitecture(ctx, "   ", "ghcr.io/shell-echo/coding@sha256:"+strings.Repeat("b", 64)); err == nil {
		t.Fatal("expected whitespace-only host inspect to fail rather than falling back to DOCKER_HOST")
	}

	// 4. M-06: Verify strict Linux OS cross-checking between Ping.OSType and ServerVersion.Os
	//    (BOTH must explicitly confirm linux; single-field omission or mismatch fails closed).
	for _, tc := range []struct {
		name    string
		pingOS  string
		verOS   string
		wantErr bool
	}{
		{"missing both OS fields fails closed", "", "", true},
		{"ping empty + version linux fails closed", "", "linux", true},
		{"ping linux + version empty fails closed", "linux", "", true},
		{"ping empty + version windows fails", "", "windows", true},
		{"ping linux + version windows conflict fails", "linux", "windows", true},
		{"ping windows + version linux conflict fails", "windows", "linux", true},
		{"ping uppercase LINUX fails (matches engine.ping exact check)", "LINUX", "linux", true},
		{"version uppercase LINUX fails", "linux", "LINUX", true},
		{"version whitespace linux fails", "linux", " linux ", true},
		{"both ping and version exact linux succeeds", "linux", "linux", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("API-Version", "1.47")
				if tc.pingOS != "" {
					w.Header().Set("OSType", tc.pingOS)
				}
				switch {
				case strings.HasSuffix(r.URL.Path, "/_ping"):
					_, _ = w.Write([]byte("OK"))
				case strings.HasSuffix(r.URL.Path, "/version"):
					_, _ = w.Write([]byte(`{"Version":"27.5.1","Os":"` + tc.verOS + `"}`))
				default:
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer srv.Close()

			probe, err := ProbeDaemon(ctx, srv.URL)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%s: expected error, got probe=%+v", tc.name, probe)
				}
				return
			}
			if err != nil || probe.OSType != "linux" {
				t.Fatalf("%s: expected OSType=linux nil err, got probe=%+v err=%v", tc.name, probe, err)
			}
		})
	}
}
