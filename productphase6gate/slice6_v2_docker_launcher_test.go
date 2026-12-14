//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

func TestSlice6V2DockerLauncherBuildsAll82PrincipalsAndRunsWaveLifecycleFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test Docker launcher against real frozen ProfileV2")
	}
	profile, err := phase6security.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID := "0123456789abcdef0123456789abcdef"
	workRoot := t.TempDir()
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}

	netName := func(n string) string { return "p6v2-" + runID[:8] + "-" + n }

	// Prepare a fake socket file for one TLS agent to verify socket readiness polling.
	fakeSockDir := filepath.Join(workRoot, "fake-socks")
	if err := os.MkdirAll(fakeSockDir, 0o700); err != nil {
		t.Fatalf("mkdir fake-socks: %v", err)
	}
	fakeSockPath := filepath.Join(fakeSockDir, "tls-agent.sock")
	if err := os.WriteFile(fakeSockPath, nil, 0o600); err != nil {
		t.Fatalf("write fake socket: %v", err)
	}

	var mu sync.Mutex
	var recordedCalls [][]string
	multiNetConnected := 0
	migrationsObserved := 0
	fdEnvelopesVerified := 0
	seqByName := make(map[string]int)

	mockExecStdin := func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(args) != 3 || args[0] != "start" || args[1] != "-i" {
			return nil, fmt.Errorf("unexpected stdin docker args: %v", args)
		}
		rawEnv := stdin
		if len(rawEnv) > 0 && rawEnv[0] != '{' {
			frame, err := phase6fdloader.ReadFrame(bytes.NewReader(rawEnv), phase6fdloader.MaxEnvelopeBytes)
			if err != nil {
				return nil, fmt.Errorf("read framed fd-loader envelope: %w", err)
			}
			rawEnv = frame
		}
		var env phase6fdloader.Envelope
		if err := json.Unmarshal(rawEnv, &env); err != nil {
			return nil, fmt.Errorf("unmarshal fd-loader envelope: %w", err)
		}
		wantProto := phase6fdloader.ProtocolID
		if ctrlProto := phase6fdloader.ControlStartupProtocol(env.Target); ctrlProto != "" {
			wantProto = ctrlProto
		}
		if env.Protocol != wantProto || env.RunID != runID || env.ContainerID != args[2] || len(env.Nonce) != 32 || env.Target == "" {
			return nil, fmt.Errorf("invalid fd-loader envelope: %+v", env)
		}
		fdEnvelopesVerified++
		return []byte(""), nil
	}

	mockExec := func(_ context.Context, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		cp := append([]string(nil), args...)
		recordedCalls = append(recordedCalls, cp)

		if len(args) == 0 {
			return nil, fmt.Errorf("empty docker args")
		}
		switch args[0] {
		case "create":
			// Extract --name and verify no /bin/sh entrypoint.
			var name string
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--name" {
					name = args[i+1]
				}
				if args[i] == "--entrypoint" && strings.Contains(args[i+1], "/sh") {
					return nil, fmt.Errorf("shell entrypoint forbidden: %s", args[i+1])
				}
			}
			seqByName[name]++
			return []byte(fmt.Sprintf("cid-%s-%d\n", name, seqByName[name])), nil
		case "network":
			if len(args) >= 4 && args[1] == "connect" {
				multiNetConnected++
				return []byte(""), nil
			}
			return nil, fmt.Errorf("unexpected network subcommand: %v", args)
		case "start", "stop", "rm":
			return []byte(""), nil
		case "inspect":
			cid := args[1]
			isMig := strings.Contains(cid, "-migration-job-")
			state := slice6V2DockerState{Status: "running", Running: true, ExitCode: 0}
			if isMig {
				migrationsObserved++
				state = slice6V2DockerState{Status: "exited", Running: false, ExitCode: 0}
			}
			payload := []map[string]any{{"Id": cid, "State": state}}
			return json.Marshal(payload)
		default:
			return nil, fmt.Errorf("unexpected docker subcommand: %v", args)
		}
	}

	cfgProvider := func(depName string) (slice6V2PrincipalConfigAttachment, bool, error) {
		att := slice6V2PrincipalConfigAttachment{
			HostConfigPath:      filepath.Join(workRoot, "configs", depName+".json"),
			ContainerConfigPath: "/run/sandbox-runtime/config.json",
			ConfigDigest:        sha256HexPrefixed([]byte("cfg:" + depName)),
		}
		if depName == "product-runtime-tls-agent" {
			att.ReadySocketHostPath = fakeSockPath
		}
		return att, true, nil
	}

	launcher, err := newSlice6V2DockerLauncher(
		profile,
		netName,
		withSlice6V2RunID(runID),
		withSlice6V2DockerExec(mockExec),
		withSlice6V2DockerExecStdin(mockExecStdin),
		withSlice6V2ConfigProvider(cfgProvider),
		withSlice6V2PollTiming(5*time.Millisecond, 2*time.Second),
		withSlice6V2SkipHostMkdir(true),
	)
	if err != nil {
		t.Fatalf("newSlice6V2DockerLauncher: %v", err)
	}

	// Verify buildDockerCreateArgs directly for all 82 principals.
	expectedExtraNets := 0
	for _, p := range profile.Principals {
		spec, err := buildSlice6V2ProductionLaunchSpec(plan, p, runID, netName)
		if err != nil {
			t.Fatalf("buildSlice6V2ProductionLaunchSpec(%s): %v", p.Name, err)
		}
		cfg, _, _ := cfgProvider(p.Name)
		createArgs, extraNets, err := launcher.buildDockerCreateArgs(spec, layout.MountsByPrincipal[p.Name], &cfg, "0123456789abcdef0123456789abcdef")
		if err != nil {
			t.Fatalf("buildDockerCreateArgs(%s): %v", p.Name, err)
		}
		if !slices.Contains(createArgs, "--read-only") || !slices.Contains(createArgs, "--cap-drop") {
			t.Fatalf("principal %s missing hardened flags: %v", p.Name, createArgs)
		}
		if spec.UsesFDLoader && !slices.Contains(createArgs, "-i") {
			t.Fatalf("fd-loader principal %s missing -i flag: %v", p.Name, createArgs)
		}
		if len(p.Networks) > 1 {
			if len(extraNets) != len(p.Networks)-1 {
				t.Fatalf("principal %s extraNets=%d want %d", p.Name, len(extraNets), len(p.Networks)-1)
			}
			expectedExtraNets += len(extraNets)
		}
	}

	// Run full 6-wave start + reverse shutdown through slice6V2WaveRunner.
	runner, err := newSlice6V2WaveRunner(profile, plan, layout, launcher, runID, netName)
	if err != nil {
		t.Fatalf("newSlice6V2WaveRunner: %v", err)
	}
	ctx := context.Background()
	if err := runner.StartAllWaves(ctx); err != nil {
		t.Fatalf("StartAllWaves: %v", err)
	}
	if err := runner.ShutdownReverse(ctx, 10*time.Second); err != nil {
		t.Fatalf("ShutdownReverse: %v", err)
	}

	if multiNetConnected != expectedExtraNets {
		t.Fatalf("docker network connect calls=%d want %d", multiNetConnected, expectedExtraNets)
	}
	if fdEnvelopesVerified != 58 {
		t.Fatalf("fd-loader envelopes verified=%d want 58", fdEnvelopesVerified)
	}
	if migrationsObserved == 0 {
		t.Fatalf("expected migration jobs to be observed with exited code 0")
	}
	procs := runner.Processes()
	if len(procs) != 82 {
		t.Fatalf("Processes()=%d want 82", len(procs))
	}
	t.Logf("verified Docker launcher across all 82 principals: %d docker calls, %d fd-loader envelopes, %d secondary network attaches, %d migration checks",
		len(recordedCalls), fdEnvelopesVerified, multiNetConnected, migrationsObserved)
}
