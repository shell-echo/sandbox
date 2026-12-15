//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const (
	slice6V2TopologyEnvFlag = "SANDBOX_RUNTIME_PHASE6_SLICE6_FULL_TOPOLOGY_V2"
	slice6V2ProfilePathEnv  = "SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH"
	slice6V2EvidenceRootEnv = "SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_DIR"
	slice6V2RunLabelKey     = "io.github.shell-echo.sandbox-runtime.phase6-slice6-run"
)

func validateSlice6V2ScenarioRoutes(profile securityprofile.ProfileV2, routes []slice6ScenarioRoute) error {
	if err := profile.Validate(); err != nil {
		return fmt.Errorf("ProfileV2 validation failed: %w", err)
	}
	view := securityprofile.Profile{
		Principals: profile.Principals,
		Components: profile.Components,
		External:   profile.External,
		TrustEdges: profile.TrustEdges,
	}
	return validateSlice6ScenarioRoutes(view, routes)
}

func TestSlice6V2FrozenScenarioRoutingPlan(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to verify frozen ProfileV2 against all 16 scenario routes")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2(%s): %v", profilePath, err)
	}
	if err := validateSlice6V2ScenarioRoutes(profile, slice6ScenarioRoutes); err != nil {
		t.Fatalf("ProfileV2 failed 16-scenario routing plan: %v", err)
	}
	t.Logf("verified ProfileV2 %s (%d principals, %d networks, %d edges) covers all %d frozen scenarios",
		profile.ProfileDigest, len(profile.Principals), len(profile.Networks), len(profile.TrustEdges), len(slice6ScenarioRoutes))
}

type slice6V2TopologyEnv struct {
	runID         string
	label         string
	profile       securityprofile.ProfileV2
	evidenceRoot  string
	workRoot      string
	networkIDs    map[string]string
	networkNameBy map[string]string
	containerIDs  map[string]string
	externalIDs   map[string]string
	volumeNames   []string
	runPKI        *slice6V2RunPKI
}

func newSlice6V2RunID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func sha256HexPrefixed(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (e *slice6V2TopologyEnv) docker(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (e *slice6V2TopologyEnv) dockerNetName(profileNetName string) string {
	return "p6v2-" + e.runID[:8] + "-" + profileNetName
}

func (e *slice6V2TopologyEnv) createAllProfileNetworks(ctx context.Context) error {
	e.networkIDs = make(map[string]string, len(e.profile.Networks))
	e.networkNameBy = make(map[string]string, len(e.profile.Networks))
	for _, netSpec := range e.profile.Networks {
		dockerName := e.dockerNetName(netSpec.Name)
		args := []string{
			"network", "create",
			"--driver=bridge",
			"--label", e.label,
			"--label", "io.github.shell-echo.sandbox-runtime.profile-network=" + netSpec.Name,
			"--subnet", netSpec.IPv4Subnet,
		}
		if netSpec.Internal {
			args = append(args, "--internal")
		}
		if netSpec.GatewayModeIPv4 == "isolated" {
			args = append(args, "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated")
		}
		args = append(args, dockerName)
		out, err := e.docker(ctx, args...)
		if err != nil {
			return fmt.Errorf("create network %s (%s): %w", netSpec.Name, netSpec.IPv4Subnet, err)
		}
		id := strings.TrimSpace(string(out))
		e.networkIDs[netSpec.Name] = id
		e.networkNameBy[netSpec.Name] = dockerName
	}
	return nil
}

func (e *slice6V2TopologyEnv) cleanupAll(ctx context.Context) (map[string]int, error) {
	var errs []error
	// 1. Remove all run-labeled containers
	if out, err := e.docker(ctx, "ps", "-aq", "--filter", "label="+e.label); err == nil {
		ids := strings.Fields(string(out))
		if len(ids) > 0 {
			args := append([]string{"rm", "-f", "-v"}, ids...)
			if _, rmErr := e.docker(ctx, args...); rmErr != nil {
				errs = append(errs, rmErr)
			}
		}
	}
	// 2. Remove all run-labeled networks
	if out, err := e.docker(ctx, "network", "ls", "-q", "--filter", "label="+e.label); err == nil {
		ids := strings.Fields(string(out))
		if len(ids) > 0 {
			args := append([]string{"network", "rm"}, ids...)
			if _, rmErr := e.docker(ctx, args...); rmErr != nil {
				errs = append(errs, rmErr)
			}
		}
	}
	// 3. Remove all run-labeled volumes
	if out, err := e.docker(ctx, "volume", "ls", "-q", "--filter", "label="+e.label); err == nil {
		ids := strings.Fields(string(out))
		if len(ids) > 0 {
			args := append([]string{"volume", "rm", "-f"}, ids...)
			if _, rmErr := e.docker(ctx, args...); rmErr != nil {
				errs = append(errs, rmErr)
			}
		}
	}
	// 4. Remove temporary workRoot (keeping evidenceRoot intact)
	if e.workRoot != "" {
		if rmErr := os.RemoveAll(e.workRoot); rmErr != nil {
			errs = append(errs, rmErr)
		}
	}
	// 5. Verify exact zero remaining across Docker resources & workRoot
	remaining := map[string]int{
		"containers": 0,
		"networks":   0,
		"volumes":    0,
		"work_files": 0,
	}
	if out, err := e.docker(ctx, "ps", "-aq", "--filter", "label="+e.label); err == nil {
		remaining["containers"] = len(strings.Fields(string(out)))
	}
	if out, err := e.docker(ctx, "network", "ls", "-q", "--filter", "label="+e.label); err == nil {
		remaining["networks"] = len(strings.Fields(string(out)))
	}
	if out, err := e.docker(ctx, "volume", "ls", "-q", "--filter", "label="+e.label); err == nil {
		remaining["volumes"] = len(strings.Fields(string(out)))
	}
	if e.workRoot != "" {
		if _, statErr := os.Stat(e.workRoot); !errors.Is(statErr, os.ErrNotExist) {
			remaining["work_files"] = 1
		}
	}
	return remaining, errors.Join(errs...)
}

func (e *slice6V2TopologyEnv) subnetHostIP(netSpec securityprofile.Network, hostOffset byte) (string, error) {
	prefix, err := netip.ParsePrefix(netSpec.IPv4Subnet)
	if err != nil || !prefix.Addr().Is4() {
		return "", fmt.Errorf("invalid ipv4 subnet %q", netSpec.IPv4Subnet)
	}
	addrBytes := prefix.Masked().Addr().As4()
	addrBytes[3] += hostOffset
	addr := netip.AddrFrom4(addrBytes)
	if !prefix.Contains(addr) {
		return "", fmt.Errorf("offset %d out of subnet %s", hostOffset, netSpec.IPv4Subnet)
	}
	return addr.String(), nil
}

func TestSlice6V2NetworksAndCleanupLiveDocker(t *testing.T) {
	if os.Getenv(slice6V2TopologyEnvFlag) != "1" {
		t.Skip("set " + slice6V2TopologyEnvFlag + "=1 to run live ProfileV2 Docker topology tests")
	}
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Fatal(slice6V2ProfilePathEnv + " is required")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	if err := validateSlice6V2ScenarioRoutes(profile, slice6ScenarioRoutes); err != nil {
		t.Fatalf("routing plan: %v", err)
	}
	runID, err := newSlice6V2RunID()
	if err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp("", "slice6-v2-work-"+runID[:8]+"-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	env := &slice6V2TopologyEnv{
		runID:        runID,
		label:        slice6V2RunLabelKey + "=" + runID,
		profile:      profile,
		workRoot:     workRoot,
		containerIDs: make(map[string]string),
		externalIDs:  make(map[string]string),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cleanCancel()
		rem, cleanErr := env.cleanupAll(cleanCtx)
		if cleanErr != nil {
			t.Errorf("cleanupAll error: %v", cleanErr)
		}
		for k, v := range rem {
			if v != 0 {
				t.Errorf("cleanup class %s still has %d remaining", k, v)
			}
		}
	})
	started := time.Now()
	if err := env.createAllProfileNetworks(ctx); err != nil {
		t.Fatalf("createAllProfileNetworks: %v", err)
	}
	if len(env.networkIDs) != len(profile.Networks) {
		t.Fatalf("created %d networks, want %d", len(env.networkIDs), len(profile.Networks))
	}
	// Verify every created network's inspect metadata matches ProfileV2
	names := make([]string, 0, len(profile.Networks))
	for _, n := range profile.Networks {
		names = append(names, env.networkNameBy[n.Name])
	}
	inspectArgs := append([]string{"network", "inspect"}, names...)
	rawInspect, err := env.docker(ctx, inspectArgs...)
	if err != nil {
		t.Fatalf("batch network inspect: %v", err)
	}
	var inspected []struct {
		ID       string            `json:"Id"`
		Name     string            `json:"Name"`
		Driver   string            `json:"Driver"`
		Internal bool              `json:"Internal"`
		Options  map[string]string `json:"Options"`
	}
	if err := json.Unmarshal(rawInspect, &inspected); err != nil || len(inspected) != len(profile.Networks) {
		t.Fatalf("parse batch network inspect: count=%d err=%v", len(inspected), err)
	}
	byName := make(map[string]int, len(inspected))
	for i, item := range inspected {
		byName[item.Name] = i
	}
	for _, n := range profile.Networks {
		idx, ok := byName[env.networkNameBy[n.Name]]
		if !ok {
			t.Fatalf("missing inspected network %s", n.Name)
		}
		got := inspected[idx]
		if got.Driver != "bridge" || got.Internal != n.Internal {
			t.Fatalf("network %s drifted: driver=%s internal=%v want internal=%v", n.Name, got.Driver, got.Internal, n.Internal)
		}
		if n.GatewayModeIPv4 == "isolated" && got.Options["com.docker.network.bridge.gateway_mode_ipv4"] != "isolated" {
			t.Fatalf("network %s missing isolated gateway mode", n.Name)
		}
	}
	_ = slices.Sort[[]string]
	t.Logf("verified all %d ProfileV2 isolated networks live in %s (run=%s, inspect_digest=%s)",
		len(inspected), time.Since(started).Round(time.Millisecond), runID, sha256HexPrefixed(rawInspect))
}

func init() {
	_ = filepath.Clean
}
