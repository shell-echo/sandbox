package applecontainer

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
)

type recordedCall struct {
	args []string
}

type mockContainer struct {
	name        string
	image       string
	status      string
	exitCode    int
	oomKilled   bool
	cpus        int
	memoryBytes int64
	startedAt   time.Time
	createdAt   time.Time
	labels      map[string]string
	mounts      []map[string]any
	createArgs  []string
}

type mockRunner struct {
	mu             sync.Mutex
	calls          []recordedCall
	daemonRunning  bool
	daemonErrText  string
	versionText    string
	images         map[string]bool
	volumes        map[string]bool
	containers     map[string]*mockContainer
	statsPayload   string
	statsErrText   string
	statsCalls     int
	execHandler    func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args []string) (int, error)
	startHandler   func(ctx context.Context, args []string) (InteractiveSubprocess, error)
	failCreateOnce string
	failStartOnce  string
}

func newMockRunner() *mockRunner {
	return &mockRunner{
		daemonRunning: true,
		versionText:   "container CLI version 1.5.0 (build: release, commit: d265d66)",
		images:        map[string]bool{"alpine:3.24": true},
		volumes:       map[string]bool{},
		containers:    map[string]*mockContainer{},
	}
}

func (m *mockRunner) recordedCalls() [][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]string, len(m.calls))
	for i, c := range m.calls {
		out[i] = append([]string(nil), c.args...)
	}
	return out
}

func (m *mockRunner) Run(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) (int, error) {
	m.mu.Lock()
	m.calls = append(m.calls, recordedCall{args: append([]string(nil), args...)})
	m.mu.Unlock()

	if len(args) == 0 {
		return 1, nil
	}
	switch args[0] {
	case "--version":
		m.mu.Lock()
		v := m.versionText
		m.mu.Unlock()
		if stdout != nil {
			_, _ = io.WriteString(stdout, v+"\n")
		}
		return 0, nil

	case "system":
		if len(args) >= 2 && args[1] == "status" {
			m.mu.Lock()
			running := m.daemonRunning
			errText := m.daemonErrText
			m.mu.Unlock()
			if !running {
				if errText == "" {
					errText = "apiserver is not running and not registered with launchd"
				}
				if stderr != nil {
					_, _ = io.WriteString(stderr, errText+"\n")
				}
				return 1, nil
			}
			if stdout != nil {
				_, _ = io.WriteString(stdout, `{"status":"running","appRoot":"/Users/secret/Library/Application Support/com.apple.container"}`+"\n")
			}
			return 0, nil
		}

	case "image":
		if len(args) >= 3 && args[1] == "inspect" {
			img := args[len(args)-1]
			m.mu.Lock()
			ok := m.images[img]
			m.mu.Unlock()
			if !ok {
				if stderr != nil {
					_, _ = io.WriteString(stderr, "Error: image not found: /Users/secret/images/"+img+"\n")
				}
				return 1, nil
			}
			if stdout != nil {
				_, _ = io.WriteString(stdout, `[{"reference":"`+img+`"}]`)
			}
			return 0, nil
		}
		if len(args) >= 3 && args[1] == "pull" {
			img := args[len(args)-1]
			m.mu.Lock()
			m.images[img] = true
			m.mu.Unlock()
			return 0, nil
		}

	case "volume":
		if len(args) >= 3 && args[1] == "inspect" {
			vol := args[len(args)-1]
			m.mu.Lock()
			ok := m.volumes[vol]
			m.mu.Unlock()
			if !ok {
				if stderr != nil {
					_, _ = io.WriteString(stderr, "Error: volume not found\n")
				}
				return 1, nil
			}
			if stdout != nil {
				_, _ = io.WriteString(stdout, `[{"name":"`+vol+`"}]`)
			}
			return 0, nil
		}
		if len(args) >= 3 && args[1] == "create" {
			vol := args[len(args)-1]
			m.mu.Lock()
			m.volumes[vol] = true
			m.mu.Unlock()
			return 0, nil
		}
		if len(args) >= 3 && args[1] == "delete" {
			vol := args[len(args)-1]
			m.mu.Lock()
			_, ok := m.volumes[vol]
			delete(m.volumes, vol)
			m.mu.Unlock()
			if !ok {
				if stderr != nil {
					_, _ = io.WriteString(stderr, "Error: volume not found\n")
				}
				return 1, nil
			}
			return 0, nil
		}

	case "create":
		m.mu.Lock()
		if m.failCreateOnce != "" {
			msg := m.failCreateOnce
			m.failCreateOnce = ""
			m.mu.Unlock()
			if stderr != nil {
				_, _ = io.WriteString(stderr, msg+"\n")
			}
			return 1, nil
		}
		c := parseMockCreateArgs(args[1:])
		if _, exists := m.containers[c.name]; exists {
			m.mu.Unlock()
			if stderr != nil {
				_, _ = io.WriteString(stderr, "Error: container already exists at /Users/secret/containers/"+c.name+"\n")
			}
			return 1, nil
		}
		m.containers[c.name] = c
		m.mu.Unlock()
		return 0, nil

	case "start":
		name := args[len(args)-1]
		m.mu.Lock()
		if m.failStartOnce != "" {
			msg := m.failStartOnce
			m.failStartOnce = ""
			m.mu.Unlock()
			if stderr != nil {
				_, _ = io.WriteString(stderr, msg+"\n")
			}
			return 1, nil
		}
		c, ok := m.containers[name]
		if !ok {
			m.mu.Unlock()
			if stderr != nil {
				_, _ = io.WriteString(stderr, "Error: container not found\n")
			}
			return 1, nil
		}
		c.status = "running"
		c.startedAt = time.Now().UTC()
		m.mu.Unlock()
		return 0, nil

	case "stop":
		name := args[len(args)-1]
		m.mu.Lock()
		c, ok := m.containers[name]
		if !ok {
			m.mu.Unlock()
			if stderr != nil {
				_, _ = io.WriteString(stderr, "Error: container not found\n")
			}
			return 1, nil
		}
		c.status = "stopped"
		m.mu.Unlock()
		return 0, nil

	case "kill":
		name := args[len(args)-1]
		m.mu.Lock()
		c, ok := m.containers[name]
		if !ok {
			m.mu.Unlock()
			if stderr != nil {
				_, _ = io.WriteString(stderr, "Error: container not found\n")
			}
			return 1, nil
		}
		c.status = "stopped"
		m.mu.Unlock()
		return 0, nil

	case "delete":
		name := args[len(args)-1]
		m.mu.Lock()
		_, ok := m.containers[name]
		delete(m.containers, name)
		m.mu.Unlock()
		if !ok {
			if stderr != nil {
				_, _ = io.WriteString(stderr, "Error: container not found\n")
			}
			return 1, nil
		}
		return 0, nil

	case "inspect":
		name := args[len(args)-1]
		m.mu.Lock()
		c, ok := m.containers[name]
		var snap []map[string]any
		if ok {
			snap = []map[string]any{c.toJSON()}
		}
		m.mu.Unlock()
		if !ok {
			if stderr != nil {
				_, _ = io.WriteString(stderr, "Error: container not found\n")
			}
			return 1, nil
		}
		raw, _ := json.Marshal(snap)
		if stdout != nil {
			_, _ = stdout.Write(raw)
		}
		return 0, nil

	case "list":
		m.mu.Lock()
		snaps := make([]map[string]any, 0, len(m.containers))
		for _, c := range m.containers {
			snaps = append(snaps, c.toJSON())
		}
		m.mu.Unlock()
		raw, _ := json.Marshal(snaps)
		if stdout != nil {
			_, _ = stdout.Write(raw)
		}
		return 0, nil

	case "stats":
		m.mu.Lock()
		m.statsCalls++
		payload := m.statsPayload
		errText := m.statsErrText
		m.mu.Unlock()
		if errText != "" {
			if stderr != nil {
				_, _ = io.WriteString(stderr, errText+"\n")
			}
			return 1, nil
		}
		if stdout != nil {
			_, _ = io.WriteString(stdout, payload)
		}
		return 0, nil

	case "exec":
		m.mu.Lock()
		h := m.execHandler
		m.mu.Unlock()
		if h != nil {
			return h(ctx, stdin, stdout, stderr, args)
		}
		return 0, nil
	}
	return 1, nil
}

func (m *mockRunner) Start(ctx context.Context, args ...string) (InteractiveSubprocess, error) {
	m.mu.Lock()
	m.calls = append(m.calls, recordedCall{args: append([]string(nil), args...)})
	h := m.startHandler
	m.mu.Unlock()
	if h != nil {
		return h(ctx, args)
	}
	return nil, errors.New("no start handler configured")
}

func (c *mockContainer) toJSON() map[string]any {
	statusField := any(c.status)
	if c.exitCode != 0 || c.oomKilled {
		statusField = map[string]any{
			"state":     c.status,
			"exitCode":  c.exitCode,
			"oomKilled": c.oomKilled,
		}
	}
	obj := map[string]any{
		"configuration": map[string]any{
			"id":     c.name,
			"labels": c.labels,
			"mounts": c.mounts,
			"resources": map[string]any{
				"cpus":          c.cpus,
				"memoryInBytes": c.memoryBytes,
			},
		},
		"status":      statusField,
		"createdDate": c.createdAt.UTC().Format(time.RFC3339Nano),
	}
	if !c.startedAt.IsZero() {
		// Emit Swift Foundation CFAbsoluteTime float to test real v1.5.0 decoding!
		obj["startedDate"] = float64(c.startedAt.Unix() - appleReferenceEpochUnix)
	}
	return obj
}

func parseMockCreateArgs(args []string) *mockContainer {
	c := &mockContainer{
		status:     "created",
		createdAt:  time.Now().UTC(),
		labels:     map[string]string{},
		createArgs: append([]string(nil), args...),
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name":
			if i+1 < len(args) {
				i++
				c.name = args[i]
			}
		case "--cpus":
			if i+1 < len(args) {
				i++
				c.cpus, _ = strconv.Atoi(args[i])
			}
		case "--memory":
			if i+1 < len(args) {
				i++
				if mbStr, ok := strings.CutSuffix(args[i], "M"); ok {
					mb, _ := strconv.ParseInt(mbStr, 10, 64)
					c.memoryBytes = mb << 20
				}
			}
		case "--label":
			if i+1 < len(args) {
				i++
				if k, v, ok := strings.Cut(args[i], "="); ok {
					c.labels[k] = v
				}
			}
		case "--mount":
			if i+1 < len(args) {
				i++
				parts := strings.Split(args[i], ",")
				var mType, src, dst string
				var opts []string
				for _, p := range parts {
					if k, v, ok := strings.Cut(p, "="); ok {
						switch k {
						case "type":
							mType = v
						case "source":
							src = v
						case "target":
							dst = v
						}
					} else if p == "readonly" {
						opts = append(opts, "ro")
					}
				}
				typeField := any(mType)
				if mType == "bind" {
					// Emit Apple Container Swift Codable virtiofs enum shape!
					typeField = map[string]any{"virtiofs": map[string]any{}}
				}
				c.mounts = append(c.mounts, map[string]any{
					"type":        typeField,
					"source":      src,
					"destination": dst,
					"options":     opts,
				})
			}
		}
	}
	return c
}

func testBaseConfig() Config {
	return Config{
		BinaryPath:   "/usr/local/bin/container",
		Image:        "alpine:3.24",
		PullPolicy:   PullIfNotPresent,
		CPUs:         2,
		MemoryBytes:  512 << 20,
		PIDsLimit:    256,
		User:         "65532:65532",
		Command:      []string{"/bin/sh", "-c", "sleep 3600"},
		Namespace:    "dev-ns",
		ControllerID: "ctrl-local",
		NetworkMode:  "none",
	}
}

func TestConfigValidationAndFailFastDaemonHealth(t *testing.T) {
	t.Run("daemon_stopped_fails_fast_without_auto_start", func(t *testing.T) {
		m := newMockRunner()
		m.daemonRunning = false
		_, err := NewWithRunner(context.Background(), testBaseConfig(), m)
		if !errors.Is(err, ErrDaemonNotRunning) {
			t.Fatalf("expected ErrDaemonNotRunning, got %v", err)
		}
		// Must never attempt `system start` or `system kernel set`.
		for _, call := range m.recordedCalls() {
			joined := strings.Join(call, " ")
			if strings.Contains(joined, "system start") || strings.Contains(joined, "kernel") {
				t.Fatalf("driver must never auto-start daemon or download kernel, ran: %q", joined)
			}
		}
	})

	t.Run("missing_kernel_error_classified_cleanly", func(t *testing.T) {
		m := newMockRunner()
		m.daemonRunning = false
		m.daemonErrText = "Error: no default kernel configured at /Users/secret/.local/kernel"
		_, err := NewWithRunner(context.Background(), testBaseConfig(), m)
		if !errors.Is(err, ErrKernelNotConfigured) {
			t.Fatalf("expected ErrKernelNotConfigured, got %v", err)
		}
		if strings.Contains(err.Error(), "/Users/secret") {
			t.Fatalf("error leaked raw host path: %v", err)
		}
	})

	t.Run("rejects_root_user_and_non_none_network", func(t *testing.T) {
		m := newMockRunner()
		badUser := testBaseConfig()
		badUser.User = "0:0"
		if _, err := NewWithRunner(context.Background(), badUser, m); err == nil {
			t.Fatal("expected root uid:gid to be rejected")
		}
		badNet := testBaseConfig()
		badNet.NetworkMode = "default"
		if _, err := NewWithRunner(context.Background(), badNet, m); err == nil {
			t.Fatal("expected non-none network mode to be rejected fail-closed")
		}
		badImg := testBaseConfig()
		badImg.Image = "--privileged"
		if _, err := NewWithRunner(context.Background(), badImg, m); err == nil {
			t.Fatal("expected flag-like image ref to be rejected")
		}
		badProjected := testBaseConfig()
		badProjected.ProjectedMountPath = "/mnt/user-data"
		if _, err := NewWithRunner(context.Background(), badProjected, m); err == nil {
			t.Fatal("expected invalid projected_mount_path to be rejected")
		}
	})
}

func TestInstanceLifecycleHardeningAndWorkspaceMounts(t *testing.T) {
	m := newMockRunner()
	projectedRoot := filepath.Join(t.TempDir(), "projected-backing")
	cfg := testBaseConfig()
	cfg.Arch = "arm64"
	cfg.Rosetta = true
	cfg.ProjectedTmpfsBytes = 16 << 20
	cfg.ProjectedBackingRoot = projectedRoot

	drv, err := NewWithRunner(context.Background(), cfg, m)
	if err != nil {
		t.Fatalf("NewWithRunner: %v", err)
	}

	wsDir := filepath.Join(t.TempDir(), "ws-1")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spec := instance.Spec{Name: "alpha", Workload: instance.WorkloadShell}
	mountPlan := instance.WorkspaceMountPlan{
		Kind:     instance.WorkspaceMountBind,
		Source:   wsDir,
		Target:   instance.WorkspaceTargetPath,
		ReadOnly: false,
		Labels: map[string]string{
			workspaceLabelPrefix + "binding-id": "bind-1",
			workspaceLabelPrefix + "backend":    "posix",
		},
	}

	if err := drv.CreateWithWorkspace(context.Background(), "inst-1", spec, mountPlan); err != nil {
		t.Fatalf("CreateWithWorkspace: %v", err)
	}

	// Verify hardening flags on `container create`.
	c := m.containers["sandbox-inst-1"]
	if c == nil {
		t.Fatal("expected container sandbox-inst-1 to be created")
	}
	argsStr := strings.Join(c.createArgs, " ")
	for _, mustHave := range []string{
		"--name sandbox-inst-1",
		"--read-only",
		"--cap-drop ALL",
		"--init",
		"--user 65532:65532",
		"--cpus 2",
		"--memory 512M",
		"--ulimit nproc=256:256",
		"--network none",
		"--no-dns",
		"--tmpfs /tmp",
		"--arch arm64",
		"--os linux",
		"--rosetta",
		"--label sandbox.managed=true",
		"--label sandbox.controller_id=ctrl-local",
		"--label sandbox.instance_id=inst-1",
		"--label sandbox.namespace=dev-ns",
		"--label sandbox.projected_mount_mode=host_dir",
		"--mount type=bind,source=" + wsDir + ",target=/mnt/user-data",
		"--mount type=bind,source=" + filepath.Join(projectedRoot, "sandbox-inst-1") + ",target=/mnt/projected",
		"--entrypoint /bin/sh",
	} {
		if !strings.Contains(argsStr, mustHave) {
			t.Errorf("create args missing %q:\nfull args: %s", mustHave, argsStr)
		}
	}

	// Verify /mnt/projected backing dir was created with 0755 permissions.
	projectedDir := filepath.Join(projectedRoot, "sandbox-inst-1")
	info, err := os.Stat(projectedDir)
	if err != nil {
		t.Fatalf("expected projected backing dir to exist: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("expected projected backing dir mode 0755, got %o", info.Mode().Perm())
	}

	// Inspect stopped -> Start -> Inspect running.
	obs, err := drv.Inspect(context.Background(), "inst-1")
	if err != nil || obs.State != instance.RuntimeStopped {
		t.Fatalf("expected stopped observation, got %+v err=%v", obs, err)
	}
	if err := drv.Start(context.Background(), "inst-1"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	obs, err = drv.Inspect(context.Background(), "inst-1")
	if err != nil || obs.State != instance.RuntimeRunning {
		t.Fatalf("expected running observation, got %+v err=%v", obs, err)
	}

	// InspectWorkspaceMount verifies bind/virtiofs mount and labels.
	ev, err := drv.InspectWorkspaceMount(context.Background(), "inst-1")
	if err != nil {
		t.Fatalf("InspectWorkspaceMount: %v", err)
	}
	if !ev.Present || ev.Kind != instance.WorkspaceMountBind || ev.Source != wsDir || ev.Target != instance.WorkspaceTargetPath || !ev.ReadWrite {
		t.Fatalf("unexpected workspace mount evidence: %+v", ev)
	}
	if ev.Labels[workspaceLabelPrefix+"binding-id"] != "bind-1" {
		t.Fatalf("missing workspace recovery label: %+v", ev.Labels)
	}

	// Add a foreign-owned container and a composable-slot container; List must exclude both.
	m.containers["sandbox-foreign"] = &mockContainer{
		name:      "sandbox-foreign",
		status:    "running",
		createdAt: time.Now().UTC(),
		labels: map[string]string{
			LabelManaged:      "true",
			LabelResourceKind: ResourceKindInstance,
			LabelInstanceID:   "foreign",
			LabelNamespace:    "other-ns",
			LabelControllerID: "other-ctrl",
			LabelWorkload:     "shell",
			LabelName:         "foreign",
		},
	}
	m.containers["sandbox-slot-1"] = &mockContainer{
		name:      "sandbox-slot-1",
		status:    "running",
		createdAt: time.Now().UTC(),
		labels: map[string]string{
			LabelManaged:                "true",
			LabelResourceKind:           ResourceKindComposableSlot,
			LabelComposableSlotID:       "slot-1",
			LabelComposableSlotGen:      "1",
			LabelComposableCapabilityID: "coding",
			LabelNamespace:              "dev-ns",
			LabelControllerID:           "ctrl-local",
		},
	}
	listed, err := drv.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != "inst-1" {
		t.Fatalf("expected only inst-1 in List, got %+v", listed)
	}

	// Foreign container operations must fail with ErrOwnershipMismatch.
	if err := drv.Remove(context.Background(), "foreign"); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch removing foreign container, got %v", err)
	}

	// Stop -> OOMKilled observation -> Remove cleans up container + projected dir idempotently.
	if err := drv.Stop(context.Background(), "inst-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	m.containers["sandbox-inst-1"].exitCode = 137
	m.containers["sandbox-inst-1"].oomKilled = true
	obs, err = drv.Inspect(context.Background(), "inst-1")
	if err != nil || obs.ExitCode != 137 || obs.StopReason != instance.RuntimeStopReasonOOMKilled {
		t.Fatalf("expected oom_killed observation, got %+v err=%v", obs, err)
	}
	if err := drv.Remove(context.Background(), "inst-1"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Stat(projectedDir); !os.IsNotExist(err) {
		t.Fatalf("expected projected backing dir to be deleted on Remove, stat err=%v", err)
	}
	// Second Remove must be idempotent.
	if err := drv.Remove(context.Background(), "inst-1"); err != nil {
		t.Fatalf("idempotent second Remove failed: %v", err)
	}
}

func TestProjectedBackingRollbackOnCreateFailureAndTmpfsFallback(t *testing.T) {
	t.Run("rollback_on_create_failure_and_sanitized_error", func(t *testing.T) {
		m := newMockRunner()
		projectedRoot := filepath.Join(t.TempDir(), "projected")
		cfg := testBaseConfig()
		cfg.ProjectedTmpfsBytes = 8 << 20
		cfg.ProjectedBackingRoot = projectedRoot

		drv, err := NewWithRunner(context.Background(), cfg, m)
		if err != nil {
			t.Fatal(err)
		}
		m.failCreateOnce = "Error: failed at /Users/secret/private/daemon.sock: boom"
		err = drv.Create(context.Background(), "inst-fail", instance.Spec{Name: "fail", Workload: instance.WorkloadShell})
		if err == nil {
			t.Fatal("expected create failure")
		}
		if strings.Contains(err.Error(), "/Users/secret") || strings.Contains(err.Error(), "boom") {
			t.Fatalf("create error leaked raw stderr/path: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(projectedRoot, "sandbox-inst-fail")); !os.IsNotExist(statErr) {
			t.Fatalf("expected projected backing dir rollback cleanup, statErr=%v", statErr)
		}
	})

	t.Run("tmpfs_fallback_when_backing_root_empty_and_volume_mount", func(t *testing.T) {
		m := newMockRunner()
		cfg := testBaseConfig()
		cfg.ProjectedTmpfsBytes = 8 << 20
		cfg.ProjectedBackingRoot = ""
		cfg.ProjectedMountPath = "/mnt/assets"
		drv, err := NewWithRunner(context.Background(), cfg, m)
		if err != nil {
			t.Fatal(err)
		}
		plan := instance.WorkspaceMountPlan{
			Kind:     instance.WorkspaceMountVolume,
			Source:   "ws-vol-1",
			Target:   instance.WorkspaceTargetPath,
			ReadOnly: true,
		}
		if err := drv.CreateWithWorkspace(context.Background(), "inst-vol", instance.Spec{Name: "vol", Workload: instance.WorkloadShell}, plan); err != nil {
			t.Fatalf("CreateWithWorkspace(volume): %v", err)
		}
		argsStr := strings.Join(m.containers["sandbox-inst-vol"].createArgs, " ")
		if !strings.Contains(argsStr, "--tmpfs /mnt/assets") {
			t.Fatalf("expected --tmpfs /mnt/assets fallback, got: %s", argsStr)
		}
		if !strings.Contains(argsStr, "--mount type=volume,source=ws-vol-1,target=/mnt/user-data,readonly") {
			t.Fatalf("expected readonly volume mount flag, got: %s", argsStr)
		}
		ev, err := drv.InspectWorkspaceMount(context.Background(), "inst-vol")
		if err != nil || !ev.Present || ev.Kind != instance.WorkspaceMountVolume || ev.ReadWrite {
			t.Fatalf("unexpected volume mount evidence: %+v err=%v", ev, err)
		}
	})
}

func TestExecStreamTagInjectionAndCancelReaping(t *testing.T) {
	m := newMockRunner()
	drv, err := NewWithRunner(context.Background(), testBaseConfig(), m)
	if err != nil {
		t.Fatal(err)
	}
	if err := drv.Create(context.Background(), "inst-exec", instance.Spec{Name: "exec", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if err := drv.Start(context.Background(), "inst-exec"); err != nil {
		t.Fatal(err)
	}

	var (
		mu          sync.Mutex
		seenTag     string
		reapTag     string
		reapCalled  bool
		oomScriptOK bool
	)
	m.execHandler = func(ctx context.Context, _ io.Reader, stdout, stderr io.Writer, args []string) (int, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "SANDBOX_EXEC_TAG=$1") {
			mu.Lock()
			reapCalled = true
			reapTag = args[len(args)-1]
			mu.Unlock()
			return 0, nil
		}
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-e" && strings.HasPrefix(args[i+1], posixio.SandboxExecTagEnvKey+"=") {
				mu.Lock()
				seenTag = strings.TrimPrefix(args[i+1], posixio.SandboxExecTagEnvKey+"=")
				mu.Unlock()
			}
		}
		if slices.Contains(args, posixio.ExecOOMAdjustWrapperScript) {
			mu.Lock()
			oomScriptOK = true
			mu.Unlock()
		}
		if strings.Contains(joined, "hang-forever") {
			<-ctx.Done()
			return 137, ctx.Err()
		}
		_, _ = io.WriteString(stdout, "hello-stdout")
		_, _ = io.WriteString(stderr, "hello-stderr")
		return 7, nil
	}

	res, err := drv.Exec(context.Background(), "inst-exec", instance.ExecRequest{
		Command: "echo hi",
		Cwd:     "/mnt/user-data",
		Env:     map[string]string{"FOO": "bar"},
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 7 || res.Stdout != "hello-stdout" || res.Stderr != "hello-stderr" {
		t.Fatalf("unexpected exec result: %+v", res)
	}
	mu.Lock()
	okOOM := oomScriptOK
	firstTag := seenTag
	mu.Unlock()
	if !okOOM || firstTag == "" {
		t.Fatalf("expected OOM wrapper and SANDBOX_EXEC_TAG injection, oom=%v tag=%q", okOOM, firstTag)
	}

	// Now cancel a hanging command and verify guest reap sweep receives exact tag!
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, err = drv.ExecStream(ctx, "inst-exec", instance.ExecRequest{Command: "hang-forever"}, io.Discard, io.Discard)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	mu.Lock()
	gotReap := reapCalled
	gotReapTag := reapTag
	gotSeenTag := seenTag
	mu.Unlock()
	if !gotReap || gotReapTag == "" || gotReapTag != gotSeenTag {
		t.Fatalf("expected follow-up ExecForceKillScript with matching tag: called=%v reapTag=%q execTag=%q", gotReap, gotReapTag, gotSeenTag)
	}
}

func makeTestTarBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFilesTransferRealPythonAndPOSIXShellAndCounters(t *testing.T) {
	modes := []struct {
		name    string
		forceSH bool
	}{
		{name: "python3", forceSH: false},
		{name: "posix_sh", forceSH: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			if !mode.forceSH {
				if _, err := exec.LookPath("python3"); err != nil {
					t.Skip("python3 not installed on host")
				}
			}
			tmpRoot := t.TempDir()
			realRoot, err := filepath.EvalSymlinks(tmpRoot)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "user-data"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "projected"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = filepath.Walk(realRoot, func(p string, info os.FileInfo, err error) error {
					if err == nil && info != nil && info.Mode()&os.ModeSymlink == 0 {
						if info.IsDir() {
							_ = os.Chmod(p, 0o755)
						} else {
							_ = os.Chmod(p, 0o644)
						}
					}
					return nil
				})
			})

			m := newMockRunner()
			m.execHandler = func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args []string) (int, error) {
				// Find /bin/sh inside `exec [-i] [-e ...] [-u ...] <target> /bin/sh -c <dispatch> -- <py> <sh> <opArgs...>`
				idx := slices.Index(args, "/bin/sh")
				if idx < 0 || idx+6 >= len(args) {
					return 0, nil
				}
				argv := args[idx:]
				pyScript := argv[4]
				shScript := argv[5]
				opArgs := append([]string(nil), argv[6:]...)
				if strings.HasPrefix(opArgs[0], "/mnt/") {
					opArgs[0] = filepath.Join(realRoot, strings.TrimPrefix(opArgs[0], "/"))
				}
				var cmd *exec.Cmd
				if mode.forceSH {
					cmd = exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", shScript, "--"}, opArgs...)...)
				} else {
					cmd = exec.CommandContext(ctx, "python3", append([]string{"-c", pyScript}, opArgs...)...)
				}
				cmd.Stdin = stdin
				cmd.Stdout = stdout
				cmd.Stderr = stderr
				runErr := cmd.Run()
				if runErr == nil {
					return 0, nil
				}
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) {
					return exitErr.ExitCode(), nil
				}
				return 1, runErr
			}

			drv, err := NewWithRunner(context.Background(), testBaseConfig(), m)
			if err != nil {
				t.Fatal(err)
			}
			if err := drv.Create(context.Background(), "inst-fs", instance.Spec{Name: "fs", Workload: instance.WorkloadShell}); err != nil {
				t.Fatal(err)
			}
			if err := drv.Start(context.Background(), "inst-fs"); err != nil {
				t.Fatal(err)
			}

			// 1. WriteFile + ReadFile round-trip.
			payload := []byte("hello apple container microvm\x00binary")
			wRes, err := drv.WriteFile(context.Background(), "inst-fs", instance.FileWriteRequest{
				Path: "/mnt/user-data/sub/demo.bin",
				Mode: 0o640,
				Size: int64(len(payload)),
			}, bytes.NewReader(payload))
			if err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			if wRes.SizeBytes != int64(len(payload)) || wRes.SHA256 == "" {
				t.Fatalf("unexpected WriteFile result: %+v", wRes)
			}
			var readBuf bytes.Buffer
			rRes, err := drv.ReadFile(context.Background(), "inst-fs", instance.FileReadRequest{
				Path: "/mnt/user-data/sub/demo.bin",
			}, &readBuf)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if !bytes.Equal(readBuf.Bytes(), payload) || rRes.SHA256 != wRes.SHA256 {
				t.Fatalf("ReadFile mismatch: got %q sha=%s want sha=%s", readBuf.Bytes(), rRes.SHA256, wRes.SHA256)
			}

			// 2. Symlink traversal blocked + counter incremented.
			linkPath := filepath.Join(realRoot, "mnt", "user-data", "escape.txt")
			if err := os.Symlink("/etc/passwd", linkPath); err != nil {
				t.Fatal(err)
			}
			if _, err := drv.ReadFile(context.Background(), "inst-fs", instance.FileReadRequest{
				Path: "/mnt/user-data/escape.txt",
			}, io.Discard); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("expected ErrFileSymlinkBlocked, got %v", err)
			}

			// 3. Path traversal blocked before touching container + counter incremented.
			if _, err := drv.ReadFile(context.Background(), "inst-fs", instance.FileReadRequest{
				Path: "/mnt/user-data/../etc/passwd",
			}, io.Discard); !errors.Is(err, instance.ErrFilePathInvalid) {
				t.Fatalf("expected ErrFilePathInvalid, got %v", err)
			}

			// 4. ExtractArchive (atomic replace + read_only into /mnt/projected) + PackArchive.
			tarBytes := makeTestTarBytes(t, map[string][]byte{
				"bundle-a/README.md": []byte("# Bundle A\n"),
			})
			exRes, err := drv.ExtractArchive(context.Background(), "inst-fs", instance.ArchiveExtractRequest{
				Dest:     "/mnt/projected",
				Replace:  []string{"bundle-a"},
				ReadOnly: true,
			}, bytes.NewReader(tarBytes))
			if err != nil {
				t.Fatalf("ExtractArchive: %v", err)
			}
			if exRes.FilesExtracted != 1 {
				t.Fatalf("expected 1 file extracted, got %+v", exRes)
			}
			var packed bytes.Buffer
			pkRes, err := drv.PackArchive(context.Background(), "inst-fs", instance.ArchivePackRequest{
				Path: "/mnt/projected/bundle-a",
			}, &packed)
			if err != nil {
				t.Fatalf("PackArchive: %v", err)
			}
			if pkRes.FilesPacked != 1 || packed.Len() == 0 {
				t.Fatalf("unexpected PackArchive result: %+v", pkRes)
			}

			// 5. DeleteFile regular file + ignore missing.
			delRes, err := drv.DeleteFile(context.Background(), "inst-fs", instance.FileDeleteRequest{
				Path: "/mnt/user-data/sub/demo.bin",
			})
			if err != nil || !delRes.Deleted {
				t.Fatalf("DeleteFile: %+v err=%v", delRes, err)
			}

			// 6. Verify atomic FileCounters snapshot.
			snap := drv.FileCounters().Snapshot()
			if snap.WriteOps != 1 || snap.ReadOps != 2 || snap.DeleteOps != 1 ||
				snap.ArchiveExtractOps != 1 || snap.ArchivePackOps != 1 ||
				snap.SymlinkBlocked < 1 || snap.PathTraversalBlocked < 1 ||
				snap.ProjectedSyncOps != 1 || snap.BytesRx <= 0 || snap.BytesTx <= 0 {
				t.Fatalf("unexpected FileCounters snapshot: %+v", snap)
			}
		})
	}
}

type fakeInteractiveSubproc struct {
	stdinR  *io.PipeReader
	stdinW  *io.PipeWriter
	stdoutR *io.PipeReader
	stdoutW *io.PipeWriter
	stderrR *io.PipeReader
	stderrW *io.PipeWriter
	closed  chan struct{}
	once    sync.Once
}

func newFakeInteractiveSubproc() *fakeInteractiveSubproc {
	sr, sw := io.Pipe()
	or, ow := io.Pipe()
	er, ew := io.Pipe()
	p := &fakeInteractiveSubproc{
		stdinR:  sr,
		stdinW:  sw,
		stdoutR: or,
		stdoutW: ow,
		stderrR: er,
		stderrW: ew,
		closed:  make(chan struct{}),
	}
	// Echo stdin to stdout until EOF so mux tests verify full-duplex piping.
	go func() {
		_, _ = io.Copy(ow, sr)
		_ = ow.Close()
		_ = ew.Close()
	}()
	return p
}

func (p *fakeInteractiveSubproc) Stdin() io.WriteCloser { return p.stdinW }
func (p *fakeInteractiveSubproc) Stdout() io.ReadCloser { return p.stdoutR }
func (p *fakeInteractiveSubproc) Stderr() io.ReadCloser { return p.stderrR }
func (p *fakeInteractiveSubproc) Wait() (int, error)    { <-p.closed; return 0, nil }
func (p *fakeInteractiveSubproc) Close() error {
	p.once.Do(func() {
		_ = p.stdinW.Close()
		_ = p.stdinR.Close()
		_ = p.stdoutR.Close()
		_ = p.stderrR.Close()
		close(p.closed)
	})
	return nil
}

func TestComposableSlotLifecycleLinuxUDSFailClosedAndSlotMux(t *testing.T) {
	m := newMockRunner()
	m.images["ghcr.io/example/plugin-tool:v1"] = true
	projectedRoot := filepath.Join(t.TempDir(), "slot-projected")
	cfg := testBaseConfig()
	cfg.ProjectedBackingRoot = projectedRoot
	drv, err := NewWithRunner(context.Background(), cfg, m)
	if err != nil {
		t.Fatal(err)
	}

	basePlan := SlotCreatePlan{
		SlotID:           "slot-web-1",
		WorkspaceKeyHash: "wshash-abc",
		SessionID:        "sess-1",
		SlotGeneration:   3,
		CapabilityID:     "vscode",
		SpecDigest:       "sha256:deadbeef",
		Image:            "ghcr.io/example/plugin-tool:v1",
		Command:          []string{"/usr/local/bin/code-server", "--socket", "/run/sandbox-cap/cap.sock"},
		Env:              []string{"SANDBOX_ACCESS_MODE=control", "CUSTOM_FLAG=1"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_500_000_000,
		PidsLimit:        512,
		Tmpfs: map[string]string{
			"/tmp":           "rw,noexec,nosuid,nodev,size=64m",
			"/mnt/projected": "rw,nosuid,nodev,size=16m",
		},
		SlotTransport:    "exec_mux",
		SlotShimHostPath: "/opt/sandbox/sandbox-slot-shim-linux-arm64",
	}

	// 1. linux_uds MUST fail closed (both via SlotTransport and SocketHostDir).
	badUDS := basePlan
	badUDS.SlotTransport = "linux_uds"
	if err := drv.CreateComposableSlot(context.Background(), badUDS); !errors.Is(err, ErrUnsupportedFeature) {
		t.Fatalf("expected ErrUnsupportedFeature for linux_uds transport, got %v", err)
	}
	badSockDir := basePlan
	badSockDir.SocketHostDir = "/tmp/uds-dir"
	if err := drv.CreateComposableSlot(context.Background(), badSockDir); !errors.Is(err, ErrUnsupportedFeature) {
		t.Fatalf("expected ErrUnsupportedFeature for SocketHostDir, got %v", err)
	}
	badEgress := basePlan
	badEgress.RestrictedNetworkName = "sbx-egress-net-1"
	if err := drv.CreateComposableSlot(context.Background(), badEgress); !errors.Is(err, ErrUnsupportedFeature) {
		t.Fatalf("expected ErrUnsupportedFeature for Docker restricted bridge network, got %v", err)
	}

	// 2. CreateComposableSlot with exec_mux + external plugin image + /mnt/projected.
	if err := drv.CreateComposableSlot(context.Background(), basePlan); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}
	c := m.containers["sandbox-slot-web-1"]
	if c == nil || c.status != "running" {
		t.Fatalf("expected running slot container, got %+v", c)
	}
	argsStr := strings.Join(c.createArgs, " ")
	for _, want := range []string{
		"--read-only",
		"--cap-drop ALL",
		"--init",
		"--user 1000:1000",
		"--cpus 2", // ceil(1.5) = 2
		"--memory 1024M",
		"--ulimit nproc=512:512",
		"--network none",
		"--no-dns",
		"--mount type=bind,source=/opt/sandbox/sandbox-slot-shim-linux-arm64,target=/run/sandbox-shim,readonly",
		"--tmpfs /run/sandbox-cap",
		"--mount type=bind,source=" + filepath.Join(projectedRoot, "sandbox-slot-web-1") + ",target=/mnt/projected",
		"--label sandbox.resource_kind=composable-slot",
		"--label sandbox.slot_id=slot-web-1",
		"--label sandbox.slot_generation=3",
		"--label sandbox.capability_id=vscode",
	} {
		if !strings.Contains(argsStr, want) {
			t.Errorf("slot create args missing %q:\n%s", want, argsStr)
		}
	}

	// 3. InspectComposableSlot & ListComposableSlots.
	obs, err := drv.InspectComposableSlot(context.Background(), "slot-web-1")
	if err != nil || !obs.Present || !obs.Running || obs.Labels[LabelComposableSlotGen] != "3" {
		t.Fatalf("unexpected InspectComposableSlot: %+v err=%v", obs, err)
	}
	slots, err := drv.ListComposableSlots(context.Background())
	if err != nil || len(slots) != 1 || slots[0].SlotID != "slot-web-1" || slots[0].SlotGeneration != 3 {
		t.Fatalf("unexpected ListComposableSlots: %+v err=%v", slots, err)
	}

	// 4. OpenComposableSlotMux over `container exec -i <id> /run/sandbox-shim uds-mux ...`.
	var muxArgs []string
	var muxReapCalled bool
	m.startHandler = func(_ context.Context, args []string) (InteractiveSubprocess, error) {
		muxArgs = append([]string(nil), args...)
		return newFakeInteractiveSubproc(), nil
	}
	m.execHandler = func(_ context.Context, _ io.Reader, _, _ io.Writer, args []string) (int, error) {
		if strings.Contains(strings.Join(args, " "), "SANDBOX_MUX_TAG=$1") {
			muxReapCalled = true
		}
		return 0, nil
	}

	// Generation mismatch must fail closed.
	if _, err := drv.OpenComposableSlotMux(context.Background(), "slot-web-1", ResourceKindComposableSlot, 99, ""); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch on generation mismatch, got %v", err)
	}
	// Invalid socket path rejected.
	if _, err := drv.OpenComposableSlotMux(context.Background(), "slot-web-1", ResourceKindComposableSlot, 3, "/etc/passwd"); !errors.Is(err, instance.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec on bad socket path, got %v", err)
	}

	stream, err := drv.OpenComposableSlotMux(context.Background(), "slot-web-1", ResourceKindComposableSlot, 3, "")
	if err != nil {
		t.Fatalf("OpenComposableSlotMux: %v", err)
	}
	muxJoined := strings.Join(muxArgs, " ")
	for _, want := range []string{
		"exec -i",
		"SANDBOX_MUX_TAG=",
		"sandbox-slot-web-1",
		"/run/sandbox-shim uds-mux --socket /run/sandbox-cap/cap.sock --slot-gen 3 --max-streams 64",
	} {
		if !strings.Contains(muxJoined, want) {
			t.Errorf("slot mux CLI args missing %q:\n%s", want, muxJoined)
		}
	}
	if _, err := stream.Write([]byte("ping-mux")); err != nil {
		t.Fatalf("mux write: %v", err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("mux read: %v", err)
	}
	if string(buf) != "ping-mux" {
		t.Fatalf("unexpected mux echo %q", string(buf))
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("mux close: %v", err)
	}
	if !muxReapCalled {
		t.Fatal("expected mux force-kill sweep on stream close")
	}

	// 5. OpenComposableSlotPortMux blocks reserved preview ports.
	for _, reserved := range []int{80, 5900, 8443, 9222, 18080} {
		if _, err := drv.OpenComposableSlotPortMux(context.Background(), "slot-web-1", ResourceKindComposableSlot, 3, []int{reserved}, 16); !errors.Is(err, instance.ErrInvalidSpec) {
			t.Fatalf("expected reserved port %d to be rejected, got %v", reserved, err)
		}
	}

	// 6. StopComposableSlot -> StartComposableSlot -> RemoveComposableSlot cleans projected dir.
	if err := drv.StopComposableSlot(context.Background(), "slot-web-1"); err != nil {
		t.Fatalf("StopComposableSlot: %v", err)
	}
	if err := drv.StartComposableSlot(context.Background(), "slot-web-1"); err != nil {
		t.Fatalf("StartComposableSlot: %v", err)
	}
	if err := drv.RemoveComposableSlot(context.Background(), "slot-web-1"); err != nil {
		t.Fatalf("RemoveComposableSlot: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(projectedRoot, "sandbox-slot-web-1")); !os.IsNotExist(statErr) {
		t.Fatalf("expected slot projected dir cleaned on RemoveComposableSlot, statErr=%v", statErr)
	}
}

func TestTelemetryAndBatchedContainerStats(t *testing.T) {
	m := newMockRunner()
	drv, err := NewWithRunner(context.Background(), testBaseConfig(), m)
	if err != nil {
		t.Fatal(err)
	}
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	curNow := baseNow
	drv.now = func() time.Time { return curNow }

	// 1. Runtime telemetry: sanitized semver (no commit/paths), microvm profile, healthy.
	info, err := drv.ObserveRuntimeTelemetry(context.Background())
	if err != nil {
		t.Fatalf("ObserveRuntimeTelemetry: %v", err)
	}
	if info.Kind != instance.RuntimeKindAppleContainer || info.IsolationProfile != "microvm" || !info.Healthy || info.Version != "1.5.0" || !info.ProjectedMountSupported {
		t.Fatalf("unexpected RuntimeTelemetryInfo: %+v", info)
	}
	if !slices.Contains(info.Capabilities, "projected_tmpfs") {
		t.Fatalf("Capabilities = %v, expected projected_tmpfs", info.Capabilities)
	}
	if strings.Contains(info.Version, "d265d66") || strings.Contains(info.Version, "release") {
		t.Fatalf("version must be sanitized semver only, got %q", info.Version)
	}

	// Unhealthy daemon reports Healthy=false without erroring.
	m.daemonRunning = false
	infoDown, err := drv.ObserveRuntimeTelemetry(context.Background())
	if err != nil || infoDown.Healthy {
		t.Fatalf("expected Healthy=false without error when daemon down, got %+v err=%v", infoDown, err)
	}
	m.daemonRunning = true

	// 2. Container stats: 1 batched CLI call, logical keys only, delta CPU% across samples.
	m.containers["sandbox-inst-a"] = &mockContainer{
		name:        "sandbox-inst-a",
		status:      "running",
		memoryBytes: 512 << 20,
		startedAt:   baseNow.Add(-120 * time.Second),
		createdAt:   baseNow.Add(-120 * time.Second),
		labels: map[string]string{
			LabelManaged:       "true",
			LabelResourceKind:  ResourceKindInstance,
			LabelInstanceID:    "inst-a",
			LabelNamespace:     "dev-ns",
			LabelControllerID:  "ctrl-local",
			LabelProjectedMode: "host_dir",
		},
	}
	m.containers["sandbox-slot-b"] = &mockContainer{
		name:        "sandbox-slot-b",
		status:      "running",
		memoryBytes: 1 << 30,
		startedAt:   baseNow.Add(-60 * time.Second),
		createdAt:   baseNow.Add(-60 * time.Second),
		labels: map[string]string{
			LabelManaged:          "true",
			LabelResourceKind:     ResourceKindComposableSlot,
			LabelComposableSlotID: "slot-b",
			LabelNamespace:        "dev-ns",
			LabelControllerID:     "ctrl-local",
			LabelProjectedMode:    "tmpfs",
		},
	}
	m.containers["sandbox-foreign-c"] = &mockContainer{
		name:      "sandbox-foreign-c",
		status:    "running",
		startedAt: baseNow.Add(-30 * time.Second),
		createdAt: baseNow.Add(-30 * time.Second),
		labels: map[string]string{
			LabelManaged:      "true",
			LabelResourceKind: ResourceKindInstance,
			LabelInstanceID:   "foreign-c",
			LabelNamespace:    "other-ns",
			LabelControllerID: "other-ctrl",
		},
	}

	m.statsPayload = `[
		{"id":"sandbox-inst-a","memoryUsageBytes":67108864,"memoryLimitBytes":536870912,"cpuUsageUsec":1000000,"numProcesses":4},
		{"id":"sandbox-slot-b","memoryUsageBytes":134217728,"memoryLimitBytes":1073741824,"cpuUtilization":0.42,"numProcesses":9},
		{"id":"sandbox-foreign-c","memoryUsageBytes":999,"memoryLimitBytes":999,"cpuUsageUsec":999,"numProcesses":1}
	]`

	stats1, err := drv.ObserveContainerStats(context.Background(), []string{"inst-a", "slot-b", "foreign-c"})
	if err != nil {
		t.Fatalf("ObserveContainerStats(1): %v", err)
	}
	if m.statsCalls != 1 {
		t.Fatalf("expected exactly 1 batched stats CLI call, got %d", m.statsCalls)
	}
	if _, leaked := stats1["foreign-c"]; leaked {
		t.Fatal("foreign container stats must never be returned")
	}
	if _, rawKey := stats1["sandbox-inst-a"]; rawKey {
		t.Fatal("raw backend container name must never appear as map key")
	}
	stA := stats1["inst-a"]
	if !stA.Available || stA.MemoryUsedBytes != 67108864 || stA.PIDsUsed != 4 || stA.UptimeSeconds != 120 || stA.ProjectedMountMode != "host_dir" || stA.NetworkMode != "none" {
		t.Fatalf("unexpected stats for inst-a: %+v", stA)
	}
	stB := stats1["slot-b"]
	if !stB.Available || stB.CPUPercent < 41.9 || stB.CPUPercent > 42.1 || stB.ProjectedMountMode != "tmpfs" {
		t.Fatalf("unexpected stats for slot-b: %+v", stB)
	}

	// Within cache TTL (5s), second call must hit cache (zero additional CLI calls).
	curNow = baseNow.Add(2 * time.Second)
	_, err = drv.ObserveContainerStats(context.Background(), []string{"inst-a"})
	if err != nil {
		t.Fatalf("ObserveContainerStats(cached): %v", err)
	}
	if m.statsCalls != 1 {
		t.Fatalf("expected cached stats hit, got %d CLI calls", m.statsCalls)
	}

	// After cache TTL (10s elapsed), delta CPU% computed from cpuUsageUsec:
	// +5,000,000 usec over 10,000,000 wall usec = 50%.
	curNow = baseNow.Add(10 * time.Second)
	m.statsPayload = `[
		{"id":"sandbox-inst-a","memoryUsageBytes":70000000,"memoryLimitBytes":536870912,"cpuUsageUsec":6000000,"numProcesses":5}
	]`
	stats2, err := drv.ObserveContainerStats(context.Background(), []string{"inst-a"})
	if err != nil {
		t.Fatalf("ObserveContainerStats(2): %v", err)
	}
	if m.statsCalls != 2 {
		t.Fatalf("expected 2 stats CLI calls after TTL expiry, got %d", m.statsCalls)
	}
	if pct := stats2["inst-a"].CPUPercent; pct < 49.5 || pct > 50.5 {
		t.Fatalf("expected ~50%% delta CPU, got %.2f%%", pct)
	}
}

func TestOSCommandRunnerSanitizesMissingBinary(t *testing.T) {
	r := OSCommandRunner{BinaryPath: "/nonexistent/secret/path/container"}
	_, err := r.Run(context.Background(), nil, io.Discard, io.Discard, "--version")
	if !errors.Is(err, ErrBinaryNotFound) {
		t.Fatalf("expected ErrBinaryNotFound, got %v", err)
	}
	if strings.Contains(err.Error(), "/nonexistent/secret") {
		t.Fatalf("OSCommandRunner leaked host binary path: %v", err)
	}
	if err := validateCLIArgs([]string{"ok", fmt.Sprintf("bad\x00arg")}); err == nil {
		t.Fatal("expected NUL byte in CLI arg to be rejected")
	}
}

func TestDaemonUnregisteredJSONExitOneAndPullPoliciesAndVolumes(t *testing.T) {
	// Exact Apple Container v1.5.0 output when apiserver is stopped:
	// stdout: {"status":"unregistered"}, exit code 1.
	unregRunner := &funcRunner{
		fn: func(_ context.Context, _ io.Reader, stdout, _ io.Writer, _ ...string) (int, error) {
			_, _ = io.WriteString(stdout, `{"status":"unregistered"}`+"\n")
			return 1, nil
		},
	}
	if _, err := NewWithRunner(context.Background(), testBaseConfig(), unregRunner); !errors.Is(err, ErrDaemonNotRunning) {
		t.Fatalf("expected ErrDaemonNotRunning for unregistered JSON exit 1, got %v", err)
	}

	// PullPolicy: PullNever rejects missing image; PullIfNotPresent pulls once; PullAlways pulls every time.
	m := newMockRunner()
	cfgNever := testBaseConfig()
	cfgNever.Image = "example.com/missing:v1"
	cfgNever.PullPolicy = PullNever
	drvNever, err := NewWithRunner(context.Background(), cfgNever, m)
	if err != nil {
		t.Fatal(err)
	}
	if err := drvNever.Create(context.Background(), "inst-miss", instance.Spec{Name: "m", Workload: instance.WorkloadShell}); err == nil {
		t.Fatal("expected PullNever to fail for missing image")
	}

	cfgPull := testBaseConfig()
	cfgPull.Image = "example.com/pulled:v1"
	cfgPull.PullPolicy = PullIfNotPresent
	drvPull, err := NewWithRunner(context.Background(), cfgPull, m)
	if err != nil {
		t.Fatal(err)
	}
	if err := drvPull.Create(context.Background(), "inst-p1", instance.Spec{Name: "p1", Workload: instance.WorkloadShell, WorkspaceVolume: "auto-vol-1"}); err != nil {
		t.Fatalf("Create(PullIfNotPresent): %v", err)
	}
	if !m.images["example.com/pulled:v1"] {
		t.Fatal("expected image to be pulled under PullIfNotPresent")
	}
	if !m.volumes["auto-vol-1"] {
		t.Fatal("expected legacy WorkspaceVolume to be auto-created")
	}

	// Volume helpers and Kill.
	if err := drvPull.CreateVolume(context.Background(), "vol-extra", map[string]string{"k": "v"}, "1G"); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	ok, err := drvPull.InspectVolume(context.Background(), "vol-extra")
	if err != nil || !ok {
		t.Fatalf("InspectVolume: ok=%v err=%v", ok, err)
	}
	if err := drvPull.DeleteVolume(context.Background(), "vol-extra"); err != nil {
		t.Fatalf("DeleteVolume: %v", err)
	}
	if err := drvPull.Start(context.Background(), "inst-p1"); err != nil {
		t.Fatal(err)
	}
	if err := drvPull.Kill(context.Background(), "inst-p1", "TERM"); err != nil {
		t.Fatalf("Kill: %v", err)
	}
}

func TestComposableSlotExecFilesAndPortMuxHappyPath(t *testing.T) {
	tmpRoot := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(tmpRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "user-data"), 0o755); err != nil {
		t.Fatal(err)
	}

	m := newMockRunner()
	var (
		mu              sync.Mutex
		previewReap     bool
		portMuxCLIArgs  []string
		interactiveReap bool
	)
	m.execHandler = func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args []string) (int, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "SANDBOX_PREVIEW_TAG=$1") {
			mu.Lock()
			previewReap = true
			mu.Unlock()
			return 0, nil
		}
		if strings.Contains(joined, "SANDBOX_EXEC_TAG=$1") {
			mu.Lock()
			interactiveReap = true
			mu.Unlock()
			return 0, nil
		}
		if idx := slices.Index(args, "/bin/sh"); idx >= 0 && idx+6 < len(args) && args[idx+2] == posixio.FileTransferDispatch {
			argv := args[idx:]
			opArgs := append([]string(nil), argv[6:]...)
			if strings.HasPrefix(opArgs[0], "/mnt/") {
				opArgs[0] = filepath.Join(realRoot, strings.TrimPrefix(opArgs[0], "/"))
			}
			cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", argv[5], "--"}, opArgs...)...)
			cmd.Stdin = stdin
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			runErr := cmd.Run()
			if runErr == nil {
				return 0, nil
			}
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) {
				return exitErr.ExitCode(), nil
			}
			return 1, runErr
		}
		_, _ = io.WriteString(stdout, "slot-exec-ok")
		return 0, nil
	}
	m.startHandler = func(_ context.Context, args []string) (InteractiveSubprocess, error) {
		mu.Lock()
		portMuxCLIArgs = append([]string(nil), args...)
		mu.Unlock()
		return newFakeInteractiveSubproc(), nil
	}

	drv, err := NewWithRunner(context.Background(), testBaseConfig(), m)
	if err != nil {
		t.Fatal(err)
	}
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:           "slot-code-1",
		SlotGeneration:   2,
		CapabilityID:     "coding",
		SpecDigest:       "sha256:cafe",
		Image:            "alpine:3.24",
		Command:          []string{"/bin/sh", "-c", "sleep 3600"},
		User:             "1000:1000",
		MemoryBytes:      512 << 20,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
		SlotShimHostPath: "/opt/sandbox/sandbox-slot-shim",
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// ExecComposableSlot + interactive slot exec.
	exRes, err := drv.ExecComposableSlot(context.Background(), "slot-code-1", ResourceKindComposableSlot, instance.ExecRequest{Command: "echo hi"})
	if err != nil || exRes.Stdout != "slot-exec-ok" {
		t.Fatalf("ExecComposableSlot: %+v err=%v", exRes, err)
	}
	iproc, err := drv.StartInteractiveComposableSlot(context.Background(), "slot-code-1", ResourceKindComposableSlot, instance.ExecRequest{Command: "cat"})
	if err != nil {
		t.Fatalf("StartInteractiveComposableSlot: %v", err)
	}
	if _, err := iproc.Stdin().Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := iproc.Close(); err != nil {
		t.Fatalf("Close interactive: %v", err)
	}
	mu.Lock()
	gotIntReap := interactiveReap
	mu.Unlock()
	if !gotIntReap {
		t.Fatal("expected interactive exec Close to sweep SANDBOX_EXEC_TAG")
	}

	// Composable slot file transfer round-trip.
	body := []byte("slot-file-content")
	if _, err := drv.WriteComposableSlotFile(context.Background(), "slot-code-1", ResourceKindComposableSlot, instance.FileWriteRequest{
		Path: "/mnt/user-data/app.py",
		Size: int64(len(body)),
	}, bytes.NewReader(body)); err != nil {
		t.Fatalf("WriteComposableSlotFile: %v", err)
	}
	var readOut bytes.Buffer
	if _, err := drv.ReadComposableSlotFile(context.Background(), "slot-code-1", ResourceKindComposableSlot, instance.FileReadRequest{
		Path: "/mnt/user-data/app.py",
	}, &readOut); err != nil {
		t.Fatalf("ReadComposableSlotFile: %v", err)
	}
	if !bytes.Equal(readOut.Bytes(), body) {
		t.Fatalf("ReadComposableSlotFile mismatch: got %q", readOut.String())
	}
	var tarOut bytes.Buffer
	if _, err := drv.PackComposableSlotArchive(context.Background(), "slot-code-1", ResourceKindComposableSlot, instance.ArchivePackRequest{
		Path: "/mnt/user-data",
	}, &tarOut); err != nil {
		t.Fatalf("PackComposableSlotArchive: %v", err)
	}
	if _, err := drv.ExtractComposableSlotArchive(context.Background(), "slot-code-1", ResourceKindComposableSlot, instance.ArchiveExtractRequest{
		Dest: "/mnt/user-data",
	}, bytes.NewReader(tarOut.Bytes())); err != nil {
		t.Fatalf("ExtractComposableSlotArchive: %v", err)
	}
	if _, err := drv.DeleteComposableSlotFile(context.Background(), "slot-code-1", ResourceKindComposableSlot, instance.FileDeleteRequest{
		Path: "/mnt/user-data/app.py",
	}); err != nil {
		t.Fatalf("DeleteComposableSlotFile: %v", err)
	}

	// OpenComposableSlotPortMux happy path + preview tag sweep.
	pStream, err := drv.OpenComposableSlotPortMux(context.Background(), "slot-code-1", ResourceKindComposableSlot, 2, []int{3000, 8080, 3000}, 32)
	if err != nil {
		t.Fatalf("OpenComposableSlotPortMux: %v", err)
	}
	mu.Lock()
	joinedMux := strings.Join(portMuxCLIArgs, " ")
	mu.Unlock()
	if !strings.Contains(joinedMux, "/run/sandbox-shim port-mux --allow-ports 3000,8080 --slot-gen 2 --max-conns 32") {
		t.Fatalf("unexpected port-mux args: %s", joinedMux)
	}
	if err := pStream.Close(); err != nil {
		t.Fatalf("port-mux close: %v", err)
	}
	mu.Lock()
	gotPrevReap := previewReap
	mu.Unlock()
	if !gotPrevReap {
		t.Fatal("expected preview port-mux close to sweep SANDBOX_PREVIEW_TAG")
	}
}

type funcRunner struct {
	fn func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) (int, error)
}

func (f *funcRunner) Run(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) (int, error) {
	return f.fn(ctx, stdin, stdout, stderr, args...)
}
