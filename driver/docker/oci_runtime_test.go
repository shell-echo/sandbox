package docker

import (
	"context"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/instance"
)

type fakePlatformEngine struct {
	*fakeEngine
	pInfo PlatformInfo
}

func (f *fakePlatformEngine) info(_ context.Context) (PlatformInfo, error) {
	return f.pInfo, nil
}

func TestOCIRuntimeValidationVerificationAndPropagation(t *testing.T) {
	baseOpts := Options{
		Image:                   "alpine:3.23",
		PullPolicy:              PullNever,
		MemoryBytes:             128 << 20,
		NanoCPUs:                1_000_000_000,
		PidsLimit:               128,
		OperationTimeoutSeconds: 10,
		PullTimeoutSeconds:      10,
		StopTimeoutSeconds:      5,
		User:                    "1000:1000",
		Command:                 []string{"/bin/sh", "-c", "sleep 60"},
		Namespace:               "ns-oci",
		ControllerID:            "ctrl-oci",
	}

	// 1. Unknown OCI runtime must be rejected by Options.validate().
	badOpts := baseOpts
	badOpts.OCIRuntime = "unapproved-runtime"
	if _, err := newDriver(newFakeEngine(), badOpts); err == nil {
		t.Fatal("expected error for unapproved oci_runtime")
	}

	// 2. Startup verification rejects registered-runtime mismatch.
	eng := &fakePlatformEngine{
		fakeEngine: newFakeEngine(),
		pInfo: PlatformInfo{
			OSType:   "linux",
			Runtimes: []string{"runc"},
		},
	}
	runscOpts := baseOpts
	runscOpts.OCIRuntime = "runsc"
	drv, err := newDriver(eng, runscOpts)
	if err != nil {
		t.Fatalf("newDriver(runsc): %v", err)
	}
	if err := drv.verifyConfiguredOCIRuntime(context.Background()); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("expected unregistered oci_runtime error, got %v", err)
	}

	// 3. When Docker Engine advertises runsc, verification passes and createRequest propagates runtime="runsc".
	eng.pInfo.Runtimes = []string{"runc", "runsc"}
	if err := drv.verifyConfiguredOCIRuntime(context.Background()); err != nil {
		t.Fatalf("verifyConfiguredOCIRuntime(runsc) failed: %v", err)
	}
	if err := drv.Create(context.Background(), "inst-runsc-1", instance.Spec{Workload: instance.WorkloadShell, Name: "inst-runsc-1"}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := eng.lastCreate.runtime; got != "runsc" {
		t.Fatalf("instance createRequest.runtime = %q, want runsc", got)
	}

	// 4. Composable slot creation also propagates runtime="runsc".
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:         "slot-runsc-1",
		SlotGeneration: 1,
		CapabilityID:   "coding",
		SpecDigest:     "sha256:abc",
		Image:          "alpine:3.23",
		Command:        []string{"/bin/sh", "-c", "sleep 60"},
		Env:            []string{"SANDBOX_ACCESS_MODE=control"},
		User:           "1000:1000",
		MemoryBytes:    128 << 20,
		NanoCPUs:       1_000_000_000,
		PidsLimit:      128,
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}
	if got := eng.lastCreate.runtime; got != "runsc" {
		t.Fatalf("slot createRequest.runtime = %q, want runsc", got)
	}
}
