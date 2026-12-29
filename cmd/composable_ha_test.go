package cmd

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/k8sruntime"
	"github.com/shell-echo/sandbox/internal/composable/pgstore"
	"github.com/shell-echo/sandbox/internal/composable/valkeynotify"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

type noopK8sPodClient struct{}

func (noopK8sPodClient) CreatePod(context.Context, k8sdriver.PodSpec) error { return nil }
func (noopK8sPodClient) GetPod(context.Context, string, string) (k8sdriver.PodStatus, error) {
	return k8sdriver.PodStatus{}, k8sdriver.ErrPodNotFound
}
func (noopK8sPodClient) DeletePod(context.Context, string, string) error { return nil }
func (noopK8sPodClient) ListManagedPods(context.Context, string, string) ([]k8sdriver.PodStatus, error) {
	return nil, nil
}

type noopSecretProv struct{}

func (noopSecretProv) EnsureSlotSecrets(context.Context, string, string, string, uint64, string, string) (k8sruntime.SlotSecrets, error) {
	return k8sruntime.SlotSecrets{
		SupervisorAuthSecretName: "sec-auth",
		BootstrapTokenSecretName: "sec-boot",
	}, nil
}
func (noopSecretProv) CleanupSlotSecrets(context.Context, string, string, string, uint64) error {
	return nil
}

func TestNewProductionHAComposableRuntimeFailClosedAndZeroValkeyAssembly(t *testing.T) {
	ctx := context.Background()
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding: {Enabled: func() *bool { v := true; return &v }()},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	pg, err := pgstore.NewWithBackend(pgstore.NewMemoryBackend(), pgstore.Config{ReplicaID: "ha-1"})
	if err != nil {
		t.Fatalf("pgstore.NewWithBackend: %v", err)
	}
	defer pg.Close()

	k8sDrv, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-ha",
		Client:       noopK8sPodClient{},
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("k8sdriver.NewDriver: %v", err)
	}
	k8sRT, err := k8sruntime.New(k8sruntime.Config{
		Driver:  k8sDrv,
		Secrets: noopSecretProv{},
	})
	if err != nil {
		t.Fatalf("k8sruntime.New: %v", err)
	}
	broker, err := composable.NewPreviewBroker(composable.PreviewBrokerConfig{
		DialTarget: func(context.Context, composable.PreviewGrant) (net.Conn, error) {
			return nil, errors.New("unused")
		},
	})
	if err != nil {
		t.Fatalf("NewPreviewBroker: %v", err)
	}

	// Missing PGStore or K8sRuntime MUST fail closed.
	if _, err := NewProductionHAComposableRuntime(ctx, ProductionHAComposableConfig{Registry: reg, K8sRuntime: k8sRT}); err == nil {
		t.Fatal("expected missing PGStore to fail closed")
	}
	if _, err := NewProductionHAComposableRuntime(ctx, ProductionHAComposableConfig{Registry: reg, PGStore: pg}); err == nil {
		t.Fatal("expected missing K8sRuntime to fail closed")
	}

	// Zero-Valkey PG-only HA runtime initializes and recovers cleanly!
	haRT, err := NewProductionHAComposableRuntime(ctx, ProductionHAComposableConfig{
		Registry:       reg,
		PGStore:        pg,
		K8sRuntime:     k8sRT,
		PreviewBroker:  broker,
		ValkeyNotifier: valkeynotify.New(nil, valkeynotify.Config{}),
	})
	if err != nil {
		t.Fatalf("NewProductionHAComposableRuntime: %v", err)
	}
	defer haRT.Close()

	if haRT.Manager == nil || haRT.PGStore == nil || haRT.K8sRuntime == nil {
		t.Fatalf("unexpected nil HA runtime components: %+v", haRT)
	}

	// RefLoader MUST propagate caller cancellation and PGStore outage errors
	// so DestroySlot / InspectLiveSlot fail closed instead of reporting absent Pods.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := haRT.K8sRuntime.DestroySlot(canceledCtx, "slot-peer-owned", composable.DestroySlotRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("DestroySlot with canceled ctx = %v, want context.Canceled", err)
	}
	if err := pg.Close(); err != nil {
		t.Fatalf("pg.Close: %v", err)
	}
	if err := haRT.K8sRuntime.DestroySlot(ctx, "slot-peer-owned", composable.DestroySlotRequest{}); !errors.Is(err, pgstore.ErrStoreClosed) {
		t.Fatalf("DestroySlot with closed PGStore = %v, want pgstore.ErrStoreClosed", err)
	}
	if _, err := haRT.K8sRuntime.InspectLiveSlot(ctx, "slot-peer-owned"); !errors.Is(err, pgstore.ErrStoreClosed) {
		t.Fatalf("InspectLiveSlot with closed PGStore = %v, want pgstore.ErrStoreClosed", err)
	}
}
