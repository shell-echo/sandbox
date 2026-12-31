package cmd

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/k8sruntime"
	"github.com/shell-echo/sandbox/internal/composable/pgstore"
	"github.com/shell-echo/sandbox/internal/composable/valkeynotify"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

// ProductionHAComposableConfig configures the dedicated multi-replica
// production HA Composable runtime assembled strictly outside Local
// `sandbox serve` (ADR 0066 Pillar E). Local `sandbox serve` retains its
// unchanged production fail-closed guard in cmd/composable.go.
type ProductionHAComposableConfig struct {
	Registry         *composable.Registry
	PGStore          *pgstore.Store
	K8sRuntime       *k8sruntime.Runtime
	PreviewBroker    *composable.PreviewBroker
	ValkeyNotifier   *valkeynotify.Notifier // optional soft-state revocation fan-out only
	OnPeerRevoke     func(ev valkeynotify.RevocationEvent)
	IsolationProfile multitenant.IsolationProfile
	RuntimeMetrics   composable.FileSecurityMetricsSink
}

// NewK8sSecretManagerFromConfig constructs a multi-replica Kubernetes Secret
// manager implementing both k8sruntime.SecretProvisioner and
// driver/kubernetes.SlotKeyResolver from validated HA configuration.
func NewK8sSecretManagerFromConfig(
	client k8sdriver.SecretClient,
	k8sCfg config.RuntimeKubernetesConfig,
	supTLS config.ComposableHASupervisorTLSConf,
) (*k8sruntime.K8sSecretManager, error) {
	return k8sruntime.NewK8sSecretManager(k8sruntime.K8sSecretManagerConfig{
		Client:                         client,
		Namespace:                      k8sCfg.Namespace,
		ControllerID:                   k8sCfg.ControllerID,
		SupervisorTLSSecretName:        supTLS.SecretName,
		SupervisorTLSRequireClientAuth: supTLS.EffectiveRequireClientAuth(),
	})
}

// ProductionHAComposableRuntime holds the assembled single-authority HA
// composable control plane.
type ProductionHAComposableRuntime struct {
	Manager       *composable.Manager
	PGStore       *pgstore.Store
	K8sRuntime    *k8sruntime.Runtime
	PreviewBroker *composable.PreviewBroker
	Notifier      *valkeynotify.Notifier
	cancelSub     context.CancelFunc
	subWG         sync.WaitGroup
}

// NewProductionHAComposableRuntime wires a multi-replica HA Composable control
// plane backed by PostgreSQL single coordination authority (pgstore),
// Kubernetes ADR 0063 RuntimePods (k8sruntime), optional soft-state Valkey
// revocation fan-out (valkeynotify), and L7 PreviewBroker.
func NewProductionHAComposableRuntime(ctx context.Context, cfg ProductionHAComposableConfig) (*ProductionHAComposableRuntime, error) {
	if cfg.Registry == nil {
		return nil, errors.New("production HA composable runtime requires compiled Registry")
	}
	if cfg.PGStore == nil {
		return nil, errors.New("production HA composable runtime requires pgstore.Store single coordination authority")
	}
	if cfg.K8sRuntime == nil {
		return nil, errors.New("production HA composable runtime requires k8sruntime.Runtime")
	}

	if err := cfg.PGStore.EnsureSchema(ctx); err != nil {
		return nil, fmt.Errorf("ensure pgstore schema: %w", err)
	}

	// Rehydrate K8s SlotIdentityAnchors from persisted RuntimeRefs BEFORE
	// Manager.Recover inspects live Pods, failing closed on PG read error (C-5).
	workspaces, err := cfg.PGStore.ListWorkspacesContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list persisted workspaces for HA bootstrap: %w", err)
	}
	var persistedSlots []composable.PersistedSlot
	for _, ws := range workspaces {
		for _, sl := range ws.Slots {
			if sl != nil {
				persistedSlots = append(persistedSlots, *sl)
			}
		}
	}
	if err := cfg.K8sRuntime.RestoreIdentityAnchors(persistedSlots); err != nil {
		return nil, fmt.Errorf("restore k8s slot identity anchors: %w", err)
	}
	// Wire lazy RuntimeRef lookup so multi-replica HA nodes hydrate anchors
	// created by peer replicas on local cache miss (H-5). Propagate storage
	// errors so callers fail closed instead of treating DB outages as absent Pods.
	cfg.K8sRuntime.SetRefLoader(func(loadCtx context.Context, slotID string) (*composable.RuntimeRef, bool, error) {
		if loadCtx == nil {
			loadCtx = context.Background()
		}
		wss, err := cfg.PGStore.ListWorkspacesContext(loadCtx)
		if err != nil {
			return nil, false, err
		}
		for _, ws := range wss {
			for _, sl := range ws.Slots {
				if sl != nil && sl.SlotID == slotID && sl.RuntimeRef != nil {
					return sl.RuntimeRef.Clone(), true, nil
				}
			}
		}
		return nil, false, nil
	})

	isoProfile := string(cfg.IsolationProfile)
	if isoProfile == "" {
		isoProfile = string(multitenant.IsolationHardened)
	}
	opts := []composable.ManagerOption{
		composable.WithRegistry(cfg.Registry),
		composable.WithStateStore(cfg.PGStore),
		composable.WithHACoordinator(cfg.PGStore.HACoordinator()),
		composable.WithRichAllocator(cfg.K8sRuntime),
		composable.WithRuntimeReconciler(cfg.K8sRuntime),
		composable.WithSlotExecutor(cfg.K8sRuntime),
		composable.WithSlotStreamExecutor(cfg.K8sRuntime),
		composable.WithSlotFileTransfer(cfg.K8sRuntime),
		composable.WithRuntimeKind("kubernetes"),
		composable.WithIsolationProfile(isoProfile),
		composable.WithRequireRecovery(true),
	}
	if cfg.RuntimeMetrics != nil {
		opts = append(opts, composable.WithFileSecurityMetricsSink(cfg.RuntimeMetrics))
	}
	if cfg.PreviewBroker != nil {
		opts = append(opts, composable.WithPreviewBroker(cfg.PreviewBroker))
	}
	if cfg.ValkeyNotifier != nil {
		notifier := cfg.ValkeyNotifier
		opts = append(opts, composable.WithOnSlotRevoke(func(workspaceID, slotID string, slotGen uint64) {
			notifier.PublishRevocation(context.Background(), valkeynotify.RevocationEvent{
				WorkspaceID:    workspaceID,
				SlotID:         slotID,
				SlotGeneration: slotGen,
				Reason:         "slot_revoked",
			})
		}))
	}

	mgr, err := composable.NewManager(nil, opts...)
	if err != nil {
		return nil, fmt.Errorf("construct HA composable manager: %w", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		return nil, fmt.Errorf("recover HA composable manager: %w", err)
	}

	rt := &ProductionHAComposableRuntime{
		Manager:       mgr,
		PGStore:       cfg.PGStore,
		K8sRuntime:    cfg.K8sRuntime,
		PreviewBroker: cfg.PreviewBroker,
		Notifier:      cfg.ValkeyNotifier,
	}
	subCtx, cancelSub := context.WithCancel(context.Background())
	rt.cancelSub = cancelSub
	if cfg.ValkeyNotifier != nil && cfg.ValkeyNotifier.Enabled() {
		rt.subWG.Add(1)
		go func() {
			defer rt.subWG.Done()
			cfg.ValkeyNotifier.SubscribeRevocations(subCtx, func(ev valkeynotify.RevocationEvent) {
				if cfg.PreviewBroker != nil {
					if ev.SlotID != "" {
						cfg.PreviewBroker.RevokeSlot(ev.SlotID, ev.SlotGeneration)
					} else if ev.TenantID != "" && ev.WorkspaceID != "" {
						cfg.PreviewBroker.RevokeWorkspace(ev.TenantID, ev.WorkspaceID, ev.WorkspaceGeneration)
					}
				}
				if cfg.OnPeerRevoke != nil {
					cfg.OnPeerRevoke(ev)
				}
			})
		}()
	}

	return rt, nil
}

// Close stops optional soft-state subscriptions and closes PreviewBroker.
func (r *ProductionHAComposableRuntime) Close() error {
	if r == nil {
		return nil
	}
	if r.cancelSub != nil {
		r.cancelSub()
	}
	r.subWG.Wait()
	var notifierErr, pbErr error
	if r.Notifier != nil {
		notifierErr = r.Notifier.Close()
	}
	if r.PreviewBroker != nil {
		pbErr = r.PreviewBroker.Close()
	}
	return errors.Join(notifierErr, pbErr)
}
