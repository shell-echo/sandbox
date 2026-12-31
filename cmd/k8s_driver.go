package cmd

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

// NewKubernetesDriverFromConfig constructs a fail-closed Kubernetes Driver from
// validated RuntimeKubernetesConfig and optionally verifies live cluster API
// readiness, RuntimeClass handlers, and DefaultIsolationProfile support on
// startup (ADR 0063). Compiled into both default and `-tags nofleet` Core
// builds so Core Kubernetes execution never depends on optional Fleet packages (H-01).
func NewKubernetesDriverFromConfig(ctx context.Context, cfg config.RuntimeKubernetesConfig) (*k8sdriver.Driver, k8sdriver.ClusterHealth, error) {
	drv, _, health, err := NewKubernetesDriverAndClientFromConfig(ctx, cfg)
	return drv, health, err
}

// NewKubernetesDriverAndClientFromConfig constructs both the fail-closed
// Kubernetes Driver and its authenticated RESTClient (which also satisfies
// driver/kubernetes.SecretClient for HA K8sSecretManager provisioning).
func NewKubernetesDriverAndClientFromConfig(ctx context.Context, cfg config.RuntimeKubernetesConfig) (*k8sdriver.Driver, *k8sdriver.RESTClient, k8sdriver.ClusterHealth, error) {
	var (
		restCfg k8sdriver.RESTClientConfig
		err     error
	)
	if cfg.InCluster {
		restCfg, err = k8sdriver.InClusterRESTClientConfig()
		if err != nil {
			return nil, nil, k8sdriver.ClusterHealth{}, err
		}
	} else {
		restCfg = k8sdriver.RESTClientConfig{
			BaseURL:         cfg.APIBaseURL,
			BearerTokenFile: cfg.BearerTokenFile,
			CACertFile:      cfg.CACertFile,
		}
	}
	restClient, err := k8sdriver.NewRESTClient(restCfg)
	if err != nil {
		return nil, nil, k8sdriver.ClusterHealth{}, err
	}

	caps := multitenant.RuntimeCapabilities{
		PreferredHardenedK8sClass: cfg.HardenedRuntimeClass,
		PreferredMicroVMK8sClass:  cfg.MicroVMRuntimeClass,
	}
	if !cfg.VerifyRuntimeClasses {
		// When live discovery is explicitly disabled (e.g., offline or air-gapped
		// test harnesses), seed the configured classes rather than silently
		// leaving the driver incapable of scheduling its configured defaults (M-06).
		hardened := strings.TrimSpace(cfg.HardenedRuntimeClass)
		if hardened == "" {
			hardened = "gvisor"
		}
		microvm := strings.TrimSpace(cfg.MicroVMRuntimeClass)
		if microvm == "" {
			microvm = "kata-clh"
		}
		caps.K8sRuntimeClasses = []string{hardened, microvm}
	}

	drv, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:           cfg.Namespace,
		ControllerID:        cfg.ControllerID,
		Client:              restClient,
		PVCVerifier:         restClient,
		RuntimeCapabilities: caps,
	})
	if err != nil {
		return nil, nil, k8sdriver.ClusterHealth{}, err
	}
	var health k8sdriver.ClusterHealth
	if cfg.VerifyRuntimeClasses {
		opTimeout := time.Duration(cfg.OperationTimeoutSeconds) * time.Second
		if opTimeout <= 0 {
			opTimeout = 30 * time.Second
		}
		probeCtx, cancel := context.WithTimeout(ctx, opTimeout)
		defer cancel()
		health, err = drv.DiscoverAndVerifyCluster(probeCtx)
		if err != nil {
			return nil, nil, health, fmt.Errorf("verify kubernetes cluster capabilities: %w", err)
		}
		defaultIso, pErr := multitenant.ParseIsolationProfile(cfg.DefaultIsolationProfile)
		if pErr != nil {
			return nil, nil, health, fmt.Errorf("invalid default_isolation_profile: %w", pErr)
		}
		if err := drv.SupportsIsolationProfile(defaultIso); err != nil {
			return nil, nil, health, fmt.Errorf("cluster lacks configured default_isolation_profile %q: %w", defaultIso, err)
		}
	}
	return drv, restClient, health, nil
}
