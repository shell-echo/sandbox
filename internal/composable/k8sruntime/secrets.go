package k8sruntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

const (
	secretKeyCallerPub      = "caller.pub"
	secretKeyCallerPriv     = "caller.priv"
	secretKeyServerPub      = "server.pub"
	secretKeyServerPriv     = "server.priv"
	secretKeyBootstrapToken = "token"
	secretKeyInstanceID     = "instance_id"
	secretKeyBootGeneration = "boot_generation"

	maxCachedSlotKeys = 1024
)

// K8sSecretManagerConfig configures a Kubernetes Secret-backed
// SecretProvisioner and SlotKeyResolver suitable for multi-replica HA control
// planes.
//
// Secret layout per (tenant, workspace, slot, slot_generation):
//   - sbx-auth-<hash>: mounted ONLY in supervisor (caller.pub, server.priv)
//   - sbx-boot-<hash>: mounted RO in supervisor + worker (token)
//   - sbx-ctrl-<hash>: NEVER mounted in any Pod; read only by control-plane
//     replicas to hydrate SlotKeyMaterial (caller.priv, server.pub, instance_id,
//     boot_generation) across restarts and HA peers.
type K8sSecretManagerConfig struct {
	Client                         k8sdriver.SecretClient
	Namespace                      string
	ControllerID                   string
	SupervisorTLSSecretName        string // optional pre-provisioned TLS Secret name
	SupervisorTLSRequireClientAuth bool
}

type slotKeyCacheID struct {
	tenantID    string
	workspaceID string
	slotID      string
	slotGen     uint64
}

// K8sSecretManager implements both SecretProvisioner and
// driver/kubernetes.SlotKeyResolver backed by Kubernetes Core v1 Secrets.
type K8sSecretManager struct {
	client             k8sdriver.SecretClient
	namespace          string
	controllerID       string
	tlsSecretName      string
	tlsRequireClientCA bool

	mu    sync.RWMutex
	cache map[slotKeyCacheID]k8sdriver.SlotKeyMaterial
}

// NewK8sSecretManager constructs a validated Kubernetes Secret-backed
// SecretProvisioner and SlotKeyResolver.
func NewK8sSecretManager(cfg K8sSecretManagerConfig) (*K8sSecretManager, error) {
	if cfg.Client == nil {
		return nil, errors.New("k8s secret manager requires driver/kubernetes.SecretClient")
	}
	ns := strings.TrimSpace(cfg.Namespace)
	ctrl := strings.TrimSpace(cfg.ControllerID)
	if ns == "" || ctrl == "" {
		return nil, errors.New("k8s secret manager requires namespace and controller_id")
	}
	tlsName := strings.TrimSpace(cfg.SupervisorTLSSecretName)
	if cfg.SupervisorTLSRequireClientAuth && tlsName == "" {
		return nil, errors.New("supervisor_tls_secret_name is required when supervisor_tls_require_client_auth is enabled")
	}
	return &K8sSecretManager{
		client:             cfg.Client,
		namespace:          ns,
		controllerID:       ctrl,
		tlsSecretName:      tlsName,
		tlsRequireClientCA: cfg.SupervisorTLSRequireClientAuth,
		cache:              make(map[slotKeyCacheID]k8sdriver.SlotKeyMaterial),
	}, nil
}

func shortHash8(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// DeterministicSlotSecretNames derives collision-free RFC 1123 Kubernetes
// Secret names bound to (tenantID, workspaceID, slotID, slotGen).
func DeterministicSlotSecretNames(tenantID, workspaceID, slotID string, slotGen uint64) (authName, bootName, ctrlName string) {
	h := shortHash8(tenantID + "\x00" + workspaceID + "\x00" + slotID + "\x00" + strconv.FormatUint(slotGen, 10))
	return "sbx-auth-" + h, "sbx-boot-" + h, "sbx-ctrl-" + h
}

func (m *K8sSecretManager) ownershipLabels(tenantID, workspaceID, slotID string, slotGen uint64) map[string]string {
	return map[string]string{
		k8sdriver.LabelManaged:        "true",
		k8sdriver.LabelControllerID:   m.controllerID,
		k8sdriver.LabelTenantHash:     shortHash8(tenantID),
		k8sdriver.LabelWorkspaceHash:  shortHash8(tenantID + "/" + workspaceID),
		k8sdriver.LabelSlotHash:       shortHash8(tenantID + "\x00" + workspaceID + "\x00" + slotID),
		k8sdriver.LabelSlotGeneration: strconv.FormatUint(slotGen, 10),
	}
}

func (m *K8sSecretManager) verifyOwnershipLabels(labels map[string]string, tenantID, workspaceID, slotID string, slotGen uint64) error {
	want := m.ownershipLabels(tenantID, workspaceID, slotID, slotGen)
	for k, v := range want {
		if labels[k] != v {
			return k8sdriver.ErrOwnershipMismatch
		}
	}
	return nil
}

func cloneSlotKeyMaterial(mat k8sdriver.SlotKeyMaterial) k8sdriver.SlotKeyMaterial {
	out := k8sdriver.SlotKeyMaterial{
		InstanceID:     mat.InstanceID,
		BootGeneration: mat.BootGeneration,
	}
	if len(mat.CallerPrivKey) > 0 {
		out.CallerPrivKey = append(ed25519.PrivateKey(nil), mat.CallerPrivKey...)
	}
	if len(mat.ServerPubKey) > 0 {
		out.ServerPubKey = append(ed25519.PublicKey(nil), mat.ServerPubKey...)
	}
	return out
}

func decodeControlSecretMaterial(sec k8sdriver.SecretSpec) (k8sdriver.SlotKeyMaterial, error) {
	instID := strings.TrimSpace(string(sec.Data[secretKeyInstanceID]))
	bootGen := strings.TrimSpace(string(sec.Data[secretKeyBootGeneration]))
	if instID == "" || bootGen == "" {
		return k8sdriver.SlotKeyMaterial{}, errors.New("slot control secret missing identity metadata")
	}
	callerPrivRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sec.Data[secretKeyCallerPriv])))
	if err != nil || len(callerPrivRaw) != ed25519.PrivateKeySize {
		return k8sdriver.SlotKeyMaterial{}, errors.New("slot control secret contains invalid caller key")
	}
	serverPubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sec.Data[secretKeyServerPub])))
	if err != nil || len(serverPubRaw) != ed25519.PublicKeySize {
		return k8sdriver.SlotKeyMaterial{}, errors.New("slot control secret contains invalid server key")
	}
	return k8sdriver.SlotKeyMaterial{
		InstanceID:     instID,
		BootGeneration: bootGen,
		CallerPrivKey:  ed25519.PrivateKey(callerPrivRaw),
		ServerPubKey:   ed25519.PublicKey(serverPubRaw),
	}, nil
}

func (m *K8sSecretManager) cachePut(key slotKeyCacheID, mat k8sdriver.SlotKeyMaterial) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.cache) >= maxCachedSlotKeys {
		// Evict one arbitrary stale entry to keep cache strictly bounded.
		for k := range m.cache {
			if k != key {
				delete(m.cache, k)
				break
			}
		}
	}
	m.cache[key] = cloneSlotKeyMaterial(mat)
}

func (m *K8sSecretManager) cacheGet(key slotKeyCacheID) (k8sdriver.SlotKeyMaterial, bool) {
	m.mu.RLock()
	mat, ok := m.cache[key]
	m.mu.RUnlock()
	if !ok {
		return k8sdriver.SlotKeyMaterial{}, false
	}
	return cloneSlotKeyMaterial(mat), true
}

func (m *K8sSecretManager) cacheDelete(key slotKeyCacheID) {
	m.mu.Lock()
	delete(m.cache, key)
	m.mu.Unlock()
}

// EnsureSlotSecrets generates fresh per-slot Ed25519 keypairs and a one-time
// bootstrap token, stores them in three isolated immutable Kubernetes Secrets
// (auth, bootstrap, and control-plane-only), and returns the Pod mount names.
func (m *K8sSecretManager) EnsureSlotSecrets(
	ctx context.Context,
	tenantID, workspaceID, slotID string,
	slotGen uint64,
	instanceID, bootGen string,
) (SlotSecrets, error) {
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return SlotSecrets{}, err
	}
	if err := instance.ValidateID(slotID); err != nil {
		return SlotSecrets{}, err
	}
	if slotGen == 0 || strings.TrimSpace(instanceID) == "" || strings.TrimSpace(bootGen) == "" {
		return SlotSecrets{}, errors.New("slot_generation, instance_id, and boot_generation are required")
	}

	authName, bootName, ctrlName := DeterministicSlotSecretNames(tenantID, workspaceID, slotID, slotGen)
	labels := m.ownershipLabels(tenantID, workspaceID, slotID, slotGen)

	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SlotSecrets{}, errors.New("generate slot caller keypair failed")
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SlotSecrets{}, errors.New("generate slot server keypair failed")
	}
	bootToken, err := randomHexToken(32)
	if err != nil {
		return SlotSecrets{}, errors.New("generate slot bootstrap token failed")
	}

	// Note: cmd/sandbox-pod-runtime/supervisor.go reads base64 text from the
	// projected files /run/secrets/auth/{caller.pub,server.priv}, so store the
	// base64-encoded key bytes inside SecretSpec.Data (RESTClient base64-encodes
	// SecretSpec.Data once more for the K8s API wire representation).
	authSpec := k8sdriver.SecretSpec{
		Name:      authName,
		Namespace: m.namespace,
		Type:      "Opaque",
		Labels:    labels,
		Immutable: true,
		Data: map[string][]byte{
			secretKeyCallerPub:  []byte(base64.StdEncoding.EncodeToString(callerPub)),
			secretKeyServerPriv: []byte(base64.StdEncoding.EncodeToString(serverPriv)),
		},
	}
	bootSpec := k8sdriver.SecretSpec{
		Name:      bootName,
		Namespace: m.namespace,
		Type:      "Opaque",
		Labels:    labels,
		Immutable: true,
		Data: map[string][]byte{
			secretKeyBootstrapToken: []byte(bootToken),
		},
	}
	ctrlSpec := k8sdriver.SecretSpec{
		Name:      ctrlName,
		Namespace: m.namespace,
		Type:      "Opaque",
		Labels:    labels,
		Immutable: true,
		Data: map[string][]byte{
			secretKeyCallerPriv:     []byte(base64.StdEncoding.EncodeToString(callerPriv)),
			secretKeyServerPub:      []byte(base64.StdEncoding.EncodeToString(serverPub)),
			secretKeyInstanceID:     []byte(strings.TrimSpace(instanceID)),
			secretKeyBootGeneration: []byte(strings.TrimSpace(bootGen)),
		},
	}

	created := make([]string, 0, 3)
	rollback := func() {
		cleanCtx := context.WithoutCancel(ctx)
		for i := len(created) - 1; i >= 0; i-- {
			_ = m.client.DeleteSecret(cleanCtx, m.namespace, created[i])
		}
	}

	if err := m.client.CreateSecret(ctx, authSpec); err != nil {
		if errors.Is(err, k8sdriver.ErrSecretAlreadyExists) {
			return m.verifyExistingSlotSecrets(ctx, tenantID, workspaceID, slotID, slotGen, instanceID, bootGen, authName, bootName, ctrlName)
		}
		return SlotSecrets{}, fmt.Errorf("create supervisor auth secret: %w", err)
	}
	created = append(created, authName)

	if err := m.client.CreateSecret(ctx, bootSpec); err != nil {
		rollback()
		return SlotSecrets{}, fmt.Errorf("create bootstrap token secret: %w", err)
	}
	created = append(created, bootName)

	if err := m.client.CreateSecret(ctx, ctrlSpec); err != nil {
		rollback()
		return SlotSecrets{}, fmt.Errorf("create control-plane key secret: %w", err)
	}
	created = append(created, ctrlName)

	m.cachePut(slotKeyCacheID{
		tenantID:    tenantID,
		workspaceID: workspaceID,
		slotID:      slotID,
		slotGen:     slotGen,
	}, k8sdriver.SlotKeyMaterial{
		InstanceID:     strings.TrimSpace(instanceID),
		BootGeneration: strings.TrimSpace(bootGen),
		CallerPrivKey:  callerPriv,
		ServerPubKey:   serverPub,
	})

	return SlotSecrets{
		SupervisorAuthSecretName:       authName,
		BootstrapTokenSecretName:       bootName,
		SupervisorTLSSecretName:        m.tlsSecretName,
		SupervisorTLSRequireClientAuth: m.tlsRequireClientCA,
	}, nil
}

func (m *K8sSecretManager) verifyExistingSlotSecrets(
	ctx context.Context,
	tenantID, workspaceID, slotID string,
	slotGen uint64,
	instanceID, bootGen string,
	authName, bootName, ctrlName string,
) (SlotSecrets, error) {
	ctrlSec, err := m.client.GetSecret(ctx, m.namespace, ctrlName)
	if err != nil {
		return SlotSecrets{}, fmt.Errorf("verify existing slot control secret: %w", err)
	}
	if err := m.verifyOwnershipLabels(ctrlSec.Labels, tenantID, workspaceID, slotID, slotGen); err != nil {
		return SlotSecrets{}, err
	}
	mat, err := decodeControlSecretMaterial(ctrlSec)
	if err != nil {
		return SlotSecrets{}, err
	}
	if mat.InstanceID != strings.TrimSpace(instanceID) || mat.BootGeneration != strings.TrimSpace(bootGen) {
		return SlotSecrets{}, k8sdriver.ErrOwnershipMismatch
	}
	m.cachePut(slotKeyCacheID{
		tenantID:    tenantID,
		workspaceID: workspaceID,
		slotID:      slotID,
		slotGen:     slotGen,
	}, mat)
	return SlotSecrets{
		SupervisorAuthSecretName:       authName,
		BootstrapTokenSecretName:       bootName,
		SupervisorTLSSecretName:        m.tlsSecretName,
		SupervisorTLSRequireClientAuth: m.tlsRequireClientCA,
	}, nil
}

// ResolveSlotKeys implements driver/kubernetes.SlotKeyResolver, returning the
// caller private key, server public key, instance ID, and boot generation for
// a verified slot generation (hydrating from Kubernetes Secret on cache miss
// for seamless multi-replica HA).
func (m *K8sSecretManager) ResolveSlotKeys(
	ctx context.Context,
	tenantID, workspaceID, slotID string,
	slotGen uint64,
	expectedPodUID string,
) (k8sdriver.SlotKeyMaterial, error) {
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return k8sdriver.SlotKeyMaterial{}, err
	}
	if err := instance.ValidateID(slotID); err != nil {
		return k8sdriver.SlotKeyMaterial{}, err
	}
	if slotGen == 0 || strings.TrimSpace(expectedPodUID) == "" {
		return k8sdriver.SlotKeyMaterial{}, errors.New("slot_generation and expected_pod_uid are required")
	}

	cacheKey := slotKeyCacheID{
		tenantID:    tenantID,
		workspaceID: workspaceID,
		slotID:      slotID,
		slotGen:     slotGen,
	}
	if mat, ok := m.cacheGet(cacheKey); ok {
		return mat, nil
	}

	_, _, ctrlName := DeterministicSlotSecretNames(tenantID, workspaceID, slotID, slotGen)
	sec, err := m.client.GetSecret(ctx, m.namespace, ctrlName)
	if err != nil {
		return k8sdriver.SlotKeyMaterial{}, fmt.Errorf("fetch slot control secret: %w", err)
	}
	if err := m.verifyOwnershipLabels(sec.Labels, tenantID, workspaceID, slotID, slotGen); err != nil {
		return k8sdriver.SlotKeyMaterial{}, err
	}
	mat, err := decodeControlSecretMaterial(sec)
	if err != nil {
		return k8sdriver.SlotKeyMaterial{}, err
	}
	m.cachePut(cacheKey, mat)
	return cloneSlotKeyMaterial(mat), nil
}

// CleanupSlotSecrets deletes all three per-slot Kubernetes Secrets and evicts
// the local cache entry. Missing secrets are treated as already cleaned up.
func (m *K8sSecretManager) CleanupSlotSecrets(
	ctx context.Context,
	tenantID, workspaceID, slotID string,
	slotGen uint64,
) error {
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return err
	}
	if err := instance.ValidateID(slotID); err != nil {
		return err
	}
	if slotGen == 0 {
		return errors.New("slot_generation must be positive")
	}

	m.cacheDelete(slotKeyCacheID{
		tenantID:    tenantID,
		workspaceID: workspaceID,
		slotID:      slotID,
		slotGen:     slotGen,
	})

	authName, bootName, ctrlName := DeterministicSlotSecretNames(tenantID, workspaceID, slotID, slotGen)
	var errs []error
	for _, name := range []string{authName, bootName, ctrlName} {
		if err := m.client.DeleteSecret(ctx, m.namespace, name); err != nil && !errors.Is(err, k8sdriver.ErrSecretNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

var (
	_ SecretProvisioner         = (*K8sSecretManager)(nil)
	_ k8sdriver.SlotKeyResolver = (*K8sSecretManager)(nil)
)
