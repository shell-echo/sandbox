package kubernetes

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

// SlotKeyMaterial supplies the mutual Ed25519 authentication keys and boot
// identity for one sandbox-pod-runtime Pod.
type SlotKeyMaterial struct {
	InstanceID     string
	BootGeneration string
	CallerPrivKey  ed25519.PrivateKey
	ServerPubKey   ed25519.PublicKey
}

// SlotKeyResolver retrieves the caller/server Ed25519 keys for a verified slot
// bound to the API-server-verified expectedPodUID from a control-plane key
// store or secret manager (H-04).
type SlotKeyResolver interface {
	ResolveSlotKeys(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, expectedPodUID string) (SlotKeyMaterial, error)
}

// RuntimePodExecutorConfig configures a Pod-UID-pinned RuntimePodExecutor.
type RuntimePodExecutorConfig struct {
	Driver                *Driver
	Keys                  SlotKeyResolver
	Scheme                string // "https" (required for production end-to-end zero-byte IP-reuse safety) or "http" (dev/in-cluster Ed25519-signed only)
	RequireTLS            bool   // when true, fails closed unless Scheme == "https" (C-03)
	RequireIdentityAnchor bool   // when true, fails closed unless Driver holds a registered SlotIdentityAnchor (H-01)
	HTTPClient            *http.Client
	ChunkSize             int64
	EndpointAddress       func(ep SupervisorEndpoint) string // optional test hook overriding host:port
}

// RuntimePodExecutor bridges Kubernetes Pod lifecycle/discovery (Driver) with
// mutually authenticated Ed25519 in-Pod supervisor RPC (podruntime/client).
//
// Security invariants:
//   - Every call resolves the live Pod's verified UID, ownership labels,
//     RuntimeClass, and creation-time identity anchor (including InstanceID and
//     BootGeneration parity against SlotKeyMaterial, H-01).
//   - Before returning any client or transmitting any command, env, or file
//     body, RuntimePodExecutor executes a zero-body VerifyPeerIdentity
//     handshake pinned to X-Sandbox-Pod-UID == ep.PodUID + ServerPubKey.
//   - End-to-end zero-byte payload protection across mid-connection Pod IP
//     reuse requires TLS/mTLS (RequireTLS: true, Scheme: "https", C-03).
//     Plaintext HTTP provides pre-flight verification + mutual per-request
//     Ed25519 authentication, not transport-layer protection across mid-flight
//     TCP reconnection.
//   - Restore-phase Pods in StateRestoreReady use RestoreClientForSlot, which
//     exposes ONLY workspace hydration and StateReady transition RPCs (C-01).
type RuntimePodExecutor struct {
	driver          *Driver
	keys            SlotKeyResolver
	scheme          string
	requireAnchor   bool
	httpClient      *http.Client
	chunkSize       int64
	endpointAddress func(ep SupervisorEndpoint) string
}

// NewProductionRuntimePodExecutor constructs a fail-closed production
// RuntimePodExecutor requiring HTTPS transport (RequireTLS: true) and mandatory
// creation-time SlotIdentityAnchor verification (RequireIdentityAnchor: true).
func NewProductionRuntimePodExecutor(cfg RuntimePodExecutorConfig) (*RuntimePodExecutor, error) {
	cfg.RequireTLS = true
	if strings.TrimSpace(cfg.Scheme) == "" {
		cfg.Scheme = "https"
	}
	cfg.RequireIdentityAnchor = true
	return NewRuntimePodExecutor(cfg)
}

func NewRuntimePodExecutor(cfg RuntimePodExecutorConfig) (*RuntimePodExecutor, error) {
	if cfg.Driver == nil || cfg.Keys == nil {
		return nil, errors.New("kubernetes runtime pod executor requires driver and key resolver")
	}
	scheme := strings.ToLower(strings.TrimSpace(cfg.Scheme))
	if scheme == "" {
		if cfg.RequireTLS {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("invalid supervisor scheme %q (must be http or https)", cfg.Scheme)
	}
	if cfg.RequireTLS && scheme != "https" {
		return nil, errors.New("kubernetes runtime pod executor requires https when RequireTLS is enabled")
	}
	return &RuntimePodExecutor{
		driver:          cfg.Driver,
		keys:            cfg.Keys,
		scheme:          scheme,
		requireAnchor:   cfg.RequireIdentityAnchor,
		httpClient:      cfg.HTTPClient,
		chunkSize:       cfg.ChunkSize,
		endpointAddress: cfg.EndpointAddress,
	}, nil
}

func (e *RuntimePodExecutor) buildVerifiedClient(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, ep SupervisorEndpoint) (*podclient.Client, error) {
	anchor, hasAnchor := e.driver.LookupSlotAnchor(tenantID, workspaceID, slotID, slotGen)
	if !hasAnchor && e.requireAnchor {
		return nil, fmt.Errorf("%w: slot %q generation %d has no creation-time anchor", ErrIdentityAnchorMissing, slotID, slotGen)
	}
	keys, err := e.keys.ResolveSlotKeys(ctx, tenantID, workspaceID, slotID, slotGen, ep.PodUID)
	if err != nil {
		return nil, fmt.Errorf("resolve slot keys: %w", err)
	}
	// H-01: Verify resolved key material matches the creation-time anchor's
	// PodUID, InstanceID, and BootGeneration. When RequireIdentityAnchor is
	// enabled, ALL three fields must be non-empty in the anchor (fail closed).
	if hasAnchor {
		if e.requireAnchor && (strings.TrimSpace(anchor.PodUID) == "" || strings.TrimSpace(anchor.InstanceID) == "" || strings.TrimSpace(anchor.BootGeneration) == "") {
			return nil, fmt.Errorf("%w: slot %q generation %d has incomplete identity anchor", ErrIdentityAnchorMissing, slotID, slotGen)
		}
		if anchor.PodUID != "" && ep.PodUID != anchor.PodUID {
			return nil, fmt.Errorf("%w: endpoint pod uid %q != anchored uid %q", ErrPodUIDMismatch, ep.PodUID, anchor.PodUID)
		}
		if anchor.InstanceID != "" && keys.InstanceID != anchor.InstanceID {
			return nil, fmt.Errorf("%w: slot key instance_id %q != anchored %q", ErrOwnershipMismatch, keys.InstanceID, anchor.InstanceID)
		}
		if anchor.BootGeneration != "" && keys.BootGeneration != anchor.BootGeneration {
			return nil, fmt.Errorf("%w: slot key boot_generation %q != anchored %q", ErrOwnershipMismatch, keys.BootGeneration, anchor.BootGeneration)
		}
	}
	addr := net.JoinHostPort(ep.PodIP, strconv.Itoa(ep.Port))
	if e.endpointAddress != nil {
		addr = e.endpointAddress(ep)
	}
	cli, err := podclient.New(podclient.Config{
		BaseURL:        e.scheme + "://" + addr,
		InstanceID:     keys.InstanceID,
		PodUID:         ep.PodUID,
		BootGeneration: keys.BootGeneration,
		CallerPrivKey:  keys.CallerPrivKey,
		ServerPubKey:   keys.ServerPubKey,
		HTTPClient:     e.httpClient,
		ChunkSize:      e.chunkSize,
	})
	if err != nil {
		return nil, err
	}
	// Pre-flight zero-body Ed25519 + PodUID identity check BEFORE returning the
	// client so no sensitive command, env, or file body is ever transmitted to
	// a mismatched or IP-reused peer (C-02).
	if err := cli.VerifyPeerIdentity(ctx); err != nil {
		return nil, fmt.Errorf("peer identity verification failed before payload transmission: %w", err)
	}
	return cli, nil
}

// ClientForSlot resolves a verified Running+Ready supervisor endpoint,
// verifies peer Ed25519 + PodUID identity with a zero-body handshake, and
// returns a Pod-UID-pinned podruntime/client.Client.
func (e *RuntimePodExecutor) ClientForSlot(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (*podclient.Client, SupervisorEndpoint, error) {
	ep, err := e.driver.ResolveSupervisorEndpoint(ctx, tenantID, workspaceID, slotID, slotGen)
	if err != nil {
		return nil, SupervisorEndpoint{}, err
	}
	cli, err := e.buildVerifiedClient(ctx, tenantID, workspaceID, slotID, slotGen, ep)
	if err != nil {
		return nil, SupervisorEndpoint{}, err
	}
	return cli, ep, nil
}

// RestoreClient exposes ONLY workspace hydration, receipt/epoch configuration,
// and StateReady transition operations for a freshly booted supervisor in
// StateRestoreReady (C-01). Arbitrary Exec/file mutation is intentionally absent.
type RestoreClient struct {
	raw *podclient.Client
}

func (r *RestoreClient) ProbeRestoreReady(ctx context.Context) error {
	return r.raw.ProbeRestoreReady(ctx)
}

func (r *RestoreClient) WorkspaceState(ctx context.Context) (podws.CoordinatorState, error) {
	return r.raw.WorkspaceState(ctx)
}

func (r *RestoreClient) ConfigureEpoch(ctx context.Context, wsID string, epoch, baseWorkRev, observedUploadsRev int64, enableWrites bool) (podws.CoordinatorState, error) {
	return r.raw.ConfigureEpoch(ctx, wsID, epoch, baseWorkRev, observedUploadsRev, enableWrites)
}

func (r *RestoreClient) ApplyReceipt(ctx context.Context, receipt podws.CommitReceipt) (podws.CoordinatorState, error) {
	return r.raw.ApplyReceipt(ctx, receipt)
}

func (r *RestoreClient) ExportManifest(ctx context.Context, mode, wsID string, excludeDirs []string, enforceCaseFold, allowSkipUnsupported bool) (podclient.ExportManifestResponse, error) {
	return r.raw.ExportManifest(ctx, mode, wsID, excludeDirs, enforceCaseFold, allowSkipUnsupported)
}

func (r *RestoreClient) UploadImportChunk(ctx context.Context, uploadID, relPath string, offset int64, data []byte) error {
	return r.raw.UploadImportChunk(ctx, uploadID, relPath, offset, data)
}

func (r *RestoreClient) ImportProgress(ctx context.Context, uploadID string) (podws.UploadSessionInfo, error) {
	return r.raw.ImportProgress(ctx, uploadID)
}

func (r *RestoreClient) AbortImport(ctx context.Context, uploadID string) error {
	return r.raw.AbortImport(ctx, uploadID)
}

func (r *RestoreClient) CommitImport(ctx context.Context, req podclient.ImportCommitRequest) error {
	return r.raw.CommitImport(ctx, req)
}

// SetStateReady transitions a restored supervisor from StateRestoreReady to
// StateReady so Kubernetes /readyz becomes Ready=True and normal execution opens.
func (r *RestoreClient) SetStateReady(ctx context.Context) error {
	return r.raw.SetState(ctx, podboot.StateReady)
}

// RestoreClientForSlot resolves a Running (not-yet-Ready) supervisor endpoint,
// probes /restore-ready, performs a zero-body Ed25519 + PodUID peer identity
// handshake, and returns a restricted *RestoreClient (C-01, C-02).
func (e *RuntimePodExecutor) RestoreClientForSlot(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (*RestoreClient, SupervisorEndpoint, error) {
	ep, err := e.driver.ResolveRestoreEndpoint(ctx, tenantID, workspaceID, slotID, slotGen)
	if err != nil {
		return nil, SupervisorEndpoint{}, err
	}
	cli, err := e.buildVerifiedClient(ctx, tenantID, workspaceID, slotID, slotGen, ep)
	if err != nil {
		return nil, SupervisorEndpoint{}, err
	}
	if err := cli.ProbeRestoreReady(ctx); err != nil {
		return nil, SupervisorEndpoint{}, fmt.Errorf("supervisor not restore-ready: %w", err)
	}
	return &RestoreClient{raw: cli}, ep, nil
}

// ExecInSlot executes one signed command inside a verified Running+Ready slot Pod.
func (e *RuntimePodExecutor) ExecInSlot(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, req podexec.Request) (podexec.Result, error) {
	cli, _, err := e.ClientForSlot(ctx, tenantID, workspaceID, slotID, slotGen)
	if err != nil {
		return podexec.Result{}, err
	}
	return cli.Exec(ctx, req)
}

// LookupExecInSlot queries the supervisor-private receipt ledger for an
// operation without re-executing the command.
func (e *RuntimePodExecutor) LookupExecInSlot(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, operationID string) (podexec.Result, error) {
	cli, _, err := e.ClientForSlot(ctx, tenantID, workspaceID, slotID, slotGen)
	if err != nil {
		return podexec.Result{}, err
	}
	return cli.Lookup(ctx, operationID)
}

// CancelExecInSlot cancels an in-flight command inside the verified slot Pod.
func (e *RuntimePodExecutor) CancelExecInSlot(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, operationID string) error {
	cli, _, err := e.ClientForSlot(ctx, tenantID, workspaceID, slotID, slotGen)
	if err != nil {
		return err
	}
	return cli.Cancel(ctx, operationID)
}

func validateWorkspaceSyncScope(tenantID, srcWorkspaceID, dstWorkspaceID string, opts podclient.SyncOptions) error {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(srcWorkspaceID) == "" || strings.TrimSpace(dstWorkspaceID) == "" {
		return errors.New("tenant_id, src_workspace_id, and dst_workspace_id are required for cross-node workspace sync")
	}
	if srcWorkspaceID != dstWorkspaceID {
		return fmt.Errorf("%w: cross-workspace sync rejected (%q != %q)", ErrOwnershipMismatch, srcWorkspaceID, dstWorkspaceID)
	}
	if strings.TrimSpace(opts.WorkspaceID) != srcWorkspaceID {
		return fmt.Errorf("%w: sync opts.WorkspaceID %q does not match bound workspace %q", ErrOwnershipMismatch, opts.WorkspaceID, srcWorkspaceID)
	}
	return nil
}

// SyncWorkspaceBetweenSlots performs an incremental, resumable, Pod-UID-pinned
// cross-node workspace sync between two verified Running+Ready Pods of the same
// tenant and workspace (ADR 0063, M-11).
func (e *RuntimePodExecutor) SyncWorkspaceBetweenSlots(
	ctx context.Context,
	tenantID, srcWorkspaceID, srcSlotID string, srcGen uint64,
	dstWorkspaceID, dstSlotID string, dstGen uint64,
	opts podclient.SyncOptions,
) (podclient.SyncStats, error) {
	if err := validateWorkspaceSyncScope(tenantID, srcWorkspaceID, dstWorkspaceID, opts); err != nil {
		return podclient.SyncStats{}, err
	}
	srcCli, _, err := e.ClientForSlot(ctx, tenantID, srcWorkspaceID, srcSlotID, srcGen)
	if err != nil {
		return podclient.SyncStats{}, fmt.Errorf("resolve source pod client: %w", err)
	}
	dstCli, _, err := e.ClientForSlot(ctx, tenantID, dstWorkspaceID, dstSlotID, dstGen)
	if err != nil {
		return podclient.SyncStats{}, fmt.Errorf("resolve destination pod client: %w", err)
	}
	return syncWithSourceConsistencyCheck(ctx, srcCli, dstCli, opts)
}

// SyncWorkspaceToRestoreSlot migrates a workspace from a verified Running+Ready
// source Pod into a freshly booted destination Pod in StateRestoreReady,
// verifying source quiescence/manifest stability across transfer (C-01, M-11).
func (e *RuntimePodExecutor) SyncWorkspaceToRestoreSlot(
	ctx context.Context,
	tenantID, workspaceID, srcSlotID string, srcGen uint64,
	dstSlotID string, dstGen uint64,
	opts podclient.SyncOptions,
) (podclient.SyncStats, error) {
	if err := validateWorkspaceSyncScope(tenantID, workspaceID, workspaceID, opts); err != nil {
		return podclient.SyncStats{}, err
	}
	srcCli, _, err := e.ClientForSlot(ctx, tenantID, workspaceID, srcSlotID, srcGen)
	if err != nil {
		return podclient.SyncStats{}, fmt.Errorf("resolve source pod client: %w", err)
	}
	dstRestore, _, err := e.RestoreClientForSlot(ctx, tenantID, workspaceID, dstSlotID, dstGen)
	if err != nil {
		return podclient.SyncStats{}, fmt.Errorf("resolve destination restore client: %w", err)
	}
	return syncWithSourceConsistencyCheck(ctx, srcCli, dstRestore.raw, opts)
}

func syncWithSourceConsistencyCheck(ctx context.Context, srcCli, dstCli *podclient.Client, opts podclient.SyncOptions) (podclient.SyncStats, error) {
	before, err := srcCli.ExportManifest(ctx, "strict_quiescent", opts.WorkspaceID, opts.ExcludeDirs, opts.EnforceCaseFold, opts.AllowSkipUnsupported)
	if err != nil {
		return podclient.SyncStats{}, fmt.Errorf("snapshot source manifest before sync: %w", err)
	}
	// M-16c: Always defer MarkReady on the destination until source manifest
	// stability has been re-verified post-transfer, then explicitly promote!
	wantReady := opts.MarkReady
	stagedOpts := opts
	stagedOpts.MarkReady = false
	stats, err := podclient.SyncWorkspaceCrossNode(ctx, srcCli, dstCli, stagedOpts)
	if err != nil {
		return stats, err
	}
	after, err := srcCli.ExportManifest(ctx, "strict_quiescent", opts.WorkspaceID, opts.ExcludeDirs, opts.EnforceCaseFold, opts.AllowSkipUnsupported)
	if err != nil {
		return stats, fmt.Errorf("verify source manifest stability after sync: %w", err)
	}
	if stats.SourceManifestSHA256 != before.Manifest.ManifestSHA256 ||
		after.Manifest.ManifestSHA256 != before.Manifest.ManifestSHA256 ||
		stats.SealedSeq != before.SealedSeq ||
		after.SealedSeq != before.SealedSeq {
		return stats, fmt.Errorf("%w: source workspace mutated during cross-node transfer (manifest or sealed seq changed)", ErrOwnershipMismatch)
	}
	if wantReady {
		if err := dstCli.SetState(ctx, "ready"); err != nil {
			return stats, fmt.Errorf("promote destination pod to ready after verified sync: %w", err)
		}
	}
	return stats, nil
}
