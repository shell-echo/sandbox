package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/erasure"
	"github.com/shell-echo/sandbox/internal/hibernation"
	"github.com/shell-echo/sandbox/server/api/router"
)

const soloHibernationNodeID = "solo-local"

// WorkspaceStoragePurger is the focused optional capability satisfied by
// storage/workspace.Manager (on physical-purge backends such as POSIX) to
// physically delete workspace storage and independently verify zero residual
// storage artifacts (C1, ADR 0062).
type WorkspaceStoragePurger interface {
	SupportsPhysicalPurge() bool
	PurgeWorkspaceStorage(ctx context.Context, tenantID, logicalWorkspaceID string) (removed int, err error)
	VerifyWorkspaceStorageAbsent(ctx context.Context, tenantID, logicalWorkspaceID string) (remaining int, err error)
}

type composableLifecycleRuntime struct {
	hibCoord     *hibernation.Coordinator
	hibSvc       router.ComposableHibernationService
	erasureCoord *erasure.Coordinator
	erasureSvc   router.ComposableErasureService
}

func (r *composableLifecycleRuntime) Close() error {
	if r == nil {
		return nil
	}
	var hibErr, eraseErr error
	if r.hibCoord != nil {
		hibErr = r.hibCoord.Close()
	}
	if r.erasureCoord != nil {
		eraseErr = r.erasureCoord.Close()
	}
	return errors.Join(hibErr, eraseErr)
}

func (r *composableLifecycleRuntime) ObserveLifecycleSummaries(ctx context.Context) (*composable.ObservedHibernationSummary, *composable.ObservedErasureSummary) {
	if r == nil {
		return nil, nil
	}
	var hibOut *composable.ObservedHibernationSummary
	if r.hibCoord != nil {
		s := r.hibCoord.Summary(ctx)
		hibOut = &composable.ObservedHibernationSummary{
			Available:        true,
			Healthy:          s.Healthy,
			Total:            s.Total,
			Ready:            s.Ready,
			Hibernating:      s.Hibernating,
			Hibernated:       s.Hibernated,
			Hydrating:        s.Hydrating,
			HibernateFailed:  s.HibernateFailed,
			RecoveryRequired: s.RecoveryRequired,
		}
	}
	var eraseOut *composable.ObservedErasureSummary
	if r.erasureCoord != nil {
		s := r.erasureCoord.Summary()
		eraseOut = &composable.ObservedErasureSummary{
			Available:        true,
			Healthy:          s.Healthy,
			InProgress:       s.InProgress,
			Completed:        s.Completed,
			RetainedReceipts: s.RetainedReceipts,
		}
	}
	return hibOut, eraseOut
}

// canonicalizeFuturePath resolves symlinks on the nearest existing ancestor so
// not-yet-created files under symlinked parent directories cannot bypass
// path-aliasing checks (M5).
func canonicalizeFuturePath(p string) string {
	clean := filepath.Clean(p)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	if realP, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(realP)
	}
	cur := clean
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if realAnc, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, realAnc)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return clean
}

func checkDistinctLifecyclePath(nameA, pathA, nameB, pathB string) error {
	if pathA == "" || pathB == "" {
		return nil
	}
	if err := checkDistinctPath(nameA, pathA, nameB, pathB); err != nil {
		return err
	}
	canonA := canonicalizeFuturePath(pathA)
	canonB := canonicalizeFuturePath(pathB)
	if canonA == canonB {
		return fmt.Errorf("%s must not alias %s", nameA, nameB)
	}
	// Reject file inside another subsystem's directory root or vice versa.
	if infoB, err := os.Stat(canonB); err == nil && infoB.IsDir() {
		if strings.HasPrefix(canonA, canonB+string(os.PathSeparator)) {
			return fmt.Errorf("%s must not reside inside %s", nameA, nameB)
		}
	}
	if infoA, err := os.Stat(canonA); err == nil && infoA.IsDir() {
		if strings.HasPrefix(canonB, canonA+string(os.PathSeparator)) {
			return fmt.Errorf("%s must not reside inside %s", nameB, nameA)
		}
	}
	return nil
}

func registerProtectedFileAndLock(protected map[string]string, label, path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	abs := canonicalizeFuturePath(path)
	protected[label] = abs
	protected[label+".lock"] = abs + ".lock"
}

func initComposableLifecycle(
	ctx context.Context,
	compCfg *config.ComposableConfig,
	repoCfg *config.RepositoryConfig,
	runtimeCfg *config.RuntimeConfig,
	srvCfg *config.ServerConfig,
	fleetCfg *config.FleetConfig,
	mgr *composable.Manager,
	storagePurger WorkspaceStoragePurger,
) (*composableLifecycleRuntime, error) {
	if compCfg == nil || (!compCfg.Hibernation.Enabled && !compCfg.Erasure.Enabled) {
		return nil, nil
	}
	if mgr == nil {
		return nil, errors.New("composable lifecycle requires an initialized composable manager")
	}

	// M5: Centralized registry of all store/credential/WAL/lock/storage paths.
	protected := make(map[string]string)
	if repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
		base := filepath.Clean(repoCfg.File.Path)
		registerProtectedFileAndLock(protected, "repository.file.path", base)
		registerProtectedFileAndLock(protected, "composable.store_path", base+".composable-state.json")
		registerProtectedFileAndLock(protected, "composable.legacy_store_path", base+".composable.json")
		registerProtectedFileAndLock(protected, "workspace_storage.bindings_path", base+".workspace-bindings.json")
	}
	if runtimeCfg != nil && runtimeCfg.Driver == config.RuntimeDockerDriver {
		if posixRoot := strings.TrimSpace(runtimeCfg.Docker.WorkspaceStorage.POSIX.Root); posixRoot != "" {
			protected["workspace_storage.posix.root"] = canonicalizeFuturePath(posixRoot)
		}
	}
	if snapDir := mgr.SnapshotStoreDir(); snapDir != "" {
		protected["composable.snapshots_dir"] = canonicalizeFuturePath(snapDir)
	}
	if srvCfg != nil && srvCfg.APIAuth.CredentialsFile != "" {
		registerProtectedFileAndLock(protected, "server.api_auth.credentials_file", srvCfg.APIAuth.CredentialsFile)
	}
	if fleetCfg != nil && fleetCfg.Auth.CredentialsFile != "" {
		registerProtectedFileAndLock(protected, "fleet.auth.credentials_file", fleetCfg.Auth.CredentialsFile)
	}
	if fleetCfg != nil && fleetCfg.AuditLogFile != "" {
		registerProtectedFileAndLock(protected, "fleet.audit_log_file", fleetCfg.AuditLogFile)
	}
	if compCfg.Quota.Enabled {
		qf := strings.TrimSpace(compCfg.Quota.StateFile)
		if qf == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			qf = filepath.Clean(repoCfg.File.Path) + ".composable-quota.json"
		}
		registerProtectedFileAndLock(protected, "composable.quota.state_file", qf)
	}
	if compCfg.Metering.Enabled {
		wf := strings.TrimSpace(compCfg.Metering.WALFile)
		if wf == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			wf = filepath.Clean(repoCfg.File.Path) + ".composable-usage.wal.jsonl"
		}
		registerProtectedFileAndLock(protected, "composable.metering.wal_file", wf)
	}

	checkAgainstProtected := func(label, filePath string) error {
		for otherLabel, otherPath := range protected {
			if err := checkDistinctLifecyclePath(label, filePath, otherLabel, otherPath); err != nil {
				return err
			}
			if err := checkDistinctLifecyclePath(label+".lock", filePath+".lock", otherLabel, otherPath); err != nil {
				return err
			}
		}
		return nil
	}

	var hibStateFile, eraseStateFile, eraseReceiptsFile string
	if compCfg.Hibernation.Enabled {
		if !mgr.SupportsSnapshots() {
			return nil, errors.New("composable.hibernation.enabled requires workspace snapshot support")
		}
		hibStateFile = strings.TrimSpace(compCfg.Hibernation.StateFile)
		if hibStateFile == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			abs, err := filepath.Abs(filepath.Clean(repoCfg.File.Path) + ".composable-hibernation.json")
			if err != nil {
				return nil, fmt.Errorf("resolve composable hibernation state file: %w", err)
			}
			hibStateFile = abs
		}
		if hibStateFile == "" {
			return nil, errors.New("composable.hibernation.enabled requires composable.hibernation.state_file or repository.driver=\"file\" for durable persistence")
		}
		if err := checkAgainstProtected("composable.hibernation.state_file", hibStateFile); err != nil {
			return nil, err
		}
		registerProtectedFileAndLock(protected, "composable.hibernation.state_file", hibStateFile)
	}

	if compCfg.Erasure.Enabled {
		// C1: Fail closed unless the active workspace storage backend supports
		// real physical deletion and independent absence verification!
		if storagePurger == nil || !storagePurger.SupportsPhysicalPurge() {
			return nil, errors.New("composable.erasure.enabled requires a workspace storage backend supporting verifiable physical purge (e.g. workspace_storage.mode=\"posix\")")
		}
		eraseStateFile = strings.TrimSpace(compCfg.Erasure.StateFile)
		if eraseStateFile == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			abs, err := filepath.Abs(filepath.Clean(repoCfg.File.Path) + ".composable-erasure.json")
			if err != nil {
				return nil, fmt.Errorf("resolve composable erasure state file: %w", err)
			}
			eraseStateFile = abs
		}
		if eraseStateFile == "" {
			return nil, errors.New("composable.erasure.enabled requires composable.erasure.state_file or repository.driver=\"file\" for durable persistence")
		}
		if err := checkAgainstProtected("composable.erasure.state_file", eraseStateFile); err != nil {
			return nil, err
		}
		registerProtectedFileAndLock(protected, "composable.erasure.state_file", eraseStateFile)

		eraseReceiptsFile = strings.TrimSpace(compCfg.Erasure.ReceiptsFile)
		if eraseReceiptsFile == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			abs, err := filepath.Abs(filepath.Clean(repoCfg.File.Path) + ".composable-erasure-receipts.jsonl")
			if err != nil {
				return nil, fmt.Errorf("resolve composable erasure receipts file: %w", err)
			}
			eraseReceiptsFile = abs
		}
		if eraseReceiptsFile == "" {
			return nil, errors.New("composable.erasure.enabled requires composable.erasure.receipts_file or repository.driver=\"file\" for durable receipt persistence")
		}
		if err := checkAgainstProtected("composable.erasure.receipts_file", eraseReceiptsFile); err != nil {
			return nil, err
		}
	}

	rt := &composableLifecycleRuntime{}

	if compCfg.Hibernation.Enabled {
		hibStore, err := hibernation.OpenFileStateStore(hibStateFile)
		if err != nil {
			return nil, fmt.Errorf("open composable hibernation store: %w", err)
		}
		backend := &soloHibernationBackend{mgr: mgr, store: hibStore}
		coord, err := hibernation.NewCoordinator(hibernation.Config{
			Locker:         hibernation.NewMemoryLeaseLockerFrom(hibStore.MaxFence()),
			Store:          hibStore,
			Compute:        backend,
			Snapshots:      backend,
			ResumeVerifier: hibernation.SoloAllowAllResumeVerifier{},
			LockTTL:        time.Duration(compCfg.Hibernation.LockTTLSeconds) * time.Second,
		})
		if err != nil {
			_ = hibStore.Close()
			return nil, fmt.Errorf("initialize composable hibernation coordinator: %w", err)
		}
		if _, err := coord.RecoverInterrupted(ctx); err != nil {
			_ = coord.Close()
			return nil, fmt.Errorf("recover interrupted hibernation transitions: %w", err)
		}
		rt.hibCoord = coord
		rt.hibSvc = &soloHibernationService{mgr: mgr, coord: coord}
	}

	if compCfg.Erasure.Enabled {
		recStore, err := erasure.OpenFileRecordStore(eraseStateFile)
		if err != nil {
			_ = rt.Close()
			return nil, fmt.Errorf("open composable erasure store: %w", err)
		}
		rcptSink, err := erasure.OpenFileReceiptSink(eraseReceiptsFile)
		if err != nil {
			_ = recStore.Close()
			_ = rt.Close()
			return nil, fmt.Errorf("open composable erasure receipt sink: %w", err)
		}
		backend := &soloErasureBackend{mgr: mgr, hibCoord: rt.hibCoord, storage: storagePurger}
		coord, err := erasure.OpenCoordinator(ctx, erasure.Config{
			Compute:                  backend,
			Volumes:                  backend,
			Snaps:                    backend,
			Verifier:                 backend,
			Receipts:                 rcptSink,
			Store:                    recStore,
			MaxRetainedErased:        compCfg.Erasure.MaxRetainedErased,
			RequireGenerationFencing: true, // L3: fail closed without fenced compute terminator
		})
		if err != nil {
			_ = rcptSink.Close()
			_ = recStore.Close()
			_ = rt.Close()
			return nil, fmt.Errorf("initialize composable erasure coordinator: %w", err)
		}
		rt.erasureCoord = coord
		rt.erasureSvc = &soloErasureService{mgr: mgr, hibCoord: rt.hibCoord, coord: coord}
	}

	mgr.SetLifecycleSummaryObserver(rt)
	return rt, nil
}

// --- Solo Hibernation Adapter (implements StagedComputeController + SnapshotPinController) ---

type soloHibernationBackend struct {
	mgr   *composable.Manager
	store hibernation.StateStore
}

func (b *soloHibernationBackend) lookupRecord(ctx context.Context, tenantID, workspaceID string) (hibernation.WorkspaceRecord, bool, error) {
	return b.store.Get(ctx, tenantID+"/"+workspaceID)
}

func (b *soloHibernationBackend) QuiesceWorkspace(ctx context.Context, tenantID, workspaceID string, _, _ uint64) error {
	rec, ok, err := b.lookupRecord(ctx, tenantID, workspaceID)
	if err != nil {
		return err
	}
	if !ok || rec.WorkspaceGen == 0 {
		return hibernation.ErrStaleGeneration
	}
	ws, err := b.mgr.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		if errors.Is(err, composable.ErrWorkspaceMissing) {
			return nil
		}
		return err
	}
	// C3: Strictly fence quiesce to the exact workspace generation recorded before freeze!
	if ws.Generation != rec.WorkspaceGen {
		return hibernation.ErrStaleGeneration
	}
	for capID, sl := range ws.Slots {
		if sl.State == composable.SlotRemoved {
			continue
		}
		if err := b.mgr.DetachSlotForTenant(ctx, tenantID, workspaceID, rec.WorkspaceGen, capID); err != nil {
			if errors.Is(err, composable.ErrSlotMissing) || errors.Is(err, composable.ErrWorkspaceMissing) {
				continue
			}
			return err
		}
	}
	return nil
}

func (b *soloHibernationBackend) DestroyWorkspaceCompute(ctx context.Context, tenantID, workspaceID string, _, fence uint64) error {
	rec, ok, err := b.lookupRecord(ctx, tenantID, workspaceID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	wsGen := rec.WorkspaceGen
	if rec.State == hibernation.StateHydrating {
		wsGen = rec.HydratedWSGen
	}
	return b.DestroyWorkspaceComputeExact(ctx, tenantID, workspaceID, wsGen, fence)
}

// DestroyWorkspaceComputeExact enforces exact physical workspace_generation
// fencing so stale hibernation/hydration operations NEVER destroy a replacement
// workspace (C3).
func (b *soloHibernationBackend) DestroyWorkspaceComputeExact(ctx context.Context, tenantID, workspaceID string, physicalWSGen, _ uint64) error {
	if physicalWSGen == 0 {
		return nil
	}
	err := b.mgr.DestroyWorkspaceWithOptions(ctx, tenantID, workspaceID, physicalWSGen, composable.DestroyWorkspaceOptions{
		PreserveSnapshots: true,
	})
	if errors.Is(err, composable.ErrWorkspaceMissing) {
		return nil
	}
	if errors.Is(err, composable.ErrStaleGeneration) {
		return hibernation.ErrStaleGeneration
	}
	return err
}

func (b *soloHibernationBackend) ProvisionWorkspaceCompute(ctx context.Context, tenantID, workspaceID string, _, fence uint64) (string, error) {
	rec, ok, err := b.lookupRecord(ctx, tenantID, workspaceID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", hibernation.ErrWorkspaceMissing
	}
	nodeID, _, err := b.ProvisionStagedWorkspace(ctx, rec, fence)
	return nodeID, err
}

// ProvisionStagedWorkspace creates a non-ready WorkspaceCreating workspace so
// data restoration and resume policy verification complete BEFORE publishing
// READY (H5, C3).
func (b *soloHibernationBackend) ProvisionStagedWorkspace(ctx context.Context, rec hibernation.WorkspaceRecord, _ uint64) (string, uint64, error) {
	owner := rec.OwnerSubject
	if owner == "" {
		owner = rec.TenantID
	}
	wsGen, err := b.mgr.CreateWorkspaceStaged(ctx, composable.WorkspaceSpec{
		ID:               rec.WorkspaceID,
		TenantID:         rec.TenantID,
		OwnerSubject:     owner,
		NetworkPolicyRef: rec.NetworkPolicyRef,
	})
	if err != nil {
		return "", 0, err
	}
	return soloHibernationNodeID, wsGen, nil
}

// PublishStagedWorkspace attaches the exact persisted capabilities and access
// modes (never upgrading view -> control, H6) and transitions the staged
// workspace to READY (H5).
func (b *soloHibernationBackend) PublishStagedWorkspace(ctx context.Context, rec hibernation.WorkspaceRecord, physicalWSGen, _ uint64) error {
	var specs []composable.StagedSlotSpec
	if len(rec.SlotSpecs) > 0 {
		specs = make([]composable.StagedSlotSpec, 0, len(rec.SlotSpecs))
		for _, s := range rec.SlotSpecs {
			specs = append(specs, composable.StagedSlotSpec{
				Capability: composable.Capability(s.CapabilityID),
				AccessMode: composable.AccessMode(s.AccessMode),
			})
		}
	} else {
		// Backward compatibility for records created before SlotSpecs existed.
		specs = make([]composable.StagedSlotSpec, 0, len(rec.Capabilities))
		for _, c := range rec.Capabilities {
			specs = append(specs, composable.StagedSlotSpec{
				Capability: composable.Capability(c),
			})
		}
	}
	_, err := b.mgr.PublishHydratedWorkspace(ctx, rec.TenantID, rec.WorkspaceID, physicalWSGen, specs)
	return err
}

func (b *soloHibernationBackend) ArchiveWorkspace(ctx context.Context, tenantID, workspaceID, storagePrefix string, hibGen, _ uint64) (hibernation.SnapshotProof, error) {
	rec, ok, err := b.lookupRecord(ctx, tenantID, workspaceID)
	if err != nil {
		return hibernation.SnapshotProof{}, err
	}
	if !ok || rec.WorkspaceGen == 0 {
		return hibernation.SnapshotProof{}, hibernation.ErrStaleGeneration
	}
	snap, err := b.mgr.CreateSnapshotForTenant(
		ctx,
		tenantID,
		workspaceID,
		rec.WorkspaceGen, // C3: exact workspace generation fence!
		fmt.Sprintf("hibernate-g%d", hibGen),
		"single-generation cold hibernation archive",
	)
	if err != nil {
		if errors.Is(err, composable.ErrStaleGeneration) {
			return hibernation.SnapshotProof{}, hibernation.ErrStaleGeneration
		}
		return hibernation.SnapshotProof{}, err
	}
	return hibernation.SnapshotProof{
		SnapshotID:    snap.SnapshotID,
		StoragePrefix: storagePrefix,
		SHA256:        strings.TrimPrefix(snap.SHA256, "sha256:"),
		ArchiveBytes:  snap.ArchiveBytes,
		EntryCount:    snap.EntryCount,
		CreatedAt:     snap.CreatedAt.UTC(),
	}, nil
}

func splitStoragePrefix(prefix string) (tenantID, workspaceID string, err error) {
	parts := strings.SplitN(prefix, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("invalid storage_prefix")
	}
	return parts[0], parts[1], nil
}

func (b *soloHibernationBackend) VerifySnapshot(_ context.Context, proof hibernation.SnapshotProof, _ uint64) error {
	tenantID, _, err := splitStoragePrefix(proof.StoragePrefix)
	if err != nil {
		return err
	}
	snap, err := b.mgr.VerifySnapshotForTenant(tenantID, proof.SnapshotID)
	if err != nil {
		return err
	}
	if strings.TrimPrefix(snap.SHA256, "sha256:") != proof.SHA256 || snap.ArchiveBytes != proof.ArchiveBytes {
		return hibernation.ErrSnapshotUnverified
	}
	return nil
}

func (b *soloHibernationBackend) PinSnapshot(_ context.Context, proof hibernation.SnapshotProof, pinned bool) error {
	tenantID, _, err := splitStoragePrefix(proof.StoragePrefix)
	if err != nil {
		return err
	}
	return b.mgr.SetSnapshotLifecyclePin(tenantID, proof.SnapshotID, pinned)
}

func (b *soloHibernationBackend) RestoreWorkspace(ctx context.Context, tenantID, workspaceID, _ string, physicalWSGen, _ uint64, proof hibernation.SnapshotProof) error {
	if physicalWSGen == 0 {
		return hibernation.ErrStaleGeneration
	}
	_, err := b.mgr.RestoreSnapshotStaged(ctx, tenantID, workspaceID, physicalWSGen, proof.SnapshotID)
	if errors.Is(err, composable.ErrStaleGeneration) {
		return hibernation.ErrStaleGeneration
	}
	return err
}

func (b *soloHibernationBackend) DeleteSnapshot(ctx context.Context, proof hibernation.SnapshotProof, _ uint64) error {
	tenantID, _, err := splitStoragePrefix(proof.StoragePrefix)
	if err != nil {
		return err
	}
	// Unpin best-effort when Coordinator explicitly cleans up an unverified or superseded archive.
	_ = b.mgr.SetSnapshotLifecyclePin(tenantID, proof.SnapshotID, false)
	err = b.mgr.DeleteSnapshotForTenant(ctx, tenantID, proof.SnapshotID)
	if errors.Is(err, composable.ErrSnapshotMissing) {
		return nil
	}
	return err
}

type soloHibernationService struct {
	mgr   *composable.Manager
	coord *hibernation.Coordinator
}

func (s *soloHibernationService) HibernateWorkspace(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64) (router.ComposableHibernationRecordDTO, error) {
	// H4: Acquire shared per-workspace lifecycle ownership before mutating state!
	tok, releaseOwner, err := s.mgr.AcquireLifecycleOwner(ctx, tenantID, workspaceID)
	if err != nil {
		return router.ComposableHibernationRecordDTO{}, fmt.Errorf("%w: %v", router.ErrLifecycleConflict, err)
	}
	defer releaseOwner()
	opCtx := composable.WithLifecycleOpToken(ctx, tok)

	ws, wsErr := s.mgr.SnapshotForTenant(tenantID, workspaceID)
	if wsErr == nil {
		if expectedWSGen != 0 && ws.Generation != expectedWSGen {
			return router.ComposableHibernationRecordDTO{}, fmt.Errorf("%w: workspace generation mismatch", router.ErrLifecycleConflict)
		}
		caps := make([]string, 0, len(ws.Slots))
		slotSpecs := make([]hibernation.SlotResumeSpec, 0, len(ws.Slots))
		for capID, sl := range ws.Slots {
			if sl.State != composable.SlotRemoved {
				caps = append(caps, string(capID))
				slotSpecs = append(slotSpecs, hibernation.SlotResumeSpec{
					CapabilityID: string(capID),
					AccessMode:   string(sl.AccessMode),
				})
			}
		}
		if _, err := s.coord.SyncReadyMeta(opCtx, hibernation.RegisterRequest{
			TenantID:         tenantID,
			WorkspaceID:      workspaceID,
			NodeID:           soloHibernationNodeID,
			OwnerSubject:     ws.OwnerSubject,
			NetworkPolicyRef: ws.NetworkPolicyRef,
			Capabilities:     caps,
			SlotSpecs:        slotSpecs,
			WorkspaceGen:     ws.Generation,
		}); err != nil {
			return router.ComposableHibernationRecordDTO{}, mapHibernationErr(err)
		}
	} else if errors.Is(wsErr, composable.ErrWorkspaceMissing) {
		existing, ok, gErr := s.coord.Get(opCtx, tenantID, workspaceID)
		if gErr != nil {
			return router.ComposableHibernationRecordDTO{}, mapHibernationErr(gErr)
		}
		if !ok {
			return router.ComposableHibernationRecordDTO{}, fmt.Errorf("%w: %v", router.ErrLifecycleNotFound, wsErr)
		}
		if expectedWSGen != 0 && existing.WorkspaceGen != expectedWSGen {
			return router.ComposableHibernationRecordDTO{}, fmt.Errorf("%w: workspace generation mismatch", router.ErrLifecycleConflict)
		}
	} else {
		return router.ComposableHibernationRecordDTO{}, wsErr
	}

	rec, err := s.coord.Hibernate(opCtx, tenantID, workspaceID, 0)
	if err != nil {
		return router.ComposableHibernationRecordDTO{}, mapHibernationErr(err)
	}
	return toHibernationDTO(rec), nil
}

func (s *soloHibernationService) HydrateWorkspace(ctx context.Context, tenantID, workspaceID string, expectedHibGen uint64) (router.ComposableHibernationRecordDTO, error) {
	// H4: Acquire shared per-workspace lifecycle ownership!
	tok, releaseOwner, err := s.mgr.AcquireLifecycleOwner(ctx, tenantID, workspaceID)
	if err != nil {
		return router.ComposableHibernationRecordDTO{}, fmt.Errorf("%w: %v", router.ErrLifecycleConflict, err)
	}
	defer releaseOwner()
	opCtx := composable.WithLifecycleOpToken(ctx, tok)

	rec, err := s.coord.Hydrate(opCtx, tenantID, workspaceID, expectedHibGen)
	if err != nil {
		return router.ComposableHibernationRecordDTO{}, mapHibernationErr(err)
	}
	return toHibernationDTO(rec), nil
}

func (s *soloHibernationService) GetHibernationStatus(ctx context.Context, tenantID, workspaceID string) (router.ComposableHibernationRecordDTO, bool, error) {
	rec, ok, err := s.coord.Get(ctx, tenantID, workspaceID)
	if err != nil {
		return router.ComposableHibernationRecordDTO{}, false, mapHibernationErr(err)
	}
	if !ok {
		return router.ComposableHibernationRecordDTO{}, false, nil
	}
	return toHibernationDTO(rec), true, nil
}

func toHibernationDTO(rec hibernation.WorkspaceRecord) router.ComposableHibernationRecordDTO {
	dto := router.ComposableHibernationRecordDTO{
		WorkspaceID:           rec.WorkspaceID,
		WorkspaceGeneration:   rec.WorkspaceGen,
		HibernationGeneration: rec.Generation,
		State:                 string(rec.State),
		NetworkPolicyRef:      rec.NetworkPolicyRef,
		UpdatedAt:             rec.UpdatedAt.UTC(),
	}
	if rec.LastSnapshot != nil {
		dto.LastSnapshot = &router.ComposableHibernationSnapshotDTO{
			SnapshotID:   rec.LastSnapshot.SnapshotID,
			SHA256:       "sha256:" + rec.LastSnapshot.SHA256,
			ArchiveBytes: rec.LastSnapshot.ArchiveBytes,
			EntryCount:   rec.LastSnapshot.EntryCount,
			CreatedAt:    rec.LastSnapshot.CreatedAt.UTC(),
		}
	}
	return dto
}

func mapHibernationErr(err error) error {
	switch {
	case errors.Is(err, hibernation.ErrWorkspaceMissing):
		return fmt.Errorf("%w: %v", router.ErrLifecycleNotFound, err)
	case errors.Is(err, hibernation.ErrStaleGeneration),
		errors.Is(err, hibernation.ErrLockBusy),
		errors.Is(err, hibernation.ErrFenceExpired),
		errors.Is(err, hibernation.ErrInvalidTransition):
		return fmt.Errorf("%w: %v", router.ErrLifecycleConflict, err)
	case errors.Is(err, hibernation.ErrSnapshotUnverified),
		errors.Is(err, hibernation.ErrResumePolicyDenied):
		return fmt.Errorf("%w: %v", router.ErrLifecycleProtected, err)
	default:
		return err
	}
}

// --- Solo Verifiable Erasure Adapter (fully generation-fenced + physical storage purge) ---

type soloErasureBackend struct {
	mgr      *composable.Manager
	hibCoord *hibernation.Coordinator
	storage  WorkspaceStoragePurger
}

func (b *soloErasureBackend) StopAndRemoveWorkspaceCompute(ctx context.Context, tenantID, workspaceID string) error {
	return errors.New("unfenced compute termination is disabled; use generation-fenced erasure")
}

// StopAndRemoveWorkspaceComputeGeneration enforces strict workspace_generation
// fencing so retrying erasure for generation N never terminates a recreated
// workspace at generation N+1 (ADR 0062, C2, L3).
func (b *soloErasureBackend) StopAndRemoveWorkspaceComputeGeneration(ctx context.Context, tenantID, workspaceID string, workspaceGen uint64) error {
	ws, err := b.mgr.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		if errors.Is(err, composable.ErrWorkspaceMissing) {
			return nil
		}
		return err
	}
	if ws.Generation != workspaceGen {
		return fmt.Errorf("%w: target generation=%d live generation=%d", erasure.ErrStaleGeneration, workspaceGen, ws.Generation)
	}
	err = b.mgr.DestroyWorkspaceWithOptions(ctx, tenantID, workspaceID, workspaceGen, composable.DestroyWorkspaceOptions{
		PreserveSnapshots: true,
	})
	if errors.Is(err, composable.ErrWorkspaceMissing) {
		return nil
	}
	if errors.Is(err, composable.ErrStaleGeneration) {
		return erasure.ErrStaleGeneration
	}
	return err
}

func (b *soloErasureBackend) PurgeWorkspaceVolumes(ctx context.Context, tenantID, workspaceID, storagePrefix string) (int, error) {
	return b.PurgeWorkspaceVolumesGeneration(ctx, tenantID, workspaceID, storagePrefix, 0)
}

// PurgeWorkspaceVolumesGeneration physically deletes the workspace storage
// volume/directory via WorkspaceStoragePurger (C1) AND removes generation-fenced
// hibernation metadata (C2). Reports ONLY physical storage volume count!
func (b *soloErasureBackend) PurgeWorkspaceVolumesGeneration(ctx context.Context, tenantID, workspaceID, _ string, workspaceGen uint64) (int, error) {
	if b.storage == nil || !b.storage.SupportsPhysicalPurge() {
		return 0, errors.New("physical workspace storage purger is unavailable")
	}
	// Refuse if a newer workspace generation is already live or hibernated!
	if ws, err := b.mgr.SnapshotForTenant(tenantID, workspaceID); err == nil && workspaceGen > 0 && ws.Generation > workspaceGen {
		return 0, erasure.ErrStaleGeneration
	}
	if b.hibCoord != nil && workspaceGen > 0 {
		if rec, exists, err := b.hibCoord.Get(ctx, tenantID, workspaceID); err != nil {
			return 0, err
		} else if exists && rec.WorkspaceGen > workspaceGen {
			return 0, erasure.ErrStaleGeneration
		}
	}
	removedVolumes, err := b.storage.PurgeWorkspaceStorage(ctx, tenantID, workspaceID)
	if err != nil {
		return 0, err
	}
	if b.hibCoord != nil {
		if err := b.hibCoord.DeleteRecordForGeneration(ctx, tenantID, workspaceID, workspaceGen); err != nil {
			if errors.Is(err, hibernation.ErrStaleGeneration) {
				return removedVolumes, erasure.ErrStaleGeneration
			}
			return removedVolumes, err
		}
	}
	return removedVolumes, nil
}

func (b *soloErasureBackend) PurgeWorkspaceSnapshots(ctx context.Context, tenantID, workspaceID, storagePrefix string) (int, error) {
	return b.PurgeWorkspaceSnapshotsGeneration(ctx, tenantID, workspaceID, storagePrefix, 0)
}

// PurgeWorkspaceSnapshotsGeneration strictly removes physical snapshot archives
// and persists the snapshot index for snapshots with generation <= workspaceGen (C2, H1).
func (b *soloErasureBackend) PurgeWorkspaceSnapshotsGeneration(ctx context.Context, tenantID, workspaceID, _ string, workspaceGen uint64) (int, error) {
	return b.mgr.PurgeWorkspaceSnapshotsStrict(ctx, tenantID, workspaceID, workspaceGen)
}

func (b *soloErasureBackend) VerifyZeroOrphans(ctx context.Context, tenantID, workspaceID, storagePrefix string) (erasure.OrphanCheckResult, error) {
	return b.VerifyZeroOrphansGeneration(ctx, tenantID, workspaceID, storagePrefix, 0)
}

// VerifyZeroOrphansGeneration independently verifies zero live workspace,
// zero physical storage artifacts via WorkspaceStoragePurger (C1), zero
// residual snapshots (H1), and zero hibernation metadata for <= workspaceGen!
func (b *soloErasureBackend) VerifyZeroOrphansGeneration(ctx context.Context, tenantID, workspaceID, _ string, workspaceGen uint64) (erasure.OrphanCheckResult, error) {
	if b.storage == nil || !b.storage.SupportsPhysicalPurge() {
		return erasure.OrphanCheckResult{}, errors.New("physical workspace storage verifier is unavailable")
	}
	var res erasure.OrphanCheckResult
	if ws, err := b.mgr.SnapshotForTenant(tenantID, workspaceID); err == nil {
		if workspaceGen == 0 || ws.Generation <= workspaceGen {
			res.RemainingVolumes++
		}
	} else if !errors.Is(err, composable.ErrWorkspaceMissing) {
		return erasure.OrphanCheckResult{}, err
	}
	physRem, err := b.storage.VerifyWorkspaceStorageAbsent(ctx, tenantID, workspaceID)
	if err != nil {
		return erasure.OrphanCheckResult{}, err
	}
	res.RemainingVolumes += physRem

	if b.mgr.SupportsSnapshots() {
		remSnaps, err := b.mgr.CountResidualSnapshots(tenantID, workspaceID, workspaceGen)
		if err != nil {
			return erasure.OrphanCheckResult{}, err
		}
		res.RemainingSnapshots += remSnaps
	}
	if b.hibCoord != nil {
		if rec, exists, err := b.hibCoord.Get(ctx, tenantID, workspaceID); err != nil {
			return erasure.OrphanCheckResult{}, err
		} else if exists && (workspaceGen == 0 || rec.WorkspaceGen <= workspaceGen) {
			res.RemainingVolumes++
		}
	}
	return res, nil
}

type soloErasureService struct {
	mgr      *composable.Manager
	hibCoord *hibernation.Coordinator
	coord    *erasure.Coordinator
}

func (s *soloErasureService) EraseWorkspace(ctx context.Context, req router.ComposableErasureRequest) (router.ComposableErasureReceiptDTO, error) {
	// H4: Acquire shared per-workspace lifecycle ownership!
	tok, releaseOwner, err := s.mgr.AcquireLifecycleOwner(ctx, req.TenantID, req.WorkspaceID)
	if err != nil {
		return router.ComposableErasureReceiptDTO{}, fmt.Errorf("%w: %v", router.ErrLifecycleConflict, err)
	}
	defer releaseOwner()
	opCtx := composable.WithLifecycleOpToken(ctx, tok)

	// C2: Resolve authoritative workspace generation from live state, durable
	// hibernation state, or an existing erasure record. NEVER accept a fabricated
	// or stale generation!
	var authGen uint64
	if ws, err := s.mgr.SnapshotForTenant(req.TenantID, req.WorkspaceID); err == nil {
		authGen = ws.Generation
	} else if !errors.Is(err, composable.ErrWorkspaceMissing) {
		return router.ComposableErasureReceiptDTO{}, err
	}
	if authGen == 0 && s.hibCoord != nil {
		if hibRec, ok, gErr := s.hibCoord.Get(opCtx, req.TenantID, req.WorkspaceID); gErr != nil {
			return router.ComposableErasureReceiptDTO{}, mapHibernationErr(gErr)
		} else if ok && hibRec.WorkspaceGen > 0 {
			authGen = hibRec.WorkspaceGen
		}
	}
	if authGen == 0 {
		if latest, ok := s.coord.LatestStatus(req.TenantID, req.WorkspaceID); ok {
			authGen = latest.Target.WorkspaceGeneration
		}
	}
	if authGen == 0 {
		return router.ComposableErasureReceiptDTO{}, fmt.Errorf("%w: workspace not found", router.ErrLifecycleNotFound)
	}
	if req.ExpectedGeneration != 0 && req.ExpectedGeneration != authGen {
		return router.ComposableErasureReceiptDTO{}, fmt.Errorf("%w: workspace generation mismatch (expected=%d authoritative=%d)",
			router.ErrLifecycleConflict, req.ExpectedGeneration, authGen)
	}

	rcpt, err := s.coord.Erase(opCtx, erasure.Target{
		TenantID:            req.TenantID,
		WorkspaceID:         req.WorkspaceID,
		WorkspaceGeneration: authGen,
		RequestedBy:         req.RequestedBy,
		KMSKeyID:            req.KMSKeyID,
	})
	if err != nil {
		return router.ComposableErasureReceiptDTO{}, mapErasureErr(err)
	}
	return toErasureReceiptDTO(rcpt), nil
}

func (s *soloErasureService) GetErasureStatus(_ context.Context, tenantID, workspaceID string, workspaceGen uint64) (router.ComposableErasureStatusDTO, bool, error) {
	var (
		rec erasure.Record
		ok  bool
	)
	if workspaceGen > 0 {
		rec, ok = s.coord.Status(tenantID, workspaceID, workspaceGen)
	} else {
		rec, ok = s.coord.LatestStatus(tenantID, workspaceID)
	}
	if !ok {
		return router.ComposableErasureStatusDTO{}, false, nil
	}
	dto := router.ComposableErasureStatusDTO{
		WorkspaceID:         rec.Target.WorkspaceID,
		WorkspaceGeneration: rec.Target.WorkspaceGeneration,
		State:               string(rec.State),
		VolumesRemoved:      rec.VolumesRemoved,
		SnapshotsRemoved:    rec.SnapshotsRemoved,
		KMSShredded:         rec.KMSShredded,
		UpdatedAt:           rec.UpdatedAt.UTC(),
	}
	if rec.Receipt != nil {
		rDTO := toErasureReceiptDTO(*rec.Receipt)
		dto.Receipt = &rDTO
	}
	return dto, true, nil
}

func toErasureReceiptDTO(r erasure.Receipt) router.ComposableErasureReceiptDTO {
	return router.ComposableErasureReceiptDTO{
		ReceiptID:           r.ReceiptID,
		WorkspaceID:         r.WorkspaceID,
		WorkspaceGeneration: r.WorkspaceGeneration,
		RequestedBy:         r.RequestedBy,
		State:               string(r.State),
		VolumesRemoved:      r.VolumesRemoved,
		SnapshotsRemoved:    r.SnapshotsRemoved,
		KMSShredded:         r.KMSShredded,
		RemainingVolumes:    r.RemainingVolumes,
		RemainingSnapshots:  r.RemainingSnapshots,
		CompletedAt:         r.CompletedAt.UTC(),
		DigestSHA256:        r.DigestSHA256,
	}
}

func mapErasureErr(err error) error {
	switch {
	case errors.Is(err, erasure.ErrInvalidTarget):
		return fmt.Errorf("%w: %v", router.ErrLifecycleInvalid, err)
	case errors.Is(err, erasure.ErrStaleGeneration):
		return fmt.Errorf("%w: %v", router.ErrLifecycleConflict, err)
	case errors.Is(err, erasure.ErrKMSUnavailable),
		errors.Is(err, erasure.ErrOrphansRemain),
		errors.Is(err, erasure.ErrReceiptInvalid):
		return fmt.Errorf("%w: %v", router.ErrLifecycleProtected, err)
	default:
		return err
	}
}
