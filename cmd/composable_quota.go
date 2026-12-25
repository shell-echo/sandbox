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
	"github.com/shell-echo/sandbox/internal/quota"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/server/api/router"
)

type quotaLedgerAdapter struct {
	ledger *quota.Ledger
}

func toQuotaUsage(d composable.QuotaDelta) quota.Usage {
	return quota.Usage{
		Workspaces:        d.Workspaces,
		NanoCPUs:          d.NanoCPUs,
		MemoryBytes:       d.MemoryBytes,
		GUISlots:          d.GUISlots,
		StorageBytes:      d.StorageBytes,
		EgressBytesPerSec: d.EgressBytesPerSec,
	}
}

func fromQuotaUsage(u quota.Usage) composable.QuotaDelta {
	return composable.QuotaDelta{
		Workspaces:        u.Workspaces,
		NanoCPUs:          u.NanoCPUs,
		MemoryBytes:       u.MemoryBytes,
		GUISlots:          u.GUISlots,
		StorageBytes:      u.StorageBytes,
		EgressBytesPerSec: u.EgressBytesPerSec,
	}
}

func toQuotaLimits(l config.ComposableQuotaTierLimits) quota.Limits {
	return quota.Limits{
		MaxWorkspaces:        l.MaxWorkspaces,
		MaxNanoCPUs:          l.MaxNanoCPUs,
		MaxMemoryBytes:       l.MaxMemoryBytes,
		MaxGUISlots:          l.MaxGUISlots,
		MaxStorageBytes:      l.MaxStorageBytes,
		MaxEgressBytesPerSec: l.MaxEgressBytesPerSec,
	}
}

func (a *quotaLedgerAdapter) Reserve(ctx context.Context, alloc composable.QuotaAllocation) (*composable.QuotaRejection, error) {
	_, err := a.ledger.Reserve(ctx, quota.ReserveRequest{
		ReservationID: alloc.ReservationID,
		TenantID:      alloc.TenantID,
		PrincipalID:   alloc.PrincipalID,
		WorkspaceID:   alloc.WorkspaceID,
		Delta:         toQuotaUsage(alloc.Delta),
	})
	if err != nil {
		var qErr *quota.QuotaExceededError
		if errors.As(err, &qErr) {
			return &composable.QuotaRejection{
				Tier:     string(qErr.Tier),
				Resource: qErr.Resource,
			}, err
		}
		return nil, err
	}
	return nil, nil
}

func (a *quotaLedgerAdapter) Commit(ctx context.Context, reservationID string) error {
	return a.ledger.CommitContext(ctx, reservationID)
}

func (a *quotaLedgerAdapter) Release(ctx context.Context, reservationID string) error {
	return a.ledger.ReleaseContext(ctx, reservationID)
}

func (a *quotaLedgerAdapter) AdoptCommitted(ctx context.Context, alloc composable.QuotaAllocation) error {
	return a.ledger.AdoptCommittedContext(ctx, quota.ReserveRequest{
		ReservationID: alloc.ReservationID,
		TenantID:      alloc.TenantID,
		PrincipalID:   alloc.PrincipalID,
		WorkspaceID:   alloc.WorkspaceID,
		Delta:         toQuotaUsage(alloc.Delta),
	})
}

func (a *quotaLedgerAdapter) Reconcile(ctx context.Context, active []composable.QuotaAllocation) error {
	out := make([]quota.ActiveAllocation, 0, len(active))
	for _, al := range active {
		out = append(out, quota.ActiveAllocation{
			ReservationID: al.ReservationID,
			TenantID:      al.TenantID,
			PrincipalID:   al.PrincipalID,
			WorkspaceID:   al.WorkspaceID,
			Delta:         toQuotaUsage(al.Delta),
		})
	}
	_, err := a.ledger.Reconcile(ctx, out)
	return err
}

func (a *quotaLedgerAdapter) Snapshot() composable.ObservedQuotaSummary {
	s := a.ledger.Snapshot()
	return composable.ObservedQuotaSummary{
		Available:          true,
		Healthy:            s.StoreHealthy,
		Revision:           s.Revision,
		ActiveReservations: s.ActiveReservations,
		ClusterUsage:       fromQuotaUsage(s.ClusterUsage),
		ClusterLimits: composable.QuotaLimits{
			MaxWorkspaces:        s.ClusterLimits.MaxWorkspaces,
			MaxNanoCPUs:          s.ClusterLimits.MaxNanoCPUs,
			MaxMemoryBytes:       s.ClusterLimits.MaxMemoryBytes,
			MaxGUISlots:          s.ClusterLimits.MaxGUISlots,
			MaxStorageBytes:      s.ClusterLimits.MaxStorageBytes,
			MaxEgressBytesPerSec: s.ClusterLimits.MaxEgressBytesPerSec,
		},
	}
}

type usageMeterAdapter struct {
	meter *telemetry.UsageMeter
}

func (a *usageMeterAdapter) RecordUsage(rec composable.UsageRecord) error {
	_, err := a.meter.Record(telemetry.UsageEvent{
		EventID:             rec.EventID,
		IdempotencyKey:      rec.IdempotencyKey,
		TenantID:            rec.TenantID,
		PrincipalID:         rec.PrincipalID,
		WorkspaceID:         rec.WorkspaceID,
		WorkspaceGeneration: rec.WorkspaceGeneration,
		WindowStart:         rec.WindowStart,
		WindowEnd:           rec.WindowEnd,
		CPUCoreSeconds:      rec.CPUCoreSeconds,
		MemoryGiBSeconds:    rec.MemoryGiBSeconds,
		GUISlotSeconds:      rec.GUISlotSeconds,
		StorageBytes:        rec.StorageBytes,
		EgressBytes:         rec.EgressBytes,
	})
	return err
}

func (a *usageMeterAdapter) ReadAfter(afterSeq uint64, limit int) ([]router.ComposableUsageMeterRecord, uint64, bool) {
	recs, nextSeq, hasMore := a.meter.ReadAfter(afterSeq, limit)
	out := make([]router.ComposableUsageMeterRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, router.ComposableUsageMeterRecord{
			Seq:                 r.Seq,
			RecordedAt:          r.RecordedAt,
			EventID:             r.Event.EventID,
			IdempotencyKey:      r.Event.IdempotencyKey,
			TenantID:            r.Event.TenantID,
			PrincipalID:         r.Event.PrincipalID,
			WorkspaceID:         r.Event.WorkspaceID,
			WorkspaceGeneration: r.Event.WorkspaceGeneration,
			WindowStart:         r.Event.WindowStart,
			WindowEnd:           r.Event.WindowEnd,
			CPUCoreSeconds:      r.Event.CPUCoreSeconds,
			MemoryGiBSeconds:    r.Event.MemoryGiBSeconds,
			GUISlotSeconds:      r.Event.GUISlotSeconds,
			StorageBytes:        r.Event.StorageBytes,
			EgressBytes:         r.Event.EgressBytes,
		})
	}
	return out, nextSeq, hasMore
}

func (a *usageMeterAdapter) AcknowledgeUpTo(ackSeq uint64) error {
	return a.meter.AcknowledgeUpTo(ackSeq)
}

func (a *usageMeterAdapter) Stats() router.ComposableUsageMeterStats {
	s := a.meter.Stats()
	return router.ComposableUsageMeterStats{
		PendingEvents:      s.PendingEvents,
		LastSeq:            s.LastSeq,
		AckedSeq:           s.AckedSeq,
		RetainedDedupeKeys: s.RetainedDedupeKeys,
		StoreHealthy:       s.StoreHealthy,
	}
}

func checkDistinctPath(nameA, pathA, nameB, pathB string) error {
	if pathA == "" || pathB == "" {
		return nil
	}
	cleanA := filepath.Clean(pathA)
	cleanB := filepath.Clean(pathB)
	if cleanA == cleanB {
		return fmt.Errorf("%s must not alias %s", nameA, nameB)
	}
	if realA, errA := filepath.EvalSymlinks(cleanA); errA == nil {
		if realB, errB := filepath.EvalSymlinks(cleanB); errB == nil && realA == realB {
			return fmt.Errorf("%s must not alias %s", nameA, nameB)
		}
	}
	if fiA, errA := os.Stat(cleanA); errA == nil {
		if fiB, errB := os.Stat(cleanB); errB == nil && os.SameFile(fiA, fiB) {
			return fmt.Errorf("%s must not alias %s", nameA, nameB)
		}
	}
	return nil
}

func initComposableQuotaAndMetering(
	ctx context.Context,
	compCfg *config.ComposableConfig,
	repoCfg *config.RepositoryConfig,
	srvCfg *config.ServerConfig,
	fleetCfg *config.FleetConfig,
) (*quota.Ledger, *telemetry.UsageMeter, *telemetry.PlatformMetricsRecorder, error) {
	if compCfg == nil {
		return nil, nil, nil, nil
	}
	var (
		stateFile string
		walFile   string
		ledger    *quota.Ledger
		meter     *telemetry.UsageMeter
		metrics   *telemetry.PlatformMetricsRecorder
	)

	// Collect all sensitive/store paths to guarantee zero aliasing (H3, M7).
	protected := make(map[string]string)
	if repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
		if abs, err := filepath.Abs(filepath.Clean(repoCfg.File.Path)); err == nil {
			protected["repository.file.path"] = abs
			protected["composable.store_path"] = abs + ".composable-state.json"
			protected["composable.legacy_store_path"] = abs + ".composable.json"
		}
	}
	if srvCfg != nil && srvCfg.APIAuth.CredentialsFile != "" {
		protected["server.api_auth.credentials_file"] = srvCfg.APIAuth.CredentialsFile
	}
	if fleetCfg != nil && fleetCfg.Auth.CredentialsFile != "" {
		protected["fleet.auth.credentials_file"] = fleetCfg.Auth.CredentialsFile
	}
	if fleetCfg != nil && fleetCfg.AuditLogFile != "" {
		protected["fleet.audit_log_file"] = fleetCfg.AuditLogFile
	}

	if compCfg.Quota.Enabled {
		stateFile = strings.TrimSpace(compCfg.Quota.StateFile)
		if stateFile == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			absPath, err := filepath.Abs(filepath.Clean(repoCfg.File.Path) + ".composable-quota.json")
			if err != nil {
				return nil, nil, nil, fmt.Errorf("resolve composable quota state file: %w", err)
			}
			stateFile = absPath
		}
		// M7: Never silently downgrade durable quota persistence to volatile memory!
		if stateFile == "" {
			return nil, nil, nil, errors.New("composable.quota.enabled requires composable.quota.state_file or repository.driver=\"file\" for durable persistence")
		}
		for label, other := range protected {
			if err := checkDistinctPath("composable.quota.state_file", stateFile, label, other); err != nil {
				return nil, nil, nil, err
			}
		}
	}

	if compCfg.Metering.Enabled {
		walFile = strings.TrimSpace(compCfg.Metering.WALFile)
		if walFile == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			absPath, err := filepath.Abs(filepath.Clean(repoCfg.File.Path) + ".composable-usage.wal.jsonl")
			if err != nil {
				return nil, nil, nil, fmt.Errorf("resolve composable usage WAL file: %w", err)
			}
			walFile = absPath
		}
		// M7: Never silently downgrade durable usage metering to volatile memory!
		if walFile == "" {
			return nil, nil, nil, errors.New("composable.metering.enabled requires composable.metering.wal_file or repository.driver=\"file\" for durable WAL persistence")
		}
		for label, other := range protected {
			if err := checkDistinctPath("composable.metering.wal_file", walFile, label, other); err != nil {
				return nil, nil, nil, err
			}
		}
		if err := checkDistinctPath("composable.metering.wal_file", walFile, "composable.quota.state_file", stateFile); err != nil {
			return nil, nil, nil, err
		}
	}

	if compCfg.Quota.Enabled {
		fs, err := quota.OpenFileStore(stateFile)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("open composable quota store: %w", err)
		}
		l, err := quota.OpenLedger(ctx, quota.Config{
			Cluster:             toQuotaLimits(compCfg.Quota.Cluster),
			DefaultTenant:       toQuotaLimits(compCfg.Quota.DefaultTenant),
			DefaultPrincipal:    toQuotaLimits(compCfg.Quota.DefaultPrincipal),
			DefaultWorkspace:    toQuotaLimits(compCfg.Quota.DefaultWorkspace),
			ReservationTTL:      time.Duration(compCfg.Quota.ReservationTTLSeconds) * time.Second,
			MaxRetainedReleased: compCfg.Quota.MaxRetainedReleased,
			Store:               fs,
		})
		if err != nil {
			_ = fs.Close()
			return nil, nil, nil, fmt.Errorf("initialize composable quota ledger: %w", err)
		}
		ledger = l
		metrics = telemetry.NewPlatformMetricsRecorder()
	}

	if compCfg.Metering.Enabled {
		m, err := telemetry.OpenUsageMeter(telemetry.UsageMeterConfig{
			MaxPendingEvents:         compCfg.Metering.MaxPendingEvents,
			MaxDedupeKeys:            compCfg.Metering.MaxDedupeKeys,
			FilePath:                 walFile,
			AllowPartialTailRecovery: compCfg.Metering.AllowPartialTailRecovery,
		})
		if err != nil {
			if ledger != nil {
				_ = ledger.Close()
			}
			return nil, nil, nil, fmt.Errorf("initialize composable usage meter: %w", err)
		}
		meter = m
		if metrics == nil {
			metrics = telemetry.NewPlatformMetricsRecorder()
		}
	}
	return ledger, meter, metrics, nil
}
