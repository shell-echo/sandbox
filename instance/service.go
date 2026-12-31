package instance

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	recoveryTimeout        = 5 * time.Second
	startupRecoveryTimeout = 5 * time.Minute
)

// Service is the application boundary shared by HTTP, CLI, and future control
// surfaces.
type Service interface {
	Create(context.Context, Spec) (*Instance, error)
	List(context.Context) ([]*Instance, error)
	Inspect(context.Context, string) (*Instance, error)
	Recover(context.Context) error
	Start(context.Context, string) (*Instance, error)
	Stop(context.Context, string) (*Instance, error)
	Remove(context.Context, string) error
}

type service struct {
	repository           Repository
	driver               Driver
	workspace            WorkspaceCoordinator
	newID                func() (string, error)
	now                  func() time.Time
	maxInstances         int
	createMu             sync.Mutex
	locksMu              sync.Mutex
	locks                map[string]*instanceLock
	jobs                 *execJobManager
	code                 *codeContextManager
	observeMu            sync.RWMutex
	startedAt            map[string]time.Time
	fileCounters         FileTransferCounters
	instanceFileCounters map[string]*FileTransferCounters
	runtimeTelemetry     RuntimeTelemetryDriver
	containerStats       ContainerStatsDriver
	disableInlineStats   bool
	storageBackend       string
	projectedMountMode   string
	projectedTmpfsBytes  int64
	projectedMountPath   string
}

type instanceLock struct {
	token chan struct{}
	refs  int
}

// ServiceOption customizes Service infrastructure. Production callers normally use
// the defaults; deterministic options are useful in tests.
type ServiceOption func(*service)

// WithIDGenerator replaces the cryptographically random default ID generator.
func WithIDGenerator(generator func() (string, error)) ServiceOption {
	return func(s *service) {
		if generator != nil {
			s.newID = generator
		}
	}
}

// WithClock replaces the system clock used for lifecycle timestamps.
func WithClock(clock func() time.Time) ServiceOption {
	return func(s *service) {
		if clock != nil {
			s.now = clock
		}
	}
}

// WithMaxInstances sets the process-wide instance quota enforced by Service.
func WithMaxInstances(limit int) ServiceOption {
	return func(s *service) {
		if limit > 0 {
			s.maxInstances = limit
		}
	}
}

// WithWorkspaceCoordinator attaches a server-side workspace storage coordinator
// that owns exclusive attachment, hydration, commit-on-stop, and removal guards.
func WithWorkspaceCoordinator(coordinator WorkspaceCoordinator) ServiceOption {
	return func(s *service) {
		s.workspace = coordinator
	}
}

// NewService creates an instance service backed by repository and driver.
func NewService(repository Repository, driver Driver, options ...ServiceOption) (Service, error) {
	if repository == nil {
		return nil, errors.New("instance repository is required")
	}
	if driver == nil {
		return nil, errors.New("instance driver is required")
	}
	s := &service{
		repository:           repository,
		driver:               driver,
		newID:                randomID,
		now:                  time.Now,
		maxInstances:         DefaultMaxInstances,
		locks:                make(map[string]*instanceLock),
		jobs:                 newExecJobManager(),
		code:                 newCodeContextManager(),
		startedAt:            make(map[string]time.Time),
		instanceFileCounters: make(map[string]*FileTransferCounters),
		projectedMountPath:   DefaultProjectedTargetPath,
	}
	for _, option := range options {
		if option != nil {
			option(s)
		}
	}
	return s, nil
}

func (s *service) Create(ctx context.Context, spec Spec) (*Instance, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	inst, release, err := s.reserve(ctx, spec)
	if err != nil {
		return nil, err
	}
	defer release()

	var mountPlan *WorkspaceMountPlan
	if s.workspace != nil && spec.WorkspaceVolume != "" {
		mountDriver, ok := s.driver.(WorkspaceMountDriver)
		if !ok {
			s.cleanupAbortedCreate(ctx, inst.ID, false)
			return nil, fmt.Errorf("%w: runtime driver does not support managed workspace mounts", ErrInvalidRuntime)
		}
		plan, err := s.workspace.PrepareCreate(ctx, inst.ID, spec)
		if err != nil {
			s.cleanupAbortedCreate(ctx, inst.ID, true)
			return nil, err
		}
		mountPlan = plan
		if mountPlan != nil {
			if err := mountDriver.CreateWithWorkspace(ctx, inst.ID, spec, *mountPlan); err != nil {
				if recErr := s.recoverOperation(ctx, inst, StateStopped, "create", err); recErr != nil {
					s.abortCreateIfMissing(ctx, inst.ID)
					return nil, recErr
				}
				return clone(inst), nil
			}
			if err := s.finishOperation(ctx, inst, RuntimeStopped, StateStopped, "create"); err != nil {
				return nil, err
			}
			return clone(inst), nil
		}
	}

	if err := s.driver.Create(ctx, inst.ID, spec); err != nil {
		if err := s.recoverOperation(ctx, inst, StateStopped, "create", err); err != nil {
			return nil, err
		}
		return clone(inst), nil
	}
	if err := s.finishOperation(ctx, inst, RuntimeStopped, StateStopped, "create"); err != nil {
		return nil, err
	}
	return clone(inst), nil
}

func (s *service) cleanupAbortedCreate(ctx context.Context, id string, abortWorkspace bool) {
	recoveryCtx, cancel := s.recoveryContext(ctx)
	defer cancel()
	if abortWorkspace && s.workspace != nil {
		if err := s.workspace.AbortCreate(recoveryCtx, id); err != nil {
			// Retain repository record if workspace binding could not be released
			// so Recover() can reconcile it rather than creating an orphan.
			return
		}
	}
	_ = s.repository.Delete(recoveryCtx, id)
}

func (s *service) abortCreateIfMissing(ctx context.Context, id string) {
	if s.workspace == nil {
		return
	}
	recoveryCtx, cancel := s.recoveryContext(ctx)
	defer cancel()
	if _, err := s.driver.Inspect(recoveryCtx, id); errors.Is(err, ErrNotFound) && !errors.Is(err, ErrOwnershipMismatch) {
		_ = s.workspace.AbortCreate(recoveryCtx, id)
	}
}

func (s *service) reserve(ctx context.Context, spec Spec) (*Instance, func(), error) {
	s.createMu.Lock()
	defer s.createMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	count, err := s.repository.Count(ctx)
	if err != nil {
		return nil, nil, err
	}
	if count >= s.maxInstances {
		return nil, nil, fmt.Errorf("%w: maximum %d", ErrLimitExceeded, s.maxInstances)
	}
	id, err := s.newID()
	if err != nil {
		return nil, nil, fmt.Errorf("generate instance id: %w", err)
	}
	if err := ValidateID(id); err != nil {
		return nil, nil, fmt.Errorf("generate instance id: %w", err)
	}
	release, err := s.acquire(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	inst := &Instance{ID: id, Name: spec.Name, Workload: spec.Workload, State: StateCreating, CreatedAt: now, UpdatedAt: now}
	if err := s.repository.Create(ctx, inst); err != nil {
		release()
		return nil, nil, err
	}
	return inst, release, nil
}

func (s *service) List(ctx context.Context) ([]*Instance, error) {
	snapshots, err := s.repository.List(ctx)
	if err != nil {
		return nil, err
	}
	instances := make([]*Instance, 0, len(snapshots))
	for _, snapshot := range snapshots {
		inst, err := s.Inspect(ctx, snapshot.ID)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, ErrNotFound) {
				continue
			}
			// Listing is best effort: preserve the durable last-known state when
			// a single runtime inspection fails. Inspect remains the strict API.
			instances = append(instances, clone(snapshot))
			continue
		}
		instances = append(instances, inst)
	}
	return instances, nil
}

// Recover reconciles persisted instances after process startup and completes
// interrupted removals. It continues through all records and returns every
// recovery error so one damaged resource cannot hide the state of the others.
func (s *service) Recover(ctx context.Context) error {
	recoveryCtx, cancel := context.WithTimeout(ctx, startupRecoveryTimeout)
	defer cancel()
	ctx = recoveryCtx
	snapshots, err := s.repository.List(ctx)
	if err != nil {
		return err
	}
	known := make(map[string]*Instance, len(snapshots))
	if len(snapshots) > s.maxInstances {
		return fmt.Errorf("%w: repository contains %d instances, maximum %d", ErrLimitExceeded, len(snapshots), s.maxInstances)
	}
	for _, snapshot := range snapshots {
		known[snapshot.ID] = snapshot
	}
	resources, err := s.driver.List(ctx)
	if err != nil {
		return fmt.Errorf("list runtime resources: %w", err)
	}
	var recoveryErrors []error
	for _, resource := range resources {
		if persisted, exists := known[resource.ID]; exists {
			if persisted.Name != resource.Spec.Name || persisted.Workload != resource.Spec.Workload {
				recoveryErrors = append(recoveryErrors, fmt.Errorf(
					"runtime instance %s metadata conflicts with its repository record", resource.ID,
				))
			}
			continue
		}
		if len(known) >= s.maxInstances {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("adopt runtime instance %s: %w: maximum %d", resource.ID, ErrLimitExceeded, s.maxInstances))
			continue
		}
		if err := s.adopt(ctx, resource); err != nil {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("adopt runtime instance %s: %w", resource.ID, err))
			continue
		}
		known[resource.ID] = &Instance{ID: resource.ID, Name: resource.Spec.Name, Workload: resource.Spec.Workload}
		snapshots = append(snapshots, &Instance{ID: resource.ID})
	}
	for _, snapshot := range snapshots {
		if err := s.recoverInstance(ctx, snapshot.ID); err != nil {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("recover instance %s: %w", snapshot.ID, err))
		}
	}
	if s.workspace != nil {
		knownIDs := make(map[string]struct{}, len(known))
		for id := range known {
			knownIDs[id] = struct{}{}
		}
		if err := s.workspace.CheckOrphanBindings(ctx, knownIDs); err != nil {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("reconcile workspace bindings: %w", err))
		}
	}
	return errors.Join(recoveryErrors...)
}

func (s *service) adopt(ctx context.Context, resource RuntimeResource) error {
	if err := ValidateID(resource.ID); err != nil {
		return err
	}
	if err := resource.Spec.Validate(); err != nil {
		return err
	}
	release, err := s.acquire(ctx, resource.ID)
	if err != nil {
		return err
	}
	defer release()
	createdAt := resource.CreatedAt
	if createdAt.IsZero() {
		createdAt = s.now()
	}
	inst := &Instance{
		ID: resource.ID, Name: resource.Spec.Name, Workload: resource.Spec.Workload,
		State: StateStarting, CreatedAt: createdAt, UpdatedAt: createdAt,
	}
	if err := s.repository.Create(ctx, inst); err != nil {
		return err
	}
	return s.reconcile(ctx, inst)
}

func (s *service) recoverInstance(ctx context.Context, id string) error {
	release, err := s.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	inst, err := s.repository.Get(ctx, id)
	if err != nil {
		return err
	}
	if inst.State == StateRemoving {
		return s.removeLocked(ctx, inst)
	}
	inst, err = s.load(ctx, id)
	if err != nil {
		return err
	}
	if s.workspace == nil {
		return nil
	}
	presence, runtimeState, evidence, inspectErr := s.inspectRuntimeAndMount(ctx, id)
	if inspectErr != nil {
		return inspectErr
	}
	if err := s.workspace.ReconcileInstance(ctx, id, presence, runtimeState, evidence); err != nil {
		return err
	}
	return nil
}

func (s *service) Inspect(ctx context.Context, id string) (*Instance, error) {
	release, err := s.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	return s.load(ctx, id)
}

func (s *service) Start(ctx context.Context, id string) (*Instance, error) {
	release, err := s.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()

	inst, err := s.load(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.move(ctx, inst, StateStarting); err != nil {
		return nil, err
	}
	if s.workspace != nil {
		evidence, evErr := s.inspectMountEvidence(ctx, id)
		if evErr != nil {
			recoveryCtx, cancel := s.recoveryContext(ctx)
			_ = s.reconcile(recoveryCtx, inst)
			cancel()
			return nil, fmt.Errorf("inspect workspace mount: %w", evErr)
		}
		if err := s.workspace.PrepareStart(ctx, id, evidence); err != nil {
			recoveryCtx, cancel := s.recoveryContext(ctx)
			if errors.Is(err, ErrWorkspaceProtected) {
				_ = s.fail(recoveryCtx, inst, "workspace state requires recovery before start")
			} else {
				_ = s.reconcile(recoveryCtx, inst)
			}
			cancel()
			return nil, err
		}
	}
	if err := s.driver.Start(ctx, id); err != nil {
		recErr := s.recoverOperation(ctx, inst, StateRunning, "start", err)
		if s.workspace != nil {
			recoveryCtx, cancel := s.recoveryContext(ctx)
			confirmErr := s.workspace.ConfirmStart(recoveryCtx, id, recErr == nil && inst.State == StateRunning, recErr)
			cancel()
			if recErr != nil {
				return nil, errors.Join(recErr, confirmErr)
			}
			if confirmErr != nil {
				return nil, confirmErr
			}
		} else if recErr != nil {
			return nil, recErr
		}
		return clone(inst), nil
	}
	if err := s.finishOperation(ctx, inst, RuntimeRunning, StateRunning, "start"); err != nil {
		if s.workspace != nil {
			recoveryCtx, cancel := s.recoveryContext(ctx)
			confirmErr := s.workspace.ConfirmStart(recoveryCtx, id, inst.State == StateRunning, err)
			cancel()
			return nil, errors.Join(err, confirmErr)
		}
		return nil, err
	}
	if s.workspace != nil {
		recoveryCtx, cancel := s.recoveryContext(ctx)
		confirmErr := s.workspace.ConfirmStart(recoveryCtx, id, true, nil)
		cancel()
		if confirmErr != nil {
			return nil, confirmErr
		}
	}
	return clone(inst), nil
}

func (s *service) Stop(ctx context.Context, id string) (*Instance, error) {
	release, err := s.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()

	inst, err := s.load(ctx, id)
	if err != nil {
		return nil, err
	}
	wasRunningBeforeStop := inst.State == StateRunning
	if !inst.State.CanTransition(StateStopping) {
		return nil, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, inst.State, StateStopping)
	}
	s.jobs.cancelInstance(id)
	s.code.closeInstance(id)
	if s.workspace != nil {
		// P0-T1: Durably persist external-running write eligibility (and fail
		// closed on illegal Running × Binding states, PendingCommit while
		// running, foreign ownership, or mount evidence mismatch) BEFORE
		// stopping the container so a crash after driver.Stop() can never leave
		// a previously Committed binding with WritePossible=false and drop writes.
		presence, runtimeState, evidence, inspectErr := s.inspectRuntimeAndMount(ctx, id)
		if inspectErr != nil {
			return nil, fmt.Errorf("inspect runtime before stop: %w", inspectErr)
		}
		effectiveRuntimeState := runtimeState
		if presence == RuntimePresent && runtimeState == RuntimeStopped && wasRunningBeforeStop {
			effectiveRuntimeState = RuntimeRunning
		}
		if err := s.workspace.ReconcileInstance(ctx, id, presence, effectiveRuntimeState, evidence); err != nil {
			if errors.Is(err, ErrWorkspaceProtected) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", ErrWorkspaceProtected, err)
		}
	}
	if err := s.move(ctx, inst, StateStopping); err != nil {
		return nil, err
	}

	stopErr := s.driver.Stop(ctx, id)
	if s.workspace == nil {
		if stopErr != nil {
			if err := s.recoverOperation(ctx, inst, StateStopped, "stop", stopErr); err != nil {
				return nil, err
			}
			return clone(inst), nil
		}
		if err := s.finishOperation(ctx, inst, RuntimeStopped, StateStopped, "stop"); err != nil {
			return nil, err
		}
		return clone(inst), nil
	}

	// With a WorkspaceCoordinator, RuntimeStopped MUST NOT be conflated with
	// WorkspaceCommitted: confirm the runtime stopped first, inspect mount
	// evidence, then commit the workspace before transitioning to StateStopped.
	if err := s.confirmRuntimeStoppedForCommit(ctx, inst, stopErr); err != nil {
		return nil, err
	}
	evidence, evErr := s.inspectMountEvidence(ctx, id)
	if evErr != nil {
		persistCtx, cancel := s.recoveryContext(ctx)
		_ = s.fail(persistCtx, inst, "workspace mount verification failed")
		cancel()
		return nil, fmt.Errorf("inspect workspace mount before commit: %w", evErr)
	}
	if err := s.workspace.CommitOnStop(ctx, id, evidence, wasRunningBeforeStop); err != nil {
		failure := "workspace commit failed"
		if errors.Is(err, ErrWorkspaceProtected) {
			failure = "workspace commit conflict"
		}
		persistCtx, cancel := s.recoveryContext(ctx)
		persistErr := s.fail(persistCtx, inst, failure)
		cancel()
		if persistErr != nil {
			return nil, errors.Join(err, persistErr)
		}
		return nil, err
	}
	if err := s.move(ctx, inst, StateStopped); err != nil {
		return nil, fmt.Errorf("persist stopped state: %w", err)
	}
	return clone(inst), nil
}

func (s *service) confirmRuntimeStoppedForCommit(ctx context.Context, inst *Instance, stopErr error) error {
	recoveryCtx, cancel := s.recoveryContext(ctx)
	observation, inspectErr := s.driver.Inspect(recoveryCtx, inst.ID)
	cancel()
	if inspectErr != nil {
		if errors.Is(inspectErr, ErrNotFound) {
			persistCtx, persistCancel := s.recoveryContext(ctx)
			_ = s.fail(persistCtx, inst, "stop completed but runtime resource is missing")
			persistCancel()
		}
		if stopErr != nil {
			return fmt.Errorf("stop runtime: %w", errors.Join(stopErr, inspectErr))
		}
		return fmt.Errorf("confirm stop runtime: %w", inspectErr)
	}
	if err := validateObservation(observation); err != nil {
		return err
	}
	if observation.State != RuntimeStopped {
		// Runtime is still running — do NOT flush or mark stopped.
		persistCtx, persistCancel := s.recoveryContext(ctx)
		_ = s.move(persistCtx, inst, StateRunning)
		persistCancel()
		if stopErr != nil {
			return fmt.Errorf("stop runtime: %w", stopErr)
		}
		return fmt.Errorf("stop completed but runtime is %s", observation.State)
	}
	return nil
}

func (s *service) Remove(ctx context.Context, id string) error {
	release, err := s.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer release()

	inst, err := s.load(ctx, id)
	if err != nil {
		return err
	}
	return s.removeLocked(ctx, inst)
}

func (s *service) removeLocked(ctx context.Context, inst *Instance) error {
	id := inst.ID
	s.jobs.cancelInstance(id)
	s.code.closeInstance(id)
	if inst.State != StateRemoving {
		if inst.State != StateStopped && inst.State != StateFailed {
			return fmt.Errorf("%w: cannot remove instance in %s", ErrInvalidTransition, inst.State)
		}
	}
	if s.workspace != nil {
		presence, runtimeState, evidence, inspectErr := s.inspectRuntimeAndMount(ctx, id)
		if inspectErr != nil {
			return fmt.Errorf("inspect runtime before remove: %w", inspectErr)
		}
		if presence == RuntimePresent && runtimeState == RuntimeRunning {
			return fmt.Errorf("%w: cannot remove running instance", ErrInvalidTransition)
		}
		if err := s.workspace.BeforeRemove(ctx, id, presence, runtimeState, evidence); err != nil {
			return err
		}
	}
	if inst.State != StateRemoving {
		if err := s.move(ctx, inst, StateRemoving); err != nil {
			return err
		}
	}
	if err := s.driver.Remove(ctx, id); err != nil {
		return fmt.Errorf("remove runtime: %w", err)
	}
	recoveryCtx, cancel := s.recoveryContext(ctx)
	defer cancel()
	if s.workspace != nil {
		if err := s.workspace.AfterRemove(recoveryCtx, id); err != nil {
			return fmt.Errorf("finalize workspace removal: %w", err)
		}
	}
	if err := s.repository.Delete(recoveryCtx, id); err != nil {
		return err
	}
	s.clearObserveState(id)
	return nil
}

func (s *service) inspectMountEvidence(ctx context.Context, id string) (WorkspaceMountEvidence, error) {
	mountDriver, ok := s.driver.(WorkspaceMountDriver)
	if !ok {
		return WorkspaceMountEvidence{}, nil
	}
	evidence, err := mountDriver.InspectWorkspaceMount(ctx, id)
	if errors.Is(err, ErrOwnershipMismatch) {
		return WorkspaceMountEvidence{}, err
	}
	if errors.Is(err, ErrNotFound) {
		return WorkspaceMountEvidence{}, nil
	}
	return evidence, err
}

func (s *service) inspectRuntimeAndMount(ctx context.Context, id string) (RuntimePresence, RuntimeState, WorkspaceMountEvidence, error) {
	obs, err := s.driver.Inspect(ctx, id)
	if errors.Is(err, ErrOwnershipMismatch) {
		return RuntimeForeignOwner, "", WorkspaceMountEvidence{}, nil
	}
	if errors.Is(err, ErrNotFound) {
		return RuntimeAbsent, "", WorkspaceMountEvidence{}, nil
	}
	if err != nil {
		return "", "", WorkspaceMountEvidence{}, err
	}
	if err := validateObservation(obs); err != nil {
		return "", "", WorkspaceMountEvidence{}, err
	}
	evidence, evErr := s.inspectMountEvidence(ctx, id)
	if evErr != nil {
		if errors.Is(evErr, ErrOwnershipMismatch) {
			return RuntimeForeignOwner, "", WorkspaceMountEvidence{}, nil
		}
		return "", "", WorkspaceMountEvidence{}, evErr
	}
	return RuntimePresent, obs.State, evidence, nil
}

func (s *service) move(ctx context.Context, inst *Instance, next State) error {
	if !inst.State.CanTransition(next) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, inst.State, next)
	}
	return s.persistState(ctx, inst, next, "")
}

// load returns the runtime-reconciled instance. Per-instance locking must be
// held by the caller.
func (s *service) load(ctx context.Context, id string) (*Instance, error) {
	inst, err := s.repository.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if inst.State != StateRemoving && inst.State != StateFailed {
		if err := s.reconcile(ctx, inst); err != nil {
			return nil, err
		}
	}
	return inst, nil
}

// finishOperation confirms that a successful driver call reached its expected
// runtime state before committing the control-plane state.
func (s *service) finishOperation(ctx context.Context, inst *Instance, runtimeTarget RuntimeState, target State, operation string) error {
	recoveryCtx, cancel := s.recoveryContext(ctx)
	observation, err := s.driver.Inspect(recoveryCtx, inst.ID)
	cancel()
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			failure := fmt.Sprintf("%s succeeded but runtime resource is missing", operation)
			persistCtx, persistCancel := s.recoveryContext(ctx)
			persistErr := s.fail(persistCtx, inst, failure)
			persistCancel()
			if persistErr != nil {
				return errors.Join(fmt.Errorf("confirm %s runtime: %w", operation, err), persistErr)
			}
		}
		return fmt.Errorf("confirm %s runtime: %w", operation, err)
	}
	if err := validateObservation(observation); err != nil {
		return err
	}
	if observation.State != runtimeTarget {
		failure := fmt.Sprintf("%s completed but runtime is %s", operation, observation.State)
		if detail := observationFailure(observation); detail != "" {
			failure += ": " + detail
		}
		persistCtx, persistCancel := s.recoveryContext(ctx)
		persistErr := s.fail(persistCtx, inst, failure)
		persistCancel()
		if persistErr != nil {
			return errors.Join(errors.New(failure), persistErr)
		}
		return errors.New(failure)
	}
	if err := s.move(ctx, inst, target); err != nil {
		recoveryCtx, cancel := s.recoveryContext(ctx)
		reconcileErr := s.reconcile(recoveryCtx, inst)
		cancel()
		if reconcileErr == nil && inst.State == target {
			return nil
		}
		if reconcileErr == nil {
			reconcileErr = fmt.Errorf("runtime reconciled to %s, want %s", inst.State, target)
		}
		return errors.Join(fmt.Errorf("persist %s state: %w", target, err), reconcileErr)
	}
	return nil
}

// recoverOperation reconciles the actual runtime after a driver reports an
// error. This handles drivers that performed the operation but lost the reply,
// as well as clean failures that left the previous runtime state unchanged.
func (s *service) recoverOperation(ctx context.Context, inst *Instance, target State, operation string, operationErr error) error {
	recoveryCtx, cancel := s.recoveryContext(ctx)
	reconcileErr := s.reconcile(recoveryCtx, inst)
	cancel()
	if reconcileErr == nil && inst.State == target {
		return nil
	}
	if reconcileErr == nil {
		reconcileErr = fmt.Errorf("runtime reconciled to %s, want %s", inst.State, target)
	}
	return fmt.Errorf("%s runtime: %w", operation, errors.Join(operationErr, reconcileErr))
}

func (s *service) reconcile(ctx context.Context, inst *Instance) error {
	observation, inspectErr := s.driver.Inspect(ctx, inst.ID)
	if inspectErr != nil {
		if errors.Is(inspectErr, ErrOwnershipMismatch) {
			if s.workspace != nil {
				quarantineErr := s.workspace.ReconcileInstance(ctx, inst.ID, RuntimeForeignOwner, "", WorkspaceMountEvidence{})
				return errors.Join(ErrWorkspaceProtected, fmt.Errorf("inspect runtime: %w", inspectErr), quarantineErr)
			}
			return fmt.Errorf("inspect runtime: %w", inspectErr)
		}
		if !errors.Is(inspectErr, ErrNotFound) {
			return fmt.Errorf("inspect runtime: %w", inspectErr)
		}
		if s.workspace != nil && inst.State == StateRunning {
			// P0-T1: Container vanished after being observed Running; durably
			// protect uncommitted local workspace data before failing the instance.
			if err := s.workspace.ReconcileInstance(ctx, inst.ID, RuntimeAbsent, RuntimeRunning, WorkspaceMountEvidence{}); err != nil {
				return err
			}
		}
		return s.fail(ctx, inst, "runtime resource is missing")
	}
	if err := validateObservation(observation); err != nil {
		return err
	}

	switch inst.State {
	case StateCreating:
		if observation.State == RuntimeStopped {
			return s.move(ctx, inst, StateStopped)
		}
		return s.fail(ctx, inst, "runtime was running while creation was incomplete")
	case StateStarting, StateStopping:
		switch observation.State {
		case RuntimeStopped:
			return s.move(ctx, inst, StateStopped)
		case RuntimeRunning:
			return s.move(ctx, inst, StateRunning)
		}
	case StateStopped:
		if observation.State == RuntimeRunning {
			if s.workspace != nil {
				// P0-T1: Record observed Running in BOTH Instance Repository and
				// Workspace Registry. If persisting to Instance Repository fails
				// (e.g., EACCES or cancelled caller ctx), STILL durably establish
				// workspace write protection via a bounded recoveryContext so a
				// subsequent container exit can never leave stale Committed state.
				persistErr := s.persistState(ctx, inst, StateRunning, "")
				wsCtx := ctx
				var cancel context.CancelFunc
				if persistErr != nil {
					wsCtx, cancel = s.recoveryContext(ctx)
				}
				evidence, evErr := s.inspectMountEvidence(wsCtx, inst.ID)
				if evErr != nil {
					presence := RuntimePresent
					if errors.Is(evErr, ErrOwnershipMismatch) {
						presence = RuntimeForeignOwner
					}
					quarantineErr := s.workspace.ReconcileInstance(wsCtx, inst.ID, presence, RuntimeRunning, WorkspaceMountEvidence{})
					if cancel != nil {
						cancel()
					}
					return errors.Join(persistErr, fmt.Errorf("inspect workspace mount on observed running: %w", evErr), quarantineErr)
				}
				wsErr := s.workspace.ReconcileInstance(wsCtx, inst.ID, RuntimePresent, RuntimeRunning, evidence)
				if cancel != nil {
					cancel()
				}
				if wsErr != nil {
					return errors.Join(persistErr, wsErr)
				}
				return persistErr
			}
			return s.persistState(ctx, inst, StateRunning, "")
		}
	case StateRunning:
		if observation.State == RuntimeStopped {
			if s.workspace != nil {
				// P0-T1: Instance was previously observed Running and stopped
				// outside Stop()/CommitOnStop(). Durably establish workspace
				// write protection (CommitPending or Quarantined) BEFORE moving
				// the instance to removable StateFailed.
				evidence, evErr := s.inspectMountEvidence(ctx, inst.ID)
				if evErr != nil {
					presence := RuntimePresent
					if errors.Is(evErr, ErrOwnershipMismatch) {
						presence = RuntimeForeignOwner
					}
					quarantineErr := s.workspace.ReconcileInstance(ctx, inst.ID, presence, RuntimeRunning, WorkspaceMountEvidence{})
					return errors.Join(fmt.Errorf("inspect workspace mount on unexpected stop: %w", evErr), quarantineErr)
				}
				if err := s.workspace.ReconcileInstance(ctx, inst.ID, RuntimePresent, RuntimeRunning, evidence); err != nil {
					return err
				}
				if err := s.workspace.ReconcileInstance(ctx, inst.ID, RuntimePresent, RuntimeStopped, evidence); err != nil {
					return err
				}
			}
			failure := "runtime stopped unexpectedly"
			if detail := observationFailure(observation); detail != "" {
				failure += ": " + detail
			}
			return s.fail(ctx, inst, failure)
		}
	default:
		return nil
	}
	return nil
}

func (s *service) fail(ctx context.Context, inst *Instance, failure string) error {
	if inst.State == StateFailed {
		return nil
	}
	return s.persistState(ctx, inst, StateFailed, failure)
}

func (s *service) persistState(ctx context.Context, inst *Instance, state State, failure string) error {
	candidate := clone(inst)
	candidate.State = state
	candidate.Failure = failure
	candidate.UpdatedAt = s.now()
	if candidate.UpdatedAt.Before(candidate.CreatedAt) {
		candidate.UpdatedAt = candidate.CreatedAt
	}
	if candidate.UpdatedAt.Before(inst.UpdatedAt) {
		candidate.UpdatedAt = inst.UpdatedAt
	}
	if err := s.repository.Update(ctx, candidate); err != nil {
		return err
	}
	s.trackLifecycleTimestamp(candidate.ID, state, candidate.UpdatedAt)
	*inst = *candidate
	return nil
}

func validateObservation(observation RuntimeObservation) error {
	switch observation.State {
	case RuntimeStopped, RuntimeRunning:
	default:
		return fmt.Errorf("%w: %q", ErrInvalidRuntime, observation.State)
	}
	switch observation.StopReason {
	case RuntimeStopReasonNone, RuntimeStopReasonOOMKilled, RuntimeStopReasonRuntimeError:
	default:
		return fmt.Errorf("%w: unknown stop reason %q", ErrInvalidRuntime, observation.StopReason)
	}
	if observation.State == RuntimeRunning && observation.StopReason != RuntimeStopReasonNone {
		return fmt.Errorf("%w: running runtime has stop reason %q", ErrInvalidRuntime, observation.StopReason)
	}
	return nil
}

func observationFailure(observation RuntimeObservation) string {
	switch {
	case observation.StopReason == RuntimeStopReasonOOMKilled:
		return fmt.Sprintf("out of memory (exit code %d)", observation.ExitCode)
	case observation.StopReason == RuntimeStopReasonRuntimeError:
		return fmt.Sprintf("runtime failure (exit code %d)", observation.ExitCode)
	case observation.ExitCode != 0:
		return fmt.Sprintf("exit code %d", observation.ExitCode)
	default:
		return ""
	}
}

func (s *service) recoveryContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), recoveryTimeout)
}

func (s *service) acquire(ctx context.Context, id string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.locksMu.Lock()
	lock, exists := s.locks[id]
	if !exists {
		lock = &instanceLock{token: make(chan struct{}, 1)}
		lock.token <- struct{}{}
		s.locks[id] = lock
	}
	lock.refs++
	s.locksMu.Unlock()

	select {
	case <-ctx.Done():
		s.releaseRef(id, lock)
		return nil, ctx.Err()
	case <-lock.token:
		if err := ctx.Err(); err != nil {
			lock.token <- struct{}{}
			s.releaseRef(id, lock)
			return nil, err
		}
		return func() {
			lock.token <- struct{}{}
			s.releaseRef(id, lock)
		}, nil
	}
}

func (s *service) releaseRef(id string, lock *instanceLock) {
	s.locksMu.Lock()
	defer s.locksMu.Unlock()
	lock.refs--
	if lock.refs == 0 {
		delete(s.locks, id)
	}
}

func clone(inst *Instance) *Instance {
	copy := *inst
	return &copy
}

func randomID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	return "instance-" + hex.EncodeToString(bytes[:]), nil
}

var _ Service = (*service)(nil)
