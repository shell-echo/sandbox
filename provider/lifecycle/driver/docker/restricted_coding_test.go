package docker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"

	"github.com/shell-echo/sandbox/provider/lifecycle"
	"github.com/shell-echo/sandbox/provider/lifecycle/coordinator"
	lifecyclemem "github.com/shell-echo/sandbox/provider/lifecycle/repository/memory"
	"github.com/shell-echo/sandbox/provider/network/restricted"
)

type fakeCodingRestrictedNetwork struct {
	readyErr   error
	acquireErr error
	inspectErr error
	releaseErr error
	acquires   int
	inspects   int
	releases   int
	lastReq    CodingNetworkRequest
	lastAtt    CodingNetworkAttachment
}

func (f *fakeCodingRestrictedNetwork) Ready(context.Context, string) error { return f.readyErr }

func (f *fakeCodingRestrictedNetwork) Acquire(_ context.Context, req CodingNetworkRequest) (CodingNetworkAttachment, error) {
	f.acquires++
	f.lastReq = req
	if f.acquireErr != nil {
		return CodingNetworkAttachment{}, f.acquireErr
	}
	identity, idErr := restricted.CodingIdentity(req.Namespace, req.ControllerID, req.SandboxID, req.AllocationID, req.Generation, req.Fence)
	if idErr != nil {
		return CodingNetworkAttachment{}, idErr
	}
	att := CodingNetworkAttachment{
		AllocationID:           req.AllocationID,
		DockerName:             "sandbox-coding-egress-0123456789abcdef",
		GatewayContainer:       "sandbox-coding-gateway-0123456789abcdef",
		GatewayAddress:         "10.220.0.2",
		LeaseID:                "coding-egress-0123456789abcdef",
		PolicyReference:        req.PolicyReference,
		PolicyDigest:           "sha256:" + strings.Repeat("1", 64),
		WorkloadIdentityDigest: identity.Digest(),
		Generation:             req.Generation,
		Fence:                  req.Fence,
		EgressGateway:          true,
		Public:                 false,
	}
	f.lastAtt = att
	return att, nil
}

func (f *fakeCodingRestrictedNetwork) Inspect(context.Context, CodingNetworkAttachment) error {
	f.inspects++
	return f.inspectErr
}

func (f *fakeCodingRestrictedNetwork) Release(_ context.Context, att CodingNetworkAttachment) error {
	f.releases++
	f.lastAtt = att
	return f.releaseErr
}

type pauseFakeEngine struct {
	*fakeEngine
}

func (e *pauseFakeEngine) pause(_ context.Context, id string) error {
	name, info, err := e.byID(id)
	if err != nil {
		return err
	}
	info.paused = true
	e.containers[name] = info
	return nil
}

func (e *pauseFakeEngine) unpause(_ context.Context, id string) error {
	name, info, err := e.byID(id)
	if err != nil {
		return err
	}
	info.paused = false
	e.containers[name] = info
	return nil
}

func TestCodingRestrictedNetwork_FullLifecycleCompensationAndFailClosed(t *testing.T) {
	now := time.Now().UTC()
	restrictedSandbox := testSandbox(now)
	restrictedSandbox.Network = lifecycle.NetworkPolicy{
		Mode:                  lifecycle.NetworkRestricted,
		PolicyReference:       "corp-pypi",
		EgressGatewayRequired: true,
	}

	// 1. Default Coding driver (no RestrictedNetwork) MUST fail closed on restricted sandbox.
	plainDrv, err := newDriver(newFakeEngine(), testOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := plainDrv.Create(context.Background(), restrictedSandbox); !errors.Is(err, ErrInvalidDriver) {
		t.Fatalf("plain driver Create(restricted) = %v, want ErrInvalidDriver", err)
	}

	// 2. Opt-in Coding driver provisions gateway, binds internal bridge + DNS + sealed labels + network-bound digest.
	backend := &pauseFakeEngine{fakeEngine: newFakeEngine()}
	netProv := &fakeCodingRestrictedNetwork{}
	opts := testOptions(t)
	opts.RestrictedNetwork = netProv
	opts.AllowedNetworkPolicies = []string{"corp-pypi", "corp-npm"}
	drv, err := newDriverWithStartupVerify(context.Background(), backend, opts)
	if err != nil {
		t.Fatalf("newDriverWithStartupVerify: %v", err)
	}

	// Unconfigured policy must fail closed.
	unconfigured := restrictedSandbox
	unconfigured.Network.PolicyReference = "unknown-policy"
	if err := drv.Create(context.Background(), unconfigured); !errors.Is(err, ErrInvalidDriver) {
		t.Fatalf("unconfigured policy Create = %v, want ErrInvalidDriver", err)
	}

	if err := drv.Create(context.Background(), restrictedSandbox); err != nil {
		t.Fatalf("Create restricted coding sandbox: %v", err)
	}
	if netProv.acquires != 1 || netProv.inspects < 1 || backend.createCalls != 1 {
		t.Fatalf("acquires=%d inspects=%d creates=%d", netProv.acquires, netProv.inspects, backend.createCalls)
	}
	created := backend.lastCreate
	if created.networkMode != netProv.lastAtt.DockerName || len(created.dns) != 1 || created.dns[0] != netProv.lastAtt.GatewayAddress {
		t.Fatalf("unexpected restricted coding network/DNS: mode=%q dns=%v", created.networkMode, created.dns)
	}
	if created.labels[restricted.WorkloadRoleLabel] != "coding" || created.labels[restricted.WorkloadLeaseLabel] != netProv.lastAtt.LeaseID {
		t.Fatalf("missing sealed coding workload labels: %#v", created.labels)
	}
	// Verify restricted specDigest is distinct from network-none specDigest & legacySpecDigest.
	noneDigest, _ := drv.specDigest(restrictedSandbox)
	legacyDigest, _ := drv.legacySpecDigest(restrictedSandbox)
	if created.labels[specDigestLabel] == noneDigest || created.labels[specDigestLabel] == legacyDigest {
		t.Fatal("restricted coding container must NOT use network-unaware specDigest")
	}

	// 3. Inspect verifies gateway health and fails closed if gateway becomes unhealthy.
	obs, err := drv.Inspect(context.Background(), restrictedSandbox.ID)
	if err != nil || obs.State != coordinator.RuntimeReady {
		t.Fatalf("Inspect healthy restricted coding = %+v, %v", obs, err)
	}
	netProv.inspectErr = errors.New("gateway died")
	if _, err := drv.Inspect(context.Background(), restrictedSandbox.ID); !errors.Is(err, ErrInvalidRuntime) {
		t.Fatalf("Inspect with dead gateway = %v, want ErrInvalidRuntime", err)
	}
	netProv.inspectErr = nil

	// 4. Suspend and Resume verify gateway health on resume.
	if err := drv.Suspend(context.Background(), restrictedSandbox.ID); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	if err := drv.Resume(context.Background(), restrictedSandbox.ID); err != nil {
		t.Fatalf("Resume: %v", err)
	}

	// 5. Remove tears down container AND releases restricted gateway/network.
	if err := drv.Remove(context.Background(), restrictedSandbox.ID); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if backend.removeCalls != 1 || netProv.releases != 1 {
		t.Fatalf("expected container remove + network release, got removeCalls=%d releases=%d", backend.removeCalls, netProv.releases)
	}

	// 6. Create-failure compensation releases acquired gateway/network cleanly.
	failBackend := newFakeEngine()
	failBackend.createErrAfterEffect = cerrdefs.ErrInvalidArgument
	failNet := &fakeCodingRestrictedNetwork{}
	failOpts := testOptions(t)
	failOpts.RestrictedNetwork = failNet
	failOpts.AllowedNetworkPolicies = []string{"corp-pypi"}
	failDrv, err := newDriver(failBackend, failOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := failDrv.Create(context.Background(), restrictedSandbox); !errors.Is(err, ErrInvalidRuntime) {
		t.Fatalf("expected ErrInvalidRuntime on create failure, got %v", err)
	}
	if failNet.acquires != 1 || failNet.releases != 1 {
		t.Fatalf("create-failure compensation did not release gateway: acquires=%d releases=%d", failNet.acquires, failNet.releases)
	}
}

func TestDriverRestrictedCodingH1CompensationPreservesAttachmentAndH2ResumeChecksBeforeUnpause(t *testing.T) {
	restrictedSandbox := testSandbox(time.Now().UTC())
	restrictedSandbox.ID = "sbx-h12-1"
	restrictedSandbox.Network = lifecycle.NetworkPolicy{
		Mode:                  lifecycle.NetworkRestricted,
		PolicyReference:       "corp-pypi",
		EgressGatewayRequired: true,
	}

	// H1: If start fails AND compensation Release fails, network-attachment.json MUST be preserved
	// so a subsequent Remove() still releases the gateway/network cleanly.
	b1 := newFakeEngine()
	b1.startErrAfterEffect = errors.New("start failed")
	n1 := &fakeCodingRestrictedNetwork{releaseErr: errors.New("transient docker network error")}
	o1 := testOptions(t)
	o1.RestrictedNetwork = n1
	o1.AllowedNetworkPolicies = []string{"corp-pypi"}
	d1, err := newDriver(b1, o1)
	if err != nil {
		t.Fatal(err)
	}
	if err := d1.Create(context.Background(), restrictedSandbox); err == nil {
		t.Fatal("expected Create to fail when start fails")
	}
	att, hasAtt, attErr := d1.loadSandboxNetworkAttachment(restrictedSandbox.ID)
	if attErr != nil || !hasAtt || att.DockerName == "" {
		t.Fatalf("H1 regression: network-attachment.json lost after failed compensation (hasAtt=%v err=%v)", hasAtt, attErr)
	}
	// Round 2 H1: Inspect MUST NOT report RuntimeAbsent while residual network-attachment.json exists
	// (so termination coordinator invokes Remove() instead of skipping network cleanup!).
	obsBeforeRemove, err := d1.Inspect(context.Background(), restrictedSandbox.ID)
	if err != nil || obsBeforeRemove.State == coordinator.RuntimeAbsent {
		t.Fatalf("H1 regression: Inspect reported %+v (err=%v) while residual network attachment remained", obsBeforeRemove, err)
	}
	// Once transient network error clears, Remove() reads the preserved attachment and releases the gateway.
	n1.releaseErr = nil
	if err := d1.Remove(context.Background(), restrictedSandbox.ID); err != nil {
		t.Fatalf("Remove after failed compensation: %v", err)
	}
	if n1.releases < 2 {
		t.Fatalf("expected Remove() to retry Release using preserved attachment, got releases=%d", n1.releases)
	}
	obsAfterRemove, err := d1.Inspect(context.Background(), restrictedSandbox.ID)
	if err != nil || obsAfterRemove.State != coordinator.RuntimeAbsent {
		t.Fatalf("expected RuntimeAbsent after Remove cleared attachment, got %+v err=%v", obsAfterRemove, err)
	}

	// H2: Resume MUST verify gateway health BEFORE calling unpause AND on idempotent Resume.
	b2 := &pauseFakeEngine{fakeEngine: newFakeEngine()}
	n2 := &fakeCodingRestrictedNetwork{}
	o2 := testOptions(t)
	o2.RestrictedNetwork = n2
	o2.AllowedNetworkPolicies = []string{"corp-pypi"}
	d2, err := newDriver(b2, o2)
	if err != nil {
		t.Fatal(err)
	}
	if err := d2.Create(context.Background(), restrictedSandbox); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := d2.Suspend(context.Background(), restrictedSandbox.ID); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	// Gateway dies while paused: Resume MUST fail BEFORE unpausing container!
	n2.inspectErr = errors.New("gateway dead")
	if err := d2.Resume(context.Background(), restrictedSandbox.ID); !errors.Is(err, ErrInvalidRuntime) {
		t.Fatalf("Resume with dead gateway = %v, want ErrInvalidRuntime", err)
	}
	obs, err := d2.Inspect(context.Background(), restrictedSandbox.ID)
	if err != nil || obs.State != coordinator.RuntimeSuspended {
		t.Fatalf("H2 regression: container did not stay suspended when gateway was dead: obs=%+v err=%v", obs, err)
	}

	// Gateway recovers -> Resume succeeds -> then gateway dies while running -> idempotent Resume MUST fail!
	n2.inspectErr = nil
	if err := d2.Resume(context.Background(), restrictedSandbox.ID); err != nil {
		t.Fatalf("Resume after gateway recovery: %v", err)
	}
	n2.inspectErr = errors.New("gateway died while running")
	if err := d2.Resume(context.Background(), restrictedSandbox.ID); !errors.Is(err, ErrInvalidRuntime) {
		t.Fatalf("H2 regression: idempotent Resume with dead gateway = %v, want ErrInvalidRuntime", err)
	}

	// Round 3 H1/H3: Even while the auxiliary egress gateway is dead/paused and
	// regular Inspect() returns ErrInvalidRuntime, InspectForTermination() and
	// coordinator.Terminate() MUST cleanly remove the owned container + gateway
	// and reach ObservedTerminated rather than wedging in OperationOutcomeUnknown!
	if _, err := d2.Inspect(context.Background(), restrictedSandbox.ID); !errors.Is(err, ErrInvalidRuntime) {
		t.Fatalf("expected Inspect with dead gateway to return ErrInvalidRuntime, got %v", err)
	}
	termObs, err := d2.InspectForTermination(context.Background(), restrictedSandbox.ID)
	if err != nil || termObs.State == coordinator.RuntimeAbsent {
		t.Fatalf("InspectForTermination with dead gateway = %+v, %v (want non-absent, nil err)", termObs, err)
	}

	b3 := &pauseFakeEngine{fakeEngine: newFakeEngine()}
	n3 := &fakeCodingRestrictedNetwork{}
	o3 := testOptions(t)
	o3.RestrictedNetwork = n3
	o3.AllowedNetworkPolicies = []string{"corp-pypi"}
	d3, err := newDriver(b3, o3)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	repo := lifecyclemem.NewRepository()
	coord, err := coordinator.New(repo, d3, fixedTestClock(now))
	if err != nil {
		t.Fatalf("coordinator.New: %v", err)
	}
	cReq := testCreateRequest(now)
	cReq.Spec.SandboxID = "sbx-term-dead-gw"
	cReq.Spec.Network = lifecycle.NetworkPolicy{
		Mode:                  lifecycle.NetworkRestricted,
		PolicyReference:       "corp-pypi",
		EgressGatewayRequired: true,
	}
	acceptedCreate, err := coord.AcceptCreate(context.Background(), cReq)
	if err != nil {
		t.Fatalf("AcceptCreate: %v", err)
	}
	if _, err := coord.ReconcileOperation(context.Background(), acceptedCreate.Operation.ID); err != nil {
		t.Fatalf("ReconcileOperation(create): %v", err)
	}
	// Gateway dies while sandbox is running!
	n3.inspectErr = errors.New("gateway paused/unhealthy")
	tReq := lifecycle.TerminateRequest{
		MutationRequest: lifecycle.MutationRequest{
			OperationID:        "op-term-dead-gw",
			AttemptID:          "att-term-dead-gw",
			FencingToken:       2,
			IdempotencyKey:     "ik-term-dead-gw",
			RequestDigest:      "sha256:" + strings.Repeat("c", 64),
			ExpectedGeneration: 1,
			Deadline:           now.Add(10 * time.Minute),
		},
		Reason: "cleanup after gateway fault",
	}
	acceptedTerm, err := coord.AcceptTerminate(context.Background(), cReq.Spec.SandboxID, tReq)
	if err != nil {
		t.Fatalf("AcceptTerminate: %v", err)
	}
	res, err := coord.ReconcileOperation(context.Background(), acceptedTerm.Operation.ID)
	if err != nil {
		t.Fatalf("coordinator Terminate with dead gateway failed: %v", err)
	}
	if res.Operation.State != lifecycle.OperationSucceeded || res.Sandbox.ObservedState != lifecycle.ObservedTerminated {
		t.Fatalf("expected succeeded termination, got op=%s observed=%s", res.Operation.State, res.Sandbox.ObservedState)
	}
	if n3.releases != 1 || b3.removeCalls != 1 {
		t.Fatalf("expected coordinator Terminate to remove container and release network, got removes=%d releases=%d", b3.removeCalls, n3.releases)
	}

	// Round 4 H1/H3: A foreign sandbox's attachment planted in sandbox A's mount root
	// MUST be rejected with ErrOwnershipConflict by both InspectForTermination and Remove
	// without ever invoking Release on sandbox B's network.
	foreignID, err := restricted.CodingIdentity(o3.Namespace, o3.ControllerID, "sbx-other-b", "gen-1", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	pathsA, err := d3.prepareMounts("sbx-victim-a")
	if err != nil {
		t.Fatal(err)
	}
	foreignAtt := CodingNetworkAttachment{
		AllocationID:           "gen-1",
		DockerName:             "sandbox-coding-egress-bbbbbbbbbbbbbbbb",
		GatewayContainer:       "sandbox-coding-gateway-bbbbbbbbbbbbbbbb",
		GatewayAddress:         "10.220.0.18",
		LeaseID:                "coding-egress-bbbbbbbbbbbbbbbb",
		PolicyReference:        "corp-pypi",
		PolicyDigest:           "sha256:" + strings.Repeat("1", 64),
		WorkloadIdentityDigest: foreignID.Digest(),
		Generation:             1,
		Fence:                  1,
		EgressGateway:          true,
		Public:                 false,
	}
	if err := saveNetworkAttachment(pathsA, foreignAtt); err != nil {
		t.Fatal(err)
	}
	releasesBefore := n3.releases
	if _, err := d3.InspectForTermination(context.Background(), "sbx-victim-a"); !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("InspectForTermination(foreign attachment) = %v, want ErrOwnershipConflict", err)
	}
	if err := d3.Remove(context.Background(), "sbx-victim-a"); !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("Remove(foreign attachment) = %v, want ErrOwnershipConflict", err)
	}
	if n3.releases != releasesBefore {
		t.Fatalf("foreign attachment triggered Release (%d -> %d)", releasesBefore, n3.releases)
	}
}

type fixedTestClock time.Time

func (c fixedTestClock) Now() time.Time { return time.Time(c) }
