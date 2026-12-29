package productprovider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
	"github.com/shell-echo/sandbox/product"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
)

var allowedCodingShellCapabilities = map[string]providerv1.CapabilityRequirement{
	"exec-v1":              {ID: string(providerv1.CapabilityExec), Version: "1.0.0", Profile: "exec-v1"},
	"lifecycle-control-v1": {ID: string(providerv1.CapabilityLifecycleControl), Version: "1.0.0", Profile: "lifecycle-control-v1"},
	"terminal-v1":          {ID: string(providerv1.CapabilityTerminal), Version: "1.0.0", Profile: "terminal-v1"},
	"terminal-control-v1":  {ID: string(providerv1.CapabilityTerminalControl), Version: "1.0.0", Profile: "terminal-control-v1"},
	"terminal-connect-v1":  {ID: string(providerv1.CapabilityTerminalConnect), Version: "1.0.0", Profile: "terminal-connect-v1"},
}

func resolveCodingShellCapabilities(
	snapshot providerv1.Capabilities,
	expectedRevisionID string,
	profile Profile,
	requested []product.CapabilityRequirement,
	requestedLifetime time.Duration,
) ([]providerv1.CapabilityRequirement, bool) {
	if snapshot.ProviderRevisionID != expectedRevisionID || snapshot.APIVersion != providerv1.APIVersionV1 {
		return nil, false
	}
	minLeaseSeconds := int64(60)
	if sec := int64(requestedLifetime / time.Second); sec > minLeaseSeconds {
		minLeaseSeconds = sec
	}
	if snapshot.Limits.MaxCPUMillis < profile.CPUMillis ||
		snapshot.Limits.MaxMemoryBytes < profile.MemoryBytes ||
		snapshot.Limits.MaxEphemeralStorageBytes < profile.EphemeralBytes ||
		snapshot.Limits.MaxLeaseSeconds < minLeaseSeconds {
		return nil, false
	}
	var runtimeProfile *providerv1.RuntimeProfile
	matches := 0
	for i := range snapshot.RuntimeProfiles {
		if snapshot.RuntimeProfiles[i].ID == product.PrimaryCodingRuntimeProfile {
			runtimeProfile = &snapshot.RuntimeProfiles[i]
			matches++
		}
	}
	if matches != 1 || runtimeProfile == nil ||
		runtimeProfile.IsolationClass != providerv1.IsolationContainer ||
		!containsArchitecture(runtimeProfile.Architecture, profile.Architecture) {
		return nil, false
	}

	resolved := make([]providerv1.CapabilityRequirement, 0, len(runtimeProfile.CapabilityProfileIDs))
	seen := make(map[string]providerv1.CapabilityRequirement, len(runtimeProfile.CapabilityProfileIDs))
	for _, profileID := range runtimeProfile.CapabilityProfileIDs {
		req, allowed := allowedCodingShellCapabilities[profileID]
		if !allowed {
			return nil, false
		}
		if _, dup := seen[profileID]; dup {
			return nil, false
		}
		if !capabilityAdvertised(snapshot.Capabilities, req) {
			return nil, false
		}
		seen[profileID] = req
		resolved = append(resolved, req)
	}
	if _, hasExec := seen["exec-v1"]; !hasExec {
		return nil, false
	}
	if _, hasLifecycle := seen["lifecycle-control-v1"]; !hasLifecycle {
		return nil, false
	}
	for _, need := range requested {
		mapped, ok := seen[need.ProfileID]
		if !ok || mapped.ID != need.CapabilityID || mapped.Version != need.Version {
			return nil, false
		}
	}
	return resolved, true
}

func capabilityAdvertised(capabilities []providerv1.Capability, want providerv1.CapabilityRequirement) bool {
	for _, cap := range capabilities {
		if string(cap.ID) == want.ID && contains(cap.Versions, want.Version) && contains(cap.Profiles, want.Profile) {
			return true
		}
	}
	return false
}

// PrimaryCodingCapabilityReady probes Provider discovery and verifies that the
// configured sandbox-coding-shell-v1 profile, revision, architecture, limits,
// and mandatory exec + lifecycle-control capabilities are currently advertised.
func (c *Client) PrimaryCodingCapabilityReady(ctx context.Context) bool {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	if err := c.ensureMaterialReady(ctx); err != nil {
		return false
	}
	profile, ok := c.profileForRuntime(product.PrimaryCodingRuntimeProfile)
	if !ok {
		return false
	}
	snapshot, err := c.discover(ctx)
	if err != nil {
		return false
	}
	_, ready := resolveCodingShellCapabilities(snapshot, c.revisionID, profile, []product.CapabilityRequirement{
		{CapabilityID: string(providerv1.CapabilityExec), Version: "1.0.0", ProfileID: "exec-v1"},
	}, 60*time.Second)
	return ready
}

// AuthorizePrimaryLifecycle verifies that the Provider advertises the pinned
// revision and sandbox.lifecycle-control (1.0.0, lifecycle-control-v1) on the
// configured sandbox-coding-shell-v1 runtime profile.
func (c *Client) AuthorizePrimaryLifecycle(ctx context.Context) error {
	if ctx == nil {
		return product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.ensureMaterialReady(ctx); err != nil {
		return err
	}
	profile, ok := c.profileForRuntime(product.PrimaryCodingRuntimeProfile)
	if !ok {
		return product.ErrCapabilityUnsupported
	}
	snapshot, err := c.discover(ctx)
	if err != nil {
		return err
	}
	if !providerCapabilityReady(snapshot, profile.RuntimeProfileID, string(providerv1.CapabilityLifecycleControl), "1.0.0", "lifecycle-control-v1") {
		return product.ErrCapabilityUnsupported
	}
	return nil
}

// BuildPreparedCreateRequest discovers live capabilities, maps Product exec
// requirements onto the exact allowlisted Provider CodingShell capability set,
// and serializes the immutable CreateRequest bytes and digest before persistence.
func (c *Client) BuildPreparedCreateRequest(ctx context.Context, work product.ReconcileWork) (product.PreparedDispatch, error) {
	if ctx == nil || work.SlotKey != product.PrimarySlotKey || work.SlotGeneration < 1 ||
		work.OperationID == "" || work.AttemptID == "" || work.TenantID == "" || work.WorkspaceID == "" {
		return product.PreparedDispatch{}, product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return product.PreparedDispatch{}, err
	}
	profile, ok := c.profiles[work.Slot.ProfileID]
	if !ok {
		return product.PreparedDispatch{}, product.ErrCapabilityUnsupported
	}
	snapshot, err := c.discover(ctx)
	if err != nil {
		return product.PreparedDispatch{}, err
	}
	// H5: Derive prepared Create deadline from DB clock_timestamp() when leased
	// from PostgreSQL (falling back to client clock in direct unit tests).
	now := work.DBNow.UTC().Truncate(time.Second)
	if now.IsZero() {
		now = c.clock.Now().UTC().Truncate(time.Second)
	}
	requestedLifetime := work.WorkspaceExpiry.UTC().Sub(now)
	var requiredCaps []providerv1.CapabilityRequirement
	if profile.RuntimeProfileID == product.PrimaryCodingRuntimeProfile {
		mapped, ready := resolveCodingShellCapabilities(snapshot, c.revisionID, profile, work.Slot.RequiredCapabilities, requestedLifetime)
		if !ready {
			return product.PreparedDispatch{}, product.ErrCapabilityUnsupported
		}
		requiredCaps = mapped
	} else {
		if !profileReady(snapshot, profile, work.Slot.RequiredCapabilities) {
			return product.PreparedDispatch{}, product.ErrCapabilityUnsupported
		}
		requiredCaps = providerRequirements(work.Slot.RequiredCapabilities)
	}
	deadline := minTime(now.Add(2*time.Minute), work.WorkspaceExpiry.UTC()).Truncate(time.Second)
	if !deadline.After(now) {
		return product.PreparedDispatch{}, product.ErrInvalid
	}
	sandboxID := deterministicSandboxID(work)
	var workspaceBytes *int64
	if profile.WorkspaceBytes > 0 {
		v := profile.WorkspaceBytes
		workspaceBytes = &v
	}
	request := providerv1.CreateRequest{
		MutationEnvelope: providerv1.MutationEnvelope{
			OperationID:    work.OperationID,
			AttemptID:      work.AttemptID,
			FencingToken:   work.SlotGeneration,
			IdempotencyKey: "product-" + work.AttemptID,
			DeadlineAt:     deadline.Format(time.RFC3339),
		},
		ProtocolVersion: providerv1.APIVersionV1,
		Spec: providerv1.SandboxSpec{
			SandboxID:            sandboxID,
			TenantID:             work.TenantID,
			WorkOrderID:          work.OperationID,
			WorkspaceID:          work.WorkspaceID,
			BranchID:             "main",
			ProviderResolutionID: c.resolutionID,
			ProviderRevisionID:   c.revisionID,
			Image: providerv1.SandboxImage{
				Reference:    profile.ImageReference,
				Digest:       providerv1.SHA256Digest(profile.ImageDigest),
				Architecture: profile.Architecture,
			},
			RuntimeProfile: profile.RuntimeProfileID,
			Resources: providerv1.SandboxResources{
				CPUMillis:             profile.CPUMillis,
				MemoryBytes:           profile.MemoryBytes,
				EphemeralStorageBytes: profile.EphemeralBytes,
				WorkspaceBytes:        workspaceBytes,
				PIDsLimit:             profile.PIDsLimit,
			},
			RequiredCapabilities: requiredCaps,
			Network: func() providerv1.NetworkPolicy {
				if profile.NetworkPolicyReference == "" {
					return providerv1.NetworkPolicy{Mode: providerv1.NetworkNone}
				}
				egressRequired := true
				return providerv1.NetworkPolicy{
					Mode:                  providerv1.NetworkRestricted,
					PolicyReference:       profile.NetworkPolicyReference,
					EgressGatewayRequired: &egressRequired,
				}
			}(),
			Workspace: providerv1.WorkspacePolicy{
				Mode:                     providerv1.WorkspaceEphemeral,
				BaseRevisionID:           profile.BaseRevisionID,
				BaseRevisionDigest:       providerv1.SHA256Digest(profile.BaseRevisionDigest),
				BaseWorkspaceHeadVersion: 0,
				CommitMode:               providerv1.WorkspaceReadOnly,
				MountPath:                providerv1.WorkspaceMount,
			},
			Lease: providerv1.LeasePolicy{
				ExpiresAt:           work.WorkspaceExpiry.UTC().Format(time.RFC3339Nano),
				MaxExtensionSeconds: 3600,
			},
			Security: providerv1.SecurityPolicy{
				PrivilegeLevel:     providerv1.PrivilegeUnprivileged,
				RootFilesystem:     providerv1.RootFilesystemReadOnly,
				ServiceAccountMode: providerv1.ServiceAccountNone,
				SeccompProfile:     providerv1.SeccompRuntimeDefault,
			},
			SandboxSlotKey: providerv1.SandboxSlotKey(work.SlotKey),
		},
		TraceContext: json.RawMessage(`{}`),
	}
	digest, err := requestDigest(request)
	if err != nil {
		return product.PreparedDispatch{}, product.ErrInvalid
	}
	request.RequestDigest = providerv1.SHA256Digest(digest)
	body, err := json.Marshal(request)
	if err != nil {
		return product.PreparedDispatch{}, product.ErrInvalid
	}
	return product.PreparedDispatch{
		TenantID:           work.TenantID,
		Action:             "create",
		SandboxID:          sandboxID,
		RuntimeProfileID:   profile.RuntimeProfileID,
		ProviderRevisionID: c.revisionID,
		WorkOrderID:        work.OperationID,
		OperationID:        work.OperationID,
		AttemptID:          work.AttemptID,
		FencingToken:       work.SlotGeneration,
		PolicyDigest:       profile.PolicyDigest,
		RequestContractID:  "urn:shell-echo:sandbox:request:create:v1",
		RequestDigest:      digest,
		Method:             http.MethodPost,
		Path:               "/v1/sandboxes",
		RequestBodyBase64:  base64.StdEncoding.EncodeToString(body),
		DeadlineAt:         deadline,
	}, nil
}

// BuildPreparedTerminateRequest serializes the immutable TerminateRequest bytes
// and digest pinned to expectedGeneration and the original create WorkOrderID.
func (c *Client) BuildPreparedTerminateRequest(ctx context.Context, work product.ReconcileWork, expectedGeneration int64) (product.PreparedDispatch, error) {
	if ctx == nil || work.SandboxID == "" || work.WorkOrderID == "" || work.OperationID == "" ||
		work.AttemptID == "" || work.TenantID == "" || work.FencingToken < 1 || expectedGeneration < 1 {
		return product.PreparedDispatch{}, product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return product.PreparedDispatch{}, err
	}
	runtimeProfileID := work.RuntimeProfileID
	if runtimeProfileID == "" {
		runtimeProfileID = product.PrimaryCodingRuntimeProfile
	}
	profile, ok := c.profileForRuntime(runtimeProfileID)
	if !ok {
		return product.PreparedDispatch{}, product.ErrCapabilityUnsupported
	}
	// H5: Compute prepared Terminate deadline from DB clock_timestamp() (dbNow + 2m)
	// when leased from PostgreSQL (falling back to client clock in direct unit tests).
	now := work.DBNow.UTC().Truncate(time.Second)
	if now.IsZero() {
		now = c.clock.Now().UTC().Truncate(time.Second)
	}
	deadline := now.Add(2 * time.Minute)
	request := &providerv1.TerminateRequest{
		MutationEnvelope: providerv1.MutationEnvelope{
			OperationID:    work.OperationID,
			AttemptID:      work.AttemptID,
			FencingToken:   work.FencingToken,
			IdempotencyKey: "product-" + work.AttemptID,
			DeadlineAt:     deadline.Format(time.RFC3339),
		},
		ExpectedGeneration:        expectedGeneration,
		Reason:                    "product_workspace_terminate",
		PreserveWorkspaceSnapshot: false,
	}
	digest, err := mutationDigest(request)
	if err != nil {
		return product.PreparedDispatch{}, product.ErrInvalid
	}
	request.RequestDigest = providerv1.SHA256Digest(digest)
	body, err := json.Marshal(request)
	if err != nil {
		return product.PreparedDispatch{}, product.ErrInvalid
	}
	path := "/v1/sandboxes/" + url.PathEscape(work.SandboxID) + ":terminate"
	return product.PreparedDispatch{
		TenantID:           work.TenantID,
		Action:             "terminate",
		SandboxID:          work.SandboxID,
		RuntimeProfileID:   profile.RuntimeProfileID,
		ProviderRevisionID: c.revisionID,
		WorkOrderID:        work.WorkOrderID,
		OperationID:        work.OperationID,
		AttemptID:          work.AttemptID,
		FencingToken:       work.FencingToken,
		ExpectedGeneration: expectedGeneration,
		PolicyDigest:       profile.PolicyDigest,
		RequestContractID:  "urn:shell-echo:sandbox:request:terminate:v1",
		RequestDigest:      digest,
		Method:             http.MethodPost,
		Path:               path,
		RequestBodyBase64:  base64.StdEncoding.EncodeToString(body),
		DeadlineAt:         deadline,
	}, nil
}

// DispatchPreparedRequest verifies the persisted request body digest, signs a
// fresh Ed25519 admission JWT over the exact persisted request, transmits it,
// and classifies responses using the closed (status, code, retryable) table.
func (c *Client) DispatchPreparedRequest(ctx context.Context, prepared product.PreparedDispatch) (product.ProviderOperationEvidence, error) {
	now := c.clock.Now().UTC()
	unknownEvidence := func(code string) (product.ProviderOperationEvidence, error) {
		return product.ProviderOperationEvidence{
			ProviderRevisionID: c.revisionID,
			RuntimeProfileID:   prepared.RuntimeProfileID,
			SandboxID:          prepared.SandboxID,
			RequestDigest:      prepared.RequestDigest,
			State:              "outcome_unknown",
			ErrorCode:          code,
			OutcomeUnknown:     true,
			ObservedAt:         c.clock.Now().UTC(),
		}, product.ErrDispatchOutcomeUnknown
	}
	if ctx == nil || prepared.TenantID == "" || prepared.ProviderRevisionID != c.revisionID ||
		(prepared.Action != "create" && prepared.Action != "terminate") ||
		prepared.Method != http.MethodPost || prepared.Path == "" ||
		prepared.WorkOrderID == "" || prepared.OperationID == "" || prepared.AttemptID == "" ||
		prepared.SandboxID == "" || prepared.FencingToken < 1 || prepared.RequestDigest == "" {
		return unknownEvidence("invalid_prepared_dispatch")
	}
	expectedContractID := "urn:shell-echo:sandbox:request:create:v1"
	if prepared.Action == "terminate" {
		expectedContractID = "urn:shell-echo:sandbox:request:terminate:v1"
	}
	if prepared.RequestContractID != expectedContractID {
		return unknownEvidence("invalid_prepared_contract")
	}
	body, err := base64.StdEncoding.DecodeString(prepared.RequestBodyBase64)
	if err != nil || len(body) == 0 || len(body) > maxProviderBody {
		return unknownEvidence("corrupt_prepared_body")
	}
	verifiedDigest, err := rawRequestDigestExcludingField(body, "request_digest")
	if err != nil || verifiedDigest != prepared.RequestDigest {
		return unknownEvidence("prepared_digest_mismatch")
	}
	if prepared.Action == "create" {
		bodyTenantID, err := extractTenantIDFromPrepared(body, prepared.Action)
		if err != nil || bodyTenantID != prepared.TenantID {
			return unknownEvidence("prepared_tenant_mismatch")
		}
	}
	return c.dispatchPreparedWithTenant(ctx, prepared, body, prepared.TenantID, now)
}

func (c *Client) dispatchPreparedWithTenant(
	ctx context.Context,
	prepared product.PreparedDispatch,
	body []byte,
	tenantID string,
	now time.Time,
) (product.ProviderOperationEvidence, error) {
	unknownEvidence := func(code string) (product.ProviderOperationEvidence, error) {
		return product.ProviderOperationEvidence{
			ProviderRevisionID: c.revisionID,
			RuntimeProfileID:   prepared.RuntimeProfileID,
			SandboxID:          prepared.SandboxID,
			RequestDigest:      prepared.RequestDigest,
			State:              "outcome_unknown",
			ErrorCode:          code,
			OutcomeUnknown:     true,
			ObservedAt:         c.clock.Now().UTC(),
		}, product.ErrDispatchOutcomeUnknown
	}
	if err := c.ensureMaterialReady(ctx); err != nil {
		return product.ProviderOperationEvidence{
			ProviderRevisionID: c.revisionID,
			RuntimeProfileID:   prepared.RuntimeProfileID,
			SandboxID:          prepared.SandboxID,
			RequestDigest:      prepared.RequestDigest,
			State:              "failed",
			ErrorCode:          "material_unavailable",
			Retryable:          true,
			ObservedAt:         c.clock.Now().UTC(),
		}, product.ErrStoreUnavailable
	}
	headers, err := c.signAdmission(now, admissionSigningInput{
		PolicyDigest:         prepared.PolicyDigest,
		TenantID:             tenantID,
		WorkOrderID:          prepared.WorkOrderID,
		Operation:            prepared.Action,
		SandboxID:            prepared.SandboxID,
		OperationID:          prepared.OperationID,
		AttemptID:            prepared.AttemptID,
		FencingToken:         prepared.FencingToken,
		Deadline:             prepared.DeadlineAt,
		RequestContractID:    prepared.RequestContractID,
		RequestDigestProfile: "rfc8785-request-excluding-request-digest-v1",
		RequestDigest:        prepared.RequestDigest,
		Method:               prepared.Method,
		Path:                 prepared.Path,
	})
	if err != nil {
		if errors.Is(err, product.ErrStoreUnavailable) {
			return product.ProviderOperationEvidence{
				ProviderRevisionID: c.revisionID,
				RuntimeProfileID:   prepared.RuntimeProfileID,
				SandboxID:          prepared.SandboxID,
				RequestDigest:      prepared.RequestDigest,
				State:              "failed",
				ErrorCode:          "material_unavailable",
				Retryable:          true,
				ObservedAt:         c.clock.Now().UTC(),
			}, product.ErrStoreUnavailable
		}
		return unknownEvidence("admission_sign_failed")
	}
	httpRequest, err := http.NewRequestWithContext(ctx, prepared.Method, c.origin.String()+prepared.Path, bytes.NewReader(body))
	if err != nil {
		return unknownEvidence("invalid_http_request")
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Authorization", "Bearer "+headers.Bearer)
	httpRequest.Header.Set("X-Sandbox-Admission-Context", headers.Context)

	resp, err := c.httpClient.Do(httpRequest)
	if err != nil {
		return unknownEvidence("transport_unknown")
	}
	defer resp.Body.Close()

	// Priority 2: 202 Accepted -> strict schema-complete decode & field verification.
	if resp.StatusCode == http.StatusAccepted {
		expectedType := providerv1.OperationCreate
		if prepared.Action == "terminate" {
			expectedType = providerv1.OperationTerminate
		}
		op, err := decodeStrictProviderOperation(resp.Body)
		if err != nil ||
			op.OperationID != prepared.OperationID ||
			op.AttemptID != prepared.AttemptID ||
			op.SandboxID != prepared.SandboxID ||
			op.FencingToken != prepared.FencingToken ||
			op.Type != expectedType {
			return unknownEvidence("invalid_provider_response")
		}
		observed, err := time.Parse(time.RFC3339Nano, op.ObservedAt)
		if err != nil {
			return unknownEvidence("invalid_provider_timestamp")
		}
		evidence := product.ProviderOperationEvidence{
			ProviderRevisionID:  c.revisionID,
			RuntimeProfileID:    prepared.RuntimeProfileID,
			SandboxID:           prepared.SandboxID,
			ProviderOperationID: op.ProviderOperationID,
			RequestDigest:       prepared.RequestDigest,
			State:               string(op.Status),
			ObservedAt:          observed,
		}
		if op.Status == providerv1.OperationOutcomeUnknown {
			evidence.OutcomeUnknown = true
		}
		if op.Error != nil {
			evidence.ErrorCode = strings.ToLower(strings.ReplaceAll(op.Error.Code, "_", "-"))
			evidence.Retryable = op.Error.Retryable
			if op.Error.Outcome == providerv1.OutcomeUnknownFailure {
				evidence.OutcomeUnknown = true
			}
		}
		return evidence, nil
	}

	// Priorities 3–6: strictly decode schema-complete StandardError and apply closed (status, code, retryable) table.
	standard, err := decodeStrictStandardError(resp.Body)
	if err != nil {
		return unknownEvidence("unclassified_provider_response")
	}
	normalizedCode := strings.ToLower(strings.ReplaceAll(standard.Code, "_", "-"))
	baseEvidence := product.ProviderOperationEvidence{
		ProviderRevisionID: c.revisionID,
		RuntimeProfileID:   prepared.RuntimeProfileID,
		SandboxID:          prepared.SandboxID,
		RequestDigest:      prepared.RequestDigest,
		State:              "failed",
		ErrorCode:          normalizedCode,
		Retryable:          standard.Retryable,
		ObservedAt:         c.clock.Now().UTC(),
	}

	// Priority 3: Exact transient retryable tuples.
	if (resp.StatusCode == http.StatusTooManyRequests && standard.Code == "SANDBOX_RATE_LIMITED" && standard.Retryable) ||
		(resp.StatusCode == http.StatusServiceUnavailable && standard.Code == "SANDBOX_PROVIDER_UNAVAILABLE" && standard.Retryable) {
		return baseEvidence, product.ErrStoreUnavailable
	}

	// Priority 4: Exact 409 conflict tuples (retryable must be false).
	if resp.StatusCode == http.StatusConflict && !standard.Retryable {
		switch standard.Code {
		case "SANDBOX_GENERATION_CONFLICT":
			if prepared.Action == "terminate" {
				return baseEvidence, product.ErrProviderGenerationConflict
			}
			return unknownEvidence(normalizedCode)
		case "SANDBOX_STALE_FENCING_TOKEN":
			return baseEvidence, product.ErrProviderFencingConflict
		case "SANDBOX_IDEMPOTENCY_CONFLICT", "SANDBOX_CONFLICT":
			return unknownEvidence(normalizedCode)
		}
	}

	// Priority 5: Exact deterministic non-retryable client rejections.
	if !standard.Retryable {
		switch {
		case resp.StatusCode == http.StatusBadRequest && standard.Code == "SANDBOX_INVALID_REQUEST",
			resp.StatusCode == http.StatusUnauthorized && standard.Code == "SANDBOX_UNAUTHENTICATED",
			resp.StatusCode == http.StatusForbidden && standard.Code == "SANDBOX_FORBIDDEN",
			resp.StatusCode == http.StatusUnprocessableEntity && standard.Code == "SANDBOX_LIFECYCLE_UNSUPPORTED",
			resp.StatusCode == http.StatusUnprocessableEntity && standard.Code == "SANDBOX_CAPABILITY_UNSUPPORTED":
			return baseEvidence, product.ErrDispatchRejected
		}
	}

	// Priority 6: Closed default fallback for EVERYTHING ELSE.
	return unknownEvidence("unclassified_provider_error")
}

// ObserveSandbox queries GET /v1/sandboxes/{sandbox_id} using the exact 5-field
// read_sandbox descriptor and strictly decodes providerv1.Status.
func (c *Client) ObserveSandbox(ctx context.Context, work product.ProviderObservationWork) (product.PrimarySandboxStatus, error) {
	if ctx == nil || work.ProviderRevisionID != c.revisionID || work.SandboxID == "" ||
		work.OperationID == "" || work.AttemptID == "" || work.TenantID == "" || work.WorkspaceID == "" ||
		work.SlotGeneration < 1 {
		return product.PrimarySandboxStatus{}, product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return product.PrimarySandboxStatus{}, err
	}
	fencingToken := work.FencingToken
	if fencingToken < 1 {
		fencingToken = work.SlotGeneration
	}
	workOrderID := work.WorkOrderID
	if workOrderID == "" {
		workOrderID = work.OperationID
	}
	runtimeProfileID := work.RuntimeProfileID
	if runtimeProfileID == "" {
		runtimeProfileID = product.PrimaryCodingRuntimeProfile
	}
	profile, ok := c.profileForRuntime(runtimeProfileID)
	if !ok {
		return product.PrimarySandboxStatus{}, product.ErrCapabilityUnsupported
	}
	descriptor := map[string]any{
		"operation":     "read_sandbox",
		"sandbox_id":    work.SandboxID,
		"operation_id":  work.OperationID,
		"attempt_id":    work.AttemptID,
		"fencing_token": fencingToken,
	}
	digest, err := canonicalFullDigest(descriptor)
	if err != nil {
		return product.PrimarySandboxStatus{}, product.ErrInvalid
	}
	now := c.clock.Now().UTC()
	deadline := now.Add(time.Minute)
	path := "/v1/sandboxes/" + url.PathEscape(work.SandboxID)
	if err := c.ensureMaterialReady(ctx); err != nil {
		return product.PrimarySandboxStatus{}, err
	}
	headers, err := c.signAdmission(now, admissionSigningInput{
		PolicyDigest:         profile.PolicyDigest,
		TenantID:             work.TenantID,
		WorkOrderID:          workOrderID,
		Operation:            "read_sandbox",
		SandboxID:            work.SandboxID,
		OperationID:          work.OperationID,
		AttemptID:            work.AttemptID,
		FencingToken:         fencingToken,
		Deadline:             deadline,
		RequestContractID:    "urn:shell-echo:sandbox:descriptor:status:v1",
		RequestDigestProfile: "rfc8785-full-document-v1",
		RequestDigest:        digest,
		Method:               http.MethodGet,
		Path:                 path,
	})
	if err != nil {
		return product.PrimarySandboxStatus{}, product.ErrStoreUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin.String()+path, nil)
	if err != nil {
		return product.PrimarySandboxStatus{}, product.ErrInvalid
	}
	request.Header.Set("Authorization", "Bearer "+headers.Bearer)
	request.Header.Set("X-Sandbox-Admission-Context", headers.Context)
	response, err := c.httpClient.Do(request)
	if err != nil {
		return product.PrimarySandboxStatus{}, errors.Join(product.ErrStoreUnavailable, err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		standard, err := decodeStrictStandardError(response.Body)
		if err == nil && standard.Code == "SANDBOX_NOT_FOUND" {
			return product.PrimarySandboxStatus{}, product.ErrProviderNotFound
		}
		return product.PrimarySandboxStatus{}, product.ErrStoreUnavailable
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxProviderBody))
		return product.PrimarySandboxStatus{}, product.ErrStoreUnavailable
	}
	status, err := decodeStrictProviderStatus(response.Body)
	if err != nil {
		return product.PrimarySandboxStatus{}, product.ErrStoreUnavailable
	}
	if status.SandboxID != work.SandboxID ||
		status.TenantID != work.TenantID ||
		status.WorkOrderID != workOrderID ||
		status.WorkspaceID != work.WorkspaceID ||
		status.ProviderRevisionID != c.revisionID ||
		status.RuntimeProfile != runtimeProfileID ||
		status.Generation < 1 {
		return product.PrimarySandboxStatus{}, product.ErrStoreUnavailable
	}
	observedAt, err := time.Parse(time.RFC3339Nano, status.UpdatedAt)
	if err != nil {
		return product.PrimarySandboxStatus{}, product.ErrStoreUnavailable
	}
	return product.PrimarySandboxStatus{
		SandboxID:          status.SandboxID,
		TenantID:           status.TenantID,
		WorkOrderID:        status.WorkOrderID,
		WorkspaceID:        status.WorkspaceID,
		ProviderRevisionID: status.ProviderRevisionID,
		RuntimeProfileID:   status.RuntimeProfile,
		DesiredState:       string(status.DesiredState),
		ObservedState:      string(status.ObservedState),
		Generation:         status.Generation,
		ObservedGeneration: status.ObservedGeneration,
		ObservedAt:         observedAt,
	}, nil
}

func readBoundedJSON(reader io.Reader) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("provider response body is nil")
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxProviderBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maxProviderBody || !utf8.Valid(raw) {
		return nil, errors.New("provider response size or UTF-8 encoding is invalid")
	}
	if err := validateStrictJSONObject(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func validateStrictJSONObject(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("provider response must be a JSON object")
	}
	if err := validateStrictJSONObjectBody(dec, 1); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("provider response contains trailing data")
	}
	return nil
}

func validateStrictJSONObjectBody(dec *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("provider JSON nesting depth exceeded")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("provider JSON object key must be string")
		}
		if _, dup := seen[key]; dup {
			return errors.New("provider JSON contains duplicate object key")
		}
		seen[key] = struct{}{}
		valTok, err := dec.Token()
		if err != nil {
			return err
		}
		if err := validateStrictJSONToken(dec, valTok, depth+1); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return errors.New("provider JSON object was not closed")
	}
	return nil
}

func validateStrictJSONToken(dec *json.Decoder, tok json.Token, depth int) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return validateStrictJSONObjectBody(dec, depth)
	case '[':
		if depth > 32 {
			return errors.New("provider JSON nesting depth exceeded")
		}
		for dec.More() {
			elemTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := validateStrictJSONToken(dec, elemTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return errors.New("provider JSON array was not closed")
		}
		return nil
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

func decodeStrictJSONObject(reader io.Reader, allowed map[string]struct{}, required []string) (map[string]json.RawMessage, error) {
	raw, err := readBoundedJSON(reader)
	if err != nil {
		return nil, err
	}
	return parseStrictObjectFields(raw, allowed, required)
}

func parseStrictObjectFields(raw []byte, allowed map[string]struct{}, required []string) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, err
	}
	for key, val := range fields {
		if allowed != nil {
			if _, ok := allowed[key]; !ok {
				return nil, errors.New("unknown or wrong-case JSON key")
			}
		}
		if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			return nil, errors.New("null JSON member is not permitted")
		}
	}
	for _, req := range required {
		if _, ok := fields[req]; !ok {
			return nil, errors.New("missing required JSON member")
		}
	}
	return fields, nil
}

func parseStrictString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var out string
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return "", false
	}
	return out, true
}

func parseStrictBool(raw json.RawMessage) (bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("true")) {
		return true, true
	}
	if bytes.Equal(trimmed, []byte("false")) {
		return false, true
	}
	return false, false
}

func parseStrictInt64(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '"' {
		return 0, false
	}
	s := string(trimmed)
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v, true
	}
	// N2: Support JSON Schema mathematical integer values expressed in fractional
	// or exponent form (e.g. 1.0, 2e0, 1e2) while rejecting non-JSON numbers,
	// fractional non-integers (1.5), and values outside int64 range.
	if !isStrictJSONNumberSyntax(s) {
		return 0, false
	}
	rat, ok := new(big.Rat).SetString(s)
	if !ok || !rat.IsInt() || !rat.Num().IsInt64() {
		return 0, false
	}
	return rat.Num().Int64(), true
}

func isStrictJSONNumberSyntax(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[i] == '-' {
		i++
		if i == len(s) {
			return false
		}
	}
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i == len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i == len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
}

func validProviderErrorCode(code string) bool {
	if len(code) < 3 || len(code) > 64 {
		return false
	}
	if code[0] < 'A' || code[0] > 'Z' {
		return false
	}
	for i := 1; i < len(code); i++ {
		c := code[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func validProviderSlotKey(key string) bool {
	if len(key) < 1 || len(key) > 128 {
		return false
	}
	c0 := key[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < '0' || c0 > '9') {
		return false
	}
	for i := 1; i < len(key); i++ {
		c := key[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '/' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validProviderRef(ref string) bool {
	if len(ref) < 1 || len(ref) > 400 || !asciiAlphaNumeric(ref[0]) {
		return false
	}
	for i := 1; i < len(ref); i++ {
		c := ref[i]
		if !asciiAlphaNumeric(c) && c != '.' && c != '_' && c != ':' && c != '/' && c != '-' {
			return false
		}
	}
	return true
}

func validUTF8Length(value string, minRunes, maxRunes int) bool {
	n := utf8.RuneCountInString(value)
	return n >= minRunes && n <= maxRunes
}

var (
	standardErrorAllowedKeys = map[string]struct{}{
		"code": {}, "message": {}, "retryable": {}, "trace_id": {}, "details": {},
	}
	standardErrorRequiredKeys        = []string{"code", "message", "retryable", "trace_id"}
	standardErrorDetailsAllowedKeys  = map[string]struct{}{"first_available_sequence": {}, "latest_sequence": {}}
	standardErrorDetailsRequiredKeys = []string{"first_available_sequence", "latest_sequence"}

	providerErrorAllowedKeys = map[string]struct{}{
		"code": {}, "message": {}, "retryable": {}, "outcome": {}, "provider_code": {}, "details": {},
	}
	providerErrorRequiredKeys = []string{"code", "message", "retryable", "outcome"}

	providerOperationAllowedKeys = map[string]struct{}{
		"operation_id": {}, "attempt_id": {}, "fencing_token": {}, "sandbox_id": {},
		"type": {}, "status": {}, "provider_operation_id": {}, "result_reference": {},
		"error": {}, "observed_at": {},
	}
	providerOperationRequiredKeys = []string{
		"operation_id", "attempt_id", "fencing_token", "sandbox_id", "type", "status", "observed_at",
	}

	providerStatusAllowedKeys = map[string]struct{}{
		"sandbox_id": {}, "tenant_id": {}, "work_order_id": {}, "workspace_id": {},
		"provider_revision_id": {}, "desired_state": {}, "observed_state": {},
		"generation": {}, "observed_generation": {}, "runtime_profile": {},
		"runtime_endpoint_reference": {}, "lease_expires_at": {}, "snapshot_reference": {},
		"last_error": {}, "created_at": {}, "updated_at": {}, "sandbox_slot_key": {},
		"agent_run_id": {}, "provider_state_reference": {},
	}
	providerStatusRequiredKeys = []string{
		"sandbox_id", "tenant_id", "work_order_id", "workspace_id",
		"provider_revision_id", "desired_state", "observed_state", "generation",
		"observed_generation", "lease_expires_at", "created_at", "updated_at", "sandbox_slot_key",
	}
)

func decodeStrictStandardError(reader io.Reader) (providerv1.StandardError, error) {
	fields, err := decodeStrictJSONObject(reader, standardErrorAllowedKeys, standardErrorRequiredKeys)
	if err != nil {
		return providerv1.StandardError{}, err
	}
	code, ok := parseStrictString(fields["code"])
	if !ok || !validProviderErrorCode(code) {
		return providerv1.StandardError{}, errors.New("invalid standard error code")
	}
	message, ok := parseStrictString(fields["message"])
	if !ok || !validUTF8Length(message, 1, 512) {
		return providerv1.StandardError{}, errors.New("invalid standard error message")
	}
	retryable, ok := parseStrictBool(fields["retryable"])
	if !ok {
		return providerv1.StandardError{}, errors.New("invalid standard error retryable")
	}
	traceID, ok := parseStrictString(fields["trace_id"])
	if !ok || !validUTF8Length(traceID, 1, 200) {
		return providerv1.StandardError{}, errors.New("invalid standard error trace_id")
	}
	out := providerv1.StandardError{
		Code:      code,
		Message:   message,
		Retryable: retryable,
		TraceID:   traceID,
	}
	if rawDetails, present := fields["details"]; present {
		detailFields, err := parseStrictObjectFields(rawDetails, standardErrorDetailsAllowedKeys, standardErrorDetailsRequiredKeys)
		if err != nil {
			return providerv1.StandardError{}, err
		}
		const maxSeq = int64(9007199254740991)
		firstSeq, ok1 := parseStrictInt64(detailFields["first_available_sequence"])
		latestSeq, ok2 := parseStrictInt64(detailFields["latest_sequence"])
		if !ok1 || !ok2 || firstSeq < 1 || firstSeq > maxSeq || latestSeq < 1 || latestSeq > maxSeq {
			return providerv1.StandardError{}, errors.New("invalid standard error details")
		}
		out.Details = providerv1.BoundedDetails{
			"first_available_sequence": firstSeq,
			"latest_sequence":          latestSeq,
		}
	}
	return out, nil
}

func decodeStrictProviderError(raw json.RawMessage) (*providerv1.ProviderError, error) {
	fields, err := parseStrictObjectFields(raw, providerErrorAllowedKeys, providerErrorRequiredKeys)
	if err != nil {
		return nil, err
	}
	code, ok := parseStrictString(fields["code"])
	if !ok || !validProviderErrorCode(code) {
		return nil, errors.New("invalid provider error code")
	}
	message, ok := parseStrictString(fields["message"])
	if !ok || !validUTF8Length(message, 1, 512) {
		return nil, errors.New("invalid provider error message")
	}
	retryable, ok := parseStrictBool(fields["retryable"])
	if !ok {
		return nil, errors.New("invalid provider error retryable")
	}
	var outcome providerv1.ErrorOutcome
	if err := json.Unmarshal(fields["outcome"], &outcome); err != nil {
		return nil, err
	}
	out := &providerv1.ProviderError{
		Code:      code,
		Message:   message,
		Retryable: retryable,
		Outcome:   outcome,
	}
	if rawPC, present := fields["provider_code"]; present {
		pc, ok := parseStrictString(rawPC)
		if !ok || !validProviderErrorCode(pc) {
			return nil, errors.New("invalid provider error provider_code")
		}
		out.ProviderCode = pc
	}
	if rawDetails, present := fields["details"]; present {
		detailFields, err := parseStrictObjectFields(rawDetails, nil, nil)
		if err != nil || len(detailFields) > 16 {
			return nil, errors.New("invalid provider error details")
		}
		out.Details = make(providerv1.BoundedDetails, len(detailFields))
		for k, v := range detailFields {
			s, ok := parseStrictString(v)
			if !ok || !validUTF8Length(s, 0, 256) {
				return nil, errors.New("invalid provider error detail value")
			}
			out.Details[k] = s
		}
	}
	return out, nil
}

func decodeStrictProviderOperation(reader io.Reader) (providerv1.Operation, error) {
	fields, err := decodeStrictJSONObject(reader, providerOperationAllowedKeys, providerOperationRequiredKeys)
	if err != nil {
		return providerv1.Operation{}, err
	}
	opID, ok := parseStrictString(fields["operation_id"])
	if !ok || !providerIdentifier(opID) {
		return providerv1.Operation{}, errors.New("invalid operation_id")
	}
	attID, ok := parseStrictString(fields["attempt_id"])
	if !ok || !providerIdentifier(attID) {
		return providerv1.Operation{}, errors.New("invalid attempt_id")
	}
	fencing, ok := parseStrictInt64(fields["fencing_token"])
	if !ok || fencing < 1 {
		return providerv1.Operation{}, errors.New("invalid fencing_token")
	}
	sbID, ok := parseStrictString(fields["sandbox_id"])
	if !ok || !providerIdentifier(sbID) {
		return providerv1.Operation{}, errors.New("invalid sandbox_id")
	}
	var opType providerv1.OperationType
	if err := json.Unmarshal(fields["type"], &opType); err != nil {
		return providerv1.Operation{}, err
	}
	var opStatus providerv1.OperationState
	if err := json.Unmarshal(fields["status"], &opStatus); err != nil {
		return providerv1.Operation{}, err
	}
	observedAt, ok := parseStrictString(fields["observed_at"])
	if !ok {
		return providerv1.Operation{}, errors.New("invalid observed_at")
	}
	if _, err := time.Parse(time.RFC3339Nano, observedAt); err != nil {
		return providerv1.Operation{}, err
	}
	out := providerv1.Operation{
		OperationID:  opID,
		AttemptID:    attID,
		FencingToken: fencing,
		SandboxID:    sbID,
		Type:         opType,
		Status:       opStatus,
		ObservedAt:   observedAt,
	}
	if rawPOID, present := fields["provider_operation_id"]; present {
		poid, ok := parseStrictString(rawPOID)
		if !ok || !providerIdentifier(poid) {
			return providerv1.Operation{}, errors.New("invalid provider_operation_id")
		}
		out.ProviderOperationID = poid
	}
	if rawResRef, present := fields["result_reference"]; present {
		rr, ok := parseStrictString(rawResRef)
		if !ok || !validProviderRef(rr) {
			return providerv1.Operation{}, errors.New("invalid result_reference")
		}
		out.ResultReference = rr
	}
	if rawErr, present := fields["error"]; present {
		pe, err := decodeStrictProviderError(rawErr)
		if err != nil {
			return providerv1.Operation{}, err
		}
		out.Error = pe
	}
	return out, nil
}

func decodeStrictProviderStatus(reader io.Reader) (providerv1.Status, error) {
	fields, err := decodeStrictJSONObject(reader, providerStatusAllowedKeys, providerStatusRequiredKeys)
	if err != nil {
		return providerv1.Status{}, err
	}
	sbID, ok := parseStrictString(fields["sandbox_id"])
	if !ok || !providerIdentifier(sbID) {
		return providerv1.Status{}, errors.New("invalid sandbox_id")
	}
	tenantID, ok := parseStrictString(fields["tenant_id"])
	if !ok || !providerIdentifier(tenantID) {
		return providerv1.Status{}, errors.New("invalid tenant_id")
	}
	workOrderID, ok := parseStrictString(fields["work_order_id"])
	if !ok || !providerIdentifier(workOrderID) {
		return providerv1.Status{}, errors.New("invalid work_order_id")
	}
	workspaceID, ok := parseStrictString(fields["workspace_id"])
	if !ok || !providerIdentifier(workspaceID) {
		return providerv1.Status{}, errors.New("invalid workspace_id")
	}
	revID, ok := parseStrictString(fields["provider_revision_id"])
	if !ok || !providerIdentifier(revID) {
		return providerv1.Status{}, errors.New("invalid provider_revision_id")
	}
	var desired providerv1.DesiredState
	if err := json.Unmarshal(fields["desired_state"], &desired); err != nil {
		return providerv1.Status{}, err
	}
	var observed providerv1.ObservedState
	if err := json.Unmarshal(fields["observed_state"], &observed); err != nil {
		return providerv1.Status{}, err
	}
	gen, ok := parseStrictInt64(fields["generation"])
	if !ok || gen < 1 {
		return providerv1.Status{}, errors.New("invalid generation")
	}
	obsGen, ok := parseStrictInt64(fields["observed_generation"])
	if !ok || obsGen < 0 {
		return providerv1.Status{}, errors.New("invalid observed_generation")
	}
	leaseExp, ok := parseStrictString(fields["lease_expires_at"])
	if !ok {
		return providerv1.Status{}, errors.New("invalid lease_expires_at")
	}
	if _, err := time.Parse(time.RFC3339Nano, leaseExp); err != nil {
		return providerv1.Status{}, err
	}
	createdAt, ok := parseStrictString(fields["created_at"])
	if !ok {
		return providerv1.Status{}, errors.New("invalid created_at")
	}
	if _, err := time.Parse(time.RFC3339Nano, createdAt); err != nil {
		return providerv1.Status{}, err
	}
	updatedAt, ok := parseStrictString(fields["updated_at"])
	if !ok {
		return providerv1.Status{}, errors.New("invalid updated_at")
	}
	if _, err := time.Parse(time.RFC3339Nano, updatedAt); err != nil {
		return providerv1.Status{}, err
	}
	slotKey, ok := parseStrictString(fields["sandbox_slot_key"])
	if !ok || !validProviderSlotKey(slotKey) {
		return providerv1.Status{}, errors.New("invalid sandbox_slot_key")
	}
	out := providerv1.Status{
		SandboxID:          sbID,
		TenantID:           tenantID,
		WorkOrderID:        workOrderID,
		WorkspaceID:        workspaceID,
		ProviderRevisionID: revID,
		DesiredState:       desired,
		ObservedState:      observed,
		Generation:         gen,
		ObservedGeneration: obsGen,
		LeaseExpiresAt:     leaseExp,
		CreatedAt:          createdAt,
		UpdatedAt:          updatedAt,
		SandboxSlotKey:     providerv1.SandboxSlotKey(slotKey),
	}
	if rawRP, present := fields["runtime_profile"]; present {
		rp, ok := parseStrictString(rawRP)
		if !ok || !validUTF8Length(rp, 1, 200) {
			return providerv1.Status{}, errors.New("invalid runtime_profile")
		}
		out.RuntimeProfile = rp
	}
	if rawEP, present := fields["runtime_endpoint_reference"]; present {
		ep, ok := parseStrictString(rawEP)
		if !ok || !validProviderRef(ep) {
			return providerv1.Status{}, errors.New("invalid runtime_endpoint_reference")
		}
		out.RuntimeEndpointReference = ep
	}
	if rawSnap, present := fields["snapshot_reference"]; present {
		snap, ok := parseStrictString(rawSnap)
		if !ok || !validProviderRef(snap) {
			return providerv1.Status{}, errors.New("invalid snapshot_reference")
		}
		out.SnapshotReference = snap
	}
	if rawLE, present := fields["last_error"]; present {
		le, err := decodeStrictProviderError(rawLE)
		if err != nil {
			return providerv1.Status{}, err
		}
		out.LastError = le
	}
	if rawAR, present := fields["agent_run_id"]; present {
		ar, ok := parseStrictString(rawAR)
		if !ok || !providerIdentifier(ar) {
			return providerv1.Status{}, errors.New("invalid agent_run_id")
		}
		out.AgentRunID = ar
	}
	if rawPSR, present := fields["provider_state_reference"]; present {
		psr, ok := parseStrictString(rawPSR)
		if !ok || !validProviderRef(psr) {
			return providerv1.Status{}, errors.New("invalid provider_state_reference")
		}
		out.ProviderStateReference = psr
	}
	return out, nil
}

func rawRequestDigestExcludingField(raw []byte, field string) (string, error) {
	var members map[string]any
	if err := json.Unmarshal(raw, &members); err != nil {
		return "", err
	}
	delete(members, field)
	without, err := json.Marshal(members)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(without)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func extractTenantIDFromPrepared(raw []byte, action string) (string, error) {
	if action != "create" {
		return "", nil
	}
	var envelope struct {
		Spec struct {
			TenantID string `json:"tenant_id"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Spec.TenantID == "" {
		return "", product.ErrInvalid
	}
	return envelope.Spec.TenantID, nil
}
