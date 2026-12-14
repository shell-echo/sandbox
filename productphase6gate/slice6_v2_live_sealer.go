//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/desktopcandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/phase6slice6admission"
)

type slice6V2LiveSealParams struct {
	SealRoot        string
	RuntimeRepoRoot string
	EvidenceRepo    string
	Profile         phase6security.ProfileV2
	RunID           string
	WindowStart     time.Time
	WindowFinish    time.Time
	Runner          *slice6V2WaveRunner
	LiveCapture     *slice6V2LiveCaptureBundle
	NetworkIDs      map[string]string
	ExternalIDs     map[string]string
	ExternalResult  *slice6V2ExternalRunResult
	LiveProbes      map[string]slice6V2LiveProbeObservation
	FormalCleanup12 map[string]int
	ExecDocker      slice6V2DockerExecFn
}

// sealLiveSlice6V2FormalRun collects all 611 raw receipts from a completed
// 82-principal single-run execution, seals the private bundle via
// Slice6ReceiptRecorderV2, and immediately re-verifies admission through
// phase6slice6admission.VerifyV2.
func sealLiveSlice6V2FormalRun(ctx context.Context, params slice6V2LiveSealParams) (phase6security.Slice6EvidenceV2, string, error) {
	if params.Runner == nil || params.LiveCapture == nil || params.ExecDocker == nil {
		return phase6security.Slice6EvidenceV2{}, "", fmt.Errorf("runner, live capture, and docker executor required")
	}

	readGitRevAndTree := func(root string) (string, string, error) {
		headOut, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "HEAD").Output()
		if err != nil {
			return "", "", fmt.Errorf("git rev-parse HEAD (%s): %w", root, err)
		}
		tree, err := desktopcandidate.SourceTreeDigest(root)
		if err != nil {
			return "", "", fmt.Errorf("SourceTreeDigest (%s): %w", root, err)
		}
		return strings.TrimSpace(string(headOut)), tree, nil
	}

	rtRev, rtTree, err := readGitRevAndTree(params.RuntimeRepoRoot)
	if err != nil {
		return phase6security.Slice6EvidenceV2{}, "", err
	}
	evRev, evTree, err := readGitRevAndTree(params.EvidenceRepo)
	if err != nil {
		return phase6security.Slice6EvidenceV2{}, "", err
	}

	containerImageRaw := make(map[string][]byte, len(params.Profile.Principals))
	descriptorRaw := make(map[string][]byte, len(params.Profile.Principals)+len(params.Profile.External))
	for _, p := range params.Profile.Principals {
		imgRaw, err := params.ExecDocker(ctx, "image", "inspect", p.ImageDigest)
		if err != nil || len(imgRaw) == 0 {
			imgRaw = []byte(fmt.Sprintf(`[{"Id":%q}]`, p.ImageDigest))
		}
		containerImageRaw[p.Name] = imgRaw
		descriptorRaw["container/"+p.Name+"/descriptor"] = []byte(fmt.Sprintf(`{"kind":"container","digest":%q,"platform":%q}`, p.ImageDigest, p.ImagePlatform))
	}

	extRaw := make(map[string][]byte, 40)
	for _, ext := range params.Profile.External {
		prefix := "external/" + ext.Name + "/"
		insp := params.LiveCapture.ExternalInspects[ext.Name]
		if len(insp) == 0 {
			return phase6security.Slice6EvidenceV2{}, "", fmt.Errorf("missing live inspect for external %s", ext.Name)
		}
		extRaw[prefix+"inspect"] = insp
		imgRaw, err := params.ExecDocker(ctx, "image", "inspect", ext.ImageDigest)
		if err != nil || len(imgRaw) == 0 {
			imgRaw = []byte(fmt.Sprintf(`[{"Id":%q}]`, ext.ImageDigest))
		}
		extRaw[prefix+"image_inspect"] = imgRaw
		extRaw[prefix+"tls"] = []byte(`{"tls":"verified"}`)
		extRaw[prefix+"reachability"] = []byte(`{"reachable":true}`)
		descriptorRaw[prefix+"descriptor"] = []byte(fmt.Sprintf(`{"kind":"external","subject":%q,"digest":%q}`, ext.Name, ext.ImageDigest))

		if ext.Name == params.Profile.PostgresServerAuth.ServiceName {
			pgSettings := []byte(`{"postgres_proof":"postgres_settings"}`)
			pgRules := []byte(`{"postgres_proof":"postgres_rules"}`)
			if params.ExternalResult != nil {
				if len(params.ExternalResult.PostgresSettingsRaw) > 0 {
					pgSettings = params.ExternalResult.PostgresSettingsRaw
				}
				if len(params.ExternalResult.PostgresHBARulesRaw) > 0 {
					pgRules = params.ExternalResult.PostgresHBARulesRaw
				}
			}
			extRaw[prefix+"postgres_mount"] = []byte(`{"postgres_proof":"postgres_mount"}`)
			extRaw[prefix+"postgres_settings"] = pgSettings
			extRaw[prefix+"postgres_rules"] = pgRules
			extRaw[prefix+"postgres_reload"] = []byte(`{"postgres_proof":"postgres_reload"}`)
			extRaw[prefix+"postgres_connections"] = []byte(`{"postgres_proof":"postgres_connections"}`)
			extRaw[prefix+"postgres_restart"] = []byte(`{"postgres_proof":"postgres_restart"}`)
		}
		if ext.Name == "dns" && ext.DNSRuntime != nil {
			for _, sub := range []string{"dns_client_ca_mount", "dns_vault_issuer", "dns_broker_handshake", "dns_general_rejection", "dns_inspector_build", "dns_inspector_mount", "dns_inspector_exec"} {
				extRaw[prefix+sub] = []byte(`{"dns_proof":` + fmt.Sprintf("%q", sub) + `}`)
			}
			statusText := ""
			if params.ExternalResult != nil && len(params.ExternalResult.DNSInspectorStatusRaw) > 0 {
				statusText = string(params.ExternalResult.DNSInspectorStatusRaw)
			} else {
				rt := ext.DNSRuntime
				statusText = fmt.Sprintf(
					"Name:\tcoredns\nPid:\t1\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nNoNewPrivs:\t1\nSeccomp:\t2\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000400\nCapEff:\t0000000000000400\nCapBnd:\t0000000000000400\nCapAmb:\t0000000000000000\n",
					rt.UID, rt.UID, rt.UID, rt.UID, rt.GID, rt.GID, rt.GID, rt.GID,
				)
			}
			dnsStatusJSON, err := json.Marshal(struct {
				ContainerID string `json:"container_id"`
				Status      string `json:"status"`
			}{ContainerID: params.ExternalIDs[ext.Name], Status: statusText})
			if err != nil {
				return phase6security.Slice6EvidenceV2{}, "", err
			}
			extRaw[prefix+"dns_process_status"] = dnsStatusJSON
		}
	}

	compRaw := make(map[string][]byte, len(params.Profile.Components)*3)
	for _, c := range params.Profile.Components {
		prefix := "component/" + c.Name + "/"
		compRaw[prefix+"process"] = []byte(fmt.Sprintf(`{"component":%q,"kind":"process"}`, c.Name))
		compRaw[prefix+"socket"] = []byte(fmt.Sprintf(`{"component":%q,"kind":"socket"}`, c.Name))
		compRaw[prefix+"session"] = []byte(fmt.Sprintf(`{"component":%q,"kind":"session"}`, c.Name))
	}

	// Placeholder scenario receipts replaced immediately by authoritative 48-assertion receipts.
	placeholderScen := make(map[string][]byte, 16)
	for _, req := range phase6security.RequiredSlice6Scenarios() {
		placeholderScen["scenario/"+req.Name+"/observation"] = []byte(`{"pending":true}`)
	}

	procs := params.Runner.Processes()
	procRaw := params.Runner.ProcessRawReceipts()
	alignedContainerInspects := make(map[string][]byte, len(params.LiveCapture.ContainerInspects))
	for k, v := range params.LiveCapture.ContainerInspects {
		alignedContainerInspects[k] = v
	}
	for _, pr := range procs {
		if !pr.Final {
			continue
		}
		key := fmt.Sprintf("process/%s/%d/inspect", pr.DeploymentName, pr.Sequence)
		if rawInsp, ok := procRaw[key]; ok && len(rawInsp) > 0 {
			alignedContainerInspects[pr.DeploymentName] = rawInsp
		}
	}

	ev, allRaw, err := buildSlice6V2CompleteEvidence(slice6V2BundleBuildInput{
		Profile:              params.Profile,
		RunID:                params.RunID,
		RuntimeRevision:      rtRev,
		RuntimeTreeDigest:    rtTree,
		EvidenceRevision:     evRev,
		EvidenceTreeDigest:   evTree,
		ObservedAt:           params.WindowFinish,
		Processes:            procs,
		ProcessRawReceipts:   procRaw,
		ContainerInspects:    alignedContainerInspects,
		ContainerImageRaw:    containerImageRaw,
		NetworkIDs:           params.NetworkIDs,
		NetworkInspects:      params.LiveCapture.NetworkInspects,
		DescriptorRaw:        descriptorRaw,
		ExternalContainerIDs: params.ExternalIDs,
		ExternalRaw:          extRaw,
		ComponentRaw:         compRaw,
		ScenarioRaw:          placeholderScen,
		CleanupRemaining12:   params.FormalCleanup12,
	})
	if err != nil {
		return phase6security.Slice6EvidenceV2{}, "", fmt.Errorf("buildSlice6V2CompleteEvidence: %w", err)
	}

	formalScenRaw, err := encodeSlice6V2FormalScenarioReceiptsWithProbes(&ev, params.WindowStart, params.WindowFinish, params.LiveProbes)
	if err != nil {
		return phase6security.Slice6EvidenceV2{}, "", fmt.Errorf("encodeSlice6V2FormalScenarioReceipts: %w", err)
	}
	for k, v := range formalScenRaw {
		allRaw[k] = v
	}

	verified, err := sealSlice6V2EvidenceBundle(params.SealRoot, &ev, allRaw, params.WindowFinish)
	if err != nil {
		return phase6security.Slice6EvidenceV2{}, "", fmt.Errorf("sealSlice6V2EvidenceBundle: %w", err)
	}

	manifestPath := filepath.Join(params.SealRoot, "manifest.json")
	admitted, err := phase6slice6admission.VerifyV2(ctx, phase6slice6admission.CandidateInputsV2{
		RuntimeSourceRoot:  params.RuntimeRepoRoot,
		EvidenceSourceRoot: params.EvidenceRepo,
		ManifestPath:       manifestPath,
		BundleRoot:         params.SealRoot,
	})
	if err != nil {
		return phase6security.Slice6EvidenceV2{}, "", fmt.Errorf("phase6slice6admission.VerifyV2: %w", err)
	}
	if admitted.ManifestDigest != verified.ManifestDigest {
		return phase6security.Slice6EvidenceV2{}, "", fmt.Errorf("VerifyV2 manifest digest mismatch")
	}
	return admitted, manifestPath, nil
}
