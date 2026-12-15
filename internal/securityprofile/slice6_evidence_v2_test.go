package securityprofile

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestSlice6EvidenceV2RejectsInvalidProfileAndWrongCount(t *testing.T) {
	p := testCompleteV2Fields(t)
	if err := p.Validate(); err != nil {
		t.Fatalf("complete v2 profile: %v", err)
	}
	if len(p.Principals) != 82 {
		t.Fatalf("expected 82 principals, got %d", len(p.Principals))
	}
	for _, name := range []string{
		"provider-docker-control",
		"provider-docker-control-tls-agent",
		"provider-artifact-scanner",
		"provider-artifact-scanner-tls-agent",
	} {
		target, err := Slice6V2ImageTarget(name)
		if err != nil || target == "" {
			t.Fatalf("Slice6V2ImageTarget(%s) = %q, %v", name, target, err)
		}
	}
	var empty Slice6EvidenceV2
	if empty.Validate() == nil {
		t.Fatal("empty Slice6EvidenceV2 admitted")
	}
	raw, _ := json.Marshal(empty)
	if _, err := VerifySlice6EvidenceV2(raw); err == nil {
		t.Fatal("VerifySlice6EvidenceV2 admitted empty document")
	}
	// Verify count82 criterion enforces 82 for ProfileV2 and rejects 78.
	proj := Slice6Evidence{Profile: p.validatedEvidenceView()}
	spec := slice6ProbeSpecs["complete_container_inventory"]
	m82 := slice6ScenarioMeasurement{Assertion: "complete_container_inventory", ProbeKind: spec.Kind,
		Source: spec.Source, Target: spec.Target, Result: "observed", Count: 82}
	if !validSlice6ScenarioCriterion(m82, spec, proj) {
		t.Fatal("count82 criterion rejected 82 for 82-principal ProfileV2")
	}
	m78 := m82
	m78.Count = 78
	if validSlice6ScenarioCriterion(m78, spec, proj) {
		t.Fatal("count82 criterion accepted 78 for 82-principal ProfileV2")
	}
}

func validSlice6EvidenceV2Fixture(t *testing.T) Slice6EvidenceV2 {
	t.Helper()
	profile := testCompleteV2Fields(t)
	// Give every ordinary (non-composite, non-browser) principal a target-unique
	// digest so distinct build targets do not collide on ImageDigest in the fixture.
	for index := range profile.Principals {
		principal := &profile.Principals[index]
		if principal.Name == "provider-docker-control" {
			continue
		}
		target, err := Slice6V2ImageTarget(principal.Name)
		if err != nil {
			t.Fatalf("Slice6V2ImageTarget(%s): %v", principal.Name, err)
		}
		if target == Slice6BrowserPublishedImage {
			continue
		}
		principal.ImageDigest = testDigest("fixture-v2-image/" + target)
		principal.ImageReference = principal.ImageDigest
		principal.ImageConfigDigest = testDigest("fixture-v2-config/" + target)
		if principal.ImageIdentityKind == ImageIdentityOCIIndex {
			principal.ImageSelectedManifestDigest = testDigest("fixture-v2-selected/" + target)
		}
		tmp := Profile{SandboxIdentitySlots: profile.SandboxIdentitySlots}
		refreshSlice6ImageSlotDigest(&tmp, *principal)
		profile.SandboxIdentitySlots = tmp.SandboxIdentitySlots
	}
	profile.ProfileDigest = profile.Digest()
	if err := profile.Validate(); err != nil {
		t.Fatalf("v2 fixture profile validate: %v", err)
	}

	view := profile.validatedEvidenceView()
	observations := validObservations(view)
	for index := range observations.Containers {
		value := &observations.Containers[index]
		principal := profile.Principals[index]
		target, err := Slice6V2ImageTarget(principal.Name)
		if err != nil {
			t.Fatal(err)
		}
		value.ImageDescriptorProofDigest = testDigest("candidate-v2-descriptor-proof/" + target)
		if principal.ImageIdentityKind == ImageIdentityOCIIndex {
			value.RuntimeStoreDescriptor.MediaType = "application/vnd.oci.image.index.v1+json"
			value.SelectedManifestDescriptor.Digest = principal.ImageSelectedManifestDigest
		}
	}
	for index, network := range profile.Networks {
		observed := &observations.Networks[index]
		observed.ContainerIDs = nil
		observed.Endpoints = nil
		prefix, _ := netip.ParsePrefix(network.IPv4Subnet)
		fallbackAddr := prefix.Addr().Next().Next()
		for _, principal := range network.Principals {
			address, err := Slice6DesiredEndpointAddress(network.Name, principal)
			if err != nil {
				address, err = Slice6DesiredFinalServiceEndpointAddress(network.Name, principal)
			}
			if err != nil {
				address = fallbackAddr.String()
				fallbackAddr = fallbackAddr.Next()
			}
			containerID := testDigest("container/" + principal)[7:]
			observed.ContainerIDs = append(observed.ContainerIDs, containerID)
			observed.Endpoints = append(observed.Endpoints, NetworkEndpointObservation{
				ContainerID: containerID, IPv4Address: address,
			})
		}
		for _, service := range network.ExternalServices {
			address, err := Slice6DesiredFinalServiceEndpointAddress(network.Name, service)
			if err != nil {
				t.Fatalf("planned external endpoint %s/%s: %v", network.Name, service, err)
			}
			containerID := testDigest("v2-external-container/" + service)[7:]
			observed.ContainerIDs = append(observed.ContainerIDs, containerID)
			observed.Endpoints = append(observed.Endpoints, NetworkEndpointObservation{
				ContainerID: containerID, IPv4Address: address,
			})
		}
		sort.Strings(observed.ContainerIDs)
		sort.Slice(observed.Endpoints, func(i, j int) bool {
			return observed.Endpoints[i].ContainerID < observed.Endpoints[j].ContainerID
		})
	}

	baseTime := time.Now().UTC()
	now := baseTime.Add(-10 * time.Second).Format(time.RFC3339Nano)
	later := baseTime.Add(-9 * time.Second).Format(time.RFC3339Nano)
	evidence := Slice6EvidenceV2{
		ID:                 Slice6EvidenceID,
		Version:            Slice6EvidenceVersionV2,
		RunID:              strings.Repeat("e", 32),
		ReceiptIndexDigest: testDigest("v2-receipt-index"),
		Scope:              "same_host_local_candidate_non_release",
		RuntimeRevision:    strings.Repeat("a", 40),
		RuntimeTreeDigest:  testDigest("v2-runtime-tree"),
		EvidenceRevision:   strings.Repeat("b", 40),
		EvidenceTreeDigest: testDigest("v2-evidence-tree"),
		ObservedAt:         baseTime.Format(time.RFC3339Nano),
		Profile:            profile,
		Observations:       observations,
		NonClaims: []string{
			"independent_host_or_platform_enforcement",
			"complete_application_image_publication_and_signing",
			"production_readiness",
		},
	}

	for index, principal := range profile.Principals {
		sequence := 1
		if slices.Contains(slice6RestartSubjects, principal.Name) {
			evidence.Processes = append(evidence.Processes, Slice6ProcessEvidence{
				DeploymentName: principal.Name,
				Sequence:       1,
				ContainerID:    testDigest("v2-old-container/" + principal.Name)[7:],
				CommandDigest:  testDigest("v2-command/" + principal.Name),
				ConfigDigest:   testDigest("v2-old-config/" + principal.Name),
				InspectDigest:  testDigest("v2-old-inspect/" + principal.Name),
				StartedAt:      now,
				FinishedAt:     baseTime.Add(-8 * time.Second).Format(time.RFC3339Nano),
			})
			sequence = 2
		}
		proc := Slice6ProcessEvidence{
			DeploymentName: principal.Name,
			Sequence:       sequence,
			ContainerID:    observations.Containers[index].ContainerID,
			CommandDigest:  testDigest("v2-command/" + principal.Name),
			ConfigDigest:   testDigest("v2-config/" + principal.Name),
			InspectDigest:  observations.Containers[index].ContainerInspectDigest,
			StartedAt:      now,
			FinishedAt:     later,
			Final:          true,
		}
		if sequence == 2 {
			proc.StartedAt = baseTime.Add(-7 * time.Second).Format(time.RFC3339Nano)
			proc.FinishedAt = baseTime.Add(-6 * time.Second).Format(time.RFC3339Nano)
		}
		evidence.Processes = append(evidence.Processes, proc)
	}

	for _, component := range observations.Components {
		evidence.Components = append(evidence.Components, Slice6ComponentEvidence{
			Name:                     component.Name,
			ParentContainerID:        component.ParentContainerID,
			PID:                      component.PID,
			ProcessStartTicks:        component.ProcessStartTicks,
			ProcessInspectDigest:     component.ProcessInspectDigest,
			SocketInspectDigest:      component.SocketInspectDigest,
			SessionAssociationDigest: component.SessionAssociationDigest,
		})
	}

	for _, external := range profile.External {
		selected := external.ImageDigest
		storeMediaType := "application/vnd.oci.image.manifest.v1+json"
		if external.ImageIdentityKind == ImageIdentityOCIIndex {
			selected = external.ImageSelectedManifestDigest
			storeMediaType = "application/vnd.oci.image.index.v1+json"
		}
		item := Slice6ExternalEvidence{
			Name:                       external.Name,
			IdentityDigest:             external.IdentityDigest,
			ContainerID:                testDigest("v2-external-container/" + external.Name)[7:],
			ImageReference:             external.ImageReference,
			RuntimeStoreImageID:        external.ImageDigest,
			SelectedManifestDigest:     selected,
			RuntimeStoreDescriptor:     ImageDescriptor{MediaType: storeMediaType, Digest: external.ImageDigest, Size: 1234},
			SelectedManifestDescriptor: ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: selected, Size: 1234},
			OCIConfigDigest:            external.ImageConfigDigest,
			RuntimePlatform:            external.ImagePlatform,
			DescriptorProofDigest:      testDigest("v2-external-descriptor/" + external.Name),
			ContainerInspectDigest:     testDigest("v2-external-container-inspect/" + external.Name),
			ImageInspectDigest:         testDigest("v2-external-image-inspect/" + external.Name),
			TLSProbeDigest:             testDigest("v2-tls/" + external.Name),
			ReachabilityProbeDigest:    testDigest("v2-reachability/" + external.Name),
			RestoreDomainSeparated:     external.Name == "action-history-postgres" || external.Name == "capacity-valkey",
		}
		if external.Name == profile.PostgresServerAuth.ServiceName {
			var clientCA TrustAnchor
			for _, anchor := range profile.TrustAnchors {
				if anchor.ID == profile.PostgresServerAuth.ClientCAAnchorID {
					clientCA = anchor
				}
			}
			item.PostgresServerAuth = &Slice6PostgresServerAuthEvidence{
				ProfileDigest:                profile.ProfileDigest,
				HBAArtifactID:                profile.PostgresServerAuth.HBAArtifactID,
				HBADigest:                    profile.PostgresServerAuth.HBADigest,
				ClientCAArtifactID:           clientCA.ArtifactID,
				ClientCABundleDigest:         clientCA.BundleDigest,
				ApprovedIngressCIDR:          profile.PostgresServerAuth.IngressCIDR,
				ReadOnlyMountInspectDigest:   testDigest("v2-postgres/mount"),
				ServerSettingsProbeDigest:    testDigest("v2-postgres/settings"),
				OrderedParsedRulesDigest:     testDigest("v2-postgres/rules"),
				StartupOrReloadResultDigest:  testDigest("v2-postgres/reload"),
				NewConnectionResultsDigest:   testDigest("v2-postgres/connections"),
				RestartReconcileResultDigest: testDigest("v2-postgres/restart"),
			}
			rules, err := Slice6DesiredFinalSharedPostgresHBARules()
			if err != nil {
				t.Fatal(err)
			}
			for _, rule := range rules {
				item.PostgresServerAuth.ApprovedSourceCIDRs = append(item.PostgresServerAuth.ApprovedSourceCIDRs, rule.SourceCIDR)
			}
		}
		if external.Name == "dns" {
			ca := external.DNSClientCA
			item.DNSClientCA = &Slice6DNSClientCAEvidence{
				ProfileDigest:               profile.ProfileDigest,
				ArtifactID:                  ca.ArtifactID,
				BundleDigest:                ca.BundleDigest,
				IssuerID:                    ca.IssuerID,
				IssuerDigest:                ca.IssuerDigest,
				AllowedSubjects:             slices.Clone(ca.AllowedSubjects),
				ObservedMountedBundleDigest: ca.BundleDigest,
				ReadOnlyMountInspectDigest:  testDigest("v2-dns/client-ca-mount"),
				VaultIssuerInspectDigest:    testDigest("v2-dns/vault-issuer"),
				BrokerHandshakeProbeDigest:  testDigest("v2-dns/broker-handshake"),
				GeneralRejectionProbeDigest: testDigest("v2-dns/general-rejection"),
			}
			runtime := external.DNSRuntime
			item.DNSRuntime = &Slice6DNSRuntimeEvidence{
				ProfileDigest:               profile.ProfileDigest,
				UID:                         runtime.UID,
				GID:                         runtime.GID,
				DroppedCapabilities:         slices.Clone(runtime.DroppedCapabilities),
				AddedCapabilities:           slices.Clone(runtime.AddedCapabilities),
				NoNewPrivileges:             runtime.NoNewPrivileges,
				ReadOnlyRootFilesystem:      runtime.ReadOnlyRootFilesystem,
				SeccompMode:                 runtime.SeccompMode,
				Resources:                   runtime.Resources,
				CapInh:                      "0000000000000000",
				CapPrm:                      "0000000000000400",
				CapEff:                      "0000000000000400",
				CapBnd:                      "0000000000000400",
				CapAmb:                      "0000000000000000",
				InspectorTarget:             runtime.InspectorTarget,
				InspectorReadOnly:           runtime.InspectorReadOnly,
				InspectorBinaryDigest:       testDigest("v2-dns/inspector-binary"),
				InspectorBuildReceiptDigest: testDigest("v2-dns/inspector-build"),
				InspectorMountInspectDigest: testDigest("v2-dns/inspector-mount"),
				InspectorExecInspectDigest:  testDigest("v2-dns/inspector-exec"),
				ProcessStatusInspectDigest:  testDigest("v2-dns/process-status"),
			}
		}
		evidence.External = append(evidence.External, item)
	}

	for _, principal := range profile.Principals {
		evidence.DescriptorReceipts = append(evidence.DescriptorReceipts, Slice6DescriptorReceipt{
			Kind: "container", Subject: principal.Name, ReceiptDigest: testDigest("v2-descriptor-payload/" + principal.Name),
		})
	}
	for _, external := range profile.External {
		evidence.DescriptorReceipts = append(evidence.DescriptorReceipts, Slice6DescriptorReceipt{
			Kind: "external", Subject: external.Name, ReceiptDigest: testDigest("v2-descriptor-payload/" + external.Name),
		})
	}
	for _, name := range slice6ScenarioNames {
		participants := append([]string(nil), slice6RequiredParticipants[name]...)
		sort.Strings(participants)
		evidence.Scenarios = append(evidence.Scenarios, Slice6ScenarioEvidence{
			Name: name, Outcome: "passed", Participants: participants,
			EvidenceDigest: testDigest("v2-scenario/" + name),
		})
	}
	for _, name := range slice6CleanupNames {
		evidence.Cleanup = append(evidence.Cleanup, Slice6ResourceEvidence{
			Name: name, InspectorDigest: testDigest("v2-cleanup/" + name),
		})
	}

	seenCandidates := map[string]bool{}
	for _, principal := range profile.Principals {
		if principal.ImageLocation != "local" {
			continue
		}
		key := principal.ImageDigest + "/" + principal.ImagePlatform
		if seenCandidates[key] {
			continue
		}
		seenCandidates[key] = true
		target, err := Slice6V2ImageTarget(principal.Name)
		if err != nil {
			t.Fatal(err)
		}
		var observation ContainerObservation
		for _, item := range observations.Containers {
			if item.DeploymentName == principal.Name {
				observation = item
				break
			}
		}
		selected := principal.ImageDigest
		if principal.ImageIdentityKind == ImageIdentityOCIIndex {
			selected = principal.ImageSelectedManifestDigest
		}
		candidate := Slice6CandidateImage{
			Kind:                   Slice6CandidateRepositoryRole,
			ManifestSchema:         Slice6RoleManifestSchema,
			ManifestDigest:         testDigest("fixture-v2-manifest/" + target),
			RuntimeStoreImageID:    principal.ImageDigest,
			ImageIdentityKind:      principal.ImageIdentityKind,
			SelectedManifestDigest: selected,
			OCIConfigDigest:        principal.ImageConfigDigest,
			DescriptorProofDigest:  observation.ImageDescriptorProofDigest,
			Platform:               principal.ImagePlatform,
			SourceRevision:         evidence.RuntimeRevision,
			SourceTreeDigest:       evidence.RuntimeTreeDigest,
			ArchiveDigest:          testDigest("fixture-v2-archive/" + target),
			ArchiveSize:            1234,
			Role:                   &Slice6RoleCandidateRef{SourceDeployment: principal.Name, BuildTarget: target},
		}
		if target == Slice6DesktopCandidateImage {
			candidate.Kind = Slice6CandidateDesktop
			candidate.ManifestSchema = Slice6DesktopManifestSchema
			candidate.Role = nil
			candidate.Desktop = &Slice6DesktopCandidateRef{ProfileID: "desktop-phase6-local"}
		}
		evidence.Candidates = append(evidence.Candidates, candidate)
	}
	sort.Slice(evidence.Candidates, func(i, j int) bool {
		return evidence.Candidates[i].RuntimeStoreImageID+"/"+evidence.Candidates[i].Platform <
			evidence.Candidates[j].RuntimeStoreImageID+"/"+evidence.Candidates[j].Platform
	})
	evidence.ManifestDigest = Slice6EvidenceV2Digest(evidence)
	return evidence
}

func TestSlice6ReceiptRecorderV2FullBundleRoundTripAndTamperRejection(t *testing.T) {
	evidence := validSlice6EvidenceV2Fixture(t)
	if err := evidence.Validate(); err != nil {
		view := evidence.Profile.validatedEvidenceView()
		extIDs := make(map[string]string, len(evidence.External))
		for _, s := range evidence.External {
			extIDs[s.Name] = s.ContainerID
		}
		t.Fatalf("baseline v2 evidence validate failed: %v (obs=%v cand=%v desc=%v proc=%v comp=%v ext=%v scen=%v clean=%v digestMatch=%v)",
			err,
			validateObservationsWithExternalValidated(view, evidence.Observations, extIDs),
			validSlice6CandidatesV2(evidence.Profile, evidence.Observations, evidence.Candidates, evidence.RuntimeRevision, evidence.RuntimeTreeDigest),
			validSlice6DescriptorReceipts(view, evidence.DescriptorReceipts),
			validSlice6Processes(view, evidence.Observations, evidence.Processes),
			validSlice6Components(evidence.Observations, evidence.Components),
			validSlice6External(view, evidence.External),
			validSlice6Scenarios(view, evidence.Scenarios),
			validSlice6Cleanup(evidence.Cleanup),
			evidence.ManifestDigest == Slice6EvidenceV2Digest(evidence),
		)
	}
	root := filepath.Join(t.TempDir(), "bundle-v2")
	recorder, err := NewSlice6ReceiptRecorderV2(root, evidence)
	if err != nil {
		t.Fatalf("NewSlice6ReceiptRecorderV2: %v", err)
	}
	observedAt, err := time.Parse(time.RFC3339Nano, evidence.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}

	expected := ExpectedSlice6RunReceiptsV2(evidence)
	keys := make([]string, 0, len(expected))
	for k := range expected {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	proj := evidence.validatedV1Projection()
	for _, key := range keys {
		kind, subject, _ := strings.Cut(key, "/")
		subject, _, _ = strings.Cut(subject, "/")
		raw := []byte("unit-only v2 observation: " + key + "\n")
		if kind == "container" && strings.HasSuffix(key, "/inspect") {
			for _, process := range evidence.Processes {
				if process.DeploymentName == subject && process.Final {
					raw = syntheticSlice6ProcessInspect(t, evidence.RunID, process)
				}
			}
		}
		if kind == "process" && strings.HasSuffix(key, "/inspect") {
			process, ok := slice6ProcessForReceipt(proj, key)
			if !ok {
				t.Fatalf("invalid process key %s", key)
			}
			raw = syntheticSlice6ProcessInspect(t, evidence.RunID, process)
		}
		if key == "external/dns/dns_process_status" {
			raw = syntheticSlice6DNSStatusRaw(t, proj)
		}
		if kind == "scenario" {
			val := validSlice6ScenarioRawFixture(t, proj, subject)
			raw, err = json.Marshal(val)
			if err != nil {
				t.Fatal(err)
			}
		} else if kind == "cleanup" {
			val := struct {
				RunID         string   `json:"run_id"`
				ResourceClass string   `json:"resource_class"`
				Remaining     int      `json:"remaining"`
				ResourceIDs   []string `json:"resource_ids"`
			}{RunID: evidence.RunID, ResourceClass: subject, ResourceIDs: []string{}}
			raw, err = json.Marshal(val)
			if err != nil {
				t.Fatal(err)
			}
		}
		rawDigest := Slice6ReceiptDigest(raw)
		setSlice6RunReceiptTestDigest(t, &proj, key, rawDigest)
		// Mirror mutated digest back onto v2 evidence.
		evidence.Observations = proj.Observations
		evidence.DescriptorReceipts = proj.DescriptorReceipts
		evidence.Processes = proj.Processes
		evidence.Components = proj.Components
		evidence.External = proj.External
		evidence.Scenarios = proj.Scenarios
		evidence.Cleanup = proj.Cleanup

		if _, err := recorder.Record(evidence, key, raw, observedAt); err != nil {
			t.Fatalf("Record(%s): %v", key, err)
		}
	}

	if err := recorder.Finalize(&evidence); err != nil {
		t.Fatalf("Finalize v2 bundle: %v", err)
	}
	manifestPath := filepath.Join(root, "manifest.json")
	verified, err := VerifySlice6EvidenceBundleV2(manifestPath, root)
	if err != nil {
		t.Fatalf("VerifySlice6EvidenceBundleV2: %v", err)
	}
	if len(verified.Profile.Principals) != 82 {
		t.Fatalf("verified principals = %d, want 82", len(verified.Profile.Principals))
	}
	if len(verified.Scenarios) != 16 {
		t.Fatalf("verified scenarios = %d, want 16", len(verified.Scenarios))
	}

	// Verify ReadSlice6RunReceiptsV2 returns exact recorded raw payloads.
	sampleKeys := []string{
		"container/provider-docker-control/inspect",
		"container/provider-artifact-scanner/inspect",
		"scenario/least_privilege_active_probes/observation",
		"cleanup/" + slice6CleanupNames[0] + "/inventory",
	}
	readBack, err := ReadSlice6RunReceiptsV2(root, verified, sampleKeys)
	if err != nil {
		t.Fatalf("ReadSlice6RunReceiptsV2: %v", err)
	}
	if len(readBack) != len(sampleKeys) {
		t.Fatalf("readBack len = %d, want %d", len(readBack), len(sampleKeys))
	}

	// Negative check: tampering a single raw receipt file must fail bundle verification.
	rawFiles, err := filepath.Glob(filepath.Join(root, "receipts", "raw", "*.json"))
	if err != nil || len(rawFiles) == 0 {
		t.Fatalf("glob raw receipts: %v (len=%d)", err, len(rawFiles))
	}
	orig, err := os.ReadFile(rawFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rawFiles[0], append(orig, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySlice6EvidenceBundleV2(manifestPath, root); err == nil {
		t.Fatal("VerifySlice6EvidenceBundleV2 admitted tampered raw receipt")
	}
}
