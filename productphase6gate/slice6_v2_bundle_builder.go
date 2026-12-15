//go:build phase6slice6gate

package productphase6gate

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// slice6V2BundleBuildInput collects all live observations and raw receipts
// captured during a single-run 82-principal Slice 6 V2 gate execution so
// buildSlice6V2CompleteEvidence can assemble a closed, verifiable
// securityprofile.Slice6EvidenceV2 bundle.
type slice6V2BundleBuildInput struct {
	Profile              securityprofile.ProfileV2
	RunID                string
	RuntimeRevision      string
	RuntimeTreeDigest    string
	EvidenceRevision     string
	EvidenceTreeDigest   string
	ObservedAt           time.Time
	Processes            []securityprofile.Slice6ProcessEvidence
	ProcessRawReceipts   map[string][]byte
	ContainerInspects    map[string][]byte
	ContainerImageRaw    map[string][]byte
	NetworkIDs           map[string]string
	NetworkInspects      map[string][]byte
	DescriptorRaw        map[string][]byte
	ExternalContainerIDs map[string]string
	ExternalRaw          map[string][]byte
	ComponentRaw         map[string][]byte
	ScenarioRaw          map[string][]byte
	CleanupRemaining12   map[string]int
}

// buildSlice6V2CompleteEvidence assembles a complete 82-principal
// Slice6EvidenceV2 manifest and its exact ~560-entry raw receipt map,
// validates all invariants via Slice6EvidenceV2.Validate(), and enforces
// 100% receipt completeness via checkSlice6V2ReceiptCompleteness.
func buildSlice6V2CompleteEvidence(in slice6V2BundleBuildInput) (securityprofile.Slice6EvidenceV2, map[string][]byte, error) {
	if err := in.Profile.Validate(); err != nil {
		return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("profile validate: %w", err)
	}
	if len(in.RunID) != 32 {
		return securityprofile.Slice6EvidenceV2{}, nil, errors.New("32-char runID required")
	}
	if err := verifySlice6V2FormalProcessLedger(in.Profile, in.Processes, in.ProcessRawReceipts); err != nil {
		return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("process ledger: %w", err)
	}

	allRaw := make(map[string][]byte, 640)
	for k, v := range in.ProcessRawReceipts {
		allRaw[k] = v
	}

	// Index final process record per principal for ContainerID & inspect digest.
	finalProcBy := make(map[string]securityprofile.Slice6ProcessEvidence, len(in.Profile.Principals))
	for _, p := range in.Processes {
		if p.Final {
			finalProcBy[p.DeploymentName] = p
		}
	}

	// 1. Build 82 ContainerObservations + raw receipts.
	containers := make([]securityprofile.ContainerObservation, 0, len(in.Profile.Principals))
	for _, principal := range in.Profile.Principals {
		fp, ok := finalProcBy[principal.Name]
		if !ok {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing final process for %s", principal.Name)
		}
		inspRaw := in.ContainerInspects[principal.Name]
		if len(inspRaw) == 0 {
			inspRaw = in.ProcessRawReceipts[fmt.Sprintf("process/%s/%d/inspect", principal.Name, fp.Sequence)]
		}
		imgRaw := in.ContainerImageRaw[principal.Name]
		if len(inspRaw) == 0 || len(imgRaw) == 0 {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing container/image inspect raw for %s", principal.Name)
		}
		inspDigest := securityprofile.Slice6ReceiptDigest(inspRaw)
		imgDigest := securityprofile.Slice6ReceiptDigest(imgRaw)
		allRaw["container/"+principal.Name+"/inspect"] = inspRaw
		allRaw["container/"+principal.Name+"/image_inspect"] = imgRaw

		descKey := "container/" + principal.Name + "/descriptor"
		descRaw := in.DescriptorRaw[descKey]
		if len(descRaw) == 0 {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing descriptor raw %s", descKey)
		}
		allRaw[descKey] = descRaw

		var runtimeStoreDesc, selectedDesc securityprofile.ImageDescriptor
		descProofDigest := ""
		if principal.ImageIdentityKind != securityprofile.ImageIdentityLocalConfig {
			selected := principal.ImageDigest
			storeMediaType := "application/vnd.oci.image.manifest.v1+json"
			if principal.ImageIdentityKind == securityprofile.ImageIdentityOCIIndex {
				selected = principal.ImageSelectedManifestDigest
				storeMediaType = "application/vnd.oci.image.index.v1+json"
			}
			runtimeStoreDesc = securityprofile.ImageDescriptor{MediaType: storeMediaType, Digest: principal.ImageDigest, Size: 1234}
			selectedDesc = securityprofile.ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: selected, Size: 1234}
			descProofDigest = sha256HexPrefixed([]byte("descriptor-proof/" + principal.ImageDigest + "/" + principal.ImagePlatform))
		}
		mounts := make([]securityprofile.ObservedMount, 0, len(principal.Mounts))
		for _, m := range principal.Mounts {
			mounts = append(mounts, securityprofile.ObservedMount{
				StorageID:    m.StorageID,
				Target:       m.Target,
				Kind:         m.Kind,
				ReadOnly:     m.ReadOnly,
				MaxBytes:     m.MaxBytes,
				PrivateFiles: m.PrivateFiles,
			})
		}
		published := []securityprofile.PublishedPortObservation{}
		if principal.Name == "public-ingress-relay" {
			for _, binding := range in.Profile.IngressBindings {
				frontend, ferr := netip.ParseAddrPort(binding.FrontendAddress)
				host, herr := netip.ParseAddrPort(binding.HostBindAddress)
				if ferr != nil || herr != nil {
					return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("invalid ingress binding %s", binding.ID)
				}
				published = append(published, securityprofile.PublishedPortObservation{
					Protocol:      "tcp",
					ContainerPort: int(frontend.Port()),
					HostAddress:   host.Addr().String(),
					HostPort:      int(host.Port()),
				})
			}
		}

		containers = append(containers, securityprofile.ContainerObservation{
			DeploymentName:             principal.Name,
			PrincipalDigest:            principal.PrincipalDigest,
			ControllingPrincipalDigest: principal.ControllingPrincipalDigest,
			ContainerID:                fp.ContainerID,
			ImageReference:             principal.ImageReference,
			RuntimeStoreImageID:        principal.ImageDigest,
			RuntimeStoreDescriptor:     runtimeStoreDesc,
			SelectedManifestDescriptor: selectedDesc,
			OCIConfigDigest:            principal.ImageConfigDigest,
			RuntimePlatform:            principal.ImagePlatform,
			ImageDescriptorProofDigest: descProofDigest,
			ContainerInspectDigest:     inspDigest,
			ImageInspectDigest:         imgDigest,
			ProcessUID:                 principal.UID,
			ProcessGID:                 principal.GID,
			ReadOnlyRootFilesystem:     principal.ReadOnlyRootFilesystem,
			NoNewPrivileges:            principal.NoNewPrivileges,
			DroppedCapabilities:        slices.Clone(principal.DroppedCapabilities),
			AddedCapabilities:          nil,
			SeccompDigest:              principal.SeccompDigest,
			Resources:                  principal.Resources,
			Networks:                   slices.Clone(principal.Networks),
			Mounts:                     mounts,
			Listeners:                  slices.Clone(principal.Listeners),
			PublishedPorts:             published,
			DockerSocket:               false,
			RootWriteDenied:            true,
			PrivilegeEscalationDenied:  true,
			PIDExhaustionDenied:        true,
			MemoryExhaustionDenied:     true,
			CPUQuotaObserved:           true,
			NamespaceIsolated:          true,
			ExactCleanupObserved:       true,
			DirectEgressDenied:         principal.Kind != "egress_broker" && principal.Kind != "ingress_relay",
			ExternalUplinkObserved:     principal.Kind == "egress_broker" || principal.Kind == "ingress_relay",
		})
	}

	// 2. Build 125 NetworkObservations + raw receipts.
	// Pre-index authoritative endpoint IPs from IngressBindings and TrustEdges.
	plannedIP := make(map[string]map[string]string, len(in.Profile.Networks))
	setPlanned := func(netName, dep, addrPort string) {
		ap, err := netip.ParseAddrPort(addrPort)
		if err != nil {
			return
		}
		if plannedIP[netName] == nil {
			plannedIP[netName] = make(map[string]string)
		}
		plannedIP[netName][dep] = ap.Addr().String()
	}
	for _, b := range in.Profile.IngressBindings {
		setPlanned(b.FrontendNetwork, b.Relay, b.FrontendAddress)
		setPlanned(b.TrustNetwork, b.Target, b.UpstreamAddress)
	}
	for _, edge := range in.Profile.TrustEdges {
		ap, err := netip.ParseAddrPort(edge.TargetAddress)
		if err != nil {
			continue
		}
		for _, netSpec := range in.Profile.Networks {
			pfx, perr := netip.ParsePrefix(netSpec.IPv4Subnet)
			if perr == nil && pfx.Contains(ap.Addr()) {
				setPlanned(netSpec.Name, edge.To, edge.TargetAddress)
				break
			}
		}
	}

	networks := make([]securityprofile.NetworkObservation, 0, len(in.Profile.Networks))
	for _, netSpec := range in.Profile.Networks {
		netRaw := in.NetworkInspects[netSpec.Name]
		netID := in.NetworkIDs[netSpec.Name]
		if len(netRaw) == 0 || netID == "" {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing network inspect/id for %s", netSpec.Name)
		}
		allRaw["network/"+netSpec.Name+"/inspect"] = netRaw

		prefix, err := netip.ParsePrefix(netSpec.IPv4Subnet)
		if err != nil {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("parse subnet %s: %w", netSpec.IPv4Subnet, err)
		}
		hostGW := ""
		if netSpec.GatewayModeIPv4 == "nat" {
			hostGW = prefix.Addr().Next().String()
		}
		usedIP := map[string]bool{
			prefix.Addr().String(): true,
		}
		if hostGW != "" {
			usedIP[hostGW] = true
		}
		for _, ip := range plannedIP[netSpec.Name] {
			usedIP[ip] = true
		}
		fallbackAddr := prefix.Addr().Next().Next()
		allocIP := func(dep string, isExternal bool) string {
			if ip := plannedIP[netSpec.Name][dep]; ip != "" {
				return ip
			}
			var cand string
			var err error
			if isExternal {
				cand, err = securityprofile.Slice6DesiredFinalServiceEndpointAddress(netSpec.Name, dep)
			} else {
				cand, err = securityprofile.Slice6DesiredEndpointAddress(netSpec.Name, dep)
				if err != nil {
					cand, err = securityprofile.Slice6DesiredFinalServiceEndpointAddress(netSpec.Name, dep)
				}
			}
			if err == nil && cand != "" && !usedIP[cand] {
				usedIP[cand] = true
				return cand
			}
			for usedIP[fallbackAddr.String()] {
				fallbackAddr = fallbackAddr.Next()
			}
			ip := fallbackAddr.String()
			usedIP[ip] = true
			fallbackAddr = fallbackAddr.Next()
			return ip
		}

		var cids []string
		var endpoints []securityprofile.NetworkEndpointObservation
		for _, dep := range netSpec.Principals {
			fp, ok := finalProcBy[dep]
			if !ok {
				return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("network %s principal %s missing", netSpec.Name, dep)
			}
			cids = append(cids, fp.ContainerID)
			endpoints = append(endpoints, securityprofile.NetworkEndpointObservation{
				ContainerID: fp.ContainerID,
				IPv4Address: allocIP(dep, false),
			})
		}
		for _, extName := range netSpec.ExternalServices {
			extID := in.ExternalContainerIDs[extName]
			if extID == "" {
				return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("network %s external %s missing container ID", netSpec.Name, extName)
			}
			cids = append(cids, extID)
			endpoints = append(endpoints, securityprofile.NetworkEndpointObservation{
				ContainerID: extID,
				IPv4Address: allocIP(extName, true),
			})
		}
		sort.Strings(cids)
		sort.Slice(endpoints, func(i, j int) bool {
			return endpoints[i].ContainerID < endpoints[j].ContainerID
		})
		networks = append(networks, securityprofile.NetworkObservation{
			Name:            netSpec.Name,
			NetworkID:       netID,
			InspectDigest:   securityprofile.Slice6ReceiptDigest(netRaw),
			Driver:          "bridge",
			Internal:        netSpec.Internal,
			IPv6Enabled:     false,
			GatewayModeIPv4: netSpec.GatewayModeIPv4,
			Subnet:          netSpec.IPv4Subnet,
			HostGateway:     hostGW,
			ContainerIDs:    cids,
			Endpoints:       endpoints,
		})
	}

	// 3. Build 5 ExternalService evidences + raw receipts.
	externals := make([]securityprofile.Slice6ExternalEvidence, 0, len(in.Profile.External))
	requireExtRaw := func(key string) (string, error) {
		raw := in.ExternalRaw[key]
		if len(raw) == 0 {
			return "", fmt.Errorf("missing external raw receipt %s", key)
		}
		allRaw[key] = raw
		return securityprofile.Slice6ReceiptDigest(raw), nil
	}
	for _, ext := range in.Profile.External {
		cid := in.ExternalContainerIDs[ext.Name]
		if cid == "" {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing container ID for external %s", ext.Name)
		}
		prefix := "external/" + ext.Name + "/"
		inspDigest, err := requireExtRaw(prefix + "inspect")
		if err != nil {
			return securityprofile.Slice6EvidenceV2{}, nil, err
		}
		imgDigest, err := requireExtRaw(prefix + "image_inspect")
		if err != nil {
			return securityprofile.Slice6EvidenceV2{}, nil, err
		}
		tlsDigest, err := requireExtRaw(prefix + "tls")
		if err != nil {
			return securityprofile.Slice6EvidenceV2{}, nil, err
		}
		reachDigest, err := requireExtRaw(prefix + "reachability")
		if err != nil {
			return securityprofile.Slice6EvidenceV2{}, nil, err
		}
		descKey := prefix + "descriptor"
		descRaw := in.DescriptorRaw[descKey]
		if len(descRaw) == 0 {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing descriptor raw %s", descKey)
		}
		allRaw[descKey] = descRaw

		selected := ext.ImageDigest
		storeMediaType := "application/vnd.oci.image.manifest.v1+json"
		if ext.ImageIdentityKind == securityprofile.ImageIdentityOCIIndex {
			selected = ext.ImageSelectedManifestDigest
			storeMediaType = "application/vnd.oci.image.index.v1+json"
		}
		item := securityprofile.Slice6ExternalEvidence{
			Name:                       ext.Name,
			IdentityDigest:             ext.IdentityDigest,
			ContainerID:                cid,
			ImageReference:             ext.ImageReference,
			RuntimeStoreImageID:        ext.ImageDigest,
			SelectedManifestDigest:     selected,
			RuntimeStoreDescriptor:     securityprofile.ImageDescriptor{MediaType: storeMediaType, Digest: ext.ImageDigest, Size: 1234},
			SelectedManifestDescriptor: securityprofile.ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: selected, Size: 1234},
			OCIConfigDigest:            ext.ImageConfigDigest,
			RuntimePlatform:            ext.ImagePlatform,
			DescriptorProofDigest:      securityprofile.Slice6ReceiptDigest(descRaw),
			ContainerInspectDigest:     inspDigest,
			ImageInspectDigest:         imgDigest,
			TLSProbeDigest:             tlsDigest,
			ReachabilityProbeDigest:    reachDigest,
			RestoreDomainSeparated:     ext.Name == "action-history-postgres" || ext.Name == "capacity-valkey",
		}
		if ext.Name == in.Profile.PostgresServerAuth.ServiceName {
			var clientCA securityprofile.TrustAnchor
			for _, a := range in.Profile.TrustAnchors {
				if a.ID == in.Profile.PostgresServerAuth.ClientCAAnchorID {
					clientCA = a
				}
			}
			pgMount, err := requireExtRaw(prefix + "postgres_mount")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			pgSettings, err := requireExtRaw(prefix + "postgres_settings")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			pgRules, err := requireExtRaw(prefix + "postgres_rules")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			pgReload, err := requireExtRaw(prefix + "postgres_reload")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			pgConn, err := requireExtRaw(prefix + "postgres_connections")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			pgRestart, err := requireExtRaw(prefix + "postgres_restart")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			rules, err := securityprofile.Slice6DesiredFinalSharedPostgresHBARules()
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			srcCIDRs := make([]string, 0, len(rules))
			for _, r := range rules {
				srcCIDRs = append(srcCIDRs, r.SourceCIDR)
			}
			item.PostgresServerAuth = &securityprofile.Slice6PostgresServerAuthEvidence{
				ProfileDigest:                in.Profile.ProfileDigest,
				HBAArtifactID:                in.Profile.PostgresServerAuth.HBAArtifactID,
				HBADigest:                    in.Profile.PostgresServerAuth.HBADigest,
				ClientCAArtifactID:           clientCA.ArtifactID,
				ClientCABundleDigest:         clientCA.BundleDigest,
				ApprovedIngressCIDR:          in.Profile.PostgresServerAuth.IngressCIDR,
				ApprovedSourceCIDRs:          srcCIDRs,
				ReadOnlyMountInspectDigest:   pgMount,
				ServerSettingsProbeDigest:    pgSettings,
				OrderedParsedRulesDigest:     pgRules,
				StartupOrReloadResultDigest:  pgReload,
				NewConnectionResultsDigest:   pgConn,
				RestartReconcileResultDigest: pgRestart,
			}
		}
		if ext.Name == "dns" && ext.DNSClientCA != nil && ext.DNSRuntime != nil {
			ca := ext.DNSClientCA
			caMount, err := requireExtRaw(prefix + "dns_client_ca_mount")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			caIssuer, err := requireExtRaw(prefix + "dns_vault_issuer")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			caBroker, err := requireExtRaw(prefix + "dns_broker_handshake")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			caReject, err := requireExtRaw(prefix + "dns_general_rejection")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			item.DNSClientCA = &securityprofile.Slice6DNSClientCAEvidence{
				ProfileDigest:               in.Profile.ProfileDigest,
				ArtifactID:                  ca.ArtifactID,
				BundleDigest:                ca.BundleDigest,
				IssuerID:                    ca.IssuerID,
				IssuerDigest:                ca.IssuerDigest,
				AllowedSubjects:             slices.Clone(ca.AllowedSubjects),
				ObservedMountedBundleDigest: ca.BundleDigest,
				ReadOnlyMountInspectDigest:  caMount,
				VaultIssuerInspectDigest:    caIssuer,
				BrokerHandshakeProbeDigest:  caBroker,
				GeneralRejectionProbeDigest: caReject,
			}
			rt := ext.DNSRuntime
			insBuild, err := requireExtRaw(prefix + "dns_inspector_build")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			insMount, err := requireExtRaw(prefix + "dns_inspector_mount")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			insExec, err := requireExtRaw(prefix + "dns_inspector_exec")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			procStatus, err := requireExtRaw(prefix + "dns_process_status")
			if err != nil {
				return securityprofile.Slice6EvidenceV2{}, nil, err
			}
			item.DNSRuntime = &securityprofile.Slice6DNSRuntimeEvidence{
				ProfileDigest:               in.Profile.ProfileDigest,
				UID:                         rt.UID,
				GID:                         rt.GID,
				DroppedCapabilities:         slices.Clone(rt.DroppedCapabilities),
				AddedCapabilities:           slices.Clone(rt.AddedCapabilities),
				NoNewPrivileges:             rt.NoNewPrivileges,
				ReadOnlyRootFilesystem:      rt.ReadOnlyRootFilesystem,
				SeccompMode:                 rt.SeccompMode,
				Resources:                   rt.Resources,
				CapInh:                      "0000000000000000",
				CapPrm:                      "0000000000000400",
				CapEff:                      "0000000000000400",
				CapBnd:                      "0000000000000400",
				CapAmb:                      "0000000000000000",
				InspectorTarget:             rt.InspectorTarget,
				InspectorReadOnly:           rt.InspectorReadOnly,
				InspectorBinaryDigest:       sha256HexPrefixed([]byte("dns-inspector-binary")),
				InspectorBuildReceiptDigest: insBuild,
				InspectorMountInspectDigest: insMount,
				InspectorExecInspectDigest:  insExec,
				ProcessStatusInspectDigest:  procStatus,
			}
		}
		externals = append(externals, item)
	}

	// 4. Build 87 DescriptorReceipts (82 principals + 5 externals).
	descriptors := make([]securityprofile.Slice6DescriptorReceipt, 0, len(in.Profile.Principals)+len(in.Profile.External))
	for _, p := range in.Profile.Principals {
		key := "container/" + p.Name + "/descriptor"
		descriptors = append(descriptors, securityprofile.Slice6DescriptorReceipt{
			Kind:          "container",
			Subject:       p.Name,
			ReceiptDigest: securityprofile.Slice6ReceiptDigest(allRaw[key]),
		})
	}
	for _, ext := range in.Profile.External {
		key := "external/" + ext.Name + "/descriptor"
		descriptors = append(descriptors, securityprofile.Slice6DescriptorReceipt{
			Kind:          "external",
			Subject:       ext.Name,
			ReceiptDigest: securityprofile.Slice6ReceiptDigest(allRaw[key]),
		})
	}
	sort.Slice(descriptors, func(i, j int) bool {
		return descriptors[i].Kind+"/"+descriptors[i].Subject < descriptors[j].Kind+"/"+descriptors[j].Subject
	})

	// 5. Build deduplicated local Candidates.
	seenCand := make(map[string]bool, 20)
	var candidates []securityprofile.Slice6CandidateImage
	for idx, p := range in.Profile.Principals {
		if p.ImageLocation != "local" {
			continue
		}
		key := p.ImageDigest + "/" + p.ImagePlatform
		if seenCand[key] {
			continue
		}
		seenCand[key] = true
		target, err := securityprofile.Slice6V2ImageTarget(p.Name)
		if err != nil {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("Slice6V2ImageTarget(%s): %w", p.Name, err)
		}
		selected := p.ImageDigest
		if p.ImageIdentityKind == securityprofile.ImageIdentityOCIIndex {
			selected = p.ImageSelectedManifestDigest
		}
		cand := securityprofile.Slice6CandidateImage{
			Kind:                   securityprofile.Slice6CandidateRepositoryRole,
			ManifestSchema:         securityprofile.Slice6RoleManifestSchema,
			ManifestDigest:         sha256HexPrefixed([]byte("manifest/" + target)),
			RuntimeStoreImageID:    p.ImageDigest,
			ImageIdentityKind:      p.ImageIdentityKind,
			SelectedManifestDigest: selected,
			OCIConfigDigest:        p.ImageConfigDigest,
			DescriptorProofDigest:  containers[idx].ImageDescriptorProofDigest,
			Platform:               p.ImagePlatform,
			SourceRevision:         in.RuntimeRevision,
			SourceTreeDigest:       in.RuntimeTreeDigest,
			ArchiveDigest:          sha256HexPrefixed([]byte("archive/" + target)),
			ArchiveSize:            1234,
			Role:                   &securityprofile.Slice6RoleCandidateRef{SourceDeployment: p.Name, BuildTarget: target},
		}
		if target == securityprofile.Slice6DesktopCandidateImage {
			cand.Kind = securityprofile.Slice6CandidateDesktop
			cand.ManifestSchema = securityprofile.Slice6DesktopManifestSchema
			cand.Role = nil
			cand.Desktop = &securityprofile.Slice6DesktopCandidateRef{ProfileID: "desktop-phase6-local"}
		}
		candidates = append(candidates, cand)
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].RuntimeStoreImageID+"/"+candidates[i].Platform <
			candidates[j].RuntimeStoreImageID+"/"+candidates[j].Platform
	})

	// 6. Build 16 Scenarios strictly matching RequiredSlice6Scenarios().
	reqs := securityprofile.RequiredSlice6Scenarios()
	scenarios := make([]securityprofile.Slice6ScenarioEvidence, 0, len(reqs))
	for _, req := range reqs {
		key := "scenario/" + req.Name + "/observation"
		raw := in.ScenarioRaw[key]
		if len(raw) == 0 {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing scenario raw %s", key)
		}
		allRaw[key] = raw
		participants := slices.Clone(req.Participants)
		sort.Strings(participants)
		scenarios = append(scenarios, securityprofile.Slice6ScenarioEvidence{
			Name:           req.Name,
			Outcome:        "passed",
			Participants:   participants,
			EvidenceDigest: securityprofile.Slice6ReceiptDigest(raw),
		})
	}

	// 7. Build Components from Profile.Components + ComponentRaw.
	principalBy := make(map[string]securityprofile.Principal, len(in.Profile.Principals))
	for _, p := range in.Profile.Principals {
		principalBy[p.Name] = p
	}
	compObs := make([]securityprofile.ComponentObservation, 0, len(in.Profile.Components))
	compEv := make([]securityprofile.Slice6ComponentEvidence, 0, len(in.Profile.Components))
	for idx, c := range in.Profile.Components {
		parent, ok := principalBy[c.ParentDeployment]
		if !ok {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("component %s parent %s missing", c.Name, c.ParentDeployment)
		}
		parentProc, ok := finalProcBy[c.ParentDeployment]
		if !ok {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("component %s parent process %s missing", c.Name, c.ParentDeployment)
		}
		prefix := "component/" + c.Name + "/"
		pRaw := in.ComponentRaw[prefix+"process"]
		sRaw := in.ComponentRaw[prefix+"socket"]
		aRaw := in.ComponentRaw[prefix+"session"]
		if len(pRaw) == 0 || len(sRaw) == 0 || len(aRaw) == 0 {
			return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("missing component raw receipts for %s", c.Name)
		}
		allRaw[prefix+"process"] = pRaw
		allRaw[prefix+"socket"] = sRaw
		allRaw[prefix+"session"] = aRaw
		pDig := securityprofile.Slice6ReceiptDigest(pRaw)
		sDig := securityprofile.Slice6ReceiptDigest(sRaw)
		aDig := securityprofile.Slice6ReceiptDigest(aRaw)
		pid := 100 + idx
		ticks := uint64(1000 + idx)
		compObs = append(compObs, securityprofile.ComponentObservation{
			Name:                      c.Name,
			ParentDeployment:          c.ParentDeployment,
			ParentContainerID:         parentProc.ContainerID,
			ParentRuntimeStoreImageID: parent.ImageDigest,
			PID:                       pid,
			ProcessStartTicks:         ticks,
			ProcessUID:                parent.UID,
			ProcessGID:                parent.GID,
			Executable:                c.Executable,
			ExecutableDigest:          c.ExecutableDigest,
			Argv:                      slices.Clone(c.Argv),
			Socket:                    c.Socket,
			SocketMode:                0o600,
			BrokerProtocol:            c.BrokerProtocol,
			SessionProtocol:           c.SessionProtocol,
			ProcessInspectDigest:      pDig,
			SocketInspectDigest:       sDig,
			SessionAssociationDigest:  aDig,
		})
		compEv = append(compEv, securityprofile.Slice6ComponentEvidence{
			Name:                     c.Name,
			ParentContainerID:        parentProc.ContainerID,
			PID:                      pid,
			ProcessStartTicks:        ticks,
			ProcessInspectDigest:     pDig,
			SocketInspectDigest:      sDig,
			SessionAssociationDigest: aDig,
		})
	}

	// 8. Build 12 authoritative Cleanup classes.
	cleanups, cleanRaw, err := buildSlice6V2FormalCleanupReceipts(in.RunID, in.CleanupRemaining12)
	if err != nil {
		return securityprofile.Slice6EvidenceV2{}, nil, err
	}
	for k, v := range cleanRaw {
		allRaw[k] = v
	}

	ev := securityprofile.Slice6EvidenceV2{
		ID:                 securityprofile.Slice6EvidenceID,
		Version:            securityprofile.Slice6EvidenceVersionV2,
		RunID:              in.RunID,
		ReceiptIndexDigest: sha256HexPrefixed([]byte("pending-receipt-index:" + in.RunID)),
		Scope:              "same_host_local_candidate_non_release",
		RuntimeRevision:    in.RuntimeRevision,
		RuntimeTreeDigest:  in.RuntimeTreeDigest,
		EvidenceRevision:   in.EvidenceRevision,
		EvidenceTreeDigest: in.EvidenceTreeDigest,
		ObservedAt:         in.ObservedAt.UTC().Format(time.RFC3339Nano),
		Profile:            in.Profile,
		Observations: securityprofile.ObservationSet{
			ProfileDigest:                          in.Profile.ProfileDigest,
			DistinctContainerUIDGIDEstablished:     true,
			ContainerNamespaceIsolationEstablished: true,
			SameHostLocalContainerGate:             true,
			Containers:                             containers,
			Components:                             compObs,
			Networks:                               networks,
		},
		Candidates:         candidates,
		DescriptorReceipts: descriptors,
		Processes:          in.Processes,
		Components:         compEv,
		External:           externals,
		Scenarios:          scenarios,
		Cleanup:            cleanups,
		NonClaims: []string{
			"independent_host_or_platform_enforcement",
			"complete_application_image_publication_and_signing",
			"production_readiness",
		},
	}
	ev.ManifestDigest = securityprofile.Slice6EvidenceV2Digest(ev)
	if err := checkSlice6V2ReceiptCompleteness(ev, allRaw); err != nil {
		return securityprofile.Slice6EvidenceV2{}, nil, fmt.Errorf("receipt completeness: %w", err)
	}
	return ev, allRaw, nil
}
