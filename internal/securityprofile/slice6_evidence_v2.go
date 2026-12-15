package securityprofile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const Slice6EvidenceVersionV2 = 5

// Slice6EvidenceV2 is the closed ProfileV2 (82-principal) evidence projection
// for the complete Slice 6 same-run local Docker/Vault gate.
type Slice6EvidenceV2 struct {
	ID                 string                    `json:"id"`
	Version            int                       `json:"version"`
	RunID              string                    `json:"run_id"`
	ReceiptIndexDigest string                    `json:"receipt_index_digest"`
	ManifestDigest     string                    `json:"manifest_digest"`
	Scope              string                    `json:"scope"`
	RuntimeRevision    string                    `json:"runtime_revision"`
	RuntimeTreeDigest  string                    `json:"runtime_tree_digest"`
	EvidenceRevision   string                    `json:"evidence_revision"`
	EvidenceTreeDigest string                    `json:"evidence_tree_digest"`
	ObservedAt         string                    `json:"observed_at"`
	Profile            ProfileV2                 `json:"profile"`
	Observations       ObservationSet            `json:"observations"`
	Candidates         []Slice6CandidateImage    `json:"candidates"`
	DescriptorReceipts []Slice6DescriptorReceipt `json:"descriptor_receipts"`
	Processes          []Slice6ProcessEvidence   `json:"processes"`
	Components         []Slice6ComponentEvidence `json:"components"`
	External           []Slice6ExternalEvidence  `json:"external"`
	Scenarios          []Slice6ScenarioEvidence  `json:"scenarios"`
	Cleanup            []Slice6ResourceEvidence  `json:"cleanup"`
	NonClaims          []string                  `json:"non_claims"`
}

// validatedEvidenceView projects only immutable fields already admitted by
// ProfileV2.Validate for shared pure-field checks. Never pass this view to
// Profile.Validate or Decode.
func (p ProfileV2) validatedEvidenceView() Profile {
	return Profile{
		Protocol:                     p.Protocol,
		Version:                      p.Version,
		Revision:                     p.Revision,
		ProfileDigest:                p.ProfileDigest,
		EnvironmentDigest:            p.EnvironmentDigest,
		PrincipalProfileDigest:       p.PrincipalProfileDigest,
		Principals:                   p.Principals,
		SandboxIdentitySlots:         p.SandboxIdentitySlots,
		ProviderDatabases:            p.ProviderDatabases,
		PostgresServerAuth:           p.PostgresServerAuth,
		Components:                   p.Components,
		Networks:                     p.Networks,
		External:                     p.External,
		TrustEdges:                   p.TrustEdges,
		TrustAnchors:                 p.TrustAnchors,
		PublicListeners:              p.PublicListeners,
		IngressBindings:              p.IngressBindings,
		CertificateController:        p.CertificateController,
		CredentialIssuerSockets:      p.CredentialIssuerSockets,
		MaterialSockets:              p.MaterialSockets,
		BreakGlassSockets:            p.BreakGlassSockets,
		BreakGlassOperatorTasks:      p.BreakGlassOperatorTasks,
		BreakGlassKeyAuthority:       p.BreakGlassKeyAuthority,
		BreakGlassExecutableArtifact: p.BreakGlassExecutableArtifact,
		TLSAgentBindings:             p.TLSAgentBindings,
		PostgresClientAgents:         p.PostgresClientAgents,
		EgressPolicies:               p.EgressPolicies,
		CleanupClasses:               p.CleanupClasses,
	}
}

func (e Slice6EvidenceV2) validatedV1Projection() Slice6Evidence {
	return Slice6Evidence{
		ID:                 e.ID,
		Version:            Slice6EvidenceVersion,
		RunID:              e.RunID,
		ReceiptIndexDigest: e.ReceiptIndexDigest,
		ManifestDigest:     e.ManifestDigest,
		Scope:              e.Scope,
		RuntimeRevision:    e.RuntimeRevision,
		RuntimeTreeDigest:  e.RuntimeTreeDigest,
		EvidenceRevision:   e.EvidenceRevision,
		EvidenceTreeDigest: e.EvidenceTreeDigest,
		ObservedAt:         e.ObservedAt,
		Profile:            e.Profile.validatedEvidenceView(),
		Observations:       e.Observations,
		Candidates:         e.Candidates,
		DescriptorReceipts: e.DescriptorReceipts,
		Processes:          e.Processes,
		Components:         e.Components,
		External:           e.External,
		Scenarios:          e.Scenarios,
		Cleanup:            e.Cleanup,
		NonClaims:          e.NonClaims,
	}
}

func ValidateObservationsV2(profile ProfileV2, observations ObservationSet, externalContainerIDs map[string]string) error {
	if profile.Validate() != nil {
		return ErrInvalidObservation
	}
	return validateObservationsWithExternalValidated(profile.validatedEvidenceView(), observations, externalContainerIDs)
}

func Slice6EvidenceV2Digest(e Slice6EvidenceV2) string {
	e.ManifestDigest = ""
	document, err := json.Marshal(e)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(append([]byte("sandbox-runtime/phase6-slice6/evidence/v5\x00"), document...))
	return "sha256:" + hex.EncodeToString(hash[:])
}

func Slice6V2ImageTarget(name string) (string, error) {
	return slice6V2ImageTarget(name)
}

// Slice6ReceiptDigest returns the canonical sha256 digest used for Slice 6
// private receipt files and envelopes.
func Slice6ReceiptDigest(raw []byte) string {
	return digestSlice6Receipt(raw)
}

// ExpectedSlice6RunReceiptsV2 returns the exact map of receipt key -> raw
// digest required by Slice6ReceiptRecorderV2 and VerifySlice6EvidenceBundleV2.
func ExpectedSlice6RunReceiptsV2(e Slice6EvidenceV2) map[string]string {
	return expectedSlice6RunReceipts(e.validatedV1Projection())
}

// ReadSlice6RunReceiptsV2 reads verified raw receipts from a ProfileV2 bundle
// after the caller has validated it with VerifySlice6EvidenceBundleV2.
func ReadSlice6RunReceiptsV2(receiptRoot string, evidence Slice6EvidenceV2, keys []string) (map[string][]byte, error) {
	if evidence.Validate() != nil || !absoluteSlice6ReceiptRoot(receiptRoot) {
		return nil, ErrInvalidSlice6Evidence
	}
	indexDocument, err := readPrivateSlice6ReceiptFile(receiptRoot, "receipt-index.json", maxSlice6ReceiptIndexSize)
	if err != nil || digestSlice6Receipt(indexDocument) != evidence.ReceiptIndexDigest {
		return nil, ErrInvalidSlice6Evidence
	}
	var index Slice6ReceiptIndex
	if decodeCanonicalSlice6Receipt(indexDocument, &index) != nil ||
		index.Protocol != slice6ReceiptIndexProtocol || index.Version != 1 ||
		index.RunID != evidence.RunID || index.ProfileDigest != evidence.Profile.ProfileDigest ||
		index.SourceRevision != evidence.RuntimeRevision || index.SourceTreeDigest != evidence.RuntimeTreeDigest {
		return nil, ErrInvalidSlice6Evidence
	}
	proj := evidence.validatedV1Projection()
	all := expectedSlice6RunReceipts(proj)
	if len(keys) == 0 || len(keys) > len(all) {
		return nil, ErrInvalidSlice6Evidence
	}
	wanted := make(map[string]string, len(keys))
	for _, key := range keys {
		digest, ok := all[key]
		if !ok || wanted[key] != "" {
			return nil, ErrInvalidSlice6Evidence
		}
		wanted[key] = digest
	}
	result := make(map[string][]byte, len(wanted))
	for _, entry := range index.Entries {
		want, ok := wanted[entry.Key]
		if !ok {
			continue
		}
		if _, duplicate := result[entry.Key]; duplicate || entry.RawDigest != want {
			return nil, ErrInvalidSlice6Evidence
		}
		raw, err := readPrivateSlice6ReceiptFile(receiptRoot, entry.RawPath, maxSlice6ReceiptSize)
		if err != nil || digestSlice6Receipt(raw) != want {
			return nil, ErrInvalidSlice6Evidence
		}
		if kind, _, _ := strings.Cut(entry.Key, "/"); kind == "process" &&
			strings.HasSuffix(entry.Key, "/inspect") && !validSlice6ProcessInspectRaw(raw, proj, entry.Key) {
			return nil, ErrInvalidSlice6Evidence
		}
		if entry.Key == "external/dns/dns_process_status" && !validSlice6DNSProcessStatusRaw(raw, proj) {
			return nil, ErrInvalidSlice6Evidence
		}
		result[entry.Key] = raw
	}
	if len(result) != len(wanted) {
		return nil, ErrInvalidSlice6Evidence
	}
	return result, nil
}

func slice6V2ImageTarget(name string) (string, error) {
	switch name {
	case "provider-docker-control":
		return ControlTrustTarget, nil
	case "provider-docker-control-tls-agent", "provider-artifact-scanner-tls-agent":
		return "workload-tls-agent", nil
	case "provider-artifact-scanner":
		return "provider-artifact-scanner", nil
	default:
		return Slice6DesiredImageTarget(name)
	}
}

func validSlice6CandidatesV2(profile ProfileV2, observations ObservationSet, values []Slice6CandidateImage, revision, treeDigest string) bool {
	type imageAuthority struct {
		config, kind, selected, imageKind, proof, target string
		deployments                                      map[string]bool
	}
	expected := make(map[string]imageAuthority)
	observed := make(map[string]ContainerObservation, len(observations.Containers))
	for _, container := range observations.Containers {
		observed[container.DeploymentName] = container
	}
	for _, principal := range profile.Principals {
		if principal.ImageLocation != "local" {
			continue
		}
		target, err := slice6V2ImageTarget(principal.Name)
		if err != nil || target == Slice6BrowserPublishedImage {
			return false
		}
		if principal.ImageIdentityKind != ImageIdentityOCIManifest && principal.ImageIdentityKind != ImageIdentityOCIIndex {
			return false
		}
		selected := principal.ImageDigest
		if principal.ImageIdentityKind == ImageIdentityOCIIndex {
			selected = principal.ImageSelectedManifestDigest
		}
		kind := Slice6CandidateRepositoryRole
		if target == Slice6DesktopCandidateImage {
			kind = Slice6CandidateDesktop
		}
		observation, ok := observed[principal.Name]
		if !ok || !digestPattern.MatchString(observation.ImageDescriptorProofDigest) {
			return false
		}
		key := principal.ImageDigest + "/" + principal.ImagePlatform
		value, found := expected[key]
		if !found {
			value = imageAuthority{config: principal.ImageConfigDigest, kind: kind, selected: selected,
				imageKind: principal.ImageIdentityKind, proof: observation.ImageDescriptorProofDigest,
				target: target, deployments: make(map[string]bool)}
		} else if value.config != principal.ImageConfigDigest || value.kind != kind || value.selected != selected ||
			value.imageKind != principal.ImageIdentityKind || value.proof != observation.ImageDescriptorProofDigest ||
			value.target != target {
			return false
		}
		value.deployments[principal.Name] = true
		expected[key] = value
	}
	if len(values) != len(expected) {
		return false
	}
	previous := ""
	for _, value := range values {
		key := value.RuntimeStoreImageID + "/" + value.Platform
		if key <= previous || !digestPattern.MatchString(value.RuntimeStoreImageID) ||
			!digestPattern.MatchString(value.ManifestDigest) || len(value.ManifestSchema) < 1 || len(value.ManifestSchema) > 128 ||
			!digestPattern.MatchString(value.OCIConfigDigest) || !digestPattern.MatchString(value.DescriptorProofDigest) ||
			!digestPattern.MatchString(value.SelectedManifestDigest) || !imagePlatformPattern.MatchString(value.Platform) ||
			value.SourceRevision != revision || value.SourceTreeDigest != treeDigest ||
			!digestPattern.MatchString(value.ArchiveDigest) || value.ArchiveSize < 1 || value.ArchiveSize > 8<<30 {
			return false
		}
		authority, ok := expected[key]
		if !ok || authority.config != value.OCIConfigDigest || authority.kind != value.Kind ||
			authority.selected != value.SelectedManifestDigest || authority.imageKind != value.ImageIdentityKind ||
			authority.proof != value.DescriptorProofDigest {
			return false
		}
		if value.Kind == Slice6CandidateRepositoryRole {
			if value.ManifestSchema != Slice6RoleManifestSchema || value.Role == nil || value.Desktop != nil || value.Role.BuildTarget != authority.target ||
				!authority.deployments[value.Role.SourceDeployment] {
				return false
			}
		} else if value.Kind == Slice6CandidateDesktop {
			if value.ManifestSchema != Slice6DesktopManifestSchema || value.Desktop == nil || value.Role != nil || value.Desktop.ProfileID == "" ||
				authority.target != Slice6DesktopCandidateImage {
				return false
			}
		} else {
			return false
		}
		previous = key
	}
	return true
}

func (e Slice6EvidenceV2) Validate() error {
	externalIDs := make(map[string]string, len(e.External))
	for _, service := range e.External {
		if _, exists := externalIDs[service.Name]; exists {
			return ErrInvalidSlice6Evidence
		}
		externalIDs[service.Name] = service.ContainerID
	}
	if e.ID != Slice6EvidenceID || e.Version != Slice6EvidenceVersionV2 ||
		!slice6RunIDPattern.MatchString(e.RunID) || !digestPattern.MatchString(e.ReceiptIndexDigest) ||
		e.Scope != "same_host_local_candidate_non_release" ||
		!slice6RevisionPattern.MatchString(e.RuntimeRevision) ||
		!slice6RevisionPattern.MatchString(e.EvidenceRevision) ||
		!digestPattern.MatchString(e.RuntimeTreeDigest) ||
		!digestPattern.MatchString(e.EvidenceTreeDigest) ||
		!validSlice6Time(e.ObservedAt) || e.Profile.Validate() != nil {
		return ErrInvalidSlice6Evidence
	}
	view := e.Profile.validatedEvidenceView()
	if validateObservationsWithExternalValidated(view, e.Observations, externalIDs) != nil ||
		!validSlice6CandidatesV2(e.Profile, e.Observations, e.Candidates, e.RuntimeRevision, e.RuntimeTreeDigest) ||
		!validSlice6DescriptorReceipts(view, e.DescriptorReceipts) ||
		!validSlice6Processes(view, e.Observations, e.Processes) ||
		!validSlice6Components(e.Observations, e.Components) ||
		!validSlice6External(view, e.External) ||
		!validSlice6Scenarios(view, e.Scenarios) ||
		!validSlice6Cleanup(e.Cleanup) ||
		len(e.NonClaims) != 3 || e.NonClaims[0] != "independent_host_or_platform_enforcement" ||
		e.NonClaims[1] != "complete_application_image_publication_and_signing" ||
		e.NonClaims[2] != "production_readiness" ||
		e.ManifestDigest != Slice6EvidenceV2Digest(e) {
		return ErrInvalidSlice6Evidence
	}
	return nil
}

func VerifySlice6EvidenceV2(document []byte) (Slice6EvidenceV2, error) {
	if len(document) < 1 || len(document) > maxSlice6EvidenceSize || rejectDuplicateMembers(document) != nil {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	var evidence Slice6EvidenceV2
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&evidence) != nil {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	canonical, err := json.Marshal(evidence)
	if err != nil || !bytes.Equal(canonical, document) || evidence.Validate() != nil {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	return evidence, nil
}

func VerifySlice6EvidenceFileV2(path string) (Slice6EvidenceV2, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 ||
		info.Size() < 1 || info.Size() > maxSlice6EvidenceSize {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	document, err := os.ReadFile(path)
	if err != nil {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	return VerifySlice6EvidenceV2(document)
}

func VerifySlice6EvidenceBundleV2(manifestPath, receiptRoot string) (Slice6EvidenceV2, error) {
	evidence, err := VerifySlice6EvidenceFileV2(manifestPath)
	if err != nil || !absoluteSlice6ReceiptRoot(receiptRoot) {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	proj := evidence.validatedV1Projection()
	indexDocument, err := readPrivateSlice6ReceiptFile(receiptRoot, "receipt-index.json", maxSlice6ReceiptIndexSize)
	if err != nil || digestSlice6Receipt(indexDocument) != evidence.ReceiptIndexDigest {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	var index Slice6ReceiptIndex
	if decodeCanonicalSlice6Receipt(indexDocument, &index) != nil ||
		index.Protocol != slice6ReceiptIndexProtocol || index.Version != 1 ||
		index.RunID != evidence.RunID || index.ProfileDigest != evidence.Profile.ProfileDigest ||
		index.SourceRevision != evidence.RuntimeRevision || index.SourceTreeDigest != evidence.RuntimeTreeDigest {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	expected := expectedSlice6RunReceipts(proj)
	if len(index.Entries) != len(expected) {
		return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
	}
	previous := ""
	seenPaths := make(map[string]bool, len(index.Entries)*2)
	manifestTime, _ := time.Parse(time.RFC3339Nano, evidence.ObservedAt)
	for _, entry := range index.Entries {
		wantDigest, ok := expected[entry.Key]
		if !ok || entry.Key <= previous || entry.RawDigest != wantDigest ||
			!digestPattern.MatchString(entry.EnvelopeDigest) ||
			!validSlice6ReceiptPath(entry.RawPath) || !validSlice6ReceiptPath(entry.EnvelopePath) ||
			entry.RawPath == entry.EnvelopePath || seenPaths[entry.RawPath] || seenPaths[entry.EnvelopePath] {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		previous = entry.Key
		seenPaths[entry.RawPath], seenPaths[entry.EnvelopePath] = true, true
		raw, err := readPrivateSlice6ReceiptFile(receiptRoot, entry.RawPath, maxSlice6ReceiptSize)
		if err != nil || digestSlice6Receipt(raw) != wantDigest {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		envelopeDocument, err := readPrivateSlice6ReceiptFile(receiptRoot, entry.EnvelopePath, maxSlice6ReceiptSize)
		if err != nil || digestSlice6Receipt(envelopeDocument) != entry.EnvelopeDigest {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		var envelope Slice6RunReceipt
		kind, subject, _ := strings.Cut(entry.Key, "/")
		subject, _, _ = strings.Cut(subject, "/")
		if decodeCanonicalSlice6Receipt(envelopeDocument, &envelope) != nil ||
			envelope.Protocol != slice6ReceiptProtocol || envelope.Version != 1 ||
			envelope.RunID != evidence.RunID || envelope.Key != entry.Key ||
			envelope.Kind != kind || envelope.Subject != subject ||
			envelope.ProfileDigest != evidence.Profile.ProfileDigest ||
			envelope.ConfigDigest != slice6ReceiptConfigDigest(proj, kind, subject, entry.Key) ||
			envelope.SourceRevision != evidence.RuntimeRevision ||
			envelope.SourceTreeDigest != evidence.RuntimeTreeDigest ||
			envelope.RawDigest != wantDigest || !validSlice6Time(envelope.ObservedAt) ||
			!validSlice6ReceiptProcessBinding(proj, entry.Key, kind, envelope) ||
			envelope.Outcome != slice6ReceiptOutcome(kind) ||
			(kind == "cleanup" && envelope.OwnershipRunID != evidence.RunID) ||
			(kind != "cleanup" && envelope.OwnershipRunID != "") {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		receiptTime, _ := time.Parse(time.RFC3339Nano, envelope.ObservedAt)
		if receiptTime.After(manifestTime) || manifestTime.Sub(receiptTime) > 2*time.Hour {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		if kind == "cleanup" && !validSlice6CleanupReceipt(raw, evidence.RunID, subject) {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		if kind == "scenario" && !validSlice6ScenarioReceipt(raw, proj, subject) {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		if kind == "process" && strings.HasSuffix(entry.Key, "/inspect") && !validSlice6ProcessInspectRaw(raw, proj, entry.Key) {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
		if entry.Key == "external/dns/dns_process_status" && !validSlice6DNSProcessStatusRaw(raw, proj) {
			return Slice6EvidenceV2{}, ErrInvalidSlice6Evidence
		}
	}
	return evidence, nil
}
