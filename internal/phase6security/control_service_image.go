package phase6security

import (
	"encoding/json"
	"maps"
	"slices"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
)

// ReviewControlServiceImage binds the complete held Profile's selected OCI
// descriptor/layer bytes to its role and loader hashes. The operator must
// separately reproduce those binaries from the declared source snapshot.
// This is not supply-chain/release admission or a running process check.
func ReviewControlServiceImage(document []byte, deployment, archive string, docs ImageDescriptorDocuments) (ImageDescriptorProof, error) {
	r, e := ReviewControlBootstrap(document)
	if e != nil {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	var s *ControlServiceIdentityV1
	for i := range r.Services {
		if r.Services[i].Principal.Name == deployment {
			s = &r.Services[i]
		}
	}
	if s == nil {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	proof, e := reviewControlImageConfig(*s, docs)
	if e != nil {
		return ImageDescriptorProof{}, e
	}
	exe, e := ReadVerifiedOCIArchiveRoleExecutable(archive, docs.Manifest, docs.Config)
	if e != nil || hashImageBytes(exe) != s.Launch.ExecutableDigest {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	if s.Launch.LoaderDigest != "" {
		loader, e := ReadVerifiedOCIArchiveFDLoader(archive, docs.Manifest, docs.Config)
		if e != nil || hashImageBytes(loader) != s.Launch.LoaderDigest {
			return ImageDescriptorProof{}, ErrInvalidImageDescriptor
		}
	}
	if s.Launch.ProbeDigest != "" {
		probe, e := ReadVerifiedOCIArchiveControlProbe(archive, docs.Manifest, docs.Config)
		if e != nil || hashImageBytes(probe) != s.Launch.ProbeDigest {
			return ImageDescriptorProof{}, ErrInvalidImageDescriptor
		}
	}
	return proof, nil
}

// ReviewControlTrustArtifactConfig checks the fixed ARM64 trust-v4 image
// configuration while an operator is collecting source artifacts for a
// Profile. The artifact verifier also checks the inherited base and ELF bytes.
func ReviewControlTrustArtifactConfig(p Principal, revision string, docs ImageDescriptorDocuments) (ImageDescriptorProof, error) {
	if p.Name != "provider-docker-control" || p.ImagePlatform != "linux/arm64/v8" {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	return reviewControlImageConfig(ControlServiceIdentityV1{
		Principal:  p,
		Launch:     ControlServiceLaunchV1{Target: ControlTrustTarget, SourceRevision: revision},
		Entrypoint: []string{"/bin/sh", "-ec", phase6fdloader.FixedEntrypointCommand},
	}, docs)
}

// ReviewDedicatedTLSArtifactConfig checks the ARM64 image shared by the two
// dedicated TLS agents. Runtime identities and delegations are bound by Profile.
func ReviewDedicatedTLSArtifactConfig(p Principal, revision string, docs ImageDescriptorDocuments) (ImageDescriptorProof, error) {
	if !IsSlice6V2DedicatedTLSAgent(p.Name) || p.ImagePlatform != "linux/arm64/v8" {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	service := ControlServiceIdentityV1{
		Principal:  p,
		Launch:     ControlServiceLaunchV1{Target: "workload-tls-agent", SourceRevision: revision},
		Entrypoint: []string{"/bin/sh", "-ec", phase6fdloader.FixedEntrypointCommand},
	}
	labels := ControlSourceImageLabels(service)
	labels["io.github.shell-echo.sandbox-runtime.go-version"] = LocalRoleGoVersion(ControlTrustTarget, p.ImagePlatform)
	if !imageLabelsMatch(docs.Config, labels) {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	return reviewControlImageConfig(service, docs)
}

// ScannerArtifactTarget names the dedicated Profile v2 Scanner image.
const ScannerArtifactTarget = "provider-artifact-scanner"

// ReviewScannerArtifactConfig checks the dedicated ARM64 Scanner image's
// direct entry, exact source labels and closed image configuration.
func ReviewScannerArtifactConfig(p Principal, revision string, docs ImageDescriptorDocuments) (ImageDescriptorProof, error) {
	if p.Name != ScannerArtifactTarget || p.ImagePlatform != "linux/arm64/v8" ||
		len(revision) != 40 || !slice6RevisionPattern.MatchString(revision) {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	service := ControlServiceIdentityV1{
		Principal:  p,
		Launch:     ControlServiceLaunchV1{Target: ScannerArtifactTarget, SourceRevision: revision},
		Entrypoint: []string{"/usr/local/bin/phase6-role"},
	}
	// The fixed engine and BuildKit recipe supply these five runtime fields.
	// Reject additional metadata that could change how the role starts or stops.
	var config struct {
		Config map[string]json.RawMessage `json:"config"`
	}
	if !decodeImageJSON(docs.Config, &config) || len(config.Config) != 5 ||
		!imageLabelsMatch(docs.Config, ControlSourceImageLabels(service)) {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	for _, field := range []string{"Entrypoint", "Env", "Labels", "User", "WorkingDir"} {
		if _, ok := config.Config[field]; !ok {
			return ImageDescriptorProof{}, ErrInvalidImageDescriptor
		}
	}
	return reviewControlImageConfig(service, docs)
}

func reviewControlImageConfig(s ControlServiceIdentityV1, docs ImageDescriptorDocuments) (ImageDescriptorProof, error) {
	p := s.Principal
	if p.ImageLocation != "local" || p.ImageIdentityKind != ImageIdentityOCIIndex {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	proof, err := VerifyImageDescriptorDocuments(p.ImageLocation, p.ImageIdentityKind, p.ImageReference, p.ImageDigest, p.ImagePlatform, p.ImageSelectedManifestDigest, p.ImageConfigDigest, docs)
	if err != nil {
		return ImageDescriptorProof{}, err
	}
	if !controlServiceConfigMatches(docs.Config, s.Entrypoint) || !controlSourceLabelsMatch(docs.Config, s) {
		return ImageDescriptorProof{}, ErrInvalidImageDescriptor
	}
	return proof, nil
}

func controlServiceConfigMatches(document []byte, entrypoint []string) bool {
	var c struct {
		Config struct {
			Entrypoint  []string       `json:"Entrypoint"`
			Cmd         []string       `json:"Cmd"`
			User        string         `json:"User"`
			WorkingDir  string         `json:"WorkingDir"`
			Env         []string       `json:"Env"`
			Volumes     map[string]any `json:"Volumes"`
			Healthcheck any            `json:"Healthcheck"`
			OnBuild     []string       `json:"OnBuild"`
		} `json:"config"`
	}
	if !decodeImageJSON(document, &c) || !slices.Equal(c.Config.Entrypoint, entrypoint) || len(c.Config.Cmd) != 0 || c.Config.User != "65532:65532" || c.Config.WorkingDir != "/" || !slices.Equal(c.Config.Env, []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}) || len(c.Config.Volumes) != 0 || c.Config.Healthcheck != nil || len(c.Config.OnBuild) != 0 {
		return false
	}
	return true
}

// LocalRoleGoVersion selects the pinned local-role recipe toolchain.
func LocalRoleGoVersion(target, platform string) string {
	if (platform == "linux/arm64/v8" || platform == "linux/arm64") &&
		(target == ControlTrustTarget || target == ScannerArtifactTarget || slices.Contains(Slice6DesiredLocalRoleTargets(), target)) {
		return "go1.27.5"
	}
	return "go1.26.8"
}

// ControlSourceImageLabels describes the fixed local-role build metadata. It
// is not source provenance, a clean-build attestation or an admission token.
func ControlSourceImageLabels(s ControlServiceIdentityV1) map[string]string {
	const prefix = "io.github.shell-echo.sandbox-runtime."
	return map[string]string{
		prefix + "phase6-candidate": "local-only-non-release",
		prefix + "source-revision":  s.Launch.SourceRevision,
		prefix + "role-target":      s.Launch.Target,
		prefix + "go-version":       LocalRoleGoVersion(s.Launch.Target, s.Principal.ImagePlatform),
	}
}
func controlSourceLabelsMatch(document []byte, s ControlServiceIdentityV1) bool {
	if !ControlObservesSource(s.Launch.Target) {
		return true
	}
	return imageLabelsMatch(document, ControlSourceImageLabels(s))
}

func imageLabelsMatch(document []byte, labels map[string]string) bool {
	var c struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}
	return decodeImageJSON(document, &c) && maps.Equal(c.Config.Labels, labels)
}
