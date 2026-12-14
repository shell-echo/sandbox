// Package phase6supplychain implements fail-closed verification for Product
// Phase 6 Slice 7 application supply-chain artifacts: digest-only multi-platform
// release images, OCI index -> platform manifest -> config -> running ImageID
// chain binding, CycloneDX SBOMs, SLSA v1 provenance statements, detached
// Ed25519 signatures, and independent license/source-obligation compliance.
package phase6supplychain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
)

const (
	BundleProtocol   = "sandbox-runtime.phase6-slice7-supply-chain.v1"
	BundleVersion    = 1
	MaxBundleBytes   = 4 << 20
	MaxSBOMBytes     = 16 << 20
	MaxProvenanceMax = 2 << 20
)

var (
	ErrInvalidBundle     = errors.New("invalid Slice 7 supply-chain bundle")
	ErrMutableReference  = errors.New("mutable or non-digest image reference rejected")
	ErrNonReleaseImage   = errors.New("local or non-release image rejected")
	ErrInvalidSignature  = errors.New("invalid Slice 7 supply-chain signature")
	ErrInvalidSBOM       = errors.New("invalid Slice 7 SBOM document")
	ErrInvalidProvenance = errors.New("invalid Slice 7 provenance statement")
	ErrLicenseBlocked    = errors.New("unresolved license or source obligation blocks distribution")
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// Strict digest-only registry reference: no mutable :tag permitted.
	digestOnlyImagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*\.[a-z0-9.-]+(?:/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$`)
	roleNamePattern        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	spdxSafePattern        = regexp.MustCompile(`^[A-Za-z0-9.+-]+(?: (?:AND|OR|WITH) [A-Za-z0-9.+-]+)*$`)
)

var requiredArchitectures = []string{"linux/amd64", "linux/arm64/v8"}

var forbiddenLicenseTokens = []string{
	"CUSTOM", "UNKNOWN", "NOASSERTION", "CONFLICT", "UNRESOLVED", "TODO", "TBD", "PROPRIETARY",
}

// PlatformArtifact binds one supported architecture from multi-platform OCI
// index down to platform manifest, OCI config, running ImageID, reproducible
// binary digest, SBOM, and SLSA provenance.
type PlatformArtifact struct {
	Platform           string `json:"platform"`
	ManifestDigest     string `json:"manifest_digest"`
	ConfigDigest       string `json:"config_digest"`
	RunningImageID     string `json:"running_image_id"`
	BinaryDigest       string `json:"binary_digest"`
	ReproBuildVerified bool   `json:"repro_build_verified"`
	SBOMDigest         string `json:"sbom_digest"`
	ProvenanceDigest   string `json:"provenance_digest"`
}

// ReleaseImage represents one digest-only, registry-published multi-platform
// image admitted by the final Slice 7 artifact profile.
type ReleaseImage struct {
	Role           string             `json:"role"`
	ImageLocation  string             `json:"image_location"`
	ImageReference string             `json:"image_reference"`
	IndexDigest    string             `json:"index_digest"`
	Platforms      []PlatformArtifact `json:"platforms"`
}

// LicenseEntry traces one concrete content item inside a release image.
type LicenseEntry struct {
	Component                string `json:"component"`
	Category                 string `json:"category"` // base, apk, go_module, font, codec
	Version                  string `json:"version"`
	UpstreamSource           string `json:"upstream_source"`
	SPDXExpression           string `json:"spdx_expression"`
	NoticeTextDigest         string `json:"notice_text_digest"`
	Copyleft                 bool   `json:"copyleft"`
	CorrespondingSourceOffer string `json:"corresponding_source_offer,omitempty"`
}

// LicenseComplianceRecord captures the independent license and source-offer
// audit required before any external distribution.
type LicenseComplianceRecord struct {
	DistributionReady bool           `json:"distribution_ready"`
	Entries           []LicenseEntry `json:"entries"`
}

// Bundle is the canonical Slice 7 supply-chain admission document.
type Bundle struct {
	Protocol               string                  `json:"protocol"`
	Version                int                     `json:"version"`
	Revision               string                  `json:"revision"`
	SourceTreeDigest       string                  `json:"source_tree_digest"`
	BuilderBaseDigest      string                  `json:"builder_base_digest"`
	RuntimeBaseDigest      string                  `json:"runtime_base_digest"`
	SourceDateEpoch        int64                   `json:"source_date_epoch"`
	ReproducibleBuildFlags []string                `json:"reproducible_build_flags"`
	Images                 []ReleaseImage          `json:"images"`
	LicenseCompliance      LicenseComplianceRecord `json:"license_compliance"`
	NonClaims              []string                `json:"non_claims"`
	BundleDigest           string                  `json:"bundle_digest"`
}

// CanonicalDigest computes the domain-separated SHA-256 digest of Bundle
// excluding BundleDigest itself.
func (b Bundle) CanonicalDigest() (string, error) {
	b.BundleDigest = ""
	raw, err := json.Marshal(b)
	if err != nil {
		return "", ErrInvalidBundle
	}
	sum := sha256.Sum256(append([]byte("sandbox-runtime/phase6-slice7-supply-chain/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Freeze computes and assigns BundleDigest.
func (b *Bundle) Freeze() error {
	if b == nil {
		return ErrInvalidBundle
	}
	d, err := b.CanonicalDigest()
	if err != nil {
		return err
	}
	b.BundleDigest = d
	return nil
}

// Validate enforces all Slice 7 structural, digest-only, multi-arch,
// reproducibility, and license compliance invariants.
func (b Bundle) Validate(requireDistributionReady bool) error {
	if b.Protocol != BundleProtocol || b.Version != BundleVersion ||
		!commitPattern.MatchString(b.Revision) ||
		!digestPattern.MatchString(b.SourceTreeDigest) ||
		!digestPattern.MatchString(b.BuilderBaseDigest) ||
		!digestPattern.MatchString(b.RuntimeBaseDigest) ||
		b.SourceDateEpoch != 0 ||
		len(b.Images) == 0 || len(b.Images) > 64 {
		return ErrInvalidBundle
	}
	for _, requiredFlag := range []string{"-mod=readonly", "-trimpath", "-buildvcs=false"} {
		if !slices.Contains(b.ReproducibleBuildFlags, requiredFlag) {
			return ErrInvalidBundle
		}
	}
	seenRoles := make(map[string]struct{}, len(b.Images))
	for _, img := range b.Images {
		if err := img.Validate(); err != nil {
			return err
		}
		if _, dup := seenRoles[img.Role]; dup {
			return ErrInvalidBundle
		}
		seenRoles[img.Role] = struct{}{}
	}
	if err := b.LicenseCompliance.Validate(requireDistributionReady); err != nil {
		return err
	}
	wantDigest, err := b.CanonicalDigest()
	if err != nil || !digestPattern.MatchString(b.BundleDigest) || b.BundleDigest != wantDigest {
		return ErrInvalidBundle
	}
	return nil
}

// Validate enforces digest-only registry release rules and full OCI chain
// coverage across all supported architectures.
func (r ReleaseImage) Validate() error {
	if !roleNamePattern.MatchString(r.Role) {
		return ErrInvalidBundle
	}
	if r.ImageLocation != "registry" {
		return ErrNonReleaseImage
	}
	if !digestOnlyImagePattern.MatchString(r.ImageReference) {
		return ErrMutableReference
	}
	_, refDigest, ok := strings.Cut(r.ImageReference, "@")
	if !ok || !digestPattern.MatchString(r.IndexDigest) || refDigest != r.IndexDigest {
		return ErrMutableReference
	}
	if len(r.Platforms) != len(requiredArchitectures) {
		return ErrInvalidBundle
	}
	seen := make(map[string]struct{}, len(r.Platforms))
	for _, p := range r.Platforms {
		if !slices.Contains(requiredArchitectures, p.Platform) {
			return ErrInvalidBundle
		}
		if _, dup := seen[p.Platform]; dup {
			return ErrInvalidBundle
		}
		seen[p.Platform] = struct{}{}
		if !p.ReproBuildVerified ||
			!digestPattern.MatchString(p.ManifestDigest) ||
			!digestPattern.MatchString(p.ConfigDigest) ||
			!digestPattern.MatchString(p.RunningImageID) ||
			!digestPattern.MatchString(p.BinaryDigest) ||
			!digestPattern.MatchString(p.SBOMDigest) ||
			!digestPattern.MatchString(p.ProvenanceDigest) {
			return ErrInvalidBundle
		}
		// Distinct OCI layers in the chain: index != manifest != config.
		if p.ManifestDigest == r.IndexDigest || p.ConfigDigest == p.ManifestDigest {
			return ErrInvalidBundle
		}
	}
	for _, arch := range requiredArchitectures {
		if _, ok := seen[arch]; !ok {
			return ErrInvalidBundle
		}
	}
	return nil
}

// Validate checks independent license traceability and copyleft source offers.
func (l LicenseComplianceRecord) Validate(requireDistributionReady bool) error {
	if len(l.Entries) == 0 || len(l.Entries) > 4096 {
		return ErrLicenseBlocked
	}
	if requireDistributionReady && !l.DistributionReady {
		return ErrLicenseBlocked
	}
	seen := make(map[string]struct{}, len(l.Entries))
	for _, e := range l.Entries {
		if strings.TrimSpace(e.Component) == "" || len(e.Component) > 256 ||
			strings.TrimSpace(e.Version) == "" || len(e.Version) > 128 ||
			strings.TrimSpace(e.UpstreamSource) == "" || len(e.UpstreamSource) > 512 ||
			!digestPattern.MatchString(e.NoticeTextDigest) {
			return ErrLicenseBlocked
		}
		switch e.Category {
		case "base", "apk", "go_module", "font", "codec":
		default:
			return ErrLicenseBlocked
		}
		expr := strings.TrimSpace(e.SPDXExpression)
		if expr == "" || !spdxSafePattern.MatchString(expr) {
			return ErrLicenseBlocked
		}
		upper := strings.ToUpper(expr)
		for _, bad := range forbiddenLicenseTokens {
			if strings.Contains(upper, bad) {
				return ErrLicenseBlocked
			}
		}
		isCopyleft := e.Copyleft ||
			strings.Contains(upper, "GPL") ||
			strings.Contains(upper, "AGPL") ||
			strings.Contains(upper, "LGPL") ||
			strings.Contains(upper, "MPL")
		if isCopyleft && requireDistributionReady {
			offer := strings.TrimSpace(e.CorrespondingSourceOffer)
			if offer == "" || (!strings.HasPrefix(offer, "https://") && !digestPattern.MatchString(offer)) {
				return ErrLicenseBlocked
			}
		}
		key := e.Category + ":" + e.Component + "@" + e.Version
		if _, dup := seen[key]; dup {
			return ErrLicenseBlocked
		}
		seen[key] = struct{}{}
	}
	return nil
}

// SignBundle produces a detached Ed25519 signature over the canonical bundle
// digest. The bundle must already be frozen and valid.
func SignBundle(bundle Bundle, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidSignature
	}
	if err := bundle.Validate(false); err != nil {
		return nil, err
	}
	return ed25519.Sign(privateKey, []byte(bundle.BundleDigest)), nil
}

// VerifyBundle verifies both the bundle invariants and the detached Ed25519
// signature over BundleDigest.
func VerifyBundle(bundle Bundle, publicKey ed25519.PublicKey, signature []byte, requireDistributionReady bool) error {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if err := bundle.Validate(requireDistributionReady); err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, []byte(bundle.BundleDigest), signature) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyFiles reads and strictly verifies a mode-0600 Slice 7 bundle, detached
// Ed25519 signature, and Ed25519 public key from local files.
func VerifyFiles(bundlePath, signaturePath, publicKeyPath string, requireDistributionReady bool) (Bundle, error) {
	raw, err := secretfile.Read(bundlePath, MaxBundleBytes)
	if err != nil {
		return Bundle{}, ErrInvalidBundle
	}
	var bundle Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return Bundle{}, ErrInvalidBundle
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Bundle{}, ErrInvalidBundle
	}
	sig, err := secretfile.Read(signaturePath, ed25519.SignatureSize)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Bundle{}, ErrInvalidSignature
	}
	pub, err := secretfile.Read(publicKeyPath, ed25519.PublicKeySize)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return Bundle{}, ErrInvalidSignature
	}
	if err := VerifyBundle(bundle, ed25519.PublicKey(pub), sig, requireDistributionReady); err != nil {
		return Bundle{}, err
	}
	return bundle, nil
}

type cycloneDXBOM struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Version     int    `json:"version"`
	Components  []struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"components"`
}

// VerifySBOMDocument verifies a CycloneDX JSON SBOM document's digest and
// structural inventory integrity.
func VerifySBOMDocument(raw []byte, expectedDigest string) error {
	if len(raw) == 0 || len(raw) > MaxSBOMBytes || !digestPattern.MatchString(expectedDigest) {
		return ErrInvalidSBOM
	}
	sum := sha256.Sum256(raw)
	if "sha256:"+hex.EncodeToString(sum[:]) != expectedDigest {
		return ErrInvalidSBOM
	}
	var bom cycloneDXBOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		return ErrInvalidSBOM
	}
	if bom.BOMFormat != "CycloneDX" || strings.TrimSpace(bom.SpecVersion) == "" || bom.Version < 1 || len(bom.Components) == 0 {
		return ErrInvalidSBOM
	}
	for _, c := range bom.Components {
		if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Version) == "" || strings.TrimSpace(c.PURL) == "" {
			return ErrInvalidSBOM
		}
	}
	return nil
}

type slsaStatement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate struct {
		BuildDefinition struct {
			BuildType            string `json:"buildType"`
			ResolvedDependencies []struct {
				URI    string            `json:"uri"`
				Digest map[string]string `json:"digest"`
			} `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
	} `json:"predicate"`
}

// VerifyProvenanceDocument verifies an in-toto/SLSA v1 provenance statement's
// digest, subject binding, and source commit binding.
func VerifyProvenanceDocument(raw []byte, expectedDigest, wantRevision, wantSubjectDigest string) error {
	if len(raw) == 0 || len(raw) > MaxProvenanceMax ||
		!digestPattern.MatchString(expectedDigest) ||
		!commitPattern.MatchString(wantRevision) ||
		!digestPattern.MatchString(wantSubjectDigest) {
		return ErrInvalidProvenance
	}
	sum := sha256.Sum256(raw)
	if "sha256:"+hex.EncodeToString(sum[:]) != expectedDigest {
		return ErrInvalidProvenance
	}
	var stmt slsaStatement
	if err := json.Unmarshal(raw, &stmt); err != nil {
		return ErrInvalidProvenance
	}
	if stmt.Type != "https://in-toto.io/Statement/v1" || stmt.PredicateType != "https://slsa.dev/provenance/v1" {
		return ErrInvalidProvenance
	}
	wantHex := strings.TrimPrefix(wantSubjectDigest, "sha256:")
	matchedSubject := false
	for _, s := range stmt.Subject {
		if s.Digest["sha256"] == wantHex {
			matchedSubject = true
			break
		}
	}
	if !matchedSubject {
		return ErrInvalidProvenance
	}
	matchedCommit := false
	for _, dep := range stmt.Predicate.BuildDefinition.ResolvedDependencies {
		if dep.Digest["gitCommit"] == wantRevision || dep.Digest["sha1"] == wantRevision {
			matchedCommit = true
			break
		}
	}
	if !matchedCommit {
		return ErrInvalidProvenance
	}
	return nil
}
