// Command refreeze-phase6-slice6-profile-v2 re-binds a validated base ProfileV2
// to fresh HEAD-built ARM64 role image digests (from image-manifest.json) plus
// optional sandbox image digests, recomputes ControlSourceIntentV1 and
// ProfileDigest, verifies the resulting document through securityprofile.DecodeV2
// and PrincipalRegistry, and writes it atomically with 0600 permissions.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

var sha256Pattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type imageManifest struct {
	Revision  string               `json:"revision"`
	Platform  string               `json:"platform"`
	BaseImage string               `json:"base_image"`
	Images    []imageManifestEntry `json:"images"`
}

type imageManifestEntry struct {
	Target         string `json:"target"`
	Class          string `json:"class"`
	Tag            string `json:"tag"`
	ImageID        string `json:"image_id"`
	IndexDigest    string `json:"index_digest,omitempty"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
	BinarySHA256   string `json:"binary_sha256"`
}

type refreezeOptions struct {
	BaseProfilePath     string
	ManifestPath        string
	OutputPath          string
	Revision            string
	DesktopDigest       string
	DesktopConfigDigest string
	BrowserDigest       string
	BrowserConfigDigest string
	BrowserReference    string
}

func main() {
	var opts refreezeOptions
	flag.StringVar(&opts.BaseProfilePath, "base-profile", "", "path to validated base ProfileV2 JSON")
	flag.StringVar(&opts.ManifestPath, "image-manifest", "", "path to image-manifest.json from build-phase6-slice6-v2-arm64-images.sh")
	flag.StringVar(&opts.OutputPath, "output", "", "output path for re-frozen canonical ProfileV2 JSON (0600)")
	flag.StringVar(&opts.Revision, "revision", "", "optional ProfileV2 revision override")
	flag.StringVar(&opts.DesktopDigest, "desktop-digest", "", "optional real sha256:... digest for desktop-sandbox-runtime")
	flag.StringVar(&opts.DesktopConfigDigest, "desktop-config-digest", "", "optional sha256:... config digest for desktop-sandbox-runtime")
	flag.StringVar(&opts.BrowserDigest, "browser-digest", "", "optional real sha256:... digest for browser-sandbox-runtime")
	flag.StringVar(&opts.BrowserConfigDigest, "browser-config-digest", "", "optional sha256:... config digest for browser-sandbox-runtime")
	flag.StringVar(&opts.BrowserReference, "browser-reference", "", "optional full repo@sha256:... reference for browser-sandbox-runtime")
	flag.Parse()

	profile, err := refreezeProfileV2(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "refreeze-phase6-slice6-profile-v2 failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("refrozen_profile=%s\nprofile_digest=%s\nrevision=%s\nprincipals=%d\n",
		opts.OutputPath, profile.ProfileDigest, profile.Revision, len(profile.Principals))
}

func refreezeProfileV2(opts refreezeOptions) (securityprofile.ProfileV2, error) {
	if opts.BaseProfilePath == "" || opts.ManifestPath == "" || opts.OutputPath == "" {
		return securityprofile.ProfileV2{}, errors.New("base-profile, image-manifest, and output are required")
	}
	profile, err := securityprofile.VerifyFileV2(opts.BaseProfilePath)
	if err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("VerifyFileV2(%s): %w", opts.BaseProfilePath, err)
	}
	manifestBytes, err := os.ReadFile(opts.ManifestPath)
	if err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("read manifest: %w", err)
	}
	var manifest imageManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("decode manifest: %w", err)
	}
	byTarget := make(map[string]imageManifestEntry, len(manifest.Images))
	for _, entry := range manifest.Images {
		if entry.Target == "" || !sha256Pattern.MatchString(entry.ImageID) {
			return securityprofile.ProfileV2{}, fmt.Errorf("invalid manifest entry for target %q", entry.Target)
		}
		byTarget[entry.Target] = entry
	}

	var controlPrincipal securityprofile.Principal
	for i := range profile.Principals {
		p := &profile.Principals[i]
		target, err := securityprofile.Slice6V2ImageTarget(p.Name)
		if err != nil {
			return securityprofile.ProfileV2{}, fmt.Errorf("Slice6V2ImageTarget(%s): %w", p.Name, err)
		}
		switch p.Name {
		case "provider-docker-control":
			target = "provider-docker-control"
		case "provider-docker-control-tls-agent", "provider-artifact-scanner-tls-agent":
			target = "dedicated-tls-agent"
		}

		if p.Name == "desktop-sandbox-runtime" {
			if opts.DesktopDigest != "" {
				if !sha256Pattern.MatchString(opts.DesktopDigest) {
					return securityprofile.ProfileV2{}, fmt.Errorf("invalid desktop-digest %q", opts.DesktopDigest)
				}
				p.ImageDigest = opts.DesktopDigest
				p.ImageReference = opts.DesktopDigest
				if opts.DesktopConfigDigest != "" {
					if !sha256Pattern.MatchString(opts.DesktopConfigDigest) {
						return securityprofile.ProfileV2{}, fmt.Errorf("invalid desktop-config-digest %q", opts.DesktopConfigDigest)
					}
					p.ImageConfigDigest = opts.DesktopConfigDigest
				} else {
					p.ImageConfigDigest = opts.DesktopDigest
				}
			}
		} else if p.Name == "browser-sandbox-runtime" {
			if opts.BrowserDigest != "" {
				if !sha256Pattern.MatchString(opts.BrowserDigest) {
					return securityprofile.ProfileV2{}, fmt.Errorf("invalid browser-digest %q", opts.BrowserDigest)
				}
				p.ImageDigest = opts.BrowserDigest
				if opts.BrowserReference != "" {
					p.ImageReference = opts.BrowserReference
				} else if at := strings.Index(p.ImageReference, "@"); at > 0 {
					p.ImageReference = p.ImageReference[:at] + "@" + opts.BrowserDigest
				}
				if opts.BrowserConfigDigest != "" {
					if !sha256Pattern.MatchString(opts.BrowserConfigDigest) {
						return securityprofile.ProfileV2{}, fmt.Errorf("invalid browser-config-digest %q", opts.BrowserConfigDigest)
					}
					p.ImageConfigDigest = opts.BrowserConfigDigest
				}
			}
		} else if entry, ok := byTarget[target]; ok {
			switch p.ImageIdentityKind {
			case securityprofile.ImageIdentityOCIIndex:
				if !sha256Pattern.MatchString(entry.IndexDigest) || !sha256Pattern.MatchString(entry.ManifestDigest) {
					return securityprofile.ProfileV2{}, fmt.Errorf("target %s (%s) requires index_digest and manifest_digest for oci_image_index", target, p.Name)
				}
				p.ImageDigest = entry.IndexDigest
				p.ImageSelectedManifestDigest = entry.ManifestDigest
				p.ImageConfigDigest = entry.ImageID
			case securityprofile.ImageIdentityOCIManifest:
				if !sha256Pattern.MatchString(entry.ManifestDigest) {
					return securityprofile.ProfileV2{}, fmt.Errorf("target %s (%s) requires manifest_digest for oci_manifest", target, p.Name)
				}
				p.ImageDigest = entry.ManifestDigest
				p.ImageSelectedManifestDigest = ""
				p.ImageConfigDigest = entry.ImageID
			default:
				p.ImageDigest = entry.ImageID
				p.ImageSelectedManifestDigest = ""
				p.ImageConfigDigest = ""
			}
			if at := strings.Index(p.ImageReference, "@"); at > 0 {
				p.ImageReference = p.ImageReference[:at] + "@" + p.ImageDigest
			} else {
				p.ImageReference = p.ImageDigest
			}
		}

		if p.Name == profile.DockerControl.Deployment {
			controlPrincipal = *p
		}
	}

	principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	for i := range profile.SandboxIdentitySlots {
		if tmpl, ok := principalBy[profile.SandboxIdentitySlots[i].Template]; ok {
			profile.SandboxIdentitySlots[i].TemplateDigest = securityprofile.SandboxTemplateDigest(tmpl)
		}
	}

	if profile.DockerControl.SourceAccess != nil && profile.CodingExecution != nil {
		intent, err := securityprofile.NewControlSourceIntentV1(
			profile.CodingExecution.Receipt.Namespace,
			controlPrincipal,
			profile.DockerControl.SourceAccess.Intent.SocketSource,
		)
		if err != nil {
			return securityprofile.ProfileV2{}, fmt.Errorf("rebuild ControlSourceIntentV1: %w", err)
		}
		intentDigest, err := intent.Digest()
		if err != nil {
			return securityprofile.ProfileV2{}, fmt.Errorf("ControlSourceIntentV1.Digest: %w", err)
		}
		profile.DockerControl.SourceAccess.Intent = intent
		profile.DockerControl.SourceAccess.IntentDigest = intentDigest
	}

	if opts.Revision != "" {
		profile.Revision = opts.Revision
	}

	profile.ProfileDigest = profile.Digest()
	if err := profile.Validate(); err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("refrozen ProfileV2.Validate: %w", err)
	}
	if _, err := profile.PrincipalRegistry(); err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("refrozen PrincipalRegistry: %w", err)
	}
	canonical, err := json.Marshal(profile)
	if err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("marshal canonical ProfileV2: %w", err)
	}
	verified, err := securityprofile.DecodeV2(canonical)
	if err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("DecodeV2 self-check: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(opts.OutputPath), 0o700); err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("mkdir output dir: %w", err)
	}
	tmpPath := opts.OutputPath + ".tmp"
	if err := os.WriteFile(tmpPath, canonical, 0o600); err != nil {
		return securityprofile.ProfileV2{}, fmt.Errorf("write tmp profile: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return securityprofile.ProfileV2{}, fmt.Errorf("chmod tmp profile: %w", err)
	}
	if err := os.Rename(tmpPath, opts.OutputPath); err != nil {
		_ = os.Remove(tmpPath)
		return securityprofile.ProfileV2{}, fmt.Errorf("rename output profile: %w", err)
	}
	return verified, nil
}
