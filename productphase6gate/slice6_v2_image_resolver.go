//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

type slice6V2RequiredImage struct {
	Digest                 string
	SelectedManifestDigest string
	ConfigDigest           string
	Reference              string
	Subjects               []string
	IsExternal             bool
}

// collectSlice6V2RequiredImages extracts the deduplicated set of principal and
// external Docker images required by a frozen ProfileV2.
func collectSlice6V2RequiredImages(profile securityprofile.ProfileV2) []slice6V2RequiredImage {
	byDigest := make(map[string]*slice6V2RequiredImage, 24)
	add := func(digest, selectedManifest, cfgDigest, ref, subject string, isExt bool) {
		key := digest
		if isExt {
			key = "ext:" + subject + ":" + digest
		}
		entry, ok := byDigest[key]
		if !ok {
			entry = &slice6V2RequiredImage{
				Digest:                 digest,
				SelectedManifestDigest: selectedManifest,
				ConfigDigest:           cfgDigest,
				Reference:              ref,
				IsExternal:             isExt,
			}
			byDigest[key] = entry
		}
		entry.Subjects = append(entry.Subjects, subject)
	}
	for _, p := range profile.Principals {
		add(p.ImageDigest, p.ImageSelectedManifestDigest, p.ImageConfigDigest, p.ImageReference, p.Name, false)
	}
	for _, ext := range profile.External {
		add(ext.ImageDigest, ext.ImageSelectedManifestDigest, ext.ImageConfigDigest, ext.ImageReference, ext.Name, true)
	}
	out := make([]slice6V2RequiredImage, 0, len(byDigest))
	for _, v := range byDigest {
		sort.Strings(v.Subjects)
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsExternal != out[j].IsExternal {
			return !out[i].IsExternal
		}
		if out[i].Digest != out[j].Digest {
			return out[i].Digest < out[j].Digest
		}
		return out[i].Subjects[0] < out[j].Subjects[0]
	})
	return out
}

// preflightSlice6V2LocalDockerImages verifies before creating any networks or
// containers that every principal image required by the frozen ProfileV2 is
// already present in the local Docker store (by manifest digest or exact OCI
// config digest). Missing images fail closed immediately with an actionable
// inventory instead of failing mid-run.
func preflightSlice6V2LocalDockerImages(
	ctx context.Context,
	profile securityprofile.ProfileV2,
	execDocker slice6V2DockerExecFn,
) (resolved map[string]string, err error) {
	if execDocker == nil {
		return nil, fmt.Errorf("nil docker executor")
	}
	required := collectSlice6V2RequiredImages(profile)
	resolved = make(map[string]string, len(required))
	var missing []string

	for _, img := range required {
		if img.IsExternal {
			continue
		}
		candidates := []string{img.Digest}
		if img.SelectedManifestDigest != "" && img.SelectedManifestDigest != img.Digest {
			candidates = append(candidates, img.SelectedManifestDigest)
		}
		if img.ConfigDigest != "" && img.ConfigDigest != img.Digest && img.ConfigDigest != img.SelectedManifestDigest {
			candidates = append(candidates, img.ConfigDigest)
		}
		if img.Reference != "" && img.Reference != img.Digest && img.Reference != img.SelectedManifestDigest && img.Reference != img.ConfigDigest {
			candidates = append(candidates, img.Reference)
		}
		foundRef := ""
		for _, ref := range candidates {
			if ref == "" {
				continue
			}
			if _, inspectErr := execDocker(ctx, "image", "inspect", ref); inspectErr == nil {
				foundRef = ref
				break
			}
		}
		if foundRef == "" {
			missing = append(missing, fmt.Sprintf("%s (config=%s, subjects=%s)",
				img.Digest, img.ConfigDigest, strings.Join(img.Subjects, ",")))
			continue
		}
		resolved[img.Digest] = foundRef
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("preflight failed: %d required ProfileV2 principal image(s) missing from local Docker store:\n  - %s",
			len(missing), strings.Join(missing, "\n  - "))
	}
	return resolved, nil
}
