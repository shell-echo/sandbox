//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2ImagePreflightCoversAll17PrincipalAnd5ExternalImagesFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test image preflight against real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	req := collectSlice6V2RequiredImages(profile)
	principalImgs, externalImgs := 0, 0
	for _, r := range req {
		if r.IsExternal {
			externalImgs++
		} else {
			principalImgs++
		}
	}
	if principalImgs != 17 || externalImgs != 5 {
		t.Fatalf("required images=(%d principal, %d external), want (17, 5)", principalImgs, externalImgs)
	}

	ctx := context.Background()
	// 1. All 17 present -> succeeds cleanly.
	allPresent := func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) == 3 && args[0] == "image" && args[1] == "inspect" {
			return []byte(`[{"Id":"` + args[2] + `"}]`), nil
		}
		return nil, fmt.Errorf("unexpected args: %v", args)
	}
	resolved, err := preflightSlice6V2LocalDockerImages(ctx, profile, allPresent)
	if err != nil {
		t.Fatalf("preflight all present: %v", err)
	}
	if len(resolved) != 17 {
		t.Fatalf("resolved=%d want 17", len(resolved))
	}

	// 2. Missing 1 image -> fails closed with actionable missing digest & subjects.
	missingOneDigest := req[0].Digest
	missingOneManifest := req[0].SelectedManifestDigest
	missingOneConfig := req[0].ConfigDigest
	missingOneRef := req[0].Reference
	oneMissing := func(_ context.Context, args ...string) ([]byte, error) {
		ref := args[2]
		if ref == missingOneDigest || ref == missingOneManifest || ref == missingOneConfig || ref == missingOneRef {
			return nil, fmt.Errorf("No such image: %s", ref)
		}
		return []byte(`[{"Id":"` + ref + `"}]`), nil
	}
	_, err = preflightSlice6V2LocalDockerImages(ctx, profile, oneMissing)
	if err == nil || !strings.Contains(err.Error(), missingOneDigest) {
		t.Fatalf("expected fail-closed error citing %s, got: %v", missingOneDigest, err)
	}
	t.Logf("verified ProfileV2 image preflight: %d principal images + %d external images, fail-closed on missing digest", principalImgs, externalImgs)
}
