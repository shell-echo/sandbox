package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6profilebuilder"
	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
)

func TestSourceReviewV2ControlImagesRejectsAliasedOrProjectedInputs(t *testing.T) {
	const digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	raw, err := json.Marshal(phase6profilebuilder.Slice6V2ControlImageInputs{
		Control:      phase6rolecandidate.ControlArtifactInput{IndexDigest: digest},
		DedicatedTLS: phase6rolecandidate.DedicatedTLSArtifactInput{IndexDigest: digest},
	})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err = run(t.Context(), []string{"-v2-control-images"}, bytes.NewReader(raw), &output)
	if err == nil || err.Error() != "held v2 Control image correspondence unavailable" || output.Len() != 0 {
		t.Fatalf("aliased Control and TLS images produced output: %v", err)
	}
	raw, err = json.Marshal(phase6profilebuilder.Slice6V2ControlImageReview{Admission: "held-not-a-permit"})
	if err != nil {
		t.Fatal(err)
	}
	err = run(t.Context(), []string{"-v2-control-images"}, bytes.NewReader(raw), &output)
	if err == nil || err.Error() != "invalid held v2 Control images input" || output.Len() != 0 {
		t.Fatalf("projected supply accepted as original input: %v", err)
	}
}

func TestSourceReviewV2RoleImagesRequiresScannerOriginal(t *testing.T) {
	for _, test := range []struct {
		input any
		want  string
	}{
		{phase6profilebuilder.Slice6V2ControlImageInputs{}, "invalid held v2 role images input"},
		{phase6profilebuilder.Slice6V2RoleImageReview{Scanner: phase6rolecandidate.ScannerArtifactReview{
			Admission: "held-not-a-permit"}}, "invalid held v2 role images input"},
		{phase6profilebuilder.Slice6V2RoleImageInputs{}, "held v2 role image correspondence unavailable"},
		{phase6profilebuilder.Slice6V2RoleImageInputs{
			ScannerRules: &phase6profilebuilder.Slice6V2ScannerRuleInputs{},
		}, "held v2 Scanner rule correspondence unavailable"},
		{phase6profilebuilder.Slice6V2RoleImageInputs{
			Profile: "/unavailable/profile.json",
		}, "held v2 Profile role correspondence unavailable"},
		{phase6profilebuilder.Slice6V2RoleImageInputs{
			ControlStorage: &phase6profilebuilder.Slice6V2ControlStorageInputs{},
		}, "held v2 Control storage correspondence unavailable"},
	} {
		raw, err := json.Marshal(test.input)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = run(t.Context(), []string{"-v2-role-images"}, bytes.NewReader(raw), &output)
		if err == nil || err.Error() != test.want || output.Len() != 0 {
			t.Fatalf("response %q with error %v, want %q", output.String(), err, test.want)
		}
	}
}

func TestSourceReviewV2FreezeRequiresOriginals(t *testing.T) {
	var output bytes.Buffer
	raw, err := json.Marshal(phase6profilebuilder.Slice6V2RoleImageInputs{})
	if err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-v2-freeze"}, bytes.NewReader(raw), &output); err == nil ||
		err.Error() != "held v2 Profile freeze unavailable" || output.Len() != 0 {
		t.Fatal("freeze produced output with missing originals", err)
	}
	if err := run(t.Context(), []string{"-v2-freeze"}, bytes.NewBufferString(`{"profile_digest":"claim"}`), &output); err == nil ||
		err.Error() != "invalid held v2 freeze input" || output.Len() != 0 {
		t.Fatal("freeze admitted a projected result as input", err)
	}
	storageRaw, err := json.Marshal(phase6profilebuilder.Slice6V2RoleImageInputs{
		Slice6V2ControlImageInputs: phase6profilebuilder.Slice6V2ControlImageInputs{
			Control: phase6rolecandidate.ControlArtifactInput{SourceRoot: "/source"},
		},
		Profile:        "/private/profile.json",
		ScannerRules:   &phase6profilebuilder.Slice6V2ScannerRuleInputs{},
		ControlStorage: &phase6profilebuilder.Slice6V2ControlStorageInputs{SourceIntent: "/private/same", Seal: "/private/same"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-v2-freeze"}, bytes.NewReader(storageRaw), &output); err == nil ||
		err.Error() != "held v2 Control storage correspondence unavailable" || output.Len() != 0 {
		t.Fatalf("freeze did not classify Control storage refusal: %v", err)
	}
}

func TestSourceReviewArtifactDoesNotAcceptCandidateInput(t *testing.T) {
	artifact, err := json.Marshal(phase6rolecandidate.ControlArtifactInput{})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := json.Marshal(phase6rolecandidate.ControlCandidateInput{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, mode, message string
		raw                 []byte
	}{
		{"candidate in artifact mode", "-artifact", "invalid held Control artifact input", candidate},
		{"artifact in candidate mode", "-candidate", "invalid held source candidate input", artifact},
		{"canonical missing artifact", "-artifact", "held Control artifact correspondence unavailable", artifact},
		{"unknown Profile field", "-artifact", "invalid held Control artifact input", append(bytes.Clone(artifact[:len(artifact)-1]), []byte(`,"profile":"/tmp/p"}`)...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			err := run(t.Context(), []string{test.mode}, bytes.NewReader(test.raw), &output)
			if err == nil || err.Error() != test.message || output.Len() != 0 {
				t.Fatalf("response %q with error %v", output.String(), err)
			}
		})
	}
}

func TestSourceReviewCandidateRejectsInvalidInputWithoutOutput(t *testing.T) {
	for name, data := range map[string]string{
		"empty": "", "unknown": `{"private_key":"forbidden"}`,
		"duplicate": `{"source_root":"x","source_root":"y"}`,
		"trailing":  "{}\n", "oversized": strings.Repeat("x", 64<<10+1),
		"relative":            `{"source_root":".","profile":"p","public_key":"k","archive":"a"}`,
		"legacy missing base": `{"archive":"/a","profile":"/p","public_key":"/k","source_root":"/s"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var output bytes.Buffer
			if err := run(t.Context(), []string{"-candidate"}, strings.NewReader(data), &output); err == nil || output.Len() != 0 {
				t.Fatal("invalid candidate produced output", err)
			}
		})
	}
	for _, args := range [][]string{{"-unknown"}, {"-intent", "-candidate"}, {"-candidate", "extra"}, {"-base", "extra"}} {
		var output bytes.Buffer
		if !errors.Is(run(t.Context(), args, strings.NewReader("{}"), &output), errUsage) || output.Len() != 0 {
			t.Fatal("unexpected argument admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, invalid := range []context.Context{nil, ctx} {
		var output bytes.Buffer
		if err := run(invalid, []string{"-candidate"}, strings.NewReader("{}"), &output); err == nil || output.Len() != 0 {
			t.Fatal("invalid context admitted")
		}
	}
}

func TestSourceReviewBaseRunsHeldCorrespondence(t *testing.T) {
	f := writeInheritedFixture(t)
	request := phase6rolecandidate.InheritedBaseInput{
		BaseManifestPath: f.baseManifestPath, BaseConfigPath: f.baseConfigPath,
		BaseManifestDigest: f.baseManifestDigest, BaseConfigDigest: f.baseConfigDigest,
		CandidateArchivePath: f.candidatePath, CandidateKind: "oci_manifest",
		CandidateDigest: f.candidateManifestDigest, CandidateConfigDigest: f.candidateConfigDigest,
		Platform: "linux/amd64",
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := run(t.Context(), []string{"-base"}, bytes.NewReader(raw), &output); err != nil {
		t.Fatalf("base mode: %v", err)
	}
	var result phase6rolecandidate.InheritedBaseCorrespondence
	if json.Unmarshal(output.Bytes(), &result) != nil {
		t.Fatal("invalid output")
	}
	if result.Admission != "held-not-a-permit" || result.Classification != "inherited-base-byte-correspondence-only" ||
		result.BaseManifestDigest != f.baseManifestDigest || result.BaseConfigDigest != f.baseConfigDigest ||
		result.CandidateDigest != f.candidateManifestDigest || result.CandidateConfigDigest != f.candidateConfigDigest ||
		result.BaseLayers != 1 || result.CandidateLayers != 2 || result.ArchiveSize < 1 ||
		result.CorrespondenceDigest == "" || result.Platform != "linux/amd64" {
		t.Fatalf("unexpected correspondence: %#v", result)
	}
}

func TestSourceReviewBaseRejectsInvalidInput(t *testing.T) {
	valid := map[string]any{
		"base_manifest": "/private/base-manifest.json", "base_config": "/private/base-config.json",
		"base_manifest_digest": "sha256:" + strings.Repeat("1", 64), "base_config_digest": "sha256:" + strings.Repeat("2", 64),
		"candidate_archive": "/private/candidate.tar", "candidate_kind": "oci_manifest",
		"candidate_digest": "sha256:" + strings.Repeat("3", 64), "candidate_config_digest": "sha256:" + strings.Repeat("4", 64),
		"platform": "linux/amd64",
	}
	for name, mutate := range map[string]func(map[string]any){
		"relative base":   func(v map[string]any) { v["base_manifest"] = "relative" },
		"missing archive": func(v map[string]any) { v["candidate_archive"] = "" },
		"wrong kind":      func(v map[string]any) { v["candidate_kind"] = "oci_unknown" },
		"wrong platform":  func(v map[string]any) { v["platform"] = "linux/386" },
		"unknown field":   func(v map[string]any) { v["base_manifest_digest_override"] = "sha256:override" },
		"digest alias": func(v map[string]any) {
			v["BaseManifestDigest"] = v["base_manifest_digest"]
			delete(v, "base_manifest_digest")
		},
	} {
		t.Run(name, func(t *testing.T) {
			value := map[string]any{}
			for key, item := range valid {
				value[key] = item
			}
			mutate(value)
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			if err := run(t.Context(), []string{"-base"}, bytes.NewReader(raw), &output); err == nil || output.Len() != 0 {
				t.Fatal("invalid base input produced output", err)
			}
		})
	}
	var output bytes.Buffer
	if err := run(t.Context(), []string{"-base"}, strings.NewReader("{}"), &output); err == nil || output.Len() != 0 {
		t.Fatal("empty base input produced output", err)
	}
}

func TestSourceReviewCandidateCanonicalBaseRejections(t *testing.T) {
	for name, paths := range map[string][2]string{
		"missing manifest":   {"", "/private/config"},
		"missing config":     {"/private/manifest", ""},
		"relative base":      {"manifest", "/private/config"},
		"base inside source": {"/source/manifest", "/private/config"},
	} {
		t.Run(name, func(t *testing.T) {
			request := phase6rolecandidate.ControlCandidateInput{SourceRoot: "/source", Profile: "/private/profile", PublicKey: "/private/key", Archive: "/private/archive", BaseManifest: paths[0], BaseConfig: paths[1]}
			raw, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			err = run(t.Context(), []string{"-candidate"}, bytes.NewReader(raw), &output)
			if err == nil || err.Error() != "held source candidate unavailable" || output.Len() != 0 {
				t.Fatal("canonical input did not reach the candidate's base-path refusal", err)
			}
		})
	}
	request := phase6rolecandidate.ControlCandidateInput{SourceRoot: "/source", Profile: "/private/profile", PublicKey: "/private/key", Archive: "/private/archive", BaseManifest: "/private/manifest", BaseConfig: "/private/config"}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"pin override": strings.TrimSuffix(string(raw), "}") + `,"base_manifest_digest":"sha256:override"}`,
		"path alias":   strings.Replace(string(raw), `"base_manifest":`, `"Base_manifest":`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			var output bytes.Buffer
			err := run(t.Context(), []string{"-candidate"}, strings.NewReader(data), &output)
			if err == nil || err.Error() != "invalid held source candidate input" || output.Len() != 0 {
				t.Fatal("forbidden pin/alias passed the canonical decoder", err)
			}
		})
	}
}

type inheritedFixture struct {
	baseManifestPath, baseConfigPath               string
	candidatePath                                  string
	baseManifestDigest, baseConfigDigest           string
	candidateManifestDigest, candidateConfigDigest string
}

func writeInheritedFixture(t *testing.T) inheritedFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	encode := func(value any) []byte {
		document, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	layer := func(value string) ([]byte, string, string) {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write([]byte(value)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return compressed.Bytes(), digestBytes(compressed.Bytes()), digestBytes([]byte(value))
	}
	baseLayer, baseLayerDigest, baseDiffID := layer("base layer")
	nextLayer, nextLayerDigest, nextDiffID := layer("candidate layer")
	config := func(diffIDs ...string) []byte {
		return encode(map[string]any{"os": "linux", "architecture": "amd64",
			"rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs}})
	}
	manifest := func(config []byte, layers ...struct {
		digest string
		size   int
	}) []byte {
		descriptors := make([]any, 0, len(layers))
		for _, item := range layers {
			descriptors = append(descriptors, map[string]any{
				"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
				"digest":    item.digest, "size": item.size})
		}
		return encode(map[string]any{
			"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
			"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json",
				"digest": digestBytes(config), "size": len(config)},
			"layers": descriptors,
		})
	}
	baseConfig := config(baseDiffID)
	baseManifest := manifest(baseConfig, struct {
		digest string
		size   int
	}{baseLayerDigest, len(baseLayer)})
	candidateConfig := config(baseDiffID, nextDiffID)
	candidateManifest := manifest(candidateConfig,
		struct {
			digest string
			size   int
		}{baseLayerDigest, len(baseLayer)},
		struct {
			digest string
			size   int
		}{nextLayerDigest, len(nextLayer)})
	wrapper := encode(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    digestBytes(candidateManifest), "size": len(candidateManifest),
			"platform": map[string]any{"os": "linux", "architecture": "amd64"}}},
	})
	baseManifestPath := filepath.Join(root, "base_manifest.json")
	baseConfigPath := filepath.Join(root, "base_config.json")
	if err := os.WriteFile(baseManifestPath, baseManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseConfigPath, baseConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	blobs := map[string][]byte{
		"blobs/sha256/" + baseLayerDigest[len("sha256:"):]:                baseLayer,
		"blobs/sha256/" + nextLayerDigest[len("sha256:"):]:                nextLayer,
		"blobs/sha256/" + digestBytes(candidateConfig)[len("sha256:"):]:   candidateConfig,
		"blobs/sha256/" + digestBytes(candidateManifest)[len("sha256:"):]: candidateManifest,
		"blobs/sha256/" + digestBytes(wrapper)[len("sha256:"):]:           wrapper,
	}
	var archive bytes.Buffer
	tarWriter := tar.NewWriter(&archive)
	write := func(name string, data []byte) {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	write("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	write("index.json", wrapper)
	for name, data := range blobs {
		write(name, data)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	candidatePath := filepath.Join(root, "candidate.tar")
	if err := os.WriteFile(candidatePath, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return inheritedFixture{
		baseManifestPath: baseManifestPath, baseConfigPath: baseConfigPath, candidatePath: candidatePath,
		baseManifestDigest: digestBytes(baseManifest), baseConfigDigest: digestBytes(baseConfig),
		candidateManifestDigest: digestBytes(candidateManifest), candidateConfigDigest: digestBytes(candidateConfig),
	}
}

func digestBytes(data []byte) string {
	hash := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(hash[:])
}
