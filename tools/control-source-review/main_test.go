package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
)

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
