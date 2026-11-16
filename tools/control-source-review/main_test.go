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
	for _, args := range [][]string{{"-unknown"}, {"-intent", "-candidate"}, {"-candidate", "extra"}} {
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
