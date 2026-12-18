package capabilities

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validFlutterManifest = `apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: flutter
  version: 1.0.0
  description: "Flutter & Dart SDK build and test toolchain"
  category: toolchain
  tags:
    - flutter
    - dart
    - mobile
  maintainer: community
spec:
  adapter: exec
  default_enabled: false
  runtime:
    image: "ghcr.io/example/sandbox-flutter:3.29"
    command:
      - "/bin/sh"
      - "-c"
      - "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    working_directory: "/mnt/user-data"
    user: "1000:1000"
    env:
      PUB_CACHE: "/home/sandbox/.cache/pub-cache"
      GRADLE_USER_HOME: "/home/sandbox/.cache/gradle"
      FLUTTER_SUPPRESS_ANALYTICS: "true"
    tmpfs:
      "/tmp": "rw,nosuid,nodev,size=512m,mode=1777"
      "/home/sandbox/.cache": "rw,nosuid,nodev,size=1024m,mode=0700"
  resources:
    memory_bytes: 4294967296
    nano_cpus: 4000000000
    pids_limit: 1024
  workspace:
    mount_mode: rw
  access:
    supported_modes: [view, control]
    default_mode: control
  lifecycle:
    idle_detach_ttl_seconds: 600
`

func TestParseValidManifest(t *testing.T) {
	m, err := Parse([]byte(validFlutterManifest))
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if m.Metadata.ID != "flutter" || m.Metadata.Version != "1.0.0" || m.Metadata.Category != CategoryToolchain {
		t.Fatalf("unexpected metadata: %+v", m.Metadata)
	}
	if m.Spec.Runtime.Env["PUB_CACHE"] != "/home/sandbox/.cache/pub-cache" {
		t.Fatalf("unexpected env: %+v", m.Spec.Runtime.Env)
	}
	if m.Spec.Lifecycle == nil || m.Spec.Lifecycle.IdleDetachTTLSeconds != 600 {
		t.Fatalf("unexpected lifecycle: %+v", m.Spec.Lifecycle)
	}
	// SemVer 2.0.0 prerelease + build metadata must also be accepted.
	if _, err := Parse([]byte(strings.Replace(validFlutterManifest, "version: 1.0.0", "version: 1.2.3-rc.1+build.7", 1))); err != nil {
		t.Fatalf("expected valid SemVer 2.0.0 with build metadata to pass, got %v", err)
	}
}

func TestParseRejectsDuplicateKeysAliasesUnknownFieldsAndMultiDoc(t *testing.T) {
	cases := map[string]string{
		"empty":     "",
		"multi-doc": validFlutterManifest + "\n---\n" + validFlutterManifest,
		"unknown-field": strings.Replace(validFlutterManifest,
			"maintainer: community",
			"maintainer: community\n  unexpected_field: true", 1),
		"duplicate-key": strings.Replace(validFlutterManifest,
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"",
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"\n      PUB_CACHE: \"/tmp/evil\"", 1),
		"yaml-anchor": strings.Replace(validFlutterManifest,
			"category: toolchain",
			"category: &cat toolchain", 1),
		"yaml-merge-key": strings.Replace(validFlutterManifest,
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"",
			"<<: { PUB_CACHE: \"/tmp/evil\" }", 1),
		"yaml-binary-key": strings.Replace(validFlutterManifest,
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"",
			"!!binary \"UFVCX0NBQ0hF\": \"/tmp/evil\"", 1),
		"yaml-binary-value": strings.Replace(validFlutterManifest,
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"",
			"FLUTTER_SUPPRESS_ANALYTICS: !!binary \"dHJ1ZQ==\"", 1),
		"forbidden-env-sandbox": strings.Replace(validFlutterManifest,
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"",
			"SANDBOX_ACCESS_MODE: \"control\"", 1),
		"forbidden-env-ld": strings.Replace(validFlutterManifest,
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"",
			"LD_PRELOAD: \"/tmp/evil.so\"", 1),
		"forbidden-env-path": strings.Replace(validFlutterManifest,
			"FLUTTER_SUPPRESS_ANALYTICS: \"true\"",
			"PATH: \"/tmp/bin\"", 1),
		"overlapping-tmpfs": strings.Replace(validFlutterManifest,
			"\"/home/sandbox/.cache\": \"rw,nosuid,nodev,size=1024m,mode=0700\"",
			"\"/home/sandbox/.cache\": \"rw,nosuid,nodev,size=512m,mode=0700\"\n      \"/home/sandbox/.cache/pub\": \"rw,nosuid,nodev,size=128m,mode=0700\"", 1),
		"mutating-view-method": strings.Replace(validFlutterManifest,
			"default_mode: control",
			"default_mode: control\n    view_policy:\n      allow_methods: [GET, POST]", 1),
		"semver-leading-zero-major": strings.Replace(validFlutterManifest, "version: 1.0.0", "version: 01.0.0", 1),
		"semver-leading-zero-minor": strings.Replace(validFlutterManifest, "version: 1.0.0", "version: 1.02.0", 1),
		"semver-leading-zero-pre":   strings.Replace(validFlutterManifest, "version: 1.0.0", "version: 1.0.0-01", 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("Parse(%s) error = %v, want ErrInvalidManifest", name, err)
			}
		})
	}
}

func TestIsSafeTmpfsPathAndOverlaps(t *testing.T) {
	fixed := map[string]struct{}{
		"/tmp":                 {},
		"/home/sandbox/.cache": {},
	}
	allowed := []string{
		"/tmp",
		"/home/sandbox/.cache",
		"/home/sandbox/.pub-cache",
		"/home/sandbox/.gradle",
		"/home/sandbox/.cargo",
		"/home/sandbox/.cache/pub-cache",
		"/home/sandbox/.cache/go/build",
	}
	for _, p := range allowed {
		if !IsSafeTmpfsPath(p, fixed) {
			t.Fatalf("expected %q to be allowed", p)
		}
	}
	rejected := []string{
		"",
		"/",
		"/etc",
		"/home/sandbox",
		"/home/sandbox/",
		"/home/sandbox/work",
		"/home/sandbox/..",
		"/home/sandbox/.cache/",
		"/home/sandbox/.cache/a/b/c",
		"/home/sandbox/.pub-cache/sub",
		"/tmp/../etc",
		"/home/sandbox/.caf\u00e9",
	}
	for _, p := range rejected {
		if IsSafeTmpfsPath(p, fixed) {
			t.Fatalf("expected %q to be rejected", p)
		}
	}
	if err := CheckTmpfsOverlaps([]string{"/home/sandbox/.cache", "/home/sandbox/.cache/pub"}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("expected overlap error, got %v", err)
	}
	if err := CheckTmpfsOverlaps([]string{"/tmp", "/home/sandbox/.pub-cache", "/home/sandbox/.gradle"}); err != nil {
		t.Fatalf("unexpected overlap error: %v", err)
	}
}

func TestLoadDirSupportsFlatAndSubdirAndRejectsSymlinks(t *testing.T) {
	// Resolve TempDir (macOS /var -> /private/var symlink) so root path itself is real.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// 1. Subdirectory plugin: <dir>/flutter/capability.yaml
	flutterDir := filepath.Join(dir, "flutter")
	if err := os.Mkdir(flutterDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(flutterDir, ManifestFilename), []byte(validFlutterManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// 2. Flat YAML plugin: <dir>/rust.yaml
	rustYAML := strings.ReplaceAll(validFlutterManifest, "id: flutter", "id: rust")
	if err := os.WriteFile(filepath.Join(dir, "rust.yaml"), []byte(rustYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cat, err := LoadDir(context.Background(), dir)
	if err != nil {
		t.Fatalf("LoadDir() unexpected error: %v", err)
	}
	if got := len(cat.List()); got != 2 {
		t.Fatalf("catalog count = %d, want 2", got)
	}
	if _, ok := cat.Get("flutter"); !ok {
		t.Fatal("missing flutter manifest")
	}
	if _, ok := cat.Get("rust"); !ok {
		t.Fatal("missing rust manifest")
	}

	// 3. Symlink inside plugins_dir must be rejected.
	outside := filepath.Join(t.TempDir(), "escape.yaml")
	if err := os.WriteFile(outside, []byte(strings.ReplaceAll(validFlutterManifest, "id: flutter", "id: evil")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "evil.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(context.Background(), dir); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("expected symlink rejection ErrInvalidCatalog, got %v", err)
	}
}

func TestLoadDirRejectsMismatchedSubdirName(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wrongDir := filepath.Join(dir, "dart")
	if err := os.Mkdir(wrongDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wrongDir, ManifestFilename), []byte(validFlutterManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(context.Background(), dir); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("expected directory mismatch error, got %v", err)
	}
}

func TestLoadFileRejectsSymlinkParentAndLoadDirRejectsHiddenAndSubdirSymlinks(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realTarget := filepath.Join(base, "outside")
	if err := os.Mkdir(realTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	realManifest := filepath.Join(realTarget, ManifestFilename)
	if err := os.WriteFile(realManifest, []byte(validFlutterManifest), 0o600); err != nil {
		t.Fatal(err)
	}

	// P1: LoadFile must reject symlinked parent directory component.
	linkParent := filepath.Join(base, "linkdir")
	if err := os.Symlink(realTarget, linkParent); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(context.Background(), filepath.Join(linkParent, ManifestFilename)); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("expected LoadFile symlink parent rejection, got %v", err)
	}

	// P2: LoadDir must reject hidden symlinks (before skipping dot-entries).
	pluginsDir := filepath.Join(base, "plugins-hidden")
	if err := os.Mkdir(pluginsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realManifest, filepath.Join(pluginsDir, ".hidden-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(context.Background(), pluginsDir); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("expected LoadDir hidden symlink rejection, got %v", err)
	}

	// P2: LoadDir must reject extra symlinks inside a plugin subdirectory.
	pluginsSub := filepath.Join(base, "plugins-sub")
	flutterDir := filepath.Join(pluginsSub, "flutter")
	if err := os.MkdirAll(flutterDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(flutterDir, ManifestFilename), []byte(validFlutterManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realManifest, filepath.Join(flutterDir, "sneaky-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(context.Background(), pluginsSub); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("expected LoadDir subdirectory symlink rejection, got %v", err)
	}
}
