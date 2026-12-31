// Package profiles embeds the official built-in capability plugin manifests
// (profiles/*/capability.yaml) using the exact same sandbox.capability/v1
// schema as third-party developer plugins.
package profiles

import (
	"embed"
	"fmt"
	"io/fs"
	pathpkg "path"
	"slices"
	"sync"

	"github.com/shell-echo/sandbox/capabilities"
)

//go:embed */capability.yaml
var builtinCapabilityFS embed.FS

// ExpectedBuiltinIDs lists the canonical set of built-in reference capabilities
// shipped with the repository.
var ExpectedBuiltinIDs = []string{
	"browser",
	"coding",
	"coding-data",
	"coding-dev",
	"desktop",
	"full",
	"jupyter",
	"vscode",
}

var (
	builtinOnce    sync.Once
	builtinCatalog *capabilities.Catalog
	builtinErr     error
)

// BuiltinCatalog parses and returns the frozen, validated catalog of all
// embedded built-in capability manifests.
func BuiltinCatalog() (*capabilities.Catalog, error) {
	builtinOnce.Do(func() {
		builtinCatalog, builtinErr = loadBuiltinCatalog()
	})
	return builtinCatalog, builtinErr
}

// BuiltinManifests returns sorted defensive copies of every embedded built-in
// capability manifest.
func BuiltinManifests() ([]capabilities.Manifest, error) {
	cat, err := BuiltinCatalog()
	if err != nil {
		return nil, err
	}
	return cat.List(), nil
}

func loadBuiltinCatalog() (*capabilities.Catalog, error) {
	paths, err := fs.Glob(builtinCapabilityFS, "*/capability.yaml")
	if err != nil {
		return nil, fmt.Errorf("glob built-in capability manifests: %w", err)
	}
	slices.Sort(paths)

	manifests := make([]capabilities.Manifest, 0, len(paths))
	enabledCount := 0
	for _, p := range paths {
		raw, err := builtinCapabilityFS.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read built-in capability %q: %w", p, err)
		}
		m, err := capabilities.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("parse built-in capability %q: %w", p, err)
		}
		dir := pathpkg.Dir(p)
		if m.Metadata.ID != dir {
			return nil, fmt.Errorf("built-in capability %q metadata.id %q does not match directory %q", p, m.Metadata.ID, dir)
		}
		if m.Spec.DefaultEnabled {
			if m.Metadata.ID != "coding" {
				return nil, fmt.Errorf("built-in capability %q must not be default_enabled=true (only coding is enabled by default)", m.Metadata.ID)
			}
			enabledCount++
		}
		manifests = append(manifests, m)
	}
	if enabledCount != 1 {
		return nil, fmt.Errorf("built-in capability catalog must have exactly coding enabled by default, got %d", enabledCount)
	}
	cat, err := capabilities.NewCatalog(manifests)
	if err != nil {
		return nil, fmt.Errorf("build built-in capability catalog: %w", err)
	}
	for _, expected := range ExpectedBuiltinIDs {
		if _, ok := cat.Get(expected); !ok {
			return nil, fmt.Errorf("built-in capability catalog missing expected preset %q", expected)
		}
	}
	return cat, nil
}
