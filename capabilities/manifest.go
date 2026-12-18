// Package capabilities defines the open, self-contained Capability Plugin
// Standard (apiVersion: sandbox.capability/v1, kind: Capability).
//
// It is intentionally a zero-internal-import leaf package: it depends only on
// the Go standard library and go.yaml.in/yaml/v3 so built-in profiles,
// configuration loaders, the composable compiler, and CLI validation tooling
// all share one canonical schema without import cycles or Provider/Product
// contract coupling.
package capabilities

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	APIVersion = "sandbox.capability/v1"
	Kind       = "Capability"

	ManifestFilename = "capability.yaml"

	MaxManifestBytes     = 256 << 10 // 256 KiB
	MaxPluginCount       = 128
	MaxDescriptionBytes  = 512
	MaxMaintainerBytes   = 128
	MaxTags              = 16
	MaxTagLen            = 32
	MaxCommandArgs       = 128
	MaxCommandArgBytes   = 4096
	MaxEnvEntries        = 64
	MaxEnvValueBytes     = 2048
	MaxTmpfsMounts       = 16
	MaxTmpfsPathBytes    = 128
	MaxTmpfsOptsBytes    = 256
	MaxProvides          = 32
	MaxAllowMethods      = 16
	MaxDenyPathPrefixes  = 64
	MaxDenyPathPrefixLen = 256
	MaxTTLSeconds        = 86400 * 365
)

var (
	ErrInvalidManifest = errors.New("invalid capability manifest")
	ErrInvalidCatalog  = errors.New("invalid capability catalog")

	capabilityIDPattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`)
	semverPattern       = regexp.MustCompile(`^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	tagPattern          = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	envKeyPattern       = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	tmpfsSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	numericUserPattern  = regexp.MustCompile(`^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$`)
)

// SourceKind is an abstract, host-path-free classification of where a
// capability definition originated.
type SourceKind string

const (
	SourceBuiltin SourceKind = "builtin"
	SourcePlugin  SourceKind = "plugin"
	SourceBlock   SourceKind = "block"
	SourceConfig  SourceKind = "config"
)

// Category classifies a capability for Agent / MCP discovery.
type Category string

const (
	CategoryBase      Category = "base"
	CategoryToolchain Category = "toolchain"
	CategoryIDE       Category = "ide"
	CategoryBrowser   Category = "browser"
	CategoryDesktop   Category = "desktop"
	CategoryNotebook  Category = "notebook"
	CategoryWeb       Category = "web"
	CategoryCustom    Category = "custom"
)

// ValidCategories enumerates the closed set of recognized capability categories.
func ValidCategory(c Category) bool {
	switch c {
	case "", CategoryBase, CategoryToolchain, CategoryIDE, CategoryBrowser, CategoryDesktop, CategoryNotebook, CategoryWeb, CategoryCustom:
		return true
	default:
		return false
	}
}

// IsValidCapabilityID checks whether id is a lowercase DNS-label-safe short
// capability identifier (1-32 chars: a-z, 0-9, '-', starting with a-z and not
// ending with '-').
func IsValidCapabilityID(id string) bool {
	return capabilityIDPattern.MatchString(id)
}

// IsValidAdapter checks whether adapter is one of the audited runtime adapter kinds.
func IsValidAdapter(adapter string) bool {
	switch adapter {
	case "exec", "web-vscode", "web-jupyter", "web-http", "cdp", "desktop":
		return true
	default:
		return false
	}
}

var blockedExactEnvKeys = map[string]struct{}{
	"BASH_ENV":      {},
	"ENV":           {},
	"IFS":           {},
	"GCONV_PATH":    {},
	"NLSPATH":       {},
	"LOCPATH":       {},
	"HOSTALIASES":   {},
	"PATH":          {},
	"HOME":          {},
	"USER":          {},
	"LOGNAME":       {},
	"SHELL":         {},
	"PYTHONSTARTUP": {},
	"NODE_OPTIONS":  {},
	"PERL5OPT":      {},
	"RUBYOPT":       {},
	"ZDOTDIR":       {},
}

// ValidateEnvMap validates a static capability environment map against key
// syntax, size bounds, control characters, and reserved/dangerous key blocks.
func ValidateEnvMap(env map[string]string) error {
	if len(env) > MaxEnvEntries {
		return fmt.Errorf("%w: env entry count (%d) exceeds limit %d", ErrInvalidManifest, len(env), MaxEnvEntries)
	}
	for k, v := range env {
		if err := ValidateEnvEntry(k, v); err != nil {
			return err
		}
	}
	return nil
}

// ValidateEnvEntry validates one static capability environment key/value pair.
func ValidateEnvEntry(k, v string) error {
	if !envKeyPattern.MatchString(k) {
		return fmt.Errorf("%w: env key %q must match ^[A-Z][A-Z0-9_]{0,63}$", ErrInvalidManifest, k)
	}
	if strings.HasPrefix(k, "SANDBOX_") || strings.HasPrefix(k, "LD_") || strings.HasPrefix(k, "DYLD_") {
		return fmt.Errorf("%w: env key %q uses a reserved/forbidden prefix", ErrInvalidManifest, k)
	}
	if _, blocked := blockedExactEnvKeys[k]; blocked {
		return fmt.Errorf("%w: env key %q is forbidden in capability manifests", ErrInvalidManifest, k)
	}
	if !utf8.ValidString(v) || len(v) > MaxEnvValueBytes || strings.ContainsAny(v, "\x00\r\n") {
		return fmt.Errorf("%w: env value for %q is invalid or exceeds %d bytes", ErrInvalidManifest, k, MaxEnvValueBytes)
	}
	return nil
}

// IsSafeTmpfsPath validates whether mountPath is a canonical, ASCII-safe tmpfs
// mount target permitted by the Capability Plugin Standard.
//
// Allowed targets:
//   - Any path in fixedAllowed (the audited fixed roots)
//   - Single-level dot-directories directly under /home/sandbox (e.g. /home/sandbox/.pub-cache,
//     /home/sandbox/.gradle, /home/sandbox/.cargo)
//   - Subpaths 1 or 2 clean ASCII segments under /home/sandbox/.cache (e.g.
//     /home/sandbox/.cache/pub-cache or /home/sandbox/.cache/go/build)
//
// Disallowed: /home/sandbox itself, trailing slashes, non-ASCII, traversal
// segments, or any path outside those strict roots.
func IsSafeTmpfsPath(mountPath string, fixedAllowed map[string]struct{}) bool {
	if mountPath == "" || len(mountPath) > MaxTmpfsPathBytes {
		return false
	}
	for i := 0; i < len(mountPath); i++ {
		c := mountPath[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	if !strings.HasPrefix(mountPath, "/") || strings.HasSuffix(mountPath, "/") {
		return false
	}
	if pathpkg.Clean(mountPath) != mountPath {
		return false
	}
	if _, ok := fixedAllowed[mountPath]; ok {
		return true
	}

	const cachePrefix = "/home/sandbox/.cache/"
	if strings.HasPrefix(mountPath, cachePrefix) {
		rest := strings.TrimPrefix(mountPath, cachePrefix)
		segs := strings.Split(rest, "/")
		if len(segs) < 1 || len(segs) > 2 {
			return false
		}
		for _, seg := range segs {
			if seg == "." || seg == ".." || !tmpfsSegmentPattern.MatchString(seg) {
				return false
			}
		}
		return true
	}

	const homeDotPrefix = "/home/sandbox/."
	if strings.HasPrefix(mountPath, homeDotPrefix) {
		rest := strings.TrimPrefix(mountPath, homeDotPrefix)
		if rest == "" || strings.Contains(rest, "/") {
			return false
		}
		return tmpfsSegmentPattern.MatchString(rest)
	}

	return false
}

// CheckTmpfsOverlaps returns an error if any two canonical tmpfs mount paths
// overlap in a parent/child relationship (e.g. /home/sandbox/.cache and
// /home/sandbox/.cache/pip).
func CheckTmpfsOverlaps(paths []string) error {
	if len(paths) < 2 {
		return nil
	}
	sorted := append([]string(nil), paths...)
	slices.Sort(sorted)
	for i := 0; i < len(sorted); i++ {
		parent := sorted[i]
		prefix := parent + "/"
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j] == parent || strings.HasPrefix(sorted[j], prefix) {
				return fmt.Errorf("%w: overlapping tmpfs mount paths %q and %q", ErrInvalidManifest, parent, sorted[j])
			}
		}
	}
	return nil
}

// Manifest is the canonical, self-contained Capability Plugin Standard v1
// document (apiVersion: sandbox.capability/v1, kind: Capability).
type Manifest struct {
	APIVersion string   `json:"apiVersion" yaml:"apiVersion"`
	Kind       string   `json:"kind" yaml:"kind"`
	Metadata   Metadata `json:"metadata" yaml:"metadata"`
	Spec       Spec     `json:"spec" yaml:"spec"`
}

// Metadata identifies a capability plugin and exposes discovery attributes.
type Metadata struct {
	ID          string   `json:"id" yaml:"id"`
	Version     string   `json:"version" yaml:"version"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Category    Category `json:"category,omitempty" yaml:"category,omitempty"`
	Tags        []string `json:"tags,omitempty" yaml:"tags,omitempty"`
	Maintainer  string   `json:"maintainer,omitempty" yaml:"maintainer,omitempty"`
}

// Spec declares how the capability runs, mounts the shared workspace,
// authenticates/fences browser access, and manages its lifecycle.
type Spec struct {
	Adapter        string         `json:"adapter" yaml:"adapter"`
	DefaultEnabled bool           `json:"default_enabled,omitempty" yaml:"default_enabled,omitempty"`
	Provides       []string       `json:"provides,omitempty" yaml:"provides,omitempty"`
	Runtime        RuntimeSpec    `json:"runtime" yaml:"runtime"`
	Resources      ResourcesSpec  `json:"resources,omitempty" yaml:"resources,omitempty"`
	Workspace      WorkspaceSpec  `json:"workspace,omitempty" yaml:"workspace,omitempty"`
	Access         *AccessSpec    `json:"access,omitempty" yaml:"access,omitempty"`
	Lifecycle      *LifecycleSpec `json:"lifecycle,omitempty" yaml:"lifecycle,omitempty"`
}

// RuntimeSpec declares the container execution template for a capability.
type RuntimeSpec struct {
	Image            string            `json:"image" yaml:"image"`
	Command          []string          `json:"command" yaml:"command"`
	WorkingDirectory string            `json:"working_directory,omitempty" yaml:"working_directory,omitempty"`
	User             string            `json:"user,omitempty" yaml:"user,omitempty"`
	Env              map[string]string `json:"env,omitempty" yaml:"env,omitempty"`
	Tmpfs            map[string]string `json:"tmpfs,omitempty" yaml:"tmpfs,omitempty"`
}

// ResourcesSpec declares per-slot compute and process ceilings requested by the plugin.
type ResourcesSpec struct {
	MemoryBytes int64 `json:"memory_bytes,omitempty" yaml:"memory_bytes,omitempty"`
	NanoCPUs    int64 `json:"nano_cpus,omitempty" yaml:"nano_cpus,omitempty"`
	PidsLimit   int64 `json:"pids_limit,omitempty" yaml:"pids_limit,omitempty"`
}

// WorkspaceSpec declares how the shared workspace (/mnt/user-data) is mounted.
type WorkspaceSpec struct {
	MountMode string `json:"mount_mode,omitempty" yaml:"mount_mode,omitempty"`
}

// AccessSpec declares supported view/control modes and read-only view fencing rules.
type AccessSpec struct {
	SupportedModes []string        `json:"supported_modes,omitempty" yaml:"supported_modes,omitempty"`
	DefaultMode    string          `json:"default_mode,omitempty" yaml:"default_mode,omitempty"`
	ViewPolicy     *ViewPolicySpec `json:"view_policy,omitempty" yaml:"view_policy,omitempty"`
}

// ViewPolicySpec declares protocol-level and mount-level read-only rules for view mode.
type ViewPolicySpec struct {
	AllowMethods         []string `json:"allow_methods,omitempty" yaml:"allow_methods,omitempty"`
	AllowWebSocket       *bool    `json:"allow_websocket,omitempty" yaml:"allow_websocket,omitempty"`
	DenyPathPrefixes     []string `json:"deny_path_prefixes,omitempty" yaml:"deny_path_prefixes,omitempty"`
	RequireReadOnlyMount *bool    `json:"require_readonly_mount,omitempty" yaml:"require_readonly_mount,omitempty"`
	InjectReadOnlyBanner *bool    `json:"inject_readonly_banner,omitempty" yaml:"inject_readonly_banner,omitempty"`
}

// LifecycleSpec declares optional warm pool and TTL defaults.
type LifecycleSpec struct {
	WarmMinReady         int `json:"warm_min_ready,omitempty" yaml:"warm_min_ready,omitempty"`
	WarmMaxIdle          int `json:"warm_max_idle,omitempty" yaml:"warm_max_idle,omitempty"`
	WarmMaxAgeSeconds    int `json:"warm_max_age_seconds,omitempty" yaml:"warm_max_age_seconds,omitempty"`
	MaxLifetimeSeconds   int `json:"max_lifetime_seconds,omitempty" yaml:"max_lifetime_seconds,omitempty"`
	IdleDetachTTLSeconds int `json:"idle_detach_ttl_seconds,omitempty" yaml:"idle_detach_ttl_seconds,omitempty"`
}

// Clone returns a deep defensive copy of m.
func (m Manifest) Clone() Manifest {
	cp := m
	if m.Metadata.Tags != nil {
		cp.Metadata.Tags = append([]string(nil), m.Metadata.Tags...)
	}
	if m.Spec.Provides != nil {
		cp.Spec.Provides = append([]string(nil), m.Spec.Provides...)
	}
	if m.Spec.Runtime.Command != nil {
		cp.Spec.Runtime.Command = append([]string(nil), m.Spec.Runtime.Command...)
	}
	if m.Spec.Runtime.Env != nil {
		cp.Spec.Runtime.Env = make(map[string]string, len(m.Spec.Runtime.Env))
		for k, v := range m.Spec.Runtime.Env {
			cp.Spec.Runtime.Env[k] = v
		}
	}
	if m.Spec.Runtime.Tmpfs != nil {
		cp.Spec.Runtime.Tmpfs = make(map[string]string, len(m.Spec.Runtime.Tmpfs))
		for k, v := range m.Spec.Runtime.Tmpfs {
			cp.Spec.Runtime.Tmpfs[k] = v
		}
	}
	if m.Spec.Access != nil {
		ac := *m.Spec.Access
		if ac.SupportedModes != nil {
			ac.SupportedModes = append([]string(nil), ac.SupportedModes...)
		}
		if ac.ViewPolicy != nil {
			vp := *ac.ViewPolicy
			if vp.AllowMethods != nil {
				vp.AllowMethods = append([]string(nil), vp.AllowMethods...)
			}
			if vp.DenyPathPrefixes != nil {
				vp.DenyPathPrefixes = append([]string(nil), vp.DenyPathPrefixes...)
			}
			if vp.AllowWebSocket != nil {
				v := *vp.AllowWebSocket
				vp.AllowWebSocket = &v
			}
			if vp.RequireReadOnlyMount != nil {
				v := *vp.RequireReadOnlyMount
				vp.RequireReadOnlyMount = &v
			}
			if vp.InjectReadOnlyBanner != nil {
				v := *vp.InjectReadOnlyBanner
				vp.InjectReadOnlyBanner = &v
			}
			ac.ViewPolicy = &vp
		}
		cp.Spec.Access = &ac
	}
	if m.Spec.Lifecycle != nil {
		lc := *m.Spec.Lifecycle
		cp.Spec.Lifecycle = &lc
	}
	return cp
}

// Validate checks the structural schema, identifier patterns, and basic safety
// invariants of a Capability v1 manifest. Runtime policy ceilings (max memory,
// image digest pinning, unified workload user, composite graph) are enforced by
// the Capability Compiler.
func (m Manifest) Validate() error {
	if m.APIVersion != APIVersion {
		return fmt.Errorf("%w: apiVersion must be %q, got %q", ErrInvalidManifest, APIVersion, m.APIVersion)
	}
	if m.Kind != Kind {
		return fmt.Errorf("%w: kind must be %q, got %q", ErrInvalidManifest, Kind, m.Kind)
	}
	if !IsValidCapabilityID(m.Metadata.ID) {
		return fmt.Errorf("%w: metadata.id %q must match ^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$", ErrInvalidManifest, m.Metadata.ID)
	}
	if !semverPattern.MatchString(m.Metadata.Version) {
		return fmt.Errorf("%w: metadata.version %q must be semantic version (e.g. 1.0.0)", ErrInvalidManifest, m.Metadata.Version)
	}
	if m.Metadata.Description != "" && (!utf8.ValidString(m.Metadata.Description) || len(m.Metadata.Description) > MaxDescriptionBytes || strings.ContainsAny(m.Metadata.Description, "\x00\r\n")) {
		return fmt.Errorf("%w: metadata.description is invalid or exceeds %d bytes", ErrInvalidManifest, MaxDescriptionBytes)
	}
	if !ValidCategory(m.Metadata.Category) {
		return fmt.Errorf("%w: metadata.category %q is not a recognized category", ErrInvalidManifest, m.Metadata.Category)
	}
	if m.Metadata.Maintainer != "" && (!utf8.ValidString(m.Metadata.Maintainer) || len(m.Metadata.Maintainer) > MaxMaintainerBytes || strings.ContainsAny(m.Metadata.Maintainer, "\x00\r\n")) {
		return fmt.Errorf("%w: metadata.maintainer is invalid or exceeds %d bytes", ErrInvalidManifest, MaxMaintainerBytes)
	}
	if len(m.Metadata.Tags) > MaxTags {
		return fmt.Errorf("%w: metadata.tags count exceeds %d", ErrInvalidManifest, MaxTags)
	}
	seenTags := make(map[string]struct{}, len(m.Metadata.Tags))
	for i, tag := range m.Metadata.Tags {
		if len(tag) > MaxTagLen || !tagPattern.MatchString(tag) {
			return fmt.Errorf("%w: metadata.tags[%d] %q is invalid", ErrInvalidManifest, i, tag)
		}
		if _, dup := seenTags[tag]; dup {
			return fmt.Errorf("%w: duplicate tag %q", ErrInvalidManifest, tag)
		}
		seenTags[tag] = struct{}{}
	}

	if !IsValidAdapter(m.Spec.Adapter) {
		return fmt.Errorf("%w: spec.adapter %q is unsupported", ErrInvalidManifest, m.Spec.Adapter)
	}
	if len(m.Spec.Provides) > MaxProvides {
		return fmt.Errorf("%w: spec.provides count exceeds %d", ErrInvalidManifest, MaxProvides)
	}
	seenProvides := make(map[string]struct{}, len(m.Spec.Provides))
	for i, target := range m.Spec.Provides {
		if !IsValidCapabilityID(target) {
			return fmt.Errorf("%w: spec.provides[%d] %q is invalid", ErrInvalidManifest, i, target)
		}
		if target == m.Metadata.ID {
			return fmt.Errorf("%w: spec.provides must not self-reference %q", ErrInvalidManifest, target)
		}
		if _, dup := seenProvides[target]; dup {
			return fmt.Errorf("%w: duplicate spec.provides entry %q", ErrInvalidManifest, target)
		}
		seenProvides[target] = struct{}{}
	}

	if err := validateRuntimeSpec(m.Spec.Runtime); err != nil {
		return err
	}
	if err := validateResourcesSpec(m.Spec.Resources); err != nil {
		return err
	}
	if err := validateWorkspaceSpec(m.Spec.Workspace); err != nil {
		return err
	}
	if m.Spec.Access != nil {
		if err := validateAccessSpec(*m.Spec.Access); err != nil {
			return err
		}
	}
	if m.Spec.Lifecycle != nil {
		if err := validateLifecycleSpec(*m.Spec.Lifecycle); err != nil {
			return err
		}
	}
	return nil
}

func validateRuntimeSpec(rt RuntimeSpec) error {
	if rt.Image == "" || strings.TrimSpace(rt.Image) != rt.Image || !utf8.ValidString(rt.Image) || strings.ContainsAny(rt.Image, "\x00\r\n ") {
		return fmt.Errorf("%w: spec.runtime.image is required and must be a single clean image reference", ErrInvalidManifest)
	}
	if len(rt.Command) == 0 || len(rt.Command) > MaxCommandArgs {
		return fmt.Errorf("%w: spec.runtime.command must contain between 1 and %d arguments", ErrInvalidManifest, MaxCommandArgs)
	}
	for i, arg := range rt.Command {
		if arg == "" || !utf8.ValidString(arg) || strings.ContainsAny(arg, "\x00") || len(arg) > MaxCommandArgBytes {
			return fmt.Errorf("%w: spec.runtime.command[%d] is invalid", ErrInvalidManifest, i)
		}
	}
	if rt.WorkingDirectory != "" {
		if !utf8.ValidString(rt.WorkingDirectory) || strings.ContainsAny(rt.WorkingDirectory, "\x00\r\n") || pathpkg.Clean(rt.WorkingDirectory) != rt.WorkingDirectory || !strings.HasPrefix(rt.WorkingDirectory, "/") {
			return fmt.Errorf("%w: spec.runtime.working_directory must be a clean absolute path", ErrInvalidManifest)
		}
	}
	if rt.User != "" && !numericUserPattern.MatchString(rt.User) {
		return fmt.Errorf("%w: spec.runtime.user %q must be numeric non-root uid:gid", ErrInvalidManifest, rt.User)
	}
	if err := ValidateEnvMap(rt.Env); err != nil {
		return err
	}
	if len(rt.Tmpfs) > MaxTmpfsMounts {
		return fmt.Errorf("%w: spec.runtime.tmpfs mount count (%d) exceeds limit %d", ErrInvalidManifest, len(rt.Tmpfs), MaxTmpfsMounts)
	}
	paths := make([]string, 0, len(rt.Tmpfs))
	for p, opts := range rt.Tmpfs {
		if p == "" || len(p) > MaxTmpfsPathBytes || !strings.HasPrefix(p, "/") || pathpkg.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n ") {
			return fmt.Errorf("%w: spec.runtime.tmpfs path %q is invalid", ErrInvalidManifest, p)
		}
		if opts == "" || len(opts) > MaxTmpfsOptsBytes || !utf8.ValidString(opts) || strings.ContainsAny(opts, "\x00\r\n ") {
			return fmt.Errorf("%w: spec.runtime.tmpfs[%q] options are invalid", ErrInvalidManifest, p)
		}
		paths = append(paths, p)
	}
	return CheckTmpfsOverlaps(paths)
}

func validateResourcesSpec(res ResourcesSpec) error {
	if res.MemoryBytes < 0 {
		return fmt.Errorf("%w: spec.resources.memory_bytes must not be negative", ErrInvalidManifest)
	}
	if res.NanoCPUs < 0 {
		return fmt.Errorf("%w: spec.resources.nano_cpus must not be negative", ErrInvalidManifest)
	}
	if res.PidsLimit < 0 {
		return fmt.Errorf("%w: spec.resources.pids_limit must not be negative", ErrInvalidManifest)
	}
	return nil
}

func validateWorkspaceSpec(ws WorkspaceSpec) error {
	switch ws.MountMode {
	case "", "rw", "ro", "none":
		return nil
	default:
		return fmt.Errorf("%w: spec.workspace.mount_mode must be rw, ro, or none, got %q", ErrInvalidManifest, ws.MountMode)
	}
}

func validateAccessSpec(ac AccessSpec) error {
	if ac.SupportedModes != nil {
		if len(ac.SupportedModes) == 0 {
			return fmt.Errorf("%w: spec.access.supported_modes must not be empty when specified", ErrInvalidManifest)
		}
		seen := make(map[string]struct{}, len(ac.SupportedModes))
		for i, mode := range ac.SupportedModes {
			if mode != "view" && mode != "control" {
				return fmt.Errorf("%w: spec.access.supported_modes[%d] must be view or control, got %q", ErrInvalidManifest, i, mode)
			}
			if _, dup := seen[mode]; dup {
				return fmt.Errorf("%w: duplicate spec.access.supported_modes entry %q", ErrInvalidManifest, mode)
			}
			seen[mode] = struct{}{}
		}
	}
	if ac.DefaultMode != "" && ac.DefaultMode != "view" && ac.DefaultMode != "control" {
		return fmt.Errorf("%w: spec.access.default_mode must be view or control, got %q", ErrInvalidManifest, ac.DefaultMode)
	}
	if ac.ViewPolicy != nil {
		vp := ac.ViewPolicy
		if vp.AllowMethods != nil {
			if len(vp.AllowMethods) == 0 || len(vp.AllowMethods) > MaxAllowMethods {
				return fmt.Errorf("%w: spec.access.view_policy.allow_methods count out of bounds", ErrInvalidManifest)
			}
			for i, method := range vp.AllowMethods {
				switch strings.ToUpper(strings.TrimSpace(method)) {
				case "GET", "HEAD", "OPTIONS":
				default:
					return fmt.Errorf("%w: spec.access.view_policy.allow_methods[%d] forbids mutating HTTP method %q", ErrInvalidManifest, i, method)
				}
			}
		}
		if len(vp.DenyPathPrefixes) > MaxDenyPathPrefixes {
			return fmt.Errorf("%w: spec.access.view_policy.deny_path_prefixes exceeds %d entries", ErrInvalidManifest, MaxDenyPathPrefixes)
		}
		for i, p := range vp.DenyPathPrefixes {
			if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n\\") || len(p) > MaxDenyPathPrefixLen {
				return fmt.Errorf("%w: spec.access.view_policy.deny_path_prefixes[%d] %q is invalid", ErrInvalidManifest, i, p)
			}
		}
	}
	return nil
}

func validateLifecycleSpec(lc LifecycleSpec) error {
	if lc.WarmMinReady < 0 || lc.WarmMaxIdle < 0 {
		return fmt.Errorf("%w: spec.lifecycle warm counts must not be negative", ErrInvalidManifest)
	}
	if lc.WarmMaxAgeSeconds < 0 || lc.WarmMaxAgeSeconds > MaxTTLSeconds {
		return fmt.Errorf("%w: spec.lifecycle.warm_max_age_seconds out of bounds", ErrInvalidManifest)
	}
	if lc.MaxLifetimeSeconds < 0 || lc.MaxLifetimeSeconds > MaxTTLSeconds {
		return fmt.Errorf("%w: spec.lifecycle.max_lifetime_seconds out of bounds", ErrInvalidManifest)
	}
	if lc.IdleDetachTTLSeconds < 0 || lc.IdleDetachTTLSeconds > MaxTTLSeconds {
		return fmt.Errorf("%w: spec.lifecycle.idle_detach_ttl_seconds out of bounds", ErrInvalidManifest)
	}
	return nil
}

// Parse strictly decodes one YAML or JSON Capability v1 manifest.
// It rejects empty/oversized documents, multi-document streams, YAML anchors
// and aliases, duplicate mapping keys, and unknown fields.
func Parse(data []byte) (Manifest, error) {
	if len(data) == 0 {
		return Manifest{}, fmt.Errorf("%w: document is empty", ErrInvalidManifest)
	}
	if len(data) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: document exceeds %d bytes", ErrInvalidManifest, MaxManifestBytes)
	}
	if !utf8.Valid(data) {
		return Manifest{}, fmt.Errorf("%w: document must be valid UTF-8", ErrInvalidManifest)
	}

	// Pass 1: parse AST to reject duplicate keys, anchors/aliases, and extra documents.
	nodeDec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := nodeDec.Decode(&root); err != nil {
		return Manifest{}, fmt.Errorf("%w: decode document: %v", ErrInvalidManifest, err)
	}
	var extraNode yaml.Node
	if err := nodeDec.Decode(&extraNode); err == nil {
		return Manifest{}, fmt.Errorf("%w: document contains multiple YAML documents", ErrInvalidManifest)
	} else if !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("%w: decode trailing YAML document: %v", ErrInvalidManifest, err)
	}
	if err := validateYAMLNodeStrict(&root, 0); err != nil {
		return Manifest{}, err
	}

	// Pass 2: strict typed decode rejecting unknown fields.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var manifest Manifest
	if err := dec.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("%w: decode manifest: %v", ErrInvalidManifest, err)
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func validateYAMLNodeStrict(node *yaml.Node, depth int) error {
	if node == nil {
		return nil
	}
	if depth > 32 {
		return fmt.Errorf("%w: nesting depth exceeds limit", ErrInvalidManifest)
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode {
		return fmt.Errorf("%w: YAML anchors and aliases are forbidden", ErrInvalidManifest)
	}
	if tag := node.ShortTag(); tag == "!!merge" || tag == "!!binary" {
		return fmt.Errorf("%w: YAML tag %q is forbidden", ErrInvalidManifest, tag)
	}
	switch node.Kind {
	case yaml.MappingNode:
		if len(node.Content)%2 != 0 {
			return fmt.Errorf("%w: malformed YAML mapping", ErrInvalidManifest)
		}
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
			if kNode.Kind != yaml.ScalarNode || kNode.ShortTag() != "!!str" {
				return fmt.Errorf("%w: mapping keys must be plain strings", ErrInvalidManifest)
			}
			if _, dup := seen[kNode.Value]; dup {
				return fmt.Errorf("%w: duplicate key %q", ErrInvalidManifest, kNode.Value)
			}
			seen[kNode.Value] = struct{}{}
			if err := validateYAMLNodeStrict(kNode, depth+1); err != nil {
				return err
			}
			if err := validateYAMLNodeStrict(vNode, depth+1); err != nil {
				return err
			}
		}
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			if err := validateYAMLNodeStrict(child, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// Catalog is an immutable, deterministic collection of validated Capability v1 manifests.
type Catalog struct {
	manifests map[string]Manifest
	ids       []string
}

// NewCatalog validates and freezes manifests into a deterministic Catalog.
func NewCatalog(manifests []Manifest) (*Catalog, error) {
	if len(manifests) > MaxPluginCount {
		return nil, fmt.Errorf("%w: capability manifest count (%d) exceeds limit %d", ErrInvalidCatalog, len(manifests), MaxPluginCount)
	}
	cat := &Catalog{manifests: make(map[string]Manifest, len(manifests))}
	for i, m := range manifests {
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("%w: manifest %d: %v", ErrInvalidCatalog, i, err)
		}
		if _, dup := cat.manifests[m.Metadata.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate capability ID %q", ErrInvalidCatalog, m.Metadata.ID)
		}
		cat.manifests[m.Metadata.ID] = m.Clone()
		cat.ids = append(cat.ids, m.Metadata.ID)
	}
	slices.Sort(cat.ids)
	return cat, nil
}

// Get returns a defensive copy of the manifest with id.
func (c *Catalog) Get(id string) (Manifest, bool) {
	if c == nil {
		return Manifest{}, false
	}
	m, ok := c.manifests[id]
	if !ok {
		return Manifest{}, false
	}
	return m.Clone(), true
}

// List returns sorted defensive copies of all manifests in the catalog.
func (c *Catalog) List() []Manifest {
	if c == nil {
		return nil
	}
	out := make([]Manifest, 0, len(c.ids))
	for _, id := range c.ids {
		out = append(out, c.manifests[id].Clone())
	}
	return out
}

// LoadFile reads and parses a single regular manifest file, rejecting symlinks
// across every non-system path component as well as opening the file via
// os.OpenRoot (openat + O_NOFOLLOW) and fstat/SameFile verification.
func LoadFile(ctx context.Context, path string) (Manifest, error) {
	if ctx == nil {
		return Manifest{}, errors.New("capability manifest load context is required")
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: resolve manifest path: %v", ErrInvalidManifest, err)
	}
	if err := rejectSymlinkComponents(absPath); err != nil {
		return Manifest{}, err
	}
	parent := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	root, err := os.OpenRoot(parent)
	if err != nil {
		return Manifest{}, fmt.Errorf("open capability manifest parent: %w", err)
	}
	defer root.Close()
	return loadFromRoot(ctx, root, base)
}

// LoadDir loads Capability v1 manifests from one regular directory using
// os.OpenRoot (kernel-confined openat/O_NOFOLLOW). It supports both:
//   - flat regular files: <dir>/<name>.yaml | .yml | .json
//   - plugin subdirectories: <dir>/<plugin-id>/capability.yaml (with id match check)
//
// Symlinks in directory path components, top-level entries (including hidden
// entries), or inside plugin subdirectories are strictly rejected.
func LoadDir(ctx context.Context, directory string) (*Catalog, error) {
	if ctx == nil {
		return nil, errors.New("capability catalog load context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve plugins directory: %v", ErrInvalidCatalog, err)
	}
	if err := rejectSymlinkComponents(absDir); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCatalog, err)
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return nil, fmt.Errorf("open capability plugins directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: plugins path must be a real directory", ErrInvalidCatalog)
	}

	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, fmt.Errorf("open capability plugins root: %w", err)
	}
	defer root.Close()

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("read capability plugins directory: %w", err)
	}

	manifests := make([]Manifest, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: plugins directory contains symlink %q", ErrInvalidCatalog, name)
		}
		if strings.HasPrefix(name, ".") {
			continue
		}
		if len(manifests) >= MaxPluginCount {
			return nil, fmt.Errorf("%w: capability manifest count exceeds limit %d", ErrInvalidCatalog, MaxPluginCount)
		}
		if entry.IsDir() {
			if err := rejectSubdirSymlinks(root, name); err != nil {
				return nil, fmt.Errorf("%w: plugin directory %q: %v", ErrInvalidCatalog, name, err)
			}
			subManifest := pathpkg.Join(name, ManifestFilename)
			m, err := loadFromRoot(ctx, root, subManifest)
			if err != nil {
				return nil, fmt.Errorf("%w: plugin directory %q: %v", ErrInvalidCatalog, name, err)
			}
			if m.Metadata.ID != name {
				return nil, fmt.Errorf("%w: plugin directory %q does not match metadata.id %q", ErrInvalidCatalog, name, m.Metadata.ID)
			}
			manifests = append(manifests, m)
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			return nil, fmt.Errorf("%w: unsupported file %q in plugins directory", ErrInvalidCatalog, name)
		}
		m, err := loadFromRoot(ctx, root, name)
		if err != nil {
			return nil, fmt.Errorf("%w: plugin file %q: %v", ErrInvalidCatalog, name, err)
		}
		manifests = append(manifests, m)
	}
	return NewCatalog(manifests)
}

func rejectSubdirSymlinks(root *os.Root, dir string) error {
	return fs.WalkDir(root.FS(), dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: contains symlink %q", ErrInvalidManifest, p)
		}
		return nil
	})
}

func rejectSymlinkComponents(absPath string) error {
	clean := filepath.Clean(absPath)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	cur := vol
	if strings.HasPrefix(rest, string(filepath.Separator)) {
		cur += string(filepath.Separator)
		rest = strings.TrimPrefix(rest, string(filepath.Separator))
	}
	if rest == "" {
		return nil
	}
	segs := strings.Split(rest, string(filepath.Separator))
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Permit only canonical depth-1 OS root aliases (macOS /var -> private/var,
			// /tmp -> private/tmp) so temp dirs on macOS work while rejecting every
			// symlink anywhere else in the path.
			if i == 0 && (cur == "/var" || cur == "/tmp") {
				if target, err := os.Readlink(cur); err == nil && (target == "private/var" || target == "private/tmp") {
					continue
				}
			}
			return fmt.Errorf("%w: path component %q is a symlink", ErrInvalidManifest, seg)
		}
	}
	return nil
}

func loadFromRoot(ctx context.Context, root *os.Root, relPath string) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	info, err := root.Lstat(relPath)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: stat %q: %v", ErrInvalidManifest, relPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Manifest{}, fmt.Errorf("%w: %q is a symlink", ErrInvalidManifest, relPath)
	}
	if !info.Mode().IsRegular() {
		return Manifest{}, fmt.Errorf("%w: %q is not a regular file", ErrInvalidManifest, relPath)
	}
	if info.Size() > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: %q exceeds %d bytes", ErrInvalidManifest, relPath, MaxManifestBytes)
	}
	f, err := root.Open(relPath)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: open %q: %v", ErrInvalidManifest, relPath, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: fstat %q: %v", ErrInvalidManifest, relPath, err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(info, fi) || fi.Size() > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: %q changed or is not a bounded regular file", ErrInvalidManifest, relPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxManifestBytes+1))
	if err != nil {
		return Manifest{}, fmt.Errorf("read %q: %w", relPath, err)
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	return Parse(data)
}
