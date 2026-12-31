package composable

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"

	"github.com/shell-echo/sandbox/blocks"
	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/profiles"
)

// Well-known built-in preset identifiers. Orchestration logic must never switch
// on a closed list of these names; any valid declarative capability ID declared
// in configuration or loaded as a plugin compiles into the Registry identically.
const (
	PresetCoding    = "coding"
	PresetCodingDev = "coding-dev"
	PresetBrowser   = "browser"
	PresetDesktop   = "desktop"
	PresetFull      = "full"
	PresetVSCode    = "vscode"
	PresetJupyter   = "jupyter"
)

// AdapterKind identifies a reviewed protocol/runtime adapter. Adding a new
// ordinary command-based capability uses AdapterExec via configuration only;
// adding a new interactive browser protocol requires an audited adapter.
type AdapterKind string

const (
	AdapterExec       AdapterKind = "exec"
	AdapterWebVSCode  AdapterKind = "web-vscode"
	AdapterWebJupyter AdapterKind = "web-jupyter"
	AdapterWebHTTP    AdapterKind = "web-http"
	AdapterCDP        AdapterKind = "cdp"
	AdapterDesktop    AdapterKind = "desktop"
)

// IsValid reports whether a is a reviewed adapter kind.
func (a AdapterKind) IsValid() bool {
	switch a {
	case AdapterExec, AdapterWebVSCode, AdapterWebJupyter, AdapterWebHTTP, AdapterCDP, AdapterDesktop:
		return true
	default:
		return false
	}
}

// IsWeb reports whether the adapter serves a browser-facing HTTP/WebSocket UI
// behind the dedicated Composable Web Gateway.
func (a AdapterKind) IsWeb() bool {
	return a == AdapterWebVSCode || a == AdapterWebJupyter || a == AdapterWebHTTP
}

// AccessMode controls whether a composable slot or browser Grant permits
// read-only observation ("view") or full interactive control ("control").
type AccessMode string

const (
	AccessModeView    AccessMode = "view"
	AccessModeControl AccessMode = "control"
)

// IsValid reports whether m is a supported composable access mode.
func (m AccessMode) IsValid() bool {
	return m == AccessModeView || m == AccessModeControl
}

// ViewAccessPolicy defines declarative read-only enforcement rules applied
// automatically by the Composable Web Gateway and container runtime whenever
// a capability is accessed in AccessModeView.
type ViewAccessPolicy struct {
	AllowMethods         []string `json:"allow_methods,omitempty"`
	AllowWebSocket       bool     `json:"allow_websocket"`
	DenyPathPrefixes     []string `json:"deny_path_prefixes,omitempty"`
	RequireReadOnlyMount bool     `json:"require_readonly_mount"`
	InjectReadOnlyBanner bool     `json:"inject_readonly_banner"`
}

// Clone returns a deep defensive copy of p.
func (p ViewAccessPolicy) Clone() ViewAccessPolicy {
	cp := p
	cp.AllowMethods = append([]string(nil), p.AllowMethods...)
	cp.DenyPathPrefixes = append([]string(nil), p.DenyPathPrefixes...)
	return cp
}

// DefaultViewPolicyForAdapter returns the audited baseline read-only policy
// for adapterKind so every built-in and future Web extension automatically
// inherits fail-closed read-only rules.
func DefaultViewPolicyForAdapter(kind AdapterKind) ViewAccessPolicy {
	switch kind {
	case AdapterWebVSCode:
		// In view mode, profiles/vscode/image starts a dedicated zero-WS,
		// GET/HEAD-only VS Code-styled read-only code viewer on a read-only
		// /mnt/user-data mount (interactive code-server never starts in view mode).
		return ViewAccessPolicy{
			AllowMethods:         []string{"GET", "HEAD", "OPTIONS"},
			AllowWebSocket:       false,
			DenyPathPrefixes:     []string{"/proxy", "/absproxy"},
			RequireReadOnlyMount: true,
			InjectReadOnlyBanner: false,
		}
	case AdapterWebJupyter:
		// JupyterLab separates read routes (GET /lab, GET /api/contents) from
		// mutation/execution routes (PUT/POST/DELETE /api/contents, /api/kernels,
		// /api/sessions, /api/terminals), so the Gateway can enforce protocol-level
		// read-only even on an rw slot while also supporting ro slots.
		return ViewAccessPolicy{
			AllowMethods:         []string{"GET", "HEAD", "OPTIONS"},
			AllowWebSocket:       false,
			DenyPathPrefixes:     []string{"/api/kernels", "/api/sessions", "/api/terminals", "/terminals/"},
			RequireReadOnlyMount: false,
			InjectReadOnlyBanner: true,
		}
	case AdapterWebHTTP:
		// Generic declarative Web extensions fail closed in view mode: safe HTTP
		// methods only, no WebSocket upgrades, required read-only slot mount by
		// default, and a best-effort read-only banner.
		return ViewAccessPolicy{
			AllowMethods:         []string{"GET", "HEAD", "OPTIONS"},
			AllowWebSocket:       false,
			RequireReadOnlyMount: true,
			InjectReadOnlyBanner: true,
		}
	default:
		return ViewAccessPolicy{
			RequireReadOnlyMount: true,
		}
	}
}

// RequiresUDS reports whether the adapter requires a per-slot host Unix Domain
// Socket directory mount to cross NetworkMode=none.
func (a AdapterKind) RequiresUDS() bool {
	return a.IsWeb()
}

// MountMode controls how the shared Workspace is mounted into a capability slot.
type MountMode string

const (
	MountRW   MountMode = "rw"
	MountRO   MountMode = "ro"
	MountNone MountMode = "none"
)

// IsValid reports whether m is a supported workspace mount mode.
func (m MountMode) IsValid() bool {
	switch m {
	case MountRW, MountRO, MountNone:
		return true
	default:
		return false
	}
}

var (
	ErrInvalidRegistry      = errors.New("invalid capability registry configuration")
	ErrUnknownCapability    = errors.New("unknown capability")
	ErrCapabilityDisabled   = errors.New("capability is disabled")
	ErrAmbiguousProvider    = errors.New("ambiguous composite capability provider")
	ErrConfigConflict       = errors.New("conflicting capability and legacy warm pool configuration")
	ErrPolicyCeilingExceeds = errors.New("capability exceeds runtime policy ceiling")
)

// RuntimePolicy defines non-downgradeable security and resource ceilings enforced
// by the Capability Compiler across all presets, manifests, and TOML overrides.
type RuntimePolicy struct {
	DefaultWorkloadUser      string
	RequirePinnedImages      bool
	MaxContainerMemoryBytes  int64
	MaxContainerNanoCPUs     int64
	MaxContainerPidsLimit    int64
	MaxTotalSlots            int
	MaxTotalMemoryBytes      int64
	MaxWorkspaceSlots        int
	MaxWorkspaceMemoryBytes  int64
	MaxWarmIdlePerCapability int
	MinWarmMaxAge            time.Duration
	MaxWarmMaxAge            time.Duration
	MaxLifetimeCeiling       time.Duration
	MaxIdleDetachTTL         time.Duration
	MaxTmpfsMountBytes       int64
	AllowedTmpfsPaths        map[string]struct{}
}

// DefaultRuntimePolicy returns the hardened Phase 1 runtime policy ceilings.
func DefaultRuntimePolicy() RuntimePolicy {
	return RuntimePolicy{
		DefaultWorkloadUser:      "1000:1000",
		RequirePinnedImages:      false,
		MaxContainerMemoryBytes:  8 << 30,        // 8 GiB per slot
		MaxContainerNanoCPUs:     16_000_000_000, // 16 vCPU per slot
		MaxContainerPidsLimit:    4096,           // 4096 PIDs per slot
		MaxTotalSlots:            32,             // 32 total slots per controller
		MaxTotalMemoryBytes:      16 << 30,       // 16 GiB aggregate
		MaxWorkspaceSlots:        8,              // 8 slots per workspace
		MaxWorkspaceMemoryBytes:  8 << 30,        // 8 GiB per workspace
		MaxWarmIdlePerCapability: 64,             // warm standby cap
		MinWarmMaxAge:            30 * time.Second,
		MaxWarmMaxAge:            3600 * time.Second,
		MaxLifetimeCeiling:       24 * time.Hour,
		MaxIdleDetachTTL:         24 * time.Hour,
		MaxTmpfsMountBytes:       1 << 30, // 1 GiB per tmpfs mount
		AllowedTmpfsPaths: map[string]struct{}{
			"/tmp":                              {},
			"/var/tmp":                          {},
			"/run":                              {},
			instance.DefaultProjectedTargetPath: {},
			"/home/sandbox/.cache":              {},
			"/home/sandbox/.config":             {},
			"/home/sandbox/.local":              {},
			"/home/sandbox/.ipython":            {},
			"/home/sandbox/.jupyter":            {},
			"/home/sandbox/.vscode":             {},
			"/tmp/.X11-unix":                    {},
		},
	}
}

// AllowProjectedMountPath validates mountPath via instance.ValidateProjectedMountPath
// and adds it to p.AllowedTmpfsPaths so operator-configured custom projected
// mount targets (for example /mnt/assets or /mnt/plugins) compile cleanly.
func (p *RuntimePolicy) AllowProjectedMountPath(mountPath string) {
	if p == nil || strings.TrimSpace(mountPath) == "" {
		return
	}
	norm, err := instance.ValidateProjectedMountPath(mountPath)
	if err != nil || norm == "" {
		return
	}
	if p.AllowedTmpfsPaths == nil {
		p.AllowedTmpfsPaths = make(map[string]struct{})
	}
	p.AllowedTmpfsPaths[norm] = struct{}{}
}

// PolicyFromConfig constructs a RuntimePolicy anchored to validated ComposableConfig.
func PolicyFromConfig(cfg *config.ComposableConfig) RuntimePolicy {
	p := DefaultRuntimePolicy()
	if cfg == nil {
		return p
	}
	if cfg.DefaultWorkloadUser != "" {
		p.DefaultWorkloadUser = cfg.DefaultWorkloadUser
	}
	p.RequirePinnedImages = cfg.EffectiveRequirePinnedImages()
	if cfg.MaxTotalSlots > 0 {
		p.MaxTotalSlots = cfg.MaxTotalSlots
	}
	if cfg.MaxTotalMemoryBytes > 0 {
		p.MaxTotalMemoryBytes = cfg.MaxTotalMemoryBytes
	}
	if cfg.MaxWorkspaceSlots > 0 {
		p.MaxWorkspaceSlots = cfg.MaxWorkspaceSlots
	}
	if cfg.MaxWorkspaceMemoryBytes > 0 {
		p.MaxWorkspaceMemoryBytes = cfg.MaxWorkspaceMemoryBytes
	}
	return p
}

// Validate checks internal consistency of the RuntimePolicy itself.
func (p RuntimePolicy) Validate() error {
	if !isNumericNonRootUser(p.DefaultWorkloadUser) {
		return fmt.Errorf("%w: default_workload_user must be numeric non-root uid:gid, got %q", ErrInvalidRegistry, p.DefaultWorkloadUser)
	}
	if p.MaxContainerMemoryBytes <= 0 || p.MaxContainerNanoCPUs <= 0 || p.MaxContainerPidsLimit <= 0 {
		return fmt.Errorf("%w: container resource ceilings must be positive", ErrInvalidRegistry)
	}
	if p.MaxTotalSlots <= 0 || p.MaxWorkspaceSlots <= 0 || p.MaxWorkspaceSlots > p.MaxTotalSlots {
		return fmt.Errorf("%w: slot capacity ceilings are invalid", ErrInvalidRegistry)
	}
	if p.MaxTotalMemoryBytes <= 0 || p.MaxWorkspaceMemoryBytes <= 0 || p.MaxWorkspaceMemoryBytes > p.MaxTotalMemoryBytes {
		return fmt.Errorf("%w: aggregate memory ceilings are invalid", ErrInvalidRegistry)
	}
	if p.MaxWarmIdlePerCapability < 0 || p.MinWarmMaxAge <= 0 || p.MaxWarmMaxAge < p.MinWarmMaxAge {
		return fmt.Errorf("%w: warm pool ceilings are invalid", ErrInvalidRegistry)
	}
	if p.MaxLifetimeCeiling <= 0 || p.MaxIdleDetachTTL <= 0 || p.MaxTmpfsMountBytes <= 0 {
		return fmt.Errorf("%w: lifetime and tmpfs ceilings must be positive", ErrInvalidRegistry)
	}
	return nil
}

// Equal reports whether p and other represent the exact same normalized
// RuntimePolicy ceilings and security invariants.
func (p RuntimePolicy) Equal(other RuntimePolicy) bool {
	if p.DefaultWorkloadUser != other.DefaultWorkloadUser ||
		p.RequirePinnedImages != other.RequirePinnedImages ||
		p.MaxContainerMemoryBytes != other.MaxContainerMemoryBytes ||
		p.MaxContainerNanoCPUs != other.MaxContainerNanoCPUs ||
		p.MaxContainerPidsLimit != other.MaxContainerPidsLimit ||
		p.MaxTotalSlots != other.MaxTotalSlots ||
		p.MaxTotalMemoryBytes != other.MaxTotalMemoryBytes ||
		p.MaxWorkspaceSlots != other.MaxWorkspaceSlots ||
		p.MaxWorkspaceMemoryBytes != other.MaxWorkspaceMemoryBytes ||
		p.MaxWarmIdlePerCapability != other.MaxWarmIdlePerCapability ||
		p.MinWarmMaxAge != other.MinWarmMaxAge ||
		p.MaxWarmMaxAge != other.MaxWarmMaxAge ||
		p.MaxLifetimeCeiling != other.MaxLifetimeCeiling ||
		p.MaxIdleDetachTTL != other.MaxIdleDetachTTL ||
		p.MaxTmpfsMountBytes != other.MaxTmpfsMountBytes {
		return false
	}
	if len(p.AllowedTmpfsPaths) != len(other.AllowedTmpfsPaths) {
		return false
	}
	for k := range p.AllowedTmpfsPaths {
		if _, ok := other.AllowedTmpfsPaths[k]; !ok {
			return false
		}
	}
	return true
}

// CapabilitySpec is the compiled, validated, immutable execution specification
// for a single composable capability.
type CapabilitySpec struct {
	ID                   string                  `json:"id"`
	Version              string                  `json:"version,omitempty"`
	Category             capabilities.Category   `json:"category,omitempty"`
	Tags                 []string                `json:"tags,omitempty"`
	Source               capabilities.SourceKind `json:"source,omitempty"`
	Enabled              bool                    `json:"enabled"`
	Adapter              AdapterKind             `json:"adapter"`
	Description          string                  `json:"description,omitempty"`
	Image                string                  `json:"image"`
	Command              []string                `json:"command"`
	WorkingDirectory     string                  `json:"working_directory,omitempty"`
	User                 string                  `json:"user"`
	Env                  map[string]string       `json:"env,omitempty"`
	MemoryBytes          int64                   `json:"memory_bytes"`
	NanoCPUs             int64                   `json:"nano_cpus"`
	PidsLimit            int64                   `json:"pids_limit"`
	Tmpfs                map[string]string       `json:"tmpfs,omitempty"`
	WorkspaceMountMode   MountMode               `json:"workspace_mount_mode"`
	SupportedAccessModes []AccessMode            `json:"supported_access_modes,omitempty"`
	DefaultAccessMode    AccessMode              `json:"default_access_mode,omitempty"`
	ViewPolicy           ViewAccessPolicy        `json:"view_policy"`
	WarmMinReady         int                     `json:"warm_min_ready"`
	WarmMaxIdle          int                     `json:"warm_max_idle"`
	WarmMaxAge           time.Duration           `json:"warm_max_age"`
	MaxLifetime          time.Duration           `json:"max_lifetime"`
	IdleDetachTTL        time.Duration           `json:"idle_detach_ttl"`
	CompositeProvides    []string                `json:"composite_provides,omitempty"`
	RequiresUDS          bool                    `json:"requires_uds"`
	SpecDigest           string                  `json:"spec_digest"`
}

// Clone returns a deep defensive copy of s.
func (s CapabilitySpec) Clone() CapabilitySpec {
	cp := s
	if s.Tags != nil {
		cp.Tags = append([]string(nil), s.Tags...)
	}
	cp.Command = append([]string(nil), s.Command...)
	cp.CompositeProvides = append([]string(nil), s.CompositeProvides...)
	cp.SupportedAccessModes = append([]AccessMode(nil), s.SupportedAccessModes...)
	cp.ViewPolicy = s.ViewPolicy.Clone()
	if s.Env != nil {
		cp.Env = make(map[string]string, len(s.Env))
		for k, v := range s.Env {
			cp.Env[k] = v
		}
	}
	if s.Tmpfs != nil {
		cp.Tmpfs = make(map[string]string, len(s.Tmpfs))
		for k, v := range s.Tmpfs {
			cp.Tmpfs[k] = v
		}
	}
	return cp
}

// BuildContainerEnv returns the deterministic container environment slice for
// launching a slot in mode, combining validated static capability env vars with
// the authoritative runtime SANDBOX_ACCESS_MODE variable.
func (s CapabilitySpec) BuildContainerEnv(mode AccessMode) []string {
	if !mode.IsValid() {
		mode = s.DefaultAccessMode
	}
	if !mode.IsValid() {
		mode = AccessModeControl
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys)+1)
	for _, k := range keys {
		out = append(out, k+"="+s.Env[k])
	}
	out = append(out, "SANDBOX_ACCESS_MODE="+string(mode))
	return out
}

// SupportsAccessMode reports whether s permits mode.
func (s CapabilitySpec) SupportsAccessMode(mode AccessMode) bool {
	return slices.Contains(s.SupportedAccessModes, mode)
}

// CanWarmPool reports whether this capability is eligible for tenant-free
// pre-warmed standby allocation. Capabilities requiring a Workspace mount or
// per-slot UDS directory mount must always be allocated directly at creation.
func (s CapabilitySpec) CanWarmPool() bool {
	return s.Enabled && s.WarmMaxIdle > 0 && s.WorkspaceMountMode == MountNone && !s.RequiresUDS
}

// Provides reports whether this capability directly is targetID or is a composite
// that explicitly declares targetID.
func (s CapabilitySpec) Provides(targetID string) bool {
	if s.ID == targetID {
		return true
	}
	return slices.Contains(s.CompositeProvides, targetID)
}

// CompileInput bundles all declarative inputs fed into the Capability Compiler.
type CompileInput struct {
	Presets                map[string]CapabilitySpec
	ManifestViewPolicies   map[string]*capabilities.ViewPolicySpec
	Overrides              map[string]config.CapabilityConfig
	LegacyWarmPool         config.WarmPoolConfig
	LegacyWarmPoolExplicit map[string]bool
	Blocks                 *blocks.Registry
	Plugins                *capabilities.Catalog
	EnabledPlugins         []string
	Policy                 RuntimePolicy
}

// Registry is an immutable compiled capability catalog snapshot.
type Registry struct {
	policy RuntimePolicy
	specs  map[string]CapabilitySpec
	ids    []string
}

// ManifestToSpec converts a validated sandbox.capability/v1 Manifest into a
// pre-compiled CapabilitySpec. External plugins (source != SourceBuiltin)
// always start disabled regardless of manifest.Spec.DefaultEnabled.
func ManifestToSpec(m capabilities.Manifest, defaultUser string, source capabilities.SourceKind) CapabilitySpec {
	if defaultUser == "" {
		defaultUser = "1000:1000"
	}
	user := m.Spec.Runtime.User
	if user == "" {
		user = defaultUser
	}
	mem := m.Spec.Resources.MemoryBytes
	if mem == 0 {
		mem = 512 << 20
	}
	cpus := m.Spec.Resources.NanoCPUs
	if cpus == 0 {
		cpus = 1_000_000_000
	}
	pids := m.Spec.Resources.PidsLimit
	if pids == 0 {
		pids = 256
	}
	mountMode := MountMode(m.Spec.Workspace.MountMode)
	if mountMode == "" {
		mountMode = MountRW
	}
	tmpfs := map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"}
	if len(m.Spec.Runtime.Tmpfs) > 0 {
		tmpfs = make(map[string]string, len(m.Spec.Runtime.Tmpfs))
		for k, v := range m.Spec.Runtime.Tmpfs {
			tmpfs[k] = v
		}
	}
	var envCopy map[string]string
	if len(m.Spec.Runtime.Env) > 0 {
		envCopy = make(map[string]string, len(m.Spec.Runtime.Env))
		for k, v := range m.Spec.Runtime.Env {
			envCopy[k] = v
		}
	}
	adapter := AdapterKind(m.Spec.Adapter)
	enabled := false
	if source == capabilities.SourceBuiltin {
		enabled = m.Spec.DefaultEnabled
	}
	spec := CapabilitySpec{
		ID:                 m.Metadata.ID,
		Version:            m.Metadata.Version,
		Category:           m.Metadata.Category,
		Tags:               append([]string(nil), m.Metadata.Tags...),
		Source:             source,
		Enabled:            enabled,
		Adapter:            adapter,
		Description:        m.Metadata.Description,
		Image:              m.Spec.Runtime.Image,
		Command:            append([]string(nil), m.Spec.Runtime.Command...),
		WorkingDirectory:   m.Spec.Runtime.WorkingDirectory,
		User:               user,
		Env:                envCopy,
		MemoryBytes:        mem,
		NanoCPUs:           cpus,
		PidsLimit:          pids,
		Tmpfs:              tmpfs,
		WorkspaceMountMode: mountMode,
		CompositeProvides:  append([]string(nil), m.Spec.Provides...),
		RequiresUDS:        adapter.RequiresUDS(),
	}
	if m.Spec.Access != nil {
		if len(m.Spec.Access.SupportedModes) > 0 {
			spec.SupportedAccessModes = make([]AccessMode, 0, len(m.Spec.Access.SupportedModes))
			for _, mode := range m.Spec.Access.SupportedModes {
				spec.SupportedAccessModes = append(spec.SupportedAccessModes, AccessMode(mode))
			}
		}
		if m.Spec.Access.DefaultMode != "" {
			spec.DefaultAccessMode = AccessMode(m.Spec.Access.DefaultMode)
		}
	}
	if m.Spec.Lifecycle != nil {
		spec.WarmMinReady = m.Spec.Lifecycle.WarmMinReady
		spec.WarmMaxIdle = m.Spec.Lifecycle.WarmMaxIdle
		spec.WarmMaxAge = time.Duration(m.Spec.Lifecycle.WarmMaxAgeSeconds) * time.Second
		spec.MaxLifetime = time.Duration(m.Spec.Lifecycle.MaxLifetimeSeconds) * time.Second
		spec.IdleDetachTTL = time.Duration(m.Spec.Lifecycle.IdleDetachTTLSeconds) * time.Second
	}
	return spec
}

// DefaultPresets returns the built-in capability presets compiled directly from
// the embedded official reference manifests (profiles/*/capability.yaml).
// Notably, all optional capabilities are disabled by default with 0/0 warm
// pool counts so unused capabilities incur zero resident containers or pulls.
func DefaultPresets(defaultUser string) map[string]CapabilitySpec {
	manifests, err := profiles.BuiltinManifests()
	if err != nil {
		panic(fmt.Sprintf("invalid embedded built-in capability manifests: %v", err))
	}
	out := make(map[string]CapabilitySpec, len(manifests))
	for _, m := range manifests {
		out[m.Metadata.ID] = ManifestToSpec(m, defaultUser, capabilities.SourceBuiltin)
	}
	return out
}

// CompileManifestForValidation compiles and validates a single Capability v1
// manifest against policy as if enabled, so CLI tooling (sandbox capability
// validate) enforces the exact same compiler ceilings as sandbox serve.
func CompileManifestForValidation(m capabilities.Manifest, policy RuntimePolicy) (CapabilitySpec, error) {
	if err := m.Validate(); err != nil {
		return CapabilitySpec{}, fmt.Errorf("%w: %v", ErrInvalidRegistry, err)
	}
	if policy.DefaultWorkloadUser == "" && policy.MaxContainerMemoryBytes == 0 {
		policy = DefaultRuntimePolicy()
	}
	presets := DefaultPresets(policy.DefaultWorkloadUser)
	cat, err := capabilities.NewCatalog([]capabilities.Manifest{m})
	if err != nil {
		return CapabilitySpec{}, fmt.Errorf("%w: %v", ErrInvalidRegistry, err)
	}
	enabled := true
	disabled := false
	overrides := make(map[string]config.CapabilityConfig, len(presets)+1)
	// Disable unrelated built-in presets so options like RequirePinnedImages
	// evaluate strictly against the manifest under validation (not unpinned
	// built-in defaults such as alpine:3.24).
	for id := range presets {
		overrides[id] = config.CapabilityConfig{Enabled: &disabled}
	}
	overrides[m.Metadata.ID] = config.CapabilityConfig{Enabled: &enabled}
	// If validating a composite capability (e.g. full), also enable its declared
	// built-in targets so composite graph invariants pass honestly.
	for _, target := range m.Spec.Provides {
		if _, isBuiltin := presets[target]; isBuiltin {
			overrides[target] = config.CapabilityConfig{Enabled: &enabled}
		}
	}
	// Preserve any explicit spec.access.view_policy on built-in manifests too.
	var manifestVPs map[string]*capabilities.ViewPolicySpec
	if m.Spec.Access != nil && m.Spec.Access.ViewPolicy != nil {
		vpCopy := *m.Spec.Access.ViewPolicy
		manifestVPs = map[string]*capabilities.ViewPolicySpec{
			m.Metadata.ID: &vpCopy,
		}
	}
	// If validating a built-in ID directly, feed it as the preset override so it
	// does not trip the external-plugin built-in shadowing guard.
	var plugins *capabilities.Catalog
	if _, isBuiltin := presets[m.Metadata.ID]; isBuiltin {
		presets[m.Metadata.ID] = ManifestToSpec(m, policy.DefaultWorkloadUser, capabilities.SourceBuiltin)
	} else {
		plugins = cat
	}
	reg, err := Compile(CompileInput{
		Presets:              presets,
		ManifestViewPolicies: manifestVPs,
		Plugins:              plugins,
		Overrides:            overrides,
		Policy:               policy,
	})
	if err != nil {
		return CapabilitySpec{}, err
	}
	spec, err := reg.GetEnabled(m.Metadata.ID)
	if err != nil {
		return CapabilitySpec{}, err
	}
	return spec, nil
}

// Compile validates, merges, and compiles presets, validated external block
// manifests, TOML overrides, and legacy warm_pool compatibility settings into
// an immutable Registry. Compile performs zero Docker daemon or network calls.
func Compile(input CompileInput) (*Registry, error) {
	policy := input.Policy
	if policy.DefaultWorkloadUser == "" && policy.MaxContainerMemoryBytes == 0 {
		policy = DefaultRuntimePolicy()
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}

	if input.Blocks != nil {
		if err := input.Blocks.ValidateNoCapabilityConflicts(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidRegistry, err)
		}
	}

	// 1. Seed from built-in presets (or caller-provided presets in tests).
	specs := make(map[string]CapabilitySpec)
	builtinIDs := make(map[string]struct{})
	manifestViewPolicies := make(map[string]*capabilities.ViewPolicySpec)
	for id, vp := range input.ManifestViewPolicies {
		if vp != nil {
			manifestViewPolicies[id] = vp
		}
	}
	basePresets := input.Presets
	if basePresets == nil {
		basePresets = DefaultPresets(policy.DefaultWorkloadUser)
		if bCat, err := profiles.BuiltinCatalog(); err == nil && bCat != nil {
			for _, bm := range bCat.List() {
				if bm.Spec.Access != nil && bm.Spec.Access.ViewPolicy != nil {
					if _, explicit := manifestViewPolicies[bm.Metadata.ID]; !explicit {
						manifestViewPolicies[bm.Metadata.ID] = bm.Spec.Access.ViewPolicy
					}
				}
			}
		}
	}
	for id, spec := range basePresets {
		if !config.IsValidCapabilityID(id) || (spec.ID != "" && spec.ID != id) {
			return nil, fmt.Errorf("%w: invalid preset capability ID %q", ErrInvalidRegistry, id)
		}
		cp := spec.Clone()
		cp.ID = id
		if cp.Source == "" {
			cp.Source = capabilities.SourceBuiltin
		}
		specs[id] = cp
		builtinIDs[id] = struct{}{}
	}

	// 2. Import validated Block manifests as default-disabled templates.
	// Block manifests never auto-enable capabilities or override security policy.
	if input.Blocks != nil {
		for _, m := range input.Blocks.List() {
			if !config.IsValidCapabilityID(m.Metadata.Name) {
				// Blocks whose names exceed capability ID bounds can still be
				// referenced explicitly via [capabilities.<id>].block_ref.
				continue
			}
			if _, exists := specs[m.Metadata.Name]; exists {
				continue
			}
			specs[m.Metadata.Name] = CapabilitySpec{
				ID:                 m.Metadata.Name,
				Version:            m.Metadata.Version,
				Source:             capabilities.SourceBlock,
				Enabled:            false,
				Adapter:            AdapterExec,
				Description:        m.Metadata.Description,
				Image:              m.Runtime.Image,
				Command:            append([]string(nil), m.Runtime.Command...),
				WorkingDirectory:   m.Runtime.WorkingDirectory,
				User:               policy.DefaultWorkloadUser,
				MemoryBytes:        512 << 20,
				NanoCPUs:           1_000_000_000,
				PidsLimit:          256,
				Tmpfs:              map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"},
				WorkspaceMountMode: MountRW,
			}
		}
	}

	// 2b. Import external sandbox.capability/v1 plugin manifests as default-disabled.
	// External plugins cannot shadow built-in capability IDs and never auto-enable.
	if input.Plugins != nil {
		for _, pm := range input.Plugins.List() {
			if err := pm.Validate(); err != nil {
				return nil, fmt.Errorf("%w: plugin %q: %v", ErrInvalidRegistry, pm.Metadata.ID, err)
			}
			if _, isBuiltin := builtinIDs[pm.Metadata.ID]; isBuiltin {
				return nil, fmt.Errorf("%w: external plugin %q must not shadow built-in capability ID", ErrInvalidRegistry, pm.Metadata.ID)
			}
			specs[pm.Metadata.ID] = ManifestToSpec(pm, policy.DefaultWorkloadUser, capabilities.SourcePlugin)
			if pm.Spec.Access != nil && pm.Spec.Access.ViewPolicy != nil {
				manifestViewPolicies[pm.Metadata.ID] = pm.Spec.Access.ViewPolicy
			}
		}
	}

	// 2c. Apply explicit operator-approved enabled_plugins allowlist.
	for _, pluginID := range input.EnabledPlugins {
		if !config.IsValidCapabilityID(pluginID) {
			return nil, fmt.Errorf("%w: invalid enabled_plugins entry %q", ErrInvalidRegistry, pluginID)
		}
		spec, exists := specs[pluginID]
		if !exists {
			return nil, fmt.Errorf("%w: enabled_plugins references unknown capability %q", ErrUnknownCapability, pluginID)
		}
		spec.Enabled = true
		specs[pluginID] = spec
	}

	// 3. Apply explicit [capabilities.<id>] TOML overrides in deterministic order.
	overrideIDs := make([]string, 0, len(input.Overrides))
	for id := range input.Overrides {
		overrideIDs = append(overrideIDs, id)
	}
	slices.Sort(overrideIDs)

	for _, id := range overrideIDs {
		ov := input.Overrides[id]
		if err := ov.ValidateSyntax(id); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidRegistry, err)
		}
		spec, exists := specs[id]
		if !exists {
			spec = CapabilitySpec{
				ID:                 id,
				Source:             capabilities.SourceConfig,
				Enabled:            false,
				Adapter:            AdapterExec,
				User:               policy.DefaultWorkloadUser,
				MemoryBytes:        512 << 20,
				NanoCPUs:           1_000_000_000,
				PidsLimit:          256,
				Tmpfs:              map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"},
				WorkspaceMountMode: MountRW,
			}
		}
		if ov.BlockRef != "" {
			if input.Blocks == nil {
				return nil, fmt.Errorf("%w: capabilities.%s references block_ref %q but no blocks_dir is configured", ErrInvalidRegistry, id, ov.BlockRef)
			}
			manifest, ok := input.Blocks.Get(ov.BlockRef)
			if !ok {
				return nil, fmt.Errorf("%w: capabilities.%s references unknown block_ref %q", ErrInvalidRegistry, id, ov.BlockRef)
			}
			spec.Image = manifest.Runtime.Image
			if len(manifest.Runtime.Command) > 0 {
				spec.Command = append([]string(nil), manifest.Runtime.Command...)
			}
			if manifest.Runtime.WorkingDirectory != "" {
				spec.WorkingDirectory = manifest.Runtime.WorkingDirectory
			}
			if manifest.Metadata.Description != "" && spec.Description == "" {
				spec.Description = manifest.Metadata.Description
			}
		}
		if ov.Enabled != nil {
			spec.Enabled = *ov.Enabled
		}
		if ov.Adapter != "" {
			spec.Adapter = AdapterKind(ov.Adapter)
		}
		if ov.Description != "" {
			spec.Description = ov.Description
		}
		if ov.Image != "" {
			spec.Image = ov.Image
		}
		if ov.Command != nil {
			spec.Command = append([]string(nil), ov.Command...)
		}
		if ov.WorkingDirectory != "" {
			spec.WorkingDirectory = ov.WorkingDirectory
		}
		if ov.User != "" {
			spec.User = ov.User
		}
		if ov.Env != nil {
			spec.Env = make(map[string]string, len(ov.Env))
			for k, v := range ov.Env {
				spec.Env[k] = v
			}
		}
		if ov.MemoryBytes != nil {
			spec.MemoryBytes = *ov.MemoryBytes
		}
		if ov.NanoCPUs != nil {
			spec.NanoCPUs = *ov.NanoCPUs
		}
		if ov.PidsLimit != nil {
			spec.PidsLimit = *ov.PidsLimit
		}
		if ov.Tmpfs != nil {
			spec.Tmpfs = make(map[string]string, len(ov.Tmpfs))
			for k, v := range ov.Tmpfs {
				spec.Tmpfs[k] = v
			}
		}
		if ov.WorkspaceMountMode != "" {
			spec.WorkspaceMountMode = MountMode(ov.WorkspaceMountMode)
		}
		if ov.SupportedAccessModes != nil {
			if len(ov.SupportedAccessModes) == 0 {
				return nil, fmt.Errorf("%w: capabilities.%s.supported_access_modes must not be empty", ErrInvalidRegistry, id)
			}
			spec.SupportedAccessModes = make([]AccessMode, 0, len(ov.SupportedAccessModes))
			for _, m := range ov.SupportedAccessModes {
				mode := AccessMode(m)
				if !slices.Contains(spec.SupportedAccessModes, mode) {
					spec.SupportedAccessModes = append(spec.SupportedAccessModes, mode)
				}
			}
		}
		if ov.DefaultAccessMode != "" {
			spec.DefaultAccessMode = AccessMode(ov.DefaultAccessMode)
		}
		if ov.WarmMinReady != nil {
			spec.WarmMinReady = *ov.WarmMinReady
		}
		if ov.WarmMaxIdle != nil {
			spec.WarmMaxIdle = *ov.WarmMaxIdle
		}
		if ov.WarmMaxAgeSeconds != nil {
			if *ov.WarmMaxAgeSeconds > 86400*365 {
				return nil, fmt.Errorf("%w: capabilities.%s.warm_max_age_seconds overflow", ErrInvalidRegistry, id)
			}
			spec.WarmMaxAge = time.Duration(*ov.WarmMaxAgeSeconds) * time.Second
		}
		if ov.MaxLifetimeSeconds != nil {
			if *ov.MaxLifetimeSeconds > 86400*365 {
				return nil, fmt.Errorf("%w: capabilities.%s.max_lifetime_seconds overflow", ErrInvalidRegistry, id)
			}
			spec.MaxLifetime = time.Duration(*ov.MaxLifetimeSeconds) * time.Second
		}
		if ov.IdleDetachTTLSeconds != nil {
			if *ov.IdleDetachTTLSeconds > 86400*365 {
				return nil, fmt.Errorf("%w: capabilities.%s.idle_detach_ttl_seconds overflow", ErrInvalidRegistry, id)
			}
			spec.IdleDetachTTL = time.Duration(*ov.IdleDetachTTLSeconds) * time.Second
		}
		if ov.CompositeProvides != nil {
			spec.CompositeProvides = append([]string(nil), ov.CompositeProvides...)
		}
		specs[id] = spec
	}

	// 4. Merge legacy [deployment.warm_pool] compatibility settings, failing on
	// explicit conflict with [capabilities.*].
	if err := applyLegacyWarmPool(specs, input.Overrides, input.LegacyWarmPool, input.LegacyWarmPoolExplicit); err != nil {
		return nil, err
	}

	// 5. Finalize derived fields, enforce RuntimePolicy ceilings, and validate
	// every compiled spec.
	ids := make([]string, 0, len(specs))
	for id := range specs {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	for _, id := range ids {
		spec := specs[id]
		if spec.Adapter == "" {
			spec.Adapter = AdapterExec
		}
		if !spec.Adapter.IsValid() {
			return nil, fmt.Errorf("%w: capabilities.%s has unsupported adapter %q", ErrInvalidRegistry, id, spec.Adapter)
		}
		spec.RequiresUDS = spec.Adapter.RequiresUDS()
		if spec.User == "" {
			spec.User = policy.DefaultWorkloadUser
		}
		if spec.WorkspaceMountMode == "" {
			spec.WorkspaceMountMode = MountRW
		}
		// Derive and merge unified AccessMode / ViewAccessPolicy defaults so
		// built-in and future declarative extensions inherit permissions automatically.
		if len(spec.SupportedAccessModes) == 0 {
			if spec.WorkspaceMountMode == MountRO {
				spec.SupportedAccessModes = []AccessMode{AccessModeView}
			} else {
				spec.SupportedAccessModes = []AccessMode{AccessModeView, AccessModeControl}
			}
		}
		if spec.DefaultAccessMode == "" {
			if spec.Adapter == AdapterWebHTTP {
				spec.DefaultAccessMode = AccessModeView
			} else if spec.SupportsAccessMode(AccessModeControl) {
				spec.DefaultAccessMode = AccessModeControl
			} else {
				spec.DefaultAccessMode = spec.SupportedAccessModes[0]
			}
		}
		vp := DefaultViewPolicyForAdapter(spec.Adapter)
		if mvp := manifestViewPolicies[id]; mvp != nil {
			if mvp.AllowMethods != nil {
				if len(mvp.AllowMethods) == 0 {
					return nil, fmt.Errorf("%w: capabilities.%s.view_policy.allow_methods must not be empty", ErrInvalidRegistry, id)
				}
				methods := make([]string, 0, len(mvp.AllowMethods))
				for _, m := range mvp.AllowMethods {
					upper := strings.ToUpper(strings.TrimSpace(m))
					if !slices.Contains(methods, upper) {
						methods = append(methods, upper)
					}
				}
				vp.AllowMethods = methods
			}
			if mvp.AllowWebSocket != nil {
				vp.AllowWebSocket = *mvp.AllowWebSocket
			}
			if mvp.DenyPathPrefixes != nil {
				vp.DenyPathPrefixes = append([]string(nil), mvp.DenyPathPrefixes...)
			}
			if mvp.RequireReadOnlyMount != nil {
				vp.RequireReadOnlyMount = *mvp.RequireReadOnlyMount
			}
			if mvp.InjectReadOnlyBanner != nil {
				vp.InjectReadOnlyBanner = *mvp.InjectReadOnlyBanner
			}
		}
		if ov, hasOv := input.Overrides[id]; hasOv && ov.ViewPolicy != nil {
			if ov.ViewPolicy.AllowMethods != nil {
				if len(ov.ViewPolicy.AllowMethods) == 0 {
					return nil, fmt.Errorf("%w: capabilities.%s.view_policy.allow_methods must not be empty", ErrInvalidRegistry, id)
				}
				methods := make([]string, 0, len(ov.ViewPolicy.AllowMethods))
				for _, m := range ov.ViewPolicy.AllowMethods {
					upper := strings.ToUpper(strings.TrimSpace(m))
					if !slices.Contains(methods, upper) {
						methods = append(methods, upper)
					}
				}
				vp.AllowMethods = methods
			}
			if ov.ViewPolicy.AllowWebSocket != nil {
				vp.AllowWebSocket = *ov.ViewPolicy.AllowWebSocket
			}
			if ov.ViewPolicy.DenyPathPrefixes != nil {
				vp.DenyPathPrefixes = append([]string(nil), ov.ViewPolicy.DenyPathPrefixes...)
			}
			if ov.ViewPolicy.RequireReadOnlyMount != nil {
				vp.RequireReadOnlyMount = *ov.ViewPolicy.RequireReadOnlyMount
			}
			if ov.ViewPolicy.InjectReadOnlyBanner != nil {
				vp.InjectReadOnlyBanner = *ov.ViewPolicy.InjectReadOnlyBanner
			}
		}
		// Non-relaxable security invariant for built-in VS Code adapter: view mode
		// runs the dedicated GET/HEAD-only viewer on a read-only mount and MUST NOT
		// allow config overrides to re-enable WebSockets or permit view grants on
		// a writable code-server control slot.
		if spec.Adapter == AdapterWebVSCode {
			if vp.AllowWebSocket {
				return nil, fmt.Errorf("%w: capabilities.%s.view_policy.allow_websocket cannot be enabled for adapter %q", ErrPolicyCeilingExceeds, id, AdapterWebVSCode)
			}
			if !vp.RequireReadOnlyMount {
				return nil, fmt.Errorf("%w: capabilities.%s.view_policy.require_readonly_mount cannot be disabled for adapter %q", ErrPolicyCeilingExceeds, id, AdapterWebVSCode)
			}
		}
		// Preserve mandatory JupyterLab read-only path denials so adding custom
		// deny_path_prefixes in TOML can never accidentally drop kernel/session/terminal fencing.
		if spec.Adapter == AdapterWebJupyter {
			for _, mandatory := range DefaultViewPolicyForAdapter(AdapterWebJupyter).DenyPathPrefixes {
				if !slices.Contains(vp.DenyPathPrefixes, mandatory) {
					vp.DenyPathPrefixes = append(vp.DenyPathPrefixes, mandatory)
				}
			}
		}
		// Security invariant: any mounted Web capability that allows WebSocket
		// upgrades in view mode MUST require a read-only workspace mount so a
		// multiplexed WS protocol cannot mutate /mnt/user-data in view mode.
		if spec.Adapter.IsWeb() && vp.AllowWebSocket && spec.WorkspaceMountMode != MountNone {
			vp.RequireReadOnlyMount = true
		}
		spec.ViewPolicy = vp
		if err := validateCompiledSpec(spec, policy); err != nil {
			return nil, err
		}
		digestHex, err := computeSpecDigest(spec)
		if err != nil {
			return nil, fmt.Errorf("%w: compute spec digest for %q: %v", ErrInvalidRegistry, id, err)
		}
		spec.SpecDigest = digestHex
		specs[id] = spec
	}

	// 6. Validate composite_provides graph: unknown refs, self-refs, duplicates,
	// cycles, and Phase 1 ban on enabled composite providing a disabled capability.
	if err := validateCompositeGraph(specs, ids); err != nil {
		return nil, err
	}

	return &Registry{
		policy: policy,
		specs:  specs,
		ids:    ids,
	}, nil
}

func applyLegacyWarmPool(
	specs map[string]CapabilitySpec,
	overrides map[string]config.CapabilityConfig,
	wp config.WarmPoolConfig,
	explicit map[string]bool,
) error {
	if !wp.Enabled {
		return nil
	}
	if err := wp.Validate(); err != nil {
		return fmt.Errorf("%w: legacy deployment.warm_pool: %v", ErrInvalidRegistry, err)
	}
	type legacyEntry struct {
		capID       string
		minReady    int
		maxIdle     int
		minReadyKey string
		maxIdleKey  string
	}
	entries := []legacyEntry{
		{PresetCoding, wp.CodingMinReady, wp.CodingMaxIdle, "coding_min_ready", "coding_max_idle"},
		{PresetBrowser, wp.BrowserMinReady, wp.BrowserMaxIdle, "browser_min_ready", "browser_max_idle"},
		{PresetDesktop, wp.DesktopMinReady, wp.DesktopMaxIdle, "desktop_min_ready", "desktop_max_idle"},
	}
	for _, e := range entries {
		spec, exists := specs[e.capID]
		if !exists {
			continue
		}
		ov, hasOv := overrides[e.capID]
		legacyMinExplicit := explicit[e.minReadyKey]
		legacyMaxExplicit := explicit[e.maxIdleKey]
		legacyAgeExplicit := explicit["idle_max_age_seconds"]

		if hasOv && ov.WarmMinReady != nil && legacyMinExplicit {
			return fmt.Errorf("%w: capabilities.%s.warm_min_ready conflicts with deployment.warm_pool.%s", ErrConfigConflict, e.capID, e.minReadyKey)
		}
		if hasOv && ov.WarmMaxIdle != nil && legacyMaxExplicit {
			return fmt.Errorf("%w: capabilities.%s.warm_max_idle conflicts with deployment.warm_pool.%s", ErrConfigConflict, e.capID, e.maxIdleKey)
		}
		if hasOv && ov.WarmMaxAgeSeconds != nil && legacyAgeExplicit {
			return fmt.Errorf("%w: capabilities.%s.warm_max_age_seconds conflicts with deployment.warm_pool.idle_max_age_seconds", ErrConfigConflict, e.capID)
		}

		// Apply legacy values only when not explicitly overridden in [capabilities.*]
		// and only when the capability is eligible or explicitly configured as mount=none.
		if (!hasOv || ov.WarmMaxIdle == nil) && e.maxIdle > 0 {
			if hasOv && ov.WorkspaceMountMode != "" && MountMode(ov.WorkspaceMountMode) != MountNone {
				return fmt.Errorf("%w: capabilities.%s cannot combine workspace_mount_mode=%q with legacy warm pool max_idle=%d", ErrConfigConflict, e.capID, ov.WorkspaceMountMode, e.maxIdle)
			}
			// Legacy warm_pool only warmed stateless mount=none standby containers.
			if !hasOv || ov.WorkspaceMountMode == "" {
				spec.WorkspaceMountMode = MountNone
			}
			if !hasOv || ov.Enabled == nil {
				spec.Enabled = true
			}
			if !hasOv || ov.WarmMinReady == nil {
				spec.WarmMinReady = e.minReady
			}
			spec.WarmMaxIdle = e.maxIdle
			if !hasOv || ov.WarmMaxAgeSeconds == nil {
				spec.WarmMaxAge = time.Duration(wp.IdleMaxAgeSeconds) * time.Second
			}
			specs[e.capID] = spec
		}
	}
	return nil
}

func validateCompiledSpec(spec CapabilitySpec, policy RuntimePolicy) error {
	if !config.IsValidCapabilityID(spec.ID) {
		return fmt.Errorf("%w: invalid capability ID %q", ErrInvalidRegistry, spec.ID)
	}
	if !spec.WorkspaceMountMode.IsValid() {
		return fmt.Errorf("%w: capabilities.%s has invalid workspace_mount_mode %q", ErrInvalidRegistry, spec.ID, spec.WorkspaceMountMode)
	}
	if len(spec.SupportedAccessModes) == 0 {
		return fmt.Errorf("%w: capabilities.%s must support at least one access_mode", ErrInvalidRegistry, spec.ID)
	}
	for _, m := range spec.SupportedAccessModes {
		if !m.IsValid() {
			return fmt.Errorf("%w: capabilities.%s has invalid supported_access_mode %q", ErrInvalidRegistry, spec.ID, m)
		}
		if spec.WorkspaceMountMode == MountRO && m == AccessModeControl {
			return fmt.Errorf("%w: capabilities.%s cannot allow access_mode=control when workspace_mount_mode=ro", ErrPolicyCeilingExceeds, spec.ID)
		}
	}
	if !spec.DefaultAccessMode.IsValid() || !spec.SupportsAccessMode(spec.DefaultAccessMode) {
		return fmt.Errorf("%w: capabilities.%s default_access_mode %q must be included in supported_access_modes", ErrInvalidRegistry, spec.ID, spec.DefaultAccessMode)
	}
	if spec.Adapter.IsWeb() && spec.SupportsAccessMode(AccessModeView) {
		if len(spec.ViewPolicy.AllowMethods) == 0 {
			return fmt.Errorf("%w: capabilities.%s view_policy.allow_methods must not be empty", ErrInvalidRegistry, spec.ID)
		}
		for _, m := range spec.ViewPolicy.AllowMethods {
			switch m {
			case "GET", "HEAD", "OPTIONS":
			default:
				return fmt.Errorf("%w: capabilities.%s view_policy.allow_methods forbids mutating method %q", ErrPolicyCeilingExceeds, spec.ID, m)
			}
		}
	}
	if !isNumericNonRootUser(spec.User) {
		return fmt.Errorf("%w: capabilities.%s.user must be numeric non-root uid:gid, got %q", ErrInvalidRegistry, spec.ID, spec.User)
	}
	if err := capabilities.ValidateEnvMap(spec.Env); err != nil {
		return fmt.Errorf("%w: capabilities.%s.env: %v", ErrPolicyCeilingExceeds, spec.ID, err)
	}
	// P1-05: All enabled capabilities sharing a Workspace mount must run under
	// the unified workload UID:GID so file ownership stays consistent across slots.
	if spec.Enabled && spec.WorkspaceMountMode != MountNone && spec.User != policy.DefaultWorkloadUser {
		return fmt.Errorf("%w: capabilities.%s.user %q must match unified workload user %q when workspace_mount_mode=%q",
			ErrPolicyCeilingExceeds, spec.ID, spec.User, policy.DefaultWorkloadUser, spec.WorkspaceMountMode)
	}
	if spec.MemoryBytes <= 0 || spec.MemoryBytes > policy.MaxContainerMemoryBytes || spec.MemoryBytes > policy.MaxWorkspaceMemoryBytes {
		return fmt.Errorf("%w: capabilities.%s.memory_bytes (%d) outside policy bounds", ErrPolicyCeilingExceeds, spec.ID, spec.MemoryBytes)
	}
	if spec.NanoCPUs <= 0 || spec.NanoCPUs > policy.MaxContainerNanoCPUs {
		return fmt.Errorf("%w: capabilities.%s.nano_cpus (%d) outside policy bounds", ErrPolicyCeilingExceeds, spec.ID, spec.NanoCPUs)
	}
	if spec.PidsLimit <= 0 || spec.PidsLimit > policy.MaxContainerPidsLimit {
		return fmt.Errorf("%w: capabilities.%s.pids_limit (%d) outside policy bounds", ErrPolicyCeilingExceeds, spec.ID, spec.PidsLimit)
	}
	if err := validateTmpfsPolicy(spec.ID, spec.WorkspaceMountMode, spec.Tmpfs, spec.MemoryBytes, policy); err != nil {
		return err
	}
	if err := validateWorkingDir(spec.ID, spec.WorkingDirectory); err != nil {
		return err
	}
	if spec.WarmMinReady < 0 || spec.WarmMaxIdle < 0 {
		return fmt.Errorf("%w: capabilities.%s warm pool counts must not be negative", ErrInvalidRegistry, spec.ID)
	}
	if spec.WarmMaxIdle < spec.WarmMinReady {
		return fmt.Errorf("%w: capabilities.%s warm_max_idle (%d) < warm_min_ready (%d)", ErrInvalidRegistry, spec.ID, spec.WarmMaxIdle, spec.WarmMinReady)
	}
	if spec.WarmMaxIdle > policy.MaxWarmIdlePerCapability {
		return fmt.Errorf("%w: capabilities.%s warm_max_idle (%d) exceeds ceiling (%d)", ErrPolicyCeilingExceeds, spec.ID, spec.WarmMaxIdle, policy.MaxWarmIdlePerCapability)
	}
	if spec.WarmMaxIdle > 0 {
		if spec.WorkspaceMountMode != MountNone {
			return fmt.Errorf("%w: capabilities.%s cannot enable warm pool (warm_max_idle=%d) when workspace_mount_mode=%q (only mount=none is warm-poolable)", ErrInvalidRegistry, spec.ID, spec.WarmMaxIdle, spec.WorkspaceMountMode)
		}
		if spec.RequiresUDS {
			return fmt.Errorf("%w: capabilities.%s requires per-slot UDS mount and cannot use warm pool (set warm_min_ready=0, warm_max_idle=0)", ErrInvalidRegistry, spec.ID)
		}
		if spec.WarmMaxAge < policy.MinWarmMaxAge || spec.WarmMaxAge > policy.MaxWarmMaxAge {
			return fmt.Errorf("%w: capabilities.%s warm_max_age (%s) must be between %s and %s", ErrInvalidRegistry, spec.ID, spec.WarmMaxAge, policy.MinWarmMaxAge, policy.MaxWarmMaxAge)
		}
	}
	if spec.MaxLifetime < 0 || spec.MaxLifetime > policy.MaxLifetimeCeiling {
		return fmt.Errorf("%w: capabilities.%s max_lifetime (%s) exceeds ceiling (%s)", ErrPolicyCeilingExceeds, spec.ID, spec.MaxLifetime, policy.MaxLifetimeCeiling)
	}
	if spec.IdleDetachTTL < 0 || spec.IdleDetachTTL > policy.MaxIdleDetachTTL {
		return fmt.Errorf("%w: capabilities.%s idle_detach_ttl (%s) exceeds ceiling (%s)", ErrPolicyCeilingExceeds, spec.ID, spec.IdleDetachTTL, policy.MaxIdleDetachTTL)
	}
	if spec.Enabled {
		if err := validateOCIImage(spec.ID, spec.Image, policy.RequirePinnedImages); err != nil {
			return err
		}
		if len(spec.Command) == 0 || len(spec.Command) > config.MaxCapabilityArgs {
			return fmt.Errorf("%w: enabled capability %q requires a bounded non-empty command", ErrInvalidRegistry, spec.ID)
		}
		for i, arg := range spec.Command {
			if arg == "" || !utf8.ValidString(arg) || strings.ContainsAny(arg, "\x00") || len(arg) > config.MaxCapabilityArgLen {
				return fmt.Errorf("%w: capabilities.%s.command[%d] is invalid", ErrInvalidRegistry, spec.ID, i)
			}
		}
	}
	return nil
}

func validateOCIImage(id, img string, requirePinned bool) error {
	if img == "" || strings.TrimSpace(img) != img || !utf8.ValidString(img) || strings.ContainsAny(img, "\x00\r\n ") {
		return fmt.Errorf("%w: capabilities.%s.image is empty or malformed", ErrInvalidRegistry, id)
	}
	named, err := reference.ParseNormalizedNamed(img)
	if err != nil {
		return fmt.Errorf("%w: capabilities.%s.image is not a valid OCI image reference: %v", ErrInvalidRegistry, id, err)
	}
	if requirePinned {
		digested, ok := named.(reference.Digested)
		if !ok || digested.Digest().Algorithm() != digest.SHA256 || digested.Digest().Validate() != nil {
			return fmt.Errorf("%w: capabilities.%s.image must be pinned by a valid sha256 digest", ErrInvalidRegistry, id)
		}
	}
	return nil
}

func validateWorkingDir(id, wd string) error {
	if wd == "" {
		return nil
	}
	if !utf8.ValidString(wd) || strings.ContainsAny(wd, "\x00\r\n") || pathpkg.Clean(wd) != wd || !strings.HasPrefix(wd, "/") {
		return fmt.Errorf("%w: capabilities.%s.working_directory must be a clean absolute path", ErrInvalidRegistry, id)
	}
	allowedPrefixes := []string{"/mnt/user-data", "/workspace", "/home/sandbox", "/tmp"}
	for _, prefix := range allowedPrefixes {
		if wd == prefix || strings.HasPrefix(wd, prefix+"/") {
			return nil
		}
	}
	return fmt.Errorf("%w: capabilities.%s.working_directory %q is outside allowed roots", ErrPolicyCeilingExceeds, id, wd)
}

func validateTmpfsPolicy(id string, mountMode MountMode, tmpfs map[string]string, memLimit int64, policy RuntimePolicy) error {
	if len(tmpfs) > capabilities.MaxTmpfsMounts {
		return fmt.Errorf("%w: capabilities.%s tmpfs mount count (%d) exceeds limit %d", ErrPolicyCeilingExceeds, id, len(tmpfs), capabilities.MaxTmpfsMounts)
	}
	paths := make([]string, 0, len(tmpfs))
	var totalBytes int64
	for mountPath, rawOpts := range tmpfs {
		if pathpkg.Clean(mountPath) != mountPath {
			return fmt.Errorf("%w: capabilities.%s.tmpfs path %q must be clean", ErrInvalidRegistry, id, mountPath)
		}
		// Allow an ephemeral bounded tmpfs at /mnt/user-data ONLY when the
		// capability does not mount a persistent WorkspaceSession (mount=none,
		// e.g. stateless WarmPool slots). Mounted capabilities fail closed to
		// prevent shadowing the real Workspace volume/bind mount.
		allowEphemeralWorkspaceTmpfs := mountMode == MountNone && mountPath == instance.WorkspaceTargetPath
		if !allowEphemeralWorkspaceTmpfs && !capabilities.IsSafeTmpfsPath(mountPath, policy.AllowedTmpfsPaths) {
			return fmt.Errorf("%w: capabilities.%s.tmpfs path %q is not in runtime policy allowlist", ErrPolicyCeilingExceeds, id, mountPath)
		}
		if rawOpts == "" || strings.ContainsAny(rawOpts, "\x00\r\n ") {
			return fmt.Errorf("%w: capabilities.%s.tmpfs[%q] options are invalid", ErrInvalidRegistry, id, mountPath)
		}
		var hasNoSUID, hasNoDev, hasSize bool
		var sizeBytes int64
		for _, tok := range strings.Split(rawOpts, ",") {
			switch {
			case tok == "rw" || tok == "ro" || tok == "noexec":
			case tok == "nosuid":
				hasNoSUID = true
			case tok == "nodev":
				hasNoDev = true
			case tok == "suid" || tok == "dev" || tok == "exec":
				return fmt.Errorf("%w: capabilities.%s.tmpfs[%q] forbids option %q", ErrPolicyCeilingExceeds, id, mountPath, tok)
			case strings.HasPrefix(tok, "mode="):
				modeStr := strings.TrimPrefix(tok, "mode=")
				val, err := strconv.ParseUint(modeStr, 8, 16)
				if err != nil || val > 0o1777 {
					return fmt.Errorf("%w: capabilities.%s.tmpfs[%q] has invalid mode %q", ErrInvalidRegistry, id, mountPath, tok)
				}
			case strings.HasPrefix(tok, "size="):
				parsed, err := parseTmpfsSize(strings.TrimPrefix(tok, "size="))
				if err != nil || parsed <= 0 || parsed > policy.MaxTmpfsMountBytes {
					return fmt.Errorf("%w: capabilities.%s.tmpfs[%q] size %q outside policy bounds", ErrPolicyCeilingExceeds, id, mountPath, tok)
				}
				hasSize = true
				sizeBytes = parsed
			default:
				return fmt.Errorf("%w: capabilities.%s.tmpfs[%q] unsupported mount option %q", ErrInvalidRegistry, id, mountPath, tok)
			}
		}
		if !hasNoSUID || !hasNoDev || !hasSize {
			return fmt.Errorf("%w: capabilities.%s.tmpfs[%q] must specify nosuid, nodev, and bounded size=", ErrPolicyCeilingExceeds, id, mountPath)
		}
		if totalBytes > math.MaxInt64-sizeBytes {
			return fmt.Errorf("%w: capabilities.%s total tmpfs size overflow", ErrPolicyCeilingExceeds, id)
		}
		totalBytes += sizeBytes
		paths = append(paths, mountPath)
	}
	if err := capabilities.CheckTmpfsOverlaps(paths); err != nil {
		return fmt.Errorf("%w: capabilities.%s: %v", ErrPolicyCeilingExceeds, id, err)
	}
	if totalBytes > memLimit {
		return fmt.Errorf("%w: capabilities.%s total tmpfs size (%d) exceeds container memory_bytes (%d)", ErrPolicyCeilingExceeds, id, totalBytes, memLimit)
	}
	return nil
}

func parseTmpfsSize(s string) (int64, error) {
	if s == "" {
		return 0, errors.New("empty size")
	}
	lower := strings.ToLower(s)
	mult := int64(1)
	numStr := lower
	switch {
	case strings.HasSuffix(lower, "k"):
		mult = 1 << 10
		numStr = strings.TrimSuffix(lower, "k")
	case strings.HasSuffix(lower, "m"):
		mult = 1 << 20
		numStr = strings.TrimSuffix(lower, "m")
	case strings.HasSuffix(lower, "g"):
		mult = 1 << 30
		numStr = strings.TrimSuffix(lower, "g")
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 || n > (1<<40)/mult {
		return 0, errors.New("invalid size")
	}
	return n * mult, nil
}

func validateCompositeGraph(specs map[string]CapabilitySpec, ids []string) error {
	for _, id := range ids {
		spec := specs[id]
		if len(spec.CompositeProvides) == 0 {
			continue
		}
		seen := make(map[string]struct{}, len(spec.CompositeProvides))
		for _, target := range spec.CompositeProvides {
			if target == id {
				return fmt.Errorf("%w: capabilities.%s composite_provides self-reference", ErrInvalidRegistry, id)
			}
			if _, dup := seen[target]; dup {
				return fmt.Errorf("%w: capabilities.%s composite_provides duplicate entry %q", ErrInvalidRegistry, id, target)
			}
			seen[target] = struct{}{}
			targetSpec, exists := specs[target]
			if !exists {
				return fmt.Errorf("%w: capabilities.%s composite_provides unknown capability %q", ErrInvalidRegistry, id, target)
			}
			// P0-06 Phase 1 invariant: an enabled composite must never expose a
			// disabled capability through indirect resolution.
			if spec.Enabled && !targetSpec.Enabled {
				return fmt.Errorf("%w: enabled composite capability %q declares disabled capability %q in composite_provides", ErrInvalidRegistry, id, target)
			}
		}
	}

	// Cycle detection (0 = unvisited, 1 = visiting, 2 = visited).
	state := make(map[string]int, len(specs))
	var visit func(id string) error
	visit = func(id string) error {
		switch state[id] {
		case 1:
			return fmt.Errorf("%w: composite_provides cycle detected involving %q", ErrInvalidRegistry, id)
		case 2:
			return nil
		}
		state[id] = 1
		for _, next := range specs[id].CompositeProvides {
			if err := visit(next); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for _, id := range ids {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

func computeSpecDigest(spec CapabilitySpec) (string, error) {
	cp := spec.Clone()
	cp.SpecDigest = ""
	// Cosmetic / discovery metadata does not alter container security or
	// execution behavior, so updating version/tags/category/source never
	// forces teardown of live slots on recovery.
	cp.Version = ""
	cp.Category = ""
	cp.Tags = nil
	cp.Source = ""
	raw, err := json.Marshal(cp)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func isNumericNonRootUser(v string) bool {
	parts := strings.Split(v, ":")
	if len(parts) != 2 {
		return false
	}
	uid, err1 := strconv.ParseInt(parts[0], 10, 64)
	gid, err2 := strconv.ParseInt(parts[1], 10, 64)
	return err1 == nil && err2 == nil && uid > 0 && gid > 0 && uid <= 2147483647 && gid <= 2147483647
}

// Policy returns a copy of the compiled RuntimePolicy.
func (r *Registry) Policy() RuntimePolicy {
	p := r.policy
	if r.policy.AllowedTmpfsPaths != nil {
		p.AllowedTmpfsPaths = make(map[string]struct{}, len(r.policy.AllowedTmpfsPaths))
		for k := range r.policy.AllowedTmpfsPaths {
			p.AllowedTmpfsPaths[k] = struct{}{}
		}
	}
	return p
}

// Get returns a defensive copy of the compiled CapabilitySpec regardless of enabled state.
func (r *Registry) Get(id string) (CapabilitySpec, bool) {
	if r == nil {
		return CapabilitySpec{}, false
	}
	spec, ok := r.specs[id]
	if !ok {
		return CapabilitySpec{}, false
	}
	return spec.Clone(), true
}

// IdleDetachTTL returns the configured per-capability idle detach TTL for id
// without cloning the full CapabilitySpec.
func (r *Registry) IdleDetachTTL(id string) (time.Duration, bool) {
	if r == nil {
		return 0, false
	}
	spec, ok := r.specs[id]
	if !ok {
		return 0, false
	}
	return spec.IdleDetachTTL, true
}

// GetEnabled returns a defensive copy of id only if it exists AND is enabled.
func (r *Registry) GetEnabled(id string) (CapabilitySpec, error) {
	if r == nil {
		return CapabilitySpec{}, ErrUnknownCapability
	}
	spec, ok := r.specs[id]
	if !ok {
		return CapabilitySpec{}, fmt.Errorf("%w: %q", ErrUnknownCapability, id)
	}
	if !spec.Enabled {
		return CapabilitySpec{}, fmt.Errorf("%w: %q", ErrCapabilityDisabled, id)
	}
	return spec.Clone(), nil
}

// ListEnabled returns sorted defensive copies of all enabled capabilities.
func (r *Registry) ListEnabled() []CapabilitySpec {
	if r == nil {
		return nil
	}
	out := make([]CapabilitySpec, 0, len(r.ids))
	for _, id := range r.ids {
		if spec := r.specs[id]; spec.Enabled {
			out = append(out, spec.Clone())
		}
	}
	return out
}

// ListAll returns sorted defensive copies of every compiled capability.
func (r *Registry) ListAll() []CapabilitySpec {
	if r == nil {
		return nil
	}
	out := make([]CapabilitySpec, 0, len(r.ids))
	for _, id := range r.ids {
		out = append(out, r.specs[id].Clone())
	}
	return out
}

// HasEnabledWebCapabilities reports whether any enabled capability uses a Web adapter.
func (r *Registry) HasEnabledWebCapabilities() bool {
	if r == nil {
		return false
	}
	for _, id := range r.ids {
		if spec := r.specs[id]; spec.Enabled && spec.Adapter.IsWeb() {
			return true
		}
	}
	return false
}

// HasEnabledUDSCapabilities reports whether any enabled capability requires UDS.
func (r *Registry) HasEnabledUDSCapabilities() bool {
	if r == nil {
		return false
	}
	for _, id := range r.ids {
		if spec := r.specs[id]; spec.Enabled && spec.RequiresUDS {
			return true
		}
	}
	return false
}

// ResolveActiveSlot resolves requestedCapID against currently ready slots
// (keyed by their attached capability ID -> slotID).
//
// P0-06 enforcement:
//  1. requestedCapID MUST exist and be enabled in the Registry FIRST.
//  2. A direct ready slot for requestedCapID matches first.
//  3. Otherwise, an enabled ready composite slot whose CompositeProvides
//     explicitly includes requestedCapID matches; multiple matches fail closed
//     as ErrAmbiguousProvider.
func (r *Registry) ResolveActiveSlot(requestedCapID string, readySlots map[string]string) (providerCapID string, slotID string, err error) {
	if _, err := r.GetEnabled(requestedCapID); err != nil {
		return "", "", err
	}
	if directID, ok := readySlots[requestedCapID]; ok && directID != "" {
		return requestedCapID, directID, nil
	}

	// Deterministic scan over ready composite slots.
	attachedCaps := make([]string, 0, len(readySlots))
	for capID := range readySlots {
		attachedCaps = append(attachedCaps, capID)
	}
	slices.Sort(attachedCaps)

	var matches []string
	for _, capID := range attachedCaps {
		spec, err := r.GetEnabled(capID)
		if err != nil {
			continue
		}
		if slices.Contains(spec.CompositeProvides, requestedCapID) {
			matches = append(matches, capID)
		}
	}
	if len(matches) == 1 {
		return matches[0], readySlots[matches[0]], nil
	}
	if len(matches) > 1 {
		return "", "", fmt.Errorf("%w: capability %q provided by multiple active composites %v", ErrAmbiguousProvider, requestedCapID, matches)
	}
	return "", "", ErrSlotMissing
}
