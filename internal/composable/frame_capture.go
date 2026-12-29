package composable

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/config"
)

const (
	FrameFormatPNG  = "png"
	FrameFormatWebP = "webp"

	FrameSurfaceAuto           = "auto"
	FrameSurfaceDesktopDisplay = "desktop_display"
	FrameSurfaceBrowserPage    = "browser_page"

	DefaultFrameMaxWidth = 1280
	MinFrameMaxWidth     = 64
	HardFrameMaxWidth    = 1920
	DefaultFrameMaxBytes = 2 << 20 // 2 MiB
	HardFrameMaxBytes    = 2 << 20 // 2 MiB
)

var (
	// ErrFrameCaptureUnsupported indicates the active runtime driver or
	// configuration does not support slot frame capture.
	ErrFrameCaptureUnsupported = errors.New("slot frame capture is not supported by the active runtime")
	// ErrSlotNotObservable indicates the requested capability slot has no
	// graphical display surface (e.g. coding / exec / web-only slots).
	ErrSlotNotObservable = errors.New("slot capability does not expose a graphical display surface")
	// ErrFrameSurfaceUnavailable indicates the graphical slot does not currently
	// have an active display or browser page target ready for capture.
	ErrFrameSurfaceUnavailable = errors.New("slot graphical display or browser page is not active")
	// ErrFrameTargetNotFound indicates an explicitly requested browser page
	// target_id does not exist in the running slot.
	ErrFrameTargetNotFound = errors.New("requested browser page target was not found")
	// ErrFrameTooLarge indicates the encoded keyframe exceeded the configured byte ceiling.
	ErrFrameTooLarge = errors.New("captured frame exceeds maximum permitted byte size")
	// ErrFrameRateLimited indicates per-slot rate limits or per-slot/tenant/global
	// concurrency budgets were exceeded before starting capture.
	ErrFrameRateLimited = errors.New("frame capture rate or concurrency limit exceeded")
)

var validFrameTargetIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// FrameRateLimitError wraps ErrFrameRateLimited with a RetryAfter hint.
type FrameRateLimitError struct {
	RetryAfter time.Duration
	Reason     string
}

func (e *FrameRateLimitError) Error() string {
	if e.Reason == "" {
		return ErrFrameRateLimited.Error()
	}
	return fmt.Sprintf("%s: %s", ErrFrameRateLimited.Error(), e.Reason)
}

func (e *FrameRateLimitError) Unwrap() error { return ErrFrameRateLimited }

// ObservationFeatures honestly declares which live observation and control
// capabilities are genuinely available for a capability given the active
// runtime driver, profile/adapter, image configuration, and server policy.
type ObservationFeatures struct {
	FrameCapture      bool               `json:"frame_capture"`
	FrameFormats      []string           `json:"frame_formats,omitempty"`
	FrameSurfaces     []string           `json:"frame_surfaces,omitempty"`
	TerminalStream    bool               `json:"terminal_stream"`
	WebRTC            bool               `json:"webrtc"`
	RFB               bool               `json:"rfb"`
	LiveProtocols     []string           `json:"live_protocols,omitempty"`
	HumanControl      bool               `json:"human_control"`
	Recording         bool               `json:"recording"`
	RecordingProfiles []RecordingProfile `json:"recording_profiles,omitempty"`
}

// FrameCapturePolicy bounds frame capture rate, concurrency, resolution, bytes,
// and execution timeout.
type FrameCapturePolicy struct {
	Enabled                bool
	MaxFPSPerSlot          int
	MaxConcurrentPerSlot   int
	MaxConcurrentPerTenant int
	MaxConcurrentGlobal    int
	DefaultMaxWidth        int
	HardMaxWidth           int
	MaxFrameBytes          int
	Timeout                time.Duration
}

// DefaultFrameCapturePolicy returns conservative bounded defaults for keyframe capture.
func DefaultFrameCapturePolicy() FrameCapturePolicy {
	return FrameCapturePolicy{
		Enabled:                true,
		MaxFPSPerSlot:          2,
		MaxConcurrentPerSlot:   1,
		MaxConcurrentPerTenant: 4,
		MaxConcurrentGlobal:    8,
		DefaultMaxWidth:        DefaultFrameMaxWidth,
		HardMaxWidth:           HardFrameMaxWidth,
		MaxFrameBytes:          DefaultFrameMaxBytes,
		Timeout:                10 * time.Second,
	}
}

// FrameCapturePolicyFromConfig translates validated ComposableConfig settings
// into a normalized FrameCapturePolicy.
func FrameCapturePolicyFromConfig(cfg *config.ComposableConfig) FrameCapturePolicy {
	p := DefaultFrameCapturePolicy()
	if cfg == nil {
		return p
	}
	p.Enabled = cfg.FrameCapture.EffectiveEnabled()
	if cfg.FrameCapture.MaxFPSPerSlot > 0 {
		p.MaxFPSPerSlot = cfg.FrameCapture.MaxFPSPerSlot
	}
	if cfg.FrameCapture.MaxConcurrentPerTenant > 0 {
		p.MaxConcurrentPerTenant = cfg.FrameCapture.MaxConcurrentPerTenant
	}
	if cfg.FrameCapture.MaxConcurrentGlobal > 0 {
		p.MaxConcurrentGlobal = cfg.FrameCapture.MaxConcurrentGlobal
	}
	if cfg.FrameCapture.DefaultMaxWidth > 0 {
		p.DefaultMaxWidth = cfg.FrameCapture.DefaultMaxWidth
	}
	if cfg.FrameCapture.MaxFrameBytes > 0 {
		p.MaxFrameBytes = cfg.FrameCapture.MaxFrameBytes
	}
	if cfg.FrameCapture.TimeoutSeconds > 0 {
		p.Timeout = time.Duration(cfg.FrameCapture.TimeoutSeconds) * time.Second
	}
	return p.normalized()
}

func (p FrameCapturePolicy) normalized() FrameCapturePolicy {
	if p.MaxFPSPerSlot <= 0 {
		p.MaxFPSPerSlot = 2
	}
	if p.MaxConcurrentPerSlot <= 0 {
		p.MaxConcurrentPerSlot = 1
	}
	if p.MaxConcurrentPerTenant <= 0 {
		p.MaxConcurrentPerTenant = 4
	}
	if p.MaxConcurrentGlobal <= 0 {
		p.MaxConcurrentGlobal = 8
	}
	if p.MaxConcurrentPerTenant > p.MaxConcurrentGlobal {
		p.MaxConcurrentPerTenant = p.MaxConcurrentGlobal
	}
	if p.DefaultMaxWidth < MinFrameMaxWidth || p.DefaultMaxWidth > HardFrameMaxWidth {
		p.DefaultMaxWidth = DefaultFrameMaxWidth
	}
	if p.HardMaxWidth < p.DefaultMaxWidth || p.HardMaxWidth > HardFrameMaxWidth {
		p.HardMaxWidth = HardFrameMaxWidth
	}
	if p.MaxFrameBytes <= 0 || p.MaxFrameBytes > HardFrameMaxBytes {
		p.MaxFrameBytes = HardFrameMaxBytes
	}
	if p.Timeout <= 0 || p.Timeout > 15*time.Second {
		p.Timeout = 10 * time.Second
	}
	return p
}

func (p FrameCapturePolicy) minInterval() time.Duration {
	if p.MaxFPSPerSlot <= 0 {
		return 500 * time.Millisecond
	}
	return time.Second / time.Duration(p.MaxFPSPerSlot)
}

// DriverFrameCaptureRequest is passed from composable.Manager to the focused
// optional SlotFrameCapturer driver interface.
type DriverFrameCaptureRequest struct {
	Adapter              AdapterKind
	Surface              string
	AllowBrowserFallback bool
	Format               string
	MaxWidth             int
	MaxBytes             int
	Timeout              time.Duration
	Display              string
	TargetID             string
}

// DriverFrameCaptureResult is returned by SlotFrameCapturer.
type DriverFrameCaptureResult struct {
	Data        []byte
	Format      string
	ContentType string
	Surface     string
	Width       int
	Height      int
	TargetID    string
}

// SlotFrameCapturer is a focused optional capability interface implemented by
// runtime drivers that can capture bounded single keyframes directly from a
// running graphical composable slot without writing files to disk.
type SlotFrameCapturer interface {
	CaptureSlotFrame(ctx context.Context, slotID, resourceKind string, req DriverFrameCaptureRequest) (DriverFrameCaptureResult, error)
}

// CaptureFrameOptions controls one tenant-scoped frame capture call.
type CaptureFrameOptions struct {
	ExpectedWorkspaceGeneration uint64
	ExpectedSlotGeneration      uint64
	MaxWidth                    int
	Format                      string
	Surface                     string
	TargetID                    string
	IfNoneMatch                 string
}

// CapturedSlotFrame is the authoritative result of CaptureSlotFrameForTenant.
type CapturedSlotFrame struct {
	WorkspaceID         string
	WorkspaceGeneration uint64
	Capability          Capability
	SlotID              string
	SlotGeneration      uint64
	FrameSeq            uint64
	CapturedAt          time.Time
	ETag                string
	NotModified         bool
	ContentType         string
	Format              string
	Surface             string
	Width               int
	Height              int
	TargetID            string
	Data                []byte
}

type slotFrameTracker struct {
	slotGen       uint64
	inflight      int
	lastCaptureAt time.Time
	seq           uint64
	lastETag      string
	cancels       map[uint64]context.CancelFunc
}

type frameCaptureCoordinator struct {
	mu             sync.Mutex
	nextCancelID   uint64
	globalInflight int
	tenantInflight map[string]int
	slots          map[string]*slotFrameTracker
}

func newFrameCaptureCoordinator() *frameCaptureCoordinator {
	return &frameCaptureCoordinator{
		tenantInflight: make(map[string]int),
		slots:          make(map[string]*slotFrameTracker),
	}
}

func (c *frameCaptureCoordinator) tryAcquire(
	tenantID, slotID string,
	slotGen uint64,
	now time.Time,
	policy FrameCapturePolicy,
	cancelFn context.CancelFunc,
) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	tr, exists := c.slots[slotID]
	if !exists || tr.slotGen != slotGen {
		tr = &slotFrameTracker{
			slotGen: slotGen,
			cancels: make(map[uint64]context.CancelFunc),
		}
		c.slots[slotID] = tr
	}

	if tr.inflight >= policy.MaxConcurrentPerSlot {
		return 0, &FrameRateLimitError{RetryAfter: time.Second, Reason: "slot already has an in-flight frame capture"}
	}
	if !tr.lastCaptureAt.IsZero() {
		elapsed := now.Sub(tr.lastCaptureAt)
		minInt := policy.minInterval()
		if elapsed < minInt {
			wait := minInt - elapsed
			if wait < 100*time.Millisecond {
				wait = 100 * time.Millisecond
			}
			return 0, &FrameRateLimitError{RetryAfter: wait, Reason: "per-slot capture rate limit exceeded"}
		}
	}
	if c.tenantInflight[tenantID] >= policy.MaxConcurrentPerTenant {
		return 0, &FrameRateLimitError{RetryAfter: time.Second, Reason: "tenant concurrent frame capture limit exceeded"}
	}
	if c.globalInflight >= policy.MaxConcurrentGlobal {
		return 0, &FrameRateLimitError{RetryAfter: time.Second, Reason: "global concurrent frame capture limit exceeded"}
	}

	c.nextCancelID++
	cancelID := c.nextCancelID
	tr.inflight++
	tr.lastCaptureAt = now
	tr.cancels[cancelID] = cancelFn
	c.tenantInflight[tenantID]++
	c.globalInflight++
	return cancelID, nil
}

func (c *frameCaptureCoordinator) release(tenantID, slotID string, slotGen, cancelID uint64, finishedAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if tr, ok := c.slots[slotID]; ok && tr.slotGen == slotGen {
		if tr.inflight > 0 {
			tr.inflight--
		}
		if finishedAt.After(tr.lastCaptureAt) {
			tr.lastCaptureAt = finishedAt
		}
		delete(tr.cancels, cancelID)
	}
	if n := c.tenantInflight[tenantID]; n <= 1 {
		delete(c.tenantInflight, tenantID)
	} else {
		c.tenantInflight[tenantID] = n - 1
	}
	if c.globalInflight > 0 {
		c.globalInflight--
	}
}

func (c *frameCaptureCoordinator) recordSuccess(slotID string, slotGen uint64, capturedAt time.Time, etag string) (seq uint64, prevETag string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tr, ok := c.slots[slotID]
	if !ok || tr.slotGen != slotGen {
		tr = &slotFrameTracker{
			slotGen: slotGen,
			cancels: make(map[uint64]context.CancelFunc),
		}
		c.slots[slotID] = tr
	}
	prevETag = tr.lastETag
	tr.seq++
	tr.lastCaptureAt = capturedAt
	tr.lastETag = etag
	return tr.seq, prevETag
}

func (c *frameCaptureCoordinator) revokeSlot(slotID string) {
	if slotID == "" {
		return
	}
	c.mu.Lock()
	tr, ok := c.slots[slotID]
	var cancels []context.CancelFunc
	if ok {
		for _, fn := range tr.cancels {
			if fn != nil {
				cancels = append(cancels, fn)
			}
		}
		delete(c.slots, slotID)
	}
	c.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// WithSlotFrameCapturer wires optional single-keyframe observation support into Manager.
func WithSlotFrameCapturer(capturer SlotFrameCapturer) ManagerOption {
	return func(m *Manager) {
		if capturer != nil {
			m.frameCapturer = capturer
		}
	}
}

// WithFrameCapturePolicy configures rate, concurrency, size, and timeout limits
// for single-keyframe observation.
func WithFrameCapturePolicy(policy FrameCapturePolicy) ManagerOption {
	return func(m *Manager) {
		normalized := policy.normalized()
		m.framePolicy = normalized
		m.framePolicySet = true
	}
}

func (m *Manager) effectiveFrameCapturePolicy() FrameCapturePolicy {
	if m.framePolicySet {
		return m.framePolicy
	}
	return DefaultFrameCapturePolicy()
}

func isCompositeFullDesktopSpec(spec CapabilitySpec) bool {
	return spec.Adapter == AdapterDesktop &&
		(spec.ID == PresetFull || (slices.Contains(spec.CompositeProvides, PresetCoding) && slices.Contains(spec.CompositeProvides, PresetDesktop)))
}

// DeclaredFrameSurfaces returns the ordered graphical surfaces actually enabled
// for spec based on its adapter and explicit environment flags. Both
// ObservationFeaturesForSpec and CaptureSlotFrameForTenant derive surface
// availability from this single source of truth so discovery never diverges
// from runtime capture behavior.
func DeclaredFrameSurfaces(spec CapabilitySpec) []string {
	if !spec.Enabled {
		return nil
	}
	switch spec.Adapter {
	case AdapterDesktop:
		if isCompositeFullDesktopSpec(spec) {
			var surfaces []string
			if fullSpecHasX11(spec) {
				surfaces = append(surfaces, FrameSurfaceDesktopDisplay)
			}
			if slices.Contains(spec.CompositeProvides, PresetBrowser) && fullSpecHasCDP(spec) {
				surfaces = append(surfaces, FrameSurfaceBrowserPage)
			}
			return surfaces
		}
		return []string{FrameSurfaceDesktopDisplay}
	case AdapterCDP:
		return []string{FrameSurfaceBrowserPage}
	default:
		return nil
	}
}

// ObservationFeaturesForSpec honestly computes the observation capabilities for
// spec as the intersection of profile/adapter support, active runtime driver
// support, image/env configuration, and server policy.
func (m *Manager) ObservationFeaturesForSpec(spec CapabilitySpec) ObservationFeatures {
	policy := m.effectiveFrameCapturePolicy()
	features := ObservationFeatures{
		FrameCapture:   false,
		TerminalStream: false,
		WebRTC:         false,
		RFB:            false,
		HumanControl:   false,
		Recording:      false,
	}
	if !spec.Enabled {
		return features
	}
	var protocols []string
	if m.rfbOpener != nil && SupportsLiveRFB(spec, m.liveFeatures) {
		features.RFB = true
		protocols = append(protocols, "product-rfb.v1")
	}
	webrtcDesktop, webrtcBrowser := SupportsLiveWebRTC(spec, m.liveFeatures)
	if webrtcDesktop || webrtcBrowser {
		features.WebRTC = true
		if webrtcDesktop {
			protocols = append(protocols, "product-desktop.v1")
		}
		if webrtcBrowser {
			protocols = append(protocols, "product-browser-live.v1")
		}
	}
	if m.liveFeatures.TerminalStream && m.ptyOpener != nil && SupportsLiveTerminal(spec) {
		features.TerminalStream = true
		protocols = append(protocols, "product-terminal.v1")
	}
	if len(protocols) > 0 {
		features.LiveProtocols = protocols
	}
	if (features.TerminalStream || features.WebRTC || features.RFB) && spec.SupportsAccessMode(AccessModeControl) {
		features.HumanControl = true
	}
	if SupportsSlotRecording(spec, m.recordingFeatures) {
		features.Recording = true
		features.RecordingProfiles = RecordingProfilesForSpec(spec, m.recordingFeatures)
	}
	if m.frameCapturer == nil || !policy.Enabled {
		return features
	}
	surfaces := DeclaredFrameSurfaces(spec)
	if len(surfaces) == 0 {
		return features
	}
	features.FrameCapture = true
	features.FrameFormats = []string{FrameFormatPNG, FrameFormatWebP}
	features.FrameSurfaces = surfaces
	return features
}

// SupportsFrameCapture honestly reports whether a real SlotFrameCapturer is
// wired and frame capture policy is enabled on this Manager.
func (m *Manager) SupportsFrameCapture() bool {
	if m == nil {
		return false
	}
	return m.frameCapturer != nil && m.effectiveFrameCapturePolicy().Enabled
}

// ObservationFeaturesForCapability looks up capName in the active registry and
// returns its honest runtime-verified ObservationFeatures (H7).
func (m *Manager) ObservationFeaturesForCapability(capName Capability) (ObservationFeatures, bool) {
	if m == nil {
		return ObservationFeatures{}, false
	}
	reg := m.registry.Load()
	if reg == nil {
		return ObservationFeatures{}, false
	}
	spec, ok := reg.Get(string(capName))
	if !ok {
		return ObservationFeatures{}, false
	}
	return m.ObservationFeaturesForSpec(spec), true
}

func (m *Manager) clearFrameStateForSlot(slotID string) {
	if m.frameCoord != nil {
		m.frameCoord.revokeSlot(slotID)
	}
}

// CaptureSlotFrameForTenant captures one bounded keyframe directly from the
// running graphical slot (never launching a second container, never writing
// screenshot files to disk) while enforcing tenant ownership, workspace and
// slot generation preconditions, rate/concurrency limits, slot pinning, and
// post-capture generation re-verification.
func (m *Manager) CaptureSlotFrameForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	slotCap Capability,
	opts CaptureFrameOptions,
) (CapturedSlotFrame, error) {
	if err := m.checkRecovered(); err != nil {
		return CapturedSlotFrame{}, err
	}
	policy := m.effectiveFrameCapturePolicy()
	if m.frameCapturer == nil || !policy.Enabled {
		return CapturedSlotFrame{}, ErrFrameCaptureUnsupported
	}
	if err := slotCap.Validate(); err != nil {
		return CapturedSlotFrame{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}

	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = FrameFormatPNG
	}
	if format != FrameFormatPNG && format != FrameFormatWebP {
		return CapturedSlotFrame{}, fmt.Errorf("%w: unsupported format %q (must be png or webp)", ErrInvalidWorkspace, opts.Format)
	}

	surface := strings.ToLower(strings.TrimSpace(opts.Surface))
	if surface == "" {
		surface = FrameSurfaceAuto
	}
	switch surface {
	case FrameSurfaceAuto, FrameSurfaceDesktopDisplay, FrameSurfaceBrowserPage:
	default:
		return CapturedSlotFrame{}, fmt.Errorf("%w: unsupported surface %q (must be auto, desktop_display, or browser_page)", ErrInvalidWorkspace, opts.Surface)
	}

	maxWidth := opts.MaxWidth
	if maxWidth == 0 {
		maxWidth = policy.DefaultMaxWidth
	}
	if maxWidth < MinFrameMaxWidth || maxWidth > policy.HardMaxWidth {
		return CapturedSlotFrame{}, fmt.Errorf("%w: max_width must be between %d and %d", ErrInvalidWorkspace, MinFrameMaxWidth, policy.HardMaxWidth)
	}

	targetID := strings.TrimSpace(opts.TargetID)
	if targetID != "" {
		if !validFrameTargetIDPattern.MatchString(targetID) {
			return CapturedSlotFrame{}, fmt.Errorf("%w: invalid target_id", ErrInvalidWorkspace)
		}
		if surface == FrameSurfaceDesktopDisplay {
			return CapturedSlotFrame{}, fmt.Errorf("%w: target_id cannot be combined with surface=desktop_display", ErrInvalidWorkspace)
		}
	}

	ws, exists, err := m.store.GetWorkspaceForTenantIfHealthy(tenantID, workspaceID)
	if err != nil {
		return CapturedSlotFrame{}, err
	}
	if !exists || (tenantID != "" && ws.TenantID != tenantID) {
		return CapturedSlotFrame{}, ErrWorkspaceMissing
	}
	if opts.ExpectedWorkspaceGeneration != 0 && ws.Generation != opts.ExpectedWorkspaceGeneration {
		return CapturedSlotFrame{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return CapturedSlotFrame{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}

	slot, slotExists := ws.Slots[string(slotCap)]
	if !slotExists || slot == nil || slot.State != SlotReady {
		return CapturedSlotFrame{}, ErrSlotMissing
	}
	if opts.ExpectedSlotGeneration != 0 && slot.SlotGeneration != opts.ExpectedSlotGeneration {
		return CapturedSlotFrame{}, ErrStaleGeneration
	}

	spec, err := m.Registry().GetEnabled(slot.CapabilityID)
	if err != nil {
		return CapturedSlotFrame{}, err
	}
	surfaces := DeclaredFrameSurfaces(spec)
	if len(surfaces) == 0 {
		return CapturedSlotFrame{}, fmt.Errorf("%w: capability %q (adapter %s) has no enabled graphical display or browser surface", ErrSlotNotObservable, spec.ID, spec.Adapter)
	}
	hasDesktop := slices.Contains(surfaces, FrameSurfaceDesktopDisplay)
	hasBrowser := slices.Contains(surfaces, FrameSurfaceBrowserPage)
	if surface == FrameSurfaceDesktopDisplay && !hasDesktop {
		return CapturedSlotFrame{}, fmt.Errorf("%w: capability %q does not have desktop_display enabled", ErrSlotNotObservable, spec.ID)
	}
	if surface == FrameSurfaceBrowserPage && !hasBrowser {
		return CapturedSlotFrame{}, fmt.Errorf("%w: capability %q does not have browser_page enabled", ErrSlotNotObservable, spec.ID)
	}
	if targetID != "" && !hasBrowser {
		return CapturedSlotFrame{}, fmt.Errorf("%w: capability %q does not have browser_page enabled for target_id selection", ErrSlotNotObservable, spec.ID)
	}

	effectiveSurface := surface
	allowBrowserFallback := false
	if effectiveSurface == FrameSurfaceAuto {
		switch {
		case targetID != "":
			effectiveSurface = FrameSurfaceBrowserPage
		case hasDesktop && hasBrowser:
			effectiveSurface = FrameSurfaceAuto
			allowBrowserFallback = true
		case hasDesktop:
			effectiveSurface = FrameSurfaceDesktopDisplay
		default:
			effectiveSurface = FrameSurfaceBrowserPage
		}
	}

	captureCtx, cancel := context.WithTimeout(ctx, policy.Timeout)
	defer cancel()

	// Enforce per-slot, per-tenant, and global rate/concurrency budgets BEFORE
	// invoking the Docker runtime driver (fail fast with 429).
	cancelID, err := m.frameCoord.tryAcquire(ws.TenantID, slot.SlotID, slot.SlotGeneration, m.clock().UTC(), policy, cancel)
	if err != nil {
		return CapturedSlotFrame{}, err
	}
	defer func() {
		m.frameCoord.release(ws.TenantID, slot.SlotID, slot.SlotGeneration, cancelID, m.clock().UTC())
	}()

	// Pin the slot while capturing so idle reclamation cannot tear it down mid-flight.
	unpin, ok := m.tryPinSlot(slot.SlotID)
	if !ok {
		return CapturedSlotFrame{}, ErrSlotMissing
	}
	defer unpin()
	if !m.isSlotReadyInStore(ws.TenantID, ws.ID, ws.Generation, Capability(slot.CapabilityID), slot.SlotID, slot.SlotGeneration) {
		return CapturedSlotFrame{}, ErrSlotMissing
	}

	display := strings.TrimSpace(spec.Env["DISPLAY"])
	driverRes, err := m.frameCapturer.CaptureSlotFrame(captureCtx, slot.SlotID, slot.EffectiveResourceKind(), DriverFrameCaptureRequest{
		Adapter:              spec.Adapter,
		Surface:              effectiveSurface,
		AllowBrowserFallback: allowBrowserFallback,
		Format:               format,
		MaxWidth:             maxWidth,
		MaxBytes:             policy.MaxFrameBytes,
		Timeout:              policy.Timeout,
		Display:              display,
		TargetID:             targetID,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() == nil {
			// Capture context was cancelled internally because the slot was
			// revoked/detached/replaced while capture was in flight.
			return CapturedSlotFrame{}, ErrStaleGeneration
		}
		return CapturedSlotFrame{}, err
	}
	if len(driverRes.Data) == 0 || len(driverRes.Data) > policy.MaxFrameBytes {
		return CapturedSlotFrame{}, ErrFrameTooLarge
	}

	// Re-verify workspace and slot identity/generation AFTER capture completes so
	// a detached, replaced, or revoked slot can never return stale imagery.
	afterWS, stillExists, err := m.store.GetWorkspaceForTenantIfHealthy(tenantID, workspaceID)
	if err != nil {
		return CapturedSlotFrame{}, err
	}
	if !stillExists || afterWS.State != WorkspaceReady || afterWS.Generation != ws.Generation {
		return CapturedSlotFrame{}, ErrStaleGeneration
	}
	afterSlot, ok := afterWS.Slots[string(slotCap)]
	if !ok || afterSlot == nil || afterSlot.State != SlotReady || afterSlot.SlotID != slot.SlotID || afterSlot.SlotGeneration != slot.SlotGeneration {
		return CapturedSlotFrame{}, ErrStaleGeneration
	}

	capturedAt := m.clock().UTC()
	sum := sha256.Sum256(driverRes.Data)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	seq, _ := m.frameCoord.recordSuccess(slot.SlotID, slot.SlotGeneration, capturedAt, etag)
	m.TouchSlotActivity(ws.TenantID, ws.ID, slotCap)

	notModified := matchesIfNoneMatch(opts.IfNoneMatch, etag)
	out := CapturedSlotFrame{
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		Capability:          slotCap,
		SlotID:              slot.SlotID,
		SlotGeneration:      slot.SlotGeneration,
		FrameSeq:            seq,
		CapturedAt:          capturedAt,
		ETag:                etag,
		NotModified:         notModified,
		ContentType:         driverRes.ContentType,
		Format:              driverRes.Format,
		Surface:             driverRes.Surface,
		Width:               driverRes.Width,
		Height:              driverRes.Height,
		TargetID:            driverRes.TargetID,
	}
	if !notModified {
		out.Data = driverRes.Data
	}
	return out, nil
}

func matchesIfNoneMatch(headerVal, etag string) bool {
	if strings.TrimSpace(headerVal) == "" || etag == "" {
		return false
	}
	for _, part := range strings.Split(headerVal, ",") {
		tok := strings.TrimSpace(part)
		if tok == "*" {
			return true
		}
		tok = strings.TrimPrefix(tok, "W/")
		if tok == etag {
			return true
		}
	}
	return false
}
