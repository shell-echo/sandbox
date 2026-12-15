package cdpfence

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// InspectionTier controls which Chrome DevTools Protocol (CDP) inspection
// methods are permitted through the fenced Browser ingress.
type InspectionTier string

const (
	// TierAutomation (Tier 0) allows only closed high-level automation profiles
	// and rejects raw DevTools inspection methods.
	TierAutomation InspectionTier = "browser.automation"
	// TierReadOnlyInspect (Tier 1) allows read-only Elements/DOM, CSS, Console,
	// Sources, and redacted Network metadata without script evaluation or mutation.
	TierReadOnlyInspect InspectionTier = "browser.inspect.readonly"
	// TierFullDevTools (Tier 2) allows full interactive Chrome DevTools while
	// still blocking host/browser-escape domains and local scheme pivots.
	TierFullDevTools InspectionTier = "browser.devtools.full"

	RedactedPlaceholder       = "[REDACTED]"
	DefaultInspectBufferLimit = 200
	MaxInspectBufferLimit     = 1000
	maxInspectTextBytes       = 4096
)

var (
	ErrInspectionTierInvalid = errors.New("invalid CDP inspection tier")
	ErrCDPMethodDenied       = errors.New("CDP method denied by inspection policy")
	ErrCDPNavigationScheme   = errors.New("CDP navigation scheme denied by inspection policy")
)

var tier1ReadOnlyMethods = map[string]struct{}{
	// Elements / DOM (strictly read-only)
	"DOM.enable":            {},
	"DOM.disable":           {},
	"DOM.getDocument":       {},
	"DOM.describeNode":      {},
	"DOM.querySelector":     {},
	"DOM.querySelectorAll":  {},
	"DOM.getOuterHTML":      {},
	"DOM.getAttributes":     {},
	"DOM.getBoxModel":       {},
	"DOM.requestChildNodes": {},
	// Styles / CSS (strictly read-only)
	"CSS.enable":                  {},
	"CSS.disable":                 {},
	"CSS.getComputedStyleForNode": {},
	"CSS.getMatchedStylesForNode": {},
	"CSS.getInlineStylesForNode":  {},
	// Console / Log (event subscription only; no Runtime.evaluate)
	"Runtime.enable":  {},
	"Runtime.disable": {},
	"Log.enable":      {},
	"Log.disable":     {},
	// Sources (read-only script discovery & source viewing; no mutation/eval)
	"Debugger.enable":          {},
	"Debugger.disable":         {},
	"Debugger.getScriptSource": {},
	// Network (metadata & waterfall; headers redacted before delivery; no cookie APIs)
	"Network.enable":  {},
	"Network.disable": {},
	// Page structure (read-only)
	"Page.enable":          {},
	"Page.getFrameTree":    {},
	"Page.getResourceTree": {},
}

var tier2DeniedDomainPrefixes = []string{
	"Browser.",
	"SystemInfo.",
	"IO.",
	"Memory.simulatePressureNotification",
	"Target.createBrowserContext",
	"Target.disposeBrowserContext",
	"Target.setAutoAttach",
	"Target.setDiscoverTargets",
	"Page.setDownloadBehavior",
	"Storage.getCookies",
	"Network.getAllCookies",
	"Security.setIgnoreCertificateErrors",
}

var sensitiveHeaderKeys = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
	"x-session-token":     {},
	"x-access-token":      {},
	"api-key":             {},
	"apikey":              {},
}

var blockedNavigationSchemes = []string{
	"file:",
	"chrome:",
	"chrome-extension:",
	"devtools:",
	"view-source:",
}

// InspectionPolicy enforces method-level and scheme-level CDP filtering for a
// given InspectionTier. It fails closed on unknown tiers or malformed frames.
type InspectionPolicy struct {
	tier InspectionTier
}

// NewInspectionPolicy validates and constructs an InspectionPolicy.
func NewInspectionPolicy(tier InspectionTier) (InspectionPolicy, error) {
	switch tier {
	case TierAutomation, TierReadOnlyInspect, TierFullDevTools:
		return InspectionPolicy{tier: tier}, nil
	default:
		return InspectionPolicy{}, ErrInspectionTierInvalid
	}
}

// Tier returns the configured InspectionTier.
func (p InspectionPolicy) Tier() InspectionTier {
	return p.tier
}

// AuthorizeMethod decides whether a raw CDP method + optional JSON params are
// permitted under this policy. Unknown tiers fail closed.
func (p InspectionPolicy) AuthorizeMethod(method string, params json.RawMessage) error {
	method = strings.TrimSpace(method)
	if method == "" || strings.ContainsAny(method, " \r\n\t") {
		return ErrCDPMethodDenied
	}

	switch p.tier {
	case TierAutomation:
		return ErrCDPMethodDenied

	case TierReadOnlyInspect:
		if _, ok := tier1ReadOnlyMethods[method]; !ok {
			return ErrCDPMethodDenied
		}
		return nil

	case TierFullDevTools:
		for _, denied := range tier2DeniedDomainPrefixes {
			if method == denied || (strings.HasSuffix(denied, ".") && strings.HasPrefix(method, denied)) {
				return ErrCDPMethodDenied
			}
		}
		if method == "Page.navigate" || method == "Target.createTarget" {
			if err := checkNavigationURL(params); err != nil {
				return err
			}
		}
		return nil

	default:
		return ErrInspectionTierInvalid
	}
}

// AuthorizeCDPFrame decodes a JSON-RPC CDP request frame and validates its
// method and parameters against the policy.
func (p InspectionPolicy) AuthorizeCDPFrame(frame []byte) error {
	var msg struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(frame, &msg); err != nil {
		return ErrCDPMethodDenied
	}
	return p.AuthorizeMethod(msg.Method, msg.Params)
}

func checkNavigationURL(params json.RawMessage) error {
	if len(params) == 0 {
		return nil
	}
	var obj struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(params, &obj); err != nil {
		return ErrCDPMethodDenied
	}
	lower := strings.ToLower(strings.TrimSpace(obj.URL))
	for _, scheme := range blockedNavigationSchemes {
		if strings.HasPrefix(lower, scheme) {
			return ErrCDPNavigationScheme
		}
	}
	return nil
}

// IsSensitiveHeader reports whether a header name holds credentials, cookies,
// or session tokens that must be redacted before leaving the private boundary.
func IsSensitiveHeader(name string) bool {
	k := strings.ToLower(strings.TrimSpace(name))
	if _, ok := sensitiveHeaderKeys[k]; ok {
		return true
	}
	return strings.Contains(k, "token") || strings.Contains(k, "secret") || strings.Contains(k, "cookie")
}

// RedactHeaders returns a copy of headers with sensitive values replaced by
// RedactedPlaceholder.
func RedactHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if IsSensitiveHeader(k) {
			out[k] = RedactedPlaceholder
		} else {
			out[k] = v
		}
	}
	return out
}

// RedactCDPPayload recursively redacts sensitive header maps (`headers`,
// `requestHeaders`, `responseHeaders`) inside a JSON CDP event or response.
// Invalid JSON fails closed by returning nil, false.
func RedactCDPPayload(raw []byte) ([]byte, bool) {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, false
	}
	redactAny(parsed, false)
	out, err := json.Marshal(parsed)
	if err != nil {
		return nil, false
	}
	return out, true
}

func redactAny(node any, insideHeaders bool) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			lower := strings.ToLower(k)
			if insideHeaders {
				if IsSensitiveHeader(k) {
					v[k] = RedactedPlaceholder
				}
				continue
			}
			if lower == "headers" || lower == "requestheaders" || lower == "responseheaders" {
				redactAny(child, true)
				continue
			}
			if lower == "headerstext" {
				if s, ok := child.(string); ok {
					v[k] = redactHeadersText(s)
				}
				continue
			}
			redactAny(child, false)
		}
	case []any:
		for _, item := range v {
			redactAny(item, false)
		}
	}
}

func redactHeadersText(raw string) string {
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := line[:colon]
		if IsSensitiveHeader(name) {
			suffix := ""
			if strings.HasSuffix(line, "\r") {
				suffix = "\r"
			}
			lines[i] = name + ": " + RedactedPlaceholder + suffix
		}
	}
	return strings.Join(lines, "\n")
}

// ConsoleEntry is a bounded, sanitized browser console or exception record.
type ConsoleEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`
	Text      string    `json:"text"`
	Source    string    `json:"source,omitempty"`
}

// NetworkEntry is a bounded, header-redacted browser HTTP request record.
type NetworkEntry struct {
	RequestID       string            `json:"request_id"`
	Timestamp       time.Time         `json:"timestamp"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	ResourceType    string            `json:"resource_type,omitempty"`
	Status          int               `json:"status"`
	MimeType        string            `json:"mime_type,omitempty"`
	DurationMS      float64           `json:"duration_ms"`
	EncodedBytes    int64             `json:"encoded_bytes"`
	Failed          bool              `json:"failed,omitempty"`
	ErrorText       string            `json:"error_text,omitempty"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
}

// InspectionBuffer stores bounded ring buffers of sanitized Console and Network
// events for both human Inspector panels and AI Agent debugging tools.
type InspectionBuffer struct {
	mu      sync.RWMutex
	limit   int
	console []ConsoleEntry
	network []NetworkEntry
}

// NewInspectionBuffer constructs a bounded InspectionBuffer clamped to [1, MaxInspectBufferLimit].
func NewInspectionBuffer(limit int) *InspectionBuffer {
	if limit <= 0 {
		limit = DefaultInspectBufferLimit
	}
	if limit > MaxInspectBufferLimit {
		limit = MaxInspectBufferLimit
	}
	return &InspectionBuffer{
		limit:   limit,
		console: make([]ConsoleEntry, 0, min(limit, 32)),
		network: make([]NetworkEntry, 0, min(limit, 32)),
	}
}

// AddConsole appends a console entry, truncating oversized text and evicting the
// oldest entry when the buffer is full.
func (b *InspectionBuffer) AddConsole(entry ConsoleEntry) {
	if len(entry.Text) > maxInspectTextBytes {
		entry.Text = entry.Text[:maxInspectTextBytes] + "...[truncated]"
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.console) >= b.limit {
		copy(b.console, b.console[1:])
		b.console[len(b.console)-1] = entry
		return
	}
	b.console = append(b.console, entry)
}

// UpsertNetwork records or updates a network entry with mandatory header redaction.
func (b *InspectionBuffer) UpsertNetwork(entry NetworkEntry) {
	entry.RequestHeaders = RedactHeaders(entry.RequestHeaders)
	entry.ResponseHeaders = RedactHeaders(entry.ResponseHeaders)
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.network) - 1; i >= 0; i-- {
		if b.network[i].RequestID != "" && b.network[i].RequestID == entry.RequestID {
			if len(entry.RequestHeaders) == 0 {
				entry.RequestHeaders = b.network[i].RequestHeaders
			}
			if len(entry.ResponseHeaders) == 0 {
				entry.ResponseHeaders = b.network[i].ResponseHeaders
			}
			b.network[i] = entry
			return
		}
	}
	if len(b.network) >= b.limit {
		copy(b.network, b.network[1:])
		b.network[len(b.network)-1] = entry
		return
	}
	b.network = append(b.network, entry)
}

// QueryConsole returns up to limit recent console entries filtered by optional level.
func (b *InspectionBuffer) QueryConsole(level string, limit int) []ConsoleEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	wantLevel := strings.ToLower(strings.TrimSpace(level))
	out := make([]ConsoleEntry, 0, len(b.console))
	for _, e := range b.console {
		if wantLevel != "" && strings.ToLower(e.Level) != wantLevel {
			continue
		}
		out = append(out, e)
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// QueryNetwork returns up to limit recent network entries filtered by optional
// minimum HTTP status and URL substring.
func (b *InspectionBuffer) QueryNetwork(statusMin int, urlContains string, limit int) []NetworkEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	needle := strings.ToLower(strings.TrimSpace(urlContains))
	out := make([]NetworkEntry, 0, len(b.network))
	for _, e := range b.network {
		if statusMin > 0 && e.Status < statusMin {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(e.URL), needle) {
			continue
		}
		out = append(out, e)
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// Clear empties both console and network buffers.
func (b *InspectionBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.console = b.console[:0]
	b.network = b.network[:0]
}
