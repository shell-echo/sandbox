package egressrelay

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

var (
	// ErrInvalidRequestTarget indicates a malformed, ambiguous, or unsafe request URI.
	ErrInvalidRequestTarget = errors.New("invalid request target")
	// ErrUnsafeRedirect indicates an upstream 3xx Location violated same-origin or path rules.
	ErrUnsafeRedirect = errors.New("unsafe upstream redirect location")
)

// ValidatedTarget holds the exact, safe raw path and opaque raw query extracted
// from an incoming HTTP RequestURI without lossy re-encoding.
type ValidatedTarget struct {
	RawPath  string
	RawQuery string
}

// ValidateRawRequestURI performs strict two-stage validation on a raw HTTP
// RequestURI BEFORE any URL decoding or path cleaning:
//  1. Rejects absolute-form URIs, scheme-relative paths (//), fragments (#),
//     backslashes (\), control/NUL bytes, malformed percent-encoding, double
//     encoding (%25), encoded dots/slashes/backslashes/controls (%2e/%2f/%5c),
//     empty segments (//), and dot segments (., ..).
//  2. Verifies path.Clean produces no segment changes (only preserving a single
//     trailing slash if present on a clean non-root path).
//  3. Validates rawQuery length and bytes while preserving it verbatim as opaque bytes.
func ValidateRawRequestURI(requestURI string, maxQueryBytes int) (ValidatedTarget, error) {
	if requestURI == "" {
		return ValidatedTarget{}, fmt.Errorf("%w: empty request URI", ErrInvalidRequestTarget)
	}
	if hasControlChars(requestURI) {
		return ValidatedTarget{}, fmt.Errorf("%w: control character in request URI", ErrInvalidRequestTarget)
	}
	if strings.ContainsRune(requestURI, '#') {
		return ValidatedTarget{}, fmt.Errorf("%w: fragment is forbidden in request URI", ErrInvalidRequestTarget)
	}
	if strings.ContainsRune(requestURI, '\\') {
		return ValidatedTarget{}, fmt.Errorf("%w: backslash is forbidden in request URI", ErrInvalidRequestTarget)
	}
	// Reject absolute-form URIs (http://..., https://...) and scheme-relative (//...).
	if !strings.HasPrefix(requestURI, "/") || strings.HasPrefix(requestURI, "//") {
		return ValidatedTarget{}, fmt.Errorf("%w: request URI must be an origin-form path", ErrInvalidRequestTarget)
	}

	rawPath := requestURI
	rawQuery := ""
	if idx := strings.IndexByte(requestURI, '?'); idx >= 0 {
		rawPath = requestURI[:idx]
		rawQuery = requestURI[idx+1:]
	}

	if err := validateStrictRawPath(rawPath); err != nil {
		return ValidatedTarget{}, err
	}
	if err := validateStrictRawQuery(rawQuery, maxQueryBytes); err != nil {
		return ValidatedTarget{}, err
	}
	return ValidatedTarget{
		RawPath:  rawPath,
		RawQuery: rawQuery,
	}, nil
}

func validateStrictRawPath(rawPath string) error {
	if rawPath == "" || rawPath[0] != '/' {
		return fmt.Errorf("%w: path must start with '/'", ErrInvalidRequestTarget)
	}
	if strings.Contains(rawPath, "//") {
		return fmt.Errorf("%w: empty path segment '//' is forbidden", ErrInvalidRequestTarget)
	}
	if strings.ContainsAny(rawPath, "\\#?") || hasControlChars(rawPath) {
		return fmt.Errorf("%w: forbidden character in path", ErrInvalidRequestTarget)
	}

	// Scan percent escapes in raw bytes BEFORE decoding.
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] != '%' {
			continue
		}
		if i+2 >= len(rawPath) {
			return fmt.Errorf("%w: truncated percent escape in path", ErrInvalidRequestTarget)
		}
		hi, ok1 := fromHex(rawPath[i+1])
		lo, ok2 := fromHex(rawPath[i+2])
		if !ok1 || !ok2 {
			return fmt.Errorf("%w: invalid percent escape in path", ErrInvalidRequestTarget)
		}
		decoded := (hi << 4) | lo
		// Reject encoded control chars/NUL/DEL, encoded '.', '/', '\', and
		// encoded '%' (double-encoding bypass such as %252e or %252f).
		if decoded < 0x20 || decoded == 0x7f || decoded == '.' || decoded == '/' || decoded == '\\' || decoded == '%' {
			return fmt.Errorf("%w: forbidden percent-encoded byte in path", ErrInvalidRequestTarget)
		}
		i += 2
	}

	// Reject any literal "." or ".." path segments.
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: dot segment is forbidden in path", ErrInvalidRequestTarget)
		}
	}

	// Stage 2: ensure cleaning does not alter any segment.
	cleaned := path.Clean(rawPath)
	expected := rawPath
	if len(rawPath) > 1 && strings.HasSuffix(rawPath, "/") {
		expected = strings.TrimSuffix(rawPath, "/")
	}
	if cleaned != expected {
		return fmt.Errorf("%w: non-canonical path rejected", ErrInvalidRequestTarget)
	}
	return nil
}

func validateStrictRawQuery(rawQuery string, maxQueryBytes int) error {
	if rawQuery == "" {
		return nil
	}
	if maxQueryBytes > 0 && len(rawQuery) > maxQueryBytes {
		return fmt.Errorf("%w: query exceeds %d bytes", ErrInvalidRequestTarget, maxQueryBytes)
	}
	if strings.ContainsRune(rawQuery, '#') || hasControlChars(rawQuery) {
		return fmt.Errorf("%w: forbidden character in query", ErrInvalidRequestTarget)
	}
	for i := 0; i < len(rawQuery); i++ {
		if rawQuery[i] != '%' {
			continue
		}
		if i+2 >= len(rawQuery) {
			return fmt.Errorf("%w: truncated percent escape in query", ErrInvalidRequestTarget)
		}
		hi, ok1 := fromHex(rawQuery[i+1])
		lo, ok2 := fromHex(rawQuery[i+2])
		if !ok1 || !ok2 {
			return fmt.Errorf("%w: invalid percent escape in query", ErrInvalidRequestTarget)
		}
		decoded := (hi << 4) | lo
		if decoded == 0x00 || decoded == '\r' || decoded == '\n' {
			return fmt.Errorf("%w: control percent escape in query", ErrInvalidRequestTarget)
		}
		i += 2
	}
	return nil
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// MatchPathPrefix checks whether rawPath matches prefix on a strict path segment
// boundary. For example:
//   - prefix "/v1" matches "/v1", "/v1/", "/v1/users"
//   - prefix "/v1" does NOT match "/v10" or "/v1-beta"
//   - prefix "/" matches every absolute path starting with "/".
func MatchPathPrefix(rawPath, prefix string) bool {
	if !strings.HasPrefix(rawPath, "/") || !strings.HasPrefix(prefix, "/") {
		return false
	}
	if prefix == "/" {
		return true
	}
	trimmed := strings.TrimRight(prefix, "/")
	if rawPath == trimmed {
		return true
	}
	return strings.HasPrefix(rawPath, trimmed+"/")
}

// SplitMuxPath extracts the relay name and upstream path from a pre-validated
// rawPath of the form "/relays/<name>" or "/relays/<name>/<rest>".
func SplitMuxPath(rawPath string) (relayName string, upstreamRawPath string, ok bool) {
	const base = "/relays/"
	if !strings.HasPrefix(rawPath, base) {
		return "", "", false
	}
	rest := rawPath[len(base):]
	if rest == "" {
		return "", "", false
	}
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		relayName = rest[:idx]
		upstreamRawPath = rest[idx:]
	} else {
		relayName = rest
		upstreamRawPath = "/"
	}
	if !isValidRelayName(relayName) {
		return "", "", false
	}
	return relayName, upstreamRawPath, true
}

// ValidateAndRewriteLocation enforces strict same-origin redirect hygiene for
// upstream 3xx responses. It never permits cross-origin redirects, userinfo,
// non-HTTPS absolute schemes, or unsafe paths. If the upstream returned a
// same-origin absolute URL (or relative path), it returns a rewritten local
// path (with optional localPrefix such as "/relays/<name>") preserving opaque
// raw query bytes verbatim.
func ValidateAndRewriteLocation(rawLocation string, relay *CompiledRelay, localPrefix string) (string, error) {
	loc := strings.TrimSpace(rawLocation)
	if loc == "" || hasControlChars(loc) {
		return "", fmt.Errorf("%w: empty or control-char Location", ErrUnsafeRedirect)
	}
	if strings.ContainsRune(loc, '\\') || strings.ContainsRune(loc, '#') {
		return "", fmt.Errorf("%w: forbidden character in Location", ErrUnsafeRedirect)
	}
	// Reject scheme-relative URLs (//evil.example/...)
	if strings.HasPrefix(loc, "//") {
		return "", fmt.Errorf("%w: scheme-relative Location is forbidden", ErrUnsafeRedirect)
	}

	var targetRawPath, targetRawQuery string
	if strings.HasPrefix(loc, "/") {
		// Origin-relative redirect on the same upstream.
		target, err := ValidateRawRequestURI(loc, relay.Limits.MaxQueryBytes)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnsafeRedirect, err)
		}
		targetRawPath = target.RawPath
		targetRawQuery = target.RawQuery
	} else {
		// Must be an explicit absolute URL matching the EXACT compiled HTTPS origin.
		u, err := url.Parse(loc)
		if err != nil {
			return "", fmt.Errorf("%w: parse Location: %v", ErrUnsafeRedirect, err)
		}
		if u.User != nil {
			return "", fmt.Errorf("%w: userinfo forbidden in Location", ErrUnsafeRedirect)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return "", fmt.Errorf("%w: non-https Location scheme %q", ErrUnsafeRedirect, u.Scheme)
		}
		locHost := strings.ToLower(u.Hostname())
		locPort := uint16(443)
		if ps := u.Port(); ps != "" {
			var parsed uint64
			for i := 0; i < len(ps); i++ {
				if ps[i] < '0' || ps[i] > '9' {
					return "", fmt.Errorf("%w: invalid Location port", ErrUnsafeRedirect)
				}
				parsed = parsed*10 + uint64(ps[i]-'0')
				if parsed > 65535 {
					return "", fmt.Errorf("%w: invalid Location port", ErrUnsafeRedirect)
				}
			}
			if parsed == 0 {
				return "", fmt.Errorf("%w: invalid Location port", ErrUnsafeRedirect)
			}
			locPort = uint16(parsed)
		}
		if locHost != relay.UpstreamHost || locPort != relay.UpstreamPort {
			return "", fmt.Errorf("%w: cross-origin redirect blocked", ErrUnsafeRedirect)
		}
		// Extract the exact raw path + query from loc after "https://<authority>".
		schemeEnd := strings.Index(loc, "://")
		if schemeEnd < 0 {
			return "", fmt.Errorf("%w: malformed absolute Location", ErrUnsafeRedirect)
		}
		afterScheme := loc[schemeEnd+3:]
		pathStart := strings.IndexAny(afterScheme, "/?")
		rawTarget := "/"
		if pathStart >= 0 {
			rawTarget = afterScheme[pathStart:]
			if strings.HasPrefix(rawTarget, "?") {
				rawTarget = "/" + rawTarget
			}
		}
		target, err := ValidateRawRequestURI(rawTarget, relay.Limits.MaxQueryBytes)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnsafeRedirect, err)
		}
		targetRawPath = target.RawPath
		targetRawQuery = target.RawQuery
	}

	if !relay.AllowsPath(targetRawPath) {
		return "", fmt.Errorf("%w: redirect target outside allowed_path_prefixes", ErrUnsafeRedirect)
	}

	prefix := strings.TrimRight(localPrefix, "/")
	rewritten := prefix + targetRawPath
	if targetRawQuery != "" {
		rewritten += "?" + targetRawQuery
	}
	return rewritten, nil
}
