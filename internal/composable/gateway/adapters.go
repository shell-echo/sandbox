package gateway

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox/internal/composable"
)

const (
	sessionCookieName          = "sbx_slot_sess"
	accessModeHeaderName       = "X-Sandbox-Access-Mode"
	maxBannerInjectHTMLBytes   = 4 << 20
	readOnlyBannerMarkupString = `<div id="sbx-readonly-badge" role="status" aria-live="polite" style="position:fixed;top:10px;right:14px;z-index:2147483647;pointer-events:none;font-family:-apple-system,BlinkMacSystemFont,'Inter',sans-serif;font-size:11px;font-weight:700;letter-spacing:0.04em;padding:4px 10px;border-radius:999px;background:rgba(24,24,27,0.9);color:#fcd34d;border:1px solid rgba(245,158,11,0.55);box-shadow:0 2px 8px rgba(0,0,0,0.25);">READ-ONLY VIEW</div>`
)

var (
	ErrBlockedUpstreamPath = errors.New("request path is blocked by capability protocol adapter")
	ErrViewModeForbidden   = errors.New("operation is forbidden in read-only view mode")
)

// ProtocolAdapter encapsulates capability-specific HTTP/WebSocket hardening
// (path sanitization, redirect/cookie rewriting, header filtering).
type ProtocolAdapter interface {
	ValidatePath(rawPath, escapedPath string) error
	SanitizeUpstreamRequest(outReq *http.Request, slotHost string)
	SanitizeUpstreamResponse(resp *http.Response, slotOrigin string) error
}

// AdapterFor returns the reviewed ProtocolAdapter for adapterKind.
func AdapterFor(kind composable.AdapterKind) (ProtocolAdapter, bool) {
	switch kind {
	case composable.AdapterWebVSCode:
		return vscodeAdapter{}, true
	case composable.AdapterWebJupyter:
		return jupyterAdapter{}, true
	case composable.AdapterWebHTTP:
		return webHTTPAdapter{}, true
	default:
		return nil, false
	}
}

func validateCleanURLPath(rawPath, escapedPath string) error {
	if strings.ContainsAny(rawPath, "\x00\\\r\n") || strings.ContainsAny(escapedPath, "\x00\\\r\n") {
		return ErrBlockedUpstreamPath
	}
	lowerEscaped := strings.ToLower(escapedPath)
	// Reject single- or double-encoded dot-segments, path separators, and nested
	// percent encoding (%25) used to confuse downstream path normalization (P1-11).
	if strings.Contains(lowerEscaped, "%2e") || strings.Contains(lowerEscaped, "%2f") ||
		strings.Contains(lowerEscaped, "%5c") || strings.Contains(lowerEscaped, "%25") {
		return ErrBlockedUpstreamPath
	}
	if !strings.HasPrefix(rawPath, "/") {
		return ErrBlockedUpstreamPath
	}
	cleaned := path.Clean(rawPath)
	if strings.HasPrefix(cleaned, "..") || strings.Contains(rawPath, "/../") || strings.HasSuffix(rawPath, "/..") {
		return ErrBlockedUpstreamPath
	}
	return nil
}

func stripUntrustedForwardHeaders(h http.Header) {
	for _, key := range []string{
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Forwarded-Port",
		"X-Real-Ip",
		"Forwarded",
		accessModeHeaderName,
	} {
		h.Del(key)
	}
}

// enforceViewPolicy applies the compiled declarative ViewAccessPolicy uniformly
// across built-in and future Web capability extensions whenever a browser
// session is in AccessModeView.
func enforceViewPolicy(r *http.Request, isWS bool, policy composable.ViewAccessPolicy) error {
	if isWS && !policy.AllowWebSocket {
		return ErrViewModeForbidden
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	allowedMethods := policy.AllowMethods
	if len(allowedMethods) == 0 {
		allowedMethods = []string{"GET", "HEAD", "OPTIONS"}
	}
	if !slices.Contains(allowedMethods, method) {
		return ErrViewModeForbidden
	}
	cleaned := strings.ToLower(path.Clean(r.URL.Path))
	rawLower := strings.ToLower(r.URL.Path)
	for _, rawPrefix := range policy.DenyPathPrefixes {
		prefix := strings.TrimSpace(rawPrefix)
		if prefix == "" {
			continue
		}
		lowerPrefix := strings.ToLower(prefix)
		normPrefix := strings.ToLower(path.Clean(prefix))
		if cleaned == normPrefix || strings.HasPrefix(cleaned, normPrefix+"/") ||
			(strings.HasSuffix(lowerPrefix, "/") && strings.HasPrefix(rawLower, lowerPrefix)) {
			return ErrViewModeForbidden
		}
	}
	return nil
}

// injectReadOnlyBanner appends a zero-script, CSP-safe read-only status badge
// to uncompressed 200 OK inline HTML documents served to view-mode sessions.
// It skips HEAD requests, non-200 responses (such as 206 Partial Content),
// attachment downloads, compressed payloads, and oversized bodies.
func injectReadOnlyBanner(resp *http.Response) error {
	if resp == nil || resp.Body == nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	if resp.Request != nil && strings.EqualFold(resp.Request.Method, http.MethodHead) {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "text/html") {
		return nil
	}
	if disp := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Disposition"))); strings.HasPrefix(disp, "attachment") {
		return nil
	}
	for _, encHdr := range resp.Header.Values("Content-Encoding") {
		for _, tok := range strings.Split(encHdr, ",") {
			t := strings.TrimSpace(tok)
			if t != "" && !strings.EqualFold(t, "identity") {
				return nil
			}
		}
	}
	if resp.ContentLength > maxBannerInjectHTMLBytes {
		return nil
	}
	limited := io.LimitReader(resp.Body, maxBannerInjectHTMLBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxBannerInjectHTMLBytes {
		// Restore original stream without altering oversized HTML bodies.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(raw), resp.Body),
			Closer: resp.Body,
		}
		return nil
	}
	_ = resp.Body.Close()

	badge := []byte(readOnlyBannerMarkupString)
	var out []byte
	if idx := lastIndexASCIIFold(raw, []byte("</body>")); idx >= 0 {
		out = make([]byte, 0, len(raw)+len(badge))
		out = append(out, raw[:idx]...)
		out = append(out, badge...)
		out = append(out, raw[idx:]...)
	} else if idx := lastIndexASCIIFold(raw, []byte("</html>")); idx >= 0 {
		out = make([]byte, 0, len(raw)+len(badge))
		out = append(out, raw[:idx]...)
		out = append(out, badge...)
		out = append(out, raw[idx:]...)
	} else {
		out = append(raw, badge...)
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.TransferEncoding = nil
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("ETag")
	return nil
}

// lastIndexASCIIFold finds the last occurrence of an ASCII lowercase needle in
// haystack using byte-for-byte ASCII case folding so multi-byte UTF-8 runes
// never shift byte offsets.
func lastIndexASCIIFold(haystack, lowerNeedle []byte) int {
	nLen := len(lowerNeedle)
	if nLen == 0 || len(haystack) < nLen {
		return -1
	}
	for i := len(haystack) - nLen; i >= 0; i-- {
		match := true
		for j := 0; j < nLen; j++ {
			b := haystack[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func sanitizeSetCookiesAndLocation(resp *http.Response, slotOrigin string) {
	// 1. Rewrite Location to block cross-origin open redirects from upstream
	// and re-validate the final Location value fail-closed (P1-11). Multiple
	// Location headers or empty-first-value tricks are always stripped.
	if locs := resp.Header.Values("Location"); len(locs) > 0 {
		rewritten := ""
		if len(locs) == 1 {
			loc := locs[0]
			if loc != "" && !strings.ContainsAny(loc, "\x00\r\n\\") && !strings.HasPrefix(loc, "//") {
				if parsed, err := url.Parse(loc); err == nil {
					if parsed.IsAbs() {
						targetOrigin := strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
						if targetOrigin == strings.ToLower(slotOrigin) {
							rewritten = loc
						} else {
							p := parsed.Path
							if p == "" || !strings.HasPrefix(p, "/") {
								p = "/"
							}
							parsed.Scheme = ""
							parsed.Host = ""
							parsed.User = nil
							parsed.Path = p
							rewritten = parsed.String()
						}
					} else if strings.HasPrefix(parsed.Path, "/") && parsed.Host == "" && parsed.Scheme == "" {
						rewritten = parsed.String()
					}
				}
			}
		}
		// Final safety check on rewritten Location: must be either exact slotOrigin
		// or a clean single-slash relative path without // or backslashes.
		validFinal := rewritten != "" && !strings.ContainsAny(rewritten, "\x00\r\n\\") &&
			((strings.HasPrefix(rewritten, "/") && !strings.HasPrefix(rewritten, "//")) ||
				strings.HasPrefix(strings.ToLower(rewritten), strings.ToLower(slotOrigin)+"/") ||
				strings.EqualFold(rewritten, slotOrigin))
		resp.Header.Del("Location")
		if validFinal {
			resp.Header.Set("Location", rewritten)
		}
	}

	// 2. Sanitize Set-Cookie headers: ALWAYS strip raw Set-Cookie headers first
	// (even if unparseable by net/http or exceeding defaultCookieMaxNum) so
	// upstream can never shadow sbx_slot_sess or inject cross-slot Domain cookies.
	if len(resp.Header.Values("Set-Cookie")) > 0 {
		cookies := resp.Cookies()
		resp.Header.Del("Set-Cookie")
		for _, ck := range cookies {
			if strings.EqualFold(ck.Name, sessionCookieName) {
				continue
			}
			ck.Domain = ""
			if ck.Path == "" || !strings.HasPrefix(ck.Path, "/") {
				ck.Path = "/"
			}
			if ck.SameSite == http.SameSiteDefaultMode || ck.SameSite == http.SameSiteNoneMode {
				ck.SameSite = http.SameSiteLaxMode
			}
			resp.Header.Add("Set-Cookie", ck.String())
		}
	}
}

// vscodeAdapter hardens code-server HTTP & WebSocket proxying.
type vscodeAdapter struct{}

func (vscodeAdapter) ValidatePath(rawPath, escapedPath string) error {
	if err := validateCleanURLPath(rawPath, escapedPath); err != nil {
		return err
	}
	// Block code-server built-in proxy endpoints defensively (case-insensitively
	// for Express routing) even though --disable-proxy is also passed at startup.
	cleaned := strings.ToLower(path.Clean(rawPath))
	if cleaned == "/proxy" || strings.HasPrefix(cleaned, "/proxy/") ||
		cleaned == "/absproxy" || strings.HasPrefix(cleaned, "/absproxy/") {
		return ErrBlockedUpstreamPath
	}
	return nil
}

func (vscodeAdapter) SanitizeUpstreamRequest(outReq *http.Request, slotHost string) {
	stripUntrustedForwardHeaders(outReq.Header)
	// Strip the Gateway session cookie so upstream JS/extensions never see it.
	stripGatewayCookie(outReq)
	outReq.Host = slotHost
}

func (vscodeAdapter) SanitizeUpstreamResponse(resp *http.Response, slotOrigin string) error {
	sanitizeSetCookiesAndLocation(resp, slotOrigin)
	return nil
}

// jupyterAdapter hardens JupyterLab HTTP, Kernel Channel WS, and Terminal WS proxying.
type jupyterAdapter struct{}

func (jupyterAdapter) ValidatePath(rawPath, escapedPath string) error {
	return validateCleanURLPath(rawPath, escapedPath)
}

func (jupyterAdapter) SanitizeUpstreamRequest(outReq *http.Request, slotHost string) {
	stripUntrustedForwardHeaders(outReq.Header)
	// Strip Gateway's own session cookie while preserving Jupyter's _xsrf cookie.
	stripGatewayCookie(outReq)
	outReq.Host = slotHost
}

func (jupyterAdapter) SanitizeUpstreamResponse(resp *http.Response, slotOrigin string) error {
	sanitizeSetCookiesAndLocation(resp, slotOrigin)
	return nil
}

// webHTTPAdapter is the generic reviewed protocol adapter for declarative
// custom Web extensions (adapter = "web-http"), automatically inheriting
// path sanitization, cookie/redirect hardening, and ViewAccessPolicy rules.
type webHTTPAdapter struct{}

func (webHTTPAdapter) ValidatePath(rawPath, escapedPath string) error {
	return validateCleanURLPath(rawPath, escapedPath)
}

func (webHTTPAdapter) SanitizeUpstreamRequest(outReq *http.Request, slotHost string) {
	stripUntrustedForwardHeaders(outReq.Header)
	stripGatewayCookie(outReq)
	outReq.Host = slotHost
}

func (webHTTPAdapter) SanitizeUpstreamResponse(resp *http.Response, slotOrigin string) error {
	sanitizeSetCookiesAndLocation(resp, slotOrigin)
	return nil
}

func stripGatewayCookie(req *http.Request) {
	cookies := req.Cookies()
	if len(cookies) == 0 {
		return
	}
	req.Header.Del("Cookie")
	for _, ck := range cookies {
		if strings.EqualFold(ck.Name, sessionCookieName) {
			continue
		}
		req.AddCookie(ck)
	}
}
