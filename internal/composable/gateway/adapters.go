package gateway

import (
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/shell-echo/sandbox/internal/composable"
)

const sessionCookieName = "sbx_slot_sess"

var ErrBlockedUpstreamPath = errors.New("request path is blocked by capability protocol adapter")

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
	} {
		h.Del(key)
	}
}

func sanitizeSetCookiesAndLocation(resp *http.Response, slotOrigin string) {
	// 1. Rewrite Location to block cross-origin open redirects from upstream
	// and re-validate the final Location value fail-closed (P1-11).
	if loc := resp.Header.Get("Location"); loc != "" {
		rewritten := ""
		if !strings.ContainsAny(loc, "\x00\r\n\\") && !strings.HasPrefix(loc, "//") {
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
		// Final safety check on rewritten Location: must be either exact slotOrigin
		// or a clean single-slash relative path without // or backslashes.
		validFinal := rewritten != "" && !strings.ContainsAny(rewritten, "\x00\r\n\\") &&
			((strings.HasPrefix(rewritten, "/") && !strings.HasPrefix(rewritten, "//")) ||
				strings.HasPrefix(strings.ToLower(rewritten), strings.ToLower(slotOrigin)+"/") ||
				strings.EqualFold(rewritten, slotOrigin))
		if validFinal {
			resp.Header.Set("Location", rewritten)
		} else {
			resp.Header.Del("Location")
		}
	}

	// 2. Sanitize Set-Cookie headers: never let upstream overwrite the Gateway
	// session cookie, and strip Domain attributes so cookies remain host-only
	// to this slot's isolated origin.
	cookies := resp.Cookies()
	if len(cookies) > 0 {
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
	// Block code-server built-in proxy endpoints defensively even though
	// --disable-proxy is also passed at container startup.
	cleaned := path.Clean(rawPath)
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
