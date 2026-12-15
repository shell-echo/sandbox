package cdpfence

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestInspectionPolicyTiers(t *testing.T) {
	t.Parallel()

	if _, err := NewInspectionPolicy("unknown"); !errors.Is(err, ErrInspectionTierInvalid) {
		t.Fatalf("expected ErrInspectionTierInvalid, got %v", err)
	}

	// Tier 0: closed automation rejects raw DevTools methods
	t0, err := NewInspectionPolicy(TierAutomation)
	if err != nil {
		t.Fatalf("NewInspectionPolicy(TierAutomation): %v", err)
	}
	if err := t0.AuthorizeMethod("DOM.getDocument", nil); !errors.Is(err, ErrCDPMethodDenied) {
		t.Fatalf("Tier 0 must reject DOM.getDocument, got %v", err)
	}

	// Tier 1: strictly read-only inspection
	t1, err := NewInspectionPolicy(TierReadOnlyInspect)
	if err != nil {
		t.Fatalf("NewInspectionPolicy(TierReadOnlyInspect): %v", err)
	}
	allowedT1 := []string{
		"DOM.getDocument",
		"DOM.querySelectorAll",
		"CSS.getComputedStyleForNode",
		"Runtime.enable",
		"Log.enable",
		"Network.enable",
		"Debugger.getScriptSource",
		"Page.getFrameTree",
	}
	for _, m := range allowedT1 {
		if err := t1.AuthorizeMethod(m, nil); err != nil {
			t.Fatalf("Tier 1 should allow %s, got %v", m, err)
		}
	}
	deniedT1 := []string{
		"Runtime.evaluate",
		"DOM.setOuterHTML",
		"Debugger.evaluateOnCallFrame",
		"Network.getCookies",
		"Network.getAllCookies",
		"Storage.getCookies",
		"Browser.close",
		"Page.navigate",
	}
	for _, m := range deniedT1 {
		if err := t1.AuthorizeMethod(m, nil); !errors.Is(err, ErrCDPMethodDenied) {
			t.Fatalf("Tier 1 must deny %s, got %v", m, err)
		}
	}

	// Tier 2: full DevTools minus host-escape domains & blocked URL schemes
	t2, err := NewInspectionPolicy(TierFullDevTools)
	if err != nil {
		t.Fatalf("NewInspectionPolicy(TierFullDevTools): %v", err)
	}
	if err := t2.AuthorizeMethod("Runtime.evaluate", nil); err != nil {
		t.Fatalf("Tier 2 should allow Runtime.evaluate, got %v", err)
	}
	if err := t2.AuthorizeMethod("Page.navigate", json.RawMessage(`{"url":"https://example.com"}`)); err != nil {
		t.Fatalf("Tier 2 should allow https navigation, got %v", err)
	}
	for _, badURL := range []string{`{"url":"file:///etc/passwd"}`, `{"url":"chrome://settings"}`, `{"url":"devtools://devtools/bundled/inspector.html"}`} {
		if err := t2.AuthorizeMethod("Page.navigate", json.RawMessage(badURL)); !errors.Is(err, ErrCDPNavigationScheme) {
			t.Fatalf("Tier 2 must block %s, got %v", badURL, err)
		}
	}
	for _, escape := range []string{"Browser.getVersion", "SystemInfo.getInfo", "IO.read", "Page.setDownloadBehavior", "Target.createBrowserContext", "Network.getAllCookies", "Storage.getCookies"} {
		if err := t2.AuthorizeMethod(escape, nil); !errors.Is(err, ErrCDPMethodDenied) {
			t.Fatalf("Tier 2 must deny escape method %s, got %v", escape, err)
		}
	}
}

func TestAuthorizeCDPFrameFailClosed(t *testing.T) {
	t.Parallel()
	t1, _ := NewInspectionPolicy(TierReadOnlyInspect)
	if err := t1.AuthorizeCDPFrame([]byte(`not-json`)); !errors.Is(err, ErrCDPMethodDenied) {
		t.Fatalf("malformed frame must fail closed, got %v", err)
	}
	if err := t1.AuthorizeCDPFrame([]byte(`{"id":1,"method":"DOM.getDocument"}`)); err != nil {
		t.Fatalf("valid Tier 1 frame failed: %v", err)
	}
	if err := t1.AuthorizeCDPFrame([]byte(`{"id":2,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`)); !errors.Is(err, ErrCDPMethodDenied) {
		t.Fatalf("Tier 1 eval frame must be denied, got %v", err)
	}
}

func TestRedactHeadersAndCDPPayload(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
		"method": "Network.requestWillBeSent",
		"params": {
			"request": {
				"url": "https://api.example.com/v1/tasks",
				"headers": {
					"Authorization": "Bearer super-secret-jwt",
					"Cookie": "sid=abc123",
					"X-API-Key": "sk-live-999",
					"X-Custom-Token": "tok-42",
					"Content-Type": "application/json"
				}
			},
			"headersText": "GET / HTTP/1.1\r\nCookie: sid=abc123\r\nHost: example.com\r\n"
		}
	}`)

	redacted, ok := RedactCDPPayload(raw)
	if !ok {
		t.Fatalf("expected RedactCDPPayload to succeed")
	}
	s := string(redacted)
	for _, leaked := range []string{"super-secret-jwt", "sid=abc123", "sk-live-999", "tok-42"} {
		if strings.Contains(s, leaked) {
			t.Fatalf("sensitive value %q leaked in redacted payload: %s", leaked, s)
		}
	}
	if !strings.Contains(s, "application/json") || !strings.Contains(s, RedactedPlaceholder) {
		t.Fatalf("expected non-sensitive header preserved and redacted placeholder present: %s", s)
	}

	if _, ok := RedactCDPPayload([]byte(`{broken`)); ok {
		t.Fatalf("broken JSON must fail closed")
	}
}

func TestInspectionBufferBoundedConcurrentAndRedacted(t *testing.T) {
	t.Parallel()

	buf := NewInspectionBuffer(5)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			lvl := "log"
			if i%2 == 0 {
				lvl = "error"
			}
			buf.AddConsole(ConsoleEntry{Level: lvl, Text: fmt.Sprintf("msg-%d", i)})
			buf.UpsertNetwork(NetworkEntry{
				RequestID: fmt.Sprintf("req-%d", i),
				Method:    "GET",
				URL:       fmt.Sprintf("https://example.com/api/%d", i),
				Status:    200 + (i%3)*100,
				RequestHeaders: map[string]string{
					"Authorization": "Bearer secret",
					"Accept":        "application/json",
				},
			})
		}()
	}
	wg.Wait()

	allConsole := buf.QueryConsole("", 0)
	if len(allConsole) != 5 {
		t.Fatalf("expected ring buffer bound of 5 console entries, got %d", len(allConsole))
	}
	allNet := buf.QueryNetwork(0, "", 0)
	if len(allNet) != 5 {
		t.Fatalf("expected ring buffer bound of 5 network entries, got %d", len(allNet))
	}
	for _, n := range allNet {
		if n.RequestHeaders["Authorization"] != RedactedPlaceholder {
			t.Fatalf("Authorization header not redacted: %+v", n.RequestHeaders)
		}
		if n.RequestHeaders["Accept"] != "application/json" {
			t.Fatalf("Accept header corrupted: %+v", n.RequestHeaders)
		}
	}

	errsOnly := buf.QueryNetwork(400, "example.com", 10)
	for _, n := range errsOnly {
		if n.Status < 400 {
			t.Fatalf("QueryNetwork statusMin=400 returned status %d", n.Status)
		}
	}

	buf.Clear()
	if len(buf.QueryConsole("", 0)) != 0 || len(buf.QueryNetwork(0, "", 0)) != 0 {
		t.Fatalf("Clear did not reset buffers")
	}
}
