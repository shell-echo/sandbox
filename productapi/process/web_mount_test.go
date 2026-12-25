package process

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shell-echo/sandbox/option"
)

func TestNewServerWithWebRoutesAPIWebAndProbes(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "api")
		w.WriteHeader(http.StatusOK)
	})
	web := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Handler", "web")
		w.WriteHeader(http.StatusOK)
	})
	srv, err := NewServerWithWeb(
		option.HTTP{Host: "127.0.0.1", Port: 8443},
		api,
		web,
		ReadinessFunc(func(context.Context) error { return nil }),
	)
	if err != nil {
		t.Fatalf("NewServerWithWeb: %v", err)
	}

	cases := []struct {
		path        string
		wantCode    int
		wantHandler string
	}{
		{path: "/", wantCode: http.StatusOK, wantHandler: "web"},
		{path: "/web/session", wantCode: http.StatusOK, wantHandler: "web"},
		{path: "/assets/app.js", wantCode: http.StatusOK, wantHandler: "web"},
		{path: "/api/v1/workspaces", wantCode: http.StatusOK, wantHandler: "api"},
		{path: "/livez", wantCode: http.StatusOK, wantHandler: ""},
		{path: "/readyz", wantCode: http.StatusOK, wantHandler: ""},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		srv.http.Handler.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("%s: got status %d, want %d", tc.path, rec.Code, tc.wantCode)
		}
		if got := rec.Header().Get("X-Handler"); got != tc.wantHandler {
			t.Fatalf("%s: got X-Handler %q, want %q", tc.path, got, tc.wantHandler)
		}
	}
}
