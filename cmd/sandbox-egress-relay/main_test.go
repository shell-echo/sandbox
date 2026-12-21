package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHealthcheckAndInvalidArgs(t *testing.T) {
	if err := run(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error with missing args")
	}

	dir := t.TempDir()
	secPath := filepath.Join(dir, "token.secret")
	if err := os.WriteFile(secPath, []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pick an unused loopback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listen_addr": %q,
		"drain_timeout_seconds": 2,
		"relays": [{
			"name": "example",
			"upstream_origin": "https://api.example.com",
			"allowed_methods": ["GET"],
			"allowed_path_prefixes": ["/v1"],
			"auth_type": "bearer",
			"secret_file": %q
		}]
	}`, addr, secPath)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Healthcheck before server starts must fail closed.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := healthcheck(ctx, addr); err == nil {
		t.Fatal("expected healthcheck to fail when server is not running")
	}

	// Unknown mode fails closed.
	if err := run([]string{"bogus", "--config", cfgPath}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected unsupported mode to fail")
	}
}
