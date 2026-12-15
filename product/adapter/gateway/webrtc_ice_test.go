package productgateway

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox-runtime/config"
)

func TestBuildWebRTCICEConfigLoadsPrivateTURNCredentialsAndRejectsWorldReadable(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "turn.secret")
	if err := os.WriteFile(credPath, []byte("super-secret-turn-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	webrtcCfg, _, err := BuildWebRTCICEConfig(config.WebRTCConfig{
		STUNServers: []string{"stun:stun.example.org:3478"},
		TURNServers: []config.WebRTCTURNServer{
			{URLs: []string{"turns:turn.example.org:5349"}, Username: "sandbox", CredentialFile: credPath},
		},
		ICELite:    true,
		UDPPortMin: 52000,
		UDPPortMax: 52050,
	})
	if err != nil {
		t.Fatalf("BuildWebRTCICEConfig: %v", err)
	}
	if len(webrtcCfg.ICEServers) != 2 {
		t.Fatalf("got %d ICE servers, want 2", len(webrtcCfg.ICEServers))
	}
	if webrtcCfg.ICEServers[1].Credential != "super-secret-turn-password" {
		t.Fatal("TURN credential mismatch")
	}

	// World-readable TURN secret must fail closed.
	if err := os.Chmod(credPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildWebRTCICEConfig(config.WebRTCConfig{
		TURNServers: []config.WebRTCTURNServer{
			{URLs: []string{"turns:turn.example.org:5349"}, Username: "sandbox", CredentialFile: credPath},
		},
	}); err == nil {
		t.Fatal("expected error for 0644 TURN credential file")
	}
}
