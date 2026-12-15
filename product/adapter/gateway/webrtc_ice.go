package productgateway

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pion/webrtc/v4"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
)

const maxTURNCredentialFileBytes int64 = 4 << 10

// BuildWebRTCICEConfig loads private mode-0600 TURN credentials and constructs
// a validated Pion webrtc.Configuration and webrtc.SettingEngine for real-time
// BrowserLive and DesktopLive GUI sessions behind NAT/firewalls.
func BuildWebRTCICEConfig(cfg config.WebRTCConfig) (webrtc.Configuration, webrtc.SettingEngine, error) {
	if err := cfg.Validate(); err != nil {
		return webrtc.Configuration{}, webrtc.SettingEngine{}, err
	}
	var servers []webrtc.ICEServer
	if len(cfg.STUNServers) > 0 {
		servers = append(servers, webrtc.ICEServer{
			URLs: append([]string(nil), cfg.STUNServers...),
		})
	}
	for i, turn := range cfg.TURNServers {
		raw, err := secretfile.Read(turn.CredentialFile, maxTURNCredentialFileBytes)
		if err != nil {
			return webrtc.Configuration{}, webrtc.SettingEngine{}, fmt.Errorf("load webrtc TURN credential[%d]: unreadable private file", i)
		}
		cred := strings.TrimSpace(string(raw))
		if cred == "" {
			return webrtc.Configuration{}, webrtc.SettingEngine{}, errors.New("webrtc TURN credential file is empty")
		}
		servers = append(servers, webrtc.ICEServer{
			URLs:           append([]string(nil), turn.URLs...),
			Username:       turn.Username,
			Credential:     cred,
			CredentialType: webrtc.ICECredentialTypePassword,
		})
	}

	var engine webrtc.SettingEngine
	if cfg.ICELite {
		engine.SetLite(true)
	}
	if cfg.UDPPortMin > 0 && cfg.UDPPortMax >= cfg.UDPPortMin {
		if err := engine.SetEphemeralUDPPortRange(cfg.UDPPortMin, cfg.UDPPortMax); err != nil {
			return webrtc.Configuration{}, webrtc.SettingEngine{}, fmt.Errorf("configure webrtc UDP port range: %w", err)
		}
	}
	return webrtc.Configuration{ICEServers: servers}, engine, nil
}
