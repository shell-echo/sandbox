package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// WebRTCTURNServer configures one TURN relay using a private 0600 credential
// file so relay secrets never appear in TOML or environment variables.
type WebRTCTURNServer struct {
	URLs           []string `mapstructure:"urls" toml:"urls"`
	Username       string   `mapstructure:"username" toml:"username"`
	CredentialFile string   `mapstructure:"credential_file" toml:"credential_file"`
}

// WebRTCConfig configures ICE/STUN/TURN NAT traversal and media encoding caps
// for real-time BrowserLive and DesktopLive GUI streaming.
type WebRTCConfig struct {
	STUNServers    []string           `mapstructure:"stun_servers" toml:"stun_servers"`
	TURNServers    []WebRTCTURNServer `mapstructure:"turn_servers" toml:"turn_servers"`
	ICELite        bool               `mapstructure:"ice_lite" toml:"ice_lite"`
	UDPPortMin     uint16             `mapstructure:"udp_port_min" toml:"udp_port_min"`
	UDPPortMax     uint16             `mapstructure:"udp_port_max" toml:"udp_port_max"`
	MaxFPS         int                `mapstructure:"max_fps" toml:"max_fps"`
	MaxBitrateKbps int                `mapstructure:"max_bitrate_kbps" toml:"max_bitrate_kbps"`
}

// WebRTC holds the committed WebRTC GUI streaming configuration.
var WebRTC = defaultWebRTCConfig()

func defaultWebRTCConfig() *WebRTCConfig {
	return &WebRTCConfig{
		MaxFPS:         30,
		MaxBitrateKbps: 2500,
	}
}

func init() {
	register(func(v *viper.Viper) (commit, error) {
		if err := bindEnvDefaults(v, "webrtc", defaultWebRTCConfig()); err != nil {
			return nil, fmt.Errorf("bind config %q: %w", "webrtc", err)
		}
		var wrap struct {
			WebRTC WebRTCConfig `mapstructure:"webrtc"`
		}
		if err := v.Unmarshal(&wrap); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", "webrtc", err)
		}
		cfg := wrap.WebRTC
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return func() error {
			WebRTC = &cfg
			return nil
		}, nil
	})
}

// Validate enforces safe ICE/STUN/TURN URLs, UDP port ranges, and bitrate caps.
func (c WebRTCConfig) Validate() error {
	for _, raw := range c.STUNServers {
		u := strings.TrimSpace(raw)
		if !strings.HasPrefix(u, "stun:") && !strings.HasPrefix(u, "stuns:") {
			return fmt.Errorf("webrtc.stun_servers entry %q must start with stun: or stuns:", raw)
		}
	}
	for i, turn := range c.TURNServers {
		if len(turn.URLs) == 0 {
			return fmt.Errorf("webrtc.turn_servers[%d].urls is required", i)
		}
		for _, raw := range turn.URLs {
			u := strings.TrimSpace(raw)
			if !strings.HasPrefix(u, "turn:") && !strings.HasPrefix(u, "turns:") {
				return fmt.Errorf("webrtc.turn_servers[%d] URL %q must start with turn: or turns:", i, raw)
			}
		}
		if strings.TrimSpace(turn.Username) == "" || strings.TrimSpace(turn.CredentialFile) == "" {
			return fmt.Errorf("webrtc.turn_servers[%d] requires username and credential_file", i)
		}
	}
	if (c.UDPPortMin != 0 || c.UDPPortMax != 0) && (c.UDPPortMin < 1024 || c.UDPPortMax < c.UDPPortMin) {
		return errors.New("webrtc udp_port_min/udp_port_max must be >= 1024 with min <= max")
	}
	if c.MaxFPS != 0 && (c.MaxFPS < 1 || c.MaxFPS > 60) {
		return errors.New("webrtc.max_fps must be between 1 and 60")
	}
	if c.MaxBitrateKbps != 0 && (c.MaxBitrateKbps < 128 || c.MaxBitrateKbps > 8000) {
		return errors.New("webrtc.max_bitrate_kbps must be between 128 and 8000")
	}
	return nil
}
