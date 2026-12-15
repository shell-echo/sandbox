package config

import "testing"

func TestWebRTCConfigValidation(t *testing.T) {
	valid := WebRTCConfig{
		STUNServers: []string{"stun:stun.example.org:3478"},
		TURNServers: []WebRTCTURNServer{
			{URLs: []string{"turns:turn.example.org:5349"}, Username: "relay", CredentialFile: "/run/secrets/turn.key"},
		},
		ICELite:        true,
		UDPPortMin:     52000,
		UDPPortMax:     52100,
		MaxFPS:         30,
		MaxBitrateKbps: 2500,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid WebRTCConfig failed: %v", err)
	}

	cases := map[string]WebRTCConfig{
		"bad_stun":    {STUNServers: []string{"http://bad.example"}},
		"bad_turn":    {TURNServers: []WebRTCTURNServer{{URLs: []string{"stun:wrong"}, Username: "u", CredentialFile: "/x"}}},
		"missing_key": {TURNServers: []WebRTCTURNServer{{URLs: []string{"turns:ok:5349"}, Username: "u"}}},
		"bad_ports":   {UDPPortMin: 52100, UDPPortMax: 52000},
		"bad_fps":     {MaxFPS: 120},
		"bad_bitrate": {MaxBitrateKbps: 50000},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if err := tc.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}
