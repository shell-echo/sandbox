package docker

import (
	"testing"
)

func TestBuildXdotoolArgvAndNormalizeLiveVideoOptions(t *testing.T) {
	opts, err := normalizeSlotVideoOptions(SlotVideoOptions{
		Display:        ":99",
		Width:          1281,
		Height:         721,
		MaxFPS:         60,
		MaxBitrateKbps: 9000,
	})
	if err != nil {
		t.Fatalf("normalizeSlotVideoOptions: %v", err)
	}
	if opts.Width != 1280 || opts.Height != 720 || opts.MaxFPS != 30 || opts.MaxBitrateKbps != 4000 {
		t.Fatalf("unexpected clamped video opts: %+v", opts)
	}
	if _, err := normalizeSlotVideoOptions(SlotVideoOptions{Display: ":99;id"}); err == nil {
		t.Fatal("expected shell metacharacter display to be rejected")
	}

	argv, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "pointer", Event: "click", X: 100, Y: 200, Button: 2})
	if err != nil {
		t.Fatalf("pointer click argv: %v", err)
	}
	if len(argv) != 7 || argv[0] != "/usr/bin/xdotool" || argv[6] != "3" {
		t.Fatalf("unexpected pointer argv: %v", argv)
	}

	keyArgv, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "keyboard", Event: "press", Key: "Return"})
	if err != nil {
		t.Fatalf("keyboard argv: %v", err)
	}
	if len(keyArgv) != 4 || keyArgv[2] != "--" || keyArgv[3] != "Return" {
		t.Fatalf("unexpected keyboard argv: %v", keyArgv)
	}

	if _, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "keyboard", Event: "press", Key: "Return;rm -rf /"}); err == nil {
		t.Fatal("expected unsafe keysym to be rejected")
	}
	if _, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "pointer", Event: "move", X: -1, Y: 10}); err == nil {
		t.Fatal("expected negative pointer coordinate to be rejected")
	}
}
