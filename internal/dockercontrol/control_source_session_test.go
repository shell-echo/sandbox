package dockercontrol

import (
	"context"
	"github.com/shell-echo/sandbox-runtime/internal/fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"testing"
)

func TestControlSourceSessionCannotBeFabricated(t *testing.T) {
	var s *ControlSourceSession
	if _, e := s.Observe(context.Background()); e == nil {
		t.Fatal("nil session")
	}
	s.Close()
	var zero ControlSourceSession
	// An uninitialized exported session has no retained physical proof.
	if _, e := zero.Observe(context.Background()); e == nil {
		t.Fatal("zero session")
	}
	zero.Close()
	if _, e := PrepareControlSource(nil, nil, fdloader.StartupBinding{}); e == nil {
		t.Fatal("nil context")
	}
	if _, _, _, e := sourceSessionBinding([]byte(`{}`), fdloader.StartupBinding{}); e == nil {
		t.Fatal("fabricated declaration")
	}
}

func TestControlTrustCannotUseLegacyStoreConstructors(t *testing.T) {
	a := []securityprofile.TrustAnchor{{ID: "internal-client-ca"}}
	for _, b := range []controlStorageBinding{
		{profileSource: &securityprofile.ControlSourceReview{TrustAnchors: a}},
		{boundary: &securityprofile.ControlConsumerBoundary{Review: securityprofile.ControlSourceReview{TrustAnchors: a}}},
		{sourceService: &securityprofile.ControlServiceIdentityV1{Launch: securityprofile.ControlServiceLaunchV1{Target: securityprofile.ControlTrustTarget}}},
	} {
		if !controlTrustStorageHeld(b) {
			t.Fatal("trust mode missed")
		}
		if _, err := openSourceBoundControlStorage(context.Background(), codingBoundUnixEndpoint{path: controlStorageSocketTarget}, b, true); err == nil {
			t.Fatal("legacy Store opened")
		}
	}
	if controlTrustStorageHeld(controlStorageBinding{}) {
		t.Fatal("legacy mode changed")
	}
}
