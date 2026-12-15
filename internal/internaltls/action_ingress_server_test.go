package internaltls

import (
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestBrowserActionIngressServerRejectsProviderEdgeSelection(t *testing.T) {
	for _, edge := range []string{"", securityprofile.GatewayProviderPrivateEdgeID,
		securityprofile.BrowserActionIngressProviderPrivateEdgeID, securityprofile.ProductProviderBrowserContractEdgeID} {
		if config, probe, peer, guard, err := BrowserActionIngressServer(securityprofile.Profile{}, ProviderServerAuthority{EdgeID: edge}); err == nil || config != nil || probe != nil || peer != "" || guard != nil {
			t.Fatalf("action ingress accepted a Provider listener edge %q", edge)
		}
	}
}
