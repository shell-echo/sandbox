package cmd

import (
	"testing"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestProviderContractSelectionKeepsThreeInstancesDistinct(t *testing.T) {
	for _, item := range []struct {
		profile config.ProviderProcessProfile
		name    string
		edge    string
	}{
		{config.ProviderProcessCodingShellProfile, "provider-runtime", securityprofile.ProductProviderContractEdgeID},
		{config.ProviderProcessDesktopProfile, "provider-desktop-runtime", securityprofile.ProductProviderDesktopContractEdgeID},
		{config.ProviderProcessBrowserProfile, "provider-browser-runtime", securityprofile.ProductProviderBrowserContractEdgeID},
		{"unknown", "", ""},
	} {
		name, edge := providerContractSelection(item.profile)
		if name != item.name || edge != item.edge {
			t.Fatalf("Provider profile %q selected %q/%q", item.profile, name, edge)
		}
	}
}
