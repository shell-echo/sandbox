package secretref

import "testing"

func TestProductProviderExecutionPurposesEnforceRoleAndTenantScope(t *testing.T) {
	purposes := []Purpose{
		PurposeProviderClientCert,
		PurposeProviderClientKey,
		PurposeAdmissionSigning,
	}
	for _, purpose := range purposes {
		valid := Binding{
			Schema:    BindingSchema,
			Kind:      KindSecret,
			Reference: Reference("secret://vault/kv/" + string(purpose)),
			Version:   "v1",
			Purpose:   purpose,
			TenantID:  SystemTenant,
			Role:      RoleProduct,
		}
		if err := valid.Validate(); err != nil {
			t.Fatalf("purpose %q valid binding rejected: %v", purpose, err)
		}
		for _, role := range []Role{RoleProvider, RoleGateway, RoleGuest, RoleBrowser, RoleDesktop} {
			badRole := valid
			badRole.Role = role
			if err := badRole.Validate(); err == nil {
				t.Fatalf("purpose %q accepted wrong role %q", purpose, role)
			}
		}
		badTenant := valid
		badTenant.TenantID = "tenant-a"
		if err := badTenant.Validate(); err == nil {
			t.Fatalf("purpose %q accepted non-system tenant", purpose)
		}
	}
}
