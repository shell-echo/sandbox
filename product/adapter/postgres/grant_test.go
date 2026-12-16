package productpostgres

import "testing"

func TestClassifyGrantConsumptionTransitionIsMonotonic(t *testing.T) {
	cases := []struct {
		name         string
		currentState string
		valid        bool
		expired      bool
		wantNext     string
		wantUpdate   bool
	}{
		{name: "issued valid transitions to consumed", currentState: "issued", valid: true, expired: false, wantNext: "consumed", wantUpdate: true},
		{name: "issued invalid expired transitions to expired", currentState: "issued", valid: false, expired: true, wantNext: "expired", wantUpdate: true},
		{name: "issued invalid non-expired transitions to revoked", currentState: "issued", valid: false, expired: false, wantNext: "revoked", wantUpdate: true},
		{name: "consumed replay is never overwritten", currentState: "consumed", valid: true, expired: false, wantNext: "", wantUpdate: false},
		{name: "consumed invalid replay is never overwritten", currentState: "consumed", valid: false, expired: true, wantNext: "", wantUpdate: false},
		{name: "revoked terminal state is immutable", currentState: "revoked", valid: true, expired: false, wantNext: "", wantUpdate: false},
		{name: "revoked terminal state stays revoked on invalid", currentState: "revoked", valid: false, expired: true, wantNext: "", wantUpdate: false},
		{name: "expired terminal state is immutable", currentState: "expired", valid: true, expired: false, wantNext: "", wantUpdate: false},
		{name: "expired terminal state stays expired on invalid", currentState: "expired", valid: false, expired: true, wantNext: "", wantUpdate: false},
		{name: "unknown state is never updated", currentState: "unexpected", valid: true, expired: false, wantNext: "", wantUpdate: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotNext, gotUpdate := classifyGrantConsumptionTransition(tc.currentState, tc.valid, tc.expired)
			if gotNext != tc.wantNext || gotUpdate != tc.wantUpdate {
				t.Fatalf("classifyGrantConsumptionTransition(%q, valid=%t, expired=%t) = (%q, %t); want (%q, %t)",
					tc.currentState, tc.valid, tc.expired, gotNext, gotUpdate, tc.wantNext, tc.wantUpdate)
			}
		})
	}
}
