package terminalcleanup

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/workloadcredentialv2"
	"github.com/shell-echo/sandbox-runtime/internal/workloadpki"
)

func terminalPlanFixture(t *testing.T) (string, securityprofile.Profile, securityprofile.PeerCRLSources,
	workloadpki.Ledger, workloadcredentialv2.Ledger, time.Time) {
	t.Helper()
	runID := strings.Repeat("a", 32)
	now := time.Date(2026, time.October, 1, 12, 0, 0, 0, time.UTC)
	profile := securityprofile.Profile{ProfileDigest: "sha256:" + strings.Repeat("c", 64),
		EnvironmentDigest:      "sha256:" + strings.Repeat("d", 64),
		PrincipalProfileDigest: "sha256:" + strings.Repeat("e", 64)}
	identities, err := securityprofile.Slice6DesiredAuthorizationPrincipals(runID,
		profile.EnvironmentDigest, profile.PrincipalProfileDigest)
	if err != nil {
		t.Fatal(err)
	}
	certificate := identities["certificate-controller"]
	credential := identities["workload-credential-controller"]
	profile.Principals = []securityprofile.Principal{
		{Name: "certificate-controller", AuthorizationPrincipal: &certificate},
		{Name: "workload-credential-controller", AuthorizationPrincipal: &credential},
	}
	profile.CertificateController = securityprofile.CertificateControllerAuthority{
		ManagedPolicyID: "certificate-controller-vault", CredentialController: securityprofile.CredentialControllerManagedAuthority{
			PolicyID: "credential-controller-vault"}}
	sources := securityprofile.PeerCRLSources{Sources: []securityprofile.PeerCRLSource{{ID: "general", Mount: "pki",
		IssuerID: "00000000-0000-0000-0000-000000000001", IssuerDigest: "sha256:" + strings.Repeat("f", 64)}}}
	quiesced := now.Add(-time.Minute)
	issueTime := quiesced.Add(-time.Minute)
	serial := func(character string) string {
		return strings.TrimSuffix(strings.Repeat(character+character+":", 8), ":")
	}
	certificateLedger := workloadpki.Ledger{Schema: workloadpki.LedgerSchema, Revision: 5, QuiescedAt: &quiesced,
		Certificates: []workloadpki.CertificateRecord{
			{Serial: serial("a"), AgentID: certificate.Name, RequesterDigest: certificate.Digest(),
				PolicyID: profile.CertificateController.ManagedPolicyID, Principal: certificate.Name,
				SubjectDigest: certificate.Digest(), IssuerRevision: "vault-pki-1",
				CertificateDigest: "sha256:" + strings.Repeat("1", 64),
				NotBefore:         issueTime.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), IssuedAt: issueTime, State: "active"},
			{Serial: serial("b"), AgentID: credential.Name, RequesterDigest: credential.Digest(),
				PolicyID: profile.CertificateController.CredentialController.PolicyID, Principal: credential.Name,
				SubjectDigest: credential.Digest(), IssuerRevision: "vault-pki-1",
				CertificateDigest: "sha256:" + strings.Repeat("2", 64),
				NotBefore:         issueTime.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), IssuedAt: issueTime, State: "active"},
		}}
	credentialLedger := workloadcredentialv2.Ledger{Schema: workloadcredentialv2.LedgerSchema, Revision: 4, QuiescedAt: &quiesced,
		Leases: []workloadcredentialv2.LeaseRecord{{LeaseID: "lease2_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Principal: certificate, PrincipalDigest: certificate.Digest(), Purpose: secretref.PurposeWorkloadCredential,
			PolicyID: "credential-certificate-controller", PolicyDigest: "sha256:" + strings.Repeat("3", 64),
			BackendID: "vault-primary", BackendPolicy: "certificate-controller-pki",
			BindingDigest: "sha256:" + strings.Repeat("4", 64), BackendLeaseID: "accessor-certificate",
			CredentialDigest: "sha256:" + strings.Repeat("5", 64), IssuedAt: issueTime,
			ExpiresAt: now.Add(10 * time.Minute), Revision: 1, Renewable: true, State: "active"}}}
	return runID, profile, sources, certificateLedger, credentialLedger, now
}

func TestBuildTerminalPlanBindsRunLedgersAndExactTargets(t *testing.T) {
	runID, profile, sources, certificateLedger, credentialLedger, now := terminalPlanFixture(t)
	certificateDocument, err := json.Marshal(certificateLedger)
	if err != nil {
		t.Fatal(err)
	}
	credentialDocument, err := json.Marshal(credentialLedger)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := buildVerified(runID, profile, sources, certificateDocument, credentialDocument, "accessor-management", now)
	if err != nil || plan.Validate() != nil || plan.RunID != runID || plan.ProfileDigest != profile.ProfileDigest ||
		len(plan.Certificates) != 2 || len(plan.Tokens) != 2 || plan.Digest == "" ||
		plan.GeneralIssuerID != sources.Sources[0].IssuerID {
		t.Fatalf("terminal plan = %+v, %v", plan, err)
	}
	for name, mutate := range map[string]func(){
		"wrong run":                func() { runID = strings.Repeat("b", 32) },
		"missing certificate hold": func() { certificateLedger.QuiescedAt = nil },
		"missing credential hold":  func() { credentialLedger.QuiescedAt = nil },
		"unknown certificate":      func() { certificateLedger.Certificates[0].PolicyID = "unknown" },
		"cross owner": func() {
			certificateLedger.Certificates[0].SubjectDigest = profile.Principals[1].AuthorizationPrincipal.Digest()
		},
		"duplicate serial":    func() { certificateLedger.Certificates[1].Serial = certificateLedger.Certificates[0].Serial },
		"new post-hold issue": func() { certificateLedger.Certificates[0].IssuedAt = now },
		"unknown accessor":    func() { credentialLedger.Leases[0].BackendLeaseID = "accessor-management" },
		"unbound token":       func() { credentialLedger.Leases[0].PolicyID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			id, p, s, certificates, credentials, moment := terminalPlanFixture(t)
			runID, profile, sources, certificateLedger, credentialLedger, now = id, p, s, certificates, credentials, moment
			mutate()
			certificateDocument, _ := json.Marshal(certificateLedger)
			credentialDocument, _ := json.Marshal(credentialLedger)
			if _, err := buildVerified(runID, profile, sources, certificateDocument, credentialDocument, "accessor-management", now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid plan accepted: %v", err)
			}
		})
	}
	runID, profile, sources, certificateLedger, credentialLedger, now = terminalPlanFixture(t)
	certificateDocument, _ = json.Marshal(certificateLedger)
	credentialDocument, _ = json.Marshal(credentialLedger)
	if _, err := buildVerified(runID, profile, sources, append(certificateDocument, ' '), credentialDocument,
		"accessor-management", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("noncanonical ledger accepted: %v", err)
	}
}

func TestBuildTerminalPlanRejectsPendingPreviousAccessorOverlap(t *testing.T) {
	for _, terminal := range []bool{true, false} {
		for _, mutation := range []struct {
			name       string
			accessor   bool
			revokeTime bool
			wantValid  bool
		}{
			{name: "clean", wantValid: true},
			{name: "previous_accessor_only", accessor: true},
			{name: "previous_time_only", revokeTime: true},
			{name: "previous_accessor_and_time", accessor: true, revokeTime: true},
		} {
			name := "nonterminal_revoked/"
			if terminal {
				name = "terminal_active/"
			}
			t.Run(name+mutation.name, func(t *testing.T) {
				runID, profile, sources, certificates, credentials, now := terminalPlanFixture(t)
				index := 0
				if !terminal {
					record := credentials.Leases[0]
					record.PolicyID = "other-revoked-credential"
					record.LeaseID = "lease2_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
					record.BackendLeaseID = "accessor-other-revoked"
					record.State = "revoked"
					record.RevokedAt = now.Add(-30 * time.Second)
					credentials.Leases = append(credentials.Leases, record)
					index = 1
				}
				if mutation.accessor {
					credentials.Leases[index].PreviousBackendLeaseID = "accessor-previous-unreconciled"
				}
				if mutation.revokeTime {
					credentials.Leases[index].PreviousRevokeAt = now.Add(time.Minute)
				}
				certificateRaw, err := json.Marshal(certificates)
				if err != nil {
					t.Fatal(err)
				}
				credentialRaw, err := json.Marshal(credentials)
				if err != nil {
					t.Fatal(err)
				}
				_, err = buildVerified(runID, profile, sources, certificateRaw, credentialRaw,
					"accessor-management", now)
				if (err == nil) != mutation.wantValid {
					t.Fatalf("pending previous accessor admission drift: %v", err)
				}
			})
		}
	}
}
