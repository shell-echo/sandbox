//go:build phase6slice6gate

package productphase6gate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

type slice6V2BreakGlassActorDoc struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	PublicKey string `json:"public_key"`
}

func extractFDBytes(vault *slice6V2FDMaterialVault, deploymentName string, fd int) ([]byte, bool) {
	if vault == nil {
		return nil, false
	}
	_, files, ok := vault.MaterialFor(deploymentName)
	if !ok {
		return nil, false
	}
	for _, f := range files {
		if f.FD == fd {
			return f.Data, true
		}
	}
	return nil, false
}

func extractFDEd25519Pub(vault *slice6V2FDMaterialVault, deploymentName string, fd int) (ed25519.PublicKey, error) {
	raw, ok := extractFDBytes(vault, deploymentName, fd)
	if !ok {
		return nil, fmt.Errorf("missing FD %d for %s", fd, deploymentName)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw).Public().(ed25519.PublicKey), nil
	case ed25519.PublicKeySize:
		return ed25519.PublicKey(append([]byte(nil), raw...)), nil
	default:
		return nil, fmt.Errorf("unexpected key size %d on FD %d for %s", len(raw), fd, deploymentName)
	}
}

func setFDBytes(vault *slice6V2FDMaterialVault, deploymentName string, fd int, data []byte) error {
	if vault == nil {
		return fmt.Errorf("nil vault")
	}
	entry, ok := vault.entries[deploymentName]
	if !ok {
		return fmt.Errorf("principal %s not in FD vault", deploymentName)
	}
	for i := range entry.Files {
		if entry.Files[i].FD == fd {
			clear(entry.Files[i].Data)
			entry.Files[i].Data = append([]byte(nil), data...)
			vault.entries[deploymentName] = entry
			return nil
		}
	}
	return fmt.Errorf("FD %d not found for %s", fd, deploymentName)
}

// rebindSlice6V2ProfileCrypto updates all run-scoped Ed25519 public-key digests
// in profile to match the live in-memory private keys held in vault (plus fresh
// independent break-glass actor keys), injects the live Vault bootstrap token
// into workload-credential-controller FD3, recomputes ProfileDigest, and
// verifies the resulting ProfileV2 with Validate().
func rebindSlice6V2ProfileCrypto(
	profile *phase6security.ProfileV2,
	vault *slice6V2FDMaterialVault,
	vaultRootToken string,
) error {
	if profile == nil || vault == nil {
		return fmt.Errorf("profile and vault are required")
	}

	// 1. Break-glass controller signing key (FD3) + 11 actor keys.
	bgPub, err := extractFDEd25519Pub(vault, "break-glass-controller", 3)
	if err != nil {
		return fmt.Errorf("break-glass controller key: %w", err)
	}
	profile.BreakGlassKeyAuthority.ControllerPublicKeyDigest = phase6security.Slice6BreakGlassPublicKeyDigest(bgPub)
	actors := make([]slice6V2BreakGlassActorDoc, 0, len(profile.BreakGlassKeyAuthority.Actors))
	for i := range profile.BreakGlassKeyAuthority.Actors {
		a := &profile.BreakGlassKeyAuthority.Actors[i]
		var pub ed25519.PublicKey
		if a.Kind == "target" {
			pub, err = extractFDEd25519Pub(vault, a.Owner, 3)
			if err != nil {
				return fmt.Errorf("break-glass target actor %s (%s): %w", a.ID, a.Owner, err)
			}
		} else {
			var priv ed25519.PrivateKey
			pub, priv, err = ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return fmt.Errorf("generate break-glass actor %s: %w", a.ID, err)
			}
			clear(priv)
		}
		a.PublicKeyDigest = phase6security.Slice6BreakGlassPublicKeyDigest(pub)
		kind := a.Kind
		if kind == "target" {
			kind = "target-agent"
		}
		actors = append(actors, slice6V2BreakGlassActorDoc{
			ID:        a.ID,
			Kind:      kind,
			PublicKey: base64.RawURLEncoding.EncodeToString(pub),
		})
	}
	vault.breakGlassActors = actors

	// 2. Certificate controller response (FD4), managed request (FD6), and credential-controller request (FD5).
	ccRespPub, err := extractFDEd25519Pub(vault, "certificate-controller", 4)
	if err != nil {
		return fmt.Errorf("certificate-controller FD4: %w", err)
	}
	ccReqPub, err := extractFDEd25519Pub(vault, "certificate-controller", 6)
	if err != nil {
		return fmt.Errorf("certificate-controller FD6: %w", err)
	}
	credReqPub, err := extractFDEd25519Pub(vault, "workload-credential-controller", 5)
	if err != nil {
		return fmt.Errorf("workload-credential-controller FD5: %w", err)
	}
	profile.CertificateController.ResponsePublicKeyDigest = phase6security.CertificateControllerPublicKeyDigest(ccRespPub)
	profile.CertificateController.ManagedRequestKeyDigest = phase6security.TLSAgentRequestPublicKeyDigest(ccReqPub)
	profile.CertificateController.CredentialController.RequestKeyDigest = phase6security.TLSAgentRequestPublicKeyDigest(credReqPub)

	// 3. Inject real live Vault token into workload-credential-controller FD3.
	if vaultRootToken != "" {
		if err := setFDBytes(vault, "workload-credential-controller", 3, []byte(vaultRootToken)); err != nil {
			return fmt.Errorf("inject vault token: %w", err)
		}
	}

	// 4. All TLSAgentBindings and PostgresClientAgents request keys (FD3).
	for i := range profile.TLSAgentBindings {
		b := &profile.TLSAgentBindings[i]
		pub, err := extractFDEd25519Pub(vault, b.AgentDeployment, 3)
		if err != nil {
			return fmt.Errorf("tls agent %s FD3: %w", b.AgentDeployment, err)
		}
		b.AgentRequestKeyDigest = phase6security.TLSAgentRequestPublicKeyDigest(pub)
	}
	for i := range profile.PostgresClientAgents {
		b := &profile.PostgresClientAgents[i]
		pub, err := extractFDEd25519Pub(vault, b.AgentDeployment, 3)
		if err != nil {
			return fmt.Errorf("postgres tls agent %s FD3: %w", b.AgentDeployment, err)
		}
		b.AgentRequestKeyDigest = phase6security.TLSAgentRequestPublicKeyDigest(pub)
	}

	// 5. EgressPolicies authority keys (FD3 of each distinct egress-policy-authority-* principal).
	for i := range profile.EgressPolicies {
		dep := profile.EgressPolicies[i].Authority.DeploymentName
		egressPub, err := extractFDEd25519Pub(vault, dep, 3)
		if err != nil {
			return fmt.Errorf("egress authority %s FD3: %w", dep, err)
		}
		profile.EgressPolicies[i].Authority.PublicKeyDigest = phase6security.OperatorPublicKeyDigest(egressPub)
	}

	// 6. Recompute canonical ProfileDigest and verify fail-closed.
	profile.ProfileDigest = ""
	profile.ProfileDigest = profile.Digest()
	if err := profile.Validate(); err != nil {
		return fmt.Errorf("validate rebound ProfileV2: %w", err)
	}
	return nil
}

// prepareSlice6V2HostMountDirectories pre-creates every host bind-mount
// directory in layout with the exact restrictedunix (0710 ServerUID:ClientGID)
// or private ledger/self-socket (0700 OwnerUID:OwnerGID) ownership and mode
// required by the frozen ProfileV2.
func prepareSlice6V2HostMountDirectories(profile phase6security.ProfileV2, layout *slice6V2MountLayout) error {
	if layout == nil {
		return fmt.Errorf("nil mount layout")
	}
	principalBy := make(map[string]phase6security.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	setDir := func(storageID string, uid, gid uint32, mode os.FileMode) error {
		vol, ok := layout.BindingsByStorage[storageID]
		if !ok || vol.HostPath == "" || vol.Kind == "tmpfs" || vol.Kind == "daemon_socket" {
			return nil
		}
		if err := os.MkdirAll(vol.HostPath, mode); err != nil {
			return fmt.Errorf("mkdir %s (%s): %w", storageID, vol.HostPath, err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(vol.HostPath, int(uid), int(gid)); err != nil {
				return fmt.Errorf("chown %s (%d:%d): %w", storageID, uid, gid, err)
			}
		}
		if err := os.Chmod(vol.HostPath, mode); err != nil {
			return fmt.Errorf("chmod %s (%04o): %w", storageID, mode, err)
		}
		return nil
	}

	// Default: create all bind-mount directories with 0700 owned by their first owner (or 0755 for trust anchors / shared ro).
	for sid, vol := range layout.BindingsByStorage {
		if vol.HostPath == "" || vol.Kind == "tmpfs" || vol.Kind == "daemon_socket" {
			continue
		}
		var uid, gid uint32
		mode := os.FileMode(0o700)
		if len(vol.Owners) == 1 {
			if p, ok := principalBy[vol.Owners[0]]; ok {
				uid, gid = p.UID, p.GID
			}
		} else {
			mode = 0o755
		}
		if err := setDir(sid, uid, gid, mode); err != nil {
			return err
		}
	}

	// Break-glass 8 pairwise Unix sockets (0710 ServerUID:ClientGID).
	for _, bs := range profile.BreakGlassSockets {
		if err := setDir(bs.SocketStorageID, bs.ServerUID, bs.ClientGID, 0o710); err != nil {
			return err
		}
	}

	// Certificate controller self-socket (0700) & credential-controller socket (0710).
	cc := principalBy["certificate-controller"]
	credCtrl := principalBy["workload-credential-controller"]
	if err := setDir(profile.CertificateController.SelfSocketStorageID, cc.UID, cc.GID, 0o700); err != nil {
		return err
	}
	if err := setDir(profile.CertificateController.CredentialController.SocketStorageID, cc.UID, credCtrl.GID, 0o710); err != nil {
		return err
	}

	// TLSAgentBindings + PostgresClientAgents pairwise sockets (0710).
	applyTLS := func(b phase6security.TLSAgentBinding) error {
		agent := principalBy[b.AgentDeployment]
		subject := principalBy[b.SubjectDeployment]
		if b.ControllerSocketStorageID != "" {
			if err := setDir(b.ControllerSocketStorageID, cc.UID, agent.GID, 0o710); err != nil {
				return err
			}
		}
		if b.SocketStorageID != "" {
			if err := setDir(b.SocketStorageID, agent.UID, subject.GID, 0o710); err != nil {
				return err
			}
		}
		return nil
	}
	for _, b := range profile.TLSAgentBindings {
		if err := applyTLS(b); err != nil {
			return err
		}
	}
	for _, pg := range profile.PostgresClientAgents {
		if err := applyTLS(pg.TLSAgentBinding); err != nil {
			return err
		}
	}

	// CredentialIssuerSockets (0710 credCtrl:client) & MaterialSockets (0710 agent:owner).
	for _, cs := range profile.CredentialIssuerSockets {
		client := principalBy[cs.ClientDeployment]
		if err := setDir(cs.SocketStorageID, credCtrl.UID, client.GID, 0o710); err != nil {
			return err
		}
	}
	for _, ms := range profile.MaterialSockets {
		agent := principalBy[ms.AgentDeployment]
		owner := principalBy[ms.OwnerDeployment]
		if err := setDir(ms.SocketStorageID, agent.UID, owner.GID, 0o710); err != nil {
			return err
		}
	}

	// Egress policy authorities: socket (0710 authority:broker) + ledger (0700 authority:authority).
	for _, ep := range profile.EgressPolicies {
		auth := principalBy[ep.Authority.DeploymentName]
		broker := principalBy[ep.Broker]
		if err := setDir(ep.Authority.SocketStorageID, auth.UID, broker.GID, 0o710); err != nil {
			return err
		}
		if err := setDir(ep.Authority.LedgerStorageID, auth.UID, auth.GID, 0o700); err != nil {
			return err
		}
	}

	// Trust anchors (0755 root:root).
	for _, ta := range profile.TrustAnchors {
		if err := setDir(ta.StorageID, 0, 0, 0o755); err != nil {
			return err
		}
	}
	return nil
}
