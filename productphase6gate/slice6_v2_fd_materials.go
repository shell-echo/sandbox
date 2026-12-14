//go:build phase6slice6gate

package productphase6gate

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

// slice6V2FDTargetForPrincipal maps each of the 58 UsesFDLoader ProfileV2
// principals to the exact closed target name accepted by
// phase6fdloader.SpecificationFor.
func slice6V2FDTargetForPrincipal(spec slice6V2RoleExecutionSpec) (string, bool) {
	if !spec.UsesFDLoader {
		return "", false
	}
	switch spec.ExecutionClass {
	case "composite_control":
		return "provider-docker-control-bootstrap-v1", true
	case "composite_tls_agent":
		return "workload-tls-agent", true
	default:
		if _, ok := phase6fdloader.SpecificationFor(spec.BuildTarget); ok {
			return spec.BuildTarget, true
		}
		return "", false
	}
}

type slice6V2FDMaterialEntry struct {
	Target string
	Files  []phase6fdloader.PrivateFile
}

// slice6V2FDMaterialVault holds per-run in-memory private FD 3/4/5/6 startup
// materials for all 58 phase6-fd-loader principals. Nothing is written to the
// host filesystem; call Zeroize() once startup completes to scrub key material.
type slice6V2FDMaterialVault struct {
	entries                  map[string]slice6V2FDMaterialEntry
	breakGlassActors         []slice6V2BreakGlassActorDoc
	vaultClientCerts         map[string][]byte
	peerCRLSourcesDigest     string
	scannerRuleManifest      []byte
	scannerEngineImageDigest string
}

func newSlice6V2FDMaterialVault(profile phase6security.ProfileV2, plan *slice6V2StartupPlan) (*slice6V2FDMaterialVault, error) {
	if plan == nil {
		return nil, fmt.Errorf("nil startup plan")
	}
	vault := &slice6V2FDMaterialVault{
		entries: make(map[string]slice6V2FDMaterialEntry, 60),
	}
	for _, p := range profile.Principals {
		spec, ok := plan.CatalogByName[p.Name]
		if !ok {
			vault.Zeroize()
			return nil, fmt.Errorf("principal %s missing from plan catalog", p.Name)
		}
		if !spec.UsesFDLoader {
			continue
		}
		fdTarget, ok := slice6V2FDTargetForPrincipal(spec)
		if !ok {
			vault.Zeroize()
			return nil, fmt.Errorf("principal %s has no closed phase6fdloader target", p.Name)
		}
		fdSpec, ok := phase6fdloader.SpecificationFor(fdTarget)
		if !ok {
			vault.Zeroize()
			return nil, fmt.Errorf("phase6fdloader.SpecificationFor(%q) rejected", fdTarget)
		}
		files := make([]phase6fdloader.PrivateFile, 0, len(fdSpec.Descriptors))
		for _, desc := range fdSpec.Descriptors {
			data, err := generateFDDescriptorMaterial(desc)
			if err != nil {
				vault.Zeroize()
				return nil, fmt.Errorf("generate FD %d (%s) for %s: %w", desc.FD, desc.Purpose, p.Name, err)
			}
			files = append(files, phase6fdloader.PrivateFile{
				FD:   desc.FD,
				Data: data,
			})
		}
		vault.entries[p.Name] = slice6V2FDMaterialEntry{
			Target: fdTarget,
			Files:  files,
		}
	}
	return vault, nil
}

func generateFDDescriptorMaterial(desc phase6fdloader.Descriptor) ([]byte, error) {
	switch {
	case desc.Exact && desc.MaxBytes == 32:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		clear(priv)
		return append([]byte(nil), pub...), nil
	case desc.Exact && desc.MaxBytes == 64:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), priv...), nil
	case desc.Purpose == "vault-operator-bootstrap-token":
		var raw [24]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, err
		}
		return []byte("hvs." + hex.EncodeToString(raw[:])), nil
	default:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	}
}

func (v *slice6V2FDMaterialVault) MaterialFor(deploymentName string) (target string, files []phase6fdloader.PrivateFile, ok bool) {
	if v == nil {
		return "", nil, false
	}
	entry, ok := v.entries[deploymentName]
	if !ok {
		return "", nil, false
	}
	cloned := make([]phase6fdloader.PrivateFile, len(entry.Files))
	for i, f := range entry.Files {
		cloned[i] = phase6fdloader.PrivateFile{
			FD:   f.FD,
			Data: append([]byte(nil), f.Data...),
		}
	}
	return entry.Target, cloned, true
}

func (v *slice6V2FDMaterialVault) Count() int {
	if v == nil {
		return 0
	}
	return len(v.entries)
}

// Zeroize overwrites all in-memory private key bytes held by the vault.
func (v *slice6V2FDMaterialVault) Zeroize() {
	if v == nil {
		return
	}
	for name, entry := range v.entries {
		for i := range entry.Files {
			clear(entry.Files[i].Data)
		}
		delete(v.entries, name)
	}
}
