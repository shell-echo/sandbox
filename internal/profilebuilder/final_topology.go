package profilebuilder

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

var ErrInvalidFinalTopologyDraft = errors.New("invalid Phase 6 Slice 6 final topology draft")

// FinalTopologyDraft binds the reviewed five external identities and 32
// physical service paths to the final 37-edge graph. It still lacks the
// controller/key, SQL, ingress, egress and remaining process configuration;
// it must never be passed to a launcher as a complete security profile.
type FinalTopologyDraft struct {
	TrustDraft
	External       []securityprofile.ExternalService
	TrustEdges     []securityprofile.TrustEdge
	ExternalSupply ExternalImageSupply
	DNSClientCA    DNSClientCASupply
}

// VerifySources is the all-input pre-freeze recheck for this incomplete
// layer. It refuses test-created image/resource snapshots even if their
// structural topology is valid. A later full-profile builder must call it
// again immediately before freezing the complete profile.
func (d FinalTopologyDraft) VerifySources(ctx context.Context, now time.Time) error {
	if ctx == nil || ctx.Err() != nil || d.ImageSupply.VerifySources(ctx) != nil ||
		d.Supply.VerifySources() != nil || d.AnchorSupply.VerifySources(now) != nil ||
		d.ExternalSupply.VerifySources(ctx) != nil ||
		(d.DNSClientCA.path != "" && d.DNSClientCA.VerifySources(now) != nil) {
		return ErrInvalidFinalTopologyDraft
	}
	if d.DNSClientCA.path != "" {
		ca, err := d.DNSClientCA.Binding()
		if err != nil {
			return ErrInvalidFinalTopologyDraft
		}
		count := 0
		for _, service := range d.External {
			if service.Name != "dns" {
				if service.DNSClientCA != nil {
					return ErrInvalidFinalTopologyDraft
				}
				continue
			}
			count++
			if service.DNSClientCA == nil || !reflect.DeepEqual(*service.DNSClientCA, ca) ||
				service.DNSRuntime == nil || !reflect.DeepEqual(*service.DNSRuntime,
				securityprofile.Slice6DNSRuntimePolicy(d.Supply.external["dns"])) ||
				service.IdentityDigest != service.Digest() {
				return ErrInvalidFinalTopologyDraft
			}
			for _, edge := range d.TrustEdges {
				if edge.To == "dns" && edge.ExternalIdentityDigest != service.IdentityDigest {
					return ErrInvalidFinalTopologyDraft
				}
			}
		}
		if count != 1 {
			return ErrInvalidFinalTopologyDraft
		}
	}
	return nil
}

// BindSlice6FinalTopologyDraft reopens both operator CA files and every OCI
// archive before combining their checked bytes with reviewed network policy.
// The final freeze must independently reopen all original source inputs again.
func BindSlice6FinalTopologyDraft(ctx context.Context, draft TrustDraft,
	external ExternalImageSupply, now time.Time) (FinalTopologyDraft, error) {
	if ctx == nil || ctx.Err() != nil || draft.AnchorSupply.VerifySources(now) != nil ||
		external.VerifySources(ctx) != nil {
		return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
	}
	return bindSlice6FinalTopologyDraft(draft, external)
}

// BindSlice6FinalTopologyDraftWithDNSClientCA additionally binds the exact
// broker-only public CA source required by the production candidate freeze.
func BindSlice6FinalTopologyDraftWithDNSClientCA(ctx context.Context, draft TrustDraft,
	external ExternalImageSupply, dns DNSClientCASupply, now time.Time) (FinalTopologyDraft, error) {
	if ctx == nil || ctx.Err() != nil || draft.AnchorSupply.VerifySources(now) != nil ||
		external.VerifySources(ctx) != nil || dns.VerifySources(now) != nil {
		return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
	}
	return bindSlice6FinalTopologyDraftWithDNSClientCA(draft, external, dns)
}

// The source-owning composition path has already opened these inputs and
// independently reopens them once more before returning a CandidateProfile.
// This helper retains every structural and cross-layer binding check.
func bindSlice6FinalTopologyDraftWithDNSClientCA(draft TrustDraft,
	external ExternalImageSupply, dns DNSClientCASupply) (FinalTopologyDraft, error) {
	bound, err := bindSlice6FinalTopologyDraft(draft, external)
	if err != nil {
		return FinalTopologyDraft{}, err
	}
	ca, err := dns.Binding()
	if err != nil {
		return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
	}
	for index := range bound.External {
		if bound.External[index].Name != "dns" {
			continue
		}
		bound.External[index].DNSClientCA = &ca
		runtime := securityprofile.Slice6DNSRuntimePolicy(bound.Supply.external["dns"])
		bound.External[index].DNSRuntime = &runtime
		bound.External[index].IdentityDigest = bound.External[index].Digest()
		bound.DNSClientCA = dns
		bound.TrustEdges, err = securityprofile.BuildSlice6DesiredFinalTrustEdges(bound.Principals, bound.External)
		if err != nil {
			return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
		}
		return bound, nil
	}
	return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
}

func bindSlice6FinalTopologyDraft(draft TrustDraft, external ExternalImageSupply) (FinalTopologyDraft, error) {
	if draft.Supply.VerifyProfilePolicies(securityprofile.Profile{Principals: draft.Principals}) != nil ||
		!reflect.DeepEqual(draft.Networks, securityprofile.Slice6DesiredNetworks()) ||
		len(draft.Principals) != len(securityprofile.Slice6DesiredDeploymentNames()) ||
		len(draft.TrustAnchors) != len(securityprofile.Slice6DesiredFinalTrustAnchorTemplates()) ||
		securityprofile.VerifySlice6DesiredFinalNetworks(securityprofile.Slice6DesiredFinalNetworks()) != nil {
		return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
	}
	for index, name := range securityprofile.Slice6DesiredDeploymentNames() {
		principal := draft.Principals[index]
		if principal.Name != name {
			return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
		}
		tls, err := securityprofile.Slice6DesiredTLSIdentity(name, principal.PrincipalDigest)
		if err != nil || !reflect.DeepEqual(principal.TLS, tls) {
			return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
		}
	}
	for index, template := range securityprofile.Slice6DesiredFinalTrustAnchorTemplates() {
		actual := draft.TrustAnchors[index]
		bundle, err := draft.AnchorSupply.BundleBytes(template.ID)
		if err != nil || actual.BundleDigest != digestSlice6Bytes(bundle) {
			return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
		}
		actual.BundleDigest = ""
		if !reflect.DeepEqual(actual, template) {
			return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
		}
	}
	for _, principal := range draft.Principals {
		for _, anchor := range draft.TrustAnchors {
			count := 0
			for _, mount := range principal.Mounts {
				if mount.Kind == "trust_anchor" && mount.StorageID == anchor.StorageID &&
					mount.Target == anchor.TargetPath && mount.ReadOnly {
					count++
				}
			}
			want := 0
			if slices.Contains(anchor.Consumers, principal.Name) {
				want = 1
			}
			if count != want {
				return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
			}
		}
		for _, mount := range principal.Mounts {
			if mount.Kind != "trust_anchor" {
				continue
			}
			known := false
			for _, anchor := range draft.TrustAnchors {
				if mount.StorageID == anchor.StorageID && mount.Target == anchor.TargetPath &&
					mount.ReadOnly && slices.Contains(anchor.Consumers, principal.Name) {
					known = true
				}
			}
			if !known {
				return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
			}
		}
	}
	services, err := external.BindExternalServices()
	if err != nil || len(services) != len(securityprofile.Slice6DesiredExternalServiceNames()) ||
		external.platform != draft.Principals[0].ImagePlatform {
		return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
	}
	paths := securityprofile.Slice6DesiredFinalExternalTransports()
	finalNetworks := securityprofile.Slice6DesiredFinalNetworks()
	principalIndexes := make(map[string]int, len(draft.Principals))
	bound := draft
	bound.Principals = append([]securityprofile.Principal(nil), draft.Principals...)
	bound.Networks = finalNetworks
	for index := range bound.Principals {
		principal := &bound.Principals[index]
		principalIndexes[principal.Name] = index
		principal.Networks = nil
		for _, network := range finalNetworks {
			if slices.Contains(network.Principals, principal.Name) {
				principal.Networks = append(principal.Networks, network.Name)
			}
		}
		if len(principal.Networks) == 0 {
			return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
		}
	}
	serviceIndexes := make(map[string]int, len(services))
	for index := range services {
		serviceIndexes[services[index].Name] = index
		services[index].Networks = nil
		for _, network := range finalNetworks {
			if slices.Contains(network.ExternalServices, services[index].Name) {
				services[index].Networks = append(services[index].Networks, network.Name)
			}
		}
		services[index].IngressEdges = nil
	}
	for _, path := range paths {
		serviceIndex, serviceFound := serviceIndexes[path.Service]
		principalIndex, principalFound := principalIndexes[path.Dialer]
		if !serviceFound || !principalFound ||
			!slices.Contains(services[serviceIndex].Networks, path.Network) ||
			!slices.Contains(bound.Principals[principalIndex].Networks, path.Network) {
			return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
		}
		services[serviceIndex].IngressEdges = append(services[serviceIndex].IngressEdges, path.EdgeIDs...)
	}
	for index := range services {
		sort.Strings(services[index].IngressEdges)
		for edgeIndex, id := range services[index].IngressEdges {
			if id == "" || edgeIndex > 0 && id == services[index].IngressEdges[edgeIndex-1] {
				return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
			}
		}
		services[index].IdentityDigest = services[index].Digest()
	}
	edges, err := securityprofile.BuildSlice6DesiredFinalTrustEdges(bound.Principals, services)
	if err != nil {
		return FinalTopologyDraft{}, ErrInvalidFinalTopologyDraft
	}
	return FinalTopologyDraft{TrustDraft: bound, External: services, TrustEdges: edges,
		ExternalSupply: external}, nil
}
