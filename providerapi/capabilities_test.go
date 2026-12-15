package providerapi

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/internal/providercontract"
	"github.com/shell-echo/sandbox/provider"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
)

func TestMapCapabilitiesProjectsHonestDocument(t *testing.T) {
	workspace := int64(4096)
	gpu := int64(0)
	snapshot := validSnapshot(t, &workspace, &gpu)

	document := mapCapabilities(snapshot)
	if document.ProviderRevisionID != "revision-1" || document.APIVersion != providerv1.APIVersionV1 {
		t.Fatalf("identity fields = %#v", document)
	}
	if document.Capabilities == nil || len(document.Capabilities) != 0 {
		t.Fatalf("capabilities = %#v, want non-nil empty", document.Capabilities)
	}
	if document.RuntimeProfiles == nil || len(document.RuntimeProfiles) != 0 {
		t.Fatalf("runtime profiles = %#v, want non-nil empty", document.RuntimeProfiles)
	}
	if len(document.SnapshotRestoreProfile) != 1 {
		t.Fatalf("snapshot/restore profiles = %#v", document.SnapshotRestoreProfile)
	}
	profile := document.SnapshotRestoreProfile[0]
	if profile.ProfileID != "sandbox-snapshot-workspace-v1" || profile.Level != providerv1.SnapshotWorkspace ||
		profile.SuiteID != providerv1.SandboxSuiteProvider || profile.SuiteVersion != "1.0.0" ||
		profile.SuiteDigest != providerv1.SHA256Digest("sha256:"+strings.Repeat("a", 64)) {
		t.Fatalf("mapped profile = %#v", profile)
	}
	if document.Limits.MaxCPUMillis != 1000 || document.Limits.MaxMemoryBytes != 1<<30 ||
		document.Limits.MaxEphemeralStorageBytes != 1<<30 || document.Limits.MaxLeaseSeconds != 3600 ||
		document.Limits.MaxExecSeconds != 300 || document.Limits.MaxWorkspaceBytes == nil ||
		*document.Limits.MaxWorkspaceBytes != 4096 || document.Limits.MaxGPUCount == nil || *document.Limits.MaxGPUCount != 0 {
		t.Fatalf("mapped limits = %#v", document.Limits)
	}
}

func TestMapCapabilitiesDefensivelyCopiesPointersAndProfiles(t *testing.T) {
	workspace := int64(4096)
	gpu := int64(0)
	snapshot := validSnapshot(t, &workspace, &gpu)
	document := mapCapabilities(snapshot)

	*snapshot.Limits.MaxWorkspaceBytes = 1
	*snapshot.Limits.MaxGPUCount = 2
	snapshot.SnapshotRestoreProfiles[0].ProfileID = "mutated"
	if *document.Limits.MaxWorkspaceBytes != 4096 || *document.Limits.MaxGPUCount != 0 ||
		document.SnapshotRestoreProfile[0].ProfileID != "sandbox-snapshot-workspace-v1" {
		t.Fatalf("snapshot mutation changed mapped document: %#v", document)
	}
}

func TestMapCapabilitiesProjectsTerminalAdvertisement(t *testing.T) {
	capabilities, runtimeProfiles := providerTerminalAdvertisements()
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements("revision-1", provider.Limits{
		MaxCPUMillis:             1000,
		MaxMemoryBytes:           1 << 30,
		MaxEphemeralStorageBytes: 1 << 30,
		MaxLeaseSeconds:          3600,
		MaxExecSeconds:           300,
	}, capabilities, runtimeProfiles, []provider.SnapshotRestoreProfile{{
		ProfileID:    "sandbox-snapshot-workspace-v1",
		Level:        provider.SnapshotLevelWorkspace,
		SuiteID:      provider.CompatibilitySuiteSandboxProvider,
		SuiteVersion: "1.0.0",
		SuiteDigest:  provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}

	document := mapCapabilities(snapshot)
	if len(document.Capabilities) != 1 || document.Capabilities[0].ID != providerv1.CapabilityTerminal ||
		len(document.Capabilities[0].Versions) != 1 || document.Capabilities[0].Versions[0] != "1.0.0" ||
		len(document.Capabilities[0].Profiles) != 1 || document.Capabilities[0].Profiles[0] != "terminal-v1" {
		t.Fatalf("terminal capability = %#v", document.Capabilities)
	}
	if len(document.RuntimeProfiles) != 1 || document.RuntimeProfiles[0].ID != "sandbox-terminal-v1" ||
		len(document.RuntimeProfiles[0].CapabilityProfileIDs) != 1 || document.RuntimeProfiles[0].CapabilityProfileIDs[0] != "terminal-v1" {
		t.Fatalf("terminal runtime profile = %#v", document.RuntimeProfiles)
	}
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("validateCapabilities() error = %v", err)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	sourceRoot := localContractSourceRoot(t)
	projection, err := providercontract.Load(context.Background(), filepath.Join(sourceRoot, "compatibility/sandbox/contract.lock.json"), sourceRoot)
	if err != nil {
		t.Fatalf("load locked Provider projection: %v", err)
	}
	if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
		t.Fatalf("application capability projection is invalid: %v", err)
	}
	handler, err := newCapabilitiesHandler(context.Background(), &capabilityReaderSpy{snapshot: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	response := serve(handler, "GET", capabilitiesPath, "")
	if response.Code != 200 {
		t.Fatalf("handler status = %d, want 200", response.Code)
	}
	if err := projection.Validate("provider-capabilities.schema.json", response.Body.Bytes()); err != nil {
		t.Fatalf("handler capability projection is invalid: %v", err)
	}

	snapshot.Capabilities[0].Profiles[0] = "mutated"
	snapshot.RuntimeProfiles[0].CapabilityProfileIDs[0] = "mutated"
	if document.Capabilities[0].Profiles[0] != "terminal-v1" || document.RuntimeProfiles[0].CapabilityProfileIDs[0] != "terminal-v1" {
		t.Fatalf("snapshot mutation changed mapped document: %#v", document)
	}
}

func TestMapCapabilitiesProjectsCodingShellTerminalConnectAdvertisement(t *testing.T) {
	capabilities, runtimeProfiles := providerCodingShellAdvertisements()
	capabilities = append(capabilities, provider.Capability{
		ID: "sandbox.terminal-connect", Versions: []string{"1.0.0"}, Profiles: []string{"terminal-connect-v1"},
	})
	runtimeProfiles[0].CapabilityProfileIDs = append(runtimeProfiles[0].CapabilityProfileIDs, "terminal-connect-v1")
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements("revision-1", provider.Limits{
		MaxCPUMillis: 1000, MaxMemoryBytes: 1 << 30, MaxEphemeralStorageBytes: 1 << 30,
		MaxLeaseSeconds: 3600, MaxExecSeconds: 300,
	}, capabilities, runtimeProfiles, []provider.SnapshotRestoreProfile{{
		ProfileID: "sandbox-snapshot-workspace-v1", Level: provider.SnapshotLevelWorkspace,
		SuiteID: provider.CompatibilitySuiteSandboxProvider, SuiteVersion: "1.0.0",
		SuiteDigest: provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	document := mapCapabilities(snapshot)
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("validateCapabilities() = %v", err)
	}
	if len(document.Capabilities) != 3 || document.Capabilities[2].ID != providerv1.CapabilityTerminalConnect ||
		len(document.RuntimeProfiles) != 1 || len(document.RuntimeProfiles[0].CapabilityProfileIDs) != 3 {
		t.Fatalf("terminal-connect document = %#v", document)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	sourceRoot := localContractSourceRoot(t)
	projection, err := providercontract.Load(context.Background(), filepath.Join(sourceRoot, "compatibility/sandbox/contract.lock.json"), sourceRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
		t.Fatalf("terminal-connect projection = %v", err)
	}
}

func TestMapCapabilitiesProjectsCodingShellAdvertisement(t *testing.T) {
	capabilities, runtimeProfiles := providerCodingShellAdvertisements()
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements("revision-1", provider.Limits{
		MaxCPUMillis: 1000, MaxMemoryBytes: 1 << 30, MaxEphemeralStorageBytes: 1 << 30,
		MaxLeaseSeconds: 3600, MaxExecSeconds: 300,
	}, capabilities, runtimeProfiles, []provider.SnapshotRestoreProfile{{
		ProfileID: "sandbox-snapshot-workspace-v1", Level: provider.SnapshotLevelWorkspace,
		SuiteID: provider.CompatibilitySuiteSandboxProvider, SuiteVersion: "1.0.0",
		SuiteDigest: provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	document := mapCapabilities(snapshot)
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("validate coding/shell projection: %v", err)
	}
	if len(document.Capabilities) != 2 || document.Capabilities[0].ID != providerv1.CapabilityExec || document.Capabilities[1].ID != providerv1.CapabilityTerminal {
		t.Fatalf("coding/shell capability projection = %#v", document.Capabilities)
	}
	if len(document.RuntimeProfiles) != 1 || document.RuntimeProfiles[0].ID != "sandbox-coding-shell-v1" ||
		len(document.RuntimeProfiles[0].CapabilityProfileIDs) != 2 {
		t.Fatalf("coding/shell runtime projection = %#v", document.RuntimeProfiles)
	}

	projection, err := providercontract.Load(context.Background(), filepath.Join(localContractSourceRoot(t), "compatibility/sandbox/contract.lock.json"), localContractSourceRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
		t.Fatalf("coding/shell projection is not Contract-valid: %v", err)
	}
}

func TestMapCapabilitiesProjectsLifecycleAndTerminalControls(t *testing.T) {
	capabilities, runtimeProfiles := providerCodingShellAdvertisements()
	capabilities = append(capabilities,
		provider.Capability{ID: "sandbox.lifecycle-control", Versions: []string{"1.0.0"}, Profiles: []string{"lifecycle-control-v1"}},
		provider.Capability{ID: "sandbox.terminal-control", Versions: []string{"1.0.0"}, Profiles: []string{"terminal-control-v1"}},
	)
	runtimeProfiles[0].CapabilityProfileIDs = append(runtimeProfiles[0].CapabilityProfileIDs, "lifecycle-control-v1", "terminal-control-v1")
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements("revision-1", provider.Limits{
		MaxCPUMillis: 1000, MaxMemoryBytes: 1 << 30, MaxEphemeralStorageBytes: 1 << 30,
		MaxLeaseSeconds: 3600, MaxExecSeconds: 300,
	}, capabilities, runtimeProfiles, []provider.SnapshotRestoreProfile{{
		ProfileID: "sandbox-snapshot-workspace-v1", Level: provider.SnapshotLevelWorkspace,
		SuiteID: provider.CompatibilitySuiteSandboxProvider, SuiteVersion: "1.0.0",
		SuiteDigest: provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	document := mapCapabilities(snapshot)
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("validate control projection: %v", err)
	}
	if len(document.Capabilities) != 4 || document.Capabilities[2].ID != "sandbox.lifecycle-control" || document.Capabilities[3].ID != "sandbox.terminal-control" {
		t.Fatalf("control capability projection = %#v", document.Capabilities)
	}
	if len(document.RuntimeProfiles) != 1 || len(document.RuntimeProfiles[0].CapabilityProfileIDs) != 4 {
		t.Fatalf("control runtime projection = %#v", document.RuntimeProfiles)
	}
}

func TestMapCapabilitiesProjectsBrowserAdvertisement(t *testing.T) {
	capabilities, runtimeProfiles := providerBrowserAdvertisements()
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements("revision-1", provider.Limits{
		MaxCPUMillis: 1000, MaxMemoryBytes: 1 << 30, MaxEphemeralStorageBytes: 1 << 30,
		MaxLeaseSeconds: 3600, MaxExecSeconds: 300,
	}, capabilities, runtimeProfiles, []provider.SnapshotRestoreProfile{{
		ProfileID: "sandbox-snapshot-workspace-v1", Level: provider.SnapshotLevelWorkspace,
		SuiteID: provider.CompatibilitySuiteSandboxProvider, SuiteVersion: "1.0.0",
		SuiteDigest: provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	document := mapCapabilities(snapshot)
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("validate browser projection: %v", err)
	}
	if len(document.Capabilities) != 1 || document.Capabilities[0].ID != providerv1.CapabilityBrowser ||
		!reflect.DeepEqual(document.Capabilities[0].Versions, []string{"1.0.0"}) ||
		!reflect.DeepEqual(document.Capabilities[0].Profiles, []string{"browser-v1"}) {
		t.Fatalf("browser capability projection = %#v", document.Capabilities)
	}
	if len(document.RuntimeProfiles) != 1 || document.RuntimeProfiles[0].ID != "sandbox-browser-v1" ||
		!reflect.DeepEqual(document.RuntimeProfiles[0].CapabilityProfileIDs, []string{"browser-v1"}) {
		t.Fatalf("browser runtime projection = %#v", document.RuntimeProfiles)
	}

	projection, err := providercontract.Load(context.Background(), filepath.Join(localContractSourceRoot(t), "compatibility/sandbox/contract.lock.json"), localContractSourceRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
		t.Fatalf("browser projection is not Contract-valid: %v", err)
	}
}

func TestBrowserCapabilityRejectionFixtures(t *testing.T) {
	projection, err := providercontract.Load(context.Background(), filepath.Join(localContractSourceRoot(t), "compatibility/sandbox/contract.lock.json"), localContractSourceRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	document, err := projection.ReadExample("capabilities-browser-rejections.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name     string                  `json:"name"`
			Document providerv1.Capabilities `json:"document"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(document, &fixture); err != nil {
		t.Fatalf("decode browser rejection fixtures: %v", err)
	}
	if len(fixture.Cases) < 5 {
		t.Fatalf("browser rejection fixture count = %d, want at least 5", len(fixture.Cases))
	}
	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			encoded, err := json.Marshal(test.Document)
			if err != nil {
				t.Fatal(err)
			}
			if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
				t.Fatalf("semantic rejection fixture must remain Schema-valid: %v", err)
			}
			if err := validateCapabilities(test.Document); err == nil {
				t.Fatal("validateCapabilities() error = nil")
			}
		})
	}
}

func TestMapCapabilitiesProjectsDesktopAdvertisement(t *testing.T) {
	capabilities, runtimeProfiles := providerDesktopAdvertisements()
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements("revision-1", provider.Limits{
		MaxCPUMillis: 4000, MaxMemoryBytes: 4 << 30, MaxEphemeralStorageBytes: 4 << 30,
		MaxLeaseSeconds: 3600, MaxExecSeconds: 300,
	}, capabilities, runtimeProfiles, []provider.SnapshotRestoreProfile{{
		ProfileID: "sandbox-snapshot-workspace-v1", Level: provider.SnapshotLevelWorkspace,
		SuiteID: provider.CompatibilitySuiteSandboxProvider, SuiteVersion: "1.0.0",
		SuiteDigest: provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	document := mapCapabilities(snapshot)
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("validate desktop projection: %v", err)
	}
	if len(document.Capabilities) != 1 || document.Capabilities[0].ID != providerv1.CapabilityDesktop ||
		!reflect.DeepEqual(document.Capabilities[0].Versions, []string{"1.0.0"}) ||
		!reflect.DeepEqual(document.Capabilities[0].Profiles, []string{"desktop-v1"}) {
		t.Fatalf("desktop capability projection = %#v", document.Capabilities)
	}
	if len(document.RuntimeProfiles) != 1 || document.RuntimeProfiles[0].ID != "sandbox-desktop-v1" ||
		!reflect.DeepEqual(document.RuntimeProfiles[0].CapabilityProfileIDs, []string{"desktop-v1"}) {
		t.Fatalf("desktop runtime projection = %#v", document.RuntimeProfiles)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := providercontract.Load(context.Background(), filepath.Join(localContractSourceRoot(t), "compatibility/sandbox/contract.lock.json"), localContractSourceRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
		t.Fatalf("desktop projection is not Contract-valid: %v", err)
	}
}

func TestMapCapabilitiesProjectsDesktopLifecycleControl(t *testing.T) {
	capabilities, runtimeProfiles := providerDesktopAdvertisements()
	capabilities = append(capabilities, provider.Capability{
		ID:       "sandbox.lifecycle-control",
		Versions: []string{"1.0.0"},
		Profiles: []string{"lifecycle-control-v1"},
	})
	runtimeProfiles[0].CapabilityProfileIDs = append(runtimeProfiles[0].CapabilityProfileIDs, "lifecycle-control-v1")
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements("revision-1", provider.Limits{
		MaxCPUMillis: 4000, MaxMemoryBytes: 4 << 30, MaxEphemeralStorageBytes: 4 << 30,
		MaxLeaseSeconds: 3600, MaxExecSeconds: 300,
	}, capabilities, runtimeProfiles, []provider.SnapshotRestoreProfile{{
		ProfileID: "sandbox-snapshot-workspace-v1", Level: provider.SnapshotLevelWorkspace,
		SuiteID: provider.CompatibilitySuiteSandboxProvider, SuiteVersion: "1.0.0",
		SuiteDigest: provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	document := mapCapabilities(snapshot)
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("validate desktop lifecycle-control projection: %v", err)
	}
	if len(document.Capabilities) != 2 || document.Capabilities[0].ID != providerv1.CapabilityDesktop ||
		document.Capabilities[1].ID != providerv1.CapabilityLifecycleControl || len(document.RuntimeProfiles) != 1 ||
		!reflect.DeepEqual(document.RuntimeProfiles[0].CapabilityProfileIDs, []string{"desktop-v1", "lifecycle-control-v1"}) {
		t.Fatalf("desktop lifecycle-control projection = %#v", document)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := providercontract.Load(context.Background(), filepath.Join(localContractSourceRoot(t), "compatibility/sandbox/contract.lock.json"), localContractSourceRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
		t.Fatalf("desktop lifecycle-control projection is not Contract-valid: %v", err)
	}
}

func TestDesktopCapabilityRejectionFixtures(t *testing.T) {
	projection, err := providercontract.Load(context.Background(), filepath.Join(localContractSourceRoot(t), "compatibility/sandbox/contract.lock.json"), localContractSourceRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	document, err := projection.ReadExample("capabilities-desktop-rejections.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name     string                  `json:"name"`
			Document providerv1.Capabilities `json:"document"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(document, &fixture); err != nil {
		t.Fatalf("decode desktop rejection fixtures: %v", err)
	}
	if len(fixture.Cases) < 5 {
		t.Fatalf("desktop rejection fixture count = %d, want at least 5", len(fixture.Cases))
	}
	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			encoded, err := json.Marshal(test.Document)
			if err != nil {
				t.Fatal(err)
			}
			if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
				t.Fatalf("semantic rejection fixture must remain Schema-valid: %v", err)
			}
			if err := validateCapabilities(test.Document); err == nil {
				t.Fatal("validateCapabilities() error = nil")
			}
		})
	}
}

func TestCodingShellCapabilityRejectionFixtures(t *testing.T) {
	projection, err := providercontract.Load(context.Background(), filepath.Join(localContractSourceRoot(t), "compatibility/sandbox/contract.lock.json"), localContractSourceRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	document, err := projection.ReadExample("capabilities-coding-shell-rejections.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name     string                  `json:"name"`
			Document providerv1.Capabilities `json:"document"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(document, &fixture); err != nil {
		t.Fatalf("decode coding/shell rejection fixtures: %v", err)
	}
	if len(fixture.Cases) < 4 {
		t.Fatalf("coding/shell rejection fixture count = %d, want at least 4", len(fixture.Cases))
	}
	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			encoded, err := json.Marshal(test.Document)
			if err != nil {
				t.Fatal(err)
			}
			if err := projection.Validate("provider-capabilities.schema.json", encoded); err != nil {
				t.Fatalf("semantic rejection fixture must remain Schema-valid: %v", err)
			}
			if err := validateCapabilities(test.Document); err == nil {
				t.Fatal("validateCapabilities() error = nil")
			}
		})
	}
}

func TestValidateCapabilitiesRejectsInvalidDocuments(t *testing.T) {
	valid := mapCapabilities(validSnapshot(t, int64Pointer(4096), int64Pointer(0)))
	tests := map[string]func(*providerv1.Capabilities){
		"empty revision": func(d *providerv1.Capabilities) { d.ProviderRevisionID = " " },
		"invalid revision UTF-8": func(d *providerv1.Capabilities) {
			d.ProviderRevisionID = string([]byte{0xff})
		},
		"API version":      func(d *providerv1.Capabilities) { d.APIVersion = "v2" },
		"nil capabilities": func(d *providerv1.Capabilities) { d.Capabilities = nil },
		"invalid capability ID": func(d *providerv1.Capabilities) {
			d.Capabilities = []providerv1.Capability{{ID: "sandbox.Terminal"}}
		},
		"non-terminal missing versions": func(d *providerv1.Capabilities) {
			d.Capabilities = []providerv1.Capability{{ID: providerv1.CapabilityExec}}
		},
		"non-terminal capability": func(d *providerv1.Capabilities) {
			d.Capabilities = []providerv1.Capability{{ID: providerv1.CapabilityExec, Versions: []string{"1.0.0"}}}
		},
		"terminal invalid version": func(d *providerv1.Capabilities) {
			d.Capabilities = []providerv1.Capability{{ID: providerv1.CapabilityTerminal, Versions: []string{"v1"}, Profiles: []string{"terminal-v1"}}}
			d.RuntimeProfiles = []providerv1.RuntimeProfile{{
				ID: "runtime-1", IsolationClass: providerv1.IsolationContainer, CapabilityProfileIDs: []string{"terminal-v1"},
			}}
		},
		"nil runtime profiles": func(d *providerv1.Capabilities) { d.RuntimeProfiles = nil },
		"invalid runtime isolation": func(d *providerv1.Capabilities) {
			d.RuntimeProfiles = []providerv1.RuntimeProfile{{ID: "runtime-1", IsolationClass: "unknown"}}
		},
		"terminal missing profile": func(d *providerv1.Capabilities) {
			d.Capabilities = []providerv1.Capability{{ID: providerv1.CapabilityTerminal, Versions: []string{"1.0.0"}}}
		},
		"terminal profile has no runtime mapping": func(d *providerv1.Capabilities) {
			d.Capabilities = []providerv1.Capability{{ID: providerv1.CapabilityTerminal, Versions: []string{"1.0.0"}, Profiles: []string{"terminal-v1"}}}
		},
		"runtime maps unadvertised profile": func(d *providerv1.Capabilities) {
			d.RuntimeProfiles = []providerv1.RuntimeProfile{{
				ID: "runtime-1", IsolationClass: providerv1.IsolationContainer, CapabilityProfileIDs: []string{"terminal-v1"},
			}}
		},
		"runtime profile without terminal": func(d *providerv1.Capabilities) {
			d.RuntimeProfiles = []providerv1.RuntimeProfile{{ID: "runtime-1", IsolationClass: providerv1.IsolationContainer}}
		},
		"zero CPU":         func(d *providerv1.Capabilities) { d.Limits.MaxCPUMillis = 0 },
		"negative memory":  func(d *providerv1.Capabilities) { d.Limits.MaxMemoryBytes = -1 },
		"zero ephemeral":   func(d *providerv1.Capabilities) { d.Limits.MaxEphemeralStorageBytes = 0 },
		"zero lease":       func(d *providerv1.Capabilities) { d.Limits.MaxLeaseSeconds = 0 },
		"zero exec":        func(d *providerv1.Capabilities) { d.Limits.MaxExecSeconds = 0 },
		"zero workspace":   func(d *providerv1.Capabilities) { d.Limits.MaxWorkspaceBytes = int64Pointer(0) },
		"negative GPU":     func(d *providerv1.Capabilities) { d.Limits.MaxGPUCount = int64Pointer(-1) },
		"empty profiles":   func(d *providerv1.Capabilities) { d.SnapshotRestoreProfile = nil },
		"blank profile ID": func(d *providerv1.Capabilities) { d.SnapshotRestoreProfile[0].ProfileID = " " },
		"invalid profile UTF-8": func(d *providerv1.Capabilities) {
			d.SnapshotRestoreProfile[0].ProfileID = string([]byte{0xff})
		},
		"long profile ID": func(d *providerv1.Capabilities) { d.SnapshotRestoreProfile[0].ProfileID = strings.Repeat("界", 201) },
		"invalid level":   func(d *providerv1.Capabilities) { d.SnapshotRestoreProfile[0].Level = "memory" },
		"invalid suite":   func(d *providerv1.Capabilities) { d.SnapshotRestoreProfile[0].SuiteID = "other" },
		"invalid semver":  func(d *providerv1.Capabilities) { d.SnapshotRestoreProfile[0].SuiteVersion = "v1" },
		"uppercase digest": func(d *providerv1.Capabilities) {
			d.SnapshotRestoreProfile[0].SuiteDigest = providerv1.SHA256Digest("sha256:" + strings.Repeat("A", 64))
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			document := cloneDocument(valid)
			mutate(&document)
			if err := validateCapabilities(document); err == nil {
				t.Fatal("validateCapabilities() error = nil")
			}
		})
	}

	t.Run("200 Unicode characters", func(t *testing.T) {
		document := cloneDocument(valid)
		document.SnapshotRestoreProfile[0].ProfileID = strings.Repeat("界", 200)
		if err := validateCapabilities(document); err != nil {
			t.Fatalf("validateCapabilities() error = %v", err)
		}
	})
	t.Run("explicit zero GPU", func(t *testing.T) {
		if err := validateCapabilities(valid); err != nil {
			t.Fatalf("validateCapabilities() error = %v", err)
		}
	})
}

func TestValidateCapabilitiesProfileCountAndIdentityUniqueness(t *testing.T) {
	document := mapCapabilities(validSnapshot(t, nil, nil))
	document.SnapshotRestoreProfile = make([]providerv1.SnapshotRestoreProfile, maxSnapshotRestoreProfiles)
	for index := range document.SnapshotRestoreProfile {
		document.SnapshotRestoreProfile[index] = validWireProfile(fmt.Sprintf("profile-%d", index))
	}
	if err := validateCapabilities(document); err != nil {
		t.Fatalf("%d profiles rejected: %v", maxSnapshotRestoreProfiles, err)
	}
	document.SnapshotRestoreProfile = append(document.SnapshotRestoreProfile, validWireProfile("overflow"))
	if err := validateCapabilities(document); err == nil {
		t.Fatalf("%d profiles accepted", maxSnapshotRestoreProfiles+1)
	}

	document = mapCapabilities(validSnapshot(t, nil, nil))
	profile := document.SnapshotRestoreProfile[0]
	document.SnapshotRestoreProfile = append(document.SnapshotRestoreProfile, profile)
	if err := validateCapabilities(document); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate error = %v", err)
	}
	conflict := profile
	conflict.Level = providerv1.SnapshotFilesystem
	document.SnapshotRestoreProfile[1] = conflict
	if err := validateCapabilities(document); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("conflict error = %v", err)
	}
}

func validSnapshot(t *testing.T, workspace, gpu *int64) provider.CapabilitySnapshot {
	t.Helper()
	snapshot, err := provider.NewCapabilitySnapshot("revision-1", provider.Limits{
		MaxCPUMillis:             1000,
		MaxMemoryBytes:           1 << 30,
		MaxEphemeralStorageBytes: 1 << 30,
		MaxWorkspaceBytes:        workspace,
		MaxGPUCount:              gpu,
		MaxLeaseSeconds:          3600,
		MaxExecSeconds:           300,
	}, []provider.SnapshotRestoreProfile{{
		ProfileID:    "sandbox-snapshot-workspace-v1",
		Level:        provider.SnapshotLevelWorkspace,
		SuiteID:      provider.CompatibilitySuiteSandboxProvider,
		SuiteVersion: "1.0.0",
		SuiteDigest:  provider.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func validWireProfile(id string) providerv1.SnapshotRestoreProfile {
	return providerv1.SnapshotRestoreProfile{
		ProfileID: id, Level: providerv1.SnapshotWorkspace, SuiteID: providerv1.SandboxSuiteProvider,
		SuiteVersion: "1.0.0", SuiteDigest: providerv1.SHA256Digest("sha256:" + strings.Repeat("a", 64)),
	}
}

func cloneDocument(document providerv1.Capabilities) providerv1.Capabilities {
	capabilities := make([]providerv1.Capability, len(document.Capabilities))
	for index, capability := range document.Capabilities {
		capabilities[index] = providerv1.Capability{
			ID:       capability.ID,
			Versions: append([]string(nil), capability.Versions...),
			Profiles: append([]string(nil), capability.Profiles...),
		}
	}
	document.Capabilities = capabilities
	runtimeProfiles := make([]providerv1.RuntimeProfile, len(document.RuntimeProfiles))
	for index, profile := range document.RuntimeProfiles {
		runtimeProfiles[index] = providerv1.RuntimeProfile{
			ID:                   profile.ID,
			IsolationClass:       profile.IsolationClass,
			RuntimeClassName:     profile.RuntimeClassName,
			Architecture:         append([]providerv1.Architecture(nil), profile.Architecture...),
			CapabilityProfileIDs: append([]string(nil), profile.CapabilityProfileIDs...),
		}
	}
	document.RuntimeProfiles = runtimeProfiles
	document.SnapshotRestoreProfile = append([]providerv1.SnapshotRestoreProfile(nil), document.SnapshotRestoreProfile...)
	document.Limits.MaxWorkspaceBytes = cloneInt64(document.Limits.MaxWorkspaceBytes)
	document.Limits.MaxGPUCount = cloneInt64(document.Limits.MaxGPUCount)
	return document
}

func int64Pointer(value int64) *int64 { return &value }

func providerTerminalAdvertisements() ([]provider.Capability, []provider.RuntimeProfile) {
	return []provider.Capability{{
			ID:       "sandbox.terminal",
			Versions: []string{"1.0.0"},
			Profiles: []string{"terminal-v1"},
		}}, []provider.RuntimeProfile{{
			ID:                   "sandbox-terminal-v1",
			IsolationClass:       "container",
			RuntimeClassName:     "sandbox-terminal",
			Architecture:         []string{"amd64"},
			CapabilityProfileIDs: []string{"terminal-v1"},
		}}
}

func providerCodingShellAdvertisements() ([]provider.Capability, []provider.RuntimeProfile) {
	return []provider.Capability{
			{ID: "sandbox.exec", Versions: []string{"1.0.0"}, Profiles: []string{"exec-v1"}},
			{ID: "sandbox.terminal", Versions: []string{"1.0.0"}, Profiles: []string{"terminal-v1"}},
		}, []provider.RuntimeProfile{{
			ID:                   "sandbox-coding-shell-v1",
			IsolationClass:       "container",
			RuntimeClassName:     "sandbox-coding-shell",
			Architecture:         []string{"amd64"},
			CapabilityProfileIDs: []string{"exec-v1", "terminal-v1"},
		}}
}

func providerBrowserAdvertisements() ([]provider.Capability, []provider.RuntimeProfile) {
	return []provider.Capability{{
			ID: "sandbox.browser", Versions: []string{"1.0.0"}, Profiles: []string{"browser-v1"},
		}}, []provider.RuntimeProfile{{
			ID: "sandbox-browser-v1", IsolationClass: "container", RuntimeClassName: "sandbox-browser",
			Architecture: []string{"amd64"}, CapabilityProfileIDs: []string{"browser-v1"},
		}}
}

func providerDesktopAdvertisements() ([]provider.Capability, []provider.RuntimeProfile) {
	return []provider.Capability{{
			ID: "sandbox.desktop", Versions: []string{"1.0.0"}, Profiles: []string{"desktop-v1"},
		}}, []provider.RuntimeProfile{{
			ID: "sandbox-desktop-v1", IsolationClass: "container", RuntimeClassName: "sandbox-desktop",
			Architecture: []string{"amd64"}, CapabilityProfileIDs: []string{"desktop-v1"},
		}}
}
