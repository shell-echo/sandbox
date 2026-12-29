package archguard_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type listedPackage struct {
	ImportPath   string
	Imports      []string
	Deps         []string
	TestImports  []string
	XTestImports []string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func modulePath(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("go", "list", "-m")
	cmd.Dir = repoRoot(t)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -m failed: %v\nstderr:\n%s", err, stderr.String())
	}
	mod := strings.TrimSpace(stdout.String())
	if mod == "" {
		t.Fatal("go list -m returned empty module path")
	}
	return mod
}

func loadPackages(t *testing.T, buildTags string, patterns ...string) []listedPackage {
	t.Helper()
	args := []string{"list", "-json"}
	if buildTags != "" {
		args = append(args, "-tags", buildTags)
	}
	args = append(args, patterns...)

	cmd := exec.Command("go", args...)
	cmd.Dir = repoRoot(t)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go %s failed: %v\nstderr:\n%s", strings.Join(args, " "), err, stderr.String())
	}

	dec := json.NewDecoder(&stdout)
	var pkgs []listedPackage
	for {
		var pkg listedPackage
		err := dec.Decode(&pkg)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode go list json: %v", err)
		}
		pkgs = append(pkgs, pkg)
	}
	if len(pkgs) == 0 {
		t.Fatalf("go %s returned zero packages", strings.Join(args, " "))
	}
	return pkgs
}

func matchesTarget(importPath, modPrefix string, targets []string) (string, bool) {
	for _, target := range targets {
		full := modPrefix + target
		if importPath == full || strings.HasPrefix(importPath, full+"/") {
			return target, true
		}
	}
	return "", false
}

func matchesExact(importPath, modPrefix string, exact []string) (string, bool) {
	for _, target := range exact {
		full := modPrefix + target
		if importPath == full {
			return target, true
		}
	}
	return "", false
}

type importRule struct {
	name                  string
	sourcePrefixes        []string
	exactSources          []string
	excludeSourcePrefixes []string
	allowEmptySources     map[string]bool
	forbiddenDirect       []string
	forbiddenTransitive   []string
	checkTestImports      bool
	checkTestTransitive   bool
}

func collectTransitiveForTestImports(pkg listedPackage, byPath map[string]listedPackage) []string {
	seen := make(map[string]struct{})
	var out []string
	var visit func(imp string)
	visit = func(imp string) {
		if _, ok := seen[imp]; ok {
			return
		}
		seen[imp] = struct{}{}
		out = append(out, imp)
		if sub, ok := byPath[imp]; ok {
			for _, dep := range sub.Deps {
				if _, ok := seen[dep]; !ok {
					seen[dep] = struct{}{}
					out = append(out, dep)
				}
			}
		}
	}
	for _, imp := range pkg.TestImports {
		visit(imp)
	}
	for _, imp := range pkg.XTestImports {
		visit(imp)
	}
	return out
}

func TestArchitectureImportBoundaries(t *testing.T) {
	for _, tags := range []string{"", "nofleet"} {
		label := "default"
		if tags != "" {
			label = "tags=" + tags
		}
		t.Run(label, func(t *testing.T) {
			runArchitectureImportBoundaries(t, tags)
		})
	}
}

func runArchitectureImportBoundaries(t *testing.T, buildTags string) {
	modPrefix := modulePath(t) + "/"
	pkgs := loadPackages(t, buildTags, "./...")
	byPath := make(map[string]listedPackage, len(pkgs))
	for _, p := range pkgs {
		byPath[p.ImportPath] = p
	}

	deferredAndSensitive := []string{
		"internal/quota",
		"internal/hibernation",
		"internal/erasure",
		"internal/governance",
		"internal/breakglass",
		"internal/secretref",
		"internal/recordingwebm",
	}

	forbidBoth := func(targets ...string) ([]string, []string) {
		return targets, targets
	}

	addonPackages := []string{"productweb", "internal/fleet", "server/fleet"}
	providerForbiddenDirect, providerForbiddenTransitive := forbidBoth(
		"instance", "driver", "internal/composable",
		"product", "productapi", "productweb",
		"internal/fleet", "server/fleet", "server",
	)
	productForbiddenDirect, productForbiddenTransitive := forbidBoth(
		"instance", "driver", "internal/composable",
		"productweb", "internal/fleet", "server/fleet", "server",
	)
	roleProcessForbiddenDirect, roleProcessForbiddenTransitive := forbidBoth(
		"instance", "driver", "internal/composable",
		"server/api", "productweb", "internal/fleet", "server/fleet",
	)
	productWebForbiddenDirect, productWebForbiddenTransitive := forbidBoth(
		"internal/fleet", "server/fleet", "internal/composable",
		"instance", "driver", "server",
	)
	fleetCoreForbidden := append([]string{
		"config", "driver", "instance", "internal/composable",
		"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource", "internal/fleet/federation",
		"provider", "providerapi",
		"product", "productapi", "productweb", "gateway", "server",
	}, deferredAndSensitive...)
	serverFleetForbidden := append([]string{
		"server/api", "config", "driver", "instance", "internal/composable",
		"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource", "internal/fleet/federation",
		"server/fleet/redissession",
		"provider", "providerapi",
		"product", "productapi", "productweb", "gateway",
	}, deferredAndSensitive...)

	rules := []importRule{
		{
			name: "sandbox-core-foundation-layer2-layer4-must-not-import-addons",
			sourcePrefixes: []string{
				// Layer 1: Sandbox Core
				"blocks",
				"capabilities",
				"driver",
				"podruntime",
				"guestagent",
				"storage",
				"instance",
				"internal/composable",
				"server/api",
				"internal/egresscore",
				"internal/egressproxy",
				"internal/egressgateway",
				"internal/egressrelay",
				"internal/netpolicy",
				"internal/warmpool",
				"internal/recordingwebm",
				"internal/quota",
				"internal/hibernation",
				"internal/erasure",
				// Shared Foundation
				"config",
				"logger",
				"option",
				"profiles",
				"internal/secretfile",
				"internal/telemetry",
				// Layer 2: Enterprise Control Plane & Security Libraries
				"gateway",
				"internal/workloadpki",
				"internal/workloadtlsagent",
				"internal/secretref",
				"internal/breakglass",
				"internal/artifactverify",
				"internal/backup",
				"internal/rollout",
				// Layer 4: Verification / Contracts
				"internal/contractlock",
				"internal/conformance",
				"internal/productcontract",
			},
			exactSources: []string{
				"server",
			},
			forbiddenDirect:     addonPackages,
			forbiddenTransitive: addonPackages,
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:                "provider-surface-isolation",
			sourcePrefixes:      []string{"provider", "providerapi"},
			forbiddenDirect:     providerForbiddenDirect,
			forbiddenTransitive: providerForbiddenTransitive,
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:                "product-surface-isolation",
			sourcePrefixes:      []string{"product", "productapi"},
			forbiddenDirect:     productForbiddenDirect,
			forbiddenTransitive: productForbiddenTransitive,
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:                "roleprocess-isolation",
			sourcePrefixes:      []string{"roleprocess"},
			forbiddenDirect:     roleProcessForbiddenDirect,
			forbiddenTransitive: roleProcessForbiddenTransitive,
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:                "productweb-isolation",
			sourcePrefixes:      []string{"productweb"},
			forbiddenDirect:     productWebForbiddenDirect,
			forbiddenTransitive: productWebForbiddenTransitive,
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:                  "fleet-core-purity",
			sourcePrefixes:        []string{"internal/fleet"},
			excludeSourcePrefixes: []string{"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource", "internal/fleet/federation"},
			forbiddenDirect:       fleetCoreForbidden,
			forbiddenTransitive:   fleetCoreForbidden,
			checkTestImports:      true,
			checkTestTransitive:   true,
		},
		{
			name:                  "server-fleet-isolation",
			sourcePrefixes:        []string{"server/fleet"},
			excludeSourcePrefixes: []string{"server/fleet/redissession"},
			forbiddenDirect:       serverFleetForbidden,
			forbiddenTransitive:   serverFleetForbidden,
			checkTestImports:      true,
			checkTestTransitive:   true,
		},
		{
			name:                  "fleet-federation-core-containment",
			sourcePrefixes:        []string{"internal/fleet/federation"},
			excludeSourcePrefixes: []string{"internal/fleet/federation/httptransport"},
			forbiddenDirect: append([]string{
				"config", "driver", "instance", "internal/composable",
				"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource",
				"internal/fleet/federation/httptransport",
				"provider", "providerapi",
				"product", "productapi", "productweb", "gateway", "server",
			}, deferredAndSensitive...),
			forbiddenTransitive: append([]string{
				"config", "driver", "instance", "internal/composable",
				"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource",
				"internal/fleet/federation/httptransport",
				"provider", "providerapi",
				"product", "productapi", "productweb", "gateway", "server",
			}, deferredAndSensitive...),
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:           "fleet-federation-httptransport-containment",
			sourcePrefixes: []string{"internal/fleet/federation/httptransport"},
			forbiddenDirect: append([]string{
				"config", "driver", "instance", "internal/composable",
				"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource",
				"provider", "providerapi",
				"product", "productapi", "productweb", "gateway", "server",
			}, deferredAndSensitive...),
			forbiddenTransitive: append([]string{
				"config", "driver", "instance", "internal/composable",
				"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource",
				"provider", "providerapi",
				"product", "productapi", "productweb", "gateway", "server",
			}, deferredAndSensitive...),
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:           "server-fleet-redissession-containment",
			sourcePrefixes: []string{"server/fleet/redissession"},
			forbiddenDirect: append([]string{
				"server/api", "config", "driver", "instance", "internal/composable",
				"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource", "internal/fleet/federation",
				"provider", "providerapi",
				"product", "productapi", "productweb", "gateway",
			}, deferredAndSensitive...),
			forbiddenTransitive: append([]string{
				"server/api", "config", "driver", "instance", "internal/composable",
				"internal/fleet/solosource", "internal/fleet/solocontrol", "internal/fleet/k8ssource", "internal/fleet/federation",
				"provider", "providerapi",
				"product", "productapi", "productweb", "gateway",
			}, deferredAndSensitive...),
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name: "fleet-solosource-containment",
			sourcePrefixes: []string{
				"internal/fleet/solosource",
			},
			forbiddenDirect: []string{
				"config",
				"driver",
				"instance",
				"provider",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
			},
			forbiddenTransitive: []string{
				"driver",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
				"internal/composable/live",
				"internal/composable/recording",
				"internal/composable/gateway",
				"internal/composable/egress",
				"internal/breakglass",
				"internal/quota",
				"internal/hibernation",
				"internal/erasure",
				"internal/governance",
				"internal/recordingwebm",
			},
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:           "fleet-solocontrol-containment",
			sourcePrefixes: []string{"internal/fleet/solocontrol"},
			forbiddenDirect: []string{
				"config",
				"driver",
				"instance",
				"provider",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
			},
			forbiddenTransitive: []string{
				"driver",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
				"internal/breakglass",
				"internal/quota",
				"internal/hibernation",
				"internal/erasure",
				"internal/governance",
			},
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:         "composable-core-purity",
			exactSources: []string{"internal/composable"},
			forbiddenDirect: []string{
				"driver",
				"provider",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
				"internal/fleet",
				"internal/composable/live",
				"internal/composable/recording",
				"internal/composable/gateway",
				"internal/composable/egress",
				"internal/composable/pgstore",
				"internal/composable/k8sruntime",
				"internal/composable/dockerruntime",
				"internal/composable/valkeynotify",
			},
			forbiddenTransitive: []string{
				"driver",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
				"internal/fleet",
				"internal/composable/live",
				"internal/composable/recording",
				"internal/composable/gateway",
				"internal/composable/egress",
				"internal/composable/pgstore",
				"internal/composable/k8sruntime",
				"internal/composable/dockerruntime",
				"internal/composable/valkeynotify",
			},
			checkTestImports:    true,
			checkTestTransitive: true,
		},
		{
			name:           "fleet-k8ssource-containment",
			sourcePrefixes: []string{"internal/fleet/k8ssource"},
			forbiddenDirect: []string{
				"config",
				"driver",
				"instance",
				"internal/composable",
				"provider",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
			},
			forbiddenTransitive: append([]string{
				"config",
				"driver",
				"instance",
				"internal/composable",
				"provider",
				"providerapi",
				"product",
				"productapi",
				"productweb",
				"gateway",
				"server",
			}, deferredAndSensitive...),
			checkTestImports:    true,
			checkTestTransitive: true,
		},
	}

	for _, rule := range rules {
		t.Run(rule.name, func(t *testing.T) {
			matchedPrefix := make(map[string]int, len(rule.sourcePrefixes))
			matchedExact := make(map[string]int, len(rule.exactSources))

			for _, pkg := range pkgs {
				if _, excluded := matchesTarget(pkg.ImportPath, modPrefix, rule.excludeSourcePrefixes); excluded {
					continue
				}
				srcPrefix, isPrefix := matchesTarget(pkg.ImportPath, modPrefix, rule.sourcePrefixes)
				srcExact, isExact := matchesExact(pkg.ImportPath, modPrefix, rule.exactSources)
				if !isPrefix && !isExact {
					continue
				}
				if isPrefix {
					matchedPrefix[srcPrefix]++
				}
				if isExact {
					matchedExact[srcExact]++
				}

				for _, imp := range pkg.Imports {
					if target, bad := matchesTarget(imp, modPrefix, rule.forbiddenDirect); bad {
						t.Errorf("layer violation [%s]: %s directly imports forbidden package %s (matched %s)", rule.name, pkg.ImportPath, imp, target)
					}
				}
				for _, dep := range pkg.Deps {
					if target, bad := matchesTarget(dep, modPrefix, rule.forbiddenTransitive); bad {
						t.Errorf("layer violation [%s]: %s transitively depends on forbidden package %s (matched %s)", rule.name, pkg.ImportPath, dep, target)
					}
				}
				if rule.checkTestImports {
					for _, imp := range append(append([]string(nil), pkg.TestImports...), pkg.XTestImports...) {
						if target, bad := matchesTarget(imp, modPrefix, rule.forbiddenDirect); bad {
							t.Errorf("test layer violation [%s]: %s test imports forbidden package %s (matched %s)", rule.name, pkg.ImportPath, imp, target)
						}
					}
				}
				if rule.checkTestTransitive {
					for _, dep := range collectTransitiveForTestImports(pkg, byPath) {
						if target, bad := matchesTarget(dep, modPrefix, rule.forbiddenTransitive); bad {
							t.Errorf("test layer violation [%s]: %s test transitively depends on forbidden package %s (matched %s)", rule.name, pkg.ImportPath, dep, target)
						}
					}
				}
			}

			for _, prefix := range rule.sourcePrefixes {
				if matchedPrefix[prefix] == 0 && !rule.allowEmptySources[prefix] {
					t.Errorf("rule [%s]: source prefix %q matched zero packages (possible typo or stale rule)", rule.name, prefix)
				}
			}
			for _, exact := range rule.exactSources {
				if matchedExact[exact] == 0 && !rule.allowEmptySources[exact] {
					t.Errorf("rule [%s]: exact source %q matched zero packages (possible typo or stale rule)", rule.name, exact)
				}
			}
		})
	}
}

func TestNoFleetBuildTagStripsFleetPackages(t *testing.T) {
	modPrefix := modulePath(t) + "/"
	allPkgs := loadPackages(t, "nofleet", "./...")
	byPath := make(map[string]listedPackage, len(allPkgs))
	for _, p := range allPkgs {
		byPath[p.ImportPath] = p
	}

	pkgs := loadPackages(t, "nofleet", ".", "./cmd/...")
	forbidden := []string{"internal/fleet", "server/fleet"}
	for _, pkg := range pkgs {
		for _, imp := range pkg.Imports {
			if target, bad := matchesTarget(imp, modPrefix, forbidden); bad {
				t.Errorf("nofleet violation: %s directly imports %s (matched %s)", pkg.ImportPath, imp, target)
			}
		}
		for _, dep := range pkg.Deps {
			if target, bad := matchesTarget(dep, modPrefix, forbidden); bad {
				t.Errorf("nofleet violation: %s transitively depends on %s (matched %s)", pkg.ImportPath, dep, target)
			}
		}
		for _, dep := range collectTransitiveForTestImports(pkg, byPath) {
			if target, bad := matchesTarget(dep, modPrefix, forbidden); bad {
				t.Errorf("nofleet test violation: %s test imports/depends on %s (matched %s)", pkg.ImportPath, dep, target)
			}
		}
	}
}

// TestK8sSourceDirectRepoImportAllowlist enforces ADR 0063's strict invariant
// that internal/fleet/k8ssource directly imports ONLY internal/fleet among all
// repository-local packages (L-01).
func TestK8sSourceDirectRepoImportAllowlist(t *testing.T) {
	modPrefix := modulePath(t) + "/"
	pkgs := loadPackages(t, "", "./internal/fleet/k8ssource/...")
	if len(pkgs) == 0 {
		t.Fatal("expected internal/fleet/k8ssource package")
	}
	allowedDirect := map[string]bool{
		modPrefix + "internal/fleet": true,
	}
	for _, pkg := range pkgs {
		for _, imp := range pkg.Imports {
			if strings.HasPrefix(imp, modPrefix) && !allowedDirect[imp] {
				t.Errorf("k8ssource allowlist violation: %s directly imports non-allowlisted repo package %s", pkg.ImportPath, imp)
			}
		}
		for _, imp := range append(append([]string(nil), pkg.TestImports...), pkg.XTestImports...) {
			if strings.HasPrefix(imp, modPrefix) && !allowedDirect[imp] {
				t.Errorf("k8ssource test allowlist violation: %s test directly imports non-allowlisted repo package %s", pkg.ImportPath, imp)
			}
		}
	}
}

// TestFleetLeafThirdPartyContainment enforces ADR 0065's third-party isolation:
//   - internal/fleet and internal/fleet/federation have ZERO external third-party dependencies.
//   - server/fleet MUST NOT depend on github.com/coder/websocket or github.com/redis/go-redis/v9.
func TestFleetLeafThirdPartyContainment(t *testing.T) {
	modPrefix := modulePath(t) + "/"
	corePkgs := loadPackages(t, "", "./internal/fleet", "./internal/fleet/federation")
	for _, pkg := range corePkgs {
		for _, dep := range append(append([]string(nil), pkg.Imports...), pkg.Deps...) {
			if strings.HasPrefix(dep, modPrefix) {
				continue
			}
			// Stdlib packages have no dot in their first path segment.
			firstSeg := dep
			if idx := strings.IndexByte(dep, '/'); idx >= 0 {
				firstSeg = dep[:idx]
			}
			if strings.Contains(firstSeg, ".") {
				t.Errorf("zero-third-party violation: %s depends on external package %s", pkg.ImportPath, dep)
			}
		}
	}

	serverPkgs := loadPackages(t, "", "./server/fleet")
	forbiddenThirdParty := []string{
		"github.com/coder/websocket",
		"github.com/redis/go-redis/v9",
	}
	for _, pkg := range serverPkgs {
		for _, dep := range append(append([]string(nil), pkg.Imports...), pkg.Deps...) {
			for _, bad := range forbiddenThirdParty {
				if dep == bad || strings.HasPrefix(dep, bad+"/") {
					t.Errorf("third-party leaf containment violation: %s depends on %s", pkg.ImportPath, dep)
				}
			}
		}
	}
}

// TestComposableCoreThirdPartyPurity enforces ADR 0066 Invariant #6 directly on
// the internal/composable root package (independent of Fleet's import chain):
// concrete database, cache, container-daemon, and WebSocket drivers must live
// in leaf adapter packages wired only from cmd/.
func TestComposableCoreThirdPartyPurity(t *testing.T) {
	pkgs := loadPackages(t, "", "./internal/composable")
	if len(pkgs) == 0 {
		t.Fatal("expected internal/composable package")
	}
	forbiddenThirdParty := []string{
		"github.com/jackc/pgx/v5",
		"github.com/redis/go-redis/v9",
		"github.com/moby/moby",
		"github.com/coder/websocket",
	}
	for _, pkg := range pkgs {
		for _, dep := range append(append([]string(nil), pkg.Imports...), pkg.Deps...) {
			for _, bad := range forbiddenThirdParty {
				if dep == bad || strings.HasPrefix(dep, bad+"/") {
					t.Errorf("composable core purity violation: %s depends on %s", pkg.ImportPath, dep)
				}
			}
		}
	}

	// Enforce strict stdlib-only purity on pure zero-I/O decision subpackages
	// (lifecycle/ and planner/, ADR 0066).
	modPrefix := modulePath(t) + "/"
	purePkgs := loadPackages(t, "", "./internal/composable/lifecycle", "./internal/composable/planner")
	for _, pkg := range purePkgs {
		for _, imp := range pkg.Imports {
			if strings.HasPrefix(imp, modPrefix) || strings.Contains(imp, ".") {
				t.Errorf("pure composable subpackage %s must only import Go stdlib, got %q", pkg.ImportPath, imp)
			}
		}
	}
}
