package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/profiles"
)

var (
	capValidateRequirePinned bool
	capValidateUser          string

	capInitAdapter string
	capInitDir     string
	capInitImage   string

	capListPluginsDir string
	capListJSON       bool
)

var capabilityCmd = &cobra.Command{
	Use:   "capability",
	Short: "Author, validate, and inspect sandbox.capability/v1 plugins",
	Long: `Tools for developing and verifying open sandbox.capability/v1 plugins.

Built-in capabilities (profiles/*/capability.yaml) and third-party plugins
share the exact same manifest schema and compiler policy ceilings.`,
	// Override root PersistentPreRunE so offline authoring/validation commands
	// never touch log files, production credentials, or CWD config.toml.
	PersistentPreRunE: func(*cobra.Command, []string) error {
		return nil
	},
}

var capabilityValidateCmd = &cobra.Command{
	Use:   "validate <manifest-file-or-dir>",
	Short: "Validate a capability.yaml file or plugins directory against the Capability Plugin Standard",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runCapabilityValidate(cmd.Context(), args[0], capValidateRequirePinned, capValidateUser, cmd.OutOrStdout())
	},
}

var capabilityInitCmd = &cobra.Command{
	Use:   "init <capability-id>",
	Short: "Scaffold a new standards-compliant capability plugin directory",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runCapabilityInit(args[0], capInitAdapter, capInitDir, capInitImage, cmd.OutOrStdout())
	},
}

var capabilityListCmd = &cobra.Command{
	Use:   "list",
	Short: "List built-in official reference capabilities and optional external plugins",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runCapabilityList(cmd.Context(), capListPluginsDir, capListJSON, cmd.OutOrStdout())
	},
}

func init() {
	capabilityValidateCmd.Flags().BoolVar(&capValidateRequirePinned, "require-pinned-images", false, "require sha256-pinned OCI image references")
	capabilityValidateCmd.Flags().StringVar(&capValidateUser, "workload-user", "1000:1000", "unified numeric non-root uid:gid policy user")

	capabilityInitCmd.Flags().StringVar(&capInitAdapter, "adapter", "exec", "capability adapter: exec or web-http")
	capabilityInitCmd.Flags().StringVar(&capInitDir, "dir", ".", "parent directory where <capability-id>/ will be created")
	capabilityInitCmd.Flags().StringVar(&capInitImage, "image", "", "container image reference (defaults to sandbox/<id>:local)")

	capabilityListCmd.Flags().StringVar(&capListPluginsDir, "plugins-dir", "", "optional external plugins directory to inspect alongside built-ins")
	capabilityListCmd.Flags().BoolVar(&capListJSON, "json", false, "output JSON instead of a table")

	capabilityCmd.AddCommand(capabilityValidateCmd, capabilityInitCmd, capabilityListCmd)
	rootCmd.AddCommand(capabilityCmd)
}

func runCapabilityValidate(ctx context.Context, target string, requirePinned bool, workloadUser string, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	policy := composable.DefaultRuntimePolicy()
	if strings.TrimSpace(workloadUser) != "" {
		policy.DefaultWorkloadUser = strings.TrimSpace(workloadUser)
	}
	policy.RequirePinnedImages = requirePinned
	if err := policy.Validate(); err != nil {
		return err
	}

	absTarget, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve target path: %w", err)
	}
	info, err := os.Lstat(absTarget)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink target %q", target)
	}

	var manifests []capabilities.Manifest
	if !info.IsDir() {
		m, err := capabilities.LoadFile(ctx, absTarget)
		if err != nil {
			return err
		}
		manifests = []capabilities.Manifest{m}
	} else {
		// Support either a single plugin directory (<dir>/capability.yaml)
		// or a multi-plugin plugins_dir (<dir>/*.yaml & <dir>/*/capability.yaml).
		singlePath := filepath.Join(absTarget, capabilities.ManifestFilename)
		if sInfo, sErr := os.Lstat(singlePath); sErr == nil && sInfo.Mode().IsRegular() {
			m, err := capabilities.LoadFile(ctx, singlePath)
			if err != nil {
				return err
			}
			manifests = []capabilities.Manifest{m}
		} else {
			cat, err := capabilities.LoadDir(ctx, absTarget)
			if err != nil {
				return err
			}
			manifests = cat.List()
			if len(manifests) == 0 {
				return fmt.Errorf("no capability manifests found in %q", target)
			}
		}
	}

	for _, m := range manifests {
		spec, err := composable.CompileManifestForValidation(m, policy)
		if err != nil {
			return fmt.Errorf("capability %q failed validation: %w", m.Metadata.ID, err)
		}
		fmt.Fprintf(out, "OK  %-16s version=%-8s adapter=%-11s mount=%-4s digest=%s\n",
			spec.ID, m.Metadata.Version, spec.Adapter, spec.WorkspaceMountMode, spec.SpecDigest[:19])
	}
	return nil
}

func runCapabilityInit(id, adapter, parentDir, imageRef string, out io.Writer) error {
	if !capabilities.IsValidCapabilityID(id) {
		return fmt.Errorf("invalid capability id %q (must match ^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$)", id)
	}
	if bCat, err := profiles.BuiltinCatalog(); err == nil && bCat != nil {
		if _, isBuiltin := bCat.Get(id); isBuiltin {
			return fmt.Errorf("capability id %q is reserved by a built-in profile; choose a distinct plugin id", id)
		}
	}
	if adapter != "exec" && adapter != "web-http" {
		return fmt.Errorf("init only scaffolds exec or web-http adapters, got %q", adapter)
	}
	if strings.TrimSpace(imageRef) == "" {
		imageRef = fmt.Sprintf("sandbox/%s:local", id)
	}
	absParent, err := filepath.Abs(parentDir)
	if err != nil {
		return fmt.Errorf("resolve output directory: %w", err)
	}
	pInfo, err := os.Lstat(absParent)
	if err != nil {
		return fmt.Errorf("inspect parent directory: %w", err)
	}
	if pInfo.Mode()&os.ModeSymlink != 0 || !pInfo.IsDir() {
		return fmt.Errorf("parent directory %q must be a real directory", parentDir)
	}

	pluginDir := filepath.Join(absParent, id)
	if _, err := os.Lstat(pluginDir); err == nil {
		return fmt.Errorf("target plugin directory %q already exists; refusing to overwrite", pluginDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := os.Mkdir(pluginDir, 0o755); err != nil {
		return fmt.Errorf("create plugin directory: %w", err)
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(pluginDir)
		}
	}()

	files := scaffoldPluginFiles(id, adapter, imageRef)
	for name, content := range files {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(pluginDir, name), []byte(content), mode); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}

	// Self-verify the scaffolded manifest immediately so init never emits invalid YAML.
	if err := runCapabilityValidate(context.Background(), pluginDir, false, "1000:1000", io.Discard); err != nil {
		return fmt.Errorf("scaffolded manifest failed validation: %w", err)
	}
	cleanupOnErr = false

	fmt.Fprintf(out, "Scaffolded capability plugin %q (%s) in %s\n", id, adapter, pluginDir)
	fmt.Fprintf(out, "Next steps:\n")
	fmt.Fprintf(out, "  1. Customize %s/Dockerfile and %s/capability.yaml\n", pluginDir, pluginDir)
	fmt.Fprintf(out, "  2. Validate: sandbox capability validate %s\n", pluginDir)
	fmt.Fprintf(out, "  3. Build:    docker build -t %s %s\n", imageRef, pluginDir)
	return nil
}

func scaffoldPluginFiles(id, adapter, imageRef string) map[string]string {
	if adapter == "web-http" {
		return map[string]string{
			capabilities.ManifestFilename: fmt.Sprintf(`apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: %s
  version: 0.1.0
  description: "Custom web-http capability plugin (%s)"
  category: web
  tags:
    - %s
    - web
  maintainer: developer
spec:
  adapter: web-http
  default_enabled: false
  runtime:
    image: %q
    command:
      - "/usr/local/bin/entrypoint.sh"
    working_directory: "/mnt/user-data"
    env:
      APP_CACHE_DIR: "/home/sandbox/.cache/%s"
    tmpfs:
      "/tmp": "rw,nosuid,nodev,size=128m,mode=1777"
      "/home/sandbox/.cache": "rw,nosuid,nodev,size=256m,mode=0700"
  resources:
    memory_bytes: 1073741824
    nano_cpus: 2000000000
    pids_limit: 512
  workspace:
    mount_mode: rw
  access:
    supported_modes:
      - view
      - control
    default_mode: view
    view_policy:
      allow_methods:
        - GET
        - HEAD
        - OPTIONS
      allow_websocket: false
      deny_path_prefixes:
        - /admin
      require_readonly_mount: true
      inject_readonly_banner: true
  lifecycle:
    idle_detach_ttl_seconds: 600
`, id, id, id, imageRef, id),
			"Dockerfile": `FROM alpine:3.23

RUN apk add --no-cache ca-certificates python3 \
    && addgroup -g 1000 sandbox \
    && adduser -D -u 1000 -G sandbox -h /home/sandbox sandbox \
    && mkdir -p /mnt/user-data /home/sandbox/.cache /run/sandbox-cap \
    && chown -R 1000:1000 /mnt/user-data /home/sandbox /run/sandbox-cap

COPY --chmod=0555 entrypoint.sh /usr/local/bin/entrypoint.sh

USER 1000:1000
WORKDIR /mnt/user-data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
`,
			"entrypoint.sh": `#!/bin/sh
set -eu

SOCK="/run/sandbox-cap/cap.sock"
ACCESS_MODE="${SANDBOX_ACCESS_MODE:-view}"
if [ "${ACCESS_MODE}" != "view" ] && [ "${ACCESS_MODE}" != "control" ]; then
  echo "invalid SANDBOX_ACCESS_MODE=${ACCESS_MODE}" >&2
  exit 1
fi
rm -f "${SOCK}"

exec python3 - "${SOCK}" "${ACCESS_MODE}" <<'PY'
import http.server, os, socketserver, sys

sock_path, access_mode = sys.argv[1], sys.argv[2]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"<html><body><h1>Sandbox Web Capability</h1><p>mode={access_mode}</p></body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        return

class UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True

srv = UnixHTTPServer(sock_path, Handler)
os.chmod(sock_path, 0o600)
srv.serve_forever()
PY
`,
			"README.md": fmt.Sprintf("# `%s` Capability Plugin (`web-http`)\n\n1. Validate: `sandbox capability validate .`\n2. Build: `docker build -t %s .`\n3. Enable in `config.toml` via `composable.plugins_dir` + `composable.enabled_plugins = [\"%s\"]`.\n", id, imageRef, id),
		}
	}

	return map[string]string{
		capabilities.ManifestFilename: fmt.Sprintf(`apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: %s
  version: 0.1.0
  description: "Custom CLI toolchain capability plugin (%s)"
  category: toolchain
  tags:
    - %s
    - cli
  maintainer: developer
spec:
  adapter: exec
  default_enabled: false
  runtime:
    image: %q
    command:
      - "/bin/sh"
      - "-c"
      - "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    working_directory: "/mnt/user-data"
    env:
      TOOL_CACHE_DIR: "/home/sandbox/.cache/%s"
    tmpfs:
      "/tmp": "rw,nosuid,nodev,size=128m,mode=1777"
      "/home/sandbox/.cache": "rw,nosuid,nodev,size=256m,mode=0700"
  resources:
    memory_bytes: 1073741824
    nano_cpus: 2000000000
    pids_limit: 512
  workspace:
    mount_mode: rw
  lifecycle:
    idle_detach_ttl_seconds: 600
`, id, id, id, imageRef, id),
		"Dockerfile": `FROM alpine:3.23

RUN apk add --no-cache ca-certificates bash git \
    && addgroup -g 1000 sandbox \
    && adduser -D -u 1000 -G sandbox -h /home/sandbox sandbox \
    && mkdir -p /mnt/user-data /home/sandbox/.cache \
    && chown -R 1000:1000 /mnt/user-data /home/sandbox

USER 1000:1000
WORKDIR /mnt/user-data
CMD ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
`,
		"README.md": fmt.Sprintf("# `%s` Capability Plugin (`exec`)\n\n1. Validate: `sandbox capability validate .`\n2. Build: `docker build -t %s .`\n3. Enable in `config.toml` via `composable.plugins_dir` + `composable.enabled_plugins = [\"%s\"]`.\n", id, imageRef, id),
	}
}

type capabilityListEntry struct {
	ID             string   `json:"id"`
	Version        string   `json:"version,omitempty"`
	Adapter        string   `json:"adapter"`
	Category       string   `json:"category,omitempty"`
	Source         string   `json:"source"`
	DefaultEnabled bool     `json:"default_enabled"`
	Tags           []string `json:"tags,omitempty"`
	Description    string   `json:"description,omitempty"`
}

func runCapabilityList(ctx context.Context, pluginsDir string, asJSON bool, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var pluginCat *capabilities.Catalog
	if strings.TrimSpace(pluginsDir) != "" {
		loaded, err := capabilities.LoadDir(ctx, pluginsDir)
		if err != nil {
			return fmt.Errorf("load plugins_dir: %w", err)
		}
		pluginCat = loaded
	}
	reg, err := composable.Compile(composable.CompileInput{
		Plugins: pluginCat,
	})
	if err != nil {
		return err
	}
	all := reg.ListAll()
	entries := make([]capabilityListEntry, 0, len(all))
	for _, s := range all {
		entries = append(entries, capabilityListEntry{
			ID:             s.ID,
			Version:        s.Version,
			Adapter:        string(s.Adapter),
			Category:       string(s.Category),
			Source:         string(s.Source),
			DefaultEnabled: s.Enabled,
			Tags:           append([]string(nil), s.Tags...),
			Description:    s.Description,
		})
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tVERSION\tADAPTER\tCATEGORY\tSOURCE\tENABLED\tTAGS\tDESCRIPTION")
	for _, e := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%t\t%s\t%s\n",
			e.ID, e.Version, e.Adapter, e.Category, e.Source, e.DefaultEnabled, strings.Join(e.Tags, ","), e.Description)
	}
	return tw.Flush()
}

// Keep reference to profiles package explicit in case callers inspect built-ins directly.
var _ = profiles.BuiltinCatalog
