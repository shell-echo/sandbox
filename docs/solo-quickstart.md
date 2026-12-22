# Solo & Small-Team Quickstart (Zero External Dependencies)

Run the complete `sandbox` experience—`coding` base, 60fps TigerVNC RFB remote desktop (`product-rfb.v1`), shared GUI Chromium + CDP, `<sandbox-viewer>`, controlled outbound egress, and automatic idle slot reclamation—on a single macOS (Docker Desktop) or Linux workstation/VPS with **zero PostgreSQL, Valkey, S3, or Kubernetes required**.

## 1. Build the Binary & Interactive Desktop Image

```bash
go build -o sandbox .
docker build -t sandbox/full:local profiles/full
# Optional pure desktop RFB image:
docker build -t sandbox/desktop-rfb:local profiles/desktop/rfb
```

## 2. Create Minimal `solo-config.toml`

```toml
[application]
name = "sandbox"
mode = "development"

[server.api]
host = "127.0.0.1"
port = 8080

[repository]
driver = "file"

[repository.file]
path = "./local-solo/instances.json"

[runtime]
driver = "docker"

[runtime.docker]
image = "alpine:3.23"
pull_policy = "if_not_present"
memory_bytes = 536870912
nano_cpus = 1000000000
pids_limit = 256
user = "1000:1000"
namespace = "solo"
controller_id = "solo-local"

[composable]
enabled = true
slot_idle_ttl_seconds = 600

[composable.live]
enabled = true
rfb_enabled = true
host = "127.0.0.1"
port = 8086
allowed_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]

[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
supernet = "10.200.0.0/16"

[composable.network_policies.public-web]
mode = "public_web"
allowed_ports = [80, 443]

[capabilities.full]
enabled = true
image = "sandbox/full:local"
[capabilities.full.env]
FULL_ENABLE_X11 = "1"
FULL_ENABLE_CDP = "1"
FULL_SCREEN = "1920x1080"
```

## 3. Start `sandbox serve`

```bash
./sandbox serve --config ./solo-config.toml
```

## 4. Embed `<sandbox-viewer>` (Zero CDN)

```html
<script type="module">
  import "@shell-echo/sandbox-viewer";

  const viewer = document.querySelector("sandbox-viewer");
  // Mint a grant from POST /composable/workspaces/:id/slots/full/connections
  // with { protocol_profile: "product-rfb.v1", access_mode: "view" }
  viewer.grant = grant;

  // Seamless 0ms human takeover without reconnecting or black-screen flicker:
  // 1) POST /composable/connections/:connection_id/mode { access_mode: "control" }
  // 2) viewer.readOnly = false;
</script>

<sandbox-viewer theme="auto" style="width: 100%; height: 720px;"></sandbox-viewer>
```

## Smooth Upgrade Path to Enterprise

Your application code (`SandboxClient` + `<sandbox-viewer>` + `ConnectionGrant` + `ControlLease`) requires **zero rewrite** when moving to Enterprise Multi-Tenant Kubernetes—only the backend configuration switches from local file/Docker to PostgreSQL + Valkey + S3 + Kubernetes (`docs/enterprise-cluster-blueprint.md`).
