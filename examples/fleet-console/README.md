# Fleet Console Solo Example

[简体中文](README.zh-CN.md)

This example demonstrates two ways to run `sandbox`:

1. **Pure Sandbox Core (Default)**: `fleet.enabled = false` (or compiled with `go build -tags nofleet .`) — zero console listeners, zero routes, zero projection state, zero background goroutines, and zero Fleet configuration required.
2. **Solo Mode + Optional Read-Only Fleet Console**: Opt-in loopback-only sanitized metadata observation (`http://127.0.0.1:8088/login`) across multiple composable workspaces with dedicated `fleet_admin` credentials.

![Sandbox Fleet Console — Optional Read-Only Sanitized Solo Demo](../../docs/assets/demos/fleet-console-live.png)

---

## Quick Run (Zero-Docker Fake Runtime Demo)

The helper script strips inherited `SANDBOX_*` environment variables, generates isolated mode-`0600` credentials for Local API (`local-auth.json`) and Fleet Console (`fleet-admins.json`) in a temporary directory, starts `sandbox serve`, creates two composable workspaces, and keeps Fleet Console running until `Ctrl+C` (override ports with `API_PORT` / `FLEET_PORT`, avoiding port `80`):

```bash
# Default: strictly read-only sanitized metadata
./examples/fleet-console/run-solo-fleet-demo.sh

# Optional: also enable fenced emergency ops + audit ledger (fleet:ops)
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh

# Optional: enable all opt-in capability switches in config (ops, frame_preview, live/takeover, playback)
FLEET_ENABLE_ALL=1 ./examples/fleet-console/run-solo-fleet-demo.sh
```

> [!NOTE]
> The quick-run script uses `runtime.driver = "fake"` (zero Docker required), which directly exercises **Read-Only Metadata** and **`FLEET_ENABLE_OPS=1` (Fenced Ops + Audit Ledger)**. Real **On-Demand Frame Preview**, **Live Terminal/RFB View & Takeover**, and **Seekable WebM Recording/Playback** require a Docker runtime with `[composable.live]` and `[composable.recording]` enabled (otherwise Fleet Console honestly reports those capabilities as unavailable).

Then open `http://127.0.0.1:8088/login` and paste the dedicated `fleet_admin` token printed by the script (never pass the token in a URL).

### Optional: Verify Pure Core Without Fleet Console

```bash
# Default config: fleet.enabled = false (no Fleet credentials required)
./sandbox init --profile dev --out ./local-dev
./sandbox serve --config ./local-dev/config.toml

# Compile-time stripped pure Core binary (zero Fleet code or static UI assets)
go build -tags nofleet -o sandbox-core .
```

---

## Files

- [`config.example.toml`](config.example.toml) — Minimal Solo development configuration showing separate `[server.api_auth]` and `[fleet.auth]` credential domains.
- [`enterprise.example.toml`](enterprise.example.toml) — Enterprise production configuration for the independent `sandbox fleet serve` command (HTTPS + OIDC JWKS + Kubernetes `k8ssource` + hash-chained audit ledger + low-cardinality Prometheus `/metrics`).
- [`run-solo-fleet-demo.sh`](run-solo-fleet-demo.sh) — Self-contained Solo launcher that creates sample workspaces, prints the dedicated `fleet_admin` token, and cleans up temporary state on exit.

See [Fleet Console Guide](../../docs/fleet-console.md), [ADR 0059](../../docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md), [ADR 0060](../../docs/adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md), and [ADR 0064](../../docs/adr/0064-enterprise-production-fleet-console.md) for the complete Solo & Enterprise security boundaries.
