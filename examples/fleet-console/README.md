# Fleet Console Solo Example

[简体中文](README.zh-CN.md)

Runnable demos showing how `sandbox` stays pure Core by default (`fleet.enabled = false` or `-tags nofleet`) and how to enable the optional loopback Solo Fleet Console for read-only observation, fenced Ops, live RFB takeover, and Seekable WebM playback.

## Quick Run

```bash
# 1. Zero-Docker Solo demo (read-only sanitized metadata)
./examples/fleet-console/run-solo-fleet-demo.sh

# 2. Zero-Docker Solo demo + fenced emergency Ops & audit ledger (fleet:ops)
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh

# 3. Real Docker demo: Live RFB 3.8 takeover, Frame Preview & Seekable WebM playback
./examples/fleet-console/run-docker-fleet-live-demo.sh
```

![Sandbox Fleet Console — Optional Read-Only Sanitized Solo Demo](../../docs/assets/demos/fleet-console-live.png)

---

## Two Ways to Run `sandbox`

1. **Pure Sandbox Core (Default)**: `fleet.enabled = false` (or compiled with `go build -tags nofleet .`) — zero console listeners, routes, projection state, background goroutines, or Fleet config.
2. **Solo Mode + Optional Fleet Console**: Opt-in loopback-only sanitized observation (`http://127.0.0.1:8088/login`) across composable workspaces with dedicated `fleet_admin` credentials.

---

## Zero-Docker Solo Demo Details

`run-solo-fleet-demo.sh` handles setup automatically:

- Strips inherited `SANDBOX_*` environment variables.
- Generates isolated mode-`0600` credentials for Local API (`local-auth.json`) and Fleet Console (`fleet-admins.json`) in a temp directory.
- Starts `sandbox serve`, creates two composable workspaces, and runs until `Ctrl+C` (override ports with `API_PORT` / `FLEET_PORT`, avoiding port `80`).
- Set `FLEET_ENABLE_ALL=1` to flip all opt-in capability switches in config (`ops`, `frame_preview`, `live/takeover`, `playback`).

Open `http://127.0.0.1:8088/login` and paste the printed `fleet_admin` token (never put tokens in URLs).
The UI supports live EN/ZH switching, System/Light/Dark themes, and collapsible `sidebar-08` navigation (`Ctrl/Cmd+B`).

> [!NOTE]
> `run-solo-fleet-demo.sh` uses `runtime.driver = "fake"` (no Docker), which exercises **Read-Only Metadata** and **`FLEET_ENABLE_OPS=1`**.
> Real **Frame Preview**, **Live Terminal/RFB Takeover**, and **Seekable WebM Playback** require Docker with `[composable.live]` and `[composable.recording]` enabled (otherwise the UI reports them as unavailable).

---

## Real Docker Demo: Live RFB 3.8, Takeover & WebM Playback

`run-docker-fleet-live-demo.sh` auto-detects `sandbox/full:local` / `sandbox/full:veronica` (or builds `profiles/full`), then:

- Boots a Docker `full` workspace (`ws-desktop-live`) with `[composable.live]`, `[composable.frame_capture]`, `[composable.recording]`, and all `[fleet.capabilities.*]` toggles enabled.
- Opens an interactive target page inside `DISPLAY=:99` and records an initial Seekable WebM clip.
- Prints the login URL (`http://127.0.0.1:18088/login`) and ephemeral `fleet_admin` token.

| Live RFB 3.8 Observation & Human Takeover | On-Demand Frame Preview | Seekable WebM HTTP 206 Playback |
| :---: | :---: | :---: |
| ![Live RFB Takeover](../../docs/assets/demos/fleet-live-takeover.png) | ![Frame Preview](../../docs/assets/demos/fleet-frame-preview.png) | ![WebM Playback](../../docs/assets/demos/fleet-webm-playback.png) |

---

## Verify Pure Core Without Fleet Console

```bash
# Default config: fleet.enabled = false (no Fleet credentials required)
./sandbox init --profile dev --out ./local-dev
./sandbox serve --config ./local-dev/config.toml

# Compile-time stripped pure Core binary (zero Fleet code or UI assets)
go build -tags nofleet -o sandbox-core .
```

---

## Files

| File | Purpose |
| :--- | :--- |
| [`config.example.toml`](config.example.toml) | Minimal Solo dev config with separate `[server.api_auth]` and `[fleet.auth]` domains. |
| [`enterprise.example.toml`](enterprise.example.toml) | Enterprise `sandbox fleet serve` config (HTTPS, OIDC JWKS, `k8ssource`, plus ADR 0065 templates for multi-cluster `kubernetes_clusters`, `sandbox fleet peer` mTLS `peers`, Ed25519 delegation, and Redis/Valkey `session_store`). |
| [`run-solo-fleet-demo.sh`](run-solo-fleet-demo.sh) | Zero-Docker Solo launcher (`runtime.driver = "fake"`) for read-only metadata and fenced Ops. |
| [`run-docker-fleet-live-demo.sh`](run-docker-fleet-live-demo.sh) | Real Docker launcher for Frame Preview, Live RFB 3.8 `<canvas>` takeover, and Seekable WebM Range playback. |

## Related Documentation

- [Fleet Console Guide](../../docs/fleet-console.md)
- [ADR 0059](../../docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md) (Layered Core Boundaries)
- [ADR 0060](../../docs/adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md) (Optional Capabilities, Ops & Breakglass)
- [ADR 0064](../../docs/adr/0064-enterprise-production-fleet-console.md) (Enterprise Production Fleet Console)
- [ADR 0065](../../docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md) (Distributed Federation & HA Sessions)
