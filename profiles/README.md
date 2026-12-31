# Runtime Container Profiles

[简体中文](README.zh-CN.md)

This directory holds the hardened container image build contexts and security profiles for `sandbox`'s **Unified Composable Capability Layer** (`coding` baseline + on-demand capabilities) and production Phase 6 profiles.

## Quick Build

```bash
# Headless Debian/glibc data & document runtime (recommended default):
docker build -t sandbox/coding-data:local profiles/coding-data/image

# Lean Alpine CLI base:
docker build -t sandbox/coding-dev:local profiles/coding-dev/image

# Full single-container Coding + Browser + Desktop image:
docker build -t sandbox/full:local profiles/full
```

## Directory Layout

| Path | Capability / Role | Surface Scope | Highlights |
| :--- | :--- | :--- | :--- |
| [`coding/capability.yaml`](coding/capability.yaml) | `coding` default preset | Local Composable | Embedded `sandbox.capability/v1` manifest for the lightweight `alpine:3.24` base. |
| [`coding-shell/`](coding-shell/) | `coding` locked image | Provider / Product + Local | Non-root (`65532:65532`) read-only rootfs coding & shell runtime. |
| [`coding-dev/`](coding-dev/capability.yaml) | `coding-dev` CLI base | Local Composable | Alpine 3.24 (`1000:1000`, ~226 MiB): `bash`, `git`, `curl`, `jq`, `ripgrep`, `python3`, `nodejs`/`npm`, `/mnt/projected` tmpfs. |
| [`coding-data/`](coding-data/capability.yaml) | `coding-data` glibc data/doc base | Local Composable + Production `/instances` | Debian Bookworm (`1000:1000`, ~350–450 MiB): Python 3.12 (`uv`, `pandas`, `matplotlib`, `openpyxl`, `pillow`, `pypdf`, `python-docx`, `python-pptx`, `duckdb`, `pdfplumber`), Node.js, `ripgrep`, `jq`, `sqlite3`; zero GUI overhead. |
| [`browser/`](browser/capability.yaml) | `browser` capability | Provider / Product + Local | Hardened Chromium runtime with `capability.yaml` and custom `chromium-seccomp.json` (Playwright-derived, Apache-2.0). |
| [`desktop/`](desktop/capability.yaml) | `desktop` capability | Provider / Product + Local | Isolated Xvfb + Openbox + FFmpeg Linux desktop runtime with `capability.yaml`. |
| [`vscode/`](vscode/capability.yaml) | `vscode` (`code-server`) | Local Composable only | Disabled by default (`0/0` zero-resident); attaches on demand over Linux UDS + Web Gateway. |
| [`jupyter/`](jupyter/capability.yaml) | `jupyter` (`JupyterLab`) | Local Composable only | Disabled by default (`0/0` zero-resident); attaches on demand over Linux UDS + Web Gateway. |
| [`full/`](full/capability.yaml) | Optional `full` composite | Local / single-host | Single-container Coding + Browser + Desktop (`provides: [coding, browser, desktop]`). See [`full/README.md`](full/README.md). |
| [`podruntime/`](podruntime/README.md) | `podruntime` multi-container base | Kubernetes / Pod runtime | Non-root (`1000:1000`) multi-mode `sandbox-pod-runtime` (`supervisor` / `worker` / `browser`) with optional `INSTALL_BROWSER=true`. |
| [`phase6/`](phase6/) | Production security & local-role profiles | Production / Ops | Frozen Phase 6 `local-role/` and `security/` profiles verified by `cmd/verify-product-phase6-*`. |

All 8 built-in capability manifests are embedded via [`builtin.go`](builtin.go) and run through the same `sandbox.capability/v1` pipeline as third-party plugins (see [`examples/plugins/flutter/`](../examples/plugins/flutter/README.md)).

## Related Documentation

- [Open Capability Plugin Standard (`sandbox.capability/v1`)](../docs/capability-plugin-standard.md)
- [Architecture](../docs/architecture.md)
- [Composable Capability Layer Guide](../docs/composable-capabilities.md)
- [Security Model](../docs/security.md)
