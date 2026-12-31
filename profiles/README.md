# Runtime Container Profiles

[简体中文](README.zh-CN.md)

This directory contains the hardened container image build contexts and security profile definitions behind `sandbox`'s **Unified Composable Capability Layer** (`coding` baseline + peer on-demand capabilities) and production Phase 6 profiles.

## Layout

| Path | Capability / Role | Surface Scope | Notes |
| :--- | :--- | :--- | :--- |
| [`coding/capability.yaml`](coding/capability.yaml) | `coding` default preset | Local Composable | Embedded official `sandbox.capability/v1` manifest for the default lightweight `alpine:3.24` base. |
| [`coding-shell/`](coding-shell/) | `coding` locked image | Provider / Product + Local | Ultra-lightweight non-root (`65532:65532`) read-only rootfs coding & shell runtime. |
| [`coding-dev/`](coding-dev/capability.yaml) | `coding-dev` CLI base | Local Composable | Lean Alpine 3.24 non-root (`1000:1000`, ~226 MiB) developer CLI base (`bash`, `git`, `curl`, `jq`, `ripgrep`, `python3`, `nodejs`/`npm`) with `/mnt/projected` tmpfs support and standard `capability.yaml`. |
| [`coding-data/`](coding-data/capability.yaml) | `coding-data` glibc data/doc base | Local Composable + Production `/instances` | Lean Debian Bookworm (`glibc`) non-root (`1000:1000`, ~350–450 MiB) Python 3.12 data/document + Node.js runtime (`uv`, `pandas`, `matplotlib`, `openpyxl`, `pillow`, `pypdf`, `python-docx`, `python-pptx`, `duckdb`, `pdfplumber`, `ripgrep`, `jq`, `sqlite3`) with `/mnt/projected` tmpfs support and zero GUI/Chrome overhead. |
| [`browser/`](browser/capability.yaml) | `browser` capability | Provider / Product + Local | Hardened Chromium runtime with `capability.yaml` and custom `chromium-seccomp.json` (derived from Playwright under Apache-2.0). |
| [`desktop/`](desktop/capability.yaml) | `desktop` capability | Provider / Product + Local | Isolated Xvfb + Openbox + FFmpeg Linux desktop runtime with standard `capability.yaml`. |
| [`vscode/`](vscode/capability.yaml) | `vscode` (`code-server`) | Local Composable only | Default-disabled (`0/0` zero-resident), on-demand attach over isolated native Linux UDS + Web Gateway. |
| [`jupyter/`](jupyter/capability.yaml) | `jupyter` (`JupyterLab`) | Local Composable only | Default-disabled (`0/0` zero-resident), on-demand attach over isolated native Linux UDS + Web Gateway. |
| [`full/`](full/capability.yaml) | Optional `full` composite | Local / single-host | Single-container Coding + Browser + Desktop image (`provides: [coding, browser, desktop]`). See [`full/README.md`](full/README.md). |
| [`podruntime/`](podruntime/README.md) | `podruntime` multi-container base | Kubernetes / Pod runtime | Non-root (`1000:1000`) multi-mode `sandbox-pod-runtime` image (`supervisor` / `worker` / `browser`) with optional `INSTALL_BROWSER=true` and custom tool derivation. |
| [`phase6/`](phase6/) | Production security & local-role profiles | Production / Ops | Frozen Phase 6 `local-role/` and `security/` profile definitions verified by `cmd/verify-product-phase6-*`. |

All 8 built-in capability manifests are embedded via [`builtin.go`](builtin.go) and compiled through the exact same `sandbox.capability/v1` pipeline as third-party plugins (see [`examples/plugins/flutter/`](../examples/plugins/flutter/README.md)).

## Related Documentation

- [Open Capability Plugin Standard (`sandbox.capability/v1`)](../docs/capability-plugin-standard.md)
- [Architecture](../docs/architecture.md)
- [Composable Capability Layer Guide](../docs/composable-capabilities.md)
- [Security Model](../docs/security.md)
