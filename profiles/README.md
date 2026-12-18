# Runtime Container Profiles

[简体中文](README.zh-CN.md)

This directory contains the hardened container image build contexts and security profile definitions behind `sandbox`'s **Unified Composable Capability Layer** (`coding` baseline + peer on-demand capabilities) and production Phase 6 profiles.

## Layout

| Path | Capability / Role | Surface Scope | Notes |
| :--- | :--- | :--- | :--- |
| [`coding-shell/`](coding-shell/) | `coding` baseline | Provider / Product + Local | Ultra-lightweight non-root (`65532:65532`) read-only rootfs coding & shell runtime. |
| [`coding-dev/`](coding-dev/image/README.md) | `coding-dev` CLI base | Local Composable | Lean Alpine 3.23 non-root (`1000:1000`) developer CLI base (`bash`, `git`, `curl`, `jq`, `ripgrep`, `python3`, `nodejs`/`npm`) for plug-and-play workspaces. |
| [`browser/`](browser/) | `browser` capability | Provider / Product + Local | Hardened Chromium runtime with custom `chromium-seccomp.json` (derived from Playwright under Apache-2.0). |
| [`desktop/`](desktop/) | `desktop` capability | Provider / Product + Local | Isolated Xvfb + Openbox + FFmpeg Linux desktop runtime. |
| [`vscode/`](vscode/) | `vscode` (`code-server`) | Local Composable only | Default-disabled (`0/0` zero-resident), on-demand attach over isolated native Linux UDS + Web Gateway. |
| [`jupyter/`](jupyter/) | `jupyter` (`JupyterLab`) | Local Composable only | Default-disabled (`0/0` zero-resident), on-demand attach over isolated native Linux UDS + Web Gateway. |
| [`full/`](full/) | Optional `full` composite | Local / single-host | Single-container Coding + Browser + Desktop image (deliberately omits VS Code and Jupyter). See [`full/README.md`](full/README.md). |
| [`phase6/`](phase6/) | Production security & local-role profiles | Production / Ops | Frozen Phase 6 `local-role/` and `security/` profile definitions verified by `cmd/verify-product-phase6-*`. |

## Related Documentation

- [Architecture](../docs/architecture.md)
- [Composable Capability Layer Guide](../docs/composable-capabilities.md)
- [Security Model](../docs/security.md)
