# Multi-Container Pod Runtime & Custom Extensions Demo (`examples/pod-runtime/`)

[简体中文](README.zh-CN.md)

This directory contains a **zero-Docker, ready-to-run** Go walkthrough demonstrating the `podruntime/` infrastructure and user extension hooks:

1. Bootstraps two isolated `supervisor + worker` nodes (`node-a` and `node-b`) using one-time unlinked UDS sockets and mutual Ed25519 authentication.
2. Registers a custom authenticated Go extension handler (`/v1/ext/custom-info/ping`).
3. Dynamically installs a read-only user script bundle via `InstallExtension` (without rebuilding any image) and executes it inside `node-a`'s worker.
4. Runs confined regex search and two cross-node incremental workspace syncs (`SyncWorkspaceCrossNode`), verifying the second sync skips the unchanged 512 KiB artifact.

## Quick Run

From the repository root:

```bash
go run ./examples/pod-runtime
```

## Custom Software Image Template

To bundle your own OS packages, toolchains, or preinstalled scripts into a derived container image, see [`Dockerfile.custom-example`](Dockerfile.custom-example) and the [Multi-Container Pod Runtime & Extension Guide](../../docs/pod-runtime.md).
