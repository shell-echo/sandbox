# Multi-Container Pod Runtime & Custom Extensions Demo

[简体中文](README.zh-CN.md)

A **zero-Docker, runnable** Go walkthrough of the `podruntime/` multi-container infrastructure and custom extension hooks, plus a custom `Dockerfile` template.

## Quick Run

Run from the repository root:

```bash
go run ./examples/pod-runtime
```

## What It Demonstrates

1. Bootstraps two isolated `supervisor + worker` nodes (`node-a`, `node-b`) with one-time unlinked UDS sockets and mutual Ed25519 authentication.
2. Registers an authenticated custom Go extension route (`/v1/ext/custom-info/ping`).
3. Dynamically installs a read-only script bundle via `InstallExtension` (no image rebuild) and runs it inside `node-a`'s worker.
4. Runs confined regex search and two cross-node incremental workspace syncs (`SyncWorkspaceCrossNode`), verifying the second sync skips the unchanged `512 KiB` artifact.

## Custom Software Image Template

To layer your own OS packages, toolchains, or scripts onto the base image, see [`Dockerfile.custom-example`](Dockerfile.custom-example) and the [Multi-Container Pod Runtime & Extension Guide](../../docs/pod-runtime.md).
