# Client SDKs (Zero Runtime Dependencies)

[简体中文](README.zh-CN.md)

This directory contains the official zero-dependency client SDKs for integrating AI agents, web frontends, and automation pipelines with `sandbox`.

## Layout

| Path | Package | Scope |
| :--- | :--- | :--- |
| [`python/`](python/) | `sandbox-sdk` (`sandbox`) | Python 3.10+ stdlib-only SDK: `SandboxClient` (`/instances` & `/composable/*` with `ETag`/`If-Match`/`expected_generation` & Grant issue/revoke), `SandboxSession` (bounded exec + chunked file I/O with atomic temp-file rename on overwrites), `SandboxManager`, and optional `sandbox.deerflow:DeerFlowSandboxProvider`. |
| [`typescript/`](typescript/) | `@shell-echo/sandbox-sdk` | TypeScript / ES2022 zero-dependency SDK: `SandboxClient` (`/instances` & `/composable/*` with strict path/envelope validation) and `SandboxViewer` (WebRTC live Desktop/Browser player, Terminal WebSocket client, and zero-transcode `.webm` recording playback). |

## Quick Test Commands

```bash
# Python SDK
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v

# TypeScript SDK
cd sdk/typescript && node --test tests/sdk.test.mjs
```

## Related Guides

- [5-Minute Quickstart](../docs/quickstart.md)
- [Composable Capability Layer Guide](../docs/composable-capabilities.md)
- [Live Video Streaming & Zero-Transcode Recording](../docs/streaming-and-recording.md)
- [DeerFlow Sandbox Integration](../docs/deerflow-integration.md)
