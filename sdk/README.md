# Client SDKs (Zero Runtime Dependencies)

[简体中文](README.zh-CN.md)

Official zero-dependency client SDKs for integrating AI agents, web frontends, and automation pipelines with `sandbox`.

## Quick Test

```bash
# Python SDK
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v

# TypeScript SDK
cd sdk/typescript && node --test tests/sdk.test.mjs
```

## Packages

| Path | Package | Runtime | Key Components |
| :--- | :--- | :--- | :--- |
| [`python/`](python/) | `sandbox-sdk` (`sandbox`) | Python 3.10+ stdlib | `SandboxClient`, `SandboxSession`, `SandboxManager`, optional `sandbox.deerflow:DeerFlowSandboxProvider` |
| [`typescript/`](typescript/) | `@shell-echo/sandbox-sdk` | TypeScript / ES2022 | `SandboxClient`, `SandboxViewer` |
| [`viewer/`](viewer/README.md) | `@shell-echo/sandbox-viewer` | Web Component (zero CDN) | `<sandbox-viewer>` for RFB, WebRTC, and PTY streams |

### Highlights

- **Python (`sdk/python/`)**: Covers `/instances` and `/composable/*` (`ETag`/`If-Match`/`expected_generation`, Grant issue/revoke), bounded exec, chunked file I/O with atomic temp-file rename on overwrites, and the DeerFlow adapter.
- **TypeScript (`sdk/typescript/`)**: Covers `/instances` and `/composable/*` with strict path/envelope validation, WebRTC live Desktop/Browser viewing, Terminal WebSockets, and zero-transcode `.webm` playback.

## Related Guides

- [5-Minute Quickstart](../docs/quickstart.md)
- [Composable Capability Layer Guide](../docs/composable-capabilities.md)
- [Live Video Streaming & Zero-Transcode Recording](../docs/streaming-and-recording.md)
- [DeerFlow Sandbox Integration](../docs/deerflow-integration.md)
