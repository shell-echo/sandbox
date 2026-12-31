# Examples & Starter Templates

[简体中文](README.zh-CN.md)

Ready-to-run demos, zero-dependency SDK walkthroughs, AI agent integrations, live viewers, and starter configs for `sandbox`.

## Directory Index

| Path | What It Shows | Quick Try |
| :--- | :--- | :--- |
| [`demo`](demo/README.md) | 30fps Interactive Live Workbench (with Capability Slots + opt-in `/composable/*` bridge), 4-profile Docker demo, 5-second zero-Docker demo, and Go slot demo. | `./examples/demo/run-workbench.sh` |
| [`pod-runtime`](pod-runtime/README.md) | Zero-Docker Go walkthrough of `podruntime/` (UDS bootstrap, Ed25519 mTLS, `/v1/ext/*`, script extensions, regex search, incremental sync) + custom `Dockerfile`. | `go run ./examples/pod-runtime` |
| [`sdk-quickstart`](sdk-quickstart/README.md) | Zero-dependency Python & TypeScript SDK quickstarts (exec, chunked file I/O, traversal guard, teardown). | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`composable`](composable/README.md) | Local Docker `config.example.toml` plus Python, TypeScript, and `curl` `/composable/*` walkthroughs (`ETag`/`If-Match`, `409` fencing, Grants, revocation). | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`agent-integrations`](agent-integrations/README.md) | OpenAI tool-calling agent, LangChain `BaseTool` / LangGraph adapter, and Browser (CDP) + Coding `site_to_markdown` pipeline. | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`streaming-viewer`](streaming-viewer/README.md) | Zero-dependency `SandboxViewer` WebRTC player (Desktop / Browser / Terminal `fromGrant()`, input takeover, `403` revocation, `.webm` playback). | `python3 examples/streaming-viewer/serve.py` |
| [`mcp-client`](mcp-client/README.md) | Stdio MCP config (`mcp-config.json`) and runnable JSON-RPC 2.0 client (`mcp_stdio_demo.py`) for `cmd/mcp-server`. | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`fleet-console`](fleet-console/README.md) | Optional Solo Fleet Console (zero-Docker metadata/Ops + real Docker RFB 3.8 takeover, Frame Preview, WebM playback), Enterprise HTTPS config, and `-tags nofleet`. | `./examples/fleet-console/run-docker-fleet-live-demo.sh` |
| [`production-coding`](production-coding/README.md) | Turnkey 4-role production Coding onboarding (`sandbox init --profile prod-coding`, `sandbox doctor --strict`, and `--live` E2E). | `./examples/production-coding/run.sh --check` |
| [`deerflow`](deerflow/) | Starter `deerflow-config.yaml` and `sandbox-config.toml` templates for DeerFlow ([integration guide](../docs/deerflow-integration.md)). | See guide |
| [`curl-quickstart.sh`](curl-quickstart.sh) | Minimal `/health`, `/instances`, and `/metrics` lifecycle script for local `sandbox serve`. | `./examples/curl-quickstart.sh` |
