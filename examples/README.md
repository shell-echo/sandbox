# Examples & Starter Templates

[简体中文](README.zh-CN.md)

Ready-to-run demos, zero-dependency SDK walkthroughs, AI agent integrations, streaming viewer, and starter configurations for `sandbox`.

## Layout

| Path | Purpose | Quick Try |
| :--- | :--- | :--- |
| [`demo`](demo/README.md) | Flagship **30fps Interactive Live Workbench** (with unified Capability Slots panel + opt-in live `/composable/*` bridge), real 4-profile Docker demo, 5-second zero-Docker demo, and Go composable slot demo. | `./examples/demo/run-workbench.sh` |
| [`pod-runtime`](pod-runtime/README.md) | Zero-Docker Go walkthrough of `podruntime/` (one-time UDS bootstrap, Ed25519 mutual auth, custom `/v1/ext/*` handler, dynamic read-only script extension install, regex search, and cross-node incremental workspace sync) plus custom `Dockerfile` template. | `go run ./examples/pod-runtime` |
| [`sdk-quickstart`](sdk-quickstart/README.md) | Minimal zero-dependency Python & TypeScript SDK quickstarts (exec, chunked file I/O, path-traversal guard, teardown). | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`composable`](composable/README.md) | Native Linux local Docker `config.example.toml` plus Python, TypeScript, and `curl` `/composable/*` walkthroughs (`ETag`/`If-Match`, `409` stale generation protection, one-time Grants, and instant revocation). | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`agent-integrations`](agent-integrations/README.md) | OpenAI-compatible tool-calling agent, LangChain `BaseTool` / LangGraph adapter, and Browser (CDP) + Coding `site_to_markdown` pipeline. | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`streaming-viewer`](streaming-viewer/README.md) | Standalone zero-dependency `SandboxViewer` WebRTC live player (Desktop / Browser / Terminal `fromGrant()`, mouse/wheel/keyboard & UTF-8 takeover, `403` revocation, and `.webm` zero-transcode playback). | `python3 examples/streaming-viewer/serve.py` |
| [`mcp-client`](mcp-client/README.md) | Native stdio MCP config (`mcp-config.json`) and runnable JSON-RPC 2.0 client (`mcp_stdio_demo.py`) demonstrating dynamic `/composable/capabilities` discovery against `cmd/mcp-server`. | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`fleet-console`](fleet-console/README.md) | Optional Solo Fleet Console (zero-Docker metadata + fenced Ops, and real Docker **Live RFB 3.8 viewing, Human Takeover, Frame Preview & Seekable WebM playback**), Enterprise HTTPS config, and pure Core (`-tags nofleet`) guidance. | `./examples/fleet-console/run-docker-fleet-live-demo.sh` |
| [`production-coding`](production-coding/README.md) | Turnkey 4-role production Coding onboarding (`sandbox init --profile prod-coding` + role-aware `sandbox doctor` / `--strict` gate + real-binary `--live` E2E). | `./examples/production-coding/run.sh --check` |
| [`deerflow`](deerflow/) | Starter `deerflow-config.yaml` and `sandbox-config.toml` for running `sandbox` as a drop-in DeerFlow `SandboxProvider`. See [`docs/deerflow-integration.md`](../docs/deerflow-integration.md). | See guide |
| [`curl-quickstart.sh`](curl-quickstart.sh) | Minimal `/health`, `/instances`, and `/metrics` lifecycle script for local `sandbox serve`. | `./examples/curl-quickstart.sh` |
