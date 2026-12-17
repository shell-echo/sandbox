# Operator & Supply-Chain Diagnostic Tools (`tools/`)

[简体中文](README.zh-CN.md)

Offline and host-only operator utilities for supply-chain pin verification, OCI base archive inspection, attestation diagnostics, and controlled maintenance.

> **Positioning vs `cmd/`**: `cmd/` contains the main `sandbox` runtime CLI, role servers (`product`, `provider`, `gateway`, `guest`), and contract verifiers. `tools/` holds **operator-only offline/diagnostic helpers** — none of these tools are long-running production daemons or runtime admission authorities.

## Layout

| Path | Role |
| :--- | :--- |
| [`control-delivery-sign/`](control-delivery-sign/) | Host-only operator command for private delivery signing transcripts. |
| [`control-pin/`](control-pin/) | Prepares independently supplied public-key commitments without reading private signing keys. |
| [`control-process-observe/`](control-process-observe/) | Operator probe for collecting private container process evidence. |
| [`control-source-review/`](control-source-review/) | Offline operator planning/build verification against repository-owned base pins. |
| [`control-storage-backend/`](control-storage-backend/) | Linux operator-only storage device diagnostic helper (not a runtime auto-recovery service). |
| [`oci-base-extract/`](oci-base-extract/) | Offline OCI-layout archive pin verification and private `0600` manifest/config extraction. |
| [`oci-recovery-preflight/`](oci-recovery-preflight/) | Offline preflight verifier for retained Phase 6 OCI archives. |
| [`pbs-attestation-diagnostic/`](pbs-attestation-diagnostic/) | Dependency-free Python Cosign attestation diagnostic suite (see its local [`README.md`](pbs-attestation-diagnostic/README.md)). |
| [`tuf-diagnostic-policy/`](tuf-diagnostic-policy/) | Dependency-free Python Cosign TUF diagnostic capture policy verifier (see its local [`README.md`](tuf-diagnostic-policy/README.md)). |
