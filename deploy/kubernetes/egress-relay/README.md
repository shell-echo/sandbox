# Kubernetes Reference: Secret-Free Scoped API Relay Sidecar (ADR 0056 P3)

This directory provides a reference Pod manifest running `sandbox-egress-relay`
(`cmd/sandbox-egress-relay` + `profiles/egress-relay/Dockerfile`) as an
unprivileged Kubernetes native sidecar container (`USER 65532`, `--cap-drop ALL`,
read-only rootfs).

## Security Guarantees

1. **Zero secrets inside workload containers**: the `0400`/`0600` Kubernetes
   `Secret` volume is mounted **only** into `egress-relay`. Even if code inside
   `workload` is compromised, it cannot read the raw API key from environment
   variables or `/run/sandbox-relay-secrets`.
2. **Fixed-origin HTTPS & strict path/method scoping**: every relay pins one
   exact `https://` origin, explicit HTTP method allowlist, and segment-boundary
   path prefixes. Raw `RequestURI` bytes are validated prior to decoding
   (blocking `..`, `%2e`, `%2f`, `%5c`, double encoding, absolute URIs,
   `CONNECT`, `Upgrade`, and `Expect`).
3. **No credential replay on redirects**: automatic redirect following is
   disabled (`http.ErrUseLastResponse`); cross-origin or out-of-prefix `3xx`
   `Location` headers fail closed with `502`.
4. **Single-resolution DNS & SSRF floor**: all outbound dials go exclusively
   through `egresscore.CompiledPolicy.DialContext`, rejecting loopback, RFC1918,
   link-local, cloud metadata (`169.254.169.254`), ULA, NAT64, and IPv4-mapped
   IPv6 answers.
5. **Streaming & quota enforcement**: supports SSE (`text/event-stream`) and
   NDJSON flushing with per-relay QPS, concurrency, request/response byte
   ceilings, total request timeout, and sliding idle timeout.

## Build Image

```bash
docker build -t sandbox/egress-relay:local -f profiles/egress-relay/Dockerfile .
```
