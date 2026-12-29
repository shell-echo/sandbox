# Kubernetes Reference: Transparent Restricted-Egress Gateway (ADR 0056)

This directory contains reference manifests for running `sandbox-egress-gateway`
(`cmd/sandbox-egress-gateway` + `profiles/egress-gateway/Dockerfile`) in
Kubernetes with standard `NetworkPolicy` enforcement.

## Architecture (2-Pod Isolated Topology)

1. **`pod-with-egress-sidecar.yaml`** defines a paired per-slot
   `egress-gateway` Pod + ClusterIP `Service` and a separate `workload` Pod:
   - The `workload` Pod sets `dnsPolicy: None` with `nameservers: [<gateway-svc-ip>]`
     so all DNS lookups hit `sandbox-egress-gateway`.
   - The `egress-gateway` Pod runs in its own Pod network namespace using normal
     cluster CoreDNS (`ClusterFirst`), avoiding any self-DNS recursion loop.
   - Runs as unprivileged `USER 65532:65532`, `readOnlyRootFilesystem: true`,
     `--cap-drop ALL`, `seccompProfile: RuntimeDefault`, using the kubelet-safe
     `net.ipv4.ip_unprivileged_port_start=0` sysctl.
2. **`networkpolicy.yaml`** enforces fail-closed Pod-level boundaries:
   - The `workload` Pod can connect **only** to its paired `egress-gateway` Pod
     on `:53/:80/:443` — direct public IP dials, peer-slot traffic, cluster
     services, and cloud metadata (`169.254.169.254`) are all blocked at the CNI
     layer.
   - The `egress-gateway` Pod accepts ingress only from its paired `workload`
     Pod and may egress only to CoreDNS (`:53`) and public TCP `80/443`
     (excluding RFC1918, loopback, link-local/metadata, and CGNAT).

> **Note on same-Pod sidecars**: Standard Kubernetes `NetworkPolicy` operates
> at Pod network-namespace granularity and cannot stop a workload container from
> bypassing a same-Pod sidecar by dialing public IPs directly. If you deploy
> `egress-gateway` as a same-Pod native sidecar, you must additionally enforce
> UID-scoped eBPF egress rules (e.g. Cilium/Calico) and configure a dedicated
> non-loopback upstream resolver for the gateway.

## Prerequisites

- Build and push the gateway image:
  ```bash
  docker build -t sandbox/egress-gateway:local -f profiles/egress-gateway/Dockerfile .
  ```
- Allowlist `net.ipv4.ip_unprivileged_port_start` in kubelet
  `--allowed-unsafe-sysctls`, **or** avoid unsafe sysctls altogether by setting
  unprivileged ports (`dns_port: 5353`, `http_port: 8080`, `https_port: 8443`)
  with `"listen_address": "0.0.0.0"` and `"advertised_address": "<Service ClusterIP>"`
  behind a `Service` mapping `53/80/443 -> 5353/8080/8443` (as demonstrated in
  `deploy/kubernetes/enterprise/egress-gateway.yaml`).
- Use a CNI plugin that enforces `NetworkPolicy` (e.g. Cilium, Calico, Antrea).
