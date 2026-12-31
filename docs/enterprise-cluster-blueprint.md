# Enterprise Multi-Tenant Cluster Blueprint & Capacity Planning

This blueprint defines the production Enterprise multi-tenant Kubernetes topology for `sandbox` (`deploy/kubernetes/enterprise/`). It combines stateless control-plane and streaming-gateway replicas, PostgreSQL 18, Valkey 9, S3 with per-tenant KMS, hardened `gVisor` / `Kata` microVM node pools, four-tier hard quotas, and automated cold/hot hibernation.

**On this page:**
- [1. Reference Architecture](#1-reference-architecture)
- [2. Prerequisites & Applying the Kustomize Blueprint](#2-prerequisites--applying-the-kustomize-blueprint)
- [3. Capacity Planning & Sizing Formulas](#3-capacity-planning--sizing-formulas)

---

## 1. Reference Architecture

### Control Plane & Streaming Tier

- **Control Plane (`sandbox product serve`)**: 3+ stateless replicas behind HTTPS ingress, backed by PostgreSQL 18 (durable authority) and Valkey 9 (shared ticket, lease, and revocation acceleration).
- **Live Streaming Gateway (`sandbox gateway serve`)**: 3–24 stateless HPA replicas serving `wss://.../live/rfb`, `wss://.../live/terminal`, and WebRTC signaling. Routes verified `(tenant_id, workspace_id, slot_id, slot_generation)` bindings directly to workload Pod IPs over internal cluster networking.

### Controlled Egress Gateway (`deploy/kubernetes/enterprise/egress-gateway.yaml`)

- **Hardened non-root runtime**: Multi-replica transparent DNS/HTTP/TLS gateway (`app.kubernetes.io/component: egress-gateway`, `USER 65532`), listening on unprivileged ports `5353/8080/8443` behind a ClusterIP Service (`:53/:80/:443`) with decoupled `listen_address` / `advertised_address` and zero unsafe sysctls.
- **Policy & blocked destinations**: Each Deployment enforces one compiled `config.json` policy (`allowlist` or `public_web`, with optional corporate `upstream_proxy`), blocking RFC1918, CGNAT, loopback, link-local, and cloud metadata (`169.254.169.254`, `100.100.100.200`) egress.
- **Quotas & observability**: Enforces **per-replica, per-policy shared** byte, connection, and DNS QPS quotas, with Prometheus `/metrics` and redacted stderr audit logs.
- **Deployment granularity**: Deploy one Service + Deployment per policy tier for per-tenant or per-tier routing, or use dedicated per-slot instances (`deploy/kubernetes/egress-gateway/`) when strict per-slot quotas and blast-radius isolation are required.

### Dedicated Workload Node Pools (`driver/kubernetes/`)

- **`coding` pool**: High-density CPU nodes (`standard` or `hardened`/`gvisor`); default base slot for every workspace (`13 MiB` image, ~50–100 pods/node).
- **`gui` pool**: High-memory nodes (`4 GiB/slot` budget) for on-demand `full`/`desktop`/`browser` slots with `chromium-seccomp.json` and TigerVNC RFB.
- **`microvm` pool**: Bare-metal or nested-virtualization nodes running `RuntimeClass: kata-clh` (`Kata Containers + Cloud Hypervisor`, supporting native `virtio-fs` and shared workspace PVCs) for untrusted/hostile code and high-sensitivity tenants. Never use `kata-fc` for shared-PVC composable workspaces.

### Network Isolation & Durable Storage

- **Zero East-West & Least-Privilege `NetworkPolicy`** (`deploy/kubernetes/enterprise/networkpolicy-default-deny.yaml`):
  - Applies default-deny east-west isolation to managed workloads and blocks all egress for `network-policy-ref=air-gapped` pods.
  - Routes non-air-gapped workloads exclusively to `egress-gateway` and restricts `control-plane`, `live-gateway`, and `egress-gateway` pods to least-privilege ingress/egress.
- **Durable Storage & Verifiable Erasure**: Physical `<tenant_id>/<workspace_id>` S3 prefixes with per-tenant KMS envelope keys (`internal/erasure`), server-derived tenant/workspace PVC ownership checks (`driver/kubernetes`), and fence-guarded cold/hot hibernation (`internal/hibernation`).

---

## 2. Prerequisites & Applying the Kustomize Blueprint

The blueprint intentionally references external Kubernetes Secrets that are never committed to Git. Provision all three Secrets via External Secrets Operator, Sealed Secrets, or HashiCorp Vault **before** applying the manifests; Deployments fail closed until every Secret exists:

| Secret Name | Expected Key / Contents |
| :--- | :--- |
| `sandbox-control-plane-config` | `config.toml` with PostgreSQL DSN, Valkey TLS credentials, S3/KMS config, and JWT/mTLS keys |
| `sandbox-live-gateway-config` | `gateway.toml` with Valkey/PostgreSQL revocation store and internal mTLS keys |
| `sandbox-egress-gateway-config` | `config.json` for `SANDBOX_EGRESS_GATEWAY_CONFIG` (`listen_address`, `advertised_address`, `dns_port`/`http_port`/`https_port`, compiled `policy`, and optional corporate upstream proxy bindings) |

Create the namespace, verify all three Secrets exist, and apply the Kustomize blueprint:

```bash
kubectl create namespace sandbox-enterprise --dry-run=client -o yaml | kubectl apply -f -
for sec in sandbox-control-plane-config sandbox-live-gateway-config sandbox-egress-gateway-config; do
  kubectl -n sandbox-enterprise get secret "$sec" >/dev/null || { echo "missing required secret: $sec" >&2; exit 1; }
done
kubectl apply -k deploy/kubernetes/enterprise/
```

---

## 3. Capacity Planning & Sizing Formulas

### Node Pool Sizing

| Workload Tier | Typical Slot Spec | Density (per 16 vCPU / 64 GiB Node) | Hibernation & Auto-Reclaim Strategy |
| :--- | :--- | :---: | :--- |
| **`coding` base** | `0.5–1 vCPU`, `256–512 MiB RAM`, `2 GiB` ephemeral | `60–90` active slots | Idle workspace TTL (e.g. `15m`) -> verified S3 snapshot -> destroy compute |
| **`gui` (`full`/`desktop`)** | `2 vCPU`, `2–3 GiB RAM`, `4 GiB` ephemeral | `12–18` active slots | Hot-attach on demand; `slot_idle_ttl_seconds = 300` auto-detaches GUI slot while keeping `coding` base alive |
| **`microvm` (`kata-clh`)** | `1–2 vCPU`, `512 MiB–2 GiB RAM` (+`160 MiB` VM overhead) | `20–40` microVMs | Single-use stateless Warm Pool (`min_ready = 5–10%` of peak burst) |

### Control Plane & Live Gateway Sizing

- **Live Gateway**: Budget ~`15–25 Mbps` peak and ~`8–12 MiB` RAM per active 60fps `product-rfb.v1` stream. One `4 vCPU / 4 GiB` Live Gateway pod comfortably handles `250–400` concurrent RFB/terminal streams.
- **PostgreSQL & Valkey**:
  - Size PostgreSQL IOPS for workspace/slot mutations and lease renewals (~`0.05` writes/sec per active control lease).
  - Valkey handles ephemeral ticket redemption and live capacity counters (`< 100 MiB` per `10,000` active workspaces).
- **Observability Cardinality Discipline**: Keep Prometheus metrics strictly on fixed low-cardinality labels (`capability`, `isolation_profile`, `protocol`, `tier`, `operation`, `outcome` via `internal/telemetry/metering.go`). Route per-tenant billing and chargeback exclusively through the idempotent append-only `UsageMeter` sink.
