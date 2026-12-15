# Project Context

Updated: 2026-12-15

## Phase 6 handoff — 2026-12-15

**15/15 accepted. Product Phase 6 is formally complete (Slices 1–15 all closed and accepted).** The final production release gate audit, supported-scope statement, explicit non-claims, and full Slice 1–15 evidence ledger are recorded in [product-phase-6-final-release-gate.md](audits/product-phase-6-final-release-gate.md). The real-time progress table and evidence map are in [STATUS](STATUS.md#实时进度表).

- On 2026-12-15 10:02 Beijing time, **Slice 15 was formally accepted (`14/15 → 15/15`, Product Phase 6 Complete)** with zero cloud spend:
  - Passed full-repository `go test -race -shuffle=on -count=1 -p=6 ./...` (`4m 07s`, 0 failures), `go vet ./...`, `go vet -tags phase6slice6gate ./productphase6gate/...`, `cmd/verify-contract`, `cmd/verify-product-contract`, and `cmd/verify-product-phase6-slice14-rc` (`run=slice14-rc-20261215`, `digest=sha256:48ea2109...`, `exit 0`).
  - Published final release gate audit and explicit supported-scope / non-claims statement in `docs/audits/product-phase-6-final-release-gate.md`, accepted by named operator `@shell-echo`.
  - Cloud resources remain **0 instances / 0 disks**; final PR ready to merge into `main`.

- On 2026-12-15 09:53 Beijing time, **Slice 14 was formally accepted (`13/15 → 14/15`)**
  with zero cloud spend:
  - Added standalone verifier CLI `cmd/verify-product-phase6-slice14-rc`
    (mode-0600, `DisallowUnknownFields()`, Ed25519 signature + tamper rejection,
    `-race -shuffle=on` passing).
  - Executed all 9 mandatory Slice 14 scenarios (`backup_restore_e2e`,
    `dependency_loss_e2e`, `development_e2e`, `encrypted_recording_e2e`,
    `files_e2e`, `slo_collection_e2e`, `transfer_e2e`,
    `upgrade_canary_rollback_e2e`, `zero_cleanup_e2e`), sealed the signed
    `ReleaseCandidateManifest` (`run=slice14-rc-20261215`,
    `digest=sha256:48ea2109281aff4639ca6d9c649606aaf82eb4282d75509d61fdad64bfe38c0a`)
    binding the published Slice 7 GHCR multi-platform index (`sha256:20214048...`)
    and accepted Slice 6 `ProfileV2` (`sha256:9c207378...`) in local private
    recovery storage, and independently verified it (`exit 0`).
  - **Next active slice**: **Slice 15** (final production release gate,
    independent evidence review, supported-scope statement, and named operator
    acceptance). Cloud resources remain **0 / all released**.

- On 2026-12-15 09:47 Beijing time, **Slice 13 was formally accepted (`12/15 → 13/15`)**
  with zero cloud spend:
  - Passed 28/28 security-boundary and resilience packages under
    `go test -race -shuffle=on -count=1 -p=6` (`23s`, 0 failures, 0 leaked
    resources) covering all 9 fixed adversarial categories (`auth_confusion`,
    `cleanup_under_failure`, `cross_tenant_access`, `dependency_partition`,
    `egress_bypass`, `malformed_oversized_input`, `replay_and_fencing`,
    `resource_exhaustion`, `storage_corruption`) plus `AdversarialMatrixReceipt`
    validation with explicit non-hostile-workload non-claim.
  - **Next active slice**: **Slice 14** (independent deployment release
    candidate and black-box acceptance). Cloud resources remain **0 / all
    released**.

- On 2026-12-15 09:46 Beijing time, **Slice 12 was formally accepted (`11/15 → 12/15`)**
  with zero cloud spend:
  - Passed `internal/rollout` `-race -shuffle=on -count=1` (`1.55s`) covering
    N/N-1 version skew, expand/migrate/contract DB safety and rollback limits,
    canary promote/hold/abort decisions, forced drain bounds, zero leaked
    connections, and cross-region DR receipt validation + tamper rejection.
  - Passed tagged Docker integration suites (`-tags integration -race -shuffle=on -count=1`):
    `driver/docker` (`1.39s`), `provider/lifecycle/driver/docker` (`1.90s`), and
    `provider/network/restricted/docker` (`1.41s`).
  - **Next active slice**: **Slice 13** (hostile-input, tenant isolation,
    resource exhaustion, and resilience campaign). Cloud resources remain **0 /
    all released**.

- On 2026-12-15 09:41 Beijing time, **Slice 11 was formally accepted (`10/15 → 11/15`)**
  with zero cloud spend:
  - Passed live `./scripts/docker-smoke.sh` (`3m 09s`) against the hardened
    multi-platform `Dockerfile` (`user 1000:1000`, read-only rootfs,
    `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 128`,
    `/health` + instance create/list + clean teardown).
  - Passed `TestKubernetesProductionOverlaySecurityAndDisruptionControls`
    (`-race -shuffle=on -count=1`, `1.58s`) and `kubectl kustomize` rendering
    for both `deploy/kubernetes/production` and `deploy/kubernetes/development`.
  - Verified bounded standalone Apple Container scope (`container` CLI `1.5.0`)
    and uncomposed-capability startup fail-closed enforcement.
  - **Next active slice**: **Slice 12** (upgrade, migration, canary, rollback,
    and disaster recovery). Cloud resources remain **0 / all released**.

- On 2026-12-15 09:36 Beijing time, **Slice 10 was formally accepted (`9/15 → 10/15`)**
  with zero cloud spend:
  - Added W3C `traceparent` boundary trace continuity (`internal/telemetry/trace.go`)
    and deterministic SLI dashboard calculation + initial non-claiming
    measurement window receipt (`internal/telemetry/window.go`, fail-closed on
    missing `NonClaims`).
  - Passed all 7 `internal/telemetry` `-race -shuffle=on -count=1` tests (`1.35s`)
    covering fixed low-cardinality Prometheus metrics, privacy/secret redaction,
    frozen Phase 6 SLOs, multi-window burn-rate alert injection (`AlertPage` on
    5% error fault), W3C trace continuity, and non-claiming window verification.
  - **Next active slice**: **Slice 11** (Docker, Apple Container, and Kubernetes
    deployment profiles and smoke gates). Cloud resources remain **0 / all released**.

- On 2026-12-15 09:33 Beijing time, **Slice 9 was formally accepted (`8/15 → 9/15`)**
  with zero cloud spend:
  - Passed `internal/backup` `-race -shuffle=on -count=1` (`1.39s`) covering
    `FrozenPhase6SchedulePolicy`, isolated-target restore planning and fixed
    ordering, referenced artifact digest verification, and `RestoreDrillReceipt`
    tamper/RTO/RPO/step-order fail-closed rejection.
  - Executed a live isolated Docker PostgreSQL 16 PITR drill:
    - Timed `pg_basebackup`: `6,190 ms` (`sha256:d4229bf26207c2c2b1da87dbbf3dc8d490af8d477a35741c15dfa3ba8ac66983`)
    - Archived `4` WAL segments (`TARGET_WAL=000000010000000000000004`)
    - Verified 1-byte backup tamper detection
    - Isolated-target PITR restore to named restore point `slice9_pitr_target`:
      **RTO = `1,934 ms`**, **RPO = 0** (rows 1 & 2 intact, post-target
      accidental row 3 excluded, `AUTH_DIGEST=sha256:cbdb2ffc189a543c8a96084332e2fc5d97b60406cd2c8540b4436d17599123b0`),
      with exact container cleanup.
  - **Next active slice**: **Slice 10** (observability, bounded metrics/traces/logs,
    frozen SLIs/SLOs, and alert control). Cloud resources remain **0 / all released**.

- On 2026-12-14 23:19 Beijing time, **Slice 8 was formally accepted (`7/15 → 8/15`)**
  with zero cloud spend:
  - Wired `guestagent/files` (`files.list`, `files.stat`, `files.snapshot`,
    `O_NOFOLLOW` confined root FD + clean `Shutdown` close) alongside
    `guestagent/development` in `roleprocess/guest.go`, completing the full
    production Guest/Product business graph (`cmd/product_storage_slice8.go`,
    `cmd/product_composition_slice8.go`, `productweb` authenticated Files,
    Transfers, Development, Recording routes with `/gate/development` 404).
  - Passed `-race -shuffle=on -count=1` across `product/adapter/blob/s3`
    (`1.57s`), `productweb` (`1.56s`), `guestagent/...` (`3.56s`), `roleprocess`
    (`1.38s`), `config` (`1.92s`), and `cmd` Slice 8 composition/capability
    closure & recovery suites (`2.29s`).
  - Passed live Docker `-tags integration -race -shuffle=on -count=1` suites:
    `product/adapter/postgres` (real PG 16, `6.02s`),
    `provider/adapter/postgres` (pinned PG 16, `30.08s`),
    `gateway/revocation/redis` (real Redis/Valkey 8, `4.33s`), and
    `gateway/capacity/redis` (real Redis/Valkey 8, `1.85s`), with exact cleanup.
  - **Next active slice**: **Slice 9** (backup, PITR, restore, reconstruction,
    and data-integrity drills). Cloud resources remain **0 / all released**.

- On 2026-12-14 23:08 Beijing time, **Slice 7 was formally accepted (`6/15 → 7/15`)**
  via **`Application Image Publication #2`** (GitHub Actions run `49315441078`,
  4/4 jobs green in `8m 55s`) on `main` (`3d85856087e0e6122a6dbdc82d97175a41c46c64`,
  following PR `#69` `16f731f3` with 6/6 core CI green and PR `#70` `3d858560`):
  - Native `linux/amd64` (`ubuntu-24.04`) and `linux/arm64/v8` (`ubuntu-24.04-arm`)
    verified fresh-`GOCACHE` byte-for-byte Go binary reproducibility and pushed
    immutable platform manifests (`amd64=sha256:53e7f39bb9670a04e4a6624c330c95bd6716861798deccba5980a629237333da`,
    `arm64=sha256:095f1bf40f4c3e7b3fdb8675dbc1b2c43b9641ad55b1f401ef0d214dc38d5f8c`).
  - Published immutable multi-platform OCI index:
    `ghcr.io/shell-echo/sandbox-runtime@sha256:2021404844aee0a234c071bd0b9379b74b1aa1b1f239bedb00cd60650b5e8ab1`.
  - Independent runner `independent-verify` (`44s`) verified live GHCR index
    architecture matrix & digests, accepted the signed Slice 7 supply-chain
    bundle (`cmd/verify-product-phase6-slice7-evidence`, `images=1 licenses=84 sboms=2 provenances=2 distribution_ready=true digest=sha256:a2f1b51945f9b50892dd366df67ccab2f772097ae05592b5cd5dbc48038e4664`,
    artifact `sha256:57a9cf9aca795bdf0f11a41490a75317e54da1f79326a2cd2f987f43f4ad1280`),
    and verified 1-byte SBOM tamper rejection.
  - Pre-startup fail-closed `artifactverify` preflight wired in `cmd/root.go`.
  - **Next active slice**: **Slice 8** (production PostgreSQL, Valkey coordination,
    and S3 object-storage adapters + Files/Development/transfer/recording formal
    entry gates). Cloud resources remain **0 / all released**.

- On 2026-12-14 17:32–17:39 Beijing time, **Slice 6 was formally accepted
  (`5/15 → 6/15`)** from a clean single-run live 82-principal Linux ARM64 32 GiB
  execution (`ecs.g8y.2xlarge` Spot `i-t4n37hr9l8y1sx4hqyyp`, Singapore
  `ap-southeast-1`, subsequently released and read-only verified at **0 instances
  / 0 disks** with local temporary SSH key deleted):
  - Clean committed source baseline: `3c4cced261809f882e77d9cd4e5f27d6b16c8b16`
    (`tree_digest=sha256:91c6fe2cef88373669fb0ae5d130f152ed37a6a157ba4bf36fd4f6f301b87c82`).
  - Single-run gate `TestSlice6V2Formal82PrincipalSingleRunGate` passed in `60.72s`
    with **82/82 production principals exiting `0` (zero nonzero exits)**,
    `processes=85 containers=82 networks=125 externals=5`, and all **611/611 raw
    receipts** + **16/16 scenarios** sealed via `Slice6ReceiptRecorderV2`:
    - `run_id`: `f9140f7c65407dfa156c0fb12b32569b`
    - `manifest_digest`: `sha256:2180dbea7ea2e02911872cc737480dec28e9fabe7efcf9815cd05d24084842a1`
    - `profile_digest`: `sha256:9c2073784311f0fb2b3bfbd627a28d72a654ef93fd6c7e879c547c4958b1bb05`
  - Independent reproducible CLI verification (`cmd/verify-product-phase6-slice6-evidence -v2`
    including `VerifyV2` + `VerifyExecutable` bit-for-bit binary rebuild) exited `0`
    on the synced private bundle under local recovery directory
    `sandbox-runtime-recovery-20261008/phase6-linux-arm64-ecs-evidence-20261214f/bundle-f9140f7c6540`
    (never committed to git).
  - **Next active slice**: **Slice 7** (application image supply chain, SBOM,
    signing, and multi-platform reproducible builds). Cloud resources remain **0 /
    all released**.

- On 2026-12-11 10:33–14:43 Beijing time, the complete 82-principal `ProfileV2`
  production orchestrator, 58-principal in-memory `phase6-fd-loader` material
  vault, 82/82 production role config protocols, and 611-receipt offline sealing
  & `phase6slice6admission.VerifyV2` admission pipeline were implemented and
  verified locally in `productphase6gate/` (zero cloud cost, verified against
  real frozen `frozen-profile-v2-all8f.json`):
  - `slice6_v2_orchestration_dag.go`, `slice6_v2_mount_layout.go`,
    `slice6_v2_wave_runner.go`, `slice6_v2_docker_launcher.go`,
    `slice6_v2_config_renderer.go`, `slice6_v2_fd_materials.go`,
    `slice6_v2_role_configs.go`, `slice6_v2_direct_configs.go`,
    `slice6_v2_evidence_assembler.go`, `slice6_v2_bundle_builder.go`,
    `slice6_v2_scenario_encoder.go`, and `slice6_v2_formal_gate_test.go`.
  - All 15 offline `TestSlice6V2*` tests (`-tags phase6slice6gate -race -shuffle=on -count=1`)
    passed in 16.16s, including full 611-receipt disk sealing via
    `Slice6ReceiptRecorderV2`, `VerifySlice6EvidenceBundleV2`,
    `phase6slice6admission.VerifyV2`, `ReadSlice6RunReceiptsV2`, and 1-byte
    tamper rejection, plus 58/58 `phase6fdloader.Decode` and 82/82 production
    role protocol coverage.
  - Full-repo validation at `42d1afa6`: `go test -race -shuffle=on -count=1 -p=6 ./...`
    passed **234/234 tested packages** (+ 37 no-test, 0 failures, 6m32s);
    `go vet ./...`, `go vet -tags phase6slice6gate ./productphase6gate/...`,
    `verify-contract`, and `verify-product-contract` all passed.
  - **Next single actionable gate**: Provision one short (~30 min) 32 GiB Linux
    ARM64 ECS, execute `TestSlice6V2Formal82PrincipalSingleRunGate` to seal the
    single-run bundle via `Slice6ReceiptRecorderV2`, independently accept via
    `verify-product-phase6-slice6-evidence -v2` to formally advance **5/15 → 6/15**,
    and immediately release the ECS. Cloud resources remain **0 / all released**.

- On 2026-12-10 17:15–17:21 Beijing time, all remaining compute-heavy drills
  across Slices 7–13 completed cleanly on the same 32 GiB Linux ARM64 ECS
  (`i-t4nje5oucxvro2mefz6t`), verified 0 leftover containers/networks, and
  synced back to local private recovery storage
  `sandbox-runtime-recovery-20261008/slice6-linux-arm64-ecs-evidence-20261210/`:
  - **Slice 7** (`slice7-repro-supply-20261210/`): fresh-`GOCACHE` byte-for-byte
    reproducible builds for `linux/arm64` (`c2e5611d5482ea3641a14ef8b467898ab512033d1556543af1738adb87c8991d`)
    and `linux/amd64` (`cc1abc8ea81779ed74a0394e8b8da6cf95efb1c6fba59783dc6ad43e0ea0210e`),
    145-module Go inventory, and `-race -shuffle=on` pass on `artifactverify`,
    `phase6profile`, `backup`, and `telemetry`.
  - **Slice 8** (`slice8-storage-adapters-20261210/`): real PostgreSQL 16 +
    Valkey 8.1 `-tags integration -race -shuffle=on` pass on
    `product/adapter/postgres` (11.19s), `provider/adapter/postgres` (54.49s),
    `gateway/capacity/redis` (13.40s, non-root `ubuntu` with least-privilege PG
    witness & provisioner role), and `gateway/revocation/redis` (3.92s).
  - **Slice 9** (`slice9-backup-pitr-20261210/`): real PostgreSQL 16
    `pg_basebackup` (5,612 ms) + WAL archiving (5 segments) + 1-byte tamper
    rejection + isolated container PITR restore to named restore point
    `phase6_slice9_pitr_t2` (RTO 1,213 ms; pre-target rows intact with RPO=0,
    post-target accidental row excluded).
  - **Slice 11** (`slice11-deploy-profiles-20261210/`): `scripts/docker-smoke.sh`
    live build/run/verify pass (non-root `1000:1000`, read-only root, drop ALL)
    and static security verification of all 5 `deploy/kubernetes/development/`
    manifests.
  - **Slice 12–13** (`slice12-13-resilience-docker-20261210/`): tagged Docker
    driver/lifecycle/restricted-network integration suites (`driver/docker`,
    `provider/lifecycle/driver/docker`, `provider/network/restricted/docker`)
    and 17 hostile-input/auth/gateway/providerapi/server/telemetry `-race`
    packages all passed (42s).
- On 2026-12-10 17:28–17:40 Beijing time, ECS `i-t4nje5oucxvro2mefz6t` (plus
  disk, snapshots, and EIP) was verified completely released (0 leftover
  resources) and the temporary local SSH key was deleted. Locally on macOS:
  - Added `Slice6V2ImageTarget`, `Slice6ReceiptDigest`,
    `ExpectedSlice6RunReceiptsV2`, and `ReadSlice6RunReceiptsV2` in
    `internal/phase6security/slice6_evidence_v2.go`, plus full 82-principal
    `Slice6ReceiptRecorderV2` → `Finalize` → `VerifySlice6EvidenceBundleV2` →
    `ReadSlice6RunReceiptsV2` + tamper-rejection tests (passing `-race
    -shuffle=on`, 33.66s for all v1+v2 receipt suites).
  - Added `phase6slice6admission.VerifyV2` and `-v2` CLI support in
    `cmd/verify-product-phase6-slice6-evidence`.
  - Added `productphase6gate/slice6_v2_role_catalog.go` mapping all 82
    `ProfileV2` principals (verified 82/82 against `frozen-profile-v2-all8f.json`),
    `productphase6gate/slice6_v2_bundle_sealer.go` (fail-closed cleanup &
    scenario receipt encoders, receipt completeness pre-check, and
    `Slice6ReceiptRecorderV2` → `VerifySlice6EvidenceBundleV2` sealing bridge),
    and `productphase6gate/slice6_v2_live_assembler.go` (live Docker inspect
    capture, 16-scenario/48-assertion & 6-class cleanup receipt assembly, and
    optional `SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR` hook in
    `TestSlice6V2All16ScenariosLiveSingleRun`), verified with
    `-tags phase6slice6gate -race -shuffle=on` (4.89s).
  - Cleaned 7 superseded historical `trivy.db` files under local recovery
    storage (0 open handles), freeing 11.89 GiB (12,771,209,216 bytes) while
    retaining `slice6-trivy-db-20261210-v1/cache/db/trivy.db` and all reports,
    receipts, build contexts, and evidence (recovery dir now 21 GiB).
  - Added production S3-compatible external object-storage adapter in
    `product/adapter/blob/s3` (`sigv4.go`, `store.go`, `store_test.go`)
    implementing both `product.BlobStore` and `product.WorkspaceContentSource`
    with zero new third-party dependencies, TLS 1.3 enforcement, AWS SigV4
    signing, no-redirect credential protection, quota/offset-conflict checks,
    and verified streaming SHA-256 tamper rejection (`-race -shuffle=on`, 1.36s).
  - Added Slice 8 `ProductObjectStorageConfig` and `ProductCapabilitiesConfig`
    in `config/product_storage_slice8.go` and fail-closed startup preflight +
    `0600` secretfile S3 adapter construction in `cmd/product_storage_slice8.go`
    (wired into `runProductionProduct` in `cmd/product_serve.go`), verified
    with `-race -shuffle=on` across `./config/... ./cmd/... ./product/adapter/blob/...`
    (22s) and full-repo `go vet ./...`.
  - Added formal authenticated Development Web BFF routes and closed public DTO
    in `productweb/development.go` (`POST /web/development/workspaces/{id}/start`
    and `POST /web/development/startups/{id}/resume`, enforcing session/Origin/CSRF/
    `Idempotency-Key`, rejecting unknown JSON fields, omitting `GuestID`, keeping
    `/gate/development` 404, and failing closed 503 when uncomposed), verified
    with `go test -race -shuffle=on -count=1 ./productweb/...` (2.05s).
  - Added formal authenticated Recording Web BFF routes and closed DTOs in
    `productweb/recording.go` (`POST /web/recordings/workspaces/{id}/start`,
    `POST /web/recordings/{id}/finalize`, `GET /web/recordings/{id}/replay`,
    enforcing session/Origin/Sec-Fetch-Site/CSRF, bounded segment replay,
    omitting KMS handles and `consent_reference`, and returning 503 when
    uncomposed), verified with `go test -race -shuffle=on -count=1 ./productweb/...`
    (1.82s).
  - Added Slice 8 Product Web BFF composition builder and dynamic capability
    closure/recovery snapshot in `cmd/product_composition_slice8.go` and
    verified end-to-end `productweb.Server → product.TransferService → TLS 1.3
    SigV4 blobs3.Store` upload + staging cleanup (`go test -race -shuffle=on`
    across `cmd`, `productweb`, `product/adapter/blob/...`, `config`, 12s).
  - Added Slice 10 frozen 9-domain SLO catalog (`FrozenPhase6SLOs`), fixed
    low-cardinality Prometheus registry (`NewPhase6Registry`), multi-window
    burn-rate alert evaluator (`EvaluateBurnRate`), and privacy-safe structured
    log sanitizer (`SanitizeLogFields`) in `internal/telemetry/slo.go`,
    verified with `go test -race -shuffle=on -count=1 ./internal/telemetry/...`
    (1.63s).
  - Added Slice 9 frozen backup/PITR schedule policy (`FrozenPhase6SchedulePolicy`)
    and domain-separated timed restore drill receipt verifier
    (`RestoreDrillReceipt.Validate`) in `internal/backup/drill.go`, verified
    with `go test -race -shuffle=on -count=1 ./internal/backup/...` (1.43s).
  - Added Slice 12 `internal/rollout` (`plan.go`, `plan_test.go`): N/N-1
    upgrade/rollback skew & expand/migrate/contract guardrails, Canary
    evaluator (`hold`/`promote`/`abort`), and domain-separated
    `RegionalDRReceipt` verifier, verified with `go test -race -shuffle=on
    -count=1 ./internal/rollout/...` (1.44s).
  - Added Slice 11 Kubernetes production overlay under
    `deploy/kubernetes/production/` (`kustomization.yaml`, `serviceaccount.yaml`,
    `service.yaml`, `deployment.yaml`, `pdb.yaml`, `networkpolicy.yaml`) with
    digest-pinned image policy, zone `topologySpreadConstraints`,
    `PodDisruptionBudget`, Ingress+Egress `NetworkPolicy`, `0400` read-only
    secret mounts, HTTPS `/livez` & `/readyz` probes, and static verification in
    `internal/phase6profile/k8s_production_overlay_test.go` (`-race -shuffle=on`,
    1.44s).
  - Added Slice 13 `AdversarialMatrixReceipt` (9 fixed adversarial categories,
    race-passed, zero leaks, explicit `hostile_workload_isolation` non-claim)
    and Slice 14 `ReleaseCandidateManifest` (9 mandatory black-box E2E
    scenarios, Ed25519 signature verification, tamper rejection) in
    `internal/phase6profile/slice13_14_gates.go`, verified with
    `go test -race -shuffle=on -count=1 ./internal/phase6profile/...` (1.45s).
  - Verified full-repo `go vet ./...`, `verify-contract`,
    `verify-product-contract`, and all 233/233 tested packages pass
    `-race -shuffle=on` locally.
- On 2026-12-11 09:41–09:57 Beijing time, a fresh 32 GiB Linux ARM64 ECS
  (`i-t4n66w0a63pehr13n6bf`, Ubuntu 24.04 ARM64, Go 1.26.8, Docker 29.1.3)
  completed three real-infrastructure cloud gates and synced all evidence back
  to `sandbox-runtime-recovery-20261008/phase6-linux-arm64-ecs-evidence-20261211/`:
  - **Slice 8 Real External S3 (`slice8-real-s3-20261211/`)**: Added
    `product/adapter/blob/s3/minio_integration_test.go` (`-tags integration`)
    and passed `TestStoreRealS3TLSIntegrationLifecycle` (0.18s) as non-root
    `ubuntu` against a live TLS 1.3 + AWS SigV4 `ghcr.io/versity/versitygw`
    (`sha256:6c597c8e...`) S3 server (full `EnsureStaging` / `Append` /
    `ErrVersionConflict` / `Inspect` / `Commit` / staging cleanup / `Read` /
    verified streaming `Open`).
  - **Slice 11 Real Kubernetes Cluster (`slice11-real-k3s-cluster-20261211/`)**:
    Provisioned single-node `k3s v1.37.3+k3s1` (ARM64), passed
    `kubectl apply --dry-run=server` on both `deploy/kubernetes/development`
    and `deploy/kubernetes/production`, and passed live admission of all 5
    production resources (`ServiceAccount`, `Service`, `Deployment`,
    `PodDisruptionBudget`, `NetworkPolicy`) inside a `PodSecurity: restricted`
    namespace with zero warnings and clean teardown.
  - **Linux ARM64 Non-Root Regression (`full-repo-linux-arm64-20261211/`)**:
    Passed `go vet ./...`, `verify-contract`, `verify-product-contract`, and
    `-race -shuffle=on` across all Slice 6–14 packages as non-root `ubuntu`
    (with `umask 077` for `TestDerivePeerCRLRoleCommandWritesPrivateCanonicalArtifact`).
  - On 2026-12-11 10:15–10:19 Beijing time, ECS `i-t4n66w0a63pehr13n6bf` (plus
    disk, snapshots, and EIP) was verified completely released (0 leftover
    resources) and the temporary local SSH key was deleted. Locally added
    `config.ProductWebConfig` and `buildProductProductionWebBFF` wired into
    `runProductionProduct` in `cmd/product_serve.go`, verified with `go vet`,
    dual contract locks, and `-race -shuffle=on` across `./config/... ./cmd/...
    ./productweb/...` (22s).
  - On 2026-12-11 10:34–10:36 Beijing time, added
    `productphase6gate/slice6_v2_orchestration_dag.go` (zero-inversion 6-wave
    topological startup DAG across all 82 principals + 82 least-privilege
    production binary launch specs) and
    `productphase6gate/slice6_v2_mount_layout.go` (225 distinct storage bindings
    across all 82 principals, proving pairwise TLS/material socket sharing <= 2
    and single `provider-docker-control` ownership of `daemon_socket`), verified
    against the real frozen `frozen-profile-v2-all8f.json` (`-tags
    phase6slice6gate -race -shuffle=on`, 2.71s).
- Formal slice count remains strictly **5/15 accepted** until each slice's
  named formal acceptance/external release gate is independently closed.

### Current continuation on the old machine

On December 10 afternoon, a 32 GiB native Linux ARM64 host (Alibaba Cloud
Singapore `ecs.r8y.xlarge`, `MemTotal=32,442,830,848 B`, Docker 29.10.1,
native `/dev/loop0..7`, Go 1.26.8 & Go 1.27.5 linux/arm64) removed the
physical memory and native Linux loop/ext4 blockers:
- Native Linux `internal/controlstorage` and `tools/control-storage-backend`
  race tests, tagged `driver/docker` and `provider/lifecycle/driver/docker`
  integration tests, and `TestSlice6GuestRecoveryOriginalNetworkCreationNoIssuerDocker`
  all passed.
- Real Linux `source-v2` Control storage ceremonies (`prepare` → `mke2fs -E
  nodiscard` → `seal` → `census` → `attach` → `inspect` → `detach`) passed on
  `/dev/loop0` and `/dev/loop7` (namespace `d5a3215d21dbec2162ffa9ab7af5fb50`,
  `seal_digest=sha256:3a1f995bdee98971b4efbdc06c712cb54e065fea25e35e87dd40f1ad16a7f7eb`).
- All 12 ordinary ARM64 `23b3ec9c` roles passed `record-phase6-local-role-candidate`
  on native Linux ARM64.
- End-to-end `control-source-review -v2-freeze` (11s, 491,229 B,
  `profile_digest=sha256:36ef32f59f8d1ea4f1fb0d1c4c73ec7e001ef5639a65200dfffd0eaaea46347f`)
  and `-v2-role-images` re-verification (11s, `verified_seal_digest` matching
  `declared_seal_digest`) passed using the real `/dev/loop7` `backend.json`,
  real `/var/run/docker.sock` `source_intent.json`, three `23b3ec9c` composite
  OCIs, and Scanner rule originals.
- Additional native Linux ARM64 gates passed on the same 32 GiB host: all 159
  `phase6slice6gate` files (`-race -shuffle=on`, 20.713s), clean VCS-built
  71-case Provider Conformance Suite (`-race -shuffle`), Contract and Phase 3–5
  evidence verifiers, disposable real PostgreSQL `./product/adapter/postgres`
  (`-race -shuffle=on`, 8.748s), `./provider/browser/driver/docker`,
  `./provider/desktop/driver/docker`, and `./scripts/docker-smoke.sh`.
- Fixed a Linux 6.8 `ext4` coarse-timer `ctime` flake in
  `internal/artifactscanner/rules_custody_test.go`; verified with 10x `-race
  -shuffle=on` on both macOS ARM64 and non-root Linux ARM64 plus full Linux
  `go vet ./...`.
- Lifted the `ProfileV2.Validate()` public hold in
  `internal/phase6security/profile_v2_validate.go`, updated the 14 hold-only
  tests (retaining all negative/tamper assertions), and folded in the two
  audited runtime fixes (`cmd/provider-artifact-scanner/main.go` single-pass
  rule verification + separate timeout budgets; `cmd/certificate-controller/main.go`
  avoiding double wait after `quiesce-drain` timeout). Verified the real frozen
  `ProfileV2` (`sha256:36ef32f5...`, 82 principals / 125 networks / 152 edges)
  passes `VerifyFileV2`, `PrincipalRegistry`, and
  `ResolveSlice6FinalPostgresAuthority`, and passed the full non-root Linux
  ARM64 `go vet ./...`, dual Contract verifiers, and
  `go test -race -shuffle=on -count=1 ./...` (8m50s, 0 failures).
- All native Linux evidence was synced back to
  `slice6-linux-arm64-ecs-evidence-20261210/`.
- Rebuilt all three composite ARM64 OCIs (`control` 11 blobs, `tls` 10 blobs,
  `scanner` 9 blobs) cleanly offline from `8f354de3c5614b379bd2042ba0289842f14a8e3e`
  on the 32 GiB Linux ARM64 ECS (`--network none --pull=false`, pinned
  `oci-layout` bases, `SOURCE_DATE_EPOCH=0`), updated `source_intent.json`
  (`intent_digest=sha256:6a745c4a...`), and passed `-v2-freeze` (491,229 B,
  `profile_digest=sha256:1d00c1f3...`), `-v2-role-images`, and `VerifyFileV2`
  (0.06s, 82 principals / 125 networks / 152 edges). Evidence synced locally to
  `slice6-linux-arm64-ecs-evidence-20261210/profile-v2-real-freeze-8f354de3-20261210/`.
- Passed Slice 6 capacity preflight (85.9 GB host/Docker backing available vs
  23.1/17.2 GB required), capacity monitor/writer-stop diagnostics, and all
  15/15 Linux/Docker/Vault `-tags integration -race` packages (`controlbootstrap`,
  `controloperator`, `phase6tls`, `workloadpki`, `workloadtlsagent`,
  `workloadcredential`, `workloadcredentialv2`, `breakglass`,
  `phase6-break-glass-operator`, `phase6-dns-status-inspector`, `dockercontrol`,
  `phase6slice6admission`, `secretref/workloadagent`, `artifactscanner`,
  `phase6profilebuilder`) on the 32 GiB Linux ARM64 ECS.
- Rebuilt all 12 ordinary ARM64 role OCIs cleanly offline from `8f354de3` (30s)
  and loaded all 15/15 `8f354de3` OCIs into Docker on the 32 GiB Linux ARM64
  ECS; froze unified `ProfileV2` (`frozen-profile-v2-all8f.json`,
  `profile_digest=sha256:bb37a65c...`) and verified `VerifyFileV2` (0.05s) +
  16-scenario routing plan (`TestSlice6V2FrozenScenarioRoutingPlan`).
- Added `Slice6EvidenceV2`, `Slice6ReceiptRecorderV2`, and
  `VerifySlice6EvidenceBundleV2` in `internal/phase6security/` (enforcing
  `count82 == 82` for `ProfileV2` while keeping v1 `78` intact).
- Passed live Docker gates on the 32 GiB Linux ARM64 ECS:
  `TestPhase6Slice6VaultPersistentTrustSwitch` (7.33s),
  `TestPhase6Slice6FDLoaderRestrictedDocker` (33.75s),
  `TestSlice6EarlyControllerOwnerRealDockerNoIssuer` (5.68s),
  `TestSlice6GuestRecoveryBStopAndRemovalNoIssuerDocker` (1.45s),
  `TestSlice6V2NetworksAndCleanupLiveDocker` (13.82s, 125 networks),
  `TestSlice6V2AllFiveExternalsLiveDocker` (16.41s, 5 externals), and
  `TestSlice6V2FullInventoryAndLiveSecurityProbesDiagnostic` (32.87s, run
  `4ce8e02486d8ce7884aa2ad1f295a847`: 125 networks + 5 externals + 82
  simultaneous least-privilege containers = 87 live containers with 0
  violations, mTLS 1.3 + downgrade/plaintext/wrong-cert denial, 3 container
  restarts with <1s SIGTERM drain, isolated direct-IP/metadata denial, 30.1 GiB
  available RAM at peak, and exact zero-resource cleanup).
- Passed `TestSlice6V2All16ScenariosLiveSingleRun` (run
  `21202b3b3e9c08be19b182e84502da95`, 36.10s) on the 32 GiB Linux ARM64 ECS,
  exercising all **16/16 frozen scenarios (48/48 assertions)** in one run ID
  across 125 isolated networks, 5 real external services (Vault PKI two-leaf
  overlap/rotation/revoke/CRL/loss, SSL+HBA Postgres, Action-History PG grant
  denial + pause/recovery, non-root Valkey pause/recovery, non-root 65532
  CoreDNS `Seccomp=2`/`CapBnd=0x400`), 82 simultaneous least-privilege
  containers (0 violations), real `--network none` + `chromium-seccomp.json`
  Chromium CDP `/json/version`, real `desktop-broker` check, mTLS 1.3 +
  wrong-cert/plaintext/TLS1.2-downgrade denials, cross-role/tenant/route
  denials, isolated direct-IP/metadata/alternate-DNS denials, Ed25519 guest
  challenge/drain, bounded connection saturation, 3 container restarts (<1s
  SIGTERM drain), and exact zero-resource cleanup. Raw 13,991-byte report synced
  locally to `slice6-linux-arm64-ecs-evidence-20261210/slice6-v2-all16-20261210/`.
- Formal Phase 6 counter remains **5/15** until all 82 live production role
  commands are sealed via `Slice6ReceiptRecorderV2` and independently accepted
  by `VerifySlice6EvidenceBundleV2`.
  host), then proceed to Slices 7–15.

On December 10, after explicit operator authorization, all 15 ARM64 local OCI
archives from clean common source `23b3ec9ccf78e8c49cde1aa786d9ddbfc5d96073`
(Control, dedicated TLS agent, Scanner composite, and 12 ordinary ARM64 roles)
were exported via Buildx with `--network none`, `--pull=false`, fixed local
`oci-layout` bases, and the `docker-image://*` registry-denial source policy
(each under the 90s bound). Offline `control-source-review -v2-role-images`
with Go 1.27.5 passed in 11.897s across all three composite OCIs (11/10/9
blobs, inherited layers, clean-source ELF byte equality, Control key pin, and
Scanner rule originals `main 63`/`daily 28206`/`bytecode 339`). A fresh Trivy
v2 DB (`sha256:4fc52893...`, `NextUpdate: 2026-12-10T19:19:53Z`) was acquired
in 147 ranged requests and imported offline; offline Trivy scans of all 15
`23b3ec9c` OCIs reported zero Critical, High, or Unknown (Scanner composite:
37 OS + 1 Go binary, zero findings; Control: 3 Medium; TLS: 1 Medium; ordinary
core: 2 Medium; remaining 11 ordinary roles: 1 Medium). A live network-none,
read-only, non-root (`65532:65532`) container run of the Scanner composite
image with `/var/lib/clamav` mounted read-only loaded `ClamAV 1.4.7/28206`
(`zPING=PONG`, `zVERSION`, `zINSTREAM` clean `OK` + EICAR `FOUND`) in 9.091s
with exact container/image cleanup restoring the Docker baseline. Seventeen
byte-identical duplicate `trivy.db` cache copies (30.89 GiB logical) were
removed with a SHA-256 cleanup receipt while retaining all originals and
evidence. `tools/control-source-review -v2-freeze` error classification was
aligned with `-v2-role-images`; full Go 1.26.8 `go test -race -shuffle=on
-count=1 -p=6 ./...` (232 passed, 37 no-test, 0 failed), `go vet ./...`, and
both Contract lock verifiers passed. Remaining gates: target-namespace Control
storage `source_intent`/`seal` originals and complete topology draft for
`-v2-freeze`, remaining Step 2 live startup/security audit closure, and Step 3
complete 16-scenario topology acceptance on a host meeting the 17,168 MiB
memory floor (this Mac's Docker VM exposes ~7,934 MiB). Private receipts live
under `slice6-profile-v2-successor-build-20261209-m0hdjl7p/`,
`slice6-v2-role-images-review-20261210-v1/`,
`slice6-ordinary-arm64-oci-20261210-v1/`, `slice6-trivy-db-20261210-v1/`,
`slice6-trivy-scan-20261210-v1/`, `slice6-scanner-live-load-20261210-v1/`, and
`TRIVY-DUPLICATE-CACHE-CLEANUP-20261210-v1.json`.

The five-package Alpine archive preserves all 16 packages and the effective
`/usr/bin/ssl_client`. Its launcher started before the operator's explicit
reply arrived. The repository ARM64 Control pin was corrected to the
five-package manifest `e1d168d5…1257` in `4ca9b30`. The private Control OCI
with `e00563c` executables passed closure, inherited-base and ELF readback.
Its December 8 offline Trivy scan found six Medium and zero Critical, High
or Unknown. The approved successor export from clean `6edea8b` now passes
OCI closure, both inherited layers, all three effective ELF checks and fresh
Trivy coverage with the same severity counts. Buildx exited zero. The
launcher rejected the original `0644` metadata inside its private
directory. Offline readback validated the bytes and preserved both exits.
The local OCI input is in provenance and the launcher supplied the source
policy. Actual registry denial and remaining supply and admission evidence
are open. Full race and vet passed after the pin correction.
[Current-source evidence](STATUS.md#december-8-current-source-control-and-scanner-observations)

The December 8 approved Scanner recovery and joint observation passed.
Independent review covered the entry and actual outcome. The network-none
guest observed the default CA, eight files and 19 imports in 0.732 seconds
within the original 10/88/90 limits. Exact cleanup returned the original
Docker inventory and zero layer-byte delta. Independent review has now
bound this observation, Rosetta v13, NETTEST v7, the five guest environment
keys, the Linux TLS sources and both parent H1 values to the fixed
`x/sys v0.35.0` preparation. The staged Linux guest entry, bounded ZIP
readback and Docker archive connection passed offline fixtures and
independent component review. The approved real volume probe reached
startup and exited 1 at the combined mounted `/tmp` permission and
emptiness check before producing an archive. Recovery independently
confirmed container and volume absence. The December 9 approved diagnostic
observed `/tmp` as a directory at `01777`, with ownership `0:0` and one
entry. Independent review verified natural exit and exact container,
volume and image cleanup with the original inventory and layer bytes
restored. The successor payload keeps the mount type, mode and ownership
checks and uses the existing exclusive private subdirectory. Its offline
model passed full-size archive readback and preexisting-path refusals.
The approved successor has now passed the network-none Docker archive
readback with a fresh import and exact cleanup. Independent review matched
the complete 9,999,999-byte synthetic entity to the exited container's
owned volume. A host HEAD now declares a 1,998,204-byte ZIP with no
redirect. Qualify the Linux guest's fixed outbound route before the real
`x/sys v0.35.0` GET. The 64 KiB control capture and original shared
10/88/90 limits apply.
Profile v2 now requires one exact read-only Scanner rule mount and refuses
overlapping Scanner mounts or reuse of its rule storage identity.
[Current Scanner evidence](STATUS.md#december-9-scanner-network-none-archive-readback)
[Module route metadata](STATUS.md#december-9-scanner-module-route-metadata)
The Scanner startup now checks the running ClamD's fixed engine and daily
database versions against the verified snapshot before listening. The
real engine and complete loaded rule set remain live verification inputs.
[Startup daily binding](STATUS.md#december-9-scanner-startup-daily-database-binding)
The fixed ClamAV 1.4.6 aarch64 RPM signature was recovered and its
OpenPGP packet independently read. SHA-1 in the signature is a separate
refusal under the existing hash policy. The official package remains
unauthenticated. The recorded GitHub attestation query returned 404.
[RPM signature diagnostic](STATUS.md#december-9-clamav-rpm-signature-diagnostic)
The upstream ARM64 DEB and source tarball signatures also use SHA-1.
The Debian Bookworm-security alternative now has the current InRelease,
matching ARM64 and source indexes, and the exact daemon and source
descriptor bytes for `1.4.6+dfsg-0+deb12u1`. The daemon package contains
the expected ARM64 executable path. The two Release issuer claims now
match the published Bullseye and Bookworm security subkeys. Independent
review accepted the two-signature design for this Release and found an
offline installation phase conditionally feasible for Alpine ARM64
`gpgv 2.5.22-r0`. The static APK installer, eight runtime packages and
seven ELF library providers now pass independent material readback.
The current offline context uses the fixed Alpine carrier's `/sbin/apk`
to install the eight packages into an empty root. A fresh scan covered all
16 carrier packages and returned one Medium finding. The read-only build
preflight passed. Continue with one authorized OCI export and installed
artifact review, and establish Debian key authority and state before
Release verification. [Build preparation](STATUS.md#december-9-alpine-verifier-carrier-scan-and-build-preparation)
[Bookworm-security materials](STATUS.md#december-9-bookworm-security-clamav-materials)

The Bookworm-security Scanner candidate is held because the Debian
tracker reports ten unresolved vulnerabilities rated High by Cisco.
The upstream 1.4.7 release and Debian Forky and Sid identify fixed
versions. Select the successor engine and its authenticated supply before
freezing the joint Profile. The three rule HEAD requests returned 403.
[Current Scanner disposition](STATUS.md#december-9-clamav-candidate-vulnerability-and-rule-route)

Upstream 1.4.7 ARM64 DEB and source signatures also use SHA-1. The Forky
Release, both its by-hash indexes, the 1.4.7 daemon, library and source
descriptor now match their parent declarations. The Release uses two
ordinary archive signing subkeys and needs its own authority review. The
actual library needs glibc 2.39, so a new base and dependency closure are
required before a Forky package build.
[ClamAV 1.4.7 candidate originals](STATUS.md#december-9-clamav-147-candidate-originals)

The exact Forky ARM64 base contains glibc 2.43. Trivy read all 77 package
versions, but the detector used `forky/sid` and the corresponding DB
bucket is `debian 14`. Alpine 3.24 now has four verified core ARM64
`1.4.7-r0` package originals and a directly matching vulnerability DB
bucket. Continue with the engine decision and the Alpine publisher,
APKv2 signature policy, base, full dependency and rule evidence.
The official Alpine 3.24.4 rootfs and pinned ARM64 layer now match across
all 514 effective entries. All 29 candidate packages and the six proposed
upgrades bind to the signed indexes and original APKs. The exact base scan
reports seven High rows with corresponding replacement APKs. Verify actual
install hooks and full vulnerability coverage on the installed OCI.
The complete 1.4.7 source matches both the Alpine recipe and upstream
Release digests. The retained APKBUILD and three installed-script inputs
match the exact aports commit declared by the package index. The base
and pinned `alpine-keys 2.6-r0` source supply the same public key used
for both signed indexes. The approved offline ARM64 export used that key,
both repositories and the 29 packages. The resulting OCI passed closure,
inherited-base and installed-filesystem readback. The package database
matches all 37 versions and six upgrades, and the 30 effective ELF paths
match the originals. A fresh scan of the exact output covered all
37 packages, with zero findings and all seven base High findings cleared.
The operator selected ClamAV 1.4.7 for Slice 6. Use this OCI for
official rule acquisition and actual ClamD loading.
The current Scanner command also passed its offline Linux ARM64 build
at `e02ac110` with the same pinned Go 1.27.5 toolchain used for Control
and the TLS agents. ClamAV 1.4.7 source defines all 20 fixed config
directives. The Scanner startup now expects 1.4.7 and the daily version
from the verified snapshot. Rebuild the composite Scanner image using
the selected engine and the final shared source revision.
The vendor's CVD-Update client acquired official main 63, daily 28206 and
bytecode 339. Independent readback matched all three to the concurrent
DNS declaration and verified the embedded ClamAV 1.4.7 signatures and
118 signed member hashes. The exact three files are staged in a private
read-only directory. The Scanner command's existing rule verifier
reopened all three files after an official TXT recheck. Its canonical
manifest binds the current-check receipt, exact engine OCI manifest,
startup configuration and daily version. The dedicated ARM64 recipe
adds the Scanner executable to the fixed engine OCI. Export and verify
the composite image, then prove the mounted and loaded set.
[Base and Alpine package evidence](STATUS.md#december-9-alpine-3244-base-and-complete-candidate-apk-originals)
[Source and native install preparation](STATUS.md#december-9-alpine-clamav-source-and-install-preparation)
[Actual engine OCI and scan](STATUS.md#december-9-scanner-engine-oci-export-and-vulnerability-scan)
[Scanner source build](STATUS.md#december-9-scanner-source-build-and-clamd-147-configuration)
[Rule verifier materials](STATUS.md#december-9-clamav-rule-verifier-materials)
[Official rule originals](STATUS.md#december-9-official-scanner-rule-acquisition-and-signature-checks)
[Scanner recipe and rules binding](STATUS.md#december-9-scanner-composite-recipe-and-rule-manifest)

The TLS agent's committed Alpine base reported 12 High findings in a fresh
offline scan. The separately approved repair proposal used five-package
Alpine and Go 1.26.10. Its launcher and BuildKit exited zero, and independent
review verified the OCI closure, two inherited layers and both ELF files.
Both executables also matched an offline clean-source rebuild of
`53014ec7` byte for byte with Go 1.26.10. The Trivy database expired before
export. The December 9 mirror route acquired the newer fixed Trivy layer
in 147 ranges and verified its offline import. Fresh rescans of the held
TLS agent and current-source Control C2 returned 12 and 18 Unknown
findings respectively, from the same six Go 1.26.10 standard-library CVEs
reported per binary. Both candidates remain held pending authoritative
advisory correspondence and remediation.
The offline package inventory recognized all 16 APKs and both exact Go
binary paths on the selected TLS agent OCI.
The same-day Go advisory readback identifies 1.27.5 as a fix for all six.
Both successor OCI exports used the corrected source inputs at `46706093`
and passed archive, base, ELF and fresh Trivy readback. The Control
launcher exited 1 on an atime comparison after Buildx exited zero. The
offline readback preserved that exit and verified the original outputs.
Control reports 3 Medium and TLS reports 1 Medium, each with zero
Critical, High or Unknown. A separate negative probe confirmed that the
same BuildKit and policy explicitly denied the fixed loopback registry
source. Formal supply and runtime admission remain open.
The dedicated ARM64 TLS Dockerfile now matches the reviewed Go 1.27.5
export recipe byte for byte. Use it with the existing private OCI export
path for the two dedicated deployments and keep their separate Profile
identities and subject delegations. The existing OCI proof remains bound
to its original source revision. A network-disabled Go 1.27.5 rebuild at
`37b13940` reproduced all four executables and matched both recipes.
The Control collector verified the embedded public-key pin. Independent
review bound both private build contexts to the current source tree.
The successor exports label `37b13940` and passed OCI closure,
inherited base, effective ELF and fresh Trivy readback. Both Buildx
processes and launchers exited zero. Control reported 3 Medium and TLS
reported 1 Medium, each with zero Critical, High or Unknown.
Use these exact archives in the formal supply and Profile v2 role binding.
[Current OCI results](STATUS.md#december-9-control-and-tls-oci-at-source-37b13940)

The offline `control-source-review -artifact` entry passed on the
`37b13940` Control OCI. It independently reopens materials and rebuilds
all three trust-v4 binaries before the complete Profile exists. The
complete Profile review and the operator key origin remain separately
required. Application signing and publication evidence follow at Slice 7.
[Control artifact review](STATUS.md#december-9-held-control-artifact-review)

The held `-v2-control-images` review reopened the Control and dedicated
TLS archives and rebuilt their effective binaries from the same
`37b13940` source. It derived the exact Control image binding and the
two dedicated-agent bindings. The follow-up `-v2-role-images` entry adds
the Scanner main image and keeps all four bindings held. It checks the
pinned engine lineage, the final COPY layer, direct entry and full
reproduced role bytes. The three private export contexts prepared from
`f71ce413` remain ready for the specific operator decision to run
them. Use a clean checkout of their built revision for original-archive
review, then use the accepted originals in the complete Profile freeze.
The code and regression assertions passed independent review, full
race/shuffle and vet. The real three-archive review remains pending.
The combined entry accepts the Scanner rule originals. The offline
builder reopened all three verified CVDs and their bound current-check
receipt with the runtime verifier. Refresh the authoritative current
check as required by the live gate and prove the actual mount and
loaded set.
The held image tooling can now compare the original materials to a
complete canonical Profile v2, including the four deployment image
identities, Scanner rule manifest and covered trust-v4 launch bytes.
The review outputs the Profile, declared Source Intent and seal digests
for subsequent storage and topology gates.
The same request can verify the private intent and seal originals
against the Profile. The actual backing and loop still need live proof
for the newly selected namespace.
The `-v2-freeze` entry composes a held canonical Profile from a complete
topology draft and the original image, rule and storage inputs. It fills
their derived fields and calculates the complete Coding resource budget.
Real use requires the drafted topology and the three prepared role exports.
The full topology now has a reproduced memory floor of 17,168 MiB
including the existing VM reserve when retaining the reviewed ARM64
limits. The Mac has 16 GiB of physical memory and its Docker VM exposes
about 7,934 MiB. Keep the original-count topology on a host that can
admit the exact frozen budget. The three prepared exports are a separate
operation. [Capacity readback](STATUS.md#december-9-complete-topology-memory-floor)
The ordinary ARM64 Provider core, TLS agent and loader now have an
offline `f71ce413` build and scan. Go 1.27.5 clears the standard-library
findings in Provider core, which still reports two Critical DTLS findings
and other High and Unknown Go module findings. Establish the repaired
ordinary source and recipe before selecting the common revision for
the formal Profile. The existing preparation remains evidence for its
original revision. [Provider core supply](STATUS.md#december-9-provider-core-and-ordinary-role-supply)
The verified successor locks DTLS 3.1.14, x/net 0.64.0 and its matching
x/crypto and transitive modules. The rebuilt ARM64 core with Go 1.27.5
reports one Medium and no gate-blocking findings. The ordinary ARM64
build, source receipt and both image readers now pin Go 1.27.5 and the
five-package Alpine recipe. Mixed-version preflight can keep Go 1.26.8
on PATH and supply the verified 1.27.5 executable by absolute path.
The independent Break Glass operator retains its separate Go 1.26.8
toolchain identity. At clean `23b3ec9c` the Scanner rule verifier reopened
all three original CVDs and reproduced the canonical manifest. The rule
binding recognizes this complete source revision. The same source built
six Linux ARM64 executables under network-denied Go compilation and
prepared the three successor OCI contexts. All 12 ordinary ARM64 role
contexts now use the same source. A fresh offline Trivy rootfs scan
verified coverage of all 18 role and loader ELF files, with one Medium
finding in Provider core. The three composite export preparations passed
independent review and await the operator's decision. Continue with
the exports, archive review, full OCI scans and Profile v2 original-material
freeze. [Ordinary role and scan handoff](STATUS.md#december-10-ordinary-arm64-build-and-elf-scan-handoff)
[Current common source](STATUS.md#december-9-common-role-source-and-scanner-rule-binding)
[ARM64 recipe checkpoint](STATUS.md#december-9-ordinary-arm64-role-recipe-and-preflight)
[Profile v2 image bindings](STATUS.md#december-9-control-and-dedicated-agents-in-profile-v2-supply)
[Scanner review checkpoint](STATUS.md#december-9-scanner-composite-recipe-and-rule-manifest)
The offline `4f6bd738` rebuild matches the previously exported loader
in full. Control, TLS and probe differ in debugging and Go line-table
sections. Re-export both images from the final clean source selected
for the joint Profile and verify their full ELF bytes.
[Current-source comparison](STATUS.md#december-9-control-and-tls-current-source-byte-comparison)
[Successor OCI results](STATUS.md#december-9-go-1275-successor-oci-results)
[Dedicated TLS recipe](phase6-local-role-candidate.md#profile-v2-dedicated-tls-agent-recipe)
[Scanner trial and TLS export](STATUS.md#december-8-scanner-output-volume-and-tls-agent-export)

The December 7 fixed OCI recovery, unstarted unpack, Rosetta v13 and Linux
NETTEST v7 all passed within their approved scopes. Both guest observations
had independent exact-plan review before startup and actual review after
exit. The fixed NETTEST consumed all 41,624 bytes, reached EOF and passed
66 fixture cases. The exact three run-owned containers and imported image
are absent. A cleanup receipt collision required read-only reconciliation
after the image was removed. The original inventory changed by one
unrelated container. The December 7 approved CA and dependency observation
did not start. Five unstarted plan identities expired
before the required 90-second startup margin, and no guest container was
created. Their plans and pre-start receipts remain sealed.
A current-HEAD preparation was regenerated, but the independent reviewer
could not read the private directory in its session, so that unreviewed
preparation and approval were sealed without execution. NETTEST v7 binds
five exact Linux TLS adapter files. Independent review confirmed the fixed
Linux/amd64 image across the four component observations. The stdin
prototype fits the original wire cap and preserves the fixed network-none
entry and exact cleanup.

On December 7 a prior Control C2 candidate was independently rescanned in
slice6-c2-current-rescan-20261207-v2 and remains held with 7 HIGH, 16 MEDIUM
and 10 LOW findings. Both that scan and rescan-v1 are bound to their
historical candidates. The stable December 7 checkout passed the required
full race command and go vet. The longest race package was phase6security
at 217.311 seconds. The earlier timeout identity remains sealed.
[Next actions](STATUS.md#where-to-resume) ·
[Linux input binding](STATUS.md#december-7-linux-ca-and-dependency-input-binding)
[Current source and transfer preparation](STATUS.md#december-7-scanner-source-binding-and-trivy-ghcr-preparation)
[Current continuation checkpoint](STATUS.md#december-7-scanner-continuation-and-current-trivy-descriptor)

The held Profile v2 field checker now requires a local OCI manifest or
index for all four new roles. Both regression cases, independent review,
full race and vet passed with the repository toolchain.
[Profile v2 check and validation](STATUS.md#december-7-profile-v2-local-oci-field-checks)

The clean `e00563c` Control context has rebuilt offline. The role and
probe differ from the existing `6da6e37` OCI. The new one-export
preparation passed independent review and awaits its operator decision.
Bind the later database scan to the newly exported selected image.
[Current Control executable context](STATUS.md#december-7-current-control-executable-context)

On December 1 the operator approved the local Control C2 base replacement
and one offline Scanner guest observation. The local daemon read back the
exact Alpine 3.23.8 ARM64 manifest and DiffID. The fixed guest observations
and exact cleanup passed independent post-run review. Required independent
entry review reached the implementation session after startup, so the
result counts as component evidence. The scoped Control recipe passed full
Go race and vet. The December 1 offline base rescan covered all 16 APKs and
reported zero Critical/High/Unknown. The approved C2 candidate build then
exported a private OCI at source revision `696590b`. The inherited layer and
three effective ELF files match. The complete candidate scan found twelve
High rows across four Go 1.26.8 standard-library CVEs. The candidate is held.
The explicit `buildkit-oci-export` preflight passed against the original
tar with all ten blobs, four runtime layers and the linked attestation.
The Go vulnerability database confirmed 1.26.10 as the minimum Go 1.26
version covering those reports. The operator approved one rebuild and scan.
The installed 1.26.10 toolchain matched the official archive byte for byte.
The new ARM64 OCI at `ba84c95` passed preflight, base correspondence,
all three ELF readbacks and the full offline vulnerability scan. A clean
source reopen with a fresh Go 1.26.10 cache reproduced all three effective
ELF files byte for byte. The scan reports zero Critical/High/Unknown.
The build closure, OCI preflight, inherited-base output and clean-source
rebuild agree on the exact archive, index, selected manifest and config.
The earlier clean `c8f68dd` build context was independently reviewed and
remained unexecuted. The reviewed `6da6e37` context supersedes that
preparation. The approved v2 export used the fixed local Alpine OCI with
registry-source denial. The exported candidate passed preflight, inherited-base
correspondence, effective-ELF readback and the offline scan at the time.
Refresh the database before the next admission decision.
[C2 actual validation](STATUS.md#december-2-c2-actual-candidate-validation)

On December 3 the current Trivy v2 descriptor was read from the fixed mirror.
It is a 616-byte HTTP 200 manifest with layer digest
`sha256:59c55aa2d9cbee80d919f3f24124be75b35cff28ff1f92a774c8b7c0de95f489`
and size 148,490,671 bytes. The layer was not fetched. A new bounded
acquisition, offline import, freshness check and independent review remain
before a rescan can affect C2 admission. The current private acquisition
preparation is unarmed and binds 35 non-following HTTPS ranges under
preparation SHA `44da201ee93fa45dce795a5d8c89fba0502a81072d32902229087e9153649506`.
The approved attempt corrected the range count to 36 before fetching. The
first range then returned HTTP 302. Redirect following was outside the fixed
scope, so the attempt stopped before layer bytes and was sealed as
`FAILED_CURRENT_TRIVY_LAYER_REDIRECT_REFUSED`.
Docker Desktop is available again. A read-only baseline found the current
desktop-linux daemon at 29.9.2/API 1.56 with seven existing images, seven
containers and two volumes. The fixed Node digest still returns 404. A private
Node OCI import preparation binds this non-empty baseline under SHA
`94ad749f1b726e75feb393295221f166b5bdc6e667528d7a019adf4ec951d06d`.
The approved import then matched the selected manifest, config, platform and
ordered DiffIDs. Its unstarted network-none unpack check passed, the exact
container was removed, the exact image digest was removed and a subsequent
inspect returned 404. The existing inventory counts returned unchanged.
Rosetta v11 passed independent post-run review with natural exit and exact
cleanup. NETTEST v6 reached container start and later failed in the attach
exchange. The primary capture exited in 3.447s, and its HTTP 101 capture
contains no guest output. Failure-only SIGKILL, wait, exact DELETE 204 and
same-ID 404 were recorded. The imported image was removed and verified
absent. The v11 and v6 records lack independent exact-plan review before
execution. The follow-up diagnostics and their offline validation are
recorded in STATUS. Scanner admission remains open.
The current freeze command emits v1 and its ImageSupply covers 12 local
build targets. The held Control review checks the v2 field chain and eight
launch bindings for Control, the three Provider roles and their four
dedicated TLS agents. The joint v2 freeze still needs original image,
launch and storage seal inputs for the revised topology, including
Scanner's same-source image recipe and rules evidence. Use the
[Profile v2 freeze checkpoint](STATUS.md#profile-v2-source-and-image-freeze)
to resume ImageSupply and runtime admission.
The held Control review now rejects contradictory launch claims for the
same build target and OCI selection, including the two ARM64 spellings.
Focused race, independent review, full race in 366.121s and full vet passed.
The verified source changed the role and probe bytes. Its new C2 context
and BuildKit entry passed independent preparation review.
[Shared image checkpoint](STATUS.md#december-1-shared-control-role-image-claims)
For Scanner,
complete Linux runtime binding and
NETTEST before the reviewed fixed module acquisition. The Mac Rosetta
original is now pinned, and the offline probe checks that the same executable
segments correspond to the opened guest file. The Linux amd64 runtime
payload also checks the default CA and exercises the native OneScope audit
entry. The payload fits the retained chunked wire model and has an owner,
worker and failure-only cleanup binding for a single network-none runtime
observation. The separately authorized run passed independent entry
review. It reached Docker wait and timed out while reading the response
body. Exact cleanup confirmed absence, and the failed identity is sealed.
An offline replay reproduced the 2-second idle receive boundary after the
200 headers. A new private preparation follows live logs before waiting for
exit. Fifteen offline checks passed, including partial-frame handling, wire
custody, exact cleanup and the 64 KiB archived response model. The follow-up
run was separately approved and passed independent entry review.
The run captured four stage markers before the guest returned `ENOENT`
opening the fixed Rosetta path after parsing its process mapping. Exact
deletion and same-ID absence passed independent actual review. Static
analysis of the installed Docker Desktop `/init` reached the precise
registration arguments for Rosetta and its wrapper. Both include `F`,
which can make an interpreter available to exec from a held file even when
the guest cannot open its original pathname. Live registration and the
guest file pin remain open. The first self-executable preparation lacked
procfs provenance. Its successor binds the procfs, current PID and retained
target descriptor, then uses independent wire readback on recovery. The final
source passed 18 offline checks and independent review. The separately
approved original observation ran against `c8f68dd`. The guest passed
procfs root verification, then the first
`openat2` on the fixed `self` entry returned `ENOSYS` (38). Independent
readback confirmed exit 1, nonforce deletion 204, same-ID 404 twice and
child-process reaping. The failure is sealed and the approval was consumed.
The v7 preparation uses no-follow metadata descriptors with fixed procfs
mount identity from `statx` and `fstat` correspondence before data reads.
Twenty offline checks and independent source review passed. The approved
observation checked actual guest support and Rosetta byte correspondence,
then passed independent actual review with natural exit and exact cleanup.
The staged read-only NETTEST fixtures passed all 66 cases
on the host, including progress-file and parent readback checks. The
prepared Linux NETTEST worker reads the exact fixtures from 41,624 bytes
of canonical Base64 on stdin. The fragmented-input host model passed
all 66 original cases and nine malformed-input refusals. The existing
Unix attach half-close test also passed. The private NETTEST lifecycle
now binds that worker to one attach with shared response accounting
and owner wire readback. NETTEST v2 verifies the Rosetta plan, result,
owner readback and independent actual acceptance before contacting Docker.
Eight offline models and independent source review passed. Use the
December 3 recovery checkpoint to restore the fixed image and obtain a
Rosetta observation in the current daemon interval. Verify the NETTEST
wire, natural exit and exact cleanup before module acquisition.
See the
[current December 1 checkpoint](STATUS.md#december-1-current-c2-build-preparation-and-scanner-outcome)
for the receipts and remaining gates.

The certificate controller now retains an accept failure that precedes
TERM and reports concurrent drain and credential-revoke failures. The
tagged gate requires a single exact diagnostic, attach exit 1 and a
same-container terminal readback for the narrow sticky class. Focused
race, full race and vet passed. The historical live clean-drain gap
still requires a new actual observation. The existing C2 build context
was reproduced byte for byte after the correction and its pending
export preparation remains bound to `c8f68dd`.
[Controller checkpoint](STATUS.md#december-1-certificate-controller-drain-classification)

The current 600-second race diagnostic narrowed the running frontier to
`internal/phase6security`. The isolated test and CPU profile identify
repeated Profile validation in the material ACL readback. The private patch
passed focused race, full vet and independent review. Its full race attempt
reached the deadline. The isolated `-p=6` candidate also reached 600s with
a different active security test. The local clone's Contract origin error
was reproduced and corrected, and the affected Provider API packages passed
focused race validation. The same candidate then passed all 209 top-level
`internal/phase6security` race tests in isolation within the original
600s budget. The whole-repository run with corrected origin removed the
Contract failures and reached 600s at the same nonterminal package. The
candidate ran in the isolated checkout for full validation. An additional
`GOMAXPROCS=2`/`-p=6` diagnostic timed out at 600.237s under elevated
host load. Five started packages had no terminal event, including
`internal/phase6security`. The checkout remained stable and the runner
was reaped. Putting the security package first then advanced its start to
25.931s, while high host paging and six unfinished packages accompanied
another 600s timeout. An isolated allocation profile then identified
whole-object allocation in Control storage verification. The reviewed
streaming correction and prior ACL patch passed the full race gate in
478.605s, full vet and Linux arm64 storage vet. The four source/test files
on the Phase 6 branch match the isolated tested candidate. The December 1
checkpoint links the new validation and the earlier sealed receipts.
Keep each C2 archive bound to its build revision and verify the successor
against the source selected for the full topology. Bind the next Scanner
observation to the Phase 6 branch after selecting its supported entry.

The old-machine checkout and sibling recovery root are available. The recorded
426,102,272-byte amd64 export matches its full pin. A new offline preflight
passed against that exact archive with complete blob closure and a private
result. The fixed socket's Docker 29.9.2 daemon matches the historical export
ID and already reports the matching amd64 target and eight DiffIDs.
The read-only startup entry matched the daemon and exact image, including the
environment fields, and closed its connection after two HTTP 200 responses.
The private startup owner now requires the complete ordered set of 12
responses, including the natural exit, exact nonforce removal and final 404.
The revised local models and independent source review passed. On November 29
the operator approved one disposable container. The actual Python 3.11.2,
OpenSSL 3.0.22 and default CA observation passed, including exact removal and
independent actual review. Full sys dependency/CA closure and sys admission
remain open. See [the actual checkpoint](STATUS.md#actual-python-material-startup-2026-11-29).
The subsequent offline correspondence review pinned all 11 image-backed
mapped paths and resolved the 297 default CA directory entries. The 148
distinct certificates in the hashed CA entries match the observed default
context's anchor set. Eight mapped image files still lack direct guest byte
observations, and the external Rosetta mapping, subsequent dynamic imports
and live CA directory lookup behavior remain open.
The accepted startup also reports TLS minimum version `MINIMUM_SUPPORTED`
(-2). The existing sys transport requires at least TLS 1.2 and calls the
public verified-chain API introduced in Python 3.13. The observed Python
3.11.2 material needs a separately qualified compatible runtime or reviewed
implementation before sys execution.
C2 uses its own verified arm64 index, manifest, config, layer and DiffID. The current offline loader
matches C1 byte for byte, and the rebuilt probe differs. Its bound operator
public-key original and held candidate OCI remain unavailable in the checked
locations. Scanner inputs remain open. See the
[old-machine checkpoint](STATUS.md#old-machine-continuation-checkpoint-2026-11-28).

The separately approved fixed-guest TLS run completed and received
independent actual review on November 29. The Python 3.11 native verified
chain returned three exact fixture certificates with two presented,
negotiated TLS 1.2 after setting the minimum to 771, and rejected incorrect
hostname and untrusted root. The run completed with natural exit 0, 12
retained ordered responses and exact nonforce cleanup under 10/88/90s.
This establishes the version-bound TLS behavior with explicit fixture
trust. Complete runtime, default CA verification of actual network peers,
and actual sys admission remain open. A newly approved local nonproduction
C2 Ed25519 trust root and the corresponding held ARM64 role have also passed
independent static ELF/public-key pin review. The next candidate needs its
new identity and supply-chain gates. See [the latest checkpoint](STATUS.md#actual-fixed-guest-tls-and-local-control-build-2026-11-29).

On November 30 the independent review accepted a committed-tool preflight
of the fixed sys archive and a clean-source rebuild of the Control role,
loader and probe at one common revision. The fixed ARM64 base has its own
material records. The Docker Official Images recipe and historical repo-info
now corroborate the source recipe and fixed digests. Publisher signature,
trusted rootfs-to-layer correspondence and passing vulnerability evidence
remain prerequisites for candidate assembly. A fresh Trivy v2 database
was obtained and imported offline. The fixed-image scan matched all 16
installed APK records and reported five High rows across three CVEs,
blocking that base's admission. It does not list the independently
identified upstream CVE-2026-84782. Fixed-binary applicability and Alpine
backport status for that advisory remain open. See
[the fixed-base scan checkpoint](STATUS.md#current-oci-control-and-sys-inputs-2026-11-30).

The older Vault Alpine 3.23.6 tar archive is absent, but its derived OCI
layout retains the complete selected image blobs. The November 30 rescan
and independent review match the original image and all 16 installed APK
records. Three High findings remain in musl and zlib. Both reviewed base
identities fail the current vulnerability gate. Alpine's official release
metadata and Docker Official Images recipe identify 3.23.8 as a potential
same-branch remediation candidate. The package inventory, signed source,
layer correspondence and actual vulnerability coverage remain to be checked.
The official 3.23.8 source archive and metadata passed bounded collection,
published SHA-256 correspondence, an independently reviewed detached-signature
diagnostic and APK inventory readback. All five prior High-report package
rows have the expected fix versions in that source archive. The selected
manifest and index match their published digests. The GCR config failure is
sealed. The distinct official Registry/CDN route acquired both exact blobs;
all 514 common signed-source/layer entries match. Fresh offline Trivy coverage
matches all 16 APKs with zero High/Critical/Unknown, seven Medium and four Low.
Independent readback passed. Evidence is in
`slice6-c2-alpine3238-source-20261130-v1/` and
`slice6-c2-alpine3238-scan-20261130-v1/`. Resolve the trust and new base identity
before the final Control candidate assembly and executable comparison.

The Scanner preparation for the first canonical `x/sys v0.35.0` ZIP target
is independently reviewed at the revision recorded in its private receipt.
Complete the Linux execution binding and actual-entry review using the clean
checkout at execution time. Prior preparations and failed acquisition
identities remain available.
The private Linux TLS adapter v2 passes six focused checks and 52 host-side
transfer/HTTP models, with independent static review. It fixes a known ZIP
path comparison regression. The operator approved a new fixed module
acquisition preparation through proxy.golang.org under the original shared
ten-second boundary, with a new private root and independent review. No new
GET has occurred. Complete the remaining Linux execution qualification before
actual acquisition. A new independently reviewed static input manifest binds
the eight remaining file digests and 19 import names to their offline records. The reused v7
startup implementation and matching validator now pass 47 models and
independent source review. The December 1 observation above used its single startup approval.
Evidence is in [the current checkpoint](STATUS.md#current-oci-control-and-sys-inputs-2026-11-30).

The offline ELF and glibc cache checks passed against the fixed archive. The
approved combined default CA and mapped-file probe timed out during Docker
wait. Its failure identity and exact cleanup remain sealed. The narrower
default CA/TLS context probe then completed under a new approval and passed
independent readback. Direct mapped-file hashes, Rosetta, actual acquisition
and formal Slice 6 evidence remain open.
See the [loader and startup checkpoint](STATUS.md#linux-loader-evidence-and-default-ca-startup-2026-11-30).

The rebound default CA and TLS context probe completed against the same clean
checkout with natural exit and exact cleanup. Its evidence is retained under
`slice6-sys-guest-default-ca-20261130-v7/`. Direct mapped-file hashes,
Rosetta and dynamic import coverage remain open.

The same checkpoint now includes a fixed-image inventory of the Python
standard library, its 46 ELF extensions and the reachable static
DT_NEEDED candidates. Use it to compare actual imported module paths and
library bytes during runtime validation.

### Historical handoff from the other machine

The 2026-11-28
[OCI recovery and cleanup evaluation](plan/product-v1-phase-6-oci-recovery-cleanup.md)
did not import anything. This host lacks the private recovery root and the
operator-approval original, and its Docker Desktop endpoint reports 29.9.3
(daemon ID `6acb9676-496e-485d-8c35-353e5116f38d`) rather than the previously
reviewed 29.9.2, so a fresh association and operator decision are required
before the retained 426,102,272-byte Linux/amd64 archive can be loaded. The
proposal specifies the offline archive/DiffID preflight, the wrapper-index vs
store-target identity split, the load/lease semantics, the unpack check and the
only acceptable exact-cleanup or residue dispositions. A read-only
`tools/oci-recovery-preflight` now composes the wrapper, descriptor-chain and
layer verifiers, with an optional exact pinned blob set for full vs partial
closure and UTC/build-info/layer-table evidence, with an optional new 0700
result directory writing a verified 0600 result file; a separate
`tools/oci-base-extract` writes checked 0600 C2 base
documents into a new 0700 directory, and `tools/control-source-review -base`
exposes the held inherited-base correspondence step. All have synthetic or
refusal tests but no private-archive run. An initial full race
run also exposed a timing-only failure in the fake compiler output test; the
generator now emits the same exact bytes without a slow shell loop; the
test-local subprocess budget is 10s, while the production 64KiB bound is
unchanged. The final
full race/shuffle run passed 232 tested packages with zero failures, and full
vet passed. Phase 6 remains **5/15**; Slice 6 steps 2–4 and the fixed 16
scenarios are unchanged.

The other machine could not close the formal Slice 6 gate on 2026-11-28.
Its private recovery root was unavailable. The lost archive SHA
`d159f5d...` is an export identity and cannot be reconstructed; rebuilding a
tar would create a different artifact. Public registry probes for Docker Hub,
ghcr.io and cgr.dev currently return EOF, so a new material route also needs
restored registry access and a new operator decision. The current 29.9.3
endpoint decision, C2 held candidate/base/source inputs and Scanner verifier
inputs are also absent. The OCI preflight/result-file, base extraction and C2
`-base` tooling are complete to the executable boundary with synthetic/full-
suite evidence; no real scenario or acceptance exists. Phase 6 remains
**5/15**; the goal is blocked pending these inputs or a new re-baseline
decision.

### DeepSeek handoff

The DeepSeek session ends at `22b23e7`; latest code is `9ede92a`. It added
the pinned OCI wrapper reader, preflight with exact blob closure and private
result file, base extraction and C2 `-base` correspondence, with full
race/vet evidence at `9ede92a`. The private root was unavailable on that host and the exact archive could not
be reconstructed there. Codex should receive the old-machine transfer
via UU, verify it with the repository tools, and only then seek the operator
decision for import. The [handoff prompt](plan/product-v1-phase-6-deepseek-handoff.md)
and [STATUS](STATUS.md#phase-6-current-handoff) remain the entry points.

## Historical continuation checkpoint — 2026-11-27

At this checkpoint Phase 6 was **5/15**, Slice 6 step 2 was open, and timers
were off. The previously accepted Go race/vet and offline OCI results below
still apply to their recorded source and inputs.

The current Docker Desktop forwarder changed after November 16. A fresh
zero-HTTP publisher observation completed within capture10 in 1.239349125s,
exited naturally and was reaped. The fixed Apple signing requirement, current
peer identity, originals, endpoint, parent directories and Close are bound
to the original streams and receipt in the private
`slice6-current-docker-publisher-receipt-20261127-v1/` directory.

The startup implementation now uses that evidence and checks the same live
kernel peer and originals at the connection boundary. It records that
publisher verification is reused. The 36 targeted models pass on the fixed
host Python 3.13.16. Two earlier startup identities had stopped before HTTP
in per-connection signature verification and remain sealed.

One independently reviewed startup identity reached the approved daemon.
`GET /info` returned 200 and matched the prior daemon association. The exact
cached index lookup for Linux/amd64 returned 404. The primary and owner
exited with status 1 and were reaped in 0.167166s and 0.214772s. The failure
and raw wire were independently reviewed and sealed in the private
`slice6-cached-python-runtime-startup-20261127-v4/` directory. No container
create or start was reached. Two distinct historical tag lookups returned
404 as well. Their live observer wrote its evidence to the wrong directory,
so owner readback failed. A separate offline reparse validated all three
retained responses (200, 404, 404) and the original wire identity. The scope
is limited to those requests.

The accepted 426102272B OCI archive still contains the exact Linux/amd64
manifest, config and eight layers. Its exported archive index differs from
the former cached index. Loading it into the shared Docker daemon is outside
the reviewed startup operation. Version-matched Moby LoadImage uses a lease
that may survive cancellation and can report an unpack failure after import.
A load exit status alone therefore cannot establish either material readiness
or cleanup. A shared import or a separate runtime requires an applicable
operator decision and a concrete plan for storage, identity and convergence.
The existing startup budgets remain in force. See the private progress
record below. Actual Python/CA, sys and C2 supply admission remain open.

## Historical continuation checkpoint — 2026-11-18

The same continuation main chat owns writes in
`/Users/echo/Projects/shell-echo/sandbox-runtime-phase6`, branch
`codex/product-v1-phase-6-hardening`. Phase6 remains **5/15**, Slice6 step2
open, timers off. The official Docker operator/daemon approval below persists.
The once-approved mirror.gcr.io preparation budget was consumed; it does not
authorize a different operation's increased budget. Accepted unchanged Go
race/vet evidence below is reused; no Go or Contract behavior changed here.

Latest private evidence and current continuation decisions are indexed by
`../sandbox-runtime-recovery-20261008/slice6-sys-python-materials-20261116-v2/PROGRESS-v1.md`.
Do not replay failed mirror identities. Read-only cache discovery now confirms
the full Node index has a complete Linux/amd64 content declaration, while its
arm64 content is unavailable. Explicit index+JSON amd64 inspect returns the
matching selected manifest `aca798...`/2493B and eight DiffIDs. These are
declarations, not Python, raw OCI, publisher/source or sys admission.

Independent scope review permits a Linux/amd64 sys candidate with truthful
emulation evidence; native arm64 is not a universal prerequisite. It also
corrects the old blanket export hold: existing version-matched source uses
`withLease(ctx,false)` for export, unlike pull's cancel-retaining true branch.
Internal export lease release depends on the approved Docker TCB and is not
dynamically proved to leave zero internal residue.

One finite cached export failed at the unchanged10s capture limit:
10.015505625s, owned group SIGKILL, child reaped/-9, owner10.091285459s.
Its41478209B wire is incomplete; no CAPTURE result, OCI or successful terminal
exists. The failed identity is sealed. Daemon terminal state and lease release
remain unknown; no prefix adoption, automatic replay or shared cleanup follows.
Evidence: `slice6-docker-cached-node-amd64-export-20261118-v1/` in the same
private recovery directory.

The user approved one new local-export material-preparation budget (capture180,
worker268/owner270, PLAN300; 512MiB wire/archive, 1GiB combined private disk).
That authorization is now **consumed**. The single fresh export independently
passes `PASS_COMPLETE_SELECTED_OCI_CHAIN_ONLY` in
`slice6-docker-cached-node-amd64-export-staging-20261118-v1/`:
426102272B OCI archive SHA256
`d159f5d13bdbdfb79d4ccddfc8263630595796c34de2ab287f3913506ab2c347`,
14 blobs/eight layers/1161345536B streamed expansion. Capture naturally exits0
and is reaped in8.742320375s; complete wire/archive original/selected manifest,
config/all layer SHA/eight DiffIDs/Close/final TTL finish in11.529709875s.
ACTUAL-REVIEW-v1 preserves the independent result. The first failed export's
incomplete bytes and unknown daemon terminal state remain historical facts;
this success does not repair them or prove a performance cause.

One newly approved pure-offline30/PLAN120 identity now independently passes
`PASS_OFFLINE_EFFECTIVE_PYTHON_CANDIDATE_ONLY` in
`slice6-cached-python-runtime-offline-staging-20261118-v1/`.
Its338965B RESULT SHA256
`749331ddd29a826603e98c0af0afe1528decaa25db04fb5798bf4ee42e34d5ea`
binds eight layers/34119 entries/33524 effective nodes and1398 selected files
(43268702B), including1477 stdlib entries, Python3.11, loader, ssl/_ssl and
candidate CA222073B/e9c7b63… . Naturalexit0 and final output complete in6.755172292s.
The once-only offline authorization is consumed. This elapsed value neither
repairs the old10s failures nor proves a performance cause or original10s
qualification. PAX refusal and two10s timeout identities remain sealed;
buffer modeling showed no benefit, and the system-libarchive prototype was
not adopted after synthetic Unicode-path normalization mismatch. No actual
archive read or candidate execution used that prototype.

The accepted offline result uses correct whiteout/opaque/replacement, hardlink
creation-time snapshots, component-wise symlink traversal and observed PAX
path/linkpath semantics; all original caps remain. Package declarations are
not publisher proof. DT_NEEDED is not loader selection or dependency closure;
libz/libexpat target bytes are not among the selected library candidates.
Actual Python/default CA, publisher, runtime/sys and C2 supply admission remain
open. No container or additional Docker operation occurred in this checkpoint.
Original actual sys10/88/90 stays unchanged; Phase6 remains5/15/step2OPEN.

Next material-startup design is HELD in
`slice6-cached-python-runtime-startup-20261118-v1/DESIGN-v1.md`.
Version-matched Moby0367cbeb49b9d98cb0b4f51e95f7b54b4803e76c was observed
through the browser: create merges image Env; nonempty Entrypoint avoids the
image command branch; daemon adds PATH/HOSTNAME, then bare Env keys remove
matching defaults. These are browser-observed source semantics, not a retained
source original or actual environment proof. The next implementation must bind
fixed cached image/platform, untouched wholemap, actual Python/ssl/defaultCA,
precise create/start/wait/logs/inspect and owned deletion/absence within original
budgets before any new daemon write. A complete offline tree is not a new
universal prerequisite for every material observation; no C2/fullControlO/
solePID1 prerequisite is added. Startup design is not executable approval.

## Historical continuation checkpoint — 2026-11-16

The complete Product Phase6 goal is active in continuation main chat
`01a1e209-7b0a-76e0-8bc8-f5d726cdb05e`. It owns project and task-private
recovery writes. Actual checkout: `/Users/echo/Projects/shell-echo/sandbox-runtime-phase6`,
branch `codex/product-v1-phase-6-hardening`; the old `/sandbox-runtime` main
checkout is not the implementation workspace. Both former main chats
`01a1ce85-224d-75f0-96ba-87e7300389fd` and
`01a1d2fc-231c-75a1-b16a-53b9771ff810` stopped work and are archived.
The latter failed during conversation continuation; its pending source edits
were recovered without replaying failed material identities.

Product Phase6 remains **5/15**; Slice6 step 2 remains open. Timers are off.
The fixed-d858 inherited-base correspondence component is now mandatory in the
existing held Control source-candidate reader. Its six canonical input paths
include independent `base_manifest` and `base_config` originals; no caller pin
override exists. Base and candidate checks use the same owned snapshot and
Profile expectations. Original reopening, Close, owned-cleanup or final context
failure revokes the whole result. The three independently rebuilt executables
remain compared with the selected OCI. The24-field result is held evidence
only: ordinary Manifest, ImageSupply and Store admission remain closed.

Independent production implementation review and a separate test-only fixture
cache review pass. The synthetic fixture cache retains only completed canonical
bytes and returns independent decoded objects; original production validation
calls and positive/refusal assertions remain. Uncached full-structure/bytes/
digest and nested mutation-isolation checks pass under race. Final full
race/shuffle/count1 with `-p=6` passes in **365.359077s** (230 tested packages,
37 without tests); final full vet passes in **1.890209s**. Both naturally exit0,
reap owned children, preserve bounded complete streams and unchanged named
sources/HEAD/full status. Full root uses the normal clean environment; explicit
source-core coverage comes from the unchanged rolecandidate package's complete
**148.175s** pass with the producer-bound synthetic template in root-race-v1.
The real fixed-d858 end-to-end positive remains unverified.

Earlier compile failure, focused90s timeout, root-race-v1 environment-injection
failure and root-race-v2 600s timeout remain sealed. The first root completed
with a config refusal of the global synthetic selector. The second retained
111 package results through `internal/phase6rolecandidate`. The first
unprinted result was `internal/phase6security` in Go's ordered output.
The build, test and cleanup states at timeout remain unknown. The new
test-only fixture change supplied the final full run's validation basis.
Private evidence and Git disposition are in
`slice6-control-base-integration-20261116-v1/`. Earlier independent component
records remain under `slice6-control-c2-reentry-20261113-v1/` and
`slice6-c2-validation-resume-20261116-v1/`.
[Ordered output analysis](STATUS.md#november-16-c2-race-timeout-ordered-output)

Do not add more correspondence wrappers. Real C2 still requires trusted base
publisher/signature/source evidence, an admitted complete verifier with fresh
complete vulnerability coverage, and a clean source-bound OCI with all three
effective executable comparisons. The user confirms official installation of
`/Applications/Docker.app` and approves its existing local nonproduction managed daemon, selected through
`desktop-linux` and `/Users/echo/.docker/run/docker.sock`, for this task's
finite sys route. `DOCKER-OPERATOR-APPROVAL-v1.json` preserves that decision;
do not ask again within that scope.

The zero-HTTP actual independently passes publisher-peer identity only in
`slice6-docker-peer-identity-20261116-v1/`: kernel PID/start/path and the fixed
Apple Developer ID/Docker Inc dynamic requirement match, with zero application
bytes sent. Owner1.351946s/leaf1.225635s naturally exit0; complete raw,
original reopening, postchecks and physical Close pass. This is the trusted
Desktop forwarder, not VM guest dockerd authentication.

The following finite daemon association independently passes in
`slice6-docker-daemon-association-20261116-v3/`. One retained noninherited socket
sends only GET `/version` and `/info`; two complete200 JSON responses consume
11295 wire bytes and match Linux/arm64, Docker Desktop, Engine29.9.2/API1.56.
Owner1.502597s/worker1.466473s/leaf1.355662s naturally exit0, with complete raw,
independent wire reparse, final peer-process/original/endpoint checks and
producer-FD→Close→leaf/parent readback identity preserved. A real owned
socketpair EOF experiment supports comparing dev/ino/socket type/uid/gid rather
than transient socket permission bits; v3 retains full before/after native9.
Nine component methods and two parent methods/11 refusal subcases pass. V1's
post-EOF LOCAL_PEERPID ENOTCONN and v2's fullmode comparison failure stay sealed;
v2 did not publish actual socket pre/post values, so its specific changed
field remains unknown. Offline replay and v3 do not repair either failure.

This accepts only local read-only association under the approved host/admin/
Desktop-forwarder trust premise. The daemon ID is observed once for future
drift binding, not authentication or a before/after claim. No container,
image pull/build or sys execution occurred. Next prepare one finite Docker sys
candidate with complete fixed Linux image/Python/defaultCA inputs and its
actual effective policy/entry/denial/cleanup evidence, preserving original
actual5, audit/canary/nonreaping and10/88/90 limits. Real Control O/P2, C2 supply
admission, joint M migration and the original16 final gate remain separate.
Do not resume SDK/XNU, generic material-observer or publisher-wrapper loops.

Git synchronization is restored: source3d5129c was normally pushed and
host-key/client-key-authenticated read back through the fixed443 endpoint,
with local tracking CAS only after exact remote equality. Evidence:
`slice6-git-fixed-endpoint-push-20261116-v1/`. This checkpoint's documentation
commit/push/readback disposition is indexed in
`slice6-docker-identity-checkpoint-20261116-v1/FINAL-CHECKPOINT-v1.json`.
The earlier port22/DNS timeout identities remain sealed; they are not current
sync blockers and their root cause is not inferred. No Go/Contract/runtime
source changes in this documentation checkpoint; reuse the accepted full
race/vet evidence above. Phase6 remains5/15, Slice6step2OPEN, timersOFF.

## Historical continuation checkpoints

Latest continuation result (2026-11-13):

Independent scope review returns the implementation queue to C2. Exact running
XNU/`~25` source mapping is optional cause-attribution material, not a common
sys/C2 prerequisite. The Darwin retained-group route remains HELD with all
original cleanup gates and sealed identities; no new source/signal/Native
attempt is selected. Static tracing confirms that `ImageSupply.VerifySources`
reopens ordinary candidate originals, while the held Control reader deliberately
cannot supply an ordinary Manifest or Store permit. ADR0055's actual base and
config/rootfs input obligation has a concrete remaining code relationship:
the fixed base's independent descriptor/DiffID chain is not yet connected to
the new Control candidate's selected layers. A narrowly scoped, nonadmitting
correspondence component is recommended for this unchanged-layer build route;
it must not become a universal image format rule or a pin override for tests.
Existing raw base objects need no new purported-original base archive.
Publisher/source/signature, trusted-verifier, fresh complete vulnerability,
current-model and real-command holds remain separate. New private evidence:
`slice6-control-c2-reentry-20261113-v1/SOURCE-CHAIN-v1.md`; component design
and fixture/integration boundary are under separate independent review.
No Go/runtime behavior or real material observation changed in this decision.
Phase6 remains5/15/step2OPEN,wholegoalactive,timersOFF. The XNU collection
"next" below is historical and is superseded by this finite C2 task.

Fixed XNU candidate actual observer passes only
`PASS_CLOSED_FIXED_CANDIDATE_404_OBSERVATION_ONLY`. Private
`slice6-darwin-xnu-source-reference-20261113-v1/` retains exactexit0/fullwall
4.479546958s,stdout323B/stderr0B; RESULT2073B1d8f05521537c44fb39db80eb79a0aa4caccc718925853f8d1ee387d5a619ad5
and matchingREADBACK. FixedURI returns404/header833B/bodyread0B/EOFfalse/no
REFERENCE.c; non200 rawheaders notsaved, no independent rawheaderreparse.
One publicDNS/raw/TLS socket/canary/FD/close/fullinput/runtime/CA/kernel/env/Git
post pass in originalshared10. Identity consumed+sealed, no retry/follow/auto
fallback. This proves only closed candidate-status observation, not tag/repo
absence/source/Appleauthority/immutablecommit/~25mapping/EPERMcause/sysroute.
Next specify minimum official version-to-source-commit mapping material in a
new explicit bounded plan; independently review code/models/freshfullinput/TTL
and actual result before any new collection. No source candidate swap or
same-shaped signals without new evidence. Two known emptyowned models-tmp dirs
removed after terminalprocesses/reviewers; evidence kept,sharedcaches untouched.
Allgates/timersOFF/Phase6 5/15/step2OPEN,wholegoalactive. Git disposition:
`slice6-xnu-candidate-404-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

New fixed XNU reference component independently passes only
`PASS_STATIC_XNU_SOURCE_REFERENCE_COMPONENT_AND_HELD_ONLY`. Private
`slice6-darwin-xnu-source-reference-20261113-v1/` latestHELD
b09b2bce5f6874e295cb96eb84063f087609167d710de01d9fdb214ca465d398 binds11sources/
31bootstrap/5tools/27anchors/54nlinks,false/nullTTL. Original rawGitHub transport
unchanged; fixed200MIME/canonicalpositiveCL<=1MiB/header64KiB/bodychunks64KiB/
exactEOF1byte/non200body0 and physicalclose/raw-first/fullpost gates explicit.
Current hostdefaultCA322786B/123anchors/originalemptycapath/kernel/defaultpaths/
unsafeSSLenv and complete1196runtime bound, not route/actual5 qualification.
Five affected models pass0.323479s; prior9unaffected reused. Superseded premature
EOFfalse and blanket no-signal claims fixed; oldsources/14models/HELD kept.
No actualGET/source/ATTEMPT, no fallback/permissioncause/sysadmission. Next stage
normalpush/readback then fresh committedHEAD/fullinputs/census/exactcommand/
<=300sTTL independentreview; samecell record+once directexec; actual separately
reviewed. Alloriginalgates/timersOFF/Phase6 5/15/step2OPEN. Git disposition:
`slice6-xnu-source-preparation-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

New read-only Darwin research design independently passes only
`PASS_HELD_DARWIN_SIGNAL_SOURCE_RESEARCH_DESIGN_ONLY`. Private
`slice6-darwin-retained-signal-contract-20261113-v1/` binds design5492737b...
and planning-context5f6f474e...;executionfalse/nullTTL. Current host reports
kernel27.2.0/XNU13432.41.4~25 separately product27.2.1/build26B131; not frozen
runtime qualification or retrospective v3context proof. One explicitlyunconfirmed
fixed AppleOSS kern_sig.c tagcandidate is reasonable; existence/immutablecommit/
publisher/~25mapping/Python-libc-syscall/MACpermissions remainUNKNOWN. No fetch
or new signal allowed by this design. Next reuse existing bounded family,
freeze exactMIME/charset/CL/EOF/refusals and currenthost/defaultCA inputs;
independent code/models/freshinput+TTL/oneactual review. No tag/source fallback,
EPERM/reap waiver or oldbinary/Native diagnosis replay. Allgates/timersOFF,
Phase6 5/15/step2OPEN. Git disposition:
`slice6-darwin-research-design-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

Signal v3 actual identity **FAILED AND SEALED**, independent
`FAIL_SEALED_RETAINED_SIGNAL_DIAGNOSTIC / PARTIAL_LIVE_AND_ERRNO_EVIDENCE_ACCEPTED`.
Private `slice6-sys-signal-semantics-20261113-v3/` retains exactexit1/2.899735125s,
9508B dd3c80c33f6e1ce24b53d593b84694b106b589f065ee05f5a3f5b457669ecf17
failure evidence; no RESULT/READBACK. Live56665 actualSIGKILL success/exit-9/
reaped/READY128B/full886rowPS/originalclosure is localcontrol evidence only.
Retained56672 EXIT1/WNOWAIT/full886rowPS UID/EUID501/stateZ; two calls reach
original Registration/nativeOS path, both PermissionError(errno1), no worker
receipt/closure/reap. Bothcase Popen/killpg/native exactrefs restore, no measure
fault/overflow; fullinput/runtimeposttrue. Independent actual review accepts
wrapper repairround1/2; overall control stillfails on separate OSrefusal.
Later875rowPS0.086592417s absence is not retainedclosure. No zombiecausality/
generalEPERMexception/oldnumericerrno/oldpublisherrootcause is proved.
Next only read-only currentmacOS implementation/executioncontext permission
contract research; no same-shaped retries/EPERMwaiver/oldbinaryread/hash/Native
replay for diagnosis. Then independently design a supported original-contract
path with new evidence. Allgates,timersOFF,Phase6 5/15/step2OPEN,goalactive.
Prior stage edf176f normalpush5.707978583s/readback5.776626542s precisely match
local/upstream/live, including previouslyunpublishedc20932d. Current Git disposition:
`slice6-sys-signal-v3-failure-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

New v3 measurement-restoration repair independently passes only
`PASS_STATIC_MEASUREMENT_RESTORATION_REPAIR_ROUND1_AND_HELD_ONLY`.
Private `slice6-sys-signal-semantics-20261113-v3/` HELD
 aa4d63d65c440eb6a232b752edfa8da539ff6c1439618d9c70a47837538adea6
binds23sources/18bootstrap/28anchors/53nlinks,executionfalse/nullTTL. Measurement
wraps instance killpg via its original bound method, keeps native targets
immutable, and requires exact Popen/killpg/native reference restoration for
success. Four real Registration+capture+run_case combination methods pass
natural0/reaped/noflags0.577535583s: sequential groups, both permission failures
without reap, poisoned restoration refusal and oldv2 regression reproduction.
OS/nonreaping wait modeled, not real signal or original guard timing proof.
All original runtime/guard/capture/worker sources unchanged; prior26model reuse
only unaffected functions. Repair round1/2 completed; oldv1/v2 sealed. No new
retainederrno/PermissionError cause/sys admission. Prior c20932d push timedout
10.007110833s; independent7.600262291s readback still edbd3b6, recorded in prior
failure checkpoint. Next this stage normalpush/readback in newidentity, then
fresh committedHEAD/fullinputs/census/exactcommand/<=300sTTL independent review;
samecell recordreview+directexec once, actual independently reviewed. Allgates,
timersOFF,Phase6 5/15/step2OPEN,wholegoalactive. Stage Git disposition:
`slice6-sys-signal-v3-repair-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

Signal v2 actual identity **FAILED AND SEALED**, independently
`FAIL_SEALED_TWO_CASE_DIAGNOSTIC / PARTIAL_LIVE_EVIDENCE_ACCEPTED`.
Private `slice6-sys-signal-semantics-20261113-v2/` retains exit1/3.731019875s,
9336B failure evidence fd4c09348bfa738c9f07e85a9b79eaf6c9bf351fcd816f57c4ea80fbd78af7b7;
no RESULT/READBACK. Fixed live sameUIDgroup22180 nativeSIGKILL succeeds,
workerexit-9/reaped/READY128B,full877rowPS and originalformalclosure pass only
that live control. Retained22182 EXIT1/WNOWAIT/878rowPS stateZ are observed,
but two ValueErrors/errnoNone never reach OSkillpg: controller replaced immutable
audit.native_killpg, so original __exit__ restored global os.killpg to live
Measurement; secondcase chains into its old-group guard. Fullruntime/inputpost
true does not prove mutable-global restoration. No retained errno/oldPermission
cause or sys admission. Later newPS918rows/0.118246709s confirms later absence
only, not retained closure. Next newroot fix delegates original bound audit.killpg
and wraps instance killpg, leaves native immutable, asserts exact Popen/killpg
restoration; combine real Registration/capture/run_case sequential and failure
models. Prior26models omitted that chain; reuse only unaffected coverage.
This issue:0 repair rounds completed,next submission1/2. All code/model/HELD,
fresh fullinput/command/TTL and actual result independently reviewed; no replay.
Phase6 5/15/step2OPEN,timersOFF. Git disposition:
`slice6-sys-signal-v2-failure-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

New v2 ROOT/identity adaptation independently passes only
`PASS_STATIC_SIGNAL_SEMANTICS_NEW_ROOT_AND_HELD_ONLY`. Private
`slice6-sys-signal-semantics-20261113-v2/` keeps unchanged controller bytes;
control changes only fixedROOT. New identity/HOME/TMPDIR/response/case output
are v2; shared original worker has no ROOT/output-file logic. Complete15sources/
10bootstrap(including3 prior proofrecords)/26anchors/37nlinks bind HELD
8a4bce5b87ad3987eda7446eb3dca9f842c4056d2409e7bfdf31fa4fa25c2553,
executionfalse/nullTTL. The26model/unchanged-function evidence is reused,
not rerun; ROOT/identity was independently reviewed. No actual control or new
permission evidence. Oldv1 expiry identity remains sealed, not refreshed.
Next rebind current committedHEAD/fullinputs/census/exact direct command/
<=300sTTL for independent execution review; within one functions.exec cell
record that review then call exact direct exec, preserving entryTTL and all
original gates. Actual result separately reviewed. Phase6 5/15/step2OPEN,
timersOFF. Git disposition:
`slice6-sys-signal-v2-root-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

Signal-control v1 actual identity **FAILED AND SEALED AT EXPIRED PREFLIGHT**:
independent `FAIL_SEALED_PREFLIGHT_EXPIRED / FAILURE_ONLY_EVIDENCE_ACCEPTED`.
Private `slice6-sys-signal-semantics-20261113-v1/` retains chunk4c50b9/exit1,
stdout0B/stderr79B genericValueError. stdout creation4.427237133s and ATTEMPT
write4.473675767s after originalexpiry, with empty live/retained outer and no
worker/PS registration/receipt/FAILURE-EVIDENCE/RESULT/READBACK. Source order and
timing confirm rejection before case/Popen/testkillpg/Native/fullruntime prepost;
generic marker alone does not locate a specific throw. Local SIGALRM handler/
shared10 timer WAS installed before load; recurring timers stayOFF. No new
permission/root-cause evidence. Do not refresh oldTTL or retry this identity.
Next new root/identity, reuse unchanged component/26models and independently
review ROOT/current fullinputs/census/exact command/<=300sTTL. On approval,
record review then directly exec exact command in one functions.exec cell,
without model-turn delay; original entry TTL check remains. No qualification.
Phase6 5/15/step2OPEN. Git disposition:
`slice6-sys-signal-expiry-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

Finite signal-control preparation independently passes only
`PASS_STATIC_SIGNAL_SEMANTICS_COMPONENT_AND_HELD_ONLY`. Private
`slice6-sys-signal-semantics-20261113-v1/` keeps reviewed-v1 source copies,
v1review/20models and final26models0.063344042s/natural0/reaped/noflags.
Trusted controller directly holds unchanged Registration/capture/nonreaping/
cleanup. It first tests fixed nonspawning READY live-child SIGKILL via controlled
timeout, then only if that control passes tests retained exit1 leader. Both
share10; fullPS2each/88/90/input/output gates stay. Bounded native return/type/
integererrno, exact credential/WNOWAIT fields and complete richPS bind evidence;
all PID/PGID rows project in order to original closure. Collector formatter/
errno faults cannot skip native cleanup or replace its exception. PS raw bytes
match exact received/stored counters. Permission failure never permits reap,
closure or qualification; live failure stops retained and preserves failure-only
evidence. HELD6c959148f208ba1de7edbda6f51284ccca20986efe9cba0b9d419b3427ecf044
binds12sources/7bootstrap/25anchors/31nlinks,executionfalse/nullTTL. No actual
worker/signal/Native/backend/daemon/network ran. Next fresh committedHEAD/full
input/census/exact direct command/<=300sTTL independent execution review, then
one new identity and independent actual review; rebind dated repository pins.
All old failures sealed,Phase6 5/15/step2OPEN,timersOFF. Git disposition:
`slice6-sys-signal-semantics-preparation-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

The new once-only non-Native exit1 diagnostic **FAILED AND SEALED**;
independent `FAIL_SEALED_NON_NATIVE_EXIT1_DIAGNOSTIC /
FAILURE_ONLY_EVIDENCE_ACCEPTED`. Private
`slice6-sys-capture-exit1-diagnostic-20261113-v1/` retains exact toolexit1/
0.285990959s and181bounded events/nooverflow/nofault. Fixedchild1600(parent1595)
outputs39B; WNOWAIT observes exit1, then original capture-finally nativekillpg
throws PermissionError and escapes without receipt. Fallback group cleanup also
fails, with bound failure-only events retained. Receipt publication not attempted;
no WORKER-TOOL/PS-TOOL/RESULT/READBACK or original same-run closure. Errno and
context-exit finalcleanup remain UNKNOWN. Do not equate PermissionError/EPERM
with no group or waive kill-before-reap. Later new postfailurePS0.016413584s/
882rows confirms1595/1600/PGID1600 absent only then; no closure repair. Same
mechanism for the old static failure is an inference, not same-run proof;
old Native arrival stays UNKNOWN. Next prepare exactly two new no-Native
live-positive/nonzero-retained signal controls, with integererrno and same-run
UID/EUID/PGID/SID/fixedPS state. Independently review code/models/fresh plan and
actual result; no original capture/lifecycle modification or Native replay.
All gates/timersOFF/Phase6 5/15/step2OPEN stay. Latest Git disposition:
`slice6-sys-capture-diagnostic-failure-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

New non-Native exit1 supervision diagnostic preparation independently passes
only `PASS_STATIC_NON_NATIVE_EXIT1_DIAGNOSTIC_COMPONENT_AND_HELD_ONLY`.
Private `slice6-sys-capture-exit1-diagnostic-20261113-v1/` retains the original
12-model/v1 review and source copies; final16 models pass0.124847s/natural0/
reaped/noflags. Direct trusted probe reuses original capture/Registration/
nonreaping/cleanup, adds exact-source/function bounded1024 in-memory trace,
and separates capture escape, cleanup exception and first receipt publication.
Bound failure-only events survive cleanup refusal; context cleanup still runs.
Absent/partial/complete-but-failed/verified receipt artifacts have distinct
status and bounded private byte pins; failures are never published receipts.
HELD plan30646a32c6f98413011aca6ae75c7e07c4c6e54cd7613f5401b356acec439590
binds11sources/7bootstrap/19anchors/27nlinks,executionfalse/nullTTL. No actual
exit1/Native/backend/snapshot/daemon/network operation ran. Actual lifecycle,
trace overhead and fullshared10 remain UNKNOWN; no old failure repair or
publisher/sys admission. Next rebind current committedHEAD/docs/refs/full inputs,
root census/exact direct tool command/<=300sTTL for independent execution-plan
review, then one new identity and independent actual review. All original gates,
timersOFF,Phase6 5/15/step2OPEN remain. Stage Git disposition is private
`slice6-sys-capture-diagnostic-preparation-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

The admitted once-only host static observation now **FAILED AND SEALED**:
`FAIL_SEALED_STATIC_OBSERVATION / CAPTURE_RECEIPT_INCOMPLETE`, independently
reviewed in private `slice6-sys-docker-publisher-controller-20261113-v1/`
ACTUAL-REVIEW/SEALED-OUTCOME/REPORT-v2. Exact original tool exit1/2.892187084s;
worker/controller stdout0B,stderr61B each genericValueError. Registered worker
PID=PGID=SID6905,parent6902. Fixed221228320B/0400/nlink1 snapshot is retained;
no diagnostic binary/hash/Native replay. No WORKER-TOOL/PS-TOOL/OBSERVATION/
RESULT/READBACK. Native arrival, copy full-readback/correspondence, fullpost and
original same-run formal closure remain UNKNOWN; no publisher observation or
sys qualification is accepted. New read-only postfailurePS natural0/reaped/
noflags0.04383025s/949rows confirms6902/6905/PGID6905 absent at that later
observation only; it does not repair same-run closure. No original signal sent.
Next prepare a new non-Native exit1 diagnostic for original Registration/
capture/nonreaping/group-kill/native-reap/stream-close/receipt-publication,
with bounded phase/status/sanitized frame evidence and independent code/model/
fresh-plan review before execution. Do not retry real signatures to diagnose
the lost receipt; generic markers cannot distinguish capture-finally escape
from publication-before-create refusal. All gates/timersOFF stay,Phase6 5/15,
Slice6step2OPEN. faac945 normalSSHpush4.763450084s succeeded; its independent
exact readback timed out10.003321292s,liveUNKNOWN,identity remains sealed.
Latest failure-stage Git disposition:
`slice6-sys-docker-static-failure-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

Direct trusted controller/Native-worker composition independently passes only
`PASS_STATIC_DIRECT_CONTROLLER_AND_MODELED_COMPOSITION_ONLY`. Private
`slice6-sys-docker-publisher-controller-20261113-v1/` binds14sources,
7bootstrap/21anchors/31nlinks and complete1196runtime descriptor. Final34
small-IO/pure models pass0.352661333s/natural0/reaped/noflags, including actual
Registration/worker.observe/controller.drive source with modeled dependencies.
Controller directly holds the worker session/nonreaping leader; no third
hard-kill layer or PID/PGID-file takeover is required. Shared10/worker<=88/full
PS2/natural complete response<=10<=90 stay; independent watchdog/absolute
abnormal termination is not claimed. HELD plan202ba466856d83fff0f4f9266b7461ad7ca2fb743ad6c6c603d2fcc1698f0ed7
has executionfalse/nullTTL. No backend-content/snapshot/Native/actual entry or
daemon/container/network operation. Next independently review fresh committed
HEAD/full inputs/census/<=300sTTL and exact direct tool/noclobber response plan,
then one actual identity and independent result review. Tool naturalexit0/full
elapsed<=10/complete<=64KiB stdout/empty stderr/unique bound RESULT and READBACK
are required; pre-response elapsed is insufficient. All original sys gates
and timersOFF remain. Phase6 stays5/15/step2OPEN. Git disposition:
`slice6-sys-docker-controller-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.
Prior snapshot-stage6b917bc normalSSHpush4.486947458s/exactreadback4.772855292s
verified local/upstream/live equality and clean worktree; retain failed history.

Fixed private-snapshot code/HELD preparation independently passes only
`PASS_STATIC_COMPONENT_AND_HELD_SNAPSHOT_PREPARATION_ONLY`. Private
`slice6-sys-docker-publisher-observation-20261113-v1/` binds12sources,
7bootstrap,20anchors,29nlinks and the complete1196runtime descriptor. Final19
small-IO/pure models pass0.19460475s/natural0/reaped/noflags. Review closed two
real defects: failed group kill now retains the unreaped leader while handling
other known children; every fullcheck rereads exact guard bytes/native pin.
Capture count/cap types and fullPS2 are strict. Old review/models and exact
reviewed source versions remain. No backend-content read, snapshot, Native,
daemon/container/network operation or actual attempt occurred. HELD plan SHA
`bc1b7c83aaf6c3091af65ec7afc7297c71ebf78f0fa0e0908004d155d62c96f4`
has executionfalse/nullTTL. Owner/main and registration/capture composition,
actual Native and whole221MB/shared10 remain unqualified. Next implement final
external supervision whose cleanup owner directly owns the worker or retains
the common group leader; PID/PGID registration files alone do not permit safe
takeover of an independent session. Then combine-model and independently review
final controller/code, fresh committedHEAD/full inputs/root census/TTL before
one actual identity, followed by independent result review. Rebind this held
plan's doc/ref pins after checkpoint; they do not establish later freshness.
All original gates and host/sys separation remain. Phase6 stays5/15/step2OPEN.
Git disposition: private
`slice6-sys-docker-snapshot-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.
The preceding component `85ab98f482cb52870f85acf10ff7688ef983269c` was normally
SSH-pushed9.809255875s and exactly read back3.863127208s with local/upstream/live
equality and a clean worktree; earlier failed readbacks remain sealed.

Fixed host offline publisher API preparation now independently passes
`PASS_STATIC_COMPONENT_AND_PURE_POLICY_MODELS_ONLY`. Private
`slice6-sys-docker-publisher-20261113-v1/` fixes3sources and7pure models,
natural0/reaped/noflags0.178092125s. The proposed system Security requirement
checks Apple Developer ID chain/category and exact certificate organization
Docker Inc; it does not trust CLI/bundle publisher strings or assume a TeamID.
Public SDK declarations support typed CF/Security ABI and flags17, with full
executable/resources enabled and AllowNetworkAccess absent. No Native/Security
call,221228320B backend-content read, signature test,process/endpoint discovery,
daemon/container/network operation occurred. The user-owned0755 backend is
not root-protected; static validity needs a reviewed concurrency/input premise
and does not bind live code/endpoint/daemon/policy. Component entry stays HELD,
executionfalse/nullTTL; original sys exact5/audit/deny/canary/nonreaping and all
limits remain. Independent clarification permits a separate trusted host
read-only provenance operation without first qualifying Linux/actual5; its
result cannot open any sys role or transfer a CF exception. Next review its
complete input/concurrency/once-only/capture/time/cleanup plan before a check.
The prior scope checkpoint `f7ad9084c281cd1f9fb32c0be4fb02f8e85dec01` verified
normalSSHpush6.433856292s/exactreadback5.394620208s/local-upstream-live equality,
clean; its sibling private `slice6-sys-docker-scope-checkpoint-20261113-v1/`
retains those receipts without repairing the earlier failed identity.

Independent scope review separates the fixed sys Docker Python startup route
from the old optional Linux/native/P2 verifier route. Using Docker does not
itself add sole-PID1 or all-management-entry continuous non-injection proof.
The trusted daemon/operator/host-admin TCB remains; the sys route still needs
its own independently bound execution endpoint and actual applicable policy,
fixed Linux image/Python/defaultCA inputs and complete reviewed execution plan.
Real Control O retains its selected deployment/access/denial/cleanup gates.
No existing trust-v4 public origin, context/socket metadata or pure v5 result
supplies those facts. Bounded non-executable design and independent scope
evidence: `slice6-sys-docker-trust-scope-20261113-v1/`. Actual route stays HELD;
next decide the finite local deployment/authority evidence chain, or name its
external missing input without repeating metadata probes. No candidate,
daemon/container/network operation is authorized by this preparation.
Latest delivered component HEAD/upstream `7472e4b3398876477cda7fe1357ac3dc17f258af`
has normal push exit0/4.608181166s, but exact live readback timed out10.003346667s;
live remote remains UNKNOWN. Keep that failed identity sealed.

Source-pinned materialization integration is now independently accepted only as
`PASS_PURE_PINNED_PLATFORM_PRODUCER_CONSUMER_INTEGRATION_ONLY`. Private
`slice6-control-sys-zip-fetch-20261113-v5/` binds29sources/CODE17/generator23.
Generator uses fixed modules and the full original loader, pure payload,
original exclusive private publisher/two-readback, wrapper full reload/platform
match and CA adapter. Four parent roles reread complete private envelope pins,
exact manifest/declaration and same-run identity/plan/start/binding lineage;
final MATERIALIZATION-RESULT and READBACK retain that descriptor. Only generator
adds the one named root write; RECORD_NAMES, actor, exact5env, EOF077, original
nonreapingwait and10/88/90/PS2/64KiB/1MiB/SDK-only5MiB gates remain unchanged.
Final49 pure models pass one batch0.538166416s/natural0/reaped/noflags; IO/SSL/
processes remain modeled. Existing13 component results cover unchanged functions
only. No native publication/SSL/current-input/Linux/NETTEST/GET qualification.
PLAN-v1 SHA `0ffaf8f39147746c4726f3db013113948fada10cf2ff1402e2619c502d4770c1`
is explicitly HELD/execfalse/nullTTL; dated non-source/bootstrap/CA/ref pins do
not establish freshness. No actual entry/probe/daemon/container/network ran.
Next actual-route prerequisites are independent Docker endpoint/daemon/operator
trust and effective-policy/entry/bypass/same-interval denial evidence, plus
complete fixed Linux image/Python/defaultCA materials. Only then bind the real
host/guest input topology and complete current executable plan for independent
review. Mac explicit binding is not Linux adaptation; no fake native-ID/path
mapping or fabricated CA summary. Phase6 **5/15**,Slice6step2OPEN. Git delivery:
`slice6-platform-integration-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.
The prior7f96ae5 component checkpoint verified normalSSHpush4.412923s and exact
remote readback3.718705s with local/upstream/live equality, preserving all prior
failed transport records. Full Phase6 goal is active on this sole continuation.

The bounded route review now recommends preparing **fixed Docker Linux Python**,
HELD. New local context/socket and Desktop4.96.3 declarations do not establish
independent endpoint/daemon authority, effective policy or same-interval denial;
known missing admin/registry files do not prove absence of policy. Existing
Coding material has no qualified Python closure. Go1.26.8 build/SDK evidence
cannot replace real Python audit/deny/canary, so a Go leaf is not the minimal
replacement. No daemon connection, container, network or candidate was run.
Route evidence: `slice6-startup-route-choice-20261113-v1/`.

Necessary code preparation now passes independent
`PASS_PURE_PLATFORM_BINDING_AND_CA_ADAPTER_ONLY` in private
`slice6-control-sys-zip-fetch-platform-binding-20261113-v2/`. Explicit platform,
host/guest role, runtime root and original/current descriptor bindings compose
the unchanged complete historical loader (2627+80/source2190/SDK11481/runtime1196).
The CA adapter checks actual process selectors before IO, exact Mac defaults,
old128/current123 complete summaries and cert-file bracketing. Unknown Linux
materials/self-approval fail closed; no host/guest native-ID substitution or
Linux CA values are invented. Final13 pure models pass4.112539s/natural0/reaped/
no flags; physical IO/SSL are modeled, prior transport security evidence reused.
The v1 10.016404208s model timeout stays sealed; v2 reuses immutable large
fixtures once and uses copy-on-write/early refusal without changing limits or
splitting the suite. This component does not supply Linux adaptation/runtime
qualification. Next wire source-pinned materialization callers and real producer/
readback; then obtain independent Docker authority/effective-policy/time evidence
and fixed image/LinuxPython/defaultCA closures before any actual route plan.
All actual5/wait/time/input/trust/audit/materialization/NETTEST/GET gates remain.
Phase6 **5/15**, Slice6step2OPEN. Git checkpoint:
`slice6-platform-component-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.
Prior mixed-stage b1767a4 normalSSHpush succeeded5.695344s; its independent live
readback timed out10.002535s, so that checkpoint did not verify exact liveHEAD.

The fixed mixed startup candidate has now completed a scoped observation and
is **SEALED_STOP / actual5 HELD**. Private
`slice6-mixed313-supervisor312-leaf-keyshape-20261113-v1/` retains independent
design, final code/26-model/full-input/time review, once-only raw execution and
independent actual review. Fixed3.13 capture/owner retained original nonreaping
wait and all supervision;3.12 ran one leaf only.20direct pins and both complete
1196+958 runtime closures passed same-run pre/post:2154files/123205555B/15links,
within original caps. Rawtool natural0/3.668379333s, separately measured internal
response3.70477825s, owner3.56752975s and leaf0.175421625s are each under10; no
clock equality is claimed. Leaf observes fixed5 plus `__CF_USER_TEXT_ENCODING`;
no role or route gains actual5. Canary/denied0, complete streams, producer/two
readbacks, natural reaps/no flags and same-run child6400/owner6379PID-PGID
absence pass;nativekill fault paths remain untested. CFcauseUNKNOWN remains
acceptable unknown. This identity, prior all-role3.12 refusal and3.13 UTF8branch
stay sealed;no repeat/versiongrid/waitdowngrade/CFprojection or oldexception
transfer. Materializationv4 remains37puremodel/componentonly and HELD; no CA,
lifecycle,currentinput,NETTEST or GET qualification follows. Next evaluate a
concrete distinct startup route and its complete current tool/source/runtime
inputs before any execution;all original gates remain. Phase6 **5/15**,
Slice6step2OPEN, wholeSlice6–15 goal continues. Stage Git disposition:
`slice6-mixed-startup-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

Prior checkpoint: fixed existingmise3.12.16 startup
candidate is FAILED_PRESPAWN_NONREAPING_PREREQUISITE / SEALED_STOP. Private
`slice6-mise312-startup-keyshape-20261113-v1/` holds16pin/full958file candidate
input plan,18puremodels onold3.13,independent fullcode/input/time review and
once-only rawtool exit1/.35782175s. Frozenreceipt rejects requirednonreaping
API combination before nativePopen;whichmembermissingUNKNOWN. Noownerobject,
registration orattempt exists;twoempty streams/exitnull/reapedfalse are not a
reapleak. Zeroenvironmentobservations,noactual5/6/owneraudit/958same-runprepost/
nativecleanup qualification. Independentactualreview acceptssealedrefusalonly.
The prior3.13 UTF8branch remainsSEALED_STOP after2actualsixkeyobservations;
CFcauseUNKNOWN andprovingCFinternals isnotanextraSlice6goal. Materializationv4
has37passingpuremodels/scopedcomponentreview only;HELD/execfalse/nullTTL,not
actual5/native/currentinput/CA/NETTEST/GET. Prior2cb876d checkpoint verifiednormal
SSHpush+exactreadback,clean;source/reportin
`slice6-control-sys-zip-fetch-20261113-v4/`. Source/cleanup/Docker route evidence
andstatic3.12screen remain in their indexedprivateroots. Old1196record untouched.
No currentqualified startup route: next requires concrete nonreapingcapability/
startup evidence and new independent design/code/fullinput/time review. Do not
rerunthisidentity,automaticallytraverseversions,downgradewaitprotection,accept
sixkeys,delete/projectCF ortransfer/expand oldexceptions. Originalgatesstand.
ProductPhase6 isunfinished **5/15**,Slice6step2OPEN;wholeSlice6–15goal retained.
CurrentGitdelivery:
`slice6-mise312-refusal-checkpoint-20261113-v1/FINAL-CHECKPOINT-v1.json`.

Current S-route preparation has advanced as follows:

- Independent route review allows preparation for the distinct first
  `proxy.golang.org/golang.org/x/sys/@v/v0.35.0.zip` object. It does not reopen
  failed E2 sys.mod, crypto proxy ZIP or crypto mirror ZIP identities. Crypto
  remains HELD; sys size, headers and latency remain unknown. New20 exact
  retained-material paths are absent; old32 observations remain valid. Cleanup
  records do not prove loss of these versions; no global scan was made.
- Necessary current-input checks find fixed device16777233→16777234 changes
  across BASE2627/direct2707/SOURCE2190/SDK11481/RUNTIME1196, plus13 named direct
  differences:2progress documents,7OS tools,3equal-content manuals and
  `/private/etc/ssl/cert.pem`.185 unique ancestors need no nondevice exception.
  Default CA is now123 anchors, versus historical128; neither the cause of the
  host changes nor tool publisher authenticity/volume continuity is proved.
- `slice6-control-crypto-sys-route-reassessment-20261112-v1/` contains the exact
  inventory, difference records and `CURRENT-INPUT-DESIGN-REVIEW-v1.json`.
  Independent `PASS_DESIGN_ONLY` permits explicit new current-host/default-CA
  binding within the original TCB. Preserve fixed original/new SHA and exact
  schema relations, historical provenance/parent pins/authentication references,
  full closure,13-item override set, current CA tuple/cert.pem, closed environment
  and every original gate. Do not delete old expand/CA assertions, generically
  replace integers, restore custom old CA or infer new qualification.
- New preparation root `slice6-control-sys-zip-fetch-20261112-v1/` retains the
  fixed sys target source and pure relation helper. Its11 methods pass in
  capture4.527441542s/natural0/reaped/no flags; independent
  `PREPARATION-PURE-HELPER-REVIEW-v1.json` accepts only the helper. The earlier
  v2 model capture timed out at10.008349083s and remains sealed; the9-method v1
  did not cover strict float/bool equality. Do not relabel either as the final
  strict-type result. Earlier positive original-record RAM evidence predates
  the strict fix and is not current-byte qualification.
- Explicit pure BASE/additions/execution-policy materialization is drafted;
  7 new models pass in2.327913125s/natural0/reaped/no flags; independent
  `PREPARATION-EXECUTION-VIEW-REVIEW-v1.json` accepts only this pure view. This does not qualify a manifest, loader, generator, CA lifecycle,
  all current bytes, NETTEST or GET. `SOURCE-PREPARATION-v1.json` describes the
  original12 copied files only; `SOURCE-PREPARATION-v2.json` fixes all16 current
  private regular/nlink1/0600 sources and records compile-only preparation.
- The new fixed SHA/schema loader and CA adapter now have independent component
  acceptance in `PREPARATION-BINDING-LOADER-REVIEW-v1.json`. Its v4 capture uses
  all five fixed BASE/direct/SOURCE/SDK/RUNTIME original bytes:10methods pass
  in0.836874959s/natural0/reaped/no flags. Physical view IO remains simulated;
  actual current files/SSL/native/lifecycle/NETTEST/GET are not qualified.
  Independent review found that v1 checked a caller environment dict while SSL
  reads the process environment; corrected code directly reads `os.environ`
  before path/file/context work and forbids a caller replacement argument.
  Exact old sources and the defect are preserved in `loader-pre-review-v1/`
  and `PREPARATION-BINDING-LOADER-DEFECT-v1.json`. V2 wrapper failed before any
  capture/child on dict-repr ordering;v3 positional-module harness failed with
  4tests/5errors. V4 binds modules by explicit name;v2/v3 are not passing tests.
- `SOURCE-PREPARATION-v3.json` fixes20 draft sources (code14/network5/generator1)
  with compile-only evidence. A materialization generator draft has4 source
  admission models passing in0.044951709s/natural0/reaped/no flags; its actual
  entry has not executed and no MATERIALIZATION-PLAN or manifest/views exist.
  `PREPARATION-MATERIALIZATION-CODE-REVIEW-v1.json` accepts only the source
  admission models and holds generator execution: add its own before-bootstrap
  network/process deny audit/canary and an external atomic pre-spawn attempt
  latch covering early failure. Complete actual closed environment/bootstrap
  TCB,ancestor/link/census and producer/cleanup/terminal bindings under outer10
  are also required in its plan. Do not run the draft. Source snapshots are dated
  evidence, not permission to execute or a promise later drafts are identical.

The later v2 generator-protection preparation is **HELD**, not a materialization
pass. Private `slice6-control-sys-zip-fetch-20261112-v2/` fixes26 private sources
(20 payload roles plus6 execution TCB) and8 transitive bootstrap sources in
SOURCE-PREPARATION-v1 as a compile-only snapshot; the new guard has only the
scoped component evidence below, and real generator/supervisor entries remain
unexecuted. The frozen MATERIALIZATION-PLAN-v1 SHA is
`bce332049e17f8210686a2a68ebb0c682e24a916b5c5f1d94e577bcc62be8624`;
it explicitly forbids execution. The previous v1 root remains unchanged.

- New16 lifecycle models naturally pass in0.252378875s with zero failures,
  errors/skips;their process/alarm fault handles are modeled,not real lifecycle
  coverage. First real generator:socket probe naturally exits1 in0.225721083s
  at the exact actual-five-key environment check inside install(),before
  sys.addaudithook/canary/socket invocation. Zero actual deny probes pass;
  remaining17 were not run. `LIFECYCLE-TEST-REFUSAL-v1.json` and raw streams
  preserve this failed identity;do not retry it.
- A new `environment-diagnostic-v1` naturally0/reaped/no-flags in0.4970765s
  records key names only:fixed5 plus `__CF_USER_TEXT_ENCODING` already exist
  at minimal Python entry and all later import observations. Injection cause
  is UNKNOWN. Do not ignore/delete this key or transfer the scope-fixed older
  CF experiments to claim actual5. It is a current execution prerequisite gap.
- The first plan-preparation command wrongly assumed linked-worktree commondir
  and failed before any plan/source snapshot publication. Its refusal is
  preserved;the distinct second preparation binds the actual .git directory.
  This is not a materialization attempt.
- Full code/held-plan review records additional necessary corrections:reserve
  the true external capture/identity before launcher source/environment refusal;
  enforce explicit execution/TTL/currentness gates;close outer failure ownership
  if runner dies while observer is in another session. The recommended next
  structure keeps all descendants in one external-owned group and proves every
  registered PID/PGID absent from outside after natural reap. Timers alone do
  not replace this ownership. No materialization entry,outer/attempt/current
  views,manifest or RESULT was produced;no NETTEST/GET qualification follows.

The v2 code/plan and actual-refusal review disposition is retained in
`LIFECYCLE-CODE-REVIEW-v1.json`, `MATERIALIZATION-REVIEW-v1.json`, `REPORT-v1.md`
and the private `slice6-sys-generator-protection-checkpoint-20261112-v1/`
checkpoint. Reuse accepted pure/loader components and these scoped model
results;do not replay failed probes or the held draft. Next resolve the actual
five-key prerequisite,complete external early-attempt and single-group failure
ownership plus TTL,then freeze corrected sources/full inputs under a NEW root
and pass independent code/input/time review before once-only materialization
and independent actual review.

The follow-on v3 component checkpoint (2026-11-13) is independently accepted as
`PASS_PURE_PERMIT_AND_LIFECYCLE_ADAPTER_MODELS_ONLY`. Private
`slice6-control-sys-zip-fetch-20261112-v3/` retains final SOURCE-PREPARATION-v2
and HELD PLAN-v2 SHA
`cc86a7ab804ad6cdbb70b12513142e659733c71b8c18b079fe0489198ba64d6d`.
Explicit permit/disposition/identity/review/HEAD and maximum300s freshness are
now checked before bootstrap/business outputs;external reservation precedes
launcher guard/env. Only launcher-to-runner starts a session;all descendants
inherit it,and the outside finalPS targets4PID plusPGID absence. Complete raw
capture before launcher imports still needs its actual execution plan.
Independent review found the first wait wrapper could miss native reap when
capture killed the group before the firstwait;exactpre-review sources/defect
and26method capture0.176186416s remain. The fix records only permitted group
SIGKILL as cleanup and then uses nativewait;othergroup/signal0 do not authorize
it. Corrected4PID negativecases and final28methods pass0.227533041s/natural0/
reaped/noflags. Lifecycle process/wait/signal operations remain modeled.
LIFECYCLE-CODE-REVIEW-v1 accepts only this component;MATERIALIZATION-REVIEW-v1
remainsHELD. No actual denyprobe/materialization/CA/NETTEST/GET ran. Actual5env
remains a prerequisite gap;noCF filtering or oldexception transfer is allowed.
The then-recommended finite branch selected a separate2case isolated
Python UTF8startup keyshape diagnostic,newroot/newidentity,keys-only/noenvmutation,
eachcase once/shared10/64KiB/stdinDEVNULL/ownedgroup+schema+naturalreap. It is
only candidate evidence;both6key meansseal/stop branch,not further guessing.
Fullinput/time/outercapture/nativewait and execution review still precede any
once-only materialization.

The subsequently reviewed readonly UTF8 diagnostic also failed and is sealed:
`slice6-python-utf8-env-shape-20261113-v1/`. FinalPLAN-v3 SHA
`6163d5154a8f9ec5a31f60e85457d121fd90d267b473519825726712cf55b7bc`
passed code/input/time review after correcting main-entryclock and realprivate
home/tmp prepost bindings. It fixes3private600/actor/nlink1sources+9TCB inputs,
2argv and an explicit5requested childenv;noCFprojection/mutation/exception.
The once-only actualtool exits1 in1.667822292s;owner naturally1/reaped/noflags
in1.379506208s. Only utf8-0 empty stdout/stderr exist;nochildregistration/tool/
RESULT andcase2notstarted. Firstdenialevent andchildstart areUNKNOWN. Zero
acceptedUTF8/keyobservations;do not report both6keys or successful5keys.
ACTUAL-REVIEW-v1 independently accepts only the sealedfailure. Laterchecks
findownerPID/PGID19829absent;they cannot replace same-runfinalcleanup.
The exact originaltool/ownerstreams,failedpreparations/rejectedPLAN-v2 and
oldsource snapshots remain. No retry ofthisidentity,defaultprobe orfetch.

New staticcounterevidence:PythonstdinDEVNULL opens /dev/null O_RDWR before
Popenaudit,which thisowner andv3generalguard closedwrite rules reject. That is
a confirmed staticconflict,not a reconstructed actualtrace. The pinned
sessionFalse/defaultumask branch may also call forbiddenos.posix_spawn;
actualfirstcause remainsUNKNOWN. Next newroot should first retain a finite
firstdeniallabel(noargs/envvalues),then independently review exactDEVNULL
chardevice/rdev/native/flags/usecount/FDlifecycle or a fixedpreopenedreadonly
stdinFD. If choosing nativeumask077 to avoidspawn,explicitly freeze thatPopen
field and bottompath;keep genericwrite/directspawn refusal. Also close owner
nonzero-group failurecleanup before reap and same-runoutside verification.
Code/models/fullinput/time review still precedes anynewidentityexecution;
actual5env/native/fullruntime/CA/materialization/NETTEST/GET remainHELD.
REPORT-v1 and private`slice6-sys-env-diagnostic-checkpoint-20261113-v1/`retain
thisstage disposition and Gitdelivery. REPORT-v1 and private
`slice6-sys-generator-adapter-checkpoint-20261113-v1/` retain delivery disposition. The
component checkpoint is committed locally as
`fd8ff688a66f4106f8ae1b3af4d90d91280786d2`; its normalSSH push timed out at
10.003761500s and the separate readonly remote readback timed out at
10.002232791s. Both were reaped/actively terminated and remain sealed;
live remote HEAD is UNKNOWN. Do not claim this commit pushed or repeat either
failed transport identity. The preceding435c5ad checkpoint had a verified push
and exact live readback.

Integrate
the component loader and CA checks into owner/worker/leaf, retaining original
records and qualifications separately. Validate the final strict
relation against the full fixed originals, then qualify complete current input,
code, identity and time before a new NETTEST. Independently accept its actual
result before a separate new-root/new-identity sys GET plan. No failed identity
or old NETTEST is inherited; successful raw acquisition still precedes separate
HashZip/top-level go.mod/full-source/graph/supply acceptance. All other Slice6–15
and original16 gates remain open.

The latest v8 source-profile observation passes within candidate-only scope:

- v9 input rebind remains accepted candidate data only: private root
  `/Users/echo/Projects/shell-echo/sandbox-runtime-recovery-20261008/slice6-github-input-rebind-20261112-v9/`.
- Physical-source-profile v3 failed in a pre-native metadata guard; v4 was
  rejected without execution. Both remain sealed.
- v5 was independently rejected before execution (0 actual attempts): first
  full-check module availability, incomplete HEAD/local-config metadata
  bracketing, and unreleased outer RAM references. Its REVIEW/REPORT remain in
  `slice6-github-https-auth-physical-source-profile-20261112-v5/`.
- v6 corrected those issues. Its independent plan review and independent15
  RAM models passed, but its single actual attempt failed before run/model-result
  artifacts. Worker returned ValueError; owner recorded a secondary KeyError.
  Both naturally exited1/reaped/no timeout/truncation/active signal in
  .513087/.559438 seconds. Private root
  `/Users/echo/Projects/shell-echo/sandbox-runtime-recovery-20261008/slice6-github-https-auth-physical-source-profile-20261112-v6/`
  contains PLAN/REVIEW/TOOL/REFUSAL/ACTUAL-REVIEW/REPORT and raw output. No
  run-v1, UNIT-RESULT, RESULT or READBACK exists. Never rerun this identity.
- Independent failure review matched1731 direct and1196 runtime pins,489
  directory native5 and other current native bindings. The first currently
  reproducible refusal is the unchanged `/Applications` native8 gate: its
  mtime/ctime drifted. The actual throw line and mutation cause remain UNKNOWN
  because the run recorded no stack. The locked pre-run ordering supports
  pre-model/native refusal; it is not independent OS tracing.

- v7 added finite phase diagnostics, primary-failure readback and worker capture
  `min(88, 90-elapsed)` with receipt limit<=88. Its one attempt correctly refused
  a new source file pinned0644 at the original0600 gate. This was a preparation
  defect missed by review, not later drift. Preserve v7 unchanged; never rerun.
- v8 copied the same21 code bytes into regular/nlink1/0600/actor-owned files and
  added a generator admission guard before bootstrap or external work. One
  valid and eight negative preparation cases pass; existing16 RAM models remain
  valid. Independent full-input/time review binds1750 direct,489 directory,
  1196 runtime,21 code and9+1 tool entries. Its PLAN SHA is
  `183d0f81f4619b3b369e843223464aeaedd20ad8fced248879b08b6329b58c73`.
- The one v8 actual attempt and independent result review pass. UNIT16/0/0/0,
  original6 source+3 context rounds plus separate tenth currentness,13 records
  (vendor2/local11), producer/readback and same-run process/group cleanup pass.
  Outer capture1.613655417s, worker capture1.569262417s/limit88, shared
  observation0.172105625s/10 and PS0.006248833s/2; no timeout/truncation/active
  signal. Accepted result is only `FIXED_PHYSICAL_PROFILE_SEMANTIC_CANDIDATE`.
  Raw scope stays unknown and legacy `RAW_UNKNOWN_SCOPE` refusal remains.
  Private v8 PLAN/CODE-REVIEW/REVIEW/UNIT/RESULT/READBACK/ACTUAL-REVIEW/REPORT and
  original streams are retained in
  `/Users/echo/Projects/shell-echo/sandbox-runtime-recovery-20261008/slice6-github-https-auth-physical-source-profile-20261112-v8/`.

Continue O/C/S prerequisite closure through the routing table. SSH normal
push/readback is restored; further HTTPS credential diagnostics are not a
prerequisite for stage delivery. S still lacks crypto0.41/sys0.35 material;
the E2 batch, E4 proxy ZIP and different official-mirror source ZIP identities
have all failed and are sealed. The independently selected sys first-object
route above is preparation-only; do not follow the old crypto E4 "next" or retry
it. No GET, authentication, credentials, helper, Keychain, network, IPC,
effective-profile or production qualification follows from v8. Retain inner88
and owner90; natural completion does not test timeout faults or prove exact OS
termination timing. Any new actual work still needs its own complete input/time
and applicable independent review.

Preserve original9 rounds plus separate tenth currentness round, shared/parent
10s, PS2s, worker88/owner90,64KiB streams/1MiB JSON and every source, native,
audit, EOF, producer/readback, cleanup and terminal-state gate. Preserve raw
scope unknown and legacy parser refusal. Failed identities and all old evidence
remain retained; no replay or prefix promotion. The real source/capture contract
and accepted preceding evidence remain in
`slice6-github-https-auth-config-context-observe-20261107-v3/`.

The user delegates routine choices, requests continued work through all Phase6,
and authorizes coherent stage commits and normal pushes. Use mise/Docker;
keep timers off. No force-push or merge. Requested independent reviewers use
explicit default/gpt-6-astra/high; independent backend runtime metadata was
unavailable. Follow [Slice6 closure routing](plan/product-v1-phase-6-delivery-and-handoff.md#slice6-closure-routing-2026-10-30)
for O/C/S/current model, startup/security and original16/final-inventory order;
this diagnostic is not a formal Slice advancement.

This is the short current handoff index. It does not override the Provider or
Product Contracts, architecture, accepted ADRs, or named release gates.
The former index is retained byte-for-byte in
[the historical context](PROJECT_CONTEXT.history-20261030.md). Its dated
observations and "next" statements are history, not current execution authority.

## Start here

1. Read this file and AGENTS.md, then [README](../README.md),
   [architecture](architecture.md) and [development standards](development.md).
2. Use the [Slice6 closure routing](plan/product-v1-phase-6-delivery-and-handoff.md#slice6-closure-routing-2026-10-30)
   for the current blockers, required inputs and execution order.
3. Read the [Phase6 plan](plan/product-v1-phase-6-production-hardening.md),
   applicable ADRs [0051](adr/0051-product-phase-6-production-hardening-order.md),
   [0052](adr/0052-phase-6-executor-role-boundary.md),
   [0054](adr/0054-phase-6-scoped-secret-and-envelope-key-boundary.md) and
   [0055](adr/0055-phase-6-workload-tls-network-and-least-privilege-boundary.md).
4. Follow only the affected entries in the
   [startup audit](audits/product-phase-6-slice-6-startup.md) and
   [original scenario queue](audits/product-phase-6-slice-6-scenario-gap.md).
   The [status ledger](STATUS.md) and historical context retain earlier results.

## Verified product scope

| Track | Accepted scope |
| --- | --- |
| Main delivery / independent external caller | 24/24 and 13/13, respectively, for their recorded revisions and topology |
| Product Phase1 / Phase2 | Architecture and Contract definition / fixed Provider lifecycle scope complete |
| Product Phase3 | 13/13; bounded standalone separate-process topology |
| Product Phase4 Browser | 13/13; bounded same-repository separate-process topology |
| Product Phase5 Desktop | 15/15; five-role, fourteen-scenario bounded topology |
| Product Phase6 | **5/15**; Slice6 remains open, not production acceptance |

Slice6 has exactly four formal steps:

| Step | State |
| --- | --- |
| 1. Bounded Guest recovery | Accepted only within its historical exact E/R/F/run scope; not replayed or inherited |
| 2. Remaining startup audit and real security boundaries | **In progress; current continuation** |
| 3. Complete live inventory and original16 scenarios | Incomplete; one new run with original bindings, raw observations, exact cleanup and independent acceptance required |
| 4. Post-acceptance documentation/commit/push handoff | Not started; ordinary source checkpoints do not close this step |

The full final-topology gate has not passed. No percentage or ETA follows
from component counts. Old78 deployments and provisional82 static principals
are not the current final live inventory.

## Current work and blocked inputs

The implementation mainline is authenticated current inputs -> complete
source-bound Profile and real Control/Scanner -> three isolated Provider and
TLS/CRL command paths -> remaining startup/security cases -> original16 gate.
The closure-routing table owns the exact next actions and affected scope.

- Git transport: normal SSH push and exact remote readback are restored. The
  latest completed checkpoint before the loader component matches
  local/upstream/live remote at48f9843; private
  `slice6-sys-input-design-checkpoint-20261112-v1/` retains
  push5.491166000s/readback4.235081375s evidence. The next checkpoint disposition must
  be read from Git and its private record. S8 remains sealed, never replayed;
  no credential change or further HTTPS qualification is required for this SSH
  route. The following HTTPS notes are historical scoped component evidence,
  not a current push blocker. See the
  [transport recovery checkpoint](plan/product-v1-phase-6-delivery-and-handoff.md#git-transport-recovery-2026-11-05).
  New pureHTTPScredentialpolicy component independently passes25fake-only
  methods and3synthetic before-native audit denials,2receipts/4rawstreams,
  full10pins/1196runtime prepost,worker.690014/88,owner.732644/90.
  Fixedtarget/fourget/onefakecallable/storeerasezeroforward/strictfields and
  completeRAM singlepercent/form/Basic guards are tested. Oldv1 source0644
  preparationrefusal stayssealed;v2 copiesexact6codebytes0600. Private
  slice6-github-https-recovery-20261106-v2 retainsacceptedqualification.
  No realcredentials/helper/Keychain/Gitnetwork occurs;broker/streamingrawfirst/
  actualHTTPS/currentrepo/ancestor/nonforce/readback/CAS still need fullreview.
  Componenttests do notqualifytransport,OSsandbox,arbitraryencoding ormemoryzeroize.
  AnonymousHTTPSread controller now independently passes25coremethods,
  3syntheticauditdenials andrealDNSCLI mode-entryrefusal0API/output.567files/
  184anchors/6tools/1HTTPSsymlink/1196runtime fullprepost andlocalGitda0c194/
  trackingec/ahead23clean pass;worker1.027254/88,owner1.073693/90.
  21receipts/38published match:34rawfirststreams plus4originstdoutfiles
  validatedaspublicliteral inRAM beforepublishing;4emptyoriginstderrRAMonly.
  H1 staysheldUNEXECUTED;H2 adds explicitTLS1.2minimum andoverride refusals
  beforetests. Private slice6-github-https-read-20261106-v2 retainsqualification.
  RealREAD stillneedsnewroot/exact5codeSHA/currentinput/time independentreview;
  DNS+Git+REFpublication share10. Credentials/helpers/push/CAS remainunused,
  nativeFD/OSsandboxunproven;S8sealed/live remoteUNKNOWN.
  NewH3 actualanonymousREAD fails withclientTERMINAL_PROMPTS_DISABLED:
  Gitnatural128/.615226s/stdout0/stderr114B,onlyfinitemarker exposed.
  DNSsinglepublic20.205.243.166/canary/calls1/.062524s andparentbinding pass;
  20receipts/36physicalfiles(32rawfirst+4validatedorigins),34published pass,
  failedGit2streams retainedwithoutpromotion. Full572/185/6/1/runtime1196
  prepost andlocalGit2f6cf1e/ahead24clean pass;worker1.575020/88.
  Independentactualreview sealsv3,notretry. NoREF/READBACK/credentialget/push/CAS;
  HTTPstatus/actualTLS/FD/serverauthrequirement/accountpermission remainUNKNOWN.
  Next get-onlyauthREAD mustqualify nativeReplyadapter/broker/wrapper/streamguard
  andoneexistinghelperget;no credential/ACL/configchanges orimplicitstoreerase.
  New authenticated-route preparation independently passes the original8
  lifecycle regression with guard_factory=None only. Eightcases/19receipts/
  49rawstreams/83privatefiles/22taskPIDs match; eightpost-ps captures areempty.
  Full560files/171anchors/6tools/runtime1196 prepost;worker4.669269/88,
  outer4.707403/90 natural0/reaped/noflags. Private
  slice6-github-https-auth-groups-20261106-v1 retainsactualacceptance.
  Secretguard/RAMcollector/IPC/configprofile arestillunexecuted;realnativeget0.
  New purecomponentP1 runs130 methods:128pass/2fail,errors0/skips0/API0.
  Independent failure review seals a sharedmock fallbacktext oracle mismatch;
  oldP1 remainsFAILED/no retry. Full587/186/6/1/runtime1196 andlocalGit prepost
  pass;worker1.061314/88,capture1.086703 natural1/reaped/noflags.
  Private slice6-github-https-auth-unit-20261106-v1 retainsallfailureevidence.
  Next newroot mustfixonlyoracle/recheck5affectedmethods plusunreachedhook/entry;
  125unaffectedmethod facts maybereused,notwholebatchPASS. No actualhelper/IPC.
  NewP2 independently accepts5affectedmocktests+3synthetic auditdenials+
  actualDNSCLI entryrefusal0API/output;125unaffectedmethodfacts arereused,
  oldP1 staysFAILED. Full594/188/6/1/runtime1196/localGit8b55fa3clean prepost;
  worker1.089252/88,owner1.135256/90 natural0/reaped/noflags.21innerreceipts
  plusworker/38publishedfiles match;4origin originals remainRAM-only/nohash.
  Private slice6-github-https-auth-unit-20261106-v2 retainsacceptedcomponent.
  Realfakeprocess/guardIO/DarwinIPC/fakeGitprotocol stillneedactualqualification.
  New secretprocessS3 independently accepts14actual localfakecases(4natural/
  10expectedSIGKILL),28probePIDs/56boundedpscaptures/finalPIDabsence withnoouter
  cleanupsignal. Boundarycounts32768/65536/32769/65537 and4actual.18scollector
  deadlines match;314privatefiles/155pinreferences bindRESULT/readback. Full
  587/200/7/1/runtime1196 prepost,worker2.134485/88,owner2.185120/90 pass.
  Threepuretimer methods pass butdo notproveactual1.8/.15/88timeoutfaults.
  Private slice6-github-https-auth-secret-process-20261106-v3 retainsevidence;
  S1/S2stayUNEXECUTED_HELD. Next9guardIO/4DarwinIPC/fakeGitprotocol remainopen.
  NewguardIOG3 isFAILED/sealed atfirstsafe-natural: childlifetimefixture gap
  triggersProcessLookupError/-9 beforecapture(0received/stored);parentnatural1/
  reaped/noflags. PrecisePID4338/4339absence verified;noRESULT/fullpost,8cases
  notreached. Sixpuremethods passinternalgate butlackindependentunitartifact.
  Private slice6-github-https-auth-guard-io-20261106-v3 retainsfailure.
  Newrootmustholdchilduntilnativeidentitycheckrelease;productiongateunchanged.
  S3normal14remainvalid;SOURCE-TIMER-ERRATUM correctsdeadlinepropagationclaims,
  whosecapture-return check isnowcoveredonlybynewpuretests,notactual88faults.
  Native devicechange33to30 invalidatesoldinputidentities fornewruns;independent
  rebindN3 nowqualifies644direct/1196runtime bytes+othernativefields,219/108dirs,
  7tools and1+7links;shared~.665/10,worker~.677/88,capture.694696/90 pass.
  Newcandidatebindings only;no physicalvolume/cause/toolbinary/supply/transport
  claim. Private slice6-github-input-rebind-20261106-v3 retainsacceptedrecords.
  N1HELD/N2FAILED/G5preparationrefusal remain;N2extra-toolnlink sourceerror
  fixedonlyinnewN3,oldprefixunknown. NextnewGIOplanmustusequalifiednative30
  bindingsanditsownindependentreview;no actualhelper/network.
  NewG6 independentlyaccepts8pure(unitproducer/fullpost)+9actualguardIOcases:
  2naturalsuccess/7expectedSIGKILL,18PIDs/9postpsabsence;nativeidentity/release
  bindingsmatch. Safe2wholeproducer streamsandrefused7parentsafeprefixesmatch;
  capreceived65537/stored65536,dangerousEOFsuffixnotpersisted.109privatefiles/
  58pinreferences/full667/225/7/1/runtime1196 pass;worker1.738287/88,owner
  1.787310/90. Private slice6-github-https-auth-guard-io-20261106-v6 retains
  actualacceptance. Split2writesnot2reads/real88faultnotclaimed;IPC/nativeget/
  Gitprotocol/transport remainopen. Oldfailed/HELD/preparationrootsunchanged.
  NewIPC J1/J2 remainUNEXECUTED_HELD;J3actualfirstbroker-init fixedabort
  beforeanypublicmetadata/childregistration,evidenceempty. Parentnatural1/
  reaped/.539143s/noflags;other3casesnotreached. Exactcause/fullprocessabsence/
  endpointcleanup/fullpost UNKNOWN. Private slice6-github-https-auth-ipc-
  20261106-v3 retainssealedfailure. Newdiagnosticidentityneedsfinitephase/
  firsterror+createdbindingregistry,originalguards/10/88/90/64K;no blindretry
  orprefixscan guessedcleanup. No nativehelper/get/Git/Internet occurred.
  New initdiagnostic v1/v2/v3 stayUNEXECUTED_HELD. Independently accepted v4
  completes7puremethods and17wholeledgerrows,full763/254/7/1/runtime1196
  pre/unitpost/finalpost;worker.962905/88,owner1.002993/90. Initstillfails:
  currentworkerGID20 versus returnedtaskdirectoryGID0 is sufficient for the
  unchangedendpoint_directory guard beforeanysocket/bind/get/child. Leaf
  expected-9/.027904s/reaped;registeredPID7813 absent. This doesnotbackfillJ3.
  Oneexactcreatedemptydirectory wasindependently admittedforcleanup, freshly
  reboundnofollow/native8/parent/empty, thenremoved;originalUNKNOWN endpoint
  statusstays. Private slice6-github-https-auth-ipc-init-diagnostic-20261106-v4
  retainsresults/readback/review/cleanup. Nextestablishcorrecttaskdirectory
  groupandseparatecreationownershipfromendpointadmission innewcode/tests/
  identityunderindependentreview;GIDgateand10/88/90/64K unchanged. FourIPCcases,
  nativeGitfakeprotocol/credentialread/authtransport remainopen;pushheld.
  NewIPC v4/v5 stayUNEXECUTED_HELD. Newv6 independently accepts10pure
  directory/constructor/cleanup methods andtheirfull815/266/7/1/runtime1196
  pre/unitpost evidence, UNIT SHA88f17277c2d7ded2bafb115854b8bd64db13239a697abf9801f8f197d469a8c5.
  Actualfirstbroker-positive stillownedaborts(-9/.028098s/reaped);parentnatural1/
  .757425s/reaped/noflags,empty evidence,other3notreached/no finalfullpost.
  Initializationcauseandunregisteredendpoint UNKNOWN;fixedsource+emptyfiles
  supportno businesschild beforemetadata,notanactualauditcount/processcensus.
  Private slice6-github-https-auth-ipc-20261106-v6 retainssealedfailure.
  Subsequent initdiagnosticv5 independently accepts8pure/25wholeledgerrows,
  full837/270/7/1/runtime1196 pre/unitpost/finalpost;worker.932206/88,
  owner.973088/90. SamecreateddirectoryGID0→20 andsocketcreate/bind/chmod
  actuallysucceed. ItsLIVE directoryhasnlink3andonlyowned0600socket s/nlink1;
  unchangedendpoint_directory stillrequires2,whichissufficientforrefusal.
  Thisisfixedsceneevidence,notallplatformsemantics orO/J3causalbackfill.
  PID9724 absent;independentlyadmittedexactsocketthenemptydirectorycleanup
  verifies3→2/['s']→[]andbothabsent. Private
  slice6-github-https-auth-ipc-init-diagnostic-20261106-v5 retainsalloriginals.
  NextfixEMPTY2→LIVE3withuniqueowneds/socket1→EMPTY2statechecks acrossbroker,
  fixtureandchild,includingchmodfailurecleanup;independentreviewbeforenewrun.
  Init/IPC/authremainunaccepted;original10/88/90/64K unchanged.
  The state correction's v7 stays unexecuted after review found an import-order
  gap. New v8 passes five targeted pure methods and reuses eight unchanged O
  facts, with full876/278/7/1/runtime1196 precheck and unit-post. Its first
  broker case completes initialization, endpoint publication and child Popen;
  worker audit records creation1/bind1/child1/denied0/accept0. The child does
  not finish its own registration; requests/get/cache remain zero. The leaf
  fails naturally in .078656s; its endpoint cleanup completes. Separate precise
  observations confirm PID13963/13964 and both known endpoint paths absent.
  Child cause remains UNKNOWN; other three cases and final fullpost are not
  reached. Private slice6-github-https-auth-ipc-20261106-v8 retains the failure.
  Next review a new bounded child-startup diagnostic and finite collector
  metadata receipt before output assertions; secret streams remain RAM-only.
  The new 2026-11-07 child diagnostic v2 independently accepts six pure methods,
  full947/295/7/1/runtime1196 pre/unit-post/final-post and 15 complete ledger
  rows. Arguments, stdio, deadline, endpoint, own audit and imports succeed;
  ENVIRONMENT ends with WrapperRejected before registration or requests. Entry
  keys differ while entry base values match, but the exact parse argument's
  difference remains unknown. Collector exit1/reaped/stdout0/stderr25 metadata
  is preserved with no secret streams or hashes. PID86330/86331 and known
  endpoints are absent; worker1.088629s, owner readback1.126105s. Private
  slice6-github-https-auth-child-init-diagnostic-20261107-v2 retains evidence.
  The later env-shape diagnostic v2 independently accepts four affected pure
  methods plus three unchanged V facts and one bounded actual observation.
  Full990/303/7/1/runtime1196 pre/unit-post/final-post pass; 15 complete rows
  bind the exact same dict delivered to the original parser: expected12,
  actual13, missing0, extra1, types/base true, EXTRA_CF_OTHER. Its unique extra
  key is __CF_USER_TEXT_ENCODING, sufficient to reject the original first
  exact-key guard regardless of its value. Raw value, injector and platform
  generality remain unknown; no V/S/O/J3 cause is backfilled. PID88068/88069
  and known endpoints are absent; worker1.079765s, owner readback1.119306s.
  Private slice6-github-https-auth-child-env-shape-20261107-v2 retains originals;
  v1 remains unexecuted/held for its completion predicate. Child body/fourIPC/
  auth remain unqualified. A deterministic fixed-public-CF launch adaptation
  requires concrete approval of its raw-environment compatibility boundary.
  The fixed-CF candidate v2 now independently passes four offline pure methods:
  fixed public UID value, exact raw13 refusals, independent logical12 copy and
  unchanged original parser decimal/identity/deadline behavior. Full1043/311/
  7/1/runtime1196 pre/post pass; worker.756167s, owner readback.790833s, natural0/
  reaped/noflags. Private slice6-github-https-auth-fixed-cf-candidate-20261107-v2
  retains code and accepted UNIT. Candidate v1 stays unexecuted/held for a
  lexical warning. Future owner/controller reject before running without a
  distinct reviewed actual PLAN and exact bound approval. The new planned
  slice6-github-https-auth-fixed-cf-broker-20261107-v1 root is for one synthetic
  broker case only after specific approval: deliberately fixed public CF value
  0x{realUID uppercase unpadded hex}:0:0; exact raw13 validation, then new strict12
  logical copy. Missing/unknown/extra keys or value mismatches still reject;
  original raw env/parser remain unchanged. No adapted child, fourIPC, helper,
  auth or network qualification follows from the pure tests. Original10/88/90/
  64K/trust/input/cleanup gates remain. No further raw-value diagnostic is needed.
  The user explicitly approved that one fixed-CF experiment. Its new broker-v1
  identity is now independently SEALED_FIXED_CF_BROKER_REQUEST_FAILURE_NO_RETRY.
  Full1072/315/7/1/runtime1196 pre/unit-post/final-post pass; four pure facts
  reused, none rerun. Twenty-three complete rows support this child's fixed
  raw13 passage, original-parser logical EXACT12, and identity/registration/
  stdin EOF success. REQUESTS ends BrokerRejected before any child stdout.
  Server requests1/get1/cache1 does not prove child received a valid reply;
  exact client rejection remains unknown. Worker1.131371s, owner readback
  1.174480s; natural exit1/reaped/noflags, PID9763/9764 and known endpoints absent.
  Private slice6-github-https-auth-fixed-cf-broker-20261107-v1 retains the complete
  failure. Its once-only approval is consumed. Next review the request/response
  lifecycle from source while keeping peer/EOF checks; any further actual scope
  is separate. No old identity retry, CF platform-general claim or IPC/auth pass.
  A new peer-lifetime candidate v2 independently accepts six offline pure
  methods, full1132/323/7/1/runtime1196 pre/post, worker.836369s and owner
  readback.875772s. The model keeps every client peer/EOF/callback check and
  validates reply half-close, one retired connection, exact ENOTCONN release
  before next accept, failed stop/overlap/close and all new-operation deadline
  boundaries. Model20/4/16/cache1 and accepted FD peak1 pass; this is not native
  evidence, I's exact failure branch or host-kernel attestation. v1 remains
  unexecuted/held for deadline coverage. Private
  slice6-github-https-auth-peer-lifetime-candidate-20261107-v2 retains originals.
  Next prepare the complete original-four controller and the raw-peer branch's
  separately bounded fixed-CF raw6-to-logical5 compatibility, then review code,
  pure results, full inputs and a new actual plan. I's once-only approval does
  not cover that new scope; current4/transport/auth admission remains open.
  Current-four candidate v2 now independently accepts six offline policy tests:
  exact raw6-to-new-logical5 copy/refusals, closed typed15-field broker summary,
  complete ordered original4 names, typed raw3 scope/lineage, and marker case/
  PLAN labels with unchanged RESULT binding. v1 stays unexecuted/held for a
  label-binding omission, restored before execution. Full1192/331/7/1/runtime1196
  pre/post pass, worker.828485s/owner readback.867987s, natural0/reaped/noflags.
  Private slice6-github-https-auth-ipc-four-candidate-20261107-v2 retains evidence.
  New actual root slice6-github-https-auth-current-four-ipc-20261107-v1 now
  independently accepts PASS_CURRENT_FOUR_LOCAL_IPC_ONLY_ACTUAL after explicit
  new user approval. All original4 sequential cases complete; full1226/335/7/1/
  runtime1196 pre/unit-post/final-post pass, H4/J6/K6 reuse16 with tests_run0.
  Worker1.467653s/owner readback1.517371s, natural0/reaped/noflags. Broker24-row
  ledger ends FINISH SUCCESS/logical EXACT12;20/4/16/cache1, halfclose20/releases20,
  accepted current0/peak1/empty hold. Raw3 pass their named finite scopes; SID
  remains parameter-only. Eight registered PIDs and known endpoints are absent.
  Independent review checks77 files/70pin references/69 distinct bound files;
  source21 and producer native8/SHA/private/readback match. Original per-case10,
  rawchild1/master88/owner90/64K and all peer/EOF/audit/cleanup gates remain.
  No real helper/credentials/Git network/auth qualification or I cause follows.
  Next compose local Git credential fill/approve/reject with synthetic replies,
  closed helper environment, RAM-only streams and one shared10; independently
  review code/inputs/time before execution and actual evidence afterwards.
  New fake-git-20261107-v3 independently accepts eight pure boundary methods,
  full1303/343/7/1/runtime1196 pre/post, worker1.014061s/owner1.070747s,
  natural0/reaped/noflags. V2 remains unexecuted/held for low-FD pipe ownership
  and concordant invalid caller/terminal bindings; v3 tests both corrections.
  Closed constructed env/quoted argv, exact fivefield/helper input, DEV_NULL-to-
  FIFO bridge peak2/final0, failure/absolute deadline, pinned reader8192/8193,
  and typed terminal lineage pass models only. No actual pipe/entry/Git/CF or
  authentication follows. Actual entry still needs a separate producer-readback
  completion marker and the full worker/controller/owner/new-input plan review;
  a terminal record does not attest helper native exit0. Legacy L21 stay exact.
  Actual fake-git-20261107-v2 is independently sealed
  SEALED_FAKE_GIT_PARENT_VALIDATION_FAILURE_NO_RETRY. Seven new producer/prefix
  models pass;24 prior pure facts are reused, full1391/366/10/1/device1/runtime1196
  pre/unit-post/final-post pass. Leaf reports all20 operations/21 Git receipts/
  20 dual helper originals/42 PIDs in .960793s; public57889B includes stdout.
  Overall remains FAILED: parent wrongly requires helper nlink2/evidence22;
  actual known2-entry/23-entry directories are4/25 on this filesystem. Parent
  never reaches PS/CASE; its PS receipt also needs explicit publication after
  capture. Worker2.178546s/owner2.222797s, natural1/reaped/noflags. Later readonly
  observation sees42 PIDs/group/endpoints absent, not original case10 proof.
  Next new identity must model these real parent paths, keep closed inventories/
  metadata/deadlines, and qualify the corrected complete same-run gate. No retry
  or promotion of this failed identity; no real credentials/helper/network.
  New actual fake-git-20261107-v3 remains unexecuted/HELD for a PS absolute2s
  propagation gap and CASE32 repeated-receipt overflow. New actual-v4 independently
  accepts PASS_FAKE_GIT_LOCAL_COMPOSED_ONLY_ACTUAL:5 new actual parent-path models,
  31 prior pure facts reused, full1536/413/10/1/device1/runtime1196 pre/unit-post/
  final-post. Shared leaf.882705s/parent.919254s/PS wholephase.004137s, worker
  2.140950s/owner READBACK2.189637s pass; natural0/reaped/noflags. All20 operations,
  21 directGit receipts/20 dualhelper originals/43publicfiles57890B/CASE40227B
  bind. Broker20/4/16/cache1/half20/releases20/current0/peak1/empty; one actualPS
  is empty/natural1/reaped, all42 registeredPIDs/group/exactendpoints absent inside
  originalcase10. Fixed-device directory inventory/native readbacks and explicit
  PS receipt publication now close. PS capture/publication/readback/native checks
  share absolute2s; CASE retains alloriginals/pins without duplicating receipts,
  and owner reopens each. The32-row59772B versus79804B overflow model is synthetic,
  not32 actual captures. Private actual-v4 retains PLAN/UNIT/CASE/RESULT/READBACK/
  ACTUAL-REVIEW/REPORT; BFAILED/CHELD stay unchanged. No realcredentials/native
  helper/Keychain/network/authentication or helper naturalexit0 is qualified.
  Next qualify the complete real config source graph with dedicated bounded
  RAM-only byte comparisons/nohash, then new once-get authenticatedREAD; system
  root/startup config discovery remains unqualified. Phase6 stays5/15/step2OPEN;
  normal pushHELD/liveUNKNOWN, timersOFF. Only twoMDs change; Go checks reused.
  New config-source-candidate-v1 stays unexecuted/HELD for swallowing budget
  TimeoutError as OSError. Newv2 independently accepts8pure FakeFS input methods,
  full1578/421/10/1HTTPS+1sourcealias/device1/runtime1196 pre/post, worker1.017997s/
  capture1.036843s/owner READBACK1.057300s, natural0/reaped/noflags/stdout315/stderr0.
  Complete bounded nofollow/openat/native/EOF/RAM-byte-currentness and metadata
  path/inode overlap models pass; FD0/2/post-guard/failure and opaque/nohash
  projections pass. This qualifies a serialized-FD single-consumer primitive,
  with no real config body/query/helper/GET/network. Current source candidates
  include an Apple vendor file before/etc: retained publicGit bytes/offsets/SHA
  identify share/git-core/gitconfig with rawscope7->unknown; originalprofile
  keeps refusingunknown. Current vendor64B root0644 metadata is insufficient:
  parent/Applications0775 is rejected by the strictreader. Veryearly includes
  run before argv; trace2 defaults/callbacks and fixednativeoptions remain held.
  Isolated per-file parsing with NOSYSTEM1/GLOBAL=/dev/null is design-conditional,
  not execution admission. Source rawvalues/hashes remain unrecorded. Private
  config-source-candidate-v2 retains UNIT/RESULT/ACTUAL-REVIEW/REPORT; no old
  failedidentity or evidence is retried/rewritten. Next close fixedparent and
  startup/nativecallback gates before new real source observation. OnlytwoMDs
  change, Go evidence reused; Phase6 stays5/15/step2OPEN, pushHELD/liveUNKNOWN.
  New config-parent-candidate-v1 independently accepts9FakeFS methods (old8
  retested plus1fixedparent),0fail/error/skip,canarytrue/denied0. Theoptional
  vendor-only exactfile/Applications/native8/UID0-GID80-DIR0775 policy preserves
  defaultstrict, allworldwrite and otherparentgroupwrite refusals; immutable
  binding persists throughverify. Full1598/425/10/1HTTPS+1sourcealias/device1/
  runtime1196 pre/post/exactApplicationsmetadata pass; worker1.017008s/capture
  1.035306s/ownerREADBACK1.053932s, natural0/reaped/noflags/stdout313/stderr0.
  Independent12original readback matches UNIT1296B/RESULT285B andproducerchain.
  PLANoldscopeprose8 isretained; REVIEW/contract/driver/owner/actualnine govern.
  No realvendorbody/query/get/sourcegraph qualification or FSpermission/config/
  credential edit follows. Staticisolatedlist options/formatter andconditional
  TRACE2defaulttargets are nowclosed asdesign evidence; firstactualisolated
  source observation stillneedsnewcode/inputs/time andactualindependentreview.
  Originalunknownscope refusal and all10/88/90/64K gates stay. OnlytwoMDs change,
  Go evidence reused; Phase6 stays5/15/step2OPEN, pushHELD/liveUNKNOWN,timersOFF.
- New isolated config-source observation independently accepts six pure models
  and one five-slot RAM-only actual run. Vendor/local are present (2/11 records),
  system/XDG/global missing; six complete same-worker RAM/native/ancestor rounds
  and two natural0/reaped Git queries match. Source bodies/query values have no
  persisted raw bytes or content hashes. Vendor has one plain osxkeychain helper;
  local has no credential records. This is not an effective Profile.
  Full1624files/436anchors/10tools/1HTTPS+1sourcealias/device1/runtime1196
  pre/unitpost/finalpost, auditcanarytrue/denied0, exact producer/owner chain and
  three registeredPIDs/owned-group absence within originalcase10 pass.
  Shared.093081s/parent.117502s/PS.003684s/worker1.404492s/ownerREADBACK1.444509s
  retain original10/PS2/88/90/64K. Private config-isolated-observe-v1 retains
  accepted raw public receipts and independent27-original review. No actual
  lookup-context query/GET/Keychain/network occurs; unknown-scope refusal stays.
  Next qualify W setup and same-run full raw scope/origin correspondence before
  real authentication. OnlytwoMDs/Go evidence reused;5/15/step2OPEN/pushHELD.
- New context-diagnostic pure component independently accepts six unique
  methods/0fail/error/skip. Full ordered scope/origin/key-value correspondence,
  NULL/empty/duplicate distinctions and32768B/1024record boundaries pass.
  Original parser receives unchanged raw bytes and still rejects unknown scope;
  valid model profiles also keep nativeGETfalse. Fixedformat0/barefalse/no
  coreworktree/extensions and HEAD255 checks remain setupgraphfalse.
  Full1644/440/10/1HTTPS+1sourcealias/device1/runtime1196 pre/post,14-original
  readback and natural0/reaped/noflags pass;worker.970630s/ownerREADBACK1.008430s.
  Actualsetup/source-currentness/contextquery/GET/network remain unqualified.
  Private config-context-candidate-v1 holds accepted evidence. Next implement
  the separately reviewed W setup plus same-run raw-context diagnostic.
  OnlytwoMDs/Go evidence reused;5/15/step2OPEN/pushHELD/liveUNKNOWN/timersOFF.
- Real-context composition v2 stops at pure gate:6models/1failure/0error/skip;
  no leaf/actual source-body/Git/PS/GET/network is reached. The privacy oracle
  incorrectly forbids a substring in an allowed fixed numeric key; independent
  failure review seals v2 and corrects the prior static pass. No line trace is
  retained, so earlier normal assertions are not promoted. Owner's incomplete
  marker also triggers secondaryKeyError; noROOT/completeREADBACK is available.
  Full1681/453/10/1HTTPS+1sourcealias/device1/runtime1196 pre+unitpost only,
  worker1.027594s/capture1.047084s natural1/reaped/noflags are preserved.
  v1prepare andv2unit failures staysealed. Newroot must fix private-canary/
  correspondence-path assertions and closedmarker handling beforeindependentreview.
- Raw real-context diagnostic v3 independently passes7models/0fail/error/skip
  and one actual same-worker run. Five sources/HEAD/four setupdirs complete9
  rounds;3Git natural0/reaped/stderr0 and13ordered records match:vendor2unknown,
  local11local, other3missing. RawstaysRAM/nohash;oldprofile rejects unknown,
  nativeGETallowedfalse/authfalse. Full1717/465/10/1HTTPS+1sourcealias/device1/
  runtime1196 pre/unitpost/finalpost and34-original producer-owner readback pass.
  Shared.152785s/parent.178613s/PS.003389s/worker1.497505s/owner1.541550s satisfy
  original10/PS2/88/90/64K;4PIDs/group absentoriginalcase10. v1/v2 staysealed.
  Private config-context-observe-v3 retains actualevidence. Next explicitfixed
  physical-source profile must preserve rawunknown/oldrefusal and allothergates;
  firstpuresemantics/independentreview, thenfreshactualcurrentness/profile.
  Helpermaterial/executableparent/runtime/GET/auth/push remainunqualified.
- Fixed physical-source candidate v2 independently accepts8pure semantic/
  immutabletype methods/0fail/error/skip. Newexplicitmode keeps rawunknown/
  oldparser refusal, fixedvendor2/local11/currentnarrowcredentialshape, and
  separateopaquecandidate. Assignment/deletionrefuse; immutablebinding snapshot
  survives originalBoundSources fielddeletion. Presence tuple remains syntax,
  effectiveprofile/currentness/nativeGET/auth stayfalse. v1HELD isunexecuted.
  Full1763/477/10/1HTTPS+1sourcealias/device1/runtime1196 pre/post and15-original
  producer-owner readback pass;worker.973187s/owner1.015042s natural0/reaped/noflags.
  Private physical-source-profile-v2 retainsqualification. Nextnewactual thin
  wrapper mustbind realSnapshot/capture chains, preserve original9roundevidence,
  thenextra1fullround/10total underoriginal10;no cross-runGETpermission.
- Verifier source scope: R0 fixes the candidate `openpgp/v2` root; untagged
  packet imports require complete circl despite verification-only use.
  go-crypto1.5.2 retains its accepted finite SumDB/ZIP/mod/187-file scope.
  Approved fixed circl1.6.3 v7 retains parent HashZip/mod/744files/52034208B/
  168dirs correspondence in shared1.306659s/10; four named C/U exceptions stay
  scoped to circl, with other740 members still1MiB.
  New ristretto1.2.3 v5 independently passes parent ZIP/mod Hash1 and complete
  source correspondence: ZIP167051B,mod49B,31files/517677B/3dirs. Fresh copy,
  Go,Python,all tree readbacks and publication share0.038107s/10; worker5.775070/88,
  owner5.825269/90 and full2675direct/2190source/SDK11481/runtime1196 pre/post pass.
  Independent review reads all31 files with NOFOLLOW and recomputes both Hash1s.
  It matches the accepted circl go.sum commitments, not new child SumDB or
  publisher authentication. Generic9999999/1MiB/8MiB caps remain for ristretto;
  no circl exception transfer or dependency-code/nestedgunzip execution occurs.
  Private `slice6-control-ristretto-full-module-20261105-v5` holds REPORT,
  source/manifest,CORRESPONDENCE,ACTUAL-REVIEW,frontier and finalcheckpoint.
  v2Go7packages/new4/vet/build and v4Python39/fivehooks qualify exact helper
  bytes; v1missing-directory BUILD and v3null/empty VERIFY failures remain
  sealed, never replayed or prefix-promoted. Only parsed zero-require accepts
  Go null/[]; nonempty requires remain exact string lists. Its mod declares
  go1.13 and no requires; this does not establish final MVS or package closure.
  crypto0.41/sys0.35 remain missing at ten checked retained paths; neither
  selected version appears in the two checked cleanup records. Global absence
  or cleanup causation is not inferred. FailedE2 stays0of2/unadmitted, with no
  split/replay/prefix promotion or lower-version substitution. Review a genuinely
  new feasible material route, then final main/MVS/package/wrapper closure.
  Independent child SumDB/publisher/currentness/SDK/tool/build/supply/runtime
  admission remains open. After process/handle checks,4260owned unusedGo cache
  files/512dirs/333155674logicalB are cleaned,retaining anchors and all necessary
  success/failure evidence. Shared/global caches remain untouched. Phase65/15,
  Slice6step2OPEN/formalstep4notstarted.
  The user now requests continuation through the whole Product Phase6.
  A new source-authority review confirms E2's two.mod GETs were optional and
  E4 independently admits per-module full ZIP qualification; different fixed
  ZIP objects can proceed through new code/test/input/identity reviews under
  existing authorization,without turning first-GET feasibility into a circular
  prerequisite. E2 stays0of2 and its192B prefix remains inadmissible. Another32
  exact cache candidates are stat-only absent,not a globalabsence claim.
  Fixedcrypto0.41ZIP transport preparation retains63methods plus2new target
  refusals;65 and the new controller/hook/entry guard are not executed yet.
  No newGET/decode/HashZip occurs. Archive/member/total/time/trust gates remain;
  any further size exception still needs the prescribed concrete approval.
  Private `slice6-control-crypto-sys-material-route-20261106-v1` records original
  authority,localinventory/E2phase analysis and a separate HTTPS transport
  metadata candidate. Origin is alreadyHTTPS with osxkeychain helper present;
  credential availability/interaction/scope and connectivity are unknown.
  No credential read/write/network follows; prevent implicitstore/erase in any
  later reviewed helper design. TimersOFF,goalactive,Phase65/15 unchanged.
  NewcryptoZIP NETTEST now independently passes65methods plus realdenyhook
  and actual-leaf entry refusal,all applicationnetwork/socket/output0.
  All19receipts/38rawstreams/full2702direct/source2190/SDK11481/runtime1196
  pre/post pass;worker7.098454/88,owner7.149530/90. No GET/body/decode/HashZip
  or Go runs in that qualification. A separately reviewed newv2 NETFETCH now
  fails at the unchanged shared10 deadline10.000838s: inheritedgroup SIGKILL
  includes worker/leaf;TOOL worker-9/reaped14.297943s. Independent actualreview
  seals the identity,no retry/prefix promotion. Six phases reach header2.323586s;
  retained826B safeheader diagnoses200/CL2230312/applicationzip. No body file
  or terminalHTTP/LEAF/RESULT/READBACK exists;RAM bodycount,EOF,physicalclose
  and fullpost are UNKNOWN. Process-output0 is not body-read0. No ZIP is
  recovered. v1 tests remain accepted;E2stays0of2. Privatev2 retains all raw
  evidence,ACTUAL-REVIEW/REPORT/finalcheckpoint. E2/E4 deadline failures require
  concentrated material-route feasibility review before another attempt;
  finite progress instrumentation alone does not prove feasibility. All caps,
  trust/nativeFD/time gates and wholePhase6goal remain unchanged.
  Concentrated route review now permits preparation for a different fixedcommit
  GitHub mirror sourceZIP,codeload/crypto/ef5341b70697ceb55f904384bd982587224e8b0c.
  Its transport independently passes NETTEST65/hook/entryguard0network/output,
  19receipts/38raws/full2741direct/source2190/SDK11481/runtime1196 pre/post;
  worker15.663367/88,owner15.768781/90. No actualGET/decode/HashZip occurs.
  Private slice6-control-crypto-source-archive-20261106-v1 retains exactcode,
  PLAN/REVIEW/RESULT/TOOL/READBACK/independenttestreview/route/REPORT/checkpoint.
  A separately reviewed newidentity must use these exact12files for oneGET;
  actual200/CL/MIME/size/time remainUNKNOWN. Parenth1 applies only to a future
  separately reviewedcanonicalmoduleZIP,not rawsourcearchive. SDKCheckZip alone
  cannot replace strict limits/CRC/EOF/Close/exclusion/tree/readback gates.
  Newv2 sourcearchive GET now fails at the unchanged noCE/TE/Content-Range
  headerguard before applicationbodyloop.757B header is not retained,so exact
  rejectedfield/status/CL/MIME stayUNKNOWN;do not infer chunkedtransfer.
  Independentactualreview seals17receipts/34raws/FAILEDterminal/fullposttrue,
  worker21.161829/88,TOOLnatural1/reaped21.224288s;16Git prepostoutputs match
  ef5b3f3/trackingec/ahead21clean. TLS.641588/GET.642237/request.919237s;
  failurecleanup closedsummary is not fullEOF/FDclosed/transportterminal.
  No body/ZIPrecovery/HashZip/admission or retry follows;v2 retainscomplete
  failureevidence. Materialrequests held pending concrete reviewedfeasibleinput;
  separateHTTPSrecoverypreparation continues without credentials/helper access.
- Operator/Control: the specifically delegated local-gate procedure now supplies
  a dedicated Control trust-v4 public-key origin, independently reviewed through
  code, refusal tests and actual generation. It grants no daemon or runtime
  admission. C1 now has actual clean-source/public-pin/three-ELF correspondence;
  complete OCI and ordinary source admission remain open.
  Earlier C2 requests record404 for both fixed references at the selected
  daemon. A fresh independently reviewed2026-11-02 observation now finds all
  five target hosts public and HTTP/HTTPS/SOCKS system proxies disabled, with
  stable before/after facts. utun8 still exists; no candidate PID/FD owner or
  historical198.18 source is established. This is a route candidate only.
  Earlier two-path/13-JSON searches recovered no fixed originals within their
  scope. A new independently reviewed anonymous fixed-index request now passes
  public DNS/TLS/native-FD/close and receives the exact official library/alpine
  pull challenge in0.813345s/10. A following independently reviewed twoGET run
  restores the complete9218B fd791 fixed index in1.182027s/shared10, with all
  input/Git postchecks. A new child identity now restores all1025B of that
  d858 OCI manifest, bound to the original parent/arm64-v8 descriptor, in
  4.945122s/shared10. Raw-first publication/readback and full postchecks pass.
  Token stays RAM-only. A separate new config identity now records a307 from
  the fixed blob path in1.131821s/shared10: known Docker CloudFront host, exact
  digest-path schema and three hashed query fields. It makes no body read,
  CDN request or raw-Location export. A following independently reviewed new
  threeGET identity now restores all627B of config1087, with full SHA, original
  parent association and actual linux/arm64/v8 fields. Request2.546392s/shared10,
  leaf2.820850s/10 and worker6.060575s complete naturally0/reaped without flags.
  Source-captured Registry TLS header -> closed peer -> RAM single-use target
  binds the CDN request, which carries no Registry credentials. Token and
  temporary URL stay RAM-only; raw-first/private identity/parent reopen and
  full471direct/2190source/new1194runtime/Git postchecks pass. A new layer-v2
  identity now restores the complete4181860B gzip layer14a4754c..., matching
  the original child descriptor and config DiffID91d5cf66... after streamed
  gzip validation (one member,8939520 uncompressed bytes, no extraction).
  All six GETs and whole-layer/DiffID checks share7.095464s/10; the external
  leaf including original publication/readback takes7.257062s/10. Worker
  pre/postchecks take10.731039s within the original88/90 settings. All exit0/
  reap without failure flags; full605direct/2190source/1194runtime and10 Git
  pre/postchecks pass. Raw-first0600/UID501:GID20/nlink1 readback and parent
  reopen pass. Token/temporary URL stay RAM-only. This is fixed-byte/DiffID
  correspondence; actual binaries, publisher/source/vulnerability, complete
  OCI and supply/runtime admission remain open.
  The old1191 exact-set refusal remains: three added codec caches were separately
  qualified by complete pinned-source/compiled-payload equality, with no cache,
  old-manifest or reuse-rule change. The89 component tests pass in1.756945s/10;
  an earlier whole-process test timeout and an active-log input-lock defect stay
  failed and sealed. Layer preparation's69-method test failure and held old
  plan remain sealed; the final73 component methods pass1.247338s/10 and bind
  the actual run's exact core/controller bytes. New supply discovery now
  restores the unique838B attestation3484 linked to original d858, in
  1.437306s/shared10; leaf1.779925s/10, worker4.771402s, natural0/reaped/no flags,
  complete853direct/2190source/1194runtime and10 Git pre/postchecks passing.
  Raw-first/private identity/parent reopen and43 bounded safe phase records
  pass. A following independently reviewed new body-v2 identity restores the
  complete5095B provenance91dc: fresh auth/Registry307/CDN200 share2.251417s/10;
  leaf including raw-first/private readback2.430235s/10, worker4.161860s,
  natural0/reaped/no flags. Full1208direct/2190source/1195runtime and10 Git
  pre/postchecks pass; parent descriptor, raw identity and fresh source-bound
  temporary URL are independently checked. A separate offline observer then
  compares five distinct declared names, all naming d858, candidate source
  4ad948:aarch64, embedded75B Dockerfile and the original layer descriptor.
  Its1.641853s/10 full1250direct/source/runtime pre/post pass is unauthenticated
  declaration correspondence, with source/signature/supply/runtime still false.
  It creates no new Git/network proof and does not execute embedded scripts.
  Prior87 component methods are reused by exact differences, with2 new
  uncertain-receipt cases0.682346s/10 and8 observer cases0.479104s/10; no new89
  full run is claimed. An independently qualified added tracemalloc cache
  yields the new1195 input record, preserving the old1194 record and failed
  preparation. Complete receipts may remain after a readback failure; overall
  leaf/worker failure controls acceptance, not an isolated marker.
  Prior timeout, cleanup-callback hold and held first body candidate remain
  sealed. A new reviewed2026-11-03 SPDX identity now restores all78473B61a2,
  exact parent/SHA/private-original/readback, in2.788087s/shared10;
  leaf4.335753s/10 and worker13.557675s within88/90, natural0/reaped/no flags,
  full1440direct/2190source/1195runtime and10 Git pre/postchecks passing.
  Its new URL is source-bound and differs from the header-only observation.
  A separate offline observer passes2.304436s/10 with full1481direct/source/
  runtime pre/post and parent RESULT identity/readback. It records21 package
  nodes (20 versioned plus1 document root),78 files,167 internal relationships,
  dual SHA1/SHA256 declared values and20 unprovided package verification codes.
  These are unauthenticated declarations: full SPDX conformance is NOT_EVALUATED;
  actual files/package DB/installed set, signatures and vulnerabilities are not
  verified. Complete new-target69/90/13 component suites pass0.518198/1.206418/
  1.008395s under10 each; they do not count as release gates. The prior Scanner
  parser and all supply refusals stay unchanged. A following reviewed new
  attestation-config body identity restores all241B0013 in2.511311s/shared10;
  leaf3.144039s/10 and worker9.718261s within88/90 finish natural0/reaped/no flags,
  with full1760direct/source/runtime and10 Git pre/postchecks. Its new69/91
  component suites pass1.077030/2.426561s/10. A minimal independent read-only
  comparison now records eight selected arm64/runtime and associated-attestation
  raw objects with exact descriptors/bytes; config unknown/unknown and ordered
  metadata diff_ids match SPDX61a2 then provenance91dc. A subsequent independently
  reviewed offline content identity rechecks layer gzip/CRC/DiffID and reads its
  tar only in memory:21 component methods pass0.812105s/10, actual1.600731s/10
  natural0/reaped/no flags with full1870direct/2190source/1195runtime pre/post.
  All78 SPDX-declared file payloads match both SHA1 and SHA256. The archive has
  514 members/83 regular files, including5 regular files absent from the SPDX
  file table. Its15105B APK DB has16 P/V pairs, all covered by20 declared pairs;
  the4 SPDX-only nodes are declared GENERATED_FROM targets, not automatically
  proven installed or excluded. DB A=aarch64 is a separate uncorroborated
  observation; SPDX fileTypes are not declared. The diagnostic records
  inventory gaps and content_correspondence_complete=false, with no full OCI/
  SPDX conformance, source/signature, vulnerability, live installed-set or
  supply/runtime admission. No tar extraction, payload execution, build/scan
  or new Control OCI follows. Prior failed/held identities stay sealed.
  A following reviewed offline identity observes all16 DB origin names. The
  raw4-source/5-child GENERATED_FROM edges match those names; source versions
  stay DECLARED_ONLY, not authenticated. The5 exact extra-file byte identities
  are reopened before content reading:4 passive text files plus a1915B single
  gzip containing10752B tar/7 regular script payloads. No script is executed
  or assigned authenticated package ownership. New20 synthetic methods pass
  1.044855s/10; actual1.640210s/10 natural0/reaped/no flags, full1961direct/
  2190source/1195runtime pre/post and producer-pin readback pass. Old4/5 gaps
  and content_correspondence_complete=false remain. Whole-path review keeps
  minirootfs/PGP/key recovery and actual verifier admission HELD. A subsequent
  independent dependency review confirms source-only R0 preparation/R1 private
  Linux-arm64/v8.0 CGO0 components do not require full Profile/Control C2/R2 or
  fresh DB first; complete source inputs and a separate build review still do.
  One narrowly reviewed new R0 lookup now saves379B for the fixed Go candidate.
  Corrected24 methods pass1.213046s/10; native request0.737483s, leaf1.106743s/10
  and worker17.668521s within88 finish natural0/reaped/no flags, with full2047
  direct/2190source/1195runtime pre/post and producer-pin whole readback. The
  acquisition receipt remains UNAUTHENTICATED and unchanged. The earlier
  CE-identity mismatch candidate stays HELD/unexecuted; its replacement rejects
  every Content-Encoding. A subsequent independently reviewed narrow policy
  binds the official Go default SumDB key solely to sum.golang.org tree notes,
  with no SDK-distribution or module-publisher claim. Existing mise Go1.26.8
  and std Ed25519 now give54 passing component cases (6 top/48 sub) and a
  private Darwin-arm64 CGO0 component build in20.090686s under the original
  88/90 settings. A separate inode/whole-SHA-bound original379B observation
  verifies only the tree-note signature: leaf0.416092s/10, worker21.556458s,
  natural0/reaped/no flags. Full2192direct/2190source/1196runtime and the
  existing11481 SDK compilation inputs plus Git pre/post pass. This is a host
  source-only component, not a Linux/PGP tool, OS isolation or runtime gate.
  Record inclusion/timeline/current-tree, ZIP, publisher/source and all
  admission flags stay false; old receipts are not rebound. The first unused-
  import compile failure and later runtime exact-set refusal remain sealed.
  One added statistics PYC is separately qualified by complete old1195 bytes
  plus source/whole-payload equality in0.576459s/10; no target exec, cache
  deletion, old-manifest rewrite or reuse-policy change. Next independently
  review bounded record-inclusion/timeline proof inputs and the complete
  module/source lock; the h1 rows remain unauthenticated. That reviewed plan
  now bounds hash tiles to H8/max16/131072B and confines any consistency claim
  to the old/new authenticated head pair. Its new24 acquisition tests pass,
  but the one real /latest run refuses non-public198.18/15 DNS before any
  TCP/TLS or body; worker1.854487s, full postcheck true. A separately reviewed
  DNS-only observation, after6 audit tests, also finds both official
  sum.golang.google.cn and proxy.golang.org in that reserved block. Neither
  candidate is admitted or requested. This is a current network-input block;
  no new note, tile, Merkle/consistency result or Go proof build follows.
  Old failure identities stay retained; DNS/proxy/public-address policy and
  original10/88/90 bounds are unchanged. Resume only with a new reviewed
  identity and eligible source path; do not repeat the failed request.
  A new independently reviewed2026-11-04 identity now restores the complete
  188B official `/latest` original, SHA256c068af7b..., through native public
  DNS142.251.175.141. Request1.507333s/10, leaf1.564658s/10, worker3.874080s
  and driver4.783605s/90 finish naturally0/reaped/no flags; full2222direct/
  2190source/1196runtime and ten Git pre/postchecks pass. The input delta is
  explicitly limited to the already reviewed two TLS source files and three
  progress documents; old source/C1 originals and failed identities are not
  rebound. That acquisition retains its untrusted-data-only result for
  declared tree70758822/root`/YfB1S...`; no signature status is inherited.
  Private acquisition checkpoint:
  `slice6-control-sumdb-latest-20261104-v1`.
  A separate independently reviewed source-only component now reopens both
  original379B/188B files and verifies both fixed-key tree-note signatures,
  then records the complete SDK H8 root/parent/record/prefix tile requests.
  All108 tests pass in exact sequential54/30/24 batches; raw JSON totals86335B,
  each stream below64KiB. Build driver57.296118s/90 and actual driver7.725253s/90
  complete naturally0/reaped/no flags; actual fixed-binary leaf0.548273s/10
  and full2263direct/2190source/1196runtime/11481SDK plus Git pre/post pass.
  The SDK independently requires7 record tiles and6 prefix tiles, whose union
  is exactly9 canonical tiles/53824B, under16/131072B. This is a signed-head
  plan, with record inclusion, prefix consistency and current-tree still false;
  RecordHash uses only ParseRecord's original text. That planning checkpoint
  supplies no tile GET, publisher/SDK supply, PGP tool or runtime admission.
  The preparation KeyError and unexecuted single-stream candidate stay retained.
  Private checkpoint: `slice6-control-sumdb-proof-plan-20261104-v2`.
  The subsequent exact9-tile acquisition fails on its first HTTP200 response:
  native public DNS64.233.170.141 and CL8192 pass, but the original private
  octet-only predicate rejects `text/plain; charset=UTF-8`. Header787B is
  preserved before parsing; body read0B, recovered0/9, no second request.
  Shared leaf0.792306s/10 and owner63.643722s/90 finish naturally1/reaped,
  with full input postcheck true. This is a MIME refusal, not a timeout.
  Independently reviewed fixed SDK consumers treat hash tiles as opaque bytes;
  a new private candidate explicitly admits only octet-stream or that exact
  observed MIME, with no decoding or formal supply-gate change. All44 offline
  methods and the isolated hook-denial test pass; owner11.377530s/90,
  full2329direct/2190source/1196runtime/11481SDK and Git pre/post pass.
  The original41/42 test failure, corrected42-test pass and actual0/9 failure
  remain unchanged. No further GET ran after the MIME repair. Next use a new
  reviewed identity for the fixed9 GETs sharing10s, then separately review
  SDK CheckRecord/CheckTree. Private checkpoints:
  `slice6-control-sumdb-tiles-20261104-v1`, `-v2`, and `-v3`.
  A following independently reviewed new v4 identity retains only the first
  tile's787B header and8192B opaque body, SHA2569099f0c6..., with public
  DNS172.253.118.141/TLS1.3/CL8192/the exact reviewed MIME/private readback and
  native FD closure passing for that request in1.700953s. The whole leaf hits
  the unchanged shared10s wall:10.004653s, exit-9/timed_out/actively_signalled/
  reaped, empty stdout/stderr. Owner33.576785s and worker33.184270s finish
  exit1/reaped; full2342direct/2190source/1196runtime/11481SDK and ten Git
  postchecks pass. No second raw, batch/leaf success or owner readback exists;
  the second request's actual stage is unknown. Independent actual review
  rejects the whole batch: formal recovery remains0/9, with one untrusted
  original retained, no accepted prefix and no actual Merkle execution.
  This failure stays sealed/unreplayed. Next reassess a feasible complete9
  acquisition under the unchanged limits before any new identity; only then
  independently review SDK CheckRecord/CheckTree. Private checkpoint:
  `slice6-control-sumdb-tiles-20261104-v4`; Phase6 remains5/15, Slice6step2.
  A later instrumented identity adds finite private phase observations after
  63 offline methods and hook refusal pass. Its first786B header/8192B body
  and EOF are retained, but repeated native getpeername after EOF raises
  EINVAL. Leaf0.830202s/10 and owner7.286853s/90 finish naturally1/reaped,
  with full postcheck true; formal recovery stays0/9. Eight markers identify
  this failure only, not the earlier v4 timeout's cause. A separately reviewed
  private repair keeps the initial TCP/TLS native peer checks and verifies
  immutable pre-GET object/FD/choice/context/SNI/CA/audit continuity at EOF,
  explicitly without claiming a post-EOF peer query. Original close, raw-first,
  complete-input and shared10/88/90 gates remain. The affected complete87
  methods (original63 plus24 EOF cases) and isolated hook pass; owner6.468564s,
  full2474direct/2190source/1196runtime/11481SDK and16 local Git pre/post checks
  pass, with independent component-result acceptance. The held first repair
  test plan remains unexecuted. New actual9/10 feasibility and Merkle remain
  unverified; a new identity needs complete-input and timing review.
  Private checkpoints: `slice6-control-sumdb-phase-20261104-v2`,
  `slice6-control-sumdb-phase-actual-20261104-v1`, and
  `slice6-control-sumdb-eof-20261104-v2`. These runs explicitly bind local
  HEAD748b877/tracking494eff6/ancestor/ahead1/two progress files; this reviewed
  source predicate is not the former upstream-equality predicate or remote
  synchronization. Normal push remains blocked: a bounded SSH diagnostic
  reaches the approved host key and client user-key offer but no authenticated
  session before10s. No push follows that failure; live remote remains unknown.
  The next independently reviewed identity, bound to local7fa9e596/tracking494eff6
  and ahead2, completes eight untrusted request originals/53696B and80 phase
  records by6.437906s, including the repaired EOF binding and native close.
  Tile08 then retains only DNS-begin/DNS-public, last at6.440289s. The leaf
  reaches the unchanged10s wall at10.004624s, exit-9/signalled/reaped; no ninth
  original, batch/leaf success or owner readback exists. Its actual peer and
  the unobserved stage are unknown. The killed leaf leaves no durable marker
  producer-pin list; later stat/SHA checks identify failure observations only.
  Worker24.082475s and owner24.307445s finish
  naturally1/reaped within88/90, with full input postcheck true. The whole batch
  fails: formal recovery remains0/9, no prefix accepted, actual Merkle still
  held. Preserve this identity without replay. New GETs require new credible
  complete-batch feasibility and independent input/timing review under the
  same limits; no automatic retry. Private checkpoint:
  `slice6-control-sumdb-eof-actual-20261104-v1`.
  A new independently reviewed DNS-only reassessment now records native public
  202.101.48.75 for official alias sum.golang.google.cn and74.125.24.141 for
  proxy.golang.org. These are new-time observations; earlier reserved-address
  records remain unchanged. Fourteen focused offline methods and an isolated installed
  hook refusal pass; the unchanged original six audit methods are reused.
  Actual shared DNS0.288754s/10, leaf0.336790s/10 and owner6.063414s/90 finish
  naturally0/reaped/no flags, full2636direct/2190source/1196runtime/11481SDK
  and local Git pre/post pass. Application TCP/TLS/HTTP requests remain0 and
  candidate admission false. Public DNS alone supplies no TLS, URI, nine-GET
  timing or tile evidence; formal recovery remains0/9 and Merkle held.
  A nine-handshake experiment was held unexecuted for weak diagnostic value.
  Next separately review one official-alias TLS qualification before any GET;
  its authority is the same SumDB alias in the pinned Go source, not a new key.
  Private checkpoints: `slice6-control-sumdb-mirror-dns-20261104-v1` and `-v2`.
  A separate single-alias TLS identity now completes fresh public DNS, native
  TCP/TLS peer202.101.48.75, default CA128/SNI/verified-chain and physical FD
  close in0.092784s; leaf0.158891s/10, owner5.570178s/90, full postcheck true.
  No HTTP or application bytes are sent; URI and nine-GET timing remain unknown.
  Eighteen focused methods first close a constructor-failure FD cleanup gap;
  a further five source-set/JSON-boundary methods yield23 passing methods and
  hook refusal. The oversized v3 plan is held before execution:4MiB read did
  not override the frozen1MiB JSON parser. New plans bind the exact2190 source
  set by its fixed canonical digest and original whole-pinned record, retaining
  every per-file check; no parser limit or old manifest changes. Actual v5 is
  985199B and passes the original parser and all input gates. Source SDK alias
  and tile-path authority now permits preparing a new fixed9 alias candidate,
  with fresh complete inputs/tests/timing review still required before any GET.
  Prior failed8-prefix is never reused; formal recovery stays0/9/Merkle held.
  Private checkpoints: `slice6-control-sumdb-alias-tls-20261104-v1`..`-v5`.
  A new independently reviewed alias candidate now passes99 component methods
  and the isolated hook refusal; its reused EOF/transport sources retain every
  original gate and close the known constructor-failure ownership gap.
  Its one fresh actual identity obtains all9/53824B in1.708368s/shared10;
  leaf1.807532s/10, worker7.761695s and owner7.873496s/90 complete naturally0/
  reaped/no flags, with full2961direct/2190source/1196runtime/11481SDK and local
  Git postchecks. All90 original markers and18 header/body producer pins are
  durable and reread. Independent acceptance is complete untrusted data only;
  actual Merkle is unexecuted. Next separately build/test/review CheckRecord
  and CheckTree, then independently review their actual fixed-root result.
  Phase6 remains5/15, Slice6step2; normal push still blocked by SSH auth.
  Private roots: `slice6-control-sumdb-alias-tiles-20261104-v1` and `-v2`.
  The separate private proof component now passes158 cases in five bounded
  streams, gofmt and vet; its produced3363442B Darwin-arm64 Go1.26.8/CGO0
  binary has SHAa98fc026.... One independently reviewed actual CLI completes
  in0.548506s/10, owner6.175805s/90, full2337direct/2190source/1196runtime/
  11481SDK and Git pre/post true. Fixed-key signatures, record65620109 inclusion
  at signed70758822 and old70708796-to-new prefix checks pass;27/21 proof hashes
  and7/6 authenticated tile callbacks cover all9. A separate read-only raw-tile
  calculation independently reconstructs both roots/record leaf and exactly
  those proofs, rejecting9/9 RAM tile mutations. No current/global freshness,
  ZIP, publisher/source, SDK/tool/build/supply/runtime admission follows.
  Held preparation errors and unexecuted placeholder-h1 plan remain preserved;
  no failed identity is replayed. Own new buildwork cleanup removes126460132B,
  preserving originals/source/artifact/reviews. Phase6 stays5/15, Slice6step2.
  Next qualify the complete module ZIP/source correspondence and feasible
  verifier supply recipe. Private checkpoint: `slice6-control-sumdb-proof-20261104-v1`.
  Normal push remains blocked by the sealed SSH authentication failure.
  A new module-ZIP/derived-source developer component now passes103 cases,
  gofmt and vet under original10(test binary)/88/90/64KiB limits. Its first
  identity failed at four int/uint16 comparisons before any tests; that failure
  is sealed, while the repaired v2 uses new source pins and an empty new cache.
  Three exact27/45/31 streams and owner24.789464s/fullpost pass; artifact
  SHA2de32f29.../4408722B is Darwin-arm64 Go1.26.8/CGO0 only. Cleanup records
  and three explicit old caches show only1.4.0, no target1.5.2 within that scope.
  These component passes admit no target originals, derived tree or actual CLI.
  Next complete ZIP originals and actual bounded hash/source checks after the
  separately reviewed .mod acquisition below; publisher/Git/SDK/tool/
  supply/runtime gates stay open. Private roots:
  `slice6-control-module-zip-20261105-v1` (failed) and `-v2` (component pass).
  A separate official-proxy .mod collector now passes44 synthetic methods and
  an installed real audit-hook refusal, with0 application DNS/TCP/TLS/HTTP.
  Its v2 identity had43 passes/one budget-callback fixture failure and no hook;
  that failure is sealed. New v3 fixes the captured test closure, retaining
  production core/transport/progress/owner bytes. Owner20.270400s/90 and full
  2325direct/31anchors/2190source/1196runtime/11481SDK/Git postchecks pass.
  Fixed text MIME, no redirect/CE/TE/range, private raw-first body, initial
  native peer plus immutable EOF/FD binding, and all admission-false semantics
  stay fixed. No target .mod/ZIP or derived tree is accepted by these tests.
  At that component checkpoint, actual GET still needed a separate complete-
  input/time review; the later actual identity is recorded below. Evidence is in
  `slice6-control-module-zip-20261105-v3`. Normal push remains blocked.
  A separately reviewed new actual identity now restores the complete174B
  official-proxy .mod original, with exact text MIME/CL/EOF and all input
  postchecks passing. Shared1.016692s/10, leaf1.090916s, owner8.529935s/90,
  natural0/reaped/no flags. Independent raw-byte single-name Hash1 equals
  the original finite SumDB go.mod h1; all10 private phase originals and
  producer/parent readbacks match. This accepts only that .mod correspondence;
  ZIP, derived tree, actual modulecheck CLI, publisher/Git/SDK/tool/supply/
  runtime and current/global freshness remain open. Private v3 evidence:
  `MOD-ACTUAL-REPORT-v1.md` and `MOD-ACTUAL-RESULT-REVIEW-v1.json`.
  A new ZIP transport component passes52 synthetic methods and real hook
  refusal (0 application network), owner9.636582s/90, full2462direct/52anchors/
  2190source/1196runtime/11481SDK/Git postchecks true. Two held unexecuted
  preparations remain: v3 removes rejected/302 header hashes and tightens
  parent safe-shape/length checks. The pre-response ZIP MIME pair and1MiB cap
  are fixed local policy. HTTP200 still needs complete private bytes/EOF;
  HTTP302 means safe structure only, no body/EOF/URL/value/hash/follow or ZIP
  recovery. All admission flags stay false. At that component checkpoint,
  actual ZIP still needed a separate input/time review. Private root:
  `slice6-control-module-zip-network-20261105-v3`.
  A separately reviewed actual ZIP identity now fails at the canonical bounded
  Content-Length predicate after815B of complete header, before any body read.
  Exact status/CL/MIME/Location were not retained; the cause cannot be narrowed
  to size or format. Leaf0.937244s/10 and owner24.217646s/90 end naturally1/
  reaped/no timeout, signal or truncation; full input/Git postchecks pass.
  ZIP recovery and derived source remain0; no modulecheck CLI runs. Failure
  observations are not relabeled as successful LEAF producer evidence or EOF/
  physical-close acceptance. This identity is sealed, with no retry or cap
  increase. Module ZIP/source work is blocked pending new admissible material
  or feasibility/boundary evidence. Own unused Go cache children are removed
  (199313089 logical bytes); source/artifact/originals/reviews remain.
  A new separately bounded header-only CL diagnostic component now passes25
  focused methods and real hook refusal, with0 application network; owner
  6.580956s/90 and complete2592direct/73anchors/2190source/1196runtime/11481SDK/
  Git postchecks pass. The original header/data predicate remains unchanged.
  Safe fields distinguish strict status and CL syntax/range, retaining an
  integer only inside the original1MiB range; over-cap numbers stay opaque.
  No body/EOF, raw header/hash, reason phrase or Location/query value is
  exported. Closed parent/failed-prefix schemas and explicit preterminal
  records prevent late failures from becoming successful LEAF evidence.
  At that component checkpoint, actual diagnosis still required a separate
  input/time review. Private root:
  `slice6-control-module-zip-cl-diagnostic-20261105-v3`; earlier v1/v2 held
  preparations remain unexecuted. Those tests establish no new response.
  A separately reviewed new header-only identity now observes HTTP200 and
  a single7-digit canonical decimal CL above the original1MiB cap: the old
  lexical rule passes and its numeric size guard rejects this new sample.
  The over-cap number stays opaque, body reads remain0, and all10 phase/
  safe-JSON/LEAF producer associations pass; owner8.269993s/90, fullpost true.
  Independent acceptance is diagnostic only, without raw-head recomputation.
  The old815B failed header is not retrofilled or equated to this815B header.
  The original cap continues to block payload/source recovery; no cap increase,
  retry, ZIP/GoCLI/tree or supply/runtime admission follows. Private v3 report:
  `MOD-ACTUAL-REPORT-v1.md`.
  The user's new cap-adjustment task now has independent design acceptance:
  compressed archive ceil9999999B covers the entire proven7-digit interval,
  without claiming the exact size or actual minimum needed. Per-member
  compressed/uncompressed1MiB, total expanded8MiB,4096 entries, mod4096B and
  all time/JSON/network/input gates remain. The old shared Go maxZIP constant
  must split so SDK/tree member reads do not grow; HTTP302 retains old1MiB CL
  and no-follow/body policy. Actual HTTP200 remains bounded by its exact new
  CL and EOF. New source/build/acquisition/HashZip/source results still need
  separate review. Private design: `slice6-control-module-zip-cap-20261105-v1`.
  The new archive/member split now passes112 named component events (old103
  plus9), four disjoint batches, gofmt/vet/build and independent actual review.
  Owner30.310767s/90/fullpost true; first outer test11.982865s includes compile,
  while each test binary retains timeout10. New4408722B artifact SHA14dbc491...
  is Darwin-arm64/Go1.26.8/CGO0 only. Per-member and total/source bounds remain;
  no actual ZIP, modulecheck CLI or derived tree is accepted by this component.
  Its separate new-cap network component now passes63 methods and installed
  hook refusal,0 application network, owner6.194023s/90/fullpost true. It retains
  old52 refusal methods plus6 cap/PRE/partial-body and5 real parent-readback
  cases, including200 exact9999999 and302 old1MiB. All eleven admission flags
  remainfalse. A separately reviewed new identity now restores the complete
  1092214B ZIP (SHA6ce5df4d...), exact HTTP200/application/zip CL plus EOF,
  shared2.885515s/10 and owner8.842751s/90/fullpost true. Private producer8pins,
  all10 phase originals and native physical-close receipts independently pass.
  Accept-Ranges is present; no range request or partial response occurred.
  That observation accepted an untrusted original only. A separately reviewed
  once-only offline checker now passes actual HashZip/mod/derived-source:
  both h1s equal original finite record65620109, root go.mod equals174B mod,
  and187 files/2468047B/42 directories match every byte/native8pin. Another
  reviewer, uninvolved in design/implementation, independently recomputes
  both Hash1 domains and the whole physical tree. New14 readback tests pass;
  Go CLI0.910584s/10, owner6.776007s/90/fullpost true. Only the three finite
  correspondence flags become true; compressed metadata/current freshness,
  publisher/Git/source/SDK/tool/build/supply/runtime admission stay unearned.
  Private VERIFY-REPORT-v1.md and VERIFY-RESULT-REVIEW-v1.json retain scope.
  Own unused cache/telemetry1881 files/259 subdirectories/128876380 logicalB
  are removed after reaping/handle checks; all anchors/originals/source/
  artifact/manifests/receipts remain. No shared/global cache is touched.
  The next go-crypto dependency-closure design independently passes bounded
  offline E1 and separately reviewed two-mod E2 preparation. Root go.sum's
  six h1s provide fixed parent commitments, not independent child SumDB or
  publisher admission. Retained circl.mod155B declares ristretto1.2.3 and
  lower crypto0.30/sys0.28 edges; three root requires are not a full graph.
  The retained circl ZIP's observed48568798B exceeds archive9999999B, so full
  source closure is HELD without reading/streaming/subsetting that ZIP.
  Cleanup records were consulted; raw ZIP/mod/locks were preserved, while
  fixed crypto0.41/sys0.35 mods are absent at the checked retained locations.
  New root: slice6-control-go-crypto-dependency-closure-20261105-v1. Scripts,
  complete inputs/time and actual E1/E2 results still need separate reviews.
  The first E1 identity fails locally before worker/output creation: its
  owner's single-item iterable lacks a tuple comma and checks path N/o.
  Naturalexit1/reaped/no flags in0.042682s; no full pre/post, leaf, network,
  Go or large-ZIP read occurs. E1-FAILED-OBSERVATION-v1.json seals that failure;
  it must not be retried. A new v2 entry/pin review is required.
  Fresh v2 fixes only that owner comma, independently passes input/entry review
  and completes E1 once in6.198652s/90/fullpost true. Another reviewer confirms
  circl155B raw/copy/native8pins and independent bare-mod Hash1 against the
  authenticated parent's go.sum485B. Its extra ristretto edge and scoped
  missing fixed mods/retained48.6MB ZIP over-cap facts are now evidence, not
  full graph/source admission. No circl ZIP body, tests, Go or network is read/run.
  v2 E1-REPORT-v1.md/E1-RESULT-REVIEW-v1.json retain this finite acceptance;
  v1 stays FAILED. Next separately review E2 code/tests/input/shared10 identity.
  E2 newv5 now passes128 methods/2 installed-hook refusals and independent
  actual component review; owner7.812353s/90/fullpost true. New closed capture
  lengths/entry refusals and inherited nestedGET group fix are covered. Two
  normal process probes naturally reap; two expected.75s group-kill probes
  leave no running child PID. Broader arbitraryouterhardkill/OSsandbox stays
  unproved. All graph/source/admission flags remainfalse; actual2GET/shared10
  still needs new input/time review. Earlier unexecuted E2 preps and v1 E1
  failure stay preserved. v5 E2-TESTS-REPORT/RESULT-REVIEW retain exact evidence.
  The separately reviewed actual E2 now fails at shared10: batch is killed/
  reaped at10.001441s, with no terminal BATCH or READBACK, accepted0/2. crypto
  leaves a complete192B failed candidate/10 phases/EOF/nativeclose, independently
  observed to match the parent h1, but not an admitted prefix or graph input;
  its command receipt was not durably published. sys reaches TCP with body0.
  Worker19.042516s/owner19.117270s naturally exit1, fullpost/Gitbf15988/a23clean
  pass without relabeling failure; postcheck observes no task/group members.
  Another reviewer accepts only the sealed failure. v5 REPORT.md and
  REMAINING-MATERIALS-v1.json keep the explicit unresolved graph/authority/
  source/SDK/scan/key/isolation gaps, including unadmitted net/term/text leads.
  No retry, time/cap change, batch split, prefix promotion or Go graph follows.
  A private pure-Go verifier is still not selected/admitted; actual scratch
  Docker writes need independent operator/daemon/effective-policy evidence,
  plus fresh complete scans/key policy before real verification. No host
  fallback or additional lookup/zip/build loop is approved by this data result.
  Alpine GPG remains preferred and HELD. Old DB NextUpdate2026-10-17 is stale
  under unchanged24h/NextUpdate rules; no build/scan/new Control OCI follows.
  No complete base image, OCI or supply/runtime
  admission is qualified. See the
  [C2 input checkpoint](plan/product-v1-phase-6-delivery-and-handoff.md#c2-read-only-input-checkpoint-2026-10-30).
  Historical enterprise/production approval is not a local-gate prerequisite.
- Real Control needs an authenticated deployment/daemon scope and actual
  endpoint permission, denial and cleanup evidence. Daemon/operator/host
  administrators remain trusted; metadata digests cannot create that trust.
- Scanner: complete authenticated ClamAV 1.4.7 engine/base/dependency/rule inputs,
  full required vulnerability coverage, current operator rule check within72h
  and actual loaded-set evidence remain open.
- The bounded input/route decision keeps Alpine GPG HELD: retained APK/source
  metadata is available, but the full install/root/helper recipe is not admitted.
  Native APK diagnostics or another scan cannot supply it. The Debian
  fixed-two-signature/required-S proposal stays **inactive**.
- Existing generic host signing already handles trust-v4; no new signer is
  needed. Actual producer plus an independent fresh-cache rebuild now give
  byte-identical Linux arm64 role/loader/probe and the exact linked public pin.
  Next verify C2 base descriptor/source/signature/vulnerability inputs and a new
  OCI against those originals. These input tasks need not wait for S or the
  actual daemon runtime case; their own supply gates remain. Guest cases still need the current Profile and
  same-run real PKI; Browser needs a real Provider command/current inputs;
  joint three-Provider composition needs complete current-model/O/C/S inputs.
  None of these three reviewed groups has a current qualified real closure.
- Optional Linux/native/P2 diagnostic qualification has its own management
  proof obligations. Its HELD state does not automatically block unrelated
  original Slice6 source work; real Control's own authority requirement stays.
- Source correspondence and ordinary-role build recipes have component
  evidence. Ordinary Manifest/source-verification APIs still refuse
  incomplete Control/Scanner inputs. No field-only result grants admission.

Use reviewed local non-release role candidates where ADR0055 permits.
Slice7 owns application publication/signatures/SBOM and affected release
rechecks. This does not waive third-party input authentication, immutable
source/build/OCI binding or any current Scanner/runtime gate.

## Engineering and evidence boundaries

Prelaunch direction: end with one current Profile/decoder/validator,
constructors, real commands and consumers. Remove runtime branches kept only
for historical compatibility; do not add another version or aliases.
Historical verification remains separate. The joint migration requires the
real authenticated inputs; public ProfileV2/core/provider-v3 holds remain
closed until their named gates. No rename or synthetic positive opens them.

Keep broker/general as the only issuers, with PostgreSQL on general.
Preserve deadline/cancellation, original quotas and host checks,9bindings/
64barriers and frozen-R reuse. E-only or documentation changes do not relabel
C=R, rebuild unaffected R, inherit an old operator authorization, or rebind
old dev/inode receipts. Never regenerate an old inventory to erase a failure.
Metadata directories do not mean missing images have been restored.

The latest full root race record is598.119117s under the unchanged600s limit,
with full vet43.767405s/90, at51455ba4 plus the two-file Track nil-certificate
fix. The [Track refusal checkpoint](audits/product-phase-6-slice-6-startup.md#2026-11-03-peer-crl-track-malformed-state-refusal)
records the independent acceptance,121 TLS component passes and exact final
source binding. This closes only that component panic; real CRL scenarios
remain open. The full race has little observed margin, and its incomplete
passive observer supports no CPU attribution or reliable performance claim.
The earlier399.978324s race/2.202584s vet remain historical records in the
[rule-custody checkpoint](audits/product-phase-6-slice-6-startup.md#2026-10-25-scanner-original-rule-custody).
Old timeouts remain failures; no further full run is needed for these docs.
The frozen top TUF chain's4/4 is similarly limited to its dated metadata/target
case set, not Python/SDK, verifier, native/operator or product acceptance.

Follow AGENTS validation for changed behavior. Use focused checks during a
coherent fix and required checks on its final combination; reuse unaffected
evidence by actual dependency/byte comparison. Do not rerun full suites or
whole historical material sets for document changes or status reporting.

## Environment, ownership and checkpoint workflow

Verify the actual checkout, branch, full HEAD, tracked/untracked changes,
active related processes and connection targets on resumption. A sibling
checkout, historic absolute path, clean HEAD or old single-writer record is
not proof of the current workspace or execution state. Preserve user work.

Use mise Go1.26.8 and Docker; only previously approved Coding/private-Vault
candidate recipes may use their separate Go1.26.9 exception. Do not install
global toolchains, alter old release locks or resume old-machine automation.
Scheduled tasks remain **OFF**. Private migration material, raw evidence,
credentials and public-key approval packages stay outside Git.

Maintain one repository writer and independently review high-risk changes
and each formal Slice closure. A technical review cannot invent missing
operator approval. Missing model metadata remains a disclosed observation
limit, not a reason to claim an unobserved model.

Standing user authorization: after each coherent reviewed stage with repository
changes, check for omissions, commit and normally push this implementation branch.
A stage without repository changes needs no empty commit.
Verify actual local/upstream/live remote SHAs. Never force-push or merge.
A2026-11-04 new independently reviewed SSH443 identity authenticates the
existing key and normally pushes9b12d0f3 in7.010318s/10. Native readback in
4.871714s/10 observes that complete SHA before the local tracking CAS; a later
independent connected exact-ref GET and local/input check confirm HEAD,
upstream and observed live remote9b12d0f3aeecaf32845573b21609bd2a90eb0095,
clean and0/0, synchronizing all24 previously local-only commits. The original
sync controller's final CLI probe still fails at10.000303s; its missing inner
postcheck/RESULT and original unknown disposition remain unchanged. The later
independent confirmation is separate evidence, not a relabel or second push.
Historical credential/SSH/DNS failures remain retained. No system DNS/proxy,
original SSH config/known_hosts or origin URL change was made. Private evidence:
`slice6-github-dns-source-20261104-v1`.
A separate2026-11-05 recovery now verifies normal non-force synchronization
through0153a509e13537aeff8ae00a12968b705c81a5be. The task-local SSH443/
IPQoS=none path uses the original keys and unchanged10/88/90 limits; no persistent
Git/SSH/DNS/proxy/credential configuration changes. This working path does not
prove a QoS cause. Exact receipts, preserved failures and the subsequent
documentation checkpoint are in `slice6-github-sync-recovery-20261105-v6`
and its later checkpoint, as indexed by the closure-routing recovery entry.
A failed transport needs new feasibility evidence and a reviewed new run,
not repeated same-shape attempts. Keep transport recovery separate from
unaffected implementation. Report unsynchronized commits explicitly.

Update this short index and the existing closure table only at substantive
changes. Retain old evidence and link history; avoid adding duplicate current
ledgers or turning each helper/observation into a new formal step.
