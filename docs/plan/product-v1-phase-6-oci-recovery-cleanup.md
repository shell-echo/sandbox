# Product Phase 6 OCI material recovery and exact-cleanup evaluation

Date: 2026-11-28

Status: decision proposal. No image was imported, tagged, created, removed or
pruned. Phase 6 remains **5/15**; Slice 6 step 2 and the fixed 16 scenarios stay
open. This document evaluates the retained Linux/amd64 OCI archive's recovery
route and specifies the exact evidence and cleanup conditions that must hold
before any daemon write.

Related authority: [ADR 0051](../adr/0051-product-phase-6-production-hardening-order.md),
[ADR 0053](../adr/0053-phase-6-evidence-closure-lifecycle.md),
[ADR 0055](../adr/0055-phase-6-workload-tls-network-and-least-privilege-boundary.md),
[Slice 6 blocker/action table](product-v1-phase-6-delivery-and-handoff.md#minimal-blocker-and-action-table),
[Slice 6 startup audit](../audits/product-phase-6-slice-6-startup.md) and
[DeepSeek handoff](product-v1-phase-6-deepseek-handoff.md).

The [old-machine continuation checkpoint](../STATUS.md#old-machine-continuation-checkpoint-2026-11-28)
supersedes the previous host observations below. The exact archived target
already exists in the old machine's Docker store. Use the finite startup route
for that baseline image once its operation scope is approved. The import and
cleanup proposal applies if the verified target becomes unavailable.

## 1. Result in one page

The retained archive is still the only reviewed exact OCI material for the
finite Linux/amd64 sys route. Rebuilding or pulling a tag is not a substitute: the
fixed cached-index and historical tag lookups at the selected daemon already
returned 404, an export re-run would create a new tar identity that needs its
own review, and no new publisher/source admission would follow. Recovery therefore
means importing the exact archive into a named store and proving both material
identity and store cleanup.

This evaluation finds four conditions that control the route:

1. **Operator scope is missing on this host.** The prior operator approval is a
   private original at
   `slice6-control-base-integration-20261116-v1/DOCKER-OPERATOR-APPROVAL-v1.json`;
   that recovery root is not present in this checkout's environment. The
   existing approval is not a generic permit for a shared import, an unpack
   check, image removal or lease pruning. A new, explicit decision is required
   before any of those writes.
2. **The endpoint changed.** This host reports Docker Desktop server 29.9.3,
   API 1.56, containerd/overlayfs and daemon ID
   `6acb9676-496e-485d-8c35-353e5116f38d`. The reviewed daemon association
   observed 29.9.2/API 1.56. The association and startup identity must be
   rebound to the current daemon before the finite sys observation; the old
   receipt cannot be reused as this endpoint's evidence.
3. **A cancelled load is not cleaned by image removal alone.** At reviewed Moby
   commit `0367cbeb49b9d98cb0b4f51e95f7b54b4803e76c`, `LoadImage` creates a
   cancellable containerd lease with an eight-hour expiry
   (`daemon/containerd/image_exporter.go#L321-L413`,
   `daemon/containerd/leases.go#L23-L52`). Cancellation retains the lease.
   `docker image rm` removes image records; content and snapshot reclamation is
   GC-driven. `docker image prune` deletes every lease labelled
   `moby/prune.images`, not only this run's lease
   (`daemon/containerd/image_prune.go#L38-L84`). Therefore a shared-daemon
   cleanup after an interrupted load must either prove quiescence and authorize
   that prune, or record a lease residue and refuse an exact-zero claim.
4. **Load exit 0 is not material readiness.** `LoadImage` logs an unpack error
   and still returns success for that image
   (`daemon/containerd/image_exporter.go#L402-L410`). Acceptance must add an
   explicit inspect/create unpack check. The finite Python/CA observation is a
   later, separately budgeted run.

The proposed route is therefore: restore the private originals, obtain a
bounded operator decision, run the offline preflight, import the exact archive
with an approved budget, verify the actual store identity and unpack, then
either clean to the measured baseline under the approved sequence or seal an
incomplete result. An isolated runtime remains the stronger cleanup option
because its disk can be deleted as a unit; it is not selected here because it
is a new runtime environment with its own authorization, management and
resource evidence.

## 2. Material identity and provenance

For this OCI route, the accepted material record is the private archive and
its actual-review file:

| Item | Recorded value | State on this host |
| --- | --- | --- |
| Archive | `slice6-docker-cached-node-amd64-export-staging-20261118-v1/image.oci.tar` | Not present; the recovery root is absent |
| Actual review | Same directory `ACTUAL-REVIEW-v1.json` | Not present |
| SHA-256 | `d159f5d13bdbdfb79d4ccddfc8263630595796c34de2ab287f3913506ab2c347` | Unverified here; do not substitute |
| Size | 426,102,272 bytes | Unverified here |
| Shape | 14 blobs, eight layers, 1,161,345,536 B streamed expansion | Unverified here |
| Platform | `linux/amd64` | Unverified here; host is `aarch64` |
| Selected manifest | recorded prefix `aca798...`, 2493 B, eight DiffIDs | Full digest must be read from the originals |
| Config | recorded prefix `1087...` | Full digest must be read from the originals |
| Wrapper index | `index.json`; differs from the former Docker cache index | Its descriptor list, not the old cache index `fd791...`, names the store target |
| Store target | the image descriptor inside `index.json` | Becomes the Docker/containerd image target and image ID after load |

The recorded prefixes are not identities. The first executable step is to
compute and compare the full values from the private originals. A missing
original marks this route `PENDING_PRIVATE_INPUT`, not passing and not failed.

The former cached Node index is historical. The archive was exported through a
different wrapper, so its `index.json` and store-target descriptor can differ
from the cached index. Containerd's OCI importer returns the wrapper index for
walking. Moby's `LoadImage` does not set `WithIndexName`, so the image records
it creates target the descriptor **inside** `index.json`, not the wrapper
digest (containerd client import lines 208-236 and Moby `LoadImage` lines
321-413 in the reviewed commit). Recovery must therefore bind both identities
separately:

- `archive_sha256` and `archive_size`;
- `wrapper_index_digest` (SHA-256 of the exact `index.json` bytes);
- `store_target_digest`, size, media type and platform (the descriptor that
  becomes the image target/ID);
- `selected_manifest_digest` and size (the platform manifest below the store
  target when it is an index, or the target itself when it is a manifest);
- `config_digest`, platform fields and ordered `rootfs.diff_ids`;
- every layer's compressed digest, size, media type and DiffID;
- the set of all tar blobs and their reachability from the wrapper/store graph.

The old cache index may be mentioned as provenance, but it must not be required
to equal either the wrapper or the store target. Conversely, the selected
manifest and config must match the fixed base commitments used by the held
Control reader; neither the wrapper nor the store target index is the base
identity. A store target index digest must not be reported as the config or
manifest digest.

## 3. Preconditions

Every precondition is required. A failed or unknown precondition stops before
the first daemon write.

| ID | Precondition | Completion evidence |
| --- | --- | --- |
| P1 | Private originals restored from the approved channel | Archive and `ACTUAL-REVIEW-v1.json` reopen as regular, non-symlink files; parent is private |
| P2 | Archive is the reviewed original | Mode 0600; size 426,102,272; SHA-256 exactly `d159f5d...`; hash rechecked after preflight |
| P3 | Offline layout and content preflight passes | Section 4; canonical private result with every computed digest and the blob graph |
| P4 | Target store and collision state are known | `desktop-linux`, containerd/overlayfs, baseline images/containers, no matching tag or target digest; collision resolved by exact target or refusal |
| P5 | Space is sufficient and measured | Host free space, `docker system df`, VM disk state; import budget and post-import bound recorded before the write |
| P6 | Daemon is quiescent | No concurrent pull/build/load/prune; operator confirmation; baseline rechecked immediately before load |
| P7 | Operator decision is explicit | Scope, exact operations, budgets, evidence root, cleanup authority and refusal conditions recorded privately |
| P8 | Current endpoint and startup identity are rebound | Daemon ID/version/API and peer association freshly observed; old v4 receipt not reused |

P4 and P6 are especially important for cleanup. `docker image prune -a`
removes all unused images and all `moby/prune.images` leases. On a shared
daemon this is only acceptable when the operator has authorized that exact
operation and the run can prove no unrelated image or concurrent operation is
at risk. A daemon with an empty baseline is not by itself a quiescence proof.

## 4. Offline preflight (no daemon writes)

Run from a private 0700 run directory with the archive opened read-only. The
preflight must be reproducible and must not extract layer payloads to disk.

1. **File identity.** `shasum -a 256` (macOS) or `sha256sum` (Linux) equals
   `d159f5d...`; `stat` size equals 426,102,272; `lstat` shows a regular file,
   mode 0600, no symlink; parent and run directory are private.
2. **Tar safety and closure.** List the tar without extracting. Reject absolute
   paths, `..`, duplicate member names, symlinks/hardlinks/device nodes, and
   members outside `oci-layout`, `index.json` and `blobs/sha256/`. Count blob
   members; the recorded shape is 14 blobs. Every blob must be reachable from
   the wrapper/store-target graph (wrapper index, selected manifest,
   config, layers, attestations) or be explicitly declared and reviewed; an unreferenced blob
   is a refusal, not an allowance.
3. **Layout and store target.** `oci-layout` version is `1.0.0`;
   `index.json` parses as an OCI index. Compute its SHA-256 as the wrapper index
   digest; do **not** require the wrapper to exist as a `blobs/sha256/...`
   member, because OCI layout export writes it only at the archive root. Select
   exactly one non-artifact `linux/amd64` descriptor from `index.json`, require
   its blob to exist with matching size, and treat it as the store target. If
   the store target is an index, descend only through its declared child
   manifest. Record the wrapper digest, store target and selected manifest.
4. **Manifest and config.** The selected manifest digest and size match its
   blob; media type is OCI or Docker manifest; the config descriptor resolves;
   the config parses; `os=linux`, `architecture=amd64`; exactly eight ordered
   `diff_ids`; no duplicate or missing layer.
5. **Layers and DiffIDs.** For each layer, the compressed digest and size match
   the tar member and descriptor; the decompressed stream hashes to the exact
   ordered DiffID. Support only the codecs accepted by the existing reviewed
   reader (gzip or uncompressed); an unknown codec is a refusal. Do not extract
   or execute payloads.
6. **Existing verifier use.** The repository already has
   `phase6security.ReadOCIArchiveDocuments` and
   `phase6security.VerifyOCIArchiveLayers` for raw descriptor and layer
   checks. Their bounds (0600, archive ≤ 8 GiB, layer ≤ 2 GiB, gzip or
   uncompressed) and their scope (selected documents/layers, not whole-index
   closure or unreferenced blobs) must be stated in the result. The preflight
   adds the closure and count checks; it does not relabel the existing verifier
   as a full OCI conformance check. `ReadOCIArchiveWrapper` implements the
   pinned archive SHA/size and unique store-target selection, including the
   target blob hash; it does not enforce whole-blob closure or config/layer
   semantics.
7. **Canonical result.** Write a private 0600 result containing the archive
   identity, wrapper digest/store target, selected manifest/config, layer table, blob count,
   reachability result, tool/source revision, UTC `observed_at` and a per-layer
   `media_type`/`digest`/`size` table. Reopen and hash the result.
   `tools/oci-recovery-preflight` emits this held result to stdout; redirect it
   to a private 0600 file. Independent review is required before the import
   decision.

For the single-platform BuildKit export with an attestation, set
`archive_format` to `buildkit-oci-export` and pin the archive SHA-256, size,
platform, target index, selected manifest, config, blob digest set and
count, and runtime layer count. Use a new private result directory. The
outer index points to a nested OCI index. Its single runtime manifest is
selected by platform, and its single attestation is bound to that manifest.
The reader verifies the archive member closure and attachment hashes. The
CLI also checks the runtime layer hashes and DiffIDs and records the
result as held.

A synthetic two-shape OCI fixture exercises the manifest-target and index-target
document paths with an OCI-layout wrapper present. `ReadOCIArchiveWrapper`
implements the wrapper-to-target linkage: it takes caller pins for the archive
SHA-256 and size, requires a platform-bearing unique store target, verifies the
target blob hash, and for an index target selects exactly one platform
manifest. It never returns the wrapper as the image identity. Its tests cover
both shapes, wrong pins, bad layout, missing/tampered target,
ambiguous/non-image/artifact-only descriptors, missing platform, duplicate
JSON/blob/member, symlink/hardlink and unsafe paths, plus declared-platform
selection and index-target manifest-selection refusals. The returned target and
selected-manifest digest are descriptor/blob-bound, not config- or
layer-verified; the existing descriptor-chain and layer verifiers must still
run on the selected manifest. This is component evidence only, not archive
correspondence, publisher proof or runtime admission. Whole-blob closure is now
available only through the caller-pinned exact blob set; extraction and the
private archive's actual correspondence remain open.

The operator command is read-only and does not open Docker:

```text
go run ./tools/oci-recovery-preflight
{"archive":"/private/image.oci.tar","archive_sha256":"sha256:...","archive_size":426102272,
 "platform":"linux/amd64","expected_target_kind":"oci_manifest",
 "expected_target_digest":"sha256:...","expected_selected_manifest_digest":"sha256:...",
 "expected_config_digest":"sha256:...","expected_blob_count":14,
 "expected_blob_digests":["sha256:...","sha256:..."],"expected_layer_count":8,
 "result_directory":"/private/new-preflight-result"}
```

The expected fields are optional individually but should all come from the
private actual-review record; an empty field is not checked. Providing the full
`expected_blob_digests` set makes the tool require an exact blob closure and
emit `classification=oci-layout-archive-preflight-only`; omitting it emits
`...-partial` with `blob_closure_pinned=false`. The tool verifies the wrapper,
target blob, descriptor chain, config, layer count and every layer digest/DiffID,
then emits `admission=held-not-a-permit` and explicit non-claims. When
`result_directory` is supplied, it must be a new directory under a 0700 parent;
the tool writes `preflight-result.json` 0600 with fsync, reopens/hashes it, and
emits `result_path`/`result_digest`/`result_size`; any failure removes only the
created files/directory. It runs under a 2-minute local bound and has no network
or Docker access.

For the verified Containerd export, select `archive_format=containerd-export`
and provide every expected identity, the exact blob list and a new private
result directory. The image and its one platform-less attachment must be the
only descriptors of the OCI index. The attachment must be linked by
`io.containerd.manifest.subject` to the selected image and contain an
unknown/unknown config and two in-toto payloads. The payloads are checked as
opaque bytes. The optional-in-OCI but required-on-this-route regular
`manifest.json` must contain one entry with the same config and ordered layer
paths and no tags. Other members and nonzero trailing data are rejected.
The caller confirms the fixed archive SHA-256, size and permissions again after
preflight.

## 5. Target store and space analysis

Live read-only facts on 2026-11-28 (Asia/Shanghai):

| Fact | Observed value |
| --- | --- |
| Docker context | `desktop-linux`, endpoint `unix:///Users/echo/.docker/run/docker.sock` |
| Server | 29.9.3, API 1.56 |
| Daemon ID | `6acb9676-496e-485d-8c35-353e5116f38d` |
| Storage | containerd snapshotter/overlayfs; root `/var/lib/docker` |
| Images/containers/volumes | 0 / 0 / 0 |
| `docker system df` | 0 B for every class |
| Host free space | about 358 GiB |
| Docker Desktop VM disk | 460 GiB logical, about 10 MiB allocated at observation |
| Host architecture | `aarch64`; archive is `linux/amd64` (emulation required for execution, not for unpack) |

Space is not the limiting factor on this host, but the budget still needs a
bound. The archive is 426,102,272 B compressed; the recorded streamed expansion
is 1,161,345,536 B. Containerd keeps the compressed blobs and unpacked
snapshots, so the import footprint can exceed either number. Use a measured
bound: before the write, require at least 2 GiB of free store space and at least
4 GiB of host free space; after the write, `docker system df` must be at most
the measured baseline plus 2 GiB. A larger observed footprint is a stop, not an
invitation to raise the bound after the fact.

Name collision is data-dependent. Read the archive's ref annotations before
the write. If the archive declares a tag, require `docker image inspect
<tag>` to be absent or to resolve to the exact expected target; never overwrite
a different target. If it declares no name, the load creates a dangling image;
use the computed store-target digest and do not invent a tag. A tag added after import
for the finite probe is a separate, recorded mutation and must be removed in
cleanup.

## 6. Import run and budgets

Proposed bounded material-preparation budget, subject to the operator decision:

| Stage | Capture | Worker | Owner | Notes |
| --- | --- | --- | --- | --- |
| Offline preflight | 30 s | 120 s plan | private run | Hash + 1.16 GB decompressed read; no daemon |
| Import + unpack | 180 s | 268 s | 270 s | Consistent with the prior export envelope; a timeout is sealed and not raised in place |
| Finite sys observation | 10 s | 88 s | 90 s | Original budgets, unchanged; separate run identity |

Containerd's archive importer treats a tar containing `oci-layout` version
`1.0.0` and `index.json` as an OCI layout and ingests its blobs; it does not
require the Docker `manifest.json` format
(`vendor/github.com/containerd/containerd/v2/core/images/archive/importer.go#L58-L144`
at the reviewed commit). The preflight must therefore keep the archive as an
OCI layout; flattening it to a Docker archive changes the descriptor graph and
would need its own review.

The import command shape is:

```text
DOCKER_CONTEXT=desktop-linux \
DOCKER_HOST=unix:///Users/echo/.docker/run/docker.sock \
  docker image load --platform linux/amd64 --input <private-archive>
```

Requirements:

- Pin the endpoint explicitly; do not inherit an ambient context, proxy, TLS
  directory or credential helper.
- Do not use `--quiet`: the raw progress stream is part of the evidence.
- Start a new run ID and a private 0700 run directory; raw stdout/stderr are
  0600 and bounded, with exit code, signal, start/end time and reap recorded.
- On timeout or cancellation, signal the owned process group, reap it, preserve
  the partial output, mark the run `INCOMPLETE` and do not retry the same
  identity. A later attempt needs a new run ID and a fresh operator decision.
- Do not concurrently pull, build, prune, load or remove images. Record the
  baseline immediately before the load.
- `--platform linux/amd64` is explicit because the host is arm64. Without it,
  the daemon may import the image but not unpack the amd64 platform; exit 0
  would then say nothing about the platform the sys route needs.

The reviewed source is Moby commit `0367cbeb49b9d98cb0b4f51e95f7b54b4803e76c`.
That commit is the documented version-matched source for the earlier 29.9.2
observation, not a proven byte match for the current 29.9.3 server. The lease,
prune and unpack behavior above is taken from that reviewed source and must be
rechecked against the actual 29.9.3 source before the decision is treated as
binding for this endpoint. The cited files are under the frozen commit tree
`https://github.com/moby/moby/tree/0367cbeb49b9d98cb0b4f51e95f7b54b4803e76c/daemon/containerd/`.

## 7. Post-import checks

A successful CLI exit is only a start. Require all of the following:

1. **Store identity.** `docker image inspect` on the computed **store target**
   digest returns exactly one image. Record `Id`, `RepoDigests`, `Os`,
   `Architecture`, `RootFS.Layers`, size and the API's selected-manifest field.
   The store-target digest, selected manifest digest, config digest, platform
   and ordered DiffIDs match the preflight. The wrapper index digest is a
   separate content record, not the image ID; a tag fallback, a substituted
   config or a different selected manifest is a refusal.
2. **Inventory delta.** Exactly one image was added; container/volume/network
   counts are unchanged; `docker image ls --digests --no-trunc` matches the
   expected store-target identity. Do not require a separate image record for
   the child selected manifest; read it from the store target's inspect
   projection instead.
3. **Unpack check.** Create a container from the exact imported identity with
   `--platform linux/amd64 --pull=never --network none` and a run label, do
   not start it, inspect it, then remove it. A create failure after a load exit 0
   is a failed import (the daemon logs but does not return the unpack error).
   This check creates no process and removes the exact container. If the image's
   configuration cannot be created without a command, use the API's create path
   and record the exact argument; do not fall back to starting the image. A
   passing create is supporting evidence; the definitive unpack and runtime
   proof remains the separate finite sys execution.
4. **No sys claim.** The Python/loader/SSL/default-CA execution belongs to the
   separate finite sys observation under 10/88/90. This proposal does not
   execute the image or report a Python/CA result.

## 8. Interruption reconciliation

Record the observable state before deciding anything:

1. Recheck `docker image ls --digests --no-trunc` and `docker image inspect`
   for the store target; read its selected manifest and config projection.
   A partial import may have content but no image record, or an image record
   with an unpack failure.
2. Check `docker ps -a --filter label=<run>` and the volume/network lists for
   run-labelled resources. The import itself should create none; a create-check
   container must be removed by exact ID.
3. If the exact image record exists, remove it by exact ID/digest with
   `docker image rm` (no broad pattern). If removal reports a conflict, do not
   force another image or prune unrelated resources; record the conflict.
4. If the load was cancelled or its completion is unknown, the cancellable
   lease may remain for up to eight hours. There is no public API to list a
   single lease. The reviewed `docker image prune -a -f` path deletes all
   `moby/prune.images` leases and then unused images. Use it only when P6
   quiescence and the operator's prune authorization hold; otherwise record
   `lease_state=unknown/residual` and refuse an exact-zero claim.
5. Recheck `docker system df`, image/container/volume/network counts and host
   free space against the baseline. `docker image rm` removes records; content
   and snapshots are GC-driven, so a non-returning store size is a documented
   residue even when inspect already returns 404.
6. Seal the run with the raw stream, the reconciliation commands and outputs,
   a final disposition (`PASS_MATERIAL_ONLY`, `INCOMPLETE` or `FAILED`) and the
   exact cleanup state. A missing or unreviewed file makes the disposition
   unavailable, not successful.

A restarted daemon does not make the cleanup deterministic: the lease lives in
containerd metadata and expires by wall clock. Waiting eight hours is not an
acceptance strategy; it is only a fallback when the operator declines the prune.

## 9. Exact acceptance and non-claims

`PASS_OCI_RECOVERY_MATERIAL_ONLY` requires P1–P8, the offline preflight, a
naturally completed load within budget, the post-import identity and unpack
checks, exact cleanup to the measured baseline (or an independently accepted
residue disposition), raw private evidence and independent review. It does not
mean any of the following:

- the image was executed, or Python/SSL/default CA works;
- the sys route's allow/deny, Privileged/UID/GID/network/cleanup gates pass;
- the held Control candidate is supply-admitted, source-authenticated or
  publisher-verified;
- the Scanner supply or verifier recipe is admitted;
- the full Profile, the three Provider commands or the fixed 16 scenarios pass;
- Slice 6 or Phase 6 advances beyond **5/15**.

The finite sys observation is a separate run ID, a separate decision and the
original 10/88/90 budgets. The 16-scenario gate requires the full revised
topology in one run with raw receipts and independent acceptance; recovering
one image does not close any scenario.

## 10. C2 material cross-use

The retained amd64 archive does not match the current Control C2 arm64 base
manifest or config. Use the separately pinned arm64 originals recorded in the
[old-machine checkpoint](../STATUS.md#old-machine-continuation-checkpoint-2026-11-28).
For a separate archive with an applicable platform and matching C2 pins, the
extraction and held correspondence route is:

- use `tools/oci-base-extract` with the pinned archive SHA/size, platform,
  C2 manifest/config pins and a new private output directory; it creates
  `base_manifest.json` and `base_config.json` as 0600 files in a 0700
  directory and refuses overwrite or pin mismatch;
- compute/recheck their full digests and compare them with the C2 pins held in
  the private input record;
- run `go run ./tools/control-source-review -base` with canonical
  `InheritedBaseInput` JSON (base manifest/config paths and pins, candidate
  archive/kind/digest, selected/config pins and platform); it invokes
  `ReviewInheritedBaseCorrespondence`;
- retain the result as held correspondence only.

This can advance C2's fixed-base material check independently of sys admission,
but it does not authenticate a publisher, signature, source tree or current
vulnerability coverage, and it does not grant ordinary Manifest, ImageSupply or
Store admission. If the extracted digests do not match the C2 pins, the
extraction is not a C2 input and must be preserved as a mismatch, not repaired
by editing pins.

The Scanner route is independent of this archive. Its missing
`golang.org/x/sys v0.35.0` / `golang.org/x/crypto v0.41.0` inputs and the
held verifier recipe remain blocked on their own private materials,
authorization, execution and fresh vulnerability coverage.

## 11. Operator decision request

The minimum decision needed before any write is:

1. Approve importing the exact archive (SHA `d159f5d...`, 426,102,272 bytes,
   `linux/amd64`) into the existing local nonproduction `desktop-linux`
   daemon, with `docker image load --platform linux/amd64`, the 180/268/270
   material budget and a new run ID.
2. Approve the unpack create/inspect/remove check using the exact imported
   identity and a run label.
3. Approve exact `docker image rm` of the imported store target (and any
   separate tag/reference the run added) after the check.
4. Approve, conditionally and only if the load is interrupted or residue
   remains, `docker image prune -a -f` under P6 quiescence, or explicitly
   decline it and accept a recorded lease/residue disposition.
5. Confirm the private evidence root, the independent reviewer and the fact
   that this decision does not authorize a pull, build, push, deployment, sys
   execution or any Slice 6 scenario acceptance.

If any item is not approved, the correct disposition is to leave the material
held. The absence of an approval is not an approval by silence.

## 12. Reproduction commands for the live baseline

The read-only facts in Section 5 were captured on 2026-11-28 with:

```text
D=/Applications/Docker.app/Contents/Resources/bin/docker
$D version --format 'client={{.Client.Version}} server={{.Server.Version}} api={{.Server.APIVersion}}'
$D info --format 'id={{.ID}} driver={{.Driver}} root={{.DockerRootDir}} images={{.Images}} containers={{.Containers}} os={{.OperatingSystem}} arch={{.Architecture}} kernel={{.KernelVersion}}'
$D system df
$D image ls --digests --no-trunc
$D context ls
df -h /System/Volumes/Data
du -h ~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw
stat -f 'size=%z blocks=%b' ~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw
```

Observed: client/server 29.9.3, API 1.56, daemon ID
`6acb9676-496e-485d-8c35-353e5116f38d`, driver `overlayfs`, root
`/var/lib/docker`, zero images/containers/volumes, zero `system df` bytes,
`desktop-linux` at `unix:///Users/echo/.docker/run/docker.sock`, about 358 GiB
host free, and a 460 GiB logical Docker Desktop VM disk with about 10 MiB
allocated. These are point-in-time observations, not a daemon authentication,
quiescence proof or capacity reservation.
