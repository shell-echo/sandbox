# Phase 6 local role candidate recorder

This operator-only path records one already-built, digest-addressed Docker
image for a reviewed Slice 6 role deployment. It is a
`local-candidate-non-release` input to the same-host security gate, not a
published image, signature, SBOM, provenance receipt, running-role observation,
or production admission.

Use a clean, committed checkout. Ordinary ARM64 roles use Go 1.27.5 and the
fixed five-package Alpine ARM64 base from `Dockerfile.tls-agent-arm64`.
The AMD64 recipe and older Control targets use Go 1.26.8. For a preflight
that also needs Go 1.26.8, keep it on `PATH` and set
`SANDBOX_RUNTIME_PHASE6_GO1275` to the absolute path of the verified Go 1.27.5
executable. This option selects the compiler for the shell build, source
check and executable rebuild. A standalone invocation can select the exact
version through `PATH`. The independent Break Glass operator still uses
Go 1.26.8 with its own toolchain digest.

Build a selected target with
`profiles/phase6/local-role/build.sh <platform> <target>` and use its printed
`image=sha256:...` value. Create a private mode-0700 directory outside the
checkout, then run:

```bash
go run ./cmd/record-phase6-local-role-candidate \
  -source-root /absolute/clean/checkout \
  -deployment product-runtime \
  -platform linux/arm64/v8 \
  -image sha256:EXACT_LOCAL_STORE_DIGEST \
  -output /absolute/private/directory/product-runtime.json
```

The recorder requires the exact reviewed deployment→build-target mapping. It
does not accept an image tag, pull, rebuild, publish, sign, or prune. It creates
one stopped, networkless Docker observation container, reads its selected
platform manifest, saves a private OCI archive, checks its config and ordered
layers, independently rebuilds and byte-compares the executable, removes the
exact observation container, then creates two exclusive 0600 files:
`product-runtime.json` and `product-runtime.json.oci.tar`. A failure does not
issue a valid manifest. The manifest binds clean source inputs, image/selected
manifest/config descriptors, archive and rootfs chain, binary and build
context. Its loader recomputes those claims from the retained archive and
checkout; it rejects dirty source, tampering, wrong mode, unknown or duplicate
JSON members, and digest drift.

The complete Slice 6 gate must still inspect each final running role container,
retain separate raw Docker receipts, exercise all reviewed topology/scenarios,
and prove exact cleanup. Reusing one role image for multiple reviewed
deployments does not collapse their independent runtime or security checks.
The opt-in Slice 6 input preflight expects all such manifest/archive pairs in
one otherwise empty private 0700 directory selected by
`SANDBOX_RUNTIME_PHASE6_SLICE6_ROLE_CANDIDATES`. It reopens every pair from the
clean checkout and requires exact coverage of the profile's distinct local
role images; missing, extra, duplicate, cross-target and profile-drifted
candidates stop before topology side effects. The Desktop candidate uses its
separate manifest path and is not accepted as a role candidate.

## Profile v2 dedicated TLS agent recipe

The two ARM64 deployments `provider-docker-control-tls-agent` and
`provider-artifact-scanner-tls-agent` use the same workload TLS agent build
recipe. Their Profile identities, subject delegations and private config
volumes are distinct. Use the [dedicated ARM64 Dockerfile](../profiles/phase6/local-role/Dockerfile.tls-agent-arm64)
with the existing private Buildx OCI export path. Select target `fd-loader`
and role label `workload-tls-agent`. Build `./cmd/workload-tls-agent` and
`./cmd/phase6-fd-loader` from the same clean source with Go 1.27.5 and the
existing offline role build flags. The fixed Alpine manifest comes from the
verified local OCI layout under the registry-denial source policy. The
export retains minimal BuildKit provenance for independent readback.

The December 9 export binds its original source revision `46706093`
and the byte-identical private recipe. For current source supply, reopen
the OCI and compile both files again, then bind the selected manifest,
config and each deployment to the same Profile v2 source. Formal supply
and runtime acceptance still require their respective gates.

## Profile v2 Scanner recipe

Build `./cmd/provider-artifact-scanner` from the clean shared source with
Go 1.27.5 and the existing offline role build flags. Stage the resulting
Linux ARM64 executable as `role` beside the dedicated Scanner Dockerfile.
Set `VCS_REF` to the full revision used for that build. Resolve its pinned
ClamAV 1.4.7 ARM64 manifest from the verified local OCI layout, using the
BuildKit policy that denies registry image sources. The added layer contains
the single role executable. [Scanner Dockerfile](../profiles/phase6/local-role/Dockerfile.scanner-arm64)

The container entrypoint starts Scanner directly. At launch, use the
Profile's numeric UID and GID explicitly. The Profile and launch configuration
supply bounded stdin and the private tmpfs. Mount the exact three verified
rule originals read-only at
`/var/lib/clamav`. Bind their manifest to the selected engine and the actual
configuration digest. Verify the inherited layers, effective role bytes and
complete vulnerability scan on the composite OCI. The actual loaded set
and the role's full Profile v2 startup still require live evidence.

Run `go run ./tools/control-source-review -v2-role-images` to reopen
the three original OCI archives from one common, clean source revision.
Its canonical stdin request has `control`, `dedicated_tls` and
`scanner` objects. The Scanner input binds the private archive path,
size, archive/index/selected-manifest/config/role digests, all nine
sorted blob digests, and the original ClamAV base manifest and config
paths. Supply the clean source checkout in the Control input. An archive
from an earlier revision must be checked against a clean checkout of that
revision.

The command derives four held deployment image bindings after checking the
ordered inherited layers and DiffIDs, the Scanner's direct entrypoint, and
the single executable added to the pinned engine. The request can also
include `scanner_rules` with `manifest`, `manifest_digest`,
`current_check_receipt` and `rules_directory`. The command reopens the
rule files and the pinned current-check receipt, verifies their freshness
using the runtime verifier, and matches the rule snapshot to the selected
engine. The rule binding accepts the full reviewed revisions
`f71ce41304ffc8871d1d4aef991823b4e3c98aef` and
`23b3ec9ccf78e8c49cde1aa786d9ddbfc5d96073`. Both generated the pinned
ClamD configuration and reopened the same original rule snapshot. Run
the verifier from the branch containing the source binding. Set
`control.source_root` to the separate clean checkout used to build all
three images. Re-derive the configuration binding before adding a new
role revision. Use the image and rule originals in the Profile v2 freeze.
Retain authenticated acquisition, vulnerability coverage, actual mount
and ClamD loaded-set evidence for the respective acceptance gates.

With `scanner_rules` present, the same request can include `profile`, the
absolute path of a canonical held Profile v2 file in private storage.
The tool checks the existing full field chain and trust-v4 bootstrap, then
matches all four deployment image identities, the Scanner rule manifest,
the Control public key, and the Control and its TLS agent executable
claims against the reopened originals. All eight Control bootstrap launch
declarations must name the same source revision and tree. The response
records the checked Profile digest, rule storage ID and declared Source
Intent and seal digests. Physical backing, actual seal bytes and the
running container graph have separate checks.

To check the retained storage documents with the Profile, also supply
`control_storage` with the private paths `source_intent` and `seal`.
Use the canonical pre-seal Source Intent and the exact bytes of
`backend.json` retained from that namespace. Stage each retained file
as a mode-0600 private file under an operator-owned mode-0700 directory.
The tool holds all three
originals during review and checks the separate intent and seal digests.
It uses the Store's seal decoder to match the namespace, loop device,
GID and backing size. Successful review includes `verified_seal_digest`.
The live Store checks the backing inode, loop attachment and mount.

Use `go run ./tools/control-source-review -v2-freeze` with the same
canonical request to generate a held Profile v2. The `profile` path then
selects a canonical topology draft with an empty `profile_digest`.
Supply the original images, `scanner_rules` and `control_storage`.
The draft carries the topology, the original Source Intent and seal pins,
and the eight trust-v4 launch entries. The builder fills the four image
bindings, rule manifest digest, Control public-key pin, the Control and
Control TLS-agent startup file digests and their source identities. It
calculates the Coding resource budget and checks the full field chain.
Conflicting values in the draft cause refusal.

Capture stdout as a new private mode-0600 file. Stdout contains the exact
canonical document with no added newline. Use `-v2-role-images` with
that file to reopen the same original inputs for subsequent review. The
live gates still require the actual runtime identities and evidence.
