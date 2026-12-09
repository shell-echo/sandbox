# Scanner supply candidates and source-route decision

Updated: 2026-12-09. Status: fixed-two-signature/required-S design candidate
reviewed, inactive. Current key/publisher authority, revocation and trusted
verifier admission remain unestablished; official pages are material leads only.
No signature math or runtime acceptance. Phase6 **5/15**, Slice6 step2.

## December 9 ClamAV 1.4.6 package route

The upstream ARM64 RPM, ARM64 DEB and source tarball use SHA-1 in their
detached signatures. Independent parsing verified the three original
packets. The existing hash policy refuses these fixed signature inputs.

The Debian Bookworm-security `1.4.6+dfsg-0+deb12u1` candidate is held.
Ten issues rated High by Cisco appear as affected for Bookworm in the
Debian tracker. ClamAV 1.4.7 and Debian `1.4.7+dfsg-1` are fixed-version
leads pending operator selection and exact supply review.
[Current disposition](../STATUS.md#december-9-clamav-candidate-vulnerability-and-rule-route)

The separately recovered 1.4.7 upstream ARM64 DEB and source signatures
also specify SHA-1. The Forky candidate has exact Release, ARM64 and
source index, daemon, library and descriptor originals. Its ordinary
archive signatures declare SHA-256. Use its own signer authority and
policy review if selected. The ARM64 library imports `GLIBC_2.39`,
which requires a new compatible base and verified dependency closure.
[1.4.7 materials](../STATUS.md#december-9-clamav-147-candidate-originals)

Alpine 3.24 community now has exact `1.4.7-r0` daemon, library, FreshClam
and clamdscan originals. The two repository indexes and four packages
passed independent APKv2 signature and payload readback. The current DB
maps the ten named fixes to this version in its Alpine 3.24 bucket.
Continue with scope-specific publisher and APKv2 hash policy review,
exact stable base and dependency closure, install hook effects and the
full installed-image scan. The Forky scan needs a proven mapping from
its detected `forky/sid` version to the available `debian 14` data.
[Current package evidence](../STATUS.md#december-9-forky-base-and-alpine-324-clamav-packages)

The exact Alpine 3.24.4 ARM64 base now has signature and source-to-layer
data correspondence. The 29 candidate APK originals cover the six planned
base upgrades and all seven High fix versions from the fresh base scan.
Independently establish the release key scope, APKv2 signature policy and
operator execution decision, then validate the native installation and
the effective OCI's vulnerability coverage.
[Base and dependency evidence](../STATUS.md#december-9-alpine-3244-base-and-complete-candidate-apk-originals)

The current InRelease, complete ARM64 and source indexes, daemon DEB
and source descriptor are retained. Each retrieved object matches
its parent declaration. The daemon DEB contains the ARM64 ELF at
`/usr/sbin/clamd`. Independent readback matched the two Release issuer
claims to the Bullseye and Bookworm security signing subkeys in the
published Debian FTP certificates. Establish signer authority and state
and admit a verifier before signature verification. The complete dependency
closure, base, scan and rule inputs remain required.
[Current records](../STATUS.md#december-9-bookworm-security-clamav-materials)

### Current Release signature policy design

Independent review accepts the design for the December 9 Release original
with SHA-256 `f3395d3be4e86690064f5978c27e025c19deb659adf45bbf9b116a922db364d9`.
The design requires both packets to verify. The Bookworm security subkey
alone fulfills the proposed publisher role. The Bullseye signing subkey
must independently pass its own key and signature checks. Match by full
authenticated key pairs and exact packets. Apply the existing authority,
binding, algorithm, expiry and revocation criteria to both pairs, and
check trusted time and rollback state for this suite. The declared
freshness interval ends December 16 at 03:17:18 UTC. The design remains
inactive pending those inputs and the allowed verification environment.

### Alpine verifier installation design

Independent review found an offline BuildKit installation phase conditionally
feasible for the ARM64 `gpgv 2.5.22-r0` candidate. Resolve the exact package
set from an authenticated edge APK index and verify the selected ARM64
carrier, installer, package sources, keys and dependencies. Include the
actual solver, providers and `install-if` behavior. The older 37-package
`gpg` proposal omits `apk-tools` and describes a different dependency root.

Run the reviewed install scripts and triggers inside a private, separately
authorized, network-disabled build snapshot. Seal the installed filesystem
as an OCI and read back package, file, ownership, loader, library and helper
correspondence. Use fresh full vulnerability coverage at each applicable
stage. The later verifier runs with read-only inputs and root, a writable
`noexec` temporary area, no network, no capabilities and a non-root UID.
Require per-packet machine status and independently authenticated key state
for actual Release verification. The nine package originals and static
installer now pass offline signature and payload correspondence. The
reviewed v2 Dockerfile uses the native solver with a signed local index and
an empty install root. It places the installer in the build stage and sets
the verifier image to UID/GID `65532:65532`. Build entry, complete scan
coverage and effective runtime evidence remain open.
[Actual material checks](../STATUS.md#december-9-alpine-verifier-material-closure)

## Current execution route (2026-10-30)

Use the [closure-routing table](product-v1-phase-6-delivery-and-handoff.md#slice6-closure-routing-2026-10-30)
for the next action. The two-signature/required-S proposal below stays inactive;
Alpine GPG stays a preferred HELD material route. The bounded whole-path assessment
is HELD at full installed-root/scripts/ELF/helper execution, not at missing
copies of the37 proposed APK/12 source paths observed by metadata. No current
payload hashes or supply admission were inherited. For this verifier route,
do not resume native-nine, fresh-scan or source-fragment loops before the
full recipe passes feasibility review; fresh scans and all supply checks still precede actual execution.
The actual independent bootstrap authority and Scanner engine/rules still
need their named verification. Keep the existing Scanner fixed authority and all actual supply gates.
Earlier "next" statements are scoped to their dated research checkpoints;
this execution-order correction activates no signature policy or tool.

## Multisignature policy and S authority review (2026-10-30)

Independent review accepts an inactive design candidate scoped to the exact
34770B/two-packet Bookworm-security original. Both packets must eventually pass
individual signature and applicable key/binding/algorithm/time/revocation checks;
only independently authorized exact S can fulfill the proposed publisher role.
Packet0 cannot replace missing/bad S or gain publisher authority from good math.
This is an extra conservative project choice, not a rule imported from RFC,
APT or an existing Contract. It creates an explicit packet0 dependency and
availability cost: independently authenticated key source and applicable state
are still required even though packet0 is not the publisher root.
Other originals or rotations require another scope/policy review.

All packets and per-packet machine status/error frames must remain bound to
the exact source and payload. Natural verifier exit0 alone cannot prove both
were evaluated. Missing/uncertain inputs stay HELD during investigation and
never grant permission to run; unsupported actual admission semantics remain
fail-closed. Qualified BAD or proved impermissible state in either packet fails
the proposed two-valid rule. Neither packet order nor another good signature
provides fallback. No active signer allowlist, trust root or acceptance changes;
the five certifiers/13 certificate statements are not all publisher roots.

Twelve separately reviewed official provider observations support only material
declarations. The [FTP key page](https://ftp-master.debian.org/keys.html) has one
strict same-line full-fingerprint match to P's Bookworm-security purpose and
explicitly calls for other verification; it does not authenticate S.
[APT Signed-By documentation](https://manpages.debian.org/bookworm/apt/sources.list.5.en.html)
is reference semantics for explicit key scope, not this project's Contract or
a source of implicit all/any-signature rules. No ambient key/subkey defaults
are adopted and Date/Valid-Until/clock checks are not disabled.

The Bookworm2023.3+deb12u2 and2025.1 source directories each display the named
security add-input in active lists; their removed lists and version labels
do not prove current key authorization or non-revocation. The
[2025.1 Makefile](https://sources.debian.org/src/debian-archive-keyring/2025.1/Makefile)
declares separate active/removed and per-key construction/install targets.
It was not executed and no installed keyring or key payload was observed.
Directory names, displayed sizes and installation targets do not bind those
inputs to the retained raw certificate or authorize combining trust rings.

The current source dossier therefore keeps P-to-S/independent unhashed inner19
unverified, packet0 independent key/state not established in the selected inputs, authority NOT_ESTABLISHED,
revocation UNKNOWN and verifier NONE ADMITTED. Trusted publisher/key provenance,
signing-time/current validity, trusted clock/anti-rollback and all original
tool supply/installation/helper/isolation/management gates remain unsatisfied.
The new material-input check covers5215 current pins, runtime1191/108/7 and the
previous326-file/11-directory sealed exact set; it is not native GET, signature,
freshness or supply acceptance. The old Release native FAILED and all earlier
refusals/failures remain unchanged. Old24 tests/VIEW were not rerun; the rejected new37 APK/12 source rehash
was never executed. No new validator, GPG, key import, scan, build or Docker runs.

Next independently recover/establish packet0's exact key-source lead and the
current S-path authorization/state inputs under this fixed candidate; the
Alpine verifier material route still remains HELD. This review does not supply
an independent operator signature or activate the future policy.
Private slice6-inrelease-multisig-authority-20261030-v1; existing mise, timers OFF.
Phase6 **5/15**, Slice6 step2; full topology16/formal acceptance and step4 open.


## Verifier bootstrap and InRelease declarations (2026-10-30)

Independent route review prioritizes the existing Alpine gpg2.5.22-r0 material
route, still HELD. Existing Wolfi carrier HIGH/source gaps and the added
OpenPGP/toolchain/ABI/supply cost of a new Go verifier make them unsuitable
shortcuts. No tool is execution-admitted. Rehashing37 APKs/12 sources was
explicitly rejected as no progress on trust and was not run; old materials
and all failures remain intact.

Keep three chains separate: the verifier's independently established distribution
authority, exact source/assembly/dependency/install/helper/runtime and fresh
complete scan evidence; Debian's authorized publisher/purpose/full-fingerprint
key chain; then authenticated Release/index/package identities. A verifier
authenticated only by the archive being checked is circular. Ordinary development
tool permission, an OS-crypto diagnosis or GPG exit0 is not verifier admission.
The existing native execution/isolation and Docker-management-authority gaps
remain; this data observation does not repair them.

Requirements depend on the eventually selected authenticated signer. A directly
authorized P signature does not require S or every third-party UID certification.
Using S requires the applicable P-to-S binding and an independently verified
inner19; the fixed certificate's inner19 is in outer18's unhashed area.
Publisher role, security/ordinary-archive purpose, signing-time and current
validity/rotation/revocation, trusted clock and clock rollback, Date/Valid-Until
and anti-rollback must remain explicit. Five certifier identifiers and13
certificate statements do not all have to become roots.

The new fixed34770B LF-only observer preserves raw cleartext without trimming,
dash-unescaping, CRLF canonicalization or signature-preimage construction.
It retains every signature packet and hashed/unhashed issuer declaration.
The literal legacy Hash header is a lexical profile boundary, not the source
of algorithm policy; CRC presence/parse/match is diagnostic, not authentication.
Covered broader legal forms are reported as UNSUPPORTED_PROFILE; other
out-of-profile input is rejected without deciding OpenPGP validity. Old certificate CRC gates are
unchanged. No signature math, key import, GPG/Go/Docker/scan/build runs occur.

The24 synthetic format methods pass under one new test identity: worker0.081055s/8,
parent complete0.132494s/10, entry3.456701s/90. The separate new original VIEW
passes within worker0.084710s/8, parent complete0.177676s/10, entry5.358457s/90.
Both retain parent action88,64KiB streams, two data executors, natural exit0,
complete current-input/census/sealed-set postchecks and unchanged source identity.
Test/view combined inputs are4889/4930; tests and code are frozen across VIEW.
Old dev32 identity refusal/native Release FAILED remains; only the new current
data binding uses dev33. Historical acceptance is not inherited.

Independent original-byte review confirms1132 decoded bytes and two ordered
v4/type1/RSA1/hash8 declarations, each with hashed full-FPR and unhashed keyID,
without issuer conflict or critical subpackets. Packet0 matches no full-FPR in
the selected graph catalog; packet1 claims S. These are unauthenticated claims,
not proof of actual signing identity, RSA strength or valid signatures.
No first/any/all-signature acceptance rule is selected. Packet0 must not be
ignored, called invalid or assigned a role from this observation.

Next independently decide multi-signature handling, including unknown/invalid
extra signatures and rotation/downgrade; then fix the required current authority
and key-material chain. S is a candidate path, not an allowlist. In parallel
the preferred tool route still needs its independent root, actual assembly/
install/helper/loader closure, fresh complete supply coverage and original
execution/management gates before GPG can run. Authority NOT_ESTABLISHED,
revocation UNKNOWN, verifier NONE ADMITTED; signature/supply/admission false.
Private evidence: slice6-verifier-bootstrap-path-20261030-v1; existing mise,
timers OFF. Phase6 **5/15**, Slice6 step2; full topology16, independent formal
acceptance and post-acceptance step4 remain open.


## Debian certifier source map (2026-10-30)

A bounded documentary investigation reuses the sealed verification graph and
preserved official FTP keys-page provider response. Strict same-line complete
fingerprint tokens match E6 to the Bookworm ordinary archive key, E7 to the
Bullseye archive key and E8 to the Bullseye security archive key. Exact spans,
source pointers and private identities stay outside Git. These are historical
identity/purpose declarations, not authenticated key originals or proof of
current authorization, freshness or non-revocation.

Two initial official pages, one FTP-team navigation followup and two general
Debian-domain queries add no exact E1/E2 correspondence. The navigation returns
the same homepage. The 2023 announcement excerpt identifies a sender and says
two FTP masters signed; it does not name those two signers or bind E1/E2. The
DD/DM key service is not archive authorization. No private fingerprint is sent
to search; no LDAP search, key payload recovery/import, GPG/RSA, preimage,
signature hash, verifier build, scan or container runs occur. Web-provider
observations are not native 10-second GET acceptance or authenticated originals.

Independent review covers the limited source claims and unresolved cases.
Complete current research inputs, runtime census and previous sealed exact set
are checked without modifying old indexes. No component or full-repository
tests rerun for this documentation-only stage. Previous failed/refused runs and
historical passes keep their original meaning. Authority NOT_ESTABLISHED,
revocation UNKNOWN, verifier NONE ADMITTED; signature/supply/admission stay false.

Next independently choose a noncircular verifier/bootstrap and the authorization
chain actually needed, then review exact official key endpoints and a new native
recovery identity. Five observed certifier identifiers do not mandate five trust
roots or justify importing every candidate. E1/E2 remain unresolved unless a
selected chain supplies an authenticated mapping. No evidence-reuse, gate,
quota or timeout change is authorized. Private root:
slice6-debian-certifier-source-map-20261030-v1. Existing mise, timers OFF.
Phase6 **5/15**, Slice6 step2; full topology16/acceptance/formalstep4 remain open.


## Fixed authority

On December 9 the operator selected **ClamAV 1.4.7** for Slice 6,
superseding the 1.4.6 version binding. The selected Alpine 3.24.4
ARM64 engine contains `clamav-daemon 1.4.7-r0`. Its runtime manifest is
`sha256:defc76bc983c6ecaf569dafdfa6283736c7bf4bb2d7305ee0341ae37d3761901`.
Startup requires the exact 1.4.7 version and the daily database version
from the verified snapshot.

Require complete authenticated engine, base, dependency and rule inputs,
full-image vulnerability coverage, actual loading of the official rule set
and an operator check no older than 72 hours. Scanner has limits of 4 GiB
RAM, 2 CPU, 64 PIDs and one scan. Runtime updates, unauthenticated TCP and
credential expansion remain forbidden. Bind `RuleManifest.EngineImageDigest`
to the independent engine OCI identity. The composite Scanner image has
its own identity. [Engine export and scan](../STATUS.md#december-9-scanner-engine-oci-export-and-vulnerability-scan)

## Debian verification-object graph (2026-10-30)

This source-bound design snapshot projects the prior fixed certificate's
untrusted declarations. It creates no keyring, signer allowlist or operational
trust. The original11873B certificate and all old manifests/receipts remain
unchanged; prior38 tests are not rerun or claimed as new tests.

| Actual statement positions | Declared candidate | Future object reference | Current material/status |
| --- | --- | --- | --- |
| Outer1–5, type1F | P | P | Candidate body present; verification NOT EXECUTED |
| Outer7, type13 | P | P + raw UID6 | Candidate body present; verification NOT EXECUTED |
| Outer8–12, type10 | E6/E7/E8/E1/E2 | P + raw UID6 | Five candidate key bodies absent from selected certificate |
| Outer14, type18 | P | P + S | Candidate body present; verification NOT EXECUTED |
| Embedded19 in outer14 | S | P + S, separate signature fields | Candidate body present; verification NOT EXECUTED |

Revoker-first aliasesE1–E5 name five distinct deprecated declarations.
The certification candidates addE6–E8 and overlapE1/E2; there are8 external
identifiers, but only5 are claimed certifiers of the present UID statements.
E3/E4/E5 have no signature statement in this input and must not be promoted to
mathematical signers or trusted roots. Availability is scoped to selected input
bytes, not a claim that no matching material exists anywhere on the computer.
Aliases are not authenticated FTP-master/Bullseye role assignments.
The runtime broker/general issuer set is unchanged.

The inner body is at outer14's unhashed subpacket32, ordinal1 within that area.
The outer hash excludes those bytes: future outer18 success cannot substitute
for independent inner19 verification and matching P/S source/role policy.
Changing or replacing the inner body must not inherit the outer result.
This is the fixed original's layout, not a universal rejection of other OpenPGP
packet arrangements. The [current specification](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.4)
supplies future key/UID framing and v4 signature-field/trailer references;
no preimage is assembled, no SHA512 signature digest or prefix comparison occurs,
and no cryptographic vector is executed in this stage.

The private graph retains source ordinal/body SHA, full-FPR claims, embedded
location, future object references and separate verification/authority/time/
revocation/supply states. selected_verification_key stays null. The data-only
projection grants no admission; private raw data and fingerprints are excluded
from Git and standard output. The new projection run verification-graph-v4 naturally exits0: worker0.098298s/8,
parent complete0.230754s/10, main8.850681458s, with an externally observed process
wall upper bound9.144s/90. Its integrated parent action deadline is88s, leaving
the original bounded owned-reap reserve without a third data executor; parent88
and outer90 expiration are reported separately. Both are false. Full4392 pins
and runtime1191files/108directories/7links, the old S sealed exact set/anchors
and five Git snapshots pass before/after. The raw captures and plan/nonce/PID
bindings are preserved privately. Earlier preparations v1–v3 were not executed;
no new unit tests or prior38-test reruns are claimed.

The separately reviewed future matrix covers source/identity drift, missing or
ambiguous candidate keys, exact raw UID and hashed/unhashed boundaries,
embedded substitution, unsupported critical data, algorithm/key policy, MPI/
modulus width, bad math, unauthorized roots, expiry/rotation/revocation/clock,
machine-status ambiguity, capture/reap failure and incomplete verifier supply.
These are requirements and expected dispositions for future work, not executed
tests. Independent positive/negative vectors still need authenticated inputs;
an unadmitted verifier or a new helper cannot serve as its own oracle.

Existing Alpine/Wolfi GPG candidates remain HELD. A narrow Go math component
might reduce a new GPG/SDK dependency family while adding security-critical
OpenPGP framing and policy obligations; it is not selected, built or executed.
The existing managed directory's VERSION declares1.26.8 and the wrapper is
observed in crypto/rsa/fips.go. The [version-qualified API reference](https://pkg.go.dev/crypto/rsa@go1.26.8#VerifyPKCS1v15)
does not authenticate the installed toolchain, binary, ABI/dependency graph or
current vulnerability state. The initial unversioned page displaying1.27.3 is
not substituted. A Debian verifier authenticated only by this untrusted archive
is circular; ordinary development tool permission is not verifier admission.
No build of either route, SDK, global install or package recovery occurs.

Decision: close independently anchored authority/current revocation and official
full-fingerprint/source mappings for the five certifier candidates first; retain
the three revoker-only aliases pending an explicit current-policy/source
decision. Avoid parallel tool bootstraps. A later concrete verifier/source/
command/vector/input plan must independently pass unchanged supply, isolation,
performance and resource gates before crypto execution or Release/index/package
acceptance. Current authority NOT_ESTABLISHED, revocation UNKNOWN and verifier
NONE ADMITTED remain; all prior REFUSED/FAILED and historical scopes are preserved.

Private slice6-debian-verification-graph-20261030-v1; existing mise only, timersOFF.
Only progress documentation changes in Git; no Go/Contract/driver behavior or
evidence-reuse rule changes, and no unaffected whole-repository suite reruns.
Phase6 **5/15**, Slice6step2; full topology16/formal acceptance/step4 remain open.

## Debian signature declarations (2026-10-30)

This separately reviewed offline data view uses a new identity and independent
private output root. The fixed11873B original retains SHA256
74f81645b4e3156d1e9a88c8dd9259271b89c7099d64af89a2a6996b592faa1f.
No original manifest or receipt is rewritten; the old-index current identity
recheck remains REFUSED and previous historical passes are not inherited.

The viewer reuses the unchanged public-certificate layout and K byte primitives,
without calling the older signature/diagnose policy. A dedicated signature-TLV
length decoder uses192..254 as two-byte lengths and255 plus four bytes, within
the original bounded areas. It retains every outer signature body, hashed/
unhashed area and subpacket as raw bytes, length, hash and ordered fields.
Duplicates remain in order; absent issuer claims and conflicting claims are
distinct, and no claimed issuer is chosen as valid. Unsupported signature
versions or malformed known fields refuse. Non-RSA material stays opaque with
UNSUPPORTED structure; critical semantics are never evaluated.

The [OpenPGP specification](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.23)
marks designated-revoker subpacket12 deprecated. The view records its class,
algorithm and fingerprint as unverified data, including the required0x80 bit
and private sensitivity marker; outer type and positional context do not prove
a direct-key self-signature. Issuer fingerprints require v4 and20 fingerprint
bytes, and embedded subpacket32 is a complete signature body without a packet
header. Sensitive fields and all original signature material stay private,
outside Git and standard output.

Thirty-eight component methods pass under signature-tests-v3: unit0.011s,
worker0.044232s/8, parent validation0.068837s/10, whole1.672290334s/90, natural
platform/worker exit0 and complete input postchecks. They cover TLV length/EOF/
area/count bounds, malformed issuer/time/revoker fields, repeated opaque values,
conflicting claims, critical data, embedded depth/count, RSA MPI structure,
opaque non-RSA material, fixed-original body correspondence and false admission.
Type12 enclosing-type annotations have no dedicated unit assertion; actual-result
independent review checks them. Earlier v1/v2 preparations were not executed and
are preserved. An explicit audit canary is denied once; unexpected denials must
remain zero. This process audit guard is not an OS sandbox.

The separate signature-view-v1 completes naturally: worker0.029978083s/8,
parent validation0.059877542s/10, whole1.835489542s/90. Complete current pins
are verified before/after, with runtime census1191files/108directories/7links
and separate clean Git snapshots. The base4049 pins plus58 view-stage inputs
include the raw original, source2190, current five documents, runtime, final
helper/test code, frozen test results and actual platform receipt.

The12 outer bodies declare v4/RSA1/SHA512:5 direct-key types0x1F,1 positive
certification0x13,5 generic certifications0x10 and1 subkey-binding0x18.
Their positional contexts remain5 primary/6 UID/1 subkey. One embedded body
declares primary-key-binding0x19; five subpacket12 revoker declarations are
present. No critical fields, missing/conflicting issuer claims or non-RSA tails
are observed in this fixed input. These are lexical declarations, not verified
self/binding/cross-signatures, effective permissions or current non-revocation.
Neither algorithm names nor absence of a revocation packet authenticates a key.

An uninvolved reviewer independently recomputes CRC24,15 packets and60 TLVs,
including the embedded body, against the fixed original. Two auxiliary reviews
initially used system Python3.9.6 and hit API errors; their records remain and
are not used as compliant acceptance. New acceptance-mise-v1 (0.021989s/10) and
review-inputs-mise-v1 (0.767061s/10) use the existing mise3.13.16 with -I -B -S.
Only those affected read-only checks are corrected; formal tests/view are not
repeated. The byte reviewer audits complete input-check receipts; the input
reviewer additionally rehashes4107 current pins. Publisher/signature/freshness/supply/
admission remain false; authority NOT_ESTABLISHED, revocation UNKNOWN, verifier
NONE ADMITTED. Old Talos weak-required-signature REFUSED, Release native FAILED
and device-observation V3 FAILED retain their original scope. No GPG/import,
new verifier, cryptographic signature execution, package, Docker, APK, scan or
build runs, and no production Go/Contract/driver behavior changes.

Next independently specify the exact primary/UID/subkey/embedded verification
object graph, authenticated issuer and current revocation inputs, and one
noncircular supply-admitted verifier path with independent refusal vectors.
A possible standard-library math kernel is not selected, built or admitted here.
Private slice6-debian-signature-declarations-20261030-v1; existing mise only,
timersOFF. Phase6 **5/15**, Slice6step2; full topology16/independent acceptance/
formalstep4 remain incomplete.

## Current device identity observation (2026-10-30)

Before the next Debian signature-declaration investigation, current verification
against the sealed401-file index refuses an identity mismatch. The index itself
retains SHA256 ebdb3c7973879eff72a8f81af71d0ba32e47ec904aaa91badec701fb7ba83c27;
no old manifest, receipt or byte is rewritten. This current refusal does not
retroactively invalidate the recorded historical runs.

A separately reviewed read-only differential run compares every indexed byte
and identity. All401 sealed files and43 directory anchors,2190 indexed source
files,1191 Python runtime files,108 runtime directories and7 links differ only
in device number16777232→16777233. Other file identities, size, SHA256, modes,
owners and link targets match; the runtime census is exact under its original
site-packages exclusion. The2190-source check covers its pinned set, alongside
a separate clean Git check; it is not a census of all ignored working-tree data.

V3 remains FAILED: process comm output receives81920B beyond64KiB, records
truncation and kills only its owned PID30201, which is reaped; postchecks are
incomplete. V4 uses the separately reviewed compact ucomm column under the same
64KiB/command10s/whole90s limits. It naturally completes in1.433120875s/90,
all seven command receipts are natural0/reaped without signal/truncation/late
or capture errors, process stdout33782B, and all current input postchecks finish.
Boot/mount records identify the current data filesystem but do not prove why the
device changed. Process names do not prove absence of other writers.

Independent review accepts only this complete observation. The user's existing
new-run/new-binding rule permits subsequent untrusted declaration work after
separate review of its new identity, complete current input pins and output root.
New commitments cannot replace old manifests, skip the device field in the old
guard, replay old receipts or inherit historic acceptance. No crypto/supply
admission follows. The previously recovered11873B certificate still has12 opaque
signature packets; authority NOT_ESTABLISHED, revocation UNKNOWN, verifier NONE
ADMITTED. Talos REFUSED and Release native FAILED remain unchanged.

Next: review a bounded data-only view of those12 actual signature bodies, including
issuer claims, hashed/unhashed fields, critical/unknown data, revoker declarations
and embedded signatures. Only then assess one concrete noncircular verifier path;
no GPG, new Go verifier, package, Docker, APK, scan or build runs here. Production
Go/Contract/driver behavior is unchanged; unaffected suites are not rerun.
Private slice6-device-identity-observation-20261030-v1; existing mise only, timersOFF.
Phase6 remains **5/15**, Slice6step2; topology16/independent acceptance/formalstep4
remain incomplete.

## Debian security certificate original (2026-10-29)

A separately reviewed fixed-source observation recovers exactly
https://ftp-master.debian.org/keys/archive-key-12-security.asc as untrusted public
certificate bytes. It does not select a trust root, run GPG or change a Scanner
base/engine, package lock, issuer set or evidence-reuse rule. The source and
fingerprint declarations are the previously recorded official FTP/2023-announcement
observations, not an independent root or final allowlist.

The new private observer reuses the previously tested parent/capture/durable
writer and DNS/public-address/TLS/SNI/peer/single-FD/closure path. Only the exact
certificate host/path/purpose, source-specific closed MIME and public-data
declaration change; entry wires the already reviewed key_data module.
Present MIME permits application/pgp-keys as well as the existing closed plain/
octet-stream forms; absence records null/false only for this source. Present
empty/duplicate/unknown types, missing or noncanonical CL, redirects/TE/range/
cookie/encoding ambiguity, short/extra body and unknown source still reject.
The old Talos exactCL3858/MIME and weak-required-signature refusal are unchanged.

The public-data view reuses unarmor/CRC24/packets/public only. It requires one
leading v4RSA primary, one bounded ASCII UID and one v4RSA subkey in the defined
order, with bounded opaque signature bodies in UID and subkey contexts.
Both full fingerprints must match the declared candidates. The original ASCII,
decoded SHA256 and each packet ordinal/tag/body size/SHA256 are retained;
no duplicate byte-offset parser is added. Signature packets are neither
interpreted nor verified; their presence cannot prove self-certification,
binding, cross-signature, flags, expiry or non-revocation. Unsupported actual
formats would be a profile failure with original bytes retained.

An unexecuted45-method test plan is preserved: root static review corrected the
HTML fixture's first rejection to armor-lines and added a64KiB boundary method
before freezing the fresh46-method identity. certificate-tests-v2 actually
passes46 methods, unit2.579s, whole6.825139s/90, platform natural exit0,
135 raw artifacts and644 full inputs with complete source2190/runtime1191/
five-document pre/post checks. Its known3858B Talos fixture patches only
test-process expected fingerprints and inherits no key admission. The explicit
opaque-signature test even preserves signature_verified=false after replacing
a signature body: this is data observation, not a cryptographic success vector.
The64KiB test covers header/armor bounds, not a live maximum-size network run;
broad replacement-error assertions prove refusal, not a unique error reason.

After final implementation/test review and separate new native identity/input
review, certificate-original-v1 performs one GET. Its actual response is200,
Content-Type application/pgp-keys, header510B, exactCL/body11873B and extra0B.
Complete original body SHA256:
74f81645b4e3156d1e9a88c8dd9259271b89c7099d64af89a2a6996b592faa1f.
Parent-verified completion is7.383214375s/10, worker7.262759750s/8,
whole8.778805292s/90. Platform/worker naturally exit0, owned worker is reaped,
socket is closed, no active signal/truncation/timeout/cleanup errors, and full
source2190/runtime1191/five-document/780-input pre/post checks complete.
Raw headers/body/extra, stdout/stderr, plan/nonce/PID bindings, terminal and
parent results remain private;45 native artifacts are pinned.

The original decodes to8709 bytes and15 packets: one primary, one UID, one subkey
and12 uninterpreted signature packets (5 in primary context,6 after UID,1 after
subkey). Primary and subkey are RSA4096/e65537 and reproduce the complete
candidate fingerprints05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0 and
B0CAB9266E8C3929798B3EEEBDE6D2B9216EC7A8. Their creation field declares
2023-01-21T11:45:33Z; that is unverified data, not authenticated lifetime.
No particular opaque packet is claimed as a valid FTP-master/Bullseye
cross-signature or revocation. CRC and v4 fingerprint construction do not
authenticate a publisher; fingerprint SHA1 is not permission for weak signatures.
This original file need not be byte-identical to a source keyring changeset or
another certificate encoding.

Internal PASS-untrusted-metadata labels refer only to certificate-original data,
not Release metadata or key validity. Independent uninvolved acceptance checks
the actual component and native records against requirement-derived scenarios.
Authority remains NOT_ESTABLISHED, current revocation UNKNOWN, verifier NONE
ADMITTED; publisher/signature/freshness/supply flags remain false. The old Release
native FAILED and Talos weak-signature refusal remain untouched.

Next separately review the actual signature/certification/rotation declarations
and complete original cross-signature authority inputs, including current
independently anchored revocation state. Complete the selected noncircular
verifier's supply, installation/ELF/helper/UID/isolation/management and fresh
vulnerability prerequisites before any key/Release signature math. No GPG/import,
candidate, package/index recovery, Docker, build or scan executes here.
Only private diagnostics plus five progress documents change; unaffected Go/
Contract/Docker suites are not rerun. Source/runtime old manifests are preserved.
Original10/8/88/90,64KiB/two-executor/resource gates, public holds and issuer count
remain; mise only, timersOFF, no global install or unrelated-process action.
Private evidence: slice6-debian-security-certificate-20261029-v1.
Phase6 remains **5/15**, Slice6step2; full topology16/acceptance/formalstep4 remain open.

## Debian archive authority and verifier bootstrap review (2026-10-29)

This independently reviewed source investigation and future verification proposal
make no new key, verifier, base or Scanner selection. The previous34770B Release
original remains unverified and its native terminal remains FAILED; the previous
54 offline methods are earlier component evidence, not new tests in this stage.

The [FTP-team key page](https://ftp-master.debian.org/keys.html) lists the
Bookworm security primary below, separately from the ordinary archive and stable
release keys. It describes announced/cross-signed rotation and designated
revokers, while requiring other verification of its informational content.
These are purpose and procedure declarations, not current authorization.

| Declared candidate | Full fingerprint | Observation scope |
| --- | --- | --- |
| Bookworm security primary | 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0 | Current FTP-team page and historical announcement search extraction |
| Bookworm security signing subkey | B0CAB9266E8C3929798B3EEEBDE6D2B9216EC7A8 | Historical announcement search extraction only |
| Ordinary Bookworm archive primary | B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8 | Separate scope; no automatic substitution |
| Bookworm stable release key | 4D64FEC119C2029067D6E791F8D2585B8783D481 | Separate scope; no automatic substitution |

The search provider extracts the [2023-03-09 transition announcement](https://lists.debian.org/debian-devel-announce/2023/03/msg00001.html)
with the security signing-subkey identity,2031-01-19 expiry and a claim of two
FTP-master plus Bullseye-key cross-signatures. A later direct open is tool-refused
with a reported403. This is not an authenticated announcement original, signer
binding or current expiry/revocation result. The proposed pair is not a final
allowlist and is not claimed to be the actual signer of the saved Release.

The [package page](https://packages.debian.org/bookworm/debian-archive-keyring)
and [source index](https://sources.debian.org/src/debian-archive-keyring/)
declare2023.3+deb12u2 for Bookworm; the index also lists2025.1 for newer suites.
The displayed [README](https://sources.debian.org/src/debian-archive-keyring/2023.3%2Bdeb12u2/README/),
[maintainer notes](https://sources.debian.org/src/debian-archive-keyring/2023.3%2Bdeb12u2/README.maintainer/)
and [Makefile](https://sources.debian.org/src/debian-archive-keyring/2023.3%2Bdeb12u2/Makefile/)
separate active and removed keyrings and describe moving entries out of active
trust. A retired key is not necessarily cryptographically revoked; do not join
both rings or use absence from an old removed directory as timely non-revocation.
No source recipe is executed. The chosen older security-manual URL reports a
tool404, and the source changelog is tool-inaccessible. Original errors remain;
neither establishes global source absence. The initial find on the failed manual
also refetches its404; no native failed run is retried.

The [Bookworm gpgv2.2.40 manual](https://manpages.debian.org/bookworm/gpgv/gpgv.1.en.html)
says its supplied keyring is already trusted and expiry/revocation are not checked.
Its success exit alone cannot close those independent gates. The
[GnuPG integrity guidance](https://www.gnupg.org/download/integrity_check.html)
rejects a newly downloaded verifier authenticating itself; the
[release-key page](https://www.gnupg.org/signature_key.html) provides further
long-term/QES references, which remain unauthenticated leads here.
A Debian gpgv/keyring package authenticated only by this untrusted archive would
be circular. No new binary, adjacent checksum, self-signature or ownertrust mark
becomes an independent root.

No verifier is admitted. Existing Wolfi2.4.9-r12 carrier-HIGH/supply gaps and
Alpine2.5.22 installation/ELF/helper/UID/runtime/full-supply gaps remain. Old37/19
scan database freshness is not inherited, and Docker management-authority
requirements remain. Prefer evaluating one existing distribution route against
all current gates before adding a tool/compiler; this does not approve2.5.22 or
a build/run. Unsupported material remains HELD/UNSUPPORTED; actual wrong
identity/signature/hash/freshness must fail under its applicable gate.

The private proposal orders exact current certificate/transition/removal
original recovery; independently anchored current authority and authenticated
primary/subkey certification, binding/cross-certification, algorithms, flags,
expiry and revocation; complete verifier supply/execution admission; then an
isolated exact-keyring/no-ambient-trust/no-network command with complete machine
statuses/errors and refusal tests. Only afterward can preserved Release
signature/time/anti-rollback and actual index/package/dependency hashes be
accepted. HTTPS, GOODSIG, exit0 or a declared Valid-Until cannot replace those
steps. No old FAILED receipt is relabeled.

Three separately reviewed identities limit the research to7 exact initial pages,
3 exact follow-up pages plus3 official-domain searches, then6 exact transition/
keyring pages; newly returned URLs are only recorded. The runtime/provider calls
are documentary observations, not a passing10-second native request gate.
Source2190/runtime1191/current-five-document and complete604-input postchecks
pass, with prechecks and immutable old manifests retained. No native client,
GPG/import, package/index/key payload, candidate, Docker, scan or build executes.
No production Go/Contract/driver changes or unaffected suite reruns.
Private slice6-debian-archive-authority-20261029-v1 holds raw tool responses,
failures, input pins, observations and the future proposal outside Git.
Timings reported by provider retrieval are not repurposed as native evidence.

Current authority NOT_ESTABLISHED, revocation UNKNOWN, verifier NONE ADMITTED;
publisher/signature/freshness/supply remain false. Next independently review
bounded exact-original recovery and noncircular verifier inputs, preserving
original10/88/90,64KiB and all resource/performance/supply/isolation gates.
Phase6 remains **5/15**, Slice6step2; full topology16, independent acceptance and
formalstep4 remain open. Mise only in this stage; timersOFF.

## Debian untrusted-body recovery and component declarations (2026-10-29)

This is a private untrusted metadata observation and parser correction. It does
not admit Debian as the Scanner base or make the Bookworm-security1.4.6 lead a
verified package. Existing engine/source/whole-image vulnerability/runtime gates
and the fixed two issuer policy remain unchanged.

Independent requirement review finds the mandatory Content-Type predicate local
to this observer. The repository's Coding passive-json/output and Vault KV-v2
requirements apply to their named surfaces. [HTTP semantics section8.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3)
allows a recipient to process a response without that declaration.
[APT archive security](https://manpages.debian.org/bookworm/apt/apt-secure.8.en.html)
uses the trusted archive key and signed Release/index hash chain; MIME absence
cannot establish that authority. The correction records MIME=null/present=false
only for the exact security.debian.org Bookworm-security InRelease purpose.
Present empty, duplicate or unsupported MIME, redirects, TE, ranges, cookies,
encoding, noncanonical/oversized CL, short/extra body, unknown source and closure
failures retain rejection. No fallback, guessed MIME or content sniffing is added.

Fresh mime-tests-v2 passes48 methods, including the preserved40 and a complete
missing-Type fixture/parent path: unit1.309s, whole2.578556s/90, natural exit0.
One independently reviewed release-original-v2 GET then records HTTP200,
header666B/body34770B/extra0B, body SHA256
f41a694e321a2140205bb22f53f2b1313a62da40b05422c33baa90914a9d6432.
Its native terminal is **FAILED** at arm64/main declaration, with natural exit1,
owned worker reaped/connection closed, worker0.990525s, capture1.059532s/10 and
whole2.422736s/90. Full input postchecks complete. This is not a passing native
metadata gate and is never relabeled by later offline parsing. The previous
release-original-v1 failure with body0 remains untouched.

The recovered body literally declares Components as updates/main, updates/contrib,
updates/non-free-firmware and updates/non-free. It also separately lists the two
original exact SHA256 targets main/binary-arm64/Packages.xz and
main/source/Sources.xz, with declared sizes356212 and280092B.
The [Debian repository format description](https://wiki.debian.org/DebianRepository/Format)
documents prefixed components; its nested-directory example does not certify
this URL, body, key or a mapping between updates/main and main/.
A separately reviewed offline-only correction requires arm64 and exactly one
occurrence across the literal main and updates/main component tokens. It preserves
the original field and both independently required positive-size main/... targets,
without normalization or interpretation of other component tokens. Repeated or
simultaneous accepted tokens, lookalike paths, absent arm64 and missing/renamed/zero
targets fail the relevant predicates. It is not a complete component-name validator.

Unexecuted components-offline-v3 is retired after both reviewers identify a
fixture expectation error: updates/ main splits into a literal main token. The
negative fixture becomes updates/ ma in, which has no accepted token; the parser
and original48 assertions are unchanged. Fresh components-offline-v4 passes54
methods, unit1.367s, whole2.557165s/90, natural platform exit0, 222 exact inputs
and source2190/runtime1191/current-five-document pre/post complete. Actual saved
headers/body/extra are checked against full identity/hash pins before offline
declaration parsing; a separate assertion retains the old FAILED terminal.

The parent request10, soft8, worker88/outer90, per stream64KiB and original
resource boundaries remain. Shortened fixtures test timeout/signal refusal;
no live maximum-boundary experiment or cryptographic signature calculation is
claimed. All publisher/signature/freshness/supply flags remain false. This turn
does not run GPG/import, download package/index payloads, select a base, scan/build
or change production code. It does not rerun unaffected Go/Contract/Docker suites.
Independent final acceptance checks the implementation, assertions and actual
outcomes; private raw materials and failed identities stay outside Git at
slice6-debian-release-mime-policy-20261029-v1. Timers remain OFF; existing mise only.

Next: independently establish the Debian archive key's current authority,
rotation/revocation and a supply-admitted verifier execution path; authenticate
the saved Release and exact index/package/dependency inputs before any supply
decision. If those inputs are unavailable, record the gap rather than inherit
Talos or old candidate acceptance. Phase6 remains **5/15**, Slice6step2; steps3/4
and the original full-topology16 gate remain open.

## Debian route and response MIME refusal (2026-10-29)

The [startup audit](../audits/product-phase-6-slice-6-startup.md#2026-10-29-debian-route-and-response-mime-refusal)
records a new distribution-authenticated-route investigation. The fixed
[Trixie daemon page](https://packages.debian.org/trixie/clamav-daemon) and
[security tracker](https://security-tracker.debian.org/tracker/source-package/clamav)
declare1.4.3+dfsg-1 for Trixie, so its1.4.6 predicate stops. The tracker and arm64
search expose Bookworm-security1.4.6+dfsg-0+deb12u1 as a lead, while specific daemon
pages remain older and two fixed entries are web-tool inaccessible. These are
unverified and partly conflicting page observations, not package authentication
or proof of global absence. Conditional later pages are not fetched after failure.

Official [apt-secure](https://manpages.debian.org/bookworm/apt/apt-secure.8.en.html)
describes archive Release signatures and index/package hashes, not per-package
signature verification. [apt-ftparchive](https://manpages.debian.org/bookworm/apt-utils/apt-ftparchive.1.en.html)
documents Release fields and index generation. These specifications inform the
new data-only observer; no APT/GPG tool executes. The wiki format page's403 is
retained. Debian key authority, rotation/revocation, complete actual signed
indices/packages/dependencies and a Debian base/ABI decision remain open.

The reviewed observer keeps all original Talos predicates; a new purpose makes
one fixed official InRelease GET, under whole-child10/worker-soft8/outer90,
2Python executors and64KiB streams. Forty offline methods pass (unit1.497s,
whole4.029698s/90;119 artifacts), including causally bound failure fixtures and
outer/owned-process barriers. Old prepared v1/v2/v3 plans remain unexecuted.

Fresh release-original-v1 **FAILS** at headers: HTTP200/declaredCL34770, but no
Content-Type, so this private observer's frozen MIME policy rejects before body. Complete666B
header/body0B are retained; no Release body/field/signature is obtained.
Child0.895025s/10, whole3.147806s/90, natural exit1/reaped, no timer expiry,
active signal or truncation; complete source2190/runtime1191/five-doc/158-input
pre/post checks and45 native artifacts. An uninvolved requirement-first
review confirms component PASS/native FAILED; full10s/64KiB live-boundary tests
are absent. Do not adapt the predicate or repeat the native identity here.

Next independently distinguish this private response-format predicate from the
actual HTTP and supply requirements before deciding a change or alternate source.
No new source-proof issuer, key, package, base, engine OCI or Scanner is admitted.
A package-set hash cannot replace EngineImageDigest; fresh complete scans,
official loaded rules/operator freshness and real isolation/cleanup remain required.
Old key REFUSED/authority NOT_ESTABLISHED/revocation UNKNOWN and all existing
holds remain unchanged. Private slice6-debian-release-metadata-20261029-v1;
mise, timersOFF, Phase6 **5/15**, Slice6step2; formal topology16/steps3-4 open.

## Original-budget Talos phase observation (2026-10-29)

The [startup audit](../audits/product-phase-6-slice-6-startup.md#2026-10-29-original-budget-talos-phase-observation)
records the reviewed two-process DNS/TCP/TLS observer and complete failure closure.
The original10-second parent deadline and one8-second worker soft timer remain;
no GET or key/verifier/scan/build runs. Source-bound CA/context, all public DNS
answers, single socket/FD/peer/SNI/verified chain and closed owned descriptors are
mandatory. Missing, changed or same-byte replaced DNS/TLS receipts fail.

Fresh offline stage-policy-v5b passes28 methods, unit7.564s and whole8.979755s/90.
It keeps all original25 test methods and their assertions and adds negative-first-timestamp plus
signal/reap failure tests. Failed startupv3, actual25-method v4
(1 failure/4 errors, whole10.022942s) and unexecuted retiredv5 remain preserved.
The actual fixes reject initial relative_ns=-1 and record killpg errors without
masking the primary failure or skipping the original bounded reap. EPERM's OS
cause is unknown; it is never interpreted as proof the child has stopped.
482 test artifacts and full original input checks are retained.

Fresh tls-observe-v1 passes in4.367839s/90, parent terminal validation2.643320s/10,
worker terminal2.635746s/8. DNS/TCP/TLS function calls measure
0.633409/0.000779/1.983391s, not wire RTTs.14 events, two accepted public DNS
answers and complete TLS peer/chain receipts close naturally; child reaped,
no signals/truncation. Source2190/runtime1191/five-document/527-input full
pre/post checks pass;58 native artifacts are retained in the private directory
slice6-talos-stage-observation-20261029-v1.

This closes the bounded phase-observer item only. It neither attributes the old
HTTP timeout nor authenticates a response body, current release key or signature.
Old key **REFUSED**, independent authority **NOT_ESTABLISHED**, current revocation
**UNKNOWN**, trusted-verifier supply/Scanner admission held. Next prioritize an
independently authenticated compatible certificate/authority or a separately
reviewed supply-complete alternative. Do not rerun the old GET or execute GPG
merely because TLS succeeds. Phase6 **5/15**, Slice6step2; topology16/acceptance/
formalstep4 remain open. Existing mise, timersOFF; old evidence/locks preserved.

## Current Talos authority investigation and native endpoint failure (2026-10-29)

Fresh official provider responses still map main to documentation commit
88e34cf7c031213747c965f3c56ee854629dd7b7, root6701ff86, src460dfd33,
manual72288b85 and the same mode100755/3858B key blob55837de3. The decoded
provider blob exactly matches old SHA2565bfca75f and all original bytes.
The [download page](https://www.clamav.net/downloads) also exposes 59 armor
payload lines / 3720 base64 characters equal to the old original. That is
extracted-page data correspondence, not original HTML or independently current
signer authorization. No old-key parsing or weak-signature math is rerun.

The [vendor FAQ](https://docs.clamav.net/faq/faq-upgrade.html) gives a general
rotation statement and an old2018 key-ID example. Seven fixed official URL
observations and four domain-limited searches do not establish a policy-compatible
new certificate, independently approved current full fingerprint, rotation rule
or timely revocation authority. This bounded investigation does not prove that
such material does not exist elsewhere. Unrelated FMC TLS-certificate renewal
and malware-rule hash documentation cannot substitute for release-key authority.

The direct [key endpoint](https://www.clamav.net/downloads/gpg_public_key) is
unsupported by the web extraction tool for its reported application/gpg-keys
type. A separately reviewed new source-specific native diagnostic accepts only
that exact type at this fixed host/path. It retains public-only complete DNS,
single-socket FD/peer/SNI/verified TLS, HTTP200/no redirect/noTE/no encoding,
exactCL3858/old SHA256/GitOID and original 10-second request / 88-second worker / 90-second outer / 64 KiB stream bounds.
Old helpers/locks and their media-type profiles remain unchanged. It cannot
admit a different certificate or turn an old matching key into a trusted signer.

The new controller records bounded private error frames and lossless raw-byte
base64 files. Its first 15-method offline run, endpoint-policy-v2, fails because
finally's timeout error masks the original deadline ValueError. Preserve it as
FAILED (whole 2.835138 s / 90 s), with complete postchecks. A separate v3 implementation
only corrects exception precedence; the same frozen 15 tests and original
ValueError assertion then pass (unittest0.126s; whole 7.280807 s / 90 s). No failed run identity was reused; the same 15 tests were rerun under a fresh
identity without weakening their assertions. The earlier v1 plan was retired unexecuted.

One fresh endpoint-original-v1 native attempt **FAILS** at the internal 10-second request
deadline; worker naturally returns exit1 after full postchecks, whole wrapper 11.649875 s / 90 s.
The actual request duration is not recorded and is not inferred from the wrapper.
All three raw files decode to zero bytes, no key is published and http.json is absent.
The missing metadata receipt prevents attributing the wait to DNS, TCP or TLS,
or claiming a known HTTP status/peer. Outer capture did not kill or truncate the
worker; that does not mean the internal deadline signal did not fire.
The incomplete native evidence is a failure, not a certificate or gate pass.
Do not immediately repeat the request or reuse this identity.

Original 2190 source files, 1191 runtime files, current five documents and full
execution inputs are reread before/after without new manifests or hash caches.
Independent review checks 45 offline success artifacts / 44 inputs and 48 native
failure artifacts / 49 inputs. The old 45-artifact failed-test set is retained.
Private evidence: slice6-talos-current-authority-20261029-v1; raw provider
responses, full identity pins, private errors and failures remain outside Git.

Trusted-verifier source research remains held. The
[GnuPG release-key page](https://www.gnupg.org/signature_key.html) declares full
fingerprints, long-term-key cross-signatures and a qualified-signed PDF route;
none of those keys, cross-signatures or PDF signatures is authenticated here.
The [integrity guidance](https://gnupg.org/download/integrity_check.html) does not
authorize using the new GPG download to authenticate itself. The fixed Alpine
package page is inaccessible via the extraction tool, not proof of package
unavailability. Existing Wolfi/Alpine supply, installation, ELF/helper, current
complete vulnerability and isolation/management-authority gaps remain binding.
No new GPG version, candidate, package/source archive, tool install or scan runs.

End this bounded official-path investigation with old-key **REFUSED**, independent
authority **NOT_ESTABLISHED**, current revocation **UNKNOWN** and native endpoint
**FAILED**. Next separately review a read-only phase-observation and within-budget
failure-recording design before any fresh endpoint request; keep the original
10-second boundary. A current compatible certificate and independent authority
are still prerequisites for OpenPGP or package verification. Do not use this
network failure to waive source, signature, trust or freshness gates.

Only five progress documents change. No Go/Contract/driver behavior or old locks,
two-issuer/reuse rules, quota or timeout changes; no unaffected test reruns.
Phase6 **5/15**, Slice6step2; bounded old Guest E is not replayed, full topology/
original16/independent acceptance/formalstep4 remain incomplete. TimersOFF.

## Talos key data refusal and verifier-source boundary (2026-10-29)

A new reviewed offline data parser reads the exact original3858B/SHA2565bfca75f
and Git blob55837de36413784018702116365d2f061294e7db, preserving its footer space.
Armor/CRC24 and six packet bodies parse completely. This is data correspondence,
not a trusted OpenPGP verifier, publisher identity or release-signature result.

| Item | Actual data-only observation |
| --- | --- |
| Primary v4 fingerprint | 5BADCA2665EF59DCF8A23D8B707F0DB480836771 |
| Subkey v4 fingerprint | 69853AB2972F0C9970A842FBF567B6B2D1F17126 |
| Public keys | Two RSA4096, exponent65537 |
| Packet order | 6,13,2,2,14,2 |
| UID certification | Packet2/type0x13/hashID2/SHA1; claimed primary issuer |
| Subkey binding | Packet5/type0x18/hashID2/SHA1; claimed primary issuer |
| Additional certification | Packet3/type0x10/hashID2/SHA1; unverified third-party issuer |
| Declared creation | 2025-03-13T14:51:54Z, unauthenticated |
| Declared key expiry | 63072000seconds; calculated2027-03-13T14:51:54Z, unauthenticated |
| Revocation packets | None in this fixed file; current revocation UNKNOWN |

[RFC9580](https://www.rfc-editor.org/rfc/rfc9580.html) distinguishes the v4
fingerprint's specified SHA1 construction from signature-hash acceptance. The
required claimed self-certification and binding actually use SHA1; this is not
inferred from the fingerprint algorithm. Under the reviewed strict policy, the
real run returns **REFUSED/REJECTED_WEAK_REQUIRED_SIGNATURE**, natural exit1.
No old-date, allow-weak or verification-time exception is adopted. Stop B:
no self-signature math, import, GPG, release-signature or package execution.
This refuses available evidence for admission; it does not assert the signatures
are mathematically bad, the key expired or the publisher compromised.

38 synthetic offline methods pass, including the independent
[RFC4880 section6.6 CRC24 vector](https://www.rfc-editor.org/rfc/rfc4880.html),
weak algorithms1/2/3, issuer/time conflicts, malformed lengths/MPI/CRC, missing
bindings and revocation observations. A legal unimplemented0x19 signature is
UNSUPPORTED rather than reported malformed; that test was added before any
test execution. The original37-method plan was retired unexecuted, with its
source snapshots preserved. Tests whole1.349083s/90. Actual parse/publication
0.005061s/10, wrapper4.013133s/90; no signal, timeout or truncation.
All original2190 source and1191 runtime files, current five documents and full
new inputs are reread before/after. This is not an APK/build/scan or whole-repo
test. Raw results, complete input identities and independent reviews remain
private under slice6-talos-key-policy-20261029-v1; previous failures stayFAILED.

No existing GPG candidate is execution-admitted: Wolfi2.4.9-r12 has carrier HIGH
and incomplete supply closure; Alpine2.5.22 lacks complete install/ELF/helper/
UID/runtime closure. Historical37/19 scans use a database past recorded
NextUpdate and do not supply current evidence. OpenPGP.js's refused chain is
not a fallback. The [GnuPG integrity guidance](https://gnupg.org/download/integrity_check.html)
requires an already trusted verifier rather than letting a new tool bootstrap
itself. Prefer completing one distribution-signed route only after separately
reviewing exact roots/index/APK/source/signature/dependency/installation locks,
complete fresh vulnerability coverage and original isolation/authority gates.
No global installation, compiler family, quota or timeout change is approved.

The [vendor verification FAQ](https://docs.clamav.net/faq/faq-upgrade.html)
describes key rotation but its old2018 key-ID example does not establish a
current full fingerprint. Existing vendor key links are declarations from the
same publisher; current independent fingerprint/rotation/revocation authority
remains missing. Search did not establish that authority, not proof it does not
exist. Next independently review current official certificate/recertification
discovery using permitted signature algorithms and a separate current authority
source before material recovery or verifier execution. Do not treat merely
downloading another copy or computing expiry as authentication. Any later GPG
plan must use explicit isolated keyrings/no ambient trust/network and complete
machine-status/error checks; --check-sigs alone omits signing-key revocation
status according to the [GnuPG manual](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html).

Original locks, reuse rules, resource/deadline gates and evidence remain fixed.
Phase6 **5/15**, Slice6step2; full topology/original16/independent acceptance/
formalstep4 remain open. TimersOFF. Only five progress documents change; no Go,
Contract, driver or supply policy implementation changes, and unaffected tests
are not rerun. Future producers must explicitly bind these current document
deltas without regenerating SOURCE2190.

## Fixed Talos public-key original (2026-10-29)

The installation guide names
[the documentation repository key](https://raw.githubusercontent.com/Cisco-Talos/clamav-documentation/main/src/manual/cisco-talos.gpg).
The download page separately names
[its key download endpoint](https://www.clamav.net/downloads/gpg_public_key)
and embeds armor. Both are observed vendor declarations, not independent roots
of trust. Neither the download endpoint nor any release .sig was requested.

The official GitHub metadata maps main→commit
88e34cf7c031213747c965f3c56ee854629dd7b7, tree6701ff86, src460dfd33,
manual72288b85, then cisco-talos.gpg with mode100755, size3858 and Git blob
55837de36413784018702116365d2f061294e7db. The unexpected execution bit was
recorded after the initial100644 assumption was refused; the file is never
executed. Decoded connector bytes match that exact blob, including a final
space. This does not establish the website build's commit.

One fresh native GET of the
[fixed commit key](https://raw.githubusercontent.com/Cisco-Talos/clamav-documentation/88e34cf7c031213747c965f3c56ee854629dd7b7/src/manual/cisco-talos.gpg)
recovers the full3858B, SHA256
5bfca75f112f04b89cd992f5f925018e8dfc28e0e7f6e33f6a4c33ed9e29d911,
byte-identical to the mapped Git blob. The saved original is0600 data,
with no keyring import. All DNS answers are public; the single socket's native
FD transfer, numeric TLS peer/SNI/verified chain, no redirect/TE/encoding,
HTTP200/exactCL/MIME and full body correspondence pass. The931B header was
parsed in RAM; only length/hash/projection is retained, so the header parse
cannot be independently replayed from raw recorded bytes.

13 offline component refusal methods pass. The old launcher cap failure is
retainedFAILED and not counted as a test pass. The successful offline wrapper
takes9.253769s/90; native request including cleanup1.002362s/10, wrapper3.288563s/90.
Source2190, runtime1191, five progress documents and all new execution inputs
are fully reread before/after; no hash cache or evidence-reuse rule changes.
Independent review checks45 test artifacts/49 inputs and47 native artifacts/
98 inputs. This authenticates neither OpenPGP self-signatures nor the publisher.
Fingerprints/subkeys, expiry/rotation/revocation policy, trusted verifier and
release-signature/package correspondence remain open. TLS authentication is
transport evidence only.

## Official release and fixed source observations

The [official release API](https://api.github.com/repos/Cisco-Talos/clamav/releases/tags/clamav-1.4.6)
returns release366392298, tag clamav-1.4.6, published2026-08-07. Its24 assets
include the following declarations; no listed body has been recovered here.

| Declared asset | API-declared bytes | Companion .sig bytes |
| --- | ---: | ---: |
| clamav-1.4.6.tar.gz | 45,990,124 | 801 |
| clamav-1.4.6.linux.aarch64.deb | 89,947,786 | 801 |
| clamav-1.4.6.linux.aarch64.rpm | 34,027,456 | 801 |

The [vendor download page](https://www.clamav.net/downloads) also lists1.4.6 LTS
and embeds PGP public-key armor. Its
[installation guide](https://docs.clamav.net/manual/Installing.html#verifying-clamavnet-downloads-with-gpg)
describes Talos GPG verification. The old2018 key-ID example is not an approved
current fingerprint. Embedded armor was observed as page content, not imported,
independently authenticated or used for verification. The fixed key URL and
body correspondence are now recorded above; subkeys, validity and revocation
policy remain to be established.
API digests and filenames are publisher declarations, not cryptographic proof.

Fresh fixed API responses map the named ref to annotated tag26071af7b26cd71e66b13dcbe4bcb6bae8a8c2be,
then commit5853e1396777bae4d909cd3dd44f58352e7cf9b3 and root tree
068e789176d55b4df647788cda773cc9be058e8d. The root listing has55 entries and is
not truncated. The commit has two parents; no linear-history assumption is made.
GitHub's verified flag and release.target_commitish=main do not authenticate
the source archive, release-asset build or image provenance.

Four decoded UTF-8 source files match that tree's exact sizes and Git-blob
SHA1s: [CMakeLists.txt](https://github.com/Cisco-Talos/clamav/blob/5853e1396777bae4d909cd3dd44f58352e7cf9b3/CMakeLists.txt),
[Cargo.lock](https://github.com/Cisco-Talos/clamav/blob/5853e1396777bae4d909cd3dd44f58352e7cf9b3/Cargo.lock),
[INSTALL.md](https://github.com/Cisco-Talos/clamav/blob/5853e1396777bae4d909cd3dd44f58352e7cf9b3/INSTALL.md)
and [arm64 cross-build instructions](https://github.com/Cisco-Talos/clamav/blob/5853e1396777bae4d909cd3dd44f58352e7cf9b3/INSTALL-cross-linux-arm64.md).
This is byte correspondence to official API metadata, not source authentication.

They declare CMake3.17+, C/C++ and Rust toolchains plus a target sysroot.
Cargo.lock contains196 records:194 registry entries with declared checksums,
one pinned git dependency and one local package. This is not the actual
downloaded/compiled dependency set. C/C++ libraries, patches, source bytes,
compiler/SDK/ABI and all transitive build inputs remain unqualified.
The fixed CMake Linux RPM recipe declares CPACK_RPM_PACKAGE_AUTOREQ as
space-prefixed no; actual release RPM generation has not been checked.
Missing package Requires cannot prove absence of ELF dependencies.

## Proposed next material route

Prioritize independent authentication and data-only assessment of the official
aarch64 package before deciding to introduce a new C/SDK build chain. Its
availability may avoid local engine compilation; it does not establish a
usable package or approve an image. Source compilation remains the alternative
requiring separately reviewed complete compiler/sysroot/material locks.

First bind the exact official signature/package URLs and independently sourced
current Talos key identity, rotation/expiry/revocation rules and verifier inputs.
Then separately review bounded original retrieval and signature refusal tests.
Do not import a key from beside a download as its own trust decision, execute
installer scripts or install tools globally.

The generic installer guide discusses static external dependencies, glibc and
/usr/local, while its architecture prose still names x86/i686. It cannot prove
the actual aarch64 ELF interpreter, library/embedded-component inventory,
Alpine-musl compatibility or the required /usr/sbin/clamd mapping. Inspect
actual authenticated bytes and a compatible authenticated base before choosing
an assembly recipe. Package signatures alone cannot replace source/provenance,
complete image vulnerability/embedded-component checks or the separate engine
OCI→composite Scanner mapping. A base-family change is a separately reviewed
architecture, source, vulnerability and runtime decision.

The ordinary role recipe selector still refuses Scanner. Keep it closed until
the complete source/image path and refusal tests are reviewed. No new source
proof issuer, publisher key, compiler, SDK or trust-policy exception is approved.
Later evidence still includes fresh complete scans, official-rule verification,
operator freshness, real cold-start loaded set and affected runtime/cleanup gates.
Audited local Slice6 candidates do not waive third-party authenticity; Slice7
still owns publication and release-signature acceptance.

## Earlier alternatives retained as observations

On2026-10-28 the [Chainguard product page](https://images.chainguard.dev/directory/image/clamav/overview)
pointed to organization access/trial; [DHI verification](https://docs.docker.com/dhi/how-to/verify/)
required authentication. Both stayedHELD under the no-login scope, without
claiming a paid account was necessary. The two fixed Alpinev3.23/community/
aarch64 package pages advertised1.4.4-r0 rather than1.4.6; their conditional
APKBUILD request was not made. No edge or other branch was substituted.
Desktop APK locks and old edge GPG mathematical diagnostics do not authorize
new Scanner materials or native installation.

## Evidence boundary

Private evidence: slice6-scanner-talos-key-20261029-v1; previous source research
remains in slice6-scanner-signed-source-20261029-v1. Official pages are
provider-extracted text and API envelopes, not original HTML or successful
replays of old native source stages. Old failures remainFAILED. No standalone
archive/package/release-signature was fetched; only the fixed key body above
was recovered. No upstream source, verifier,
Cargo/CMake, compiler, Docker/build/scan or candidate runtime executed.
Existing mise Python and source gates, budgets, old locks, two issuers and reuse
rules remain unchanged; timers stayOFF.
Only five existing documents change. No Go/Contract/driver behavior changes or
unaffected test reruns; current five-document deltas must be explicitly bound
by future real producers without regenerating the old originalSOURCE2190.
Full topology/original16/independent acceptance and formalstep4 remain open.
