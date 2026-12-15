# Sandbox Provider Calling Standard v1

## Status and scope

This specification is the human-readable calling choreography for the
repository-owned Sandbox Provider Contract. It applies to namespace
`urn:shell-echo:sandbox:provider-v1`, version `1.0.0`, only when this
resource is present in the Contract manifest and in the exact Contract tree
selected by a consumer's lock.

This specification composes requirements already defined by the Provider
Contract. It adds no route, field, status, capability, operation, or production
claim. The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, and
**SHOULD NOT** describe an obligation only when the paragraph points to an
existing OpenAPI operation, JSON Schema, semantic rule, fixture, or Conformance
Suite case that supplies that obligation.

The local `/instances` management API is outside this standard. It is not an
alternative Provider wire surface, and its DTOs and backend state are not
Provider Contract documents.

## Contract authority

The Contract resources are cumulative constraints with distinct roles:

| Resource | Authority |
| --- | --- |
| [`contract-manifest.json`](../compatibility/contract-manifest.json) | Declares the Contract identity and resource inventory. It does not define wire behavior by itself. |
| [`sandbox-provider-v1.yaml`](../openapi/sandbox-provider-v1.yaml) | Defines the HTTP methods, paths, security schemes, media types, request limits, and response status surface. |
| [`schemas/`](../schemas/) | Defines the closed request, response, operation, handoff, capability, error, and evidence document shapes. |
| [`provider-v1.json`](../semantic-rules/provider-v1.json) | Defines cross-field, admission, ownership, lifecycle, profile, and evidence semantics that are not fully expressible in OpenAPI or JSON Schema. |
| [`fixtures/`](../fixtures/) | Supplies canonical accepted documents and rejection matrices for the named schemas and semantic rules. |
| [`provider-v1/suite.json`](../conformance/provider-v1/suite.json) | Names the repository-executed Provider conformance cases for the required local profile, including terminal-connect, lifecycle-control, terminal-control, Browser, and Desktop definition cases. Passing cases cannot authorize behavior absent from the other Contract resources or prove that a production route is composed or exercised. |
| [`provider-remote-v1/suite.json`](../conformance/provider-remote-v1/suite.json) | Names the portable, read-only remote discovery cases. It does not replace or execute the repository profile. |
| This specification | Orders the existing resources into caller workflows and responsibility boundaries. |

No resource silently overrides another. An inconsistency between Contract
resources is a Contract defect: implementations fail closed and the revision is
corrected through the Contract change protocol before a compatibility claim is
made.

[`compatibility/sandbox/contract.lock.json`](../../compatibility/sandbox/contract.lock.json)
selects an immutable repository revision and Contract tree. The lock proves
resource identity and integrity; it does not by itself prove behavior,
conformance, deployment safety, or production readiness. Architecture and ADRs
define ownership and release gates outside the wire Contract. Narrative guides
under `docs/` are non-normative.

## Exact revision compatibility

Namespace `urn:shell-echo:sandbox:provider-v1` and semantic version
`1.0.0` identify the protocol family. They are not sufficient compatibility
coordinates. Every compatibility claim identifies all of:

- the exact Contract `source.revision` and `source.contract_tree` from the
  consumed lock;
- the selected immutable `provider_revision_id`;
- the exact capability versions, capability profile IDs, and runtime profile
  ID selected from one immutable capability snapshot; and
- any runtime image, policy, or evidence identities required by the selected
  deployment gate.

An additive v1 change may retain the namespace and semantic version while
producing a new exact revision and tree. A caller does not follow an implicit
"latest v1". It consumes a reviewed lock, verifies that lock, and switches to a
new revision deliberately. A breaking wire or semantic change requires a new
protocol version and namespace revision, as recorded by the architecture's
Contract versioning rules.

An extension is not effective compatibility authority until a reviewed lock
names the immutable commit and Contract tree that contain it. A candidate tree
may be validated before that lock refresh, but results for an earlier tree may
not be relabeled as evidence for the later exact Contract identity.

## Roles and responsibility boundaries

### Provider

The Provider owns provider-local execution and evidence:

- the immutable capability snapshot it returns;
- provider-local sandbox state, runtime resources, leases, operations,
  reconciliation, retained results, and bounded evidence;
- internal terminal, Browser, and Desktop endpoint resolution; and
- backend provisioning, observation, execution, and cleanup.

The Provider performs the protected admission checks bound by
`protected-admission-*` semantic rules. It does not become authoritative for
end-user identity, business workflow state, aggregate operation outcomes,
artifact publication, billing, or a public Gateway.

### Caller

The Caller owns business and end-user authority. It selects and durably binds a
Provider revision and an exactly advertised profile, authorizes tenant and user
intent, creates the Contract request and admission documents, and retains the
correlation needed to reconcile Provider operations. It remains authoritative
for product workflow state, aggregate operation decisions, artifact metadata
and publication, usage accounting, billing, and public endpoint policy.

Fields such as `tenant_id`, `work_order_id`, `workspace_id`, `branch_id`, and
`provider_resolution_id` are opaque Provider correlation bindings under v1.
They do not require a caller to adopt a particular external platform data model,
but the caller must supply stable values satisfying the locked schemas and keep
their business meaning outside Provider state.

The Caller treats Provider results as provider-local observations or evidence.
It does not infer a business-level success, billing total, or public artifact
URL from a Provider projection.

### Runtime Gateway

Terminal, Browser, and Desktop data planes are caller-owned Gateway
responsibilities.
The Provider returns only an opaque, expiring handoff reference. The Gateway
performs its own user and tenant authorization, exact grant and session binding,
revocation, connection admission, reconnect policy, and metadata-only audit,
then resolves a fresh private endpoint through the Provider-owned resolver.

An independent Gateway may use the optional
`sandbox.terminal-connect@1.0.0`/`terminal-connect-v1` Provider capability. It
authorizes the static controller data-plane route
`GET /v1/runtime-sessions:connect`, derived from the already selected Provider
origin. The route is not an end-user Gateway and does not move user, tenant,
grant, or revocation authority into the Provider. A Provider that advertises
only `sandbox.terminal@1.0.0` does not claim this network resolver.

The Gateway does not expose or persist a Provider backend ID, host path,
container or Pod name, raw terminal endpoint, Browser debugging endpoint,
Desktop signaling material, backend token, or Provider credential. The
Browser-specific boundary is further defined by semantic rules
`browser-session-gateway-handoff` and `browser-session-security-boundary`.
The Desktop boundary is defined by `desktop-session-gateway-handoff`,
`desktop-session-authority-state-machine`, and
`desktop-session-security-boundary` and their named fixtures.

The Caller and Gateway may be implemented by the same product, but their
authority remains outside the Provider.

### Resolve a terminal handoff over the optional Provider route

Before every connection or reconnect, the caller-owned Gateway authorizes its
end user and tenant and constructs a terminal connect descriptor whose exact
members and values equal the retained successful
`runtime-session-handoff.schema.json` document. It serializes that closed
descriptor, encodes it as unpadded base64url, and supplies exactly one
`X-Sandbox-Session-Handoff` header value. Query parameters, path
correlation, redirects, resolver discovery, a Browser `Origin` header, and
logging the handoff header are forbidden.

The Caller computes the RFC 8785 full-document digest of that descriptor and
uses operation `connect_runtime_session`, contract ID
`urn:shell-echo:sandbox:descriptor:runtime-session-connect:v1`, and
the static `GET /v1/runtime-sessions:connect` target in a fresh protected
Admission Context and compact JWS. Reusing a consumed JTI is forbidden. The
Provider completes mTLS and JWS admission and verifies all descriptor,
Provider-revision, caller, tenant, policy, operation, attempt, fencing,
deadline, committed-session, opaque-reference, expiry, revocation, and
generation bindings before upgrading or attaching.
`deadline_at` must not exceed the handoff expiry, and the current time must
precede the token expiry, admission deadline, and handoff expiry.

The HTTP/1.1 WebSocket handshake offers exactly
`sandbox-terminal.v1`; the Provider selects that same subprotocol.
Compression is forbidden. Only binary messages carry terminal bytes, each
message is at most 65,536 bytes, byte order is preserved, and WebSocket message
boundaries have no terminal semantics. A new connection or reconnect performs
fresh protected admission, reference resolution, authority checks, and attach.
An established connection MUST be closed no later than the retained handoff's
`expires_at`; completing admission before expiry does not extend Provider
authority for the active stream.
Close reasons and pre-upgrade errors remain caller-safe and must not expose the
opaque reference, backend identity, host path, raw endpoint, or credentials.

## Common calling flow

### 1. Verify and select inputs

Before sending Provider traffic, the Caller verifies the exact Contract lock
and retains the selected Contract and Provider revision identities. It does not
construct behavior from this specification without the rest of the locked
Contract resources.

### 2. Discover capabilities

The Caller invokes `GET /v1/capabilities` over mutually authenticated TLS. The
request has no query, body, bearer-token substitution, unsupported transfer
coding, or other request metadata forbidden by the OpenAPI operation and
semantic rules `capabilities-mtls-only`,
`capabilities-no-bearer-substitution`, and `capabilities-request-empty`.

The returned capability document is one immutable snapshot. The Caller selects
only an exact combination present in that snapshot and retains its
`provider_revision_id`. Route presence does not imply that a capability is
advertised or ready.

### 3. Construct a protected request

For a protected mutation, the Caller constructs a document accepted by the
route's referenced JSON Schema and within the OpenAPI encoded-body limit. It
uses the Contract-defined request digest profile and creates the admission
context and target documents required by the `protected-admission-*` rules.
The Caller serializes the complete Admission Context JSON document, computes
its required digest, encodes it as unpadded base64url, and sends it as exactly
one `X-Sandbox-Admission-Context` header field value. Both the encoded
value and decoded document are bounded to 16,384 characters and 16,384 bytes,
respectively.

For a protected read, the Caller constructs the exact descriptor and digest
binding required for that operation. It does not substitute a mutation body,
path value, operation ID, attempt, generation, fencing value, or target from a
different request.

### 4. Send through protected admission

Protected routes require both the admitted mTLS identity and the short-lived
JWS bearer defined by the OpenAPI security declaration and semantic rules
`protected-admission-mtls-and-bearer`, `protected-admission-binding`,
`protected-admission-jws-profile`,
`protected-admission-issuer-local-authority-binding`,
`protected-admission-replay-fencing`, and
`protected-admission-contract-ids`.

The admission binding covers the configured issuer, selected mTLS caller,
Provider-local revision and audience, HTTP target, operation, request or
descriptor digest, policy decision, deadline, attempt, generation, fencing
token, and other fields required by the referenced schemas. Unknown, malformed,
oversized, expired, replayed, substituted, or stale input is rejected before
mutation where the Contract requires preflight.

### 5. Retain and reconcile the operation

An accepted mutation returns `202` with a Provider operation document. The
Caller durably retains its own correlation between business intent,
idempotency key, operation ID, attempt, generation, fencing value, request
digest, and Provider revision. Provider-local operation state does not replace
the Caller's aggregate ledger.

The Caller reads `GET /v1/operations/{operation_id}` and any operation-specific
result or evidence route using their protected descriptors. It preserves the
Contract distinction between accepted, running, terminal, expired,
temporarily unavailable, and outcome-unknown states. It reconciles an unknown
outcome instead of assuming failure or issuing an unbounded duplicate mutation.

### 6. Consume only the selected projection

The Caller consumes only fields authorized by the relevant response schema. A
successful runtime-session, Browser-session, or Desktop-session operation
yields an opaque handoff for the caller-owned Gateway. Artifact and usage
routes yield bounded Provider evidence, not public artifacts, prices, invoices,
or final product state.

### Lifecycle-control workflow

A Caller uses the lifecycle-control family only when the selected immutable
snapshot advertises `sandbox.lifecycle-control@1.0.0` with profile
`lifecycle-control-v1` on the selected runtime profile. The capability is
all-or-nothing: it covers desired-state, lease, explicit termination, and
finite event reads. Route presence without that advertisement is not authority.

`POST /v1/sandboxes/{sandbox_id}/desired-state` accepts only `ready` or
`suspended`. Each request binds the exact expected generation and mutation
envelope. A successful operation means the requested runtime state was
observed; acceptance alone does not. `terminated` is not a reversible desired
state and is requested only through the termination route.

`POST /v1/sandboxes/{sandbox_id}/lease` moves the lease expiry forward within
the advertised `max_lease_seconds` horizon without incrementing desired
generation. An elapsed lease invokes the same reconciled cleanup authority as
explicit termination. It is not satisfied by changing only a database state
while leaving an owned runtime present.

`POST /v1/sandboxes/{sandbox_id}:terminate` is irreversible. The Provider may
report success only after the exact owned runtime is observed absent and its
deterministic ephemeral state is removed. An uncertain dispatch remains
`outcome_unknown` for that attempt; recovery observes before acting and does
not blindly redispatch the same unknown attempt.

`GET /v1/sandboxes/{sandbox_id}/events` is bounded polling, not SSE or long
polling. `after_sequence=N` is exclusive. Pages contain at most 100 contiguous
events plus the retained floor, latest sequence, and next checkpoint. A cursor
ahead of latest returns `409`. A cursor whose successor was retired returns
`410` with only `first_available_sequence` and `latest_sequence` in the closed
error details; the Provider never silently rewinds it.

### Terminal-control workflow

A Caller closes a terminal session only when the selected snapshot advertises
`sandbox.terminal-control@1.0.0`/`terminal-control-v1` on the same runtime
profile as `sandbox.terminal@1.0.0`/`terminal-v1`. It sends
`POST /v1/sandboxes/{sandbox_id}/runtime-sessions/{runtime_session_id}:close`
with the exact sandbox generation, runtime-session identity, connection
generation, and mutation envelope.

The Provider durably accepts a separate close attempt, revokes future handoff
resolution, terminates attachment authority, cleans the exact retained
allocation receipt, and confirms absence before success. Replays return the
same logical close operation. A close attempt with an uncertain outcome
remains immutable evidence and recovery observes it without blind cleanup
redispatch. Terminal resize and Browser-session close are not part of this
capability.

### Desktop-session workflow

A Caller uses Desktop sessions only when the selected immutable snapshot
advertises the atomic `sandbox.desktop@1.0.0`/`desktop-v1` capability on
`sandbox-desktop-v1`. Route presence, a schema enum, or a compiled DTO
does not advertise Desktop. The capability may be advertised only when open,
close, operation read, opaque handoff resolution, expiry/revocation cleanup,
and usage evidence are composed together.

The Caller creates an exact Desktop sandbox using the fixed runtime and
capability profile, then sends
`POST /v1/sandboxes/{sandbox_id}/desktop-sessions`. The open request carries
only Provider execution identity, generation, fencing, idempotency, deadline,
session identity, profile, and expiry. End-user grants, display preferences,
input events, clipboard content, file content, device grants, network policy,
and secrets are not control-plane request fields.

After successful open reconciliation, the Caller reads
`GET /v1/operations/{operation_id}/desktop-session`. The closed handoff fixes
`webrtc`, `desktop-media-v1`, and `desktop-control-v1`, but contains only an
opaque `ref:desktop-session:*` resolver reference, connection generation, and
expiry. It never contains SDP, ICE candidates, relay credentials, addresses,
ports, backend identities, or credentials. The caller-owned Gateway performs
fresh end-user and tenant authorization plus reference resolution for each
connect or reconnect. Provider admission remains controller-to-Provider
authorization and does not become end-user authorization.

The media profile is video output with optional audio output. The control
profile is the private carrier for caller-policy-authorized keyboard, pointer,
touch, and clipboard operations. The control-plane Contract does not transport
their content. Microphone input, camera input, and host-device pass-through are
denied by this profile. Product-level control leases, consent, clipboard and
transfer policy, quotas, recording, and audit remain Caller responsibilities.

The Caller closes through
`POST /v1/sandboxes/{sandbox_id}/desktop-sessions/{desktop_session_id}:close`
with the exact sandbox, session, connection generation, and mutation binding.
Expiry invokes the same durable revocation and cleanup path. The Provider
revokes future resolution before terminating active media/control authority,
cleans the exact retained allocation, and confirms absence before reporting
success. Close and expiry may remain `outcome_unknown` while recovery observes;
they are never blindly redispatched. Closed, expired, and failed session states
are absorbing, and a stale connection generation returns `409` while an
expired or revoked handoff returns `410` without disclosing which internal
comparison failed.

`sandbox.desktop_session_milliseconds` is Provider-local evidence correlated
to the successful open operation. Measurement starts only after the successful
handoff commit and stops at the earliest revocation, endpoint termination,
sandbox termination, or handoff expiry. The close operation does not create a
second duration. This evidence is neither price nor billing authority.

## Authentication and admission

Capability discovery uses the admitted certificate identity and does not use a
bearer token as a replacement. Every protected route uses both mTLS and the
Contract-defined JWS carrier. The Caller validates and rotates its own identity
material according to its deployment policy; this Contract defines the wire
binding, not a production PKI service.

The bearer is a compact JWS with a closed
`protected-operation-jws-header.schema.json` header and closed
`protected-operation-jws-claims.schema.json` claims document. The protected
header uses `typ` `agent-sandbox-operation-admission+jwt`, an `EdDSA` or `ES256`
algorithm, and an issuer-scoped `kid`. Its `iss` claim is a 1-to-200-character
JWT StringOrURI and must exactly, case-sensitively equal the one issuer
configured for the Provider listener. A StringOrURI containing `:` is an
absolute URI and MUST NOT contain a fragment. There is no default, fallback,
alias, normalization, or bearer-led issuer discovery. The legacy opaque value
`agent-platform` is accepted only if the operator explicitly configures that
exact issuer.

The maximum bearer lifetime from `iat` through `exp` is 300 seconds. Key
rotation adds the new issuer-scoped public key and restarts the listener before
the caller switches signing keys. After old-key signing stops, the operator
waits 300 seconds, removes the old public key, and restarts the listener again.
This overlap is explicit; key removal does not rely on remote discovery or an
unbounded estimate of token expiry.

The listener's admitted URI SAN controller identities and frozen verification
keys all belong to that one issuer scope. The signed `sub` exactly equals the
one selected TLS-verified URI SAN. The signed `aud` and
`provider_revision_id`, and the corresponding Admission Context fields, each
independently equal the Provider-local audience and immutable capability
revision. Agreement between the two caller-supplied documents cannot replace
those local comparisons. This profile does not use a certificate thumbprint or
JWT `cnf` claim.

An unknown issuer, unknown key ID, invalid signature, malformed JWS, or inactive
token is an authentication failure represented by the operation's authorized
`401`. After successful signature verification under the configured issuer,
an incorrect mTLS subject, local audience, local Provider revision, or other
admission binding is an authorization failure represented by `403`. Responses
do not identify the failed issuer, key, certificate, or comparison.

Digest calculation follows the exact digest profile named by the operation
binding. Request mutations use
`rfc8785-request-excluding-request-digest-v1`; protected reads use
`rfc8785-full-document-v1` where specified. Admission context calculation uses
the profile declared by the admission-context schema and fixture. The Caller
does not invent an alternative canonicalization or omit a bound field.

Authentication failure, authorization failure, invalid input, conflict,
unsupported capability, capacity exhaustion, temporary unavailability, and
expiry are consumed through the OpenAPI status surface and closed standard
error schemas. Implementation diagnostics, daemon errors, addresses, paths,
tokens, or credentials are never a stable error API.

## Asynchrony, idempotency, retries, and cancellation

Provider mutations are asynchronous. Acceptance means that the Provider has
accepted the identified operation under the applicable semantic rule; it does
not mean the requested external effect has completed.

An idempotency replay retains the same logical operation identity and the same
bound request. A Caller does not reuse an idempotency key for changed input,
change attempt or fencing data without the Contract-defined transition, or
blindly create replacement work after an uncertain dispatch outcome.

Retries are bounded by caller policy and the Contract outcome. The Caller
retries only outcomes represented as retryable, observes `Retry-After` where
the OpenAPI operation or semantic rule requires it, and rechecks the request
deadline, lease, Provider revision, generation, attempt, and fencing binding.
Non-retryable rejection is not converted into a retry by parsing an internal
error string.

`POST /v1/sandboxes/{sandbox_id}/exec:cancel` records cancellation intent under
`exec-cancel-bounded`; acceptance is not confirmation that the external process
has already stopped. The Caller observes the retained operation and result
projections to reconcile the final outcome.

## Profiles and route families

The capability snapshot may be empty or may advertise only a Contract-valid
terminal, atomic coding/shell, Browser, or Desktop profile shape. The exact shapes are
defined by the capability schemas, fixtures, and these semantic rules:

- `capabilities-terminal-profile-advertisement` binds
  `sandbox.terminal@1.0.0`, `terminal-v1`, and
  `sandbox-terminal-v1`;
- `capabilities-terminal-connect-profile-advertisement` optionally binds
  `sandbox.terminal-connect@1.0.0`/`terminal-connect-v1` to a runtime profile
  that also maps `sandbox.terminal@1.0.0`/`terminal-v1`;
- `capabilities-coding-shell-profile-advertisement` atomically binds
  `sandbox.exec@1.0.0`/`exec-v1` and
  `sandbox.terminal@1.0.0`/`terminal-v1` to
  `sandbox-coding-shell-v1`, and the separate
  `capabilities-coding-shell-terminal-connect-advertisement` rule permits the
  optional `sandbox.terminal-connect@1.0.0`/`terminal-connect-v1` only when all
  three profiles map to that same runtime profile; and
- `capabilities-lifecycle-control-profile-advertisement` optionally binds
  `sandbox.lifecycle-control@1.0.0`/`lifecycle-control-v1` to a runtime profile
  only when the complete desired-state, lease, termination, reconciliation,
  and finite-event dependency graph is composed;
- `capabilities-terminal-control-profile-advertisement` optionally binds
  `sandbox.terminal-control@1.0.0`/`terminal-control-v1` only beside
  `sandbox.terminal@1.0.0`/`terminal-v1` on the same runtime profile; and
- `capabilities-browser-profile-advertisement` binds
  `sandbox.browser@1.0.0`, `browser-v1`, and
  `sandbox-browser-v1` and forbids combining that profile with the
  coding/shell profile; and
- `capabilities-desktop-profile-advertisement` atomically binds
  `sandbox.desktop@1.0.0`, `desktop-v1`, and
  `sandbox-desktop-v1`, including the complete open, close, handoff,
  revocation/expiry, operation-read, and usage-evidence route family.

Coding/shell, Browser, and Desktop create requests retain stable guest paths
`/inputs`, `/workspace`, `/outputs`, and `/tmp` as defined by their semantic rules. A
snapshot/restore profile in capability metadata does not authorize an absent
snapshot or restore route.

The OpenAPI document currently authorizes these calling families:

- discovery: `GET /v1/capabilities`;
- lifecycle: `POST /v1/sandboxes`, `GET /v1/sandboxes/{sandbox_id}`,
  optional lifecycle control through
  `POST /v1/sandboxes/{sandbox_id}/desired-state`,
  `POST /v1/sandboxes/{sandbox_id}/lease`,
  `POST /v1/sandboxes/{sandbox_id}:terminate`, and
  `GET /v1/sandboxes/{sandbox_id}/events`;
- exec: `POST /v1/sandboxes/{sandbox_id}/exec`,
  `POST /v1/sandboxes/{sandbox_id}/exec:cancel`, and
  `GET /v1/operations/{operation_id}/exec-result`;
- terminal: `POST /v1/sandboxes/{sandbox_id}/runtime-sessions`,
  `GET /v1/operations/{operation_id}/runtime-session`, and optional terminal
  control through
  `POST /v1/sandboxes/{sandbox_id}/runtime-sessions/{runtime_session_id}:close`;
- optional terminal connect: `GET /v1/runtime-sessions:connect`;
- Browser: `POST /v1/sandboxes/{sandbox_id}/browser-sessions` and
  `GET /v1/operations/{operation_id}/browser-session`;
- Desktop: `POST /v1/sandboxes/{sandbox_id}/desktop-sessions`,
  `POST /v1/sandboxes/{sandbox_id}/desktop-sessions/{desktop_session_id}:close`,
  and `GET /v1/operations/{operation_id}/desktop-session`;
- operation reconciliation: `GET /v1/operations/{operation_id}`; and
- evidence: `POST /v1/sandboxes/{sandbox_id}/artifacts:stage`,
  `GET /v1/operations/{operation_id}/artifact-staging-evidence`, and
  `GET /v1/operations/{operation_id}/usage-evidence`.

Operation names reserved by an admission binding do not authorize a route that
is absent from OpenAPI. A Caller sends only operations in the selected locked
OpenAPI and only for capabilities advertised by the selected Provider
revision.

## Evidence and conformance

The Contract lock verifier establishes the identity and integrity of the
consumed resource tree. JSON Schema or projection tests establish selected
document behavior. The local Conformance Suite maps every case ID in its
required profile to executable repository tests. The remote Conformance Suite
defines a separate, non-mutating HTTP black-box profile. These evidence tiers
remain distinct; executing one profile never marks the other as exercised.

A compatibility claim states the exact Contract revision/tree and Provider
revision exercised, the selected profile, the Suite case inventory, and whether
the Suite actually ran in that topology. Metadata that records
`suite_exercised=false` is not a Conformance Suite result. Separate component or
E2E profiles cannot be combined into an aggregate, multi-controller,
multi-tenant, deployment, or production claim without a separately named gate
and reproducible evidence.

Every Suite declares
`suite_digest_profile=rfc8785-full-document-excluding-suite-digest-v1`. A
verifier MUST accept a bounded UTF-8 JSON document with exactly one top-level
object, reject duplicate or unknown members, remove exactly the top-level
`suite_digest` member, canonicalize the remaining object with RFC 8785 JCS, and
compute SHA-256 over those canonical UTF-8 bytes. The result is encoded as
lowercase `sha256:<64 hexadecimal characters>`. The digest-profile member is
included in the canonical input. Object-member ordering and insignificant JSON
whitespace therefore do not change the digest, while Suite identity, profile
metadata, case identity, and array ordering do. The recomputed digest MUST
equal both the Suite's embedded `suite_digest` and the selected Contract lock.

The portable remote profile executes only the six case IDs declared in
`sandbox-provider-remote`. It requires an explicitly configured HTTPS origin,
server trust roots, TLS server name, expected Provider revision, one admitted
mTLS client identity, and one chain-valid but unadmitted client identity issued
under the same explicitly configured client CA roots. Each client leaf MUST be
valid for client authentication, carry exactly one absolute URI SAN without a
fragment, and use a distinct URI SAN. The runner verifies these prerequisites
locally, then requires the admitted identity to succeed and both an absent
client certificate and the unadmitted identity to be rejected while the
credentialed target remains live. This distinguishes verified, URI-SAN-scoped
client admission from a listener that merely requests any certificate.

The profile calls no Contract-authorized Provider mutation route and does not
mint protected-operation bearer tokens. Its GET-only case does send unsafe
method probes such as POST and DELETE to the discovery path and requires their
rejection. Therefore `mutations_performed=false` describes the selected
Contract profile, not an observation that an arbitrary nonconforming target had
no side effect. A report MUST disclose that unsafe method probes were sent and
MUST NOT claim actual zero side effects for a failed target.

The runner compiles Schemas only from the same bounded resource-byte snapshot
verified against the locked Git tree. It executes repeated discovery reads in
sequence and adds no implicit concurrency or capacity requirement. Cancellation
or an unavailable prerequisite stops execution and leaves the Suite incomplete;
unexecuted cases are not relabeled as failed Provider behavior. Formal evidence
also pins the runner's unmodified Go build revision and toolchain; a missing or
locally modified build identity fails closed.

A complete green report proves only that the named remote discovery profile
passed against the exact target, Provider revision, runner revision, and locked
Contract identity. It reports `suite_exercised` and `profile_passed` without an
unscoped `conformant` claim. It does not execute the lock-selected repository profile,
prove protected admission or lifecycle behavior, or establish an independently
implemented caller, aggregate conformance, multi-controller reliability,
multi-tenant isolation, deployment, or production readiness.

## Current implementation and deployment gaps

The following are non-normative maturity boundaries, not additions to Provider
wire behavior:

- snapshot, restore, resize, and Browser-session close remain outside the
  authorized control families;
- terminal, Browser, and Desktop handoffs still require a caller-owned public Gateway;
  the optional terminal-connect route is only the protected Provider
  resolver/data-plane boundary;
- capability discovery does not carry the full Contract revision/tree, so the
  caller obtains and verifies that identity out of band;
- the production command does not currently advertise Browser or expose a
  public Browser Gateway;
- the production command does not advertise Desktop and does not compose the
  Desktop routes, runtime, resolver, Gateway, image, or Guest Agent;
- current Browser controlled-restore evidence does not establish independent
  PostgreSQL and Valkey failure or backup domains, HA/failover, production
  operator controls, hostile-tenant isolation, or deployment readiness;
- file-backed Provider repositories remain single-controller development
  evidence rather than transactional multi-controller storage; and
- the repository-owned 71-case Suite maps case IDs to this repository's tests;
  historical results against earlier Suite digests retain their older exact
  identities;
  the separate portable remote Suite currently covers discovery only and does
  not prove an external product's protected business workflow, authorization,
  aggregate ledger, Gateway, deployment, or production behavior.

These gaps do not weaken the locked wire Contract. They prevent broader
advertisement or readiness claims until their separately named gates pass.

## Non-goals

This specification does not:

- define the local `/instances` API;
- define WorkOrder, Run, user, tenant-policy, billing, or artifact-publication
  models for a particular calling product;
- define a multi-issuer listener, issuer selected by bearer input, remote JWKS
  discovery, or a multi-consumer trust namespace;
- expose a Provider-owned public terminal, Browser, or Desktop Gateway;
- standardize backend IDs, daemon APIs, host paths, raw endpoints, credentials,
  or implementation diagnostics;
- authorize GPU, port-forward, nested-container, snapshot, restore, or other
  operation families absent from the locked OpenAPI and advertised profile;
- establish a production PKI, storage topology, HA/failover procedure,
  deployment, hostile multi-tenant isolation, or production readiness; or
- replace the exact OpenAPI, schemas, semantic rules, fixtures, Suite, or lock.

## Contract change protocol

A wire or semantic change is made in the resource that owns that constraint,
with coordinated schema, semantic-rule, fixture, Suite, projection, caller, and
documentation changes where applicable. A requirement is not added only to
this Markdown document when it cannot be traced to an existing executable or
machine-readable Contract resource.

After the Contract resources are committed, the repository lock is refreshed
to the exact revision, Contract tree, manifest digest, and unchanged or updated
resource digests. Callers and evidence profiles opt in to that exact identity;
historical results retain the identity they actually exercised.
