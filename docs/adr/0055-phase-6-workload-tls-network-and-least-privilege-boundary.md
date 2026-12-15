# ADR 0055: Phase 6 Workload TLS, Network and Least-Privilege Boundary

- Status: accepted
- Date: 2026-09-22

Current amendment: [prelaunch runtime path consolidation](#2026-10-25-prelaunch-runtime-path-consolidation).
The user's prelaunch policy supersedes the2026-10-05 requirement to retain
historical V1 runtime compatibility. Historical rulings below remain unchanged
as records; current safety gates and original receipts are preserved.

## Context

Phase 6 Slice 5 establishes role-owned secret registries, short-lived Vault
credentials, real Vault Transit recording encryption and bounded break-glass
authority. It does not automate workload-certificate issuance, replace a live
TLS identity without restart, close existing connections after revocation, or
make network and operating-system policy independently enforceable.

The repository already contains strict TLS material parsing, TLS 1.3 role
transports, a DNS-rebinding-aware `internal/netpolicy` library and hardened
Browser/Desktop runtime containers. Those are foundations only. Most TLS
configurations are frozen at process startup, `internal/netpolicy` is not the
mandatory dial path for every role, and the Slice 5 local gate runs repository
processes under one host UID. Configuration text and library unit tests cannot
establish the Slice 6 enforcement claim.

Slice 11 owns platform deployment profiles. Slice 6 must therefore define and
prove one portable security contract without claiming that a local Docker gate
is Kubernetes, Apple Container, cloud service-account or independent-deployment
evidence.

## Decision

### Certificate authority and live rotation

Use real, digest-pinned Vault PKI as the Slice 6 production issuer and
revocation authority. A repository-private CA may appear only in unit tests.
An independent operator-owned certificate-controller process receives its
least-scope, short-lived Vault credential through the Slice 5 workload-
credential controller. It never exposes a Vault token, CA private key or
arbitrary Vault PKI role to a workload.

For the already declared external PostgreSQL service only, the controlled
operator bootstrap creates a separate server-only role under this run's
general Vault issuer. Its allowed URI is exactly
`spiffe://sandbox-runtime.test/external/postgres`, its sole DNS name is
`postgres.sandbox-runtime.test`, and it permits only a P-256,
DigitalSignature, non-CA ServerAuth leaf with the fixed 30-second backdate
and a complete lifetime no greater than one hour. It does not enter the
workload/controller role inventory or broaden their token ACLs. The run-owned
PG private key is generated with its CSR by the transient operator
provisioner; only the CSR goes to Vault. A private temporary file is used
for controlled delivery, then the key resides only in a PostgreSQL-exclusive
read-only mount owned by the actual PG UID with mode 0600 and a private,
symlink-free parent. It is not a Vault KV value, image layer, command-line
argument, environment value or workload-owned key. The provisioner removes
its temporary copy; the gate must prove wrong-identity issuance refusal,
exact issuer/serial revocation and failure-path cleanup. This external
bootstrap exception does not authorize a runtime role to mint server leaves
or change the frozen nine-source HBA, and it is not rotation/drain evidence.
The finite, networkless Alpine volume provisioner alone may run as UID 0 with
only `CAP_CHOWN` after dropping all capabilities; it has exactly two fresh
run-labeled volumes and no host bind, daemon socket or published port. On
Docker Desktop, `docker cp` was observed preserving host file ownership,
so each fixed, type-checked file is first transferred to provisioner UID 0,
mode 0600 is set while UID 0 still owns it, and then its ownership is passed
to the pinned PostgreSQL UID:GID `70:70`; the two 0700 parent directories are
transferred last. No recursive chown, `CAP_FOWNER`, DAC bypass, root PostgreSQL
runtime or broadened fallback is allowed. A separate no-secret probe must
confirm this order and cancelled-context exact cleanup before the Vault/PG
gate. During normal service, PostgreSQL is the sole container mounting the
private config volume read-only; the trusted Docker daemon/operator remains
part of the supply boundary, so this is not absolute host unreadability.

Each role-owned TLS agent generates its TLS private key locally and sends
a closed, signed CSR request to the certificate controller. The controller
maps the authenticated peer and agent identity to one exact trust domain,
principal URI SAN, optional DNS SAN set, EKU set, Vault role and TTL ceiling.
It rejects caller-selected SANs, wildcard identities, extra usages and an
unconfigured role. The private key never leaves that separate TLS-agent process.

Certificates have a repository hard maximum lifetime of one hour. The closed
security profile fixes a shorter or equal lifetime, a rotation window no later
than two thirds of that lifetime, and a bounded overlap. A role atomically
validates and swaps a complete certificate/key/CA revision through live TLS
callbacks. A failed refresh retains an unexpired previous revision only until
the safety deadline; readiness then closes and new handshakes fail closed.
Resolved PEM is cleared after parsing.

The Slice 6 Vault PKI role is installed and read back with an exact 30-second
`not_before_duration`. Vault backdates `NotBefore` without subtracting that
interval from a caller's requested TTL. The Profile's `TLS.TTLSeconds` and
issuer policy `MaxTTLSeconds` remain ceilings on the *complete X.509 interval*
(`NotAfter-NotBefore`), not merely on the issuance request. For the current
private production TLS-agent v3/v4 and managed controller configurations, the
request is therefore exactly Profile TTL minus the audited 30-second backdate
and one conservative second for time granularity (900 becomes 869 seconds).
The one-second allowance is a safety budget, not a claim about Vault's
guaranteed rounding. A budget below 60 seconds or one that makes the frozen
rotation window exceed two thirds of the request fails closed; neither the
request nor Profile rotation is silently clamped. The credential controller's
one-shot bootstrap leaf is checked against the bound Profile total-lifetime
ceiling, not against the shorter managed issuance request, while its exact
identity, chain, key, usages, current validity and minimum remaining operation
time checks stay in force. Existing private historical protocol versions keep
their previous request binding; no Provider Contract, token, credential or
lease TTL semantics change. A differing operator PKI role backdate makes the
real role readback fail and cannot become release evidence.

The controller and agents continuously observe authoritative Vault
revocation state. A revoked serial is rejected on a new handshake immediately,
and connection registries drain existing connections within the profile's
bound. Stale revocation state, controller or Vault outage, clock rollback and
issuer restart fail closed. Waiting only for certificate expiry is forbidden.

The runtime peer-revocation feed is a pull through the existing Vault PKI →
certificate-controller → role-owned TLS agent path, never a controller push,
new revocation authority, runtime Vault token or arbitrary AIA/CDP lookup.
The certificate-controller's frozen v1 issue/revoke protocol is not extended:
a separate signed `workload-certificate.v2` request/response carries only the
read-only peer-CRL pull. The controller authenticates the agent's Unix peer and
signature, binds its policy subject to the exact profile edge/anchor/issuer
and independently matches the selected source to the operator document before
persisting a replay nonce and reading Vault. It signs the complete issuer DER
and CRL response; the agent verifies that signature and the CRL under the
returned issuer. The v2 agent path is enabled only by explicit, private,
canonical source documents in both independent processes. Legacy process
configuration remains a compatibility path, not a peer-revocation production
fallback.
Both command configurations pin the canonical full source-document digest;
the role receives only a private, canonical derivative with its exact mTLS
edge/direction/anchor/full issuer digest plus that same source-mapping digest.
The role configuration pins both derivative and full-mapping digests, and
agent v2 requests/responses bind the latter. A changed controller/agent file
or mismatched role document cannot silently select a different live source.
The Provider/Gateway live-signer role-config v3 is still an unpublished,
unfrozen Phase 6 draft. This slice tightens that single v3 definition by
requiring `peer_crl_role_file`, `peer_crl_role_digest` and
`peer_crl_source_mapping_digest` together. Older development snapshots must
be regenerated; missing fields fail closed, with no default, implicit v2
fallback or silent configuration conversion. This is not a compatibility
claim for those old snapshots or a change to the locked Provider wire API.
The agent's current v1 Unix snapshot/sign protocol stays frozen. A distinct
`workload-tls-agent.v2` must bind a read-only complete CRL request/response to
the profile, exact trust edge, local principal, direction, peer-verification
anchor and full issuer certificate DER digest; production roles requiring
peer revocation must reject v1/no-capability fallback. The agent validates
the controller signature; the role validates the agent response binding,
CRL signature, issuer/AKI, serial, sequence,
time and source freshness against its own pinned peer CA before permitting a
new handshake or retaining an existing connection. An actual TLS-verified
peer leaf/issuer, not a header or claimed serial, keys the connection registry.
Before any peer exists, readiness must bootstrap through the same fixed
agent/controller read using the operator-pinned issuer digest. The bounded v2
response carries the full issuer DER, which the role hashes and uses to verify
the complete signed CRL; it neither guesses an issuer from a root bundle nor
adds a trust root. Every subsequent TLS handshake still uses the immediate
issuer and leaf from its actual verified chain. Provider and Gateway readiness
must include this zero-peer online check; source loss makes readiness red.
Active Provider sockets, including hijacked terminals, and Gateway outbound
sockets remain in a bounded registry, are polled for new revocations and are
closed on source loss or a newly revoked leaf. Exact close cleanup and polling
cancellation are required; a successful handshake alone is not a drain gate.
The combined Vault publication, controller/agent collection, role polling and
socket cleanup delay must fit the profile's end-to-end revocation bound;
individual poll and staleness limits alone do not prove it.

For each exact local role, let D be its declared `connection_drain_seconds`,
S its CRL evidence maximum age, T the total timeout for one guard pull
including permit wait and every agent/controller/Vault hop, P the maximum
wait after one check completes before the next attempt, C the total time to
stop forwarding and force-close all sockets tracked by that guard, U the
bound from authoritative revocation to the fixed CRL source becoming
readable, and J the measured scheduling allowance. The strict budget is
`U + 2*T + P + C + J < D`; two pulls cover a revocation racing with an
in-flight old snapshot. The 10-second candidate derives `T <= 2s`,
`P <= min(S/2, 2s)` and `C <= 1s`, reserves at most 2s for U+J and at least
1s unallocated. An effective T is the smaller of the existing operation
timeout and D/5; it constrains the full pull, not certificate issuance.
The guard schedules evidence expiry at the earlier of `collected_at+S` and
CRL `next_update`, even if no next poll arrives. An invalid minimum interval
or insufficient budget rejects the profile-bound guard instead of extending
D. The real Vault and distinct-process gate must measure U, J, active/idle/
hijacked-socket drain and exact cleanup; these formulas alone do not prove
the candidate meets 10 seconds. The measurement starts at successful
revocation confirmation only if the fixed CRL source is already readable;
otherwise publication delay counts as U. A user-request-start SLA must also
include the revocation request itself.

Missing issuer source, stale/rolled-back CRL, authority loss, or revoked-to-good resurrection
of an unexpired observed peer fail closed. Same-issuer reads may be shared,
but an agent cannot substitute its own issuer's CRL for a different peer CA.
Different server/client anchor IDs or purposes do not themselves prove
different issuers: compare the actual issuing CA's full DER SHA-256 first.
The canonical profile/operator source mapping fixes the existing Vault
backend/endpoint, mount, immutable Vault issuer UUID and complete issuer DER
digest for each actual peer CA, then authorizes that source only for the
requesting agent's declared mTLS edges. A mutable `default` issuer alias,
caller-supplied URL/path/issuer reference and `/pki/crl` fallback are
forbidden. The controller verifies the selected issuer certificate against
the pinned DER and re-verifies every complete CRL's signature and scope;
cache identity includes source, profile revision and issuer, while edge
authorization remains separate. Issuer replacement requires a new explicit
profile and controlled transition, not implicit rollover.
The role's CRL number, `ThisUpdate`, same-number content digest and observed
unexpired revoked peer leaves are monotonic only within a live role process.
On role restart the state is unknown, never inherited as good: first admission
requires a fresh authenticated read from the fixed live Vault source through
the controller and agent. Agent or controller restart does not erase a still-
running role's watermark. Vault is the sole persistent revocation truth;
there is no role/agent/controller peer-revocation observation ledger. This
single-cluster contract does not claim detection if the trusted Vault itself
is restored to a historical snapshot or silently replaced by a stale replica.
That stronger anti-rollback property would require a separate recovery design
and gate, not a local mode-0600 file mistaken for independent authority.
The source/edge mapping may be a separate closed canonical operator document
only when it is pinned to the exact security-profile digest and Vault
external identity. Its source set and per-edge authorization set remain
distinct; a source's presence never grants every role permission to read it.

The single-cluster complete-CRL path requires an observed Vault PKI CRL
configuration with building enabled, `auto_rebuild=false` and
`enable_delta=false`, plus a bounded refresh before `NextUpdate`; a contrary
configuration is unavailable, not a reason to poll faster or grant runtime
rotate authority. HashiCorp documents that a successful revoke rotates the
complete CRL unless `auto_rebuild=true`, and that expired complete CRLs may
otherwise need operator rotation
([PKI API: revoke/config/rotate](https://developer.hashicorp.com/vault/api-docs/secret/pki)).
This does not claim multi-cluster/unified CRL or automatic CA rotation.

Every runtime role, Browser/Desktop executor backend, material agent,
credential controller, break-glass controller, certificate controller and
migration job has a distinct URI SAN and exact server/client EKUs for its
declared trust edges. Shared identities and wildcard SANs are forbidden.

The Browser and Desktop executor backend production commands use version-2
authority files and the validated Phase 6 profile's sole role-to-executor
`wss` trust edge. They reject version-1 local server-key authority. Each new
handshake obtains a generation-bound certificate from its separate TLS agent
and verifies the pinned issuer, exact URI/DNS/EKU, lifetime and public signer
key before serving. Static-file backend constructors remain only component
compatibility paths; they are not a production fallback. Existing-connection
revocation drain and the distinct-UID command-level graph remain named gates,
not conclusions from these callbacks.

The backend authority v2 was an unpublished Phase 6 draft. The same v2
definition now requires the three explicit peer-CRL role file, role digest and
source-mapping digest fields; old development snapshots fail closed and must
be regenerated. There is no implicit v1 or no-CRL production mode. Each
backend binds its own `executor-browser` or `executor-desktop` inbound edge to
the derived role document, pulls the actual peer issuer's complete CRL before
readiness, verifies the TLS peer's real chain on every handshake, and tracks
accepted and hijacked sockets for bounded polling, revocation drain and exact
close cleanup. Browser readiness additionally requires its CDP upstream;
Desktop readiness requires the signed broker probe. A TLS signer, CRL source,
CDP upstream or broker failure closes readiness, and CRL loss or revocation
closes existing WebSocket sessions and their upstream/broker transport.
The historical static-file component constructor still imports the Provider
mTLS file loader at package level; the production remote-signer branch does
not call it. Extracting that compatibility helper is a later behavior-neutral
dependency cleanup, not evidence that the package currently has no Provider
import. The complete separate-process principal and network graph remains a
Slice 6 gate.

The private identity vocabulary is the closed, versioned
`securityprincipal.v1` registry. Its kinds are `runtime_role`,
`material_agent`, `tls_agent`, `migration_job`, `controller`, `executor_backend` and
`egress_broker`; every name-to-kind-to-role mapping is explicit. The
`workload-credential.v2` protocol binds the complete principal and its digest
to a separate v2 lease namespace and ledger. Version 1 remains frozen as Slice
5 evidence only: a production Slice 6 caller cannot downgrade to v1 or renew a
v1 lease through v2. Certificate-controller credential issuance is separately
allowlisted to exactly the `certificate-controller-pki` backend policy;
migration credentials are nonrenewable, while runtime roles, migration jobs,
executor backends, egress brokers and the credential controller are denied
direct issuance by default.

The unpublished credential.v2 listener profile now has one exact issuer
socket binding per approved certificate-controller or material-agent client.
Each binding fixes only the client deployment, independent private directory,
socket path, storage ID and Unix edge; server/client UID/GID and principal
digests come from the existing principal registry. The credential controller
owns each directory, whose group is that one client's independent GID, with
mode 0710; its socket is server-UID-owned, mode 0666, without `chown` or a
shared identity. The server gets a writable mount, and only that client gets
a read-only mount. An omitted, duplicate, substituted or extra binding,
reverse edge, cross-client mount, path/UID/GID drift or additional reader is
invalid before startup. The reverse credential-controller CSR endpoint is a
different authority and cannot be reused for token issuance. The credential
controller opens only the certificate-controller bootstrap listener until its
managed Vault mTLS identity is active; profile completeness does not authorize
early exposure of the remaining listeners. Credential.v1 remains unchanged.

Both credential.v2 peers verify the restricted directory, socket and Unix
peer identity before sensitive frames. The server has a finite first-frame
deadline and closes tracked accepted connections before waiting on shutdown;
cleanup removes only its original inode. A real separate-UID/GID Linux
container component gate proves the transport boundary, but the full
two-controller, non-dev Vault, final-profile process gate remains required.

The certificate controller's own first Vault connection is the sole bounded
bootstrap exception. An operator-provisioned client private key is inherited
only through descriptor 5 as a private regular file; it is never present in
JSON, environment, arguments, logs, evidence or the repository. The matching
certificate must chain to the configured Vault client trust bundle and carry
the exact certificate-controller URI/DNS identity, empty subject, P-256 key,
digital-signature usage, client-auth EKU, valid time and at most one-hour
lifetime. The scoped Vault token and mTLS identity are both required; static
tokens, anonymous access, server-only TLS and a v1 credential fallback are
forbidden.

The bootstrap identity may perform only the first controlled issuance and CRL
read. The controller then atomically selects its locally generated managed
certificate, closes the old transport connections, destroys the bootstrap
key, and uses the managed signer for subsequent Vault handshakes. Shutdown
revokes overlap material before the current identity, destroys both keys and
closes every connection. Missing, wrong, nonregular, public-permission,
offset, oversized or mismatched descriptor material; wrong SAN/EKU/CA/time;
token-policy mismatch; Vault denial; failed first switch; stale old
connections; and leaked key material all fail closed.

Every role TLS agent exposes the closed `workload-tls-agent.v1` Unix signing
protocol and, only under the explicit peer-CRL profile, the separate read-only
`workload-tls-agent.v2` CRL pull. It authenticates the role by
socket UID/GID, bounds connections and global nonce replay state, and returns
only the certificate chain, public key and generation-pinned ECDSA signature.
The TLS private key remains inside the agent. Rotation preserves the previous
generation only for the declared overlap, while CRL staleness, missed rotation,
issuer outage, clock rollback or revocation closes signing at the earliest
safety deadline.

The signer wire protocol remains v1; peer CRL uses distinct v2. The restricted
socket layout first introduced by `workload-tls-agent-config.v2` is retained in
the peer-CRL v3 command configuration. Version 1's agent-owned
0700 parent and 0600 socket cannot be reached by a role with its required
distinct UID. Each agent/role pair instead gets one private mount directory:
agent UID owner, role GID group, mode 0710; its Unix socket is agent-UID-owned,
mode 0666, with no socket `chown` or dependence on inode group inheritance.
Directory group permits path traversal only, not writes. The agent and role
verify the exact parent owner/group/mode, socket type/owner/mode, no symlinks,
stable socket inode and exact peer UID/GID before any protocol frame. The
agent rejects supplementary groups outside its own GID, and the deployment
drops all capabilities including `CAP_CHOWN`. The role mounts only its own
agent directory read-only; no other role mounts it. An authorized peer that
sends no frame or only half a frame has a bounded initial read deadline;
cancel/close actively closes accepted connections before waiting for handlers.
The v2 layout does not change the v1 message schema or create another
certificate/signing state machine. Production commands do not select the
old layout. The complete profile-to-mount/edge binding and real broker mTLS
gate remain mandatory before Slice 6 is counted.

A TLS agent is a separate OS process and a distinct private
`securityprincipal.KindTLSAgent` identity, not an alias of the existing
`KindMaterialAgent` Vault KV/credential process. TLS agent identities are
ineligible for `workload-credential.v2` token issuance even if an operator
mistakenly configures a backend policy. The PKI delegation relation is one
TLS agent to one exact subject (including separate Browser/Desktop executor
agents and a distinct agent per registered egress broker); the old
material-agent and shared Browser/Desktop role/executor delegation is not a
production authorization path. The certificate controller's own managed
Vault TLS key remains its explicitly audited internal-signer exception.
The private principal vocabulary was extended before a Slice 6 lock or
release evidence was created; Provider Contract is unchanged. The canonical
profile and process gate must inventory every actual key owner and must not
create empty agent principals for processes that do not use one.

The still-unlocked `phase6-security-profile.v1` now binds all eight static
runtime/executor TLS agents and exactly one additional agent per registered
egress broker. Every canonical `tls_agent_bindings` entry fixes the agent and
subject deployment/principal digests, distinct UID/GID pairs, one private
socket storage ID and `/run/tls/<agent>/signer.sock` path, 0710 directory and
0666 socket modes, the exact subject-to-agent Unix peer edge, issuer policy
and Vault role, and socket cleanup class. The profile rejects omissions,
duplicates, cross-subject substitution, extra mounts/edges and sharing with
the policy-authority socket. The production TLS-agent command checks its
config against this profile; the egress broker checks its signer endpoint
against its bound agent before connecting. These checks are configuration
authority only: Product now has an explicit v3 live-signer public listener;
Gateway has an explicit v3 live-signer public listener and a profile-bound
Gateway→Provider private client with separate own-client and peer-server CA
roots. Gateway v3 admits only Product database and grant-key material, not
static TLS material. Its private route is a numeric address on the isolated
Gateway/Provider trust network, bound to the Provider private listener and
canonical path. Provider coding-shell now has an explicit v3 profile-bound
Contract listener for Product and a separate private Terminal listener for
Gateway, each with an exclusive live signer, direction-specific CA pools and
distinct client allowlists; v3 Desktop is rejected. The two Provider listeners
use the same role-owned signer but do not merge route or peer admission. This
remains component evidence: no actual v3 Product/Gateway/Provider command
graph, certificate-rotation, revocation-drain or cleanup gate has passed.
Product's private edges and the other three runtime commands still need
migration, and
a real broker/controller/Vault/DNS mTLS process gate is required before Slice
6 can close.

The same canonical profile, not a second signed document, owns the closed
`trust_anchors` registry. Each anchor records its original bundle-byte SHA-256,
server- or client-verification purpose, trust domain, artifact/storage ID,
read-only target path, operator writer, owner UID/GID and exact consumers.
An `mtls` trust edge references its server-verification anchor and, when the
server is repository-owned, its client-verification anchor. Unix signing
edges cannot cite CA anchors. A bundle can be read-only shared by declared
consumers, but equal bytes do not merge distinct purposes or trust domains.
For a repository-owned internal mTLS edge, both exact endpoint principals
consume both anchors read-only: the caller uses the client anchor to verify
its own agent-issued client leaf and the server anchor to verify its peer;
the server uses the server anchor to verify its own agent-issued server leaf
and the client anchor to verify its peer. The two root pools remain separate;
CA readability grants neither signing authority nor a reverse dial. This
does not invent an external-service mount or change the public server-only
listener into mTLS. Missing or extra consumers/mounts fail closed.
The common loader verifies one stable opened file's owner, non-writable
source, SHA-256 and strict CA-only PEM records before the bytes reach a TLS
config. The controller bootstrap client certificate has a separate
`client_verification` anchor; its local chain check must not reuse the Vault
server-verification root. The CA revision remains frozen for that process; anchor changes
require a new canonical profile and controlled process replacement, not a
new CA rotation control plane. Executor, controller→Vault and broker→DNS/inbound
commands consume this registry now; other production TLS commands and full
trust-edge binding still need the same loader before release.

The production runtime TLS configuration advances explicitly to v3. V3 uses
only a profile-bound live signer and direction-specific pinned anchors; the
v2 material-registry certificate/private-key path is retained solely for its
historical candidate evidence and cannot be an automatic production fallback.
New handshakes must fetch and verify a fresh certificate/signing capability,
and TLS session resumption cannot bypass that check. Existing HTTP, WebSocket
and media connections must separately drain within the profile's revocation
bound. The live TLS 1.3 builder and Browser/Desktop backend hookup are
component checkpoints, not the complete multi-instance command gate.
The Browser/Desktop private role v3 candidate uses its own live signer and
inbound peer-CRL guard for exactly one Provider-instance attach edge. Its
separate outbound backend client uses the same role signer with a different
root and CRL direction; an upgraded backend WebSocket has the edge's maximum
connection lifetime, and an upgraded attach WebSocket is tracked below
`net/http` for revocation and shutdown drain. V3 rejects static certificate
paths/bindings and cannot fall back to the v2 material-registry transport.
This is code/component evidence only until actual distinct-role processes and
the complete profile are exercised together.

Provider Contract and private Terminal listeners track accepted sockets below
`net/http`, enforce the exact trust edge's maximum connection lifetime, and
close both keep-alive and hijacked sockets on shutdown. That transport
registry is a prerequisite, not a revocation feed: the authoritative
controller/agent revocation signal, live drain timing and corresponding
cross-process failure gate remain required before a Slice 6 closure claim.

The canonical profile declares only these runtime dialing authorities:
Product→Provider locked Contract listener; Gateway→Provider separate private
handoff/media listener; Provider→Browser and Provider→Desktop private executor
listeners; Browser→its Browser backend; Desktop→its Desktop backend; and
Guest→Product's separate private Guest-control listener. Each internal edge
binds the exact listener and route, protocol, both deployment/principal
digests, URI/DNS/EKU, distinct server/client CA anchors, connection lifetime
and revocation drain. A response on an authorized connection does not grant a
reverse dial. Browser/Desktop credential fields named `ProviderOrigin` are
SPIFFE peer identities, not outbound Provider URLs; no such reverse edge is
inferred. Gateway's committed Product database reads do not invent a
Gateway→Product HTTP edge. Provider coding and Desktop instances cannot share
one identity that masks their different capabilities.
Each Browser/Desktop backend server identity has exactly one operator-declared
canonical DNS SAN as well as its exact URI and `server_auth` EKU. The backend
target stays a numeric address; the separate pinned DNS name is TLS
ServerName/SNI, not a DNS lookup or an inferred identity. TLS-agent and
controller issuance policies must match this SAN exactly. Zero or multiple
backend DNS SANs, wildcard/IP names, and a name absent from the issued leaf
are invalid; URI-only or hostname-verification bypass is not a fallback.

For the complete simultaneous Product target, Provider is one logical role
implemented by three exact process profiles: coding-shell, Browser-only and
Desktop-only. Each process has a distinct deployment, instance/principal
digest, URI, UID/GID and TLS agent/socket. Product's Contract edge and
the matching private handoff path are instantiated separately for the matching
Provider profile. Terminal and Desktop retain direct Gateway-to-Provider
private edges; Browser does not. Only the Browser Provider may dial the Browser role and
only the Desktop Provider may dial the Desktop role. The coding Provider
cannot inherit either attach edge, and Browser/Desktop private routes cannot
be relabeled as the Terminal private route. Guest-to-Product and each
role-to-its-backend remain separate. The canonical full-inventory profile
must require every actual process and the complete approved edge set, with no
partial-profile production mode. A single-provider fixture can exercise a
component but cannot be used as the simultaneous full-system topology or
evidence. Provider Browser-only production composition, Desktop v3
composition, Product's private Guest receiver and per-instance data/material
privileges must be real before the release gate; profile declarations alone
do not advertise those capabilities.

The Browser-only v3 composition must use its own PostgreSQL session/reference
authority, Provider identity, admission audience and material permissions.
The old Gateway-to-Browser-Provider `/private/browser` edge was an incomplete
inventory entry, not a permissible bypass. Browser v3 replaces it with two
mandatory, isolated trust edges: Gateway→`browser-action-ingress-runtime` at
`/browser/action`, then that distinct principal→Browser Provider at
`/private/browser`. The action ingress has its own UID/GID, URI identity, TLS
agent, material permissions and lifecycle. It is the only Browser CDP write
path, and the Browser Provider listener must reject the Gateway principal.
The ingress uses caller-owned Redis/Valkey capacity authority and the
independent PostgreSQL action-history witness, never Provider PostgreSQL or
Docker. Its exact-member authority, CRL and network denial must be measured
in the complete deployment before Browser v3 can start. On the authenticated private edge,
an authorized request may establish an irreversible, transactionally checked
tenant-digest binding on the current Browser handoff. Gateway mTLS alone does
not authorize a tenant: the request must derive from the current caller-owned
grant/session/fence, and Provider rechecks the current reference, allocation,
generation, Provider revision, lease, revocation and expiry. Active streams
must poll that authority and drain on loss. Browser executor admission must
further bind its opaque capability to the actual Provider-selected CDP target;
the legacy fixed `UpstreamURL` is not such a binding. These are named Slice 6
gates, not consequences of the TLS profile's existence.
The closed security profile declares `capacity-valkey` and
`action-history-postgres` as distinct external identities from Product
`postgres`. Gateway has only a capacity edge; action ingress has capacity
and witness edges. Each also has its own one-to-one egress broker, policy-state
authority, isolated internal network, fixed DNS/port/protocol target list,
and external-uplink broker network. Direct role egress remains blocked.
Each broker has its own DNS mTLS edge; the broker command refuses to start
without that edge and its exact external DNS identity.
The broker-to-external legs are explicit trust edges; a role-to-external edge
records the logical application authorization, not a direct network path.
The profile rejects missing, substituted or additional Browser external
edges and target drift. Profile identities and separate DNS names do not
prove independent storage, volume, backup or restore domains: the real gate
must observe these and the witness's separate database role/schema, plus
rollback detection and Redis/PostgreSQL outage cleanup. No runtime may gain
DDL, truncate, delete, admin or witness auto-rebuild authority.
This tightens ADR 0035's earlier runtime `INSERT` recommendation: Phase 6
ingress receives only CONNECT, USAGE, SELECT and the exact
`UPDATE(sequence, token, updated_at)` column grant. The one-shot provisioning
identity alone receives initial-row INSERT; schema DDL remains with the
migration owner. Existing runtime table/column grants and inherited role
memberships must be explicitly revoked/audited on upgrade. The production
runtime uses only `Verify`, while the library's `Provision` remains for the
operator path and component tests. Column-scoped UPDATE plus adapter CAS
conditions are not a claim that a compromised holder of the SQL credential
cannot modify those granted columns.
Before the Browser ingress becomes ready, its PostgreSQL pool must verify the
actual current/session role, database, effective required grants, forbidden
table/column/owner/DDL/role-membership privileges and escalation attributes.
Each newly opened physical connection repeats that check in a pool
`AfterConnect` hook before admission; the hook uses only that new connection,
not a recursive pool acquire. An independent process-level monitor rechecks
the live pool on one bounded interval. A failed, timed-out or stale result
latches failure, stops new admission, cancels existing streams and closes the
upstream/pools; revoking an unsafe grant cannot unlock a running process.
Every Browser activation and CDP action checks the local observation's
monotonic-time freshness before the unchanged Redis+witness authorization,
without adding a PostgreSQL catalog query per CDP write. For poll interval P,
one complete pool-wait/query timeout T, actual close budget C, fixed scheduling
allowance J=1 second and profile drain bound D, admission requires
`P+T+C+J < D`; local freshness expires after `P+T+J` from the last successful
check's START time. There is no unbounded retry or last-good extension.
This proves only bounded detection and drain for persistent ACL drift in a
running local process, not an atomic lock against a grant/revoke between
samples or a DBA mutation concurrent with an already authorized CDP write.
The database owner/DBA remains an operator trust boundary; planned ACL changes
require ingress isolation and drain first.
The ingress's capacity and witness clients must use a fixed alias-only broker
tunnel. The pgx resolver must return only the authorized hostname to its
strict DialFunc, leaving DNS resolution to the broker; pgx fallback hosts,
plaintext TLS modes and `PG*` environment defaults fail closed. Go-redis's
custom Dialer does not add TLS itself, so its capacity adapter must perform
the external TLS handshake over the broker tunnel and verify the profile-
pinned external peer. These adapters are component code, not evidence that
the production ingress command or container network uses them yet.
Witness and capacity credentials reuse the existing secretref→role-owned
material-agent→Vault KV lifecycle, but not a shared account. Two dedicated
`KindSecret`/`SystemTenant` purposes are `action_history_witness_dsn` and
`capacity_valkey_credentials`. Both belong to the existing logical Gateway
role; the first is allowed only in the Browser action-ingress runtime/agent,
while the second may be bound separately to action ingress and Gateway with
different references, Valkey ACL users and passwords. Deployment, agent peer
UID/GID, exact binding/version and Vault path ACL remain distinct authorities;
the logical role alone never authorizes cross-agent reads. The witness secret
is a strict single-target PostgreSQL URI, with actual host/port/database/user
checked against the profile and separately reviewed least-privilege target.
The Valkey secret is a closed, versioned JSON containing only protocol,
username and password, never an endpoint, database, TLS mode or namespace.
Neither source may install alternate host/fallback/dynamic credential hooks.
Credential expiry, replacement, revocation or material-agent outage must
fail closed and drain dependent pools; a one-time startup parse is not a
lifetime authorization. Redis ACL and witness table privileges require a
real external-service gate before any Slice 6 evidence claim.
The ingress retains the ADR 0033 per-session execution gate: activation,
old-stream close, exact-member/high-water check and each complete CDP write
are serialized outside the Gateway. A Redis capacity claim, Product control
fence, Provider generation and per-connection epoch have separate owners and
must not be substituted for one another. Merely hashing the capacity claim
into a Provider PostgreSQL connection record does not enforce action fencing.
Gateway projects each consumed Product grant and committed Browser metadata
into a closed, canonical `browser-action-ingress.v2` Open. That document
contains the bearer-like capacity claim and is never logged or retained.
Ingress checks its fixed Provider audience and exact subject, admits the claim
through Redis plus the independent PostgreSQL witness, closes the previous
actual upstream under the per-session gate, and only then derives the
`browser-handoff.v2` Provider Open. The latter contains no raw claim, raw
control lease or Product grant ID; exact mTLS identity plus existing authority
and request digests suffice without a new application signing key. The
Product public protocol `product-browser-automation.v1` maps explicitly to
the Provider capability `browser-v1`; an unknown profile cannot inherit that
mapping. The current Product operation uses the Product session ID as its
Provider Browser runtime session ID, so grant consumption, ongoing authority
and metadata selection reject drift rather than assuming the concepts are
interchangeable. A still-live public connection may make bounded internal
reconnect attempts, each with a distinct deterministic opaque Provider epoch
derived from that attempt; an exact replay keeps its old epoch and cannot
reopen a consumed executor reservation. Neither reconnect nor epoch issuance
renews the grant, capacity claim, control lease, or absolute expiry.
The private Gateway stream treats a CDP request without its exact response
as an unknown write outcome on transport loss, including a nominally normal
WebSocket close. That is terminal and cannot enter the ordinary reconnect
branch. Only a confirmed idle or fully answered close may reconnect; explicit
fence-loss and witness-unavailable close codes remain terminal. The ingress
also bounds pending and active private sockets before WebSocket upgrade.
The Browser tenant-binding HMAC key is a separate Product/Gateway-only
`browser_tenant_binding_key` material purpose. No Provider, Browser role or
executor principal may resolve it. Its exact version and stable caller scope
must be fixed with the Product handoff metadata and survive Gateway restart;
key rotation cannot silently change an already-bound reference. This secret
does not authenticate a Product grant by itself and is never projected into a
normal log, public evidence or Provider material registry.

The Desktop private media bridge uses a distinct prepare/start transport v2
for the v3 production candidate. Capacity and continuous authority checks
begin at prepare, but no executor reader or encoder may start before Product
has armed its WebRTC sender, recording sink and private demultiplexer. Start
rechecks current Provider authority and binds the exact connection epoch,
generation, fence and digests; its ACK precedes media forwarding. This fixes
the observed 32-frame preconnection overflow without discarding frames,
inflating buffers or weakening runtime fail-closed backpressure. Historical
v1 streaming tests remain separately identified; a passing v1 test is not v2
activation evidence.

Only exact Product and Gateway public listener bindings use TLS 1.3
server-authentication without a workload client certificate. Product user
authentication and Gateway ticket/grant, Origin, session and fence checks
remain required. These bindings do not create a wildcard external principal
or grant the same optional-client-cert policy to a private listener. WebRTC
media retains its authenticated signaling and DTLS/SRTP binding rather than
being misclassified as a generic mTLS HTTP edge. The Guest remains outbound
only. Slice 6 must compose its private Product receiver from the existing
Guest Hub, Product PostgreSQL binding store, challenge authentication, live
mTLS/CRL and drain under the Product identity. A fixture-only Guest peer is
not security-edge evidence. That receiver is distinct from public
Files/Development readiness: Slice 8 must wire the existing FileService,
FileClient, DevelopmentService, DevelopmentClient and authenticated Web/BFF
paths into the production application graph with real content/storage ports.
Guest transport readiness or negotiated handlers alone cannot advertise
`product.files` or development capability. Slices 11, 14 and 15 must reject a
full-product claim until the formal public business path passes its named
deployment and black-box gates.
Private WebSocket clients must reject HTTP redirects. Their guarded transport
must also deny plaintext dialing so a redirect cannot downgrade an approved
`wss` edge into an unpinned `http` connection; a TLS connection to a different
numeric target is independently rejected.
Database, coordination, object storage, egress broker, agent/controller Unix,
Vault and DNS dependencies each retain their own actual-consumer bindings and
cannot be hidden under the runtime mTLS matrix.

The certificate controller is one logical process, not one controller per
agent. Its production command configuration is v3 and receives the same
validated profile/registry as its TLS-agent clients, including registered
broker agents; the old nil-broker registry is not a production fallback.
The profile fixes the controller principal/UID/GID and its response-signing
key ID/public-key digest separately from Vault CA and mTLS trust material.
Each TLS agent gets a distinct controller Unix endpoint, storage ID, 0710
controller-owned/agent-group directory, 0666 controller-owned socket, exact
agent-to-controller peer edge, and CSR request key ID/digest. The controller
owns each directory read-write and only its corresponding agent mounts it
read-only. The controller command checks its complete listener and policy
sets against the profile, including the managed Vault TLS self-policy. The
agent checks its controller endpoint, peer UID/GID, response key, CSR key and
issuer policy before opening the socket.

The controller's own managed Vault TLS renewal uses a separately declared
internal self endpoint with 0700 directory and 0600 socket; it is not an
extra TLS agent and never shares an external agent endpoint. Both Unix paths
use common no-symlink, stable-inode, owner/mode, stale-socket and active-
connection cleanup checks. External agent endpoints never use `chown`,
supplementary groups or CAP_CHOWN, and a half-sent first frame is bounded.
A two-agent distinct-UID Docker test now proves this Unix/CSR component with a
private test CA; full production broker/controller/Vault/DNS integration is
still required before Slice 6 closure.

### Enforced egress and ingress

Use role-isolated Docker internal networks in `isolated` IPv4 gateway mode and
independent egress-policy broker identities for the portable Slice 6 local
gate. Every protected role and trust-edge bridge must be created with
`--internal --opt com.docker.network.bridge.gateway_mode_ipv4=isolated`.
IPv6 is disabled and verified in this profile; a future IPv6-enabled profile
must also use and prove `gateway_mode_ipv6=isolated`. A protected process has
no host network, Docker socket, host bridge address, default external route or
alternate Docker network. It joins only its own isolated network and explicitly
declared isolated trust-edge networks. Its corresponding broker alone joins a
separate external-uplink bridge and holds no Product/Provider business secret,
database authority or runtime-engine authority.

The stronger mode is mandatory, not an optimization. On Docker 29.7.2 a real
`--internal`-only container reached a disposable host-network service through
the bridge gateway, despite failing an external-network direct-socket probe.
The same host fixture must be a positive control in the gate: ordinary
`--internal` reproduces the bypass, while `isolated` denies that gateway,
other Docker gateways, resolved `host.docker.internal` and
`gateway.docker.internal` numeric addresses, public and metadata addresses.
The protected role must still reach its declared broker and the broker must
reach an allowed uplink fixture. Network inspect verifies exact members,
`Internal`, `bridge`, `isolated`, disabled IPv6 and absent host gateway address;
live route/address probes verify no default route or IPv6 address. A failed
network option, missing positive control or unexpected reachability fails the
gate. [Docker documents why ordinary internal bridge gateways remain host-
reachable and why `isolated` omits the bridge address](https://docs.docker.com/engine/network/port-publishing/#gateway-modes).

Product and Gateway public TCP entry uses one operator-owned, fixed-target
ingress relay process. It alone joins the `public_ingress` NAT network and
two separate `isolated` trust-edge networks; Product and Gateway join only
their respective isolated networks and have no host-published ports. The
relay binds only one explicitly declared frontend IPv4 address and forwards
two exact port mappings to profile-pinned numeric upstream addresses. TLS
terminates in Product/Gateway, not the relay. The relay has its own UID/GID,
image, seccomp and resource bounds, no TLS/material-agent identity, no
business credential, no Docker socket, no HTTP parser, CONNECT/SOCKS,
dynamic DNS/SNI upstream or proxy-header authority. The canonical profile
binds its principal digest, exact frontend/target network membership,
non-overlapping canonical IPv4 CIDRs, listener, host publication, endpoint,
port, per-route limits and mapping
digest. Unknown frontend listeners, role-owned ingress listeners and role
host publication are rejected. The Docker gate must independently inspect
the actual network IPs, port bindings, routes and disabled forwarding,
exercise Product/Gateway TLS and application authorization through those
published ports, test relay/target failure and drain, and prove exact
cleanup. A raw TCP relay does not solve WebRTC ICE/UDP/media reachability;
that remains a separate release gate, not an inferred consequence.

A role can request only a closed target alias, port and protocol. The broker
maps that alias to the immutable security profile, performs DNS itself, checks
every A/AAAA result through `internal/netpolicy`, rejects raw IPs,
redirect-based authority changes, alternate DNS, proxy-environment bypasses,
metadata, loopback, private, link-local, multicast and reserved addresses, and
dials only a checked address. The policy revision and lease bind every
connection; lifetime is bounded and policy revocation closes existing
connections. The external DNS service's exact certificate DNS SAN is part of
the digest-bound profile; broker startup accepts only that SAN and a numeric
DNS endpoint on the declared trust-edge port, never an operator-selected
hostname that would invoke ambient DNS. DNS, policy or broker outage fails
closed.

The controlled external DNS candidate has a narrower responsibility than a
repository-owned mTLS role. The frozen gate keeps these claims separate:

| Boundary | Required observation | Explicit non-claim |
| --- | --- | --- |
| Broker → DNS transport | The broker negotiates only TLS 1.3, authenticates the pinned DNS CA, exact server URI/DNS SAN/EKU, and cannot fall back to plaintext or an ambient resolver. | A successful broker connection does not show that the external DNS listener refuses TLS 1.2 to every other client. |
| DNS client admission | The external DNS server requires and verifies a client certificate from a fixed, limited broker-client CA; only declared broker networks can reach its listener. The issuer's actual signable principal set and operator authority are audited. | CA verification and network admission are not a native per-broker URI allowlist or per-serial client CRL check. |
| Broker local lifecycle | Its own identity, policy, agent and peer-revocation sources remain current; their loss/revocation stops new resolution and drains existing connections within the declared bound. | Broker fail-closure does not prove that the external DNS server independently rejects an arbitrary revoked raw client certificate. |

The stock CoreDNS candidate's `tls` plugin supports `require_and_verify` but
sets its server minimum to TLS 1.2 and exposes no native URI allowlist or CRL
option ([CoreDNS tls plugin](https://coredns.io/plugins/tls/)). It may be used
only with the measured broker-side TLS 1.3, limited client CA and isolated
network above. Do not silently add a proxy or custom DNS binary, and do not
describe this candidate as a TLS-1.3-only or URI/CRL-enforcing DNS server.

The only internal `tls` trust edge permitted a numeric `TargetAddress` is the
policy-selected role→dedicated egress broker edge. Its canonical private IPv4
address and listener port must belong to the sole isolated role/broker shared
network. The profile is the only address authority: the broker binds exactly
that IP:port and the role dials exactly that IP:port. Wildcard, loopback,
uplink, public, IPv6, network/broadcast, out-of-CIDR, extra shared-network or
host-published listeners are forbidden. Numeric transport does not relax the
TLS DNS SAN, SPIFFE URI, EKU, pinned anchors, peer CRL or principal checks.
Product, Gateway and Browser action ingress use the same fixed-boundary
client constructor. The Docker network probe checks actual interface ownership
and non-listening loopback/uplink addresses; the strict network observation
also binds the broker's declared target IP to its exact observed container ID.
The real broker-command/mTLS gate
must repeat these observations before Slice 6 evidence can be issued.

Each egress policy has exactly one independent operator-owned authority
process, controller principal, UID/GID, signing key, persistent CAS ledger
and restricted Unix socket; no process signs another policy. A one-time
explicit initialization commits generation one. Later starts recover the
ledger and cannot silently initialize a missing/corrupt record or reactivate
a revoked policy. Every active refresh and revocation commits the atomic,
fsynced ledger; the authority signs Current from that ledger's in-memory
state digest. It does **not** publish a separate state file: distinct broker
and authority UIDs cannot safely share a 0600 file, and file-plus-online
comparison would still have only one underlying trust source while adding
publication races, write load and failure modes. A legacy file, if present,
has no authorization effect.

Before listening, and then at a profile-bound interval no longer than one
second, the broker sends a new random challenge to the live authority over a
per-broker Unix socket. A canonical signed Current response binds that
challenge, exact environment/profile/policy/principal/broker digests,
generation, active/revoked status, committed state digest and short validity.
The authority signs from a linearizable read of its durable ledger. Broker
checks exact peer UID/GID, signature/key, nonce, freshness, monotonic
generation and same-generation immutability. A missing/late/invalid response,
clock rollback, authority loss or revoked status immediately revokes the
broker revision, drains existing sessions and stops admission; it cannot
continue on the previous active response until its nominal expiry. A new
policy revision requires a separate broker and authority instance.

The socket directory is authority-owned, broker-group, mode 0710 and mounted
only into those two containers. On platforms where Unix socket inode group
cannot reliably be assigned, its mode is 0666 **only inside that protected
directory**; exact parent ownership/mode, no symlinks, broker/authority peer
credentials and the signed policy binding remain mandatory. The authority
signing key never enters the broker or repository. Local gates do not prove
independent production operator administration or trusted recovery from a
privileged operator restoring both ledger and key; Slice 14 must explicitly
state that boundary.

An operator SIGUSR1 is only a revocation trigger, not proof of completion.
The operator waits for a successful authority exit, then runs an independent
read-only inspection of the exact private ledger. A successful canonical
receipt must bind the expected environment, profile, policy, principal,
broker, generation, committed time and ledger digest with `status=revoked`.
SIGTERM, SIGKILL, signal delivery, transport loss and nonzero process exit
must never be reported as permanent policy revocation; a visible receipt after
a failed fsync/exit is escalated rather than treated as proven durable.

Equivalent policies may share implementation but not a higher-authority
global broker identity. Negative network-topology tests, rather than an
in-process dialer assertion, prove that direct sockets and alternate paths do
not bypass the broker. Linux host enforcement may strengthen a platform
profile but is not the cross-platform Slice 6 requirement.

### Least privilege and evidence semantics

#### Provider Docker-control and artifact dependency correction (2026-10-05)

The old frozen Slice 6 Profile is an input candidate, not authority to claim
that three containerized Provider commands can run. Their current constructors
open Docker directly and need writable runtime roots, while the Profile bans
daemon sockets and arbitrary host mounts and declares neither a Docker-control
channel nor all required roots. The correction is an explicit Profile/source/
evidence revision, not an undocumented `DOCKER_HOST` setting or an exception
hidden inside the old 78-deployment count.

The approved implementation direction adds one operator-owned, daemon-facing
Docker-control principal with three separately authenticated, closed Provider
operation scopes. Provider remains the sole business, allocation, fencing,
recovery and PostgreSQL authority; the control principal performs only typed
physical operations against frozen image/network/resource templates and
retains a bounded execution/unknown-outcome receipt. It cannot expose generic
Docker HTTP, arbitrary daemon identifiers, host paths, mounts, privileges or
exec targets. Browser/Desktop media executors and the Desktop in-container
broker never receive Docker control. Only this explicitly inventoried control
principal may have an exact daemon endpoint; that endpoint is host-equivalent
TCB, not made safe by a non-root UID or read-only mount. Its usable socket
ownership, cross-container authentication, denial matrix, quotas and cleanup
must be proved on the selected daemon before activation. No daemon mount or
new privileged service is authorized by this paragraph alone.
For the observed local daemon socket (`root:root`, mode 0660 inside a
container), the preferred candidate keeps one unique high UID and primary
GID and gives **only** this control principal the socket's fixed supplementary
GID 0. This is an explicit Profile exception, not automatic group discovery
or a global relaxation of role IDs; actual ACL/access and wrong-principal
denial still require a controlled component gate. It does not reduce the
host-equivalent power of Docker control.

Each Provider requires separately inventoried writable state, and coding also
requires a bounded staging root. Coding sandbox workspaces move to isolated
daemon-managed allocation volumes with confined input/output transfer, not
host bind paths or a shared workspace root. Browser's existing mux remains
owner-only; Desktop's broker mux gains an explicit owner-only socket volume.
Persistent state and staging cannot be represented by tmpfs merely to make a
read-only root start. Unknown Docker execution retains its slot and run-owned
resources until externally proved quiescent; restart never blindly repeats it.

The coding Provider's mandatory active-content and malware checks must be
real before it advertises artifact acceptance. `/bin/true` is a component
fixture only. The operator selected ClamAV 1.4.7 on December 9. Bind the
engine to its verified platform digest before use. Its whole rule set,
config and engine binding require a successful operator-side check no
older than 72 hours.
[Engine selection](../plan/product-v1-phase-6-scanner-supply-candidates.md#fixed-authority)
Runtime updater/network access and an unauthenticated raw TCP listener are
forbidden. Skip, unsupported/encrypted content, oversize, stale/missing rules,
error and cancellation fail closed; an unchanged old rule set cannot become
fresh by copying or modifying timestamps. The candidate scanner has hard
limits of 4 GiB RAM, 2 CPU, 64 PIDs and one concurrent scan. A private
scanner cannot gain Docker, Provider PostgreSQL or Vault credentials.

The first active-content policy is `passive-json-v1`: only genuine UTF-8
`application/json` documents, fully parsed to EOF under explicit depth,
token, string and total-size bounds, with duplicate keys and malformed
Unicode rejected. Filename extension does not establish MIME. Text/plain,
HTML, SVG, PDF, Office, scripts, executables and archives are unsupported
initially. JSON content is data, not a guarantee of safe downstream rendering
or resistance to prompt injection. Raw EICAR needs a separate actual malware
observation; early JSON rejection is not malware evidence. The locked Provider
Contract and 16 scenario meanings remain unchanged. A revised exact inventory,
negative gates, source-bound R/F/E inputs and independent live evidence are
required before Slice 6 can advance from **5/15**.
The initial source component implements depth 64, 250,000 tokens, 1 MiB
decoded string/number and 6 MiB encoded string limits while retaining the
Contract's 64 MiB total-file maximum. MIME parsing inherits the staging
context and checks cancellation during long tokens/whitespace. An individual
bounded key decode is atomic with cancellation checked immediately before
and after; an injected policy checker currently repeats parsing after MIME
classification, so production CPU/memory admission must account for or
remove duplicate work without trusting an unverified external scanner. This source
component is not yet a production scanner wiring or a full artifact gate.
The [official ClamAV scanning guide](https://docs.clamav.net/manual/Usage/Scanning.html)
warns that its raw TCP listener has no authentication and that files above
`max-filesize` may be skipped as clean; the
[official Docker guide](https://docs.clamav.net/manual/Installing/Docker.html)
recommends at least 3 GiB RAM. The
[official EOL matrix](https://docs.clamav.net/faq/faq-eol.html) gives the
candidate LTS support window, and the
[official rules FAQ](https://docs.clamav.net/faq/faq-cvd.html) explains why
individual `main`/`bytecode` database timestamps are not themselves a
freshness clock. These are reasons for explicit admission,
complete-result and resource checks, not implicit scanner qualifications.

Scanner composition refinement (`S6-Scanner-v3-composition-review-20261005`):
only an explicit coding Provider v3 Profile may select the local
`passive-json-v1` checker and private scanner client. Missing or mixed legacy
scanner configuration must refuse v3 startup, without quietly falling back
to command checkers or changing the retained v2/root-serve compatibility
boundary. The new client must receive the existing Profile-bound guarded
transport and CRL peer monitor, not construct a second TLS dialer from a
copied `tls.Config`; the scanner server must likewise track established
connections and close them on peer revocation or authenticated-source loss.
The scanner's fixed numeric endpoint, principal, TLS agent, rule asset,
resource envelope, and one-concurrent-operation budget remain Profile work.

The first rule-manifest candidate briefly introduced a new Ed25519 operator
signer. That would have created an unreviewed additional private-key authority.
The selected boundary instead pins the canonical whole-set manifest digest in
the already reviewed frozen Profile, with exact engine-image/config digests,
three rule-file versions/size/digests, an operator-check time and receipt
digest. Runtime rehashes the actual read-only file inventory, enforces the
72-hour window, and latches an observed in-process wall-clock rollback. This
does not itself prove an official successful freshness check, official rule
signature validation, or that the running `clamd` loaded those exact bytes.
Those remain operator and real cold-start gates; copying, re-signing or
retimestamping old rules cannot satisfy them. A separate rule-signing
authority would need its own ownership, purpose/key-ID, rotation, revocation,
anti-rollback and private-key-isolation review before adoption. On loss or
drift, v3 admission closes; it never falls back to `/bin/true` or stale rules.

Private scan authority is bound to the original accepted request and the
earliest of its original deadline, current Stage context deadline, and the
operation timeout. Retention is not restarted at scan time. A late response,
partial-body timeout, rule loss, active-policy skip or malware-engine error
cannot become clean. Ready probes and scans share the one-operation permit
because rule rehashing is expensive. These are source component invariants,
not a completed Provider v3 composition or release claim.

The local ClamD adapter diagnostic must use one Linux container with a
source-built Go probe invoking the actual Unix adapter in that same kernel.
Docker Desktop host path sharing is not a guarantee that macOS can connect
to a socket created in its Linux VM. The image's rule database directory is
owned by numeric `1000:1000` and mode 0700, so using the host user's UID or
dropping to root without capabilities is not a valid read-access proof.
The opt-in probe keeps one fixed non-root identity, only private tmpfs for
its Unix socket/configuration, one read-only non-secret binary mount, and
strict image/resource/process/output/cleanup bounds. Two preceding local
attempts failed before verified benign/EICAR results. The separately
reviewed revised probe passed once in the same Linux container: the real
repository Unix adapter returned clean for benign bytes and infected for the
68-byte EICAR test string; exact test-owned container cleanup was verified.
This is a bounded adapter component, not a deployment. The image-embedded old
rules cannot satisfy the 72-hour current-rule gate or substitute for v3
Profile/CRL composition.

#### Security Profile v2 boundary for the revised Slice 6 topology (2026-10-05)

Sandbox ruling `S6-Security-Profile-v2-boundary-reviewed-20261005` keeps
`sandbox-runtime.phase6-security-profile.v1` and its canonical JSON bytes,
`sandbox-runtime/phase6-security-profile/v1` digest domain, forbidden Docker
socket and mount/identity/allowlist semantics intact for historical and
restricted component replay. The new authority is explicit
`sandbox-runtime.phase6-security-profile.v2`, version 2, with digest domain
`sandbox-runtime/phase6-security-profile/v2`. This is distinct from Provider
Process schema v3 and does not change the locked Provider Contract or
unchanged receipt protocols. Decoder/validator chooses the stated version
exactly; it never tries v1 after v2 failure, strips v2 fields to downgrade,
or accepts an unknown version. Shared pure validators may be reused, but new
permission types are gated behind v2-only closed fields and roster.

The version change is required by *new trust semantics*, not by changing the
number 78 to a provisional 82. V2 must bind the one fixed daemon endpoint and
single control owner (high UID/primary GID with the one explicitly fixed
socket supplementary GID), its typed operation/receipt ledger, three
mutually isolated Provider-control networks, one coding-scanner mTLS/CRL edge,
fixed scanner endpoint and agent, immutable whole-rule/config/image asset,
per-allocation whole coding volumes, dedicated Provider state/staging/mux
volumes, and complete static plus dynamic peak resource envelope. It may not
leave those as an optional scanner URL or a second external allowlist. The
existing identity wire model is retained, with exactly four new deployment
identities and dedicated TLS ownership to be frozen in the v2 roster; neither
scanner nor control reuses Provider's identity or a TLS/egress/break-glass
private key. The two existing issuers remain the only roots.

The new complete Slice 6 gate selects only v2 and derives its one-run
inventory from that same source. Provider v3 coding must reject v1, missing
v2 control/scanner/storage/rule/resource bindings, mismatched digest, or
mixed legacy checker commands **before** material/PG/Docker/scanner network
side effects. Browser/Desktop may use their own v2 control scope but cannot
obtain scanner authority. Old Provider v2/root-serve restricted compatibility
is neither deleted nor relabelled as v2 evidence. The four additional
long-lived deployments are a provisional delta only: coding's dynamic
allocation UID/volumes and load peaks must be explicitly accounted for, not
hidden to make 82 look complete. A partial v2 draft is never runnable.
Rollback closes new v3 admission and withdraws only the new candidate;
it neither converts v2 to v1 nor deletes old state, volumes or historical
evidence. Real daemon service activation, new issuer use and the full gate
remain separate review boundaries.

The first implementation step keeps the four approved control/scanner and
dedicated TLS-agent principal tuples in a v2-only registry. Its provisional
78+4 static identity/TLS-delegation check is deliberately not a complete
Profile v2 validator: coding allocation identities, whole volumes and peak
resources can enlarge the final inventory. Until the complete v2 authority
and guarded private scanner/Docker-control composition exist, coding Provider
v3 serve refuses startup before material, PostgreSQL or Docker side effects.
That fail-closed hold does not retire historical Provider v2 compatibility or
make the incomplete v2 fragment executable evidence.

The 2026-10-08 independently reviewed command checkpoint selects private
`sandbox-runtime.certificate-controller-config.v5` for typed Profile-v2;
`sandbox-runtime.workload-tls-agent-config.v5` selects ordinary v2 TLS and
`.v6` selects the existing PostgreSQL-purpose signer. Each new version
requires the separately pinned canonical peer-source document. Old command
versions retain their v1 Profile and purpose meanings; the command never
falls back after v2 rejection. Public Profile/source, exact policy/key-ID,
listener, UID/GID/group and bounded timing checks precede private key FD
reads; actual private/public key matching remains required after reading.
The existing broker/general partition and general PostgreSQL issuer remain
unchanged. The final Profile-v2 admission hold remains in place.

Each new Control/Scanner role declares its own read-only 4 MiB private config
volume containing only `profile.json` and `peer-crl-role.json`; each of its
dedicated TLS agents declares its own volume with `profile.json` and
`peer-crl-sources.json`. The target remains `/run/phase6/config`, and storage
IDs are the exact deployment name plus `-private-config`. Command config
continues to arrive on canonical stdin. These declarations do not prove real
file owner/mode, mount read-only state or logical byte use. The v2 controller
ledger check retains the old three controller and reviewed egress ledger
allocations and adds only the exact declared Control receipt volume; any
same, parent/child target or storage alias in any mount kind is rejected.
This command checkpoint does not admit the provisional static roster or
complete the Control/Scanner business commands, source-to-image gate or
original 16-scenario acceptance.

The 2026-10-09 independently reviewed source composition keeps that public
hold and the two broker/general issuers. The Scanner additionally declares
one exact private tmpfs at `/run/phase6-scanner`, 256 MiB, owned by its fixed
UID/GID with runtime mode `0700`. It holds only the command-generated config,
Unix socket and scan scratch; it is included in the v2 peak budget. Same or
parent/child mounts by another principal, aliases, different size/kind and
read-only variants are refused. Actual tmpfs type, capacity, read-only root,
network policy and resource limits still require the real topology gate.

`provider-artifact-scanner` accepts only canonical bounded stdin config v1,
with complete Profile/environment/principal pins, external CRL mapping/role
pins, exact signer and numeric listener, ClamAV supply-input digest, and
canonical whole rule-manifest bytes pinned by the Profile. The actual fixed
config digest must match that manifest before child startup. It fixes the
absolute executable `/usr/sbin/clamd`, Unix-only socket, private temporary
directory, one scan thread, official-only database loading, no automatic
reload or scan cache, and explicit size/time/error limits. Configuration
options follow the [ClamAV 1.4.7 sample](https://raw.githubusercontent.com/Cisco-Talos/clamav/clamav-1.4.7/etc/clamd.conf.sample).
The adapter's context/deadline remains required: `MaxScanTime` is not a
universal cancellation guarantee. The 4 GiB/2 CPU/64 PID and single-operation
limits stay fixed. A ClamD PING proves liveness only; image supply provenance,
official rule signatures/current-check receipt and exact loaded rule set
remain independent cold-start gates. The manifest's engine digest denotes
the locked ClamAV supply input, not the composite image that contains it.
Exact per-file version constraints do not establish cross-Profile rollback
protection. No new operator signing key or self-certified freshness is added.

`provider-docker-control` currently selects only the explicit status-config
v1 entry. It opens the existing fixed `coding-receipts.json` under the bound
receipt volume, holds its exclusive ledger lock, and exposes only Coding
status on the exact coding edge. Missing ledger/lock or mismatched bindings
fail; this command cannot initialize a namespace, run a Docker callback or
open Browser/Desktop mutation routes. Full Control must later own this same
ledger rather than start a competing status process. The dedicated v2 status
Observer implements the existing typed Coordinator port. The subsequent
2026-10-09 checkpoint selects it with `NewCodingLifecycleRepositoryWithPolicy`
and the dedicated Scanner client in a separate held Coding-v3 dependency
path. Both Profile-v2 validation and the serve guard remain closed before
material/PG/private-client effects. This is candidate source selection, not
positive startup. The typed PG path shares only admitted field and runtime
primitives with v1, checks the unchanged nine-owner PG networks/edges/HBA
recipe, and retains the separate PG-purpose signer, own-leaf guard and
peer-CRL source/role pins. PostgreSQL remains on general; no issuer or evidence
reuse rule changes. The private startup config contains exact Control/Scanner
addresses and canonical bounded receipt-binding JSON; the profile binds its
plan/template/owner, and legacy daemon/scanner overrides are refused.

No lifecycle Application is constructed in that path: its existing lease
sweep can reserve a termination before a v3 physical executor exists. The
candidate only constructs the typed Coordinator and never automatically
calls Begin/Finish, initializes a namespace, or turns NotFound into absence.
Even after dependencies were available, serving still explicitly rejects
until Control mutations and daemon-free lifecycle/exec/terminal/artifact
ports are composed and independently gated. The current constructor owns
client cancellation and cleanup, not PG or signer lifetime.

The subsequent bounded-coding-allocation decision
`S6-Coding-allocation-v2-bounded-plan-reviewed-20261005` selects **two**
fixed allocation slots for the current local qualification candidate only.
This is a positive finite capacity/closed-set assertion, not a production
default derived from terminal session limits. A third concurrent allocation
must be rejected. Each slot has a distinct high UID/GID reserved against all
static and Browser/Desktop slot identities, one `network=none` workload,
and exactly three whole named volumes: inputs read-only, workspace and outputs
read-write. Two slots thus require six separate allocation data volumes;
control receipts, Provider state/staging/mux and other persistent stores are
distinct. No fake Browser/Desktop `sandboxidentity.Plan` SessionID/gateway
fields, extra coding network/agent, shared subdirectory, host bind or root
ownership helper may be introduced. Source-bound image ownership and
confined volume preparation need exact implementation evidence before use.

Provider's existing PostgreSQL atomic operation boundary reserves the slot
and retains tenant/allocation/generation/fence/request-digest truth. The
control service holds only exact peer/Profile/request-bound physical receipts.
Unknown create/cleanup outcome, cancellation or restart leaves the slot held;
timeout alone never frees it or redispatches the same physical operation.
Reuse requires verified exact container and all three volumes cleaned under
the existing lifecycle state machine; a new generation cannot consume old
receipts or volume data. The complete v2 resource envelope must account for
the actual concurrent migration, Browser/Desktop, two coding workloads,
scanner's 4 GiB limit, control and agents, staging/double-parse peak and
held-during-recovery states, without double-counting templates or tmpfs.
Docker local volumes do not provide an implicit hard disk quota. The current
VM shortage remains, and no full topology/daemon activation is authorized
by this offline design decision.
The initial `codingidentity` package is only the typed offline reservation
projection/model: it binds the owner, Profile/template/image/config digests,
finite capacity, per-slot high UID/GID, `network=none`, and three whole volume
prefixes; physical volume names are scoped by Profile, allocation and
generation. Its in-memory state preserves unknown `creating` and `cleaning`
occupancy. Actual Provider PostgreSQL atomic reservation, source-bound image
ownership preparation, physical absence proof and v2 Profile admission are
still separate required implementations. No test callback stands in for
Docker cleanup evidence. Cleanup deletes the active reservation, so the
Provider PG operation ledger must also refuse a released old Claim from
re-reserving; `Reserve` requires that exact, same-transaction authorization
callback. The offline callback test covers this shape but cannot attest PG
atomicity or prevent a caller from supplying a false result. No second
business-history ledger is introduced here.

The accepted origin mapping `S6-Coding-allocation-origin-approved-20261005`
derives the private allocation ID from canonical JSON of
`{provider_revision_id,tenant_id,sandbox_id,create_operation_id}` under the
fixed `sandbox-runtime/coding-allocation-id/v1` SHA-256 domain. All four
values must come from the same accepted Provider lifecycle state transaction;
the ID is not a bearer credential and never enters the Provider Contract.
Attempt, current fence/generation and rotating Profile digest are separate
authorization/receipt bindings, not identity inputs. The create request digest
comes from the unique existing idempotency record, not from an assumed
`Operation.RequestDigest`: `StartCreate` leaves that field empty. The creation
generation is frozen from the actual first create (currently one); later
Suspend/Resume generation changes do not rename the original three volumes
or reserve another slot. Running/Unknown with no reservation cannot be
promoted to a fresh allocation on restart. Terminal create replay remains
readable through the Contract but cannot reopen reservation or redispatch.
The pure state-to-Claim projection enforces these early rejection conditions.
A private PostgreSQL adapter now composes the accepted-create ledger,
two-slot reservation and first Reserved→Creating permit with the lifecycle
Running/Provisioning transition under the existing single-row lock. The
real PostgreSQL component integration observes one winner among concurrent
clients and no second first permit after database restart. It performs no
Docker I/O, and its synthetic empty-namespace initialization is only a
test fixture. The subsequent optional Coding coordinator path requires the
same-Store lifecycle/first-permit repository and a ticket-only dispatcher;
legacy `Driver.Create`/`Inspect` cannot satisfy it. The PG first-permit
transaction also commits the existing provisioning event, so event failure
yields no ticket. A nil dispatch acknowledgment leaves Running/Provisioning/
Creating, not Ready; Running/Unknown recovery holds the slot and does not
redispatch before exact control receipts exist. Tagged real-PG component
tests cover two allocations, third-slot denial, lock-wait expiry/cancel,
corrupt or absent reservation documents and event rollback. A contested
first-permit error gets one bounded read-only current-state observation,
never an old Accepted snapshot or an overwrite of the concurrent winner.
The dispatch probe is not a Docker/control receipt. Production composition,
complete v2 Profile-bound slot specs, real control receipts and exact physical cleanup
remain open; the coding v3 startup guard stays fail-closed.

The reviewed control boundary uses three separate internal isolated IPv4
networks: each Provider shares exactly one with the common Docker-control
service, and coding has one additional private scanner edge. Direct mTLS,
exact peer URI, CRL/expiry and ingress-interface binding authenticate requests;
no second application-message signing key is introduced. A strict typed
envelope includes owner/tenant digest, opaque allocation, sandbox/session,
generation/fence/revision, operation/request digest, request ID and expiry.
The private physical receipt binds peer, Profile/policy digest and physical
mapping. Same-ID/same-digest status or completed-result replay does not
redispatch; conflict, expired scope or ambiguous physical outcome fails closed.
Per-allocation coding inputs/workspace/outputs are three separate whole named
volumes, not subdirectories in a shared volume. Image UID/GID ownership,
confined transfer, persistence/restart and exact cleanup remain live gates.
The old 78 roles would become provisionally 82 by adding control, scanner and
one dedicated TLS agent each; only the final exact Profile may establish that
inventory. No new daemon-facing service is activated by this design decision.

The first Coding create-control subprotocol is now an **offline component**, not
an activated broker. Its typed authority separates a request replay key,
derived from the accepted attempt/fence/policy/peer, from a stable physical
create-effect key derived only from the original allocation and creation
generation. A changed request key cannot recreate the same effect. The
authority binds the accepted Provider revision, tenant digest, exact
allocation/sandbox/operation, plan/spec and three-volume mapping digests,
Profile/control policy, authenticated peer principal, generation/fence and
bounded original operation deadline. Strict canonical decoding rejects
unknown, duplicate, oversized, drifted and expired requests. It carries no
daemon ID, host path, socket, image override or credential. Before any
physical callback, the private receipt ledger durably records `Unknown` using
one-writer locking, a private bounded canonical file, atomic fsynced replace
and directory sync. `Unknown`, including after callback error or restart,
never restores the permit; read-only status lookup remains possible. An
explicit empty-namespace proof is required to initialize a new ledger, and
an initialized but missing ledger refuses reopening/reinitialization. The
local candidate holds at most two unreleased effects and at most 4096 retained
records, including release tombstones. No `Completed` or `Released` transition
is exposed yet: those require exact trusted physical observations and, for
absence, quiescence/fence proof. Unit race tests are component evidence only;
the daemon-facing process, Profile v2, mTLS/UID/socket containment, real
container/volume mapping and reconciliation gates remain open. The Coding v3
startup guard stays fail-closed.

The subsequent control review tightened this component before integration:
the Provider-side constructor now takes the Running `lifecycle.Operation`
returned by the *same* PostgreSQL first-permit transaction and verifies its
ID, attempt, sandbox, fence, create/running state, cancellation and original
deadline against the ticket. A historical empty `Operation.RequestDigest` is
permitted because the ticket's digest comes from the accepted idempotency
record; a nonempty operation digest must match. The Provider independently
re-derives allocation ID from revision/tenant/sandbox/create operation and
requires the plan owner to match the authenticated peer. The Control side
does **not** read PostgreSQL: it validates the received closed authority
against an independently configured frozen plan, exact per-slot spec digest,
three-volume mapping, policy and authenticated peer. The ledger refuses two
unreleased allocations for one physical slot. Its persisted spec-map digest
also prevents an unoccupied slot's frozen spec from drifting across reopen.
Its trusted local clock is
re-read after lock acquisition and after durable commit, while the physical
callback uses a context capped by authority expiry and the original operation
deadline. External work runs outside the state mutex; Close waits boundedly
for in-flight work and retains the writer lock if it cannot prove quiescence.
Deterministic pre-write and post-rename fault tests prove that no callback is
granted after ambiguous persistence. These checks do not turn the offline
component into a production Docker-control broker.

Every ordinary repository-owned container in the Slice 6 gate uses a unique numeric
UID/GID, non-root execution, a read-only root filesystem, only declared tmpfs
and role-private sockets, plus one narrowly scoped managed persistent ledger
volume per policy-state authority. Its ledger volume is writable only by that
authority, never by its broker or another role; arbitrary volumes, host-path
bind mounts and shared business storage remain forbidden. The separately
reviewed Provider state/staging/allocation and broker-mux volumes above and
the Guest-only storage addendum below are closed, purpose-specific revisions,
not a general volume exception. All Linux
capabilities are dropped,
`no-new-privileges`, a role-specific seccomp policy, bounded PIDs/memory/CPU,
no host devices, host mounts, daemon sockets or extra listeners. The sole
operator-owned Docker-control TCB above is an explicit, separately inventoried
exception to daemon-endpoint access, not a general exception to this policy;
its exact containment is pending implementation and observation. The gate
rejects drift and exercises privilege escalation and resource exhaustion.
Each principal binds its reviewed policy by exact digest and the gate checks
that binding against the running container. Equivalent least-privilege
syscall needs may share one policy artifact and digest; forcing unique bytes
per principal is not an isolation control. UID/GID, credential, network and
mount separation remains per principal, and a shared policy must not include
the union of unrelated roles' extra syscalls merely for convenience.

Evidence records the exact observed layer:

- `distinct_container_uid_gid_established=true`;
- `container_namespace_isolation_established=true`;
- `host_user_namespace_mapping_established` only from an actual mapping check;
- `platform_service_account_established=false`; and
- `same_host_local_container_gate=true`.

It must not collapse these facts into an unqualified
`distinct_os_uid_established=true` statement.

### Closed security profile and inventory

Add a closed, canonical, versioned Phase 6 security profile. It binds every
process principal, digest-only image identity, UID/GID, filesystem, capability,
seccomp and resource rule, listener/ingress edge, TLS trust domain/SAN/EKU,
allowed service and egress edge, policy digest, DNS/metadata rule, secret
purpose, certificate timing/revocation policy and cleanup class. Missing,
unknown or duplicate principals/edges, mutable images, extra ports, mounts,
capabilities or networks fail validation.

The Slice 6 internal image identity separates object kind from location;
`ImageDigest` never silently changes meaning. `oci_manifest`/`oci_index`
bind the raw descriptor bytes whether local or registry-hosted. A local
candidate uses a full `sha256:<store descriptor>` launch reference with
`--pull=never`; a registry image uses its real `repository@sha256:<descriptor>`
reference. Both pin the selected platform and OCI config digest, and an index
pins its selected platform-manifest digest. `local_config` is reserved for a
separately proven classic-store config-addressable case, not the default
candidate kind. Current Docker Desktop containerd inspection returns the
top-level OCI index digest in both container `.Image` and image `.Id`, not the
OCI config digest. Consequently the gate independently records runtime store
ID, store descriptor, that container's `ImageManifestDescriptor`, OCI config
digest, platform, and private raw-proof/archive digest; none is renamed into
another. It verifies archive index → the container's actual selected platform
manifest → config and layers using original bytes, cross-checks Docker image
and container inspections including ordered rootfs diff IDs, and rejects
missing selected-manifest evidence. OCI layout `index.json` can be a separate
export wrapper; unknown/unknown attestation descriptors are retained but
never selected as the running platform. Missing/unknown kinds, kind/reference
confusion, wrong selected platform/config/layer, tag fallback and automatic
`RepoDigests`-absence downgrade are denied.

All repository-owned roles may use reviewed local-candidate images in the
Slice 6 same-host gate, including Product, Gateway, all three Provider
instances, Guest, Browser, Desktop, agents, controllers, brokers and relay.
They must execute their real corresponding commands, not Alpine/nc probes.
One byte-identical application image may serve multiple roles, but their
containers, UID/GID, authority and config remain independent. Each candidate
binds an immutable source commit/tree and exact build context, Dockerfile,
toolchain, base, dependency lock, parameters, output store descriptor and
separate OCI config digest. Retain
a re-importable local image archive/OCI output with its digest and verify its
config/rootfs input chain. Dirty-tree diagnostics are not immutable evidence.
No candidate is pushed, published or labeled production; credentials and
runtime configuration never enter it. An archive or candidate-document
digest is not an OCI manifest digest. A native arm64 gate proves only arm64;
a cross-build does not substitute for native runtime validation.

The final immutable gate covers:

- Product, Gateway, Provider, Guest, Browser and Desktop runtime roles;
- Browser and Desktop executor backends;
- six runtime plus Product/Provider migration material agents;
- workload-credential, break-glass and certificate controllers;
- Product and Provider one-shot migration jobs;
- every egress broker and its one-to-one operator-owned policy-state authority;
- the public ingress relay and its two exact published Product/Gateway paths; and
- the existing Desktop broker and Browser runtime security assertions.

External Vault, PostgreSQL and DNS remain outside the repository-owned role
set, but their digest/identity/ingress edges and exact reachable clients are
bound. The gate covers identity substitution, downgrade, wrong SAN/EKU,
expiry/revocation, cross-role/tenant traffic, direct/raw-IP/alternate-DNS/
metadata/rebinding attempts, policy outage, privilege escalation, resource
exhaustion and exact cleanup. Real Browser CDP and Desktop media/input smokes
run under the profile. Slice 4's 50/100 stress matrix is repeated only if its
media/broker timing changes.

## Consequences

- Slice 6 proves local enforcement with real Vault PKI and Docker, not an HSM
  CA, cloud identity, published/signed application image, platform service
  account, deployment, HA or production readiness.
- The Desktop v3 Slice 6 gate uses the exact non-release local-candidate
  image/source identity from ADR 0052. Its protected production-mode command
  is not a production artifact claim. The Desktop Contract, private and attach
  edges must still use the live Desktop Provider principal, mTLS, CRL bootstrap,
  polling and bounded drain; static-key fallback and candidate relabeling are
  forbidden. Slice 7 publishes the executor-v2 runtime and revalidates the
  artifact-dependent security gates before Slice 11 or 14 may use it.
- The descriptor-5 first-operation bootstrap is an operator runbook boundary,
  not automatic HSM, cert-manager, cloud workload identity or platform
  bootstrap. Slices 11 and 14 must replace or explicitly revalidate it in each
  deployment and independently administered environment.
- Slice 7 owns SBOM, signature, provenance and publication for all images.
  Its final production profile rejects `local_config` and non-release images.
  It independently verifies the exact published artifacts, repeats every
  security/behavior gate affected by image, entrypoint, base, dependency,
  identity, network or config change, and checks the final complete inventory.
  Candidate evidence is not made publishable by changing a digest label.
- Slice 11 translates this frozen contract into Docker, Apple Container and
  Kubernetes profiles and validates platform ServiceAccount, NetworkPolicy,
  PodSecurity and user-namespace behavior. It may not weaken the contract.
- Slice 14 repeats the security contract from published artifacts in an
  independently administered environment.
