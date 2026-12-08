# Upstream MCP servers

The manifest schema in
[`crates/waygate-manifest-types/src/lib.rs`](../../crates/waygate-manifest-types/src/lib.rs)
is the code of record. The gateway repo carries representative fixtures under
[`crates/waygate-upstream/tests/fixtures/servers/`](../../crates/waygate-upstream/tests/fixtures/servers/);
a deployment supplies the served set through its servers volume.

Manifests are strict: a key the schema does not define, at the top level or
inside any nested block, fails the load with an error naming the upstream and
the key. Every path that reads manifests applies this, including the served
directory, `import`, the dashboard editor and ledger recovery, so a misspelled
setting can never be silently ignored. Remove obsolete keys from the served
files before upgrading. A ledger snapshot stored before the upgrade may still
carry such a key; the first clean load records the served set as a new
snapshot, so recovery has a readable version again.

## Trust classification

`trust` says how far the gateway trusts an upstream, and selects the defaults
for what the gateway sends it:

| | `internal` | `external` (the default) |
|---|---|---|
| Identity token (`X-MCP-Identity`) | sent | withheld |
| Trace context and caller baggage in tool-call `_meta` | forwarded | withheld |
| Plain `http://` URL | allowed | refused at load |

Use `internal` for a server that is part of the deployment, typically reached
over its own network, and `external` for a hosted or third-party service. A
server that does not set `trust` is `external`, so a new server never receives
caller identity by accident.

Two settings override the defaults per server:

```yaml
name: hosted-search
transport: http
url: https://mcp.search.example.test/mcp
trust: external
identity:
  forward: true        # send the identity token to this external server
  claims: []           # subject only: leave out the email and groups claims
forward_trace_context: false
```

`identity.claims` lists the optional claims to include, `email` and `groups`;
when it is absent both are included, and the subject, issuer, audience, times
and actor are always present. Settings that could not take effect are refused
at load: `identity` on a stdio server, `identity.claims` on a server that does
not receive the token, and `auth.catalog_probe_groups` on a server that does
not receive the token's `groups` claim. Tier A token exchange and Tier C peer
assertions keep working on either classification; a Tier C peer assertion is
still sent on `Authorization` when the `X-MCP-Identity` copy is withheld. Trace
forwarding also applies to stdio servers, because trace context travels in the
request body. A reload applies a change to these settings without
reconnecting; when the same reload also changes the connection, such as the
URL, the new settings take effect together with the new connection. The
classification and its effective identity and trace settings appear in
`GET /api/v1/servers` and in the `server` resource read through
`gateway-observe`.

Upgrading: classify every server that should keep receiving identity, trace
context or plain-HTTP traffic as `internal` before moving to a gateway that
enforces this; an unclassified plain-HTTP server fails to load.

## Classification authority: claims are not policy

There are two explicit classification modes. They are compatibility modes, not
two sources that may be blended:

| `classification_mode` | Upstream MCP supplies | Gateway catalog owns |
|---|---|---|
| `manifest` (default) | Tool schema and description | `risk`, `side_effects`, `pii`, admission, roles, approvals |
| `mcp_annotations` | Standard MCP behavior hints, namespaced action metadata, and result trust labels | `risk`, admission, authorization, approval requirements, result release, audit policy |

The default preserves every existing server unchanged. Select
`mcp_annotations` only after the upstream publishes complete metadata and the
catalog has reviewed the resulting behavior hash:

```yaml
name: deployment-controller
classification_mode: mcp_annotations
tools:
  - name: workloads.apply
    risk: high
    approved_behavior_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

In annotation mode, every admitted tool must publish all four standard hints:
`readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint`. It
must also publish a bounded object under
`io.modelcontextprotocol/action-metadata` containing input destination and
sensitivity, return source and sensitivity, outcome, and `requiresReview`.
Missing or malformed claims, a missing approved hash, or a live hash mismatch
quarantine the tool; the gateway never invents permissive defaults.
Classifier values remain bounded open strings, as the experimental draft
allows, and unknown action-metadata members are preserved in the behavior hash.
The gateway does not freeze the draft into a private enum or discard future
extension fields. A reviewed vocabulary evolution therefore requires an
ordinary hash approval, not a gateway code change. Titles are included in the
reviewed descriptor: presentation text can carry prompt injection just as a
description or schema comment can.

At invocation, annotation mode derives `side_effects` from `!readOnlyHint`.
Input and output sensitivity come from the corresponding action-metadata
classifiers. `none`, `public`, and `operational` are non-sensitive; any other
bounded classifier—including a future value the gateway does not yet
recognize—is treated as protected rather than rejected. This lets the
extension evolve without silently making a new data class public or forcing a
gateway release for every vocabulary addition. `risk` is never derived from
these claims; the reviewed catalog remains authoritative.

Approval authority is a separate, deployment-owned manifest choice:

- `approval_mode: per_call` is the default. The gateway honors
  annotation-native `requiresReview` and the governed catalog's
  `requires_approval` flag; either may require a live grant.
- `approval_mode: policy_only` explicitly suppresses those two ordinary
  sources for that upstream. Use it only when Cedar service policy governs the
  complete side-effecting surface. It does not grant access and it does not
  disable a Cedar approval overlay, which remains independently authoritative.

The mode is keyed only to reviewed manifest configuration. An upstream name
never selects approval behavior, and omitting the field preserves the ordinary
per-call requirement.

The pinned Rust MCP library cannot yet preserve extension keys inside its typed
`ToolAnnotations`. Until it can, the gateway accepts action metadata from
`Tool._meta["io.modelcontextprotocol/action-metadata"]`. The normalizer also
recognizes the extension's intended location inside `annotations`, so moving to
a future library representation does not change the policy contract. This is a
wire-format bridge only. It does not make `_meta` authoritative.

Annotations remain advisory claims. The MCP tools specification requires
clients to treat them as untrusted unless the server is trusted, and recommends
human confirmation and output validation. The action-metadata vocabulary is an
experimental draft, not a stable MCP recommendation. The gateway therefore
canonicalizes and hashes these claims, while the reviewed catalog and Cedar
remain the enforcement authority:

- [`Tool` annotations and security considerations](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- [`io.modelcontextprotocol/action-metadata` experimental draft](https://github.com/modelcontextprotocol/experimental-ext-tool-annotations/blob/main/specification/draft/action-metadata.mdx)
- [`io.modelcontextprotocol/trust-annotations` experimental draft](https://github.com/modelcontextprotocol/experimental-ext-tool-annotations/blob/main/specification/draft/trust-annotations.mdx)

Sensitivity is not a capability prohibition. An MCP server may expose a
bounded, typed configuration, log, or secret operation when its upstream API
supports that operation. The server labels the behavior and returned data; the
gateway decides who may discover, approve, invoke, audit, or receive it.
Removing the typed operation merely pushes operators toward direct APIs,
shells, or credential-store access that bypass those controls. Bounds and
schemas constrain the requested operation; they must not redefine a useful
upstream capability into an unusable special case.

The behavior hash covers the complete serialized tool descriptor retained by
the MCP client library: name, title, description, input and output schemas,
all retained annotations, icons, and the entire `_meta` object. Arbitrary schema
members and metadata values participate without interpreting their claims.
Object key order is canonicalized; array order and field presence remain
significant. Both classification modes use this fingerprint for drift review.
Annotation mode also requires that exact hash in `approved_behavior_hash`;
importing the manifest records it as the approved tool-version identity.

**Obtaining the hashes without direct reach to the upstream.** The gateway
already holds the connected sessions, so the manifest change preview reports
the observed hashes for you — no `classify` run against the upstream network
is needed for a mode flip. Runbook for migrating a connected server to
`classification_mode: mcp_annotations`:

1. Draft the annotation-mode manifest with placeholder (or stale) hashes
   and pass it to `gateway-admin.preview_change` (the dashboard queues
   neither compute nor render this section). For every
   annotation-mode server in the candidate, the effect's `observed` section
   lists each live tool's `observed_behavior_hash` and a `draft_status`:
   `match`, `mismatch`, `missing_from_draft` (live tool the draft omits),
   `ambiguous` (connected lanes disagree — no hash can admit it), or
   `invalid_metadata` (the upstream's annotations/action metadata do not
   normalize; fix the upstream, no hash will help). `would_quarantine`
   is the admission prediction: every non-`match` name.
2. Copy each `observed_behavior_hash` into the draft and re-preview until
   every tool reports `match` and `would_quarantine` is empty.
3. Propose. Keep the capture-to-approval window short: if the upstream
   redeploys in between, admission quarantines the changed tools on
   publish. Re-preview and propose the current hashes; if durable tool-change
   quarantine is enabled, also review the exact replacement through
   [tool change review](../guides/security.md#review-an-upstream-tool-change).

Do not combine the mode flip with a connection-shape change (transport,
protocol, url, command, auth, mTLS, session, or identity settings): publishing a new shape
re-dials, so contracts observed on the current sessions cannot predict the
redialed catalog — the preview refuses with an explanatory note. Publish the
shape change first, then re-preview the flip.

The section is computed read-only from the live sessions and is deliberately
the RAW live catalog — including tools discovery hides (unclassified,
quarantined, policy-restricted) — because a complete annotation manifest
must cover every live tool or admission quarantines the omissions. That
completeness is why the gates control who reads it, never what it contains:
default tenant only (the pool is gateway-wide; other tenants must not probe
liveness); the maker floor (`mcp:propose`, matching the namespace gate — the
propose-only automated maker is exactly who the section exists for — or
`mcp:admin`; never a peer-asserted principal); a server the observer's
API-key profile blocks is omitted; a profile confining the observer to a
subset of a server's live tools withholds that server's whole report with a
note; and Cedar discovery parity — an observer the live policy denies
`SearchTools` on the server, or leaves any live tool undiscoverable,
likewise gets a withheld note (evaluated with the same gate predicates
`tools/list` uses), so this surface can never enumerate what discovery
hides from the same credential. Complete or absent, never filtered. A
disconnected or not-yet-registered server reports `connected: false` with a
note instead of guessing. Any mismatch is hidden and refused until the
catalog entry is reviewed and updated. Admission rules on the callable NAME
across the complete session catalog: every descriptor advertising the name —
on every connected lane — must match the approved hash, because `tools/call`
identifies the operation by name alone and lane publication intersects lanes.
The governed catalog's row participates under the same identity: its
classification mode must match the live manifest's mode, and in annotation
mode its version identity must equal the manifest-approved hash AND its
imported risk must equal the manifest risk before its facts overlay the
live contract — the hash alone would wave through a risk-only manifest
change, and a mode split would overlay an annotation-imported row's
forced-false legacy flags onto a legacy tool. In manifest mode, a stored
catalog input schema remains the validation authority only while the current
upstream descriptor has the MCP-required object root; a malformed live root is
carried to Stage 2 and refused rather than hidden behind the stored schema.
When no catalog row governs (fallback), an annotation-mode snapshot still
binds the manifest-approved hash into its contract identity, so generations
that differ only in description or a sibling namespaced claim stay
distinguishable through
Code Mode and dispatch. An annotation-mode resolution with an EMPTY
published contract fails closed outright: an admitted descriptor always
publishes at least its input schema, so emptiness means the manifest and
the published inventory diverged (e.g. a failed index publication after a
classification reload) and nothing reviewed would be bound to the call.
The published descriptor's own behavior hash must also equal the resolving
generation's approved hash — the published view is read separately from the
manifest snapshot, and this binding refuses any reload interleaving instead
of returning a mixed-generation snapshot to validation, authorization, or
Code Mode discovery. A reload that updates the pool and the catalog non-atomically
therefore yields a fail-closed refusal until both authorities activate the
same generation — never an execution under another generation's facts. A failed doorbell/SIGHUP catalog reconcile
arms a retry on the next tick even without a manifest change, which is what
heals that refusal without operator action. Until a retry succeeds, manifest
configuration health stays degraded with the catalog failure as its detail, so
the Servers page's stale-configuration banner names it; each tick publishes
health after its reconcile attempt. Every dashboard-reload reconcile
attempt arms the same latch, so an interleaving with a concurrent
doorbell/SIGHUP run converges the catalog to disk truth on the next tick.
The latch is generation-fenced: a tick observes the owed generation before
reading disk and settles only that observation on success, so a stale
reconcile racing a newer dashboard arm cannot silence the newer obligation.
The dashboard applies the pool BEFORE reconciling — the legacy baseline
order, since manifest-mode resolution overlays catalog risk unconditionally
and a catalog-first commit would govern a still-serving legacy contract with
premature facts. Drift telemetry and the configured quarantine threshold
also apply; a configured database persists tool-change review decisions.
Code Mode contracts carry separate hashes for annotations and action metadata,
so an invocation cannot silently cross a discovery-to-dispatch metadata change.
The binding runs end to end: the invocation pipeline hands its Stage-1
admitted contract identity to the pool, which re-resolves the tool under the
selected connection's read lock and refuses (retryably) when the identity no
longer matches — so a reload that swaps in a different *approved* contract
mid-call cannot execute claims the earlier stages never validated. In
annotation mode the pool additionally reads the executing session's own
`tools/list` immediately before every RPC — the fresh ephemeral session under
the default `per_call` isolation, and the pooled long-lived session under
`reuse` (including forced-reuse stdio, since the pool handles no
`notifications/tools/list_changed`) — and requires the called tool to match
`approved_behavior_hash` on the session that executes it. That costs one
extra upstream round-trip per call in either isolation mode; it is the price
of the exact-hash binding. Manifest mode retains its existing schema and
description hash coverage; durable review adds a refusal check when a database
is configured. Observing a contract that matches the stored review decision
and the latest durable approval takes one unlocked read and writes nothing;
only a difference takes the tenant catalog lock to record the change and
quarantine it.
Annotation-mode authorization facts now DERIVE from the reviewed claims:
side-effect behavior from the standard hints, sensitivity from the
input/return classifications, and the approval requirement from
`requiresReview`. The drift-quarantine threshold still keys on the
conservative side-effecting posture, so annotation-native drift always sits
inside the `high` and `medium` bands.
For compatibility with existing Cedar schemas and audit columns, annotation
mode projects `input_sensitive || output_sensitive` into the `pii`
fact. That field means “protected input or output” for annotation-native tools;
it is not a separate upstream-authored PII category, and the cross-cutting PII
overlay (`15-pii-default.cedar`) still governs which auth methods may touch a
`pii`-tagged tool. A deployment that uses a Cedar service grant as the complete
direct-call write control can opt that upstream into
`approval_mode: policy_only`; the service grant should pair a narrow permit
with a confinement forbid so unrelated principals remain denied. The
synthetic `example-deployer` fixture demonstrates that permit-plus-forbid
pattern with its `deploy-operators` role. Every Code Mode source form, including reviewed skill scripts, uses the
same direct channel and approval decision as calls made directly by the
same principal. Code Mode adds no read-only or connector-call-count ceiling.

Every annotation-native result that is returned to the caller must carry
explicit boolean `sensitive` and `untrusted` values under
`io.modelcontextprotocol/trust-annotations`. Missing or malformed labels are
withheld. The requirement covers error results too: an `is_error` result
still hands its content to the caller, so exempting it would let an upstream
leak unanticipated sensitive content through an error. A result labelled
sensitive is released only when the
admitted action metadata anticipated protected OUTPUT (distinct from the
combined `pii` fact, which also covers protected input) and Cedar authorized
the call. On the MCP tool-call path the gateway preserves the complete trust
object on the returned result, including `untrusted` and future members.
Through the Code Mode connector adapter the same enforcement runs at the
call boundary, but the connector contract hands the sandboxed runtime the
structured value only (no MCP `_meta` channel); that runtime executes inside
the gateway trust boundary. Trust labelling governs handling; it does not
remove sensitive reads from discovery or make the result unusable after an
authorized call.


Do not compensate for absent upstream metadata with direct API calls, shell
access, or credential-store reads. Either keep that server in `manifest` mode
or fix the typed MCP server. Inherited secrets that an upstream API cannot
return remain unavailable; classification metadata does not manufacture access
to them.

### Per-operation refinement and its Code Mode consequence

A tool that dispatches on one of its own arguments can name that argument as a
`discriminator` and classify individual values, refining `risk`,
`side_effects`, and `pii` per operation. A tool-level entry must be at least as
severe as every operation it names; the loader and the importer both enforce
that ceiling, and an entry that exceeds it is dropped rather than applied.

On an ordinary tool call, a value no entry names leaves the tool-level
classification in force. That fallback is conservative for risk, precisely
because of the ceiling.

Code Mode uses that same tool-level fallback for unnamed values. Per-operation
classification refines governance for known values; it is not an additional
Code Mode reachability requirement.

## Scope

`inline_response_threshold_bytes` is an optional positive integer at the server
level. It overrides `GATEWAY_INLINE_RESPONSE_THRESHOLD_BYTES` for every tool
on that upstream; omission inherits the saved app default from Settings →
Response delivery (initially 16 KiB), unless the environment variable overrides
it. Edit the server override in Servers → server configuration → Responses.
Manifest reload applies the override
without reconnecting, while admitted calls retain their manifest snapshot.
See [large structured responses](../file-transfer.md#large-structured-tool-responses)
for the byte measurement and file-delivery conditions.

`long_running_tools` is an optional list of tool names at the server level.
Each must also appear in `tools`, once. When a client declares the MCP tasks
extension on a call to a listed tool and the upstream has no native task
binding, the gateway runs the call in the background and answers with a task;
see [gateway-run tasks](tasks.md#gateway-run-tasks-for-long-running-calls).
Edit it in Servers → server configuration → Responses. Manifest reload applies
it without reconnecting. It has no effect on an upstream that runs tasks
itself, and editing it there, like any manifest edit, stops that upstream's
outstanding native task IDs from resolving.

This document covers:

- The `UpstreamManifest` schema: `name`, `transport` (HTTP / SSE / stdio),
  `protocol` (MCP client lifecycle: `auto` | `legacy` | `2026-07-28`),
  `url` / `command`, `env_passthrough` (variables a stdio child receives; see
  [stdio child environment](#stdio-child-environment)), `auth` (static
  credentials) and `headers` (fixed request headers; see
  [static upstream credentials](#static-upstream-credentials)),
  `exchange` (RFC 8693 token
  exchange config), `tools` (per-tool classification), `resources`
  (URI-prefix ownership and risk classification), `session`
  (per-upstream connection-pool tuning), `trust`, `identity` and
  `forward_trace_context` (see [trust classification](#trust-classification)),
  `limits` (the [per-server call limits](#per-server-call-limits)). `protocol` defaults to `auto`:
  probe with `server/discover`, and fall back to the legacy `initialize`
  handshake if that probe fails at all. `protocol: legacy` skips the probe
  and is the operator escape hatch for an upstream known to be older, or
  one that answers the probe in a way that misleads the bridge.
  `2026-07-28` requires discovery and never falls back — an operator who
  pins it wants a migration failure to surface, not to be downgraded past.
  SSE transport is legacy by definition: `auto` resolves to the legacy
  handshake there and an explicit `2026-07-28` is refused at manifest
  load. Per-call tool-call dials reuse their lane's result as described
  below; every other dial runs the configured mode fresh. The negotiated
  generation is per-lane state, visible per server in the
  admin Servers view, `GET /api/v1/servers` (`protocol_versions`), and the
  `gateway_upstream_protocol_generation` gauge.

  **Why `auto` bridges on any discovery failure, not just
  `METHOD_NOT_FOUND`.** The SDK downgrades only when the peer answers the
  probe with `METHOD_NOT_FOUND`, and renegotiates only on a structured
  `UNSUPPORTED_PROTOCOL_VERSION`. Both are behaviors of a server that
  already speaks the stateless generation. A server predating it cannot
  produce either: the probe carries an `MCP-Protocol-Version` header for a
  version it does not know, so it is refused at the transport or session
  layer — as an unsupported version, an unexpected non-`initialize`
  message, or a missing session — before any dispatch could report the
  method unknown. Relying on the SDK condition alone therefore makes
  `auto` mean "new generation only", and every older upstream fails to
  connect. The bridge is deliberately not conditioned on the shape of the
  failure: a legacy refusal and an unreachable upstream are both transport
  errors distinguishable only by SDK message text, and matching on that
  text would stop bridging the day the wording changed.

  **An `initialize` handshake proposes the newest version the SDK knows.**
  The `auto` bridge, `protocol: legacy`, per-call legacy dials, SSE, stdio,
  and the `classify` scaffold all propose it, and the upstream answers with
  the version it will speak. An upstream that speaks the newest version
  answers with it and keeps no protocol session. Proposing an older version
  instead would make that upstream open a session for every per-call dial,
  and a session-limited upstream then refuses calls once its limit is
  reached. Only the SDK's own `auto` fallback after a refused discovery
  proposes `2025-11-25`.

  **A failed connection reports what the upstream did.** When a
  streamable-HTTP dial fails during the handshake or its first `tools/list`,
  the dial error, and with it the `upstream connect failed` log line, ends
  with a bounded summary of the HTTP exchanges that dial made. For example:
  `tools/list failed: Transport closed; HTTP exchanges on this dial: POST
  server/discover -> HTTP 503 after 1 ms; POST initialize -> event stream,
  2 events, 1 data event, closed by the gateway after 1 ms; ...; POST
  tools/list -> event stream, 1 event, 1 data event, no readable answer to
  this request, first other data event: error without an id, code -32600:
  Bad Request, ended normally after 1 ms`. Each entry gives the gateway's
  own JSON-RPC method, the HTTP method, the outcome (accepted, JSON, an event
  stream with its event counts and how it ended, or a failure with its HTTP
  status when known), and the elapsed time. A request's event stream that
  ended without a readable answer says so and describes the first data event
  that was not one: a notification or request by method, a response or error
  for another request, an error without an id with its code and a bounded
  message, or why the SDK cannot read it. The SDK drops such events without
  reporting them, which is why its own error says only `Transport closed`.
  Both attempts of an `auto` dial share one summary, so it also shows how
  discovery failed before the bridge. The summary accompanies failures the
  dial reports itself, including its own handshake deadline. A caller's
  deadline that ends a stalled dial first, such as the reconnect deadline or
  the boot deadline on a `tools/list` that never answers, reports only that
  deadline. It keeps the 12 most recent exchanges and counts older ones. It
  never contains a request, a result, a header value, the bearer token, or
  the session id; upstream text appears only as a bounded error message.
  The SDK error text in front of it is capped at 1024 bytes with control
  characters escaped. Recording stops when the dial finishes, so traffic on
  an established connection is never recorded.

  The cost is one refused probe per dial against an upstream that cannot
  discover. Boot and re-probe lanes pay it, as does every other dial except a
  per-call tool call, including per-call resource reads and file transfers.
  Under `auto`, a per-call tool session reuses the generation its lane
  negotiated, so a legacy upstream is dialed straight into the `initialize`
  handshake. If that upstream has since
  upgraded and refuses the handshake, the per-call dial tries discovery alone,
  and the lane records the new generation the next time it is re-dialed.
  Until then each such call pays one refused handshake.
  Migration therefore stays observable without a probe on every call. A `protocol` change is a
  connection-shape change: reloads re-dial it. The `session` block carries
  `concurrency` and `isolation` (`per_call` | `reuse`).

  **The gateway does not limit calls in flight to an upstream unless the
  upstream asks for it.** Without `concurrency`, every call is admitted at
  once: a `per_call` call shares a pooled lane only for its tool view, and a
  `reuse` call that finds every pooled session busy runs on its own fresh
  session rather than waiting. Set `concurrency` on an upstream that cannot
  manage its own load; it becomes the most calls in flight to that upstream,
  later calls wait in arrival order, and it also replaces the global
  `GATEWAY_UPSTREAM_POOL_SIZE` as that upstream's pooled lane count. stdio
  serves one call at a time regardless. Per-tenant, per-principal,
  per-server and per-tool request rates are governed separately by opt-in
  rate-limit policies.

  Isolation defaults to the **safe**
  posture: `per_call` for HTTP/SSE (a fresh upstream session per call, so
  no cross-call or cross-principal state can leak through a reused session
  — a property MCP does not guarantee), and `reuse` for stdio (a child
  process is a single long-lived session). Set `isolation: reuse` on an
  HTTP/SSE upstream you trust to drain per-session state between calls, to
  save the per-call `initialize` round-trip. stdio always reuses,
  regardless of the field.

  **The gateway closes its lanes when it shuts down.** A stateful upstream
  holds a session for each lane until the gateway deletes it, and an upstream
  with a fixed session table refuses new sessions while that table is full.
  Graceful shutdown therefore closes every pooled lane once in-flight calls
  have drained, so the next gateway process is not refused while the old
  sessions wait for their idle expiry. Size such an upstream's table for twice
  its lanes, because a catalog refresh dials the replacement lanes before it
  closes the current ones, plus the per-call sessions it serves concurrently —
  and set `concurrency` to bound those, because without it nothing does.

  **Measure that round-trip before trading it for a wider trust boundary.**
  What `per_call` costs depends on the upstream and the path to it, so read it
  from the deployment rather than assuming. A quantile of
  `mcp_upstream_session_establish_seconds{server}` is what each call pays to
  establish its own session; compare that against the upstream's own work, from
  `mcp_upstream_latency_seconds{server}`, in absolute terms rather than as a
  ratio — the two cover different operation populations, which
  [the telemetry reference](telemetry.md) sets out. If establishment is a small
  part of a call, the safe default is also the cheap one and there is nothing
  to trade.

  `mcp_upstream_session_isolation{server,isolation}` names each upstream's
  resolved mode; join it on `server`. Generation matters too, and the
  establishment histogram carries its own `generation` label for it: MCP
  `2026-07-28` removed protocol-level sessions and the `initialize` handshake,
  so establishment is a different and typically much cheaper operation on a
  stateless upstream than on a legacy-lifecycle one, and a measurement taken
  against one says little about the other. Read that label rather than joining
  `gateway_upstream_protocol_generation`, which describes the pooled lanes: a
  per-call session negotiates independently, so under `protocol: auto` the two
  can disagree for the same upstream. The block also carries `scope`
  (`per_principal` | `shared`, default `per_principal`): because the slot
  pool is shared across callers and the gateway may forward per-caller
  identity to a network upstream (Tier-B `X-MCP-Identity` for any
  issuer-wired HTTP/SSE upstream, plus a downscoped bearer under `exchange`
  / `tier_c_peer`), `isolation: reuse` on **any** HTTP/SSE upstream would
  reuse one session across callers. That combination is **refused at
  manifest-load time** unless the operator consciously sets `scope: shared`
  — otherwise use the per-caller-safe `per_call` default. Whether identity
  is actually wired is a runtime property the manifest can't see, so the
  guard is conservative (covers Tier-B, not just `exchange` /
  `tier_c_peer` / `tier_a_required`). It is a validation gate, not a
  dispatch knob: the gateway does not implement per-principal session
  *pooling* because `per_call` already provides per-caller isolation with
  no benchmark-backed reason to widen the trust boundary for low-QPS
  identity-forwarding upstreams. stdio is exempt (a single child-process
  session, not a shared HTTP pool).

  A governed `per_call` HTTP invocation may make one immediate recovery
  attempt when dial, initialization, the executing session's annotation
  contract read, or request handoff fails while tool dispatch is still proven
  absent and the exact admitted contract proves the tool is read-only, has
  known approval requirements, and requires no approval. Both attempts share
  one original deadline and one breaker permit; deadline-bounded session
  cleanup cannot extend that budget. MRTR continuations, side-effecting or
  approval-unknown tools, reused sessions, and every failure after the tool
  request enters the transport worker are never replayed. Operational failures
  return the closed `phase` vocabulary plus `retryable`, `attempts`, and
  `trace_id`; full transport detail stays in protected logs. An upstream MCP
  application error remains the upstream's typed error response. Set
  `session.retry_on_setup_failure: false` to suppress this automatic recovery
  for one upstream; omission/`true` keeps the one-retry default. The setting is
  request-path policy and hot-applies on reload without replacing healthy
  sessions. A dynamic Cedar approval requirement is treated the same as a
  catalog/annotation approval requirement: once a grant is consumed, setup is
  single-attempt.
- `ToolClassification` semantics and the `classification_mode` authority split
  above. Operator review is required before an unclassified tool becomes
  callable.
- MCP resource forwarding: a manifest may declare `resources` entries with a
  literal absolute `uri_prefix` and `risk` tier. Claims provide routing and
  authorization facts together: `resources/read` routes directly to the
  unique declared owner and Cedar receives the declared risk. Prefixes may
  not overlap anywhere in the loaded manifest set, and `mcp-file:` is reserved
  for the independent file-transfer plane. Put the resource kind before an
  opaque handle (for example `browser://screenshot/{handle}/{name}`) so a
  stable prefix can classify it. Declarations are the only source of
  resource ownership. A URI no declaration covers is refused as not
  advertised, and no upstream is asked what it lists to decide who owns a
  URI: a listing is the upstream's own claim, so an upstream that listed
  another upstream's URI could otherwise receive its reads. An upstream that
  declares nothing has no readable resources, and the gateway logs a warning
  when such an upstream first connects while advertising the MCP Resources
  capability. Reconnects and fresh sessions do not repeat it; a reload that
  removes the last declaration or rebuilds the upstream's connections reports
  it again. Declare a prefix for every upstream whose resources should be
  readable before upgrading a deployment that relied on undeclared reads.
  `resources/list` preserves upstream order and collapses metadata-free empty
  upstream pages inside the current gateway request, so upstreams with no
  resources do not consume client pagination slots. Resource-bearing pages and
  empty pages with meaningful `_meta` remain individually observable. Its
  opaque cursor carries one 50-upstream-page budget across the full downstream
  pagination sequence, while each request retains a 30-second deadline. Only
  upstreams that declare a prefix are asked to list, and each page keeps only
  the resources under that upstream's own declarations, so a listing never
  advertises a URI that is unreadable or routes elsewhere.
  `resources/templates/list` aggregates complete template catalogs from those
  upstreams under the same fleet-wide limit, keeping only templates whose
  literal start is under the serving upstream's declarations; the gateway
  therefore returns no downstream cursor. Owner resolution for a read consults
  only declarations and has a 30-second deadline; if it misses the deadline,
  the read is not sent and the caller receives
  `data.error = "resource_owner_lookup_failed"` with `retryable` and
  `trace_id`, recorded in the audit row and the log under that trace id. A
  declared prefix remains reserved even when its owner is hidden from the
  caller, so that URI space is never served by another upstream.
  Resolution carries a fleet-wide routing generation into dispatch; a reload
  that changes claims or the upstream set invalidates the admission and the
  read returns `data.error = "resource_routing_changed"` so the caller retries
  from resolution instead of reaching an upstream under stale ownership or
  risk. Original resource URIs are not rewritten. Caller profile restrictions and the server-level
  Cedar discovery decision apply before dedicated `ListResources` or
  `ReadResource` authorization. A profile with a populated `allowed_tools`
  list is tool-confined and exposes no native resources; a resource-capable
  profile uses `allowed_servers` without `allowed_tools`. Cedar evaluates
  reads against a `Resource` entity whose `resource.uri` is the exact upstream
  URI and whose `resource.risk` comes from the matching declaration. For a
  downstream request that advertises HTTPS file downloads, the gateway also
  forwards that capability to the selected upstream and governs any returned
  file-backed resource through the normal file lifecycle. Without that
  request-local signal the upstream must keep returning ordinary inline
  resource contents. Every native read carries the configured raw response
  ceiling (`GATEWAY_RESOURCE_RESPONSE_MAX_BYTES`, 4 MiB by default) into the
  streamable-HTTP client, which refuses an oversized response before rmcp can
  deserialize it. The public error is `resource_response_too_large` and carries
  `limit_bytes`; streamable HTTP enforces the ceiling for both JSON and
  SSE-framed replies. Legacy SSE and stdio transports return
  `bounded_resource_read_unsupported` because they cannot provide that
  pre-buffer guarantee. A governed file read
  can still transfer up to the independent file-service ceiling (1 GiB by
  default, or the server's
  [`limits.file_max_bytes`](#per-server-call-limits)): only its bounded
  descriptor crosses the MCP response path. Textual
  resource contents run through the configured response-inspector chain before
  file staging; blob contents deliberately remain outside text inspection.
  A tool-only upstream remains transport-eligible for its tools without being
  treated as a resource owner.
  The pool retains its normal circuit breaker, concurrency limit, timeout,
  tombstone, and session-isolation behavior. A Code Mode tool result that names
  a session-retained resource is the exception to independent resource
  checkout: after URI authorization, its bounded `resources/read` runs on the
  exact checked-out MCP session before that session is released. A fresh
  `per_call` session cannot recover another session's retained state.
- Resource identity delegation is deliberately fail-closed where the current
  resource bridge cannot honor the configured authority. Tier-B identity
  forwarding is supported for issuer-wired HTTP/SSE upstreams. An upstream
  configured with `tier_a_required`, `exchange`, or `tier_c_peer` is omitted
  from the aggregate resource catalog; the pool also refuses direct resource
  operations rather than silently sending them with weaker credentials. Other
  resource-capable upstreams remain available.
- The `classify` CLI for scaffolding starter legacy manifests against a live
  upstream. It omits `classification_mode` (which means `manifest`) and emits
  conservative low/no-side-effects/no-PII placeholders so an operator must
  review the result. Switching to annotation mode is a separate reviewed
  change.
- Transport configuration: HTTP/SSE upstreams behind Docker networks,
  stdio for local development only, with the child environment described in
  [stdio child environment](#stdio-child-environment).
- Reload semantics: SIGHUP (or the Postgres doorbell / dashboard **Reload
  manifests**) triggers a manifest re-read with atomic swap; **adding or
  removing a server applies live** — a newly-listed server is dialed and
  published into the registry, a delisted one is drained and
  dropped — with no restart.
- Reconnect / circuit-breaker behaviour: how failed upstreams come back and
  how `/api/v1/servers/{name}/reconnect` targets recovery. A healthy session is
  intentionally a no-op on that route. Use
  `POST /api/v1/servers/{name}/catalog/refresh` or the admin-scoped
  `gateway-control.refresh_server_catalog` MCP tool to replace a healthy or
  unhealthy session, run a fresh MCP initialization, traverse up to 50
  paginated `tools/list` pages, and atomically republish the classified
  inventory. A longer or non-terminating cursor stream fails the replacement.
  If every replacement dial fails, the prior session and inventory keep
  serving. The Servers dashboard exposes the same
  admin-only action in each server's Overview panel and renders the structured
  added / removed / behavior-contract-changed result. Its table, the dashboard
  Overview, and the REST server list share the pool's runtime snapshot: breaker state,
  connected/configured lanes, published inventory, and drift-quarantine count.
  That snapshot derives one operator-facing runtime state for every surface:
  `connected` only when every configured lane is present and the breaker is
  closed, `degraded` when some capacity remains but lanes are missing or the
  breaker is half-open, and `disconnected` when no lane is present or the
  breaker is open. This is
  deliberately separate from the durable catalog lifecycle (`live`,
  `quarantined`, and so on). The `gateway-observe` `server` resource publishes
  `catalog_status` and joins runtime fields only onto catalog rows
  already visible to that tenant. The joined projection carries the tri-state
  as `runtime_status`, plus `last_success_at`, bounded `last_error_class`, and
  `next_retry_at` from the same pool snapshot. Raw transport errors remain in
  protected logs/audit and never enter these operator-facing fields.
  Prometheus exposes the same tri-state as the one-hot
  `gateway_upstream_runtime_state{server,state}` gauge. A catalog row
  with no loaded runtime entry reports null runtime fields rather than
  pretending to be healthy or leaking another tenant's runtime-only name.
  Agents holding
  `mcp:propose` can instead queue `upstream.reconnect`,
  `upstream.refresh_catalog`, or `upstream.quarantine.clear` through
  `gateway-admin.propose_change`; an admin approval executes the same shared
  operation on the approving replica. Use the governed `config.reload` action
  when every replica must reconcile policy and/or manifests: it rings the
  fleet-wide Postgres doorbell rather than touching only one in-memory pool.
  These pool controls also leave durable per-tool contract quarantines intact.
  Use [tool change review](../guides/security.md#review-an-upstream-tool-change)
  to inspect and accept an exact replacement. They do not change a durable `mcp_servers.status =
  'quarantined'` row. Restore that layer with the distinct governed action
  `catalog.server.unquarantine`; its proposal captures the exact catalog row
  version and approval atomically transitions only `quarantined -> live`.
  The Catalog dashboard exposes that proposal flow on quarantined rows, while
  its in-page Approve button remains limited to initial proposed/approved rows.

## Reserved upstream names

An upstream `name` cannot contain `.`. Downstream MCP calls use the public
`<server>.<tool>` form and route by the first dot; tool names may contain dots,
so reserving dots out of the server component is what makes every dotted
identity round-trip to exactly one upstream tool. Shown names without dots
are mapped back to the one configured server name they begin with, then to that
server's one matching tool, never by splitting; a shown name that more than one
server could begin is refused. An upstream whose shown
name equals a built-in namespace's, or begins with it followed by `_`, is
refused for the same reason as the dotted collisions above; see
[clients that reject dots in tool names](../tools-list.md#clients-that-reject-dots-in-tool-names).

`validate_manifest_invariants` refuses an upstream whose `name` collides with
a namespace the gateway routes itself, so it can never be silently shadowed at
dispatch:

- The built-in MCP namespaces `gateway-admin`, `gateway-observe`,
  `gateway-control`, `gateway-files`, and `codemode` (exact name OR a
  `<ns>.`-prefixed name — the built-in dispatcher intercepts any `<ns>.*`
  tool call). Optional surfaces remain reserved while disabled so enabling
  them cannot silently shadow an existing upstream. Source of truth:
  `waygate_core::RESERVED_BUILTIN_NAMESPACES`.
- The inference plane's `llm` namespace (`waygate_core::LLM_RESERVED_NAMESPACE`),
  **exact match only** — the LLM model resolver intercepts the exact `llm`
  server, not `llm.*`. Owned unconditionally whenever the binary runs (the
  manifest guard can't see whether the LLM path is configured), so a manifest
  with `name: llm` is refused at load even on an MCP-only deployment. This is a
  reserved name: choose another name for an MCP upstream.

## Stdio child environment

A `transport: stdio` upstream runs as a child process of the gateway. The child
does not inherit the gateway's environment. It receives only these variables,
each with the gateway's value when the gateway has it set:

- `PATH`, so the command and any program it starts can be found;
- `HOME` and `TMPDIR`, where language runtimes and package launchers keep
  caches and temporary files; and
- `LANG`, `LC_ALL`, and `TZ`, so text encoding and timestamps match the
  gateway.

None of these carries a credential. Every other gateway variable is withheld,
including the identity signing key (`GATEWAY_IDENTITY_SIGNING_KEY_PEM`), the
upstream credentials that manifests name in `auth.bearer_env`, and database
connection settings.

To give the child another variable, name it in `env_passthrough`:

```yaml
name: example-tools
transport: stdio
command: [/usr/local/bin/example-tools, --stdio]
env_passthrough:
  - EXAMPLE_TOOLS_API_TOKEN
  - http_proxy
```

Each entry is a variable name, never a value. The gateway passes its own value
through, so a secret stays in the gateway's environment and out of the manifest
and its version history. A name uses ASCII letters, digits, and underscores and
does not start with a digit; a repeated name is refused. If the gateway has not
set a named variable, the child starts without it and the gateway logs a
warning that names the variable, never a value. Manifest load refuses
`env_passthrough` on HTTP and SSE upstreams, which start no child process.
Changing the list re-dials the upstream like any other connection-shape change.

The `classify` CLI starts a stdio server with the same environment. Pass
`--env-passthrough NAME` once for each variable the server needs; the
scaffolded manifest lists the same names.

The child still runs as the gateway's operating-system user. The filter keeps
secrets out of a well-behaved server's environment, and so out of anything the
server logs or forwards from it, but it is not a sandbox: a hostile server
running as the same user can still inspect the gateway process. The `prod`
deployment profile refuses stdio upstreams for that reason.

## Network transport deadlines

HTTP and legacy-SSE receive streams use the shared gateway HTTP factory through
`waygate_upstream::http_policy`. Their client intentionally has no total request
timeout because a healthy MCP response stream may remain open indefinitely, but
that lifetime does not leak into setup or writes:

- TCP/TLS connection establishment is capped at 10 seconds;
- the initial request plus first protocol event/initialize response is capped at
  15 seconds (the pool's boot/redial deadline remains the outer authority); and
- each legacy-SSE JSON-RPC POST is capped at 5 seconds.

The runtime dialer and `classify` CLI use the same helper. The legacy-SSE reader
and writer share cancellation: a failed write, a closed stream, or dropping the
transport closes the peer task and response body rather than leaving a detached
receive request in the connection pool. Do not add a generic read timeout to the
receive client; quiet streams are valid unless an upstream protocol declares a
heartbeat contract.

## Static upstream credentials

An HTTP or SSE server can require a static credential. The `auth:` block
configures at most one of four ways to send it, each read from a named
environment variable, or from the bounded file its `<NAME>_FILE` companion
names, so a manifest never holds a secret value:

| Setting | Sent as |
|---|---|
| `bearer_env: NAME` | `Authorization: Bearer <value>` |
| `header: {name, value_env, prefix}` | `<name>: <prefix><value>`, for example `x-api-key` |
| `query: {name, value_env}` | a `name=<value>` parameter added to every request URL |
| `basic: {username_env, password_env}` | HTTP Basic; an absent `password_env` sends an empty password |

A hosted server that asks for its key in a header, such as Exa:

```yaml
name: exa
transport: http
url: https://mcp.exa.ai/mcp
auth:
  header:
    name: x-api-key
    value_env: MCP_GATEWAY_UPSTREAM_KEY_EXA
```

`header.name` may be `Authorization` with a `prefix` such as `Token ` for a
service that uses another scheme. `basic`, and a `header` named
`Authorization`, write the same header as `exchange:` and `tier_c_peer:`, so a
manifest may use only one of them. A query-parameter secret is added only where
the request leaves the gateway: the configured URL, logs and errors never
contain it, and transport errors are reported without their URL.

`headers:` adds fixed, non-secret request headers to every request over HTTP
or SSE:

```yaml
headers:
  x-client-name: waygate
```

Header names the gateway or the MCP transport sets itself, such as `Accept`,
`Content-Type`, `Host`, `X-MCP-Identity` and the `Mcp-*` headers, are refused,
as is `Authorization`; credentials belong in `auth:`. Names must be valid HTTP
field names, values may contain only visible characters, spaces and tabs, and a
header may not repeat the `auth.header` name. Both blocks are refused on stdio
servers. Changing either re-dials the server. A rotated secret value is read by
every new dial: each per-call session, which is the default, every reconnect
and every recovery attempt. A session kept with `session.isolation: reuse`
keeps the value it dialed with until it reconnects.

## Upstream request destinations

An HTTP or legacy-SSE dial resolves the configured `url` host and sends that
connection's requests only to the resolved addresses. The requests carry the
static credential from `auth:`, the caller's identity headers, and on streamable HTTP
the MCP session headers, so they stay on the configured scheme, host, and port:

- Upstream requests never follow redirects, on either transport. A redirect
  fails the request with an error that names the server and the redirect
  status and says the redirect was refused. The error does not repeat the
  redirect target. Set `url` to the address that serves MCP without
  redirecting.
- A legacy-SSE `endpoint` event may name any path on the configured origin,
  as a relative or an absolute URL. An endpoint with another scheme, host, or
  port fails the connection with an error that names the server and the
  announced origin and says the endpoint was refused. A server behind a proxy
  that announces its internal address must announce a relative path or the
  configured origin instead.

The runtime dialer and `classify` CLI share this client policy through
`waygate_upstream::http_policy`.

Streamable HTTP lanes retain a credential-free HTTP client across per-call
sessions. Each dial still resolves and checks the destination; it reuses the
client only when the host, port, and complete resolved address set match.
The client retains at most four idle connections per host for 30 seconds.
MCP sessions, caller identity, credentials, response limits, and cancellation
remain separate for each call. A changed destination replaces the lane's cached
client; in-flight sessions retain their own original pinned client.
Connections using mTLS build a fresh client on every dial so rotated certificate
and trust files take effect as before.

## Per-server call limits

The optional `limits` block bounds each call to one upstream and the files it
returns. Every field is optional, and an omitted field inherits the
gateway-wide setting:

```yaml
name: example-search
transport: http
trust: internal
url: http://example-search:8080/mcp
limits:
  call_timeout_seconds: 900
  call_response_max_bytes: 268435456
  file_max_bytes: 10737418240
  resource_file_preparation_seconds: 600
tools:
  - name: search
    risk: low
```

- `call_timeout_seconds` replaces `GATEWAY_UPSTREAM_CALL_TIMEOUT_SECONDS`
  (default 300) for this server, with the same meaning and bounds: `0`
  disables the timeout, and any other value must be at least 5. It bounds tool
  calls, resource requests and file authorization requests. A tool call that
  waits for upstream capacity spends the same timeout on queueing and dispatch.
  Expiring in that queue returns `data.error = "upstream_admission_timeout"`,
  `phase: "pre_dispatch"` and `retryable: true`, without sending an upstream
  request or recording an upstream health failure. Caller cancellation also
  ends the capacity wait, even when the timeout is disabled. A tool call that
  reaches it is cancelled as [upstream call cancellation](#upstream-call-cancellation)
  describes.
- `call_response_max_bytes` replaces `GATEWAY_UPSTREAM_CALL_RESPONSE_MAX_BYTES`
  (default 67108864, 64 MiB) for this server, and must be between 1 and
  1073741824 (1 GiB). It counts the raw bytes of the upstream's HTTP response
  to one `tools/call`, or to a task request that returns a tool's result: a
  JSON body, or every byte of the event stream, including progress or log
  notifications sent on it. The gateway stops reading at the limit, so an
  oversized response is never held in memory. The call fails with
  `data.error = "upstream_response_too_large"`, `limit_bytes`,
  `phase: "dispatched_unknown_outcome"`, `retryable: false` and `trace_id`,
  and the message names the server and the limit. The upstream has already
  run the call, so the gateway does not repeat it, and the refusal does not
  count against the upstream's circuit breaker. An upstream error that only
  looks like this refusal is returned unchanged as the upstream's error. A
  result within the limit can still be delivered as a gateway file under the
  [inline response threshold](../file-transfer.md#large-structured-tool-responses)
  rules.
- `file_max_bytes` replaces `GATEWAY_FILE_MAX_BYTES` (default 1073741824,
  1 GiB) for this server, with the same meaning and range: the total bytes of
  the files the gateway stages from one result of this server, whether a
  tool-call result, the files nested in a retained response, or a file-backed
  resource read. It must be between 1 and 9223372036854775807; there is no
  unlimited value. A value above the gateway-wide limit lets this server alone
  deliver larger files, and a lower value tightens the bound for a less
  trusted server. The gateway still enforces any smaller size a file declares.
  A file that would take a result past the limit fails with
  `quota_exhausted`, and the result's staged files are discarded. When a
  retained response is delivered as a gateway file, its body is read into
  memory under a fixed 16 MiB ceiling, so only a value below that ceiling
  changes it. Code Mode materialization of a retained response is not file
  staging and keeps its separate limits, as it does under the gateway-wide
  setting. The gateway downloads file bytes over its own HTTP client, so every
  transport accepts the field. The upload limit stays gateway-wide, because it
  is checked before the gateway knows which server will receive the file.
  Staged files are kept for the
  [file retention](../file-transfer.md#gateway-settings) period and no setting
  bounds their total, so size the storage volume for this server's largest
  results.
- `resource_file_preparation_seconds` replaces
  `GATEWAY_RESOURCE_FILE_PREPARATION_SECONDS` (default 30) for this server:
  the time the gateway allows for downloading every file that one
  `resources/read` result carries. It must be between 1 and 86400 (24 hours).
  Set it together with a large `file_max_bytes` when the server delivers large
  files through resource reads; for example, 5 GiB at 1 Gbit/s takes about 43
  seconds. Tool-call results have no such deadline, and `call_timeout_seconds`
  does not cover the download that follows a call, so a large file limit does
  not need a longer call timeout.

Only the streamable-HTTP client can stop reading one response at a byte count.
A legacy SSE session delivers every response on one long-lived stream, and
stdio reads whole lines from the child process, so neither transport is bounded
by the response limit, and a manifest that sets `call_response_max_bytes` on
either is refused at load. If an upstream closes a call's event stream and the
SDK resumes it on a new one, the resumed stream is bounded only by the SDK's
16 MiB limit on each event.

Load-time validation names the upstream in every refusal. The pool reads
`limits` from each call's manifest snapshot, so a reload applies a change to
the next call without reconnecting and reports it with the other response
settings; a call already in progress keeps the limits it started with. The
file limits are read when the gateway starts staging a result's files, so a
reload applies to results staged after it.

## Upstream call cancellation

The gateway stops waiting for an upstream `tools/call` when its call deadline
(`GATEWAY_UPSTREAM_CALL_TIMEOUT_SECONDS`, or the server's
`limits.call_timeout_seconds`) expires or when the downstream request is
abandoned. A request is abandoned when a 2026-07-28 client closes its
response stream, when a client sends `notifications/cancelled`, or when the MCP
transport shuts down. A 2025-11-25 client that only disconnects does not cancel
its call, because that version says a disconnection is not a cancellation.

The gateway then cancels the upstream request in the upstream's own protocol
generation, as the
[2026-07-28 cancellation rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation)
describe. A legacy or stdio upstream receives `notifications/cancelled`. A
2026-07-28 upstream sees the request's stream close. A per-call session also
ends any request it still has open when it closes, which is what reaches a
2026-07-28 upstream that has not yet started its response. A `reuse` session
shared with other calls cannot close one request that way. Such an upstream
keeps working until it answers, and the next call on that session waits behind
it, within that call's own deadline.

A cancelled call is never repeated. After dispatch its outcome is unknown: the
error and the execution-error audit row carry `upstream_call_cancelled` with the
`dispatched_unknown_outcome` phase, and a deadline carries `upstream_call_failed`
with the same phase. A caller's cancellation does not count against the
upstream's circuit breaker.

## In the meantime

- **Manifest schema:**
  [`crates/waygate-manifest-types/src/lib.rs`](../../crates/waygate-manifest-types/src/lib.rs)
  — `UpstreamManifest`, `Transport`, `ToolClassification`, `RiskTier`
  (re-exported by `waygate-upstream` at the old paths).
- **Pool:**
  [`crates/waygate-upstream/src/pool/`](../../crates/waygate-upstream/src/pool/)
  — connection lifecycle + dispatch (`mod.rs`), reload/reconnect/drift
  (`reload.rs`), health/quarantine reads (`health.rs`), Tier-A/C identity
  (`session_identity.rs`).
- **Classify CLI:**
  [`crates/waygate-upstream/src/bin/classify.rs`](../../crates/waygate-upstream/src/bin/classify.rs).
- **Manifest fixtures:** [`crates/waygate-upstream/tests/fixtures/servers/`](../../crates/waygate-upstream/tests/fixtures/servers/)
  — representative example manifests (one YAML per upstream). The gateway repo no
  longer ships a real served set; a deployment's authoritative set lives on the
  shared runtime volume and is managed through the dashboard/governed publish
  paths.
- **Identity injection for discovery and per-call dispatch:**
  [`crates/waygate-upstream/src/identity_client.rs`](../../crates/waygate-upstream/src/identity_client.rs).

## Version ledger: the Postgres manifest store

`servers/*.yaml` on disk is the **source of truth** for the upstream set
(see
[`docs/server-config-source-of-truth.md`](../server-config-source-of-truth.md)).
The Postgres `server_manifests` store is a **version ledger**: history,
rollback, and last-resort recovery — NOT the boot source. Each ledger row's
`content` is the entire manifest set serialized as ONE YAML sequence (not one
row per server), so a version and its rollback are atomic. Same
draft → published → rolled_back model as Cedar `policy_bundles`, but inverted
in authority: the file wins, the store records.

- **Boot / SIGHUP / Reload load the file**: boot, the
  SIGHUP reload, and the dashboard **Reload manifests** button all read
  `servers/*.yaml` directly. The ledger is consulted ONLY to *recover* when
  the on-disk set is unreadable (a malformed file, a missing/unmounted dir):
  the newest published version is loaded, logged loud, and the config-health
  signal goes **degraded** (a stale-config banner) so a broken file never
  silently serves a wrong or empty set. A cleanly-loaded empty dir is
  authoritative ("no upstreams"), not a recovery trigger. A
  *configured-but-unreachable* DB aborts boot earlier (shared audit-sink
  connect). The prod manifest-safety gate (`transport: stdio` refusal under
  `GATEWAY_DEPLOYMENT_PROFILE=prod`) is applied at activation time on boot,
  SIGHUP, AND the dashboard reload; a refused reload keeps the previous set
  and marks config-health degraded. Reload also compares a candidate disk hash
  with the recently-advanced turnstile pointer: a mismatch means the reader may
  have caught a coordinated multi-file commit in progress. A running replica
  keeps the previous in-memory set and retries on the next doorbell or poll; a
  booting replica refuses that transient snapshot and lets its supervisor retry.
  The writer also syncs `.manifest-write-in-progress` before moving any live
  YAML. If the process or node dies mid-commit, that marker persists, so boot,
  reload, and proposal-context reads reject the incomplete directory; the
  runtime recovers its last complete ledger snapshot and shows degraded health.
  The marker is removed only after the replacement or rollback is verified. A
  complete rewrite that repairs a marked directory also removes the abandoned
  internal archive from the interrupted commit.
- **Publish / Rollback mirror to disk**: the admin REST and dashboard
  publish/rollback paths claim the cross-replica turnstile, mirror the content
  onto `servers/*.yaml` (the source of truth), and THEN record the ledger
  version — disk write before the ledger transition, so the
  change takes effect on the next reload and survives a restart. If the on-disk
  mirror write fails the operation reports loud and **nothing is recorded** —
  the ledger is unchanged (the turnstile is rolled back); a partial write, if
  any, is reconciled on the next reload. A `transport: stdio` set under `prod`
  is refused at this pre-ledger mirror step, so the publish fails outright
  rather than being recorded. Replicas never activate the mirror's transient
  multi-file view: the pointer is advanced before the mirror, reload retains
  the prior set, and an interrupted mirror's synced marker routes readers to the
  last complete ledger snapshot even after the pointer grace window expires.
- **Seed CLI**: `gateway-server --import-server-bundle [<dir>]`
  loads `servers/*.yaml` strictly, applies the prod-safety gate,
  round-trip self-checks the serialization, refuses an empty set, then
  records it as the first ledger version. Distinct from `--import-manifests`
  (which seeds the catalog). Non-idempotent: re-running records
  a new version from the current YAML.
- **Admin REST**: `/api/v1/server_manifests` — `GET` (list),
  `GET /active`, `POST /validate` (parse-only, no persist),
  `POST` (stage a draft), `POST /{id}/publish`, `POST /{version}/rollback`.
  All `mcp:admin`-gated; `503` without a DB. `validate` and the
  create-draft pre-store guard both run `parse_manifest_set` (per-entry
  invariant checks + duplicate-name rejection).
- **Dashboard editor**: `/admin/server_manifests` — a YAML
  textarea (Validate / Save draft), a versions table with per-row Publish
  / Rollback / Load, and **Export active (YAML)** which downloads the
  active version as `servers.yaml`. Mutations delegate to the same store the
  REST surface uses, so audit + validation are identical across both.
- **HITL propose path**: `manifest.stage_and_publish` — a
  `gateway-admin.propose_change` action (`change_executor/`) that takes a full
  manifest-set YAML, validates it, stages a draft, and publishes it on human
  approval: first read the live set and `base_hash` with
  `gateway-admin.get_action_context`, then propose the set with that hash. The
  proposal and approval paths recheck the hash, and the publish core performs a
  conditional filesystem commit before recording the ledger version. A raw NFS
  edit that lands after the database turnstile is therefore preserved and the
  proposal fails for re-preparation instead of overwriting it. This path is
  default-tenant-only while `servers/*.yaml` remains gateway-wide. **Size**: the
  set rides in the change-request `params`, which for this action use the
  document cap (`DOCUMENT_MAX_PROPOSE_PARAMS_BYTES`) rather than the scalar
  default — a real full set outgrows the default well before a deployment is
  large. The set may also be *uploaded* instead of inlined: put the
  `mcp-file://gateway/<id>` returned by `gateway-files.prepare_upload` in
  `content_file` and the gateway substitutes the file's text into `content`
  before the proposal is validated, stored, or reviewed (see
  `docs/agents/hitl-control-plane.md` § "Uploading a document instead of
  inlining it"). The upload keeps the YAML out of MCP JSON-RPC and model
  context; it does not change what the approver reviews or what executes. The
  path that keeps the *proposal* small for large deployments and single-server
  edits is still
  **`manifest.upsert_servers`**, which carries only the *changed* servers (a
  partial set) and merges them into the inspected live set server-side before
  conditionally publishing the reconstructed full set. It can add or replace a
  server by `name`. Use **`manifest.remove_servers`** to remove selected live
  names without reconstructing the complete set client-side; the gateway
  preserves every unselected manifest and conditionally publishes the result
  against the inspected `base_hash`.

A version's `content` references the environment variable *names* that
`auth:` reads, never secret values, so it is safe to display and export. At
dial time the gateway first uses each variable's non-empty value; otherwise it
reads a value of at most 16 KiB from the path in the conventional
`<NAME>_FILE` companion.
The file path is runtime configuration and never enters the manifest ledger;
missing, empty, unreadable, oversized, or non-UTF-8 files fail the dial closed.
Credential paths must resolve to regular files; devices and FIFOs are refused.
The same `auth:` block may include `catalog_probe_groups` for an HTTP/SSE
upstream that role-filters `tools/list`:

```yaml
auth:
  bearer_env: MCP_GATEWAY_UPSTREAM_BEARER_KOMODO
  catalog_probe_groups:
    - service-operators
```

These groups belong only to the gateway-minted catalog-probe identity used for
`initialize` and `tools/list`; the identity is cleared before caller dispatch.
The default is an empty list. Manifests are rejected if the list has more than
32 entries, contains duplicates, or contains an empty, padded, control-bearing,
or longer-than-128-byte group. Stdio rejects the setting because it cannot
forward identity headers. A gateway without an identity signer also rejects the
dial before contacting the upstream, rather than silently ignoring the groups.
Catalog groups also require the default `session.isolation: per_call`; manifests
that select `reuse` are rejected even with `scope: shared`. An upstream may bind
authorization established during `initialize` to the MCP session, so a caller
must never reuse the privileged discovery session.
Changing the list re-dials the upstream and rebuilds its catalog; a failed
re-dial retains the previously active groups and catalog.
`pool.reload_manifests`
hot-applies tool classifications, `exchange`, and tier on SIGHUP / Reload.
**Adding or removing an upstream is also hot:** the registry map is an
`ArcSwap`, and the structural commit is generation-fenced (the newest reload
wins; a stale reload delayed in a slow dial is superseded and applies nothing).
A reload builds and dials a newly-listed server, splices it into a fresh map
under the reload lock, and stores that map (reported `added`). A delisted
server is tombstoned, drained (each slot's conn write lock), and dropped from
the registry map (reported `removed`); an in-flight caller holds its own `Arc` to the entry
and finishes its current calls, while a dispatch that raced the removal and
observes the tombstone (`entry.removed`) is refused, and new lookups miss
immediately. The dispatch hot path reads the map lock-free and clones out the
entry it needs, so a structural swap never yanks an entry from under a live
call.
Connection-shape changes (`url` / `command` / `env_passthrough` / `auth` /
`mtls` / `protocol` / the `session` block) are **re-dialed live** when the slot count is
unchanged: the
old session is torn down and the new shape dialed in place — a fresh identity
cell, a re-resolved bearer, freshly read mTLS material — no restart (reported
`redialed`). The swap commits under every slot's conn write lock, so a
concurrent `call_tool` never runs on the old bearer/cert after the manifest has
advanced, and each lane's dial is bounded by a per-lane timeout
(default 15s) so an unresponsive new target surfaces as `redial_failed` instead
of wedging the awaited reload. The old session keeps serving until a new-shape
session is in hand; if *every* new-shape dial fails the old shape is kept and
the change is reported `redial_failed` (restart-required) rather than blacking
out the upstream. The two shape edits that **resize the slot pool — a
`stdio`↔network transport flip or a `session.concurrency` change — can't re-dial
the existing slots in place (the slot `Vec` is sized once per entry), so they are
**rebuilt live** instead: a fresh entry with the new slot count is dialed
lock-free, then swapped into the registry under the same structural fence as a
hot add (built entries win the reconcile), and the old entry drains via its
`Arc` — in-flight calls on the old shape complete; new calls land on the rebuilt
entry. A successful rebuild is reported `redialed` (no restart) and advances the
stored manifest to the new shape; if *every* new-shape dial fails the fresh entry
is discarded, the old entry is kept whole, and it is reported `redial_failed`
(restart-required) — the same fail-keep-old semantics as the in-place re-dial.
`requires_restart()` keys off `redial_failed`. Note re-dial / rebuild
keys off the *manifest* `mtls` value for a healthy session. Swapping a cert/key
file **in place at the same path** does not proactively replace a connected
client. For a disconnected entry, however, SIGHUP fingerprints the bounded
dial-time credential inputs: changed material starts one fresh retry episode
and is attempted immediately, while an unchanged reload preserves backoff.
Every cert, key, and CA path must resolve to a regular file of at most 1 MiB.

Code: [`crates/waygate-manifest-store/`](../../crates/waygate-manifest-store/)
(store / ledger), `serialize_manifest_set` / `parse_manifest_set` in
[`waygate-manifest-types/src/lib.rs`](../../crates/waygate-manifest-types/src/lib.rs)
(re-exported by `waygate-upstream`),
`resolve_manifests` in
[`waygate-server/src/reload.rs`](../../crates/waygate-server/src/reload.rs),
[`waygate-admin/src/manifest_bundles.rs`](../../crates/waygate-admin/src/manifest_bundles.rs)
(REST), and
[`waygate-admin/src/dashboard_server_manifests.rs`](../../crates/waygate-admin/src/dashboard_server_manifests.rs)
(UI). Migration: `migrations/0037_server_manifests.sql`.

## See also

- [`docs/agents/identity.md`](identity.md) — Tier-A (RFC 8693 token
  exchange) vs Tier-B (gateway-minted identity JWT) and how each is
  selected per upstream.
- [`docs/agents/authz.md`](authz.md) — how `ToolClassification` reaches
  Cedar at call time.

## Native Tasks

A 2026-07-28 upstream may return native Tasks when the gateway explicitly
advertises the extension on that call. The gateway relays lifecycle requests
under the original tool's governance and leaves execution with the upstream.
See [upstream-owned Tasks](tasks.md#upstream-owned-tasks) for retention,
restart and configuration behavior, identity requirements, and file support.
