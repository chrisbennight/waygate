# Release notes

## 4.0.0

This is a major release because tool names change for every client and the
3.1.5 single-underscore built-in names are no longer accepted; dotted names
keep working.

- Every client is now shown tool names without dots, so clients that reject
  dots, such as Google Antigravity, can use gateway tools directly. They still
  drop the few tools whose names keep their dots (see below) and any name
  longer than their own limit, such as Antigravity's 64 characters including
  its `mcp_<config key>_` prefix. A tool's shown name is its dotted name with
  each `.` written as `__`: `codemode.search` is shown as `codemode__search`
  and `garage.buckets.list` as `garage__buckets__list`. `tools/call` accepts either spelling and reads a
  shown name back exactly, so authorization, policies, API-key allowlists,
  audit and routing keep using the dotted name. A tool whose name would not
  read back exactly keeps its dotted name. `gateway-discovery` results,
  connection instructions and built-in descriptions use the shown names; Code
  Mode search, describe and programs keep dotted names. See
  [clients that reject dots in tool names](tools-list.md#clients-that-reject-dots-in-tool-names).
- Upgrade actions:
  - Tool names change for every client. Claude Code shows a tool as, for
    example, `mcp__<key>__garage__buckets__list` instead of
    `mcp__<key>__garage_buckets_list`, so update saved permission rules that
    name gateway tools. Dotted calls keep working.
  - `GATEWAY_UNDERSCORE_TOOL_NAME_CLIENTS` is retired and has no effect;
    startup logs a warning while it is set. Remove it, and update clients
    configured with its single-underscore names (`codemode_search`) to the new
    names (`codemode__search`). A client that 3.1.5 also paired with
    `GATEWAY_CODEMODE_ONLY_CLIENTS` still lists only built-ins; remove it from
    that setting if it should list upstream tools directly.
  - Another gateway that uses this one as an upstream, whether as a Tier-C
    peer or an ordinary upstream connection, classifies tools by exact name;
    update its manifest classifications, `long_running_tools` entries,
    API-key `allowed_tools` entries and policies to the new names, or those
    tools drop out of its catalog or stay denied. Where it pins tool contracts by
    behavior hash (`mcp_annotations`), the name is part of the hashed contract,
    so approve the renamed tools again. It lists them under dotted names such
    as `<peer>.garage__buckets__list`, which clients that reject dots drop.
  - During a rolling upgrade, replicas on an older release reject shown
    names; upgrade all replicas together if that matters.
- The stateless early authorization check also recognizes shown names.
- This release requires no database migration.

## 3.1.5

- MCP clients that reject dots in tool names, such as Google Antigravity, can
  be shown gateway built-in tools with `_` in place of `.` (for example
  `codemode_search`). List them in `GATEWAY_UNDERSCORE_TOOL_NAME_CLIENTS`; pair
  it with `GATEWAY_CODEMODE_ONLY_CLIENTS` so the client lists only built-ins and
  reaches upstream tools through Code Mode. Calls accept either form and get the
  same response, and authorization, audit and routing always use the real
  dotted name. Upstream tools keep their dotted names. Other clients are
  unchanged, and the setting is empty by default. See
  [clients that reject dots in tool names](tools-list.md#clients-that-reject-dots-in-tool-names).
  This release requires no database migration.

## 3.1.4

- OpenAI-compatible Chat Completions routes can use a backend that requires
  no upstream token. Set the provider to `openai` and the route authentication
  to `none`. Both streaming and non-streaming requests remain subject to
  Waygate caller authentication and model access policy. See
  [OpenAI API upstreams](openai-api-upstreams.md).
- Startup compiles configured model routes once and uses those same routes for
  dispatch and catalog publication. Catalog write order is preserved during
  rolling upgrades. This release requires no database migration.

## 3.1.3

- Upstream delivery status preserves `publishing` while publication I/O is
  unfinished. Recovery guidance supports upstreams that retire terminal upload
  entries: missing status never proves failed or prevented publication, and
  callers inspect the known destination's size and digest rather than waiting
  for a retained receipt or replaying blindly. Cancellation still requires
  explicit release confirmation and never deletes committed artifacts. No
  new receipt cache, storage, migration or configuration is introduced.

## 3.1.2

- File output normalization updates JSON text blocks that mirror the inspected
  structured result, so redundant content carries the same gateway file
  references. Code Mode excludes those normalized mirrors while preserving
  distinct text, images and resources. Direct MCP clients retain a normalized
  JSON text mirror. No migration or configuration change is required.

## 3.1.1

- Code Mode connector errors expose optional bounded `fileRecovery` details for
  gateway file-input failures. Agents can distinguish size, type, staging and
  receipt-capacity refusals before a delivery record exists, retain their
  original gateway file, and inspect known publication, retry and cleanup facts.
  Only caller-owned delivery handles and safe typed facts are included; arbitrary
  upstream error data, private upload addresses and credentials are excluded.
  Existing error codes, messages and `toolError` details remain available, and
  previous Code Mode continuations remain supported. No migration or
  configuration change is required. See [Code Mode errors](codemode.md).

## 3.1.0

- Large file ingestion has caller-owned delivery status and cancellation through
  the gateway. Clients can retain and reuse the original gateway file after a
  refusal, discover delivery handles after a lost response, and inspect bounded
  history without splitting or repackaging files. Upstream capacity, size and
  type refusals retain safe recovery information without exposing transfer
  credentials or private upload addresses.

- Cancellation uses an optional upstream lifecycle extension and rechecks the
  originating tool's current authority and configuration. It preserves source
  files, committed artifacts and uncertain publication. Definite prepublication
  rejection reclaims staging when supported, including terminal native task
  results when polled. Unknown outcomes never trigger automatic replay. Older
  upstreams remain usable with lifecycle recovery reported unsupported; recovery
  storage outages may require upstream expiry or operator cleanup. Existing
  active byte-transfer concurrency defaults are unchanged. See
  [file recovery](guides/files.md#recover-delivery-into-an-upstream).

## 3.0.1

- Code Mode preserves bounded application error codes and messages in the
  Error's optional `toolError` detail after response inspection and release
  checks. Existing `upstream` refusal codes remain available, and application
  claims stay separate from gateway authorization decisions. Unsupported or
  oversized detail stays generic; extra context, metadata, and uninspected
  JSON-RPC error data are excluded. Synchronous and started calls share the
  contract, and earlier continuations remain supported. No migration or
  configuration change is required.

## 3.0.0

- Inference now uses supported provider APIs. Consumer subscription credentials,
  token refresh, consumer model listing and CLI request fingerprints are
  removed. This is a breaking configuration change: migrate on a release that
  accepts both routes, qualify API access and pricing, then remove retired
  credentials, discovery fields and `surface: codex` configuration before
  upgrading. Historical usage and catalog records remain readable; legacy
  catalog aliases are withheld from model discovery and refused before cache
  lookup or provider contact. Invalid API-key reloads preserve the prior key.
  MCP authentication and upstream MCP OAuth are unchanged. Follow the
  [API-only migration guide](api-only-inference-migration.md).

- Gemini Developer API routes support explicitly selected generateContent models,
  streaming and tool conversations while retaining the gateway's policy and
  accounting. API credentials are separate from Google subscription access.
  Vertex AI, workload OAuth, Interactions, Live and native image/audio/embedding
  operations are outside this adapter. See [Gemini API upstreams](gemini-api-upstreams.md).

- Administrators can inspect upstream compatibility without initiating new
  probes or background work. The report distinguishes configured support,
  declarations, observed state and unavailable or stale evidence. Schema warnings
  include listed tool definitions that were withheld before admission.

- Tenant administrators can inspect recently observed MCP clients per authenticated
  identity and credential-profile scope. Client name and version remain
  self-reported evidence. The report documents its process-local retention,
  capacity, replica and restart limits; it is not a durable client inventory.

- Client schema qualification records the tested Claude Code and Codex CLI
  behavior against controlled model endpoints. Optional compatibility profiles
  remain opt-in, with explicit retirement criteria; generic SDK client metadata
  does not establish the product using it. See [SDK compatibility](mcp-sdk-compatibility.md).

- Legacy SSE removal still requires upstream migration. Completion and task
  notification delivery still await released SDK support. This release does not
  add MCP Apps, a replacement transport stack or a background polling worker.

## 2.4.0

- Skills discovery and delivery match the finalized extension, including modern
  cache hints. Dynamic Git-backed skills do not claim verified static manifests
  or directory reads. The official Rust MCP SDK is upgraded to rmcp 3.9.0;
  typed Skills requests retain the gateway's approval and authorization path.

- Native Anthropic Messages support preserves version and feature headers,
  provider error status and retry metadata, and incremental Messages streams
  for Claude Code. The upstream uses an Anthropic API key; clients continue to
  authenticate to the gateway. See [the native Messages profile](inference-plane.md#48-native-anthropic-messages-profile).

- Responses requests carrying `previous_response_id` stay on their stable
  primary credential and endpoint, with one attempt. Provider-owned
  conversation state is never moved to a fallback backend. Stateless requests
  retain their configured failover behavior.

- OpenAI API routes require an explicit API-key credential envelope. Supported
  image generation and editing now work through the official API while keeping
  existing admission, policy, usage, size limits, and single-attempt delivery.
  API model discovery uses an explicit qualified Responses selection. Follow
  [API migration](openai-api-upstreams.md) before changing existing aliases or
  credentials; legacy subscription routes remain during that transition.

- The SDK compatibility report records adopted fixes, retained gateway
  boundaries, and independent client evidence. Dormant MCP log-level parsing is
  removed; Roots, Sampling, and Logging remain unadvertised or refused as
  documented. Ordinary logs, files, resources, and inference remain available.

- Legacy HTTP+SSE migration guidance now reflects finalized SEP-2596. Transport
  removal remains gated on dependency migration. Task notification delivery
  still awaits released SDK support; this release does not add a second
  transport or background polling worker. See [SDK compatibility](mcp-sdk-compatibility.md)
  and [legacy transport migration](legacy-sse-migration.md).

## 2.3.0

- Chat Completions clients can send the model's earlier reasoning back on
  assistant messages, as coding agents such as OpenCode do on every turn.
  `reasoning_content`, `reasoning`, and `reasoning_details` reach an
  OpenAI-compatible upstream unchanged, under the name the client used, and
  are left out for Anthropic, Gemini, and Responses upstreams. Tool-calling
  conversations with reasoning turned on no longer stop after their first
  tool call. The fields are still rejected on non-assistant messages or in the
  wrong shape. No migration or configuration changes are required.

- Streaming Chat Completions requests may set `stream_options.include_usage`,
  which OpenAI-compatible clients send by default. Streams from Anthropic,
  Gemini, and Responses upstreams then end with a usage chunk, as
  OpenAI-compatible upstreams already did. Requests without the option keep
  their previous behavior, and other `stream_options` keys are still rejected.
  A cached streamed completion keeps the provider's usage, so a later cache
  hit can report it. No migration or configuration changes are required.

- Responses requests from coding agents can ask for encrypted reasoning and
  reasoning summaries and supply a prompt-cache hint. Responses upstreams
  receive these options; other upstream protocols return only what they can
  actually produce. Unsupported output requests still fail with a clear error.

- Responses clients receive a Chat Completions upstream's reasoning as plain
  reasoning text in both unary responses and streams. Replaying that reasoning
  sends it back with the original assistant turn and its tool calls. Encrypted
  reasoning remains with Responses upstreams; the gateway never invents
  signatures, encrypted content, or summaries. No migration or configuration
  changes are required.

## 2.2.2

- The dashboard's Decisions badge reads the pending decisions each time it
  refreshes, so it no longer reports work that the Decisions queue does not
  list. It refreshes when a page is restored with the back or forward button,
  when its tab becomes visible, and periodically while the tab stays visible.
  An expired session keeps the last count instead of starting a sign-in in
  the background. No migration or configuration changes are required.

## 2.2.1

- A database test of the bulk change-request panel checks each request's
  focused view instead of the tenant-wide list, so pending requests that
  other tests create in the shared tenant can no longer make it fail. The
  gateway's behavior is unchanged. No migration or configuration changes are
  required.

## 2.2.0

- A blocking `codemode.execute` or `codemode.resume` stops when its client
  cancels the request, as the MCP cancellation rules require, instead of running
  on with nobody to receive its result. It makes no further connector calls, and
  with an execution store it ends as `cancelled`. Detached and task-augmented
  executions are unaffected. The tool description and the Code Mode guide say
  when to use a detached execution instead. No migration or configuration
  changes are required.

- `codemode.executions` accepts `include_finished: true` to also list the
  caller's finished executions until their retention ends, so a caller whose
  response was lost can learn how the execution ended without its id. The
  default listing is unchanged. Migration `0123` adds an index so the new
  listing reads only the caller's own retained rows. No configuration changes
  are required.

## 2.1.0

- Code Mode programs can run independent connector calls at the same time.
  Every binding gains a `start` method that returns a promise, so
  `Promise.all` over started calls overlaps at the upstream instead of running
  one call after another. `GATEWAY_CODEMODE_MAX_CONCURRENT_CONNECTOR_CALLS`
  (default 8, reported by `codemode.limits`) bounds the calls one execution has
  in flight; further calls wait their turn. Calls with side effects run one
  at a time while reads overlap. Existing synchronous calls are unchanged.
  Cancellation is now observed while calls are in flight; a call with side
  effects that is already running still finishes and is recorded, and one
  still waiting its turn is never sent.
  Contract stamps advance to SDK 8 and runner 11; 7/10 stays continuable.

- OpenAI-compatible audio APIs: `POST /v1/audio/speech` with streaming,
  standard Realtime transports, and `POST /v1/audio/transcriptions` for
  completed audio files. Each is opt-in through a model registered with the
  matching `kind` and its declared capabilities, and applies the gateway's
  model authorization, credential-profile restrictions, quotas and audit.
  Provider credentials stay server-side. Migrations `0119`, `0120` and `0122` extend the model registry
  for these kinds. See the [audio APIs](audio-api.md).

- An upstream manifest can set `limits.file_max_bytes` and
  `limits.resource_file_preparation_seconds`, replacing the gateway-wide file
  staging limit and resource file deadline for that server.

- Approvers reviewing a held tool call see its argument values. Migration
  `0121` adds their storage.

- Change-request cards name each change's target, show current and proposed
  values, state what approving does, and lead policy and server-set previews
  with the change. A requested tool change appears as one Decisions entry.

- Change requests support selected approval of independent new rate-limit
  policies. Full captured intent and individual approval conditions remain in
  force; per-item results distinguish partial reviewer quorum from completed
  approval, execution success, and failure. Privileged or dependent changes
  retain individual review. No migration or dependency changes are required.

- Pending invocation requests, including current direct-channel Code Mode calls,
  support selected approval or denial with complete review, operator reasons,
  and recoverable per-item results. Approval grants exact single-use permission
  without running tools or restarting programs. Historical approval-bound Code
  Mode waits offer reviewed denial only. Their listing reads metadata, and full
  reviewed denials refuse a changed request at the owning store.

- Direct invocations awaiting human approval have a durable administrator review
  queue when the PostgreSQL catalog is configured. Notifications link to retained
  requests; approval issues a single-use grant for an exact retry and does not
  run the tool. Migration `0118` adds bounded request storage without argument
  values. Operator guidance covers expiry, retention, and evidence recovery.

- Skills and Decisions support selected approval or rejection of pending skill
  candidates, with complete supporting-file review, required operator reasons,
  and recoverable item outcomes. Distribution decisions retain exact content
  identity and do not grant tool or script execution permission.

- Administrators can select pending tool definitions on Tool changes or
  Decisions, review their complete comparisons, and approve replacements or
  keep them blocked together. Initial approvals require individual gateway
  risk choices. Each selected definition retains its existing authorization
  and freshness checks.
- Recent bulk decisions retain per-item outcomes and interrupted progress for
  the administrator who submitted them. Repeated confirmation does not repeat
  a claimed submission. Database migration `0117` adds the receipt storage;
  existing individual decision flows are unchanged.

## 2.0.1

- Upload and download authorization over upstream HTTP preserve transfer fields
  when the response includes standard MCP `_meta` metadata. Streamed replies
  answer upstream pings, and method-level refusals retain their error category.
- Retained JSON responses import file descriptors nested in objects and arrays.
  The download helper can read their rewritten gateway file addresses. The
  response and its attachments publish together under the caller's ownership
  and the existing transfer budget.
- An upstream that verifies the gateway's identity token no longer refuses the
  gateway's first connections after a restart. The gateway now serves its
  identity key set before it connects to upstreams; until startup completes,
  every other path answers `503 Service Unavailable`.
- Clients on MCP revision 2026-07-28 can read resources that an upstream on
  an earlier revision provides. Those reads previously reached the client
  without the required `resultType`, and the client rejected them. Clients on
  earlier revisions see no change.
- The warning that an upstream offers resources its manifest declares no
  prefix for appears once, when that becomes true, instead of on every
  connection to the upstream. It appears again after a reload removes the
  last declaration or rebuilds the upstream's connections.

## 2.0.0

This release changes which upstream manifests the gateway accepts. Read
**Upgrading from 1.x** before deploying it.

### Upgrading from 1.x

- **Classify every upstream server.** Each manifest sets `trust: internal` or
  `trust: external`; a server without it is `external`. External servers receive
  no identity token (`X-MCP-Identity`) and no trace context, and an external
  server with a plain `http://` URL fails to load. Mark every server that is part
  of the deployment, and every plain-HTTP server, `trust: internal`. Per-server
  `identity` and `forward_trace_context` settings override the defaults. See
  [trust classification](agents/upstreams.md#trust-classification).
- **Unknown manifest keys are errors.** A key the schema does not define fails
  the load and names the server and key. Remove obsolete or misspelled keys.
- **Resource reads use declared prefixes only.** Native resource reads and
  listings reach an upstream only through `resources` URI prefixes declared in
  its manifest. The gateway no longer finds a resource's owner by asking
  upstreams what they list, because an upstream could list another upstream's
  URIs and receive its reads. Declare a prefix for every upstream whose
  resources should stay readable; the gateway logs a warning for an upstream
  that advertises resources without one. Once a server declares any prefix,
  its retained connector responses must also fall under a declared prefix, or
  large results from that server are refused. See [upstreams](agents/upstreams.md).
- **Stdio upstreams get a minimal environment.** A stdio child receives a fixed
  non-secret baseline plus the variables its manifest names in
  `env_passthrough`, instead of the gateway's whole environment.
- **Upstream requests stay on the configured host.** Redirects are refused,
  and an SSE upstream's message endpoint must share its configured origin.
- **Stage manifest keys by editing the served files.** Versions before 2.0.0
  ignore the new keys, so they can be added ahead of the upgrade. On those
  versions, the dashboard manifest editor and `gateway-admin` manifest actions
  re-serialize the whole set and drop keys they do not know. Make any
  admin-tool manifest changes first, then add the new keys directly to the
  served `servers/*.yaml` files, and avoid admin-tool manifest writes until
  2.0.0 is running.
- **Database migrations `0112` to `0116` run at startup.** A 1.x image refuses
  to start against the migrated database, so take a backup before upgrading if
  you may need to roll back.

### Added

- The `mcp-files` helper can redeem a transfer grant with its own key and the
  gateway file address: `mcp-files download --uri <mcp-file address> --dest <path>`
  and `mcp-files upload --uri <address> --file <path>`. Clients no longer need
  to pass the prepare result to the helper. The previous standard-input form
  still works.
- Per-server upstream credentials: an API key in a named header, a query
  parameter or HTTP Basic, plus fixed non-secret headers.
- Per-server call timeout and tool-call response size limit, and a gateway-wide
  tool-call response size limit (default 64 MiB).
- Long upstream calls run as gateway tasks for clients that support tasks, and
  abandoned upstream calls are cancelled.
- A provider-native Anthropic Messages inference surface.
- Code Mode: programs run as async functions, console output returns to the
  caller, and standard text, URL, crypto and clone helpers are available.
- Dashboard: a page listing every blocked tool, where calls are refused,
  per-tool output-schema rejection details, and a before-and-after view of each
  catalog drift event.
- Response delivery: file thresholds can be configured globally and per
  upstream server.

### Changed and fixed

- A refused tool call says why, without revealing hidden tools.
- Tool search, discovery and built-in tool lists are more compact, and
  `tools/list` continuations are served from the first page's captured view.
- `/readyz` answers without taking a lock or waiting on an upstream.
- In-flight MCP work finishes before the transport closes on shutdown, and
  pooled upstream sessions are closed.
- Resource reads send upstream only metadata the gateway builds.
- File tool responses no longer include a scanner status.

## 1.1.0

- Persist review and quarantine of changed upstream tool contracts, with a
  dashboard workflow for accepting a specific observed contract. The additive
  `0111_tool_contract_reviews.sql` migration stores the review state.
- Support recipient-aware email approval policies and document the workflow.
- Refresh dashboard branding and workflow documentation.

- Preserve upstream-declared response schemas in legacy MCP discovery and Code
  Mode, including nested response types. Catalog schemas retain precedence and
  existing output-validation behavior is unchanged.
- Include declared response schemas in Code Mode discovery identities so clients
  can detect changes. Runtime admission and saved execution bindings are unchanged.

## 1.0.0

Initial public release of Waygate.

- Govern MCP tools and model inference through a shared identity, Cedar policy,
  quota, and audit boundary.
- Discover tool capabilities progressively, transfer files, load verified skills,
  and orchestrate calls with Code Mode.
- Review proposed gateway changes through the administration dashboard.
- Run the gateway as a distroless container and use the `mcp-files` helper on
  Linux, Windows, and macOS.

Start with the [local tutorial](../examples/quickstart/README.md). For production,
follow the [configuration guide](configuration.md) and
[operator runbook](operations.md). Feature prerequisites and current limitations
are described in the [documentation index](README.md).
