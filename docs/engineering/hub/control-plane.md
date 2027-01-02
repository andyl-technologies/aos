# Hub control plane and console

This page defines the relationship between the AOS Hub API, the `aos hub` CLI,
and the authenticated settings web application, and the checked manifests that
keep them in parity. The topology records and invariants are described in
[topology.md](topology.md) and [domain-model.md](domain-model.md).

## Parity boundary

The public remote control plane consists of every end-user operation that can
inspect or manage a running Hub without direct database, process, or deployment
access. Every capability in that boundary has:

- an `aos.hub.v1` Connect-JSON contract;
- an `aos hub` command with stable JSON output;
- an authenticated Web workflow when the capability is meaningful to a human;
- one permission and scope interpretation across all clients; and
- equivalent native and Cloudflare Worker behavior.

Public registry browsing, package installation, system-image discovery, and
downloads use their own end-user interfaces. They are API- and CLI-backed
where applicable, but are not part of settings merely to satisfy parity.

The following are not end-user control-plane capabilities:

- starting or configuring the native Hub process or Worker deployment;
- schema migration, backup restoration, root recovery, or recovery of the
  key that seals secrets at rest;
- controller reconciliation reports and storage-provider callbacks; and
- direct database inspection or repair.

The checked capability manifest classifies these exclusions explicitly. A
missing interface is never treated as an implicit exclusion.

## One API, three clients

The Connect API is the sole management authority:

```text
management page --session bearer, in process------------+
                                                        |
aos hub login --> access JWT + refresh credential ------+--> aos.hub.v1
                                                        |
service account --> access token --> access JWT --------+
```

The credential terms (access token, access JWT, refresh credential) are
defined in [tenancy-and-auth.md](tenancy-and-auth.md#credentials).

Management pages call the same service methods as the Connect API, inside the
Hub process and with a bearer minted from the signed-in session. Those methods
check access, plan, and apply. The pages add presentation: they turn a form
into the generated request types and turn plans and failures into plain
language. The CLI does not inspect Hub storage or invoke hidden operator
endpoints; it serializes the generated ProtoJSON request types.

Every unary request over the network sends the shared
`connect-protocol-version: 1` contract exported by `aos-hub-api`; the
native and Worker dispatchers reject a missing, repeated, or different value.
This is one protocol constant used by all clients and servers, not parallel
client-specific spellings.

The authenticated organization inventory is also the tenant-bootstrap entry
point.
A user with no memberships can open it and the dedicated organization-creation
page. The API remains the sole authority for live invite-only and signup-domain
policy when the user plans creation; route visibility does not duplicate or
bypass that policy.

A Web route's organization slug is only a locator. The request resolves it once
to the immutable authorization scope, and every permission on the page is
evaluated against that scope from live grants. Constructing `org:{slug}` or
parsing a stable scope back into a slug is forbidden.

Long lists are paged with the API's opaque `next_page_token`, carried in the
address so that a page can be linked and reloaded. Malformed tokens are
rejected even when the selected inventory is empty.

Every durable desired-state mutation follows one interaction:

1. Read the resource and exact resource version.
2. Submit a plan request with an idempotency key and expected version.
3. Present the semantic diff, effect manifest, warnings, and confirmation hash.
4. Apply the returned immutable plan and confirmation hash.
5. Follow any returned operation to a terminal state.
6. Reload canonical resource state.

In `aos hub`, every durable mutation exposes this interaction through two
explicit subcommands:

- `<resource> <action> plan <planning-flags> --idempotency-key <KEY>` creates a
  reviewed plan and never accepts `--plan-id`, `--confirm-hash`, or `--yes`.
- `<resource> <action> apply --plan-id <ID> --confirm-hash <HASH> --idempotency-key <KEY> [--yes]`
  is sealed: it never accepts or requires planning flags and requires interactive
  confirmation on a TTY or explicit `--yes`.

Stale plans are never silently recomputed during apply. A client may preserve
the user's draft while requesting a new plan, but it must present the new
effects for confirmation.

Resource versions are opaque compare-and-swap tokens. For resources that can
be deleted and recreated under the same logical key, the token binds both the
monotonic row revision and an immutable incarnation. Numeric equality alone is
not sufficient: a plan for revision one of a deleted incarnation must fail
against revision one of its replacement. Plan-request idempotency is checked
before reading mutable target state, so retrying the exact request returns the
original plan even after that plan has changed or deleted the resource. The
service and its atomic apply transaction are the only production mutation
path; direct table seed helpers are compiled only into test fixtures.

## API and runtime parity

The canonical protobuf definitions under `api/proto/aos/hub/` and the generated
`aos-hub-api` crate are the single source of truth for Hub control-plane RPCs,
wire types, and Connect paths. Native and Worker are the only supported
runtimes. Non-Connect HTTP endpoints are limited to the authentication,
account, invitation, and public browsing routes listed below. The service
authorization implementation is the authority for each method's permission and
scope.

The native console integration suite renders management pages, checks that they
reveal nothing to people without access, and checks that changes require the
form token. The real-workerd deployment fixture
(`pkgs/tools/aos-hub-worker-do-e2e.nix`) completes an authenticated read plus
one reviewed plan/apply mutation through the production Worker route stack.

## Management pages

Management pages are rendered on the server with [Maud](https://maud.lambda.xyz)
templates in `crates/hub/aos-hub-service/src/web/console/manage`. That crate
compiles for native and `wasm32`, so the native, hybrid, and Worker deployments
serve the same pages from the same code. There is no client application:

- the first response already contains the content and only what the caller may
  see;
- a page works before, or without, its script; and
- the browser holds a bearer only while uploading files.

### Cross-mode runtime behavior

- **Native-only (`aos-hub`)**: serves embedded static assets, renders pages
  in-process against local SQLite or PostgreSQL, and uses zero external proxies.
- **Hybrid (Cloudflare Worker + Native origin)**: the lean hybrid Worker does
  not link `aos-hub-service` HTML rendering (`index.wasm` stays well below 2 MiB
  gzipped); Cloudflare `[assets]` serves `/_assets/*` directly at the edge,
  anonymous browse HTML is edge-cached, and signed-in management GET/POST
  requests proxy to Native under a dedicated `SignedIn` origin-shield class.
- **Worker-only (Cloudflare Worker + `HubDb` / request-shard DOs)**: runs the
  same Maud templates inside resource-affine Durable Objects (`Control`,
  `Tenant`, `Registry`, `Cache` shards). Per-request scope memoization in `Cx`,
  concurrent RPC joins, client-side rule validation in `hub.js` before server
  checks, and gentle live-region backoff keep DO round-trips bounded while
  keeping `worker-only` `index.wasm` well below the 9 MiB gzipped CI budget.
  Committed management actions stamp an internal signal stripped by the outer
  Worker to invalidate the browse directory KV revision immediately, including
  on `303 See Other` redirects.

### Directive copy standard

All Hub pages follow an engineer-to-engineer, directive copy standard: no
explanatory page ledes, section intros, concept tutorials, or reassuring filler.
Copy is retained only for dynamic object identity, required syntax/limits,
irreversible/security consequences, unimplemented-feature limitations, or
actionable error recovery.

First-party scripts under `/_assets/` only enhance the page: client-side and
server-assisted field checks, suggestions, form steps, copy buttons, and the
command palette. They are plain JavaScript, and the content security policy
forbids inline and third-party scripts. File uploads are the one management
feature that requires a script.

### Guided changes

Every change implements the `Action` trait and lives at
`{scope}/actions/{key}` below its settings scope. The framework in `action.rs`
and `serve.rs` owns the parts that must behave the same everywhere:

```text
GET  form ---> POST check    live field corrections (JSON)
          |--> GET  suggest  choices for a field (JSON)
          `--> POST review -> plan -> what will change -> POST apply -> outcome
                    ^                        |                 |
                    `---- edit, draft kept --+-- expired, stale'
```

- **Review carries the plan, not trust.** Hidden fields hold the plan ID,
  confirmation hash, and idempotency key. The service checks all three again
  when the plan is applied, so changing them can only cause a refusal.
- **Drafts survive.** Validation errors, stale plans, and expired reviews return
  to the form with the values still filled in.
- **Ceremony follows risk.** `Quick` changes apply directly unless the plan has a
  warning. `Review` changes show their effects first. `Destructive` changes also
  require typing the resource's name, which the server checks. No level skips
  planning.
- **Links never change anything.** A link can prefill a form and, when nothing is
  left to ask, open its review. It never does this for a `Quick` change, because
  opening the link would then apply it.
- **Writes require the form token.** Every POST carries the session's CSRF token.

A newly issued secret is rendered once, in the response that created it, and is
never stored by the page.

### Server-side access

A page resolves the session, scope, and live permissions once per request.
Navigation and buttons follow those permissions, and the service checks them
again for every call. A person without access gets the same not-found page as
for an address that does not exist.

Some pages also read facts that no API method exposes, such as an
organization's storage limit. These reads stay behind the page's own permission
check and never decide whether a change is allowed.

## Browser uploads

Management pages are server-rendered, but an upload needs to hash files, keep
several requests in flight, and continue after a reload. That work lives in
`crates/hub/aos-hub-upload`, a WebAssembly module without a user interface.
`static_assets/upload.js` and its cache and registry modules own the panel and
its queue, and call the engine for validation, hashing, checkpoints, and every
Hub request. The panel's markup comes from the server, with the equivalent
command line for browsers without JavaScript or WebAssembly.

`pkgs.aos-hub-upload-dist` builds the engine, and the Native and Worker
packages serve the same bytes under content-addressed names. A Hub built
without the engine says so and shows the command instead of a panel.

The engine exchanges the page's session for a bearer through
`POST /-/auth/session-token`, holds it only in memory, and exchanges again
after a `401`. IndexedDB holds upload checkpoints, never credentials or signed
URLs. When a Hub lets browsers send parts to storage, the page's
Content-Security-Policy lists exactly the storage origins of the bindings that
the cache or registry can write to. All other uploads pass through the Hub and
need no extra origin.

Files are stored in dependency order: archives first, then the descriptions
that refer to them, because the Hub refuses a description whose archive is
missing. Registry files stay invisible until the person publishes them in a
separate last step.

## Browser session exchange

`POST /-/auth/session-token` exchanges a browser session for a five-minute
access JWT. Page rendering does not use it. It serves browser uploads, and
scripts and tests that sign in like a browser and then call the Connect API. It requires a valid
HttpOnly session cookie, an allowed same-origin request, the session's CSRF
proof, and an unexpired user and membership state. The request may name a
management address in `x-aos-console-route`; the response then lists the
permissions evaluated for that address, or none when it is unknown.

Login, account password and passkey management, session revocation, OIDC
callbacks, invitation redemption, and device approval establish or alter
authentication state. The sign-in methods are described in
[tenancy-and-auth.md](tenancy-and-auth.md#credentials).

## CLI authentication and profiles

`aos hub login --hub URL` (or `AOS_HUB`) implements the OAuth 2.0 device
authorization grant:

1. Request a device and user code.
2. Display the verification URI and user code.
3. Poll the token endpoint at the server-provided interval.
4. Handle pending, slow-down, denial, and expiry responses.
5. Store the resulting access JWT and refresh credential for that normalized
   Hub origin in a mode-0600 user configuration file.

The CLI refreshes an expired access JWT with its refresh credential, which
rotates on every refresh; their shapes and lifetimes are in
[tenancy-and-auth.md](tenancy-and-auth.md#credentials). `aos hub logout`
revokes the refresh-credential family and removes the local profile.
`aos hub profile {list, show, use, remove}` inspects, switches, and removes
stored Hub profiles without printing secrets.

Command connection resolution selects the origin from explicit `--hub`, then
`AOS_HUB`, then the active stored profile. Bearer credentials resolve from
explicit `--token`, then `AOS_HUB_TOKEN`, then `AOS_TOKEN`, and otherwise from
the stored profile matching the resolved Hub origin (even when another profile
is active). `aos hub whoami` shows the resolved origin, principal, credential
expiry, memberships, and effective grants.

Automation that holds an access token exchanges it for an access JWT through
an explicit token grant: it presents the `aos_` secret as the
`Authorization: Bearer` value of a
`urn:aos:params:oauth:grant-type:provisioning-token` request. That grant
returns no refresh credential.

The three runtime-identical endpoints are:

- `POST /oauth2/device_authorization` with `client_id=aos-cli`, a canonical
  stable resource `scope`, and an optional space-separated `permission` set;
- `POST /oauth2/token` with an explicit RFC 8628 device-code,
  `refresh_token`, or
  `urn:aos:params:oauth:grant-type:provisioning-token` grant; and
- `POST /oauth2/revoke` with `client_id=aos-cli`, the refresh credential, and
  `token_type_hint=refresh_token`.

Every response from these credential endpoints is non-cacheable. Unknown,
expired, denied, replayed, and rate-limited grants use structured OAuth error
responses; a consumed device code never remains usable as an opaque bearer.

## Service accounts and access tokens

Service accounts are organization-owned principals with list, get, create,
rename, and delete operations. Memberships grant users or service accounts a
role at an instance, organization, or resource scope.

An access token is the long-lived `aos_` secret defined in
[tenancy-and-auth.md](tenancy-and-auth.md#credentials). It is issued at any
authorization scope, not as a registry-specific resource. Issuance records:

- owner principal;
- canonical scope;
- requested permissions;
- comment;
- issue, expiry, last-use, rotation, and retirement times; and
- token generation.

The secret is returned once and only its hash is stored. Effective permissions
are the intersection of token permissions and the owner's current effective
grants. Disabling a service account or removing its membership therefore takes
effect without enumerating every issued token. Tokens default to 30 days and
cannot exceed 90 days.

Organization IAM parity also includes membership inventory and replacement,
invitations, OIDC configuration, and captured email-domain claim, verification,
and release.

### Invitations

An invitation is a durable pending grant proposal, never a membership alias.
Creation never pre-creates a user.

- **Create and cancel.** Administrator creation and cancellation use ordinary
  immutable plan/apply pairs. A durable live-invitation key enforces at most
  one pending invitation for an organization, email, and scope.
- **Acceptance secret.** Creation generates a high-entropy `aosi_` acceptance
  secret, stores its SHA-256 verifier, and retains only an AES-GCM-sealed
  recovery copy under the Hub's durable at-rest key. An exact idempotent apply
  retry unseals that same secret, closing the mutation-to-response crash
  window without persisting plaintext credential material or coupling
  invitations to ephemeral JWT keys.
- **Recovery-copy erasure.** Acceptance and cancellation erase the recovery
  copy. Bounded native maintenance and Worker Cron passes erase expired
  recovery copies and release their live keys atomically.
- **Acceptance.** The invited user presents the secret through the
  `AcceptInvitation` identity ceremony after authenticating with the exact
  canonical email. That ceremony is the narrow exception to administrator
  review: the secret and matching live identity are its preconditions, and one
  checked transaction both marks the invitation accepted and creates the exact
  direct membership. A conflict rolls both changes back.
- **States and audit.** Pending, accepted, cancelled, and time-derived expired
  states remain inspectable. Each transition emits a secret-redacted IAM audit
  event in the same checked transaction as its state and membership effects.

Native and Worker deployments use the same service and schema migrations
([runtime.md](runtime.md#database-backend)).

## Settings hierarchy

The settings navigation is data. Each settings scope has a `PageSpec` table
in `crates/hub/aos-hub-ui/src/lib.rs` (`INSTANCE_PAGES`,
`ORGANIZATION_PAGES`, `REGISTRY_PAGES`, and `CACHE_PAGES`) whose entries are in
final navigation order and name each page's key, label, navigation group,
canonical route suffix, and capability-manifest workflow. Those tables are
the source of truth; the summary below follows them.

Every scope root is its first navigation entry, is labeled **Overview**, and
belongs to no group. Creation pages such as "Create registry" also carry no
group. The remaining pages are grouped as follows:

| Scope | Group | Pages |
| --- | --- | --- |
| Instance | Infrastructure | Storage, Domains, Network policies, Endpoints, Gateways, Defaults, Container routes |
| Instance | Access | Sign-in, Tokens |
| Instance | Policy | Resource defaults |
| Instance | Appearance | Branding |
| Instance | Activity | Operations |
| Organization | Resources | Projects, Registries, Binary caches, Setup |
| Organization | Infrastructure | Storage, Domains, Network policies, Endpoints, Gateways, Defaults |
| Organization | Access | Service accounts, Members, SSO, Signing keys, Tokens |
| Organization | Automation | Webhooks |
| Organization | Activity | Operations, Audit log |
| Organization | Danger zone | Danger zone |
| Registry | Storage & delivery | Replicas, Delivery, Binary caches |
| Registry | Access | Access, Signing keys, Tokens |
| Registry | Publishing | Staged releases, Containers, Mirror |
| Registry | Activity | Configuration history, Change requests, Publications, Assessments, Operations |
| Registry | Danger zone | Danger zone |
| Binary cache | Storage & delivery | Replicas, Delivery |
| Binary cache | Content | Objects, Registries |
| Binary cache | Access | Access, Signing keys, Tokens |
| Binary cache | Retention | Retention, Cleanup |
| Binary cache | Activity | Operations |
| Binary cache | Danger zone | Danger zone |

Sidebar labels use canonical, terse nouns. Page keys, routes, and API names
keep the resource nouns the CLI uses, so "Storage" lists bindings and "Cleanup"
runs garbage collection.

Pages have one primary mutation domain. Topological context appears as links
and backlinks instead of duplicated editors: a placement page edits storage
intent, not delivery, and a route page edits one client path, not storage
identity. The registry/cache relationship pages follow the same rule; the
single effect of each record is listed in
[topology.md](topology.md#one-relationship-one-effect).

## Publication uploads

Connect requests are bounded control messages. Large NAR (Nix archive), blob,
and disk image bytes use upload tickets and direct or multipart object
transfers. The publication and upload protocols are specified in
[delivery.md](delivery.md#writes).
The upload panel begins a publication, uploads immutable objects, and
commits only after every required object and placement verifies. Cache-object
uploads use `CreateCacheObjectUploads`; a direct-origin capability receives no
Hub bearer, while a typed same-origin proxy receives the in-memory access
JWT. When a single-request upload ticket carries no URL, the browser uses the
typed begin, part, complete, and abort multipart protocol. A partial or failed
registry publication is not discoverable.

The browser does not persist upload state or authorization material. Durable
publication sessions are discoverable from the Hub, so a user can reopen an
exact publication and upload its remaining declared objects. An interrupted
cache-object multipart transfer is aborted and restarted from a newly reviewed
upload ticket.

## Server-rendered routes

All pages are rendered on the server. The route classes are:

- management pages, and their guided changes under `/actions/`;
- login, logout, OIDC, magic-link, and passkey authentication;
- account password, passkey, and session management;
- invitation and device-code activation; and
- public registry, package, release, channel, image, and byte-delivery pages.

A management POST is a form around an `aos.hub.v1` plan and apply. It has no
write path of its own, so the audit, idempotency, and concurrency rules are the
API's.

## Public browser

The public registry pages read two optional tables of the signed
`registry.toml`, `[registry].default_release` and `[support]`, whose schema is in
[repository-layout.md](../registry/repository-layout.md).

The public browser scopes Packages, Docs, Images, and Containers to a published
release. `[registry].default_release` is an optional semantic version used for
initial navigation; it does not change package-manager tracking or channel
assignments. Without it, the browser selects the highest verified non-prerelease
version across all published branches, then the highest verified prerelease.
A selected version remains in page URLs, filters, searches, and installation
instructions. An unavailable release does not fall back to another catalog.

The public Releases page shows one tile per supported train with its newest
release, marks trains within ninety days of their end date, and lists older
trains as end of life. Without the table, the browser applies the default rule
alone.

Docs lists deduplicated, platform-collapsed entries from the release's verified
package references: packages, package-owned options, package-participating
operations, and shared `@base` environment options. Matching entries collapse
across platforms into one result row with clickable per-platform digest links,
and the default unfiltered directory prioritizes configurable packages with an
explicit `?show=all` toggle to include zero-option library packages. Search
matches whole indexed words across all packages and paginates entries cleanly
across pages. Package reference pages (`/-/docs/<pkg>/<ver>/<platform>`) and
package detail pages (`/-/packages/<pkg>`) default to package-owned options and
package-participating abilities with focused role badges and declarer/handler
provenance chips, exposing dependency and `@base` declarations behind an
explicit `?scope=deps` / `?scope=all` switcher (edge-cached in
`aos-hub-worker/src/hybrid_front/policy.rs`).

### Interactive OS Workbench and Reference UI

The native documentation surfaces (`/-/docs`, `/-/docs/<pkg>/<ver>/<platform>`,
`/-/docs/<pkg>/compare`, `/-/packages/<pkg>`, `/-/abilities`, and
`/-/runtime-abilities`) share the typed Maud presentation layer in
`crates/hub/aos-hub-service/src/web/reference_ui/` and follow four invariants:

1. **Zero-JS functional floor and strict CSP.** Every route renders complete
   HTML on the server under `default-src 'self'; frame-ancestors 'none'` with
   zero inline executable `<script>` blocks, zero inline `style=` attributes,
   and zero unsafe HTML interpolation. Progressive scripts under `/_assets/`
   enhance existing disclosures and forms without replacing them.
2. **Bounded JSON schema islands and edge-cache purity.** Public SSR pages stay
   100% deterministic and anonymous-cacheable (1 MiB edge-cache ceiling, target
   `< 250 KiB`). Reference pages emit a single passive
   `<script id="ref-page-data" type="application/json">` island bounded strictly
   to the currently rendered paginated slice, with deduplicated `OptionType`
   tables, `</` escaped as `<\/` (plus comment/script-tag escaping), and a hard
   byte ceiling. Personal client state (composer drafts, "My System" tray
   contents, and local host snapshot overlays) lives exclusively in
   `localStorage` or `sessionStorage`, never in URL query parameters.
3. **Interactive config composition, system tray, and surface diffs.**
   `/_assets/ref-composer.js` mounts an interactive typed composer for every
   `OptionType` variant and `ValueConstraint` predicate inside option drawers
   and a Nix effect stub builder inside ability operation drawers, alongside
   keyboard navigation (`j`/`k`, `Enter`/`o`, `e`, `c`, `Esc`) in `app.js`.
   `/_assets/ref-tray.js` provides a per-registry `localStorage` "My System"
   composition tray (`aos-hub:system-tray:v1:{slug}`) with live ability handler
   satisfaction checks, `host.nix` / `modules.d/custom.nix` / `apm` / VM and
   container handoff export, `.nix` file download, and release-diff filtering.
   `/{slug}/-/docs/{pkg}/compare?from=<A>&to=<B>[&platform=<P>]` (edge-cached in
   `aos-hub-worker/src/hybrid_front/policy.rs`) compares verified release
   references via `RuntimeDocument::compare()` and
   `aos_module_docs::runtime::compatibility::check_compatibility()`, and
   `/{slug}/-/releases/compare` projects bounded contract-surface diff chips
   without N+1 artifact fetches.
4. **Truthfulness and zero-upload local snapshots.** Declared Surfaces
   (`aos.module.documentation`), Desired Transactions (`aos.package.transaction`),
   and Reported Outputs (`NativeDeploymentReport`) are never conflated. The
   composer respects `read_only`, never fabricates unevaluated default values
   when `has_default` is true, and never accepts raw secrets for
   `OpaqueReference` (emitting `apm credential encrypt <name> ./secret.txt`).
   `/_assets/ref-snapshot.js` enhances `/-/runtime-abilities` to parse local
   `options.json` and `transaction.json` files entirely in browser memory
   (`Local only · Never uploaded`), visualize topological execution waves and
   `retire` entries, and optionally overlay a compact `sessionStorage` summary
   (`aos-hub:snapshot-overlay:v1`) across catalog pages while preserving the
   server `POST` handler as the zero-JS fallback.

Public pages are rendered on the server and work without JavaScript. Scripts
only add conveniences such as copy buttons, filter suggestions, live filtering,
typed configuration composition, client-side system staging, and local snapshot
inspection.

`GET /-/search?q=` searches registries, packages, caches, and organizations. It
answers with a page, or with a JSON list of at most 20 results for the command
palette when the client accepts only JSON. The handler first decides which
registries the caller may read, using the same checks as the registry pages, and
then runs the package query over those registries alone. Private names therefore
cannot be inferred from results or counts. Organizations have no public
directory, so only signed-in callers search them; visitors find caches only when
the instance lists caches publicly. Responses are never stored in shared caches.
One search looks up access for at most 200 non-public resources of each kind.

A page that cannot read its data says so instead of showing an empty list. The
Hub's home page and search also answer 503 in that case, so monitoring notices.
