# Conformance: retention and delivery kernels

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Paths are relative to the repository root. Where a survey named a file
without its full directory (`egress_gateway.rs`, `consoleports.rs`,
`url_guard.rs`, `oci.rs`, `service.rs`,
`runtime/coordination_helpers.rs`), the entry gives the name as surveyed.
After its first mention in an entry, `retention.rs`, `retention_helpers.rs`,
`delivery_http.rs`, and `placement_read.rs` stand for the full path given
there. Item numbers are stable; KER-6 is not in use.

## Request path

### KER-4 There is no operation that narrows visibility and disables the offending routes

- **Requires.** `setVisibility` is refused while an enabled route would be
  too broad. `lockDown` is always admitted: it narrows the visibility and,
  in the same transaction, disables every route the new visibility does not
  admit.
- **Code today.** Neither the code nor the design pages have this operation.
- **Status.** reported.
- **Consequence.** With refusal alone, an operator who must make a surface
  private immediately waits on route edits while the surface stays public.
- **Support.** `lockDown_allowed`, `canReach_visibility`; vector
  `route-match/access-lock-down-disables-broad-routes`.
- **Kind.** design change.

### KER-7 The read path does not consult the route's placement policy

- **Requires.** A read is planned by the route's policy (`pinned`,
  `ordered_failover`, `local_then_remote`, `hash_partition`) over the
  placements eligible for the request, shards included, with the complete
  fallbacks of a hash policy last.
- **Code today.** No route-policy planner is on the read path. The module
  header of `crates/hub/aos-hub-service/src/placement_read.rs` (lines 11-15)
  says policy membership is resolved by a subsequent planner, but every
  reader (`:112`, `:155`, `:188`, `:215`, `:257`, `:305`, `:344`, `:562`,
  `:624`, `:670`, `:724`) calls `Database::readable_surface_placements`
  with no route or policy argument and passes the candidates straight to
  `execute_fetch_plan` (`:877-935`).
  `crates/hub/aos-hub-db/src/db/queries/topology/placements_reads.rs:46-172`
  admits only complete placements (`:52-56`) and orders them by
  `read_order, name, id` (`:97`, `:129`, `:141`). The route's policy
  revision is never read by the service read path; the policy kinds occur
  only in `crates/hub/aos-hub-db/src/db/placement_policy.rs`, the schema,
  and the topology operations.
- **Status.** confirmed.
- **Consequence.** The code's order equals `ordered_failover` over every
  complete placement. A pinned route is read from placements it does not
  name, a remote request reaches a local-only member, and an object held
  only by the shard of its bucket has no candidate, so a hash-partitioned
  surface cannot serve it.
- **Support.** `plan_spec`, `hash_order_spec`, `remote_only_remote`,
  `later_only_after_retry`, `today_is_ordered_failover`,
  `today_agrees_without_shards`; counterexamples `today_ignores_pin`,
  `today_ignores_access_class`, `today_never_reads_shards`; vectors
  `placement-read/hash-partition-selects-range-shard`,
  `placement-read/remote-request-uses-remote-only`.
- **Kind.** correctness.

### KER-10 A redirect is signed without the checks a proxied read makes

- **Requires.** Before signing, redirect issuance requires HTTPS, an allowed
  posture pairing, a verified boundary, authorization, the conditions and
  range answered by the Hub (304, 412, and 416 are the Hub's answers), and a
  placement eligible by the route's policy. The grant is for the request's
  own method, lives at most 300 seconds, and on a private-network route is
  confined to the boundary.
- **Code today.** `crates/hub/aos-hub-service/src/connect.rs:1692-1732`:
  caches only, the pinned placement only, a SigV4 `GET` presign with
  `PRESIGN_EXPIRES_SECS = 300` (`service.rs:1474`), answered `307` with
  `private, no-store` and `no-referrer`. No presence, watermark, condition,
  or failover check; no HTTPS requirement; a `HEAD` request is redirected
  to a `GET`-signed URL; a private-network route may redirect without
  confinement, and an external-provider route may redirect.
- **Status.** reported. The cited lines were not opened.
- **Consequence.** A URL is signed for a placement that does not hold the
  object, so the origin answers 404 for an object that exists. The holder
  of a `HEAD` redirect can fetch the body. A URL issued on a private-network
  route works from outside the boundary until it expires.
- **Support.** `issued_authorized`, `issued_after_preconditions`,
  `issued_eligible`, `issued_bounds`, `confined_use`; counterexamples
  `get_for_head`, `unchecked_signs_absent_copy`,
  `unconfined_leaves_boundary`; vectors
  `redirect-grant/head-granted-head-not-get`,
  `redirect-grant/not-modified-answered-by-hub`,
  `redirect-grant/no-eligible-placement-fails`,
  `redirect-grant/private-network-confined-grant`,
  `redirect-grant/external-provider-pairing-refused`,
  `redirect-grant/cleartext-refused`.
- **Kind.** correctness.

## Endpoints and outbound requests

### KER-8 The endpoint origin parser accepts spellings the grammar refuses

- **Requires.** The origin parser refuses an empty port after the colon, a
  port with a leading zero, a DNS name whose last label is numeric, an IPv4
  spelling that is not a dotted quad, and a non-ASCII host. The canonical
  form lower-cases, elides the default port, and compresses IPv6.
- **Code today.** `from_url`, `normalize_dns_name`, `identity_digest`, and
  `validate_request` in `crates/hub/aos-hub-model/src/endpoint.rs` were
  read. `from_url` relies on the `url` crate, which accepts `0x7f.1`,
  `:0443`, and an empty port; that behavior of the crate was not executed.
  The identity input layout agrees byte for byte.
- **Status.** confirmed.
- **Consequence.** Two spellings the specification treats as invalid are
  accepted and normalized by a library, so what counts as one endpoint
  depends on that library's version instead of on a fixed grammar.
- **Support.** `parse_valid`, `render_parse`, `render_injective`,
  `identityInput_injective`; vectors
  `endpoint-origin/leading-zero-port-refused`,
  `endpoint-origin/trailing-dot-refused`.
- **Kind.** design change.

### KER-9 No realm admission of endpoint origins was found

- **Requires.** A non-global literal address is admitted only inside a named
  network boundary, and a cleartext origin only when the operator
  acknowledged it and it either serves anonymous public machine data or
  sits in a boundary with protected transport.
- **Code today.** `crates/hub/aos-hub-model/src/endpoint.rs` has no such
  check, and its tests accept `https://10.0.0.1` (read). Whether a realm
  check exists elsewhere was not established.
- **Status.** reported.
- **Consequence.** A tenant can register an Internet-realm endpoint on a
  private literal address, which points the Hub at an internal address.
- **Support.** `admit_public_global`, `admit_cleartext`, `globalV4_spec`,
  `globalV6_spec`, `mapped_follows_v4`; vectors
  `endpoint-origin/private-literal-public-realm-refused`,
  `endpoint-origin/http-cleartext-not-acknowledged`.
- **Kind.** correctness.

### KER-11 The egress gateway follows any 3xx and allows cleartext hops

- **Requires.** At most 5 redirects; only statuses 301, 302, 303, 307, and
  308 redirect; a mutating request is never redirected; an authenticated
  request refuses a change of origin; every hop is HTTPS with no userinfo
  and no fragment and a global literal; a DNS answer is admitted only if
  every address in it is global.
- **Code today.** `egress_gateway.rs` has `MAX_REDIRECTS = 5`, follows any
  3xx with a `Location`, allows `http` or `https` per hop, and pins
  authorization to the current hop's origin. The Worker
  (`consoleports.rs:900-981`) allows only `https` and the five statuses and
  pins authorization to the initial origin. `url_guard.rs` holds the
  address ranges.
- **Status.** reported.
- **Consequence.** Through the gateway, a redirect can move a request to
  cleartext, and a status that is not a redirect is followed as one. The
  specification takes the Worker's stricter rules for both runtimes.
- **Support.** `Inv.run`, `hops_bounded`, `no_mutating_redirect`,
  `no_authenticated_cross_origin`, `every_hop_admitted`,
  `admitAnswers_spec`; counterexamples `replays_write`,
  `leaks_credential`, `unbounded`; vectors
  `outbound-redirect/redirect-to-http-refused`,
  `outbound-redirect/authenticated-cross-origin-refused`,
  `outbound-redirect/mutating-request-not-redirected`,
  `outbound-redirect/sixth-redirect-refused`.
- **Kind.** correctness.

## Capability classes and OCI names

### KER-13 Two capability classifiers disagree, and the live path uses the other one

- **Requires.** One classification of a surface-relative path into OCI, Nix
  cache, Git and registry machine data, or web, independent of the order of
  checks.
- **Code today.** `classify_capability`
  (`crates/hub/aos-hub-model/src/delivery.rs:325`, read) has three classes
  and is what the specification follows outside OCI and image paths. The
  live classifier `delivery_audience`
  (`crates/hub/aos-hub-service/src/connect.rs:1071-1092`, read) includes
  `images/` and excludes `query-paths` and the bare `info`, `objects`,
  `releases`, and `channels` paths. That the live path does not call
  `classify_capability` comes from a survey.
- **Status.** reported.
- **Consequence.** The class decides which endpoint capability and access
  rule apply. A path the two functions classify differently is handled
  under a rule the model crate's own classifier does not predict.
- **Support.** `class_unique`, `order_free`, `machine_grammars_disjoint`,
  `extends_route_classify`; vectors
  `route-match/capability-cache-never-git`,
  `oci-path/image-path-is-registry-machine-data`.
- **Kind.** correctness.

### KER-15 Enabling an OCI namespace has no capture check

- **Requires.** Enabling a namespace is refused when its slug is invalid,
  when another namespace has it, or when it would change the registry an
  existing repository name resolves to.
- **Code today.** Resolution agrees with the specification
  (`crates/hub/aos-hub-service/src/oci/namespace.rs:54-124`, read:
  longest-first, a bare slug refused, default fallback, the shadowing check
  left to the caller; `crates/hub/aos-hub-db/src/db/oci_namespaces.rs:584`
  orders by slug length). No capture check on enabling a namespace was
  found; that none exists elsewhere was not established.
- **Status.** reported.
- **Consequence.** Enabling a namespace moves an existing repository name of
  the default registry, or of a shorter namespace, to another registry:
  pulls of the same reference return another registry's content.
- **Support.** `enable_spec`, `enable_preserves`, `enable_keeps_unique`,
  `resolve_unique`; counterexample `unchecked_enable_captures`; vectors
  `oci-namespace/enable-captures-default-repository`,
  `oci-namespace/enable-captures-namespaced-repository`.
- **Kind.** correctness.

## Retention

### KER-16 A stored requirement is not known to be the parser's output on every path

- **Requires.** The requirement inside a stored selector document is the
  output of the requirement parser: at least one conjunction, each with a
  comparator, well-formed versions.
- **Code today.** The wire message carries the requirement as a string
  (`api/proto/aos/hub/v1/hub.proto:3747-3766`) and
  `canonicalize_retention_spec` canonicalizes it
  (`crates/hub/aos-hub-service/src/service/operations/caches/retention_helpers.rs:490-515`,
  read). Whether every write path passes it through the parser before
  storing was not examined.
- **Status.** reported.
- **Consequence.** A requirement with no conjunction matches nothing and one
  with an empty conjunction matches everything, and both render as the same
  document text. If either can be stored, two subscriptions with one digest
  retain different roots.
- **Support.** `renderSpec_injective`, `canonicalText_injective`,
  `same_digest_same_selection`, `canonicalize_formed`, `parseRaw_wf`;
  counterexample `unformed_requirements_collide`; vector
  `retention-document/empty-requirement-refused`.
- **Kind.** correctness.

## Conforms

These decisions agree with the code. Each names how the agreement was
established.

- **Requirement canonical text** (read). Comparators are deduplicated and
  sorted within a conjunction, and conjunctions are sorted and not
  deduplicated (`crates/hub/aos-hub-model/src/retention.rs:217`, `:221`).
  Parse error precedence and the longest-match operators agree
  (`retention.rs:176-232`).
- **Third ranking key of `recent_releases`** (read). It is the stored tag
  text including build metadata (`retention.rs:63`, `:396`). The retention
  design page should say "tag bytes".
- **Invalid object identifier** (read). A release whose identifier has the
  wrong length is omitted
  (`crates/hub/aos-hub-service/src/service/operations/caches/retention_helpers.rs:289`).
- **Refusal on an incomplete snapshot** (read). Selector evaluation refuses
  a named release without a complete snapshot and filters such releases out
  of `recent_releases` (`retention_helpers.rs:240-307`); an unknown channel
  name is refused (`:324`).
- **Canonical selector document** (read). Tags and channel names are sorted
  by bytes and deduplicated and the requirement is canonicalized
  (`retention_helpers.rs:490-515`); the digest is SHA-256 of the JSON text
  (`crates/hub/aos-hub-service/src/service/operations/caches/retention_mutations.rs:55-65`,
  `crates/hub/aos-hub-db/src/db/gc_topology/retention.rs:43-46`). The member
  names, the omission of default members, and the key order follow from
  the generated codec's defaults (`crates/hub/aos-hub-api/build.rs:52-54`);
  that output was not executed.
- **Request-target decoding** (read). `parse_path` in
  `crates/hub/aos-hub-model/src/delivery.rs` (`:88-101`) applies the same
  rules: an escape that decodes to ASCII is refused, UTF-8 is strict, and
  the path is normalized. Whether the live router calls it on every request
  path was not established.
- **Header parsing and classification** (read). Entity tags, condition
  lists, HTTP dates, `Connection` options, and both classification tables
  in `crates/hub/aos-hub-model/src/delivery_http.rs` agree, including the
  refusal reasons (`:319-358`). `Range` parsing agrees (`:2206`), and an
  origin 404 is retryable (`:1810`).
- **Absence against failure on reads** (read for the tracked case, surveyed
  for the untracked case). A miss on a tracked path is an inconsistency
  error; an untracked path is probed, a retryable failure anywhere prevents
  not found, and not found is answered only after every candidate
  (`crates/hub/aos-hub-service/src/placement_read.rs:530-542`,
  `:877-935`).
- **Signed image reads** (surveyed). `serve_signed_image_object`
  (`runtime/coordination_helpers.rs:383-472`) and the per-placement
  entity-tag and size recheck (`placement_read.rs:825-837`) gate image
  bytes on the verified release.
- **OCI namespace resolution** (read). See
  [KER-15](#ker-15-enabling-an-oci-namespace-has-no-capture-check) for the
  one difference.
- **`If-Range` date matching** (formerly `KER-1`, confirmed).
  `IfRangeCondition::matches`
  (`crates/hub/aos-hub-model/src/delivery_http.rs:430-440`) now requires a
  strong HTTP-date validator and exact equality
  (`last_modified.is_strong_for_if_range() && last_modified.timestamp() ==
  *date`).
- **Shared cacheability respects route posture and ingress attestation**
  (formerly `KER-2`, confirmed). `connect.rs` computes
  `route_allows_shared_cache = resolved.route.access_policy_kind == "public"
  && !resolved.attested`
  (`crates/hub/aos-hub-service/src/connect.rs:1738-1824`) and passes it to
  `registry_serve_with_cache_policy`
  (`crates/hub/aos-hub-service/src/service/operations/registries/configuration_mutations.rs:323`)
  and `cache_serve_with_cache_policy`
  (`crates/hub/aos-hub-service/src/service/operations/caches/configuration_mutations.rs:217`).
- **Route posture admitted against surface visibility** (formerly `KER-3`,
  confirmed). Route create, update, enable, and visibility narrowing check
  that an enabled public route requires a public surface
  (`crates/hub/aos-hub-service/src/service/operations/topology/routes_helpers.rs:435-445`,
  `:941-955`; `crates/hub/aos-hub-db/src/db/topology.rs:946-975`,
  `:3026-3140`, `:3612-3770`).
- **Request-time route and surface authorization** (formerly `KER-5`,
  confirmed). `require_route_access`
  (`crates/hub/aos-hub-service/src/connect.rs:1243-1310`) enforces route
  posture and ingress attestation verification, while
  `serve_resolved_delivery` (`connect.rs:1682-1702`) builds
  `ReadAuthorization` strictly from the `Authorization` header or session
  cookie (independent of ingress attestation) and enforces surface read
  authorization through `authorize_delivery_surface_read`
  (`require_registry_stream_read` / `require_cache_stream_read`), preventing
  an ingress attestation from bypassing surface visibility
  (`anonymous_only_public`, `private_needs_proof`,
  `inadmissible_needs_principal`,
  `route-match/authorize-anonymous-private-refused`).
- **Strict OCI path grammar for repository names, tags, and digests**
  (formerly `KER-12`, confirmed). `parse_oci_path`
  (`crates/hub/aos-hub-service/src/oci.rs:222-282`) rejects `%`, `\`, and
  `//`, validates upload identifiers, and delegates repository names, tags,
  manifest references, and digests to strict `RepositoryName::parse`,
  `Tag::parse`, `ManifestReference::parse`, and `Sha256Digest::parse` in
  `crates/artifacts/aos-oci-types/src/reference.rs` (`:28`, `:118`, `:224`)
  and `crates/artifacts/aos-oci-types/src/digest.rs` (`:45`)
  (`parseOci_under_v2`, `oci_refusals`, `admit_spec`,
  `oci-path/uppercase-name-refused`, `oci-path/short-digest-refused`).
- **Verified release tag uniqueness** (formerly `KER-14`, confirmed). The
  schema enforces `UNIQUE(registry_id, semver)` on `releases`
  (`crates/hub/aos-hub-db/src/db/schema.sql:987-998`) and
  `PRIMARY KEY (release_id)` on `release_artifact_snapshot_heads`
  (`schema.sql:3120-3130`), guaranteeing `(registry_id, tag)` uniqueness
  across verified releases with complete snapshots (`evaluate_stable`,
  `lookup_stable`).
