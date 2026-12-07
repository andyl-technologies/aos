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

### KER-1 If-Range with a date accepts an earlier representation

- **Requires.** An `If-Range` date matches only when the representation's
  last-modified time is marked strong and equals it (RFC 9110 section
  13.1.5).
- **Code today.** `last_modified.timestamp() <= *date`
  (`crates/hub/aos-hub-model/src/delivery_http.rs:434`,
  `IfRangeCondition::matches`).
- **Status.** confirmed.
- **Consequence.** A client holding bytes of a different representation, for
  example after a rollback, gets a 206 that splices two representations.
- **Support.** `stale_date_serves_full`; counterexample
  `later_date_splices`; vector
  `http-evaluate/if-range-stale-date-serves-full`, on which the current
  evaluator is expected to differ.
- **Kind.** correctness.

### KER-2 Shared cacheability ignores route posture

- **Requires.** A response is shared-cacheable only when the surface is
  public, the route posture is anonymous, and the request carried neither a
  Hub credential nor an ingress assertion.
- **Code today.** `cacheable` is computed from registry visibility and the
  absence of an authorization header
  (`crates/hub/aos-hub-service/src/service/operations/registries/configuration_mutations.rs:323-324`,
  and the cache equivalent at
  `crates/hub/aos-hub-service/src/service/operations/caches/configuration_mutations.rs:214`).
  Those two expressions were read. That route posture participates nowhere
  else, and that the model crate's response policy type is constructed only
  in its tests, come from a survey. The OCI path is reported to use the
  access policy kind already (`oci.rs:1051-1053`).
- **Status.** reported.
- **Consequence.** An attested private-network or external-provider request
  carries no authorization header, so on a public surface it gets public
  cache headers; a shared cache inside the boundary could serve the response
  outside the route's audience.
- **Support.** `authenticated_route_confidential`,
  `credentialed_confidential`, `authenticated_route_never_shared`;
  counterexample `visibility_only_shares`; vector
  `http-evaluate/private-route-never-shared`.
- **Kind.** correctness.

### KER-3 Route posture is not admitted against surface visibility

- **Requires.** Adding, enabling, or changing a route, and changing
  visibility, check the posture against the visibility, and all of them
  compare-and-swap the surface row's version.
- **Code today.** No create, enable, or update path is reported to compare a
  route's access policy with the surface's visibility
  (`crates/hub/aos-hub-service/src/service/operations/topology/routes_helpers.rs:758`,
  `:950`; `crates/hub/aos-hub-db/src/db/topology.rs:2818`, `:3410`), and
  visibility changes are reported not to look at routes
  (`crates/hub/aos-hub-db/src/db/queries/registries/configuration_mutations_record_registry_publication_object_presence.rs:899`;
  `crates/hub/aos-hub-db/src/db/topology.rs:941`). Only the absence of any
  reference to visibility in `routes_helpers.rs` was confirmed.
- **Status.** reported.
- **Consequence.** A private surface can have an enabled anonymous route. On
  a Hub-served route the request-time gate still refuses the anonymous read,
  so the route is accepted and then serves nobody it was configured for. A
  direct route never reaches the Hub, so configuration-time admission is its
  only protection.
- **Support.** `Inv.reach`, `no_anonymous_route_unless_public`,
  `private_route_scoped`, `narrowing_refused`,
  `inadmissible_route_serves_principals_only`,
  `inadmissible_route_dead_for_attested`; counterexample
  `stale_enable_breaks`; vectors `route-match/access-narrowing-refused`,
  `route-match/access-stale-enable-refused`.
- **Kind.** correctness.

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

### KER-5 How an ingress assertion meets the surface gate is not traced

- **Requires.** Request-time authorization checks route posture and surface
  visibility together. Anonymous is served only for an anonymous posture on
  a public surface. An ingress assertion satisfies the surface's audience
  only on an external-provider or private-network route that the visibility
  admits.
- **Code today.** The route gate `require_route_access`
  (`crates/hub/aos-hub-service/src/connect.rs:1241`, with
  `"public" => Ok(())` at `:1280`) and the surface gates
  `require_registry_stream_read`
  (`crates/hub/aos-hub-service/src/service/operations/identity/authorization_helpers.rs:188`)
  and `require_cache_stream_read`
  (`crates/hub/aos-hub-service/src/service/operations/caches/configuration_helpers.rs:135`)
  were read: together they refuse an anonymous read of a non-public surface.
  How an attestation interacts with the surface gate was not traced. The
  surface gate also lets an instance-level registry (no organization) be
  read anonymously; the model treats that as visibility public.
- **Status.** reported.
- **Consequence.** If an attested request passes the surface gate on a route
  the visibility does not admit, an ingress assertion widens the surface's
  audience.
- **Support.** `anonymous_only_public`, `private_needs_proof`,
  `inadmissible_needs_principal`, `route_gate_alone_leaks`; vector
  `route-match/authorize-anonymous-private-refused`.
- **Kind.** correctness.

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

### KER-12 OCI repository names, tags, and digests are checked more loosely

- **Requires.** The OCI path grammar fixes the character sets of repository
  names, tags, and digests, and refuses a path outside them.
- **Code today.** `parse_oci_path` (`oci.rs:222-282`) rejects only `%`,
  `\`, and `//` in the name and checks digests where they are used. Route
  handling otherwise agrees (`crates/hub/aos-hub-service/src/connect.rs:1373-1606`:
  the instance `/v2` route first, then the longest match; a route without
  OCI answers 404 `UNSUPPORTED`).
- **Status.** reported.
- **Consequence.** A name the specification refuses reaches the registry
  code; the two runtimes can disagree on it unless both adopt one grammar.
- **Support.** `parseOci_under_v2`, `oci_refusals`, `admit_spec`; vectors
  `oci-path/uppercase-name-refused`, `oci-path/short-digest-refused`.
- **Kind.** design change.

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

### KER-14 Nothing is known to keep the tag of a verified release unique

- **Requires.** Among verified releases with a complete snapshot, a tag
  names one release, so that selection does not depend on row order.
- **Code today.** A unique constraint on the tag of a verified release was
  not found in the schema; the schema was not opened for it.
- **Status.** reported.
- **Consequence.** With two usable releases under one tag, an exact-tag
  selector roots whichever row the query returns first, and a re-index can
  change what a subscription retains.
- **Support.** `evaluate_stable`, `lookup_stable`; counterexample
  `duplicate_tag_unstable`.
- **Kind.** correctness.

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
  `crates/hub/aos-hub-db/src/db/gc_topology.rs:8211-8218`). The member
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
