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

### KER-10 Redirect issuance is hardened, while private-network routes still blanket-refuse instead of issuing confined grants

- **Requires.** Before signing, redirect issuance requires HTTPS, an allowed
  posture pairing, a verified boundary, authorization, the conditions and
  range answered by the Hub (304, 412, and 416 are the Hub's answers), and a
  placement eligible by the route's policy. The grant is for the request's
  own method, lives at most 300 seconds, and on a private-network route is
  confined to the boundary.
- **Code today.** `crates/hub/aos-hub-service/src/connect/routing.rs` now
  enforces inbound HTTPS, method-matched presigning (`HEAD` signs `HEAD`,
  not `GET`), preconditions and duplicate conditional header handling,
  502 presign failure stops, route placement policy selection, and signed
  image verification (`serve_signed_image_object`,
  `coordination_helpers.rs:389`) on Registry `hub_redirect` `images/...`
  requests. The remaining gap is that `private_network` routes blanket-refuse
  redirects (403) rather than issuing boundary-confined redirect grants.
- **Status.** confirmed.
- **Consequence.** Unverified images, cleartext redirects, `GET`-for-`HEAD`,
  and unchecked preconditions are closed; `private_network` redirects fail
  closed (403) instead of issuing confined grants.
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
- **Kind.** design change.

## Capability classes

### KER-13 Capability classifier remains three-class and separate from live delivery_audience

- **Requires.** One classification of a surface-relative path into OCI, Nix
  cache, Git and registry machine data, or web, independent of the order of
  checks.
- **Code today.** `is_registry_git_path`
  (`crates/hub/aos-hub-model/src/delivery.rs:346`) now classifies bare
  `images`, `tuf`, and `publication-receipts` browse paths as `Web` while
  keeping machine subpaths (`images/...`, `tuf/...`, `publication-receipts/...`)
  as `Git`, restoring Registry `GET /images` HTML browse. The remaining gap
  is that `classify_capability` still models three classes (without a fourth
  `Oci` class) and `delivery_audience` in `connect/routing.rs` remains a
  separate classifier.
- **Status.** confirmed.
- **Consequence.** Registry HTML browse and `images/...` machine paths agree
  again, while unifying the four-class classifier across `aos-hub-model` and
  `aos-hub-service` remains open.
- **Support.** `class_unique`, `order_free`, `machine_grammars_disjoint`,
  `extends_route_classify`; vectors
  `route-match/capability-cache-never-git`,
  `oci-path/image-path-is-registry-machine-data`.
- **Kind.** correctness.

## Retention

### KER-16 Retention selector validation is not enforced at the DB write boundary

- **Requires.** The requirement inside a stored selector document is the
  output of the requirement parser: at least one conjunction, each with a
  comparator, well-formed versions.
- **Code today.** `canonicalize_retention_spec` canonicalizes requirements in
  the service layer (`retention_helpers.rs:490-515`), while
  `set_cache_retention_subscription_topology`
  (`crates/hub/aos-hub-db/src/db/gc_topology/retention.rs:30-46`) does not
  re-validate or canonicalize selector JSON or SemVer requirements at the DB
  boundary, and `materialize_retention_refresh` (`retention_helpers.rs:179-379`)
  loads index status, releases, snapshots, channels, and partitions across
  five separate queries.
- **Status.** confirmed.
- **Consequence.** A caller writing directly through the DB method without
  service canonicalization could store an unformed requirement whose digest
  collides with a different selection.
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
- **Request-target decoding** (confirmed). `parse_path` in
  `crates/hub/aos-hub-model/src/delivery.rs` (`:88-101`) and live
  `canonical_request_path` (`crates/hub/aos-hub-service/src/connect/routing.rs:164`)
  both reject non-root trailing slashes, `#` fragments, encoded ASCII,
  invalid UTF-8, and dot segments.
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
- **Signed image reads** (confirmed). `serve_signed_image_object`
  (`crates/hub/aos-hub-service/src/service/operations/runtime/coordination_helpers.rs:389`)
  and the per-placement entity-tag and size recheck (`placement_read.rs`)
  gate image bytes on the verified release across both proxied and
  `hub_redirect` Registry routes.
- **Route placement policy planning** (formerly `KER-7`, confirmed).
  `readable_surface_placements`
  (`crates/hub/aos-hub-db/src/db/queries/topology/placements_reads.rs`)
  consults route placement policies (`pinned`, `ordered_failover`,
  `local_then_remote`, `hash_partition`) and uses `select_hash_range` over
  stored `surface_objects.partition_key` values without fabricating a
  `Sha256(object_key)` fallback (`plan_spec`, `hash_order_spec`).
- **Endpoint origin grammar and realm/cleartext admission** (formerly
  `KER-8` and `KER-9`, confirmed). `EndpointOrigin`
  (`crates/hub/aos-hub-model/src/endpoint.rs`) rejects empty ports,
  leading-zero ports, non-dotted-quad IPv4, numeric final DNS labels, and
  whitespace; `EndpointOrigin::admit` and endpoint creation
  (`db/delivery_identity.rs`, `endpoints_helpers.rs`) enforce both
  non-global literal realm admission and `Posture.cleartextSafe`; and all
  19 `endpoint-origin.json` vectors (including `admission`) replay in
  `crates/hub/aos-hub-model/tests/formal_conformance_vectors.rs`.
- **Outbound redirect confinement** (formerly `KER-11`, confirmed). Both
  `egress_gateway.rs` and Worker `consoleports.rs` enforce HTTPS-only hops,
  the five redirect statuses (`301`/`302`/`303`/`307`/`308`), refusal on
  mutating or body-bearing redirects, refusal on authenticated cross-origin
  redirects, and global-address DNS admission (`every_hop_admitted`,
  `no_authenticated_cross_origin`).
- **OCI namespace resolution, capture checks, and visibility narrowing**
  (formerly `KER-15`, confirmed). `db/oci_namespaces.rs` enforces
  capture-collision guards across default, namespaced, and instance OCI
  routes (`enable_preserves`), and visibility narrowing checks enabled
  public `instance_oci_routes` and `restricted = true` routes alongside
  ordinary routes (`Hub.Delivery.Access`).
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
