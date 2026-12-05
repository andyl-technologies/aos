# Conformance: retention and delivery kernels

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### KER-1 If-Range with a date accepts an earlier representation

- **Requires.** An `If-Range` date matches only when the representation's
  last-modified time is marked strong and equals it (RFC 9110 section
  13.1.5).
- **Code today.** `last_modified.timestamp() <= *date`
  (`crates/hub/aos-hub-model/src/delivery_http.rs:434`).
- **Status.** confirmed.
- **Consequence.** A client holding bytes of a different representation, for
  example after a rollback, gets a 206 that splices two representations.
- **Support.** `stale_date_serves_full`; vector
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
  `crates/hub/aos-hub-service/src/service/operations/caches/configuration_mutations.rs:214`),
  confirmed. That route posture does not participate is reported.
- **Status.** reported for the route posture.
- **Consequence.** An attested private-network or external-provider request
  on a public surface gets public cache headers; a shared cache inside the
  boundary could serve it outside the route's audience.
- **Support.** `authenticated_route_confidential`,
  `credentialed_confidential`, `authenticated_route_never_shared`.
- **Kind.** correctness.

### KER-3 Route posture is not admitted against surface visibility

- **Requires.** Adding, enabling, or changing a route, and changing
  visibility, check the posture against the visibility, and all of them
  compare-and-swap the surface row's version.
- **Code today.** No create, enable, or update path is reported to compare a
  route's access policy with the surface's visibility
  (`crates/hub/aos-hub-service/src/service/operations/topology/routes_helpers.rs:758`,
  `:950`; `crates/hub/aos-hub-db/src/db/topology.rs:2818`, `:3410`), and
  visibility changes are reported not to look at routes. Only the absence of
  any reference to visibility in `routes_helpers.rs` was confirmed.
- **Status.** reported.
- **Consequence.** A private surface can have an enabled anonymous route. For
  a direct route, which never reaches the Hub, configuration-time admission
  is the only protection.
- **Support.** `Inv.reach`, `no_anonymous_route_unless_public`,
  `narrowing_refused`; counterexample `Stale.stale_enable_breaks`.
- **Kind.** correctness.

### KER-6 Untracked paths are probed, and an all-miss is a 404

- **Requires.** Absence is decided from the authoritative inventory. A
  placement without a presence record is never read.
- **Code today.** `requirement_for_path` returns `Untracked` for
  non-immutable cache paths
  (`crates/hub/aos-hub-service/src/placement_read.rs:530`); the `Untracked`
  branch admits every complete placement with no presence evidence
  (`crates/hub/aos-hub-db/src/db/queries/topology/placements_reads.rs:134`),
  so every placement is probed and an all-miss returns not found.
- **Status.** confirmed.
- **Consequence.** A lagging or partial placement's miss becomes a cacheable
  404 for an object that exists.
- **Support.** `unknown_presence_ineligible`, `known_never_not_found`,
  `no_eligible_fails`; vector
  `placement-read/unknown-presence-everywhere-fails-closed`.
- **Kind.** correctness. For tracked requirements the code already conforms.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| KER-4 | `lockDown` narrows visibility and disables every route the new visibility does not admit, in one transaction (`lockDown_allowed`). | No such operation. | reported | design change |
| KER-5 | Request-time authorization checks posture and visibility together, and an ingress assertion satisfies the audience only on a route the visibility admits (`anonymous_only_public`, `inadmissible_needs_principal`). | The route gate (`crates/hub/aos-hub-service/src/connect.rs:1241`) and the surface gates (`crates/hub/aos-hub-service/src/service/operations/identity/authorization_helpers.rs:188`, `crates/hub/aos-hub-service/src/service/operations/caches/configuration_helpers.rs:135`) already refuse an anonymous read of a non-public surface (confirmed). How an attestation interacts with the surface gate was not traced. | reported for attestation | correctness |
| KER-7 | One eligibility predicate covers shards and the four placement policies (`plan_spec`, `hash_order_spec`). | The surface-global planner admits only complete placements (`placements_reads.rs:54`, confirmed); the route-policy planner was not located. | reported | design change |

Already conforming (confirmed): canonical requirement text deduplicates
comparators and sorts conjunctions without deduplicating them
(`crates/hub/aos-hub-model/src/retention.rs:217`, `:221`); the third
`recent_releases` key is the stored tag text including build metadata
(`retention.rs:63`, `:396`); a release with an invalid object identifier is
omitted; selector evaluation refuses a named release without a complete
snapshot
(`crates/hub/aos-hub-service/src/service/operations/caches/retention_helpers.rs:240-307`);
capability classification has three classes
(`crates/hub/aos-hub-model/src/delivery.rs:325`); `Range` parsing and the
retryable origin 404 match (`delivery_http.rs:2206`, `:1810`). The retention
document should say the third ranking key is the tag bytes.
