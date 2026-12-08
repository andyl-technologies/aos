# Formal model theorems: Retention and delivery kernels

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Retention` and `Hub.Delivery`: the pure decisions the
native server and the Worker must make identically. Retention decides which
releases a selector roots and which text its digest is computed over.
Delivery follows one request from the bytes of its target to the response:
the canonical path, the route and capability class, the endpoint origin,
access, header parsing, the conditional and range evaluator, the placement
failover plan, redirects, outbound requests, and signed image reads. The
central claim is that each decision is a total function of its stated
inputs, with one accepted spelling per value and no dependence on row order
or on a clock. Start reading the Lean from
[`Hub.Retention`](../../../../formal/hub/Hub/Retention.lean) and
[`Hub.Delivery`](../../../../formal/hub/Hub/Delivery.lean), whose opening
comments carry the module maps and the reading order.

Several modules share a namespace with the module they extend:
`Hub.Retention.Stability` states its theorems in the namespace of
`Hub.Retention.Selector`, `Hub.Delivery.Response` in that of
`Hub.Delivery.Http`, and `Hub.Delivery.Failover` in that of
`Hub.Delivery.Placement`. The tables name the module, which is the file the
theorem is declared in.

## Modules

### Retention (`Hub.Retention`)

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Retention` | The root of the retention kernels. It imports every retention module and its opening comment is the module map. | None; each module lists its own. |
| `Hub.Retention.Order` | What a three-way comparison must satisfy (`TotalPreorder`, `StrictOrder`), the constructions that preserve the contract (numbers, reversal, lexicographic pairs and lists, key pull-back), and the two sorts every kernel uses: a stable insertion sort and one that also drops equal keys. | `sort_sorted`, `mem_sort`: the output is ascending and holds exactly the input values. `sort_perm`: over a strict order, any two orderings of the same values sort to the same list. `sortUnique_sorted`, `sortUnique_cover`, `sortUnique_idem`: the deduplicating sort is strictly ascending, keeps an equal-keyed value for every input, and is idempotent. |
| `Hub.Retention.Text` | Text as a list of Unicode scalar values (the bytes, for the ASCII text these kernels accept), with splitting, joining, and trimming as the implementation performs them. | `join_splitOn`: joining the pieces of a split returns the original text. `splitOn_join`, `splitBars_join`: splitting a join of separator-free pieces returns the pieces. `splitFirst_some`, `splitFirst_none`: the first-occurrence split and its inverse. |
| `Hub.Retention.Semver` | SemVer 2.0.0 exactly: which tag texts are versions, the canonical spelling, and precedence with numeric identifiers of unbounded size. Build metadata on a tag is validated and ignored by precedence. | `parse_render`, `render_parse`: accepted text is exactly the canonical spelling of its version, and the spelling parses back. `render_injective`: one spelling per well-formed version. `precedence_strict`: precedence is a strict total order. `cmpDecimal_value`: comparing numeric identifiers is comparing the numbers they denote, at any size. `release_above_prerelease`: a release is newer than every prerelease of its core. `documented_chain`, `rejected_forms`: the documented chain and the refused spellings. |
| `Hub.Retention.Requirement` | The comparator-only requirement grammar of a `semver` selector: parsing, the canonical form (comparators deduplicated and sorted within a conjunction, conjunctions sorted), rendering, and matching with the prerelease filter. | `canonical_idem`: canonicalizing twice is canonicalizing once. `canonical_matches`, `parse_matches`: the stored canonical requirement matches exactly the versions the typed text does. `parse_render`: the canonical text of a parsed requirement parses to the same requirement. `parseRaw_wf`: a parsed requirement has at least one conjunction, each non-empty, with well-formed versions. `prerelease_filtered`: no prerelease matches unless prereleases are included. `rejected_syntax`: caret, tilde, wildcard, partial, and the other shorthand forms are refused with a stated reason. |
| `Hub.Retention.Selector` | Selector evaluation: which releases each term selects, the five-key ranking of `recent_releases`, the count bound of 1 through 100, and when a refresh is refused instead of producing roots. | `strictCandidate`: the ranking is a strict total order. `recent_perm`, `recent_ignores_ineligible`: the selection is a function of the set of eligible releases alone. `recent_mem`, `recent_length`, `recent_newest`: only eligible releases, at most the count, and no unselected candidate ranks before a selected one. `selected_usable`, `release_root_usable`: every release root names a verified release with a complete snapshot. `union_monotone`: adding a term never drops a root. `count_zero_invalid`, `count_over_invalid`: zero and anything above 100 are refused. |
| `Hub.Retention.Stability` | Stability under re-indexing: two snapshots with the same verified, complete releases and the same channels (`SameContent`) are the same input to a selector. | `evaluate_stable`: a successful evaluation selects the same roots from both snapshots. `recent_stable`, `recent_usable_only`: the recent selection is equal and uses only usable rows. `lookup_stable`: a tag names the same release in both snapshots. |
| `Hub.Retention.Document` | The canonical selector document a subscription stores: tags and channel names sorted by bytes and deduplicated, the requirement in canonical form. | `canonicalize_idem`: canonicalizing is idempotent. `canonicalize_preserves`: the canonical document selects the same roots as the selector written. `same_document_same_selection`: two selectors with one canonical document select the same roots from any registry. |
| `Hub.Retention.DocumentJson` | The exact JSON text the selector digest is computed over: member names, member order, omission of default members, and string escaping. | `quoted_prefix_free`, `elems_prefix_free`: a rendered string and a rendered string list end where they say they end. `array_injective`: a string list is determined by its text. `readChar_escapeChar`: every escape reads back to its character. `render_examples`: the rendering of sample documents. |
| `Hub.Retention.DocumentInjective` | That the JSON text determines the document, so the hash function is the only thing between equal digests and equal selections. A stored requirement must be the parser's output (`Formed`). | `renderSpec_injective`, `canonicalText_injective`: formed documents with the same text are the same document. `same_digest_same_selection`: with no collision on the two canonical texts, equal digests give equal selections. `canonicalize_formed`: canonicalization keeps a document formed. `object_prefix_free`: distinct member names and self-delimiting values determine the members present and the text that follows. |

### Delivery (`Hub.Delivery`)

`Hub.Delivery` is the root; its opening comment lists the modules in the
order a request meets them, and the groups below follow it.

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery` | The root of the delivery kernels. It imports every delivery module and its opening comment is the module map. | None; each module lists its own. |

#### Request target

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.Utf8` | The strict UTF-8 decoder applied once to a request target, and its inverse. It refuses overlong forms, surrogates, truncated sequences, and values above U+10FFFF. | `utf8Decode_encode`: every scalar sequence decodes from its encoding. `utf8Decode_scalar`: decoded values are scalar values. `utf8Decode_ascii`: a decoded value below 128 occurs literally in the input. `utf8_refuses`: the refused shapes. |
| `Hub.Delivery.Normalize` | Unicode normalization of a path segment as a parameter with a validity contract: idempotent, introducing no character that matters to routing, keeping scalar values scalar. The identity and a Latin-1 composition table are the executable instances. | `identity_valid`, `latin_valid`: both instances meet the contract. `compose_idem`: composition is idempotent. |
| `Hub.Delivery.Target` | The step from request-target bytes to one canonical path: percent-decoding (only of bytes at or above 0x80), strict UTF-8, per-segment normalization, the path rules, and resolution of a relative path under the matched route's base. | `decodeTarget_canonical`: decoding is idempotent on the canonical bytes of its own output. `decodeTarget_segments`: no empty or dot segment, and no separator, control, or percent sign in a segment. `matched_contained`, `resolveUnder_clean`: an accepted target resolves under the matched route's base. `same_path_same_route`, `spelling_matches_canonical`: two spellings of one canonical path match the same route with the same relative path. `refused_shapes`, `refused_escapes`: the refusals. |

#### Routes, classes, and OCI namespaces

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.Route` | Canonical paths as segment lists, reserved control namespaces, longest-prefix route matching, the three-class capability classification, and `hash_range_v1` buckets and range partitions. | `parsePath_render`: one spelling per path. `select_longest`, `select_unique`, `select_perm`: the selected route is the longest matching base, and with distinct bases it is unique and independent of candidate order. `matchRoute_relative`: matched base plus relative path is the request path. `partition_selects_one`: a partition selects exactly one range for every bucket. `isPartition_sound`: the decision procedure establishes a valid, disjoint, covering partition. `bucket_lt`, `documented_buckets`: buckets are below 65536, with the documented values. |
| `Hub.Delivery.Class` | The four capability classes (OCI distribution, Nix binary cache, Git and registry machine data including image paths, web), a grammar for each machine class, the OCI path grammar with its method and action table, and OCI route admission. | `machine_grammars_disjoint`, `class_unique`, `order_free`: a path has one class, whatever order the grammars are checked in. `extends_route_classify`: the classification agrees with the three-class one outside OCI and image paths. `oci_never_other`, `parseOci_under_v2`: OCI is exactly the paths under the v2 prefix. `admit_spec`: an OCI request is admitted only on a root-path, Hub-proxied registry route that serves OCI. `pull_is_safe_method`, `mutation_is_push`: a pull is a safe method and a mutation needs push. |
| `Hub.Delivery.OciNamespace` | Which registry an OCI repository name belongs to (the longest segment-aligned strict slug prefix, the default registry for unclaimed names, refusal of an ambiguous name) and when a namespace may be enabled. | `resolve_spec`, `resolve_unique`: a namespaced resolution names an enabled namespace that claims the name, and with unique slugs no other claiming namespace is as long. `default_only_unclaimed`: the default registry answers only names no enabled slug claims. `enable_spec`, `enable_preserves`, `enable_keeps_unique`: an accepted enablement adds one valid, unique namespace and changes the resolution of no existing repository name. |

#### Endpoint origins

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.Address` | The one table of globally routable IPv4 and IPv6 literal addresses, used by endpoint realm admission and by outbound requests. | `globalV4_spec`, `globalV6_spec`: what a global address is not. `mapped_follows_v4`: an IPv4-mapped IPv6 address is global exactly when the IPv4 address it carries is. |
| `Hub.Delivery.Endpoint` | The endpoint origin: its validator, the typed canonical form, the bytes its identity digest is computed over, the check of an incoming request against it, and which origins a network realm admits. | `parse_valid`: every parsed origin is valid. `authority_no_credentials`, `authority_no_path`: an authority carries no userinfo and no path. `mapped_refused`: an IPv4-mapped IPv6 host is refused. `admit_public_global`: a public-realm endpoint is never a non-global literal. `admit_cleartext`: when cleartext is admitted. `validate_spec`: what an accepted request matched. |
| `Hub.Delivery.Ipv6Text` | That the canonical IPv6 text and the parser agree on every address, and that the text is the RFC 5952 form. | `parseV6_renderV6`, `parseHost_ipv6`: eight groups read back from their canonical text, also as a bracketed host. `longestRun_zero`, `longestRun_longest`, `longestRun_leftmost`: the compressed run is zero groups, no run is longer, and every run further left is strictly shorter. |
| `Hub.Delivery.EndpointIdentity` | The two facts that make the origin definitions an identity: the canonical text parses back to the origin, and the identity input determines the origin and the network boundary fingerprint. | `render_parse`: for every valid origin, parsing the canonical text returns it. `render_injective`: origins with one canonical text are equal. `identityInput_injective`: the identity input determines the origin. `splitHostPort_render`: how a host of any kind is taken out of an authority. |

#### Access

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.Access` | That a route's audience is never broader than its surface's visibility, in two places: a configuration protocol over routes and visibility, and the request-time authorization and response privacy class. | `Inv.reach`: in every reachable configuration every enabled route is admitted by the visibility. `no_anonymous_route_unless_public`, `private_route_scoped`: what that gives a non-public and a private surface. `narrowing_refused`, `lockDown_allowed`: narrowing is refused while a route would be too broad, and locking down is always allowed. `anonymous_only_public`, `private_needs_proof`, `inadmissible_needs_principal`: who a request is served to, for any stored configuration. `authenticated_route_confidential`, `credentialed_confidential`: when a response is confidential. |

#### Headers

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.HttpDate` | The three accepted HTTP date formats to Unix seconds, the one emitted format, the civil calendar arithmetic, and the fifty-year rule for two-digit years. | `parse_render`: a rendered date parses to its timestamp. `render_injective`: one text per timestamp. `civil_spec`: day number and civil date are inverse on the accepted range. `rfc850_fifty_years`: the two-digit year boundary. |
| `Hub.Delivery.EntityTag` | The parsers of entity tags, condition lists, and `If-Range` from header bytes, and the canonical bytes the Hub sends to an origin. | `parseTag_render`, `render_parseTag`: tag text and tag are inverse. `parseCondition_render`: a rendered condition parses to itself. `parsed_nonempty`: a parsed tag list names at least one tag. `condition_refusals`: the refused lists. |
| `Hub.Delivery.Headers` | The two classification tables at the origin boundary as data (client request headers and origin response headers), `Connection` nomination, and the derivation of the only headers an origin read carries. | `credential_never_forwarded`, `hop_by_hop_never_forwarded`, `forwarded_identity_never_forwarded`: what never reaches an origin. `set_cookie_never_reaches_client`, `origin_credentials_never_reach_client`, `origin_location_never_reaches_client`, `transport_evidence_never_reaches_client`: what never reaches a client. `nominated_never_verified`: a field the origin's Connection header nominates is never a candidate. `terminal_opens_no_origin`, `derived_headers_closed`: a decision that ends at the Hub opens no origin, and a derived origin request carries one credential reference. |

#### Evaluation and response

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.Http` | The delivery evaluator: `Range` parsing and resolution, RFC 9110 precondition precedence, and the outcome (status, whether a body is sent, which bytes) from the method and the verified representation. | `protocol_equivalent`: two origins holding the same verified representation give the same decision for every request. `body_requires_preconditions`: bytes are sent only for a GET of an existing representation whose preconditions passed. `partial_within`, `unsatisfiable_reports_length`: a 206 is inside the representation and a 416 carries its length. `ifMatch_overrides`, `ifNoneMatch_overrides`: the precedence. `stale_date_serves_full`: an If-Range date that is not exactly the last-modified time gets the whole representation. `absent_decision`: an absent object is 412 with If-Match and 404 otherwise. |
| `Hub.Delivery.Response` | What surrounds the outcome: derived response headers, the cache policy, and the classification of origin failures and origin statuses. | `confidential_never_shared`, `terminal_never_shared`: a confidential response and a 404, 412, or 416 are never shared-cacheable. `authenticated_route_never_shared`, `restricted_surface_never_shared`: no response on a non-anonymous route or a non-public surface is shared-cacheable. `retry_before_start_only`, `auth_failure_never_retries`: when an origin failure may be retried. `partial_length`: the length of a 206. |

#### Placement and failover

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.Placement` | The request-relative read decision: which placements are eligible for this object, the order of each policy (`pinned`, `ordered_failover`, `local_then_remote`, `hash_partition`), the failover run, and the answer that separates absence from failure. | `eligible_spec`: everything an eligible placement satisfies. `unknown_presence_ineligible`, `shard_outside_range_ineligible`, `shard_mutable_ineligible`: three ways to be ineligible. `plan_spec`: every planned placement is an eligible member of the route's policy. `run_spec`: the placement that answers opened without failure and every earlier one failed retryably. `served_eligible`: a response is served only from an eligible placement, for a known object. `not_found_iff`, `no_eligible_fails`: 404 exactly when the object is absent from the inventory, and a known object with no eligible placement is a failure. `hash_order_spec`: the order of a hash policy. |
| `Hub.Delivery.Failover` | What a request does with the plan: which origins it opens, when it stops, the probe of a path without an inventory record, and the read order the code runs today (`todayPlan`) beside the specified one. | `opened_eligible`: every origin opened belongs to an eligible placement of the policy. `exhausted_tried_all`, `no_failure_while_untried`: the request gives up only after every planned placement failed retryably. `plan_complete`: with unique ids the plan holds every eligible member. `later_only_after_retry`: a later placement is opened only after retryable failures of all before it. `probe_not_found_all_missing`, `probe_failure_not_absence`: a probe answers 404 only when every candidate said missing. `today_is_ordered_failover`, `today_agrees_without_shards`: where the read order of the code equals the specified one. |

#### Redirects, outbound requests, and images

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Delivery.Redirect` | Redirect mode: what a presigned capability grants (one method, object, placement, credential revision, and expiry), when the Hub may issue one, and what it answers when it does not. | `grant_exact`, `grant_one_object`, `grant_expires`: what a grant authorizes. `issued_authorized`, `private_needs_authorization`: a grant is issued only to an authorized request. `issued_after_preconditions`, `issued_eligible`: only after the Hub answered the conditions, and only for an eligible placement. `issued_bounds`, `confined_use`: the lifetime cap and the boundary of a private-network grant. `redirect_never_shared`: a redirect response is never shared-cacheable. |
| `Hub.Delivery.Outbound` | The Hub's own requests: which URLs and DNS answers are admitted, and the machine that follows redirects under the standard rules. | `Inv.run`: the invariant holds of every run. `hops_bounded`: at most six requests are sent. `no_mutating_redirect`: a mutating request is never redirected. `no_authenticated_cross_origin`: an authenticated request never changes origin. `every_hop_admitted`: every URL requested was admitted. `admitAnswers_spec`: an admitted DNS answer is non-empty and all global. |
| `Hub.Delivery.Image` | When an image path may be read: only as part of an image a verified, published release signs, and only the bytes that release recorded. | `served_signed`: served bytes are the root a verified, published release recorded, returned by the placement on this read. `never_ahead_of_release`: nothing is served while no release is both verified and published. `unverified_not_found`, `half_image_not_found`: the 404 causes. `known_never_not_found`: a listed image is never 404. `corrupt_copy_skipped`: a copy with other bytes is skipped. |
| `Hub.Delivery.Resolved` | Four rules of the request path, each stated beside the simpler rule an implementation is likely to write and settled by a theorem or a counterexample. | `inadmissible_route_serves_principals_only`, `inadmissible_route_dead_for_attested`: a route its surface does not admit serves only Hub principals and nobody its posture names. `tracked_miss_is_failure`: a known object whose every eligible copy misses is a failure. `untracked_absence_needs_all`: for an untracked path, 404 means every candidate reported the object missing. |

## Exits

The kernels are total functions with no state, so they have no stuck state
to rule out. The one protocol in the area is the configuration protocol of
`Hub.Delivery.Access`, and the redirect capability has a bounded lifetime.

| Theorem | Module | Statement |
| --- | --- | --- |
| `canReach_visibility` | `Hub.Delivery.Access` | Exit. From every configuration, one `lockDown` step reaches any chosen visibility, so a surface can always be made private at once. |
| `canReach_removed` | `Hub.Delivery.Access` | Exit. From every configuration, any route can be removed. |
| `use_within_ttl_and_skew` | `Hub.Delivery.Redirect` | Timed. Every honored use of an issued grant happens before issuance plus the TTL plus the skew by which the origin's clock is behind the Hub's. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `duplicate_tag_unstable` | `Hub.Retention.Stability` | Without unique tags among usable releases, an exact-tag selector selects whichever of two rows comes first, so the selection depends on row order. |
| `unformed_requirements_collide` | `Hub.Retention.DocumentInjective` | A stored requirement that is not the parser's output: the requirement with no conjunction (matches nothing) and the one with an empty conjunction (matches everything) render as the same document text. |
| `Lenient.traversal_escapes` | `Hub.Delivery.Target` | A decoder that accepts an encoded dot segment matches the public route, and the relative path then resolves outside that route's base. |
| `Lenient.encoded_slash_confuses` | `Hub.Delivery.Target` | A decoder that accepts an encoded slash produces a segment containing separators; the matcher and a consumer that splits again disagree on the path. |
| `Weak.unchecked_enable_captures` | `Hub.Delivery.OciNamespace` | Enabling a namespace without the capture check moves an existing repository of the default registry to another registry: the same reference returns other content. |
| `Stale.stale_enable_breaks` | `Hub.Delivery.Access` | Without the shared version guard, an enable that read "public" commits after the surface became private: a private surface has an enabled anonymous route. |
| `route_gate_alone_leaks` | `Hub.Delivery.Access` | Checking the route's posture alone admits an anonymous request on an anonymous route, whatever the surface's visibility. |
| `later_date_splices` | `Hub.Delivery.Resolved` | The rule that an `If-Range` date matches when the representation is not newer answers 206 to a client holding part of a different representation; the specified evaluator sends the whole current one. |
| `visibility_only_shares` | `Hub.Delivery.Resolved` | Deciding shared cacheability from visibility and the absence of an `Authorization` header marks a response on an external-provider route shared; the specified rule keeps it private. |
| `Weak.first_miss_is_absence` | `Hub.Delivery.Failover` | A probe that stops at the first miss answers 404 for an object the second placement holds. |
| `today_ignores_pin` | `Hub.Delivery.Failover` | The read order of the code reads a placement that a pinned route does not name. |
| `today_ignores_access_class` | `Hub.Delivery.Failover` | The read order of the code sends a remote request to a local-only member of a `local_then_remote` policy. |
| `today_never_reads_shards` | `Hub.Delivery.Failover` | The read order of the code has no candidate for an immutable object held only by the shard of its bucket. |
| `Weak.get_for_head` | `Hub.Delivery.Redirect` | A capability signed for `GET` in answer to a `HEAD` request lets its holder fetch the body the request never asked for. |
| `Weak.unchecked_signs_absent_copy` | `Hub.Delivery.Redirect` | Without the presence check a URL is signed for a placement that does not hold the object, and the origin answers 404 for an object that exists. |
| `Weak.unconfined_leaves_boundary` | `Hub.Delivery.Redirect` | A grant for a private-network route that names no boundary is honored for a request from outside every boundary. |
| `Weak.replays_write` | `Hub.Delivery.Outbound` | Without the mutating rule a redirected `POST` is sent again, to the host the server chose. |
| `Weak.leaks_credential` | `Hub.Delivery.Outbound` | Without the origin rule an authenticated request follows a redirect to another origin and carries its credential there. |
| `Weak.unbounded` | `Hub.Delivery.Outbound` | Without the bound, twenty redirects are twenty-one requests. |
| `Weak.presence_only_serves_unsigned` | `Hub.Delivery.Image` | Serving on presence alone hands out the uploaded bytes of an image whose release has not been verified. |
