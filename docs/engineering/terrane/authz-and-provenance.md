# Authorization and provenance

This page covers Layer 4 (`terrane-authz`, `terrane-trust`, and the provenance,
recall, and promotion modules of `terrane-catalog`): capability tokens,
possession proofs, replay protection, disclosure domains, trust scopes,
endorsements and quorums, tiered routing, freshness checks, recalls, and
anti-laundering cross-domain promotion.

## Attenuated Ed25519 capability tokens (`terrane-authz`)

### Wire format and DoS bounds

```text
token  := [root, root_sig(64B), [[block, link_sig(64B)], ...]]
root   := [subject(text), grants, expiry(uint), holder(32B)(, claims)?]
block  := [grants, caveats, holder(32B)]
grant  := [domain (0=public | text private), pattern ([[seg...], 0|1]), [verb...]]
bundle := [bytes(encode_token), bytes(holder_secret_key_32B)]
```

- `claims` is omitted from `root` when empty and otherwise strictly sorted by
  key (includes `writer_id` to bind WAL writers).
- Verbs: `0 = Read`, `1 = Fork`, `2 = Commit`, `3 = Tag`, `4 = Admin`. `Admin`
  implies all verbs; `Commit`, `Fork`, and `Tag` imply `Read`.
- Signing domain tags: `"terrane-token-root-v1"` (root),
  `"terrane-token-block-v1"` (each attenuation link, signed by the previous
  block's `holder` key over the previous signature and new block), and
  `"terrane-request-v1"` (possession proof). Every signature check uses
  `ed25519_dalek::VerifyingKey::verify_strict` plus `!verifying_key.is_weak()`.
- Token ID is double domain-prefixed:
  `BLAKE3("terrane-token-v1\0" || "terrane-token-root-v1\0" || CBOR(root))`,
  so attenuating a token never changes its root `token_id` — revoking the root
  `token_id` simultaneously revokes every offline attenuation derived from it.
- Hard DoS bounds: `MAX_TOKEN_BYTES = 16_384`, `MAX_LINKS = 16`,
  `MAX_GRANTS_PER_BLOCK = 64`, `MAX_CAVEATS_PER_BLOCK = 64`,
  `MAX_PATTERN_SEGMENTS = 64`, `MAX_CLAIMS = 64`.

### Caveats and monotone attenuation (`attenuation_monotone`)

| CBOR tag | Variant | Semantics |
| --- | --- | --- |
| `0` | `Caveat::Before(time)` | Enforces `now < time`. |
| `1` | `Caveat::Ref(pattern)` | Restricts request ref path; `wal/...` patterns never match `ref = None`, and non-WAL patterns never match `wal/...`. |
| `2` | *(permanently reserved)* | Unconditionally rejected on decode (revocation uses `RecallTarget::TokenId`). |
| `3` | `Caveat::Provenance(labels)` | Non-empty strictly sorted `(qualified_key, value)` pairs; keys must start with `origin.` or `endorsed.` (`local.*` is forbidden). |

Authorization (`Authz.authorize_iff`) requires every block in the chain (root +
all links) to cover the requested `(domain, ref, verb)` and every caveat in
every link to hold.

### Possession proofs and `ReplayCache`

Authenticated HTTP requests carry:

- `Authorization: Terrane <unpadded-base64url(token CBOR)>`
- `Terrane-Proof: <unpadded-base64url(CBOR [timestamp, nonce_16B, sig_64B])>`
  (max `256` header bytes)
- Optional `Terrane-Selector: <unpadded-base64url(selector CBOR)>` (max `4096`
  decoded bytes, max `5462` header chars; repeated header rejected)

The PoP signature binds `(prev_sig, request, method, raw_target, sha256(body),
timestamp, nonce_16B, blake3(selector_cbor)?)`. `ReplayCache`
(`terrane-authz/src/replay.rs`) enforces `SKEW_SECONDS = 300`, tracks a
monotonic high-water `max_seen_now` to resist backward NTP jumps, caps entries
at `DEFAULT_MAX_REPLAY_ENTRIES = 65_536`, and fails closed when full.

## Disclosure domains and existence hiding

Domains are `public` or `private/<name>` (`1..=63` bytes of `[a-z0-9.-]`,
excluding `.`, `..`, and `"public"`). `Domain::may_reference` permits only
`self` and `public`. Any authorization failure on `/v1/<domain>/...` projects
to `404 Absent` (`Domains.observe_agree`, `Wire.Gateway.handle_agree`), and
every `/v1/private/...` response sets `Cache-Control: private, no-store`.

## Unified provenance, endorsements, quorums, and freshness (`terrane-catalog`)

### Three disjoint `TrustScope` namespaces

1. `0 = Origin` (`origin.*`) — derived **exclusively** from verified
   issuer-signed `RootBlock.claims` (`Provenance.origin_only_from_issuer_root`).
2. `1 = Endorsed` (`endorsed.*`) — derived from signed `Endorsement` objects
   (`"terrane-endorsement-v1"`) binding `(catalog_id, domain, ns, key,
   content_id, closure_digest?, label_key, label_value, expires_at?, endorser)`
   that satisfy a `[[catalog.quorumRules]]` threshold of distinct authorized
   endorsers at `now` (`Provenance.endorsement_digest_bound`).
3. `2 = LocalPolicy` (`local.*`) — reader-local policy labels (`local:<k>=<v>`
   in `Selector`).

### Tiered routing (`select_tiered`) and freshness (`check_freshness`)

- Tiers are stably sorted descending by `priority`. Within a tier, live
  non-recalled matching variants prefer strictly newer `attested_at` (clamped
  to `[server_created_at - 300s, server_created_at]`), breaking ties by
  lexicographically smallest `variant_id`.
- A tombstone halts unconditionally (`Blocked`).
- A tier without `allow_fallback_on_miss` halts on miss; a tier without
  `allow_fallback_on_recall` halts when a candidate in that tier was recalled
  (`Provenance.tier_barrier_blocks_fallback`, `Provenance.authorizedSelect_sound`).
- `check_freshness` verifies Snapshot signature (`"terrane-snapshot-v1"`),
  `catalog_id`, `domain`, `recall_root == recalls.root()`, and
  `manifest_seq >= local_floor_seq`. `FreshnessMode::Monotonic` (`[0]`) is
  forbidden when `[catalog].minFreshness` is set; `FreshnessMode::Strict {
  max_age }` (`[1, max_age]`) requires a valid signed `Timestamp`
  (`"terrane-timestamp-v1"`) binding `(snapshot_seq, snapshot_hash)` with
  `issued_at <= now <= expires_at`, `now <= issued_at + max_age`, and
  `max_age <= minFreshness`.

## Recalls and anti-laundering cross-domain promotion

### `RecallTarget` and drain rules (`terrane-catalog/src/recall.rs`)

- `[0, contentId]` — permanent `ContentDigest` recall (never auto-pruned).
- `[1, unsignedPayloadHash]` — permanent `UnsignedPayload` recall (excludes
  `attested_at`; never auto-pruned).
- `[2, tokenId, tokenExpiry]` — immediate active token revocation on every
  request; prunable by `terrane-gc` (`may_prune_tombstone`) only when
  `recalled_at + list_lag + grace <= now`, `token_expiry + max(list_lag,
  grace) <= now`, and zero matching L1 or WAL variants remain.

Deny overrides every positive claim or endorsement
(`Provenance.deny_overrides_all_positive`, `Provenance.anti_resurrection`).

### Cross-domain promotion (`terrane-catalog/src/promote.rs`)

`promotion_allowed` enforces seven conditions before admitting a promoted entry
in `dst_domain`:

1. Live in source latest manifest or valid uncompacted WAL.
2. Cryptographic binding of `src_variant` to `src_entry`.
3. Zero recall laundering: neither source nor destination (nor global recalls)
   recalls the content, payload, or writer token.
4. Authentic single-entry destination WAL segment with unexpired promoter token
   and exact `delta_packs`.
5. Any destination endorsements are valid, unexpired, and bound to `dst_domain`
   and `closure_digest` (`"terrane-closure-v1"`).
6. Active promoter writer + exact closure equivalence + every reachable object
   copied and resolvable in `dst_domain` packs.
7. Live-only (never tombstones or tombstone-superseded variants).

## Commit-graph trust (`terrane-trust`)

For commit-graph provenance queries, `terrane-trust` models `Origin {
introduced, carried_by }` and `Selector::{Any, IntroducedBy(keys), AcceptedBy {
keys, baseline }}` with per-fold `holds(fold)` checks preventing untrusted
merge rollbacks and reverted-fold resurrection.
