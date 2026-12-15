# Tokens and provenance

Terrane enforces access control, origin attribution, multi-party endorsements,
and fail-closed recalls through offline-attenuable Ed25519 capability tokens
and a unified provenance router.

> **When do you need this?** Single-user local `file://` workflows do not need
> tokens or keys. Use this guide when running a shared `terraned` HTTPS
> gateway, isolating `private/<name>` domains, running `terrane-compact`, or
> gating reads on CI/QA endorsements and emergency recalls.

## Disclosure domains

Every object, WAL inbox, catalog shard, and HTTP route belongs to one
disclosure domain:

- `public` — readable by any token carrying a `public` grant.
- `private/<name>` — isolated domain where `<name>` is `1..=63` characters from
  `[a-z0-9.-]` (excluding `.`, `..`, and `public`).

Domain rules enforced fail closed across `terraned`, `terrane-edge`, and
`terrane-gc`:

- A private domain may reference objects in itself and `public`; `public` may
  never reference objects in a private domain (`Domain::may_reference`).
- Every unauthorized, unauthenticated, expired, revoked, or out-of-scope
  request on `/v1/<domain>/...` returns **`404 Not Found`** so callers cannot
  probe whether a domain, ref, or pack exists.
- Every `/v1/private/...` response (including `404`, `307`, `421`, and `503`)
  carries `Cache-Control: private, no-store`.

## Mode-`0600` token bundles

`terrane` and `terrane-job` store a capability token together with its holder's
32-byte Ed25519 private key in a canonical CBOR bundle (`[token_cbor,
holder_privkey_32B]`).

- `token issue` and `token attenuate` create the bundle with `O_NOFOLLOW |
  O_CLOEXEC` and mode `0600`.
- Every reader opens the bundle with `O_NOFOLLOW | O_CLOEXEC` and refuses any
  file whose mode has group or other bits set (`(mode & 0o077) != 0`, exit `3`).

### Issuing a root token (`token issue`)

Root tokens are signed by an Ed25519 issuer key whose 64-hex public key is
listed in `issuers` in `/etc/terrane/config.toml`:

```sh
terrane token issue \
  --domain public \
  --subject ci-builder \
  --grant '**=read,fork,commit,tag' \
  --grant 'wal/ci-builder=commit' \
  --claim 'writer_id=ci-builder' \
  --claim 'env=prod' \
  --claim 'branch=main' \
  --expires "$(($(date +%s) + 86400))" \
  --key /etc/terrane/issuer.key \
  --output /run/secrets/ci-builder.tok \
  --json
```

Important details:

- **Verbs**: `read`, `fork`, `commit`, `tag`, `admin` (comma-separated in
  `PATTERN=VERB[,VERB...]`, up to `64` grants per block). `admin` implies all
  verbs; `commit`, `fork`, and `tag` imply `read`.
- **`wal/<writer>` grant & `writer_id` claim**: WAL appends
  (`POST /v1/<domain>/wal/<writer>`, `PUT /v1/<domain>/wal/<writer>/packs/<id>`)
  require a `commit` grant matching `wal/<writer>` (and `writer_id` claim when
  binding the writer inbox). Non-WAL patterns never match `wal/...`, and
  `wal/...` patterns never match ref-less requests (`ref = None`).
- **Issuer-signed claims (`--claim KEY=VALUE`)**: up to `64` distinct keys per
  root token. Claims become immutable `origin.<KEY>=<VALUE>` provenance labels
  on every variant written with this token. Holders cannot forge or modify
  `origin.*` claims during attenuation (`Provenance.origin_only_from_issuer_root`).
- **`--holder <PATH>`**: optional holder key file; when omitted, `token issue`
  generates a fresh random 32-byte Ed25519 holder key and embeds it in the
  bundle.

### Attenuating offline (`token attenuate`) and inspecting (`token show`)

Any token holder can derive a strictly narrower token offline (up to `16`
attenuation links, `MAX_TOKEN_BYTES = 16_384`):

```sh
terrane token attenuate /run/secrets/ci-builder.tok \
  --domain public \
  --grant 'heads/release/**=read' \
  --before "$(($(date +%s) + 3600))" \
  --within 'heads/release/**' \
  --provenance 'origin.env=prod' \
  --provenance 'endorsed.qa=passed' \
  --output /run/secrets/release-reader.tok \
  --json

terrane token show /run/secrets/release-reader.tok --json
```

Attenuation caveats:

- `--before <UNIX_SECS>`: enforces `now < time` (`Caveat::Before`, tag `0`).
- `--within <PATTERN>`: restricts target ref patterns (`Caveat::Ref`, tag `1`).
- `--provenance (origin|endorsed).<key>=<value>`: requires every read using
  this token to carry a matching provenance selector (`Caveat::Provenance`,
  tag `3`, up to `64` unique pairs; `local.*` is forbidden in tokens).
- Attenuation is strictly monotone (`attenuation_monotone`): a link can only
  intersect grants and add caveats, never widen them. CBOR caveat tag `2` is
  permanently reserved and rejected on decode.

## Possession proofs and `Terrane-Selector`

Every authenticated HTTP request to `terraned` or `terrane-edge` sends:

- `Authorization: Terrane <unpadded-base64url(token CBOR)>`
- `Terrane-Proof: <unpadded-base64url(CBOR [timestamp, nonce_16B, sig_64B])>`
- Optional `Terrane-Selector: <unpadded-base64url(selector CBOR)>` (max `4096`
  decoded bytes)

The Ed25519 signature in `Terrane-Proof` binds the HTTP method, raw request
target, SHA-256 body hash, timestamp (`±300 s` skew window), 16-byte nonce
(checked against a bounded 65,536-entry monotonic `ReplayCache` in `terraned`),
and the BLAKE3 hash of the canonical `Terrane-Selector` bytes. All Ed25519
verifications use strict RFC 8032 checking (`verify_strict`) and reject weak
public keys.

## Endorsements and quorum rules

Endorsements attach signed `endorsed.<key>=<value>` labels to a target variant
without rewriting its content (`Provenance.endorsement_digest_bound`):

```sh
terrane endorse \
  --store https://terrane.example \
  --token /run/secrets/ci-builder.tok \
  --label 'qa=passed' \
  --key /etc/terrane/qa-endorser-1.key \
  --expires "$(($(date +%s) + 86400))" \
  heads/main --json
```

By default, `endorse` targets `ns = "refs"` and resolves the positional `Rev`
(`heads/main`). To endorse a non-ref catalog entry directly, pass `--ns`,
`--catalog-key`, `--target <blake3:...>`, and optionally `--closure <blake3:...>`.

An `endorsed.<key>=<value>` label becomes active only when distinct valid
endorsement signatures meet the matching `[[catalog.quorumRules]]` entry in
`/etc/terrane/config.toml` (for example, `threshold = 2` out of 3
`authorizedEndorsers`).

## Selectors and freshness (`--selector` and `--freshness`)

Catalog reads filter candidate variants using a semicolon-separated selector of
`tier:<priority>:[miss:|recall:]<labels>` clauses (plus an optional
`fresh:<mode>` clause). Each label matches an origin claim (`origin.<k>=<v>`),
a quorum approval (`endorsed.<k>=<v>`), or a wildcard (`*`):

```sh
# Require a QA-endorsed variant from prod origin, with a timestamp <= 60 s old:
terrane status \
  --store https://terrane.example \
  --token /run/secrets/release-reader.tok \
  --selector 'tier:10:origin.env=prod,endorsed.qa=passed;tier:1:origin.env=prod;fresh:strict:60' \
  --ref heads/main --json

# Or override freshness separately:
terrane checkout \
  --store https://terrane.example \
  --token /run/secrets/release-reader.tok \
  --selector 'tier:1:miss:origin.env=prod,endorsed.qa=passed;tier:0:*' \
  --freshness strict:120 \
  heads/main /tmp/release-tree
```

How tiered selection works (`select_tiered`):

1. Tiers are evaluated in **descending `<priority>`** order.
2. Within a tier, live non-recalled variants matching all required labels pick
   the strictly newest `attested_at` (clamped to `[server_created_at - 300s,
   server_created_at]`), breaking ties by lexicographically smallest
   `variant_id`.
3. A tier without `miss:` halts on miss instead of falling through to lower
   tiers (`Provenance.tier_barrier_blocks_fallback`).
4. A tier without `recall:` halts when a candidate in that tier was recalled
   (never silently falling back to an unendorsed older tier).
5. A tombstone in a tier halts selection unconditionally.

Freshness modes (`--freshness` or `fresh:` clause):

- `monotonic`: verifies the `Snapshot` signature and `catalogId` without
  requiring a short-TTL `Timestamp`. Forbidden when `[catalog].minFreshness` is
  configured.
- `strict:<seconds>` (`seconds > 0`): additionally requires a signed
  `Timestamp` binding `(snapshot_seq, snapshot_hash)` with `issued_at <= now <=
  expires_at` and `now <= issued_at + max_age` (and `max_age <= minFreshness`
  when set).

See the [configuration reference](reference-config.md#selector-grammar) for the
complete selector and freshness grammars.

## Cross-domain promotion

`terrane promote` copies **only** the transitive object closure of a commit
from `--domain` into `--into <TARGET_DOMAIN>` and appends a single catalog WAL
entry:

```sh
terrane promote \
  --store file:///var/lib/terrane/store \
  --domain team-a \
  --into public \
  --target heads/release \
  heads/candidate --json
```

`promote` enforces seven fail-closed checks (`promotion_allowed`), including:

- source and destination domains must differ;
- the entire transitive closure must be present and verified;
- **zero recall laundering**: if the commit, any object in its closure, its
  unsigned payload, or its writer token is recalled in either the source or
  destination domain (or globally), `promote` refuses with exit `3`; and
- existing destination `tags/*` cannot be overwritten (exit `4`).

## Recalls (`recall content`, `recall payload`, `recall token`)

Recalls are immutable deny records that override all positive provenance labels
and endorsements (`Provenance.deny_overrides_all_positive`). Pass `--global` to
publish a global recall (`POST /v1/provenance/recall`, requiring `admin` on
`provenance/global-recall` in `public`) instead of a domain-scoped recall
(`POST /v1/<domain>/provenance/recall`, requiring `admin` on
`provenance/recall`):

```sh
# Permanently recall a content digest (commit, file, or surface object):
terrane recall content \
  --store https://terrane.example \
  --token /run/secrets/admin.tok \
  --reason "CVE-2026-0001" \
  blake3:<64-hex> --json

# Permanently recall an unsigned WAL payload hash:
terrane recall payload \
  --store https://terrane.example \
  --token /run/secrets/admin.tok \
  --reason "corrupt-build-payload" \
  blake3:<64-hex> --json

# Revoke a root capability token immediately (requires the root token bundle
# so the CLI can verify tokenId and root expiry):
terrane recall token \
  --store https://terrane.example \
  --token /run/secrets/admin.tok \
  --root-token /run/secrets/compromised.tok \
  --reason "key-compromise" \
  --global \
  blake3:<token-id-64-hex> --json
```

Recall retention rules:

- `ContentDigest` and `UnsignedPayload` recalls are **never** auto-pruned by
  `terrane-gc`.
- `TokenId` recalls take effect immediately on every authenticated `terraned`
  and `terrane-edge` request (revoking the root token and every offline
  attenuation derived from it). `terrane-gc` prunes a `TokenId` recall only
  after `recalled_at + list_lag + grace <= now`, `token_expiry + max(list_lag,
  grace) <= now`, and zero matching variants remain in L1 or WAL.
