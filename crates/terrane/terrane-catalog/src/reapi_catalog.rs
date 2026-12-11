//! Unified REAPI v2 CAS and ActionCache catalog over the WAL + L1 labeled
//! multimap, provenance selector, and dependency-ranked compaction retention
//! (`Terrane.Cache.Reapi`).
//!
//! # Multimap namespaces and key grammar
//!
//! ```text
//! ns = "reapi-cas"   key = <alg>/<64-hex-hash>/<20-digit-size>   CAS blobs
//! ns = "reapi-ac"    key = <alg>/<64-hex-hash>/<20-digit-size>   ActionResults
//! ```
//!
//! [`reapi_retention_policy`] sweeps `reapi-ac` at rank `0` before `reapi-cas`
//! at rank `1` so evicting an expired or over-quota `ActionResult` immediately
//! unprotects its referenced CAS blobs within the same compaction pass.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use terrane_authz::{
    AuthzRequest, Token, TokenSignatureScheme, Verb, authorize, encode_token, well_formed,
    within_limits,
};
use terrane_core::base::Digest;
use terrane_core::ident::hex_encode;
use thiserror::Error;

use crate::CatalogError;
use crate::multimap::{Manifest, MultimapRecord, MultimapState, NsRetention, RetentionPolicy};
use crate::provenance::{
    Endorsement, Label, QuorumPolicy, RecallSet, RouterEnv, SelectionTier, Selector, Snapshot,
    Timestamp, Variant, WalCollectionOutcome, catalog_ref_path, check_freshness,
    collect_validated_wal_entries, freshness_policy_allowed, is_recalled, sort_tiers_desc,
    variant_better, variant_of_record, verify_manifest_snapshot_binding,
};
use crate::wal::{
    EntryKind, MicroBatch, PullBudget, PulledSlot, WalEntry, default_token_origin_claims,
    domain_hash,
};

/// Multimap namespace for REAPI v2 CAS blobs.
pub const NS_REAPI_CAS: &str = "reapi-cas";

/// Multimap namespace for REAPI v2 ActionCache results.
pub const NS_REAPI_AC: &str = "reapi-ac";

/// Domain separation tag for REAPI CAS blob catalog `content_id` digests.
pub const CAS_BLOB_CONTENT_DOMAIN: &[u8] = b"terrane-reapi-cas-blob-v1";

/// Domain separation tag for REAPI ActionResult catalog `content_id` digests.
pub const ACTION_RESULT_CONTENT_DOMAIN: &[u8] = b"terrane-reapi-action-result-v1";

/// Supported REAPI v2 digest algorithms (`Terrane.Cache.Reapi.DigestAlg`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum DigestAlg {
    /// SHA-256 (`DigestFunction.Value.SHA256`).
    #[default]
    Sha256,
    /// BLAKE3 (`DigestFunction.Value.BLAKE3`).
    Blake3,
}

impl DigestAlg {
    /// Returns the canonical lowercase algorithm name (`"sha256"` or `"blake3"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }

    /// Computes the 64-character lowercase hexadecimal digest of `bytes` under `self`.
    #[must_use]
    pub fn hash_hex(self, bytes: &[u8]) -> String {
        match self {
            Self::Sha256 => hex_encode(&Sha256::digest(bytes)),
            Self::Blake3 => hex_encode(blake3::hash(bytes).as_bytes()),
        }
    }
}

/// Returns whether `hash_hex` is strictly 64 lowercase hexadecimal ASCII characters.
#[must_use]
pub fn valid_hash_hex(hash_hex: &str) -> bool {
    hash_hex.len() == 64
        && hash_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the domain-separated BLAKE3 `content_id` digest for a REAPI CAS blob.
#[must_use]
pub fn cas_blob_content_id(bytes: &[u8]) -> Digest {
    domain_hash(CAS_BLOB_CONTENT_DOMAIN, bytes)
}

/// Computes the domain-separated BLAKE3 `content_id` digest for a REAPI
/// `ActionResult` payload.
#[must_use]
pub fn action_result_content_id(result_bytes: &[u8]) -> Digest {
    domain_hash(ACTION_RESULT_CONTENT_DOMAIN, result_bytes)
}

/// Encodes a REAPI digest into its canonical injective multimap key
/// `<alg>/<hash>/<20-digit-size>` (`Terrane.Cache.Reapi.actionKey`).
///
/// # Errors
///
/// Returns [`CatalogError::InvalidDigest`] if `hash_hex` is not 64 lowercase
/// hexadecimal characters.
pub fn action_key(alg: DigestAlg, hash_hex: &str, size_bytes: u64) -> Result<String, CatalogError> {
    if !valid_hash_hex(hash_hex) {
        return Err(CatalogError::InvalidDigest {
            reason: "REAPI digest hash must be 64 lowercase hex characters",
        });
    }
    Ok(format!("{}/{hash_hex}/{size_bytes:020}", alg.as_str()))
}

/// A REAPI v2 blob or action digest (`Terrane.Cache.Reapi.BlobDigest`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BlobDigest {
    /// Digest algorithm (`sha256` or `blake3`).
    pub alg: DigestAlg,
    /// 64 lowercase hexadecimal digits.
    pub hash_hex: String,
    /// Payload size in bytes.
    pub size_bytes: u64,
}

impl BlobDigest {
    /// Computes the [`BlobDigest`] of `bytes` under `alg`.
    #[must_use]
    pub fn of(alg: DigestAlg, bytes: &[u8]) -> Self {
        Self {
            alg,
            hash_hex: alg.hash_hex(bytes),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        }
    }

    /// Returns the digest of the empty blob under `alg`.
    #[must_use]
    pub fn empty(alg: DigestAlg) -> Self {
        Self::of(alg, b"")
    }

    /// Returns whether `hash_hex` is 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_hash_hex(&self.hash_hex)
    }

    /// Formats this digest as its canonical [`action_key`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidDigest`] if `self.hash_hex` is invalid.
    pub fn to_action_key(&self) -> Result<String, CatalogError> {
        action_key(self.alg, &self.hash_hex, self.size_bytes)
    }
}

/// Errors returned by REAPI catalog operations (`Terrane.Cache.Reapi.Error`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReapiError {
    /// Uploaded bytes did not match the declared digest and size.
    #[error("REAPI blob bytes do not match declared digest or size")]
    DigestMismatch,

    /// Digest hash was not 64 lowercase hexadecimal characters.
    #[error("REAPI digest hash is malformed")]
    InvalidDigest,

    /// Required output blob or directory was missing or corrupt.
    #[error("REAPI required output blob or action result not found")]
    NotFound,

    /// Transitive directory tree expansion exceeded depth budget.
    #[error("REAPI output directory tree exceeded maximum expansion depth")]
    DepthExceeded,

    /// Authorization, freshness, or manifest verification failed.
    #[error("unauthorized REAPI catalog operation")]
    Unauthorized,
}

/// Direct output files and output directory tree roots parsed from an
/// `ActionResult` payload (`Terrane.Cache.Reapi.ActionOutputs`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionOutputs {
    /// Direct output files, stdout, and stderr blob digests.
    pub direct_blobs: Vec<BlobDigest>,
    /// Output directory `Tree` / root `Directory` proto digests.
    pub output_trees: Vec<BlobDigest>,
}

/// One candidate ActionCache realization stored in `ns = "reapi-ac"`
/// (`Terrane.Cache.Reapi.ActionBinding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapiActionRecord {
    /// Action digest keyed in `reapi-ac`.
    pub action: BlobDigest,
    /// Raw serialized `ActionResult` bytes.
    pub result_bytes: Vec<u8>,
    /// Underlying provenance [`Variant`] in the labeled multimap.
    pub variant: Variant,
}

impl ReapiActionRecord {
    /// Validates that `self` is a well-formed live `reapi-ac` binding for
    /// `action` (`Terrane.Cache.Reapi.ActionBindingValid`).
    #[must_use]
    pub fn is_valid_for(&self, action: &BlobDigest) -> bool {
        if !action.is_valid() || &self.action != action {
            return false;
        }
        let Ok(expected_key) = action.to_action_key() else {
            return false;
        };
        self.variant.ns == NS_REAPI_AC.as_bytes()
            && self.variant.kind == EntryKind::Live
            && self.variant.key == expected_key.as_bytes()
            && self.variant.content_id == action_result_content_id(&self.result_bytes)
    }
}

/// Unified WAL/L1 state serving REAPI v2 CAS (`reapi-cas`) and ActionCache
/// (`reapi-ac`) (`Terrane.Cache.Reapi.CatalogState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapiCatalogState {
    /// Materialized live CAS blobs keyed by `(alg, hash_hex)`.
    pub cas_blobs: BTreeMap<(DigestAlg, String), Vec<u8>>,
    /// Materialized live ActionResults keyed by `(alg, hash_hex, size_bytes)`.
    pub ac_results: BTreeMap<(DigestAlg, String, u64), Vec<u8>>,
    /// WAL micro-batch staging `reapi-cas` and `reapi-ac` entries.
    pub batch: MicroBatch,
    /// Gateway clock in Unix seconds.
    pub now: u64,
}

impl ReapiCatalogState {
    /// Creates an empty [`ReapiCatalogState`] with the given micro-batch thresholds.
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            cas_blobs: BTreeMap::new(),
            ac_results: BTreeMap::new(),
            batch: MicroBatch::new(max_entries, max_bytes),
            now: 0,
        }
    }

    /// Reads a CAS blob by [`BlobDigest`], treating the empty blob for every
    /// supported algorithm as virtually present (`Terrane.Cache.Reapi.readBlob`).
    #[must_use]
    pub fn read_blob(&self, digest: &BlobDigest) -> Option<Vec<u8>> {
        if *digest == BlobDigest::empty(digest.alg) {
            return Some(Vec::new());
        }
        let bytes = self.cas_blobs.get(&(digest.alg, digest.hash_hex.clone()))?;
        if u64::try_from(bytes.len()).ok() == Some(digest.size_bytes) {
            Some(bytes.clone())
        } else {
            None
        }
    }

    /// Returns the subset of `digests` that [`Self::read_blob`] cannot serve
    /// (`Terrane.Cache.Reapi.findMissing`).
    #[must_use]
    pub fn find_missing(&self, digests: &[BlobDigest]) -> Vec<BlobDigest> {
        digests
            .iter()
            .filter(|d| self.read_blob(d).is_none())
            .cloned()
            .collect()
    }

    /// Verifies and stores a CAS blob, staging a `ns = "reapi-cas"` [`WalEntry`]
    /// into `self.batch` (`Terrane.Cache.Reapi.writeBlob`).
    ///
    /// Writing the empty blob succeeds as an idempotent no-op.
    ///
    /// # Errors
    ///
    /// Returns [`ReapiError::DigestMismatch`] if `bytes` does not match `digest`.
    pub fn write_blob(&mut self, digest: &BlobDigest, bytes: &[u8]) -> Result<(), ReapiError> {
        if BlobDigest::of(digest.alg, bytes) != *digest {
            return Err(ReapiError::DigestMismatch);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let key = digest
            .to_action_key()
            .map_err(|_| ReapiError::InvalidDigest)?;
        self.cas_blobs
            .insert((digest.alg, digest.hash_hex.clone()), bytes.to_vec());
        self.batch.stage_entry(
            WalEntry {
                ns: NS_REAPI_CAS.as_bytes().to_vec(),
                key: key.into_bytes(),
                content_id: cas_blob_content_id(bytes),
                metadata: Vec::new(),
                attested_at: self.now,
                kind: EntryKind::Live,
            },
            &[],
        );
        Ok(())
    }

    /// Records an `ActionResult` after verifying transitive CAS completeness
    /// via [`transitive_outputs_checked`] (`Terrane.Cache.Reapi.updateActionResultChecked`).
    ///
    /// # Errors
    ///
    /// Returns [`ReapiError::InvalidDigest`] if `action` is malformed, or
    /// [`ReapiError::NotFound`] if `result` fails parsing or any direct or
    /// transitive CAS output is missing.
    pub fn update_action_result_checked<D, P>(
        &mut self,
        action: &BlobDigest,
        result: &[u8],
        direct: D,
        parse_dir: P,
        max_depth: usize,
    ) -> Result<(), ReapiError>
    where
        D: Fn(&[u8]) -> Option<ActionOutputs>,
        P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
    {
        if !action.is_valid() {
            return Err(ReapiError::InvalidDigest);
        }
        let needed = transitive_outputs_checked(
            &|d| self.read_blob(d),
            &direct,
            &parse_dir,
            max_depth,
            result,
        )
        .ok_or(ReapiError::NotFound)?;

        if !self.find_missing(&needed).is_empty() {
            return Err(ReapiError::NotFound);
        }

        let key = action
            .to_action_key()
            .map_err(|_| ReapiError::InvalidDigest)?;
        self.ac_results.insert(
            (action.alg, action.hash_hex.clone(), action.size_bytes),
            result.to_vec(),
        );
        self.batch.stage_entry(
            WalEntry {
                ns: NS_REAPI_AC.as_bytes().to_vec(),
                key: key.into_bytes(),
                content_id: action_result_content_id(result),
                metadata: Vec::new(),
                attested_at: self.now,
                kind: EntryKind::Live,
            },
            &[],
        );
        Ok(())
    }
}

fn read_level_dirs<R, P>(
    read_blob: &R,
    parse_dir: &P,
    roots: &[BlobDigest],
) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>
where
    R: Fn(&BlobDigest) -> Option<Vec<u8>>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let mut all_files = Vec::new();
    let mut all_subdirs = Vec::new();
    for d in roots {
        let bytes = read_blob(d)?;
        let (files, subdirs) = parse_dir(&bytes)?;
        all_files.extend(files);
        all_subdirs.extend(subdirs);
    }
    Some((all_files, all_subdirs))
}

/// Fail-closed bounded transitive expansion of REAPI output directory trees
/// (`Terrane.Cache.Reapi.expandTreesChecked`).
///
/// - Reads and parses every directory blob at each level via `read_blob` and
///   `parse_dir` (returning `None` immediately on any missing or corrupt
///   directory blob).
/// - At `depth == 0`, succeeds only when `subdirs` is empty (failing closed on
///   unexpanded subdirectories exceeding `max_depth`).
/// - Returns all reachable directory digests and regular file digests.
#[must_use]
pub fn expand_trees_checked<R, P>(
    read_blob: &R,
    parse_dir: &P,
    max_depth: usize,
    roots: &[BlobDigest],
) -> Option<Vec<BlobDigest>>
where
    R: Fn(&BlobDigest) -> Option<Vec<u8>>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let mut collected = Vec::new();
    let mut current_level = roots.to_vec();
    let mut remaining_depth = max_depth;

    loop {
        if current_level.is_empty() {
            return Some(collected);
        }
        let (files, subdirs) = read_level_dirs(read_blob, parse_dir, &current_level)?;
        collected.extend(current_level);
        collected.extend(files);

        if subdirs.is_empty() {
            return Some(collected);
        }
        if remaining_depth == 0 {
            return None;
        }
        remaining_depth -= 1;
        current_level = subdirs;
    }
}

/// Computes the complete fail-closed direct + transitive output blob list for
/// an `ActionResult` payload (`Terrane.Cache.Reapi.transitiveOutputsChecked`).
#[must_use]
pub fn transitive_outputs_checked<R, D, P>(
    read_blob: &R,
    direct: &D,
    parse_dir: &P,
    max_depth: usize,
    result_bytes: &[u8],
) -> Option<Vec<BlobDigest>>
where
    R: Fn(&BlobDigest) -> Option<Vec<u8>>,
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let out = direct(result_bytes)?;
    let tree_blobs = expand_trees_checked(read_blob, parse_dir, max_depth, &out.output_trees)?;
    let mut all = out.direct_blobs;
    all.extend(tree_blobs);
    Some(all)
}

fn pick_best_action_record(records: &[ReapiActionRecord]) -> Option<ReapiActionRecord> {
    let mut iter = records.iter();
    let mut best = iter.next()?;
    for cand in iter {
        if variant_better(&cand.variant, &best.variant) {
            best = cand;
        }
    }
    Some(best.clone())
}

#[allow(clippy::too_many_arguments)]
fn select_complete_from_tiers<R, D, P>(
    required_local: &[Label],
    recalls: &RecallSet,
    read_blob: &R,
    direct: &D,
    parse_dir: &P,
    max_depth: usize,
    all_key_variants: &[Variant],
    valid: &[ReapiActionRecord],
    ordered_tiers: &[SelectionTier],
) -> Option<ReapiActionRecord>
where
    R: Fn(&BlobDigest) -> Option<Vec<u8>>,
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    for tier in ordered_tiers {
        let tier_raw: Vec<&Variant> = all_key_variants
            .iter()
            .filter(|v| v.satisfies_tier(required_local, tier))
            .collect();
        let tier_tombs: Vec<&Variant> = tier_raw
            .iter()
            .copied()
            .filter(|v| v.kind == EntryKind::Tombstone && !is_recalled(recalls, v))
            .collect();

        let tier_all: Vec<&ReapiActionRecord> = valid
            .iter()
            .filter(|b| b.variant.satisfies_tier(required_local, tier))
            .collect();

        let tier_complete: Vec<ReapiActionRecord> = tier_all
            .iter()
            .copied()
            .filter(|b| !is_recalled(recalls, &b.variant))
            .filter(|b| {
                let Some(needed) = transitive_outputs_checked(
                    read_blob,
                    direct,
                    parse_dir,
                    max_depth,
                    &b.result_bytes,
                ) else {
                    return false;
                };
                needed.iter().all(|d| read_blob(d).is_some())
            })
            .cloned()
            .collect();

        if let Some(win) = pick_best_action_record(&tier_complete) {
            if tier_tombs.iter().any(|t| variant_better(t, &win.variant)) {
                return None;
            }
            return Some(win);
        }

        if !tier_tombs.is_empty() {
            return None;
        }

        let any_recalled = tier_all.iter().any(|b| is_recalled(recalls, &b.variant))
            || tier_raw.iter().any(|v| is_recalled(recalls, v));
        let allow_fb = if any_recalled {
            tier.allow_fallback_on_recall
        } else {
            tier.allow_fallback_on_miss
        };
        if !allow_fb {
            return None;
        }
    }
    None
}

/// End-to-end authorized transitive REAPI v2 ActionCache selection
/// (`Terrane.Cache.Reapi.authorizedSelectActionResultTransitive`).
///
/// Enforces token wire well-formedness & limits, `Authz::authorize` on
/// `(env.domain, Some(["catalog", "reapi-ac"]), Verb::Read)`, freshness checks,
/// full `Manifest <-> Snapshot <-> l1` verification, L0 WAL pull/scan & overlay,
/// unfiltered recall barriers, and fail-closed transitive CAS completeness via
/// [`expand_trees_checked`].
///
/// # Errors
///
/// Returns [`CatalogError`] if token encoding, manifest/snapshot hashing, or
/// WAL validation encounters a structural failure.
#[allow(clippy::too_many_arguments)]
pub fn authorized_select_action_result_transitive<S, Dec, R, Dir, P>(
    auth_scheme: &S,
    env: &RouterEnv,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &MultimapState,
    budget: &PullBudget,
    pulled_by_writer: &[(Vec<u8>, Vec<PulledSlot>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: &[Label],
    endorsements: &[Endorsement],
    decode_action: Dec,
    selector: &Selector,
    read_blob: R,
    direct: Dir,
    parse_dir: P,
    max_depth: usize,
    action: &BlobDigest,
    reloaded_after_gap: bool,
) -> Result<Option<Vec<u8>>, CatalogError>
where
    S: TokenSignatureScheme,
    Dec: Fn(&MultimapRecord, &Variant) -> Option<ReapiActionRecord>,
    R: Fn(&BlobDigest) -> Option<Vec<u8>>,
    Dir: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    if !action.is_valid() {
        return Ok(None);
    }
    let tok_bytes = encode_token(token)?;
    if !well_formed(token) || !within_limits(token, tok_bytes.len()) {
        return Ok(None);
    }

    let req = AuthzRequest {
        domain: env.domain.clone(),
        ref_name: Some(catalog_ref_path(NS_REAPI_AC.as_bytes())),
        verb: Verb::Read,
    };
    if !authorize(
        auth_scheme,
        &env.issuers,
        env.now,
        |_, _| 0,
        token,
        &req,
        possession,
    ) {
        return Ok(None);
    }

    if !freshness_policy_allowed(env.min_freshness, selector.freshness)
        || !check_freshness(
            &env.snapshot_keys,
            &env.ts_keys,
            &env.catalog_id,
            &env.domain,
            selector.freshness,
            selector.local_floor_seq,
            env.now,
            snap,
            ts,
        )?
        || !verify_manifest_snapshot_binding(env, manifest, l1, snap)?
    {
        return Ok(None);
    }

    let l0_entries = match collect_validated_wal_entries(
        &env.issuers,
        budget,
        &env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
        &default_token_origin_claims,
    )? {
        WalCollectionOutcome::Ready { entries, .. } => entries,
        WalCollectionOutcome::GapDetected { .. } | WalCollectionOutcome::DuplicateWriter => {
            return Ok(None);
        }
    };

    let overlaid = l1.overlay_attributed(&l0_entries)?;
    let target_key = action.to_action_key()?;

    let mut all_key_variants = Vec::new();
    let mut valid_records = Vec::new();
    for rec in overlaid.lookup(NS_REAPI_AC.as_bytes(), target_key.as_bytes()) {
        let variant = variant_of_record(env, policies, local_labels, endorsements, None, &rec)?;
        if let Some(binding) = decode_action(&rec, &variant)
            && binding.variant == variant
            && binding.is_valid_for(action)
        {
            valid_records.push(binding);
        }
        all_key_variants.push(variant);
    }

    let ordered = sort_tiers_desc(&selector.tiers);
    let winner = select_complete_from_tiers(
        &selector.required_local,
        &snap.recalls,
        &read_blob,
        &direct,
        &parse_dir,
        max_depth,
        &all_key_variants,
        &valid_records,
        &ordered,
    );
    Ok(winner.map(|b| b.result_bytes))
}

/// Builds the unified dependency-ranked REAPI v2 compaction retention policy
/// (`Terrane.Cache.Reapi.reapiRetentionPolicy`).
///
/// - Sweeps `ns = "reapi-ac"` at rank `0` **before** `ns = "reapi-cas"` at
///   rank `1`, so evicting an expired or over-quota `ActionResult` immediately
///   unprotects its CAS blobs within the same compaction pass.
/// - Protects every direct and transitively reachable (`expand_trees_checked`)
///   CAS blob referenced by any surviving live **trusted** `reapi-ac` entry,
///   failing closed on corrupt/depth-overflowing trusted entries while ensuring
///   untrusted `reapi-ac` entries can never pin CAS blobs or freeze GC.
/// - Assigns `eviction_priority = 1` to trusted variants and `0` to untrusted
///   variants, and `size_of = 0` to tombstones.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn reapi_retention_policy<R, D, P, RB, BD, SZ, TR>(
    read_blob: R,
    direct: D,
    parse_dir: P,
    max_depth: usize,
    result_bytes_of: RB,
    blob_digest_of: BD,
    ac_retention: NsRetention,
    cas_retention: NsRetention,
    size_of: SZ,
    is_trusted_variant: TR,
) -> RetentionPolicy
where
    R: Fn(&BlobDigest) -> Option<Vec<u8>> + 'static,
    D: Fn(&[u8]) -> Option<ActionOutputs> + 'static,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)> + 'static,
    RB: Fn(&Variant) -> Option<Vec<u8>> + 'static,
    BD: Fn(&Variant) -> Option<BlobDigest> + 'static,
    SZ: Fn(&Variant) -> u64 + 'static,
    TR: Fn(&Variant) -> bool + Clone + 'static,
{
    let trust_for_prot = is_trusted_variant.clone();
    RetentionPolicy {
        by_ns: Box::new(move |ns| {
            if ns == NS_REAPI_AC.as_bytes() {
                ac_retention
            } else if ns == NS_REAPI_CAS.as_bytes() {
                cas_retention
            } else {
                NsRetention::default()
            }
        }),
        size_of: Box::new(move |v| {
            if v.kind == EntryKind::Tombstone {
                0
            } else {
                size_of(v)
            }
        }),
        protected_by_live: Box::new(move |live, v| {
            if v.ns != NS_REAPI_CAS.as_bytes() || v.kind != EntryKind::Live {
                return false;
            }
            let Some(d) = blob_digest_of(v) else {
                return false;
            };
            live.iter().any(|ac| {
                if ac.ns != NS_REAPI_AC.as_bytes()
                    || ac.kind != EntryKind::Live
                    || !trust_for_prot(ac)
                {
                    return false;
                }
                let Some(res_bytes) = result_bytes_of(ac) else {
                    return true;
                };
                match transitive_outputs_checked(
                    &read_blob, &direct, &parse_dir, max_depth, &res_bytes,
                ) {
                    None => true,
                    Some(deps) => deps
                        .iter()
                        .any(|dep| dep.alg == d.alg && dep.hash_hex == d.hash_hex),
                }
            })
        }),
        ns_rank: Box::new(|ns| {
            if ns == NS_REAPI_AC.as_bytes() {
                0
            } else if ns == NS_REAPI_CAS.as_bytes() {
                1
            } else {
                2
            }
        }),
        eviction_priority: Box::new(move |v| u64::from(is_trusted_variant(v))),
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use terrane_authz::{
        Ed25519TokenScheme, Envelope, Grant, Pattern, RootBlock, issue_token_ed25519,
        sign_proof_ed25519,
    };
    use terrane_format::domain::Domain;

    use super::*;
    use crate::multimap::{EntryValue, RecordKey, plan_compaction_retention};
    use crate::provenance::{FreshnessMode, RecallSet, SelectionTier};
    use crate::wal::GENESIS_HASH;

    // Tiny JSON-free test dir encoding: lines of `F:<hex>:<size>` or `D:<hex>:<size>`.
    fn encode_test_dir(files: &[BlobDigest], subdirs: &[BlobDigest]) -> Vec<u8> {
        let mut out = String::new();
        for f in files {
            out.push_str(&format!("F:{}:{}\n", f.hash_hex, f.size_bytes));
        }
        for d in subdirs {
            out.push_str(&format!("D:{}:{}\n", d.hash_hex, d.size_bytes));
        }
        out.into_bytes()
    }

    fn parse_test_dir(bytes: &[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut files = Vec::new();
        let mut subdirs = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() != 3 {
                return None;
            }
            let size = parts[2].parse::<u64>().ok()?;
            let dig = BlobDigest {
                alg: DigestAlg::Sha256,
                hash_hex: parts[1].to_owned(),
                size_bytes: size,
            };
            match parts[0] {
                "F" => files.push(dig),
                "D" => subdirs.push(dig),
                _ => return None,
            }
        }
        Some((files, subdirs))
    }

    #[test]
    fn action_key_and_transitive_tree_expansion_fail_closed() {
        let mut state = ReapiCatalogState::new(32, 1024 * 1024);
        let leaf_bytes = b"hello world";
        let leaf_dig = BlobDigest::of(DigestAlg::Sha256, leaf_bytes);
        assert!(state.write_blob(&leaf_dig, leaf_bytes).is_ok());

        let sub_dir_bytes = encode_test_dir(std::slice::from_ref(&leaf_dig), &[]);
        let sub_dir_dig = BlobDigest::of(DigestAlg::Sha256, &sub_dir_bytes);
        assert!(state.write_blob(&sub_dir_dig, &sub_dir_bytes).is_ok());

        let root_dir_bytes = encode_test_dir(&[], std::slice::from_ref(&sub_dir_dig));
        let root_dir_dig = BlobDigest::of(DigestAlg::Sha256, &root_dir_bytes);
        assert!(state.write_blob(&root_dir_dig, &root_dir_bytes).is_ok());

        // Action key formatting.
        let Ok(key) = action_key(DigestAlg::Sha256, &leaf_dig.hash_hex, leaf_dig.size_bytes) else {
            panic!("action_key");
        };
        assert_eq!(
            key,
            format!("sha256/{}/{:020}", leaf_dig.hash_hex, leaf_dig.size_bytes)
        );
        assert!(action_key(DigestAlg::Sha256, "not-hex", 1).is_err());

        // Depth 1 succeeds: expands root_dir -> sub_dir -> leaf.
        let expanded = expand_trees_checked(
            &|d| state.read_blob(d),
            &parse_test_dir,
            1,
            std::slice::from_ref(&root_dir_dig),
        );
        let Some(blobs) = expanded else {
            panic!("depth 1 should succeed");
        };
        assert!(blobs.contains(&root_dir_dig));
        assert!(blobs.contains(&sub_dir_dig));
        assert!(blobs.contains(&leaf_dig));

        // Depth 0 fails closed because root_dir has unexpanded sub_dir.
        assert!(
            expand_trees_checked(
                &|d| state.read_blob(d),
                &parse_test_dir,
                0,
                std::slice::from_ref(&root_dir_dig),
            )
            .is_none()
        );

        // Corrupt directory blob fails closed.
        let bad_dir_bytes = b"CORRUPT_PROTO";
        let bad_dir_dig = BlobDigest::of(DigestAlg::Sha256, bad_dir_bytes);
        assert!(state.write_blob(&bad_dir_dig, bad_dir_bytes).is_ok());
        assert!(
            expand_trees_checked(
                &|d| state.read_blob(d),
                &parse_test_dir,
                4,
                std::slice::from_ref(&bad_dir_dig),
            )
            .is_none()
        );
    }

    #[test]
    fn authorized_select_action_result_transitive_and_dependency_ranked_retention() {
        let issuer_seed = [0x01; 32];
        let reader_seed = [0x02; 32];
        let snap_seed = [0x03; 32];

        let issuer_sk = SigningKey::from_bytes(&issuer_seed);
        let reader_sk = SigningKey::from_bytes(&reader_seed);
        let snap_pk = SigningKey::from_bytes(&snap_seed)
            .verifying_key()
            .to_bytes();

        let mut cas = ReapiCatalogState::new(32, 1024 * 1024);
        let out_bytes = b"compiled-artifact";
        let out_dig = BlobDigest::of(DigestAlg::Sha256, out_bytes);
        assert!(cas.write_blob(&out_dig, out_bytes).is_ok());

        let action = BlobDigest::of(DigestAlg::Sha256, b"action-proto");
        let Ok(act_key) = action.to_action_key() else {
            panic!("act_key");
        };
        let result_bytes = b"action-result-v1".to_vec();
        let res_cid = action_result_content_id(&result_bytes);

        let mut l1 = MultimapState::new();
        let rk = RecordKey {
            ns: NS_REAPI_AC.as_bytes().to_vec(),
            key: act_key.as_bytes().to_vec(),
            variant_id: Digest::new([0x11; 32]),
        };
        let val = EntryValue {
            content_id: res_cid,
            unsigned_payload_hash: Digest::new([0x12; 32]),
            writer_token_id: Digest::new([0x13; 32]),
            metadata: Vec::new(),
            origin_claims: vec![(b"subject".to_vec(), b"ci".to_vec())],
            attested_at: 900,
            kind: EntryKind::Live,
        };
        assert!(l1.insert(rk, val).is_ok());

        let catalog_id = [0x88; 16];
        let Ok(tree_root) = l1.tree_root() else {
            panic!("tree_root");
        };
        let Ok(recall_root) = RecallSet::empty().root() else {
            panic!("recall_root");
        };
        let manifest = Manifest {
            catalog_id,
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root,
            pack_dir_root: Digest::ZERO,
            watermarks: Vec::new(),
            recall_root,
            hotcache_hash: Digest::ZERO,
            compactor_epoch: 1,
            created_at: 950,
        };
        let Ok(snap) = Snapshot::sign_for_manifest(&manifest, RecallSet::empty(), &snap_seed)
        else {
            panic!("snap");
        };

        let env = RouterEnv {
            catalog_id,
            domain: Domain::Public,
            issuers: vec![issuer_sk.verifying_key().to_bytes().to_vec()],
            snapshot_keys: vec![snap_pk],
            ts_keys: Vec::new(),
            now: 1000,
            min_freshness: None,
        };

        let root = RootBlock {
            subject: b"reapi-client".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: Pattern::exact(catalog_ref_path(NS_REAPI_AC.as_bytes())),
                verbs: vec![Verb::Read],
            }],
            expiry: 2000,
            holder: reader_sk.verifying_key().to_bytes().to_vec(),
        };
        let Ok(token) = issue_token_ed25519(&issuer_sk, root) else {
            panic!("token");
        };
        let envelope = Envelope {
            method: b"GET".to_vec(),
            target: b"/v1/public/catalog/reapi-ac".to_vec(),
            body_hash: vec![0u8; 32],
            timestamp: 1000,
            nonce: vec![0x77; 16],
        };
        let auth_req = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(catalog_ref_path(NS_REAPI_AC.as_bytes())),
            verb: Verb::Read,
        };
        let Ok(proof) = sign_proof_ed25519(&token, &reader_sk, &auth_req, &envelope) else {
            panic!("proof");
        };
        let auth_scheme = Ed25519TokenScheme::new(&envelope);

        let Ok(ci_label) = Label::origin(b"subject", b"ci") else {
            panic!("ci_label");
        };
        let selector = Selector {
            tiers: vec![SelectionTier::new("ci", vec![ci_label], 10)],
            required_local: Vec::new(),
            freshness: FreshnessMode::Monotonic,
            local_floor_seq: 1,
        };

        let act_clone = action.clone();
        let res_clone = result_bytes.clone();
        let out_clone = out_dig.clone();
        let Ok(selected) = authorized_select_action_result_transitive(
            &auth_scheme,
            &env,
            &token,
            &proof.signature,
            &manifest,
            &l1,
            &PullBudget::standard(),
            &[],
            &snap,
            None,
            &[],
            &[],
            &[],
            move |_rec, var| {
                Some(ReapiActionRecord {
                    action: act_clone.clone(),
                    result_bytes: res_clone.clone(),
                    variant: var.clone(),
                })
            },
            &selector,
            |d| cas.read_blob(d),
            move |_| {
                Some(ActionOutputs {
                    direct_blobs: vec![out_clone.clone()],
                    output_trees: Vec::new(),
                })
            },
            parse_test_dir,
            4,
            &action,
            false,
        ) else {
            panic!("authorized_select_action_result_transitive");
        };
        assert_eq!(selected, Some(result_bytes.clone()));

        // Dependency-ranked retention: reapi-ac (rank 0) expires at now=1000 (ttl=500, attested=100)
        // which immediately unprotects its CAS blob (rank 1, also expired at attested=100) in ONE pass!
        let v_ac = Variant {
            ns: NS_REAPI_AC.as_bytes().to_vec(),
            key: act_key.into_bytes(),
            variant_id: Digest::new([0x01; 32]),
            content_id: res_cid,
            unsigned_payload_hash: Digest::new([0x02; 32]),
            writer_token_id: Digest::new([0x03; 32]),
            raw_signature: Vec::new(),
            labels: Vec::new(),
            attested_at: 100,
            metadata: Vec::new(),
            kind: EntryKind::Live,
        };
        let v_cas = Variant {
            ns: NS_REAPI_CAS.as_bytes().to_vec(),
            key: out_dig.to_action_key().unwrap_or_default().into_bytes(),
            variant_id: Digest::new([0x04; 32]),
            content_id: cas_blob_content_id(out_bytes),
            unsigned_payload_hash: Digest::new([0x05; 32]),
            writer_token_id: Digest::new([0x06; 32]),
            raw_signature: Vec::new(),
            labels: Vec::new(),
            attested_at: 100,
            metadata: Vec::new(),
            kind: EntryKind::Live,
        };

        let out_for_ret = out_dig.clone();
        let out_for_bd = out_dig;
        let cas_for_ret = cas;
        let res_for_ret = result_bytes;
        let pol = reapi_retention_policy(
            move |d| cas_for_ret.read_blob(d),
            move |_| {
                Some(ActionOutputs {
                    direct_blobs: vec![out_for_ret.clone()],
                    output_trees: Vec::new(),
                })
            },
            parse_test_dir,
            4,
            move |_| Some(res_for_ret.clone()),
            move |_| Some(out_for_bd.clone()),
            NsRetention {
                ttl_secs: Some(500),
                quota_bytes: None,
            },
            NsRetention {
                ttl_secs: Some(500),
                quota_bytes: None,
            },
            |_| 100,
            |_| true,
        );

        assert_eq!((pol.ns_rank)(NS_REAPI_AC.as_bytes()), 0);
        assert_eq!((pol.ns_rank)(NS_REAPI_CAS.as_bytes()), 1);

        let plan = plan_compaction_retention(
            &pol,
            &RecallSet::empty(),
            &[],
            1000,
            &[v_ac.clone(), v_cas.clone()],
        );
        // Both AC and its now-unprotected CAS blob are evicted in one pass!
        assert!(plan.surviving_variants.is_empty());
        assert_eq!(plan.evicted_variants.len(), 2);
    }
}
