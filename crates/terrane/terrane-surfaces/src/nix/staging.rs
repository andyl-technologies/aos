//! Nix binary-cache two-part upload staging state machine and HTTP request
//! handler (`Terrane.Nix.Serve`).
//!
//! Coordinates out-of-order `.nar` / `.narinfo` arrivals in [`NixState`],
//! enforces staging time and byte limits without silently accepting oversized
//! entries, unions signatures on repeated narinfo uploads, and keeps
//! [`NarHashIndex`] synchronized with the canonical cache tree.

use std::collections::BTreeSet;

use terrane_cache_core::layout::CacheContents;
use terrane_core::ident::sha256_hash;
use terrane_core::tree::Node;
use terrane_nar::base32;
use terrane_nar::nar;
use terrane_nar::narinfo::{self, KEY_SIG, Narinfo};

use super::{
    Compression, Config, Decompressor, MAX_STAGED_BYTES, MAX_STAGED_ENTRIES, Method, NarHashIndex,
    NixError, Op, Request, Response, STAGING_LIMIT, Target, apply, cache_info, get_narinfo, holds,
    record, route,
};

/// Gateway state for one Nix binary cache, combining the canonical tree,
/// secondary `nar_hash -> store_path` index, and two-part upload staging
/// (`Terrane.Nix.Cache.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixState {
    /// Current canonical cache tree.
    pub tree: Node,
    /// Staged uncompressed archives, newest first: `(nar_hash, nar_bytes, staged_at)`.
    pub nars: Vec<(Vec<u8>, Vec<u8>, u64)>,
    /// Staged narinfo texts waiting for their archive, oldest first: `(text, staged_at)`.
    pub infos: Vec<(Vec<u8>, u64)>,
    /// Gateway logical clock in seconds as of the last [`tick`].
    pub now: u64,
    /// Secondary index `nar_hash -> (hash_part -> store_base)` kept in sync with `tree`.
    pub nar_index: NarHashIndex,
}

impl NixState {
    /// Constructs a new gateway state from `tree` and builds its [`NarHashIndex`].
    #[must_use]
    pub fn new<C: CacheContents + ?Sized>(
        cfg: &Config,
        contents: &C,
        tree: Node,
        now: u64,
    ) -> Self {
        let nar_index = NarHashIndex::build(cfg, contents, &tree);
        Self {
            tree,
            nars: Vec::new(),
            infos: Vec::new(),
            now,
            nar_index,
        }
    }

    /// Rebuilds the secondary index from the current `tree`.
    pub fn rebuild_index<C: CacheContents + ?Sized>(&mut self, cfg: &Config, contents: &C) {
        self.nar_index = NarHashIndex::build(cfg, contents, &self.tree);
    }

    /// Returns total staged payload bytes across incomplete NAR and narinfo uploads.
    #[must_use]
    pub fn staged_bytes(&self) -> usize {
        let nar_bytes: usize = self.nars.iter().map(|(_, b, _)| b.len()).sum();
        let info_bytes: usize = self.infos.iter().map(|(b, _)| b.len()).sum();
        nar_bytes.saturating_add(info_bytes)
    }

    /// Enforces [`MAX_STAGED_ENTRIES`] and `max_staged_bytes` by evicting the
    /// oldest staged archives (tail of `nars`) and narinfos (head of `infos`).
    fn enforce_staging_limits_with(&mut self, max_staged_bytes: usize) {
        while self.nars.len() > MAX_STAGED_ENTRIES {
            self.nars.pop();
        }
        while self.infos.len() > MAX_STAGED_ENTRIES {
            self.infos.remove(0);
        }
        while self.staged_bytes() > max_staged_bytes {
            if self.nars.pop().is_none() {
                if self.infos.is_empty() {
                    break;
                }
                self.infos.remove(0);
            }
        }
    }
}

/// Advances the gateway clock to `now` and drops any staged archives or
/// narinfos that have waited at least [`STAGING_LIMIT`] seconds
/// (`Terrane.Nix.Cache.tick`).
#[must_use]
pub fn tick(now: u64, mut state: NixState) -> NixState {
    let now_u128 = u128::from(now);
    let limit_u128 = u128::from(STAGING_LIMIT);
    state.now = now;
    state
        .nars
        .retain(|(_, _, at)| now_u128 < u128::from(*at) + limit_u128);
    state
        .infos
        .retain(|(_, at)| now_u128 < u128::from(*at) + limit_u128);
    state
}

/// Drops any staged archive whose `nar_hash` is already served by `state.tree`
/// (`Terrane.Nix.Cache.prune`) without serializing full NAR payloads.
#[must_use]
pub fn prune<C: CacheContents + ?Sized>(
    _cfg: &Config,
    _contents: &C,
    mut state: NixState,
) -> NixState {
    let index = &state.nar_index;
    let tree = &state.tree;
    state
        .nars
        .retain(|(nar_hash, _, _)| !index.contains_served(tree, nar_hash));
    state
}

/// Computes the new `Sig` values an uploaded narinfo adds to an existing path
/// (`Terrane.Nix.Cache.newSignatures`).
///
/// Compares [`narinfo::fingerprint`] (store path, `NarHash`, `NarSize`, and
/// sorted `References`) independent of transport fields (`URL`, `Compression`,
/// `FileHash`, `FileSize`, `Deriver`), returning uploaded signatures absent
/// from the stored narinfo in order, deduplicated.
#[must_use]
pub fn new_signatures<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    tree: &Node,
    hash: &[u8],
    uploaded: &Narinfo,
) -> Vec<Vec<u8>> {
    let Some((held, _)) = record(cfg, contents, tree, hash) else {
        return Vec::new();
    };
    if narinfo::fingerprint(&cfg.store_dir, &uploaded.lines)
        != narinfo::fingerprint(&cfg.store_dir, &held.lines)
    {
        return Vec::new();
    }

    let had: BTreeSet<Vec<u8>> = narinfo::values(KEY_SIG, &held.lines).into_iter().collect();
    let mut seen = BTreeSet::new();
    let mut added = Vec::new();
    for sig in narinfo::values(KEY_SIG, &uploaded.lines) {
        if !had.contains(&sig) && seen.insert(sig.clone()) {
            added.push(sig);
        }
    }
    added
}

/// Fetches a target's bytes for `GET` / `HEAD` using `nar_index`
/// (`Terrane.Nix.Cache.fetch`).
#[must_use]
pub fn fetch<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    state: &NixState,
    target: &Target,
) -> Option<Vec<u8>> {
    match target {
        Target::CacheInfo => Some(cache_info(cfg)),
        Target::Narinfo(hash) => get_narinfo(contents, &state.tree, hash),
        Target::Nar {
            nar_hash,
            compression: Compression::None,
        } => state.nar_index.get_nar(contents, &state.tree, nar_hash),
        Target::Nar {
            compression: Compression::Zstd | Compression::Xz,
            ..
        } => None,
    }
}

fn names_nar_hash(cfg: &Config, nar_hash: &[u8], text: &[u8]) -> bool {
    narinfo::read(&cfg.store_dir, text)
        .map(|(_, facts)| facts.nar_hash.as_slice() == nar_hash)
        .unwrap_or(false)
}

fn apply_all_indexed<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    ops: &[Op],
    tree: &Node,
    index: &NarHashIndex,
) -> Result<(Node, NarHashIndex), NixError> {
    let mut current_tree = tree.clone();
    let mut current_index = index.clone();

    for op in ops {
        match op {
            Op::Put { narinfo: text, .. } => {
                let before_present = narinfo::read(&cfg.store_dir, text)
                    .ok()
                    .is_some_and(|(_, f)| holds(&current_tree, &f.path.hash));
                let next_tree = apply(cfg, contents, op, &current_tree)?;
                if !before_present && let Ok((_, facts)) = narinfo::read(&cfg.store_dir, text) {
                    current_index.insert(
                        facts.nar_hash,
                        facts.path.hash.clone(),
                        facts.path.base(),
                    );
                }
                current_tree = next_tree;
            }
            Op::Delete { hash } => {
                let old_facts = record(cfg, contents, &current_tree, hash).map(|(_, f)| f);
                let next_tree = apply(cfg, contents, op, &current_tree)?;
                if let Some(facts) = old_facts {
                    current_index.remove(&facts.nar_hash, hash);
                }
                current_tree = next_tree;
            }
            Op::AddSignature { .. } => {
                current_tree = apply(cfg, contents, op, &current_tree)?;
            }
        }
    }

    Ok((current_tree, current_index))
}

fn commit_ops<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    ops: &[Op],
    mut next: NixState,
    old: NixState,
) -> (Response, NixState) {
    match apply_all_indexed(cfg, contents, ops, &old.tree, &old.nar_index) {
        Ok((new_tree, new_index)) => {
            next.tree = new_tree;
            next.nar_index = new_index;
            (Response::Done, prune(cfg, contents, next))
        }
        Err(refusal) => (Response::Refused(refusal), old),
    }
}

/// Handles one routed Nix binary-cache [`Request`]
/// (`Terrane.Nix.Cache.handle`).
pub fn handle<C: CacheContents + ?Sized, D: Decompressor + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    decompressor: &D,
    req: &Request,
    state: NixState,
) -> (Response, NixState) {
    handle_with_staging_limit(cfg, contents, decompressor, req, state, MAX_STAGED_BYTES)
}

fn handle_with_staging_limit<C: CacheContents + ?Sized, D: Decompressor + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    decompressor: &D,
    req: &Request,
    state: NixState,
    max_staged_bytes: usize,
) -> (Response, NixState) {
    match req {
        Request::Get(target) => match fetch(cfg, contents, &state, target) {
            Some(body) => (Response::Ok(body), state),
            None => (Response::Absent, state),
        },
        Request::Head(target) => {
            let present = match target {
                Target::CacheInfo => true,
                Target::Narinfo(hash) => get_narinfo(contents, &state.tree, hash).is_some(),
                Target::Nar {
                    nar_hash,
                    compression: Compression::None,
                } => state.nar_index.contains_served(&state.tree, nar_hash),
                Target::Nar {
                    compression: Compression::Zstd | Compression::Xz,
                    ..
                } => false,
            };
            let resp = if present {
                Response::Present
            } else {
                Response::Absent
            };
            (resp, state)
        }
        Request::Delete { hash } => {
            let next = state.clone();
            commit_ops(
                cfg,
                contents,
                &[Op::Delete { hash: hash.clone() }],
                next,
                state,
            )
        }
        Request::PutNar {
            file_hash,
            compression,
            body,
        } => {
            // For compressed uploads, reject mismatched wire hashes before spending
            // decompression CPU. For uncompressed `.nar` uploads, preserve the
            // formal spec order (`NotCanonical` before `HashMismatch`) required by
            // `not-canonical` conformance vectors; `nar::parse` is iterative O(N).
            if *compression != Compression::None && base32::encode(&sha256_hash(body)) != *file_hash
            {
                return (Response::Refused(NixError::HashMismatch), state);
            }
            let Some(nar_bytes) = decompressor.decompress(*compression, body) else {
                return (Response::Refused(NixError::BadCompression), state);
            };
            if nar::parse(&nar_bytes).is_none() {
                return (Response::Refused(NixError::NotCanonical), state);
            }
            if *compression == Compression::None && base32::encode(&sha256_hash(body)) != *file_hash
            {
                return (Response::Refused(NixError::HashMismatch), state);
            }
            let nar_hash = base32::encode(&sha256_hash(&nar_bytes));
            let waiting: Vec<Vec<u8>> = state
                .infos
                .iter()
                .filter(|(text, _)| names_nar_hash(cfg, &nar_hash, text))
                .map(|(text, _)| text.clone())
                .collect();

            if waiting.is_empty() {
                if state.nar_index.contains_served(&state.tree, &nar_hash) {
                    (Response::Done, state)
                } else if nar_bytes.len() > max_staged_bytes {
                    // Reject a single archive that can never fit in the staging buffer
                    // instead of returning `Done` and immediately evicting it.
                    (Response::Refused(NixError::SizeMismatch), state)
                } else {
                    let mut next = state;
                    next.nars.insert(0, (nar_hash, nar_bytes, next.now));
                    next.enforce_staging_limits_with(max_staged_bytes);
                    (Response::Done, next)
                }
            } else {
                let ops: Vec<Op> = waiting
                    .into_iter()
                    .map(|narinfo| Op::Put {
                        narinfo,
                        nar: nar_bytes.clone(),
                    })
                    .collect();
                let mut next = state.clone();
                next.infos
                    .retain(|(text, _)| !names_nar_hash(cfg, &nar_hash, text));
                commit_ops(cfg, contents, &ops, next, state)
            }
        }
        Request::PutNarinfo { hash, body: text } => match narinfo::read(&cfg.store_dir, text) {
            Err(problem) => (Response::Refused(NixError::Narinfo(problem)), state),
            Ok((uploaded, facts)) => {
                if facts.path.hash != *hash {
                    return (Response::Refused(NixError::WrongName), state);
                }
                let sigs = new_signatures(cfg, contents, &state.tree, hash, &uploaded);
                if !sigs.is_empty() {
                    let ops: Vec<Op> = sigs
                        .into_iter()
                        .map(|signature| Op::AddSignature {
                            hash: hash.clone(),
                            signature,
                        })
                        .collect();
                    let next = state.clone();
                    return commit_ops(cfg, contents, &ops, next, state);
                }

                let found_nar = state
                    .nars
                    .iter()
                    .find(|(h, _, _)| *h == facts.nar_hash)
                    .map(|(_, nar_bytes, _)| nar_bytes.clone())
                    .or_else(|| {
                        state
                            .nar_index
                            .get_nar(contents, &state.tree, &facts.nar_hash)
                    });

                match found_nar {
                    Some(nar_bytes) => {
                        let mut next = state.clone();
                        next.nars.retain(|(h, _, _)| *h != facts.nar_hash);
                        commit_ops(
                            cfg,
                            contents,
                            &[Op::Put {
                                narinfo: text.clone(),
                                nar: nar_bytes,
                            }],
                            next,
                            state,
                        )
                    }
                    None => {
                        if text.len() > max_staged_bytes {
                            return (Response::Refused(NixError::SizeMismatch), state);
                        }
                        let mut next = state;
                        next.infos.push((text.clone(), next.now));
                        next.enforce_staging_limits_with(max_staged_bytes);
                        (Response::Done, next)
                    }
                }
            }
        },
    }
}

/// Answers one raw HTTP request (`Terrane.Nix.Cache.request`).
pub fn request<C: CacheContents + ?Sized, D: Decompressor + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    decompressor: &D,
    method: Method,
    path: &[u8],
    body: &[u8],
    state: NixState,
) -> (Response, NixState) {
    match route(method, path, body) {
        Some(found) => handle(cfg, contents, decompressor, &found, state),
        None => {
            let resp = match method {
                Method::Get | Method::Head => Response::Absent,
                Method::Put | Method::Delete => Response::Unsupported,
            };
            (resp, state)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use terrane_cache_core::layout::InMemoryContents;
    use terrane_nar::nar::Lit;

    use super::*;
    use crate::nix::{ProductionDecompressor, ZstdDecompressor};

    #[test]
    fn real_zstd_compressed_nar_upload_and_secondary_index() {
        let cfg = Config::default();
        let mut contents = InMemoryContents::new();
        let decompressor = ZstdDecompressor::default();
        let state = NixState::new(&cfg, &contents, Node::empty_dir(), 100);

        let lit = Lit::Dir(vec![(
            b"bin".to_vec(),
            Lit::Dir(vec![(
                b"hello".to_vec(),
                Lit::File {
                    executable: true,
                    contents: b"#!/bin/sh\necho hi\n".to_vec(),
                },
            )]),
        )]);
        let raw_nar = nar::encode(&lit);
        let nar_hash = base32::encode(&sha256_hash(&raw_nar));
        let nar_hash_str = String::from_utf8(nar_hash.clone()).unwrap_or_default();

        let Ok(compressed) = zstd::stream::encode_all(raw_nar.as_slice(), 3) else {
            panic!("zstd encode must succeed");
        };
        let wire_hash = base32::encode(&sha256_hash(&compressed));
        let wire_hash_str = String::from_utf8(wire_hash).unwrap_or_default();

        // 1. Upload zstd-compressed NAR.
        let nar_url = format!("/nar/{wire_hash_str}.nar.zst");
        let (resp, state) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Put,
            nar_url.as_bytes(),
            &compressed,
            state,
        );
        assert_eq!(resp, Response::Done);
        assert_eq!(state.nars.len(), 1);
        assert_eq!(state.nars[0].0, nar_hash);

        // 2. Upload matching narinfo with one signature.
        let store_hash = "7rjj86a15146cq1d3qy068lml7n7ykzm";
        let narinfo_text = format!(
            "StorePath: /nix/store/{store_hash}-hello-1.0\n\
             URL: nar/{wire_hash_str}.nar.zst\n\
             Compression: zstd\n\
             FileHash: sha256:{wire_hash_str}\n\
             FileSize: {}\n\
             NarHash: sha256:{nar_hash_str}\n\
             NarSize: {}\n\
             References:\n\
             Sig: key1:YWJj\n",
            compressed.len(),
            raw_nar.len(),
        );
        let info_url = format!("/{store_hash}.narinfo");
        let (resp, state) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Put,
            info_url.as_bytes(),
            narinfo_text.as_bytes(),
            state,
        );
        assert_eq!(resp, Response::Done);
        assert!(state.nars.is_empty());

        // 3. Secondary index resolves uncompressed NAR directly.
        let get_url = format!("/nar/{nar_hash_str}.nar");
        let (resp, state) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Get,
            get_url.as_bytes(),
            b"",
            state,
        );
        assert_eq!(resp, Response::Ok(raw_nar));
        assert!(state.nar_index.contains_served(&state.tree, &nar_hash));

        // 4. Re-upload narinfo with only a second signature (without repeating key1) -> unions Sig!
        let partial_sig_narinfo = format!(
            "StorePath: /nix/store/{store_hash}-hello-1.0\n\
             URL: nar/anything.nar\n\
             Compression: none\n\
             NarHash: sha256:{nar_hash_str}\n\
             NarSize: {}\n\
             Sig: key2:ZGVm\n",
            state
                .nar_index
                .get_nar(&contents, &state.tree, &nar_hash)
                .map_or(0, |b| b.len()),
        );
        let (resp, state) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Put,
            info_url.as_bytes(),
            partial_sig_narinfo.as_bytes(),
            state,
        );
        assert_eq!(resp, Response::Done);

        let (resp, _) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Get,
            info_url.as_bytes(),
            b"",
            state,
        );
        let Response::Ok(served) = resp else {
            panic!("expected served narinfo");
        };
        let Some(parsed) = narinfo::parse(&served) else {
            panic!("served narinfo must parse");
        };
        assert_eq!(
            narinfo::values(KEY_SIG, &parsed.lines),
            vec![b"key1:YWJj".to_vec(), b"key2:ZGVm".to_vec()]
        );
    }

    #[test]
    fn real_xz_compressed_nar_upload_and_size_cap() {
        let cfg = Config::default();
        let mut contents = InMemoryContents::new();
        let decompressor = ProductionDecompressor::default();
        let state = NixState::new(&cfg, &contents, Node::empty_dir(), 200);

        let lit = Lit::Dir(vec![(
            b"share".to_vec(),
            Lit::Dir(vec![(
                b"readme.txt".to_vec(),
                Lit::File {
                    executable: false,
                    contents: b"hello from xz nar!\n".to_vec(),
                },
            )]),
        )]);
        let raw_nar = nar::encode(&lit);
        let nar_hash = base32::encode(&sha256_hash(&raw_nar));
        let nar_hash_str = String::from_utf8(nar_hash.clone()).unwrap_or_default();

        let mut xz_bytes = Vec::new();
        let mut raw_cursor = Cursor::new(raw_nar.as_slice());
        assert!(lzma_rs::xz_compress(&mut raw_cursor, &mut xz_bytes).is_ok());
        let wire_hash = base32::encode(&sha256_hash(&xz_bytes));
        let wire_hash_str = String::from_utf8(wire_hash).unwrap_or_default();

        // Tight cap refuses the XZ stream cleanly before allocating past the cap.
        let tiny_cap = ProductionDecompressor::with_max_bytes(16);
        assert_eq!(tiny_cap.decompress(Compression::Xz, &xz_bytes), None);

        // 1. Upload .nar.xz archive.
        let nar_url = format!("/nar/{wire_hash_str}.nar.xz");
        let (resp, state) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Put,
            nar_url.as_bytes(),
            &xz_bytes,
            state,
        );
        assert_eq!(resp, Response::Done);
        assert_eq!(state.nars.len(), 1);
        assert_eq!(state.nars[0].0, nar_hash);

        // 2. Upload matching narinfo.
        let store_hash = "7rjj86a15146cq1d3qy068lml7n7ykzm";
        let narinfo_text = format!(
            "StorePath: /nix/store/{store_hash}-xzpkg-1.0\n\
             URL: nar/{wire_hash_str}.nar.xz\n\
             Compression: xz\n\
             FileHash: sha256:{wire_hash_str}\n\
             FileSize: {}\n\
             NarHash: sha256:{nar_hash_str}\n\
             NarSize: {}\n\
             References:\n",
            xz_bytes.len(),
            raw_nar.len(),
        );
        let info_url = format!("/{store_hash}.narinfo");
        let (resp, state) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Put,
            info_url.as_bytes(),
            narinfo_text.as_bytes(),
            state,
        );
        assert_eq!(resp, Response::Done);
        assert!(state.nars.is_empty());

        // 3. HEAD and GET resolve via secondary index without full serialization on HEAD.
        let get_url = format!("/nar/{nar_hash_str}.nar");
        let (head_resp, state) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Head,
            get_url.as_bytes(),
            b"",
            state,
        );
        assert_eq!(head_resp, Response::Present);
        assert_eq!(
            state
                .nar_index
                .nar_size(&cfg, &contents, &state.tree, &nar_hash),
            Some(raw_nar.len() as u64)
        );

        let (get_resp, _) = request(
            &cfg,
            &mut contents,
            &decompressor,
            Method::Get,
            get_url.as_bytes(),
            b"",
            state,
        );
        assert_eq!(get_resp, Response::Ok(raw_nar));
    }

    #[test]
    fn oversized_single_staged_nar_is_refused_without_evicting_existing_stage() {
        let cfg = Config::default();
        let mut contents = InMemoryContents::new();
        let decompressor = ProductionDecompressor::default();
        let state = NixState::new(&cfg, &contents, Node::empty_dir(), 300);

        let small_nar = nar::encode(&Lit::File {
            executable: false,
            contents: b"tiny".to_vec(),
        });
        let small_hash = base32::encode(&sha256_hash(&small_nar));

        let large_nar = nar::encode(&Lit::File {
            executable: false,
            contents: vec![b'x'; 512],
        });
        let large_hash = base32::encode(&sha256_hash(&large_nar));

        // Choose a staging limit strictly between `small_nar.len()` and `large_nar.len()`,
        // mirroring a NAR between `MAX_STAGED_BYTES` and `DEFAULT_MAX_DECOMPRESSED_BYTES`.
        let staging_limit = small_nar.len() + 64;
        assert!(large_nar.len() > staging_limit);

        let put_small = Request::PutNar {
            file_hash: small_hash.clone(),
            compression: Compression::None,
            body: small_nar.clone(),
        };
        let (resp, state) = handle_with_staging_limit(
            &cfg,
            &mut contents,
            &decompressor,
            &put_small,
            state,
            staging_limit,
        );
        assert_eq!(resp, Response::Done);
        assert_eq!(state.nars.len(), 1);
        assert_eq!(state.nars[0].0, small_hash);

        // Uploading an archive larger than `staging_limit` with no waiting narinfo must
        // be refused rather than returning `Done` and silently evicting itself (and others).
        let put_large = Request::PutNar {
            file_hash: large_hash.clone(),
            compression: Compression::None,
            body: large_nar.clone(),
        };
        let (resp, state) = handle_with_staging_limit(
            &cfg,
            &mut contents,
            &decompressor,
            &put_large,
            state,
            staging_limit,
        );
        assert_eq!(resp, Response::Refused(NixError::SizeMismatch));
        assert_eq!(resp.status(), 400);
        assert_eq!(state.nars.len(), 1);
        assert_eq!(state.nars[0].0, small_hash);

        // When the matching narinfo is staged first, the large NAR commits directly
        // without entering staging and succeeds.
        let store_hash = "7rjj86a15146cq1d3qy068lml7n7ykzm";
        let large_hash_str = String::from_utf8(large_hash).unwrap_or_default();
        let narinfo_text = format!(
            "StorePath: /nix/store/{store_hash}-large-1.0\n\
             URL: nar/{large_hash_str}.nar\n\
             Compression: none\n\
             NarHash: sha256:{large_hash_str}\n\
             NarSize: {}\n\
             References:\n",
            large_nar.len(),
        );
        let put_info = Request::PutNarinfo {
            hash: store_hash.as_bytes().to_vec(),
            body: narinfo_text.into_bytes(),
        };
        let (resp, state) = handle_with_staging_limit(
            &cfg,
            &mut contents,
            &decompressor,
            &put_info,
            state,
            staging_limit + 512,
        );
        assert_eq!(resp, Response::Done);

        let (resp, state) = handle_with_staging_limit(
            &cfg,
            &mut contents,
            &decompressor,
            &put_large,
            state,
            staging_limit,
        );
        assert_eq!(resp, Response::Done);
        assert!(holds(&state.tree, store_hash.as_bytes()));
    }
}
