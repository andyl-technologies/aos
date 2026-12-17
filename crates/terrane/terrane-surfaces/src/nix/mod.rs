//! Unified Nix multi-realization catalog, authorized closure canonicalization,
//! virtual `/nix/store` projection, and HTTP binary-cache serving
//! (`Terrane.Nix.Catalog`, `Terrane.Nix.Serve`).
//!
//! # Module map
//!
//! - [`catalog`]: Nix multimap namespace (`ns = "nix"`), `TRNPACK` `ContentRef`
//!   codecs (`NixBindingPayload`, `NixBindingWalMeta`), content-pinned closure
//!   canonicalization (`canonicalize_closure`, `authorized_canonicalize_closure`,
//!   `hotcache_authorized_canonicalize_closure`), and read-only `/nix/store`
//!   projection (`build_cache_tree`).
//! - [`serve`]: HTTP routing, compression decoding, bounded two-part upload
//!   staging, WAL micro-batch emission (`commit_put`, `commit_delete`,
//!   `commit_add_signatures`), and recall-filtered serving (`ServeState`).

pub mod catalog;
pub mod serve;

pub use terrane_nar::store_path::StorePath;

pub use catalog::{
    CanonicalClosure, ClosureError, Config, DEFAULT_MAX_STAGED_INFOS, DEFAULT_MAX_STAGED_NARS,
    DEFAULT_MAX_STAGED_PER_KEY, Entry, INFO_DIR_NAME, MAX_NIX_AUX_ID_LEN, NAR_CONTENT_DOMAIN,
    NIX_BINDING_META_DOMAIN, NIX_LOG_DOMAIN, NIX_LOG_KEY_PREFIX, NIX_NAMESPACE,
    NIX_REALISATION_DOMAIN, NIX_REALISATION_KEY_PREFIX, NixAuxMeta, NixBinding, NixBindingPayload,
    NixBindingWalMeta, NixError, STORE_DIR_NAME, admit, archive, authorized_canonicalize_closure,
    binding_valid, build_cache_tree, cache_info, canonicalize_closure,
    canonicalize_closure_with_variants, closure_lookup, decode_nix_wal_meta_details,
    encode_nix_wal_meta_with_details, entry, get_nar, get_narinfo, holds,
    hotcache_authorized_canonicalize_closure, info_entries, log_key, metadata_digest_of, missing,
    nar_content_id, nix_aux_content_id, nix_binding_metadata_digest, nix_binding_metadata_value,
    pick_best_nix_binding, realisation_key, record, select_binding, select_binding_from_tiers,
    select_binding_with_variants, store_entries, stored, valid_log_name, valid_realisation_id,
    written,
};
pub use serve::{
    CatalogEntry, Compression, DEFAULT_MAX_DECOMPRESSED_BYTES, Decompressor, Method,
    PlainDecompressor, ProductionDecompressor, Request, Response, STAGING_LIMIT, ServeState,
    StagedInfo, StagedNar, TableDecompressor, Target, ZstdDecompressor, binding_payload_digest,
    can_stage_info, can_stage_nar, commit_add_signatures, commit_delete, commit_put,
    compress_zstd_stream, decompress_nar_stream, decompress_zstd_stream, effective_put_at, fetch,
    find_live, handle, holds_live, is_entry_recalled, live_entries, live_record, mk_nix_wal_meta,
    names, new_signatures, parse_target, project_tree, prune, referenced_live, request,
    resolve_pinned_refs, route, serve_nar, serve_narinfo, stage_info, stage_nar, tick,
};
