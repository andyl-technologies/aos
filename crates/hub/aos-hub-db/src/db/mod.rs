//! Hub storage: the registry system of record plus the rebuildable index.
//!
//! Three kinds of tables live in one sqlite database, with sharply
//! different contracts:
//!
//! - **System of record** — `registries`, `channel_floors`, the
//!   phase-2a tenancy tables `orgs`, `projects`, `users`,
//!   `user_mailboxes`, `user_identities`, `service_accounts`, `memberships`, and
//!   `invitations`, the phase-2b authentication tables `tokens`,
//!   `sessions`, `device_codes`, and `magic_links`, and the phase-2c
//!   `bindings` and topology-placement tables that bind a surface to
//!   one or more physical locations: facts that exist nowhere on the surface
//!   (slug, source URL, trust anchors, the anti-rollback floor each
//!   channel has reached, the org → project → registry hierarchy and who
//!   may act on it, where each managed registry's bytes live, plus the
//!   credentials principals authenticate with), and the phase-3a
//!   configuration-history tables `audit_log`, `change_requests`, and
//!   `change_request_revisions` (the append-only record of every SQL-backed
//!   mutation, who performed it, and the before/after object snapshots), and
//!   the phase-3d per-org SSO tables `org_idp_configs`, `org_domains`, and
//!   `oidc_flows` (each org's OIDC identity provider with its sealed client
//!   secret, the DNS-TXT-captured domains that route email-first logins to
//!   it, and the short-lived in-flight authorization-code requests), and the
//!   immutable signing-key identity, generation, and typed-usage tables:
//!   facts that exist nowhere on the surface (slug, source URL, trust
//!   anchors, the anti-rollback floor each channel has reached, the
//!   org → project → registry hierarchy and who may act on it, where each
//!   managed registry's bytes live, the credentials principals authenticate
//!   with, and the audit trail of how the configuration reached its current
//!   state). Losing these loses real state; floors in particular survive
//!   every re-index, and
//!   ownership/grants/storage/credentials/history are never rebuildable
//!   from the surface.
//! - **Rebuildable index** — `registry_index`, `packages`,
//!   `package_versions`, `version_platforms`, `channels`,
//!   `channel_partitions`, `releases`, and `key_rosters`
//!   (a registry's flattened advertised cache stack): derived from the
//!   verified surface by the indexer and safely droppable; a re-index
//!   reconstructs it.
//!
//! Managed **binary caches** are a
//! first-class sibling of registries — hub-hosted Nix binary caches. Their
//! system-of-record tables separate registry retention subscriptions and
//! population targets from cache-global GC policy. Logical `cache_objects`,
//! placement-scoped presence, immutable mark/plan generations, and deletion
//! operations preserve the evidence required for safe multi-placement GC.
//!
//! Registry mirroring configuration and observations are system-of-record
//! state. Delivery identity, endpoints, gateways, and routes are modeled by
//! the normalized topology tables owned by the `topology` submodule.
//!
//! The phase-future passkeys / WebAuthn tables (v17) are **system of record**:
//! `webauthn_credentials` (one registered passkey per row — the base64url
//! credential id, the base64 COSE public key, and the monotonic signature
//! counter; the hub is its own relying party with a hard `attestation: none`
//! policy, so no attestation statement is ever stored) and
//! `webauthn_challenges` (short-lived, single-use registration/assertion
//! ceremony state, the same shape as `oidc_flows`). Losing the credentials
//! de-registers every passkey; the challenges are transient.
//!
//! The `users.password_hash` column (v18) is **system of record**: the
//! Argon2id PHC string for accounts that have set an email + password login
//! (`NULL` = no password set). Only the one-way hash is stored, never the
//! plaintext, so a database leak yields no usable credential. See
//! [`aos_hub_model::auth::password`] for the KDF.
//!
//! Migrations are ordered SQL statements tracked in `schema_version`,
//! applied at open. The async backend owns connection and transaction policy;
//! typed queries preserve the same migration identity and atomic mutation
//! contracts on native SQL engines and Worker colocated SQLite.
//!
//! # Tenancy hierarchy (v3)
//!
//! The multi-tenant system of record is a tree of orgs and projects. A
//! **project** locates itself inside its org with a *materialized path* — the
//! slash-joined chain of ancestor project names, with `''` for a project that
//! sits directly under the org root. A registry then lives at
//! `{org}/{project_path}/{registry_slug}`. Those strings are routing and
//! display identities only. Authorization uses separately generated,
//! non-reusable scope keys stored in `authorization_scopes`:
//!
//! ```text
//! instance scope      "instance"
//! org scope           "org:<32 lowercase hexadecimal digits>"
//! project scope       "project:<32 lowercase hexadecimal digits>"
//! registry scope      "registry:<32 lowercase hexadecimal digits>"
//! cache scope         "cache:<32 lowercase hexadecimal digits>"
//! ```
//!
//! Roles inherit through the persisted ancestor graph: an org-incarnation
//! grant covers its project and surface scopes, while purge and recreation
//! generate unrelated identities. The pure graph-context decision logic lives in
//! [`aos_hub_model::domain::iam`]; this module only stores and lists the rows.
//!
//! A registry row with `org_id IS NULL`, `project_path = ''`, and
//! `visibility = 'public'` is an instance-level *unowned public registry*.
//!
//! # Storage topology
//!
//! Registries and caches are logical identities. Every physical byte path is
//! represented by a placement that names one typed binding and one
//! binding-relative prefix. Reads select eligible placements; writes require a
//! fully reconciled write authority. No resource-global storage pointer or
//! physical-source fallback exists.
//!
//! ## Canonical registry identity
//!
//! Phase-1 registries are addressed by a flat `slug`; phase-2 managed
//! registries are addressed by the canonical path
//! `{org}/{project_path}/{registry}`. Rather than add a second identifier
//! column (and the awkward partial-unique index that phase-1 `NULL`
//! ownership would require), a managed registry stores its **full
//! canonical path as its `slug`** — `"acme/infra/prod/cdn"`, or
//! `"acme/cdn"` when `project_path` is empty. The existing
//! `UNIQUE(slug)` constraint then enforces canonical uniqueness for free,
//! one router shape ([`Database::registry_by_slug`]) resolves both flat
//! and nested registries, and [`Database::registry_by_scope`] simply
//! builds the canonical string and delegates to it.
//!
//! # Configuration history (v7)
//!
//! The SQL system of record also keeps the configuration history. Three
//! append-only tables — never `UPDATE`d row-by-row except for the
//! changeset lifecycle stamps — record every mutation of the SQL-backed
//! config (visibility, memberships, tokens metadata, bindings,
//! registry config) and who performed it.
//!
//! A **changeset** is a unit of review: an actor opens a draft, stages one
//! or more **revisions** (full before/after JSON snapshots of each touched
//! object), and applies it atomically. Each apply writes exactly one
//! **audit-log** row carrying the changeset's `change_id`, so the audit
//! feed and the revision log share one join key. A **revert** is a
//! snapshot-targeted *forward* changeset (never a literal restore): it
//! drafts new revisions targeting each original revision's `old_json`,
//! flags conflicts where the live object has since diverged, and stamps the
//! original's `reverted_by_change_id`.
//!
//! ```text
//! audit_log         id  change_id  actor_kind  actor_label       action
//!                   1   c1a2…      user        alice@acme.com    registry.visibility
//!                       scope "acme/infra/prod/cdn"  result_commit ""  result_tag ""
//!                       detail '{"old":"public","new":"private"}'  created_at 1730000000
//!
//! change_requests change_id c1a2…  actor_label alice@acme.com
//!                   scope "acme/infra/prod/cdn"  status applied
//!                   summary "set cdn visibility to private"
//!                   created_at 1730000000  applied_at 1730000000
//!                   reverted_by_change_id NULL
//!
//! change_request_revisions  id 1  change_id c1a2…  object_type registry
//!                   object_id "acme/infra/prod/cdn"  op update  seq 0
//!                   old_json '{"visibility":"public"}'
//!                   new_json '{"visibility":"private"}'
//! ```
//!
//! `change_id` is a UUID v4 (the crate's existing `uuid` dependency); rows
//! order by `created_at` rather than by a sortable id, so no new dependency
//! (a ULID generator) is taken on. The engine that drives these tables —
//! drafting, staging, semantic-diffing, applying, and reverting — lives in
//! the service configuration layer; this module only stores and lists the rows.
//!
//! ## Security-object revert exemptions
//!
//! Reverting a security-sensitive object never resurrects a live credential or
//! grant: a `token` revert renders as an "issue replacement" note (a no-op
//! create), and a `membership` delete reverts to an *invitation* rather than a
//! silent re-admit. These are encoded as operation/notes by the service
//! configuration-revert operation.
//!
//! # Per-org OIDC SSO (v9)
//!
//! Per-org single sign-on uses three tables holding facts that exist nowhere on
//! the surface: an org's identity provider, the domains it has captured, and
//! the in-flight login state.
//!
//! ```text
//! org_idp_configs   org_id 1  issuer "https://idp.acme.example"
//!                   authorization_endpoint ".../authorize"
//!                   token_endpoint ".../token"  jwks_uri ".../jwks"
//!                   client_id "hub"  client_secret_enc "<sealed>"
//!                   scopes "openid email profile"  groups_claim "groups"
//!                   role_map_json '{"acme-admins":"admin"}'
//!                   allow_jit 1  enforce_sso 1  default_role "viewer"
//!
//! org_domains       domain "acme.com"  org_id 1
//!                   txt_challenge "aos-domain-verify=<random>"
//!                   verified_at 1730000000        -- NULL until verified
//!
//! oidc_flows        state "<opaque>"  org_id 1  verifier_id "<digest>"
//!                   nonce "<opaque>"
//!                   code_verifier "<43..128 chars>"
//!                   browser_binding_hash "<sha256>"  redirect_after "/"
//!                   created_at 1730000000  expires_at 1730000600
//! ```
//!
//! Login keys identities on `(verifier_id, subject)` through
//! [`Database::link_or_create_identity`]. The verifier identity covers the
//! expected issuer, audience, key source, and signature algorithm. An existing
//! identity resolves to its user, an IdP-verified email on a captured domain
//! links to an existing user, and otherwise a fresh user and identity are
//! provisioned when `allow_jit` is enabled. The OIDC flow itself lives in the
//! hub's `auth::oidc` module; this module only stores and lists the rows.
//!
//! # Signing-key lifecycle
//!
//! Signing trust is modeled by immutable public generations. A stable key
//! identity advances by appending a generation and retiring its predecessor;
//! typed usage rows pin each registry, cache, or channel purpose to one exact
//! generation. Private-key material never enters this database boundary.
//! Custody is an explicit generation attribute resolved by the signing
//! provider only when an authorized operation needs a signature.
//!
//! # Outbound webhooks (v11)
//!
//! **Webhooks**: an org subscribes an HTTP endpoint to a set of registry event
//! types; each event the hub raises ([`aos_hub_model::webhook::WebhookEvent`])
//! fans out into a durable at-least-once delivery queue.
//!
//! ```text
//! webhooks            id 1  org_id 1  url "https://ci.acme/aos-hook"
//!                     secret "<shared>"  events '["index.completed"]'  active 1
//!
//! webhook_deliveries  id 1  webhook_id 1  event "index.completed"
//!                     payload '{"registry":"acme/cdn",…}'  status pending
//!                     attempts 0  next_attempt_at 1730000000
//! ```
//!
//! `secret` is stored as plaintext (not a hash): the subscriber needs the same
//! secret to verify the `X-AOS-Signature` HMAC. A delivery walks `pending ->
//! delivered | failed`; a non-2xx response increments `attempts` and schedules
//! `next_attempt_at` with exponential backoff up to the attempt cap. The
//! dispatch/delivery logic lives in the service webhook dispatcher; this module only
//! stores and lists the rows.
//!
//! # Operations: quotas, signup policy, soft-delete (v13)
//!
//! Operations support (quotas, signup policy, offboarding) adds four
//! tables/columns that are all **system of record** — none is rebuildable from
//! the surface.
//!
//! ```text
//! org_quotas       org_id 1  max_bytes 1073741824  max_objects 100000
//!                  max_registries 50  max_tokens 200    -- NULL = unlimited
//!
//! org_usage        org_id 1  used_bytes 532480  object_count 412
//!                  updated_at 1730000000             -- running totals on upload
//!
//! instance_config  config_key "signup_policy"  value "invite_only"   -- 'open'|'invite_only'
//!
//! orgs (+columns)  deleted_at 1730000000  purge_after 1732592000  -- NULL = active
//! ```
//!
//! - `org_quotas` caps an org's hub-managed storage: bytes, object count,
//!   registries, and active tokens. A `NULL` cell is unlimited; typed upload
//!   admission rejects an over-quota write with `507 Insufficient Storage`
//!   ([`Database::would_exceed_quota`]), matching `aos-build-server`'s `max_paths`
//!   contract.
//! - `org_usage` holds running totals maintained on every successful upload
//!   ([`Database::add_org_usage`]). Usage is *approximate* — it counts bytes as
//!   written; a re-index/GC reconciliation that rebuilds it from the surface is
//!   a later refinement, so a deleted object's bytes linger until then.
//! - `instance_config` is the instance-wide key/value store; its first key is
//!   `signup_policy` (`open` allows any authenticated user to create an org;
//!   `invite_only`, the default, requires an invitation or existing
//!   membership). See [`Database::signup_policy`].
//! - The `orgs.deleted_at`/`orgs.purge_after` columns implement soft-delete
//!   with a grace window for offboarding: [`Database::soft_delete_org`]
//!   stamps both, [`Database::restore_org`] clears them, the purge job
//!   ([`Database::list_purgeable_orgs`] + [`Database::hard_purge_org`]) hard
//!   deletes past the grace, and the serving paths
//!   ([`Database::org_by_slug`], [`Database::list_registries`], …) exclude
//!   soft-deleted orgs so a tombstoned org stops serving immediately.

// `Path` is used only by the native `open`/`connect` constructors (gated off
// wasm32).
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use anyhow::{Context, Result, bail};
use sha2::Digest as _;

use crate::backend::Backend;
use crate::backend::CheckedStatement;
use crate::backend::Statement;
use crate::dialect::Dialect;
use crate::value::Row;
use crate::value::Value;
use aos_hub_model::domain::Permission;

// SqlxBackend is the native driver (sqlx does not build for wasm32); the
// constructors that build one are native-only. The Worker constructs a
// `Database` from its Durable Object SQLite `Backend` via
// [`Database::with_backend`].
#[cfg(not(target_arch = "wasm32"))]
use crate::backend::SqlxBackend;

/// Builds a `Vec<Value>` parameter list from a heterogeneous set of bindable
/// values, mirroring rusqlite's `params!` ergonomics for the [`Backend`] API.
///
/// Each argument is converted via [`ToValue`], so `i64`, `Option<i64>`,
/// `&str`, `String`, `bool`, `u32`, … all bind directly.
macro_rules! vals {
    ($($v:expr),* $(,)?) => {{
        #[allow(clippy::useless_vec)]
        let values = vec![$( crate::value::ToValue::to_value(&$v) ),*];
        values
    }};
}

// Durable Object SQLite crosses the Wasm/JavaScript boundary once per SQL
// statement, even when all statements belong to one storage transaction. A
// complete registry generation can contain thousands of catalog rows, so
// issuing one INSERT per row exhausts a queue activation before the atomic
// snapshot becomes visible. Cloudflare Durable Object SQLite accepts at most
// 100 bound parameters per query; size chunks from their actual row width so
// every statement honors that limit while collapsing the hot path.
const SNAPSHOT_MAX_BOUND_PARAMETERS: usize = 100;

#[cfg(test)]
pub(in crate::db) fn extend_multirow_insert(
    statements: &mut Vec<Statement>,
    insert: &str,
    rows: &[Vec<Value>],
    suffix: &str,
) -> Result<()> {
    extend_multirow_insert_owned(statements, insert, rows.to_vec(), suffix)
}

pub(in crate::db) fn extend_multirow_insert_owned(
    statements: &mut Vec<Statement>,
    insert: &str,
    rows: Vec<Vec<Value>>,
    suffix: &str,
) -> Result<()> {
    use std::fmt::Write as _;

    let Some(first) = rows.first() else {
        return Ok(());
    };
    let width = first.len();
    anyhow::ensure!(width > 0, "multi-row insert has no columns");
    anyhow::ensure!(
        rows.iter().all(|row| row.len() == width),
        "multi-row insert has inconsistent row widths"
    );
    anyhow::ensure!(
        width <= SNAPSHOT_MAX_BOUND_PARAMETERS,
        "multi-row insert exceeds the SQL binding limit"
    );
    let rows_per_insert = SNAPSHOT_MAX_BOUND_PARAMETERS / width;
    let mut iter = rows.into_iter().peekable();
    while iter.peek().is_some() {
        let mut parameter = 1_usize;
        let mut sql = String::with_capacity(
            insert.len() + 8 + rows_per_insert * (width * 5 + 4) + suffix.len(),
        );
        sql.push_str(insert);
        sql.push_str(" VALUES ");
        let mut params = Vec::with_capacity(rows_per_insert * width);
        for row_index in 0..rows_per_insert {
            let Some(row) = iter.next() else {
                break;
            };
            if row_index > 0 {
                sql.push_str(", ");
            }
            sql.push('(');
            for col in 0..width {
                if col > 0 {
                    sql.push_str(", ");
                }
                let _ = write!(sql, "?{parameter}");
                parameter += 1;
            }
            sql.push(')');
            params.extend(row);
        }
        sql.push_str(suffix);
        statements.push(Statement::new(sql, params));
    }
    Ok(())
}

fn extend_release_artifact_inserts(
    statements: &mut Vec<Statement>,
    snapshot_id: &str,
    rows: Vec<Vec<Value>>,
) -> Result<()> {
    use std::fmt::Write as _;

    const WIDTH: usize = 7;
    anyhow::ensure!(
        rows.iter().all(|row| row.len() == WIDTH),
        "release artifact insert has an inconsistent row width"
    );
    let rows_per_insert = (SNAPSHOT_MAX_BOUND_PARAMETERS - 1) / WIDTH;
    let mut iter = rows.into_iter().peekable();
    while iter.peek().is_some() {
        let mut parameter = 2_usize;
        let mut sql = String::with_capacity(512 + rows_per_insert * (WIDTH * 5 + 4));
        sql.push_str(
            "WITH input(package_name, package_version, platform, artifact_kind,
                        store_path, store_hash, metadata_digest) AS
               (VALUES ",
        );
        let mut params = Vec::with_capacity(1 + rows_per_insert * WIDTH);
        params.push(Value::Text(snapshot_id.to_owned()));
        for row_index in 0..rows_per_insert {
            let Some(row) = iter.next() else {
                break;
            };
            if row_index > 0 {
                sql.push_str(", ");
            }
            sql.push('(');
            for col in 0..WIDTH {
                if col > 0 {
                    sql.push_str(", ");
                }
                let _ = write!(sql, "?{parameter}");
                parameter += 1;
            }
            sql.push(')');
            params.extend(row);
        }
        sql.push_str(
            ")
             INSERT INTO release_artifacts
               (snapshot_id, release_id, registry_id, package_name,
                package_version, platform, artifact_kind, store_path,
                store_hash, metadata_digest)
             SELECT ?1, ras.release_id, ras.registry_id, input.package_name,
                    input.package_version, input.platform, input.artifact_kind,
                    input.store_path, input.store_hash, input.metadata_digest
               FROM release_artifact_snapshots ras CROSS JOIN input
              WHERE ras.snapshot_id = ?1 AND ras.state = 'building'",
        );
        statements.push(Statement::new(sql, params));
    }
    Ok(())
}

#[cfg(test)]
mod snapshot_insert_tests {
    use super::{
        SNAPSHOT_MAX_BOUND_PARAMETERS, Statement, Value, extend_multirow_insert,
        extend_release_artifact_inserts,
    };

    #[test]
    fn multirow_inserts_respect_durable_object_parameter_limit() {
        let rows = vec![vec![Value::Int(1); 9]; 123];
        let mut statements = Vec::<Statement>::new();

        extend_multirow_insert(&mut statements, "INSERT INTO example", &rows, "").unwrap();

        assert_eq!(statements.len(), 12);
        assert!(
            statements
                .iter()
                .all(|statement| statement.params.len() <= SNAPSHOT_MAX_BOUND_PARAMETERS)
        );
    }

    #[test]
    fn release_artifact_inserts_include_shared_snapshot_parameter_in_limit() {
        let rows = vec![vec![Value::Int(1); 7]; 100];
        let mut statements = Vec::<Statement>::new();

        extend_release_artifact_inserts(&mut statements, "snapshot", rows).unwrap();

        assert_eq!(statements.len(), 8);
        assert!(
            statements
                .iter()
                .all(|statement| statement.params.len() <= SNAPSHOT_MAX_BOUND_PARAMETERS)
        );
    }
}

#[macro_use]
mod row_decode;

mod binding_identity;
mod credential_probe;
mod credential_registration;
mod direct_identity;
mod direct_target;
mod direct_upload;
mod mirror_imports;
mod native_direct_upload;
mod publication_restore;
pub(crate) use publication_restore::write_authority_fenced_generation_config_key;
pub use publication_restore::{
    PUBLICATION_INCARNATION_CONFIG_PREFIX, RegistryPostRestoreEvidence, RegistryPostRestoreReport,
    WRITE_AUTHORITY_FENCED_GENERATION_CONFIG_PREFIX, format_incarnation_publish_lease_token,
};
mod publish_lease;
pub use publish_lease::DEFAULT_ABANDONED_PUBLICATION_TTL_SECS;
mod registry_accounting;
mod restore_fencing;
pub use restore_fencing::{
    DEPLOYMENT_INCARNATION_CONFIG_KEY, PostRestoreReconciliationEvidence,
    PostRestoreReconciliationReport, RESTORE_RECONCILIATION_PENDING_CONFIG_KEY,
    RESTORE_REVOCATION_FLOOR_AT_CONFIG_KEY, RESTORE_REVOCATION_HORIZON_AT_CONFIG_KEY,
    RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY, RestoreFencingOptions, RestoreFencingReport,
    RestoreRevocationLog, RestoreRevocationState, claim_token_incarnation,
    format_incarnation_claim_token, parse_incarnation_claim_token,
};
mod sealing_rotation;
pub use sealing_rotation::{
    BACKUP_RETENTION_CATALOGUE_CONFIG_KEY, BackupRetentionCatalogue,
    DEFAULT_BACKUP_RETENTION_HORIZON_SECS, ReplicaKeyringAck, RetainedBackupArchive,
    SEALING_KEY_ROTATION_STATE_CONFIG_KEY, SealingKeyRotationPhase, SealingKeyRotationRecord,
};
mod session_identity;
mod storage_authority;

mod cache_upload_tickets_batch;
mod controller_leases;
pub use cache_upload_tickets_batch::*;
pub use controller_leases::{CONTROLLER_LEASE_TTL_SECONDS, ControllerLeaseFence};
mod delivery_identity;
pub use delivery_identity::*;
mod delivery_workflow;
mod direct_delivery;
mod publication_delivery;
pub use delivery_workflow::*;
mod egress_nonce;
mod gc_topology;
pub use gc_topology::*;
mod oci;
pub use oci::*;
mod oci_admin;
pub use oci_admin::*;
mod oci_gc;
pub use oci_gc::*;
mod ability_deployment_overlays;
mod assessment;
pub use ability_deployment_overlays::*;
pub use assessment::*;
mod oci_namespaces;
pub use oci_namespaces::*;
mod oci_release_projection;
mod pagination;
mod placement_policy;
mod publication_delta;
mod publication_manifest_batch;
mod registry_delete;
pub use registry_delete::*;
mod registry_delete_operation;
pub use registry_delete_operation::*;
mod registry_delete_readiness;
pub use registry_delete_readiness::*;
mod index_single_flight;
mod native_documentation;
mod registry_index_build;
mod release_browse;
pub use native_documentation::{
    NativeDocumentationIndex, NativeDocumentationLocator, NativeReleaseAbilityLocators,
    NativeReleaseCatalogIdentity,
};
mod release_publication;
mod staged_releases;
#[cfg(test)]
mod staged_retention_tests;
pub use release_browse::*;
mod settings_reads;
pub(crate) mod surface_topology;
pub use surface_topology::*;
mod signing_keys;
mod topology;
mod worker_jobs;
pub use index_single_flight::{CompletedIndexRun, IndexRunGuard, IndexRunSingleFlight};
pub use placement_policy::*;
pub use publication_delta::*;
pub use publication_manifest_batch::*;
pub use registry_index_build::*;
pub use release_publication::*;
pub use signing_keys::*;
pub use staged_releases::*;
pub use topology::*;
pub use worker_jobs::*;

/// Grace period, in seconds, during which a rotated token's old secret
/// keeps validating after its `revoked_at` stamp.
const ROTATION_GRACE_SECS: i64 = 3600;

/// Maximum `audit_log` rows returned by one audit query.
///
/// The audit log is append-only and unbounded, so no single request may
/// materialize the whole table. Callers page to read further back.
const MAX_AUDIT_SCAN: i64 = 10_000;

/// Largest integer that every Hub SQL transport represents exactly.
///
/// Native drivers preserve the full SQLite/PostgreSQL/MySQL `i64` range, but
/// Durable Object SQL crosses the JavaScript number boundary. Relational ids
/// generated by shared core must therefore remain in the positive exact
/// integer range common to every runtime.
const PORTABLE_RELATIONAL_ID_MAX: i64 = 9_007_199_254_740_991;

/// Derives a positive, cross-runtime relational key from a stable incarnation.
pub fn portable_relational_id(incarnation: uuid::Uuid) -> i64 {
    (incarnation.as_u128() % PORTABLE_RELATIONAL_ID_MAX as u128) as i64 + 1
}

/// Ordered, append-only schema migrations; index = version - 1.
///
/// The first entry is the immutable first stable production baseline. Databases
/// from development histories must be reset before deploying this checkpoint;
/// subsequent production changes require new forward migrations.
///
/// Versions 1 through 13 retain the Hybrid production history. Versions 14
/// through 16 append Native ability references, documentation, and deployment reports.
/// Versions 17 through 25 append verifier identities, mailboxes, controller leases,
/// authentication evidence, membership incarnations, browser binding, flow retention,
/// and indexed documentation lookup. Versions 26 and 27 append non-reusable
/// topology binding ids and OCI deletion rows without a derived digest column.
/// Version 28 appends retained inline Visibility pointer originals.
/// Version 29 appends normalized package assessment inventories, scans, heads,
/// alerts, schedules, and dispositions.
/// Version 30 appends passkey `owner_incarnation` and soft-delete counter
/// retention columns on `webauthn_credentials`, plus terminal `expired_at` on
/// `topology_plans`.
/// Version 31 appends durable cache GC deletion leases, receipt settlement
/// deadlines, per-location quota charges, leak ledger rows, and cache multipart
/// upload lifecycle rows.
/// Version 32 appends direct-upload promotion tracking (`promotion_state`,
/// `promotion_deadline`) and durable reaper claim leases (`reaper_owner`,
/// `reaper_lease_expires_at`) on `direct_upload_sessions` and
/// `native_direct_uploads`.
/// Version 33 appends durable post-publish registry index job tracking
/// (`registry_index_jobs`).
/// Version 34 appends direct single-surface `testing`-tier `production/edge`
/// release publications (`release_direct_publications`).
/// Version 35 appends composite publication-object and direct-upload indexes,
/// `registry_publications.last_activity_at`, and legacy pointer restore backup
/// tracking (`registry_publication_pointer_backups`).
pub const MIGRATIONS: &[&str] = &[
    include_str!("schema.sql"),
    include_str!("002-r2-gc-incarnation.sql"),
    include_str!("003-physical-storage-authorities.sql"),
    include_str!("004-direct-upload-sessions.sql"),
    include_str!("005-mirror-imports.sql"),
    include_str!("006-mirror-import-generations.sql"),
    include_str!("007-catalogue-lifetimes.sql"),
    include_str!("release_channel_advances.sql"),
    include_str!("staged_releases.sql"),
    include_str!("oci_registry_retirement.sql"),
    include_str!("oci_namespace_routes.sql"),
    include_str!("012-oci-inventory-progress.sql"),
    include_str!("013-native-direct-uploads.sql"),
    include_str!("migration-0006-release-ability-graphs.sql"),
    include_str!("migration-0007-native-documentation.sql"),
    include_str!("migration-0008-native-deployment-report.sql"),
    include_str!("migration-0009-oidc-verifier-identities.sql"),
    include_str!("migration-0010-user-mailboxes.sql"),
    include_str!("migration-0011-controller-leases.sql"),
    include_str!("migration-0012-session-authentication.sql"),
    include_str!("migration-0013-passkey-reauthentication.sql"),
    include_str!("migration-0014-membership-incarnations.sql"),
    include_str!("migration-0015-oidc-browser-binding.sql"),
    include_str!("migration-0016-oidc-flow-retention.sql"),
    include_str!("migration-0017-native-documentation-lookup.sql"),
    include_str!("migration-0018-binding-id-tombstones.sql"),
    include_str!("migration-0019-oci-deletion-evidence-fields.sql"),
    include_str!("migration-0020-direct-inline-objects.sql"),
    include_str!("migration-0020-package-assessment.sql"),
    include_str!("migration-0021-iam-passkey-incarnation.sql"),
    include_str!("migration-0022-cache-gc-leases-leaks-multipart.sql"),
    include_str!("migration-0023-direct-upload-reaper-leases-promoting.sql"),
    include_str!("migration-0024-registry-index-jobs.sql"),
    include_str!("migration-0025-release-direct-publications.sql"),
    include_str!("migration-0026-publication-commit-hardening.sql"),
];

/// Immutable lineage prefix shared across all canonical serving schema versions.
///
/// Separating the lineage prefix from the numeric migration version allows
/// forward migrations and rolling upgrades within the canonical lineage while
/// still rejecting foreign or historical development lineages.
pub const SCHEMA_LINEAGE: &str = "aos-hub/canonical-serving";

/// Lowest schema version within [`SCHEMA_LINEAGE`] eligible for in-place
/// serving and forward migration.
pub const MIN_SERVING_SCHEMA_VERSION: usize = 1;

/// Identifies the current production migration lineage and compiled target
/// generation (`SCHEMA_LINEAGE` + `/` + `MIGRATIONS.len()`).
///
/// Historical development ledgers are incompatible even when their integer
/// version happens to match a production migration.
pub const SCHEMA_IDENTITY: &str = "aos-hub/canonical-serving/35";

/// Returns every migration's individual SQL statements, in order.
///
/// Splits the [`MIGRATIONS`] scripts at statement boundaries via
/// [`split_statements`](crate::backend::split_statements), flattened across all
/// versions. Useful for tooling that must apply the schema outside the
/// [`Database`] migration path — e.g. seeding a test HubDb over its binding, or the
/// `aos-hub schema dump` command.
#[must_use]
pub fn migration_statements() -> Vec<String> {
    MIGRATIONS
        .iter()
        .flat_map(|m| crate::backend::split_statements(m))
        .collect()
}

/// Returns a MySQL migration statement that is safe to replay after DDL's
/// implicit commit boundary.
#[cfg(test)]
fn mysql_replay_safe_migration_sql(sql: &str) -> String {
    if sql.contains("CREATE TABLE ") && !sql.contains("CREATE TABLE IF NOT EXISTS ") {
        return sql.replacen("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1);
    }
    if sql.contains("CREATE VIEW ") {
        return sql.replacen("CREATE VIEW ", "CREATE OR REPLACE VIEW ", 1);
    }
    if sql.contains("ALTER TABLE ")
        && sql.contains("ADD COLUMN ")
        && !sql.contains("ADD COLUMN IF NOT EXISTS ")
    {
        return sql.replacen("ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ", 1);
    }
    if sql.contains("INSERT INTO ") && !sql.contains("ON CONFLICT") {
        return sql.replacen("INSERT INTO ", "INSERT IGNORE INTO ", 1);
    }
    sql.to_string()
}

/// Extracts the table and index names from a migration `CREATE INDEX`.
#[cfg(test)]
fn mysql_migration_index_identity(sql: &str) -> Option<(&str, &str)> {
    let start = sql
        .find("CREATE UNIQUE INDEX ")
        .map(|offset| offset + "CREATE UNIQUE INDEX ".len())
        .or_else(|| {
            sql.find("CREATE INDEX ")
                .map(|offset| offset + "CREATE INDEX ".len())
        })?;
    let rest = sql.get(start..)?.trim_start();
    let index_end = rest.find(char::is_whitespace)?;
    let index = rest.get(..index_end)?.trim_matches('`');
    let after_index = rest.get(index_end..)?.trim_start();
    let after_on = after_index.strip_prefix("ON ")?.trim_start();
    let table_end = after_on
        .find(|character: char| character.is_whitespace() || character == '(')
        .unwrap_or(after_on.len());
    let table = after_on.get(..table_end)?.trim_matches('`');
    (!table.is_empty() && !index.is_empty()).then_some((table, index))
}

/// Whether any error in `err`'s chain is a [`LastOwnerError`].
///
/// Walks the full `anyhow` context chain, so classification survives any
/// number of `.context(…)` layers added by callers.
#[must_use]
pub fn is_last_owner_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<LastOwnerError>().is_some())
}

/// Whether any error in `err`'s chain is a [`MembershipMutationConflictError`].
#[must_use]
pub fn is_membership_mutation_conflict(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<MembershipMutationConflictError>()
            .is_some()
    })
}

const BINDING_READ_DETAIL_SQL: &str = "SELECT id, org_id, name, kind, is_instance_default, stable_id, owner_scope_key, \
     resource_version, created_at, updated_at \
     FROM bindings WHERE stable_id = ?1";

const BINDING_READ_SUMMARY_SQL: &str = "SELECT id, org_id, name, kind, is_instance_default, stable_id \
     FROM bindings WHERE org_id = ?1 ORDER BY name";

fn invitation_record_from_row(row: Row) -> Result<InvitationRecord> {
    from_row!(&row => InvitationRecord {
        id, org_id, email, scope, role, created_at, accepted_at, cancelled_at, expires_at,
    })
}

pub use aos_hub_model::identity::IdpConfigRecord;

pub use aos_hub_model::identity::TokenAuth;

/// One resolved closure edge: a store-hash prefix and the package that
/// publishes it, when resolvable within the same registry.
///
/// `(hash, name, version)` — `name` and `version` are `Some` when some package
/// in the registry owns the store path with this hash prefix, and `None` for a
/// hash that points outside the registry's package set (e.g. a stdenv path).
/// Returned in input order by [`Database::resolve_reference_names`].
pub type ResolvedReference = (String, Option<String>, Option<String>);

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSystemImageIdentity {
    store_path: String,
    nar_hash: String,
    nar_size: u64,
    delivery: aos_registry_format::manifest::ImageDelivery,
}

fn encode_stored_system_image(image: &IndexedSystemImage) -> Result<String> {
    serde_json::to_string(&StoredSystemImageIdentity {
        store_path: image.store_path.clone(),
        nar_hash: image.nar_hash.clone(),
        nar_size: image.nar_size,
        delivery: image.delivery.clone(),
    })
    .context("encoding signed image artifact identity")
}

fn decode_stored_system_image(encoded: &str) -> Result<StoredSystemImageIdentity> {
    if let Ok(image) = serde_json::from_str(encoded) {
        return Ok(image);
    }

    let delivery =
        serde_json::from_str(encoded).context("decoding signed image delivery metadata")?;
    Ok(StoredSystemImageIdentity {
        store_path: String::new(),
        nar_hash: String::new(),
        nar_size: 0,
        delivery,
    })
}

/// Finds a typed placement-create failure in an error context chain.
#[must_use]
pub fn surface_placement_create_failure(
    error: &anyhow::Error,
) -> Option<&SurfacePlacementCreateFailure> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<SurfacePlacementCreateFailure>())
}

/// Finds a typed caller-correctable authority failure in an error chain.
#[must_use]
pub fn surface_write_authority_mutation_failure(
    error: &anyhow::Error,
) -> Option<&SurfaceWriteAuthorityMutationFailure> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<SurfaceWriteAuthorityMutationFailure>())
}

/// Maximum number of placement observations persisted in one atomic batch.
///
/// The bound matches the Worker surface-list page so one provider page maps to
/// one database round trip without allowing an unbounded transaction.
pub const MAX_PLACEMENT_SCAN_PRESENCE_BATCH: usize = 256;

/// Maximum age (seconds, 7 days) of another active placement's `observed_at`
/// verification timestamp that may justify deleting a placement holding a live
/// object (`RUN-17`). Presence rows older than this window are treated as stale
/// and cannot prove redundancy.
pub const MAX_COPY_VERIFICATION_AGE_SECS: i64 = 7 * 24 * 60 * 60;

/// Live object on a draining placement that currently lacks a fresh verified
/// `present` copy on any active sibling placement (`RUN-9`, `RUN-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreplicatedPlacementObject {
    /// Catalog `surface_objects.id`.
    pub surface_object_id: i64,
    /// Relative object key within the owning surface.
    pub object_key: String,
    /// Expected content SHA-256 hex digest, when catalogued.
    pub content_hash: Option<String>,
    /// Expected byte size, when catalogued.
    pub size: Option<i64>,
    /// Catalog `surface_objects.resource_version` to record on copy presence.
    pub catalog_object_resource_version: i64,
}

// Durable Object SQLite accepts at most 100 bound parameters per statement.
// The placement occupies one slot in each bulk delete.
const MAX_PLACEMENT_SCAN_DELETE_IDS: usize = 99;

row_decoder!(fn row_to_webhook -> WebhookRecord {
    id, org_id, url, secret_version_ref, credential_fingerprint, events: json_default,
    active, created_at, resource_version, updated_at,
});

/// Maximum active and inactive webhook subscriptions retained by one org.
pub const MAX_WEBHOOKS_PER_ORG: usize = 100;

/// Maximum unexpired OIDC login flows retained for one organization.
pub const MAX_PENDING_OIDC_FLOWS_PER_ORG: i64 = 128;

/// Maximum unexpired OIDC login flows retained across one hub database.
pub const MAX_PENDING_OIDC_FLOWS_TOTAL: i64 = 4_096;

/// The hub database handle.
pub struct Database {
    pub(super) backend: std::sync::Arc<dyn Backend>,
    index_run_single_flight: IndexRunSingleFlight,
    #[cfg(not(target_arch = "wasm32"))]
    direct_dependency_plans: direct_target::plan_scope::PublicationPlanCache,
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) _temp_sqlite: Option<std::sync::Arc<crate::backend::TempSqliteFile>>,
}

impl Database {
    /// The instance-config key the sealed draft-signing seed is stored under.
    const DRAFT_SIGNING_KEY: &'static str = "draft_signing_key";

    /// Returns a lightweight handle sharing the underlying SQL backend for
    /// detached background read tasks (such as cancellation-safe provenance
    /// plan construction).
    #[cfg(not(target_arch = "wasm32"))]
    pub(in crate::db) fn detached_reader(&self) -> Self {
        Self {
            backend: std::sync::Arc::clone(&self.backend),
            index_run_single_flight: IndexRunSingleFlight::default(),
            direct_dependency_plans: direct_target::plan_scope::PublicationPlanCache::default(),
            _temp_sqlite: self._temp_sqlite.clone(),
        }
    }

    /// Acquires the in-process single-flight gate for indexing
    /// `(registry_id, placement_id)` on this database handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the internal single-flight map lock is poisoned.
    pub async fn acquire_index_run_guard(
        &self,
        registry_id: i64,
        placement_id: Option<i64>,
    ) -> Result<IndexRunGuard> {
        self.index_run_single_flight
            .acquire(registry_id, placement_id)
            .await
    }
}

/// The wire names of a permission slice, for JSON storage.
fn permission_names(permissions: &[aos_hub_model::domain::Permission]) -> Vec<&'static str> {
    permissions.iter().map(|p| p.as_str()).collect()
}

fn operation_target_control_permission(
    target_kind: &str,
    primary_permission: aos_hub_model::domain::Permission,
) -> aos_hub_model::domain::Permission {
    use aos_hub_model::domain::Permission;
    match target_kind {
        "registry" => Permission::RegistryConfigure,
        "placement" => Permission::PlacementManage,
        "placement_policy" => Permission::PlacementPolicyManage,
        "domain" => Permission::DomainManage,
        "network_policy" => Permission::NetworkPolicyManage,
        "endpoint" => Permission::EndpointManage,
        "gateway" => Permission::GatewayManage,
        "route" => Permission::RouteManage,
        "binding" => Permission::BindingManage,
        _ => primary_permission,
    }
}

/// Parse a JSON array of permission verb names into domain permissions,
/// skipping any unknown verb (forward-compatibility with a newer writer).
fn parse_permission_names(json: &str) -> Vec<aos_hub_model::domain::Permission> {
    let names: Vec<String> = serde_json::from_str(json).unwrap_or_default();
    names
        .iter()
        .filter_map(|n| aos_hub_model::auth::permission_from_str(n))
        .collect()
}

/// The column list every `RegistryRecord` query selects, in the order
/// [`row_to_registry`] reads.
const REGISTRY_COLUMNS: &str = "id, stable_id, scope_key, owner_scope_key, slug, \
     trust_keys, require_signatures, org_id, project_path, visibility, \
     crawl_policy, llms_txt_body, resource_version, updated_at";

/// `binary_caches` columns in the canonical order [`row_to_binary_cache`] expects.
const BINARY_CACHE_COLUMNS: &str = "id, stable_id, scope_key, owner_scope_key, org_id, slug, name, \
     visibility, priority, compression, want_mass_query, \
     created_at, deleted_at, purge_after, resource_version, updated_at";

row_decoder!(
    /// Maps a `binary_caches` row into a [`BinaryCache`].
    fn row_to_binary_cache -> BinaryCache {
        id, stable_id, scope_key, owner_scope_key, org_id, slug, name, visibility,
        priority, compression, want_mass_query, created_at, deleted_at, purge_after,
        resource_version, updated_at,
    }
);

row_decoder!(fn row_to_registry -> RegistryRecord {
    id, stable_id, scope_key, owner_scope_key, slug, trust_keys: json_default,
    require_signatures, org_id, project_path, visibility, crawl_policy, llms_txt_body,
    resource_version, updated_at,
});

row_decoder!(
    /// Map a `mirror_sources` row (selected in column order
    /// `upstream_url, mode, verify, schedule_secs, last_sync_at, last_sync_status,
    /// last_sync_error, upstream_frontier`) into a [`MirrorSource`].
    fn row_to_mirror_source -> MirrorSource {
        upstream_url, mode, verify, schedule_secs, last_sync_at, last_sync_status,
        last_sync_error, upstream_frontier,
    }
);

/// Normalizes a topology-domain hostname without accepting URL components.
fn normalize_topology_hostname(hostname: &str) -> Result<String> {
    let hostname = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if hostname.is_empty()
        || hostname.len() > 253
        || hostname.contains(char::is_whitespace)
        || hostname.contains(['/', ':', '?', '#'])
    {
        bail!(
            "domain hostname must contain only a host, without scheme, port, path, query, or fragment"
        );
    }
    for label in hostname.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            bail!("domain hostname '{hostname}' contains an invalid DNS label");
        }
    }
    Ok(hostname)
}

/// Normalizes a safe binding-relative placement prefix.
fn normalize_placement_prefix(prefix: &str) -> Result<String> {
    if prefix != prefix.trim() {
        bail!("placement prefix must not have surrounding whitespace");
    }
    let prefix = prefix.trim_matches('/');
    if prefix.contains("//") || prefix.split('/').any(|part| matches!(part, "." | "..")) {
        bail!("placement prefix must be a safe binding-relative path");
    }
    if prefix.is_empty() {
        return Ok(String::new());
    }
    validate_key_bytes(prefix, "placement prefix", 512)?;
    Ok(prefix.to_string())
}

fn validate_key_bytes(value: &str, label: &str, capacity: usize) -> Result<()> {
    if value.trim().is_empty()
        || value != value.trim()
        || value.len() > capacity
        || value.chars().any(char::is_control)
    {
        bail!(
            "{label} must be non-empty, have no surrounding whitespace or control characters, and fit in {capacity} UTF-8 bytes"
        );
    }
    Ok(())
}

fn validate_stable_name(value: &str, label: &str) -> Result<()> {
    validate_key_bytes(value, label, 64)?;
    if value != value.trim() || value.contains('/') {
        bail!("{label} must be a stable name without surrounding whitespace or '/'");
    }
    Ok(())
}

fn validate_json_value(json: &str, label: &str) -> Result<()> {
    serde_json::from_str::<serde_json::Value>(json)
        .with_context(|| format!("invalid {label} JSON"))?;
    Ok(())
}

fn validate_json_object(json: &str, label: &str) -> Result<()> {
    if !serde_json::from_str::<serde_json::Value>(json)
        .with_context(|| format!("invalid {label} JSON"))?
        .is_object()
    {
        bail!("{label} must be a JSON object");
    }
    Ok(())
}

fn validate_placement_spec(
    kind: &str,
    desired_state: &str,
    hash_range: Option<SurfacePlacementHashRange>,
    desired_read_enabled: bool,
) -> Result<()> {
    if !matches!(kind, "complete" | "shard" | "archive") {
        bail!("invalid placement kind '{kind}'");
    }
    if !matches!(desired_state, "active" | "offline") {
        bail!("new placements must have desired state 'active' or 'offline'");
    }
    if (kind == "shard") != hash_range.is_some() {
        bail!("only shard placements require a hash range");
    }
    if let Some(range) = hash_range
        && (range.start < 0 || range.start >= range.end || range.end > 65_536)
    {
        bail!("shard hash range must be non-empty and half-open within 0..65536");
    }
    if kind == "archive" && desired_read_enabled {
        bail!("an archive placement cannot be read-enabled");
    }
    Ok(())
}

const PLACEMENT_COLUMNS: &str = "id, registry_id, cache_id, name, binding_id,
    prefix, derived_role, state, completeness, hash_range_start, hash_range_end,
    mutable_publication_id, effective_read_enabled, effective_write_enabled, read_order,
    created_at, updated_at,
    resource_version, kind, desired_state, desired_read_enabled, write_spec_version,
    requires_conditional_writes,
    observed_at, observation_version, watermark_resource_version,
    watermark_pending_publication_id, write_authority_id,
    authority_desired_placement_id, authority_observed_placement_id,
    authority_desired_write_spec_version, authority_observed_write_spec_version,
    authority_desired_binding_write_revision, authority_observed_binding_write_revision,
    authority_desired_generation, authority_observed_generation,
    authority_reconciliation_state";
const PLACEMENT_COLUMN_COUNT: usize = 37;
const BINDING_WRITE_REVISION_COLUMNS: &str = "binding_id, revision,
    write_credential_version_ref, write_credential_purpose, write_credential_generation,
    writes_supported, conditional_writes_supported,
    revision_fingerprint, capability_fingerprint, created_at";
const BINDING_WRITE_OBSERVATION_COLUMNS: &str = "binding_id, revision, state,
    validated_at, error, observation_version";
const WRITE_AUTHORITY_COLUMNS: &str = "id, incarnation_id, registry_id, cache_id, mode,
    desired_placement_id, desired_write_spec_version, desired_binding_write_revision,
    desired_generation, observed_placement_id, observed_write_spec_version,
    observed_binding_write_revision, observed_generation, reconciliation_state,
    reconciliation_error, resource_version, created_at, updated_at";
const SURFACE_OBJECT_COLUMNS: &str = "id, registry_id, cache_id, object_key,
    object_kind, content_hash, size, mutable_publication_id, lifecycle_state,
    tombstoned_at, created_at, updated_at, resource_version";
const POPULATION_COLUMNS: &str = "id, cache_id, registry_id, trigger_kind, required,
    placement_policy_revision_id, selector_json, validation_gate, enabled, resource_version,
    created_at, updated_at";
const PLAN_COLUMNS: &str = "plan_id, plan_kind, actor_kind, actor_id, actor_label,
    scope, input_versions_json, effects_json, warnings_json, confirmation_hash,
    request_idempotency_key, request_digest, apply_idempotency_key, apply_result_json,
    created_at, expires_at, applied_at, actor_incarnation, expired_at";
const OPERATION_COLUMNS: &str = "operation_id, operation_kind, authorization_scope_key,
    control_permission, primary_target_kind, primary_target_stable_id,
    primary_target_generation_key, primary_target_configuration_digest,
    state, progress_current, progress_total, detail_json, error,
    created_at, started_at, finished_at, resource_version";

row_decoder!(fn row_to_domain -> DomainRecord {
    id, org_id, hostname, desired_dns_provider, observed_dns_state, desired_tls_provider,
    observed_tls_state, access_provider_json, verified_at, created_at, updated_at,
    resource_version,
});

row_decoder!(fn row_to_surface_placement -> SurfacePlacementRecord {
    id, registry_id, cache_id, name, binding_id, prefix, derived_role, state, completeness,
    hash_range_start, hash_range_end, mutable_publication_id, effective_read_enabled,
    effective_write_enabled, read_order, created_at, updated_at, resource_version, kind,
    desired_state, desired_read_enabled, write_spec_version, requires_conditional_writes,
    observed_at, observation_version, watermark_resource_version,
    watermark_pending_publication_id, write_authority_id, authority_desired_placement_id,
    authority_observed_placement_id, authority_desired_write_spec_version,
    authority_observed_write_spec_version, authority_desired_binding_write_revision,
    authority_observed_binding_write_revision, authority_desired_generation,
    authority_observed_generation, authority_reconciliation_state,
});

row_decoder!(fn row_to_binding_write_revision -> BindingWriteRevisionRecord {
    binding_id, revision, write_credential_version_ref, write_credential_purpose,
    write_credential_generation, writes_supported, conditional_writes_supported,
    revision_fingerprint, capability_fingerprint, created_at,
});

row_decoder!(fn row_to_binding_write_observation -> BindingWriteObservationRecord {
    binding_id, revision, state, validated_at, error, observation_version,
});

row_decoder!(fn row_to_surface_write_authority -> SurfaceWriteAuthorityRecord {
    id, incarnation_id, registry_id, cache_id, mode, desired_placement_id,
    desired_write_spec_version, desired_binding_write_revision, desired_generation,
    observed_placement_id, observed_write_spec_version, observed_binding_write_revision,
    observed_generation, reconciliation_state, reconciliation_error, resource_version,
    created_at, updated_at,
});

row_decoder!(fn row_to_cache_population_target -> CachePopulationTargetRecord {
    id, cache_id, registry_id, trigger_kind, required, placement_policy_revision_id,
    selector_json, validation_gate, enabled, resource_version, created_at, updated_at,
});

row_decoder!(fn row_to_surface_object -> SurfaceObjectRecord {
    id, registry_id, cache_id, object_key, object_kind, content_hash, size,
    mutable_publication_id, lifecycle_state, tombstoned_at, created_at, updated_at,
    resource_version,
});

row_decoder!(fn row_to_topology_plan -> TopologyPlanRecord {
    plan_id, plan_kind, actor_kind, actor_id, actor_label, scope, input_versions_json,
    effects_json, warnings_json, confirmation_hash, request_idempotency_key,
    request_digest, apply_idempotency_key, apply_result_json, created_at, expires_at,
    applied_at, actor_incarnation, expired_at,
});

row_decoder!(fn row_to_topology_operation -> TopologyOperationRecord {
    operation_id, operation_kind, authorization_scope_key, control_permission,
    primary_target_kind, primary_target_stable_id, primary_target_generation_key,
    primary_target_configuration_digest, state, progress_current, progress_total,
    detail_json, error, created_at, started_at, finished_at, resource_version,
});

row_decoder!(fn row_to_idp_config -> IdpConfigRecord {
    org_id, issuer, authorization_endpoint, token_endpoint, jwks_uri, client_id,
    client_secret_enc, scopes, groups_claim, role_map_json, allow_jit, enforce_sso,
    default_role, resource_version, incarnation_id, mutation_plan_id,
});

/// The `change_requests` columns, in the order [`row_to_changeset`] reads.
const CHANGESET_COLUMNS: &str = "change_id, actor_kind, actor_id, actor_label, scope, status, \
     summary, created_at, applied_at, reverted_by_change_id, git_ref, git_commit, \
     title, body, closed_at";

row_decoder!(fn row_to_changeset -> ChangesetRow {
    change_id, actor_kind, actor_id, actor_label, scope, status, summary, created_at,
    applied_at, reverted_by_change_id, git_ref, git_commit, title, body, closed_at,
});

row_decoder!(fn row_to_oidc_flow -> OidcFlowRecord {
    state, org_id, verifier_id, nonce, code_verifier, redirect_after, expires_at,
});

fn row_to_webauthn_challenge(row: &Row) -> Result<WebauthnChallengeRecord> {
    let session_id_hash: Option<String> = row.get(4)?;
    let reauthentication_generation: Option<i64> = row.get(5)?;
    let registration_binding = match (session_id_hash, reauthentication_generation) {
        (Some(session_id_hash), Some(reauthentication_generation)) => {
            Some(WebauthnChallengeBinding {
                session_id_hash,
                reauthentication_generation,
            })
        }
        (None, None) => None,
        _ => anyhow::bail!("webauthn challenge session binding is malformed"),
    };

    from_row!(row => WebauthnChallengeRecord {
        challenge, user_id, kind, expires_at, registration_binding = registration_binding,
    })
}

row_decoder!(fn row_to_webauthn_credential -> WebauthnCredentialRecord {
    id, user_id, credential_id, public_key, sign_count, transports, label, created_at,
    last_used_at, owner_incarnation,
});

fn row_to_org(row: &Row) -> Result<OrgRecord> {
    let created_at: i64 = row.get(4)?;
    from_row!(row, r => OrgRecord {
        id, stable_id, slug, name,
        created_at = { let _skip: i64 = r.next()?; created_at },
        resource_version,
        updated_at = r.next::<Option<i64>>()?.unwrap_or(created_at),
    })
}

row_decoder!(fn row_to_binding -> BindingRecord {
    id, org_id, name, kind, is_instance_default, stable_id, owner_scope_key,
    local_root_path, object_bucket, object_prefix, endpoint_scheme, endpoint_host_kind,
    endpoint_host_bytes, endpoint_port, signing_region, access_mode, resource_version,
    created_at, updated_at,
});

row_decoder!(fn row_to_binding_read_detail -> BindingReadDetail {
    id, org_id, name, kind, is_instance_default, stable_id, owner_scope_key,
    resource_version, created_at, updated_at,
});

row_decoder!(fn row_to_binding_read_summary -> BindingReadSummary {
    id, org_id, name, kind, is_instance_default, stable_id,
});

/// Builds a managed registry's canonical slug from its coordinates.
///
/// `"{org}/{project_path}/{name}"`, collapsing to `"{org}/{name}"` when
/// `project_path` is empty. The `project_path` is normalized of leading
/// and trailing slashes so `"infra/"` and `"/infra"` build identically.
pub fn canonical_slug(org_slug: &str, project_path: &str, name: &str) -> String {
    let project_path = project_path.trim_matches('/');
    if project_path.is_empty() {
        format!("{org_slug}/{name}")
    } else {
        format!("{org_slug}/{project_path}/{name}")
    }
}

fn unix_now() -> i64 {
    aos_hub_model::clock::now_unix_secs()
}

fn store_hash_component(path: &str) -> String {
    aos_core::store_path::extract_store_hash_unvalidated(path).to_string()
}

fn oci_release_root_statements(
    registry_id: i64,
    release: &ReleaseArtifactSnapshot,
    root: &ContainerReleaseRootSnapshot,
    placement_id: i64,
    created_at: i64,
) -> Result<Vec<CheckedStatement>> {
    let repository = aos_oci_types::RepositoryName::parse(&root.repository)
        .context("signed container release repository is malformed")?;
    anyhow::ensure!(
        root.container_name == repository.as_str(),
        "signed container name does not match its OCI repository"
    );
    let index_digest = aos_oci_types::Sha256Digest::parse(&root.index_digest)
        .context("signed container release index digest is malformed")?;
    let media_type = aos_oci_types::MediaType::parse(&root.index_media_type)
        .context("signed container release index media type is malformed")?;
    anyhow::ensure!(
        media_type == aos_oci_types::MediaType::OciImageIndex,
        "signed container release root is not an OCI image index"
    );
    let index_size = i64::try_from(root.index_size)
        .context("signed container release index size exceeds int64")?;
    anyhow::ensure!(index_size > 0, "signed container release index is empty");
    anyhow::ensure!(
        root.catalog_digest.len() == 64
            && root
                .catalog_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "signed container release catalog digest is not lowercase SHA-256"
    );
    validate_container_release_descriptor_snapshot(root, placement_id)?;

    let mut statements = oci_release_placement_fence_statements(root, registry_id, placement_id)?;
    statements.push(
        Statement::new(
            "INSERT INTO oci_release_roots
           (registry_id, release_id, release_tag, repository_id, container_name,
            index_digest, source_commit, verified_tag_oid, catalog_digest,
            created_at)
         SELECT ?1, rel.id, rel.semver, repository.id, ?4, ?5,
                rel.commit_oid, rel.tag_oid, ?9, ?10
         FROM releases rel
         JOIN oci_repositories repository
           ON repository.registry_id = rel.registry_id
          AND repository.name = ?3 AND repository.lifecycle_state = 'active'
         JOIN oci_repository_objects link
           ON link.repository_id = repository.id
          AND link.registry_id = repository.registry_id
          AND link.digest = ?5 AND link.object_kind = 'manifest'
         JOIN oci_manifests manifest
           ON manifest.registry_id = link.registry_id
          AND manifest.digest = link.digest
          AND manifest.media_type = ?6 AND manifest.byte_size = ?7
         JOIN oci_blobs blob
           ON blob.registry_id = link.registry_id AND blob.digest = link.digest
          AND link.media_type = ?6 AND blob.byte_size = ?7
          AND blob.lifecycle_state = 'active'
         JOIN surface_objects object
           ON object.id = blob.surface_object_id
          AND object.registry_id = blob.registry_id
          AND object.object_kind = 'immutable'
          AND object.lifecycle_state = 'active'
          AND object.content_hash = ?12 AND object.size = ?7
         JOIN object_placements presence
           ON presence.surface_object_id = object.id
          AND presence.registry_id = object.registry_id
          AND presence.placement_id = ?13
          AND presence.state = 'present'
          AND presence.observed_hash = ?12
          AND presence.observed_size = ?7
          AND presence.etag IS NOT NULL
          AND presence.catalog_object_resource_version = object.resource_version
         WHERE rel.registry_id = ?1 AND rel.semver = ?2
           AND rel.commit_oid = ?8 AND rel.tag_oid = ?11",
            vals![
                registry_id,
                release.release_tag,
                repository.as_str(),
                root.container_name,
                index_digest.to_string(),
                media_type.as_str(),
                index_size,
                release.source_commit,
                root.catalog_digest,
                created_at,
                release.verified_tag_oid,
                index_digest.encoded(),
                placement_id
            ]
            .to_vec(),
        )
        .expecting(1),
    );
    statements.push(
        Statement::new(
            "INSERT INTO oci_release_provenance
               (registry_id, repository_id, root_digest, package_name,
                release_tag, channel_name, signed_release_root,
                catalog_digest, verification, verified_at)
             SELECT ?1, repository.id, ?3, ?4, ?5, NULL, ?6, ?7,
                    'verified', ?8
             FROM oci_repositories repository
             WHERE repository.registry_id = ?1 AND repository.name = ?2
               AND repository.lifecycle_state = 'active'",
            vals![
                registry_id,
                repository.as_str(),
                index_digest.to_string(),
                root.package_name,
                release.release_tag,
                release.verified_tag_oid,
                format!("sha256:{}", root.catalog_digest),
                created_at
            ]
            .to_vec(),
        )
        .expecting(1),
    );
    for member in &root.closure_members {
        let layer_digest = aos_oci_types::Sha256Digest::parse(&member.layer_digest)
            .context("signed closure member layer digest is malformed")?;
        let nar_size = i64::try_from(member.nar_size)
            .context("signed closure member NAR size exceeds int64")?;
        statements.push(
            Statement::new(
                "INSERT INTO oci_release_closure_members
                   (registry_id, repository_id, root_digest, release_tag,
                    store_path, nar_hash, nar_size, layer_digest, is_direct)
                 SELECT ?1, repository.id, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                 FROM oci_repositories repository
                 WHERE repository.registry_id = ?1 AND repository.name = ?2
                   AND repository.lifecycle_state = 'active'",
                vals![
                    registry_id,
                    repository.as_str(),
                    index_digest.to_string(),
                    release.release_tag,
                    member.store_path,
                    member.nar_hash,
                    nar_size,
                    layer_digest.to_string(),
                    member.direct
                ]
                .to_vec(),
            )
            .expecting(1),
        );
    }
    for evidence in &root.evidence {
        anyhow::ensure!(
            matches!(
                evidence.kind.as_str(),
                "closure"
                    | "abilities"
                    | "sbom"
                    | "source"
                    | "license"
                    | "provenance"
                    | "deployment"
                    | "signature"
            ),
            "signed container evidence kind is invalid"
        );
        let digest = aos_oci_types::Sha256Digest::parse(&evidence.digest)
            .context("signed container evidence digest is malformed")?;
        let media_type = aos_oci_types::MediaType::parse(&evidence.media_type)
            .context("signed container evidence media type is malformed")?;
        let referrer_digest = aos_oci_types::Sha256Digest::parse(&evidence.referrer_digest)
            .context("signed container evidence referrer digest is malformed")?;
        statements.push(
            Statement::new(
                "INSERT INTO oci_release_evidence
                   (registry_id, repository_id, root_digest, release_tag,
                    evidence_kind, digest, media_type, verification,
                    referrer_digest)
                 SELECT ?1, repository.id, ?3, ?4, ?5, ?6, ?7, 'verified', ?8
                 FROM oci_repositories repository
                 WHERE repository.registry_id = ?1 AND repository.name = ?2
                   AND repository.lifecycle_state = 'active'",
                vals![
                    registry_id,
                    repository.as_str(),
                    index_digest.to_string(),
                    release.release_tag,
                    evidence.kind,
                    digest.to_string(),
                    media_type.as_str(),
                    referrer_digest.to_string()
                ]
                .to_vec(),
            )
            .expecting(1),
        );
    }
    for layer in &root.layers {
        let digest = aos_oci_types::Sha256Digest::parse(&layer.digest)
            .context("signed closure layer digest is malformed")?;
        let diff_id = aos_oci_types::Sha256Digest::parse(&layer.diff_id)
            .context("signed closure layer DiffID is malformed")?;
        let compressed_size = i64::try_from(layer.compressed_size)
            .context("signed closure layer compressed size exceeds int64")?;
        let uncompressed_size = i64::try_from(layer.uncompressed_size)
            .context("signed closure layer uncompressed size exceeds int64")?;
        statements.push(
            Statement::new(
                "UPDATE oci_release_layers
                 SET unpacked_byte_size = ?5, diff_id = ?6,
                     closure_group = ?7, verified_at = ?8
                 WHERE registry_id = ?1 AND root_digest = ?3 AND digest = ?4
                   AND compressed_byte_size = ?9
                   AND repository_id = (SELECT id FROM oci_repositories
                     WHERE registry_id = ?1 AND name = ?2
                       AND lifecycle_state = 'active')",
                vals![
                    registry_id,
                    repository.as_str(),
                    index_digest.to_string(),
                    digest.to_string(),
                    uncompressed_size,
                    diff_id.to_string(),
                    layer.name,
                    created_at,
                    compressed_size
                ]
                .to_vec(),
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "UPDATE oci_repositories SET updated_at = updated_at
                 WHERE registry_id = ?1 AND name = ?2
                   AND lifecycle_state = 'active'
                   AND EXISTS (SELECT 1 FROM oci_release_layers projected
                     WHERE projected.repository_id = oci_repositories.id
                       AND projected.root_digest = ?3 AND projected.digest = ?4
                       AND projected.compressed_byte_size = ?5
                       AND projected.unpacked_byte_size = ?6
                       AND projected.diff_id = ?7
                       AND projected.closure_group = ?8)",
                vals![
                    registry_id,
                    repository.as_str(),
                    index_digest.to_string(),
                    digest.to_string(),
                    compressed_size,
                    uncompressed_size,
                    diff_id.to_string(),
                    layer.name
                ]
                .to_vec(),
            )
            .expecting(1),
        );
    }
    statements.push(
        Statement::new(
            "UPDATE oci_image_config_projections
             SET compressed_byte_size = (SELECT COALESCE(SUM(compressed_byte_size), 0)
                   FROM oci_release_layers layer
                   WHERE layer.repository_id = oci_image_config_projections.repository_id
                     AND layer.root_digest = oci_image_config_projections.root_digest
                     AND layer.manifest_digest = oci_image_config_projections.manifest_digest)
                   + (SELECT byte_size FROM oci_blobs config
                       WHERE config.registry_id = oci_image_config_projections.registry_id
                         AND config.digest = oci_image_config_projections.config_digest),
                 unpacked_byte_size = (SELECT COALESCE(SUM(unpacked_byte_size), 0)
                   FROM oci_release_layers layer
                   WHERE layer.repository_id = oci_image_config_projections.repository_id
                     AND layer.root_digest = oci_image_config_projections.root_digest
                     AND layer.manifest_digest = oci_image_config_projections.manifest_digest),
                 verified_at = ?4
             WHERE registry_id = ?1 AND root_digest = ?3
               AND repository_id = (SELECT id FROM oci_repositories
                 WHERE registry_id = ?1 AND name = ?2 AND lifecycle_state = 'active')",
            vals![
                registry_id,
                repository.as_str(),
                index_digest.to_string(),
                created_at
            ]
            .to_vec(),
        )
        .unchecked(),
    );
    for descriptor in &root.required_descriptors {
        statements.push(oci_release_descriptor_placement_guard(
            registry_id,
            repository.as_str(),
            descriptor,
        )?);
    }
    Ok(statements)
}

fn oci_release_placement_fence_statements(
    root: &ContainerReleaseRootSnapshot,
    registry_id: i64,
    placement_id: i64,
) -> Result<Vec<CheckedStatement>> {
    let descriptor = root
        .required_descriptors
        .first()
        .context("signed container release has no required descriptor placement")?;
    Ok(vec![
        Statement::new(
            "UPDATE surface_placements SET updated_at = updated_at
             WHERE id = ?1 AND registry_id = ?2 AND resource_version = ?3",
            vals![
                placement_id,
                registry_id,
                descriptor.placement_resource_version
            ]
            .to_vec(),
        )
        .expecting(1),
        Statement::new(
            "UPDATE surface_placement_observations SET observed_at = observed_at
             WHERE placement_id = ?1 AND observation_version = ?2
               AND state = 'ready' AND completeness = 'complete'",
            vals![placement_id, descriptor.placement_observation_version].to_vec(),
        )
        .expecting(1),
    ])
}

pub(crate) fn validate_container_release_descriptor_snapshot(
    root: &ContainerReleaseRootSnapshot,
    placement_id: i64,
) -> Result<()> {
    let index_digest = aos_oci_types::Sha256Digest::parse(&root.index_digest)
        .context("signed container release index digest is malformed")?;
    let mut digests = std::collections::BTreeSet::new();
    let mut roles = std::collections::BTreeMap::<ContainerReleaseDescriptorRole, usize>::new();
    let mut placement_fence = None;

    for descriptor in &root.required_descriptors {
        let digest = aos_oci_types::Sha256Digest::parse(&descriptor.digest)
            .context("signed container descriptor digest is malformed")?;
        let media_type = aos_oci_types::MediaType::parse(&descriptor.media_type)
            .context("signed container descriptor media type is malformed")?;
        anyhow::ensure!(
            descriptor.byte_size > 0,
            "signed container descriptor is empty"
        );
        anyhow::ensure!(
            descriptor.surface_object_id > 0
                && descriptor.object_resource_version > 0
                && descriptor.placement_resource_version > 0
                && descriptor.placement_observation_version > 0
                && descriptor.observed_inventory_generation > 0
                && descriptor.observed_at > 0
                && !descriptor.strong_etag.is_empty(),
            "signed container descriptor placement fence is malformed"
        );
        anyhow::ensure!(
            descriptor.placement_id == placement_id,
            "signed container descriptor was observed on a different placement"
        );
        anyhow::ensure!(
            digests.insert(digest),
            "signed container descriptor snapshot repeats digest {digest}"
        );
        *roles.entry(descriptor.role).or_default() += 1;

        let fence = (
            descriptor.placement_id,
            descriptor.placement_resource_version,
            descriptor.placement_observation_version,
        );
        if let Some(expected) = placement_fence {
            anyhow::ensure!(
                fence == expected,
                "signed container descriptor observations cross a placement revision"
            );
        } else {
            placement_fence = Some(fence);
        }

        match descriptor.role {
            ContainerReleaseDescriptorRole::Index => anyhow::ensure!(
                digest == index_digest
                    && media_type == aos_oci_types::MediaType::OciImageIndex
                    && descriptor.byte_size == root.index_size,
                "signed container index placement conflicts with its release root"
            ),
            ContainerReleaseDescriptorRole::PlatformManifest
            | ContainerReleaseDescriptorRole::NixClosure
            | ContainerReleaseDescriptorRole::Abilities
            | ContainerReleaseDescriptorRole::Sbom
            | ContainerReleaseDescriptorRole::Source
            | ContainerReleaseDescriptorRole::License
            | ContainerReleaseDescriptorRole::Provenance
            | ContainerReleaseDescriptorRole::Deployment
            | ContainerReleaseDescriptorRole::Signature => anyhow::ensure!(
                media_type == aos_oci_types::MediaType::OciImageManifest,
                "signed container required descriptor is not an OCI image manifest"
            ),
        }
    }

    anyhow::ensure!(
        roles.get(&ContainerReleaseDescriptorRole::Index) == Some(&1),
        "signed container descriptor snapshot requires exactly one index"
    );
    let platform_count = roles
        .get(&ContainerReleaseDescriptorRole::PlatformManifest)
        .copied()
        .unwrap_or_default();
    anyhow::ensure!(
        (1..=aos_oci_types::limits::MAX_PLATFORMS_PER_INDEX).contains(&platform_count),
        "signed container descriptor snapshot has an invalid platform count"
    );
    for role in [
        ContainerReleaseDescriptorRole::NixClosure,
        ContainerReleaseDescriptorRole::Sbom,
        ContainerReleaseDescriptorRole::Source,
        ContainerReleaseDescriptorRole::License,
        ContainerReleaseDescriptorRole::Provenance,
        ContainerReleaseDescriptorRole::Signature,
    ] {
        anyhow::ensure!(
            roles.get(&role) == Some(&1),
            "signed container descriptor snapshot has an incomplete evidence set"
        );
    }
    anyhow::ensure!(
        roles
            .get(&ContainerReleaseDescriptorRole::Abilities)
            .copied()
            .unwrap_or_default()
            <= 1,
        "signed container descriptor snapshot repeats static ability evidence"
    );
    anyhow::ensure!(
        roles
            .get(&ContainerReleaseDescriptorRole::Deployment)
            .copied()
            .unwrap_or_default()
            <= 1,
        "signed container descriptor snapshot repeats native deployment evidence"
    );
    Ok(())
}

fn oci_release_descriptor_placement_guard(
    registry_id: i64,
    repository: &str,
    descriptor: &VerifiedContainerReleaseDescriptor,
) -> Result<CheckedStatement> {
    let digest = aos_oci_types::Sha256Digest::parse(&descriptor.digest)
        .context("signed container descriptor digest is malformed")?;
    let media_type = aos_oci_types::MediaType::parse(&descriptor.media_type)
        .context("signed container descriptor media type is malformed")?;
    let byte_size = i64::try_from(descriptor.byte_size)
        .context("signed container descriptor size exceeds int64")?;

    Ok(Statement::new(
        "UPDATE object_placements SET observed_at = observed_at
         WHERE surface_object_id = ?1 AND placement_id = ?2
           AND registry_id = ?3 AND state = 'present'
           AND observed_hash = ?4 AND observed_size = ?5
           AND etag = ?6
           AND observed_inventory_generation = ?7
           AND observed_at = ?8
           AND catalog_object_resource_version = ?9
           AND EXISTS (
             SELECT 1
             FROM oci_repositories repository
             JOIN oci_repository_objects link
               ON link.repository_id = repository.id
              AND link.registry_id = repository.registry_id
             JOIN oci_manifests manifest
               ON manifest.registry_id = link.registry_id
              AND manifest.digest = link.digest
             JOIN oci_blobs blob
               ON blob.registry_id = link.registry_id
              AND blob.digest = link.digest
             JOIN surface_objects object
               ON object.id = blob.surface_object_id
              AND object.registry_id = blob.registry_id
             WHERE repository.registry_id = ?3
               AND repository.name = ?10
               AND repository.lifecycle_state = 'active'
               AND link.digest = ?11 AND link.object_kind = 'manifest'
               AND manifest.media_type = ?12 AND manifest.byte_size = ?5
               AND link.media_type = ?12 AND blob.byte_size = ?5
               AND blob.lifecycle_state = 'active'
               AND object.id = ?1 AND object.object_kind = 'immutable'
               AND object.lifecycle_state = 'active'
               AND object.content_hash = ?4 AND object.size = ?5
               AND object.resource_version = ?9)",
        vals![
            descriptor.surface_object_id,
            descriptor.placement_id,
            registry_id,
            digest.encoded(),
            byte_size,
            descriptor.strong_etag,
            descriptor.observed_inventory_generation,
            descriptor.observed_at,
            descriptor.object_resource_version,
            repository,
            digest.to_string(),
            media_type.as_str()
        ]
        .to_vec(),
    )
    .expecting(1))
}

struct Sha256Writer(sha2::Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Streams canonical JSON serialization directly into SHA-256 without
/// allocating an intermediate JSON byte buffer.
pub(in crate::db) fn json_sha256_hex<T: serde::Serialize + ?Sized>(value: &T) -> Result<String> {
    let mut writer = Sha256Writer(sha2::Sha256::new());
    serde_json::to_writer(&mut writer, value)?;
    Ok(hex::encode(writer.0.finalize()))
}

// All digest structs below declare fields in strict ASCII alphabetical order
// so streaming `serde_json::to_writer` emits bytes identical to
// `serde_json::json!({...})` (`Value::Object(BTreeMap)`).
#[derive(serde::Serialize)]
struct ReleaseDigestEntry<'a> {
    commit_oid: &'a str,
    pack_present: bool,
    semver: &'a str,
    signer: Option<&'a str>,
    tag_oid: &'a str,
    tagged_at: Option<i64>,
}

#[derive(serde::Serialize)]
struct ArtifactDigestEntry<'a> {
    artifact_kind: &'a str,
    package_name: &'a str,
    package_version: &'a str,
    platform: &'a str,
    store_hash: &'a str,
    store_path: &'a str,
}

#[derive(serde::Serialize)]
struct RequiredDescriptorDigestEntry<'a> {
    byte_size: u64,
    digest: &'a str,
    media_type: &'a str,
    object_resource_version: i64,
    observed_at: i64,
    observed_inventory_generation: i64,
    placement_id: i64,
    placement_observation_version: i64,
    placement_resource_version: i64,
    role: &'a str,
    strong_etag: &'a str,
    surface_object_id: i64,
}

#[derive(serde::Serialize)]
struct ContainerReleaseDigestEntry<'a> {
    catalog_digest: &'a str,
    closure_members: serde_json::Value,
    container_name: &'a str,
    evidence: serde_json::Value,
    index_digest: &'a str,
    index_media_type: &'a str,
    index_size: u64,
    layers: serde_json::Value,
    package_name: &'a str,
    repository: &'a str,
    required_descriptors: Vec<RequiredDescriptorDigestEntry<'a>>,
}

#[derive(serde::Serialize)]
struct ReleaseArtifactsDigestEntry<'a> {
    artifacts: Vec<ArtifactDigestEntry<'a>>,
    container_release: Option<ContainerReleaseDigestEntry<'a>>,
    manifest_digest: &'a str,
    release_tag: &'a str,
    source_commit: &'a str,
    verified_tag_oid: &'a str,
}

#[derive(serde::Serialize)]
struct ReleaseImageDigestEntry<'a> {
    delivery: serde_json::Value,
    format: &'a str,
    package: &'a str,
    platform: &'a str,
    release: &'a str,
}

#[derive(serde::Serialize)]
struct ReleaseImageCatalogDigestEntry<'a> {
    catalog_digest: &'a str,
    images: Vec<ReleaseImageDigestEntry<'a>>,
    release_tag: &'a str,
    source_commit: &'a str,
    verified_tag_oid: &'a str,
}

#[derive(serde::Serialize)]
struct ChannelDigestEntry<'a> {
    frontier: Option<&'a str>,
    name: &'a str,
    partitions: &'a [Option<String>],
}

#[derive(serde::Serialize)]
struct SnapshotDigestDocument<'a> {
    cache_stack: Option<&'a str>,
    caches: &'a [(String, u32)],
    channels: Vec<ChannelDigestEntry<'a>>,
    commit: &'a str,
    description: Option<&'a str>,
    name: &'a str,
    packages: String,
    public_catalog_commit: Option<&'a str>,
    public_catalog_release: Option<&'a str>,
    readme: Option<&'a str>,
    refs_digest: Option<&'a str>,
    release_artifacts: Vec<ReleaseArtifactsDigestEntry<'a>>,
    release_images: Vec<ReleaseImageCatalogDigestEntry<'a>>,
    releases: Vec<ReleaseDigestEntry<'a>>,
    roster: &'a [(String, String, String)],
}

/// Computes the immutable identity of every retention-relevant index row.
fn index_snapshot_digest(snapshot: &IndexSnapshot) -> Result<String> {
    let releases = snapshot
        .releases
        .iter()
        .map(|release| ReleaseDigestEntry {
            commit_oid: &release.commit_oid,
            pack_present: release.pack_present,
            semver: &release.semver,
            signer: release.signer.as_deref(),
            tag_oid: &release.tag_oid,
            tagged_at: release.tagged_at,
        })
        .collect::<Vec<_>>();
    let mut release_artifacts = Vec::with_capacity(snapshot.release_artifact_snapshots.len());
    for release in &snapshot.release_artifact_snapshots {
        let artifacts = release
            .artifacts
            .iter()
            .map(|artifact| ArtifactDigestEntry {
                artifact_kind: &artifact.artifact_kind,
                package_name: &artifact.package_name,
                package_version: &artifact.package_version,
                platform: &artifact.platform,
                store_hash: &artifact.store_hash,
                store_path: &artifact.store_path,
            })
            .collect::<Vec<_>>();
        let container_release = match &release.container_release {
            Some(root) => Some(ContainerReleaseDigestEntry {
                catalog_digest: &root.catalog_digest,
                closure_members: serde_json::to_value(&root.closure_members)?,
                container_name: &root.container_name,
                evidence: serde_json::to_value(&root.evidence)?,
                index_digest: &root.index_digest,
                index_media_type: &root.index_media_type,
                index_size: root.index_size,
                layers: serde_json::to_value(&root.layers)?,
                package_name: &root.package_name,
                repository: &root.repository,
                required_descriptors: root
                    .required_descriptors
                    .iter()
                    .map(|descriptor| RequiredDescriptorDigestEntry {
                        byte_size: descriptor.byte_size,
                        digest: &descriptor.digest,
                        media_type: &descriptor.media_type,
                        object_resource_version: descriptor.object_resource_version,
                        observed_at: descriptor.observed_at,
                        observed_inventory_generation: descriptor.observed_inventory_generation,
                        placement_id: descriptor.placement_id,
                        placement_observation_version: descriptor.placement_observation_version,
                        placement_resource_version: descriptor.placement_resource_version,
                        role: descriptor.role.as_str(),
                        strong_etag: &descriptor.strong_etag,
                        surface_object_id: descriptor.surface_object_id,
                    })
                    .collect(),
            }),
            None => None,
        };
        release_artifacts.push(ReleaseArtifactsDigestEntry {
            artifacts,
            container_release,
            manifest_digest: &release.manifest_digest,
            release_tag: &release.release_tag,
            source_commit: &release.source_commit,
            verified_tag_oid: &release.verified_tag_oid,
        });
    }
    let mut release_images = Vec::with_capacity(snapshot.release_images.len());
    for catalog in &snapshot.release_images {
        let mut images = Vec::with_capacity(catalog.images.len());
        for image in &catalog.images {
            images.push(ReleaseImageDigestEntry {
                delivery: serde_json::to_value(&image.delivery)?,
                format: &image.format,
                package: &image.package,
                platform: &image.platform,
                release: &image.release,
            });
        }
        release_images.push(ReleaseImageCatalogDigestEntry {
            catalog_digest: &catalog.catalog_digest,
            images,
            release_tag: &catalog.release_tag,
            source_commit: &catalog.source_commit,
            verified_tag_oid: &catalog.verified_tag_oid,
        });
    }
    let channels = snapshot
        .channels
        .iter()
        .map(|channel| ChannelDigestEntry {
            frontier: channel.frontier.as_deref(),
            name: &channel.name,
            partitions: &channel.partitions,
        })
        .collect::<Vec<_>>();
    let document = SnapshotDigestDocument {
        cache_stack: snapshot.cache_stack.as_deref(),
        caches: &snapshot.caches,
        channels,
        commit: &snapshot.commit,
        description: snapshot.description.as_deref(),
        name: &snapshot.name,
        packages: format!("{:?}", snapshot.packages),
        public_catalog_commit: snapshot.public_catalog_commit.as_deref(),
        public_catalog_release: snapshot.public_catalog_release.as_deref(),
        readme: snapshot.readme.as_deref(),
        refs_digest: snapshot.refs_digest.as_deref(),
        release_artifacts,
        release_images,
        releases,
        roster: &snapshot.roster,
    };
    json_sha256_hex(&document)
}

#[derive(serde::Serialize)]
struct IncrementalDigestDocument<'a> {
    channels: Vec<ChannelDigestEntry<'a>>,
    previous: &'a str,
}

/// Extends an index identity with one complete incremental channel snapshot.
fn incremental_index_digest(previous: &str, channels: &[ChannelSummary]) -> Result<String> {
    let channels = channels
        .iter()
        .map(|channel| ChannelDigestEntry {
            frontier: channel.frontier.as_deref(),
            name: &channel.name,
            partitions: &channel.partitions,
        })
        .collect::<Vec<_>>();
    json_sha256_hex(&IncrementalDigestDocument { channels, previous })
}

/// Strip C0 control characters (except tab) from a string destined for the
/// audit log or a structured log field.
///
/// Audit `actor_label`/`scope`/`detail` and similar fields can carry
/// caller-controlled text (token labels, package names, OIDC subjects, fetch
/// URLs). A `CR`/`LF` or other C0 control embedded in that text could forge or
/// corrupt a log line (log injection) or store a value that misleads an
/// operator reading the audit feed. The WebUI HTML-escapes on render, so this
/// is *not* an XSS guard — it protects log/stored integrity. `\t` (0x09) is
/// preserved as benign whitespace; every other character below `0x20` and the
/// `DEL` (0x7f) control are replaced with a single space, so the field's length
/// and word boundaries are preserved while line and field structure cannot be
/// broken.
fn sanitize_log_text(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c == '\t' {
                c
            } else if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect()
}

pub mod retention_prune;

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;

mod queries;

#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "test-fixtures")))]
pub mod fixtures;

mod records;
pub use records::*;

// Shared by production initialization and trusted disposable schema compilation.
pub(crate) const SCHEMA_VERSION_DDL: &str =
    "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)";

/// Identifies immutable generation-thirteen archives independently of serving DDL.
pub const SNAPSHOT_SCHEMA_IDENTITY_13: &str = "aos-hub/canonical-serving/13";

/// Identifies immutable generation-twelve archives independently of serving DDL.
pub const SNAPSHOT_SCHEMA_IDENTITY_12: &str = "aos-hub/canonical-serving/12";

/// Identifies immutable generation-eight archives independently of serving DDL.
pub const SNAPSHOT_SCHEMA_IDENTITY_8: &str = "aos-hub/canonical-serving/8";

/// Identifies genuine generation-three through generation-seven archives.
///
/// Historical verification preserves this identity; it grants no current
/// serving eligibility and never selects an automatic live upgrade.
pub const HISTORICAL_SCHEMA_IDENTITY: &str = "aos-hub/production-baseline/1";

/// Returns the identity committed by a supported snapshot generation.
///
/// # Errors
/// Returns an error for an unsupported generation.
pub fn snapshot_schema_identity(generation: usize) -> Result<&'static str> {
    match generation {
        3..=7 => Ok(HISTORICAL_SCHEMA_IDENTITY),
        8 => Ok(SNAPSHOT_SCHEMA_IDENTITY_8),
        12 => Ok(SNAPSHOT_SCHEMA_IDENTITY_12),
        13 => Ok(SNAPSHOT_SCHEMA_IDENTITY_13),
        16 => Ok("aos-hub/canonical-serving/16"),
        25 => Ok("aos-hub/canonical-serving/25"),
        27 => Ok("aos-hub/canonical-serving/27"),
        28 => Ok("aos-hub/canonical-serving/28"),
        29 => Ok("aos-hub/canonical-serving/29"),
        30 => Ok("aos-hub/canonical-serving/30"),
        31 => Ok("aos-hub/canonical-serving/31"),
        32 => Ok("aos-hub/canonical-serving/32"),
        33 => Ok("aos-hub/canonical-serving/33"),
        34 => Ok("aos-hub/canonical-serving/34"),
        35 => Ok(SCHEMA_IDENTITY),
        _ => anyhow::bail!("unsupported snapshot schema generation"),
    }
}

pub use direct_upload::*;

pub use mirror_imports::*;

pub use registry_accounting::SurfaceObjectUsageRecord;

pub use storage_authority::*;

pub use binding_identity::BindingIdentityReservation;

pub use binding_identity::{
    validate_binding_identity_plan_confirmation, validate_binding_identity_snapshot_history,
};
pub use direct_target::{DirectPresenceProvenance, validate_direct_presence_provenance};
pub use native_direct_upload::{
    NativeDirectUploadRecord, native_direct_upload_journal_blocks_reap,
};
