# Conformance: authorization and identity

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Item numbers are not contiguous: a number whose decision the code already
follows is listed under
[Conforming or deliberately kept](#conforming-or-deliberately-kept) and has
no entry.

## The request gate

### IAM-1 The request gate is several reads

- **Requires.** The gate decides from one snapshot of the credential, the
  owner's incarnation, the scope ancestry with organization status, and the
  memberships.
- **Code today.** `require_permission` is a sequence of separate reads
  (token revalidation, the authorization context, the current principal, the
  effective scopes, the decision) ending in a second read of the current
  principal
  (`crates/hub/aos-hub-service/src/service/operations/identity/authorization_mutations.rs:134-203`).
- **Status.** confirmed.
- **Consequence.** The trailing re-check closes the delete-and-recreate case.
  The context read and the membership read can still come from different
  states, for example a registry reparented away and the caller then granted
  on its old parent. `split_read_admits_recycled` is a counterexample to the
  two-read shape without the re-check, not to today's code.
- **Support.** `gate_sound`, `admit_sound`; counterexamples
  `split_read_admits_recycled`, `stale_context_admits_on_old_ancestry`.
- **Kind.** correctness.

### IAM-2 Memberships do not record the incarnation they were granted to

- **Requires.** A membership records the incarnation of the principal it was
  granted to, and the gate counts only memberships of the owner's current
  incarnation.
- **Code today.** `memberships` has no principal foreign key and no
  incarnation. `delete_user` deletes the user's membership rows in its batch
  (`crates/hub/aos-hub-db/src/db/queries/identity/principals_mutations.rs:538`).
  Service-account memberships are reported to be cleaned up at organization
  purge (`organizations_mutations.rs`, about lines 284-301).
- **Status.** confirmed for users; reported for service accounts.
- **Consequence.** A membership row that outlives its principal is inherited
  by the next principal to receive the numeric identifier. Today that
  depends on every deletion path removing the rows.
- **Support.** `recreated_principal_starts_empty`,
  `recycled_id_never_inherits`, `no_stale_membership`; vector
  `iam-gate/recycled-principal-id-never-inherits`.
- **Kind.** correctness.

### IAM-3 Token live authority filtering still evaluates against token scope on some paths

- **Requires.** A credential confers a permission exactly when its claims,
  its stored permissions, and its owner's current grants at the request
  target all do. Losing one grant narrows it.
- **Code today.** `Claims::matches_token_auth`
  (`crates/hub/aos-hub-model/src/auth/jwt.rs:125-144`) now checks that the
  JWT's permission set is a non-empty subset of the parent token's live
  authority rather than requiring set equality, so minted JWTs survive
  partial grant loss. `live_token_auth_by_id`
  (`crates/hub/aos-hub-db/src/db/queries/identity/tokens_helpers.rs:133-195`)
  also preserves permissions justified on descendant scopes of the token's
  scope so refresh families survive org-level grant removal when child-scope
  grants remain. The remaining gap is that live token filtering still
  evaluates against the token's scope tree rather than per request target at
  authorization time, and callers that receive an empty effective set still
  treat the token as unusable instead of narrowing purely at each target.
- **Status.** confirmed.
- **Consequence.** Losing an unrelated grant no longer voids a minted JWT or
  kills a refresh family when descendant grants remain, but per-target
  evaluation is still split between token-scope filtering and target-scope
  `allow`.
- **Support.** `authorize_within_grants`, `authorize_mono`,
  `authorize_survives_unrelated_loss`, `authorize_lost_with_grant`;
  counterexample `exactMatch_drops_unrelated`; vectors
  `iam-allow/token-narrows-after-grant-loss`,
  `iam-gate/partial-grant-loss-keeps-read`.
- **Kind.** correctness.

## Memberships, owners, and scopes

### IAM-8 Guard versions remain per-scope rather than one instance-wide counter

- **Requires.** Every write to an organization's memberships or lifecycle
  phase compares and replaces one guard version drawn from an instance-wide
  counter, and checks that a human owner remains afterwards. Membership
  writes at any scope beneath the organization advance it too, because the
  minting rule reads them.
- **Code today.** `delete_user`
  (`crates/hub/aos-hub-db/src/db/queries/identity/principals_mutations.rs:428-561`),
  `delete_service_account`
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/projects_mutations.rs:373-438`),
  `soft_delete_org`
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/organizations_mutations.rs:214`),
  `restore_org` (`organizations_mutations.rs:256-276`), and `hard_purge_org`
  (`organizations_mutations.rs:339-478`, including external scopes held by
  purged service accounts) now bump `authorization_scopes.owner_guard_version`
  across all affected scopes. The remaining gap is that `owner_guard_version`
  is still a per-scope `+1` counter rather than one instance-wide monotonic
  counter.
- **Status.** confirmed.
- **Consequence.** Membership and organization lifecycle writes now advance
  scope guard versions, but a purged-and-reused organization ID would restart
  its scope counter instead of continuing from an instance-wide monotonic
  sequence.
- **Support.** `guard_fences`, `rows_run`, `org_write_is_fenced`,
  `owners_agree`; counterexample `unfenced_double_revoke`; vectors
  `iam-owners/concurrent-revokes-second-fenced`,
  `iam-owners/reused-org-id-stale-guard-refused`.
- **Kind.** correctness.

### IAM-20 There is no scope move

- **Requires.** A project, registry, or cache can be moved under another
  parent of the same organization. The move rewrites the ancestor closure of
  the whole subtree in the moving transaction, and the gate reads the
  closure in the same snapshot as the memberships.
- **Code today.** No reparent operation exists; a search of
  `crates/hub/aos-hub-service/src/service/operations` and
  `crates/hub/aos-hub-db/src/db/queries` found none. The closure is stored in
  `authorization_scope_ancestors` beside `parent_scope_key`, and the loader
  validates the closure against the parent graph
  (`crates/hub/aos-hub-db/src/db/queries/runtime/authorization.rs:13-60`), so
  a partial rewrite would be detected at load and fail closed.
- **Status.** confirmed for the loader; the absence of the operation rests on
  the search.
- **Consequence.** Nothing is broken today. An implementation of the move
  that rewrites only the moved scope's row, or a gate that reuses a closure
  loaded before the move, keeps a grant on the old parent in force.
- **Support.** `closure_after_move`, `no_mixed_ancestry`,
  `grant_on_old_ancestor_stops`, `gate_outside_unchanged`; counterexamples
  `lazy_move_keeps_old_grant`, `stale_context_admits_on_old_ancestry`;
  vectors `iam-reparent/move-rewrites-descendants`,
  `iam-reparent/move-takes-effect-at-commit`.
- **Kind.** design change.

## Credentials and their rows

### IAM-12 OIDC flow completion still splits artifact consumption from session creation

- **Requires.** Consuming an artifact and performing its effect are one
  step, with expiry and binding in the guard.
- **Code today.** Invitations consume and grant in one batch, and magic-link
  consumption and session creation now commit atomically in
  `consume_magic_link_and_create_session`
  (`crates/hub/aos-hub-db/src/db/queries/topology/credentials_mutations.rs:286`,
  called from
  `crates/hub/aos-hub-service/src/web/console/handlers/magic_logout.rs:102`).
  The remaining gap is that `take_oidc_flow` (`credentials_mutations.rs`,
  `DELETE ... RETURNING` with expiry check) still runs in a separate statement
  from session creation during OIDC callback completion.
- **Status.** confirmed for magic links and `take_oidc_flow`; reported for
  OIDC session insertion.
- **Consequence.** Magic-link sign-ins can no longer strand a spent link
  without a session, while a crash between `take_oidc_flow` and OIDC session
  creation still requires starting OIDC sign-in again.
- **Support.** `consumed_at_most_once`, `consumed_iff_effect`,
  `consume_before_expiry`, `consumption_needs_live_artifact`; counterexample
  `split_consumption_strands`; vectors
  `iam-credentials/split-invitation-acceptance-scenario`,
  `iam-identity/sign-in-link-creates-session`.
- **Kind.** lifetime.

### IAM-33 Principal and credential cascades are hardened but protocol-to-identity coupling is still partial

- **Requires.** A transaction that makes an identity row unusable (a
  credential revoked, a principal deleted, an organization purged) also
  revokes the refresh families, ends the sessions, denies the device grants,
  cancels the artifacts, and retires the access tokens that depended on it,
  selecting them by owner or by credential in the batch itself. A statement
  batch that ends a protocol row (reuse detection, expiry pruning, logout,
  collection, consumption, retirement) also ends the identity row.
  Organization soft delete and membership removal end no rows: the gate
  denies at each use, and the rows end at purge or at principal deletion.
- **Code today.** `delete_service_account`
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/projects_mutations.rs:373-438`)
  now cascades in-batch to `tokens`, `refresh_token_families`, and
  `device_codes`; `delete_user`
  (`crates/hub/aos-hub-db/src/db/queries/identity/principals_mutations.rs:428-561`)
  now invalidates pending `magic_links`, `webauthn_challenges`, and
  `invitations` alongside sessions, tokens, and refresh families; and
  `revoke_token`
  (`crates/hub/aos-hub-db/src/db/queries/identity/tokens_mutations.rs:466-496`)
  atomically revokes `refresh_token_families` and denies uncollected
  `device_codes`. Expired and revoked tokens and refresh families are also
  pruned in FK order (`IAM-17`, now conforming under
  [Conforming or deliberately kept](#conforming-or-deliberately-kept)). The
  remaining gap is that not every protocol-side exit (such as org hard purge
  across every artifact class) has been uniformly verified to couple identity
  and protocol rows in one batch.
- **Status.** confirmed for user deletion, service-account deletion, and
  token revocation; reported for remaining protocol-side exits.
- **Consequence.** Principal deletion and token revocation now cascade across
  tokens, refresh families, device codes, sessions, and pending artifacts,
  closing the major uncoupled-credential paths; full bidirectional coupling
  across all purge/prune paths remains to be verified.
- **Support.** `coupled`, `refused_family_never_rotates`, `session_backed`,
  `collectable_grant_open`, `standing_token_usable`,
  `deletion_ends_every_row`, `deleted_principal_ends_everything`;
  counterexample `uncoupled_rotates_refused_family`; vectors
  `iam-joined/revoked-credential-ends-linked-rows`,
  `iam-joined/deleted-principal-ends-every-row`,
  `iam-joined/purged-org-ends-its-credentials`,
  `iam-joined/protocol-ends-row-only-with-identity`,
  `iam-joined/uncoupled-product-rotates-refused-family`.
- **Kind.** correctness.

### IAM-36 Passkey ceremonies are atomic, while owner_incarnation and deleted-counter retention remain open

- **Requires.** A registration and an assertion each consume a pending,
  unexpired WebAuthn challenge, write the counter, and (for an assertion)
  create the session of the passkey's own user in one transaction. A passkey
  is recorded with its user's incarnation, which is compared at every
  assertion. A removed passkey keeps its counter row, so the same credential
  identifier cannot be registered again from zero.
- **Code today.** `webauthn_credential_by_id`
  (`crates/hub/aos-hub-db/src/db/queries/topology/credentials_reads.rs:14-24`)
  now enforces `u.deleted_at IS NULL`, and `complete_webauthn_registration`
  (`credentials_mutations.rs:120`) and `complete_webauthn_assertion`
  (`credentials_mutations.rs:209`), called by `finish_registration` and
  `finish_assertion` (`crates/hub/aos-hub-service/src/auth/webauthn.rs:710`,
  `:770`, `:882`, `:929`), now commit challenge consumption, monotonic
  `sign_count` CAS, and session creation atomically in single checked batches.
  The remaining gap is that `webauthn_credentials`
  (`crates/hub/aos-hub-db/src/db/schema.sql:443-453`) still has no
  `owner_incarnation` column, and `delete_webauthn_credential`
  (`credentials_mutations.rs:52-61`) still hard-deletes the row instead of
  retaining its counter.
- **Status.** confirmed.
- **Consequence.** Challenge replay across split transactions, stranded
  ceremonies, and assertions by soft-deleted users are closed; re-registering
  a deleted passkey from counter zero and guarding against recycled user IDs
  via `owner_incarnation` remain open.
- **Support.** `replayed_assertion_refused`, `ceremony_consumes_challenge`,
  `reused_challenge_refused`, `expired_challenge_refused`,
  `assertion_signs_in_owner`, `removed_passkey_refused`,
  `counterless_replay_stopped_by_challenge`; vectors
  `iam-joined/passkey-ceremony-consumes-challenge`,
  `iam-joined/passkey-belongs-to-one-incarnation`,
  `iam-joined/challenge-expires-and-prunes`.
- **Kind.** correctness.

## Sign-in, policy, and operations

### IAM-23 Password attempts are not counted and nothing locks

- **Requires.** A failed attempt is reserved in the account's counter before
  the hash is evaluated. After 10 failures the account refuses every
  password attempt for 900 seconds. A magic link always signs in and clears
  the count. A password change ends every other session and a reset ends
  them all.
- **Code today.** There is no lockout; a search of
  `crates/hub/aos-hub-service/src/auth` and `crates/hub/aos-hub-model/src/auth`
  for lock and attempt counters found none. Hashing is Argon2
  (`hash_password`, `verify_password` in
  `crates/hub/aos-hub-model/src/auth/password.rs`, confirmed). Whether the
  password-change path calls `revoke_all_user_sessions` is unconfirmed.
- **Status.** confirmed for the hash; the absence of a lockout rests on the
  search; reported for session ending.
- **Consequence.** The number of guesses evaluated against a password is
  unbounded by this protocol. The limit and the period are choices of the
  specification.
- **Support.** `guesses_bounded`, `locked_refuses`,
  `lockout_never_permanent`, `lock_ages_out`, `stale_ticket_never_signs_in`,
  `change_ends_other_sessions`, `reset_ends_all_sessions`; counterexample
  `count_after_exceeds_limit`; vectors
  `iam-password/parallel-attempts-reserved-first`,
  `iam-password/magic-link-recovers-locked-account`.
- **Kind.** design change.

### IAM-25 One audit record per identity transaction is not established

- **Requires.** Every identity transaction appends exactly one audit record
  in that transaction, a refused transaction writes nothing, and the log is
  append-only.
- **Code today.** Not traced for every operation.
- **Status.** reported.
- **Consequence.** An identity change with no record, or a record of a
  change that did not commit.
- **Support.** `audit_one_per_step`, `audit_append_only`,
  `refused_writes_nothing`, `silent_run_changes_nothing`; vector
  `iam-identity/audit-one-record-per-accepted-step`.
- **Kind.** design change.

### IAM-26 Restore has no revocation log outside the database

- **Requires.** Retiring a credential, a principal incarnation, or a
  membership grant appends its identifier to an append-only log outside the
  database, in the step that removes the row. The database counts the
  entries it has applied. A database that has not applied the whole log
  accepts no credential and commits no identity write until it has.
  Identifiers come from a counter a restore does not rewind. Sessions and
  other transient authentication state are restored empty.
- **Code today.** No revocation epoch or external log was found; a search
  for `epoch` and `revocation` under `crates/hub/aos-hub-db/src/db` and
  `crates/hub/aos-hub-service/src` found none.
- **Status.** reported. The absence rests on the search. See also
  [LIFE-14](lifecycle.md#life-14-restore-resurrects-revoked-credentials).
- **Consequence.** A database restored from a backup accepts every
  credential, membership, and session revoked or deleted after the backup
  was taken.
- **Support.** `accepted_not_retired`, `retired_never_accepted`,
  `deleted_principal_no_access`, `restore_refuses_until_sync`,
  `restore_empties_transient`, `sync_restores_service`; counterexamples
  `epoch_in_database_accepts_revoked`, `restored_session_returns`; vectors
  `iam-restore/revoked-then-restored`,
  `iam-restore/restore-behind-refuses-everything`,
  `iam-restore/transient-state-restored-empty`.
- **Kind.** correctness.

### IAM-27 The claims format is one constant

- **Requires.** A JWT is decoded with the codec of the version it names. A
  replica accepts a set of versions. The minted version changes only when
  every serving replica accepts the new one, and a replica drops a version
  only when every JWT minted in it expired more than the skew bound ago by
  its own clock.
- **Code today.** One constant, `AUTHORIZATION_CLAIMS_VERSION =
  "stable-scope-2"` (`crates/hub/aos-hub-model/src/auth/jwt.rs:72`), is
  minted at line 292 and required to match exactly at line 316.
- **Status.** confirmed.
- **Consequence.** The code fails closed, which is safe. During a rolling
  deploy that changes the constant, old replicas refuse new JWTs and new
  replicas refuse old ones: an avoidable outage for every client holding a
  bearer.
- **Support.** `read_minted_exact`, `mixed_fleet_fails_closed`,
  `fresh_jwt_read_everywhere`, `valid_jwt_stays_readable`,
  `forgotten_expired_everywhere`; counterexamples
  `replacing_release_drops_tokens`, `early_switch_refuses_fresh`,
  `early_forget_drops_valid_jwt`; vectors `iam-claims/rolling-upgrade`,
  `iam-claims/mixed-fleet-fails-closed`, `iam-claims/early-forget-refused`.
- **Kind.** design change.

## Conforming or deliberately kept

These decisions of the specification match the code, or keep a behavior of
the code on purpose. They are listed so that their numbers are accounted
for.

- **Route admission checks live credential provenance** (IAM-4). `hub_auth`
  route admission calls `require_live_claims`
  (`crates/hub/aos-hub-service/src/connect.rs:1243-1301`,
  `crates/hub/aos-hub-service/src/service/operations/identity/authorization_mutations.rs:59-74`,
  confirmed), which verifies live provenance and the current authenticated
  actor rather than checking the JWT signature alone.
- **Only human owners satisfy the last-owner rule** (IAM-9). The code's guard
  is reported to count live human owners. Vector
  `iam-owners/service-account-owner-does-not-count`.
- **Egress nonces wait out skew before pruning and cap expiry** (IAM-10).
  `admit_egress_request` enforces `EGRESS_NONCE_MAX_LIFETIME_SECS = 90` and
  retains nonces for `EGRESS_NONCE_SKEW_GRACE_SECS = 30` past `expires_at`
  before pruning (`crates/hub/aos-hub-db/src/db/egress_nonce.rs:20-92`,
  confirmed).
- **Passkey signature counters update by compare-and-swap** (IAM-11).
  `update_credential_sign_count` guards `WHERE id = ?1 AND (sign_count < ?2
  OR (sign_count = 0 AND ?2 = 0))` and `finish_assertion` rejects a failed
  CAS as a possible cloned authenticator
  (`crates/hub/aos-hub-db/src/db/queries/topology/credentials_mutations.rs:77-92`,
  `crates/hub/aos-hub-service/src/auth/webauthn.rs:899-907`, confirmed).
- **A lost refresh reply is treated as reuse** (IAM-14) and **a lost
  device-delivery reply burns the grant** (IAM-15). Both are reported to
  match the code and are kept deliberately; the exit is a new login.
- **Session last-seen timestamps never move backwards** (IAM-16). The
  bookkeeping update requires `(last_seen_at IS NULL OR last_seen_at < ?2)`
  and checks live session and user incarnation
  (`crates/hub/aos-hub-db/src/db/queries/identity/sessions_helpers.rs:61-79`,
  confirmed).
- **Lifetimes** (IAM-18). The values in `Hub.Iam.Timing.standard` were read
  from the code, except the 30 second skew margin, which is a choice of the
  specification, and the nonce window, the device poll interval, and the
  login token lifetime, which are reported.
- **Credential identifiers are never reissued** (IAM-21, IAM-29). The model
  issues them in increasing order; the code is reported to use random
  identifiers, which gives the same consequence. Theorem
  `pruned_id_never_admits`.
- **Expiry is checked with no leeway** (IAM-28). The code enforces `exp`
  strictly (`crates/hub/aos-hub-model/src/auth/jwt.rs`, near line 316,
  confirmed), as `Hub.Iam.Reuse.signatureOnly` does.
- **The minting rule and SQL fencing** (IAM-30, formerly `IAM-34`, confirmed).
  `authorize_access_token_issue` makes the same three checks as
  `Hub.Iam.Minting.mayMint` (and all 10 vectors of `iam-mint.json` replay in
  `crates/hub/aos-hub-model/tests/formal_conformance_vectors.rs`),
  `create_token_fenced_with_minter`
  (`crates/hub/aos-hub-db/src/db/queries/identity/tokens_mutations.rs:249-388`)
  fences both owner and minter liveness/incarnation and `owner_guard_version`
  at token insertion time, and `poll_device` (`tokens_mutations.rs:1102`,
  `:1215`, `:1312-1322`) fences device token delivery with ancestor
  `owner_guard_version` predicates snapshotted before `live_token_auth_by_id`.
  (Per-scope vs instance-wide guard counter remains tracked in
  [IAM-8](#iam-8-guard-versions-remain-per-scope-rather-than-one-instance-wide-counter).)
- **Atomic human-owned organization creation and owner-checked restoration**
  (formerly `IAM-5` and `IAM-6`, confirmed). `create_org_with_owner`
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/organizations_mutations.rs:83`)
  and `create_org_from_plan_for_owner` (`organizations_mutations.rs:773`)
  insert the organization and founder human owner atomically; control-plane
  plan and apply paths refuse non-human/ownerless org creation
  (`crates/hub/aos-hub-service/src/service/operations/tenancy/organizations_plans.rs:21`,
  `organizations_helpers.rs:71-86`); `seed.rs:205` uses
  `create_org_with_owner`; `delete_user` protects sole human owners of
  soft-deleted organizations; and `restore_org`
  (`organizations_mutations.rs:256-290`) enforces an SQL `EXISTS` live human
  owner check and bumps `owner_guard_version` (`every_org_owned`,
  `restore_owner_check_passes`).
- **Skew-aware pruning of revoked and expired tokens and refresh families**
  (formerly `IAM-17`, confirmed). `prune_expired_tokens_and_refresh_families`
  (`crates/hub/aos-hub-db/src/db/retention_prune.rs:518-589`, wired into
  `prune_retention_batch` at `:306`) prunes revoked and expired
  `refresh_token_families` strictly past `RETENTION_CLOCK_SKEW_GRACE_SECS = 300`
  (preserving consumed refresh tokens of live families) before parent `tokens`
  in FK order (`prune_only_dead`, `credential_row_can_be_pruned`,
  `family_row_can_be_pruned`). External restore-safe revocation horizons
  remain tracked under
  [LIFE-18](lifecycle.md#life-18-revocation-records-have-no-external-log-or-restore-horizon).
- **Per-owner organization cap on all owner grants and capturing-owner SSO
  magic-link recovery** (formerly `IAM-24`, confirmed). Organization creation
  and all non-creation owner grants (`set_membership_role_owner_safe`,
  `replace_membership_if_current`, `accept_invitation_inner`, and
  `transfer_org_ownership` in
  `crates/hub/aos-hub-db/src/db/queries/identity/membership_helpers.rs:40-135`,
  `:247-346` and `membership_mutations.rs:112`, `:222`, `:360`, `:457`) lock
  the `users` row and enforce `MAX_ORGS_PER_OWNER = 50`; `user_owns_all_orgs`
  (`crates/hub/aos-hub-db/src/db/queries/identity/authentication_policy_reads.rs:111`)
  exempts capturing organization owners on magic-link login under
  `enforce_sso` (`magic_logout.rs:88-94`, `login_password.rs`,
  `owned_within_cap`, `owner_can_always_recover`).
- **OIDC role mapping preserves sole owners and selects the highest mapped
  role** (formerly `IAM-7`, confirmed). `grant_mapped_roles`
  (`crates/hub/aos-hub-service/src/auth/oidc.rs:737-820`) selects only the
  single highest-ranked mapped role per scope across multiple group claims
  and catches `is_last_owner_error` so a sole owner is never locked out of
  OIDC sign-in (`login_always_allowed`, `login_keeps_membership_when_unsafe`,
  `iam-owners/login-mapping-keeps-last-owner`).
- **Token revocation cascades to refresh families and rotation re-verifies
  in batch** (formerly `IAM-13`, confirmed). `revoke_token`
  (`crates/hub/aos-hub-db/src/db/queries/identity/tokens_mutations.rs:466-496`)
  atomically revokes `tokens`, `refresh_token_families`, and uncollected
  `device_codes`; `rotate_refresh_token` (`tokens_mutations.rs:665-780`)
  checks `revoked_at` before `consumed_at` and re-verifies the backing token,
  scope, organization, and owner incarnation inside its committing
  `checked_batch` (`revokeFamily_revokes_both`, `family_revocation_final`,
  `refused_family_never_rotates`). `deny_device` (`tokens_mutations.rs:1036`)
  also allows withdrawing uncollected approved device grants.
- **Membership ceiling enforces rank on current/revoked roles and permission
  containment on desired grants** (formerly `IAM-19`, confirmed).
  `grants_cover_rank` and `grants_cover_role`
  (`crates/hub/aos-hub-model/src/domain/iam.rs:633-662`),
  `require_membership_grant_ceiling`
  (`crates/hub/aos-hub-service/src/service/operations/topology/grants_helpers.rs:22-67`),
  `plan_cancel_invitation`
  (`crates/hub/aos-hub-service/src/service/operations/identity/membership_plans.rs:191-244`),
  and `crates/hub/aos-hub-service/src/config/mod.rs` enforce all four rules
  of `Hub.Iam.Ceiling.mayManage` (including allowing an `Admin` to demote or
  revoke a `Maintainer` while refusing to grant `Maintainer`). All 10 vectors
  of `iam-ceiling.json` replay against `aos_hub_model::domain::iam` in
  `crates/hub/aos-hub-model/tests/formal_conformance_vectors.rs`.
- **41-permission role table synchronized between Rust and Lean** (confirmed).
  `Hub.Iam.Kernel` (`formal/hub/Hub/Iam/Kernel.lean`, `roleGrants_sizes`:
  Owner 41, Admin 35, Maintainer 17, Developer 13, Viewer 10) matches
  `role_grants` in `crates/hub/aos-hub-model/src/domain/iam.rs:321-451`,
  including all five package-assessment permissions (`assessment.read`,
  `assessment.scan`, `assessment.schedule.manage`,
  `assessment.alert.acknowledge`, `assessment.disposition.review`), with
  `assessment.disposition.review` separated from `Admin` alongside release
  authority (`admin_cannot_review_dispositions`, `disposition_reviewers`).
- **Session liveness, idle/absolute timeouts, and skew-aware pruning**
  (confirmed). `elevate_session_with_authentication`
  (`crates/hub/aos-hub-db/src/db/queries/identity/sessions_mutations.rs:215`)
  guards against expiry, idle/absolute lifetimes, and owner
  deletion/incarnation while advancing `last_seen_at`; `session_email` and
  `prune_expired_sessions` enforce idle and absolute timeouts; and
  `validate_session_at` waits out the clock skew grace before hard-deleting
  expired rows with strict `<` liveness boundaries (`Hub.Iam.Sessions`).
