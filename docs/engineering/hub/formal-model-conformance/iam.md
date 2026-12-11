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

### IAM-5 Service-account and seed organization creation can still leave an organization ownerless

- **Requires.** Creating an organization inserts the organization and its
  founder's owner membership in one step.
- **Code today.** Human organization creation in `create_org_from_plan` now
  inserts the organization and its founder's owner membership atomically in
  one `checked_batch` (`crates/hub/aos-hub-service/src/service/operations/tenancy/organizations_helpers.rs:71-85`,
  `crates/hub/aos-hub-db/src/db/queries/tenancy/organizations_mutations.rs:641-735`).
  The remaining gap is that service-account callers pass
  `owner_user_id = None`, and `Database::create_org` (used by seed paths)
  still creates organizations without a founder human owner.
- **Status.** confirmed.
- **Consequence.** Human-initiated organization creation is no longer split
  across two transactions, but service-account and seed creation paths can
  still produce an ownerless organization.
- **Support.** `every_org_owned`; counterexample `split_creation_ownerless`;
  vectors `iam-owners/create-org-founder-is-owner`,
  `iam-identity/org-creation-installs-owner`.
- **Kind.** correctness.

### IAM-6 Restoring a soft-deleted organization does not re-check human ownership

- **Requires.** Deleting a user requires an owner to remain in every
  organization that still exists, soft-deleted ones included, and restoring
  an organization verifies a live human owner remains.
- **Code today.** `delete_user`
  (`crates/hub/aos-hub-db/src/db/queries/identity/principals_mutations.rs:428-561`)
  now protects sole human owners of soft-deleted organizations as well as
  active ones. The remaining gap is that `restore_org`
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/organizations_mutations.rs:142-159`)
  still has no SQL check requiring a live human owner and no guard version
  bump, so an organization created ownerless ([IAM-5](#iam-5-service-account-and-seed-organization-creation-can-still-leave-an-organization-ownerless))
  can be restored active.
- **Status.** confirmed.
- **Consequence.** Deleting the sole owner of a soft-deleted organization is
  now refused, but restoring an already-ownerless soft-deleted organization
  is not blocked by `restore_org`.
- **Support.** `every_org_owned`, `restore_owner_check_passes`,
  `org_can_retire`; counterexample `delete_then_restore_ownerless`; vector
  `iam-owners/delete-sole-owner-of-soft-deleted-org-refused`.
- **Kind.** correctness.

### IAM-8 Guard versions are per-scope and still omitted on some lifecycle writes

- **Requires.** Every write to an organization's memberships or lifecycle
  phase compares and replaces one guard version drawn from an instance-wide
  counter, and checks that a human owner remains afterwards. Membership
  writes at any scope beneath the organization advance it too, because the
  minting rule reads them
  ([IAM-34](#iam-34-minting-and-device-delivery-fencing-remain-incomplete)).
- **Code today.** `delete_user`
  (`crates/hub/aos-hub-db/src/db/queries/identity/principals_mutations.rs:428-561`)
  and `delete_service_account`
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/projects_mutations.rs:373-438`)
  now bump `authorization_scopes.owner_guard_version` across all affected
  membership scopes (not only owned scopes). The remaining gap is that
  `owner_guard_version` is still a per-scope `+1` counter rather than an
  instance-wide monotonic counter, and `restore_org`, plain `soft_delete_org`,
  and `hard_purge_org` (`organizations_mutations.rs:142-159`, `:344-352`) do
  not bump `owner_guard_version` on affected scopes.
- **Status.** confirmed.
- **Consequence.** Membership deletions for users and service accounts now
  advance scope guard versions, but lifecycle writes and purged-and-reused
  organization IDs are not fenced by one instance-wide guard counter.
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

### IAM-12 An artifact's effect is not in the consuming batch

- **Requires.** Consuming an artifact and performing its effect are one
  step, with expiry and binding in the guard.
- **Code today.** Invitations are reported to consume and grant in one
  batch, and magic links to be claimed by one statement. `take_oidc_flow` is
  `DELETE ... RETURNING` followed by an expiry check in Rust
  (`crates/hub/aos-hub-db/src/db/queries/topology/credentials_mutations.rs:504-549`,
  shape confirmed), which is safe: an expired row is deleted and refused.
  The session that a magic link or an OIDC completion creates is reported to
  be a later statement.
- **Status.** reported.
- **Consequence.** A process that stops between the consumption and the
  session insert leaves a spent artifact and no sign-in; the user starts
  again.
- **Support.** `consumed_at_most_once`, `consumed_iff_effect`,
  `consume_before_expiry`, `consumption_needs_live_artifact`; counterexample
  `split_consumption_strands`; vectors
  `iam-credentials/split-invitation-acceptance-scenario`,
  `iam-identity/sign-in-link-creates-session`.
- **Kind.** lifetime.

### IAM-17 Revoked tokens and refresh families have no reaper

- **Requires.** A row is prunable once it can no longer authorize on any
  replica within the skew bound. Consumed refresh credentials of a live
  family are never pruned alone. A linked row is ended through the identity
  transaction first and pruned by its protocol afterwards; revoked
  credential and family rows are pruned as well.
- **Code today.** `retention_prune.rs` prunes expired `sessions` (including
  idle- and absolute-expired sessions), `device_codes`, `magic_links`, and
  `webauthn_challenges` subtracting `RETENTION_CLOCK_SKEW_GRACE_SECS = 300`
  (`crates/hub/aos-hub-db/src/db/retention_prune.rs:37`, `:378-473`). Revoked
  `tokens` and `refresh_token_families` rows are still never pruned; see also
  [LIFE-18](lifecycle.md#life-18-revocation-records-are-never-pruned).
- **Status.** confirmed.
- **Consequence.** Revoked `tokens` and `refresh_token_families` rows
  accumulate without bound.
- **Support.** `prune_only_dead`, `prunable_dead`, `absent_stays_absent`,
  `family_exit`, `session_exit`, `device_exit`, `artifact_exit`,
  `credential_exit`, `credential_row_can_be_pruned`,
  `family_row_can_be_pruned`, `exits_stay_coupled`; vectors
  `iam-credentials/prune-pending-waits-for-skew`,
  `iam-joined/rows-end-then-prune`.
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
  `device_codes`. The remaining gap is that not every protocol-side exit
  (such as org hard purge across every artifact class and expiry pruning of
  revoked credentials, [IAM-17](#iam-17-revoked-tokens-and-refresh-families-have-no-reaper))
  has been uniformly verified to couple identity and protocol rows in one
  batch.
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

### IAM-34 Minting and device delivery fencing remain incomplete

- **Requires.** The minting rule (the minter controls the owner's
  credentials, and both hold every stored permission at the credential's
  scope) is a guard of the inserting transaction: the insert compares the
  guard version of the organization the scope belongs to, or the instance's
  guard row for a scope outside every organization, with the version the
  check read, and every membership write beneath that organization advances
  it. Rotating an access token is a mint and passes the rule again. A device
  delivery is a mint by the approver, clamped by memberships read in the
  delivering transaction.
- **Code today.** `create_token_fenced_with_minter`
  (`crates/hub/aos-hub-db/src/db/queries/identity/tokens_mutations.rs:249-388`)
  now fences both owner and separate minter liveness/incarnation and
  `owner_guard_version` in SQL at token insertion time, and `delete_user` /
  `delete_service_account` bump `owner_guard_version` on all affected
  membership scopes. The remaining gap is that `poll_device` still reads
  `live_token_auth_by_id` outside its `checked_batch` without
  `owner_guard_version` fencing, and `owner_guard_version` is still per-scope
  rather than one instance-wide counter ([IAM-8](#iam-8-guard-versions-are-per-scope-and-still-omitted-on-some-lifecycle-writes)).
- **Status.** confirmed.
- **Consequence.** Token issue now fences both minter and owner against
  concurrent deletion or guarded membership change, but device delivery can
  still race a concurrent membership revocation of the approver.
- **Support.** `credentials_within_minter`, `issue_within_minter`,
  `delivery_within_approval`, `minted_within_minter`,
  `admin_cannot_mint_publish`; counterexamples
  `stale_check_mints_beyond_minter`, `owner_only_rule_escalates`; vectors
  `iam-joined/mint-within-minter-at-insert`,
  `iam-joined/token-rotation-is-a-mint`,
  `iam-joined/device-approval-clamped-by-memberships`,
  `iam-identity/mint-refused-beyond-minter`.
- **Kind.** correctness.

### IAM-36 A passkey ceremony is not one transaction

- **Requires.** A registration and an assertion each consume a pending,
  unexpired WebAuthn challenge, write the counter, and (for an assertion)
  create the session of the passkey's own user in one transaction. A passkey
  is recorded with its user's incarnation, which is compared at every
  assertion. A removed passkey keeps its counter row, so the same credential
  identifier cannot be registered again from zero.
- **Code today.** `finish_assertion` and `finish_registration`
  (`crates/hub/aos-hub-service/src/auth/webauthn.rs:730-776`, `:856-911`)
  split challenge consumption, sign-count update, and session creation across
  separate transactions; `webauthn_credentials`
  (`crates/hub/aos-hub-db/src/db/schema.sql:443-453`) has no
  `owner_incarnation` column or `deleted_at` check; and
  `delete_webauthn_credential`
  (`crates/hub/aos-hub-db/src/db/queries/topology/credentials_mutations.rs:52-61`)
  hard-deletes the row instead of retaining its counter.
- **Status.** confirmed.
- **Consequence.** An authenticator that keeps no counter always reports
  zero, so only the spent challenge stops a replay of its assertion; a
  challenge consumed outside the accepting transaction can be replayed in
  the gap or spent with no sign-in, and a deleted passkey can be re-registered
  from counter zero.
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

### IAM-24 Non-creation owner grants skip the organization cap and org-owner SSO recovery is missing

- **Requires.** Each user has a counter row for the organizations the user
  owns. Every transaction that makes a user an owner increments it with the
  cap in the statement's predicate, and every transaction that ends an
  ownership decrements it. Under enforced single sign-on, an owner of the
  capturing organization keeps the magic link.
- **Code today.** Organization creation now locks the user row and enforces
  `MAX_ORGS_PER_OWNER = 50` atomically inside its inserting `checked_batch`
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/organizations_mutations.rs:641-680`,
  formerly `CTL-18`). The remaining gaps are that non-creation owner grants
  (`set_membership_role_owner_safe`, `replace_membership_if_current`,
  `accept_invitation`, and `transfer_org_ownership`) do not enforce
  `MAX_ORGS_PER_OWNER`, and the SSO exemption
  (`crates/hub/aos-hub-service/src/web/console/handlers/login_password.rs:284-311`,
  `authentication_policy_reads.rs:80-96`) exempts only instance owners on
  password login, not capturing-organization owners on magic links.
- **Status.** confirmed.
- **Consequence.** Concurrent org creations can no longer exceed the cap, but
  ownership transfers or membership grants can, and an organization owner
  locked out by a broken SSO provider has no magic-link recovery exemption.
- **Support.** `counter_exact`, `owned_within_cap`,
  `owner_can_always_recover`, `unrelated_owner_not_exempt`,
  `enforcement_has_exit`; counterexample `count_then_insert_exceeds_cap`;
  vectors `iam-signup/owner-cap-refuses`,
  `iam-signup/capturing-owner-keeps-magic-link`.
- **Kind.** correctness.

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
- **The minting rule itself** (IAM-30). `authorize_access_token_issue` makes
  the same three checks as `Hub.Iam.Minting.mayMint` (confirmed), and no
  operation returns an existing credential's secret to a manager, so
  `tokens.manage` is not a way around the role table. The remaining fence gap
  is in
  [IAM-34](#iam-34-minting-and-device-delivery-fencing-remain-incomplete).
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
