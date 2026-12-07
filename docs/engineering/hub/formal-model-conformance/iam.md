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

### IAM-3 Losing one grant voids the whole bearer on one path

- **Requires.** A credential confers a permission exactly when its claims,
  its stored permissions, and its owner's current grants at the request
  target all do. Losing one grant narrows it.
- **Code today.** The RPC gate requires the JWT's sorted permission set to
  equal the parent token's currently filtered set
  (`crates/hub/aos-hub-model/src/auth/jwt.rs:125-144`, confirmed). The
  filtering site (`tokens_helpers.rs:82-85`), which is reported to filter by
  the owner's grants at the token's scope and not at the request target, and
  the direct-effect path (`direct_identity.rs:203-205`), which is reported
  to keep unrelated permissions, were not opened.
- **Status.** confirmed for the equality check; reported for the rest.
- **Consequence.** A token minted with read and publish fails entirely once
  its owner loses publish, and the two paths disagree. A token bound to an
  organization whose owner now holds publish on one registry only loses
  publish everywhere, where the specification keeps it on that registry.
- **Support.** `authorize_within_grants`, `authorize_mono`,
  `authorize_survives_unrelated_loss`, `authorize_lost_with_grant`;
  counterexample `exactMatch_drops_unrelated`; vectors
  `iam-allow/token-narrows-after-grant-loss`,
  `iam-gate/partial-grant-loss-keeps-read`.
- **Kind.** correctness.

### IAM-4 Route admission checks the signature only

- **Requires.** Every gate that guards an effect checks credential liveness,
  not the signature alone: it refuses a revoked credential, a dead owner
  incarnation, and an organization that is not active, even on an unexpired
  bearer.
- **Code today.** Route admission `hub_auth` is reported to check the JWT
  signature only.
- **Status.** reported. The path was not traced.
- **Consequence.** A bearer of a revoked credential is accepted until it
  expires: for up to one access-JWT lifetime plus twice the skew bound after
  the revocation, 3610 seconds with the deployed values.
- **Support.** `gate_sound`, `inactive_org_denies_every_kind`,
  `bearer_dies_within_lifetime`, `standard_window`,
  `live_gate_window_is_zero`; counterexample `signature_only_admits_revoked`;
  vectors `iam-gate/revoked-token-denied-and-pruned`,
  `iam-reuse/last-second-of-window`.
- **Kind.** correctness.

## Memberships, owners, and scopes

### IAM-5 Organization creation and the first owner are two steps

- **Requires.** Creating an organization inserts the organization and its
  founder's owner membership in one step.
- **Code today.** `create_org_from_plan` commits the organization, then
  `grant_membership` runs as a separate call
  (`crates/hub/aos-hub-service/src/service/operations/tenancy/organizations_helpers.rs:84-107`).
- **Status.** confirmed. Retry recovery is reported to re-grant.
- **Consequence.** A crash between the two leaves an organization with no
  owner.
- **Support.** `every_org_owned`; counterexample `split_creation_ownerless`;
  vectors `iam-owners/create-org-founder-is-owner`,
  `iam-identity/org-creation-installs-owner`.
- **Kind.** correctness.

### IAM-6 The sole owner of a soft-deleted organization can be deleted

- **Requires.** Deleting a user requires an owner to remain in every
  organization that still exists, soft-deleted ones included.
- **Code today.** `delete_user`'s sole-owner check ranges only over
  organizations with `deleted_at IS NULL`
  (`crates/hub/aos-hub-db/src/db/queries/identity/principals_mutations.rs:441`,
  `:462`, `:514`); `restore_org` has no owner check and no version bump
  (`crates/hub/aos-hub-db/src/db/queries/tenancy/organizations_mutations.rs:108-118`).
- **Status.** confirmed.
- **Consequence.** Delete the sole owner of a soft-deleted organization, then
  restore it: an active organization with no owner.
- **Support.** `every_org_owned`, `restore_owner_check_passes`,
  `org_can_retire`; counterexample `delete_then_restore_ownerless`; vector
  `iam-owners/delete-sole-owner-of-soft-deleted-org-refused`.
- **Kind.** correctness.

### IAM-7 A role mapping can fail a sole owner's sign-in

- **Requires.** An identity-provider role mapping never removes the last
  owner and never fails the login: when applying it would leave no human
  owner, the membership is left unchanged. The skipped mapping is still a
  login step and has its audit record
  ([IAM-25](#iam-25-one-audit-record-per-identity-transaction-is-not-established)).
- **Code today.** `grant_mapped_roles` propagates any `grant_membership` error
  (`crates/hub/aos-hub-service/src/auth/oidc.rs:762-806`); a non-owner role
  goes through `set_membership_role_owner_safe`
  (`crates/hub/aos-hub-db/src/db/queries/topology/grants_mutations.rs:45-49`).
- **Status.** confirmed.
- **Consequence.** A sole owner mapped to a lower role cannot sign in.
- **Support.** `login_always_allowed`, `login_keeps_membership_when_unsafe`;
  counterexamples `forced_mapping_ownerless`, `strict_mapping_refuses_login`;
  vector `iam-owners/login-mapping-keeps-last-owner`.
- **Kind.** correctness.

### IAM-8 Not every membership or lifecycle write advances the guard version

- **Requires.** Every write to an organization's memberships or lifecycle
  phase compares and replaces one guard version drawn from an instance-wide
  counter, and checks that a human owner remains afterwards. Membership
  writes at any scope beneath the organization advance it too, because the
  minting rule reads them
  ([IAM-34](#iam-34-minting-is-not-fenced-against-a-membership-change)).
- **Code today.** Owner-sensitive writers are reported to bump
  `authorization_scopes.owner_guard_version` with the owner-count predicate
  in the same `UPDATE` (`membership_mutations.rs:40-95`); the owner-grant
  upsert is reported not to (`membership_helpers.rs:45-84`). `restore_org`
  and plain `soft_delete_org` do not touch it (confirmed, see
  [IAM-6](#iam-6-the-sole-owner-of-a-soft-deleted-organization-can-be-deleted)).
- **Status.** reported; confirmed for `restore_org` and `soft_delete_org`.
- **Consequence.** A writer that checked the owner count against a row a
  concurrent grant or lifecycle change has replaced is not refused. A guard
  read from a purged organization can match a later organization with the
  same numeric identifier unless guards never repeat.
- **Support.** `guard_fences`, `rows_run`, `org_write_is_fenced`,
  `owners_agree`; counterexample `unfenced_double_revoke`; vectors
  `iam-owners/concurrent-revokes-second-fenced`,
  `iam-owners/reused-org-id-stale-guard-refused`.
- **Kind.** correctness.

### IAM-19 The membership ceiling is rank only

- **Requires.** An actor may give a principal a role at a scope only if it
  holds `members.manage` there, neither the role being replaced nor the role
  being given outranks it, and every permission the role being given confers
  is one the actor already holds at that scope. A revocation is capped by
  the rank of the role removed.
- **Code today.** `ensure_membership_change_allowed` compares `Role::rank` of
  the actor, the current role, and the desired role, and nothing else
  (`crates/hub/aos-hub-service/src/service/operations/topology/grants_helpers.rs:26-52`;
  ranks at `crates/hub/aos-hub-service/src/config/mod.rs:625-700`).
  Revocation in `change_membership` was read and is not capped by the same
  check; no line was recorded for it.
- **Status.** confirmed.
- **Consequence.** The role table is not ordered by rank: an admin outranks a
  maintainer and lacks `publish`, `channel.advance`, and `keys.manage`. Under
  the rank rule an admin grants itself maintainer on a project and obtains
  them, which defeats the separation of release authority from
  administrative authority.
- **Support.** `step_no_new_authority`, `actor_never_gains`,
  `authority_never_appears`, `rank_does_not_order_grants`,
  `admin_cannot_publish`; counterexample `rank_ceiling_escalates`; vectors
  `iam-ceiling/admin-grants-maintainer-refused`,
  `iam-ceiling/maintainer-demoted-by-admin`.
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

### IAM-10 Nonces are forgotten on the accepting replica's clock

- **Requires.** A nonce row is deleted only when its expiry plus the skew
  bound has passed, and an expiry further ahead than the nonce window is
  refused.
- **Code today.** `admit_egress_request` deletes rows with
  `expires_at <= accepted_at` on the caller's clock, then inserts, and checks
  no upper bound on the expiry
  (`crates/hub/aos-hub-db/src/db/egress_nonce.rs:49-65`). The
  delivery-attestation table is reported to carry
  `CHECK(expires_at <= accepted_at + 35)`.
- **Status.** confirmed.
- **Consequence.** A replica with a fast clock deletes a row a slower replica
  still honours; the slower one accepts the replay.
- **Support.** `Nonce.accepted_once`, `Nonce.rows_bounded`; counterexample
  `Nonce.eager_prune_admits_replay`; vector
  `iam-credentials/nonce-replay-refused-across-prune`. See also
  [RUN-4](runtime.md#run-4-the-egress-gateway-forgets-nonces-on-the-accepting-replicas-clock).
- **Kind.** correctness.

### IAM-11 The passkey counter is updated unconditionally

- **Requires.** The signature counter is updated by compare-and-swap in the
  statement that writes it.
- **Code today.** `finish_assertion` compares in Rust and then runs
  `UPDATE webauthn_credentials SET sign_count = ?2 WHERE id = ?1`
  (`crates/hub/aos-hub-service/src/auth/webauthn.rs:890-899`,
  `crates/hub/aos-hub-db/src/db/queries/topology/credentials_mutations.rs:71-75`).
- **Status.** confirmed.
- **Consequence.** Two concurrent assertions can lower the stored counter,
  hiding a cloned authenticator.
- **Support.** `Passkey.counter_monotone`, `Passkey.clone_detected`,
  `replayed_assertion_refused`; counterexample
  `Passkey.unconditional_update_hides_clone`; vectors
  `iam-credentials/passkey-clone-detected`, `iam-joined/passkey-clone-detected`.
- **Kind.** correctness.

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

### IAM-13 Family revocation is reported not to revoke the backing credential

- **Requires.** Revoking a refresh family, on reuse or otherwise, revokes
  the login credential that backs it in the same transaction, so its
  outstanding bearers are refused at once. Signing out revokes the session's
  credential, and revoking a credential revokes every family and deletes
  every session it backs.
- **Code today.** Reuse is reported to call `revoke_refresh_family` only.
  Whether the login token is revoked in that batch, and whether the gate
  consults the family, were not confirmed. `revoke_all_user_sessions` exists
  (`crates/hub/aos-hub-db/src/db/queries/identity/sessions_mutations.rs:178`,
  confirmed).
- **Status.** reported.
- **Consequence.** A bearer minted from a stolen refresh credential stays
  admitted after the theft is detected, for up to its remaining lifetime.
- **Support.** `revokeFamily_revokes_both`, `family_revocation_final`,
  `familyDead_denies`, `revoked_not_honored`, `reuse_revokes_family`,
  `replayed_credential_ends_access`; counterexample
  `family_only_revoke_leaves_bearer`; vectors
  `iam-identity/family-revocation-kills-bearer`,
  `iam-joined/refresh-reuse-revokes-family`,
  `iam-joined/reuse-without-revocation-unsynchronized`.
- **Kind.** correctness.

### IAM-16 A session's last-seen time can move backwards

- **Requires.** A use of a session is recorded only by the statement that
  checks the session is live, and the recorded time never moves backwards.
- **Code today.** The update is reported to be an unconditional
  `SET last_seen_at = ?2` (`sessions_helpers.rs`).
- **Status.** reported.
- **Consequence.** A replica with a slow clock shortens the idle window.
  This is harmless to safety; the rule is specified so that the outcome does
  not depend on which replica writes last.
- **Support.** `session_dies`, `session_never_outlives`,
  `live_within_idle`; vector `iam-credentials/session-idle-and-absolute`.
- **Kind.** design change.

### IAM-17 Identity state has no general reaper

- **Requires.** A row is prunable once it can no longer authorize on any
  replica within the skew bound. Consumed refresh credentials of a live
  family are never pruned alone. A linked row is ended through the identity
  transaction first and pruned by its protocol afterwards; revoked
  credential and family rows are pruned as well.
- **Code today.** Expired invitation secrets are pruned and nonces are
  reaped. No general identity-state reaper was found in the survey.
- **Status.** reported.
- **Consequence.** Revoked and expired credential, family, session, device,
  and artifact rows accumulate.
- **Support.** `prune_only_dead`, `prunable_dead`, `absent_stays_absent`,
  `family_exit`, `session_exit`, `device_exit`, `artifact_exit`,
  `credential_exit`, `credential_row_can_be_pruned`,
  `family_row_can_be_pruned`, `exits_stay_coupled`; vectors
  `iam-credentials/prune-pending-waits-for-skew`,
  `iam-joined/rows-end-then-prune`.
- **Kind.** lifetime.

### IAM-33 Dependent rows are not known to end in the revoking transaction

- **Requires.** A transaction that makes an identity row unusable (a
  credential revoked, a principal deleted, an organization purged) also
  revokes the refresh families, ends the sessions, denies the device grants,
  cancels the artifacts, and retires the access tokens that depended on it,
  selecting them by owner or by credential in the batch itself. A statement
  batch that ends a protocol row (reuse detection, expiry pruning, logout,
  collection, consumption, retirement) also ends the identity row.
  Organization soft delete and membership removal end no rows: the gate
  denies at each use, and the rows end at purge or at principal deletion.
- **Code today.** Not examined. Whether each cascade shares a transaction
  with the write that triggers it is unconfirmed. Where the identity row and
  the protocol row are one row in the database, agreement holds for that row
  by construction.
- **Status.** reported.
- **Consequence.** A row accepted by one side only: a refresh family that
  still rotates and mints a bearer after its credential was revoked, a
  browser session that outlives its user, a device grant collected after its
  approver was deleted.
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

### IAM-34 Minting is not fenced against a membership change

- **Requires.** The minting rule (the minter controls the owner's
  credentials, and both hold every stored permission at the credential's
  scope) is a guard of the inserting transaction: the insert compares the
  guard version of the organization the scope belongs to, or the instance's
  guard row for a scope outside every organization, with the version the
  check read, and every membership write beneath that organization advances
  it. Rotating an access token is a mint and passes the rule again. A device
  delivery is a mint by the approver, clamped by memberships read in the
  delivering transaction.
- **Code today.** `authorize_access_token_issue` makes the three checks
  (`crates/hub/aos-hub-service/src/service/operations/identity/tokens_helpers.rs:7-60`)
  when the plan is made (`tokens_plans.rs:42`) and again when it is applied
  (`tokens_mutations.rs:114`). The apply path then calls `db.create_token`
  (`crates/hub/aos-hub-db/src/db/queries/identity/tokens_mutations.rs:99-170`),
  whose `INSERT ... SELECT` re-checks that the scope exists, that its
  organization is not deleted, and that the owner's `principal_incarnation`
  is current. It does not re-check either principal's memberships. Rotation
  and device delivery were not examined.
- **Status.** confirmed for issue; reported for rotation and device delivery.
- **Consequence.** A membership revoked between the re-check and the insert
  is not seen: a minter that has just lost a permission, or all authority,
  still obtains a credential storing it for a service account that holds it.
- **Support.** `credentials_within_minter`, `issue_within_minter`,
  `delivery_within_approval`, `minted_within_minter`,
  `admin_cannot_mint_publish`; counterexamples
  `stale_check_mints_beyond_minter`, `owner_only_rule_escalates`; vectors
  `iam-joined/mint-within-minter-at-insert`,
  `iam-joined/token-rotation-is-a-mint`,
  `iam-joined/device-approval-clamped-by-memberships`,
  `iam-identity/mint-refused-beyond-minter`.
- **Kind.** correctness.

### IAM-36 A passkey ceremony is not known to be one transaction

- **Requires.** A registration and an assertion each consume a pending,
  unexpired WebAuthn challenge, write the counter, and (for an assertion)
  create the session of the passkey's own user in one transaction. A passkey
  is recorded with its user's incarnation, which is compared at every
  assertion. A removed passkey keeps its counter row, so the same credential
  identifier cannot be registered again from zero.
- **Code today.** Not examined beyond
  [IAM-11](#iam-11-the-passkey-counter-is-updated-unconditionally). Whether
  the counter write, the challenge consumption, and the session insert share
  a transaction is unconfirmed. WebAuthn challenges are reported to be taken
  by `DELETE ... RETURNING` followed by an expiry check.
- **Status.** reported.
- **Consequence.** An authenticator that keeps no counter always reports
  zero, so only the spent challenge stops a replay of its assertion; a
  challenge consumed outside the accepting transaction can be replayed in
  the gap, or spent with no sign-in.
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

### IAM-24 The organization cap is a count before the insert

- **Requires.** Each user has a counter row for the organizations the user
  owns. Every transaction that makes a user an owner increments it with the
  cap in the statement's predicate, and every transaction that ends an
  ownership decrements it. Under enforced single sign-on, an owner of the
  capturing organization keeps the magic link.
- **Code today.** `MAX_ORGS_PER_OWNER = 50`
  (`crates/hub/aos-hub-service/src/ratelimit.rs:25`) is checked by counting
  before the insert in the organization-creation path
  (`crates/hub/aos-hub-service/src/service/operations/tenancy/organizations_helpers.rs:1-60`).
  The sign-up policy is in `instance_config`
  (`crates/hub/aos-hub-db/src/db/mod.rs:248-266`) and `enforce_sso` is at
  `crates/hub/aos-hub-service/src/auth/oidc.rs:134`. Whether an owner of the
  capturing organization is exempt from enforcement is unconfirmed.
- **Status.** confirmed for the cap; reported for the enforcement exemption.
- **Consequence.** A count reads rows the transaction does not write, so two
  concurrent creations that both count one below the cap both commit. If
  enforcement has no exemption, a broken identity provider locks an
  organization out of repairing it.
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

- **Only human owners satisfy the last-owner rule** (IAM-9). The code's guard
  is reported to count live human owners. Vector
  `iam-owners/service-account-owner-does-not-count`.
- **A lost refresh reply is treated as reuse** (IAM-14) and **a lost
  device-delivery reply burns the grant** (IAM-15). Both are reported to
  match the code and are kept deliberately; the exit is a new login.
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
  `tokens.manage` is not a way around the role table. The difference is the
  fence, in
  [IAM-34](#iam-34-minting-is-not-fenced-against-a-membership-change).
