# Conformance: authorization and identity

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### IAM-1 The request gate is several reads

- **Requires.** The gate decides from one snapshot of the credential, the
  owner's incarnation, the scope ancestry with organization status, and the
  memberships.
- **Code today.** `require_permission` is a sequence of separate reads ending
  in a second read of the current principal
  (`crates/hub/aos-hub-service/src/service/operations/identity/authorization_mutations.rs:134-203`).
- **Status.** confirmed.
- **Consequence.** The trailing re-check closes the delete-and-recreate case.
  The context read and the membership read can still come from different
  states, for example a registry reparented away and the caller then granted
  on its old parent. `split_read_admits_recycled` is a counterexample to the
  two-read shape without the re-check, not to today's code.
- **Support.** `gate_sound`.
- **Kind.** correctness.

### IAM-3 Losing one grant voids the whole bearer on one path

- **Requires.** A credential confers a permission exactly when its claims,
  its stored permissions, and its owner's current grants at the request
  target all do. Losing one grant narrows it.
- **Code today.** The RPC gate requires the JWT's sorted permission set to
  equal the parent token's currently filtered set
  (`crates/hub/aos-hub-model/src/auth/jwt.rs:125-144`, confirmed). The
  filtering site and the direct-effect path, which is reported to keep
  unrelated permissions, were not opened.
- **Status.** confirmed for the equality check; reported for the rest.
- **Consequence.** A token minted with read and publish fails entirely once
  its owner loses publish, and the two paths disagree.
- **Support.** `authorize_survives_unrelated_loss`,
  `authorize_lost_with_grant`; counterexample `exactMatch_drops_unrelated`.
- **Kind.** correctness.

### IAM-5 Organization creation and the first owner are two steps

- **Requires.** Creating an organization inserts the organization and its
  founder's owner membership in one step.
- **Code today.** `create_org_from_plan` commits the organization, then
  `grant_membership` runs as a separate call
  (`crates/hub/aos-hub-service/src/service/operations/tenancy/organizations_helpers.rs:84-107`).
- **Status.** confirmed. Retry recovery is reported to re-grant.
- **Consequence.** A crash between the two leaves an organization with no
  owner.
- **Support.** `every_org_owned`; counterexample `split_creation_ownerless`.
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
- **Support.** `every_org_owned`, `restore_owner_check_passes`;
  counterexample `delete_then_restore_ownerless`.
- **Kind.** correctness.

### IAM-7 A role mapping can fail a sole owner's sign-in

- **Requires.** An identity-provider role mapping never removes the last
  owner and never fails the login: when applying it would leave no human
  owner, the membership is left unchanged.
- **Code today.** `grant_mapped_roles` propagates any `grant_membership` error
  (`crates/hub/aos-hub-service/src/auth/oidc.rs:762-806`); a non-owner role
  goes through `set_membership_role_owner_safe`
  (`crates/hub/aos-hub-db/src/db/queries/topology/grants_mutations.rs:45-49`).
- **Status.** confirmed.
- **Consequence.** A sole owner mapped to a lower role cannot sign in.
- **Support.** `login_always_allowed`, `login_keeps_membership_when_unsafe`;
  counterexamples `forced_mapping_ownerless`, `strict_mapping_refuses_login`.
- **Kind.** correctness. The implementation should audit a skipped mapping;
  the model does not carry the audit log.

### IAM-10 Nonces are forgotten on the accepting replica's clock

- **Requires.** A nonce row is deleted only when its expiry plus the skew
  bound has passed, and an expiry further ahead than the nonce window is
  refused.
- **Code today.** `admit_egress_request` deletes rows with
  `expires_at <= accepted_at` on the caller's clock, then inserts, and checks
  no upper bound on the expiry
  (`crates/hub/aos-hub-db/src/db/egress_nonce.rs:49-65`).
- **Status.** confirmed.
- **Consequence.** A replica with a fast clock deletes a row a slower replica
  still honours; the slower one accepts the replay.
- **Support.** `Nonce.accepted_once`, `Nonce.rows_bounded`; counterexample
  `Nonce.eager_prune_admits_replay`. See also
  [RUN-4](runtime.md#smaller-runtime-items).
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
- **Support.** `Passkey.counter_monotone`, `Passkey.clone_detected`;
  counterexample `Passkey.unconditional_update_hides_clone`.
- **Kind.** correctness.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| IAM-2 | A membership records the incarnation of the principal it was granted to (`recreated_principal_starts_empty`, `recycled_id_never_inherits`). | `memberships` has no principal foreign key and no incarnation; `delete_user` deletes the user's rows in its batch (`crates/hub/aos-hub-db/src/db/queries/identity/principals_mutations.rs:538`, confirmed). Service-account cleanup at organization purge is reported. | confirmed for users | correctness |
| IAM-4 | Every gate that guards an effect checks credential liveness, not the signature alone (`signature_only_admits_revoked`). | Route admission `hub_auth` is reported to check the JWT signature only. Not traced. | reported | correctness |
| IAM-8 | Every membership or lifecycle write compares and replaces one guard version drawn from an instance-wide counter (`guard_fences`, `unfenced_double_revoke`). | Owner-sensitive writers are reported to bump `owner_guard_version` with the owner-count predicate; the owner-grant upsert is reported not to. `restore_org` and plain soft delete do not touch it (confirmed, see IAM-6). | reported | correctness |
| IAM-12 | Consuming an artifact and performing its effect are one step, with expiry and binding in the guard (`consumed_iff_effect`, `split_consumption_strands`). | `take_oidc_flow` is `DELETE ... RETURNING` then an expiry check in Rust (`crates/hub/aos-hub-db/src/db/queries/topology/credentials_mutations.rs:504-549`, shape confirmed), which is safe. The session a magic link or OIDC completion creates is reported to be a later statement. | reported | lifetime |
| IAM-13 | Revoking a refresh family revokes its backing login token in the same step (`revoked_not_honored`). | Reuse is reported to call `revoke_refresh_family` only. | reported | correctness |
| IAM-16 | A session's last-seen time never moves backwards. | Reported unconditional `SET last_seen_at`. | reported | design change |
| IAM-17 | Identity rows are prunable once they cannot authorize on any replica within the skew bound; consumed refresh credentials of a live family are never pruned alone. | No general identity-state reaper was found. | reported | lifetime |

Already conforming or deliberately kept: only human owners satisfy the
last-owner rule (reported); a lost refresh reply is treated as reuse and a
lost device-delivery reply burns the grant (reported; kept deliberately, with
a new login as the exit); the identity lifetimes in `Hub.Iam.Timing.standard`
were read from the code, except the 30 second skew bound, which is a
proposal, and the nonce window, poll interval, and login token lifetime,
which are reported.
