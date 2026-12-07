# Formal model theorems: Authorization and identity

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Iam`: who exists, what they may do, how they prove
who they are, and what the Hub admits on that proof. Its central claim is
that one joined machine over every identity table keeps every organization
owned by a live human, admits a request only on a live credential of a live
principal with a current membership, and ends a row on both sides in the
transaction that revokes it. Start reading the Lean from
[`Hub.Iam`](../../../../formal/hub/Hub/Iam.lean), whose opening comment
carries the area's module map and reading order.

Several modules of the area declare theorems in the namespace of the machine
they are about, not in a namespace named after the file. Where that matters
the tables give the qualified name (`Nonce.accepted_once`,
`Session.session_never_outlives`). The names `check_iff`, `run_reaches`,
`Inv.step`, `prune_only_dead`, `token_can_be_removed`, and `every_org_owned`
occur in more than one module; the Module column says which one is meant.

## Modules

### Deciding a request

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Iam.Kernel` | The pure decision every authorization reduces to: scopes as stable identities, the fixed role table of 36 permissions, `allow` over the target's ancestor closure, `tokenAllows` for a bearer's claims, and the three-sided `authorize`. There is no deny, and a credential attenuates its owner. | `allow_iff`: access is exactly a grant on an ancestor whose role confers the permission. `allow_mono`, `allow_outside_denied`, `allow_inherits`: grants only add, a sibling subtree never leaks, and access flows down. `admin_cannot_publish`, `only_owner_administers_iam`, `rank_does_not_order_grants`: the separations of the role table. `authorize_within_claims`, `authorize_within_stored`, `authorize_within_grants`: a credential never exceeds its claims, its stored permissions, or its owner. `authorize_survives_unrelated_loss`, `authorize_lost_with_grant`: losing one grant narrows a credential by exactly that grant. |
| `Hub.Iam.Canonical` | The grammar of `Scope.parse` is exactly the image of `Scope.name`, so each scope has one key and a key in any other spelling is refused, not repaired. | `Scope.parse_name`, `Scope.name_parse`, `Scope.parse_eq_some_iff`: parsing and naming are inverse on 128-bit identifiers. `Scope.name_injective`: one name, one scope. `noncanonical_claim_denied`, `noncanonical_grant_ignored`: a claim or a membership read from a non-canonical key authorizes nothing. `respelled_keys_refused`: uppercase, short, slug, second-colon, and padded spellings are each refused. |
| `Hub.Iam.Gate` | The request gate as one consistent read of the credential, its owner's incarnation, the target's closure with its organization's status, and the owner's memberships, against concurrent grants, revocations, principal deletion and identifier reuse, and organization soft delete, restore, and purge. | `gate_sound`: an admission was authorized by the kernel in the one state read, on a live credential of a live owner, before the bearer expired. `revoked_grant_never_admits`, `lacks_run`: a revoked membership admits nothing until granted again. `recycled_id_never_inherits`, `recreated_principal_starts_empty`: a reused principal identifier inherits no credential and no membership. `deleted_org_denies`: an organization that is not active authorizes nothing. `prune_only_dead`: pruning removes only credentials the gate already refuses. |
| `Hub.Iam.Identifiers` | Credential identifiers only increase (`State.lastToken`), so an identifier whose row was pruned is retired for ever; the weaker unique-key rule `mayReuse` is defined for comparison. | `lastToken_run`: the high-water mark never decreases. `issued_id_fresh`: the counter rule implies the unique key. `pruned_is_retired`, `pruned_id_never_admits`: after a prune no bearer naming the identifier is admitted in any later state. `reissue_refused`: the machine refuses to issue a pruned identifier again. |

### Changing who may do what

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Iam.Ceiling` | Who may change a membership (`mayManage`): the actor holds `members.manage`, the replaced and the given role do not outrank it, and every permission the given role confers is one the actor holds at that scope. | `mayManage_iff`: the decision is exactly the four rules. `containment_implies_rank`: over the role table, permission containment implies the rank rule. `owner_only_touches_owner`, `owner_may_manage`: only an owner changes an owner membership, and an owner is never stuck. `step_no_new_authority`: after a step, whatever a principal may do, it or the actor could do before. `actor_never_gains`, `coalition_never_gains`, `authority_never_appears`, `actor_rank_never_rises`: the same over runs. |
| `Hub.Iam.Minting` | Who may mint a credential (`mayMint`): the minter controls the owner's credentials, and both the minter and the owner hold every stored permission at the credential's scope. | `mayMint_iff`: the rule is exactly its three parts. `user_credential_only_by_owner`: nobody mints for another user. `minted_within_minter`: whatever a minted credential authorizes beneath its scope, the minter was allowed there at minting. `admin_cannot_mint_publish`: an admin mints no credential storing publish, channel advance, or key management. |
| `Hub.Iam.Owners` | Last-owner protection: every write to an organization's members or lifecycle phase compares one guard version, checks that a human owner remains afterwards, and stamps a guard never used before. | `every_org_owned`, `active_org_owned`: every organization that exists, active or soft-deleted, has a human owner. `guard_fences`, `rows_run`: an organization row whose guard is unchanged is unchanged, and guards never repeat across the instance. `restore_owner_check_passes`: restoring is never refused for lack of an owner. `login_always_allowed`, `login_keeps_membership_when_unsafe`: a role mapping never fails a login and never removes the last owner. `owned_without_account`: deleting a service account needs no guard. |
| `Hub.Iam.Reparent` | Moving a project, registry, or cache under another parent of the same organization: one transaction rewrites the ancestor closure of the moved scope and of everything beneath it, and nothing else. | `Closed.reach`: every reachable scope table is closed (each closure is its scope followed by its parent's closure). `closure_after_move`, `no_mixed_ancestry`, `old_ancestor_dropped`: the subtree gets exactly the new ancestry. `grant_on_old_ancestor_stops`: no admission on the moved subtree rests on a dropped ancestor. `gate_outside_unchanged`: decisions outside the subtree are unchanged. `move_takes_effect_at_commit`: one run shows the old grant admitted before and refused after. |

### The identity machine

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Iam.Identity` | One machine over every identity table: the gate's state, which principals are human, families, sessions, device grants, artifacts, one identifier counter, and the audit log. Its 25 transactions are the identity writes as the service performs them, each with its cascades and the minting rule as a guard, and `admit` resolves a bearer, a refreshed credential, or a session to the gate. | `admit_sound`: an admitted request resolved to a credential the gate admitted in the same state. `audit_one_per_step`, `audit_append_only`: each transaction appends exactly one record and the log is never rewritten. `refused_writes_nothing`, `silent_run_changes_nothing`: no change without a record. `guards_backed`: every guard is backed. |
| `Hub.Iam.IdentityCore` | The identity machine changes the gate's rows only by short lists of steps of the gate's machine and scope moves; credential identifiers and the gate's high-water mark stay within the one counter; an organization's scope row belongs to that organization. | `core_chain`, `core_run`: the core of every reachable identity state is a reachable state of the gate's machine with moves. `CoreInv.reach`: the gate's invariant and the closed scope table carry over. `TokensIssued.step`: identifiers stay within the counter. |
| `Hub.Iam.IdentityInvariant` | The joint invariant of the identity machine: the core's invariants, and every organization that exists has an owner membership of a user in that user's current incarnation. | `owned_and_sound`: last-owner protection and the gate's soundness hold together, of one membership table. `every_org_owned`: every organization has a live human owner. `Owned.step`, `Inv.reach`: every transaction keeps it. `core_invariants`: the gate's invariant and the closed scope table hold of the core. |
| `Hub.Iam.IdentitySafety` | What a transaction does to rows of other tables, and that it stays done: revoking a family, deleting a principal, and an organization that is not active. | `revokeFamily_revokes_both`, `family_revocation_final`, `familyDead_denies`: a family and its backing credential are revoked together and admit nothing in any later state. `deleted_principal_ends_everything`: after a deletion no credential, session, device approval, or artifact of that incarnation is honored, even after the identifier is recreated. `inactive_org_denies_every_kind`, `inactive_org_takes_no_invitation`: a soft-deleted organization authorizes nothing through any credential kind. |
| `Hub.Iam.IdentityUsable` | Which rows the gate still honors (`tokenUsable`, `familyUsable`, `sessionUsable`, `deviceOpen`, `artifactOpen`), and that no transaction makes an existing identifier usable again. | `admits_usable`: an admission rides on a usable credential, family, or session. `tokenUsable_step`, `familyUsable_step`, `sessionUsable_step`, `deviceOpen_step`, `artifactOpen_step`: a row usable after a transaction was usable before it or was issued by it. `Fresh.reach`: no credential records an incarnation newer than the counter. `Attached.reach`: approved device grants and artifacts name current incarnations. |
| `Hub.Iam.IdentityMemberships` | Memberships are anchored (held at a scope that has a row, by a principal that exists), and the transactions over credentials, families, sessions, device grants, artifacts, and scopes leave memberships, organizations, and the user flag alone. | `Anchored.reach`, `no_stale_membership`: no membership is held at a scope without a row or by a principal that does not exist. `plain_same`: the transactions that write no membership. `coreEvents_grant`: which transactions contain a grant, and of what. |

### Credential protocols

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Iam.Credentials` | Access tokens (namespace `Hub.Iam.Tokens`): active, rotated, retired; rotation with a bounded overlap; expiry; retention. | `phase_never_regresses`: a token's phase only moves forward. `rotate_once`, `rotation_never_widens`: one successor, storing exactly its predecessor's permissions. `rotation_overlaps`, `rotated_dies_after_overlap`: both are live for the overlap and the old one never longer. `retired_stays_dead`. `prunable_dead`: a prunable token is dead on every clock within the skew margin. |
| `Hub.Iam.Refresh` | Refresh families: one current credential per family, rotation by compare-and-swap, presentation of an earlier generation as reuse that revokes the family, idle and absolute lifetimes, retention. | `one_mint_per_generation`: no credential mints two bearers. `stolen_credential_kills_family`, `consumed_replay_revokes`: after one use, any later presentation revokes the family and mints nothing. `revoked_never_mints`. `mint_within_lifetime`: no bearer is minted outside both lifetimes. `revoked_not_honored`, `honored_within_lifetime`: when a minted bearer is honored. `prune_only_dead`: a prunable family rotates on no clock within the margin. |
| `Hub.Iam.Sessions` | Browser sessions (namespace `Hub.Iam.Session`): idle and absolute lifetimes, the sudo window, the CSRF token bound to the session, retention. | `session_dies`: no session is live at or after its absolute lifetime, whatever touched it. `fixed_run`: user, CSRF token, and creation time never change. `sudo_recent`, `destructive_needs_sudo`: destructive operations need authentication within the sudo window. `write_needs_csrf`: a state change needs the token of its own session. `prunable_dead`. |
| `Hub.Iam.Devices` | Device grants (`Hub.Iam.Device`): approval clamped to the approver's grants, delivery once, denial final, an approval withdrawable until collected. Passkey signature counters (`Hub.Iam.Passkey`): accept only a greater counter, compared in the writing statement. | `Device.delivered_once`: no grant delivers two logins. `Device.approve_clamps`: an approval carries only requested permissions the approver holds. `Device.poll_before_expiry`, `Device.denied_never_delivers`. `Passkey.counter_monotone`: a stored counter never decreases. `Passkey.clone_detected`: once a positive counter is accepted, that counter or a smaller one is never accepted again. |
| `Hub.Iam.Artifacts` | Single-use artifacts (magic link, invitation, OIDC state, WebAuthn challenge): consumption is one step that checks binding and expiry and performs the effect. Nonces (the `Nonce` namespace): accepted once, forgotten only when expired by more than the skew margin. | `consumed_at_most_once`, `spent_refused`: no effect is performed twice. `consumed_iff_effect`: a row is marked consumed exactly when its effect was performed. `consume_before_expiry`. `absent_stays_absent`: pruning re-enables nothing. `Nonce.accepted_once`, `Nonce.replay_refused`: no signed request is accepted twice, across replicas and with pruning at any time. `Nonce.rows_bounded`: no remembered nonce expires further ahead than the margin plus the nonce window. |
| `Hub.Iam.Refine` | Refinement between machines through a projection (`Refines`: one step or none; `RefinesMany`: a run of steps), and the transport of invariants along it. | `Refines.star`, `Refines.invariant`: a run projects to a run, and an invariant of the refined machine holds along every run of the refining one. `RefinesMany.star`, `RefinesMany.invariant`: the same when one step is several steps of the other. `Refines.many`, `part_refines`. |

### The joined machine

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Iam.Linked` | The bookkeeping shared by every pair of tables whose rows are linked: agreement between the identity side (`usable`) and the protocol side (`standing`), the cascade `settle` that ends the protocol rows of unusable links, and the guard on a protocol ending a row. | `settle_agrees`: after ending the rows of the unusable links the two sides agree on every link. `settle_run`: settling is a run of the protocol's own steps. `standing_settle`, `settle_keeps`, `carried_iff`. `Kept.step`: agreement is preserved by any transaction that links at most one pair, revives nothing, carries every protocol-side ending, and settles. |
| `Hub.Iam.Ending` | For each of the five linked protocols, when a row is in force (`standing`) and the protocol's own step that ends it (`finish`): revoke, logout, deny, cancel, retire. Expiry is not part of standing. | `ends`: ending a row leaves it not standing and changes no other row's standing. `finish_run`: ending is a step of the protocol or no step. `finish_opened`, `finish_issued`: ending issues no identifier. `standing_new`, `counter_step`. |
| `Hub.Iam.Joined` | The identity machine, the five linked protocols, the owner table, passkey counters, and WebAuthn challenges as one machine. A transaction holds at most one step of each, every part allowed by its own guard, with rules for which steps travel together (`paired`), a cascade that ends linked rows (`settle`), and a guard against a protocol ending a row alone (`carried`). | `refines_identity`, `refines_owners`: a joint step is at most one step of each. `refines_refresh`, `refines_sessions`, `refines_devices`, `refines_artifacts`, `refines_tokens`: a joint step is a run of each protocol's steps. `identity_inv`, `refresh_inv`, `devices_inv`, `artifacts_inv`, `owners_inv`: each machine's invariant holds along every joint run. `every_org_owned`. `Allowed.rules`: the rules an allowed transaction satisfies. |
| `Hub.Iam.JoinedDecisions` | What follows from the pairing rules, and the two admissions that ask two machines (`admitSession`, `admitBearer`). | `reuse_revokes_family`, `replayed_credential_ends_access`: presenting a consumed refresh credential revokes the linked identity family, and nothing is admitted through it or its credential afterwards. `delivery_needs_live_grant`, `consumption_needs_live_artifact`. `org_write_is_fenced`: a membership revocation at an organization carries the owner machine's guarded step. `admitSession_sound`, `admitBearer_sound`. `refresh_reuse_flow`: a concrete run commits end to end. |
| `Hub.Iam.JoinedCoupling` | The coupling invariant `Coupled`: for families, sessions, device grants, artifacts, and credentials, the identity row is usable exactly when the linked protocol row is in force. | `coupled`: linked rows agree in every reachable joint state. `family_agrees`, `session_agrees`, `device_agrees`, `artifact_agrees`, `token_agrees`. `refused_family_never_rotates`: a family the gate refuses mints nothing. `session_backed`, `collectable_grant_open`, `pending_artifact_open`, `standing_token_usable`: no protocol row outlives its identity row. `admitted_family_stands`, `admitted_session_exists`, `admitted_bearer_stands`: nothing the gate admits has lost its protocol row. `deletion_ends_every_row`. |
| `Hub.Iam.JoinedOwners` | The owner machine's organizations and members equal the gate's organization statuses and memberships, with the identity machine's classing of users and service accounts. | `owners_agree`: the two tables are equal in every reachable joint state. `phase_agrees`, `org_has_row`, `member_iff`: the equality read row by row. `owner_is_gate_owner`: the human owner the owner machine guarantees is an owner membership the gate reads. |
| `Hub.Iam.JoinedMinting` | The minting rule over every run of the joined machine, for the three ways a credential comes to exist: issued by a principal, delivered to a device, created by a sign-in. | `issue_within_minter`: an allowed issue stores only permissions the minter and the owner hold at the scope. `credentials_within_minter`: every credential in every reachable joint state is a sign-in credential or was minted within its minter. `delivery_within_approval`: a delivered device credential stores only approved permissions. |
| `Hub.Iam.JoinedPasskeys` | A passkey ceremony as one joint transaction over the signature counter, a single-use WebAuthn challenge, and the session of the passkey's own user. | `refines_passkeys`, `refines_challenges`, `challenges_inv`. `replayed_assertion_refused`: a positive counter, once accepted, is never asserted again. `ceremony_consumes_challenge`, `reused_challenge_refused`, `expired_challenge_refused`. `assertion_signs_in_owner`: an assertion signs in the passkey's user in the incarnation it was registered to. `removed_passkey_refused`. `counterless_replay_stopped_by_challenge`: an authenticator with no counter is stopped by the spent challenge. |
| `Hub.Iam.Lifetimes` | Invariants of the session and access-token machines (`Hub.Iam.Session.Inv`, `Hub.Iam.Tokens.Inv`), what the skew margin buys for a lifetime, and the transport of both to the joined machine. | `Session.session_never_outlives`: an accepted session is within its absolute and idle lifetimes plus the margin on every clock within the margin. `Tokens.stamped_run`: a token's expiry and stored permissions never change. `Tokens.never_accepted_after_expiry`. `sessions_inv`, `tokens_inv`. `session_refused_after_lifetime`, `bearer_refused_after_expiry`: the joint admissions refuse in every later state. |
| `Hub.Iam.JoinedExits` | Every linked pair of rows can be ended by the identity transaction and then removed by its protocol's prune, in that order only, and the coupling invariant holds on the way. | `exits_stay_coupled`: every state on the exit paths satisfies the coupling invariant. `only_identity`, `carried_keeps`, `carried_same`: when a transaction of one machine is allowed. `revokeToken_ends`, `revokeFamily_ends`, `logout_ends`, `cancelDevice_ends`, `dropArtifact_ends`: the identity step that ends a row leaves it unusable. The exits themselves are in the Exits table. |

### Signing in, and operating the service

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Iam.Password` | One account's password: a fresh salt and a digest under a slow hash that is a parameter; an attempt reserved in the counter before the hash is evaluated; lockout with two exits; a change that ends every other session. | `guesses_bounded`: guesses evaluated never exceed the limit times one more than the number of resets. `locked_refuses`. `stored_is_digest`, `state_depends_on_digest_only`, `salt_never_reused`. `stale_ticket_never_signs_in`, `sign_in_needs_current_digest`. `recover_always_allowed`, `recover_signs_in`. `reserve_keeps_sessions`: locking ends no session. `change_ends_other_sessions`, `reset_ends_all_sessions`. |
| `Hub.Iam.Signup` | Instance-level policy: invite-only sign-up, the per-owner organization cap as a counter row updated in the creating statement, and captured email domains with enforced single sign-on. | `counter_exact`, `owned_within_cap`: the counter row equals the ownerships and never passes the cap. `invite_only_admits_known`. `captured_once`. `enforced_refuses_password`, `sso_only_capturing_org`. `owner_can_always_recover`, `unrelated_owner_not_exempt`: an owner of the capturing organization, and nobody else, keeps the magic link under enforcement. |
| `Hub.Iam.Restore` | Restore of identity state: retired identifiers are logged append-only outside the database, the database counts what it has applied, a database behind the log accepts nothing and writes nothing until `sync`, and transient authentication state is restored empty. | `accepted_not_retired`: an accepted credential and its owner are not in the log. `retired_never_accepted`, `deleted_principal_no_access`: across any number of restores. `restore_refuses_until_sync`: a restored database behind the log accepts nothing. `restore_empties_transient`. `epoch_monotone`, `log_grows`. `sync_always_allowed`, `sync_restores_service`: catching up loses nothing that was not revoked. |
| `Hub.Iam.Claims` | Rolling upgrade of the claims format: a JWT names its version, a replica reads only versions it accepts with that version's codec, the minted version switches only when every serving replica accepts it, and a version is forgotten only when every JWT minted in it has lapsed by more than the skew bound. | `read_minted_exact`, `mixed_fleet_fails_closed`: a replica reads exactly what was minted or refuses, with no hypothesis about the fleet. `fresh_jwt_read_everywhere`. `valid_jwt_stays_readable`: in a healthy rollout every unexpired JWT is read correctly at every point. `forgotten_expired_everywhere`. `switch_when_fleet_ready`, `learn_always_allowed`. `Window.standard_matches`: the deployed window is the access-JWT lifetime and the platform skew bound. |
| `Hub.Iam.Reuse` | How long a bearer minted from a replayed refresh credential lasts, on clocks that are not shared, for a gate that reads the credential row and for a verifier that checks only signature and expiry; and which of the two skew constants is the platform assumption. | `margin_covers_platform`: the identity margin is at least the platform skew bound. `near_of_agree`, `dead_everywhere_of_agree`: readings that agree within the platform bound satisfy the hypothesis of every identity pruning theorem. `live_gate_window_is_zero`. `window_is_tight`: neither skew term can be dropped. The bounds are in the Exits table. |

### Shared

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Iam` | The root of the area: it imports every module and its opening comment is the module map. | None; it declares nothing. |
| `Hub.Iam.Replay` | `replay`, `attempt`, and `firstFailure`: running a list of steps through a guard, a total step function, and an executable check, where a refused step changes nothing and the replay continues. | `replay_reaches`: a replay takes only steps the guard allows. `attempt_reaches`, `replay_length`. |
| `Hub.Iam.Timing` | Every identity lifetime in seconds, the inequalities between them (`Timing.Valid`), the deployed values (`Timing.standard`), and the skew margin used for forgetting and pruning. | `Timing.standard_valid`: the deployed values satisfy the inequalities. `Timing.dead_everywhere`: a deadline passed by more than the margin on one clock has passed on every clock within the margin. |

## Composition and refinement

`Hub.Iam.Joined` is the area's composite machine. Its state holds the state
of the identity machine, of the five linked protocols (refresh families,
browser sessions, device grants, single-use artifacts, access tokens), of the
owner machine, of the passkey counters, and a second artifact table for
WebAuthn challenges, with a link table per kind of row that two machines
share. A joint step is `commit` (each machine's own step, each allowed by its
own guard) followed by `settle` (the cascade).

The identity machine is itself a composition: its core is the state of
`Hub.Iam.Gate`, and every transaction changes that core only by steps of the
gate's machine and the moves of `Hub.Iam.Reparent`.

Three kinds of theorem couple the parts. Refinement carries each machine's
own invariants to the joint runs. The coupling invariant says the two copies
of a linked row agree. The owner and minting theorems say that the owner
table is the gate's membership table and that the minting rule held when
each credential was made.

These machines of the area are not part of the joined machine and are joined
to it only in prose: `Hub.Iam.Ceiling` (the identity machine's `grant` and
`revoke` do not take the ceiling as a guard), the nonce machine of `Hub.Iam.Artifacts`,
`Hub.Iam.Password` (its sessions are its own list), `Hub.Iam.Signup` (its
ownership counter is not the joined membership table), `Hub.Iam.Restore`,
and `Hub.Iam.Claims`.

| Theorem | Module | Statement |
| --- | --- | --- |
| `core_run` | `Hub.Iam.IdentityCore` | The core of every reachable identity state is a reachable state of the gate's machine extended with scope moves. |
| `refines_identity`, `refines_owners` | `Hub.Iam.Joined` | A joint step is one step of the identity machine, and of the owner machine, or leaves it unchanged. |
| `refines_refresh`, `refines_sessions`, `refines_devices`, `refines_artifacts`, `refines_tokens` | `Hub.Iam.Joined` | A joint step is a run of zero or more steps of each linked protocol: its own step, then the cascade's ending steps. |
| `refines_passkeys`, `refines_challenges` | `Hub.Iam.JoinedPasskeys` | A joint step is at most one step of the passkey machine and of the challenge table. |
| `Refines.invariant`, `RefinesMany.invariant` | `Hub.Iam.Refine` | An invariant of the refined machine holds along every run of the refining one. |
| `identity_inv`, `refresh_inv`, `devices_inv`, `artifacts_inv`, `owners_inv` | `Hub.Iam.Joined` | The invariant of the identity, refresh, device, artifact, and owner machine holds along every joint run. |
| `sessions_inv`, `tokens_inv` | `Hub.Iam.Lifetimes` | The session and access-token invariants hold along every joint run. |
| `challenges_inv` | `Hub.Iam.JoinedPasskeys` | The challenge table's invariant holds along every joint run. |
| `coupled` | `Hub.Iam.JoinedCoupling` | In every reachable joint state, for every link of every kind, the identity row is usable exactly when the protocol row is in force. |
| `owners_agree` | `Hub.Iam.JoinedOwners` | In every reachable joint state the owner machine's rows and members are the gate's organization statuses and memberships. |
| `credentials_within_minter` | `Hub.Iam.JoinedMinting` | Every credential in every reachable joint state is a sign-in credential or stores only permissions its minter held at its scope when it was minted. |
| `admitSession_sound`, `admitBearer_sound` | `Hub.Iam.JoinedDecisions` | A joint admission is an admission by the identity machine and a live session, or a live access token, in its own machine. |

## Exits

Every exit of the area is a reachability theorem or a bound on a window. The
area has no theorem under a fairness hypothesis.

| Theorem | Module | Statement |
| --- | --- | --- |
| `deleted_org_can_be_purged`, `deleted_org_can_be_restored` | `Hub.Iam.Gate` | Exit. A soft-deleted organization can reach the purged state and can reach the active state. |
| `token_can_be_removed` | `Hub.Iam.Gate` | Exit. Every credential can be revoked and pruned. |
| `org_can_retire` | `Hub.Iam.Owners` | Exit. Every organization can be soft-deleted and purged, so no organization is stuck and no user is held back for ever by owning one. |
| `moved_scope_can_return` | `Hub.Iam.Reparent` | Exit. After a move, the move back under the old parent is allowed while that parent can still hold the scope. |
| `token_can_be_removed` | `Hub.Iam.Credentials` | Exit. Every access token can be retired and pruned. |
| `family_can_be_removed` | `Hub.Iam.Refresh` | Exit. Every refresh family can be revoked and pruned. |
| `session_can_be_removed` | `Hub.Iam.Sessions` | Exit. Every session can be logged out. |
| `Device.device_can_be_removed` | `Hub.Iam.Devices` | Exit. Every device grant can be pruned. |
| `artifact_can_be_removed`, `Nonce.can_forget_all` | `Hub.Iam.Artifacts` | Exit. Every artifact row can be pruned, and after enough time one prune empties the nonce table. |
| `family_exit`, `session_exit`, `device_exit`, `artifact_exit`, `credential_exit` | `Hub.Iam.JoinedExits` | Exit. From every reachable joint state, a linked pair reaches the state where the identity row is unusable and the protocol row is gone. |
| `refresh_row_can_be_pruned`, `device_row_can_be_pruned`, `artifact_row_can_be_pruned`, `token_row_can_be_pruned` | `Hub.Iam.JoinedExits` | Exit. A protocol row that no longer stands can be deleted by its protocol alone, leaving the identity machine unchanged. |
| `credential_row_can_be_pruned`, `family_row_can_be_pruned` | `Hub.Iam.JoinedExits` | Exit. The identity machine's own revoked credential and family rows can be deleted. |
| `challenge_can_be_removed`, `passkey_can_be_forgotten` | `Hub.Iam.JoinedPasskeys` | Exit. Every WebAuthn challenge can be pruned and every passkey removed from its user. |
| `lockout_never_permanent` | `Hub.Iam.Password` | Exit. From every state, whatever was done to the failure counter, a state with a session and an open password path is reachable by the magic link, with no clock. |
| `lock_ages_out`, `can_sign_out` | `Hub.Iam.Password` | Exit. A locked account reopens once a clock reads the lockout period past the last counted attempt, and every session can be ended. |
| `enforcement_has_exit`, `cap_has_exit` | `Hub.Iam.Signup` | Exit. Releasing a capture reopens local sign-in for its domain, and a user at the organization cap gets below it by giving up one ownership. |
| `sync_catches_up` | `Hub.Iam.Restore` | Exit. From every state, a restored one included, the database can apply the whole log and serve again. |
| `old_version_can_be_forgotten` | `Hub.Iam.Claims` | Exit. After the switch there is a clock reading from which a replica is allowed to drop the old version, so no format is kept for ever. |
| `new_family_refreshable` | `Hub.Iam.Refresh` | Timed. Under the standard lifetimes a family can be refreshed at the moment its first bearer expires. |
| `issued_usable` | `Hub.Iam.Artifacts` | Timed. Under the standard lifetimes a fresh artifact can be consumed by a replica whose clock is ahead by the whole margin. |
| `Session.session_never_outlives` | `Hub.Iam.Lifetimes` | Timed. A replica that accepts a session does so before its creation time plus the absolute lifetime plus the margin on every clock within the margin. |
| `Tokens.never_accepted_after_expiry` | `Hub.Iam.Lifetimes` | Timed. No replica accepts an access token once a clock within the margin reads its expiry plus the margin. |
| `bearer_dies_within_lifetime`, `standard_window` | `Hub.Iam.Reuse` | Timed. After a family is revoked, a signature-only verifier accepts a bearer minted from it for less than one access-JWT lifetime plus twice the platform skew bound on the revoker's clock: 3610 seconds with the deployed values. |
| `theft_window` | `Hub.Iam.Reuse` | Timed. Given a bound on when the legitimate holder next refreshes (a hypothesis about the client), a thief's access through a signature-only verifier ends within that bound plus the window. |
| `live_gate_window_is_zero` | `Hub.Iam.Reuse` | Timed. A gate that reads the family honors no bearer after the revocation, on any clock. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `exactMatch_drops_unrelated` | `Hub.Iam.Kernel` | Requiring the bearer's permission set to equal the owner's currently effective set: losing the grant behind publish denies a read through the same bearer. |
| `split_read_admits_recycled` | `Hub.Iam.Gate` | A gate that reads credential provenance and memberships at different times admits a deleted principal's credential with a new principal's authority; the one-read gate refuses in every state of the run. |
| `signature_only_admits_revoked` | `Hub.Iam.Gate` | A gate that checks only the bearer's expiry admits a bearer whose credential was revoked. |
| `reuse_admits_old_bearer` | `Hub.Iam.Identifiers` | Under the unique-key rule alone a pruned identifier is issued to another principal, and the old bearer is admitted with the new owner's authority. |
| `reissued_id_admits_old_bearer` | `Hub.Iam.IdentitySafety` | The same reuse in the identity machine's terms: a bearer of a pruned credential acts as another principal; the identity machine refuses the reissue. |
| `family_only_revoke_leaves_bearer` | `Hub.Iam.IdentitySafety` | Revoking the family row without its backing credential leaves the outstanding bearer admitted. |
| `rank_ceiling_escalates` | `Hub.Iam.Ceiling` | Under the rank rules without permission containment, an admin makes itself a maintainer on a project and gains publish, which the admin role lacks. |
| `owner_only_rule_escalates` | `Hub.Iam.Minting` | Without the check on the minter, an admin mints a publishing credential for a maintainer service account and holds a secret that publishes. |
| `stale_check_mints_beyond_minter` | `Hub.Iam.JoinedMinting` | The minting rule checked in one transaction and the insert done in a later one: a minter removed in between obtains a publishing credential for a service account. |
| `split_creation_ownerless` | `Hub.Iam.Owners` | Creating the organization and granting its first owner in two steps exposes an active organization with no owner. |
| `delete_then_restore_ownerless` | `Hub.Iam.Owners` | Guarding user deletion on active organizations only, with an unchecked restore: deleting the sole owner of a soft-deleted organization and restoring it reaches an active organization with no owner. |
| `forced_mapping_ownerless`, `strict_mapping_refuses_login` | `Hub.Iam.Owners` | Applying an identity provider's role mapping unconditionally demotes the last owner; treating it as an ordinary role change refuses the sign-in of the one person who can fix the mapping. |
| `unfenced_double_revoke` | `Hub.Iam.Owners` | Two revocations checked against the same stale read, with no guard comparison, remove both owners. |
| `stale_context_admits_on_old_ancestry` | `Hub.Iam.Reparent` | A gate that reads the closure before a move and the memberships after it admits a request no single state authorizes. |
| `lazy_move_keeps_old_grant` | `Hub.Iam.Reparent` | Rewriting only the moved scope's own row leaves a descendant that still inherits from the old parent. |
| `split_consumption_strands` | `Hub.Iam.Artifacts` | Marking an artifact consumed in one step and performing its effect in another leaves a spent artifact with no effect. |
| `Nonce.eager_prune_admits_replay` | `Hub.Iam.Artifacts` | Deleting a nonce as soon as it expires on the pruning replica's clock lets a replica with a slower clock accept the same request again. |
| `Passkey.unconditional_update_hides_clone` | `Hub.Iam.Devices` | Comparing the counter in one statement and writing it unconditionally in another accepts both an original and its clone and lowers the stored counter. |
| `uncoupled_rotates_refused_family` | `Hub.Iam.JoinedCoupling` | The product of the machines with the pairing rules and no cascade: a credential is revoked, the gate refuses the family, and the refresh machine still rotates it and mints a bearer. |
| `count_after_exceeds_limit` | `Hub.Iam.Password` | Counting a failure after verifying lets parallel attempts evaluate more guesses than the limit. |
| `count_then_insert_exceeds_cap` | `Hub.Iam.Signup` | Counting ownership rows and then inserting lets two concurrent creations both pass the cap. |
| `epoch_in_database_accepts_revoked` | `Hub.Iam.Restore` | With the revocation epoch stored in the database, a restored database compares equal to itself and accepts a credential revoked after its backup. |
| `restored_session_returns` | `Hub.Iam.Restore` | Restoring transient state brings back a session that was ended after the backup. |
| `blind_reader_misreads` | `Hub.Iam.Claims` | A reader that ignores the version field and decodes with its own codec reads different claims than were minted. |
| `early_switch_refuses_fresh` | `Hub.Iam.Claims` | Switching the minted version before every serving replica accepts it makes a serving replica refuse a fresh JWT. |
| `early_forget_drops_valid_jwt` | `Hub.Iam.Claims` | Dropping a version before its JWTs have lapsed refuses a valid JWT; the guard refuses the drop until they have. |
| `replacing_release_drops_tokens` | `Hub.Iam.Claims` | A release that accepts only the new version, deployed over one that accepts only the old, refuses JWTs that an overlapping release reads. |
