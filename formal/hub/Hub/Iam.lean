import Hub.Iam.Kernel
import Hub.Iam.Canonical
import Hub.Iam.Ceiling
import Hub.Iam.Minting
import Hub.Iam.Replay
import Hub.Iam.Timing
import Hub.Iam.Owners
import Hub.Iam.Gate
import Hub.Iam.Identifiers
import Hub.Iam.Reparent
import Hub.Iam.Identity
import Hub.Iam.IdentityCore
import Hub.Iam.IdentityInvariant
import Hub.Iam.IdentitySafety
import Hub.Iam.IdentityUsable
import Hub.Iam.IdentityMemberships
import Hub.Iam.Artifacts
import Hub.Iam.Credentials
import Hub.Iam.Refresh
import Hub.Iam.Sessions
import Hub.Iam.Devices
import Hub.Iam.Refine
import Hub.Iam.Linked
import Hub.Iam.Ending
import Hub.Iam.Joined
import Hub.Iam.JoinedDecisions
import Hub.Iam.JoinedCoupling
import Hub.Iam.JoinedOwners
import Hub.Iam.JoinedMinting
import Hub.Iam.JoinedPasskeys
import Hub.Iam.Lifetimes
import Hub.Iam.JoinedExits
import Hub.Iam.Password
import Hub.Iam.Signup
import Hub.Iam.Restore
import Hub.Iam.Claims
import Hub.Iam.Reuse

/-!
# Identity: tenancy, authorization, and credentials

Who exists, what they may do, how they prove who they are, and what the Hub
admits on that proof. This module imports the whole area.

## Deciding a request

| Module | Contents |
| --- | --- |
| `Hub.Iam.Kernel` | Scopes, roles, the permission table, and the pure decision: `allow`, `tokenAllows`, `authorize`. |
| `Hub.Iam.Canonical` | A scope has exactly one key; a key in any other spelling authorizes nothing. |
| `Hub.Iam.Gate` | The request gate as one consistent read of principals, memberships, credentials, scopes, and organization lifecycle. |
| `Hub.Iam.Identifiers` | Credential identifiers only increase, so a pruned one is never issued again. |

## Changing who may do what

| Module | Contents |
| --- | --- |
| `Hub.Iam.Ceiling` | Who may change a membership: rank and permission containment. |
| `Hub.Iam.Minting` | Who may mint a credential and with which permissions. |
| `Hub.Iam.Owners` | Every organization keeps a human owner; the guard version that fences concurrent writers. |
| `Hub.Iam.Reparent` | Moving a scope rewrites its subtree's ancestry in one step. |

## The identity machine

| Module | Contents |
| --- | --- |
| `Hub.Iam.Identity` | One machine over every identity table, its transactions, admission, and audit log. |
| `Hub.Iam.IdentityCore` | Its core is a run of the gate's machine and moves. |
| `Hub.Iam.IdentityInvariant` | The joint invariant: every organization owned and every admission sound. |
| `Hub.Iam.IdentitySafety` | Revocation is final; deletion ends everything; a deleted organization authorizes nothing. |
| `Hub.Iam.IdentityUsable` | Which identity rows the gate still honours, and that a row once unusable stays so. |
| `Hub.Iam.IdentityMemberships` | Every membership names a live principal, and which transactions leave memberships alone. |

## Credential protocols

| Module | Contents |
| --- | --- |
| `Hub.Iam.Credentials` | Access tokens: rotation with overlap, retirement. |
| `Hub.Iam.Refresh` | Refresh families: rotation and reuse detection. |
| `Hub.Iam.Sessions` | Browser sessions: lifetimes, sudo window, CSRF binding. |
| `Hub.Iam.Devices` | Device grants and passkey counters. |
| `Hub.Iam.Artifacts` | Single-use artifacts and nonces. |
| `Hub.Iam.Refine` | Refinement between machines. |

## The joined machine

| Module | Contents |
| --- | --- |
| `Hub.Iam.Linked` | Two tables whose rows are linked: agreement, the cascade that ends dependent rows, and its preservation. |
| `Hub.Iam.Ending` | For each protocol, when a row is in force and the step that ends it. |
| `Hub.Iam.Joined` | The identity machine, the protocols, the owner table, passkeys, and challenges as one machine that refines each. |
| `Hub.Iam.JoinedDecisions` | What a joint transaction and the two joint admissions guarantee. |
| `Hub.Iam.JoinedCoupling` | The coupling invariant: a row is honoured by the identity machine exactly when its protocol row is in force. |
| `Hub.Iam.JoinedOwners` | The owner table's organizations and members are the gate's. |
| `Hub.Iam.JoinedMinting` | No credential carries a permission its minter lacked when it was minted. |
| `Hub.Iam.JoinedPasskeys` | Passkey counters and single-use challenges in one transaction. |
| `Hub.Iam.Lifetimes` | Session and access-token lifetimes hold on every clock within the skew bound. |
| `Hub.Iam.JoinedExits` | Every row can be ended and removed, and the invariant holds along the way. |

## Signing in, and operating the service

| Module | Contents |
| --- | --- |
| `Hub.Iam.Password` | Password verification, lockout, and recovery. |
| `Hub.Iam.Signup` | Signup policy, the per-owner organization cap, captured domains. |
| `Hub.Iam.Restore` | Restoring identity state without reviving what was revoked. |
| `Hub.Iam.Claims` | Rolling upgrade of the claims format. |
| `Hub.Iam.Reuse` | How long a replayed refresh credential lasts, on real clocks. |

## Shared

`Hub.Iam.Replay` (replaying steps with refusals) and `Hub.Iam.Timing` (the
lifetimes and the skew margin).
-/
