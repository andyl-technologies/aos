import Hub.Upload.Liveness

/-!
# The promotion permission as a signed token

`Hub.Upload.Complete` lets the final key's guard begin a promotion only
while the session's row is `promoting`. There the guard's step reads the row,
which lives in another store. No implementation can do that: the guard is a
Durable Object (or a journal row), the row is in SQL, and nothing makes a
read of one atomic with a write of the other. This module removes the
cross-store read. The permission becomes a value that SQL signs and the
guard checks, and the theorems of `Hub.Upload.TokenInvariant` show that the
guard's check of the token, which reads nothing but the token and the
guard's own storage, implies everything the atomic step assumed.

## The token

```text
 Token { session, version, key, body, expires }
```

* `session` is the session the permission is for.
* `version` is the row's `resource_version` after the transaction that
  entered `promoting`. A row stays at that version for as long as it is
  `promoting`, so the token names one permission of one row.
* `key` is the final key. The same signing key serves every final key, so a
  guard must compare this field with its own key.
* `body` is the digest and length of the closed, verified staging object,
  which are the admitted digest and length. The guard writes exactly these
  bytes: the promotion it begins is a PUT of `body`. A session has one
  staging object, closed at most once and never changed afterwards, so the
  session and the body together name the staged object.
* `expires` is the issuer's clock at issue plus `Timing.permitLifetime`. The
  guard compares it with its own clock.

## The steps

**Issue.** The `permit` transaction, which moves the row to `promoting`,
signs the token in the same statement that advances the version. Nothing
else creates a permission. While the row is `promoting`, SQL may sign the
same permission again with a later expiry (`Event.reissue`): the broker
holds tokens in memory only, and a broker that crashed, or that waited past
the expiry, must be able to get another one. Reissuing changes no row.

**Validate, record, begin.** `Event.promote` is one turn of the guard. It
checks, in this order:

1. the signature (`Signed`);
2. the token names this final key;
3. the token's session holds the reservation;
4. no token was ever recorded for that session;
5. the token has not expired on the guard's clock;
6. the guard's own rule for beginning an operation (`Hub.Effect`).

It then records the token for the session and persists the intent, in one
write. The record is never removed and never replaced: a session promotes at
most once, and a promotion that did not take effect ends in a rollback, not
in a second attempt.

Nothing in the list reads the session row. Conditions 3 to 6 read the
guard's own storage; conditions 1, 2, and 5 read the token.

**Everything else is unchanged.** Every other step of
`Hub.Upload.Complete` is a step here (`Event.step`), except that the guard no
longer begins a promotion without a token.

## The signature

The signature scheme is a parameter, `Setup.unforgeable`. With an
unforgeable scheme a token that verifies is one that SQL signed: `Signed` is
membership in `State.issued`, the set of every token signed so far. Tokens
are never removed from that set, because a signature cannot be withdrawn; a
token that reached any process may be presented by anyone at any later time,
any number of times. `Event.foreign` adds a token that the same signing key
issued for a different final key.

With a forgeable scheme every token verifies. `Hub.Upload.TokenInvariant`
proves the theorems for an unforgeable scheme and exhibits the run that a
forgeable one allows.

## What backs each guard

Each condition of `promote` is a read of the guard's own single-writer
storage in the turn that writes it, or a computation on the token
(`promoteGuards`, `promoteGuards_backed`). The `permit` transaction's guards
are those of `Hub.Upload.Session`.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `promoteGuards_backed`: every condition of the guard's turn is backed.
-/

namespace Hub.Upload.Token

open Hub.Store (Body)

/-! ## Configuration and state -/

/-- A promotion permission. -/
structure Token where
  /-- The session the permission is for. -/
  session : SessId
  /-- The row's version once it is `promoting`. -/
  version : Nat
  /-- The final key the permission is for. -/
  key : Nat
  /-- The digest and length of the staged object to promote. -/
  body : Body
  /-- When the permission stops being accepted, on the guard's clock. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- The protocol's constants, the final key this instance is about, and the
signature scheme. -/
structure Setup where
  /-- The upload and guard constants. -/
  cfg : Config
  /-- The final key. -/
  key : Nat
  /-- Whether a token that verifies is necessarily one that SQL signed. -/
  unforgeable : Bool
  deriving Repr

/-- The deployed constants at final key 0, with an unforgeable scheme. -/
def Setup.standard : Setup := ⟨Config.standard, 0, true⟩

/-- The protocol's state with the tokens. -/
structure State where
  /-- Every store of `Hub.Upload.Complete`. -/
  base : Hub.Upload.State
  /-- Network: every token signed so far. A signature is never withdrawn. -/
  issued : List Token
  /-- Guard, durable, never pruned while the session's book exists: the token
  recorded with the session's promotion intent. -/
  recorded : SessId → Option Token

/-- No sessions, no tokens. -/
def State.init : State :=
  { base := Hub.Upload.State.init, issued := [], recorded := fun _ => none }

/-! ## Events -/

/-- One step of one actor. -/
inductive Event where
  /-- Any step of `Hub.Upload.Complete` other than the guard beginning a
  promotion. A `permit` transition also signs a token. -/
  | step (e : Hub.Upload.Event)
  /-- SQL: sign the permission of a `promoting` row again. `now` is the
  signer's clock. -/
  | reissue (i : SessId) (now : Nat)
  /-- Environment: a token signed for another final key reaches the network. -/
  | foreign (tok : Token)
  /-- Guard: validate a presented token, record it, and begin the promotion. -/
  | promote (tok : Token)

/-- Whether a step of `Hub.Upload.Complete` is the guard beginning a
promotion. -/
def isPromotion : Hub.Upload.Event → Bool
  | .guard (.begin id _) => decide (id % 2 = 0)
  | _ => false

/-- The token a `permit` transition signs: the row's next version, its
admitted bytes, and the signer's clock plus the permission lifetime. -/
def permitToken (su : Setup) (s : Hub.Upload.State) : Hub.Upload.Event → Option Token
  | .sql i (.permit _ _ now) =>
    (s.sess i).row.map fun r =>
      ⟨i, r.version + 1, su.key, r.declared, now + su.cfg.tm.permitLifetime⟩
  | _ => none

/-- The signature check. With an unforgeable scheme, the token is one that
was signed. -/
def Signed (su : Setup) (s : State) (tok : Token) : Prop :=
  tok ∈ s.issued ∨ su.unforgeable = false

/-- The guard of each step. `promote` reads the token and the guard's own
storage, and nothing else. -/
def Allowed (su : Setup) (s : State) : Event → Prop
  | .step e => isPromotion e = false ∧ Hub.Upload.Allowed su.cfg s.base e
  | .reissue i _ => (s.base.sess i).sat (fun r => decide (r.phase = .promoting)) = true
  | .foreign tok => tok.key ≠ su.key
  | .promote tok =>
    Signed su s tok ∧ tok.key = su.key ∧ s.base.owner = some tok.session ∧
      s.recorded tok.session = none ∧ s.base.guard.now < tok.expires ∧
      Effect.Allowed su.cfg.guard s.base.guard (.begin (promoteOp tok.session) (.put tok.body))

/-- The state after a step. -/
def apply (su : Setup) (s : State) : Event → State
  | .step e =>
    { s with
      base := Hub.Upload.apply su.cfg s.base e
      issued :=
        match permitToken su s.base e with
        | some tok => tok :: s.issued
        | none => s.issued }
  | .reissue i now =>
    match (s.base.sess i).row with
    | some r =>
      { s with
        issued := ⟨i, r.version, su.key, r.declared, now + su.cfg.tm.permitLifetime⟩ :: s.issued }
    | none => s
  | .foreign tok => { s with issued := tok :: s.issued }
  | .promote tok =>
    { s with
      base :=
        Hub.Upload.apply su.cfg s.base
          (.guard (.begin (promoteOp tok.session) (.put tok.body)))
      recorded := fun j => if j = tok.session then some tok else s.recorded j }

/-- One step of the protocol. -/
def Step (su : Setup) (s t : State) : Prop :=
  ∃ e, Allowed su s e ∧ t = apply su s e

/-! ## The executable check -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- `Hub.Upload.Complete` refused the step. -/
  | base (why : Denial)
  /-- The guard begins a promotion only for a presented token. -/
  | needsToken
  /-- Reissue: the row is not `promoting`. -/
  | notPromoting
  /-- A token for this final key is signed only by `permit` or a reissue. -/
  | ownKey
  /-- The signature does not verify. -/
  | forged
  /-- The token names another final key. -/
  | wrongKey
  /-- The token's session does not hold the reservation. -/
  | notReserved
  /-- A token was already recorded for the session. -/
  | replayed
  /-- The token has expired on the guard's clock. -/
  | expired
  /-- The guard's own rule refused to begin the operation. -/
  | guard (why : Effect.Refusal)
  deriving DecidableEq, Repr

/-- The token conditions of `promote` with the reason each one fails, in the
order they are reported. -/
def promoteConditions (su : Setup) (s : State) (tok : Token) : List (Bool × Refusal) :=
  [(decide (tok ∈ s.issued) || !su.unforgeable, .forged),
   (decide (tok.key = su.key), .wrongKey),
   (decide (s.base.owner = some tok.session), .notReserved),
   ((s.recorded tok.session).isNone, .replayed),
   (decide (s.base.guard.now < tok.expires), .expired)]

/-- Decides `Allowed`, with the reason for a refusal. -/
def check (su : Setup) (s : State) : Event → Except Refusal Unit
  | .step e =>
    if isPromotion e then .error .needsToken
    else
      match Hub.Upload.check su.cfg s.base e with
      | .ok () => .ok ()
      | .error why => .error (.base why)
  | .reissue i _ =>
    if (s.base.sess i).sat (fun r => decide (r.phase = .promoting)) then .ok ()
    else .error .notPromoting
  | .foreign tok => if tok.key = su.key then .error .ownKey else .ok ()
  | .promote tok =>
    match firstFailure (promoteConditions su s tok) with
    | .error why => .error why
    | .ok () =>
      match Effect.check su.cfg.guard s.base.guard
          (.begin (promoteOp tok.session) (.put tok.body)) with
      | .ok () => .ok ()
      | .error why => .error (.guard why)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (su : Setup) (s : State) (e : Event) :
    check su s e = .ok () ↔ Allowed su s e := by
  cases e with
  | step e =>
    simp only [check, Allowed]
    have decided := Hub.Upload.check_iff su.cfg s.base e
    cases isPromotion e with
    | true => simp
    | false =>
      cases verdict : Hub.Upload.check su.cfg s.base e with
      | error why =>
        rw [verdict] at decided
        simp only [reduceCtorEq, false_iff] at decided
        simp [decided]
      | ok u =>
        cases u
        rw [verdict] at decided
        simp only [true_iff] at decided
        simp [decided]
  | reissue i now =>
    simp only [check, Allowed]
    cases (s.base.sess i).sat (fun r => decide (r.phase = .promoting)) <;> simp
  | foreign tok =>
    simp only [check, Allowed]
    by_cases h : tok.key = su.key <;> simp [h]
  | promote tok =>
    simp only [check, Allowed, Signed]
    have decided :=
      Effect.check_iff su.cfg.guard s.base.guard (.begin (promoteOp tok.session) (.put tok.body))
    cases conditions : firstFailure (promoteConditions su s tok) with
    | error why =>
      have failed : ¬∀ c ∈ promoteConditions su s tok, c.1 = true := by
        intro all
        rw [(firstFailure_ok _).mpr all] at conditions
        cases conditions
      simp only [reduceCtorEq, false_iff]
      intro all
      apply failed
      obtain ⟨signed, key, owner, fresh, live, _⟩ := all
      intro c member
      simp only [promoteConditions, List.mem_cons, List.mem_nil_iff, or_false] at member
      rcases member with rfl | rfl | rfl | rfl | rfl
      · rcases signed with member | forgeable <;> simp [*]
      · simp [key]
      · simp [owner]
      · simp [fresh]
      · simp [live]
    | ok u =>
      cases u
      have all := (firstFailure_ok _).mp conditions
      simp only [promoteConditions, List.mem_cons, List.mem_nil_iff, or_false,
        forall_eq_or_imp, forall_eq, Bool.or_eq_true, decide_eq_true_eq, Bool.not_eq_true',
        Option.isNone_iff_eq_none] at all
      obtain ⟨signed, key, owner, fresh, live⟩ := all
      cases verdict : Effect.check su.cfg.guard s.base.guard
          (.begin (promoteOp tok.session) (.put tok.body)) with
      | error why =>
        rw [verdict] at decided
        simp only [reduceCtorEq, false_iff] at decided
        simp [decided]
      | ok u =>
        cases u
        rw [verdict] at decided
        simp only [true_iff] at decided
        simp [decided, signed, key, owner, fresh, live]

/-- Runs steps in order. A refused step changes nothing and the run
continues, so the result has a verdict for every step. -/
def run (su : Setup) (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check su s e with
    | .ok () =>
      let out := run su (apply su s e) rest
      (.ok () :: out.1, out.2)
    | .error why =>
      let out := run su s rest
      (.error why :: out.1, out.2)

/-- A replay takes only steps of the protocol: its final state is reachable
from its first. -/
theorem run_reaches (su : Setup) (s : State) (events : List Event) :
    Star (Step su) s (run su s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [run]
    cases verdict : check su s e with
    | error why => exact ih s
    | ok u =>
      cases u
      exact .head ⟨e, (check_iff su s e).mp verdict, rfl⟩ (ih _)

/-! ## What backs the guard's turn -/

open Hub.Sql in
/-- One declaration per condition of `promote`, and one for the issue. -/
def promoteGuards : List GuardDecl :=
  [ ⟨"permit", "the token is signed in the statement that enters promoting", .compareAndSwap,
      "direct_upload_sessions.resource_version"⟩,
    ⟨"reissue", "the row is promoting", .stableFact,
      "a promoting row leaves only on the guard's receipt, which needs a recorded token"⟩,
    ⟨"promote", "the signature verifies", .stableFact, "a signature is a function of the token"⟩,
    ⟨"promote", "the token names this final key", .stableFact, "the guard's own key"⟩,
    ⟨"promote", "the token's session holds the reservation", .compareAndSwap,
      "guard storage: owner, written in the same turn"⟩,
    ⟨"promote", "no token is recorded for the session", .uniqueKey,
      "guard storage: recorded token, by session"⟩,
    ⟨"promote", "the token has not expired", .stableFact,
      "the guard's own clock; an expired token stays expired"⟩,
    ⟨"promote", "no intent is pending and the operation has no receipt", .compareAndSwap,
      "guard storage: pending intent and receipts, written in the same turn"⟩ ]

/-- Every condition is backed. -/
theorem promoteGuards_backed : Hub.Sql.allBacked promoteGuards = true := by decide

end Hub.Upload.Token
