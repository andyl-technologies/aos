import Hub.Iam.Replay
import Hub.Sql.Guard

/-!
# Passwords and lockout

A password is the one credential a person chooses, so it is the one an
attacker can guess. This module specifies how a password is stored and
verified, how guessing is bounded, how a locked account is recovered, and what
a password change does to the sessions that exist.

The machine is one account. Accounts do not interact.

## The protocol

**Storage.** The account row holds a salt and a digest, and nothing else of
the password. The digest is `hash salt password`, where `hash` is a slow,
salted, one-way function (a parameter of the model; Argon2id in the
implementation). Every time a password is set the salt is new
(`salt_never_reused`), so two accounts with one password, or one account
returning to an old password, never share a digest by construction.

**Verification is reserved before it is computed.** The digest is slow to
compute by design, so it is computed outside a transaction. An attempt is
therefore two steps:

1. `reserve` counts the attempt: one statement increments the failure counter
   if it is below the limit, and hands the caller a ticket naming the password
   generation it will verify against. At the limit the statement changes
   nothing and the attempt is refused before any hashing.
2. `finish` spends the ticket with the result. A correct guess against the
   current generation signs in and resets the counter. Anything else is
   already counted.

Counting first means the number of guesses ever evaluated is bounded by the
counter, whatever the interleaving (`guesses_bounded`). Counting after a wrong
answer lets every request that read the counter before any of them wrote it
evaluate a guess (`count_after_exceeds_limit`).

**Lockout has two exits.** A locked account refuses every password attempt,
correct or not. It reopens when
* the owner of the mailbox consumes a magic link (`recover`), which is always
  allowed and consults neither the counter nor the password; or
* the lock ages out: `expire` reopens it once a replica's clock reads the
  lockout period past the last counted attempt.

The first exit needs no clock. Lockout is therefore a denial an attacker can
cause but cannot make permanent (`lockout_never_permanent`): the attacker can
keep the password path closed, and cannot close the mailbox path. Lockout
writes only the counter and the tickets; it ends no session and changes no
membership (`reserve_keeps_sessions`), so a signed-in owner stays signed in
and stays an owner.

**A password change ends every other session.** `change` is made from a live
session with the current password. It installs a new salt and digest, starts
a new password generation, and deletes every session but the one that made
the change. `reset` (a new password set after a magic link) deletes them all.
A ticket reserved against an earlier generation can no longer sign in
(`stale_ticket_never_signs_in`), so a guess that was in flight against the old
password is dead even if it was right.

## What backs each guard

* `reserve`: a compare-and-swap on the account row,
  `SET failures = failures + 1 WHERE failures < limit`.
* `finish`: deletes the ticket row by its key (single use), and resets the
  counter with `WHERE generation = ticket.generation` on the account row.
* `change`, `reset`: a compare-and-swap on the account row's generation; the
  session deletions are in the same transaction.
* `expire`: `SET failures = 0 WHERE failures = limit AND last_attempt = seen`.

## Assumptions

* `hash` is collision-free for a fixed salt (`CollisionFree`); it is used only
  to say that a verified guess is the password. The bound on guesses and
  every other theorem hold for any function.
* A magic link reaches only the mailbox owner (`Hub.Iam.Artifacts` makes it
  single use).

## Theorems

* `Policy.standard_valid`: the deployed policy allows at least one attempt.
* `guards_backed`: every guard is backed.
* `check_iff`, `run_reaches`: the executable check decides the guard, and a
  replay takes only steps of the protocol.
* `stored_is_digest`: after a password is set, the row holds a fresh salt and
  the digest of the password under it.
* `state_depends_on_digest_only`: two passwords with the same digest leave the
  same state; nothing else of a password is stored.
* `salt_never_reused`: a newly set password's salt is newer than every salt
  issued before.
* `verified_is_password`: with a collision-free hash, a guess verifies exactly
  when it is the password that was set.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the counting invariant.
* `guesses_bounded`: the guesses ever evaluated number at most the limit times
  one more than the number of resets.
* `locked_refuses`: at the limit no attempt is reserved, so no guess is
  evaluated, correct or not.
* `recover_always_allowed`, `recover_signs_in`: a magic link always opens the
  account and signs in.
* `lockout_never_permanent`: from every state, a state with a session and an
  open password path is reachable.
* `lock_ages_out`: a locked account reopens by time alone.
* `reserve_keeps_sessions`: counting an attempt, and so locking, ends no
  session.
* `change_ends_other_sessions`, `reset_ends_all_sessions`: what a password
  change leaves.
* `stale_ticket_never_signs_in`: a ticket of an earlier password generation
  never signs in.
* `sign_in_needs_current_digest`: a sign-in by password was a guess whose
  digest is the stored one, on a ticket of the current generation.
* `can_sign_out`: every session can be ended.
* `count_after_exceeds_limit`: counting failures after verifying lets more
  guesses be evaluated than the limit.
* `saltIssued_step`: a step keeps the record of issued salts.
* `periods_reset`: resetting the failure count keeps the lockout bookkeeping
  consistent.
* `generation_step`, `generation_run`: the password generation never
  decreases.
-/

namespace Hub.Iam.Password

/-! ## Policy -/

/-- The lockout policy. -/
structure Policy where
  /-- How many attempts may be counted before the account locks. -/
  limit : Nat
  /-- How long after the last counted attempt a lock ages out, in seconds. -/
  lockout : Nat
  deriving DecidableEq, Repr

/-- What the protocol needs of a policy: at least one attempt is allowed. -/
structure Policy.Valid (policy : Policy) : Prop where
  /-- A new account is not born locked. -/
  limit_pos : 0 < policy.limit

/-- The deployed policy: ten attempts, then a fifteen-minute lock. -/
def Policy.standard : Policy := { limit := 10, lockout := 900 }

/-- The deployed policy allows at least one attempt. -/
theorem Policy.standard_valid : Policy.standard.Valid :=
  ⟨by decide⟩

/-- The guards of the password transitions and what backs each. -/
def guards : List Sql.GuardDecl :=
  [{ transition := "reserve", guard := "the counter is below the limit",
     backing := .compareAndSwap, row := "account.failures" },
   { transition := "finish", guard := "the ticket has not been spent",
     backing := .compareAndSwap, row := "the ticket row, deleted by key" },
   { transition := "finish", guard := "the ticket is of the current password generation",
     backing := .compareAndSwap, row := "account.generation" },
   { transition := "change", guard := "the password generation is the one read",
     backing := .compareAndSwap, row := "account.generation" },
   { transition := "change", guard := "the session making the change exists",
     backing := .lockedRow, row := "the session row" },
   { transition := "reset", guard := "the password generation is the one read",
     backing := .compareAndSwap, row := "account.generation" },
   { transition := "expire", guard := "the account is locked and no attempt was counted since",
     backing := .compareAndSwap, row := "account.failures, account.last_attempt" }]

/-- Every guard is backed. -/
theorem guards_backed : Sql.allBacked guards = true := by
  decide

/-! ## State -/

/-- One account. -/
structure State where
  /-- The salt of the stored digest. -/
  salt : Nat
  /-- The stored digest: the hash of the password under the salt. -/
  digest : Nat
  /-- The last salt issued. -/
  salts : Nat
  /-- The password generation, advanced each time a password is set. -/
  generation : Nat
  /-- Attempts counted since the counter was last reset. -/
  failures : Nat
  /-- When the last attempt was counted, on the counting replica's clock. -/
  lastAttempt : Nat
  /-- The outstanding tickets, each naming the generation it verifies
  against. -/
  tickets : List Nat
  /-- The live sessions, by identifier. -/
  sessions : List Nat
  /-- The last session identifier issued. -/
  issued : Nat
  /-- How many attempts were ever counted. Kept to state the bound. -/
  reserved : Nat
  /-- How many guesses were ever evaluated. Kept to state the bound. -/
  evaluated : Nat
  /-- How many times the counter was reset. Kept to state the bound. -/
  resets : Nat
  deriving DecidableEq, Repr

/-- A new account with no usable password: no digest is stored under salt
zero until a password is set. -/
def State.initial : State :=
  { salt := 0, digest := 0, salts := 0, generation := 0, failures := 0, lastAttempt := 0,
    tickets := [], sessions := [], issued := 0, reserved := 0, evaluated := 0, resets := 0 }

/-- One step. -/
inductive Event where
  /-- Set a new password after a magic link: every session ends. -/
  | reset (password : Nat)
  /-- Change the password from a live session, proving the current one. -/
  | change (session old new : Nat)
  /-- Count one attempt and hand out a ticket, by the replica's clock. -/
  | reserve (clock : Nat)
  /-- Spend a ticket with the guess that was hashed. -/
  | finish (ticket guess : Nat)
  /-- Consume a magic link: sign in and reopen the account. -/
  | recover
  /-- Reopen a locked account whose lock has aged out on this replica's
  clock. -/
  | expire (clock : Nat)
  /-- End a session. -/
  | signOut (session : Nat)
  deriving DecidableEq, Repr

variable (hash : Nat → Nat → Nat) (policy : Policy)

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .reset _ => True
  | .change session old _ => session ∈ s.sessions ∧ hash s.salt old = s.digest ∧ 0 < s.generation
  | .reserve _ => s.failures < policy.limit
  | .finish ticket _ => ticket ∈ s.tickets
  | .recover => True
  | .expire clock => s.failures = policy.limit ∧ s.lastAttempt + policy.lockout ≤ clock
  | .signOut session => session ∈ s.sessions

/-- Whether a guess on a ticket signs in: the ticket is of the current
generation, a password has been set, and the guess hashes to the stored
digest. -/
def verifies (s : State) (ticket guess : Nat) : Bool :=
  decide (ticket = s.generation) && decide (0 < s.generation) &&
    decide (hash s.salt guess = s.digest)

/-- What a step does. -/
def apply (s : State) : Event → State
  | .reset password =>
    { s with
      salt := s.salts + 1, digest := hash (s.salts + 1) password, salts := s.salts + 1,
      generation := s.generation + 1, failures := 0, sessions := [], resets := s.resets + 1 }
  | .change session _ new =>
    { s with
      salt := s.salts + 1, digest := hash (s.salts + 1) new, salts := s.salts + 1,
      generation := s.generation + 1, failures := 0, sessions := [session],
      resets := s.resets + 1 }
  | .reserve clock =>
    { s with
      failures := s.failures + 1, lastAttempt := max s.lastAttempt clock,
      tickets := s.generation :: s.tickets, reserved := s.reserved + 1 }
  | .finish ticket guess =>
    if verifies hash s ticket guess then
      { s with
        tickets := s.tickets.erase ticket, evaluated := s.evaluated + 1, failures := 0,
        sessions := (s.issued + 1) :: s.sessions, issued := s.issued + 1,
        resets := s.resets + 1 }
    else { s with tickets := s.tickets.erase ticket, evaluated := s.evaluated + 1 }
  | .recover =>
    { s with
      failures := 0, sessions := (s.issued + 1) :: s.sessions, issued := s.issued + 1,
      resets := s.resets + 1 }
  | .expire _ => { s with failures := 0, resets := s.resets + 1 }
  | .signOut session => { s with sessions := s.sessions.filter fun id => decide (id ≠ session) }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed hash policy s e ∧ t = apply hash s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- Change or sign-out: no such session. -/
  | noSuchSession
  /-- Change: the current password is wrong, or none is set. -/
  | wrongPassword
  /-- Reserve: the account is locked. -/
  | locked
  /-- Finish: no such ticket; it was spent or never issued. -/
  | noSuchTicket
  /-- Expire: the account is not locked, or the lock has not aged out on
  this replica's clock. -/
  | notExpired
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (s : State) (e : Event) : Decidable (Allowed hash policy s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .reset _ => .locked
  | .change session _ _ => firstFailure .wrongPassword [(s.sessions.contains session, .noSuchSession)]
  | .reserve _ => .locked
  | .finish _ _ => .noSuchTicket
  | .recover => .locked
  | .expire _ => .notExpired
  | .signOut _ => .noSuchSession

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed hash policy s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} :
    check hash policy s e = .ok () ↔ Allowed hash policy s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check hash policy) (apply hash) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (s : State) (events : List Event) :
    Star (Step hash policy) s (run hash policy s events).2 :=
  replay_reaches (fun _ _ => (check_iff hash policy).mp) s events

variable {hash policy}

/-! ## Storage -/

/-- After a password is set, the row holds a salt issued by that step and the
digest of the password under it. -/
theorem stored_is_digest (s : State) (password : Nat) :
    (apply hash s (.reset password)).salt = s.salts + 1 ∧
      (apply hash s (.reset password)).digest = hash (s.salts + 1) password :=
  ⟨rfl, rfl⟩

/-- Two passwords with the same digest under the new salt leave exactly the
same state: the state holds nothing of a password but its digest. -/
theorem state_depends_on_digest_only (s : State) {first second : Nat}
    (same : hash (s.salts + 1) first = hash (s.salts + 1) second) :
    apply hash s (.reset first) = apply hash s (.reset second) := by
  simp [apply, same]

/-- No salt in use is newer than the last one issued. -/
def SaltIssued (s : State) : Prop :=
  s.salt ≤ s.salts

/-- Every step keeps the salt in use among those issued. -/
theorem saltIssued_step {s : State} {e : Event} (issued : SaltIssued s) :
    SaltIssued (apply hash s e) := by
  unfold SaltIssued at *
  cases e with
  | finish ticket guess =>
    simp only [apply]
    split <;> exact issued
  | reset password => exact Nat.le_refl _
  | change session old new => exact Nat.le_refl _
  | reserve clock => exact issued
  | recover => exact issued
  | expire clock => exact issued
  | signOut session => exact issued

/-- A newly set password's salt is newer than the salt it replaces, so no
salt is used for two passwords. -/
theorem salt_never_reused {s : State} (issued : SaltIssued s) (password : Nat) :
    s.salt < (apply hash s (.reset password)).salt := by
  unfold SaltIssued at issued
  simp only [apply]
  omega

/-- The hash separates passwords under one salt. This is the only property of
the hash the model uses, and only to identify a verified guess. -/
def CollisionFree (hash : Nat → Nat → Nat) : Prop :=
  ∀ salt first second, hash salt first = hash salt second → first = second

/-- With a collision-free hash, a guess on a ticket of the current generation
verifies exactly when it is the password that was set. -/
theorem verified_is_password (free : CollisionFree hash) (s : State) (password guess : Nat) :
    verifies hash (apply hash s (.reset password)) (s.generation + 1) guess = true ↔
      guess = password := by
  have positive : 0 < s.generation + 1 := Nat.succ_pos _
  simp only [verifies, apply, decide_true, Bool.true_and, positive]
  exact ⟨fun same => free _ _ _ (of_decide_eq_true same),
    fun same => decide_eq_true (by rw [same])⟩

/-! ## Guessing is bounded -/

/-- What every reachable state satisfies. -/
structure Inv (policy : Policy) (s : State) : Prop where
  /-- The counter never passes the limit. -/
  capped : s.failures ≤ policy.limit
  /-- Every counted attempt belongs to a reset period, each of which counts
  at most the limit. -/
  periods : s.reserved ≤ policy.limit * s.resets + s.failures
  /-- Every evaluated guess and every outstanding ticket was counted. -/
  ticketed : s.evaluated + s.tickets.length ≤ s.reserved

/-- A new account satisfies the invariant. -/
theorem Inv.initial : Inv policy State.initial :=
  ⟨Nat.zero_le _, by simp [State.initial], by simp [State.initial]⟩

/-- Resetting the counter opens a new period. -/
theorem periods_reset {s : State} (inv : Inv policy s) :
    s.reserved ≤ policy.limit * (s.resets + 1) + 0 := by
  have capped := inv.capped
  have periods := inv.periods
  rw [Nat.mul_succ]
  omega

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv policy s) (step : Step hash policy s t) :
    Inv policy t := by
  obtain ⟨e, allowed, rfl⟩ := step
  have ⟨capped, periods, ticketed⟩ := inv
  cases e with
  | reset password => exact ⟨Nat.zero_le _, periods_reset inv, ticketed⟩
  | change session old new => exact ⟨Nat.zero_le _, periods_reset inv, ticketed⟩
  | recover => exact ⟨Nat.zero_le _, periods_reset inv, ticketed⟩
  | expire clock => exact ⟨Nat.zero_le _, periods_reset inv, ticketed⟩
  | signOut session => exact ⟨capped, periods, ticketed⟩
  | reserve clock =>
    simp only [Allowed] at allowed
    refine ⟨?_, ?_, ?_⟩
    · simp only [apply]
      omega
    · simp only [apply]
      omega
    · simp only [apply, List.length_cons]
      omega
  | finish ticket guess =>
    simp only [Allowed] at allowed
    have shorter : (s.tickets.erase ticket).length + 1 = s.tickets.length := by
      rw [List.length_erase_of_mem allowed]
      have := List.length_pos_of_mem allowed
      omega
    simp only [apply]
    split
    · refine ⟨Nat.zero_le _, periods_reset inv, ?_⟩
      simp only
      omega
    · refine ⟨capped, periods, ?_⟩
      simp only
      omega

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv policy s) (run : Star (Step hash policy) s t) :
    Inv policy t :=
  Star.invariant (inv := Inv policy) (step := Step hash policy)
    (fun _ _ held step => Inv.step held step) run inv

/-- The guesses ever evaluated against an account number at most the limit
for each period between resets of the counter, under every interleaving of
attempts on every replica. An attacker gets `limit` guesses per successful
sign-in, recovery, password change, or lock expiry. -/
theorem guesses_bounded {t : State} (run : Star (Step hash policy) State.initial t) :
    t.evaluated ≤ policy.limit * (t.resets + 1) := by
  have ⟨capped, periods, ticketed⟩ := Inv.reach Inv.initial run
  rw [Nat.mul_succ]
  omega

/-- At the limit no attempt is reserved: a locked account evaluates no guess,
not even the right one. -/
theorem locked_refuses {s : State} (locked : s.failures = policy.limit) (clock : Nat) :
    ¬ Allowed hash policy s (.reserve clock) := by
  simp only [Allowed]
  omega

/-! ## Lockout always has an exit -/

/-- A magic link is accepted in every state, locked or not. -/
theorem recover_always_allowed (s : State) : Allowed hash policy s .recover :=
  trivial

/-- Consuming a magic link signs in and reopens the password path. -/
theorem recover_signs_in (s : State) :
    (apply hash s .recover).failures = 0 ∧ (s.issued + 1) ∈ (apply hash s .recover).sessions :=
  ⟨rfl, by simp [apply]⟩

/-- Lockout is never permanent: from every state, whatever an attacker has
done to the counter, a state is reachable in which the account's owner is
signed in and the password path is open. The step that gets there needs no
clock. -/
theorem lockout_never_permanent (valid : policy.Valid) (s : State) :
    CanReach (Step hash policy)
      (fun t => t.sessions ≠ [] ∧ ∃ clock, Allowed hash policy t (.reserve clock)) s :=
  .after ⟨.recover, trivial, rfl⟩
    (.now ⟨by simp [apply], 0, by simpa [Allowed, apply] using valid.limit_pos⟩)

/-- A locked account also reopens by time alone: some clock reading reaches
the end of the lockout period. -/
theorem lock_ages_out (valid : policy.Valid) {s : State} (locked : s.failures = policy.limit) :
    CanReach (Step hash policy) (fun t => ∃ clock, Allowed hash policy t (.reserve clock)) s :=
  .after ⟨.expire (s.lastAttempt + policy.lockout), ⟨locked, Nat.le_refl _⟩, rfl⟩
    (.now ⟨0, by simpa [Allowed, apply] using valid.limit_pos⟩)

/-- Counting an attempt, and so locking the account, ends no session: a
signed-in owner stays signed in while someone else guesses. -/
theorem reserve_keeps_sessions (s : State) (clock : Nat) :
    (apply hash s (.reserve clock)).sessions = s.sessions :=
  rfl

/-! ## Password changes -/

/-- A password change leaves exactly the session that made it. -/
theorem change_ends_other_sessions (s : State) (session old new : Nat) :
    (apply hash s (.change session old new)).sessions = [session] :=
  rfl

/-- A password reset leaves no session. -/
theorem reset_ends_all_sessions (s : State) (password : Nat) :
    (apply hash s (.reset password)).sessions = [] :=
  rfl

/-- The password generation never moves backwards. -/
theorem generation_step (s : State) (e : Event) : s.generation ≤ (apply hash s e).generation := by
  cases e with
  | finish ticket guess =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | reset password => exact Nat.le_succ _
  | change session old new => exact Nat.le_succ _
  | reserve clock => exact Nat.le_refl _
  | recover => exact Nat.le_refl _
  | expire clock => exact Nat.le_refl _
  | signOut session => exact Nat.le_refl _

/-- The password generation never moves backwards in a run. -/
theorem generation_run {s t : State} (run : Star (Step hash policy) s t) :
    s.generation ≤ t.generation := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    exact Nat.le_trans ih (generation_step _ e)

/-- A ticket reserved before a password change never signs in afterwards,
whatever guess it carries: an attempt in flight against the old password is
dead, even if the guess was the old password. -/
theorem stale_ticket_never_signs_in {s t : State} {ticket : Nat} (old : ticket < s.generation)
    (run : Star (Step hash policy) s t) (guess : Nat) :
    (apply hash t (.finish ticket guess)).sessions = t.sessions := by
  have later := generation_run run
  have differs : ticket ≠ t.generation := by omega
  simp [apply, verifies, differs]

/-- A sign-in by password was a guess whose digest is the stored one, on a
ticket of the current generation. -/
theorem sign_in_needs_current_digest {s : State} {ticket guess : Nat}
    (signedIn : (apply hash s (.finish ticket guess)).sessions ≠ s.sessions) :
    ticket = s.generation ∧ hash s.salt guess = s.digest := by
  cases decided : verifies hash s ticket guess with
  | false => simp [apply, decided] at signedIn
  | true =>
    simp only [verifies, Bool.and_eq_true, decide_eq_true_eq] at decided
    exact ⟨decided.1.1, decided.2⟩

/-- Every session can be ended. -/
theorem can_sign_out {s : State} {session : Nat} (live : session ∈ s.sessions) :
    CanReach (Step hash policy) (fun t => session ∉ t.sessions) s :=
  .after ⟨.signOut session, live, rfl⟩ (.now (by simp [apply]))

/-! ## Why the attempt is counted first -/

/-- An attempt that verifies first and counts afterwards: the request read
the counter as `seen` at some earlier time, was let through because that was
below the limit, evaluated its guess, and then recorded the failure. -/
def countAfter (policy : Policy) (s : State) (seen : Nat) : Option State :=
  if seen < policy.limit then
    some { s with failures := s.failures + 1, evaluated := s.evaluated + 1 }
  else none

/-- With a limit of two, three requests that each read the counter at zero
all evaluate a guess: three guesses in a period that allows two. The reserved
form admits two and refuses the third before it hashes anything. -/
theorem count_after_exceeds_limit :
    let small : Policy := { limit := 2, lockout := 900 }
    ((countAfter small State.initial 0).bind fun a =>
        (countAfter small a 0).bind fun b => countAfter small b 0).map (·.evaluated) = some 3 ∧
      (run (fun salt password => salt + password) small State.initial
        [.reserve 0, .reserve 0, .reserve 0]).1 = [none, none, some .locked] := by
  decide

end Hub.Iam.Password
