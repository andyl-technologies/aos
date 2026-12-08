import Hub.Lifecycle.Trace

/-!
# Sealed secrets and key rotation

The Hub stores a few secrets in its database encrypted under an instance key:
identity-provider client secrets, the draft signing seed, invitation recovery
secrets. Every replica must be able to decrypt every one of them, and the key
must be replaceable without a moment at which some replica cannot. This
module specifies the rotation as a durable, resumable operation.

## Keys and sealed rows

A key is identified by a fingerprint derived from its material, so two
different keys never share an identifier and the identifier in a sealed value
says exactly which key opens it. The model writes the fingerprint as a
number and assumes fingerprints do not collide. A sealed row names the key it
is sealed under (`Row`).

## The rotation record

One database row holds the rotation (`Rotation`):

* `stable active`: one key is in use.
* `announced old new`: the new key is being distributed. Writers still seal
  under `old`. Each serving replica that holds both keys records an
  acknowledgement row.
* `resealing old new`: every serving replica holds both keys. Writers seal
  under `new`, and rows sealed under `old` are rewritten one at a time by
  compare-and-swap on the old ciphertext, in any number of passes.

`verify` ends the rotation: in one transaction it checks that no row is
sealed under `old` and moves the record to `stable new`, adding `old` to the
retired list. A key is never un-retired and a retired fingerprint is never
announced again, so "this key is retired" is a fact a replica can act on
after reading it, without holding any lock. A replica may drop a key only
when it is retired.

A rotation that has only been announced can be cancelled, returning to
`stable old`. A rotation that has begun resealing only goes forward.

## Replicas

A replica loads a keyring when it starts (`boot`) and may be given further
keys while it runs (`learn`). It serves only after `join`, which checks in
one transaction that its keyring holds every key the rotation record needs,
writes its membership row, and clears any acknowledgement left by an earlier
process of the same replica. A replica that starts during a rotation must
therefore load the keys the record names or it does not serve. `ack` records
that a serving replica holds the announced key.

`beginReseal` requires an acknowledgement from every membership row. A
membership row left by a dead replica is removed by `evict`; an evicted
replica is no longer a serving replica and must `join` again.

## What backs each guard

The rotation record is one row. `announce`, `cancel`, `beginReseal`, and
`verify` update it with a comparison on its current value. `join`, `ack`, and
every transaction that writes a sealed value (`seal`) lock that row and read
it, so each sees the record the others wrote. This is what makes `verify`'s
"no row is sealed under the old key" sound: no writer that read an earlier
record can commit an old-key row after it. `reseal` compares the row's old
ciphertext, so it never overwrites a value written since it read.

## Continued elsewhere

When a superseded key may leave the keyring, given that retained backups
hold rows sealed under it, is specified in `Hub.Lifecycle.Prune`.

## Theorems

* `Rotation.needed_sub_named`: every key the record needs is one it names.
* `State.put_same`, `State.put_other`: what a lookup returns after one
  replica is replaced.
* `mem_addKey_of_mem`: giving a replica a key loses none it holds.
* `Rotation.active_mem_needed`: the key writers seal under is one the record
  needs.
* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
-/

namespace Hub.Lifecycle.Seal

/-! ## The rotation record -/

/-- The durable rotation record. Keys are named by fingerprint. -/
inductive Rotation where
  /-- One key is in use. -/
  | stable (active : Nat)
  /-- A new key is being distributed; writers still use the old one. -/
  | announced (old new : Nat)
  /-- Every serving replica holds both; writers use the new one and old rows
  are being rewritten. -/
  | resealing (old new : Nat)
  deriving DecidableEq, Repr

/-- The key a writer seals a new value under. -/
def Rotation.active : Rotation → Nat
  | .stable a => a
  | .announced o _ => o
  | .resealing _ n => n

/-- The keys a serving replica must hold, which are also the keys a row may
be sealed under. -/
def Rotation.needed : Rotation → List Nat
  | .stable a => [a]
  | .announced o _ => [o]
  | .resealing o n => [o, n]

/-- Every key the record names. -/
def Rotation.named : Rotation → List Nat
  | .stable a => [a]
  | .announced o n => [o, n]
  | .resealing o n => [o, n]

/-- The key writers seal under is one every serving replica must hold. -/
theorem Rotation.active_mem_needed (rotation : Rotation) : rotation.active ∈ rotation.needed := by
  cases rotation <;> simp [Rotation.active, Rotation.needed]

/-- Every needed key is named. -/
theorem Rotation.needed_sub_named {rotation : Rotation} {k : Nat} (h : k ∈ rotation.needed) :
    k ∈ rotation.named := by
  cases rotation <;> simp_all [Rotation.needed, Rotation.named]

/-! ## State -/

/-- A sealed value in the database. -/
structure Row where
  /-- Which secret this is. -/
  id : Nat
  /-- The fingerprint of the key it is sealed under. -/
  key : Nat
  /-- The secret itself. Kept to state that resealing preserves it. -/
  plain : Nat
  deriving DecidableEq, Repr

/-- One replica's volatile state. A crash loses all of it. -/
structure Replica where
  /-- A process exists. -/
  up : Bool
  /-- This process has joined: its keyring was checked against the rotation
  record and its membership row written. -/
  joined : Bool
  /-- The keys this process holds. -/
  keys : List Nat
  deriving DecidableEq, Repr

/-- The database and every replica. -/
structure State where
  /-- The rotation record. -/
  rotation : Rotation
  /-- Every key that has been retired. -/
  retired : List Nat
  /-- The sealed rows. -/
  rows : List Row
  /-- The membership rows: replicas that joined and were not evicted. -/
  members : List Nat
  /-- The acknowledgement rows of the announced rotation. -/
  acks : List Nat
  /-- Each replica's volatile state. -/
  replicas : Nat → Replica

/-- A fresh deployment sealing under one key. -/
def State.initial (active : Nat) : State :=
  { rotation := .stable active, retired := [], rows := [], members := [], acks := [],
    replicas := fun _ => ⟨false, false, []⟩ }

/-- The state with replica `r` replaced. -/
def State.put (s : State) (r : Nat) (x : Replica) : State :=
  { s with replicas := fun j => if j = r then x else s.replicas j }

/-- The replica just written is the one read back. -/
@[simp] theorem State.put_same (s : State) (r : Nat) (x : Replica) :
    (s.put r x).replicas r = x := by
  simp [State.put]

/-- Writing one replica leaves the others alone. -/
@[simp] theorem State.put_other (s : State) {j r : Nat} (x : Replica) (h : j ≠ r) :
    (s.put r x).replicas j = s.replicas j := by
  simp [State.put, h]

/-- A keyring with one more key, not repeated if already held. -/
def addKey (k : Nat) (keys : List Nat) : List Nat :=
  if k ∈ keys then keys else k :: keys

/-- Adding a key loses none. -/
theorem mem_addKey_of_mem {x k : Nat} {keys : List Nat} (h : x ∈ keys) : x ∈ addKey k keys := by
  unfold addKey
  split
  · exact h
  · exact List.mem_cons_of_mem _ h

/-- A serving replica: a live process that joined and still has its
membership row. -/
abbrev Serving (s : State) (r : Nat) : Prop :=
  (s.replicas r).up = true ∧ (s.replicas r).joined = true ∧ r ∈ s.members

/-- One row after a compare-and-swap reseal of the secret `id`: sealed under
the new key if it is that secret and was sealed under the old key, untouched
otherwise. The plaintext is the same. -/
def resealRow (old new id : Nat) (x : Row) : Row :=
  if x.id = id ∧ x.key = old then { x with key := new } else x

/-- The rows after one compare-and-swap reseal of the secret `id` from the
old key to the new. A row not sealed under the old key is left alone. -/
def resealRows (old new id : Nat) (rows : List Row) : List Row :=
  rows.map (resealRow old new id)

/-- The pairs of a serving replica among `replicas` and a sealed row it cannot
decrypt. The reference executable prints this; `nothing_undecryptable` says
it is always empty. -/
def undecryptable (s : State) (replicas : List Nat) : List (Nat × Nat) :=
  (replicas.filter fun r => decide (Serving s r)).flatMap fun r =>
    (s.rows.filter fun x => decide (x.key ∉ (s.replicas r).keys)).map fun x => (r, x.id)

/-! ## Steps -/

/-- One step of a replica, of the operator, or of the environment. -/
inductive Event where
  /-- A process starts with a keyring. It does not serve yet. -/
  | boot (replica : Nat) (keys : List Nat)
  /-- A running process is given a key. -/
  | learn (replica : Nat) (key : Nat)
  /-- A running process discards a key. -/
  | drop (replica : Nat) (key : Nat)
  /-- A process checks its keyring against the rotation record, writes its
  membership row, and serves. -/
  | join (replica : Nat)
  /-- A serving replica acknowledges that it holds the announced key. -/
  | ack (replica : Nat)
  /-- A process dies. A graceful stop is the same step. -/
  | crash (replica : Nat)
  /-- The operator, or an expiry, removes a membership row. -/
  | evict (replica : Nat)
  /-- The operator announces a new key. -/
  | announce (key : Nat)
  /-- The operator abandons an announced rotation before any reseal. -/
  | cancel
  /-- The rotation moves from distribution to resealing. -/
  | beginReseal
  /-- A serving replica writes a sealed value for the secret `row`. -/
  | seal (replica : Nat) (row : Nat) (plain : Nat)
  /-- One compare-and-swap reseal of the secret `row`. -/
  | reseal (row : Nat)
  /-- The rotation ends: no old-key row remains and the old key is retired. -/
  | verify
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .boot r _ => (s.replicas r).up = false
  | .learn r _ => (s.replicas r).up = true
  | .drop r k => (s.replicas r).up = true ∧ k ∈ s.retired
  | .join r => (s.replicas r).up = true ∧ ∀ k ∈ s.rotation.needed, k ∈ (s.replicas r).keys
  | .ack r => Serving s r ∧ ∃ o n, s.rotation = .announced o n ∧ n ∈ (s.replicas r).keys
  | .crash r => (s.replicas r).up = true
  | .evict _ => True
  | .announce k => ∃ a, s.rotation = .stable a ∧ k ≠ a ∧ k ∉ s.retired
  | .cancel => ∃ o n, s.rotation = .announced o n
  | .beginReseal => ∃ o n, s.rotation = .announced o n ∧ ∀ m ∈ s.members, m ∈ s.acks
  | .seal r _ _ => Serving s r
  | .reseal _ => ∃ o n, s.rotation = .resealing o n
  | .verify => ∃ o n, s.rotation = .resealing o n ∧ ∀ x ∈ s.rows, x.key ≠ o

/-- What a step does. -/
def apply (s : State) : Event → State
  | .boot r keys => s.put r { up := true, joined := false, keys := keys }
  | .learn r k => s.put r { s.replicas r with keys := addKey k (s.replicas r).keys }
  | .drop r k => s.put r { s.replicas r with keys := (s.replicas r).keys.filter (· ≠ k) }
  | .join r =>
    { s.put r { s.replicas r with joined := true } with
      members := r :: s.members.filter (· ≠ r), acks := s.acks.filter (· ≠ r) }
  | .ack r => { s with acks := r :: s.acks.filter (· ≠ r) }
  | .crash r => s.put r { up := false, joined := false, keys := [] }
  | .evict r => { s with members := s.members.filter (· ≠ r), acks := s.acks.filter (· ≠ r) }
  | .announce k =>
    match s.rotation with
    | .stable a => { s with rotation := .announced a k, acks := [] }
    | _ => s
  | .cancel =>
    match s.rotation with
    | .announced o _ => { s with rotation := .stable o, acks := [] }
    | _ => s
  | .beginReseal =>
    match s.rotation with
    | .announced o n => { s with rotation := .resealing o n }
    | _ => s
  | .seal _ id plain =>
    { s with rows := ⟨id, s.rotation.active, plain⟩ :: s.rows.filter (·.id ≠ id) }
  | .reseal id =>
    match s.rotation with
    | .resealing o n => { s with rows := resealRows o n id s.rows }
    | _ => s
  | .verify =>
    match s.rotation with
    | .resealing o n => { s with rotation := .stable n, retired := o :: s.retired, acks := [] }
    | _ => s

/-- Any allowed step. -/
abbrev Step : State → State → Prop := StepOf Allowed apply

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Boot: the replica already has a process. -/
  | alreadyRunning
  /-- The replica has no process. -/
  | notRunning
  /-- Drop: the key is not retired. -/
  | notRetired
  /-- Join: the keyring lacks a key the rotation record needs. -/
  | missingKey
  /-- Ack or seal: the replica is not serving. -/
  | notServing
  /-- Ack, cancel, or begin reseal: no rotation is announced. -/
  | notAnnounced
  /-- Ack: the replica does not hold the announced key. -/
  | newKeyNotHeld
  /-- Announce: a rotation is already under way. -/
  | rotationInProgress
  /-- Announce: the key is the active one. -/
  | sameKey
  /-- Announce: the key was retired. -/
  | keyRetired
  /-- Begin reseal: a member has not acknowledged the new key. -/
  | unacknowledged
  /-- Reseal or verify: the rotation is not resealing. -/
  | notResealing
  /-- Verify: a row is still sealed under the old key. -/
  | oldKeyInUse
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. `none` accepts. -/
def check (s : State) : Event → Option Refusal
  | .boot r _ => firstFailure [(decide ((s.replicas r).up = false), .alreadyRunning)]
  | .learn r _ => firstFailure [(decide ((s.replicas r).up = true), .notRunning)]
  | .drop r k =>
    firstFailure
      [(decide ((s.replicas r).up = true), .notRunning), (decide (k ∈ s.retired), .notRetired)]
  | .join r =>
    firstFailure
      [(decide ((s.replicas r).up = true), .notRunning),
       (decide (∀ k ∈ s.rotation.needed, k ∈ (s.replicas r).keys), .missingKey)]
  | .ack r =>
    match s.rotation with
    | .announced _ n =>
      firstFailure
        [(decide (Serving s r), .notServing), (decide (n ∈ (s.replicas r).keys), .newKeyNotHeld)]
    | _ => firstFailure [(decide (Serving s r), .notServing), (false, .notAnnounced)]
  | .crash r => firstFailure [(decide ((s.replicas r).up = true), .notRunning)]
  | .evict _ => none
  | .announce k =>
    match s.rotation with
    | .stable a =>
      firstFailure [(decide (k ≠ a), .sameKey), (decide (k ∉ s.retired), .keyRetired)]
    | _ => some .rotationInProgress
  | .cancel =>
    match s.rotation with
    | .announced _ _ => none
    | _ => some .notAnnounced
  | .beginReseal =>
    match s.rotation with
    | .announced _ _ => firstFailure [(decide (∀ m ∈ s.members, m ∈ s.acks), .unacknowledged)]
    | _ => some .notAnnounced
  | .seal r _ _ => firstFailure [(decide (Serving s r), .notServing)]
  | .reseal _ =>
    match s.rotation with
    | .resealing _ _ => none
    | _ => some .notResealing
  | .verify =>
    match s.rotation with
    | .resealing o _ => firstFailure [(decide (∀ x ∈ s.rows, x.key ≠ o), .oldKeyInUse)]
    | _ => some .notResealing

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = none) : Allowed s e := by
  cases e with
  | boot r keys =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | learn r k =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | drop r k =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | join r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | ack r =>
    simp only [check] at accepted
    split at accepted
    · rename_i o n hrot
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, o, n, hrot, accepted.2.1⟩
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
  | crash r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | evict r => trivial
  | announce k =>
    simp only [check] at accepted
    split at accepted
    · rename_i a hrot
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨a, hrot, accepted.1, accepted.2.1⟩
    · cases accepted
  | cancel =>
    simp only [check] at accepted
    split at accepted
    · rename_i o n hrot
      exact ⟨o, n, hrot⟩
    · cases accepted
  | beginReseal =>
    simp only [check] at accepted
    split at accepted
    · rename_i o n hrot
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨o, n, hrot, accepted.1⟩
    · cases accepted
  | «seal» r id plain =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | reseal id =>
    simp only [check] at accepted
    split at accepted
    · rename_i o n hrot
      exact ⟨o, n, hrot⟩
    · cases accepted
  | verify =>
    simp only [check] at accepted
    split at accepted
    · rename_i o n hrot
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨o, n, hrot, accepted.1⟩
    · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = none := by
  have empty : firstFailure ([] : List (Bool × Refusal)) = none := rfl
  cases e with
  | boot r keys =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩
  | learn r k =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩
  | drop r k =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed.1, allowed.2, empty⟩
  | join r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed.1, allowed.2, empty⟩
  | ack r =>
    obtain ⟨serving, o, n, hrot, held⟩ := allowed
    simp only [check, hrot, firstFailure_cons, decide_eq_true_eq]
    exact ⟨serving, held, empty⟩
  | crash r =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩
  | evict r => rfl
  | announce k =>
    obtain ⟨a, hrot, differs, live⟩ := allowed
    simp only [check, hrot, firstFailure_cons, decide_eq_true_eq]
    exact ⟨differs, live, empty⟩
  | cancel =>
    obtain ⟨o, n, hrot⟩ := allowed
    simp only [check, hrot]
  | beginReseal =>
    obtain ⟨o, n, hrot, acked⟩ := allowed
    simp only [check, hrot, firstFailure_cons, decide_eq_true_eq]
    exact ⟨acked, empty⟩
  | «seal» r id plain =>
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed, empty⟩
  | reseal id =>
    obtain ⟨o, n, hrot⟩ := allowed
    simp only [check, hrot]
  | verify =>
    obtain ⟨o, n, hrot, clean⟩ := allowed
    simp only [check, hrot, firstFailure_cons, decide_eq_true_eq]
    exact ⟨clean, empty⟩

end Hub.Lifecycle.Seal
