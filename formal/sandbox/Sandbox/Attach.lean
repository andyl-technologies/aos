import Sandbox.Relation

/-!
# Attachments

A sandbox's spec may attach host directories, and exports of other sandboxes,
under `/mnt/NAME`. An attachment can be added, replaced, or removed while the
sandbox runs; a spec bind is simply an attachment made before the first
start. The daemon mounts as root, so an attachment is a request for root to
open something on a user's behalf.

The mounts live in a per-sandbox staging directory on the host. The sandbox's
`/mnt` is a slave bind of it, and mount propagation carries each change into
the running sandbox, exactly as for the store. The design decisions are:

* **Open once, as the owner.** At every start and every attach the daemon
  opens the source with the sandbox owner's credentials and mounts the object
  it opened; root never resolves the path again. A sandbox therefore never
  holds something its owner could not open directly (`open_permitted`), and a
  path replaced or re-permissioned since is judged as it is now.
* **Replace beneath.** A replacement is mounted beneath the current mount and
  the old one is then removed, so a lookup of `/mnt/NAME` sees the old tree or
  the new one and never an empty directory (`replace_old_or_new`).
* **Reconcile from what is mounted.** One idempotent routine compares the
  staging directory with the spec and issues the steps that make them agree,
  from any state a crash can leave (`reconcile_exact`).
* **Detach is not revocation.** The kernel does not lock a mount that
  propagates into a running sandbox: the payload can unmount it, keep its own
  copy after the host removes it, or stop further propagation. The host
  therefore guarantees only what it *adds*: everything the payload holds was
  mounted by the host during this run, with no more access than it was given
  (`held_granted`), and stopping the sandbox is the only revocation
  (`stop_revokes`). The same holds for the store's mounts.
* **A fork by another user carries no attachments** (`fork_foreign`). The
  child's attachments would be opened with the child owner's credentials, so
  keeping them would let the parent's owner choose paths for another user's
  credentials to open.
-/

namespace Sandbox.Attach

/-- How an attachment may be used. -/
inductive Access where
  | read
  | write
  deriving Repr, DecidableEq

/-- What an attachment names. -/
inductive Source where
  /-- A host directory, by path. -/
  | host (path : Nat)
  /-- An export of a sandbox; always read-only. -/
  | export (exporter name : Nat)
  /-- A content-addressed Terrane exposure; always read-only. -/
  | terrane (commit : Nat)
  deriving Repr, DecidableEq

/-- One attachment in a spec. -/
structure Attachment where
  source : Source
  access : Access
  deriving Repr, DecidableEq

/-- A mount the host made: the object that was opened, not its path, and the
access it was mounted with. -/
structure Mounted where
  object : Nat
  access : Access
  deriving Repr, DecidableEq

/-- What opening a source with a user's credentials yields: the object, or
refusal. An export is refused unless its sandbox has the same owner. -/
abbrev Opens := Nat → Source → Access → Option Nat

/-! ## Opening -/

/-- Opens one attachment as the owner. An export or Terrane exposure is never
opened writable. -/
def openOne (opens : Opens) (owner : Nat) (attachment : Attachment) : Option Mounted :=
  match attachment.source, attachment.access with
  | .export _ _, .write => none
  | .terrane _, .write => none
  | source, access => (opens owner source access).map fun object => ⟨object, access⟩

/-- Opens every attachment of a spec at a start, or returns `none` when the
owner may not open one of them, in which case the sandbox does not start. -/
def openAll (opens : Opens) (owner : Nat) : List (Nat × Attachment) → Option (List (Nat × Mounted))
  | [] => some []
  | (name, attachment) :: rest =>
    match openOne opens owner attachment, openAll opens owner rest with
    | some mounted, some others => some ((name, mounted) :: others)
    | _, _ => none

/-- What a fork's child keeps of its parent's attachments. -/
def forkSpec (peer owner : Nat) (spec : List (Nat × Attachment)) : List (Nat × Attachment) :=
  if peer = owner then spec else []

variable {opens : Opens} {owner : Nat}

/-- A mounted attachment is the object the owner's own open returned, with
the access the spec asked for. -/
theorem openOne_permitted {attachment : Attachment} {mounted : Mounted}
    (h : openOne opens owner attachment = some mounted) :
    opens owner attachment.source attachment.access = some mounted.object ∧
      mounted.access = attachment.access := by
  unfold openOne at h
  split at h
  · simp at h
  · simp at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨object, opened, rfl⟩ := h
    exact ⟨opened, rfl⟩

/-- An export is only ever mounted read-only. -/
theorem export_read_only {attachment : Attachment} {mounted : Mounted} {exporter name : Nat}
    (h : openOne opens owner attachment = some mounted)
    (isExport : attachment.source = .export exporter name) : mounted.access = .read := by
  obtain ⟨source, access⟩ := attachment
  simp only at isExport
  subst isExport
  cases access with
  | read => exact (openOne_permitted h).2
  | write => simp [openOne] at h

/-- A Terrane attachment is only ever mounted read-only. -/
theorem terrane_read_only {attachment : Attachment} {mounted : Mounted} {commit : Nat}
    (h : openOne opens owner attachment = some mounted)
    (isTerrane : attachment.source = .terrane commit) : mounted.access = .read := by
  obtain ⟨source, access⟩ := attachment
  simp only at isTerrane
  subst isTerrane
  cases access with
  | read => exact (openOne_permitted h).2
  | write => simp [openOne] at h

/-- Every attachment a started sandbox has, its owner could open directly
with the same access. -/
theorem open_permitted :
    ∀ {spec : List (Nat × Attachment)} {mounts : List (Nat × Mounted)},
      openAll opens owner spec = some mounts →
      ∀ entry ∈ mounts, ∃ attachment, (entry.1, attachment) ∈ spec ∧
        opens owner attachment.source attachment.access = some entry.2.object ∧
        entry.2.access = attachment.access
  | [], mounts, h, entry, mem => by
    simp only [openAll, Option.some.injEq] at h
    subst h
    simp at mem
  | (name, attachment) :: rest, mounts, h, entry, mem => by
    simp only [openAll] at h
    split at h
    · next mounted others opened restOpened =>
      simp only [Option.some.injEq] at h
      subst h
      rcases List.mem_cons.mp mem with rfl | mem
      · obtain ⟨object, access⟩ := openOne_permitted opened
        exact ⟨attachment, List.mem_cons_self .., object, access⟩
      · obtain ⟨found, inRest, object, access⟩ := open_permitted restOpened entry mem
        exact ⟨found, List.mem_cons_of_mem _ inRest, object, access⟩
    · simp at h

/-- A fork by another user carries no attachments. -/
theorem fork_foreign {peer : Nat} {spec : List (Nat × Attachment)} (other : peer ≠ owner) :
    forkSpec peer owner spec = [] := by
  simp [forkSpec, other]

/-- A fork by the owner keeps the attachments; they are opened again, as the
owner, when the child first starts. -/
theorem fork_same (spec : List (Nat × Attachment)) : forkSpec owner owner spec = spec := by
  simp [forkSpec]

/-! ## The staging directory

Each name in the staging directory holds a stack of mounts; a lookup sees the
top one. -/

/-- One change to the stack at a name. -/
inductive Step where
  /-- Mount on the empty directory. -/
  | mount (mounted : Mounted)
  /-- Mount beneath the current top mount. -/
  | beneath (mounted : Mounted)
  /-- Remove the top mount. -/
  | pop
  deriving Repr, DecidableEq

/-- The stack after a step, or `none` when the step does not apply. -/
def Step.apply : List Mounted → Step → Option (List Mounted)
  | [], .mount mounted => some [mounted]
  | top :: rest, .beneath mounted => some (top :: mounted :: rest)
  | _ :: rest, .pop => some rest
  | _, _ => none

/-- Runs steps in order. -/
def run (stack : List Mounted) : List Step → Option (List Mounted)
  | [] => some stack
  | step :: steps => (step.apply stack).bind fun stack' => run stack' steps

/-- The steps that make a name's stack agree with the spec, from whatever is
mounted there now. -/
def reconcile (want : Option Mounted) : List Mounted → List Step
  | [] =>
    match want with
    | none => []
    | some mounted => [.mount mounted]
  | [top] =>
    match want with
    | none => [.pop]
    | some mounted => if top = mounted then [] else [.beneath mounted, .pop]
  | _ :: next :: rest => .pop :: reconcile want (next :: rest)

/-- What a lookup of the name sees. -/
def visible (stack : List Mounted) : Option Mounted :=
  stack.head?

/-- Reconciling ends with exactly the wanted mount, or none, from every
state. This is also the recovery theorem: after a crash at any step the
routine is run again from what it finds. -/
theorem reconcile_exact (want : Option Mounted) :
    ∀ stack : List Mounted, run stack (reconcile want stack) = some want.toList
  | [] => by cases want <;> simp [reconcile, run, Step.apply]
  | [top] => by
    cases want with
    | none => simp [reconcile, run, Step.apply]
    | some mounted =>
      by_cases same : top = mounted
      · simp [reconcile, run, same]
      · simp [reconcile, run, Step.apply, same]
  | _ :: next :: rest => by
    have ih := reconcile_exact want (next :: rest)
    simpa [reconcile, run, Step.apply] using ih

/-- Replacing a mount shows the old tree, then the new one, at every step:
never an empty directory and never anything else. -/
theorem replace_old_or_new {old new : Mounted} {k : Nat} {stack : List Mounted}
    (h : run [old] ((reconcile (some new) [old]).take k) = some stack) :
    visible stack = some old ∨ visible stack = some new := by
  by_cases same : old = new
  · simp only [reconcile, same, ite_true, List.take_nil, run, Option.some.injEq] at h
    subst h
    exact .inr (by simp [visible])
  · simp only [reconcile, same, ite_false] at h
    match k with
    | 0 =>
      simp only [List.take_zero, run, Option.some.injEq] at h
      subst h
      exact .inl rfl
    | 1 =>
      simp only [List.take_succ_cons, List.take_zero, run, Step.apply, Option.bind_some,
        Option.some.injEq] at h
      subst h
      exact .inl rfl
    | n + 2 =>
      simp only [List.take_succ_cons, List.take_nil, run, Step.apply, Option.bind_some,
        Option.some.injEq] at h
      subst h
      exact .inr rfl

/-! ## What the payload holds

The host cannot control which of its mounts a payload keeps, only which it
adds. -/

/-- The mounts the host has made during this run and the ones the payload can
still reach. -/
structure View where
  granted : List Mounted
  held : List Mounted

/-- Something that changes what the payload holds. -/
inductive Event where
  /-- The host mounts something; it propagates into the sandbox. -/
  | hostMount (mounted : Mounted)
  /-- The host unmounts something; the payload may have kept its own copy. -/
  | hostUnmount (mounted : Mounted) (kept : Bool)
  /-- The payload unmounts something from its own view. -/
  | payloadUnmount (mounted : Mounted)
  /-- The sandbox stops: its mount namespace is destroyed. -/
  | stop

/-- The view after an event. A mount's access never changes: the kernel keeps
a read-only mount read-only in the sandbox, on copies too. -/
def View.step (view : View) : Event → View
  | .hostMount mounted =>
    { granted := mounted :: view.granted, held := mounted :: view.held }
  | .hostUnmount mounted kept =>
    if kept then view else { view with held := view.held.filter fun m => m != mounted }
  | .payloadUnmount mounted => { view with held := view.held.filter fun m => m != mounted }
  | .stop => { granted := [], held := [] }

/-- Everything the payload holds, the host mounted during this run with the
same access. -/
theorem held_granted {view : View} (wf : ∀ m ∈ view.held, m ∈ view.granted) (event : Event) :
    ∀ m ∈ (view.step event).held, m ∈ (view.step event).granted := by
  cases event with
  | hostMount mounted =>
    intro m mem
    rcases List.mem_cons.mp mem with rfl | mem
    · exact List.mem_cons_self ..
    · exact List.mem_cons_of_mem _ (wf m mem)
  | hostUnmount mounted kept =>
    cases kept with
    | true => exact wf
    | false => exact fun m mem => wf m (List.mem_filter.mp mem).1
  | payloadUnmount mounted => exact fun m mem => wf m (List.mem_filter.mp mem).1
  | stop => simp [View.step]

/-- Stopping the sandbox leaves the payload holding nothing. -/
theorem stop_revokes (view : View) : (view.step .stop).held = [] := rfl

/-! ## Idempotence, crash recovery, multi-step payload view, and beneath-mount necessity -/

/-- Reconciling a stack that already matches `want` does nothing. -/
theorem reconcile_idempotent (want : Option Mounted) :
    reconcile want want.toList = [] := by
  cases want with
  | none => rfl
  | some m => simp [reconcile]

/-- Every prefix of a successful mount-step run also runs. -/
theorem run_take :
    ∀ {steps : List Step} {stack stack' : List Mounted} (k : Nat),
      run stack steps = some stack' → ∃ mid, run stack (steps.take k) = some mid
  | [], stack, _, _, _ => ⟨stack, by simp [run]⟩
  | _ :: _, stack, _, 0, _ => ⟨stack, by simp [run]⟩
  | s :: ss, stack, _, k + 1, h => by
    simp only [run] at h
    cases applied : s.apply stack with
    | none => simp [applied] at h
    | some next =>
      simp only [applied, Option.bind_some] at h
      obtain ⟨mid, hmid⟩ := run_take k h
      exact ⟨mid, by simp [List.take_succ_cons, run, applied, hmid]⟩

/-- Crash recovery: interrupting `reconcile` after any number of steps `k`
leaves a mount stack from which running `reconcile` again converges to exactly
the wanted mount. -/
theorem reconcile_crash_recover (want : Option Mounted) (stack : List Mounted) (k : Nat) :
    ∃ mid, run stack ((reconcile want stack).take k) = some mid ∧
      run mid (reconcile want mid) = some want.toList := by
  obtain ⟨mid, hmid⟩ := run_take k (reconcile_exact want stack)
  exact ⟨mid, hmid, reconcile_exact want mid⟩

/-- Replacing an attachment by unmounting first and mounting second (instead of
mounting beneath) exposes an empty directory to concurrent lookups at step 1,
proving `MOVE_MOUNT_BENEATH` (`Step.beneath`) is necessary for seamless
replacement. -/
theorem naive_replace_shows_empty (old new : Mounted) :
    ∃ mid, run [old] (([.pop, .mount new] : List Step).take 1) = some mid ∧
      visible mid = none :=
  ⟨[], rfl, rfl⟩

/-- One step of what the payload holds. -/
def View.StepRel (v v' : View) : Prop :=
  ∃ e : Event, v' = v.step e

/-- Across any sequence of host mounts, unmounts, payload unmounts, and stops,
everything the payload holds was mounted by the host during this run with the
same access. -/
theorem View.star_held_granted {v v' : View} (reach : Star View.StepRel v v')
    (wf : ∀ m ∈ v.held, m ∈ v.granted) : ∀ m ∈ v'.held, m ∈ v'.granted :=
  Star.invariant (fun _ _ inv ⟨e, eq⟩ => eq ▸ held_granted inv e) reach wf

end Sandbox.Attach
