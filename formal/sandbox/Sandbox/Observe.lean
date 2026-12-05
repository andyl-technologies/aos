import Sandbox.System
import Sandbox.Relation

/-!
# Status, events, and audit

What a user sees of a sandbox must not become a second record that has to
agree with systemd and the sandbox directory.

* **Status is computed.** Each query reads the sandbox directory, the unit,
  its cgroup, and the quota. Nothing is stored for it.
* **History is the journal.** Payload output, the unit's own records, and the
  daemon's audit records are journal entries. No decision reads them
  (`decision_ignores_journal`): deleting every journal file changes no phase,
  no authorization, and no recovery; it only empties the history.
* **One audit record per request.** Before it replies, the daemon appends one
  record naming the kernel-reported client, the request, and the outcome,
  for denied and failed requests too (`step_records`). If the audit journal
  cannot be written, nothing changes (`unavailable_inert`).
* **Audit records cannot be forged.** A reader takes as audit only what the
  journal itself attributes to the daemon, a field the journal sets from the
  sender's credentials and no sender can supply. Whatever a payload or a host
  user writes leaves the audit trail as it was (`audit_unforgeable`), and the
  trail only grows (`step_audit`).

`wait` holds no events either: it reads the state again whenever systemd
signals a change to the unit.
-/

namespace Sandbox.Observe

open Authz

/-- Who the journal says wrote an entry. The journal sets this from the
sender's credentials; a sender cannot choose it. -/
inductive Sender where
  /-- `aos-sandboxd`. -/
  | daemon
  /-- The host's service manager. -/
  | manager
  /-- A process of a sandbox. -/
  | payload (id : Nat)
  /-- Any other host user. -/
  | user (uid : Nat)
  deriving Repr, DecidableEq

/-- What an entry says. Any sender may write any body. -/
inductive Body where
  /-- A request, its client, and its outcome. -/
  | request (uid : Nat) (cmd : Command) (response : Response)
  /-- A change to a sandbox's grants, its client, and its outcome. -/
  | share (uid : Nat) (id : Nat) (grants : List Grant) (response : Response)
  /-- Anything else: console output, a unit's exit, a reboot. -/
  | text (about : Nat)

/-- One journal entry. -/
structure Entry where
  sender : Sender
  body : Body

/-- The daemon's state and the journal beside it. -/
structure State where
  sys : System.State
  journal : List Entry

/-- The audit trail: the entries the journal attributes to the daemon. -/
def audit (journal : List Entry) : List Entry :=
  journal.filter fun entry => entry.sender == .daemon

/-- Handles one request and records it. With the audit journal unavailable
the request fails and nothing changes. -/
def step (pol : Policy) (capacity : Nat) (available : Bool) (peer : Peer) (st : State)
    (cmd : Command) : State × Response :=
  if available then
    let result := System.step pol capacity peer st.sys cmd
    ({ sys := result.1,
       journal := st.journal ++ [⟨.daemon, .request peer.uid cmd result.2⟩] }, result.2)
  else (st, .unavailable)

/-- Changes a sandbox's grants and records the request, under the same rule. -/
def grant (pol : Policy) (available : Bool) (peer : Peer) (st : State) (id : Nat)
    (grants : List Grant) : State × Response :=
  if available then
    let result := share pol peer st.sys.registry id grants
    ({ sys := { st.sys with registry := result.1 },
       journal := st.journal ++ [⟨.daemon, .share peer.uid id grants result.2⟩] }, result.2)
  else (st, .unavailable)

/-- Anyone else appending an entry. -/
def emit (st : State) (entry : Entry) : State :=
  { st with journal := st.journal ++ [entry] }

variable {pol : Policy} {capacity : Nat} {peer : Peer} {st : State} {cmd : Command}

/-- Every handled request appends exactly one record, naming the client the
kernel reported and the outcome, whatever the outcome was. -/
theorem step_records :
    (step pol capacity true peer st cmd).1.journal =
      st.journal ++ [⟨.daemon, .request peer.uid cmd (step pol capacity true peer st cmd).2⟩] :=
  rfl

/-- The decision and its effect are the daemon's own, whatever the journal
holds. -/
theorem decision_ignores_journal (sys : System.State) (journal journal' : List Entry) :
    (step pol capacity true peer ⟨sys, journal⟩ cmd).1.sys = (System.step pol capacity peer sys cmd).1 ∧
      (step pol capacity true peer ⟨sys, journal⟩ cmd).2 =
        (step pol capacity true peer ⟨sys, journal'⟩ cmd).2 :=
  ⟨rfl, rfl⟩

/-- Without an audit journal no request changes anything. -/
theorem unavailable_inert : step pol capacity false peer st cmd = (st, .unavailable) := rfl

/-- A change to grants is recorded like any request, moves no slot, and does
nothing without an audit journal. -/
theorem grant_records {id : Nat} {grants : List Grant} :
    (grant pol true peer st id grants).1.journal =
        st.journal ++ [⟨.daemon, .share peer.uid id grants (grant pol true peer st id grants).2⟩] ∧
      (grant pol true peer st id grants).1.sys.slots = st.sys.slots ∧
      grant pol false peer st id grants = (st, .unavailable) :=
  ⟨rfl, rfl, rfl⟩

/-- An entry from anyone but the daemon is not an audit record, whatever it
says, and changes no state. -/
theorem audit_unforgeable {entry : Entry} (foreign : entry.sender ≠ .daemon) :
    audit (emit st entry).journal = audit st.journal ∧ (emit st entry).sys = st.sys := by
  simp [audit, emit, List.filter_append, foreign]

/-- A request extends the audit trail by its own record and alters nothing
earlier in it. -/
theorem step_audit :
    audit (step pol capacity true peer st cmd).1.journal =
      audit st.journal ++
        [⟨.daemon, .request peer.uid cmd (step pol capacity true peer st cmd).2⟩] := by
  simp [audit, step, List.filter_append]

/-- A grant change extends the audit trail by its own record and alters nothing
earlier in it. -/
theorem grant_audit {id : Nat} {grants : List Grant} :
    audit (grant pol true peer st id grants).1.journal =
      audit st.journal ++
        [⟨.daemon, .share peer.uid id grants (grant pol true peer st id grants).2⟩] := by
  simp [audit, grant, List.filter_append]

/-- Every observed request keeps the underlying daemon invariant. -/
theorem step_inv (available : Bool) (inv : System.Inv capacity st.sys) :
    System.Inv capacity (step pol capacity available peer st cmd).1.sys := by
  cases available
  · exact inv
  · exact System.step_inv inv

/-- Every observed grant change keeps the underlying daemon invariant. -/
theorem grant_inv (available : Bool) {id : Nat} {grants : List Grant}
    (inv : System.Inv capacity st.sys) :
    System.Inv capacity (grant pol available peer st id grants).1.sys := by
  cases available
  · exact inv
  · exact System.shareStep_inv inv

/-- Any observed transition: a request, a grant change, or a non-daemon
journal entry. -/
inductive ObserveStep (pol : Policy) (capacity : Nat) : State → State → Prop where
  | req (available : Bool) (peer : Peer) (cmd : Command) (st : State) :
      ObserveStep pol capacity st (step pol capacity available peer st cmd).1
  | share (available : Bool) (peer : Peer) (id : Nat) (grants : List Grant) (st : State) :
      ObserveStep pol capacity st (grant pol available peer st id grants).1
  | foreign (entry : Entry) (notDaemon : entry.sender ≠ .daemon) (st : State) :
      ObserveStep pol capacity st (emit st entry)

/-- The daemon invariant holds across any sequence of observed requests, grant
changes, and arbitrary non-daemon journal emissions. -/
theorem star_inv {s t : State} (reach : Star (ObserveStep pol capacity) s t)
    (inv : System.Inv capacity s.sys) : System.Inv capacity t.sys :=
  Star.invariant (inv := fun x => System.Inv capacity x.sys)
    (fun _ _ cur s => by
      cases s with
      | req avail _ _ _ => exact step_inv avail cur
      | share avail _ _ _ _ => exact grant_inv avail cur
      | foreign _ _ _ => exact cur)
    reach inv

/-- The audit trail is strictly append-only across any sequence of requests,
grant changes, and arbitrary non-daemon journal emissions. -/
theorem star_audit_prefix {s t : State} (reach : Star (ObserveStep pol capacity) s t) :
    audit s.journal <+: audit t.journal := by
  induction reach with
  | refl => exact List.prefix_refl _
  | tail _ step ih =>
    refine ih.trans ?_
    cases step with
    | req avail _ _ _ =>
      cases avail
      · exact List.prefix_refl _
      · rw [step_audit]; exact List.prefix_append _ _
    | share avail _ _ _ _ =>
      cases avail
      · exact List.prefix_refl _
      · rw [grant_audit]; exact List.prefix_append _ _
    | foreign _ notDaemon _ =>
      rw [(audit_unforgeable notDaemon).1]
      exact List.prefix_refl _

end Sandbox.Observe
