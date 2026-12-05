import Sandbox.Store.Update

/-!
# The Nix daemon proxy

In closure mode a sandbox sees only the closure of its roots, yet a build
inside it must be able to use what it builds. `aos-sbx-nixproxy` sits on the
sandbox's daemon socket and forwards ordinary client requests to the host's
Nix daemon. When a request makes paths valid (a build, a substitution, an
addition, or `EnsurePath`), the proxy adds them to the sandbox's desired
roots and runs the store update procedure before it answers, so `./result`
never points at a path the sandbox cannot see. Requests that change
daemon-wide state are refused without being forwarded, and so are requests
that carry a trusted build setting: the proxy connects to the host daemon as
an untrusted user, so a sandbox can never have a build run with extra host
paths, such as a host build cache, exposed to it.

The theorems state the proxy's contract:

* after a successful build reply, every output is a registered root
  (`realize_rooted`) and, in closure mode, its closure is mounted
  (`realize_visible`);
* the proxy only adds roots, so nothing visible disappears through it
  (`handle_monotone`); only the owner's `aos-sandbox store rm` removes roots;
* a failed or refused request changes nothing (`handle_unchanged`); and
* the session's roots and mounts always match its desired roots
  (`handle_consistent`).

An open-mode sandbox sees the whole host store, so the proxy mounts nothing
for it, but it still registers each realized path as a root. Without that,
the only references to a build's outputs would be links inside the sandbox,
which the host's garbage collector cannot see: it would delete the outputs,
and they would vanish from the sandbox's view of the store.

The session's roots and mounts here are the procedure's planned results;
`Store.procedure_exec` proves that executing the actions on the real host
produces them while the garbage collector and other builds run.
-/

namespace Sandbox.Proxy

open Store

/-- A daemon request from a sandbox, classified by its effect. -/
inductive Request (α : Type) where
  /-- Reads store metadata, such as path information or validity. -/
  | query (p : α)
  /-- Builds, substitutes, or adds paths; the daemon reports `outputs`. -/
  | realize (outputs : List α)
  /-- Changes daemon-wide state: collection, store optimization or
  verification, a GC root outside the sandbox's directory, or a trusted
  setting. -/
  | administer
  /-- Carries a client-chosen build setting the daemon honors only from
  trusted users, such as extra paths to expose in the build sandbox. -/
  | override

/-- The proxy's answer to a request. -/
inductive Reply where
  | ok
  | refused
  | failed
  deriving DecidableEq

/-- How a sandbox sees the store. -/
inductive Mode where
  /-- The sandbox sees only the closure of its roots, one mount per path. -/
  | closure
  /-- The sandbox sees the whole host store through one read-only bind. -/
  | open
  /-- The sandbox gets a writable OverlayFS `/nix/store` over its read-only
  lower closure, running Nix builds inside its own cgroup, XFS quota, and
  network namespace with no host `nix-daemon` socket exposed. -/
  | local
  deriving Repr, DecidableEq

/-- The proxy's view of one sandbox. -/
structure Session (α : Type) where
  /-- The sandbox's store mode, fixed when it is created. -/
  mode : Mode
  /-- The sandbox's requested root paths. -/
  desired : List α
  /-- The registered GC roots. -/
  roots : List α
  /-- The store paths mounted one by one; none in open mode. -/
  mounted : List α

variable {α : Type} [DecidableEq α] {g : Graph α}

/-- Whether the proxy sends a request to the host's daemon. -/
def forwards : Request α → Bool
  | .administer => false
  | .override => false
  | _ => true

/-- Handles one request. `fuel` bounds the closure computation. Every realized
path becomes a root before the reply, and in closure mode its closure is
mounted too; if that fails, the reply is a failure and the session is
unchanged. -/
def handle (g : Graph α) (fuel : Nat) (s : Session α) : Request α → Reply × Session α
  | .query _ => (.ok, s)
  | .administer => (.refused, s)
  | .override => (.refused, s)
  | .realize outputs =>
    let desired := s.desired ++ diff outputs s.desired
    match s.mode with
    | .open => (.ok, { s with desired, roots := desired, mounted := [] })
    | .closure | .local =>
      match closure? g desired fuel with
      | none => (.failed, s)
      | some target =>
        match procedure g s.roots s.mounted desired target with
        | none => (.failed, s)
        | some acts =>
          (.ok, { s with desired, roots := Action.runRoots s.roots acts,
                         mounted := Action.runMounted s.mounted acts })

/-- The session's roots are its desired roots. In closure mode its mounts are
their closure; in open mode it has none. -/
def Consistent (g : Graph α) (s : Session α) : Prop :=
  (∀ r, r ∈ s.roots ↔ r ∈ s.desired) ∧
    match s.mode with
    | .closure | .local => ∀ p, p ∈ s.mounted ↔ InClosure g s.desired p
    | .open => s.mounted = []

/-- The result of a successful realization. -/
theorem handle_realize_ok {fuel : Nat} {s s' : Session α} {outputs : List α}
    (h : handle g fuel s (.realize outputs) = (.ok, s')) :
    s'.mode = s.mode ∧ s'.desired = s.desired ++ diff outputs s.desired ∧ Consistent g s' := by
  simp only [handle] at h
  split at h
  · next isOpen =>
    simp only [Prod.mk.injEq, true_and] at h
    subst h
    exact ⟨rfl, rfl, fun _ => Iff.rfl, by simp [isOpen]⟩
  · next isClosure =>
    split at h
    · simp at h
    · next target htarget =>
      split at h
      · simp at h
      · next acts hacts =>
        simp only [Prod.mk.injEq, true_and] at h
        subst h
        obtain ⟨_, roots, mounted⟩ := procedure_correct (closure?_spec htarget) hacts
        exact ⟨rfl, rfl, roots, by simpa [isClosure] using mounted⟩
  · next isLocal =>
    split at h
    · simp at h
    · next target htarget =>
      split at h
      · simp at h
      · next acts hacts =>
        simp only [Prod.mk.injEq, true_and] at h
        subst h
        obtain ⟨_, roots, mounted⟩ := procedure_correct (closure?_spec htarget) hacts
        exact ⟨rfl, rfl, roots, by simpa [isLocal] using mounted⟩

/-- After a successful build reply, every output is a registered root, in
either mode. In open mode this is the proxy's whole purpose: the sandbox's
own result links are invisible to the host's garbage collector. -/
theorem realize_rooted {fuel : Nat} {s s' : Session α} {outputs : List α}
    (h : handle g fuel s (.realize outputs) = (.ok, s')) : ∀ o ∈ outputs, o ∈ s'.roots := by
  obtain ⟨_, hdesired, roots, _⟩ := handle_realize_ok h
  intro o ho
  rw [roots, hdesired, List.mem_append, mem_diff]
  by_cases hd : o ∈ s.desired
  · exact .inl hd
  · exact .inr ⟨ho, hd⟩

/-- After a successful build reply in closure mode, every output's closure is
mounted. -/
theorem realize_visible {fuel : Nat} {s s' : Session α} {outputs : List α}
    (closure : s.mode = .closure) (h : handle g fuel s (.realize outputs) = (.ok, s')) :
    ∀ o ∈ outputs, ∀ p, InClosure g [o] p → p ∈ s'.mounted := by
  obtain ⟨hmode, _, roots, mounted⟩ := handle_realize_ok h
  simp only [hmode, closure] at mounted
  intro o ho p hp
  refine (mounted p).mpr (hp.mono ?_)
  intro r hr
  rw [List.mem_singleton] at hr
  subst hr
  exact (roots r).mp (realize_rooted h r ho)

/-- A failed or refused request changes nothing. -/
theorem handle_unchanged {fuel : Nat} {s : Session α} {req : Request α}
    (h : (handle g fuel s req).1 ≠ .ok) : (handle g fuel s req).2 = s := by
  cases req with
  | query _ => simp [handle] at h
  | administer => rfl
  | override => rfl
  | realize outputs =>
    simp only [handle] at h ⊢
    repeat' split
    all_goals simp_all

/-- The proxy refuses exactly the requests it does not forward. -/
theorem refused_iff_not_forwarded {fuel : Nat} {s : Session α} {req : Request α} :
    (handle g fuel s req).1 = .refused ↔ forwards req = false := by
  cases req with
  | query _ => simp [handle, forwards]
  | administer => simp [handle, forwards]
  | override => simp [handle, forwards]
  | realize outputs =>
    simp only [handle, forwards]
    repeat' split
    all_goals simp

/-- The proxy never removes a desired root. -/
theorem handle_monotone {fuel : Nat} {s : Session α} {req : Request α} :
    ∀ d ∈ s.desired, d ∈ (handle g fuel s req).2.desired := by
  intro d hd
  by_cases hok : (handle g fuel s req).1 = .ok
  · cases req with
    | query _ => simpa [handle] using hd
    | administer => simp [handle] at hok
    | override => simp [handle] at hok
    | realize outputs =>
      have h : handle g fuel s (.realize outputs) =
          (.ok, (handle g fuel s (.realize outputs)).2) := by
        rw [← hok]
      rw [(handle_realize_ok h).2.1]
      exact List.mem_append_left _ hd
  · rw [handle_unchanged hok]
    exact hd

/-- Every request keeps a consistent session consistent. -/
theorem handle_consistent {fuel : Nat} {s : Session α} {req : Request α}
    (consistent : Consistent g s) : Consistent g (handle g fuel s req).2 := by
  by_cases hok : (handle g fuel s req).1 = .ok
  · cases req with
    | query _ => simpa [handle] using consistent
    | administer => simp [handle] at hok
    | override => simp [handle] at hok
    | realize outputs =>
      have h : handle g fuel s (.realize outputs) =
          (.ok, (handle g fuel s (.realize outputs)).2) := by
        rw [← hok]
      exact (handle_realize_ok h).2.2
  · rw [handle_unchanged hok]
    exact consistent

end Sandbox.Proxy
