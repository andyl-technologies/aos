import Crucible.Core.Machine

/-!
# Acyclic exact-rational signal DAG evaluator & inert-route fast-path bisimulation

Formal model of Crucible's deterministic fault-signal DAG evaluator matching
`crates/crucible/crucible-engine/src/model/fault_signal/evaluator/` and the
inert-route fast path in `binding_runtime/evaluation.rs`.

## Theorems

* `Rat.equiv_refl`, `Rat.equiv_symm`, `Rat.add_comm_equiv`: exact rational
  arithmetic properties over `(num : Int, den : Nat, den > 0)`.
* `isAcyclic_iff_acyclic`: the executable topological-index checker is sound
  and complete for DAG acyclicity.
* `evalDag_deterministic`: identical environments and DAGs produce identical
  evaluated signal vectors.
* `evalDag_length`: evaluating an `n`-node DAG produces exactly `n` values.
* `inert_fast_path_bisimulation`: skipping DAG evaluation on inert routes
  produces the exact same `ResolvedEffect` as full DAG evaluation (both per
  route and across a route table).
* `skipActiveRoute_diverges`: weakened counterexample proving that skipping an
  active (non-inert) route diverges from full evaluation.
-/

namespace Crucible.Engine.FaultSignal.Evaluator

/-! ## Part 1: Exact rational numbers `(num : Int, den : Nat, den > 0)` -/

/-- Exact rational number represented as an integer numerator and strictly
positive natural denominator (`num / den`). -/
structure Rat where
  /-- Numerator. -/
  num : Int
  /-- Strictly positive denominator. -/
  den : Nat
  /-- Proof that `den > 0`. -/
  denPos : 0 < den
  deriving DecidableEq, Repr

namespace Rat

/-- Embeds an integer as an exact rational (`n / 1`). -/
def ofInt (n : Int) : Rat where
  num := n
  den := 1
  denPos := Nat.zero_lt_one

/-- Exact rational zero (`0 / 1`). -/
def zero : Rat := ofInt 0

/-- Exact rational one (`1 / 1`). -/
def one : Rat := ofInt 1

/-- Constructs a rational from `(num, den)`, falling back to `0 / 1` when `den = 0`. -/
def mkSafe (num : Int) (den : Nat) : Rat :=
  if h : 0 < den then { num, den, denPos := h } else zero

/-- Exact addition (`a.num * b.den + b.num * a.den`) / (`a.den * b.den`). -/
def add (a b : Rat) : Rat where
  num := a.num * (b.den : Int) + b.num * (a.den : Int)
  den := a.den * b.den
  denPos := Nat.mul_pos a.denPos b.denPos

/-- Exact subtraction (`a.num * b.den - b.num * a.den`) / (`a.den * b.den`). -/
def sub (a b : Rat) : Rat where
  num := a.num * (b.den : Int) - b.num * (a.den : Int)
  den := a.den * b.den
  denPos := Nat.mul_pos a.denPos b.denPos

/-- Exact multiplication (`a.num * b.num`) / (`a.den * b.den`). -/
def mul (a b : Rat) : Rat where
  num := a.num * b.num
  den := a.den * b.den
  denPos := Nat.mul_pos a.denPos b.denPos

/-- Exact rational comparison `a ≥ b` via cross multiplication (`a.num * b.den ≥ b.num * a.den`). -/
def geBool (a b : Rat) : Bool :=
  decide (b.num * (a.den : Int) ≤ a.num * (b.den : Int))

/-- Clamps negative rationals to `Rat.zero`. -/
def clampNonNeg (a : Rat) : Rat :=
  if a.num < 0 then zero else a

/-- Mathematical equivalence of exact rationals via cross multiplication. -/
def equiv (a b : Rat) : Prop :=
  a.num * (b.den : Int) = b.num * (a.den : Int)

/-- `equiv` is reflexive. -/
theorem equiv_refl (a : Rat) : equiv a a := rfl

/-- `equiv` is symmetric. -/
theorem equiv_symm {a b : Rat} (h : equiv a b) : equiv b a := h.symm

/-- Exact rational addition is commutative up to `equiv`. -/
theorem add_comm_equiv (a b : Rat) : equiv (add a b) (add b a) := by
  unfold equiv add
  dsimp only
  rw [Int.add_comm, Nat.mul_comm a.den b.den]

end Rat

/-! ## Part 2: Acyclic topological signal DAG -/

/-- Pure signal operator referencing earlier nodes by topological index. -/
inductive SignalOp where
  /-- Constant exact rational value. -/
  | const (val : Rat)
  /-- External input channel read from the evaluation environment. -/
  | input (slot : Nat)
  /-- Sum of two earlier nodes `lhs` and `rhs`. -/
  | add (lhs rhs : Nat)
  /-- Difference of two earlier nodes `lhs - rhs`. -/
  | sub (lhs rhs : Nat)
  /-- Product of two earlier nodes `lhs * rhs`. -/
  | mul (lhs rhs : Nat)
  /-- Clamp an earlier node at zero (`max(0, src)`). -/
  | clampNonNeg (src : Nat)
  deriving DecidableEq, Repr

/-- Checks that every node index referenced by `op` is strictly less than `idx`. -/
def opRefsLt (idx : Nat) : SignalOp → Bool
  | .const _ => true
  | .input _ => true
  | .add l r => decide (l < idx) && decide (r < idx)
  | .sub l r => decide (l < idx) && decide (r < idx)
  | .mul l r => decide (l < idx) && decide (r < idx)
  | .clampNonNeg s => decide (s < idx)

/-- Acyclicity predicate: every node at position `i` references only indices `< i`. -/
def Acyclic (nodes : List SignalOp) : Prop :=
  ∀ i, (h : i < nodes.length) → opRefsLt i (nodes[i]'h) = true

/-- Executable acyclicity checker traversing the DAG from index `idx`. -/
def isAcyclicFrom (idx : Nat) : List SignalOp → Bool
  | [] => true
  | op :: rest => opRefsLt idx op && isAcyclicFrom (idx + 1) rest

/-- Executable acyclicity checker for a signal DAG. -/
def isAcyclic (nodes : List SignalOp) : Bool :=
  isAcyclicFrom 0 nodes

private theorem isAcyclicFrom_iff (idx : Nat) (nodes : List SignalOp) :
    isAcyclicFrom idx nodes = true ↔
      ∀ i, (h : i < nodes.length) → opRefsLt (idx + i) (nodes[i]'h) = true := by
  induction nodes generalizing idx with
  | nil =>
    simp [isAcyclicFrom]
  | cons op rest ih =>
    simp only [isAcyclicFrom, Bool.and_eq_true, ih]
    constructor
    · rintro ⟨h0, hrest⟩ i hi
      cases i with
      | zero =>
        simpa using h0
      | succ k =>
        have hk : k < rest.length := Nat.lt_of_succ_lt_succ hi
        have h := hrest k hk
        have heq : idx + 1 + k = idx + (k + 1) := by omega
        rw [← heq]
        exact h
    · intro hall
      refine ⟨by simpa using hall 0 (Nat.zero_lt_succ _), ?_⟩
      intro k hk
      have h := hall (k + 1) (Nat.succ_lt_succ hk)
      have heq : idx + 1 + k = idx + (k + 1) := by omega
      rw [heq]
      exact h

/-- `isAcyclic` is sound and complete for `Acyclic`. -/
theorem isAcyclic_iff_acyclic (nodes : List SignalOp) :
    isAcyclic nodes = true ↔ Acyclic nodes := by
  simpa [isAcyclic, Acyclic] using isAcyclicFrom_iff 0 nodes

/-- Evaluates one `SignalOp` against `env` and already-computed `values`. -/
def evalOp (env : Nat → Rat) (values : Array Rat) : SignalOp → Rat
  | .const v => v
  | .input slot => env slot
  | .add l r => Rat.add (values.getD l Rat.zero) (values.getD r Rat.zero)
  | .sub l r => Rat.sub (values.getD l Rat.zero) (values.getD r Rat.zero)
  | .mul l r => Rat.mul (values.getD l Rat.zero) (values.getD r Rat.zero)
  | .clampNonNeg s => Rat.clampNonNeg (values.getD s Rat.zero)

/-- Evaluates a signal DAG in topological order, returning the array of node values. -/
def evalDag (env : Nat → Rat) (nodes : List SignalOp) : Array Rat :=
  nodes.foldl (fun acc op => acc.push (evalOp env acc op)) #[]

/-- Topological DAG evaluation is strictly deterministic. -/
theorem evalDag_deterministic {env1 env2 : Nat → Rat} {nodes1 nodes2 : List SignalOp}
    (henv : ∀ s, env1 s = env2 s) (hnodes : nodes1 = nodes2) :
    evalDag env1 nodes1 = evalDag env2 nodes2 := by
  subst hnodes
  have hfun : env1 = env2 := funext henv
  subst hfun
  rfl

private theorem foldl_push_size (f : Array Rat → SignalOp → Rat)
    (acc : Array Rat) (nodes : List SignalOp) :
    (nodes.foldl (fun a op => a.push (f a op)) acc).size = acc.size + nodes.length := by
  induction nodes generalizing acc with
  | nil => simp
  | cons op rest ih =>
    simp only [List.foldl_cons, List.length_cons]
    rw [ih]
    simp [Array.size_push]
    omega

/-- Evaluating an `n`-node DAG produces exactly `n` signal values. -/
theorem evalDag_size (env : Nat → Rat) (nodes : List SignalOp) :
    (evalDag env nodes).size = nodes.length := by
  simpa [evalDag] using foldl_push_size (evalOp env) #[] nodes

/-! ## Part 3: Route bindings and inert-route fast-path bisimulation -/

/-- Fault binding attached to one route and one signal output index. -/
structure RouteBinding where
  /-- Identifier of the route targeted by this binding. -/
  routeId : Nat
  /-- Whether this route has an active binding (`false` = inert route). -/
  active : Bool
  /-- Signal DAG output index driving this binding. -/
  signalIdx : Nat
  /-- Activation threshold compared against the signal output. -/
  threshold : Rat
  deriving DecidableEq, Repr

/-- Resolved effect produced for one route at an evaluation boundary. -/
structure ResolvedEffect where
  /-- Identifier of the targeted route. -/
  routeId : Nat
  /-- Whether a fault effect applies on this route. -/
  applied : Bool
  /-- Resolved exact rational magnitude (`0` when not applied). -/
  magnitude : Rat
  deriving DecidableEq, Repr

/-- Full reference evaluation: always evaluates the entire signal DAG first,
then gates the resolved effect by `b.active` and `val ≥ b.threshold`. -/
def evalRouteFull (env : Nat → Rat) (nodes : List SignalOp) (b : RouteBinding) : ResolvedEffect :=
  let values := evalDag env nodes
  if !b.active then
    { routeId := b.routeId, applied := false, magnitude := Rat.zero }
  else
    let v := values.getD b.signalIdx Rat.zero
    if Rat.geBool v b.threshold then
      { routeId := b.routeId, applied := true, magnitude := v }
    else
      { routeId := b.routeId, applied := false, magnitude := Rat.zero }

/-- Fast-path evaluation: immediately returns the empty effect for inert routes
(`b.active = false`) without evaluating the signal DAG. -/
def evalRouteFast (env : Nat → Rat) (nodes : List SignalOp) (b : RouteBinding) : ResolvedEffect :=
  if !b.active then
    { routeId := b.routeId, applied := false, magnitude := Rat.zero }
  else
    let values := evalDag env nodes
    let v := values.getD b.signalIdx Rat.zero
    if Rat.geBool v b.threshold then
      { routeId := b.routeId, applied := true, magnitude := v }
    else
      { routeId := b.routeId, applied := false, magnitude := Rat.zero }

/-- Inert-route fast-path bisimulation: skipping DAG evaluation on inert routes
produces the exact same resolved effect as full evaluation for every route. -/
theorem inert_fast_path_bisimulation (env : Nat → Rat) (nodes : List SignalOp) (b : RouteBinding) :
    evalRouteFast env nodes b = evalRouteFull env nodes b := by
  unfold evalRouteFast evalRouteFull
  cases b.active <;> rfl

/-- List-level inert-route fast-path bisimulation across an entire route table. -/
theorem inert_fast_path_bisimulation_all (env : Nat → Rat) (nodes : List SignalOp)
    (bindings : List RouteBinding) :
    bindings.map (evalRouteFast env nodes) = bindings.map (evalRouteFull env nodes) := by
  induction bindings with
  | nil => rfl
  | cons b rest ih =>
    simp only [List.map_cons, inert_fast_path_bisimulation, ih]

/-! ## Part 4: Weakened counterexample -/

/-- Weakened fast path that erroneously skips evaluation unconditionally
(even on active routes). -/
def evalRouteSkipAll (_env : Nat → Rat) (_nodes : List SignalOp) (b : RouteBinding) :
    ResolvedEffect :=
  { routeId := b.routeId, applied := false, magnitude := Rat.zero }

/-- Weakened counterexample: skipping evaluation on an active route whose signal
exceeds its threshold diverges from full evaluation. -/
theorem skipActiveRoute_diverges :
    ∃ env nodes b, b.active = true ∧
      evalRouteSkipAll env nodes b ≠ evalRouteFull env nodes b := by
  let env : Nat → Rat := fun _ => Rat.ofInt 5
  let nodes : List SignalOp := [.input 0]
  let b : RouteBinding :=
    { routeId := 1, active := true, signalIdx := 0, threshold := Rat.ofInt 3 }
  refine ⟨env, nodes, b, rfl, ?_⟩
  intro heq
  have happ := congrArg ResolvedEffect.applied heq
  simp [evalRouteSkipAll, evalRouteFull, evalDag, evalOp, Rat.geBool, Rat.ofInt, b, nodes, env] at happ

end Crucible.Engine.FaultSignal.Evaluator
