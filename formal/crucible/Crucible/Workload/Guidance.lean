import Crucible.Workload.Env
import Lean.Data.Json

/-!
# Lean-guided exploration interface (`Crucible.Workload.Guidance`)

Defines the pure, deterministic guidance types and abstract-state deduplication
policy shared between user-authored workload specifications and Crucible's
guided search engine over `crucible.formal-oracle.v1`:

* `AbstractDedupMode` (`soft | hard`) and `DedupDecision`
  (`explore | deprioritize | prune`): formalizes why Crucible defaults to soft
  deduplication (penalizing revisits without pruning) so distinct concrete
  states collapsing to the same abstract key remain reachable for finding
  implementation-level bugs, while opt-in hard deduplication still preserves
  full abstract-state coverage.
* `ForkInterest`, `InvariantMargin`, `AdversarialSeed`, `GuidanceSnapshot`, and
  `WorkloadGuidance`: pure deterministic contract for abstract state keys,
  signed invariant headroom margins, fork-anchor interest scores, adversarial
  seed traces, and causal event filtering.

## Wire format (`crucible.formal-oracle.v1`)

```json
{
  "abstract_state_key": "beam=beam-b|link=up|inflight=critical|hq=1|lq=1|fault=clean",
  "transition_kind": "emit_high",
  "margins": {"bdp_headroom": 12, "queue_headroom": 4},
  "fork_interest": {"priority": 950, "tags": ["near_bdp_cliff", "priority_contention", "beam_handoff"], "recommended_anchor": true},
  "causally_relevant_seqs": [0, 2, 5]
}
```

## Theorems

* `soft_dedup_never_prunes`: under `AbstractDedupMode.soft`, `decideDedup`
  never returns `.prune`.
* `soft_dedup_penalizes_revisit`: revisiting a seen abstract key under `.soft`
  returns `.deprioritize` with a strictly positive revisit count.
* `hard_dedup_prunes_seen`: revisiting a seen abstract key under `.hard`
  returns `.prune`.
* `hard_dedup_preserves_abstract_coverage`: pruning duplicate abstract keys
  under `.hard` still visits every distinct abstract key appearing in a finite
  trace.
* `soft_dedup_visits_all_concrete`: `.soft` deduplication visits every concrete
  state in a finite trace without dropping any entry.
* `hard_dedup_can_skip_distinct_concrete_state`: weakened/contrast theorem
  exhibiting two distinct concrete states sharing one abstract key where
  `.hard` prunes the second state while `.soft` still explores it.
* `guidance_deterministic`: equal inputs `(s, e, causalSeqs)` always yield
  identical `GuidanceSnapshot`s.
* `causal_filter_subset`: filtering an event list by `causallyRelevant` always
  produces a `List.Sublist` of the original event sequence.
-/

namespace Crucible.Workload

open Lean

/-! ## Part 1: Abstract-state deduplication policy -/

/-- Deduplication mode controlling how Crucible treats revisited abstract state
keys during guided campaign exploration. -/
inductive AbstractDedupMode where
  /-- Penalizes revisited abstract keys without ever pruning concrete states. -/
  | soft
  /-- Prunes states whose abstract key has already been visited. -/
  | hard
  deriving DecidableEq, Repr, BEq

namespace AbstractDedupMode

/-- Canonical wire name for an `AbstractDedupMode`. -/
def name : AbstractDedupMode → String
  | .soft => "soft"
  | .hard => "hard"

/-- Parses a wire name into an `AbstractDedupMode`. -/
def parse? : String → Option AbstractDedupMode
  | "soft" => some .soft
  | "hard" => some .hard
  | _ => none

end AbstractDedupMode

/-- Action taken by the search frontier when evaluating a candidate state's
abstract key against the multiset of previously visited abstract keys. -/
inductive DedupDecision where
  /-- First visit to this abstract key: explore at normal priority. -/
  | explore
  /-- Revisited abstract key under soft dedup: keep exploring with penalty. -/
  | deprioritize (revisitCount : Nat)
  /-- Revisited abstract key under hard dedup: prune from the frontier. -/
  | prune
  deriving DecidableEq, Repr, BEq

namespace DedupDecision

/-- Serializes a `DedupDecision` as JSON for conformance vectors. -/
def toJson : DedupDecision → Json
  | .explore =>
    Json.mkObj [("decision", Json.str "explore")]
  | .deprioritize count =>
    Json.mkObj
      [("decision", Json.str "deprioritize"),
       ("revisit_count", Json.num count)]
  | .prune =>
    Json.mkObj [("decision", Json.str "prune")]

end DedupDecision

/-- Pure deduplication decision for candidate `key` given prior visited abstract
keys `seen` under `mode`. -/
def decideDedup (mode : AbstractDedupMode) (seen : List String) (key : String) :
    DedupDecision :=
  let count := seen.count key
  if count == 0 then
    .explore
  else
    match mode with
    | .soft => .deprioritize count
    | .hard => .prune

/-- Simulates frontier exploration over a finite sequence of concrete states
with an accumulator of visited abstract keys. -/
def exploreTraceAux {γ : Type} (mode : AbstractDedupMode) (keyOf : γ → String)
    (seen : List String) : List γ → List γ
  | [] => []
  | c :: rest =>
    let k := keyOf c
    match decideDedup mode seen k with
    | .prune => exploreTraceAux mode keyOf seen rest
    | .explore | .deprioritize _ => c :: exploreTraceAux mode keyOf (k :: seen) rest

/-- Simulates frontier exploration starting from an empty visited-key history. -/
def exploreTrace {γ : Type} (mode : AbstractDedupMode) (keyOf : γ → String)
    (trace : List γ) : List γ :=
  exploreTraceAux mode keyOf [] trace

/-! ## Part 2: Guidance contract types -/

/-- Search priority and anchor recommendation for forking from a state. -/
structure ForkInterest where
  /-- Deterministic priority score (higher means more interesting to fork). -/
  priority : Nat
  /-- Semantic tags classifying why this state is interesting. -/
  tags : List String
  /-- Whether this state is recommended as a campaign fork anchor. -/
  recommendedAnchor : Bool
  deriving DecidableEq, Repr, BEq

/-- Signed headroom margin for one named safety invariant (`≥ 0` means within
the invariant boundary; smaller values indicate proximity to a cliff). -/
structure InvariantMargin where
  /-- Stable snake_case margin name (for example `"bdp_headroom"`). -/
  name : String
  /-- Signed distance to the invariant boundary. -/
  margin : Int
  deriving DecidableEq, Repr, BEq

/-- Deterministic adversarial trace prefix targeting a specific invariant. -/
structure AdversarialSeed where
  /-- Stable identifier for this adversarial seed. -/
  seedId : String
  /-- Name of the safety invariant stressed by this seed. -/
  targetInvariant : String
  /-- Semantic search tags associated with this seed. -/
  tags : List String
  /-- Canonical `WorldObs` event prefix driving the workload to the anchor. -/
  events : List WorldObs
  deriving DecidableEq, Repr, BEq

/-- One candidate controllable decision submitted to `score_choices` over
`crucible.formal-oracle.v2`. -/
structure ChoiceCandidate where
  /-- Decision family (e.g. `"fault_injection"`, `"packet_drop"`, `"preemption"`). -/
  decisionKind : String
  /-- Target fault binding, link, or node identifier. -/
  bindingOrNode : String
  /-- Serialized candidate value or action label. -/
  candidateValue : String
  deriving DecidableEq, Repr, BEq

/-- One action-conditioned suggested choice with a deterministic fixed-point
prior in millionths (`0..=1_000_000`), emitted either inside
`GuidanceSnapshot.suggestedChoices` or in response to `score_choices`. -/
structure SuggestedChoice where
  /-- Decision family matching `ChoiceCandidate.decisionKind`. -/
  decisionKind : String
  /-- Target fault binding, link, or node identifier. -/
  bindingOrNode : String
  /-- Serialized candidate value or action label. -/
  candidateValue : String
  /-- Deterministic fixed-point prior score in millionths (`1_000_000` == 1.0). -/
  priorMicros : Nat
  /-- Short machine-readable rationale for the assigned prior. -/
  reason : String := ""
  deriving DecidableEq, Repr, BEq

/-- Per-step guidance payload emitted over `crucible.formal-oracle.v2` (and `v1`). -/
structure GuidanceSnapshot where
  /-- Canonical abstract-state equivalence key for deduplication. -/
  abstractStateKey : String
  /-- Canonical name of the transition that produced this state. -/
  transitionKind : String
  /-- Signed safety-invariant headroom margins at this state. -/
  margins : List InvariantMargin
  /-- Fork-anchor priority, tags, and anchor recommendation. -/
  forkInterest : ForkInterest
  /-- Sequence indices of causally relevant predecessor observations. -/
  causallyRelevantSeqs : List Nat
  /-- Optional action-conditioned suggested choices (`v2`; omitted on the wire when empty). -/
  suggestedChoices : List SuggestedChoice := []
  deriving DecidableEq, Repr, BEq

/-- Default uniform choice scorer returning a neutral `500_000` micros prior
when a `WorkloadGuidance` does not supply custom action-conditioned scoring. -/
def defaultScoreChoice {σ : Type} (_s : σ) (c : ChoiceCandidate) : SuggestedChoice :=
  { decisionKind := c.decisionKind
    bindingOrNode := c.bindingOrNode
    candidateValue := c.candidateValue
    priorMicros := 500000
    reason := "default_uniform_prior" }

/-- Pure deterministic guidance interface paired with a `WorkloadSpec`. -/
structure WorkloadGuidance (σ ε : Type) where
  /-- Projects concrete model state `σ` to its canonical abstract-state key. -/
  abstractStateKey : σ → String
  /-- Names the kind of projected transition `ε`. -/
  transitionKind : ε → String
  /-- Computes signed safety-invariant headroom margins for state `σ`. -/
  invariantMargins : σ → List InvariantMargin
  /-- Scores fork-anchor interest for state `σ`. -/
  forkInterest : σ → ForkInterest
  /-- Deterministic adversarial trace seeds exported to campaign hosts. -/
  adversarialSeeds : List AdversarialSeed
  /-- Reports whether transition `ε` is causally relevant from state `σ`. -/
  causallyRelevant : σ → ε → Bool
  /-- Optional state-conditioned suggested choices attached to `GuidanceSnapshot`. -/
  suggestChoices : σ → List SuggestedChoice := fun _ => []
  /-- Pure action-conditioned choice scorer used by `score_choices` (`v2`). -/
  scoreChoice : σ → ChoiceCandidate → SuggestedChoice := defaultScoreChoice

namespace WorkloadGuidance

variable {σ ε : Type}

/-- Computes the deterministic `GuidanceSnapshot` for state `s`, transition `e`,
and causal predecessor sequence list `causalSeqs`. -/
def snapshot (g : WorkloadGuidance σ ε) (s : σ) (e : ε) (causalSeqs : List Nat) :
    GuidanceSnapshot where
  abstractStateKey := g.abstractStateKey s
  transitionKind := g.transitionKind e
  margins := g.invariantMargins s
  forkInterest := g.forkInterest s
  causallyRelevantSeqs := causalSeqs
  suggestedChoices := g.suggestChoices s

/-- Computes a `GuidanceSnapshot` using an explicit transition kind tag (for
example `"idle"` on initial query or an observation kind with empty projection). -/
def snapshotWithKind (g : WorkloadGuidance σ ε) (s : σ) (kind : String)
    (causalSeqs : List Nat) : GuidanceSnapshot where
  abstractStateKey := g.abstractStateKey s
  transitionKind := kind
  margins := g.invariantMargins s
  forkInterest := g.forkInterest s
  causallyRelevantSeqs := causalSeqs
  suggestedChoices := g.suggestChoices s

/-- Scores a list of candidate choices purely from state `s` without mutating state. -/
def scoreChoices (g : WorkloadGuidance σ ε) (s : σ) (choices : List ChoiceCandidate) :
    List SuggestedChoice :=
  choices.map (g.scoreChoice s)

/-- Retains only transitions in `events` that `g.causallyRelevant s` marks
causally relevant. -/
def filterCausal (g : WorkloadGuidance σ ε) (s : σ) (events : List ε) : List ε :=
  events.filter (g.causallyRelevant s)

end WorkloadGuidance

/-! ## Part 3: JSON wire encoders (`crucible.formal-oracle.v1`) -/

private def arrJson {τ : Type} (render : τ → Json) (values : List τ) : Json :=
  Json.arr (values.foldl (fun acc v => acc.push (render v)) #[])

namespace ForkInterest

/-- Serializes a `ForkInterest` into its wire JSON object. -/
def toJson (fi : ForkInterest) : Json :=
  Json.mkObj
    [("priority", Json.num fi.priority),
     ("tags", arrJson Json.str fi.tags),
     ("recommended_anchor", Json.bool fi.recommendedAnchor)]

end ForkInterest

namespace InvariantMargin

/-- Serializes a single `InvariantMargin` entry as `{"name", "margin"}`. -/
def toJson (m : InvariantMargin) : Json :=
  Json.mkObj
    [("name", Json.str m.name),
     ("margin", Json.num (JsonNumber.fromInt m.margin))]

end InvariantMargin

/-- Serializes a list of `InvariantMargin` values as the compact wire object
mapping each margin name to its signed integer value. -/
def marginsToJson (margins : List InvariantMargin) : Json :=
  Json.mkObj (margins.map fun m => (m.name, Json.num (JsonNumber.fromInt m.margin)))

namespace AdversarialSeed

/-- Serializes an `AdversarialSeed` into its wire JSON object. -/
def toJson (seed : AdversarialSeed) : Json :=
  Json.mkObj
    [("seed_id", Json.str seed.seedId),
     ("target_invariant", Json.str seed.targetInvariant),
     ("tags", arrJson Json.str seed.tags),
     ("events", arrJson WorldObs.toJson seed.events)]

end AdversarialSeed

namespace ChoiceCandidate

private def getOrStr (j : Json) (key : String) (default : String := "") : String :=
  ((j.getObjValAs? String key).toOption).getD default

/-- Serializes a `ChoiceCandidate` into its canonical wire JSON object. -/
def toJson (c : ChoiceCandidate) : Json :=
  Json.mkObj
    [("decision_kind", Json.str c.decisionKind),
     ("binding_or_node", Json.str c.bindingOrNode),
     ("candidate_value", Json.str c.candidateValue)]

/-- Parses one `ChoiceCandidate` JSON object from a `score_choices` request. -/
def fromJson (j : Json) : Except String ChoiceCandidate := do
  let decisionKind ← j.getObjValAs? String "decision_kind"
  let bindingOrNode := getOrStr j "binding_or_node"
  let candidateValue ← j.getObjValAs? String "candidate_value"
  return { decisionKind, bindingOrNode, candidateValue }

end ChoiceCandidate

namespace SuggestedChoice

/-- Serializes a `SuggestedChoice` into its canonical wire JSON object. -/
def toJson (sc : SuggestedChoice) : Json :=
  Json.mkObj
    [("decision_kind", Json.str sc.decisionKind),
     ("binding_or_node", Json.str sc.bindingOrNode),
     ("candidate_value", Json.str sc.candidateValue),
     ("prior_micros", Json.num sc.priorMicros),
     ("reason", Json.str sc.reason)]

/-- Parses one `SuggestedChoice` JSON object. -/
def fromJson (j : Json) : Except String SuggestedChoice := do
  let decisionKind ← j.getObjValAs? String "decision_kind"
  let bindingOrNode := ((j.getObjValAs? String "binding_or_node").toOption).getD ""
  let candidateValue ← j.getObjValAs? String "candidate_value"
  let priorMicros ← j.getObjValAs? Nat "prior_micros"
  let reason := ((j.getObjValAs? String "reason").toOption).getD ""
  return { decisionKind, bindingOrNode, candidateValue, priorMicros, reason }

end SuggestedChoice

namespace GuidanceSnapshot

/-- Serializes a `GuidanceSnapshot` into the canonical `"guidance"` JSON object.
Omits `"suggested_choices"` when empty so `crucible.formal-oracle.v1` responses
remain byte-for-byte compatible. -/
def toJson (snap : GuidanceSnapshot) : Json :=
  let base : List (String × Json) :=
    [("abstract_state_key", Json.str snap.abstractStateKey),
     ("transition_kind", Json.str snap.transitionKind),
     ("margins", marginsToJson snap.margins),
     ("fork_interest", snap.forkInterest.toJson),
     ("causally_relevant_seqs", arrJson (fun (n : Nat) => Json.num n) snap.causallyRelevantSeqs)]
  let extras : List (String × Json) :=
    if snap.suggestedChoices.isEmpty then
      []
    else
      [("suggested_choices", arrJson SuggestedChoice.toJson snap.suggestedChoices)]
  Json.mkObj (base ++ extras)

/-- Returns both the nested `"guidance"` object and the promoted top-level
guidance fields attached to accepted `step` and `step_batch` responses. -/
def wireFields (snap : GuidanceSnapshot) : List (String × Json) :=
  let base : List (String × Json) :=
    [("abstract_state_key", Json.str snap.abstractStateKey),
     ("margins", marginsToJson snap.margins),
     ("fork_interest", snap.forkInterest.toJson),
     ("causally_relevant_seqs", arrJson (fun (n : Nat) => Json.num n) snap.causallyRelevantSeqs)]
  let suggested : List (String × Json) :=
    if snap.suggestedChoices.isEmpty then
      []
    else
      [("suggested_choices", arrJson SuggestedChoice.toJson snap.suggestedChoices)]
  base ++ suggested ++ [("guidance", snap.toJson)]

end GuidanceSnapshot

/-! ## Part 4: Deduplication, determinism, and causal-filtering theorems -/

/-- Under `AbstractDedupMode.soft`, `decideDedup` never prunes any candidate
state, preserving completeness for implementation-level bugs that share an
abstract state key. -/
theorem soft_dedup_never_prunes (seen : List String) (key : String) :
    decideDedup .soft seen key ≠ .prune := by
  unfold decideDedup
  dsimp only
  split <;> simp

/-- Under `AbstractDedupMode.soft`, revisiting an abstract key already in `seen`
returns `.deprioritize` with a strictly positive revisit count. -/
theorem soft_dedup_penalizes_revisit (seen : List String) (key : String)
    (hmem : key ∈ seen) :
    decideDedup .soft seen key = .deprioritize (seen.count key) ∧
      0 < seen.count key := by
  have hpos : 0 < seen.count key := List.count_pos_iff.mpr hmem
  have hne : (seen.count key == 0) = false := by
    cases hc : seen.count key with
    | zero => omega
    | succ _ => rfl
  refine ⟨?_, hpos⟩
  unfold decideDedup
  simp [hne]

/-- Under `AbstractDedupMode.hard`, revisiting an abstract key already in `seen`
returns `.prune`. -/
theorem hard_dedup_prunes_seen (seen : List String) (key : String)
    (hmem : key ∈ seen) :
    decideDedup .hard seen key = .prune := by
  have hpos : 0 < seen.count key := List.count_pos_iff.mpr hmem
  have hne : (seen.count key == 0) = false := by
    cases hc : seen.count key with
    | zero => omega
    | succ _ => rfl
  unfold decideDedup
  simp [hne]

private theorem exploreTraceAux_hard_covers {γ : Type} (keyOf : γ → String) :
    ∀ (trace : List γ) (seen : List String) (k : String),
      k ∈ trace.map keyOf → k ∉ seen →
      k ∈ (exploreTraceAux .hard keyOf seen trace).map keyOf
  | [], _, _, hk, _ => by
    cases hk
  | c :: rest, seen, k, hk, hnotseen => by
    dsimp only [exploreTraceAux]
    cases hdec : decideDedup .hard seen (keyOf c) with
    | prune =>
      have hmemc : keyOf c ∈ seen := by
        unfold decideDedup at hdec
        dsimp only at hdec
        cases hc : seen.count (keyOf c) with
        | zero => simp [hc] at hdec
        | succ _ => exact List.count_pos_iff.mp (by omega)
      simp only [List.map_cons, List.mem_cons] at hk
      rcases hk with rfl | hkrest
      · exact False.elim (hnotseen hmemc)
      · exact exploreTraceAux_hard_covers keyOf rest seen k hkrest hnotseen
    | explore =>
      simp only [List.map_cons, List.mem_cons] at hk ⊢
      rcases hk with rfl | hkrest
      · exact Or.inl rfl
      · by_cases heq : k = keyOf c
        · exact Or.inl heq
        · apply Or.inr
          refine exploreTraceAux_hard_covers keyOf rest (keyOf c :: seen) k hkrest ?_
          simp [heq, hnotseen]
    | deprioritize _ =>
      simp only [List.map_cons, List.mem_cons] at hk ⊢
      rcases hk with rfl | hkrest
      · exact Or.inl rfl
      · by_cases heq : k = keyOf c
        · exact Or.inl heq
        · apply Or.inr
          refine exploreTraceAux_hard_covers keyOf rest (keyOf c :: seen) k hkrest ?_
          simp [heq, hnotseen]

/-- Pruning duplicate abstract keys under `AbstractDedupMode.hard` still visits
every distinct abstract key reachable in any finite trace. -/
theorem hard_dedup_preserves_abstract_coverage {γ : Type} (keyOf : γ → String)
    (trace : List γ) (k : String) (hk : k ∈ trace.map keyOf) :
    k ∈ (exploreTrace .hard keyOf trace).map keyOf :=
  exploreTraceAux_hard_covers keyOf trace [] k hk (by simp)

private theorem exploreTraceAux_soft_eq {γ : Type} (keyOf : γ → String) :
    ∀ (trace : List γ) (seen : List String),
      exploreTraceAux .soft keyOf seen trace = trace
  | [], _ => rfl
  | c :: rest, seen => by
    dsimp only [exploreTraceAux]
    cases hdec : decideDedup .soft seen (keyOf c) with
    | prune =>
      exact False.elim (soft_dedup_never_prunes seen (keyOf c) hdec)
    | explore =>
      exact congrArg (c :: ·) (exploreTraceAux_soft_eq keyOf rest (keyOf c :: seen))
    | deprioritize _ =>
      exact congrArg (c :: ·) (exploreTraceAux_soft_eq keyOf rest (keyOf c :: seen))

/-- Under `AbstractDedupMode.soft`, every concrete state in a finite trace is
visited without pruning. -/
theorem soft_dedup_visits_all_concrete {γ : Type} (keyOf : γ → String)
    (trace : List γ) :
    exploreTrace .soft keyOf trace = trace :=
  exploreTraceAux_soft_eq keyOf trace []

/-- Weakened/contrast theorem: two distinct concrete states `c1 ≠ c2` sharing
one abstract key cause `.hard` deduplication to prune `c2` while `.soft`
deduplication still explores `c2`. -/
theorem hard_dedup_can_skip_distinct_concrete_state :
    ∃ (keyOf : Nat → String) (c1 c2 : Nat),
      c1 ≠ c2 ∧
      keyOf c1 = keyOf c2 ∧
      decideDedup .hard [keyOf c1] (keyOf c2) = .prune ∧
      decideDedup .soft [keyOf c1] (keyOf c2) ≠ .prune ∧
      c2 ∉ exploreTrace .hard keyOf [c1, c2] ∧
      c2 ∈ exploreTrace .soft keyOf [c1, c2] := by
  refine ⟨fun _ => "beam=beam-0|link=up|inflight=low|hq=0|lq=0|fault=clean",
    1, 2, by decide, rfl, by decide, by decide, by decide, by decide⟩

/-- Guidance snapshot construction is purely deterministic: equal inputs always
yield identical `GuidanceSnapshot`s. -/
theorem guidance_deterministic {σ ε : Type} (g : WorkloadGuidance σ ε)
    {s1 s2 : σ} {e1 e2 : ε} {c1 c2 : List Nat}
    (hs : s1 = s2) (he : e1 = e2) (hc : c1 = c2) :
    g.snapshot s1 e1 c1 = g.snapshot s2 e2 c2 := by
  subst hs
  subst he
  subst hc
  rfl

/-- Filtering an event sequence by `causallyRelevant` produces a sublist of the
original event sequence. -/
theorem causal_filter_subset {σ ε : Type} (g : WorkloadGuidance σ ε)
    (s : σ) (events : List ε) :
    (g.filterCausal s events).Sublist events :=
  List.filter_sublist

end Crucible.Workload
