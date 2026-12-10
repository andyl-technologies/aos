import Terrane.Cache.Reapi
import Terrane.Provenance.Router

/-!
# REAPI ActionCache Projection through Labeled Multimap & Selector

Routes `action_digest -> Set<ActionResult>` through the authenticated labeled
multimap and provenance `Selector` (`Terrane.Provenance.select` /
`authorizedSelectActionResultTransitive`), enforcing:

1. **Size-Complete `actionKey` & Pre-Filtered Binding Validity:**
   `actionKey action = <alg>/<hash>/<decimal-size>` uniquely identifies
   `(alg, hash, size)` (`actionKey_injective` on valid 64-hex digests).
   `ActionBindingValid` validates `Reapi.validHash action.hash`, exact
   `b.action = action`, namespace/key agreement, and `b.variant.contentId =
   Blake3.hash256 b.resultBytes` **before** running `Provenance.select` so
   malformed bindings can never shadow valid ones.
2. **Fallible Protobuf Directory Parsing & Transitive CAS Completeness (`expandTreesChecked`):**
   Uses a fallible `parseDir : Bytes → Option (List BlobDigest × List BlobDigest)`
   returning `(files, subdirs)`:
   * Fails closed (`none`) if ANY directory blob is missing from `cas` OR fails
     protobuf parsing (`parseDir bytes = none`, `expandTreesChecked_corrupt_fail_closed`).
   * Checks `files` for CAS presence & digest verification ONLY (never tries to
     parse regular file payloads as `Directory` protobufs!).
   * Recursively expands `subdirs` up to `depth`, failing closed (`none`) if
     `depth` is exhausted while any directory still has non-empty `subdirs`
     (`expandTreesChecked_depth0_fail_closed`).
   * Guarantees that EVERY direct output blob, EVERY transitively reachable
     directory (`DirReachable`), AND EVERY file inside any transitively
     reachable directory (`FileReachable`) at **every** depth `k : Nat` is
     present and digest-verified in `cas` (`getActionResult_transitive_complete`).
3. **End-to-End Authorized Composition (`authorizedSelectActionResultTransitive`):**
   Composes `Authz.authorize`, `selectorAdmittedByToken`,
   `freshnessPolicyAllowed`, full `Manifest` ↔ `Snapshot` ↔ `l1` binding,
   `collectValidatedWalEntries`, `Multimap.overlayAttributed`, and
   `variantOfRecord` end-to-end with transitive CAS checking.
-/

namespace Terrane.Cache.ReapiCatalog

open Terrane.Ident (ascii)
open Terrane.Cache.Reapi
open Terrane.Provenance

/-- Multimap namespace for REAPI ActionCache results. -/
def reapiAcNamespace : Bytes := ascii "reapi-ac"

/-- Domain separation tag for REAPI ActionResult catalog `contentId` digests. -/
def actionResultContentDomain : Bytes := ascii "terrane-reapi-action-result-v1"

/-- Domain-separated BLAKE3 digest for a REAPI `ActionResult` protobuf payload
used as the catalog `contentId` (preventing cross-object digest collisions with
`Ident.id` / `Ident.fileId` / `RecallTarget.contentDigest`, while keeping
protocol-level SHA-256 `BlobDigest`s unchanged). -/
def actionResultContentId (resultBytes : Bytes) : Digest :=
  ⟨Blake3.hash256 (actionResultContentDomain ++ 0x00 :: resultBytes)⟩

/-- Encodes a REAPI `BlobDigest` into a multimap key `<alg>/<hash>/<20-digit-size>`. -/
def actionKey (action : BlobDigest) : Bytes :=
  action.alg.dir ++ [0x2F] ++ action.hash ++ [0x2F] ++ Format.Keys.seqText action.size

private theorem slash_not_in_dir (alg : DigestAlg) : (0x2F : UInt8) ∉ alg.dir := by
  cases alg <;> decide

private theorem slash_not_in_validHash {h : Bytes} (hv : validHash h = true) :
    (0x2F : UInt8) ∉ h := by
  intro hMem
  unfold validHash at hv
  simp only [Bool.and_eq_true, List.all_eq_true] at hv
  have hHex := hv.2 (0x2F : UInt8) hMem
  revert hHex; decide

private theorem sep_split_injective {a₁ a₂ b₁ b₂ : Bytes} {sep : UInt8}
    (na₁ : sep ∉ a₁) (na₂ : sep ∉ a₂)
    (same : a₁ ++ sep :: b₁ = a₂ ++ sep :: b₂) : a₁ = a₂ ∧ b₁ = b₂ := by
  induction a₁ generalizing a₂ with
  | nil =>
    cases a₂ with
    | nil => cases same; exact ⟨rfl, rfl⟩
    | cons y ys =>
      cases same
      exact absurd List.mem_cons_self na₂
  | cons x xs ih =>
    cases a₂ with
    | nil =>
      cases same
      exact absurd List.mem_cons_self na₁
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at same
      obtain ⟨rfl, hRest⟩ := same
      have ⟨hTail, hB⟩ := ih
        (fun h => na₁ (List.mem_cons_of_mem _ h))
        (fun h => na₂ (List.mem_cons_of_mem _ h))
        hRest
      exact ⟨congrArg (List.cons x) hTail, hB⟩

/-- Distinct valid `BlobDigest`s (varying in algorithm, hash, or 64-bit size)
map to distinct multimap keys. -/
theorem actionKey_injective {a b : BlobDigest}
    (va : validHash a.hash = true) (vb : validHash b.hash = true)
    (sa : a.size < Format.Keys.seqLimit) (sb : b.size < Format.Keys.seqLimit)
    (same : actionKey a = actionKey b) : a = b := by
  unfold actionKey at same
  have h1 : a.alg.dir ++ 0x2F :: (a.hash ++ 0x2F :: Format.Keys.seqText a.size) =
      b.alg.dir ++ 0x2F :: (b.hash ++ 0x2F :: Format.Keys.seqText b.size) := by
    simpa [List.append_assoc] using same
  obtain ⟨hDir, hRest⟩ := sep_split_injective (slash_not_in_dir a.alg) (slash_not_in_dir b.alg) h1
  have hAlg : a.alg = b.alg := DigestAlg.dir_injective hDir
  obtain ⟨hHash, hSizeBytes⟩ := sep_split_injective (slash_not_in_validHash va) (slash_not_in_validHash vb) hRest
  have hNum := congrArg Format.Keys.number hSizeBytes
  unfold Format.Keys.seqText at hNum
  rw [Format.Keys.number_digits (Nat.lt_trans sa Format.Keys.seqLimit_lt_pow),
      Format.Keys.number_digits (Nat.lt_trans sb Format.Keys.seqLimit_lt_pow)] at hNum
  have hSize : a.size = b.size := Option.some.inj hNum
  cases a; cases b
  simp only at hAlg hHash hSize
  subst hAlg; subst hHash; subst hSize; rfl

/-- One candidate ActionCache realization in the labeled multimap. -/
structure ActionBinding where
  action : BlobDigest
  resultBytes : Bytes
  variant : Variant
  deriving DecidableEq, Repr

/-- Well-formedness check run BEFORE tier selection: validates the action
digest's hash format and 64-bit size bound, exact `b.action = action`,
namespace/key agreement, and domain-separated `b.variant.contentId =
actionResultContentId b.resultBytes`. -/
def ActionBindingValid (action : BlobDigest) (b : ActionBinding) : Bool :=
  validHash action.hash &&
    decide (action.size < Format.Keys.seqLimit) &&
    (b.action == action) &&
    (b.variant.ns == reapiAcNamespace) &&
    (b.variant.key == actionKey action) &&
    (b.variant.contentId == actionResultContentId b.resultBytes)

/-! ## Fallible Directory Parsing, Inductive Transitive Reachability & Fail-Closed Expansion -/

/-- `DirReachable cas parseDir k roots d` holds when directory `d` is reachable
from `roots` in at most `k` subdirectory hops through readable, validly parsed
`Directory` blobs in `cas`. -/
inductive DirReachable (cas : Reapi.Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    Nat → List BlobDigest → BlobDigest → Prop where
  | base {k : Nat} {roots : List BlobDigest} {d : BlobDigest} :
      d ∈ roots → DirReachable cas parseDir k roots d
  | step {k : Nat} {roots : List BlobDigest} {parent sub : BlobDigest}
      {bytes : Bytes} {files subdirs : List BlobDigest} :
      DirReachable cas parseDir k roots parent →
      Reapi.readBlob cas parent = some bytes →
      parseDir bytes = some (files, subdirs) →
      sub ∈ subdirs →
      DirReachable cas parseDir (k + 1) roots sub

/-- `FileReachable cas parseDir k roots f` holds when regular file digest `f`
appears in the `files` list of some directory reachable in `k` hops from `roots`. -/
def FileReachable (cas : Reapi.Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest))
    (k : Nat) (roots : List BlobDigest) (f : BlobDigest) : Prop :=
  ∃ dir bytes files subdirs,
    DirReachable cas parseDir k roots dir ∧
    Reapi.readBlob cas dir = some bytes ∧
    parseDir bytes = some (files, subdirs) ∧
    f ∈ files

/-- Reads and parses every `Directory` blob in `roots`, returning concatenated
`(files, subdirs)`. Fails closed (`none`) if ANY directory blob is missing from
`cas` OR fails protobuf parsing (`parseDir bytes = none`). -/
def readLevelDirs (cas : Reapi.Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    List BlobDigest → Option (List BlobDigest × List BlobDigest)
  | [] => some ([], [])
  | d :: rest =>
    match Reapi.readBlob cas d with
    | none => none
    | some bytes =>
      match parseDir bytes, readLevelDirs cas parseDir rest with
      | some (files, subdirs), some (moreFiles, moreSubdirs) =>
        some (files ++ moreFiles, subdirs ++ moreSubdirs)
      | _, _ => none

private theorem readLevelDirs_some {cas : Reapi.Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {roots allFiles allSubdirs : List BlobDigest}
    (ok : readLevelDirs cas parseDir roots = some (allFiles, allSubdirs)) :
    ∀ d ∈ roots, ∃ bytes files subdirs,
      Reapi.readBlob cas d = some bytes ∧
      parseDir bytes = some (files, subdirs) ∧
      (∀ f ∈ files, f ∈ allFiles) ∧
      (∀ s ∈ subdirs, s ∈ allSubdirs) := by
  induction roots generalizing allFiles allSubdirs with
  | nil => intro _ h; cases h
  | cons d rest ih =>
    unfold readLevelDirs at ok
    cases hRead : Reapi.readBlob cas d with
    | none => simp [hRead] at ok
    | some bytes =>
      simp only [hRead] at ok
      cases hParse : parseDir bytes with
      | none => simp [hParse] at ok
      | some pair =>
        obtain ⟨files, subdirs⟩ := pair
        cases hRest : readLevelDirs cas parseDir rest with
        | none => simp [hParse, hRest] at ok
        | some more =>
          obtain ⟨moreFiles, moreSubdirs⟩ := more
          simp only [hParse, hRest, Option.some.injEq, Prod.mk.injEq] at ok
          obtain ⟨rfl, rfl⟩ := ok
          have hIh := ih hRest
          intro x hx
          rcases List.mem_cons.mp hx with rfl | hTl
          · exact ⟨bytes, files, subdirs, hRead, hParse,
              fun f hf => List.mem_append_left _ hf,
              fun s hs => List.mem_append_left _ hs⟩
          · obtain ⟨bs, fs, ss, hR, hP, hF, hS⟩ := hIh x hTl
            exact ⟨bs, fs, ss, hR, hP,
              fun f hf => List.mem_append_right _ (hF f hf),
              fun s hs => List.mem_append_right _ (hS s hs)⟩

/-- Fail-closed bounded tree expansion using fallible `parseDir`:
* At `depth = 0`: reads and parses every directory in `roots`; succeeds with
  `some (roots ++ files)` ONLY when `subdirs = []` (fails closed on missing
  directory, corrupt protobuf, OR unexpanded subdirectories!).
* At `depth + 1`: reads and parses every directory in `roots` into
  `(files, subdirs)`, recursively expands `subdirs` at `depth`, and returns
  `some (roots ++ files ++ sub)` (files are checked for CAS presence only —
  never parsed as `Directory` protos!). -/
def expandTreesChecked (cas : Reapi.Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    Nat → List BlobDigest → Option (List BlobDigest)
  | 0, roots =>
    match readLevelDirs cas parseDir roots with
    | some (files, []) => some (roots ++ files)
    | _ => none
  | depth + 1, roots =>
    match readLevelDirs cas parseDir roots with
    | none => none
    | some (files, subdirs) =>
      match expandTreesChecked cas parseDir depth subdirs with
      | none => none
      | some sub => some (roots ++ files ++ sub)

/-- **Complete Arbitrary-Depth Soundness of `expandTreesChecked`:**
Whenever `expandTreesChecked cas parseDir depth roots = some all`:
1. EVERY reachable directory `d` (`DirReachable cas parseDir k roots d`) for ALL
   `k : Nat` belongs to `all`, AND
2. EVERY regular file `f` inside ANY reachable directory (`FileReachable cas
   parseDir k roots f`) for ALL `k : Nat` belongs to `all`! -/
theorem expandTreesChecked_complete {cas : Reapi.Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)} :
    ∀ (depth : Nat) (roots all : List BlobDigest),
      expandTreesChecked cas parseDir depth roots = some all →
      (∀ k d, DirReachable cas parseDir k roots d → d ∈ all) ∧
      (∀ k f, FileReachable cas parseDir k roots f → f ∈ all)
  | 0, roots, all, hOk => by
    unfold expandTreesChecked at hOk
    cases hLvl : readLevelDirs cas parseDir roots with
    | none => simp [hLvl] at hOk
    | some pair =>
      obtain ⟨files, subdirs⟩ := pair
      cases subdirs with
      | cons _ _ => simp [hLvl] at hOk
      | nil =>
        simp only [hLvl, Option.some.injEq] at hOk
        subst hOk
        have hRoots := readLevelDirs_some hLvl
        have hDirIn : ∀ k d, DirReachable cas parseDir k roots d → d ∈ roots := by
          intro k d hReach
          clear hLvl
          induction hReach with
          | base hm => exact hm
          | step _ hRead hParse hSub ih =>
            obtain ⟨bs, fs, ss, hR, hP, _, hSEmpty⟩ := hRoots _ (ih hRoots)
            rw [hR] at hRead; cases hRead
            rw [hP] at hParse; cases hParse
            exact absurd (hSEmpty _ hSub) (by simp)
        refine ⟨fun k d hR => List.mem_append_left _ (hDirIn k d hR), ?_⟩
        intro k f ⟨dir, bytes, fs, ss, hDirR, hRead, hParse, hf⟩
        obtain ⟨bs, fs', ss', hR, hP, hFSub, _⟩ := hRoots dir (hDirIn k dir hDirR)
        rw [hR] at hRead; cases hRead
        rw [hP] at hParse; cases hParse
        exact List.mem_append_right _ (hFSub f hf)
  | depth + 1, roots, all, hOk => by
    unfold expandTreesChecked at hOk
    cases hLvl : readLevelDirs cas parseDir roots with
    | none => simp [hLvl] at hOk
    | some pair =>
      obtain ⟨files, subdirs⟩ := pair
      simp only [hLvl] at hOk
      cases hSub : expandTreesChecked cas parseDir depth subdirs with
      | none => simp [hSub] at hOk
      | some sub =>
        simp only [hSub, Option.some.injEq] at hOk
        subst hOk
        have hRoots := readLevelDirs_some hLvl
        have ⟨hSubDir, hSubFile⟩ := expandTreesChecked_complete depth subdirs sub hSub
        have hDirSplit : ∀ k d, DirReachable cas parseDir k roots d →
            d ∈ roots ∨ ∃ k', DirReachable cas parseDir k' subdirs d := by
          intro k d hReach
          clear hLvl hSub hSubDir hSubFile
          induction hReach with
          | base hm => exact .inl hm
          | step _ hRead hParse hS ih =>
            rcases ih hRoots with hInR | ⟨k', hInS⟩
            · obtain ⟨bs, fs, ss, hR, hP, _, hSSub⟩ := hRoots _ hInR
              rw [hR] at hRead; cases hRead
              rw [hP] at hParse; cases hParse
              exact .inr ⟨0, .base (hSSub _ hS)⟩
            · exact .inr ⟨k' + 1, .step hInS hRead hParse hS⟩
        refine ⟨?_, ?_⟩
        · intro k d hR
          rcases hDirSplit k d hR with hInR | ⟨k', hInS⟩
          · exact List.mem_append_left _ (List.mem_append_left _ hInR)
          · exact List.mem_append_right _ (hSubDir k' d hInS)
        · intro k f ⟨dir, bytes, fs, ss, hDirR, hRead, hParse, hf⟩
          rcases hDirSplit k dir hDirR with hInR | ⟨k', hInS⟩
          · obtain ⟨bs, fs', ss', hR, hP, hFSub, _⟩ := hRoots dir hInR
            rw [hR] at hRead; cases hRead
            rw [hP] at hParse; cases hParse
            exact List.mem_append_left _ (List.mem_append_right _ (hFSub f hf))
          · exact List.mem_append_right _ (hSubFile k' f ⟨dir, bytes, fs, ss, hInS, hRead, hParse, hf⟩)

/-- **Fail-Closed on Corrupt Protobuf Directory:** If any root directory blob
fails `parseDir bytes = none`, `expandTreesChecked` returns `none` at every
depth! -/
theorem expandTreesChecked_corrupt_fail_closed {cas : Reapi.Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {depth : Nat} {roots : List BlobDigest} {d : BlobDigest} {bytes : Bytes}
    (hd : d ∈ roots) (hRead : Reapi.readBlob cas d = some bytes)
    (hCorrupt : parseDir bytes = none) :
    expandTreesChecked cas parseDir depth roots = none := by
  have hLvlNone : readLevelDirs cas parseDir roots = none := by
    cases hLvl : readLevelDirs cas parseDir roots with
    | none => rfl
    | some pair =>
      obtain ⟨files, subdirs⟩ := pair
      obtain ⟨bs, fs, ss, hR, hP, _, _⟩ := readLevelDirs_some hLvl d hd
      rw [hR] at hRead; cases hRead
      rw [hCorrupt] at hP; cases hP
  cases depth <;> simp [expandTreesChecked, hLvlNone]

/-- **Fail-Closed on Depth Exhaustion:** If any directory at `depth = 0` still
has non-empty `subdirs`, `expandTreesChecked` fails closed (`none`)! -/
theorem expandTreesChecked_depth0_fail_closed {cas : Reapi.Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {roots : List BlobDigest} {d : BlobDigest} {bytes : Bytes}
    {files subdirs : List BlobDigest}
    (hd : d ∈ roots) (hRead : Reapi.readBlob cas d = some bytes)
    (hParse : parseDir bytes = some (files, subdirs))
    (hNonEmpty : subdirs ≠ []) :
    expandTreesChecked cas parseDir 0 roots = none := by
  unfold expandTreesChecked
  cases hLvl : readLevelDirs cas parseDir roots with
  | none => rfl
  | some pair =>
    obtain ⟨allFiles, allSubs⟩ := pair
    cases allSubs with
    | cons _ _ => rfl
    | nil =>
      exfalso
      obtain ⟨bs, fs, ss, hR, hP, _, hSEmpty⟩ := readLevelDirs_some hLvl d hd
      rw [hR] at hRead; cases hRead
      rw [hP] at hParse; cases hParse
      cases hS : subdirs with
      | nil => exact hNonEmpty hS
      | cons s _ =>
        have hMem : s ∈ ([] : List BlobDigest) := hSEmpty s (by rw [hS]; exact List.mem_cons_self)
        cases hMem

/-- Fail-closed transitive output set for an `ActionResult`: parses `direct`
(failing closed `none` on corrupt/unparseable `ActionResult` protobufs!), then
combines `directBlobs` with `expandTreesChecked` over `outputTrees`. Returns
`none` if `direct` fails or any directory is missing, corrupt, or exceeds `depth`. -/
def transitiveOutputsChecked (cas : Reapi.Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytes : Bytes) : Option (List BlobDigest) :=
  match direct resultBytes with
  | none => none
  | some out =>
    (expandTreesChecked cas parseDir depth out.outputTrees).map fun treeBlobs =>
      out.directBlobs ++ treeBlobs

/-! ## Provenance-Routed & End-to-End Authorized ActionCache Selection -/

/-- Returns `true` iff `b.resultBytes` parses cleanly via `outputs` AND every
required CAS digest is present in `cas`. -/
def bindingComplete (outputs : Bytes → Option (List BlobDigest)) (cas : Reapi.Store)
    (b : ActionBinding) : Bool :=
  match outputs b.resultBytes with
  | none => false
  | some reqs => (findMissing cas reqs).isEmpty

/-- Picks the best `ActionBinding` using the exact same deterministic
tie-breaking order (`Provenance.variantBetter`) as `Provenance.pickBestVariant`. -/
def pickBestBinding : List ActionBinding → Option ActionBinding
  | [] => none
  | hd :: tl =>
    some (tl.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) hd)

/-- Evaluates permitted tiers in descending priority order for REAPI ActionCache,
filtering for valid/CAS-complete bindings BEFORE picking the winning non-recalled
sibling in each tier, while evaluating the recall barrier over **unfiltered**
per-key variants (`allKeyVariants`) so a scrubbed/corrupted recalled higher-tier
record (failing `decodeAction` or `ActionBindingValid`) can NEVER bypass
`allowFallbackOnRecall = false`!
* If ANY tier-matching variant in `valid` OR in `allKeyVariants` was recalled
  and no surviving non-recalled complete sibling won the tier, applies
  `tier.allowFallbackOnRecall` (recall barrier — so an attacker cannot bypass
  `allowFallbackOnRecall = false` by uploading an incomplete/corrupt sibling
  alongside a recalled variant or by scrubbing a recalled record's payload).
* Otherwise (no recalled variant matched this tier, and either no variant matched
  or all matching variants were CAS-incomplete/corrupt), applies
  `tier.allowFallbackOnMiss`. -/
def selectCompleteFromTiers (requiredLocal : List ScopedLabel) (recalls : RecallSet)
    (outputs : Bytes → Option (List BlobDigest)) (cas : Reapi.Store)
    (allKeyVariants : List Variant) (valid : List ActionBinding)
    (orderedTiers : List Tier) : Option ActionBinding :=
  match orderedTiers with
  | [] => none
  | tier :: rest =>
    let tierAll := valid.filter fun b => Variant.satisfiesTier requiredLocal tier b.variant
    let tierNonRecalled := tierAll.filter fun b => !isRecalled recalls b.variant
    let tierComplete := tierNonRecalled.filter (bindingComplete outputs cas)
    match pickBestBinding tierComplete with
    | some win => some win
    | none =>
      let anyRecalled :=
        (tierAll.any fun b => isRecalled recalls b.variant) ||
        (allKeyVariants.any fun v => Variant.satisfiesTier requiredLocal tier v && isRecalled recalls v)
      let allowFb := if anyRecalled then tier.allowFallbackOnRecall else tier.allowFallbackOnMiss
      if allowFb then
        selectCompleteFromTiers requiredLocal recalls outputs cas allKeyVariants valid rest
      else none

/-- Selects an `ActionResult` for `action` given BOTH the unfiltered overlaid
variants (`allVariants`, used to enforce recall barriers even over scrubbed or
unparseable records) and the decoded candidate `bindings`. -/
def selectActionResultWithVariants (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (allVariants : List Variant) (bindings : List ActionBinding) (sel : Selector)
    (outputs : Bytes → Option (List BlobDigest)) (cas : Reapi.Store)
    (action : BlobDigest) : Option Bytes :=
  if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts then
    none
  else
    let keyVariants := allVariants.filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action
    let valid := bindings.filter (ActionBindingValid action)
    (selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas keyVariants valid
      (sortTiersDesc sel.tiers)).map ActionBinding.resultBytes

/-- Selects an `ActionResult` for `action` by:
1. Enforcing `freshnessPolicyAllowed` and store-bound `checkFreshness`,
2. Pre-filtering `bindings` with `ActionBindingValid action`, and
3. Running `selectCompleteFromTiers` over `sortTiersDesc sel.tiers` so incomplete
   or corrupt-protobuf siblings NEVER DoS a complete sibling in the same tier,
   while preserving deny-overrides recall exclusion and recall fallback barriers. -/
def selectActionResult (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (bindings : List ActionBinding) (sel : Selector)
    (outputs : Bytes → Option (List BlobDigest)) (cas : Reapi.Store)
    (action : BlobDigest) : Option Bytes :=
  selectActionResultWithVariants env snap ts (bindings.map ActionBinding.variant) bindings
    sel outputs cas action

/-- Provenance-routed `GetActionResult` with unfiltered recall-barrier variants,
fallible `direct`, and fail-closed transitive output-tree CAS checking. -/
def selectActionResultTransitiveWithVariants (env : RouterEnv) (snap : Snapshot)
    (ts : Option Timestamp) (allVariants : List Variant) (bindings : List ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Reapi.Store) (action : BlobDigest) : Option Bytes :=
  selectActionResultWithVariants env snap ts allVariants bindings sel
    (transitiveOutputsChecked cas direct parseDir depth) cas action

/-- Provenance-routed `GetActionResult` with fallible `direct` and fail-closed
transitive output-tree CAS checking (`transitiveOutputsChecked`). -/
def selectActionResultTransitive (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (bindings : List ActionBinding) (sel : Selector)
    (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Reapi.Store) (action : BlobDigest) : Option Bytes :=
  selectActionResult env snap ts bindings sel
    (transitiveOutputsChecked cas direct parseDir depth) cas action

private def decodeActionRecord (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes)) (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (r : Multimap.Record) : Option ActionBinding :=
  let v := variantOfRecord env policies localLabels endorsements closureOf r
  match decodeAction r v with
  | some b => if b.variant == v then some b else none
  | none => none

/-- **End-to-End Authorized Transitive REAPI ActionCache Selection:**
Composes full token wire well-formedness (`Format.Token.wellFormed` +
`withinLimits`), `Authz.authorize` on `some ["catalog", "reapi-ac"]` (never
`ref = none`), `selectorAdmittedByToken`, `freshnessPolicyAllowed`, full
`Manifest` ↔ `Snapshot` ↔ `Multimap.multimapRoot l1` binding (including
`catalogId` equality), `collectValidatedWalEntries`, `Multimap.overlayAttributed`,
and `variantOfRecord` (with per-record `localLabels`) with
`selectActionResultTransitiveWithVariants` (enforcing recall barriers over
unfiltered overlaid variants before `decodeAction` / `ActionBindingValid`)! -/
def authorizedSelectActionResultTransitive (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (l1 : Multimap.Multimap)
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Reapi.Store) (action : BlobDigest)
    (reloadedAfterGap : Bool := false) : Option Bytes :=
  if !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !Authz.authorize env.authScheme env.issuers env.now env.epochs token
        ⟨env.domain, some (catalogRefPath reapiAcNamespace), .read⟩ possession then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.multimapRoot l1 != manifest.treeRoot ||
          !Multimap.isCanonical l1 ||
          !Multimap.isValid l1 then
    none
  else
    match collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain env.epochs manifest pulledByWriter reloadedAfterGap with
    | none => none
    | some l0Entries =>
      let overlaid := Multimap.overlayAttributed hash env.authScheme l1 l0Entries
      let allVariants := overlaid.map (variantOfRecord env policies localLabels endorsements closureOf)
      let bindings := overlaid.filterMap
        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)
      selectActionResultTransitiveWithVariants env snap ts allVariants bindings sel
        direct parseDir depth cas action

private theorem foldl_pickBinding_mem (init : ActionBinding) (bs : List ActionBinding) :
    bs.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) init ∈ init :: bs := by
  induction bs generalizing init with
  | nil => exact List.mem_cons_self
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    split
    · exact List.mem_cons_of_mem _ (ih hd)
    · rcases List.mem_cons.mp (ih init) with hEq | h
      · rw [hEq]; exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h)

private theorem pickBestBinding_mem {bs : List ActionBinding} {win : ActionBinding}
    (h : pickBestBinding bs = some win) : win ∈ bs := by
  cases bs with
  | nil => cases h
  | cons hd tl =>
    simp only [pickBestBinding, Option.some.injEq] at h
    rw [← h]
    exact foldl_pickBinding_mem hd tl

private theorem selectCompleteFromTiers_spec {requiredLocal : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store}
    {allKeyVariants : List Variant} {valid : List ActionBinding} {tiers : List Tier}
    {b : ActionBinding}
    (h : selectCompleteFromTiers requiredLocal recalls outputs cas allKeyVariants valid tiers = some b) :
    b ∈ valid ∧
      isRecalled recalls b.variant = false ∧
      bindingComplete outputs cas b = true ∧
      ∃ tier ∈ tiers, Variant.satisfiesTier requiredLocal tier b.variant = true := by
  induction tiers with
  | nil => cases h
  | cons tier rest ih =>
    unfold selectCompleteFromTiers at h
    dsimp only at h
    cases hPick : pickBestBinding
        (((valid.filter fun b => Variant.satisfiesTier requiredLocal tier b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
    | some win =>
      rw [hPick] at h
      cases h
      have hMem := pickBestBinding_mem hPick
      obtain ⟨hMemNR, hComp⟩ := List.mem_filter.mp hMem
      obtain ⟨hMemAll, hNotRec⟩ := List.mem_filter.mp hMemNR
      obtain ⟨hInValid, hSat⟩ := List.mem_filter.mp hMemAll
      simp only [Bool.not_eq_true'] at hNotRec
      exact ⟨hInValid, hNotRec, hComp, tier, List.mem_cons_self, hSat⟩
    | none =>
      rw [hPick] at h
      dsimp only at h
      cases hFb : (if ((valid.filter fun b => Variant.satisfiesTier requiredLocal tier b.variant).any
              fun b => isRecalled recalls b.variant) ||
            (allKeyVariants.any fun v => Variant.satisfiesTier requiredLocal tier v && isRecalled recalls v)
          then tier.allowFallbackOnRecall else tier.allowFallbackOnMiss) with
      | false =>
        rw [hFb] at h
        cases h
      | true =>
        rw [hFb] at h
        simp only [↓reduceIte] at h
        obtain ⟨hInValid, hNotRec, hComp, t, htMem, htSat⟩ := ih h
        exact ⟨hInValid, hNotRec, hComp, t, List.mem_cons_of_mem _ htMem, htSat⟩

/-- **CAS Completeness + Provenance Admission (`getActionResultWithVariants_complete`):** -/
theorem getActionResultWithVariants_complete {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {allVariants : List Variant} {bindings : List ActionBinding}
    {sel : Selector} {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store}
    (sound : Reapi.Sound cas) {action : BlobDigest} {resultBytes : Bytes}
    (found : selectActionResultWithVariants env snap ts allVariants bindings sel outputs cas action =
      some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled snap.recalls b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ reqs, outputs resultBytes = some reqs ∧
        ∀ d ∈ reqs, ∃ bytes, Reapi.readBlob cas d = some bytes ∧
          d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) := by
  unfold selectActionResultWithVariants at found
  split at found; · cases found
  split at found; · cases found
  rename_i hFresh
  simp only [Bool.not_eq_true', Bool.not_eq_false] at hFresh
  dsimp only at found
  cases hPick : selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas
      (allVariants.filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
      (bindings.filter (ActionBindingValid action)) (sortTiersDesc sel.tiers) with
  | none => simp [hPick] at found
  | some b =>
    simp only [hPick, Option.map_some, Option.some.injEq] at found
    subst found
    obtain ⟨hInValid, hNotRec, hComp, tier, hTierMem, hTierSat⟩ :=
      selectCompleteFromTiers_spec hPick
    obtain ⟨hbMem, hbVal⟩ := List.mem_filter.mp hInValid
    unfold bindingComplete at hComp
    cases hOut : outputs b.resultBytes with
    | none => rw [hOut] at hComp; cases hComp
    | some reqs =>
      rw [hOut] at hComp
      refine ⟨hFresh,
        ⟨b, hbMem, rfl, hbVal, hNotRec, tier, mem_sortTiersDesc.mp hTierMem, hTierSat⟩,
        reqs, rfl, fun d hd => ?_⟩
      have hNotMissing : d ∉ findMissing cas reqs := by
        rw [List.isEmpty_iff.mp hComp]; simp
      cases hRead : Reapi.readBlob cas d with
      | none =>
        exact absurd ((mem_findMissing cas reqs d).mpr ⟨hd, hRead⟩) hNotMissing
      | some bytes =>
        have hDig := readBlob_digest sound hRead
        exact ⟨bytes, rfl, by rw [← hDig]; rfl, by rw [← hDig]; rfl⟩

/-- **CAS Completeness + Provenance Admission (`getActionResult_complete`):**
Whenever `selectActionResult` returns `some resultBytes`:
1. `checkFreshness` succeeded,
2. There is a binding `b ∈ bindings` with `b.resultBytes = resultBytes`,
   `ActionBindingValid action b = true`, `isRecalled snap.recalls b.variant = false`,
   and `b.variant` satisfying a permitted tier in `sel.tiers`; AND
3. `outputs resultBytes = some reqs` and EVERY digest `d ∈ reqs` exists in `cas`
   with exact verified hash and size! -/
theorem getActionResult_complete {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store} (sound : Reapi.Sound cas)
    {action : BlobDigest} {resultBytes : Bytes}
    (found : selectActionResult env snap ts bindings sel outputs cas action = some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled snap.recalls b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ reqs, outputs resultBytes = some reqs ∧
        ∀ d ∈ reqs, ∃ bytes, Reapi.readBlob cas d = some bytes ∧
          d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) :=
  getActionResultWithVariants_complete sound found

/-- **Full Arbitrary-Depth Transitive Output-Tree CAS Completeness + Admission
(with unfiltered recall-barrier variants):** -/
theorem getActionResultTransitiveWithVariants_complete {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {allVariants : List Variant} {bindings : List ActionBinding}
    {sel : Selector} {cas : Reapi.Store} (sound : Reapi.Sound cas)
    (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    {action : BlobDigest} {resultBytes : Bytes}
    (found : selectActionResultTransitiveWithVariants env snap ts allVariants bindings sel
      direct parseDir depth cas action = some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled snap.recalls b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ out, direct resultBytes = some out ∧
        (∀ d ∈ out.directBlobs,
          ∃ bytes, Reapi.readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k d, DirReachable cas parseDir k out.outputTrees d →
          ∃ bytes, Reapi.readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k f, FileReachable cas parseDir k out.outputTrees f →
          ∃ bytes, Reapi.readBlob cas f = some bytes ∧
            f.hash = hashHex f.alg bytes ∧ bytes.length = f.size)) := by
  obtain ⟨hFresh, hAdm, reqs, hOut, hAll⟩ := getActionResultWithVariants_complete sound found
  unfold transitiveOutputsChecked at hOut
  cases hDir : direct resultBytes with
  | none => simp [hDir] at hOut
  | some out =>
    simp only [hDir] at hOut
    cases hExp : expandTreesChecked cas parseDir depth out.outputTrees with
    | none => simp [hExp] at hOut
    | some treeBlobs =>
      simp only [hExp, Option.map_some, Option.some.injEq] at hOut
      subst hOut
      have ⟨hDirAll, hFileAll⟩ :=
        expandTreesChecked_complete depth out.outputTrees treeBlobs hExp
      exact ⟨hFresh, hAdm, out, rfl,
        fun d hd => hAll d (List.mem_append_left _ hd),
        fun k d hR => hAll d (List.mem_append_right _ (hDirAll k d hR)),
        fun k f hF => hAll f (List.mem_append_right _ (hFileAll k f hF))⟩

/-- **Full Arbitrary-Depth Transitive Output-Tree CAS Completeness + Admission:**
Whenever `selectActionResultTransitive` returns `some resultBytes`:
1. `checkFreshness` succeeded,
2. `resultBytes` comes from a valid, non-recalled, tier-admitted `ActionBinding`,
3. `direct resultBytes = some out` (corrupt `ActionResult` protobufs fail closed!),
4. Every direct output blob `d ∈ out.directBlobs` is readable and digest-verified
   in `cas`,
5. Every transitively reachable directory `d` (`DirReachable`) at ANY depth `k`
   is readable and digest-verified in `cas`, AND
6. Every regular file `f` inside ANY transitively reachable directory
   (`FileReachable`) at ANY depth `k` is readable and digest-verified in `cas`! -/
theorem getActionResult_transitive_complete {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {cas : Reapi.Store} (sound : Reapi.Sound cas)
    (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    {action : BlobDigest} {resultBytes : Bytes}
    (found : selectActionResultTransitive env snap ts bindings sel direct parseDir depth cas action =
      some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled snap.recalls b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ out, direct resultBytes = some out ∧
        (∀ d ∈ out.directBlobs,
          ∃ bytes, Reapi.readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k d, DirReachable cas parseDir k out.outputTrees d →
          ∃ bytes, Reapi.readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k f, FileReachable cas parseDir k out.outputTrees f →
          ∃ bytes, Reapi.readBlob cas f = some bytes ∧
            f.hash = hashHex f.alg bytes ∧ bytes.length = f.size)) :=
  getActionResultTransitiveWithVariants_complete sound direct parseDir depth found

/-- **End-to-End Authorized Transitive REAPI Soundness Theorem:**
Any `resultBytes` returned by `authorizedSelectActionResultTransitive` satisfies
full token wire well-formedness, `some ["catalog", "reapi-ac"]` authorization,
`Caveat.provenance` admission, freshness policy AND store-bound `checkFreshness`,
canonical `Manifest` ↔ `Snapshot` ↔ `Multimap.multimapRoot l1` binding
(including `catalogId`), `ActionBindingValid` + non-recalled tier admission,
valid `direct` parse, AND arbitrary-depth transitive CAS completeness for direct
blobs, directories, and all nested regular files! -/
theorem authorizedSelectActionResultTransitive_sound {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {decodeAction : Multimap.Record → Variant → Option ActionBinding}
    {sel : Selector} {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)} {depth : Nat}
    {cas : Reapi.Store} (sound : Reapi.Sound cas) {action : BlobDigest}
    {reloadedAfterGap : Bool} {resultBytes : Bytes}
    (found : authorizedSelectActionResultTransitive hash env token possession manifest l1
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap = some resultBytes) :
    Format.Token.wellFormed token = true ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      Authz.authorize env.authScheme env.issuers env.now env.epochs token
        ⟨env.domain, some (catalogRefPath reapiAcNamespace), .read⟩ possession = true ∧
      selectorAdmittedByToken token sel = true ∧
      freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      manifest.wellFormed = true ∧
      manifest.catalogId = env.catalogId ∧
      snap.catalogId = env.catalogId ∧
      snap.manifestHash = Multimap.manifestHash manifest ∧
      Multimap.multimapRoot l1 = manifest.treeRoot ∧
      Multimap.isCanonical l1 = true ∧
      Multimap.isValid l1 = true ∧
      (∃ b : ActionBinding, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled snap.recalls b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ out, direct resultBytes = some out ∧
        (∀ d ∈ out.directBlobs,
          ∃ bytes, Reapi.readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k d, DirReachable cas parseDir k out.outputTrees d →
          ∃ bytes, Reapi.readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k f, FileReachable cas parseDir k out.outputTrees f →
          ∃ bytes, Reapi.readBlob cas f = some bytes ∧
            f.hash = hashHex f.alg bytes ∧ bytes.length = f.size)) := by
  unfold authorizedSelectActionResultTransitive at found
  split at found; · cases found
  rename_i hTokWf
  split at found; · cases found
  rename_i hAuth
  split at found; · cases found
  rename_i hAdm
  split at found; · cases found
  rename_i hPol
  split at found; · cases found
  rename_i hBind
  cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
      budget env.catalogId env.domain env.epochs manifest pulledByWriter reloadedAfterGap with
  | none => rw [hWal] at found; cases found
  | some l0Entries =>
    rw [hWal] at found
    dsimp only at found
    have ⟨hFresh, ⟨b, _, hResEq, hVal, hNotRec, hTier⟩, hTrans⟩ :=
      getActionResultTransitiveWithVariants_complete sound direct parseDir depth found
    simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
      Bool.not_eq_false, Decidable.not_not] at hTokWf hAuth hAdm hPol hBind
    exact ⟨hTokWf.1, hTokWf.2, hAuth, hAdm, hPol, hFresh,
      hBind.1.1.1.1.1.1.1.1.1.1.1, hBind.1.1.1.1.1.1.1.1.1.1.2,
      hBind.1.1.1.1.1.1.1.1.2, hBind.1.1.1.2, hBind.1.1.2,
      hBind.1.2, hBind.2, ⟨b, hResEq, hVal, hNotRec, hTier⟩, hTrans⟩

/-- **Recall Exclusion on REAPI ActionCache:** No recalled `ActionResult`
variant is ever returned by `selectActionResult`, even when all of its CAS
blobs are present. -/
theorem getActionResult_recalled_excluded {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store} {action : BlobDigest}
    (allRecalled : ∀ b ∈ bindings, b.action = action → isRecalled snap.recalls b.variant = true) :
    selectActionResult env snap ts bindings sel outputs cas action = none := by
  cases hRes : selectActionResult env snap ts bindings sel outputs cas action with
  | none => rfl
  | some res =>
    exfalso
    unfold selectActionResult selectActionResultWithVariants at hRes
    split at hRes; · cases hRes
    split at hRes; · cases hRes
    dsimp only at hRes
    cases hPick : selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas
        ((bindings.map ActionBinding.variant).filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
        (bindings.filter (ActionBindingValid action)) (sortTiersDesc sel.tiers) with
    | none => simp [hPick] at hRes
    | some b =>
      obtain ⟨hInValid, hNotRec, _, _⟩ := selectCompleteFromTiers_spec hPick
      obtain ⟨hMem, hVal⟩ := List.mem_filter.mp hInValid
      unfold ActionBindingValid at hVal
      simp only [Bool.and_eq_true, beq_iff_eq] at hVal
      have hRec := allRecalled b hMem hVal.1.1.1.2
      rw [hRec] at hNotRec
      cases hNotRec

/-- **Fail-Closed on Incomplete or Corrupt `ActionResult`:** If every valid
binding for `action` fails `outputs` parsing OR is missing at least one CAS
blob, `selectActionResult` returns `none`. -/
theorem getActionResult_incomplete_none {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store} {action : BlobDigest}
    (allIncomplete : ∀ b ∈ bindings, ActionBindingValid action b = true →
      outputs b.resultBytes = none ∨
        ∃ reqs d, outputs b.resultBytes = some reqs ∧ d ∈ reqs ∧ Reapi.readBlob cas d = none) :
    selectActionResult env snap ts bindings sel outputs cas action = none := by
  cases hRes : selectActionResult env snap ts bindings sel outputs cas action with
  | none => rfl
  | some res =>
    exfalso
    unfold selectActionResult selectActionResultWithVariants at hRes
    split at hRes; · cases hRes
    split at hRes; · cases hRes
    dsimp only at hRes
    cases hPick : selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas
        ((bindings.map ActionBinding.variant).filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
        (bindings.filter (ActionBindingValid action)) (sortTiersDesc sel.tiers) with
    | none => simp [hPick] at hRes
    | some b =>
      obtain ⟨hInValid, _, hComp, _⟩ := selectCompleteFromTiers_spec hPick
      obtain ⟨hMem, hVal⟩ := List.mem_filter.mp hInValid
      unfold bindingComplete at hComp
      rcases allIncomplete b hMem hVal with hNone | ⟨reqs, d, hOut, hd, hMiss⟩
      · rw [hNone] at hComp; cases hComp
      · rw [hOut] at hComp
        have hInMissing : d ∈ findMissing cas reqs := (mem_findMissing cas reqs d).mpr ⟨hd, hMiss⟩
        rw [List.isEmpty_iff.mp hComp] at hInMissing
        cases hInMissing

/-- **No Single-Writer Incomplete-Variant Tier DoS:**
If `bGood ∈ bindings` is valid (`ActionBindingValid action bGood`), non-recalled,
CAS-complete (`bindingComplete outputs cas bGood = true`), and satisfies some
tier `tier ∈ sel.tiers` (with valid freshness and no blocking higher tier), then
even when an attacker uploads arbitrarily many incomplete or corrupt-protobuf
sibling `ActionResult`s in the exact same tier (with arbitrarily newer
`attestedAt` or larger `variantId`), `selectActionResult` ALWAYS succeeds and
returns a valid, non-recalled, CAS-complete `ActionResult`! -/
theorem incomplete_variant_does_not_dos_complete_sibling {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store} {action : BlobDigest}
    {bGood : ActionBinding} {tier : Tier}
    (hMem : bGood ∈ bindings)
    (hVal : ActionBindingValid action bGood = true)
    (hNotRec : isRecalled snap.recalls bGood.variant = false)
    (hComp : bindingComplete outputs cas bGood = true)
    (hPol : freshnessPolicyAllowed env.minFreshness sel.freshness = true)
    (hFresh : checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts = true)
    (hTier : tier ∈ sel.tiers)
    (hSat : Variant.satisfiesTier sel.requiredLocal tier bGood.variant = true)
    (hNoBarrierAbove : ∀ t ∈ sel.tiers, t ≠ tier →
      t.allowFallbackOnMiss = true ∧ t.allowFallbackOnRecall = true) :
    ∃ res, selectActionResult env snap ts bindings sel outputs cas action = some res := by
  let valid := bindings.filter (ActionBindingValid action)
  let keyVariants := (bindings.map ActionBinding.variant).filter fun v =>
    v.ns == reapiAcNamespace && v.key == actionKey action
  have hGoodValid : bGood ∈ valid := List.mem_filter.mpr ⟨hMem, hVal⟩
  have hTierPick : pickBestBinding
      (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
        fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) ≠ none := by
    have hIn : bGood ∈
        (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
          fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) :=
      List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hGoodValid, hSat⟩,
        by simp [hNotRec]⟩, hComp⟩
    cases hF : (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
        fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) with
    | nil => rw [hF] at hIn; cases hIn
    | cons _ _ => simp [pickBestBinding]
  have hNotNone : ∀ (ts : List Tier), (∀ t ∈ ts, t ∈ sel.tiers) → tier ∈ ts →
      selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas keyVariants valid ts ≠ none := by
    intro ts
    induction ts with
    | nil => intro _ hIn; cases hIn
    | cons t rest ih =>
      intro hSub hIn
      unfold selectCompleteFromTiers
      dsimp only
      cases hBest : pickBestBinding
          (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal t b.variant).filter
            fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) with
      | some _ => simp
      | none =>
        rcases List.mem_cons.mp hIn with rfl | hInRest
        · exact absurd hBest hTierPick
        · by_cases hEq : t = tier
          · subst hEq; exact absurd hBest hTierPick
          · have ⟨hMiss, hRec⟩ := hNoBarrierAbove t (hSub t List.mem_cons_self) hEq
            have hFb : (if ((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal t b.variant).any
                    fun b => isRecalled snap.recalls b.variant) ||
                  (keyVariants.any fun v => Variant.satisfiesTier sel.requiredLocal t v && isRecalled snap.recalls v)
                then t.allowFallbackOnRecall else t.allowFallbackOnMiss) = true := by
              split <;> simp [hMiss, hRec]
            simp only [hFb, ↓reduceIte]
            exact ih (fun x hx => hSub x (List.mem_cons_of_mem _ hx)) hInRest
  have hPickNe := hNotNone (sortTiersDesc sel.tiers) (fun t ht => mem_sortTiersDesc.mp ht)
    (mem_sortTiersDesc.mpr hTier)
  unfold selectActionResult selectActionResultWithVariants
  simp only [hPol, hFresh, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  cases hPick : selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas keyVariants valid
      (sortTiersDesc sel.tiers) with
  | none => exact absurd hPick hPickNe
  | some win => exact ⟨win.resultBytes, rfl⟩

/-- **Recall Fallback Barrier Preserved Over Mixed `[recalled, incomplete/corrupt]` Siblings:**
If a higher-priority tier `t` has `t.allowFallbackOnRecall = false` (even with
`t.allowFallbackOnMiss = true`), at least one matching variant in `t` is recalled,
and every non-recalled matching sibling in `t` is CAS-incomplete or corrupt,
`selectCompleteFromTiers` refuses to fall back to `rest` and returns `none`! -/
theorem recall_barrier_preserved_over_incomplete {requiredLocal : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store}
    {allKeyVariants : List Variant} {valid : List ActionBinding} {t : Tier} {rest : List Tier}
    (hNoFallback : t.allowFallbackOnRecall = false)
    (hHasRecalled : ∃ b ∈ valid,
      Variant.satisfiesTier requiredLocal t b.variant = true ∧
      isRecalled recalls b.variant = true)
    (hNoComplete : ∀ b ∈ valid,
      Variant.satisfiesTier requiredLocal t b.variant = true →
      isRecalled recalls b.variant = false →
      bindingComplete outputs cas b = false) :
    selectCompleteFromTiers requiredLocal recalls outputs cas allKeyVariants valid (t :: rest) = none := by
  unfold selectCompleteFromTiers
  dsimp only
  have hAnyRec : ((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).any
      fun b => isRecalled recalls b.variant) = true := by
    obtain ⟨b, hb, hSat, hRec⟩ := hHasRecalled
    exact List.any_eq_true.mpr ⟨b, List.mem_filter.mpr ⟨hb, hSat⟩, hRec⟩
  have hCompNil : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
      fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) = [] := by
    cases hC : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
    | nil => rfl
    | cons hd _ =>
      have hIn : hd ∈ (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) := by
        rw [hC]; exact List.mem_cons_self
      obtain ⟨hInNR, hComp⟩ := List.mem_filter.mp hIn
      obtain ⟨hInAll, hNotRec⟩ := List.mem_filter.mp hInNR
      obtain ⟨hb, hSat⟩ := List.mem_filter.mp hInAll
      have hNotRec' : isRecalled recalls hd.variant = false := by
        cases hr : isRecalled recalls hd.variant
        · rfl
        · rw [hr] at hNotRec; cases hNotRec
      rw [hNoComplete hd hb hSat hNotRec'] at hComp
      cases hComp
  rw [hCompNil, hAnyRec, Bool.true_or, hNoFallback]
  rfl

/-- **Scrubbed/Corrupted Recalled Tier-1 Record Blocks Tier-2 Fallback (REAPI ActionCache):**
Even when a recalled higher-tier record's payload was scrubbed or corrupted so
that `decodeAction = none` or `ActionBindingValid = false` (leaving NO decoded
binding in `valid` for tier `t`), its presence in unfiltered `allKeyVariants`
still triggers `anyRecalled = true` and refuses fallback to lower tiers when
`t.allowFallbackOnRecall = false`! -/
theorem scrubbed_recalled_variant_blocks_fallback {requiredLocal : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store}
    {allKeyVariants : List Variant} {valid : List ActionBinding} {t : Tier} {rest : List Tier}
    (hNoFallback : t.allowFallbackOnRecall = false)
    (hScrubbedRecalled : ∃ v ∈ allKeyVariants,
      Variant.satisfiesTier requiredLocal t v = true ∧
      isRecalled recalls v = true)
    (hNoTierComplete : ∀ b ∈ valid,
      Variant.satisfiesTier requiredLocal t b.variant = true →
      isRecalled recalls b.variant = false →
      bindingComplete outputs cas b = false) :
    selectCompleteFromTiers requiredLocal recalls outputs cas allKeyVariants valid (t :: rest) = none := by
  unfold selectCompleteFromTiers
  dsimp only
  have hAnyVar : (allKeyVariants.any fun v =>
      Variant.satisfiesTier requiredLocal t v && isRecalled recalls v) = true := by
    obtain ⟨v, hv, hSat, hRec⟩ := hScrubbedRecalled
    exact List.any_eq_true.mpr ⟨v, hv, by simp [hSat, hRec]⟩
  have hCompNil : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
      fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) = [] := by
    cases hC : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
    | nil => rfl
    | cons hd _ =>
      have hIn : hd ∈ (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) := by
        rw [hC]; exact List.mem_cons_self
      obtain ⟨hInNR, hComp⟩ := List.mem_filter.mp hIn
      obtain ⟨hInAll, hNotRec⟩ := List.mem_filter.mp hInNR
      obtain ⟨hb, hSat⟩ := List.mem_filter.mp hInAll
      have hNotRec' : isRecalled recalls hd.variant = false := by
        cases hr : isRecalled recalls hd.variant
        · rfl
        · rw [hr] at hNotRec; cases hNotRec
      rw [hNoTierComplete hd hb hSat hNotRec'] at hComp
      cases hComp
  rw [hCompNil, hAnyVar, Bool.or_true, hNoFallback]
  rfl

/-! ## Determinism of REAPI ActionCache Selection -/

private theorem foldl_pickBinding_ge (acc : ActionBinding) (ys : List ActionBinding) :
    let w := ys.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) acc
    w = acc ∨ Provenance.variantBetter w.variant acc.variant = true := by
  induction ys generalizing acc with
  | nil => exact .inl rfl
  | cons y ys' ihy =>
    simp only [List.foldl_cons]
    split
    · rename_i hya
      rcases ihy y with hEq | hGt
      · exact .inr (by rw [hEq]; exact hya)
      · exact .inr (Provenance.variantBetter_trans hGt hya)
    · exact ihy acc

private theorem foldl_pickBinding_dominates (init : ActionBinding) (bs : List ActionBinding) :
    ∀ x ∈ init :: bs,
      Provenance.variantBetter x.variant
        (bs.foldl (fun best cand =>
          if Provenance.variantBetter cand.variant best.variant then cand else best) init).variant = false := by
  induction bs generalizing init with
  | nil =>
    intro x hx
    rcases List.mem_cons.mp hx with rfl | h
    · exact Provenance.variantBetter_irrefl x.variant
    · cases h
  | cons hd tl ih =>
    intro x hx
    simp only [List.foldl_cons]
    split
    · rename_i hBetter
      have hIh := ih hd
      rcases List.mem_cons.mp hx with rfl | hxRest
      · cases hCmp : Provenance.variantBetter x.variant
            (tl.foldl (fun best cand =>
              if Provenance.variantBetter cand.variant best.variant then cand else best) hd).variant with
        | false => rfl
        | true =>
          have hTrans := Provenance.variantBetter_trans hBetter hCmp
          have := hIh hd List.mem_cons_self
          rw [hTrans] at this; cases this
      · exact hIh x hxRest
    · rename_i hNotBetter
      have hIh := ih init
      rcases List.mem_cons.mp hx with rfl | hxRest
      · exact hIh x List.mem_cons_self
      · rcases List.mem_cons.mp hxRest with rfl | hTl
        · cases hCmp : Provenance.variantBetter x.variant
              (tl.foldl (fun best cand =>
                if Provenance.variantBetter cand.variant best.variant then cand else best) init).variant with
          | false => rfl
          | true =>
            rcases foldl_pickBinding_ge init tl with hEq | hGt
            · rw [hEq] at hCmp
              exact absurd hCmp hNotBetter
            · have hHdInit := Provenance.variantBetter_trans hCmp hGt
              exact absurd hHdInit hNotBetter
        · exact hIh x (List.mem_cons_of_mem _ hTl)

theorem pickBestBinding_order_independent {xs ys : List ActionBinding}
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    pickBestBinding xs = pickBestBinding ys := by
  cases hxs : pickBestBinding xs with
  | none =>
    cases xs with
    | nil =>
      cases ys with
      | nil => rfl
      | cons y _ => exact absurd ((sameSet y).mpr List.mem_cons_self) (by simp)
    | cons _ _ => simp [pickBestBinding] at hxs
  | some bx =>
    have hbxInX : bx ∈ xs := pickBestBinding_mem hxs
    have hbxInY : bx ∈ ys := (sameSet bx).mp hbxInX
    cases hys : pickBestBinding ys with
    | none =>
      cases ys with
      | nil => cases hbxInY
      | cons _ _ => simp [pickBestBinding] at hys
    | some by_ =>
      have hbyInY : by_ ∈ ys := pickBestBinding_mem hys
      have hbyInX : by_ ∈ xs := (sameSet by_).mpr hbyInY
      have hDomX : Provenance.variantBetter by_.variant bx.variant = false := by
        cases xs with
        | nil => cases hbxInX
        | cons hd tl =>
          simp only [pickBestBinding, Option.some.injEq] at hxs
          rw [← hxs]
          exact foldl_pickBinding_dominates hd tl by_ hbyInX
      have hDomY : Provenance.variantBetter bx.variant by_.variant = false := by
        cases ys with
        | nil => cases hbyInY
        | cons hd tl =>
          simp only [pickBestBinding, Option.some.injEq] at hys
          rw [← hys]
          exact foldl_pickBinding_dominates hd tl bx hbxInY
      have hSameId : bx.variant.variantId = by_.variant.variantId := by
        by_cases hEq : bx.variant.variantId = by_.variant.variantId
        · exact hEq
        · rcases Provenance.variantBetter_trichotomy hEq with h1 | h2
          · rw [h1] at hDomY; cases hDomY
          · rw [h2] at hDomX; cases hDomX
      rw [uniqueIds bx hbxInX by_ hbyInX hSameId]

private theorem any_eq_of_sameSet {α : Type} {xs ys : List α} {p : α → Bool}
    (sameSet : ∀ x, x ∈ xs ↔ x ∈ ys) : xs.any p = ys.any p := by
  cases hx : xs.any p with
  | true =>
    obtain ⟨a, ha, hp⟩ := List.any_eq_true.mp hx
    exact (List.any_eq_true.mpr ⟨a, (sameSet a).mp ha, hp⟩).symm
  | false =>
    cases hy : ys.any p with
    | false => rfl
    | true =>
      obtain ⟨a, ha, hp⟩ := List.any_eq_true.mp hy
      have : xs.any p = true := List.any_eq_true.mpr ⟨a, (sameSet a).mpr ha, hp⟩
      rw [hx] at this; cases this

private theorem selectCompleteFromTiers_order_independent {req : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store}
    {vs₁ vs₂ : List Variant} {xs ys : List ActionBinding} {tiers : List Tier}
    (sameVars : ∀ v, v ∈ vs₁ ↔ v ∈ vs₂)
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    selectCompleteFromTiers req recalls outputs cas vs₁ xs tiers =
    selectCompleteFromTiers req recalls outputs cas vs₂ ys tiers := by
  induction tiers with
  | nil => rfl
  | cons tier rest ih =>
    unfold selectCompleteFromTiers
    dsimp only
    have hSameTier : ∀ b,
        b ∈ xs.filter (fun b => Variant.satisfiesTier req tier b.variant) ↔
        b ∈ ys.filter (fun b => Variant.satisfiesTier req tier b.variant) := by
      intro b; simp only [List.mem_filter, sameSet]
    have hSameComp : ∀ b,
        b ∈ ((xs.filter fun b => Variant.satisfiesTier req tier b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas) ↔
        b ∈ ((ys.filter fun b => Variant.satisfiesTier req tier b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas) := by
      intro b; simp only [List.mem_filter, hSameTier]
    have hPick :
        pickBestBinding (((xs.filter fun b => Variant.satisfiesTier req tier b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) =
        pickBestBinding (((ys.filter fun b => Variant.satisfiesTier req tier b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) := by
      refine pickBestBinding_order_independent hSameComp fun a ha b hb hId => ?_
      exact uniqueIds a (List.mem_filter.mp (List.mem_filter.mp (List.mem_filter.mp ha).1).1).1
        b (List.mem_filter.mp (List.mem_filter.mp (List.mem_filter.mp hb).1).1).1 hId
    rw [hPick,
        any_eq_of_sameSet (p := fun b => isRecalled recalls b.variant) hSameTier,
        any_eq_of_sameSet (p := fun v => Variant.satisfiesTier req tier v && isRecalled recalls v) sameVars]
    cases pickBestBinding (((ys.filter fun b => Variant.satisfiesTier req tier b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
    | some _ => rfl
    | none => rw [ih]

/-- **Deterministic REAPI ActionCache Selection:** Permuting or reordering
`allVariants` and `bindings` (preserving set membership and unique `variantId`s)
yields the EXACT same selected `Option Bytes`. -/
theorem selectActionResultWithVariants_deterministic {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {vs₁ vs₂ : List Variant} {xs ys : List ActionBinding}
    {sel : Selector} {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store}
    {action : BlobDigest}
    (sameVars : ∀ v, v ∈ vs₁ ↔ v ∈ vs₂)
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    selectActionResultWithVariants env snap ts vs₁ xs sel outputs cas action =
    selectActionResultWithVariants env snap ts vs₂ ys sel outputs cas action := by
  unfold selectActionResultWithVariants
  split
  · rfl
  · split
    · rfl
    · dsimp only
      congr 1
      refine selectCompleteFromTiers_order_independent (fun v => ?_) (fun b => ?_)
        (fun a ha b hb hId => ?_)
      · simp only [List.mem_filter, sameVars]
      · simp only [List.mem_filter, sameSet]
      · exact uniqueIds a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1 hId

/-- **Deterministic REAPI ActionCache Selection (`selectActionResult`):** -/
theorem selectActionResult_deterministic {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {xs ys : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Reapi.Store} {action : BlobDigest}
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    selectActionResult env snap ts xs sel outputs cas action =
    selectActionResult env snap ts ys sel outputs cas action := by
  refine selectActionResultWithVariants_deterministic (fun v => ?_) sameSet uniqueIds
  simp only [List.mem_map]
  constructor
  · rintro ⟨b, hb, rfl⟩; exact ⟨b, (sameSet b).mp hb, rfl⟩
  · rintro ⟨b, hb, rfl⟩; exact ⟨b, (sameSet b).mpr hb, rfl⟩

/-! ## Hotcache-Accelerated Authorized REAPI ActionCache Selection & Equivalence -/

/-- **Hotcache-Accelerated End-to-End Authorized Transitive REAPI ActionCache Selection:**
Verifies token, `Authz.authorize`, `Caveat.provenance`, freshness,
`Manifest` ↔ `Snapshot`, and `hotcacheDigest hc == manifest.hotcacheHash`, then
fetches ONLY `("reapi-ac", actionKey action)` from L1 via
`Multimap.hotcacheLookup`, overlays ONLY matching L0 WAL entries, and runs
`selectActionResultTransitiveWithVariants` (enforcing recall barriers over
unfiltered overlaid variants before `decodeAction` / `ActionBindingValid`). -/
def hotcacheAuthorizedSelectActionResultTransitive (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Reapi.Store) (action : BlobDigest)
    (reloadedAfterGap : Bool := false) : Option Bytes :=
  if !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !Authz.authorize env.authScheme env.issuers env.now env.epochs token
        ⟨env.domain, some (catalogRefPath reapiAcNamespace), .read⟩ possession then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.hotcacheDigest hc != manifest.hotcacheHash then
    none
  else
    let aKey := actionKey action
    match Multimap.hotcacheLookup manifest hc fetchShard reapiAcNamespace aKey,
        collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
          budget env.catalogId env.domain env.epochs manifest pulledByWriter reloadedAfterGap with
    | some l1KeyRecs, some l0Entries =>
      let l0KeyRecs := Multimap.normalize
        ((l0Entries.filter fun ae => ae.entry.ns == reapiAcNamespace && ae.entry.key == aKey).map
          (Multimap.recordOfAttributed hash env.authScheme))
      let keyRecs := Multimap.merge l1KeyRecs l0KeyRecs
      let keyVariants := keyRecs.map (variantOfRecord env policies localLabels endorsements closureOf)
      let keyBindings := keyRecs.filterMap
        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)
      selectActionResultTransitiveWithVariants env snap ts keyVariants keyBindings sel
        direct parseDir depth cas action
    | _, _ => none

/-- **Forged Hotcache Fail-Closed (REAPI ActionCache):** If `hotcacheDigest hc ≠
manifest.hotcacheHash`, `hotcacheAuthorizedSelectActionResultTransitive` ALWAYS
returns `none`. -/
theorem hotcacheAuthorizedSelectActionResultTransitive_forged_rejected
    (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Reapi.Store) (action : BlobDigest) (reloadedAfterGap : Bool)
    (forged : Multimap.hotcacheDigest hc ≠ manifest.hotcacheHash) :
    hotcacheAuthorizedSelectActionResultTransitive hash env token possession manifest hc fetchShard
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap = none := by
  have hBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = true := bne_iff_ne.mpr forged
  unfold hotcacheAuthorizedSelectActionResultTransitive
  repeat (first | rfl | (split <;> first | rfl | simp [hBne]))

private theorem filter_filterMap_lookup_ac {α : Type} (rs : List Multimap.Record)
    (ns key : Bytes) (f : Multimap.Record → Option α) (pred : α → Bool)
    (hBound : ∀ r a, f r = some a → pred a = true → r.rkey.ns = ns ∧ r.rkey.key = key) :
    (rs.filterMap f).filter pred = ((Multimap.lookup rs ns key).filterMap f).filter pred := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.filterMap_cons, List.filter_cons]
    cases hf : f r with
    | none =>
      by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
      · simp [hm, hf, ih]
      · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
        simp [hF, ih]
    | some a =>
      cases hp : pred a with
      | true =>
        have ⟨hNs, hKey⟩ := hBound r a hf hp
        simp [hNs, hKey, hf, hp, ih]
      | false =>
        by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
        · simp [hm, hf, hp, ih]
        · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
          simp [hF, hp, ih]

private theorem filter_map_variantOfRecord_lookup (rs : List Multimap.Record)
    (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (ns key : Bytes) :
    ((rs.map (variantOfRecord env policies localLabels endorsements closureOf)).filter
      fun v => v.ns == ns && v.key == key) =
    (((Multimap.lookup rs ns key).map (variantOfRecord env policies localLabels endorsements closureOf)).filter
      fun v => v.ns == ns && v.key == key) := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.map_cons, List.filter_cons]
    by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
    · have hv : ((variantOfRecord env policies localLabels endorsements closureOf r).ns == ns &&
          (variantOfRecord env policies localLabels endorsements closureOf r).key == key) = true := hm
      simp [hm, hv, ih]
    · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
      have hv : ((variantOfRecord env policies localLabels endorsements closureOf r).ns == ns &&
          (variantOfRecord env policies localLabels endorsements closureOf r).key == key) = false := hF
      simp [hF, hv, ih]

/-- **End-to-End Hotcache Fast-Path Observational Equivalence (REAPI ActionCache):**
Whenever `(hc, externalShards) = buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize`,
`manifest.treeRoot = multimapRoot l1`, `manifest.hotcacheHash = hotcacheDigest hc`,
`hotcacheLayout.Valid hc`, `isCanonical l1`, `isValid l1`, `0 < bloomBits`, and
`fetchShard` faithfully serves `externalShards`,
`hotcacheAuthorizedSelectActionResultTransitive` returns the EXACT same
`Option Bytes` as `authorizedSelectActionResultTransitive`! -/
theorem hotcacheAuthorizedSelectActionResultTransitive_equiv
    (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (l1 : Multimap.Multimap)
    (hc : Multimap.Hotcache) (externalShards : List (Digest × List Multimap.Record))
    (bloomBits shardSize : Nat)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Reapi.Store) (action : BlobDigest) (reloadedAfterGap : Bool)
    (hBuilt : Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize =
      (hc, externalShards))
    (hRoot : Multimap.multimapRoot l1 = manifest.treeRoot)
    (hHcHash : Multimap.hotcacheDigest hc = manifest.hotcacheHash)
    (hHcValid : Multimap.hotcacheLayout.Valid hc)
    (hCan : Multimap.isCanonical l1 = true)
    (hVal : Multimap.isValid l1 = true)
    (hPos : 0 < bloomBits)
    (hStore : ∀ p ∈ externalShards, fetchShard p.1 = some p.2) :
    hotcacheAuthorizedSelectActionResultTransitive hash env token possession manifest hc fetchShard
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap =
    authorizedSelectActionResultTransitive hash env token possession manifest l1
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap := by
  have hHcEq : hc = (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).1 := by
    rw [hBuilt]
  have hShEq : externalShards =
      (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).2 := by
    rw [hBuilt]
  have hLookup : Multimap.hotcacheLookup manifest hc fetchShard reapiAcNamespace (actionKey action) =
      some (Multimap.lookup l1 reapiAcNamespace (actionKey action)) := by
    rw [hHcEq]
    exact Multimap.hotcache_lookup_equiv manifest l1 hCan hVal hPos shardSize
      (hHcEq ▸ hHcValid) (hHcEq ▸ hHcHash) (hShEq ▸ hStore) reapiAcNamespace (actionKey action)
  have hRootBne : (Multimap.multimapRoot l1 != manifest.treeRoot) = false := by simp [hRoot]
  have hHcBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = false := by simp [hHcHash]
  have hCanL1 : Multimap.Canonical l1 := Multimap.isCanonical_iff.mp hCan
  unfold hotcacheAuthorizedSelectActionResultTransitive authorizedSelectActionResultTransitive
  simp only [hRootBne, hHcBne, hCan, hVal, Bool.not_true, Bool.or_false]
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · split
        · rfl
        · split
          · rfl
          · rw [hLookup]
            cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                budget env.catalogId env.domain env.epochs manifest pulledByWriter reloadedAfterGap with
            | none => rfl
            | some l0Entries =>
              dsimp only [selectActionResultTransitiveWithVariants, selectActionResultWithVariants]
              rw [← Multimap.lookup_overlayAttributed_eq hash env.authScheme hCanL1 l0Entries
                reapiAcNamespace (actionKey action)]
              split
              · rfl
              · split
                · rfl
                · have hVarEq := filter_map_variantOfRecord_lookup
                      (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                      env policies localLabels endorsements closureOf
                      reapiAcNamespace (actionKey action)
                  have hFiltEq :
                      ((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).filterMap
                        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                        (ActionBindingValid action) =
                      ((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                        reapiAcNamespace (actionKey action)).filterMap
                        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                        (ActionBindingValid action) := by
                    refine filter_filterMap_lookup_ac _ reapiAcNamespace (actionKey action) _ _
                      fun r b hDec hPred => ?_
                    unfold decodeActionRecord at hDec
                    dsimp only at hDec
                    cases hDA : decodeAction r (variantOfRecord env policies localLabels endorsements closureOf r) with
                    | none => rw [hDA] at hDec; cases hDec
                    | some b' =>
                      rw [hDA] at hDec
                      dsimp only at hDec
                      split at hDec
                      · rename_i hVEq
                        cases hDec
                        simp only [beq_iff_eq] at hVEq
                        simp only [ActionBindingValid, Bool.and_eq_true, beq_iff_eq] at hPred
                        have hNs : b.variant.ns = reapiAcNamespace := hPred.1.1.2
                        have hKey : b.variant.key = actionKey action := hPred.1.2
                        rw [hVEq] at hNs hKey
                        simp only [variantOfRecord] at hNs hKey
                        exact ⟨hNs, hKey⟩
                      · cases hDec
                  change Option.map ActionBinding.resultBytes
                      (selectCompleteFromTiers sel.requiredLocal snap.recalls _ cas
                        (((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                          reapiAcNamespace (actionKey action)).map
                          (variantOfRecord env policies localLabels endorsements closureOf)).filter
                          fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
                        (((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                          reapiAcNamespace (actionKey action)).filterMap
                          (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                          (ActionBindingValid action)) (sortTiersDesc sel.tiers)) =
                    Option.map ActionBinding.resultBytes
                      (selectCompleteFromTiers sel.requiredLocal snap.recalls _ cas
                        (((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).map
                          (variantOfRecord env policies localLabels endorsements closureOf)).filter
                          fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
                        (((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).filterMap
                          (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                          (ActionBindingValid action)) (sortTiersDesc sel.tiers))
                  rw [hVarEq, hFiltEq]

/-- **Single Bad Writer Cannot DoS REAPI ActionCache Selection (Arbitrary List Position):**
Inserting an unrelated bad writer `(badWriter, badObjs)` at ANY position
`left ++ [(badWriter, badObjs)] ++ right` leaves
`authorizedSelectActionResultTransitive` completely unchanged when `badWriter`
produces `.corruptChain` (for any `reloaded : Bool`) or `.gapDetected` (after
L1 reload `reloaded = true`). -/
theorem single_bad_writer_cannot_dos_reapi_catalog {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap}
    {budget : Wal.Budget} {left right : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {decodeAction : Multimap.Record → Variant → Option ActionBinding}
    {sel : Selector} {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {depth : Nat} {cas : Reapi.Store} {action : BlobDigest}
    {badWriter : Bytes} {badObjs : List Wal.ListedWalObject}
    (hFreshWriter : badWriter ∉ (left ++ right).map Prod.fst) :
    (∀ seq reason,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter env.epochs badObjs) = .corruptChain badWriter seq reason →
      ∀ reloaded : Bool,
        authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
          (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
          closureOf decodeAction sel direct parseDir depth cas action reloaded =
        authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
          (left ++ right) snap ts policies localLabels endorsements
          closureOf decodeAction sel direct parseDir depth cas action reloaded) ∧
    (∀ expected,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter env.epochs badObjs) = .gapDetected badWriter expected →
      authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
        (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
        closureOf decodeAction sel direct parseDir depth cas action true =
      authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
        (left ++ right) snap ts policies localLabels endorsements
        closureOf decodeAction sel direct parseDir depth cas action true) := by
  constructor
  · intro seq reason hCorrupt reloaded
    unfold authorizedSelectActionResultTransitive
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain env.epochs manifest reloaded left right badWriter badObjs
      hFreshWriter (.inl ⟨seq, reason, hCorrupt⟩)]
  · intro expected hGap
    unfold authorizedSelectActionResultTransitive
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain env.epochs manifest true left right badWriter badObjs
      hFreshWriter (.inr ⟨rfl, expected, hGap⟩)]

end Terrane.Cache.ReapiCatalog
