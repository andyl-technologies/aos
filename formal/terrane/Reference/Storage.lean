import Lean.Data.Json
import Terrane.Store
import Terrane.Procedure
import Terrane.Collect.Check
import Terrane.Tiers

/-!
# Reference commands: Storage

`publish`, `collect`, and `tiers`: pack planning (`Procedure.packPlan`), the
unified catalog collector checker (`Terrane.Collect.Check` over
`Terrane.Collect.Catalog`), and reads and writes through tiers. Objects and
packs are named by strings. The object graph is given as a list of
`{"id": S, "refs": [S, ...]}`; an object missing from the list references
nothing.
-/

open Lean Terrane Terrane.Store

namespace Reference.Storage

/-! ## Shared readers -/

/-- A field that may be absent or `null`. -/
def optional (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

/-- A list field; absent means empty. -/
def listed (τ : Type) [FromJson τ] (j : Json) (key : String) : List τ :=
  (optional (List τ) j key).getD []

def optionJson : Option String → Json
  | some s => Json.str s
  | none => Json.null

def stringsJson (items : List String) : Json :=
  Json.arr (items.map Json.str).toArray

def utf8 (s : String) : Bytes :=
  s.toUTF8.toList

/-- The graph a list of `{"id", "refs"}` describes, and enough fuel to walk
it: one round more than the identifiers it names. -/
def parseGraph (entries : List Json) : Except String (Graph String × Nat) := do
  let pairs ← entries.mapM fun entry => do
    return (← entry.getObjValAs? String "id", listed String entry "refs")
  let fuel := pairs.foldl (fun n pair => n + 1 + pair.2.length) 2
  return ({ refs := fun o => (pairs.lookup o).getD [] }, fuel)

/-! ## `publish`

Exercises `Procedure.packPlan` (splitting missing objects into data and
metadata packs, omitting empty packs) and replays the resulting pack/index/swap
sequence up to an optional `crash` point. -/

namespace Publish

inductive SimEffect where
  | putPack (members : List String)
  | putIndex (members : List String)
  | swapRef (ref : String) (expect : Option String) (commit : String)

structure SimState where
  packs : List (List String)
  indexes : List (List String)
  refs : String → Option String

def simHeld (s : SimState) (o : String) : Bool :=
  s.indexes.any fun members => s.packs.contains members && members.contains o

def simApply (g : Graph String) (fuel : Nat) (s : SimState) : SimEffect → SimState
  | .putPack members =>
    if s.packs.contains members then s else { s with packs := s.packs ++ [members] }
  | .putIndex members =>
    if s.indexes.contains members then s else { s with indexes := s.indexes ++ [members] }
  | .swapRef r expect c =>
    let ok :=
      decide (s.refs r = expect) &&
        match closure? g fuel [c] with
        | some objs => objs.all (simHeld s)
        | none => false
    if ok then { s with refs := fun x => if x = r then some c else s.refs x } else s

def effectJson : SimEffect → Json
  | .putPack members => Json.mkObj [("op", "putPack"), ("members", stringsJson members)]
  | .putIndex members => Json.mkObj [("op", "putIndex"), ("members", stringsJson members)]
  | .swapRef ref expect commit =>
    Json.mkObj [("op", "swapRef"), ("ref", ref), ("expect", optionJson expect), ("commit", commit)]

def run (j : Json) : Except String Json := do
  let entries ← j.getObjValAs? (List Json) "objects"
  let (g, fuel) ← parseGraph entries
  let objects ← entries.mapM fun entry => entry.getObjValAs? String "id"
  let data := (entries.filter fun entry => (optional Bool entry "data").getD false).filterMap
    fun entry => optional String entry "id"
  let present := listed String j "present"
  let ref ← j.getObjValAs? String "ref"
  let expect := optional String j "expect"
  let commit ← j.getObjValAs? String "commit"
  let planned := Procedure.packPlan (fun o => data.contains o) (fun o => present.contains o) objects
  let effects : List SimEffect :=
    (planned.flatMap fun members => [.putPack members, .putIndex members]) ++
      [.swapRef ref expect commit]
  let performed := (optional Nat j "crash").getD effects.length
  let stored := if present.isEmpty then [] else [present]
  let initial : SimState :=
    { packs := stored, indexes := stored, refs := fun r => if r = ref then expect else none }
  let final := (effects.take performed).foldl (simApply g fuel) initial
  let head := final.refs ref
  let reached := (closure? g fuel head.toList).getD []
  let residue := final.packs.filter fun members => members.all fun o => !reached.contains o
  return Json.mkObj
    [("effects", Json.arr (effects.map effectJson).toArray),
     ("performed", toJson (min performed effects.length)),
     ("packs", Json.arr (final.packs.map stringsJson).toArray),
     ("indexes", Json.arr (final.indexes.map stringsJson).toArray),
     ("head", optionJson head),
     ("residue", Json.arr (residue.map stringsJson).toArray)]

end Publish

/-! ## `collect`

Replays a sequence of `Terrane.Collect.Catalog.CatalogEvent` steps through the
decidable verifier `Terrane.Collect.Check.replay` (sound and complete for
`CatalogAllowed`), reporting each step's verdict and the resulting state. -/

namespace Collect

open Terrane.Collect.Catalog
open Terrane.Collect.Check

abbrev St := CatalogState String String

def mkDigest (s : String) : Digest :=
  ⟨Blake3.hash256 (utf8 s)⟩

def symbolicHash : Hash :=
  fun k bs => ⟨Blake3.hash256 (Ident.domain k ++ 0x00 :: bs)⟩

def symbolicAuthScheme : Authz.Scheme where
  encode
    | .root r =>
      Cbor.encode (.array [.uint 0, .bytes r.subject, .uint r.expiry, .bytes r.holder])
    | .block prev b =>
      Cbor.encode (.array [.uint 1, .bytes prev, .uint b.caveats.length])
    | .request prev act =>
      Cbor.encode (.array [.uint 2, .bytes prev, .uint (if act.domain == .public then 0 else 1)])
  verify _ _ _ := true

def parseDomain (s : String) : Domains.Domain :=
  if s == "public" then .public
  else if s.startsWith "private:" then .«private» (utf8 (s.drop 8).toString)
  else .«private» (utf8 s)

def domainStr : Domains.Domain → String
  | .public => "public"
  | .«private» name => "private:" ++ String.fromUTF8! (ByteArray.mk name.toArray)

def parseTiming (j : Json) : Except String CatalogTiming := do
  match j.getObjVal? "timing" with
  | .error _ | .ok .null => return CatalogTiming.standard
  | .ok t =>
    return {
      writerTtl := ← t.getObjValAs? Nat "writerTtl"
      readerTtl := ← t.getObjValAs? Nat "readerTtl"
      listLag := ← t.getObjValAs? Nat "listLag"
      grace := ← t.getObjValAs? Nat "grace"
      variantTtl := (optional Nat t "variantTtl").getD CatalogTiming.standard.variantTtl
    }

def parsePack (j : Json) : Except String (Pack String String) := do
  return {
    id := ← j.getObjValAs? String "id"
    members := listed String j "members"
    born := ← j.getObjValAs? Nat "born"
    tombstone := optional Nat j "tombstone"
  }

def parseWatermarks (j : Json) (key : String) : Except String (List (Bytes × Wal.Watermark)) := do
  (listed Json j key).mapM fun entry => do
    let w := utf8 (← entry.getObjValAs? String "writer")
    let seq ← entry.getObjValAs? Nat "seq"
    let h := mkDigest (s!"wm-{seq}")
    return (w, ⟨seq, h⟩)

def defaultCatalogId : Bytes := List.replicate 16 0xAA

def mkManifest (dom : Domains.Domain) (epoch seq : Nat) (wms : List (Bytes × Wal.Watermark))
    (recallRoot : Digest) (prevSeq : Nat := 0) (prevHash : Digest := Wal.genesisHash) :
    Multimap.Manifest :=
  { catalogId := defaultCatalogId
    domain := dom
    seq := seq
    prevSeq := prevSeq
    prevManifestHash := prevHash
    compactorEpoch := epoch
    treeRoot := mkDigest s!"root-{epoch}-{seq}"
    packDirRoot := mkDigest s!"pd-{epoch}-{seq}"
    recallRoot := recallRoot
    watermarks := wms
    createdAt := seq }

partial def parseManifest (j : Json) : Except String (StoredManifest String String) := do
  let dom := parseDomain ((optional String j "domain").getD "public")
  let epoch := (optional Nat j "compactorEpoch").getD 1
  let seq ← j.getObjValAs? Nat "seq"
  let (prevSeq, prevHash) ← match j.getObjVal? "prevManifest" with
    | .ok (.obj pm) =>
      let prev ← parseManifest (.obj pm)
      pure (prev.manifest.seq, Multimap.manifestHash prev.manifest)
    | _ =>
      let ps := (optional Nat j "prevSeq").getD (if seq == 1 then 0 else seq - 1)
      let ph := (optional String j "prevManifestHash").map mkDigest |>.getD Wal.genesisHash
      pure (ps, ph)
  let wms ← parseWatermarks j "watermarks"
  let recallRoot := (optional String j "recallRoot").map mkDigest |>.getD (Provenance.RecallSet.mk []).root
  return {
    manifest := mkManifest dom epoch seq wms recallRoot prevSeq prevHash
    packs := listed String j "packs"
    objects := listed String j "objects"
    variants := []
    createdAt := (optional Nat j "createdAt").getD 0
    metaArtifacts := (listed String j "metaArtifacts").map utf8
  }

def mkWalSegment (dom : Domains.Domain) (writer : Bytes) (seq baseL1 expiry : Nat)
    (deltaPacks : List (String × Bytes)) (prevWalHash : Digest := Wal.genesisHash) : Wal.Segment :=
  let root : Authz.RootBlock := ⟨utf8 "writer", [], expiry, List.replicate 32 0x11, []⟩
  let tok : Authz.Token := ⟨root, List.replicate 64 0x22, []⟩
  { header := {
      catalogId := defaultCatalogId
      domain := dom
      writerId := writer
      seq := seq
      prevWalHash := prevWalHash
      baseL1Epoch := baseL1
      token := tok
      segmentMerkleRoot := Wal.genesisHash
      deltaPacks := deltaPacks.map fun pn => (mkDigest pn.1, pn.2)
      filterSummary := []
      signer := []
      signature := []
    }
    entries := [] }

def parseWal (j : Json) : Except String (StoredWal String String) := do
  let dom := parseDomain ((optional String j "domain").getD "public")
  let writer := utf8 (← j.getObjValAs? String "writer")
  let seq ← j.getObjValAs? Nat "seq"
  let baseL1 := (optional Nat j "baseL1Epoch").getD 0
  let expiry := (optional Nat j "tokenExpiry").getD 999999
  let prevHash := (optional String j "prevWalHash").map mkDigest |>.getD Wal.genesisHash
  let deltas := (listed String j "deltaPacks").map fun pid => (pid, List.replicate Format.Keys.nonceBytes 0x42)
  return {
    domain := dom
    writer := writer
    segment := mkWalSegment dom writer seq baseL1 expiry deltas prevHash
    baseL1Epoch := baseL1
    contentIds := listed String j "contentIds"
    variants := []
    deltaPacks := deltas
    writerStartedAt := (optional Nat j "writerStartedAt").getD 0
    createdAt := (optional Nat j "createdAt").getD 0
    quarantinedAt := optional Nat j "quarantinedAt"
    corrupt := (optional Bool j "corrupt").getD false
  }

def parseMark (j : Json) : Except String (CatalogMark String String) := do
  let liveDelta := (listed String j "liveDeltaPacks").map fun pid =>
    (pid, List.replicate Format.Keys.nonceBytes 0x42)
  let liveEpochs ← (listed Json j "liveEpochs").mapM fun e => do
    return (parseDomain ((optional String e "domain").getD "public"),
      ← e.getObjValAs? Nat "compactorEpoch", ← e.getObjValAs? Nat "seq")
  let liveWalBase ← (listed Json j "liveWalBaseSeqs").mapM fun e => do
    return (parseDomain ((optional String e "domain").getD "public"), ← e.getObjValAs? Nat "seq")
  return {
    taken := ← j.getObjValAs? Nat "taken"
    live := listed String j "live"
    liveDeltaPacks := liveDelta
    liveEpochs := liveEpochs
    liveWalBaseSeqs := liveWalBase
    liveMeta := (listed String j "liveMeta").map utf8
  }

def parseState (j : Json) : Except String St := do
  let packs ← (listed Json j "packs").mapM parsePack
  let manifests ← (listed Json j "manifests").mapM parseManifest
  let wals ← (listed Json j "wals").mapM parseWal
  let writers ← (listed Json j "writers").mapM fun w => do
    return ({
      domain := parseDomain ((optional String w "domain").getD "public")
      writerId := utf8 (← w.getObjValAs? String "writer")
      tokenId := mkDigest ((optional String w "tokenId").getD "tok")
      baseL1Epoch := (optional Nat w "baseL1Epoch").getD 0
      startedAt := ← w.getObjValAs? Nat "startedAt"
      deduped := listed String w "deduped"
    } : ActiveWriter String)
  let readers ← (listed Json j "readers").mapM fun r => do
    return ({
      domain := parseDomain ((optional String r "domain").getD "public")
      manifestEpoch := (optional Nat r "manifestEpoch").getD 1
      manifestSeq := ← r.getObjValAs? Nat "manifestSeq"
      loadedAt := ← r.getObjValAs? Nat "loadedAt"
    } : ActiveReader)
  let mark ← match j.getObjVal? "mark" with
    | .ok (.obj m) => some <$> parseMark (.obj m)
    | _ => pure none
  let probes ← (listed Json j "probes").mapM fun pr => do
    return (utf8 (← pr.getObjValAs? String "key"), ← pr.getObjValAs? Nat "createdAt")
  let metaObjects ← (listed Json j "metaObjects").mapM fun mo => do
    let born ← match optional Nat mo "born" with
      | some b => pure b
      | none => mo.getObjValAs? Nat "createdAt"
    return ({
      id := utf8 (← mo.getObjValAs? String "key")
      born := born
      tombstone := optional Nat mo "tombstone"
    } : StoredMeta Bytes)
  let latestPairs ← (listed Json j "latestSeq").mapM fun e => do
    return (parseDomain (← e.getObjValAs? String "domain"), ← e.getObjValAs? Nat "seq")
  let epochPairs ← (listed Json j "compactorEpoch").mapM fun e => do
    return (parseDomain (← e.getObjValAs? String "domain"), ← e.getObjValAs? Nat "epoch")
  let derivedEpoch (d : Domains.Domain) : Nat :=
    (manifests.filter fun m => m.manifest.domain == d).foldl
      (fun acc m => max acc m.manifest.compactorEpoch) 0
  let effectiveEpoch (d : Domains.Domain) : Nat :=
    (epochPairs.lookup d).getD (derivedEpoch d)
  let derivedLatest (d : Domains.Domain) : Nat :=
    (manifests.filter fun m =>
      m.manifest.domain == d && m.manifest.compactorEpoch == effectiveEpoch d).foldl
      (fun acc m => max acc m.manifest.seq) 0
  return {
    packs := packs
    manifests := manifests
    wals := wals
    writers := writers
    readers := readers
    probes := probes
    metaObjects := metaObjects
    lease := (optional Nat j "lease").getD 0
    compactorEpoch := effectiveEpoch
    mark := mark
    markStarted := optional Nat j "markStarted"
    latestSeq := fun d => (latestPairs.lookup d).getD (derivedLatest d)
    storeNow := ← j.getObjValAs? Nat "now"
  }

def parseStep (j : Json) : Except String (Input String String) := do
  let op ← j.getObjValAs? String "op"
  let dom := parseDomain ((optional String j "domain").getD "public")
  match op with
  | "writerStart" =>
    return .event (.writerStart dom (utf8 (← j.getObjValAs? String "writer"))
      (mkDigest ((optional String j "tokenId").getD "tok"))
      (← j.getObjValAs? Nat "baseL1Epoch"))
  | "writerDedup" =>
    return .event (.writerDedup dom (utf8 (← j.getObjValAs? String "writer"))
      (← j.getObjValAs? String "object"))
  | "writerAppendWal" =>
    let writer := utf8 (← j.getObjValAs? String "writer")
    let seq ← j.getObjValAs? Nat "seq"
    let baseL1 := (optional Nat j "baseL1Epoch").getD 0
    let expiry := (optional Nat j "tokenExpiry").getD 999999
    let newPacks ← (listed Json j "deltaPacks").mapM fun pj => do
      let pk ← parsePack pj
      return (pk, List.replicate Format.Keys.nonceBytes 0x42)
    let seg := mkWalSegment dom writer seq baseL1 expiry (newPacks.map fun pn => (pn.1.id, pn.2))
    return .event (.writerAppendWal dom writer seg newPacks (listed String j "contentIds") [])
  | "writerFinish" =>
    return .event (.writerFinish dom (utf8 (← j.getObjValAs? String "writer")))
  | "readerLoad" =>
    return .event (.readerLoad dom (← j.getObjValAs? Nat "manifestSeq"))
  | "compact" =>
    let newPacks ← (listed Json j "newPacks").mapM parsePack
    let newM ← parseManifest (← j.getObjVal? "manifest")
    return .event (.compact newPacks newM)
  | "zombieCompact" =>
    let newPacks ← (listed Json j "newPacks").mapM parsePack
    let zM ← parseManifest (← j.getObjVal? "manifest")
    return .event (.zombieCompact newPacks zM)
  | "mark" =>
    match j.getObjVal? "mark" with
    | .ok (.obj m) => return .event (.mark (← j.getObjValAs? Nat "epoch") (← parseMark (.obj m)))
    | _ => return .markAll (← j.getObjValAs? Nat "epoch")
  | "markStart" =>
    return .event (.markStart (← j.getObjValAs? Nat "epoch"))
  | "markEnd" =>
    return .event (.markEnd (← j.getObjValAs? Nat "epoch") (← parseMark (← j.getObjVal? "mark")))
  | "tombstonePack" =>
    return .event (.tombstonePack (← j.getObjValAs? Nat "epoch") (← j.getObjValAs? String "pack"))
  | "restorePack" =>
    return .event (.restorePack (← j.getObjValAs? Nat "epoch") (← j.getObjValAs? String "pack"))
  | "deleteWal" =>
    return .event (.deleteWal (← j.getObjValAs? Nat "epoch") dom
      (utf8 (← j.getObjValAs? String "writer")) (← j.getObjValAs? Nat "seq"))
  | "quarantineWal" =>
    return .event (.quarantineWal (← j.getObjValAs? Nat "epoch") dom
      (utf8 (← j.getObjValAs? String "writer")) (← j.getObjValAs? Nat "seq"))
  | "deleteQuarantinedWal" =>
    return .event (.deleteQuarantinedWal (← j.getObjValAs? Nat "epoch") dom
      (utf8 (← j.getObjValAs? String "writer")) (← j.getObjValAs? Nat "seq"))
  | "deletePack" =>
    return .event (.deletePack (← j.getObjValAs? Nat "epoch") (← j.getObjValAs? String "pack"))
  | "deleteManifest" =>
    return .event (.deleteManifest (← j.getObjValAs? Nat "epoch") dom
      (← j.getObjValAs? Nat "compactorEpoch") (← j.getObjValAs? Nat "seq"))
  | "tombstoneMeta" =>
    return .event (.tombstoneMeta (← j.getObjValAs? Nat "epoch") (utf8 (← j.getObjValAs? String "key")))
  | "restoreMeta" =>
    return .event (.restoreMeta (← j.getObjValAs? Nat "epoch") (utf8 (← j.getObjValAs? String "key")))
  | "deleteMeta" =>
    return .event (.deleteMeta (← j.getObjValAs? Nat "epoch") (utf8 (← j.getObjValAs? String "key")))
  | "createProbe" =>
    return .event (.createProbe (utf8 (← j.getObjValAs? String "key")))
  | "deleteProbe" =>
    return .event (.deleteProbe (← j.getObjValAs? Nat "epoch") (utf8 (← j.getObjValAs? String "key")))
  | "takeover" => return .event .takeover
  | "tick" => return .event (.tick (← j.getObjValAs? Nat "elapsed"))
  | other => throw s!"unknown step {other}"

def refusalName : Refusal → String
  | .badBaseL1 => "badBaseL1"
  | .staleBaseL1 => "staleBaseL1"
  | .notResolvable => "notResolvable"
  | .noWriterSession => "noWriterSession"
  | .writerExpired => "writerExpired"
  | .badWalBaseL1 => "badWalBaseL1"
  | .closureMissing => "closureMissing"
  | .duplicateWalSeq => "duplicateWalSeq"
  | .variantNotCovered => "variantNotCovered"
  | .badTokenRoot => "badTokenRoot"
  | .tokenExpired => "tokenExpired"
  | .badVariantToken => "badVariantToken"
  | .badPack => "badPack"
  | .noSuchManifest => "noSuchManifest"
  | .badCompactSeq => "badCompactSeq"
  | .duplicateManifestKey => "duplicateManifestKey"
  | .staleCompactorEpoch => "staleCompactorEpoch"
  | .badTimestamp => "badTimestamp"
  | .badRecallRoot => "badRecallRoot"
  | .badManifestChain => "badManifestChain"
  | .missingWalCoverage => "missingWalCoverage"
  | .badZombieManifest => "badZombieManifest"
  | .staleLease => "staleLease"
  | .noMarkStarted => "noMarkStarted"
  | .markBudgetExceeded => "markBudgetExceeded"
  | .incompleteMark => "incompleteMark"
  | .noMark => "noMark"
  | .noSuchPack => "noSuchPack"
  | .alreadyTombstoned => "alreadyTombstoned"
  | .staleMark => "staleMark"
  | .deltaPackLive => "deltaPackLive"
  | .memberNeeded => "memberNeeded"
  | .walNotCovered => "walNotCovered"
  | .walNotQuarantinable => "walNotQuarantinable"
  | .walNotQuarantined => "walNotQuarantined"
  | .notTombstoned => "notTombstoned"
  | .waitNotOver => "waitNotOver"
  | .manifestPinned => "manifestPinned"
  | .manifestNotDeleteable => "manifestNotDeleteable"
  | .metaPinned => "metaPinned"
  | .noSuchMeta => "noSuchMeta"
  | .metaAlreadyTombstoned => "metaAlreadyTombstoned"
  | .metaTooYoung => "metaTooYoung"
  | .metaNotTombstoned => "metaNotTombstoned"
  | .metaTombstoned => "metaTombstoned"
  | .badRecall => "badRecall"
  | .probeTooYoung => "probeTooYoung"
  | .outOfFuel => "outOfFuel"

def verdictJson : Option Refusal → Json
  | none => Json.mkObj [("accepted", true)]
  | some why => Json.mkObj [("accepted", false), ("reason", refusalName why)]

def packJson (p : Pack String String) : Json :=
  Json.mkObj [("id", p.id), ("members", stringsJson p.members), ("born", toJson p.born),
    ("tombstone", match p.tombstone with | some t => toJson t | none => Json.null)]

def manifestJson (m : StoredManifest String String) : Json :=
  Json.mkObj [
    ("domain", domainStr m.manifest.domain),
    ("compactorEpoch", toJson m.manifest.compactorEpoch),
    ("seq", toJson m.manifest.seq),
    ("objects", stringsJson m.objects),
    ("createdAt", toJson m.createdAt)
  ]

def run (j : Json) : Except String Json := do
  let (g, fuel) ← parseGraph (listed Json j "graph")
  let timing ← parseTiming j
  let packDomPairs ← (listed Json j "packDomains").mapM fun entry => do
    return (← entry.getObjValAs? String "pack", parseDomain (← entry.getObjValAs? String "domain"))
  let packDomain : String → Domains.Domain := fun pid => (packDomPairs.lookup pid).getD .public
  let initial ← parseState (← j.getObjVal? "state")
  let steps ← (listed Json j "steps").mapM parseStep
  let (verdicts, final) :=
    replay symbolicHash symbolicAuthScheme timing packDomain g (fun _ => []) fuel initial steps
  return Json.mkObj
    [("steps", Json.arr (verdicts.map verdictJson).toArray),
     ("now", toJson final.storeNow),
     ("lease", toJson final.lease),
     ("packs", Json.arr (final.packs.map packJson).toArray),
     ("manifests", Json.arr (final.manifests.map manifestJson).toArray),
     ("walCount", toJson final.wals.length),
     ("resolvable", stringsJson (Collect.Check.resolvableSet final.packs).eraseDups),
     ("readable", stringsJson (final.packs.flatMap Pack.members).eraseDups)]

end Collect

/-! ## `tiers`

```text
input:  {"caches": [{"writable": B, "blobs": [{"id": HEX, "bytes": HEX}, ...]}, ...],
         "home": [{"id": HEX, "bytes": HEX}, ...],
         "op": {"read": {"kind": KIND, "id": HEX}}
             | {"write": {"kind": KIND, "bytes": HEX, "homeAccepts": B}}}
output: {"result": HEX | null,                      for a read
         "acknowledged": B, "id": HEX,              for a write
         "caches": [{"writable": B, "blobs": [{"id": HEX, "bytes": HEX}, ...]}, ...],
         "home": [{"id": HEX, "bytes": HEX}, ...]}
KIND:   "chunk" | "manifest" | "node" | "commit" | "pack" | "token"
```

Bytes and identifiers are lowercase hex. Identifiers use the transparent
digest `Terrane.Store.plain`: one byte for the kind (`00` chunk, `01`
manifest, `02` node, `03` commit, `04` pack, `05` token), then the bytes
themselves. A blob whose `bytes` do not match its `id` is a tier holding
wrong bytes. The output shows every tier and the home store after the
operation, listing the identifiers the input mentions. -/

namespace Tiers

open Terrane.Tiers

def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

def unhexChars : List Char → Option Bytes
  | [] => some []
  | high :: low :: rest => do
    let h ← hexDigit high
    let l ← hexDigit low
    let tail ← unhexChars rest
    return UInt8.ofNat (h * 16 + l) :: tail
  | [_] => none

def unhex (s : String) : Except String Bytes :=
  match unhexChars s.toList with
  | some bytes => .ok bytes
  | none => .error s!"not hex: {s}"

def hex (bytes : Bytes) : String :=
  let digit := fun (n : Nat) => "0123456789abcdef".toList.getD n '0'
  String.ofList (bytes.flatMap fun b => [digit (b.toNat / 16), digit (b.toNat % 16)])

def parseKind : String → Except String Kind
  | "chunk" => .ok .chunk
  | "manifest" => .ok .manifest
  | "node" => .ok .node
  | "commit" => .ok .commit
  | "pack" => .ok .pack
  | "token" => .ok .token
  | other => .error s!"unknown kind {other}"

def parseBlobs (j : Json) (key : String) : Except String (List (Digest × Bytes)) :=
  (listed Json j key).mapM fun blob => do
    return (⟨← unhex (← blob.getObjValAs? String "id")⟩, ← unhex (← blob.getObjValAs? String "bytes"))

def blobsJson (ids : List Digest) (blobs : Digest → Option Bytes) : Json :=
  Json.arr (ids.filterMap fun id =>
    (blobs id).map fun bytes => Json.mkObj [("id", hex id.bytes), ("bytes", hex bytes)]).toArray

def run (j : Json) : Except String Json := do
  let caches ← (listed Json j "caches").mapM fun tier => do
    return ((optional Bool tier "writable").getD true, ← parseBlobs tier "blobs")
  let home ← parseBlobs j "home"
  let initialWals ← (listed Json j "wals").mapM fun w => do
    return ((← w.getObjValAs? String "writer", ← w.getObjValAs? Nat "seq"),
      ← w.getObjValAs? String "segment")
  let initialCatalog ← (listed String j "catalog").mapM fun s => .ok s
  let initial : State String String :=
    { caches := caches.map fun tier => { blobs := fun id => tier.2.lookup id, writable := tier.1 }
      home := fun id => home.lookup id
      wals := fun k => initialWals.lookup k
      catalog := initialCatalog
      acked := [] }
  let op ← j.getObjVal? "op"
  let mentioned := (caches.flatMap fun tier => tier.2.map Prod.fst) ++ home.map Prod.fst
  let show_ := fun (ids : List Digest) (final : State String String) =>
    [("caches", Json.arr (final.caches.map fun tier =>
        Json.mkObj [("writable", tier.writable), ("blobs", blobsJson ids tier.blobs)]).toArray),
     ("home", blobsJson ids final.home)]
  match op.getObjVal? "read", op.getObjVal? "write", op.getObjVal? "appendWal" with
  | .ok request, _, _ =>
    let kind ← parseKind (← request.getObjValAs? String "kind")
    let id : Digest := ⟨← unhex (← request.getObjValAs? String "id")⟩
    let result := read plain initial kind id
    let final := readFill plain initial kind id
    return Json.mkObj
      (("result", match result with | some bytes => Json.str (hex bytes) | none => Json.null) ::
        show_ (mentioned ++ [id]).eraseDups final)
  | _, .ok request, _ =>
    let kind ← parseKind (← request.getObjValAs? String "kind")
    let bytes ← unhex (← request.getObjValAs? String "bytes")
    let (acknowledged, final) :=
      write plain initial kind bytes ((optional Bool request "homeAccepts").getD true)
    return Json.mkObj
      (("acknowledged", acknowledged) :: ("id", hex (plain kind bytes).bytes) ::
        show_ (mentioned ++ [plain kind bytes]).eraseDups final)
  | _, _, .ok request =>
    let writer ← request.getObjValAs? String "writer"
    let seq ← request.getObjValAs? Nat "seq"
    let segment ← request.getObjValAs? String "segment"
    let homeAccepts := (optional Bool request "homeAccepts").getD true
    let (acknowledged, final) := appendWal initial writer seq segment homeAccepts
    return Json.mkObj
      ([("acknowledged", Json.bool acknowledged),
        ("wal", match readWal final writer seq with | some s => Json.str s | none => Json.null),
        ("catalog", Json.arr ((resolveCatalog final).map Json.str).toArray)] ++
        show_ mentioned.eraseDups final)
  | _, _, _ => throw "op must be a read, write, or appendWal"

end Tiers

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("publish", Publish.run), ("collect", Collect.run), ("tiers", Tiers.run)]

end Reference.Storage
