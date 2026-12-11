import Lean.Data.Json
import Terrane.Store
import Terrane.Wal.Overlay
import Terrane.Multimap.Manifest
import Terrane.Multimap.Retention
import Terrane.Collect.Catalog
import Terrane.Domains.CatalogPromote
import Terrane.Provenance.Router
import Terrane.Nix.Catalog
import Terrane.Nix.Serve
import Terrane.Cache.Reapi
import Terrane.Cache.Oci
import Terrane.Cache.Actions

/-!
# Reference executable commands for WAL, Multimap, Provenance, and Catalog projections

Data-driven translators from JSON conformance vectors under
`vectors/{wal,multimap,provenance,catalog}/` directly into the definitions of
`Terrane.Store` (`ScopedStore`), `Terrane.Wal.*`, `Terrane.Multimap.*`,
`Terrane.Collect.Catalog`, `Terrane.Provenance.*`, `Terrane.Nix.Catalog`, and
`Terrane.Cache.Reapi`. Every enum, domain string, required field, and
dispatch tag fails closed with `Except.error` on invalid or missing inputs
(zero silent wildcard defaults).
-/

namespace Reference.Catalog

open Lean
open Terrane
open Terrane.Domains (Domain)
open Terrane.Ident (ascii hexEncode)

private def utf8 (s : String) : Bytes := s.toUTF8.toList

/-- Reads an optional typed field from a JSON object, failing closed on non-object
JSON inputs and returning `default` ONLY when the key is absent (and failing closed
with `Except.error` on any JSON type mismatch). -/
private def optFieldAs? {α : Type} [FromJson α] (j : Json) (key : String) (default : α) : Except String α := do
  let _ ← j.getObj?
  match j.getObjVal? key with
  | .error _ => pure default
  | .ok val => fromJson? val

/-- Reads an optional typed field from a JSON object as `Option α`, failing closed
on non-object JSON inputs and returning `none` ONLY when the key is absent or `null`
(and failing closed with `Except.error` on any JSON type mismatch). -/
private def optField? {α : Type} [FromJson α] (j : Json) (key : String) : Except String (Option α) := do
  let _ ← j.getObj?
  match j.getObjVal? key with
  | .error _ => pure none
  | .ok .null => pure none
  | .ok val => some <$> fromJson? val

private def toText (b : Bytes) : String :=
  match String.fromUTF8? ⟨b.toArray⟩ with
  | some s => s
  | none => String.ofList (b.map fun c => Char.ofNat c.toNat)

private def defaultCatalogId : Bytes := List.replicate 16 0x42
private def foreignCatalogId : Bytes := List.replicate 16 0x99
private def defaultNonce16 : Bytes := utf8 "0123456789abcdef"

private def mkDigest (s : String) : Digest :=
  ⟨Blake3.hash256 (utf8 s)⟩

private def mkSingleFileNar (payloadStr : String) : Bytes :=
  (Nar.serialize (fun _ => some (utf8 payloadStr))
    (.file false (utf8 payloadStr).length (.inline (mkDigest payloadStr)))).getD []

private def symbolicSign (secret message : Bytes) : Bytes :=
  Blake3.hash256 (secret ++ 0x00 :: message) ++ Blake3.hash256 (message ++ 0x01 :: secret)

private def symbolicSigScheme : Format.Commit.Scheme where
  publicKey secret := Blake3.hash256 (ascii "pk:" ++ secret)
  sign secret message := symbolicSign (Blake3.hash256 (ascii "pk:" ++ secret)) message
  verify key message sig :=
    key.length == 32 && sig.length == 64 && sig == symbolicSign key message

private def symbolicAuthScheme : Authz.Scheme where
  verify key message sig := symbolicSigScheme.verify key message sig
  encode preimage := utf8 (toString (repr preimage))

private def symbolicHash : Hash := fun _ bs => ⟨Blake3.hash256 bs⟩

private def parseDomainStr (s : String) : Except String Domain := do
  if s == "public" then
    return .public
  else if s.startsWith "private:" then
    let name := utf8 (s.drop 8).toString
    if Format.Token.domainValid (.«private» name) then
      return .«private» name
    else
      throw s!"invalid private domain name in {s}"
  else
    throw s!"invalid domain {s} (expected 'public' or 'private:<name>')"

private def parseScope : String → Except String Provenance.TrustScope
  | "origin" => pure .origin
  | "endorsed" => pure .endorsed
  | "local" => pure .localPolicy
  | other => throw s!"unknown trust scope {other}"

private def scopeName : Provenance.TrustScope → String
  | .origin => "origin"
  | .endorsed => "endorsed"
  | .localPolicy => "local"

private def parseScopedLabel (j : Json) : Except String Provenance.ScopedLabel := do
  let sc ← parseScope (← j.getObjValAs? String "scope")
  let k := utf8 (← j.getObjValAs? String "key")
  let v := utf8 (← j.getObjValAs? String "value")
  return ⟨sc, k, v⟩

private def scopedLabelJson (l : Provenance.ScopedLabel) : Json :=
  Json.mkObj [
    ("scope", Json.str (scopeName l.scope)),
    ("key", Json.str (toText l.key)),
    ("value", Json.str (toText l.value)),
    ("qualified", Json.str (toText l.qualifiedKey))
  ]

private def parseTier (j : Json) : Except String Provenance.Tier := do
  let name := utf8 (← j.getObjValAs? String "name")
  let prio ← j.getObjValAs? Nat "priority"
  let reqs ← (← optFieldAs? (α := (List Json)) j "requiredLabels" []).mapM parseScopedLabel
  let fbMiss ← j.getObjValAs? Bool "allowFallbackOnMiss"
  let fbRecall ← j.getObjValAs? Bool "allowFallbackOnRecall"
  return ⟨name, reqs, prio, fbMiss, fbRecall⟩

private def parseRecallEntry (j : Json) : Except String Provenance.RecallEntry := do
  let kind ← j.getObjValAs? String "kind"
  let val ← j.getObjValAs? String "target"
  let target : Provenance.RecallTarget ←
    match kind with
    | "content" => pure (.contentDigest (mkDigest val))
    | "narPayload" => pure (.contentDigest (Nix.Catalog.narContentId (mkSingleFileNar val)))
    | "actionPayload" => pure (.contentDigest (Cache.Reapi.actionResultContentId (utf8 val)))
    | "payload" => pure (.unsignedPayload (mkDigest val))
    | "token" =>
      let exp ← j.getObjValAs? Nat "tokenExpiry"
      pure (.tokenId (mkDigest val) exp)
    | other => throw s!"unknown recall kind {other}"
  let reason := utf8 (← optFieldAs? (α := String) j "reason" "recalled")
  let at_ ← optFieldAs? (α := Nat) j "recalledAt" 0
  return ⟨target, reason, at_⟩

private def parseVariant (j : Json) : Except String Provenance.Variant := do
  let ns := utf8 (← optFieldAs? (α := String) j "ns" "nix")
  let key := utf8 (← j.getObjValAs? String "key")
  let vid := mkDigest (← j.getObjValAs? String "variant")
  let cid := mkDigest (← j.getObjValAs? String "content")
  let uph := mkDigest (← optFieldAs? (α := String) j "unsignedPayload" (← j.getObjValAs? String "content"))
  let tid ←
    match ← optField? (α := String) j "tokenRootSubject" with
    | some sub => do
      let exp ← optFieldAs? (α := Nat) j "tokenRootExpiry" 0
      let realRoot : Authz.RootBlock := ⟨utf8 sub, [], exp, List.replicate 32 0x11, []⟩
      pure (symbolicHash .token (symbolicAuthScheme.encode (.root realRoot)))
    | none => pure (mkDigest (← optFieldAs? (α := String) j "tokenId" "tok-default"))
  let rawSig := utf8 (← optFieldAs? (α := String) j "rawSignature" "sig")
  let labs ← (← optFieldAs? (α := (List Json)) j "labels" []).mapM parseScopedLabel
  let attested ← optFieldAs? (α := Nat) j "attestedAt" 100
  let meta_ := utf8 (← optFieldAs? (α := String) j "metadata" "")
  let kind : EntryKind ←
    match ← optFieldAs? (α := String) j "kind" "live" with
    | "live" => pure .live
    | "tombstone" => pure .tombstone
    | other => throw s!"unknown entry kind {other}"
  return ⟨ns, key, vid, cid, uph, tid, rawSig, labs, attested, meta_, kind⟩

private def mkSignedSnapshotForManifest (m : Multimap.Manifest)
    (recalls : Provenance.RecallSet) (signerSecret : String) (tamperSig : Bool := false) :
    Provenance.Snapshot :=
  let pk := symbolicSigScheme.publicKey (utf8 signerSecret)
  let canonRecalls : Provenance.RecallSet := ⟨Provenance.canonicalizeRecalls recalls.entries⟩
  let base : Provenance.Snapshot := Provenance.Snapshot.ofManifest m canonRecalls pk []
  let sig := if tamperSig then List.replicate 64 0xEE else symbolicSign pk base.preimage
  { base with signature := sig }

private def mkSignedSnapshot (domain : Domain) (seq : Nat) (root : Digest)
    (recalls : Provenance.RecallSet) (signerSecret : String) (tamperSig : Bool := false)
    (catalogId : Bytes := defaultCatalogId) :
    Provenance.Snapshot :=
  let pk := symbolicSigScheme.publicKey (utf8 signerSecret)
  let canonRecalls : Provenance.RecallSet := ⟨Provenance.canonicalizeRecalls recalls.entries⟩
  let manHash := mkDigest s!"manifest-{seq}"
  let base : Provenance.Snapshot := ⟨catalogId, domain, seq, root, canonRecalls, canonRecalls.root, manHash, pk, []⟩
  let sig := if tamperSig then List.replicate 64 0xEE else symbolicSign pk base.preimage
  { base with signature := sig }

private def mkSignedTimestamp (domain : Domain) (seq : Nat) (snapHash : Digest)
    (issuedAt expiresAt : Nat) (signerSecret : String) (tamperSig : Bool := false)
    (catalogId : Bytes := defaultCatalogId) :
    Provenance.Timestamp :=
  let pk := symbolicSigScheme.publicKey (utf8 signerSecret)
  let base : Provenance.Timestamp := ⟨catalogId, domain, seq, snapHash, issuedAt, expiresAt, pk, []⟩
  let sig := if tamperSig then List.replicate 64 0xDD else symbolicSign pk base.preimage
  { base with signature := sig }

private def mkTestToken (issuerSecret writerSecret : String) (writer : Bytes)
    (expiry : Nat) (domain : Domain) (pattern : Authz.Pattern)
    (extraClaims : List (Bytes × Bytes) := []) : Authz.Token :=
  let issuerPk := symbolicSigScheme.publicKey (utf8 issuerSecret)
  let writerPk := symbolicSigScheme.publicKey (utf8 writerSecret)
  let extraGrants : List Authz.Grant :=
    if pattern.isWalScoped then
      [⟨domain, ⟨[.literal (Ident.ascii "catalog")], true⟩, [.commit]⟩,
       ⟨domain, ⟨[.literal (Ident.ascii "heads")], true⟩, [.commit]⟩,
       ⟨domain, ⟨[.literal (Ident.ascii "tags")], true⟩, [.tag]⟩,
       ⟨domain, ⟨[.literal (Ident.ascii "jobs")], true⟩, [.commit]⟩]
    else []
  let root : Authz.RootBlock := {
    subject := writer
    grants := ⟨domain, pattern, [.commit, .tag]⟩ :: extraGrants
    expiry := expiry
    holder := writerPk
    claims := Multimap.sortLabels ((Authz.writerIdClaimKey, writer) :: extraClaims)
  }
  let rsig := symbolicSign issuerPk (symbolicAuthScheme.encode (.root root))
  ⟨root, rsig, []⟩

private def mkReaderToken (issuerSecret readerSecret : String) (reader : Bytes)
    (expiry : Nat) (domain : Domain) (ns : Bytes)
    (caveatLabels? : Option (List (Bytes × Bytes)))
    (grantPattern : Authz.Pattern := Authz.Pattern.everything) :
    Authz.Token × Authz.Signature :=
  let issuerPk := symbolicSigScheme.publicKey (utf8 issuerSecret)
  let readerPk := symbolicSigScheme.publicKey (utf8 readerSecret)
  let root : Authz.RootBlock := {
    subject := reader
    grants := [⟨domain, grantPattern, [.read]⟩]
    expiry := expiry
    holder := readerPk
    claims := []
  }
  let rsig := symbolicSign issuerPk (symbolicAuthScheme.encode (.root root))
  let baseTok : Authz.Token := ⟨root, rsig, []⟩
  let (tok, finalHolderPk) :=
    match caveatLabels? with
    | none => (baseTok, readerPk)
    | some reqs =>
      let attPk := symbolicSigScheme.publicKey (utf8 s!"{readerSecret}-att")
      let blk : Authz.Block := {
        grants := [⟨domain, grantPattern, [.read]⟩]
        caveats := [.provenance reqs]
        holder := attPk
      }
      let linkSig := symbolicSign readerPk (symbolicAuthScheme.encode (.block rsig blk))
      (baseTok.append blk linkSig, attPk)
  let req : Authz.Request := ⟨domain, some (Provenance.catalogRefPath ns), .read⟩
  let poss := symbolicSign finalHolderPk (symbolicAuthScheme.encode (.request tok.lastSignature req))
  (tok, poss)

private def mkSignedWalSegment (domain : Domain) (writer : Bytes) (seq : Nat)
    (prevHash : Digest) (tok : Authz.Token) (writerSecret : String)
    (entries : List Wal.WalEntry) (catalogId : Bytes := defaultCatalogId)
    (deltaPacks : List (Digest × Bytes) := []) (baseL1Epoch : Nat := 1) : Wal.Segment :=
  let writerPk := symbolicSigScheme.publicKey (utf8 writerSecret)
  let hdr : Wal.SegmentHeader := {
    catalogId := catalogId, domain := domain, writerId := writer, seq := seq, prevWalHash := prevHash,
    baseL1Epoch := baseL1Epoch, token := tok, segmentMerkleRoot := Wal.merkleRoot entries,
    deltaPacks := deltaPacks, filterSummary := utf8 "f", signer := writerPk, signature := []
  }
  let sig := symbolicSign writerPk (Wal.segmentPreimage hdr)
  ⟨{ hdr with signature := sig }, entries⟩

/-! ## `wal` command -/

private def parseStoreMode : String → Except String Store.Mode
  | "rw" => pure .readWrite
  | "createSwap" => pure .createSwap
  | "createOnly" => pure .createOnly
  | "ro" => pure .readOnly
  | other => throw s!"unknown store mode {other}"

private def runWal (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "op"
  match kind with
  | "scopedStore" =>
    let routesJson ← j.getObjValAs? (List Json) "routes"
    let routes ← routesJson.mapM fun rj => do
      let pre := utf8 (← rj.getObjValAs? String "prefix")
      let cred ← rj.getObjValAs? String "cred"
      let bucket ← optFieldAs? (α := String) rj "bucket" cred
      let mode ← parseStoreMode (← rj.getObjValAs? String "mode")
      return (⟨pre, cred, bucket, mode⟩ : Store.Route String String)
    let emptyStore : Store.ScopedStore String String Bytes :=
      ⟨routes, fun _ => ⟨fun _ => none, 0, 0⟩⟩
    let probePrefix := utf8 (← j.getObjValAs? String "probePrefix")
    let unconditional ← optFieldAs? (α := Bool) j "unconditional" false
    let denySwap ← optFieldAs? (α := Bool) j "denySwap" false
    let nonce32 := utf8 "0123456789abcdef0123456789abcdef"
    let (probeOk, afterProbe) :=
      if unconditional then
        let broken : Store.Bucket Bytes Bytes → Store.Request Bytes Bytes → Store.Answer Bytes × Store.Bucket Bytes Bytes :=
          fun b req =>
            match req with
            | .create k v =>
              (.created (b.nextTag + 1), { b with entries := fun x => if x = k then some ⟨v, b.nextTag + 1, b.now, b.now⟩ else b.entries x, nextTag := b.nextTag + 1 })
            | _ => b.apply req
        emptyStore.probePrefixWith broken probePrefix nonce32 (utf8 "val-a") (utf8 "val-b")
      else if denySwap then
        let noSwap : Store.Bucket Bytes Bytes → Store.Request Bytes Bytes → Store.Answer Bytes × Store.Bucket Bytes Bytes :=
          fun b req =>
            match req with
            | .swap _ _ _ => (.mismatch, b)
            | _ => b.apply req
        emptyStore.probePrefixWith noSwap probePrefix nonce32 (utf8 "val-a") (utf8 "val-b")
      else
        emptyStore.probePrefix probePrefix nonce32 (utf8 "val-a") (utf8 "val-b")
    let opsJson ← j.getObjValAs? (List Json) "requests"
    let mut st := afterProbe
    let mut results : List Json := []
    for oj in opsJson do
      let reqKind ← oj.getObjValAs? String "kind"
      let key := utf8 (← oj.getObjValAs? String "key")
      let req : Store.Request Bytes Bytes ←
        match reqKind with
        | "create" => pure (.create key (utf8 (← optFieldAs? (α := String) oj "value" "")))
        | "swap" =>
          pure (.swap key (← optFieldAs? (α := Nat) oj "tag" 1)
            (utf8 (← optFieldAs? (α := String) oj "value" "")))
        | "delete" => pure (.delete key)
        | "get" => pure (.get key)
        | other => throw s!"unknown store request kind {other}"
      let matched := Store.matchRoute st.routes key
      let (ans, next) := st.apply req
      st := next
      let ansStr :=
        match ans with
        | none => "denied"
        | some (.found v _) => s!"found:{toText v}"
        | some .absent => "absent"
        | some (.created _) => "created"
        | some .taken => "taken"
        | some (.swapped _) => "swapped"
        | some .mismatch => "mismatch"
        | some .deleted => "deleted"
      results := results ++ [Json.mkObj [
        ("key", Json.str (toText key)),
        ("cred", match matched with | some r => Json.str r.cred | none => Json.null),
        ("bucket", match matched with | some r => Json.str r.bucket | none => Json.null),
        ("answer", Json.str ansStr)
      ]]
    return Json.mkObj [
      ("probeOk", Json.bool probeOk),
      ("results", Json.arr results.toArray)
    ]
  | "overlayGap" =>
    let writer := utf8 (← j.getObjValAs? String "writer")
    let writerPk := symbolicSigScheme.publicKey (utf8 "writer-secret")
    let tok := mkTestToken "issuer-secret" "writer-secret" writer 10000 .public Authz.Pattern.everything
    let count ← j.getObjValAs? Nat "totalSegments"
    let dropSeqs ← optFieldAs? (α := (List Nat)) j "dropSeqs" []
    let equivocateSeq? ← optField? (α := Nat) j "equivocateSeq"
    let breakPrevHashSeq? ← optField? (α := Nat) j "breakPrevHashSeq"
    let staleWmSeq ← j.getObjValAs? Nat "staleWatermarkSeq"
    let reloadWmSeq ← j.getObjValAs? Nat "reloadWatermarkSeq"
    let mut prevHash := Wal.genesisHash
    let mut allPulled : List Wal.PulledSegment := []
    let mut wmMap : List (Nat × Wal.Watermark) := [(0, Wal.Watermark.empty)]
    for i in List.range count do
      let seq := i + 1
      let entry : Wal.WalEntry := {
        ns := ascii "nix"
        key := utf8 s!"k{seq}"
        contentId := mkDigest s!"c{seq}"
        metadata := utf8 s!"meta{seq}"
        attestedAt := 100 + seq
      }
      let effectivePrev :=
        if breakPrevHashSeq? == some seq then mkDigest s!"broken-prev-{seq}" else prevHash
      let unsigned : Wal.SegmentHeader := {
        catalogId := defaultCatalogId
        domain := .public
        writerId := writer
        seq := seq
        prevWalHash := effectivePrev
        baseL1Epoch := 1
        token := tok
        segmentMerkleRoot := Wal.merkleRoot [entry]
        deltaPacks := []
        filterSummary := utf8 "bloom"
        signer := writerPk
        signature := []
      }
      let sig := symbolicSign writerPk (Wal.segmentPreimage unsigned)
      let seg : Wal.Segment := ⟨{ unsigned with signature := sig }, [entry]⟩
      let h := Wal.segmentHash seg
      allPulled := allPulled ++ [⟨seg, seq, 100 + seq⟩]
      if equivocateSeq? == some seq then
        let forkEntry : Wal.WalEntry := { entry with metadata := utf8 s!"fork-{seq}" }
        let forkHdr : Wal.SegmentHeader := { unsigned with segmentMerkleRoot := Wal.merkleRoot [forkEntry] }
        let forkSig := symbolicSign writerPk (Wal.segmentPreimage forkHdr)
        allPulled := allPulled ++ [⟨⟨{ forkHdr with signature := forkSig }, [forkEntry]⟩, seq, 100 + seq⟩]
      wmMap := wmMap ++ [(seq, ⟨seq, h⟩)]
      prevHash := h
    let observed := allPulled.filter fun ps => !dropSeqs.contains ps.segment.header.seq
    let getWm (seq : Nat) : Wal.Watermark :=
      match wmMap.find? (fun p => p.1 == seq) with
      | some (_, wm) => wm
      | none => Wal.Watermark.empty
    let renderRes : Wal.OverlayResult → Json
      | .ok entries tip =>
        Json.mkObj [
          ("status", Json.str "ok"),
          ("entryKeys", Json.arr (entries.map fun ae => Json.str (toText ae.entry.key)).toArray),
          ("attributedSeqs", Json.arr (entries.map fun ae => toJson ae.seq).toArray),
          ("tipSeq", toJson tip.seq)
        ]
      | .gapDetected w expected =>
        Json.mkObj [
          ("status", Json.str "gapDetected"),
          ("writer", Json.str (toText w)),
          ("expectedSeq", toJson expected)
        ]
      | .corruptChain w seq reason =>
        Json.mkObj [
          ("status", Json.str "corruptChain"),
          ("writer", Json.str (toText w)),
          ("seq", toJson seq),
          ("reason", Json.str (match reason with
            | .equivocation => "equivocation"
            | .brokenPrevHash => "brokenPrevHash"
            | .corruptSegment => "corruptSegment"))
        ]
    let staleRes := Wal.scanWriterChain writer (getWm staleWmSeq) observed
    let reloadRes := Wal.scanWriterChain writer (getWm reloadWmSeq) observed
    return Json.mkObj [
      ("staleScan", renderRes staleRes),
      ("reloadScan", renderRes reloadRes)
    ]
  | "pullValidation" =>
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let casesJson ← j.getObjValAs? (List Json) "cases"
    let mut results : List Json := []
    for cj in casesJson do
      let label ← cj.getObjValAs? String "label"
      let writer := utf8 (← cj.getObjValAs? String "writer")
      let tokenExpiry ← cj.getObjValAs? Nat "tokenExpiry"
      let serverCreatedAt ← cj.getObjValAs? Nat "serverCreatedAt"
      let attestedAt ← cj.getObjValAs? Nat "attestedAt"
      let corruptSig ← optFieldAs? (α := Bool) cj "corruptSig" false
      let narrowWrongRef ← optFieldAs? (α := Bool) cj "narrowWrongRef" false
      let keySeqMismatch ← optFieldAs? (α := Bool) cj "keySeqMismatch" false
      let foreignStore ← optFieldAs? (α := Bool) cj "foreignStore" false
      let duplicateDeltaPacks ← optFieldAs? (α := Bool) cj "duplicateDeltaPacks" false
      let writerPk := symbolicSigScheme.publicKey (utf8 s!"secret-{toText writer}")
      let pat : Authz.Pattern :=
        if narrowWrongRef then ⟨[.literal (ascii "wal"), .literal (ascii "other-writer")], false⟩
        else ⟨[.literal (ascii "wal"), .literal writer], false⟩
      let tok := mkTestToken "issuer-secret" s!"secret-{toText writer}" writer tokenExpiry .public pat
      let entry : Wal.WalEntry := {
        ns := ascii "nix", key := utf8 "k1",
        contentId := mkDigest "c1",
        metadata := utf8 "ok", attestedAt := attestedAt
      }
      let segStoreId := if foreignStore then foreignCatalogId else defaultCatalogId
      let deltas : List (Digest × Bytes) :=
        if duplicateDeltaPacks then
          [(mkDigest "dup-pack", defaultNonce16), (mkDigest "dup-pack", utf8 "fedcba9876543210")]
        else []
      let hdr : Wal.SegmentHeader := {
        catalogId := segStoreId, domain := .public, writerId := writer, seq := 1, prevWalHash := Wal.genesisHash,
        baseL1Epoch := 1, token := tok, segmentMerkleRoot := Wal.merkleRoot [entry],
        deltaPacks := deltas, filterSummary := utf8 "f", signer := writerPk, signature := []
      }
      let sig := if corruptSig then List.replicate 64 0xFF else symbolicSign writerPk (Wal.segmentPreimage hdr)
      let keySeq := if keySeqMismatch then 2 else 1
      let ps : Wal.PulledSegment := ⟨⟨{ hdr with signature := sig }, [entry]⟩, keySeq, serverCreatedAt⟩
      let accepted := Wal.validateSegment symbolicSigScheme symbolicAuthScheme [issuerPk]
        Wal.Budget.standard defaultCatalogId .public ps
      results := results ++ [Json.mkObj [
        ("label", Json.str label),
        ("accepted", Json.bool accepted),
        ("effectiveAttestedAt", toJson (Wal.effectiveAttestedAt entry serverCreatedAt))
      ]]
    return Json.mkObj [("results", Json.arr results.toArray)]
  | "layoutRoundtrip" =>
    let domain ← parseDomainStr (← j.getObjValAs? String "domain")
    let writer := utf8 (← j.getObjValAs? String "writer")
    let seq ← j.getObjValAs? Nat "seq"
    let tok := mkTestToken "issuer-secret" "writer-secret" writer 10000 domain Authz.Pattern.everything
      [(ascii "builder", ascii "hydra")]
    let entry : Wal.WalEntry := {
      ns := ascii "nix", key := utf8 "pkg-1",
      contentId := mkDigest "nar-1", metadata := utf8 "m1", attestedAt := 500
    }
    let seg := mkSignedWalSegment domain writer seq Wal.genesisHash tok "writer-secret" [entry]
    let enc := Wal.encodeSegment seg
    let dec := Wal.decodeSegment enc
    let decTrailing := Wal.decodeSegment (enc ++ [0x00])
    let decBadSig := Wal.decodeSegment (Wal.encodeSegment { seg with header := { seg.header with signature := [0x01] } })
    return Json.mkObj [
      ("roundtripOk", Json.bool (dec == some seg)),
      ("trailingByteRejected", Json.bool decTrailing.isNone),
      ("shortSigRejected", Json.bool decBadSig.isNone)
    ]
  | "corruptSlotAndWatermarkEquivocation" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let writer := utf8 (← j.getObjValAs? String "writer")
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let wTok := mkTestToken "issuer-secret" "w-secret" writer (now + 5000) domain
      ⟨[.literal (ascii "wal"), .literal writer], false⟩
    let entry1 : Wal.WalEntry := {
      ns := ascii "nix", key := utf8 "k1", contentId := mkDigest "c1",
      metadata := utf8 "m1", attestedAt := now
    }
    let entry1Alt : Wal.WalEntry := {
      ns := ascii "nix", key := utf8 "k1-fork", contentId := mkDigest "c1-fork",
      metadata := utf8 "m1-fork", attestedAt := now
    }
    let entry2 : Wal.WalEntry := {
      ns := ascii "nix", key := utf8 "k2", contentId := mkDigest "c2",
      metadata := utf8 "m2", attestedAt := now + 1
    }
    let seg1 := mkSignedWalSegment domain writer 1 Wal.genesisHash wTok "w-secret" [entry1]
    let seg1Alt := mkSignedWalSegment domain writer 1 Wal.genesisHash wTok "w-secret" [entry1Alt]
    let seg2 := mkSignedWalSegment domain writer 2 (Wal.segmentHash seg1) wTok "w-secret" [entry2]
    let corruptThenValid : List Wal.ListedWalObject := [⟨1, none⟩, ⟨2, some ⟨seg2, 2, now + 1⟩⟩]
    let slotsCorrupt := Wal.pullWriterSlots symbolicSigScheme symbolicAuthScheme [issuerPk]
      Wal.Budget.standard defaultCatalogId domain writer corruptThenValid
    let corruptScan := Wal.scanWriterSlots writer Wal.Watermark.empty slotsCorrupt
    let wm1 : Wal.Watermark := ⟨1, Wal.segmentHash seg1⟩
    let wmEquivObjs : List Wal.ListedWalObject := [⟨1, some ⟨seg1Alt, 1, now⟩⟩]
    let slotsEquiv := Wal.pullWriterSlots symbolicSigScheme symbolicAuthScheme [issuerPk]
      Wal.Budget.standard defaultCatalogId domain writer wmEquivObjs
    let wmEquivScan := Wal.scanWriterSlots writer wm1 slotsEquiv
    let slotsWmCorrupt := Wal.pullWriterSlots symbolicSigScheme symbolicAuthScheme [issuerPk]
      Wal.Budget.standard defaultCatalogId domain writer [⟨1, none⟩]
    let wmCorruptScan := Wal.scanWriterSlots writer wm1 slotsWmCorrupt
    let tinyBudget : Wal.Budget := { Wal.Budget.standard with maxSegmentBytes := 8 }
    let oversizedRejected := (Wal.decodeSegment (Wal.encodeSegment seg1) tinyBudget).isNone
    let renderRes : Wal.OverlayResult → Json
      | .ok _ tip => Json.mkObj [("status", Json.str "ok"), ("tipSeq", toJson tip.seq)]
      | .gapDetected w exp => Json.mkObj [("status", Json.str "gapDetected"), ("writer", Json.str (toText w)), ("expectedSeq", toJson exp)]
      | .corruptChain w seq reason =>
        Json.mkObj [
          ("status", Json.str "corruptChain"),
          ("writer", Json.str (toText w)),
          ("seq", toJson seq),
          ("reason", Json.str (match reason with
            | .equivocation => "equivocation"
            | .brokenPrevHash => "brokenPrevHash"
            | .corruptSegment => "corruptSegment"))
        ]
    return Json.mkObj [
      ("corruptSlotScan", renderRes corruptScan),
      ("watermarkEquivocationScan", renderRes wmEquivScan),
      ("watermarkCorruptSlotScan", renderRes wmCorruptScan),
      ("oversizedSegmentRejected", Json.bool oversizedRejected)
    ]
  | other => throw s!"unknown wal op {other}"

/-! ## Decidable Multi-Domain Unified `Collect.Catalog` Trace Evaluator -/

private def resolvableInBool (packDomain : String → Domain) (sourceDomain : Domain)
    (packs : List (Store.Pack String String)) (o : String) : Bool :=
  packs.any fun p =>
    Domains.mayReference sourceDomain (packDomain p.id) && p.tombstone.isNone && p.members.contains o

private def manifestLiveBool (tm : Collect.Catalog.CatalogTiming)
    (s : Collect.Catalog.CatalogState String String)
    (m : Collect.Catalog.StoredManifest String String) : Bool :=
  let accAll := Collect.Catalog.acceptedManifests s
  let accDom := Collect.Catalog.acceptedManifestsIn s m.manifest.domain
  accAll.contains m &&
    ((accDom.all fun m' =>
        if m.manifest.seq < m'.manifest.seq then decide (s.storeNow < m'.createdAt + tm.grace)
        else true) ||
     (s.wals.any fun w => w.domain == m.manifest.domain && w.baseL1Epoch == m.manifest.seq))

private def computeCompleteMark (tm : Collect.Catalog.CatalogTiming)
    (s : Collect.Catalog.CatalogState String String) : Collect.Catalog.CatalogMark String String :=
  let listedMans := (Collect.Catalog.acceptedManifests s).filter fun m =>
    decide (m.createdAt + tm.listLag < s.storeNow) && manifestLiveBool tm s m
  let listedWals := s.wals.filter fun w => decide (w.createdAt + tm.listLag < s.storeNow)
  let liveObjs := listedMans.flatMap (·.objects) ++ listedWals.flatMap (·.contentIds)
  let liveDelta := listedWals.flatMap (·.deltaPacks)
  let liveEpochs :=
    listedMans.map (fun m => (m.manifest.domain, m.manifest.compactorEpoch, m.manifest.seq))
  let liveWalBaseSeqs :=
    listedWals.map (fun w => (w.domain, w.baseL1Epoch))
  let listedAllMans := s.manifests.filter fun m => decide (m.createdAt + tm.listLag < s.storeNow)
  let liveMeta := listedAllMans.flatMap (·.metaArtifacts)
  ⟨s.storeNow, liveObjs, liveDelta, liveEpochs, liveWalBaseSeqs, liveMeta⟩

private def stringsNoDup : List String → Bool
  | [] => true
  | x :: xs => !xs.contains x && stringsNoDup xs

private def catalogAllowedBool (tm : Collect.Catalog.CatalogTiming)
    (packDomain : String → Domain)
    (variantObjects : Provenance.Variant → List String)
    (s : Collect.Catalog.CatalogState String String)
    (e : Collect.Catalog.CatalogEvent String String) : Bool :=
  match e with
  | .writerStart domain _ _ baseL1Epoch =>
    let acc := Collect.Catalog.acceptedManifestsIn s domain
    ((baseL1Epoch == 0 && s.manifests.all fun m => m.manifest.domain != domain) ||
      acc.any fun m => m.manifest.seq == baseL1Epoch) &&
      acc.all fun m' =>
        if baseL1Epoch < m'.manifest.seq then decide (s.storeNow ≤ m'.createdAt + tm.listLag)
        else true
  | .writerDedup domain _ obj => resolvableInBool packDomain domain s.packs obj
  | .writerAppendWal domain writerId seg newDeltaPacks contentIds variants =>
    let tokId := seg.header.token.id symbolicHash symbolicAuthScheme
    (match s.writers.find? fun w => w.domain == domain && w.writerId == writerId with
     | none => false
     | some w =>
       decide (s.storeNow ≤ w.startedAt + tm.writerTtl) &&
         (seg.header.baseL1Epoch == w.baseL1Epoch) &&
         contentIds.all fun o =>
           w.deduped.contains o ||
             resolvableInBool packDomain domain (s.packs ++ newDeltaPacks.map Prod.fst) o) &&
      (s.wals.all fun wOld =>
        !(wOld.domain == domain && wOld.writer == writerId && wOld.segment.header.seq == seg.header.seq)) &&
      (variants.all fun v => (variantObjects v).all fun o => contentIds.contains o) &&
      (Format.Token.Message.root seg.header.token.root).wellFormed &&
      decide (s.storeNow < seg.header.token.root.expiry) &&
      (variants.all fun v => v.writerTokenId == tokId) &&
      stringsNoDup (newDeltaPacks.map fun pn => pn.1.id) &&
      newDeltaPacks.all fun pn =>
        pn.1.tombstone.isNone && (pn.1.born == s.storeNow) &&
          (packDomain pn.1.id == domain) && (pn.2.length == Format.Keys.nonceBytes) &&
          s.packs.all fun old => old.id != pn.1.id
  | .writerFinish _ _ => true
  | .readerLoad domain manifestSeq =>
    let acc := Collect.Catalog.acceptedManifestsIn s domain
    (acc.any fun m => m.manifest.seq == manifestSeq) &&
      acc.all fun m' =>
        if manifestSeq < m'.manifest.seq then decide (s.storeNow ≤ m'.createdAt + tm.listLag)
        else true
  | .compact newPacks newM =>
    let d := newM.manifest.domain
    let acc := Collect.Catalog.acceptedManifestsIn s d
    let effRec := Collect.Catalog.effectiveRecalls s d
    let surv := (Multimap.Retention.planCompactionRetention
      (Multimap.Retention.ttlOnlyPolicy tm.variantTtl) effRec [] s.storeNow
      (Collect.Catalog.domainVariants s d)).survivingVariants
    let isEvictable (v : Provenance.Variant) : Bool :=
      Provenance.isRecalled effRec v || !surv.contains v
    decide (s.latestSeq d < newM.manifest.seq) &&
      (s.manifests.all fun m =>
        m.manifest.domain != d || m.manifest.compactorEpoch != newM.manifest.compactorEpoch ||
          m.manifest.seq != newM.manifest.seq) &&
      decide (s.compactorEpoch d ≤ newM.manifest.compactorEpoch) &&
      (newM.createdAt == s.storeNow) &&
      (newM.manifest.recallRoot == effRec.root) &&
      (newM.variants.all fun v => (variantObjects v).all fun o => newM.objects.contains o) &&
      (match acc.find? fun m => m.manifest.seq == s.latestSeq d with
       | none =>
         (s.latestSeq d == 0) && newM.manifest.wellFormed &&
           (newM.variants.all fun v =>
             s.wals.any fun w =>
               w.domain == d && w.variants.contains v && !Provenance.isRecalled effRec v)
       | some prev =>
         Multimap.acceptManifest (some prev.manifest) newM.manifest &&
           (prev.variants.all fun v => newM.variants.contains v || isEvictable v) &&
           (newM.variants.all fun v =>
             !Provenance.isRecalled effRec v &&
               (prev.variants.contains v ||
                 s.wals.any fun w =>
                   w.domain == d && w.variants.contains v))) &&
      (s.wals.all fun w =>
        if w.domain == d && decide (w.segment.header.seq ≤ (newM.manifest.watermarkOf w.writer).seq) then
          w.variants.all fun v => newM.variants.contains v || isEvictable v
        else true) &&
      (newPacks.all fun p =>
        p.tombstone.isNone && (p.born == s.storeNow) &&
          Domains.mayReference d (packDomain p.id) &&
          s.packs.all fun old => old.id != p.id) &&
      (newM.objects.all fun o => resolvableInBool packDomain d (s.packs ++ newPacks) o) &&
      (newM.metaArtifacts.all fun k =>
        s.metaObjects.all fun mo => if mo.id == k then mo.tombstone.isNone else true)
  | .zombieCompact newPacks zombieM =>
    let d := zombieM.manifest.domain
    decide (0 < s.latestSeq d) &&
      decide (0 < zombieM.manifest.compactorEpoch) &&
      decide (zombieM.manifest.compactorEpoch < s.compactorEpoch d) &&
      decide (0 < zombieM.manifest.seq) &&
      (zombieM.createdAt == s.storeNow) &&
      (s.manifests.all fun m =>
        m.manifest.domain != d || m.manifest.compactorEpoch != zombieM.manifest.compactorEpoch ||
          m.manifest.seq != zombieM.manifest.seq) &&
      (newPacks.all fun p =>
        p.tombstone.isNone && (p.born == s.storeNow) && s.packs.all fun old => old.id != p.id) &&
      (zombieM.metaArtifacts.all fun k =>
        s.metaObjects.all fun mo => if mo.id == k then mo.tombstone.isNone else true)
  | .mark epoch mk =>
    (epoch == s.lease) && (mk.taken == s.storeNow)
  | .markStart epoch =>
    epoch == s.lease
  | .markEnd epoch mk =>
    (epoch == s.lease) &&
      match s.markStarted with
      | none => false
      | some startedAt =>
        decide (s.storeNow < startedAt + tm.markBudget) && (mk.taken == startedAt)
  | .tombstonePack epoch pid =>
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        (s.packs.any fun p => p.id == pid) &&
          s.packs.all fun p =>
            if p.id == pid then
              p.tombstone.isNone &&
                decide (p.born + tm.grace ≤ mk.taken) &&
                !(mk.liveDeltaPacks.any fun dn => dn.1 == pid) &&
                p.members.all fun o =>
                  if mk.live.contains o then
                    s.packs.any fun q =>
                      q.id != pid && Domains.mayReference (packDomain p.id) (packDomain q.id) &&
                        q.tombstone.isNone && q.members.contains o
                  else true
            else true
  | .restorePack epoch _ => epoch == s.lease
  | .deleteWal epoch domain writer seq =>
    let acc := Collect.Catalog.acceptedManifestsIn s domain
    (epoch == s.lease) &&
      acc.any fun m =>
        decide (m.createdAt + tm.listLag < s.storeNow) &&
          decide (m.createdAt + tm.grace ≤ s.storeNow) &&
          decide (seq ≤ (m.manifest.watermarkOf writer).seq)
  | .quarantineWal epoch domain writer seq =>
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        s.wals.any fun w =>
          let accDom := Collect.Catalog.acceptedManifestsIn s w.domain
          w.domain == domain && w.writer == writer && w.segment.header.seq == seq &&
            w.quarantinedAt.isNone &&
            decide (w.createdAt + tm.writerTtl + 2 * tm.listLag < mk.taken) &&
            accDom.any fun m =>
              (accDom.all fun m' => decide (m'.manifest.seq ≤ m.manifest.seq)) &&
              decide (w.createdAt + tm.listLag < m.createdAt) &&
              let wm := m.manifest.watermarkOf w.writer
              decide (wm.seq < w.segment.header.seq) &&
                ((decide (wm.seq + 1 < w.segment.header.seq) &&
                  !(s.wals.any fun p => p.domain == w.domain && p.writer == w.writer &&
                    p.segment.header.seq == wm.seq + 1)) ||
                 (w.segment.header.seq == wm.seq + 1 &&
                  w.segment.header.prevWalHash != wm.walHash) ||
                 (w.segment.header.seq == wm.seq + 1 &&
                  w.corrupt))
  | .deleteQuarantinedWal epoch domain writer seq =>
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        s.wals.any fun w =>
          w.domain == domain && w.writer == writer && w.segment.header.seq == seq &&
            match w.quarantinedAt with
            | none => false
            | some qAt => decide (qAt + tm.grace ≤ mk.taken)
  | .deletePack epoch pid =>
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        !(mk.liveDeltaPacks.any fun dn => dn.1 == pid) &&
          s.packs.all fun p =>
            if p.id == pid then
              (match p.tombstone with
               | none => false
               | some t => decide (t + tm.grace ≤ mk.taken)) &&
                p.members.all fun o =>
                  if mk.live.contains o then resolvableInBool packDomain (packDomain p.id) s.packs o else true
            else true
  | .deleteManifest epoch domain compactorEpoch seq =>
    let acc := Collect.Catalog.acceptedManifestsIn s domain
    let maxEp := Collect.Catalog.maxEpochIn s domain
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        !mk.liveEpochs.contains (domain, compactorEpoch, seq) &&
          !mk.liveWalBaseSeqs.contains (domain, seq) &&
          (((compactorEpoch == maxEp) &&
            (acc.all fun z => !decide (z.manifest.seq < seq)) &&
            acc.any fun m' =>
              decide (m'.createdAt + tm.listLag < mk.taken) &&
                decide (seq < m'.manifest.seq) &&
                decide (m'.createdAt + tm.grace ≤ mk.taken)) ||
           (decide (compactorEpoch < maxEp) &&
            (s.manifests.all fun m =>
              if m.manifest.domain == domain && m.manifest.compactorEpoch == compactorEpoch &&
                 m.manifest.seq == seq then
                decide (m.createdAt + tm.grace ≤ mk.taken)
              else true) &&
            (acc.any fun m' =>
              decide (m'.createdAt + tm.listLag < mk.taken) &&
                decide (m'.createdAt + tm.grace ≤ mk.taken))))
  | .tombstoneMeta epoch key =>
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        !mk.liveMeta.contains key &&
          (s.metaObjects.any fun mo => mo.id == key) &&
          s.metaObjects.all fun mo =>
            if mo.id == key then mo.tombstone.isNone && decide (mo.born + tm.grace ≤ mk.taken)
            else true
  | .restoreMeta epoch key =>
    (epoch == s.lease) &&
      s.metaObjects.any fun mo => mo.id == key && mo.tombstone.isSome
  | .deleteMeta epoch key =>
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        !mk.liveMeta.contains key &&
          (s.metaObjects.any fun mo => mo.id == key) &&
          s.metaObjects.all fun mo =>
            if mo.id == key then
              match mo.tombstone with
              | some ts => decide (ts + tm.grace ≤ mk.taken)
              | none => false
            else true
  | .addRecall _ entry root? =>
    entry.wellFormed && (entry.recalledAt == s.storeNow) &&
      match entry.target with
      | .tokenId _ _ =>
        match root? with
        | none => false
        | some root => Provenance.tokenRecallCoversRootBool symbolicHash symbolicAuthScheme root entry
      | _ => true
  | .pruneRecall epoch _ => epoch == s.lease
  | .createProbe _ => true
  | .deleteProbe epoch key =>
    (epoch == s.lease) &&
      s.probes.all fun pr => if pr.1 == key then decide (pr.2 + tm.grace ≤ s.storeNow) else true
  | .takeover => true
  | .tick _ => true

/-! ## `multimap` command -/

private def parseRecord (j : Json) : Except String Multimap.Record := do
  let ns := utf8 (← j.getObjValAs? String "ns")
  let key := utf8 (← j.getObjValAs? String "key")
  let vid := mkDigest (← j.getObjValAs? String "variant")
  let cid := mkDigest (← j.getObjValAs? String "content")
  let uph := mkDigest (← optFieldAs? (α := String) j "unsignedPayload" (← j.getObjValAs? String "content"))
  let tid ←
    match ← optField? (α := String) j "tokenRootSubject" with
    | some sub => do
      let exp ← optFieldAs? (α := Nat) j "tokenRootExpiry" 0
      let realRoot : Authz.RootBlock := ⟨utf8 sub, [], exp, List.replicate 32 0x11, []⟩
      pure (symbolicHash .token (symbolicAuthScheme.encode (.root realRoot)))
    | none => pure (mkDigest (← optFieldAs? (α := String) j "tokenId" "tok-default"))
  let meta_ := utf8 (← optFieldAs? (α := String) j "metadata" "")
  let attested ← j.getObjValAs? Nat "attestedAt"
  let labsJson ← optFieldAs? (α := (List Json)) j "labels" []
  let labs ← labsJson.mapM fun lj => do
    return (utf8 (← lj.getObjValAs? String "key"), utf8 (← lj.getObjValAs? String "value"))
  let kind : EntryKind ←
    match ← optFieldAs? (α := String) j "kind" "live" with
    | "live" => pure .live
    | "tombstone" => pure .tombstone
    | other => throw s!"unknown entry kind {other}"
  return ⟨⟨ns, key, vid⟩, ⟨cid, uph, tid, meta_, labs, attested, kind⟩⟩

private def runMultimap (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "op"
  match kind with
  | "merge" =>
    let aRecs ← (← j.getObjValAs? (List Json) "a").mapM parseRecord
    let bRecs ← (← j.getObjValAs? (List Json) "b").mapM parseRecord
    let indexed := (← optFieldAs? (α := (List String)) j "indexedLabelKeys" []).map utf8
    let a := Multimap.normalize aRecs
    let b := Multimap.normalize bRecs
    let ab := Multimap.merge a b
    let ba := Multimap.merge b a
    let idem := Multimap.merge ab ab
    let qNs := utf8 (← j.getObjValAs? String "queryNs")
    let qKey := utf8 (← j.getObjValAs? String "queryKey")
    let found := Multimap.lookup ab qNs qKey
    let secIdx := Multimap.buildSecondaryIndex indexed ab
    return Json.mkObj [
      ("mergedCount", toJson ab.length),
      ("orderedKeys", Json.arr (ab.map fun r => Json.str s!"{toText r.rkey.ns}/{toText r.rkey.key}").toArray),
      ("commEq", Json.bool (ab == ba)),
      ("idemEq", Json.bool (ab == idem)),
      ("queryCount", toJson found.length),
      ("secondaryIndexCount", toJson secIdx.length),
      ("secondaryIndexKeys", Json.arr (secIdx.map fun e => Json.str (toText e.labelKey)).toArray)
    ]
  | "hotcache" =>
    let recs ← (← j.getObjValAs? (List Json) "records").mapM parseRecord
    let shardSize ← optFieldAs? (α := Nat) j "shardSize" 2
    let bloomBits ← optFieldAs? (α := Nat) j "bloomBits" 16
    let staleRoot ← optFieldAs? (α := Bool) j "staleRoot" false
    let forgedBloom ← optFieldAs? (α := Bool) j "forgedBloom" false
    let forgedShards ← optFieldAs? (α := String) j "forgedShards" ""
    let tree := Multimap.normalize recs
    let treeRoot := Multimap.multimapRoot tree
    let (hc0, shards) := Multimap.buildHotcacheWithShards treeRoot tree bloomBits shardSize
    let hc :=
      if staleRoot then { hc0 with root := mkDigest "stale-root" }
      else if forgedBloom then { hc0 with bloom := List.replicate bloomBits false }
      else if forgedShards == "omit" then { hc0 with shards := hc0.shards.drop 1 }
      else if forgedShards == "bounds" then
        { hc0 with shards := hc0.shards.map fun z =>
            { z with minKey := utf8 "zzz", maxKey := utf8 "zzz" } }
      else hc0
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := treeRoot,
      packDirRoot := mkDigest "pd-1", watermarks := [],
      recallRoot := mkDigest "rec-1",
      -- When testing forgedShards, match hotcacheHash to the forged Hotcache so
      -- ONLY shardTreeRoot hc.shards == manifest.treeRoot rejects it!
      hotcacheHash := if forgedShards != "" then Multimap.hotcacheDigest hc else Multimap.hotcacheDigest hc0,
      compactorEpoch := 1, createdAt := 100
    }
    let fetchShard := Multimap.shardStoreOf shards
    let queries ← j.getObjValAs? (List Json) "queries"
    let mut rows : List Json := []
    for qj in queries do
      let ns := utf8 (← qj.getObjValAs? String "ns")
      let key := utf8 (← qj.getObjValAs? String "key")
      let full := Multimap.fullTreeLookup tree ns key
      let fast := Multimap.hotcacheLookup manifest hc fetchShard ns key
      let bloomHit := Multimap.bloomTest hc.bloomBits hc.bloom ns key
      rows := rows ++ [Json.mkObj [
        ("ns", Json.str (toText ns)),
        ("key", Json.str (toText key)),
        ("fullCount", toJson full.length),
        ("hotcacheCount", match fast with | some rs => toJson rs.length | none => Json.null),
        ("bloomHit", Json.bool bloomHit),
        ("exactEquiv", Json.bool (fast == some full))
      ]]
    return Json.mkObj [
      ("shardCount", toJson hc.shards.length),
      ("queries", Json.arr rows.toArray)
    ]
  | "compaction" =>
    let catalogId := List.replicate 16 0x42
    let foreignStore ← optFieldAs? (α := Bool) j "foreignStore" false
    let callerStoreId := if foreignStore then List.replicate 16 0x99 else catalogId
    let holder := utf8 (← j.getObjValAs? String "holder")
    let expiresAt ← j.getObjValAs? Nat "expiresAt"
    let margin ← optFieldAs? (α := Nat) j "margin" 30
    let epoch ← j.getObjValAs? Nat "epoch"
    if epoch == 0 then
      throw "compaction epoch must be > 0"
    let storeNow ← j.getObjValAs? Nat "storeNow"
    let newHolder := utf8 (← j.getObjValAs? String "newHolder")
    let newTerm ← j.getObjValAs? Nat "newTerm"
    let lowerSeqZombie ← optFieldAs? (α := Bool) j "lowerSeqZombie" false
    let lease : Multimap.CompactLease := ⟨catalogId, holder, epoch, expiresAt, margin⟩
    let nextLease := Multimap.takeoverLease callerStoreId (some lease) newHolder storeNow newTerm margin 0
    let mkM (seq ep : Nat) (wms : List (Bytes × Wal.Watermark) := [])
        (prevSeq : Nat := 0) (prevHash : Digest := Wal.genesisHash) : Multimap.Manifest := {
      catalogId := catalogId, domain := .public, seq := seq,
      prevSeq := prevSeq, prevManifestHash := prevHash,
      treeRoot := mkDigest s!"r-{seq}-{ep}",
      packDirRoot := mkDigest s!"pd-{seq}", watermarks := wms,
      recallRoot := mkDigest "rec", compactorEpoch := ep, createdAt := 100 + seq
    }
    let currentM := mkM 2 epoch [] 1 (mkDigest "prev-1")
    let zombieM :=
      if lowerSeqZombie then
        mkM 3 (epoch - 1) [(utf8 "w1", ⟨50, mkDigest "z-50"⟩)] 2 (Multimap.manifestHash currentM)
      else
        mkM 4 (epoch - 1) [(utf8 "w1", ⟨50, mkDigest "z-50"⟩)] 2 (Multimap.manifestHash currentM)
    let validNextM :=
      if lowerSeqZombie then
        mkM 4 epoch [(utf8 "w1", ⟨20, mkDigest "live-20"⟩)] 2 (Multimap.manifestHash currentM)
      else
        mkM 3 (epoch + 1) [] 2 (Multimap.manifestHash currentM)
    let resolved := Multimap.resolveLatestManifest catalogId .public (fun _ => true) (some currentM)
      [currentM, zombieM, validNextM]
    let resolvedZombieOnly := Multimap.resolveLatestManifest catalogId .public (fun _ => true) (some currentM)
      [zombieM]
    return Json.mkObj [
      ("leaseExpired", Json.bool (lease.expired storeNow)),
      ("takeoverSucceeded", Json.bool nextLease.isSome),
      ("newEpoch", match nextLease with | some l => toJson l.epoch | none => Json.null),
      ("zombieRejected", Json.bool (!Multimap.acceptManifest (some currentM) zombieM)),
      ("validAccepted", Json.bool (Multimap.acceptManifest (some currentM) validNextM)),
      ("resolvedSeqBeatsStaleHint", match resolved with | some m => toJson m.seq | none => Json.null),
      ("resolvedSkipsZombieSeq", match resolvedZombieOnly with | some m => toJson m.seq | none => Json.null)
    ]
  | "compactionEdge" =>
    let catalogId := defaultCatalogId
    let observedMaxEpoch ← j.getObjValAs? Nat "observedMaxEpoch"
    let newHolder := utf8 (← j.getObjValAs? String "newHolder")
    let storeNow ← j.getObjValAs? Nat "storeNow"
    let newTerm ← j.getObjValAs? Nat "newTerm"
    let margin ← optFieldAs? (α := Nat) j "margin" 30
    let crossEpochEquiv ← optFieldAs? (α := Bool) j "crossEpochEquivocation" false
    let foreignManifestStore ← optFieldAs? (α := Bool) j "foreignManifestStore" false
    let restoredLease :=
      Multimap.takeoverLease catalogId none newHolder storeNow newTerm margin observedMaxEpoch
    let mStoreId := if foreignManifestStore then foreignCatalogId else catalogId
    let m1 : Multimap.Manifest := {
      catalogId := mStoreId, domain := .public, seq := 5,
      prevSeq := 4, prevManifestHash := mkDigest "prev-4",
      treeRoot := mkDigest "equiv-A",
      packDirRoot := mkDigest "pd-5", watermarks := [],
      recallRoot := mkDigest "rec", compactorEpoch := observedMaxEpoch, createdAt := 500
    }
    let m2 : Multimap.Manifest :=
      if crossEpochEquiv then
        { m1 with treeRoot := mkDigest "equiv-B", compactorEpoch := observedMaxEpoch - 1 }
      else
        { m1 with treeRoot := mkDigest "equiv-B" }
    let resolvedEquiv := Multimap.resolveLatestManifest catalogId .public (fun _ => true) none [m1, m2]
    let resolvedDup := Multimap.resolveLatestManifest catalogId .public (fun _ => true) none [m1, m1]
    return Json.mkObj [
      ("restoredTakeoverEpoch", match restoredLease with | some l => toJson l.epoch | none => Json.null),
      ("equivocationRejected", Json.bool resolvedEquiv.isNone),
      ("duplicateIdenticalAccepted", Json.bool (resolvedDup == some m1))
    ]
  | "resolveObject" =>
    let readerDomain ← parseDomainStr (← j.getObjValAs? String "readerDomain")
    let hintDomain ← parseDomainStr (← j.getObjValAs? String "hintDomain")
    let fallbackDomain ← parseDomainStr (← optFieldAs? (α := String) j "fallbackDomain" "public")
    let payload := utf8 (← j.getObjValAs? String "payload")
    let cid : Digest := symbolicHash .chunk payload
    let hintNonce := utf8 (← optFieldAs? (α := String) j "hintNonce" "0123456789abcdef")
    let hintLoc : Multimap.PackLocation :=
      match ← optField? (α := String) j "hintWriter" with
      | some w => .walDelta hintDomain (utf8 w) (mkDigest "pack-hint") hintNonce
      | none => .main hintDomain (mkDigest "pack-hint") hintNonce
    let fbNonce := utf8 (← optFieldAs? (α := String) j "fallbackNonce" "0123456789abcdef")
    let fbLoc : Multimap.PackLocation :=
      match ← optField? (α := String) j "fallbackWriter" with
      | some w => .walDelta fallbackDomain (utf8 w) (mkDigest "pack-fb") fbNonce
      | none => .main fallbackDomain (mkDigest "pack-fb") fbNonce
    let hint : Multimap.PackHint := ⟨hintLoc, 0, payload.length⟩
    let pde : Multimap.PackDirEntry := ⟨fbLoc, 0, payload.length⟩
    let fetch : Bytes → Nat → Nat → Option Bytes := fun k _ _ =>
      if k == hintLoc.packKey || k == fbLoc.packKey then some payload else none
    let resolved := Multimap.resolveObject symbolicHash .chunk readerDomain
      (fun _ => some hint) (fun _ => some pde) fetch ⟨cid⟩
    return Json.mkObj [
      ("resolved", Json.bool resolved.isSome)
    ]
  | "catalogKeys" =>
    let domain ← parseDomainStr (← j.getObjValAs? String "domain")
    let epoch ← optFieldAs? (α := Nat) j "epoch" 1
    let seq ← j.getObjValAs? Nat "seq"
    let d1 := mkDigest "hotcache-1"
    let d2 := mkDigest "shard-1"
    let d3 := mkDigest "packdir-1"
    let d4 := mkDigest "target-1"
    let d5 := mkDigest "endorse-1"
    let allKeys : List (String × Format.Keys.CatalogKey) := [
      ("manifest", .manifest domain epoch seq),
      ("manifestLatest", .manifestLatest domain),
      ("hotcache", .hotcache domain d1),
      ("hotcacheShard", .hotcacheShard domain d2),
      ("packDir", .packDir domain d3),
      ("snapshot", .snapshot domain epoch seq),
      ("timestamp", .timestamp domain),
      ("endorsement", .endorsement domain d4 d5),
      ("compactLease", .compactLease domain)
    ]
    let rows := allKeys.map fun (label, ck) =>
      let rendered := ck.render
      let cls := match ck.keyClass with | .immutable => "immutable" | .swap => "swap" | .tombstone => "tombstone"
      Json.mkObj [
        ("kind", Json.str label),
        ("rendered", Json.str (toText rendered)),
        ("valid", Json.bool ck.valid),
        ("keyClass", Json.str cls),
        ("roundtripOk", Json.bool (Format.Keys.CatalogKey.parse rendered == some ck)),
        ("disjointFromFormatKey", Json.bool (Format.Keys.parse rendered).isNone),
        ("disjointFromWalKey", Json.bool (Wal.parse rendered).isNone)
      ]
    let badInputs : List String  ← optFieldAs? (α := (List String)) j "malformedKeys" []
    let malformedResults := badInputs.map fun raw =>
      Json.mkObj [
        ("key", Json.str raw),
        ("rejected", Json.bool (Format.Keys.CatalogKey.parse (utf8 raw)).isNone)
      ]
    let leaseKey := Format.Keys.compactLeaseKey domain
    let keepKey := (Format.Keys.CatalogKey.manifest domain epoch seq).render
    let b0 : Store.Bucket Bytes Bytes := ⟨fun _ => none, 0, 0⟩
    let b1 := (b0.apply (.create leaseKey (utf8 "lease-bytes"))).2
    let b2 := (b1.apply (.create keepKey (utf8 "manifest-bytes"))).2
    let b3 := Multimap.restoreCatalog b2
    return Json.mkObj [
      ("keys", Json.arr rows.toArray),
      ("malformedChecks", Json.arr malformedResults.toArray),
      ("compactLeaseKey", Json.str (toText leaseKey)),
      ("parseCompactLeaseOk", Json.bool (Multimap.parseCompactLeaseKey leaseKey == some domain)),
      ("restoreClearsPerDomainLease", Json.bool (b3.entries leaseKey).isNone),
      ("restorePreservesManifestKey", Json.bool (b3.entries keepKey).isSome)
    ]
  | "catalogPromote" =>
    let srcDom ← parseDomainStr (← j.getObjValAs? String "srcDomain")
    let dstDom ← parseDomainStr (← j.getObjValAs? String "dstDomain")
    let now ← optFieldAs? (α := Nat) j "now" 1000
    let recallContentInSrc ← optFieldAs? (α := Bool) j "recallContentInSrc" false
    let recallUnsignedInSrc ← optFieldAs? (α := Bool) j "recallUnsignedPayloadInSrc" false
    let recallTokenInSrc ← optFieldAs? (α := Bool) j "recallTokenInSrc" false
    let copyClosureToDst ← optFieldAs? (α := Bool) j "copyClosureToDst" true
    let foreignCatalogId ← optFieldAs? (α := Bool) j "foreignStoreId" false
    let unauthorizedPromoter ← optFieldAs? (α := Bool) j "unauthorizedPromoter" false
    let extraWalEntry ← optFieldAs? (α := Bool) j "extraWalEntry" false
    let omitDeltaPackHeader ← optFieldAs? (α := Bool) j "omitDeltaPackHeader" false
    let forgedSrcVariant ← optFieldAs? (α := Bool) j "forgedSrcVariant" false
    let supersededManifestOnly ← optFieldAs? (α := Bool) j "supersededManifestOnly" false
    let compactedWalOnly ← optFieldAs? (α := Bool) j "compactedWalOnly" false
    let corruptSrcWal ← optFieldAs? (α := Bool) j "corruptSrcWal" false
    let quarantinedSrcWal ← optFieldAs? (α := Bool) j "quarantinedSrcWal" false
    let srcIsTombstone ← optFieldAs? (α := Bool) j "srcIsTombstone" false
    let supersedingSrcTombstone ← optFieldAs? (α := Bool) j "supersedingSrcTombstone" false
    let untrustedSrcTombstone ← optFieldAs? (α := Bool) j "untrustedSrcTombstone" false
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let promoterIssuerSecret := if unauthorizedPromoter then "rogue-issuer" else "issuer-secret"
    let promoterWriter := utf8 "promoter-1"
    let promoterTok := mkTestToken promoterIssuerSecret "promoter-secret" promoterWriter (now + 5000)
      dstDom ⟨[.literal (ascii "wal"), .literal promoterWriter], false⟩
      [(ascii "role", ascii "release-promoter")]
    let srcKind : EntryKind := if srcIsTombstone then .tombstone else .live
    let srcEntry : Wal.WalEntry := {
      ns := ascii "nix", key := utf8 "0000000000000000000000000000000a",
      contentId := mkDigest "promoted-nar", metadata := utf8 "app-v1", attestedAt := now - 50,
      kind := srcKind
    }
    let extraEntry : Wal.WalEntry := {
      ns := ascii "nix", key := utf8 "0000000000000000000000000000000b",
      contentId := mkDigest "smuggled-nar", metadata := utf8 "smuggled", attestedAt := now - 50
    }
    let srcTok := mkTestToken "issuer-secret" "src-writer-secret" (utf8 "src-w1") (now + 5000)
      srcDom ⟨[.literal (ascii "wal"), .literal (utf8 "src-w1")], false⟩
      [(ascii "builder", ascii "private-only-ci")]
    let srcTokId := srcTok.id symbolicHash symbolicAuthScheme
    let srcVar : Provenance.Variant := {
      ns := srcEntry.ns, key := srcEntry.key,
      variantId := Wal.computeVariantId srcDom srcTokId srcEntry,
      contentId := srcEntry.contentId,
      unsignedPayloadHash := Wal.computeUnsignedPayloadHash srcDom srcEntry,
      writerTokenId := srcTokId, rawSignature := [],
      labels := [⟨.origin, ascii "builder", ascii "private-only-ci"⟩],
      attestedAt := now - 50, metadata := srcEntry.metadata,
      kind := srcKind
    }
    let supTombVar : Provenance.Variant := {
      ns := srcEntry.ns, key := srcEntry.key,
      variantId := mkDigest "src-superseding-tombstone",
      contentId := Wal.genesisHash,
      unsignedPayloadHash := Wal.genesisHash,
      writerTokenId := srcTokId, rawSignature := [],
      labels := [⟨.origin, ascii "builder", ascii "private-only-ci"⟩],
      attestedAt := now - 10, metadata := [],
      kind := .tombstone
    }
    let srcSeg := mkSignedWalSegment srcDom (utf8 "src-w1") 1 Wal.genesisHash srcTok
      "src-writer-secret" [srcEntry]
    let extraClosureRoots ← optFieldAs? j "extraClosureRoots" ([] : List String)
    let closureRoots : List String := ["obj-1"] ++ extraClosureRoots
    let srcPack : Store.Pack String String := ⟨"p-src", ["obj-1"], 0, none⟩
    let dstPack : Store.Pack String String := ⟨"p-dst", closureRoots, now, none⟩
    let copiedPacks : List (Store.Pack String String × Bytes) :=
      if copyClosureToDst then [(dstPack, defaultNonce16)] else []
    let segStoreId := if foreignCatalogId then List.replicate 16 0x99 else defaultCatalogId
    let segEntries := if extraWalEntry then [srcEntry, extraEntry] else [srcEntry]
    let segDeltaHdr := if omitDeltaPackHeader then [] else copiedPacks.map fun pn => (mkDigest pn.1.id, pn.2)
    let dstSeg := mkSignedWalSegment dstDom promoterWriter 1 Wal.genesisHash promoterTok
      "promoter-secret" segEntries segStoreId segDeltaHdr 0
    let packDomain (pid : String) : Domain := if pid == "p-dst" then dstDom else srcDom
    let srcRecEntries : List Provenance.RecallEntry :=
      (if recallContentInSrc then [⟨.contentDigest srcEntry.contentId, utf8 "compromised-content", now - 10⟩] else []) ++
      (if recallUnsignedInSrc then [⟨.unsignedPayload (Wal.computeUnsignedPayloadHash srcDom srcEntry), utf8 "compromised-payload", now - 10⟩] else []) ++
      (if recallTokenInSrc then [⟨.tokenId srcTokId (now + 5000), utf8 "compromised-token", now - 10⟩] else [])
    let untrustedTombVar : Provenance.Variant := {
      ns := srcEntry.ns, key := srcEntry.key,
      variantId := mkDigest "src-untrusted-tombstone",
      contentId := Wal.genesisHash,
      unsignedPayloadHash := Wal.genesisHash,
      writerTokenId := mkDigest "untrusted-tok", rawSignature := [],
      labels := [],
      attestedAt := now - 10, metadata := [],
      kind := .tombstone
    }
    let srcWalVars :=
      [srcVar] ++
        (if supersedingSrcTombstone then [supTombVar] else []) ++
        (if untrustedSrcTombstone then [untrustedTombVar] else [])
    let srcWal : Collect.Catalog.StoredWal String String :=
      ⟨srcDom, utf8 "src-w1", srcSeg, 0, ["obj-1"], srcWalVars, [], 0, now - 50,
        if quarantinedSrcWal then some (now - 10) else none, corruptSrcWal⟩
    let srcManOld : Collect.Catalog.StoredManifest String String := {
      manifest := {
        catalogId := defaultCatalogId, domain := srcDom, seq := 1, prevSeq := 0,
        prevManifestHash := Wal.genesisHash, treeRoot := mkDigest "old-root",
        packDirRoot := mkDigest "old-pd", watermarks := [],
        recallRoot := (Provenance.RecallSet.mk srcRecEntries).root,
        compactorEpoch := 1, createdAt := now - 40
      }
      objects := ["obj-1"], variants := srcWalVars, metaArtifacts := [], packs := ["p-src"], createdAt := now - 40
    }
    let srcManNew : Collect.Catalog.StoredManifest String String := {
      manifest := {
        catalogId := defaultCatalogId, domain := srcDom, seq := 2, prevSeq := 1,
        prevManifestHash := mkDigest "old-man", treeRoot := mkDigest "new-root",
        packDirRoot := mkDigest "new-pd", watermarks := [],
        recallRoot := (Provenance.RecallSet.mk srcRecEntries).root,
        compactorEpoch := 1, createdAt := now - 5
      }
      objects := [], variants := [], metaArtifacts := [], packs := [], createdAt := now - 5
    }
    let srcManCompacted : Collect.Catalog.StoredManifest String String := {
      manifest := {
        catalogId := defaultCatalogId, domain := srcDom, seq := 1, prevSeq := 0,
        prevManifestHash := Wal.genesisHash, treeRoot := mkDigest "comp-root",
        packDirRoot := mkDigest "comp-pd",
        watermarks := [⟨utf8 "src-w1", 1, Wal.segmentHash srcSeg⟩],
        recallRoot := (Provenance.RecallSet.mk srcRecEntries).root,
        compactorEpoch := 1, createdAt := now - 5
      }
      objects := [], variants := [], metaArtifacts := [], packs := [], createdAt := now - 5
    }
    let st0 : Collect.Catalog.CatalogState String String := {
      Collect.Catalog.CatalogState.empty with
      packs := [srcPack]
      manifests :=
        if supersededManifestOnly then [srcManOld, srcManNew]
        else if compactedWalOnly then [srcManCompacted]
        else []
      wals := if forgedSrcVariant || supersededManifestOnly then [] else [srcWal]
      writers :=
        [⟨dstDom, promoterWriter, promoterTok.id symbolicHash symbolicAuthScheme, 0, now, []⟩] ++
        (if supersededManifestOnly then
          [⟨srcDom, utf8 "slow-src-writer", mkDigest "slow-tok", 1, now - 30, []⟩]
        else [])
      domainRecalls := fun d => if d == srcDom then ⟨srcRecEntries⟩ else ⟨[]⟩
      latestSeq := fun d =>
        if d == srcDom then
          if supersededManifestOnly then 2
          else if compactedWalOnly then 1
          else 0
        else 0
      compactorEpoch := fun d =>
        if d == srcDom && (supersededManifestOnly || compactedWalOnly) then 1 else 0
      storeNow := now
    }
    let tm := Collect.Catalog.CatalogTiming.standard
    let variantObjects (v : Provenance.Variant) : List String :=
      if v.contentId == srcEntry.contentId then ["obj-1"] else []
    let nominalDigestOf (roots : List String) : Option Digest :=
      Domains.CatalogPromote.closureDigestOf ⟨fun _ => []⟩ (fun rs => rs.length + 1) utf8 roots
    let trustedSecrets ← optFieldAs? (α := (List String)) j "trustedEndorsers" ["endorser-1"]
    let trustedEndorserPks := trustedSecrets.map fun s => symbolicSigScheme.publicKey (utf8 s)
    let dstEndsJson ← optFieldAs? (α := (List Json)) j "dstEndorsements" []
    let mut dstEndorsements : List Provenance.Endorsement := []
    let mut closureFuelZero : Bool := false
    for ej in dstEndsJson do
      let secret ← ej.getObjValAs? String "signer"
      let pk := symbolicSigScheme.publicKey (utf8 secret)
      let labelKey := utf8 (← optFieldAs? (α := String) ej "labelKey" "reviewed")
      let labelValue := utf8 (← optFieldAs? (α := String) ej "labelValue" "true")
      let exp? ← optField? (α := Nat) ej "expiresAt"
      let wrongDom ← optFieldAs? (α := Bool) ej "wrongDomain" false
      let wrongStore ← optFieldAs? (α := Bool) ej "wrongStore" false
      let badSig ← optFieldAs? (α := Bool) ej "badSig" false
      let closureMode ←
        match ej.getObjVal? "closureDigestMode" with
        | .ok mv => mv.getStr?
        | .error _ => pure "none"
      let endClosureDigest : Option Digest ←
        match closureMode with
        | "none" => pure none
        | "match" =>
          match nominalDigestOf closureRoots with
          | some d => pure (some d)
          | none => throw "closureDigestOf failed unexpectedly for match"
        | "mismatch" =>
          match nominalDigestOf ["compromised-other-closure"] with
          | some d => pure (some d)
          | none => throw "closureDigestOf failed unexpectedly for mismatch"
        | "failClosed" =>
          closureFuelZero := true
          match nominalDigestOf closureRoots with
          | some d => pure (some d)
          | none => throw "closureDigestOf failed unexpectedly for failClosed"
        | other => throw s!"unknown closureDigestMode {other}"
      let t : Provenance.DigestTarget := {
        catalogId := if wrongStore then List.replicate 16 0x99 else defaultCatalogId
        domain := if wrongDom then srcDom else dstDom
        ns := srcEntry.ns
        key := srcEntry.key
        contentId := srcEntry.contentId
        closureDigest := endClosureDigest
      }
      let base : Provenance.Endorsement := ⟨t, labelKey, labelValue, exp?, pk, []⟩
      let sig := if badSig then List.replicate 64 0xAA else symbolicSign pk (Provenance.endorsementPreimage base)
      dstEndorsements := dstEndorsements ++ [{ base with signature := sig }]
    let computeClosureDigest : List String → Option Digest :=
      Domains.CatalogPromote.closureDigestOf ⟨fun _ => []⟩
        (if closureFuelZero then fun _ => 0 else fun rs => rs.length + 1) utf8
    let req : Domains.CatalogPromote.PromotionRequest String String := {
      srcDomain := srcDom, dstDomain := dstDom, srcVariant := srcVar, srcEntry := srcEntry,
      closureRoots := closureRoots,
      promoterWriterId := promoterWriter, promoterToken := promoterTok,
      dstSegment := dstSeg, copiedDeltaPacks := copiedPacks, dstEndorsements := dstEndorsements
    }
    let dstVar := Domains.CatalogPromote.promotedVariant symbolicHash symbolicAuthScheme req now
    let effSrc := Collect.Catalog.effectiveRecalls st0 srcDom
    let effDst := Collect.Catalog.effectiveRecalls st0 dstDom
    let srcLive :=
      ((Collect.Catalog.acceptedManifestsIn st0 srcDom).any fun m =>
        m.manifest.seq == st0.latestSeq srcDom && m.variants.contains srcVar) ||
      (st0.wals.any fun w =>
        Collect.Catalog.uncompactedValidWal st0 srcDom w && w.variants.contains srcVar)
    let srcBound :=
      srcVar.ns == srcEntry.ns && srcVar.key == srcEntry.key &&
      srcVar.contentId == srcEntry.contentId && srcVar.metadata == srcEntry.metadata &&
      srcVar.unsignedPayloadHash == Wal.computeUnsignedPayloadHash srcDom srcEntry &&
      srcVar.variantId == Wal.computeVariantId srcDom srcVar.writerTokenId srcEntry
    let notRecalled :=
      !Provenance.isRecalled effSrc srcVar &&
      !Provenance.isRecalled effDst srcVar &&
      !Provenance.isRecalled effDst dstVar
    let segOk :=
      dstSeg.header.catalogId == defaultCatalogId &&
      dstSeg.header.domain == dstDom &&
      dstSeg.header.writerId == promoterWriter &&
      dstSeg.header.token == promoterTok &&
      (Format.Token.Message.root promoterTok.root).wellFormed &&
      decide (now < promoterTok.root.expiry) &&
      Wal.validateSegment symbolicSigScheme symbolicAuthScheme [issuerPk]
        Wal.Budget.standard defaultCatalogId dstDom
        { segment := dstSeg, keySeq := dstSeg.header.seq, serverCreatedAt := now } &&
      dstSeg.entries == [srcEntry] &&
      dstSeg.header.deltaPacks == copiedPacks.map (fun pn => (mkDigest pn.1.id, pn.2))
    let endorsementsOk := req.dstEndorsements.all fun e =>
      e.wellFormed &&
      e.liveAt now &&
      e.target.catalogId == defaultCatalogId &&
      e.target.domain == dstDom &&
      e.target.ns == srcEntry.ns &&
      e.target.key == srcEntry.key &&
      e.target.contentId == srcEntry.contentId &&
      (match e.target.closureDigest with
       | none => true
       | some d => computeClosureDigest req.closureRoots == some d) &&
      trustedEndorserPks.contains e.endorser &&
      symbolicSigScheme.verify e.endorser (Provenance.endorsementPreimage e) e.signature
    let writerAndClosureOk :=
      match st0.writers.find? fun w => w.domain == dstDom && w.writerId == promoterWriter with
      | none => false
      | some w =>
        w.tokenId == promoterTok.id symbolicHash symbolicAuthScheme &&
        decide (now ≤ w.startedAt + tm.writerTtl) &&
        (dstSeg.header.baseL1Epoch == w.baseL1Epoch) &&
        (st0.wals.all fun wOld =>
          !(wOld.domain == dstDom && wOld.writer == promoterWriter && wOld.segment.header.seq == dstSeg.header.seq)) &&
        (variantObjects srcVar).all (fun o => req.closureRoots.contains o) &&
        (variantObjects dstVar).all (fun o => req.closureRoots.contains o) &&
        req.closureRoots.all (fun o => (variantObjects srcVar).contains o) &&
        req.closureRoots.all (fun o => (variantObjects dstVar).contains o) &&
        req.closureRoots.all (fun o => resolvableInBool packDomain dstDom (st0.packs ++ copiedPacks.map Prod.fst) o)
    let packsOk :=
      stringsNoDup (copiedPacks.map fun pn => pn.1.id) &&
      copiedPacks.all fun pn =>
        pn.1.tombstone.isNone && pn.1.born == now && packDomain pn.1.id == dstDom &&
        pn.2.length == Format.Keys.nonceBytes && st0.packs.all fun old => old.id != pn.1.id
    let srcNotTombstoned :=
      srcVar.kind == .live && srcEntry.kind == .live &&
      ((Collect.Catalog.acceptedManifestsIn st0 srcDom).all fun m =>
        if m.manifest.seq == st0.latestSeq srcDom then
          m.variants.all fun t =>
            if Provenance.isRecalled effSrc t then true
            else !Multimap.Retention.tombstoneSupersedes t srcVar
        else true) &&
      (st0.wals.all fun w =>
        if Collect.Catalog.uncompactedValidWal st0 srcDom w then
          w.variants.all fun t =>
            if Provenance.isRecalled effSrc t then true
            else !Multimap.Retention.tombstoneSupersedes t srcVar
        else true)
    let allowed := srcLive && srcBound && notRecalled && segOk && endorsementsOk && writerAndClosureOk && packsOk && srcNotTombstoned
    let st1 := if allowed then Domains.CatalogPromote.promoteApply symbolicHash symbolicAuthScheme
      tm st0 req else st0
    let publicPackOnly := st1.packs.any fun p => packDomain p.id == dstDom && p.members.contains "obj-1"
    let privateOriginStripped := !(dstVar.labels.any fun l => l.key == ascii "builder" && l.value == ascii "private-only-ci")
    let promoterOriginPresent := dstVar.labels.any fun l => l.key == ascii "role" && l.value == ascii "release-promoter"
    return Json.mkObj [
      ("allowed", Json.bool allowed),
      ("publicClosureCopied", Json.bool publicPackOnly),
      ("contentPreserved", Json.bool (dstVar.contentId == srcVar.contentId && dstVar.metadata == srcVar.metadata)),
      ("domainRederived", Json.bool (dstVar.unsignedPayloadHash != srcVar.unsignedPayloadHash &&
        dstVar.variantId != srcVar.variantId)),
      ("privateOriginStripped", Json.bool privateOriginStripped),
      ("promoterOriginPresent", Json.bool promoterOriginPresent),
      ("postWalCount", toJson st1.wals.length)
    ]
  | "manifestSeqCheck" =>
    let epoch ← optFieldAs? (α := Nat) j "epoch" 1
    let seq ← j.getObjValAs? Nat "seq"
    let man : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := seq,
      prevSeq := if seq > 1 then seq - 1 else 0,
      prevManifestHash := if seq > 1 then mkDigest "prev" else Wal.genesisHash,
      treeRoot := mkDigest "r", packDirRoot := mkDigest "pd", watermarks := [],
      recallRoot := mkDigest "rec", compactorEpoch := epoch, createdAt := 100
    }
    let key := Multimap.manifestKey .public epoch seq
    return Json.mkObj [
      ("wellFormed", Json.bool man.wellFormed),
      ("parseKeyOk", Json.bool (Multimap.parseManifestKey key).isSome),
      ("decodeOk", Json.bool (Multimap.decodeManifest (Multimap.encodeManifest man)).isSome)
    ]
  | "layoutRoundtrip" =>
    let domain ← parseDomainStr (← j.getObjValAs? String "domain")
    let rec ← parseRecord (← j.getObjVal? "record")
    let loc : Multimap.PackLocation := .main domain (mkDigest "pack-1") defaultNonce16
    let hint : Multimap.PackHint := ⟨loc, 128, 4096⟩
    let pde : Multimap.PackDirEntry := ⟨loc, 128, 4096⟩
    let tree := Multimap.normalize [rec]
    let (hc, _) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot tree) tree 10 2
    let man : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := domain, seq := 7,
      prevSeq := 6, prevManifestHash := mkDigest "prev-6",
      treeRoot := Multimap.multimapRoot tree,
      packDirRoot := mkDigest "pd-7",
      watermarks := [(utf8 "w1", ⟨3, mkDigest "wal-3"⟩)],
      recallRoot := mkDigest "rec-7",
      hotcacheHash := Multimap.hotcacheDigest hc,
      compactorEpoch := 2, createdAt := 500
    }
    let lease : Multimap.CompactLease :=
      ⟨List.replicate 16 0x42, utf8 "compactor-1", 4, 2000, 30⟩
    let badBloomCbor := Cbor.encode (.array [
      .bytes hc.root.bytes,
      .array (hc.topLevels.map fun p => .array [.bytes p.1, .bytes p.2.bytes]),
      .array (hc.shards.map fun s => .array [.bytes s.minKey, .bytes s.maxKey, .bytes s.nodeId.bytes]),
      .uint 10,
      .bytes [0xFF, 0xFF] -- bits 10..15 non-zero padding MUST be rejected!
    ])
    return Json.mkObj [
      ("entryValueOk", Json.bool (Multimap.decodeEntryValue (Multimap.encodeEntryValue rec.val) == some rec.val)),
      ("packHintOk", Json.bool (Multimap.decodePackHint (Multimap.encodePackHint hint) == some hint)),
      ("packDirEntryOk", Json.bool (Multimap.decodePackDirEntry (Multimap.encodePackDirEntry pde) == some pde)),
      ("manifestOk", Json.bool (Multimap.decodeManifest (Multimap.encodeManifest man) == some man)),
      ("compactLeaseOk", Json.bool (Multimap.decodeCompactLease (Multimap.encodeCompactLease lease) == some lease)),
      ("hotcacheOk", Json.bool (Multimap.decodeHotcache (Multimap.encodeHotcache hc) == some hc)),
      ("hotcacheBadPaddingRejected", Json.bool (Multimap.decodeHotcache badBloomCbor).isNone)
    ]
  | "catalogGc" =>
    let timingJson? ← optField? (α := Json) j "timing"
    let tm : Collect.Catalog.CatalogTiming ←
      match timingJson? with
      | none => pure Collect.Catalog.CatalogTiming.standard
      | some tj => do
        let wTtl ← optFieldAs? (α := Nat) tj "writerTtl" 3600
        let rTtl ← optFieldAs? (α := Nat) tj "readerTtl" 3600
        let lLag ← optFieldAs? (α := Nat) tj "listLag" 3600
        let gr ← optFieldAs? (α := Nat) tj "grace" (24 * 3600)
        let vTtl ← optFieldAs? (α := Nat) tj "variantTtl" (30 * 24 * 3600)
        pure { writerTtl := wTtl, readerTtl := rTtl, listLag := lLag, grace := gr, variantTtl := vTtl }
    if !(tm.writerTtl + 2 * tm.listLag < tm.grace && tm.readerTtl + 2 * tm.listLag < tm.grace) then
      throw "invalid CatalogTiming: grace must strictly exceed max(writerTtl, readerTtl) + 2 * listLag"
    let packDomJson ← optFieldAs? (α := (List Json)) j "packDomains" []
    let packDomList ← packDomJson.mapM fun pj => do
      return (← pj.getObjValAs? String "pid", ← parseDomainStr (← pj.getObjValAs? String "domain"))
    let packDomain (pid : String) : Domain :=
      match packDomList.find? fun p => p.1 == pid with
      | some (_, d) => d
      | none => .public
    let varObjJson ← optFieldAs? (α := (List Json)) j "variantObjects" []
    let varObjList ← varObjJson.mapM fun vj => do
      return (mkDigest (← vj.getObjValAs? String "variant"), ← vj.getObjValAs? (List String) "objects")
    let variantObjects (v : Provenance.Variant) : List String :=
      match varObjList.find? fun p => p.1 == v.variantId with
      | some (_, objs) => objs
      | none => []
    let parseGcVariant (vj : Json) : Except String Provenance.Variant := do
      let v ← parseVariant vj
      match ← optField? (α := String) vj "tokenRootSubject" with
      | some _ => pure v
      | none =>
        let sub ← optFieldAs? (α := String) vj "tokenId" "tok-default"
        let exp ← optFieldAs? (α := Nat) vj "tokenRootExpiry" 999999
        let realRoot : Authz.RootBlock := ⟨utf8 sub, [], exp, List.replicate 32 0x11, []⟩
        let tid := symbolicHash .token (symbolicAuthScheme.encode (.root realRoot))
        pure { v with writerTokenId := tid }
    let eventsJson ← j.getObjValAs? (List Json) "events"
    let mut st : Collect.Catalog.CatalogState String String := Collect.Catalog.CatalogState.empty
    let mut traceOut : List Json := []
    let mut stepIdx : Nat := 0
    for ej in eventsJson do
      let evKind ← ej.getObjValAs? String "kind"
      let evDom ← parseDomainStr (← optFieldAs? (α := String) ej "domain" "public")
      let ev : Collect.Catalog.CatalogEvent String String ←
        match evKind with
        | "writerStart" =>
          let wid := utf8 (← ej.getObjValAs? String "writer")
          let tok := mkDigest (← optFieldAs? (α := String) ej "tokenId" "tok-w")
          let baseEp ← ej.getObjValAs? Nat "baseL1Epoch"
          pure (.writerStart evDom wid tok baseEp)
        | "writerDedup" =>
          let wid := utf8 (← ej.getObjValAs? String "writer")
          let obj ← ej.getObjValAs? String "obj"
          pure (.writerDedup evDom wid obj)
        | "writerAppendWal" =>
          let wid := utf8 (← ej.getObjValAs? String "writer")
          let seq ← ej.getObjValAs? Nat "seq"
          let packsJson ← optFieldAs? (α := (List Json)) ej "deltaPacks" []
          let deltaPacks ← packsJson.mapM fun pj => do
            let pid ← pj.getObjValAs? String "id"
            let members ← pj.getObjValAs? (List String) "members"
            let nonce := utf8 (← optFieldAs? (α := String) pj "nonce" "0123456789abcdef")
            return ((⟨pid, members, st.storeNow, none⟩ : Store.Pack String String), nonce)
          let contentIds ← optFieldAs? (α := (List String)) ej "contentIds" []
          let varsJson ← optFieldAs? (α := (List Json)) ej "variants" []
          let vars ← varsJson.mapM parseGcVariant
          let firstSub? ←
            match varsJson.head? with
            | none => pure none
            | some vj =>
              match ← optField? (α := String) vj "tokenRootSubject" with
              | some s => pure (some s)
              | none => optField? (α := String) vj "tokenId"
          let firstExp? ←
            match varsJson.head? with
            | none => pure none
            | some vj => optField? (α := Nat) vj "tokenRootExpiry"
          let tokSub ←
            match ← optField? (α := String) ej "tokenRootSubject" with
            | some s => pure s
            | none =>
              match ← optField? (α := String) ej "tokenId" with
              | some s => pure s
              | none => pure (firstSub?.getD "tok-default")
          let tokExp ←
            match ← optField? (α := Nat) ej "tokenRootExpiry" with
            | some n => pure n
            | none => pure (firstExp?.getD 999999)
          let realRoot : Authz.RootBlock := ⟨utf8 tokSub, [], tokExp, List.replicate 32 0x11, []⟩
          let tok : Authz.Token := ⟨realRoot, List.replicate 64 0x22, []⟩
          let activeBaseEp := (st.writers.find? fun w => w.domain == evDom && w.writerId == wid).map (·.baseL1Epoch) |>.getD (st.latestSeq evDom)
          let baseEp ← optFieldAs? (α := Nat) ej "baseL1Epoch" activeBaseEp
          let hdr : Wal.SegmentHeader := {
            catalogId := defaultCatalogId, domain := evDom, writerId := wid, seq := seq,
            prevWalHash := Wal.genesisHash, baseL1Epoch := baseEp,
            token := tok,
            segmentMerkleRoot := Wal.genesisHash, deltaPacks := [], filterSummary := [],
            signer := [], signature := []
          }
          pure (.writerAppendWal evDom wid ⟨hdr, []⟩ deltaPacks contentIds vars)
        | "writerFinish" =>
          pure (.writerFinish evDom (utf8 (← ej.getObjValAs? String "writer")))
        | "readerLoad" =>
          pure (.readerLoad evDom (← ej.getObjValAs? Nat "manifestSeq"))
        | "compact" | "zombieCompact" =>
          let seq ← ej.getObjValAs? Nat "seq"
          let compEpoch ← ej.getObjValAs? Nat "compactorEpoch"
          let packsJson ← optFieldAs? (α := (List Json)) ej "newPacks" []
          let newPacks ← packsJson.mapM fun pj => do
            let pid ← pj.getObjValAs? String "id"
            let members ← pj.getObjValAs? (List String) "members"
            return (⟨pid, members, st.storeNow, none⟩ : Store.Pack String String)
          let objs ← optFieldAs? (α := (List String)) ej "objects" []
          let vars ← (← optFieldAs? (α := (List Json)) ej "variants" []).mapM parseGcVariant
          let wmsJson ← optFieldAs? (α := (List Json)) ej "watermarks" []
          let wms ← wmsJson.mapM fun wj => do
            let w := utf8 (← wj.getObjValAs? String "writer")
            let wseq ← wj.getObjValAs? Nat "seq"
            return (w, (⟨wseq, mkDigest s!"wm-{toText w}-{wseq}"⟩ : Wal.Watermark))
          let prevOpt :=
            (Collect.Catalog.acceptedManifestsIn st evDom).find? fun m =>
              m.manifest.seq == st.latestSeq evDom
          let (prevSeq, prevHash) :=
            if seq == 1 then (0, Wal.genesisHash)
            else
              match prevOpt with
              | some prev =>
                if prev.manifest.seq < seq then (prev.manifest.seq, Multimap.manifestHash prev.manifest)
                else (seq - 1, Wal.genesisHash)
              | none => (seq - 1, Wal.genesisHash)
          let man : Multimap.Manifest := {
            catalogId := defaultCatalogId, domain := evDom, seq := seq,
            prevSeq := prevSeq, prevManifestHash := prevHash,
            treeRoot := mkDigest s!"m-{seq}",
            packDirRoot := mkDigest s!"pd-{seq}", watermarks := wms,
            recallRoot := (Collect.Catalog.effectiveRecalls st evDom).root,
            compactorEpoch := compEpoch, createdAt := st.storeNow
          }
          let sm : Collect.Catalog.StoredManifest String String :=
            ⟨man, newPacks.map (·.id), objs, vars, st.storeNow, []⟩
          if evKind == "zombieCompact" then pure (.zombieCompact newPacks sm)
          else pure (.compact newPacks sm)
        | "mark" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          pure (.mark ep (computeCompleteMark tm st))
        | "markStart" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          pure (.markStart ep)
        | "markEnd" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          let mk := computeCompleteMark tm st
          let taken := st.markStarted.getD st.storeNow
          pure (.markEnd ep { mk with taken := taken })
        | "tombstonePack" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          let pid ← ej.getObjValAs? String "pid"
          pure (.tombstonePack ep pid)
        | "restorePack" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          let pid ← ej.getObjValAs? String "pid"
          pure (.restorePack ep pid)
        | "deleteWal" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          let w := utf8 (← ej.getObjValAs? String "writer")
          let seq ← ej.getObjValAs? Nat "seq"
          pure (.deleteWal ep evDom w seq)
        | "deletePack" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          let pid ← ej.getObjValAs? String "pid"
          pure (.deletePack ep pid)
        | "deleteManifest" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          let compEp ← optFieldAs? (α := Nat) ej "compactorEpoch" (Collect.Catalog.maxEpochIn st evDom)
          let seq ← ej.getObjValAs? Nat "seq"
          pure (.deleteManifest ep evDom compEp seq)
        | "addRecall" =>
          let entryJ ← ej.getObjVal? "entry"
          let recRaw ← parseRecallEntry entryJ
          let explicitRecalledAt? ← optField? (α := Nat) entryJ "recalledAt"
          let entry : Provenance.RecallEntry :=
            match explicitRecalledAt? with
            | some ts => { recRaw with recalledAt := ts }
            | none => { recRaw with recalledAt := st.storeNow }
          let scope? : Option Domain ←
            match ← optField? (α := String) ej "recallScope" with
            | none | some "global" => pure none
            | some dStr => some <$> parseDomainStr dStr
          match entry.target with
          | .tokenId _ exp =>
            let targetLabel ← entryJ.getObjValAs? String "target"
            let rootExp ← optFieldAs? (α := Nat) ej "rootExpiry" exp
            let realRoot : Authz.RootBlock := ⟨utf8 targetLabel, [], rootExp, List.replicate 32 0x11, []⟩
            let tokId := symbolicHash .token (symbolicAuthScheme.encode (.root realRoot))
            let boundRec : Provenance.RecallEntry := { entry with target := .tokenId tokId exp }
            let witnessSub ← optFieldAs? (α := String) ej "witnessRootSubject" targetLabel
            let witnessExp ← optFieldAs? (α := Nat) ej "witnessRootExpiry" rootExp
            let witnessRoot : Authz.RootBlock := ⟨utf8 witnessSub, [], witnessExp, List.replicate 32 0x11, []⟩
            pure (.addRecall scope? boundRec (some witnessRoot))
          | _ => pure (.addRecall scope? entry none)
        | "pruneRecall" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          let scope? : Option Domain ←
            match ← optField? (α := String) ej "recallScope" with
            | none | some "global" => pure none
            | some dStr => some <$> parseDomainStr dStr
          pure (.pruneRecall ep scope?)
        | "createProbe" =>
          pure (.createProbe (utf8 (← ej.getObjValAs? String "key")))
        | "deleteProbe" =>
          let ep ← optFieldAs? (α := Nat) ej "epoch" st.lease
          pure (.deleteProbe ep (utf8 (← ej.getObjValAs? String "key")))
        | "takeover" => pure .takeover
        | "tick" => pure (.tick (← ej.getObjValAs? Nat "elapsed"))
        | other => throw s!"unknown catalogGc event kind {other}"
      let allowed := catalogAllowedBool tm packDomain variantObjects st ev
      if allowed then
        st := Collect.Catalog.catalogApply tm st ev
      let effRecCount := (Collect.Catalog.effectiveRecalls st evDom).entries.length
      traceOut := traceOut ++ [Json.mkObj [
        ("step", toJson stepIdx),
        ("kind", Json.str evKind),
        ("allowed", Json.bool allowed),
        ("storeNow", toJson st.storeNow),
        ("packCount", toJson st.packs.length),
        ("walCount", toJson st.wals.length),
        ("manifestCount", toJson st.manifests.length),
        ("recallCount", toJson effRecCount)
      ]]
      stepIdx := stepIdx + 1
    let probeRecalled ←
      match ← optField? (α := Json) j "probeRecall" with
      | none => pure Json.null
      | some pj => do
        let pv ← parseGcVariant pj
        let probeDom ← parseDomainStr (← optFieldAs? pj "domain" "public")
        pure (Json.bool (Provenance.isRecalled (Collect.Catalog.effectiveRecalls st probeDom) pv))
    return Json.mkObj [
      ("steps", Json.arr traceOut.toArray),
      ("finalPackIds", Json.arr (st.packs.map fun p => Json.str p.id).toArray),
      ("finalWalCount", toJson st.wals.length),
      ("finalManifestSeqs", Json.arr (st.manifests.map fun m => toJson m.manifest.seq).toArray),
      ("probeRecalledAfterTrace", probeRecalled)
    ]
  | "crossEpochRollbackAndFork" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let writer := utf8 "w1"
    let mkM (seq ep wmSeq : Nat) (wmHashTag : String)
        (prevSeq : Nat := 0) (prevHash : Digest := Wal.genesisHash) : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := domain, seq := seq,
      prevSeq := prevSeq, prevManifestHash := prevHash,
      treeRoot := mkDigest s!"tree-{seq}-{ep}", packDirRoot := mkDigest s!"pd-{seq}",
      watermarks := [(writer, ⟨wmSeq, mkDigest wmHashTag⟩)],
      recallRoot := (Provenance.RecallSet.mk []).root,
      compactorEpoch := ep, createdAt := 100 * seq
    }
    let mPrev := mkM 1 1 10 "wal-h10" 0 Wal.genesisHash
    let mCrossSeqRollback := mkM 2 2 5 "wal-h5" 1 (Multimap.manifestHash mPrev)
    let mCrossHashFlip := mkM 2 2 10 "wal-h10-fork" 1 (Multimap.manifestHash mPrev)
    let mValidHandoff := mkM 2 2 10 "wal-h10" 1 (Multimap.manifestHash mPrev)
    let mEquivHandoff := mkM 2 2 11 "wal-h11" 1 (Multimap.manifestHash mPrev)
    let mForkMid := mkM 2 1 5 "wal-h5" 1 (Multimap.manifestHash mPrev)
    let mForkTip := mkM 3 1 20 "wal-h20" 2 (Multimap.manifestHash mForkMid)
    let mPostHandoffZombie := mkM 3 1 99 "wal-h99" 1 (Multimap.manifestHash mPrev)
    let mPostHandoffLive := mkM 4 2 15 "wal-h15" 2 (Multimap.manifestHash mValidHandoff)
    -- Delayed pre-handoff zombies landing on a GC-vacated seq (< min accepted) or same seq as accepted:
    let mVacatedSeqZombie := mkM 1 1 9 "wal-h9" 0 Wal.genesisHash
    let mSameSeqZombie := mkM 2 1 12 "wal-h12" 1 (Multimap.manifestHash mPrev)
    let crossSeqRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none [mPrev, mCrossSeqRollback]
    let crossHashRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none [mPrev, mCrossHashFlip]
    let sameEpForkRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none [mPrev, mForkMid, mForkTip]
    let sameEpEquivRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none [mValidHandoff, mEquivHandoff]
    let validHandoffRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none [mPrev, mValidHandoff]
    let zombieIgnoredRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      (some mValidHandoff) [mPostHandoffZombie, mPostHandoffLive]
    let vacatedSeqZombieRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      (some mValidHandoff) [mVacatedSeqZombie, mPostHandoffLive]
    let sameSeqZombieRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      (some mValidHandoff) [mSameSeqZombie, mPostHandoffLive]
    -- GC under (compactorEpoch, seq)-keyed manifests:
    -- 1. Accepted oldest-seq-first trimming is NOT starved by a delayed lower-epoch zombie on a vacated seq.
    -- 2. Vacated-seq and post-handoff lower-epoch zombies are cleanly reclaimed once aged past grace.
    let gcTiming : Collect.Catalog.CatalogTiming := {
      listLag := 10, writerTtl := 50, readerTtl := 50, grace := 100
    }
    let mkStored (m : Multimap.Manifest) (createdAt : Nat) : Collect.Catalog.StoredManifest String String :=
      { manifest := m, packs := [], objects := [], variants := [], createdAt := createdAt }
    let gcAllow := catalogAllowedBool gcTiming (fun _ => domain) (fun _ => [])
    let gcVacInit : Collect.Catalog.CatalogState String String := {
      packs := [], writers := [], wals := [], readers := []
      manifests := [mkStored mPostHandoffLive 400, mkStored mValidHandoff 200, mkStored mVacatedSeqZombie 300]
      compactorEpoch := fun d => if d == domain then 2 else 0
      latestSeq := fun d => if d == domain then 4 else 0
      globalRecalls := ⟨[]⟩, domainRecalls := fun _ => ⟨[]⟩
      mark := some { taken := 600, live := [], liveDeltaPacks := [], liveEpochs := [(domain, 2, 4)], liveWalBaseSeqs := [] }
      markStarted := none, probes := [], lease := 1, storeNow := 600
    }
    let gcAllowsAcceptedNotStarved := gcAllow gcVacInit (.deleteManifest 1 domain 2 2)
    let gcAfterAccTrim := Collect.Catalog.catalogApply gcTiming gcVacInit (.deleteManifest 1 domain 2 2)
    let gcAllowsVacatedZombie := gcAllow gcAfterAccTrim (.deleteManifest 1 domain 1 1)
    let gcAfterVacReclaim := Collect.Catalog.catalogApply gcTiming gcAfterAccTrim (.deleteManifest 1 domain 1 1)
    let gcVacPostReclaimRes := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none (gcAfterVacReclaim.manifests.map (·.manifest))
    -- 3-epoch handoff + stale zombie: [mEp3Live(3,4), z(1,3), mValidHandoff(2,2)]
    let mEp3Live := mkM 4 3 15 "wal-h15" 2 (Multimap.manifestHash mValidHandoff)
    let gc3EpInit : Collect.Catalog.CatalogState String String := {
      packs := [], writers := [], wals := [], readers := []
      manifests := [mkStored mEp3Live 400, mkStored mPostHandoffZombie 300, mkStored mValidHandoff 200]
      compactorEpoch := fun d => if d == domain then 3 else 0
      latestSeq := fun d => if d == domain then 4 else 0
      globalRecalls := ⟨[]⟩, domainRecalls := fun _ => ⟨[]⟩
      mark := some { taken := 600, live := [], liveDeltaPacks := [], liveEpochs := [(domain, 3, 4)], liveWalBaseSeqs := [] }
      markStarted := none, probes := [], lease := 1, storeNow := 600
    }
    let gc3EpAllowsEp1Zombie := gcAllow gc3EpInit (.deleteManifest 1 domain 1 3)
    let gc3EpAfterZombie := Collect.Catalog.catalogApply gcTiming gc3EpInit (.deleteManifest 1 domain 1 3)
    let gc3EpHealthyAfterZombie := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none (gc3EpAfterZombie.manifests.map (·.manifest))
    let gc3EpAllowsEp2 := gcAllow gc3EpAfterZombie (.deleteManifest 1 domain 2 2)
    let gc3EpAfterEp2 := Collect.Catalog.catalogApply gcTiming gc3EpAfterZombie (.deleteManifest 1 domain 2 2)
    let gc3EpHealthyAfterEp2 := Multimap.resolveLatestManifest defaultCatalogId domain (fun _ => true)
      none (gc3EpAfterEp2.manifests.map (·.manifest))
    -- Keyed manifest binding: both keyEpoch and keySeq must match manifest fields
    let badKeyEpochRes := Multimap.resolveLatestManifestKeyed defaultCatalogId domain (fun _ => true)
      none [(Multimap.manifestKey domain 99 1, mPrev)]
    let badKeySeqRes := Multimap.resolveLatestManifestKeyed defaultCatalogId domain (fun _ => true)
      none [(Multimap.manifestKey domain 1 99, mPrev)]
    let goodKeyRes := Multimap.resolveLatestManifestKeyed defaultCatalogId domain (fun _ => true)
      none [(Multimap.manifestKey domain 1 1, mPrev), (Multimap.manifestKey domain 2 2, mValidHandoff)]
    -- Authoritative cross-epoch seq rollback defense: Snapshot floor rejects rolled-back seq=1 when localFloorSeq=2
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let mRolledBack := mkM 1 2 1 "wal-h1" 0 Wal.genesisHash
    let snapRolledBack := mkSignedSnapshotForManifest mRolledBack ⟨[]⟩ "snap-authority"
    let floorBlocksRollback := !Provenance.checkFreshness symbolicSigScheme [snapKey] []
      defaultCatalogId domain .monotonic 2 1000 snapRolledBack none
    let seqOpt (r : Option Multimap.Manifest) : Json :=
      match r with | some m => toJson m.seq | none => Json.null
    return Json.mkObj [
      ("crossEpochSeqRollbackRejected", Json.bool crossSeqRes.isNone),
      ("crossEpochHashFlipRejected", Json.bool crossHashRes.isNone),
      ("sameEpochForkFailedClosed", Json.bool sameEpForkRes.isNone),
      ("sameEpochEquivocationFailedClosed", Json.bool sameEpEquivRes.isNone),
      ("validCrossEpochHandoffSeq", seqOpt validHandoffRes),
      ("postHandoffZombieIgnoredSeq", seqOpt zombieIgnoredRes),
      ("vacatedSeqZombieIgnoredSeq", seqOpt vacatedSeqZombieRes),
      ("sameSeqLowerEpochZombieIgnoredSeq", seqOpt sameSeqZombieRes),
      ("gcAllowsAcceptedNotStarvedByZombie", Json.bool gcAllowsAcceptedNotStarved),
      ("gcAllowsVacatedSeqZombieReclaim", Json.bool gcAllowsVacatedZombie),
      ("gcPostVacatedZombieSeq", seqOpt gcVacPostReclaimRes),
      ("gc3EpAllowsEp1Zombie", Json.bool gc3EpAllowsEp1Zombie),
      ("gc3EpHealthyAfterZombieSeq", seqOpt gc3EpHealthyAfterZombie),
      ("gc3EpAllowsEp2", Json.bool gc3EpAllowsEp2),
      ("gc3EpHealthyAfterEp2Seq", seqOpt gc3EpHealthyAfterEp2),
      ("mismatchedKeyEpochRejected", Json.bool badKeyEpochRes.isNone),
      ("mismatchedKeySeqRejected", Json.bool badKeySeqRes.isNone),
      ("validKeyedResolutionSeq", seqOpt goodKeyRes),
      ("snapshotFloorBlocksCrossEpochRollback", Json.bool floorBlocksRollback)
    ]
  | "prefixScanAndAuthz" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let now ← optFieldAs? (α := Nat) j "now" 1000
    let ns := utf8 (← j.getObjValAs? String "ns")
    let keyPrefix := utf8 (← j.getObjValAs? String "keyPrefix")
    let l1Recs ← (← j.getObjValAs? (List Json) "l1Records").mapM parseRecord
    let l1 := Multimap.normalize l1Recs
    let bloomBits ← optFieldAs? (α := Nat) j "bloomBits" 64
    let shardSize ← optFieldAs? (α := Nat) j "shardSize" 2
    let (hc, shards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 bloomBits shardSize
    let recalls ← (← optFieldAs? (α := (List Json)) j "recalls" []).mapM parseRecallEntry
    let rs : Provenance.RecallSet := ⟨recalls⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := domain, seq := 1,
      treeRoot := Multimap.multimapRoot l1, packDirRoot := mkDigest "pd-1",
      watermarks := [], recallRoot := rs.root,
      hotcacheHash := Multimap.hotcacheDigest hc, compactorEpoch := 1, createdAt := 100
    }
    let fullScan := Multimap.prefixScan l1 ns keyPrefix
    let hcScan := Multimap.hotcachePrefixScan manifest hc (Multimap.shardStoreOf shards) ns keyPrefix
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := domain, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let (tok, _) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reader-1") (now + 5000)
      domain ns none Authz.Pattern.everything
    let readerPk := symbolicSigScheme.publicKey (utf8 "reader-secret")
    let scanReq : Authz.Request :=
      if ns == Authz.refsSpace then ⟨domain, none, .read⟩
      else ⟨domain, some (Provenance.catalogRefPath ns), .read⟩
    let poss := symbolicSign readerPk (symbolicAuthScheme.encode (.request tok.lastSignature scanReq))
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .strict 300, 0⟩
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let forgedSnap := mkSignedSnapshotForManifest manifest rs "snap-authority" (tamperSig := true)
    let ts := mkSignedTimestamp domain 1 snap.digest now (now + 100) "ts-authority"
    let scanRes := Provenance.authorizedPrefixScan symbolicHash env tok poss manifest l1
      Wal.Budget.standard [] snap (some ts) [] (fun _ => []) [] (fun _ => none) sel ns keyPrefix
    let forgedRes := Provenance.authorizedPrefixScan symbolicHash env tok poss manifest l1
      Wal.Budget.standard [] forgedSnap (some ts) [] (fun _ => []) [] (fun _ => none) sel ns keyPrefix
    let missingTsRes := Provenance.authorizedPrefixScan symbolicHash env tok poss manifest l1
      Wal.Budget.standard [] snap none [] (fun _ => []) [] (fun _ => none) sel ns keyPrefix
    let (rowsJson, agreesAll, noRecalled) :=
      match scanRes with
      | none => ([], false, false)
      | some rows =>
        let rj := rows.map fun (p : Bytes × Provenance.Variant) => Json.mkObj [
          ("key", Json.str (toText p.1)),
          ("metadata", Json.str (toText p.2.metadata))
        ]
        let ag := rows.all fun (p : Bytes × Provenance.Variant) =>
          let keyReq : Authz.Request := ⟨domain, Authz.catalogReadPath ns p.1, .read⟩
          let keyPoss := symbolicSign readerPk (symbolicAuthScheme.encode (.request tok.lastSignature keyReq))
          Provenance.authorizedSelect symbolicHash env tok keyPoss manifest l1
            Wal.Budget.standard [] snap (some ts) [] (fun _ => []) [] (fun _ => none) sel ns p.1 == some p.2
        let nr := rows.all fun (p : Bytes × Provenance.Variant) => !Provenance.isRecalled rs p.2
        (rj, ag, nr)
    return Json.mkObj [
      ("fullScanCount", toJson fullScan.length),
      ("hotcacheParity", Json.bool (hcScan == some fullScan)),
      ("shardCount", toJson hc.shards.length),
      ("overlappingShardCount", toJson (hc.shards.filter fun z => Multimap.ZoneShardMeta.overlapsPrefix z ns keyPrefix).length),
      ("authorizedRows", Json.arr rowsJson.toArray),
      ("agreesWithAuthorizedSelect", Json.bool agreesAll),
      ("noRecalledReturned", Json.bool noRecalled),
      ("forgedSnapshotRejected", Json.bool forgedRes.isNone),
      ("staleTimestampRejected", Json.bool missingTsRes.isNone)
    ]
  | "microBatchEquiv" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let now ← optFieldAs? (α := Nat) j "now" 1000
    let maxEntries ← optFieldAs? (α := Nat) j "maxEntries" 3
    let maxBytes ← optFieldAs? (α := Nat) j "maxBytes" 65536
    let longKeyLen ← optFieldAs? (α := Nat) j "longKeyLen" 1500
    let writer := utf8 "batch-w1"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let wTok := mkTestToken "issuer-secret" "batch-w1-secret" writer (now + 5000) domain
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "gateway")]
    let longKey := List.replicate longKeyLen (0x61 : UInt8)
    let e1 : Wal.WalEntry := {
      ns := ascii "actions", key := longKey,
      contentId := mkDigest "obj-long", metadata := utf8 "long-key-entry", attestedAt := now - 5
    }
    let e2 : Wal.WalEntry := {
      ns := ascii "actions", key := utf8 "v1/linux-build-2",
      contentId := mkDigest "obj-2", metadata := utf8 "entry-2", attestedAt := now - 3
    }
    let e3 : Wal.WalEntry := {
      ns := ascii "actions", key := utf8 "v1/linux-build-3",
      contentId := mkDigest "obj-3", metadata := utf8 "entry-3", attestedAt := now - 1
    }
    let dpA := (mkDigest "dp-a", defaultNonce16)
    let dpB := (mkDigest "dp-b", defaultNonce16)
    let mb0 := Wal.MicroBatch.empty maxEntries maxBytes
    let mb1 := mb0.stageEntry e1 [dpA]
    let mb2 := mb1.stageEntry e2 [dpA, dpB]
    let mb3 := mb2.stageEntry e3 [dpB]
    let batchedSeg := mb3.flushSegment symbolicSigScheme defaultCatalogId domain writer
      1 Wal.genesisHash 0 wTok (utf8 "batch-w1-secret")
    let psBatched : Wal.PulledSegment := ⟨batchedSeg, 1, now⟩
    let batchedValid := Wal.validateSegment symbolicSigScheme symbolicAuthScheme [issuerPk]
      Wal.Budget.standard defaultCatalogId domain psBatched
    let batchedOverlay := Multimap.overlayAttributed symbolicHash symbolicAuthScheme []
      (Wal.attributeSegment psBatched)
    let singleSegs := Multimap.singleEntrySegments symbolicSigScheme defaultCatalogId domain writer
      1 Wal.genesisHash 0 wTok (utf8 "batch-w1-secret") now mb3.entries
    let singleOverlay := Multimap.overlayAttributed symbolicHash symbolicAuthScheme []
      (singleSegs.flatMap Wal.attributeSegment)
    return Json.mkObj [
      ("budgetMaxKeyBytes", toJson Wal.Budget.standard.maxKeyBytes),
      ("shouldFlushAfter1", Json.bool mb1.shouldFlush),
      ("shouldFlushAfter3", Json.bool mb3.shouldFlush),
      ("dedupedDeltaPackCount", toJson batchedSeg.header.deltaPacks.length),
      ("deltaPacksDistinct", Json.bool (Wal.deltaPacksDistinct batchedSeg.header.deltaPacks)),
      ("batchedSegmentValid", Json.bool batchedValid),
      ("batchedEntryCount", toJson batchedSeg.entries.length),
      ("singleSegmentCount", toJson singleSegs.length),
      ("overlayExactMatch", Json.bool (batchedOverlay == singleOverlay))
    ]
  | "compactionRetention" =>
    let now ← optFieldAs? (α := Nat) j "now" 1000
    let ttl ← optFieldAs? (α := Nat) j "ttl" 300
    let quotaBytes ← optFieldAs? (α := Nat) j "quotaBytes" 250
    let mkV (ns key idTag meta_ : String) (attestedAt : Nat) : Provenance.Variant := {
      ns := utf8 ns, key := utf8 key, variantId := mkDigest idTag,
      contentId := mkDigest ("c-" ++ idTag), unsignedPayloadHash := mkDigest ("u-" ++ idTag),
      writerTokenId := mkDigest "tok-1", rawSignature := [], labels := [],
      attestedAt := attestedAt, metadata := utf8 meta_
    }
    -- 5 variants in "cas" (each 100 bytes):
    -- vRecalled: attestedAt=950 (fresh, protected, touched), BUT recalled -> MUST drop!
    -- vProt: attestedAt=100 (old, past TTL), protectedByLive -> MUST survive!
    -- vTouched: attestedAt=500 (past attestedAt+300=800), touched at 920 -> TTL extended (920+300=1220>1000) & newer LRU -> survives!
    -- vOldestUnprot: attestedAt=750 (within TTL, untouched) -> evicted FIRST by LRU quota (750 < 850 < 920)!
    -- vMidUnprot: attestedAt=850 (within TTL, untouched) -> evicted SECOND by LRU quota to fit 250B (vProt=100 + vTouched=100 = 200 <= 250)!
    let vRecalled := mkV "cas" "blob-recalled" "v-rec" "recalled" 950
    let vProt := mkV "cas" "blob-prot" "v-prot" "protected" 100
    let vTouched := mkV "cas" "blob-touched" "v-touch" "touched" 500
    let vOldest := mkV "cas" "blob-oldest" "v-old" "oldest" 750
    let vMid := mkV "cas" "blob-mid" "v-mid" "mid" 850
    let variants := [vRecalled, vProt, vTouched, vOldest, vMid]
    let tRecalled : Multimap.Retention.AccessTouch := ⟨utf8 "cas", utf8 "blob-recalled", vRecalled.variantId, 990⟩
    let tTouched : Multimap.Retention.AccessTouch := ⟨utf8 "cas", utf8 "blob-touched", vTouched.variantId, 920⟩
    let tOrphan : Multimap.Retention.AccessTouch := ⟨utf8 "cas", utf8 "blob-gone", mkDigest "v-gone", 980⟩
    let allTouches := [tRecalled, tTouched, tOrphan]
    let droppedTouches := [tOrphan]
    let touchRoundtripOk :=
      Multimap.Retention.decodeAccessTouch (Multimap.Retention.encodeAccessTouch tTouched) == some tTouched
    let lostTouchSafeOk :=
      Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches droppedTouches) vTouched ≤
        Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches allTouches) vTouched
    let pol : Multimap.Retention.RetentionPolicy := {
      byNs := fun _ => { ttl := some ttl, quotaBytes := some quotaBytes }
      sizeOf := fun _ => 100
      protectedByLive := fun _ v => v.variantId == vProt.variantId || v.variantId == vRecalled.variantId
    }
    let recalls : Provenance.RecallSet :=
      ⟨[⟨.contentDigest vRecalled.contentId, utf8 "cve", 960⟩]⟩
    let plan := Multimap.Retention.planCompactionRetention pol recalls allTouches now variants
    let survBytes := Multimap.Retention.totalBytes pol.sizeOf plan.survivingVariants
    let noOrphanTouches := plan.survivingTouches.all fun t =>
      plan.survivingVariants.any fun v =>
        v.ns == t.targetNs && v.key == t.targetKey && v.variantId == t.targetVariantId
    -- 2-rank cascading unprotection check: rank-0 referrer ("ac") swept before rank-1 ("cas").
    let vRefExpired := mkV "ac" "act-old" "v-ref-old" "ref-expired" 100
    let vRefLive := mkV "ac" "act-live" "v-ref-live" "ref-live" 950
    let vDepCascaded := mkV "cas" "dep-old" "v-dep-old" "dep-cascaded" 100
    let vDepLive := mkV "cas" "dep-live" "v-dep-live" "dep-live" 100
    let cascadePol : Multimap.Retention.RetentionPolicy := {
      byNs := fun _ => { ttl := some ttl, quotaBytes := none }
      sizeOf := fun _ => 100
      protectedByLive := fun live v =>
        (v.variantId == vDepCascaded.variantId && live.any fun u => u.variantId == vRefExpired.variantId) ||
        (v.variantId == vDepLive.variantId && live.any fun u => u.variantId == vRefLive.variantId)
      nsRank := fun ns => if ns == ascii "ac" then 0 else 1
    }
    let cascadePlan := Multimap.Retention.planCompactionRetention cascadePol ⟨[]⟩ [] now
      [vRefExpired, vRefLive, vDepCascaded, vDepLive]
    let cascadeSurv := cascadePlan.survivingVariants.map fun v => toText v.metadata
    let cascadeEvict := cascadePlan.evictedVariants.map fun v => toText v.metadata
    return Json.mkObj [
      ("accessNamespaceValid", Json.bool (Wal.validCatalogNamespace Multimap.Retention.accessNamespace)),
      ("touchRoundtripOk", Json.bool touchRoundtripOk),
      ("lostTouchSafeOk", Json.bool lostTouchSafeOk),
      ("survivingMetadata", Json.arr (plan.survivingVariants.map fun v => Json.str (toText v.metadata)).toArray),
      ("evictedMetadata", Json.arr (plan.evictedVariants.map fun v => Json.str (toText v.metadata)).toArray),
      ("survivingBytes", toJson survBytes),
      ("withinQuota", Json.bool (decide (survBytes ≤ quotaBytes))),
      ("survivingTouchCount", toJson plan.survivingTouches.length),
      ("noOrphanTouches", Json.bool noOrphanTouches),
      ("cascadingUnprotectOk", Json.bool (cascadeSurv == ["ref-live", "dep-live"] && cascadeEvict == ["ref-expired", "dep-cascaded"])),
      ("cascadingSurviving", Json.arr (cascadeSurv.map Json.str).toArray),
      ("cascadingEvicted", Json.arr (cascadeEvict.map Json.str).toArray)
    ]
  | "tombstoneRetention" =>
    let now ← optFieldAs? (α := Nat) j "now" 1000
    let ttl ← optFieldAs? (α := Nat) j "ttl" 300
    let variantsJson ← j.getObjValAs? (List Json) "variants"
    let variants ← variantsJson.mapM parseVariant
    let mut prioMap : List (Bytes × Nat) := []
    for vj in variantsJson do
      let md := utf8 (← optFieldAs? (α := String) vj "metadata" "")
      let pr ← optFieldAs? (α := Nat) vj "priority" 0
      prioMap := prioMap ++ [(md, pr)]
    let recalls ← (← optFieldAs? (α := (List Json)) j "recalls" []).mapM parseRecallEntry
    let protMeta := (← optFieldAs? (α := (List String)) j "protectedMetadata" []).map utf8
    let pol : Multimap.Retention.RetentionPolicy := {
      byNs := fun _ => { ttl := some ttl, quotaBytes := none }
      sizeOf := fun v => if v.kind == .tombstone then 0 else 100
      protectedByLive := fun _ v => protMeta.contains v.metadata
      evictionPriority := fun v => (prioMap.lookup v.metadata).getD 0
    }
    let plan := Multimap.Retention.planCompactionRetention pol ⟨recalls⟩ [] now variants
    let fpPlan := Multimap.Retention.planCompactionRetentionFixpoint pol ⟨recalls⟩ [] now variants
    return Json.mkObj [
      ("surviving", Json.arr (plan.survivingVariants.map fun v => Json.str (toText v.metadata)).toArray),
      ("evicted", Json.arr (plan.evictedVariants.map fun v => Json.str (toText v.metadata)).toArray),
      ("fixpointSurviving", Json.arr (fpPlan.survivingVariants.map fun v => Json.str (toText v.metadata)).toArray)
    ]
  | "packDir" =>
    let entriesJson ← j.getObjValAs? (List Json) "entries"
    let rawEntries : Multimap.PackDir ← entriesJson.mapM fun ej => do
      let objId := mkDigest (← ej.getObjValAs? String "object")
      let dom ← parseDomainStr (← optFieldAs? (α := String) ej "domain" "public")
      let packId := mkDigest (← ej.getObjValAs? String "pack")
      let nonce := utf8 (← optFieldAs? (α := String) ej "nonce" "0123456789abcdef")
      let offset ← ej.getObjValAs? Nat "offset"
      let length ← ej.getObjValAs? Nat "length"
      let entry : Multimap.PackDirEntry := ⟨.main dom packId nonce, offset, length⟩
      pure (objId, entry)
    let dir := Multimap.normalizePackDir rawEntries
    let shards := Multimap.prollyPackDirShards dir
    let root := Multimap.packDirTreeRoot dir
    let metas : List Multimap.PackDirShardMeta := shards.map fun (sm, _) => sm
    let fetchShard (sid : Digest) : Option Multimap.PackDir :=
      (shards.find? fun p => p.1.shardId == sid).map Prod.snd
    let indexEnc := Multimap.packDirIndexLayout.encode metas
    let indexRt := Multimap.packDirIndexLayout.decode indexEnc == some metas
    let shardsRt := shards.all fun (_, es) =>
      Multimap.packDirShardLayout.decode (Multimap.packDirShardLayout.encode es) == some es
    let man : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1,
      treeRoot := Multimap.multimapRoot [], packDirRoot := root,
      watermarks := [], recallRoot := (Provenance.RecallSet.mk []).root,
      compactorEpoch := 1, createdAt := 100
    }
    let badMan : Multimap.Manifest := { man with packDirRoot := mkDigest "forged-packdir-root" }
    let queryHit := mkDigest (← j.getObjValAs? String "queryHit")
    let queryMiss := mkDigest (← j.getObjValAs? String "queryMiss")
    let hitRes := Multimap.lookupPackDirShard root metas fetchShard queryHit
    let missRes := Multimap.lookupPackDirShard root metas fetchShard queryMiss
    let forgedShardRes := match shards with
      | [] => true
      | (sm, es) :: rest =>
        let tampered : List (Multimap.PackDirShardMeta × Multimap.PackDir) :=
          ({ sm with shardId := mkDigest "tampered-shard" }, es) :: rest
        Multimap.packDirIndexRootWith Blake3.hash256 (tampered.map Prod.fst) != root
    return Json.mkObj [
      ("entryCount", toJson dir.length),
      ("canonical", Json.bool (Multimap.packDirCanonical dir)),
      ("shardCount", toJson shards.length),
      ("indexRoundTrip", Json.bool indexRt),
      ("shardsRoundTrip", Json.bool shardsRt),
      ("manifestMatches", Json.bool (man.packDirMatches dir)),
      ("forgedManifestRejected", Json.bool (!badMan.packDirMatches dir)),
      ("forgedShardChangesRoot", Json.bool forgedShardRes),
      ("hitFound", Json.bool hitRes.isSome),
      ("hitMatchesDirect", Json.bool (hitRes == dir.lookup queryHit)),
      ("missAbsent", Json.bool missRes.isNone)
    ]
  | other => throw s!"unknown multimap op {other}"

/-! ## `provenance` command -/

private def runProvenance (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "op"
  match kind with
  | "quorum" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let now ← optFieldAs? (α := Nat) j "now" 1000
    let target : Provenance.DigestTarget := {
      catalogId := defaultCatalogId
      domain := domain
      ns := utf8 (← j.getObjValAs? String "ns")
      key := utf8 (← j.getObjValAs? String "key")
      contentId := mkDigest (← j.getObjValAs? String "content")
      closureDigest := (← optField? (α := String) j "closure").map mkDigest
    }
    let authSecrets ← j.getObjValAs? (List String) "authorizedEndorsers"
    let threshold ← j.getObjValAs? Nat "threshold"
    let labelKey := utf8 (← j.getObjValAs? String "labelKey")
    let labelValue := utf8 (← j.getObjValAs? String "labelValue")
    let policy : Provenance.QuorumPolicy := {
      labelKey := labelKey, labelValue := labelValue,
      authorizedEndorsers := authSecrets.map fun s => symbolicSigScheme.publicKey (utf8 s),
      threshold := threshold
    }
    let endsJson ← j.getObjValAs? (List Json) "endorsements"
    let mut endorsements : List Provenance.Endorsement := []
    for ej in endsJson do
      let secret ← ej.getObjValAs? String "signer"
      let pk := symbolicSigScheme.publicKey (utf8 secret)
      let exp? ← optField? (α := Nat) ej "expiresAt"
      let wrongContent ← optFieldAs? (α := Bool) ej "wrongContent" false
      let badSig ← optFieldAs? (α := Bool) ej "badSig" false
      let t := if wrongContent then { target with contentId := mkDigest "wrong-content" } else target
      let base : Provenance.Endorsement := ⟨t, labelKey, labelValue, exp?, pk, []⟩
      let sig := if badSig then List.replicate 64 0xAA else symbolicSign pk (Provenance.endorsementPreimage base)
      endorsements := endorsements ++ [{ base with signature := sig }]
    let derived := Provenance.deriveEndorsedLabels symbolicSigScheme now [policy] target endorsements
    return Json.mkObj [
      ("promoted", Json.bool (!derived.isEmpty)),
      ("labels", Json.arr (derived.map scopedLabelJson).toArray)
    ]
  | "routing" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let now ← j.getObjValAs? Nat "now"
    let minFreshness? ← optField? (α := Nat) j "minFreshness"
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId
      domain := domain
      sigScheme := symbolicSigScheme
      authScheme := symbolicAuthScheme
      issuers := [symbolicSigScheme.publicKey (utf8 "issuer")]
      snapshotKeys := [snapKey]
      tsKeys := [tsKey]
      now := now
      minFreshness := minFreshness?
    }
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let reqLocal ← (← optFieldAs? (α := (List Json)) j "requiredLocal" []).mapM parseScopedLabel
    let freshStr ← j.getObjValAs? String "freshness"
    let maxAge ← optFieldAs? (α := Nat) j "maxAge" 300
    let floorSeq ← optFieldAs? (α := Nat) j "localFloorSeq" 0
    let freshMode : Provenance.FreshnessMode ←
      match freshStr with
      | "strict" => pure (.strict maxAge)
      | "monotonic" => pure .monotonic
      | other => throw s!"unknown freshness mode {other}"
    let sel : Provenance.Selector := ⟨tiers, reqLocal, freshMode, floorSeq⟩
    let recalls ← (← optFieldAs? (α := (List Json)) j "recalls" []).mapM parseRecallEntry
    let snapSeq ← optFieldAs? (α := Nat) j "snapshotSeq" 1
    let snapSigner ← optFieldAs? (α := String) j "snapshotSigner" "snap-authority"
    let snapTamper ← optFieldAs? (α := Bool) j "tamperSnapshot" false
    let foreignStore ← optFieldAs? (α := Bool) j "foreignStore" false
    let snapStoreId := if foreignStore then foreignCatalogId else defaultCatalogId
    let snap := mkSignedSnapshot domain snapSeq (mkDigest "cat-root") ⟨recalls⟩ snapSigner snapTamper snapStoreId
    let tsOpt : Option Provenance.Timestamp ←
      match ← optField? (α := Json) j "timestamp" with
      | none => pure none
      | some tj => do
        let tsSeq ← optFieldAs? tj "snapshotSeq" snapSeq
        let issuedAt ← optFieldAs? tj "issuedAt" now
        let expiresAt ← optFieldAs? tj "expiresAt" (now + 300)
        let tsSigner ← optFieldAs? tj "signer" "ts-authority"
        let tamperTs ← optFieldAs? tj "tamperSig" false
        let wrongHash ← optFieldAs? tj "wrongHash" false
        let snapDig := if wrongHash then mkDigest "wrong-snap-digest" else snap.digest
        pure (some (mkSignedTimestamp domain tsSeq snapDig issuedAt expiresAt tsSigner tamperTs snapStoreId))
    let variants ← (← j.getObjValAs? (List Json) "variants").mapM parseVariant
    let qNs := utf8 (← optFieldAs? (α := String) j "queryNs" "nix")
    let qKey := utf8 (← j.getObjValAs? String "queryKey")
    let picked := Provenance.select env snap tsOpt variants sel qNs qKey
    let freshOk :=
      Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness &&
        Provenance.checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
          sel.freshness sel.localFloorSeq env.now snap tsOpt
    return Json.mkObj [
      ("freshOk", Json.bool freshOk),
      ("selectedVariant", match picked with | some v => Json.str (toText v.metadata) | none => Json.null),
      ("selectedContent", match picked with | some v => Json.str (toText (hexEncode v.contentId.bytes)) | none => Json.null)
    ]
  | "authorizedSelect" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let now ← j.getObjValAs? Nat "now"
    let minFreshness? ← optField? (α := Nat) j "minFreshness"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId
      domain := domain
      sigScheme := symbolicSigScheme
      authScheme := symbolicAuthScheme
      issuers := [issuerPk]
      snapshotKeys := [snapKey]
      tsKeys := [tsKey]
      now := now
      minFreshness := minFreshness?
    }
    let caveatJson? ← optField? (α := (List Json)) j "tokenProvenanceCaveat"
    let caveatReqs? ←
      match caveatJson? with
      | none => pure none
      | some cs => do
        let pairs ← cs.mapM fun cj => do
          return (utf8 (← cj.getObjValAs? String "qualifiedKey"), utf8 (← cj.getObjValAs? String "value"))
        pure (some pairs)
    let qNs := utf8 (← optFieldAs? (α := String) j "queryNs" "nix")
    let narrowRef ← optFieldAs? (α := Bool) j "narrowRefScope" false
    let catalogWildcard ← optFieldAs? (α := Bool) j "catalogWildcardGrant" false
    let grantPat : Authz.Pattern :=
      if narrowRef then ⟨[.literal (ascii "heads"), .literal (ascii "pr"), .literal (ascii "42")], false⟩
      else if catalogWildcard then ⟨[.literal (ascii "catalog")], true⟩
      else Authz.Pattern.everything
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reader-1") (now + 5000)
      domain qNs caveatReqs? grantPat
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let reqLocal ← (← optFieldAs? (α := (List Json)) j "requiredLocal" []).mapM parseScopedLabel
    let freshStr ← j.getObjValAs? String "freshness"
    let maxAge ← optFieldAs? (α := Nat) j "maxAge" 300
    let freshMode : Provenance.FreshnessMode ←
      match freshStr with
      | "strict" => pure (.strict maxAge)
      | "monotonic" => pure .monotonic
      | other => throw s!"unknown freshness mode {other}"
    let sel : Provenance.Selector := ⟨tiers, reqLocal, freshMode, 0⟩
    let l1Recs ← (← optFieldAs? (α := (List Json)) j "l1Records" []).mapM parseRecord
    let l1 := Multimap.normalize l1Recs
    let recalls ← (← optFieldAs? (α := (List Json)) j "recalls" []).mapM parseRecallEntry
    let rs : Provenance.RecallSet := ⟨recalls⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := domain, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-1", watermarks := [],
      recallRoot := rs.root, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let tsOpt :=
      if freshStr == "strict" then
        some (mkSignedTimestamp domain 1 snap.digest now (now + 100) "ts-authority")
      else none
    let dupWriter ← optFieldAs? (α := Bool) j "duplicateWriterEquivocation" false
    let writer := utf8 "w1"
    let wTok := mkTestToken "issuer-secret" "w1-secret" writer (now + 5000) domain
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "hydra")]
    let walNs := utf8 (← optFieldAs? (α := String) j "walEntryNs" "nix")
    let walEntryA : Wal.WalEntry := {
      ns := walNs, key := utf8 "pkg-a",
      contentId := mkDigest "wal-a", metadata := utf8 "from-wal-a", attestedAt := now
    }
    let walEntryB : Wal.WalEntry := {
      ns := walNs, key := utf8 "pkg-a",
      contentId := mkDigest "wal-b", metadata := utf8 "from-wal-b", attestedAt := now + 1
    }
    let segA := mkSignedWalSegment domain writer 1 Wal.genesisHash wTok "w1-secret" [walEntryA]
    let segB := mkSignedWalSegment domain writer 1 Wal.genesisHash wTok "w1-secret" [walEntryB]
    let pulledByWriter : List (Bytes × List Wal.ListedWalObject) :=
      if dupWriter then
        [(writer, [⟨1, some ⟨segA, 1, now⟩⟩]), (writer, [⟨1, some ⟨segB, 1, now⟩⟩])]
      else
        [(writer, [⟨1, some ⟨segA, 1, now⟩⟩])]
    let qKey := utf8 (← j.getObjValAs? String "queryKey")
    let policiesJson ← optFieldAs? j "quorumPolicies" ([] : List Json)
    let policies ← policiesJson.mapM fun pj => do
      let lk := utf8 (← pj.getObjValAs? String "labelKey")
      let lv := utf8 (← pj.getObjValAs? String "labelValue")
      let authSecrets ← pj.getObjValAs? (List String) "authorizedEndorsers"
      let authPks := authSecrets.map fun s => symbolicSigScheme.publicKey (utf8 s)
      let thresh ← pj.getObjValAs? Nat "threshold"
      return (⟨lk, lv, authPks, thresh⟩ : Provenance.QuorumPolicy)
    let endsJson ← optFieldAs? j "endorsements" ([] : List Json)
    let endorsements ← endsJson.mapM fun ej => do
      let secret ← ej.getObjValAs? String "signer"
      let pk := symbolicSigScheme.publicKey (utf8 secret)
      let lk := utf8 (← ej.getObjValAs? String "labelKey")
      let lv := utf8 (← ej.getObjValAs? String "labelValue")
      let exp? ← optField? (α := Nat) ej "expiresAt"
      let tNs := utf8 (← optFieldAs? ej "ns" (toText walEntryA.ns))
      let tKey := utf8 (← optFieldAs? ej "key" (toText walEntryA.key))
      let tContent := mkDigest (← optFieldAs? ej "content" "wal-a")
      let target : Provenance.DigestTarget :=
        ⟨defaultCatalogId, domain, tNs, tKey, tContent, none⟩
      let base : Provenance.Endorsement := ⟨target, lk, lv, exp?, pk, []⟩
      let sig := symbolicSign pk (Provenance.endorsementPreimage base)
      return { base with signature := sig }
    let localJson ← optFieldAs? j "localLabels" ([] : List Json)
    let localPairs ← localJson.mapM fun lj => do
      return (utf8 (← lj.getObjValAs? String "key"), utf8 (← lj.getObjValAs? String "value"))
    let picked := Provenance.authorizedSelect symbolicHash env tok poss manifest l1
      Wal.Budget.standard pulledByWriter snap tsOpt policies (fun _ => localPairs) endorsements
      (fun _ => none) sel qNs qKey
    let authzOk := Authz.authorize env.authScheme env.issuers env.now tok
      ⟨env.domain, some (Provenance.catalogRefPath qNs), .read⟩ poss
    return Json.mkObj [
      ("queryNsValid", Json.bool (Wal.validCatalogNamespace qNs)),
      ("authzAllowed", Json.bool authzOk),
      ("tokenAdmittedSelector", Json.bool (Provenance.selectorAdmittedByToken tok sel)),
      ("freshnessPolicyOk", Json.bool (Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness)),
      ("writersDistinct", Json.bool (Provenance.writersDistinct pulledByWriter)),
      ("selectedMetadata", match picked with | some v => Json.str (toText v.metadata) | none => Json.null)
    ]
  | "hotcacheAuthorizedEquiv" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := domain, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let qNs := utf8 (← optFieldAs? (α := String) j "queryNs" "nix")
    let qKey := utf8 (← j.getObjValAs? String "queryKey")
    let l1WinsKey := utf8 (← optFieldAs? (α := String) j "l1WinsKey" "pkg-l1-only")
    let fpKey := utf8 (← optFieldAs? (α := String) j "bloomFpKey" "pkg-absent-fp")
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reader-1") (now + 5000)
      domain qNs none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let l1Recs ← (← optFieldAs? (α := (List Json)) j "l1Records" []).mapM parseRecord
    let l1 := Multimap.normalize l1Recs
    let (hc, extShards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 64 1
    let fetchShard := Multimap.shardStoreOf extShards
    let forgedHc : Multimap.Hotcache := { hc with bloom := List.replicate 64 false }
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := domain, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-1", watermarks := [], recallRoot := rs.root,
      hotcacheHash := Multimap.hotcacheDigest hc, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    -- 1-bit Bloom Hotcache forces guaranteed Bloom false positive on absent `fpKey`
    let (hcFp, extShardsFp) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 1 1
    let manFp : Multimap.Manifest := { manifest with hotcacheHash := Multimap.hotcacheDigest hcFp }
    let snapFp := mkSignedSnapshotForManifest manFp rs "snap-authority"
    let writer := utf8 "w1"
    let wTok := mkTestToken "issuer-secret" "w1-secret" writer (now + 5000) domain
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "hydra")]
    let walEntry : Wal.WalEntry := {
      ns := qNs, key := qKey,
      contentId := mkDigest "wal-fast", metadata := utf8 "from-wal-fast", attestedAt := now + 10
    }
    let seg := mkSignedWalSegment domain writer 1 Wal.genesisHash wTok "w1-secret" [walEntry]
    let includeWal ← optFieldAs? (α := Bool) j "includeWal" true
    let pulled : List (Bytes × List Wal.ListedWalObject) :=
      if includeWal then [(writer, [⟨1, some ⟨seg, 1, now⟩⟩])] else []
    let fullRes := Provenance.authorizedSelect symbolicHash env tok poss manifest l1
      Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none) sel qNs qKey
    let hcRes := Provenance.hotcacheAuthorizedSelect symbolicHash env tok poss manifest hc fetchShard
      Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none) sel qNs qKey
    let fullL1Win := Provenance.authorizedSelect symbolicHash env tok poss manifest l1
      Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none) sel qNs l1WinsKey
    let hcL1Win := Provenance.hotcacheAuthorizedSelect symbolicHash env tok poss manifest hc fetchShard
      Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none) sel qNs l1WinsKey
    let missingShardRes := Provenance.hotcacheAuthorizedSelect symbolicHash env tok poss manifest hc
      (fun _ => none) Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      sel qNs l1WinsKey
    let forgedRes := Provenance.hotcacheAuthorizedSelect symbolicHash env tok poss manifest forgedHc
      fetchShard Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none) sel qNs qKey
    let fullFp := Provenance.authorizedSelect symbolicHash env tok poss manFp l1
      Wal.Budget.standard [] snapFp none [] (fun _ => []) [] (fun _ => none) sel qNs fpKey
    let hcFpRes := Provenance.hotcacheAuthorizedSelect symbolicHash env tok poss manFp hcFp
      (Multimap.shardStoreOf extShardsFp) Wal.Budget.standard [] snapFp none [] (fun _ => []) []
      (fun _ => none) sel qNs fpKey
    return Json.mkObj [
      ("shardCount", toJson extShards.length),
      ("fullMetadata", match fullRes with | some v => Json.str (toText v.metadata) | none => Json.null),
      ("hotcacheMetadata", match hcRes with | some v => Json.str (toText v.metadata) | none => Json.null),
      ("equiv", Json.bool (fullRes == hcRes)),
      ("l1WinMetadata", match hcL1Win with | some v => Json.str (toText v.metadata) | none => Json.null),
      ("l1WinEquiv", Json.bool (fullL1Win == hcL1Win)),
      ("missingShardRejected", Json.bool missingShardRes.isNone),
      ("bloomFalsePositiveTriggered", Json.bool (Multimap.bloomTest hcFp.bloomBits hcFp.bloom qNs fpKey)),
      ("bloomFalsePositiveEquiv", Json.bool (fullFp == hcFpRes && hcFpRes.isNone)),
      ("forgedRejected", Json.bool forgedRes.isNone)
    ]
  | "antiResurrection" =>
    let recalls ← (← j.getObjValAs? (List Json) "recalls").mapM parseRecallEntry
    let l1Vars ← (← optFieldAs? (α := (List Json)) j "l1Variants" []).mapM parseVariant
    let walVars ← (← optFieldAs? (α := (List Json)) j "walVariants" []).mapM parseVariant
    let now ← optFieldAs? (α := Nat) j "now" 100000
    let listLag ← optFieldAs? (α := Nat) j "listLag" 3600
    let grace ← optFieldAs? (α := Nat) j "grace" (24 * 3600)
    let probe ← parseVariant (← j.getObjVal? "probe")
    let rs : Provenance.RecallSet := ⟨recalls⟩
    let drain : Provenance.DrainState := ⟨l1Vars, walVars, now, listLag, grace⟩
    let pruned := Provenance.pruneRecalls rs drain
    let malleated := Provenance.isRecalled pruned { probe with rawSignature := utf8 "mutated-sig" }
    return Json.mkObj [
      ("recalledBefore", Json.bool (Provenance.isRecalled rs probe)),
      ("recalledAfterPrune", Json.bool (Provenance.isRecalled pruned probe)),
      ("malleabilityImmune", Json.bool (malleated == Provenance.isRecalled pruned probe)),
      ("remainingRecalls", toJson pruned.entries.length)
    ]
  | "layoutRoundtrip" =>
    let domain ← parseDomainStr (← j.getObjValAs? String "domain")
    let pk := symbolicSigScheme.publicKey (utf8 "end-secret")
    let target : Provenance.DigestTarget :=
      ⟨defaultCatalogId, domain, ascii "nix", utf8 "pkg", mkDigest "cid-1", some (mkDigest "clos-1")⟩
    let baseEnd : Provenance.Endorsement :=
      ⟨target, ascii "promoted", ascii "prod", some 9999, pk, []⟩
    let endors : Provenance.Endorsement :=
      { baseEnd with signature := symbolicSign pk (Provenance.endorsementPreimage baseEnd) }
    let recEntry : Provenance.RecallEntry :=
      ⟨.tokenId (mkDigest "tok-9") 5000, utf8 "leaked", 1200⟩
    let snap := mkSignedSnapshot domain 4 (mkDigest "root-4") ⟨[recEntry]⟩ "snap-authority"
    let ts := mkSignedTimestamp domain 4 snap.digest 1000 1300 "ts-authority"
    let badTs := mkSignedTimestamp domain 4 snap.digest 2000 1000 "ts-authority"
    return Json.mkObj [
      ("endorsementOk", Json.bool (Provenance.decodeEndorsement (Provenance.encodeEndorsement endors) == some endors)),
      ("recallEntryOk", Json.bool (Provenance.decodeRecallEntry (Provenance.encodeRecallEntry recEntry) == some recEntry)),
      ("snapshotOk", Json.bool (Provenance.decodeSnapshot (Provenance.encodeSnapshot snap) == some snap)),
      ("timestampOk", Json.bool (Provenance.decodeTimestamp (Provenance.encodeTimestamp ts) == some ts)),
      ("invertedTimestampRejected", Json.bool (Provenance.decodeTimestamp (Provenance.encodeTimestamp badTs)).isNone)
    ]
  | "singleBadWriterNonDos" =>
    let domain ← parseDomainStr (← optFieldAs? (α := String) j "domain" "public")
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := domain, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let qNs := ascii "nix"
    let qKey := utf8 "pkg-a"
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reader-1") (now + 5000)
      domain qNs none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let l1 : Multimap.Multimap := []
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := domain, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-nondos", watermarks := [],
      recallRoot := rs.root, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let goodWriter := utf8 "w-good"
    let badWriter := utf8 "w-bad"
    let goodTok := mkTestToken "issuer-secret" "wgood-secret" goodWriter (now + 5000) domain
      ⟨[.literal (ascii "wal"), .literal goodWriter], false⟩ [(ascii "builder", ascii "hydra")]
    let badTok := mkTestToken "issuer-secret" "wbad-secret" badWriter (now + 5000) domain
      ⟨[.literal (ascii "wal"), .literal badWriter], false⟩ [(ascii "builder", ascii "hydra")]
    let goodEntry : Wal.WalEntry := {
      ns := qNs, key := qKey, contentId := mkDigest "good-cid",
      metadata := utf8 "from-honest-writer", attestedAt := now + 1
    }
    let badEntry5 : Wal.WalEntry := {
      ns := qNs, key := qKey, contentId := mkDigest "bad-cid",
      metadata := utf8 "from-bad-writer", attestedAt := now + 50
    }
    let goodSeg := mkSignedWalSegment domain goodWriter 1 Wal.genesisHash goodTok "wgood-secret" [goodEntry]
    let badGapSeg := mkSignedWalSegment domain badWriter 5 (mkDigest "missing-prev") badTok "wbad-secret" [badEntry5]
    let pulledWithCorrupt : List (Bytes × List Wal.ListedWalObject) := [
      (badWriter, [⟨1, none⟩, ⟨2, some ⟨badGapSeg, 2, now⟩⟩]),
      (goodWriter, [⟨1, some ⟨goodSeg, 1, now⟩⟩])
    ]
    let pulledWithGap : List (Bytes × List Wal.ListedWalObject) := [
      (badWriter, [⟨5, some ⟨badGapSeg, 5, now⟩⟩]),
      (goodWriter, [⟨1, some ⟨goodSeg, 1, now⟩⟩])
    ]
    let resCorruptFirst := Provenance.authorizedSelect symbolicHash env tok poss manifest l1
      Wal.Budget.standard pulledWithCorrupt snap none [] (fun _ => []) [] (fun _ => none) sel qNs qKey false
    let resGapFirst := Provenance.authorizedSelect symbolicHash env tok poss manifest l1
      Wal.Budget.standard pulledWithGap snap none [] (fun _ => []) [] (fun _ => none) sel qNs qKey false
    let resGapReloaded := Provenance.authorizedSelect symbolicHash env tok poss manifest l1
      Wal.Budget.standard pulledWithGap snap none [] (fun _ => []) [] (fun _ => none) sel qNs qKey true
    let metaJson (r : Option Provenance.Variant) : Json :=
      match r with | some v => Json.str (toText v.metadata) | none => Json.null
    return Json.mkObj [
      ("corruptBadWriterQuarantinedMetadata", metaJson resCorruptFirst),
      ("gapFirstPassTriggersReload", Json.bool resGapFirst.isNone),
      ("gapAfterReloadQuarantinedMetadata", metaJson resGapReloaded)
    ]
  | other => throw s!"unknown provenance op {other}"

/-! ## `catalog` command (Nix & REAPI projections) -/

private def joinBytes (sep : Bytes) : List Bytes → Bytes
  | [] => []
  | [x] => x
  | x :: rest => x ++ sep ++ joinBytes sep rest

private def mkValidNarinfo (storeDir : Bytes) (sp : Nix.StorePath) (nar : Bytes)
    (refBases : List Bytes) : Bytes :=
  let sha := Nix.Base32.encode (Sha256.hash nar)
  let baseLines : List (Bytes × Bytes) := [
    (ascii "StorePath", storeDir ++ [0x2F] ++ sp.base),
    (ascii "URL", ascii "nar/" ++ sha ++ ascii ".nar"),
    (ascii "Compression", ascii "none"),
    (ascii "NarHash", ascii "sha256:" ++ sha),
    (ascii "NarSize", Mount.decimal nar.length)
  ]
  let refLine :=
    if refBases.isEmpty then []
    else [(ascii "References", joinBytes [0x20] refBases)]
  Nix.Narinfo.render (baseLines ++ refLine)

private def parseDigestAlg : String → Except String Cache.Reapi.DigestAlg
  | "blake3" => pure .blake3
  | "sha256" => pure .sha256
  | other => throw s!"unknown digest algorithm {other}"

private def runCatalog (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "op"
  match kind with
  | "nixClosure" =>
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [], snapshotKeys := [snapKey], tsKeys := [tsKey],
      now := 1000
    }
    let cfg : Nix.Catalog.Config := {
      storeDir := Nix.StorePath.defaultStoreDir, priority := 40, allowDangling := false
    }
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let recalls ← (← optFieldAs? (α := (List Json)) j "recalls" []).mapM parseRecallEntry
    let snap := mkSignedSnapshot .public 1 (mkDigest "nix-root") ⟨recalls⟩ "snap-authority"
    let bindingsJson ← j.getObjValAs? (List Json) "bindings"
    let mut bindings : List Nix.Catalog.NixBinding := []
    let mut narMap : List (Digest × Bytes) := []
    let mut variantNames : List (Digest × String) := []
    for bj in bindingsJson do
      let hashStr ← bj.getObjValAs? String "hash"
      let nameStr ← bj.getObjValAs? String "name"
      let payloadStr ← bj.getObjValAs? String "payload"
      let sp : Nix.StorePath := ⟨utf8 hashStr, utf8 nameStr⟩
      let narBytes := mkSingleFileNar payloadStr
      let narDig : Digest := Nix.Catalog.narContentId narBytes
      let refsJson ← optFieldAs? (α := (List Json)) bj "refs" []
      let mut refs : List (Nix.StorePath × Digest) := []
      let mut refBases : List Bytes := []
      for rj in refsJson do
        let rh ← rj.getObjValAs? String "hash"
        let rname ← rj.getObjValAs? String "name"
        let rSp : Nix.StorePath := ⟨utf8 rh, utf8 rname⟩
        let rPayload ← rj.getObjValAs? String "narPayload"
        let rNar := mkSingleFileNar rPayload
        refs := refs ++ [(rSp, Nix.Catalog.narContentId rNar)]
        refBases := refBases ++ [rSp.base]
      let narinfo := mkValidNarinfo cfg.storeDir sp narBytes refBases
      let labs ← (← optFieldAs? (α := (List Json)) bj "labels" []).mapM parseScopedLabel
      let attested ← optFieldAs? (α := Nat) bj "attestedAt" 100
      let varName ← bj.getObjValAs? String "variant"
      let kindStr ← optFieldAs? (α := String) bj "kind" "live"
      let vKind : EntryKind ← match kindStr with
        | "live" => pure .live
        | "tombstone" => pure .tombstone
        | other => throw s!"unknown entry kind {other}"
      let vid := mkDigest varName
      let metaDig := Nix.Catalog.nixBindingMetadataDigest sp narinfo refs
      let v : Provenance.Variant := ⟨Nix.Catalog.nixNamespace, sp.hash, vid, narDig, narDig,
        mkDigest "tok", utf8 "sig", labs, attested, metaDig, vKind⟩
      bindings := bindings ++ [⟨sp, narDig, narBytes.length, refs, narinfo, v⟩]
      narMap := (narDig, narBytes) :: narMap
      variantNames := (vid, varName) :: variantNames
    let roots := (← j.getObjValAs? (List String) "roots").map utf8
    let fuel ← optFieldAs? (α := Nat) j "fuel" (roots.length + Nix.Catalog.totalEdges bindings)
    match Nix.Catalog.canonicalizeClosure cfg env snap none bindings sel fuel roots with
    | .ok closure =>
      let narLookup (d : Digest) : Option Bytes := (narMap.find? fun p => p.1 == d).map Prod.snd
      let contentStore : Nix.Catalog.Content := {
        write bs := .inline ⟨bs⟩
        read ref :=
          match ref with
          | .inline d => some d.bytes
          | .chunked _ => none
        round _ := rfl
      }
      let built := Nix.Catalog.buildCacheTree cfg contentStore narLookup closure
      let storeCount := match built with | some tree => (Nix.Catalog.storeEntries tree).length | none => 0
      let infoCount := match built with | some tree => (Nix.Catalog.infoEntries tree).length | none => 0
      let labelOf (vid : Digest) : String :=
        match variantNames.find? fun p => p.1 == vid with
        | some (_, nm) => nm
        | none => toText (hexEncode vid.bytes)
      return Json.mkObj [
        ("status", Json.str "ok"),
        ("closureSize", toJson closure.length),
        ("variants", Json.arr (closure.map fun p => Json.str (labelOf p.2.variant.variantId)).toArray),
        ("cacheTreeBuilt", Json.bool built.isSome),
        ("storeEntryCount", toJson storeCount),
        ("narinfoCount", toJson infoCount)
      ]
    | .error err =>
      let errStr := match err with
        | .missing h => s!"missing:{toText h}"
        | .pinMismatch h _ _ => s!"pinMismatch:{toText h}"
        | .conflict h _ _ => s!"conflict:{toText h}"
        | .fuelExhausted => "fuelExhausted"
        | .unauthorized => "unauthorized"
      return Json.mkObj [
        ("status", Json.str "error"),
        ("error", Json.str errStr)
      ]
  | "authorizedNixClosure" =>
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let cfg : Nix.Catalog.Config := {
      storeDir := Nix.StorePath.defaultStoreDir, priority := 40, allowDangling := false
    }
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "nix-reader") (now + 5000)
      .public Nix.Catalog.nixNamespace none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let sp : Nix.StorePath := ⟨utf8 "0000000000000000000000000000000a", utf8 "app"⟩
    let narBytes := mkSingleFileNar "authorized-app-bytes"
    let narDig : Digest := Nix.Catalog.narContentId narBytes
    let narinfo := mkValidNarinfo cfg.storeDir sp narBytes []
    let metaDig := Nix.Catalog.nixBindingMetadataDigest sp narinfo []
    let recItem : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, sp.hash, mkDigest "nix-v1"⟩,
       ⟨narDig, narDig, mkDigest "tok", metaDig, [(ascii "builder", ascii "hydra")], 100, .live⟩⟩
    let l1 := Multimap.normalize [recItem]
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-nix", watermarks := [],
      recallRoot := rs.root, compactorEpoch := 1, createdAt := 100
    }
    let tamperSnap ← optFieldAs? (α := Bool) j "tamperSnapshot" false
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority" tamperSnap
    let roots := (← j.getObjValAs? (List String) "roots").map utf8
    let decodeNix (_ : Multimap.Record) (v : Provenance.Variant) : Option Nix.Catalog.NixBinding :=
      if v.key == sp.hash then some ⟨sp, narDig, narBytes.length, [], narinfo, v⟩ else none
    match Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env tok poss manifest l1
        Wal.Budget.standard [] snap none [] (fun _ => []) [] (fun _ => none) decodeNix sel 8 roots with
    | .ok closure =>
      let contentStore : Nix.Catalog.Content := {
        write bs := .inline ⟨bs⟩
        read | .inline d => some d.bytes | .chunked _ => none
        round _ := rfl
      }
      let built := Nix.Catalog.buildCacheTree cfg contentStore
        (fun d => if d == narDig then some narBytes else none) closure
      return Json.mkObj [
        ("status", Json.str "ok"),
        ("closureSize", toJson closure.length),
        ("cacheTreeBuilt", Json.bool built.isSome)
      ]
    | .error err =>
      let errStr := match err with
        | .missing h => s!"missing:{toText h}"
        | .pinMismatch h _ _ => s!"pinMismatch:{toText h}"
        | .conflict h _ _ => s!"conflict:{toText h}"
        | .fuelExhausted => "fuelExhausted"
        | .unauthorized => "unauthorized"
      return Json.mkObj [
        ("status", Json.str "error"),
        ("error", Json.str errStr)
      ]
  | "hotcacheAuthorizedNixEquiv" =>
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let cfg : Nix.Catalog.Config := {
      storeDir := Nix.StorePath.defaultStoreDir, priority := 40, allowDangling := false
    }
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "nix-reader") (now + 5000)
      .public Nix.Catalog.nixNamespace none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    -- 2-node transitive closure: `app` (in L0 WAL!) -> pinned `lib-v1` (in L1 alongside newer `lib-v2`!)
    let spLib : Nix.StorePath := ⟨utf8 "0000000000000000000000000000000b", utf8 "lib"⟩
    let libNar1 := mkSingleFileNar "lib-v1-bytes"
    let libDig1 : Digest := Nix.Catalog.narContentId libNar1
    let libInfo1 := mkValidNarinfo cfg.storeDir spLib libNar1 []
    let libMeta1 := Nix.Catalog.nixBindingMetadataDigest spLib libInfo1 []
    let libNar2 := mkSingleFileNar "lib-v2-newer-bytes"
    let libDig2 : Digest := Nix.Catalog.narContentId libNar2
    let libInfo2 := mkValidNarinfo cfg.storeDir spLib libNar2 []
    let libMeta2 := Nix.Catalog.nixBindingMetadataDigest spLib libInfo2 []
    let spApp : Nix.StorePath := ⟨utf8 "0000000000000000000000000000000a", utf8 "app"⟩
    let appNar := mkSingleFileNar "hotcache-nix-app"
    let appDig : Digest := Nix.Catalog.narContentId appNar
    let appRefs : List (Nix.StorePath × Digest) := [(spLib, libDig1)]
    let appInfo := mkValidNarinfo cfg.storeDir spApp appNar [spLib.base]
    let appMeta := Nix.Catalog.nixBindingMetadataDigest spApp appInfo appRefs
    let recLib1 : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spLib.hash, mkDigest "lib-v1"⟩,
       ⟨libDig1, libDig1, mkDigest "tok", libMeta1, [(ascii "builder", ascii "hydra")], 100, .live⟩⟩
    let recLib2 : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spLib.hash, mkDigest "lib-v2"⟩,
       ⟨libDig2, libDig2, mkDigest "tok", libMeta2, [(ascii "builder", ascii "hydra")], 200, .live⟩⟩
    let otherItem : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, utf8 "0000000000000000000000000000000c", mkDigest "nix-other"⟩,
       ⟨mkDigest "other-nar", mkDigest "other-nar", mkDigest "tok", utf8 "other", [], 100, .live⟩⟩
    let l1 := Multimap.normalize [recLib1, recLib2, otherItem]
    let (hc, extShards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 64 1
    let fetchShard := Multimap.shardStoreOf extShards
    let forgedHc : Multimap.Hotcache := { hc with bloom := List.replicate 64 false }
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-nix", watermarks := [], recallRoot := rs.root,
      hotcacheHash := Multimap.hotcacheDigest hc, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let writer := utf8 "w-nix"
    let wTok := mkTestToken "issuer-secret" "wnix-secret" writer (now + 5000) .public
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "hydra")]
    let appEntry : Wal.WalEntry := {
      ns := Nix.Catalog.nixNamespace, key := spApp.hash,
      contentId := appDig, metadata := appMeta, attestedAt := now - 50
    }
    let seg := mkSignedWalSegment .public writer 1 Wal.genesisHash wTok "wnix-secret" [appEntry]
    let pulled : List (Bytes × List Wal.ListedWalObject) := [(writer, [⟨1, some ⟨seg, 1, now⟩⟩])]
    let roots := (← j.getObjValAs? (List String) "roots").map utf8
    let decodeNix (_ : Multimap.Record) (v : Provenance.Variant) : Option Nix.Catalog.NixBinding :=
      if v.key == spApp.hash && v.contentId == appDig then
        some ⟨spApp, appDig, appNar.length, appRefs, appInfo, v⟩
      else if v.key == spLib.hash && v.contentId == libDig1 then
        some ⟨spLib, libDig1, libNar1.length, [], libInfo1, v⟩
      else if v.key == spLib.hash && v.contentId == libDig2 then
        some ⟨spLib, libDig2, libNar2.length, [], libInfo2, v⟩
      else none
    let fullRes := Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env tok poss manifest l1
      Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none) decodeNix sel 8 roots
    let hcRes := Nix.Catalog.hotcacheAuthorizedCanonicalizeClosure symbolicHash cfg env tok poss
      manifest hc fetchShard Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeNix sel 8 roots
    let forgedRes := Nix.Catalog.hotcacheAuthorizedCanonicalizeClosure symbolicHash cfg env tok poss
      manifest forgedHc fetchShard Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeNix sel 8 roots
    let missingShardRes := Nix.Catalog.hotcacheAuthorizedCanonicalizeClosure symbolicHash cfg env tok poss
      manifest hc (fun _ => none) Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeNix sel 8 roots
    let okLen (r : Except Nix.Catalog.ClosureError Nix.Catalog.CanonicalClosure) : Json :=
      match r with | .ok c => toJson c.length | .error _ => Json.null
    let pinnedLibMatched : Bool :=
      match hcRes with
      | .ok c => c.any fun p => p.1 == spLib.hash && p.2.narHash == libDig1
      | .error _ => false
    let equivOk : Bool :=
      match fullRes, hcRes with
      | .ok a, .ok b => a == b
      | .error ea, .error eb => ea == eb
      | _, _ => false
    let isUnauth (r : Except Nix.Catalog.ClosureError Nix.Catalog.CanonicalClosure) : Bool :=
      match r with | .error .unauthorized => true | _ => false
    return Json.mkObj [
      ("fullClosureSize", okLen fullRes),
      ("hotcacheClosureSize", okLen hcRes),
      ("pinnedLibCoexistenceOk", Json.bool pinnedLibMatched),
      ("equiv", Json.bool equivOk),
      ("forgedUnauthorized", Json.bool (isUnauth forgedRes)),
      ("missingShardUnauthorized", Json.bool (isUnauth missingShardRes))
    ]
  | "hotcacheAuthorizedReapiEquiv" =>
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reapi-reader") (now + 5000)
      .public Cache.Reapi.reapiAcNamespace none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let action := Cache.Reapi.digestOf .blake3 (utf8 "build-action-hc")
    let otherAction := Cache.Reapi.digestOf .blake3 (utf8 "other-action-hc")
    let resBytesL1 := utf8 "action-result-l1-v1"
    let resBytesWal := utf8 "action-result-wal-v2"
    let resCidL1 := Cache.Reapi.actionResultContentId resBytesL1
    let resCidWal := Cache.Reapi.actionResultContentId resBytesWal
    let outFile := utf8 "compiled-hc.o"
    let outDir := utf8 "dir-root-hc"
    let outFileDig := Cache.Reapi.digestOf .blake3 outFile
    let outDirDig := Cache.Reapi.digestOf .blake3 outDir
    let cas : Cache.Reapi.Store := {
      blob alg h :=
        if alg == .blake3 && h == outFileDig.hash then some outFile
        else if alg == .blake3 && h == outDirDig.hash then some outDir
        else none
      result _ _ := none
    }
    let parseDir (bs : Bytes) : Option (List Cache.Reapi.BlobDigest × List Cache.Reapi.BlobDigest) :=
      if bs == outDir then some ([outFileDig], []) else none
    let recItem1 : Multimap.Record :=
      ⟨⟨Cache.Reapi.reapiAcNamespace, Cache.Reapi.actionKey action, mkDigest "ac-hc-v1"⟩,
       ⟨resCidL1, resCidL1, mkDigest "tok", resBytesL1, [(ascii "builder", ascii "ci")], 100, .live⟩⟩
    let recItem2 : Multimap.Record :=
      ⟨⟨Cache.Reapi.reapiAcNamespace, Cache.Reapi.actionKey otherAction, mkDigest "ac-other"⟩,
       ⟨resCidL1, resCidL1, mkDigest "tok", resBytesL1, [(ascii "builder", ascii "ci")], 100, .live⟩⟩
    let l1 := Multimap.normalize [recItem1, recItem2]
    let (hc, extShards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 64 1
    let fetchShard := Multimap.shardStoreOf extShards
    let forgedHc : Multimap.Hotcache := { hc with bloom := List.replicate 64 false }
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-reapi", watermarks := [], recallRoot := rs.root,
      hotcacheHash := Multimap.hotcacheDigest hc, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let writer := utf8 "w-reapi"
    let wTok := mkTestToken "issuer-secret" "wreapi-secret" writer (now + 5000) .public
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "ci")]
    let walEntry : Wal.WalEntry := {
      ns := Cache.Reapi.reapiAcNamespace, key := Cache.Reapi.actionKey action,
      contentId := resCidWal, metadata := resBytesWal, attestedAt := now - 50
    }
    let seg := mkSignedWalSegment .public writer 1 Wal.genesisHash wTok "wreapi-secret" [walEntry]
    let pulled : List (Bytes × List Wal.ListedWalObject) := [(writer, [⟨1, some ⟨seg, 1, now⟩⟩])]
    let decodeAction (_ : Multimap.Record) (v : Provenance.Variant) : Option Cache.Reapi.ActionBinding :=
      if v.key == Cache.Reapi.actionKey action then some ⟨action, v.metadata, v⟩ else none
    let fullRes := Cache.Reapi.authorizedSelectActionResultTransitive symbolicHash env
      tok poss manifest l1 Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    let hcRes := Cache.Reapi.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
      tok poss manifest hc fetchShard Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    let forgedRes := Cache.Reapi.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
      tok poss manifest forgedHc fetchShard Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    let missingShardRes := Cache.Reapi.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
      tok poss manifest hc (fun _ => none) Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    return Json.mkObj [
      ("shardCount", toJson extShards.length),
      ("fullResult", match fullRes with | some r => Json.str (toText r) | none => Json.null),
      ("hotcacheResult", match hcRes with | some r => Json.str (toText r) | none => Json.null),
      ("equiv", Json.bool (fullRes == hcRes)),
      ("forgedRejected", Json.bool forgedRes.isNone),
      ("missingShardRejected", Json.bool missingShardRes.isNone)
    ]
  | "reapiAc" =>
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [], snapshotKeys := [snapKey], tsKeys := [tsKey],
      now := 1000
    }
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let recalls ← (← optFieldAs? (α := (List Json)) j "recalls" []).mapM parseRecallEntry
    let snap := mkSignedSnapshot .public 1 (mkDigest "reapi-root") ⟨recalls⟩ "snap-authority"
    let defaultAlg ← parseDigestAlg (← optFieldAs? (α := String) j "alg" "blake3")
    let actionBytes := utf8 (← j.getObjValAs? String "actionPayload")
    let action := Cache.Reapi.digestOf defaultAlg actionBytes
    let casBlobsJson ← j.getObjValAs? (List Json) "casBlobs"
    let mut casList : List (Cache.Reapi.BlobDigest × Bytes × Option (List Cache.Reapi.BlobDigest × List Cache.Reapi.BlobDigest)) := []
    for cb in casBlobsJson do
      let blobAlg ← parseDigestAlg (← optFieldAs? (α := String) cb "alg"
        (match defaultAlg with | .blake3 => "blake3" | .sha256 => "sha256"))
      let payload := utf8 (← cb.getObjValAs? String "payload")
      let dig := Cache.Reapi.digestOf blobAlg payload
      let isCorrupt ← optFieldAs? (α := Bool) cb "corrupt" false
      let parsed? : Option (List Cache.Reapi.BlobDigest × List Cache.Reapi.BlobDigest) ←
        if isCorrupt then pure none
        else do
          let filePayloads ← optFieldAs? (α := (List String)) cb "files" []
          let subdirPayloads ←
            match ← optField? (α := (List String)) cb "subdirs" with
            | some ss => pure ss
            | none => optFieldAs? (α := (List String)) cb "children" []
          pure (some (filePayloads.map (fun fp => Cache.Reapi.digestOf blobAlg (utf8 fp)),
                subdirPayloads.map (fun sp => Cache.Reapi.digestOf blobAlg (utf8 sp))))
      casList := casList ++ [(dig, payload, parsed?)]
    let cas : Cache.Reapi.Store := {
      blob alg h :=
        match casList.find? fun t => t.1.alg == alg && t.1.hash == h with
        | some (_, bs, _) => some bs
        | none => none
      result _ _ := none
    }
    let parseDir (bs : Bytes) : Option (List Cache.Reapi.BlobDigest × List Cache.Reapi.BlobDigest) :=
      match casList.find? fun t => t.2.1 == bs with
      | some (_, _, p?) => p?
      | none => none
    let bindingsJson ← j.getObjValAs? (List Json) "bindings"
    let mut bindings : List Cache.Reapi.ActionBinding := []
    let mut outputsMap : List (Bytes × Option Cache.Reapi.ActionOutputs) := []
    for bj in bindingsJson do
      let resBytes := utf8 (← bj.getObjValAs? String "result")
      let bindAlg ← parseDigestAlg (← optFieldAs? (α := String) bj "alg"
        (match defaultAlg with | .blake3 => "blake3" | .sha256 => "sha256"))
      let corruptResult ← optFieldAs? (α := Bool) bj "corruptResult" false
      let directBlobs := (← optFieldAs? (α := (List String)) bj "directBlobs" []).map fun s =>
        Cache.Reapi.digestOf bindAlg (utf8 s)
      let outputTrees := (← optFieldAs? (α := (List String)) bj "outputTrees" []).map fun s =>
        Cache.Reapi.digestOf bindAlg (utf8 s)
      outputsMap := (resBytes, if corruptResult then none else some ⟨directBlobs, outputTrees⟩) :: outputsMap
      let labs ← (← optFieldAs? (α := (List Json)) bj "labels" []).mapM parseScopedLabel
      let attested ← optFieldAs? (α := Nat) bj "attestedAt" 100
      let vid := mkDigest (← bj.getObjValAs? String "variant")
      let kindStr ← optFieldAs? (α := String) bj "kind" "live"
      let vKind : EntryKind ← match kindStr with
        | "live" => pure .live
        | "tombstone" => pure .tombstone
        | other => throw s!"unknown entry kind {other}"
      let cid : Digest := Cache.Reapi.actionResultContentId resBytes
      let v : Provenance.Variant := ⟨Cache.Reapi.reapiAcNamespace,
        Cache.Reapi.actionKey action, vid, cid, cid, mkDigest "tok", utf8 "sig",
        labs, attested, resBytes, vKind⟩
      bindings := bindings ++ [⟨action, resBytes, v⟩]
    let direct (res : Bytes) : Option Cache.Reapi.ActionOutputs :=
      match outputsMap.find? fun p => p.1 == res with
      | some (_, o?) => o?
      | none => none
    let depth ← optFieldAs? (α := Nat) j "depth" 4
    let picked := Cache.Reapi.selectActionResultTransitive env snap none bindings sel
      direct parseDir depth cas action
    return Json.mkObj [
      ("selectedResult", match picked with | some r => Json.str (toText r) | none => Json.null)
    ]
  | "authorizedReapiAc" =>
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reapi-reader") (now + 5000)
      .public Cache.Reapi.reapiAcNamespace none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let action := Cache.Reapi.digestOf .blake3 (utf8 "build-action-1")
    let resBytes := utf8 "action-result-v1"
    let resCid := Cache.Reapi.actionResultContentId resBytes
    let outFile := utf8 "compiled.o"
    let outDir := utf8 "dir-root"
    let outFileDig := Cache.Reapi.digestOf .blake3 outFile
    let outDirDig := Cache.Reapi.digestOf .blake3 outDir
    let cas : Cache.Reapi.Store := {
      blob alg h :=
        if alg == .blake3 && h == outFileDig.hash then some outFile
        else if alg == .blake3 && h == outDirDig.hash then some outDir
        else none
      result _ _ := none
    }
    let parseDir (bs : Bytes) : Option (List Cache.Reapi.BlobDigest × List Cache.Reapi.BlobDigest) :=
      if bs == outDir then some ([outFileDig], []) else none
    let recItem : Multimap.Record :=
      ⟨⟨Cache.Reapi.reapiAcNamespace, Cache.Reapi.actionKey action, mkDigest "ac-v1"⟩,
       ⟨resCid, resCid, mkDigest "tok", resBytes,
        [(ascii "builder", ascii "ci")], 100, .live⟩⟩
    let l1 := Multimap.normalize [recItem]
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-reapi", watermarks := [],
      recallRoot := rs.root, compactorEpoch := 1, createdAt := 100
    }
    let tamperL1Root ← optFieldAs? (α := Bool) j "tamperL1Root" false
    let effectiveManifest :=
      if tamperL1Root then { manifest with treeRoot := mkDigest "wrong-tree-root" } else manifest
    let snap := mkSignedSnapshotForManifest effectiveManifest rs "snap-authority"
    let decodeAction (_ : Multimap.Record) (v : Provenance.Variant) : Option Cache.Reapi.ActionBinding :=
      if v.key == Cache.Reapi.actionKey action then some ⟨action, resBytes, v⟩ else none
    let picked := Cache.Reapi.authorizedSelectActionResultTransitive symbolicHash env
      tok poss effectiveManifest l1 Wal.Budget.standard [] snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    return Json.mkObj [
      ("selectedResult", match picked with | some r => Json.str (toText r) | none => Json.null)
    ]
  | "scrubbedRecallAndPinnedBarrier" =>
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      catalogId := defaultCatalogId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], now := now
    }
    let cfg : Nix.Catalog.Config := { storeDir := ascii "/nix/store", priority := 40, allowDangling := false }
    let t1 : Provenance.Tier := ⟨ascii "official", [⟨.origin, ascii "builder", ascii "official"⟩], 100, true, false⟩
    let t2 : Provenance.Tier := ⟨ascii "community", [⟨.origin, ascii "builder", ascii "community"⟩], 50, true, true⟩
    let sel : Provenance.Selector := ⟨[t1, t2], [], .monotonic, 0⟩
    -- 1. Nix scrubbed recalled Tier-1 blocks Tier-2 fallback (full + hotcache)
    let spLib : Nix.StorePath := ⟨utf8 "0000000000000000000000000000000b", utf8 "lib-1"⟩
    let libNar1 := mkSingleFileNar "lib-official-recalled"
    let libNar2 := mkSingleFileNar "lib-community-good"
    let libDig1 := Nix.Catalog.narContentId libNar1
    let libDig2 := Nix.Catalog.narContentId libNar2
    let libInfo2 := mkValidNarinfo cfg.storeDir spLib libNar2 []
    let libMeta2 := Nix.Catalog.nixBindingMetadataDigest spLib libInfo2 []
    let recNixT1Scrubbed : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spLib.hash, mkDigest "nix-t1-scrubbed"⟩,
       ⟨libDig1, libDig1, mkDigest "tok-t1", utf8 "SCRUBBED", [(ascii "builder", ascii "official")], 200, .live⟩⟩
    let recNixT2Good : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spLib.hash, mkDigest "nix-t2-good"⟩,
       ⟨libDig2, libDig2, mkDigest "tok-t2", libMeta2, [(ascii "builder", ascii "community")], 100, .live⟩⟩
    let l1Nix := Multimap.normalize [recNixT1Scrubbed, recNixT2Good]
    let (hcNix, shardsNix) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1Nix) l1Nix 64 2
    let rsNix : Provenance.RecallSet := ⟨[⟨.contentDigest libDig1, utf8 "cve-t1", 500⟩]⟩
    let manNix : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Nix,
      packDirRoot := mkDigest "pd-nix-scrub", watermarks := [], recallRoot := rsNix.root,
      hotcacheHash := Multimap.hotcacheDigest hcNix, compactorEpoch := 1, createdAt := 100
    }
    let snapNix := mkSignedSnapshotForManifest manNix rsNix "snap-authority"
    let (nixTok, nixPoss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "nix-r") (now + 5000)
      .public Nix.Catalog.nixNamespace none
    let decodeNix (_ : Multimap.Record) (v : Provenance.Variant) : Option Nix.Catalog.NixBinding :=
      if v.key == spLib.hash && v.contentId == libDig2 then
        some ⟨spLib, libDig2, libNar2.length, [], libInfo2, v⟩
      else none
    let nixFullRes := Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env nixTok nixPoss
      manNix l1Nix Wal.Budget.standard [] snapNix none [] (fun _ => []) [] (fun _ => none)
      decodeNix sel 8 [spLib.hash]
    let nixHcRes := Nix.Catalog.hotcacheAuthorizedCanonicalizeClosure symbolicHash cfg env nixTok nixPoss
      manNix hcNix (Multimap.shardStoreOf shardsNix) Wal.Budget.standard [] snapNix none
      [] (fun _ => []) [] (fun _ => none) decodeNix sel 8 [spLib.hash]
    -- 2. Nix pinned edge to Tier-2 realization STILL blocked by recalled Tier-1 realization
    let spApp : Nix.StorePath := ⟨utf8 "0000000000000000000000000000000a", utf8 "app-1"⟩
    let appNar := mkSingleFileNar "app-pinning-t2-lib"
    let appDig := Nix.Catalog.narContentId appNar
    let appInfo := mkValidNarinfo cfg.storeDir spApp appNar [spLib.base]
    let appMeta := Nix.Catalog.nixBindingMetadataDigest spApp appInfo [(spLib, libDig2)]
    let recApp : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spApp.hash, mkDigest "nix-app"⟩,
       ⟨appDig, appDig, mkDigest "tok-t1", appMeta, [(ascii "builder", ascii "official")], 300, .live⟩⟩
    let l1Pin := Multimap.normalize [recApp, recNixT1Scrubbed, recNixT2Good]
    let manPin : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Pin,
      packDirRoot := mkDigest "pd-nix-pin", watermarks := [], recallRoot := rsNix.root,
      compactorEpoch := 1, createdAt := 100
    }
    let snapPin := mkSignedSnapshotForManifest manPin rsNix "snap-authority"
    let decodePin (_ : Multimap.Record) (v : Provenance.Variant) : Option Nix.Catalog.NixBinding :=
      if v.key == spApp.hash && v.contentId == appDig then
        some ⟨spApp, appDig, appNar.length, [(spLib, libDig2)], appInfo, v⟩
      else if v.key == spLib.hash && v.contentId == libDig2 then
        some ⟨spLib, libDig2, libNar2.length, [], libInfo2, v⟩
      else none
    let nixPinnedRes := Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env nixTok nixPoss
      manPin l1Pin Wal.Budget.standard [] snapPin none [] (fun _ => []) [] (fun _ => none)
      decodePin sel 8 [spApp.hash]
    -- 3. Nix empty roots still enforces freshness check
    let badSnap := mkSignedSnapshot .public 1 (mkDigest "r") ⟨[]⟩ "wrong-authority"
    let emptyRootsBadSnap := Nix.Catalog.canonicalizeClosure cfg env badSnap none [] sel 8 []
    -- 4. REAPI scrubbed recalled Tier-1 blocks Tier-2 fallback (full + hotcache)
    let action := Cache.Reapi.digestOf .blake3 (utf8 "reapi-scrub-action")
    let resBytesT1 := utf8 "reapi-t1-recalled"
    let resBytesT2 := utf8 "reapi-t2-good"
    let cidT1 := Cache.Reapi.actionResultContentId resBytesT1
    let cidT2 := Cache.Reapi.actionResultContentId resBytesT2
    let outFile := utf8 "artifact.o"
    let outFileDig := Cache.Reapi.digestOf .blake3 outFile
    let cas : Cache.Reapi.Store := {
      blob alg h := if alg == .blake3 && h == outFileDig.hash then some outFile else none
      result _ _ := none
    }
    let recReapiT1Scrubbed : Multimap.Record :=
      ⟨⟨Cache.Reapi.reapiAcNamespace, Cache.Reapi.actionKey action, mkDigest "ac-t1-scrub"⟩,
       ⟨cidT1, cidT1, mkDigest "tok-t1", utf8 "SCRUBBED", [(ascii "builder", ascii "official")], 200, .live⟩⟩
    let recReapiT2Good : Multimap.Record :=
      ⟨⟨Cache.Reapi.reapiAcNamespace, Cache.Reapi.actionKey action, mkDigest "ac-t2-good"⟩,
       ⟨cidT2, cidT2, mkDigest "tok-t2", resBytesT2, [(ascii "builder", ascii "community")], 100, .live⟩⟩
    let l1Reapi := Multimap.normalize [recReapiT1Scrubbed, recReapiT2Good]
    let (hcReapi, shardsReapi) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1Reapi) l1Reapi 64 2
    let rsReapi : Provenance.RecallSet := ⟨[⟨.contentDigest cidT1, utf8 "cve-ac-t1", 500⟩]⟩
    let manReapi : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Reapi,
      packDirRoot := mkDigest "pd-reapi-scrub", watermarks := [], recallRoot := rsReapi.root,
      hotcacheHash := Multimap.hotcacheDigest hcReapi, compactorEpoch := 1, createdAt := 100
    }
    let snapReapi := mkSignedSnapshotForManifest manReapi rsReapi "snap-authority"
    let (reapiTok, reapiPoss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reapi-r") (now + 5000)
      .public Cache.Reapi.reapiAcNamespace none
    let decodeAc (_ : Multimap.Record) (v : Provenance.Variant) : Option Cache.Reapi.ActionBinding :=
      if v.contentId == cidT2 then some ⟨action, resBytesT2, v⟩ else none
    let reapiFullRes := Cache.Reapi.authorizedSelectActionResultTransitive symbolicHash env
      reapiTok reapiPoss manReapi l1Reapi Wal.Budget.standard [] snapReapi none
      [] (fun _ => []) [] (fun _ => none) decodeAc sel (fun _ => some ⟨[outFileDig], []⟩) (fun _ => none) 4 cas action
    let reapiHcRes := Cache.Reapi.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
      reapiTok reapiPoss manReapi hcReapi (Multimap.shardStoreOf shardsReapi) Wal.Budget.standard [] snapReapi none
      [] (fun _ => []) [] (fun _ => none) decodeAc sel (fun _ => some ⟨[outFileDig], []⟩) (fun _ => none) 4 cas action
    let isMissing : Except Nix.Catalog.ClosureError Nix.Catalog.CanonicalClosure → Bool
      | .error (.missing _) => true
      | _ => false
    let isMissingHash (h : Bytes) : Except Nix.Catalog.ClosureError Nix.Catalog.CanonicalClosure → Bool
      | .error (.missing h') => h' == h
      | _ => false
    let isPinMismatchFor (h : Bytes) (exp actual : Digest) :
        Except Nix.Catalog.ClosureError Nix.Catalog.CanonicalClosure → Bool
      | .error (.pinMismatch h' exp' actual') => h' == h && exp' == exp && actual' == actual
      | _ => false
    let isUnauth : Except Nix.Catalog.ClosureError Nix.Catalog.CanonicalClosure → Bool
      | .error .unauthorized => true
      | _ => false
    let isOkClosure : Except Nix.Catalog.ClosureError Nix.Catalog.CanonicalClosure → Bool
      | .ok _ => true
      | _ => false
    -- Positive controls: exact same scrubbed Tier-1 + live Tier-2 setup
    -- WITHOUT the Tier-1 recall DOES fall back and select Tier 2 (non-vacuity!).
    let rsEmpty : Provenance.RecallSet := ⟨[]⟩
    let manNixNoRec : Multimap.Manifest := { manNix with recallRoot := rsEmpty.root }
    let snapNixNoRec := mkSignedSnapshotForManifest manNixNoRec rsEmpty "snap-authority"
    let nixCtrlFullRes := Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env nixTok nixPoss
      manNixNoRec l1Nix Wal.Budget.standard [] snapNixNoRec none [] (fun _ => []) [] (fun _ => none)
      decodeNix sel 8 [spLib.hash]
    let nixCtrlHcRes := Nix.Catalog.hotcacheAuthorizedCanonicalizeClosure symbolicHash cfg env nixTok nixPoss
      manNixNoRec hcNix (Multimap.shardStoreOf shardsNix) Wal.Budget.standard [] snapNixNoRec none
      [] (fun _ => []) [] (fun _ => none) decodeNix sel 8 [spLib.hash]
    -- Positive control on pinned edge without Tier-1 recall: resolves app + Tier-2 lib cleanly.
    let manPinNoRec : Multimap.Manifest := { manPin with recallRoot := rsEmpty.root }
    let snapPinNoRec := mkSignedSnapshotForManifest manPinNoRec rsEmpty "snap-authority"
    let nixPinnedCtrlRes := Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env nixTok nixPoss
      manPinNoRec l1Pin Wal.Budget.standard [] snapPinNoRec none [] (fun _ => []) [] (fun _ => none)
      decodePin sel 8 [spApp.hash]
    -- P0-3 recall-monotonicity check: even when Tier 1 has allowFallbackOnRecall = true AND
    -- carries an unrelated recalled Tier-1 binding, a LIVE non-recalled Tier-1 binding STILL
    -- blocks a pinned edge from downgrading to Tier 2 (reporting pinMismatch against live Tier-1!).
    let libNarLive := mkSingleFileNar "lib-official-live"
    let libDigLive := Nix.Catalog.narContentId libNarLive
    let libInfoLive := mkValidNarinfo cfg.storeDir spLib libNarLive []
    let libMetaLive := Nix.Catalog.nixBindingMetadataDigest spLib libInfoLive []
    let recNixT1Live : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spLib.hash, mkDigest "nix-t1-live"⟩,
       ⟨libDigLive, libDigLive, mkDigest "tok-t1", libMetaLive, [(ascii "builder", ascii "official")], 250, .live⟩⟩
    let l1Mono := Multimap.normalize [recApp, recNixT1Scrubbed, recNixT1Live, recNixT2Good]
    let manMono : Multimap.Manifest := {
      catalogId := defaultCatalogId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Mono,
      packDirRoot := mkDigest "pd-nix-mono", watermarks := [], recallRoot := rsNix.root,
      compactorEpoch := 1, createdAt := 100
    }
    let snapMono := mkSignedSnapshotForManifest manMono rsNix "snap-authority"
    let decodeMono (_ : Multimap.Record) (v : Provenance.Variant) : Option Nix.Catalog.NixBinding :=
      if v.key == spApp.hash && v.contentId == appDig then
        some ⟨spApp, appDig, appNar.length, [(spLib, libDig2)], appInfo, v⟩
      else if v.key == spLib.hash && v.contentId == libDigLive then
        some ⟨spLib, libDigLive, libNarLive.length, [], libInfoLive, v⟩
      else if v.key == spLib.hash && v.contentId == libDig2 then
        some ⟨spLib, libDig2, libNar2.length, [], libInfo2, v⟩
      else none
    let t1AllowRec : Provenance.Tier := ⟨ascii "official", [⟨.origin, ascii "builder", ascii "official"⟩], 100, true, true⟩
    let selAllowRec : Provenance.Selector := ⟨[t1AllowRec, t2], [], .monotonic, 0⟩
    let nixMonoRes := Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env nixTok nixPoss
      manMono l1Mono Wal.Budget.standard [] snapMono none [] (fun _ => []) [] (fun _ => none)
      decodeMono selAllowRec 8 [spApp.hash]
    let manReapiNoRec : Multimap.Manifest := { manReapi with recallRoot := rsEmpty.root }
    let snapReapiNoRec := mkSignedSnapshotForManifest manReapiNoRec rsEmpty "snap-authority"
    let reapiCtrlFullRes := Cache.Reapi.authorizedSelectActionResultTransitive symbolicHash env
      reapiTok reapiPoss manReapiNoRec l1Reapi Wal.Budget.standard [] snapReapiNoRec none
      [] (fun _ => []) [] (fun _ => none) decodeAc sel (fun _ => some ⟨[outFileDig], []⟩) (fun _ => none) 4 cas action
    let reapiCtrlHcRes := Cache.Reapi.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
      reapiTok reapiPoss manReapiNoRec hcReapi (Multimap.shardStoreOf shardsReapi) Wal.Budget.standard [] snapReapiNoRec none
      [] (fun _ => []) [] (fun _ => none) decodeAc sel (fun _ => some ⟨[outFileDig], []⟩) (fun _ => none) 4 cas action
    return Json.mkObj [
      ("nixScrubbedTier1BlocksTier2Full", Json.bool (isMissing nixFullRes)),
      ("nixScrubbedTier1BlocksTier2Hotcache", Json.bool (isMissing nixHcRes)),
      ("nixWithoutRecallSelectsTier2Full", Json.bool (isOkClosure nixCtrlFullRes)),
      ("nixWithoutRecallSelectsTier2Hotcache", Json.bool (isOkClosure nixCtrlHcRes)),
      ("nixPinnedEdgeBlockedByTier1Recall", Json.bool (isMissingHash spLib.hash nixPinnedRes)),
      ("nixPinnedWithoutRecallSucceeds", Json.bool (isOkClosure nixPinnedCtrlRes)),
      ("nixLivePinBlocksEvenWithUnrelatedRecall", Json.bool (isPinMismatchFor spLib.hash libDig2 libDigLive nixMonoRes)),
      ("nixEmptyRootsBadSnapUnauthorized", Json.bool (isUnauth emptyRootsBadSnap)),
      ("reapiScrubbedTier1BlocksTier2Full", Json.bool reapiFullRes.isNone),
      ("reapiScrubbedTier1BlocksTier2Hotcache", Json.bool reapiHcRes.isNone),
      ("reapiWithoutRecallSelectsTier2Full", Json.bool (reapiCtrlFullRes == some resBytesT2)),
      ("reapiWithoutRecallSelectsTier2Hotcache", Json.bool (reapiCtrlHcRes == some resBytesT2))
    ]
  | "contentRefLayoutsAndGc" =>
    let storeDir := utf8 "/nix/store"
    let sp : Nix.StorePath := { hash := utf8 "00000000000000000000000000000001", name := utf8 "hello-1.0" }
    let narBytes := mkSingleFileNar "hello-content"
    let narDig := Nix.Catalog.narContentId narBytes
    let info := mkValidNarinfo storeDir sp narBytes []
    let narManifestDig := mkDigest "nar-manifest-obj-1"
    let payloadObjDig := mkDigest "nix-payload-obj-1"
    let nixPayload : Nix.Catalog.NixBindingPayload := ⟨sp, info, [], .chunked narManifestDig⟩
    let nixPayloadEnc := Nix.Catalog.nixBindingPayloadLayout.encode nixPayload
    let nixPayloadRt := Nix.Catalog.nixBindingPayloadLayout.decode nixPayloadEnc == some nixPayload
    let metaDig := Nix.Catalog.nixBindingMetadataDigest sp info []
    let nixWalMeta : Nix.Catalog.NixBindingWalMeta :=
      ⟨.inline payloadObjDig, .chunked narManifestDig, metaDig⟩
    let nixWalEnc := Nix.Catalog.nixBindingWalMetaLayout.encode nixWalMeta
    let nixWalRt := Nix.Catalog.nixBindingWalMetaLayout.decode nixWalEnc == some nixWalMeta
    let nixMetaMatches := Nix.Catalog.metadataDigestOf nixWalEnc == metaDig
    let reapiBlobRef : ContentRef := .chunked (mkDigest "reapi-blob-manifest")
    let reapiBlobRt := Cache.Reapi.reapiBlobMetaLayout.decode (Cache.Reapi.reapiBlobMetaLayout.encode reapiBlobRef) == some reapiBlobRef
    let reapiActDig := mkDigest "reapi-act-inline"
    let reapiActRef : ContentRef := .inline reapiActDig
    let reapiActRt := Cache.Reapi.reapiActionMetaLayout.decode (Cache.Reapi.reapiActionMetaLayout.encode reapiActRef) == some reapiActRef
    let ociBlobDig := mkDigest "oci-blob-inline"
    let ociBlobMeta : Cache.Oci.BlobMeta := ⟨512, .inline ociBlobDig⟩
    let ociBlobRt := Cache.Oci.blobMetaLayout.decode (Cache.Oci.blobMetaLayout.encode ociBlobMeta) == some ociBlobMeta
    let ociManDig := mkDigest "oci-man-chunked"
    let ociManMeta : Cache.Oci.ManifestMeta :=
      ⟨utf8 "application/vnd.oci.image.manifest.v1+json",
        [utf8 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
        [], none, .chunked ociManDig⟩
    let ociManRt := Cache.Oci.manifestMetaLayout.decode (Cache.Oci.manifestMetaLayout.encode ociManMeta) == some ociManMeta
    let actDig := mkDigest "actions-inline"
    let actRef : ContentRef := .inline actDig
    let actRt := Cache.Actions.actionsMetaLayout.decode (Cache.Actions.actionsMetaLayout.encode actRef) == some actRef
    let mkVar (ns key : Bytes) (cid : Digest) (md : Bytes) : Provenance.Variant :=
      ⟨ns, key, mkDigest (toText ns), cid, cid, mkDigest "tok", [], [], 100, md, .live⟩
    let vNix := mkVar Nix.Catalog.nixNamespace sp.hash narDig nixWalEnc
    let vReapiBlob := mkVar Cache.Reapi.reapiCasNamespace (utf8 "b1") (mkDigest "rb") (Cache.Reapi.reapiBlobMetaLayout.encode reapiBlobRef)
    let vReapiAct := mkVar Cache.Reapi.reapiAcNamespace (utf8 "a1") (mkDigest "ra") (Cache.Reapi.reapiActionMetaLayout.encode reapiActRef)
    let ociBlobKey := Cache.Oci.OciKey.encode (.blob (utf8 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
    let ociManKey := Cache.Oci.OciKey.encode (.manifest (utf8 "app/img") (utf8 "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
    let vOciBlob := mkVar Cache.Oci.ociNamespace ociBlobKey (mkDigest "ob") (Cache.Oci.blobMetaLayout.encode ociBlobMeta)
    let vOciMan := mkVar Cache.Oci.ociNamespace ociManKey (mkDigest "om") (Cache.Oci.manifestMetaLayout.encode ociManMeta)
    let vActions := mkVar Cache.Actions.actionsNamespace (utf8 "act1") (mkDigest "ac") (Cache.Actions.actionsMetaLayout.encode actRef)
    let nixObjs := Collect.Catalog.catalogVariantObjects vNix
    let reapiBlobObjs := Collect.Catalog.catalogVariantObjects vReapiBlob
    let reapiActObjs := Collect.Catalog.catalogVariantObjects vReapiAct
    let ociBlobObjs := Collect.Catalog.catalogVariantObjects vOciBlob
    let ociManObjs := Collect.Catalog.catalogVariantObjects vOciMan
    let actObjs := Collect.Catalog.catalogVariantObjects vActions
    return Json.mkObj [
      ("nixPayloadRoundTrip", Json.bool nixPayloadRt),
      ("nixMetaDigestMatches", Json.bool nixMetaMatches),
      ("nixWalMetaRoundTrip", Json.bool nixWalRt),
      ("reapiBlobMetaRoundTrip", Json.bool reapiBlobRt),
      ("reapiActionMetaRoundTrip", Json.bool reapiActRt),
      ("ociBlobMetaRoundTrip", Json.bool ociBlobRt),
      ("ociManifestMetaRoundTrip", Json.bool ociManRt),
      ("actionsMetaRoundTrip", Json.bool actRt),
      ("nixGcObjectsCount", toJson nixObjs.length),
      ("nixGcPinsPayloadAndNar", Json.bool (nixObjs == [payloadObjDig, narManifestDig])),
      ("reapiBlobGcPinsManifest", Json.bool (reapiBlobObjs == [mkDigest "reapi-blob-manifest"])),
      ("reapiActionGcPinsInline", Json.bool (reapiActObjs == [reapiActDig])),
      ("ociBlobGcPinsInline", Json.bool (ociBlobObjs == [ociBlobDig])),
      ("ociManifestGcPinsChunked", Json.bool (ociManObjs == [ociManDig])),
      ("actionsGcPinsInline", Json.bool (actObjs == [actDig]))
    ]
  | "surfaceContentRefEmission" =>
    -- Exercise ACTUAL surface writers (Nix.Serve, Cache.Reapi, Cache.Oci, Cache.Actions)
    -- and verify their emitted WalEntry.metadata feeds straight into
    -- Collect.Catalog.catalogVariantObjects to produce non-empty TRNPACK GC roots.
    let entryToVariant (e : Wal.WalEntry) : Provenance.Variant :=
      ⟨e.ns, e.key, mkDigest (toText e.ns ++ ":" ++ toText e.key),
       e.contentId, e.contentId, mkDigest "tok-surface", [], [], e.attestedAt, e.metadata, e.kind⟩
    -- 1. Nix.Serve.commitPut
    let storeDir := utf8 "/nix/store"
    let sp : Nix.StorePath := { hash := utf8 "00000000000000000000000000000001", name := utf8 "hello-1.0" }
    let narBytes := mkSingleFileNar "surface-hello-nar"
    let info := mkValidNarinfo storeDir sp narBytes []
    let nixCfg : Nix.Catalog.Config := { storeDir := storeDir, priority := 40, allowDangling := false }
    let nixTokId := mkDigest "nix-writer-tok"
    let nixState0 : Nix.Serve.State := Nix.Serve.State.empty 100
    let (nixEntryOk, nixGcCount, nixGcPinsNar, nixMetaMatches) :=
      match Nix.Serve.commitPut nixCfg info narBytes nixState0 nixTokId with
      | .ok nextSt =>
        match nextSt.batch.entries with
        | [walEntry] =>
          let objs := Collect.Catalog.catalogVariantObjects (entryToVariant walEntry)
          let narRef := (Format.Manifest.store narBytes).1
          let payload : Nix.Catalog.NixBindingPayload := ⟨sp, info, [], narRef⟩
          let payloadObjId := Format.Node.contentId (Format.Manifest.store (Nix.Catalog.nixBindingPayloadLayout.encode payload)).1
          let narObjId := Format.Node.contentId narRef
          (true, objs.length, objs == [payloadObjId, narObjId],
           Nix.Catalog.metadataDigestOf walEntry.metadata == Nix.Catalog.nixBindingMetadataDigest sp info [])
        | _ => (false, 0, false, false)
      | .error _ => (false, 0, false, false)
    -- 2. Cache.Reapi.writeBlob + updateActionResult
    let reapiSt0 : Cache.Reapi.CatalogState := Cache.Reapi.CatalogState.empty 100
    let blobBytes := utf8 "reapi-blob-payload"
    let blobDig := Cache.Reapi.digestOf .blake3 blobBytes
    let (reapiBlobNonEmpty, reapiBlobExact) :=
      match Cache.Reapi.writeBlob reapiSt0 blobDig blobBytes with
      | .ok nextSt =>
        match nextSt.batch.entries with
        | [walEntry] =>
          let objs := Collect.Catalog.catalogVariantObjects (entryToVariant walEntry)
          let expected := [Format.Node.contentId (Format.Manifest.store blobBytes).1]
          (!objs.isEmpty, objs == expected)
        | _ => (false, false)
      | .error _ => (false, false)
    let actionDig := Cache.Reapi.digestOf .blake3 (utf8 "reapi-action-1")
    let actionBytes := utf8 "reapi-action-result-bytes"
    let (reapiActNonEmpty, reapiActExact) :=
      match Cache.Reapi.updateActionResult reapiSt0 actionDig actionBytes with
      | .ok nextSt =>
        match nextSt.batch.entries with
        | [walEntry] =>
          let objs := Collect.Catalog.catalogVariantObjects (entryToVariant walEntry)
          let expected := [Format.Node.contentId (Format.Manifest.store actionBytes).1]
          (!objs.isEmpty, objs == expected)
        | _ => (false, false)
      | .error _ => (false, false)
    -- 3. Cache.Oci.putBlob + putManifest
    let ociSt0 : Cache.Oci.CatalogState := Cache.Oci.CatalogState.empty
    let ociBlobBytes := utf8 "oci-layer-bytes"
    let ociBlobHex := Ident.hexEncode (Sha256.hash ociBlobBytes)
    let (ociBlobNonEmpty, ociBlobExact) :=
      match Cache.Oci.putBlob ociBlobHex ociBlobBytes ociSt0 with
      | .ok nextSt =>
        match nextSt.batch.entries with
        | [walEntry] =>
          let objs := Collect.Catalog.catalogVariantObjects (entryToVariant walEntry)
          let expected := [Format.Node.contentId (Format.Manifest.store ociBlobBytes).1]
          (!objs.isEmpty, objs == expected)
        | _ => (false, false)
      | .error _ => (false, false)
    let ociManBytes := utf8 "{\"schemaVersion\":2,\"layers\":[]}"
    let ociManRef : Cache.Oci.Reference := .digest (Cache.Oci.digestOf ociManBytes)
    let (ociManNonEmpty, ociManExact) :=
      match Cache.Oci.putManifest (utf8 "app/img") ociManRef ociManBytes
          (utf8 "application/vnd.oci.image.manifest.v1+json") [] [] none ociSt0 with
      | .ok nextSt =>
        match nextSt.batch.entries with
        | [walEntry] =>
          let objs := Collect.Catalog.catalogVariantObjects (entryToVariant walEntry)
          let expected := [Format.Node.contentId (Format.Manifest.store ociManBytes).1]
          (!objs.isEmpty, objs == expected)
        | _ => (false, false)
      | .error _ => (false, false)
    -- 4. Cache.Actions.mkActionsWalEntry
    let actBytes := utf8 "actions-cache-archive-payload"
    let actWal := Cache.Actions.mkActionsWalEntry (utf8 "build-key-1") (utf8 "v1") actBytes 100
    let actObjs := Collect.Catalog.catalogVariantObjects (entryToVariant actWal)
    let actExpected := [Format.Node.contentId (Format.Manifest.store actBytes).1]
    return Json.mkObj [
      ("nixCommitOk", Json.bool nixEntryOk),
      ("nixGcObjectsCount", toJson nixGcCount),
      ("nixGcPinsNar", Json.bool nixGcPinsNar),
      ("nixMetaDigestMatches", Json.bool nixMetaMatches),
      ("reapiBlobGcNonEmpty", Json.bool reapiBlobNonEmpty),
      ("reapiBlobGcExact", Json.bool reapiBlobExact),
      ("reapiActionGcNonEmpty", Json.bool reapiActNonEmpty),
      ("reapiActionGcExact", Json.bool reapiActExact),
      ("ociBlobGcNonEmpty", Json.bool ociBlobNonEmpty),
      ("ociBlobGcExact", Json.bool ociBlobExact),
      ("ociManifestGcNonEmpty", Json.bool ociManNonEmpty),
      ("ociManifestGcExact", Json.bool ociManExact),
      ("actionsGcNonEmpty", Json.bool (!actObjs.isEmpty)),
      ("actionsGcExact", Json.bool (actObjs == actExpected))
    ]
  | other => throw s!"unknown catalog op {other}"

def commands : List (String × (Json → Except String Json)) :=
  [("wal", runWal), ("multimap", runMultimap), ("provenance", runProvenance), ("catalog", runCatalog)]

end Reference.Catalog
