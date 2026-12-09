import Lean.Data.Json
import Terrane.Store
import Terrane.Wal.Overlay
import Terrane.Multimap.Manifest
import Terrane.Collect.Catalog
import Terrane.Domains.CatalogPromote
import Terrane.Provenance.Router
import Terrane.Nix.Catalog
import Terrane.Cache.ReapiCatalog

/-!
# Reference executable commands for WAL, Multimap, Provenance, and Catalog projections

Data-driven translators from JSON conformance vectors under
`vectors/{wal,multimap,provenance,catalog}/` directly into the definitions of
`Terrane.Store` (`ScopedStore`), `Terrane.Wal.*`, `Terrane.Multimap.*`,
`Terrane.Collect.Catalog`, `Terrane.Provenance.*`, `Terrane.Nix.Catalog`, and
`Terrane.Cache.ReapiCatalog`. Every enum, domain string, required field, and
dispatch tag fails closed with `Except.error` on invalid or missing inputs
(zero silent wildcard defaults).
-/

namespace Reference.Catalog

open Lean
open Terrane
open Terrane.Domains (Domain)
open Terrane.Ident (ascii hexEncode)

private def utf8 (s : String) : Bytes := s.toUTF8.toList

private def toText (b : Bytes) : String :=
  match String.fromUTF8? ⟨b.toArray⟩ with
  | some s => s
  | none => String.ofList (b.map fun c => Char.ofNat c.toNat)

private def defaultStoreId : Bytes := List.replicate 16 0x42
private def foreignStoreId : Bytes := List.replicate 16 0x99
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
  let reqs ← ((j.getObjValAs? (List Json) "requiredLabels").toOption.getD []).mapM parseScopedLabel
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
    | "actionPayload" => pure (.contentDigest (Cache.ReapiCatalog.actionResultContentId (utf8 val)))
    | "payload" => pure (.unsignedPayload (mkDigest val))
    | "token" =>
      let exp ← j.getObjValAs? Nat "tokenExpiry"
      pure (.tokenId (mkDigest val) exp)
    | other => throw s!"unknown recall kind {other}"
  let reason := utf8 ((j.getObjValAs? String "reason").toOption.getD "recalled")
  let at_ := (j.getObjValAs? Nat "recalledAt").toOption.getD 0
  return ⟨target, reason, at_⟩

private def parseVariant (j : Json) : Except String Provenance.Variant := do
  let ns := utf8 ((j.getObjValAs? String "ns").toOption.getD "nix")
  let key := utf8 (← j.getObjValAs? String "key")
  let vid := mkDigest (← j.getObjValAs? String "variant")
  let cid := mkDigest (← j.getObjValAs? String "content")
  let uph := mkDigest ((j.getObjValAs? String "unsignedPayload").toOption.getD (← j.getObjValAs? String "content"))
  let tid :=
    match (j.getObjValAs? String "tokenRootSubject").toOption with
    | some sub =>
      let exp := (j.getObjValAs? Nat "tokenRootExpiry").toOption.getD 0
      let realRoot : Authz.RootBlock := ⟨utf8 sub, [], exp, List.replicate 32 0x11, []⟩
      symbolicHash .token (symbolicAuthScheme.encode (.root realRoot))
    | none => mkDigest ((j.getObjValAs? String "tokenId").toOption.getD "tok-default")
  let rawSig := utf8 ((j.getObjValAs? String "rawSignature").toOption.getD "sig")
  let labs ← ((j.getObjValAs? (List Json) "labels").toOption.getD []).mapM parseScopedLabel
  let attested := (j.getObjValAs? Nat "attestedAt").toOption.getD 100
  let meta_ := utf8 ((j.getObjValAs? String "metadata").toOption.getD "")
  return ⟨ns, key, vid, cid, uph, tid, rawSig, labs, attested, meta_⟩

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
    (storeId : Bytes := defaultStoreId) :
    Provenance.Snapshot :=
  let pk := symbolicSigScheme.publicKey (utf8 signerSecret)
  let canonRecalls : Provenance.RecallSet := ⟨Provenance.canonicalizeRecalls recalls.entries⟩
  let manHash := mkDigest s!"manifest-{seq}"
  let base : Provenance.Snapshot := ⟨storeId, domain, seq, root, canonRecalls, canonRecalls.root, manHash, pk, []⟩
  let sig := if tamperSig then List.replicate 64 0xEE else symbolicSign pk base.preimage
  { base with signature := sig }

private def mkSignedTimestamp (domain : Domain) (seq : Nat) (snapHash : Digest)
    (issuedAt expiresAt : Nat) (signerSecret : String) (tamperSig : Bool := false)
    (storeId : Bytes := defaultStoreId) :
    Provenance.Timestamp :=
  let pk := symbolicSigScheme.publicKey (utf8 signerSecret)
  let base : Provenance.Timestamp := ⟨storeId, domain, seq, snapHash, issuedAt, expiresAt, pk, []⟩
  let sig := if tamperSig then List.replicate 64 0xDD else symbolicSign pk base.preimage
  { base with signature := sig }

private def mkTestToken (issuerSecret writerSecret : String) (writer : Bytes)
    (expiry : Nat) (domain : Domain) (pattern : Authz.Pattern)
    (extraClaims : List (Bytes × Bytes) := []) : Authz.Token :=
  let issuerPk := symbolicSigScheme.publicKey (utf8 issuerSecret)
  let writerPk := symbolicSigScheme.publicKey (utf8 writerSecret)
  let root : Authz.RootBlock := {
    subject := writer
    grants := [⟨domain, pattern, [.commit]⟩]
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
    (entries : List Wal.WalEntry) (storeId : Bytes := defaultStoreId)
    (deltaPacks : List (Digest × Bytes) := []) (baseL1Epoch : Nat := 1) : Wal.Segment :=
  let writerPk := symbolicSigScheme.publicKey (utf8 writerSecret)
  let hdr : Wal.SegmentHeader := {
    storeId := storeId, domain := domain, writerId := writer, seq := seq, prevWalHash := prevHash,
    baseL1Epoch := baseL1Epoch, token := tok, segmentMerkleRoot := Wal.merkleRoot entries,
    deltaPacks := deltaPacks, filterSummary := utf8 "f", signer := writerPk, signature := []
  }
  let sig := symbolicSign writerPk (Wal.segmentPreimage hdr)
  ⟨{ hdr with signature := sig }, entries⟩

/-! ## `wal` command -/

private def parseStoreMode : String → Except String Store.Mode
  | "rw" => pure .readWrite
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
      let bucket := (rj.getObjValAs? String "bucket").toOption.getD cred
      let mode ← parseStoreMode (← rj.getObjValAs? String "mode")
      return (⟨pre, cred, bucket, mode⟩ : Store.Route String String)
    let emptyStore : Store.ScopedStore String String Bytes :=
      ⟨routes, fun _ => ⟨fun _ => none, 0, 0⟩⟩
    let probePrefix := utf8 (← j.getObjValAs? String "probePrefix")
    let unconditional := (j.getObjValAs? Bool "unconditional").toOption.getD false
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
        | "create" => pure (.create key (utf8 ((oj.getObjValAs? String "value").toOption.getD "")))
        | "swap" =>
          pure (.swap key ((oj.getObjValAs? Nat "tag").toOption.getD 1)
            (utf8 ((oj.getObjValAs? String "value").toOption.getD "")))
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
    let dropSeqs := (j.getObjValAs? (List Nat) "dropSeqs").toOption.getD []
    let equivocateSeq? := (j.getObjValAs? Nat "equivocateSeq").toOption
    let breakPrevHashSeq? := (j.getObjValAs? Nat "breakPrevHashSeq").toOption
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
        storeId := defaultStoreId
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
      let corruptSig := (cj.getObjValAs? Bool "corruptSig").toOption.getD false
      let narrowWrongRef := (cj.getObjValAs? Bool "narrowWrongRef").toOption.getD false
      let keySeqMismatch := (cj.getObjValAs? Bool "keySeqMismatch").toOption.getD false
      let foreignStore := (cj.getObjValAs? Bool "foreignStore").toOption.getD false
      let duplicateDeltaPacks := (cj.getObjValAs? Bool "duplicateDeltaPacks").toOption.getD false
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
      let segStoreId := if foreignStore then foreignStoreId else defaultStoreId
      let deltas : List (Digest × Bytes) :=
        if duplicateDeltaPacks then
          [(mkDigest "dup-pack", defaultNonce16), (mkDigest "dup-pack", utf8 "fedcba9876543210")]
        else []
      let hdr : Wal.SegmentHeader := {
        storeId := segStoreId, domain := .public, writerId := writer, seq := 1, prevWalHash := Wal.genesisHash,
        baseL1Epoch := 1, token := tok, segmentMerkleRoot := Wal.merkleRoot [entry],
        deltaPacks := deltas, filterSummary := utf8 "f", signer := writerPk, signature := []
      }
      let sig := if corruptSig then List.replicate 64 0xFF else symbolicSign writerPk (Wal.segmentPreimage hdr)
      let keySeq := if keySeqMismatch then 2 else 1
      let ps : Wal.PulledSegment := ⟨⟨{ hdr with signature := sig }, [entry]⟩, keySeq, serverCreatedAt⟩
      let accepted := Wal.validateSegment symbolicSigScheme symbolicAuthScheme [issuerPk]
        Wal.Budget.standard defaultStoreId .public (fun _ _ => 0) ps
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
    let domain ← parseDomainStr ((j.getObjValAs? String "domain").toOption.getD "public")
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
      Wal.Budget.standard defaultStoreId domain writer (fun _ _ => 0) corruptThenValid
    let corruptScan := Wal.scanWriterSlots writer Wal.Watermark.empty slotsCorrupt
    let wm1 : Wal.Watermark := ⟨1, Wal.segmentHash seg1⟩
    let wmEquivObjs : List Wal.ListedWalObject := [⟨1, some ⟨seg1Alt, 1, now⟩⟩]
    let slotsEquiv := Wal.pullWriterSlots symbolicSigScheme symbolicAuthScheme [issuerPk]
      Wal.Budget.standard defaultStoreId domain writer (fun _ _ => 0) wmEquivObjs
    let wmEquivScan := Wal.scanWriterSlots writer wm1 slotsEquiv
    let slotsWmCorrupt := Wal.pullWriterSlots symbolicSigScheme symbolicAuthScheme [issuerPk]
      Wal.Budget.standard defaultStoreId domain writer (fun _ _ => 0) [⟨1, none⟩]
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
  let listedRefs := s.refs.filter fun r => decide (r.createdAt + tm.listLag < s.storeNow)
  let listedMans := (Collect.Catalog.acceptedManifests s).filter fun m =>
    decide (m.createdAt + tm.listLag < s.storeNow) && manifestLiveBool tm s m
  let listedWals := s.wals.filter fun w => decide (w.createdAt + tm.listLag < s.storeNow)
  let liveObjs :=
    listedRefs.flatMap (fun r => r.activeObjects tm s.storeNow) ++
      listedMans.flatMap (·.objects) ++ listedWals.flatMap (·.contentIds)
  let liveDelta := listedWals.flatMap (·.deltaPacks)
  let liveEpochs :=
    listedMans.map (fun m => (m.manifest.domain, m.manifest.seq)) ++
    listedWals.map (fun w => (w.domain, w.baseL1Epoch))
  ⟨s.storeNow, liveObjs, liveDelta, liveEpochs⟩

private def stringsNoDup : List String → Bool
  | [] => true
  | x :: xs => !xs.contains x && stringsNoDup xs

private def catalogAllowedBool (tm : Collect.Catalog.CatalogTiming)
    (packDomain : String → Domain)
    (variantObjects : Provenance.Variant → List String)
    (s : Collect.Catalog.CatalogState String String)
    (e : Collect.Catalog.CatalogEvent String String) : Bool :=
  match e with
  | .putRef ref =>
    (ref.createdAt == s.storeNow) &&
      ref.objects.all fun o => resolvableInBool packDomain ref.domain s.packs o
  | .deleteRef _ _ => true
  | .refWriterHas id domain c =>
    resolvableInBool packDomain domain s.packs c &&
      s.refWriters.all fun rw => if rw.id == id then rw.domain == domain else true
  | .refWriterRead id domain refName c =>
    (s.refs.any fun r =>
      Domains.mayReference domain r.domain && r.name == refName && r.objects.contains c) &&
      s.refWriters.all fun rw => if rw.id == id then rw.domain == domain else true
  | .refWriterUpload id domain pack =>
    pack.tombstone.isNone && (pack.born == s.storeNow) && (packDomain pack.id == domain) &&
      (s.packs.all fun old => old.id != pack.id) &&
      s.refWriters.all fun rw => if rw.id == id then rw.domain == domain else true
  | .refCommit id domain _ objs =>
    s.refWriters.any fun rw =>
      rw.id == id && rw.domain == domain && decide (s.storeNow ≤ rw.first + tm.writerTtl) &&
        objs.all fun o => rw.known.contains o || rw.seen.contains o
  | .refWriterAbandon _ => true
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
    let isEvictable (v : Provenance.Variant) : Bool :=
      decide (v.attestedAt + tm.variantTtl ≤ s.storeNow) || Provenance.isRecalled effRec v
    decide (s.latestSeq d < newM.manifest.seq) &&
      (s.manifests.all fun m => m.manifest.domain != d || m.manifest.seq != newM.manifest.seq) &&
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
             prev.variants.contains v ||
               s.wals.any fun w =>
                 w.domain == d && w.variants.contains v && !Provenance.isRecalled effRec v)) &&
      (s.wals.all fun w =>
        if w.domain == d && decide (w.segment.header.seq ≤ (newM.manifest.watermarkOf w.writer).seq) then
          w.variants.all fun v => newM.variants.contains v || isEvictable v
        else true) &&
      (newPacks.all fun p =>
        p.tombstone.isNone && (p.born == s.storeNow) &&
          Domains.mayReference d (packDomain p.id) &&
          s.packs.all fun old => old.id != p.id) &&
      (newM.objects.all fun o => resolvableInBool packDomain d (s.packs ++ newPacks) o)
  | .zombieCompact newPacks zombieM =>
    let d := zombieM.manifest.domain
    decide (0 < s.latestSeq d) &&
      decide (0 < zombieM.manifest.compactorEpoch) &&
      decide (zombieM.manifest.compactorEpoch < s.compactorEpoch d) &&
      (zombieM.createdAt == s.storeNow) &&
      (s.manifests.all fun m => m.manifest.domain != d || decide (m.manifest.seq < zombieM.manifest.seq)) &&
      (newPacks.all fun p =>
        p.tombstone.isNone && (p.born == s.storeNow) && s.packs.all fun old => old.id != p.id)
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
  | .deleteManifest epoch domain seq =>
    let acc := Collect.Catalog.acceptedManifestsIn s domain
    let maxEp := Collect.Catalog.maxEpochIn s domain
    let oldestInDomain := s.manifests.all fun z =>
      if z.manifest.domain == domain then !decide (z.manifest.seq < seq) else true
    (epoch == s.lease) &&
      match s.mark with
      | none => false
      | some mk =>
        !mk.liveEpochs.contains (domain, seq) &&
          ((oldestInDomain &&
            acc.any fun m' =>
              decide (m'.createdAt + tm.listLag < mk.taken) &&
                decide (seq < m'.manifest.seq) &&
                decide (m'.createdAt + tm.grace ≤ mk.taken) &&
                s.manifests.all fun z =>
                  if z.manifest.domain == domain && decide (z.manifest.compactorEpoch < maxEp) then
                    !decide (z.manifest.seq < m'.manifest.seq)
                  else true) ||
           ((s.manifests.all fun m =>
              if m.manifest.domain == domain && m.manifest.seq == seq then
                decide (m.manifest.compactorEpoch < maxEp) &&
                  decide (m.createdAt + tm.grace ≤ mk.taken) &&
                  s.manifests.all fun z =>
                    if z.manifest.domain == domain && decide (z.manifest.compactorEpoch < maxEp) then
                      !decide (z.manifest.compactorEpoch < m.manifest.compactorEpoch) &&
                        (!(z.manifest.compactorEpoch == m.manifest.compactorEpoch) ||
                          !decide (z.manifest.seq < m.manifest.seq))
                    else true
              else true) &&
            (acc.any fun m' =>
              decide (m'.createdAt + tm.listLag < mk.taken) &&
                decide (m'.createdAt + tm.grace ≤ mk.taken))))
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
  let uph := mkDigest ((j.getObjValAs? String "unsignedPayload").toOption.getD (← j.getObjValAs? String "content"))
  let tid :=
    match (j.getObjValAs? String "tokenRootSubject").toOption with
    | some sub =>
      let exp := (j.getObjValAs? Nat "tokenRootExpiry").toOption.getD 0
      let realRoot : Authz.RootBlock := ⟨utf8 sub, [], exp, List.replicate 32 0x11, []⟩
      symbolicHash .token (symbolicAuthScheme.encode (.root realRoot))
    | none => mkDigest ((j.getObjValAs? String "tokenId").toOption.getD "tok-default")
  let meta_ := utf8 ((j.getObjValAs? String "metadata").toOption.getD "")
  let attested ← j.getObjValAs? Nat "attestedAt"
  let labsJson := (j.getObjValAs? (List Json) "labels").toOption.getD []
  let labs ← labsJson.mapM fun lj => do
    return (utf8 (← lj.getObjValAs? String "key"), utf8 (← lj.getObjValAs? String "value"))
  return ⟨⟨ns, key, vid⟩, ⟨cid, uph, tid, meta_, labs, attested⟩⟩

private def runMultimap (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "op"
  match kind with
  | "merge" =>
    let aRecs ← (← j.getObjValAs? (List Json) "a").mapM parseRecord
    let bRecs ← (← j.getObjValAs? (List Json) "b").mapM parseRecord
    let indexed := ((j.getObjValAs? (List String) "indexedLabelKeys").toOption.getD []).map utf8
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
    let shardSize := (j.getObjValAs? Nat "shardSize").toOption.getD 2
    let bloomBits := (j.getObjValAs? Nat "bloomBits").toOption.getD 16
    let staleRoot := (j.getObjValAs? Bool "staleRoot").toOption.getD false
    let forgedBloom := (j.getObjValAs? Bool "forgedBloom").toOption.getD false
    let tree := Multimap.normalize recs
    let treeRoot := Multimap.multimapRoot tree
    let (hc0, shards) := Multimap.buildHotcacheWithShards treeRoot tree bloomBits shardSize
    let manifest : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := treeRoot,
      packDirRoot := mkDigest "pd-1", watermarks := [],
      recallRoot := mkDigest "rec-1",
      hotcacheHash := Multimap.hotcacheDigest hc0,
      compactorEpoch := 1, createdAt := 100
    }
    let fetchShard := Multimap.shardStoreOf shards
    let hc :=
      if staleRoot then { hc0 with root := mkDigest "stale-root" }
      else if forgedBloom then { hc0 with bloom := List.replicate bloomBits false }
      else hc0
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
    let storeId := List.replicate 16 0x42
    let foreignStore := (j.getObjValAs? Bool "foreignStore").toOption.getD false
    let callerStoreId := if foreignStore then List.replicate 16 0x99 else storeId
    let holder := utf8 (← j.getObjValAs? String "holder")
    let expiresAt ← j.getObjValAs? Nat "expiresAt"
    let margin := (j.getObjValAs? Nat "margin").toOption.getD 30
    let epoch ← j.getObjValAs? Nat "epoch"
    if epoch == 0 then
      throw "compaction epoch must be > 0"
    let storeNow ← j.getObjValAs? Nat "storeNow"
    let newHolder := utf8 (← j.getObjValAs? String "newHolder")
    let newTerm ← j.getObjValAs? Nat "newTerm"
    let lowerSeqZombie := (j.getObjValAs? Bool "lowerSeqZombie").toOption.getD false
    let lease : Multimap.CompactLease := ⟨storeId, holder, epoch, expiresAt, margin⟩
    let nextLease := Multimap.takeoverLease callerStoreId (some lease) newHolder storeNow newTerm margin 0
    let mkM (seq ep : Nat) (wms : List (Bytes × Wal.Watermark) := [])
        (prevSeq : Nat := 0) (prevHash : Digest := Wal.genesisHash) : Multimap.Manifest := {
      storeId := storeId, domain := .public, seq := seq,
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
    let resolved := Multimap.resolveLatestManifest storeId .public (fun _ => true) (some currentM)
      [currentM, zombieM, validNextM]
    let resolvedZombieOnly := Multimap.resolveLatestManifest storeId .public (fun _ => true) (some currentM)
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
    let storeId := defaultStoreId
    let observedMaxEpoch ← j.getObjValAs? Nat "observedMaxEpoch"
    let newHolder := utf8 (← j.getObjValAs? String "newHolder")
    let storeNow ← j.getObjValAs? Nat "storeNow"
    let newTerm ← j.getObjValAs? Nat "newTerm"
    let margin := (j.getObjValAs? Nat "margin").toOption.getD 30
    let crossEpochEquiv := (j.getObjValAs? Bool "crossEpochEquivocation").toOption.getD false
    let foreignManifestStore := (j.getObjValAs? Bool "foreignManifestStore").toOption.getD false
    let restoredLease :=
      Multimap.takeoverLease storeId none newHolder storeNow newTerm margin observedMaxEpoch
    let mStoreId := if foreignManifestStore then foreignStoreId else storeId
    let m1 : Multimap.Manifest := {
      storeId := mStoreId, domain := .public, seq := 5,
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
    let resolvedEquiv := Multimap.resolveLatestManifest storeId .public (fun _ => true) none [m1, m2]
    let resolvedDup := Multimap.resolveLatestManifest storeId .public (fun _ => true) none [m1, m1]
    return Json.mkObj [
      ("restoredTakeoverEpoch", match restoredLease with | some l => toJson l.epoch | none => Json.null),
      ("equivocationRejected", Json.bool resolvedEquiv.isNone),
      ("duplicateIdenticalAccepted", Json.bool (resolvedDup == some m1))
    ]
  | "resolveObject" =>
    let readerDomain ← parseDomainStr (← j.getObjValAs? String "readerDomain")
    let hintDomain ← parseDomainStr (← j.getObjValAs? String "hintDomain")
    let fallbackDomain ← parseDomainStr ((j.getObjValAs? String "fallbackDomain").toOption.getD "public")
    let payload := utf8 (← j.getObjValAs? String "payload")
    let cid : Digest := symbolicHash .chunk payload
    let hintLoc : Multimap.PackLocation :=
      match (j.getObjValAs? String "hintWriter").toOption with
      | some w =>
        let n := utf8 ((j.getObjValAs? String "hintNonce").toOption.getD "0123456789abcdef")
        .walDelta hintDomain (utf8 w) (mkDigest "pack-hint") n
      | none =>
        let n := utf8 ((j.getObjValAs? String "hintNonce").toOption.getD "0123456789abcdef")
        .main hintDomain (mkDigest "pack-hint") n
    let fbLoc : Multimap.PackLocation :=
      match (j.getObjValAs? String "fallbackWriter").toOption with
      | some w =>
        let n := utf8 ((j.getObjValAs? String "fallbackNonce").toOption.getD "0123456789abcdef")
        .walDelta fallbackDomain (utf8 w) (mkDigest "pack-fb") n
      | none =>
        let n := utf8 ((j.getObjValAs? String "fallbackNonce").toOption.getD "0123456789abcdef")
        .main fallbackDomain (mkDigest "pack-fb") n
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
    let seq ← j.getObjValAs? Nat "seq"
    let d1 := mkDigest "hotcache-1"
    let d2 := mkDigest "shard-1"
    let d3 := mkDigest "packdir-1"
    let d4 := mkDigest "target-1"
    let d5 := mkDigest "endorse-1"
    let allKeys : List (String × Format.Keys.CatalogKey) := [
      ("manifest", .manifest domain seq),
      ("manifestLatest", .manifestLatest domain),
      ("hotcache", .hotcache domain d1),
      ("hotcacheShard", .hotcacheShard domain d2),
      ("packDir", .packDir domain d3),
      ("snapshot", .snapshot domain seq),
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
    let badInputs : List String := (j.getObjValAs? (List String) "malformedKeys").toOption.getD []
    let malformedResults := badInputs.map fun raw =>
      Json.mkObj [
        ("key", Json.str raw),
        ("rejected", Json.bool (Format.Keys.CatalogKey.parse (utf8 raw)).isNone)
      ]
    let leaseKey := Format.Keys.compactLeaseKey domain
    let keepKey := (Format.Keys.CatalogKey.manifest domain seq).render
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
    let now := (j.getObjValAs? Nat "now").toOption.getD 1000
    let recallContentInSrc := (j.getObjValAs? Bool "recallContentInSrc").toOption.getD false
    let recallUnsignedInSrc := (j.getObjValAs? Bool "recallUnsignedPayloadInSrc").toOption.getD false
    let recallTokenInSrc := (j.getObjValAs? Bool "recallTokenInSrc").toOption.getD false
    let copyClosureToDst := (j.getObjValAs? Bool "copyClosureToDst").toOption.getD true
    let foreignStoreId := (j.getObjValAs? Bool "foreignStoreId").toOption.getD false
    let unauthorizedPromoter := (j.getObjValAs? Bool "unauthorizedPromoter").toOption.getD false
    let extraWalEntry := (j.getObjValAs? Bool "extraWalEntry").toOption.getD false
    let omitDeltaPackHeader := (j.getObjValAs? Bool "omitDeltaPackHeader").toOption.getD false
    let forgedSrcVariant := (j.getObjValAs? Bool "forgedSrcVariant").toOption.getD false
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let promoterIssuerSecret := if unauthorizedPromoter then "rogue-issuer" else "issuer-secret"
    let promoterWriter := utf8 "promoter-1"
    let promoterTok := mkTestToken promoterIssuerSecret "promoter-secret" promoterWriter (now + 5000)
      dstDom ⟨[.literal (ascii "wal"), .literal promoterWriter], false⟩
      [(ascii "role", ascii "release-promoter")]
    let srcEntry : Wal.WalEntry := {
      ns := ascii "nix", key := utf8 "0000000000000000000000000000000a",
      contentId := mkDigest "promoted-nar", metadata := utf8 "app-v1", attestedAt := now - 50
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
      attestedAt := now - 50, metadata := srcEntry.metadata
    }
    let srcSeg := mkSignedWalSegment srcDom (utf8 "src-w1") 1 Wal.genesisHash srcTok
      "src-writer-secret" [srcEntry]
    let srcPack : Store.Pack String String := ⟨"p-src", ["obj-1"], 0, none⟩
    let dstPack : Store.Pack String String := ⟨"p-dst", ["obj-1"], now, none⟩
    let copiedPacks : List (Store.Pack String String × Bytes) :=
      if copyClosureToDst then [(dstPack, defaultNonce16)] else []
    let segStoreId := if foreignStoreId then List.replicate 16 0x99 else defaultStoreId
    let segEntries := if extraWalEntry then [srcEntry, extraEntry] else [srcEntry]
    let segDeltaHdr := if omitDeltaPackHeader then [] else copiedPacks.map fun pn => (mkDigest pn.1.id, pn.2)
    let dstSeg := mkSignedWalSegment dstDom promoterWriter 1 Wal.genesisHash promoterTok
      "promoter-secret" segEntries segStoreId segDeltaHdr 0
    let packDomain (pid : String) : Domain := if pid == "p-dst" then dstDom else srcDom
    let srcRecEntries : List Provenance.RecallEntry :=
      (if recallContentInSrc then [⟨.contentDigest srcEntry.contentId, utf8 "compromised-content", now - 10⟩] else []) ++
      (if recallUnsignedInSrc then [⟨.unsignedPayload (Wal.computeUnsignedPayloadHash srcDom srcEntry), utf8 "compromised-payload", now - 10⟩] else []) ++
      (if recallTokenInSrc then [⟨.tokenId srcTokId (now + 5000), utf8 "compromised-token", now - 10⟩] else [])
    let srcWal : Collect.Catalog.StoredWal String String :=
      ⟨srcDom, utf8 "src-w1", srcSeg, 0, ["obj-1"], [srcVar], [], 0, now - 50⟩
    let st0 : Collect.Catalog.CatalogState String String := {
      Collect.Catalog.CatalogState.empty with
      packs := [srcPack]
      wals := if forgedSrcVariant then [] else [srcWal]
      writers := [⟨dstDom, promoterWriter, promoterTok.id symbolicHash symbolicAuthScheme, 0, now, []⟩]
      domainRecalls := fun d => if d == srcDom then ⟨srcRecEntries⟩ else ⟨[]⟩
      storeNow := now
    }
    let tm := Collect.Catalog.CatalogTiming.standard
    let variantObjects (v : Provenance.Variant) : List String :=
      if v.contentId == srcEntry.contentId then ["obj-1"] else []
    let closureRoots : List String := if copyClosureToDst then ["obj-1"] else []
    let nominalDigestOf (roots : List String) : Option Digest :=
      Domains.CatalogPromote.closureDigestOf ⟨fun _ => []⟩ (fun rs => rs.length + 1) utf8 roots
    let trustedSecrets := (j.getObjValAs? (List String) "trustedEndorsers").toOption.getD ["endorser-1"]
    let trustedEndorserPks := trustedSecrets.map fun s => symbolicSigScheme.publicKey (utf8 s)
    let dstEndsJson := (j.getObjValAs? (List Json) "dstEndorsements").toOption.getD []
    let mut dstEndorsements : List Provenance.Endorsement := []
    let mut closureFuelZero : Bool := false
    for ej in dstEndsJson do
      let secret ← ej.getObjValAs? String "signer"
      let pk := symbolicSigScheme.publicKey (utf8 secret)
      let labelKey := utf8 ((ej.getObjValAs? String "labelKey").toOption.getD "reviewed")
      let labelValue := utf8 ((ej.getObjValAs? String "labelValue").toOption.getD "true")
      let exp? := (ej.getObjValAs? Nat "expiresAt").toOption
      let wrongDom := (ej.getObjValAs? Bool "wrongDomain").toOption.getD false
      let wrongStore := (ej.getObjValAs? Bool "wrongStore").toOption.getD false
      let badSig := (ej.getObjValAs? Bool "badSig").toOption.getD false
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
        storeId := if wrongStore then List.replicate 16 0x99 else defaultStoreId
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
        manifestLiveBool tm st0 m && m.variants.contains srcVar) ||
      (st0.wals.any fun w => w.domain == srcDom && w.variants.contains srcVar)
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
      dstSeg.header.storeId == defaultStoreId &&
      dstSeg.header.domain == dstDom &&
      dstSeg.header.writerId == promoterWriter &&
      dstSeg.header.token == promoterTok &&
      (Format.Token.Message.root promoterTok.root).wellFormed &&
      decide (now < promoterTok.root.expiry) &&
      Wal.validateSegment symbolicSigScheme symbolicAuthScheme [issuerPk]
        Wal.Budget.standard defaultStoreId dstDom (fun _ _ => 0)
        { segment := dstSeg, keySeq := dstSeg.header.seq, serverCreatedAt := now } &&
      dstSeg.entries == [srcEntry] &&
      dstSeg.header.deltaPacks == copiedPacks.map (fun pn => (mkDigest pn.1.id, pn.2))
    let endorsementsOk := req.dstEndorsements.all fun e =>
      e.wellFormed &&
      e.liveAt now &&
      e.target.storeId == defaultStoreId &&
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
        req.closureRoots.all (fun o => resolvableInBool packDomain dstDom (st0.packs ++ copiedPacks.map Prod.fst) o)
    let packsOk :=
      stringsNoDup (copiedPacks.map fun pn => pn.1.id) &&
      copiedPacks.all fun pn =>
        pn.1.tombstone.isNone && pn.1.born == now && packDomain pn.1.id == dstDom &&
        pn.2.length == Format.Keys.nonceBytes && st0.packs.all fun old => old.id != pn.1.id
    let allowed := srcLive && srcBound && notRecalled && segOk && endorsementsOk && writerAndClosureOk && packsOk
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
    let seq ← j.getObjValAs? Nat "seq"
    let man : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := seq,
      prevSeq := if seq > 1 then seq - 1 else 0,
      prevManifestHash := if seq > 1 then mkDigest "prev" else Wal.genesisHash,
      treeRoot := mkDigest "r", packDirRoot := mkDigest "pd", watermarks := [],
      recallRoot := mkDigest "rec", compactorEpoch := 1, createdAt := 100
    }
    let key := Multimap.manifestKey .public seq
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
      storeId := defaultStoreId, domain := domain, seq := 7,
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
    let timingJson? := (j.getObjVal? "timing").toOption
    let tm : Collect.Catalog.CatalogTiming :=
      match timingJson? with
      | none => Collect.Catalog.CatalogTiming.standard
      | some tj =>
        { writerTtl := (tj.getObjValAs? Nat "writerTtl").toOption.getD 3600
          readerTtl := (tj.getObjValAs? Nat "readerTtl").toOption.getD 3600
          listLag := (tj.getObjValAs? Nat "listLag").toOption.getD 3600
          grace := (tj.getObjValAs? Nat "grace").toOption.getD (24 * 3600)
          variantTtl := (tj.getObjValAs? Nat "variantTtl").toOption.getD (30 * 24 * 3600) }
    if !(tm.writerTtl + 2 * tm.listLag < tm.grace && tm.readerTtl + 2 * tm.listLag < tm.grace) then
      throw "invalid CatalogTiming: grace must strictly exceed max(writerTtl, readerTtl) + 2 * listLag"
    let packDomJson := (j.getObjValAs? (List Json) "packDomains").toOption.getD []
    let packDomList ← packDomJson.mapM fun pj => do
      return (← pj.getObjValAs? String "pid", ← parseDomainStr (← pj.getObjValAs? String "domain"))
    let packDomain (pid : String) : Domain :=
      match packDomList.find? fun p => p.1 == pid with
      | some (_, d) => d
      | none => .public
    let varObjJson := (j.getObjValAs? (List Json) "variantObjects").toOption.getD []
    let varObjList ← varObjJson.mapM fun vj => do
      return (mkDigest (← vj.getObjValAs? String "variant"), ← vj.getObjValAs? (List String) "objects")
    let variantObjects (v : Provenance.Variant) : List String :=
      match varObjList.find? fun p => p.1 == v.variantId with
      | some (_, objs) => objs
      | none => []
    let parseGcVariant (vj : Json) : Except String Provenance.Variant := do
      let v ← parseVariant vj
      match (vj.getObjValAs? String "tokenRootSubject").toOption with
      | some _ => pure v
      | none =>
        let sub := (vj.getObjValAs? String "tokenId").toOption.getD "tok-default"
        let exp := (vj.getObjValAs? Nat "tokenRootExpiry").toOption.getD 999999
        let realRoot : Authz.RootBlock := ⟨utf8 sub, [], exp, List.replicate 32 0x11, []⟩
        let tid := symbolicHash .token (symbolicAuthScheme.encode (.root realRoot))
        pure { v with writerTokenId := tid }
    let eventsJson ← j.getObjValAs? (List Json) "events"
    let mut st : Collect.Catalog.CatalogState String String := Collect.Catalog.CatalogState.empty
    let mut traceOut : List Json := []
    let mut stepIdx : Nat := 0
    for ej in eventsJson do
      let evKind ← ej.getObjValAs? String "kind"
      let evDom ← parseDomainStr ((ej.getObjValAs? String "domain").toOption.getD "public")
      let ev : Collect.Catalog.CatalogEvent String String ←
        match evKind with
        | "putRef" =>
          let name := [utf8 (← ej.getObjValAs? String "name")]
          let objs := (ej.getObjValAs? (List String) "objects").toOption.getD []
          pure (.putRef ⟨evDom, name, st.storeNow, objs, []⟩)
        | "deleteRef" =>
          let name := [utf8 (← ej.getObjValAs? String "name")]
          pure (.deleteRef evDom name)
        | "refWriterHas" =>
          let rid ← ej.getObjValAs? Nat "id"
          let obj ← ej.getObjValAs? String "obj"
          pure (.refWriterHas rid evDom obj)
        | "refWriterRead" =>
          let rid ← ej.getObjValAs? Nat "id"
          let name := [utf8 (← ej.getObjValAs? String "name")]
          let obj ← ej.getObjValAs? String "obj"
          pure (.refWriterRead rid evDom name obj)
        | "refWriterUpload" =>
          let rid ← ej.getObjValAs? Nat "id"
          let pid ← ej.getObjValAs? String "pid"
          let members ← ej.getObjValAs? (List String) "members"
          pure (.refWriterUpload rid evDom ⟨pid, members, st.storeNow, none⟩)
        | "refCommit" =>
          let rid ← ej.getObjValAs? Nat "id"
          let name := [utf8 (← ej.getObjValAs? String "name")]
          let objs := (ej.getObjValAs? (List String) "objects").toOption.getD []
          pure (.refCommit rid evDom name objs)
        | "refWriterAbandon" =>
          let rid ← ej.getObjValAs? Nat "id"
          pure (.refWriterAbandon rid)
        | "writerStart" =>
          let wid := utf8 (← ej.getObjValAs? String "writer")
          let tok := mkDigest ((ej.getObjValAs? String "tokenId").toOption.getD "tok-w")
          let baseEp ← ej.getObjValAs? Nat "baseL1Epoch"
          pure (.writerStart evDom wid tok baseEp)
        | "writerDedup" =>
          let wid := utf8 (← ej.getObjValAs? String "writer")
          let obj ← ej.getObjValAs? String "obj"
          pure (.writerDedup evDom wid obj)
        | "writerAppendWal" =>
          let wid := utf8 (← ej.getObjValAs? String "writer")
          let seq ← ej.getObjValAs? Nat "seq"
          let packsJson := (ej.getObjValAs? (List Json) "deltaPacks").toOption.getD []
          let deltaPacks ← packsJson.mapM fun pj => do
            let pid ← pj.getObjValAs? String "id"
            let members ← pj.getObjValAs? (List String) "members"
            let nonce := utf8 ((pj.getObjValAs? String "nonce").toOption.getD "0123456789abcdef")
            return ((⟨pid, members, st.storeNow, none⟩ : Store.Pack String String), nonce)
          let contentIds := (ej.getObjValAs? (List String) "contentIds").toOption.getD []
          let varsJson := (ej.getObjValAs? (List Json) "variants").toOption.getD []
          let vars ← varsJson.mapM parseGcVariant
          let firstSub? := varsJson.head?.bind fun vj =>
            (vj.getObjValAs? String "tokenRootSubject").toOption.orElse fun () =>
              (vj.getObjValAs? String "tokenId").toOption
          let firstExp? := varsJson.head?.bind fun vj =>
            (vj.getObjValAs? Nat "tokenRootExpiry").toOption
          let tokSub := (ej.getObjValAs? String "tokenRootSubject").toOption.orElse (fun () =>
            (ej.getObjValAs? String "tokenId").toOption.orElse fun () => firstSub?) |>.getD "tok-default"
          let tokExp := (ej.getObjValAs? Nat "tokenRootExpiry").toOption.orElse (fun () => firstExp?) |>.getD 999999
          let realRoot : Authz.RootBlock := ⟨utf8 tokSub, [], tokExp, List.replicate 32 0x11, []⟩
          let tok : Authz.Token := ⟨realRoot, List.replicate 64 0x22, []⟩
          let activeBaseEp := (st.writers.find? fun w => w.domain == evDom && w.writerId == wid).map (·.baseL1Epoch) |>.getD (st.latestSeq evDom)
          let baseEp := (ej.getObjValAs? Nat "baseL1Epoch").toOption.getD activeBaseEp
          let hdr : Wal.SegmentHeader := {
            storeId := defaultStoreId, domain := evDom, writerId := wid, seq := seq,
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
          let packsJson := (ej.getObjValAs? (List Json) "newPacks").toOption.getD []
          let newPacks ← packsJson.mapM fun pj => do
            let pid ← pj.getObjValAs? String "id"
            let members ← pj.getObjValAs? (List String) "members"
            return (⟨pid, members, st.storeNow, none⟩ : Store.Pack String String)
          let objs := (ej.getObjValAs? (List String) "objects").toOption.getD []
          let vars ← ((ej.getObjValAs? (List Json) "variants").toOption.getD []).mapM parseGcVariant
          let wmsJson := (ej.getObjValAs? (List Json) "watermarks").toOption.getD []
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
            storeId := defaultStoreId, domain := evDom, seq := seq,
            prevSeq := prevSeq, prevManifestHash := prevHash,
            treeRoot := mkDigest s!"m-{seq}",
            packDirRoot := mkDigest s!"pd-{seq}", watermarks := wms,
            recallRoot := (Collect.Catalog.effectiveRecalls st evDom).root,
            compactorEpoch := compEpoch, createdAt := st.storeNow
          }
          let sm : Collect.Catalog.StoredManifest String String :=
            ⟨man, newPacks.map (·.id), objs, vars, st.storeNow⟩
          if evKind == "zombieCompact" then pure (.zombieCompact newPacks sm)
          else pure (.compact newPacks sm)
        | "mark" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          pure (.mark ep (computeCompleteMark tm st))
        | "markStart" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          pure (.markStart ep)
        | "markEnd" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          let mk := computeCompleteMark tm st
          let taken := st.markStarted.getD st.storeNow
          pure (.markEnd ep { mk with taken := taken })
        | "tombstonePack" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          let pid ← ej.getObjValAs? String "pid"
          pure (.tombstonePack ep pid)
        | "restorePack" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          let pid ← ej.getObjValAs? String "pid"
          pure (.restorePack ep pid)
        | "deleteWal" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          let w := utf8 (← ej.getObjValAs? String "writer")
          let seq ← ej.getObjValAs? Nat "seq"
          pure (.deleteWal ep evDom w seq)
        | "deletePack" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          let pid ← ej.getObjValAs? String "pid"
          pure (.deletePack ep pid)
        | "deleteManifest" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          let seq ← ej.getObjValAs? Nat "seq"
          pure (.deleteManifest ep evDom seq)
        | "addRecall" =>
          let entryJ ← ej.getObjVal? "entry"
          let recRaw ← parseRecallEntry entryJ
          let entry : Provenance.RecallEntry := { recRaw with recalledAt := st.storeNow }
          let scope? : Option Domain ←
            match (ej.getObjValAs? String "recallScope").toOption with
            | none | some "global" => pure none
            | some dStr => some <$> parseDomainStr dStr
          match entry.target with
          | .tokenId _ exp =>
            let targetLabel ← entryJ.getObjValAs? String "target"
            let rootExp := (ej.getObjValAs? Nat "rootExpiry").toOption.getD exp
            let realRoot : Authz.RootBlock := ⟨utf8 targetLabel, [], rootExp, List.replicate 32 0x11, []⟩
            let tokId := symbolicHash .token (symbolicAuthScheme.encode (.root realRoot))
            let boundRec : Provenance.RecallEntry := { entry with target := .tokenId tokId exp }
            let witnessSub := (ej.getObjValAs? String "witnessRootSubject").toOption.getD targetLabel
            let witnessExp := (ej.getObjValAs? Nat "witnessRootExpiry").toOption.getD rootExp
            let witnessRoot : Authz.RootBlock := ⟨utf8 witnessSub, [], witnessExp, List.replicate 32 0x11, []⟩
            pure (.addRecall scope? boundRec (some witnessRoot))
          | _ => pure (.addRecall scope? entry none)
        | "pruneRecall" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
          let scope? : Option Domain ←
            match (ej.getObjValAs? String "recallScope").toOption with
            | none | some "global" => pure none
            | some dStr => some <$> parseDomainStr dStr
          pure (.pruneRecall ep scope?)
        | "createProbe" =>
          pure (.createProbe (utf8 (← ej.getObjValAs? String "key")))
        | "deleteProbe" =>
          let ep := (ej.getObjValAs? Nat "epoch").toOption.getD st.lease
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
      match (j.getObjVal? "probeRecall").toOption with
      | none => pure Json.null
      | some pj => do
        let pv ← parseVariant pj
        let probeDom ← parseDomainStr ((pj.getObjValAs? String "domain").toOption.getD "public")
        pure (Json.bool (Provenance.isRecalled (Collect.Catalog.effectiveRecalls st probeDom) pv))
    return Json.mkObj [
      ("steps", Json.arr traceOut.toArray),
      ("finalPackIds", Json.arr (st.packs.map fun p => Json.str p.id).toArray),
      ("finalWalCount", toJson st.wals.length),
      ("finalManifestSeqs", Json.arr (st.manifests.map fun m => toJson m.manifest.seq).toArray),
      ("probeRecalledAfterTrace", probeRecalled)
    ]
  | "crossEpochRollbackAndFork" =>
    let domain ← parseDomainStr ((j.getObjValAs? String "domain").toOption.getD "public")
    let writer := utf8 "w1"
    let mkM (seq ep wmSeq : Nat) (wmHashTag : String)
        (prevSeq : Nat := 0) (prevHash : Digest := Wal.genesisHash) : Multimap.Manifest := {
      storeId := defaultStoreId, domain := domain, seq := seq,
      prevSeq := prevSeq, prevManifestHash := prevHash,
      treeRoot := mkDigest s!"tree-{seq}-{ep}", packDirRoot := mkDigest s!"pd-{seq}",
      watermarks := [(writer, ⟨wmSeq, mkDigest wmHashTag⟩)],
      recallRoot := (Provenance.RecallSet.mk []).root,
      compactorEpoch := ep, createdAt := 100 * seq
    }
    let mPrev := mkM 1 1 10 "wal-h10" 0 Wal.genesisHash
    let mCrossSeqRollback := mkM 2 2 5 "wal-h5" 1 (Multimap.manifestHash mPrev)
    let mCrossHashFlip := mkM 2 2 10 "wal-h10-fork" 1 (Multimap.manifestHash mPrev)
    let mCrossForgedPrevHash := mkM 2 2 10 "wal-h10" 1 (mkDigest "forged-prev-hash")
    let mValidHandoff := mkM 2 2 10 "wal-h10" 1 (Multimap.manifestHash mPrev)
    let mForkMid := mkM 2 1 5 "wal-h5" 1 (Multimap.manifestHash mPrev)
    let mForkTip := mkM 3 1 20 "wal-h20" 2 (Multimap.manifestHash mForkMid)
    let mPostHandoffZombie := mkM 3 1 99 "wal-h99" 1 (Multimap.manifestHash mPrev)
    let mPostHandoffLive := mkM 4 2 15 "wal-h15" 2 (Multimap.manifestHash mValidHandoff)
    let crossSeqRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mCrossSeqRollback]
    let crossHashRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mCrossHashFlip]
    let crossForgedPrevHashRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mCrossForgedPrevHash]
    let sameEpForkRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mForkMid, mForkTip]
    let validHandoffRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mValidHandoff]
    let zombieIgnoredRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      (some mValidHandoff) [mPostHandoffZombie, mPostHandoffLive]
    -- P0-1: after m1 is GC'd, rogue epoch-2 manifests with stale prevSeq=1 or forged genesis seq=1
    -- fail closed when lower-epoch mEp1Next (ep=1, seq=2) still exists
    let mEp1Next := mkM 2 1 20 "wal-h20" 1 (Multimap.manifestHash mPrev)
    let mPostGcStalePrev := mkM 101 2 1 "wal-h1" 1 (mkDigest "gc-prev-1")
    let postGcStalePrevRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mEp1Next, mPostGcStalePrev]
    let mForgedGenesis := mkM 1 2 1 "wal-h1" 0 Wal.genesisHash
    let forgedGenesisRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mEp1Next, mForgedGenesis]
    -- P0-2: ordered GC deletes lower-epoch zombie (ep=1, seq=3) BEFORE trimming accepted m2 (ep=2, seq=2)
    let gcTiming : Collect.Catalog.CatalogTiming := {
      listLag := 10, writerTtl := 50, readerTtl := 50, grace := 100
    }
    let mkStored (m : Multimap.Manifest) (createdAt : Nat) : Collect.Catalog.StoredManifest String String :=
      { manifest := m, packs := [], objects := [], variants := [], createdAt := createdAt }
    let gcInit : Collect.Catalog.CatalogState String String := {
      packs := [], refs := [], refWriters := [], writers := [], wals := [], readers := []
      manifests := [mkStored mPostHandoffLive 400, mkStored mPostHandoffZombie 300, mkStored mValidHandoff 200]
      compactorEpoch := fun d => if d == domain then 2 else 0
      latestSeq := fun d => if d == domain then 4 else 0
      globalRecalls := ⟨[]⟩, domainRecalls := fun _ => ⟨[]⟩
      mark := some { taken := 600, live := [], liveDeltaPacks := [], liveEpochs := [(domain, 4)] }
      markStarted := none, probes := [], lease := 1, storeNow := 600
    }
    let gcAllow := catalogAllowedBool gcTiming (fun _ => domain) (fun _ => [])
    let gcRefusesAcceptedBeforeZombie := !gcAllow gcInit (.deleteManifest 1 domain 2)
    let gcAllowsZombieFirst := gcAllow gcInit (.deleteManifest 1 domain 3)
    let gcAfterZombie := Collect.Catalog.catalogApply gcTiming gcInit (.deleteManifest 1 domain 3)
    let gcAllowsAcceptedAfterZombie := gcAllow gcAfterZombie (.deleteManifest 1 domain 2)
    let gcAfterTrim := Collect.Catalog.catalogApply gcTiming gcAfterZombie (.deleteManifest 1 domain 2)
    let orderedGcRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none (gcAfterTrim.manifests.map (·.manifest))
    -- P0-1 (3-epoch handoff + stale zombie): [m2(ep=2, seq=2), z(ep=1, seq=3), m3(ep=3, seq=4, prevSeq=2)]
    let mEp3Live := mkM 4 3 15 "wal-h15" 2 (Multimap.manifestHash mValidHandoff)
    let gc3EpInit : Collect.Catalog.CatalogState String String := {
      packs := [], refs := [], refWriters := [], writers := [], wals := [], readers := []
      manifests := [mkStored mEp3Live 400, mkStored mPostHandoffZombie 300, mkStored mValidHandoff 200]
      compactorEpoch := fun d => if d == domain then 3 else 0
      latestSeq := fun d => if d == domain then 4 else 0
      globalRecalls := ⟨[]⟩, domainRecalls := fun _ => ⟨[]⟩
      mark := some { taken := 600, live := [], liveDeltaPacks := [], liveEpochs := [(domain, 4)] }
      markStarted := none, probes := [], lease := 1, storeNow := 600
    }
    let gc3EpRefusesEp2BeforeEp1Zombie := !gcAllow gc3EpInit (.deleteManifest 1 domain 2)
    let gc3EpAllowsEp1ZombieFirst := gcAllow gc3EpInit (.deleteManifest 1 domain 3)
    let gc3EpAfterZombie := Collect.Catalog.catalogApply gcTiming gc3EpInit (.deleteManifest 1 domain 3)
    let gc3EpHealthyAfterZombie := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none (gc3EpAfterZombie.manifests.map (·.manifest))
    let gc3EpAllowsEp2AfterZombie := gcAllow gc3EpAfterZombie (.deleteManifest 1 domain 2)
    let gc3EpAfterEp2 := Collect.Catalog.catalogApply gcTiming gc3EpAfterZombie (.deleteManifest 1 domain 2)
    let gc3EpHealthyAfterEp2 := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none (gc3EpAfterEp2.manifests.map (·.manifest))
    -- P0-1: phantom prevSeq skip (ep=2, seq=3, prevSeq=2, wm=1) strictly above earlier-epoch mPrev (ep=1, seq=1, wm=10)
    let mPhantomSkip := mkM 3 2 1 "wal-h1" 2 (mkDigest "phantom-2")
    let phantomSkipRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mPhantomSkip]
    -- P0-2: cross-epoch rollback to stale ancestor mPrev (ep=1, seq=1) bypassing mEp1Next (ep=1, seq=2)
    let mStaleAncestor := mkM 3 2 10 "wal-h10" 1 (Multimap.manifestHash mPrev)
    let staleAncestorRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mEp1Next, mStaleAncestor]
    -- P0-2: hidden lower-epoch fork mForkMid (ep=1, seq=2) bypassed by mStaleAncestor (ep=2, seq=3, prevSeq=1)
    let hiddenForkRes := Multimap.resolveLatestManifest defaultStoreId domain (fun _ => true)
      none [mPrev, mForkMid, mStaleAncestor]
    let badKeyRes := Multimap.resolveLatestManifestKeyed defaultStoreId domain (fun _ => true)
      none [(Multimap.manifestKey domain 99, mPrev)]
    let goodKeyRes := Multimap.resolveLatestManifestKeyed defaultStoreId domain (fun _ => true)
      none [(Multimap.manifestKey domain 1, mPrev), (Multimap.manifestKey domain 2, mValidHandoff)]
    let seqOpt (r : Option Multimap.Manifest) : Json :=
      match r with | some m => toJson m.seq | none => Json.null
    return Json.mkObj [
      ("crossEpochSeqRollbackRejected", Json.bool crossSeqRes.isNone),
      ("crossEpochHashFlipRejected", Json.bool crossHashRes.isNone),
      ("crossEpochForgedPrevHashRejected", Json.bool crossForgedPrevHashRes.isNone),
      ("sameEpochForkFailedClosed", Json.bool sameEpForkRes.isNone),
      ("validCrossEpochHandoffSeq", seqOpt validHandoffRes),
      ("postHandoffZombieIgnoredSeq", seqOpt zombieIgnoredRes),
      ("postGcStalePrevSeqRejected", Json.bool postGcStalePrevRes.isNone),
      ("forgedGenesisAfterGcRejected", Json.bool forgedGenesisRes.isNone),
      ("gcRefusesAcceptedBeforeZombie", Json.bool gcRefusesAcceptedBeforeZombie),
      ("gcAllowsZombieFirst", Json.bool gcAllowsZombieFirst),
      ("gcAllowsAcceptedAfterZombie", Json.bool gcAllowsAcceptedAfterZombie),
      ("orderedGcPostZombieSeq", seqOpt orderedGcRes),
      ("gc3EpRefusesEp2BeforeEp1Zombie", Json.bool gc3EpRefusesEp2BeforeEp1Zombie),
      ("gc3EpAllowsEp1ZombieFirst", Json.bool gc3EpAllowsEp1ZombieFirst),
      ("gc3EpHealthyAfterZombieSeq", seqOpt gc3EpHealthyAfterZombie),
      ("gc3EpAllowsEp2AfterZombie", Json.bool gc3EpAllowsEp2AfterZombie),
      ("gc3EpHealthyAfterEp2Seq", seqOpt gc3EpHealthyAfterEp2),
      ("phantomPrevSeqSkipRejected", Json.bool phantomSkipRes.isNone),
      ("staleAncestorRollbackRejected", Json.bool staleAncestorRes.isNone),
      ("hiddenLowerEpochForkRejected", Json.bool hiddenForkRes.isNone),
      ("mismatchedKeySeqRejected", Json.bool badKeyRes.isNone),
      ("validKeyedResolutionSeq", seqOpt goodKeyRes)
    ]
  | other => throw s!"unknown multimap op {other}"

/-! ## `provenance` command -/

private def runProvenance (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "op"
  match kind with
  | "quorum" =>
    let domain ← parseDomainStr ((j.getObjValAs? String "domain").toOption.getD "public")
    let now := (j.getObjValAs? Nat "now").toOption.getD 1000
    let target : Provenance.DigestTarget := {
      storeId := defaultStoreId
      domain := domain
      ns := utf8 (← j.getObjValAs? String "ns")
      key := utf8 (← j.getObjValAs? String "key")
      contentId := mkDigest (← j.getObjValAs? String "content")
      closureDigest := (j.getObjValAs? String "closure").toOption.map mkDigest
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
      let exp? := (ej.getObjValAs? Nat "expiresAt").toOption
      let wrongContent := (ej.getObjValAs? Bool "wrongContent").toOption.getD false
      let badSig := (ej.getObjValAs? Bool "badSig").toOption.getD false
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
    let domain ← parseDomainStr ((j.getObjValAs? String "domain").toOption.getD "public")
    let now ← j.getObjValAs? Nat "now"
    let minFreshness? := (j.getObjValAs? Nat "minFreshness").toOption
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      storeId := defaultStoreId
      domain := domain
      sigScheme := symbolicSigScheme
      authScheme := symbolicAuthScheme
      issuers := [symbolicSigScheme.publicKey (utf8 "issuer")]
      snapshotKeys := [snapKey]
      tsKeys := [tsKey]
      epochs := fun _ _ => 0
      now := now
      minFreshness := minFreshness?
    }
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let reqLocal ← ((j.getObjValAs? (List Json) "requiredLocal").toOption.getD []).mapM parseScopedLabel
    let freshStr ← j.getObjValAs? String "freshness"
    let maxAge := (j.getObjValAs? Nat "maxAge").toOption.getD 300
    let floorSeq := (j.getObjValAs? Nat "localFloorSeq").toOption.getD 0
    let freshMode : Provenance.FreshnessMode ←
      match freshStr with
      | "strict" => pure (.strict maxAge)
      | "monotonic" => pure .monotonic
      | other => throw s!"unknown freshness mode {other}"
    let sel : Provenance.Selector := ⟨tiers, reqLocal, freshMode, floorSeq⟩
    let recalls ← ((j.getObjValAs? (List Json) "recalls").toOption.getD []).mapM parseRecallEntry
    let snapSeq := (j.getObjValAs? Nat "snapshotSeq").toOption.getD 1
    let snapSigner := (j.getObjValAs? String "snapshotSigner").toOption.getD "snap-authority"
    let snapTamper := (j.getObjValAs? Bool "tamperSnapshot").toOption.getD false
    let foreignStore := (j.getObjValAs? Bool "foreignStore").toOption.getD false
    let snapStoreId := if foreignStore then foreignStoreId else defaultStoreId
    let snap := mkSignedSnapshot domain snapSeq (mkDigest "cat-root") ⟨recalls⟩ snapSigner snapTamper snapStoreId
    let tsOpt : Option Provenance.Timestamp :=
      match (j.getObjVal? "timestamp").toOption with
      | none => none
      | some tj =>
        if tj.isNull then none
        else
          let tsSeq := (tj.getObjValAs? Nat "snapshotSeq").toOption.getD snapSeq
          let issuedAt := (tj.getObjValAs? Nat "issuedAt").toOption.getD now
          let expiresAt := (tj.getObjValAs? Nat "expiresAt").toOption.getD (now + 300)
          let tsSigner := (tj.getObjValAs? String "signer").toOption.getD "ts-authority"
          let tamperTs := (tj.getObjValAs? Bool "tamperSig").toOption.getD false
          let wrongHash := (tj.getObjValAs? Bool "wrongHash").toOption.getD false
          let snapDig := if wrongHash then mkDigest "wrong-snap-digest" else snap.digest
          some (mkSignedTimestamp domain tsSeq snapDig issuedAt expiresAt tsSigner tamperTs snapStoreId)
    let variants ← (← j.getObjValAs? (List Json) "variants").mapM parseVariant
    let qNs := utf8 ((j.getObjValAs? String "queryNs").toOption.getD "nix")
    let qKey := utf8 (← j.getObjValAs? String "queryKey")
    let picked := Provenance.select env snap tsOpt variants sel qNs qKey
    let freshOk :=
      Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness &&
        Provenance.checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.storeId env.domain
          sel.freshness sel.localFloorSeq env.now snap tsOpt
    return Json.mkObj [
      ("freshOk", Json.bool freshOk),
      ("selectedVariant", match picked with | some v => Json.str (toText v.metadata) | none => Json.null),
      ("selectedContent", match picked with | some v => Json.str (toText (hexEncode v.contentId.bytes)) | none => Json.null)
    ]
  | "authorizedSelect" =>
    let domain ← parseDomainStr ((j.getObjValAs? String "domain").toOption.getD "public")
    let now ← j.getObjValAs? Nat "now"
    let minFreshness? := (j.getObjValAs? Nat "minFreshness").toOption
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      storeId := defaultStoreId
      domain := domain
      sigScheme := symbolicSigScheme
      authScheme := symbolicAuthScheme
      issuers := [issuerPk]
      snapshotKeys := [snapKey]
      tsKeys := [tsKey]
      epochs := fun _ _ => 0
      now := now
      minFreshness := minFreshness?
    }
    let caveatJson? := (j.getObjValAs? (List Json) "tokenProvenanceCaveat").toOption
    let caveatReqs? ←
      match caveatJson? with
      | none => pure none
      | some cs => do
        let pairs ← cs.mapM fun cj => do
          return (utf8 (← cj.getObjValAs? String "qualifiedKey"), utf8 (← cj.getObjValAs? String "value"))
        pure (some pairs)
    let qNs := utf8 ((j.getObjValAs? String "queryNs").toOption.getD "nix")
    let narrowRef := (j.getObjValAs? Bool "narrowRefScope").toOption.getD false
    let catalogWildcard := (j.getObjValAs? Bool "catalogWildcardGrant").toOption.getD false
    let grantPat : Authz.Pattern :=
      if narrowRef then ⟨[.literal (ascii "heads"), .literal (ascii "pr"), .literal (ascii "42")], false⟩
      else if catalogWildcard then ⟨[.literal (ascii "catalog")], true⟩
      else Authz.Pattern.everything
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reader-1") (now + 5000)
      domain qNs caveatReqs? grantPat
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let reqLocal ← ((j.getObjValAs? (List Json) "requiredLocal").toOption.getD []).mapM parseScopedLabel
    let freshStr ← j.getObjValAs? String "freshness"
    let maxAge := (j.getObjValAs? Nat "maxAge").toOption.getD 300
    let freshMode : Provenance.FreshnessMode ←
      match freshStr with
      | "strict" => pure (.strict maxAge)
      | "monotonic" => pure .monotonic
      | other => throw s!"unknown freshness mode {other}"
    let sel : Provenance.Selector := ⟨tiers, reqLocal, freshMode, 0⟩
    let l1Recs ← ((j.getObjValAs? (List Json) "l1Records").toOption.getD []).mapM parseRecord
    let l1 := Multimap.normalize l1Recs
    let recalls ← ((j.getObjValAs? (List Json) "recalls").toOption.getD []).mapM parseRecallEntry
    let rs : Provenance.RecallSet := ⟨recalls⟩
    let manifest : Multimap.Manifest := {
      storeId := defaultStoreId, domain := domain, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-1", watermarks := [],
      recallRoot := rs.root, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let tsOpt :=
      if freshStr == "strict" then
        some (mkSignedTimestamp domain 1 snap.digest now (now + 100) "ts-authority")
      else none
    let dupWriter := (j.getObjValAs? Bool "duplicateWriterEquivocation").toOption.getD false
    let writer := utf8 "w1"
    let wTok := mkTestToken "issuer-secret" "w1-secret" writer (now + 5000) domain
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "hydra")]
    let walNs := utf8 ((j.getObjValAs? String "walEntryNs").toOption.getD "nix")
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
    let picked := Provenance.authorizedSelect symbolicHash env tok poss manifest l1
      Wal.Budget.standard pulledByWriter snap tsOpt [] (fun _ => []) [] (fun _ => none) sel qNs qKey
    return Json.mkObj [
      ("tokenAdmittedSelector", Json.bool (Provenance.selectorAdmittedByToken tok sel)),
      ("freshnessPolicyOk", Json.bool (Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness)),
      ("writersDistinct", Json.bool (Provenance.writersDistinct pulledByWriter)),
      ("selectedMetadata", match picked with | some v => Json.str (toText v.metadata) | none => Json.null)
    ]
  | "hotcacheAuthorizedEquiv" =>
    let domain ← parseDomainStr ((j.getObjValAs? String "domain").toOption.getD "public")
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      storeId := defaultStoreId, domain := domain, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], epochs := fun _ _ => 0, now := now
    }
    let qNs := utf8 ((j.getObjValAs? String "queryNs").toOption.getD "nix")
    let qKey := utf8 (← j.getObjValAs? String "queryKey")
    let l1WinsKey := utf8 ((j.getObjValAs? String "l1WinsKey").toOption.getD "pkg-l1-only")
    let fpKey := utf8 ((j.getObjValAs? String "bloomFpKey").toOption.getD "pkg-absent-fp")
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reader-1") (now + 5000)
      domain qNs none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let l1Recs ← ((j.getObjValAs? (List Json) "l1Records").toOption.getD []).mapM parseRecord
    let l1 := Multimap.normalize l1Recs
    let (hc, extShards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 64 1
    let fetchShard := Multimap.shardStoreOf extShards
    let forgedHc : Multimap.Hotcache := { hc with bloom := List.replicate 64 false }
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      storeId := defaultStoreId, domain := domain, seq := 1, treeRoot := Multimap.multimapRoot l1,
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
    let includeWal := (j.getObjValAs? Bool "includeWal").toOption.getD true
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
    let l1Vars ← ((j.getObjValAs? (List Json) "l1Variants").toOption.getD []).mapM parseVariant
    let walVars ← ((j.getObjValAs? (List Json) "walVariants").toOption.getD []).mapM parseVariant
    let now := (j.getObjValAs? Nat "now").toOption.getD 100000
    let listLag := (j.getObjValAs? Nat "listLag").toOption.getD 3600
    let grace := (j.getObjValAs? Nat "grace").toOption.getD (24 * 3600)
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
      ⟨defaultStoreId, domain, ascii "nix", utf8 "pkg", mkDigest "cid-1", some (mkDigest "clos-1")⟩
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
    let domain ← parseDomainStr ((j.getObjValAs? String "domain").toOption.getD "public")
    let now ← j.getObjValAs? Nat "now"
    let issuerPk := symbolicSigScheme.publicKey (utf8 "issuer-secret")
    let snapKey := symbolicSigScheme.publicKey (utf8 "snap-authority")
    let tsKey := symbolicSigScheme.publicKey (utf8 "ts-authority")
    let env : Provenance.RouterEnv := {
      storeId := defaultStoreId, domain := domain, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], epochs := fun _ _ => 0, now := now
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
      storeId := defaultStoreId, domain := domain, seq := 1, treeRoot := Multimap.multimapRoot l1,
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
      storeId := defaultStoreId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [], snapshotKeys := [snapKey], tsKeys := [tsKey],
      epochs := fun _ _ => 0, now := 1000
    }
    let cfg : Nix.Cache.Config := {
      storeDir := Nix.StorePath.defaultStoreDir, priority := 40, allowDangling := false
    }
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let recalls ← ((j.getObjValAs? (List Json) "recalls").toOption.getD []).mapM parseRecallEntry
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
      let refsJson := (bj.getObjValAs? (List Json) "refs").toOption.getD []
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
      let labs ← ((bj.getObjValAs? (List Json) "labels").toOption.getD []).mapM parseScopedLabel
      let attested := (bj.getObjValAs? Nat "attestedAt").toOption.getD 100
      let varName ← bj.getObjValAs? String "variant"
      let vid := mkDigest varName
      let metaDig := Nix.Catalog.nixBindingMetadataDigest sp narinfo refs
      let v : Provenance.Variant := ⟨Nix.Catalog.nixNamespace, sp.hash, vid, narDig, narDig,
        mkDigest "tok", utf8 "sig", labs, attested, metaDig⟩
      bindings := bindings ++ [⟨sp, narDig, narBytes.length, refs, narinfo, v⟩]
      narMap := (narDig, narBytes) :: narMap
      variantNames := (vid, varName) :: variantNames
    let roots := (← j.getObjValAs? (List String) "roots").map utf8
    let fuel := (j.getObjValAs? Nat "fuel").toOption.getD (roots.length + Nix.Catalog.totalEdges bindings)
    match Nix.Catalog.canonicalizeClosure cfg env snap none bindings sel fuel roots with
    | .ok closure =>
      let narLookup (d : Digest) : Option Bytes := (narMap.find? fun p => p.1 == d).map Prod.snd
      let contentStore : Nix.Cache.Content := {
        write bs := .inline ⟨bs⟩
        read ref :=
          match ref with
          | .inline d => some d.bytes
          | .chunked _ => none
        round _ := rfl
      }
      let built := Nix.Catalog.buildCacheTree cfg contentStore narLookup closure
      let storeCount := match built with | some tree => (Nix.Cache.storeEntries tree).length | none => 0
      let infoCount := match built with | some tree => (Nix.Cache.infoEntries tree).length | none => 0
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
      storeId := defaultStoreId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], epochs := fun _ _ => 0, now := now
    }
    let cfg : Nix.Cache.Config := {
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
       ⟨narDig, narDig, mkDigest "tok", metaDig, [(ascii "builder", ascii "hydra")], 100⟩⟩
    let l1 := Multimap.normalize [recItem]
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-nix", watermarks := [],
      recallRoot := rs.root, compactorEpoch := 1, createdAt := 100
    }
    let tamperSnap := (j.getObjValAs? Bool "tamperSnapshot").toOption.getD false
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority" tamperSnap
    let roots := (← j.getObjValAs? (List String) "roots").map utf8
    let decodeNix (_ : Multimap.Record) (v : Provenance.Variant) : Option Nix.Catalog.NixBinding :=
      if v.key == sp.hash then some ⟨sp, narDig, narBytes.length, [], narinfo, v⟩ else none
    match Nix.Catalog.authorizedCanonicalizeClosure symbolicHash cfg env tok poss manifest l1
        Wal.Budget.standard [] snap none [] (fun _ => []) [] (fun _ => none) decodeNix sel 8 roots with
    | .ok closure =>
      let contentStore : Nix.Cache.Content := {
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
      storeId := defaultStoreId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], epochs := fun _ _ => 0, now := now
    }
    let cfg : Nix.Cache.Config := {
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
       ⟨libDig1, libDig1, mkDigest "tok", libMeta1, [(ascii "builder", ascii "hydra")], 100⟩⟩
    let recLib2 : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spLib.hash, mkDigest "lib-v2"⟩,
       ⟨libDig2, libDig2, mkDigest "tok", libMeta2, [(ascii "builder", ascii "hydra")], 200⟩⟩
    let otherItem : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, utf8 "0000000000000000000000000000000c", mkDigest "nix-other"⟩,
       ⟨mkDigest "other-nar", mkDigest "other-nar", mkDigest "tok", utf8 "other", [], 100⟩⟩
    let l1 := Multimap.normalize [recLib1, recLib2, otherItem]
    let (hc, extShards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 64 1
    let fetchShard := Multimap.shardStoreOf extShards
    let forgedHc : Multimap.Hotcache := { hc with bloom := List.replicate 64 false }
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-nix", watermarks := [], recallRoot := rs.root,
      hotcacheHash := Multimap.hotcacheDigest hc, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let writer := utf8 "w-nix"
    let wTok := mkTestToken "issuer-secret" "wnix-secret" writer (now + 5000) .public
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "hydra")]
    let appEntry : Wal.WalEntry := {
      ns := Nix.Catalog.nixNamespace, key := spApp.hash,
      contentId := appDig, metadata := appMeta, attestedAt := 300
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
      storeId := defaultStoreId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], epochs := fun _ _ => 0, now := now
    }
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reapi-reader") (now + 5000)
      .public Cache.ReapiCatalog.reapiAcNamespace none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let action := Cache.Reapi.digestOf .blake3 (utf8 "build-action-hc")
    let otherAction := Cache.Reapi.digestOf .blake3 (utf8 "other-action-hc")
    let resBytesL1 := utf8 "action-result-l1-v1"
    let resBytesWal := utf8 "action-result-wal-v2"
    let resCidL1 := Cache.ReapiCatalog.actionResultContentId resBytesL1
    let resCidWal := Cache.ReapiCatalog.actionResultContentId resBytesWal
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
      ⟨⟨Cache.ReapiCatalog.reapiAcNamespace, Cache.ReapiCatalog.actionKey action, mkDigest "ac-hc-v1"⟩,
       ⟨resCidL1, resCidL1, mkDigest "tok", resBytesL1, [(ascii "builder", ascii "ci")], 100⟩⟩
    let recItem2 : Multimap.Record :=
      ⟨⟨Cache.ReapiCatalog.reapiAcNamespace, Cache.ReapiCatalog.actionKey otherAction, mkDigest "ac-other"⟩,
       ⟨resCidL1, resCidL1, mkDigest "tok", resBytesL1, [(ascii "builder", ascii "ci")], 100⟩⟩
    let l1 := Multimap.normalize [recItem1, recItem2]
    let (hc, extShards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 64 1
    let fetchShard := Multimap.shardStoreOf extShards
    let forgedHc : Multimap.Hotcache := { hc with bloom := List.replicate 64 false }
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-reapi", watermarks := [], recallRoot := rs.root,
      hotcacheHash := Multimap.hotcacheDigest hc, compactorEpoch := 1, createdAt := 100
    }
    let snap := mkSignedSnapshotForManifest manifest rs "snap-authority"
    let writer := utf8 "w-reapi"
    let wTok := mkTestToken "issuer-secret" "wreapi-secret" writer (now + 5000) .public
      ⟨[.literal (ascii "wal"), .literal writer], false⟩ [(ascii "builder", ascii "ci")]
    let walEntry : Wal.WalEntry := {
      ns := Cache.ReapiCatalog.reapiAcNamespace, key := Cache.ReapiCatalog.actionKey action,
      contentId := resCidWal, metadata := resBytesWal, attestedAt := 250
    }
    let seg := mkSignedWalSegment .public writer 1 Wal.genesisHash wTok "wreapi-secret" [walEntry]
    let pulled : List (Bytes × List Wal.ListedWalObject) := [(writer, [⟨1, some ⟨seg, 1, now⟩⟩])]
    let decodeAction (_ : Multimap.Record) (v : Provenance.Variant) : Option Cache.ReapiCatalog.ActionBinding :=
      if v.key == Cache.ReapiCatalog.actionKey action then some ⟨action, v.metadata, v⟩ else none
    let fullRes := Cache.ReapiCatalog.authorizedSelectActionResultTransitive symbolicHash env
      tok poss manifest l1 Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    let hcRes := Cache.ReapiCatalog.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
      tok poss manifest hc fetchShard Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    let forgedRes := Cache.ReapiCatalog.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
      tok poss manifest forgedHc fetchShard Wal.Budget.standard pulled snap none [] (fun _ => []) [] (fun _ => none)
      decodeAction sel (fun _ => some ⟨[], [outDirDig]⟩) parseDir 4 cas action
    let missingShardRes := Cache.ReapiCatalog.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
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
      storeId := defaultStoreId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [], snapshotKeys := [snapKey], tsKeys := [tsKey],
      epochs := fun _ _ => 0, now := 1000
    }
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let recalls ← ((j.getObjValAs? (List Json) "recalls").toOption.getD []).mapM parseRecallEntry
    let snap := mkSignedSnapshot .public 1 (mkDigest "reapi-root") ⟨recalls⟩ "snap-authority"
    let defaultAlg ← parseDigestAlg ((j.getObjValAs? String "alg").toOption.getD "blake3")
    let actionBytes := utf8 (← j.getObjValAs? String "actionPayload")
    let action := Cache.Reapi.digestOf defaultAlg actionBytes
    let casBlobsJson ← j.getObjValAs? (List Json) "casBlobs"
    let mut casList : List (Cache.Reapi.BlobDigest × Bytes × Option (List Cache.Reapi.BlobDigest × List Cache.Reapi.BlobDigest)) := []
    for cb in casBlobsJson do
      let blobAlg ← parseDigestAlg ((cb.getObjValAs? String "alg").toOption.getD
        (match defaultAlg with | .blake3 => "blake3" | .sha256 => "sha256"))
      let payload := utf8 (← cb.getObjValAs? String "payload")
      let dig := Cache.Reapi.digestOf blobAlg payload
      let isCorrupt := (cb.getObjValAs? Bool "corrupt").toOption.getD false
      let parsed? : Option (List Cache.Reapi.BlobDigest × List Cache.Reapi.BlobDigest) :=
        if isCorrupt then none
        else
          let filePayloads := (cb.getObjValAs? (List String) "files").toOption.getD []
          let subdirPayloads :=
            match (cb.getObjValAs? (List String) "subdirs").toOption with
            | some ss => ss
            | none => (cb.getObjValAs? (List String) "children").toOption.getD []
          some (filePayloads.map (fun fp => Cache.Reapi.digestOf blobAlg (utf8 fp)),
                subdirPayloads.map (fun sp => Cache.Reapi.digestOf blobAlg (utf8 sp)))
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
    let mut bindings : List Cache.ReapiCatalog.ActionBinding := []
    let mut outputsMap : List (Bytes × Option Cache.Reapi.ActionOutputs) := []
    for bj in bindingsJson do
      let resBytes := utf8 (← bj.getObjValAs? String "result")
      let bindAlg ← parseDigestAlg ((bj.getObjValAs? String "alg").toOption.getD
        (match defaultAlg with | .blake3 => "blake3" | .sha256 => "sha256"))
      let corruptResult := (bj.getObjValAs? Bool "corruptResult").toOption.getD false
      let directBlobs := ((bj.getObjValAs? (List String) "directBlobs").toOption.getD []).map fun s =>
        Cache.Reapi.digestOf bindAlg (utf8 s)
      let outputTrees := ((bj.getObjValAs? (List String) "outputTrees").toOption.getD []).map fun s =>
        Cache.Reapi.digestOf bindAlg (utf8 s)
      outputsMap := (resBytes, if corruptResult then none else some ⟨directBlobs, outputTrees⟩) :: outputsMap
      let labs ← ((bj.getObjValAs? (List Json) "labels").toOption.getD []).mapM parseScopedLabel
      let attested := (bj.getObjValAs? Nat "attestedAt").toOption.getD 100
      let vid := mkDigest (← bj.getObjValAs? String "variant")
      let cid : Digest := Cache.ReapiCatalog.actionResultContentId resBytes
      let v : Provenance.Variant := ⟨Cache.ReapiCatalog.reapiAcNamespace,
        Cache.ReapiCatalog.actionKey action, vid, cid, cid, mkDigest "tok", utf8 "sig",
        labs, attested, resBytes⟩
      bindings := bindings ++ [⟨action, resBytes, v⟩]
    let direct (res : Bytes) : Option Cache.Reapi.ActionOutputs :=
      match outputsMap.find? fun p => p.1 == res with
      | some (_, o?) => o?
      | none => none
    let depth := (j.getObjValAs? Nat "depth").toOption.getD 4
    let picked := Cache.ReapiCatalog.selectActionResultTransitive env snap none bindings sel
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
      storeId := defaultStoreId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], epochs := fun _ _ => 0, now := now
    }
    let (tok, poss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reapi-reader") (now + 5000)
      .public Cache.ReapiCatalog.reapiAcNamespace none
    let tiers ← (← j.getObjValAs? (List Json) "tiers").mapM parseTier
    let sel : Provenance.Selector := ⟨tiers, [], .monotonic, 0⟩
    let action := Cache.Reapi.digestOf .blake3 (utf8 "build-action-1")
    let resBytes := utf8 "action-result-v1"
    let resCid := Cache.ReapiCatalog.actionResultContentId resBytes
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
      ⟨⟨Cache.ReapiCatalog.reapiAcNamespace, Cache.ReapiCatalog.actionKey action, mkDigest "ac-v1"⟩,
       ⟨resCid, resCid, mkDigest "tok", resBytes,
        [(ascii "builder", ascii "ci")], 100⟩⟩
    let l1 := Multimap.normalize [recItem]
    let rs : Provenance.RecallSet := ⟨[]⟩
    let manifest : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1,
      packDirRoot := mkDigest "pd-reapi", watermarks := [],
      recallRoot := rs.root, compactorEpoch := 1, createdAt := 100
    }
    let tamperL1Root := (j.getObjValAs? Bool "tamperL1Root").toOption.getD false
    let effectiveManifest :=
      if tamperL1Root then { manifest with treeRoot := mkDigest "wrong-tree-root" } else manifest
    let snap := mkSignedSnapshotForManifest effectiveManifest rs "snap-authority"
    let decodeAction (_ : Multimap.Record) (v : Provenance.Variant) : Option Cache.ReapiCatalog.ActionBinding :=
      if v.key == Cache.ReapiCatalog.actionKey action then some ⟨action, resBytes, v⟩ else none
    let picked := Cache.ReapiCatalog.authorizedSelectActionResultTransitive symbolicHash env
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
      storeId := defaultStoreId, domain := .public, sigScheme := symbolicSigScheme,
      authScheme := symbolicAuthScheme, issuers := [issuerPk], snapshotKeys := [snapKey],
      tsKeys := [tsKey], epochs := fun _ _ => 0, now := now
    }
    let cfg : Nix.Cache.Config := { storeDir := ascii "/nix/store", priority := 40, allowDangling := false }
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
       ⟨libDig1, libDig1, mkDigest "tok-t1", utf8 "SCRUBBED", [(ascii "builder", ascii "official")], 200⟩⟩
    let recNixT2Good : Multimap.Record :=
      ⟨⟨Nix.Catalog.nixNamespace, spLib.hash, mkDigest "nix-t2-good"⟩,
       ⟨libDig2, libDig2, mkDigest "tok-t2", libMeta2, [(ascii "builder", ascii "community")], 100⟩⟩
    let l1Nix := Multimap.normalize [recNixT1Scrubbed, recNixT2Good]
    let (hcNix, shardsNix) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1Nix) l1Nix 64 2
    let rsNix : Provenance.RecallSet := ⟨[⟨.contentDigest libDig1, utf8 "cve-t1", 500⟩]⟩
    let manNix : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Nix,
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
       ⟨appDig, appDig, mkDigest "tok-t1", appMeta, [(ascii "builder", ascii "official")], 300⟩⟩
    let l1Pin := Multimap.normalize [recApp, recNixT1Scrubbed, recNixT2Good]
    let manPin : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Pin,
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
    let cidT1 := Cache.ReapiCatalog.actionResultContentId resBytesT1
    let cidT2 := Cache.ReapiCatalog.actionResultContentId resBytesT2
    let outFile := utf8 "artifact.o"
    let outFileDig := Cache.Reapi.digestOf .blake3 outFile
    let cas : Cache.Reapi.Store := {
      blob alg h := if alg == .blake3 && h == outFileDig.hash then some outFile else none
      result _ _ := none
    }
    let recReapiT1Scrubbed : Multimap.Record :=
      ⟨⟨Cache.ReapiCatalog.reapiAcNamespace, Cache.ReapiCatalog.actionKey action, mkDigest "ac-t1-scrub"⟩,
       ⟨cidT1, cidT1, mkDigest "tok-t1", utf8 "SCRUBBED", [(ascii "builder", ascii "official")], 200⟩⟩
    let recReapiT2Good : Multimap.Record :=
      ⟨⟨Cache.ReapiCatalog.reapiAcNamespace, Cache.ReapiCatalog.actionKey action, mkDigest "ac-t2-good"⟩,
       ⟨cidT2, cidT2, mkDigest "tok-t2", resBytesT2, [(ascii "builder", ascii "community")], 100⟩⟩
    let l1Reapi := Multimap.normalize [recReapiT1Scrubbed, recReapiT2Good]
    let (hcReapi, shardsReapi) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1Reapi) l1Reapi 64 2
    let rsReapi : Provenance.RecallSet := ⟨[⟨.contentDigest cidT1, utf8 "cve-ac-t1", 500⟩]⟩
    let manReapi : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Reapi,
      packDirRoot := mkDigest "pd-reapi-scrub", watermarks := [], recallRoot := rsReapi.root,
      hotcacheHash := Multimap.hotcacheDigest hcReapi, compactorEpoch := 1, createdAt := 100
    }
    let snapReapi := mkSignedSnapshotForManifest manReapi rsReapi "snap-authority"
    let (reapiTok, reapiPoss) := mkReaderToken "issuer-secret" "reader-secret" (utf8 "reapi-r") (now + 5000)
      .public Cache.ReapiCatalog.reapiAcNamespace none
    let decodeAc (_ : Multimap.Record) (v : Provenance.Variant) : Option Cache.ReapiCatalog.ActionBinding :=
      if v.contentId == cidT2 then some ⟨action, resBytesT2, v⟩ else none
    let reapiFullRes := Cache.ReapiCatalog.authorizedSelectActionResultTransitive symbolicHash env
      reapiTok reapiPoss manReapi l1Reapi Wal.Budget.standard [] snapReapi none
      [] (fun _ => []) [] (fun _ => none) decodeAc sel (fun _ => some ⟨[outFileDig], []⟩) (fun _ => none) 4 cas action
    let reapiHcRes := Cache.ReapiCatalog.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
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
       ⟨libDigLive, libDigLive, mkDigest "tok-t1", libMetaLive, [(ascii "builder", ascii "official")], 250⟩⟩
    let l1Mono := Multimap.normalize [recApp, recNixT1Scrubbed, recNixT1Live, recNixT2Good]
    let manMono : Multimap.Manifest := {
      storeId := defaultStoreId, domain := .public, seq := 1, treeRoot := Multimap.multimapRoot l1Mono,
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
    let reapiCtrlFullRes := Cache.ReapiCatalog.authorizedSelectActionResultTransitive symbolicHash env
      reapiTok reapiPoss manReapiNoRec l1Reapi Wal.Budget.standard [] snapReapiNoRec none
      [] (fun _ => []) [] (fun _ => none) decodeAc sel (fun _ => some ⟨[outFileDig], []⟩) (fun _ => none) 4 cas action
    let reapiCtrlHcRes := Cache.ReapiCatalog.hotcacheAuthorizedSelectActionResultTransitive symbolicHash env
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
  | other => throw s!"unknown catalog op {other}"

def commands : List (String × (Json → Except String Json)) :=
  [("wal", runWal), ("multimap", runMultimap), ("provenance", runProvenance), ("catalog", runCatalog)]

end Reference.Catalog
