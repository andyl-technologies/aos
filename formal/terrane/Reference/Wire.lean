import Lean.Data.Json
import Terrane.Edge
import Reference.Encoding
import Reference.History
import Reference.Security

/-!
# Reference commands: Wire

Five commands: `token` (token bytes, headers, signed bytes, freshness),
`route` (a request line to its route and what it requires), `status` (an
outcome to its status, body, errno, and advice), `gateway` (one request
against a small store), and `edge` (the same request against the edge
reader). Each namespace documents its input and output. This file only
translates JSON; every answer comes from `Terrane.Format.Token`,
`Terrane.Wire`, `Terrane.Wire.Gateway`, or `Terrane.Edge`.
-/

open Lean Terrane

namespace Reference.Wire

open Reference.Security (bytes text fieldOr parseDomain domainField refName refText)
open Reference.Encoding (hex unhex)
open Reference.History (parseDigest digestJson)

/-! ## Shared translation -/

def domainJson := Reference.Security.Domains.domainJson

def optional (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

def orNull {α : Type} (render : α → Json) : Option α → Json
  | some value => render value
  | none => Json.null

/-- How keys and signatures are written in a token: real bytes in
hexadecimal, or symbolic as in the `authorize` command. -/
structure Dialect where
  key : String → Except String Bytes
  signature : Json → Format.Token.Message → Except String Bytes

def hexDialect : Dialect where
  key := unhex
  signature j _ := do unhex (← fromJson? j)

/-- A 32-byte symbolic public key derived deterministically from its label
(or raw bytes if prefixed with `"raw:"` so negative tests can exercise bad key
lengths). -/
def symbolicKey (name : String) : Bytes :=
  if name.startsWith "raw:" then bytes (name.drop 4).toString
  else Blake3.hash256 (bytes name)

/-- A 64-byte symbolic signature binding `key` and `message`. -/
def sign (key message : Bytes) : Bytes :=
  Blake3.hash256 (key ++ 0 :: message) ++ Blake3.hash256 (key ++ 1 :: message)

/-- The symbolic signature algorithm: a signature verifies under a key
exactly when it names that key and those bytes. -/
def verify (key message signature : Bytes) : Bool := signature == sign key message

/-- Symbolic `Format.Commit.Scheme` for WAL, snapshot, timestamp, and
endorsement verification in wire/gateway/edge vectors. -/
def symbolicSigScheme : Format.Commit.Scheme where
  publicKey secret := Blake3.hash256 secret
  sign secret msg := sign (Blake3.hash256 secret) msg
  verify pk msg sig := sig == sign pk msg

/-- `{"key": K}` signs the bytes the model says are signed at that position;
`{"key": K, "over": TEXT}` signs other bytes. -/
def symbolic : Dialect where
  key name := pure (symbolicKey name)
  signature j message := do
    let key ← j.getObjValAs? String "key"
    match j.getObjValAs? String "over" with
    | .ok other => pure (sign (symbolicKey key) (bytes other))
    | .error _ => pure (sign (symbolicKey key) message.bytes)

def parseToken (dialect : Dialect) (j : Json) : Except String Authz.Token := do
  let root : Authz.RootBlock := {
    subject := bytes (← j.getObjValAs? String "subject")
    grants := ← (← j.getObjValAs? (List Json) "grants").mapM Security.Authorize.parseGrant
    expiry := ← j.getObjValAs? Nat "expiry"
    holder := ← dialect.key (← j.getObjValAs? String "holder")
    claims := ← Security.Authorize.parseClaims j
  }
  let signature ← dialect.signature (← j.getObjVal? "signature") (.root root)
  let mut token : Authz.Token := { root, signature, links := [] }
  for blockJson in fieldOr (List Json) j "blocks" [] do
    let block : Authz.Block := {
      grants := ← (← blockJson.getObjValAs? (List Json) "grants").mapM Security.Authorize.parseGrant
      caveats := ← (fieldOr (List Json) blockJson "caveats" []).mapM Security.Authorize.parseCaveat
      holder := ← dialect.key (← blockJson.getObjValAs? String "holder")
    }
    let signed ← dialect.signature (← blockJson.getObjVal? "signature")
      (.block token.lastSignature block)
    token := token.append block signed
  return token

def verbName : Authz.Verb → String
  | .read => "read"
  | .fork => "fork"
  | .commit => "commit"
  | .tag => "tag"
  | .admin => "admin"

def patternText (pattern : Authz.Pattern) : String :=
  "/".intercalate
    ((pattern.segments.map fun
      | .literal name => text name
      | .any => "*") ++ if pattern.rest then ["**"] else [])

def grantJson (grant : Authz.Grant) : Json :=
  Json.mkObj [("domain", domainJson grant.domain),
    ("pattern", Json.str (patternText grant.pattern)),
    ("verbs", toJson (grant.verbs.map verbName))]

def caveatJson : Authz.Caveat → Json
  | .before time => Json.mkObj [("before", toJson time)]
  | .ref pattern => Json.mkObj [("ref", Json.str (patternText pattern))]
  | .provenance labels =>
    Json.mkObj [("provenance", Json.arr (labels.map fun kv =>
      Json.mkObj [("key", Json.str (text kv.1)), ("value", Json.str (text kv.2))]).toArray)]

def tokenJson (token : Authz.Token) : Json :=
  let base := [
    ("subject", Json.str (text token.root.subject)),
    ("grants", Json.arr (token.root.grants.map grantJson).toArray),
    ("expiry", toJson token.root.expiry),
    ("holder", Json.str (hex token.root.holder))]
  let withClaims :=
    if token.root.claims.isEmpty then base
    else base ++ [("claims", Json.arr (token.root.claims.map fun kv =>
      Json.mkObj [("key", Json.str (text kv.1)), ("value", Json.str (text kv.2))]).toArray)]
  Json.mkObj (withClaims ++ [
    ("signature", Json.str (hex token.signature)),
    ("blocks", Json.arr (token.links.map fun link => Json.mkObj [
      ("grants", Json.arr (link.block.grants.map grantJson).toArray),
      ("caveats", Json.arr (link.block.caveats.map caveatJson).toArray),
      ("holder", Json.str (hex link.block.holder)),
      ("signature", Json.str (hex link.signature))]).toArray)])

def parseScopedLabelJson (row : Json) : Except String Provenance.ScopedLabel := do
  let scope ← match fieldOr String row "scope" "origin" with
    | "origin" => pure .origin
    | "endorsed" => pure .endorsed
    | "local" | "localPolicy" => pure .localPolicy
    | other => throw s!"unknown trust scope {other}"
  return ⟨scope, bytes (← row.getObjValAs? String "key"), bytes (← row.getObjValAs? String "value")⟩

def parseSelectorJson (j : Json) : Except String Provenance.Selector := do
  let tiers ← (fieldOr (List Json) j "tiers" []).mapM fun tj => do
    let req ← (fieldOr (List Json) tj "requiredLabels" []).mapM parseScopedLabelJson
    return ({
      name := bytes (fieldOr String tj "name" "tier")
      priority := fieldOr Nat tj "priority" 10
      requiredLabels := req
      allowFallbackOnMiss := fieldOr Bool tj "allowFallbackOnMiss" false
      allowFallbackOnRecall := fieldOr Bool tj "allowFallbackOnRecall" false
    } : Provenance.Tier)
  let reqLocal ← (fieldOr (List Json) j "requiredLocal" []).mapM parseScopedLabelJson
  let freshness ← match j.getObjVal? "freshness" with
    | .ok (.str "monotonic") | .error _ => pure .monotonic
    | .ok (.obj fj) => do
      match fieldOr String (.obj fj) "mode" "monotonic" with
      | "monotonic" => pure .monotonic
      | "strict" => pure (.strict (← Json.getObjValAs? (.obj fj) Nat "maxAge"))
      | other => throw s!"unknown freshness mode {other}"
    | _ => throw "invalid freshness selector"
  let localFloorSeq := fieldOr Nat j "localFloorSeq" 0
  return ⟨tiers, reqLocal, freshness, localFloorSeq⟩

/-! ## `token`: bytes, headers, signed bytes, freshness -/

namespace Token

open Format.Token

def proofJson (proof : Proof) : Json :=
  Json.mkObj [("timestamp", toJson proof.timestamp), ("nonce", Json.str (hex proof.nonce)),
    ("signature", Json.str (hex proof.signature))]

def entryJson (entry : Bytes × Nat) : Json :=
  Json.mkObj [("nonce", Json.str (hex entry.1)), ("timestamp", toJson entry.2)]

def blockMessages (previous : Bytes) : List Authz.Link → List Bytes
  | [] => []
  | link :: rest =>
    (Message.block previous link.block).bytes :: blockMessages link.signature rest

def encodeRun (source j : Json) : Except String Json := do
  let token ← parseToken hexDialect source
  let nowhere : Envelope := ⟨[], [], [], 0, [], []⟩
  let id := token.id Ident.id (scheme (fun _ _ _ => false) nowhere)
  let mut signed := [
    ("root", Json.str (hex (Message.root token.root).bytes)),
    ("blocks", toJson ((blockMessages token.signature token.links).map hex))]
  if let .ok request := j.getObjVal? "request" then
    let asked ← Security.Authorize.parseRequest request
    let proof : Proof := {
      timestamp := ← request.getObjValAs? Nat "timestamp"
      nonce := ← unhex (← request.getObjValAs? String "nonce")
      signature := []
    }
    let envelope := Envelope.of (bytes (← request.getObjValAs? String "method"))
      (bytes (← request.getObjValAs? String "target"))
      (bytes (← request.getObjValAs? String "body")) proof
    signed := signed ++
      [("request", Json.str (hex (Message.request token.lastSignature asked envelope).bytes))]
  return Json.mkObj [
    ("wellFormed", toJson (wellFormed token)),
    ("bytes", Json.str (hex (encode token))),
    ("authorization", Json.str (text (authorization token))),
    ("id", digestJson id),
    ("readBack", toJson (parseAuthorization (authorization token) == some token)),
    ("signed", Json.mkObj signed)]

def freshnessRun (j : Json) : Except String Json := do
  let seen ← (fieldOr (List Json) j "seen" []).mapM fun entry => do
    pure (← unhex (← entry.getObjValAs? String "nonce"), ← entry.getObjValAs? Nat "timestamp")
  let mut state : Replay := ⟨seen⟩
  let mut accepted : List Bool := []
  for event in ← j.getObjValAs? (List Json) "events" do
    let now ← event.getObjValAs? Nat "now"
    let timestamp ← event.getObjValAs? Nat "timestamp"
    let nonce ← unhex (← event.getObjValAs? String "nonce")
    let ok := state.accepts now timestamp nonce
    accepted := accepted ++ [ok]
    if ok then state := state.record now timestamp nonce
  return Json.mkObj [("accepted", toJson accepted),
    ("remembered", Json.arr (state.seen.map entryJson).toArray)]

def run (j : Json) : Except String Json := do
  if let .ok source := j.getObjVal? "encode" then return ← encodeRun source j
  if let .ok value := j.getObjValAs? String "decode" then
    return Json.mkObj [("token", orNull tokenJson (parseAuthorization (bytes value)))]
  if let .ok rawHex := j.getObjValAs? String "decodeHex" then
    let raw ← unhex rawHex
    return Json.mkObj [("token", orNull tokenJson (Format.Token.decode raw))]
  if let .ok source := j.getObjVal? "proof" then
    let proof : Proof := {
      timestamp := ← source.getObjValAs? Nat "timestamp"
      nonce := ← unhex (← source.getObjValAs? String "nonce")
      signature := ← unhex (← source.getObjValAs? String "signature")
    }
    return Json.mkObj [("wellFormed", toJson proof.wellFormed),
      ("header", Json.str (text proof.header))]
  if let .ok value := j.getObjValAs? String "proofHeader" then
    return Json.mkObj [("proof", orNull proofJson (Proof.parse (bytes value)))]
  if let .ok selObj := j.getObjVal? "selectorHeader" then
    let sel ← parseSelectorJson selObj
    let encoded := Terrane.Wire.encodeSelectorHeader sel
    let rawCbor := Terrane.Wire.selectorLayout.encode sel
    let parsedBack := Terrane.Wire.parseSelectorHeaderValue encoded
    let parsedRaw := parseSelectorHeader encoded
    let oversized := selectorHeader (List.replicate (maxSelectorBytes + 1) 0x00)
    let oversizedRejected := (parseSelectorHeader oversized).isNone
    let paddedRejected := (parseSelectorHeader (encoded ++ [0x3D])).isNone
    let emptyRejected := (parseSelectorHeader []).isNone
    let overCharLimitRejected :=
      (parseSelectorHeader (List.replicate (maxSelectorHeaderChars + 1) 0x41)).isNone
    let proof : Proof := ⟨1000, List.replicate 16 0x01, []⟩
    let envWithSel := Envelope.of (bytes "GET") (bytes "/v1/public/catalog/nix/abc") [] proof rawCbor
    let envNoSel := Envelope.of (bytes "GET") (bytes "/v1/public/catalog/nix/abc") [] proof []
    return Json.mkObj [
      ("headerName", Json.str (text selectorHeaderName)),
      ("encoded", Json.str (text encoded)),
      ("cborBytesLen", toJson rawCbor.length),
      ("rawRoundTrip", Json.bool (parsedRaw == some rawCbor)),
      ("selectorRoundTrip", Json.bool (parsedBack == some sel)),
      ("oversizedRejected", Json.bool oversizedRejected),
      ("paddedRejected", Json.bool paddedRejected),
      ("emptyRejected", Json.bool emptyRejected),
      ("overCharLimitRejected", Json.bool overCharLimitRejected),
      ("selectorHashBindsEnvelope", Json.bool (envWithSel.selectorHash != envNoSel.selectorHash)),
      ("selectorHashIsBlake3OfCbor", Json.bool (envWithSel.selectorHash == Blake3.hash256 rawCbor))
    ]
  if let .ok bundleObj := j.getObjVal? "tokenBundle" then
    let tok ← parseToken hexDialect (← bundleObj.getObjVal? "token")
    let sk ← unhex (← bundleObj.getObjValAs? String "holderSecretKey")
    let bundle : TokenBundle := ⟨tok, sk⟩
    let encoded := encodeTokenBundle bundle
    let decoded := decodeTokenBundle encoded
    let badBundle : TokenBundle := ⟨tok, List.replicate 16 0x55⟩
    let badEncoded := tokenBundleLayout.encode badBundle
    let badRejected := (decodeTokenBundle badEncoded).isNone
    return Json.mkObj [
      ("wellFormed", Json.bool bundle.wellFormed),
      ("cborBytesLen", toJson encoded.length),
      ("roundTrip", Json.bool (decoded == some bundle)),
      ("badSecretKeyRejected", Json.bool badRejected)
    ]
  freshnessRun (← j.getObjVal? "freshness")

end Token

/-! ## `route`: a request line to its unified 13-route form -/

namespace Route

open Terrane.Wire

/-- The target cut at its first `?`. -/
def cut (url : Bytes) : Bytes × Bytes :=
  (url.takeWhile (· != 0x3F), (url.dropWhile (· != 0x3F)).drop 1)

def routeJson : Wire.Route → Json
  | .store => Json.mkObj [("route", "store")]
  | .has domain => Json.mkObj [("route", "has"), ("domain", domainJson domain)]
  | .presign domain => Json.mkObj [("route", "presign"), ("domain", domainJson domain)]
  | .packGet domain pack =>
    Json.mkObj [("route", "packGet"), ("domain", domainJson domain), ("pack", digestJson pack)]
  | .packPut domain pack =>
    Json.mkObj [("route", "packPut"), ("domain", domainJson domain), ("pack", digestJson pack)]
  | .index domain pack =>
    Json.mkObj [("route", "index"), ("domain", domainJson domain), ("pack", digestJson pack)]
  | .walHead domain writer =>
    Json.mkObj [("route", "walHead"), ("domain", domainJson domain), ("writer", text writer)]
  | .walAppend domain writer =>
    Json.mkObj [("route", "walAppend"), ("domain", domainJson domain), ("writer", text writer)]
  | .walPackPut domain writer pack =>
    Json.mkObj [("route", "walPackPut"), ("domain", domainJson domain),
      ("writer", text writer), ("pack", digestJson pack)]
  | .catalogGet domain ns key allVariants =>
    Json.mkObj ([("route", Json.str "catalogGet"), ("domain", domainJson domain),
      ("ns", text ns), ("key", text key)] ++
      if allVariants then [("allVariants", Json.bool true)] else [])
  | .catalogScan domain ns pre limit after =>
    Json.mkObj [("route", "catalogScan"), ("domain", domainJson domain),
      ("ns", text ns), ("prefix", text pre), ("limit", toJson limit),
      ("after", orNull (Json.str ∘ text) after)]
  | .catalogManifest domain =>
    Json.mkObj [("route", "catalogManifest"), ("domain", domainJson domain)]
  | .endorse domain =>
    Json.mkObj [("route", "endorse"), ("domain", domainJson domain)]
  | .recall domain =>
    Json.mkObj [("route", "recall"), ("domain", domainJson domain)]
  | .globalRecall =>
    Json.mkObj [("route", "globalRecall")]

def requiredJson (needed : Authz.Request) : Json :=
  Json.mkObj [("domain", domainJson needed.domain), ("ref", orNull (Json.str ∘ refText) needed.ref),
    ("verb", verbName needed.verb)]

def renderedJson (route : Wire.Route) : Json :=
  let url := route.path ++ if route.query = [] then [] else 0x3F :: route.query
  Json.mkObj [("method", text route.method.text), ("url", text url)]

def conditionJson : Condition → Json
  | .create => "create"

def run (j : Json) : Except String Json := do
  let (path, query) := cut (bytes (← j.getObjValAs? String "url"))
  let route := (Method.parse (bytes (← j.getObjValAs? String "method"))).bind fun method =>
    parse method path query
  let ifNoneMatch := (optional String j "ifNoneMatch").map bytes
  let condition :=
    if ifNoneMatch.isSome then
      [("condition", orNull conditionJson (Condition.parse ifNoneMatch))]
    else []
  return Json.mkObj ([
    ("route", orNull routeJson route),
    ("required", orNull requiredJson (route.bind (·.required))),
    ("rendered", orNull renderedJson route)] ++ condition)

end Route

/-! ## `status`: an outcome on the wire -/

namespace Status

open Terrane.Wire

def parseOutcome (j : Json) : Except String Outcome := do
  match ← j.getObjValAs? String "outcome" with
  | "ok" => pure .ok
  | "created" => pure .created
  | "pending" => pure .pending
  | "partialContent" => pure .partialContent
  | "redirect" => return .redirect (bytes (← j.getObjValAs? String "location"))
  | "absent" => pure .absent
  | "conflict" => pure .conflict
  | "preconditionRequired" => pure .preconditionRequired
  | "invalid" => pure .invalid
  | "tooLarge" => pure .tooLarge
  | "unavailable" => return .unavailable (← j.getObjValAs? Nat "seconds")
  | "readOnly" => pure .readOnly
  | "quota" => pure .quota
  | "notServed" => return .notServed (bytes (← j.getObjValAs? String "home"))
  | "refused" => pure Finding.refused.outcome
  | other => throw s!"unknown outcome {other}"

def outcomeName : Outcome → String
  | .ok => "ok"
  | .created => "created"
  | .pending => "pending"
  | .partialContent => "partialContent"
  | .redirect _ => "redirect"
  | .absent => "absent"
  | .conflict => "conflict"
  | .preconditionRequired => "preconditionRequired"
  | .invalid => "invalid"
  | .tooLarge => "tooLarge"
  | .unavailable _ => "unavailable"
  | .readOnly => "readOnly"
  | .quota => "quota"
  | .notServed _ => "notServed"

def adviceJson : Advice → Json
  | .done => "done"
  | .recheck => "recheck"
  | .stop => "stop"
  | .reread => "reread"
  | .retry seconds => Json.mkObj [("retry", toJson seconds)]
  | .follow location => Json.mkObj [("follow", text location)]
  | .elsewhere home => Json.mkObj [("elsewhere", text home)]

def run (j : Json) : Except String Json := do
  let outcome ← parseOutcome j
  let isWrite := fieldOr Bool j "walWrite" (fieldOr Bool j "refWrite" false)
  return Json.mkObj [
    ("status", toJson outcome.status),
    ("code", toJson outcome.code),
    ("errno", toJson outcome.errno),
    ("error", orNull (fun errno : Errno => Json.str errno.name) outcome.error),
    ("body", orNull (fun value => Json.str (hex (Cbor.encode value))) outcome.body),
    ("retryAfter", orNull toJson outcome.retryAfter),
    ("location", orNull (Json.str ∘ text) outcome.location),
    ("advice", adviceJson (advice isWrite outcome))]

end Status

/-! ## `gateway` and `edge`: unified 12-route gateway and 6-route edge reader -/

namespace Gateway

open Terrane.Wire
open Terrane.Wire.Gateway
open Terrane.Provenance

def digests (j : Json) (key : String) : Except String (List Digest) := do
  (fieldOr (List String) j key []).mapM parseDigest

/-- Default 16-byte nonce for JSON fixtures that omit `"nonce"` / `"packNonce"`. -/
private def fixtureNonce : Bytes := List.replicate Format.Keys.nonceBytes 0

/-- Default 16-byte catalog ID for wire fixtures that omit `"catalogId"`. -/
private def defaultCatalogId : Bytes := List.replicate Wal.catalogIdBytes 0x42

/-- Default selector accepting any non-recalled variant under `.monotonic`. -/
private def defaultSelector : Selector :=
  ⟨[{ name := bytes "default", requiredLabels := [], priority := 0 }], [], .monotonic, 0⟩

def parseVariant (j : Json) : Except String Variant := do
  let ns := bytes (fieldOr String j "ns" "nix")
  let key := bytes (← j.getObjValAs? String "key")
  let contentId ← parseDigest (← j.getObjValAs? String "contentId")
  let variantId ← match optional String j "variantId" with
    | some v => parseDigest v
    | none => pure contentId
  let metadata := bytes (fieldOr String j "metadata" "")
  let attestedAt := fieldOr Nat j "attestedAt" 0
  return {
    ns, key, variantId, contentId
    unsignedPayloadHash := variantId
    metadata, attestedAt
    writerTokenId := ⟨List.replicate 32 0⟩
    rawSignature := []
    labels := []
  }

def parseRecallEntryJson (row : Json) : Except String Provenance.RecallEntry := do
  let kind ← row.getObjValAs? String "targetKind"
  let dig ← parseDigest (← row.getObjValAs? String "digest")
  let target ← match kind with
    | "contentDigest" => pure (.contentDigest dig)
    | "unsignedPayload" => pure (.unsignedPayload dig)
    | "tokenId" => pure (.tokenId dig (← row.getObjValAs? Nat "expiry"))
    | other => throw s!"unknown recall targetKind {other}"
  let reason := bytes (fieldOr String row "reason" "recalled")
  let recalledAt := fieldOr Nat row "recalledAt" 0
  return ⟨target, reason, recalledAt⟩

def parsePolicyJson (row : Json) : Except String Provenance.QuorumPolicy := do
  let endorsers := (fieldOr (List String) row "authorizedEndorsers" []).map symbolicKey
  return {
    labelKey := bytes (← row.getObjValAs? String "labelKey")
    labelValue := bytes (← row.getObjValAs? String "labelValue")
    threshold := fieldOr Nat row "threshold" (fieldOr Nat row "quorum" 1)
    authorizedEndorsers := endorsers
  }

def parseShelf (domain : Domains.Domain) (j : Json) : Except String Shelf := do
  let packs ← (fieldOr (List Json) j "packs" []).mapM fun row => do
    match Format.Pack.decodeIndex (← unhex (← row.getObjValAs? String "index")) with
    | some index =>
      let id ← parseDigest (← row.getObjValAs? String "id")
      let nonce ← match optional String row "nonce" with
        | some value => unhex value
        | none => pure fixtureNonce
      pure ((id, nonce), index)
    | none => throw "not a pack index"
  let tombstones ← (fieldOr (List Json) j "tombstones" []).mapM fun row => do
    let value : Format.Records.Tombstone :=
      ⟨← row.getObjValAs? Nat "epoch", ← row.getObjValAs? Nat "written"⟩
    let id ← parseDigest (← row.getObjValAs? String "pack")
    let nonce ← match optional String row "nonce" with
      | some value => unhex value
      | none =>
        match packs.find? (fun p => p.1.1 == id) with
        | some p => pure p.1.2
        | none => pure fixtureNonce
    pure ((id, nonce), value, ← row.getObjValAs? Nat "modified")
  let walPacks ← (fieldOr (List Json) j "walPacks" []).mapM fun row => do
    match Format.Pack.decodeIndex (← unhex (← row.getObjValAs? String "index")) with
    | some index =>
      let writer := bytes (← row.getObjValAs? String "writer")
      let id ← parseDigest (← row.getObjValAs? String "id")
      let nonce ← match optional String row "nonce" with
        | some value => unhex value
        | none => pure fixtureNonce
      pure ((writer, id, nonce), index)
    | none => throw "not a wal pack index"
  let walTombstones ← (fieldOr (List Json) j "walTombstones" []).mapM fun row => do
    let writer := bytes (← row.getObjValAs? String "writer")
    let id ← parseDigest (← row.getObjValAs? String "pack")
    let nonce ← match optional String row "nonce" with
      | some value => unhex value
      | none => pure fixtureNonce
    let mod ← row.getObjValAs? Nat "modified"
    pure (writer, id, nonce, mod)
  let catalog ← match j.getObjVal? "catalog" with
    | .error _ | .ok .null => pure DomainCatalog.empty
    | .ok cj => do
      let catId ← match optional String cj "catalogId" with
        | some h => unhex h
        | none => pure defaultCatalogId
      let hotcacheVars ← (fieldOr (List Json) cj "hotcache" []).mapM parseVariant
      let l1Records : List Multimap.Record := hotcacheVars.map fun v =>
        ⟨⟨v.ns, v.key, v.variantId⟩,
         ⟨v.contentId, v.unsignedPayloadHash, v.writerTokenId, v.metadata, [], v.attestedAt, v.kind⟩⟩
      let l1 : Multimap.Multimap := Multimap.normalize l1Records
      let (hc, hcShards) := Multimap.buildHotcacheWithShards (Multimap.multimapRoot l1) l1 64 4
      let watermarks ← (fieldOr (List Json) cj "watermarks" []).mapM fun row => do
        let w := bytes (← row.getObjValAs? String "writer")
        let s ← row.getObjValAs? Nat "seq"
        let wh ← match optional String row "walHash" with
          | some h => parseDigest h
          | none => pure Wal.genesisHash
        pure (w, ({ seq := s, walHash := wh } : Wal.Watermark))
      let walSlots ← (fieldOr (List Json) cj "walSlots" []).mapM fun row => do
        let w := bytes (← row.getObjValAs? String "writer")
        let s ← row.getObjValAs? Nat "seq"
        pure (w, ([⟨s, none⟩] : List Wal.ListedWalObject))
      let manifestSeq? := optional Nat cj "manifestSeq"
      let epoch := fieldOr Nat cj "compactorEpoch" 1
      let snapKey := symbolicKey (fieldOr String cj "snapshotKey" "snap-authority")
      let tsKey := symbolicKey (fieldOr String cj "tsKey" "ts-authority")
      let revokedToks ← (fieldOr (List Json) cj "revokedTokens" []).mapM fun tokJ => do
        let tok ← parseToken symbolic tokJ
        let nowhere : Format.Token.Envelope := ⟨[], [], [], 0, [], []⟩
        let tokId := tok.id Ident.id (Format.Token.scheme verify nowhere)
        pure (⟨.tokenId tokId tok.root.expiry, bytes "revoked", 0⟩ : Provenance.RecallEntry)
      let explicitRecalls ← (fieldOr (List Json) cj "recalls" []).mapM parseRecallEntryJson
      let uncompactedRecalls ← (fieldOr (List Json) cj "uncompactedRecalls" []).mapM parseRecallEntryJson
      let snapRecalls : RecallSet := ⟨Provenance.canonicalizeRecalls (revokedToks ++ explicitRecalls)⟩
      let catRecalls : RecallSet :=
        ⟨Provenance.canonicalizeRecalls (revokedToks ++ explicitRecalls ++ uncompactedRecalls)⟩
      let (manifest?, snap?, ts?) :=
        match manifestSeq? with
        | none => (none, none, none)
        | some seq =>
          let prevSeq := if seq ≤ 1 then 0 else seq - 1
          let prevHash : Digest :=
            if seq ≤ 1 then Wal.genesisHash
            else ⟨Blake3.hash256 (bytes "prev-manifest-" ++ decimal prevSeq)⟩
          let m : Multimap.Manifest := {
            catalogId := catId
            domain := domain
            seq := seq
            prevSeq := prevSeq
            prevManifestHash := prevHash
            treeRoot := Multimap.multimapRoot l1
            packDirRoot := Wal.genesisHash
            watermarks := watermarks
            recallRoot := snapRecalls.root
            hotcacheHash := Multimap.hotcacheDigest hc
            compactorEpoch := epoch
            createdAt := 0
          }
          let baseSnap := Snapshot.ofManifest m snapRecalls snapKey []
          let tamperSnap := fieldOr Bool cj "tamperSnapshotSig" false
          let snap := { baseSnap with signature :=
            if tamperSnap then List.replicate 64 0xEE else sign snapKey (Snapshot.preimage baseSnap) }
          let ts? := (optional Nat cj "timestampAt").map fun t =>
            let baseTs : Timestamp := {
              catalogId := catId
              domain := domain
              snapshotSeq := snap.manifestSeq
              snapshotHash := snap.digest
              issuedAt := t
              expiresAt := t + 300
              signer := tsKey
              signature := []
            }
            { baseTs with signature := sign tsKey (Timestamp.preimage baseTs) }
          (some m, some snap, ts?)
      pure {
        DomainCatalog.empty with
        manifest := manifest?
        snapshot := snap?
        timestamp := ts?
        l1 := l1
        hotcache := some (hc, hcShards)
        wals := walSlots
        recalls := catRecalls
        cacheFresh := fieldOr Bool cj "cacheFresh" true
      }
  return { packs, tombstones, catalog, walPacks, walTombstones }

def parseShelves (rows : List Json) : Except String (Domains.Domain → Shelf) := do
  let shelves ← rows.mapM fun row => do
    let d ← domainField row "domain"
    pure (d, ← parseShelf d row)
  return fun domain => (shelves.lookup domain).getD Shelf.empty

/-- The symbolic URL signer. -/
def signUrl (key : Format.Keys.Key) (expires : Nat) : Bytes :=
  bytes "https://bucket.invalid/" ++ Format.Keys.render key ++ bytes "?expires=" ++
    decimal expires

def parseConfig (j : Json) : Except String Config := do
  let config := (j.getObjVal? "config").toOption.getD (Json.mkObj [])
  let objects ← (fieldOr (List Json) j "objects" []).mapM fun row => do
    pure (← parseDigest (← row.getObjValAs? String "id"), ← digests row "children")
  let packNonce ← match optional String config "packNonce" with
    | some value => unhex value
    | none => pure fixtureNonce
  let catalogId ← match optional String config "catalogId" with
    | some value => unhex value
    | none => pure defaultCatalogId
  let snapKeys := (fieldOr (List String) config "snapshotKeys" ["snap-authority"]).map symbolicKey
  let tsKeys := (fieldOr (List String) config "tsKeys" ["ts-authority"]).map symbolicKey
  let policies ← (fieldOr (List Json) config "policies" []).mapM parsePolicyJson
  let globalRecallEntries ← (fieldOr (List Json) config "globalRecalls" []).mapM parseRecallEntryJson
  return {
    catalogId := catalogId
    hash := Ident.id
    verify := verify
    sigScheme := symbolicSigScheme
    issuers := (fieldOr (List String) config "issuers" []).map symbolicKey
    snapshotKeys := snapKeys
    tsKeys := tsKeys
    children := fun id => (objects.lookup id).getD []
    fuel := objects.length + 1
    sign := signUrl
    info := bytes (fieldOr String config "info" "")
    budget := Wal.Budget.standard
    policies := policies
    localLabels := fun _ => []
    closureOf :=
      if fieldOr Bool config "closureOfContentId" false then fun r => some r.val.contentId
      else fun _ => none
    defaultSelector := defaultSelector
    globalRecalls := ⟨Provenance.canonicalizeRecalls globalRecallEntries⟩
    minFreshness := optional Nat config "minFreshness"
    decompress := some
    writable := fieldOr Bool config "writable" true
    maxPack := fieldOr Nat config "maxPack" 1048576
    room := fieldOr Nat config "room" 1048576
    packNonce := packNonce
  }

def parseBody (token? : Option Authz.Token) (j : Json) : Except String Bytes := do
  if let .ok ids := j.getObjValAs? (List String) "ids" then
    return Cbor.encode (idsValue (← ids.mapM parseDigest))
  if let .ok ranges := j.getObjValAs? (List Json) "ranges" then
    let ranges ← ranges.mapM fun row => do
      pure (Range.mk (← parseDigest (← row.getObjValAs? String "pack"))
        (← row.getObjValAs? Nat "offset") (← row.getObjValAs? Nat "length"))
    return Cbor.encode (rangesValue ranges)
  if let .ok wseg := j.getObjVal? "walSegment" then
    let tok ← match token? with
      | some t => pure t
      | none => throw "walSegment body requires request token"
    let dom ← domainField wseg "domain"
    let writer := bytes (← wseg.getObjValAs? String "writer")
    let seq ← wseg.getObjValAs? Nat "seq"
    let ns := bytes (← wseg.getObjValAs? String "ns")
    let key := bytes (← wseg.getObjValAs? String "key")
    let cid ← parseDigest (← wseg.getObjValAs? String "contentId")
    let md := bytes (fieldOr String wseg "metadata" "")
    let attestedAt ← wseg.getObjValAs? Nat "attestedAt"
    let signerKey := symbolicKey (← wseg.getObjValAs? String "signerKey")
    let prevHash ← match optional String wseg "prevWalHash" with
      | some h => parseDigest h
      | none => pure Wal.genesisHash
    let catId ← match optional String wseg "catalogId" with
      | some h => unhex h
      | none => pure defaultCatalogId
    let entries : List Wal.WalEntry := [{ ns, key, contentId := cid, metadata := md, attestedAt }]
    let baseHdr : Wal.SegmentHeader := {
      catalogId := catId
      domain := dom
      writerId := writer
      seq := seq
      prevWalHash := prevHash
      baseL1Epoch := 0
      deltaPacks := []
      token := tok
      segmentMerkleRoot := Wal.merkleRoot entries
      filterSummary := []
      signer := signerKey
      signature := []
    }
    let sig := sign signerKey (Wal.segmentPreimage baseHdr)
    return Wal.encodeSegment { header := { baseHdr with signature := sig }, entries }
  if let .ok ej := j.getObjVal? "endorsement" then
    let catId ← match optional String ej "catalogId" with
      | some h => unhex h
      | none => pure defaultCatalogId
    let dom ← domainField ej "domain"
    let ns := bytes (fieldOr String ej "ns" "nix")
    let key := bytes (fieldOr String ej "key" "k")
    let cid ← parseDigest (← ej.getObjValAs? String "contentId")
    let closure? ← match optional String ej "closureDigest" with
      | some h => some <$> parseDigest h
      | none => pure none
    let endorser := symbolicKey (← ej.getObjValAs? String "endorserKey")
    let base : Provenance.Endorsement := {
      target := ⟨catId, dom, ns, key, cid, closure?⟩
      labelKey := bytes (← ej.getObjValAs? String "labelKey")
      labelValue := bytes (← ej.getObjValAs? String "labelValue")
      expiresAt := optional Nat ej "expiresAt"
      endorser := endorser
      signature := []
    }
    let sig := sign endorser (Provenance.endorsementPreimage base)
    return encodeEndorsement { base with signature := sig }
  if let .ok rj := j.getObjVal? "recallRequest" then
    let recEntry ← parseRecallEntryJson rj
    let root? ← match rj.getObjVal? "rootToken" with
      | .ok tj => some <$> (·.root) <$> parseToken symbolic tj
      | .error _ => pure none
    return encodeRecallRequest (recEntry, root?)
  if let .ok source := j.getObjValAs? String "hex" then
    return ← unhex source
  return bytes (← j.getObjValAs? String "text")

def parseRequest (j : Json) : Except String Request := do
  let method ← match Method.parse (bytes (← j.getObjValAs? String "method")) with
    | some method => pure method
    | none => throw "unknown method"
  let (path, query) := Route.cut (bytes (← j.getObjValAs? String "url"))
  let token ← match j.getObjVal? "token" with
    | .ok source => some <$> parseToken symbolic source
    | .error _ => pure none
  let body ← match j.getObjVal? "body" with
    | .ok source => parseBody token source
    | .error _ => pure []
  let range ← match j.getObjVal? "range" with
    | .error _ | .ok .null => pure none
    | .ok val =>
      match fromJson? (α := List Nat) val with
      | .ok [first, length] => pure (some (first, length))
      | _ => throw "range must be a pair [offset, length] of natural numbers"
  let selectorBytes ← match j.getObjVal? "selector" with
    | .ok sj => encodeSelector <$> parseSelectorJson sj
    | .error _ =>
      match optional String j "selectorHex" with
      | some h => unhex h
      | none => pure []
  let unsigned : Request := {
    method, path, query, token, proof := none
    ifNoneMatch := (optional String j "ifNoneMatch").map bytes
    range, body, selectorBytes
  }
  let proof ← match j.getObjVal? "proof" with
    | .error _ => pure none
    | .ok source => do
      let stamped : Format.Token.Proof := {
        timestamp := ← source.getObjValAs? Nat "timestamp"
        nonce := bytes (← source.getObjValAs? String "nonce")
        signature := []
      }
      let needed := ((parse method path query).bind (·.required)).getD ⟨.public, none, .read⟩
      let previous := (token.map (·.lastSignature)).getD []
      let message := Format.Token.Message.request previous needed (unsigned.envelope stamped)
      let signature ← symbolic.signature (← source.getObjVal? "signature") message
      pure (some { stamped with signature })
  return { unsigned with proof }

def rangeJson (range : Option (Nat × Nat)) : Json :=
  orNull (fun pair => toJson [pair.1, pair.2]) range

def catalogRowJson (row : CatalogRow) : Json :=
  Json.mkObj [
    ("key", text row.key),
    ("contentId", digestJson row.contentId),
    ("variantId", digestJson row.variantId),
    ("metadata", text row.metadata)
  ]

def scopedLabelJson (l : Provenance.ScopedLabel) : Json :=
  Json.mkObj [
    ("scope", match l.scope with
      | .origin => "origin"
      | .endorsed => "endorsed"
      | .localPolicy => "local"),
    ("key", text l.key),
    ("value", text l.value)
  ]

def catalogVariantRowJson (row : CatalogVariantRow) : Json :=
  Json.mkObj [
    ("variantId", digestJson row.variantId),
    ("contentId", digestJson row.contentId),
    ("kind", match row.kind with | .live => "live" | .tombstone => "tombstone"),
    ("attestedAt", toJson row.attestedAt),
    ("metadata", text row.metadata),
    ("labels", Json.arr (row.labels.map scopedLabelJson).toArray)
  ]

def bodyJson : Body → Json
  | .none => Json.null
  | .info content => Json.mkObj [("info", text content)]
  | .bitmap present => Json.mkObj [("present", toJson present)]
  | .pack domain id range =>
    Json.mkObj [("pack", digestJson id), ("domain", domainJson domain), ("range", rangeJson range)]
  | .index stored => Json.mkObj [("index", hex (Format.Pack.encodeIndex stored))]
  | .links links =>
    Json.mkObj [("links", Json.arr (links.map (orNull fun link =>
      Json.mkObj [("url", text link.url), ("expires", toJson link.expires)])).toArray)]
  | .catalogRow row => Json.mkObj [("row", catalogRowJson row)]
  | .catalogVariants rows =>
    Json.mkObj [("variants", Json.arr (rows.map catalogVariantRowJson).toArray)]
  | .catalogScan rows nextAfter =>
    Json.mkObj [
      ("rows", Json.arr (rows.map catalogRowJson).toArray),
      ("nextAfter", orNull (Json.str ∘ text) nextAfter)
    ]
  | .manifest summary =>
    Json.mkObj [
      ("epoch", toJson summary.epoch),
      ("seq", toJson summary.seq),
      ("hotcacheDigest", digestJson summary.hotcacheDigest),
      ("snapshotSeq", toJson summary.snapshotSeq),
      ("timestampNow", orNull toJson summary.timestampNow)
    ]
  | .walPackPutResponse nonce =>
    Json.mkObj [("nonce", hex nonce)]
  | .walHead nextSeq prevHash =>
    Json.mkObj [("nextSeq", toJson nextSeq), ("expectedPrevWalHash", digestJson prevHash)]

def detailJson : Outcome → Json
  | .unavailable seconds => Json.mkObj [("seconds", toJson seconds)]
  | .redirect location => Json.mkObj [("location", text location)]
  | .notServed home => Json.mkObj [("home", text home)]
  | _ => Json.null

def keyJson (key : Format.Keys.Key) : Json :=
  text (Format.Keys.render key)

def operationJson : Operation → Json
  | .create key value => Json.mkObj [("create", keyJson key), ("value", hex value)]
  | .createWal key value => Json.mkObj [("createWal", text key.render), ("value", hex value)]
  | .createCatalog key value => Json.mkObj [("createCatalog", text key.render), ("value", hex value)]

def effectFields : Effect → List (String × Json)
  | .putPack domain pack _ _ _ => [("putPack", digestJson pack), ("domain", domainJson domain)]
  | .putWal domain writer seq _ _ =>
    [("putWal", text writer), ("domain", domainJson domain), ("seq", toJson seq)]
  | .putWalPack domain writer pack _ _ _ =>
    [("putWalPack", digestJson pack), ("domain", domainJson domain), ("writer", text writer)]
  | .putEndorsement domain _ => [("putEndorsement", domainJson domain)]
  | .putRecall domain _ => [("putRecall", domainJson domain)]
  | .putGlobalRecall _ => [("putGlobalRecall", Json.bool true)]

def effectJson (effect : Effect) : Json :=
  Json.mkObj (effectFields effect ++
    [("requests", Json.arr (effect.operations.map operationJson).toArray)])

def responseFields (response : Response) : List (String × Json) := [
  ("status", toJson response.outcome.status),
  ("outcome", Status.outcomeName response.outcome),
  ("detail", detailJson response.outcome),
  ("body", bodyJson response.body),
  ("bytes", orNull (Json.str ∘ hex) response.bytes)]

def run (j : Json) : Except String Json := do
  let config ← parseConfig j
  let shelves ← parseShelves (fieldOr (List Json) j "store" [])
  let backing ← match j.getObjVal? "backing" with
    | .ok (.arr rows) => some <$> parseShelves rows.toList
    | _ => pure none
  let seen ← (fieldOr (List Json) j "seen" []).mapM fun entry => do
    pure (bytes (← entry.getObjValAs? String "nonce"), ← entry.getObjValAs? Nat "timestamp")
  let request ← parseRequest (← j.getObjVal? "request")
  let result := handle config ⟨shelves, ⟨seen⟩, backing⟩ (← j.getObjValAs? Nat "now") request
  return Json.mkObj (responseFields result.response ++ [
    ("effects", Json.arr (result.effects.map effectJson).toArray),
    ("remembered", Json.arr (result.replay.seen.map fun (nonce, timestamp) =>
      Json.mkObj [("nonce", text nonce), ("timestamp", toJson timestamp)]).toArray)])

def edgeRun (j : Json) : Except String Json := do
  let config ← parseConfig j
  let shelves ← parseShelves (fieldOr (List Json) j "store" [])
  let request ← parseRequest (← j.getObjVal? "request")
  let home := bytes (fieldOr String j "home" "")
  return Json.mkObj (responseFields
    (Edge.handle config.toReader home shelves (← j.getObjValAs? Nat "now") request))

end Gateway

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) := [
  ("token", Token.run),
  ("route", Route.run),
  ("status", Status.run),
  ("gateway", Gateway.run),
  ("edge", Gateway.edgeRun)
]

end Reference.Wire
