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

Text in an input stands for bytes by its UTF-8 encoding. `HEX` is lowercase
hexadecimal. `ID` is an identifier's text, `blake3:<64 hex>`. A domain is
`"public"` or `"private:NAME"` in JSON (in a URL it is `public` or
`private/NAME`, as in a store key); a ref name and a pattern are
`/`-separated text. `GRANT`, `CAVEAT`, and `VERB` are those of the `authorize` command.
`RECORD` is the ref record of the `refs` command:
`{"target": ID | null, "seq": NAT, "epoch": NAT, "retired": [{"commit": ID, "time": NAT}]}`.
-/

open Lean Terrane

namespace Reference.Wire

open Reference.Security (bytes text fieldOr parseDomain domainField refName refText)
open Reference.Encoding (hex unhex)
open Reference.History (parseDigest digestJson parseRecord recordJson)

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
  | .epoch name value =>
    Json.mkObj [("epoch", Json.mkObj [("ref", Json.str (refText name)), ("value", toJson value)])]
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

/-! ## `token`: bytes, headers, signed bytes, freshness

```text
input:  {"encode": TOKEN, "request": SIGNED}       "request" is optional
output: {"wellFormed": BOOL, "bytes": HEX, "authorization": TEXT, "id": ID,
         "readBack": BOOL,
         "signed": {"root": HEX, "blocks": [HEX, ...], "request": HEX}}
TOKEN:  {"subject": TEXT, "grants": [GRANT, ...], "expiry": NAT, "holder": HEX,
         "signature": HEX,
         "blocks": [{"grants": [GRANT, ...], "caveats": [CAVEAT, ...],
                     "holder": HEX, "signature": HEX}, ...]}
SIGNED: {"domain": DOMAIN, "ref": NAME, "verb": VERB, "method": TEXT,
         "target": TEXT, "body": TEXT, "timestamp": NAT, "nonce": HEX}

input:  {"decode": TEXT}                           an Authorization value
output: {"token": TOKEN | null}

input:  {"proof": {"timestamp": NAT, "nonce": HEX, "signature": HEX}}
output: {"wellFormed": BOOL, "header": TEXT}

input:  {"proofHeader": TEXT}                      a Terrane-Proof value
output: {"proof": {"timestamp": NAT, "nonce": HEX, "signature": HEX} | null}

input:  {"freshness": {"seen": [{"nonce": HEX, "timestamp": NAT}, ...],
                       "events": [{"now": NAT, "timestamp": NAT, "nonce": HEX}, ...]}}
output: {"accepted": [BOOL, ...], "remembered": [{"nonce": HEX, "timestamp": NAT}, ...]}
```

`signed` gives the exact bytes each signature is made over: the authority
block's, each attenuation block's in order, and with `"request"` the
possession signature's. `readBack` says whether decoding `authorization`
gives the token back. In `freshness` the events are presented in order; each
accepted one is recorded before the next is judged, and `remembered` is the
replay state at the end.
-/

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
  let nowhere : Envelope := ⟨[], [], [], 0, []⟩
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
  freshnessRun (← j.getObjVal? "freshness")

end Token

/-! ## `route`: a request line to its route

```text
input:  {"method": TEXT, "url": TEXT, "ifMatch": TEXT, "ifNoneMatch": TEXT}
output: {"route": ROUTE | null,
         "required": {"domain": DOMAIN, "ref": NAME | null, "verb": VERB} | null,
         "rendered": {"method": TEXT, "url": TEXT} | null,
         "condition": "create" | {"swap": NAT} | null}
ROUTE:  {"route": "store"}
      | {"route": "has" | "presign", "domain": DOMAIN}
      | {"route": "packGet" | "packPut" | "index", "domain": DOMAIN, "pack": ID}
      | {"route": "refGet" | "refPut", "domain": DOMAIN, "name": NAME}
      | {"route": "refList", "domain": DOMAIN, "prefix": NAME}
      | {"route": "log", "domain": DOMAIN, "name": NAME, "from": NAT}
```

`url` is the request target; it is cut at its first `?` into path and
query. `route` is `null` when the method or the target names no route.
`required` is `null` for a route that needs no token. `rendered` is the
canonical request line of the route. `condition` is present when either
header is given: what the two headers of a ref PUT state, or `null` when
they are not exactly one valid condition.
-/

namespace Route

open Terrane.Wire

/-- The target cut at its first `?`. -/
def cut (url : Bytes) : Bytes × Bytes :=
  (url.takeWhile (· != 0x3F), (url.dropWhile (· != 0x3F)).drop 1)

def nameText (name : Refs.Name) : String := text name.render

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
  | .refGet domain name =>
    Json.mkObj [("route", "refGet"), ("domain", domainJson domain), ("name", nameText name)]
  | .refPut domain name =>
    Json.mkObj [("route", "refPut"), ("domain", domainJson domain), ("name", nameText name)]
  | .refList domain pre =>
    Json.mkObj [("route", "refList"), ("domain", domainJson domain), ("prefix", refText pre)]
  | .log domain name start =>
    Json.mkObj [("route", "log"), ("domain", domainJson domain), ("name", nameText name),
      ("from", toJson start)]

def requiredJson (needed : Authz.Request) : Json :=
  Json.mkObj [("domain", domainJson needed.domain), ("ref", orNull (Json.str ∘ refText) needed.ref),
    ("verb", verbName needed.verb)]

def renderedJson (route : Wire.Route) : Json :=
  let url := route.path ++ if route.query = [] then [] else 0x3F :: route.query
  Json.mkObj [("method", text route.method.text), ("url", text url)]

def conditionJson : Condition → Json
  | .create => "create"
  | .swap seq => Json.mkObj [("swap", toJson seq)]

def run (j : Json) : Except String Json := do
  let (path, query) := cut (bytes (← j.getObjValAs? String "url"))
  let route := (Method.parse (bytes (← j.getObjValAs? String "method"))).bind fun method =>
    parse method path query
  let ifMatch := (optional String j "ifMatch").map bytes
  let ifNoneMatch := (optional String j "ifNoneMatch").map bytes
  let condition :=
    if ifMatch.isSome || ifNoneMatch.isSome then
      [("condition", orNull conditionJson (Condition.parse ifMatch ifNoneMatch))]
    else []
  return Json.mkObj ([
    ("route", orNull routeJson route),
    ("required", orNull requiredJson (route.bind (·.required))),
    ("rendered", orNull renderedJson route)] ++ condition)

end Route

/-! ## `status`: an outcome on the wire

```text
input:  {"outcome": NAME, "refWrite": BOOL, "current": RECORD | null,
         "seconds": NAT, "location": TEXT, "home": TEXT}
NAME:   "ok" | "created" | "pending" | "partialContent" | "notModified" | "redirect"
      | "absent" | "conflict" | "preconditionRequired" | "invalid" | "tooLarge"
      | "unavailable" | "readOnly" | "quota" | "notServed" | "refused"
output: {"status": NAT, "code": NAT, "errno": NAT, "error": TEXT | null,
         "body": HEX | null, "retryAfter": NAT | null, "location": TEXT | null,
         "advice": ADVICE}
ADVICE: "done" | "recheck" | "stop" | "reread" | {"retry": NAT} | {"follow": TEXT}
      | {"elsewhere": TEXT}
```

`current` belongs to `conflict`, `seconds` to `unavailable`, `location` to
`redirect`, and `home` to `notServed`. `refused` is the gateway's finding
for a request it does not allow; it is put on the wire as `absent`.
`refWrite` (default false) says the request was a ref PUT, which changes the
advice. `error` is the name of the errno, `null` for a success. `body` is the
canonical CBOR of the failure body.
-/

namespace Status

open Terrane.Wire

def parseOutcome (j : Json) : Except String Outcome := do
  match ← j.getObjValAs? String "outcome" with
  | "ok" => pure .ok
  | "created" => pure .created
  | "pending" => pure .pending
  | "partialContent" => pure .partialContent
  | "notModified" => pure .notModified
  | "redirect" => return .redirect (bytes (← j.getObjValAs? String "location"))
  | "absent" => pure .absent
  | "conflict" => return .conflict (← Reference.History.parseRecordOpt j "current")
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
  | .notModified => "notModified"
  | .redirect _ => "redirect"
  | .absent => "absent"
  | .conflict _ => "conflict"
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
  return Json.mkObj [
    ("status", toJson outcome.status),
    ("code", toJson outcome.code),
    ("errno", toJson outcome.errno),
    ("error", orNull (fun errno : Errno => Json.str errno.name) outcome.error),
    ("body", orNull (fun value => Json.str (hex (Cbor.encode value)))
      (outcome.body Format.RefRecord.encode)),
    ("retryAfter", orNull toJson outcome.retryAfter),
    ("location", orNull (Json.str ∘ text) outcome.location),
    ("advice", adviceJson (advice (fieldOr Bool j "refWrite" false) outcome))]

end Status

/-! ## `gateway` and `edge`: one request against a small store

```text
input:  {"config": {"issuers": [KEY, ...], "info": TEXT, "writable": BOOL,
                    "maxPack": NAT, "room": NAT, "delay": NAT, "skew": NAT,
                    "packNonce": HEX},
         "objects": [{"id": ID, "children": [ID, ...]}, ...],
         "descends": [{"new": ID, "old": ID}, ...],
         "stamps": [{"commit": ID, "token": ID, "time": NAT}, ...],
         "invalidCommits": [ID, ...],
         "store": [{"domain": DOMAIN,
                    "packs": [{"id": ID, "index": HEX, "nonce": HEX}, ...],
                    "tombstones": [{"pack": ID, "epoch": NAT, "written": NAT,
                                    "modified": NAT}, ...],
                    "refs": [{"name": NAME, "record": RECORD}, ...],
                    "logs": [{"name": NAME, "record": RECORD}, ...]}, ...],
         "seen": [{"nonce": TEXT, "timestamp": NAT}, ...],
         "now": NAT,
         "home": TEXT,
         "request": {"method": TEXT, "url": TEXT, "token": TOKEN,
                     "proof": {"timestamp": NAT, "nonce": TEXT, "signature": SIG},
                     "ifMatch": TEXT, "ifNoneMatch": TEXT, "range": [NAT, NAT],
                     "body": BODY}}
TOKEN:  the token of the `authorize` command (symbolic keys and signatures)
SIG:    {"key": KEY} | {"key": KEY, "over": TEXT}
BODY:   {"ids": [ID, ...]} | {"ranges": [{"pack": ID, "offset": NAT, "length": NAT}, ...]}
      | {"record": RECORD} | {"hex": HEX} | {"text": TEXT}

output: {"status": NAT, "outcome": NAME, "detail": DETAIL, "body": ANSWER,
         "bytes": HEX | null,
         "effects": [EFFECT, ...],                              gateway only
         "remembered": [{"nonce": TEXT, "timestamp": NAT}, ...]}   gateway only
DETAIL: null | {"current": RECORD | null} | {"seconds": NAT} | {"location": TEXT}
      | {"home": TEXT}
ANSWER: null | {"info": TEXT} | {"present": [BOOL, ...]}
      | {"pack": ID, "domain": DOMAIN, "range": [NAT, NAT] | null}
      | {"index": HEX}
      | {"record": RECORD, "etag": TEXT}
      | {"refs": [{"name": NAME, "commit": ID}, ...]}
      | {"log": [RECORD, ...]}
      | {"links": [{"url": TEXT, "expires": NAT} | null, ...]}
EFFECT: {"putPack": ID, "domain": DOMAIN, "requests": [REQUEST, ...]}
      | {"restore": ID, "domain": DOMAIN, "requests": [REQUEST, ...]}
      | {"swapRef": NAME, "domain": DOMAIN, "expected": RECORD | null, "new": RECORD,
         "requests": [REQUEST, ...]}
      | {"appendLog": NAME, "domain": DOMAIN, "record": RECORD,
         "commit": {"token": ID, "time": NAT} | null, "requests": [REQUEST, ...]}
REQUEST: {"create": KEY, "value": HEX}
       | {"swap": KEY, "expected": HEX | null, "value": HEX}
       | {"delete": KEY}
```

Every field of `config` has a default: no issuers, empty `info`, writable,
`maxPack` and `room` 1048576, and the collector's standard `delay` and
`skew`. `objects` gives the identifiers each object names. `descends` lists
the pairs for which the new commit has the old one as an ancestor. `stamps`
gives the token identifier and time recorded in a commit, for the ref log;
a commit not listed has an empty token identifier and time 0. A pack of the
store is given by its identifier and the bytes of its index. A tombstone is
given by its value and its key's modification time. `seen` is the gateway's
replay state and `home` the home gateway's address for the edge.

A pack upload is verified with `Terrane.Ident.id` and the identity function
for zstd, as in the `pack` command. `requests` are the object-store requests
of an effect, in order; `KEY` is the key's text (`Format.Keys.render`).

Signatures are symbolic, as in the `authorize` command: `{"key": K}` is a
signature by `K` over exactly the bytes `Format.Token.Message.bytes` gives
for that position, so the possession signature covers the method, the URL,
the body, the timestamp, and the nonce of this very request. A presigned URL
is `https://bucket.invalid/<key>?expires=<time>`.

`bytes` is the response body as sent, or `null` when it is a stored pack.
The `edge` command takes the same input and gives the edge reader's
response; it has no effects and keeps no replay state, and ignores `seen`.
-/

namespace Gateway

open Terrane.Wire
open Terrane.Wire.Gateway

def digests (j : Json) (key : String) : Except String (List Digest) := do
  (fieldOr (List String) j key []).mapM parseDigest

def parseName (source : String) : Except String Refs.Name :=
  match Refs.Name.parse (bytes source) with
  | some name => pure name
  | none => throw s!"not a ref name: {source}"

def parseRows (j : Json) (key : String) : Except String (List (Refs.Name × Refs.Record)) :=
  (fieldOr (List Json) j key []).mapM fun row => do
    pure (← parseName (← row.getObjValAs? String "name"), ← parseRecord (← row.getObjVal? "record"))

/-- Default 16-byte nonce for legacy test JSON fixtures that omit `"nonce"` /
`"packNonce"`. Production `Gateway.Shelf` stores an explicit `(packId, nonce)`
key for every pack and tombstone with no fallback. -/
private def fixtureNonce : Bytes := List.replicate Format.Keys.nonceBytes 0

def parseShelf (j : Json) : Except String Shelf := do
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
  return {
    packs
    tombstones
    refs := ← parseRows j "refs"
    logs := ← parseRows j "logs"
  }

def parseShelves (rows : List Json) : Except String (Domains.Domain → Shelf) := do
  let shelves ← rows.mapM fun row => do pure (← domainField row "domain", ← parseShelf row)
  return fun domain => (shelves.lookup domain).getD Shelf.empty

/-- The symbolic URL signer. -/
def signUrl (key : Format.Keys.Key) (expires : Nat) : Bytes :=
  bytes "https://bucket.invalid/" ++ Format.Keys.render key ++ bytes "?expires=" ++
    decimal expires

def parseConfig (j : Json) : Except String Config := do
  let config := (j.getObjVal? "config").toOption.getD (Json.mkObj [])
  let objects ← (fieldOr (List Json) j "objects" []).mapM fun row => do
    pure (← parseDigest (← row.getObjValAs? String "id"), ← digests row "children")
  let ancestry ← (fieldOr (List Json) j "descends" []).mapM fun row => do
    pure (← parseDigest (← row.getObjValAs? String "new"),
      ← parseDigest (← row.getObjValAs? String "old"))
  let stamps ← (fieldOr (List Json) j "stamps" []).mapM fun row => do
    pure (← parseDigest (← row.getObjValAs? String "commit"),
      (← parseDigest (← row.getObjValAs? String "token"), ← row.getObjValAs? Nat "time"))
  let invalidCommits ← digests j "invalidCommits"
  let packNonce ← match optional String config "packNonce" with
    | some value => unhex value
    | none => pure fixtureNonce
  let standard := Collect.Timing.standard
  return {
    verify := verify
    issuers := (fieldOr (List String) config "issuers" []).map symbolicKey
    children := fun id => (objects.lookup id).getD []
    -- A chain of references in an acyclic graph passes through each listed
    -- object at most once and ends at one more.
    fuel := objects.length + 1
    sign := signUrl
    info := bytes (fieldOr String config "info" "")
    decompress := some
    writable := fieldOr Bool config "writable" true
    maxPack := fieldOr Nat config "maxPack" 1048576
    room := fieldOr Nat config "room" 1048576
    timing := { standard with
      delay := fieldOr Nat config "delay" standard.delay
      skew := fieldOr Nat config "skew" standard.skew }
    descends := fun old new => ancestry.contains (new, old)
    stamp := fun commit => (stamps.lookup commit).getD (⟨[]⟩, 0)
    packNonce := packNonce
    commitValid := fun commit => !invalidCommits.contains commit
  }

def parseBody (j : Json) : Except String Bytes := do
  if let .ok ids := j.getObjValAs? (List String) "ids" then
    return Cbor.encode (idsValue (← ids.mapM parseDigest))
  if let .ok ranges := j.getObjValAs? (List Json) "ranges" then
    let ranges ← ranges.mapM fun row => do
      pure (Range.mk (← parseDigest (← row.getObjValAs? String "pack"))
        (← row.getObjValAs? Nat "offset") (← row.getObjValAs? Nat "length"))
    return Cbor.encode (rangesValue ranges)
  if let .ok record := j.getObjVal? "record" then
    return Format.RefRecord.encode (← parseRecord record)
  if let .ok source := j.getObjValAs? String "hex" then
    return ← unhex source
  return bytes (← j.getObjValAs? String "text")

def parseRequest (j : Json) : Except String Request := do
  let method ← match Method.parse (bytes (← j.getObjValAs? String "method")) with
    | some method => pure method
    | none => throw "unknown method"
  let (path, query) := Route.cut (bytes (← j.getObjValAs? String "url"))
  let body ← match j.getObjVal? "body" with
    | .ok source => parseBody source
    | .error _ => pure []
  let token ← match j.getObjVal? "token" with
    | .ok source => some <$> parseToken symbolic source
    | .error _ => pure none
  let range ← match j.getObjVal? "range" with
    | .error _ | .ok .null => pure none
    | .ok val =>
      match fromJson? (α := List Nat) val with
      | .ok [first, length] => pure (some (first, length))
      | _ => throw "range must be a pair [offset, length] of natural numbers"
  let unsigned : Request := {
    method, path, query, token, proof := none
    ifMatch := (optional String j "ifMatch").map bytes
    ifNoneMatch := (optional String j "ifNoneMatch").map bytes
    range, body
  }
  let proof ← match j.getObjVal? "proof" with
    | .error _ => pure none
    | .ok source => do
      let stamped : Format.Token.Proof := {
        timestamp := ← source.getObjValAs? Nat "timestamp"
        nonce := bytes (← source.getObjValAs? String "nonce")
        signature := []
      }
      -- The bytes the model says the possession signature covers for this
      -- request: the token's last signature, what the route requires, and
      -- the request's own envelope.
      let needed := ((parse method path query).bind (·.required)).getD ⟨.public, none, .read⟩
      let previous := (token.map (·.lastSignature)).getD []
      let message := Format.Token.Message.request previous needed (unsigned.envelope stamped)
      let signature ← symbolic.signature (← source.getObjVal? "signature") message
      pure (some { stamped with signature })
  return { unsigned with proof }

def rangeJson (range : Option (Nat × Nat)) : Json :=
  orNull (fun pair => toJson [pair.1, pair.2]) range

def bodyJson : Body → Json
  | .none => Json.null
  | .info content => Json.mkObj [("info", text content)]
  | .bitmap present => Json.mkObj [("present", toJson present)]
  | .pack domain id range =>
    Json.mkObj [("pack", digestJson id), ("domain", domainJson domain), ("range", rangeJson range)]
  | .index stored => Json.mkObj [("index", hex (Format.Pack.encodeIndex stored))]
  | .record record =>
    Json.mkObj [("record", recordJson record), ("etag", text (etag record.seq))]
  | .listing rows =>
    Json.mkObj [("refs", Json.arr (rows.map fun (name, commit) =>
      Json.mkObj [("name", refText name), ("commit", digestJson commit)]).toArray)]
  | .log records => Json.mkObj [("log", Json.arr (records.map recordJson).toArray)]
  | .links links =>
    Json.mkObj [("links", Json.arr (links.map (orNull fun link =>
      Json.mkObj [("url", text link.url), ("expires", toJson link.expires)])).toArray)]

def detailJson : Outcome → Json
  | .conflict current => Json.mkObj [("current", orNull recordJson current)]
  | .unavailable seconds => Json.mkObj [("seconds", toJson seconds)]
  | .redirect location => Json.mkObj [("location", text location)]
  | .notServed home => Json.mkObj [("home", text home)]
  | _ => Json.null

def keyJson (key : Format.Keys.Key) : Json :=
  text (Format.Keys.render key)

def operationJson : Operation → Json
  | .create key value => Json.mkObj [("create", keyJson key), ("value", hex value)]
  | .swap key expected value =>
    Json.mkObj [("swap", keyJson key), ("expected", orNull (Json.str ∘ hex) expected),
      ("value", hex value)]
  | .delete key => Json.mkObj [("delete", keyJson key)]

def effectFields : Effect → List (String × Json)
  | .putPack domain pack _ _ _ => [("putPack", digestJson pack), ("domain", domainJson domain)]
  | .restore domain pack _ => [("restore", digestJson pack), ("domain", domainJson domain)]
  | .swapRef domain name expected new =>
    [("swapRef", Route.nameText name), ("domain", domainJson domain),
      ("expected", orNull recordJson expected), ("new", recordJson new)]
  | .appendLog domain name entry =>
    [("appendLog", Route.nameText name), ("domain", domainJson domain),
      ("record", recordJson entry.record),
      ("commit", orNull (fun (stamp : Digest × Nat) =>
        Json.mkObj [("token", digestJson stamp.1), ("time", toJson stamp.2)]) entry.commit)]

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
  let seen ← (fieldOr (List Json) j "seen" []).mapM fun entry => do
    pure (bytes (← entry.getObjValAs? String "nonce"), ← entry.getObjValAs? Nat "timestamp")
  let request ← parseRequest (← j.getObjVal? "request")
  let result := handle config ⟨shelves, ⟨seen⟩⟩ (← j.getObjValAs? Nat "now") request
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
