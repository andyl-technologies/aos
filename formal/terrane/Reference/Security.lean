import Lean.Data.Json
import Terrane.Authz
import Terrane.Authz.Disclosure
import Terrane.Trust
import Terrane.Trust.View
import Terrane.Domains
import Reference.Tree

/-!
# Reference commands: Security

Five commands: `authorize` (the gateway's decision for one token and one
request), `pattern` (the ref-name matcher), `trust` (a listing seen through a
trust selector), `trustview` (a tree seen through a trust selector), and
`domains` (what a caller with some readable domains is told about a store).
Each namespace documents its input and output. This file only translates
JSON; every answer comes from `Terrane.Authz`, `Terrane.Trust`, or
`Terrane.Domains`.

Text in an input stands for bytes by its UTF-8 encoding. Identifiers of
objects, packs, commits, and keys are short ASCII names in the vectors, not
real digests or keys: the decisions never look inside them.

A domain is the string `"public"` or `"private:NAME"`. A ref name and a
pattern are `/`-separated text, such as `"heads/main"` and `"heads/pr/*"`.
-/

open Lean Terrane

namespace Reference.Security

/-! ## Shared translation -/

/-- Text as bytes. -/
def bytes (text : String) : Bytes := text.toUTF8.toList

/-- UTF-8 bytes as text, falling back to Latin-1 byte mapping only on invalid
UTF-8 sequences. -/
def text (b : Bytes) : String :=
  match String.fromUTF8? ⟨b.toArray⟩ with
  | some s => s
  | none => String.ofList (b.map fun byte => Char.ofNat byte.toNat)

/-- A symbolic object identifier: the bytes of its name. -/
def digest (name : String) : Digest := ⟨bytes name⟩

/-- A field with a default. -/
def fieldOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (j.getObjValAs? τ key).toOption.getD default

/-- A domain from `"public"` or `"private:NAME"`. -/
def parseDomain (name : String) : Except String Domains.Domain :=
  let chars := name.toList
  if name == "public" then pure .public
  else if chars.take 8 == "private:".toList then
    pure (.private (bytes (String.ofList (chars.drop 8))))
  else throw s!"unknown domain {name}"

def domainText : Domains.Domain → String
  | .public => "public"
  | .private name => "private:" ++ text name

def domainField (j : Json) (key : String) : Except String Domains.Domain := do
  parseDomain (← j.getObjValAs? String key)

/-- A ref name from `/`-separated text. -/
def refName (name : String) : Path := Authz.components (bytes name)

def refText (name : Path) : String := "/".intercalate (name.map text)

def parsePattern (source : String) : Except String Authz.Pattern :=
  match Authz.Pattern.parse (bytes source) with
  | some pattern => pure pattern
  | none => throw s!"not a pattern: {source}"

/-! ## `pattern`: the ref-name matcher

```text
input:  {"pattern": TEXT, "names": [TEXT, ...]}
output: {"matches": [BOOL, ...],       one per name, in order
         "text": TEXT}                 the parsed pattern rendered again
     or {"error": "pattern"}           the text is not a pattern
```

`text` always equals the input `pattern`: a pattern has exactly one text.
-/

namespace Pattern

def run (j : Json) : Except String Json := do
  let source ← j.getObjValAs? String "pattern"
  let names ← j.getObjValAs? (List String) "names"
  match Authz.Pattern.parse (bytes source) with
  | none => return Json.mkObj [("error", Json.str "pattern")]
  | some pattern =>
    return Json.mkObj [
      ("matches", toJson (names.map fun name => pattern.covers (refName name))),
      ("text", Json.str (text pattern.render))
    ]

end Pattern

/-! ## `authorize`: the gateway's decision

```text
input:  {"issuers": [KEY, ...], "now": NAT,
         "epochs": [{"domain": DOMAIN, "ref": NAME, "epoch": NAT}, ...],
         "token": {"subject": TEXT, "grants": [GRANT, ...], "expiry": NAT,
                   "holder": KEY, "signature": SIG,
                   "blocks": [{"grants": [GRANT, ...], "caveats": [CAVEAT, ...],
                               "holder": KEY, "signature": SIG}, ...]},
         "request": {"domain": DOMAIN, "ref": NAME, "verb": VERB},
         "possession": SIG}
GRANT:  {"domain": DOMAIN, "pattern": PATTERN, "verbs": [VERB, ...]}
CAVEAT: {"before": NAT} | {"ref": PATTERN} | {"epoch": {"ref": NAME, "value": NAT}}
VERB:   "read" | "fork" | "commit" | "tag" | "admin"
SIG:    {"key": KEY} | {"key": KEY, "over": TEXT}
output: {"decision": "allow" | "refuse",
         "verified": BOOL, "possession": BOOL, "permitted": BOOL,
         "readable": [DOMAIN, ...]}
```

`epochs` lists the refs whose epoch is not 0. A request without `ref` is
about the domain's objects. `blocks` and `possession` may be omitted; an
omitted `possession` is a request that carries no signature.

Signatures are symbolic. `{"key": K}` stands for a signature made with the
private half of `K` over exactly the bytes the model says are signed at that
position: the authority block for the token's `signature`, the previous
signature and the block for a block's `signature`, the last signature and
the request for `possession`. `{"key": K, "over": TEXT}` stands for a
signature by `K` over other bytes, as when a block was altered after signing
or lifted from another token. A symbolic signature verifies under a key
exactly when it names that key and those bytes. The vectors therefore fix
the decision, not the signature scheme or the encoding.

`verified`, `possession`, and `permitted` are the three conjuncts of the
decision: the chain, the request's signature, and the scope. They are
diagnostics for implementers; a gateway returns only the decision.
`readable` is the token's readable domains, from its grants alone: the
domains the gateway computes every existence answer from.
-/

namespace Authorize

open Authz

/-- A symbolic signature: the key, a zero byte, and the signed bytes. -/
def sign (key : Key) (message : Bytes) : Signature := key ++ 0 :: message

/-- The symbolic scheme. The encoding is a stand-in: any function that tells
preimages apart gives the same decisions. -/
def scheme : Scheme where
  verify key message signature := signature == sign key message
  encode preimage := bytes (toString (repr preimage))

/-- The signature a `SIG` stands for at the position of `preimage`. -/
def parseSignature (j : Json) (preimage : Preimage) : Except String Signature := do
  let key ← j.getObjValAs? String "key"
  match j.getObjValAs? String "over" with
  | .ok other => return sign (bytes key) (bytes other)
  | .error _ => return sign (bytes key) (scheme.encode preimage)

def parseVerb (name : String) : Except String Verb :=
  match name with
  | "read" => pure .read
  | "fork" => pure .fork
  | "commit" => pure .commit
  | "tag" => pure .tag
  | "admin" => pure .admin
  | other => throw s!"unknown verb {other}"

def parseGrant (j : Json) : Except String Grant := do
  return {
    domain := ← domainField j "domain"
    pattern := ← parsePattern (← j.getObjValAs? String "pattern")
    verbs := ← (← j.getObjValAs? (List String) "verbs").mapM parseVerb
  }

def parseClaims (j : Json) : Except String (List (Bytes × Bytes)) := do
  let raw := fieldOr (List Json) j "claims" []
  raw.mapM fun entry => do
    pure (bytes (← entry.getObjValAs? String "key"), bytes (← entry.getObjValAs? String "value"))

def parseCaveat (j : Json) : Except String Caveat := do
  if let .ok time := j.getObjValAs? Nat "before" then return .before time
  if let .ok source := j.getObjValAs? String "ref" then return .ref (← parsePattern source)
  if let .ok labels := j.getObjValAs? (List Json) "provenance" then
    let pairs ← labels.mapM fun entry => do
      pure (bytes (← entry.getObjValAs? String "key"), bytes (← entry.getObjValAs? String "value"))
    return .provenance pairs
  throw "unknown caveat (expected before, ref, or provenance)"

def parseBlock (j : Json) : Except String Block := do
  return {
    grants := ← (← j.getObjValAs? (List Json) "grants").mapM parseGrant
    caveats := ← (fieldOr (List Json) j "caveats" []).mapM parseCaveat
    holder := bytes (← j.getObjValAs? String "holder")
  }

/-- A token, with each symbolic signature placed over the preimage of its
position in the chain. -/
def parseToken (j : Json) : Except String Token := do
  let root : RootBlock := {
    subject := bytes (← j.getObjValAs? String "subject")
    grants := ← (← j.getObjValAs? (List Json) "grants").mapM parseGrant
    expiry := ← j.getObjValAs? Nat "expiry"
    holder := bytes (← j.getObjValAs? String "holder")
    claims := ← parseClaims j
  }
  let signature ← parseSignature (← j.getObjVal? "signature") (.root root)
  let mut token : Token := { root, signature, links := [] }
  for blockJson in fieldOr (List Json) j "blocks" [] do
    let block ← parseBlock blockJson
    let signed ← parseSignature (← blockJson.getObjVal? "signature")
      (.block token.lastSignature block)
    token := token.append block signed
  return token

def parseRequest (j : Json) : Except String Request := do
  return {
    domain := ← domainField j "domain"
    ref := (j.getObjValAs? String "ref").toOption.map refName
    verb := ← parseVerb (← j.getObjValAs? String "verb")
  }

def run (j : Json) : Except String Json := do
  let issuers := (← j.getObjValAs? (List String) "issuers").map bytes
  let now ← j.getObjValAs? Nat "now"
  let token ← parseToken (← j.getObjVal? "token")
  let request ← parseRequest (← j.getObjVal? "request")
  let preimage := Preimage.request token.lastSignature request
  let possession ←
    match j.getObjVal? "possession" with
    | .ok signed => parseSignature signed preimage
    | .error _ => pure []
  let allowed := authorize scheme issuers now token request possession
  return Json.mkObj [
    ("decision", Json.str (if allowed then "allow" else "refuse")),
    ("verified", toJson (token.verified scheme issuers)),
    ("possession", toJson (scheme.verify token.holder (scheme.encode preimage) possession)),
    ("permitted", toJson (token.scope.permits now request)),
    ("readable", toJson (token.readable.map domainText))
  ]

end Authorize

/-! ## `trust`: a listing seen through a selector

```text
input:  {"commits": [{"id": ID, "signer": KEY, "parents": [ID, ...]}, ...],
         "refs": [{"name": NAME, "commit": ID}, ...],
         "head": ID,
         "selector": SELECTOR,
         "entries": [{"name": TEXT, "introducedBy": ID, "carriedBy": [ID, ...]}, ...]}
SELECTOR: {"kind": "any"}
        | {"kind": "introducedBy", "keys": [KEY, ...]}
        | {"kind": "acceptedBy", "keys": [KEY, ...], "baseline": NAME}
output: {"visible": [TEXT, ...]}       the names that pass, in input order
```

`commits` is the history of `head`: every commit named anywhere in the input
must be listed. A commit's first parent is the branch it was made on; later
parents were folded in. `introducedBy` of an entry is its introducing commit
and `carriedBy` (optional, defaulting to `[]`) lists every merge commit that
carried the entry through a second-or-later parent. `refs` gives the head of
each ref a selector may name as its baseline and may be omitted; `baseline`
may be omitted, and then only folds count.

## `trustview`: a tree seen through a selector

```text
input:  {"commits": [...], "refs": [...], "head": ID, "selector": SELECTOR,
         "tree": NODE,
         "introduced": [{"path": PATH, "commit": ID, "carriedBy": [ID, ...]}, ...]}
output: {"tree": NODE}
     or {"error": "notCanonical", "input": "tree"}
```

`commits`, `refs`, `head`, and `SELECTOR` are as for `trust`. `NODE` and
`PATH` are the forms of `Reference/Tree.lean`. `introduced` gives the
introducing commit (and optional `carriedBy` merges) of each path of the
tree, directories included; a path not listed has no known origin and fails
every selector but `any`.
-/

namespace Trust

open Terrane.Trust

/-- The commit graph, ref heads, head, and selector of an input. -/
structure Setting where
  history : History String String
  ids : List String
  resolve : Path → Option String
  head : String
  selector : Selector String
  /-- Per-commit optional list of entry names held by that commit's tree;
  `none` means the fixture did not specify per-commit tree membership (all
  entries assumed present). -/
  commitHolds : String → Option (List String)

def parseSelector (j : Json) : Except String (Selector String) := do
  match ← j.getObjValAs? String "kind" with
  | "any" => pure .any
  | "introducedBy" =>
    let keys := (← j.getObjValAs? (List String) "keys").filter (!·.isEmpty)
    return .introducedBy keys
  | "acceptedBy" =>
    let keys := (← j.getObjValAs? (List String) "keys").filter (!·.isEmpty)
    return .acceptedBy keys
      ((j.getObjValAs? String "baseline").toOption.map refName)
  | other => throw s!"unknown selector {other}"

/-- Fails unless the commit is listed. -/
def known (ids : List String) (id : String) : Except String Unit :=
  unless ids.contains id do throw s!"unknown commit {id}"

def parseSetting (j : Json) : Except String Setting := do
  let commits ← (← j.getObjValAs? (List Json) "commits").mapM fun row => do
    let id ← row.getObjValAs? String "id"
    let signer ← row.getObjValAs? String "signer"
    let parents ← row.getObjValAs? (List String) "parents"
    let holds := (row.getObjValAs? (List String) "holds").toOption
    pure (id, signer, parents, holds)
  let ids := commits.map (·.1)
  let head ← j.getObjValAs? String "head"
  known ids head
  for (_, _, parents, _) in commits do
    parents.forM (known ids)
  let refs ← (fieldOr (List Json) j "refs" []).mapM fun row => do
    let commit ← row.getObjValAs? String "commit"
    known ids commit
    pure (refName (← row.getObjValAs? String "name"), commit)
  return {
    history := {
      signer := fun id => ((commits.lookup id).map (·.1)).getD ""
      parents := fun id => ((commits.lookup id).map (·.2.1)).getD []
    }
    ids
    resolve := fun name => refs.lookup name
    head
    selector := ← parseSelector (← j.getObjVal? "selector")
    commitHolds := fun id => (commits.lookup id).bind (·.2.2)
  }

def run (j : Json) : Except String Json := do
  let setting ← parseSetting j
  let entries ← (← j.getObjValAs? (List Json) "entries").mapM fun row => do
    let name ← row.getObjValAs? String "name"
    let commit ← row.getObjValAs? String "introducedBy"
    known setting.ids commit
    let carried ← fieldOr (List String) row "carriedBy" [] |> pure
    carried.forM (known setting.ids)
    pure (name, (⟨commit, carried⟩ : Origin String))
  -- A parent chain in an acyclic graph is no longer than the commit list.
  let holdsFor (name : String) (commit : String) : Bool :=
    match setting.commitHolds commit with
    | none => true
    | some held => held.contains name
  let shown := entries.filter fun (name, orig) =>
    setting.selector.admits setting.history setting.ids.length setting.ids
      setting.resolve setting.head (holdsFor name) orig
  return Json.mkObj [("visible", toJson (shown.map (·.1)))]

def runView (j : Json) : Except String Json := do
  let setting ← parseSetting j
  let introduced ← (← j.getObjValAs? (List Json) "introduced").mapM fun row => do
    let commit ← row.getObjValAs? String "commit"
    known setting.ids commit
    let carried ← fieldOr (List String) row "carriedBy" [] |> pure
    carried.forM (known setting.ids)
    pure (← Reference.Tree.pathFromJson (← row.getObjVal? "path"),
      (⟨commit, carried⟩ : Origin String))
  match ← Reference.Tree.canonicalField j "tree" with
  | .error refusal => return refusal
  | .ok tree =>
    let decodeSeg (seg : Bytes) : String :=
      match String.fromUTF8? (ByteArray.mk seg.toArray) with
      | some s => s
      | none => String.ofList (seg.map fun b => Char.ofNat b.toNat)
    let holdsOf (path : Path) (commit : String) : Bool :=
      match setting.commitHolds commit with
      | none => true
      | some held => held.contains (String.intercalate "/" (path.map decodeSeg))
    let keep := setting.selector.keeps setting.history setting.ids.length setting.ids
      setting.resolve setting.head holdsOf fun path => introduced.lookup path
    return Json.mkObj [("tree", Reference.Tree.nodeToJson (viewTree keep tree))]

end Trust

/-! ## `domains`: what a caller is told

```text
input:  {"objects": [{"id": ID, "children": [ID, ...]}, ...],
         "store": [{"domain": DOMAIN,
                    "packs": [{"id": ID, "members": [ID, ...]}, ...],
                    "refs": [{"name": NAME, "commit": ID}, ...]}, ...],
         "fold": {"source": DOMAIN, "target": DOMAIN, "name": NAME,
                  "commit": ID, "pack": ID},
         "readable": [DOMAIN, ...],
         "queries": [QUERY, ...],
         "references": [{"from": DOMAIN, "to": DOMAIN}, ...]}
QUERY:  {"query": "has", "domain": DOMAIN, "ids": [ID, ...]}
      | {"query": "index" | "presign", "domain": DOMAIN, "pack": ID}
      | {"query": "ref", "domain": DOMAIN, "name": NAME}
      | {"query": "refs", "domain": DOMAIN, "prefix": NAME}
      | {"query": "publish", "domain": DOMAIN, "commit": ID}
output: {"answers": [ANSWER, ...],      one per query, in order
         "copied": [ID, ...],           only with "fold": the new pack's members
         "mayReference": [BOOL, ...]}   one per entry of "references"
     or {"error": "fold"}               the source cannot supply the commit
ANSWER: {"present": [BOOL, ...]}                        has
      | {"members": [ID, ...] | null}                   index
      | {"url": {"domain": DOMAIN, "pack": ID} | null}  presign
      | {"commit": ID | null}                           ref
      | {"refs": [{"name": NAME, "commit": ID}, ...]}   refs
      | {"accepted": BOOL}                              publish
```

`objects` gives the identifiers each object names; an object not listed
names none. `fold`, `prefix` (the empty prefix when omitted), and
`references` are optional. With `fold`, the queries are answered from the
store after the fold. `readable` is the set of domains the caller may read;
a query about any other domain gets the answer an empty store gives.
-/

namespace Domains

open Terrane.Domains

def parseCatalogRoot (j : Json) : Except String CatalogRoot := do
  let ns := bytes ((j.getObjValAs? String "ns").toOption.getD "refs")
  let key := bytes (← match j.getObjValAs? String "key" with
    | .ok k => pure k
    | .error _ => j.getObjValAs? String "name")
  let target := digest (← match j.getObjValAs? String "target" with
    | .ok t => pure t
    | .error _ => j.getObjValAs? String "commit")
  pure ⟨ns, key, target⟩

def parseShelf (j : Json) : Except String Shelf := do
  let packs ← (fieldOr (List Json) j "packs" []).mapM fun row => do
    let id ← row.getObjValAs? String "id"
    let members ← row.getObjValAs? (List String) "members"
    pure (digest id, members.map digest)
  let manifests ← (fieldOr (List Json) j "manifests" [] ++ fieldOr (List Json) j "refs" []).mapM parseCatalogRoot
  let wals ← (fieldOr (List Json) j "wals" []).mapM parseCatalogRoot
  return { packs, manifests, wals }

def parseStore (rows : List Json) : Except String Store := do
  let shelves ← rows.mapM fun row => do
    pure (← domainField row "domain", ← parseShelf row)
  return fun domain => (shelves.lookup domain).getD Shelf.empty

def parseQuery (j : Json) : Except String Query := do
  let domain ← domainField j "domain"
  match ← j.getObjValAs? String "query" with
  | "has" => return .has domain ((← j.getObjValAs? (List String) "ids").map digest)
  | "index" => return .index domain (digest (← j.getObjValAs? String "pack"))
  | "presign" => return .presign domain (digest (← j.getObjValAs? String "pack"))
  | "catalog" =>
    let ns := bytes ((j.getObjValAs? String "ns").toOption.getD "refs")
    let key := bytes (← j.getObjValAs? String "key")
    return .catalog domain ns key
  | "ref" =>
    return .catalog domain (bytes "refs") (bytes (← j.getObjValAs? String "name"))
  | "catalogPrefix" =>
    let ns := bytes ((j.getObjValAs? String "ns").toOption.getD "refs")
    let pre := bytes ((j.getObjValAs? String "prefix").toOption.getD "")
    return .catalogPrefix domain ns pre
  | "refs" =>
    let pre := bytes ((j.getObjValAs? String "prefix").toOption.getD "")
    return .catalogPrefix domain (bytes "refs") pre
  | "publish" => return .publish domain (digest (← j.getObjValAs? String "commit"))
  | other => throw s!"unknown query {other}"

def idJson (id : Digest) : Json := Json.str (text id.bytes)

def domainJson : Domain → Json
  | .public => Json.str "public"
  | .private name => Json.str ("private:" ++ text name)

def answerJson : Answer → Json
  | .bits present => Json.mkObj [("present", toJson present)]
  | .members none => Json.mkObj [("members", Json.null)]
  | .members (some ids) => Json.mkObj [("members", Json.arr (ids.map idJson).toArray)]
  | .url none => Json.mkObj [("url", Json.null)]
  | .url (some (domain, pack)) =>
    Json.mkObj [("url", Json.mkObj [("domain", domainJson domain), ("pack", idJson pack)])]
  | .targets ids => Json.mkObj [("targets", Json.arr (ids.map idJson).toArray)]
  | .entries rows =>
    Json.mkObj [("entries", Json.arr (rows.map fun (key, target) =>
      Json.mkObj [("key", Json.str (text key)), ("target", idJson target)]).toArray)]
  | .accepted ok => Json.mkObj [("accepted", toJson ok)]

/-- The fold of the input, when it names one. -/
structure Fold where
  source : Domain
  target : Domain
  root : CatalogRoot
  pack : Digest

def parseFold (j : Json) : Except String Fold := do
  let ns := bytes ((j.getObjValAs? String "ns").toOption.getD "refs")
  let key := bytes (← match j.getObjValAs? String "key" with
    | .ok k => pure k
    | .error _ => j.getObjValAs? String "name")
  let commit := digest (← j.getObjValAs? String "commit")
  return {
    source := ← domainField j "source"
    target := ← domainField j "target"
    root := ⟨ns, key, commit⟩
    pack := digest (← j.getObjValAs? String "pack")
  }

def run (j : Json) : Except String Json := do
  let objects ← (fieldOr (List Json) j "objects" []).mapM fun row => do
    let id ← row.getObjValAs? String "id"
    let children ← row.getObjValAs? (List String) "children"
    pure (digest id, children.map digest)
  let children (id : Digest) : List Digest := (objects.lookup id).getD []
  -- A chain of references in an acyclic graph passes through each listed
  -- object at most once and ends at one more.
  let fuel := objects.length + 1
  let before ← parseStore (← j.getObjValAs? (List Json) "store")
  let readable ← (← j.getObjValAs? (List String) "readable").mapM parseDomain
  let queries ← (fieldOr (List Json) j "queries" []).mapM parseQuery
  let references ← (fieldOr (List Json) j "references" []).mapM fun row => do
    pure (mayReference (← domainField row "from") (← domainField row "to"))
  let mut store := before
  let mut fields : List (String × Json) := []
  if let .ok foldJson := j.getObjVal? "fold" then
    let fold ← parseFold foldJson
    match before.foldFrom children fuel fold.source fold.target fold.root fold.pack with
    | none => return Json.mkObj [("error", Json.str "fold")]
    | some after =>
      store := after
      let copied := foldMembers children fuel before fold.target fold.root.target
      fields := [("copied", Json.arr (copied.map idJson).toArray)]
  let answers := queries.map fun query => answerJson (observe children fuel readable store query)
  if !references.isEmpty then
    fields := fields ++ [("mayReference", toJson references)]
  return Json.mkObj (("answers", Json.arr answers.toArray) :: fields)

end Domains

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) := [
  ("authorize", Authorize.run),
  ("pattern", Pattern.run),
  ("trust", Trust.run),
  ("trustview", Trust.runView),
  ("domains", Domains.run)
]

end Reference.Security
