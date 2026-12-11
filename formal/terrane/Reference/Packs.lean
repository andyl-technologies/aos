import Lean.Data.Json
import Terrane.Format.PackIndex
import Terrane.Format.KeyListing
import Terrane.Format.Records
import Terrane.Wal.Keys
import Reference.Encoding
import Reference.Tree
import Terrane.Refs

/-!
# Reference commands: Packs

`pack`, `packindex`, `keys`, and `records`: the bytes of a pack and of its
index, the key grammar of a store, and the small records kept under those
keys. Bytes cross JSON as lowercase hexadecimal and identifiers as their
`blake3:` text.

The pack commands hash with `Terrane.Ident.id`. They take the identity
function for zstd: a body with codec 1 is read as if its stored bytes were
its decoded bytes. The checked-in vectors use codec 0 only, so they do not
depend on that choice.

```text
BODY:    {"kind": "chunk" | "manifest" | "node" | "commit", "id": D,
          "codec": 0 | 1, "stored": HEX}
         or, to store bytes raw under their own identifier,
         {"kind": ..., "hex": HEX} or {"kind": ..., "text": STRING}
DOMAIN:  "public" | {"private": NAME}
KEY:     {"type": "store" | "lease"}
       | {"type": "probe", "nonce": HEX}
       | {"type": "pack" | "index" | "tombstone", "domain": DOMAIN, "id": D, "nonce": HEX}
       | {"type": "ref", "domain": DOMAIN, "name": STRING}
       | {"type": "log", "domain": DOMAIN, "name": STRING, "seq": N}
LEASE:   {"store": HEX, "holder": STRING, "epoch": N, "expiry": N}
RECORD:  {"type": "store", "uuid": HEX}
       | {"type": "lease"} with the fields of LEASE
       | {"type": "tombstone", "epoch": N, "written": N}
       | {"type": "log", "record": REFRECORD}                         a deletion
       | {"type": "log", "record": REFRECORD, "token": D, "time": N}  a commit
```

`REFRECORD` is the record of the `refrecord` command. A ref name is its
text, such as `heads/main`; its first component must be `heads`, `tags`, or
`jobs`, and the rest is taken as written, valid or not.
-/

open Lean Terrane
open Terrane.Format
open Reference.Encoding (hex unhex utf8)
open Reference.Tree (digestToJson digestFromJson nameToJson nameFromJson)

namespace Reference.Packs

/-- UTF-8 bytes as a string, falling back to Latin-1 byte mapping only on
invalid UTF-8 sequences. -/
def ascii (bytes : Bytes) : String :=
  match String.fromUTF8? ⟨bytes.toArray⟩ with
  | some s => s
  | none => String.ofList (bytes.map fun b => Char.ofNat b.toNat)

/-- A field that may be absent or `null`. -/
def optional (j : Json) (key : String) : Option Json :=
  match j.getObjVal? key with
  | .ok .null => none
  | .ok value => some value
  | .error _ => none

/-! ## Bodies -/

def kindName : Kind → String
  | .chunk => "chunk"
  | .manifest => "manifest"
  | .node => "node"
  | .commit => "commit"
  | .pack => "pack"
  | .token => "token"

def codecFromJson (n : Nat) : Except String Pack.Codec :=
  match n with
  | 0 => pure .raw
  | 1 => pure .zstd
  | other => throw s!"unknown codec: {other}"

def codecToJson : Pack.Codec → Json
  | .raw => (0 : Nat)
  | .zstd => (1 : Nat)

def bodyFromJson (j : Json) : Except String Pack.Body := do
  let kind ← Reference.Encoding.kind (← j.getObjValAs? String "kind")
  match j.getObjValAs? String "stored" with
  | .ok stored =>
    return ⟨kind, ← digestFromJson (← j.getObjVal? "id"),
      ← codecFromJson (← j.getObjValAs? Nat "codec"), ← unhex stored⟩
  | .error _ => return Pack.Body.store Ident.id id .raw kind (← Reference.Encoding.input j)

def bodyToJson (b : Pack.Body) : Json :=
  Json.mkObj [("kind", kindName b.kind), ("id", digestToJson b.id), ("codec", codecToJson b.codec),
    ("stored", hex b.stored)]

def bodiesToJson (bodies : List Pack.Body) : Json :=
  Json.arr (bodies.map bodyToJson).toArray

def refusalName : Pack.Refusal → String
  | .malformed => "malformed"
  | .mixed => "mixed"
  | .unordered => "unordered"
  | .wrongBody => "wrongBody"
  | .wrongPackId => "wrongPackId"
  | .wrongIndex => "wrongIndex"

/-- The index bytes of a pack, when it is one. -/
def indexHex (pack : Bytes) : Json :=
  match Pack.indexOf Ident.id pack with
  | some index => hex (Pack.encodeIndex index)
  | none => Json.null

/-- `pack`: builds a pack, scans one, or runs the gateway's check on an
upload.

```text
input:  {"bodies": [BODY, ...]}
output: {"pack": HEX, "id": D, "index": HEX, "flag": "data" | "metadata", "full": BOOL}
        or {"pack": null} when the bodies, in the order given, are not a
        pack's content

input:  {"close": [BODY, ...]}
output: {"pack": HEX, "id": D, "index": HEX, "bodies": [BODY, ...]}
        or {"pack": null}

input:  {"pack": HEX}
output: {"bodies": [BODY, ...]}, or {"bodies": null, "reason": R}

input:  {"pack": HEX, "id": D, "index": HEX}
output: {"accepted": true, "bodies": [BODY, ...]}, or
        {"accepted": false, "reason": R}
R:      "malformed" | "mixed" | "unordered" | "wrongBody" | "wrongPackId" | "wrongIndex"
```

`full` is the seal rule: whether a writer closes a data pack holding these
bodies. The second form is `Pack.close`: the bodies may come in any order
and repeat; `bodies` is what the pack holds, in pack order. It answers
`null` when two different bodies have one `(kind, id)` or the bodies are not
a pack's content. The last form is `Pack.verify` with the claimed identifier
and the uploaded index. -/
def pack (j : Json) : Except String Json := do
  if let .ok described := j.getObjValAs? (List Json) "close" then
    let bodies ← described.mapM bodyFromJson
    match Pack.close bodies with
    | none => return Json.mkObj [("pack", Json.null)]
    | some bytes =>
      return Json.mkObj [("pack", hex bytes), ("id", digestToJson (Ident.id .pack bytes)),
        ("index", indexHex bytes),
        ("bodies", match Pack.scan bytes with
          | some sorted => bodiesToJson sorted
          | none => Json.null)]
  match j.getObjValAs? (List Json) "bodies" with
  | .ok described =>
    let bodies ← described.mapM bodyFromJson
    if Pack.wellFormed bodies then
      let bytes := Pack.build bodies
      let flag := match Pack.flagOf bodies with
        | .data => "data"
        | .metadata => "metadata"
      return Json.mkObj [("pack", hex bytes), ("id", digestToJson (Ident.id .pack bytes)),
        ("index", indexHex bytes), ("flag", flag), ("full", Pack.full bodies)]
    else return Json.mkObj [("pack", Json.null)]
  | .error _ =>
    let bytes ← unhex (← j.getObjValAs? String "pack")
    match optional j "id" with
    | none =>
      match Pack.scan bytes with
      | some bodies => return Json.mkObj [("bodies", bodiesToJson bodies)]
      | none =>
        return Json.mkObj [("bodies", Json.null),
          ("reason", refusalName (Pack.scanRefusal bytes))]
    | some claimed =>
      let index ← unhex (← j.getObjValAs? String "index")
      match Pack.verify Ident.id some (← digestFromJson claimed) bytes index with
      | .ok bodies => return Json.mkObj [("accepted", true), ("bodies", bodiesToJson bodies)]
      | .error why => return Json.mkObj [("accepted", false), ("reason", refusalName why)]

/-! ## Indexes -/

def rowToJson (row : Pack.Row) : Json :=
  Json.mkObj [("kind", kindName row.kind), ("id", digestToJson row.id),
    ("codec", codecToJson row.codec), ("offset", row.offset), ("length", row.length)]

/-- `packindex`: the index of a pack, or a lookup in an index.

```text
input:  {"pack": HEX}
output: {"index": HEX, "packId": D, "rows": [{"kind": K, "id": D, "codec": N,
         "offset": N, "length": N}, ...]}, or {"index": null}

input:  {"index": HEX, "kind": K, "id": D}, optionally with "pack": HEX
output: {"range": {"offset": N, "length": N, "codec": N, "bytes": N}}
        or {"range": null} when the index does not list the body
        or {"index": null} when the bytes are not an index
```

`bytes` is the size of the ranged read, 38 more than `length`. With `pack`
the second form adds `"body"`: what `Pack.extract` reads at that range, or
`null`. -/
def packindex (j : Json) : Except String Json := do
  match j.getObjValAs? String "index" with
  | .error _ =>
    let bytes ← unhex (← j.getObjValAs? String "pack")
    match Pack.indexOf Ident.id bytes with
    | none => return Json.mkObj [("index", Json.null)]
    | some index =>
      return Json.mkObj [("index", hex (Pack.encodeIndex index)),
        ("packId", digestToJson index.pack),
        ("rows", Json.arr (index.rows.map rowToJson).toArray)]
  | .ok encoded =>
    match Pack.decodeIndex (← unhex encoded) with
    | none => return Json.mkObj [("index", Json.null)]
    | some index =>
      let kind ← Reference.Encoding.kind (← j.getObjValAs? String "kind")
      match Pack.lookup index kind (← digestFromJson (← j.getObjVal? "id")) with
      | none => return Json.mkObj [("range", Json.null)]
      | some (offset, length, codec) =>
        let range := Json.mkObj [("offset", offset), ("length", length),
          ("codec", codecToJson codec), ("bytes", Pack.span length)]
        match j.getObjValAs? String "pack" with
        | .error _ => return Json.mkObj [("range", range)]
        | .ok packHex =>
          let body := match Pack.extract (← unhex packHex) offset length with
            | some b => bodyToJson b
            | none => Json.null
          return Json.mkObj [("range", range), ("body", body)]

/-! ## Keys -/

def domainFromJson (j : Json) : Except String Domains.Domain :=
  match j with
  | .str "public" => pure .public
  | _ => do return .private (← nameFromJson (← j.getObjVal? "private"))

def domainToJson : Domains.Domain → Json
  | .public => "public"
  | .private name => Json.mkObj [("private", nameToJson name)]

/-- A ref name from its text. The first component must name a kind of ref;
the rest is kept as written. -/
def refNameFromJson (j : Json) : Except String Refs.Name := do
  match SlashPath.split (utf8 (← j.getStr?)) with
  | first :: path =>
    match Refs.Space.parse first with
    | some space => return ⟨space, path⟩
    | none => throw "a ref name begins with heads, tags, or jobs"
  | [] => throw "empty ref name"

def keyFromJson (j : Json) : Except String Keys.Key := do
  let domain := do domainFromJson (← j.getObjVal? "domain")
  let id := do digestFromJson (← j.getObjVal? "id")
  let nonce := do unhex (← j.getObjValAs? String "nonce")
  match ← j.getObjValAs? String "type" with
  | "store" => return .store
  | "probe" => return .probe (← nonce)
  | "lease" => return .lease
  | "pack" => return .pack (← domain) (← id) (← nonce)
  | "index" => return .index (← domain) (← id) (← nonce)
  | "tombstone" => return .tombstone (← domain) (← id) (← nonce)
  | "wal_tombstone" =>
    let writer := (← j.getObjValAs? String "writer").toUTF8.toList
    return .walTombstone (← domain) writer (← id) (← nonce)
  | "meta_tombstone" => return .metaTombstone (← domain) (← id)
  | "wal_quarantine" =>
    let writer := (← j.getObjValAs? String "writer").toUTF8.toList
    let seq ← j.getObjValAs? Nat "seq"
    return .walQuarantine (← domain) writer seq
  | other => throw s!"unknown key type: {other}"

def keyToJson : Keys.Key → Json
  | .store => Json.mkObj [("type", "store")]
  | .probe nonce => Json.mkObj [("type", "probe"), ("nonce", hex nonce)]
  | .lease => Json.mkObj [("type", "lease")]
  | .pack d id nonce =>
    Json.mkObj [("type", "pack"), ("domain", domainToJson d), ("id", digestToJson id),
      ("nonce", hex nonce)]
  | .index d id nonce =>
    Json.mkObj [("type", "index"), ("domain", domainToJson d), ("id", digestToJson id),
      ("nonce", hex nonce)]
  | .tombstone d id nonce =>
    Json.mkObj [("type", "tombstone"), ("domain", domainToJson d), ("id", digestToJson id),
      ("nonce", hex nonce)]
  | .walTombstone d writer id nonce =>
    Json.mkObj [("type", "wal_tombstone"), ("domain", domainToJson d), ("writer", ascii writer),
      ("id", digestToJson id), ("nonce", hex nonce)]
  | .metaTombstone d id =>
    Json.mkObj [("type", "meta_tombstone"), ("domain", domainToJson d), ("id", digestToJson id)]
  | .walQuarantine d writer seq =>
    Json.mkObj [("type", "wal_quarantine"), ("domain", domainToJson d), ("writer", ascii writer),
      ("seq", seq)]

def classToJson : Option Store.KeyClass → Json
  | some .immutable => "immutable"
  | some .swap => "swap"
  | some .tombstone => "tombstone"
  | none => Json.null

/-- The prefix a listing description names. -/
def prefixFromJson (j : Json) : Except String (Bytes × Bool) :=
  match j with
  | .str "trash" => pure (Keys.trashPrefix, false)
  | .str "wal_trash" => pure (Keys.walTrashPrefix, false)
  | .str "meta_trash" => pure (Keys.metaTrashPrefix, false)
  | .str "wal_quarantine" => pure (Keys.walQuarantinePrefix, false)
  | _ =>
    match j.getObjVal? "domain", j.getObjVal? "packs" with
    | .ok d, _ => return (Keys.domainPrefix (← domainFromJson d), false)
    | _, .ok d => return (Keys.packsPrefix (← domainFromJson d), false)
    | _, _ =>
      throw "a prefix is \"trash\", \"wal_trash\", \"meta_trash\", \"wal_quarantine\", {\"domain\": D}, or {\"packs\": D}"

/-- `keys`: renders a key, parses a key's text, or lists by prefix.

```text
input:  {"key": KEY}
output: {"text": STRING, "class": "immutable" | "swap" | "tombstone" | null}
        or {"text": null} when the key is not valid

input:  {"text": STRING}
output: {"key": KEY}, or {"key": null} when the text is not a key

input:  {"list": "trash" | {"domain": DOMAIN} | {"refs": DOMAIN} | {"packs": DOMAIN}
               | {"logs": {"domain": DOMAIN, "name": STRING}},
         "among": [STRING, ...]}
output: {"prefix": STRING, "listed": [STRING, ...]}
```

`class` is `null` for `PROBE/<nonce>` alone. The third form returns the texts
of `among` that begin with the prefix, as a LIST by that prefix would (with
delimiter `/` filtering out nested ref subpaths for `"logs"`). -/
def keys (j : Json) : Except String Json := do
  if let some described := optional j "key" then
    let key ← keyFromJson described
    if key.valid then
      return Json.mkObj [("text", ascii (Keys.render key)), ("class", classToJson key.keyClass)]
    else return Json.mkObj [("text", Json.null)]
  if let some described := optional j "list" then
    let (listPrefix, noSlashTail) ← prefixFromJson described
    let among ← j.getObjValAs? (List String) "among"
    let listed := among.filter fun text =>
      let raw := utf8 text
      listPrefix.isPrefixOf raw &&
        (!noSlashTail || !(raw.drop listPrefix.length).contains 0x2F)
    return Json.mkObj [("prefix", ascii listPrefix), ("listed", toJson listed)]
  let text ← j.getObjValAs? String "text"
  match Keys.parse (utf8 text) with
  | some key => return Json.mkObj [("key", keyToJson key)]
  | none => return Json.mkObj [("key", Json.null)]

/-! ## Records -/

def leaseFromJson (j : Json) : Except String Records.Lease := do
  return ⟨← unhex (← j.getObjValAs? String "store"), utf8 (← j.getObjValAs? String "holder"),
    ← j.getObjValAs? Nat "epoch", ← j.getObjValAs? Nat "expiry"⟩

def leaseFields (lease : Records.Lease) : List (String × Json) :=
  [("store", hex lease.store), ("holder", nameToJson lease.holder), ("epoch", lease.epoch),
    ("expiry", lease.expiry)]

/-- The bytes of a record the writer's check accepts, else `null`. -/
def written {ρ : Type} [DecidableEq ρ] (layout : Layout ρ) (record : ρ) : Json :=
  if Records.writable layout record then Json.mkObj [("hex", hex (layout.encode record))]
  else Json.mkObj [("hex", Json.null)]

/-- A decoded record, or `null`. -/
def read {ρ : Type} (toJson : ρ → Json) (found : Option ρ) : Json :=
  Json.mkObj [("record", match found with
    | some record => toJson record
    | none => Json.null)]

/-- `records`: encodes or decodes a store record, or decides what a
collector may do under a lease.

```text
input:  {"encode": RECORD}
output: {"hex": HEX}, or {"hex": null} when the record cannot be written

input:  {"decode": HEX, "type": "store" | "lease" | "tombstone" | "log"}
output: {"record": RECORD}, or {"record": null} when the bytes are refused

input:  {"collector": {"store": HEX, "lease": LEASE | null,
                       "holding": {"store": HEX, "holder": STRING, "epoch": N},
                       "now": N, "term": N}}
output: {"permits": BOOL, "vacant": BOOL, "takeover": LEASE}
```

In the third form `store` is the UUID in the `STORE` record the collector
just read, `lease` what it read under `gc/lease`, and `holding` what it
remembers. `permits` is whether it may act (`Records.Lease.permits`; false
without a lease), `vacant` whether a new collector may take the lease, and
`takeover` the lease the holder would then write with the given term.

```text
input:  {"restore": {"fresh": HEX, "bucket": [{"key": STRING, "hex": HEX}, ...],
                     "holding": {"store": HEX, "holder": STRING, "epoch": N}, "now": N}}
output: {"requests": [{"op": "swap", "key": STRING, "tag": N, "hex": HEX}
                      | {"op": "delete", "key": STRING}, ...],
         "bucket": [{"key": STRING, "hex": HEX}, ...],
         "permits": BOOL}
```

The fourth form runs `Records.restore` on a bucket holding the given keys,
which must include `STORE`, with `fresh` as the new UUID. The tombstones
deleted are the bucket's keys under `gc/trash/`. `bucket` in the output is
what is left, in the input's order. `permits` is whether a collector with
the given holding may act afterwards under the lease the bucket held before
the restore (false when it held none). -/
def records (j : Json) : Except String Json := do
  if let some described := optional j "restore" then
    let freshUuid ← unhex (← described.getObjValAs? String "fresh")
    let rawItems ← (← described.getObjValAs? (List Json) "bucket").mapM fun item => do
      let text ← item.getObjValAs? String "key"
      let rawKey := utf8 text
      let val ← unhex (← item.getObjValAs? String "hex")
      match Keys.parse rawKey with
      | some key => pure (rawKey, some key, (none : Option Keys.CatalogKey), val)
      | none =>
        match Keys.CatalogKey.parse rawKey with
        | some ck => pure (rawKey, (none : Option Keys.Key), some ck, val)
        | none =>
          match Wal.parse rawKey with
          | some _ => pure (rawKey, (none : Option Keys.Key), (none : Option Keys.CatalogKey), val)
          | none => throw s!"not a key: {text}"
    let emptyRaw : Records.RawBucket := ⟨fun _ => none, 0, 0⟩
    let rawBucket := Records.runRaw emptyRaw (rawItems.map fun (rawKey, _, _, value) => .create rawKey value)
    let current ← match rawBucket.entries (Keys.render .store) with
      | some entry => pure entry
      | none => throw "the bucket has no STORE"
    let old ← match Records.decodeStore current.value with
      | some rec => pure rec
      | none => throw "the bucket STORE record is invalid"
    let fresh : Records.StoreRecord := old.forRestore freshUuid
    let tombstones := rawItems.filterMap fun (_, key?, _, _) =>
      match key? with
      | some (.tombstone domain id nonce) => some (domain, id, nonce)
      | _ => none
    let walTombstones := rawItems.filterMap fun (_, key?, _, _) =>
      match key? with
      | some (.walTombstone domain writer id nonce) => some (domain, writer, id, nonce)
      | _ => none
    let metaTombstones := rawItems.filterMap fun (_, key?, _, _) =>
      match key? with
      | some (.metaTombstone domain id) => some (domain, id)
      | _ => none
    let walQuarantines := rawItems.filterMap fun (_, key?, _, _) =>
      match key? with
      | some (.walQuarantine domain writer seq) => some (domain, writer, seq)
      | _ => none
    let compactLeaseDomains := rawItems.filterMap fun (_, _, ck?, _) =>
      match ck? with
      | some (.compactLease domain) => some domain
      | _ => none
    let requests := Records.restoreRaw fresh current.tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines
    let after := Records.runRaw rawBucket requests
    let requestJson : Store.Request Bytes Bytes → Json
      | .swap key tag value =>
        Json.mkObj [("op", "swap"), ("key", ascii key), ("tag", tag), ("hex", hex value)]
      | .delete key => Json.mkObj [("op", "delete"), ("key", ascii key)]
      | .create key value => Json.mkObj [("op", "create"), ("key", ascii key), ("hex", hex value)]
      | .get key => Json.mkObj [("op", "get"), ("key", ascii key)]
    let left := rawItems.filterMap fun (rawKey, _, _, _) =>
      (after.entries rawKey).map fun entry => Json.mkObj [("key", ascii rawKey), ("hex", hex entry.value)]
    let holding ← described.getObjVal? "holding"
    let mine : Records.Holding :=
      ⟨← unhex (← holding.getObjValAs? String "store"),
        utf8 (← holding.getObjValAs? String "holder"), ← holding.getObjValAs? Nat "epoch"⟩
    let now ← described.getObjValAs? Nat "now"
    let permits := match (rawBucket.entries (Keys.render .lease)).bind fun entry =>
        Records.decodeLease entry.value with
      | some lease => lease.permits fresh mine now
      | none => false
    return Json.mkObj [("requests", Json.arr (requests.map requestJson).toArray),
      ("bucket", Json.arr left.toArray), ("permits", permits)]
  if let some described := optional j "encode" then
    match ← described.getObjValAs? String "type" with
    | "store" =>
      let uuid ← unhex (← described.getObjValAs? String "uuid")
      let catalogId? ← match optional described "catalogId" with
        | none => pure none
        | some v =>
          if v.isNull then pure none
          else pure (some (← unhex (← v.getStr?)))
      return written Records.storeLayout { uuid, catalogId? }
    | "lease" => return written Records.leaseLayout (← leaseFromJson described)
    | "tombstone" =>
      return written Records.tombstoneLayout
        ⟨← described.getObjValAs? Nat "epoch", ← described.getObjValAs? Nat "written"⟩
    | "meta_tombstone" =>
      return written Records.metaTombstoneLayout
        ⟨← described.getObjValAs? Nat "epoch", ← described.getObjValAs? Nat "written",
          utf8 (← described.getObjValAs? String "targetKey")⟩
    | "wal_quarantine" =>
      return written Records.walQuarantineLayout
        ⟨← described.getObjValAs? Nat "epoch", ← described.getObjValAs? Nat "quarantinedAt",
          utf8 (← described.getObjValAs? String "reason")⟩
    | other => throw s!"unknown record type: {other}"
  if let some described := optional j "collector" then
    let store : Records.StoreRecord := { uuid := ← unhex (← described.getObjValAs? String "store") }
    let lease ← (optional described "lease").mapM leaseFromJson
    let holding ← described.getObjVal? "holding"
    let mine : Records.Holding :=
      ⟨← unhex (← holding.getObjValAs? String "store"),
        utf8 (← holding.getObjValAs? String "holder"), ← holding.getObjValAs? Nat "epoch"⟩
    let now ← described.getObjValAs? Nat "now"
    let term ← described.getObjValAs? Nat "term"
    let margin := (optional described "margin").bind (fun m => m.getNat?.toOption)
      |>.getD Records.defaultLeaseMargin
    let permits := match lease with
      | some lease => lease.permits store mine now margin
      | none => false
    return Json.mkObj [("permits", permits), ("vacant", Records.vacant store now lease),
      ("takeover", Json.mkObj (leaseFields (Records.takeover store mine.holder now term lease)))]
  let bytes ← unhex (← j.getObjValAs? String "decode")
  match ← j.getObjValAs? String "type" with
  | "store" =>
    return read (fun r =>
      let base := [("type", Json.str "store"), ("uuid", Json.str (hex r.uuid))]
      match r.catalogId? with
      | none => Json.mkObj base
      | some cid => Json.mkObj (base ++ [("catalogId", Json.str (hex cid))]))
      (Records.decodeStore bytes)
  | "lease" =>
    return read (fun r => Json.mkObj (("type", Json.str "lease") :: leaseFields r))
      (Records.decodeLease bytes)
  | "tombstone" =>
    return read (fun r => Json.mkObj [("type", "tombstone"), ("epoch", r.epoch),
      ("written", r.written)]) (Records.decodeTombstone bytes)
  | "meta_tombstone" =>
    return read (fun r => Json.mkObj [("type", "meta_tombstone"), ("epoch", r.epoch),
      ("written", r.written), ("targetKey", ascii r.targetKey)]) (Records.decodeMetaTombstone bytes)
  | "wal_quarantine" =>
    return read (fun r => Json.mkObj [("type", "wal_quarantine"), ("epoch", r.epoch),
      ("quarantinedAt", r.quarantinedAt), ("reason", nameToJson r.reason)])
      (Records.decodeWalQuarantine bytes)
  | other => throw s!"unknown record type: {other}"

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) :=
  [("pack", pack), ("packindex", packindex), ("keys", keys), ("records", records)]

end Reference.Packs
