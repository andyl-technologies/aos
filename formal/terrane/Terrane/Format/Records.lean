import Terrane.Collect
import Terrane.Format.Keys
import Terrane.Format.Manifest
import Terrane.Format.RefRecord

/-!
# Store records

The small values a store keeps beside its packs and refs. Each is one value
of the canonical encoding (`Terrane.Cbor`), so each has exactly one byte
string, and a reader refuses every other.

```text
key                               value
STORE                             [uuid, 1]
gc/lease                          [store uuid, holder, epoch, expiry]
gc/trash/<domain>/<id>-<nonce>    [epoch, written]
<domain>/logs/<ref name>/<seq>    [record, []]               the record is a deletion
                                  [record, [token, time]]    the record names a commit

uuid, store uuid   byte string, 16 bytes
holder             text (UTF-8): the collector's name for itself, for operators
record             the ref record, as Terrane.Format.RefRecord writes it
token              byte string, 32 bytes
everything else    unsigned integer; times are seconds of the store's clock
```

Each record is a `Layout` (`Terrane.Format.Manifest`): a value to write and
a reader that accepts that shape and no other. `writable` is the check a
writer makes before storing a record.

**The store record.** `STORE` is written once, when the store is created,
with 16 random bytes and the format number 1. Every program reads it before
anything else and refuses a store whose record it cannot decode; a record
with another format number does not decode. The UUID names the store: host
caches and a collector's working state are keyed by it.

**The lease.** One collector at a time holds `gc/lease`. `epoch` is the
lease epoch of `Terrane.Collect` (`State.lease`): it is the only field of
the lease that protocol reads, every collector step names it, and a takeover
writes the old epoch plus one (`takeover_epoch`, `takeover_is_collect`).
`expiry` is when the holder stops acting unless it renews; a new collector
waits for it before taking over a lease of its own store. `holder` is for
people. `store` is the UUID of the store the lease was taken in.

**The tombstone.** A tombstone's presence is its meaning. Its value records
the epoch of the collector that wrote it, which no decision reads, and the
store time at which it was written. The wait of `Terrane.Collect` is
measured from the tombstone's time; a collector takes that time to be the
later of `written` and the key's modification time as the store reports it
(`Tombstone.since`), so the wait is never shorter than the protocol's
(`since_waited`).

**The log entry.** After a ref swap succeeds the writer stores the new ref
record again under `logs/<ref name>/<seq>`, with the token identifier and
time the commit it names records. An entry for a deletion carries neither.
Nothing reads a log entry to make a decision.

**Copies and restores.** A byte-for-byte copy of a bucket carries the same
`STORE` record, so it is the same store to every program (`copy_same_store`):
the same caches apply and the same collector may hold its lease. Two copies
must not both be written to. To bring a copy or a backup into service as a
store of its own, run `restore` on it while nothing else has it open: swap
in a `STORE` record with a fresh UUID, delete `gc/lease`, delete every
tombstone. A collector acts only under a lease that names the store whose
`STORE` record it read (`Lease.permits`), so from the first step on no
collector of the old store may act (`restore_refuses_old`); with the
tombstones gone every pack is resolvable again (`restore_resolvable`), and
the first collector of the new store starts from a new lease and no marks.
A restore never touches a ref, a log entry, a pack, or an index
(`restore_untouched`).

## Theorems

* `writable_iff`: the writer's check accepts exactly the valid records.
* `storeLayout_valid_iff`, `leaseLayout_valid_iff`,
  `tombstoneLayout_valid_iff`, `logLayout_valid_iff`: exactly which records
  are valid.
* `decodeStore_eq_some_iff`, `decodeLease_eq_some_iff`,
  `decodeTombstone_eq_some_iff`, `decodeLogEntry_eq_some_iff`: each decoder
  accepts exactly the encodings of valid records, so a record has one byte
  string and a byte string one record.
* `takeover_epoch`, `takeover_is_collect`: a takeover raises the epoch by
  one, which is the collector protocol's takeover step.
* `permits_epoch`: a collector that may act names the lease's epoch.
* `takeover_permits`: the collector that took over may act.
* `foreign_lease_refused`, `stale_holding_refused`: no collector acts across
  store identities.
* `copy_same_store`: a copy of a bucket is the same store.
* `since_waited`: the tombstone time a collector uses never shortens the
  protocol's wait.
* `restore_entries`: what a restore leaves under every key.
* `restore_store`, `restore_lease`, `restore_live`: the fresh record, no
  lease, no tombstone.
* `restore_untouched`: refs, logs, packs, and indexes are as they were.
* `restore_refuses_old`: no collector from before the restore may act.
* `restore_resolvable`: after a restore everything readable is resolvable.
* `logEntry_agrees`: a decoded log entry carries a token and time exactly
  when its record names a commit.
-/

namespace Terrane.Format.Records

open Terrane.Cbor (Value)

/-! ## Writing a record -/

/-- Whether a record can be stored: it is read back from its own bytes. A
writer checks this before every write of a record. -/
def writable {ρ : Type} [DecidableEq ρ] (layout : Layout ρ) (record : ρ) : Bool :=
  decide (layout.decode (layout.encode record) = some record)

/-- The writer's check accepts exactly the valid records of an exact layout. -/
theorem writable_iff {ρ : Type} [DecidableEq ρ] {layout : Layout ρ} (exact : layout.Exact)
    (record : ρ) : writable layout record = true ↔ layout.Valid record := by
  simp only [writable, decide_eq_true_eq]
  exact ⟨fun read => (Layout.encode_of_decode exact read).2, layout.decode_encode⟩

/-! ## The store record -/

/-- The format number every store record carries. -/
def format : Nat := 1

/-- The value under `STORE`. -/
structure StoreRecord where
  /-- The store's UUID: 16 bytes, chosen at random when the store is made. -/
  uuid : Bytes
  deriving DecidableEq, Repr

/-- How a store record is written: `[uuid, 1]`. -/
def storeLayout : Layout StoreRecord where
  toValue r := .array [.bytes r.uuid, .uint format]
  fromValue
    | .array [.bytes uuid, .uint n] => if n = format ∧ uuid.length = 16 then some ⟨uuid⟩ else none
    | _ => none

/-- The store record's reader accepts only what its writer writes. -/
theorem storeLayout_exact : storeLayout.Exact := by
  intro v r read
  simp only [storeLayout] at read ⊢
  split at read
  · split at read
    · rename_i ok
      cases read
      simp [ok.1]
    · cases read
  · cases read

/-- A store record is valid exactly when its UUID is 16 bytes. -/
theorem storeLayout_valid_iff (r : StoreRecord) : storeLayout.Valid r ↔ r.uuid.length = 16 := by
  constructor
  · intro valid
    simpa [storeLayout, format] using valid.2
  · intro whole
    constructor
    · simp [storeLayout, Value.wellFormed, Cbor.wellFormedItems, Cbor.limit, format, whole]
    · simp [storeLayout, whole]

/-- The bytes of a store record. -/
def encodeStore (r : StoreRecord) : Bytes :=
  storeLayout.encode r

/-- The store record a byte string holds. Refuses a UUID that is not 16
bytes and a format number other than 1. -/
def decodeStore (bytes : Bytes) : Option StoreRecord :=
  storeLayout.decode bytes

/-- `decodeStore` accepts exactly the encodings of store records with a
16-byte UUID. -/
theorem decodeStore_eq_some_iff (bytes : Bytes) (r : StoreRecord) :
    decodeStore bytes = some r ↔ r.uuid.length = 16 ∧ encodeStore r = bytes := by
  rw [← storeLayout_valid_iff]
  exact Layout.decode_eq_some_iff storeLayout_exact bytes r

/-! ## The lease -/

/-- The value under `gc/lease`. -/
structure Lease where
  /-- The UUID of the store the lease was taken in. -/
  store : Bytes
  /-- The holder's name for itself. Operators read it; no decision does. -/
  holder : Bytes
  /-- The lease epoch: one more than the previous holder's. -/
  epoch : Nat
  /-- The store time after which the holder no longer acts unless it has
  renewed. -/
  expiry : Nat
  deriving DecidableEq, Repr

/-- Whether a lease can be written: a 16-byte store UUID, a valid UTF-8
holder name, and lengths and numbers the encoding can hold. -/
def Lease.wellFormed (r : Lease) : Bool :=
  r.store.length == 16 && validUtf8 r.holder && decide (r.holder.length < Cbor.limit) &&
    decide (r.epoch < Cbor.limit) && decide (r.expiry < Cbor.limit)

/-- How a lease is written: `[store uuid, holder, epoch, expiry]`. -/
def leaseLayout : Layout Lease where
  toValue r := .array [.bytes r.store, .text r.holder, .uint r.epoch, .uint r.expiry]
  fromValue
    | .array [.bytes store, .text holder, .uint epoch, .uint expiry] =>
      if store.length = 16 ∧ validUtf8 holder = true then
        some ⟨store, holder, epoch, expiry⟩
      else none
    | _ => none

/-- The lease's reader accepts only what its writer writes. -/
theorem leaseLayout_exact : leaseLayout.Exact := by
  intro v r read
  simp only [leaseLayout] at read ⊢
  split at read
  · split at read
    · cases read
      rfl
    · cases read
  · cases read

/-- A lease is valid exactly when it is well-formed. -/
theorem leaseLayout_valid_iff (r : Lease) : leaseLayout.Valid r ↔ r.wellFormed = true := by
  simp only [Lease.wellFormed, Bool.and_eq_true, beq_iff_eq, Cbor.limit]
  constructor
  · rintro ⟨canonical, back⟩
    simp only [leaseLayout, Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true, Cbor.limit]
      at canonical
    have checked : r.store.length = 16 ∧ validUtf8 r.holder = true := by
      simpa [leaseLayout] using back
    exact ⟨⟨⟨⟨checked.1, checked.2⟩, canonical.2.2.1⟩, canonical.2.2.2.1⟩, canonical.2.2.2.2.1⟩
  · rintro ⟨⟨⟨⟨whole, utf8Ok⟩, holder⟩, epoch⟩, expiry⟩
    constructor
    · simp [leaseLayout, Value.wellFormed, Cbor.wellFormedItems, Cbor.limit, whole, holder, epoch,
        expiry]
    · simp [leaseLayout, whole, utf8Ok]

/-- The bytes of a lease. -/
def encodeLease (r : Lease) : Bytes :=
  leaseLayout.encode r

/-- The lease a byte string holds. Refuses a store UUID that is not 16
bytes or a holder that is not valid UTF-8. -/
def decodeLease (bytes : Bytes) : Option Lease :=
  leaseLayout.decode bytes

/-- `decodeLease` accepts exactly the encodings of well-formed leases. -/
theorem decodeLease_eq_some_iff (bytes : Bytes) (r : Lease) :
    decodeLease bytes = some r ↔ r.wellFormed = true ∧ encodeLease r = bytes := by
  rw [← leaseLayout_valid_iff]
  exact Layout.decode_eq_some_iff leaseLayout_exact bytes r

/-! ## The tombstone -/

/-- The value under a pack's tombstone key. -/
structure Tombstone where
  /-- The lease epoch of the collector that wrote the tombstone. A record
  for operators: a collector that takes over inherits every tombstone,
  whatever its epoch. -/
  epoch : Nat
  /-- The store time at which the collector wrote the tombstone. -/
  written : Nat
  deriving DecidableEq, Repr

/-- Whether a tombstone can be written: numbers the encoding can hold. -/
def Tombstone.wellFormed (r : Tombstone) : Bool :=
  decide (r.epoch < Cbor.limit) && decide (r.written < Cbor.limit)

/-- How a tombstone is written: `[epoch, written]`. -/
def tombstoneLayout : Layout Tombstone where
  toValue r := .array [.uint r.epoch, .uint r.written]
  fromValue
    | .array [.uint epoch, .uint written] => some ⟨epoch, written⟩
    | _ => none

/-- The tombstone's reader accepts only what its writer writes. -/
theorem tombstoneLayout_exact : tombstoneLayout.Exact := by
  intro v r read
  simp only [tombstoneLayout] at read ⊢
  split at read
  · cases read
    rfl
  · cases read

/-- A tombstone is valid exactly when it is well-formed. -/
theorem tombstoneLayout_valid_iff (r : Tombstone) :
    tombstoneLayout.Valid r ↔ r.wellFormed = true := by
  simp [Layout.Valid, Tombstone.wellFormed, tombstoneLayout, Value.wellFormed,
    Cbor.wellFormedItems, Cbor.limit]

/-- The bytes of a tombstone. -/
def encodeTombstone (r : Tombstone) : Bytes :=
  tombstoneLayout.encode r

/-- The tombstone a byte string holds. -/
def decodeTombstone (bytes : Bytes) : Option Tombstone :=
  tombstoneLayout.decode bytes

/-- `decodeTombstone` accepts exactly the encodings of well-formed
tombstones. -/
theorem decodeTombstone_eq_some_iff (bytes : Bytes) (r : Tombstone) :
    decodeTombstone bytes = some r ↔ r.wellFormed = true ∧ encodeTombstone r = bytes := by
  rw [← tombstoneLayout_valid_iff]
  exact Layout.decode_eq_some_iff tombstoneLayout_exact bytes r

/-! ## The ref log entry -/

/-- The value under a ref log key. -/
structure LogEntry where
  /-- The ref record the swap stored. -/
  record : Refs.Record
  /-- The token identifier and the time recorded in the commit the record
  names; `none` exactly when the record is a deletion. -/
  commit : Option (Digest × Nat)
  deriving DecidableEq, Repr

/-- Whether an entry carries a token and time exactly when its record names
a commit. -/
def LogEntry.agrees (entry : LogEntry) : Bool :=
  match entry.record.target, entry.commit with
  | .commit _, some _ => true
  | .deleted, none => true
  | _, _ => false

/-- The key an entry is stored under: the log key of its record's `seq`. The
log of a ref therefore holds at most one entry per record and lists in
record order (`Keys.log_order`). -/
def LogEntry.key (domain : Domains.Domain) (name : Refs.Name) (entry : LogEntry) : Keys.Key :=
  .log domain name entry.record.seq

/-- The second item of an entry: `[token, time]`, or `[]` for a deletion. -/
def commitValue : Option (Digest × Nat) → Value
  | some (token, time) => .array [digestValue token, .uint time]
  | none => .array []

/-- Reads the second item of an entry. -/
def readCommit : Value → Option (Option (Digest × Nat))
  | .array [] => some none
  | .array [token, .uint time] => (readDigest token).map fun token => some (token, time)
  | _ => none

/-- How a log entry is written: `[record, []]` or `[record, [token, time]]`. -/
def logLayout : Layout LogEntry where
  toValue entry := .array [RefRecord.layout.toValue entry.record, commitValue entry.commit]
  fromValue
    | .array [record, commit] =>
      (RefRecord.layout.fromValue record).bind fun record =>
        (readCommit commit).bind fun commit =>
          if (LogEntry.mk record commit).agrees then some ⟨record, commit⟩ else none
    | _ => none

/-- A value read as an entry's second item is that item's value. -/
theorem commitValue_of_readCommit {v : Value} {commit : Option (Digest × Nat)}
    (read : readCommit v = some commit) : commitValue commit = v := by
  unfold readCommit at read
  split at read
  · cases read
    rfl
  · simp only [Option.map_eq_some_iff] at read
    obtain ⟨token, readToken, rfl⟩ := read
    simp [commitValue, digestValue_of_readDigest readToken]
  · cases read

/-- The log entry's reader accepts only what its writer writes. -/
theorem logLayout_exact : logLayout.Exact := by
  intro v entry read
  simp only [logLayout] at read ⊢
  split at read
  · simp only [Option.bind_eq_some_iff] at read
    obtain ⟨record, readRecord, commit, readCommit, accepted⟩ := read
    split at accepted
    · cases accepted
      simp [RefRecord.exact _ _ readRecord, commitValue_of_readCommit readCommit]
    · cases accepted
  · cases read

/-- An entry is valid when its record can be stored as a ref record, it
carries a token and time exactly for a commit, the token identifier is 32
bytes, and the time is below 2^64. -/
theorem logLayout_valid {entry : LogEntry} (record : RefRecord.Representable entry.record)
    (agrees : entry.agrees = true)
    (sized : ∀ token time, entry.commit = some (token, time) →
      token.bytes.length = 32 ∧ time < Cbor.limit) : logLayout.Valid entry := by
  obtain ⟨recordCanonical, recordBack⟩ := RefRecord.valid_of record
  obtain ⟨stored, commit⟩ := entry
  have commitCanonical : (commitValue commit).wellFormed = true := by
    cases commit with
    | none => rfl
    | some pair =>
      obtain ⟨whole, small⟩ := sized pair.1 pair.2 rfl
      simp only [Cbor.limit] at small
      simp [commitValue, digestValue, Value.wellFormed, Cbor.wellFormedItems, Cbor.limit, whole,
        small]
  have commitBack : readCommit (commitValue commit) = some commit := by
    cases commit with
    | none => rfl
    | some pair =>
      simp [commitValue, readCommit, (readDigest_digestValue_iff pair.1).mpr (sized _ _ rfl).1]
  constructor
  · simp [logLayout, Value.wellFormed, Cbor.wellFormedItems, Cbor.limit, recordCanonical,
      commitCanonical]
  · simp only [logLayout, recordBack, commitBack, Option.bind_some, agrees, ↓reduceIte]

/-- Exactly which entries are valid: the record can be stored as a ref
record, the entry carries a token and time exactly for a commit, the token
identifier is 32 bytes, and the time is below 2^64. -/
theorem logLayout_valid_iff (entry : LogEntry) :
    logLayout.Valid entry ↔
      RefRecord.Representable entry.record ∧ entry.agrees = true ∧
        ∀ token time, entry.commit = some (token, time) →
          token.bytes.length = 32 ∧ time < Cbor.limit := by
  constructor
  · rintro ⟨canonical, back⟩
    obtain ⟨stored, commit⟩ := entry
    simp only [logLayout, Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true] at canonical
    simp only [logLayout, Option.bind_eq_some_iff] at back
    obtain ⟨record, readRecord, found, readFound, accepted⟩ := back
    split at accepted
    · rename_i agrees
      cases accepted
      refine ⟨RefRecord.representable_of ⟨canonical.2.1, readRecord⟩, agrees, ?_⟩
      intro token time carried
      cases carried
      have commitCanonical := canonical.2.2.1
      simp only [commitValue, readCommit, readDigest, digestValue, Option.map_eq_some_iff]
        at readFound
      simp only [commitValue, digestValue, Value.wellFormed, Cbor.wellFormedItems,
        Bool.and_eq_true, decide_eq_true_eq] at commitCanonical
      obtain ⟨read, whole, -⟩ := readFound
      split at whole
      · rename_i sized
        exact ⟨sized, commitCanonical.2.2.1⟩
      · cases whole
    · cases accepted
  · rintro ⟨record, agrees, sized⟩
    exact logLayout_valid record agrees sized

/-- The bytes of a log entry. -/
def encodeLogEntry (entry : LogEntry) : Bytes :=
  logLayout.encode entry

/-- The log entry a byte string holds. -/
def decodeLogEntry (bytes : Bytes) : Option LogEntry :=
  logLayout.decode bytes

/-- `decodeLogEntry` accepts exactly the encodings of valid log entries
(`logLayout_valid_iff` says which those are). -/
theorem decodeLogEntry_eq_some_iff (bytes : Bytes) (entry : LogEntry) :
    decodeLogEntry bytes = some entry ↔ logLayout.Valid entry ∧ encodeLogEntry entry = bytes :=
  Layout.decode_eq_some_iff logLayout_exact bytes entry

/-- A decoded log entry carries a token and time exactly when its record
names a commit. -/
theorem logEntry_agrees {bytes : Bytes} {entry : LogEntry}
    (decoded : decodeLogEntry bytes = some entry) : entry.agrees = true := by
  have back := ((decodeLogEntry_eq_some_iff bytes entry).mp decoded).1.2
  simp only [logLayout, Option.bind_eq_some_iff] at back
  obtain ⟨record, -, commit, -, accepted⟩ := back
  split at accepted
  · rename_i agrees
    cases accepted
    exact agrees
  · cases accepted

/-! ## The lease and the collector -/

/-- What a running collector remembers between requests. -/
structure Holding where
  /-- The UUID of the `STORE` record it read when it started. -/
  store : Bytes
  /-- Its own name, as it wrote it into the lease. -/
  holder : Bytes
  /-- The epoch of the lease it wrote. -/
  epoch : Nat
  deriving DecidableEq, Repr

/-- Whether a collector may send a collector request now. It reads `STORE`
and `gc/lease` and acts only if the lease names this store, it started
against this store, the lease is the one it wrote, and the lease has not
expired. The epoch it then names in each step is the lease's. -/
def Lease.permits (lease : Lease) (store : StoreRecord) (mine : Holding) (now : Nat) : Bool :=
  decide (lease.store = store.uuid) && decide (mine.store = store.uuid) &&
    decide (lease.holder = mine.holder) && decide (lease.epoch = mine.epoch) &&
    decide (now < lease.expiry)

/-- Whether a new collector may take the lease: there is none, or it names
another store, or it has expired. -/
def vacant (store : StoreRecord) (now : Nat) : Option Lease → Bool
  | none => true
  | some lease => decide (lease.store ≠ store.uuid) || decide (lease.expiry ≤ now)

/-- The lease a new collector writes, by create-if-absent when there is no
lease and by compare-and-swap against the lease it read otherwise: this
store's UUID, its own name, the old epoch plus one (1 for the first lease),
and an expiry `term` from now. -/
def takeover (store : StoreRecord) (holder : Bytes) (now term : Nat) (current : Option Lease) :
    Lease :=
  { store := store.uuid
    holder := holder
    epoch := (current.map Lease.epoch).getD 0 + 1
    expiry := now + term }

/-- What the collector that wrote a lease remembers. -/
def Lease.holding (lease : Lease) : Holding :=
  ⟨lease.store, lease.holder, lease.epoch⟩

/-- The lease a holder writes to keep acting: the same lease with a later
expiry, by compare-and-swap against the lease it read. -/
def Lease.renew (lease : Lease) (now term : Nat) : Lease :=
  { lease with expiry := now + term }

/-- A takeover raises the epoch by exactly one. -/
theorem takeover_epoch (store : StoreRecord) (holder : Bytes) (now term : Nat) (lease : Lease) :
    (takeover store holder now term (some lease)).epoch = lease.epoch + 1 :=
  rfl

/-- A takeover is the collector protocol's takeover step: when the
protocol's lease epoch is the epoch of the lease in the store, it is so
again afterwards. The epoch is the one field of the lease the protocol
reads. -/
theorem takeover_is_collect {ι α ρ ω : Type} [DecidableEq ι] [DecidableEq α] [DecidableEq ρ]
    [DecidableEq ω] (tm : Collect.Timing) (state : Collect.State ι α ρ ω) (store : StoreRecord)
    (holder : Bytes)
    (now term : Nat) (lease : Lease) (agrees : state.lease = lease.epoch) :
    (Collect.apply tm state .takeover).lease =
      (takeover store holder now term (some lease)).epoch := by
  simp [Collect.apply, takeover, agrees]

/-- A renewal keeps the epoch: the same collector goes on, with its marks. -/
theorem renew_epoch (lease : Lease) (now term : Nat) : (lease.renew now term).epoch = lease.epoch :=
  rfl

/-- A collector that may act names the lease's epoch, so each of its steps
meets the protocol's condition that the epoch named is the lease's. -/
theorem permits_epoch {lease : Lease} {store : StoreRecord} {mine : Holding} {now : Nat}
    (allowed : lease.permits store mine now = true) : mine.epoch = lease.epoch := by
  simp only [Lease.permits, Bool.and_eq_true, decide_eq_true_eq] at allowed
  exact allowed.1.2.symm

/-- The collector that took over may act until its lease expires. -/
theorem takeover_permits (store : StoreRecord) (holder : Bytes) (now term : Nat)
    (current : Option Lease) (positive : 0 < term) :
    (takeover store holder now term current).permits store
      (takeover store holder now term current).holding now = true := by
  have live : now < now + term := by omega
  simp [Lease.permits, takeover, Lease.holding, live]

/-- A lease that names another store permits nobody. A lease copied into a
store with a new UUID is such a lease. -/
theorem foreign_lease_refused {lease : Lease} {store : StoreRecord}
    (foreign : lease.store ≠ store.uuid)
    (mine : Holding) (now : Nat) : lease.permits store mine now = false := by
  simp [Lease.permits, foreign]

/-- A collector that started against another store is refused, whatever the
lease says. Its marks describe that other store and license nothing here. -/
theorem stale_holding_refused {mine : Holding} {store : StoreRecord}
    (stale : mine.store ≠ store.uuid)
    (lease : Lease) (now : Nat) : lease.permits store mine now = false := by
  simp [Lease.permits, stale]

/-- A lease that names another store is vacant at once: the new store's
first collector does not wait for a foreign expiry. -/
theorem foreign_lease_vacant {lease : Lease} {store : StoreRecord}
    (foreign : lease.store ≠ store.uuid)
    (now : Nat) : vacant store now (some lease) = true := by
  simp [vacant, foreign]

/-- A byte-for-byte copy of a bucket is the same store: it carries the same
`STORE` record, hence the same UUID, and the same lease. No program can tell
the two apart, so a copy is given a new `STORE` record before it is written
to as a store of its own. -/
theorem copy_same_store {original copy : Keys.Key → Option Bytes}
    (copied : ∀ key, copy key = original key) :
    (copy .store).bind decodeStore = (original .store).bind decodeStore ∧
      (copy .lease).bind decodeLease = (original .lease).bind decodeLease := by
  rw [copied, copied]
  exact ⟨rfl, rfl⟩

/-! ## The tombstone and the collector -/

/-- The time a collector takes a tombstone to have been written at: the
later of the time in its value and the key's modification time as the store
reports it. This is the `tombstone` time of the pack in `Terrane.Collect`. -/
def Tombstone.since (tombstone : Tombstone) (modified : Nat) : Nat :=
  max tombstone.written modified

/-- A pack as the collector protocol sees it, from what the store holds: the
pack's identifier and members from its index, the pack key's modification
time, and the tombstone's value and modification time if the tombstone key
exists. -/
def packView {ι α : Type} (id : ι) (members : List α) (born : Nat)
    (tombstone : Option (Tombstone × Nat)) : Store.Pack ι α :=
  { id := id
    members := members
    born := born
    tombstone := tombstone.map fun (value, modified) => value.since modified }

/-- The time a collector uses never shortens the wait. When the protocol's
`waited` holds of a pack viewed this way, the mark was taken at least
`delay` after the store's own modification time of the tombstone and at
least `delay` after the time written in it. -/
theorem since_waited {ι α : Type} {tm : Collect.Timing} {mark : Collect.Mark α} {id : ι}
    {members : List α} {born modified : Nat} {tombstone : Tombstone}
    (waited :
      Collect.waited tm mark (packView id members born (some (tombstone, modified))) = true) :
    modified + tm.delay ≤ mark.taken ∧ tombstone.written + tm.delay ≤ mark.taken := by
  simp only [Collect.waited, packView, Option.map_some, Tombstone.since, decide_eq_true_eq]
    at waited
  omega

/-- A pack with no tombstone key is a pack the protocol sees without one. -/
theorem packView_live {ι α : Type} (id : ι) (members : List α) (born : Nat) :
    (packView id members born none).tombstone = none :=
  rfl

/-! ## Restoring a copy as a store of its own -/

/-- A bucket of store keys. -/
abbrev Bucket := Store.Bucket Keys.Key Bytes

/-- The key of each tombstone in a list of `(domain, pack id, nonce)`. -/
def tombstoneKeys (tombstones : List (Domains.Domain × Digest × Bytes)) : List Keys.Key :=
  tombstones.map fun entry => .tombstone entry.1 entry.2.1 entry.2.2

/-- The requests of a restore, in order. `tag` is the entity tag of the
`STORE` record as read; `tombstones` is every tombstone a LIST of
`gc/trash/` returns.

1. Swap `STORE` to a record with a fresh UUID. From here on no collector of
   the old store may act, whatever else is still in the bucket.
2. Delete `gc/lease`. It names the old store.
3. Delete every tombstone. A tombstone copied from the old store carries a
   wait measured against the old collector's marks; no mark of the new store
   licenses deleting its pack.

A restore sends nothing else: it never writes or deletes a ref, a log entry,
a pack, or an index. These requests are outside the key classes (`STORE` is
never swapped and the lease never deleted in service), so a restore runs
only on a bucket no other program has open, and the listing in step 3 must
be complete (wait out the listing lag after the copy). -/
def restore (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes)) :
    List (Store.Request Keys.Key Bytes) :=
  .swap .store tag (encodeStore fresh) :: (Keys.Key.lease :: tombstoneKeys tombstones).map .delete

/-- The bucket after a list of requests. -/
def run (bucket : Bucket) (requests : List (Store.Request Keys.Key Bytes)) : Bucket :=
  requests.foldl (fun b request => (b.apply request).2) bucket

/-- A pack's tombstone as a collector reads it from a bucket: the value,
and the key's modification time. A tombstone whose value does not decode
still counts, from its modification time: its presence is its meaning. -/
def tombstoneAt (bucket : Bucket) (domain : Domains.Domain) (id : Digest) (nonce : Bytes) :
    Option (Tombstone × Nat) :=
  (bucket.entries (.tombstone domain id nonce)).map fun entry =>
    ((decodeTombstone entry.value).getD ⟨0, 0⟩, entry.modified)

/-- A pack of a bucket as the collector protocol sees it, given the pack's
domain, identifier, upload nonce, members, and birth time. -/
def view {α : Type} (bucket : Bucket)
    (pack : Domains.Domain × Digest × Bytes × List α × Nat) :
    Store.Pack (Digest × Bytes) α :=
  packView (pack.2.1, pack.2.2.1) pack.2.2.2.1 pack.2.2.2.2
    (tombstoneAt bucket pack.1 pack.2.1 pack.2.2.1)

/-- Deleting a list of keys removes exactly those keys. -/
theorem run_deletes : ∀ (keys : List Keys.Key) (bucket : Bucket) (key : Keys.Key),
    (run bucket (keys.map .delete)).entries key =
      if key ∈ keys then none else bucket.entries key
  | [], _, _ => rfl
  | first :: rest, bucket, key => by
    have later := run_deletes rest (bucket.apply (.delete first)).2 key
    simp only [run, List.map_cons, List.foldl_cons] at later ⊢
    rw [later]
    by_cases here : key = first <;> by_cases there : key ∈ rest <;>
      simp [Store.Bucket.apply, here, there]

/-- What a restore leaves under every key: nothing under the lease and the
listed tombstones, the fresh record under `STORE` (preserving its creation
time), and everything else as it was. -/
theorem restore_entries {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes)) (key : Keys.Key) :
    (run bucket (restore fresh current.tag tombstones)).entries key =
      if key ∈ Keys.Key.lease :: tombstoneKeys tombstones then none
      else if key = .store then
        some ⟨encodeStore fresh, bucket.nextTag, current.created, bucket.now⟩
      else bucket.entries key := by
  have deleted := run_deletes (Keys.Key.lease :: tombstoneKeys tombstones)
    (bucket.apply (.swap .store current.tag (encodeStore fresh))).2 key
  simp only [run, restore, List.foldl_cons] at deleted ⊢
  rw [deleted]
  simp [Store.Bucket.apply, read, Store.Bucket.write]

/-- After a restore the bucket holds the fresh store record. -/
theorem restore_store {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) {fresh : StoreRecord}
    (whole : fresh.uuid.length = 16) (tombstones : List (Domains.Domain × Digest × Bytes)) :
    ((run bucket (restore fresh current.tag tombstones)).entries .store).bind
      (fun entry => decodeStore entry.value) = some fresh := by
  have record := (decodeStore_eq_some_iff _ fresh).mpr ⟨whole, rfl⟩
  simp [restore_entries read, tombstoneKeys, record]

/-- After a restore there is no lease: the first collector of the new store
creates one. -/
theorem restore_lease {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes)) :
    (run bucket (restore fresh current.tag tombstones)).entries .lease = none := by
  simp [restore_entries read]

/-- A restore touches `STORE`, `gc/lease`, and tombstones, and nothing else:
every ref, log entry, pack, and index is as it was. -/
theorem restore_untouched {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes)) {key : Keys.Key}
    (kept : key.domain?.isSome = true) :
    (run bucket (restore fresh current.tag tombstones)).entries key = bucket.entries key := by
  rw [restore_entries read]
  cases key <;> simp [Keys.Key.domain?, tombstoneKeys] at kept ⊢

/-- After a restore whose tombstone listing was complete, no pack has a
tombstone. -/
theorem restore_live {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    {tombstones : List (Domains.Domain × Digest × Bytes)}
    (complete : ∀ domain id nonce, bucket.entries (.tombstone domain id nonce) ≠ none →
      (domain, id, nonce) ∈ tombstones)
    (domain : Domains.Domain) (id : Digest) (nonce : Bytes) :
    tombstoneAt (run bucket (restore fresh current.tag tombstones)) domain id nonce = none := by
  rw [tombstoneAt, restore_entries read]
  by_cases listed : (domain, id, nonce) ∈ tombstones
  · have member : Keys.Key.tombstone domain id nonce ∈ tombstoneKeys tombstones :=
      List.mem_map.mpr ⟨(domain, id, nonce), listed, rfl⟩
    simp [member]
  · have absent : bucket.entries (.tombstone domain id nonce) = none :=
      Classical.byContradiction fun present => listed (complete domain id nonce present)
    simp [absent]

/-- After a restore every pack is resolvable again: whatever a reader can
read, `has` reports, and a writer may deduplicate against. -/
theorem restore_resolvable {α : Type} {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    {tombstones : List (Domains.Domain × Digest × Bytes)}
    (complete : ∀ domain id nonce, bucket.entries (.tombstone domain id nonce) ≠ none →
      (domain, id, nonce) ∈ tombstones)
    (packs : List (Domains.Domain × Digest × Bytes × List α × Nat)) {object : α}
    (readable : Store.Readable
      (packs.map (view (run bucket (restore fresh current.tag tombstones)))) object) :
    Store.Resolvable (packs.map (view (run bucket (restore fresh current.tag tombstones))))
      object := by
  refine readable.resolvable ?_
  intro pack mem
  obtain ⟨described, -, rfl⟩ := List.mem_map.mp mem
  simp [view, packView, restore_live read fresh complete]

/-- After a restore no collector from before it may send a collector
request: whatever lease it finds or writes, its holding names the old store,
and the restored store's UUID is another. Its marks and its waits die with
it. -/
theorem restore_refuses_old {old fresh : StoreRecord} (renamed : fresh.uuid ≠ old.uuid)
    {mine : Holding} (before : mine.store = old.uuid) (lease : Lease) (now : Nat) :
    lease.permits fresh mine now = false :=
  stale_holding_refused (fun same => renamed (same.symm.trans before)) lease now

end Terrane.Format.Records
