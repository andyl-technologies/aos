import Terrane.Format.Keys
import Terrane.Format.Manifest
import Terrane.Wal.Keys

/-!
# Store records

The small values a store keeps beside its packs, WALs, and manifests. Each is
one value of the canonical encoding (`Terrane.Cbor`), so each has exactly one
byte string, and a reader refuses every other.

```text
key                                             value
STORE                                           [uuid, 1]  |  [uuid, 1, catalogId]
gc/lease                                        [store uuid, holder, epoch, expiry]
gc/trash/<domain>/<id>-<nonce>                  [epoch, written]
gc/trash-wal/<domain>/<writer>/<id>-<nonce>     [epoch, written]
gc/trash-meta/<domain>/<id64>                   [epoch, written, targetKey]
gc/quarantine-wal/<domain>/<writer>/<seq20>     [epoch, quarantinedAt, reason]

uuid, store uuid, catalogId   byte string, 16 bytes
targetKey                     byte string (rendered catalog key)
holder, reason                text (UTF-8)
everything else               unsigned integer; times are seconds of the store's clock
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
lease epoch of `Terrane.Collect.Catalog` (`CatalogState.lease`): it is the only
field of the lease that protocol reads, every collector step names it, and a
takeover writes the old epoch plus one (`takeover_epoch`, bridged in
`Terrane.Collect.Catalog.takeover_is_catalogStep`).
`expiry` is when the holder stops acting unless it renews; a new collector
waits for it before taking over a lease of its own store. `holder` is for
people. `store` is the UUID of the store the lease was taken in.

**The tombstone.** A tombstone's presence is its meaning. Its value records
the epoch of the collector that wrote it, which no decision reads, and the
store time at which it was written. The grace wait of `Terrane.Collect.Catalog`
is measured from the tombstone's time; a collector takes that time to be the
later of `written` and the key's modification time as the store reports it
(`Tombstone.since`), so the wait is never shorter than the protocol's
(`Terrane.Collect.Catalog.since_waited_catalog`).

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
A restore never touches packs, indexes, manifests, or WAL segments
(`restore_untouched`, `restoreRaw_untouched`).

## Theorems

* `writable_iff`: the writer's check accepts exactly the valid records.
* `storeLayout_valid_iff`, `leaseLayout_valid_iff`,
  `tombstoneLayout_valid_iff`: exactly which records are valid.
* `decodeStore_eq_some_iff`, `decodeLease_eq_some_iff`,
  `decodeTombstone_eq_some_iff`: each decoder accepts exactly the encodings
  of valid records, so a record has one byte string and a byte string one
  record.
* `takeover_epoch`: a takeover raises the epoch by one.
* `permits_epoch`: a collector that may act names the lease's epoch.
* `takeover_permits`: the collector that took over may act.
* `foreign_lease_refused`, `stale_holding_refused`: no collector acts across
  store identities.
* `copy_same_store`: a copy of a bucket is the same store.
* `restore_entries`: what a restore leaves under every key.
* `restore_store`, `restore_lease`, `restore_live`: the fresh record, no
  lease, no tombstone.
* `restore_untouched`: packs, indexes, manifests, and WALs are untouched.
* `restore_refuses_old`: no collector from before the restore may act.
* `restore_resolvable`: after a restore everything readable is resolvable.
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
  /-- The store's UUID: 16 bytes, chosen at random when the store is made or
  restored. Used to scope host caches, GC leases, and compaction leases. -/
  uuid : Bytes
  /-- Optional logical catalog identity: `none` on freshly initialized stores
  (where the catalog identity equals `uuid`), or `some cid` (16 bytes,
  `cid ≠ uuid`) after a DR bucket-copy restore preserves the copied catalog's
  cryptographic identity while rotating `uuid` to fence pre-restore leases. -/
  catalogId? : Option Bytes := none
  deriving DecidableEq, Repr

/-- The effective logical catalog identity of a store: `catalogId?` when present
(post-DR-restore), otherwise `uuid` (freshly initialized store). -/
def StoreRecord.catalogId (r : StoreRecord) : Bytes :=
  r.catalogId?.getD r.uuid

/-- Whether a `StoreRecord` is canonically wire-valid: `uuid` is 16 bytes, and
if `catalogId? = some cid`, `cid` is 16 bytes and `cid ≠ uuid` (canonical
omission when equal). -/
def StoreRecord.wellFormed (r : StoreRecord) : Bool :=
  (r.uuid.length == 16) &&
    match r.catalogId? with
    | none => true
    | some cid => (cid.length == 16) && (cid != r.uuid)

/-- Builds the fresh `StoreRecord` for a DR bucket-copy restore from `old` with
fresh instance UUID `freshUuid`: preserves `old.catalogId` in `catalogId?`
(omitting it if `freshUuid == old.catalogId` to remain canonical). -/
def StoreRecord.forRestore (old : StoreRecord) (freshUuid : Bytes) : StoreRecord :=
  { uuid := freshUuid
    catalogId? := if freshUuid == old.catalogId then none else some old.catalogId }

/-- `StoreRecord.forRestore` produces a well-formed record with `uuid = freshUuid`
and `catalogId = old.catalogId`. -/
theorem StoreRecord.forRestore_spec {old : StoreRecord} {freshUuid : Bytes}
    (hOld : old.wellFormed = true) (hFresh : freshUuid.length = 16) :
    (old.forRestore freshUuid).wellFormed = true ∧
      (old.forRestore freshUuid).uuid = freshUuid ∧
      (old.forRestore freshUuid).catalogId = old.catalogId := by
  have hOldCidLen : old.catalogId.length = 16 := by
    simp only [StoreRecord.wellFormed, Bool.and_eq_true, beq_iff_eq] at hOld
    unfold StoreRecord.catalogId
    cases hCid : old.catalogId? with
    | none => simpa using hOld.1
    | some cid =>
      rw [hCid] at hOld
      simp only [Bool.and_eq_true, beq_iff_eq] at hOld
      simpa using hOld.2.1
  unfold StoreRecord.forRestore
  refine ⟨?_, rfl, ?_⟩
  · unfold StoreRecord.wellFormed
    split
    · simp [hFresh]
    · next hNe =>
      simp only [beq_iff_eq] at hNe
      simp only [hFresh, beq_self_eq_true, hOldCidLen, bne_iff_ne, ne_eq, Bool.true_and]
      exact Ne.symm hNe
  · unfold StoreRecord.catalogId
    split
    · next hEq =>
      simp only [beq_iff_eq] at hEq
      simpa using hEq
    · rfl

/-- Restoring an already-restored bucket composes cleanly: `forRestore` always
preserves the original logical `catalogId` without nesting. -/
theorem StoreRecord.forRestore_compose (old : StoreRecord) (u₁ u₂ : Bytes) :
    (old.forRestore u₁).forRestore u₂ = old.forRestore u₂ := by
  have hCid : (old.forRestore u₁).catalogId = old.catalogId := by
    unfold StoreRecord.forRestore StoreRecord.catalogId
    split
    · next hEq => simp only [beq_iff_eq] at hEq; simpa using hEq
    · rfl
  change StoreRecord.mk u₂
      (if u₂ == (old.forRestore u₁).catalogId then none else some (old.forRestore u₁).catalogId) =
    StoreRecord.mk u₂
      (if u₂ == old.catalogId then none else some old.catalogId)
  rw [hCid]

/-- How a store record is written:
* `[uuid, 1]` when `catalogId? = none` (freshly initialized stores, backward-compatible);
* `[uuid, 1, catalogId]` when `catalogId? = some catalogId` (DR-restored stores,
  requiring `catalogId.length = 16 ∧ catalogId ≠ uuid`). -/
def storeLayout : Layout StoreRecord where
  toValue r :=
    match r.catalogId? with
    | none => .array [.bytes r.uuid, .uint format]
    | some cid => .array [.bytes r.uuid, .uint format, .bytes cid]
  fromValue
    | .array [.bytes uuid, .uint n] =>
      if n = format ∧ uuid.length = 16 then some ⟨uuid, none⟩ else none
    | .array [.bytes uuid, .uint n, .bytes cid] =>
      if n = format ∧ uuid.length = 16 ∧ cid.length = 16 ∧ cid ≠ uuid then
        some ⟨uuid, some cid⟩
      else none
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
  · split at read
    · rename_i ok
      cases read
      simp [ok.1]
    · cases read
  · cases read

/-- A store record is valid exactly when `r.wellFormed = true`. -/
theorem storeLayout_valid_iff (r : StoreRecord) :
    storeLayout.Valid r ↔ r.wellFormed = true := by
  cases r with
  | mk uuid catalogId? =>
    cases catalogId? with
    | none =>
      simp only [StoreRecord.wellFormed, Bool.and_true, beq_iff_eq]
      constructor
      · intro valid
        have hBack := valid.2
        simp only [storeLayout] at hBack
        split at hBack
        · rename_i ok; exact ok.2
        · cases hBack
      · intro whole
        constructor
        · simp [storeLayout, Value.wellFormed, Cbor.wellFormedItems, Cbor.depthItems,
            Cbor.Value.depth, Cbor.maxCborDepth, Cbor.limit, format, whole]
        · simp [storeLayout, whole]
    | some cid =>
      simp only [StoreRecord.wellFormed, Bool.and_eq_true, beq_iff_eq, bne_iff_ne, ne_eq]
      constructor
      · intro valid
        have hBack := valid.2
        simp only [storeLayout] at hBack
        split at hBack
        · rename_i ok; exact ⟨ok.2.1, ok.2.2.1, ok.2.2.2⟩
        · cases hBack
      · rintro ⟨hUuid, hCidLen, hNe⟩
        constructor
        · simp [storeLayout, Value.wellFormed, Cbor.wellFormedItems, Cbor.depthItems,
            Cbor.Value.depth, Cbor.maxCborDepth, Cbor.limit, format, hUuid, hCidLen]
        · simp [storeLayout, hUuid, hCidLen, hNe]

/-- The bytes of a store record. -/
def encodeStore (r : StoreRecord) : Bytes :=
  storeLayout.encode r

/-- The store record a byte string holds. Refuses a UUID that is not 16
bytes, a format number other than 1, or a non-canonical/invalid `catalogId`. -/
def decodeStore (bytes : Bytes) : Option StoreRecord :=
  storeLayout.decode bytes

/-- `decodeStore` accepts exactly the encodings of well-formed store records. -/
theorem decodeStore_eq_some_iff (bytes : Bytes) (r : StoreRecord) :
    decodeStore bytes = some r ↔ r.wellFormed = true ∧ encodeStore r = bytes := by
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
    exact ⟨⟨⟨⟨checked.1, checked.2⟩, canonical.2.2.1.1⟩, canonical.2.2.2.1⟩, canonical.2.2.2.2.1⟩
  · rintro ⟨⟨⟨⟨whole, utf8Ok⟩, holder⟩, epoch⟩, expiry⟩
    constructor
    · simp [leaseLayout, Value.wellFormed, Cbor.wellFormedItems, Cbor.depthItems,
        Cbor.Value.depth, Cbor.maxCborDepth, Cbor.limit, whole, utf8Ok, holder, epoch, expiry]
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
    Cbor.wellFormedItems, Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth, Cbor.limit]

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

/-! ## The catalog metadata tombstone -/

/-- The value under `gc/trash-meta/<domain>/<id64>` for two-phase GC of
immutable catalog metadata artifacts (`hotcache`, `shards`, `pack-dir`). -/
structure MetaTombstone where
  /-- The lease epoch of the collector that wrote the tombstone. -/
  epoch : Nat
  /-- The store time at which the collector wrote the tombstone. -/
  written : Nat
  /-- The rendered S3 key of the tombstoned catalog metadata object. -/
  targetKey : Bytes
  deriving DecidableEq, Repr

/-- Whether a metadata tombstone can be written. -/
def MetaTombstone.wellFormed (r : MetaTombstone) : Bool :=
  decide (r.epoch < Cbor.limit) && decide (r.written < Cbor.limit) &&
    decide (r.targetKey.length < Cbor.limit)

/-- How a metadata tombstone is written: `[epoch, written, targetKey]`. -/
def metaTombstoneLayout : Layout MetaTombstone where
  toValue r := .array [.uint r.epoch, .uint r.written, .bytes r.targetKey]
  fromValue
    | .array [.uint epoch, .uint written, .bytes targetKey] => some ⟨epoch, written, targetKey⟩
    | _ => none

/-- The metadata tombstone's reader accepts only what its writer writes. -/
theorem metaTombstoneLayout_exact : metaTombstoneLayout.Exact := by
  intro v r read
  simp only [metaTombstoneLayout] at read ⊢
  split at read
  · cases read; rfl
  · cases read

/-- A metadata tombstone is valid exactly when it is well-formed. -/
theorem metaTombstoneLayout_valid_iff (r : MetaTombstone) :
    metaTombstoneLayout.Valid r ↔ r.wellFormed = true := by
  simp [Layout.Valid, MetaTombstone.wellFormed, metaTombstoneLayout, Value.wellFormed,
    Cbor.wellFormedItems, Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth, Cbor.limit, and_assoc]

/-- The bytes of a metadata tombstone. -/
def encodeMetaTombstone (r : MetaTombstone) : Bytes :=
  metaTombstoneLayout.encode r

/-- The metadata tombstone a byte string holds. -/
def decodeMetaTombstone (bytes : Bytes) : Option MetaTombstone :=
  metaTombstoneLayout.decode bytes

/-- `decodeMetaTombstone` accepts exactly the encodings of well-formed metadata
tombstones. -/
theorem decodeMetaTombstone_eq_some_iff (bytes : Bytes) (r : MetaTombstone) :
    decodeMetaTombstone bytes = some r ↔ r.wellFormed = true ∧ encodeMetaTombstone r = bytes := by
  rw [← metaTombstoneLayout_valid_iff]
  exact Layout.decode_eq_some_iff metaTombstoneLayout_exact bytes r

/-! ## The WAL quarantine marker -/

/-- The value under `gc/quarantine-wal/<domain>/<writer>/<seq20>` recording that
a stuck, gapped, or corrupt WAL segment was quarantined before post-grace deletion. -/
structure WalQuarantine where
  /-- The lease epoch of the collector that quarantined the WAL segment. -/
  epoch : Nat
  /-- The store time at which the quarantine marker was written. -/
  quarantinedAt : Nat
  /-- UTF-8 diagnostic reason (e.g. `"corrupt"`, `"gap"`, `"stuck"`). -/
  reason : Bytes
  deriving DecidableEq, Repr

/-- Whether a WAL quarantine marker can be written. -/
def WalQuarantine.wellFormed (r : WalQuarantine) : Bool :=
  decide (r.epoch < Cbor.limit) && decide (r.quarantinedAt < Cbor.limit) &&
    validUtf8 r.reason && decide (r.reason.length < Cbor.limit)

/-- How a WAL quarantine marker is written: `[epoch, quarantinedAt, reason]`. -/
def walQuarantineLayout : Layout WalQuarantine where
  toValue r := .array [.uint r.epoch, .uint r.quarantinedAt, .text r.reason]
  fromValue
    | .array [.uint epoch, .uint quarantinedAt, .text reason] =>
      if validUtf8 reason = true then some ⟨epoch, quarantinedAt, reason⟩ else none
    | _ => none

/-- The WAL quarantine marker's reader accepts only what its writer writes. -/
theorem walQuarantineLayout_exact : walQuarantineLayout.Exact := by
  intro v r read
  simp only [walQuarantineLayout] at read ⊢
  split at read
  · split at read
    · cases read; rfl
    · cases read
  · cases read

/-- A WAL quarantine marker is valid exactly when it is well-formed. -/
theorem walQuarantineLayout_valid_iff (r : WalQuarantine) :
    walQuarantineLayout.Valid r ↔ r.wellFormed = true := by
  simp only [WalQuarantine.wellFormed, Bool.and_eq_true, Cbor.limit]
  constructor
  · rintro ⟨canonical, back⟩
    simp only [walQuarantineLayout, Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
      Cbor.limit] at canonical
    have hUtf8 : validUtf8 r.reason = true := by
      simpa [walQuarantineLayout] using back
    exact ⟨⟨⟨canonical.2.1, canonical.2.2.1⟩, hUtf8⟩, canonical.2.2.2.1.1⟩
  · rintro ⟨⟨⟨hEpoch, hAt⟩, hUtf8⟩, hLen⟩
    constructor
    · simp [walQuarantineLayout, Value.wellFormed, Cbor.wellFormedItems, Cbor.depthItems,
        Cbor.Value.depth, Cbor.maxCborDepth, Cbor.limit, hEpoch, hAt, hUtf8, hLen]
    · simp [walQuarantineLayout, hUtf8]

/-- The bytes of a WAL quarantine marker. -/
def encodeWalQuarantine (r : WalQuarantine) : Bytes :=
  walQuarantineLayout.encode r

/-- The WAL quarantine marker a byte string holds. -/
def decodeWalQuarantine (bytes : Bytes) : Option WalQuarantine :=
  walQuarantineLayout.decode bytes

/-- `decodeWalQuarantine` accepts exactly the encodings of well-formed WAL
quarantine markers. -/
theorem decodeWalQuarantine_eq_some_iff (bytes : Bytes) (r : WalQuarantine) :
    decodeWalQuarantine bytes = some r ↔ r.wellFormed = true ∧ encodeWalQuarantine r = bytes := by
  rw [← walQuarantineLayout_valid_iff]
  exact Layout.decode_eq_some_iff walQuarantineLayout_exact bytes r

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

/-- Default safety margin (in seconds) before `lease.expiry` within which a
collector stops sending destructive requests, matching
`Multimap.CompactLease.permits`. -/
def defaultLeaseMargin : Nat := 30

/-- Whether a collector may send a collector request now. It reads `STORE`
and `gc/lease` and acts only if the lease names this store, it started
against this store, the lease is the one it wrote, and at least `margin`
seconds remain before `lease.expiry` (`now + margin < lease.expiry`). The
epoch it then names in each step is the lease's. -/
def Lease.permits (lease : Lease) (store : StoreRecord) (mine : Holding) (now : Nat)
    (margin : Nat := defaultLeaseMargin) : Bool :=
  decide (lease.store = store.uuid) && decide (mine.store = store.uuid) &&
    decide (lease.holder = mine.holder) && decide (lease.epoch = mine.epoch) &&
    decide (now + margin < lease.expiry)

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

/-- A renewal keeps the epoch: the same collector goes on, with its marks. -/
theorem renew_epoch (lease : Lease) (now term : Nat) : (lease.renew now term).epoch = lease.epoch :=
  rfl

/-- A collector that may act names the lease's epoch, so each of its steps
meets the protocol's condition that the epoch named is the lease's. -/
theorem permits_epoch {lease : Lease} {store : StoreRecord} {mine : Holding} {now margin : Nat}
    (allowed : lease.permits store mine now margin = true) : mine.epoch = lease.epoch := by
  simp only [Lease.permits, Bool.and_eq_true, decide_eq_true_eq] at allowed
  exact allowed.1.2.symm

/-- A collector within `margin` seconds of its lease expiry (`lease.expiry ≤ now + margin`)
is refused even before `lease.expiry` arrives, fencing delayed destructive
requests against takeover. -/
theorem permits_within_margin_refused {lease : Lease} {store : StoreRecord} {mine : Holding}
    {now margin : Nat} (close : lease.expiry ≤ now + margin) :
    lease.permits store mine now margin = false := by
  have hNot : ¬ (now + margin < lease.expiry) := by omega
  simp [Lease.permits, hNot]

/-- The collector that took over may act immediately when the lease term exceeds
the safety margin (`margin < term`). -/
theorem takeover_permits (store : StoreRecord) (holder : Bytes) (now term : Nat)
    (current : Option Lease) (margin : Nat := defaultLeaseMargin) (wide : margin < term) :
    (takeover store holder now term current).permits store
      (takeover store holder now term current).holding now margin = true := by
  have live : now + margin < now + term := by omega
  simp [Lease.permits, takeover, Lease.holding, live]

/-- A lease that names another store permits nobody. A lease copied into a
store with a new UUID is such a lease. -/
theorem foreign_lease_refused {lease : Lease} {store : StoreRecord}
    (foreign : lease.store ≠ store.uuid)
    (mine : Holding) (now : Nat) (margin : Nat := defaultLeaseMargin) :
    lease.permits store mine now margin = false := by
  simp [Lease.permits, foreign]

/-- A collector that started against another store is refused, whatever the
lease says. Its marks describe that other store and license nothing here. -/
theorem stale_holding_refused {mine : Holding} {store : StoreRecord}
    (stale : mine.store ≠ store.uuid)
    (lease : Lease) (now : Nat) (margin : Nat := defaultLeaseMargin) :
    lease.permits store mine now margin = false := by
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
reports it. This is the `tombstone` time of the pack in `Terrane.Collect.Catalog`. -/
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

/-- The key of each WAL delta-pack tombstone in a list of
`(domain, writer, pack id, nonce)`. -/
def walTombstoneKeys (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes)) :
    List Keys.Key :=
  walTombstones.map fun entry => .walTombstone entry.1 entry.2.1 entry.2.2.1 entry.2.2.2

/-- The key of each catalog metadata tombstone in a list of `(domain, id)`. -/
def metaTombstoneKeys (metaTombstones : List (Domains.Domain × Digest)) : List Keys.Key :=
  metaTombstones.map fun entry => .metaTombstone entry.1 entry.2

/-- The key of each WAL quarantine marker in a list of `(domain, writer, seq)`. -/
def walQuarantineKeys (walQuarantines : List (Domains.Domain × Bytes × Nat)) : List Keys.Key :=
  walQuarantines.map fun entry => .walQuarantine entry.1 entry.2.1 entry.2.2

/-- The requests of a restore, in order. `tag` is the entity tag of the
`STORE` record as read; `tombstones` is every main-store tombstone a LIST of
`gc/trash/` returns; `walTombstones` is every WAL delta-pack tombstone a LIST
of `gc/trash-wal/` returns; `metaTombstones` is every metadata tombstone a LIST
of `gc/trash-meta/` returns; `walQuarantines` is every WAL quarantine marker a
LIST of `gc/quarantine-wal/` returns.

1. Swap `STORE` to a record with a fresh UUID. From here on no collector of
   the old store may act, whatever else is still in the bucket.
2. Delete `gc/lease`. It names the old store.
3. Delete every main-store pack tombstone, WAL delta-pack tombstone, catalog
   metadata tombstone, and WAL quarantine marker. A tombstone or quarantine
   marker copied from the old store carries a wait measured against the old
   collector's marks; no mark of the new store licenses deleting its target.

A restore sends nothing else on `Keys.Key`: it never writes or deletes a ref,
a log entry, a pack, or an index. For catalog-enabled stores, `restoreRaw`
extends this request sequence to raw byte keys and also deletes every copied
per-domain compaction lease (`<domain>/leases/compact`). These requests are
outside the key classes (`STORE` is never swapped and leases are never deleted
in service), so a restore runs only on a bucket no other program has open, and
the listings in step 3 must be complete (wait out the listing lag after the
copy). -/
def restore (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    List (Store.Request Keys.Key Bytes) :=
  .swap .store tag (encodeStore fresh) ::
    (Keys.Key.lease ::
      (tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
       metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines)).map .delete

/-- A raw byte-keyed bucket. -/
abbrev RawBucket := Store.Bucket Bytes Bytes

/-- Maps the key of a `Store.Request` through `Keys.render`. -/
def renderRequest : Store.Request Keys.Key Bytes → Store.Request Bytes Bytes
  | .get key => .get (Keys.render key)
  | .create key value => .create (Keys.render key) value
  | .swap key tag value => .swap (Keys.render key) tag value
  | .delete key => .delete (Keys.render key)

/-- The complete raw byte-keyed restore sequence: swaps `STORE`, deletes
`gc/lease`, deletes every main-store pack tombstone (`gc/trash/...`), WAL
delta-pack tombstone (`gc/trash-wal/...`), catalog metadata tombstone
(`gc/trash-meta/...`), WAL quarantine marker (`gc/quarantine-wal/...`), and
copied per-domain compaction lease (`<domain>/leases/compact`) in
`compactLeaseDomains`. -/
def restoreRaw (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (compactLeaseDomains : List Domains.Domain := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    List (Store.Request Bytes Bytes) :=
  (restore fresh tag tombstones walTombstones metaTombstones walQuarantines).map renderRequest ++
    compactLeaseDomains.map fun d => .delete (Keys.compactLeaseKey d)

/-- DR bucket-copy restore starting from a decoded pre-restore `old : StoreRecord`
and a fresh 16-byte instance UUID `freshUuid`: preserves `old.catalogId` in the
new `STORE` record (`old.forRestore freshUuid`) while rotating `uuid` to fence
all pre-restore leases and clearing `gc/lease`, tombstones, quarantines, and
compaction leases. -/
def restoreRawFrom (old : StoreRecord) (freshUuid : Bytes) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (compactLeaseDomains : List Domains.Domain := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    List (Store.Request Bytes Bytes) :=
  restoreRaw (old.forRestore freshUuid) tag tombstones walTombstones compactLeaseDomains
    metaTombstones walQuarantines

/-- The bucket after a list of requests. -/
def run (bucket : Bucket) (requests : List (Store.Request Keys.Key Bytes)) : Bucket :=
  requests.foldl (fun b request => (b.apply request).2) bucket

/-- The raw byte-keyed bucket after a list of requests. -/
def runRaw (bucket : RawBucket) (requests : List (Store.Request Bytes Bytes)) : RawBucket :=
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

/-- Deleting a list of raw byte keys removes exactly those keys. -/
theorem runRaw_deletes : ∀ (keys : List Bytes) (bucket : RawBucket) (key : Bytes),
    (runRaw bucket (keys.map .delete)).entries key =
      if key ∈ keys then none else bucket.entries key
  | [], _, _ => rfl
  | first :: rest, bucket, key => by
    have later := runRaw_deletes rest (bucket.apply (.delete first)).2 key
    simp only [runRaw, List.map_cons, List.foldl_cons] at later ⊢
    rw [later]
    by_cases here : key = first <;> by_cases there : key ∈ rest <;>
      simp [Store.Bucket.apply, here, there]

/-- What a restore leaves under every key: nothing under the lease and the
listed main-store, WAL, metadata tombstones, and WAL quarantine markers, the
fresh record under `STORE` (preserving its creation time), and everything else
as it was. -/
theorem restore_entries {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) (key : Keys.Key) :
    (run bucket (restore fresh current.tag tombstones walTombstones metaTombstones walQuarantines)).entries key =
      if key ∈ Keys.Key.lease ::
          (tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
           metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines) then none
      else if key = .store then
        some ⟨encodeStore fresh, bucket.nextTag, current.created, bucket.now⟩
      else bucket.entries key := by
  have deleted := run_deletes
    (Keys.Key.lease ::
      (tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
       metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines))
    (bucket.apply (.swap .store current.tag (encodeStore fresh))).2 key
  simp only [run, restore, List.foldl_cons] at deleted ⊢
  rw [deleted]
  simp [Store.Bucket.apply, read, Store.Bucket.write]

/-- After a restore the bucket holds the fresh store record. -/
theorem restore_store {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) {fresh : StoreRecord}
    (ok : fresh.wellFormed = true) (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    ((run bucket (restore fresh current.tag tombstones walTombstones metaTombstones walQuarantines)).entries .store).bind
      (fun entry => decodeStore entry.value) = some fresh := by
  have record := (decodeStore_eq_some_iff _ fresh).mpr ⟨ok, rfl⟩
  rw [restore_entries read fresh tombstones walTombstones metaTombstones walQuarantines]
  simp [tombstoneKeys, walTombstoneKeys, metaTombstoneKeys, walQuarantineKeys, record]

/-- After a restore there is no lease: the first collector of the new store
creates one. -/
theorem restore_lease {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    (run bucket (restore fresh current.tag tombstones walTombstones metaTombstones walQuarantines)).entries .lease = none := by
  rw [restore_entries read fresh tombstones walTombstones metaTombstones walQuarantines]
  simp

/-- A restore touches `STORE`, `gc/lease`, tombstones (`gc/trash/`,
`gc/trash-wal/`, `gc/trash-meta/`), and WAL quarantine markers
(`gc/quarantine-wal/`), and nothing else: every pack and index is as it was. -/
theorem restore_untouched {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) {key : Keys.Key}
    (kept : key.domain?.isSome = true) :
    (run bucket (restore fresh current.tag tombstones walTombstones metaTombstones walQuarantines)).entries key = bucket.entries key := by
  rw [restore_entries read fresh tombstones walTombstones metaTombstones walQuarantines]
  cases key <;>
    simp [Keys.Key.domain?, tombstoneKeys, walTombstoneKeys, metaTombstoneKeys, walQuarantineKeys] at kept ⊢

/-- After a restore whose WAL tombstone listing was complete, no WAL delta pack
retains a stale `gc/trash-wal/` tombstone. -/
theorem restore_clears_wal_tombstones {bucket : Bucket} {current : Store.Entry Bytes}
    (read : bucket.entries .store = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    {walTombstones : List (Domains.Domain × Bytes × Digest × Bytes)}
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := [])
    (completeWal : ∀ domain writer id nonce,
      bucket.entries (.walTombstone domain writer id nonce) ≠ none →
      (domain, writer, id, nonce) ∈ walTombstones)
    (domain : Domains.Domain) (writer : Bytes) (id : Digest) (nonce : Bytes) :
    (run bucket (restore fresh current.tag tombstones walTombstones metaTombstones walQuarantines)).entries
      (.walTombstone domain writer id nonce) = none := by
  rw [restore_entries read fresh tombstones walTombstones metaTombstones walQuarantines]
  by_cases listed : (domain, writer, id, nonce) ∈ walTombstones
  · have member : Keys.Key.walTombstone domain writer id nonce ∈ walTombstoneKeys walTombstones :=
      List.mem_map.mpr ⟨(domain, writer, id, nonce), listed, rfl⟩
    simp [member]
  · have absent : bucket.entries (.walTombstone domain writer id nonce) = none :=
      Classical.byContradiction fun present => listed (completeWal domain writer id nonce present)
    simp [absent]

/-- What `restoreRaw` leaves under every raw byte key: nothing under `gc/lease`,
any listed tombstone (`gc/trash/`, `gc/trash-wal/`, `gc/trash-meta/`), any
listed WAL quarantine marker (`gc/quarantine-wal/`), or any listed per-domain
compaction lease; the fresh store record under `STORE` (preserving its creation
time); and every other key untouched. -/
theorem restoreRaw_entries {bucket : RawBucket} {current : Store.Entry Bytes}
    (read : bucket.entries (Keys.render .store) = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (compactLeaseDomains : List Domains.Domain := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) (key : Bytes) :
    (runRaw bucket (restoreRaw fresh current.tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines)).entries key =
      if key ∈ (Keys.render .lease ::
          ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
            metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render) ++
          compactLeaseDomains.map Keys.compactLeaseKey) then none
      else if key = Keys.render .store then
        some ⟨encodeStore fresh, bucket.nextTag, current.created, bucket.now⟩
      else bucket.entries key := by
  let delKeys : List Bytes :=
    Keys.render .lease ::
      ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
        metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render) ++
      compactLeaseDomains.map Keys.compactLeaseKey
  have hMap : restoreRaw fresh current.tag tombstones walTombstones compactLeaseDomains
        metaTombstones walQuarantines =
      .swap (Keys.render .store) current.tag (encodeStore fresh) :: delKeys.map .delete := by
    unfold restoreRaw restore
    simp only [delKeys, List.map_cons, renderRequest, List.cons_append, List.map_append,
      List.map_map, Function.comp_def]
  rw [hMap]
  have deleted := runRaw_deletes delKeys
    (bucket.apply (.swap (Keys.render .store) current.tag (encodeStore fresh))).2 key
  simp only [runRaw, List.foldl_cons] at deleted ⊢
  rw [deleted]
  simp only [delKeys, Store.Bucket.apply, read, Store.Bucket.write, ite_true,
    Option.map_some, Option.getD_some]

private theorem render_store_ne_lease : Keys.render .store ≠ Keys.render .lease := by decide

private theorem render_store_ne_tombstone (d : Domains.Domain) (id : Digest) (nonce : Bytes) :
    Keys.render .store ≠ Keys.render (.tombstone d id nonce) := by
  intro h
  have h0 := congrArg List.head? h
  simp [Keys.render, Keys.Key.parts, SlashPath.join, Keys.storePart, Keys.gcPart] at h0
  exact absurd h0 (by decide)

private theorem render_store_ne_walTombstone (d : Domains.Domain) (w : Bytes) (id : Digest)
    (nonce : Bytes) :
    Keys.render .store ≠ Keys.render (.walTombstone d w id nonce) := by
  intro h
  have h0 := congrArg List.head? h
  simp [Keys.render, Keys.Key.parts, SlashPath.join, Keys.storePart, Keys.gcPart] at h0
  exact absurd h0 (by decide)

private theorem render_store_ne_metaTombstone (d : Domains.Domain) (id : Digest) :
    Keys.render .store ≠ Keys.render (.metaTombstone d id) := by
  intro h
  have h0 := congrArg List.head? h
  simp [Keys.render, Keys.Key.parts, SlashPath.join, Keys.storePart, Keys.gcPart] at h0
  exact absurd h0 (by decide)

private theorem render_store_ne_walQuarantine (d : Domains.Domain) (w : Bytes) (seq : Nat) :
    Keys.render .store ≠ Keys.render (.walQuarantine d w seq) := by
  intro h
  have h0 := congrArg List.head? h
  simp [Keys.render, Keys.Key.parts, SlashPath.join, Keys.storePart, Keys.gcPart] at h0
  exact absurd h0 (by decide)

private theorem render_store_ne_compactLease (d : Domains.Domain) :
    Keys.render .store ≠ Keys.compactLeaseKey d := by
  intro h
  have h0 := congrArg List.head? h
  cases d <;> simp [Keys.render, Keys.Key.parts, Keys.compactLeaseKey, Keys.domainParts,
    SlashPath.join, Keys.storePart, Keys.publicPart, Keys.privatePart] at h0 <;>
    exact absurd h0 (by decide)

/-- After `restoreRaw`, the raw bucket holds the fresh `STORE` record. -/
theorem restoreRaw_store {bucket : RawBucket} {current : Store.Entry Bytes}
    (read : bucket.entries (Keys.render .store) = some current) {fresh : StoreRecord}
    (ok : fresh.wellFormed = true)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (compactLeaseDomains : List Domains.Domain := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) :
    ((runRaw bucket (restoreRaw fresh current.tag tombstones walTombstones
      compactLeaseDomains metaTombstones walQuarantines)).entries (Keys.render .store)).bind
      (fun entry => decodeStore entry.value) = some fresh := by
  have record := (decodeStore_eq_some_iff _ fresh).mpr ⟨ok, rfl⟩
  rw [restoreRaw_entries read fresh tombstones walTombstones compactLeaseDomains metaTombstones walQuarantines]
  have hNotDel : Keys.render .store ∉ (Keys.render .lease ::
      ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
        metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render) ++
      compactLeaseDomains.map Keys.compactLeaseKey) := by
    simp only [List.mem_cons, List.mem_append, List.mem_map, tombstoneKeys, walTombstoneKeys,
      metaTombstoneKeys, walQuarantineKeys, not_or, not_exists, not_and]
    refine ⟨⟨render_store_ne_lease, ?_⟩, ?_⟩
    · rintro k (((⟨⟨d, id, nonce⟩, _, rfl⟩ | ⟨⟨d, w, id, nonce⟩, _, rfl⟩) | ⟨⟨d, id⟩, _, rfl⟩) | ⟨⟨d, w, seq⟩, _, rfl⟩) hEq
      · exact render_store_ne_tombstone d id nonce hEq.symm
      · exact render_store_ne_walTombstone d w id nonce hEq.symm
      · exact render_store_ne_metaTombstone d id hEq.symm
      · exact render_store_ne_walQuarantine d w seq hEq.symm
    · intro d _ hEq
      exact render_store_ne_compactLease d hEq.symm
  simp only [hNotDel, ↓reduceIte, Option.bind_some, record]

/-- `restoreRaw` clears every listed main-store pack tombstone (`gc/trash/...`)
in a raw byte-keyed bucket. -/
theorem restoreRaw_clears_main_tombstones (bucket : RawBucket) (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := [])
    {domain : Domains.Domain} {id : Digest} {nonce : Bytes}
    (listed : (domain, id, nonce) ∈ tombstones) :
    (runRaw bucket (restoreRaw fresh tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines)).entries
      (Keys.render (.tombstone domain id nonce)) = none := by
  unfold runRaw restoreRaw restore
  rw [List.foldl_append]
  have hMap1 : ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
      metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
      (Store.Request.delete (ν := Bytes))).map renderRequest =
      ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
        metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render).map
        (Store.Request.delete (ν := Bytes)) := by
    rw [List.map_map, List.map_map]; rfl
  have hMap2 : (compactLeaseDomains.map fun d => (Store.Request.delete (Keys.compactLeaseKey d) : Store.Request Bytes Bytes)) =
      (compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete := by
    rw [List.map_map]; rfl
  simp only [List.map_cons, renderRequest, List.foldl_cons, hMap1, hMap2]
  change (runRaw (runRaw _ (((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
    metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
    Keys.render).map Store.Request.delete))
    ((compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete)).entries
    (Keys.render (.tombstone domain id nonce)) = none
  rw [runRaw_deletes, runRaw_deletes]
  have hMain : Keys.Key.tombstone domain id nonce ∈ tombstoneKeys tombstones :=
    List.mem_map.mpr ⟨(domain, id, nonce), listed, rfl⟩
  have hMem : Keys.render (.tombstone domain id nonce) ∈
      (tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
       metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render :=
    List.mem_map.mpr ⟨.tombstone domain id nonce,
      List.mem_append_left _ (List.mem_append_left _ (List.mem_append_left _ hMain)), rfl⟩
  simp only [hMem, ↓reduceIte]
  split <;> rfl

/-- `restoreRaw` leaves every raw bucket key untouched unless it is `STORE`,
`gc/lease`, a listed tombstone (`gc/trash/`, `gc/trash-wal/`, `gc/trash-meta/`),
a listed WAL quarantine marker (`gc/quarantine-wal/`), or a listed per-domain
compaction lease (`<domain>/leases/compact`). In particular, all packs, indexes,
L1 manifests, L1 shards, snapshots, timestamps, endorsements, recalls, WAL
segments, and WAL delta packs survive restore unchanged. -/
theorem restoreRaw_untouched {bucket : RawBucket} {current : Store.Entry Bytes}
    (read : bucket.entries (Keys.render .store) = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes) := [])
    (compactLeaseDomains : List Domains.Domain := [])
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) {key : Bytes}
    (hNotStore : key ≠ Keys.render .store)
    (hNotLease : key ≠ Keys.render .lease)
    (hNotTomb : ∀ d id nonce, (d, id, nonce) ∈ tombstones →
      key ≠ Keys.render (.tombstone d id nonce))
    (hNotWalTomb : ∀ d w id nonce, (d, w, id, nonce) ∈ walTombstones →
      key ≠ Keys.render (.walTombstone d w id nonce))
    (hNotMetaTomb : ∀ d id, (d, id) ∈ metaTombstones →
      key ≠ Keys.render (.metaTombstone d id))
    (hNotWalQuar : ∀ d w seq, (d, w, seq) ∈ walQuarantines →
      key ≠ Keys.render (.walQuarantine d w seq))
    (hNotCompact : ∀ d ∈ compactLeaseDomains, key ≠ Keys.compactLeaseKey d) :
    (runRaw bucket (restoreRaw fresh current.tag tombstones walTombstones
      compactLeaseDomains metaTombstones walQuarantines)).entries key = bucket.entries key := by
  rw [restoreRaw_entries read fresh tombstones walTombstones compactLeaseDomains metaTombstones walQuarantines]
  have hNotDel : key ∉ (Keys.render .lease ::
      ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
        metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render) ++
      compactLeaseDomains.map Keys.compactLeaseKey) := by
    simp only [List.mem_cons, List.mem_append, List.mem_map, tombstoneKeys, walTombstoneKeys,
      metaTombstoneKeys, walQuarantineKeys, not_or, not_exists, not_and]
    refine ⟨⟨hNotLease, ?_⟩, ?_⟩
    · rintro k (((⟨⟨d, id, nonce⟩, hMem, rfl⟩ | ⟨⟨d, w, id, nonce⟩, hMem, rfl⟩) | ⟨⟨d, id⟩, hMem, rfl⟩) | ⟨⟨d, w, seq⟩, hMem, rfl⟩) hEq
      · exact hNotTomb d id nonce hMem hEq.symm
      · exact hNotWalTomb d w id nonce hMem hEq.symm
      · exact hNotMetaTomb d id hMem hEq.symm
      · exact hNotWalQuar d w seq hMem hEq.symm
    · intro d hMem hEq
      exact hNotCompact d hMem hEq.symm
  simp only [hNotDel, hNotStore, ↓reduceIte]

/-- Instantiated corollary of `restoreRaw_untouched` for main-store `Keys.Key`s:
every valid non-`store`, non-`lease`, non-tombstone, non-quarantine main-store
key (packs, indexes, and probes) survives `restoreRaw` completely untouched. -/
theorem restoreRaw_preserves_main_key {bucket : RawBucket} {current : Store.Entry Bytes}
    (read : bucket.entries (Keys.render .store) = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := [])
    (hTombsValid : ∀ d id nonce, (d, id, nonce) ∈ tombstones →
      (Keys.Key.tombstone d id nonce).valid = true)
    (hWalTombsValid : ∀ d w id nonce, (d, w, id, nonce) ∈ walTombstones →
      (Keys.Key.walTombstone d w id nonce).valid = true)
    (hMetaTombsValid : ∀ d id, (d, id) ∈ metaTombstones →
      (Keys.Key.metaTombstone d id).valid = true)
    (hWalQuarValid : ∀ d w seq, (d, w, seq) ∈ walQuarantines →
      (Keys.Key.walQuarantine d w seq).valid = true)
    (hCompactValid : ∀ d ∈ compactLeaseDomains, Keys.domainValid d = true)
    {k : Keys.Key} (hkValid : k.valid = true)
    (hNotStore : k ≠ .store) (hNotLease : k ≠ .lease)
    (hNotTomb : ∀ d id nonce, k ≠ .tombstone d id nonce)
    (hNotWalTomb : ∀ d w id nonce, k ≠ .walTombstone d w id nonce)
    (hNotMetaTomb : ∀ d id, k ≠ .metaTombstone d id)
    (hNotWalQuar : ∀ d w seq, k ≠ .walQuarantine d w seq) :
    (runRaw bucket (restoreRaw fresh current.tag tombstones walTombstones
      compactLeaseDomains metaTombstones walQuarantines)).entries (Keys.render k) =
      bucket.entries (Keys.render k) := by
  refine restoreRaw_untouched read fresh tombstones walTombstones compactLeaseDomains
    metaTombstones walQuarantines ?_ ?_ ?_ ?_ ?_ ?_ ?_
  · intro hEq; exact hNotStore (Keys.render_injective hkValid rfl hEq)
  · intro hEq; exact hNotLease (Keys.render_injective hkValid rfl hEq)
  · intro d id nonce hMem hEq
    exact hNotTomb d id nonce (Keys.render_injective hkValid (hTombsValid d id nonce hMem) hEq)
  · intro d w id nonce hMem hEq
    exact hNotWalTomb d w id nonce (Keys.render_injective hkValid (hWalTombsValid d w id nonce hMem) hEq)
  · intro d id hMem hEq
    exact hNotMetaTomb d id (Keys.render_injective hkValid (hMetaTombsValid d id hMem) hEq)
  · intro d w seq hMem hEq
    exact hNotWalQuar d w seq (Keys.render_injective hkValid (hWalQuarValid d w seq hMem) hEq)
  · intro d hMem hEq
    exact Keys.CatalogKey.disjoint_format_key (ck := .compactLease d) (hCompactValid d hMem) hkValid hEq.symm

/-- Instantiated corollary of `restoreRaw_untouched` for `CatalogKey`s: every
valid non-`compactLease` catalog key (manifests, `_latest`, hotcaches, shards,
pack directories, snapshots, timestamps, endorsements, recalls) survives
`restoreRaw` completely untouched. -/
theorem restoreRaw_preserves_catalog_key {bucket : RawBucket} {current : Store.Entry Bytes}
    (read : bucket.entries (Keys.render .store) = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := [])
    (hTombsValid : ∀ d id nonce, (d, id, nonce) ∈ tombstones →
      (Keys.Key.tombstone d id nonce).valid = true)
    (hWalTombsValid : ∀ d w id nonce, (d, w, id, nonce) ∈ walTombstones →
      (Keys.Key.walTombstone d w id nonce).valid = true)
    (hMetaTombsValid : ∀ d id, (d, id) ∈ metaTombstones →
      (Keys.Key.metaTombstone d id).valid = true)
    (hWalQuarValid : ∀ d w seq, (d, w, seq) ∈ walQuarantines →
      (Keys.Key.walQuarantine d w seq).valid = true)
    (hCompactValid : ∀ d ∈ compactLeaseDomains, Keys.domainValid d = true)
    {ck : Keys.CatalogKey} (hckValid : ck.valid = true)
    (hNotCompact : ∀ d, ck ≠ .compactLease d) :
    (runRaw bucket (restoreRaw fresh current.tag tombstones walTombstones
      compactLeaseDomains metaTombstones walQuarantines)).entries ck.render =
      bucket.entries ck.render := by
  refine restoreRaw_untouched read fresh tombstones walTombstones compactLeaseDomains
    metaTombstones walQuarantines ?_ ?_ ?_ ?_ ?_ ?_ ?_
  · exact Keys.CatalogKey.disjoint_format_key hckValid rfl
  · exact Keys.CatalogKey.disjoint_format_key hckValid rfl
  · intro d id nonce hMem
    exact Keys.CatalogKey.disjoint_format_key hckValid (hTombsValid d id nonce hMem)
  · intro d w id nonce hMem
    exact Keys.CatalogKey.disjoint_format_key hckValid (hWalTombsValid d w id nonce hMem)
  · intro d id hMem
    exact Keys.CatalogKey.disjoint_format_key hckValid (hMetaTombsValid d id hMem)
  · intro d w seq hMem
    exact Keys.CatalogKey.disjoint_format_key hckValid (hWalQuarValid d w seq hMem)
  · intro d hMem hEq
    exact hNotCompact d (Keys.CatalogKey.render_injective hckValid (hCompactValid d hMem) hEq)

/-- Instantiated corollary of `restoreRaw_untouched` for `Wal.WalKey`s: every
valid WAL segment, delta pack, delta pack index, and writer probe survives
`restoreRaw` completely untouched. -/
theorem restoreRaw_preserves_wal_key {bucket : RawBucket} {current : Store.Entry Bytes}
    (read : bucket.entries (Keys.render .store) = some current) (fresh : StoreRecord)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := [])
    (hTombsValid : ∀ d id nonce, (d, id, nonce) ∈ tombstones →
      (Keys.Key.tombstone d id nonce).valid = true)
    (hWalTombsValid : ∀ d w id nonce, (d, w, id, nonce) ∈ walTombstones →
      (Keys.Key.walTombstone d w id nonce).valid = true)
    (hMetaTombsValid : ∀ d id, (d, id) ∈ metaTombstones →
      (Keys.Key.metaTombstone d id).valid = true)
    (hWalQuarValid : ∀ d w seq, (d, w, seq) ∈ walQuarantines →
      (Keys.Key.walQuarantine d w seq).valid = true)
    (hCompactValid : ∀ d ∈ compactLeaseDomains, Keys.domainValid d = true)
    {wk : Wal.WalKey} (hwkValid : wk.valid = true) :
    (runRaw bucket (restoreRaw fresh current.tag tombstones walTombstones
      compactLeaseDomains metaTombstones walQuarantines)).entries wk.render =
      bucket.entries wk.render := by
  refine restoreRaw_untouched read fresh tombstones walTombstones compactLeaseDomains
    metaTombstones walQuarantines ?_ ?_ ?_ ?_ ?_ ?_ ?_
  · exact Wal.disjoint_from_main_store hwkValid rfl
  · exact Wal.disjoint_from_main_store hwkValid rfl
  · intro d id nonce hMem
    exact Wal.disjoint_from_main_store hwkValid (hTombsValid d id nonce hMem)
  · intro d w id nonce hMem
    exact Wal.disjoint_from_main_store hwkValid (hWalTombsValid d w id nonce hMem)
  · intro d id hMem
    exact Wal.disjoint_from_main_store hwkValid (hMetaTombsValid d id hMem)
  · intro d w seq hMem
    exact Wal.disjoint_from_main_store hwkValid (hWalQuarValid d w seq hMem)
  · intro d hMem
    exact Wal.disjoint_from_catalog_key (ck := .compactLease d) hwkValid (hCompactValid d hMem)

/-- `restoreRaw` clears every listed per-domain compaction lease
(`<domain>/leases/compact`) in a raw byte-keyed bucket. -/
theorem restore_clears_compact_leases (bucket : RawBucket) (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := []) {domain : Domains.Domain}
    (listed : domain ∈ compactLeaseDomains) :
    (runRaw bucket (restoreRaw fresh tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines)).entries
      (Keys.compactLeaseKey domain) = none := by
  unfold runRaw restoreRaw
  rw [List.foldl_append]
  have hMap : (compactLeaseDomains.map fun d => (Store.Request.delete (Keys.compactLeaseKey d) : Store.Request Bytes Bytes)) =
      (compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete := by
    rw [List.map_map]; rfl
  rw [hMap]
  change (runRaw _ ((compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete)).entries
    (Keys.compactLeaseKey domain) = none
  rw [runRaw_deletes]
  have hMem : Keys.compactLeaseKey domain ∈ compactLeaseDomains.map Keys.compactLeaseKey :=
    List.mem_map.mpr ⟨domain, listed, rfl⟩
  simp [hMem]

/-- `restoreRaw` clears every listed WAL delta-pack tombstone
(`gc/trash-wal/...`) in a raw byte-keyed bucket. -/
theorem restoreRaw_clears_wal_tombstones (bucket : RawBucket) (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest) := [])
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := [])
    {domain : Domains.Domain} {writer : Bytes} {id : Digest} {nonce : Bytes}
    (listed : (domain, writer, id, nonce) ∈ walTombstones) :
    (runRaw bucket (restoreRaw fresh tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines)).entries
      (Keys.render (.walTombstone domain writer id nonce)) = none := by
  unfold runRaw restoreRaw restore
  rw [List.foldl_append]
  have hMap1 : ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
      metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
      (Store.Request.delete (ν := Bytes))).map renderRequest =
      ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
        metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render).map
        (Store.Request.delete (ν := Bytes)) := by
    rw [List.map_map, List.map_map]; rfl
  have hMap2 : (compactLeaseDomains.map fun d => (Store.Request.delete (Keys.compactLeaseKey d) : Store.Request Bytes Bytes)) =
      (compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete := by
    rw [List.map_map]; rfl
  simp only [List.map_cons, renderRequest, List.foldl_cons, hMap1, hMap2]
  change (runRaw (runRaw _ (((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
    metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
    Keys.render).map Store.Request.delete))
    ((compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete)).entries
    (Keys.render (.walTombstone domain writer id nonce)) = none
  rw [runRaw_deletes, runRaw_deletes]
  have hWal : Keys.Key.walTombstone domain writer id nonce ∈ walTombstoneKeys walTombstones :=
    List.mem_map.mpr ⟨(domain, writer, id, nonce), listed, rfl⟩
  have hMem : Keys.render (.walTombstone domain writer id nonce) ∈
      (tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
       metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render :=
    List.mem_map.mpr ⟨.walTombstone domain writer id nonce,
      List.mem_append_left _ (List.mem_append_left _ (List.mem_append_right _ hWal)), rfl⟩
  simp only [hMem, ↓reduceIte]
  split <;> rfl

/-- `restoreRaw` clears every listed catalog metadata tombstone
(`gc/trash-meta/...`) in a raw byte-keyed bucket. -/
theorem restoreRaw_clears_meta_tombstones (bucket : RawBucket) (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest))
    (walQuarantines : List (Domains.Domain × Bytes × Nat) := [])
    {domain : Domains.Domain} {id : Digest}
    (listed : (domain, id) ∈ metaTombstones) :
    (runRaw bucket (restoreRaw fresh tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines)).entries
      (Keys.render (.metaTombstone domain id)) = none := by
  unfold runRaw restoreRaw restore
  rw [List.foldl_append]
  have hMap1 : ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
      metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
      (Store.Request.delete (ν := Bytes))).map renderRequest =
      ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
        metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render).map
        (Store.Request.delete (ν := Bytes)) := by
    rw [List.map_map, List.map_map]; rfl
  have hMap2 : (compactLeaseDomains.map fun d => (Store.Request.delete (Keys.compactLeaseKey d) : Store.Request Bytes Bytes)) =
      (compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete := by
    rw [List.map_map]; rfl
  simp only [List.map_cons, renderRequest, List.foldl_cons, hMap1, hMap2]
  change (runRaw (runRaw _ (((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
    metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
    Keys.render).map Store.Request.delete))
    ((compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete)).entries
    (Keys.render (.metaTombstone domain id)) = none
  rw [runRaw_deletes, runRaw_deletes]
  have hMeta : Keys.Key.metaTombstone domain id ∈ metaTombstoneKeys metaTombstones :=
    List.mem_map.mpr ⟨(domain, id), listed, rfl⟩
  have hMem : Keys.render (.metaTombstone domain id) ∈
      (tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
       metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render :=
    List.mem_map.mpr ⟨.metaTombstone domain id,
      List.mem_append_left _ (List.mem_append_right _ hMeta), rfl⟩
  simp only [hMem, ↓reduceIte]
  split <;> rfl

/-- `restoreRaw` clears every listed WAL quarantine marker
(`gc/quarantine-wal/...`) in a raw byte-keyed bucket. -/
theorem restoreRaw_clears_wal_quarantines (bucket : RawBucket) (fresh : StoreRecord) (tag : Nat)
    (tombstones : List (Domains.Domain × Digest × Bytes))
    (walTombstones : List (Domains.Domain × Bytes × Digest × Bytes))
    (compactLeaseDomains : List Domains.Domain)
    (metaTombstones : List (Domains.Domain × Digest))
    (walQuarantines : List (Domains.Domain × Bytes × Nat))
    {domain : Domains.Domain} {writer : Bytes} {seq : Nat}
    (listed : (domain, writer, seq) ∈ walQuarantines) :
    (runRaw bucket (restoreRaw fresh tag tombstones walTombstones compactLeaseDomains
      metaTombstones walQuarantines)).entries
      (Keys.render (.walQuarantine domain writer seq)) = none := by
  unfold runRaw restoreRaw restore
  rw [List.foldl_append]
  have hMap1 : ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
      metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
      (Store.Request.delete (ν := Bytes))).map renderRequest =
      ((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
        metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render).map
        (Store.Request.delete (ν := Bytes)) := by
    rw [List.map_map, List.map_map]; rfl
  have hMap2 : (compactLeaseDomains.map fun d => (Store.Request.delete (Keys.compactLeaseKey d) : Store.Request Bytes Bytes)) =
      (compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete := by
    rw [List.map_map]; rfl
  simp only [List.map_cons, renderRequest, List.foldl_cons, hMap1, hMap2]
  change (runRaw (runRaw _ (((tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
    metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map
    Keys.render).map Store.Request.delete))
    ((compactLeaseDomains.map Keys.compactLeaseKey).map Store.Request.delete)).entries
    (Keys.render (.walQuarantine domain writer seq)) = none
  rw [runRaw_deletes, runRaw_deletes]
  have hQuar : Keys.Key.walQuarantine domain writer seq ∈ walQuarantineKeys walQuarantines :=
    List.mem_map.mpr ⟨(domain, writer, seq), listed, rfl⟩
  have hMem : Keys.render (.walQuarantine domain writer seq) ∈
      (tombstoneKeys tombstones ++ walTombstoneKeys walTombstones ++
       metaTombstoneKeys metaTombstones ++ walQuarantineKeys walQuarantines).map Keys.render :=
    List.mem_map.mpr ⟨.walQuarantine domain writer seq,
      List.mem_append_right _ hQuar, rfl⟩
  simp only [hMem, ↓reduceIte]
  split <;> rfl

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
