import Crucible.Crypto.Blake3
import Crucible.Crypto.Sha256
import Crucible.Protocol.FaultCommandAbi
import Crucible.Protocol.NodeFaultCodec
import Crucible.Vm.FaultEngine
import Reference.Json
import Reference.Protocol
import Reference.Run

/-!
# Stage 2 reference commands and live `fault-engine` oracle

Provides:
* `crypto-sha256` (`cryptoSha256Command`): FIPS 180-4 SHA-256 digests and
  domain-separated QEMU memory identity & precondition hashes
  (`Crucible.Crypto.Sha256`, `Crucible.Protocol.NodeFaultCodec`).
* `node-fault-codec` (`nodeFaultCodecCommand`): bit-exact encode/decode for
  `CRUCNOD1`, `CRUCNEV1`, `CRUCMEM1`, `CRUMBAT1`, `CRUCMER1`, `CRUMBAV1`,
  `FaultEventHeaderV1`, `FaultTerminalEvidenceV1` (`CRUCQFL1`/`CRUCLIM1`),
  `CRUCFTQ1` target-manifest queries, and all 6 target capability manifests
  (`CRUCRGM1`, `CRUCIRM1`, `CRUCHWM1`, `CRUCCLM2`, `CRUCACM1`, `CRUCFSM1`).
* `fault-engine` (`faultEngineCommand`): executable vector replay driving
  `Crucible.Vm.FaultEngine.machine`.
* `faultEngineOracle`: live stateful `crucible.formal-oracle.v1` oracle
  (`"fault-engine"`, required channel `fault_signal`), accepting both abstract
  `"op"` commands and the 3 live `FormalTraceEvent` kinds
  (`fault_engine_command_transition`, `fault_engine_boundary_batch`,
  `fault_engine_vmstate_event`).
-/

open Lean
open Crucible.Crypto.Blake3 (byteAt bytesToHex bytesOfHex?)
open Crucible.Protocol.FaultCommandAbi
  (HARD_FAULT_PAYLOAD_BYTES
   FaultAbiError FaultCapabilityScope FaultCommandKind
   FaultHardwareErrorClassV1 FaultHardwareErrorMechanismV1 FaultHardwareErrorRecordKindV1
   FaultInterruptDeliveryDropV1 FaultInterruptFamilyV1 FaultInterruptPolarityV1
   FaultInterruptTriggerV1 FaultRegisterGroupV1 FaultTargetManifestKind
   u16LE u32LE u64LE zeroBytes readU16LE readU32LE readU64LE readFixed allZeroRange)
open Crucible.Protocol.NodeFaultCodec

namespace Reference.FaultEngine

/-! ## Shared hex, bytes, and error-formatting helpers -/

private def katBytes (len : Nat) : ByteArray :=
  Id.run do
    let mut arr : Array UInt8 := Array.mkEmpty len
    for i in [:len] do
      arr := arr.push (UInt8.ofNat (i % 251))
    return ByteArray.mk arr

private def parseBytesField (j : Json) (hexKey textKey : String) : Except String ByteArray := do
  if let some h := fieldOpt String j hexKey then
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{hexKey}'"
  else if let some t := fieldOpt String j textKey then
    return t.toUTF8
  else if let some katLen := fieldOpt Nat j "kat_len" then
    return katBytes katLen
  else if let some zeroLen := fieldOpt Nat j "zero_len" then
    return ByteArray.mk (Array.replicate zeroLen (0 : UInt8))
  else
    return ByteArray.empty

private def parseReqHex (j : Json) (key : String) : Except String ByteArray := do
  let h ← field String j key
  match bytesOfHex? h with
  | some bs => return bs
  | none => throw s!"invalid hex in '{key}'"

private def parseOptHex (j : Json) (key : String) (default : ByteArray := ByteArray.empty) :
    Except String ByteArray := do
  match fieldOpt String j key with
  | none => return default
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{key}'"

private def parseHash32 (j : Json) (key : String)
    (default : ByteArray := zeroBytes 32) : Except String ByteArray := do
  let bs ← parseOptHex j key default
  if bs.size == 32 then return bs
  else throw s!"'{key}' must be 32 bytes, got {bs.size}"

private def validateIdentityComponent (s : String) : Except String ByteArray := do
  let bs := s.toUTF8
  if bs.size == 0 || bs.size >= 2 ^ 32 then
    throw "empty or oversized identity component"
  for i in [:bs.size] do
    if byteAt bs i == 0 then
      throw "identity component contains NUL byte"
  return bs

private def nodePayloadErrorName : NodeFaultPayloadError → String
  | .length => "length"
  | .versionOrReserved => "version_or_reserved"
  | .commandKind _ => "command_kind"
  | .operation _ => "operation"
  | .targetKind _ => "target_kind"
  | .fieldType _ => "field_type"
  | .fieldCount => "field_count"
  | .fieldTag => "field_tag"
  | .fieldOrder => "field_order"
  | .fieldValue _ => "field_value"
  | .headerValue => "header_value"
  | .targetSchema _ _ => "target_schema"
  | .removeFields => "remove_fields"
  | .policyJson _ => "policy_json"
  | .schema _ => "schema"

private def memErrorName : MemoryMutationError → String
  | .framing => "framing"
  | .version => "version"
  | .addressSpace _ => "address_space"
  | .transform _ => "transform"
  | .atomicity _ => "atomicity"
  | .length => "length"
  | .addressOverflow => "address_overflow"
  | .addressContext => "address_context"
  | .transformBody => "transform_body"
  | .reserved => "reserved"
  | .count => "count"
  | .actionIdentity => "action_identity"
  | .precondition => "precondition"
  | .translation => "translation"
  | .fragment => "fragment"
  | .mapping => "mapping"
  | .dirtyRange => "dirty_range"
  | .digest => "digest"
  | .invalidation => "invalidation"

private def eventErrorName : FaultEventError → String
  | .headerLength => "header_length"
  | .version => "version"
  | .commandKind => "command_kind"
  | .outcome _ => "outcome"
  | .reserved => "reserved"
  | .bounds => "bounds"
  | .payloadDigest => "payload_digest"
  | .evidenceDigest => "evidence_digest"
  | .invariant => "invariant"

/-! ## Section 1: `crypto-sha256` vector command -/

private def MEMORY_REGION_IDENTITY_DOMAIN : ByteArray :=
  "crucible.memory-region-identity.v1".toUTF8.push 0

private def MEMORY_RAM_BLOCK_IDENTITY_DOMAIN : ByteArray :=
  "crucible.ram-block-identity.v1".toUTF8.push 0

/-- Evaluates one `"crypto-sha256"` vector input. -/
def runCryptoSha256 (input : Json) : Except String Json := do
  let op := fieldOr String input "op" "sha256_hash"
  match op with
  | "sha256" | "sha256_hash" =>
    let data ← parseBytesField input "input_hex" "input_text"
    let d := Crucible.Crypto.Sha256.hash data
    return Json.mkObj
      [("len", Json.num data.size),
       ("digest_hex", Json.str d.toHex)]
  | "memory_region_identity" =>
    let owner ← field String input "owner_path"
    let region ← field String input "region_name"
    let ownerBytes ← validateIdentityComponent owner
    let regionBytes ← validateIdentityComponent region
    let payload :=
      u32LE (UInt32.ofNat ownerBytes.size) ++ ownerBytes ++
      u32LE (UInt32.ofNat regionBytes.size) ++ regionBytes
    let d := Crucible.Crypto.Sha256.hashDomain MEMORY_REGION_IDENTITY_DOMAIN payload
    return Json.mkObj [("digest_hex", Json.str d.toHex)]
  | "memory_ram_block_identity" =>
    let identity ← field String input "identity"
    let idBytes ← validateIdentityComponent identity
    let payload := u32LE (UInt32.ofNat idBytes.size) ++ idBytes
    let d := Crucible.Crypto.Sha256.hashDomain MEMORY_RAM_BLOCK_IDENTITY_DOMAIN payload
    return Json.mkObj [("digest_hex", Json.str d.toHex)]
  | "memory_mutation_precondition" =>
    let before ← parseHash32 input "before_sha256_hex"
    let after ← parseHash32 input "after_sha256_hex"
    let translation ← parseHash32 input "translation_sha256_hex"
    let mapping ← parseHash32 input "mapping_generation_sha256_hex"
    let d := memoryMutationPreconditionSha256 before after translation mapping
    return Json.mkObj [("digest_hex", Json.str d.toHex)]
  | other => .error s!"unknown crypto-sha256 op '{other}'"

/-- Vector command `"crypto-sha256"`. -/
def cryptoSha256Command : Reference.Command :=
  ("crypto-sha256", runCryptoSha256)

/-! ## Section 2: `node-fault-codec` vector command -/

private def takeUtf8 (bs : ByteArray) (offset len : Nat) : Except FaultAbiError String := do
  if offset + len > bs.size then
    throw .headerLength
  let slice := readFixed bs offset len
  match String.fromUTF8? slice with
  | some s => return s
  | none => throw .capabilityInvariant

private def decodeBoolByte (bs : ByteArray) (offset : Nat) : Except FaultAbiError Bool :=
  match byteAt bs offset with
  | 0 => .ok false
  | 1 => .ok true
  | _ => .error .capabilityInvariant

private def stringBytesLt (a b : String) : Bool :=
  byteArrayLt a.toUTF8 b.toUTF8

/-! ### Target-manifest query (`CRUCFTQ1`) and 5 variable-length manifest decoders -/

private def FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1 : ByteArray := magicBytes "CRUCFTQ1"
private def FAULT_TARGET_MANIFEST_QUERY_V1_BYTES : Nat := 16

private def encodeTargetManifestQuery (kind : FaultTargetManifestKind) : ByteArray :=
  concatBytes [FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1, u16LE 1, u16LE kind.toU16, zeroBytes 4]

private def decodeTargetManifestQuery (bytes : ByteArray) :
    Except FaultAbiError FaultTargetManifestKind := do
  if bytes.size != FAULT_TARGET_MANIFEST_QUERY_V1_BYTES ||
      readFixed bytes 0 8 != FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != 1 then
    throw .version
  if !allZeroRange bytes 12 4 then
    throw .reservedNonzero
  FaultTargetManifestKind.fromU16 (readU16LE bytes 10)

private def decodeRegisterManifest (bytes : ByteArray) :
    Except FaultAbiError FaultRegisterCapabilityManifestV1 := do
  if bytes.size < FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_REGISTER_MANIFEST_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_REGISTER_MANIFEST_VERSION_V1 || readU16LE bytes 14 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let modelLen := (readU16LE bytes 12).toNat
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS then
    throw .capabilityInvariant
  if bytes.size != FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES + bodyLen ||
      modelLen > bodyLen || modelLen > HARD_FAULT_TARGET_NAME_BYTES then
    throw .headerLength
  let body := readFixed bytes FAULT_REGISTER_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let cpuModel ← takeUtf8 body 0 modelLen
  let mut offset := modelLen
  let mut rowsRev : List FaultRegisterCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_REGISTER_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_REGISTER_ROW_HEADER_V1_BYTES
    let numericId := readU32LE hdr 0
    let group ← FaultRegisterGroupV1.fromU16 (readU16LE hdr 4)
    if readU16LE hdr 6 != 0 then
      throw .reservedNonzero
    let widthBits := readU32LE hdr 8
    let modelPhaseMask := readU64LE hdr 12
    let sideEffects := readU32LE hdr 20
    let capabilities := readU32LE hdr 24
    let nameLen := (readU16LE hdr 28).toNat
    let wLen := (readU16LE hdr 30).toNat
    let rLen := (readU16LE hdr 32).toNat
    let iLen := (readU16LE hdr 34).toNat
    let roLen := (readU16LE hdr 36).toNat
    let rowLen := (readU32LE hdr 38).toNat
    let calcLen := FAULT_REGISTER_ROW_HEADER_V1_BYTES + nameLen + wLen + rLen + iLen + roLen
    if rowLen != calcLen || body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_REGISTER_ROW_HEADER_V1_BYTES
    let name ← takeUtf8 body c0 nameLen
    let c1 := c0 + nameLen
    let writableMask := readFixed body c1 wLen
    let c2 := c1 + wLen
    let reservedMask := readFixed body c2 rLen
    let c3 := c2 + rLen
    let ignoredMask := readFixed body c3 iLen
    let c4 := c3 + iLen
    let readOnlyMask := readFixed body c4 roLen
    let row : FaultRegisterCapabilityRowV1 :=
      { numericId, name, widthBits, group, modelPhaseMask, sideEffects, capabilities,
        writableMask, reservedMask, ignoredMask, readOnlyMask }
    row.validate
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultRegisterCapabilityManifestV1 :=
    { architecture, cpuModel, rows := rowsRev.reverse }
  let reencoded ← manifest.encode
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

private def encodeInterruptRow (arch : FaultCapabilityScope)
    (r : FaultInterruptCapabilityRowV1) : Except FaultAbiError ByteArray := do
  r.validate arch
  let targets := r.targetVcpus.foldl (fun acc v => acc ++ u32LE v) ByteArray.empty
  return r.encodeHeader ++ r.id.toUTF8 ++ r.controller.toUTF8 ++
    r.source.toUTF8 ++ r.controllerVersion.toUTF8 ++ targets

private def encodeInterruptManifest (m : FaultInterruptCapabilityManifestV1) :
    Except FaultAbiError ByteArray := do
  if (m.architecture != .x86_64 && m.architecture != .aarch64) ||
      m.rows.isEmpty || m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  let mut body := ByteArray.empty
  for row in m.rows do
    let enc ← encodeInterruptRow m.architecture row
    body := body ++ enc
  if FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

private def decodeInterruptManifest (bytes : ByteArray) :
    Except FaultAbiError FaultInterruptCapabilityManifestV1 := do
  if bytes.size < FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_INTERRUPT_MANIFEST_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_INTERRUPT_MANIFEST_VERSION_V1 || readU32LE bytes 12 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS then
    throw .capabilityInvariant
  if bytes.size != FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_INTERRUPT_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultInterruptCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_INTERRUPT_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_INTERRUPT_ROW_HEADER_V1_BYTES
    let family ← FaultInterruptFamilyV1.fromU16 (readU16LE hdr 0)
    let trigger ← FaultInterruptTriggerV1.fromU16 (readU16LE hdr 2)
    let polarity ← FaultInterruptPolarityV1.fromU16 (readU16LE hdr 4)
    let deliveryDrop ← FaultInterruptDeliveryDropV1.fromU16 (readU16LE hdr 6)
    let vectorStart := readU32LE hdr 8
    let vectorEnd := readU32LE hdr 12
    let replacementVectorStart := readU32LE hdr 16
    let replacementVectorEnd := readU32LE hdr 20
    let priority := readU16LE hdr 24
    let vmstate ← decodeBoolByte hdr 26
    if byteAt hdr 27 != 0 || readU16LE hdr 46 != 0 then
      throw .reservedNonzero
    let modelPhaseMask := readU64LE hdr 28
    let targetCount := (readU16LE hdr 36).toNat
    let idLen := (readU16LE hdr 38).toNat
    let ctrlLen := (readU16LE hdr 40).toNat
    let srcLen := (readU16LE hdr 42).toNat
    let verLen := (readU16LE hdr 44).toNat
    let rowLen := (readU32LE hdr 48).toNat
    let calcLen :=
      FAULT_INTERRUPT_ROW_HEADER_V1_BYTES + idLen + ctrlLen + srcLen + verLen + targetCount * 4
    if rowLen != calcLen || body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_INTERRUPT_ROW_HEADER_V1_BYTES
    let id ← takeUtf8 body c0 idLen
    let c1 := c0 + idLen
    let controller ← takeUtf8 body c1 ctrlLen
    let c2 := c1 + ctrlLen
    let source ← takeUtf8 body c2 srcLen
    let c3 := c2 + srcLen
    let controllerVersion ← takeUtf8 body c3 verLen
    let c4 := c3 + verLen
    let mut targetsRev : List UInt32 := []
    for t in [:targetCount] do
      targetsRev := readU32LE body (c4 + t * 4) :: targetsRev
    let row : FaultInterruptCapabilityRowV1 :=
      { id, controller, source, controllerVersion, family, vectorStart, vectorEnd,
        replacementVectorStart, replacementVectorEnd, trigger, polarity,
        targetVcpus := targetsRev.reverse, modelPhaseMask, priority, deliveryDrop, vmstate }
    row.validate architecture
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultInterruptCapabilityManifestV1 := { architecture, rows := rowsRev.reverse }
  let reencoded ← encodeInterruptManifest manifest
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

private def encodeHardwareRow (arch : FaultCapabilityScope)
    (r : FaultHardwareErrorCapabilityRowV1) : Except FaultAbiError ByteArray := do
  r.validate arch
  return r.encodeHeader ++ r.id.toUTF8 ++ r.bank.toUTF8 ++ r.channel.toUTF8 ++
    r.rank.toUTF8 ++ r.firmware.toUTF8 ++ r.state.toUTF8

private def encodeHardwareManifest (m : FaultHardwareErrorCapabilityManifestV1) :
    Except FaultAbiError ByteArray := do
  if (m.architecture != .x86_64 && m.architecture != .aarch64) ||
      m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  m.validateCompleteness
  let mut body := ByteArray.empty
  for row in m.rows do
    let enc ← encodeHardwareRow m.architecture row
    body := body ++ enc
  if FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

private def decodeHardwareManifest (bytes : ByteArray) :
    Except FaultAbiError FaultHardwareErrorCapabilityManifestV1 := do
  if bytes.size < FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_HARDWARE_ERROR_MANIFEST_VERSION_V1 || readU32LE bytes 12 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS then
    throw .capabilityInvariant
  if bytes.size != FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_HARDWARE_ERROR_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultHardwareErrorCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES
    let recordKind ← FaultHardwareErrorRecordKindV1.fromU16 (readU16LE hdr 0)
    let errorClass ← FaultHardwareErrorClassV1.fromU16 (readU16LE hdr 2)
    let mechanism ← FaultHardwareErrorMechanismV1.fromU16 (readU16LE hdr 4)
    let visibilityMask := readU16LE hdr 6
    let bankNumber := readU32LE hdr 8
    let bankCount := readU32LE hdr 12
    let vector := readU32LE hdr 16
    if readU32LE hdr 20 != 0 || byteAt hdr 69 != 0 || readU16LE hdr 82 != 0 then
      throw .reservedNonzero
    let statusRequired := readU64LE hdr 24
    let statusAllowed := readU64LE hdr 32
    let syndromeRequired := readU64LE hdr 40
    let syndromeAllowed := readU64LE hdr 48
    let modelPhaseMask := readU64LE hdr 56
    let privilegeMask := readU16LE hdr 64
    let corrected ← decodeBoolByte hdr 66
    let maskable ← decodeBoolByte hdr 67
    let vmstate ← decodeBoolByte hdr 68
    let l0 := (readU16LE hdr 70).toNat
    let l1 := (readU16LE hdr 72).toNat
    let l2 := (readU16LE hdr 74).toNat
    let l3 := (readU16LE hdr 76).toNat
    let l4 := (readU16LE hdr 78).toNat
    let l5 := (readU16LE hdr 80).toNat
    let rowLen := (readU32LE hdr 84).toNat
    let calcLen := FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES + l0 + l1 + l2 + l3 + l4 + l5
    if rowLen != calcLen || body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_HARDWARE_ERROR_ROW_HEADER_V1_BYTES
    let id ← takeUtf8 body c0 l0
    let c1 := c0 + l0
    let bank ← takeUtf8 body c1 l1
    let c2 := c1 + l1
    let channel ← takeUtf8 body c2 l2
    let c3 := c2 + l2
    let rank ← takeUtf8 body c3 l3
    let c4 := c3 + l3
    let firmware ← takeUtf8 body c4 l4
    let c5 := c4 + l4
    let state ← takeUtf8 body c5 l5
    let row : FaultHardwareErrorCapabilityRowV1 :=
      { id, bank, channel, rank, firmware, state, recordKind, errorClass, mechanism,
        visibilityMask, bankNumber, bankCount, vector, statusRequired, statusAllowed,
        syndromeRequired, syndromeAllowed, modelPhaseMask, privilegeMask,
        corrected, maskable, vmstate }
    row.validate architecture
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultHardwareErrorCapabilityManifestV1 := { architecture, rows := rowsRev.reverse }
  let reencoded ← encodeHardwareManifest manifest
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

private def clockArchMatches (arch : FaultCapabilityScope) (sourceKind : UInt16) : Bool :=
  match arch with
  | .x86_64 => (1 <= sourceKind && sourceKind <= 6) || sourceKind == 9
  | .aarch64 => 7 <= sourceKind && sourceKind <= 9
  | _ => false

private def encodeClockManifest (m : FaultClockCapabilityManifestV2) :
    Except FaultAbiError ByteArray := do
  if (m.architecture != .x86_64 && m.architecture != .aarch64) ||
      m.rows.isEmpty || m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  let mut body := ByteArray.empty
  for row in m.rows do
    if !clockArchMatches m.architecture row.sourceKind then
      throw .capabilityInvariant
    row.validate
    body := body ++ row.encodeHeader ++ row.id.toUTF8 ++ row.implementation.toUTF8
  if FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

private def decodeClockManifest (bytes : ByteArray) :
    Except FaultAbiError FaultClockCapabilityManifestV2 := do
  if bytes.size < FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_CLOCK_MANIFEST_MAGIC_V2 then
    throw .headerLength
  if readU16LE bytes 8 != FAULT_CLOCK_MANIFEST_VERSION_V2 || readU32LE bytes 12 != 0 then
    throw .version
  let architecture ← FaultCapabilityScope.fromU16 (readU16LE bytes 10)
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      bytes.size != FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_CLOCK_MANIFEST_HEADER_V2_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultClockCapabilityRowV2 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_CLOCK_ROW_HEADER_V2_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_CLOCK_ROW_HEADER_V2_BYTES
    if readU16LE hdr 6 != 0 || !allZeroRange hdr 42 6 then
      throw .reservedNonzero
    let idLen := (readU16LE hdr 48).toNat
    let implLen := (readU16LE hdr 50).toNat
    let rowLen := (readU32LE hdr 52).toNat
    if rowLen != FAULT_CLOCK_ROW_HEADER_V2_BYTES + idLen + implLen ||
        body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_CLOCK_ROW_HEADER_V2_BYTES
    let id ← takeUtf8 body c0 idLen
    let implementation ← takeUtf8 body (c0 + idLen) implLen
    let vmstate ← decodeBoolByte hdr 40
    let row : FaultClockCapabilityRowV2 :=
      { id, implementation,
        sourceKind := readU16LE hdr 0,
        baseDomain := readU16LE hdr 2,
        timerRelationship := readU16LE hdr 4,
        widthBits := readU32LE hdr 8,
        flags := readU32LE hdr 12,
        frequencyNumerator := readU64LE hdr 16,
        frequencyDenominator := readU64LE hdr 24,
        modelPhaseMask := readU64LE hdr 32,
        vmstate,
        monotonicity := byteAt hdr 41,
        epochNs := readU64LE hdr 56 }
    row.validate
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultClockCapabilityManifestV2 := { architecture, rows := rowsRev.reverse }
  let reencoded ← encodeClockManifest manifest
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

private def encodeAcceleratorManifest (m : FaultAcceleratorCapabilityManifestV1) :
    Except FaultAbiError ByteArray := do
  if m.rows.isEmpty || m.rows.length > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      !isStrictlyIncreasing (fun a b => stringBytesLt a.id b.id) m.rows then
    throw .capabilityInvariant
  let mut body := ByteArray.empty
  for row in m.rows do
    row.validate
    body := body ++ row.encodeHeader ++ row.id.toUTF8 ++ row.implementation.toUTF8
  if FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES + body.size > HARD_FAULT_PAYLOAD_BYTES.toNat then
    throw .payloadLimit
  return m.encodeHeader body ++ body

private def decodeAcceleratorManifest (bytes : ByteArray) :
    Except FaultAbiError FaultAcceleratorCapabilityManifestV1 := do
  if bytes.size < FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES ||
      bytes.size > HARD_FAULT_PAYLOAD_BYTES.toNat ||
      readFixed bytes 0 8 != FAULT_ACCELERATOR_MANIFEST_MAGIC_V1 ||
      readU16LE bytes 8 != FAULT_ACCELERATOR_MANIFEST_VERSION_V1 ||
      readU16LE bytes 10 != 0 || readU32LE bytes 12 != 0 then
    throw .headerLength
  let rowCount := (readU32LE bytes 16).toNat
  let bodyLen := (readU32LE bytes 20).toNat
  if rowCount == 0 || rowCount > HARD_FAULT_TARGET_MANIFEST_ROWS ||
      bytes.size != FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES + bodyLen then
    throw .headerLength
  let body := readFixed bytes FAULT_ACCELERATOR_MANIFEST_HEADER_V1_BYTES bodyLen
  if readFixed bytes 24 32 != (Crucible.Crypto.Blake3.hash body).bytes then
    throw .payloadDigest
  let mut offset := 0
  let mut rowsRev : List FaultAcceleratorCapabilityRowV1 := []
  for _ in [:rowCount] do
    if body.size < offset + FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES then
      throw .headerLength
    let hdr := readFixed body offset FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES
    if readU32LE hdr 20 != 0 || !allZeroRange hdr 41 7 || !allZeroRange hdr 56 8 then
      throw .reservedNonzero
    let idLen := (readU16LE hdr 48).toNat
    let implLen := (readU16LE hdr 50).toNat
    let rowLen := (readU32LE hdr 52).toNat
    if rowLen != FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES + idLen + implLen ||
        body.size < offset + rowLen then
      throw .headerLength
    let c0 := offset + FAULT_ACCELERATOR_ROW_HEADER_V1_BYTES
    let id ← takeUtf8 body c0 idLen
    let implementation ← takeUtf8 body (c0 + idLen) implLen
    let vmstate ← decodeBoolByte hdr 40
    let row : FaultAcceleratorCapabilityRowV1 :=
      { id, implementation,
        classMask := readU16LE hdr 0,
        faultFamilyMask := readU16LE hdr 2,
        queueStart := readU16LE hdr 4,
        queueEnd := readU16LE hdr 6,
        queueDepth := readU32LE hdr 8,
        maximumInputBytes := readU32LE hdr 12,
        maximumOutputBytes := readU32LE hdr 16,
        deviceMemoryBytes := readU64LE hdr 24,
        eccModeMask := readU32LE hdr 32,
        jobKindCount := readU32LE hdr 36,
        vmstate }
    row.validate
    rowsRev := row :: rowsRev
    offset := offset + rowLen
  if offset != body.size then
    throw .headerLength
  let manifest : FaultAcceleratorCapabilityManifestV1 := { rows := rowsRev.reverse }
  let reencoded ← encodeAcceleratorManifest manifest
  if reencoded != bytes then
    throw .capabilityInvariant
  return manifest

/-! ### JSON parsers for `node-fault-codec` inputs -/

private def parseCommandKind (j : Json) (key : String) : Except String FaultCommandKind := do
  let n ← field Nat j key
  match FaultCommandKind.fromU16 (UInt16.ofNat n) with
  | .ok k => return k
  | .error _ => throw s!"unknown FaultCommandKind tag {n}"

private def parseNodeOperation (j : Json) (key : String) : Except String NodeFaultOperationV1 := do
  let n ← field Nat j key
  match NodeFaultOperationV1.fromU16 (UInt16.ofNat n) with
  | .ok o => return o
  | .error _ => throw s!"unknown NodeFaultOperationV1 tag {n}"

private def parseNodeTargetKind (j : Json) (key : String) : Except String NodeFaultTargetKindV1 := do
  let n ← field Nat j key
  match NodeFaultTargetKindV1.fromU16 (UInt16.ofNat n) with
  | .ok t => return t
  | .error _ => throw s!"unknown NodeFaultTargetKindV1 tag {n}"

private def parseNodeField (j : Json) : Except String NodeFaultFieldV1 := do
  let tag := UInt16.ofNat (← field Nat j "tag")
  let ftTag := UInt16.ofNat (← field Nat j "field_type")
  let fieldType ← match NodeFaultFieldTypeV1.fromU16 ftTag with
    | .ok ft => pure ft
    | .error _ => throw s!"unknown NodeFaultFieldTypeV1 tag {ftTag.toNat}"
  let value ← parseReqHex j "value_hex"
  return { tag, fieldType, value }

private def parseMemoryPayloadJson (j : Json) : Except String MemoryMutationPayloadV1 := do
  let asTag := UInt16.ofNat (← field Nat j "address_space")
  let addressSpace ← match MemoryMutationAddressSpace.fromU16 asTag with
    | some v => pure v
    | none => throw s!"unknown MemoryMutationAddressSpace tag {asTag.toNat}"
  let trTag := UInt16.ofNat (← field Nat j "transform")
  let transform ← match MemoryMutationTransformKind.fromU16 trTag with
    | some v => pure v
    | none => throw s!"unknown MemoryMutationTransformKind tag {trTag.toNat}"
  let vcpuIndex := UInt32.ofNat (fieldOr Nat j "vcpu_index" MEMORY_MUTATION_NO_VCPU.toNat)
  let address := UInt64.ofNat (← field Nat j "address")
  let mask ← parseReqHex j "mask_hex"
  let values ← parseOptHex j "values_hex"
  let expectedTranslationSha256 ← parseHash32 j "expected_translation_sha256_hex"
  return { addressSpace, transform, atomicity := .allOrNothing, vcpuIndex, address,
           mask, values, expectedTranslationSha256 }

/-- Evaluates one `"node-fault-codec"` vector input. -/
def runNodeFaultCodec (input : Json) : Except String Json := do
  let op ← match fieldOpt String input "op" with
    | some o => pure o
    | none => field String input "codec"
  match op with
  | "encode_node_payload" | "crucnod1_encode" =>
    let commandKind ← parseCommandKind input "command_kind"
    let operation ← parseNodeOperation input "operation"
    let targetKind ← parseNodeTargetKind input "target_kind"
    let modelPhase := UInt16.ofNat (← field Nat input "model_phase")
    let generation := UInt64.ofNat (← field Nat input "generation")
    let actionHash ← parseHash32 input "action_hash_hex"
    let targetHash ← parseHash32 input "target_hash_hex"
    let schemaHash ← parseHash32 input "schema_hash_hex"
    let fields ← (items input "fields").mapM parseNodeField
    let payload : NodeFaultPayloadV1 :=
      { commandKind, operation, targetKind, modelPhase, generation,
        actionHash, targetHash, schemaHash, fields }
    match payload.encode with
    | .ok bytes =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("len", Json.num bytes.size),
         ("bytes_hex", Json.str (bytesToHex bytes))]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (nodePayloadErrorName err))]
  | "decode_node_payload" | "crucnod1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match NodeFaultPayloadV1.decode raw with
    | .ok p =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("command_kind", Json.num p.commandKind.toU16.toNat),
         ("operation", Json.num p.operation.toU16.toNat),
         ("target_kind", Json.num p.targetKind.toU16.toNat),
         ("field_count", Json.num p.fields.length)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (nodePayloadErrorName err))]
  | "encode_node_evidence" | "crucnev1_encode" =>
    let commandKind ← parseCommandKind input "command_kind"
    let operation ← parseNodeOperation input "operation"
    let targetKind ← parseNodeTargetKind input "target_kind"
    let modelPhase := UInt16.ofNat (← field Nat input "model_phase")
    let generation := UInt64.ofNat (← field Nat input "generation")
    let priorGeneration := UInt64.ofNat (fieldOr Nat input "prior_generation" 0)
    let actionHash ← parseHash32 input "action_hash_hex"
    let targetHash ← parseHash32 input "target_hash_hex"
    let schemaHash ← parseHash32 input "schema_hash_hex"
    let requestSha256 ← parseHash32 input "request_sha256_hex"
    let beforeSha256 ← parseHash32 input "before_sha256_hex"
    let afterSha256 ← parseHash32 input "after_sha256_hex"
    let ev : NodeFaultEvidenceV1 :=
      { commandKind, operation, targetKind, modelPhase, generation, priorGeneration,
        actionHash, targetHash, schemaHash, requestSha256, beforeSha256, afterSha256 }
    match ev.validate with
    | .ok () =>
      let bytes := ev.encode
      return Json.mkObj
        [("ok", Json.bool true),
         ("len", Json.num bytes.size),
         ("bytes_hex", Json.str (bytesToHex bytes))]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (nodePayloadErrorName err))]
  | "decode_node_evidence" | "crucnev1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match NodeFaultEvidenceV1.decode raw with
    | .ok ev =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("command_kind", Json.num ev.commandKind.toU16.toNat),
         ("generation", Json.num ev.generation.toNat),
         ("prior_generation", Json.num ev.priorGeneration.toNat)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (nodePayloadErrorName err))]
  | "encode_memory_payload" | "crucmem1_encode" =>
    let payload ← parseMemoryPayloadJson input
    let prep := fieldOr Bool input "preparation" false
    match payload.encode prep with
    | .ok bytes =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("len", Json.num bytes.size),
         ("bytes_hex", Json.str (bytesToHex bytes))]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (memErrorName err))]
  | "decode_memory_payload" | "crucmem1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    let prep := fieldOr Bool input "preparation" false
    match MemoryMutationPayloadV1.decode raw prep with
    | .ok p =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("address_space", Json.num p.addressSpace.toU16.toNat),
         ("transform", Json.num p.transform.toU16.toNat),
         ("address", Json.num p.address.toNat),
         ("mask_len", Json.num p.mask.size)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (memErrorName err))]
  | "encode_memory_batch" | "crumbat1_encode" =>
    let actions ← (items input "actions").mapM fun aj => do
      let actionHash ← parseHash32 aj "action_hash_hex"
      let mutJson ← aj.getObjVal? "mutation"
      let mutation ← parseMemoryPayloadJson mutJson
      return ({ actionHash, mutation } : MemoryMutationBatchActionV1)
    let expectedPreconditionSha256 ← parseHash32 input "expected_precondition_sha256_hex"
    let prep := fieldOr Bool input "preparation" false
    let batch : MemoryMutationBatchV1 := { actions, expectedPreconditionSha256 }
    match batch.encode prep with
    | .ok bytes =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("len", Json.num bytes.size),
         ("bytes_hex", Json.str (bytesToHex bytes))]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (memErrorName err))]
  | "decode_memory_batch" | "crumbat1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    let prep := fieldOr Bool input "preparation" false
    match MemoryMutationBatchV1.decode raw prep with
    | .ok b =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("action_count", Json.num b.actions.length)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (memErrorName err))]
  | "decode_memory_evidence" | "crucmer1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match MemoryMutationEvidenceV1.decode raw with
    | .ok ev =>
      match ev.encode with
      | .ok reenc =>
        if reenc != raw then
          return Json.mkObj [("ok", Json.bool false), ("error", Json.str "noncanonical")]
        return Json.mkObj
          [("ok", Json.bool true),
           ("address", Json.num ev.address.toNat),
           ("length", Json.num ev.length.toNat),
           ("fragment_count", Json.num ev.fragments.length),
           ("mapping_count", Json.num ev.mappings.length),
           ("dirty_range_count", Json.num ev.dirtyRanges.length)]
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (memErrorName err))]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (memErrorName err))]
  | "decode_memory_batch_evidence" | "crumbav1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match MemoryMutationBatchEvidenceV1.decode raw with
    | .ok ev =>
      match ev.encode with
      | .ok reenc =>
        if reenc != raw then
          return Json.mkObj [("ok", Json.bool false), ("error", Json.str "noncanonical")]
        return Json.mkObj
          [("ok", Json.bool true),
           ("action_count", Json.num ev.actions.length),
           ("precondition_sha256_hex", Json.str (bytesToHex ev.preconditionSha256))]
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str (memErrorName err))]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str (memErrorName err))]
  | "encode_fault_event" | "fault_event_encode" =>
    let payload ← parseOptHex input "payload_hex"
    let commandKind ← parseCommandKind input "command_kind"
    let outTag := UInt16.ofNat (← field Nat input "outcome")
    let outcome ← match FaultEventOutcomeV1.fromU16 outTag with
      | .ok o => pure o
      | .error _ => throw s!"unknown FaultEventOutcomeV1 tag {outTag.toNat}"
    let eventSequence := UInt64.ofNat (← field Nat input "event_sequence")
    let ruleCommandSequence := UInt64.ofNat (← field Nat input "rule_command_sequence")
    let observedIcount := UInt64.ofNat (fieldOr Nat input "observed_icount" 0)
    let modelPhase := UInt16.ofNat (← field Nat input "model_phase")
    let targetKind := UInt16.ofNat (← field Nat input "target_kind")
    let generation := UInt64.ofNat (← field Nat input "generation")
    let bindingHash ← parseHash32 input "binding_hash_hex"
    let opportunityHash ← parseHash32 input "opportunity_hash_hex"
    let actionHash ← parseHash32 input "action_hash_hex"
    let targetHash ← parseHash32 input "target_hash_hex"
    let beforeHash ← parseHash32 input "before_hash_hex"
    let afterHash ← parseHash32 input "after_hash_hex"
    let evidenceHash ← parseHash32 input "evidence_hash_hex" (Crucible.Crypto.Sha256.hash payload).bytes
    let payloadHash ← parseHash32 input "payload_hash_hex" (Crucible.Crypto.Blake3.hash payload).bytes
    let payloadOffset := UInt64.ofNat (fieldOr Nat input "payload_offset" 0)
    let payloadLength := UInt32.ofNat (fieldOr Nat input "payload_length" payload.size)
    let header : FaultEventHeaderV1 :=
      { commandKind, outcome, eventSequence, ruleCommandSequence, observedIcount,
        modelPhase, targetKind, generation, bindingHash, opportunityHash,
        actionHash, targetHash, beforeHash, afterHash, evidenceHash, payloadHash,
        payloadOffset, payloadLength }
    let encoded := header.encode
    match FaultEventHeaderV1.decode encoded payload with
    | .ok _ =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("len", Json.num encoded.size),
         ("header_hex", Json.str (bytesToHex encoded))]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("header_hex", Json.str (bytesToHex encoded)),
         ("error", Json.str (eventErrorName err))]
  | "decode_fault_event" | "fault_event_decode" =>
    let hdr ← parseReqHex input "header_hex"
    let payload ← parseOptHex input "payload_region_hex"
    match FaultEventHeaderV1.decode hdr payload with
    | .ok (h, p) =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("command_kind", Json.num h.commandKind.toU16.toNat),
         ("outcome", Json.num h.outcome.toU16.toNat),
         ("event_sequence", Json.num h.eventSequence.toNat),
         ("payload_len", Json.num p.size)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str (eventErrorName err))]
  | "decode_terminal_evidence" | "terminal_evidence_decode" | "crucqfl1_decode" | "cruclim1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match FaultTerminalEvidenceV1.decode raw with
    | .ok t =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("reason", Json.num t.reason.toU32.toNat),
         ("has_resource", Json.bool t.resource.isSome)]
    | .error err =>
      return Json.mkObj
        [("ok", Json.bool false),
         ("error", Json.str err.asStr)]
  | "target_manifest_query" | "crucftq1" =>
    if (fieldOpt String input "bytes_hex").isSome then
      let raw ← parseReqHex input "bytes_hex"
      match decodeTargetManifestQuery raw with
      | .ok k =>
        return Json.mkObj [("ok", Json.bool true), ("kind", Json.num k.toU16.toNat)]
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
    else
      let tag := UInt16.ofNat (← field Nat input "kind")
      match FaultTargetManifestKind.fromU16 tag with
      | .ok k =>
        let enc := encodeTargetManifestQuery k
        return Json.mkObj
          [("ok", Json.bool true),
           ("len", Json.num enc.size),
           ("bytes_hex", Json.str (bytesToHex enc))]
      | .error err =>
        return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_register_manifest" | "crucrgm1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match decodeRegisterManifest raw with
    | .ok m =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("architecture", Json.str m.architecture.asStr),
         ("cpu_model", Json.str m.cpuModel),
         ("row_count", Json.num m.rows.length)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_interrupt_manifest" | "crucirm1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match decodeInterruptManifest raw with
    | .ok m =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("architecture", Json.str m.architecture.asStr),
         ("row_count", Json.num m.rows.length)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_hardware_error_manifest" | "cruchwm1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match decodeHardwareManifest raw with
    | .ok m =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("architecture", Json.str m.architecture.asStr),
         ("row_count", Json.num m.rows.length)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_clock_manifest" | "crucclm2_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match decodeClockManifest raw with
    | .ok m =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("architecture", Json.str m.architecture.asStr),
         ("row_count", Json.num m.rows.length)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_accelerator_manifest" | "crucacm1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match decodeAcceleratorManifest raw with
    | .ok m =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("row_count", Json.num m.rows.length)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "encode_system_manifest" | "crucfsm1_encode" =>
    let manifest : FaultSystemCapabilityManifestV1 :=
      { semanticVersion := UInt32.ofNat (← field Nat input "semantic_version")
        vmstateFormatVersion := UInt32.ofNat (← field Nat input "vmstate_format_version")
        vmstateSectionCount := UInt32.ofNat (← field Nat input "vmstate_section_count")
        vmstateSectionsSha256 := ← parseHash32 input "vmstate_sections_sha256_hex"
        emulatorBuildId := ← parseHash32 input "emulator_build_id_hex"
        emulatorAtomicPatchHash := ← parseHash32 input "emulator_atomic_patch_hash_hex"
        shmemHeaderHash := ← parseHash32 input "shmem_header_hash_hex" }
    match manifest.validate with
    | .ok () =>
      let bytes := manifest.encode
      return Json.mkObj
        [("ok", Json.bool true),
         ("len", Json.num bytes.size),
         ("bytes_hex", Json.str (bytesToHex bytes))]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | "decode_system_manifest" | "crucfsm1_decode" =>
    let raw ← parseReqHex input "bytes_hex"
    match FaultSystemCapabilityManifestV1.decode raw with
    | .ok m =>
      return Json.mkObj
        [("ok", Json.bool true),
         ("semantic_version", Json.num m.semanticVersion.toNat),
         ("vmstate_format_version", Json.num m.vmstateFormatVersion.toNat),
         ("vmstate_section_count", Json.num m.vmstateSectionCount.toNat)]
    | .error err =>
      return Json.mkObj [("ok", Json.bool false), ("error", Json.str err.asStr)]
  | other => .error s!"unknown node-fault-codec op '{other}'"

/-- Vector command `"node-fault-codec"`. -/
def nodeFaultCodecCommand : Reference.Command :=
  ("node-fault-codec", runNodeFaultCodec)

/-! ## Section 3: `fault-engine` vector command (`Crucible.Vm.FaultEngine`) -/

private def feRefusalName : Crucible.Vm.FaultEngine.Refusal → String
  | .duplicateSequence => "duplicate_sequence"
  | .invalidBounds => "invalid_bounds"
  | .unknownCommand => "unknown_command"
  | .invalidState => "invalid_state"
  | .fatalEscalated => "fatal_escalated"
  | .invalidCoordinate => "invalid_coordinate"
  | .applyInProgress => "apply_in_progress"
  | .prepareOnlyMismatch => "prepare_only_mismatch"
  | .invalidRefusal => "invalid_refusal"
  | .cannotCancelWhileApplying => "cannot_cancel_while_applying"
  | .snapshotWhileApplying => "snapshot_while_applying"

private def feCommandStateName : Crucible.Vm.FaultEngine.CommandState → String
  | .received => "received"
  | .validated => "validated"
  | .armed => "armed"
  | .reached => "reached"
  | .applying => "applying"
  | .applied => "applied"
  | .acknowledged => "acknowledged"
  | .canceled => "canceled"
  | .notApplicable => "not_applicable"
  | .pastBoundary => "past_boundary"
  | .rejected => "rejected"

private def parseFeRules (j : Json) : Crucible.Vm.FaultEngine.Rules :=
  { allowCancelWhileApplying := fieldOr Bool j "allow_cancel_while_applying" false
    orderByArrivalNotCanonicalKey := fieldOr Bool j "order_by_arrival_not_canonical_key" false
    snapshotMidApply := fieldOr Bool j "snapshot_mid_apply" false }

private def feStepAttempt (s : Crucible.Vm.FaultEngine.State)
    (ev : Crucible.Vm.FaultEngine.Event) :
    Except String Crucible.Vm.FaultEngine.State :=
  match Crucible.Vm.FaultEngine.machine.attempt s ev with
  | (none, next) => .ok next
  | (some r, _) => .error (feRefusalName r)

/-- Advances a tracked command from its current pre-apply state through
`validate -> arm -> reach` via `Crucible.Vm.FaultEngine.machine`. -/
private def advanceToReached (s : Crucible.Vm.FaultEngine.State) (seq : Nat) :
    Except String Crucible.Vm.FaultEngine.State := do
  let some c := Crucible.Vm.FaultEngine.findCommand s.commands seq
    | throw "unknown_command"
  let mut cur := s
  if c.state == .received then
    cur ← feStepAttempt cur (.validate seq)
  let some c1 := Crucible.Vm.FaultEngine.findCommand cur.commands seq
    | throw "unknown_command"
  if c1.state == .validated then
    cur ← feStepAttempt cur (.arm seq)
  let some c2 := Crucible.Vm.FaultEngine.findCommand cur.commands seq
    | throw "unknown_command"
  if c2.state == .armed then
    cur ← feStepAttempt cur (.reach seq c2.targetIcount)
  return cur

/-- Advances a command all the way to `.acknowledged` after a boundary dispatch. -/
private def advanceToAcknowledged (s : Crucible.Vm.FaultEngine.State) (seq : Nat)
    (afterHash : String := "h1") (ruleKey ruleGen : Nat := 1) :
    Except String Crucible.Vm.FaultEngine.State := do
  let mut cur ← advanceToReached s seq
  let some c := Crucible.Vm.FaultEngine.findCommand cur.commands seq
    | throw "unknown_command"
  if c.state == .reached then
    cur ← feStepAttempt cur (.beginApply seq)
  let some c2 := Crucible.Vm.FaultEngine.findCommand cur.commands seq
    | throw "unknown_command"
  if c2.state == .applying then
    if c2.prepareOnly then
      cur ← feStepAttempt cur (.finishPrepare seq)
    else
      cur ← feStepAttempt cur (.finishApply seq c2.targetIcount afterHash ruleKey ruleGen)
      cur ← feStepAttempt cur (.acknowledge seq)
  else if c2.state == .applied then
    cur ← feStepAttempt cur (.acknowledge seq)
  return cur

private def isPendingLifecycle (st : Crucible.Vm.FaultEngine.CommandState) : Bool :=
  match st with
  | .received | .validated | .armed | .reached => true
  | _ => false

/-- Session wrapper for `fault-engine` vector replay and abstract oracle commands. -/
private structure EngineRunnerState where
  core : Crucible.Vm.FaultEngine.State
  installedRules : List Nat := []

private def EngineRunnerState.init (cfg : Json) : EngineRunnerState :=
  { core := Crucible.Vm.FaultEngine.State.initWith (parseFeRules cfg)
    installedRules := [] }

private def EngineRunnerState.toJson (r : EngineRunnerState) : Json :=
  Json.mkObj
    [("current_icount", Json.num r.core.currentIcount),
     ("published_ceiling", Json.num r.core.publishedCeiling),
     ("fatal", Json.bool r.core.fatal),
     ("has_applying", Json.bool (Crucible.Vm.FaultEngine.hasApplying r.core.commands)),
     ("command_count", Json.num r.core.commands.length),
     ("canonical_sequences", listJson (fun (n : Nat) => Json.num n) r.core.lastBoundaryOrder),
     ("snapshots_taken", Json.num r.core.snapshotsTaken),
     ("ledger_len", Json.num r.core.committedLedger.length),
     ("rule_index_len", Json.num r.core.ruleIndex.length),
     ("installed_rule_count", Json.num r.installedRules.length),
     ("commands", listJson (fun c => Json.mkObj
       [("sequence", Json.num c.sequence),
        ("state", Json.str (feCommandStateName c.state)),
        ("phase", Json.num c.phase),
        ("target_icount", Json.num c.targetIcount),
        ("ceiling_icount", Json.num c.ceilingIcount),
        ("applied_icount", Json.num c.appliedIcount)]) r.core.commands.reverse)]

/-- Executes one abstract `"op"` step against `Crucible.Vm.FaultEngine.machine`. -/
private def stepAbstractFaultEngine (r : EngineRunnerState) (step : Json) :
    Except String (Bool × Option String × EngineRunnerState) := do
  let op ← field String step "op"
  match op with
  | "enqueue" | "submit" | "receive" =>
    let seq ← field Nat step "sequence"
    let kind := fieldOr Nat step "command_kind" 20
    let phase := fieldOr Nat step "phase" 1
    let prepareOnly := fieldOr Bool step "prepare_only" false
    let target := fieldOr Nat step "target_icount" 0
    let ceiling := fieldOr Nat step "ceiling_icount" target
    let bindingHash := fieldOr String step "binding_hash" ""
    let oppHash := fieldOr String step "opportunity_hash" ""
    let beforeHash := fieldOr String step "before_hash" "h0"
    if seq == 0 then
      return (false, some "invalid_sequence", r)
    match feStepAttempt r.core
        (.receive seq kind phase prepareOnly target ceiling bindingHash oppHash beforeHash) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "validate" =>
    let seq ← field Nat step "sequence"
    match feStepAttempt r.core (.validate seq) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "arm" =>
    let seq ← field Nat step "sequence"
    match feStepAttempt r.core (.arm seq) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "reach" =>
    let seq ← field Nat step "sequence"
    let atIcount ← field Nat step "at_icount"
    match feStepAttempt r.core (.reach seq atIcount) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "begin_apply" | "apply" =>
    let seq ← field Nat step "sequence"
    match Crucible.Vm.FaultEngine.findCommand r.core.commands seq with
    | none => return (false, some "unknown_command", r)
    | some c =>
      if !isPendingLifecycle c.state then
        return (false, some "invalid_state", r)
      match advanceToReached r.core seq >>= fun s' => feStepAttempt s' (.beginApply seq) with
      | .ok next => return (true, none, { r with core := next })
      | .error reason => return (false, some reason, r)
  | "finish_apply" =>
    let seq ← field Nat step "sequence"
    let appliedIcount ← field Nat step "applied_icount"
    let afterHash := fieldOr String step "after_hash" "h1"
    let ruleKey := fieldOr Nat step "rule_key" seq
    let ruleGen := fieldOr Nat step "rule_gen" 1
    match feStepAttempt r.core (.finishApply seq appliedIcount afterHash ruleKey ruleGen) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "finish_prepare" =>
    let seq ← field Nat step "sequence"
    match feStepAttempt r.core (.finishPrepare seq) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "acknowledge" | "complete" =>
    let seq ← field Nat step "sequence"
    match Crucible.Vm.FaultEngine.findCommand r.core.commands seq with
    | none => return (false, some "unknown_command", r)
    | some c =>
      let res :=
        if c.state == .applying then
          if c.prepareOnly then
            feStepAttempt r.core (.finishPrepare seq)
          else
            let afterHash := fieldOr String step "after_hash" "h1"
            let ruleKey := fieldOr Nat step "rule_key" seq
            let ruleGen := fieldOr Nat step "rule_gen" 1
            feStepAttempt r.core (.finishApply seq c.targetIcount afterHash ruleKey ruleGen) >>=
              fun s' => feStepAttempt s' (.acknowledge seq)
        else
          feStepAttempt r.core (.acknowledge seq)
      match res with
      | .ok next => return (true, none, { r with core := next })
      | .error reason => return (false, some reason, r)
  | "cancel" =>
    let seq ← field Nat step "sequence"
    match feStepAttempt r.core (.cancel seq) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "refuse" =>
    let seq ← field Nat step "sequence"
    let termStr ← field String step "terminal"
    let terminal ← match termStr with
      | "not_applicable" => pure Crucible.Vm.FaultEngine.CommandState.notApplicable
      | "past_boundary" => pure Crucible.Vm.FaultEngine.CommandState.pastBoundary
      | "rejected" => pure Crucible.Vm.FaultEngine.CommandState.rejected
      | other => throw s!"unknown refusal terminal '{other}'"
    match feStepAttempt r.core (.refuse seq terminal) with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "dispatch_boundary" | "commit_batch" =>
    let explicitSeqs? := fieldOpt (List Nat) step "sequences"
    let seqs : List Nat :=
      match explicitSeqs? with
      | some xs => xs
      | none =>
        let boundaryOpt := fieldOpt Nat step "boundary_icount"
        let phaseOpt := fieldOpt Nat step "phase"
        -- Preserve arrival order (`commands.reverse`) so weakened arrival-order
        -- runs diverge visibly from `BoundaryOrderKey.canonicalSort`.
        let due := r.core.commands.reverse.filter fun c =>
          let inWindow := match boundaryOpt with
            | none => true
            | some b => c.targetIcount <= b && b <= c.ceilingIcount
          let phaseOk := match phaseOpt with
            | none => true
            | some p => c.phase == p
          isPendingLifecycle c.state && inWindow && phaseOk
        due.map (·.sequence)
    match feStepAttempt r.core (.commitBoundaryBatch seqs) with
    | .error reason => return (false, some reason, r)
    | .ok batched =>
      let mut cur := batched
      for seq in batched.lastBoundaryOrder do
        match Crucible.Vm.FaultEngine.findCommand cur.commands seq with
        | some c =>
          if isPendingLifecycle c.state then
            match advanceToAcknowledged cur seq "h1" seq 1 with
            | .ok next => cur := next
            | .error _ => pure ()
        | none => pure ()
      return (true, none, { r with core := cur })
  | "install_rule" =>
    let ruleId := fieldOr Nat step "rule_id" 1
    let nextRules :=
      if r.installedRules.contains ruleId then r.installedRules else r.installedRules ++ [ruleId]
    return (true, none, { r with installedRules := nextRules })
  | "remove_rule" =>
    let ruleId := fieldOr Nat step "rule_id" 1
    let nextRules := r.installedRules.filter (· != ruleId)
    return (true, none, { r with installedRules := nextRules })
  | "vmstate_save" | "vmstate_snapshot" | "capture_snapshot" =>
    match feStepAttempt r.core .captureSnapshot with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "vmstate_restore" | "restore_from_ledger" =>
    match feStepAttempt r.core .restoreFromLedger with
    | .ok next => return (true, none, { r with core := next })
    | .error reason => return (false, some reason, r)
  | "record_fatal" =>
    let reason := fieldOr String step "reason" "fatal"
    match feStepAttempt r.core (.recordFatal reason) with
    | .ok next => return (true, none, { r with core := next })
    | .error rsn => return (false, some rsn, r)
  | other => .error s!"unknown fault-engine op '{other}'"

private def verdictJson (accepted : Bool) (reason? : Option String) : Json :=
  match reason? with
  | none => Json.mkObj [("accepted", Json.bool accepted)]
  | some r => Json.mkObj [("accepted", Json.bool accepted), ("reason", Json.str r)]

/-- Vector command runner for `"fault-engine"`. -/
def runFaultEngine (input : Json) : Except String Json := do
  let mut st := EngineRunnerState.init input
  let mut verdicts : Array Json := #[]
  for step in items input "steps" do
    let (accepted, reason?, nextSt) ← stepAbstractFaultEngine st step
    st := nextSt
    verdicts := verdicts.push (verdictJson accepted reason?)
  return Json.mkObj
    [("steps", Json.arr verdicts),
     ("state", st.toJson)]

/-- Vector command `"fault-engine"`. -/
def faultEngineCommand : Reference.Command :=
  ("fault-engine", runFaultEngine)

/-- All Stage 2 vector commands exported by `Reference.FaultEngine`. -/
def commands : List Reference.Command :=
  [cryptoSha256Command, nodeFaultCodecCommand, faultEngineCommand]

/-! ## Section 4: Live stateful `"fault-engine"` `OracleModel` -/

private structure LiveFaultEngineState where
  rules : Crucible.Vm.FaultEngine.Rules
  nodes : List (String × EngineRunnerState)
  defaultNode : EngineRunnerState

private def LiveFaultEngineState.init (cfg : Json) : LiveFaultEngineState :=
  { rules := parseFeRules cfg
    nodes := []
    defaultNode := EngineRunnerState.init cfg }

private def setNodeState (node : String) (st : EngineRunnerState) :
    List (String × EngineRunnerState) → List (String × EngineRunnerState)
  | [] => [(node, st)]
  | (k, v) :: rest => if k == node then (node, st) :: rest else (k, v) :: setNodeState node st rest

private def getNodeState (s : LiveFaultEngineState) (node : String) : EngineRunnerState :=
  (s.nodes.lookup node).getD { core := Crucible.Vm.FaultEngine.State.initWith s.rules }

private def LiveFaultEngineState.toJson (s : LiveFaultEngineState) : Json :=
  Json.mkObj
    [("tracked_nodes", Json.num s.nodes.length),
     ("default_node", s.defaultNode.toJson)]

/-- Advances a newly observed live command to `from_state` so traces that begin
at `reached` (such as host-side `QemuFaultActionSink` boundary traces) enter
`Crucible.Vm.FaultEngine.machine` at the exact modeled lifecycle state. -/
private def bootstrapCommandToFromState (s : Crucible.Vm.FaultEngine.State)
    (seq kind phase : Nat) (prepareOnly : Bool) (target ceiling : Nat)
    (fromState : String) : Except String Crucible.Vm.FaultEngine.State := do
  let mut cur ← feStepAttempt s (.receive seq kind phase prepareOnly target ceiling "" "" "h0")
  match fromState with
  | "received" => return cur
  | "validated" => feStepAttempt cur (.validate seq)
  | "armed" =>
    cur ← feStepAttempt cur (.validate seq)
    feStepAttempt cur (.arm seq)
  | "reached" =>
    cur ← feStepAttempt cur (.validate seq)
    cur ← feStepAttempt cur (.arm seq)
    feStepAttempt cur (.reach seq target)
  | "applying" =>
    cur ← feStepAttempt cur (.validate seq)
    cur ← feStepAttempt cur (.arm seq)
    cur ← feStepAttempt cur (.reach seq target)
    feStepAttempt cur (.beginApply seq)
  | "applied" =>
    cur ← feStepAttempt cur (.validate seq)
    cur ← feStepAttempt cur (.arm seq)
    cur ← feStepAttempt cur (.reach seq target)
    cur ← feStepAttempt cur (.beginApply seq)
    feStepAttempt cur (.finishApply seq target "h1" seq 1)
  | other => throw s!"invalid_from_state:{other}"

private def stepLiveTraceEvent (s : LiveFaultEngineState) (ev : Json) :
    Except String (Bool × Option String × LiveFaultEngineState) := do
  let kind ← field String ev "kind"
  match kind with
  | "fault_engine_command_transition" =>
    let node ← field String ev "node"
    let seq ← field Nat ev "sequence"
    let cmdKind ← field Nat ev "command_kind"
    let phase ← field Nat ev "phase"
    let prepareOnly ← field Bool ev "prepare_only"
    let fromState ← field String ev "from_state"
    let toState ← field String ev "to_state"
    let targetIcount ← field Nat ev "target_icount"
    let ceilingIcount ← field Nat ev "ceiling_icount"
    let curRunner := getNodeState s node
    let mut cur := curRunner.core
    if (Crucible.Vm.FaultEngine.findCommand cur.commands seq).isNone then
      match bootstrapCommandToFromState cur seq cmdKind phase prepareOnly
          targetIcount ceilingIcount fromState with
      | .ok next => cur := next
      | .error reason => return (false, some reason, s)
    let transitionRes : Except String Crucible.Vm.FaultEngine.State :=
      match toState with
      | "received" =>
        match Crucible.Vm.FaultEngine.findCommand cur.commands seq with
        | some c => if c.state == .received then .ok cur else .error "invalid_state"
        | none => .error "unknown_command"
      | "validated" => feStepAttempt cur (.validate seq)
      | "armed" => feStepAttempt cur (.arm seq)
      | "reached" => feStepAttempt cur (.reach seq targetIcount)
      | "applying" => feStepAttempt cur (.beginApply seq)
      | "applied" => feStepAttempt cur (.finishApply seq targetIcount "h1" seq 1)
      | "acknowledged" =>
        match Crucible.Vm.FaultEngine.findCommand cur.commands seq with
        | some c =>
          if c.prepareOnly && (c.state == .reached || c.state == .applying) then
            feStepAttempt cur (.finishPrepare seq)
          else
            feStepAttempt cur (.acknowledge seq)
        | none => .error "unknown_command"
      | "canceled" | "cancelled" => feStepAttempt cur (.cancel seq)
      | "not_applicable" => feStepAttempt cur (.refuse seq .notApplicable)
      | "past_boundary" => feStepAttempt cur (.refuse seq .pastBoundary)
      | "rejected" => feStepAttempt cur (.refuse seq .rejected)
      | other => .error s!"unknown_command_state:{other}"
    match transitionRes with
    | .error reason => return (false, some reason, s)
    | .ok nextCore =>
      let nextRunner := { curRunner with core := nextCore }
      return (true, none,
        { s with
          nodes := setNodeState node nextRunner s.nodes
          defaultNode := nextRunner })
  | "fault_engine_boundary_batch" =>
    let node ← field String ev "node"
    let _boundaryIcount ← field Nat ev "boundary_icount"
    let commandCount ← field Nat ev "command_count"
    let seqs ← field (List Nat) ev "canonical_sequences"
    let committed ← field Bool ev "committed"
    let curRunner := getNodeState s node
    let cur := curRunner.core
    if commandCount != seqs.length then
      return (false, some "batch_count_mismatch", s)
    if committed && Crucible.Vm.FaultEngine.hasApplying cur.commands then
      return (false, some "apply_in_progress", s)
    let allTracked := seqs.all fun seq =>
      (Crucible.Vm.FaultEngine.findCommand cur.commands seq).isSome
    if !cur.rules.orderByArrivalNotCanonicalKey then
      if allTracked then
        let keys := Crucible.Vm.FaultEngine.batchKeys cur.commands seqs
        let expected :=
          (Crucible.Vm.FaultEngine.BoundaryOrderKey.canonicalSort keys).map
            Crucible.Vm.FaultEngine.BoundaryOrderKey.sequence
        if seqs != expected then
          return (false, some "non_canonical_batch_order", s)
      else
        if !isStrictlyIncreasing (· < ·) seqs then
          return (false, some "non_canonical_batch_order", s)
    let nextCore :=
      if committed && allTracked then
        match feStepAttempt cur (.commitBoundaryBatch seqs) with
        | .ok c => c
        | .error _ => cur
      else
        { cur with lastBoundaryOrder := seqs }
    let nextRunner := { curRunner with core := nextCore }
    return (true, none,
      { s with
        nodes := setNodeState node nextRunner s.nodes
        defaultNode := nextRunner })
  | "fault_engine_vmstate_event" =>
    let node ← field String ev "node"
    let vmOp ← field String ev "op"
    let activeApplying ← field Nat ev "active_applying_count"
    let _ruleCount ← field Nat ev "rule_count"
    let curRunner := getNodeState s node
    let cur := curRunner.core
    match vmOp with
    | "save" | "snapshot" =>
      if activeApplying > 0 && !cur.rules.snapshotMidApply then
        return (false, some "snapshot_while_applying", s)
      match feStepAttempt cur .captureSnapshot with
      | .error reason => return (false, some reason, s)
      | .ok nextCore =>
        let nextRunner := { curRunner with core := nextCore }
        return (true, none,
          { s with
            nodes := setNodeState node nextRunner s.nodes
            defaultNode := nextRunner })
    | "restore" =>
      if activeApplying > 0 then
        return (false, some "apply_in_progress", s)
      match feStepAttempt cur .restoreFromLedger with
      | .error reason => return (false, some reason, s)
      | .ok nextCore =>
        let nextRunner := { curRunner with core := nextCore }
        return (true, none,
          { s with
            nodes := setNodeState node nextRunner s.nodes
            defaultNode := nextRunner })
    | other => .error s!"unknown fault_engine_vmstate_event op '{other}'"
  | other => .error s!"unknown live fault-engine event kind '{other}'"

/-- Stateful oracle backend for `"fault-engine"` (`required_channels: [fault_signal]`). -/
def faultEngineOracle : Reference.Protocol.OracleModel where
  name := "fault-engine"
  oracleId := "crucible-model/fault-engine"
  oracleDigest := "crucible-model:v1:fault-engine"
  requiredChannels := [{ channel := .faultSignal, minPayloadCapBytes := 0 }]
  optionalChannels := []
  supportsGuidance := false
  create := fun cfg => do
    let ref ← IO.mkRef (LiveFaultEngineState.init cfg, (0 : Nat))
    return .ok
      { stepCount := do
          let (_, c) ← ref.get
          return c
        reset := fun rcfg => do
          ref.set (LiveFaultEngineState.init rcfg, 0)
          return .ok ()
        step := fun evJson => do
          let (st, count) ← ref.get
          let res :=
            if (fieldOpt String evJson "kind").isSome then
              stepLiveTraceEvent st evJson
            else
              match stepAbstractFaultEngine st.defaultNode evJson with
              | .error msg => .error msg
              | .ok (accepted, refusal?, nextDefault) =>
                .ok (accepted, refusal?, { st with defaultNode := nextDefault })
          match res with
          | .error msg => return .error msg
          | .ok (accepted, refusal?, nextSt) =>
            ref.set (nextSt, if accepted then count + 1 else count)
            return .ok (accepted, refusal?)
        stateJson := do
          let (st, _) ← ref.get
          return st.toJson }

end Reference.FaultEngine
