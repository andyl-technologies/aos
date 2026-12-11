//! Canonical binary writer and checkpoint/materialized-state codec.

use super::*;
const MAX_SELECTION_DECISION_BYTES: usize = 4 * 1024;
pub(super) struct ScenarioBinaryWriter {
    pub(super) bytes: Vec<u8>,
}

impl ScenarioBinaryWriter {
    pub(super) fn new(magic: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(magic.len().saturating_add(256));
        bytes.extend_from_slice(magic);
        Self { bytes }
    }

    pub(super) fn write_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub(super) fn write_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub(super) fn write_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub(super) fn write_count(&mut self, count: usize) {
        self.write_u64(count as u64);
    }

    pub(super) fn write_string(&mut self, value: &str) {
        self.write_count(value.len());
        self.bytes.extend_from_slice(value.as_bytes());
    }

    pub(super) fn write_binary_blob(&mut self, value: &[u8]) {
        self.write_count(value.len());
        self.bytes.extend_from_slice(value);
    }

    pub(super) fn write_hash(&mut self, hash: ContentHash) {
        self.bytes.extend_from_slice(&hash.bytes);
    }

    pub(super) fn write_optional_blob_ref(&mut self, reference: Option<ContentAddressedBlobRef>) {
        match reference {
            Some(reference) => {
                self.write_u8(1);
                self.write_hash(reference.hash());
            }
            None => self.write_u8(0),
        }
    }

    pub(super) fn write_seed(&mut self, seed: Seed) {
        self.bytes.extend_from_slice(&seed.bytes());
    }

    pub(super) fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

pub(super) struct ScenarioBinaryReader<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) offset: usize,
}

impl<'a> ScenarioBinaryReader<'a> {
    pub(super) fn new(bytes: &'a [u8], magic: &[u8]) -> Result<Self, EngineError> {
        if !bytes.starts_with(magic) {
            return Err(scenario_serialization_error("binary magic mismatch"));
        }
        Ok(Self {
            bytes,
            offset: magic.len(),
        })
    }

    pub(super) fn finish(&self) -> Result<(), EngineError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(scenario_serialization_error("trailing binary bytes"))
        }
    }

    pub(super) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], EngineError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| scenario_serialization_error("binary offset overflow"))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| scenario_serialization_error("truncated binary input"))?;
        self.offset = end;
        Ok(bytes)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, EngineError> {
        let bytes = self.read_exact(1)?;
        Ok(bytes[0])
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, EngineError> {
        let bytes = self.read_exact(4)?;
        let mut fixed = [0; 4];
        fixed.copy_from_slice(bytes);
        Ok(u32::from_le_bytes(fixed))
    }

    pub(super) fn read_u64(&mut self) -> Result<u64, EngineError> {
        let bytes = self.read_exact(8)?;
        let mut fixed = [0; 8];
        fixed.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(fixed))
    }

    pub(super) fn read_count(&mut self) -> Result<usize, EngineError> {
        usize::try_from(self.read_u64()?)
            .map_err(|_| scenario_serialization_error("binary count does not fit usize"))
    }

    pub(super) fn read_collection_count(
        &mut self,
        label: &'static str,
    ) -> Result<usize, EngineError> {
        let count = self.read_count()?;
        if count > MAX_SCENARIO_BINARY_COLLECTION_ITEMS {
            return Err(scenario_serialization_error(format!(
                "{label} count exceeds serialized collection limit"
            )));
        }

        // Every collection element has at least one encoded byte. Bound the
        // eager Vec reservation by the bytes that remain before allocating.
        let remaining_bytes = self.bytes.len().saturating_sub(self.offset);
        if count > remaining_bytes {
            return Err(scenario_serialization_error(format!(
                "{label} count exceeds remaining binary input"
            )));
        }

        Ok(count)
    }

    pub(super) fn read_string(&mut self) -> Result<String, EngineError> {
        let len = self.read_count()?;
        if len > MAX_SCENARIO_BINARY_STRING_BYTES {
            return Err(scenario_serialization_error(
                "binary string exceeds serialized string limit",
            ));
        }
        let bytes = self.read_exact(len)?.to_vec();
        String::from_utf8(bytes)
            .map_err(|source| scenario_serialization_error(format!("invalid UTF-8: {source}")))
    }

    pub(super) fn read_binary_blob(
        &mut self,
        label: &'static str,
    ) -> Result<&'a [u8], EngineError> {
        self.read_binary_blob_bounded(label, MAX_SCENARIO_BINARY_BLOB_BYTES)
    }

    pub(super) fn read_binary_blob_bounded(
        &mut self,
        label: &'static str,
        maximum_bytes: usize,
    ) -> Result<&'a [u8], EngineError> {
        let len = self.read_count()?;
        if len > maximum_bytes {
            return Err(scenario_serialization_error(format!(
                "{label} exceeds serialized blob limit"
            )));
        }
        self.read_exact(len)
    }

    pub(super) fn read_hash(&mut self) -> Result<ContentHash, EngineError> {
        let bytes = self.read_exact(32)?;
        let mut fixed = [0; 32];
        fixed.copy_from_slice(bytes);
        Ok(ContentHash { bytes: fixed })
    }

    pub(super) fn read_optional_blob_ref(
        &mut self,
    ) -> Result<Option<ContentAddressedBlobRef>, EngineError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(ContentAddressedBlobRef::from_hash(self.read_hash()?))),
            _ => Err(scenario_serialization_error(
                "invalid optional blob-ref tag",
            )),
        }
    }

    pub(super) fn read_seed(&mut self) -> Result<Seed, EngineError> {
        let bytes = self.read_exact(32)?;
        let mut fixed = [0; 32];
        fixed.copy_from_slice(bytes);
        Ok(Seed::from_bytes(fixed))
    }
}

mod checkpoint;
mod decisions;
mod scheduler;
mod world;

pub(super) use checkpoint::*;
pub(super) use decisions::*;
pub(super) use scheduler::*;
pub(super) use world::*;
