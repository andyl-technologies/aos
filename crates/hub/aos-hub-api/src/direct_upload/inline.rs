//! Inline Visibility pointer batches whose small bodies travel in the control.
//!
//! A staged object needs a private multipart session, queued verification and
//! a guarded copy. A Visibility pointer of at most
//! [`MAX_DIRECT_INLINE_OBJECT_BYTES`] instead travels inside one bounded
//! `PublishInlineBatch` control. The storage executor hashes the exact bytes it
//! writes, so the declared digest and length are checked before any effect.
//!
//! ```json
//! {"operationId":"<64 lowercase hex>","items":[{"intent":{"version":1,"...":"..."},"body":"cmVmOiByZWZzL2hlYWRzL21haW4K"}]}
//! ```
//!
//! Bodies use canonical padded standard base64. A refused item never changes
//! its neighbors; `staged_required` asks the caller to publish that item
//! through the staged lifecycle instead.

use std::collections::BTreeSet;
use std::io;

use base64::Engine as _;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::validation::require;
use super::*;

/// Capability advertised by executors that accept inline pointer batches.
pub const DIRECT_INLINE_CAPABILITY: &str = "aos.direct.inline.v1";
/// Public RPC method name of an inline pointer batch.
pub const DIRECT_INLINE_METHOD: &str = "PublishInlineBatch";
/// Maximum decoded bytes of one inline pointer body.
pub const MAX_DIRECT_INLINE_OBJECT_BYTES: u64 = 64 * 1024;
/// Maximum pointers carried by one inline batch.
pub const MAX_DIRECT_INLINE_ITEMS: usize = 256;
/// Maximum encoded bytes of one inline request, reply or private inline control.
pub const MAX_DIRECT_INLINE_CONTROL_BYTES: usize = 4 * 1024 * 1024;

/// One Visibility pointer and its exact bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlineObject {
    /// Immutable declaration, including the expected digest and length.
    pub intent: DirectUploadIntent,
    /// Canonical padded standard base64 of the exact object bytes.
    pub body: String,
}

/// One bounded batch of independently admitted inline pointers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlineBatch {
    /// Stable public batch identity, independent of retry nonce and timestamps.
    pub operation_id: String,
    /// Pointers with distinct client operations, in caller order.
    #[serde(default)]
    pub items: Vec<DirectInlineObject>,
}

impl std::fmt::Debug for DirectInlineObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectInlineObject")
            .field("intent", &self.intent)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl DirectInlineObject {
    /// Builds a pointer from its declaration and exact bytes.
    ///
    /// # Errors
    /// Returns an error when the bytes differ from the declared digest or length,
    /// or the declaration is not an inline Visibility pointer.
    pub fn new(intent: DirectUploadIntent, bytes: &[u8]) -> DirectUploadResult<Self> {
        let object = Self {
            intent,
            body: base64::engine::general_purpose::STANDARD.encode(bytes),
        };
        object.decoded()?;
        Ok(object)
    }

    /// Validates the declaration and returns the exact bytes it commits to.
    ///
    /// The caller still owns authorization; this proves only that the body is
    /// canonical and matches the declared SHA-256 and length.
    ///
    /// # Errors
    /// Returns a value-free error for a non-Visibility or oversized declaration,
    /// noncanonical base64, or bytes whose digest or length differ.
    pub fn decoded(&self) -> DirectUploadResult<Vec<u8>> {
        self.intent.validate()?;
        require(
            self.intent.dependency_phase == DirectDependencyPhase::Visibility,
            "inline objects must be visibility pointers",
        )?;
        require(
            self.intent.byte_size.get() <= MAX_DIRECT_INLINE_OBJECT_BYTES,
            "inline object exceeds limit",
        )?;

        // Base64 expands by four thirds; refuse before decoding a larger body.
        let maximum_encoded = (MAX_DIRECT_INLINE_OBJECT_BYTES as usize).div_ceil(3) * 4;
        require(
            self.body.len() <= maximum_encoded,
            "inline object exceeds limit",
        )?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.body)
            .map_err(|_| DirectUploadError("invalid inline object encoding"))?;
        require(
            base64::engine::general_purpose::STANDARD.encode(&bytes) == self.body,
            "invalid inline object encoding",
        )?;

        require(
            bytes.len() as u64 == self.intent.byte_size.get()
                && hex::encode(Sha256::digest(&bytes)) == self.intent.expected_sha256,
            "inline object differs from its declaration",
        )?;
        Ok(bytes)
    }
}

impl DirectInlineBatch {
    /// Checks batch shape and every pointer's bytes against its declaration.
    ///
    /// # Errors
    /// Returns a value-free error for an invalid identity, an empty or oversized
    /// batch, a duplicate client operation or any invalid pointer.
    pub fn validate(&self) -> DirectUploadResult<()> {
        self.decoded().map(|_| ())
    }

    /// Validates the batch and returns each pointer's exact bytes in order.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::validate`].
    pub fn decoded(&self) -> DirectUploadResult<Vec<Vec<u8>>> {
        require(
            valid_direct_digest(&self.operation_id),
            "invalid inline batch identity",
        )?;
        require(
            !self.items.is_empty() && self.items.len() <= MAX_DIRECT_INLINE_ITEMS,
            "inline batch item count invalid",
        )?;

        let mut operations = BTreeSet::new();
        let mut bodies = Vec::with_capacity(self.items.len());
        for item in &self.items {
            require(
                operations.insert(&item.intent.client_operation_id),
                "duplicate inline client operation",
            )?;
            bodies.push(item.decoded()?);
        }
        Ok(bodies)
    }
}

/// Encodes an inline control without exceeding [`MAX_DIRECT_INLINE_CONTROL_BYTES`].
///
/// # Errors
/// Returns a value-free error for serialization failure or an oversized body.
pub fn encode_direct_inline_control<T: Serialize>(value: &T) -> DirectUploadResult<Vec<u8>> {
    let mut output = InlineWriter(Vec::new());
    serde_json::to_writer(&mut output, value)
        .map_err(|_| DirectUploadError("inline control encoding exceeds limit or is invalid"))?;
    Ok(output.0)
}

/// Decodes a closed inline control after checking its raw size.
///
/// # Errors
/// Returns a value-free error for an oversized, malformed or nonclosed body.
/// Semantic validation remains the caller's responsibility.
pub fn decode_direct_inline_control<T: DeserializeOwned>(bytes: &[u8]) -> DirectUploadResult<T> {
    require(
        bytes.len() <= MAX_DIRECT_INLINE_CONTROL_BYTES,
        "inline control exceeds limit",
    )?;
    serde_json::from_slice(bytes).map_err(|_| DirectUploadError("invalid inline control"))
}

struct InlineWriter(Vec<u8>);

impl io::Write for InlineWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .is_none_or(|length| length > MAX_DIRECT_INLINE_CONTROL_BYTES)
        {
            return Err(io::Error::other("inline control exceeds limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(bytes: &[u8], operation: char) -> DirectUploadIntent {
        DirectUploadIntent {
            version: 1,
            client_operation_id: operation.to_string().repeat(64),
            target: DirectUploadTarget::PublicationObject {
                publication_id: "publication-1".into(),
                surface_object_id: WireInteger::new(7),
                path: "HEAD".into(),
            },
            expected_sha256: hex::encode(Sha256::digest(bytes)),
            byte_size: WireInteger::new(bytes.len() as u64),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Visibility,
            transfer_mode: DirectTransferMode::DirectRequired,
        }
    }

    #[test]
    fn decodes_exact_pointer_bytes() {
        let bytes = b"ref: refs/heads/main\n";
        let object = DirectInlineObject::new(intent(bytes, 'a'), bytes).unwrap();
        let batch = DirectInlineBatch {
            operation_id: "b".repeat(64),
            items: vec![object],
        };

        assert_eq!(batch.decoded().unwrap(), vec![bytes.to_vec()]);
    }

    #[test]
    fn refuses_changed_bytes_and_noncanonical_encoding() {
        let bytes = b"ref: refs/heads/main\n";
        let mut object = DirectInlineObject::new(intent(bytes, 'a'), bytes).unwrap();
        object.body = base64::engine::general_purpose::STANDARD.encode(b"ref: refs/heads/next\n");
        assert!(object.decoded().is_err());

        // Twenty-two bytes need padding, so trimming it is noncanonical.
        let padded = b"ref: refs/heads/main2\n";
        let mut unpadded = DirectInlineObject::new(intent(padded, 'a'), padded).unwrap();
        unpadded.body = unpadded.body.trim_end_matches('=').to_owned();
        assert!(unpadded.decoded().is_err());
    }

    #[test]
    fn refuses_content_oversized_and_duplicate_items() {
        let bytes = b"pointer";
        let mut content = intent(bytes, 'a');
        content.dependency_phase = DirectDependencyPhase::Content;
        assert!(DirectInlineObject::new(content, bytes).is_err());

        let large = vec![0u8; MAX_DIRECT_INLINE_OBJECT_BYTES as usize + 1];
        assert!(DirectInlineObject::new(intent(&large, 'a'), &large).is_err());

        let object = DirectInlineObject::new(intent(bytes, 'a'), bytes).unwrap();
        let batch = DirectInlineBatch {
            operation_id: "b".repeat(64),
            items: vec![object.clone(), object],
        };
        assert!(batch.validate().is_err());
    }

    #[test]
    fn bounds_batches_and_controls() {
        let empty = DirectInlineBatch {
            operation_id: "b".repeat(64),
            items: Vec::new(),
        };
        assert!(empty.validate().is_err());

        let oversized = "x".repeat(MAX_DIRECT_INLINE_CONTROL_BYTES);
        assert!(encode_direct_inline_control(&oversized).is_err());
        assert!(decode_direct_inline_control::<String>(oversized.as_bytes()).is_err());
    }
}
