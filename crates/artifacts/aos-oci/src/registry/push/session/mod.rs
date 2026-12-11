//! Blob mount/upload sessions, manifest publishing, cancellation, and checkpoint persistence.
//!
//! Splits registry session network RPCs ([`rpc`]) from private upload-state
//! directory locking and checkpoint validation ([`checkpoint`]).

mod checkpoint;
mod rpc;

#[cfg(test)]
mod tests;

pub(super) use checkpoint::{
    UploadCheckpoint, acknowledged_offset, checked_upload_url, checkpoint_name, load_checkpoint,
    open_private_state_directory, save_checkpoint, validate_checkpoint, validate_upload_location,
};
pub(in crate::registry) use rpc::{
    ManifestPutRequest, cancel_uploads, delete_manifest, put_manifest, validate_remote_blob_head,
};
pub(super) use rpc::{
    MountOutcome, StartOutcome, query_upload, selected_index_bytes, start_upload, try_mount,
};
