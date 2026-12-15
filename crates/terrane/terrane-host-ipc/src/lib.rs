//! Unix-domain-socket CBOR IPC protocol between `terrane-seal`,
//! `terrane-cached`, and local readers.
//!
//! # Wire format
//!
//! Every IPC message is transmitted over an `AF_UNIX` `SOCK_STREAM` socket as a
//! big-endian 32-bit length prefix followed by one canonical `terrane-cbor`
//! payload bounded by [`MAX_IPC_FRAME`] (1 MiB):
//!
//! ```text
//! frame = u32_be(len) || canonical_cbor_bytes[len]
//!         (1 <= len <= 1_048_576)
//! ```
//!
//! When a verb transfers a file descriptor (`SealerRequest::Seal` or
//! `CacheResponse::SealedOpened`), exactly one `SCM_RIGHTS` descriptor is
//! attached to the first byte of the frame and received with `MSG_CMSG_CLOEXEC`.
//!
//! # Module map
//!
//! - [`error`]: [`IpcError`] and wire [`IpcErrorCode`].
//! - [`codec`]: operational [`SealerRequest`], [`SealerResponse`], [`RecoveredEntry`],
//!   [`CacheRequest`], [`CacheResponse`], and canonical CBOR codecs.
//! - [`spec_codec`]: specification 0-based [`SealerIpcRequest`], [`SealerIpcResponse`],
//!   [`CacheIpcRequest`], [`CacheIpcResponse`], socket paths, and on-disk recovery tables.
//! - [`transport`]: length-prefixed framing, `SCM_RIGHTS` descriptor handover,
//!   non-blocking single-step I/O hooks, and `SO_PEERCRED` peer UID verification.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod codec;
pub mod error;
pub mod spec_codec;
pub mod transport;

pub use codec::{
    CacheRequest, CacheResponse, RecoveredEntry, SealerRequest, SealerResponse,
    decode_cache_request, decode_cache_response, decode_sealer_request, decode_sealer_response,
    encode_cache_request, encode_cache_response, encode_sealer_request, encode_sealer_response,
};
pub use error::{IpcError, IpcErrorCode};
pub use spec_codec::{
    CacheIpcRequest, CacheIpcResponse, SealerIpcRequest, SealerIpcResponse, cache_socket_path,
    decode_lease_table, decode_verity_table, encode_lease_table, encode_verity_table,
    sealer_socket_path,
};
pub use transport::{
    LEASE_BATCH_KEYS, LeaseRenewal, MAX_IPC_FRAME, PeerCredentials, ReceivedFrame,
    peer_credentials, recv_cache_request, recv_cache_response, recv_frame, recv_frame_with_max_fds,
    recv_frame_with_max_fds_until, recv_sealer_request, recv_sealer_request_until,
    recv_sealer_response, renew_cache_lease, renew_cache_lease_at_socket, send_cache_request,
    send_cache_response, send_frame, send_sealer_request, send_sealer_response, try_recv_with_fds,
    try_send_with_fd, verify_peer_uid, verify_peer_uid_fd,
};
