//! Off-box unit tests for the `aos metadata` agent.
//!
//! Every test runs without root, network, `blkid`/`mount`, or a real `/sys`:
//! the DMI table is pure, fetchers read fixture directories, the config-drive
//! probe is faked, and the AWS IMDSv2 dance is replayed from
//! [`RecordedHttp`](super::http::RecordedHttp).

mod acquisition;
mod cloud;
mod detect;
mod facts;
mod http;
mod offline;

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};

    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}
