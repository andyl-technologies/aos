//! Safe descriptor-relative directory checkout and `lstat` tree ingestion
//! for Terrane (`Terrane.Checkout`).
//!
//! # Module map
//!
//! - [`model`]: pure checkout planning (`Target`, `CheckoutOp`, `plan`,
//!   `materialize`, `Found`, `ingest`, `ingest_root`, `parents_first`).
//! - [`fs`]: safe Linux filesystem executor (`probe_target`, `execute_checkout`,
//!   `scan_directory`) using `rustix::fs` (`openat(O_CREAT | O_EXCL | O_NOFOLLOW)`,
//!   `mkdirat`, `symlinkat`, `fchmod`, `statat`, `readlinkat`) with zero
//!   `unsafe` code.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod fs;
pub mod model;

pub use fs::{
    CheckoutError, execute_checkout, execute_checkout_streaming, probe_target, scan_directory,
    scan_directory_streaming,
};
pub use model::{
    CheckoutOp, DIR_MODE, EXEC_MODE, FILE_MODE, Found, Refusal, Target, executable_bit, file_mode,
    ingest, ingest_root, materialize, parents_first, plan,
};
