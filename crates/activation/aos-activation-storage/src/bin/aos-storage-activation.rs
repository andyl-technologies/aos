//! Consolidated multicall binary for all AOS storage activation commands.
//!
//! Dispatches by `argv[0]` basename (or explicit subcommand when invoked as
//! `aos-storage-activation`) to the nine storage, cryptsetup, provisioning,
//! and OpenZFS handlers in [`aos_activation_storage::multicall`].

#![forbid(unsafe_code)]

fn main() {
    let zfs_version = option_env!("AOS_ZFS_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    aos_activation_storage::multicall::main_with_zfs_version(zfs_version);
}
