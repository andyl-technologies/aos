//! End-to-end tests for Git-native registry sync, release orchestration, channels, and packs.

#[path = "../common/mod.rs"]
mod common;

mod channels;
mod helpers;
mod packs;
mod stock_git;
mod sync_and_release;
