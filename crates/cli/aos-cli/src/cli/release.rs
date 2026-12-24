//! Command-line contract for canonical AOS release operations.
//!
//! The workflow commands operate one release from the maintainer configuration
//! and a work directory:
//!
//! ```text
//! aos maintain release run [--to <destination>] [--version V] [--ring N] [--override DIR] [--accept-transaction] [--no-delta-reuse] [--emergency-override --emergency-reason TEXT --emergency-justification TEXT] [--work DIR] [--config PATH]
//! aos maintain release new --registry R --version V [--images PATH] [--release-id ID] [--branch-prefix PREFIX] [--override DIR] [--work DIR] [--config PATH]
//! aos maintain release advance --to <destination> [--stop-after-upload] [--stage-revision N] [--ring N] [--override DIR] [--accept-transaction] [--no-delta-reuse] [--work DIR] [--config PATH]
//! aos maintain release publish --to <destination> [--stage-revision N] [--work DIR] [--config PATH]
//! aos maintain release halt --to <destination> --reason TEXT [--yes] [--work DIR] [--config PATH]
//! aos maintain release revert --bad <release-id> --to-commit <sha> [--version V] [--prepare-only] [--work DIR] [--config PATH]
//! aos maintain release override-emergency --to <destination> --reason TEXT --justification TEXT [--yes] [--work DIR] [--config PATH]
//! aos maintain release status [--work DIR] [--config PATH]
//! aos maintain release list [--config PATH]
//! aos maintain release explain --to <destination> [--work DIR] [--config PATH]
//! aos maintain release review [--to <destination>] [--phase <phase>] [--dry-run] [--yes] [--reject --reason TEXT] [--work DIR] [--config PATH]
//! aos maintain release sign status [--work DIR] [--config PATH]
//! aos maintain release sign prepare [--to <destination>] [--work DIR] [--config PATH]
//! aos maintain release sign contribute --request PATH [--key-id ID] [--output PATH] [--dry-run] [--yes] [--config PATH]
//! aos maintain release sign collect --share PATH... [--work DIR] [--config PATH]
//! aos maintain release abort --reason TEXT [--yes] [--work DIR] [--config PATH]
//! aos maintain release discard --to <destination> [--stage-revision N] [--yes] [--work DIR] [--config PATH]
//! aos maintain release retire --target <image|registry|qualification|timestamp> [--to <destination>] [--phase <phase>] [--yes] [--work DIR] [--config PATH]
//! aos maintain release template images [--registry R]
//! aos maintain release template override --kind <soak|rings|soak-and-rings> --reason TEXT --release-id ID --authority-id KEY [...]
//! aos maintain release fitness run <kind> [--report PATH] [--config PATH]
//! aos maintain release fitness status [--config PATH]
//! ```
//!
//! `aos maintain release step <command>` exposes each leaf operation with explicit
//! inputs: planning, build and signing, publication to one destination
//! (`<surface>/<channel>`, such as `production/stable`), per-destination
//! qualification, ring-by-ring channel rollout, and inspection. Every
//! effectful step verifies what it consumes and writes new outputs without
//! replacing existing paths.
//!
//! Option definitions live once in [`aos_release_engine::options`] behind its
//! optional `clap` feature and are re-exported here.

pub use aos_release_engine::options::*;

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
