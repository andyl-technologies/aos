//! CLI argument parsing and canonical JSON configuration for the Crucible adapter.
//!
//! Configuration files follow the `aos.ability-crucible-adapter/v1` schema:
//!
//! ```json
//! {
//!   "required_instruction_abi": 1,
//!   "required_marker_kinds": ["assertion", "coverage", "event", "lifecycle"],
//!   "schema": "aos.ability-crucible-adapter/v1",
//!   "socket": "/run/aos-instrumentation/controller.sock"
//! }
//! ```

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use aos_fs::{RegularReadOptions, read_regular};
use crucible_guest::WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION;
use serde::{Deserialize, Serialize};

pub(crate) const CONFIG_SCHEMA: &str = "aos.ability-crucible-adapter/v1";
pub(crate) const CONFIG_MAX_BYTES: usize = 4 * 1024;
pub(crate) const REQUIRED_MARKER_KINDS: [&str; 4] = ["assertion", "coverage", "event", "lifecycle"];

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CommandMode {
    Serve(PathBuf),
    WaitReady(PathBuf),
}

pub(crate) fn parse_args<I>(args: I) -> Result<CommandMode>
where
    I: IntoIterator<Item = OsString>,
{
    let words = args.into_iter().collect::<Vec<_>>();
    match words.as_slice() {
        [flag, path] if flag == "--config" => Ok(CommandMode::Serve(PathBuf::from(path))),
        [flag, path] if flag == "--wait-ready" => Ok(CommandMode::WaitReady(PathBuf::from(path))),
        _ => bail!("usage: aos-ability-crucible (--config PATH | --wait-ready SOCKET)"),
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdapterConfig {
    pub(crate) schema: String,
    pub(crate) socket: PathBuf,
    pub(crate) required_instruction_abi: u16,
    pub(crate) required_marker_kinds: Vec<String>,
}

impl AdapterConfig {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let bytes = read_regular(path, RegularReadOptions::follow(CONFIG_MAX_BYTES))
            .with_context(|| format!("reading adapter configuration {}", path.display()))?;
        let config: Self =
            aos_core::json::from_slice(&bytes, "ability Crucible adapter configuration")
                .context("decoding adapter configuration")?;
        ensure!(
            aos_core::json::to_vec(&config)? == bytes,
            "adapter configuration is not canonical"
        );
        config.validate()?;

        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(self.schema == CONFIG_SCHEMA, "unsupported adapter schema");
        ensure!(
            self.required_instruction_abi == WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION,
            "required Crucible guest instruction ABI is unavailable"
        );
        ensure!(
            self.required_marker_kinds == REQUIRED_MARKER_KINDS.map(str::to_owned),
            "required Crucible baseline marker declarations are unavailable"
        );
        let socket_text = self
            .socket
            .to_str()
            .context("adapter socket path is not UTF-8")?;
        ensure!(
            is_canonical_absolute(socket_text),
            "adapter socket path is not canonical"
        );
        Ok(())
    }
}

fn is_canonical_absolute(path: &str) -> bool {
    path.starts_with('/')
        && path != "/"
        && !path.ends_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}
