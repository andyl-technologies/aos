//! First-class guest boot asset overrides and deterministic 9p staging flags.
//!
//! [`GuestAssetArgs`] is flattened into every local-QEMU lifecycle subcommand
//! (`run`, `verify`, `save`, `resume`, `replay`, `search`, `fuzz`, `debug`,
//! and `serve`). Explicit CLI flags take precedence over `CRUCIBLE_*`
//! environment variables, which in turn override packaged `CRUCIBLE_AOS_*`
//! defaults.
//!
//! [`StageArgs`] is flattened into `run`, `verify`, and `search` to pack host
//! binaries or directories into canonical `FsTree` blobs in `--store`, attach
//! one deterministic `WorldIoNode::ninep` per targeted VM node, and append
//! `crucible.stage=9p` (plus optional `crucible.stage_exec=<CMD>`) to the
//! node's kernel command line before freezing `ScenarioDef`.

use super::*;

/// On-disk format selected for the immutable guest root image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum RootImageFormatArg {
    /// Raw filesystem or disk image.
    Raw,
    /// QCOW2 immutable backing image.
    Qcow2,
}

impl RootImageFormatArg {
    #[cfg(target_os = "linux")]
    pub(crate) const fn qemu_format(self) -> crucible_daemon::QemuRootImageFormat {
        match self {
            Self::Raw => crucible_daemon::QemuRootImageFormat::Raw,
            Self::Qcow2 => crucible_daemon::QemuRootImageFormat::Qcow2,
        }
    }
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GuestAssetArgs {
    /// Guest Linux kernel image path. Overrides CRUCIBLE_KERNEL.
    #[arg(long, value_name = "PATH")]
    pub(crate) kernel: Option<PathBuf>,
    /// Immutable guest root filesystem image path. Overrides CRUCIBLE_ROOT_IMAGE.
    #[arg(long, value_name = "PATH")]
    pub(crate) root_image: Option<PathBuf>,
    /// Guest initrd image path. Overrides CRUCIBLE_INITRD.
    #[arg(long, value_name = "PATH")]
    pub(crate) initrd: Option<PathBuf>,
    /// Kernel command-line prefix. Overrides CRUCIBLE_KERNEL_CMDLINE.
    #[arg(long, value_name = "STR")]
    pub(crate) kernel_cmdline: Option<String>,
    /// Immutable guest root image format.
    #[arg(long, value_enum, value_name = "raw|qcow2")]
    pub(crate) root_image_format: Option<RootImageFormatArg>,
    /// Override the immutable root image for one VM node (`NODE=PATH`, repeatable).
    #[arg(long, value_name = "NODE=PATH", action = ArgAction::Append)]
    pub(crate) node_root_image: Vec<String>,
    /// Override the guest kernel for one VM node (`NODE=PATH`, repeatable).
    #[arg(long, value_name = "NODE=PATH", action = ArgAction::Append)]
    pub(crate) node_kernel: Vec<String>,
    /// Override the initrd for one VM node (`NODE=PATH`, repeatable).
    #[arg(long, value_name = "NODE=PATH", action = ArgAction::Append)]
    pub(crate) node_initrd: Vec<String>,
    /// Durable run-state recovery directory. Overrides CRUCIBLE_RUN_STATE_ROOT.
    #[arg(long, value_name = "DIR")]
    pub(crate) run_state_root: Option<PathBuf>,
}

/// Validated guest boot asset overrides parsed from [`GuestAssetArgs`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GuestAssetOverrides {
    pub(crate) kernel: Option<PathBuf>,
    pub(crate) root_image: Option<PathBuf>,
    pub(crate) initrd: Option<PathBuf>,
    pub(crate) kernel_cmdline: Option<String>,
    pub(crate) root_image_format: Option<RootImageFormatArg>,
    pub(crate) node_root_images: BTreeMap<String, PathBuf>,
    pub(crate) node_kernels: BTreeMap<String, PathBuf>,
    pub(crate) node_initrds: BTreeMap<String, PathBuf>,
    pub(crate) run_state_root: Option<PathBuf>,
}

impl GuestAssetArgs {
    /// Returns `true` when any explicit guest asset CLI flag was supplied.
    #[must_use]
    pub(crate) fn has_any(&self) -> bool {
        self.kernel.is_some()
            || self.root_image.is_some()
            || self.initrd.is_some()
            || self.kernel_cmdline.is_some()
            || self.root_image_format.is_some()
            || !self.node_root_image.is_empty()
            || !self.node_kernel.is_empty()
            || !self.node_initrd.is_empty()
            || self.run_state_root.is_some()
    }

    /// Validates CLI flag syntax and returns typed [`GuestAssetOverrides`].
    ///
    /// # Errors
    ///
    /// Returns a usage [`CliError`] when any path is empty, `--kernel-cmdline`
    /// contains a NUL byte, or a `NODE=PATH` override is malformed or duplicated.
    pub(crate) fn to_overrides(&self) -> Result<GuestAssetOverrides, CliError> {
        validate_optional_nonempty_path("--kernel", self.kernel.as_deref())?;
        validate_optional_nonempty_path("--root-image", self.root_image.as_deref())?;
        validate_optional_nonempty_path("--initrd", self.initrd.as_deref())?;
        validate_optional_nonempty_path("--run-state-root", self.run_state_root.as_deref())?;
        if self
            .kernel_cmdline
            .as_deref()
            .is_some_and(|cmdline| cmdline.contains('\0'))
        {
            return Err(usage_error("--kernel-cmdline must not contain a NUL byte"));
        }

        let node_root_images =
            parse_node_path_overrides("--node-root-image", &self.node_root_image)?;
        let node_kernels = parse_node_path_overrides("--node-kernel", &self.node_kernel)?;
        let node_initrds = parse_node_path_overrides("--node-initrd", &self.node_initrd)?;

        Ok(GuestAssetOverrides {
            kernel: self.kernel.clone(),
            root_image: self.root_image.clone(),
            initrd: self.initrd.clone(),
            kernel_cmdline: self.kernel_cmdline.clone(),
            root_image_format: self.root_image_format,
            node_root_images,
            node_kernels,
            node_initrds,
            run_state_root: self.run_state_root.clone(),
        })
    }
}

pub(crate) fn validate_optional_nonempty_path(
    flag: &'static str,
    path: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(path) = path
        && path.as_os_str().is_empty()
    {
        return Err(usage_error(format!("{flag} must not be empty")));
    }
    Ok(())
}

pub(crate) fn parse_node_path_overrides(
    flag: &'static str,
    entries: &[String],
) -> Result<BTreeMap<String, PathBuf>, CliError> {
    let mut parsed = BTreeMap::new();
    for entry in entries {
        let Some((node, path)) = entry.split_once('=') else {
            return Err(usage_error(format!(
                "{flag} `{entry}` must have the form NODE=PATH"
            )));
        };
        if node.is_empty()
            || node
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(usage_error(format!(
                "{flag} `{entry}` has an invalid node name `{node}`"
            )));
        }
        if path.is_empty() {
            return Err(usage_error(format!(
                "{flag} `{entry}` must specify a non-empty path after `=`"
            )));
        }
        if parsed
            .insert(node.to_owned(), PathBuf::from(path))
            .is_some()
        {
            return Err(usage_error(format!(
                "{flag} specifies duplicate override for node `{node}`"
            )));
        }
    }
    Ok(parsed)
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StageArgs {
    /// Stage a host binary or directory over deterministic 9p (`[NODE=]PATH`, repeatable).
    #[arg(long, value_name = "[NODE=]PATH", action = ArgAction::Append)]
    pub(crate) stage: Vec<String>,
    /// Guest executable path invoked inside `/mnt/crucible` after setup-complete.
    #[arg(long, value_name = "CMD")]
    pub(crate) stage_cmd: Option<String>,
}

impl StageArgs {
    /// Returns `true` when any staging flag was supplied.
    #[must_use]
    pub(crate) fn is_active(&self) -> bool {
        !self.stage.is_empty() || self.stage_cmd.is_some()
    }
}

/// Maximum raw blob size admitted into [`crucible_engine::LocalDagStore`] by default (256 MiB).
pub(crate) const STORE_PUT_BLOB_MAX_BYTES: usize = 256 * 1024 * 1024;

struct CountingReader<R> {
    inner: R,
    bytes_read: u64,
}

impl<R: std::io::Read> std::io::Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        let delta = u64::try_from(count)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "read byte count overflow"))?;
        self.bytes_read = self.bytes_read.checked_add(delta).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "file byte count overflow")
        })?;
        Ok(count)
    }
}

/// Streams a regular host file at `path` through BLAKE3 and returns its
/// content hash and byte length without buffering the full file in memory.
///
/// # Errors
///
/// Returns [`CliError`] when `path` does not refer to a readable regular file
/// or cannot be read completely.
pub(crate) fn hash_regular_file(
    path: &Path,
) -> Result<(crucible_engine::ContentHash, u64), CliError> {
    let file =
        aos_fs::open_regular(path, aos_fs::OpenRegularOptions::follow()).map_err(|error| {
            backend_error(format!(
                "open asset `{}` for BLAKE3 hashing failed: {error}",
                path.display()
            ))
        })?;
    let mut reader = CountingReader {
        inner: file,
        bytes_read: 0,
    };
    let hash = crucible_engine::ContentHash::from_reader(&mut reader).map_err(|error| {
        backend_error(format!(
            "hash asset `{}` with BLAKE3 failed: {error}",
            path.display()
        ))
    })?;
    Ok((hash, reader.bytes_read))
}

/// Reads a regular host file at `path` and writes its raw bytes into the
/// content-addressed store at `store_root`, returning its BLAKE3 content hash
/// and byte length.
///
/// # Errors
///
/// Returns [`CliError`] when `path` does not refer to a readable regular file,
/// exceeds the local DAG store object limit, or cannot be written into
/// `store_root`.
pub(crate) fn put_blob_into_store(
    path: &Path,
    store_root: &Path,
) -> Result<(crucible_engine::ContentHash, u64), CliError> {
    put_blob_into_store_with_max_bytes(path, store_root, STORE_PUT_BLOB_MAX_BYTES)
}

/// Reads a regular host file at `path` up to `max_bytes` and writes its raw
/// bytes into the content-addressed store at `store_root`.
///
/// # Errors
///
/// Returns [`CliError`] when `max_bytes` is zero, `path` does not refer to a
/// readable regular file within `max_bytes`, or the blob cannot be persisted in
/// `store_root`.
pub(crate) fn put_blob_into_store_with_max_bytes(
    path: &Path,
    store_root: &Path,
    max_bytes: usize,
) -> Result<(crucible_engine::ContentHash, u64), CliError> {
    if max_bytes == 0 {
        return Err(usage_error("--max-blob-bytes must be greater than zero"));
    }
    let bytes = aos_fs::read_regular(path, aos_fs::RegularReadOptions::follow(max_bytes)).map_err(
        |error| {
            backend_error(format!(
                "read blob from `{}` failed: {error}",
                path.display()
            ))
        },
    )?;
    let byte_len = u64::try_from(bytes.len()).map_err(|_| {
        backend_error(format!(
            "blob `{}` length exceeds u64 range",
            path.display()
        ))
    })?;
    let store = crucible_engine::LocalDagStore::new(store_root.to_path_buf());
    let stored = store.put(&bytes).map_err(|error| {
        backend_error(format!(
            "store blob in `{}` failed: {error}",
            store.root().display()
        ))
    })?;
    Ok((stored, byte_len))
}

/// Packs `path` into a deterministic [`crucible_device::FsTree`] and writes
/// its canonical bytes into the content-addressed store at `store_root`.
///
/// # Errors
///
/// Returns [`CliError`] when packing fails or the DAG store cannot persist the
/// canonical tree bytes.
pub(crate) fn pack_9p_into_store(
    path: &Path,
    store_root: &Path,
) -> Result<crucible_engine::ContentHash, CliError> {
    let tree =
        crucible_device::FsTree::from_host_path(path, crucible_device::FsTreePackLimits::default())
            .map_err(|error| {
                backend_error(format!(
                    "pack 9p tree from `{}` failed: {error}",
                    path.display()
                ))
            })?;
    let canonical = tree.canonical_bytes();
    let expected = crucible_engine::ContentHash {
        bytes: tree.content_hash(),
    };
    let store = crucible_engine::LocalDagStore::new(store_root.to_path_buf());
    let stored = store.put(&canonical).map_err(|error| {
        backend_error(format!(
            "store packed 9p tree in `{}` failed: {error}",
            store.root().display()
        ))
    })?;
    if stored != expected {
        return Err(backend_error(format!(
            "packed 9p tree hash mismatch: expected blake3:{}, stored blake3:{}",
            expected.to_hex(),
            stored.to_hex()
        )));
    }
    Ok(stored)
}

/// Validates `--stage` and `--stage-cmd`, packs each host path into
/// `store_root`, attaches deterministic `WorldIoNode::ninep` devices, and
/// rebuilds `scenario` with its updated canonical scenario ID.
///
/// Returns `scenario` unchanged when `stage_args` has no `--stage` entries and
/// no `--stage-cmd`.
///
/// # Errors
///
/// Returns [`CliError`] when `--stage-cmd` is invalid or passed without
/// `--stage`, a target node does not exist, two `--stage` flags target the
/// same node, a targeted node already owns a 9p device, packing fails, or
/// scenario reconstruction fails.
pub(crate) fn apply_stage_to_scenario(
    scenario: &RunScenarioRef,
    stage_args: &StageArgs,
    store_root: &Path,
) -> Result<RunScenarioRef, CliError> {
    if stage_args.stage.is_empty() {
        if stage_args.stage_cmd.is_some() {
            return Err(usage_error(
                "--stage-cmd requires at least one --stage <[NODE=]PATH>",
            ));
        }
        return Ok(scenario.clone());
    }

    let stage_cmd = stage_args
        .stage_cmd
        .as_deref()
        .map(validate_stage_cmd)
        .transpose()?;

    let form = scenario.scenario_form();
    let world = form.world();
    let vm_ids: Vec<crucible_engine::NodeId> =
        world.vm_nodes().iter().map(|vm| vm.id.clone()).collect();
    let vm_id_set: BTreeSet<&str> = vm_ids.iter().map(|id| id.name.as_str()).collect();

    let mut targets_by_node: BTreeMap<String, PathBuf> = BTreeMap::new();
    for raw in &stage_args.stage {
        if let Some((node_name, path_str)) = raw.split_once('=') {
            if node_name.is_empty()
                || node_name
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
            {
                return Err(usage_error(format!(
                    "--stage `{raw}` has an invalid node name `{node_name}`"
                )));
            }
            if path_str.is_empty() {
                return Err(usage_error(format!(
                    "--stage `{raw}` must specify a non-empty path after `=`"
                )));
            }
            if !vm_id_set.contains(node_name) {
                return Err(usage_error(format!(
                    "--stage names unknown VM node `{node_name}`"
                )));
            }
            if targets_by_node
                .insert(node_name.to_owned(), PathBuf::from(path_str))
                .is_some()
            {
                return Err(usage_error(format!(
                    "--stage targets VM node `{node_name}` more than once (SLOT_9P_IO supports one 9p device per node)"
                )));
            }
        } else {
            if raw.is_empty() {
                return Err(usage_error("--stage path must not be empty"));
            }
            let path = PathBuf::from(raw);
            for vm_id in &vm_ids {
                if targets_by_node
                    .insert(vm_id.name.clone(), path.clone())
                    .is_some()
                {
                    return Err(usage_error(format!(
                        "--stage targets VM node `{}` more than once (SLOT_9P_IO supports one 9p device per node)",
                        vm_id.name
                    )));
                }
            }
        }
    }

    // Fail closed if any targeted node already declares a World 9p device.
    for io_node in world.io_nodes() {
        if matches!(io_node.kind, crucible_engine::WorldIoNodeKind::NineP { .. })
            && targets_by_node.contains_key(&io_node.owner.name)
        {
            return Err(usage_error(format!(
                "VM node `{}` already declares 9p device `{}` (SLOT_9P_IO supports one 9p device per node)",
                io_node.owner.name, io_node.id.name
            )));
        }
    }

    // Pack each distinct host path once and write its canonical FsTree into --store.
    let mut packed_hashes: BTreeMap<PathBuf, crucible_engine::ContentHash> = BTreeMap::new();
    for path in targets_by_node.values() {
        if !packed_hashes.contains_key(path) {
            let hash = pack_9p_into_store(path, store_root)?;
            packed_hashes.insert(path.clone(), hash);
        }
    }

    let mut existing_node_names: BTreeSet<String> = world
        .nodes()
        .iter()
        .map(|node| node.id().name.clone())
        .collect();
    let mut new_node_defs: Vec<crucible_engine::WorldNodeDef> =
        Vec::with_capacity(world.nodes().len() + targets_by_node.len());

    for def in world.nodes() {
        match def {
            crucible_engine::WorldNodeDef::Vm(vm) => {
                let mut updated = vm.clone();
                if targets_by_node.contains_key(&vm.id.name) {
                    append_stage_cmdline(&mut updated.cmdline, stage_cmd);
                }
                new_node_defs.push(crucible_engine::WorldNodeDef::Vm(updated));
            }
            crucible_engine::WorldNodeDef::Io(io) => {
                new_node_defs.push(crucible_engine::WorldNodeDef::Io(io.clone()));
            }
        }
    }

    for (node_name, path) in &targets_by_node {
        let Some(hash) = packed_hashes.get(path).copied() else {
            return Err(backend_error(format!(
                "missing packed 9p hash for `{}`",
                path.display()
            )));
        };
        let io_id = allocate_stage_io_node_id(node_name, &mut existing_node_names);
        let io_node = crucible_engine::WorldIoNode::ninep(
            crucible_engine::NodeId { name: io_id },
            crucible_engine::NodeId {
                name: node_name.clone(),
            },
            crucible_engine::WorldIoCoreConfig::new(),
            crucible_engine::ContentAddressedBlobRef::from_hash(hash),
            crucible_engine::WorldNinePLatency::new(0, 0, 0),
        );
        new_node_defs.push(crucible_engine::WorldNodeDef::Io(io_node));
    }

    let mut rebuilt_world =
        crucible_engine::World::from_node_defs_and_links(new_node_defs, world.links().to_vec())
            .map_err(|error| invalid_scenario(format!("stage 9p world rebuild failed: {error}")))?;
    if !world.fault_topology().is_empty() {
        rebuilt_world = rebuilt_world
            .with_fault_topology(world.fault_topology().clone())
            .map_err(|error| {
                invalid_scenario(format!(
                    "stage 9p world fault-topology rebuild failed: {error}"
                ))
            })?;
    }

    let mut rebuilt_form =
        crucible_engine::ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
            &rebuilt_world,
            form.plan(),
            form.properties(),
            form.measurements(),
            form.seed(),
            form.app_random_draw_cap(),
        )
        .map_err(|error| invalid_scenario(format!("stage 9p scenario rebuild failed: {error}")))?;
    if form.selectables() != &crucible_engine::ScenarioSelectables::empty() {
        rebuilt_form = rebuilt_form
            .with_selectables(form.selectables().clone())
            .map_err(|error| {
                invalid_scenario(format!(
                    "stage 9p scenario selectables rebuild failed: {error}"
                ))
            })?;
    }

    Ok(scenario.with_form(rebuilt_form))
}

fn validate_stage_cmd(raw: &str) -> Result<&str, CliError> {
    if raw.is_empty() {
        return Err(usage_error("--stage-cmd must not be empty"));
    }
    if raw.bytes().any(|byte| {
        !byte.is_ascii_graphic()
            || matches!(
                byte,
                b'"' | b'\''
                    | b';'
                    | b'&'
                    | b'|'
                    | b'$'
                    | b'`'
                    | b'\\'
                    | b'<'
                    | b'>'
                    | b'('
                    | b')'
                    | b'{'
                    | b'}'
                    | b'*'
                    | b'?'
                    | b'!'
                    | b'~'
                    | b'#'
            )
    }) {
        return Err(usage_error(format!(
            "--stage-cmd `{raw}` must be a whitespace-free executable path without shell metacharacters"
        )));
    }
    Ok(raw)
}

fn append_stage_cmdline(cmdline: &mut String, stage_cmd: Option<&str>) {
    let trimmed = cmdline.trim();
    let mut parts = Vec::new();
    if !trimmed.is_empty() {
        parts.push(trimmed.to_owned());
    }
    parts.push(String::from("crucible.stage=9p"));
    if let Some(cmd) = stage_cmd {
        parts.push(format!("crucible.stage_exec={cmd}"));
    }
    *cmdline = parts.join(" ");
}

fn allocate_stage_io_node_id(node_name: &str, existing: &mut BTreeSet<String>) -> String {
    let base = format!("{node_name}-stage-9p");
    if existing.insert(base.clone()) {
        return base;
    }
    let mut suffix = 1_u64;
    loop {
        let candidate = format!("{base}-{suffix}");
        if existing.insert(candidate.clone()) {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit-test fixtures and assertions fail loudly.
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn guest_asset_flags_parse_on_all_nine_lifecycle_subcommands() -> Result<(), Box<dyn Error>> {
        let common_flags = [
            "--kernel",
            "/tmp/k",
            "--root-image",
            "/tmp/r.img",
            "--initrd",
            "/tmp/i.img",
            "--kernel-cmdline",
            "console=ttyS0",
            "--root-image-format",
            "qcow2",
            "--node-root-image",
            "alpha=/tmp/a.img",
            "--node-kernel",
            "beta=/tmp/b.kern",
            "--node-initrd",
            "gamma=/tmp/g.initrd",
            "--run-state-root",
            "/tmp/run-state",
        ];

        let invocations: Vec<Vec<&str>> = vec![
            [
                &["crucible", "run", "builtin:happy-path.scn"][..],
                &common_flags,
            ]
            .concat(),
            [
                &["crucible", "verify", "builtin:happy-path.scn"][..],
                &common_flags,
            ]
            .concat(),
            [
                &[
                    "crucible",
                    "save",
                    "builtin:happy-path.scn",
                    "--at",
                    "quiescence",
                ][..],
                &common_flags,
            ]
            .concat(),
            [&["crucible", "resume", "blake3:00"][..], &common_flags].concat(),
            [
                &["crucible", "replay", "artifact.crucible"][..],
                &common_flags,
            ]
            .concat(),
            [
                &["crucible", "search", "builtin:happy-path.scn"][..],
                &common_flags,
            ]
            .concat(),
            [&["crucible", "fuzz", "family.toml"][..], &common_flags].concat(),
            [
                &["crucible", "debug", "artifact.crucible"][..],
                &common_flags,
            ]
            .concat(),
            [
                &["crucible", "serve", "--listen", "127.0.0.1:0"][..],
                &common_flags,
            ]
            .concat(),
        ];

        for argv in invocations {
            let cli = Cli::try_parse_from(&argv)?;
            let guest_assets = match &cli.command {
                Commands::Run(a) => &a.guest_assets,
                Commands::Verify(a) => &a.guest_assets,
                Commands::Save(a) => &a.guest_assets,
                Commands::Resume(a) => &a.guest_assets,
                Commands::Replay(a) => &a.guest_assets,
                Commands::Search(a) => &a.guest_assets,
                Commands::Fuzz(a) => &a.guest_assets,
                Commands::Debug(a) => &a.guest_assets,
                Commands::Serve(a) => &a.guest_assets,
                other => panic!("unexpected subcommand: {other:?}"),
            };
            let overrides = guest_assets.to_overrides()?;
            assert_eq!(overrides.kernel, Some(PathBuf::from("/tmp/k")));
            assert_eq!(overrides.root_image, Some(PathBuf::from("/tmp/r.img")));
            assert_eq!(overrides.initrd, Some(PathBuf::from("/tmp/i.img")));
            assert_eq!(overrides.kernel_cmdline.as_deref(), Some("console=ttyS0"));
            assert_eq!(overrides.root_image_format, Some(RootImageFormatArg::Qcow2));
            assert_eq!(
                overrides.node_root_images.get("alpha"),
                Some(&PathBuf::from("/tmp/a.img"))
            );
            assert_eq!(
                overrides.node_kernels.get("beta"),
                Some(&PathBuf::from("/tmp/b.kern"))
            );
            assert_eq!(
                overrides.node_initrds.get("gamma"),
                Some(&PathBuf::from("/tmp/g.initrd"))
            );
            assert_eq!(
                overrides.run_state_root,
                Some(PathBuf::from("/tmp/run-state"))
            );
        }
        Ok(())
    }

    #[test]
    fn guest_asset_node_overrides_reject_malformed_and_duplicate_entries() {
        let missing_eq = GuestAssetArgs {
            node_root_image: vec![String::from("node-only")],
            ..GuestAssetArgs::default()
        };
        assert!(missing_eq.to_overrides().is_err());

        let empty_node = GuestAssetArgs {
            node_kernel: vec![String::from("=/tmp/k")],
            ..GuestAssetArgs::default()
        };
        assert!(empty_node.to_overrides().is_err());

        let empty_path = GuestAssetArgs {
            node_initrd: vec![String::from("alpha=")],
            ..GuestAssetArgs::default()
        };
        assert!(empty_path.to_overrides().is_err());

        let duplicate = GuestAssetArgs {
            node_root_image: vec![
                String::from("alpha=/tmp/one"),
                String::from("alpha=/tmp/two"),
            ],
            ..GuestAssetArgs::default()
        };
        assert!(duplicate.to_overrides().is_err());
    }

    #[test]
    fn stage_packs_binary_updates_world_and_recomputes_scenario_id() -> Result<(), Box<dyn Error>> {
        let temp = tempfile::tempdir()?;
        let store_root = temp.path().join("store");
        let app_bin = temp.path().join("demo-worker");
        fs::write(&app_bin, b"#!/bin/sh\necho staged\n")?;

        let base = resolve_builtin_example_scenario("builtin:happy-path.scn")?
            .expect("happy-path built-in");
        let base_id = base.scenario_id();

        let staged = apply_stage_to_scenario(
            &base,
            &StageArgs {
                stage: vec![app_bin.display().to_string()],
                stage_cmd: Some(String::from("/mnt/crucible/bin/demo-worker")),
            },
            &store_root,
        )?;
        assert_ne!(staged.scenario_id(), base_id);

        let world = staged.scenario_form().world();
        let vm_count = world.vm_nodes().len();
        assert!(vm_count > 0);
        let ninep_nodes: Vec<_> = world
            .io_nodes()
            .filter(|io| matches!(io.kind, crucible_engine::WorldIoNodeKind::NineP { .. }))
            .collect();
        assert_eq!(ninep_nodes.len(), vm_count);
        for vm in world.vm_nodes() {
            assert!(vm.cmdline.contains("crucible.stage=9p"));
            assert!(
                vm.cmdline
                    .contains("crucible.stage_exec=/mnt/crucible/bin/demo-worker")
            );
        }

        // Verify the canonical FsTree bytes exist in --store under the declared hash.
        let store = crucible_engine::LocalDagStore::new(store_root.clone());
        let crucible_engine::WorldIoNodeKind::NineP { tree, latency } = &ninep_nodes[0].kind else {
            panic!("expected NineP kind");
        };
        assert_eq!(*latency, crucible_engine::WorldNinePLatency::new(0, 0, 0));
        let stored_bytes = store.get(&tree.hash())?;
        let decoded_tree = crucible_device::FsTree::from_canonical_bytes(&stored_bytes)?;
        assert!(
            decoded_tree
                .resolve(&[String::from("entrypoint")])
                .is_some()
        );
        assert!(
            decoded_tree
                .resolve(&[String::from("bin"), String::from("demo-worker")])
                .is_some()
        );

        // Re-staging a node that already owns a 9p device fails closed.
        let already_staged_err = apply_stage_to_scenario(
            &staged,
            &StageArgs {
                stage: vec![app_bin.display().to_string()],
                stage_cmd: None,
            },
            &store_root,
        )
        .err()
        .expect("re-staging a node with an existing 9p device must fail");
        assert!(already_staged_err.to_string().contains("SLOT_9P_IO"));

        // Unknown node fails closed.
        let unknown_node_err = apply_stage_to_scenario(
            &base,
            &StageArgs {
                stage: vec![format!("nonexistent={}", app_bin.display())],
                stage_cmd: None,
            },
            &store_root,
        )
        .err()
        .expect("unknown node must fail");
        assert!(unknown_node_err.to_string().contains("unknown VM node"));

        // Unsafe --stage-cmd with whitespace or shell metacharacters fails closed.
        for bad_cmd in ["foo bar", "/bin/sh;rm", "$(id)", "a|b", ""] {
            assert!(
                apply_stage_to_scenario(
                    &base,
                    &StageArgs {
                        stage: vec![app_bin.display().to_string()],
                        stage_cmd: Some(bad_cmd.to_owned()),
                    },
                    &store_root,
                )
                .is_err(),
                "expected `{bad_cmd}` to be rejected"
            );
        }

        // --stage-cmd without --stage fails closed.
        assert!(
            apply_stage_to_scenario(
                &base,
                &StageArgs {
                    stage: Vec::new(),
                    stage_cmd: Some(String::from("/mnt/crucible/entrypoint")),
                },
                &store_root,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn store_pack_9p_command_parses_and_writes_to_store() -> Result<(), Box<dyn Error>> {
        let temp = tempfile::tempdir()?;
        let store_root = temp.path().join("store");
        let dir = temp.path().join("payload");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("entrypoint"), b"#!/bin/sh\ntrue\n")?;

        let cli = Cli::try_parse_from([
            "crucible",
            "--store",
            &store_root.display().to_string(),
            "store",
            "pack-9p",
            &dir.display().to_string(),
        ])?;
        let Commands::Store(StoreArgs {
            command: StoreCommand::Pack9p(pack_args),
        }) = cli.command
        else {
            panic!("expected store pack-9p");
        };
        assert_eq!(pack_args.path, dir);

        let hash = pack_9p_into_store(&pack_args.path, &store_root)?;
        let store = crucible_engine::LocalDagStore::new(store_root);
        let bytes = store.get(&hash)?;
        let decoded = crucible_device::FsTree::from_canonical_bytes(&bytes)?;
        assert_eq!(decoded.content_hash(), hash.bytes);
        Ok(())
    }

    #[test]
    fn store_put_blob_command_parses_writes_to_store_and_rejects_non_regular()
    -> Result<(), Box<dyn Error>> {
        let temp = tempfile::tempdir()?;
        let store_root = temp.path().join("store");
        let blob_path = temp.path().join("disk.ext4");
        let payload = b"raw ext4 block image bytes for crucible store put-blob";
        fs::write(&blob_path, payload)?;

        let cli = Cli::try_parse_from([
            "crucible",
            "--store",
            &store_root.display().to_string(),
            "store",
            "put-blob",
            &blob_path.display().to_string(),
        ])?;
        let Commands::Store(StoreArgs {
            command: StoreCommand::PutBlob(put_args),
        }) = cli.command
        else {
            panic!("expected store put-blob");
        };
        assert_eq!(put_args.path, blob_path);

        let (hash, byte_len) = put_blob_into_store(&put_args.path, &store_root)?;
        let expected_hash = crucible_engine::ContentHash::from_bytes(payload);
        assert_eq!(hash, expected_hash);
        assert_eq!(byte_len, payload.len() as u64);

        let (stream_hash, stream_len) = hash_regular_file(&blob_path)?;
        assert_eq!(stream_hash, expected_hash);
        assert_eq!(stream_len, payload.len() as u64);

        let store = crucible_engine::LocalDagStore::new(store_root.clone());
        let stored_bytes = store.get(&hash)?;
        assert_eq!(stored_bytes, payload);

        // Directories and missing paths must fail closed.
        let dir = temp.path().join("not-a-file");
        fs::create_dir_all(&dir)?;
        assert!(put_blob_into_store(&dir, &store_root).is_err());
        assert!(hash_regular_file(&dir).is_err());
        assert!(put_blob_into_store(&temp.path().join("missing.img"), &store_root).is_err());
        assert!(hash_regular_file(&temp.path().join("missing.img")).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn production_qemu_lifecycle_config_applies_cli_guest_asset_overrides()
    -> Result<(), Box<dyn Error>> {
        let temp = tempfile::tempdir()?;
        let qemu = temp.path().join("qemu-system-x86_64");
        let plugin = temp.path().join("libcrucible_plugin.so");
        let kernel = temp.path().join("vmlinuz");
        let root_image = temp.path().join("root.qcow2");
        let initrd = temp.path().join("initrd.img");
        let node_root = temp.path().join("alpha-root.qcow2");
        let node_kernel = temp.path().join("beta-vmlinuz");
        let node_initrd = temp.path().join("gamma-initrd.img");
        let run_state_root = temp.path().join("run-state");

        for file in [
            &qemu,
            &plugin,
            &kernel,
            &root_image,
            &initrd,
            &node_root,
            &node_kernel,
            &node_initrd,
        ] {
            fs::write(file, b"fixture")?;
        }

        let args = GuestAssetArgs {
            kernel: Some(kernel.clone()),
            root_image: Some(root_image.clone()),
            initrd: Some(initrd.clone()),
            kernel_cmdline: Some(String::from("console=ttyS0 quiet")),
            root_image_format: Some(RootImageFormatArg::Qcow2),
            node_root_image: vec![format!("alpha={}", node_root.display())],
            node_kernel: vec![format!("beta={}", node_kernel.display())],
            node_initrd: vec![format!("gamma={}", node_initrd.display())],
            run_state_root: Some(run_state_root.clone()),
        };
        let overrides = args.to_overrides()?;
        let backend = ResolvedLocalBackend::Qemu {
            qemu,
            plugin,
            qemu_build_id: String::from("blake3:00"),
            qemu_atomic_patch_hash: String::from("blake3:01"),
            plugin_abi: String::from("v1"),
            shmem_abi_version: String::from("1"),
            qemu_source: QemuDiscoverySource::Flag,
            plugin_source: QemuDiscoverySource::Flag,
        };

        let config = crate::cli_run_save::production_qemu_lifecycle_config(
            &backend,
            &overrides,
            &temp.path().join("default-run-state"),
        )?;
        assert_eq!(
            config.max_quantum_ticks(),
            Some(crate::cli_run_save::PRODUCTION_CLI_MAX_QUANTUM_TICKS)
        );
        let alpha = config
            .node_guest_assets()
            .get(&crucible_engine::NodeId {
                name: String::from("alpha"),
            })
            .expect("alpha node override");
        assert_eq!(alpha.root_image, Some(node_root));
        assert_eq!(alpha.kernel, None);
        assert_eq!(alpha.initrd, None);

        let beta = config
            .node_guest_assets()
            .get(&crucible_engine::NodeId {
                name: String::from("beta"),
            })
            .expect("beta node override");
        assert_eq!(beta.kernel, Some(node_kernel));

        let gamma = config
            .node_guest_assets()
            .get(&crucible_engine::NodeId {
                name: String::from("gamma"),
            })
            .expect("gamma node override");
        assert_eq!(gamma.initrd, Some(node_initrd));

        if std::env::var_os("CRUCIBLE_RUN_STATE_ROOT").is_none() {
            use std::os::unix::fs::PermissionsExt;

            let mut default_overrides = overrides;
            default_overrides.run_state_root = None;
            let fallback_run_state = temp.path().join("auto-default-run-state");
            assert!(!fallback_run_state.exists());
            let fallback_config = crate::cli_run_save::production_qemu_lifecycle_config(
                &backend,
                &default_overrides,
                &fallback_run_state,
            )?;
            assert_eq!(fallback_config.run_state_root(), fallback_run_state);
            assert!(fallback_run_state.is_dir());
            assert_eq!(
                fs::metadata(&fallback_run_state)?.permissions().mode() & 0o777,
                0o700
            );
        }

        Ok(())
    }
}
