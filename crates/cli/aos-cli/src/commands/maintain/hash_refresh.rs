//! Fixed-output hash refresh for maintainer-edited package definitions.
//!
//! The command supports the migration path for packages that do not yet have
//! a typed update contract. It finds literal hashes owned by known AOS fetch
//! and dependency materializers, replaces one hash at a time with the standard
//! impossible hash, and asks Nix for the resulting fixed-output derivation.
//! Every edit is restored if evaluation or realization fails.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_nix::drv::parse_drv_for_fod;
use aos_nix::{NixCli, aos_nix_env};
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use rnix::StrPart;
use rnix::types::{
    Apply, AttrSet, EntryHolder as _, Ident, Str, TokenWrapper as _, TypedNode as _,
};

use super::materialize::parse_hash_mismatch;

const FAKE_HASH: &str = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const MAX_NIX_DIAGNOSTIC_BYTES: usize = 32 * 1024;
const NIX_DIAGNOSTIC_HEAD_BYTES: usize = 8 * 1024;
const MAX_OWNER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REFRESHABLE_HASHES: usize = 128;
const REFRESHABLE_BUILDERS: &[&str] = &[
    "fetchBazelDeps",
    "fetchCargoDeps",
    "fetchCargoVendor",
    "fetchGoModules",
    "fetchNpmDeps",
    "fetchurl",
];

/// Records one fixed-output hash inspected by a refresh operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RefreshedHash {
    /// Nix helper owning the literal hash.
    pub builder: String,
    /// Hash declared before the operation.
    pub previous: String,
    /// Hash produced by the fixed-output derivation.
    pub refreshed: String,
}

/// Summarizes one completed hash refresh.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HashRefreshOutcome {
    /// Repository-relative package owner.
    pub owner: String,
    /// Fixed-output literals evaluated in source order.
    pub hashes: Vec<RefreshedHash>,
    /// Whether refreshed source was retained.
    pub wrote: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HashLocation {
    builder: String,
    start: usize,
    end: usize,
    value: String,
}

struct RestoreState {
    path: PathBuf,
    mode: u32,
    original: Vec<u8>,
    cancelled: bool,
    finalized: bool,
}

/// RAII + cancellation-safe restore guard for live package owner files.
///
/// Both the blocking refresh worker and the enclosing async future hold a
/// handle to the same mutex-protected state. Any error, panic, `--check`, or
/// async cancellation (Ctrl-C) restores the original bytes atomically and
/// blocks any subsequent worker write so `FAKE_HASH` is never left behind.
struct OwnerRestoreGuard {
    state: Arc<Mutex<RestoreState>>,
    cancel: Arc<AtomicBool>,
}

impl OwnerRestoreGuard {
    fn new(path: PathBuf, mode: u32, original: Vec<u8>) -> Self {
        Self {
            state: Arc::new(Mutex::new(RestoreState {
                path,
                mode,
                original,
                cancelled: false,
                finalized: false,
            })),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn clone_handle(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            cancel: Arc::clone(&self.cancel),
        }
    }

    fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    fn write_candidate(&self, contents: &[u8]) -> Result<()> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("hash-refresh restore guard lock poisoned"))?;
        if state.cancelled || self.cancel.load(Ordering::SeqCst) {
            bail!("hash refresh was interrupted; original file restored");
        }
        replace_file(&state.path, state.mode, contents)
    }

    fn commit(&self) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("hash-refresh restore guard lock poisoned"))?;
        if state.cancelled || self.cancel.load(Ordering::SeqCst) {
            bail!("hash refresh was interrupted; original file restored");
        }
        state.finalized = true;
        Ok(())
    }

    fn restore_now(&self) -> Result<()> {
        self.cancel.store(true, Ordering::SeqCst);
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("hash-refresh restore guard lock poisoned"))?;
        state.cancelled = true;
        if !state.finalized {
            replace_file(&state.path, state.mode, &state.original)?;
            state.finalized = true;
        }
        Ok(())
    }
}

impl Drop for OwnerRestoreGuard {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Ok(mut state) = self.state.lock() {
            state.cancelled = true;
            if !state.finalized {
                let _ = replace_file(&state.path, state.mode, &state.original);
                state.finalized = true;
            }
        }
    }
}

/// Refreshes every supported fixed-output hash in one update unit's owner
/// inside a cancel-safe blocking task guarded by [`OwnerRestoreGuard`].
///
/// # Errors
///
/// Returns an error if the unit or owner is ambiguous, the Nix source is not a
/// regular bounded file, a hash is dynamic, the unit's members and supported
/// targets do not expose exactly one corresponding fixed-output derivation,
/// realization does not report one unambiguous SRI SHA-256 hash, or the
/// operation is interrupted.
pub(super) async fn execute(
    envelope: &InventoryEnvelopeV1,
    unit_id: &str,
    target: Option<&str>,
    check: bool,
    verbose: u8,
) -> Result<HashRefreshOutcome> {
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| unit.unit_id.as_str() == unit_id)
        .ok_or_else(|| anyhow::anyhow!("unknown package update unit '{unit_id}'"))?;
    let owners = envelope
        .inventory
        .units
        .iter()
        .filter(|candidate| candidate.owner == unit.owner)
        .map(|candidate| candidate.unit_id.as_str())
        .collect::<Vec<_>>();
    if owners.len() != 1 {
        bail!(
            "package owner {} is shared by update units {}; add typed artifact contracts before refreshing it",
            unit.owner,
            owners.join(", ")
        );
    }
    if unit.members.is_empty() {
        bail!("hash refresh requires an update unit with at least one package member");
    }

    let root = PathBuf::from(&envelope.repository_root);
    let owner = root.join(&unit.owner);
    let metadata = owner
        .symlink_metadata()
        .with_context(|| format!("inspecting package owner {}", unit.owner))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!(
            "package owner {} is not a regular non-symlink file",
            unit.owner
        );
    }
    if metadata.len() > MAX_OWNER_BYTES {
        bail!(
            "package owner {} exceeds the hash refresh size limit",
            unit.owner
        );
    }

    let original = fs::read_to_string(&owner)
        .with_context(|| format!("reading package owner {}", unit.owner))?;
    let locations = hash_locations(&original)?;
    if locations.is_empty() {
        bail!(
            "package owner {} has no literal refreshable hashes",
            unit.owner
        );
    }
    if locations.len() > MAX_REFRESHABLE_HASHES {
        bail!(
            "package owner {} has too many refreshable hashes",
            unit.owner
        );
    }

    let evaluation_roots = evaluation_roots(&unit.members, &unit.platforms, target);
    let owner_rel = unit.owner.clone();
    let mode = metadata.permissions().mode();
    let hash_count = locations.len();

    // Hold one guard on the async future so Ctrl-C cancellation restores the
    // original file synchronously before process exit, and pass a shared
    // handle into the blocking worker so errors/panics also restore safely.
    let async_guard = OwnerRestoreGuard::new(owner, mode, original.as_bytes().to_vec());
    let worker_guard = async_guard.clone_handle();

    let outcome = tokio::task::spawn_blocking(move || {
        execute_blocking(
            &root,
            owner_rel,
            original,
            hash_count,
            evaluation_roots,
            check,
            verbose,
            worker_guard,
        )
    })
    .await
    .context("hash refresh worker panicked")??;

    // `execute_blocking` already committed or restored under the shared guard.
    drop(async_guard);
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
fn execute_blocking(
    root: &Path,
    owner_rel: String,
    original: String,
    hash_count: usize,
    evaluation_roots: Vec<EvaluationRoot>,
    check: bool,
    verbose: u8,
    guard: OwnerRestoreGuard,
) -> Result<HashRefreshOutcome> {
    let nix = NixCli::new(verbose);
    let cancel = guard.cancel_flag();
    let mut candidate = original;
    let mut refreshed = Vec::with_capacity(hash_count);

    for ordinal in 0..hash_count {
        if cancel.load(Ordering::SeqCst) {
            bail!("hash refresh was interrupted; original file restored");
        }
        let current_locations = hash_locations(&candidate)?;
        let location = current_locations
            .get(ordinal)
            .ok_or_else(|| anyhow::anyhow!("refreshable hash ordering changed during update"))?;
        let previous = location.value.clone();
        candidate.replace_range(location.start..location.end, &format!("\"{FAKE_HASH}\""));
        guard.write_candidate(candidate.as_bytes())?;

        let artifact_drvs = fake_hash_derivations(
            &nix,
            &root.join("default.nix"),
            &evaluation_roots,
            verbose,
            &cancel,
        )?;
        let hashes = artifact_drvs
            .iter()
            .map(|derivation| realize_hash_mismatch(derivation, &cancel))
            .collect::<Result<BTreeSet<_>>>()?;
        if hashes.len() != 1 {
            bail!("fixed-output derivations disagree on the refreshed hash");
        }
        let hash = hashes
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("refreshed hash disappeared"))?;

        let fake_location = hash_locations(&candidate)?
            .get(ordinal)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("temporary hash disappeared during update"))?;
        if fake_location.value != FAKE_HASH {
            bail!("temporary hash no longer identifies the selected materializer");
        }
        candidate.replace_range(
            fake_location.start..fake_location.end,
            &format!("\"{hash}\""),
        );
        guard.write_candidate(candidate.as_bytes())?;

        refreshed.push(RefreshedHash {
            builder: location.builder.clone(),
            previous,
            refreshed: hash,
        });
    }

    if check {
        guard.restore_now()?;
    } else {
        guard.commit()?;
    }

    Ok(HashRefreshOutcome {
        owner: owner_rel,
        hashes: refreshed,
        wrote: !check,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EvaluationRoot {
    attribute: String,
    target: Option<String>,
}

fn evaluation_roots(
    members: &[impl std::fmt::Display],
    platforms: &[String],
    requested_target: Option<&str>,
) -> Vec<EvaluationRoot> {
    let targets = match requested_target {
        Some(target) => vec![Some(target.to_string())],
        None if platforms.is_empty() => vec![None],
        None => platforms.iter().cloned().map(Some).collect(),
    };

    members
        .iter()
        .flat_map(|member| {
            targets.iter().cloned().map(move |target| EvaluationRoot {
                attribute: format!("pkgs.{member}"),
                target,
            })
        })
        .collect()
}

fn hash_locations(source: &str) -> Result<Vec<HashLocation>> {
    let parsed = rnix::parse(source);
    if !parsed.errors().is_empty() {
        bail!("package owner is not valid Nix syntax");
    }

    let mut locations = Vec::new();
    for apply in parsed.node().descendants().filter_map(Apply::cast) {
        let Some(lambda) = apply.lambda() else {
            continue;
        };
        let builder = lambda.to_string();
        let builder = builder.trim();
        if !REFRESHABLE_BUILDERS.contains(&builder) {
            continue;
        }
        let Some(arguments) = apply.value().and_then(AttrSet::cast) else {
            continue;
        };
        let hashes = arguments
            .entries()
            .filter_map(|entry| {
                let key = entry.key()?;
                let path = key
                    .path()
                    .filter_map(Ident::cast)
                    .map(|ident| ident.as_str().to_string())
                    .collect::<Vec<_>>();
                (path == ["hash"]).then(|| entry.value()).flatten()
            })
            .collect::<Vec<_>>();
        let [value] = hashes.as_slice() else {
            if hashes.is_empty() {
                bail!("{builder} has no literal hash field");
            }
            bail!("{builder} has more than one hash field");
        };
        let range = value.text_range();
        let value = string_literal(value)
            .ok_or_else(|| anyhow::anyhow!("{builder} hash is not a literal string"))?;
        if !valid_sha256(&value) {
            bail!("{builder} hash is not an SRI or Nix base32 SHA-256 value");
        }
        locations.push(HashLocation {
            builder: builder.to_string(),
            start: usize::from(range.start()),
            end: usize::from(range.end()),
            value,
        });
    }
    locations.sort_by_key(|location| location.start);
    if locations.windows(2).any(|pair| pair[0].end > pair[1].start) {
        bail!("refreshable hash ranges overlap");
    }
    Ok(locations)
}

fn string_literal(node: &rnix::SyntaxNode) -> Option<String> {
    let string = Str::cast(node.clone())?;
    match string.parts().as_slice() {
        [StrPart::Literal(value)] => Some(value.to_string()),
        _ => None,
    }
}

fn valid_sha256(value: &str) -> bool {
    if let Some(encoded) = value.strip_prefix("sha256-") {
        return encoded.len() == 44
            && encoded.ends_with('=')
            && encoded[..43]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
    }

    const NIX_BASE32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    value.len() == 52 && value.bytes().all(|byte| NIX_BASE32.contains(&byte))
}

fn fake_hash_derivations(
    nix: &NixCli,
    default_nix: &Path,
    roots: &[EvaluationRoot],
    verbose: u8,
    cancel: &AtomicBool,
) -> Result<Vec<PathBuf>> {
    let mut derivations = BTreeSet::new();
    for root in roots {
        if cancel.load(Ordering::SeqCst) {
            bail!("hash refresh was interrupted; original file restored");
        }
        let mut matches = BTreeSet::new();
        let package_drv = instantiate_package(
            default_nix,
            &root.attribute,
            root.target.as_deref(),
            verbose,
            cancel,
        )?;
        let package_drv = package_drv
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("package derivation path is not UTF-8"))?;

        for path in nix.closure(package_drv)? {
            if !path.ends_with(".drv") {
                continue;
            }
            if parse_drv_for_fod(&path)?.is_some_and(|fod| fod.output_hash == FAKE_HASH) {
                matches.insert(path);
            }
        }

        let matches = matches.into_iter().collect::<Vec<_>>();
        let [derivation] = matches.as_slice() else {
            let target = root.target.as_deref().unwrap_or("native target");
            bail!(
                "evaluation of {} for {target} did not expose exactly one fake-hash fixed-output derivation",
                root.attribute
            );
        };
        derivations.insert(PathBuf::from(derivation));
    }

    Ok(derivations.into_iter().collect())
}

fn instantiate_package(
    default_nix: &Path,
    attribute: &str,
    target: Option<&str>,
    verbose: u8,
    cancel: &AtomicBool,
) -> Result<PathBuf> {
    let mut command = Command::new("nix-instantiate");
    command
        .envs(aos_nix_env())
        .arg(default_nix)
        .arg("-A")
        .arg(attribute);
    if let Some(target) = target {
        let target = serde_json::to_string(target).context("encoding hash refresh target")?;
        let cross_system = format!(
            "let target = {target}; in if target == builtins.currentSystem then null else target"
        );
        command.args(["--arg", "crossSystem", &cross_system]);
    }
    if verbose > 0 {
        command.arg("--show-trace");
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let (status, stdout, stderr) = run_cancellable_command(command, cancel)
        .context("running nix-instantiate for hash refresh")?;
    if !status.success() {
        bail!(
            "Nix could not instantiate {attribute}: {}",
            bounded_nix_diagnostic(&stderr)
        );
    }
    let derivation =
        String::from_utf8(stdout).context("nix-instantiate emitted a non-UTF-8 derivation path")?;
    let derivation = derivation.trim();
    if !derivation.starts_with("/nix/store/") || !derivation.ends_with(".drv") {
        bail!("nix-instantiate emitted an invalid derivation path");
    }
    Ok(PathBuf::from(derivation))
}

fn bounded_nix_diagnostic(stderr: &[u8]) -> String {
    if stderr.len() <= MAX_NIX_DIAGNOSTIC_BYTES {
        return String::from_utf8_lossy(stderr).trim().to_string();
    }

    let omitted = stderr.len() - MAX_NIX_DIAGNOSTIC_BYTES;
    let tail_start = stderr.len() - (MAX_NIX_DIAGNOSTIC_BYTES - NIX_DIAGNOSTIC_HEAD_BYTES);

    format!(
        "{}\n... omitted {omitted} bytes of Nix diagnostics ...\n{}",
        String::from_utf8_lossy(&stderr[..NIX_DIAGNOSTIC_HEAD_BYTES]).trim_end(),
        String::from_utf8_lossy(&stderr[tail_start..]).trim()
    )
}

fn realize_hash_mismatch(derivation: &Path, cancel: &AtomicBool) -> Result<String> {
    let mut command = Command::new("nix-store");
    command
        .envs(aos_nix_env())
        .arg("--realise")
        .arg(derivation)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let (status, _stdout, stderr) = run_cancellable_command(command, cancel)
        .with_context(|| format!("realizing fixed-output derivation {}", derivation.display()))?;
    if status.success() {
        bail!("fixed-output derivation unexpectedly accepted the impossible hash");
    }
    parse_hash_mismatch(&stderr)
}

fn run_cancellable_command(
    mut command: Command,
    cancel: &AtomicBool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut child = command.spawn()?;
    let stdout_handle = child.stdout.take().map(|mut reader| {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = reader.read_to_end(&mut buffer);
            buffer
        })
    });
    let stderr_handle = child.stderr.take().map(|mut reader| {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = reader.read_to_end(&mut buffer);
            buffer
        })
    });

    let status = wait_cancellable(&mut child, cancel)?;
    let stdout = stdout_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    Ok((status, stdout, stderr))
}

fn wait_cancellable(child: &mut Child, cancel: &AtomicBool) -> Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if cancel.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("hash refresh was interrupted; original file restored");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn replace_file(path: &Path, mode: u32, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("package owner has no parent directory"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating replacement for {}", path.display()))?;
    temporary
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    temporary.write_all(contents)?;
    temporary.as_file_mut().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("replacing package owner {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_supported_hashes_in_source_order() -> Result<()> {
        let source = r#"
let
  src = fetchurl {
    urls = ["https://example.test/source.tar.gz"];
    hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  };
  goModules = fetchGoModules {
    inherit src;
    hash = "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
  };
in mkGoPackage { inherit src goModules; }
"#;

        let locations = hash_locations(source)?;

        assert_eq!(locations.len(), 2);
        assert_eq!(locations[0].builder, "fetchurl");
        assert_eq!(locations[1].builder, "fetchGoModules");
        assert_eq!(
            &source[locations[1].start..locations[1].end],
            format!("\"{}\"", locations[1].value)
        );
        Ok(())
    }

    #[test]
    fn rejects_dynamic_hashes() {
        let source = r#"fetchCargoDeps { inherit src; hash = upstream.hash; }"#;
        assert!(hash_locations(source).is_err());
    }

    #[test]
    fn accepts_legacy_nix_base32_hashes() -> Result<()> {
        let source = r#"fetchurl {
  url = "https://example.test/source.tar.gz";
  hash = "12hv193nj10hyzrqh39fpic1ibqjny9kqclzvrjsdxljmkg8wcnd";
}"#;

        let locations = hash_locations(source)?;

        assert_eq!(locations.len(), 1);
        assert_eq!(locations[0].builder, "fetchurl");
        Ok(())
    }

    #[test]
    fn evaluates_every_member_on_every_supported_platform() {
        let members = vec!["linux".to_string(), "linux-headers".to_string()];
        let platforms = vec!["aarch64-linux".to_string(), "x86_64-linux".to_string()];

        let roots = evaluation_roots(&members, &platforms, None);

        assert_eq!(
            roots,
            vec![
                EvaluationRoot {
                    attribute: "pkgs.linux".to_string(),
                    target: Some("aarch64-linux".to_string()),
                },
                EvaluationRoot {
                    attribute: "pkgs.linux".to_string(),
                    target: Some("x86_64-linux".to_string()),
                },
                EvaluationRoot {
                    attribute: "pkgs.linux-headers".to_string(),
                    target: Some("aarch64-linux".to_string()),
                },
                EvaluationRoot {
                    attribute: "pkgs.linux-headers".to_string(),
                    target: Some("x86_64-linux".to_string()),
                },
            ]
        );
    }

    #[test]
    fn explicit_target_limits_evaluation() {
        let roots = evaluation_roots(
            &["krb5".to_string()],
            &["aarch64-darwin".to_string(), "x86_64-linux".to_string()],
            Some("x86_64-linux"),
        );

        assert_eq!(
            roots,
            vec![EvaluationRoot {
                attribute: "pkgs.krb5".to_string(),
                target: Some("x86_64-linux".to_string()),
            }]
        );
    }

    #[test]
    fn bounds_nix_diagnostics_while_preserving_both_ends() {
        let mut stderr = b"diagnostic start\n".to_vec();
        stderr.extend(std::iter::repeat_n(b'x', MAX_NIX_DIAGNOSTIC_BYTES * 2));
        stderr.extend_from_slice(b"\ndiagnostic end\n");

        let diagnostic = bounded_nix_diagnostic(&stderr);

        assert!(diagnostic.starts_with("diagnostic start\n"));
        assert!(diagnostic.contains("bytes of Nix diagnostics"));
        assert!(diagnostic.ends_with("diagnostic end"));
        assert!(diagnostic.len() < stderr.len());
    }

    #[test]
    fn restore_guard_restores_original_on_drop_and_blocks_post_cancel_writes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pkg.nix");
        let original = b"hash = \"sha256-ORIGINAL\";\n";
        fs::write(&path, original)?;

        let async_guard = OwnerRestoreGuard::new(path.clone(), 0o644, original.to_vec());
        let worker_guard = async_guard.clone_handle();

        worker_guard.write_candidate(format!("hash = \"{FAKE_HASH}\";\n").as_bytes())?;
        assert!(fs::read_to_string(&path)?.contains(FAKE_HASH));

        // Simulating Ctrl-C dropping the async future restores the original
        // file immediately and prevents any subsequent worker write.
        drop(async_guard);
        assert_eq!(fs::read(&path)?, original);
        assert!(
            worker_guard
                .write_candidate(format!("hash = \"{FAKE_HASH}\";\n").as_bytes())
                .is_err()
        );
        assert_eq!(fs::read(&path)?, original);
        drop(worker_guard);
        assert_eq!(fs::read(&path)?, original);
        Ok(())
    }

    #[test]
    fn restore_guard_retains_committed_refreshed_contents() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pkg.nix");
        let original = b"hash = \"sha256-ORIGINAL\";\n";
        let refreshed = b"hash = \"sha256-REFRESHED\";\n";
        fs::write(&path, original)?;

        let guard = OwnerRestoreGuard::new(path.clone(), 0o644, original.to_vec());
        guard.write_candidate(refreshed)?;
        guard.commit()?;
        drop(guard);

        assert_eq!(fs::read(&path)?, refreshed);
        Ok(())
    }
}
