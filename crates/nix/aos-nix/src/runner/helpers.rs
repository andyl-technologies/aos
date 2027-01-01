//! Root discovery, executable lookup, platform expressions, and argument batching.

use super::*;

/// Resolves a candidate repository root from `AOS_REPO_ROOT` or legacy `AOS_ROOT`.
pub(super) fn find_root_from_env(
    repo_root: Option<&str>,
    legacy_root: Option<&str>,
) -> Option<PathBuf> {
    for candidate in [repo_root, legacy_root].into_iter().flatten() {
        if candidate.is_empty() {
            continue;
        }
        let path = PathBuf::from(candidate);
        if path.join("default.nix").is_file() {
            return Some(path);
        }
    }
    None
}

/// Minimal `which`-like lookup: checks if an executable binary is on `PATH`.
pub(super) fn which(binary: &str) -> Result<PathBuf, ()> {
    let path_var = env::var_os("PATH").ok_or(())?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    Err(())
}

pub(super) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Appends the top-level cross-compilation argument when a target was chosen.
pub(super) fn add_cross_system_arg(args: &mut Vec<String>, cross_system: Option<&str>) {
    if let Some(target) = cross_system {
        args.extend([
            "--argstr".to_string(),
            "crossSystem".to_string(),
            target.to_string(),
        ]);
    }
}

/// Appends the top-level `releaseVersion` string argument when selected.
///
/// # Errors
///
/// Returns an error if `release_version` is empty or contains unsafe
/// characters.
pub(super) fn add_release_version_arg(
    args: &mut Vec<String>,
    release_version: Option<&str>,
) -> Result<()> {
    if let Some(version) = release_version {
        if !release_version_is_safe(version) {
            anyhow::bail!("invalid release version '{version}'");
        }
        args.extend([
            "--argstr".to_string(),
            "releaseVersion".to_string(),
            version.to_string(),
        ]);
    }
    Ok(())
}

/// Returns whether a target can be embedded in the generated Nix expression.
pub(super) fn target_platform_name_is_safe(target: &str) -> bool {
    !target.is_empty()
        && target
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

/// Returns whether a release version is safe to pass as `--argstr releaseVersion`.
///
/// Requires a leading ASCII alphanumeric byte so option-like or path-like
/// strings (such as `--eval`, `-1.0.0`, `..`, `.1`, or `_1.0.0`) are rejected.
pub(super) fn release_version_is_safe(version: &str) -> bool {
    version
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && version.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
}

/// Builds the `nix-instantiate` argument vector for strict JSON evaluation.
pub(super) fn eval_json_args(
    default_nix: &Path,
    attr: &str,
    target: Option<&str>,
    release_platforms_expression: Option<&str>,
    release_version: Option<&str>,
) -> Result<Vec<String>> {
    if target.is_some_and(|target| !target_platform_name_is_safe(target)) {
        anyhow::bail!("invalid target platform");
    }
    let mut args: Vec<String> = vec![
        "--eval".to_string(),
        "--strict".to_string(),
        "--json".to_string(),
        "--option".to_string(),
        "allow-import-from-derivation".to_string(),
        "false".to_string(),
        default_nix.to_string_lossy().to_string(),
        "-A".to_string(),
        attr.to_string(),
    ];

    add_cross_system_arg(&mut args, target);
    add_release_version_arg(&mut args, release_version)?;
    if let Some(expression) = release_platforms_expression {
        args.extend([
            "--arg".to_string(),
            "releasePlatforms".to_string(),
            expression.to_string(),
        ]);
    }
    Ok(args)
}

/// Builds the `nix-instantiate` argument vector for instantiating one derivation.
pub(super) fn instantiate_args(
    default_nix: &Path,
    attr: &str,
    cross_system: Option<&str>,
    release_version: Option<&str>,
) -> Result<Vec<String>> {
    if let Some(target) = cross_system
        && !target_platform_name_is_safe(target)
    {
        anyhow::bail!("invalid target platform '{target}'");
    }
    let mut args: Vec<String> = vec![
        default_nix.to_string_lossy().to_string(),
        "-A".to_string(),
        attr.to_string(),
    ];
    add_cross_system_arg(&mut args, cross_system);
    add_release_version_arg(&mut args, release_version)?;
    Ok(args)
}

pub(super) fn release_platforms_expression(platforms: &[&str]) -> Result<String> {
    if platforms.is_empty() {
        anyhow::bail!("release platform selection must not be empty");
    }
    for (index, platform) in platforms.iter().enumerate() {
        if !target_platform_name_is_safe(platform) {
            anyhow::bail!("invalid release platform");
        }
        if platforms[..index].contains(platform) {
            anyhow::bail!("release platform selection contains a duplicate");
        }
    }
    let quoted = platforms
        .iter()
        .map(serde_json::to_string)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("encoding release platform selection")?;

    Ok(format!("[{}]", quoted.join(" ")))
}

/// Rejects anything other than an exact `/nix/store/*.drv` path.
pub(super) fn require_exact_derivation_paths(derivations: &[PathBuf]) -> Result<()> {
    for derivation in derivations {
        let text = derivation.to_string_lossy();
        if !text.starts_with("/nix/store/") || !text.ends_with(".drv") {
            anyhow::bail!("invalid exact derivation path: {text}");
        }
    }
    Ok(())
}

/// Removes the output selector that `nix-instantiate` prints for a non-default output.
pub(super) fn strip_nix_output_selector(path: &str) -> &str {
    path.split_once('!')
        .map_or(path, |(derivation, _)| derivation)
}

/// Maximum command-line bytes of derivation paths in one `nix-store --realise`.
///
/// Linux limits the combined size of arguments and environment (`ARG_MAX`,
/// commonly 2 MiB) and each single argument to 128 KiB. One MiB of path
/// bytes leaves ample room for the environment while still fitting roughly
/// sixteen thousand `/nix/store/<hash>-<name>.drv` paths per invocation.
pub(super) const REALISE_ARGUMENT_BYTE_BUDGET: usize = 1024 * 1024;

/// Splits `paths` into consecutive batches whose argument bytes fit `budget`.
///
/// Each path costs its byte length plus the NUL terminator `execve` stores
/// after it. A path that alone exceeds the budget still gets its own batch,
/// so every path appears in exactly one batch and order is preserved. Empty
/// input yields no batches.
pub(super) fn batches_by_argument_bytes(paths: &[PathBuf], budget: usize) -> Vec<&[PathBuf]> {
    let mut batches = Vec::new();
    let mut start = 0;
    let mut batch_bytes = 0;

    for (index, path) in paths.iter().enumerate() {
        let argument_bytes = path.as_os_str().len() + 1;

        // Close the current batch when this path would overflow it. A batch
        // never closes empty, which keeps oversized paths in their own batch.
        if index > start && batch_bytes + argument_bytes > budget {
            batches.push(&paths[start..index]);
            start = index;
            batch_bytes = 0;
        }
        batch_bytes += argument_bytes;
    }

    if start < paths.len() {
        batches.push(&paths[start..]);
    }
    batches
}

/// Maximum concurrent `nix-store --check` processes in a repeat-build pass.
///
/// Each process asks the Nix daemon for one rebuild, so this bounds the
/// number of simultaneous check builds independently of `max-jobs`.
pub(super) const CHECK_WORKERS: usize = 32;

/// Number of trailing stderr lines kept for each failed check.
pub(super) const CHECK_STDERR_TAIL_LINES: usize = 20;
