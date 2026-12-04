//! `aos fmt` — format Nix and Rust repository files.
//!
//! By default (`--nix` or no scope flag), walks the repository tree
//! (respecting `.gitignore`, so symlinks into `/nix/store` are skipped) and
//! formats every `.nix` file with the embedded `alejandra` library — no
//! `nix-build` or external `alejandra` binary is required. Passing `--rust`
//! formats the Rust workspace via `cargo fmt --manifest-path
//! crates/Cargo.toml --all`, and `--all` formats both Nix and Rust files.
//! `--check` verifies formatting without modifying files.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use ignore::WalkBuilder;

use crate::error::CliError;
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;

/// Scope selected for `aos fmt`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FmtScope {
    /// Format Nix files via embedded alejandra.
    pub nix: bool,
    /// Format Rust workspace files via `cargo fmt`.
    pub rust: bool,
}

impl FmtScope {
    /// Resolves CLI scope flags into concrete format targets.
    ///
    /// Defaults to Nix-only when no scope flag is passed so bare `aos fmt`
    /// stays fast and requires no external toolchain.
    pub fn from_flags(nix: bool, rust: bool, all: bool) -> Self {
        if all {
            Self {
                nix: true,
                rust: true,
            }
        } else if nix || rust {
            Self { nix, rust }
        } else {
            Self {
                nix: true,
                rust: false,
            }
        }
    }
}

/// `aos fmt [--check] [--nix|--rust|--all] [files...]` — format or verify repository files.
///
/// Locates the repository root without requiring `nix-build` on `PATH`.
///
/// # Errors
///
/// Returns an error if explicit files are passed with `--rust` alone, if the
/// repository root cannot be located when needed, if any file fails to parse or
/// format, if `cargo fmt` is unavailable or fails, or — in `--check` mode — if
/// any file is not already formatted.
pub fn run(
    printer: &Printer,
    check: bool,
    nix: bool,
    rust: bool,
    all: bool,
    files: &[String],
) -> Result<()> {
    let scope = FmtScope::from_flags(nix, rust, all);

    if scope.rust && !scope.nix && !files.is_empty() {
        return Err(CliError::InvalidArgument {
            message: "file arguments only apply to Nix formatting; omit files when using --rust"
                .to_string(),
        }
        .into());
    }

    // Explicit .nix files do not require a repository root; everything else does.
    let root = if scope.rust || files.is_empty() {
        Some(NixRunner::find_project_root()?)
    } else {
        None
    };

    if scope.nix {
        format_nix(root.as_deref(), printer, check, files)?;
    }

    if scope.rust {
        let repo_root = root
            .as_deref()
            .context("repository root is required for Rust formatting")?;
        format_rust(repo_root, printer, check)?;
    }

    Ok(())
}

/// Formats (or checks) `.nix` files using the embedded alejandra library.
fn format_nix(root: Option<&Path>, printer: &Printer, check: bool, files: &[String]) -> Result<()> {
    let nix_files: Vec<String> = if files.is_empty() {
        let root = root.context("repository root is required to discover .nix files")?;
        let mut found = Vec::new();
        for entry in WalkBuilder::new(root)
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .follow_links(false)
            .build()
        {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    printer.warning(&format!("skipping unreadable entry while scanning .nix files: {err}"));
                    continue;
                }
            };
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "nix") && path.is_file() {
                found.push(path.to_string_lossy().to_string());
            }
        }
        found.sort();
        found
    } else {
        files.to_vec()
    };

    if nix_files.is_empty() {
        printer.info("No .nix files found");
        return Ok(());
    }

    printer.info(&format!(
        "{} {} .nix file{}",
        if check { "Checking" } else { "Formatting" },
        nix_files.len(),
        if nix_files.len() == 1 { "" } else { "s" },
    ));

    let mut had_changes = false;
    let mut errors = Vec::new();

    for path in &nix_files {
        // in_fs formats in-place when in_place=true, just checks when false
        let status = alejandra::format::in_fs(path.clone(), !check);
        match status {
            alejandra::format::Status::Changed(changed) => {
                if changed {
                    had_changes = true;
                }
            }
            alejandra::format::Status::Error(err) => {
                errors.push(format!("{path}: {err}"));
            }
        }
    }

    if !errors.is_empty() {
        bail!("Formatting errors:\n{}", errors.join("\n"));
    }

    if check && had_changes {
        bail!("Nix formatting check failed — run 'aos fmt' to fix");
    }

    if !check {
        printer.success(&format!(
            "Formatted {} .nix file{}",
            nix_files.len(),
            if nix_files.len() == 1 { "" } else { "s" }
        ));
    }

    Ok(())
}

/// Formats (or checks) the Rust workspace via `cargo fmt`.
fn format_rust(root: &Path, printer: &Printer, check: bool) -> Result<()> {
    let manifest = root.join("crates/Cargo.toml");
    if !manifest.is_file() {
        bail!(
            "Rust workspace manifest not found at {}",
            manifest.display()
        );
    }

    printer.info(if check {
        "Checking Rust workspace formatting..."
    } else {
        "Formatting Rust workspace..."
    });

    let mut cmd = Command::new("cargo");
    cmd.args(["fmt", "--manifest-path"])
        .arg(&manifest)
        .arg("--all");
    if check {
        cmd.args(["--", "--check"]);
    }

    let status = cmd
        .status()
        .context("failed to run `cargo fmt` (ensure cargo and rustfmt are on PATH)")?;

    if !status.success() {
        if check {
            bail!("Rust formatting check failed — run 'aos fmt --rust' to fix");
        }
        bail!("cargo fmt exited with status {status}");
    }

    if !check {
        printer.success("Formatted Rust workspace");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_defaults_to_nix_only() {
        assert_eq!(
            FmtScope::from_flags(false, false, false),
            FmtScope {
                nix: true,
                rust: false,
            }
        );
        assert_eq!(
            FmtScope::from_flags(true, false, false),
            FmtScope {
                nix: true,
                rust: false,
            }
        );
        assert_eq!(
            FmtScope::from_flags(false, true, false),
            FmtScope {
                nix: false,
                rust: true,
            }
        );
        assert_eq!(
            FmtScope::from_flags(false, false, true),
            FmtScope {
                nix: true,
                rust: true,
            }
        );
        assert_eq!(
            FmtScope::from_flags(true, true, false),
            FmtScope {
                nix: true,
                rust: true,
            }
        );
    }

    #[test]
    fn explicit_files_format_without_nix_or_repo_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.nix");
        std::fs::write(&file, "{ a = 1; }\n").expect("write nix file");
        let printer = Printer::new(0, true, false);
        run(
            &printer,
            false,
            false,
            false,
            false,
            &[file.to_string_lossy().into_owned()],
        )
        .expect("format explicit nix file without repo root");
    }
}
