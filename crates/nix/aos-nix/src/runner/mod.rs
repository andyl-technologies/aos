//! Project-rooted wrapper around the Nix CLI tools.
//!
//! [`NixRunner`] is the high-level entry point used by `aos build`,
//! `aos test`, and friends. On construction it verifies that
//! `nix-build` is on `PATH` and locates the project root (the directory
//! containing `default.nix`) via `AOS_REPO_ROOT` (falling back to
//! `AOS_ROOT`), an upward walk from the working directory, or the binary's
//! own location. Every subsequent operation -- build, evaluate, instantiate,
//! garbage-collect, repl -- runs against that root.
//!
//! Verbosity shapes how subprocess output is handled: at `verbose >= 2`
//! the child's stderr streams live to the terminal, at `verbose >= 3`
//! the exact command line is echoed, and otherwise stderr is captured
//! and replayed only on failure (suppressed entirely in quiet mode).
//! Failures are reported as [`NixError::NixBuild`] /
//! [`NixError::NixNotFound`] / [`NixError::RootNotFound`] so callers
//! can map them to the standard exit codes.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::error::NixError;

mod derivation_outputs;

/// Wraps interactions with the Nix CLI tools (`nix-build`, `nix-instantiate`,
/// `nix-store`, `nix-collect-garbage`, `nix-shell`).
pub struct NixRunner {
    /// Path to the directory containing `default.nix`.
    root: PathBuf,
    verbose: u8,
    quiet: bool,
    command_environment: Vec<(OsString, OsString)>,
}

impl NixRunner {
    /// Creates a new `NixRunner`, locating the project root and verifying that
    /// the `nix-build` binary is available.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixNotFound`] if `nix-build` is not on
    /// `PATH`, or [`NixError::RootNotFound`] if no `default.nix` can be
    /// located (see `find_root` for the search order).
    pub fn new(verbose: u8, quiet: bool) -> Result<Self> {
        // Verify nix is available.
        which("nix-build").map_err(|_| NixError::NixNotFound)?;

        let root = Self::find_root()?;

        Ok(Self {
            root,
            verbose,
            quiet,
            command_environment: Vec::new(),
        })
    }

    /// Creates a runner bound to one explicit candidate repository root.
    ///
    /// This constructor prevents maintenance and release controllers from
    /// accidentally evaluating their own checkout when validating an isolated
    /// worktree.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixNotFound`] when `nix-build` is unavailable, or
    /// [`NixError::RootNotFound`] when `root` does not contain `default.nix`.
    pub fn for_root(root: impl Into<PathBuf>, verbose: u8, quiet: bool) -> Result<Self> {
        which("nix-build").map_err(|_| NixError::NixNotFound)?;
        let root = root.into();
        if !root.join("default.nix").is_file() {
            return Err(NixError::RootNotFound.into());
        }
        Ok(Self {
            root,
            verbose,
            quiet,
            command_environment: Vec::new(),
        })
    }

    /// Applies explicit environment variables to every Nix child process.
    ///
    /// This lets callers isolate Nix state without mutating process-global
    /// environment variables shared with concurrent work.
    pub fn with_command_environment(
        mut self,
        environment: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Self {
        self.command_environment.extend(environment);
        self
    }

    /// Returns the project root path (the directory containing
    /// `default.nix`).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Locates the project root without requiring `nix-build` on `PATH`.
    ///
    /// Search order:
    /// 1. `AOS_REPO_ROOT` environment variable, falling back to `AOS_ROOT`.
    /// 2. Walking upward from the current working directory looking for `default.nix`.
    /// 3. Checking beside or one level above the running executable.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::RootNotFound`] if no directory containing
    /// `default.nix` can be located.
    pub fn find_project_root() -> Result<PathBuf> {
        Self::find_root()
    }

    // ------------------------------------------------------------------
    // Public high-level operations
    // ------------------------------------------------------------------

    /// Runs `nix-build default.nix -A <attr>` and returns the resulting store
    /// path.  An optional `out_link` places the result symlink at the given
    /// path; when `None`, `--no-out-link` is passed so no symlink is created.
    ///
    /// For multi-output attributes the last printed path is returned;
    /// use [`build_all`](Self::build_all) to collect every path.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if `nix-build` exits non-zero, or
    /// another error if it cannot be spawned or prints no output.
    pub fn build(&self, attr: &str, out_link: Option<&str>) -> Result<PathBuf> {
        self.build_inner(attr, out_link, None, None, None)
    }

    /// Runs `nix-build` for a cross-compilation target.
    ///
    /// The target is passed to the repository's top-level expression as
    /// `--argstr crossSystem <target>`. The target uses a Nix system name such
    /// as `x86_64-darwin` or `aarch64-darwin`.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if `nix-build` exits non-zero, or
    /// another error if it cannot be spawned or prints no output.
    pub fn build_for_target(
        &self,
        attr: &str,
        out_link: Option<&str>,
        target: &str,
    ) -> Result<PathBuf> {
        self.build_inner(attr, out_link, None, Some(target), None)
    }

    /// Like [`build`](Self::build) but also passes `--max-jobs <n>` to
    /// `nix-build` so derivations within this build run in parallel up
    /// to `n` at a time. Used by `aos test` to drive the test layer at
    /// host parallelism without depending on system-wide `nix.conf`.
    ///
    /// # Errors
    ///
    /// Same conditions as [`build`](Self::build).
    pub fn build_with_max_jobs(
        &self,
        attr: &str,
        out_link: Option<&str>,
        max_jobs: usize,
    ) -> Result<PathBuf> {
        self.build_inner(attr, out_link, Some(max_jobs), None, None)
    }

    /// Builds one attribute with a wall-clock limit on the Nix process.
    ///
    /// This is intended for pure evaluation suites, where a stalled evaluator
    /// must fail promptly rather than occupying a test worker indefinitely.
    ///
    /// # Errors
    ///
    /// Returns an error when evaluation exceeds `limit`, the build fails, or
    /// the subprocess cannot be started.
    pub fn build_with_max_jobs_timeout(
        &self,
        attr: &str,
        out_link: Option<&str>,
        max_jobs: usize,
        limit: Duration,
    ) -> Result<PathBuf> {
        self.build_inner(attr, out_link, Some(max_jobs), None, Some(limit))
    }

    fn build_inner(
        &self,
        attr: &str,
        out_link: Option<&str>,
        max_jobs: Option<usize>,
        cross_system: Option<&str>,
        limit: Option<Duration>,
    ) -> Result<PathBuf> {
        let mut args: Vec<String> = vec![
            self.default_nix().to_string_lossy().to_string(),
            "-A".to_string(),
            attr.to_string(),
        ];
        add_cross_system_arg(&mut args, cross_system);

        if let Some(link) = out_link {
            args.push("-o".to_string());
            args.push(link.to_string());
        } else {
            args.push("--no-out-link".to_string());
        }

        if let Some(jobs) = max_jobs {
            args.push("--max-jobs".to_string());
            args.push(jobs.to_string());
        }

        let output = match limit {
            Some(limit) => self.run_nix_with_timeout("nix-build", &args, limit)?,
            None => self.run_nix("nix-build", &args)?,
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let path = stdout
            .lines()
            .last()
            .map(|l| PathBuf::from(l.trim()))
            .context("nix-build produced no output")?;

        Ok(path)
    }

    /// Runs `nix-build -E <expr>` and returns the resulting store path.
    /// The expression is responsible for any imports it needs (e.g.
    /// `(import /path/to/. {}).foo.bar`).
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if `nix-build` exits non-zero, or
    /// another error if it cannot be spawned or prints no output.
    pub fn build_expr(&self, expr: &str) -> Result<PathBuf> {
        let args: Vec<String> = vec![
            "-E".to_string(),
            expr.to_string(),
            "--no-out-link".to_string(),
        ];

        let output = self.run_nix("nix-build", &args)?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let path = stdout
            .lines()
            .last()
            .map(|l| PathBuf::from(l.trim()))
            .context("nix-build produced no output")?;

        Ok(path)
    }

    /// Builds an attribute that evaluates to a set / list and returns all
    /// resulting store paths (one per non-empty line of `nix-build`
    /// output).
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if `nix-build` exits non-zero, or
    /// another error if it cannot be spawned.
    pub fn build_all(&self, attr: &str) -> Result<Vec<PathBuf>> {
        let args: Vec<String> = vec![
            self.default_nix().to_string_lossy().to_string(),
            "-A".to_string(),
            attr.to_string(),
            "--no-out-link".to_string(),
        ];

        let output = self.run_nix("nix-build", &args)?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let paths: Vec<PathBuf> = stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| PathBuf::from(l.trim()))
            .collect();

        Ok(paths)
    }

    /// Builds the repository's filtered package roots for a target platform.
    ///
    /// This evaluates `pkgs.targetPackagesFor target`, whose package-support
    /// policy excludes packages that cannot produce artifacts for the chosen
    /// platform. It therefore does not accidentally build the native package
    /// set or unsupported Linux-only roots during `aos build --all --target`.
    ///
    /// # Errors
    ///
    /// Returns an error if `target` is not a safe Nix system name, if
    /// evaluation fails, or if `nix-build` cannot be spawned or exits
    /// non-zero.
    pub fn build_target_packages(&self, target: &str) -> Result<Vec<PathBuf>> {
        if !target_platform_name_is_safe(target) {
            anyhow::bail!("invalid target platform '{target}'");
        }

        let expression = target_packages_expression();
        let arguments = vec![
            "-E".to_string(),
            expression.to_string(),
            "--argstr".to_string(),
            "defaultNix".to_string(),
            self.default_nix().to_string_lossy().to_string(),
            "--argstr".to_string(),
            "target".to_string(),
            target.to_string(),
            "--no-out-link".to_string(),
        ];

        let output = self.run_nix("nix-build", &arguments)?;
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| PathBuf::from(line.trim()))
            .collect())
    }

    /// Evaluates an attribute of `default.nix` to JSON without allowing IFD.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if evaluation fails, or another
    /// error if `nix-instantiate` cannot be spawned or its output is
    /// not valid JSON.
    pub fn eval_json(&self, attr: &str) -> Result<serde_json::Value> {
        self.eval_json_for_target(attr, None)
    }

    /// Evaluates an attribute for an explicit cross target to strict JSON.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if evaluation fails, an error when the
    /// target name is unsafe, or another error when output is not valid JSON.
    pub fn eval_json_for_target(
        &self,
        attr: &str,
        target: Option<&str>,
    ) -> Result<serde_json::Value> {
        self.eval_json_with_platform_args(attr, target, None)
    }

    /// Evaluates a release attribute with its complete caller-selected target set.
    ///
    /// The selected targets are passed as the top-level `releasePlatforms` list.
    /// This keeps release policy outside the generic package evaluator and binds
    /// package eligibility and target derivations to the same explicit set.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, duplicate, or unsafe platform name, when
    /// Nix evaluation fails, or when the result is not valid JSON.
    pub fn eval_release_json(
        &self,
        attr: &str,
        target: Option<&str>,
        release_platforms: &[&str],
    ) -> Result<serde_json::Value> {
        let bytes = self.eval_release_json_bytes(attr, target, release_platforms)?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse JSON from nix-instantiate for attr '{attr}'"))
    }

    /// Evaluates a release attribute and returns the exact JSON bytes emitted by Nix.
    ///
    /// The selected targets are passed as the top-level `releasePlatforms` list.
    /// Callers that own a typed wire contract can decode these bytes directly,
    /// avoiding a second generic JSON projection at the Nix/Rust boundary.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, duplicate, or unsafe platform name, or
    /// when Nix evaluation fails.
    pub fn eval_release_json_bytes(
        &self,
        attr: &str,
        target: Option<&str>,
        release_platforms: &[&str],
    ) -> Result<Vec<u8>> {
        let expression = release_platforms_expression(release_platforms)?;
        self.eval_json_bytes_with_platform_args(attr, target, Some(&expression))
    }

    fn eval_json_with_platform_args(
        &self,
        attr: &str,
        target: Option<&str>,
        release_platforms_expression: Option<&str>,
    ) -> Result<serde_json::Value> {
        let bytes =
            self.eval_json_bytes_with_platform_args(attr, target, release_platforms_expression)?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse JSON from nix-instantiate for attr '{attr}'"))
    }

    fn eval_json_bytes_with_platform_args(
        &self,
        attr: &str,
        target: Option<&str>,
        release_platforms_expression: Option<&str>,
    ) -> Result<Vec<u8>> {
        if target.is_some_and(|target| !target_platform_name_is_safe(target)) {
            anyhow::bail!("invalid target platform");
        }
        let args: Vec<String> = vec![
            "--eval".to_string(),
            "--strict".to_string(),
            "--json".to_string(),
            "--option".to_string(),
            "allow-import-from-derivation".to_string(),
            "false".to_string(),
            self.default_nix().to_string_lossy().to_string(),
            "-A".to_string(),
            attr.to_string(),
        ];

        let mut args = args;
        add_cross_system_arg(&mut args, target);
        if let Some(expression) = release_platforms_expression {
            args.extend([
                "--arg".to_string(),
                "releasePlatforms".to_string(),
                expression.to_string(),
            ]);
        }

        let output = self.run_nix("nix-instantiate", &args)?;
        Ok(output.stdout)
    }

    /// Evaluates an arbitrary Nix expression to JSON via
    /// `nix-instantiate --eval --strict --json -E <expr>`.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if evaluation fails, or another
    /// error if `nix-instantiate` cannot be spawned or its output is
    /// not valid JSON.
    pub fn eval_expr_json(&self, expr: &str) -> Result<serde_json::Value> {
        let bytes = self.eval_expr_json_bytes(expr)?;
        serde_json::from_slice(&bytes)
            .context("failed to parse JSON from nix-instantiate expression")
    }

    /// Evaluates an expression to JSON with a wall-clock limit.
    ///
    /// # Errors
    ///
    /// Returns an error when evaluation exceeds `limit`, Nix fails, or its
    /// output is not valid JSON.
    pub fn eval_expr_json_with_timeout(
        &self,
        expr: &str,
        limit: Duration,
    ) -> Result<serde_json::Value> {
        let args = vec![
            "--eval".to_string(),
            "--strict".to_string(),
            "--json".to_string(),
            "-E".to_string(),
            expr.to_string(),
        ];
        let output = self.run_nix_with_timeout("nix-instantiate", &args, limit)?;
        serde_json::from_slice(&output.stdout)
            .context("failed to parse JSON from nix-instantiate expression")
    }

    /// Evaluates an arbitrary Nix expression and returns its exact JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if evaluation fails, or another error if
    /// `nix-instantiate` cannot be spawned.
    pub fn eval_expr_json_bytes(&self, expr: &str) -> Result<Vec<u8>> {
        let args: Vec<String> = vec![
            "--eval".to_string(),
            "--strict".to_string(),
            "--json".to_string(),
            "-E".to_string(),
            expr.to_string(),
        ];

        let output = self.run_nix("nix-instantiate", &args)?;
        Ok(output.stdout)
    }

    /// Evaluates an attribute of `default.nix` to a string, stripping the
    /// surrounding quotes that `nix-instantiate --eval` adds to string
    /// results.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if evaluation fails, or another
    /// error if `nix-instantiate` cannot be spawned.
    pub fn eval_str(&self, attr: &str) -> Result<String> {
        let args: Vec<String> = vec![
            "--eval".to_string(),
            "--strict".to_string(),
            self.default_nix().to_string_lossy().to_string(),
            "-A".to_string(),
            attr.to_string(),
        ];

        let output = self.run_nix("nix-instantiate", &args)?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();

        // nix-instantiate wraps string results in quotes; strip them.
        let unquoted = stdout.trim_matches('"').to_string();
        Ok(unquoted)
    }

}

mod checks;
mod helpers;
mod store;
#[cfg(test)]
mod tests;

pub use checks::{CheckFailure, CheckReport};
use checks::{run_with_bounded_workers, target_packages_expression};
use helpers::*;
