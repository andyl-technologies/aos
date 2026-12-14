//! Repository advisory check evaluation, `cargo-deny` JSONL report parsing,
//! and Nix advisory gate execution.

mod cargo;
mod exceptions;
mod inventory;
mod snapshot;

use super::*;

pub use cargo::{parse_cargo_deny_jsonl, parse_cargo_deny_reports};

/// Options controlling repository and pinned hermetic advisory gate checks.
#[derive(Clone, Debug)]
pub struct CheckOptions {
    /// Repository root used to resolve relative recipe, patch, and Cargo lockfile paths.
    pub repository: PathBuf,
    /// Optional explicit path to `snapshot.json` (defaults to `security/advisories/snapshot.json` under `repository`).
    pub snapshot: Option<PathBuf>,
    /// Optional explicit path to `exceptions.json` (defaults to `security/advisories/exceptions.json` under `repository`).
    pub exceptions: Option<PathBuf>,
    /// Optional explicit path to `native-inventory.json` (defaults to `security/advisories/native-inventory.json` under `repository`).
    pub native_inventory: Option<PathBuf>,
    /// Optional repository-relative Cargo lockfile paths to preload and enforce for `cargo-package` components.
    pub locks: Vec<String>,
    /// JSONL diagnostic reports emitted by `cargo-deny -f json check advisories`.
    pub cargo_reports: Vec<PathBuf>,
    /// Wall-clock reference calendar date (`None` in hermetic mode).
    pub today: Option<CalendarDate>,
    /// Validate deterministically against `snapshot.generated_on` without wall-clock freshness enforcement.
    pub hermetic: bool,
    /// Skip invoking `nix-build -A checks.advisories --no-out-link`.
    pub offline: bool,
}

impl CheckOptions {
    /// Creates standard live-date repository check options for `aos maintain advisory check`.
    pub fn live(repository: &Path, today: CalendarDate, offline: bool) -> Self {
        Self {
            repository: repository.to_path_buf(),
            snapshot: None,
            exceptions: None,
            native_inventory: None,
            locks: Vec::new(),
            cargo_reports: Vec::new(),
            today: Some(today),
            hermetic: false,
            offline,
        }
    }

    /// Creates deterministic hermetic gate options rooted at `repository`.
    pub fn hermetic(repository: &Path) -> Self {
        Self {
            repository: repository.to_path_buf(),
            snapshot: None,
            exceptions: None,
            native_inventory: None,
            locks: Vec::new(),
            cargo_reports: Vec::new(),
            today: None,
            hermetic: true,
            offline: true,
        }
    }
}

/// Accumulates per-check results and structured policy failures across evaluators.
#[derive(Default)]
pub(super) struct CheckAccumulator {
    pub(super) checks: Vec<CheckItemResult>,
    pub(super) failures: Vec<CheckFailure>,
}

impl CheckAccumulator {
    pub(super) fn record_pass(&mut self, name: &str, summary: impl Into<String>) {
        self.checks.push(CheckItemResult {
            name: name.to_string(),
            passed: true,
            summary: summary.into(),
        });
    }

    pub(super) fn record_failure(
        &mut self,
        name: &str,
        code: &str,
        summary: impl Into<String>,
        remediation: &str,
    ) {
        let summary = summary.into();
        self.checks.push(CheckItemResult {
            name: name.to_string(),
            passed: false,
            summary: summary.clone(),
        });
        self.failures.push(CheckFailure {
            code: code.to_string(),
            summary,
            remediation: remediation.to_string(),
        });
    }

    fn into_report(self, today: String, offline: bool, hermetic: bool) -> AdvisoryCheckReport {
        AdvisoryCheckReport {
            today,
            offline,
            hermetic,
            passed: self.failures.is_empty(),
            checks: self.checks,
            failures: self.failures,
        }
    }
}

/// Evaluates all repository advisory checks against `repo` for the given date.
pub fn evaluate_check(repo: &Path, today: CalendarDate, offline: bool) -> AdvisoryCheckReport {
    evaluate_check_with_options(&CheckOptions::live(repo, today, offline))
}

/// Evaluates repository or pinned hermetic advisory checks according to `options`.
pub fn evaluate_check_with_options(options: &CheckOptions) -> AdvisoryCheckReport {
    let mut acc = CheckAccumulator::default();

    let effective_offline =
        options.offline || options.hermetic || !options.cargo_reports.is_empty();
    let today_label = options
        .today
        .map_or_else(|| "hermetic".to_string(), |date| date.to_string());

    // Enforce mutual exclusion between `--hermetic` and `--today`.
    if options.hermetic && options.today.is_some() {
        acc.record_failure(
            "options",
            "advisory.invalid-options",
            "--today cannot be combined with --hermetic",
            "Pass either --today YYYY-MM-DD or --hermetic, not both",
        );
        return acc.into_report(today_label, effective_offline, options.hermetic);
    }
    if !options.hermetic && options.today.is_none() {
        acc.record_failure(
            "options",
            "advisory.invalid-options",
            "specify either --today YYYY-MM-DD or --hermetic",
            "Pass --today YYYY-MM-DD for live freshness checks or --hermetic for deterministic validation",
        );
        return acc.into_report(today_label, effective_offline, options.hermetic);
    }

    let snapshot_path = options
        .snapshot
        .clone()
        .unwrap_or_else(|| options.repository.join(SNAPSHOT_REL_PATH));
    let exceptions_path = options
        .exceptions
        .clone()
        .unwrap_or_else(|| options.repository.join(EXCEPTIONS_REL_PATH));
    let inventory_path = options
        .native_inventory
        .clone()
        .unwrap_or_else(|| options.repository.join(NATIVE_INVENTORY_REL_PATH));

    // 1. Snapshot freshness and structure.
    let snapshot_eval = snapshot::evaluate_snapshot(&snapshot_path, options.today, &mut acc);

    // 2. Exceptions expiry and policy bounds.
    let exceptions_eval = exceptions::evaluate_exceptions(
        &exceptions_path,
        options.today,
        snapshot_eval.generated_date,
        &mut acc,
    );

    // 3. Explicit Cargo lockfiles (when provided) and native inventory verification.
    let inventory_eval = inventory::evaluate_locks_and_inventory(
        &options.repository,
        &options.locks,
        &inventory_path,
        &mut acc,
    );

    // 4. Native findings validation and disposition check.
    let applicable_native_findings = match &snapshot_eval.data {
        Some(snapshot_data) => inventory::evaluate_native_findings(
            snapshot_data,
            &inventory_eval.native_coordinates,
            &exceptions_eval.active_pairs,
            &mut acc,
        ),
        None => BTreeSet::new(),
    };

    // 5. Cargo-deny JSONL report parsing, disposition matching, and unused-exception enforcement.
    if !options.cargo_reports.is_empty() {
        let check_unused = snapshot_eval.data.is_some() && exceptions_eval.ok && inventory_eval.ok;
        cargo::evaluate_cargo_reports(
            &options.cargo_reports,
            &exceptions_eval.active_pairs,
            &applicable_native_findings,
            check_unused,
            &mut acc,
        );
    }

    // 6. Full Nix checks.advisories gate (RustSec cargo-deny + hermetic validator).
    if !effective_offline {
        match run_nix_advisory_gate(&options.repository) {
            Ok(()) => acc.record_pass(
                "checks.advisories",
                "nix-build -A checks.advisories --no-out-link passed",
            ),
            Err(error) => acc.record_failure(
                "checks.advisories",
                "advisory.nix-gate-failed",
                format!("{error:#}"),
                "Run `nix-build -A checks.advisories --no-out-link` to inspect RustSec cargo-deny diagnostics and resolve or dispose affected crates",
            ),
        }
    }

    acc.into_report(today_label, effective_offline, options.hermetic)
}

/// Upper bound on captured stdout or stderr per stream from `nix-build -A checks.advisories`.
const MAX_NIX_GATE_STREAM_BYTES: usize = 2 * 1024 * 1024;

pub(super) fn run_nix_advisory_gate(repo: &Path) -> Result<()> {
    let mut child = Command::new("nix-build")
        .args(["-A", "checks.advisories", "--no-out-link"])
        .current_dir(repo)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to invoke `nix-build -A checks.advisories --no-out-link`")?;

    let stdout = child
        .stdout
        .take()
        .context("capturing nix-build stdout pipe")?;
    let stderr = child
        .stderr
        .take()
        .context("capturing nix-build stderr pipe")?;

    // Drain stdout and stderr concurrently so neither pipe buffer can fill and
    // deadlock the child process before wait().
    let stdout_handle =
        std::thread::spawn(move || aos_core::io::read_bounded(stdout, MAX_NIX_GATE_STREAM_BYTES));
    let stderr_handle =
        std::thread::spawn(move || aos_core::io::read_bounded(stderr, MAX_NIX_GATE_STREAM_BYTES));

    let stdout_result = stdout_handle
        .join()
        .map_err(|_| anyhow::anyhow!("nix-build stdout reader thread panicked"))?;
    let stderr_result = stderr_handle
        .join()
        .map_err(|_| anyhow::anyhow!("nix-build stderr reader thread panicked"))?;

    let stderr_bytes = match (stdout_result, stderr_result) {
        (Ok(_), Ok(stderr_bytes)) => stderr_bytes,
        (Err(error), _) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error).context("reading bounded nix-build stdout");
        }
        (_, Err(error)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error).context("reading bounded nix-build stderr");
        }
    };

    let status = child
        .wait()
        .context("waiting for `nix-build -A checks.advisories --no-out-link`")?;
    if status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&stderr_bytes);
    let tail = stderr
        .lines()
        .rev()
        .take(12)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    bail!(
        "nix-build -A checks.advisories failed (status {}): {}",
        status
            .code()
            .map_or_else(|| "signal".to_string(), |c| c.to_string()),
        tail.trim()
    );
}
