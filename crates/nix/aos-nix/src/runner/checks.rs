//! Reproducibility check reports and bounded parallel worker execution.

use super::*;

/// Outcome of a Nix `--check` repeat-build pass over exact derivations.
///
/// Produced by [`NixRunner::check_derivations`]. Failures are listed in the
/// order of the checked derivations, independent of worker scheduling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    checked: usize,
    failures: Vec<CheckFailure>,
}

impl CheckReport {
    /// Creates a report for `checked` derivations with the given failures.
    ///
    /// [`NixRunner::check_derivations`] produces reports from real checks;
    /// this constructor lets callers test how they act on an outcome.
    #[must_use]
    pub fn new(checked: usize, failures: Vec<CheckFailure>) -> Self {
        Self { checked, failures }
    }

    /// Returns the number of derivations that were repeat-built.
    #[must_use]
    pub fn checked(&self) -> usize {
        self.checked
    }

    /// Returns every derivation whose repeat build did not succeed.
    #[must_use]
    pub fn failures(&self) -> &[CheckFailure] {
        &self.failures
    }

    /// Reports whether every checked derivation reproduced byte-identically.
    #[must_use]
    pub fn all_reproduced(&self) -> bool {
        self.failures.is_empty()
    }

    /// Requires every checked derivation to have reproduced.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] when any check failed, carrying the
    /// first failure's exit status and a report naming every failed
    /// derivation with its exit status and the tail of its captured stderr.
    /// Nix's check-mode nondeterminism exit status is preserved as a build
    /// failure.
    pub fn require_all_reproduced(&self) -> Result<()> {
        let Some(first) = self.failures.first() else {
            return Ok(());
        };

        Err(NixError::NixBuild {
            exit_code: first.exit_code.unwrap_or(-1),
            stderr: self.to_string(),
        }
        .into())
    }
}

/// Formats every failed check into one report, one derivation per entry.
impl std::fmt::Display for CheckReport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&check_failure_report(&self.failures, self.checked))
    }
}

/// One derivation whose `nix-store --realise --check` process failed.
///
/// A failure means the repeat build did not prove a byte-identical output:
/// Nix found a differing output, the rebuild itself failed, or (with no exit
/// status) the process could not be run at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckFailure {
    /// Exact derivation path that was repeat-built.
    pub derivation: PathBuf,
    /// Exit status of `nix-store`, or `None` when it could not be run.
    pub exit_code: Option<i32>,
    /// Captured stderr tail, or the spawn error when there is no status.
    ///
    /// The tail is empty when stderr was streamed live at high verbosity.
    pub detail: String,
}

impl CheckFailure {
    /// Records a failed check from the error returned by `run_nix`.
    ///
    /// The captured stderr is empty when it was already streamed live at
    /// high verbosity; the derivation and exit status are still reported.
    pub(super) fn from_error(derivation: &Path, error: &anyhow::Error) -> Self {
        let (exit_code, detail) = match error.downcast_ref::<NixError>() {
            Some(NixError::NixBuild { exit_code, stderr }) => (
                Some(*exit_code),
                stderr_tail(stderr, CHECK_STDERR_TAIL_LINES),
            ),
            _ => (None, format!("{error:#}")),
        };

        Self {
            derivation: derivation.to_path_buf(),
            exit_code,
            detail,
        }
    }

    /// Returns a one-line reason suitable for a summary listing.
    ///
    /// This is the first `error:` line of the captured stderr tail, which is
    /// where Nix names a differing output or a failed builder. Without one it
    /// falls back to the last non-empty line, and without any captured text
    /// to the exit status.
    #[must_use]
    pub fn reason(&self) -> String {
        let lines = || {
            self.detail
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
        };

        if let Some(error) = lines().find(|line| line.starts_with("error:")) {
            return error.to_owned();
        }
        if let Some(last) = lines().next_back() {
            return last.to_owned();
        }
        match self.exit_code {
            Some(code) => format!("nix-store exited with status {code}"),
            None => "nix-store did not run".to_owned(),
        }
    }
}

/// Returns the last `lines` lines of `stderr`, ignoring trailing blank lines.
pub(super) fn stderr_tail(stderr: &str, lines: usize) -> String {
    let all: Vec<_> = stderr.trim_end().lines().collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join("\n")
}

/// Formats every failed check into one fail-closed error report.
pub(super) fn check_failure_report(failures: &[CheckFailure], checked: usize) -> String {
    let mut report = format!(
        "{} of {checked} derivations failed nix-store --realise --check:",
        failures.len()
    );

    for failure in failures {
        let status = match failure.exit_code {
            Some(code) => format!("exit code {code}"),
            None => "not run".to_string(),
        };
        report.push_str(&format!("\n  {} ({status})", failure.derivation.display()));

        for line in failure.detail.lines() {
            report.push_str("\n    ");
            report.push_str(line);
        }
    }
    report
}

/// Runs `task` on every item with at most `workers` concurrent threads.
///
/// Workers pull the next unclaimed index from a shared counter, so a slow
/// item never holds back the others. Every item runs exactly once, even
/// after failures. Failures are returned with their item index, sorted by
/// index so reports do not depend on thread scheduling. A `workers` of zero
/// is treated as one.
pub(super) fn run_with_bounded_workers<T, E, F>(
    items: &[T],
    workers: usize,
    task: F,
) -> Vec<(usize, E)>
where
    T: Sync,
    E: Send,
    F: Fn(&T) -> Result<(), E> + Sync,
{
    let worker_count = workers.max(1).min(items.len());
    let next_index = AtomicUsize::new(0);
    let (sender, receiver) = mpsc::channel();

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let sender = sender.clone();
            let next_index = &next_index;
            let task = &task;

            scope.spawn(move || {
                loop {
                    let index = next_index.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    if let Err(error) = task(item) {
                        // The receiver outlives the scope, so sending cannot fail.
                        let _ = sender.send((index, error));
                    }
                }
            });
        }
    });
    drop(sender);

    let mut failures: Vec<_> = receiver.into_iter().collect();
    failures.sort_by_key(|(index, _)| *index);
    failures
}

/// Returns the Nix function used to select platform-supported target roots.
pub(super) fn target_packages_expression() -> &'static str {
    "{ defaultNix, target }: let aos = import (builtins.toPath defaultNix) { crossSystem = target; }; in builtins.attrValues (aos.pkgs.targetPackagesFor target)"
}
