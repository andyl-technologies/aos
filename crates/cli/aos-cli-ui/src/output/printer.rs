//! Central CLI printer and output-mode configuration.

use std::fmt::Display;
use std::io::{self, ErrorKind, Write};
use std::sync::Arc;

use console::Style;
use indicatif::MultiProgress;
use serde::Serialize;

use super::format::format_styled_table;
use super::progress::{ActivityProgress, ItemProgress, TransferProgress};

/// Determines how the CLI renders output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// Default mode: styled human-readable messages on stderr.
    Normal,
    /// `--quiet`: suppress everything except errors.
    Quiet,
    /// `--json`: machine-readable JSON on stdout; no decorative text.
    Json,
    /// `--verbose`: like [`Normal`](Self::Normal) but callers may emit
    /// additional diagnostic detail.
    Verbose,
}

/// Controls how long-running operation progress is rendered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProgressMode {
    /// Uses an updating display on a terminal and stable lines elsewhere.
    #[default]
    Auto,
    /// Always uses an updating terminal display.
    Tty,
    /// Always emits stable, newline-delimited progress updates.
    Plain,
    /// Suppresses progress while retaining final results and errors.
    Off,
}

/// Central output handler that respects `--json`, `--quiet`, and `--verbose`
/// flags.  All user-facing text should flow through a `Printer` so that the
/// output mode is honoured consistently.
#[derive(Clone)]
pub struct Printer {
    pub(super) mode: OutputMode,
    pub(super) progress_mode: ProgressMode,
    pub(super) progress: Arc<MultiProgress>,
    // Styles (only used in Normal / Verbose modes).
    style_info: Style,
    style_success: Style,
    style_warning: Style,
    style_error: Style,
    style_step: Style,
    style_bold: Style,
}

impl Printer {
    /// Creates a printer from the raw CLI flags.
    ///
    /// Mode precedence is `json > quiet > verbose > normal`: `--json`
    /// wins over `--quiet`, which wins over any `--verbose` count.
    pub fn new(verbose: u8, quiet: bool, json: bool) -> Self {
        let mode = if json {
            OutputMode::Json
        } else if quiet {
            OutputMode::Quiet
        } else if verbose > 0 {
            OutputMode::Verbose
        } else {
            OutputMode::Normal
        };

        Self {
            mode,
            progress_mode: ProgressMode::Auto,
            progress: Arc::new(MultiProgress::new()),
            style_info: Style::new().cyan(),
            style_success: Style::new().green().bold(),
            style_warning: Style::new().yellow(),
            style_error: Style::new().red().bold(),
            style_step: Style::new().cyan().bold(),
            style_bold: Style::new().bold(),
        }
    }

    /// Overrides the progress renderer selected for long-running operations.
    #[must_use]
    pub fn with_progress_mode(mut self, progress_mode: ProgressMode) -> Self {
        self.progress_mode = progress_mode;
        self
    }

    /// Returns the active [`OutputMode`].
    pub fn mode(&self) -> OutputMode {
        self.mode
    }

    /// Returns the configured long-running operation progress mode.
    pub fn progress_mode(&self) -> ProgressMode {
        self.progress_mode
    }

    /// Starts reporting a byte-oriented transfer.
    ///
    /// Human-readable progress is written to stderr. Quiet and JSON output
    /// modes return a silent reporter so stdout remains stable for scripts.
    pub fn transfer(&self, action: &str, total_bytes: u64) -> TransferProgress {
        TransferProgress::new(self.clone(), action, total_bytes)
    }

    /// Starts reporting an operation whose total work is not measurable.
    pub fn activity(&self, action: &str) -> ActivityProgress {
        ActivityProgress::new(self.clone(), action)
    }

    /// Starts reporting an operation measured in completed items.
    pub fn items(&self, action: &str, total_items: u64) -> ItemProgress {
        ItemProgress::new(self.clone(), action, total_items)
    }

    // Text helpers write to stderr so stdout stays reserved for machine-readable data.

    /// Prints an informational message (cyan) to stderr.
    ///
    /// Suppressed in quiet and JSON modes.
    pub fn info(&self, msg: &str) {
        match self.mode {
            OutputMode::Quiet | OutputMode::Json => {}
            _ => self.write_human(self.style_info.apply_to(msg)),
        }
    }

    /// Prints a success message (green, bold) to stderr.
    ///
    /// Suppressed in quiet and JSON modes.
    pub fn success(&self, msg: &str) {
        match self.mode {
            OutputMode::Quiet | OutputMode::Json => {}
            _ => self.write_human(self.style_success.apply_to(msg)),
        }
    }

    /// Prints a warning (yellow, prefixed with `warning:`) to stderr.
    ///
    /// Suppressed in quiet and JSON modes.
    pub fn warning(&self, msg: &str) {
        match self.mode {
            OutputMode::Quiet | OutputMode::Json => {}
            _ => self.write_human(self.style_warning.apply_to(format!("warning: {msg}"))),
        }
    }

    /// Prints an error message (red, bold, prefixed with `error:`).
    ///
    /// Always printed regardless of mode. In JSON mode the message is
    /// emitted to stdout as `{"error": "..."}` instead of styled text on
    /// stderr.
    pub fn error(&self, msg: &str) {
        if self.mode == OutputMode::Json {
            let obj = serde_json::json!({ "error": msg });
            let _ = self.json_value(&obj);
        } else {
            self.write_human(self.style_error.apply_to(format!("error: {msg}")));
        }
    }

    /// Prints a step indicator such as `[1/4] Building package ...`
    /// (cyan + bold prefix) to stderr.
    ///
    /// Suppressed in quiet and JSON modes.
    pub fn step(&self, current: usize, total: usize, msg: &str) {
        match self.mode {
            OutputMode::Quiet | OutputMode::Json => {}
            _ => self.write_human(format!(
                "{} {}",
                self.style_step.apply_to(format!("[{current}/{total}]")),
                msg,
            )),
        }
    }

    /// Prints a bold header line to stderr.
    ///
    /// Suppressed in quiet and JSON modes.
    pub fn header(&self, msg: &str) {
        match self.mode {
            OutputMode::Quiet | OutputMode::Json => {}
            _ => self.write_human(self.style_bold.apply_to(msg)),
        }
    }

    /// Prints unstyled text to stderr.
    ///
    /// Suppressed in quiet and JSON modes.
    pub fn plain(&self, msg: &str) {
        match self.mode {
            OutputMode::Quiet | OutputMode::Json => {}
            _ => self.write_human(msg),
        }
    }

    /// Writes exact machine-readable text to stdout in every output mode.
    ///
    /// This is reserved for commands with an explicit raw-data contract. It
    /// performs no JSON reserialization, appends one newline only when the
    /// supplied text does not already end with one, and ignores closed
    /// downstream pipes (`ErrorKind::BrokenPipe`) cleanly.
    pub fn raw(&self, value: &str) {
        let _ = write_stdout_raw(value);
    }

    /// Prints an indented `key: value` pair with a bold key to stderr.
    ///
    /// Suppressed in quiet and JSON modes.
    pub fn kv(&self, key: &str, value: &str) {
        match self.mode {
            OutputMode::Quiet | OutputMode::Json => {}
            _ => self.write_human(format!("  {}: {}", self.style_bold.apply_to(key), value)),
        }
    }

    /// Emits a JSON value to stdout.
    ///
    /// Usually called when `--json` is active, but works in any mode for
    /// callers that always want machine-readable output. Serialisation
    /// failures degrade to printing `{}` rather than erroring, and broken
    /// stdout pipes are ignored cleanly.
    pub fn json(&self, value: &serde_json::Value) {
        let encoded = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
        let _ = write_stdout_line(&encoded);
    }

    /// Serializes any [`Serialize`] value as a single-line JSON document on
    /// stdout.
    ///
    /// A closed downstream pipe (`ErrorKind::BrokenPipe`) is treated as a clean
    /// completion so callers piped into tools like `head` do not panic or
    /// surface spurious errors.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if `value` cannot be serialized to JSON or if
    /// writing to stdout fails with an error other than `BrokenPipe`.
    pub fn json_value<T: Serialize>(&self, value: &T) -> io::Result<()> {
        let encoded = serde_json::to_string(value)
            .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;
        write_stdout_line(&encoded)
    }

    /// Emits a JSON value to stdout only when JSON mode is active.
    ///
    /// Returns `true` if JSON was emitted, so callers can skip the
    /// human-readable rendering of the same data.
    pub fn json_if_active(&self, value: &serde_json::Value) -> bool {
        if self.mode == OutputMode::Json {
            self.json(value);
            true
        } else {
            false
        }
    }

    /// Renders an aligned UTF-8-aware table to stderr.
    ///
    /// Column widths are measured using terminal display widths rather than raw
    /// byte lengths so multi-byte UTF-8 glyphs and styled cells stay aligned.
    /// Suppressed in quiet and JSON modes.
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) {
        if matches!(self.mode, OutputMode::Quiet | OutputMode::Json) {
            return;
        }
        for line in format_styled_table(headers, rows, Some(&self.style_bold)) {
            self.write_human(line);
        }
    }

    /// Writes one stable human-readable line without corrupting active bars.
    fn write_human(&self, line: impl Display) {
        let line = line.to_string();
        self.progress.suspend(|| eprintln!("{line}"));
    }
}

fn write_raw_to(writer: &mut impl Write, value: &str) -> io::Result<()> {
    let result = writer.write_all(value.as_bytes()).and_then(|()| {
        if value.ends_with('\n') {
            Ok(())
        } else {
            writer.write_all(b"\n")
        }
    });
    match result {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

fn write_stdout_raw(value: &str) -> io::Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    write_raw_to(&mut handle, value)
}

fn write_stdout_line(line: &str) -> io::Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    match handle
        .write_all(line.as_bytes())
        .and_then(|()| handle.write_all(b"\n"))
    {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

// Library operations report through neutral observers; this adapter preserves
// the printer's output mode and the lifetime of its existing progress renderer.
impl aos_transfer::progress::TransferObserver for Printer {
    fn info(&self, message: &str) {
        Printer::info(self, message);
    }

    fn warning(&self, message: &str) {
        Printer::warning(self, message);
    }

    fn transfer(&self, label: &str, total_bytes: u64) -> aos_transfer::progress::TransferProgress {
        Printer::transfer(self, label, total_bytes).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingWriter(ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "simulated write error"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_raw_to_appends_single_newline_and_ignores_broken_pipe() {
        let mut buffer = Vec::new();
        write_raw_to(&mut buffer, "plain").unwrap();
        assert_eq!(buffer, b"plain\n");

        buffer.clear();
        write_raw_to(&mut buffer, "already-terminated\n").unwrap();
        assert_eq!(buffer, b"already-terminated\n");

        let mut broken = FailingWriter(ErrorKind::BrokenPipe);
        assert!(write_raw_to(&mut broken, "ignored").is_ok());

        let mut denied = FailingWriter(ErrorKind::PermissionDenied);
        let error = write_raw_to(&mut denied, "propagated").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }
}
