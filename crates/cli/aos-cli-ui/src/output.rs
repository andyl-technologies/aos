//! Terminal output handling for the `aos` CLI.
//!
//! All user-facing text flows through a [`Printer`], which maps the
//! `--verbose`, `--quiet`, and `--json` flags onto an [`OutputMode`] and
//! enforces two invariants consistently across every subcommand:
//!
//! - Human-readable text (info, warnings, steps, headers) goes to
//!   **stderr**, so stdout stays reserved for machine-readable data
//!   such as store paths and JSON.
//! - Quiet and JSON modes suppress decorative output; errors are always
//!   surfaced (as a JSON object in JSON mode).
//!
//! Long-running work is created through [`Printer::activity`] and
//! [`Printer::transfer`] or [`Printer::items`], which apply the same
//! output-mode contract.

use console::{Style, measure_text_width};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use serde::Serialize;
use std::fmt::Display;
use std::io::{self, ErrorKind, IsTerminal, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PLAIN_PROGRESS_INTERVAL: Duration = Duration::from_secs(30);
const PLAIN_PROGRESS_PERCENT_STEP: u64 = 10;
const PROGRESS_TICK_INTERVAL: Duration = Duration::from_millis(80);
const SPINNER_TICKS: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✓"];
const ACTIVITY_TEMPLATE: &str = "{spinner:.cyan} {wide_msg} {elapsed}";
const ITEM_TEMPLATE: &str =
    "{spinner:.cyan} {msg:32!} [{wide_bar:.cyan/dim}] {pos}/{len} ETA {eta}";
const TRANSFER_TEMPLATE: &str = "{spinner:.cyan} {msg:32!} [{wide_bar:.cyan/dim}] \
     {binary_bytes}/{binary_total_bytes} {percent:>3}% {binary_bytes_per_sec} ETA {eta}";
const STREAM_TEMPLATE: &str =
    "{spinner:.cyan} {msg:48!} {binary_bytes} {binary_bytes_per_sec} {elapsed}";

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
    mode: OutputMode,
    progress_mode: ProgressMode,
    progress: Arc<MultiProgress>,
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

    // ------------------------------------------------------------------
    // Text helpers — all go to stderr so that stdout is reserved for
    // machine-readable data (store paths, JSON).
    // ------------------------------------------------------------------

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
    /// performs no JSON reserialization and appends one newline only when the
    /// supplied text does not already end with one.
    pub fn raw(&self, value: &str) {
        print!("{value}");
        if !value.ends_with('\n') {
            println!();
        }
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
        for line in format_table(headers, rows, &self.style_bold) {
            self.write_human(line);
        }
    }

    /// Writes one stable human-readable line without corrupting active bars.
    fn write_human(&self, line: impl Display) {
        let line = line.to_string();
        self.progress.suspend(|| eprintln!("{line}"));
    }
}

fn write_stdout_line(line: &str) -> io::Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    match handle.write_all(line.as_bytes()).and_then(|()| handle.write_all(b"\n")) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

fn format_table(headers: &[&str], rows: &[Vec<String>], header_style: &Style) -> Vec<String> {
    let column_count = headers
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0));
    if column_count == 0 {
        return Vec::new();
    }

    let mut widths = vec![0usize; column_count];
    for (idx, header) in headers.iter().enumerate() {
        widths[idx] = widths[idx].max(measure_text_width(header));
    }
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(measure_text_width(cell));
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + usize::from(!headers.is_empty()));
    if !headers.is_empty() {
        let header_line = format_table_row(
            headers.iter().copied(),
            &widths,
            Some(header_style),
        );
        lines.push(header_line);
    }
    for row in rows {
        lines.push(format_table_row(row.iter().map(String::as_str), &widths, None));
    }
    lines
}

fn format_table_row<'a>(
    cells: impl Iterator<Item = &'a str>,
    widths: &[usize],
    style: Option<&Style>,
) -> String {
    let collected: Vec<&'a str> = cells.collect();
    let mut line = String::new();
    for (idx, width) in widths.iter().enumerate() {
        let cell = collected.get(idx).copied().unwrap_or("");
        if idx > 0 {
            line.push_str("  ");
        }
        let rendered = match style {
            Some(s) => s.apply_to(cell).to_string(),
            None => cell.to_string(),
        };
        line.push_str(&rendered);
        if idx + 1 < widths.len() {
            let padding = width.saturating_sub(measure_text_width(cell));
            for _ in 0..padding {
                line.push(' ');
            }
        }
    }
    line
}

/// Reports an operation whose total work is not measurable in advance.
pub struct ActivityProgress {
    printer: Printer,
    progress: ProgressBar,
    attached: bool,
    started: Instant,
}

impl ActivityProgress {
    fn new(printer: Printer, action: &str) -> Self {
        let renderer = progress_renderer(&printer);
        let (progress, attached) = match renderer {
            ProgressRenderer::Tty => {
                let pb = printer.progress.add(ProgressBar::new_spinner());
                pb.set_style(activity_style());
                pb.set_message(action.to_string());
                pb.enable_steady_tick(PROGRESS_TICK_INTERVAL);
                (pb, true)
            }
            ProgressRenderer::Plain => {
                let pb = ProgressBar::hidden();
                printer.info(action);
                (pb, false)
            }
            ProgressRenderer::Hidden => (ProgressBar::hidden(), false),
        };
        Self {
            printer,
            progress,
            attached,
            started: Instant::now(),
        }
    }

    /// Clears the activity after successful completion.
    pub fn finish(self) {
        self.progress.finish_and_clear();
    }

    /// Clears the activity after successful completion.
    ///
    /// This spelling matches `indicatif` and keeps call sites concise while
    /// they migrate to the printer-owned renderer.
    pub fn finish_and_clear(self) {
        self.finish();
    }

    /// Changes the activity label without starting a second indicator.
    pub fn phase(&self, action: &str) {
        self.progress.set_message(action.to_string());
        if matches!(progress_renderer(&self.printer), ProgressRenderer::Plain) {
            self.printer.info(action);
        }
    }

    /// Emits a warning without corrupting an active terminal spinner.
    pub fn warning(&self, message: &str) {
        self.printer.warning(message);
    }

    /// Returns the wall-clock duration since reporting began.
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

impl Drop for ActivityProgress {
    fn drop(&mut self) {
        self.progress.finish_and_clear();
        if self.attached {
            self.printer.progress.remove(&self.progress);
        }
    }
}

/// Reports progress through a known number of discrete items.
pub struct ItemProgress {
    printer: Printer,
    action: String,
    total_items: u64,
    progress: ProgressBar,
    attached: bool,
    plain: Option<Mutex<u64>>,
}

impl ItemProgress {
    fn new(printer: Printer, action: &str, total_items: u64) -> Self {
        let renderer = progress_renderer(&printer);
        let (progress, attached, plain) = match renderer {
            ProgressRenderer::Tty => {
                let pb = printer.progress.add(ProgressBar::new(total_items));
                pb.set_style(item_style());
                pb.set_message(action.to_string());
                pb.enable_steady_tick(PROGRESS_TICK_INTERVAL);
                (pb, true, None)
            }
            ProgressRenderer::Plain => {
                let pb = ProgressBar::hidden();
                pb.set_length(total_items);
                printer.info(&format!("{action} ({total_items} items)"));
                (pb, false, Some(Mutex::new(0)))
            }
            ProgressRenderer::Hidden => {
                let pb = ProgressBar::hidden();
                pb.set_length(total_items);
                (pb, false, None)
            }
        };
        Self {
            printer,
            action: action.to_string(),
            total_items,
            progress,
            attached,
            plain,
        }
    }

    /// Advances the operation by `items` completed items.
    pub fn inc(&self, items: u64) {
        self.progress.inc(items);
        let Some(last_bucket) = &self.plain else {
            return;
        };
        let Ok(mut last_bucket) = last_bucket.lock() else {
            return;
        };
        let completed = self.progress.position().min(self.total_items);
        let percent = completed
            .saturating_mul(100)
            .checked_div(self.total_items)
            .unwrap_or(100);
        let bucket = percent / PLAIN_PROGRESS_PERCENT_STEP;
        if bucket <= *last_bucket {
            return;
        }
        *last_bucket = bucket;
        self.printer.info(&format!(
            "{}: {}/{} ({}%)",
            self.action,
            completed,
            self.total_items,
            percent.min(100)
        ));
    }

    /// Clears dynamic output after a successful operation.
    pub fn finish(&self) {
        self.progress.finish_and_clear();
    }

    /// Clears dynamic output after a successful operation.
    pub fn finish_and_clear(&self) {
        self.finish();
    }
}

impl Drop for ItemProgress {
    fn drop(&mut self) {
        self.progress.finish_and_clear();
        if self.attached {
            self.printer.progress.remove(&self.progress);
        }
    }
}

#[derive(Debug)]
struct PlainProgressState {
    last_emit: Instant,
    last_percent_bucket: u64,
}

/// Reports the lifecycle of one byte-oriented transfer.
///
/// A reporter may render as an updating terminal line, stable log lines, or
/// no output according to its parent [`Printer`]. Clones share one counter and
/// terminal line so concurrent workers can report an aggregate transfer.
/// Dropping the final handle clears the line; callers should still use
/// [`finish`](Self::finish) or [`abandon`](Self::abandon) after every worker
/// has stopped to communicate the terminal state explicitly.
#[derive(Clone)]
pub struct TransferProgress {
    inner: Arc<TransferProgressInner>,
}

struct TransferProgressInner {
    printer: Printer,
    action: Mutex<String>,
    total_bytes: AtomicU64,
    progress: ProgressBar,
    attached: bool,
    plain: Option<Mutex<PlainProgressState>>,
    started: Instant,
    renderer: ProgressRenderer,
}

impl TransferProgress {
    fn new(printer: Printer, action: &str, total_bytes: u64) -> Self {
        let renderer = progress_renderer(&printer);
        let (progress, attached, plain) = match renderer {
            ProgressRenderer::Tty => {
                let pb = if total_bytes == 0 {
                    printer.progress.add(ProgressBar::new_spinner())
                } else {
                    printer.progress.add(ProgressBar::new(total_bytes))
                };
                pb.set_style(transfer_style(total_bytes));
                pb.set_message(action.to_string());
                pb.enable_steady_tick(PROGRESS_TICK_INTERVAL);
                (pb, true, None)
            }
            ProgressRenderer::Plain => {
                let pb = ProgressBar::hidden();
                if total_bytes > 0 {
                    pb.set_length(total_bytes);
                }
                if total_bytes == 0 {
                    printer.info(action);
                } else {
                    printer.info(&format!("{action} ({})", format_bytes(total_bytes)));
                }
                (
                    pb,
                    false,
                    Some(Mutex::new(PlainProgressState {
                        last_emit: Instant::now(),
                        last_percent_bucket: 0,
                    })),
                )
            }
            ProgressRenderer::Hidden => {
                let pb = ProgressBar::hidden();
                if total_bytes > 0 {
                    pb.set_length(total_bytes);
                }
                (pb, false, None)
            }
        };
        Self {
            inner: Arc::new(TransferProgressInner {
                printer,
                action: Mutex::new(action.to_string()),
                total_bytes: AtomicU64::new(total_bytes),
                progress,
                attached,
                plain,
                started: Instant::now(),
                renderer,
            }),
        }
    }

    /// Resumes byte-oriented reporting without resetting the byte counter.
    pub fn phase(&self, action: &str) {
        self.inner.progress.set_style(transfer_style(
            self.inner.total_bytes.load(Ordering::Relaxed),
        ));
        self.set_phase_label(action);
    }

    /// Reports local processing without a transfer rate or byte-based ETA.
    ///
    /// The byte counter is retained so a later call to [`phase`](Self::phase)
    /// can resume reporting downloads on the same line.
    pub fn activity_phase(&self, action: &str) {
        self.inner.progress.set_style(activity_style());
        self.set_phase_label(action);
    }

    fn set_phase_label(&self, action: &str) {
        if let Ok(mut current) = self.inner.action.lock() {
            current.clear();
            current.push_str(action);
        }
        self.inner.progress.set_message(action.to_string());
        if self.inner.plain.is_some() {
            self.inner.printer.info(action);
        }
    }

    /// Changes the expected byte total, including from initially unknown.
    pub fn set_total(&self, total_bytes: u64) {
        self.inner.total_bytes.store(total_bytes, Ordering::Relaxed);
        if total_bytes == 0 {
            self.inner.progress.unset_length();
        } else {
            self.inner.progress.set_length(total_bytes);
            if self.inner.progress.position() > total_bytes {
                self.inner.progress.set_position(total_bytes);
            }
        }
        if matches!(self.inner.renderer, ProgressRenderer::Tty) {
            self.inner.progress.set_style(transfer_style(total_bytes));
        }
        if let Some(plain) = &self.inner.plain {
            if let Ok(mut state) = plain.lock() {
                state.last_percent_bucket = 0;
                state.last_emit = Instant::now();
            }
            if total_bytes > 0 {
                self.inner.printer.info(&format!(
                    "{} ({})",
                    self.action(),
                    format_bytes(total_bytes)
                ));
            }
        }
    }

    /// Sets the number of bytes already completed.
    pub fn set_position(&self, bytes: u64) {
        let total_bytes = self.inner.total_bytes.load(Ordering::Relaxed);
        let position = if total_bytes == 0 {
            bytes
        } else {
            bytes.min(total_bytes)
        };
        self.inner.progress.set_position(position);
        self.maybe_emit_plain(bytes);
    }

    /// Advances the operation by `bytes` bytes.
    pub fn inc(&self, bytes: u64) {
        self.inner.progress.inc(bytes);
        self.maybe_emit_plain(self.inner.progress.position());
    }

    /// Emits a warning without corrupting an active terminal progress line.
    pub fn warning(&self, message: &str) {
        self.inner.printer.warning(message);
    }

    /// Clears dynamic output after a successful operation.
    pub fn finish(&self) {
        self.inner.progress.finish_and_clear();
    }

    /// Clears dynamic output and emits a stable interruption or failure note.
    pub fn abandon(&self, message: &str) {
        self.inner.progress.finish_and_clear();
        self.inner.printer.warning(message);
    }

    /// Returns the wall-clock duration since reporting began.
    pub fn elapsed(&self) -> Duration {
        self.inner.started.elapsed()
    }

    /// Returns the number of bytes reported so far.
    pub fn position(&self) -> u64 {
        self.inner.progress.position()
    }

    fn maybe_emit_plain(&self, bytes: u64) {
        let Some(plain) = &self.inner.plain else {
            return;
        };
        let Ok(mut state) = plain.lock() else {
            return;
        };
        let total_bytes = self.inner.total_bytes.load(Ordering::Relaxed);
        let percent = bytes
            .saturating_mul(100)
            .checked_div(total_bytes)
            .unwrap_or(0);
        let bucket = percent / PLAIN_PROGRESS_PERCENT_STEP;
        let now = Instant::now();
        if bucket <= state.last_percent_bucket
            && now.duration_since(state.last_emit) < PLAIN_PROGRESS_INTERVAL
        {
            return;
        }
        state.last_percent_bucket = bucket;
        state.last_emit = now;
        if total_bytes == 0 {
            self.inner.printer.info(&format!(
                "{}: {} transferred",
                self.action(),
                format_bytes(bytes)
            ));
        } else {
            self.inner.printer.info(&format!(
                "{}: {}/{} ({}%)",
                self.action(),
                format_bytes(bytes.min(total_bytes)),
                format_bytes(total_bytes),
                percent.min(100),
            ));
        }
    }

    fn action(&self) -> String {
        self.inner
            .action
            .lock()
            .map(|action| action.clone())
            .unwrap_or_else(|_| "Transfer".to_string())
    }
}

impl Drop for TransferProgressInner {
    fn drop(&mut self) {
        self.progress.finish_and_clear();
        if self.attached {
            self.printer.progress.remove(&self.progress);
        }
    }
}

#[derive(Clone, Copy)]
enum ProgressRenderer {
    Tty,
    Plain,
    Hidden,
}

fn progress_renderer(printer: &Printer) -> ProgressRenderer {
    match (printer.mode, printer.progress_mode) {
        (OutputMode::Quiet | OutputMode::Json, _) | (_, ProgressMode::Off) => {
            ProgressRenderer::Hidden
        }
        (_, ProgressMode::Tty) => ProgressRenderer::Tty,
        (_, ProgressMode::Plain) => ProgressRenderer::Plain,
        (_, ProgressMode::Auto) if std::io::stderr().is_terminal() => ProgressRenderer::Tty,
        _ => ProgressRenderer::Plain,
    }
}

fn activity_style() -> ProgressStyle {
    ProgressStyle::with_template(ACTIVITY_TEMPLATE)
        .unwrap_or_else(|_| ProgressStyle::default_spinner())
        .tick_strings(SPINNER_TICKS)
}

fn item_style() -> ProgressStyle {
    ProgressStyle::with_template(ITEM_TEMPLATE)
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .tick_strings(SPINNER_TICKS)
        .progress_chars("━━ ")
}

fn transfer_style(total_bytes: u64) -> ProgressStyle {
    let template = if total_bytes == 0 {
        STREAM_TEMPLATE
    } else {
        TRANSFER_TEMPLATE
    };
    ProgressStyle::with_template(template)
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .tick_strings(SPINNER_TICKS)
        .progress_chars("━━ ")
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
#[must_use]
pub fn format_size(bytes: u64) -> String {
    format_bytes(bytes)
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut divisor: u128 = 1024;
    let mut unit = 1;
    let bytes128 = u128::from(bytes);
    while unit + 1 < UNITS.len() && bytes128 >= divisor * 1024 {
        divisor *= 1024;
        unit += 1;
    }
    let scaled_tenths = (bytes128 * 10 + divisor / 2) / divisor;
    let whole = scaled_tenths / 10;
    let tenths = scaled_tenths % 10;
    format!("{whole}.{tenths} {}", UNITS[unit])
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

impl aos_transfer::progress::ProgressSink for TransferProgress {
    fn phase(&self, label: &str) {
        TransferProgress::phase(self, label);
    }

    fn activity_phase(&self, label: &str) {
        TransferProgress::activity_phase(self, label);
    }

    fn set_total(&self, bytes: u64) {
        TransferProgress::set_total(self, bytes);
    }

    fn set_position(&self, bytes: u64) {
        TransferProgress::set_position(self, bytes);
    }

    fn inc(&self, bytes: u64) {
        TransferProgress::inc(self, bytes);
    }

    fn warning(&self, message: &str) {
        TransferProgress::warning(self, message);
    }

    fn finish(&self) {
        TransferProgress::finish(self);
    }

    fn abandon(&self, message: &str) {
        TransferProgress::abandon(self, message);
    }

    fn elapsed(&self) -> Duration {
        TransferProgress::elapsed(self)
    }

    fn position(&self) -> u64 {
        TransferProgress::position(self)
    }
}

impl From<TransferProgress> for aos_transfer::progress::TransferProgress {
    fn from(progress: TransferProgress) -> Self {
        Self::new(progress)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test failures are intentional panic signals"
)]
mod tests {
    use super::*;
    use indicatif::ProgressDrawTarget;

    #[derive(Clone, Debug, Default)]
    struct CapturedTerminal(Arc<Mutex<String>>);

    impl indicatif::TermLike for CapturedTerminal {
        fn width(&self) -> u16 {
            160
        }

        fn move_cursor_up(&self, _: usize) -> std::io::Result<()> {
            Ok(())
        }

        fn move_cursor_down(&self, _: usize) -> std::io::Result<()> {
            Ok(())
        }

        fn move_cursor_right(&self, _: usize) -> std::io::Result<()> {
            Ok(())
        }

        fn move_cursor_left(&self, _: usize) -> std::io::Result<()> {
            Ok(())
        }

        fn write_line(&self, text: &str) -> std::io::Result<()> {
            self.write_str(text)
        }

        fn write_str(&self, text: &str) -> std::io::Result<()> {
            self.0.lock().unwrap().push_str(text);
            Ok(())
        }

        fn clear_line(&self) -> std::io::Result<()> {
            Ok(())
        }

        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn local_processing_hides_transfer_metrics_and_downloads_restore_them() {
        for total in [0, 4096] {
            let terminal = CapturedTerminal::default();
            let printer = Printer::new(0, false, false).with_progress_mode(ProgressMode::Tty);
            printer
                .progress
                .set_draw_target(ProgressDrawTarget::term_like(Box::new(terminal.clone())));
            let rendered = printer.transfer("Downloading", total);
            rendered.inner.progress.disable_steady_tick();
            let progress: aos_transfer::progress::TransferProgress = rendered.clone().into();
            progress.inc(1024);
            rendered.inner.progress.tick();
            assert!(terminal.0.lock().unwrap().contains("/s"));

            terminal.0.lock().unwrap().clear();
            progress.activity_phase("Installing registry catalog");
            rendered.inner.progress.tick();
            let processing = terminal.0.lock().unwrap().clone();
            assert!(processing.contains("Installing registry catalog"));
            assert!(!processing.contains("/s"));
            assert!(!processing.contains("ETA"));
            assert_eq!(progress.position(), 1024);

            terminal.0.lock().unwrap().clear();
            progress.phase("Downloading more objects");
            rendered.inner.progress.tick();
            assert!(terminal.0.lock().unwrap().contains("/s"));
            assert_eq!(progress.position(), 1024);
        }
    }

    #[test]
    fn every_progress_kind_uses_the_shared_spinner() {
        for style in [
            activity_style(),
            item_style(),
            transfer_style(0),
            transfer_style(1),
        ] {
            assert_eq!(style.get_tick_str(0), SPINNER_TICKS[0]);
            assert_eq!(style.get_final_tick_str(), "✓");
        }
    }

    #[test]
    fn byte_format_uses_binary_units() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
    }

    #[test]
    fn unknown_transfer_counts_bytes_across_clones() {
        let printer = Printer::new(0, true, false);
        let progress = aos_transfer::progress::TransferObserver::transfer(&printer, "test", 0);
        let worker = progress.clone();

        progress.inc(512);
        worker.inc(1024);

        assert_eq!(progress.position(), 1536);
    }

    #[test]
    fn adding_a_total_clamps_an_unknown_transfer() {
        let progress = Printer::new(0, true, false).transfer("test", 0);
        progress.set_position(2048);

        progress.set_total(1024);

        assert_eq!(progress.position(), 1024);
    }

    #[test]
    fn hidden_progress_does_not_attach_to_multi_progress() {
        let printer = Printer::new(0, true, false);
        let activity = printer.activity("hidden");
        assert!(!activity.attached);
        let items = printer.items("hidden", 5);
        assert!(!items.attached);
        let transfer = printer.transfer("hidden", 100);
        assert!(!transfer.inner.attached);
    }

    #[test]
    fn table_aligns_multibyte_utf8_cells_by_display_width() {
        let style = Style::new();
        let lines = format_table(
            &["Name", "Status"],
            &[
                vec!["café".to_string(), "ok".to_string()],
                vec!["plain".to_string(), "ready".to_string()],
            ],
            &style,
        );
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "Name   Status");
        assert_eq!(lines[1], "café   ok");
        assert_eq!(lines[2], "plain  ready");
    }

    #[test]
    fn format_size_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1024), "1.0 KiB");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(2048), "2.0 KiB");
        assert_eq!(format_size(1_048_576), "1.0 MiB");
        assert_eq!(format_size(3_300_000), "3.1 MiB");
        assert_eq!(format_size(14_893_056), "14.2 MiB");
        assert_eq!(format_size(1_073_741_824), "1.0 GiB");
        assert_eq!(format_size(2_147_483_648), "2.0 GiB");
        assert_eq!(format_size(2_684_354_560), "2.5 GiB");
    }
}
