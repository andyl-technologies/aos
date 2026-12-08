//! Terminal and plain-text progress reporters backed by [`Printer`].

use std::io::IsTerminal;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};

use super::format::format_bytes;
use super::printer::{OutputMode, Printer, ProgressMode};

const PLAIN_PROGRESS_INTERVAL: Duration = Duration::from_secs(30);
const PLAIN_PROGRESS_PERCENT_STEP: u64 = 10;
const PROGRESS_TICK_INTERVAL: Duration = Duration::from_millis(80);
pub(super) const SPINNER_TICKS: &[&str] =
    &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✓"];
const ACTIVITY_TEMPLATE: &str = "{spinner:.cyan} {wide_msg} {elapsed}";
const ITEM_TEMPLATE: &str =
    "{spinner:.cyan} {msg:32!} [{wide_bar:.cyan/dim}] {pos}/{len} ETA {eta}";
const TRANSFER_TEMPLATE: &str = "{spinner:.cyan} {msg:32!} [{wide_bar:.cyan/dim}] \
     {binary_bytes}/{binary_total_bytes} {percent:>3}% {binary_bytes_per_sec} ETA {eta}";
const STREAM_TEMPLATE: &str =
    "{spinner:.cyan} {msg:48!} {binary_bytes} {binary_bytes_per_sec} {elapsed}";

/// Reports an operation whose total work is not measurable in advance.
pub struct ActivityProgress {
    printer: Printer,
    progress: ProgressBar,
    pub(super) attached: bool,
    started: Instant,
}

impl ActivityProgress {
    pub(super) fn new(printer: Printer, action: &str) -> Self {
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
    pub(super) attached: bool,
    plain: Option<Mutex<u64>>,
}

impl ItemProgress {
    pub(super) fn new(printer: Printer, action: &str, total_items: u64) -> Self {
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
    pub(super) inner: Arc<TransferProgressInner>,
}

pub(super) struct TransferProgressInner {
    printer: Printer,
    action: Mutex<String>,
    total_bytes: AtomicU64,
    pub(super) progress: ProgressBar,
    pub(super) attached: bool,
    plain: Option<Mutex<PlainProgressState>>,
    started: Instant,
    renderer: ProgressRenderer,
}

impl TransferProgress {
    pub(super) fn new(printer: Printer, action: &str, total_bytes: u64) -> Self {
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

pub(super) fn activity_style() -> ProgressStyle {
    ProgressStyle::with_template(ACTIVITY_TEMPLATE)
        .unwrap_or_else(|_| ProgressStyle::default_spinner())
        .tick_strings(SPINNER_TICKS)
}

pub(super) fn item_style() -> ProgressStyle {
    ProgressStyle::with_template(ITEM_TEMPLATE)
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .tick_strings(SPINNER_TICKS)
        .progress_chars("━━ ")
}

pub(super) fn transfer_style(total_bytes: u64) -> ProgressStyle {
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
