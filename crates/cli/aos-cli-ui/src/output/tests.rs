//! Unit tests for CLI output formatting and progress rendering.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test failures are intentional panic signals"
)]

use std::sync::{Arc, Mutex};

use console::Style;
use indicatif::ProgressDrawTarget;

use super::format::{format_bytes, format_size, format_table};
use super::printer::{Printer, ProgressMode};
use super::progress::{SPINNER_TICKS, activity_style, item_style, transfer_style};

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
