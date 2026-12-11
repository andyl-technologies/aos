//! Unit tests for build events, log streaming, and handle view deduplication.

use super::events::{
    BuildEvent, BuildEventKind, LogTail, MAX_ERROR_LOG_TAIL_LINES, MAX_PENDING_LOG_BYTES,
    drain_log_records,
};
use super::manager::BuildHandle;

fn assert_sse_event(kind: BuildEventKind, event_type: &str) {
    let frame = BuildEvent { id: 7, kind }.to_sse();
    assert!(frame.starts_with("id: 7\n"));
    assert!(frame.contains(&format!("event: {event_type}\n")));
    assert!(frame.contains("data: "));
    assert!(frame.ends_with("\n\n"));
}

#[test]
fn sse_frames_cover_every_internal_build_activity_type() {
    assert_sse_event(
        BuildEventKind::Status {
            phase: "queued".into(),
            drv: "/nix/store/example.drv".into(),
        },
        "status",
    );
    assert_sse_event(
        BuildEventKind::Log {
            line: "building".into(),
        },
        "log",
    );
    assert_sse_event(
        BuildEventKind::Complete {
            success: true,
            outputs: vec!["/nix/store/out".into()],
            duration_secs: 3,
        },
        "complete",
    );
    assert_sse_event(
        BuildEventKind::Error {
            drv: "/nix/store/bad.drv".into(),
            exit_code: Some(42),
            log_tail: "failed".into(),
        },
        "error",
    );
    assert_sse_event(
        BuildEventKind::DaemonUnavailable {
            attempt: 2,
            max_attempts: 3,
            message: "daemon unavailable".into(),
        },
        "daemon-unavailable",
    );
    assert_sse_event(
        BuildEventKind::Drain {
            message: "server shutting down".into(),
        },
        "drain",
    );
}

#[test]
fn log_record_drain_splits_newlines_and_carriage_returns() {
    let mut pending = Vec::new();

    let first = drain_log_records(&mut pending, b"copying path\rbuilding");
    assert_eq!(first, vec!["copying path"]);
    assert_eq!(pending, b"building");

    let second = drain_log_records(&mut pending, b" package\nfinished\r\n");
    assert_eq!(second, vec!["building package", "finished"]);
    assert!(pending.is_empty());
}

#[test]
fn log_record_drain_flushes_large_records_without_delimiters() {
    let mut pending = Vec::new();
    let chunk = vec![b'x'; MAX_PENDING_LOG_BYTES];

    let records = drain_log_records(&mut pending, &chunk);

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].len(), MAX_PENDING_LOG_BYTES);
    assert!(pending.is_empty());
}

#[test]
fn log_tail_caps_lines_and_tracks_daemon_errors() {
    let mut tail = LogTail::default();
    tail.push("error connecting to daemon".to_string());
    for i in 0..80 {
        tail.push(format!("line {i}"));
    }
    assert!(tail.is_daemon_error());
    assert_eq!(tail.lines.len(), MAX_ERROR_LOG_TAIL_LINES);
    assert_eq!(tail.lines.front().map(String::as_str), Some("line 30"));
    assert_eq!(tail.lines.back().map(String::as_str), Some("line 79"));
}

#[test]
fn build_handle_tracks_multiple_requesting_views_and_late_joiners() {
    let handle = BuildHandle::new("/nix/store/demo.drv".into(), "view-a");
    assert!(handle.register_view("view-b").is_none());

    let views = handle.finish_and_take_views(vec!["/nix/store/out".into()]);
    assert_eq!(views, vec!["view-a".to_string(), "view-b".to_string()]);

    // Late-joining view C receives the completed closure immediately.
    assert_eq!(
        handle.register_view("view-c"),
        Some(vec!["/nix/store/out".to_string()])
    );
    // Re-registering an already-rooted view does not duplicate work.
    assert!(handle.register_view("view-a").is_none());
}
