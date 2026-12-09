//! Diagnostic control-boundary and runtime-determinism trace retention tests.

use super::*;

struct TraceRetentionFixture {
    directory: tempfile::TempDir,
    prepared: QemuPreparedRunDirectory,
}

impl TraceRetentionFixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        std::fs::File::create(directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
        let mut prepared = open_prepared_run_directory_for_test(directory.path())?;
        prepared.child_credentials = Some(QemuChildCredentials {
            user_id: rustix::process::geteuid().as_raw(),
            group_id: rustix::process::getegid().as_raw(),
        });

        Ok(Self {
            directory,
            prepared,
        })
    }

    fn trace_path(&self) -> std::path::PathBuf {
        self.directory
            .path()
            .join(crate::QEMU_RR_CONTROL_BOUNDARY_TRACE_FILE_NAME)
    }

    fn runtime_trace_path(&self) -> std::path::PathBuf {
        self.directory
            .path()
            .join(crate::QEMU_RUNTIME_DETERMINISM_TRACE_FILE_NAME)
    }
}

fn write_sparse_trace(path: &std::path::Path, bytes: u64) -> Result<(), Box<dyn Error>> {
    let mut trace = std::fs::OpenOptions::new().write(true).open(path)?;
    trace.set_len(bytes)?;
    trace.seek(SeekFrom::Start(bytes - 1))?;
    trace.write_all(b"\n")?;
    Ok(())
}

#[test]
fn retained_control_boundary_trace_accepts_only_the_prepared_inode() -> Result<(), Box<dyn Error>> {
    let fixture = TraceRetentionFixture::new()?;
    fixture.prepared.prepare_rr_control_boundary_trace()?;
    std::fs::write(fixture.trace_path(), b"phase=request request=1\n")?;
    assert_eq!(
        fixture
            .prepared
            .retain_rr_control_boundary_trace_after_reap()?,
        "phase=request request=1\n"
    );

    std::fs::remove_file(fixture.trace_path())?;
    std::fs::write(fixture.trace_path(), b"phase=request request=2\n")?;
    std::fs::set_permissions(fixture.trace_path(), std::fs::Permissions::from_mode(0o600))?;
    assert!(matches!(
        fixture
            .prepared
            .retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceChanged { .. })
    ));
    Ok(())
}

#[test]
fn streamed_control_boundary_trace_hashes_all_rows_and_retains_only_the_tail()
-> Result<(), Box<dyn Error>> {
    let fixture = TraceRetentionFixture::new()?;
    fixture.prepared.prepare_rr_control_boundary_trace()?;
    let row = "crucible_sim_rr_control_boundary phase=request request=1 ack=0 complete=0 token=0x0 state=2\n";
    let trace = row.repeat(50_000);
    std::fs::write(fixture.trace_path(), &trace)?;
    assert!(u64::try_from(trace.len())? > MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_BYTES);

    assert!(matches!(
        fixture
            .prepared
            .retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceLength { .. })
    ));
    let summary = fixture
        .prepared
        .summarize_rr_control_boundary_trace_after_reap()?;
    let (header, tail) = summary.split_once('\n').ok_or("missing RR summary tail")?;
    let digest = sha2::Sha256::digest(trace.as_bytes());
    assert_eq!(
        header,
        format!(
            "bytes={} sha256={digest:x} rows=50000 tail_rows=32 omitted_rows=49968",
            trace.len()
        )
    );
    assert_eq!(tail.lines().count(), 32);
    assert!(tail.lines().all(|retained| retained == row.trim_end()));
    Ok(())
}

#[test]
fn streamed_control_boundary_trace_rejects_replacement_malformed_and_oversize()
-> Result<(), Box<dyn Error>> {
    let fixture = TraceRetentionFixture::new()?;
    fixture.prepared.prepare_rr_control_boundary_trace()?;
    std::fs::write(
        fixture.trace_path(),
        b"crucible_sim_rr_control_boundary phase=request request=x ack=0 complete=0 token=0x0 state=2\n",
    )?;
    assert!(matches!(
        fixture
            .prepared
            .summarize_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceMalformed { line: 1, .. })
    ));

    std::fs::write(
        fixture.trace_path(),
        b"crucible_sim_rr_control_boundary phase=request request=1 ack=0 complete=0 token=0x0 state=2",
    )?;
    assert!(matches!(
        fixture
            .prepared
            .summarize_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceMalformed { line: 1, .. })
    ));

    let replaced = fixture.trace_path().with_extension("replaced");
    std::fs::rename(fixture.trace_path(), replaced)?;
    std::fs::write(
        fixture.trace_path(),
        b"crucible_sim_rr_control_boundary phase=request request=1 ack=0 complete=0 token=0x0 state=2\n",
    )?;
    std::fs::set_permissions(fixture.trace_path(), std::fs::Permissions::from_mode(0o600))?;
    assert!(matches!(
        fixture
            .prepared
            .summarize_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceChanged { .. })
    ));

    let oversized = TraceRetentionFixture::new()?;
    oversized.prepared.prepare_rr_control_boundary_trace()?;
    write_sparse_trace(&oversized.trace_path(), 32 * 1024 * 1024 + 1)?;
    assert!(matches!(
        oversized
            .prepared
            .summarize_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceLength { .. })
    ));
    Ok(())
}

#[test]
fn streamed_control_trace_retains_delivery_only_and_mixed_late_rows() -> Result<(), Box<dyn Error>>
{
    let fixture = TraceRetentionFixture::new()?;
    fixture.prepared.prepare_rr_control_boundary_trace()?;
    let boundary = "crucible_sim_rr_control_boundary phase=request request=1 ack=0 complete=0 token=0x0 state=2\n";
    let delivery = "crucible_sim_rr_control_delivery phase=registered-return request=4432 ack=4432 complete=4432 rr_token=0x0 token=0x0 deferred=0 state=2 runstate=4 owner=4432 pid=12\n";

    for trace in [
        delivery.to_owned(),
        format!("{}{delivery}", boundary.repeat(40)),
    ] {
        std::fs::write(fixture.trace_path(), &trace)?;
        let summary = fixture
            .prepared
            .summarize_rr_control_boundary_trace_after_reap()?;
        assert_eq!(summary.lines().last(), Some(delivery.trim_end()));
        assert!(summary.lines().skip(1).count() <= 32);
    }
    for trace in [
        delivery.trim_end().to_owned(),
        delivery.replace("control_delivery", "control_unknown"),
        delivery.replace("ack=4432", "ack=18446744073709551616"),
        delivery.replace("pid=12", &format!("pid={}", "1".repeat(512))),
    ] {
        std::fs::write(fixture.trace_path(), trace)?;
        assert!(matches!(
            fixture
                .prepared
                .summarize_rr_control_boundary_trace_after_reap(),
            Err(QemuSpawnError::DiagnosticTraceMalformed { line: 1, .. })
        ));
    }
    // Canonical receipts keep their original seven-field format.
    assert!(crate::parse_qemu_rr_control_boundary_trace(delivery).is_err());
    Ok(())
}

#[test]
fn retained_runtime_trace_accepts_only_its_prepared_inode() -> Result<(), Box<dyn Error>> {
    let trace = "crucible_sim_determinism_timer seq=1 timer=3 list=1 scope=global owner=rr expire_ps=10 current_ps=10 raw=80\n";
    let fixture = TraceRetentionFixture::new()?;
    fixture.prepared.prepare_runtime_determinism_trace()?;
    std::fs::write(fixture.runtime_trace_path(), trace)?;
    let retained = fixture
        .prepared
        .retain_runtime_determinism_trace_after_reap()?;
    assert_eq!(retained, trace);
    assert_eq!(
        crate::parse_qemu_runtime_determinism_trace(&retained)?.len(),
        1
    );

    let replaced_trace = fixture.runtime_trace_path().with_extension("retained");
    std::fs::rename(fixture.runtime_trace_path(), replaced_trace)?;
    std::fs::write(fixture.runtime_trace_path(), b"replacement\n")?;
    std::fs::set_permissions(
        fixture.runtime_trace_path(),
        std::fs::Permissions::from_mode(0o600),
    )?;
    assert!(matches!(
        fixture
            .prepared
            .retain_runtime_determinism_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceChanged { .. })
    ));
    Ok(())
}

#[test]
fn streamed_runtime_trace_rejects_replacement_oversize_and_partial_reads()
-> Result<(), Box<dyn Error>> {
    let trace = b"crucible_sim_determinism_timer seq=1 timer=3 list=1 scope=global owner=rr expire_ps=10 current_ps=10 raw=80\n";
    let fixture = TraceRetentionFixture::new()?;
    fixture.prepared.prepare_runtime_determinism_trace()?;
    std::fs::write(fixture.runtime_trace_path(), trace)?;

    let retained = fixture
        .prepared
        .inspect_runtime_determinism_trace_after_reap(u64::try_from(trace.len())?, |reader| {
            let mut bytes = Vec::new();
            reader
                .read_to_end(&mut bytes)
                .map_err(|source| QemuSpawnError::Io {
                    operation: "read pinned runtime trace",
                    source,
                })?;
            Ok::<_, QemuSpawnError>(bytes)
        })?;
    assert_eq!(retained, trace);

    let partial = fixture
        .prepared
        .inspect_runtime_determinism_trace_after_reap(u64::try_from(trace.len())?, |_reader| {
            Ok::<_, QemuSpawnError>(())
        });
    assert!(matches!(
        partial,
        Err(QemuSpawnError::DiagnosticTraceChanged { .. })
    ));

    let oversize = fixture
        .prepared
        .inspect_runtime_determinism_trace_after_reap(8, |_reader| Ok::<_, QemuSpawnError>(()));
    assert!(matches!(
        oversize,
        Err(QemuSpawnError::DiagnosticTraceLength { .. })
    ));

    let replaced = fixture
        .prepared
        .inspect_runtime_determinism_trace_after_reap(u64::try_from(trace.len())?, |reader| {
            let mut bytes = Vec::new();
            reader
                .read_to_end(&mut bytes)
                .map_err(|source| QemuSpawnError::Io {
                    operation: "read pinned runtime trace",
                    source,
                })?;
            std::fs::rename(
                fixture.runtime_trace_path(),
                fixture.runtime_trace_path().with_extension("prior"),
            )
            .map_err(|source| QemuSpawnError::Io {
                operation: "rename runtime trace",
                source,
            })?;
            std::fs::write(fixture.runtime_trace_path(), trace).map_err(|source| {
                QemuSpawnError::Io {
                    operation: "replace runtime trace",
                    source,
                }
            })?;
            std::fs::set_permissions(
                fixture.runtime_trace_path(),
                std::fs::Permissions::from_mode(0o600),
            )
            .map_err(|source| QemuSpawnError::Io {
                operation: "secure replacement runtime trace",
                source,
            })?;
            Ok::<_, QemuSpawnError>(bytes)
        });
    assert!(
        matches!(replaced, Err(QemuSpawnError::DiagnosticTraceChanged { .. })),
        "unexpected replacement verdict: {replaced:?}"
    );
    Ok(())
}

#[test]
fn retained_runtime_liveness_tail_bounds_an_oversized_authenticated_trace()
-> Result<(), Box<dyn Error>> {
    let fixture = TraceRetentionFixture::new()?;
    fixture.prepared.prepare_runtime_determinism_trace()?;
    let trace = (0..2_000)
        .map(|index| {
            format!("crucible_sim_main_loop_poll_ready generation={index} result=1 timeout_ns=-1\n")
        })
        .collect::<String>();
    std::fs::write(fixture.runtime_trace_path(), &trace)?;

    let retained = fixture
        .prepared
        .retain_runtime_liveness_trace_tail_after_reap()?;
    assert!(retained.starts_with(&format!(
        "trace_original_bytes={} trace_tail_truncated=true\n",
        trace.len()
    )));
    assert_eq!(retained.lines().count(), 513);
    assert!(!retained.contains("generation=0 result"));
    assert!(retained.contains("generation=1999 result"));

    let replaced_trace = fixture.runtime_trace_path().with_extension("tail-retained");
    std::fs::rename(fixture.runtime_trace_path(), replaced_trace)?;
    std::fs::write(fixture.runtime_trace_path(), b"replacement\n")?;
    std::fs::set_permissions(
        fixture.runtime_trace_path(),
        std::fs::Permissions::from_mode(0o600),
    )?;
    assert!(matches!(
        fixture
            .prepared
            .retain_runtime_liveness_trace_tail_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceChanged { .. })
    ));

    Ok(())
}

#[test]
fn retained_control_boundary_trace_rejects_unprepared_and_invalid_filesystem_state()
-> Result<(), Box<dyn Error>> {
    let unprepared = TraceRetentionFixture::new()?;
    assert!(
        unprepared
            .prepared
            .retain_rr_control_boundary_trace_after_reap()
            .is_err()
    );

    let empty = TraceRetentionFixture::new()?;
    empty.prepared.prepare_rr_control_boundary_trace()?;
    assert!(matches!(
        empty.prepared.retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceLength { actual: 0, .. })
    ));

    let linked = TraceRetentionFixture::new()?;
    linked.prepared.prepare_rr_control_boundary_trace()?;
    std::fs::write(linked.trace_path(), b"line\n")?;
    std::fs::hard_link(
        linked.trace_path(),
        linked.directory.path().join("second-link"),
    )?;
    assert!(matches!(
        linked
            .prepared
            .retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceMetadata { links: 2, .. })
    ));

    let wrong_mode = TraceRetentionFixture::new()?;
    wrong_mode.prepared.prepare_rr_control_boundary_trace()?;
    std::fs::write(wrong_mode.trace_path(), b"line\n")?;
    std::fs::set_permissions(
        wrong_mode.trace_path(),
        std::fs::Permissions::from_mode(0o644),
    )?;
    assert!(matches!(
        wrong_mode
            .prepared
            .retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceMetadata { mode: 0o644, .. })
    ));

    let symlinked = TraceRetentionFixture::new()?;
    symlinked.prepared.prepare_rr_control_boundary_trace()?;
    std::fs::remove_file(symlinked.trace_path())?;
    let target = symlinked.directory.path().join("trace-target");
    std::fs::write(&target, b"line\n")?;
    symlink(&target, symlinked.trace_path())?;
    assert!(
        symlinked
            .prepared
            .retain_rr_control_boundary_trace_after_reap()
            .is_err()
    );
    Ok(())
}

#[test]
fn retained_control_boundary_trace_enforces_content_and_aggregate_bounds()
-> Result<(), Box<dyn Error>> {
    let oversized = TraceRetentionFixture::new()?;
    oversized.prepared.prepare_rr_control_boundary_trace()?;
    std::fs::write(
        oversized.trace_path(),
        vec![b'x'; usize::try_from(MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_BYTES)? + 1],
    )?;
    assert!(matches!(
        oversized
            .prepared
            .retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceLength { .. })
    ));

    let runtime_above_prior_limit = TraceRetentionFixture::new()?;
    runtime_above_prior_limit
        .prepared
        .prepare_runtime_determinism_trace()?;
    let runtime_bytes = MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES / 2 + 1;
    write_sparse_trace(
        &runtime_above_prior_limit.runtime_trace_path(),
        runtime_bytes,
    )?;
    assert_eq!(
        runtime_above_prior_limit
            .prepared
            .retain_runtime_determinism_trace_after_reap()?
            .len(),
        usize::try_from(runtime_bytes)?
    );

    let runtime_oversized = TraceRetentionFixture::new()?;
    runtime_oversized
        .prepared
        .prepare_runtime_determinism_trace()?;
    write_sparse_trace(
        &runtime_oversized.runtime_trace_path(),
        MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES + 1,
    )?;
    assert!(matches!(
        runtime_oversized
            .prepared
            .retain_runtime_determinism_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceLength { .. })
    ));

    let too_many_lines = TraceRetentionFixture::new()?;
    too_many_lines
        .prepared
        .prepare_rr_control_boundary_trace()?;
    std::fs::write(
        too_many_lines.trace_path(),
        vec![b'\n'; MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_LINES + 1],
    )?;
    assert!(matches!(
        too_many_lines
            .prepared
            .retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceLines {
            actual,
            maximum: MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_LINES,
            ..
        }) if actual == MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_LINES + 1
    ));

    let runtime_above_rr_line_limit = TraceRetentionFixture::new()?;
    runtime_above_rr_line_limit
        .prepared
        .prepare_runtime_determinism_trace()?;
    let runtime_lines = vec![b'\n'; MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_LINES + 1];
    std::fs::write(
        runtime_above_rr_line_limit.runtime_trace_path(),
        &runtime_lines,
    )?;
    assert_eq!(
        runtime_above_rr_line_limit
            .prepared
            .retain_runtime_determinism_trace_after_reap()?
            .len(),
        runtime_lines.len()
    );

    let runtime_too_many_lines = TraceRetentionFixture::new()?;
    runtime_too_many_lines
        .prepared
        .prepare_runtime_determinism_trace()?;
    std::fs::write(
        runtime_too_many_lines.runtime_trace_path(),
        vec![b'\n'; MAXIMUM_RUNTIME_DETERMINISM_TRACE_LINES + 1],
    )?;
    assert!(matches!(
        runtime_too_many_lines
            .prepared
            .retain_runtime_determinism_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceLines {
            actual,
            maximum: MAXIMUM_RUNTIME_DETERMINISM_TRACE_LINES,
            ..
        }) if actual == MAXIMUM_RUNTIME_DETERMINISM_TRACE_LINES + 1
    ));

    let mut outside_admission = TraceRetentionFixture::new()?;
    outside_admission
        .prepared
        .prepare_rr_control_boundary_trace()?;
    std::fs::write(outside_admission.trace_path(), b"line\n")?;
    outside_admission.prepared.admitted_ceiling.2 = 1;
    assert!(matches!(
        outside_admission
            .prepared
            .retain_rr_control_boundary_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceExceedsAdmission { .. })
    ));

    let mut runtime_outside_admission = TraceRetentionFixture::new()?;
    runtime_outside_admission
        .prepared
        .prepare_runtime_determinism_trace()?;
    std::fs::write(
        runtime_outside_admission.runtime_trace_path(),
        b"runtime-row\n",
    )?;
    runtime_outside_admission.prepared.admitted_ceiling.2 = 1;
    assert!(matches!(
        runtime_outside_admission
            .prepared
            .retain_runtime_determinism_trace_after_reap(),
        Err(QemuSpawnError::DiagnosticTraceExceedsAdmission { .. })
    ));
    Ok(())
}
