//! Guarded QEMU setup-probe and image-tool subprocess execution.

use super::*;

pub(crate) fn guarded_qemu_process_command(
    executable: &str,
    args: &[String],
    envs: &[(&str, &str)],
) -> Command {
    let mut command = Command::new(executable);
    command
        .env_clear()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    for (key, value) in envs {
        command.env(key, value);
    }
    // The stage minimum is diagnostic-only and cannot escape the existing
    // witness opt-in. Invalid or noncanonical values leave stage notices off.
    if envs.contains(&("CRUCIBLE_CONTROL_CALLBACK_WITNESS", "1")) {
        const STAGE_MINIMUM: &str = "CRUCIBLE_CONTROL_CALLBACK_STAGE_MIN_TOKEN";
        if let Ok(minimum) = std::env::var(STAGE_MINIMUM)
            && minimum
                .parse::<u32>()
                .is_ok_and(|parsed| parsed.to_string() == minimum)
        {
            command.env(STAGE_MINIMUM, minimum);
        }
    }
    command
}

/// Runs the stopped QEMU setup probe through an admitted attempt contract.
///
/// The probe uses the exact descriptor-pinned launch directory and child
/// credentials of the eventual VM. Its input, lifetime, and two diagnostic
/// streams are bounded. A helper that cannot be synchronously reaped remains
/// owned by the returned error for transfer to the attempt resource owner.
pub(crate) fn run_guarded_qemu_setup_probe(
    launch: &QemuLaunchCommand,
    args: &[String],
    input: &[u8],
    maximum_output_bytes: usize,
    timeout: Duration,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
) -> Result<Output, QemuGuardedImagePreparationError> {
    let fail = |source| QemuGuardedImagePreparationError {
        source,
        child: None,
    };
    run_directory
        .validate_launch_basis(launch, process_contract)
        .and_then(|()| run_directory.revalidate())
        .map_err(fail)?;
    let overlay = run_directory
        .open_direct_root_overlay_for_probe()
        .and_then(|overlay| {
            overlay
                .map(|file| {
                    duplicate_cloexec_fd(file.as_raw_fd(), "pin read-only QEMU setup overlay")
                })
                .transpose()
        })
        .map_err(fail)?;
    let probe_args = image_launch::guarded_probe_args(
        args,
        overlay.is_some(),
        run_directory.path(),
        image_launch::qemu_supports_sandbox(launch.executable()),
    )
    .map_err(fail)?;
    let setup = GuardedSetupProbeCommand {
        args: &probe_args,
        root_overlay: overlay.as_ref(),
    };
    run_guarded_qemu_setup_probe_inner(
        launch,
        setup,
        input,
        maximum_output_bytes,
        timeout,
        run_directory,
        process_contract,
    )
}

pub(super) fn run_guarded_qemu_setup_probe_inner(
    launch: &QemuLaunchCommand,
    setup: GuardedSetupProbeCommand<'_>,
    input: &[u8],
    maximum_output_bytes: usize,
    timeout: Duration,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
) -> Result<Output, QemuGuardedImagePreparationError> {
    if let Err(source) = run_directory
        .validate_launch_basis(launch, process_contract)
        .and_then(|()| run_directory.revalidate())
    {
        return Err(QemuGuardedImagePreparationError {
            source,
            child: None,
        });
    }

    let deadline = HostSupervisionDeadline::start(timeout);
    let mut command = Command::new(launch.executable());
    command
        .env_clear()
        .args(setup.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let landlock_ruleset = install_guarded_helper_authority_with_probe_pin(
        &mut command,
        Path::new(launch.executable()),
        setup.args,
        run_directory,
        process_contract,
        setup.root_overlay.map(AsRawFd::as_raw_fd),
    )
    .map_err(|source| QemuGuardedImagePreparationError {
        source,
        child: None,
    })?;

    let spawn_result = process_parent::spawn_from_process_parent(command);
    drop(landlock_ruleset);
    let mut child = spawn_result.map_err(|source| QemuGuardedImagePreparationError {
        source: QemuSpawnError::Io {
            operation: "spawn guarded QEMU setup probe",
            source,
        },
        child: None,
    })?;
    let child_stdin = match child.stdin.take() {
        Some(stdin) => stdin,
        None => {
            return Err(cleanup_missing_guarded_probe_pipe(
                child,
                "open guarded QEMU probe stdin",
            ));
        }
    };
    let child_stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            return Err(cleanup_missing_guarded_probe_pipe(
                child,
                "open guarded QEMU probe stdout",
            ));
        }
    };
    let child_stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            return Err(cleanup_missing_guarded_probe_pipe(
                child,
                "open guarded QEMU probe stderr",
            ));
        }
    };

    if let Err(source) = nonblocking_probe_pipe(&child_stdin)
        .and_then(|()| nonblocking_probe_pipe(&child_stdout))
        .and_then(|()| nonblocking_probe_pipe(&child_stderr))
    {
        return Err(cleanup_failed_image_tool(QemuNodeChild::new(child), source));
    }

    let mut stdin = (!input.is_empty()).then_some(child_stdin);
    let mut stdout = child_stdout;
    let mut stderr = child_stderr;
    let mut written = 0;
    let mut stdout_capture = ProbeCapture::new(maximum_output_bytes);
    let mut stderr_capture = ProbeCapture::new(maximum_output_bytes);
    let mut child = QemuNodeChild::new(child);
    let mut status = None;

    loop {
        if !deadline.has_time_remaining() {
            return Err(cleanup_failed_image_tool(
                child,
                QemuSpawnError::GuardedQemuProbeTimeout,
            ));
        }

        let mut progressed = false;
        if let Some(pipe) = stdin.as_mut() {
            match pipe.write(&input[written..]) {
                Ok(0) => {
                    return Err(cleanup_failed_image_tool(
                        child,
                        QemuSpawnError::Io {
                            operation: "write guarded QEMU setup probe input",
                            source: io::ErrorKind::WriteZero.into(),
                        },
                    ));
                }
                Ok(count) => {
                    written += count;
                    progressed = true;
                    if written == input.len() {
                        stdin = None;
                    }
                }
                Err(error) if retryable_probe_io(&error) => {}
                Err(source) => {
                    return Err(cleanup_failed_image_tool(
                        child,
                        QemuSpawnError::Io {
                            operation: "write guarded QEMU setup probe input",
                            source,
                        },
                    ));
                }
            }
        }

        match stdout_capture.read_once(&mut stdout) {
            Ok(read_progressed) => progressed |= read_progressed,
            Err(source) => {
                return Err(cleanup_failed_image_tool(
                    child,
                    QemuSpawnError::Io {
                        operation: "read guarded QEMU setup probe stdout",
                        source,
                    },
                ));
            }
        }
        match stderr_capture.read_once(&mut stderr) {
            Ok(read_progressed) => progressed |= read_progressed,
            Err(source) => {
                return Err(cleanup_failed_image_tool(
                    child,
                    QemuSpawnError::Io {
                        operation: "read guarded QEMU setup probe stderr",
                        source,
                    },
                ));
            }
        }
        if stdout_capture.exceeded || stderr_capture.exceeded {
            return Err(cleanup_failed_image_tool(
                child,
                QemuSpawnError::GuardedQemuProbeOutputLimit {
                    maximum_bytes: maximum_output_bytes,
                },
            ));
        }

        if status.is_none() {
            match child.try_wait_natural_exit() {
                Ok(observed) => status = observed,
                Err(error) => {
                    return Err(cleanup_failed_image_tool(
                        child,
                        QemuSpawnError::Io {
                            operation: "poll guarded QEMU setup probe",
                            source: io::Error::other(error.to_string()),
                        },
                    ));
                }
            }
        }
        if stdout_capture.eof
            && stderr_capture.eof
            && stdin.is_none()
            && let Some(status) = status
        {
            return Ok(Output {
                status,
                stdout: stdout_capture.bytes,
                stderr: stderr_capture.bytes,
            });
        }

        if !progressed {
            thread::sleep(GUARDED_IMAGE_TOOL_POLL_INTERVAL);
        }
    }
}

pub(super) fn install_guarded_helper_authority<A, S>(
    command: &mut Command,
    executable: &Path,
    args: A,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
) -> Result<Option<OwnedFd>, QemuSpawnError>
where
    A: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    install_guarded_helper_authority_with_probe_pin(
        command,
        executable,
        args,
        run_directory,
        process_contract,
        None,
    )
}

pub(super) fn install_guarded_helper_authority_with_probe_pin<A, S>(
    command: &mut Command,
    executable: &Path,
    args: A,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
    probe_overlay: Option<RawFd>,
) -> Result<Option<OwnedFd>, QemuSpawnError>
where
    A: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let expected_parent_pid = unsafe {
        // SAFETY: `getpid` has no preconditions.
        libc::getpid()
    };
    let writable_scope = process_contract
        .landlock_rw_root
        .as_ref()
        .unwrap_or(&run_directory.directory);
    let landlock_ruleset = landlock::build_child_ruleset(executable, args, writable_scope.as_fd())?;
    let landlock_ruleset_fd = landlock_ruleset.as_ref().map(AsRawFd::as_raw_fd);
    let contract = ChildProcessContractRaw {
        cgroup_procs: process_contract
            .cgroup_procs
            .as_ref()
            .map(AsRawFd::as_raw_fd),
        cancellation_event: process_contract.cancellation_event.as_raw_fd(),
        maximum_file_bytes: process_contract.maximum_writable_bytes,
        credentials: process_contract.switch_credentials,
    };
    let directory = PreparedRunDirectoryRaw {
        directory: run_directory.directory.as_raw_fd(),
        vmstate_device: run_directory.vmstate_identity.device,
        vmstate_inode: run_directory.vmstate_identity.inode,
    };
    unsafe {
        // SAFETY: the closure uses only async-signal-safe scalar syscalls and
        // captures raw descriptor numbers plus copyable credentials.
        command.pre_exec(move || {
            install_attempt_process_contract(contract)?;
            install_prepared_run_directory(directory)?;
            if let Some(credentials) = contract.credentials {
                install_child_credentials(credentials)?;
            }
            if let Some(ruleset_fd) = landlock_ruleset_fd {
                landlock::restrict_self_in_pre_exec(ruleset_fd)?;
            }
            if let Some(overlay) = probe_overlay {
                dup_to_fixed_child_fd(overlay, QEMU_ROOT_OVERLAY_READ_LAUNCH_FD)?;
                close_child_source_fd(overlay)?;
            }
            set_parent_death_signal(expected_parent_pid)
        });
    }
    Ok(landlock_ruleset)
}

pub(super) fn cleanup_missing_guarded_probe_pipe(
    child: Child,
    operation: &'static str,
) -> QemuGuardedImagePreparationError {
    cleanup_failed_image_tool(
        QemuNodeChild::new(child),
        QemuSpawnError::Io {
            operation,
            source: io::Error::other("configured pipe was unavailable"),
        },
    )
}

pub(super) struct ProbeCapture {
    bytes: Vec<u8>,
    maximum_bytes: usize,
    exceeded: bool,
    eof: bool,
}

impl ProbeCapture {
    fn new(maximum_bytes: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(maximum_bytes.min(64 * 1024)),
            maximum_bytes,
            exceeded: false,
            eof: false,
        }
    }

    // One read per iteration prevents a flooding stream from starving the
    // deadline, the monitor request, or the other diagnostic stream.
    fn read_once(&mut self, reader: &mut impl Read) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut buffer = [0_u8; 16 * 1024];
        match reader.read(&mut buffer) {
            Ok(0) => {
                self.eof = true;
                Ok(true)
            }
            Ok(count) => {
                let retained = count.min(self.maximum_bytes.saturating_sub(self.bytes.len()));
                self.bytes.extend_from_slice(&buffer[..retained]);
                self.exceeded |= retained != count;
                Ok(true)
            }
            Err(error) if retryable_probe_io(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

pub(super) fn nonblocking_probe_pipe(pipe: &impl AsFd) -> Result<(), QemuSpawnError> {
    fcntl_getfl(pipe)
        .and_then(|flags| fcntl_setfl(pipe, flags | OFlags::NONBLOCK))
        .map_err(|source| QemuSpawnError::Io {
            operation: "configure guarded QEMU probe pipe",
            source: source.into(),
        })
}

pub(super) fn retryable_probe_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Distinguishes original image provisioning from a retained source helper.
#[derive(Clone, Copy)]
pub(super) enum GuardedImageToolPurpose {
    FreshLaunch,
    RetainedHotForkSource,
}

pub(super) fn run_guarded_image_tool(
    executable: &Path,
    args: &[std::ffi::OsString],
    operation: &'static str,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
) -> Result<(), QemuGuardedImagePreparationError> {
    run_guarded_image_tool_for_purpose_with_timeouts(
        executable,
        args,
        operation,
        run_directory,
        process_contract,
        GuardedImageToolPurpose::FreshLaunch,
        QemuSpawnTimeouts::default(),
    )
}

pub(super) fn run_guarded_image_tool_for_purpose(
    executable: &Path,
    args: &[std::ffi::OsString],
    operation: &'static str,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
    purpose: GuardedImageToolPurpose,
) -> Result<(), QemuGuardedImagePreparationError> {
    run_guarded_image_tool_for_purpose_with_timeouts(
        executable,
        args,
        operation,
        run_directory,
        process_contract,
        purpose,
        QemuSpawnTimeouts::default(),
    )
}

pub(super) fn run_guarded_image_tool_for_purpose_with_timeouts(
    executable: &Path,
    args: &[std::ffi::OsString],
    operation: &'static str,
    run_directory: &QemuPreparedRunDirectory,
    process_contract: &QemuChildProcessContract,
    purpose: GuardedImageToolPurpose,
    timeouts: QemuSpawnTimeouts,
) -> Result<(), QemuGuardedImagePreparationError> {
    if let Err(source) = timeouts.validate() {
        return Err(QemuGuardedImagePreparationError {
            source,
            child: None,
        });
    }
    let admission = match purpose {
        GuardedImageToolPurpose::FreshLaunch => {
            run_directory.validate_helper_basis(process_contract)
        }
        GuardedImageToolPurpose::RetainedHotForkSource => {
            run_directory.validate_retained_source_helper_basis(process_contract)
        }
    };
    if let Err(source) = admission {
        return Err(QemuGuardedImagePreparationError {
            source,
            child: None,
        });
    }
    let mut command = Command::new(executable);
    command
        .env_clear()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let landlock_ruleset = install_guarded_helper_authority(
        &mut command,
        executable,
        args,
        run_directory,
        process_contract,
    )
    .map_err(|source| QemuGuardedImagePreparationError {
        source,
        child: None,
    })?;
    let spawn_result = process_parent::spawn_from_process_parent(command);
    drop(landlock_ruleset);
    let child = spawn_result.map_err(|source| QemuGuardedImagePreparationError {
        source: QemuSpawnError::Io { operation, source },
        child: None,
    })?;
    let mut child = QemuNodeChild::new(child);
    let deadline = HostSupervisionDeadline::start(timeouts.image_tool_timeout);
    loop {
        match child.try_wait_natural_exit() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(QemuGuardedImagePreparationError {
                    source: QemuSpawnError::GuardedImageTool {
                        operation,
                        status: status.to_string(),
                    },
                    child: None,
                });
            }
            Ok(None) if deadline.has_time_remaining() => {
                thread::sleep(GUARDED_IMAGE_TOOL_POLL_INTERVAL)
            }
            Ok(None) => {
                return Err(cleanup_failed_image_tool_with_timeout(
                    child,
                    QemuSpawnError::GuardedImageToolTimeout { operation },
                    timeouts.reap_timeout,
                ));
            }
            Err(error) => {
                return Err(cleanup_failed_image_tool_with_timeout(
                    child,
                    QemuSpawnError::Io {
                        operation,
                        source: io::Error::other(error.to_string()),
                    },
                    timeouts.reap_timeout,
                ));
            }
        }
    }
}

pub(super) fn cleanup_failed_image_tool(
    child: QemuNodeChild,
    source: QemuSpawnError,
) -> QemuGuardedImagePreparationError {
    cleanup_failed_image_tool_with_timeout(child, source, DEFAULT_GUARDED_IMAGE_TOOL_REAP_TIMEOUT)
}

pub(super) fn cleanup_failed_image_tool_with_timeout(
    mut child: QemuNodeChild,
    source: QemuSpawnError,
    reap_timeout: Duration,
) -> QemuGuardedImagePreparationError {
    match child.force_kill_and_reap_failed_helper(reap_timeout) {
        Ok(()) => QemuGuardedImagePreparationError {
            source,
            child: None,
        },
        Err(_) => QemuGuardedImagePreparationError {
            source,
            child: Some(child),
        },
    }
}
