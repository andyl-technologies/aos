//! Typed CLI flags and validated override structs for operational limits.
//!
//! Each flag group preserves existing built-in defaults when omitted so callers
//! that do not pass explicit operational overrides observe identical behavior.

use super::*;

/// Parses a positive wall-clock duration flag (`ns`, `us`, `ms`, `s`, `m`, `h`).
///
/// # Errors
///
/// Returns [`CliError`] when `value` is empty, zero, overflows `Duration`, or
/// uses an unsupported unit suffix.
pub(crate) fn parse_host_duration_flag(flag: &str, value: &str) -> Result<Duration, CliError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(usage_error(format!(
            "{flag} must be a positive duration like 500ms, 5s, 2m, or 1h"
        )));
    }
    let digit_len = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return Err(usage_error(format!(
            "{flag} must be a positive duration like 500ms, 5s, 2m, or 1h"
        )));
    }
    let amount = trimmed[..digit_len].parse::<u64>().map_err(|_| {
        usage_error(format!(
            "{flag} must be a positive duration like 500ms, 5s, 2m, or 1h"
        ))
    })?;
    if amount == 0 {
        return Err(usage_error(format!("{flag} must be greater than zero")));
    }
    let suffix = &trimmed[digit_len..];
    match suffix {
        "ns" => Ok(Duration::from_nanos(amount)),
        "us" => Ok(Duration::from_micros(amount)),
        "ms" => Ok(Duration::from_millis(amount)),
        "s" => Ok(Duration::from_secs(amount)),
        "m" => amount
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or_else(|| usage_error(format!("{flag} duration overflows"))),
        "h" => amount
            .checked_mul(60 * 60)
            .map(Duration::from_secs)
            .ok_or_else(|| usage_error(format!("{flag} duration overflows"))),
        _ => Err(usage_error(format!(
            "{flag} must use a wall-clock unit suffix (`ns`, `us`, `ms`, `s`, `m`, or `h`)"
        ))),
    }
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExecutionLimitsArgs {
    /// Cap simulation ticks per scheduler quantum.
    #[arg(long, value_name = "TICKS")]
    pub(crate) max_quantum_ticks: Option<u64>,
    /// Wall-clock completion timeout for VM and observer waits.
    #[arg(long, value_name = "DURATION")]
    pub(crate) completion_timeout: Option<String>,
    /// Wall-clock timeout for QMP monitor greeting and commands.
    #[arg(long, value_name = "DURATION")]
    pub(crate) qmp_timeout: Option<String>,
    /// Capacity of the QEMU event and command queues.
    #[arg(long, value_name = "N")]
    pub(crate) queue_capacity: Option<u32>,
    /// Maximum retained console observation bytes per VM node.
    #[arg(long, value_name = "BYTES")]
    pub(crate) max_console_bytes: Option<usize>,
}

/// Validated execution timing and sizing overrides derived from [`ExecutionLimitsArgs`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExecutionLimitOverrides {
    /// Optional per-quantum simulation tick ceiling.
    pub(crate) max_quantum_ticks: Option<u64>,
    /// Optional wall-clock completion and observer timeout.
    pub(crate) completion_timeout: Option<Duration>,
    /// Optional QMP greeting and command timeout.
    pub(crate) qmp_timeout: Option<Duration>,
    /// Optional event/command queue capacity.
    pub(crate) queue_capacity: Option<u32>,
    /// Optional per-node retained console observation byte ceiling.
    pub(crate) max_console_bytes: Option<usize>,
}

impl ExecutionLimitsArgs {
    /// Validates every supplied flag and produces [`ExecutionLimitOverrides`].
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] when any numeric bound is zero or any duration flag
    /// cannot be parsed.
    pub(crate) fn to_overrides(&self) -> Result<ExecutionLimitOverrides, CliError> {
        if self.max_quantum_ticks == Some(0) {
            return Err(usage_error("--max-quantum-ticks must be greater than zero"));
        }
        let completion_timeout = self
            .completion_timeout
            .as_deref()
            .map(|value| parse_host_duration_flag("--completion-timeout", value))
            .transpose()?;
        let qmp_timeout = self
            .qmp_timeout
            .as_deref()
            .map(|value| parse_host_duration_flag("--qmp-timeout", value))
            .transpose()?;
        if self.queue_capacity == Some(0) {
            return Err(usage_error("--queue-capacity must be greater than zero"));
        }
        if self.max_console_bytes == Some(0) {
            return Err(usage_error("--max-console-bytes must be greater than zero"));
        }

        Ok(ExecutionLimitOverrides {
            max_quantum_ticks: self.max_quantum_ticks,
            completion_timeout,
            qmp_timeout,
            queue_capacity: self.queue_capacity,
            max_console_bytes: self.max_console_bytes,
        })
    }
}

impl ExecutionLimitOverrides {
    /// Applies explicit execution overrides to a [`crucible_daemon::ProductionVmLifecycleConfig`].
    ///
    /// Fields left `None` preserve the incoming configuration untouched.
    #[must_use]
    pub(crate) fn apply_to_lifecycle(
        &self,
        mut config: crucible_daemon::ProductionVmLifecycleConfig,
    ) -> crucible_daemon::ProductionVmLifecycleConfig {
        if let Some(ticks) = self.max_quantum_ticks {
            config = config.with_max_quantum_ticks(ticks);
        }
        if let Some(timeout) = self.completion_timeout {
            config = config.with_completion_timeout(timeout);
        }
        if let Some(timeout) = self.qmp_timeout {
            config = config.with_qmp(crucible_qemu_host::QmpClientConfig::from_timeout(timeout));
        }
        if let Some(capacity) = self.queue_capacity {
            config = config.with_queue_capacity(capacity);
        }
        if let Some(bytes) = self.max_console_bytes {
            config = config.with_max_console_observation_bytes(bytes);
        }
        config
    }

    /// Returns the explicit completion timeout override or `default`.
    #[must_use]
    pub(crate) const fn observer_timeout(&self, default: Duration) -> Duration {
        match self.completion_timeout {
            Some(timeout) => timeout,
            None => default,
        }
    }

    /// Returns the explicit per-quantum tick ceiling or the CLI default.
    #[must_use]
    pub(crate) const fn effective_max_quantum_ticks(&self) -> u64 {
        match self.max_quantum_ticks {
            Some(ticks) => ticks,
            None => PRODUCTION_CLI_MAX_QUANTUM_TICKS,
        }
    }
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GuardedCampaignLimitsArgs {
    /// Maximum discovered choices admitted per guarded campaign run.
    #[arg(long, value_name = "N")]
    pub(crate) max_choices: Option<u64>,
    /// Maximum campaign repository storage bytes for a guarded run.
    #[arg(long, value_name = "BYTES")]
    pub(crate) repository_max_bytes: Option<u64>,
    /// Maximum supervisor iterations per guarded campaign run.
    #[arg(long, value_name = "N")]
    pub(crate) max_supervisor_steps: Option<usize>,
    /// Maximum items scanned per planner step in a guarded campaign run.
    #[arg(long, value_name = "N")]
    pub(crate) planner_scan_limit: Option<u32>,
    /// Maximum queued attempts scanned per executor pass in a guarded campaign run.
    #[arg(long, value_name = "N")]
    pub(crate) executor_scan_limit: Option<usize>,
}

impl GuardedCampaignLimitsArgs {
    /// Validates and builds [`crucible_daemon::GuardedCampaignRunLimits`] from supplied flags.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] when any override is zero or fails campaign limit validation.
    pub(crate) fn to_run_limits(
        &self,
    ) -> Result<crucible_daemon::GuardedCampaignRunLimits, CliError> {
        let mut limits = crucible_daemon::GuardedCampaignRunLimits::default();
        if let Some(max_choices) = self.max_choices {
            if max_choices == 0 {
                return Err(usage_error("--max-choices must be greater than zero"));
            }
            limits = limits.with_max_choices(max_choices);
        }
        if let Some(repository_max_bytes) = self.repository_max_bytes {
            if repository_max_bytes == 0 {
                return Err(usage_error(
                    "--repository-max-bytes must be greater than zero",
                ));
            }
            limits = limits.with_repository_max_bytes(repository_max_bytes);
        }
        if let Some(max_supervisor_steps) = self.max_supervisor_steps {
            if max_supervisor_steps == 0 {
                return Err(usage_error(
                    "--max-supervisor-steps must be greater than zero",
                ));
            }
            limits = limits.with_max_supervisor_steps(max_supervisor_steps);
        }
        if let Some(planner_scan_limit) = self.planner_scan_limit {
            if planner_scan_limit == 0 {
                return Err(usage_error(
                    "--planner-scan-limit must be greater than zero",
                ));
            }
            limits = limits.with_planner_scan_limit(planner_scan_limit);
        }
        if let Some(executor_scan_limit) = self.executor_scan_limit {
            if executor_scan_limit == 0 {
                return Err(usage_error(
                    "--executor-scan-limit must be greater than zero",
                ));
            }
            limits = limits.with_executor_scan_limit(executor_scan_limit);
        }
        limits
            .validate()
            .map_err(|error| usage_error(format!("invalid campaign run limits: {error}")))?;
        Ok(limits)
    }
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnprivilegedResourceLimitsArgs {
    /// Maximum resident memory bytes admitted per attempt.
    #[arg(long, value_name = "BYTES")]
    pub(crate) max_resident_bytes: Option<u64>,
    /// Maximum writable disk bytes admitted per attempt.
    #[arg(long, value_name = "BYTES")]
    pub(crate) max_disk_bytes: Option<u64>,
    /// Maximum checkpoint closure bytes admitted per attempt.
    #[arg(long, value_name = "BYTES")]
    pub(crate) max_checkpoint_bytes: Option<u64>,
    /// Maximum concurrent host worker threads for VM and executor pools.
    #[arg(long, value_name = "N")]
    pub(crate) max_workers: Option<usize>,
    /// Maximum concurrent executor slots admitted by the unprivileged pool.
    #[arg(long, value_name = "N")]
    pub(crate) executor_slots: Option<u32>,
    /// Graceful process termination timeout in milliseconds for unprivileged attempts.
    #[arg(long, value_name = "MS")]
    pub(crate) finish_timeout_ms: Option<u64>,
}

/// Validated resource ceiling overrides derived from [`UnprivilegedResourceLimitsArgs`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnprivilegedResourceOverrides {
    /// Optional per-attempt resident memory byte ceiling.
    pub(crate) max_resident_bytes: Option<u64>,
    /// Optional per-attempt writable disk byte ceiling.
    pub(crate) max_disk_bytes: Option<u64>,
    /// Optional checkpoint closure byte ceiling.
    pub(crate) max_checkpoint_bytes: Option<u64>,
    /// Optional maximum host worker count.
    pub(crate) max_workers: Option<usize>,
    /// Optional maximum executor slot count.
    pub(crate) executor_slots: Option<u32>,
    /// Optional unprivileged finish timeout.
    pub(crate) finish_timeout: Option<Duration>,
}

impl UnprivilegedResourceLimitsArgs {
    /// Validates every supplied resource limit override.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] when any override is zero or inconsistent with another
    /// supplied resource limit.
    pub(crate) fn to_overrides(&self) -> Result<UnprivilegedResourceOverrides, CliError> {
        if self.max_resident_bytes == Some(0) {
            return Err(usage_error(
                "--max-resident-bytes must be greater than zero",
            ));
        }
        if self.max_disk_bytes == Some(0) {
            return Err(usage_error("--max-disk-bytes must be greater than zero"));
        }
        if self.max_checkpoint_bytes == Some(0) {
            return Err(usage_error(
                "--max-checkpoint-bytes must be greater than zero",
            ));
        }
        if self.max_workers == Some(0) {
            return Err(usage_error("--max-workers must be greater than zero"));
        }
        if self.executor_slots == Some(0) {
            return Err(usage_error("--executor-slots must be greater than zero"));
        }
        if let (Some(checkpoint), Some(disk)) = (self.max_checkpoint_bytes, self.max_disk_bytes)
            && checkpoint > disk
        {
            return Err(usage_error(
                "--max-checkpoint-bytes must not exceed --max-disk-bytes",
            ));
        }
        if let (Some(workers), Some(slots)) = (self.max_workers, self.executor_slots)
            && workers > usize::try_from(slots).unwrap_or(usize::MAX)
        {
            return Err(usage_error(
                "--max-workers must not exceed --executor-slots",
            ));
        }
        let finish_timeout = match self.finish_timeout_ms {
            Some(0) => {
                return Err(usage_error("--finish-timeout-ms must be greater than zero"));
            }
            Some(ms) => {
                let duration = Duration::from_millis(ms);
                if duration > Duration::from_secs(60 * 60) {
                    return Err(usage_error(
                        "--finish-timeout-ms must not exceed 3600000ms (1h)",
                    ));
                }
                Some(duration)
            }
            None => None,
        };

        Ok(UnprivilegedResourceOverrides {
            max_resident_bytes: self.max_resident_bytes,
            max_disk_bytes: self.max_disk_bytes,
            max_checkpoint_bytes: self.max_checkpoint_bytes,
            max_workers: self.max_workers,
            executor_slots: self.executor_slots,
            finish_timeout,
        })
    }
}

impl UnprivilegedResourceOverrides {
    /// Applies any explicit `--max-workers` override to a lifecycle config.
    #[must_use]
    pub(crate) fn apply_to_lifecycle(
        &self,
        mut config: crucible_daemon::ProductionVmLifecycleConfig,
    ) -> crucible_daemon::ProductionVmLifecycleConfig {
        if let Some(workers) = self.max_workers {
            config = config.with_maximum_host_workers(workers);
        }
        config
    }
}

/// Validated campaign-client transport and pagination limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CampaignClientLimits {
    /// Optional loopback RPC read timeout override.
    pub(crate) rpc_read_timeout: Option<Duration>,
    /// Optional loopback RPC write timeout override.
    pub(crate) rpc_write_timeout: Option<Duration>,
    /// Maximum pages followed across one paginated campaign CLI query.
    pub(crate) max_pages: u32,
    /// Maximum aggregate entries collected across one paginated campaign CLI query.
    pub(crate) max_aggregate_entries: usize,
}

impl Default for CampaignClientLimits {
    fn default() -> Self {
        Self {
            rpc_read_timeout: None,
            rpc_write_timeout: None,
            max_pages: crate::cli_campaign::MAX_CAMPAIGN_PAGE_FOLLOW_PAGES,
            max_aggregate_entries: crate::cli_campaign::MAX_CAMPAIGN_PAGE_AGGREGATE_ENTRIES,
        }
    }
}

impl CampaignArgs {
    /// Validates campaign client transport and pagination limit flags.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] when any timeout is invalid or any numeric bound is zero.
    pub(crate) fn client_limits(&self) -> Result<CampaignClientLimits, CliError> {
        let rpc_read_timeout = self
            .rpc_read_timeout
            .as_deref()
            .map(|value| parse_host_duration_flag("--rpc-read-timeout", value))
            .transpose()?;
        let rpc_write_timeout = self
            .rpc_write_timeout
            .as_deref()
            .map(|value| parse_host_duration_flag("--rpc-write-timeout", value))
            .transpose()?;
        let max_pages = match self.max_pages {
            Some(0) => return Err(usage_error("--max-pages must be greater than zero")),
            Some(value) => value,
            None => crate::cli_campaign::MAX_CAMPAIGN_PAGE_FOLLOW_PAGES,
        };
        let max_aggregate_entries = match self.max_aggregate_entries {
            Some(0) => {
                return Err(usage_error(
                    "--max-aggregate-entries must be greater than zero",
                ));
            }
            Some(value) => value,
            None => crate::cli_campaign::MAX_CAMPAIGN_PAGE_AGGREGATE_ENTRIES,
        };

        Ok(CampaignClientLimits {
            rpc_read_timeout,
            rpc_write_timeout,
            max_pages,
            max_aggregate_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_run_operational_limits_preserve_defaults_and_propagate_overrides()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let store_root = temp.path().join("store");

        let default_cli = Cli::try_parse_from(["crucible", "run", "builtin:happy-path.scn"])?;
        let Commands::Run(default_args) = &default_cli.command else {
            return Err("expected run command".into());
        };
        let default_plan = plan_run_invocation(default_args, &store_root)?;
        assert_eq!(
            default_plan.execution_limits,
            ExecutionLimitOverrides::default()
        );
        assert_eq!(
            default_plan.campaign_limits,
            crucible_daemon::GuardedCampaignRunLimits::default()
        );
        assert_eq!(
            default_plan.resource_limits,
            UnprivilegedResourceOverrides::default()
        );

        let base_lifecycle = crucible_daemon::ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            "kernel",
            "root",
            temp.path().join("run-state"),
        )
        .with_max_quantum_ticks(PRODUCTION_CLI_MAX_QUANTUM_TICKS)
        .with_completion_timeout(Duration::from_secs(300));
        let unchanged = default_plan.resource_limits.apply_to_lifecycle(
            default_plan
                .execution_limits
                .apply_to_lifecycle(base_lifecycle.clone()),
        );
        assert_eq!(
            unchanged.max_quantum_ticks(),
            Some(PRODUCTION_CLI_MAX_QUANTUM_TICKS)
        );
        assert_eq!(unchanged.completion_timeout(), Duration::from_secs(300));
        assert_eq!(
            unchanged.queue_capacity(),
            crucible_daemon::DEFAULT_PRODUCTION_QUEUE_CAPACITY
        );
        assert_eq!(
            unchanged.max_console_observation_bytes(),
            crucible_qemu_host::DEFAULT_MAX_CONSOLE_OBSERVATION_BYTES
        );
        assert_eq!(
            unchanged.qmp(),
            crucible_qemu_host::QmpClientConfig::default()
        );

        let custom_cli = Cli::try_parse_from([
            "crucible",
            "run",
            "builtin:happy-path.scn",
            "--max-quantum-ticks",
            "123456",
            "--completion-timeout",
            "45s",
            "--qmp-timeout",
            "12s",
            "--queue-capacity",
            "4096",
            "--max-console-bytes",
            "65536",
            "--max-choices",
            "128",
            "--repository-max-bytes",
            "67108864",
            "--max-supervisor-steps",
            "32",
            "--planner-scan-limit",
            "8",
            "--executor-scan-limit",
            "6",
            "--max-resident-bytes",
            "536870912",
            "--max-disk-bytes",
            "1073741824",
            "--max-checkpoint-bytes",
            "268435456",
            "--max-workers",
            "8",
            "--executor-slots",
            "12",
            "--finish-timeout-ms",
            "9000",
        ])?;
        let Commands::Run(custom_args) = &custom_cli.command else {
            return Err("expected run command".into());
        };
        let custom_plan = plan_run_invocation(custom_args, &store_root)?;
        assert_eq!(custom_plan.campaign_limits.max_choices, 128);
        assert_eq!(custom_plan.campaign_limits.repository_max_bytes, 67_108_864);
        assert_eq!(custom_plan.campaign_limits.max_supervisor_steps, 32);
        assert_eq!(custom_plan.campaign_limits.planner_scan_limit, 8);
        assert_eq!(custom_plan.campaign_limits.executor_scan_limit, 6);
        assert_eq!(
            custom_plan.resource_limits.max_resident_bytes,
            Some(536_870_912)
        );
        assert_eq!(
            custom_plan.resource_limits.max_disk_bytes,
            Some(1_073_741_824)
        );
        assert_eq!(
            custom_plan.resource_limits.max_checkpoint_bytes,
            Some(268_435_456)
        );
        assert_eq!(custom_plan.resource_limits.max_workers, Some(8));
        assert_eq!(custom_plan.resource_limits.executor_slots, Some(12));
        assert_eq!(
            custom_plan.resource_limits.finish_timeout,
            Some(Duration::from_millis(9_000))
        );

        let updated = custom_plan.resource_limits.apply_to_lifecycle(
            custom_plan
                .execution_limits
                .apply_to_lifecycle(base_lifecycle),
        );
        assert_eq!(updated.max_quantum_ticks(), Some(123_456));
        assert_eq!(updated.completion_timeout(), Duration::from_secs(45));
        assert_eq!(updated.queue_capacity(), 4_096);
        assert_eq!(updated.max_console_observation_bytes(), 65_536);
        assert_eq!(updated.maximum_host_workers(), 8);
        assert_eq!(
            updated.qmp(),
            crucible_qemu_host::QmpClientConfig::from_timeout(Duration::from_secs(12))
        );
        assert_eq!(
            custom_plan
                .execution_limits
                .observer_timeout(Duration::from_secs(300)),
            Duration::from_secs(45)
        );

        Ok(())
    }

    #[test]
    fn cli_replay_resume_and_targeted_subcommand_limit_flags_parse_and_validate()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;

        let replay = Cli::try_parse_from([
            "crucible",
            "replay",
            "case.crucible",
            "--max-virtual-time",
            "2s",
            "--max-quanta",
            "64",
            "--qmp-timeout",
            "8s",
            "--max-console-bytes",
            "8192",
        ])?;
        let Commands::Replay(replay_args) = &replay.command else {
            return Err("expected replay command".into());
        };
        assert_eq!(replay_args.max_virtual_time.as_deref(), Some("2s"));
        assert_eq!(replay_args.max_quanta, Some(64));
        let replay_limits = replay_args.execution_limits.to_overrides()?;
        assert_eq!(replay_limits.qmp_timeout, Some(Duration::from_secs(8)));
        assert_eq!(replay_limits.max_console_bytes, Some(8_192));

        let resume = Cli::try_parse_from([
            "crucible",
            "resume",
            "savepoint.crucible-savepoint",
            "--max-quanta",
            "40",
            "--completion-timeout",
            "15s",
        ])?;
        let Commands::Resume(resume_args) = &resume.command else {
            return Err("expected resume command".into());
        };
        assert_eq!(resume_args.max_quanta, Some(40));
        assert_eq!(
            resume_args
                .execution_limits
                .to_overrides()?
                .completion_timeout,
            Some(Duration::from_secs(15))
        );

        let blob_path = temp.path().join("payload.bin");
        fs::write(&blob_path, b"0123456789abcdef")?;
        let store_root = temp.path().join("store");
        assert!(put_blob_into_store_with_max_bytes(&blob_path, &store_root, 8).is_err());
        let (_hash, len) = put_blob_into_store_with_max_bytes(&blob_path, &store_root, 16)?;
        assert_eq!(len, 16);

        let triage = Cli::try_parse_from([
            "crucible",
            "triage",
            "--campaign-socket",
            "/tmp/camp.sock",
            "--principal",
            "operator:alice",
            "net-check",
            "--snapshot",
            "snap",
            "--max-findings",
            "12",
        ])?;
        let Commands::Triage(triage_args) = &triage.command else {
            return Err("expected triage command".into());
        };
        assert_eq!(triage_args.campaign.max_findings, Some(12));

        let debug = Cli::try_parse_from([
            "crucible",
            "debug",
            "case.crucible",
            "--max-transcript-bytes",
            "4096",
            "--startup-timeout",
            "15s",
        ])?;
        let Commands::Debug(debug_args) = &debug.command else {
            return Err("expected debug command".into());
        };
        let debug_plan = plan_debug_invocation(&debug, debug_args)?;
        assert_eq!(debug_plan.max_transcript_bytes, 4_096);
        assert_eq!(debug_plan.startup_timeout, Duration::from_secs(15));

        let serve = Cli::try_parse_from([
            "crucible",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--trusted-unauthenticated-bind",
            "--shutdown-drain-timeout-ms",
            "2500",
            "--max-workers",
            "2",
            "--executor-slots",
            "4",
        ])?;
        let Commands::Serve(serve_args) = &serve.command else {
            return Err("expected serve command".into());
        };
        validate_serve_invocation(serve_args)?;
        assert_eq!(serve_args.shutdown_drain_timeout_ms, Some(2_500));

        let campaign = Cli::try_parse_from([
            "crucible",
            "campaign",
            "--rpc-read-timeout",
            "90s",
            "--rpc-write-timeout",
            "15s",
            "--max-pages",
            "512",
            "--max-aggregate-entries",
            "100000",
            "list",
            "--pages",
            "300",
        ])?;
        let Commands::Campaign(campaign_args) = &campaign.command else {
            return Err("expected campaign command".into());
        };
        let limits = campaign_args.client_limits()?;
        assert_eq!(limits.rpc_read_timeout, Some(Duration::from_secs(90)));
        assert_eq!(limits.rpc_write_timeout, Some(Duration::from_secs(15)));
        assert_eq!(limits.max_pages, 512);
        assert_eq!(limits.max_aggregate_entries, 100_000);
        let loopback = crate::cli_campaign::resolve_campaign_loopback_timeouts(
            &campaign_args.command,
            limits,
        )?;
        assert_eq!(loopback.read(), Duration::from_secs(90));
        assert_eq!(loopback.write(), Duration::from_secs(15));

        Ok(())
    }

    #[test]
    fn deployment_toml_propagates_optional_operational_limits_and_pids_max()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let deployment_path = temp.path().join("deployment.toml");
        let run_root = temp.path().join("attempts");
        fs::create_dir_all(&run_root)?;
        fs::write(
            &deployment_path,
            format!(
                r#"schema = "crucible.campaign-packaged-executor"
version = 2
isolation = "unprivileged"
run_root = "{}"
rendezvous_interval_icount = 250000
run_ceiling_ticks = 9000000000000
completion_timeout_ms = 90000
pids_max = 512
"#,
                run_root.display(),
            ),
        )?;
        fs::set_permissions(
            &deployment_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;

        let loaded =
            crate::cli_verify_serve::load_cli_attempt_deployment(&deployment_path, temp.path())?;
        assert_eq!(loaded.rendezvous_interval_icount, Some(250_000));
        assert_eq!(loaded.run_ceiling_ticks, Some(9_000_000_000_000));
        assert_eq!(loaded.completion_timeout, Some(Duration::from_secs(90)));
        match &loaded.host {
            crucible_daemon::QemuAttemptHostConfig::Unprivileged(config) => {
                assert_eq!(config.pids_max(), 512);
            }
            other => return Err(format!("expected unprivileged host config, got {other:?}").into()),
        }

        let base_lifecycle = crucible_daemon::ProductionVmLifecycleConfig::new(
            "qemu",
            "plugin",
            "kernel",
            "root",
            temp.path().join("run-state"),
        );
        let applied = loaded.apply_lifecycle_overrides(
            base_lifecycle,
            &ExecutionLimitOverrides::default(),
            &UnprivilegedResourceOverrides::default(),
        );
        assert_eq!(applied.rendezvous_interval_ticks(), Some(250_000));
        assert_eq!(applied.run_ceiling_ticks(), 9_000_000_000_000);
        assert_eq!(applied.completion_timeout(), Duration::from_secs(90));

        // Explicit CLI --completion-timeout overrides deployment TOML completion_timeout_ms.
        let cli_override = ExecutionLimitOverrides {
            completion_timeout: Some(Duration::from_secs(42)),
            ..ExecutionLimitOverrides::default()
        };
        let overridden = loaded.apply_lifecycle_overrides(
            applied,
            &cli_override,
            &UnprivilegedResourceOverrides::default(),
        );
        assert_eq!(overridden.completion_timeout(), Duration::from_secs(42));

        Ok(())
    }
}
