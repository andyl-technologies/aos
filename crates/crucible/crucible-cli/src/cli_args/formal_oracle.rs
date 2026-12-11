//! Formal-oracle attachment, trace profile, and channel override CLI arguments.
//!
//! [`FormalOracleArgs`] is flattened into `crucible run`, `crucible debug`, and
//! `crucible replay`. It resolves `--trace-profile`, repeatable `--trace-enable`
//! (`CHAN[:CAP]`), and repeatable `--trace-disable` (`CHAN`) into a validated
//! [`crucible_engine::TraceConfig`] while failing closed on malformed channel
//! specs or unsatisfied oracle capability requirements.

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum TraceProfileArg {
    /// Compute the minimal channel mask from attached oracles.
    #[default]
    Auto,
    /// Disable all formal trace channels.
    Off,
    /// Enable world and control-plane lifecycle channels.
    Lifecycle,
    /// Enable network workload observation channels.
    #[value(name = "workload-net", alias = "workload_net")]
    WorkloadNet,
    /// Enable storage workload observation channels.
    #[value(name = "workload-storage", alias = "workload_storage")]
    WorkloadStorage,
    /// Enable combined network and storage workload channels.
    #[value(name = "workload-full", alias = "workload_full")]
    WorkloadFull,
    /// Enable all engine-verification channels.
    #[value(name = "engine-verify", alias = "engine_verify")]
    EngineVerify,
    /// Enable every formal trace channel with full payload prefixes.
    #[value(name = "full-debug", alias = "full_debug")]
    FullDebug,
}

impl TraceProfileArg {
    pub(crate) const fn trace_profile(self) -> crucible_engine::TraceProfile {
        match self {
            Self::Auto => crucible_engine::TraceProfile::Auto,
            Self::Off => crucible_engine::TraceProfile::Off,
            Self::Lifecycle => crucible_engine::TraceProfile::Lifecycle,
            Self::WorkloadNet => crucible_engine::TraceProfile::WorkloadNet,
            Self::WorkloadStorage => crucible_engine::TraceProfile::WorkloadStorage,
            Self::WorkloadFull => crucible_engine::TraceProfile::WorkloadFull,
            Self::EngineVerify => crucible_engine::TraceProfile::EngineVerify,
            Self::FullDebug => crucible_engine::TraceProfile::FullDebug,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum OracleModeArg {
    /// Record violations without halting execution.
    #[default]
    Observe,
    /// Pause immediately at the violating quantum boundary.
    Break,
    /// Abort immediately with a failing outcome and finding signature.
    #[value(name = "fail-closed", alias = "fail_closed")]
    FailClosed,
}

impl OracleModeArg {
    pub(crate) const fn oracle_mode(self) -> crucible_session::FormalOracleMode {
        match self {
            Self::Observe => crucible_session::FormalOracleMode::Observe,
            Self::Break => crucible_session::FormalOracleMode::Break,
            Self::FailClosed => crucible_session::FormalOracleMode::FailClosed,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum OracleEncodingArg {
    /// Stream newline-delimited JSON objects.
    #[default]
    Ndjson,
    /// Stream length-prefixed UTF-8 JSON frames.
    #[value(name = "binary-v1", alias = "binary_v1")]
    BinaryV1,
}

impl OracleEncodingArg {
    pub(crate) const fn oracle_encoding(self) -> crucible_engine::OracleEncoding {
        match self {
            Self::Ndjson => crucible_engine::OracleEncoding::Ndjson,
            Self::BinaryV1 => crucible_engine::OracleEncoding::BinaryV1,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum AbstractDedupArg {
    /// Penalize revisited abstract state keys without pruning concrete branches.
    #[default]
    Soft,
    /// Prune branches whose abstract state key has already been visited.
    Hard,
}

impl AbstractDedupArg {
    pub(crate) const fn abstract_dedup_mode(self) -> crucible_engine::AbstractDedupMode {
        match self {
            Self::Soft => crucible_engine::AbstractDedupMode::Soft,
            Self::Hard => crucible_engine::AbstractDedupMode::Hard,
        }
    }
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FormalOracleArgs {
    /// Built-in Lean formal model name to attach (repeatable).
    #[arg(long, value_name = "MODEL")]
    pub(crate) formal_model: Vec<String>,
    /// External workload formal oracle executable path (repeatable).
    #[arg(long, value_name = "PATH")]
    pub(crate) workload_oracle: Vec<PathBuf>,
    /// Formal trace channel profile. Default: auto.
    #[arg(
        long,
        value_enum,
        value_name = "PROFILE",
        default_value_t = TraceProfileArg::Auto
    )]
    pub(crate) trace_profile: TraceProfileArg,
    /// Enable one formal trace channel with optional byte cap (`CHAN[:CAP]`).
    #[arg(long, value_name = "CHAN[:CAP]")]
    pub(crate) trace_enable: Vec<String>,
    /// Disable one formal trace channel (`CHAN`).
    #[arg(long, value_name = "CHAN")]
    pub(crate) trace_disable: Vec<String>,
    /// Reaction mode when a formal oracle reports a violation. Default: observe.
    #[arg(
        long,
        value_enum,
        value_name = "observe|break|fail-closed",
        default_value_t = OracleModeArg::Observe
    )]
    pub(crate) oracle_mode: OracleModeArg,
    /// Wire encoding negotiated with formal oracle processes. Default: ndjson.
    #[arg(
        long,
        value_enum,
        value_name = "ndjson|binary-v1",
        default_value_t = OracleEncodingArg::Ndjson
    )]
    pub(crate) oracle_encoding: OracleEncodingArg,
    /// Semantic abstract-state deduplication mode for guided exploration. Default: soft.
    #[arg(
        long,
        value_enum,
        value_name = "soft|hard",
        default_value_t = AbstractDedupArg::Soft
    )]
    pub(crate) abstract_dedup: AbstractDedupArg,
}

impl FormalOracleArgs {
    /// Parses one `--trace-enable CHAN[:CAP]` argument fail-closed.
    pub(crate) fn parse_trace_enable_spec(
        spec: &str,
    ) -> Result<(crucible_engine::TraceChannel, Option<u32>), String> {
        let (channel_raw, cap) = match spec.split_once(':') {
            Some((chan, cap_raw)) => {
                if cap_raw.is_empty() {
                    return Err(format!(
                        "--trace-enable `{spec}` has an empty payload cap after `:`"
                    ));
                }
                let parsed_cap = cap_raw.parse::<u32>().map_err(|error| {
                    format!("--trace-enable `{spec}` has invalid payload cap `{cap_raw}`: {error}")
                })?;
                (chan, Some(parsed_cap))
            }
            None => (spec, None),
        };

        let channel = crucible_engine::TraceChannel::parse_name(channel_raw).ok_or_else(|| {
            format!("--trace-enable unknown formal trace channel `{channel_raw}`")
        })?;

        if let Some(bytes) = cap
            && bytes > 0
            && !channel.is_payload_bearing()
        {
            return Err(format!(
                "--trace-enable `{spec}` requested a {bytes}-byte payload cap on non-payload channel `{channel}`"
            ));
        }

        Ok((channel, cap))
    }

    /// Parses one `--trace-disable CHAN` argument fail-closed.
    pub(crate) fn parse_trace_disable_spec(
        spec: &str,
    ) -> Result<crucible_engine::TraceChannel, String> {
        crucible_engine::TraceChannel::parse_name(spec)
            .ok_or_else(|| format!("--trace-disable unknown formal trace channel `{spec}`"))
    }

    /// Validates static CLI flag syntax and constructs the baseline trace config
    /// before launching any backend or oracle.
    pub(crate) fn validate_static(&self) -> Result<(), CliError> {
        let _trace_config = self.resolve_trace_config(&[])?;
        let _mode = self.oracle_mode.oracle_mode();
        let _encoding = self.oracle_encoding.oracle_encoding();
        let _dedup = self.abstract_dedup.abstract_dedup_mode();
        Ok(())
    }

    fn validate_flag_syntax(&self) -> Result<(), CliError> {
        for model in &self.formal_model {
            if model.trim().is_empty() {
                return Err(usage_error("--formal-model must not be empty"));
            }
        }
        for path in &self.workload_oracle {
            if path.as_os_str().is_empty() {
                return Err(usage_error("--workload-oracle path must not be empty"));
            }
        }
        for spec in &self.trace_enable {
            Self::parse_trace_enable_spec(spec).map_err(usage_error)?;
        }
        for spec in &self.trace_disable {
            Self::parse_trace_disable_spec(spec).map_err(usage_error)?;
        }
        Ok(())
    }

    /// Resolves `--trace-profile`, `--trace-enable`, and `--trace-disable`
    /// against `attached_oracles` into a validated [`crucible_engine::TraceConfig`].
    ///
    /// Fails closed when any override is malformed or when the resolved
    /// configuration fails [`crucible_engine::TraceConfig::validate_against_oracle`]
    /// for any attached oracle.
    pub(crate) fn resolve_trace_config(
        &self,
        attached_oracles: &[crucible_engine::OracleHelloCapabilities],
    ) -> Result<crucible_engine::TraceConfig, CliError> {
        self.validate_flag_syntax()?;

        let profile = self.trace_profile.trace_profile();
        let mut config = match profile {
            crucible_engine::TraceProfile::Auto => {
                crucible_engine::TraceConfig::for_auto_oracles(attached_oracles)
            }
            other => crucible_engine::TraceConfig::from_profile(other),
        };

        for spec in &self.trace_enable {
            let (channel, cap) = Self::parse_trace_enable_spec(spec).map_err(usage_error)?;
            config.enable(channel, cap);
        }
        for spec in &self.trace_disable {
            let channel = Self::parse_trace_disable_spec(spec).map_err(usage_error)?;
            config.disable(channel);
        }

        for oracle in attached_oracles {
            config
                .validate_against_oracle(oracle)
                .map_err(|error| usage_error(error.to_string()))?;
        }

        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_oracle_flags_parse_across_run_debug_and_replay() -> Result<(), Box<dyn Error>> {
        let run_cli = Cli::parse_from([
            "crucible",
            "run",
            "builtin:happy-path.scn",
            "--formal-model",
            "scheduler",
            "--workload-oracle",
            "/opt/oracles/spatial-pacing-oracle",
            "--trace-profile",
            "workload-net",
            "--trace-enable",
            "net_frames:512",
            "--trace-enable",
            "scheduler",
            "--trace-disable",
            "guest-markers",
            "--oracle-mode",
            "break",
            "--oracle-encoding",
            "binary-v1",
            "--abstract-dedup",
            "hard",
        ]);
        let Commands::Run(run_args) = run_cli.command else {
            panic!("expected run subcommand");
        };
        assert_eq!(run_args.formal_oracle.formal_model, vec!["scheduler"]);
        assert_eq!(
            run_args.formal_oracle.workload_oracle,
            vec![PathBuf::from("/opt/oracles/spatial-pacing-oracle")]
        );
        assert_eq!(
            run_args.formal_oracle.trace_profile,
            TraceProfileArg::WorkloadNet
        );
        assert_eq!(
            run_args.formal_oracle.trace_enable,
            vec!["net_frames:512", "scheduler"]
        );
        assert_eq!(run_args.formal_oracle.trace_disable, vec!["guest-markers"]);
        assert_eq!(
            run_args.formal_oracle.oracle_mode.oracle_mode(),
            crucible_session::FormalOracleMode::Break
        );
        assert_eq!(
            run_args.formal_oracle.oracle_encoding.oracle_encoding(),
            crucible_engine::OracleEncoding::BinaryV1
        );
        assert_eq!(
            run_args.formal_oracle.abstract_dedup.abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Hard
        );

        let debug_cli = Cli::parse_from([
            "crucible",
            "debug",
            "artifact.crucible",
            "--formal-model",
            "node-contract",
            "--oracle-mode",
            "fail-closed",
        ]);
        let Commands::Debug(debug_args) = debug_cli.command else {
            panic!("expected debug subcommand");
        };
        assert_eq!(debug_args.formal_oracle.formal_model, vec!["node-contract"]);
        assert_eq!(
            debug_args.formal_oracle.trace_profile,
            TraceProfileArg::Auto
        );
        assert_eq!(
            debug_args.formal_oracle.oracle_mode.oracle_mode(),
            crucible_session::FormalOracleMode::FailClosed
        );
        assert_eq!(
            debug_args.formal_oracle.oracle_encoding.oracle_encoding(),
            crucible_engine::OracleEncoding::Ndjson
        );
        assert_eq!(
            debug_args
                .formal_oracle
                .abstract_dedup
                .abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Soft
        );

        let replay_cli = Cli::parse_from([
            "crucible",
            "replay",
            "artifact.crucible",
            "--workload-oracle",
            "/bin/spatial-pacing-oracle",
            "--trace-profile",
            "full-debug",
            "--abstract-dedup",
            "soft",
        ]);
        let Commands::Replay(replay_args) = replay_cli.command else {
            panic!("expected replay subcommand");
        };
        assert_eq!(
            replay_args.formal_oracle.trace_profile.trace_profile(),
            crucible_engine::TraceProfile::FullDebug
        );
        assert_eq!(
            replay_args.formal_oracle.oracle_mode.oracle_mode(),
            crucible_session::FormalOracleMode::Observe
        );
        assert_eq!(
            replay_args
                .formal_oracle
                .abstract_dedup
                .abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Soft
        );

        assert!(
            Cli::try_parse_from([
                "crucible",
                "run",
                "builtin:happy-path.scn",
                "--abstract-dedup",
                "invalid",
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn formal_oracle_trace_config_resolution_fails_closed() -> Result<(), Box<dyn Error>> {
        let oracle = crucible_engine::OracleHelloCapabilities {
            oracle_id: String::from("crucible-workload/spatial-pacing"),
            oracle_digest: String::from("blake3:1111"),
            encoding: crucible_engine::OracleEncoding::Ndjson,
            required_channels: vec![
                crucible_engine::ChannelRequirement::with_min_payload_bytes(
                    crucible_engine::TraceChannel::NET_FRAMES,
                    128,
                ),
                crucible_engine::ChannelRequirement::channel_only(
                    crucible_engine::TraceChannel::FAULT_SIGNAL,
                ),
            ],
            optional_channels: vec![crucible_engine::ChannelRequirement::channel_only(
                crucible_engine::TraceChannel::GUEST_MARKERS,
            )],
            supports_guidance: false,
        };

        // Auto profile computes the exact minimal mask and satisfies validation.
        let auto_args = FormalOracleArgs::default();
        let resolved = auto_args.resolve_trace_config(&[oracle.clone()])?;
        assert!(resolved.is_enabled(crucible_engine::TraceChannel::NET_FRAMES));
        assert!(resolved.is_enabled(crucible_engine::TraceChannel::FAULT_SIGNAL));
        assert!(!resolved.is_enabled(crucible_engine::TraceChannel::GUEST_MARKERS));
        assert_eq!(resolved.net_payload_prefix_bytes, 128);

        // Disabling a required channel fails closed.
        let disabled_args = FormalOracleArgs {
            trace_disable: vec![String::from("fault-signal")],
            ..FormalOracleArgs::default()
        };
        assert!(
            disabled_args
                .resolve_trace_config(&[oracle.clone()])
                .is_err()
        );

        // Lowering payload cap below the oracle minimum fails closed.
        let small_cap_args = FormalOracleArgs {
            trace_enable: vec![String::from("net_frames:64")],
            ..FormalOracleArgs::default()
        };
        assert!(
            small_cap_args
                .resolve_trace_config(&[oracle.clone()])
                .is_err()
        );

        // Specifying a non-zero cap on a non-payload channel fails closed.
        let bad_cap_args = FormalOracleArgs {
            trace_enable: vec![String::from("barrier:32")],
            ..FormalOracleArgs::default()
        };
        assert!(bad_cap_args.validate_static().is_err());

        // Unknown channel name fails closed.
        let unknown_chan = FormalOracleArgs {
            trace_enable: vec![String::from("nonexistent")],
            ..FormalOracleArgs::default()
        };
        assert!(unknown_chan.validate_static().is_err());
        Ok(())
    }
}
