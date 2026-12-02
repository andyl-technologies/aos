//! Stderr tracing subscriber for the AOS command-line tools.
//!
//! Shared workspace crates (`aos-build-server`, `aos-transfer`, `aos-oci`,
//! `aos-nix-cache`, `aos-registry-client`) emit structured `tracing` events.
//! Without a subscriber installed, those diagnostics are silently dropped.
//!
//! This module installs a lightweight, line-oriented `tracing::Subscriber`
//! that writes strictly to **stderr** so stdout stays reserved for machine-
//! readable data (store paths, canonical JSON, completions). It deliberately
//! avoids pulling in `tracing-subscriber` as an extra vendored dependency.
//!
//! # Verbosity and Filtering
//!
//! - Ordinary CLI commands default to `off` when `verbose == 0`, `--quiet`, or
//!   `--json` is active without explicit `-v`.
//! - `-v`, `-vv`, and `-vvv` map to `info`, `debug`, and `trace` on stderr
//!   (including under `--json`, keeping stdout pure JSON).
//! - Daemon commands (`aos serve`) default to `info` when neither `--quiet`
//!   nor `-v` is set so request logs reach `journald`.
//! - An explicit `RUST_LOG` environment variable overrides the CLI verbosity
//!   mapping and supports comma-separated `LEVEL` and `target=LEVEL` directives.
//! - `--color never` and `NO_COLOR` disable ANSI styling in emitted lines.

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber, span};

use crate::cli::ColorChoice;

/// Maximum log level permitted by a directive or subscriber configuration.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LevelFilter {
    /// Suppresses all tracing events.
    Off,
    /// Emits only `ERROR` events.
    Error,
    /// Emits `WARN` and above.
    Warn,
    /// Emits `INFO` and above.
    Info,
    /// Emits `DEBUG` and above.
    Debug,
    /// Emits all events including `TRACE`.
    Trace,
}

impl LevelFilter {
    /// Parses a case-insensitive level filter name.
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    /// Returns whether an event at `level` passes this filter.
    fn allows(self, level: &Level) -> bool {
        let required = match *level {
            Level::ERROR => Self::Error,
            Level::WARN => Self::Warn,
            Level::INFO => Self::Info,
            Level::DEBUG => Self::Debug,
            Level::TRACE => Self::Trace,
        };
        required <= self
    }
}

/// Target-scoped directive parsed from `RUST_LOG`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct TargetDirective {
    prefix: String,
    level: LevelFilter,
}

/// Subscriber filter supporting a default level and optional target prefixes.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FilterSpec {
    default_level: LevelFilter,
    targets: Vec<TargetDirective>,
}

impl FilterSpec {
    /// Constructs a filter that applies one level to every target.
    fn uniform(default_level: LevelFilter) -> Self {
        Self {
            default_level,
            targets: Vec::new(),
        }
    }

    /// Parses comma-separated `RUST_LOG` directives (`level` or `target=level`).
    ///
    /// Returns `None` when the input is empty or contains no recognized
    /// directives so callers can fall back to the CLI verbosity flags.
    fn parse_rust_log(spec: &str) -> Option<Self> {
        let mut default_level = LevelFilter::Error;
        let mut targets = Vec::new();
        let mut parsed_any = false;

        for raw in spec.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some((target, level)) = entry.split_once('=') {
                let target = target.trim();
                if !target.is_empty()
                    && let Some(parsed_level) = LevelFilter::parse(level)
                {
                    targets.push(TargetDirective {
                        prefix: target.to_string(),
                        level: parsed_level,
                    });
                    parsed_any = true;
                }
            } else if let Some(parsed_level) = LevelFilter::parse(entry) {
                default_level = parsed_level;
                parsed_any = true;
            }
        }

        if !parsed_any {
            return None;
        }

        // Longest prefix wins when multiple target directives overlap.
        targets.sort_by(|left, right| right.prefix.len().cmp(&left.prefix.len()));
        Some(Self {
            default_level,
            targets,
        })
    }

    /// Returns whether an event with `target` and `level` should be recorded.
    fn allows(&self, target: &str, level: &Level) -> bool {
        let filter = self
            .targets
            .iter()
            .find(|directive| target_matches(target, &directive.prefix))
            .map_or(self.default_level, |directive| directive.level);
        filter.allows(level)
    }
}

/// Configuration for the process-global stderr tracing subscriber.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogConfig {
    filter: FilterSpec,
    ansi: bool,
}

impl LogConfig {
    /// Returns the default configuration used by daemon mode (`aos serve`).
    pub fn daemon_default() -> Self {
        let rust_log = std::env::var("RUST_LOG").ok();
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let stderr_is_tty = std::io::stderr().is_terminal();
        Self::from_inputs(
            0,
            false,
            false,
            ColorChoice::Auto,
            true,
            rust_log.as_deref(),
            no_color,
            stderr_is_tty,
        )
    }

    /// Resolves logging settings from parsed CLI flags and process environment.
    pub fn for_cli(
        verbose: u8,
        quiet: bool,
        json: bool,
        color: ColorChoice,
        daemon_default: bool,
    ) -> Self {
        let rust_log = std::env::var("RUST_LOG").ok();
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let stderr_is_tty = std::io::stderr().is_terminal();
        Self::from_inputs(
            verbose,
            quiet,
            json,
            color,
            daemon_default,
            rust_log.as_deref(),
            no_color,
            stderr_is_tty,
        )
    }

    /// Builds a [`LogConfig`] from explicit inputs so policy can be tested
    /// without mutating process environment variables.
    #[allow(clippy::too_many_arguments)]
    fn from_inputs(
        verbose: u8,
        quiet: bool,
        json: bool,
        color: ColorChoice,
        daemon_default: bool,
        rust_log: Option<&str>,
        no_color: bool,
        stderr_is_tty: bool,
    ) -> Self {
        let filter = rust_log
            .and_then(FilterSpec::parse_rust_log)
            .unwrap_or_else(|| {
                let level = if verbose > 0 {
                    match verbose {
                        1 => LevelFilter::Info,
                        2 => LevelFilter::Debug,
                        _ => LevelFilter::Trace,
                    }
                } else if quiet || json {
                    LevelFilter::Off
                } else if daemon_default {
                    LevelFilter::Info
                } else {
                    LevelFilter::Off
                };
                FilterSpec::uniform(level)
            });

        let ansi = resolve_ansi(color, no_color, stderr_is_tty);
        Self { filter, ansi }
    }
}

/// Installs the daemon-default stderr subscriber as the global default.
///
/// Safe to call multiple times: if a global subscriber was already installed
/// (for example by [`try_init`] in the CLI entry point), this is a no-op.
pub fn init() {
    let _ = try_init(LogConfig::daemon_default());
}

/// Installs the stderr tracing subscriber as the global default if none is set.
///
/// Returns `true` when this call installed the subscriber, or `false` if a
/// global subscriber was already active. Never panics.
pub fn try_init(config: LogConfig) -> bool {
    let subscriber = StderrSubscriber::new(config);
    tracing::subscriber::set_global_default(subscriber).is_ok()
}

struct StderrSubscriber {
    config: LogConfig,
    next_span: AtomicU64,
}

impl StderrSubscriber {
    fn new(config: LogConfig) -> Self {
        Self {
            config,
            next_span: AtomicU64::new(0),
        }
    }
}

impl Subscriber for StderrSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.config
            .filter
            .allows(metadata.target(), metadata.level())
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        // Spans are not stored; hand out unique, non-zero ids.
        let id = self.next_span.fetch_add(1, Ordering::Relaxed) + 1;
        span::Id::from_u64(id)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}
    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}
    fn enter(&self, _span: &span::Id) {}
    fn exit(&self, _span: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        if !self.config.filter.allows(meta.target(), meta.level()) {
            return;
        }

        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);

        let line = format_event_line(
            meta.level(),
            meta.target(),
            &visitor.message,
            &visitor.fields,
            self.config.ansi,
        );
        // Never write tracing diagnostics to stdout, and ignore broken-pipe
        // errors on stderr so closing the diagnostic stream never panics.
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}

/// Formats one tracing event line with optional ANSI level coloring.
fn format_event_line(
    level: &Level,
    target: &str,
    message: &str,
    fields: &str,
    ansi: bool,
) -> String {
    let mut line = String::with_capacity(128);
    if ansi {
        let code = match *level {
            Level::ERROR => "\x1b[1;31m",
            Level::WARN => "\x1b[33m",
            Level::INFO => "\x1b[32m",
            Level::DEBUG => "\x1b[34m",
            Level::TRACE => "\x1b[2;35m",
        };
        let _ = write!(line, "{code}{level}\x1b[0m {target}:");
    } else {
        let _ = write!(line, "{level} {target}:");
    }
    if !message.is_empty() {
        let _ = write!(line, " {message}");
    }
    line.push_str(fields);
    line
}

/// Resolves whether ANSI escapes should be emitted on stderr.
fn resolve_ansi(color: ColorChoice, no_color: bool, stderr_is_tty: bool) -> bool {
    match color {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => !no_color && stderr_is_tty,
    }
}

/// Checks whether a module `target` matches a `RUST_LOG` prefix boundary.
fn target_matches(target: &str, prefix: &str) -> bool {
    target == prefix
        || target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
}

#[derive(Default)]
struct FieldVisitor {
    message: String,
    fields: String,
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            let _ = write!(self.fields, " {}={:?}", field.name(), value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_verbosity_maps_cleanly_without_rust_log() {
        let default = LogConfig::from_inputs(
            0,
            false,
            false,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        assert_eq!(default.filter, FilterSpec::uniform(LevelFilter::Off));
        assert!(!default.filter.allows("aos_oci", &Level::ERROR));

        let quiet = LogConfig::from_inputs(
            0,
            true,
            false,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        assert_eq!(quiet.filter, FilterSpec::uniform(LevelFilter::Off));

        let json_default = LogConfig::from_inputs(
            0,
            false,
            true,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        assert_eq!(json_default.filter, FilterSpec::uniform(LevelFilter::Off));

        let daemon = LogConfig::from_inputs(
            0,
            false,
            false,
            ColorChoice::Never,
            true,
            None,
            false,
            false,
        );
        assert_eq!(daemon.filter, FilterSpec::uniform(LevelFilter::Info));
        assert!(daemon.filter.allows("aos_build_server", &Level::INFO));
        assert!(!daemon.filter.allows("aos_build_server", &Level::DEBUG));

        let v1 = LogConfig::from_inputs(
            1,
            false,
            true,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        assert_eq!(v1.filter, FilterSpec::uniform(LevelFilter::Info));

        let v2 = LogConfig::from_inputs(
            2,
            false,
            true,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        assert_eq!(v2.filter, FilterSpec::uniform(LevelFilter::Debug));

        let v3 = LogConfig::from_inputs(
            3,
            false,
            false,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        assert_eq!(v3.filter, FilterSpec::uniform(LevelFilter::Trace));

        let v5 = LogConfig::from_inputs(
            5,
            false,
            false,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        assert_eq!(v5.filter, FilterSpec::uniform(LevelFilter::Trace));
    }

    #[test]
    fn rust_log_overrides_cli_verbosity_and_matches_target_prefixes() {
        let cfg = LogConfig::from_inputs(
            0,
            false,
            true,
            ColorChoice::Never,
            false,
            Some("warn,aos_oci=debug,aos_oci::registry=trace"),
            false,
            false,
        );

        assert!(cfg.filter.allows("other_crate", &Level::WARN));
        assert!(!cfg.filter.allows("other_crate", &Level::INFO));
        assert!(cfg.filter.allows("aos_oci::pull", &Level::DEBUG));
        assert!(!cfg.filter.allows("aos_oci::pull", &Level::TRACE));
        assert!(cfg.filter.allows("aos_oci::registry::http", &Level::TRACE));
        assert!(!cfg.filter.allows("aos_oci_types", &Level::DEBUG));
    }

    #[test]
    fn color_policy_respects_flag_no_color_and_tty() {
        assert!(!resolve_ansi(ColorChoice::Never, false, true));
        assert!(resolve_ansi(ColorChoice::Always, true, false));
        assert!(resolve_ansi(ColorChoice::Auto, false, true));
        assert!(!resolve_ansi(ColorChoice::Auto, true, true));
        assert!(!resolve_ansi(ColorChoice::Auto, false, false));
    }

    #[test]
    fn event_formatting_respects_ansi_flag() {
        let plain = format_event_line(
            &Level::DEBUG,
            "aos_transfer",
            "retrying",
            " attempt=2",
            false,
        );
        assert_eq!(plain, "DEBUG aos_transfer: retrying attempt=2");
        assert!(!plain.contains('\x1b'));

        let styled = format_event_line(&Level::INFO, "aos_oci", "pulled", "", true);
        assert!(styled.contains("\x1b[32mINFO\x1b[0m"));
        assert!(styled.ends_with(" aos_oci: pulled"));
    }

    #[test]
    fn try_init_is_idempotent_and_never_panics() {
        let cfg = LogConfig::from_inputs(
            0,
            false,
            false,
            ColorChoice::Never,
            false,
            None,
            false,
            false,
        );
        let _first = try_init(cfg.clone());
        let second = try_init(cfg);
        assert!(!second);
        init();
    }
}
