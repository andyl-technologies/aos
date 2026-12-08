//! Bounded standard-input/output entry point helpers for native providers.

use std::ffi::OsString;
use std::io::{self, Read, Write};

use anyhow::{Context as _, Result, bail, ensure};
use aos_module_format::ABILITY_LIMITS_V1;

/// Byte bounds enforced on one native provider's stdin request and stdout reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderLimits {
    /// Maximum invocation payload accepted from standard input.
    pub max_input_bytes: u64,
    /// Maximum response payload written to standard output.
    pub max_output_bytes: usize,
}

impl ProviderLimits {
    /// Canonical ability document bound (32 MiB input, 1 MiB output).
    pub const CANONICAL: Self = Self {
        max_input_bytes: ABILITY_LIMITS_V1.max_document_bytes,
        max_output_bytes: 1024 * 1024,
    };

    /// Compact bound (256 KiB input, 256 KiB output) for small scalar providers.
    pub const COMPACT: Self = Self {
        max_input_bytes: 256 * 1024,
        max_output_bytes: 256 * 1024,
    };

    /// Constructs custom stdin/stdout byte bounds.
    #[must_use]
    pub const fn new(max_input_bytes: u64, max_output_bytes: usize) -> Self {
        Self {
            max_input_bytes,
            max_output_bytes,
        }
    }
}

/// Handles one bounded native activation invocation (`apply`, `remove`, or `observe`).
pub trait NativeProvider {
    /// Executes or observes one invocation payload and returns response bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the invocation is malformed, unauthorized,
    /// conflicted, or fails to converge.
    fn handle(&self, purpose: &str, input: &[u8]) -> Result<Vec<u8>>;
}

impl<F> NativeProvider for F
where
    F: Fn(&str, &[u8]) -> Result<Vec<u8>>,
{
    fn handle(&self, purpose: &str, input: &[u8]) -> Result<Vec<u8>> {
        self(purpose, input)
    }
}

/// Reads an invocation document from `reader`, failing closed beyond `max_bytes`.
///
/// # Errors
///
/// Returns an error when reading fails or the payload exceeds `max_bytes`.
pub fn read_bounded_document(reader: impl Read, max_bytes: u64) -> Result<Vec<u8>> {
    let limit = usize::try_from(max_bytes).context("invocation byte bound overflow")?;
    aos_core::io::read_bounded(reader, limit).map_err(|error| match error {
        aos_core::io::BoundedReadError::ExceedsLimit { .. } => {
            anyhow::anyhow!("invocation exceeds the canonical ability document bound")
        }
        aos_core::io::BoundedReadError::Io(source) => {
            anyhow::Error::new(source).context("reading bounded invocation")
        }
    })
}

/// Writes a provider response to `writer`, failing closed beyond `max_bytes`.
///
/// # Errors
///
/// Returns an error when `output` exceeds `max_bytes` or writing fails.
pub fn write_bounded_response(
    mut writer: impl Write,
    output: &[u8],
    max_bytes: usize,
) -> Result<()> {
    ensure!(
        output.len() <= max_bytes,
        "response exceeds the command-handler result bound"
    );
    writer
        .write_all(output)
        .context("writing command-handler response")
}

/// Runs one native provider invocation over injected CLI arguments and streams.
///
/// # Errors
///
/// Returns an error for invalid CLI usage, non-UTF-8 arguments, oversized
/// stdin/stdout payloads, provider failures, or I/O errors.
pub fn execute_stdio_provider(
    name: &str,
    args: &[OsString],
    stdin: impl Read,
    stdout: impl Write,
    limits: ProviderLimits,
    provider: &impl NativeProvider,
) -> Result<()> {
    if args.len() != 1 {
        bail!("usage: {name} <apply|remove|observe>");
    }
    let purpose = args[0]
        .to_str()
        .context("native invocation action is not valid UTF-8")?;
    if !matches!(purpose, "apply" | "remove" | "observe") {
        bail!("usage: {name} <apply|remove|observe>");
    }

    let input = read_bounded_document(stdin, limits.max_input_bytes)?;
    let output = provider.handle(purpose, &input)?;
    write_bounded_response(stdout, &output, limits.max_output_bytes)
}

/// Executes a stdio native provider from process `argv` and exits non-zero on error.
pub fn run_stdio_provider(name: &str, limits: ProviderLimits, provider: impl NativeProvider) {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Err(error) = execute_stdio_provider(
        name,
        &args,
        io::stdin().lock(),
        io::stdout().lock(),
        limits,
        &provider,
    ) {
        eprintln!("{name}: {error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_provider_round_trips_valid_invocation_and_enforces_bounds() {
        let provider = |purpose: &str, input: &[u8]| -> Result<Vec<u8>> {
            Ok(format!("{purpose}:{}", String::from_utf8_lossy(input)).into_bytes())
        };

        let mut out = Vec::new();
        execute_stdio_provider(
            "test-provider",
            &[OsString::from("apply")],
            b"hello".as_slice(),
            &mut out,
            ProviderLimits::new(16, 32),
            &provider,
        )
        .unwrap();
        assert_eq!(out, b"apply:hello");

        // Oversized input is rejected before invoking the provider.
        let mut out = Vec::new();
        let error = execute_stdio_provider(
            "test-provider",
            &[OsString::from("apply")],
            b"0123456789abcdef0".as_slice(),
            &mut out,
            ProviderLimits::new(16, 32),
            &provider,
        )
        .unwrap_err();
        assert!(error.to_string().contains("bound"));

        // Oversized output is rejected before writing to stdout.
        let mut out = Vec::new();
        let error = execute_stdio_provider(
            "test-provider",
            &[OsString::from("observe")],
            b"payload".as_slice(),
            &mut out,
            ProviderLimits::new(16, 4),
            &provider,
        )
        .unwrap_err();
        assert!(error.to_string().contains("bound"));
        assert!(out.is_empty());

        // Unsupported action fails with usage.
        let mut out = Vec::new();
        let error = execute_stdio_provider(
            "test-provider",
            &[OsString::from("delete")],
            b"".as_slice(),
            &mut out,
            ProviderLimits::COMPACT,
            &provider,
        )
        .unwrap_err();
        assert!(error.to_string().contains("usage: test-provider"));
    }
}
