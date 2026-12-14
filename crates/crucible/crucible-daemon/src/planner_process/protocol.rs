//! Private canonical planner process framing, worker entry point, and executable checks.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::process::ExitStatus;

use crucible_campaign::{
    CampaignCodecError, CanonicalBeamPlanner, CanonicalFrontierPlanner, CanonicalPuctPlanner,
    MAX_PLANNER_COMPONENT_MESSAGE_BYTES, PlannerRequest, PurePlannerEngine,
};

use super::{
    CANONICAL_PLANNER_WORKER_PERSISTENT_ENV, CANONICAL_PLANNER_WORKER_RSS_ENV,
    CanonicalPlannerProcessError, FRAME_HEADER_BYTES, FRAME_MAGIC, MAX_EXECUTABLE_PATH_BYTES,
    MAX_PERSISTENT_WORKER_REQUESTS, MAX_REJECTION_BYTES, PROPOSAL_KIND, REJECTION_KIND,
    REQUEST_KIND, WORKER_PEAK_RSS_PREFIX,
};

/// Serves canonical planner process requests over arbitrary byte streams.
///
/// In default one-shot mode, serves exactly one request frame and rejects
/// trailing bytes. When `CRUCIBLE_PLANNER_WORKER_PERSISTENT=1` is set by the
/// supervisor, serves up to `MAX_PERSISTENT_WORKER_REQUESTS` sequential
/// requests until clean EOF or limit completion. The worker owns no planner
/// authority and returns only an unauthenticated proposal or bounded rejection.
/// The parent is responsible for deadline, cancellation, metering, validation,
/// and authentication.
///
/// # Errors
///
/// Returns [`io::Error`] for malformed framing or a failed read or response
/// write. Invalid canonical requests and deterministic planner failures produce
/// a bounded rejection frame.
pub fn serve_canonical_planner_process_once(
    mut input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let report_rss = std::env::var_os(CANONICAL_PLANNER_WORKER_RSS_ENV).as_deref()
        == Some(std::ffi::OsStr::new("1"));
    if std::env::var_os(CANONICAL_PLANNER_WORKER_PERSISTENT_ENV).as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        return serve_canonical_planner_process_persistent(
            input,
            output,
            MAX_PERSISTENT_WORKER_REQUESTS,
            report_rss,
        );
    }

    let (kind, request_bytes) = read_frame(&mut input)?;
    if kind != REQUEST_KIND {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner worker expected a request frame",
        ));
    }
    let mut trailing = [0_u8; 1];
    if input.read(&mut trailing)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner worker received trailing input",
        ));
    }
    serve_canonical_planner_request(&request_bytes, &mut output, report_rss)
}

pub(super) fn serve_canonical_planner_process_persistent(
    mut input: impl Read,
    mut output: impl Write,
    max_requests: usize,
    report_rss: bool,
) -> io::Result<()> {
    for _ in 0..max_requests {
        let Some((kind, request_bytes)) = read_frame_or_eof(&mut input)? else {
            return Ok(());
        };
        if kind != REQUEST_KIND {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "canonical planner worker expected a request frame",
            ));
        }
        serve_canonical_planner_request(&request_bytes, &mut output, report_rss)?;
    }
    Ok(())
}

fn serve_canonical_planner_request(
    request_bytes: &[u8],
    output: &mut impl Write,
    report_rss: bool,
) -> io::Result<()> {
    let request = match PlannerRequest::from_canonical_bytes(request_bytes) {
        Ok(request) => request,
        Err(error) => {
            let rejection = bounded_rejection(&error.to_string());
            return write_frame(output, REJECTION_KIND, rejection.as_bytes());
        }
    };
    let result = if CanonicalFrontierPlanner::supports_descriptor(request.engine())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
    {
        CanonicalFrontierPlanner.plan(&request)
    } else if CanonicalPuctPlanner::supports_descriptor(request.engine())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
    {
        CanonicalPuctPlanner.plan(&request)
    } else if CanonicalBeamPlanner::supports_descriptor(request.engine())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
    {
        CanonicalBeamPlanner.plan(&request)
    } else {
        Err(CampaignCodecError::InvalidValue {
            reason: "canonical planner worker received an unsupported engine",
        })
    };
    match result {
        Ok(result) => {
            // Emit and flush the peak-RSS diagnostic before the stdout frame so
            // a persistent supervisor polling both pipes observes the report on
            // the same wakeup as the proposal frame.
            if report_rss {
                report_worker_peak_rss(io::stderr().lock())?;
            }
            write_frame(output, PROPOSAL_KIND, &result.proposal().canonical_bytes())
        }
        Err(error) => {
            let rejection = bounded_rejection(&error.to_string());
            write_frame(output, REJECTION_KIND, rejection.as_bytes())
        }
    }
}

fn report_worker_peak_rss(mut diagnostic: impl Write) -> io::Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let peak_rss_kib = parse_linux_peak_rss(&status)?;
    writeln!(diagnostic, "{WORKER_PEAK_RSS_PREFIX}{peak_rss_kib}")?;
    diagnostic.flush()
}

pub(super) fn parse_linux_peak_rss(status: &str) -> io::Result<u64> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing worker VmHWM"))?;
    let mut fields = line.split_whitespace();
    let value = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0);
    match (value, fields.next(), fields.next()) {
        (Some(value), Some("kB"), None) => Ok(value),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid worker VmHWM",
        )),
    }
}

pub(super) fn parse_worker_peak_rss(
    stderr: &CapturedOutput,
) -> Result<u64, CanonicalPlannerProcessError> {
    if stderr.overflow {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner worker RSS report exceeded stderr limit",
        ));
    }
    let bytes = std::str::from_utf8(&stderr.bytes).map_err(|_| {
        CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner worker RSS report is not UTF-8",
        )
    })?;
    let value = bytes
        .strip_prefix(WORKER_PEAK_RSS_PREFIX)
        .and_then(|value| value.strip_suffix('\n'))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0);
    value.ok_or(CanonicalPlannerProcessError::ProtocolViolation(
        "canonical planner worker RSS report is missing or invalid",
    ))
}

#[derive(Debug)]
pub(super) struct CapturedOutput {
    pub(super) bytes: Vec<u8>,
    pub(super) overflow: bool,
}

pub(super) fn authenticated_executable(
    path: &Path,
) -> Result<fs::Metadata, CanonicalPlannerProcessError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|source| process_io("stat-canonical-planner-executable", source))?;
    if !metadata.is_file() || metadata.mode() & 0o022 != 0 || metadata.mode() & 0o111 == 0 {
        return Err(CanonicalPlannerProcessError::InvalidConfiguration(
            "canonical planner executable is not a protected executable regular file",
        ));
    }
    Ok(metadata)
}

pub(super) fn revalidate_executable(
    path: &Path,
    original: &fs::Metadata,
) -> Result<(), CanonicalPlannerProcessError> {
    let current = authenticated_executable(path)?;
    if current.dev() != original.dev() || current.ino() != original.ino() {
        return Err(CanonicalPlannerProcessError::InvalidConfiguration(
            "canonical planner executable identity changed during spawn",
        ));
    }
    Ok(())
}

pub(super) fn valid_executable_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    path.is_absolute()
        && path.file_name().is_some()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
        && !bytes.contains(&0)
        && bytes.len() <= MAX_EXECUTABLE_PATH_BYTES
}

pub(super) fn write_frame(mut writer: impl Write, kind: u8, body: &[u8]) -> io::Result<()> {
    let body_len = u32::try_from(body.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "canonical planner frame body exceeds u32",
        )
    })?;
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    header[..8].copy_from_slice(FRAME_MAGIC);
    header[8] = kind;
    header[12..16].copy_from_slice(&body_len.to_be_bytes());
    writer.write_all(&header)?;
    writer.write_all(body)?;
    writer.flush()
}

pub(super) fn read_frame(mut reader: impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    reader.read_exact(&mut header)?;
    if &header[..8] != FRAME_MAGIC || header[9..12] != [0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame header is invalid",
        ));
    }
    let length = u32::from_be_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid frame length"))?,
    ) as usize;
    if length > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame body exceeds 64 MiB",
        ));
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok((header[8], body))
}

pub(super) fn parse_frame(bytes: &[u8]) -> Result<(u8, &[u8]), CanonicalPlannerProcessError> {
    if bytes.len() < FRAME_HEADER_BYTES || &bytes[..8] != FRAME_MAGIC || bytes[9..12] != [0, 0, 0] {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner response header is invalid",
        ));
    }
    let length = u32::from_be_bytes(bytes[12..16].try_into().map_err(|_| {
        CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner response length is invalid",
        )
    })?) as usize;
    if length > MAX_PLANNER_COMPONENT_MESSAGE_BYTES
        || bytes.len() != FRAME_HEADER_BYTES.saturating_add(length)
    {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner response body length is invalid",
        ));
    }
    if bytes[8] == REJECTION_KIND && length > MAX_REJECTION_BYTES {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner rejection exceeds 4 KiB",
        ));
    }
    Ok((bytes[8], &bytes[FRAME_HEADER_BYTES..]))
}

pub(super) fn bounded_rejection(error: &str) -> String {
    let mut end = error.len().min(MAX_REJECTION_BYTES);
    while !error.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    error[..end].to_owned()
}

pub(super) fn worker_failed(
    status: ExitStatus,
    stderr: CapturedOutput,
) -> CanonicalPlannerProcessError {
    let mut diagnostic = String::from_utf8_lossy(&stderr.bytes).into_owned();
    if stderr.overflow {
        diagnostic.push_str(" [truncated]");
    }
    CanonicalPlannerProcessError::WorkerFailed {
        status: status.code(),
        diagnostic,
    }
}

pub(super) fn process_io(
    operation: &'static str,
    source: io::Error,
) -> CanonicalPlannerProcessError {
    CanonicalPlannerProcessError::Io { operation, source }
}

pub(super) fn read_frame_or_eof(reader: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    let mut filled = 0;
    while filled < FRAME_HEADER_BYTES {
        match reader.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "canonical planner frame header was truncated",
                ));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    if &header[..8] != FRAME_MAGIC || header[9..12] != [0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame header is invalid",
        ));
    }
    let length = u32::from_be_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid frame length"))?,
    ) as usize;
    if length > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame body exceeds 64 MiB",
        ));
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some((header[8], body)))
}
