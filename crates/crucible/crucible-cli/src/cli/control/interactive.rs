//! Interactive stdin/line command drivers, query rendering, and command parsing.

use super::*;

pub(in super::super) enum InteractiveCommandDriver<'a> {
    Preparsed(&'a [SessionCommandKind]),
    Stdin,
}

/// Terminal state captured while the live session still accepts evidence queries.
pub(in super::super) struct InteractiveTerminalEvidence {
    /// Authoritative snapshot returned by the accepted stop command.
    pub(in super::super) snapshot: Box<crucible_session::EngineSnapshot>,
    /// Canonical signal-fault trace queried immediately before stopping.
    pub(in super::super) resolved_effect_trace: Option<Vec<u8>>,
    /// Original samples taken while the paused terminal nodes remain owned.
    pub(in super::super) fingerprints: Vec<crucible_engine::FingerprintSample>,
}

pub(in super::super) async fn drive_interactive_stdin_commands(
    control: &crucible_control_client::ClientControlStream,
    command_id: &mut u64,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
    sampling_plan: Option<&RunInvocationPlan>,
) -> Result<Option<InteractiveTerminalEvidence>, CliError> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    drive_interactive_command_reader(
        control,
        command_id,
        acknowledged_commands,
        stdin.lock(),
        &mut stdout,
        sampling_plan,
    )
    .await
}

pub(in super::super) async fn drive_interactive_command_reader<R, W>(
    control: &crucible_control_client::ClientControlStream,
    command_id: &mut u64,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
    reader: R,
    writer: &mut W,
    sampling_plan: Option<&RunInvocationPlan>,
) -> Result<Option<InteractiveTerminalEvidence>, CliError>
where
    R: BufRead,
    W: Write,
{
    let mut terminal_evidence = None;
    for line in reader.lines() {
        let line = line?;
        let Some(command) = parse_interactive_session_command_line(&line)? else {
            continue;
        };
        let model_command = cli_stream_command(command)?;
        let fingerprints = if command == SessionCommandKind::Stop {
            interactive_terminal_fingerprints(
                control,
                command_id,
                acknowledged_commands,
                sampling_plan,
            )
            .await?
        } else {
            Vec::new()
        };
        let resolved_effect_trace = if command == SessionCommandKind::Stop {
            query_resolved_effect_trace(control, command_id, acknowledged_commands).await?
        } else {
            None
        };
        let response = acknowledge_stream_command_payload(
            control,
            command_id,
            model_command,
            acknowledged_commands,
        )
        .await?;
        writeln!(
            writer,
            "interactive-ack\tcommand={}\tstatus=accepted",
            session_command_name(command)
        )?;
        if command == SessionCommandKind::Query {
            write_interactive_query_result(writer, response.query_result.as_ref())?;
        }
        if command == SessionCommandKind::Stop {
            terminal_evidence = Some(InteractiveTerminalEvidence {
                snapshot: terminal_snapshot_from_stop_response(response)?,
                resolved_effect_trace,
                fingerprints,
            });
        }
        writer.flush()?;
        if command == SessionCommandKind::Stop {
            break;
        }
    }
    Ok(terminal_evidence)
}

fn write_interactive_query_result<W: Write>(
    writer: &mut W,
    result: Option<&QueryResult>,
) -> Result<(), CliError> {
    match result {
        Some(QueryResult::State(state)) => write_interactive_query_state(writer, state),
        Some(other) => Err(backend_error(format!(
            "interactive state query returned unexpected payload: {other:?}"
        ))),
        None => Err(backend_error("interactive state query returned no payload")),
    }
}

/// Writes the agent-readable lifecycle state returned by an interactive query.
///
/// # Errors
///
/// Returns [`CliError`] when the output stream cannot accept the line.
pub(in super::super) fn write_interactive_query_state<W: Write>(
    writer: &mut W,
    state: impl std::fmt::Debug,
) -> Result<(), CliError> {
    writeln!(
        writer,
        "interactive-query\tstate={}",
        format!("{state:?}").to_ascii_lowercase()
    )?;
    Ok(())
}

pub(super) fn terminal_snapshot_from_stop_response(
    response: crucible_control_api::SendResponse,
) -> Result<Box<crucible_session::EngineSnapshot>, CliError> {
    match response.query_result {
        Some(QueryResult::Snapshot(snapshot)) => Ok(snapshot),
        Some(other) => Err(backend_error(format!(
            "interactive stop returned unexpected terminal payload: {other:?}"
        ))),
        None => Err(backend_error(
            "interactive stop returned no terminal snapshot",
        )),
    }
}

#[cfg(test)]
pub(in super::super) fn parse_interactive_session_commands(
    input: &str,
) -> Result<Vec<SessionCommandKind>, CliError> {
    input
        .lines()
        .filter_map(|line| parse_interactive_session_command_line(line).transpose())
        .collect()
}

pub(in super::super) fn parse_interactive_session_command_line(
    line: &str,
) -> Result<Option<SessionCommandKind>, CliError> {
    let command = line.split('#').next().unwrap_or("").trim();
    if command.is_empty() {
        Ok(None)
    } else {
        parse_interactive_session_command(command).map(Some)
    }
}

pub(in super::super) fn parse_interactive_session_command(
    command: &str,
) -> Result<SessionCommandKind, CliError> {
    match command {
        "continue" => Ok(SessionCommandKind::Continue),
        "pause" => Ok(SessionCommandKind::Pause),
        "step-quantum" => Ok(SessionCommandKind::StepQuantum),
        "step-event" => Ok(SessionCommandKind::StepEvent),
        "step-assertion" => Ok(SessionCommandKind::StepAssertion),
        "step-timer" => Ok(SessionCommandKind::StepTimer),
        "step-duration" => Ok(SessionCommandKind::StepDuration),
        "create-savepoint" => Ok(SessionCommandKind::CreateSavepoint),
        "fork" => Ok(SessionCommandKind::Fork),
        "query" => Ok(SessionCommandKind::Query),
        "stop" => Ok(SessionCommandKind::Stop),
        _ => Err(usage_error(format!(
            "unknown interactive session command `{command}`"
        ))),
    }
}
