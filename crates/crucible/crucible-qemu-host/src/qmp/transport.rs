//! Low-level JSON-line framing, deadline enforcement, and job polling for [`QmpClient`].

use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::thread;
use std::time::Duration;

use serde_json::Value;

use crate::supervision::HostSupervisionDeadline;

use super::*;

pub(super) struct QmpOperationDeadline {
    supervision: HostSupervisionDeadline,
    timeout: Duration,
}

impl QmpOperationDeadline {
    pub(super) fn new(timeout: Duration) -> Self {
        // QMP lifecycle I/O uses host realtime only to bound child liveness; the
        // resulting timestamp is never folded into virtual-time ordering state.
        Self {
            supervision: HostSupervisionDeadline::start(timeout),
            timeout,
        }
    }

    fn remaining(&self, operation: &'static str) -> Result<Duration, QmpError> {
        // See `new`: this deadline gates a host control-plane wait, not guest
        // ordering or replay-visible state.
        let Some(remaining) = self.supervision.remaining() else {
            return Err(QmpError::Timeout {
                operation,
                timeout: self.timeout,
            });
        };
        if remaining.is_zero() {
            Err(QmpError::Timeout {
                operation,
                timeout: self.timeout,
            })
        } else {
            Ok(remaining)
        }
    }
}

impl<S> QmpClient<S>
where
    S: QmpTimeoutStream,
{
    pub(super) fn read_greeting(&mut self) -> Result<QmpGreeting, QmpError> {
        let deadline = QmpOperationDeadline::new(self.io_timeout_policy.greeting_timeout);
        let response = self.read_json_line("read QMP greeting", &deadline)?;
        let Some(qmp) = response.get("QMP") else {
            return Err(QmpError::UnexpectedGreeting {
                response: response.to_string(),
            });
        };
        let Some(qmp) = qmp.as_object() else {
            return Err(QmpError::UnexpectedGreeting {
                response: response.to_string(),
            });
        };

        let greeting = QmpGreeting {
            version_present: qmp.contains_key("version"),
            capabilities_present: qmp.contains_key("capabilities"),
        };
        if !greeting.version_present || !greeting.capabilities_present {
            return Err(QmpError::UnexpectedGreeting {
                response: response.to_string(),
            });
        }

        Ok(greeting)
    }

    pub(super) fn send_command(
        &mut self,
        command: QmpCommand<'_>,
    ) -> Result<QmpCommandComplete, QmpError> {
        let command = self.send_command_return(command)?;
        Ok(QmpCommandComplete {
            command: command.command,
        })
    }

    pub(super) fn send_command_return(
        &mut self,
        command: QmpCommand<'_>,
    ) -> Result<QmpCommandReturn, QmpError> {
        self.ensure_usable()?;
        let kind = command.kind();
        let deadline = QmpOperationDeadline::new(self.io_timeout_policy.command_timeout);
        self.write_json_line(kind.wire_name(), command.request(), &deadline)?;
        self.read_command_response(kind, &deadline)
    }

    pub(super) fn read_command_response(
        &mut self,
        command: QmpCommandKind,
        deadline: &QmpOperationDeadline,
    ) -> Result<QmpCommandReturn, QmpError> {
        let mut skipped_events = 0usize;
        loop {
            let response = self.read_json_line(command.wire_name(), deadline)?;
            if response.get("event").is_some() {
                skipped_events = skipped_events.saturating_add(1);
                if skipped_events > self.io_timeout_policy.max_async_events_per_command {
                    return Err(QmpError::AsyncEventLimitExceeded {
                        command,
                        limit: self.io_timeout_policy.max_async_events_per_command,
                    });
                }
                continue;
            }
            if let Some(value) = response.get("return") {
                return Ok(QmpCommandReturn {
                    command,
                    value: value.clone(),
                });
            }
            if let Some(error) = response.get("error") {
                return Err(command_error(command, error));
            }
            return Err(QmpError::UnexpectedResponse {
                command,
                response: response.to_string(),
            });
        }
    }

    pub(super) fn wait_for_job(
        &mut self,
        command: QmpCommandKind,
        job_id: &str,
    ) -> Result<QmpCommandComplete, QmpError> {
        for attempt in 0..self.job_poll_policy.max_polls {
            let jobs = self.send_command_return(QmpCommand::QueryJobs)?;
            let Some(jobs) = jobs.value.as_array() else {
                return Err(QmpError::UnexpectedJobList {
                    command,
                    response: jobs.value.to_string(),
                });
            };
            for job in jobs {
                if job.get("id").and_then(Value::as_str) != Some(job_id) {
                    continue;
                }
                if let Some(error) = job.get("error") {
                    self.send_command(QmpCommand::JobDismiss { job_id })?;
                    return Err(QmpError::JobFailed {
                        command,
                        job_id: job_id.to_owned(),
                        detail: error.to_string(),
                    });
                }
                if job.get("status").and_then(Value::as_str) == Some("concluded") {
                    self.send_command(QmpCommand::JobDismiss { job_id })?;
                    return Ok(QmpCommandComplete { command });
                }
            }

            if attempt + 1 < self.job_poll_policy.max_polls {
                thread::sleep(self.job_poll_policy.poll_interval);
            }
        }

        Err(QmpError::JobNotConcluded {
            command,
            job_id: job_id.to_owned(),
            polls: self.job_poll_policy.max_polls,
        })
    }

    fn read_json_line(
        &mut self,
        operation: &'static str,
        deadline: &QmpOperationDeadline,
    ) -> Result<Value, QmpError> {
        let mut line = Vec::new();
        loop {
            if line.len() == self.io_timeout_policy.max_line_bytes {
                return Err(QmpError::LineTooLong {
                    operation,
                    max_bytes: self.io_timeout_policy.max_line_bytes,
                });
            }
            let remaining = deadline.remaining(operation)?;
            self.stream
                .get_mut()
                .set_qmp_read_timeout(remaining)
                .map_err(|error| QmpError::from_io("set QMP read timeout", error))?;
            let mut byte = [0u8; 1];
            let read = match self.stream.read(&mut byte) {
                Ok(read) => read,
                // Linux never restarts a socket call that carries a timeout,
                // so a handled signal or a stop/continue (including a
                // debugger attach) surfaces as EINTR. Retry within the
                // operation deadline, which the loop rechecks.
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(QmpError::from_io_with_timeout(
                        operation,
                        deadline.timeout,
                        error,
                    ));
                }
            };
            if read == 0 {
                return Err(QmpError::Io {
                    operation,
                    kind: ErrorKind::UnexpectedEof,
                });
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        serde_json::from_slice(&line).map_err(|error| QmpError::Json {
            operation,
            message: error.to_string(),
        })
    }

    fn write_json_line(
        &mut self,
        operation: &'static str,
        request: Value,
        deadline: &QmpOperationDeadline,
    ) -> Result<(), QmpError> {
        let mut line = serde_json::to_vec(&request).map_err(|error| QmpError::Json {
            operation,
            message: error.to_string(),
        })?;
        line.extend_from_slice(b"\r\n");
        let mut written = 0usize;
        while written < line.len() {
            let remaining = deadline.remaining(operation)?;
            self.stream
                .get_mut()
                .set_qmp_write_timeout(remaining)
                .map_err(|error| QmpError::from_io("set QMP write timeout", error))?;
            let count = match self.stream.get_mut().write(&line[written..]) {
                Ok(count) => count,
                // Timed socket writes are not restarted either; see
                // `read_json_line`.
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(QmpError::from_io_with_timeout(
                        "write QMP request",
                        deadline.timeout,
                        error,
                    ));
                }
            };
            if count == 0 {
                return Err(QmpError::Io {
                    operation: "write QMP request",
                    kind: ErrorKind::WriteZero,
                });
            }
            written = written.saturating_add(count);
        }
        self.stream.get_mut().flush().map_err(|error| {
            QmpError::from_io_with_timeout("flush QMP request", deadline.timeout, error)
        })
    }

    #[cfg(unix)]
    pub(super) fn write_json_line_with_descriptor(
        &mut self,
        operation: &'static str,
        request: Value,
        descriptor: BorrowedFd<'_>,
        deadline: &QmpOperationDeadline,
    ) -> Result<(), QmpError> {
        let mut line = serde_json::to_vec(&request).map_err(|error| QmpError::Json {
            operation,
            message: error.to_string(),
        })?;
        line.extend_from_slice(b"\r\n");

        let remaining = deadline.remaining(operation)?;
        self.stream
            .get_mut()
            .set_qmp_write_timeout(remaining)
            .map_err(|error| QmpError::from_io("set QMP write timeout", error))?;
        let first = self
            .stream
            .get_mut()
            .send_qmp_bytes_with_descriptor(&line, descriptor)
            .map_err(|error| {
                QmpError::from_io_with_timeout(
                    "write QMP request with descriptor",
                    deadline.timeout,
                    error,
                )
            })?;
        if first == 0 || first > line.len() {
            return Err(QmpError::DescriptorTransferLength {
                expected_maximum: line.len(),
                actual: first,
            });
        }

        let mut written = first;
        while written < line.len() {
            let remaining = deadline.remaining(operation)?;
            self.stream
                .get_mut()
                .set_qmp_write_timeout(remaining)
                .map_err(|error| QmpError::from_io("set QMP write timeout", error))?;
            let count = match self.stream.get_mut().write(&line[written..]) {
                Ok(count) => count,
                // Timed socket writes are not restarted either; see
                // `read_json_line`.
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(QmpError::from_io_with_timeout(
                        "complete QMP descriptor request",
                        deadline.timeout,
                        error,
                    ));
                }
            };
            if count == 0 {
                return Err(QmpError::Io {
                    operation: "complete QMP descriptor request",
                    kind: ErrorKind::WriteZero,
                });
            }
            written = written.saturating_add(count);
        }
        self.stream.get_mut().flush().map_err(|error| {
            QmpError::from_io_with_timeout("flush QMP descriptor request", deadline.timeout, error)
        })
    }

    pub(super) fn poison_after_descriptor_mutation_error<T>(
        &mut self,
        result: Result<T, QmpError>,
    ) -> Result<T, QmpError> {
        if result.is_err() {
            self.poisoned = true;
            self.stream.get_mut().poison_qmp_stream();
        }
        result
    }

    pub(super) fn ensure_usable(&self) -> Result<(), QmpError> {
        if self.poisoned {
            Err(QmpError::ConnectionPoisoned)
        } else {
            Ok(())
        }
    }
}

pub(super) fn snapshot_job_id(job_action: &'static str, tag: &QmpSnapshotTag) -> String {
    format!("crucible-{job_action}-{}", tag.as_str())
}

fn command_error(command: QmpCommandKind, error: &Value) -> QmpError {
    let class = error
        .get("class")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_owned();
    let description = error
        .get("desc")
        .and_then(Value::as_str)
        .unwrap_or("QMP command failed")
        .to_owned();
    QmpError::Command {
        command,
        class,
        description,
    }
}
