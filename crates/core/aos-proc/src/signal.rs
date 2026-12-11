//! Graceful-shutdown Unix signal waiting (`SIGINT` and `SIGTERM`).
//!
//! Servers and daemons await [`wait_for_shutdown_signal`] so interactive
//! interrupts and service-manager termination requests share one drain path.

use std::fmt;
use std::io;

use tokio::signal::unix::{SignalKind, signal};

/// Unix termination signal that triggered graceful shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownSignal {
    /// Interactive interrupt (`SIGINT`).
    Interrupt,
    /// Termination request (`SIGTERM`).
    Terminate,
}

impl ShutdownSignal {
    /// Returns the conventional POSIX signal name (`"SIGINT"` or `"SIGTERM"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }
}

impl fmt::Display for ShutdownSignal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Waits until the process receives either `SIGINT` or `SIGTERM`.
///
/// Both handlers are registered before awaiting so neither signal is lost
/// between registration and polling.
///
/// # Errors
///
/// Returns an [`io::Error`] if registering either Unix signal handler fails.
///
/// # Examples
///
/// ```no_run
/// # async fn example() -> std::io::Result<()> {
/// let signal = aos_proc::signal::wait_for_shutdown_signal().await?;
/// eprintln!("received {signal}");
/// # Ok(())
/// # }
/// ```
pub async fn wait_for_shutdown_signal() -> io::Result<ShutdownSignal> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let received = tokio::select! {
        _ = sigint.recv() => ShutdownSignal::Interrupt,
        _ = sigterm.recv() => ShutdownSignal::Terminate,
    };
    Ok(received)
}
