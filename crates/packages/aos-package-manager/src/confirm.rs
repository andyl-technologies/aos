//! Shared interactive confirmation prompt for mutating `apm` commands.
//!
//! Prompts always write directly to standard error rather than through
//! [`aos_cli_ui::output::Printer`], so `--quiet` or output formatting never
//! hides the prompt. When standard input is not an interactive terminal or
//! reaches EOF immediately, confirmation fails closed instead of silently
//! approving the mutation.

use std::io::{self, BufRead, IsTerminal, Write};

use anyhow::{Context, Result, bail};

use crate::error::PackageError;

/// Prompts for interactive Y/n confirmation on standard error.
///
/// # Errors
///
/// Returns an error if standard input is not a terminal or hits EOF before a
/// response is entered, if writing the prompt or reading input fails, or
/// [`PackageError::UserCancelled`] if the caller declines.
pub(crate) fn confirm() -> Result<()> {
    let stdin = io::stdin();
    let is_terminal = stdin.is_terminal();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr().lock();
    confirm_with_io(is_terminal, &mut reader, &mut stderr)
}

/// Pure core of [`confirm`] with injectable TTY state and I/O streams.
fn confirm_with_io<R: BufRead, W: Write>(
    is_terminal: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    if !is_terminal {
        bail!(
            "confirmation required on a non-interactive terminal. Pass --yes to confirm non-interactively."
        );
    }

    write!(writer, "Do you want to continue? [Y/n] ").context("writing confirmation prompt")?;
    writer.flush().context("flushing confirmation prompt")?;

    let mut input = String::new();
    let bytes_read = reader
        .read_line(&mut input)
        .context("reading user confirmation")?;
    if bytes_read == 0 {
        bail!("confirmation aborted at end of input. Pass --yes to confirm non-interactively.");
    }

    let trimmed = input.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "y" || trimmed == "yes" {
        Ok(())
    } else {
        Err(PackageError::UserCancelled.into())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn non_interactive_stdin_fails_closed() {
        let mut reader = Cursor::new(b"y\n".to_vec());
        let mut stderr = Vec::new();
        let err = confirm_with_io(false, &mut reader, &mut stderr)
            .expect_err("non-interactive stdin must fail closed");
        assert!(
            err.to_string()
                .contains("Pass --yes to confirm non-interactively")
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn eof_on_terminal_fails_closed() {
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut stderr = Vec::new();
        let err =
            confirm_with_io(true, &mut reader, &mut stderr).expect_err("EOF must fail closed");
        assert!(
            err.to_string()
                .contains("Pass --yes to confirm non-interactively")
        );
        assert_eq!(
            String::from_utf8(stderr).expect("UTF-8 prompt"),
            "Do you want to continue? [Y/n] "
        );
    }

    #[test]
    fn interactive_enter_and_yes_confirm() {
        for response in ["\n", "y\n", "Y\n", "yes\n", "YES\n"] {
            let mut reader = Cursor::new(response.as_bytes());
            let mut stderr = Vec::new();
            confirm_with_io(true, &mut reader, &mut stderr)
                .unwrap_or_else(|err| panic!("expected {response:?} to confirm: {err}"));
            assert_eq!(
                String::from_utf8(stderr).expect("UTF-8 prompt"),
                "Do you want to continue? [Y/n] "
            );
        }
    }

    #[test]
    fn interactive_no_or_other_cancels() {
        for response in ["n\n", "no\n", "q\n"] {
            let mut reader = Cursor::new(response.as_bytes());
            let mut stderr = Vec::new();
            let err =
                confirm_with_io(true, &mut reader, &mut stderr).expect_err("decline should cancel");
            assert!(matches!(
                err.downcast_ref::<PackageError>(),
                Some(PackageError::UserCancelled)
            ));
        }
    }
}
