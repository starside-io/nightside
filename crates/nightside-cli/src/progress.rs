// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Progress on standard error: bytes done of the total.
//!
//! On a terminal, one line rewritten in place with a carriage return (no
//! escape sequence). Otherwise one line per tenth of the total, so a log
//! file gets at most eleven lines however large the message.

use std::io::IsTerminal;

use crate::Io;
use crate::error::CliError;

/// The progress of one step, such as sealing or uploading.
pub(crate) struct Progress {
    what: &'static str,
    total: u64,
    tty: bool,
    /// The last tenth printed, off a terminal.
    tenth: Option<u64>,
    /// Whether anything is printed at all.
    on: bool,
    /// Whether a line is open on the terminal.
    open: bool,
}

impl Progress {
    /// Progress of `what` over `total` bytes. With `on` false, nothing is
    /// printed (small messages).
    pub(crate) fn new(what: &'static str, total: u64, on: bool) -> Self {
        Self {
            what,
            total,
            tty: std::io::stderr().is_terminal(),
            tenth: None,
            on,
            open: false,
        }
    }

    /// Reports `done` bytes of the total.
    pub(crate) fn update(&mut self, done: u64, io: &mut Io<'_>) -> Result<(), CliError> {
        if !self.on {
            return Ok(());
        }
        let percent = (done.saturating_mul(100))
            .checked_div(self.total)
            .unwrap_or(100);
        let line = format!(
            "nightside: {} {done} of {} bytes ({percent}%)",
            self.what, self.total
        );
        let result = if self.tty {
            self.open = true;
            write!(io.stderr, "\r{line}")
        } else {
            let tenth = percent / 10;
            if self.tenth == Some(tenth) {
                return Ok(());
            }
            self.tenth = Some(tenth);
            writeln!(io.stderr, "{line}")
        };
        result
            .and_then(|()| io.stderr.flush())
            .map_err(|e| CliError::failure(format!("cannot write to standard error: {e}")))
    }

    /// Ends the line on a terminal.
    pub(crate) fn finish(&mut self, io: &mut Io<'_>) -> Result<(), CliError> {
        if self.open {
            self.open = false;
            writeln!(io.stderr)
                .map_err(|e| CliError::failure(format!("cannot write to standard error: {e}")))?;
        }
        Ok(())
    }
}
