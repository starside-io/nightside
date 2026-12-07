// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The command line's error type and exit codes.

use core::fmt;

/// Exit code for success.
pub const EXIT_SUCCESS: u8 = 0;
/// Exit code for a failed command.
pub const EXIT_FAILURE: u8 = 1;
/// Exit code for a usage error: an unknown command or option, a missing
/// or malformed argument.
pub const EXIT_USAGE: u8 = 2;

/// Why a command did not complete. The message is printed as
/// `nightside: <message>` on standard error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    /// The command line itself is wrong. Exit code 2.
    Usage(String),
    /// The command ran and failed. Exit code 1.
    Failure(String),
}

impl CliError {
    /// A usage error.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    /// A failure.
    pub fn failure(message: impl Into<String>) -> Self {
        Self::Failure(message.into())
    }

    /// The message, without the `nightside: ` prefix.
    pub fn message(&self) -> &str {
        match self {
            Self::Usage(m) | Self::Failure(m) => m,
        }
    }

    /// The process exit code for this error.
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::Failure(_) => EXIT_FAILURE,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for CliError {}
