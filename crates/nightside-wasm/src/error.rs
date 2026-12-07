// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The one error type of this crate. Its `Display` text is the message of
//! the JavaScript `Error` a call throws.

use alloc::string::String;
use core::fmt;

/// Why a call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The core rejected the input. Shown as the core error's own text.
    Core(nightside_core::Error),
    /// A selection rule rejected the call (no secret in the text).
    Rule(String),
    /// A byte layout from JavaScript is malformed. The wrapper builds every
    /// layout, so this is a bug in the wrapper, not bad user input.
    Layout,
}

impl From<nightside_core::Error> for Error {
    fn from(e: nightside_core::Error) -> Self {
        Self::Core(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => fmt::Display::fmt(e, f),
            Self::Rule(text) => f.write_str(text),
            Self::Layout => f.write_str("malformed call from the JavaScript wrapper"),
        }
    }
}
