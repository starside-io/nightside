// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The optional request log (`--log`): only what H14 allows.
//!
//! One line per request: the start of the hour, the endpoint name, the
//! status and the error code, for example
//! `2026-12-07T10:00:00Z messages 422 suite`. Never an address, a port,
//! a header, a path, a query, an id, a cursor or a body.

use std::io::Write;
use std::sync::{Arc, Mutex};

use nightside_carriers::http::ErrorCode;

use crate::time::{hour_of, rfc3339};

/// A shared log sink. Cloning gives another handle to the same sink.
#[derive(Clone)]
pub struct Log {
    sink: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl Log {
    /// A log writing to `sink`.
    pub fn new(sink: Box<dyn Write + Send>) -> Self {
        Self {
            sink: Arc::new(Mutex::new(sink)),
        }
    }

    /// Writes one line as is. Used for the start-up lines.
    pub fn line(&self, text: &str) {
        let mut sink = self
            .sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = writeln!(sink, "{text}");
        let _ = sink.flush();
    }

    /// Logs one request. `endpoint` is a fixed name (`messages`, `inbox`,
    /// ...), never anything taken from the request.
    pub fn request(&self, now: u64, endpoint: &'static str, status: u16, code: Option<ErrorCode>) {
        let hour = rfc3339(hour_of(now));
        match code {
            Some(code) => self.line(&format!("{hour} {endpoint} {status} {}", code.name())),
            None => self.line(&format!("{hour} {endpoint} {status}")),
        }
    }
}
