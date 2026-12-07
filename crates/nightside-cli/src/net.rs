// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTTP client of `send` and `inbox`. It only moves bytes: the
//! method, URL, header fields and body of every request come from
//! `nightside_carriers::http::client`, and every response goes back to
//! that module's readers.
//!
//! - `https` only, through ureq with rustls (the ring provider) and the
//!   bundled webpki-roots trust anchors. TLS is transport only: a
//!   descriptor is trusted for its owner signatures, never for TLS.
//! - No redirect is followed (H14: a drop must not redirect to another
//!   origin, and a client that follows redirects could be steered).
//! - No `User-Agent`, no `Accept`, no `Accept-Encoding`, no cookies, and
//!   no proxy from the environment.
//! - Every call has a timeout, and every response body a cap.
//! - The test-only switch `--insecure-plain-http-loopback` sends requests
//!   for an `https` URL whose host is a loopback address as plain HTTP,
//!   and refuses every other host.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use nightside_carriers::http::{ClientRequest, origin};

use crate::error::CliError;

/// The largest descriptor read, in bytes.
pub(crate) const DESCRIPTOR_MAX: u64 = 1 << 20;

/// The largest `inbox` page read, in bytes. 256 entries take about 12
/// KiB.
pub(crate) const INBOX_MAX: u64 = 64 * 1024;

/// The largest body of a response that is not a success, in bytes. An
/// `error` body is three.
pub(crate) const ERROR_MAX: u64 = 1024;

/// The largest body of a response to a send or an ack, which have none.
pub(crate) const EMPTY_MAX: u64 = 1024;

/// The time a whole call may take.
const TIMEOUT: Duration = Duration::from_secs(120);

/// The time to connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// A response: its status, its `Date` field (printable ASCII only, at
/// most 64 characters), and its body, within the cap.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) date: Option<String>,
    pub(crate) body: Vec<u8>,
}

/// The client for one command run.
pub(crate) struct Client {
    agent: ureq::Agent,
    plain_loopback: bool,
}

/// The host of an absolute URL, without the port, IPv6 brackets kept.
pub(crate) fn host(url: &str) -> Option<&str> {
    let (_, authority) = origin(url)?.split_once("://")?;
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        authority.get(..=end)
    } else {
        Some(authority.split(':').next().unwrap_or(authority))
    }
}

/// Whether `host` is `localhost` or a loopback IP address.
pub(crate) fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<Ipv6Addr>().is_ok_and(|a| a.is_loopback());
    }
    host.parse::<Ipv4Addr>().is_ok_and(|a| a.is_loopback())
}

impl Client {
    /// A client. With `plain_loopback`, the test-only switch is on.
    pub(crate) fn new(plain_loopback: bool) -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .https_only(!plain_loopback)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .user_agent("")
            .accept("")
            .accept_encoding("")
            .timeout_global(Some(TIMEOUT))
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
            plain_loopback,
        }
    }

    /// The URL the request is sent to: `https` as given, or, with the
    /// test-only switch, `http` for a loopback host. Plain `http` is never
    /// sent otherwise (decision 26; onion addresses need Tor, which this
    /// build does not have).
    fn transport_url(&self, url: &str) -> Result<String, CliError> {
        let Some(rest) = url.strip_prefix("https://") else {
            return Err(CliError::failure(format!(
                "refusing to send to {url}: only https is used"
            )));
        };
        if !self.plain_loopback {
            return Ok(url.to_owned());
        }
        if host(url).is_some_and(is_loopback) {
            Ok(format!("http://{rest}"))
        } else {
            Err(CliError::failure(format!(
                "--insecure-plain-http-loopback only allows loopback hosts; refusing to send to {url}"
            )))
        }
    }

    /// Sends `request` and reads the response. A 2xx body is read up to
    /// `success_max` bytes (more is an error); any other body up to
    /// [`ERROR_MAX`] bytes, and dropped if it is longer.
    pub(crate) fn send(
        &self,
        request: &ClientRequest,
        success_max: u64,
    ) -> Result<Reply, CliError> {
        let url = self.transport_url(&request.url)?;
        let shown = origin(&request.url).unwrap_or("the drop").to_owned();
        let mut builder = ureq::http::Request::builder()
            .method(request.method.as_str())
            .uri(url.as_str());
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let http_request = builder
            .body(request.body.clone())
            .map_err(|e| CliError::failure(format!("cannot build the request to {shown}: {e}")))?;
        let response = self
            .agent
            .run(http_request)
            .map_err(|e| CliError::failure(format!("cannot reach {shown}: {e}")))?;
        let status = response.status().as_u16();
        let date = response
            .headers()
            .get("date")
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.len() <= 64 && v.bytes().all(|b| (0x20..0x7f).contains(&b)))
            .map(str::to_owned);
        let success = (200..300).contains(&status);
        let cap = if success { success_max } else { ERROR_MAX };
        let body = match response.into_body().with_config().limit(cap).read_to_vec() {
            Ok(body) => body,
            Err(_) if !success => Vec::new(),
            Err(e) => {
                return Err(CliError::failure(format!(
                    "cannot read the response from {shown} (at most {cap} bytes taken): {e}"
                )));
            }
        };
        Ok(Reply { status, date, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_loopback() {
        assert_eq!(host("https://127.0.0.1:8787/v1"), Some("127.0.0.1"));
        assert_eq!(host("https://[::1]:8787/v1"), Some("[::1]"));
        assert_eq!(host("https://drop.example.com"), Some("drop.example.com"));
        for yes in ["127.0.0.1", "127.1.2.3", "[::1]", "localhost", "LOCALHOST"] {
            assert!(is_loopback(yes), "{yes}");
        }
        for no in [
            "128.0.0.1",
            "drop.example.com",
            "::1",
            "[::2]",
            "localhost.evil",
        ] {
            assert!(!is_loopback(no), "{no}");
        }
    }

    #[test]
    fn transport_urls() -> Result<(), CliError> {
        let strict = Client::new(false);
        assert_eq!(
            strict.transport_url("https://127.0.0.1:1/v1/messages")?,
            "https://127.0.0.1:1/v1/messages"
        );
        assert!(strict.transport_url("http://127.0.0.1:1/v1").is_err());
        assert!(strict.transport_url("http://abc.onion/v1").is_err());
        let test = Client::new(true);
        assert_eq!(
            test.transport_url("https://127.0.0.1:1/v1/messages")?,
            "http://127.0.0.1:1/v1/messages"
        );
        assert!(test.transport_url("https://drop.example.com/v1").is_err());
        assert!(test.transport_url("http://127.0.0.1:1/v1").is_err());
        Ok(())
    }
}
