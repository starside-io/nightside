// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTTP client of `send` and `inbox`. It only moves bytes: the
//! method, URL, header fields and body of every request come from
//! `nightside_carriers::http::client`, and every response goes back to
//! that module's readers.
//!
//! - `https` through ureq with rustls (the ring provider) and the bundled
//!   webpki-roots trust anchors. TLS is transport only: a descriptor is
//!   trusted for its owner signatures, never for TLS.
//! - DNS over HTTPS ([`Client::send_doh`]) offers HTTP/2 first, over the
//!   same TLS and the same route ([`crate::doh_h2`]); a server that picks
//!   HTTP/1.1 gets the request through ureq. Every other request is
//!   HTTP/1.1 through ureq.
//! - With `--tor-proxy`, every request of the run goes through that SOCKS5
//!   proxy ([`crate::socks`]), with one fresh username and password for
//!   the run (spec/carriers/onion.md, O2, O3 and O5). Plain `http` is then
//!   taken for an onion host only (H15); `https` runs TLS over the tunnel,
//!   with the certificate validated as for any other address. No name is
//!   resolved on this computer: the proxy gets every host as a name.
//! - Without it, an onion host is refused before anything is sent, and
//!   never reaches the system resolver (RFC 7686, section 2).
//! - No redirect is followed (H14: a drop must not redirect to another
//!   origin, and a client that follows redirects could be steered).
//!   `Onion-Location` and every other response field but `Date` and
//!   `Retry-After` are ignored (O7): addresses come from the signed
//!   descriptor only.
//! - No `User-Agent`, no `Accept`, no `Accept-Encoding`, no cookies, and
//!   no proxy from the environment (O2, decision 3).
//! - Every call has a timeout, and every response body a cap.
//! - The test-only switch `--insecure-plain-http-loopback` sends requests
//!   for an `https` URL whose host is a loopback address as plain HTTP,
//!   and refuses every other host.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nightside_carriers::http::{ClientRequest, origin};
use ureq::config::Config;
use ureq::http::{HeaderMap, Uri};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{Connector, DefaultConnector, NextTimeout, RustlsConnector};

use crate::doh_h2::{self, Dial, Limits, Outcome};
use crate::error::CliError;
use crate::socks::{Credentials, SocksConnector, SocksError};
use crate::{Io, note};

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

/// The time a whole call through a Tor proxy may take (O5: at least 300
/// seconds per request).
const TOR_TIMEOUT: Duration = Duration::from_secs(300);

/// The time to set up a connection through a Tor proxy, the SOCKS
/// handshake and the circuit included (O5: at least 120 seconds, Tor's
/// own `SocksTimeout` default).
const TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);

/// How many times a request of an upload or a chunk read is sent before
/// its failure is final (the first try included).
const ATTEMPTS: u32 = 6;

/// The wait before the first retry; it doubles after each one.
const BACKOFF_START: Duration = Duration::from_millis(250);

/// The longest wait between two tries, `Retry-After` included.
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// A response: its status, its `Date` field (printable ASCII only, at
/// most 64 characters), its `Retry-After` in seconds when it is a plain
/// number, and its body, within the cap.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) date: Option<String>,
    pub(crate) retry_after: Option<u64>,
    pub(crate) body: Vec<u8>,
}

/// Why a request got no response.
#[derive(Debug)]
pub(crate) enum NetError {
    /// The request was refused before anything was sent (an address this
    /// run does not send to): trying again changes nothing.
    Refused(CliError),
    /// The connection failed, timed out or broke: worth another try.
    Transport(CliError),
}

impl From<NetError> for CliError {
    fn from(e: NetError) -> Self {
        match e {
            NetError::Refused(e) | NetError::Transport(e) => e,
        }
    }
}

/// How the requests of one run leave this computer.
#[derive(Debug)]
pub(crate) enum Route {
    /// Straight to the drop, `https` only. With `plain_loopback`, the
    /// test-only switch is on.
    Direct { plain_loopback: bool },
    /// Every request through the Tor proxy at `proxy`, with the run's
    /// SOCKS username and password.
    Tor {
        proxy: SocketAddr,
        credentials: Credentials,
    },
}

/// The trust anchors of a client's TLS.
#[derive(Clone, Copy)]
enum Roots {
    /// The bundled webpki-roots, always outside the tests.
    WebPki,
    /// Only this certificate (DER), for the tests' own TLS servers.
    #[cfg(test)]
    Only(&'static [u8]),
}

/// The client for one command run: one operation of spec/carriers/onion.md.
pub(crate) struct Client {
    agent: ureq::Agent,
    /// `None` when direct; else the proxy's address, for messages.
    proxy: Option<SocketAddr>,
    /// The run's SOCKS pair when through a Tor proxy, for the DNS over
    /// HTTPS connections made outside ureq.
    credentials: Option<Credentials>,
    plain_loopback: bool,
    timeout: Duration,
    connect_timeout: Duration,
    roots: Roots,
    /// The origins of DNS over HTTPS servers that picked HTTP/1.1 in this
    /// run, sent straight to ureq afterwards.
    http1: Mutex<Vec<String>>,
    /// Set by the SOCKS connector when a proxy selected "no
    /// authentication"; `warned` says the warning was printed.
    no_auth: Arc<AtomicBool>,
    warned: AtomicBool,
    /// Lookups handed to the system resolver, read by the tests.
    #[cfg_attr(not(test), allow(dead_code))]
    lookups: Arc<AtomicUsize>,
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

/// Whether `host` is an onion name: it ends in `.onion`, in any case,
/// with or without a final dot (RFC 7686).
pub(crate) fn is_onion(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() > 6
        && host
            .get(host.len() - 6..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".onion"))
}

/// Why a `--tor-proxy` value is refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProxyError {
    /// `socks5://`: the client would resolve names itself.
    Socks5,
    /// Not `socks5h://HOST:PORT`.
    Form,
    /// HOST is not a loopback IP address or `localhost`.
    NotLoopback,
}

/// Reads `socks5h://HOST:PORT` (spec/carriers/onion.md, O2 and O8). HOST
/// is a loopback IP address (`127.0.0.1`, `[::1]`) or `localhost`, which
/// is taken as 127.0.0.1 without asking any resolver. PORT is 1 to 65535.
/// A final `/` is allowed; user information, a path or a query is not.
pub(crate) fn parse_proxy(text: &str) -> Result<SocketAddr, ProxyError> {
    let lower = text.to_ascii_lowercase();
    let rest = match lower.split_once("://") {
        Some(("socks5h", _)) => text.get("socks5h://".len()..).unwrap_or(""),
        Some(("socks5", _)) => return Err(ProxyError::Socks5),
        _ => return Err(ProxyError::Form),
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = rest.rsplit_once(':').ok_or(ProxyError::Form)?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::Form);
    }
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or(ProxyError::Form)?;
    if host.is_empty() || host.contains(['@', '/', '?', '#']) {
        return Err(ProxyError::Form);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
    }
    if host.contains(['[', ']', ':']) {
        let v6 = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .ok_or(ProxyError::Form)?;
        let ip: Ipv6Addr = v6.parse().map_err(|_| ProxyError::Form)?;
        return if ip.is_loopback() {
            Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
        } else {
            Err(ProxyError::NotLoopback)
        };
    }
    match host.parse::<Ipv4Addr>() {
        Ok(ip) if ip.is_loopback() => Ok(SocketAddr::V4(SocketAddrV4::new(ip, port))),
        _ => Err(ProxyError::NotLoopback),
    }
}

/// The agent's resolver. Through a Tor proxy it resolves nothing: the
/// proxy gets every host as a name, and the SOCKS connector ignores the
/// (empty) addresses. Direct, it refuses an onion name and hands every
/// other host to the system resolver, counting the lookups.
#[derive(Debug)]
struct GuardResolver {
    tor: bool,
    lookups: Arc<AtomicUsize>,
}

impl Resolver for GuardResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if self.tor {
            return Ok(self.empty());
        }
        if uri.host().is_none_or(is_onion) {
            return Err(ureq::Error::HostNotFound);
        }
        self.lookups.fetch_add(1, Ordering::Relaxed);
        DefaultResolver::default().resolve(uri, config, timeout)
    }
}

impl Client {
    /// A client for one run.
    pub(crate) fn new(route: Route) -> Self {
        Self::with_roots(route, Roots::WebPki)
    }

    /// A client for the tests that trusts only the certificate `der`.
    #[cfg(test)]
    pub(crate) fn trusting(route: Route, der: &'static [u8]) -> Self {
        Self::with_roots(route, Roots::Only(der))
    }

    fn with_roots(route: Route, roots: Roots) -> Self {
        let (plain_loopback, tor) = match &route {
            Route::Direct { plain_loopback } => (*plain_loopback, false),
            Route::Tor { .. } => (false, true),
        };
        let (timeout, connect_timeout) = if tor {
            (TOR_TIMEOUT, TOR_CONNECT_TIMEOUT)
        } else {
            (TIMEOUT, CONNECT_TIMEOUT)
        };
        let builder = ureq::Agent::config_builder();
        #[cfg(test)]
        let builder = match roots {
            Roots::WebPki => builder,
            Roots::Only(der) => builder.tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::new_with_certs(&[
                        ureq::tls::Certificate::from_der(der),
                    ]))
                    .build(),
            ),
        };
        let config = builder
            .http_status_as_error(false)
            // Through Tor, plain http is for onion hosts, which
            // `transport_url` checks before every request.
            .https_only(!plain_loopback && !tor)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .user_agent("")
            .accept("")
            .accept_encoding("")
            .timeout_global(Some(timeout))
            .timeout_connect(Some(connect_timeout))
            .build();
        let lookups = Arc::new(AtomicUsize::new(0));
        let resolver = GuardResolver {
            tor,
            lookups: Arc::clone(&lookups),
        };
        let no_auth = Arc::new(AtomicBool::new(false));
        let (agent, proxy, tor_credentials) = match route {
            Route::Direct { .. } => (
                ureq::Agent::with_parts(config, DefaultConnector::new(), resolver),
                None,
                None,
            ),
            Route::Tor { proxy, credentials } => {
                let connector = ()
                    .chain(SocksConnector {
                        proxy,
                        credentials: credentials.clone(),
                        no_auth: Arc::clone(&no_auth),
                        connect_timeout,
                    })
                    .chain(RustlsConnector::default());
                (
                    ureq::Agent::with_parts(config, connector, resolver),
                    Some(proxy),
                    Some(credentials),
                )
            }
        };
        Self {
            agent,
            proxy,
            credentials: tor_credentials,
            plain_loopback,
            timeout,
            connect_timeout,
            roots,
            http1: Mutex::new(Vec::new()),
            no_auth,
            warned: AtomicBool::new(false),
            lookups,
        }
    }

    /// Whether requests go through a Tor proxy.
    pub(crate) fn through_tor(&self) -> bool {
        self.proxy.is_some()
    }

    /// The number of lookups handed to the system resolver so far.
    #[cfg(test)]
    pub(crate) fn system_lookups(&self) -> usize {
        self.lookups.load(Ordering::Relaxed)
    }

    /// The URL the request is sent to. Direct: `https` as given, or, with
    /// the test-only switch, `http` for a loopback host; an onion host is
    /// refused (O2). Through Tor: `https` as given, and plain `http` for
    /// an onion host only (H15, decision 26).
    fn transport_url(&self, url: &str) -> Result<String, CliError> {
        let onion = host(url).is_some_and(is_onion);
        if self.proxy.is_some() {
            return if url.starts_with("https://") || (url.starts_with("http://") && onion) {
                Ok(url.to_owned())
            } else {
                Err(CliError::failure(format!(
                    "refusing to send to {url}: only https is used, and plain http only for an onion address"
                )))
            };
        }
        if onion {
            return Err(CliError::failure(format!(
                "{url} is an onion address, reachable only through Tor: pass --tor-proxy socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
            )));
        }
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

    /// Prints, once per run, that the proxy gave no stream isolation (O3).
    pub(crate) fn warn_no_auth(&self, io: &mut Io<'_>) -> Result<(), CliError> {
        if self.no_auth.load(Ordering::Relaxed) && !self.warned.swap(true, Ordering::Relaxed) {
            note(
                io,
                "warning: the Tor proxy accepts only no authentication, so this run's connections may share a Tor circuit with other traffic (no stream isolation)",
            )?;
        }
        Ok(())
    }

    /// Sends `request` and reads the response. A 2xx body is read up to
    /// `success_max` bytes (more is an error); any other body up to
    /// [`ERROR_MAX`] bytes, and dropped if it is longer.
    pub(crate) fn send(
        &self,
        request: &ClientRequest,
        success_max: u64,
        io: &mut Io<'_>,
    ) -> Result<Reply, CliError> {
        let result = self.exchange(request, success_max);
        self.warn_no_auth(io)?;
        result.map_err(CliError::from)
    }

    /// Sends a DNS over HTTPS request (RFC 8484) as [`Client::send`] does,
    /// over HTTP/2 when the server picks it in TLS (ALPN), else over
    /// HTTP/1.1 through ureq. Plain `http` (an onion server through Tor,
    /// or the test-only switch) is HTTP/1.1.
    pub(crate) fn send_doh(
        &self,
        request: &ClientRequest,
        success_max: u64,
        io: &mut Io<'_>,
    ) -> Result<Reply, CliError> {
        let result = self.exchange_doh(request, success_max);
        self.warn_no_auth(io)?;
        result.map_err(CliError::from)
    }

    /// One DNS over HTTPS request and its response, without retry or
    /// warning.
    fn exchange_doh(&self, request: &ClientRequest, success_max: u64) -> Result<Reply, NetError> {
        let url = self
            .transport_url(&request.url)
            .map_err(NetError::Refused)?;
        let shown = origin(&request.url).unwrap_or("the drop").to_owned();
        let http1 = self.http1.lock().is_ok_and(|known| known.contains(&shown));
        if !url.starts_with("https://") || http1 {
            return self.exchange(request, success_max);
        }
        let through = match self.proxy {
            Some(proxy) => format!(" through the Tor proxy at {proxy}"),
            None => String::new(),
        };
        let dial = match (self.proxy, &self.credentials) {
            (Some(proxy), Some(credentials)) => Dial::Tor {
                proxy,
                credentials,
                no_auth: &self.no_auth,
            },
            (None, _) => Dial::Direct {
                lookups: &self.lookups,
            },
            // Never built: a proxy always comes with its pair. Refused
            // rather than sent direct.
            (Some(_), None) => {
                return Err(NetError::Refused(CliError::failure(format!(
                    "refusing to send to {shown}: no SOCKS username and password for the Tor proxy"
                ))));
            }
        };
        let roots = match self.roots {
            Roots::WebPki => doh_h2::webpki_roots(),
            #[cfg(test)]
            Roots::Only(der) => {
                let mut roots = tokio_rustls::rustls::RootCertStore::empty();
                roots.add_parsable_certificates([der.into()]);
                roots
            }
        };
        let tls = doh_h2::tls_config(roots).map_err(|e| {
            NetError::Refused(CliError::failure(format!(
                "cannot set up TLS for {shown}: {e}"
            )))
        })?;
        let limits = Limits {
            connect: self.connect_timeout,
            total: self.timeout,
        };
        match doh_h2::exchange(
            &dial,
            tls,
            &limits,
            &url,
            request,
            success_max,
            &shown,
            &through,
        )? {
            Outcome::Reply(reply) => Ok(reply),
            Outcome::Http1 => {
                if let Ok(mut known) = self.http1.lock() {
                    known.push(shown);
                }
                self.exchange(request, success_max)
            }
        }
    }

    /// Sends the request `make` builds, and sends a new one when the
    /// connection fails or the drop answers 429, 500, 502, 503 or 504:
    /// at most [`ATTEMPTS`] tries, waiting [`BACKOFF_START`] and then
    /// twice as long each time, or the response's `Retry-After`, never
    /// more than [`BACKOFF_MAX`]. `make` runs once per try, so a signed
    /// owner request gets a fresh time and nonce each time (the drop's
    /// replay cache refuses a request sent twice, H7). Every try goes
    /// through this client, so through Tor it keeps the run's SOCKS pair
    /// (O3). Writes nothing: the caller warns with [`Client::warn_no_auth`].
    pub(crate) fn send_retrying(
        &self,
        make: &dyn Fn() -> Result<ClientRequest, CliError>,
        success_max: u64,
    ) -> Result<Reply, CliError> {
        let mut wait = BACKOFF_START;
        let mut attempt = 1;
        loop {
            let last = attempt >= ATTEMPTS;
            let pause = match self.exchange(&make()?, success_max) {
                Ok(reply) if !last && matches!(reply.status, 429 | 500 | 502 | 503 | 504) => reply
                    .retry_after
                    .map_or(wait, Duration::from_secs)
                    .min(BACKOFF_MAX),
                Ok(reply) => return Ok(reply),
                Err(NetError::Transport(_)) if !last => wait,
                Err(e) => return Err(e.into()),
            };
            std::thread::sleep(pause);
            wait = (wait * 2).min(BACKOFF_MAX);
            attempt += 1;
        }
    }

    /// One request and its response, without retry or warning.
    pub(crate) fn exchange(
        &self,
        request: &ClientRequest,
        success_max: u64,
    ) -> Result<Reply, NetError> {
        let url = self
            .transport_url(&request.url)
            .map_err(NetError::Refused)?;
        let shown = origin(&request.url).unwrap_or("the drop").to_owned();
        let through = match self.proxy {
            Some(proxy) => format!(" through the Tor proxy at {proxy}"),
            None => String::new(),
        };
        let mut builder = ureq::http::Request::builder()
            .method(request.method.as_str())
            .uri(url.as_str());
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let http_request = builder.body(request.body.as_slice()).map_err(|e| {
            NetError::Refused(CliError::failure(format!(
                "cannot build the request to {shown}: {e}"
            )))
        })?;
        let response = self.agent.run(http_request).map_err(|e| {
            NetError::Transport(CliError::failure(format!(
                "cannot reach {shown}{through}: {}",
                describe(&e)
            )))
        })?;
        let status = response.status().as_u16();
        let date = header_field(response.headers(), "date");
        let retry_after = retry_after(response.headers());
        let success = (200..300).contains(&status);
        let cap = if success { success_max } else { ERROR_MAX };
        // ureq's limit refuses a read once `limit` bytes are in, even at
        // the end of the body, so it is one more than the cap, which is
        // then checked here.
        let body = match response
            .into_body()
            .with_config()
            .limit(cap.saturating_add(1))
            .read_to_vec()
        {
            Ok(body) if body.len() as u64 > cap && success => {
                return Err(NetError::Refused(CliError::failure(format!(
                    "cannot read the response from {shown} (at most {cap} bytes taken): the response body is larger"
                ))));
            }
            Ok(body) if body.len() as u64 > cap => Vec::new(),
            Ok(body) => body,
            Err(_) if !success => Vec::new(),
            Err(e) => {
                let error = CliError::failure(format!(
                    "cannot read the response from {shown} (at most {cap} bytes taken): {e}"
                ));
                // A body over the cap is the drop's answer, not a broken
                // connection: sending again would get the same.
                return Err(match e {
                    ureq::Error::BodyExceedsLimit(_) => NetError::Refused(error),
                    _ => NetError::Transport(error),
                });
            }
        };
        Ok(Reply {
            status,
            date,
            retry_after,
            body,
        })
    }
}

/// A response field: printable ASCII only, at most 64 characters.
pub(crate) fn header_field(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 64 && v.bytes().all(|b| (0x20..0x7f).contains(&b)))
        .map(str::to_owned)
}

/// The `Retry-After` field in seconds, when it is a plain number.
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<u64> {
    header_field(headers, "retry-after").and_then(|v| {
        let v = v.trim();
        (!v.is_empty() && v.len() <= 9 && v.bytes().all(|b| b.is_ascii_digit()))
            .then(|| v.parse().ok())
            .flatten()
    })
}

/// A ureq error as one clause; a SOCKS failure without ureq's prefix.
fn describe(e: &ureq::Error) -> String {
    if let ureq::Error::Other(inner) = e
        && let Some(socks) = inner.downcast_ref::<SocksError>()
    {
        return socks.to_string();
    }
    e.to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    fn direct(plain_loopback: bool) -> Client {
        Client::new(Route::Direct { plain_loopback })
    }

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
    fn onion_names() {
        for yes in ["abc.onion", "ABC.ONION", "abc.onion.", "a.b.onion"] {
            assert!(is_onion(yes), "{yes}");
        }
        for no in ["onion", ".onion", "abc.onion.example", "abconion", ""] {
            assert!(!is_onion(no), "{no}");
        }
    }

    #[test]
    fn proxies() {
        let v4 = |a: [u8; 4], p| SocketAddr::from((a, p));
        assert_eq!(
            parse_proxy("socks5h://127.0.0.1:9050"),
            Ok(v4([127, 0, 0, 1], 9050))
        );
        assert_eq!(
            parse_proxy("socks5h://127.0.0.1:9050/"),
            Ok(v4([127, 0, 0, 1], 9050))
        );
        assert_eq!(
            parse_proxy("SOCKS5H://127.1.2.3:1"),
            Ok(v4([127, 1, 2, 3], 1))
        );
        assert_eq!(
            parse_proxy("socks5h://localhost:9150"),
            Ok(v4([127, 0, 0, 1], 9150))
        );
        assert_eq!(
            parse_proxy("socks5h://[::1]:9050"),
            Ok(SocketAddr::from((Ipv6Addr::LOCALHOST, 9050)))
        );
        assert_eq!(
            parse_proxy("socks5://127.0.0.1:9050"),
            Err(ProxyError::Socks5)
        );
        for form in [
            "127.0.0.1:9050",
            "socks4a://127.0.0.1:9050",
            "http://127.0.0.1:9050",
            "socks5h://127.0.0.1",
            "socks5h://127.0.0.1:",
            "socks5h://127.0.0.1:0",
            "socks5h://127.0.0.1:65536",
            "socks5h://127.0.0.1:+1",
            "socks5h://a:b@127.0.0.1:9050",
            "socks5h://127.0.0.1:9050/x",
            "socks5h://:9050",
            "socks5h://[::1:9050",
        ] {
            assert_eq!(parse_proxy(form), Err(ProxyError::Form), "{form}");
        }
        for remote in [
            "socks5h://10.0.0.1:9050",
            "socks5h://0.0.0.0:9050",
            "socks5h://tor.example.com:9050",
            "socks5h://localhost.example:9050",
            "socks5h://[::2]:9050",
        ] {
            assert_eq!(
                parse_proxy(remote),
                Err(ProxyError::NotLoopback),
                "{remote}"
            );
        }
    }

    #[test]
    fn transport_urls() -> Result<(), CliError> {
        let strict = direct(false);
        assert_eq!(
            strict.transport_url("https://127.0.0.1:1/v1/messages")?,
            "https://127.0.0.1:1/v1/messages"
        );
        assert!(strict.transport_url("http://127.0.0.1:1/v1").is_err());
        assert!(strict.transport_url("http://abc.onion/v1").is_err());
        assert!(strict.transport_url("https://abc.onion/v1").is_err());
        let test = direct(true);
        assert_eq!(
            test.transport_url("https://127.0.0.1:1/v1/messages")?,
            "http://127.0.0.1:1/v1/messages"
        );
        assert!(test.transport_url("https://drop.example.com/v1").is_err());
        assert!(test.transport_url("http://127.0.0.1:1/v1").is_err());
        assert!(test.transport_url("https://abc.onion/v1").is_err());
        let tor = Client::new(Route::Tor {
            proxy: SocketAddr::from(([127, 0, 0, 1], 9)),
            credentials: Credentials::fresh()?,
        });
        assert!(tor.through_tor());
        assert_eq!(
            tor.transport_url("http://abc.onion/v1")?,
            "http://abc.onion/v1"
        );
        assert_eq!(
            tor.transport_url("https://abc.onion/v1")?,
            "https://abc.onion/v1"
        );
        assert_eq!(
            tor.transport_url("https://drop.example.com/v1")?,
            "https://drop.example.com/v1"
        );
        assert!(tor.transport_url("http://drop.example.com/v1").is_err());
        assert!(tor.transport_url("http://127.0.0.1:1/v1").is_err());
        Ok(())
    }

    /// One CONNECT a fake proxy took: address type, host, port, username,
    /// password.
    type Seen = (u8, String, u16, String, String);

    /// A one-connection SOCKS5 proxy on 127.0.0.1 that takes username and
    /// password, records the CONNECT, and answers the HTTP request itself.
    fn fake_proxy() -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            let mut b = [0u8; 512];
            s.read_exact(&mut b[..4]).unwrap();
            s.write_all(&[5, 2]).unwrap();
            s.read_exact(&mut b[..2]).unwrap();
            let ulen = usize::from(b[1]);
            s.read_exact(&mut b[..ulen + 1]).unwrap();
            let user = String::from_utf8(b[..ulen].to_vec()).unwrap();
            let plen = usize::from(b[ulen]);
            s.read_exact(&mut b[..plen]).unwrap();
            let pass = String::from_utf8(b[..plen].to_vec()).unwrap();
            s.write_all(&[1, 0]).unwrap();
            s.read_exact(&mut b[..5]).unwrap();
            let (atyp, len) = (b[3], usize::from(b[4]));
            s.read_exact(&mut b[..len + 2]).unwrap();
            let host = String::from_utf8(b[..len].to_vec()).unwrap();
            let port = u16::from_be_bytes([b[len], b[len + 1]]);
            record.lock().unwrap().push((atyp, host, port, user, pass));
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let _ = s.read(&mut b);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nOnion-Location: http://other.onion/\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        (addr, seen)
    }

    fn get(url: &str) -> ClientRequest {
        ClientRequest {
            method: "GET".into(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn with_io<T>(f: impl FnOnce(&mut Io<'_>) -> T) -> (T, String) {
        let mut stdin: &[u8] = &[];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let out = f(&mut Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        });
        (out, String::from_utf8(stderr).unwrap())
    }

    #[test]
    fn onion_name_never_reaches_the_system_resolver() -> Result<(), CliError> {
        // Through the proxy: the name goes to it, unresolved, as ATYP 3.
        let (proxy, seen) = fake_proxy();
        let credentials = Credentials::fresh()?;
        let tor = Client::new(Route::Tor {
            proxy,
            credentials: credentials.clone(),
        });
        let (reply, stderr) = with_io(|io| tor.send(&get("http://exampleabcxyz.onion/x"), 16, io));
        let reply = reply?;
        assert_eq!((reply.status, reply.body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(stderr, "", "no warning when the proxy takes the pair");
        assert_eq!(tor.system_lookups(), 0);
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[(
                3,
                "exampleabcxyz.onion".to_owned(),
                80,
                credentials.username,
                credentials.password
            )]
        );

        // Direct: refused before any connection or lookup.
        for plain_loopback in [false, true] {
            let client = direct(plain_loopback);
            for url in [
                "http://exampleabcxyz.onion/x",
                "https://exampleabcxyz.onion/x",
            ] {
                let (result, _) = with_io(|io| client.send(&get(url), 16, io));
                let err = result.err().unwrap();
                assert!(err.message().contains("pass --tor-proxy"), "{err}");
            }
            assert_eq!(client.system_lookups(), 0);
        }
        // Even asked directly, the resolver refuses an onion name.
        let lookups = Arc::new(AtomicUsize::new(0));
        let resolver = GuardResolver {
            tor: false,
            lookups: Arc::clone(&lookups),
        };
        let uri: Uri = "http://exampleabcxyz.onion/".parse().unwrap();
        let config = Config::default();
        assert!(
            resolver
                .resolve(&uri, &config, NextTimeout::default())
                .is_err()
        );
        assert_eq!(lookups.load(Ordering::Relaxed), 0);
        Ok(())
    }
}
