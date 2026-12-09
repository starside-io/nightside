// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What `send` and `inbox` share: where the descriptor comes from, its
//! verification, the route of the run's requests (direct or through a Tor
//! proxy), the choice of a carrier address (spec/carriers/onion.md, O4),
//! and the messages for a refused request.

use std::ffi::OsStr;
use std::time::{SystemTime, UNIX_EPOCH};

use nightside_carriers::http::{ClientError, check_addr, descriptor_request, read_descriptor};
use nightside_core::{CarrierKind, Descriptor};

use crate::args::{self, usage};
use crate::error::CliError;
use crate::files::read_input;
use crate::net::{self, Client, ProxyError, Reply, Route};
use crate::socks::Credentials;
use crate::{Io, note};

/// The test-only option of `send` and `inbox`.
pub(crate) const PLAIN_LOOPBACK: &str = "insecure-plain-http-loopback";

/// The Tor proxy option of `send` and `inbox` (O8).
pub(crate) const TOR_PROXY: &str = "tor-proxy";

/// The explicit address choice of `send` and `inbox` (O4, O8).
pub(crate) const VIA: &str = "via";

/// Where the descriptor comes from.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source<'a> {
    /// A carrier address or an origin: the descriptor is fetched from
    /// `/.well-known/nightside` on its origin (H2, H5).
    Url(&'a str),
    /// A local descriptor file ('-' for standard input).
    File(&'a OsStr),
}

impl Source<'_> {
    /// Whether this is a URL with an onion host.
    fn is_onion(&self) -> bool {
        matches!(self, Source::Url(url) if net::host(url).is_some_and(net::is_onion))
    }
}

/// Reads the WHERE of `--to` or `--at`: an `https` URL, an `http` URL
/// with an onion host, or a file.
pub(crate) fn source<'a>(cmd: &str, opt: &str, value: &'a OsStr) -> Result<Source<'a>, CliError> {
    let Some(text) = value.to_str() else {
        return Ok(Source::File(value));
    };
    if text.starts_with("http://") {
        if net::host(text).is_some_and(net::is_onion) {
            check_addr(CarrierKind::Onion, text)
                .map_err(|e| usage(cmd, format!("--{opt} {text}: {e}")))?;
            return Ok(Source::Url(text));
        }
        return Err(usage(
            cmd,
            format!("--{opt} must be an https URL; plain http is only for onion addresses"),
        ));
    }
    if text.starts_with("https://") {
        check_addr(CarrierKind::Http, text)
            .map_err(|e| usage(cmd, format!("--{opt} {text}: {e}")))?;
        return Ok(Source::Url(text));
    }
    Ok(Source::File(value))
}

/// The user's explicit choice of `--via`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    Onion,
    Http,
}

/// Which address kind the run asked for (O4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    /// An onion `--to` or `--at`, or `--via onion`: onion only (O4, 1).
    Onion,
    /// `--via http` (O4, 4).
    Http,
    /// Nothing asked (O4, 2 and 3).
    Any,
}

/// How the run picks its carrier address.
#[derive(Debug)]
pub(crate) struct Choice {
    want: Want,
    tor: bool,
}

/// Reads `--tor-proxy`, `--via` and the test-only switch, checks them
/// against WHERE before any network request (O2: fail closed), and
/// returns the run's client and address choice. With a proxy, the
/// client sends every request of the run through it, with one fresh
/// SOCKS username and password (O3).
pub(crate) fn connect(
    cmd: &str,
    opt: &str,
    parsed: &args::Parsed,
    source: &Source<'_>,
    io: &mut Io<'_>,
) -> Result<(Client, Choice), CliError> {
    let proxy = parsed
        .value(TOR_PROXY)
        .map(|v| {
            let text = args::text(cmd, TOR_PROXY, v)?;
            net::parse_proxy(text).map_err(|e| usage(cmd, proxy_error(e, text)))
        })
        .transpose()?;
    let via = match parsed.value(VIA) {
        None => None,
        Some(v) => match args::text(cmd, VIA, v)? {
            "onion" => Some(Via::Onion),
            "http" => Some(Via::Http),
            other => {
                return Err(usage(
                    cmd,
                    format!("--{VIA} must be onion or http, got '{other}'"),
                ));
            }
        },
    };
    let plain = parsed.flag(PLAIN_LOOPBACK);
    if plain && proxy.is_some() {
        return Err(usage(
            cmd,
            format!("--{PLAIN_LOOPBACK} and --{TOR_PROXY} exclude each other"),
        ));
    }
    let onion_source = source.is_onion();
    if onion_source && via == Some(Via::Http) {
        return Err(usage(
            cmd,
            format!("--{VIA} http contradicts the onion address given to --{opt}"),
        ));
    }
    if proxy.is_none() {
        if via == Some(Via::Onion) {
            return Err(usage(
                cmd,
                format!(
                    "--{VIA} onion needs --{TOR_PROXY} socks5h://HOST:PORT, the SOCKS port of a Tor you run"
                ),
            ));
        }
        if let Source::Url(url) = source
            && onion_source
        {
            return Err(CliError::failure(format!(
                "--{opt} {url} is an onion address, reachable only through Tor: pass --{TOR_PROXY} socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
            )));
        }
    }
    let want = if onion_source || via == Some(Via::Onion) {
        Want::Onion
    } else if via == Some(Via::Http) {
        Want::Http
    } else {
        Want::Any
    };
    let route = match proxy {
        Some(proxy) => {
            note(
                io,
                &format!("every request of this run goes through the Tor proxy at {proxy}"),
            )?;
            Route::Tor {
                proxy,
                credentials: Credentials::fresh()?,
            }
        }
        None => Route::Direct {
            plain_loopback: plain_loopback(cmd, plain, source, io)?,
        },
    };
    let client = Client::new(route);
    let tor = client.through_tor();
    Ok((client, Choice { want, tor }))
}

/// The usage message for a refused `--tor-proxy` value.
fn proxy_error(e: ProxyError, text: &str) -> String {
    match e {
        ProxyError::Socks5 => format!(
            "--{TOR_PROXY} {text}: use socks5h://, not socks5://; with socks5 a client resolves names itself, which would look up onion names in DNS, and nightside always lets Tor resolve them"
        ),
        ProxyError::Form => {
            format!("--{TOR_PROXY} must be socks5h://HOST:PORT, got '{text}'")
        }
        ProxyError::NotLoopback => format!(
            "--{TOR_PROXY} {text}: the proxy must be on this computer (127.0.0.1, [::1] or localhost); a proxy on another machine sees every destination"
        ),
    }
}

/// Checks the test-only switch: off, or on with a loopback URL (or a
/// file, whose chosen address is checked when used). Prints the warning.
fn plain_loopback(
    cmd: &str,
    on: bool,
    source: &Source<'_>,
    io: &mut Io<'_>,
) -> Result<bool, CliError> {
    if !on {
        return Ok(false);
    }
    if let Source::Url(url) = source
        && !net::host(url).is_some_and(net::is_loopback)
    {
        return Err(usage(
            cmd,
            format!("--{PLAIN_LOOPBACK} is only for loopback hosts"),
        ));
    }
    note(
        io,
        &format!(
            "warning: --{PLAIN_LOOPBACK} is for tests only: requests to a loopback host go as plain http"
        ),
    )?;
    Ok(true)
}

/// The descriptor, decoded and with both owner signatures verified (H5),
/// before any address, key or limit in it is used. The caller then
/// checks the fingerprint or the owner key it expects.
pub(crate) fn descriptor(
    client: &Client,
    source: &Source<'_>,
    io: &mut Io<'_>,
) -> Result<Descriptor, CliError> {
    match source {
        Source::Url(url) => {
            let request = descriptor_request(url)
                .map_err(|e| CliError::failure(format!("cannot fetch the descriptor: {e}")))?;
            let reply = client.send(&request, net::DESCRIPTOR_MAX, io)?;
            read_descriptor(reply.status, &reply.body, None).map_err(|e| match e {
                ClientError::Status { .. } => CliError::failure(format!(
                    "cannot fetch the descriptor from {}: {e}",
                    request.url
                )),
                ClientError::Malformed(e) => {
                    CliError::failure(format!("not a valid descriptor: {e}"))
                }
                other => CliError::failure(format!("descriptor rejected: {other}")),
            })
        }
        Source::File(path) => {
            let bytes = read_input(path, io)?;
            let descriptor = Descriptor::decode(&bytes)
                .map_err(|e| CliError::failure(format!("not a valid descriptor: {e}")))?;
            descriptor
                .verify()
                .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
            Ok(descriptor)
        }
    }
}

/// The first well-formed address of the descriptor's first `onion`
/// carrier, if it has one.
fn first_onion(
    descriptor: &Descriptor,
    verb: &str,
    io: &mut Io<'_>,
) -> Result<Option<String>, CliError> {
    let Some(carrier) = descriptor
        .carriers
        .iter()
        .find(|c| c.kind == CarrierKind::Onion)
    else {
        return Ok(None);
    };
    for addr in &carrier.addrs {
        if check_addr(CarrierKind::Onion, addr).is_ok() {
            note(
                io,
                &format!(
                    "{verb} {addr}, the descriptor's first onion address, through the Tor proxy"
                ),
            )?;
            return Ok(Some(addr.clone()));
        }
        note(
            io,
            &format!("skipping {addr}: not a well-formed onion address"),
        )?;
    }
    Ok(None)
}

/// The first well-formed address of the first `http` carrier, in
/// descriptor order, if it has one.
fn first_http(
    descriptor: &Descriptor,
    verb: &str,
    tor: bool,
    io: &mut Io<'_>,
) -> Result<Option<String>, CliError> {
    let through = if tor { ", through the Tor proxy" } else { "" };
    for carrier in descriptor
        .carriers
        .iter()
        .filter(|c| c.kind == CarrierKind::Http)
    {
        for addr in &carrier.addrs {
            if check_addr(CarrierKind::Http, addr).is_ok() {
                note(
                    io,
                    &format!("{verb} {addr}, the descriptor's first http carrier address{through}"),
                )?;
                return Ok(Some(addr.clone()));
            }
            note(
                io,
                &format!("skipping {addr}: not a well-formed https address"),
            )?;
        }
    }
    Ok(None)
}

/// The carrier address to use (spec/carriers/onion.md, O4). Says on
/// standard error which address it chose and why.
///
/// 1. Onion asked for (an onion WHERE or `--via onion`): the first onion
///    address, or failure. Never an http address instead.
/// 2. A Tor proxy and nothing asked: the first onion address, else the
///    first http address, both through the proxy.
/// 3. No proxy and nothing asked: the first http address; onion addresses
///    are skipped with a note, and failure if there are only those.
/// 4. `--via http`: the first http address, through the proxy if set.
pub(crate) fn choose_addr(
    descriptor: &Descriptor,
    choice: &Choice,
    verb: &str,
    io: &mut Io<'_>,
) -> Result<String, CliError> {
    let has_onion = descriptor
        .carriers
        .iter()
        .any(|c| c.kind == CarrierKind::Onion && !c.addrs.is_empty());
    let found = match choice.want {
        Want::Onion => {
            return first_onion(descriptor, verb, io)?.ok_or_else(|| {
                CliError::failure(
                    "the descriptor lists no onion address, and onion was asked for (an onion address or --via onion); nothing was sent, and an http address is never used instead",
                )
            });
        }
        Want::Http => first_http(descriptor, verb, choice.tor, io)?,
        Want::Any if choice.tor => match first_onion(descriptor, verb, io)? {
            Some(addr) => Some(addr),
            None => first_http(descriptor, verb, true, io)?,
        },
        Want::Any => {
            for carrier in descriptor
                .carriers
                .iter()
                .filter(|c| c.kind == CarrierKind::Onion)
            {
                for addr in &carrier.addrs {
                    note(
                        io,
                        &format!("skipping onion address {addr}: no --{TOR_PROXY} given"),
                    )?;
                }
            }
            let found = first_http(descriptor, verb, false, io)?;
            if found.is_none() && has_onion {
                return Err(CliError::failure(format!(
                    "the descriptor lists only onion addresses, reachable only through Tor: pass --{TOR_PROXY} socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
                )));
            }
            found
        }
    };
    found.ok_or_else(|| {
        CliError::failure(if choice.tor && choice.want == Want::Any {
            "the descriptor lists no onion address and no https address of an http carrier"
        } else {
            "the descriptor has no https address of an http carrier"
        })
    })
}

/// Unix time from the system clock, for signing owner requests.
pub(crate) fn now() -> Result<u64, CliError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CliError::failure("the system clock is before 1970"))
}

/// The error for a refused owner call. A 401 says that a clock more than
/// 300 seconds off causes it, with the drop's `Date` and this clock.
pub(crate) fn owner_refused(what: &str, error: ClientError, reply: &Reply) -> CliError {
    match error {
        ClientError::Status { status: 401, .. } => {
            let local = now().map(rfc3339).unwrap_or_default();
            let date = reply.date.as_deref().unwrap_or("not sent");
            CliError::failure(format!(
                "{what}: the drop refused owner authentication ({error}); a clock more than 300 seconds off causes this: the drop's Date is {date}, this computer's clock reads {local}"
            ))
        }
        other => CliError::failure(format!("{what}: {other}")),
    }
}

/// `t` in RFC 3339 form, `2026-12-07T10:00:00Z`.
pub(crate) fn rfc3339(t: u64) -> String {
    let days = t / 86_400;
    let rem = t % 86_400;
    // Howard Hinnant's civil_from_days, for days since 1970-01-01.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(rfc3339(1_796_637_600), "2026-12-07T10:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn sources() {
        let s = |t: &'static str| source("send", "to", OsStr::new(t));
        assert_eq!(
            s("https://drop.example.com/v1"),
            Ok(Source::Url("https://drop.example.com/v1"))
        );
        assert_eq!(s("drop.cbor"), Ok(Source::File(OsStr::new("drop.cbor"))));
        assert_eq!(s("-"), Ok(Source::File(OsStr::new("-"))));
        assert_eq!(
            s("http://exampleabcxyz.onion/v1"),
            Ok(Source::Url("http://exampleabcxyz.onion/v1"))
        );
        assert_eq!(
            s("https://exampleabcxyz.onion/v1"),
            Ok(Source::Url("https://exampleabcxyz.onion/v1"))
        );
        assert!(matches!(s("http://a.onion/v1/"), Err(CliError::Usage(_))));
        assert!(matches!(s("http://127.0.0.1/v1"), Err(CliError::Usage(_))));
        assert!(matches!(
            s("https://drop.example.com/v1?x"),
            Err(CliError::Usage(_))
        ));
    }
}
