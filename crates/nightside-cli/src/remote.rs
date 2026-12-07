// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What `send` and `inbox` share: where the descriptor comes from, its
//! verification, the choice of a carrier address, and the messages for
//! a refused request.

use std::ffi::OsStr;
use std::time::{SystemTime, UNIX_EPOCH};

use nightside_carriers::http::{ClientError, check_addr, descriptor_request, read_descriptor};
use nightside_core::{CarrierKind, Descriptor};

use crate::args::{self, usage};
use crate::error::CliError;
use crate::files::read_input;
use crate::net::{self, Client, Reply};
use crate::{Io, note};

/// The test-only option of `send` and `inbox`.
pub(crate) const PLAIN_LOOPBACK: &str = "insecure-plain-http-loopback";

/// Where the descriptor comes from.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source<'a> {
    /// A carrier address or an origin: the descriptor is fetched from
    /// `/.well-known/nightside` on its origin (H2, H5).
    Url(&'a str),
    /// A local descriptor file ('-' for standard input).
    File(&'a OsStr),
}

/// Reads the WHERE of `--to` or `--at`: an `https` URL, or a file.
pub(crate) fn source<'a>(cmd: &str, opt: &str, value: &'a OsStr) -> Result<Source<'a>, CliError> {
    let Some(text) = value.to_str() else {
        return Ok(Source::File(value));
    };
    if text.starts_with("http://") {
        if net::host(text).is_some_and(|h| h.ends_with(".onion")) {
            return Err(CliError::failure(format!(
                "--{opt} {text} is an onion address, and this build has no Tor"
            )));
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

/// Checks the test-only switch: off, or on with a loopback URL (or a
/// file, whose chosen address is checked when used). Prints the warning.
pub(crate) fn plain_loopback(
    cmd: &str,
    parsed: &args::Parsed,
    source: &Source<'_>,
    io: &mut Io<'_>,
) -> Result<bool, CliError> {
    if !parsed.flag(PLAIN_LOOPBACK) {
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
            let reply = client.send(&request, net::DESCRIPTOR_MAX)?;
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

/// The carrier address to use: the first well-formed address of the
/// first `http` carrier, in descriptor order. `onion` addresses are
/// skipped with a note, since this build has no Tor. Says on standard
/// error which address it chose and why.
pub(crate) fn choose_addr(
    descriptor: &Descriptor,
    verb: &str,
    io: &mut Io<'_>,
) -> Result<String, CliError> {
    for carrier in &descriptor.carriers {
        match carrier.kind {
            CarrierKind::Http => {
                for addr in &carrier.addrs {
                    if check_addr(CarrierKind::Http, addr).is_ok() {
                        note(
                            io,
                            &format!("{verb} {addr}, the descriptor's first http carrier address"),
                        )?;
                        return Ok(addr.clone());
                    }
                    note(
                        io,
                        &format!("skipping {addr}: not a well-formed https address"),
                    )?;
                }
            }
            CarrierKind::Onion => {
                for addr in &carrier.addrs {
                    note(
                        io,
                        &format!("skipping onion address {addr}: this build has no Tor"),
                    )?;
                }
            }
            _ => {}
        }
    }
    Err(CliError::failure(
        "the descriptor has no https address of an http carrier, and this build cannot reach onion addresses",
    ))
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
        assert!(matches!(s("http://a.onion/v1"), Err(CliError::Failure(_))));
        assert!(matches!(s("http://127.0.0.1/v1"), Err(CliError::Usage(_))));
        assert!(matches!(
            s("https://drop.example.com/v1?x"),
            Err(CliError::Usage(_))
        ));
    }
}
