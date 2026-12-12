// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What `send`, `inbox`, `receipt` and `reply` share: where the
//! descriptor comes from (a drop URL, a key address, a name address or a
//! file, spec/discovery.md D1), its verification and pinning, the route
//! of the run's requests (direct or through a Tor proxy), the drop
//! addresses the route allows (spec/carriers/http.md, H37;
//! spec/carriers/onion.md, O4), and the messages for a refused request.

use std::ffi::OsStr;
use std::time::{SystemTime, UNIX_EPOCH};

use nightside_carriers::http::{ClientError, check_addr, descriptor_request, read_descriptor};
use nightside_core::{Carrier, CarrierKind, Descriptor, Fingerprint};
use nightside_discovery::{KeyAddress, NameAddress, Route as RecordRoute};

use crate::args::{self, usage};
use crate::error::CliError;
use crate::files::read_input;
use crate::net::{self, Client, ProxyError, Reply, Route};
use crate::socks::Credentials;
use crate::{Io, note};

/// The test-only option of the commands that reach a drop.
pub(crate) const PLAIN_LOOPBACK: &str = "insecure-plain-http-loopback";

/// The Tor proxy option of the commands that reach a drop (O8).
pub(crate) const TOR_PROXY: &str = "tor-proxy";

/// The explicit address choice of the commands that reach a drop (O4,
/// O8).
pub(crate) const VIA: &str = "via";

/// The DNS over HTTPS server that looks up a name address (D5).
pub(crate) const DOH: &str = "doh";

/// Where the descriptor comes from.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source<'a> {
    /// A carrier address or an origin: the descriptor is fetched from
    /// `/.well-known/nightside` on its origin (H2, H5).
    Url(&'a str),
    /// A key address (D2): the descriptor on the host's origin, pinned to
    /// the fingerprint in the address.
    Key(KeyAddress),
    /// A name address (D3): the `_nightside` TXT record, looked up with
    /// DNS over HTTPS, then the descriptor it points to, pinned to its
    /// `k`.
    Name(NameAddress),
    /// A local descriptor file ('-' for standard input).
    File(&'a OsStr),
}

impl Source<'_> {
    /// Whether this is a URL or a key address with an onion host.
    fn is_onion(&self) -> bool {
        match self {
            Source::Url(url) => net::host(url).is_some_and(net::is_onion),
            Source::Key(key) => key.is_onion(),
            Source::Name(_) | Source::File(_) => false,
        }
    }

    /// The address in the form to print and to ask a receipt with: the
    /// URL as given, or the canonical lowercase key or name address.
    /// `None` for a file.
    pub(crate) fn shown(&self) -> Option<String> {
        match self {
            Source::Url(url) => Some((*url).to_owned()),
            Source::Key(key) => Some(key.to_string()),
            Source::Name(name) => Some(name.to_string()),
            Source::File(_) => None,
        }
    }
}

/// Reads the WHERE of `--to` or `--at` (D1, decision 1): an `https` URL
/// or an `http` URL with an onion host; a key address (`ns1:`, any
/// case); a name address (exactly one `@` and no `/`); otherwise a file.
/// A value that starts like an address form but breaks its grammar is a
/// usage error, never read as another form. A file whose name has one
/// `@` and no `/` is given with a directory, as `./name@file`.
pub(crate) fn source<'a>(cmd: &str, opt: &str, value: &'a OsStr) -> Result<Source<'a>, CliError> {
    let Some(text) = value.to_str() else {
        return Ok(Source::File(value));
    };
    if text
        .get(..nightside_discovery::KEY_ADDRESS_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(nightside_discovery::KEY_ADDRESS_PREFIX))
    {
        return KeyAddress::parse(text)
            .map(Source::Key)
            .map_err(|e| usage(cmd, format!("--{opt} {text}: {}", address_error(e))));
    }
    if !text.contains('/') && text.bytes().filter(|&b| b == b'@').count() == 1 {
        return NameAddress::parse(text)
            .map(Source::Name)
            .map_err(|e| usage(cmd, format!("--{opt} {text}: {}", address_error(e))));
    }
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

/// Which drop addresses the run uses, and where it looks up a name
/// address.
#[derive(Debug)]
pub(crate) struct Choice {
    want: Want,
    tor: bool,
    /// `--doh`, checked: an `https` URL, or an `http` URL with an onion
    /// host when a Tor proxy is given.
    doh: Option<String>,
}

impl Choice {
    /// The route of D3 step 2, from the same rule as the drop addresses
    /// (O4).
    fn route(&self) -> RecordRoute {
        match self.want {
            Want::Onion => RecordRoute::Onion,
            Want::Http => RecordRoute::Clearnet,
            Want::Any if self.tor => RecordRoute::Tor,
            Want::Any => RecordRoute::Clearnet,
        }
    }
}

/// One line for an address that does not parse (D1 to D4).
fn address_error(e: nightside_discovery::Error) -> String {
    use nightside_discovery::Error as E;
    match e {
        E::ULabel => "the domain has characters outside ASCII; give it in A-label form (xn--...), as an IDNA2008 converter writes it".to_owned(),
        E::InvalidKeyAddress => "not a valid key address: ns1:, the 52-character owner fingerprint, @ and the host".to_owned(),
        E::InvalidHost => "not a valid key address: the host must be a DNS name or onion host, with no port and no path".to_owned(),
        E::InvalidNameAddress => "not a valid name address: a local part of letters, digits and hyphens, @ and a domain of two or more labels".to_owned(),
        other => other.to_string(),
    }
}

/// Checks a `--doh` value: `https`, or `http` with an onion host, no
/// query, fragment or user information (the rules of a carrier address,
/// H2). The query goes in a `POST` body (RFC 8484, section 4.1), so the
/// name looked up never appears in a URL.
fn check_doh(cmd: &str, text: &str, tor: bool) -> Result<String, CliError> {
    check_addr(CarrierKind::Onion, text)
        .map_err(|e| usage(cmd, format!("--{DOH} {text}: {e}; give the full https URL of the DNS over HTTPS server, such as https://dns.example/dns-query")))?;
    if net::host(text).is_some_and(net::is_onion) && !tor {
        return Err(CliError::failure(format!(
            "--{DOH} {text} is an onion address, reachable only through Tor: pass --{TOR_PROXY} socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
        )));
    }
    Ok(text.to_owned())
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
        if onion_source && let Some(shown) = source.shown() {
            return Err(CliError::failure(format!(
                "--{opt} {shown} is an onion address, reachable only through Tor: pass --{TOR_PROXY} socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
            )));
        }
    }
    // D5, decision 7: a name address is looked up only with DNS over
    // HTTPS, at a server the user names; there is no default, and the
    // check comes before any request.
    let doh = match (source, parsed.value(DOH)) {
        (Source::Name(name), None) => {
            return Err(usage(
                cmd,
                format!(
                    "{name} is a name address, found through the DNS record {}: pass --{DOH} URL, the https URL of a DNS over HTTPS server to ask. nightside has no built-in server, since that server learns which name you look up: the choice is yours. Or give the drop's key address (ns1:...) or URL instead; nothing was sent",
                    name.record_name()
                ),
            ));
        }
        (_, Some(v)) => Some(check_doh(cmd, args::text(cmd, DOH, v)?, proxy.is_some())?),
        (_, None) => None,
    };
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
    Ok((client, Choice { want, tor, doh }))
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
    let loopback = match source {
        Source::Url(url) => net::host(url).is_some_and(net::is_loopback),
        Source::Key(key) => net::is_loopback(&key.host),
        // The DNS over HTTPS server and the record's address are checked
        // per request, as a file's chosen address is.
        Source::Name(_) | Source::File(_) => true,
    };
    if !loopback {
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

/// How the descriptor's fingerprint was pinned while it was resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pinned {
    /// Not at all: a drop URL or a file. The caller checks
    /// `--fingerprint`, or prints the fingerprint unchecked.
    No,
    /// By the key address (D2).
    KeyAddress,
    /// By the `k` of the name address's record (D3).
    Record,
}

impl Pinned {
    /// What pinned it, for a note; `None` when nothing did.
    pub(crate) fn by(self) -> Option<&'static str> {
        match self {
            Pinned::No => None,
            Pinned::KeyAddress => Some("the key address"),
            Pinned::Record => Some("the k of the DNS record"),
        }
    }
}

/// The descriptor, decoded and with both owner signatures verified (H5),
/// before any address, key or limit in it is used, and pinned:
///
/// - a key address: its fingerprint must be the address's (D2);
/// - a name address: the record is looked up (D5), its `k` compared with
///   `pin` before anything else is fetched (D3 step 4, decision 6), the
///   descriptor fetched from the record's `o` or `d` for the run's route
///   (D3 step 2, O4), and its fingerprint must be `k` (D3 step 3);
/// - a drop URL or a file: not pinned here. The caller checks `pin` or
///   the owner key it expects.
pub(crate) fn descriptor(
    client: &Client,
    source: &Source<'_>,
    choice: &Choice,
    pin: Option<&Fingerprint>,
    io: &mut Io<'_>,
) -> Result<(Descriptor, Pinned), CliError> {
    match source {
        Source::Url(url) => Ok((fetch_descriptor(client, url, io)?, Pinned::No)),
        Source::Key(key) => {
            if let Some(pin) = pin
                && *pin != key.fingerprint
            {
                return Err(conflicting_pins(
                    &format!("the key address {key}"),
                    &key.fingerprint,
                    pin,
                ));
            }
            let url = key.descriptor_url();
            let descriptor = fetch_descriptor(client, &url, io)?;
            let found = fingerprint(&descriptor)?;
            nightside_discovery::check_key_address_descriptor(key, &found)
                .map_err(|_| wrong_owner(&url, &found, "the key address", &key.fingerprint))?;
            Ok((descriptor, Pinned::KeyAddress))
        }
        Source::Name(name) => {
            let doh = choice.doh.as_deref().ok_or_else(|| {
                CliError::failure(format!(
                    "a name address needs --{DOH} URL; nothing was sent"
                ))
            })?;
            let record = crate::doh::lookup(client, doh, name, io)?;
            let record_name = name.record_name();
            if let Err(nightside_discovery::Error::PinMismatch { record: k, pin }) =
                nightside_discovery::check_pin(&record, pin)
            {
                return Err(conflicting_pins(
                    &format!("the DNS record {record_name} (k)"),
                    &k,
                    &pin,
                ));
            }
            let from = record
                .source(choice.route())
                .map_err(|_| no_record_address(&record_name, choice))?;
            let url = from.descriptor_url();
            note(
                io,
                &format!("the record {record_name} points to {}", from.url),
            )?;
            let descriptor = fetch_descriptor(client, &url, io)?;
            let found = fingerprint(&descriptor)?;
            nightside_discovery::check_record_descriptor(&record, &found).map_err(|_| {
                wrong_owner(
                    &url,
                    &found,
                    &format!("the k of the DNS record {record_name}"),
                    &record.fingerprint,
                )
            })?;
            Ok((descriptor, Pinned::Record))
        }
        Source::File(path) => {
            let bytes = read_input(path, io)?;
            crate::carrier_file::expect_descriptor(&bytes)?;
            let descriptor = Descriptor::decode(&bytes)
                .map_err(|e| CliError::failure(format!("not a valid descriptor: {e}")))?;
            descriptor
                .verify()
                .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
            Ok((descriptor, Pinned::No))
        }
    }
}

/// Fetches the descriptor from `/.well-known/nightside` on the origin of
/// `url` and verifies both owner signatures (H5).
fn fetch_descriptor(client: &Client, url: &str, io: &mut Io<'_>) -> Result<Descriptor, CliError> {
    let request = descriptor_request(url)
        .map_err(|e| CliError::failure(format!("cannot fetch the descriptor: {e}")))?;
    let reply = client.send(&request, net::DESCRIPTOR_MAX, io)?;
    read_descriptor(reply.status, &reply.body, None).map_err(|e| match e {
        ClientError::Status { .. } => CliError::failure(format!(
            "cannot fetch the descriptor from {}: {e}",
            request.url
        )),
        ClientError::Malformed(e) => CliError::failure(format!("not a valid descriptor: {e}")),
        other => CliError::failure(format!("descriptor rejected: {other}")),
    })
}

/// The owner fingerprint of a verified descriptor.
fn fingerprint(descriptor: &Descriptor) -> Result<Fingerprint, CliError> {
    descriptor
        .fingerprint()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))
}

/// D3 step 4, decision 6: two pins that differ stop the run, with both.
fn conflicting_pins(source: &str, pinned: &Fingerprint, given: &Fingerprint) -> CliError {
    CliError::failure(format!(
        "{source} gives the owner fingerprint {}, but --fingerprint is {}; stopped, nothing was fetched from the drop, sealed or sent: one of the two is wrong or hostile, and nightside cannot tell which",
        pinned.to_base32(),
        given.to_base32()
    ))
}

/// D2 and D3 step 3: the verified descriptor is not the pinned owner's.
fn wrong_owner(url: &str, found: &Fingerprint, what: &str, pinned: &Fingerprint) -> CliError {
    CliError::failure(format!(
        "the descriptor at {url} has the owner fingerprint {}, not {}, which {what} gives; it was refused and nothing was sealed or sent",
        found.to_base32(),
        pinned.to_base32()
    ))
}

/// The record has no `o` or `d` for the run's route (D3 step 2, O4).
fn no_record_address(record_name: &str, choice: &Choice) -> CliError {
    CliError::failure(match choice.route() {
        RecordRoute::Onion => format!(
            "the DNS record {record_name} has no onion address (o), and onion was asked for (--{VIA} onion); nothing was sent, and its https address is never used instead"
        ),
        RecordRoute::Clearnet if !choice.tor => format!(
            "the DNS record {record_name} has only an onion address (o), reachable only through Tor: pass --{TOR_PROXY} socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
        ),
        _ => format!(
            "the DNS record {record_name} has no https address (d) for this route; nothing was sent"
        ),
    })
}

/// The drop addresses of the run (spec/carriers/http.md, H36 and H37):
/// every well-formed address of the descriptor's `http` and `onion`
/// carriers that the route allows (spec/carriers/onion.md, O4), in
/// descriptor order, each once. Says on standard error which addresses it
/// takes, and which it skips and why.
///
/// 1. Onion asked for (an onion WHERE or `--via onion`): every onion
///    address, or failure. Never an http address instead.
/// 2. A Tor proxy and nothing asked: every onion and every http address,
///    all through the proxy.
/// 3. No proxy and nothing asked: every http address; onion addresses are
///    skipped with a note, and failure if there are only those.
/// 4. `--via http`: every http address, through the proxy if set.
pub(crate) fn addrs(
    descriptor: &Descriptor,
    choice: &Choice,
    verb: &str,
    io: &mut Io<'_>,
) -> Result<Vec<String>, CliError> {
    let picked = pick(&descriptor.carriers, choice.want, choice.tor);
    for line in &picked.skipped {
        note(io, line)?;
    }
    if picked.addrs.is_empty() {
        return Err(CliError::failure(match choice.want {
            Want::Onion => {
                "the descriptor lists no onion address, and onion was asked for (an onion address or --via onion); nothing was sent, and an http address is never used instead".to_owned()
            }
            Want::Any if !choice.tor && picked.onion_listed => format!(
                "the descriptor lists only onion addresses, reachable only through Tor: pass --{TOR_PROXY} socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
            ),
            Want::Any if choice.tor => {
                "the descriptor lists no onion address and no https address of an http carrier".to_owned()
            }
            _ => "the descriptor has no https address of an http carrier".to_owned(),
        }));
    }
    let through = if choice.tor {
        ", through the Tor proxy"
    } else {
        ""
    };
    for addr in &picked.addrs {
        note(io, &format!("{verb} {addr}{through}"))?;
    }
    Ok(picked.addrs)
}

/// What [`pick`] found.
#[derive(Debug, Default, PartialEq, Eq)]
struct Picked {
    /// The addresses to use, in descriptor order, each once.
    addrs: Vec<String>,
    /// One line for each address skipped, and why.
    skipped: Vec<String>,
    /// Whether the descriptor lists an onion address at all.
    onion_listed: bool,
}

/// The addresses of `carriers` that the route allows (H37, O4).
fn pick(carriers: &[Carrier], want: Want, tor: bool) -> Picked {
    let mut picked = Picked::default();
    for carrier in carriers {
        let take = match carrier.kind {
            CarrierKind::Onion => {
                picked.onion_listed |= !carrier.addrs.is_empty();
                want == Want::Onion || (want == Want::Any && tor)
            }
            CarrierKind::Http => want != Want::Onion,
            _ => continue,
        };
        for addr in &carrier.addrs {
            if !take {
                if carrier.kind == CarrierKind::Onion && want == Want::Any {
                    picked.skipped.push(format!(
                        "skipping onion address {addr}: no --{TOR_PROXY} given"
                    ));
                }
                continue;
            }
            if check_addr(carrier.kind, addr).is_err() {
                let what = if carrier.kind == CarrierKind::Onion {
                    "onion"
                } else {
                    "https"
                };
                picked
                    .skipped
                    .push(format!("skipping {addr}: not a well-formed {what} address"));
                continue;
            }
            if !picked.addrs.contains(addr) {
                picked.addrs.push(addr.clone());
            }
        }
    }
    picked
}

/// `addr` for a line about one address, when the run has several; empty
/// when it has one, so that one drop reads as it always did.
pub(crate) fn at(addr: &str, several: bool) -> String {
    if several {
        format!(" at {addr}")
    } else {
        String::new()
    }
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

    fn carrier(kind: CarrierKind, addrs: &[&str]) -> Carrier {
        Carrier {
            kind,
            addrs: addrs.iter().map(|a| (*a).to_owned()).collect(),
            max: None,
        }
    }

    #[test]
    fn every_address_the_route_allows() {
        let (a, b, c) = (
            "https://a.example/v1",
            "https://b.example/v1",
            "https://c.example/v1",
        );
        let (o1, o2) = (
            "http://exampleabcxyz.onion/v1",
            "http://otherabcxyz.onion/v1",
        );
        let carriers = [
            carrier(CarrierKind::Http, &[a, "http://a.example/v1", b]),
            carrier(CarrierKind::Onion, &[o1]),
            carrier(CarrierKind::Dns, &["drop.example.com"]),
            carrier(CarrierKind::Http, &[c, a]),
            carrier(CarrierKind::Onion, &[o2]),
        ];
        let addrs = |want, tor| pick(&carriers, want, tor).addrs;
        // 1. Onion asked for: every onion address, never an http one.
        assert_eq!(addrs(Want::Onion, true), [o1, o2]);
        // 2. A proxy and nothing asked: every address, in descriptor
        //    order, each once.
        assert_eq!(addrs(Want::Any, true), [a, b, o1, c, o2]);
        // 3. No proxy: every http address; onion ones skipped with a note.
        let picked = pick(&carriers, Want::Any, false);
        assert_eq!(picked.addrs, [a, b, c]);
        assert!(picked.onion_listed);
        assert_eq!(
            picked.skipped,
            [
                "skipping http://a.example/v1: not a well-formed https address".to_owned(),
                format!("skipping onion address {o1}: no --tor-proxy given"),
                format!("skipping onion address {o2}: no --tor-proxy given"),
            ]
        );
        // 4. http asked for: every http address, through Tor or not.
        assert_eq!(addrs(Want::Http, true), [a, b, c]);
        assert_eq!(addrs(Want::Http, false), [a, b, c]);
        // Only onion addresses and no proxy: nothing, and the run fails.
        let only = [carrier(CarrierKind::Onion, &[o1])];
        let picked = pick(&only, Want::Any, false);
        assert!(picked.addrs.is_empty() && picked.onion_listed);
        assert!(pick(&only, Want::Http, true).addrs.is_empty());
        // One address: the one drop case of every earlier version.
        let one = [carrier(CarrierKind::Http, &[a])];
        assert_eq!(pick(&one, Want::Any, false).addrs, [a]);
    }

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
        // Key and name addresses (D1); a path with an @ stays a file.
        let fp = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
        let upper = format!("NS1:{}@Drop.Example.com", fp.to_uppercase());
        match source("send", "to", OsStr::new(&upper)) {
            Ok(Source::Key(key)) => {
                assert_eq!(key.to_string(), format!("ns1:{fp}@drop.example.com"));
                assert!(!Source::Key(key).is_onion());
            }
            other => unreachable!("{other:?}"),
        }
        match s("Tips@Example.com") {
            Ok(Source::Name(name)) => {
                assert_eq!(name.record_name(), "tips._nightside.example.com");
                assert_eq!(
                    Source::Name(name).shown().as_deref(),
                    Some("tips@example.com")
                );
            }
            other => unreachable!("{other:?}"),
        }
        assert_eq!(s("./a@b.cbor"), Ok(Source::File(OsStr::new("./a@b.cbor"))));
        assert_eq!(s("a@b@c"), Ok(Source::File(OsStr::new("a@b@c"))));
        for bad in [
            "ns1:short@drop.example.com",
            "ns1:rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq@drop.example.com:443",
            "ti_ps@example.com",
            "tips@localhost",
            "tips@ex\u{e4}mple.com",
        ] {
            assert!(matches!(s(bad), Err(CliError::Usage(_))), "{bad}");
        }
        let onion = format!("ns1:{fp}@abc.onion");
        assert!(
            source("send", "to", OsStr::new(&onion))
                .map(|k| k.is_onion())
                .unwrap_or(false)
        );
    }
}
