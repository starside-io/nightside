// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The DNS carrier in the CLI (spec/carriers/dns.md): `send --via dns`,
//! which sends the envelope as frames to the zone of the descriptor's
//! first dns carrier (N3, N6, N10), through the system resolver, a DNS
//! server given with `--dns-server`, or DNS over HTTPS.
//!
//! The frame names, the answers and the sender loop are the carriers
//! crate's (`nightside_carriers::dns`); the DNS messages are
//! nightside-discovery's. This module moves the bytes, one frame at a
//! time (no frames in parallel: N3 allows up to 4 in flight, and one is
//! simpler and gentler on a resolver):
//!
//! - `--dns-server ADDR:PORT`: over UDP to that server, with a random
//!   message ID, again over TCP when the answer is truncated (TC).
//! - `--doh URL`: DNS over HTTPS (RFC 8484), as a `POST` through the run's
//!   HTTP client, as a name address lookup is (D5).
//! - Otherwise the system resolver: the `nameserver` lines of
//!   /etc/resolv.conf, over UDP as above. There is none on Windows; the
//!   person gives `--dns-server` or `--doh` there.
//!
//! Never with a Tor proxy (N3, N10): the onion or http carrier through Tor
//! hides more. Never as a fallback: only with `--via dns`.

mod resolv;
mod wire;

use std::ffi::OsStr;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nightside_carriers::dns::{
    Answer, Outcome, RESEND_AFTER_MS, Sender, Step, check_zone, first_zone, frame_names,
};
use nightside_carriers::http::{ClientRequest, ErrorCode, origin, owner_addrs};
use nightside_core::{Descriptor, Envelope, EnvelopeId};
use nightside_discovery::decode_response;

use crate::args::{self, Parsed, usage};
use crate::cmd_receipt::show_phrase;
use crate::cmd_seal::SealPlan;
use crate::error::CliError;
use crate::files::{Mode, write_output};
use crate::net::Client;
use crate::remote::{DOH, TOR_PROXY, VIA};
use crate::{Io, note, write_out};

/// `send --dns-server ADDR:PORT`: the DNS server to send the frames to
/// over UDP, instead of the system resolver.
pub(crate) const DNS_SERVER: &str = "dns-server";

const CMD: &str = "send";

/// The media type of a DNS message (RFC 8484, section 6).
const DNS_MESSAGE: &str = "application/dns-message";

/// The largest DNS over HTTPS answer read, in bytes.
const ANSWER_MAX: u64 = 65_535;

/// Checks the DNS options of `send` before anything is read, fetched or
/// sealed. Called when `--via dns` or `--dns-server` is given.
pub(crate) fn check_send_args(parsed: &Parsed) -> Result<(), CliError> {
    let dns = parsed.value(VIA) == Some(OsStr::new("dns"));
    if !dns {
        return Err(usage(CMD, format!("--{DNS_SERVER} needs --{VIA} dns")));
    }
    if parsed.value(TOR_PROXY).is_some() {
        return Err(usage(
            CMD,
            format!(
                "--{VIA} dns is never used with --{TOR_PROXY}: every resolver on the way would see the whole sealed message; send through Tor with --{VIA} onion or --{VIA} http instead (spec/carriers/dns.md N3)"
            ),
        ));
    }
    if let Some(v) = parsed.value(DNS_SERVER) {
        server_addr(v)?;
    }
    Ok(())
}

/// The value of `--dns-server`: an IP address and a port.
fn server_addr(value: &OsStr) -> Result<SocketAddr, CliError> {
    let text = args::text(CMD, DNS_SERVER, value)?;
    text.parse().map_err(|_| {
        usage(
            CMD,
            format!(
                "--{DNS_SERVER} must be an IP address and a port, such as 127.0.0.1:53 or [::1]:53, got '{text}'"
            ),
        )
    })
}

/// Where the frames go.
enum Route {
    /// DNS servers over UDP (and TCP after TC), tried in turn; `system`
    /// when they are the system resolver's.
    Udp {
        servers: Vec<SocketAddr>,
        system: bool,
    },
    /// A DNS over HTTPS server.
    Doh(String),
}

impl Route {
    /// The route `parsed` asks for: `--dns-server`, then `--doh`, then the
    /// system resolver.
    fn from_args(parsed: &Parsed) -> Result<Self, CliError> {
        if let Some(v) = parsed.value(DNS_SERVER) {
            return Ok(Self::Udp {
                servers: vec![server_addr(v)?],
                system: false,
            });
        }
        if let Some(v) = parsed.value(DOH) {
            return Ok(Self::Doh(args::text(CMD, DOH, v)?.to_owned()));
        }
        resolv::system_resolvers().map(|servers| Self::Udp {
            servers,
            system: true,
        })
    }

    /// How the route is named to the person.
    fn shown(&self) -> String {
        match self {
            Self::Udp { servers, system } => {
                let list = servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                if *system {
                    format!("the system resolver ({list})")
                } else {
                    format!("the DNS server {list}")
                }
            }
            Self::Doh(url) => format!(
                "the DNS over HTTPS server {}",
                origin(url).unwrap_or(url.as_str())
            ),
        }
    }
}

/// `send --via dns`, once the descriptor is fetched, verified and pinned
/// (H5): seals with `plan`, writes `--out` if given, sends the frames and
/// prints the envelope id. `parsed` is the whole command line of `send`;
/// `client` is the run's HTTP client (for DNS over HTTPS); `shown` is the
/// address as given, for a receipt (`None` for a descriptor file).
pub(crate) fn send(
    parsed: &Parsed,
    client: &Client,
    descriptor: &Descriptor,
    plan: SealPlan<'_>,
    shown: Option<String>,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let Some((zone, cap)) = first_zone(descriptor) else {
        return Err(CliError::failure(
            "the descriptor lists no dns carrier, so this drop takes nothing by DNS; nothing sealed or sent",
        ));
    };
    check_zone(zone).map_err(|_| {
        CliError::failure(format!(
            "the descriptor's dns zone '{zone}' is not a valid zone (spec/carriers/dns.md N2); nothing sealed or sent"
        ))
    })?;
    let route = Route::from_args(parsed)?;
    let out = parsed.value("out");

    let mut prepared = plan.prepare(CMD, descriptor, io)?;
    let size = prepared.envelope_len;
    if size > cap {
        return Err(CliError::failure(format!(
            "the envelope would be {size} bytes, over the DNS carrier's cap of {cap} bytes for this drop (spec/carriers/dns.md N7); send it by http or onion instead; nothing sealed or sent"
        )));
    }
    // The phrase lives in memory only (H35).
    let phrase = prepared.take_phrase();
    if phrase.is_some() {
        note(
            io,
            "this message carries a receipt: it is checked over the web or Tor, not over DNS, and its reply key makes the message about 1,200 (xwing) or 1,700 (mlkem1024-p384) bytes larger, so more DNS queries; --no-receipt leaves it out",
        )?;
    }
    let envelope = prepared.into_memory(io)?;
    let id = EnvelopeId::from_header_bytes(
        Envelope::decode(&envelope)
            .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?
            .header_bytes(),
    )
    .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?;
    if let Some(out) = out {
        write_output(out, &envelope, Mode::Public, io)?;
    }
    let names = frame_names(&envelope, zone)
        .map_err(|e| CliError::failure(format!("cannot cut the envelope into DNS queries: {e}")))?;
    note(
        io,
        &format!(
            "sending {size} bytes as {} DNS queries under {zone} through {}; every resolver on the way sees the whole sealed message, its size, the zone and the time, and may keep them in its logs",
            names.len(),
            route.shown()
        ),
    )?;

    let outcome = run(&route, client, &names, io)?;
    match outcome {
        Outcome::Sent => {}
        Outcome::Refused(code @ (ErrorCode::Busy | ErrorCode::Full)) => {
            return Err(CliError::failure(format!(
                "the drop kept answering {code} by DNS; the message was not sent"
            )));
        }
        Outcome::Refused(code) => {
            return Err(CliError::failure(format!(
                "the drop refused the message by DNS: {code}; sending it again will not help"
            )));
        }
        Outcome::NoAnswer(index) => {
            return Err(CliError::failure(format!(
                "DNS query {index} of {} got no answer after {} tries; the message was not sent",
                names.len(),
                nightside_carriers::dns::MAX_RESENDS + 1
            )));
        }
        Outcome::Lost => {
            return Err(CliError::failure(
                "every DNS query was answered, twice over, but the drop never said done; the message was not sent",
            ));
        }
    }
    write_out(io, format!("{}\n", id.to_base32()).as_bytes())?;
    if let Some(phrase) = &phrase {
        // A receipt is checked over HTTP or onion (N9).
        let address = shown.or_else(|| owner_addrs(descriptor).first().map(|a| (*a).to_owned()));
        show_phrase(io, phrase, address.as_deref(), None, false)?;
    }
    Ok(())
}

/// Runs the sender loop of N5 over `route`, one frame at a time.
fn run(
    route: &Route,
    client: &Client,
    names: &[String],
    io: &mut Io<'_>,
) -> Result<Outcome, CliError> {
    let start = Instant::now();
    let ms = |start: Instant| u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut sender = Sender::new(names.len(), 1);
    let mut server = 0usize;
    loop {
        match sender.next(ms(start)) {
            Step::Finished(outcome) => return Ok(outcome),
            Step::Wait(until) => {
                let now = ms(start);
                if until > now {
                    std::thread::sleep(Duration::from_millis(until - now));
                }
            }
            Step::Send(index) => {
                let Some(name) = names.get(index - 1) else {
                    return Ok(Outcome::Lost);
                };
                let timeout = Duration::from_millis(RESEND_AFTER_MS);
                let answer = match route {
                    Route::Udp { servers, .. } => {
                        let Some(&addr) = servers.get(server % servers.len().max(1)) else {
                            return Ok(Outcome::NoAnswer(index));
                        };
                        let answer = wire::exchange(addr, name, timeout)?;
                        if answer.is_none() {
                            // The next try asks the next resolver.
                            server = server.wrapping_add(1);
                        }
                        answer
                    }
                    Route::Doh(url) => doh(client, url, name, io)?,
                };
                if let Some(answer) = answer {
                    sender.answered(index, answer, ms(start));
                }
            }
        }
    }
}

/// One frame as DNS over HTTPS; `None` when the server gave no usable
/// answer (the sender loop asks again after its wait).
fn doh(
    client: &Client,
    url: &str,
    name: &str,
    io: &mut Io<'_>,
) -> Result<Option<Answer>, CliError> {
    let query = nightside_discovery::encode_query(name)
        .map_err(|e| CliError::failure(format!("cannot build a DNS query: {e}")))?;
    let request = ClientRequest {
        method: "POST".into(),
        url: url.to_owned(),
        headers: vec![
            ("Content-Type".into(), DNS_MESSAGE.into()),
            ("Accept".into(), DNS_MESSAGE.into()),
        ],
        body: query,
    };
    let Ok(reply) = client.send_doh(&request, ANSWER_MAX, io) else {
        return Ok(None);
    };
    if reply.status != 200 {
        return Ok(None);
    }
    Ok(decode_response(&reply.body, name)
        .ok()
        .and_then(|a| wire::answer_of(&a.records)))
}
