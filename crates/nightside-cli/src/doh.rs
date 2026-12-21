// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Looks up the `_nightside` TXT record of a name address with DNS over
//! HTTPS (spec/discovery.md D3, D5, D6; RFC 8484).
//!
//! The query and the answer are built and read by `nightside-discovery`;
//! this module only moves the bytes, over the run's own client: through
//! the Tor proxy with the run's SOCKS username and password when one is
//! given (O3), so the lookup and the drop's requests share one circuit.
//! There is no system resolver, no UDP and no built-in server: the server
//! is the one `--doh` names. The query goes as a `POST` body (RFC 8484,
//! section 4.1), so the name never appears in a URL. One lookup per run,
//! and nothing is kept after it (D5, "Caching").

use nightside_carriers::http::{ClientRequest, origin};
use nightside_discovery::{
    Error, NameAddress, Record, decode_response, encode_query, select_record,
};

use crate::error::CliError;
use crate::net::Client;
use crate::{Io, note};

/// The media type of a DNS message (RFC 8484, section 6).
const DNS_MESSAGE: &str = "application/dns-message";

/// The largest DNS over HTTPS answer read, in bytes: the most a DNS
/// message can be (RFC 8484, section 6, through RFC 1035's 16-bit
/// length).
const ANSWER_MAX: u64 = 65_535;

/// Looks up the record of `name` at the DNS over HTTPS server `doh`, and
/// selects and parses it (D3). Says on standard error that the server
/// learns the name, and whether it validated the answer with DNSSEC (D6).
pub(crate) fn lookup(
    client: &Client,
    doh: &str,
    name: &NameAddress,
    io: &mut Io<'_>,
) -> Result<Record, CliError> {
    let record_name = name.record_name();
    let shown = origin(doh).unwrap_or(doh);
    let through = if client.through_tor() {
        ", through the Tor proxy"
    } else {
        ""
    };
    note(
        io,
        &format!(
            "looking up the TXT record {record_name} at the DNS over HTTPS server {shown}{through}; that server learns the name you look up"
        ),
    )?;
    let query = encode_query(&record_name)
        .map_err(|e| CliError::failure(format!("cannot look up {record_name}: {e}")))?;
    let request = ClientRequest {
        method: "POST".into(),
        url: doh.to_owned(),
        headers: vec![
            ("Content-Type".into(), DNS_MESSAGE.into()),
            ("Accept".into(), DNS_MESSAGE.into()),
        ],
        body: query,
    };
    let reply = client.send_doh(&request, ANSWER_MAX, io)?;
    if reply.status != 200 {
        return Err(CliError::failure(format!(
            "the DNS over HTTPS server {shown} answered status {} to the lookup of {record_name}; nothing was sent",
            reply.status
        )));
    }
    let answer = decode_response(&reply.body, &record_name)
        .map_err(|e| answer_error(e, &record_name, shown))?;
    if answer.authenticated {
        note(
            io,
            &format!("{shown} says it validated the answer with DNSSEC (AD set)"),
        )?;
    } else {
        note(
            io,
            &format!(
                "the answer is not validated with DNSSEC (no AD from {shown}): the record is only as trustworthy as that server, the path to it and the DNS provider of {}",
                name.domain
            ),
        )?;
    }
    select_record(&answer.records).map_err(|e| record_error(e, &record_name))
}

/// One line for an answer that is not used.
fn answer_error(e: Error, record_name: &str, shown: &str) -> CliError {
    CliError::failure(match e {
        Error::ServFail => format!(
            "the DNS over HTTPS server {shown} answered SERVFAIL for {record_name}: it failed, or found the answer bogus under DNSSEC; the answer is not used, and nothing was sent"
        ),
        Error::Rcode(code) => format!(
            "the DNS over HTTPS server {shown} answered DNS error {code} for {record_name}; nothing was sent"
        ),
        other => format!(
            "the answer of {shown} for {record_name} is not usable ({other}); nothing was sent"
        ),
    })
}

/// One line for a record set that does not resolve (D3).
fn record_error(e: Error, record_name: &str) -> CliError {
    CliError::failure(match e {
        Error::NoRecord => format!(
            "no v=ns1 TXT record at {record_name}: the name address does not resolve; nothing was sent"
        ),
        Error::SeveralRecords => format!(
            "more than one v=ns1 TXT record at {record_name}: the name address does not resolve; nothing was sent"
        ),
        other => format!("the TXT record at {record_name} is invalid ({other}); nothing was sent"),
    })
}
