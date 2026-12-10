// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The DNS carrier in the CLI (spec/carriers/dns.md): `send --via dns`,
//! which sends the envelope as frames to the zone of the descriptor's
//! first dns carrier (N3, N6, N10), through the system resolver, a DNS
//! server given with `--dns-server`, or DNS over HTTPS. Not built yet.

use nightside_core::Descriptor;

use crate::Io;
use crate::args::{Parsed, usage};
use crate::cmd_seal::SealPlan;
use crate::error::CliError;
use crate::net::Client;

/// `send --dns-server ADDR:PORT`: the DNS server to send the frames to
/// over UDP, instead of the system resolver.
pub(crate) const DNS_SERVER: &str = "dns-server";

/// Checks the DNS options of `send` before anything is read, fetched or
/// sealed. Called when `--via dns` or `--dns-server` is given.
pub(crate) fn check_send_args(parsed: &Parsed) -> Result<(), CliError> {
    let dns = parsed.value(crate::remote::VIA) == Some(std::ffi::OsStr::new("dns"));
    if !dns {
        return Err(usage("send", format!("--{DNS_SERVER} needs --via dns")));
    }
    Err(CliError::failure(
        "--via dns: the DNS carrier is not built yet; nothing was sent",
    ))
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
    let _ = (parsed, client, descriptor, plan, shown, io);
    Err(CliError::failure(
        "--via dns: the DNS carrier is not built yet; nothing was sent",
    ))
}
