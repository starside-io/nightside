// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside send`: seals a message to a drop's descriptor and posts it
//! (spec/carriers/http.md, H5 and H6).

use std::ffi::OsString;

use nightside_carriers::http::{compact_cap, read_send, send_request};

use crate::args::{self, Opt};
use crate::cmd_seal::SealPlan;
use crate::error::CliError;
use crate::files::{Mode, write_output};
use crate::net;
use crate::remote::{self, PLAIN_LOOPBACK, TOR_PROXY, VIA};
use crate::{Io, write_out};

const CMD: &str = "send";

pub(crate) const HELP: &str = "\
Usage: nightside send --to WHERE [--fingerprint FP] [--type TYPE]
         [--profile NAME] [--suite NAME] [--from TEXT] [--message FILE]
         [--file PATH]... [--out FILE]
         [--tor-proxy socks5h://HOST:PORT] [--via onion|http]

Fetch and verify the owner's descriptor, seal the message and files to it
exactly as 'seal' does, and post the envelope to the drop. Print the
envelope id (52 characters) on standard output.

WHERE is a carrier address or an origin, such as
https://drop.example.com/v1 or http://exampleabcxyz.onion/v1, from whose
origin the descriptor is fetched at /.well-known/nightside; or a local
descriptor file ('-' for standard input). Either way the descriptor's owner
signatures are verified before anything in it is used. An envelope over the
drop's compact cap is refused before it is sent. Any 2xx answer means the
drop committed the envelope.

The address the envelope goes to:
  - an onion WHERE, or --via onion: the descriptor's first onion address,
    through Tor; if it has none, nothing is sent (never http instead)
  - --tor-proxy and no --via: its first onion address, else its first http
    address, both through Tor
  - no --tor-proxy: its first http address, over https; onion addresses
    are skipped, and an onion WHERE fails before anything is sent
  - --via http: its first http address, through Tor if --tor-proxy is given

Options:
  --to WHERE         The drop's address or origin, or a descriptor file
  --fingerprint FP   The owner fingerprint you expect (52 characters). If
                     given and the descriptor's differs, nothing is sealed.
                     If not given, the fingerprint is printed unchecked
  --type TYPE        Message type, one the descriptor accepts. Required
                     unless the descriptor accepts exactly one
  --profile NAME     Profile, one the descriptor offers. Required unless the
                     descriptor offers exactly one
  --suite NAME       Suite, one the descriptor lists. Default: its first
  --from TEXT        Your contact details, free text, sealed in the
                     manifest for the owner only. Empty or only spaces:
                     none are sent
  --message FILE     The message text ('-' for standard input)
  --file PATH        A file to attach ('-' for standard input, unnamed).
                     Repeat for more
  --out FILE         Also save the envelope to FILE before sending it. FILE
                     is never overwritten

Tor:
  --tor-proxy socks5h://HOST:PORT
                     Send every request of this run, the descriptor fetch
                     included, through the SOCKS5 port of a Tor you run
                     (the tor daemon, Tor Browser or Tails; check the port
                     in your Tor's own settings). Only socks5h is taken:
                     Tor resolves every name, and onion names never reach
                     DNS. HOST is 127.0.0.1, [::1] or localhost. Each run
                     uses a fresh random SOCKS username and password, so
                     Tor gives it a circuit of its own
  --via onion|http   Use the descriptor's first onion address (needs
                     --tor-proxy; fails rather than use http), or its first
                     http address (through Tor when --tor-proxy is given)

Test only:
  --insecure-plain-http-loopback
                     Send requests for an https address on a loopback host
                     (127.0.0.0/8, [::1], localhost) as plain http, for a
                     drop without TLS in tests. Refuses any other host.
                     Prints a warning. Never use it with a real drop.
                     Not with --tor-proxy
";

const OPTS: &[Opt] = &[
    Opt::value("to"),
    Opt::value("out"),
    Opt::value("fingerprint"),
    Opt::value("type"),
    Opt::value("profile"),
    Opt::value("suite"),
    Opt::value("from"),
    Opt::value("message"),
    Opt::many("file"),
    Opt::value(TOR_PROXY),
    Opt::value(VIA),
    Opt::flag(PLAIN_LOOPBACK),
];

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    let to = parsed.required("to", CMD)?;
    let source = remote::source(CMD, "to", to)?;
    let stdin_inputs = match source {
        remote::Source::File(path) => vec![path],
        remote::Source::Url(_) => Vec::new(),
    };
    let plan = SealPlan::from_args(CMD, &parsed, &stdin_inputs)?;
    let out = parsed.value("out");
    if out.is_some_and(crate::files::is_dash) {
        return Err(args::usage(
            CMD,
            "--out cannot be standard output, which carries the envelope id",
        ));
    }
    // Fails here, before any request, for an onion address without a
    // Tor proxy (spec/carriers/onion.md, O2).
    let (client, choice) = remote::connect(CMD, "to", &parsed, &source, io)?;

    // H5: verified, and the fingerprint checked, before any address, key
    // or limit in the descriptor is used.
    let descriptor = remote::descriptor(&client, &source, io)?;
    plan.check_fingerprint(&descriptor, io)?;
    let addr = remote::choose_addr(&descriptor, &choice, "sending to", io)?;
    let carrier = descriptor.carriers.iter().find(|c| c.addrs.contains(&addr));
    let cap = compact_cap(&descriptor, carrier);

    let sealed = plan.seal(CMD, &descriptor, io)?;
    let size = sealed.envelope.len() as u64;
    if size > cap {
        return Err(CliError::failure(format!(
            "the envelope is {size} bytes, over the drop's compact cap of {cap} bytes; nothing sent"
        )));
    }
    if let Some(out) = out {
        write_output(out, &sealed.envelope, Mode::Public, io)?;
    }

    let reply = client.send(&send_request(&addr, &sealed.envelope), net::EMPTY_MAX, io)?;
    read_send(reply.status, &reply.body)
        .map_err(|e| CliError::failure(format!("the drop did not take the envelope: {e}")))?;
    write_out(
        io,
        format!("{}\n", sealed.envelope_id.to_base32()).as_bytes(),
    )
}
