// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside send`: seals a message to a drop's descriptor once and posts
//! it to every drop address (spec/carriers/http.md, H5, H6 and H36 to
//! H38). `--via dns` hands over to
//! `carrier_dns` once the descriptor is verified, and `--folder` to
//! `carrier_folder` before anything else.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use nightside_carriers::http::{read_send, send_caps, send_request};
use nightside_core::{EnvelopeId, ReceiptPhrase};

use crate::args::{self, Opt, usage};
use crate::carrier_dns::{self, DNS_SERVER};
use crate::carrier_folder;
use crate::cmd_receipt::show_phrase;
use crate::cmd_seal::SealPlan;
use crate::error::CliError;
use crate::files::{Mode, create_new, write_output};
use crate::net::{self, Client};
use crate::remote::{self, DOH, PLAIN_LOOPBACK, TOR_PROXY, VIA};
use crate::state::{self, Pending};
use crate::upload::{self, UploadError};
use crate::{Io, note, write_out};

const CMD: &str = "send";

/// How many addresses must commit (H38).
const MIN_DROPS: &str = "min-drops";

pub(crate) const HELP: &str = "\
Usage: nightside send --to WHERE [--fingerprint FP] [--type TYPE]
         [--profile NAME] [--suite NAME] [--from TEXT] [--message FILE]
         [--file PATH]... [--no-receipt] [--out FILE] [--state-dir DIR]
         [--min-drops N] [--doh URL] [--tor-proxy socks5h://HOST:PORT]
         [--via onion|http]
       nightside send --to WHERE --via dns [--dns-server ADDR:PORT]
         [--doh URL] [--out FILE] [sealing options]
       nightside send --folder DIR [--to DESCRIPTOR] [sealing options]
       nightside send --resume ID [--state-dir DIR]
         [--tor-proxy socks5h://HOST:PORT]
       nightside send --pending [--state-dir DIR]
       nightside send --discard ID [--state-dir DIR]

The sealing options are --fingerprint, --type, --profile, --suite,
--from, --message, --file and --no-receipt.

Fetch and verify the owner's descriptor, seal the message and files to it
exactly as 'seal' does, once, and send that one envelope to every drop
address of the descriptor (see below). Print the envelope id (52
characters) on standard output once at least one address committed it.

WHERE is one of:
  - a drop URL: a carrier address or an origin, such as
    https://drop.example.com/v1 or http://exampleabcxyz.onion/v1; the
    descriptor is fetched from /.well-known/nightside on its origin
  - a key address, ns1:FINGERPRINT@HOST: the descriptor is fetched from
    /.well-known/nightside on HOST (https, or http for an onion host) and
    refused unless its owner fingerprint is FINGERPRINT
  - a name address, LOCAL@DOMAIN, such as tips@example.com: the DNS TXT
    record LOCAL._nightside.DOMAIN is looked up with --doh, and the
    descriptor fetched from the address it names (its onion address o
    through Tor, else its https address d) and refused unless its owner
    fingerprint is the record's k. With --fingerprint too, k must equal it
    first: if they differ, nothing is fetched or sent and both are shown
  - a local descriptor file ('-' for standard input). A file whose name
    has one @ and no / is given with a directory, as ./name@file
Either way the descriptor's owner signatures are verified before anything
in it is used. Any 2xx answer means the drop committed the envelope.

Several drops. A descriptor may list several drop addresses (every
address of its http and onion carriers). The envelope goes to each one
the route allows (see below), all at once for messages sent whole, so a
dead or slow address holds up the others no longer than its own
timeout. Each address has its own outcome, and one that refuses or fails
never stops the others; with several, each address that did not commit
is printed with the reason, then 'N of M addresses committed'. Two
addresses can belong to one drop, which then keeps one copy: the count
is of addresses, not of independent drops. The send succeeds when at
least --min-drops addresses committed (1 by default). When fewer did, it
fails and says which addresses hold the message: those copies stay
until the owner reads them or they expire. Sending the same envelope to
an address again does nothing there.

Name addresses and DNS. The record is looked up only with DNS over HTTPS
(RFC 8484), at the server --doh names, over this run's own connection
rules: through Tor with --tor-proxy, sharing the run's circuit. There is
no default server and no system resolver: the server learns which name
you look up, so which one to trust is your choice, and a name address
without --doh fails before anything is sent. Over https the query offers
HTTP/2 (RFC 8484, section 5.2), and falls back to HTTP/1.1 when the
server does not pick it. Without DNSSEC, whoever controls the DNS answer
controls which owner key the record names: a key address, or
--fingerprint from a source you trust, is the stronger pin. The run says
whether the server validated the answer with DNSSEC; an answer it found
bogus (SERVFAIL) is never used.

Receipts. For the tip and contact profiles, the message carries a receipt
unless --no-receipt is given: ten random words from the EFF large
wordlist, printed once on standard error after the last address has its
outcome, when at least one took the message (even when the send fails
for want of --min-drops), with the address to ask with. With them,
'nightside receipt' later tells
whether the owner has the message and reads the owner's reply. The words
are never written to any file, the state directory included; write them
down. Other profiles never carry a receipt. A large message (an upload)
shows the words before the upload starts, since a resumed upload cannot
show them again.

Large messages. Each address's own caps decide: an envelope up to its
compact cap goes in one request. A larger one, up to its message cap, is
sealed chunk by chunk into a file in the state directory and uploaded
from it to each such address in turn, a complete upload each, in pieces
of 1 MiB, four at a time, each retried on a broken connection or a busy
drop; the file is deleted once no address is left pending. An address
whose message cap the envelope is over (or its compact cap, at a drop
that takes no uploads) is not sent to and counts as failed; when that is
every address, nothing is sealed. Progress goes to standard error.

If an upload is interrupted (the network, Ctrl-C, a crash), the sealed
message stays in the state directory with the addresses it has not
reached, and the run says how to continue: 'nightside send --resume ID'
uploads the same sealed message again to those addresses only, from
where each drop stands, with the same envelope id. It never seals again,
and never sends again to an address that committed. While an upload to
an address is pending, a new large message to that address is refused
until the pending one is resumed or discarded. A pending upload whose
time on the drop ran out (24 to 25 hours after it was opened) is sent
again from the start by --resume. The state directory holds sealed bytes
only, plus the pending drop addresses and the owner fingerprint; never a
key and never plaintext.

The addresses the envelope goes to:
  - an onion WHERE, or --via onion: every onion address of the
    descriptor, through Tor; if it has none, nothing is sent (never http
    instead)
  - --tor-proxy and no --via: every onion and every http address, all
    through Tor
  - no --tor-proxy: every http address, over https; onion addresses are
    skipped, and an onion WHERE fails before anything is sent
  - --via http: every http address, through Tor if --tor-proxy is given
  - --via dns: the first zone of its first dns carrier, as DNS queries
    (see DNS below)

DNS (spec/carriers/dns.md). With --via dns, the envelope is sent as DNS
queries for names under the zone of the descriptor's first dns carrier,
which the drop answers as the zone's name server: through the system
resolver, the DNS server --dns-server names, or, with --doh, DNS over
HTTPS. Only when asked: never as a fallback. Every resolver on the way
sees the whole sealed envelope, its size and the zone, and may keep them
in its logs; the DNS carrier is for a few lines of text. An envelope
over the zone's cap (at most 4,096 bytes) is refused before anything is
sent, and so is --via dns with --tor-proxy.

Folders (spec/carriers/folder.md). With --folder DIR, the envelope is
written to DIR as ID.nightside, ID the envelope id, under a temporary name
renamed once complete; nothing is sent over the network. If DIR already
holds ID.nightside, nothing is written. The descriptor is --to DESCRIPTOR,
a descriptor file ('-' for standard input; not a URL or an address), or
else DIR/nightside-descriptor.cbor, and is verified and pinned as any
descriptor. A message written to a folder carries no receipt, whatever
its profile: a receipt is filed and checked by a drop, and a folder has
none. The envelope may be as large as the descriptor's limits.message.

Options:
  --to WHERE         The drop's URL, key address or name address, or a
                     descriptor file; with --folder, a descriptor file
  --fingerprint FP   The owner fingerprint you expect (52 characters). If
                     given and the descriptor's (or the key address's, or
                     the record's) differs, nothing is sealed. If not given,
                     the fingerprint is printed, as checked against the
                     address or unchecked
  --type TYPE        Message type, one the descriptor accepts. Required
                     unless the descriptor accepts exactly one
  --profile NAME     Profile, one the descriptor offers. Required unless the
                     descriptor offers exactly one
  --suite NAME       Suite, one the descriptor lists. Default: its first
  --from TEXT        Your contact details, free text, sealed in the
                     manifest for the owner only. Empty or only spaces:
                     none are sent
  --message FILE     The message text ('-' for standard input)
  --file PATH        A file to attach ('-' for standard input, unnamed, and
                     read whole into memory). Repeat for more
  --out FILE         Also save the envelope to FILE before sending it. FILE
                     is never overwritten
  --no-receipt       Send a tip or contact message without a receipt: no
                     words are shown, and the owner cannot reply
  --doh URL          The DNS over HTTPS server that looks up a name
                     address: https://HOST/PATH, or http:// with an onion
                     host through --tor-proxy. Only used for a name
                     address, which needs it. HTTP/2 is offered over
                     https, and HTTP/1.1 is used when the server does
                     not pick HTTP/2
  --min-drops N      The send succeeds only when at least N addresses
                     committed the envelope (default 1)

Pending uploads:
  --state-dir DIR    Where sealed messages wait while they are uploaded
                     (default: $XDG_STATE_HOME/nightside/uploads, or
                     ~/.local/state/nightside/uploads). Created with mode
                     0700, files 0600. On Tails or another amnesic system,
                     point it at a RAM disk to keep nothing, or at a
                     removable disk to resume after a restart
  --resume ID        Continue the pending upload ID to the addresses it has
                     not reached. Takes only --state-dir, --tor-proxy and
                     the test-only switch
  --pending          List pending uploads: id, size in bytes, address and
                     owner fingerprint, one line per pending address
  --discard ID       Delete the pending upload ID. What the drop already
                     holds of it expires there unread

Tor:
  --tor-proxy socks5h://HOST:PORT
                     Send every request of this run, the descriptor fetch
                     included, through the SOCKS5 port of a Tor you run
                     (the tor daemon, Tor Browser or Tails; check the port
                     in your Tor's own settings). Only socks5h is taken:
                     Tor resolves every name, and onion names never reach
                     DNS. HOST is 127.0.0.1, [::1] or localhost. Each run
                     uses a fresh random SOCKS username and password, so
                     Tor gives it a circuit of its own; every request of
                     the run, to every address, uses that one circuit
  --via onion|http   Use only the descriptor's onion addresses (needs
                     --tor-proxy; fails rather than use http), or only its
                     http addresses (through Tor when --tor-proxy is given)

DNS and folders:
  --via dns          Send by DNS queries to the descriptor's first dns
                     zone. Not with --tor-proxy
  --dns-server ADDR:PORT
                     With --via dns: send the queries over UDP to this DNS
                     server (a resolver, or the zone's name server) instead
                     of the system resolver
  --folder DIR       Write the envelope into the folder DIR instead of
                     sending it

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
    Opt::value("state-dir"),
    Opt::value("resume"),
    Opt::flag("pending"),
    Opt::value("discard"),
    Opt::flag("no-receipt"),
    Opt::value(DOH),
    Opt::value(TOR_PROXY),
    Opt::value(VIA),
    Opt::flag(PLAIN_LOOPBACK),
    Opt::value(DNS_SERVER),
    Opt::value("folder"),
    Opt::value(MIN_DROPS),
];

/// The options a run on a pending upload may take besides its own.
fn only(parsed: &args::Parsed, mode: &str, allowed: &[&str]) -> Result<(), CliError> {
    for (name, _) in &parsed.opts {
        if *name != mode && *name != "state-dir" && !allowed.contains(name) {
            return Err(usage(CMD, format!("--{mode} does not take --{name}")));
        }
    }
    Ok(())
}

/// The envelope id of a pending upload as given on the command line.
fn pending_id(parsed: &args::Parsed, opt: &str) -> Result<Option<EnvelopeId>, CliError> {
    parsed
        .value(opt)
        .map(|v| {
            let text = args::text(CMD, opt, v)?;
            EnvelopeId::from_base32(text).map_err(|_| {
                usage(
                    CMD,
                    format!("--{opt} must be an envelope id, 52 characters of lowercase base32"),
                )
            })
        })
        .transpose()
}

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    // The folder carrier writes to a directory: no state, no network.
    if parsed.value("folder").is_some() {
        return carrier_folder::send(&parsed, io);
    }
    let dir = state::state_dir(parsed.value("state-dir"))?;
    if parsed.flag("pending") {
        only(&parsed, "pending", &[])?;
        return list_pending(&dir, io);
    }
    if let Some(id) = pending_id(&parsed, "discard")? {
        only(&parsed, "discard", &[])?;
        return discard(&dir, &id, io);
    }
    if let Some(id) = pending_id(&parsed, "resume")? {
        only(&parsed, "resume", &[TOR_PROXY, PLAIN_LOOPBACK])?;
        return resume(&parsed, &dir, &id, io);
    }
    let via = parsed.value(VIA);
    if let Some(v) = via
        && !["onion", "http", "dns"].iter().any(|n| v == OsStr::new(n))
    {
        let shown = v.to_string_lossy();
        return Err(usage(
            CMD,
            format!("--{VIA} must be onion, http or dns, got '{shown}'"),
        ));
    }
    let dns = via == Some(OsStr::new("dns"));
    if dns || parsed.value(DNS_SERVER).is_some() {
        carrier_dns::check_send_args(&parsed)?;
    }
    if dns && parsed.value(MIN_DROPS).is_some() {
        return Err(usage(
            CMD,
            format!("--{MIN_DROPS} counts http and onion addresses, not --{VIA} dns"),
        ));
    }
    let min = min_drops(&parsed)?;
    // remote::connect knows onion and http; dns is chosen here.
    let routed;
    let route = if dns {
        routed = args::Parsed {
            help: false,
            positionals: Vec::new(),
            opts: parsed
                .opts
                .iter()
                .filter(|(n, _)| *n != VIA)
                .cloned()
                .collect(),
        };
        &routed
    } else {
        &parsed
    };
    let to = parsed.required("to", CMD)?;
    let source = remote::source(CMD, "to", to)?;
    let stdin_inputs = match source {
        remote::Source::File(path) => vec![path],
        _ => Vec::new(),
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
    let (client, choice) = remote::connect(CMD, "to", route, &source, io)?;

    // H5: verified, and the fingerprint checked (against the key address
    // or the DNS record too, D2 and D3), before any address, key or limit
    // in the descriptor is used.
    let (descriptor, pinned) = remote::descriptor(&client, &source, &choice, plan.expected(), io)?;
    plan.check_fingerprint(&descriptor, pinned.by(), io)?;
    if dns {
        return carrier_dns::send(&parsed, &client, &descriptor, plan, source.shown(), io);
    }
    // H37: every address the route allows; H38: one sealing for all.
    let addrs = remote::addrs(&descriptor, &choice, "sending to", io)?;
    // The address the sender asks a receipt with: the WHERE as given, in
    // canonical form, or the first address for a descriptor file.
    let shown = source
        .shown()
        .unwrap_or_else(|| addrs.first().cloned().unwrap_or_default());
    let several = addrs.len() > 1;

    let mut prepared = plan.prepare(CMD, &descriptor, io)?;
    // The phrase lives in memory only (H35): never in the state
    // directory, never in --out, never in an error.
    let phrase = prepared.take_phrase();
    let size = prepared.envelope_len;
    // H38: compact, upload or nothing, from each address's own caps.
    let mut outcomes: Vec<(String, Outcome)> = Vec::new();
    let mut compact = Vec::new();
    let mut uploads = Vec::new();
    for addr in &addrs {
        let (c, m) = send_caps(&descriptor, addr);
        if size <= c {
            compact.push(addr.clone());
        } else if size <= m {
            uploads.push(addr.clone());
        } else {
            outcomes.push((addr.clone(), Err(too_large(size, c, m))));
        }
    }
    if compact.is_empty() && uploads.is_empty() {
        if !several {
            let why = outcomes
                .pop()
                .and_then(|(_, r)| r.err())
                .unwrap_or_default();
            return Err(CliError::failure(format!("{why}; nothing sealed or sent")));
        }
        report(io, &outcomes)?;
        return Err(CliError::failure(format!(
            "the envelope would be {size} bytes, too large for every address; nothing sealed or sent"
        )));
    }

    // An upload (H23): one pending upload per drop address at a time, so
    // that running the same command again never seals the message again.
    let fingerprint = descriptor
        .fingerprint()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?
        .to_base32();
    let mut opened = Vec::new();
    if !uploads.is_empty() {
        let (pending, removed) = state::scan(&dir)?;
        for line in removed {
            note(io, &line)?;
        }
        if let Some(p) = pending
            .iter()
            .find(|p| p.fingerprint == fingerprint && p.addrs.iter().any(|a| uploads.contains(a)))
        {
            let id = p.id.to_base32();
            return Err(CliError::failure(format!(
                "a pending upload to this drop is waiting in {}: {id}; continue it with 'nightside send --resume {id}', or delete it with 'nightside send --discard {id}'; nothing sealed",
                dir.display()
            )));
        }
        // A message an address would refuse costs one small request
        // there, before any sealing (H24).
        for addr in uploads {
            match upload::open(&client, &addr, prepared.header_bytes(), prepared.header()) {
                Ok(_) => opened.push(addr),
                Err(e) => outcomes.push((addr, Err(e.into_error().message().to_owned()))),
            }
        }
        client.warn_no_auth(io)?;
    }
    if opened.is_empty() && compact.is_empty() {
        if !several {
            let why = outcomes
                .pop()
                .and_then(|(_, r)| r.err())
                .unwrap_or_default();
            return Err(CliError::failure(why));
        }
        report(io, &outcomes)?;
        return Err(CliError::failure(
            "no address took the envelope; nothing sealed or sent",
        ));
    }

    if opened.is_empty() {
        let envelope = prepared.into_memory(io)?;
        let id = EnvelopeId::from_header_bytes(
            nightside_core::Envelope::decode(&envelope)
                .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?
                .header_bytes(),
        )
        .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?;
        if let Some(out) = out {
            write_output(out, &envelope, Mode::Public, io)?;
        }
        outcomes.extend(post_all(&client, &compact, &envelope));
        client.warn_no_auth(io)?;
        return conclude(io, &id, &addrs, outcomes, min, phrase.as_ref(), &shown);
    }

    state::ensure(&dir)?;
    let id = prepared.envelope_id();
    let text = id.to_base32();
    state::write_info(&dir, &id, &opened, &fingerprint)?;
    let sealing = state::sealing_path(&dir, &id);
    let sealed = state::sealed_path(&dir, &id);
    let result = prepared
        .into_file(&sealing, Mode::Private, io)
        .and_then(|file| {
            drop(file);
            fs::rename(&sealing, &sealed)
                .map_err(|e| CliError::failure(format!("cannot rename {}: {e}", sealing.display())))
        });
    if let Err(e) = result {
        let _ = state::remove(&dir, &id);
        return Err(e);
    }
    note(
        io,
        &format!(
            "sealed message {text} ({size} bytes) into {}; if this upload is interrupted, continue it with 'nightside send --resume {text}'",
            sealed.display()
        ),
    )?;
    if let Some(out) = out {
        copy_out(&sealed, Path::new(out))?;
    }
    if !compact.is_empty() {
        // At most the compact cap of an address that takes it whole.
        let envelope = fs::read(&sealed)
            .map_err(|e| CliError::failure(format!("cannot read {}: {e}", sealed.display())))?;
        outcomes.extend(post_all(&client, &compact, &envelope));
        client.warn_no_auth(io)?;
    }
    // A resumed upload cannot show the phrase (it is in no file), so it is
    // shown now, before the uploads start.
    if let Some(phrase) = phrase {
        show_phrase(io, &phrase, Some(&shown), None, true)?;
    }
    let uploaded = finish_uploads(&client, &dir, &id, &opened, &fingerprint, None, io)?;
    outcomes.extend(uploaded);
    conclude(io, &id, &addrs, outcomes, min, None, &shown)
}

/// What became of the envelope at one address (H38): committed, or why
/// not.
type Outcome = Result<(), String>;

/// `--min-drops N`: how many addresses must commit for the send to
/// succeed (H38, decision 83). 1 by default; 0 is refused.
fn min_drops(parsed: &args::Parsed) -> Result<usize, CliError> {
    let Some(value) = parsed.value(MIN_DROPS) else {
        return Ok(1);
    };
    let text = args::text(CMD, MIN_DROPS, value)?;
    text.parse::<usize>()
        .ok()
        .filter(|n| *n >= 1 && text.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| {
            usage(
                CMD,
                format!("--{MIN_DROPS} must be a whole number from 1 up, got '{text}'"),
            )
        })
}

/// Why an envelope of `size` bytes is not sent to an address with the
/// compact cap `compact` and the message cap `message`.
fn too_large(size: u64, compact: u64, message: u64) -> String {
    let uploads = if message <= compact {
        format!("; this drop takes nothing over its compact cap of {compact} bytes, so no uploads")
    } else {
        String::new()
    };
    format!(
        "the envelope would be {size} bytes, over the drop's message cap of {message} bytes{uploads}"
    )
}

/// Posts `envelope` to every address of `addrs` at once, one thread each,
/// so a dead or slow address holds the others no longer than its own
/// timeout (H38, decision 85). The outcomes, in the order of `addrs`.
fn post_all(client: &Client, addrs: &[String], envelope: &[u8]) -> Vec<(String, Outcome)> {
    std::thread::scope(|s| {
        let running: Vec<_> = addrs
            .iter()
            .map(|addr| (addr, s.spawn(move || post(client, addr, envelope))))
            .collect();
        running
            .into_iter()
            .map(|(addr, handle)| {
                let outcome = handle
                    .join()
                    .unwrap_or_else(|_| Err("the request stopped".to_owned()));
                (addr.clone(), outcome)
            })
            .collect()
    })
}

/// One `POST {addr}/messages` (H6): any 2xx is committed.
fn post(client: &Client, addr: &str, envelope: &[u8]) -> Outcome {
    let reply = client
        .exchange(&send_request(addr, envelope), net::EMPTY_MAX)
        .map_err(|e| CliError::from(e).message().to_owned())?;
    read_send(reply.status, &reply.body)
        .map_err(|e| format!("the drop did not take the envelope: {e}"))
}

/// One line for each address that did not commit, with the reason.
fn report(io: &mut Io<'_>, outcomes: &[(String, Outcome)]) -> Result<(), CliError> {
    for (addr, outcome) in outcomes {
        if let Err(why) = outcome {
            note(io, &format!("{addr}: {why}"))?;
        }
    }
    Ok(())
}

/// Reports the outcomes, in the order of `addrs` (H38): each address that
/// did not commit with its reason, and how many committed out of how many.
/// With at least one committed, prints the envelope id and shows the
/// phrase, once, after the last outcome (decision 86). Fails when fewer
/// than `min` committed, naming those that did. With one address, a
/// failure is that address's error, as before 0.6.
fn conclude(
    io: &mut Io<'_>,
    id: &EnvelopeId,
    addrs: &[String],
    mut outcomes: Vec<(String, Outcome)>,
    min: usize,
    phrase: Option<&ReceiptPhrase>,
    shown: &str,
) -> Result<(), CliError> {
    outcomes.sort_by_key(|(addr, _)| addrs.iter().position(|a| a == addr));
    if let [(_, Err(why))] = outcomes.as_slice() {
        return Err(CliError::failure(why.clone()));
    }
    report(io, &outcomes)?;
    let committed: Vec<&str> = outcomes
        .iter()
        .filter(|(_, outcome)| outcome.is_ok())
        .map(|(addr, _)| addr.as_str())
        .collect();
    if outcomes.len() > 1 {
        note(
            io,
            &format!(
                "{} of {} addresses committed",
                committed.len(),
                outcomes.len()
            ),
        )?;
    }
    if committed.is_empty() {
        return Err(CliError::failure(
            "no address committed the envelope (see above)",
        ));
    }
    write_out(io, format!("{}\n", id.to_base32()).as_bytes())?;
    if let Some(phrase) = phrase {
        show_phrase(io, phrase, Some(shown), None, false)?;
    }
    if committed.len() >= min {
        return Ok(());
    }
    Err(CliError::failure(format!(
        "only {} of {} addresses committed, fewer than --{MIN_DROPS} {min}; the message stays at {} until the owner reads it there or it expires",
        committed.len(),
        outcomes.len(),
        committed.join(", ")
    )))
}

/// Copies the sealed file to `--out`, never overwriting, chunk by chunk.
fn copy_out(from: &Path, to: &Path) -> Result<(), CliError> {
    let mut src = fs::File::open(from)
        .map_err(|e| CliError::failure(format!("cannot read {}: {e}", from.display())))?;
    let mut dst = create_new(to, Mode::Public)?;
    let result = std::io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all());
    if let Err(e) = result {
        drop(dst);
        let _ = fs::remove_file(to);
        return Err(CliError::failure(format!(
            "cannot write {}: {e}",
            to.display()
        )));
    }
    Ok(())
}

/// Uploads the pending message `id` to each address of `addrs` in turn,
/// each its own complete upload (H38), and takes each address off the
/// pending list once it has its outcome: committed, refused, or a
/// conflict (it can never complete there). An address that failed
/// otherwise stays for --resume; the state is removed once none is left.
/// `resuming` is the message's size when this is a resume.
fn finish_uploads(
    client: &Client,
    dir: &Path,
    id: &EnvelopeId,
    addrs: &[String],
    fingerprint: &str,
    resuming: Option<u64>,
    io: &mut Io<'_>,
) -> Result<Vec<(String, Outcome)>, CliError> {
    let text = id.to_base32();
    let several = addrs.len() > 1;
    let lock = state::lock(dir, id)?;
    let mut outcomes = Vec::new();
    let mut left: Vec<String> = Vec::new();
    let mut on_disk = addrs.to_vec();
    for (i, addr) in addrs.iter().enumerate() {
        if let Some(size) = resuming {
            note(
                io,
                &format!("resuming the upload of {text} ({size} bytes) to {addr}"),
            )?;
        }
        let path = state::sealed_path(dir, id);
        let outcome = match upload::upload(client, addr, &path, resuming.is_some(), io) {
            Ok(_) => Ok(()),
            Err(UploadError::Conflict(e)) => {
                note(
                    io,
                    &format!(
                        "removed the pending upload {text}{}: it cannot be completed",
                        remote::at(addr, several)
                    ),
                )?;
                Err(e.message().to_owned())
            }
            Err(UploadError::Refused(e)) => Err(e.message().to_owned()),
            Err(UploadError::Other(e)) => {
                left.push(addr.clone());
                Err(e.message().to_owned())
            }
        };
        outcomes.push((addr.clone(), outcome));
        let rest: Vec<String> = left
            .iter()
            .chain(addrs.get(i + 1..).unwrap_or_default())
            .cloned()
            .collect();
        if rest != on_disk && !rest.is_empty() {
            state::write_info(dir, id, &rest, fingerprint)?;
            on_disk = rest;
        }
    }
    drop(lock);
    if left.is_empty() {
        state::remove(dir, id)?;
    } else {
        let to = if several {
            format!(" to {}", left.join(", "))
        } else {
            String::new()
        };
        note(
            io,
            &format!(
                "the upload of {text}{to} is pending in {}; continue it with 'nightside send --resume {text}' (with the same --tor-proxy, if any)",
                dir.display()
            ),
        )?;
    }
    Ok(outcomes)
}

fn resume(
    parsed: &args::Parsed,
    dir: &Path,
    id: &EnvelopeId,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let text = id.to_base32();
    let Some(Pending {
        addrs,
        size,
        fingerprint,
        ..
    }) = state::read(dir, id)?
    else {
        return Err(CliError::failure(format!(
            "no pending upload {text} in {} (see 'nightside send --pending')",
            dir.display()
        )));
    };
    // Checked against an onion address when one is pending, so that one
    // without a Tor proxy fails before any request (O2).
    let first = addrs
        .iter()
        .find(|a| net::host(a).is_some_and(net::is_onion))
        .or(addrs.first())
        .cloned()
        .unwrap_or_default();
    let source = remote::Source::Url(&first);
    let (client, _) = remote::connect(CMD, "resume", parsed, &source, io)?;
    let outcomes = finish_uploads(&client, dir, id, &addrs, &fingerprint, Some(size), io)?;
    conclude(io, id, &addrs, outcomes, 1, None, "")
}

fn list_pending(dir: &Path, io: &mut Io<'_>) -> Result<(), CliError> {
    let (pending, removed) = state::scan(dir)?;
    for line in removed {
        note(io, &line)?;
    }
    let mut text = String::new();
    for p in pending {
        for addr in &p.addrs {
            text.push_str(&format!(
                "{} {} {} {}\n",
                p.id.to_base32(),
                p.size,
                addr,
                p.fingerprint
            ));
        }
    }
    write_out(io, text.as_bytes())
}

fn discard(dir: &Path, id: &EnvelopeId, io: &mut Io<'_>) -> Result<(), CliError> {
    let text = id.to_base32();
    if state::read(dir, id)?.is_none() {
        return Err(CliError::failure(format!(
            "no pending upload {text} in {}",
            dir.display()
        )));
    }
    let lock = state::lock(dir, id)?;
    drop(lock);
    state::remove(dir, id)?;
    note(io, &format!("deleted the pending upload {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "https://a.example/v1";
    const B: &str = "https://b.example/v1";
    const C: &str = "https://c.example/v1";

    /// Runs `conclude` on `outcomes`, given in reverse address order, and
    /// returns its result, standard output and standard error.
    fn concluded(
        outcomes: &[(&str, Outcome)],
        min: usize,
    ) -> (Result<(), CliError>, String, String) {
        let addrs: Vec<String> = [A, B, C]
            .iter()
            .take(outcomes.len())
            .map(|a| (*a).to_owned())
            .collect();
        let outcomes: Vec<(String, Outcome)> = outcomes
            .iter()
            .rev()
            .map(|(a, o)| ((*a).to_owned(), o.clone()))
            .collect();
        let mut stdin: &[u8] = &[];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = conclude(
            &mut Io {
                stdin: &mut stdin,
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            &EnvelopeId([7; 32]),
            &addrs,
            outcomes,
            min,
            None,
            "",
        );
        (
            result,
            String::from_utf8(stdout).unwrap_or_default(),
            String::from_utf8(stderr).unwrap_or_default(),
        )
    }

    fn refused() -> Outcome {
        Err("the drop did not take the envelope: status 413".to_owned())
    }

    fn message(result: Result<(), CliError>) -> String {
        result
            .err()
            .map(|e| e.message().to_owned())
            .unwrap_or_default()
    }

    #[test]
    fn outcomes_and_min() {
        let id = format!("{}\n", EnvelopeId([7; 32]).to_base32());

        // 3 of 3.
        let (result, out, err) = concluded(&[(A, Ok(())), (B, Ok(())), (C, Ok(()))], 1);
        assert!(result.is_ok());
        assert_eq!(out, id);
        assert_eq!(err, "nightside: 3 of 3 addresses committed\n");

        // 2 of 3: each failed address with its reason, in address order,
        // then the count.
        let (result, out, err) = concluded(&[(A, Ok(())), (B, refused()), (C, Ok(()))], 1);
        assert!(result.is_ok());
        assert_eq!(out, id);
        assert_eq!(
            err,
            format!(
                "nightside: {B}: the drop did not take the envelope: status 413\nnightside: 2 of 3 addresses committed\n"
            )
        );

        // Fewer than min: fails, names the addresses that committed, and
        // still prints the id.
        let (result, out, _) = concluded(&[(A, refused()), (B, refused()), (C, Ok(()))], 2);
        assert_eq!(
            message(result),
            format!(
                "only 1 of 3 addresses committed, fewer than --min-drops 2; the message stays at {C} until the owner reads it there or it expires"
            )
        );
        assert_eq!(out, id);

        // None: fails, and prints no id.
        let (result, out, _) = concluded(&[(A, refused()), (B, refused())], 1);
        assert_eq!(
            message(result),
            "no address committed the envelope (see above)"
        );
        assert_eq!(out, "");

        // One address: as before 0.6, its own error and no count.
        let (result, out, err) = concluded(&[(A, refused())], 1);
        assert_eq!(
            message(result),
            "the drop did not take the envelope: status 413"
        );
        assert_eq!((out.as_str(), err.as_str()), ("", ""));
        let (result, out, err) = concluded(&[(A, Ok(()))], 1);
        assert!(result.is_ok());
        assert_eq!((out, err), (id, String::new()));
    }

    #[test]
    fn min_drops_values() {
        let parse = |v: &str| {
            let args = [OsString::from("--min-drops"), OsString::from(v)];
            min_drops(&args::parse(CMD, &args, OPTS)?)
        };
        assert_eq!(parse("1"), Ok(1));
        assert_eq!(parse("3"), Ok(3));
        for bad in ["0", "-1", "+2", "two", "", "1.5"] {
            assert!(matches!(parse(bad), Err(CliError::Usage(_))), "{bad}");
        }
    }

    #[test]
    fn too_large_says_why() {
        assert_eq!(
            too_large(300, 100, 200),
            "the envelope would be 300 bytes, over the drop's message cap of 200 bytes"
        );
        assert_eq!(
            too_large(300, 100, 100),
            "the envelope would be 300 bytes, over the drop's message cap of 100 bytes; this drop takes nothing over its compact cap of 100 bytes, so no uploads"
        );
    }
}
