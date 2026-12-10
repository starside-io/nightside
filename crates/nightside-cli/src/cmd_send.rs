// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside send`: seals a message to a drop's descriptor and posts it
//! (spec/carriers/http.md, H5 and H6). `--via dns` hands over to
//! `carrier_dns` once the descriptor is verified, and `--folder` to
//! `carrier_folder` before anything else.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use nightside_carriers::http::{read_send, send_caps, send_request};
use nightside_core::EnvelopeId;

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

pub(crate) const HELP: &str = "\
Usage: nightside send --to WHERE [--fingerprint FP] [--type TYPE]
         [--profile NAME] [--suite NAME] [--from TEXT] [--message FILE]
         [--file PATH]... [--no-receipt] [--out FILE] [--state-dir DIR]
         [--doh URL] [--tor-proxy socks5h://HOST:PORT] [--via onion|http]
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
exactly as 'seal' does, and send the envelope to the drop. Print the
envelope id (52 characters) on standard output.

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

Name addresses and DNS. The record is looked up only with DNS over HTTPS
(RFC 8484), at the server --doh names, over this run's own connection
rules: through Tor with --tor-proxy, sharing the run's circuit. There is
no default server and no system resolver: the server learns which name
you look up, so which one to trust is your choice, and a name address
without --doh fails before anything is sent. Without DNSSEC, whoever
controls the DNS answer controls which owner key the record names: a key
address, or --fingerprint from a source you trust, is the stronger pin.
The run says whether the server validated the answer with DNSSEC; an
answer it found bogus (SERVFAIL) is never used.

Receipts. For the tip and contact profiles, the message carries a receipt
unless --no-receipt is given: ten random words from the EFF large
wordlist, printed once on standard error after the drop took the message,
with the address to ask with. With them, 'nightside receipt' later tells
whether the owner has the message and reads the owner's reply. The words
are never written to any file, the state directory included; write them
down. Other profiles never carry a receipt. A large message (an upload)
shows the words before the upload starts, since a resumed upload cannot
show them again.

Large messages. An envelope up to the drop's compact cap goes in one
request. A larger one, up to the drop's message cap, is sealed chunk by
chunk into a file in the state directory and uploaded from it in pieces
of 1 MiB, four at a time, each retried on a broken connection or a busy
drop; the file is deleted once the drop has committed the message. A
message over the message cap, or over the compact cap at a drop that
takes no uploads, is refused before anything is sealed. Progress goes to
standard error.

If the upload is interrupted (the network, Ctrl-C, a crash), the sealed
message stays in the state directory and the run says how to continue:
'nightside send --resume ID' uploads the same sealed message again from
where the drop stands, with the same envelope id. It never seals again.
While an upload to a drop is pending, a new large message to the same
drop is refused until the pending one is resumed or discarded. A pending
upload whose time on the drop ran out (24 to 25 hours after it was
opened) is sent again from the start by --resume. The state directory
holds sealed bytes only, plus the drop's address and owner fingerprint;
never a key and never plaintext.

The address the envelope goes to:
  - an onion WHERE, or --via onion: the descriptor's first onion address,
    through Tor; if it has none, nothing is sent (never http instead)
  - --tor-proxy and no --via: its first onion address, else its first http
    address, both through Tor
  - no --tor-proxy: its first http address, over https; onion addresses
    are skipped, and an onion WHERE fails before anything is sent
  - --via http: its first http address, through Tor if --tor-proxy is given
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
                     address, which needs it

Pending uploads:
  --state-dir DIR    Where sealed messages wait while they are uploaded
                     (default: $XDG_STATE_HOME/nightside/uploads, or
                     ~/.local/state/nightside/uploads). Created with mode
                     0700, files 0600. On Tails or another amnesic system,
                     point it at a RAM disk to keep nothing, or at a
                     removable disk to resume after a restart
  --resume ID        Continue the pending upload ID to the address it was
                     sealed for. Takes only --state-dir, --tor-proxy and
                     the test-only switch
  --pending          List pending uploads: id, size in bytes, address and
                     owner fingerprint, one per line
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
                     an upload uses that one circuit
  --via onion|http   Use the descriptor's first onion address (needs
                     --tor-proxy; fails rather than use http), or its first
                     http address (through Tor when --tor-proxy is given)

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
    let addr = remote::choose_addr(&descriptor, &choice, "sending to", io)?;
    let (compact, message) = send_caps(&descriptor, &addr);
    // The address the sender asks a receipt with: the WHERE as given, in
    // canonical form, or the chosen address for a descriptor file.
    let shown = source.shown().unwrap_or_else(|| addr.clone());

    let mut prepared = plan.prepare(CMD, &descriptor, io)?;
    // The phrase lives in memory only (H35): never in the state
    // directory, never in --out, never in an error.
    let phrase = prepared.take_phrase();
    let size = prepared.envelope_len;
    if size <= compact {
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
        let reply = client.send(&send_request(&addr, &envelope), net::EMPTY_MAX, io)?;
        read_send(reply.status, &reply.body)
            .map_err(|e| CliError::failure(format!("the drop did not take the envelope: {e}")))?;
        write_out(io, format!("{}\n", id.to_base32()).as_bytes())?;
        // H35: shown once, after the drop's 2xx answer.
        if let Some(phrase) = &phrase {
            show_phrase(io, phrase, Some(&shown), None, false)?;
        }
        return Ok(());
    }
    if size > message {
        let uploads = if message <= compact {
            format!(
                "; this drop takes nothing over its compact cap of {compact} bytes, so no uploads"
            )
        } else {
            String::new()
        };
        return Err(CliError::failure(format!(
            "the envelope would be {size} bytes, over the drop's message cap of {message} bytes{uploads}; nothing sealed or sent"
        )));
    }

    // An upload (H23): one pending upload per drop at a time, so that
    // running the same command again never seals the message again.
    let fingerprint = descriptor
        .fingerprint()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?
        .to_base32();
    let (pending, removed) = state::scan(&dir)?;
    for line in removed {
        note(io, &line)?;
    }
    if let Some(p) = pending
        .iter()
        .find(|p| p.addr == addr && p.fingerprint == fingerprint)
    {
        let id = p.id.to_base32();
        return Err(CliError::failure(format!(
            "a pending upload to this drop is waiting in {}: {id}; continue it with 'nightside send --resume {id}', or delete it with 'nightside send --discard {id}'; nothing sealed",
            dir.display()
        )));
    }
    // A message the drop would refuse costs one small request, before any
    // sealing (H24).
    upload::open(&client, &addr, prepared.header_bytes(), prepared.header())?;
    state::ensure(&dir)?;
    let id = prepared.envelope_id();
    let text = id.to_base32();
    state::write_info(&dir, &id, &addr, &fingerprint)?;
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
    // A resumed upload cannot show the phrase (it is in no file), so it is
    // shown now, before the upload starts.
    if let Some(phrase) = phrase {
        show_phrase(io, &phrase, Some(&shown), None, true)?;
    }
    finish_upload(&client, &dir, &addr, &id, false, io)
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

/// Uploads the pending message `id`, then removes it from the state
/// directory and prints its id. A conflict removes it too: it can never
/// complete. Any other failure keeps it for --resume.
fn finish_upload(
    client: &Client,
    dir: &Path,
    addr: &str,
    id: &EnvelopeId,
    resuming: bool,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let text = id.to_base32();
    let lock = state::lock(dir, id)?;
    let result = upload::upload(client, addr, &state::sealed_path(dir, id), resuming, io);
    drop(lock);
    match result {
        Ok(_) => {
            state::remove(dir, id)?;
            write_out(io, format!("{text}\n").as_bytes())
        }
        Err(UploadError::Conflict(e)) => {
            state::remove(dir, id)?;
            note(
                io,
                &format!("removed the pending upload {text}: it cannot be completed"),
            )?;
            Err(e)
        }
        Err(UploadError::Other(e)) => {
            note(
                io,
                &format!(
                    "the upload of {text} is pending in {}; continue it with 'nightside send --resume {text}' (with the same --tor-proxy, if any)",
                    dir.display()
                ),
            )?;
            Err(e)
        }
    }
}

fn resume(
    parsed: &args::Parsed,
    dir: &Path,
    id: &EnvelopeId,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let text = id.to_base32();
    let Some(Pending { addr, size, .. }) = state::read(dir, id)? else {
        return Err(CliError::failure(format!(
            "no pending upload {text} in {} (see 'nightside send --pending')",
            dir.display()
        )));
    };
    let source = remote::Source::Url(&addr);
    let (client, _) = remote::connect(CMD, "resume", parsed, &source, io)?;
    note(
        io,
        &format!("resuming the upload of {text} ({size} bytes) to {addr}"),
    )?;
    finish_upload(&client, dir, &addr, id, true, io)
}

fn list_pending(dir: &Path, io: &mut Io<'_>) -> Result<(), CliError> {
    let (pending, removed) = state::scan(dir)?;
    for line in removed {
        note(io, &line)?;
    }
    let mut text = String::new();
    for p in pending {
        text.push_str(&format!(
            "{} {} {} {}\n",
            p.id.to_base32(),
            p.size,
            p.addr,
            p.fingerprint
        ));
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
