// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside inbox`: lists, fetches, opens and acknowledges the owner's
//! messages at a drop (spec/carriers/http.md, H7 to H10).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use nightside_carriers::http::{
    InboxEntry, PAGE, ack_request, compact_cap, fetch_request, inbox_request, read_ack, read_fetch,
    read_inbox,
};
use nightside_core::{Descriptor, EnvelopeId};

use crate::args::{self, Opt, usage};
use crate::cmd_open::{open_message, write_parts};
use crate::entropy::entropy;
use crate::error::CliError;
use crate::files::{create_private_dir, key_path};
use crate::keyfile::KeyFile;
use crate::net::{self, Client};
use crate::remote::{self, PLAIN_LOOPBACK, TOR_PROXY, VIA};
use crate::{Io, diag, note, write_out};

const CMD: &str = "inbox";

/// The most inbox pages followed in one run, so a drop that always says
/// `more` cannot keep the client listing forever.
const MAX_PAGES: usize = 1_024;

pub(crate) const HELP: &str = "\
Usage: nightside inbox --at WHERE [--key KEYFILE] --out-dir DIR
         [--no-ack | --ack-failed]
         [--tor-proxy socks5h://HOST:PORT] [--via onion|http]
       nightside inbox --at WHERE [--key KEYFILE] --list
         [--tor-proxy socks5h://HOST:PORT] [--via onion|http]

Fetch and verify the drop's descriptor, check that its owner key is the key
file's, and call the drop's owner endpoints, each request signed with both
owner keys. WHERE is as for 'send': a carrier address or origin (https, or
http with an onion host), or a local descriptor file. The address is chosen
as for 'send': with an onion WHERE or --via onion, the descriptor's first
onion address through Tor; with --tor-proxy alone, its first onion address,
else its first http address, through Tor; otherwise its first http address.

With --list, print one line per message the drop holds: the envelope id,
its size in bytes and the hour it was committed. Nothing is fetched or
acknowledged.

Otherwise fetch every listed message, check that its id is the one listed,
open it with the key file's device keys, and write part n to
DIR/<id>/part-n (mode 0600), exactly as 'open' does, printing each
manifest. Then acknowledge the messages written, which deletes them from
the drop (an archiving profile keeps them until they expire). A message
whose directory DIR/<id> already holds files was stored by an earlier run:
it is not fetched again, and is acknowledged.

A message that fails to open is reported with its id and the reason and is
not written. By default it is not acknowledged either, so it stays on the
drop until it expires and can be tried again, for example with another key
file. The specification says an owner should acknowledge a message it has
stored, even one that failed to open: --ack-failed acknowledges, and so
deletes, messages that failed to open.

A request refused with 401 is often a clock more than 300 seconds off; the
error shows the drop's Date and this computer's clock.

Options:
  --at WHERE      The drop's address or origin, or a descriptor file
  --key KEYFILE   Key file (default: the key file 'init' writes)
  --out-dir DIR   Directory for the messages, created (0700) if missing
  --list          Only list the messages
  --no-ack        Do not acknowledge anything
  --ack-failed    Also acknowledge messages that failed to open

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
  --via onion|http
                  Use the descriptor's first onion address (needs
                  --tor-proxy; fails rather than use http), or its first
                  http address (through Tor when --tor-proxy is given)

Test only:
  --insecure-plain-http-loopback
                  Send requests for an https address on a loopback host
                  (127.0.0.0/8, [::1], localhost) as plain http, for a drop
                  without TLS in tests. Refuses any other host. Prints a
                  warning. Never use it with a real drop. Not with
                  --tor-proxy
";

const OPTS: &[Opt] = &[
    Opt::value("at"),
    Opt::value("key"),
    Opt::value("out-dir"),
    Opt::flag("list"),
    Opt::flag("no-ack"),
    Opt::flag("ack-failed"),
    Opt::value(TOR_PROXY),
    Opt::value(VIA),
    Opt::flag(PLAIN_LOOPBACK),
];

/// The drop to call and the key to sign with.
struct Session<'a> {
    client: Client,
    keys: &'a KeyFile,
    addr: String,
}

impl Session<'_> {
    /// Every entry the drop lists, following `more`, each id once, in
    /// listing order.
    fn list(&self, io: &mut Io<'_>) -> Result<Vec<InboxEntry>, CliError> {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor: Option<Vec<u8>> = None;
        for _ in 0..MAX_PAGES {
            let request = inbox_request(
                self.keys.owner(),
                &self.addr,
                cursor.as_deref(),
                remote::now()?,
                entropy()?,
            )
            .map_err(|e| CliError::failure(format!("cannot sign the inbox request: {e}")))?;
            let reply = self.client.send(&request, net::INBOX_MAX, io)?;
            let inbox = read_inbox(reply.status, &reply.body)
                .map_err(|e| remote::owner_refused("cannot list the inbox", e, &reply))?;
            for entry in inbox.entries {
                if seen.insert(entry.id) {
                    entries.push(entry);
                }
            }
            if !inbox.more {
                return Ok(entries);
            }
            cursor = Some(inbox.next);
        }
        Err(CliError::failure(format!(
            "the drop still had more entries after {MAX_PAGES} pages; stopped"
        )))
    }

    /// Fetches one envelope and checks its id (H9).
    fn fetch(&self, id: &EnvelopeId, cap: u64, io: &mut Io<'_>) -> Result<Vec<u8>, CliError> {
        let request = fetch_request(
            self.keys.owner(),
            &self.addr,
            id,
            remote::now()?,
            entropy()?,
        )
        .map_err(|e| CliError::failure(format!("cannot sign the fetch request: {e}")))?;
        let reply = self.client.send(&request, cap, io)?;
        read_fetch(reply.status, &reply.body, id)
            .map_err(|e| remote::owner_refused("cannot fetch it", e, &reply))?;
        Ok(reply.body)
    }

    /// Acknowledges `ids`, at most [`PAGE`] per request (H10).
    fn ack(&self, ids: &[EnvelopeId], io: &mut Io<'_>) -> Result<(), CliError> {
        for chunk in ids.chunks(PAGE) {
            let request = ack_request(
                self.keys.owner(),
                &self.addr,
                chunk,
                remote::now()?,
                entropy()?,
            )
            .map_err(|e| CliError::failure(format!("cannot sign the ack request: {e}")))?;
            let reply = self.client.send(&request, net::EMPTY_MAX, io)?;
            read_ack(reply.status, &reply.body)
                .map_err(|e| remote::owner_refused("cannot acknowledge", e, &reply))?;
        }
        Ok(())
    }
}

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    let at = parsed.required("at", CMD)?;
    let source = remote::source(CMD, "at", at)?;
    let list = parsed.flag("list");
    let out_dir = parsed.value("out-dir").map(PathBuf::from);
    let (no_ack, ack_failed) = (parsed.flag("no-ack"), parsed.flag("ack-failed"));
    if list && (out_dir.is_some() || no_ack || ack_failed) {
        return Err(usage(
            CMD,
            "--list takes none of --out-dir, --no-ack, --ack-failed",
        ));
    }
    if no_ack && ack_failed {
        return Err(usage(CMD, "--no-ack and --ack-failed exclude each other"));
    }
    if !list && out_dir.is_none() {
        return Err(usage(CMD, "missing required option --out-dir (or --list)"));
    }
    // Fails here, before any request, for an onion address without a
    // Tor proxy (spec/carriers/onion.md, O2).
    let (client, choice) = remote::connect(CMD, "at", &parsed, &source, io)?;
    let keys = KeyFile::load(&key_path(parsed.value("key"))?)?;

    let descriptor = remote::descriptor(&client, &source, io)?;
    if descriptor.owner != keys.owner_public() {
        return Err(CliError::failure(
            "the descriptor's owner key is not this key file's owner key; this key file cannot authenticate at that drop",
        ));
    }
    let addr = remote::choose_addr(&descriptor, &choice, "using", io)?;
    let session = Session {
        client,
        keys: &keys,
        addr,
    };
    let entries = session.list(io)?;
    match out_dir {
        Some(dir) if !list => receive(
            &session,
            &descriptor,
            &entries,
            &dir,
            no_ack,
            ack_failed,
            io,
        ),
        _ => {
            let mut text = String::new();
            for entry in &entries {
                text.push_str(&format!(
                    "{} {} {}\n",
                    EnvelopeId(entry.id).to_base32(),
                    entry.size,
                    remote::rfc3339(entry.time)
                ));
            }
            write_out(io, text.as_bytes())
        }
    }
}

/// Whether `dir` exists and holds at least one entry: a message an
/// earlier run wrote. An empty directory is what a failed write leaves.
fn already_stored(dir: &Path) -> Result<bool, CliError> {
    match fs::read_dir(dir) {
        Ok(mut entries) => Ok(entries.next().is_some()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::failure(format!(
            "cannot read {}: {e}",
            dir.display()
        ))),
    }
}

/// Fetches, opens and writes every entry, then acknowledges.
fn receive(
    session: &Session<'_>,
    descriptor: &Descriptor,
    entries: &[InboxEntry],
    out_dir: &Path,
    no_ack: bool,
    ack_failed: bool,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    create_private_dir(out_dir)?;
    let carrier = descriptor
        .carriers
        .iter()
        .find(|c| c.addrs.contains(&session.addr));
    let cap = compact_cap(descriptor, carrier);
    let mut stored = Vec::new();
    let mut failed = Vec::new();
    let mut problems = 0usize;
    for entry in entries {
        let id = EnvelopeId(entry.id);
        let text = id.to_base32();
        let dir = out_dir.join(&text);
        if already_stored(&dir)? {
            note(
                io,
                &format!(
                    "message {text} is already in {}; not fetched again",
                    dir.display()
                ),
            )?;
            stored.push(id);
            continue;
        }
        let envelope = match session.fetch(&id, cap, io) {
            Ok(envelope) => envelope,
            Err(e) => {
                note(io, &format!("message {text}: {}", e.message()))?;
                problems += 1;
                continue;
            }
        };
        let opened = match open_message(&envelope, session.keys) {
            Ok(opened) => opened,
            Err(e) => {
                note(
                    io,
                    &format!("message {text} did not open: {e}; not written"),
                )?;
                failed.push(id);
                problems += 1;
                continue;
            }
        };
        write_parts(&dir, &opened.parts)?;
        let mut out = diag::comment(&format!(
            "message {text}: part n is written to part-n in the directory {text} of the output directory"
        ));
        out.push('\n');
        out.push_str(&opened.manifest);
        write_out(io, out.as_bytes())?;
        stored.push(id);
    }

    let mut acks = stored;
    if ack_failed {
        acks.extend(failed);
    }
    if !no_ack && !acks.is_empty() {
        session.ack(&acks, io)?;
        note(io, &format!("acknowledged {} message(s)", acks.len()))?;
    }
    if problems > 0 {
        return Err(CliError::failure(format!(
            "{problems} of {} message(s) were not written (see above)",
            entries.len()
        )));
    }
    Ok(())
}
