// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside inbox`: lists, fetches, opens and acknowledges the owner's
//! messages at every drop address (spec/carriers/http.md, H7 to H10, H39
//! and H40). `--folder` hands over to `carrier_folder` before anything
//! else.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

use nightside_carriers::http::{
    ClientError, InboxEntry, PAGE, ack_request, chunk_request, compact_cap, fetch_request,
    head_request, inbox_request, read_ack, read_chunk, read_fetch, read_head, read_inbox,
};
use nightside_core::{Descriptor, EnvelopeId, FULL, Header, open_head, sealed_chunk_len};

use crate::args::{self, Opt, usage};
use crate::carrier_folder;
use crate::cmd_open::{OpenedMessage, PartFail, open_message, open_part, place, write_parts};
use crate::cmd_seal::SHOW_PROGRESS;
use crate::entropy::entropy;
use crate::envfile::read_at;
use crate::error::CliError;
use crate::files::{create_private_dir, key_path};
use crate::keyfile::KeyFile;
use crate::net::{self, Client};
use crate::progress::Progress;
use crate::remote::{self, DOH, PLAIN_LOOPBACK, TOR_PROXY, VIA};
use crate::replyfile;
use crate::{Io, diag, note, write_out};

const CMD: &str = "inbox";

/// The most inbox pages followed in one run, so a drop that always says
/// `more` cannot keep the client listing forever.
const MAX_PAGES: usize = 1_024;

pub(crate) const HELP: &str = "\
Usage: nightside inbox --at WHERE [--key KEYFILE] --out-dir DIR
         [--no-ack | --ack-failed] [--doh URL]
         [--tor-proxy socks5h://HOST:PORT] [--via onion|http]
       nightside inbox --at WHERE [--key KEYFILE] --list [--doh URL]
         [--tor-proxy socks5h://HOST:PORT] [--via onion|http]
       nightside inbox --folder FOLDER [--key KEYFILE] --out-dir DIR
         [--no-ack]

Fetch and verify the drop's descriptor, check that its owner key is the key
file's, and call the drop's owner endpoints, each request signed with both
owner keys. WHERE is as for 'send': a drop URL (https, or http with an
onion host), a key address, a name address (with --doh), or a local
descriptor file. The drop addresses used are those 'send' uses: with an
onion WHERE or --via onion, every onion address of the descriptor,
through Tor; with --tor-proxy alone, every onion and every http address,
through Tor; otherwise every http address.

Several drops. Every address is listed. One that does not answer, or
answers with an error, is reported and skipped for this run. A message
listed at several addresses is one message (one envelope id): it is
fetched from one of them, and if that copy fails its id check or does
not open, from the next. It fails only when every copy reached failed.

With --list, print one line per message the drops hold: the envelope id,
its size in bytes and the hour it was committed. Nothing is fetched or
acknowledged.

Otherwise fetch every listed message, check that its id is the one listed,
open it with the key file's device keys, and write part n to
DIR/<id>/part-n (mode 0600), exactly as 'open' does, printing each
manifest. A message that can be answered (it carries a receipt) also gets
DIR/<id>/reply-to: its receipt id, profile, suite and reply public key,
public facts of its header and manifest and no key, which 'nightside
reply --to-message DIR/<id>' reads. Then acknowledge the messages
written at every address that listed them, which deletes them from those
drops (an archiving profile keeps them until they expire). A message
whose directory DIR/<id> already holds files was stored by an earlier run:
it is not fetched again, at any address, and is acknowledged. DIR/<id> is
the record of the messages taken: keep it at least until the message
would have expired on every drop (its profile's time to live after the
hour it was committed, plus about a day), or a copy from a drop that
was unreachable until then is delivered again. An acknowledgement that
fails at one address is reported; the next run that reaches that
address acknowledges the message there.

A message larger than the drop's compact cap is read in pieces (H28):
its head first (the header and the sealed manifest), then every part
chunk by chunk, each chunk verified as it comes and written to
DIR/<id>.partial. Each part gets its name there only once it is
accepted, and the directory becomes DIR/<id> only once every part is;
only then is the message acknowledged. Every part is fetched (there is no
choice of parts yet). An interrupted run leaves DIR/<id>.partial: the
sealed chunks received so far (ciphertext, never a key) and the parts
already accepted. The next run checks those chunks again and fetches only
the rest. A chunk that does not verify rejects that copy: DIR/<id>.partial
is deleted and the next address's copy is tried. DIR needs room for about
twice the largest part while it downloads.

A message that fails to open is reported with its id and the reason and is
not written. By default it is not acknowledged either, so it stays on the
drop until it expires and can be tried again, for example with another key
file. The specification lets an owner acknowledge a message that failed
to open, and with several drops leaving it unacknowledged is the safer
default: --ack-failed acknowledges, and so deletes, messages that failed
to open, only at the addresses whose own copy was fetched and failed,
never at another address. A message the key file holds no key for (none
for its suite, or none that a recipient of the message names) is not a
failed copy: it is reported as not for this key file and is never
acknowledged, not even with --ack-failed.

A request refused with 401 is often a clock more than 300 seconds off; the
error shows the drop's Date and this computer's clock.

Folders (spec/carriers/folder.md). With --folder FOLDER instead of --at,
read the messages senders wrote into FOLDER (ID.nightside, ID the
envelope id): each one whose bytes give that id is opened and written to
DIR as above, then removed from FOLDER, its only acknowledgement. A
message that fails to open is reported, its envelope stored as
DIR/<id>.nightside ('nightside open' can try it again), and removed from
FOLDER too. Unfinished temporary files a sender left (.ID.R.tmp) are
removed once they are more than a day (86,400 seconds) old. With --no-ack
nothing is removed. A file that does not decode yet (still arriving) is
left for the next run, and reported once it is more than a day old; one
whose bytes give another id is left and reported. A message already in
DIR (DIR/<id> or DIR/<id>.nightside) is not opened again, and is removed.
DIR must not be inside FOLDER. The run ends with an error when a file
needs attention.

Options:
  --at WHERE      The drop's URL, key address or name address, or a
                  descriptor file
  --folder FOLDER Read the messages in FOLDER instead of a drop
  --doh URL       The DNS over HTTPS server for a name address (see
                  'nightside send --help')
  --key KEYFILE   Key file (default: the key file 'init' writes)
  --out-dir DIR   Directory for the messages, created (0700) if missing
  --list          Only list the messages
  --no-ack        Do not acknowledge anything (with --folder: remove
                  nothing)
  --ack-failed    Also acknowledge messages that failed to open, where
                  their copy failed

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
                  Use only the descriptor's onion addresses (needs
                  --tor-proxy; fails rather than use http), or only its
                  http addresses (through Tor when --tor-proxy is given)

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
    Opt::value(DOH),
    Opt::value(TOR_PROXY),
    Opt::value(VIA),
    Opt::flag(PLAIN_LOOPBACK),
    Opt::value("folder"),
];

/// The key to sign with, and the run's client for every address.
struct Session<'a> {
    client: Client,
    keys: &'a KeyFile,
}

impl Session<'_> {
    /// Every entry the drop at `addr` lists, following `more`, each id
    /// once, in listing order.
    fn list(&self, addr: &str, io: &mut Io<'_>) -> Result<Vec<InboxEntry>, CliError> {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor: Option<Vec<u8>> = None;
        for _ in 0..MAX_PAGES {
            let request = inbox_request(
                self.keys.owner(),
                addr,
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

    /// Fetches the copy of `id` at `addr` whole (H9), checks its id and
    /// opens it.
    fn fetch(
        &self,
        addr: &str,
        id: &EnvelopeId,
        cap: u64,
        io: &mut Io<'_>,
    ) -> Result<Result<OpenedMessage, Copy>, CliError> {
        let request = fetch_request(self.keys.owner(), addr, id, remote::now()?, entropy()?)
            .map_err(|e| CliError::failure(format!("cannot sign the fetch request: {e}")))?;
        let reply = match self.client.send(&request, cap, io) {
            Ok(reply) => reply,
            Err(e) => return Ok(Err(Copy::Later(e.message().to_owned()))),
        };
        match read_fetch(reply.status, &reply.body, id) {
            Ok(()) => {}
            // H39: a copy whose id check fails is a failed copy.
            Err(e @ (ClientError::IdMismatch | ClientError::Malformed(_))) => {
                return Ok(Err(Copy::Failed(e.to_string())));
            }
            Err(e) => {
                let e = remote::owner_refused("cannot fetch it", e, &reply);
                return Ok(Err(Copy::Later(e.message().to_owned())));
            }
        }
        Ok(open_message(&reply.body, self.keys).map_err(|e| {
            if not_for_keys(&e) {
                Copy::NotForKeys(e.to_string())
            } else {
                Copy::Failed(e.to_string())
            }
        }))
    }

    /// Acknowledges `ids` at `addr`, at most [`PAGE`] per request (H10).
    fn ack(&self, addr: &str, ids: &[EnvelopeId], io: &mut Io<'_>) -> Result<(), CliError> {
        for chunk in ids.chunks(PAGE) {
            let request =
                ack_request(self.keys.owner(), addr, chunk, remote::now()?, entropy()?)
                    .map_err(|e| CliError::failure(format!("cannot sign the ack request: {e}")))?;
            let reply = self.client.send(&request, net::EMPTY_MAX, io)?;
            read_ack(reply.status, &reply.body)
                .map_err(|e| remote::owner_refused("cannot acknowledge", e, &reply))?;
        }
        Ok(())
    }
}

/// One envelope id across every listing (H39): the addresses that listed
/// it, by their place in the run's address list, with the size each gave.
struct Listed {
    id: EnvelopeId,
    copies: Vec<(usize, u64)>,
    /// The size and the hour of the first listing, for `--list`.
    size: u64,
    time: u64,
}

/// One entry per envelope id, with the addresses that listed it, in the
/// order first seen.
fn merge(listings: &[(usize, Vec<InboxEntry>)]) -> Vec<Listed> {
    let mut merged: Vec<Listed> = Vec::new();
    for (i, entries) in listings {
        for entry in entries {
            let id = EnvelopeId(entry.id);
            match merged.iter_mut().find(|m| m.id == id) {
                Some(m) => m.copies.push((*i, entry.size)),
                None => merged.push(Listed {
                    id,
                    copies: vec![(*i, entry.size)],
                    size: entry.size,
                    time: entry.time,
                }),
            }
        }
    }
    merged
}

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    if parsed.value("folder").is_some() {
        return carrier_folder::inbox(&parsed, io);
    }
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

    let (descriptor, _) = remote::descriptor(&client, &source, &choice, None, io)?;
    if descriptor.owner != keys.owner_public() {
        return Err(CliError::failure(
            "the descriptor's owner key is not this key file's owner key; this key file cannot authenticate at that drop",
        ));
    }
    // H37, H39: every address the route allows; one that cannot be listed
    // is reported and skipped for this run.
    let addrs = remote::addrs(&descriptor, &choice, "using", io)?;
    let several = addrs.len() > 1;
    let session = Session {
        client,
        keys: &keys,
    };
    let mut listings = Vec::new();
    for (i, addr) in addrs.iter().enumerate() {
        match session.list(addr, io) {
            Ok(entries) => listings.push((i, entries)),
            Err(e) if several => note(io, &format!("{addr}: {}", e.message()))?,
            Err(e) => return Err(e),
        }
    }
    if listings.is_empty() {
        return Err(CliError::failure("no address could be listed (see above)"));
    }
    let listed = merge(&listings);
    match out_dir {
        Some(dir) if !list => receive(
            &session,
            &descriptor,
            &addrs,
            &listed,
            &dir,
            no_ack,
            ack_failed,
            io,
        ),
        _ => {
            let mut text = String::new();
            for message in &listed {
                text.push_str(&format!(
                    "{} {} {}\n",
                    message.id.to_base32(),
                    message.size,
                    remote::rfc3339(message.time)
                ));
            }
            write_out(io, text.as_bytes())
        }
    }
}

/// The comment before a message's printed manifest.
pub(crate) fn message_comment(text: &str, reply: bool) -> String {
    let mut comment = format!(
        "message {text}: part n is written to part-n in the directory {text} of the output directory"
    );
    if reply {
        comment.push_str(
            ", and what a reply needs to reply-to there ('nightside reply --to-message DIR')",
        );
    }
    comment
}

/// Whether `dir` exists and holds at least one entry: a message an
/// earlier run wrote. An empty directory is what a failed write leaves.
///
/// These directories are the record of ids taken (H39, decision 88): a
/// message gets its DIR/<id> only once it has opened, so a listed id
/// whose DIR/<id> holds files is never fetched, opened or shown again,
/// at any address; it is acknowledged there. The record lasts as long as
/// the owner keeps DIR/<id>.
pub(crate) fn already_stored(dir: &Path) -> Result<bool, CliError> {
    match fs::read_dir(dir) {
        Ok(mut entries) => Ok(entries.next().is_some()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::failure(format!(
            "cannot read {}: {e}",
            dir.display()
        ))),
    }
}

/// What became of one copy of a message.
enum Copy {
    /// It opened and is in DIR/<id>: what to print.
    Stored(String),
    /// It opened, but another writer gave DIR/<id> a whole message first
    /// (P10, rule 3): the id is taken, as if DIR/<id> had been there.
    Taken,
    /// Its id check failed, or it did not open (H39, "A copy that
    /// fails"): discarded, and another address's copy is tried.
    Failed(String),
    /// It could not be read now (the network, the drop's answer, a file):
    /// another address's copy is tried, and a later run tries again.
    Later(String),
    /// It did not open only because the key file holds no key for its
    /// suite, or none whose kid a recipient entry of its header names
    /// (H39): the caller's own mistake, not a failed copy. Never
    /// acknowledged, not even with --ack-failed. Every copy of the id has
    /// the same header, so no other address is tried.
    NotForKeys(String),
}

/// Whether `e` says only that the key file holds no key for the message:
/// none for its suite, or none whose kid a recipient entry names. A wrong
/// private key under a matching kid cannot be told from a changed copy,
/// and stays a failed copy.
fn not_for_keys(e: &nightside_core::Error) -> bool {
    matches!(
        e,
        nightside_core::Error::NoMatchingWrap | nightside_core::Error::SuiteNotHeld
    )
}

/// The line for a copy the key file holds no key for.
fn not_for_keys_line(text: &str, at: &str, e: &str) -> String {
    format!(
        "message {text}{at} is not for this key file: the key file matches no recipient of this message ({e}); not written, and not acknowledged"
    )
}

/// Fetches, checks and opens the copy of `message` at `addr` (H9, or H28
/// above the address's compact cap), and writes it to DIR/<id>.
fn try_copy(
    session: &Session<'_>,
    descriptor: &Descriptor,
    addr: &str,
    id: &EnvelopeId,
    size: u64,
    out_dir: &Path,
    io: &mut Io<'_>,
) -> Result<Copy, CliError> {
    let text = id.to_base32();
    let carrier = descriptor
        .carriers
        .iter()
        .find(|c| c.addrs.iter().any(|a| a == addr));
    let cap = compact_cap(descriptor, carrier);
    if size > cap {
        return Ok(
            match receive_large(session, addr, id, out_dir, cap, size, io)? {
                Large::Stored(manifest, reply) => {
                    let mut out = diag::comment(&message_comment(&text, reply));
                    out.push('\n');
                    out.push_str(&manifest);
                    Copy::Stored(out)
                }
                Large::Taken => Copy::Taken,
                Large::Rejected(e) => Copy::Failed(e),
                Large::NotForKeys(e) => Copy::NotForKeys(e),
                Large::Later(e) => Copy::Later(format!(
                    "{}; what was received and verified is kept, and the next run continues from there",
                    e.message()
                )),
            },
        );
    }
    let opened = match session.fetch(addr, id, cap, io)? {
        Ok(opened) => opened,
        Err(copy) => return Ok(copy),
    };
    // P10, rule 2: written whole into the CLI's working directory, then
    // given its name by one rename. What an earlier run left there (the
    // chunk cache of a copy read in pieces) is not needed for a message
    // already opened whole.
    let work = out_dir.join(format!("{text}.partial"));
    remove_work(&work)?;
    let written = write_parts(&work, &opened.parts)
        .and_then(|()| replyfile::write(&work, opened.reply.as_ref()));
    if let Err(e) = written {
        let _ = fs::remove_dir_all(&work);
        return Err(e);
    }
    if !settle(&work, &out_dir.join(&text))? {
        return Ok(Copy::Taken);
    }
    let mut out = diag::comment(&message_comment(&text, opened.reply.is_some()));
    out.push('\n');
    out.push_str(&opened.manifest);
    Ok(Copy::Stored(out))
}

/// Removes the CLI's working directory `work` (DIR/<id>.partial) and
/// everything in it, if it is there.
fn remove_work(work: &Path) -> Result<(), CliError> {
    match fs::remove_dir_all(work) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::failure(format!(
            "cannot remove {}: {e}",
            work.display()
        ))),
    }
}

/// Gives the whole message in the working directory `work` its name
/// `final_dir` (DIR/<id>) by one rename (spec/plugins.md, P10, rules 2
/// and 3). An empty `final_dir`, as a failed write of an older version
/// leaves, is replaced. Returns false when the rename lost: another
/// writer (`nightside.collect`) stored the message first, so `work` is
/// removed and the id is taken.
pub(crate) fn settle(work: &Path, final_dir: &Path) -> Result<bool, CliError> {
    let _ = fs::remove_dir(final_dir);
    match fs::rename(work, final_dir) {
        Ok(()) => Ok(true),
        Err(e) => {
            if already_stored(final_dir)? {
                remove_work(work)?;
                return Ok(false);
            }
            Err(CliError::failure(format!(
                "cannot rename {}: {e}",
                work.display()
            )))
        }
    }
}

/// The line for a message another writer stored first.
pub(crate) fn taken_line(text: &str, dir: &Path) -> String {
    format!(
        "message {text} is already in {}; another writer stored it first, and this copy is not kept",
        dir.display()
    )
}

/// Fetches, opens and writes one copy of every listed id, then
/// acknowledges (H39, H40):
///
/// - an id already in the record (DIR/<id>) is not fetched again, and is
///   acknowledged at every address that listed it;
/// - otherwise the copies are tried in address order until one opens;
///   once one has opened and is stored, the id is acknowledged at every
///   address that listed it;
/// - while none has opened, with --ack-failed, only the addresses whose
///   own copy was fetched and failed are acknowledged, never another;
/// - a message the key file holds no key for is reported and never
///   acknowledged anywhere, and is not a failed copy;
/// - an ack that fails at one address is reported, not retried: the next
///   run that reaches it finds the id in the record and acknowledges it.
#[allow(clippy::too_many_arguments)]
fn receive(
    session: &Session<'_>,
    descriptor: &Descriptor,
    addrs: &[String],
    listed: &[Listed],
    out_dir: &Path,
    no_ack: bool,
    ack_failed: bool,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    create_private_dir(out_dir)?;
    let several = addrs.len() > 1;
    let mut acks: Vec<Vec<EnvelopeId>> = vec![Vec::new(); addrs.len()];
    let mut problems = 0usize;
    for message in listed {
        let id = message.id;
        let text = id.to_base32();
        let dir = out_dir.join(&text);
        let everywhere = |acks: &mut Vec<Vec<EnvelopeId>>| {
            for &(i, _) in &message.copies {
                if let Some(list) = acks.get_mut(i) {
                    list.push(id);
                }
            }
        };
        if already_stored(&dir)? {
            note(
                io,
                &format!(
                    "message {text} is already in {}; not fetched again",
                    dir.display()
                ),
            )?;
            // A working directory an interrupted run left for this id is
            // not needed any more (P10, rule 4).
            let _ = fs::remove_dir_all(out_dir.join(format!("{text}.partial")));
            everywhere(&mut acks);
            continue;
        }
        let mut failed_at = Vec::new();
        let mut stored = false;
        for &(i, size) in &message.copies {
            let Some(addr) = addrs.get(i) else { continue };
            let at = remote::at(addr, several);
            match try_copy(session, descriptor, addr, &id, size, out_dir, io)? {
                Copy::Stored(out) => {
                    write_out(io, out.as_bytes())?;
                    stored = true;
                    break;
                }
                Copy::Taken => {
                    note(io, &taken_line(&text, &dir))?;
                    stored = true;
                    break;
                }
                Copy::Failed(e) => {
                    note(
                        io,
                        &format!("message {text}{at} did not open: {e}; not written"),
                    )?;
                    failed_at.push(i);
                }
                Copy::Later(e) => note(io, &format!("message {text}{at}: {e}"))?,
                Copy::NotForKeys(e) => {
                    note(io, &not_for_keys_line(&text, &at, &e))?;
                    break;
                }
            }
        }
        if stored {
            everywhere(&mut acks);
            continue;
        }
        problems += 1;
        if ack_failed {
            for i in failed_at {
                if let Some(list) = acks.get_mut(i) {
                    list.push(id);
                }
            }
        }
    }

    if !no_ack {
        let (mut tried, mut failed) = (0usize, None);
        let mut refused = 0usize;
        for (addr, ids) in addrs.iter().zip(&acks) {
            if ids.is_empty() {
                continue;
            }
            tried += 1;
            match session.ack(addr, ids, io) {
                Ok(()) => note(
                    io,
                    &format!(
                        "acknowledged {} message(s){}",
                        ids.len(),
                        remote::at(addr, several)
                    ),
                )?,
                Err(e) => {
                    if several {
                        note(io, &format!("{addr}: {}", e.message()))?;
                    }
                    refused += 1;
                    failed = Some(e);
                }
            }
        }
        if let Some(e) = failed
            && refused == tried
        {
            return Err(if several {
                CliError::failure("no address took the acknowledgement (see above)")
            } else {
                e
            });
        }
    }
    if problems > 0 {
        return Err(CliError::failure(format!(
            "{problems} of {} message(s) were not written (see above)",
            listed.len()
        )));
    }
    Ok(())
}

/// What became of a message read in pieces.
enum Large {
    /// Every part is accepted and in DIR/<id>; the manifest to print,
    /// and whether a reply-to file was written.
    Stored(String, bool),
    /// Every part is accepted, but another writer gave DIR/<id> a whole
    /// message first (P10, rule 3): DIR/<id>.partial is removed.
    Taken,
    /// The message did not open or a part did not verify: nothing kept.
    Rejected(String),
    /// A network or file problem: what was verified is kept for the next
    /// run.
    Later(CliError),
    /// The key file holds no key for this message (H39): nothing kept.
    NotForKeys(String),
}

impl Session<'_> {
    /// The envelope head of `id` at `addr` (H28), checked against the id:
    /// `Err` with the reason for a copy whose id check fails.
    fn head(
        &self,
        addr: &str,
        id: &EnvelopeId,
        cap: u64,
    ) -> Result<Result<Vec<u8>, String>, CliError> {
        let reply = self.client.send_retrying(
            &|| {
                head_request(self.keys.owner(), addr, id, remote::now()?, entropy()?)
                    .map_err(|e| CliError::failure(format!("cannot sign the head request: {e}")))
            },
            cap,
        )?;
        match read_head(reply.status, &reply.body, id) {
            Ok(_) => Ok(Ok(reply.body)),
            Err(e @ (ClientError::IdMismatch | ClientError::Malformed(_))) => {
                Ok(Err(format!("its head: {e}")))
            }
            Err(e) => Err(remote::owner_refused("cannot fetch its head", e, &reply)),
        }
    }

    /// Chunk `index` of part `part` of `id` into `buf`, its length checked
    /// against the header before it is opened (H28).
    #[allow(clippy::too_many_arguments)]
    fn chunk(
        &self,
        addr: &str,
        id: &EnvelopeId,
        header: &Header,
        part: u64,
        index: u64,
        buf: &mut Vec<u8>,
    ) -> Result<(), CliError> {
        let reply = self.client.send_retrying(
            &|| {
                chunk_request(
                    self.keys.owner(),
                    addr,
                    id,
                    part,
                    index,
                    remote::now()?,
                    entropy()?,
                )
                .map_err(|e| CliError::failure(format!("cannot sign the chunk request: {e}")))
            },
            FULL as u64,
        )?;
        read_chunk(reply.status, &reply.body, header, part, index).map_err(|e| {
            remote::owner_refused(
                &format!("cannot fetch chunk {index} of part {part}"),
                e,
                &reply,
            )
        })?;
        *buf = reply.body;
        Ok(())
    }
}

/// The byte offsets in a part's chunk cache of each chunk, and how many
/// whole chunks a cache of `len` bytes holds.
fn cached_chunks(padded: u64, count: u64, len: u64) -> (u64, u64) {
    let mut at = 0u64;
    for index in 0..count {
        let n = sealed_chunk_len(padded, index).map_or(u64::MAX, |n| n as u64);
        if at.saturating_add(n) > len {
            return (index, at);
        }
        at += n;
    }
    (count, at)
}

/// Reads a message larger than the compact cap in pieces (H28, H30) into
/// DIR/<id>, by way of DIR/<id>.partial.
///
/// Kept between runs in DIR/<id>.partial, all 0600 in a 0700 directory:
/// `part-n.sealed`, the sealed chunks of part n received so far, in
/// order (ciphertext only); `part-n`, a part already accepted. A resumed
/// part opens its cached chunks again from the first, through a new
/// opener, so every byte is verified again and the part's hash is
/// computed whole: nothing is trusted because it was on disk. The
/// provisional plaintext `part-n.tmp` is rewritten each run.
fn receive_large(
    session: &Session<'_>,
    addr: &str,
    id: &EnvelopeId,
    out_dir: &Path,
    cap: u64,
    size: u64,
    io: &mut Io<'_>,
) -> Result<Large, CliError> {
    let text = id.to_base32();
    let body = match session.head(addr, id, cap.saturating_mul(2).saturating_add(64)) {
        Ok(Ok(body)) => body,
        Ok(Err(e)) => return Ok(Large::Rejected(e)),
        Err(e) => return Ok(Large::Later(e)),
    };
    let head = match nightside_core::EnvelopeHead::decode(&body) {
        Ok(head) => head,
        Err(e) => return Ok(Large::Rejected(format!("its head: {e}"))),
    };
    let opened = match open_head(&head, &session.keys.recipient_keys()) {
        Ok(opened) => opened,
        Err(e) if not_for_keys(&e) => return Ok(Large::NotForKeys(e.to_string())),
        Err(e) => return Ok(Large::Rejected(e.to_string())),
    };
    let header = opened.header().clone();
    let work = out_dir.join(format!("{text}.partial"));
    create_private_dir(&work)?;
    let total: u64 = header
        .sizes
        .iter()
        .filter_map(|&p| nightside_core::sealed_part_len(p).ok())
        .sum();
    let mut progress = Progress::new("downloading", total, size > SHOW_PROGRESS);
    let mut done = 0u64;
    for (i, &padded) in header.sizes.iter().enumerate() {
        let n = i as u64 + 1;
        let accepted = work.join(format!("part-{n}"));
        let part_len = nightside_core::sealed_part_len(padded).unwrap_or(0);
        if accepted.exists() {
            done += part_len;
            continue;
        }
        let cache_path = work.join(format!("part-{n}.sealed"));
        let tmp = work.join(format!("part-{n}.tmp"));
        let count = nightside_core::chunk_count(padded);
        let mut cache = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode_private()
            .open(&cache_path)
        {
            Ok(file) => file,
            Err(e) => {
                return Ok(Large::Later(CliError::failure(format!(
                    "cannot write {}: {e}",
                    cache_path.display()
                ))));
            }
        };
        let len = cache.metadata().map(|m| m.len()).unwrap_or(0);
        // A chunk cut short by an interruption is dropped.
        let (cached, cached_len) = cached_chunks(padded, count, len);
        if cache.set_len(cached_len).is_err() {
            return Ok(Large::Later(CliError::failure(format!(
                "cannot write {}",
                cache_path.display()
            ))));
        }
        let mut offset = 0u64;
        let mut fetch = |index: u64, buf: &mut Vec<u8>| -> Result<(), CliError> {
            let chunk_len =
                sealed_chunk_len(padded, index).map_err(|e| CliError::failure(e.to_string()))?;
            if index < cached {
                read_at(&mut cache, offset, chunk_len, buf)?;
            } else {
                session.chunk(addr, id, &header, n, index, buf)?;
                cache
                    .seek(std::io::SeekFrom::End(0))
                    .and_then(|_| cache.write_all(buf))
                    .map_err(|e| {
                        CliError::failure(format!("cannot write {}: {e}", cache_path.display()))
                    })?;
            }
            offset += chunk_len as u64;
            done += chunk_len as u64;
            Ok(())
        };
        let result = open_part(&opened, n, &tmp, &mut fetch);
        progress.update(done, io)?;
        match result {
            Ok(()) => {
                place(&tmp, &accepted)?;
                let _ = fs::remove_file(&cache_path);
            }
            Err(PartFail::Rejected(e)) => {
                progress.finish(io)?;
                let _ = fs::remove_dir_all(&work);
                return Ok(Large::Rejected(format!("part {n}: {e}")));
            }
            Err(PartFail::Io(e)) => {
                progress.finish(io)?;
                let _ = fs::remove_file(&tmp);
                return Ok(Large::Later(e));
            }
        }
    }
    progress.finish(io)?;
    // What a reply needs (H35), in the directory before it gets its name.
    let reply = replyfile::target(opened.header(), opened.manifest());
    let _ = fs::remove_file(work.join(replyfile::REPLY_FILE));
    replyfile::write(&work, reply.as_ref())?;
    if !settle(&work, &out_dir.join(&text))? {
        return Ok(Large::Taken);
    }
    Ok(Large::Stored(
        diag::render(&diag::manifest(opened.manifest()), false),
        reply.is_some(),
    ))
}

/// Owner-only permissions for a file created through `OpenOptions`.
trait PrivateMode {
    fn mode_private(&mut self) -> &mut Self;
}

impl PrivateMode for std::fs::OpenOptions {
    fn mode_private(&mut self) -> &mut Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            self.mode(0o600);
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u8, size: u64, time: u64) -> InboxEntry {
        InboxEntry {
            id: [id; 32],
            size,
            time,
        }
    }

    #[test]
    fn one_entry_per_id_with_every_address_that_listed_it() {
        // Address 1 was not reachable: it has no listing.
        let listings = [
            (0, vec![entry(1, 100, 3_600), entry(2, 200, 7_200)]),
            (2, vec![entry(3, 300, 0), entry(1, 101, 10_800)]),
            (3, vec![entry(1, 100, 3_600)]),
        ];
        let merged = merge(&listings);
        let ids: Vec<EnvelopeId> = merged.iter().map(|m| m.id).collect();
        assert_eq!(
            ids,
            [
                EnvelopeId([1; 32]),
                EnvelopeId([2; 32]),
                EnvelopeId([3; 32])
            ]
        );
        // Every listing address in order, with the size it gave; the
        // first listing's size and hour for --list.
        assert_eq!(merged[0].copies, [(0, 100), (2, 101), (3, 100)]);
        assert_eq!((merged[0].size, merged[0].time), (100, 3_600));
        assert_eq!(merged[1].copies, [(0, 200)]);
        assert_eq!(merged[2].copies, [(2, 300)]);
    }
}
