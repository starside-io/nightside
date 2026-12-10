// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside inbox`: lists, fetches, opens and acknowledges the owner's
//! messages at a drop (spec/carriers/http.md, H7 to H10). `--folder` hands
//! over to `carrier_folder` before anything else.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

use nightside_carriers::http::{
    InboxEntry, PAGE, ack_request, chunk_request, compact_cap, fetch_request, head_request,
    inbox_request, read_ack, read_chunk, read_fetch, read_head, read_inbox,
};
use nightside_core::{Descriptor, EnvelopeId, FULL, Header, open_head, sealed_chunk_len};

use crate::args::{self, Opt, usage};
use crate::carrier_folder;
use crate::cmd_open::{PartFail, open_message, open_part, place, write_parts};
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
descriptor file. The address is chosen
as for 'send': with an onion WHERE or --via onion, the descriptor's first
onion address through Tor; with --tor-proxy alone, its first onion address,
else its first http address, through Tor; otherwise its first http address.

With --list, print one line per message the drop holds: the envelope id,
its size in bytes and the hour it was committed. Nothing is fetched or
acknowledged.

Otherwise fetch every listed message, check that its id is the one listed,
open it with the key file's device keys, and write part n to
DIR/<id>/part-n (mode 0600), exactly as 'open' does, printing each
manifest. A message that can be answered (it carries a receipt) also gets
DIR/<id>/reply-to: its receipt id, profile, suite and reply public key,
public facts of its header and manifest and no key, which 'nightside
reply --to-message DIR/<id>' reads. Then acknowledge the messages
written, which deletes them from
the drop (an archiving profile keeps them until they expire). A message
whose directory DIR/<id> already holds files was stored by an earlier run:
it is not fetched again, and is acknowledged.

A message larger than the drop's compact cap is read in pieces (H28):
its head first (the header and the sealed manifest), then every part
chunk by chunk, each chunk verified as it comes and written to
DIR/<id>.partial. Each part gets its name there only once it is
accepted, and the directory becomes DIR/<id> only once every part is;
only then is the message acknowledged. Every part is fetched (there is no
choice of parts yet). An interrupted run leaves DIR/<id>.partial: the
sealed chunks received so far (ciphertext, never a key) and the parts
already accepted. The next run checks those chunks again and fetches only
the rest. A chunk that does not verify rejects the message: DIR/<id>.partial
is deleted and nothing is acknowledged. DIR needs room for about twice the
largest part while it downloads.

A message that fails to open is reported with its id and the reason and is
not written. By default it is not acknowledged either, so it stays on the
drop until it expires and can be tried again, for example with another key
file. The specification says an owner should acknowledge a message it has
stored, even one that failed to open: --ack-failed acknowledges, and so
deletes, messages that failed to open.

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
    Opt::value(DOH),
    Opt::value(TOR_PROXY),
    Opt::value(VIA),
    Opt::flag(PLAIN_LOOPBACK),
    Opt::value("folder"),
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
        if entry.size > cap {
            match receive_large(session, &id, out_dir, cap, entry.size, io)? {
                Large::Stored(manifest, reply) => {
                    let mut out = diag::comment(&message_comment(&text, reply));
                    out.push('\n');
                    out.push_str(&manifest);
                    write_out(io, out.as_bytes())?;
                    stored.push(id);
                }
                Large::Rejected(e) => {
                    note(
                        io,
                        &format!("message {text} did not open: {e}; not written"),
                    )?;
                    failed.push(id);
                    problems += 1;
                }
                Large::Later(e) => {
                    note(
                        io,
                        &format!(
                            "message {text}: {}; what was received and verified is kept, and the next run continues from there",
                            e.message()
                        ),
                    )?;
                    problems += 1;
                }
            }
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
        replyfile::write(&dir, opened.reply.as_ref())?;
        let mut out = diag::comment(&message_comment(&text, opened.reply.is_some()));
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

/// What became of a message read in pieces.
enum Large {
    /// Every part is accepted and in DIR/<id>; the manifest to print,
    /// and whether a reply-to file was written.
    Stored(String, bool),
    /// The message did not open or a part did not verify: nothing kept.
    Rejected(String),
    /// A network or file problem: what was verified is kept for the next
    /// run.
    Later(CliError),
}

impl Session<'_> {
    /// The envelope head of `id` (H28), checked against the id.
    fn head(&self, id: &EnvelopeId, cap: u64) -> Result<Vec<u8>, CliError> {
        let reply = self.client.send_retrying(
            &|| {
                head_request(
                    self.keys.owner(),
                    &self.addr,
                    id,
                    remote::now()?,
                    entropy()?,
                )
                .map_err(|e| CliError::failure(format!("cannot sign the head request: {e}")))
            },
            cap,
        )?;
        read_head(reply.status, &reply.body, id)
            .map_err(|e| remote::owner_refused("cannot fetch its head", e, &reply))?;
        Ok(reply.body)
    }

    /// Chunk `index` of part `part` of `id` into `buf`, its length checked
    /// against the header before it is opened (H28).
    fn chunk(
        &self,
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
                    &self.addr,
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
    id: &EnvelopeId,
    out_dir: &Path,
    cap: u64,
    size: u64,
    io: &mut Io<'_>,
) -> Result<Large, CliError> {
    let text = id.to_base32();
    let body = match session.head(id, cap.saturating_mul(2).saturating_add(64)) {
        Ok(body) => body,
        Err(e) => return Ok(Large::Later(e)),
    };
    let head = match nightside_core::EnvelopeHead::decode(&body) {
        Ok(head) => head,
        Err(e) => return Ok(Large::Later(CliError::failure(format!("its head: {e}")))),
    };
    let opened = match open_head(&head, &session.keys.recipient_keys()) {
        Ok(opened) => opened,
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
                session.chunk(id, &header, n, index, buf)?;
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
    let final_dir = out_dir.join(&text);
    // An empty directory left by an earlier failed write is replaced.
    let _ = fs::remove_dir(&final_dir);
    fs::rename(&work, &final_dir)
        .map_err(|e| CliError::failure(format!("cannot rename {}: {e}", work.display())))?;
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
