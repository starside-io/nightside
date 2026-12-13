// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside reply`: the owner answers a message it has fetched, with one
//! reply posted to every drop address (spec/carriers/http.md H33, H35,
//! "Owner", and H41; spec/sealing.md S18 and S19).

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use nightside_carriers::http::{
    ClientError, ErrorCode, compact_cap, read_reply_post, reply_request,
};
use nightside_core::{
    MessagePart, PartKind, PartNo, ReceiptId, ReplyMessage, ReplyObject, seal_reply, sign_reply,
};
use zeroize::Zeroizing;

use crate::args::{self, Opt, usage};
use crate::cmd_seal::file_name;
use crate::entropy::entropy;
use crate::error::CliError;
use crate::files::{is_dash, key_path, read_input};
use crate::keyfile::KeyFile;
use crate::net::{self, Client};
use crate::remote::{self, DOH, PLAIN_LOOPBACK, TOR_PROXY, VIA};
use crate::replyfile::{self, REPLY_FILE};
use crate::{Io, note, write_out};

const CMD: &str = "reply";

pub(crate) const HELP: &str = "\
Usage: nightside reply --at WHERE --to-message DIR [--key KEYFILE]
         [--message FILE] [--file PATH]... [--doh URL]
         [--tor-proxy socks5h://HOST:PORT] [--via onion|http]

Answer a message you fetched with 'inbox' (or opened with 'open'), as the
owner: seal the reply to the one-time reply key the sender's message
carries, sign it with both owner keys of the key file, and post the same
reply to every drop address the route allows (as for 'inbox'), filed
under the message's receipt. The sender reads it with 'nightside
receipt' and the ten words only they hold. Print the reply's envelope id
on standard output once at least one address filed it. An address with
no receipt for the message (a drop that never got it, or keeps no
receipts) or one that already holds another reply is reported, and is
not a failure of the reply.

DIR is the message's directory, such as OUT/<id> as 'inbox --out-dir OUT'
writes it. 'inbox' and 'open' write a file named reply-to there for every
message that can be answered: the message's receipt id, its profile and
the reply public key with its suite, all public facts of its header and
manifest, and no key of yours. A message without that file cannot be
answered: its sender asked for no receipt, or its profile (secret, file,
report, hook) takes no replies.

WHERE, the drop, is as for 'inbox'; its descriptor must be the key file's
own. A message takes one reply: a different second reply is refused by the
drop. The reply must be posted before the message expires at the drop,
even after it was acknowledged. A reply is a compact envelope only: one
whose files are larger than the smallest compact cap of the addresses is
refused before it is sealed, and nothing is sent.

Options:
  --at WHERE         The drop's address or origin, or a descriptor file
  --to-message DIR   The directory of the message to answer
  --key KEYFILE      Key file (default: the key file 'init' writes)
  --message FILE     The reply text ('-' for standard input)
  --file PATH        A file to attach ('-' for standard input, unnamed).
                     Repeat for more
  --doh URL, --tor-proxy socks5h://HOST:PORT, --via onion|http
                     As for 'inbox'

Test only:
  --insecure-plain-http-loopback
                     As for 'inbox'
";

const OPTS: &[Opt] = &[
    Opt::value("at"),
    Opt::value("to-message"),
    Opt::value("key"),
    Opt::value("message"),
    Opt::many("file"),
    Opt::value(DOH),
    Opt::value(TOR_PROXY),
    Opt::value(VIA),
    Opt::flag(PLAIN_LOOPBACK),
];

/// The size of a part from its file, when it is a regular file, before
/// anything is read.
fn file_size(path: &OsStr) -> u64 {
    if is_dash(path) {
        return 0;
    }
    fs::metadata(path)
        .ok()
        .filter(fs::Metadata::is_file)
        .map_or(0, |m| m.len())
}

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    let at = parsed.required("at", CMD)?;
    let source = remote::source(CMD, "at", at)?;
    let dir = PathBuf::from(parsed.required("to-message", CMD)?);
    let message = parsed.value("message");
    let files = parsed.values("file");
    if message.is_none() && files.is_empty() {
        return Err(usage(
            CMD,
            "give the reply with --message FILE, --file PATH, or both",
        ));
    }
    let mut inputs: Vec<&OsStr> = vec![at];
    inputs.extend(message);
    inputs.extend(files.iter().copied());
    args::stdin_once(CMD, &inputs)?;
    let names = files
        .iter()
        .map(|path| file_name(CMD, path))
        .collect::<Result<Vec<_>, CliError>>()?;
    let target = replyfile::read(&dir)?;

    let (client, choice) = remote::connect(CMD, "at", &parsed, &source, io)?;
    let keys = KeyFile::load(&key_path(parsed.value("key"))?)?;
    let (descriptor, _) = remote::descriptor(&client, &source, &choice, None, io)?;
    if descriptor.owner != keys.owner_public() {
        return Err(CliError::failure(
            "the descriptor's owner key is not this key file's owner key; this key file cannot reply at that drop",
        ));
    }
    let addrs = remote::addrs(&descriptor, &choice, "replying through", io)?;
    // One reply for every address (H41), so it must fit the smallest
    // compact cap among them.
    let cap = addrs
        .iter()
        .map(|addr| {
            let carrier = descriptor.carriers.iter().find(|c| c.addrs.contains(addr));
            compact_cap(&descriptor, carrier)
        })
        .min()
        .unwrap_or(0);

    // Compact only (decision 74): refused before anything is read or
    // sealed when the files alone are over the cap.
    let known: u64 = message
        .iter()
        .chain(files.iter())
        .map(|p| file_size(p))
        .sum();
    if known > cap {
        return Err(too_large(
            known,
            cap,
            "its files are",
            "nothing was sealed or sent",
        ));
    }
    let mut texts: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    if let Some(path) = message {
        texts.push(read_input(path, io)?);
    }
    for path in &files {
        texts.push(read_input(path, io)?);
    }
    let total: u64 = texts.iter().map(|t| t.len() as u64).sum();
    if total > cap {
        return Err(too_large(
            total,
            cap,
            "its files are",
            "nothing was sealed or sent",
        ));
    }
    let mut parts = Vec::with_capacity(texts.len());
    let mut texts_iter = texts.iter();
    if message.is_some()
        && let Some(text) = texts_iter.next()
    {
        parts.push(MessagePart {
            kind: PartKind::Text,
            name: None,
            media: None,
            plaintext: text,
        });
    }
    for (text, name) in texts_iter.zip(names) {
        parts.push(MessagePart {
            kind: PartKind::File,
            name,
            media: None,
            plaintext: text,
        });
    }
    let reply = ReplyMessage {
        from: None,
        body: message.and_then(|_| PartNo::new(1)),
        parts: &parts,
    };
    let sealed = seal_reply(&target, &reply, entropy()?)
        .map_err(|e| CliError::failure(format!("cannot seal the reply: {e}")))?;
    drop(parts);
    drop(texts);
    let len = sealed.envelope.len() as u64;
    if len > cap {
        return Err(too_large(
            len,
            cap,
            "its sealed envelope is",
            "nothing was sent",
        ));
    }
    let signed = sign_reply(
        keys.owner(),
        &target.receipt_id,
        &sealed.envelope,
        entropy()?,
    )
    .map_err(|e| CliError::failure(format!("cannot sign the reply: {e}")))?;
    // H41: the same signed reply bytes to every address. A 404 there is
    // no receipt at that drop, not a failure; the reply is posted once one
    // address files it.
    let several = addrs.len() > 1;
    let mut filed = 0usize;
    let mut last = None;
    for addr in &addrs {
        match post(&client, &keys, addr, &target.receipt_id, &signed, &dir, io) {
            Ok(()) => filed += 1,
            Err(e) if several => note(io, &format!("{addr}: {}", e.message()))?,
            Err(e) => last = Some(e),
        }
    }
    if let Some(e) = last {
        return Err(e);
    }
    if filed == 0 {
        return Err(CliError::failure("no address filed the reply (see above)"));
    }
    let by = if several {
        format!("{filed} of {} addresses filed", addrs.len())
    } else {
        "the drop filed".to_owned()
    };
    note(
        io,
        &format!(
            "{by} the reply under receipt {}; the sender reads it with its receipt phrase",
            target.receipt_id.to_base32()
        ),
    )?;
    write_out(
        io,
        format!("{}\n", sealed.envelope_id.to_base32()).as_bytes(),
    )
}

/// Posts the signed reply to one address (H33).
fn post(
    client: &Client,
    keys: &KeyFile,
    addr: &str,
    receipt_id: &ReceiptId,
    signed: &ReplyObject,
    dir: &Path,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let request = reply_request(
        keys.owner(),
        addr,
        receipt_id,
        signed,
        remote::now()?,
        entropy()?,
    )
    .map_err(|e| CliError::failure(format!("cannot sign the reply request: {e}")))?;
    let answer = client.send(&request, net::EMPTY_MAX, io)?;
    read_reply_post(answer.status, &answer.body).map_err(|e| match e {
        ClientError::Status { status: 404, .. } => CliError::failure(format!(
            "the drop has no receipt for this message ({REPLY_FILE} in {}): it keeps no receipts, or the message expired there; the reply was not filed",
            dir.display()
        )),
        ClientError::Status {
            status: 409,
            code: Some(ErrorCode::Conflict) | None,
        } => CliError::failure(
            "the drop already holds a different reply to this message, and a message takes one reply; this one was not filed (if an earlier run of this command lost its answer, that earlier reply is the one filed)",
        ),
        other => remote::owner_refused("the drop did not take the reply", other, &answer),
    })
}

/// The error for a reply over the compact cap.
fn too_large(size: u64, cap: u64, what: &str, outcome: &str) -> CliError {
    CliError::failure(format!(
        "the reply is too large: {what} {size} bytes, and a reply is a compact envelope of at most {cap} bytes at this drop (its compact cap); {outcome}"
    ))
}
