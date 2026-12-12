// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside receipt`: the sender comes back with its ten words, asks
//! every drop address about its message, and reads the owner's reply
//! (spec/carriers/http.md H32, H35 and H41; spec/sealing.md S17 to S19).
//!
//! Also the one place that shows a new phrase to the sender, for `send`
//! and `seal` ([`show_phrase`]). The phrase is a secret of the sender: it
//! goes to the terminal once and nowhere else, never into a file, an
//! error message or a log line, and it is held only in types that wipe it.

use std::ffi::OsString;
use std::path::PathBuf;

use nightside_carriers::http::{ClientError, compact_cap, read_receipt, receipt_request};
use nightside_core::{
    Fingerprint, PartKind, ReceiptPhrase, ReceiptSecret, ReceiptState, ReceiptStatus, ReceiptToken,
    open_reply, verify_reply,
};
use zeroize::Zeroizing;

use crate::args::{self, Opt, usage};
use crate::cmd_open::write_parts;
use crate::error::CliError;
use crate::net::Client;
use crate::remote::{self, DOH, PLAIN_LOOPBACK, Pinned, Source, TOR_PROXY, VIA};
use crate::{Io, diag, note, write_out};

const CMD: &str = "receipt";

pub(crate) const HELP: &str = "\
Usage: nightside receipt --at WHERE [--fingerprint FP] [--out-dir DIR]
         [--doh URL] [--tor-proxy socks5h://HOST:PORT] [--via onion|http]
         [WORD...]

Ask the drop about a message you sent with a receipt, using the ten words
'send' (or 'seal') printed for it, and read the owner's reply.

WHERE is the drop's address you sent to: a drop URL, a key address
(ns1:...@host) or a name address (name@domain, with --doh), resolved and
verified exactly as for 'send'; or a local descriptor file.

The ten words are typed after the options, or, when none are given, read
from standard input (one line). nightside cannot hide what you type: the
words show on the terminal as you type them. Words given as arguments are
also visible to other users of this computer in the process list and are
kept in your shell's history: prefer standard input. Case and extra spaces
do not matter. The words are never written anywhere.

From the words, nightside derives the receipt token (it alone lets the
drop find the receipt) and asks every drop address of the descriptor the
route allows (as for 'send'), and reads the answers together. It prints
on standard output:

  status: nothing known   No address has a receipt for these words: they
                          keep no receipts (a drop may not, and a 0.3 drop
                          does not), the receipt expired with the message,
                          or the words or the address are not the ones
                          used. An address that does not answer is
                          reported and counts as knowing nothing
  status: held            A drop holds the message; the owner has not
                          acknowledged it yet (at any address)
  status: acknowledged    The owner has the message (at least one address
                          says so)

and then 'reply: none', or the owner's reply. A reply is checked first:
its signature must verify with both owner keys of the verified descriptor
(the owner, and nobody else, wrote it), and only then is it opened with
the reply key the words give. The first reply that verifies, from any
address, is the reply; one that does not verify is discarded unopened
and the other addresses' answers are still read. When replies were found
and none verifies, that is an error, and nothing of them is opened or
written. A reply's text body is
printed (control characters shown as '?'); with --out-dir DIR, part n is
written to DIR/part-n (mode 0600) as 'open' writes it, and the reply's
manifest is printed.

The request ties whoever asks to the message: if you sent it through Tor,
ask through Tor too.

Options:
  --at WHERE         The drop's address, as you sent to it
  --fingerprint FP   The owner fingerprint you expect (52 characters); with
                     a key or name address that gives another one, nothing
                     is asked and both are shown
  --out-dir DIR      Write the reply's parts to DIR, created (0700) if
                     missing
  --doh URL          The DNS over HTTPS server that looks up a name
                     address (see 'nightside send --help')
  --tor-proxy socks5h://HOST:PORT, --via onion|http
                     As for 'send'

Test only:
  --insecure-plain-http-loopback
                     As for 'send'
";

const OPTS: &[Opt] = &[
    Opt::value("at"),
    Opt::value("fingerprint"),
    Opt::value("out-dir"),
    Opt::value(DOH),
    Opt::value(TOR_PROXY),
    Opt::value(VIA),
    Opt::flag(PLAIN_LOOPBACK),
];

/// The longest line of words read from standard input, in bytes.
const LINE_MAX: usize = 1024;

/// Shows a new receipt phrase to the sender, once, on standard error,
/// where every human-facing line of the command goes: standard output
/// carries what a script reads (the envelope id of `send`, the envelope
/// of `seal --out -`), and the phrase must not end up in a captured
/// variable or a pipe. `address` is the drop address to ask with; `None`
/// for `seal`, which knows only the descriptor, and gives `listed`, the
/// descriptor's own first address, as a hint. `upload` says the phrase
/// is shown before an upload.
///
/// The phrase is written straight from its wiping buffer to the stream,
/// with no copy.
pub(crate) fn show_phrase(
    io: &mut Io<'_>,
    phrase: &ReceiptPhrase,
    address: Option<&str>,
    listed: Option<&str>,
    upload: bool,
) -> Result<(), CliError> {
    let fail =
        |e: std::io::Error| CliError::failure(format!("cannot write to standard error: {e}"));
    let head = if upload {
        "receipt phrase, shown now, before the upload starts, because a resumed upload ('nightside send --resume') cannot show it again. It is shown only this once and stored nowhere: write it down, with the drop address below"
    } else {
        "receipt phrase, shown only this once and stored nowhere: write it down, with the drop address below"
    };
    note(io, head)?;
    io.stderr
        .write_all(b"nightside:\nnightside:     ")
        .and_then(|()| io.stderr.write_all(phrase.as_str().as_bytes()))
        .and_then(|()| io.stderr.write_all(b"\nnightside:\n"))
        .map_err(fail)?;
    match address {
        Some(address) => {
            note(io, &format!("drop address: {address}"))?;
            note(
                io,
                &format!(
                    "with both, 'nightside receipt --at {address}' tells you whether the owner has the message, and reads the owner's reply"
                ),
            )?;
        }
        None => {
            let hint = listed
                .map(|a| format!(" (this descriptor lists {a})"))
                .unwrap_or_default();
            // spec/carriers/file.md, Receipts: a file reaches no drop on
            // its own, so the phrase is good only once it does.
            note(
                io,
                "this receipt works only once the file reaches a drop that offers receipts (sent with 'nightside send', or uploaded to the drop)",
            )?;
            note(
                io,
                &format!("drop address: the address of the drop you give this file to{hint}"),
            )?;
            note(
                io,
                "with both, 'nightside receipt --at ADDRESS' tells you whether the owner has the message, and reads the owner's reply",
            )?;
        }
    }
    io.stderr.flush().map_err(fail)
}

/// Reads the phrase: the positional words, or one line of standard input
/// after a prompt. Parsed by the core (S17); the text is wiped on drop.
fn read_phrase(parsed: &args::Parsed, io: &mut Io<'_>) -> Result<ReceiptPhrase, CliError> {
    let mut text = Zeroizing::new(String::new());
    if parsed.positionals.is_empty() {
        note(
            io,
            "type the ten words of the receipt phrase, then Enter (they show as you type):",
        )?;
        let _ = io.stderr.flush();
        let mut line = Zeroizing::new(Vec::with_capacity(LINE_MAX));
        let mut byte = Zeroizing::new([0u8; 1]);
        loop {
            match io.stdin.read(&mut byte[..]) {
                Ok(0) => break,
                Ok(_) if byte[0] == b'\n' => break,
                Ok(_) => {
                    if line.len() >= LINE_MAX {
                        return Err(CliError::failure(
                            "the receipt phrase line is too long; nothing was sent",
                        ));
                    }
                    line.push(byte[0]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(CliError::failure(format!(
                        "cannot read standard input: {e}"
                    )));
                }
            }
        }
        let line = std::str::from_utf8(&line).map_err(|_| bad_phrase())?;
        text.push_str(line);
    } else {
        for (i, word) in parsed.positionals.iter().enumerate() {
            if i > 0 {
                text.push(' ');
            }
            text.push_str(word.to_str().ok_or_else(bad_phrase)?);
        }
    }
    ReceiptPhrase::parse(&text).map_err(|_| bad_phrase())
}

/// The error for words that are not a phrase. It never quotes them.
fn bad_phrase() -> CliError {
    CliError::failure(
        "that is not a receipt phrase: it must be exactly ten words of the EFF large wordlist, as 'send' printed them; nothing was sent",
    )
}

/// `GET {addr}/receipts/{token}` (H32): the receipt state, or `None` for
/// a 404.
fn ask(
    client: &Client,
    addr: &str,
    token: &ReceiptToken,
    cap: u64,
    io: &mut Io<'_>,
) -> Result<Option<ReceiptState>, CliError> {
    let reply = client.send(&receipt_request(addr, token), cap, io)?;
    read_receipt(reply.status, &reply.body).map_err(|e| match e {
        ClientError::Malformed(e) => {
            CliError::failure(format!("the drop's answer is not a receipt state: {e}"))
        }
        other => CliError::failure(format!(
            "the drop did not answer the receipt request: {other}"
        )),
    })
}

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    let at = parsed.required("at", CMD)?;
    let source = remote::source(CMD, "at", at)?;
    if parsed.positionals.is_empty()
        && let Source::File(path) = &source
        && crate::files::is_dash(path)
    {
        return Err(usage(
            CMD,
            "standard input carries the receipt phrase; give the descriptor as a file",
        ));
    }
    let pin = match parsed.value("fingerprint") {
        Some(v) => Some(
            Fingerprint::from_base32(args::text(CMD, "fingerprint", v)?).map_err(|_| {
                usage(
                    CMD,
                    "--fingerprint must be 52 characters of lowercase base32",
                )
            })?,
        ),
        None => None,
    };
    let out_dir = parsed.value("out-dir").map(PathBuf::from);
    // Fails here, before any request, for an onion address without a Tor
    // proxy (O2) or a name address without --doh (D5).
    let (client, choice) = remote::connect(CMD, "at", &parsed, &source, io)?;
    let phrase = read_phrase(&parsed, io)?;
    let secret = ReceiptSecret::derive(&phrase)
        .map_err(|e| CliError::failure(format!("cannot derive the receipt: {e}")))?;
    drop(phrase);
    let token = secret
        .token()
        .map_err(|e| CliError::failure(format!("cannot derive the receipt: {e}")))?;
    let receipt_id = token
        .receipt_id()
        .map_err(|e| CliError::failure(format!("cannot derive the receipt: {e}")))?;

    let (descriptor, pinned) = remote::descriptor(&client, &source, &choice, pin.as_ref(), io)?;
    let fingerprint = descriptor
        .fingerprint()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
    match (pin, pinned) {
        (Some(pin), _) if pin != fingerprint => {
            return Err(CliError::failure(format!(
                "descriptor fingerprint {} does not match --fingerprint; nothing was asked",
                fingerprint.to_base32()
            )));
        }
        (Some(_), _) => {}
        (None, Pinned::No) => note(
            io,
            &format!(
                "descriptor fingerprint {} (not checked; pass --fingerprint to check it)",
                fingerprint.to_base32()
            ),
        )?,
        (None, by) => note(
            io,
            &format!(
                "descriptor fingerprint {} (checked against {})",
                fingerprint.to_base32(),
                by.by().unwrap_or("the address")
            ),
        )?,
    }
    // H41: every address of H37 is asked, and the answers read together.
    let addrs = remote::addrs(&descriptor, &choice, "asking", io)?;
    let several = addrs.len() > 1;
    let mut status = None;
    let mut replies = Vec::new();
    for addr in &addrs {
        let carrier = descriptor.carriers.iter().find(|c| c.addrs.contains(addr));
        // A receipt state holds at most a reply: a compact envelope and
        // two signatures (H33, decision 74).
        let cap = compact_cap(&descriptor, carrier).saturating_add(16 * 1024);
        match ask(&client, addr, &token, cap, io) {
            // 404: no receipt there, which is expected at some addresses.
            Ok(None) => {}
            Ok(Some(state)) => {
                // `acknowledged` at any address, else `held`.
                if status != Some(ReceiptStatus::Acknowledged) {
                    status = Some(state.status);
                }
                if let Some(reply) = state.reply {
                    replies.push((addr, reply));
                }
            }
            Err(e) if several => note(io, &format!("{addr}: {}", e.message()))?,
            Err(e) => return Err(e),
        }
    }
    let Some(status) = status else {
        write_out(io, b"status: nothing known\n")?;
        let at = if several {
            "no receipt at any of these addresses"
        } else {
            "no receipt at this drop"
        };
        return note(
            io,
            &format!(
                "{at}: it may not keep receipts, or the receipt expired with the message; or the words or the address are not the ones the message was sent with"
            ),
        );
    };
    let (line, meaning) = match status {
        ReceiptStatus::Held => (
            "status: held\n",
            "the drop holds the message; the owner has not acknowledged it yet",
        ),
        ReceiptStatus::Acknowledged => ("status: acknowledged\n", "the owner has the message"),
    };
    write_out(io, line.as_bytes())?;
    note(io, meaning)?;

    // S19 first: the owner's signature, with the verified descriptor's
    // owner keys, over this receipt id and every byte of the reply. The
    // first reply that verifies, from any address, is the reply; one that
    // does not is discarded unopened, and the others are still read.
    let mut refused = None;
    let mut verified = None;
    for (addr, signed) in replies {
        match verify_reply(&descriptor.owner, &receipt_id, &signed) {
            Ok(()) => {
                verified = Some(signed);
                break;
            }
            Err(e) => {
                if several {
                    note(
                        io,
                        &format!(
                            "{addr}: its reply does not verify with the owner keys of the verified descriptor ({e}); discarded unopened"
                        ),
                    )?;
                }
                refused = Some(e);
            }
        }
    }
    let signed = match (verified, refused) {
        (Some(signed), _) => signed,
        (None, Some(e)) => {
            return Err(CliError::failure(format!(
                "the drop holds a reply, but its signature does not verify with the owner keys of the verified descriptor ({e}); it was discarded unopened, and nothing was written"
            )));
        }
        (None, None) => return write_out(io, b"reply: none\n"),
    };
    let opened = open_reply(&signed.envelope, &secret).map_err(|e| {
        CliError::failure(format!(
            "the owner's reply does not open: {e}; nothing was written"
        ))
    })?;
    let parts: Vec<Zeroizing<Vec<u8>>> = opened
        .open_all_parts()
        .map_err(|e| {
            CliError::failure(format!(
                "the owner's reply does not open: {e}; nothing was written"
            ))
        })?
        .into_iter()
        .map(Zeroizing::new)
        .collect();
    let manifest = opened.manifest();
    if let Some(dir) = out_dir {
        write_parts(&dir, &parts)?;
        let mut text = diag::comment(
            "reply from the owner, signature verified; part n is written to part-n in the output directory",
        );
        text.push('\n');
        text.push_str(&diag::render(&diag::manifest(manifest), false));
        return write_out(io, text.as_bytes());
    }
    write_out(io, b"reply: from the owner, signature verified\n")?;
    let body = manifest.body.and_then(|n| {
        let i = usize::try_from(n.get()).ok()?.checked_sub(1)?;
        let entry = manifest.parts.get(i)?;
        (entry.kind == PartKind::Text)
            .then(|| parts.get(i))
            .flatten()
    });
    match body.map(|b| std::str::from_utf8(b)) {
        Some(Ok(text)) => {
            let mut shown = Zeroizing::new(String::with_capacity(text.len() + 1));
            for c in text.chars() {
                shown.push(if c.is_control() && c != '\n' && c != '\t' {
                    '?'
                } else {
                    c
                });
            }
            if !shown.ends_with('\n') {
                shown.push('\n');
            }
            write_out(io, shown.as_bytes())?;
            if parts.len() > 1 {
                note(
                    io,
                    &format!(
                        "the reply has {} more part(s); pass --out-dir DIR to write them",
                        parts.len() - 1
                    ),
                )?;
            }
            Ok(())
        }
        _ => note(
            io,
            &format!(
                "the reply has {} part(s) and no text body to print; pass --out-dir DIR to write them",
                parts.len()
            ),
        ),
    }
}
