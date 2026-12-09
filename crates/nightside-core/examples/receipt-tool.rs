// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A command line wrapper around the receipt and reply functions, for the
//! conformance suite's Rust adapter (conformance/adapters/rust.mjs) until
//! the `nightside` CLI has receipts and replies. Not a user tool.
//!
//! ```text
//! receipt-tool derive PHRASE_HEX                 the S17 and S18 derivations
//! receipt-tool parse FILE                        the canonical phrase of typed text
//! receipt-tool verify-reply REPLY ID ED MLDSA    verify a signed reply object (S19)
//! receipt-tool open-reply ENVELOPE PHRASE_HEX    open a reply envelope (S18)
//! receipt-tool receipt-state FILE                decode and re-encode a receipt-state
//! ```
//!
//! Results are `name value` lines on stdout, values in lowercase hex
//! unless noted. Exit 0 on success. Exit 1 when the input is refused, with
//! one line on stderr that starts with the error name (`InvalidPhrase`,
//! `SignatureInvalid`, `ReplyShape`, ...). Exit 2 on a usage error.
//!
//! Needs the features `seal`, `open`, `receipt` and `hazmat` (`prk_r`).

use std::fmt::Write as _;
use std::process::ExitCode;

use nightside_core::{
    Error, OwnerKey, PartNo, ReceiptId, ReceiptPhrase, ReceiptSecret, ReceiptState, ReplyObject,
    SigAlg, SuiteId, open_reply, verify_reply,
};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap_or_default();
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: receipt-tool derive PHRASE_HEX | parse FILE | verify-reply REPLY ID ED MLDSA \
         | open-reply ENVELOPE PHRASE_HEX | receipt-state FILE"
    );
    ExitCode::from(2)
}

fn refused(e: Error) -> ExitCode {
    eprintln!("{e:?}: {e}");
    ExitCode::from(1)
}

fn phrase(text: &str) -> Result<ReceiptPhrase, ExitCode> {
    let bytes = unhex(text).ok_or_else(usage)?;
    ReceiptPhrase::from_canonical_bytes(&bytes).map_err(refused)
}

fn derive(phrase: &ReceiptPhrase) -> Result<String, Error> {
    let secret = ReceiptSecret::derive(phrase)?;
    let token = secret.token()?;
    let id = token.receipt_id()?;
    let mut out = String::new();
    let mut line = |k: &str, v: String| {
        out.push_str(k);
        out.push(' ');
        out.push_str(&v);
        out.push('\n');
    };
    line("prk_r", hex(secret.as_bytes()));
    line("token", hex(token.as_bytes()));
    line("token_text", token.to_base32());
    line("receipt_id", hex(id.as_bytes()));
    line("receipt_id_text", id.to_base32());
    for suite in [SuiteId::MlKem1024P384, SuiteId::XWing] {
        let key = suite.name().replace('-', "_");
        let seed = secret.reply_seed(suite)?;
        line(&format!("reply_seed_{key}"), hex(seed.as_bytes()));
        line(&format!("reply_public_{key}"), hex(&seed.public_key()?.key));
    }
    Ok(out)
}

fn run(args: &[&str]) -> Result<String, ExitCode> {
    let read = |path: &str| {
        std::fs::read(path).map_err(|e| {
            eprintln!("cannot read {path}: {e}");
            ExitCode::from(2)
        })
    };
    match *args {
        ["derive", phrase_hex] => derive(&phrase(phrase_hex)?).map_err(refused),
        ["parse", path] => {
            let bytes = read(path)?;
            let text = String::from_utf8(bytes).map_err(|_| refused(Error::InvalidPhrase))?;
            let p = ReceiptPhrase::parse(&text).map_err(refused)?;
            Ok(format!("canonical {}\n", hex(p.as_bytes())))
        }
        ["verify-reply", path, id, ed, mldsa] => {
            let reply = ReplyObject::decode(&read(path)?).map_err(refused)?;
            let id = ReceiptId::from_bytes(&unhex(id).ok_or_else(usage)?).map_err(|_| usage())?;
            let owner: OwnerKey = [
                (SigAlg::Ed25519, unhex(ed).ok_or_else(usage)?),
                (SigAlg::MlDsa87, unhex(mldsa).ok_or_else(usage)?),
            ]
            .into_iter()
            .collect();
            verify_reply(&owner, &id, &reply).map_err(refused)?;
            Ok(format!(
                "verified true\nenvelope_sha256 {}\n",
                hex(&reply.envelope_hash().map_err(refused)?.0)
            ))
        }
        ["open-reply", path, phrase_hex] => {
            let envelope = read(path)?;
            let secret = ReceiptSecret::derive(&phrase(phrase_hex)?).map_err(refused)?;
            let opened = open_reply(&envelope, &secret).map_err(refused)?;
            let mut out = format!(
                "suite {}\nprofile {}\ntype {}\nparts {}\n",
                opened.header().suite.name(),
                opened.header().profile.name(),
                opened.manifest().msg_type,
                opened.manifest().parts.len()
            );
            for n in 1..=opened.manifest().parts.len() as u64 {
                let part = PartNo::new(n).ok_or_else(usage)?;
                let bytes = opened.open_part(part).map_err(refused)?;
                let _ = writeln!(out, "part{n} {}", hex(&bytes));
            }
            Ok(out)
        }
        ["receipt-state", path] => {
            let bytes = read(path)?;
            let state = ReceiptState::decode(&bytes).map_err(refused)?;
            let again = state.encode().map_err(refused)?;
            let reply = match &state.reply {
                Some(r) => hex(&r.encode().map_err(refused)?),
                None => "none".into(),
            };
            Ok(format!(
                "status {}\nreencoded_same {}\nreply {reply}\n",
                state.status.name(),
                again == bytes
            ))
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}
