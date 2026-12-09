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
//! receipt-tool seal DESCRIPTOR PHRASE_HEX TEXT ENTROPY_HEX OUT
//!                                                seal a tip with a receipt (S17, S18)
//! receipt-tool reply MESSAGE KID_HEX SUITE KEY_HEX ED_SEED MLDSA_SEED TEXT ENTROPY_HEX ADDR TIME OUT
//!                                                open a message, seal and sign its reply
//! ```
//!
//! `seal` and `reply` drive the round trip of the conformance suite's
//! receipt check (check 11) and are not part of any vector: `seal` seals
//! the text of the file TEXT as a `tip/v1` message with a receipt from the
//! phrase to every recipient of the verified descriptor that has a key for
//! its suite (`xwing` when the descriptor lists it, else its first suite),
//! and writes the envelope to OUT. `reply` opens MESSAGE with one recipient
//! key, seals the text of TEXT as its reply (S18), signs it with the owner
//! seeds (S19), writes the `reply` object to OUT, and prints the
//! `Authorization` value of `POST {ADDR}/replies/{receipt-id}` with it as
//! the body, signed at TIME (H7, H33). ENTROPY_HEX is 32 bytes; the seal,
//! the reply signature and the request signature each use it with a
//! different last byte.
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
    Descriptor, Entropy, Error, Kid, Message, MessagePart, OwnerKey, OwnerPrivateKey, PartKind,
    PartNo, PrivateKey, ProfileId, ReceiptId, ReceiptPhrase, ReceiptSecret, ReceiptState,
    RecipientKey, RecipientPublicKey, ReplyMessage, ReplyObject, ReplyTarget, RequestParts, SigAlg,
    SuiteId, body_hash, open, open_reply, owner_request, seal_reply, seal_with_receipt,
    sign_owner_request, sign_reply, verify_reply,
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
         | open-reply ENVELOPE PHRASE_HEX | receipt-state FILE \
         | seal DESCRIPTOR PHRASE_HEX TEXT ENTROPY_HEX OUT \
         | reply MESSAGE KID_HEX SUITE KEY_HEX ED_SEED MLDSA_SEED TEXT ENTROPY_HEX ADDR TIME OUT"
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

/// 32 bytes of entropy from hex, with its last byte replaced by `tag`, so
/// one argument gives each use its own seed.
fn entropy(text: &str, tag: u8) -> Result<Entropy, ExitCode> {
    let mut bytes: [u8; 32] = unhex(text)
        .ok_or_else(usage)?
        .try_into()
        .map_err(|_| usage())?;
    bytes[31] = tag;
    Ok(Entropy::new(bytes))
}

fn write(path: &str, bytes: &[u8]) -> Result<(), ExitCode> {
    std::fs::write(path, bytes).map_err(|e| {
        eprintln!("cannot write {path}: {e}");
        ExitCode::from(2)
    })
}

/// `seal`: a tip with a receipt to the descriptor's recipients.
fn seal_tip(
    descriptor: &[u8],
    phrase_hex: &str,
    text: &[u8],
    entropy_hex: &str,
) -> Result<(Vec<u8>, String), ExitCode> {
    let descriptor = Descriptor::decode(descriptor).map_err(refused)?;
    descriptor.verify().map_err(refused)?;
    let suite = if descriptor.suites.contains(&SuiteId::XWing) {
        SuiteId::XWing
    } else {
        *descriptor.suites.first().ok_or_else(usage)?
    };
    let recipients: Vec<RecipientPublicKey<'_>> = descriptor
        .recipients
        .iter()
        .filter_map(|r| {
            Some(RecipientPublicKey {
                kid: r.kid.clone(),
                public_key: r.keys.get(suite)?,
            })
        })
        .collect();
    let secret = ReceiptSecret::derive(&phrase(phrase_hex)?).map_err(refused)?;
    let parts = [MessagePart {
        kind: PartKind::Text,
        name: None,
        media: None,
        plaintext: text,
    }];
    let message = Message {
        suite,
        profile: ProfileId::Tip,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "tip/v1".into(),
        from: None,
        body: PartNo::new(1),
        reply: None,
        parts: &parts,
    };
    let sealed = seal_with_receipt(&message, &recipients, &secret, entropy(entropy_hex, 1)?)
        .map_err(refused)?;
    let token = secret.token().map_err(refused)?;
    let id = token.receipt_id().map_err(refused)?;
    let out = format!(
        "suite {}\nenvelope_id {}\nenvelope_id_text {}\nreceipt_id {}\nreceipt_id_text {}\ntoken_text {}\n",
        suite.name(),
        hex(&sealed.envelope_id.0),
        sealed.envelope_id.to_base32(),
        hex(id.as_bytes()),
        id.to_base32(),
        token.to_base32()
    );
    Ok((sealed.envelope, out))
}

/// `reply`: open a message, seal and sign its reply, sign the request.
fn reply(args: &[&str], message: &[u8], text: &[u8]) -> Result<(Vec<u8>, String), ExitCode> {
    let [kid, suite, key, ed, mldsa, entropy_hex, addr, time] = *args else {
        return Err(usage());
    };
    let kid = Kid::new(&unhex(kid).ok_or_else(usage)?).map_err(refused)?;
    let suite = SuiteId::ALL
        .iter()
        .copied()
        .find(|s| s.name() == suite)
        .ok_or_else(usage)?;
    let private_key =
        PrivateKey::from_bytes(suite, &unhex(key).ok_or_else(usage)?).map_err(refused)?;
    let owner = OwnerPrivateKey::from_bytes(
        &unhex(ed).ok_or_else(usage)?,
        &unhex(mldsa).ok_or_else(usage)?,
    )
    .map_err(refused)?;
    let time: u64 = time.parse().map_err(|_| usage())?;
    let opened = open(
        message,
        &[RecipientKey {
            kid,
            private_key: &private_key,
        }],
    )
    .map_err(refused)?;
    let target = ReplyTarget::of(opened.header(), opened.manifest())
        .ok_or_else(|| refused(Error::ReplyShape))?;
    let parts = [MessagePart {
        kind: PartKind::Text,
        name: None,
        media: None,
        plaintext: text,
    }];
    let answer = ReplyMessage {
        from: None,
        body: PartNo::new(1),
        parts: &parts,
    };
    let sealed = seal_reply(&target, &answer, entropy(entropy_hex, 1)?).map_err(refused)?;
    let object = sign_reply(
        &owner,
        &target.receipt_id,
        &sealed.envelope,
        entropy(entropy_hex, 2)?,
    )
    .map_err(refused)?;
    let body = object.encode().map_err(refused)?;
    let id_text = target.receipt_id.to_base32();
    let request_target = format!("/replies/{id_text}");
    let parts = RequestParts {
        addr,
        method: "POST",
        target: &request_target,
        body: body_hash(&body).map_err(refused)?,
    };
    let auth =
        sign_owner_request(&owner, &parts, time, entropy(entropy_hex, 3)?).map_err(refused)?;
    let value = owner_request::authorization_value(&auth).map_err(refused)?;
    let out = format!("receipt_id_text {id_text}\nauthorization {value}\n");
    Ok((body, out))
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
        ["seal", descriptor, phrase_hex, text, entropy_hex, out] => {
            let (envelope, lines) =
                seal_tip(&read(descriptor)?, phrase_hex, &read(text)?, entropy_hex)?;
            write(out, &envelope)?;
            Ok(lines)
        }
        [
            "reply",
            message,
            kid,
            suite,
            key,
            ed,
            mldsa,
            text,
            entropy_hex,
            addr,
            time,
            out,
        ] => {
            let (body, lines) = reply(
                &[kid, suite, key, ed, mldsa, entropy_hex, addr, time],
                &read(message)?,
                &read(text)?,
            )?;
            write(out, &body)?;
            Ok(lines)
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
