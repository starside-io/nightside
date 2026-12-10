// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The receipt and reply test vectors of test-vectors/v1/receipt/ and
//! test-vectors/v1/reply/, defined once.
//!
//! Shared by tests/receipt_vectors.rs (checks the files) and
//! examples/receipt-vectors.rs (writes them), each through `#[path]`. It
//! holds every input and seed, builds each vector in memory, and writes
//! its JSON by hand, so nothing ever parses JSON. Building needs the
//! features `seal`, `open`, `receipt` and `hazmat`.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::string::String;
use std::vec::Vec;

use nightside_core::{
    Entropy, Envelope, Error, Kid, Message, MessagePart, OwnerKeyPair, OwnerSig, PartKind, PartNo,
    ProfileId, ReceiptId, ReceiptPhrase, ReceiptSecret, ReceiptState, ReceiptStatus, RecipientKey,
    RecipientPublicKey, ReplyMessage, ReplyObject, ReplyTarget, Sha256, SigAlg, SuiteId,
    generate_key_pair, generate_owner_keys, open, reply_signing_bytes, seal, seal_reply,
    seal_with_receipt, sign_reply,
};

// ---- small helpers ----

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

/// Parses lowercase hex.
pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// SHA-256 through libcrux.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    libcrux_sha2::sha256(data)
}

/// A fixed 32-byte seed: SHA-256 of `nightside receipt vector LABEL`.
pub fn seed(label: &str) -> [u8; 32] {
    sha256(format!("nightside receipt vector {label}").as_bytes())
}

/// A JSON string literal: ASCII only, every control and non-ASCII
/// character escaped as `\uXXXX`.
pub fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(out, "\\u{unit:04x}").unwrap();
                }
            }
        }
    }
    out.push('"');
    out
}

/// The string value of a top-level `"key": "value"` line in one of the
/// JSON files this module writes. Not a JSON parser.
pub fn json_field<'t>(text: &'t str, key: &str) -> &'t str {
    let needle = format!("\n  \"{key}\": \"");
    let start = text.find(&needle).unwrap_or_else(|| panic!("no {key}")) + needle.len();
    let len = text[start..].find('"').unwrap();
    &text[start..start + len]
}

fn suite_name(suite: SuiteId) -> &'static str {
    suite.name()
}

// ---- inputs ----

/// The earlier S17 example, kept as a derivation-only vector
/// (`s17-example`). Two of its words (`gadget`, `jaguar`) are not on the
/// EFF list, so it derives from canonical bytes but does not parse.
/// spec/sealing.md S17 now prints [`S17_LISTED`] instead.
pub const S17_PHRASE: &str = "absurd baffle cable dagger eagle fabric gadget habitat ice jaguar";

/// The worked example spec/sealing.md S17 prints (`s17-listed`): the
/// earlier example with its two unlisted words replaced by listed ones.
pub const S17_LISTED: &str = "absurd baffle cable dagger eagle fabric gallery habitat ice jacket";

/// A listed phrase with all four hyphenated words and both ends of the
/// list.
pub const HYPHENS: &str =
    "abacus drop-down felt-tip t-shirt yo-yo zoom abdomen zone unwrapped wrath";

/// The derivations of the earlier example, [`S17_PHRASE`], as the spec
/// printed them before it moved to [`S17_LISTED`].
pub const S17_PRK: &str = "b2c9c5d5f48c675f80bbf5ed8ccccedd6b13be34820dcf584c5d3e4df79ed365";
pub const S17_TOKEN: &str = "52cf1db292ed72610ace15d4d40dc4c535cad1110e4d75f1641afd88502ba97a";
pub const S17_TOKEN_TEXT: &str = "klhr3mus5vzgccwocxknidoeyu24vuirbzgxl4ledl6yqublvf5a";
pub const S17_ID: &str = "6164b221c1139522cd5b7b395b0e181bc80c0715512821124046277f867a52f4";

/// One derivation vector.
pub struct DeriveDef {
    pub name: &'static str,
    /// The canonical phrase, or `None` for a drawn one.
    pub phrase: Option<&'static str>,
    /// The suite a drawn phrase is drawn for.
    pub draw_suite: Option<SuiteId>,
    pub on_list: bool,
    pub description: &'static str,
}

pub fn derive_defs() -> Vec<DeriveDef> {
    vec![
        DeriveDef {
            name: "drawn-mlkem1024-p384",
            phrase: None,
            draw_suite: Some(SuiteId::MlKem1024P384),
            on_list: true,
            description: "A phrase drawn by nightside-core for mlkem1024-p384 from draw_entropy (informative: the drawing generator is this implementation's), and its derivations.",
        },
        DeriveDef {
            name: "drawn-xwing",
            phrase: None,
            draw_suite: Some(SuiteId::XWing),
            on_list: true,
            description: "A phrase drawn by nightside-core for xwing from draw_entropy (informative: the drawing generator is this implementation's), and its derivations.",
        },
        DeriveDef {
            name: "hyphens",
            phrase: Some(HYPHENS),
            draw_suite: None,
            on_list: true,
            description: "Listed words, among them all four hyphenated words of the list and its first and last words.",
        },
        DeriveDef {
            name: "s17-example",
            phrase: Some(S17_PHRASE),
            draw_suite: None,
            on_list: false,
            description: "The example spec/sealing.md S17 printed before s17-listed, kept as a derivation-only vector: gadget and jaguar are not on the EFF list, so a client refuses to parse it; the derivations are defined on the bytes and need no list.",
        },
        DeriveDef {
            name: "s17-listed",
            phrase: Some(S17_LISTED),
            draw_suite: None,
            on_list: true,
            description: "The worked example spec/sealing.md S17 prints, which it reproduces exactly: the earlier s17-example with gadget and jaguar replaced by gallery and jacket, so every word is on the list.",
        },
    ]
}

pub fn draw_entropy(def: &DeriveDef) -> [u8; 32] {
    seed(&format!("draw {}", def.name))
}

/// The phrase of a derivation vector.
pub fn phrase_of(def: &DeriveDef) -> ReceiptPhrase {
    match (def.phrase, def.draw_suite) {
        (Some(text), _) => ReceiptPhrase::from_canonical_bytes(text.as_bytes()).unwrap(),
        (None, Some(suite)) => ReceiptPhrase::draw(suite, Entropy::new(draw_entropy(def))).unwrap(),
        (None, None) => unreachable!(),
    }
}

pub fn derive_json(def: &DeriveDef) -> String {
    let phrase = phrase_of(def);
    let secret = ReceiptSecret::derive(&phrase).unwrap();
    let token = secret.token().unwrap();
    let id = secret.receipt_id().unwrap();
    let mut j = String::from("{\n");
    writeln!(j, "  \"name\": {},", json_str(def.name)).unwrap();
    writeln!(j, "  \"description\": {},", json_str(def.description)).unwrap();
    if let Some(suite) = def.draw_suite {
        writeln!(j, "  \"draw_entropy\": \"{}\",", hex(&draw_entropy(def))).unwrap();
        writeln!(j, "  \"draw_suite\": \"{}\",", suite_name(suite)).unwrap();
    }
    writeln!(j, "  \"phrase\": {},", json_str(phrase.as_str())).unwrap();
    writeln!(j, "  \"phrase_hex\": \"{}\",", hex(phrase.as_bytes())).unwrap();
    writeln!(j, "  \"on_list\": {},", def.on_list).unwrap();
    writeln!(j, "  \"prk_r\": \"{}\",", hex(secret.as_bytes())).unwrap();
    writeln!(j, "  \"token\": \"{}\",", hex(token.as_bytes())).unwrap();
    writeln!(j, "  \"token_text\": \"{}\",", token.to_base32()).unwrap();
    writeln!(j, "  \"receipt_id\": \"{}\",", hex(id.as_bytes())).unwrap();
    writeln!(j, "  \"receipt_id_text\": \"{}\",", id.to_base32()).unwrap();
    let suites = [SuiteId::MlKem1024P384, SuiteId::XWing];
    for (i, suite) in suites.iter().enumerate() {
        let key = suite_name(*suite).replace('-', "_");
        let seed = secret.reply_seed(*suite).unwrap();
        let public = seed.public_key().unwrap();
        writeln!(j, "  \"reply_seed_{key}\": \"{}\",", hex(seed.as_bytes())).unwrap();
        let comma = if i + 1 == suites.len() { "" } else { "," };
        writeln!(
            j,
            "  \"reply_public_{key}\": \"{}\"{comma}",
            hex(&public.key)
        )
        .unwrap();
    }
    j.push_str("}\n");
    j
}

/// One parse case: the text a person typed and the canonical phrase, or
/// `None` when it must be refused.
pub struct ParseDef {
    pub name: &'static str,
    pub input: String,
    pub canonical: Option<&'static str>,
    pub reason: &'static str,
}

pub fn parse_defs() -> Vec<ParseDef> {
    let nine = "abacus zoom abdomen zone wrath abacus zoom abdomen zone";
    vec![
        ParseDef {
            name: "canonical",
            input: HYPHENS.into(),
            canonical: Some(HYPHENS),
            reason: "Already canonical: unchanged.",
        },
        ParseDef {
            name: "case-and-whitespace",
            input: "  ABACUS\tDrop-Down\n\nfelt-TIP  t-shirt\r\nYO-YO zoom\x0cabdomen   zone unwrapped WRATH \n".into(),
            canonical: Some(HYPHENS),
            reason: "ASCII letters folded to lowercase; runs of space, tab, line feed, form feed and carriage return, and whitespace before and after, all split words.",
        },
        ParseDef {
            name: "duplicate-words",
            input: "zoom zoom zoom zoom zoom zoom zoom zoom zoom zoom".into(),
            canonical: Some("zoom zoom zoom zoom zoom zoom zoom zoom zoom zoom"),
            reason: "Words are drawn independently, so a repeated word is valid.",
        },
        ParseDef {
            name: "eleven-words",
            input: format!("{HYPHENS} zoom"),
            canonical: None,
            reason: "Eleven words.",
        },
        ParseDef {
            name: "empty",
            input: " \t\n".into(),
            canonical: None,
            reason: "No word at all.",
        },
        ParseDef {
            name: "nine-words",
            input: nine.into(),
            canonical: None,
            reason: "Nine words.",
        },
        ParseDef {
            name: "non-ascii-letter",
            input: format!("{nine} zo\u{f6}m"),
            canonical: None,
            reason: "A character outside ASCII (U+00F6) in a word.",
        },
        ParseDef {
            name: "non-ascii-space",
            input: format!("{nine}\u{a0}zoom"),
            canonical: None,
            reason: "A no-break space (U+00A0) between words: not ASCII whitespace, and not ASCII.",
        },
        ParseDef {
            name: "s17-example",
            input: S17_PHRASE.into(),
            canonical: None,
            reason: "The earlier S17 example (s17-example): gadget and jaguar are not on the list.",
        },
        ParseDef {
            name: "unlisted-word",
            input: format!("{nine} gadget"),
            canonical: None,
            reason: "A word that is not on the EFF large wordlist.",
        },
        ParseDef {
            name: "word-split-by-hyphen",
            input: format!("{nine} t- shirt"),
            canonical: None,
            reason: "A hyphenated word split by a space: eleven tokens, and t- is not on the list.",
        },
    ]
}

pub fn parse_json() -> String {
    let defs = parse_defs();
    let mut j = String::from("{\n  \"cases\": [\n");
    for (i, d) in defs.iter().enumerate() {
        let expect = match d.canonical {
            Some(c) => format!("\"canonical\": {}", json_str(c)),
            None => "\"expect\": \"InvalidPhrase\"".into(),
        };
        let comma = if i + 1 == defs.len() { "" } else { "," };
        writeln!(
            j,
            "    {{\"name\": {}, \"input\": {}, {expect}, \"reason\": {}}}{comma}",
            json_str(d.name),
            json_str(&d.input),
            json_str(d.reason)
        )
        .unwrap();
    }
    j.push_str("  ]\n}\n");
    j
}

pub fn receipt_index_json() -> String {
    let mut j = String::from("{\n  \"derive\": [\n");
    let defs = derive_defs();
    for (i, d) in defs.iter().enumerate() {
        let comma = if i + 1 == defs.len() { "" } else { "," };
        writeln!(
            j,
            "    {{\"name\": {}, \"file\": \"receipt/{}.json\", \"on_list\": {}, \"description\": {}}}{comma}",
            json_str(d.name),
            d.name,
            d.on_list,
            json_str(d.description)
        )
        .unwrap();
    }
    j.push_str("  ],\n  \"parse\": {\"file\": \"receipt/parse.json\", \"description\": \"Phrases as a person types them: the canonical phrase a client rebuilds, or InvalidPhrase.\"}\n}\n");
    j
}

pub fn receipt_files() -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    for d in derive_defs() {
        files.push((format!("{}.json", d.name), derive_json(&d).into_bytes()));
    }
    files.push(("parse.json".into(), parse_json().into_bytes()));
    files.push(("index.json".into(), receipt_index_json().into_bytes()));
    files.sort();
    files
}

// ---- replies ----

pub const SUITES: [SuiteId; 2] = [SuiteId::MlKem1024P384, SuiteId::XWing];

pub const MESSAGE_TEXT: &str = "Meet at the north gate at nine.";
pub const REPLY_TEXT: &str = "Received. Thank you.";
pub const RECIPIENT_KID: &[u8] = b"k1";

/// Every value of one suite's reply vector.
pub struct ReplyVector {
    pub suite: SuiteId,
    pub owner: OwnerKeyPair,
    pub recipient_entropy: [u8; 32],
    pub recipient_public: Vec<u8>,
    pub recipient_private: [u8; 32],
    pub phrase: &'static str,
    pub message_entropy: [u8; 32],
    pub message: Vec<u8>,
    pub reply_entropy: [u8; 32],
    pub reply: Vec<u8>,
    pub to_sign: Vec<u8>,
    pub sign_entropy: [u8; 32],
    pub signed: ReplyObject,
    pub receipt_id: ReceiptId,
    pub reply_seed: [u8; 32],
}

pub fn owner_entropy() -> [u8; 32] {
    seed("owner")
}

pub fn build_reply(suite: SuiteId) -> ReplyVector {
    let name = suite_name(suite);
    let owner = generate_owner_keys(Entropy::new(owner_entropy())).unwrap();
    let recipient_entropy = seed(&format!("recipient {name}"));
    let pair = generate_key_pair(suite, Entropy::new(recipient_entropy)).unwrap();
    let phrase_text = HYPHENS;
    let secret = ReceiptSecret::derive(
        &ReceiptPhrase::from_canonical_bytes(phrase_text.as_bytes()).unwrap(),
    )
    .unwrap();

    // The sender seals a tip with a receipt.
    let parts = [MessagePart {
        kind: PartKind::Text,
        name: None,
        media: Some("text/plain".into()),
        plaintext: MESSAGE_TEXT.as_bytes(),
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
    let kid = Kid::new(RECIPIENT_KID).unwrap();
    let recipients = [RecipientPublicKey {
        kid: kid.clone(),
        public_key: &pair.public_key,
    }];
    let message_entropy = seed(&format!("message {name}"));
    let sealed = seal_with_receipt(
        &message,
        &recipients,
        &secret,
        Entropy::new(message_entropy),
    )
    .unwrap();

    // The owner opens it and answers.
    let keys = [RecipientKey {
        kid,
        private_key: &pair.private_key,
    }];
    let opened = open(&sealed.envelope, &keys).unwrap();
    let target = ReplyTarget::of(opened.header(), opened.manifest()).unwrap();
    let reply_parts = [MessagePart {
        kind: PartKind::Text,
        name: None,
        media: Some("text/plain".into()),
        plaintext: REPLY_TEXT.as_bytes(),
    }];
    let reply_entropy = seed(&format!("reply {name}"));
    let reply = seal_reply(
        &target,
        &ReplyMessage {
            from: None,
            body: PartNo::new(1),
            parts: &reply_parts,
        },
        Entropy::new(reply_entropy),
    )
    .unwrap();
    let to_sign =
        reply_signing_bytes(&target.receipt_id, &Sha256(sha256(&reply.envelope))).unwrap();
    let sign_entropy = seed(&format!("sign {name}"));
    let signed = sign_reply(
        &owner.private,
        &target.receipt_id,
        &reply.envelope,
        Entropy::new(sign_entropy),
    )
    .unwrap();
    ReplyVector {
        suite,
        recipient_entropy,
        recipient_public: pair.public_key.clone(),
        recipient_private: *pair.private_key.as_bytes(),
        owner,
        phrase: phrase_text,
        message_entropy,
        message: sealed.envelope,
        reply_entropy,
        reply: reply.envelope,
        to_sign,
        sign_entropy,
        signed,
        receipt_id: target.receipt_id,
        reply_seed: *secret.reply_seed(suite).unwrap().as_bytes(),
    }
}

/// Another reply to the same receipt, sealed with other entropy: the
/// envelope of the wrong-envelope-hash vector.
pub fn other_reply(v: &ReplyVector) -> Vec<u8> {
    let opened_header = Envelope::decode(&v.message).unwrap().header().clone();
    let secret =
        ReceiptSecret::derive(&ReceiptPhrase::from_canonical_bytes(v.phrase.as_bytes()).unwrap())
            .unwrap();
    let target = ReplyTarget {
        receipt_id: v.receipt_id,
        profile: opened_header.profile,
        reply_key: secret.reply_public_key(v.suite).unwrap(),
    };
    let parts = [MessagePart {
        kind: PartKind::Text,
        name: None,
        media: Some("text/plain".into()),
        plaintext: b"Not what the owner signed.",
    }];
    seal_reply(
        &target,
        &ReplyMessage {
            from: None,
            body: PartNo::new(1),
            parts: &parts,
        },
        Entropy::new(seed(&format!("other reply {}", suite_name(v.suite)))),
    )
    .unwrap()
    .envelope
}

/// A reply-shaped envelope with a `receipt` in its header, which S18
/// forbids: sealed as an ordinary message to the reply key.
pub fn reply_with_receipt(v: &ReplyVector) -> Vec<u8> {
    let secret =
        ReceiptSecret::derive(&ReceiptPhrase::from_canonical_bytes(v.phrase.as_bytes()).unwrap())
            .unwrap();
    let key = secret.reply_public_key(v.suite).unwrap();
    let parts = [MessagePart {
        kind: PartKind::Text,
        name: None,
        media: None,
        plaintext: REPLY_TEXT.as_bytes(),
    }];
    let message = Message {
        suite: v.suite,
        profile: ProfileId::Tip,
        receipt: Some(v.receipt_id.as_bytes().to_vec()),
        gate: None,
        sealed: None,
        msg_type: "reply/v1".into(),
        from: None,
        body: None,
        reply: None,
        parts: &parts,
    };
    let recipients = [RecipientPublicKey {
        kid: Kid::new(b"reply").unwrap(),
        public_key: &key.key,
    }];
    seal(
        &message,
        &recipients,
        Entropy::new(seed(&format!("shape {}", suite_name(v.suite)))),
    )
    .unwrap()
    .envelope
}

/// The signed reply with one bit of its Ed25519 signature flipped.
pub fn sig_flipped(v: &ReplyVector) -> Vec<u8> {
    let mut sig: OwnerSig = v.signed.sig.clone();
    let mut ed = sig.get(SigAlg::Ed25519).unwrap().clone();
    ed[0] ^= 1;
    sig.insert(SigAlg::Ed25519, ed);
    ReplyObject {
        envelope: v.signed.envelope.clone(),
        sig,
    }
    .encode()
    .unwrap()
}

/// The signature of the signed reply around another reply envelope.
pub fn wrong_envelope(v: &ReplyVector) -> Vec<u8> {
    ReplyObject {
        envelope: other_reply(v),
        sig: v.signed.sig.clone(),
    }
    .encode()
    .unwrap()
}

/// A receipt id other than the vector's: the S17 example's.
pub fn other_receipt_id() -> ReceiptId {
    ReceiptId::from_bytes(&unhex(S17_ID)).unwrap()
}

pub fn state_held() -> Vec<u8> {
    ReceiptState {
        status: ReceiptStatus::Held,
        reply: None,
    }
    .encode()
    .unwrap()
}

pub fn state_acknowledged(v: &ReplyVector) -> Vec<u8> {
    ReceiptState {
        status: ReceiptStatus::Acknowledged,
        reply: Some(v.signed.clone()),
    }
    .encode()
    .unwrap()
}

pub const SEED_NOTE: &str = "Informative, for this implementation only: every *_entropy is the 32 bytes nightside-core seeded its HMAC-DRBG with for that operation (spec/sealing.md S10 specifies no DRBG). owner_entropy gives the owner key (two draws: the Ed25519 seed, then the ML-DSA-87 seed), recipient_entropy the recipient key pair, message_entropy and reply_entropy the content key and the HPKE randomness of each sealing, sign_entropy the ML-DSA-87 rnd. Everything a second implementation needs to check the vector is given as bytes: the keys, the receipt id, the reply seed, the envelopes and the signed bytes.";

pub fn reply_json(v: &ReplyVector) -> String {
    let name = suite_name(v.suite);
    let mut j = String::from("{\n");
    writeln!(j, "  \"suite\": \"{name}\",").unwrap();
    writeln!(j, "  \"note\": {},", json_str(SEED_NOTE)).unwrap();
    writeln!(j, "  \"phrase\": {},", json_str(v.phrase)).unwrap();
    writeln!(j, "  \"receipt_id\": \"{}\",", hex(v.receipt_id.as_bytes())).unwrap();
    writeln!(
        j,
        "  \"receipt_id_text\": \"{}\",",
        v.receipt_id.to_base32()
    )
    .unwrap();
    writeln!(j, "  \"reply_seed\": \"{}\",", hex(&v.reply_seed)).unwrap();
    writeln!(j, "  \"reply_kid\": \"7265706c79\",").unwrap();
    writeln!(j, "  \"owner_entropy\": \"{}\",", hex(&owner_entropy())).unwrap();
    writeln!(
        j,
        "  \"owner_ed25519_public\": \"{}\",",
        hex(v.owner.public.get(SigAlg::Ed25519).unwrap())
    )
    .unwrap();
    writeln!(
        j,
        "  \"owner_ml_dsa_87_public\": \"{}\",",
        hex(v.owner.public.get(SigAlg::MlDsa87).unwrap())
    )
    .unwrap();
    writeln!(
        j,
        "  \"owner_ed25519_seed\": \"{}\",",
        hex(v.owner.private.ed25519_bytes())
    )
    .unwrap();
    writeln!(
        j,
        "  \"owner_ml_dsa_87_seed\": \"{}\",",
        hex(v.owner.private.ml_dsa_87_bytes())
    )
    .unwrap();
    writeln!(j, "  \"recipient_kid\": \"{}\",", hex(RECIPIENT_KID)).unwrap();
    writeln!(
        j,
        "  \"recipient_entropy\": \"{}\",",
        hex(&v.recipient_entropy)
    )
    .unwrap();
    writeln!(
        j,
        "  \"recipient_private\": \"{}\",",
        hex(&v.recipient_private)
    )
    .unwrap();
    writeln!(j, "  \"message_entropy\": \"{}\",", hex(&v.message_entropy)).unwrap();
    writeln!(j, "  \"message_text\": {},", json_str(MESSAGE_TEXT)).unwrap();
    writeln!(j, "  \"message_sha256\": \"{}\",", hex(&sha256(&v.message))).unwrap();
    writeln!(j, "  \"reply_entropy\": \"{}\",", hex(&v.reply_entropy)).unwrap();
    writeln!(j, "  \"reply_text\": {},", json_str(REPLY_TEXT)).unwrap();
    writeln!(j, "  \"reply_sha256\": \"{}\",", hex(&sha256(&v.reply))).unwrap();
    writeln!(j, "  \"reply_to_sign\": \"{}\",", hex(&v.to_sign)).unwrap();
    writeln!(j, "  \"sign_entropy\": \"{}\"", hex(&v.sign_entropy)).unwrap();
    j.push_str("}\n");
    j
}

/// One invalid reply vector.
pub struct InvalidReply {
    pub name: String,
    pub file: String,
    /// The receipt id to verify against, hex.
    pub receipt_id: ReceiptId,
    /// `verify` (verify_reply with the owner keys), or `open` (open_reply
    /// with the phrase).
    pub check: &'static str,
    pub expect: Error,
    pub reason: &'static str,
}

pub fn invalid_replies(v: &ReplyVector) -> Vec<InvalidReply> {
    let s = suite_name(v.suite);
    vec![
        InvalidReply {
            name: format!("{s}-sig-flipped"),
            file: format!("reply/invalid/{s}-sig-flipped.cbor"),
            receipt_id: v.receipt_id,
            check: "verify",
            expect: Error::SignatureInvalid,
            reason: "The signed reply with the lowest bit of the first byte of its Ed25519 signature flipped.",
        },
        InvalidReply {
            name: format!("{s}-wrong-envelope-hash"),
            file: format!("reply/invalid/{s}-wrong-envelope-hash.cbor"),
            receipt_id: v.receipt_id,
            check: "verify",
            expect: Error::SignatureInvalid,
            reason: "The owner signature of the signed reply around another reply envelope to the same reply key: SHA-256 of the envelope is not the one signed.",
        },
        InvalidReply {
            name: format!("{s}-wrong-receipt-id"),
            file: format!("reply/{s}/signed-reply.cbor"),
            receipt_id: other_receipt_id(),
            check: "verify",
            expect: Error::SignatureInvalid,
            reason: "The valid signed reply checked against another receipt id (the S17 example's): a drop cannot move a reply between receipts.",
        },
        InvalidReply {
            name: format!("{s}-reply-with-receipt"),
            file: format!("reply/invalid/{s}-reply-with-receipt.cbor"),
            receipt_id: v.receipt_id,
            check: "open",
            expect: Error::ReplyShape,
            reason: "A reply envelope (one wrap, kid reply, type reply/v1) whose header also sets receipt, which S18 forbids: refused before any cryptography.",
        },
    ]
}

pub fn reply_index_json(vectors: &[ReplyVector]) -> String {
    let mut j = String::from("{\n  \"valid\": [\n");
    for (i, v) in vectors.iter().enumerate() {
        let s = suite_name(v.suite);
        let comma = if i + 1 == vectors.len() { "" } else { "," };
        writeln!(
            j,
            "    {{\"name\": \"{s}\", \"suite\": \"{s}\", \"files\": {{\"vector\": \"reply/{s}/vector.json\", \"message\": \"reply/{s}/message.cbor\", \"reply\": \"reply/{s}/reply.cbor\", \"reply_to_sign\": \"reply/{s}/reply-to-sign.cbor\", \"signed_reply\": \"reply/{s}/signed-reply.cbor\", \"receipt_state_held\": \"reply/{s}/receipt-state-held.cbor\", \"receipt_state_acknowledged\": \"reply/{s}/receipt-state-acknowledged.cbor\"}}, \"description\": \"A tip sealed with a receipt to one recipient (kid 6b31), the owner's reply to it (S18), its reply-to-sign bytes (S19), the signed reply object (decision 41), and the receipt-state bodies of H32 without and with the reply. The sender opens the reply with the phrase alone after verifying the signature.\"}}{comma}"
        )
        .unwrap();
    }
    j.push_str("  ],\n  \"invalid\": [\n");
    let all: Vec<InvalidReply> = vectors.iter().flat_map(invalid_replies).collect();
    for (i, d) in all.iter().enumerate() {
        let comma = if i + 1 == all.len() { "" } else { "," };
        writeln!(
            j,
            "    {{\"name\": {}, \"file\": {}, \"receipt_id\": \"{}\", \"check\": \"{}\", \"expect\": \"{:?}\", \"reason\": {}}}{comma}",
            json_str(&d.name),
            json_str(&d.file),
            hex(d.receipt_id.as_bytes()),
            d.check,
            d.expect,
            json_str(d.reason)
        )
        .unwrap();
    }
    j.push_str("  ]\n}\n");
    j
}

pub fn reply_files() -> Vec<(String, Vec<u8>)> {
    let vectors: Vec<ReplyVector> = SUITES.iter().map(|&s| build_reply(s)).collect();
    let mut files = Vec::new();
    for v in &vectors {
        let s = suite_name(v.suite);
        files.push((format!("{s}/vector.json"), reply_json(v).into_bytes()));
        files.push((format!("{s}/message.cbor"), v.message.clone()));
        files.push((format!("{s}/reply.cbor"), v.reply.clone()));
        files.push((format!("{s}/reply-to-sign.cbor"), v.to_sign.clone()));
        files.push((format!("{s}/signed-reply.cbor"), v.signed.encode().unwrap()));
        files.push((format!("{s}/receipt-state-held.cbor"), state_held()));
        files.push((
            format!("{s}/receipt-state-acknowledged.cbor"),
            state_acknowledged(v),
        ));
        files.push((format!("invalid/{s}-sig-flipped.cbor"), sig_flipped(v)));
        files.push((
            format!("invalid/{s}-wrong-envelope-hash.cbor"),
            wrong_envelope(v),
        ));
        files.push((
            format!("invalid/{s}-reply-with-receipt.cbor"),
            reply_with_receipt(v),
        ));
    }
    files.push(("index.json".into(), reply_index_json(&vectors).into_bytes()));
    files.sort();
    files
}
