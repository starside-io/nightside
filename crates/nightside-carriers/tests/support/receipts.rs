// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The receipt vectors of test-vectors/v1/http/receipts/ (spec/carriers/http.md
//! H32 to H35): receipts filed at commit by each way a message arrives,
//! `GET {addr}/receipts/{token}` held, acknowledged, with a reply, and every
//! miss, `POST {addr}/replies/{receipt-id}` and its checks in order, and a
//! drop with receipts off, each a scenario of requests to one fresh drop.
//!
//! The scenarios use the step format of the upload vectors (uploads.rs).
//! Their message is reply/xwing/message.cbor, a tip sealed with a receipt
//! (recipient kid `6b31`, which every descriptor here lists), and its
//! token comes from the phrase in reply/xwing/vector.json. The replies are
//! the reply envelopes of reply/xwing/ and reply/mlkem1024-p384/ (both
//! answer the same receipt id: the two vectors share their phrase), signed
//! here again with the owner key of signed/minimal, the owner of every
//! descriptor here; reply/xwing/signed-reply.cbor, signed by the reply
//! vectors' own owner, is the reply whose signature does not verify.
//! Every expected answer is built here from the wire objects themselves.

use std::fmt::Write as _;
use std::sync::OnceLock;
use std::vec::Vec;

use nightside_carriers::http::page::result_page;
use nightside_carriers::http::{Ack, Cursor, ErrorCode, Inbox, InboxEntry, next_cursor};
use nightside_core::{
    Entropy, Envelope, EnvelopeId, OwnerSig, ProfileId, ReceiptId, ReceiptPhrase, ReceiptSecret,
    ReceiptState, ReceiptStatus, ReplyObject, RequestParts, SigAlg, owner_request,
    reply_signing_bytes, sign_owner_request, sign_reply,
};

use super::noscript::{FORM_CONTENT_TYPE, Form};
use super::uploads::{
    Body, H0, Kind, Message, REPLY_MESSAGE, Req, Step, T0, commit, open, opt, pieces, post_message,
    put_all, req,
};
use super::{ADDR, hex, json_str, owner, raw_sign, read_v1, seed, sha256};

const CBOR: Option<&str> = Some("application/cbor");
const D: &str = "http/descriptors/drop.cbor";
const D_MLKEM: &str = "http/descriptors/drop-mlkem-only.cbor";

/// The message of every scenario: a tip with a receipt.
pub const R: Message = Message::File(REPLY_MESSAGE);

/// The same receipt sealed in an `mlkem1024-p384` tip.
const R_MLKEM: &str = "reply/mlkem1024-p384/message.cbor";

/// When a `contact` message committed in H0 expires on drop.cbor (ttl
/// 86,400): H0 + 3,600 + 86,400 (H11).
pub const EXP_CONTACT: u64 = H0 + 3_600 + 86_400;

// ---- inputs ----

/// The string value of `"key": "value"` in a JSON file.
fn field<'t>(text: &'t str, key: &str) -> &'t str {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).unwrap_or_else(|| panic!("no {key}")) + needle.len();
    let len = text[start..].find('"').unwrap();
    &text[start..start + len]
}

/// What the scenarios are built from, once.
pub struct Inputs {
    /// The receipt token, in its text form (H3).
    pub token: String,
    /// The receipt id of the message.
    pub id: ReceiptId,
    /// The envelope of R with `profile` contact: the same receipt id, a
    /// profile that does not archive (drop.cbor).
    pub contact: Vec<u8>,
    /// The envelope of R with a receipt of 31 bytes, its first 31.
    pub short: Vec<u8>,
    /// The envelope of R_MLKEM.
    pub mlkem: Vec<u8>,
    /// reply/xwing/reply.cbor signed by the owner: the reply that passes.
    pub reply: Vec<u8>,
    /// reply/mlkem1024-p384/reply.cbor signed by the owner: another valid
    /// reply to the same receipt.
    pub other: Vec<u8>,
    /// reply/xwing/signed-reply.cbor: signed by another owner.
    pub foreign: Vec<u8>,
    /// A reply whose envelope sets `receipt`, signed by the owner.
    pub with_receipt: Vec<u8>,
    /// A reply whose envelope is sealed/xwing-one-recipient (kid `k1`),
    /// signed by the owner.
    pub wrong_kid: Vec<u8>,
    /// A reply whose last chunk is one byte short, signed by the owner.
    pub bad_layout: Vec<u8>,
}

/// R's envelope re-encoded with `edit` applied to its header.
fn edited(edit: impl FnOnce(&mut nightside_core::Header)) -> Vec<u8> {
    let bytes = &pieces(R).envelope;
    let envelope = Envelope::decode(bytes).unwrap();
    let mut header = envelope.header().clone();
    edit(&mut header);
    Envelope::new(header, envelope.parts().to_vec())
        .unwrap()
        .encode()
        .unwrap()
}

/// A `reply` object around `envelope`, signed by the owner over
/// `reply-to-sign` with raw signatures, for envelopes `sign_reply` refuses.
fn raw_reply(id: &ReceiptId, envelope: &[u8], label: &str) -> Vec<u8> {
    let to_sign = reply_signing_bytes(id, &nightside_core::Sha256(sha256(envelope))).unwrap();
    let (ed, ml) = raw_sign(&owner().private, &to_sign, b"", seed(label));
    let sig: OwnerSig = [(SigAlg::Ed25519, ed), (SigAlg::MlDsa87, ml)]
        .into_iter()
        .collect();
    ReplyObject {
        envelope: envelope.to_vec(),
        sig,
    }
    .encode()
    .unwrap()
}

fn signed(id: &ReceiptId, envelope: &[u8], label: &str) -> Vec<u8> {
    sign_reply(&owner().private, id, envelope, Entropy::new(seed(label)))
        .unwrap()
        .encode()
        .unwrap()
}

fn build() -> Inputs {
    let vector = String::from_utf8(read_v1("reply/xwing/vector.json")).unwrap();
    let phrase = ReceiptPhrase::from_canonical_bytes(field(&vector, "phrase").as_bytes()).unwrap();
    let secret = ReceiptSecret::derive(&phrase).unwrap();
    let token = secret.token().unwrap();
    let id = token.receipt_id().unwrap();
    assert_eq!(hex(id.as_bytes()), field(&vector, "receipt_id"));
    assert_eq!(ReceiptId::from_header(&pieces(R).decoded()), Some(id));
    let reply_x = read_v1("reply/xwing/reply.cbor");
    let reply_m = read_v1("reply/mlkem1024-p384/reply.cbor");
    let short_layout = {
        let envelope = Envelope::decode(&reply_x).unwrap();
        let mut parts: Vec<Vec<&[u8]>> = envelope.parts().to_vec();
        let last = parts.last_mut().unwrap().last_mut().unwrap();
        *last = &last[..last.len() - 1];
        Envelope::new(envelope.header().clone(), parts)
            .unwrap()
            .encode()
            .unwrap()
    };
    let with_receipt_env = read_v1("reply/invalid/xwing-reply-with-receipt.cbor");
    Inputs {
        token: token.to_base32(),
        id,
        contact: edited(|h| h.profile = ProfileId::Contact),
        short: edited(|h| {
            let r = h.receipt.clone().unwrap();
            h.receipt = Some(r[..31].to_vec());
        }),
        mlkem: read_v1(R_MLKEM),
        reply: signed(&id, &reply_x, "nightside http receipt vector reply xwing"),
        other: signed(
            &id,
            &reply_m,
            "nightside http receipt vector reply mlkem1024-p384",
        ),
        foreign: read_v1("reply/xwing/signed-reply.cbor"),
        with_receipt: raw_reply(
            &id,
            &with_receipt_env,
            "nightside http receipt vector reply with receipt",
        ),
        wrong_kid: raw_reply(
            &id,
            &read_v1("sealed/xwing-one-recipient.cbor"),
            "nightside http receipt vector reply wrong kid",
        ),
        bad_layout: raw_reply(
            &id,
            &short_layout,
            "nightside http receipt vector reply bad layout",
        ),
    }
}

/// The inputs, built once.
pub fn inputs() -> &'static Inputs {
    static I: OnceLock<Inputs> = OnceLock::new();
    I.get_or_init(build)
}

// ---- requests ----

/// `POST /v1/messages` with these envelope bytes.
fn post_bytes(envelope: &[u8]) -> Req {
    req("POST", "/v1/messages".into())
        .ct(CBOR)
        .body(Body::Hex(envelope.to_vec()))
}

/// `GET /v1/receipts/{token}`.
fn get_receipt(token: &str) -> Req {
    req("GET", format!("/v1/receipts/{token}"))
}

/// `GET /v1/receipts/{token}` with the scenario's token, answered 200 with
/// this state.
fn receipt_is(status: ReceiptStatus, reply: Option<&[u8]>) -> Req {
    let state = ReceiptState {
        status,
        reply: reply.map(|r| ReplyObject::decode(r).unwrap()),
    };
    get_receipt(&inputs().token).ok(200, Body::Hex(state.encode().unwrap()))
}

/// `GET /v1/receipts/{token}` with the scenario's token, answered 404.
fn receipt_unknown() -> Req {
    get_receipt(&inputs().token).fails(ErrorCode::NotFound)
}

/// `POST /v1/replies/{id}` with `body`, signed.
fn post_reply_at(id: &str, body: &[u8]) -> Req {
    req("POST", format!("/v1/replies/{id}"))
        .ct(CBOR)
        .signed()
        .body(Body::Hex(body.to_vec()))
}

/// `POST /v1/replies/{id}` for the scenario's receipt, signed.
fn post_reply(body: &[u8]) -> Req {
    post_reply_at(&inputs().id.to_base32(), body)
}

/// `POST /v1/inbox/ack` of these envelope ids, signed.
fn ack_ids(envelopes: &[&[u8]]) -> Req {
    let ids = envelopes
        .iter()
        .map(|e| {
            EnvelopeId::from_header_bytes(Envelope::decode(e).unwrap().header_bytes())
                .unwrap()
                .0
        })
        .collect();
    req("POST", "/v1/inbox/ack".into())
        .ct(CBOR)
        .signed()
        .body(Body::Hex(Ack(ids).encode().unwrap()))
}

/// `GET /v1/inbox`, signed, listing these envelopes committed in `hour`.
fn inbox_of(envelopes: &[(&[u8], u64)], now: u64) -> Req {
    let mut list: Vec<InboxEntry> = envelopes
        .iter()
        .map(|&(e, hour)| InboxEntry {
            id: EnvelopeId::from_header_bytes(Envelope::decode(e).unwrap().header_bytes())
                .unwrap()
                .0,
            size: e.len() as u64,
            time: hour,
        })
        .collect();
    list.sort_by_key(|e| (e.time, e.id));
    let last = list.last().map(|e| (e.time, e.id));
    let body = Inbox {
        entries: list,
        next: next_cursor(None::<&Cursor>, last, false, now).encode(),
        more: false,
    }
    .encode()
    .unwrap();
    req("GET", "/v1/inbox".into())
        .signed()
        .ok(200, Body::Hex(body))
}

/// A preflight on `target`, answered 204 with the methods of H15.
fn preflight(target: String) -> Req {
    let mut r = req("OPTIONS", target);
    r.methods = Some("GET, POST, PUT");
    r
}

/// A no-script post of R by `form`, answered with the success page.
fn post_form(form: Form) -> Req {
    req("POST", format!("/v1{}", form.endpoint()))
        .ct(Some(FORM_CONTENT_TYPE))
        .body(Body::Hex(form.body(&pieces(R).envelope)))
        .ok(200, Body::Hex(result_page(None, "/v1").into_bytes()))
}

// ---- scenarios ----

/// One scenario: a fresh drop, its options, and its steps.
pub struct ReceiptDef {
    pub name: &'static str,
    pub descriptor: &'static str,
    pub message: Message,
    /// Whether the drop offers receipts.
    pub receipts: bool,
    /// Whether the drop offers the no-script paths.
    pub no_script: bool,
    pub description: &'static str,
    pub steps: Vec<Step>,
}

fn def(
    name: &'static str,
    descriptor: &'static str,
    description: &'static str,
    steps: Vec<Step>,
) -> ReceiptDef {
    ReceiptDef {
        name,
        descriptor,
        message: R,
        receipts: true,
        no_script: false,
        description,
        steps,
    }
}

/// Every scenario, sorted by name.
#[allow(clippy::too_many_lines)]
pub fn receipt_defs() -> Vec<ReceiptDef> {
    use ErrorCode as E;
    use ReceiptStatus::{Acknowledged, Held};
    let i = inputs();
    let r = pieces(R).envelope.as_slice();
    let c = i.contact.as_slice();
    let token = i.token.as_str();
    let id_text = i.id.to_base32();
    let mut defs = Vec::new();

    // ---- filing, by each way a message arrives ----
    defs.push(def(
        "held",
        D,
        "POST /v1/messages of a tip whose header has a 32-byte receipt files it (H32): GET /v1/receipts/{token} answers held, before and after the owner lists the message, and the inbox lists it (H34: the receipt is filed before the index entry).",
        vec![
            receipt_unknown().at(T0),
            post_message(R).at(T0),
            receipt_is(Held, None).at(T0),
            super::uploads::inbox(&[(R, H0)], T0).at(T0),
            receipt_is(Held, None).at(T0 + 1),
        ],
    ));
    let mut paste = def(
        "filed-by-paste",
        D,
        "A message posted as an armor block to POST /v1/paste (H18) files its receipt as POST /v1/messages does; the answer is the same success page as without a receipt (decision 71).",
        vec![post_form(Form::Armor).at(T0), receipt_is(Held, None).at(T0)],
    );
    paste.no_script = true;
    defs.push(paste);
    let mut file = def(
        "filed-by-file",
        D,
        "A message posted as a .nightside file to POST /v1/file (H18) files its receipt.",
        vec![
            post_form(Form::FileBinary).at(T0),
            receipt_is(Held, None).at(T0),
        ],
    );
    file.no_script = true;
    defs.push(file);
    let mut upload = vec![
        open(R)
            .ok(200, super::uploads::state(R, &[], H0 + 90_000))
            .at(T0),
    ];
    upload.extend(put_all(R, T0));
    upload.push(receipt_unknown().at(T0));
    upload.push(commit(R).at(T0));
    upload.push(receipt_is(Held, None).at(T0));
    defs.push(def(
        "filed-by-upload",
        D,
        "An upload files its receipt at its commit (H26 step 10), not at its open: before the commit the receipt is unknown.",
        upload,
    ));
    defs.push(def(
        "short-receipt",
        D,
        "A message whose header has a receipt of 31 bytes (its first 31) is taken and listed as before, and files nothing (decision 68): the token of the full receipt id finds nothing.",
        vec![
            post_bytes(&i.short).at(T0),
            inbox_of(&[(&i.short, H0)], T0).at(T0),
            receipt_unknown().at(T0),
        ],
    ));
    defs.push(def(
        "duplicate",
        D,
        "A repeat of a message files nothing new (H32): a contact message posted, posted again, acknowledged (deleted), then posted once more and committed as new; its receipt stays acknowledged throughout from the ack on.",
        vec![
            post_bytes(c).at(T0),
            post_bytes(c).at(T0),
            receipt_is(Held, None).at(T0),
            ack_ids(&[c]).at(T0),
            receipt_is(Acknowledged, None).at(T0),
            inbox_of(&[], T0).at(T0),
            post_bytes(c).at(T0),
            inbox_of(&[(c, H0)], T0).at(T0),
            receipt_is(Acknowledged, None).at(T0),
        ],
    ));
    defs.push(def(
        "first-kept",
        D,
        "Two messages with the same receipt id: the first filed stays, with its expiry, and the later message has no receipt of its own (decision 68). The contact message (expires 1796986800) is posted before the tip (expires much later): at the contact's expiry the receipt is gone while the tip is still listed.",
        vec![
            post_bytes(c).at(T0),
            post_message(R).at(T0),
            receipt_is(Held, None).at(EXP_CONTACT - 1),
            receipt_unknown().at(EXP_CONTACT),
            inbox_of(&[(r, H0)], EXP_CONTACT).at(EXP_CONTACT),
        ],
    ));

    // ---- status ----
    defs.push(def(
        "acknowledged",
        D,
        "An ack marks the receipt acknowledged before it deletes the message (H10, H34): a contact message, which drop.cbor does not archive, is gone from the inbox and its receipt reads acknowledged.",
        vec![
            post_bytes(c).at(T0),
            ack_ids(&[c]).at(T0),
            receipt_is(Acknowledged, None).at(T0),
            inbox_of(&[], T0).at(T0),
            ack_ids(&[c]).at(T0 + 1),
            receipt_is(Acknowledged, None).at(T0 + 1),
        ],
    ));
    defs.push(def(
        "acknowledged-archive",
        D,
        "An ack of a tip, which drop.cbor archives, changes nothing about the message (H11), and still marks its receipt acknowledged.",
        vec![
            post_message(R).at(T0),
            ack_ids(&[r]).at(T0),
            receipt_is(Acknowledged, None).at(T0),
            super::uploads::inbox(&[(R, H0)], T0).at(T0),
        ],
    ));
    defs.push(def(
        "expired",
        D,
        "A receipt lasts until its message's expiry, ack or not (decision 72): a contact message committed in hour 1796896800 expires at 1796986800, and its receipt, acknowledged and answered, with it.",
        vec![
            post_bytes(c).at(T0),
            post_reply(&i.reply).at(T0),
            ack_ids(&[c]).at(T0),
            receipt_is(Acknowledged, Some(&i.reply)).at(EXP_CONTACT - 1),
            receipt_unknown().at(EXP_CONTACT),
            post_reply(&i.reply).fails(E::NotFound).at(EXP_CONTACT),
        ],
    ));

    // ---- replies ----
    defs.push(def(
        "reply",
        D,
        "The owner posts one signed reply (H33): 204, and the receipt carries it, held then acknowledged. The same bytes again get 204; another valid reply gets 409 conflict and changes nothing (decision 74). A reply after the ack, when the drop no longer holds the message, is taken too (decision 73).",
        vec![
            post_bytes(c).at(T0),
            post_reply(&i.reply).at(T0),
            receipt_is(Held, Some(&i.reply)).at(T0),
            post_reply(&i.reply).at(T0),
            post_reply(&i.other).fails(E::Conflict).at(T0),
            ack_ids(&[c]).at(T0),
            receipt_is(Acknowledged, Some(&i.reply)).at(T0),
            post_reply(&i.reply).at(T0 + 1),
            post_reply(&i.other).fails(E::Conflict).at(T0 + 1),
            receipt_is(Acknowledged, Some(&i.reply)).at(T0 + 1),
        ],
    ));
    defs.push(def(
        "reply-after-ack",
        D,
        "A reply posted after the ack has deleted the message: the receipt is still filed, so it is taken (decision 73).",
        vec![
            post_bytes(c).at(T0),
            ack_ids(&[c]).at(T0),
            post_reply(&i.other).at(T0),
            receipt_is(Acknowledged, Some(&i.other)).at(T0),
        ],
    ));
    let over = Body::Fill(0xa5, 262_144 + 8_192 + 1);
    let unknown_id = ReceiptId(sha256(b"nightside http receipt vector unknown receipt id"));
    defs.push(def(
        "reply-rejects",
        D,
        "Each request fails one check of H33 and gets its answer, in the order of H33, owner authentication first: unsigned (401, even over the cap and with a malformed id), media type, the body cap C + 8,192 (270,336 here), an unknown or malformed receipt id (404, before the body is decoded), a body that does not decode, a reply envelope with a receipt field (400), one with another kid (422 recipient), one with a short chunk (422 layout), a reply signed by another owner (400), a query, another method, a preflight. Then the valid reply is still taken.",
        vec![
            post_message(R).at(T0),
            {
                let mut r = req("POST", format!("/v1/replies/{id_text}"))
                    .ct(CBOR)
                    .body(Body::Hex(i.reply.clone()))
                    .fails(E::Auth);
                r.owner = false;
                r.at(T0)
            },
            {
                let mut r = req("POST", "/v1/replies/nope".into())
                    .ct(Some("text/plain"))
                    .body(over.clone())
                    .fails(E::Auth);
                r.owner = false;
                r.at(T0)
            },
            post_reply(&i.reply)
                .ct(Some("text/plain"))
                .fails(E::MediaType)
                .at(T0),
            post_reply_at(&id_text, &[])
                .body(over.clone())
                .ct(Some("application/json"))
                .fails(E::MediaType)
                .at(T0),
            post_reply_at(&id_text, &[])
                .body(over)
                .fails(E::TooLarge)
                .at(T0),
            post_reply_at(&unknown_id.to_base32(), b"\xa1")
                .fails(E::NotFound)
                .at(T0),
            post_reply_at(&id_text.to_ascii_uppercase(), &i.reply)
                .fails(E::NotFound)
                .at(T0),
            post_reply_at("not-a-receipt-id", &i.reply)
                .fails(E::NotFound)
                .at(T0),
            post_reply(b"\xa1").fails(E::Malformed).at(T0),
            post_reply(&i.reply[..i.reply.len() - 1])
                .fails(E::Malformed)
                .at(T0),
            post_reply(&i.with_receipt).fails(E::Malformed).at(T0),
            post_reply(&i.wrong_kid).fails(E::Recipient).at(T0),
            post_reply(&i.bad_layout).fails(E::Layout).at(T0),
            post_reply(&i.foreign).fails(E::Malformed).at(T0),
            post_reply_at(&format!("{id_text}?x=1"), &i.reply)
                .fails(E::Malformed)
                .at(T0),
            req("GET", format!("/v1/replies/{id_text}"))
                .fails(E::Method)
                .allow("POST, OPTIONS")
                .at(T0),
            preflight(format!("/v1/replies/{id_text}")).at(T0),
            receipt_is(Held, None).at(T0),
            post_reply(&i.reply).at(T0),
            receipt_is(Held, Some(&i.reply)).at(T0),
        ],
    ));
    let mlkem = vec![
        post_bytes(&i.mlkem).at(T0),
        receipt_is(Held, None).at(T0),
        post_reply(&i.reply).fails(E::Suite).at(T0),
        post_reply(&i.other).at(T0),
        receipt_is(Held, Some(&i.other)).at(T0),
    ];
    defs.push(def(
        "reply-suite",
        D_MLKEM,
        "On a drop whose descriptor lists mlkem1024-p384 only, the mlkem1024-p384 tip with the same receipt files it; an xwing reply gets 422 suite (H33 step 5), the mlkem1024-p384 reply is taken.",
        mlkem,
    ));

    // ---- asking ----
    let s17_token = "klhr3mus5vzgccwocxknidoeyu24vuirbzgxl4ledl6yqublvf5a";
    let not_base32 = "!".repeat(52);
    defs.push(def(
        "receipt-misses",
        D,
        "Every miss is 404 not-found, the same body for each (decision 69): a token never filed (the S17 example's), the receipt id in place of the token, the token in upper case, one character short, one too long, 52 characters outside the alphabet. A query or a body is 400, another method 405, a preflight 204; the token itself still answers.",
        vec![
            post_message(R).at(T0),
            get_receipt(s17_token).fails(E::NotFound).at(T0),
            get_receipt(&id_text).fails(E::NotFound).at(T0),
            get_receipt(&token.to_ascii_uppercase())
                .fails(E::NotFound)
                .at(T0),
            get_receipt(&token[..51]).fails(E::NotFound).at(T0),
            get_receipt(&format!("{token}a")).fails(E::NotFound).at(T0),
            get_receipt(&not_base32).fails(E::NotFound).at(T0),
            get_receipt(&format!("{token}?x=1"))
                .fails(E::Malformed)
                .at(T0),
            req("POST", format!("/v1/receipts/{token}"))
                .ct(CBOR)
                .body(Body::Hex(vec![0xa0]))
                .fails(E::Method)
                .allow("GET, OPTIONS")
                .at(T0),
            preflight(format!("/v1/receipts/{token}")).at(T0),
            receipt_is(Held, None).at(T0),
        ],
    ));

    // ---- off ----
    let mut off = def(
        "receipts-off",
        D,
        "A drop with receipts off takes the message as before and files nothing; GET /v1/receipts/{token}, POST /v1/replies/{receipt-id} (signed) and their preflights are 404, as on a drop before 0.4 (decision 68).",
        vec![
            post_message(R).at(T0),
            receipt_unknown().at(T0),
            post_reply(&i.reply).fails(E::NotFound).at(T0),
            req("OPTIONS", format!("/v1/receipts/{token}"))
                .fails(E::NotFound)
                .at(T0),
            req("OPTIONS", format!("/v1/replies/{id_text}"))
                .fails(E::NotFound)
                .at(T0),
            ack_ids(&[r]).at(T0),
            receipt_unknown().at(T0),
        ],
    );
    off.receipts = false;
    defs.push(off);

    defs.sort_by_key(|d| d.name);
    defs
}

// ---- JSON ----

/// The signed `Authorization` of a request, at `now`, with entropy from
/// the scenario name and step number.
pub fn authorization(name: &str, step: usize, r: &Req, now: u64, message: Message) -> String {
    let target = r.target.strip_prefix("/v1").unwrap();
    let body = r.body.bytes(message);
    let parts = RequestParts {
        addr: ADDR,
        method: r.method,
        target,
        body: nightside_core::Sha256(sha256(&body)),
    };
    let entropy = Entropy::new(seed(&format!(
        "nightside http receipt vector {name} step {step}"
    )));
    let auth = sign_owner_request(&owner().private, &parts, now, entropy).unwrap();
    owner_request::authorization_value(&auth).unwrap()
}

/// The JSON file of one scenario.
pub fn receipt_json(d: &ReceiptDef) -> String {
    let mut out = String::from("{\n");
    writeln!(out, "  \"name\": {},", json_str(d.name)).unwrap();
    writeln!(out, "  \"descriptor\": {},", json_str(d.descriptor)).unwrap();
    writeln!(out, "  \"message\": {},", d.message.json()).unwrap();
    writeln!(out, "  \"token\": {},", json_str(&inputs().token)).unwrap();
    writeln!(
        out,
        "  \"receipt_id\": \"{}\",",
        hex(inputs().id.as_bytes())
    )
    .unwrap();
    writeln!(out, "  \"receipts\": {},", d.receipts).unwrap();
    writeln!(out, "  \"no_script\": {},", d.no_script).unwrap();
    writeln!(out, "  \"description\": {},", json_str(d.description)).unwrap();
    out.push_str("  \"steps\": [\n");
    for (i, step) in d.steps.iter().enumerate() {
        let Kind::Request(r) = &step.kind else {
            panic!("{}: a receipt scenario has requests only", d.name);
        };
        let auth = r
            .owner
            .then(|| authorization(d.name, i, r, step.now, d.message));
        let line = format!(
            "{{\"now\": {}, \"method\": {}, \"target\": {}, \"content_type\": {}, \"range\": {}, \"authorization\": {}, \"body\": {}, \"status\": {}, \"code\": {}, \"allow\": {}, \"methods\": {}, \"response\": {}}}",
            step.now,
            json_str(r.method),
            json_str(&r.target),
            opt(r.content_type),
            opt(r.range),
            opt(auth.as_deref()),
            r.body.json(),
            r.status,
            opt(r.code.map(ErrorCode::name)),
            opt(r.allow),
            opt(r.methods),
            r.response.json(),
        );
        writeln!(
            out,
            "    {line}{}",
            if i + 1 < d.steps.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ]\n}\n");
    out
}

/// The `receipts` list of index.json, with its trailing comma: it goes
/// after the `uploads` list, so every existing line stays as it was.
pub fn index_list() -> String {
    let mut out = String::from("  \"receipts\": [\n");
    let defs = receipt_defs();
    for (i, d) in defs.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"descriptor\": {}, \"description\": {}}}{}",
            json_str(d.name),
            json_str(&format!("receipts/{}.json", d.name)),
            json_str(d.descriptor),
            json_str(d.description),
            if i + 1 < defs.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n");
    out
}

/// Every file of the receipt vectors.
pub fn files() -> Vec<(String, Vec<u8>)> {
    receipt_defs()
        .iter()
        .map(|d| {
            (
                format!("receipts/{}.json", d.name),
                receipt_json(d).into_bytes(),
            )
        })
        .collect()
}
