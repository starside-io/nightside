// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Receipts and replies end to end (spec/sealing.md S17 to S19): a
//! message sealed with a receipt opens exactly as before for the 0.3
//! opener, the streaming sealer gives the same bytes, a 0.4 opener handles
//! a message without a receipt, and the reply round trip with its checks.

#![cfg(all(feature = "seal", feature = "open"))]

use std::fs;
use std::path::PathBuf;

use nightside_core::{
    ChunkSlot, Entropy, Envelope, Error, Header, HpkePublic, Kid, Message, MessagePart,
    OwnerKeyPair, PartKind, PartNo, PartSpec, PrivateKey, ProfileId, ReceiptId, ReceiptPhrase,
    ReceiptSecret, RecipientKey, RecipientPublicKey, ReplyMessage, ReplyTarget, Sealer,
    StreamMessage, SuiteId, check_reply_header, generate_key_pair, generate_owner_keys, open,
    open_reply, open_verified_reply, seal, seal_reply, seal_with_receipt, sign_reply, verify_reply,
};

const PHRASE: &str = "abacus drop-down felt-tip t-shirt yo-yo zoom abdomen zone unwrapped wrath";

fn secret(text: &str) -> ReceiptSecret {
    ReceiptSecret::derive(&ReceiptPhrase::from_canonical_bytes(text.as_bytes()).unwrap()).unwrap()
}

fn text_part(text: &'static str) -> MessagePart<'static> {
    MessagePart {
        kind: PartKind::Text,
        name: None,
        media: Some("text/plain".into()),
        plaintext: text.as_bytes(),
    }
}

fn message<'a>(suite: SuiteId, profile: ProfileId, parts: &'a [MessagePart<'a>]) -> Message<'a> {
    Message {
        suite,
        profile,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "tip/v1".into(),
        from: Some("a reader".into()),
        body: PartNo::new(1),
        reply: None,
        parts,
    }
}

struct Owner {
    kid: Kid,
    pair: nightside_core::KeyPair,
}

fn owner(suite: SuiteId) -> Owner {
    Owner {
        kid: Kid::new(b"k1").unwrap(),
        pair: generate_key_pair(suite, Entropy::new([suite.to_wire() as u8; 32])).unwrap(),
    }
}

impl Owner {
    fn recipients(&self) -> [RecipientPublicKey<'_>; 1] {
        [RecipientPublicKey {
            kid: self.kid.clone(),
            public_key: &self.pair.public_key,
        }]
    }
    fn keys(&self) -> [RecipientKey<'_>; 1] {
        [RecipientKey {
            kid: self.kid.clone(),
            private_key: &self.pair.private_key,
        }]
    }
}

/// `seal_with_receipt` is `seal` with the two fields set: the same bytes,
/// and the existing (0.3) opener opens it as any message, with the reply
/// key in its manifest and the receipt id in its header.
#[test]
fn receipt_message_opens_as_before() {
    let s = secret(PHRASE);
    for suite in [SuiteId::MlKem1024P384, SuiteId::XWing] {
        let o = owner(suite);
        let parts = [text_part("hello")];
        let msg = message(suite, ProfileId::Tip, &parts);
        let with = seal_with_receipt(&msg, &o.recipients(), &s, Entropy::new([1; 32])).unwrap();
        let mut by_hand = msg.clone();
        by_hand.receipt = Some(s.receipt_id().unwrap().as_bytes().to_vec());
        by_hand.reply = Some(s.reply_public_key(suite).unwrap());
        let plain = seal(&by_hand, &o.recipients(), Entropy::new([1; 32])).unwrap();
        assert_eq!(with, plain);

        let opened = open(&with.envelope, &o.keys()).unwrap();
        assert_eq!(opened.envelope_id(), &with.envelope_id);
        assert_eq!(opened.header().receipt.as_ref().map(Vec::len), Some(32));
        assert_eq!(
            ReceiptId::from_header(opened.header()),
            Some(s.receipt_id().unwrap())
        );
        assert_eq!(
            opened.manifest().reply,
            Some(s.reply_public_key(suite).unwrap())
        );
        assert_eq!(opened.open_part(PartNo::new(1).unwrap()).unwrap(), b"hello");
        // Without the receipt the rest of the message is the same.
        let without = seal(&msg, &o.recipients(), Entropy::new([1; 32])).unwrap();
        let a = open(&without.envelope, &o.keys()).unwrap();
        assert_eq!(a.manifest().parts, opened.manifest().parts);
        assert_eq!(a.manifest().from, opened.manifest().from);
        assert_eq!(a.header().sizes, opened.header().sizes);
    }
}

fn feed(mut sealer: Sealer, plaintexts: &[&[u8]]) -> Vec<u8> {
    let header_bytes = sealer.header_bytes().to_vec();
    let mut parts: Vec<Vec<Vec<u8>>> = vec![Vec::new(); plaintexts.len()];
    let mut offsets = vec![0usize; plaintexts.len()];
    while let Some(ChunkSlot { part, data_len, .. }) = sealer.next_chunk() {
        let n = part.get() as usize - 1;
        let data = &plaintexts[n][offsets[n]..offsets[n] + data_len];
        offsets[n] += data_len;
        parts[n].push(sealer.seal_chunk(data).unwrap().chunk);
    }
    let mut all = vec![sealer.finish().unwrap()];
    all.extend(parts);
    let borrowed = all
        .iter()
        .map(|p| p.iter().map(Vec::as_slice).collect())
        .collect();
    Envelope::new(Header::decode(&header_bytes).unwrap(), borrowed)
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn streaming_sealer_with_receipt_gives_the_same_bytes() {
    let s = secret(PHRASE);
    let o = owner(SuiteId::XWing);
    let parts = [text_part("streamed text")];
    let msg = message(SuiteId::XWing, ProfileId::Contact, &parts);
    let whole = seal_with_receipt(&msg, &o.recipients(), &s, Entropy::new([4; 32])).unwrap();
    let specs = [PartSpec {
        kind: PartKind::Text,
        name: None,
        media: Some("text/plain".into()),
        size: 13,
    }];
    let stream = StreamMessage {
        suite: msg.suite,
        profile: msg.profile,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: msg.msg_type.clone(),
        from: msg.from.clone(),
        body: msg.body,
        reply: None,
        parts: &specs,
    };
    let sealer =
        Sealer::new_with_receipt(&stream, &o.recipients(), &s, Entropy::new([4; 32])).unwrap();
    assert_eq!(sealer.envelope_id(), &whole.envelope_id);
    assert_eq!(feed(sealer, &[b"streamed text"]), whole.envelope);

    let mut set = stream.clone();
    set.receipt = Some(vec![1; 32]);
    assert_eq!(
        Sealer::new_with_receipt(&set, &o.recipients(), &s, Entropy::new([4; 32])).err(),
        Some(Error::ReceiptNotAllowed)
    );
}

#[test]
fn receipt_refused_where_s18_forbids() {
    let s = secret(PHRASE);
    let o = owner(SuiteId::XWing);
    let parts = [text_part("x")];
    for profile in [
        ProfileId::Secret,
        ProfileId::File,
        ProfileId::Report,
        ProfileId::Hook,
    ] {
        let msg = message(SuiteId::XWing, profile, &parts);
        assert_eq!(
            seal_with_receipt(&msg, &o.recipients(), &s, Entropy::new([1; 32])).err(),
            Some(Error::ReceiptNotAllowed),
            "{profile}"
        );
    }
    for profile in [ProfileId::Tip, ProfileId::Contact, ProfileId::Agent] {
        let msg = message(SuiteId::XWing, profile, &parts);
        assert!(seal_with_receipt(&msg, &o.recipients(), &s, Entropy::new([1; 32])).is_ok());
    }
    let mut msg = message(SuiteId::XWing, ProfileId::Tip, &parts);
    msg.receipt = Some(vec![9; 32]);
    assert_eq!(
        seal_with_receipt(&msg, &o.recipients(), &s, Entropy::new([1; 32])).err(),
        Some(Error::ReceiptNotAllowed)
    );
    let mut msg = message(SuiteId::XWing, ProfileId::Tip, &parts);
    msg.reply = Some(HpkePublic {
        suite: SuiteId::XWing,
        key: vec![0; 1_216],
    });
    assert_eq!(
        seal_with_receipt(&msg, &o.recipients(), &s, Entropy::new([1; 32])).err(),
        Some(Error::ReceiptNotAllowed)
    );
}

fn read_hex_field(json: &str, key: &str) -> Vec<u8> {
    let needle = format!("\"{key}\": \"");
    let start = json.find(&needle).unwrap() + needle.len();
    let end = start + json[start..].find('"').unwrap();
    (start..end)
        .step_by(2)
        .map(|i| u8::from_str_radix(&json[i..i + 2], 16).unwrap())
        .collect()
}

/// A 0.4 opener reads a 0.3 message, which has no receipt: it opens as
/// always and simply has nothing to reply to.
#[test]
fn message_without_receipt_has_no_reply_target() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1/sealed");
    let bytes = fs::read(dir.join("xwing-one-recipient.cbor")).unwrap();
    let json = fs::read_to_string(dir.join("xwing-one-recipient.json")).unwrap();
    let key =
        PrivateKey::from_bytes(SuiteId::XWing, &read_hex_field(&json, "private_key")).unwrap();
    let keys = [RecipientKey {
        kid: Kid::new(&read_hex_field(&json, "kid")).unwrap(),
        private_key: &key,
    }];
    let opened = open(&bytes, &keys).unwrap();
    assert_eq!(ReceiptId::from_header(opened.header()), None);
    assert_eq!(ReplyTarget::of(opened.header(), opened.manifest()), None);

    let o = owner(SuiteId::MlKem1024P384);
    let parts = [text_part("no receipt")];
    let sealed = seal(
        &message(SuiteId::MlKem1024P384, ProfileId::Tip, &parts),
        &o.recipients(),
        Entropy::new([2; 32]),
    )
    .unwrap();
    let opened = open(&sealed.envelope, &o.keys()).unwrap();
    assert_eq!(ReplyTarget::of(opened.header(), opened.manifest()), None);
}

#[test]
fn reply_target_rules() {
    let s = secret(PHRASE);
    let o = owner(SuiteId::XWing);
    let parts = [text_part("x")];
    let sealed = seal_with_receipt(
        &message(SuiteId::XWing, ProfileId::Tip, &parts),
        &o.recipients(),
        &s,
        Entropy::new([3; 32]),
    )
    .unwrap();
    let opened = open(&sealed.envelope, &o.keys()).unwrap();
    let target = ReplyTarget::of(opened.header(), opened.manifest()).unwrap();
    assert_eq!(target.profile, ProfileId::Tip);
    assert_eq!(target.receipt_id, s.receipt_id().unwrap());

    let mut header = opened.header().clone();
    let mut manifest = opened.manifest().clone();
    header.receipt = Some(vec![1; 16]);
    assert_eq!(ReplyTarget::of(&header, &manifest), None);
    header.receipt = opened.header().receipt.clone();
    header.profile = ProfileId::Secret;
    assert_eq!(ReplyTarget::of(&header, &manifest), None);
    header.profile = ProfileId::Tip;
    manifest.reply.as_mut().unwrap().suite = SuiteId::MlKem1024P384;
    assert_eq!(ReplyTarget::of(&header, &manifest), None);
    manifest.reply = None;
    assert_eq!(ReplyTarget::of(&header, &manifest), None);
}

struct Exchange {
    owner_keys: OwnerKeyPair,
    target: ReplyTarget,
    reply: Vec<u8>,
}

fn exchange(suite: SuiteId, profile: ProfileId) -> Exchange {
    let s = secret(PHRASE);
    let o = owner(suite);
    let parts = [text_part("question")];
    let sealed = seal_with_receipt(
        &message(suite, profile, &parts),
        &o.recipients(),
        &s,
        Entropy::new([5; 32]),
    )
    .unwrap();
    let opened = open(&sealed.envelope, &o.keys()).unwrap();
    let target = ReplyTarget::of(opened.header(), opened.manifest()).unwrap();
    let reply_parts = [text_part("answer")];
    let reply = seal_reply(
        &target,
        &ReplyMessage {
            from: Some("the desk".into()),
            body: PartNo::new(1),
            parts: &reply_parts,
        },
        Entropy::new([6; 32]),
    )
    .unwrap();
    Exchange {
        owner_keys: generate_owner_keys(Entropy::new([7; 32])).unwrap(),
        target,
        reply: reply.envelope,
    }
}

#[test]
fn reply_round_trip() {
    for (suite, profile) in [
        (SuiteId::XWing, ProfileId::Contact),
        (SuiteId::MlKem1024P384, ProfileId::Agent),
    ] {
        let x = exchange(suite, profile);
        let env = Envelope::decode(&x.reply).unwrap();
        let h = env.header();
        assert_eq!(check_reply_header(h), Ok(()));
        assert_eq!(h.suite, suite);
        assert_eq!(h.profile, profile);
        assert_eq!(h.wraps.len(), 1);
        assert_eq!(h.wraps[0].kid.as_bytes(), b"reply");
        assert!(h.receipt.is_none() && h.gate.is_none() && h.sealed.is_none());

        let signed = sign_reply(
            &x.owner_keys.private,
            &x.target.receipt_id,
            &x.reply,
            Entropy::new([8; 32]),
        )
        .unwrap();
        assert_eq!(
            verify_reply(&x.owner_keys.public, &x.target.receipt_id, &signed),
            Ok(())
        );
        let s = secret(PHRASE);
        let opened = open_verified_reply(&signed, &x.owner_keys.public, &s).unwrap();
        assert_eq!(opened.manifest().msg_type, "reply/v1");
        assert_eq!(opened.manifest().reply, None);
        assert_eq!(opened.manifest().from.as_deref(), Some("the desk"));
        assert_eq!(
            opened.open_part(PartNo::new(1).unwrap()).unwrap(),
            b"answer"
        );

        // Another phrase cannot open it, and its id does not verify it.
        let other = secret("zoom zoom zoom zoom zoom zoom zoom zoom zoom zoom");
        assert_eq!(open_reply(&x.reply, &other).err(), Some(Error::OpenFailed));
        assert_eq!(
            open_verified_reply(&signed, &x.owner_keys.public, &other).err(),
            Some(Error::SignatureInvalid)
        );
        // Another owner's keys do not verify it.
        let stranger = generate_owner_keys(Entropy::new([9; 32])).unwrap();
        assert_eq!(
            verify_reply(&stranger.public, &x.target.receipt_id, &signed),
            Err(Error::SignatureInvalid)
        );
    }
}

#[test]
fn reply_shape_is_enforced() {
    let x = exchange(SuiteId::XWing, ProfileId::Tip);
    let s = secret(PHRASE);
    let o = owner(SuiteId::XWing);
    // An ordinary message is not a reply: sign_reply refuses it.
    let parts = [text_part("x")];
    let plain = seal(
        &message(SuiteId::XWing, ProfileId::Tip, &parts),
        &o.recipients(),
        Entropy::new([1; 32]),
    )
    .unwrap();
    assert_eq!(
        sign_reply(
            &x.owner_keys.private,
            &x.target.receipt_id,
            &plain.envelope,
            Entropy::new([1; 32])
        )
        .err(),
        Some(Error::ReplyShape)
    );
    assert_eq!(
        open_reply(&plain.envelope, &s).err(),
        Some(Error::ReplyShape)
    );

    // Kid `reply` but the wrong manifest type: refused after opening.
    let key = s.reply_public_key(SuiteId::XWing).unwrap();
    let wrong_type = seal(
        &Message {
            from: None,
            ..message(SuiteId::XWing, ProfileId::Tip, &parts)
        },
        &[RecipientPublicKey {
            kid: Kid::new(b"reply").unwrap(),
            public_key: &key.key,
        }],
        Entropy::new([2; 32]),
    )
    .unwrap();
    assert_eq!(
        open_reply(&wrong_type.envelope, &s).err(),
        Some(Error::ReplyShape)
    );

    // A target on a profile without replies is refused.
    let mut target = x.target.clone();
    target.profile = ProfileId::Hook;
    let reply_parts = [text_part("x")];
    assert_eq!(
        seal_reply(
            &target,
            &ReplyMessage {
                from: None,
                body: None,
                parts: &reply_parts
            },
            Entropy::new([1; 32])
        )
        .err(),
        Some(Error::ReceiptNotAllowed)
    );
}
