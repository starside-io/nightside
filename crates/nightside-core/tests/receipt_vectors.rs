// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Checks test-vectors/v1/receipt/ and test-vectors/v1/reply/: every file
//! equals what tests/support/receipt.rs generates, byte for byte, and
//! every vector does what its JSON and index say through the public API.

#![cfg(all(
    feature = "seal",
    feature = "open",
    feature = "receipt",
    feature = "hazmat"
))]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use nightside_core::{
    Error, OwnerKey, PartNo, ReceiptId, ReceiptPhrase, ReceiptSecret, ReceiptState, ReceiptStatus,
    ReceiptToken, ReplyObject, SigAlg, SuiteId, open_reply, open_verified_reply, verify_reply,
};

#[path = "support/receipt.rs"]
mod receipt;

use receipt::{hex, json_field, unhex};

fn v1() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

fn tree(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            tree(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn assert_files(dir: &str, files: &[(String, Vec<u8>)]) {
    let root = v1().join(dir);
    let mut on_disk = BTreeSet::new();
    tree(&root, "", &mut on_disk);
    let wanted: BTreeSet<String> = files.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(on_disk, wanted, "{dir}/ holds exactly the generated files");
    for (name, bytes) in files {
        let disk = fs::read(root.join(name)).unwrap();
        assert!(disk == *bytes, "{dir}/{name} differs from the generator");
    }
}

#[test]
fn receipt_files_equal_generator() {
    assert_files("receipt", &receipt::receipt_files());
}

#[test]
fn reply_files_equal_generator() {
    assert_files("reply", &receipt::reply_files());
}

#[test]
fn derivations_match_their_json() {
    for def in receipt::derive_defs() {
        let json = fs::read_to_string(v1().join(format!("receipt/{}.json", def.name))).unwrap();
        let text = json_field(&json, "phrase");
        let phrase = ReceiptPhrase::from_canonical_bytes(text.as_bytes()).unwrap();
        assert_eq!(hex(phrase.as_bytes()), json_field(&json, "phrase_hex"));
        assert_eq!(
            ReceiptPhrase::parse(text).is_ok(),
            def.on_list,
            "{} on the list",
            def.name
        );
        let secret = ReceiptSecret::derive(&phrase).unwrap();
        assert_eq!(hex(secret.as_bytes()), json_field(&json, "prk_r"));
        let token = secret.token().unwrap();
        assert_eq!(hex(token.as_bytes()), json_field(&json, "token"));
        assert_eq!(token.to_base32(), json_field(&json, "token_text"));
        let parsed = ReceiptToken::from_base32(json_field(&json, "token_text")).unwrap();
        let id = parsed.receipt_id().unwrap();
        assert_eq!(hex(id.as_bytes()), json_field(&json, "receipt_id"));
        assert_eq!(id.to_base32(), json_field(&json, "receipt_id_text"));
        assert_eq!(
            ReceiptId::from_base32(json_field(&json, "receipt_id_text")),
            Ok(id)
        );
        for suite in [SuiteId::MlKem1024P384, SuiteId::XWing] {
            let key = suite.name().replace('-', "_");
            let seed = secret.reply_seed(suite).unwrap();
            assert_eq!(
                hex(seed.as_bytes()),
                json_field(&json, &format!("reply_seed_{key}"))
            );
            assert_eq!(
                hex(&seed.public_key().unwrap().key),
                json_field(&json, &format!("reply_public_{key}"))
            );
        }
    }
}

/// The earlier S17 example (`s17-example`, a derivation-only vector that
/// does not parse) reproduces the values the spec printed for it. The
/// example spec/sealing.md prints now is `s17-listed`.
#[test]
fn s17_example_is_the_spec() {
    let json = fs::read_to_string(v1().join("receipt/s17-example.json")).unwrap();
    assert_eq!(json_field(&json, "phrase"), receipt::S17_PHRASE);
    assert_eq!(json_field(&json, "prk_r"), receipt::S17_PRK);
    assert_eq!(json_field(&json, "token"), receipt::S17_TOKEN);
    assert_eq!(json_field(&json, "token_text"), receipt::S17_TOKEN_TEXT);
    assert_eq!(json_field(&json, "receipt_id"), receipt::S17_ID);
    assert_eq!(receipt::S17_PHRASE.len(), 65);
}

#[test]
fn parse_cases() {
    for d in receipt::parse_defs() {
        match (ReceiptPhrase::parse(&d.input), d.canonical) {
            (Ok(p), Some(c)) => assert_eq!(p.as_str(), c, "{}", d.name),
            (Err(e), None) => assert_eq!(e, Error::InvalidPhrase, "{}", d.name),
            (r, c) => panic!(
                "{}: got {:?}, want {c:?}",
                d.name,
                r.map(|p| p.as_str().to_owned())
            ),
        }
    }
}

fn owner_key(json: &str) -> OwnerKey {
    [
        (
            SigAlg::Ed25519,
            unhex(json_field(json, "owner_ed25519_public")),
        ),
        (
            SigAlg::MlDsa87,
            unhex(json_field(json, "owner_ml_dsa_87_public")),
        ),
    ]
    .into_iter()
    .collect()
}

#[test]
fn replies_verify_and_open() {
    for suite in receipt::SUITES {
        let dir = v1().join("reply").join(suite.name());
        let json = fs::read_to_string(dir.join("vector.json")).unwrap();
        let owner = owner_key(&json);
        let phrase = ReceiptPhrase::parse(json_field(&json, "phrase")).unwrap();
        let secret = ReceiptSecret::derive(&phrase).unwrap();
        let id = secret.receipt_id().unwrap();
        assert_eq!(hex(id.as_bytes()), json_field(&json, "receipt_id"));

        // The message carries the receipt id and the reply key.
        let message = fs::read(dir.join("message.cbor")).unwrap();
        let header = nightside_core::Envelope::decode(&message)
            .unwrap()
            .header()
            .clone();
        assert_eq!(ReceiptId::from_header(&header), Some(id));

        let reply = fs::read(dir.join("reply.cbor")).unwrap();
        let to_sign = fs::read(dir.join("reply-to-sign.cbor")).unwrap();
        assert_eq!(hex(&to_sign), json_field(&json, "reply_to_sign"));
        assert_eq!(
            hex(&receipt::sha256(&reply)),
            json_field(&json, "reply_sha256")
        );
        let mut expected = unhex("836f6e6967687473696465207265706c795820");
        expected.extend(id.as_bytes());
        expected.extend(unhex("5820"));
        expected.extend(receipt::sha256(&reply));
        assert_eq!(to_sign, expected);

        let signed_bytes = fs::read(dir.join("signed-reply.cbor")).unwrap();
        let signed = ReplyObject::decode(&signed_bytes).unwrap();
        assert_eq!(signed.encode().unwrap(), signed_bytes);
        assert_eq!(signed.envelope, reply);
        assert_eq!(verify_reply(&owner, &id, &signed), Ok(()));

        let opened = open_verified_reply(&signed, &owner, &secret).unwrap();
        assert_eq!(opened.header().suite, suite);
        assert_eq!(opened.header().wraps[0].kid.as_bytes(), b"reply");
        assert_eq!(opened.manifest().msg_type, "reply/v1");
        assert_eq!(
            opened.open_part(PartNo::new(1).unwrap()).unwrap(),
            json_field(&json, "reply_text").as_bytes()
        );

        let held =
            ReceiptState::decode(&fs::read(dir.join("receipt-state-held.cbor")).unwrap()).unwrap();
        assert_eq!(held.status, ReceiptStatus::Held);
        assert_eq!(held.reply, None);
        let acked = fs::read(dir.join("receipt-state-acknowledged.cbor")).unwrap();
        let acked_state = ReceiptState::decode(&acked).unwrap();
        assert_eq!(acked_state.status, ReceiptStatus::Acknowledged);
        assert_eq!(acked_state.reply.as_ref(), Some(&signed));
        assert_eq!(acked_state.encode().unwrap(), acked);
    }
}

#[test]
fn invalid_replies_fail() {
    for suite in receipt::SUITES {
        let json =
            fs::read_to_string(v1().join(format!("reply/{}/vector.json", suite.name()))).unwrap();
        let owner = owner_key(&json);
        let phrase =
            ReceiptPhrase::from_canonical_bytes(json_field(&json, "phrase").as_bytes()).unwrap();
        let secret = ReceiptSecret::derive(&phrase).unwrap();
        let v = receipt::build_reply(suite);
        for d in receipt::invalid_replies(&v) {
            let bytes = fs::read(v1().join(&d.file)).unwrap();
            let got = match d.check {
                "verify" => ReplyObject::decode(&bytes)
                    .and_then(|r| verify_reply(&owner, &d.receipt_id, &r)),
                "open" => open_reply(&bytes, &secret).map(|_| ()),
                other => panic!("unknown check {other}"),
            };
            assert_eq!(got, Err(d.expect), "{}", d.name);
            // The combined call refuses every one too, before opening.
            if d.check == "verify" && d.receipt_id == v.receipt_id {
                let r = ReplyObject::decode(&bytes).unwrap();
                assert_eq!(
                    open_verified_reply(&r, &owner, &secret).err(),
                    Some(d.expect)
                );
            }
        }
    }
}
