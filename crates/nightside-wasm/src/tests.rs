// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Native tests of the selection rules and the byte layouts, against the
//! signed and sealed test vectors.

use alloc::string::String;
use alloc::vec::Vec;
use std::path::PathBuf;

use nightside_core::{CarrierKind, Descriptor, Entropy, ProfileId, SuiteId};

use crate::error::{Code, Error};
use crate::layout::{ABSENT, Reader, Writer};
use crate::sender::{
    Request, check_fingerprint, choose_profile, choose_suite, choose_type, describe,
    parse_fingerprint, parse_profile, parse_suite, recipients, seal,
};

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(vectors().join(path)).unwrap()
}

fn signed(name: &str) -> Vec<u8> {
    read(&format!("signed/{name}.cbor"))
}

fn decoded(name: &str) -> Descriptor {
    Descriptor::decode(&signed(name)).unwrap()
}

/// The string value of `"key": "value"` in a sidecar. Not a JSON parser.
fn json_str(text: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).unwrap() + needle.len();
    let len = text[start..].find('"').unwrap();
    text[start..start + len].into()
}

fn rule(result: Result<impl core::fmt::Debug, Error>) -> String {
    match result {
        Err(Error::Rule(_, text)) => text,
        other => panic!("expected a rule error, got {other:?}"),
    }
}

/// The code name of a failed call.
fn code(result: Result<impl core::fmt::Debug, Error>) -> &'static str {
    result.unwrap_err().code().name()
}

/// A request layout with no `from`, as the JavaScript wrapper writes it.
fn request(
    fingerprint: Option<&str>,
    msg_type: Option<&str>,
    profile: Option<&str>,
    suite: Option<&str>,
    message: Option<&[u8]>,
    files: &[(Option<&str>, &[u8])],
) -> Vec<u8> {
    request_from(fingerprint, msg_type, profile, suite, None, message, files)
}

/// A request layout, as the JavaScript wrapper writes it.
fn request_from(
    fingerprint: Option<&str>,
    msg_type: Option<&str>,
    profile: Option<&str>,
    suite: Option<&str>,
    from: Option<&str>,
    message: Option<&[u8]>,
    files: &[(Option<&str>, &[u8])],
) -> Vec<u8> {
    let mut w = Writer::default();
    for text in [fingerprint, msg_type, profile, suite, from] {
        w.opt_text(text.map(String::from).as_ref()).unwrap();
    }
    match message {
        Some(m) => w.bytes(m).unwrap(),
        None => w.u32(ABSENT),
    }
    w.len(files.len()).unwrap();
    for (name, data) in files {
        w.opt_text(name.map(String::from).as_ref()).unwrap();
        w.bytes(data).unwrap();
    }
    // No receipt phrase.
    w.u32(ABSENT);
    w.finish()
}

const SIGNED: [&str; 3] = ["all-fields", "minimal", "several-recipients"];

#[test]
fn describe_reports_every_valid_signed_vector() {
    for name in SIGNED {
        let sidecar = String::from_utf8(read(&format!("signed/{name}.json"))).unwrap();
        let out = describe(&signed(name)).unwrap();
        let (fingerprint, rest) = out.split_at(52);
        assert_eq!(
            core::str::from_utf8(fingerprint).unwrap(),
            json_str(&sidecar, "fingerprint_base32"),
            "{name}"
        );
        let d = decoded(name);
        let mut r = Reader::new(rest);
        let mut list = || {
            let n = r.u32().unwrap();
            (0..n)
                .map(|_| String::from(r.text().unwrap()))
                .collect::<Vec<_>>()
        };
        let suites = list();
        let accepts = list();
        let profiles = list();
        let n = r.u32().unwrap();
        let carriers: Vec<(String, String, Option<u64>)> = (0..n)
            .map(|_| {
                let addr = r.text().unwrap().into();
                let kind = r.text().unwrap().into();
                let max = r
                    .opt()
                    .unwrap()
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
                (addr, kind, max)
            })
            .collect();
        assert_eq!(
            carriers,
            d.carriers
                .iter()
                .filter(|c| matches!(c.kind, CarrierKind::Http | CarrierKind::Onion))
                .flat_map(|c| c.addrs.iter().map(|a| (
                    a.clone(),
                    String::from(c.kind.name()),
                    c.max
                )))
                .collect::<Vec<_>>()
        );
        assert_eq!(r.u64().unwrap(), d.limits.compact, "{name}");
        assert_eq!(r.u64().unwrap(), d.limits.message, "{name}");
        assert_eq!(
            suites,
            d.suites.iter().map(|s| s.name()).collect::<Vec<_>>()
        );
        assert_eq!(accepts, d.accepts);
        assert_eq!(
            profiles,
            d.profiles.keys().map(|p| p.name()).collect::<Vec<_>>()
        );
        r.finish().unwrap();
    }
    let out = describe(&signed("several-recipients")).unwrap();
    let mut r = Reader::new(&out[52..]);
    assert_eq!(r.u32().unwrap(), 2);
    assert_eq!(r.text().unwrap(), "mlkem1024-p384");
    assert_eq!(r.text().unwrap(), "xwing");
}

#[test]
fn describe_rejects_every_invalid_signed_vector() {
    let dir = vectors().join("signed/invalid");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let result = describe(&std::fs::read(&path).unwrap());
        assert!(
            matches!(result, Err(Error::Core(Code::DescriptorInvalid, _))),
            "{}: {result:?}",
            path.display()
        );
        count += 1;
    }
    assert_eq!(count, 14);
}

#[test]
fn names_parse_and_reserved_suites_are_refused() {
    assert_eq!(parse_suite("xwing"), Ok(SuiteId::XWing));
    assert_eq!(parse_suite("mlkem1024-p384"), Ok(SuiteId::MlKem1024P384));
    assert_eq!(
        rule(parse_suite("frodokem976")),
        "suite frodokem976 is reserved and not supported"
    );
    assert_eq!(
        rule(parse_suite("hqc")),
        "suite hqc is reserved and not supported"
    );
    assert_eq!(rule(parse_suite("XWing")), "unknown suite 'XWing'");
    assert_eq!(code(parse_suite("hqc")), "suite-refused");
    assert_eq!(code(parse_suite("XWing")), "suite-refused");
    assert_eq!(parse_profile("tip"), Ok(ProfileId::Tip));
    assert_eq!(rule(parse_profile("tips")), "unknown profile 'tips'");
    assert_eq!(code(parse_profile("tips")), "profile-refused");
}

#[test]
fn fingerprint_must_match_when_given() {
    let d = decoded("minimal");
    let sidecar = String::from_utf8(read("signed/minimal.json")).unwrap();
    let good = parse_fingerprint(&json_str(&sidecar, "fingerprint_base32")).unwrap();
    assert_eq!(check_fingerprint(Some(&good), &d), Ok(()));
    assert_eq!(check_fingerprint(None, &d), Ok(()));
    let other = decoded("all-fields").fingerprint().unwrap();
    assert!(rule(check_fingerprint(Some(&other), &d)).contains("does not match"));
    assert_eq!(
        code(check_fingerprint(Some(&other), &d)),
        "fingerprint-mismatch"
    );
    assert_eq!(
        rule(parse_fingerprint("abc")),
        "fingerprint must be 52 characters of lowercase base32"
    );
    assert_eq!(code(parse_fingerprint("abc")), "fingerprint-invalid");
}

#[test]
fn type_is_required_unless_only_one_is_accepted() {
    let minimal = decoded("minimal");
    assert_eq!(choose_type(None, &minimal).unwrap(), "tip/v1");
    assert_eq!(choose_type(Some("tip/v1"), &minimal).unwrap(), "tip/v1");
    assert!(rule(choose_type(Some("tip/v2"), &minimal)).contains("does not accept type 'tip/v2'"));
    let several = decoded("several-recipients");
    assert!(rule(choose_type(None, &several)).contains("several types"));
    assert_eq!(code(choose_type(None, &several)), "type-refused");
    assert_eq!(code(choose_type(Some("tip/v2"), &minimal)), "type-refused");
    assert_eq!(
        choose_type(Some("contact/v1"), &several).unwrap(),
        "contact/v1"
    );
}

#[test]
fn profile_is_required_unless_only_one_is_offered() {
    let minimal = decoded("minimal");
    assert_eq!(choose_profile(None, &minimal), Ok(ProfileId::Tip));
    assert!(rule(choose_profile(Some(ProfileId::Secret), &minimal)).contains("does not offer"));
    let several = decoded("several-recipients");
    assert!(rule(choose_profile(None, &several)).contains("several profiles"));
    assert_eq!(code(choose_profile(None, &several)), "profile-refused");
    assert_eq!(
        code(choose_profile(Some(ProfileId::Secret), &minimal)),
        "profile-refused"
    );
    assert_eq!(
        choose_profile(Some(ProfileId::Contact), &several),
        Ok(ProfileId::Contact)
    );
}

#[test]
fn suite_defaults_to_the_owners_first() {
    let several = decoded("several-recipients");
    assert_eq!(choose_suite(None, &several), Ok(SuiteId::MlKem1024P384));
    assert_eq!(
        choose_suite(Some(SuiteId::XWing), &several),
        Ok(SuiteId::XWing)
    );
    let minimal = decoded("minimal");
    assert_eq!(choose_suite(None, &minimal), Ok(SuiteId::XWing));
    assert!(
        rule(choose_suite(Some(SuiteId::MlKem1024P384), &minimal))
            .contains("does not list suite mlkem1024-p384")
    );
    assert_eq!(
        code(choose_suite(Some(SuiteId::MlKem1024P384), &minimal)),
        "suite-refused"
    );
}

#[test]
fn every_recipient_with_a_key_for_the_suite_is_chosen() {
    let several = decoded("several-recipients");
    let kids = |suite| {
        recipients(suite, &several)
            .unwrap()
            .iter()
            .map(|r| r.kid.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kids(SuiteId::MlKem1024P384),
        [b"k1".to_vec(), b"k3".to_vec()]
    );
    assert_eq!(kids(SuiteId::XWing), [b"k2".to_vec(), b"k3".to_vec()]);
    let mut none = several.clone();
    none.recipients.retain(|r| r.kid.as_bytes() == b"k1");
    assert_eq!(
        rule(recipients(SuiteId::XWing, &none)),
        "no recipient in the descriptor has a key for suite xwing"
    );
    assert_eq!(code(recipients(SuiteId::XWing, &none)), "recipient-missing");
}

#[test]
fn request_layout_reads_back() {
    let bytes = request(
        Some("f"),
        None,
        Some("tip"),
        None,
        Some(b"hi"),
        &[(Some("a.txt"), b"A"), (None, b"")],
    );
    let r = Request::read(&bytes).unwrap();
    assert_eq!(r.fingerprint, Some("f"));
    assert_eq!(r.msg_type, None);
    assert_eq!(r.profile, Some("tip"));
    assert_eq!(r.suite, None);
    assert_eq!(r.from, None);
    assert_eq!(r.message, Some(&b"hi"[..]));
    assert_eq!(r.files, [(Some("a.txt"), &b"A"[..]), (None, &b""[..])]);
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Request::read(&longer).unwrap_err(), Error::Layout);
    assert_eq!(
        Request::read(&bytes[..bytes.len() - 1]).unwrap_err(),
        Error::Layout
    );
}

#[test]
fn seal_checks_options_before_sealing() {
    let d = signed("several-recipients");
    let e = || Entropy::new([7; 32]);
    let fails = |req: Vec<u8>| rule(seal(&d, &req, e()));
    assert!(fails(request(None, None, Some("tip"), None, None, &[])).contains("several types"));
    assert!(
        fails(request(None, Some("tip/v1"), None, None, None, &[])).contains("several profiles")
    );
    assert!(
        fails(request(None, Some("x/v1"), Some("tip"), None, None, &[]))
            .contains("does not accept type")
    );
    assert!(
        fails(request(None, Some("tip/v1"), Some("file"), None, None, &[]))
            .contains("does not offer profile file")
    );
    assert!(
        fails(request(
            None,
            Some("tip/v1"),
            Some("tip"),
            Some("hqc"),
            None,
            &[]
        ))
        .contains("reserved")
    );
    let other = decoded("minimal").fingerprint().unwrap().to_base32();
    assert!(
        fails(request(
            Some(&other),
            Some("tip/v1"),
            Some("tip"),
            None,
            None,
            &[]
        ))
        .contains("nothing sealed")
    );
    let mut tampered = d.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let req = request(None, Some("tip/v1"), Some("tip"), None, None, &[]);
    assert!(matches!(
        seal(&tampered, &req, e()),
        Err(Error::Core(Code::DescriptorInvalid, _))
    ));
    let not_utf8 = request(None, Some("tip/v1"), Some("tip"), None, Some(b"\xff"), &[]);
    assert_eq!(code(seal(&d, &not_utf8, e())), "text-invalid");
    let ok = seal(&d, &req, e()).unwrap();
    assert!(ok.len() > 32);
}

#[cfg(feature = "owner")]
mod owner {
    use alloc::string::String;
    use alloc::vec::Vec;

    use nightside_core::{Entropy, SuiteId, generate_key_pair};

    use super::{SIGNED, code, decoded, read, request, request_from, signed};
    use crate::error::{Code, Error};
    use crate::layout::{Reader, Writer};
    use crate::owner::open;
    use crate::sender::seal;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// One private key of a signed vector recipient: `(descriptor, kid,
    /// suite, private key)`.
    type SignedKey = (&'static str, Vec<u8>, SuiteId, [u8; 32]);

    /// The private keys of the signed vector recipients, derived as their
    /// sidecars' `recipient_note` documents: `generate_key_pair(suite,
    /// SHA-256("nightside signed vector recipient NAME KID SUITE"))`, kid
    /// in hex and suite by name. Each derived public key must equal the
    /// one in the descriptor.
    fn signed_keys() -> Vec<SignedKey> {
        let mut keys = Vec::new();
        for name in SIGNED {
            for r in decoded(name).recipients {
                for (suite, public_key) in r.keys.iter() {
                    let label = format!(
                        "nightside signed vector recipient {name} {} {}",
                        hex(r.kid.as_bytes()),
                        suite.name()
                    );
                    let seed = libcrux_sha2::sha256(label.as_bytes());
                    let pair = generate_key_pair(suite, Entropy::new(seed)).unwrap();
                    assert_eq!(&pair.public_key, public_key, "{label}");
                    keys.push((
                        name,
                        r.kid.as_bytes().to_vec(),
                        suite,
                        *pair.private_key.as_bytes(),
                    ));
                }
            }
        }
        keys
    }

    const FIXTURE: &str = "../../packages/js/test/fixtures/signed-recipients.json";

    /// The fixture `@starside-io/nightside` tests read: the text of
    /// `packages/js/test/fixtures/signed-recipients.json`.
    fn fixture_text() -> String {
        let mut text = String::from(
            "{\n  \"note\": \"Private keys of the recipients of test-vectors/v1/signed, derived as each sidecar's recipient_note documents: generate_key_pair(suite, SHA-256(\\\"nightside signed vector recipient NAME KID SUITE\\\")), kid in hex, suite by name. Checked by crates/nightside-wasm (fixture_matches_the_signed_vectors). Test keys only.\",\n  \"keys\": [\n",
        );
        let keys = signed_keys();
        for (i, (name, kid, suite, private_key)) in keys.iter().enumerate() {
            let comma = if i + 1 == keys.len() { "" } else { "," };
            text.push_str(&format!(
                "    {{\n      \"descriptor\": \"{name}\",\n      \"kid\": \"{}\",\n      \"suite\": \"{}\",\n      \"private_key\": \"{}\"\n    }}{comma}\n",
                hex(kid),
                suite.name(),
                hex(private_key)
            ));
        }
        text.push_str("  ]\n}\n");
        text
    }

    #[test]
    fn fixture_matches_the_signed_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
        let expected = fixture_text();
        if std::env::var_os("NIGHTSIDE_WRITE_FIXTURE").is_some() {
            std::fs::write(&path, &expected).unwrap();
        }
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            on_disk, expected,
            "regenerate with NIGHTSIDE_WRITE_FIXTURE=1 cargo test -p nightside-wasm --features owner"
        );
    }

    fn keys_layout(keys: &[(&[u8], &str, &[u8])]) -> Vec<u8> {
        let mut w = Writer::default();
        w.len(keys.len()).unwrap();
        for (kid, suite, key) in keys {
            w.bytes(kid).unwrap();
            w.text(suite).unwrap();
            w.bytes(key).unwrap();
        }
        w.finish()
    }

    struct Part {
        kind: String,
        name: Option<String>,
        media: Option<String>,
        data: Vec<u8>,
    }

    fn parse_opened(out: &[u8]) -> ([u8; 32], String, u32, Vec<Part>) {
        let (id, msg_type, _, body, parts) = parse_opened_from(out);
        (id, msg_type, body, parts)
    }

    /// The `open` layout, with the manifest `from`.
    fn parse_opened_from(out: &[u8]) -> ([u8; 32], String, Option<String>, u32, Vec<Part>) {
        let id: [u8; 32] = out[..32].try_into().unwrap();
        let mut r = Reader::new(&out[32..]);
        let msg_type = r.text().unwrap().into();
        let from = r.opt_text().unwrap().map(String::from);
        let body = r.u32().unwrap();
        let n = r.u32().unwrap();
        let parts = (0..n)
            .map(|_| Part {
                kind: r.text().unwrap().into(),
                name: r.opt_text().unwrap().map(String::from),
                media: r.opt_text().unwrap().map(String::from),
                data: r.bytes().unwrap().to_vec(),
            })
            .collect();
        assert_eq!(r.u32().unwrap(), 0, "no reply target without a receipt");
        let profile = r.text().unwrap();
        assert!(
            nightside_core::ProfileId::ALL
                .iter()
                .any(|p| p.name() == profile),
            "the header's profile: {profile}"
        );
        r.finish().unwrap();
        (id, msg_type, from, body, parts)
    }

    #[test]
    fn sealed_messages_open_with_every_recipient_key() {
        let keys = signed_keys();
        let big: Vec<u8> = (0..1_048_600u32).map(|i| (i % 251) as u8).collect();
        for suite in ["mlkem1024-p384", "xwing"] {
            let req = request(
                None,
                Some("contact/v1"),
                Some("contact"),
                Some(suite),
                Some(b"hello"),
                &[(Some("empty"), b""), (None, &big)],
            );
            let out = seal(
                &signed("several-recipients"),
                &req,
                Entropy::new([suite.len() as u8; 32]),
            )
            .unwrap();
            let (id, envelope) = out.split_at(32);
            let mut opened_by = 0;
            for (name, kid, key_suite, private_key) in &keys {
                if *name != "several-recipients" || key_suite.name() != suite {
                    continue;
                }
                let layout = keys_layout(&[(kid, suite, private_key)]);
                let opened = open(envelope, &layout).unwrap();
                let (got_id, msg_type, body, parts) = parse_opened(&opened);
                assert_eq!(got_id, id);
                assert_eq!(msg_type, "contact/v1");
                assert_eq!(body, 1);
                assert_eq!(parts.len(), 3);
                assert_eq!(
                    (
                        parts[0].kind.as_str(),
                        parts[0].name.as_deref(),
                        &parts[0].data[..]
                    ),
                    ("text", None, &b"hello"[..])
                );
                assert_eq!(
                    (
                        parts[1].kind.as_str(),
                        parts[1].name.as_deref(),
                        parts[1].data.len()
                    ),
                    ("file", Some("empty"), 0)
                );
                assert_eq!(
                    (parts[2].kind.as_str(), parts[2].name.as_deref()),
                    ("file", None)
                );
                assert_eq!(parts[2].data, big);
                assert!(parts.iter().all(|p| p.media.is_none()));
                opened_by += 1;
            }
            assert_eq!(opened_by, 2, "two recipients hold a key for {suite}");
        }
    }

    #[test]
    fn no_message_means_no_body() {
        let keys = signed_keys();
        let (_, kid, _, private_key) = keys.iter().find(|k| k.0 == "minimal").unwrap();
        let req = request(None, None, None, None, None, &[(Some("a"), b"A")]);
        let out = seal(&signed("minimal"), &req, Entropy::new([1; 32])).unwrap();
        let opened = open(&out[32..], &keys_layout(&[(kid, "xwing", private_key)])).unwrap();
        let (_, msg_type, body, parts) = parse_opened(&opened);
        assert_eq!((msg_type.as_str(), body, parts.len()), ("tip/v1", 0, 1));
    }

    #[test]
    fn open_reads_every_valid_sealed_vector_and_rejects_every_invalid_one() {
        let index = String::from_utf8(read("sealed/index.json")).unwrap();
        let mut valid = 0;
        for line in index.lines().filter(|l| l.contains("\"file\": \"")) {
            let file = super::json_str(line, "file");
            let sidecar =
                String::from_utf8(read(&format!("sealed/{}", file.replace(".cbor", ".json"))))
                    .unwrap();
            let envelope = read(&format!("sealed/{file}"));
            let suite = super::json_str(&sidecar, "suite");
            let kid = unhex(&super::json_str(&sidecar, "kid"));
            let key = unhex(&super::json_str(&sidecar, "private_key"));
            let result = open(&envelope, &keys_layout(&[(&kid, &suite, &key)]));
            if file.starts_with("invalid/") {
                assert!(
                    matches!(result, Err(Error::Core(Code::OpenFailed, _))),
                    "{file}"
                );
            } else {
                let (id, ..) = parse_opened(&result.unwrap());
                assert_eq!(hex(&id), super::json_str(&sidecar, "envelope_id"), "{file}");
                valid += 1;
            }
        }
        assert_eq!(valid, 8);
    }

    #[test]
    fn keys_layout_rejects_bad_keys() {
        let bad_len = keys_layout(&[(b"k1", "xwing", &[0; 31])]);
        assert!(matches!(
            crate::owner::read_keys(&bad_len),
            Err(Error::Core(Code::KeyInvalid, _))
        ));
        let bad_suite = keys_layout(&[(b"k1", "frodokem976", &[0; 32])]);
        assert!(matches!(
            crate::owner::read_keys(&bad_suite),
            Err(Error::Rule(Code::KeyInvalid, _))
        ));
    }

    #[test]
    fn from_round_trips_and_is_absent_unless_given() {
        let keys = signed_keys();
        let (_, kid, _, private_key) = keys.iter().find(|k| k.0 == "minimal").unwrap();
        let layout = keys_layout(&[(kid, "xwing", private_key)]);
        for from in [
            None,
            Some("Ada, ada@example.com"),
            Some("caf\u{e9} \u{1f319}"),
        ] {
            let req = request_from(None, None, None, None, from, Some(b"hi"), &[]);
            let out = seal(&signed("minimal"), &req, Entropy::new([3; 32])).unwrap();
            let opened = open(&out[32..], &layout).unwrap();
            let (_, msg_type, got, body, parts) = parse_opened_from(&opened);
            assert_eq!(got.as_deref(), from);
            assert_eq!((msg_type.as_str(), body, parts.len()), ("tip/v1", 1, 1));
        }
    }

    #[test]
    fn open_failures_have_the_open_failed_code() {
        let req = request(None, None, None, None, Some(b"hi"), &[]);
        let out = seal(&signed("minimal"), &req, Entropy::new([4; 32])).unwrap();
        let wrong = keys_layout(&[(b"zz", "xwing", &[9; 32])]);
        assert_eq!(code(open(&out[32..], &wrong)), "open-failed");
        assert_eq!(code(open(b"not an envelope", &wrong)), "open-failed");
    }

    /// The key file of a signed vector's owner: its sidecar's owner seeds
    /// and every derived recipient key, one device per recipient.
    fn key_file_of(name: &str) -> Vec<u8> {
        use nightside_core::OwnerPrivateKey;
        use nightside_core::key_file::{Device, KeyFile, SuiteKey};
        let sidecar = String::from_utf8(read(&format!("signed/{name}.json"))).unwrap();
        let owner = OwnerPrivateKey::from_bytes(
            &unhex(&super::json_str(&sidecar, "owner_ed25519_seed")),
            &unhex(&super::json_str(&sidecar, "owner_ml_dsa_87_seed")),
        )
        .unwrap();
        let mut devices: Vec<Device> = Vec::new();
        for (_, kid, suite, private_key) in signed_keys().into_iter().filter(|k| k.0 == name) {
            let pair = generate_key_pair(suite, Entropy::new(private_key)).unwrap();
            let key = SuiteKey {
                suite,
                private_key: nightside_core::PrivateKey::from_bytes(suite, &private_key).unwrap(),
                public_key: pair.public_key,
            };
            match devices.iter_mut().find(|d| d.kid.as_bytes() == kid) {
                Some(d) => d.keys.push(key),
                None => devices.push(Device {
                    kid: nightside_core::Kid::new(&kid).unwrap(),
                    keys: alloc::vec![key],
                }),
            }
        }
        KeyFile::new(owner, devices)
            .unwrap()
            .encode()
            .unwrap()
            .to_vec()
    }

    #[test]
    fn a_key_file_reads_to_the_owner_fingerprint_and_opens() {
        use crate::owner_local::read_key_file;
        let name = "several-recipients";
        let out = read_key_file(&key_file_of(name)).unwrap();
        let mut r = Reader::new(&out);
        let fingerprint = r.raw(52).unwrap();
        let d = decoded(name);
        assert_eq!(fingerprint, d.fingerprint().unwrap().to_base32().as_bytes());
        let sidecar = String::from_utf8(read(&format!("signed/{name}.json"))).unwrap();
        assert_eq!(
            hex(r.raw(32).unwrap()),
            super::json_str(&sidecar, "owner_ed25519_seed")
        );
        assert_eq!(
            hex(r.raw(32).unwrap()),
            super::json_str(&sidecar, "owner_ml_dsa_87_seed")
        );
        // The rest is the keys layout `open` takes.
        let keys = &out[52 + 64..];
        let n = Reader::new(keys).u32().unwrap();
        assert_eq!(
            n as usize,
            signed_keys().iter().filter(|k| k.0 == name).count()
        );
        let req = request(None, Some("tip/v1"), Some("tip"), None, Some(b"hi"), &[]);
        let sealed = seal(&signed(name), &req, Entropy::new([5; 32])).unwrap();
        open(&sealed[32..], keys).unwrap();

        assert_eq!(code(read_key_file(b"not a key file")), "key-invalid");
        let mut longer = key_file_of(name);
        longer.push(0);
        assert_eq!(code(read_key_file(&longer)), "key-invalid");
    }

    #[test]
    fn describe_drop_gives_the_descriptor_in_full() {
        use crate::owner_local::describe_drop;
        for name in SIGNED {
            let d = decoded(name);
            let out = describe_drop(&signed(name)).unwrap();
            let mut r = Reader::new(&out);
            assert_eq!(
                r.raw(52).unwrap(),
                d.fingerprint().unwrap().to_base32().as_bytes()
            );
            let suites: Vec<&str> = d.suites.iter().map(|s| s.name()).collect();
            assert_eq!(r.text_list().unwrap(), suites);
            assert_eq!(r.u32().unwrap() as usize, d.carriers.len());
            for c in &d.carriers {
                assert_eq!(r.text().unwrap(), c.kind.name());
                assert_eq!(r.text_list().unwrap(), c.addrs);
                let max = r
                    .opt()
                    .unwrap()
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
                assert_eq!(max, c.max);
            }
            assert_eq!(r.u32().unwrap() as usize, d.profiles.len());
            for (profile, rules) in d.profiles.iter() {
                assert_eq!(r.text().unwrap(), profile.name());
                let ttl = r
                    .opt()
                    .unwrap()
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
                assert_eq!(ttl, nightside_carriers::http::ttl(&d.profiles, profile));
                assert_eq!(r.u32().unwrap() == 1, rules.archive);
            }
            assert_eq!(r.u32().unwrap() as usize, d.recipients.len());
            for recipient in &d.recipients {
                assert_eq!(r.text().unwrap(), hex(recipient.kid.as_bytes()));
                let suites: Vec<&str> = recipient.keys.keys().map(|s| s.name()).collect();
                assert_eq!(r.text_list().unwrap(), suites);
            }
            assert_eq!(r.u64().unwrap(), d.limits.compact);
            assert_eq!(r.u64().unwrap(), d.limits.message);
            r.finish().unwrap();
        }
        assert_eq!(code(describe_drop(b"nope")), "descriptor-invalid");
    }
}

#[test]
fn codes_are_unique_kebab_case_names() {
    let names: Vec<&str> = Code::ALL.iter().map(|c| c.name()).collect();
    for (i, name) in names.iter().enumerate() {
        assert!(!name.is_empty());
        assert!(
            name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
            "{name}"
        );
        assert!(!names[..i].contains(name), "{name} twice");
    }
    assert_eq!(Error::Layout.code(), Code::Internal);
    assert_eq!(code(Request::read(&[1])), "internal");
}
