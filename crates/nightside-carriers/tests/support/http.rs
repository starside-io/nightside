// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTTP carrier test vectors of test-vectors/v1/http/, defined once.
//!
//! Shared by tests/http_vectors.rs (checks the files) and
//! examples/http-vectors.rs (writes them), each through `#[path]`. It
//! holds every input and seed, builds each vector in memory, and writes
//! its JSON by hand, so nothing ever parses JSON.
//!
//! Every descriptor and owner request is signed with the owner key of
//! test-vectors/v1/signed/minimal.cbor, derived from the same seed, so the
//! owner requests verify against that file and against the descriptors
//! here alike. Envelopes are taken from test-vectors/v1/sealed/ by
//! reference where one fits a check, and written here only when a check
//! needs a body no existing vector has.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::string::String;
use std::vec::Vec;

use nightside_carriers::http::{ErrorCode, encode_error};
use nightside_core::cbor;
use nightside_core::{
    Carrier, CarrierKind, DESCRIPTOR_CONTEXT, Entropy, Envelope, Kid, Limits, OwnerKeyPair,
    OwnerPrivateKey, ProfileId, ProfileRules, Recipient, SuiteId, UnsignedDescriptor,
    generate_key_pair, generate_owner_keys,
};

#[path = "noscript.rs"]
pub mod noscript;

#[path = "uploads.rs"]
pub mod uploads;

#[path = "receipts.rs"]
pub mod receipts;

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

/// A fixed 32-byte seed: SHA-256 of a label.
pub fn seed(label: &str) -> [u8; 32] {
    sha256(label.as_bytes())
}

/// The first `n` bytes the generator seeded with `entropy` gives, in one
/// call.
pub fn draws(entropy: [u8; 32], n: usize) -> Vec<u8> {
    use hpke_rs_crypto::TryRng;
    let mut prng = hpke_rs_libcrux::HpkeLibcruxPrng::try_from_seed(entropy).unwrap();
    let mut out = vec![0u8; n];
    prng.try_fill_bytes(&mut out).unwrap();
    out
}

/// The two draws of signing an owner request: the 16-byte nonce, then the
/// 32-byte ML-DSA-87 `rnd`, each one call to the generator (HMAC-DRBG
/// output depends on how it is split into calls).
pub fn nonce_and_rnd(entropy: [u8; 32]) -> ([u8; 16], [u8; 32]) {
    use hpke_rs_crypto::TryRng;
    let mut prng = hpke_rs_libcrux::HpkeLibcruxPrng::try_from_seed(entropy).unwrap();
    let mut nonce = [0u8; 16];
    let mut rnd = [0u8; 32];
    prng.try_fill_bytes(&mut nonce).unwrap();
    prng.try_fill_bytes(&mut rnd).unwrap();
    (nonce, rnd)
}

/// test-vectors/v1/.
pub fn v1_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

/// test-vectors/v1/http/.
pub fn http_dir() -> PathBuf {
    v1_dir().join("http")
}

/// A file under test-vectors/v1/, by its path relative to it.
pub fn read_v1(path: &str) -> Vec<u8> {
    std::fs::read(v1_dir().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The string value of a top-level `"key": "value"` line in one of the
/// JSON files this module writes. Not a JSON parser: it only reads back
/// the layout below.
pub fn json_field<'t>(text: &'t str, key: &str) -> &'t str {
    let needle = format!("\n  \"{key}\": \"");
    let start = text.find(&needle).unwrap_or_else(|| panic!("no {key}")) + needle.len();
    let len = text[start..].find('"').unwrap();
    &text[start..start + len]
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".into(), json_str)
}

// ---- fixed inputs ----

/// The drop's clock in every vector: 2026-12-07T10:00:42Z, as in the H7
/// example.
pub const NOW: u64 = 1_796_637_642;

/// The `http` address of every descriptor here and of signed/minimal.
pub const ADDR: &str = "https://drop.example.com/v1";

/// The `onion` address of the descriptors here.
pub const ONION: &str = "http://exampleabcxyz.onion/v1";

/// The H7 example cursor, `be(2026-12-07T09:00:00Z, 8)`.
pub const AFTER: &str = "aaaaaadlcz2za";

/// The H9 example id, the envelope id of sealed/xwing-one-recipient.
pub const FETCH_ID: &str = "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq";

/// The H10 example body: the ids of sealed/xwing-one-recipient and
/// sealed/mlkem1024-p384-one-recipient.
pub const ACK_HEX: &str = "8258202c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba55820afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0";

/// The owner key of signed/minimal.cbor.
pub fn owner() -> OwnerKeyPair {
    generate_owner_keys(Entropy::new(seed("nightside signed vector owner minimal"))).unwrap()
}

pub const OWNER_NOTE: &str = "The owner key is the one of test-vectors/v1/signed/minimal.cbor: its seeds are owner_ed25519_seed and owner_ml_dsa_87_seed in signed/minimal.json.";

pub const SIGN_NOTE: &str = "Informative, for this implementation only: sign_entropy is the 32 bytes nightside-core seeded its HMAC-DRBG with to sign the request. It is drawn from twice: the 16-byte nonce, then the 32-byte ml_dsa_87_rnd, two separate calls (HMAC-DRBG output depends on how it is split into calls). The nonce is in the signed request; with the owner seeds and ml_dsa_87_rnd, any implementation reproduces the signatures.";

// ---- worked examples of spec/carriers/http.md ----

/// One worked example, byte for byte from the specification.
pub struct ExampleDef {
    pub name: &'static str,
    pub object: &'static str,
    pub section: &'static str,
    pub description: &'static str,
    pub hex: String,
}

/// The `request-to-sign` of the H7 example, 143 bytes.
pub const H7_TO_SIGN: &str = "82716e69676874736964652072657175657374a601781b68747470733a2f2f64726f702e6578616d706c652e636f6d2f7631026347455403781a2f696e626f783f61667465723d616161616161646c637a327a61045820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855051a6b1683ca06507f3c9a51e2d04b86a1f05c3e9d2b7a14";

/// The inbox of the H8 example, 105 bytes.
pub const H8_INBOX: &str = "a20182a3015820afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a002190754031a6b167590a30158202c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba502190534031a6b1683a00248000000006b1683a0";

/// The empty inbox of the H8 example.
pub const H8_EMPTY: &str = "a201800248000000006b1683a0";

/// Every example, sorted by name.
pub fn example_defs() -> Vec<ExampleDef> {
    let mut defs = vec![
        ExampleDef {
            name: "ack",
            object: "ack",
            section: "H10",
            description: "The ack body of the H10 example: the ids of sealed/xwing-one-recipient and sealed/mlkem1024-p384-one-recipient, 69 bytes.",
            hex: ACK_HEX.into(),
        },
        ExampleDef {
            name: "inbox",
            object: "inbox",
            section: "H8",
            description: "The inbox response of the H8 example: two entries and next h'000000006b1683a0', 105 bytes.",
            hex: H8_INBOX.into(),
        },
        ExampleDef {
            name: "inbox-empty",
            object: "inbox",
            section: "H8",
            description: "The empty inbox of the H8 example.",
            hex: H8_EMPTY.into(),
        },
        ExampleDef {
            name: "request-to-sign",
            object: "request-to-sign",
            section: "H7",
            description: "The signed bytes of the H7 example (GET /inbox?after=aaaaaadlcz2za at 1796637642 with nonce h'7f3c9a51e2d04b86a1f05c3e9d2b7a14'), 143 bytes.",
            hex: H7_TO_SIGN.into(),
        },
    ];
    for code in ErrorCode::ALL {
        let name: &'static str = Box::leak(format!("error-{}", code.name()).into_boxed_str());
        let description: &'static str = Box::leak(
            format!(
                "The error body for {} ({}), sent with status {}.",
                code.name(),
                code.to_wire(),
                code.status()
            )
            .into_boxed_str(),
        );
        defs.push(ExampleDef {
            name,
            object: "error",
            section: "H4",
            description,
            hex: hex(&encode_error(code)),
        });
    }
    defs.sort_by_key(|d| d.name);
    defs
}

// ---- descriptors ----

/// One descriptor, signed by the owner key of signed/minimal.
pub struct DescriptorDef {
    pub name: &'static str,
    /// `None` if a drop starts with it, else the profile it refuses.
    pub refuses: Option<ProfileId>,
    pub description: &'static str,
}

/// Every descriptor, sorted by name.
pub fn descriptor_defs() -> Vec<DescriptorDef> {
    let def = |name, refuses, description| DescriptorDef {
        name,
        refuses,
        description,
    };
    let mut defs = vec![
        def(
            "drop",
            None,
            "The base drop: suites mlkem1024-p384 and xwing; recipients k1, k2 and k3 with keys for both; an http carrier at https://drop.example.com/v1 and an onion carrier at http://exampleabcxyz.onion/v1, neither with max; compact limit 262,144; profiles tip (archive), contact (ttl 86,400) and file.",
        ),
        def(
            "drop-large",
            None,
            "drop with a compact limit of 2,097,152 bytes.",
        ),
        def(
            "drop-max",
            None,
            "drop whose http carrier has max 1,024 and whose onion carrier has none.",
        ),
        def(
            "drop-message-cap",
            None,
            "drop with a compact limit of 1,200 and a message limit of 1,300 bytes: it takes uploads (H23), and the 1,332-byte sealed/xwing-one-recipient opens as an upload but is over the message cap at commit.",
        ),
        def(
            "drop-no-uploads",
            None,
            "drop with a message limit equal to its compact limit, 262,144: it takes no uploads (H23, decision 51).",
        ),
        def(
            "drop-huge",
            None,
            "drop with a compact limit of 4,194,304 bytes, so the 2,164,071-byte xwing-three-chunk-part can be posted whole.",
        ),
        def(
            "drop-mlkem-only",
            None,
            "drop with suites [81] (mlkem1024-p384) only.",
        ),
        def(
            "drop-offers-secret",
            Some(ProfileId::Secret),
            "drop that also offers the secret profile. A 0.1 drop refuses to start with it (H11); its message vectors give the result of the H6 checks alone.",
        ),
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

fn recipient(name: &str, kid: &[u8]) -> Recipient {
    Recipient {
        kid: Kid::new(kid).unwrap(),
        keys: [SuiteId::MlKem1024P384, SuiteId::XWing]
            .into_iter()
            .map(|suite| {
                let label = format!(
                    "nightside http vector recipient {name} {} {}",
                    hex(kid),
                    suite.name()
                );
                let pair = generate_key_pair(suite, Entropy::new(seed(&label))).unwrap();
                (suite, pair.public_key)
            })
            .collect(),
    }
}

/// The unsigned descriptor of a definition.
pub fn unsigned_descriptor(name: &str, owner: nightside_core::OwnerKey) -> UnsignedDescriptor {
    let rules = |ttl, archive| ProfileRules { ttl, archive };
    let mut profiles: nightside_core::Profiles = [
        (ProfileId::Tip, rules(None, true)),
        (ProfileId::Contact, rules(Some(86_400), false)),
        (ProfileId::File, rules(None, false)),
    ]
    .into_iter()
    .collect();
    let mut d = UnsignedDescriptor {
        v: 1,
        owner,
        suites: vec![SuiteId::MlKem1024P384, SuiteId::XWing],
        recipients: vec![
            recipient("drop", b"k1"),
            recipient("drop", b"k2"),
            recipient("drop", b"k3"),
        ],
        carriers: vec![
            Carrier {
                kind: CarrierKind::Http,
                addrs: vec![ADDR.into()],
                max: None,
            },
            Carrier {
                kind: CarrierKind::Onion,
                addrs: vec![ONION.into()],
                max: None,
            },
        ],
        limits: Limits {
            compact: 262_144,
            message: 2_147_483_648,
        },
        accepts: vec!["contact/v1".into(), "file/v1".into(), "tip/v1".into()],
        profiles: profiles.clone(),
        form: None,
    };
    match name {
        "drop" => {}
        "drop-large" => d.limits.compact = 2_097_152,
        "drop-max" => d.carriers[0].max = Some(1_024),
        "drop-message-cap" => {
            d.limits.compact = 1_200;
            d.limits.message = 1_300;
        }
        "drop-no-uploads" => d.limits.message = d.limits.compact,
        "drop-huge" => d.limits.compact = 4_194_304,
        "drop-mlkem-only" => d.suites = vec![SuiteId::MlKem1024P384],
        "drop-offers-secret" => {
            profiles.insert(ProfileId::Secret, rules(None, false));
            d.profiles = profiles;
        }
        other => panic!("no descriptor {other}"),
    }
    d
}

/// The signing entropy of a descriptor.
pub fn descriptor_entropy(name: &str) -> [u8; 32] {
    seed(&format!("nightside http vector descriptor {name}"))
}

/// A descriptor's bytes, signed.
pub fn descriptor_bytes(name: &str, owner: &OwnerKeyPair) -> Vec<u8> {
    unsigned_descriptor(name, owner.public.clone())
        .sign(&owner.private, Entropy::new(descriptor_entropy(name)))
        .unwrap()
        .encode()
        .unwrap()
}

// ---- envelopes ----

/// One envelope written here, made from a sealed vector with one defect.
pub struct EnvelopeDef {
    pub name: &'static str,
    /// The sealed vector it is made from, relative to test-vectors/v1/.
    pub base: &'static str,
    pub reason: &'static str,
}

const XWING: &str = "sealed/xwing-one-recipient.cbor";

/// Every envelope written here, sorted by name.
pub fn envelope_defs() -> Vec<EnvelopeDef> {
    let def = |name, reason| EnvelopeDef {
        name,
        base: XWING,
        reason,
    };
    let mut defs = vec![
        def(
            "duplicate-kid",
            "The header's wraps hold the same wrap twice, so two wraps share kid k1.",
        ),
        def(
            "enc-wrong-length",
            "The wrap's enc is 1,119 bytes, one short of the xwing Nenc of 1,120.",
        ),
        def("header-v2", "The header's v is 2. The rest is unchanged."),
        def("missing-sizes", "The header has no key 6 (sizes)."),
        def(
            "no-part",
            "The envelope holds the header alone, with no part.",
        ),
        def(
            "non-shortest",
            "The envelope's array head is written 0x98 0x03 instead of 0x83.",
        ),
        def(
            "part-empty",
            "Part 0 holds no chunk: the envelope is [header, [], part 1].",
        ),
        def(
            "part0-final-16-bytes",
            "Part 0's only chunk is cut to its first 16 bytes, under the 17 the final chunk of part 0 needs.",
        ),
        def(
            "sealed-marker",
            "The header carries 8: 1, the edge sealing marker, after its other keys.",
        ),
        def("trailing-byte", "One 0x00 byte follows the envelope."),
        def(
            "unknown-header-key",
            "The header carries 9: 0, a key the schema does not define, after its other keys.",
        ),
        def(
            "wrong-type",
            "Part 1's chunk is a text string (major type 3) of the same 48 bytes instead of a byte string.",
        ),
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

/// Replaces the one occurrence of `from` in `bytes` with `to`.
pub fn replace_once(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let hits: Vec<usize> = (0..=bytes.len() - from.len())
        .filter(|&i| &bytes[i..i + from.len()] == from)
        .collect();
    assert_eq!(hits.len(), 1, "pattern must occur exactly once");
    let at = hits[0];
    let mut out = bytes[..at].to_vec();
    out.extend_from_slice(to);
    out.extend_from_slice(&bytes[at + from.len()..]);
    out
}

/// The header map with `extra` appended and its head counting one more
/// entry (fewer than 23 entries, so the head is one byte).
fn header_plus(header: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut out = vec![header[0] + 1];
    out.extend_from_slice(&header[1..]);
    out.extend_from_slice(extra);
    out
}

/// An envelope's bytes from its header bytes and parts, encoded by hand
/// so the header bytes are kept exactly.
fn envelope_with(header: &[u8], parts: &[Vec<&[u8]>]) -> Vec<u8> {
    let tail = cbor::encode(|e| {
        e.array(|e| {
            for part in parts {
                e.array(|e| {
                    for chunk in part {
                        e.bytes(chunk);
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    })
    .unwrap();
    // The array of parts, as encoded, minus its head, after a head for
    // one more element. Every count here is below 23.
    assert!(tail[0] >= 0x80 && tail[0] < 0x97);
    let mut out = vec![tail[0] + 1];
    out.extend_from_slice(header);
    out.extend_from_slice(&tail[1..]);
    out
}

/// The bytes of an envelope definition.
pub fn envelope_bytes(name: &str) -> Vec<u8> {
    let base = read_v1(XWING);
    let envelope = Envelope::decode(&base).unwrap();
    let header = envelope.header_bytes().to_vec();
    let parts: Vec<Vec<&[u8]>> = envelope.parts().to_vec();
    let wrap = {
        // The one wrap map, as it sits in the header: a3 01 42 6b31 ...
        let start = header
            .windows(4)
            .position(|w| w == [0xa3, 0x01, 0x42, 0x6b])
            .unwrap();
        let end = header.windows(2).rposition(|w| w == [0x06, 0x81]).unwrap();
        header[start..end].to_vec()
    };
    match name {
        "duplicate-kid" => {
            let mut wraps = vec![0x82];
            wraps.extend_from_slice(&wrap);
            wraps.extend_from_slice(&wrap);
            let mut from = vec![0x81];
            from.extend_from_slice(&wrap);
            let h = replace_once(&header, &from, &wraps);
            envelope_with(&h, &parts)
        }
        "enc-wrong-length" => {
            let (mut h, parts) = envelope.clone().into_parts();
            h.wraps[0].enc.pop();
            let parts: Vec<Vec<&[u8]>> = parts;
            Envelope::new(h, parts).unwrap().encode().unwrap()
        }
        "header-v2" => {
            assert_eq!(&header[..3], [0xa5, 0x01, 0x01]);
            let mut h = header.clone();
            h[2] = 0x02;
            envelope_with(&h, &parts)
        }
        "missing-sizes" => {
            let h = replace_once(&header, &[0x06, 0x81, 0x18, 0x20], &[]);
            let mut h2 = vec![h[0] - 1];
            h2.extend_from_slice(&h[1..]);
            envelope_with(&h2, &parts)
        }
        "no-part" => envelope_with(&header, &[]),
        "non-shortest" => {
            assert_eq!(base[0], 0x83);
            let mut out = vec![0x98, 0x03];
            out.extend_from_slice(&base[1..]);
            out
        }
        "part-empty" => envelope_with(&header, &[Vec::new(), parts[1].clone()]),
        "part0-final-16-bytes" => {
            envelope_with(&header, &[vec![&parts[0][0][..16]], parts[1].clone()])
        }
        "sealed-marker" => envelope_with(&header_plus(&header, &[0x08, 0x01]), &parts),
        "trailing-byte" => {
            let mut out = base.clone();
            out.push(0x00);
            out
        }
        "unknown-header-key" => envelope_with(&header_plus(&header, &[0x09, 0x00]), &parts),
        "wrong-type" => {
            let chunk = parts[1][0];
            assert_eq!(chunk.len(), 48);
            let mut from = vec![0x58, 0x30];
            from.extend_from_slice(chunk);
            let mut to = vec![0x78, 0x30];
            to.extend_from_slice(chunk);
            replace_once(&base, &from, &to)
        }
        other => panic!("no envelope {other}"),
    }
}

// ---- owner requests ----

/// One owner request: a valid one, or one made from a valid `base` with
/// exactly one defect.
pub struct RequestDef {
    pub name: &'static str,
    pub base: Option<&'static str>,
    pub text: &'static str,
}

/// Every valid owner request, sorted by name.
pub fn valid_request_defs() -> Vec<RequestDef> {
    let def = |name, text| RequestDef {
        name,
        base: None,
        text,
    };
    let mut defs = vec![
        def("ack", "POST /v1/inbox/ack with the H10 example body."),
        def(
            "fetch",
            "GET /v1/messages/{id} with the H9 example id, the envelope id of sealed/xwing-one-recipient.",
        ),
        def("inbox", "GET /v1/inbox, the first page."),
        def(
            "inbox-after",
            "GET /v1/inbox?after=aaaaaadlcz2za, the target of the H7 example.",
        ),
        def(
            "inbox-time-300-early",
            "GET /v1/inbox signed 300 seconds before now: the edge of the window, still valid.",
        ),
        def(
            "inbox-time-300-late",
            "GET /v1/inbox signed 300 seconds after now: the edge of the window, still valid.",
        ),
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

/// Every invalid owner request, sorted by name. Each fails H7
/// "Verifying" for the one reason given.
pub fn invalid_request_defs() -> Vec<RequestDef> {
    let def = |name, base, text| RequestDef {
        name,
        base: Some(base),
        text,
    };
    let mut defs = vec![
        def(
            "ed25519-sig-flipped",
            "inbox",
            "Check 8: the lowest bit of the first byte of the Ed25519 signature flipped.",
        ),
        def(
            "extra-algorithm",
            "inbox",
            "Checks 2 and 8: owner-sig holds a third entry, -7 (ES256), with 64 bytes. A strict decoder rejects the unknown algorithm id.",
        ),
        def(
            "ml-dsa-87-sig-flipped",
            "inbox",
            "Check 8: the lowest bit of the first byte of the ML-DSA-87 signature flipped.",
        ),
        def(
            "no-field",
            "inbox",
            "Check 1: the request has no Authorization field.",
        ),
        def(
            "non-deterministic-cbor",
            "inbox",
            "Check 2: the owner-request's time is written with an 8-byte argument (0x1b) where 4 bytes suffice. The signatures cover those exact bytes.",
        ),
        def(
            "sig-missing-ed25519",
            "inbox",
            "Check 8: owner-sig holds only -50.",
        ),
        def(
            "sig-missing-ml-dsa-87",
            "inbox",
            "Check 8: owner-sig holds only -19.",
        ),
        def(
            "signed-with-descriptor-context",
            "inbox",
            "Check 8: both signatures are over [\"nightside descriptor\", owner-request] instead of [\"nightside request\", owner-request].",
        ),
        def(
            "signed-without-context",
            "inbox",
            "Check 8: both signatures are over the owner-request map alone, without the [\"nightside request\", ...] wrapper.",
        ),
        def(
            "time-301-early",
            "inbox",
            "Check 7: time is 301 seconds before now.",
        ),
        def(
            "time-301-late",
            "inbox",
            "Check 7: time is 301 seconds after now.",
        ),
        def(
            "token-over-cap",
            "inbox",
            "Check 1: the field value is 7,169 characters: the valid token after enough spaces to pass the cap of 7,168.",
        ),
        def(
            "token-padding",
            "inbox",
            "Check 1: the token ends in \"==\" padding.",
        ),
        def(
            "token-standard-alphabet",
            "inbox",
            "Check 1: the first '-' of the token is written '+', its standard base64 equivalent.",
        ),
        def(
            "trailing-bytes",
            "inbox",
            "Check 2: one 0x00 byte follows the owner-auth array inside the token.",
        ),
        def(
            "two-fields",
            "inbox",
            "Check 1: the request has the valid Authorization field twice.",
        ),
        def(
            "unknown-key",
            "inbox",
            "Check 2: the owner-request carries 7: \"x\", a key H7 does not define. The signatures cover those exact bytes.",
        ),
        def(
            "wrong-address",
            "inbox",
            "Check 3: addr is https://other.example.com/v1, which no carrier of the descriptor lists; the request target is the same /v1/inbox.",
        ),
        def(
            "wrong-body-hash",
            "ack",
            "Check 6: signed over the H10 example body; the request body is an ack of the first id alone.",
        ),
        def(
            "wrong-method",
            "inbox",
            "Check 4: signed with method POST; the request is GET.",
        ),
        def(
            "wrong-target",
            "inbox-after",
            "Check 5: signed with target /inbox; the request target is /v1/inbox?after=aaaaaadlcz2za.",
        ),
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

/// One owner request, built: the request a drop receives.
pub struct BuiltRequest {
    pub method: &'static str,
    pub target: String,
    pub body: Vec<u8>,
    pub authorization: Vec<String>,
    /// For a valid request: the owner-auth bytes, the request-to-sign
    /// bytes, the time and the signing entropy.
    pub owner_auth: Vec<u8>,
    pub to_sign: Vec<u8>,
    pub time: u64,
    pub entropy: [u8; 32],
}

/// What a valid request signs: method, target after the address, body,
/// time.
fn valid_shape(name: &str) -> (&'static str, String, Vec<u8>, u64) {
    match name {
        "ack" => ("POST", "/inbox/ack".into(), unhex(ACK_HEX), NOW),
        "fetch" => ("GET", format!("/messages/{FETCH_ID}"), Vec::new(), NOW),
        "inbox" => ("GET", "/inbox".into(), Vec::new(), NOW),
        "inbox-after" => ("GET", format!("/inbox?after={AFTER}"), Vec::new(), NOW),
        "inbox-time-300-early" => ("GET", "/inbox".into(), Vec::new(), NOW - 300),
        "inbox-time-300-late" => ("GET", "/inbox".into(), Vec::new(), NOW + 300),
        other => panic!("no valid request {other}"),
    }
}

/// The signing entropy of a request.
pub fn request_entropy(name: &str) -> [u8; 32] {
    seed(&format!("nightside http vector request {name}"))
}

/// Pure Ed25519 and pure ML-DSA-87 over `message` with the given ML-DSA
/// context and `rnd`, straight through libcrux.
pub fn raw_sign(
    key: &OwnerPrivateKey,
    message: &[u8],
    context: &[u8],
    rnd: [u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let ed = libcrux_ed25519::sign(message, key.ed25519_bytes()).unwrap();
    let pair = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(*key.ml_dsa_87_bytes());
    let ml = libcrux_ml_dsa::ml_dsa_87::sign(&pair.signing_key, message, context, rnd).unwrap();
    (ed.to_vec(), ml.as_slice().to_vec())
}

/// The CBOR of an `owner-sig` map from (alg, bytes) entries.
fn sig_map(entries: &[(i64, &[u8])]) -> Vec<u8> {
    cbor::encode(|e| {
        e.map(|m| {
            for (alg, sig) in entries {
                m.bytes(*alg, sig)?;
            }
            Ok(())
        })
    })
    .unwrap()
}

/// `[request, sig]` from their encoded bytes.
fn auth_of(request: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut out = vec![0x82];
    out.extend_from_slice(request);
    out.extend_from_slice(sig);
    out
}

/// `[context, request]` from the request's encoded bytes.
fn to_sign_of(context: &str, request: &[u8]) -> Vec<u8> {
    let mut out = cbor::encode(|e| {
        e.array(|e| {
            e.text(context);
            e.uint(0);
            Ok(())
        })
    })
    .unwrap();
    out.pop();
    out.extend_from_slice(request);
    out
}

/// The `owner-request` map bytes of a valid shape with `nonce`.
fn request_map(
    addr: &str,
    method: &str,
    target: &str,
    body: &[u8],
    time: u64,
    nonce: &[u8],
) -> Vec<u8> {
    nightside_core::OwnerRequest {
        addr: addr.into(),
        method: method.into(),
        target: target.into(),
        body: nightside_core::Sha256(sha256(body)),
        time,
        nonce: nonce.try_into().unwrap(),
    }
    .encode()
    .unwrap()
}

/// Signs request map bytes as `[context, map]` with the draws of
/// `entropy` after the nonce, and returns the owner-auth bytes.
fn signed_auth(owner: &OwnerKeyPair, map: &[u8], context: &str, entropy: [u8; 32]) -> Vec<u8> {
    let rnd = nonce_and_rnd(entropy).1;
    let (ed, ml) = raw_sign(&owner.private, &to_sign_of(context, map), b"", rnd);
    auth_of(map, &sig_map(&[(-19, &ed), (-50, &ml)]))
}

fn value_of(auth: &[u8]) -> String {
    nightside_core::owner_request::authorization_value(auth).unwrap()
}

/// Builds one request, valid or invalid.
pub fn build_request(name: &str, owner: &OwnerKeyPair) -> BuiltRequest {
    if let Some(def) = valid_request_defs().into_iter().find(|d| d.name == name) {
        let (method, target, body, time) = valid_shape(def.name);
        let entropy = request_entropy(def.name);
        let parts = nightside_core::RequestParts {
            addr: ADDR,
            method,
            target: &target,
            body: nightside_core::Sha256(sha256(&body)),
        };
        let auth =
            nightside_core::sign_owner_request(&owner.private, &parts, time, Entropy::new(entropy))
                .unwrap();
        let nonce = &nonce_and_rnd(entropy).0;
        let map = request_map(ADDR, method, &target, &body, time, nonce);
        // The library's bytes are the hand-built ones.
        assert_eq!(
            auth,
            signed_auth(owner, &map, nightside_core::REQUEST_CONTEXT, entropy)
        );
        return BuiltRequest {
            method,
            target: format!("/v1{target}"),
            body,
            authorization: vec![value_of(&auth)],
            to_sign: to_sign_of(nightside_core::REQUEST_CONTEXT, &map),
            owner_auth: auth,
            time,
            entropy,
        };
    }
    let def = invalid_request_defs()
        .into_iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("no request {name}"));
    let base = build_request(def.base.unwrap(), owner);
    let (method, target, body, time) = valid_shape(def.base.unwrap());
    let entropy = request_entropy(def.name);
    let nonce = nonce_and_rnd(entropy).0;
    let context = nightside_core::REQUEST_CONTEXT;
    let map = |addr: &str, method: &str, target: &str, time: u64| {
        request_map(addr, method, target, &body, time, &nonce)
    };
    let valid_map = map(ADDR, method, &target, time);
    let sign = |m: &[u8]| signed_auth(owner, m, context, entropy);
    let mut out = BuiltRequest {
        authorization: Vec::new(),
        owner_auth: Vec::new(),
        to_sign: Vec::new(),
        time,
        entropy,
        ..base
    };
    let set = |out: &mut BuiltRequest, auth: Vec<u8>| {
        out.authorization = vec![value_of(&auth)];
        out.owner_auth = auth;
    };
    match name {
        "wrong-address" => set(
            &mut out,
            sign(&map("https://other.example.com/v1", method, &target, time)),
        ),
        "wrong-method" => set(&mut out, sign(&map(ADDR, "POST", &target, time))),
        "wrong-target" => set(&mut out, sign(&map(ADDR, method, "/inbox", time))),
        "wrong-body-hash" => {
            set(&mut out, sign(&valid_map));
            out.body =
                nightside_carriers::http::Ack(vec![unhex(&ACK_HEX[6..70]).try_into().unwrap()])
                    .encode()
                    .unwrap();
        }
        "time-301-early" => set(&mut out, sign(&map(ADDR, method, &target, NOW - 301))),
        "time-301-late" => set(&mut out, sign(&map(ADDR, method, &target, NOW + 301))),
        "ed25519-sig-flipped"
        | "ml-dsa-87-sig-flipped"
        | "sig-missing-ed25519"
        | "sig-missing-ml-dsa-87"
        | "extra-algorithm" => {
            let rnd = nonce_and_rnd(entropy).1;
            let (mut ed, mut ml) =
                raw_sign(&owner.private, &to_sign_of(context, &valid_map), b"", rnd);
            let sig = match name {
                "ed25519-sig-flipped" => {
                    ed[0] ^= 1;
                    sig_map(&[(-19, &ed), (-50, &ml)])
                }
                "ml-dsa-87-sig-flipped" => {
                    ml[0] ^= 1;
                    sig_map(&[(-19, &ed), (-50, &ml)])
                }
                "sig-missing-ed25519" => sig_map(&[(-50, &ml)]),
                "sig-missing-ml-dsa-87" => sig_map(&[(-19, &ed)]),
                _ => sig_map(&[(-7, &[0x07; 64]), (-19, &ed), (-50, &ml)]),
            };
            set(&mut out, auth_of(&valid_map, &sig));
        }
        "signed-without-context" => {
            let rnd = nonce_and_rnd(entropy).1;
            let (ed, ml) = raw_sign(&owner.private, &valid_map, b"", rnd);
            set(
                &mut out,
                auth_of(&valid_map, &sig_map(&[(-19, &ed), (-50, &ml)])),
            );
        }
        "signed-with-descriptor-context" => {
            set(
                &mut out,
                signed_auth(owner, &valid_map, DESCRIPTOR_CONTEXT, entropy),
            );
        }
        "non-deterministic-cbor" => {
            let mut from = vec![0x05, 0x1a];
            from.extend_from_slice(&(time as u32).to_be_bytes());
            let mut to = vec![0x05, 0x1b];
            to.extend_from_slice(&time.to_be_bytes());
            set(&mut out, sign(&replace_once(&valid_map, &from, &to)));
        }
        "unknown-key" => {
            let mut extended = vec![valid_map[0] + 1];
            extended.extend_from_slice(&valid_map[1..]);
            extended.extend_from_slice(&[0x07, 0x61, b'x']);
            set(&mut out, sign(&extended));
        }
        "trailing-bytes" => {
            let mut auth = sign(&valid_map);
            auth.push(0x00);
            set(&mut out, auth);
        }
        "no-field" => {
            out.owner_auth = sign(&valid_map);
        }
        "two-fields" => {
            let auth = sign(&valid_map);
            out.authorization = vec![value_of(&auth), value_of(&auth)];
            out.owner_auth = auth;
        }
        "token-padding" | "token-standard-alphabet" | "token-over-cap" => {
            let auth = sign(&valid_map);
            let token = nightside_core::owner_request::token(&auth);
            let value = match name {
                "token-padding" => {
                    assert_eq!(token.len() % 4, 2);
                    format!("Nightside {token}==")
                }
                "token-standard-alphabet" => format!("Nightside {}", token.replacen('-', "+", 1)),
                _ => {
                    let spaces = nightside_core::AUTHORIZATION_MAX_LEN + 1 - 9 - token.len();
                    format!("Nightside{}{token}", " ".repeat(spaces))
                }
            };
            out.authorization = vec![value];
            out.owner_auth = auth;
        }
        other => panic!("no invalid request {other}"),
    }
    out
}

/// requests/NAME.json.
pub fn request_json(def: &RequestDef, b: &BuiltRequest, owner: &OwnerKeyPair) -> String {
    let mut out = String::from("{\n");
    writeln!(out, "  \"name\": {},", json_str(def.name)).unwrap();
    match def.base {
        None => {
            writeln!(out, "  \"description\": {},", json_str(def.text)).unwrap();
            writeln!(out, "  \"expect\": \"valid\",").unwrap();
        }
        Some(base) => {
            writeln!(out, "  \"base\": {},", json_str(base)).unwrap();
            writeln!(out, "  \"reason\": {},", json_str(def.text)).unwrap();
            writeln!(out, "  \"expect\": \"RequestAuth\",").unwrap();
        }
    }
    writeln!(out, "  \"descriptor\": \"signed/minimal.cbor\",").unwrap();
    writeln!(out, "  \"now\": {NOW},").unwrap();
    writeln!(out, "  \"method\": \"{}\",", b.method).unwrap();
    writeln!(out, "  \"target\": {},", json_str(&b.target)).unwrap();
    writeln!(out, "  \"body\": \"{}\",", hex(&b.body)).unwrap();
    let fields: Vec<String> = b.authorization.iter().map(|v| json_str(v)).collect();
    writeln!(out, "  \"authorization\": [{}],", fields.join(", ")).unwrap();
    if def.base.is_none() {
        let (nonce, rnd) = nonce_and_rnd(b.entropy);
        writeln!(out, "  \"request_to_sign\": \"{}\",", hex(&b.to_sign)).unwrap();
        writeln!(out, "  \"replay_hash\": \"{}\",", hex(&sha256(&b.to_sign))).unwrap();
        writeln!(out, "  \"time\": {},", b.time).unwrap();
        writeln!(out, "  \"nonce\": \"{}\",", hex(&nonce)).unwrap();
        writeln!(out, "  \"ml_dsa_87_rnd\": \"{}\",", hex(&rnd)).unwrap();
        writeln!(out, "  \"sign_entropy\": \"{}\",", hex(&b.entropy)).unwrap();
        writeln!(
            out,
            "  \"owner_ed25519_seed\": \"{}\",",
            hex(owner.private.ed25519_bytes())
        )
        .unwrap();
        writeln!(
            out,
            "  \"owner_ml_dsa_87_seed\": \"{}\",",
            hex(owner.private.ml_dsa_87_bytes())
        )
        .unwrap();
        writeln!(out, "  \"sign_note\": {},", json_str(SIGN_NOTE)).unwrap();
    }
    writeln!(out, "  \"owner_note\": {}", json_str(OWNER_NOTE)).unwrap();
    out.push_str("}\n");
    out
}

// ---- POST {addr}/messages ----

/// One `POST /v1/messages` request and the answer H6 gives it.
pub struct MessageDef {
    pub name: &'static str,
    /// The descriptor, relative to test-vectors/v1/.
    pub descriptor: &'static str,
    /// The body, relative to test-vectors/v1/.
    pub body: &'static str,
    /// The one Content-Type value, or none.
    pub content_type: Option<&'static str>,
    /// The carrier address the request came through, if the drop knows.
    pub via: Option<&'static str>,
    /// Whether the drop has room (H6 step 10).
    pub room: bool,
    /// The expected code; `None` is 204 with the profile and ttl below.
    pub code: Option<ErrorCode>,
    pub profile: Option<ProfileId>,
    pub ttl: Option<u64>,
    pub text: &'static str,
}

/// Every message vector, sorted by name.
pub fn message_defs() -> Vec<MessageDef> {
    const D: &str = "http/descriptors/drop.cbor";
    const CBOR: Option<&str> = Some("application/cbor");
    let reject = |name, descriptor, body, code, text| MessageDef {
        name,
        descriptor,
        body,
        content_type: CBOR,
        via: None,
        room: true,
        code: Some(code),
        profile: None,
        ttl: None,
        text,
    };
    let accept = |name, descriptor, body, profile, ttl, text| MessageDef {
        name,
        descriptor,
        body,
        content_type: CBOR,
        via: None,
        room: true,
        code: None,
        profile: Some(profile),
        ttl: Some(ttl),
        text,
    };
    use ErrorCode as E;
    let mut defs = vec![
        accept(
            "accept-minimal",
            "signed/minimal.cbor",
            XWING,
            ProfileId::Tip,
            7_776_000,
            "sealed/xwing-one-recipient against signed/minimal: every check passes (the H6 example).",
        ),
        accept(
            "accept-xwing",
            D,
            XWING,
            ProfileId::Tip,
            7_776_000,
            "sealed/xwing-one-recipient against drop.",
        ),
        accept(
            "accept-mlkem",
            D,
            "sealed/mlkem1024-p384-one-recipient.cbor",
            ProfileId::Tip,
            7_776_000,
            "sealed/mlkem1024-p384-one-recipient against drop.",
        ),
        accept(
            "accept-contact-ttl",
            D,
            "sealed/xwing-three-recipients.cbor",
            ProfileId::Contact,
            86_400,
            "sealed/xwing-three-recipients (contact, kids k1 to k3) against drop: the descriptor's ttl of 86,400 overrides the default.",
        ),
        accept(
            "accept-file",
            D,
            "sealed/mlkem1024-p384-three-recipients.cbor",
            ProfileId::File,
            604_800,
            "sealed/mlkem1024-p384-three-recipients (file) against drop.",
        ),
        accept(
            "accept-zero-length-part",
            D,
            "sealed/mlkem1024-p384-zero-and-one-byte-parts.cbor",
            ProfileId::Tip,
            7_776_000,
            "A part of padded size 0 (one 16-byte chunk) passes the layout check.",
        ),
        accept(
            "accept-two-chunks",
            "http/descriptors/drop-large.cbor",
            "sealed/xwing-large-part.cbor",
            ProfileId::File,
            604_800,
            "sealed/xwing-large-part (two chunks in part 1) against drop-large.",
        ),
        accept(
            "accept-bad-tag",
            D,
            "sealed/invalid/invalid-chunk-tag.cbor",
            ProfileId::Tip,
            7_776_000,
            "A chunk whose tag fails: the drop cannot tell and commits it (H6, reject table note).",
        ),
        accept(
            "accept-size-not-padme",
            D,
            "sealed/invalid/invalid-size-not-padme.cbor",
            ProfileId::Tip,
            7_776_000,
            "A size that is not Padme of the part size, with chunk lengths that match it: the drop cannot tell and commits it.",
        ),
        MessageDef {
            via: Some(ONION),
            ..accept(
                "accept-via-onion",
                "http/descriptors/drop-max.cbor",
                XWING,
                ProfileId::Tip,
                7_776_000,
                "Through the onion address of drop-max, whose carrier has no max: the cap is limits.compact.",
            )
        },
        MessageDef {
            content_type: None,
            ..reject(
                "media-type-missing",
                D,
                XWING,
                E::MediaType,
                "No Content-Type.",
            )
        },
        MessageDef {
            content_type: Some("text/plain"),
            ..reject(
                "media-type-other",
                D,
                XWING,
                E::MediaType,
                "Content-Type: text/plain.",
            )
        },
        MessageDef {
            content_type: Some("application/cbor; charset=utf-8"),
            ..reject(
                "media-type-parameter",
                D,
                XWING,
                E::MediaType,
                "Content-Type with a parameter.",
            )
        },
        reject(
            "too-large-compact",
            D,
            "sealed/xwing-large-part.cbor",
            E::TooLarge,
            "1,082,697 bytes against a compact limit of 262,144.",
        ),
        MessageDef {
            via: Some(ADDR),
            ..reject(
                "too-large-max",
                "http/descriptors/drop-max.cbor",
                XWING,
                E::TooLarge,
                "Through the http address of drop-max: 1,332 bytes against its carrier's max of 1,024.",
            )
        },
        reject(
            "too-large-max-unknown-carrier",
            "http/descriptors/drop-max.cbor",
            XWING,
            E::TooLarge,
            "drop-max when the drop cannot tell the carrier: the smallest max of its http and onion carriers, 1,024, applies.",
        ),
        reject(
            "malformed-non-shortest",
            D,
            "http/envelopes/non-shortest.cbor",
            E::Malformed,
            "Not deterministic CBOR.",
        ),
        reject(
            "malformed-trailing-byte",
            D,
            "http/envelopes/trailing-byte.cbor",
            E::Malformed,
            "A byte after the envelope.",
        ),
        reject(
            "malformed-unknown-key",
            D,
            "http/envelopes/unknown-header-key.cbor",
            E::Malformed,
            "An unknown header key.",
        ),
        reject(
            "malformed-wrong-type",
            D,
            "http/envelopes/wrong-type.cbor",
            E::Malformed,
            "A chunk of the wrong type.",
        ),
        reject(
            "malformed-missing-field",
            D,
            "http/envelopes/missing-sizes.cbor",
            E::Malformed,
            "A missing header field.",
        ),
        reject(
            "malformed-version",
            D,
            "http/envelopes/header-v2.cbor",
            E::Malformed,
            "Header v is 2.",
        ),
        reject(
            "malformed-duplicate-kid",
            D,
            "http/envelopes/duplicate-kid.cbor",
            E::Malformed,
            "Two wraps with the same kid.",
        ),
        reject(
            "malformed-no-part",
            D,
            "http/envelopes/no-part.cbor",
            E::Malformed,
            "No part.",
        ),
        reject(
            "malformed-part-empty",
            D,
            "http/envelopes/part-empty.cbor",
            E::Malformed,
            "A part with no chunk.",
        ),
        reject(
            "suite",
            "http/descriptors/drop-mlkem-only.cbor",
            XWING,
            E::Suite,
            "An xwing envelope against a descriptor whose suites is [81] (the H6 example).",
        ),
        reject(
            "profile-not-offered",
            "signed/minimal.cbor",
            "sealed/xwing-three-recipients.cbor",
            E::Profile,
            "A contact envelope against signed/minimal, which offers tip only.",
        ),
        reject(
            "profile-not-taken",
            "http/descriptors/drop-offers-secret.cbor",
            "sealed/invalid/invalid-header-byte-changed.cbor",
            E::Profile,
            "A secret envelope against a descriptor that offers secret: a 0.1 drop does not take it.",
        ),
        reject(
            "profile-before-sealed",
            "http/descriptors/drop-offers-secret.cbor",
            "sealed/mlkem1024-p384-all-fields.cbor",
            E::Profile,
            "A secret envelope with the sealed marker: the profile check (step 6) comes first.",
        ),
        reject(
            "profile-hook",
            D,
            "sealed/xwing-zero-parts.cbor",
            E::Profile,
            "A hook envelope: not offered by drop, and not taken by a 0.1 drop.",
        ),
        reject(
            "sealed",
            D,
            "http/envelopes/sealed-marker.cbor",
            E::Sealed,
            "The header has the sealed marker.",
        ),
        reject(
            "recipient-unknown-kid",
            D,
            "sealed/invalid/invalid-wrap-kid-changed.cbor",
            E::Recipient,
            "A wrap with kid k9, which no recipient has.",
        ),
        reject(
            "recipient-no-key-for-suite",
            "signed/several-recipients.cbor",
            XWING,
            E::Recipient,
            "An xwing wrap for k1, which has an mlkem1024-p384 key only in signed/several-recipients.",
        ),
        reject(
            "recipient-enc-length",
            D,
            "http/envelopes/enc-wrong-length.cbor",
            E::Recipient,
            "A wrap's enc is 1,119 bytes for xwing.",
        ),
        reject(
            "recipient-enc-of-other-suite",
            D,
            "sealed/invalid/invalid-suite-not-held.cbor",
            E::Recipient,
            "An mlkem1024-p384 header with an enc of the xwing length, 1,120 instead of 1,665.",
        ),
        reject(
            "recipient-key-length",
            D,
            "sealed/invalid/invalid-wrap-cek-31-bytes.cbor",
            E::Recipient,
            "A wrap's key is 47 bytes.",
        ),
        reject(
            "layout-part-missing",
            D,
            "sealed/invalid/invalid-part-missing.cbor",
            E::Layout,
            "The envelope holds part 0 only while sizes has one entry.",
        ),
        reject(
            "layout-chunk-count",
            D,
            "sealed/invalid/invalid-chunk-duplicated.cbor",
            E::Layout,
            "Part 1 has two chunks where its padded size gives one.",
        ),
        reject(
            "layout-chunk-after-final",
            D,
            "sealed/invalid/invalid-chunk-after-final.cbor",
            E::Layout,
            "Part 1 has a chunk after its final one.",
        ),
        reject(
            "layout-chunk-length",
            D,
            "sealed/invalid/invalid-final-chunk-short.cbor",
            E::Layout,
            "Part 1's chunk is 47 bytes where its padded size of 32 gives 48.",
        ),
        reject(
            "layout-part0-non-final",
            D,
            "sealed/invalid/invalid-part0-short-non-final.cbor",
            E::Layout,
            "A non-final chunk of part 0 is not 1,048,592 bytes.",
        ),
        reject(
            "layout-part0-final-short",
            D,
            "http/envelopes/part0-final-16-bytes.cbor",
            E::Layout,
            "The final chunk of part 0 is 16 bytes, under 17.",
        ),
        MessageDef {
            room: false,
            ..reject(
                "full",
                D,
                XWING,
                E::Full,
                "The drop has no room for the message (step 10).",
            )
        },
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

// ---- index.json and the file set ----

/// index.json.
pub fn index_json() -> String {
    let mut out = String::from("{\n");
    out.push_str(&uploads::index_list());
    out.push_str(&receipts::index_list());
    out.push_str("  \"examples\": [\n");
    let examples = example_defs();
    for (i, d) in examples.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"object\": {}, \"file\": {}, \"section\": {}, \"description\": {}}}{}",
            json_str(d.name),
            json_str(d.object),
            json_str(&format!("examples/{}.cbor", d.name)),
            json_str(d.section),
            json_str(d.description),
            if i + 1 < examples.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"descriptors\": [\n");
    let descriptors = descriptor_defs();
    for (i, d) in descriptors.iter().enumerate() {
        let start = match d.refuses {
            None => "start".to_string(),
            Some(p) => format!("refuse: offers {p}"),
        };
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"drop\": {}, \"sign_entropy\": \"{}\", \"ml_dsa_87_rnd\": \"{}\", \"description\": {}}}{}",
            json_str(d.name),
            json_str(&format!("descriptors/{}.cbor", d.name)),
            json_str(&start),
            hex(&descriptor_entropy(d.name)),
            hex(&draws(descriptor_entropy(d.name), 32)),
            json_str(d.description),
            if i + 1 < descriptors.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"envelopes\": [\n");
    let envelopes = envelope_defs();
    for (i, d) in envelopes.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"base\": {}, \"reason\": {}}}{}",
            json_str(d.name),
            json_str(&format!("envelopes/{}.cbor", d.name)),
            json_str(d.base),
            json_str(d.reason),
            if i + 1 < envelopes.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"owner_requests\": [\n");
    let requests: Vec<RequestDef> = valid_request_defs()
        .into_iter()
        .chain(invalid_request_defs())
        .collect();
    for (i, d) in requests.iter().enumerate() {
        let (expect, base) = match d.base {
            None => ("valid", String::new()),
            Some(b) => ("RequestAuth", format!(", \"base\": {}", json_str(b))),
        };
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"expect\": \"{expect}\"{base}, \"description\": {}}}{}",
            json_str(d.name),
            json_str(&format!("requests/{}.json", d.name)),
            json_str(d.text),
            if i + 1 < requests.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"messages\": [\n");
    let messages = message_defs();
    for (i, d) in messages.iter().enumerate() {
        let status = d.code.map_or(204, ErrorCode::status);
        writeln!(
            out,
            "    {{\"name\": {}, \"descriptor\": {}, \"body\": {}, \"content_type\": {}, \"via\": {}, \"room\": {}, \"status\": {status}, \"code\": {}, \"profile\": {}, \"ttl\": {}, \"description\": {}}}{}",
            json_str(d.name),
            json_str(d.descriptor),
            json_str(d.body),
            json_opt(d.content_type),
            json_opt(d.via),
            d.room,
            json_opt(d.code.map(ErrorCode::name)),
            json_opt(d.profile.map(ProfileId::name)),
            d.ttl.map_or_else(|| "null".into(), |t| t.to_string()),
            json_str(d.text),
            if i + 1 < messages.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n");
    out.push_str(&noscript::index_lists());
    out.push_str("}\n");
    out
}

/// Every file of test-vectors/v1/http/, path relative to it, with its
/// contents, sorted by path.
pub fn all_files() -> Vec<(String, Vec<u8>)> {
    let owner = owner();
    let mut files = Vec::new();
    for d in example_defs() {
        files.push((format!("examples/{}.cbor", d.name), unhex(&d.hex)));
    }
    for d in descriptor_defs() {
        files.push((
            format!("descriptors/{}.cbor", d.name),
            descriptor_bytes(d.name, &owner),
        ));
    }
    for d in envelope_defs() {
        files.push((format!("envelopes/{}.cbor", d.name), envelope_bytes(d.name)));
    }
    for d in valid_request_defs().iter().chain(&invalid_request_defs()) {
        let built = build_request(d.name, &owner);
        files.push((
            format!("requests/{}.json", d.name),
            request_json(d, &built, &owner).into_bytes(),
        ));
    }
    files.extend(noscript::files());
    files.extend(uploads::files());
    files.extend(receipts::files());
    files.push(("index.json".into(), index_json().into_bytes()));
    files.sort();
    files
}
