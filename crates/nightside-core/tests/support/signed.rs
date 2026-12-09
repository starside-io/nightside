// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The signed descriptor test vectors of test-vectors/v1/signed/, defined
//! once.
//!
//! Shared by tests/signed_vectors.rs (checks the files) and
//! examples/signed-vectors.rs (writes them), each through `#[path]`. It
//! holds every input and seed, builds each vector in memory, and writes
//! its JSON by hand, so nothing ever parses JSON.
//!
//! The names and expectations are available under `seal` alone, so the
//! checks that only need verification run there too. Building the vectors
//! needs `open` (owner key generation and signing).

#![allow(dead_code)]

use std::fmt::Write as _;
use std::string::String;
use std::vec::Vec;

use nightside_core::Error;
#[cfg(feature = "open")]
use nightside_core::{
    Carrier, CarrierKind, DESCRIPTOR_CONTEXT, Descriptor, Entropy, Kid, Limits, OwnerKey,
    OwnerKeyPair, OwnerPrivateKey, OwnerSig, ProfileId, ProfileRules, Recipient, Sha256, SigAlg,
    SuiteId, UnsignedDescriptor, generate_key_pair, generate_owner_keys,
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

/// A fixed 32-byte seed: SHA-256 of a label.
pub fn seed(label: &str) -> [u8; 32] {
    sha256(label.as_bytes())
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

pub const SEED_NOTE: &str = "Informative, for this implementation only: owner_entropy is the 32 bytes nightside-core seeded its HMAC-DRBG with to generate the owner key (two 32-byte draws: the Ed25519 seed, then the ML-DSA-87 seed); sign_entropy is the 32 bytes it seeded the generator with to sign (the ML-DSA-87 rnd is one 32-byte draw). spec/sealing.md S10 specifies no DRBG. The seeds and rnd are what Ed25519 and ML-DSA-87 consume, so any implementation can reproduce the signatures from them.";

pub const KEY_NOTE: &str = "owner_ed25519_seed is the 32-byte Ed25519 private key of RFC 8032 section 5.1.5; owner_ml_dsa_87_seed is the 32-byte seed xi of FIPS 204 ML-DSA.KeyGen_internal. Ed25519 signs as pure Ed25519; ML-DSA-87 signs as pure ML-DSA (FIPS 204 ML-DSA.Sign) with an empty context and the given rnd.";

pub const RECIPIENT_NOTE: &str = "Recipient public keys are real keys from nightside-core generate_key_pair, seeded with SHA-256 of \"nightside signed vector recipient NAME KID SUITE\" (kid in hex, suite by name). They are not needed to check the signature.";

// ---- definitions ----

/// One valid signed descriptor.
#[derive(Clone, Copy)]
pub struct ValidDef {
    pub name: &'static str,
    pub description: &'static str,
}

/// Every valid vector, sorted by name.
pub fn valid_defs() -> Vec<ValidDef> {
    let mut defs = vec![
        ValidDef {
            name: "all-fields",
            description: "Every optional field: carriers of all four kinds, one with max, profile rules with ttl and archive, and form. One recipient with keys for both suites.",
        },
        ValidDef {
            name: "minimal",
            description: "Only required fields: one suite (xwing), one recipient, one http carrier, one message type, one profile with no rules.",
        },
        ValidDef {
            name: "several-recipients",
            description: "Three recipients across both suites: one mlkem1024-p384 only, one xwing only, one with both.",
        },
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

/// One descriptor `verify` must reject, made from the valid vector `base`
/// with exactly one defect.
#[derive(Clone, Copy)]
pub struct InvalidDef {
    pub name: &'static str,
    pub base: &'static str,
    pub reason: &'static str,
    pub expect: Error,
}

/// Every invalid vector, sorted by name.
pub fn invalid_defs() -> Vec<InvalidDef> {
    let def = |name, reason, expect| InvalidDef {
        name,
        base: "minimal",
        reason,
        expect,
    };
    let mut defs = vec![
        def(
            "archive-on-file",
            "profiles also offers file (4) with archive set ({1: {}, 4: {2: true}}), and both signatures are valid over that body. Archive is allowed on tip only, so the decoder already rejects it.",
            Error::ArchiveNotAllowed,
        ),
        def(
            "archive-on-secret",
            "profiles also offers secret (2) with archive set ({1: {}, 2: {2: true}}), and both signatures are valid over that body. Archive is allowed on tip only, so the decoder already rejects it.",
            Error::ArchiveNotAllowed,
        ),
        def(
            "body-byte-changed",
            "One byte of the signed body changed after signing: the message type tip/v1 became tip/v2.",
            Error::SignatureInvalid,
        ),
        def(
            "ed25519-key-swapped",
            "The Ed25519 key in owner replaced with another valid Ed25519 key; the signatures are unchanged.",
            Error::SignatureInvalid,
        ),
        def(
            "ed25519-sig-bit-flipped",
            "The lowest bit of the first byte of the Ed25519 signature flipped.",
            Error::SignatureInvalid,
        ),
        def(
            "ed25519-sig-truncated",
            "The Ed25519 signature truncated to 63 bytes.",
            Error::InvalidLength,
        ),
        def(
            "ml-dsa-87-context-string",
            "The ML-DSA-87 signature made with the context string \"nightside descriptor\" instead of the empty context.",
            Error::SignatureInvalid,
        ),
        def(
            "ml-dsa-87-key-swapped",
            "The ML-DSA-87 key in owner replaced with another valid ML-DSA-87 key; the signatures are unchanged.",
            Error::SignatureInvalid,
        ),
        def(
            "ml-dsa-87-sig-bit-flipped",
            "The lowest bit of the first byte of the ML-DSA-87 signature flipped.",
            Error::SignatureInvalid,
        ),
        def(
            "ml-dsa-87-sig-wrong-length",
            "The ML-DSA-87 signature truncated to 4,626 bytes.",
            Error::InvalidLength,
        ),
        def(
            "owner-only-ed25519",
            "owner holds only -19 (sig holds only -19 too, a valid Ed25519 signature over the changed body). The decoder already rejects it.",
            Error::AlgorithmSet,
        ),
        def(
            "sig-missing-ed25519",
            "sig holds only -50. The decoder already rejects it.",
            Error::AlgorithmSet,
        ),
        def(
            "sig-missing-ml-dsa-87",
            "sig holds only -19. The decoder already rejects it.",
            Error::AlgorithmSet,
        ),
        def(
            "signed-without-context",
            "Both signatures made over the unsigned descriptor bytes alone, without the [\"nightside descriptor\", ...] wrapper.",
            Error::SignatureInvalid,
        ),
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

// ---- building ----

/// The owner key pair of a vector.
#[cfg(feature = "open")]
pub fn owner_entropy(name: &str) -> [u8; 32] {
    seed(&format!("nightside signed vector owner {name}"))
}

/// The signing entropy of a vector.
#[cfg(feature = "open")]
pub fn sign_entropy(name: &str) -> [u8; 32] {
    seed(&format!("nightside signed vector sign {name}"))
}

/// The first 32 bytes the generator seeded with `entropy` gives: the
/// ML-DSA-87 `rnd` when signing.
#[cfg(feature = "open")]
pub fn first_draw(entropy: [u8; 32]) -> [u8; 32] {
    use hpke_rs_crypto::TryRng;
    let mut prng = hpke_rs_libcrux::HpkeLibcruxPrng::try_from_seed(entropy).unwrap();
    let mut out = [0u8; 32];
    prng.try_fill_bytes(&mut out).unwrap();
    out
}

#[cfg(feature = "open")]
fn recipient(name: &str, kid: &[u8], suites: &[SuiteId]) -> Recipient {
    Recipient {
        kid: Kid::new(kid).unwrap(),
        keys: suites
            .iter()
            .map(|&suite| {
                let label = format!(
                    "nightside signed vector recipient {name} {} {}",
                    hex(kid),
                    suite.name()
                );
                let pair = generate_key_pair(suite, Entropy::new(seed(&label))).unwrap();
                (suite, pair.public_key)
            })
            .collect(),
    }
}

#[cfg(feature = "open")]
fn http(addr: &str) -> Carrier {
    Carrier {
        kind: CarrierKind::Http,
        addrs: vec![addr.into()],
        max: None,
    }
}

#[cfg(feature = "open")]
const LIMITS: Limits = Limits {
    compact: 262_144,
    message: 2_147_483_648,
};

/// The unsigned descriptor of a valid vector, for `owner`.
#[cfg(feature = "open")]
pub fn unsigned(name: &str, owner: OwnerKey) -> UnsignedDescriptor {
    match name {
        "minimal" => UnsignedDescriptor {
            v: 1,
            owner,
            suites: vec![SuiteId::XWing],
            recipients: vec![recipient(name, b"k1", &[SuiteId::XWing])],
            carriers: vec![http("https://drop.example.com/v1")],
            limits: LIMITS,
            accepts: vec!["tip/v1".into()],
            profiles: [(ProfileId::Tip, ProfileRules::default())]
                .into_iter()
                .collect(),
            form: None,
        },
        "all-fields" => UnsignedDescriptor {
            v: 1,
            owner,
            suites: vec![SuiteId::MlKem1024P384, SuiteId::XWing],
            recipients: vec![recipient(
                name,
                b"desk",
                &[SuiteId::MlKem1024P384, SuiteId::XWing],
            )],
            carriers: vec![
                http("https://drop.example.com/v1"),
                Carrier {
                    kind: CarrierKind::Onion,
                    addrs: vec!["http://exampleabcxyz.onion/v1".into()],
                    max: None,
                },
                Carrier {
                    kind: CarrierKind::Dns,
                    addrs: vec!["in.drop.example.com".into()],
                    max: Some(2_048),
                },
                Carrier {
                    kind: CarrierKind::Relay,
                    addrs: vec![
                        "wss://relay-one.example".into(),
                        "wss://relay-two.example".into(),
                    ],
                    max: None,
                },
            ],
            limits: LIMITS,
            accepts: vec!["contact/v1".into(), "tip/v1".into(), "secret/v1".into()],
            profiles: [
                (ProfileId::Contact, ProfileRules::default()),
                (
                    ProfileId::Tip,
                    ProfileRules {
                        ttl: Some(7_776_000),
                        archive: true,
                    },
                ),
                (
                    ProfileId::Secret,
                    ProfileRules {
                        ttl: Some(86_400),
                        archive: false,
                    },
                ),
            ]
            .into_iter()
            .collect(),
            form: Some(Sha256(seed("nightside signed vector form bundle"))),
        },
        "several-recipients" => UnsignedDescriptor {
            v: 1,
            owner,
            suites: vec![SuiteId::MlKem1024P384, SuiteId::XWing],
            recipients: vec![
                recipient(name, b"k1", &[SuiteId::MlKem1024P384]),
                recipient(name, b"k2", &[SuiteId::XWing]),
                recipient(name, b"k3", &[SuiteId::MlKem1024P384, SuiteId::XWing]),
            ],
            carriers: vec![http("https://drop.example.com/v1")],
            limits: LIMITS,
            accepts: vec!["contact/v1".into(), "tip/v1".into()],
            profiles: [
                (ProfileId::Contact, ProfileRules::default()),
                (ProfileId::Tip, ProfileRules::default()),
            ]
            .into_iter()
            .collect(),
            form: None,
        },
        other => panic!("no valid vector {other}"),
    }
}

/// A valid vector, built.
#[cfg(feature = "open")]
pub struct Built {
    pub def: ValidDef,
    pub owner: OwnerKeyPair,
    pub descriptor: Descriptor,
    pub bytes: Vec<u8>,
}

#[cfg(feature = "open")]
pub fn build(def: ValidDef) -> Built {
    let owner = generate_owner_keys(Entropy::new(owner_entropy(def.name))).unwrap();
    let descriptor = unsigned(def.name, owner.public.clone())
        .sign(&owner.private, Entropy::new(sign_entropy(def.name)))
        .unwrap();
    let bytes = descriptor.encode().unwrap();
    Built {
        def,
        owner,
        descriptor,
        bytes,
    }
}

/// Replaces the one occurrence of `from` in `bytes` with `to`.
#[cfg(feature = "open")]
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

/// The CBOR of a one-entry `{alg: bstr}` map, for maps the encoder
/// refuses to write.
#[cfg(feature = "open")]
pub fn one_entry_map(alg: SigAlg, value: &[u8]) -> Vec<u8> {
    nightside_core::cbor::encode(|e| {
        e.map(|m| {
            m.bytes(alg.to_wire(), value)?;
            Ok(())
        })
    })
    .unwrap()
}

/// The CBOR of a two-entry owner-key or owner-sig map.
#[cfg(feature = "open")]
pub fn pair_map(ed25519: &[u8], ml_dsa_87: &[u8]) -> Vec<u8> {
    nightside_core::cbor::encode(|e| {
        e.map(|m| {
            m.bytes(SigAlg::Ed25519.to_wire(), ed25519)?;
            m.bytes(SigAlg::MlDsa87.to_wire(), ml_dsa_87)
        })
    })
    .unwrap()
}

/// Pure Ed25519 and pure ML-DSA-87 over `message`, with the given ML-DSA
/// context and `rnd`, straight through libcrux.
#[cfg(feature = "open")]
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

#[cfg(feature = "open")]
fn sig_of(ed: Vec<u8>, ml: Vec<u8>) -> OwnerSig {
    [(SigAlg::Ed25519, ed), (SigAlg::MlDsa87, ml)]
        .into_iter()
        .collect()
}

/// The profiles entry of `minimal` (`8: {1: {}}`) and the ones the
/// archive vectors put in its place, with archive set on file or secret.
pub const MINIMAL_PROFILES: &str = "08a101a0";
pub const ARCHIVE_ON_FILE_PROFILES: &str = "08a201a004a102f5";
pub const ARCHIVE_ON_SECRET_PROFILES: &str = "08a201a002a102f5";

/// The bytes of a signed descriptor whose unsigned map is `unsigned`,
/// with both signatures made with the owner key of `base` over its
/// `descriptor-to-sign`: for bodies the encoder refuses to write.
#[cfg(feature = "open")]
fn sign_raw_body(base: &Built, unsigned: &[u8], rnd: [u8; 32]) -> Vec<u8> {
    let d = &base.descriptor;
    let signing = d.signing_bytes().unwrap();
    let prefix_len = signing.len() - d.unsigned().encode().unwrap().len();
    let mut message = signing[..prefix_len].to_vec();
    message.extend_from_slice(unsigned);
    let (ed, ml) = raw_sign(&base.owner.private, &message, b"", rnd);
    // One more entry in the map head (below 24 entries, one byte).
    let mut out = vec![unsigned[0] + 1];
    out.extend_from_slice(&unsigned[1..]);
    out.push(0x0a);
    out.extend_from_slice(&pair_map(&ed, &ml));
    out
}

/// The bytes of an invalid vector, from its base.
#[cfg(feature = "open")]
pub fn build_invalid(name: &str, base: &Built) -> Vec<u8> {
    let d = &base.descriptor;
    let ed_sig = d.sig.get(SigAlg::Ed25519).unwrap().clone();
    let ml_sig = d.sig.get(SigAlg::MlDsa87).unwrap().clone();
    let ed_key = d.owner.get(SigAlg::Ed25519).unwrap().clone();
    let ml_key = d.owner.get(SigAlg::MlDsa87).unwrap().clone();
    let other = || {
        generate_owner_keys(Entropy::new(seed(&format!(
            "nightside signed vector other owner {name}"
        ))))
        .unwrap()
        .public
    };
    let with = |edit: &dyn Fn(&mut Descriptor)| {
        let mut changed = d.clone();
        edit(&mut changed);
        changed.encode().unwrap()
    };
    let rnd = first_draw(sign_entropy(base.def.name));
    let with_profiles = |profiles: &str| {
        let unsigned = replace_once(
            &d.unsigned().encode().unwrap(),
            &unhex(MINIMAL_PROFILES),
            &unhex(profiles),
        );
        sign_raw_body(base, &unsigned, rnd)
    };
    match name {
        "archive-on-file" => with_profiles(ARCHIVE_ON_FILE_PROFILES),
        "archive-on-secret" => with_profiles(ARCHIVE_ON_SECRET_PROFILES),
        "body-byte-changed" => with(&|c| c.accepts[0] = "tip/v2".into()),
        "ed25519-key-swapped" => {
            let key = other().get(SigAlg::Ed25519).unwrap().clone();
            with(&|c| {
                c.owner.insert(SigAlg::Ed25519, key.clone());
            })
        }
        "ml-dsa-87-key-swapped" => {
            let key = other().get(SigAlg::MlDsa87).unwrap().clone();
            with(&|c| {
                c.owner.insert(SigAlg::MlDsa87, key.clone());
            })
        }
        "ed25519-sig-bit-flipped" => with(&|c| {
            let mut s = ed_sig.clone();
            s[0] ^= 1;
            c.sig.insert(SigAlg::Ed25519, s);
        }),
        "ml-dsa-87-sig-bit-flipped" => with(&|c| {
            let mut s = ml_sig.clone();
            s[0] ^= 1;
            c.sig.insert(SigAlg::MlDsa87, s);
        }),
        "ed25519-sig-truncated" => with(&|c| {
            c.sig.insert(SigAlg::Ed25519, ed_sig[..63].to_vec());
        }),
        "ml-dsa-87-sig-wrong-length" => with(&|c| {
            c.sig.insert(SigAlg::MlDsa87, ml_sig[..4_626].to_vec());
        }),
        "ml-dsa-87-context-string" => {
            let message = d.signing_bytes().unwrap();
            let (_, ml) = raw_sign(
                &base.owner.private,
                &message,
                DESCRIPTOR_CONTEXT.as_bytes(),
                rnd,
            );
            with(&|c| {
                c.sig.insert(SigAlg::MlDsa87, ml.clone());
            })
        }
        "signed-without-context" => {
            let message = d.unsigned().encode().unwrap();
            let (ed, ml) = raw_sign(&base.owner.private, &message, b"", rnd);
            with(&|c| c.sig = sig_of(ed.clone(), ml.clone()))
        }
        "sig-missing-ed25519" => replace_once(
            &base.bytes,
            &pair_map(&ed_sig, &ml_sig),
            &one_entry_map(SigAlg::MlDsa87, &ml_sig),
        ),
        "sig-missing-ml-dsa-87" => replace_once(
            &base.bytes,
            &pair_map(&ed_sig, &ml_sig),
            &one_entry_map(SigAlg::Ed25519, &ed_sig),
        ),
        "owner-only-ed25519" => {
            // The unsigned map with owner {-19: key}, signed with Ed25519
            // over the same descriptor-to-sign layout, then sig {-19: ..}
            // appended as key 10.
            let unsigned = replace_once(
                &d.unsigned().encode().unwrap(),
                &pair_map(&ed_key, &ml_key),
                &one_entry_map(SigAlg::Ed25519, &ed_key),
            );
            let signing = d.signing_bytes().unwrap();
            let prefix_len = signing.len() - d.unsigned().encode().unwrap().len();
            let mut message = signing[..prefix_len].to_vec();
            message.extend_from_slice(&unsigned);
            let (ed, _) = raw_sign(&base.owner.private, &message, b"", rnd);
            // One more entry in the map head (below 24 entries, one byte).
            let mut out = vec![unsigned[0] + 1];
            out.extend_from_slice(&unsigned[1..]);
            out.push(0x0a);
            out.extend_from_slice(&one_entry_map(SigAlg::Ed25519, &ed));
            out
        }
        other => panic!("no invalid vector {other}"),
    }
}

// ---- JSON, by hand ----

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

/// NAME.json of a valid vector.
#[cfg(feature = "open")]
pub fn valid_json(b: &Built) -> String {
    let fp = b.descriptor.fingerprint().unwrap();
    let owner_cbor = pair_map(
        b.descriptor.owner.get(SigAlg::Ed25519).unwrap(),
        b.descriptor.owner.get(SigAlg::MlDsa87).unwrap(),
    );
    assert_eq!(fp.0, sha256(&owner_cbor));
    let mut out = String::from("{\n");
    writeln!(out, "  \"name\": {},", json_str(b.def.name)).unwrap();
    writeln!(out, "  \"description\": {},", json_str(b.def.description)).unwrap();
    writeln!(out, "  \"expect\": \"valid\",").unwrap();
    writeln!(out, "  \"fingerprint\": \"{}\",", hex(&fp.0)).unwrap();
    writeln!(out, "  \"fingerprint_base32\": \"{}\",", fp.to_base32()).unwrap();
    writeln!(out, "  \"owner_key_cbor\": \"{}\",", hex(&owner_cbor)).unwrap();
    writeln!(
        out,
        "  \"signing_bytes\": \"{}\",",
        hex(&b.descriptor.signing_bytes().unwrap())
    )
    .unwrap();
    writeln!(
        out,
        "  \"owner_ed25519_seed\": \"{}\",",
        hex(b.owner.private.ed25519_bytes())
    )
    .unwrap();
    writeln!(
        out,
        "  \"owner_ml_dsa_87_seed\": \"{}\",",
        hex(b.owner.private.ml_dsa_87_bytes())
    )
    .unwrap();
    writeln!(out, "  \"key_note\": {},", json_str(KEY_NOTE)).unwrap();
    writeln!(
        out,
        "  \"ml_dsa_87_rnd\": \"{}\",",
        hex(&first_draw(sign_entropy(b.def.name)))
    )
    .unwrap();
    writeln!(
        out,
        "  \"owner_entropy\": \"{}\",",
        hex(&owner_entropy(b.def.name))
    )
    .unwrap();
    writeln!(
        out,
        "  \"sign_entropy\": \"{}\",",
        hex(&sign_entropy(b.def.name))
    )
    .unwrap();
    writeln!(out, "  \"seed_note\": {},", json_str(SEED_NOTE)).unwrap();
    writeln!(out, "  \"recipient_note\": {}", json_str(RECIPIENT_NOTE)).unwrap();
    out.push_str("}\n");
    out
}

/// index.json.
pub fn index_json() -> String {
    let valid = valid_defs();
    let invalid = invalid_defs();
    let mut out = String::from("{\n  \"valid\": [\n");
    for (i, d) in valid.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"expect\": \"valid\", \"description\": {}}}{}",
            json_str(d.name),
            json_str(&format!("{}.cbor", d.name)),
            json_str(d.description),
            if i + 1 < valid.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"invalid\": [\n");
    for (i, d) in invalid.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"base\": {}, \"expect\": {}, \"reason\": {}}}{}",
            json_str(d.name),
            json_str(&format!("invalid/{}.cbor", d.name)),
            json_str(d.base),
            json_str(&format!("{:?}", d.expect)),
            json_str(d.reason),
            if i + 1 < invalid.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ]\n}\n");
    out
}

/// Every file of test-vectors/v1/signed/, path relative to it, with its
/// contents, sorted by path.
#[cfg(feature = "open")]
pub fn all_files() -> Vec<(String, Vec<u8>)> {
    let built: Vec<Built> = valid_defs().into_iter().map(build).collect();
    let find = |name: &str| built.iter().find(|b| b.def.name == name).unwrap();
    let mut files = Vec::new();
    for b in &built {
        files.push((format!("{}.cbor", b.def.name), b.bytes.clone()));
        files.push((format!("{}.json", b.def.name), valid_json(b).into_bytes()));
    }
    for d in invalid_defs() {
        files.push((
            format!("invalid/{}.cbor", d.name),
            build_invalid(d.name, find(d.base)),
        ));
    }
    files.push(("index.json".into(), index_json().into_bytes()));
    files.sort();
    files
}
