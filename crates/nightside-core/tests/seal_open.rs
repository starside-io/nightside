// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Whole-message seal and open (spec/sealing.md S7, S8): round trips, the
//! structure of a sealed envelope, determinism, and one test per row of
//! the S8 reject table, with carrier defects applied at the byte or
//! structure level and sender defects built with the low-level primitives.

#![cfg(all(feature = "seal", feature = "open"))]

use nightside_core::chunk::{
    CHUNK, FULL, chunk_count, open_chunk, sealed_chunk_len, sealed_part_len,
};
use nightside_core::{
    Entropy, Envelope, Error, KeyPair, Kid, Manifest, Message, MessagePart, PartEntry, PartKind,
    PartNo, Prk, ProfileId, RecipientKey, RecipientPublicKey, Sha256, SuiteId, generate_key_pair,
    open, padme, seal, unwrap_content_key,
};

#[path = "support/sealed.rs"]
mod sealed;

#[cfg(feature = "hazmat")]
use sealed::reseal;
use sealed::{Built, build, invalid_defs, open_fully, restructure, valid_def};

const SUITES: [SuiteId; 2] = [SuiteId::XWing, SuiteId::MlKem1024P384];
const SIZES: [usize; 7] = [0, 1, 2, 40, 1_000, 1_048_576, 1_048_577];
/// The kinds `seal_for` cycles through. `text` is third, so in
/// `all_sizes` and `chunky` it only gets a short pattern that is ASCII:
/// a `text` part must be valid UTF-8 (spec/sealing.md, S16), and the
/// larger binary patterns go to the other kinds.
const KINDS: [PartKind; 5] = [
    PartKind::Json,
    PartKind::File,
    PartKind::Text,
    PartKind::Secret,
    PartKind::Ref,
];

struct Owner {
    kid: Kid,
    pair: KeyPair,
}

fn owner(suite: SuiteId, kid: &[u8], seed: u8) -> Owner {
    Owner {
        kid: Kid::new(kid).unwrap(),
        pair: generate_key_pair(suite, Entropy::new([seed; 32])).unwrap(),
    }
}

fn keys<'a>(owners: &[&'a Owner]) -> Vec<RecipientKey<'a>> {
    owners
        .iter()
        .map(|o| RecipientKey {
            kid: o.kid.clone(),
            private_key: &o.pair.private_key,
        })
        .collect()
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ salt).collect()
}

/// Seals `plaintexts` (one part each, kinds cycling) for `owners`.
fn seal_for(
    suite: SuiteId,
    owners: &[&Owner],
    plaintexts: &[Vec<u8>],
    seed: u8,
) -> (Vec<u8>, nightside_core::EnvelopeId, Manifest) {
    let parts: Vec<MessagePart<'_>> = plaintexts
        .iter()
        .enumerate()
        .map(|(i, pt)| MessagePart {
            kind: KINDS[i % KINDS.len()],
            name: Some(format!("part-{i}")),
            media: (i % 2 == 0).then(|| "application/octet-stream".into()),
            plaintext: pt,
        })
        .collect();
    let message = Message {
        suite,
        profile: ProfileId::Tip,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "tip/v1".into(),
        from: Some("tester".into()),
        body: PartNo::new(plaintexts.len() as u64),
        reply: None,
        parts: &parts,
    };
    let recipients: Vec<RecipientPublicKey<'_>> = owners
        .iter()
        .map(|o| RecipientPublicKey {
            kid: o.kid.clone(),
            public_key: &o.pair.public_key,
        })
        .collect();
    let sealed = seal(&message, &recipients, Entropy::new([seed; 32])).unwrap();
    let manifest = Manifest {
        msg_type: "tip/v1".into(),
        from: Some("tester".into()),
        body: PartNo::new(plaintexts.len() as u64),
        reply: None,
        parts: parts
            .iter()
            .map(|p| PartEntry {
                kind: p.kind,
                name: p.name.clone(),
                media: p.media.clone(),
                size: p.plaintext.len() as u64,
                sha256: Sha256(sealed::sha256(p.plaintext)),
            })
            .collect(),
    };
    (sealed.envelope, sealed.envelope_id, manifest)
}

fn all_sizes() -> Vec<Vec<u8>> {
    SIZES
        .iter()
        .enumerate()
        .map(|(i, &n)| pattern(n, i as u8))
        .collect()
}

// ---- round trips ----

#[test]
fn round_trip_one_and_three_recipients() {
    for suite in SUITES {
        let a = owner(suite, b"alice", 1);
        let b = owner(suite, b"bob", 2);
        let c = owner(suite, b"carol", 3);
        let plaintexts = all_sizes();
        for owners in [vec![&a], vec![&a, &b, &c]] {
            let (bytes, id, manifest) = seal_for(suite, &owners, &plaintexts, 9);
            for o in &owners {
                let opened = open(&bytes, &keys(&[o])).unwrap();
                assert_eq!(opened.envelope_id(), &id);
                assert_eq!(opened.manifest(), &manifest);
                assert_eq!(opened.open_all_parts().unwrap(), plaintexts);
            }
            // Not a recipient: another kid, or the right kid with another key.
            let outsider = owner(suite, b"mallory", 4);
            assert_eq!(
                open(&bytes, &keys(&[&outsider])).unwrap_err(),
                Error::NoMatchingWrap
            );
            let impostor = owner(suite, b"alice", 4);
            assert_eq!(
                open(&bytes, &keys(&[&impostor])).unwrap_err(),
                Error::OpenFailed
            );
        }
    }
}

#[test]
fn round_trip_zero_parts() {
    for suite in SUITES {
        let a = owner(suite, b"alice", 1);
        let (bytes, id, manifest) = seal_for(suite, &[&a], &[], 5);
        let opened = open(&bytes, &keys(&[&a])).unwrap();
        assert_eq!(opened.envelope_id(), &id);
        assert_eq!(opened.manifest(), &manifest);
        assert!(opened.manifest().parts.is_empty());
        assert!(opened.header().sizes.is_empty());
        assert_eq!(Envelope::decode(&bytes).unwrap().parts().len(), 1);
        assert_eq!(opened.open_all_parts().unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(
            opened.open_part(PartNo::new(1).unwrap()).unwrap_err(),
            Error::OutOfRange
        );
    }
}

#[test]
fn every_part_kind_round_trips() {
    let a = owner(SuiteId::XWing, b"alice", 1);
    let plaintexts: Vec<Vec<u8>> = (0..KINDS.len()).map(|i| pattern(10 + i, 0)).collect();
    let (bytes, _, manifest) = seal_for(SuiteId::XWing, &[&a], &plaintexts, 6);
    let kinds: Vec<PartKind> = manifest.parts.iter().map(|p| p.kind).collect();
    assert_eq!(kinds, KINDS);
    let (opened_manifest, parts) = open_fully(&bytes, &keys(&[&a])).unwrap();
    assert_eq!(opened_manifest, manifest);
    assert_eq!(parts, plaintexts);
}

// ---- structure ----

#[test]
fn sealed_structure_follows_s5_and_s6() {
    let a = owner(SuiteId::XWing, b"alice", 1);
    let plaintexts = all_sizes();
    let (bytes, id, manifest) = seal_for(SuiteId::XWing, &[&a], &plaintexts, 7);
    let env = Envelope::decode(&bytes).unwrap();
    let header = env.header();
    // Header sizes are Padme of each size.
    let padded: Vec<u64> = SIZES.iter().map(|&n| padme(n as u64).unwrap()).collect();
    assert_eq!(header.sizes, padded);
    assert_eq!(
        padded,
        [0, 1, 2, 40, 1_024, 1_048_576, 1_081_344],
        "Padme table, spec/sealing.md S6"
    );
    // Sealed part lengths and chunk counts, spec/sealing.md S5 table.
    let expected: [(u64, u64); 7] = [
        (1, 16),
        (1, 17),
        (1, 18),
        (1, 56),
        (1, 1_040),
        (1, 1_048_592),
        (2, 1_081_376),
    ];
    for ((part, &p), &(chunks, total)) in env.parts()[1..].iter().zip(&padded).zip(&expected) {
        assert_eq!(part.len() as u64, chunks);
        assert_eq!(chunk_count(p), chunks);
        for (i, c) in part.iter().enumerate() {
            assert_eq!(c.len(), sealed_chunk_len(p, i as u64).unwrap());
        }
        let sum: usize = part.iter().map(|c| c.len()).sum();
        assert_eq!(sum as u64, total);
        assert_eq!(sealed_part_len(p).unwrap(), total);
    }
    assert_eq!(env.parts()[7][0].len(), FULL);
    // Part 0 decrypts to exactly the manifest's deterministic CBOR (S12),
    // with the low-level primitives.
    let wrap = &header.wraps[0];
    let cek = unwrap_content_key(header.suite, &a.pair.private_key, &wrap.enc, &wrap.key).unwrap();
    let prk = Prk::derive(&cek, &id).unwrap();
    let key0 = prk.part_key(0).unwrap();
    let part0 = &env.parts()[0];
    let mut plain = Vec::new();
    for (i, c) in part0.iter().enumerate() {
        plain.extend(open_chunk(&key0, i as u64, i + 1 == part0.len(), c).unwrap());
    }
    assert_eq!(plain, manifest.encode().unwrap());
}

#[test]
fn determinism() {
    let a = owner(SuiteId::MlKem1024P384, b"alice", 1);
    let b = owner(SuiteId::MlKem1024P384, b"bob", 2);
    let plaintexts = vec![pattern(40, 0), pattern(CHUNK + 1, 1)];
    let (one, id1, _) = seal_for(SuiteId::MlKem1024P384, &[&a, &b], &plaintexts, 1);
    let (two, id2, _) = seal_for(SuiteId::MlKem1024P384, &[&a, &b], &plaintexts, 1);
    assert_eq!(one, two);
    assert_eq!(id1, id2);
    let (three, id3, _) = seal_for(SuiteId::MlKem1024P384, &[&a, &b], &plaintexts, 2);
    assert_ne!(id1, id3);
    let (e1, e3) = (
        Envelope::decode(&one).unwrap(),
        Envelope::decode(&three).unwrap(),
    );
    for (w1, w3) in e1.header().wraps.iter().zip(&e3.header().wraps) {
        assert_ne!(w1.enc, w3.enc);
        assert_ne!(w1.key, w3.key);
    }
    for (p1, p3) in e1.parts().iter().zip(e3.parts()) {
        for (c1, c3) in p1.iter().zip(p3) {
            assert_ne!(c1, c3);
        }
    }
}

// ---- keys ----

#[test]
fn wrong_or_other_suite_key() {
    let a = owner(SuiteId::XWing, b"alice", 1);
    let (bytes, _, _) = seal_for(SuiteId::XWing, &[&a], &[pattern(5, 0)], 1);
    // Same kid, other key of the suite: the wrap does not open.
    assert_eq!(
        open(&bytes, &keys(&[&owner(SuiteId::XWing, b"alice", 2)])).unwrap_err(),
        Error::OpenFailed
    );
    // Same kid, key of the other suite only: suite not held.
    let other = owner(SuiteId::MlKem1024P384, b"alice", 1);
    assert_eq!(
        open(&bytes, &keys(&[&other])).unwrap_err(),
        Error::SuiteNotHeld
    );
    // Both suites held: the xwing key is used.
    assert!(open(&bytes, &keys(&[&other, &a])).is_ok());
}

/// S13: matching wraps are tried in header order and the first that opens
/// wins, so a first matching wrap that does not open does not stop a later
/// one.
#[test]
fn first_matching_wrap_that_opens_wins() {
    let suite = SuiteId::XWing;
    let wrong = owner(suite, b"k1", 7); // what the sender wrapped to
    let mine1 = owner(suite, b"k1", 8); // what the owner holds for k1
    let mine2 = owner(suite, b"k2", 9);
    let (bytes, _, _) = seal_for(suite, &[&wrong, &mine2], &[pattern(3, 0)], 1);
    let opened = open(&bytes, &keys(&[&mine1, &mine2])).unwrap();
    assert_eq!(opened.open_all_parts().unwrap(), vec![pattern(3, 0)]);
    // With k1 alone, nothing opens.
    assert_eq!(
        open(&bytes, &keys(&[&mine1])).unwrap_err(),
        Error::OpenFailed
    );
}

#[test]
fn duplicate_kids_rejected() {
    let suite = SuiteId::XWing;
    let a = owner(suite, b"same", 1);
    let b = owner(suite, b"same", 2);
    // Sealing to two recipients with one kid.
    let message = Message {
        suite,
        profile: ProfileId::Tip,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "tip/v1".into(),
        from: None,
        body: None,
        reply: None,
        parts: &[],
    };
    let recipients = [
        RecipientPublicKey {
            kid: a.kid.clone(),
            public_key: &a.pair.public_key,
        },
        RecipientPublicKey {
            kid: b.kid.clone(),
            public_key: &b.pair.public_key,
        },
    ];
    assert_eq!(
        seal(&message, &recipients, Entropy::new([1; 32])).unwrap_err(),
        Error::DuplicateKid
    );
    // An owner passing two keys with one kid for the header's suite.
    let (bytes, _, _) = seal_for(suite, &[&a], &[], 1);
    assert_eq!(
        open(&bytes, &keys(&[&a, &b])).unwrap_err(),
        Error::DuplicateKid
    );
    // A header with two wraps sharing a kid: invalid-wrap-kid-duplicated.
    check("invalid-wrap-kid-duplicated");
}

// ---- the S8 reject table, one test per row ----

/// Builds the named invalid vector's defect and checks that the whole
/// open fails with its error and returns no plaintext.
fn check(name: &str) {
    let d = invalid_defs().into_iter().find(|d| d.name == name).unwrap();
    let base = build(&valid_def(d.base));
    let build = d
        .build
        .unwrap_or_else(|| panic!("{name}: a sender defect needs the hazmat feature"));
    let bytes = build(&base);
    assert_ne!(bytes, base.bytes(), "{name}: no defect applied");
    let result = open_fully(&bytes, &base.owner_keys());
    assert_eq!(result.map(|_| ()).unwrap_err(), d.expect, "{name}");
    // The base itself opens, so the defect is what fails.
    assert!(open_fully(base.bytes(), &base.owner_keys()).is_ok());
}

fn base(name: &str) -> Built {
    build(&valid_def(name))
}

fn fails_with(bytes: &[u8], b: &Built, expect: Error) {
    match open_fully(bytes, &b.owner_keys()) {
        Ok(_) => panic!("opened; expected {expect:?}"),
        Err(e) => assert_eq!(e, expect),
    }
}

#[test]
fn row_01_duplicate_kid_in_header() {
    check("invalid-wrap-kid-duplicated");
}

#[test]
fn row_02_suite_not_held() {
    check("invalid-suite-not-held");
}

#[test]
fn row_03_no_wrap_for_owner_kid() {
    check("invalid-wrap-kid-changed");
}

#[test]
fn row_04_no_matching_wrap_opens() {
    check("invalid-wrap-does-not-open");
    // Also: a modified enc.
    let b = base("xwing-one-recipient");
    let bytes = restructure(&b, |h, _| h.wraps[0].enc[100] ^= 0x01);
    fails_with(&bytes, &b, Error::OpenFailed);
}

#[cfg(feature = "hazmat")]
#[test]
fn row_05_cek_not_32_bytes() {
    check("invalid-wrap-cek-31-bytes");
    // 33 bytes: a 49-byte key.
    let b = base("xwing-one-recipient");
    let cek = b.cek();
    let mut long = cek.as_bytes().to_vec();
    long.push(0);
    let bytes = reseal(&b, |p| {
        let (enc, key) =
            sealed::hpke_seal(SuiteId::XWing, &b.keys[0].pair.public_key, &long, [3; 32]);
        assert_eq!(key.len(), 49);
        p.header.wraps[0].enc = enc;
        p.header.wraps[0].key = key;
    });
    fails_with(&bytes, &b, Error::OpenFailed);
}

#[test]
fn row_06_chunk_tag_fails() {
    check("invalid-chunk-tag");
    check("invalid-header-byte-changed");
}

/// Every byte position of the header of a small envelope, flipped.
#[test]
fn row_06_every_header_byte() {
    let b = base("xwing-one-recipient");
    let range = sealed::header_range(b.bytes());
    assert!(range.len() > 1_000);
    for i in range {
        let mut bytes = b.bytes().to_vec();
        bytes[i] ^= 0x01;
        assert!(
            open_fully(&bytes, &b.owner_keys()).is_err(),
            "opened with header byte {i} flipped"
        );
    }
}

/// A message with a three-chunk part (two full chunks) and two parts of
/// the same padded size.
fn chunky() -> (Vec<u8>, Owner) {
    let a = owner(SuiteId::XWing, b"alice", 1);
    let plaintexts = vec![pattern(2 * CHUNK + 1, 0), pattern(40, 1), pattern(40, 2)];
    let (bytes, _, _) = seal_for(SuiteId::XWing, &[&a], &plaintexts, 3);
    let env = Envelope::decode(&bytes).unwrap();
    assert_eq!(env.parts()[1].len(), 3);
    assert_eq!(env.parts()[1][0].len(), FULL);
    assert_eq!(env.parts()[1][1].len(), FULL);
    assert_eq!(env.header().sizes[1], env.header().sizes[2]);
    (bytes, a)
}

fn edit(bytes: &[u8], f: impl FnOnce(&mut Vec<Vec<Vec<u8>>>)) -> Vec<u8> {
    let (header, mut parts) = sealed::split(bytes);
    f(&mut parts);
    sealed::join(header, &parts)
}

fn fully(bytes: &[u8], keys: &[RecipientKey<'_>]) -> Error {
    open_fully(bytes, keys).map(|_| ()).unwrap_err()
}

#[test]
fn row_06_carrier_moves_chunks() {
    let (bytes, a) = chunky();
    let keys = keys(&[&a]);
    // Swap chunks 0 and 1 of part 1 (both full).
    let swapped = edit(&bytes, |p| p[1].swap(0, 1));
    assert_eq!(fully(&swapped, &keys), Error::OpenFailed);
    // Move part 2's chunk to part 3 and back (same lengths).
    let moved = edit(&bytes, |p| {
        let c2 = p[2][0].clone();
        p[2][0] = p[3][0].clone();
        p[3][0] = c2;
    });
    assert_eq!(fully(&moved, &keys), Error::OpenFailed);
    // Replace part 0 with another message's part 0.
    let (other, _, _) = seal_for(
        SuiteId::XWing,
        &[&a],
        &[pattern(2 * CHUNK + 1, 0), pattern(40, 1), pattern(40, 2)],
        4,
    );
    let other_part0 = sealed::split(&other).1[0].clone();
    let replaced = edit(&bytes, |p| p[0] = other_part0);
    assert_eq!(fully(&replaced, &keys), Error::OpenFailed);
    // The unmodified message opens.
    assert!(open_fully(&bytes, &keys).is_ok());
}

#[cfg(feature = "hazmat")]
#[test]
fn row_07_non_final_chunk_not_full_sender() {
    check("invalid-part0-short-non-final");
}

#[test]
fn row_07_non_final_chunk_not_full() {
    // A carrier truncates a non-final chunk of part 1.
    let (bytes, a) = chunky();
    let keys = keys(&[&a]);
    let cut = edit(&bytes, |p| {
        p[1][0].pop();
    });
    assert_eq!(fully(&cut, &keys), Error::ChunkLength);
}

#[cfg(feature = "hazmat")]
#[test]
fn row_08_final_flag_misplaced() {
    check("invalid-part0-final-flag");
    check("invalid-chunk-after-final");
    // Sender: part 1's last chunk sealed with flag 0.
    let b = base("xwing-one-recipient");
    let bytes = reseal(&b, |p| p.parts[0][0].last = false);
    fails_with(&bytes, &b, Error::OpenFailed);
    // Sender: part 1 of the large vector with the flag on chunk 0.
    let large = base("xwing-large-part");
    let bytes = reseal(&large, |p| {
        p.parts[0][0].last = true;
        p.parts[0][1].last = false;
    });
    fails_with(&bytes, &large, Error::OpenFailed);
}

#[test]
fn row_09_chunk_count_or_length() {
    check("invalid-chunk-duplicated");
    let (bytes, a) = chunky();
    let keys = keys(&[&a]);
    // Drop the middle chunk.
    let dropped = edit(&bytes, |p| {
        p[1].remove(1);
    });
    assert_eq!(fully(&dropped, &keys), Error::ChunkCount);
    // Drop the final chunk (truncating the part).
    let truncated = edit(&bytes, |p| {
        p[1].pop();
    });
    assert_eq!(fully(&truncated, &keys), Error::ChunkCount);
    // Duplicate the first chunk at the end.
    let dup = edit(&bytes, |p| {
        let c = p[1][0].clone();
        p[1].push(c);
    });
    assert_eq!(fully(&dup, &keys), Error::ChunkCount);
    // Cut the last byte of the final chunk.
    let cut = edit(&bytes, |p| {
        p[1][2].pop();
    });
    assert_eq!(fully(&cut, &keys), Error::ChunkLength);
}

#[cfg(feature = "hazmat")]
#[test]
fn row_09_chunk_count_or_length_sender() {
    check("invalid-final-chunk-short");
    // A final chunk longer than the padded size gives.
    let b = base("xwing-one-recipient");
    let long = reseal(&b, |p| p.parts[0][0].plaintext.push(0));
    fails_with(&long, &b, Error::ChunkLength);
}

#[cfg(feature = "hazmat")]
#[test]
fn row_10_manifest_strict_decode() {
    check("invalid-manifest-non-shortest");
}

#[cfg(feature = "hazmat")]
#[test]
fn row_11_byte_after_manifest() {
    check("invalid-manifest-trailing-byte");
}

#[cfg(feature = "hazmat")]
#[test]
fn row_12_manifest_parts_differ_from_sizes() {
    check("invalid-manifest-part-count");
    // One manifest entry more than header sizes.
    let b = base("xwing-one-recipient");
    let bytes = reseal(&b, |p| {
        let mut m = b.manifest();
        let extra = m.parts[0].clone();
        m.parts.push(extra);
        p.part0 = sealed::chunk_plan(&m.encode().unwrap());
    });
    fails_with(&bytes, &b, Error::PartCount);
}

#[cfg(feature = "hazmat")]
#[test]
fn row_13_size_not_padme() {
    check("invalid-size-not-padme");
}

#[cfg(feature = "hazmat")]
#[test]
fn row_14_padding_not_zero() {
    check("invalid-padding-not-zero");
}

#[cfg(feature = "hazmat")]
#[test]
fn row_15_part_sha256_differs() {
    check("invalid-manifest-sha256");
}

#[cfg(feature = "hazmat")]
#[test]
fn row_17_text_not_utf8() {
    check("invalid-text-not-utf8");
    // The same bytes in a part of another kind open.
    let b = base("xwing-one-recipient");
    let mut bytes = b.plaintexts[0].clone();
    bytes.pop();
    bytes.extend_from_slice(&[0xc0, 0xae]);
    let other = reseal(&b, |p| {
        let mut m = b.manifest();
        m.parts[0].kind = PartKind::File;
        m.parts[0].size = bytes.len() as u64;
        m.parts[0].sha256 = Sha256(sealed::sha256(&bytes));
        p.part0 = sealed::chunk_plan(&m.encode().unwrap());
        p.parts[0] = sealed::chunk_plan(&bytes);
    });
    assert_eq!(open_fully(&other, &b.owner_keys()).unwrap().1, [bytes]);
}

/// S16 on both sides: `seal` refuses a `text` part that is not valid
/// UTF-8, and a `text` part of multi-byte UTF-8 round trips.
#[test]
fn text_parts_are_utf8() {
    let a = owner(SuiteId::XWing, b"alice", 1);
    let recipients = [RecipientPublicKey {
        kid: a.kid.clone(),
        public_key: &a.pair.public_key,
    }];
    fn message<'a>(parts: &'a [MessagePart<'a>]) -> Message<'a> {
        Message {
            suite: SuiteId::XWing,
            profile: ProfileId::Tip,
            receipt: None,
            gate: None,
            sealed: None,
            msg_type: "tip/v1".into(),
            from: None,
            body: None,
            reply: None,
            parts,
        }
    }
    fn text(plaintext: &[u8]) -> MessagePart<'_> {
        MessagePart {
            kind: PartKind::Text,
            name: None,
            media: None,
            plaintext,
        }
    }
    let bad = [text(b"caf\xe9")];
    assert_eq!(
        seal(&message(&bad), &recipients, Entropy::new([1; 32])).unwrap_err(),
        Error::InvalidUtf8
    );
    let good_text = "caf\u{e9} \u{2713} \u{1f319}".as_bytes();
    let good = [text(good_text)];
    let sealed = seal(&message(&good), &recipients, Entropy::new([1; 32])).unwrap();
    let (_, parts) = open_fully(&sealed.envelope, &keys(&[&a])).unwrap();
    assert_eq!(parts, [good_text]);
}

#[test]
fn envelope_part_chunks_count() {
    check("invalid-part-missing");
    // One part-chunks element too many.
    let b = base("xwing-one-recipient");
    let bytes = restructure(&b, |_, parts| {
        let extra = parts[1].clone();
        parts.push(extra);
    });
    fails_with(&bytes, &b, Error::PartCount);
}

/// The final chunk of part 0 is empty after a full chunk: sealed with the
/// low-level primitives, rejected before any tag check. The same
/// plaintext sealed as one final chunk gets past that check (and fails
/// later, as it is no manifest). No vector: the full chunk alone is 1 MiB.
#[cfg(feature = "hazmat")]
#[test]
fn row_16_empty_final_chunk_after_full() {
    let b = base("xwing-one-recipient");
    let full = vec![0xa5u8; CHUNK];
    let split_empty = reseal(&b, |p| {
        p.part0 = vec![
            sealed::ChunkPlan {
                index: 0,
                last: false,
                plaintext: full.clone(),
            },
            sealed::ChunkPlan {
                index: 1,
                last: true,
                plaintext: Vec::new(),
            },
        ];
    });
    let parts = sealed::split(&split_empty).1;
    assert_eq!(parts[0].len(), 2);
    assert_eq!(parts[0][0].len(), FULL);
    assert_eq!(parts[0][1].len(), 16);
    fails_with(&split_empty, &b, Error::ChunkLength);
    // One final chunk: past the empty-final check; the bytes are no
    // manifest, so decoding fails.
    let one = reseal(&b, |p| p.part0 = sealed::chunk_plan(&full));
    assert_eq!(sealed::split(&one).1[0].len(), 1);
    let err = open(&one, &b.owner_keys()).unwrap_err();
    assert_ne!(err, Error::ChunkLength);
    assert_ne!(err, Error::OpenFailed);
}

/// The S8 reject table rows, in order, with the test that covers each and
/// whether an invalid vector exists for it.
const ROWS: [(&str, &str, bool); 18] = [
    (sealed::ROW_DUP_KID, "row_01_duplicate_kid_in_header", true),
    (sealed::ROW_SUITE, "row_02_suite_not_held", true),
    (sealed::ROW_NO_KID, "row_03_no_wrap_for_owner_kid", true),
    (sealed::ROW_HPKE, "row_04_no_matching_wrap_opens", true),
    (sealed::ROW_CEK_LEN, "row_05_cek_not_32_bytes", true),
    (sealed::ROW_TAG, "row_06_chunk_tag_fails", true),
    (
        sealed::ROW_NON_FINAL,
        "row_07_non_final_chunk_not_full",
        true,
    ),
    (sealed::ROW_FLAG, "row_08_final_flag_misplaced", true),
    (
        sealed::ROW_EMPTY_FINAL,
        "row_16_empty_final_chunk_after_full",
        false,
    ),
    (sealed::ROW_COUNT, "row_09_chunk_count_or_length", true),
    (sealed::ROW_DECODE, "row_10_manifest_strict_decode", true),
    (sealed::ROW_TRAILING, "row_11_byte_after_manifest", true),
    (
        sealed::ROW_PARTS,
        "row_12_manifest_parts_differ_from_sizes",
        true,
    ),
    (sealed::ROW_PADME, "row_13_size_not_padme", true),
    (sealed::ROW_PADDING, "row_14_padding_not_zero", true),
    (sealed::ROW_SHA, "row_15_part_sha256_differs", true),
    (sealed::ROW_TEXT_UTF8, "row_17_text_not_utf8", true),
    (sealed::ROW_PART_CHUNKS, "envelope_part_chunks_count", true),
];

/// Every row has a vector unless marked otherwise, and every invalid
/// definition names a row of the table.
#[test]
fn every_invalid_definition_has_a_row() {
    let defs = invalid_defs();
    for (row, _, has_vector) in ROWS {
        assert_eq!(
            defs.iter().any(|d| d.row == row),
            has_vector,
            "vector for row: {row}"
        );
    }
    assert!(
        defs.iter()
            .all(|d| ROWS.iter().any(|(r, _, _)| *r == d.row))
    );
}

/// A failed part returns no plaintext, and other parts still open.
#[test]
fn failed_part_returns_nothing() {
    let (bytes, a) = chunky();
    let keys = keys(&[&a]);
    let bad = edit(&bytes, |p| p[2][0][0] ^= 1);
    let opened = open(&bad, &keys).unwrap();
    assert_eq!(
        opened.open_part(PartNo::new(2).unwrap()).unwrap_err(),
        Error::OpenFailed
    );
    assert!(opened.open_part(PartNo::new(3).unwrap()).is_ok());
    assert_eq!(opened.open_all_parts().unwrap_err(), Error::OpenFailed);
}
