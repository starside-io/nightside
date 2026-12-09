// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sealing and opening by streaming (spec/sealing.md S7 "Streaming", S8,
//! S15; spec/carriers/http.md H28, H30) against the in-memory path.
//!
//! - Sealing: for every sealed vector, and for a sweep of shapes, the
//!   `Sealer` gives byte for byte the header, envelope id, chunks and part
//!   0 that `seal` gives for the same inputs and entropy.
//! - Opening: for every sealed vector, valid and invalid, and for single
//!   defects of a message with a three-chunk part, `open_head` and
//!   `PartOpener` accept exactly what `open` accepts, with the same
//!   plaintext, and reject with the same error.
//! - Memory: a part many chunks long is sealed and opened with at most one
//!   chunk of plaintext held, generated from a counter stream, never
//!   allocated whole.
//!
//! The streaming opener here never decodes a compact envelope as a whole:
//! the envelope is cut into its items by a small lenient walker, as a
//! carrier stores them apart (H29), and only the head is decoded strictly.

#![cfg(all(feature = "seal", feature = "open"))]

use std::fs;
use std::path::PathBuf;

use nightside_core::chunk::{CHUNK, FULL, chunk_count};
use nightside_core::{
    ChunkSlot, Entropy, Envelope, EnvelopeHead, Error, Header, KeyPair, Kid, Manifest, Message,
    MessagePart, PartKind, PartNo, PartSpec, ProfileId, RecipientKey, RecipientPublicKey, Sealer,
    StreamMessage, SuiteId, compact_envelope_len, generate_key_pair, open_head, padme, seal,
};

#[path = "support/sealed.rs"]
mod sealed;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1/sealed")
}

// ---- a lenient walker over a compact envelope ----

/// The end of the CBOR item at `pos` (definite lengths only).
fn item_end(b: &[u8], pos: usize) -> usize {
    let (major, arg, mut at) = head(b, pos);
    match major {
        2 | 3 => at + arg as usize,
        4 => {
            for _ in 0..arg {
                at = item_end(b, at);
            }
            at
        }
        5 => {
            for _ in 0..2 * arg {
                at = item_end(b, at);
            }
            at
        }
        6 => item_end(b, at),
        _ => at,
    }
}

/// Major type, argument and the position after the head.
fn head(b: &[u8], pos: usize) -> (u8, u64, usize) {
    let major = b[pos] >> 5;
    let info = b[pos] & 0x1f;
    let n = match info {
        0..=23 => return (major, u64::from(info), pos + 1),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => panic!("indefinite or reserved head"),
    };
    let arg = b[pos + 1..pos + 1 + n]
        .iter()
        .fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
    (major, arg, pos + 1 + n)
}

/// An array of byte strings at `pos`: the chunks, borrowed.
fn chunks_at(b: &[u8], pos: usize) -> Vec<&[u8]> {
    let (major, count, mut at) = head(b, pos);
    assert_eq!(major, 4);
    (0..count)
        .map(|_| {
            let (major, len, start) = head(b, at);
            assert_eq!(major, 2);
            at = start + len as usize;
            &b[start..at]
        })
        .collect()
}

/// A compact envelope cut into its envelope head (H28) and the chunks of
/// parts 1 to N, as a carrier stores them.
struct Pieces<'a> {
    head: Vec<u8>,
    parts: Vec<Vec<&'a [u8]>>,
}

fn pieces(b: &[u8]) -> Pieces<'_> {
    let (major, items, start) = head(b, 0);
    assert_eq!(major, 4);
    let header_end = item_end(b, start);
    let part0_end = item_end(b, header_end);
    let mut head = vec![0x82];
    head.extend_from_slice(&b[start..part0_end]);
    let mut parts = Vec::new();
    let mut at = part0_end;
    for _ in 2..items {
        parts.push(chunks_at(b, at));
        at = item_end(b, at);
    }
    assert_eq!(at, b.len());
    Pieces { head, parts }
}

// ---- the two paths ----

/// The in-memory path: `open`, then every part.
fn open_memory(bytes: &[u8], keys: &[RecipientKey<'_>]) -> Result<(Manifest, Vec<Vec<u8>>), Error> {
    sealed::open_fully(bytes, keys)
}

/// The streaming path, from the envelope's pieces. A compact envelope
/// holds one `part-chunks` per part 0 to N (spec/schema.md, "Compact
/// envelope"): its reader checks that, as `open` does, before opening.
fn open_streaming(
    bytes: &[u8],
    keys: &[RecipientKey<'_>],
) -> Result<(Manifest, Vec<Vec<u8>>), Error> {
    let p = pieces(bytes);
    let head = EnvelopeHead::decode(&p.head)?;
    if p.parts.len() != head.header().sizes.len() {
        return Err(Error::PartCount);
    }
    let opened = open_head(&head, keys)?;
    assert_eq!(opened.header_bytes(), head.header_bytes());
    let mut plaintexts = Vec::new();
    for (n, chunks) in p.parts.iter().enumerate() {
        let mut part = opened.part(PartNo::new(n as u64 + 1).unwrap())?;
        part.declare_chunk_count(chunks.len() as u64)?;
        let mut out = Vec::new();
        for chunk in chunks {
            let provisional = part.open_chunk(chunk)?;
            out.extend_from_slice(provisional.provisional_bytes());
        }
        let kind = part.kind();
        let accepted = part.finish()?;
        match accepted.into_plaintext() {
            Some(whole) => {
                assert_eq!(kind, PartKind::Secret);
                assert!(out.is_empty(), "a secret part is released only whole");
                plaintexts.push(whole);
            }
            None => plaintexts.push(out),
        }
    }
    Ok((opened.manifest().clone(), plaintexts))
}

/// Both paths agree: the same plaintext, or the same error.
fn assert_same(
    bytes: &[u8],
    keys: &[RecipientKey<'_>],
    what: &str,
) -> Result<(Manifest, Vec<Vec<u8>>), Error> {
    let memory = open_memory(bytes, keys);
    let streaming = open_streaming(bytes, keys);
    assert_eq!(memory, streaming, "{what}");
    memory
}

/// Feeds `plaintexts` to `sealer` slot by slot. Returns every sealed part,
/// part 0 first, as the compact envelope holds them.
fn feed(mut sealer: Sealer, plaintexts: &[&[u8]]) -> (Vec<u8>, Vec<Vec<Vec<u8>>>) {
    let header_bytes = sealer.header_bytes().to_vec();
    let mut parts: Vec<Vec<Vec<u8>>> = vec![Vec::new(); plaintexts.len()];
    let mut offsets = vec![0usize; plaintexts.len()];
    while let Some(ChunkSlot {
        part,
        index,
        data_len,
        sealed_len,
        ..
    }) = sealer.next_chunk()
    {
        let n = part.get() as usize - 1;
        assert_eq!(index as usize, parts[n].len());
        let data = &plaintexts[n][offsets[n]..offsets[n] + data_len];
        offsets[n] += data_len;
        let sealed = sealer.seal_chunk(data).unwrap();
        assert_eq!((sealed.part, sealed.index), (part, index));
        assert_eq!(sealed.chunk.len(), sealed_len);
        parts[n].push(sealed.chunk);
    }
    assert!(sealer.peak_buffered() <= CHUNK);
    let part0 = sealer.finish().unwrap();
    let mut all = vec![part0];
    all.extend(parts);
    (header_bytes, all)
}

fn join(header_bytes: &[u8], parts: &[Vec<Vec<u8>>]) -> Vec<u8> {
    let borrowed = parts
        .iter()
        .map(|p| p.iter().map(Vec::as_slice).collect())
        .collect();
    Envelope::new(Header::decode(header_bytes).unwrap(), borrowed)
        .unwrap()
        .encode()
        .unwrap()
}

fn specs(parts: &[MessagePart<'_>]) -> Vec<PartSpec> {
    parts
        .iter()
        .map(|p| PartSpec {
            kind: p.kind,
            name: p.name.clone(),
            media: p.media.clone(),
            size: p.plaintext.len() as u64,
        })
        .collect()
}

fn stream_message<'a>(m: &Message<'_>, parts: &'a [PartSpec]) -> StreamMessage<'a> {
    StreamMessage {
        suite: m.suite,
        profile: m.profile,
        receipt: m.receipt.clone(),
        gate: m.gate.clone(),
        sealed: m.sealed,
        msg_type: m.msg_type.clone(),
        from: m.from.clone(),
        body: m.body,
        reply: m.reply.clone(),
        parts,
    }
}

/// Seals `message` both ways with entropy `seed` and checks the bytes are
/// the same. Returns the envelope.
fn seal_both(
    message: &Message<'_>,
    recipients: &[RecipientPublicKey<'_>],
    seed: [u8; 32],
) -> Vec<u8> {
    let memory = seal(message, recipients, Entropy::new(seed)).unwrap();
    let parts = specs(message.parts);
    let sealer = Sealer::new(
        &stream_message(message, &parts),
        recipients,
        Entropy::new(seed),
    )
    .unwrap();
    let id = *sealer.envelope_id();
    let plaintexts: Vec<&[u8]> = message.parts.iter().map(|p| p.plaintext).collect();
    let (header_bytes, streamed) = feed(sealer, &plaintexts);
    let env = Envelope::decode(&memory.envelope).unwrap();
    assert_eq!(header_bytes, env.header_bytes());
    assert_eq!(id, memory.envelope_id);
    for (n, (a, b)) in streamed.iter().zip(env.parts()).enumerate() {
        assert_eq!(a.len(), b.len(), "part {n} chunk count");
        for (i, (x, y)) in a.iter().zip(b).enumerate() {
            assert!(x == y, "part {n} chunk {i} differs");
        }
    }
    assert_eq!(streamed.len(), env.parts().len());
    let lens: Vec<usize> = streamed[0].iter().map(Vec::len).collect();
    assert_eq!(
        compact_envelope_len(env.header(), &lens),
        Ok(memory.envelope.len() as u64)
    );
    assert!(join(&header_bytes, &streamed) == memory.envelope);
    memory.envelope
}

// ---- 1. every sealed vector, both ways ----

/// Each valid vector, sealed again by streaming with the generator's own
/// inputs and entropy, equals the file on disk byte for byte, and opens
/// by streaming to the same manifest and plaintext with each key.
#[test]
fn valid_vectors_stream_byte_for_byte() {
    for def in sealed::valid_defs() {
        let built = sealed::build(&def);
        let file = fs::read(dir().join(format!("{}.cbor", def.name))).unwrap();
        assert!(built.bytes() == file.as_slice(), "{}", def.name);
        let parts: Vec<PartSpec> = def
            .parts
            .iter()
            .zip(&built.plaintexts)
            .map(|(p, pt)| PartSpec {
                kind: p.kind,
                name: p.name.map(String::from),
                media: p.media.map(String::from),
                size: pt.len() as u64,
            })
            .collect();
        let message = StreamMessage {
            suite: def.suite,
            profile: def.profile,
            receipt: def.receipt.map(<[u8]>::to_vec),
            gate: def.gate.map(|(kind, data)| nightside_core::Gate {
                kind,
                data: data.to_vec(),
            }),
            sealed: def.sealed,
            msg_type: def.msg_type.into(),
            from: def.from.map(String::from),
            body: def.body.and_then(PartNo::new),
            reply: built.reply_key.clone(),
            parts: &parts,
        };
        let recipients: Vec<RecipientPublicKey<'_>> = built
            .keys
            .iter()
            .map(|r| RecipientPublicKey {
                kid: r.kid.clone(),
                public_key: &r.pair.public_key,
            })
            .collect();
        let sealer = Sealer::new(&message, &recipients, Entropy::new(built.seed)).unwrap();
        assert_eq!(
            *sealer.envelope_id(),
            built.sealed.envelope_id,
            "{}",
            def.name
        );
        let plaintexts: Vec<&[u8]> = built.plaintexts.iter().map(Vec::as_slice).collect();
        let (header_bytes, streamed) = feed(sealer, &plaintexts);
        assert!(join(&header_bytes, &streamed) == file, "{}", def.name);
        let lens: Vec<usize> = streamed[0].iter().map(Vec::len).collect();
        assert_eq!(
            compact_envelope_len(&built.header(), &lens),
            Ok(file.len() as u64),
            "{}",
            def.name
        );
        for r in &built.keys {
            let key = [RecipientKey {
                kid: r.kid.clone(),
                private_key: &r.pair.private_key,
            }];
            assert_same(&file, &key, def.name).unwrap();
        }
    }
}

/// The vectors defined by rule (index.json, `streamed`): the sealer's
/// output equals `seal`'s (checked inside `build_streamed`), its part 2
/// has three chunks, and it opens both ways with every key. The index
/// entry itself is compared byte for byte with the generator's in
/// sealed_vectors.rs.
#[test]
fn streamed_vectors_open_both_ways() {
    let index = fs::read_to_string(dir().join("index.json")).unwrap();
    for def in sealed::streamed_defs() {
        let s = sealed::build_streamed(&def);
        assert!(index.contains(&format!("\"header\": \"{}\"", sealed::hex(&s.header))));
        assert_eq!(s.parts[1].len(), 3, "{}", def.name);
        assert_eq!(s.built.bytes().len(), 2_164_071);
        for r in &s.built.keys {
            let key = [RecipientKey {
                kid: r.kid.clone(),
                private_key: &r.pair.private_key,
            }];
            let (_, plaintexts) = assert_same(s.built.bytes(), &key, def.name).unwrap();
            assert!(plaintexts == s.built.plaintexts, "{}", def.name);
        }
    }
}

/// Every invalid vector fails to open by streaming with exactly the error
/// it fails `open` with.
#[test]
fn invalid_vectors_fail_the_same_way() {
    for d in sealed::invalid_defs() {
        let bytes = fs::read(dir().join(format!("invalid/{}.cbor", d.name))).unwrap();
        let keys = sealed::recipient_keys(&sealed::valid_def(d.base));
        let owner: Vec<RecipientKey<'_>> = keys
            .iter()
            .map(|r| RecipientKey {
                kid: r.kid.clone(),
                private_key: &r.pair.private_key,
            })
            .collect();
        assert_eq!(
            open_streaming(&bytes, &owner).unwrap_err(),
            d.expect,
            "{}",
            d.name
        );
        assert_eq!(assert_same(&bytes, &owner, d.name).unwrap_err(), d.expect);
    }
}

// ---- 2. a sweep of shapes ----

struct Owner {
    kid: Kid,
    pair: KeyPair,
}

fn owners(suite: SuiteId) -> Vec<Owner> {
    [b"k1".as_slice(), b"desk"]
        .iter()
        .enumerate()
        .map(|(i, kid)| Owner {
            kid: Kid::new(kid).unwrap(),
            pair: generate_key_pair(suite, Entropy::new([40 + i as u8; 32])).unwrap(),
        })
        .collect()
}

fn public(owners: &[Owner]) -> Vec<RecipientPublicKey<'_>> {
    owners
        .iter()
        .map(|o| RecipientPublicKey {
            kid: o.kid.clone(),
            public_key: &o.pair.public_key,
        })
        .collect()
}

fn private(owners: &[Owner]) -> Vec<RecipientKey<'_>> {
    owners
        .iter()
        .map(|o| RecipientKey {
            kid: o.kid.clone(),
            private_key: &o.pair.private_key,
        })
        .collect()
}

/// Valid UTF-8 of exactly `len` bytes whose multi-byte characters
/// straddle every chunk boundary: two, three and four-byte characters,
/// then ASCII to make up the length.
fn text_of(len: usize, salt: usize) -> Vec<u8> {
    let alphabet = ["\u{e9}", "\u{2713}", "\u{1f319}", "a"];
    let mut out = Vec::with_capacity(len);
    let mut i = salt;
    while out.len() < len {
        let c = alphabet[i % alphabet.len()].as_bytes();
        if out.len() + c.len() > len {
            out.push(b'.');
        } else {
            out.extend_from_slice(c);
        }
        i += 1;
    }
    out
}

fn binary_of(len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ salt).collect()
}

/// Sizes: 0, 1, chunk - 1, chunk, chunk + 1, two chunks, and on and
/// either side of Padme boundaries (9 pads to 10, 1,000 to 1,024, 1,025
/// to 1,088, 2,049 to 2,176; 10, 1,024 and 2,048 pad to themselves).
const SWEEP_SIZES: [usize; 14] = [
    0,
    1,
    9,
    10,
    1_000,
    1_024,
    1_025,
    2_048,
    2_049,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    2 * CHUNK + 1,
];

#[test]
fn sweep_matches_in_memory() {
    let mut shapes = 0;
    for suite in [SuiteId::XWing, SuiteId::MlKem1024P384] {
        let owners = owners(suite);
        let recipients = public(&owners);
        let keys = private(&owners);
        let mut seed = 0u8;
        // Part counts 1 to 5, sizes and kinds rotating so every size meets
        // text and binary kinds, and each count holds a large part.
        for count in 1..=5usize {
            for start in 0..SWEEP_SIZES.len() {
                if count > 1 && start % count != 0 {
                    continue;
                }
                let plaintexts: Vec<(PartKind, Vec<u8>)> = (0..count)
                    .map(|j| {
                        let size = SWEEP_SIZES[(start + 5 * j) % SWEEP_SIZES.len()];
                        let kind = [
                            PartKind::Text,
                            PartKind::File,
                            PartKind::Secret,
                            PartKind::Json,
                        ][(start + j) % 4];
                        let bytes = if kind == PartKind::Text {
                            text_of(size, start + j)
                        } else {
                            binary_of(size, (start + j) as u8)
                        };
                        (kind, bytes)
                    })
                    .collect();
                let parts: Vec<MessagePart<'_>> = plaintexts
                    .iter()
                    .enumerate()
                    .map(|(j, (kind, pt))| MessagePart {
                        kind: *kind,
                        name: (j % 2 == 0).then(|| format!("part {j}")),
                        media: None,
                        plaintext: pt,
                    })
                    .collect();
                let message = Message {
                    suite,
                    profile: ProfileId::File,
                    receipt: None,
                    gate: None,
                    sealed: None,
                    msg_type: "file/v1".into(),
                    from: None,
                    body: PartNo::new(1),
                    reply: None,
                    parts: &parts,
                };
                seed += 1;
                let bytes = seal_both(&message, &recipients, [seed; 32]);
                let (_, opened) = assert_same(&bytes, &keys, "sweep").unwrap();
                assert!(
                    opened.len() == plaintexts.len()
                        && opened.iter().zip(&plaintexts).all(|(a, (_, b))| a == b),
                    "{suite:?} {count} {start}"
                );
                shapes += 1;
            }
        }
    }
    assert!(shapes >= 40, "{shapes} shapes");
}

/// The sizes around Padme boundaries above 2 MiB, header only: the sealer
/// declares the same padded sizes and chunk layout as `seal` would.
#[test]
fn padme_boundaries_in_the_header() {
    let owners = owners(SuiteId::XWing);
    let recipients = public(&owners);
    for size in [
        2 * CHUNK as u64 + 65_536,
        2 * CHUNK as u64 + 65_537,
        64 * CHUNK as u64,
        65 * CHUNK as u64,
        (1 << 30) + 1,
    ] {
        let parts = [PartSpec {
            kind: PartKind::File,
            name: None,
            media: None,
            size,
        }];
        let message = StreamMessage {
            suite: SuiteId::XWing,
            profile: ProfileId::File,
            receipt: None,
            gate: None,
            sealed: None,
            msg_type: "file/v1".into(),
            from: None,
            body: None,
            reply: None,
            parts: &parts,
        };
        let sealer = Sealer::new(&message, &recipients, Entropy::new([9; 32])).unwrap();
        let padded = padme(size).unwrap();
        assert_eq!(sealer.header().sizes, [padded]);
        let slot = sealer.next_chunk().unwrap();
        assert_eq!(
            (slot.data_len, slot.sealed_len, slot.last),
            (CHUNK, FULL, false)
        );
        assert!(chunk_count(padded) >= 3);
    }
}

// ---- 3. single defects of a message with a three-chunk part ----

/// A message whose part 2 has three chunks (2 MiB + 1 byte pads to
/// 2,162,688: FULL, FULL, 65,552), and whose part 3 has two full chunks.
fn three_chunk_message(owners: &[Owner]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let plaintexts = vec![
        text_of(40, 0),
        binary_of(2 * CHUNK + 1, 1),
        binary_of(2 * CHUNK, 2),
    ];
    let parts: Vec<MessagePart<'_>> = plaintexts
        .iter()
        .zip([PartKind::Text, PartKind::File, PartKind::File])
        .map(|(pt, kind)| MessagePart {
            kind,
            name: None,
            media: None,
            plaintext: pt,
        })
        .collect();
    let message = Message {
        suite: SuiteId::XWing,
        profile: ProfileId::File,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "file/v1".into(),
        from: Some("tester".into()),
        body: None,
        reply: None,
        parts: &parts,
    };
    let bytes = seal_both(&message, &public(owners), [77; 32]);
    (bytes, plaintexts)
}

#[test]
fn single_defects_fail_the_same_way() {
    type Parts = Vec<Vec<Vec<u8>>>;
    let owners = owners(SuiteId::XWing);
    let keys = private(&owners);
    let (bytes, plaintexts) = three_chunk_message(&owners);
    let (header, parts) = sealed::split(&bytes);
    assert_eq!(parts[2].len(), 3);
    assert_eq!(
        parts[2].iter().map(Vec::len).collect::<Vec<_>>(),
        [FULL, FULL, 65_552]
    );
    assert_eq!(parts[3].len(), 2);
    let (_, opened) = open_streaming(&bytes, &keys).unwrap();
    assert_eq!(opened, plaintexts);

    let mut cases: Vec<(String, Vec<u8>, Error)> = Vec::new();
    let mut edit = |name: &str, expect: Error, f: &dyn Fn(&mut Header, &mut Parts)| {
        let (mut h, mut p) = (header.clone(), parts.clone());
        f(&mut h, &mut p);
        cases.push((name.into(), sealed::join(h, &p), expect));
    };
    // Single-bit flips in every chunk: first byte, a middle byte, the last
    // tag byte.
    for part in 0..parts.len() {
        for chunk in 0..parts[part].len() {
            let len = parts[part][chunk].len();
            for at in [0, len / 2, len - 1] {
                edit(
                    &format!("flip part {part} chunk {chunk} byte {at}"),
                    Error::OpenFailed,
                    &|_, p| p[part][chunk][at] ^= 0x10,
                );
            }
        }
    }
    edit("swap chunks 0 and 1", Error::OpenFailed, &|_, p| {
        p[2].swap(0, 1)
    });
    edit("swap chunks 1 and 2", Error::ChunkLength, &|_, p| {
        p[2].swap(1, 2)
    });
    edit("drop the last chunk", Error::ChunkCount, &|_, p| {
        p[2].pop();
    });
    edit("drop a middle chunk", Error::ChunkCount, &|_, p| {
        p[2].remove(1);
    });
    edit("duplicate a chunk", Error::ChunkCount, &|_, p| {
        let c = p[2][0].clone();
        p[2].insert(1, c);
    });
    edit(
        "append a copy of the last chunk",
        Error::ChunkCount,
        &|_, p| {
            let c = p[2][2].clone();
            p[2].push(c);
        },
    );
    edit("a chunk of another part", Error::OpenFailed, &|_, p| {
        p[2][0] = p[3][0].clone();
    });
    edit(
        "parts 2 and 3 exchange a chunk",
        Error::OpenFailed,
        &|_, p| {
            let c = p[2][1].clone();
            p[2][1] = p[3][1].clone();
            p[3][1] = c;
        },
    );
    edit("truncate the last chunk", Error::ChunkLength, &|_, p| {
        p[2][2].pop();
    });
    edit("truncate a full chunk", Error::ChunkLength, &|_, p| {
        p[2][0].pop();
    });
    edit(
        "part 0 chunk swapped in from part 1",
        Error::OpenFailed,
        &|_, p| {
            p[0][0] = p[1][0].clone();
        },
    );
    edit("drop part 3", Error::PartCount, &|_, p| {
        p.pop();
    });
    // Single-bit flips in the header, at a spread of bytes: either the
    // decoder rejects the header, or every part key changes and part 0
    // fails (S4), or a size no longer matches.
    let header_len = header.encode().unwrap().len();
    let mut flips = Vec::new();
    for at in (0..header_len).step_by(97).chain([1, 2, 3, header_len - 1]) {
        for bit in [0x01u8, 0x80] {
            let mut b = bytes.clone();
            b[1 + at] ^= bit;
            flips.push((format!("header byte {at} bit {bit:#x}"), b));
        }
    }

    let mut checked = 0;
    for (name, bytes, expect) in &cases {
        assert_eq!(open_streaming(bytes, &keys).unwrap_err(), *expect, "{name}");
        assert_eq!(
            assert_same(bytes, &keys, name).unwrap_err(),
            *expect,
            "{name}"
        );
        checked += 1;
    }
    for (name, bytes) in &flips {
        // A flip that leaves the CBOR shape unwalkable is a decode error
        // for both; the walker only cuts well-formed envelopes.
        if Envelope::decode(bytes).is_err() {
            assert!(open_memory(bytes, &keys).is_err(), "{name}");
            continue;
        }
        assert!(assert_same(bytes, &keys, name).is_err(), "{name}");
        checked += 1;
    }
    assert!(checked > 60, "{checked}");
}

// ---- 4. misuse ----

#[test]
fn sealer_refuses_out_of_order_and_oversized_calls() {
    let owners = owners(SuiteId::XWing);
    let recipients = public(&owners);
    let parts = [
        PartSpec {
            kind: PartKind::File,
            name: None,
            media: None,
            size: CHUNK as u64 + 5,
        },
        PartSpec {
            kind: PartKind::Text,
            name: None,
            media: None,
            size: 3,
        },
    ];
    let message = StreamMessage {
        suite: SuiteId::XWing,
        profile: ProfileId::File,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "file/v1".into(),
        from: None,
        body: None,
        reply: None,
        parts: &parts,
    };
    let new = || Sealer::new(&message, &recipients, Entropy::new([3; 32])).unwrap();
    let full = vec![1u8; CHUNK];
    // Oversized: more than the chunk's share.
    let mut s = new();
    assert_eq!(
        s.seal_chunk(&vec![1u8; CHUNK + 1]).unwrap_err(),
        Error::PartSize
    );
    // Spent: every later call fails the same way.
    assert_eq!(s.seal_chunk(&full).unwrap_err(), Error::PartSize);
    assert_eq!(s.next_chunk(), None);
    assert_eq!(s.finish().unwrap_err(), Error::PartSize);
    // The second part's bytes where the first part's tail is due (out of
    // order): 3 bytes for a 5-byte slot.
    let mut s = new();
    s.seal_chunk(&full).unwrap();
    assert_eq!(s.seal_chunk(b"abc").unwrap_err(), Error::PartSize);
    // A short final slice (the file shrank), and finish too early.
    let mut s = new();
    s.seal_chunk(&full).unwrap();
    assert_eq!(s.seal_chunk(&[1; 4]).unwrap_err(), Error::PartSize);
    let mut s = new();
    s.seal_chunk(&full).unwrap();
    assert_eq!(new().finish().unwrap_err(), Error::PartSize);
    s.seal_chunk(&[1; 5]).unwrap();
    assert_eq!(
        s.next_chunk().map(|c| (c.part.get(), c.data_len)),
        Some((2, 3))
    );
    // Invalid UTF-8 in a text part stops the message before part 0.
    assert_eq!(s.seal_chunk(b"a\xffb").unwrap_err(), Error::InvalidUtf8);
    assert_eq!(s.finish().unwrap_err(), Error::InvalidUtf8);
    // After the last chunk, one more is too many.
    let mut s = new();
    s.seal_chunk(&full).unwrap();
    s.seal_chunk(&[1; 5]).unwrap();
    s.seal_chunk(b"abc").unwrap();
    assert_eq!(s.next_chunk(), None);
    assert_eq!(s.seal_chunk(&[]).unwrap_err(), Error::PartSize);
}

#[test]
fn part_opener_refuses_and_stays_spent() {
    let owners = owners(SuiteId::XWing);
    let keys = private(&owners);
    let (bytes, _) = three_chunk_message(&owners);
    let p = pieces(&bytes);
    let head = EnvelopeHead::decode(&p.head).unwrap();
    let opened = open_head(&head, &keys).unwrap();
    assert_eq!(
        opened.part(PartNo::new(4).unwrap()).unwrap_err(),
        Error::OutOfRange
    );
    let two = PartNo::new(2).unwrap();
    // Out of order: chunk 1 where chunk 0 is due.
    let mut part = opened.part(two).unwrap();
    assert_eq!(
        part.open_chunk(p.parts[1][1]).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(
        part.open_chunk(p.parts[1][0]).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(part.finish().unwrap_err(), Error::OpenFailed);
    // Wrong length, checked before decrypting.
    let mut part = opened.part(two).unwrap();
    assert_eq!(part.next_sealed_len(), Some(FULL));
    assert_eq!(
        part.open_chunk(&p.parts[1][0][..100]).unwrap_err(),
        Error::ChunkLength
    );
    // A declared count that does not match.
    let mut part = opened.part(two).unwrap();
    assert_eq!(part.declare_chunk_count(2), Err(Error::ChunkCount));
    assert_eq!(
        part.open_chunk(p.parts[1][0]).unwrap_err(),
        Error::ChunkCount
    );
    // Finish before the last chunk.
    let mut part = opened.part(two).unwrap();
    let _ = part.open_chunk(p.parts[1][0]).unwrap();
    assert_eq!(part.finish().unwrap_err(), Error::ChunkCount);
    // A chunk after the final one.
    let mut part = opened.part(two).unwrap();
    for c in &p.parts[1] {
        let _ = part.open_chunk(c).unwrap();
    }
    assert_eq!(part.next_sealed_len(), None);
    assert_eq!(
        part.open_chunk(p.parts[1][2]).unwrap_err(),
        Error::ChunkCount
    );
    // The whole part, in order: accepted.
    let mut part = opened.part(two).unwrap();
    for c in &p.parts[1] {
        let _ = part.open_chunk(c).unwrap();
    }
    assert!(part.peak_buffered() <= CHUNK);
    let accepted = part.finish().unwrap();
    assert_eq!(accepted.size(), 2 * CHUNK as u64 + 1);
    assert_eq!(accepted.into_plaintext(), None);
}

/// A `secret` part is never handed out chunk by chunk (S15).
#[test]
fn secret_parts_are_released_whole() {
    let owners = owners(SuiteId::XWing);
    let plaintext = binary_of(CHUNK + 10, 4);
    let parts = [MessagePart {
        kind: PartKind::Secret,
        name: Some("key".into()),
        media: None,
        plaintext: &plaintext,
    }];
    let message = Message {
        suite: SuiteId::XWing,
        profile: ProfileId::Secret,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "secret/v1".into(),
        from: None,
        body: None,
        reply: None,
        parts: &parts,
    };
    let bytes = seal_both(&message, &public(&owners), [12; 32]);
    let p = pieces(&bytes);
    let head = EnvelopeHead::decode(&p.head).unwrap();
    let opened = open_head(&head, &private(&owners)).unwrap();
    let mut part = opened.part(PartNo::new(1).unwrap()).unwrap();
    for c in &p.parts[0] {
        assert!(part.open_chunk(c).unwrap().provisional_bytes().is_empty());
    }
    let accepted = part.finish().unwrap();
    assert_eq!(accepted.into_plaintext(), Some(plaintext));
}

// ---- 5. memory ----

/// The counter stream of the memory test: byte i is `i mod 251` xor
/// `i / 2^20 mod 256`, generated a slice at a time.
fn counter(offset: u64, out: &mut [u8]) {
    for (k, b) in out.iter_mut().enumerate() {
        let i = offset + k as u64;
        *b = (i % 251) as u8 ^ (i >> 20) as u8;
    }
}

/// A 24 MiB + 1 byte part (padded to 25 MiB: 25 chunks) is sealed and
/// opened with at most one chunk of plaintext held by the sealer and by
/// the opener, and never allocated whole: the plaintext comes from a
/// counter stream one chunk at a time, and each sealed chunk is opened
/// and dropped before the next is sealed. Sealing is deterministic (S5),
/// so a first pass seals part 0 and a second, from the same entropy,
/// gives the same chunks to the opener.
#[test]
fn memory_is_bounded_by_one_chunk() {
    let owners = owners(SuiteId::XWing);
    let recipients = public(&owners);
    let size = 24 * CHUNK as u64 + 1;
    let parts = [PartSpec {
        kind: PartKind::File,
        name: Some("big.bin".into()),
        media: None,
        size,
    }];
    let message = StreamMessage {
        suite: SuiteId::XWing,
        profile: ProfileId::File,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "file/v1".into(),
        from: None,
        body: None,
        reply: None,
        parts: &parts,
    };
    let mut buffer = vec![0u8; CHUNK];
    let run = |sealer: &mut Sealer, buffer: &mut Vec<u8>, sink: &mut dyn FnMut(&[u8])| {
        let mut offset = 0u64;
        while let Some(slot) = sealer.next_chunk() {
            let data = &mut buffer[..slot.data_len];
            counter(offset, data);
            offset += slot.data_len as u64;
            let sealed = sealer.seal_chunk(data).unwrap();
            sink(&sealed.chunk);
        }
        assert_eq!(offset, size);
    };

    // Pass 1: part 0.
    let mut first = Sealer::new(&message, &recipients, Entropy::new([21; 32])).unwrap();
    let mut sealed_count = 0;
    run(&mut first, &mut buffer, &mut |_| sealed_count += 1);
    assert_eq!(sealed_count, 25);
    let header_bytes = first.header_bytes().to_vec();
    let sealer_peak = first.peak_buffered();
    let part0 = first.finish().unwrap();
    let head =
        EnvelopeHead::from_header_bytes(&header_bytes, part0.iter().map(Vec::as_slice).collect())
            .unwrap();
    let opened = open_head(&head, &private(&owners)).unwrap();
    assert_eq!(opened.manifest().parts[0].size, size);

    // Pass 2: the same chunks, each opened as soon as it is sealed.
    let mut second = Sealer::new(&message, &recipients, Entropy::new([21; 32])).unwrap();
    assert_eq!(second.header_bytes(), header_bytes);
    let mut part = opened.part(PartNo::new(1).unwrap()).unwrap();
    let mut offset = 0u64;
    let mut expected = vec![0u8; CHUNK];
    run(&mut second, &mut buffer, &mut |chunk| {
        let provisional = part.open_chunk(chunk).unwrap();
        let bytes = provisional.provisional_bytes();
        let want = &mut expected[..bytes.len()];
        counter(offset, want);
        assert!(bytes == &want[..]);
        offset += bytes.len() as u64;
    });
    assert_eq!(offset, size);
    let opener_peak = part.peak_buffered();
    let accepted = part.finish().unwrap();
    assert_eq!(accepted.sha256(), &opened.manifest().parts[0].sha256);

    // The bounds: one chunk, against a part of 25.
    assert!(sealer_peak <= CHUNK, "sealer held {sealer_peak}");
    assert!(opener_peak <= CHUNK, "opener held {opener_peak}");
    assert!(size > 20 * CHUNK as u64);
    assert_eq!(second.peak_buffered(), sealer_peak);
}
