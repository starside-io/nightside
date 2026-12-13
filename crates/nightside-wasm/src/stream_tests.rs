// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Native tests of sealing by streaming under a handle, of the upload
//! pieces and requests, and (owner build) of opening by head and chunk.

use alloc::string::String;
use alloc::vec::Vec;
use std::path::PathBuf;

use nightside_core::Entropy;

use crate::carrier::{read_upload_state, upload_request, upload_target};
use crate::error::Error;
use crate::handles;
use crate::layout::{Reader, Writer};
use crate::stream::{
    compact_envelope, envelope_pieces, stream_chunk, stream_finish, stream_next, stream_seal,
};

fn read(path: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1");
    std::fs::read(root.join(path)).unwrap()
}

fn minimal() -> Vec<u8> {
    read("signed/minimal.cbor")
}

fn code<T: core::fmt::Debug>(result: Result<T, Error>) -> &'static str {
    result.unwrap_err().code().name()
}

/// A streaming seal request: message size, then files `(name, size)`.
fn stream_request(message: Option<u64>, files: &[(Option<&str>, u64)]) -> Vec<u8> {
    let mut w = Writer::default();
    for _ in 0..5 {
        w.opt_text(None).unwrap();
    }
    w.u32(u32::from(message.is_some()));
    w.u64(message.unwrap_or(0));
    w.len(files.len()).unwrap();
    for (name, size) in files {
        w.opt_text(name.map(String::from).as_ref()).unwrap();
        w.u64(*size);
    }
    // No receipt phrase.
    w.u32(crate::layout::ABSENT);
    w.finish()
}

/// A seal request of `crate::sender::seal` for the same message.
fn seal_request(message: Option<&[u8]>, files: &[(Option<&str>, &[u8])]) -> Vec<u8> {
    let mut w = Writer::default();
    for _ in 0..5 {
        w.opt_text(None).unwrap();
    }
    w.opt_bytes(message).unwrap();
    w.len(files.len()).unwrap();
    for (name, bytes) in files {
        w.opt_text(name.map(String::from).as_ref()).unwrap();
        w.bytes(bytes).unwrap();
    }
    w.u32(crate::layout::ABSENT);
    w.finish()
}

struct Started {
    handle: u32,
    id: [u8; 32],
    header: Vec<u8>,
    length: u64,
    chunks: u64,
}

fn start(request: &[u8], seed: u8) -> Started {
    let out = stream_seal(&minimal(), request, Entropy::new([seed; 32])).unwrap();
    let mut r = Reader::new(&out);
    let handle = r.u32().unwrap();
    let id = r.raw(32).unwrap().try_into().unwrap();
    let text = core::str::from_utf8(r.raw(52).unwrap()).unwrap();
    assert_eq!(text, nightside_core::EnvelopeId(id).to_base32());
    let header = r.bytes().unwrap().to_vec();
    let length = r.u64().unwrap();
    let chunks = r.u64().unwrap();
    r.finish().unwrap();
    Started {
        handle,
        id,
        header,
        length,
        chunks,
    }
}

/// The next slot: `(part, index, data_len, last)`, or `None` when done.
fn next(handle: u32) -> Option<(u64, u64, usize, bool)> {
    let out = stream_next(handle).unwrap();
    let mut r = Reader::new(&out);
    if r.u32().unwrap() == 0 {
        return None;
    }
    let slot = (
        r.u64().unwrap(),
        r.u64().unwrap(),
        r.u32().unwrap() as usize,
        r.u32().unwrap() == 1,
    );
    r.finish().unwrap();
    Some(slot)
}

/// Feeds every part (the plaintexts in order) and returns the chunks of
/// each part, then part 0.
fn feed(handle: u32, plaintexts: &[&[u8]]) -> (Vec<Vec<Vec<u8>>>, Vec<u8>) {
    let mut parts: Vec<Vec<Vec<u8>>> = plaintexts.iter().map(|_| Vec::new()).collect();
    let mut offsets = alloc::vec![0usize; plaintexts.len()];
    while let Some((part, index, len, _)) = next(handle) {
        let p = (part - 1) as usize;
        assert_eq!(parts[p].len() as u64, index);
        let data = &plaintexts[p][offsets[p]..offsets[p] + len];
        offsets[p] += len;
        parts[p].push(stream_chunk(handle, data).unwrap());
    }
    let part0 = stream_finish(handle).unwrap();
    (parts, part0)
}

fn parts_layout(parts: &[Vec<Vec<u8>>]) -> Vec<u8> {
    let mut w = Writer::default();
    w.len(parts.len()).unwrap();
    for part in parts {
        w.len(part.len()).unwrap();
        for chunk in part {
            w.bytes(chunk).unwrap();
        }
    }
    w.finish()
}

#[test]
fn streaming_gives_the_bytes_of_seal_and_the_length_it_announced() {
    let message = b"Meet at the north gate at nine.";
    let file: Vec<u8> = (0..1_100_000u32).map(|i| (i % 251) as u8).collect();
    let started = start(
        &stream_request(
            Some(message.len() as u64),
            &[(Some("a.bin"), file.len() as u64)],
        ),
        7,
    );
    // 1,100,000 bytes pad to two chunks; the message is one.
    assert_eq!(started.chunks, 3);
    let (parts, part0) = feed(started.handle, &[message, &file]);
    let envelope = compact_envelope(&started.header, &part0, &parts_layout(&parts)).unwrap();
    assert_eq!(envelope.len() as u64, started.length);

    let whole = crate::sender::seal(
        &minimal(),
        &seal_request(Some(message), &[(Some("a.bin"), &file)]),
        Entropy::new([7; 32]),
    )
    .unwrap();
    assert_eq!(&whole[..32], &started.id);
    assert_eq!(
        &whole[32..],
        &envelope[..],
        "same bytes as the in-memory seal"
    );

    // The pieces of the envelope are where envelope_pieces says.
    let pieces = envelope_pieces(&envelope).unwrap();
    let mut r = Reader::new(&pieces);
    assert_eq!(r.raw(32).unwrap(), &started.id);
    r.raw(52).unwrap();
    let at = r.u32().unwrap() as usize;
    let len = r.u32().unwrap() as usize;
    assert_eq!(&envelope[at..at + len], &started.header[..]);
    assert_eq!(r.bytes().unwrap(), &part0[..]);
    assert_eq!(r.u32().unwrap(), 2);
    for part in &parts {
        assert_eq!(r.u32().unwrap() as usize, part.len());
        for chunk in part {
            let at = r.u32().unwrap() as usize;
            let len = r.u32().unwrap() as usize;
            assert_eq!(&envelope[at..at + len], &chunk[..]);
        }
    }
    r.finish().unwrap();
    assert_eq!(
        code(envelope_pieces(b"not an envelope")),
        "envelope-invalid"
    );
}

#[test]
fn handles_are_freed_once_and_then_refused() {
    let s = start(&stream_request(Some(3), &[]), 1);
    assert!(handles::free(s.handle));
    assert!(!handles::free(s.handle), "a second free does nothing");
    assert_eq!(code(stream_next(s.handle)), "handle-invalid");
    assert_eq!(code(stream_chunk(s.handle, b"abc")), "handle-invalid");
    assert_eq!(code(stream_finish(s.handle)), "handle-invalid");
    assert_eq!(code(stream_next(0)), "handle-invalid");

    // finish frees the handle too.
    let s = start(&stream_request(Some(3), &[]), 2);
    stream_chunk(s.handle, b"abc").unwrap();
    stream_finish(s.handle).unwrap();
    assert_eq!(code(stream_next(s.handle)), "handle-invalid");
    assert!(!handles::free(s.handle));
}

#[test]
fn a_part_of_the_wrong_size_is_refused_and_spends_the_sealer() {
    let s = start(&stream_request(None, &[(None, 10)]), 3);
    assert_eq!(code(stream_chunk(s.handle, &[0; 9])), "part-size");
    assert_eq!(code(stream_chunk(s.handle, &[0; 10])), "part-size");
    assert_eq!(code(stream_finish(s.handle)), "part-size");
    // Invalid UTF-8 in the message.
    let s = start(&stream_request(Some(2), &[]), 4);
    assert_eq!(code(stream_chunk(s.handle, b"\xc3\x28")), "text-invalid");
    handles::free(s.handle);
    // Finishing early.
    let s = start(&stream_request(Some(2), &[]), 5);
    assert_eq!(code(stream_finish(s.handle)), "part-size");
}

#[test]
fn upload_target_requests_and_state() {
    let out = upload_target(&minimal(), None).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.text().unwrap(), "https://drop.example.com/v1");
    assert_eq!(r.u64().unwrap(), 262_144);
    assert_eq!(r.u64().unwrap(), 2_147_483_648);
    r.finish().unwrap();
    let max = read("http/descriptors/drop-max.cbor");
    let out = upload_target(&max, None).unwrap();
    let mut r = Reader::new(&out);
    r.text().unwrap();
    assert_eq!((r.u64().unwrap(), r.u64().unwrap()), (1_024, 1_024));

    let call = |kind: u32, part: u64, index: u64| {
        let mut w = Writer::default();
        w.u32(kind);
        w.text("https://drop.example.com/v1").unwrap();
        w.raw(&[0; 32]);
        w.u64(part);
        w.u64(index);
        let out = upload_request(&w.finish()).unwrap();
        let mut r = Reader::new(&out);
        let method = String::from(r.text().unwrap());
        let url = String::from(r.text().unwrap());
        assert_eq!(r.u32().unwrap(), 1);
        assert_eq!(r.text().unwrap(), "Content-Type");
        let ty = String::from(r.text().unwrap());
        (method, url, ty)
    };
    let id = nightside_core::EnvelopeId([0; 32]).to_base32();
    assert_eq!(
        call(0, 0, 0),
        (
            "POST".into(),
            "https://drop.example.com/v1/uploads".into(),
            "application/cbor".into()
        )
    );
    assert_eq!(
        call(1, 2, 10),
        (
            "PUT".into(),
            format!("https://drop.example.com/v1/uploads/{id}/2/10"),
            "application/octet-stream".into()
        )
    );
    assert_eq!(
        call(2, 0, 0),
        (
            "POST".into(),
            format!("https://drop.example.com/v1/uploads/{id}/commit"),
            "application/cbor".into()
        )
    );

    // The H24 example: one part of one chunk, none stored yet.
    let sealed = read("sealed/xwing-one-recipient.cbor");
    let header = &sealed[1..1 + 1195];
    let body = [
        0xa2, 0x01, 0x81, 0x41, 0x00, 0x02, 0x1a, 0x6b, 0x1b, 0xd7, 0xb0,
    ];
    let out = read_upload_state(200, &body, header).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.u32().unwrap(), 0);
    assert_eq!(r.u64().unwrap(), 1_796_986_800);
    assert_eq!(r.u32().unwrap(), 1);
    assert_eq!((r.u64().unwrap(), r.u64().unwrap()), (1, 0));
    r.finish().unwrap();
    let mut full = body;
    full[4] = 0x80;
    let out = read_upload_state(200, &full, header).unwrap();
    assert_eq!(&out[12..16], &[0, 0, 0, 0], "nothing missing");
    // A bitmap that does not fit the header, and an error status.
    full[4] = 0x40;
    assert_eq!(
        code(read_upload_state(200, &full, header)),
        "response-invalid"
    );
    let out = read_upload_state(404, &[0xa1, 0x01, 0x0a], header).unwrap();
    assert_eq!(&out[..4], &[1, 0, 0, 0]);
}

#[cfg(feature = "owner")]
mod owner {
    use super::*;
    use crate::owner_carrier::{read_chunk, read_head};
    use crate::owner_stream::{finish_part, open_chunk, open_head, open_part};
    use nightside_core::{Descriptor, generate_key_pair};

    /// The keys layout of every recipient key of signed/minimal.cbor,
    /// derived as its sidecar documents.
    fn keys() -> Vec<u8> {
        let d = Descriptor::decode(&minimal()).unwrap();
        let mut w = Writer::default();
        let mut n = 0;
        let mut body = Writer::default();
        for r in &d.recipients {
            for (suite, _) in r.keys.iter() {
                let kid: String = r
                    .kid
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let label = format!(
                    "nightside signed vector recipient minimal {kid} {}",
                    suite.name()
                );
                let seed = libcrux_sha2::sha256(label.as_bytes());
                let pair = generate_key_pair(suite, Entropy::new(seed)).unwrap();
                body.bytes(r.kid.as_bytes()).unwrap();
                body.text(suite.name()).unwrap();
                body.bytes(pair.private_key.as_bytes()).unwrap();
                n += 1;
            }
        }
        w.u32(n);
        w.raw(&body.finish());
        w.finish()
    }

    fn head_of(header: &[u8], part0: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0x82];
        out.extend_from_slice(header);
        out.extend_from_slice(part0);
        out
    }

    #[test]
    fn opens_by_head_and_chunk_and_rejects_a_corrupted_chunk() {
        let file: Vec<u8> = (0..2_200_000u32).map(|i| (i % 253) as u8).collect();
        let s = start(
            &stream_request(Some(2), &[(Some("f"), file.len() as u64)]),
            9,
        );
        let (parts, part0) = feed(s.handle, &[b"hi", &file]);
        let head = head_of(&s.header, &part0);
        assert_eq!(read_head(200, &head, &s.id).unwrap(), [0, 0, 0, 0]);
        assert_eq!(code(read_head(200, &head, &[1; 32])), "response-invalid");
        for (i, chunk) in parts[1].iter().enumerate() {
            assert_eq!(
                read_chunk(200, chunk, &head, 2, i as u64).unwrap(),
                [0, 0, 0, 0]
            );
        }
        assert_eq!(
            code(read_chunk(200, &parts[1][0][1..], &head, 2, 0)),
            "response-invalid"
        );

        let mut k = keys();
        let out = open_head(&head, &k).unwrap();
        k.fill(0);
        let mut r = Reader::new(&out);
        let handle = r.u32().unwrap();
        assert_eq!(r.raw(32).unwrap(), &s.id);
        r.raw(52).unwrap();
        r.text().unwrap();
        assert_eq!(r.opt().unwrap(), None);
        assert_eq!(r.u32().unwrap(), 1);
        assert_eq!(r.u32().unwrap(), 2);
        assert_eq!(r.text().unwrap(), "text");
        r.opt().unwrap();
        r.opt().unwrap();
        assert_eq!((r.u64().unwrap(), r.u64().unwrap()), (2, 1));
        assert_eq!(r.text().unwrap(), "file");
        assert_eq!(r.opt_text().unwrap(), Some("f"));
        r.opt().unwrap();
        assert_eq!((r.u64().unwrap(), r.u64().unwrap()), (2_200_000, 3));
        assert_eq!(r.u32().unwrap(), 0, "no reply target without a receipt");
        let profile = r.text().unwrap();
        let d = Descriptor::decode(&minimal()).unwrap();
        assert!(
            d.profiles.keys().any(|p| p.name() == profile),
            "the header's profile, one the descriptor offers: {profile}"
        );
        r.finish().unwrap();

        // Part 2 opens to the file.
        let p = open_part(handle, 2).unwrap();
        let mut got = Vec::new();
        for chunk in &parts[1] {
            got.extend_from_slice(&open_chunk(p, chunk).unwrap());
        }
        assert_eq!(finish_part(p).unwrap().len(), 0);
        assert_eq!(got, file);
        assert_eq!(code(open_chunk(p, &parts[1][0])), "handle-invalid");

        // A corrupted chunk rejects the part; the rest of the part is refused.
        let p = open_part(handle, 2).unwrap();
        let mut bad = parts[1][1].clone();
        bad[5] ^= 1;
        open_chunk(p, &parts[1][0]).unwrap();
        assert_eq!(code(open_chunk(p, &bad)), "open-failed");
        assert_eq!(code(open_chunk(p, &parts[1][2])), "open-failed");
        assert_eq!(code(finish_part(p)), "open-failed");

        // A part left short is rejected at finish.
        let p = open_part(handle, 2).unwrap();
        open_chunk(p, &parts[1][0]).unwrap();
        assert_eq!(code(finish_part(p)), "open-failed");

        // Kinds of handles do not mix; no part 3 or 0.
        assert_eq!(code(open_chunk(handle, &parts[0][0])), "handle-invalid");
        assert_eq!(code(open_part(handle, 3)), "request-invalid");
        assert_eq!(code(open_part(handle, 0)), "request-invalid");
        let sealer = start(&stream_request(Some(1), &[]), 1);
        assert_eq!(code(open_part(sealer.handle, 1)), "handle-invalid");
        assert_eq!(code(finish_part(sealer.handle)), "handle-invalid");
        assert_eq!(code(stream_next(handle)), "handle-invalid");
        assert_eq!(code(stream_finish(handle)), "handle-invalid");
        assert!(handles::free(sealer.handle));
        assert!(handles::free(handle));
        assert_eq!(code(open_part(handle, 1)), "handle-invalid");

        // Wrong keys.
        let wrong = {
            let mut w = Writer::default();
            w.u32(1);
            w.bytes(b"zz").unwrap();
            w.text("xwing").unwrap();
            w.bytes(&[9; 32]).unwrap();
            w.finish()
        };
        assert_eq!(code(open_head(&head, &wrong)), "open-failed");
        assert_eq!(code(open_head(b"junk", &wrong)), "open-failed");
    }
}
