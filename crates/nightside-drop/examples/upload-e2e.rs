// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A manual end-to-end check of uploads against the real drop binary, with
//! demo keys only (spec/carriers/http.md H24 to H29). Not part of the drop.
//!
//! ```text
//! cargo run -p nightside-drop --example upload-e2e -- prepare DIR
//! cargo run -p nightside-drop --example upload-e2e -- fetch DIR PORT TIME
//! ```
//!
//! `prepare` writes into DIR a demo owner's signed descriptor
//! (`descriptor.cbor`, address `https://drop.example.test/v1`), and one
//! message sealed by streaming with `nightside_core::Sealer`: its header
//! (`header.cbor`, the open body), part 0 (`commit.cbor`, the commit body),
//! each chunk of part 1 (`chunk-N.bin`), its id (`id.txt`) and its compact
//! envelope (`envelope.nightside`); and a second message's header and first
//! chunk (`abandoned-*`), for an upload that is never committed. Everything
//! is derived from fixed seeds, so both commands agree on the keys.
//!
//! `fetch` signs `GET {addr}/messages/{id}/head` and every chunk as the
//! owner at TIME, sends them to 127.0.0.1:PORT, rebuilds the compact
//! envelope from the head and the chunks, compares it byte for byte with
//! `envelope.nightside`, and opens it with the demo recipient key.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use nightside_carriers::http::{
    ClientRequest, chunk_request, head_request, inbox_request, read_chunk, read_head, read_inbox,
};
use nightside_core::{
    CHUNK, Carrier, CarrierKind, Entropy, Envelope, EnvelopeId, KeyPair, Kid, Limits, OwnerKeyPair,
    PartKind, PartNo, PartSpec, ProfileId, ProfileRules, Recipient, RecipientKey,
    RecipientPublicKey, Sealer, StreamMessage, SuiteId, UnsignedDescriptor, generate_key_pair,
    generate_owner_keys, open_head,
};

const ADDR: &str = "https://drop.example.test/v1";
/// Part 1: three full chunks and a part of one: four chunks.
const SIZE: u64 = 3 * CHUNK as u64 + 1_000;

fn seed(label: &str, n: u8) -> Entropy {
    let mut bytes = [n; 32];
    for (b, l) in bytes.iter_mut().zip(label.bytes()) {
        *b ^= l;
    }
    Entropy::new(bytes)
}

fn owner() -> OwnerKeyPair {
    generate_owner_keys(seed("demo owner", 1)).expect("owner keys")
}

fn recipient() -> KeyPair {
    generate_key_pair(SuiteId::XWing, seed("demo recipient", 2)).expect("recipient key")
}

fn plaintext(n: u8) -> Vec<u8> {
    (0..SIZE).map(|i| (i % 251) as u8 ^ n).collect()
}

fn seal(n: u8) -> (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let key = recipient();
    let specs = [PartSpec {
        kind: PartKind::File,
        name: Some(format!("demo-{n}.bin")),
        media: None,
        size: SIZE,
    }];
    let message = StreamMessage {
        suite: SuiteId::XWing,
        profile: ProfileId::File,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "file/v1".into(),
        from: None,
        body: None::<PartNo>,
        reply: None,
        parts: &specs,
    };
    let recipients = [RecipientPublicKey {
        kid: Kid::new(b"k1").expect("kid"),
        public_key: &key.public_key,
    }];
    let mut sealer = Sealer::new(&message, &recipients, seed("demo message", n)).expect("sealer");
    let header = sealer.header_bytes().to_vec();
    let plain = plaintext(n);
    let mut chunks = Vec::new();
    let mut at = 0;
    while let Some(slot) = sealer.next_chunk() {
        let data = &plain[at..at + slot.data_len];
        chunks.push(sealer.seal_chunk(data).expect("chunk").chunk);
        at += slot.data_len;
    }
    let part0 = sealer.finish().expect("part 0");
    (header, part0, chunks)
}

fn prepare(dir: &Path) {
    fs::create_dir_all(dir).expect("dir");
    let owner = owner();
    let key = recipient();
    let unsigned = UnsignedDescriptor {
        v: 1,
        owner: owner.public.clone(),
        suites: vec![SuiteId::XWing],
        recipients: vec![Recipient {
            kid: Kid::new(b"k1").expect("kid"),
            keys: [(SuiteId::XWing, key.public_key.clone())]
                .into_iter()
                .collect(),
        }],
        carriers: vec![Carrier {
            kind: CarrierKind::Http,
            addrs: vec![ADDR.into()],
            max: None,
        }],
        limits: Limits {
            compact: 262_144,
            message: 1 << 30,
        },
        accepts: vec!["file/v1".into()],
        profiles: [(ProfileId::File, ProfileRules::default())]
            .into_iter()
            .collect(),
        form: None,
    };
    let descriptor = unsigned
        .sign(&owner.private, seed("demo descriptor", 3))
        .expect("sign")
        .encode()
        .expect("encode");
    fs::write(dir.join("descriptor.cbor"), descriptor).expect("write");

    let (header, part0, chunks) = seal(1);
    let id = EnvelopeId::from_header_bytes(&header).expect("id");
    fs::write(dir.join("header.cbor"), &header).expect("write");
    fs::write(
        dir.join("commit.cbor"),
        nightside_carriers::http::encode_part_chunks(&part0).expect("part 0"),
    )
    .expect("write");
    for (n, chunk) in chunks.iter().enumerate() {
        fs::write(dir.join(format!("chunk-{n}.bin")), chunk).expect("write");
    }
    let mut parts: Vec<Vec<&[u8]>> = vec![part0.iter().map(Vec::as_slice).collect()];
    parts.push(chunks.iter().map(Vec::as_slice).collect());
    let header_value = nightside_core::Header::decode(&header).expect("header");
    let envelope = Envelope::new(header_value, parts)
        .expect("envelope")
        .encode()
        .expect("encode");
    fs::write(dir.join("envelope.nightside"), &envelope).expect("write");
    fs::write(dir.join("id.txt"), id.to_base32()).expect("write");

    let (abandoned, _, abandoned_chunks) = seal(2);
    fs::write(dir.join("abandoned-header.cbor"), &abandoned).expect("write");
    fs::write(dir.join("abandoned-chunk-0.bin"), &abandoned_chunks[0]).expect("write");
    fs::write(
        dir.join("abandoned-id.txt"),
        EnvelopeId::from_header_bytes(&abandoned)
            .expect("id")
            .to_base32(),
    )
    .expect("write");
    println!(
        "prepared {}: id {}, {} chunks, compact envelope {} bytes",
        dir.display(),
        id.to_base32(),
        chunks.len(),
        envelope.len()
    );
}

/// Sends one request to 127.0.0.1:port over plain HTTP/1.1; status and body.
fn send(port: u16, request: &ClientRequest) -> (u16, Vec<u8>) {
    let target = request
        .url
        .strip_prefix("https://drop.example.test")
        .expect("our address");
    let mut out = format!(
        "{} {target} HTTP/1.1\r\nHost: drop.example.test\r\n",
        request.method
    );
    for (name, value) in &request.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", request.body.len()));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.write_all(out.as_bytes()).expect("send");
    stream.write_all(&request.body).expect("send");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).expect("read");
    let end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a response head");
    let status = std::str::from_utf8(&bytes[9..12])
        .expect("status")
        .parse()
        .expect("status");
    (status, bytes[end + 4..].to_vec())
}

fn fetch(dir: &Path, port: u16, time: u64) {
    let owner = owner();
    let id = EnvelopeId::from_base32(fs::read_to_string(dir.join("id.txt")).expect("id").trim())
        .expect("id");
    let mut n = 0u8;
    let mut entropy = || {
        n += 1;
        seed("demo request", n)
    };
    // The inbox lists it with the compact envelope's length.
    let request = inbox_request(&owner.private, ADDR, None, time, entropy()).expect("inbox");
    let (status, body) = send(port, &request);
    let inbox = read_inbox(status, &body).expect("inbox answer");
    let entry = inbox
        .entries
        .iter()
        .find(|e| e.id == id.0)
        .expect("the message is listed");
    // The head, then every chunk.
    let request = head_request(&owner.private, ADDR, &id, time, entropy()).expect("head");
    let (status, head_body) = send(port, &request);
    let head = read_head(status, &head_body, &id).expect("head answer");
    let sizes = head.header().sizes.clone();
    let mut chunks = Vec::new();
    for index in 0..nightside_core::chunk_count(sizes[0]) {
        let request =
            chunk_request(&owner.private, ADDR, &id, 1, index, time, entropy()).expect("chunk");
        let (status, body) = send(port, &request);
        read_chunk(status, &body, head.header(), 1, index).expect("chunk answer");
        chunks.push(body);
    }
    // The compact envelope, rebuilt from the pieces.
    let parts = vec![
        head.part0().to_vec(),
        chunks.iter().map(Vec::as_slice).collect(),
    ];
    let rebuilt = Envelope::new(head.header().clone(), parts)
        .expect("envelope")
        .encode()
        .expect("encode");
    let compact = fs::read(dir.join("envelope.nightside")).expect("envelope");
    assert!(rebuilt == compact, "the rebuilt envelope differs");
    assert_eq!(entry.size, compact.len() as u64, "the inbox size differs");
    // And the owner opens it.
    let key = recipient();
    let keys = [RecipientKey {
        kid: Kid::new(b"k1").expect("kid"),
        private_key: &key.private_key,
    }];
    let opened = open_head(&head, &keys).expect("open the head");
    let mut part = opened.part(PartNo::new(1).expect("part")).expect("part 1");
    let mut plain = Vec::new();
    for chunk in &chunks {
        plain.extend_from_slice(
            part.open_chunk(chunk)
                .expect("chunk opens")
                .provisional_bytes(),
        );
    }
    let accepted = part.finish().expect("part 1 is accepted");
    assert_eq!(accepted.size(), SIZE);
    assert!(plain == plaintext(1), "the plaintext differs");
    println!(
        "fetched {}: head and {} chunks, rebuilt envelope of {} bytes equals the compact envelope, inbox size {}, opened",
        id.to_base32(),
        chunks.len(),
        rebuilt.len(),
        entry.size
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, dir] if cmd == "prepare" => prepare(Path::new(dir)),
        [cmd, dir, port, time] if cmd == "fetch" => fetch(
            Path::new(dir),
            port.parse().expect("port"),
            time.parse().expect("time"),
        ),
        _ => {
            eprintln!("usage: upload-e2e prepare DIR | upload-e2e fetch DIR PORT TIME");
            std::process::exit(2);
        }
    }
}
