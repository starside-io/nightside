// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `xwing-three-chunk-part`, the valid sealed vector that
//! sealed/index.json defines by rule (`streamed`) instead of storing it.
//! Sealed again here by streaming from its seed, then checked against the
//! header, part 0, every chunk's SHA-256 and the envelope's SHA-256 that
//! the index gives. Shared by support/file.rs and support/folder.rs
//! through `#[path]`.
//!
//! An index names it `streamed:xwing-three-chunk-part` where it names a
//! stored envelope by its path, as the upload vectors do.

use std::sync::OnceLock;

use nightside_core::{
    CHUNK, Entropy, Envelope, Header, Kid, PartKind, PartNo, PartSpec, ProfileId,
    RecipientPublicKey, Sealer, StreamMessage, SuiteId,
};

/// The vector's name in sealed/index.json, `streamed`.
pub const NAME: &str = "xwing-three-chunk-part";

/// What an index gives in place of a path under test-vectors/v1/.
pub const REF: &str = "streamed:xwing-three-chunk-part";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The string value of the first `"key": "value"` in `text`.
fn first_field<'t>(text: &'t str, key: &str) -> &'t str {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).unwrap_or_else(|| panic!("no {key}")) + needle.len();
    let len = text[start..].find('"').unwrap();
    &text[start..start + len]
}

fn build(index: &str) -> Vec<u8> {
    let streamed = &index[index.find("\"streamed\"").expect("streamed")..];
    assert_eq!(first_field(streamed, "name"), NAME);
    let seed: [u8; 32] = unhex(first_field(streamed, "seed")).try_into().unwrap();
    let public_key = unhex(first_field(streamed, "public_key"));
    let size = 2 * CHUNK as u64 + 1;
    let specs = [PartSpec {
        kind: PartKind::File,
        name: Some("three-chunks.bin".into()),
        media: Some("application/octet-stream".into()),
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
        body: None::<PartNo>,
        reply: None,
        parts: &specs,
    };
    let recipients = [RecipientPublicKey {
        kid: Kid::new(b"k1").unwrap(),
        public_key: &public_key,
    }];
    let mut sealer = Sealer::new(&message, &recipients, Entropy::new(seed)).unwrap();
    let header = sealer.header_bytes().to_vec();
    assert_eq!(hex(&header), first_field(streamed, "header"), "header");
    let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut chunks = Vec::new();
    let mut at = 0;
    while let Some(slot) = sealer.next_chunk() {
        let chunk = sealer
            .seal_chunk(&plain[at..at + slot.data_len])
            .unwrap()
            .chunk;
        let sha = hex(&libcrux_sha2::sha256(&chunk));
        assert_eq!(streamed.matches(&sha).count(), 1, "chunk SHA-256");
        chunks.push(chunk);
        at += slot.data_len;
    }
    let part0 = sealer.finish().unwrap();
    assert_eq!(streamed.matches(&hex(&part0[0])).count(), 1, "part 0");
    let parts = vec![
        part0.iter().map(Vec::as_slice).collect(),
        chunks.iter().map(Vec::as_slice).collect(),
    ];
    let envelope = Envelope::new(Header::decode(&header).unwrap(), parts)
        .unwrap()
        .encode()
        .unwrap();
    let sha = hex(&libcrux_sha2::sha256(&envelope));
    assert_eq!(streamed.matches(&sha).count(), 1, "envelope SHA-256");
    envelope
}

/// The compact envelope, built once from the text of sealed/index.json.
pub fn envelope(index: &str) -> &'static [u8] {
    static ENVELOPE: OnceLock<Vec<u8>> = OnceLock::new();
    ENVELOPE.get_or_init(|| build(index))
}
