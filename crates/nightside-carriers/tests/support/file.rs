// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The file carrier test vectors of test-vectors/v1/file/
//! (spec/carriers/file.md, "Test vectors"), defined once.
//!
//! Shared by tests/file_vectors.rs (checks the files and every result) and
//! examples/file-vectors.rs (writes them), each through `#[path]`. Files
//! already under test-vectors/v1/ are named by reference where one fits a
//! vector (an envelope, its armor block, a descriptor, an empty file, a
//! byte order mark, a trailing byte, a changed signature byte), and only
//! the files no other set has are written under file/. The JSON is written
//! by hand, so nothing parses JSON.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::string::String;
use std::vec::Vec;

use nightside_carriers::file::read_message;
use nightside_core::Descriptor;

#[path = "streamed.rs"]
pub mod streamed;

/// test-vectors/v1/.
pub fn v1_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

/// A file under test-vectors/v1/, by its path relative to it.
pub fn read_v1(path: &str) -> Vec<u8> {
    std::fs::read(v1_dir().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The compact cap of every E3 vector: the default of spec/schema.md.
pub const COMPACT_CAP: u64 = 262_144;

/// A fingerprint no descriptor here has: 32 zero bytes.
pub const WRONG_FINGERPRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

const XWING: &str = "sealed/xwing-one-recipient.cbor";
const XWING_SIDECAR: &str = "sealed/xwing-one-recipient.json";
const XWING_ARMOR: &str = "armor/encode/xwing-one-recipient.txt";
const MINIMAL: &str = "signed/minimal.cbor";
const LARGE: &str = "sealed/xwing-large-part.cbor";

/// What an E3 vector must read as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KindExpect {
    /// The envelope in this file, in this form (`binary` or `armored`).
    Envelope {
        form: &'static str,
        envelope: &'static str,
    },
    /// The descriptor in this file.
    Descriptor { descriptor: &'static str },
    /// Refused as invalid armor (the kind is `armor`).
    Invalid,
}

/// An E3 vector: a file, its kind by the first byte, and what it reads as.
#[derive(Clone, Debug)]
pub struct KindVector {
    pub name: &'static str,
    pub file: String,
    pub kind: &'static str,
    pub expect: KindExpect,
    pub text: String,
}

/// An E3 expected-kind vector: a file given to a reader that expects
/// another kind, refused with the kind it found.
#[derive(Clone, Debug)]
pub struct ExpectedVector {
    pub name: &'static str,
    pub file: &'static str,
    pub expected: &'static str,
    pub found: &'static str,
    pub reason: &'static str,
}

/// An E2 vector: a sealed envelope and its default file name.
#[derive(Clone, Debug)]
pub struct NameVector {
    pub name: String,
    /// A path under test-vectors/v1/, or [`streamed::REF`] for the vector
    /// sealed/index.json defines by rule.
    pub envelope: String,
    pub file_name: String,
}

impl NameVector {
    /// The envelope's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        if self.envelope == streamed::REF {
            streamed_envelope().to_vec()
        } else {
            read_v1(&self.envelope)
        }
    }
}

/// `xwing-three-chunk-part`, sealed again from sealed/index.json.
pub fn streamed_envelope() -> &'static [u8] {
    let index = String::from_utf8(read_v1("sealed/index.json")).unwrap();
    streamed::envelope(&index)
}

/// An E5 vector: a multi-part envelope, the number of chunks of each
/// part, and its sidecar, which gives every part's plaintext.
#[derive(Clone, Debug)]
pub struct StreamVector {
    pub name: &'static str,
    pub file: &'static str,
    pub sidecar: &'static str,
    pub chunks: Vec<usize>,
    pub description: String,
}

/// An E7 vector: files given to the owner's client in turn, and the
/// result of each: `opened`, or the failure's name.
#[derive(Clone, Debug)]
pub struct MessageVector {
    pub name: &'static str,
    pub files: Vec<String>,
    pub sidecar: &'static str,
    pub expect: Vec<&'static str>,
    pub rule: &'static str,
    pub text: &'static str,
}

/// An E6 vector: a descriptor file, the fingerprint the sender pinned (if
/// any), and `valid` or the failure's name.
#[derive(Clone, Debug)]
pub struct DescriptorVector {
    pub name: &'static str,
    pub file: &'static str,
    pub pinned: Option<String>,
    pub expect: &'static str,
    pub fingerprint: Option<String>,
    pub text: &'static str,
}

/// Every vector, and the files written under file/.
pub struct Vectors {
    pub kinds: Vec<KindVector>,
    pub expected: Vec<ExpectedVector>,
    pub names: Vec<NameVector>,
    pub streaming: Vec<StreamVector>,
    pub messages: Vec<MessageVector>,
    pub descriptors: Vec<DescriptorVector>,
    /// (path under test-vectors/v1/, bytes) of each file written here.
    pub files: Vec<(String, Vec<u8>)>,
}

/// The envelope of sealed/xwing-one-recipient.cbor with its first byte
/// replaced by `first`.
fn first_byte(base: &str, first: u8) -> Vec<u8> {
    let mut bytes = read_v1(base);
    bytes[0] = first;
    bytes
}

/// The sealed vectors with a stored envelope, sorted by name.
fn sealed_envelopes() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(v1_dir().join("sealed"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".cbor"))
        .collect();
    names.sort();
    names
}

/// The owner fingerprint of a descriptor file, in its text form.
fn fingerprint_of(path: &str) -> String {
    Descriptor::decode(&read_v1(path))
        .unwrap()
        .fingerprint()
        .unwrap()
        .to_base32()
}

/// Builds every vector in memory.
pub fn vectors() -> Vectors {
    let mut files = Vec::new();
    let mut kinds = vec![
        KindVector {
            name: "binary",
            file: XWING.into(),
            kind: "envelope",
            expect: KindExpect::Envelope {
                form: "binary",
                envelope: XWING,
            },
            text: "A binary envelope: its first byte is 0x83, a CBOR array head, so its bytes are the envelope.".into(),
        },
        KindVector {
            name: "armored",
            file: XWING_ARMOR.into(),
            kind: "armor",
            expect: KindExpect::Envelope {
                form: "armored",
                envelope: XWING,
            },
            text: "The same envelope armored, the canonical block: its first byte is '-', so it is read as armor (A3).".into(),
        },
        KindVector {
            name: "descriptor",
            file: MINIMAL.into(),
            kind: "descriptor",
            expect: KindExpect::Descriptor {
                descriptor: MINIMAL,
            },
            text: "A signed descriptor: its first byte is 0xA9, a CBOR map head, so the file is a descriptor (E6).".into(),
        },
        KindVector {
            name: "empty",
            file: "armor/file/empty.nightside".into(),
            kind: "armor",
            expect: KindExpect::Invalid,
            text: "An empty file: read as armor, and invalid.".into(),
        },
        KindVector {
            name: "byte-order-mark",
            file: "armor/valid/byte-order-mark.txt".into(),
            kind: "armor",
            expect: KindExpect::Envelope {
                form: "armored",
                envelope: XWING,
            },
            text: "A UTF-8 byte order mark (EF BB BF) and an armor block: its first byte is 0xEF, so it is read as armor, and A3 skips the mark.".into(),
        },
    ];
    for first in [0x9c_u8, 0x9d, 0x9e, 0x9f] {
        let what = match first {
            0x9f => "an array head of indefinite length",
            _ => "an array head with reserved additional information",
        };
        let path = format!("file/kinds/first-byte-{first:02x}.nightside");
        files.push((path.clone(), first_byte(XWING, first)));
        kinds.push(KindVector {
            name: match first {
                0x9c => "first-byte-9c",
                0x9d => "first-byte-9d",
                0x9e => "first-byte-9e",
                _ => "first-byte-9f",
            },
            file: path,
            kind: "armor",
            expect: KindExpect::Invalid,
            text: format!(
                "{XWING} with its first byte replaced by 0x{first:02X}, {what}: not 0x80 to 0x9B, so it is read as armor, and has no BEGIN line."
            ),
        });
    }
    let path = "file/kinds/first-byte-bf.nightside".to_owned();
    files.push((path.clone(), first_byte(MINIMAL, 0xbf)));
    kinds.push(KindVector {
        name: "first-byte-bf",
        file: path,
        kind: "armor",
        expect: KindExpect::Invalid,
        text: format!(
            "{MINIMAL} with its first byte replaced by 0xBF, a map head of indefinite length: not 0xA0 to 0xBB, so it is read as armor, and has no BEGIN line."
        ),
    });

    let expected = vec![
        ExpectedVector {
            name: "descriptor-as-message",
            file: MINIMAL,
            expected: "message",
            found: "descriptor",
            reason: "A descriptor given where a message is expected ('nightside open'): refused, naming a descriptor, and not read as armor.",
        },
        ExpectedVector {
            name: "envelope-as-descriptor",
            file: XWING,
            expected: "descriptor",
            found: "envelope",
            reason: "A binary envelope given where a descriptor is expected ('nightside seal --to'): refused, naming an envelope.",
        },
        ExpectedVector {
            name: "armor-as-descriptor",
            file: XWING_ARMOR,
            expected: "descriptor",
            found: "armor",
            reason: "An armored envelope given where a descriptor is expected: refused, naming armor text. A descriptor file is never armored (decision 6).",
        },
    ];

    let mut names: Vec<NameVector> = sealed_envelopes()
        .into_iter()
        .map(|file| {
            let envelope = format!("sealed/{file}");
            let bytes = read_v1(&envelope);
            let file_name = read_message(&bytes, u64::MAX).unwrap().file_name().unwrap();
            NameVector {
                name: file.trim_end_matches(".cbor").to_owned(),
                envelope,
                file_name,
            }
        })
        .collect();
    // The vector defined by rule, in name order among the stored ones.
    let file_name = read_message(streamed_envelope(), u64::MAX)
        .unwrap()
        .file_name()
        .unwrap();
    let at = names.partition_point(|n| n.name.as_str() < streamed::NAME);
    names.insert(
        at,
        NameVector {
            name: streamed::NAME.to_owned(),
            envelope: streamed::REF.to_owned(),
            file_name,
        },
    );

    let large = read_v1(LARGE);
    let read = read_message(&large, u64::MAX).unwrap();
    let decoded = read.envelope().unwrap();
    let chunks: Vec<usize> = decoded.parts().iter().map(Vec::len).collect();
    let streaming = vec![StreamVector {
        name: "xwing-large-part",
        file: LARGE,
        sidecar: "sealed/xwing-large-part.json",
        description: format!(
            "A multi-part envelope of {} bytes, {}: read chunk by chunk in file order, it gives the same parts as read whole, which its sidecar lists.",
            thousands(large.len()),
            chunks
                .iter()
                .enumerate()
                .map(|(part, n)| format!(
                    "part {part} of {n} chunk{}",
                    if *n == 1 { "" } else { "s" }
                ))
                .collect::<Vec<_>>()
                .join(" and ")
        ),
        chunks,
    }];

    let mut truncated = read_v1(XWING);
    truncated.pop();
    files.push(("file/messages/truncated.nightside".into(), truncated));
    let messages = vec![
        MessageVector {
            name: "same-envelope-twice",
            files: vec![XWING.into(), XWING_ARMOR.into()],
            sidecar: XWING_SIDECAR,
            expect: vec!["opened", "already-held"],
            rule: "E7 step 4",
            text: "The same envelope given twice, binary then armored: one envelope id, so it is opened once, and the second file is said to be held already.",
        },
        MessageVector {
            name: "truncated",
            files: vec!["file/messages/truncated.nightside".into()],
            sidecar: XWING_SIDECAR,
            expect: vec!["envelope"],
            rule: "E7 step 3",
            text: "sealed/xwing-one-recipient.cbor less its last byte: a binary file that fails the strict decode.",
        },
        MessageVector {
            name: "trailing-byte",
            files: vec!["http/envelopes/trailing-byte.cbor".into()],
            sidecar: XWING_SIDECAR,
            expect: vec!["envelope"],
            rule: "E7 step 3",
            text: "sealed/xwing-one-recipient.cbor and one trailing 0x00 byte: a binary file that fails the strict decode.",
        },
    ];

    let minimal = fingerprint_of(MINIMAL);
    let descriptors = vec![
        DescriptorVector {
            name: "unpinned",
            file: MINIMAL,
            pinned: None,
            expect: "valid",
            fingerprint: Some(minimal.clone()),
            text: "A valid descriptor file and no pinned fingerprint: read, and its fingerprint is shown as unpinned.",
        },
        DescriptorVector {
            name: "pinned",
            file: MINIMAL,
            pinned: Some(minimal.clone()),
            expect: "valid",
            fingerprint: Some(minimal),
            text: "A valid descriptor file checked against its own fingerprint.",
        },
        DescriptorVector {
            name: "signature-byte-changed",
            file: "signed/invalid/ed25519-sig-bit-flipped.cbor",
            pinned: None,
            expect: "descriptor",
            fingerprint: None,
            text: "signed/minimal.cbor with one bit of a signature byte flipped: the Ed25519 signature does not verify, so the file is refused before any key in it is used.",
        },
        DescriptorVector {
            name: "wrong-pinned-fingerprint",
            file: MINIMAL,
            pinned: Some(WRONG_FINGERPRINT.into()),
            expect: "fingerprint",
            fingerprint: None,
            text: "A valid descriptor file checked against a fingerprint it does not have (32 zero bytes): refused, nothing is sealed.",
        },
    ];

    Vectors {
        kinds,
        expected,
        names,
        streaming,
        messages,
        descriptors,
        files,
    }
}

/// `n` with a comma every three digits, as the other vector sets write
/// sizes.
fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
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

fn json_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_str(s)).collect();
    format!("[{}]", inner.join(", "))
}

/// test-vectors/v1/file/index.json.
pub fn index_json(v: &Vectors) -> String {
    let mut sections: Vec<(&str, Vec<String>)> = Vec::new();

    sections.push((
        "kinds",
        v.kinds
            .iter()
            .map(|k| {
                let mut line = format!(
                    "{{\"name\": {}, \"file\": {}, \"compact_cap\": {COMPACT_CAP}, \"kind\": {}",
                    json_str(k.name),
                    json_str(&k.file),
                    json_str(k.kind)
                );
                match &k.expect {
                    KindExpect::Envelope { form, envelope } => write!(
                        line,
                        ", \"expect\": \"envelope\", \"form\": {}, \"envelope\": {}, \"description\": {}}}",
                        json_str(form),
                        json_str(envelope),
                        json_str(&k.text)
                    ),
                    KindExpect::Descriptor { descriptor } => write!(
                        line,
                        ", \"expect\": \"descriptor\", \"descriptor\": {}, \"description\": {}}}",
                        json_str(descriptor),
                        json_str(&k.text)
                    ),
                    KindExpect::Invalid => write!(
                        line,
                        ", \"expect\": \"invalid\", \"rule\": \"E3\", \"reason\": {}}}",
                        json_str(&k.text)
                    ),
                }
                .unwrap();
                line
            })
            .collect(),
    ));

    sections.push((
        "expected_kind",
        v.expected
            .iter()
            .map(|e| {
                format!(
                    "{{\"name\": {}, \"file\": {}, \"compact_cap\": {COMPACT_CAP}, \"expected\": {}, \"expect\": \"wrong-kind\", \"found\": {}, \"rule\": \"E3\", \"reason\": {}}}",
                    json_str(e.name),
                    json_str(e.file),
                    json_str(e.expected),
                    json_str(e.found),
                    json_str(e.reason)
                )
            })
            .collect(),
    ));

    sections.push((
        "names",
        v.names
            .iter()
            .map(|n| {
                format!(
                    "{{\"name\": {}, \"envelope\": {}, \"file_name\": {}, \"rule\": \"E2\"}}",
                    json_str(&n.name),
                    json_str(&n.envelope),
                    json_str(&n.file_name)
                )
            })
            .collect(),
    ));

    sections.push((
        "streaming",
        v.streaming
            .iter()
            .map(|s| {
                let chunks: Vec<String> = s.chunks.iter().map(ToString::to_string).collect();
                format!(
                    "{{\"name\": {}, \"file\": {}, \"sidecar\": {}, \"chunks\": [{}], \"rule\": \"E5\", \"description\": {}}}",
                    json_str(s.name),
                    json_str(s.file),
                    json_str(s.sidecar),
                    chunks.join(", "),
                    json_str(&s.description)
                )
            })
            .collect(),
    ));

    sections.push((
        "messages",
        v.messages
            .iter()
            .map(|m| {
                let expect: Vec<String> = m.expect.iter().map(|s| (*s).to_owned()).collect();
                format!(
                    "{{\"name\": {}, \"files\": {}, \"sidecar\": {}, \"expect\": {}, \"rule\": {}, \"description\": {}}}",
                    json_str(m.name),
                    json_list(&m.files),
                    json_str(m.sidecar),
                    json_list(&expect),
                    json_str(m.rule),
                    json_str(m.text)
                )
            })
            .collect(),
    ));

    sections.push((
        "descriptors",
        v.descriptors
            .iter()
            .map(|d| {
                format!(
                    "{{\"name\": {}, \"file\": {}, \"pinned\": {}, \"expect\": {}, \"fingerprint\": {}, \"rule\": \"E6\", \"description\": {}}}",
                    json_str(d.name),
                    json_str(d.file),
                    json_opt(d.pinned.as_deref()),
                    json_str(d.expect),
                    json_opt(d.fingerprint.as_deref()),
                    json_str(d.text)
                )
            })
            .collect(),
    ));

    let mut out = String::from("{\n");
    let count = sections.len();
    for (i, (key, lines)) in sections.into_iter().enumerate() {
        writeln!(out, "  {}: [", json_str(key)).unwrap();
        let n = lines.len();
        for (j, line) in lines.into_iter().enumerate() {
            let comma = if j + 1 < n { "," } else { "" };
            writeln!(out, "    {line}{comma}").unwrap();
        }
        let comma = if i + 1 < count { "," } else { "" };
        writeln!(out, "  ]{comma}").unwrap();
    }
    out.push_str("}\n");
    out
}

/// Every file under test-vectors/v1/file/, index.json included, by its
/// path relative to file/.
pub fn all_files() -> Vec<(String, Vec<u8>)> {
    let v = vectors();
    let mut out: Vec<(String, Vec<u8>)> = v
        .files
        .iter()
        .map(|(path, bytes)| {
            (
                path.strip_prefix("file/").unwrap().to_owned(),
                bytes.clone(),
            )
        })
        .collect();
    out.push(("index.json".into(), index_json(&v).into_bytes()));
    out
}
