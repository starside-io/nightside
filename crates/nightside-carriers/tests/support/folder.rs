// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The folder carrier vectors (spec/carriers/folder.md, "Test vectors"),
//! defined here and written to test-vectors/v1/folder/ by
//! examples/folder-vectors.rs. tests/folder_vectors.rs regenerates them in
//! memory, compares them byte for byte with the files on disk, and checks
//! every expectation against the rules of `nightside_carriers::folder`.
//!
//! Every expectation below is written out by hand (a decision, a class, a
//! verdict), never computed with the rules it checks. Only the names come
//! from the envelope bytes, which is what F2 defines them by.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::PathBuf;

use nightside_core::{Descriptor, Envelope, EnvelopeId, base32};

#[path = "streamed.rs"]
pub mod streamed;

/// test-vectors/v1/.
pub fn v1_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

/// test-vectors/v1/folder/.
pub fn folder_dir() -> PathBuf {
    v1_dir().join("folder")
}

/// A file under test-vectors/v1/, by its path relative to it.
pub fn read_v1(path: &str) -> Vec<u8> {
    std::fs::read(v1_dir().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The valid sealed vectors, in the order of sealed/index.json.
pub const SEALED: [&str; 8] = [
    "mlkem1024-p384-all-fields",
    "mlkem1024-p384-one-recipient",
    "mlkem1024-p384-three-recipients",
    "mlkem1024-p384-zero-and-one-byte-parts",
    "xwing-large-part",
    "xwing-one-recipient",
    "xwing-three-recipients",
    "xwing-zero-parts",
];

/// The path of a sealed vector, relative to test-vectors/v1/.
pub fn sealed(name: &str) -> String {
    format!("sealed/{name}.cbor")
}

/// The envelope id of an envelope's bytes.
pub fn id_of(envelope: &[u8]) -> [u8; 32] {
    let decoded = Envelope::decode(envelope).expect("a valid envelope");
    *EnvelopeId::from_header_bytes(decoded.header_bytes())
        .expect("id")
        .as_bytes()
}

/// `{id}` of a sealed vector.
pub fn sealed_id(name: &str) -> String {
    base32::encode(&id_of(&read_v1(&sealed(name))))
}

/// `xwing-three-chunk-part`, which sealed/index.json defines by rule,
/// sealed again from its seed.
pub fn streamed_envelope() -> &'static [u8] {
    let index = String::from_utf8(read_v1("sealed/index.json")).unwrap();
    streamed::envelope(&index)
}

/// A 52-character id of the base32 alphabet that no envelope here has:
/// SHA-256 of a label, so that names never collide, even on a
/// case-insensitive file system.
pub fn fake_id(label: &str) -> String {
    let id = EnvelopeId::from_header_bytes(label.as_bytes()).expect("hash");
    base32::encode(id.as_bytes())
}

/// The owner's clock in the listing is the run's own: every time in a
/// listing is an age, in seconds before the run.
pub const OLD: u64 = 90_000;
pub const YOUNG: u64 = 3_600;

/// One name in a listing, with what the owner's reader must do with it.
pub struct Entry {
    pub name: String,
    /// "file" or "directory".
    pub kind: &'static str,
    /// The bytes, as a path relative to test-vectors/v1/; `None` for a
    /// directory.
    pub contents: Option<String>,
    /// Seconds between the file's modification time and the run.
    pub age: u64,
    /// "message", "temporary", "descriptor" or "ignored".
    pub class: &'static str,
    /// For a message: "open", "skip", "leave" or "report". For a
    /// temporary name: "remove" or "keep". Otherwise "none".
    pub decision: &'static str,
    /// Whether the run removes it from the folder.
    pub removed: bool,
    /// Whether the run reports it to the owner (a name mismatch, or a
    /// file that still fails to decode after 86,400 seconds).
    pub reported: bool,
}

/// A folder listing and the decisions of one run of the owner's reader.
pub struct Listing {
    pub name: &'static str,
    pub description: &'static str,
    /// Envelope ids the owner already holds before the run.
    pub held: Vec<String>,
    pub entries: Vec<Entry>,
}

const TRUNCATED: &str = "folder/files/truncated.bin";
const BAD_SIGNATURE: &str = "folder/descriptors/signature-byte-changed.cbor";

fn file(
    name: String,
    contents: &str,
    age: u64,
    class: &'static str,
    decision: &'static str,
    removed: bool,
    reported: bool,
) -> Entry {
    Entry {
        name,
        kind: "file",
        contents: Some(contents.to_owned()),
        age,
        class,
        decision,
        removed,
        reported,
    }
}

fn ignored(name: String, contents: &str) -> Entry {
    file(name, contents, 0, "ignored", "none", false, false)
}

/// The listings. One run of the reader over the whole folder covers every
/// F4 case the spec lists, with the F2 names that are ignored next to
/// them.
pub fn listings() -> Vec<Listing> {
    let open = sealed_id("xwing-one-recipient");
    let held = sealed_id("xwing-zero-parts");
    let truncated = sealed_id("mlkem1024-p384-one-recipient");
    let armored = sealed_id("mlkem1024-p384-all-fields");
    let misnamed = sealed_id("xwing-three-recipients");
    let x = fake_id("folder ignored names");
    let x51 = &x[..51];
    let entries = vec![
        file(
            format!("{open}.nightside"),
            &sealed("xwing-one-recipient"),
            0,
            "message",
            "open",
            true,
            false,
        ),
        file(
            format!("{held}.nightside"),
            &sealed("xwing-zero-parts"),
            0,
            "message",
            "skip",
            true,
            false,
        ),
        file(
            format!("{truncated}.nightside"),
            TRUNCATED,
            0,
            "message",
            "leave",
            false,
            false,
        ),
        file(
            format!("{armored}.nightside"),
            "armor/encode/mlkem1024-p384-all-fields.txt",
            OLD,
            "message",
            "leave",
            false,
            true,
        ),
        file(
            format!("{misnamed}.nightside"),
            &sealed("mlkem1024-p384-three-recipients"),
            0,
            "message",
            "report",
            false,
            true,
        ),
        file(
            format!(".{open}.abcdefgh.tmp"),
            TRUNCATED,
            OLD,
            "temporary",
            "remove",
            true,
            false,
        ),
        file(
            format!(".{truncated}.qrstuvwx.tmp"),
            TRUNCATED,
            YOUNG,
            "temporary",
            "keep",
            false,
            false,
        ),
        file(
            "nightside-descriptor.cbor".to_owned(),
            "signed/minimal.cbor",
            0,
            "descriptor",
            "none",
            false,
            false,
        ),
        ignored(
            format!("{}.nightside", fake_id("uppercase").to_uppercase()),
            &sealed("xwing-one-recipient"),
        ),
        ignored(format!("{x51}.nightside"), &sealed("xwing-one-recipient")),
        ignored(format!("{x}a.nightside"), &sealed("xwing-one-recipient")),
        ignored(format!("{x51}1.nightside"), &sealed("xwing-one-recipient")),
        ignored(format!("{x51}8.nightside"), &sealed("xwing-one-recipient")),
        ignored(format!("{x51}9.nightside"), &sealed("xwing-one-recipient")),
        ignored(
            format!("{open}.nightside.tmp"),
            &sealed("xwing-one-recipient"),
        ),
        ignored(
            format!("{open} (1).nightside"),
            &sealed("xwing-one-recipient"),
        ),
        ignored(
            format!("{}.NIGHTSIDE", fake_id("suffix in capitals")),
            &sealed("xwing-one-recipient"),
        ),
        ignored(
            format!("{open}.sync-conflict-20261210-120000-ABCDEFG.nightside"),
            &sealed("xwing-one-recipient"),
        ),
        Entry {
            name: format!("{}.nightside", fake_id("a directory")),
            kind: "directory",
            contents: None,
            age: 0,
            class: "ignored",
            decision: "none",
            removed: false,
            reported: false,
        },
    ];
    vec![Listing {
        name: "reader",
        description: "One run of the owner's reader (F4) over a folder holding: a valid message (open, then remove); a valid message whose id the owner already holds (skip, remove); a truncated envelope under its own name (leave); armor text under a message name, older than 86,400 seconds (leave, report); a valid envelope under another envelope's name (report, do not open); a temporary name older than 86,400 seconds (remove) and one younger (keep); the owner's descriptor; and names a reader ignores (F2): an uppercase id, a 51- and a 53-character id, a 1, 8 or 9 in the id, {id}.nightside.tmp, {id} (1).nightside, {id}.NIGHTSIDE, a sync conflict copy, and a directory named {id}.nightside.",
        held: vec![held],
        entries,
    }]
}

/// The F2 names a writer and a reader must agree on, without a listing:
/// each name, its kind, and its class.
pub fn names() -> Vec<(String, &'static str, &'static str)> {
    let id = sealed_id("xwing-one-recipient");
    vec![
        (format!("{id}.nightside"), "file", "message"),
        (format!(".{id}.234567ab.tmp"), "file", "temporary"),
        (format!(".{id}.234567a.tmp"), "file", "ignored"),
        (format!(".{id}.234567abc.tmp"), "file", "ignored"),
        (format!(".{id}.234567aB.tmp"), "file", "ignored"),
        (format!("{id}.234567ab.tmp"), "file", "ignored"),
        (format!(".{id}.nightside"), "file", "ignored"),
        ("nightside-descriptor.cbor".to_owned(), "file", "descriptor"),
        (
            "nightside-descriptor.cbor".to_owned(),
            "directory",
            "ignored",
        ),
        ("Nightside-Descriptor.cbor".to_owned(), "file", "ignored"),
        (format!("{id}.nightside"), "directory", "ignored"),
        (format!("{id}.nightside"), "other", "ignored"),
        (String::new(), "file", "ignored"),
        (".nightside".to_owned(), "file", "ignored"),
    ]
}

/// Temporary names from an id and 5 random bytes (F3 step 3): the id's
/// sealed vector, the random bytes in hex, and the name.
pub fn temp_names() -> Vec<(&'static str, &'static str, String)> {
    let id = sealed_id("xwing-one-recipient");
    vec![
        (
            "xwing-one-recipient",
            "0000000000",
            format!(".{id}.aaaaaaaa.tmp"),
        ),
        (
            "xwing-one-recipient",
            "ffffffffff",
            format!(".{id}.77777777.tmp"),
        ),
        (
            "xwing-one-recipient",
            "00443214c7",
            format!(".{id}.abcdefgh.tmp"),
        ),
    ]
}

/// The stale rule (F4 steps 3 and 6): modified, now, stale.
pub const STALE: [(u64, u64, bool); 5] = [
    (1_796_550_000, 1_796_636_400, false),
    (1_796_550_000, 1_796_636_401, true),
    (1_796_637_642, 1_796_637_642, false),
    (1_796_637_642, 1_796_550_000, false),
    (0, 1_796_637_642, true),
];

/// The start of the hour (F3 step 5): now, start.
pub const HOURS: [(u64, u64); 3] = [
    (1_796_637_642, 1_796_637_600),
    (1_796_637_600, 1_796_637_600),
    (1_796_641_199, 1_796_637_600),
];

/// F3: a sender writing a sealed vector into a folder that already holds
/// `{id}.nightside` (with any bytes) writes nothing; into one that does
/// not, it writes exactly that name.
pub fn writes() -> Vec<(&'static str, bool, bool)> {
    vec![
        ("xwing-one-recipient", true, false),
        ("xwing-one-recipient", false, true),
        ("mlkem1024-p384-one-recipient", true, false),
    ]
}

/// F6: the descriptor in the folder, the pinned fingerprint if any, and
/// the verdict.
pub struct DescriptorCase {
    pub name: &'static str,
    pub file: &'static str,
    pub pinned: Option<String>,
    /// "accept", or "refuse" with `reason` "signature" or "fingerprint".
    pub result: &'static str,
    pub reason: Option<&'static str>,
    pub description: &'static str,
}

/// The owner fingerprint of a descriptor file.
pub fn fingerprint(path: &str) -> String {
    Descriptor::decode(&read_v1(path))
        .expect("descriptor")
        .fingerprint()
        .expect("fingerprint")
        .to_base32()
}

pub fn descriptors() -> Vec<DescriptorCase> {
    vec![
        DescriptorCase {
            name: "verifies-unpinned",
            file: "signed/minimal.cbor",
            pinned: None,
            result: "accept",
            reason: None,
            description: "Both signatures verify and the sender has no fingerprint: accepted, and the sender's client shows the fingerprint and says it is unpinned.",
        },
        DescriptorCase {
            name: "verifies-pinned",
            file: "signed/minimal.cbor",
            pinned: Some(fingerprint("signed/minimal.cbor")),
            result: "accept",
            reason: None,
            description: "Both signatures verify and the owner fingerprint is the pinned one.",
        },
        DescriptorCase {
            name: "signature-byte-changed",
            file: BAD_SIGNATURE,
            pinned: None,
            result: "refuse",
            reason: Some("signature"),
            description: "signed/minimal.cbor with the last byte of its ML-DSA-87 signature changed: it decodes, and its signatures do not verify.",
        },
        DescriptorCase {
            name: "other-fingerprint",
            file: "signed/minimal.cbor",
            pinned: Some(fingerprint("signed/all-fields.cbor")),
            result: "refuse",
            reason: Some("fingerprint"),
            description: "Both signatures verify, but the sender pinned another owner's fingerprint (that of signed/all-fields.cbor).",
        },
    ]
}

/// The bytes of files/truncated.bin: the first half of
/// sealed/mlkem1024-p384-one-recipient.cbor, as a sync tool or a slow
/// mount may show a file still arriving.
pub fn truncated() -> Vec<u8> {
    let full = read_v1(&sealed("mlkem1024-p384-one-recipient"));
    full[..full.len() / 2].to_vec()
}

/// The bytes of descriptors/signature-byte-changed.cbor.
pub fn bad_signature() -> Vec<u8> {
    let mut bytes = read_v1("signed/minimal.cbor");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    bytes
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

/// test-vectors/v1/folder/index.json.
pub fn index_json() -> String {
    let mut out = String::from("{\n  \"version\": 1,\n");
    out.push_str("  \"description\": \"Folder carrier vectors (spec/carriers/folder.md). Paths are relative to test-vectors/v1/. In a listing, every time is an age: the seconds between a file's modification time and the run. Generated by crates/nightside-carriers/examples/folder-vectors.rs.\",\n");
    out.push_str("  \"stale_after\": 86400,\n");

    out.push_str("  \"names\": [\n");
    let mut items: Vec<String> = SEALED
        .iter()
        .map(|name| {
            let id = sealed_id(name);
            format!(
                "    {{\"envelope\": {}, \"id\": \"{id}\", \"name\": \"{id}.nightside\"}}",
                json_str(&sealed(name))
            )
        })
        .collect();
    // The vector defined by rule, in name order among the stored ones.
    let id = base32::encode(&id_of(streamed_envelope()));
    let at = SEALED.partition_point(|name| *name < streamed::NAME);
    items.insert(
        at,
        format!(
            "    {{\"envelope\": {}, \"id\": \"{id}\", \"name\": \"{id}.nightside\"}}",
            json_str(streamed::REF)
        ),
    );
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ],\n");

    out.push_str("  \"classify\": [\n");
    let items: Vec<String> = names()
        .iter()
        .map(|(name, kind, class)| {
            format!(
                "    {{\"name\": {}, \"kind\": \"{kind}\", \"class\": \"{class}\"}}",
                json_str(name)
            )
        })
        .collect();
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ],\n");

    out.push_str("  \"temp_names\": [\n");
    let items: Vec<String> = temp_names()
        .iter()
        .map(|(env, random, name)| {
            format!(
                "    {{\"envelope\": {}, \"random\": \"{random}\", \"name\": {}}}",
                json_str(&sealed(env)),
                json_str(name)
            )
        })
        .collect();
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ],\n");

    out.push_str("  \"stale\": [\n");
    let items: Vec<String> = STALE
        .iter()
        .map(|(m, n, s)| format!("    {{\"modified\": {m}, \"now\": {n}, \"stale\": {s}}}"))
        .collect();
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ],\n");

    out.push_str("  \"start_of_hour\": [\n");
    let items: Vec<String> = HOURS
        .iter()
        .map(|(n, s)| format!("    {{\"now\": {n}, \"start\": {s}}}"))
        .collect();
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ],\n");

    out.push_str("  \"listings\": [\n");
    let items: Vec<String> = listings()
        .iter()
        .map(|l| {
            let held: Vec<String> = l.held.iter().map(|h| json_str(h)).collect();
            let entries: Vec<String> = l
                .entries
                .iter()
                .map(|e| {
                    format!(
                        "        {{\"name\": {}, \"kind\": \"{}\", \"contents\": {}, \"age\": {}, \"class\": \"{}\", \"decision\": \"{}\", \"removed\": {}, \"reported\": {}}}",
                        json_str(&e.name),
                        e.kind,
                        json_opt(e.contents.as_deref()),
                        e.age,
                        e.class,
                        e.decision,
                        e.removed,
                        e.reported
                    )
                })
                .collect();
            format!(
                "    {{\n      \"name\": {},\n      \"description\": {},\n      \"held\": [{}],\n      \"entries\": [\n{}\n      ]\n    }}",
                json_str(l.name),
                json_str(l.description),
                held.join(", "),
                entries.join(",\n")
            )
        })
        .collect();
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ],\n");

    out.push_str("  \"writes\": [\n");
    let items: Vec<String> = writes()
        .iter()
        .map(|(env, present, write)| {
            let id = sealed_id(env);
            format!(
                "    {{\"envelope\": {}, \"present\": {present}, \"write\": {write}, \"name\": \"{id}.nightside\"}}",
                json_str(&sealed(env))
            )
        })
        .collect();
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ],\n");

    out.push_str("  \"descriptors\": [\n");
    let items: Vec<String> = descriptors()
        .iter()
        .map(|d| {
            format!(
                "    {{\"name\": {}, \"file\": {}, \"pinned\": {}, \"result\": \"{}\", \"reason\": {}, \"description\": {}}}",
                json_str(d.name),
                json_str(d.file),
                json_opt(d.pinned.as_deref()),
                d.result,
                json_opt(d.reason),
                json_str(d.description)
            )
        })
        .collect();
    out.push_str(&items.join(",\n"));
    out.push_str("\n  ]\n}\n");
    out
}

/// Every file of test-vectors/v1/folder/, by its path relative to it.
pub fn all_files() -> Vec<(String, Vec<u8>)> {
    vec![
        ("index.json".to_owned(), index_json().into_bytes()),
        ("files/truncated.bin".to_owned(), truncated()),
        (
            "descriptors/signature-byte-changed.cbor".to_owned(),
            bad_signature(),
        ),
    ]
}
