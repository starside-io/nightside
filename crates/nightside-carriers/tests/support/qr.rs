// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The QR carrier test vectors of test-vectors/v1/qr/
//! (spec/carriers/qr.md, "Test vectors"), defined once.
//!
//! Shared by tests/qr_vectors.rs (checks the files and runs every vector)
//! and examples/qr-vectors.rs (writes them), each through `#[path]`.
//! Every expected frame list, scan result and failure here is written by
//! hand from the spec; [`all_files`] checks the code against them before
//! it writes anything, so a file is never generated from a wrong answer.
//!
//! Payloads are files already under test-vectors/v1/ (by path), or
//! defined by rule (byte i is i mod 251) so that no large payload is
//! stored. Frames of a writer vector are referred to by the reader
//! vectors as `[writer, index]` instead of being copied.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::PathBuf;

use nightside_carriers::qr::{
    Kind, Level, Reader, Scan, WriteError, decodes_as, encode, frames, tag, to_svg,
};

/// SHA-256 through the workspace's libcrux.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    libcrux_sha2::sha256(data)
}

/// test-vectors/v1.
pub fn v1_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

/// test-vectors/v1/qr.
pub fn qr_dir() -> PathBuf {
    v1_dir().join("qr")
}

/// A payload: a file under test-vectors/v1, or `len` bytes where byte i is
/// i mod 251.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    File(&'static str),
    Rule(usize),
}

impl Source {
    pub fn bytes(self) -> Vec<u8> {
        match self {
            Self::File(rel) => std::fs::read(v1_dir().join(rel)).expect("read payload file"),
            Self::Rule(len) => (0..len).map(|i| (i % 251) as u8).collect(),
        }
    }

    fn json(self) -> String {
        match self {
            Self::File(rel) => json_str(rel),
            Self::Rule(len) => format!("{{\"rule\": \"i mod 251\", \"length\": {len}}}"),
        }
    }
}

const XWING: Source = Source::File("sealed/xwing-one-recipient.cbor");
const MINIMAL: Source = Source::File("signed/minimal.cbor");

/// What a writer vector must give.
#[derive(Clone, Copy, Debug)]
pub enum Expect {
    /// This many frames, each of the given slice length in bytes (the
    /// frame texts themselves are in the files, checked byte for byte).
    Frames(&'static [usize]),
    /// A refusal, with the rule it breaks.
    Refused(WriteError, &'static str),
}

pub struct Writer {
    pub name: &'static str,
    pub kind: Kind,
    pub payload: Source,
    pub frame_bytes: usize,
    pub expect: Expect,
    pub description: &'static str,
}

/// The writer vectors (spec: "Writer, byte for byte").
pub fn writers() -> Vec<Writer> {
    vec![
        Writer {
            name: "xwing-one-recipient-f1000",
            kind: Kind::Message,
            payload: XWING,
            frame_bytes: 1_000,
            expect: Expect::Frames(&[666, 666]),
            description: "The 1,332-byte xwing message at the default F: two frames of 666 bytes.",
        },
        Writer {
            name: "xwing-one-recipient-f2667",
            kind: Kind::Message,
            payload: XWING,
            frame_bytes: 2_667,
            expect: Expect::Frames(&[1_332]),
            description: "The same message at the largest F: one frame.",
        },
        Writer {
            name: "minimal-descriptor-f1000",
            kind: Kind::Descriptor,
            payload: MINIMAL,
            frame_bytes: 1_000,
            expect: Expect::Frames(&[960, 960, 960, 960, 960, 960, 960, 960, 957]),
            description: "The 8,637-byte signed descriptor at the default F: nine frames, the last shorter.",
        },
        Writer {
            name: "base32-remainder-0",
            kind: Kind::Message,
            payload: Source::Rule(20),
            frame_bytes: 1_000,
            expect: Expect::Frames(&[20]),
            description: "20 bytes: 32 characters of data, no partial last group.",
        },
        Writer {
            name: "base32-remainder-2",
            kind: Kind::Message,
            payload: Source::Rule(16),
            frame_bytes: 1_000,
            expect: Expect::Frames(&[16]),
            description: "16 bytes: 26 characters of data, 2 in the last group.",
        },
        Writer {
            name: "base32-remainder-4",
            kind: Kind::Message,
            payload: Source::Rule(17),
            frame_bytes: 1_000,
            expect: Expect::Frames(&[17]),
            description: "17 bytes: 28 characters of data, 4 in the last group.",
        },
        Writer {
            name: "base32-remainder-5",
            kind: Kind::Message,
            payload: Source::Rule(18),
            frame_bytes: 1_000,
            expect: Expect::Frames(&[18]),
            description: "18 bytes: 29 characters of data, 5 in the last group.",
        },
        Writer {
            name: "base32-remainder-7",
            kind: Kind::Message,
            payload: Source::Rule(19),
            frame_bytes: 1_000,
            expect: Expect::Frames(&[19]),
            description: "19 bytes: 31 characters of data, 7 in the last group.",
        },
        Writer {
            name: "max-payload-f2667",
            kind: Kind::Message,
            payload: Source::Rule(32_768),
            frame_bytes: 2_667,
            expect: Expect::Frames(&[
                2_521, 2_521, 2_521, 2_521, 2_521, 2_521, 2_521, 2_521, 2_521, 2_521, 2_521, 2_521,
                2_516,
            ]),
            description: "Exactly 32,768 bytes at F 2,667: thirteen frames of 2,521 bytes, the last 2,516.",
        },
        Writer {
            name: "over-max-payload",
            kind: Kind::Message,
            payload: Source::Rule(32_769),
            frame_bytes: 2_667,
            expect: Expect::Refused(WriteError::TooLarge, "Q3 step 2, Q6"),
            description: "32,769 bytes: one over the limit, refused.",
        },
        Writer {
            name: "over-max-frames",
            kind: Kind::Message,
            payload: Source::Rule(1_585),
            frame_bytes: 16,
            expect: Expect::Refused(WriteError::TooLarge, "Q3 step 2, Q6"),
            description: "1,585 bytes at F 16 need 100 frames, refused.",
        },
        Writer {
            name: "frame-bytes-below-16",
            kind: Kind::Message,
            payload: Source::Rule(100),
            frame_bytes: 15,
            expect: Expect::Refused(WriteError::FrameBytes, "Q3 step 1"),
            description: "F 15 is below the smallest F, refused.",
        },
        Writer {
            name: "frame-bytes-above-2667",
            kind: Kind::Message,
            payload: Source::Rule(100),
            frame_bytes: 2_668,
            expect: Expect::Refused(WriteError::FrameBytes, "Q3 step 1"),
            description: "F 2,668 is above the largest F, refused.",
        },
    ]
}

pub fn writer(name: &str) -> Writer {
    writers()
        .into_iter()
        .find(|w| w.name == name)
        .expect("writer vector")
}

/// The frames of a writer vector that gives frames.
pub fn writer_frames(name: &str) -> Vec<String> {
    let w = writer(name);
    frames(w.kind, &w.payload.bytes(), w.frame_bytes, sha256).expect("writer frames")
}

pub fn write_error_name(e: WriteError) -> &'static str {
    match e {
        WriteError::FrameBytes => "frame-bytes",
        WriteError::Empty => "empty",
        WriteError::TooLarge => "too-large",
    }
}

/// One scanned text: a frame of a writer vector (1-based index), or a
/// literal text.
#[derive(Clone, Debug)]
pub enum ScanText {
    Ref(&'static str, usize),
    Text(String),
}

impl ScanText {
    pub fn text(&self) -> String {
        match self {
            Self::Ref(name, i) => writer_frames(name)[i - 1].clone(),
            Self::Text(t) => t.clone(),
        }
    }

    fn json(&self) -> String {
        match self {
            Self::Ref(name, i) => format!("[{}, {i}]", json_str(name)),
            Self::Text(t) => json_str(t),
        }
    }
}

/// A payload a reader vector completes, with what Q5 step 1 makes of it.
#[derive(Clone, Copy, Debug)]
pub struct Completed {
    pub kind: Kind,
    pub payload: Source,
    /// Whether the payload decodes strictly as what `kind` says.
    pub accepted: bool,
}

pub struct ReaderVector {
    pub name: &'static str,
    pub valid: bool,
    pub scans: Vec<ScanText>,
    /// One result name per scan (see `Scan::name`).
    pub results: Vec<&'static str>,
    /// The payload of each `complete`, in order.
    pub completed: Vec<Completed>,
    pub rule: &'static str,
    pub description: &'static str,
}

fn refs(name: &'static str, order: &[usize]) -> Vec<ScanText> {
    order.iter().map(|&i| ScanText::Ref(name, i)).collect()
}

fn added_then_complete(n: usize) -> Vec<&'static str> {
    let mut r = vec!["added"; n - 1];
    r.push("complete");
    r
}

/// A frame text with its fields replaced: kind letter, index, count, tag
/// and data, each `None` to keep the original.
fn edit(
    frame: &str,
    kind: Option<&str>,
    index: Option<&str>,
    count: Option<&str>,
    tag: Option<&str>,
    data: Option<&str>,
) -> String {
    let rest = &frame[3..];
    let mut parts: Vec<&str> = rest.splitn(5, '/').collect();
    let k = &parts[0][..1];
    let k = kind.unwrap_or(k).to_string();
    let index = index.unwrap_or(parts[1]).to_string();
    let count = count.unwrap_or(parts[2]).to_string();
    let t = tag.unwrap_or(parts[3]).to_string();
    let d = data.unwrap_or(parts[4]).to_string();
    parts.clear();
    format!("NS1{k}/{index}/{count}/{t}/{d}")
}

/// The base32 of a payload slice, as a frame has it.
fn b32(bytes: &[u8]) -> String {
    nightside_core::base32::encode(bytes).to_ascii_uppercase()
}

/// The reader vectors (spec: "Reader, valid" and "Reader, invalid").
pub fn readers() -> Vec<ReaderVector> {
    let mut out = Vec::new();
    let accept = |kind, payload| Completed {
        kind,
        payload,
        accepted: true,
    };

    // Each writer vector in order, in reverse, shuffled and with repeats.
    let sets: [(&'static str, Kind, Source, usize); 9] = [
        ("xwing-one-recipient-f1000", Kind::Message, XWING, 2),
        ("xwing-one-recipient-f2667", Kind::Message, XWING, 1),
        ("minimal-descriptor-f1000", Kind::Descriptor, MINIMAL, 9),
        ("base32-remainder-0", Kind::Message, Source::Rule(20), 1),
        ("base32-remainder-2", Kind::Message, Source::Rule(16), 1),
        ("base32-remainder-4", Kind::Message, Source::Rule(17), 1),
        ("base32-remainder-5", Kind::Message, Source::Rule(18), 1),
        ("base32-remainder-7", Kind::Message, Source::Rule(19), 1),
        ("max-payload-f2667", Kind::Message, Source::Rule(32_768), 13),
    ];
    for (name, kind, payload, n) in sets {
        // The rule payloads are not envelopes: Q5 refuses them, which the
        // frame layer does not see.
        let completed = Completed {
            kind,
            payload,
            accepted: matches!(payload, Source::File(_)),
        };
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let order: Vec<usize> = (1..=n).collect();
        out.push(ReaderVector {
            name: leak(format!("{name}-in-order")),
            valid: true,
            scans: refs(name, &order),
            results: added_then_complete(n),
            completed: vec![completed],
            rule: "Q4",
            description: "The frames of the writer vector in order.",
        });
        if n == 1 {
            continue;
        }
        // n is 2, 9 or 13, never a multiple of 5.
        let reverse: Vec<usize> = (1..=n).rev().collect();
        out.push(ReaderVector {
            name: leak(format!("{name}-reverse")),
            valid: true,
            scans: refs(name, &reverse),
            results: added_then_complete(n),
            completed: vec![completed],
            rule: "Q4",
            description: "The frames of the writer vector in reverse order.",
        });
        // A fixed shuffle: every fifth index, wrapping. Two frames have
        // no order besides forward and reverse.
        let shuffled: Vec<usize> = (0..n).map(|i| (i * 5 + 2) % n + 1).collect();
        if n > 2 {
            out.push(ReaderVector {
                name: leak(format!("{name}-shuffled")),
                valid: true,
                scans: refs(name, &shuffled),
                results: added_then_complete(n),
                completed: vec![completed],
                rule: "Q4",
                description: "The frames of the writer vector shuffled.",
            });
        }
        let mut repeats = Vec::new();
        let mut results = Vec::new();
        for i in 1..n {
            repeats.extend([i, i]);
            results.extend(["added", "repeat"]);
        }
        repeats.push(n);
        results.push("complete");
        out.push(ReaderVector {
            name: leak(format!("{name}-repeats")),
            valid: true,
            scans: refs(name, &repeats),
            results,
            completed: vec![completed],
            rule: "Q4 step 3",
            description: "Each frame scanned twice, the last once: repeats are ignored.",
        });
    }

    // Interleaved with another set.
    let x = "xwing-one-recipient-f1000";
    let m = "minimal-descriptor-f1000";
    out.push(ReaderVector {
        name: "interleaved-two-sets",
        valid: true,
        scans: vec![
            ScanText::Ref(m, 1),
            ScanText::Ref(x, 2),
            ScanText::Ref(m, 2),
            ScanText::Ref(m, 3),
            ScanText::Ref(m, 4),
            ScanText::Ref(x, 1),
            ScanText::Ref(m, 5),
            ScanText::Ref(m, 9),
            ScanText::Ref(m, 8),
            ScanText::Ref(m, 7),
            ScanText::Ref(m, 6),
        ],
        results: vec![
            "added", "added", "added", "added", "added", "complete", "added", "added", "added",
            "added", "complete",
        ],
        completed: vec![
            accept(Kind::Message, XWING),
            accept(Kind::Descriptor, MINIMAL),
        ],
        rule: "Q4",
        description: "The frames of the descriptor interleaved with those of the message: each set completes on its own.",
    });

    // The other writer vectors, each interleaved with another set. A set
    // of one frame is scanned between the two frames of x; the frame of
    // xwing-one-recipient-f2667 between frames of m, since it carries
    // the same payload, and so the same tag, as x.
    let rule_set = |length: usize| Completed {
        kind: Kind::Message,
        payload: Source::Rule(length),
        accepted: false,
    };
    out.push(ReaderVector {
        name: "xwing-one-recipient-f2667-interleaved",
        valid: true,
        scans: vec![
            ScanText::Ref(m, 1),
            ScanText::Ref(m, 2),
            ScanText::Ref(m, 3),
            ScanText::Ref("xwing-one-recipient-f2667", 1),
            ScanText::Ref(m, 4),
            ScanText::Ref(m, 5),
            ScanText::Ref(m, 6),
            ScanText::Ref(m, 7),
            ScanText::Ref(m, 8),
            ScanText::Ref(m, 9),
        ],
        results: vec![
            "added", "added", "added", "complete", "added", "added", "added", "added", "added",
            "complete",
        ],
        completed: vec![
            accept(Kind::Message, XWING),
            accept(Kind::Descriptor, MINIMAL),
        ],
        rule: "Q4",
        description: "The frame of the writer vector between frames of minimal-descriptor-f1000: each set completes on its own.",
    });
    for (name, length) in [
        ("base32-remainder-0", 20),
        ("base32-remainder-2", 16),
        ("base32-remainder-4", 17),
        ("base32-remainder-5", 18),
        ("base32-remainder-7", 19),
    ] {
        out.push(ReaderVector {
            name: Box::leak(format!("{name}-interleaved").into_boxed_str()),
            valid: true,
            scans: vec![
                ScanText::Ref(x, 2),
                ScanText::Ref(name, 1),
                ScanText::Ref(x, 1),
            ],
            results: vec!["added", "complete", "complete"],
            completed: vec![rule_set(length), accept(Kind::Message, XWING)],
            rule: "Q4",
            description: "The frame of the writer vector between the two frames of xwing-one-recipient-f1000: each set completes on its own.",
        });
    }
    let big = "max-payload-f2667";
    let mut scans = vec![ScanText::Ref(x, 1)];
    let mut results = vec!["added"];
    for i in 1..=6 {
        scans.push(ScanText::Ref(big, i));
        results.push("added");
    }
    scans.push(ScanText::Ref(x, 2));
    results.push("complete");
    for i in 7..=13 {
        scans.push(ScanText::Ref(big, i));
        results.push("added");
    }
    *results.last_mut().unwrap() = "complete";
    out.push(ReaderVector {
        name: "max-payload-f2667-interleaved",
        valid: true,
        scans,
        results,
        completed: vec![accept(Kind::Message, XWING), rule_set(32_768)],
        rule: "Q4",
        description: "The frames of the writer vector with those of xwing-one-recipient-f1000 among them: each set completes on its own.",
    });

    let xf = writer_frames(x);
    out.push(ReaderVector {
        name: "lowercase",
        valid: true,
        scans: xf
            .iter()
            .map(|f| ScanText::Text(f.to_ascii_lowercase()))
            .collect(),
        results: vec!["added", "complete"],
        completed: vec![accept(Kind::Message, XWING)],
        rule: "Q2",
        description: "The frames in lowercase: folded to uppercase before parsing.",
    });
    out.push(ReaderVector {
        name: "surrounding-whitespace",
        valid: true,
        scans: vec![
            ScanText::Text(format!(" \t{}\r\n", xf[0])),
            ScanText::Text(format!("\n{} \t\r", xf[1])),
        ],
        results: vec!["added", "complete"],
        completed: vec![accept(Kind::Message, XWING)],
        rule: "Q2",
        description: "Spaces, tabs, CR and LF before and after each frame are removed.",
    });

    // A split the writer rule would not make: 1,000 bytes, then 332.
    let xb = XWING.bytes();
    let xtag = tag(&xb, sha256);
    out.push(ReaderVector {
        name: "unequal-slices",
        valid: true,
        scans: vec![
            ScanText::Text(format!("NS1M/2/2/{xtag}/{}", b32(&xb[1_000..]))),
            ScanText::Text(format!("NS1M/1/2/{xtag}/{}", b32(&xb[..1_000]))),
        ],
        results: vec!["added", "complete"],
        completed: vec![accept(Kind::Message, XWING)],
        rule: "Q3",
        description: "Slices of 1,000 and 332 bytes, which the writer rule would not produce: a reader takes them.",
    });

    out.push(ReaderVector {
        name: "key-address",
        valid: true,
        scans: vec![ScanText::Text(
            "ns1:rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq@exampleabcxyz.onion"
                .to_string(),
        )],
        results: vec!["not-a-frame"],
        completed: vec![],
        rule: "Q4 step 1, decision 4",
        description: "A key address (spec/discovery.md D2) is not a frame: its original text goes to address parsing.",
    });

    // Invalid frames.
    let one = &writer_frames("xwing-one-recipient-f2667")[0];
    let two = &xf[0];
    let damaged = |name, text: String, result, rule, description| ReaderVector {
        name,
        valid: false,
        scans: vec![ScanText::Text(text)],
        results: vec![result],
        completed: vec![],
        rule,
        description,
    };
    out.push(damaged(
        "unknown-kind",
        edit(one, Some("X"), None, None, None, None),
        "not-a-frame",
        "Q4 step 1",
        "NS1X/1/1/...: no frame kind X, so not a frame.",
    ));
    out.push(damaged(
        "index-zero",
        edit(one, None, Some("0"), None, None, None),
        "damaged-frame:grammar",
        "Q2 num",
        "NS1M/0/1/...: an index of 0.",
    ));
    out.push(damaged(
        "index-over-count",
        edit(one, None, Some("2"), None, None, None),
        "damaged-frame:index-over-count",
        "Q4 step 2",
        "NS1M/2/1/...: an index greater than the count.",
    ));
    out.push(damaged(
        "leading-zero",
        edit(two, None, Some("01"), None, None, None),
        "damaged-frame:grammar",
        "Q2 num",
        "NS1M/01/2/...: a number with a leading zero.",
    ));
    out.push(damaged(
        "count-100",
        edit(one, None, None, Some("100"), None, None),
        "damaged-frame:grammar",
        "Q2 count",
        "NS1M/1/100/...: a count over 99.",
    ));
    let short_tag = &xtag[..15];
    out.push(damaged(
        "tag-15-characters",
        edit(one, None, None, None, Some(short_tag), None),
        "damaged-frame:grammar",
        "Q2 tag",
        "A tag of 15 characters.",
    ));
    out.push(damaged(
        "empty-data",
        edit(one, None, None, None, None, Some("")),
        "damaged-frame:grammar",
        "Q2 data",
        "An empty data field.",
    ));
    for (name, c) in [
        ("data-with-1", '1'),
        ("data-with-8", '8'),
        ("data-with-9", '9'),
        ("data-with-equals", '='),
    ] {
        let data = format!("{c}AAAAAAA");
        let leak: &'static str =
            Box::leak(format!("A {c} in the data, outside base32.").into_boxed_str());
        out.push(damaged(
            name,
            edit(one, None, None, None, None, Some(&data)),
            "damaged-frame:grammar",
            "Q2 b32",
            leak,
        ));
    }
    for (name, data, description) in [
        (
            "data-length-1",
            "AAAAAAAAA",
            "9 characters of data: 1 past a multiple of 8.",
        ),
        (
            "data-length-3",
            "AAAAAAAAAAA",
            "11 characters of data: 3 past a multiple of 8.",
        ),
        (
            "data-length-6",
            "AAAAAAAAAAAAAA",
            "14 characters of data: 6 past a multiple of 8.",
        ),
    ] {
        out.push(damaged(
            name,
            edit(one, None, None, None, None, Some(data)),
            "damaged-frame:base32-length",
            "Q2 Notation, Q4 step 2",
            description,
        ));
    }
    out.push(damaged(
        "non-zero-pad-bits",
        edit(one, None, None, None, None, Some("AB")),
        "damaged-frame:base32-pad-bits",
        "Q2 Notation, Q4 step 2",
        "AB: two characters for one byte, whose last two bits are not zero.",
    ));

    // A frame's data changed: the tag check fails.
    let changed = {
        let parts: Vec<&str> = xf[1].rsplitn(2, '/').collect();
        let data = parts[0];
        let flipped = if data.starts_with('A') { "B" } else { "A" };
        format!("{}/{flipped}{}", parts[1], &data[1..])
    };
    out.push(ReaderVector {
        name: "changed-data",
        valid: false,
        scans: vec![ScanText::Ref(x, 1), ScanText::Text(changed.clone())],
        results: vec!["added", "set-damaged"],
        completed: vec![],
        rule: "Q4 step 5",
        description: "Frame 2 with its first data character changed: the joined payload fails the tag check and the set is dropped.",
    });
    out.push(ReaderVector {
        name: "conflict-then-rescan",
        valid: false,
        scans: vec![
            ScanText::Text(changed),
            ScanText::Ref(x, 2),
            ScanText::Ref(x, 1),
            ScanText::Ref(x, 2),
            ScanText::Ref(x, 1),
        ],
        results: vec!["added", "conflict", "set-damaged", "added", "complete"],
        completed: vec![accept(Kind::Message, XWING)],
        rule: "Q4 steps 3 and 5",
        description: "A wrong frame 2, then the right one (kept aside), then frame 1: the set fails the tag check and is dropped; scanning both again completes it.",
    });

    // The kind in the frames does not match the payload (Q5).
    let kinds = [
        (
            "message-set-holds-descriptor",
            Kind::Message,
            MINIMAL,
            "A complete M set whose payload is a descriptor: the frames are fine, Q5 refuses it.",
        ),
        (
            "descriptor-set-holds-message",
            Kind::Descriptor,
            XWING,
            "A complete D set whose payload is an envelope: the frames are fine, Q5 refuses it.",
        ),
    ];
    for (name, kind, payload, description) in kinds {
        let fs = frames(kind, &payload.bytes(), 2_667, sha256).expect("frames");
        let n = fs.len();
        out.push(ReaderVector {
            name,
            valid: false,
            scans: fs.into_iter().map(ScanText::Text).collect(),
            results: added_then_complete(n),
            completed: vec![Completed {
                kind,
                payload,
                accepted: false,
            }],
            rule: "Q5",
            description,
        });
    }

    // A set whose slices pass 32,768 bytes.
    let big = Source::Rule(32_769).bytes();
    let big_tag = tag(&big, sha256);
    let scans: Vec<ScanText> = big
        .chunks(2_521)
        .enumerate()
        .map(|(i, s)| ScanText::Text(format!("NS1M/{}/13/{big_tag}/{}", i + 1, b32(s))))
        .collect();
    let mut results = vec!["added"; 12];
    results.push("too-large");
    out.push(ReaderVector {
        name: "set-over-max-payload",
        valid: false,
        scans,
        results,
        completed: vec![],
        rule: "Q4 step 5, Q6",
        description: "Thirteen frames that join to 32,769 bytes: the set is dropped as too large when the last slice passes the limit.",
    });
    out
}

pub struct EncoderVector {
    pub name: &'static str,
    pub text: ScanText,
    pub level: Level,
    /// The version and mask the encoder must choose. The version is the
    /// smallest that holds the text (table 7); the mask is the one of
    /// lowest penalty, as this encoder scores it, and Core Image reads
    /// the same one back (tests/qr_decoder.rs).
    pub version: u8,
    pub mask: u8,
}

impl EncoderVector {
    pub fn file(&self) -> String {
        format!("encoder/{}.txt", self.name)
    }
}

/// The encoder vectors: the module matrix of a few texts at each level.
pub fn encoders() -> Vec<EncoderVector> {
    let mut out = Vec::new();
    let hello = [
        (Level::L, 1, 7),
        (Level::M, 1, 0),
        (Level::Q, 1, 0),
        (Level::H, 2, 5),
    ];
    let names = [
        "hello-world-L",
        "hello-world-M",
        "hello-world-Q",
        "hello-world-H",
    ];
    for ((level, version, mask), name) in hello.into_iter().zip(names) {
        out.push(EncoderVector {
            name,
            text: ScanText::Text("HELLO WORLD".to_string()),
            level,
            version,
            mask,
        });
    }
    let frame = [
        (Level::L, 19, 1),
        (Level::M, 22, 3),
        (Level::Q, 26, 0),
        (Level::H, 31, 5),
    ];
    let names = [
        "xwing-f1000-frame-1-L",
        "xwing-f1000-frame-1-M",
        "xwing-f1000-frame-1-Q",
        "xwing-f1000-frame-1-H",
    ];
    for ((level, version, mask), name) in frame.into_iter().zip(names) {
        out.push(EncoderVector {
            name,
            text: ScanText::Ref("xwing-one-recipient-f1000", 1),
            level,
            version,
            mask,
        });
    }
    out.push(EncoderVector {
        name: "xwing-f2667-frame-1-L",
        text: ScanText::Ref("xwing-one-recipient-f2667", 1),
        level: Level::L,
        version: 28,
        mask: 7,
    });
    out
}

/// The SVG vectors: what `to_svg` writes for each frame of a writer
/// vector at a level, as the CLI's `qr --svg` writes it.
pub struct SvgVector {
    pub writer: &'static str,
    pub index: usize,
    pub level: Level,
}

impl SvgVector {
    pub fn file(&self) -> String {
        format!(
            "svg/{}-{}-{}.svg",
            self.writer,
            self.level.letter(),
            self.index
        )
    }
}

pub fn svgs() -> Vec<SvgVector> {
    vec![
        SvgVector {
            writer: "xwing-one-recipient-f1000",
            index: 1,
            level: Level::M,
        },
        SvgVector {
            writer: "xwing-one-recipient-f1000",
            index: 2,
            level: Level::M,
        },
    ]
}

/// The matrix as text: one line per row, `1` for dark, `0` for light.
pub fn matrix_text(text: &str, level: Level) -> String {
    let symbol = encode(text, level).expect("encode");
    let mut out = String::new();
    for y in 0..symbol.size() {
        for x in 0..symbol.size() {
            out.push(if symbol.is_dark(x, y) { '1' } else { '0' });
        }
        out.push('\n');
    }
    out
}

/// Runs every vector against the code and panics on the first
/// disagreement with the expectations written above.
pub fn check_all() {
    for w in writers() {
        let got = frames(w.kind, &w.payload.bytes(), w.frame_bytes, sha256);
        match w.expect {
            Expect::Frames(lens) => {
                let got = got.unwrap_or_else(|e| panic!("{}: refused: {e}", w.name));
                let mut reader = Reader::new(sha256);
                assert_eq!(got.len(), lens.len(), "{}: frame count", w.name);
                for (frame, &len) in got.iter().zip(lens) {
                    match reader.scan(frame) {
                        Scan::Added(_) | Scan::Complete(_) => {}
                        other => panic!("{}: {other:?}", w.name),
                    }
                    let data = frame.rsplit('/').next().unwrap();
                    assert_eq!(data.len(), (len * 8).div_ceil(5), "{}: slice", w.name);
                }
            }
            Expect::Refused(e, _) => assert_eq!(got, Err(e), "{}", w.name),
        }
    }
    for r in readers() {
        let mut reader = Reader::new(sha256);
        let mut completed = r.completed.iter();
        assert_eq!(
            r.scans.len(),
            r.results.len(),
            "{}: one result per scan",
            r.name
        );
        for (i, (scan, want)) in r.scans.iter().zip(&r.results).enumerate() {
            let got = reader.scan(&scan.text());
            assert_eq!(got.name(), *want, "{} scan {}", r.name, i + 1);
            if let Scan::Complete(payload) = got {
                let c = completed.next().expect("a payload for every complete");
                assert_eq!(payload.kind, c.kind, "{}", r.name);
                assert_eq!(payload.bytes, c.payload.bytes(), "{}", r.name);
                assert_eq!(
                    decodes_as(c.kind, &payload.bytes),
                    c.accepted,
                    "{} Q5",
                    r.name
                );
            }
        }
        assert!(completed.next().is_none(), "{}: payloads left over", r.name);
    }
    for e in encoders() {
        let symbol = encode(&e.text.text(), e.level).expect("encode");
        assert_eq!(
            (symbol.version(), symbol.mask()),
            (e.version, e.mask),
            "{}: version and mask",
            e.name
        );
    }
}

pub fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn kind_json(kind: Kind) -> String {
    json_str(&kind.letter().to_string())
}

/// index.json.
pub fn index_json() -> String {
    let mut out = String::from("{\n");
    out.push_str("  \"spec\": \"spec/carriers/qr.md\",\n");
    out.push_str("  \"description\": \"Writer vectors: a payload, F and the exact frames (or the refusal). Reader vectors: frame texts in scan order (a literal text, or [writer, index] for a frame of a writer vector, index from 1), one result per scan, and the payload of each complete set with what Q5 step 1 makes of it. Encoder vectors: a text, a level, and the module matrix (one line per row, 1 dark, 0 light, no quiet zone). SVG vectors: the SVG string of a frame at a level. A rule payload is length bytes where byte i is i mod 251.\",\n");

    out.push_str("  \"writer\": [\n");
    let ws = writers();
    for (n, w) in ws.iter().enumerate() {
        let _ = write!(
            out,
            "    {{\"name\": {}, \"kind\": {}, \"payload\": {}, \"frame_bytes\": {}, ",
            json_str(w.name),
            kind_json(w.kind),
            w.payload.json(),
            w.frame_bytes
        );
        match w.expect {
            Expect::Frames(_) => {
                let fs = frames(w.kind, &w.payload.bytes(), w.frame_bytes, sha256).unwrap();
                out.push_str("\"frames\": [");
                for (i, f) in fs.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&json_str(f));
                }
                out.push_str("], ");
            }
            Expect::Refused(e, rule) => {
                let _ = write!(
                    out,
                    "\"error\": {}, \"rule\": {}, ",
                    json_str(write_error_name(e)),
                    json_str(rule)
                );
            }
        }
        let _ = write!(out, "\"description\": {}}}", json_str(w.description));
        out.push_str(if n + 1 < ws.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ],\n");

    out.push_str("  \"reader\": [\n");
    let rs = readers();
    for (n, r) in rs.iter().enumerate() {
        let _ = write!(
            out,
            "    {{\"name\": {}, \"valid\": {}, \"rule\": {}, \"description\": {},\n      \"scans\": [",
            json_str(r.name),
            r.valid,
            json_str(r.rule),
            json_str(r.description)
        );
        for (i, s) in r.scans.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&s.json());
        }
        out.push_str("],\n      \"results\": [");
        for (i, s) in r.results.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_str(s));
        }
        out.push_str("],\n      \"completed\": [");
        for (i, c) in r.completed.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{{\"kind\": {}, \"payload\": {}, \"q5\": {}}}",
                kind_json(c.kind),
                c.payload.json(),
                json_str(if c.accepted { "accepted" } else { "refused" })
            );
        }
        out.push_str("]}");
        out.push_str(if n + 1 < rs.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ],\n");

    out.push_str("  \"encoder\": [\n");
    let es = encoders();
    for (n, e) in es.iter().enumerate() {
        let _ = write!(
            out,
            "    {{\"name\": {}, \"text\": {}, \"level\": {}, \"version\": {}, \"mask\": {}, \"file\": {}}}",
            json_str(e.name),
            e.text.json(),
            json_str(&e.level.letter().to_string()),
            e.version,
            e.mask,
            json_str(&format!("qr/{}", e.file()))
        );
        out.push_str(if n + 1 < es.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ],\n");

    out.push_str("  \"svg\": [\n");
    let ss = svgs();
    for (n, s) in ss.iter().enumerate() {
        let _ = write!(
            out,
            "    {{\"writer\": {}, \"index\": {}, \"level\": {}, \"file\": {}}}",
            json_str(s.writer),
            s.index,
            json_str(&s.level.letter().to_string()),
            json_str(&format!("qr/{}", s.file()))
        );
        out.push_str(if n + 1 < ss.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ]\n}\n");
    out
}

/// Every file under test-vectors/v1/qr/, by path relative to it, after
/// checking every vector against the code.
pub fn all_files() -> Vec<(String, Vec<u8>)> {
    check_all();
    let mut files = vec![("index.json".to_string(), index_json().into_bytes())];
    for e in encoders() {
        files.push((e.file(), matrix_text(&e.text.text(), e.level).into_bytes()));
    }
    for s in svgs() {
        let frame = &writer_frames(s.writer)[s.index - 1];
        let svg = to_svg(&encode(frame, s.level).expect("encode"));
        files.push((s.file(), svg.into_bytes()));
    }
    files
}
