// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The DNS carrier's test vectors (spec/carriers/dns.md, "Test vectors"),
//! built from files already under test-vectors/v1/sealed/ and http/ and
//! from fixed byte patterns, so building them twice gives identical
//! bytes. examples/dns-vectors.rs writes them to test-vectors/v1/dns/;
//! tests/dns_vectors.rs checks the files on disk against them and replays
//! every script through the name server.
//!
//! Every answer of a script is written here by hand from the rules of N4
//! and N5, and [`scripts`] panics if running the script through the
//! assembly and the H6 checks gives anything else.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use nightside_carriers::dns::{
    Answer, Assembler, Classified, DEFAULT_MAX_DONE, DEFAULT_MAX_OPEN, cap, classify_name,
    frame_bytes, frame_names, frame_names_with_tag, tag_of,
};
use nightside_carriers::http::{HttpDrop, MemoryStore};
use nightside_core::Descriptor;

/// The `now` of the scripts: the http vectors' 2026-12-07T10:00:42Z.
pub const NOW: u64 = 1_796_637_642;
/// The zone of N2's example.
pub const ZONE: &str = "in.drop.example.com";
/// The descriptor most scripts run against.
pub const DROP: &str = "http/descriptors/drop.cbor";
const XWING: &str = "sealed/xwing-one-recipient.cbor";
const MLKEM: &str = "sealed/mlkem1024-p384-one-recipient.cbor";

/// A zone of exactly 100 characters.
pub fn zone_100() -> String {
    let zone = format!("{}.{}.example.com", "x".repeat(63), "y".repeat(24));
    assert_eq!(zone.len(), 100);
    zone
}

pub fn v1_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

pub fn dns_dir() -> PathBuf {
    v1_dir().join("dns")
}

/// A file under test-vectors/v1, or one of this set's own blobs.
pub fn read(rel: &str) -> Vec<u8> {
    if let Some((_, bytes)) = blobs().into_iter().find(|(name, _)| name == rel) {
        return bytes;
    }
    std::fs::read(v1_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// A fixed byte pattern of `len` bytes.
fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + 7) % 251) as u8 ^ salt)
        .collect()
}

/// The byte strings of this set that are not envelopes of another set,
/// with their paths under test-vectors/v1.
pub fn blobs() -> Vec<(String, Vec<u8>)> {
    let b = frame_bytes(ZONE.len()).unwrap();
    let mut out = Vec::new();
    // The last frame's base32 ends in 0, 2, 4, 5 and 7 characters past a
    // multiple of 8: a last slice of 5, 1, 2, 3 and 4 bytes.
    for (rem, last) in [(0, 5), (2, 1), (4, 2), (5, 3), (7, 4)] {
        out.push((
            format!("dns/blobs/remainder-{rem}.bin"),
            pattern(b + last, rem as u8),
        ));
    }
    out.push(("dns/blobs/exactly-4096.bin".into(), pattern(4_096, 0x40)));
    out.push(("dns/blobs/over-4096.bin".into(), pattern(4_097, 0x41)));
    out
}

/// A sender vector: the frame names of an envelope for a zone.
pub struct SenderVector {
    pub name: String,
    pub description: String,
    pub envelope: String,
    pub zone: String,
    pub frames: Vec<String>,
}

/// An envelope a sender must refuse to send by DNS: over the cap.
pub struct RefusedVector {
    pub name: String,
    pub description: String,
    pub envelope: String,
    pub cap: u64,
}

/// One query of a script and the answer it gets: the TXT text, or `None`
/// for NOERROR with no answer record.
pub struct Step {
    pub qtype: &'static str,
    pub name: String,
    pub answer: Option<String>,
}

/// A drop script: queries in order against a fresh name server for
/// `zone` with cap `cap` and at most `max_open` open assemblies, after
/// committing `preload` over HTTP; afterwards the store holds each of
/// `stored` exactly once, and no other message.
pub struct Script {
    pub name: String,
    pub description: String,
    pub descriptor: String,
    pub zone: String,
    pub cap: u64,
    pub max_open: usize,
    pub preload: Vec<String>,
    pub steps: Vec<Step>,
    pub stored: Vec<String>,
}

pub fn senders() -> Vec<SenderVector> {
    let mut out = Vec::new();
    let z100 = zone_100();
    for (name, file) in [("xwing", XWING), ("mlkem1024-p384", MLKEM)] {
        for (zname, zone) in [("zone-19", ZONE), ("zone-100", z100.as_str())] {
            let env = read(file);
            out.push(SenderVector {
                name: format!("{name}-one-recipient-{zname}"),
                description: format!(
                    "The frames of {file} ({} bytes) for a zone of {} characters, {} bytes a frame.",
                    env.len(),
                    zone.len(),
                    frame_bytes(zone.len()).unwrap()
                ),
                envelope: file.into(),
                zone: zone.into(),
                frames: frame_names(&env, zone).unwrap(),
            });
        }
    }
    for (path, bytes) in blobs() {
        if path.contains("over-4096") {
            continue;
        }
        let stem = path
            .trim_start_matches("dns/blobs/")
            .trim_end_matches(".bin")
            .to_owned();
        let description = if let Some(rem) = stem.strip_prefix("remainder-") {
            format!(
                "{} bytes of a fixed pattern (not an envelope: frames carry any bytes): the last frame's base32 is {rem} characters past a multiple of 8.",
                bytes.len()
            )
        } else {
            "Exactly 4,096 bytes of a fixed pattern, the most the DNS carrier carries: 33 frames."
                .into()
        };
        out.push(SenderVector {
            name: stem,
            description,
            frames: frame_names(&bytes, ZONE).unwrap(),
            envelope: path,
            zone: ZONE.into(),
        });
    }
    out
}

pub fn refused() -> Vec<RefusedVector> {
    vec![RefusedVector {
        name: "over-4096".into(),
        description: "4,097 bytes: over the DNS carrier's cap of 4,096 whatever the descriptor says (N7). A sender refuses it before sending anything.".into(),
        envelope: "dns/blobs/over-4096.bin".into(),
        cap: 4_096,
    }]
}

fn txt(name: &str, answer: &str) -> Step {
    Step {
        qtype: "TXT",
        name: name.into(),
        answer: Some(answer.into()),
    }
}

fn empty(qtype: &'static str, name: &str) -> Step {
    Step {
        qtype,
        name: name.into(),
        answer: None,
    }
}

/// Every second character of the data labels in upper case, the index
/// label, the tag and the zone as they are or, with `all`, in upper case
/// too.
fn mixed(name: &str, all: bool) -> String {
    let labels: Vec<&str> = name.split('.').collect();
    let data_labels = labels.len() - 2 - ZONE.split('.').count();
    let data = labels[..data_labels].join(".");
    let rest = labels[data_labels..].join(".");
    let data: String = data
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    let rest = if all { rest.to_ascii_uppercase() } else { rest };
    format!("{data}.{rest}")
}

/// Frames in `order`, the last `last` and every other `more`.
fn in_order(names: &[String], order: &[usize], last: &str) -> Vec<Step> {
    order
        .iter()
        .enumerate()
        .map(|(k, &i)| txt(&names[i], if k + 1 == order.len() { last } else { "more" }))
        .collect()
}

fn script(
    name: &str,
    description: &str,
    descriptor: &str,
    steps: Vec<Step>,
    stored: &[&str],
) -> Script {
    Script {
        name: name.into(),
        description: description.into(),
        descriptor: descriptor.into(),
        zone: ZONE.into(),
        cap: cap(&Descriptor::decode(&read(descriptor)).unwrap(), None),
        max_open: DEFAULT_MAX_OPEN,
        preload: Vec::new(),
        steps,
        stored: stored.iter().map(|s| (*s).into()).collect(),
    }
}

/// The scripts, each checked against the assembly and the H6 checks.
pub fn scripts() -> Vec<Script> {
    let xwing = read(XWING);
    let mlkem = read(MLKEM);
    let names = frame_names(&xwing, ZONE).unwrap();
    let n = names.len();
    let tag = tag_of(&xwing).to_text();
    let mut out = Vec::new();

    let forward: Vec<usize> = (0..n).collect();
    let reverse: Vec<usize> = (0..n).rev().collect();
    let shuffled: Vec<usize> = (0..n).map(|i| (i * 7 + 3) % n).collect();
    {
        let mut seen = shuffled.clone();
        seen.sort_unstable();
        assert_eq!(seen, forward, "7 is prime to {n}");
    }
    for (label, order) in [
        ("in-order", &forward),
        ("reverse", &reverse),
        ("shuffled", &shuffled),
    ] {
        let mut steps = in_order(&names, order, "done");
        // Asked again, every frame gets the done answer.
        steps.extend(names.iter().map(|nm| txt(nm, "done")));
        out.push(script(
            &format!("xwing-{label}"),
            &format!(
                "Every frame of {XWING} {}: the last gets done, every other more; then every frame again gets done. One stored copy.",
                match label {
                    "in-order" => "in order",
                    "reverse" => "in reverse",
                    _ => "shuffled (frame (i * 7 + 3) mod count, from 0)",
                }
            ),
            DROP,
            steps,
            &[XWING],
        ));
    }

    // A frame asked twice before completion, and mixed case.
    let mut steps = vec![txt(&names[1], "more"), txt(&mixed(&names[1], true), "more")];
    for (i, nm) in names.iter().enumerate() {
        if i == 1 {
            continue;
        }
        let last = i + 1 == n;
        steps.push(txt(
            &mixed(nm, i % 2 == 0),
            if last { "done" } else { "more" },
        ));
    }
    steps.push(txt(&names[1].to_ascii_uppercase(), "done"));
    out.push(script(
        "xwing-repeat-and-mixed-case",
        "Frame 2 asked twice before completion (more both times, the second in upper case), then the others with mixed-case data labels: the drop folds case. One stored copy.",
        DROP,
        steps,
        &[XWING],
    ));

    let mnames = frame_names(&mlkem, ZONE).unwrap();
    let morder: Vec<usize> = (0..mnames.len()).collect();
    out.push(script(
        "mlkem1024-p384-in-order",
        &format!("Every frame of {MLKEM} in order. One stored copy."),
        DROP,
        in_order(&mnames, &morder, "done"),
        &[MLKEM],
    ));

    // Grammar (N4 step 2).
    let mut steps = Vec::new();
    for (bad, _why) in [
        (format!("me.0-1.{tag}.{ZONE}"), "index 0"),
        (format!("me.2-1.{tag}.{ZONE}"), "index over count"),
        (format!("me.1-100.{tag}.{ZONE}"), "count 100"),
        (format!("me.01-1.{tag}.{ZONE}"), "leading zero in index"),
        (format!("me.1-01.{tag}.{ZONE}"), "leading zero in count"),
        (format!("me.1-1.{}.{ZONE}", &tag[..15]), "15-character tag"),
        (
            format!("{}.1-1.{tag}.{ZONE}", "a".repeat(64)),
            "64-character data label",
        ),
        (format!("m1.1-1.{tag}.{ZONE}"), "1 in data"),
        (format!("m8.1-1.{tag}.{ZONE}"), "8 in data"),
        (format!("m9.1-1.{tag}.{ZONE}"), "9 in data"),
        (format!("m-.1-1.{tag}.{ZONE}"), "- in data"),
        (format!("mf.1-1.{tag}.{ZONE}"), "non-zero pad bits"),
        (format!("mzx.1-1.{tag}.{ZONE}"), "a length of 3 modulo 8"),
        (format!("me.1-1.{tag}x.{ZONE}"), "17-character tag"),
    ] {
        steps.push(txt(&bad, "malformed"));
    }
    out.push(script(
        "grammar",
        "Names that do not make a frame, each malformed with nothing kept: an index of 0, an index over count, a count of 100, a leading zero, a 15-character and a 17-character tag, a data label of 64 characters, a 1, 8, 9 or - in data, non-zero pad bits, and a data length of 3 modulo 8.",
        DROP,
        steps,
        &[],
    ));

    let other_count = format!("me.2-{}.{tag}.{ZONE}", n + 1);
    out.push(script(
        "count-mismatch",
        "Frame 1, then a frame of the same tag with another count: malformed, and the assembly is dropped, so frame 1 again opens a new one (more).",
        DROP,
        vec![
            txt(&names[0], "more"),
            txt(&other_count, "malformed"),
            txt(&names[0], "more"),
        ],
        &[],
    ));

    let (data, rest) = names[0].split_once('.').unwrap();
    let flipped = format!(
        "{}{}.{rest}",
        if data.starts_with('a') { 'b' } else { 'a' },
        &data[1..]
    );
    out.push(script(
        "conflict",
        "Frame 1, then frame 1 with other data: conflict, and the first data stays (frame 1 as first sent gets more).",
        DROP,
        vec![
            txt(&names[0], "more"),
            txt(&flipped, "conflict"),
            txt(&names[0], "more"),
        ],
        &[],
    ));

    let over = read("dns/blobs/over-4096.bin");
    let onames = frame_names(&over, ZONE).unwrap();
    let oorder: Vec<usize> = (0..onames.len()).collect();
    out.push(script(
        "too-large",
        "The 33 frames of dns/blobs/over-4096.bin (4,097 bytes, as a sender that ignores the cap would send them): the stored data passes C (4,096) at the last frame, which gets too-large; the assembly is dropped.",
        DROP,
        in_order(&onames, &oorder, "too-large"),
        &[],
    ));

    let wrong = frame_names_with_tag(&xwing, ZONE, &tag_of(&mlkem)).unwrap();
    let mut steps = in_order(&wrong, &forward, "malformed");
    steps.push(txt(&wrong[0], "malformed"));
    out.push(script(
        "tag-mismatch",
        &format!(
            "Every frame of {XWING} under the tag of {MLKEM}: the joined bytes do not match the tag, so the last frame gets malformed and the assembly is done with it (frame 1 again: malformed)."
        ),
        DROP,
        steps,
        &[],
    ));

    // H6 steps 4 to 9 on a complete set.
    for (step, descriptor, file, code) in [
        (4, DROP, "http/envelopes/trailing-byte.cbor", "malformed"),
        (5, "http/descriptors/drop-mlkem-only.cbor", XWING, "suite"),
        (6, DROP, "sealed/xwing-zero-parts.cbor", "profile"),
        (7, DROP, "http/envelopes/sealed-marker.cbor", "sealed"),
        (8, DROP, "http/envelopes/enc-wrong-length.cbor", "recipient"),
        (
            9,
            DROP,
            "http/envelopes/part0-final-16-bytes.cbor",
            "layout",
        ),
    ] {
        let env = read(file);
        let fnames = frame_names(&env, ZONE).unwrap();
        let order: Vec<usize> = (0..fnames.len()).collect();
        let mut steps = in_order(&fnames, &order, code);
        steps.push(txt(&fnames[0], code));
        out.push(script(
            &format!("h6-step-{step}-{code}"),
            &format!(
                "Every frame of {file} against {descriptor}: H6 step {step} fails, the last frame gets {code}, and so does a repeat."
            ),
            descriptor,
            steps,
            &[],
        ));
    }

    let mut held = script(
        "already-held",
        &format!(
            "{XWING} is committed over HTTP first; its frames then complete an assembly whose commit is a repeat: done, and still one stored copy."
        ),
        DROP,
        in_order(&names, &forward, "done"),
        &[XWING],
    );
    held.preload = vec![XWING.into()];
    out.push(held);

    out.push(script(
        "not-frames",
        "An A query for a frame name, and TXT queries for {tag}.{zone}, {index}-{count}.{tag}.{zone} and {zone} (as QNAME minimisation asks): NOERROR with no answer record, nothing processed. Then the frames in order.",
        DROP,
        {
            let mut steps = vec![
                empty("A", &names[0]),
                empty("TXT", &format!("{tag}.{ZONE}")),
                empty("TXT", &format!("1-{n}.{tag}.{ZONE}")),
                empty("TXT", ZONE),
                empty("AAAA", &format!("{tag}.{ZONE}")),
            ];
            steps.extend(in_order(&names, &forward, "done"));
            steps
        },
        &[XWING],
    ));

    let mut busy = script(
        "busy",
        &format!(
            "At most one open assembly: frame 1 of {XWING} opens it, frame 1 of {MLKEM} finds no room (busy)."
        ),
        DROP,
        vec![txt(&names[0], "more"), txt(&mnames[0], "busy")],
        &[],
    );
    busy.max_open = 1;
    out.push(busy);

    for s in &out {
        check(s);
    }
    out
}

/// Runs `script` through the assembly and the H6 checks (with an in-memory
/// store) and panics on the first answer that differs from the one
/// written by hand, or a store that does not hold what it says.
fn check(script: &Script) {
    let drop = HttpDrop::new(read(&script.descriptor)).unwrap();
    let mut store = MemoryStore::new();
    for file in &script.preload {
        let r = drop.commit_envelope_sync(NOW, script.cap, &read(file), &mut store);
        assert_eq!(r.code, None, "{}: preload", script.name);
    }
    let mut assembler = Assembler::new(script.cap, script.max_open, DEFAULT_MAX_DONE);
    for (k, step) in script.steps.iter().enumerate() {
        let got = if step.qtype == "TXT" {
            match classify_name(&step.name, &script.zone) {
                Classified::OutOfZone => panic!("{}: out of zone", script.name),
                Classified::NotAFrame => None,
                Classified::Malformed => Some("malformed".to_owned()),
                Classified::Frame(frame) => Some(
                    assembler
                        .frame(NOW, frame, |env| {
                            let r = drop.commit_envelope_sync(NOW, script.cap, env, &mut store);
                            Answer::from_commit(r.status, r.code)
                        })
                        .text()
                        .to_owned(),
                ),
            }
        } else {
            None
        };
        assert_eq!(got, step.answer, "{} step {k}", script.name);
    }
    check_store(script, &store);
}

/// The store holds each of `script.stored` exactly once and no other
/// message bytes.
pub fn check_store(script: &Script, store: &MemoryStore) {
    let values: Vec<u8> = store.entries().flat_map(|(_, v, _)| v.to_vec()).collect();
    for file in &script.stored {
        let env = read(file);
        let count = values
            .windows(env.len())
            .filter(|w| *w == env.as_slice())
            .count();
        assert_eq!(count, 1, "{}: {file} stored {count} times", script.name);
    }
    if script.stored.is_empty() {
        assert_eq!(
            store.entries().count(),
            0,
            "{}: store not empty",
            script.name
        );
    }
}

/// A JSON string literal.
fn js(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list(items: &[String], indent: &str) -> String {
    if items.is_empty() {
        return "[]".into();
    }
    let inner: Vec<String> = items.iter().map(|i| format!("{indent}  {i}")).collect();
    format!("[\n{}\n{indent}]", inner.join(",\n"))
}

/// index.json.
pub fn index() -> Vec<u8> {
    let senders: Vec<String> = senders()
        .iter()
        .map(|s| {
            let frames: Vec<String> = s.frames.iter().map(|f| js(f)).collect();
            format!(
                "{{\"name\": {}, \"description\": {}, \"envelope\": {}, \"zone\": {}, \"tag\": {}, \"frames\": {}}}",
                js(&s.name),
                js(&s.description),
                js(&s.envelope),
                js(&s.zone),
                js(&tag_of(&read(&s.envelope)).to_text()),
                list(&frames, "    ")
            )
        })
        .collect();
    let refused: Vec<String> = refused()
        .iter()
        .map(|r| {
            format!(
                "{{\"name\": {}, \"description\": {}, \"envelope\": {}, \"zone\": {}, \"cap\": {}}}",
                js(&r.name),
                js(&r.description),
                js(&r.envelope),
                js(ZONE),
                r.cap
            )
        })
        .collect();
    let scripts: Vec<String> = scripts()
        .iter()
        .map(|s| {
            let steps: Vec<String> = s
                .steps
                .iter()
                .map(|st| {
                    format!(
                        "{{\"type\": {}, \"name\": {}, \"answer\": {}}}",
                        js(st.qtype),
                        js(&st.name),
                        st.answer.as_deref().map_or("null".into(), js)
                    )
                })
                .collect();
            let preload: Vec<String> = s.preload.iter().map(|p| js(p)).collect();
            let stored: Vec<String> = s.stored.iter().map(|p| js(p)).collect();
            format!(
                "{{\"name\": {}, \"description\": {}, \"descriptor\": {}, \"zone\": {}, \"cap\": {}, \"max_open\": {}, \"preload\": {}, \"stored\": {}, \"steps\": {}}}",
                js(&s.name),
                js(&s.description),
                js(&s.descriptor),
                js(&s.zone),
                s.cap,
                s.max_open,
                list(&preload, "    "),
                list(&stored, "    "),
                list(&steps, "    ")
            )
        })
        .collect();
    let text = format!(
        "{{\n  \"description\": {},\n  \"now\": {NOW},\n  \"senders\": {},\n  \"refused\": {},\n  \"scripts\": {}\n}}\n",
        js(
            "The DNS carrier (spec/carriers/dns.md). senders: the frame names of an envelope (a path under test-vectors/v1) for a zone, frame 1 first, byte for byte, with the tag. refused: envelopes a sender must not send by DNS, over the cap. scripts: queries in order against a fresh DNS drop for zone, with compact cap `cap` (C) and at most max_open open assemblies, whose H6 checks use descriptor (a path under test-vectors/v1) at time now, after preload is committed over HTTP; each step is a query of type `type` for name (in any case) and its answer: the text of the one TXT record (TTL 0), or null for NOERROR with no answer record. Afterwards the store holds each envelope of stored exactly once, and no message when stored is empty."
        ),
        list(&senders, "  "),
        list(&refused, "  "),
        list(&scripts, "  ")
    );
    text.into_bytes()
}

/// Every file of test-vectors/v1/dns/, with its path under dns/.
pub fn all_files() -> Vec<(String, Vec<u8>)> {
    let mut files = vec![("index.json".to_owned(), index())];
    for (path, bytes) in blobs() {
        files.push((path.trim_start_matches("dns/").to_owned(), bytes));
    }
    files
}
