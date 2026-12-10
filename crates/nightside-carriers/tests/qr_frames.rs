// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The QR carrier's frame codec, set builder, encoder limits and
//! rendering, beyond what the vectors of tests/qr_vectors.rs cover.

#![cfg(feature = "qr")]

use nightside_carriers::qr::{
    DEFAULT_FRAME_BYTES, FrameError, Kind, Level, MAX_FRAME_BYTES, MAX_FRAME_CHARS, MAX_FRAMING,
    Progress, QUIET_ZONE, Reader, Scan, WriteError, encode, fold, frames, max_frame_bytes,
    parse_frame, tag, to_svg, to_terminal,
};

fn sha256(data: &[u8]) -> [u8; 32] {
    libcrux_sha2::sha256(data)
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 256) as u8).collect()
}

#[test]
fn empty_payload_is_refused() {
    assert_eq!(
        frames(Kind::Message, &[], DEFAULT_FRAME_BYTES, sha256),
        Err(WriteError::Empty)
    );
}

#[test]
fn tag_is_sixteen_base32_characters_of_sha256() {
    // SHA-256 of the empty string starts e3 b0 c4 42 98 fc 1c 14 9a fb.
    assert_eq!(tag(&[], sha256), "4OYMIQUY7QOBJGX3");
}

/// A frame with the most framing (`NS1M/99/99/`) and F at the level's
/// limit fits one version 40 symbol at that level, and one byte more
/// does not (Q3 step 1).
#[test]
fn largest_frame_fits_each_level() {
    for level in Level::ALL {
        let f = max_frame_bytes(level);
        let data = "A".repeat((f * 8).div_ceil(5));
        let frame = format!("NS1M/99/99/{}/{data}", "A".repeat(16));
        assert!(frame.len() <= MAX_FRAME_CHARS);
        assert_eq!(encode(&frame, level).unwrap().version(), 40, "{level:?}");
        let data = "A".repeat(((f + 1) * 8).div_ceil(5));
        let frame = format!("NS1M/99/99/{}/{data}", "A".repeat(16));
        assert!(encode(&frame, level).is_err(), "{level:?} at F + 1");
    }
    assert_eq!(max_frame_bytes(Level::L), MAX_FRAME_BYTES);
    assert_eq!(MAX_FRAMING, "NS1M/99/99/".len() + 16 + 1);
}

#[test]
fn every_frame_is_alphanumeric_and_parses_back() {
    let p = payload(5_000);
    for f in [16, 100, 999, 1_000, 2_667] {
        let Ok(fs) = frames(Kind::Descriptor, &p, f, sha256) else {
            continue;
        };
        let mut joined = Vec::new();
        for (i, text) in fs.iter().enumerate() {
            assert!(encode(text, Level::L).is_ok());
            let frame = parse_frame(text).unwrap().unwrap();
            assert_eq!(usize::from(frame.index), i + 1);
            assert_eq!(usize::from(frame.count), fs.len());
            assert!(frame.data.len() <= f);
            joined.extend(frame.data);
        }
        assert_eq!(joined, p, "F {f}");
    }
}

#[test]
fn fold_trims_only_the_ends() {
    assert_eq!(fold(" \t\r\nns1m/1/1 x\n"), "NS1M/1/1 X");
    assert_eq!(fold("\u{a0}x"), "\u{a0}X");
}

#[test]
fn not_a_frame_and_damaged() {
    for text in [
        "",
        "hello",
        "https://drop.example.com/v1",
        "NS1M",
        "NS1M1/1/A",
        "NS1:abc@example.com",
    ] {
        assert_eq!(parse_frame(text), Ok(None), "{text:?}");
    }
    assert_eq!(parse_frame("NS1M/"), Err(FrameError::Grammar));
    assert_eq!(
        parse_frame("NS1D/1/1/AAAAAAAAAAAAAAAA"),
        Err(FrameError::Grammar)
    );
    assert_eq!(
        parse_frame("NS1M/1/1/AAAAAAAAAAAAAAAA/AA/A"),
        Err(FrameError::Grammar)
    );
    assert_eq!(
        parse_frame("NS1M/1/1/AAAAAAAAAAAAAAAA/A A"),
        Err(FrameError::Grammar)
    );
}

#[test]
fn progress_names_the_missing_indices() {
    let p = payload(4_000);
    let fs = frames(Kind::Message, &p, 1_000, sha256).unwrap();
    let mut reader = Reader::new(sha256);
    assert!(reader.progress().is_empty());
    let Scan::Added(progress) = reader.scan(&fs[2]) else {
        panic!("not added");
    };
    assert_eq!(
        progress,
        Progress {
            kind: Kind::Message,
            tag: tag(&p, sha256),
            count: 4,
            have: 1,
            missing: vec![1, 2, 4],
        }
    );
    reader.scan(&fs[0]);
    assert_eq!(reader.progress()[0].missing, [2, 4]);
    reader.scan(&fs[1]);
    let Scan::Complete(done) = reader.scan(&fs[3]) else {
        panic!("not complete");
    };
    assert_eq!(done.bytes, p);
    assert!(reader.progress().is_empty());
    // A frame of a rebuilt set starts a new set.
    assert!(matches!(reader.scan(&fs[0]), Scan::Added(_)));
}

#[test]
fn sets_differ_by_kind_count_and_tag() {
    let p = payload(100);
    let m = frames(Kind::Message, &p, 50, sha256).unwrap();
    let d = frames(Kind::Descriptor, &p, 50, sha256).unwrap();
    let mut reader = Reader::new(sha256);
    reader.scan(&m[0]);
    reader.scan(&d[1]);
    assert_eq!(reader.progress().len(), 2);
    assert!(matches!(reader.scan(&m[1]), Scan::Complete(_)));
    assert!(matches!(reader.scan(&d[0]), Scan::Complete(_)));
}

#[test]
fn terminal_text_has_the_quiet_zone() {
    let symbol = encode("HELLO WORLD", Level::Q).unwrap();
    let text = to_terminal(&symbol);
    let side = symbol.size() + 2 * QUIET_ZONE;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), side.div_ceil(2));
    assert!(lines.iter().all(|l| l.chars().count() == side));
    // The first two lines are quiet zone: all light.
    assert!(lines[0].chars().all(|c| c == '\u{2588}'));
    assert!(lines[1].chars().all(|c| c == '\u{2588}'));
    // The last line: one row of quiet zone, nothing past the edge.
    assert!(lines[lines.len() - 1].chars().all(|c| c == '\u{2580}'));
}

#[test]
fn svg_draws_every_dark_module_once() {
    let symbol = encode("HELLO WORLD", Level::M).unwrap();
    let svg = to_svg(&symbol);
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 29 29\""));
    assert!(svg.ends_with("</svg>\n"));
    let dark: usize = symbol.modules().iter().filter(|&&m| m).count();
    let path = svg.split("d=\"").nth(1).unwrap().split('"').next().unwrap();
    let drawn: usize = path
        .split('M')
        .skip(1)
        .map(|run| {
            let len = run.split('h').nth(1).unwrap().split('v').next().unwrap();
            len.parse::<usize>().unwrap()
        })
        .sum();
    assert_eq!(drawn, dark);
}
