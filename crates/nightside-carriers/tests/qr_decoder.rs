// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Checks the QR encoder against an independent decoder: the QR detector
//! of Apple's Core Image (`CIDetector`, `CIQRCodeFeature`), which ships
//! with macOS. A Swift script, written under the target directory and run
//! with the `swift` of the system, draws each matrix as a bitmap and
//! decodes it; the text, version, level and mask it reads must be the
//! ones encoded. Every version at every level is decoded, filled to its
//! capacity, and a few frames of real payloads.
//!
//! macOS only, and skipped (with a note) when `swift` cannot be run. No
//! dependency of the repository is added.

#![cfg(all(feature = "qr", target_os = "macos"))]

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use nightside_carriers::qr::{Kind, Level, alphanumeric_capacity, encode, frames};

const SCRIPT: &str = r#"import CoreImage
import Foundation
let dir = CommandLine.arguments[1]
let files = try! FileManager.default.contentsOfDirectory(atPath: dir).filter { $0.hasSuffix(".txt") }.sorted()
let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])!
for f in files {
    let text = try! String(contentsOfFile: dir + "/" + f, encoding: .utf8)
    let rows = text.split(separator: "\n").map { Array($0) }
    let n = rows.count
    let q = 4, s = 4
    let side = (n + 2 * q) * s
    var px = [UInt8](repeating: 255, count: side * side)
    for y in 0..<n { for x in 0..<n where rows[y][x] == "1" {
        for dy in 0..<s { for dx in 0..<s { px[((y + q) * s + dy) * side + (x + q) * s + dx] = 0 } }
    } }
    let provider = CGDataProvider(data: Data(px) as CFData)!
    let cg = CGImage(width: side, height: side, bitsPerComponent: 8, bitsPerPixel: 8, bytesPerRow: side, space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGBitmapInfo(rawValue: 0), provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)!
    let feature = detector.features(in: CIImage(cgImage: cg)).first as? CIQRCodeFeature
    let d = feature?.symbolDescriptor
    var level = "-"
    if let raw = d?.errorCorrectionLevel.rawValue { level = String(UnicodeScalar(UInt8(raw))) }
    print("\(f)\t\(d?.symbolVersion ?? 0)\t\(level)\t\(d?.maskPattern ?? 99)\t\(feature?.messageString ?? "<none>")")
}
"#;

const ALPHANUMERIC: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// A deterministic alphanumeric text of `len` characters. Spaces only
/// inside, since a decoder may trim the ends.
fn text(len: usize, seed: usize) -> String {
    (0..len)
        .map(|i| {
            let v = (i * 7 + seed * 13 + i * i) % 45;
            let c = ALPHANUMERIC[v];
            if c == b' ' && (i == 0 || i + 1 == len) {
                'A'
            } else {
                char::from(c)
            }
        })
        .collect()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    libcrux_sha2::sha256(data)
}

#[test]
fn core_image_decodes_every_version_and_level() {
    let mut cases: Vec<(String, Level)> = Vec::new();
    for level in Level::ALL {
        cases.push(("HELLO WORLD".to_string(), level));
        for version in 1..=40u8 {
            let cap = alphanumeric_capacity(version, level);
            cases.push((text(cap, usize::from(version)), level));
        }
    }
    let payload: Vec<u8> = (0..1_332u32).map(|i| (i % 251) as u8).collect();
    for frame in frames(Kind::Message, &payload, 1_000, sha256).unwrap() {
        cases.push((frame, Level::M));
    }
    for frame in frames(Kind::Descriptor, &payload, 2_667, sha256).unwrap() {
        cases.push((frame, Level::L));
    }

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("qr-decoder");
    let _ = fs::remove_dir_all(&dir);
    let matrices = dir.join("m");
    fs::create_dir_all(&matrices).unwrap();
    let script = dir.join("decode.swift");
    fs::write(&script, SCRIPT).unwrap();
    let mut expected = Vec::new();
    for (i, (text, level)) in cases.iter().enumerate() {
        let symbol = encode(text, *level).unwrap();
        let mut rows = String::new();
        for y in 0..symbol.size() {
            for x in 0..symbol.size() {
                rows.push(if symbol.is_dark(x, y) { '1' } else { '0' });
            }
            rows.push('\n');
        }
        let name = format!("{i:04}.txt");
        fs::write(matrices.join(&name), rows).unwrap();
        expected.push(format!(
            "{name}\t{}\t{}\t{}\t{text}",
            symbol.version(),
            level.letter(),
            symbol.mask()
        ));
    }

    let output = match Command::new("swift").arg(&script).arg(&matrices).output() {
        Ok(output) => output,
        Err(e) => {
            eprintln!(
                "skipped: cannot run swift ({e}); the encoder is not checked against Core Image"
            );
            return;
        }
    };
    assert!(
        output.status.success(),
        "swift failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let got: Vec<&str> = stdout.lines().collect();
    let mut wrong = String::new();
    for (want, got) in expected.iter().zip(&got) {
        if want != got {
            let _ = writeln!(wrong, "want {want}\n got {got}");
        }
    }
    assert_eq!(
        got.len(),
        expected.len(),
        "decoded {} of {}",
        got.len(),
        expected.len()
    );
    assert!(wrong.is_empty(), "Core Image read differently:\n{wrong}");
}
