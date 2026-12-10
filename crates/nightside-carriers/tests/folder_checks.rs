// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The sender's checks before writing into a folder (F5) agree with the
//! drop's public checks of spec/carriers/http.md H6 steps 4 to 9 on every
//! POST /v1/messages vector of test-vectors/v1/http/, except where a folder
//! differs on purpose: no compact cap (the size limit is `limits.message`)
//! and a profile only has to be offered, not taken by a drop
//! (folder.md, "Profiles").

#![cfg(all(feature = "folder", feature = "drop"))]

use nightside_carriers::folder::{check_envelope, read_decision};
use nightside_carriers::http::{ErrorCode, check_message};
use nightside_core::Descriptor;

#[path = "support/folder.rs"]
mod support;

use support::read_v1;

/// The `(descriptor, body)` paths of every message vector, read from the
/// layout of http/index.json (one object per line).
fn message_vectors() -> Vec<(String, String, String)> {
    let index = String::from_utf8(read_v1("http/index.json")).unwrap();
    let start = index.find("\"messages\": [").unwrap();
    let field = |line: &str, key: &str| -> Option<String> {
        let needle = format!("\"{key}\": \"");
        let at = line.find(&needle)? + needle.len();
        Some(line[at..].split('"').next()?.to_owned())
    };
    index[start..]
        .lines()
        .skip(1)
        .take_while(|l| l.trim_start().starts_with('{'))
        .map(|l| {
            (
                field(l, "name").unwrap(),
                field(l, "descriptor").unwrap(),
                field(l, "body").unwrap(),
            )
        })
        .collect()
}

#[test]
fn f5_agrees_with_h6() {
    let vectors = message_vectors();
    assert!(vectors.len() > 20, "{}", vectors.len());
    let mut compared = 0;
    for (name, descriptor, body) in vectors {
        let descriptor_bytes = read_v1(&descriptor);
        let Ok(d) = Descriptor::decode(&descriptor_bytes) else {
            continue;
        };
        let body = read_v1(&body);
        let h6 = check_message(&d, None, &body);
        let f5 = check_envelope(&d, &body);
        match h6 {
            Err(ErrorCode::TooLarge | ErrorCode::Profile) => {}
            Ok(accepted) => {
                assert_eq!(f5.map(|id| id.0), Ok(accepted.envelope_id.0), "{name}");
                compared += 1;
            }
            Err(code) => {
                assert_eq!(f5.map(|_| ()), Err(code), "{name}");
                compared += 1;
            }
        }
    }
    assert!(compared > 15, "{compared}");
}

#[test]
fn f5_size_is_the_message_limit() {
    let d = Descriptor::decode(&read_v1("http/descriptors/drop.cbor")).unwrap();
    let body = read_v1("sealed/xwing-one-recipient.cbor");
    assert!(check_envelope(&d, &body).is_ok());
    let mut small = d.clone();
    small.limits.message = body.len() as u64 - 1;
    assert_eq!(check_envelope(&small, &body), Err(ErrorCode::TooLarge));
    small.limits.message = body.len() as u64;
    assert!(check_envelope(&small, &body).is_ok());
}

#[test]
fn read_decision_never_opens_a_bad_layout_by_name() {
    // A file whose bytes are not an envelope at all is left, whatever its
    // name says.
    let id = "a".repeat(52);
    for bytes in [
        &b""[..],
        b"\x80",
        b"-----BEGIN NIGHTSIDE MESSAGE-----",
        b"\xa0",
    ] {
        assert_eq!(
            read_decision(&id, bytes, false),
            nightside_carriers::folder::Decision::Leave
        );
    }
}
