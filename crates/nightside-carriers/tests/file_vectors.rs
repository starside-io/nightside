// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Checks test-vectors/v1/file/ (spec/carriers/file.md, "Test vectors"):
//! every file is regenerated in memory and compared byte for byte, and
//! every vector gives its listed result through `nightside_carriers::file`.
//! The E5 vector is opened chunk by chunk with the streaming opener of
//! nightside-core and compared with the same envelope opened whole.

#![cfg(all(feature = "file", feature = "drop", feature = "client"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use nightside_carriers::file::{
    Expected, FileError, FileKind, Form, HeldIds, check_descriptor_file, expect, message_file_name,
    read_descriptor, read_message,
};
use nightside_core::{
    EnvelopeHead, Fingerprint, Kid, PartNo, PrivateKey, RecipientKey, SuiteId, open, open_head,
};

#[path = "support/file.rs"]
mod support;

use support::{COMPACT_CAP, KindExpect, read_v1, v1_dir};

fn walk(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            walk(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The first string value of `"key": "..."` in a sidecar. Not a JSON
/// parser: the sidecars hold hex and plain text only.
fn sidecar_field(text: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).unwrap_or_else(|| panic!("no {key}")) + needle.len();
    let len = text[start..].find('"').unwrap();
    text[start..start + len].to_owned()
}

#[test]
fn every_file_matches_the_generator() {
    let dir = v1_dir().join("file");
    let files = support::all_files();
    let mut on_disk = BTreeSet::new();
    walk(&dir, "", &mut on_disk);
    let wanted: BTreeSet<String> = files.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(on_disk, wanted, "files in test-vectors/v1/file/");
    for (name, bytes) in files {
        assert_eq!(fs::read(dir.join(&name)).unwrap(), bytes, "{name}");
    }
}

#[test]
fn kinds() {
    let v = support::vectors();
    assert_eq!(v.kinds.len(), 10);
    for k in &v.kinds {
        let file = read_v1(&k.file);
        let kind = FileKind::of(&file);
        assert_eq!(kind.name(), k.kind, "{}", k.name);
        match &k.expect {
            KindExpect::Envelope { form, envelope } => {
                let m = read_message(&file, COMPACT_CAP).unwrap();
                assert_eq!(m.form().name(), *form, "{}", k.name);
                assert_eq!(m.envelope_bytes(), read_v1(envelope), "{}", k.name);
                assert!(read_descriptor(&file).is_err(), "{}", k.name);
            }
            KindExpect::Descriptor { descriptor } => {
                assert_eq!(read_descriptor(&file).unwrap(), read_v1(descriptor));
                assert!(matches!(
                    read_message(&file, COMPACT_CAP),
                    Err(FileError::WrongKind { .. })
                ));
            }
            KindExpect::Invalid => {
                assert_eq!(kind, FileKind::Armor, "{}", k.name);
                let e = read_message(&file, COMPACT_CAP).unwrap_err();
                assert_eq!(e.name(), "invalid", "{}", k.name);
            }
        }
    }
}

#[test]
fn expected_kinds_are_refused() {
    for e in support::vectors().expected {
        let file = read_v1(e.file);
        let expected = match e.expected {
            "message" => Expected::Message,
            _ => Expected::Descriptor,
        };
        let err = expect(&file, expected).unwrap_err();
        let FileError::WrongKind { found, .. } = err else {
            panic!("{}: {err:?}", e.name);
        };
        assert_eq!(found.name(), e.found, "{}", e.name);
        // The message names what was found.
        assert!(err.to_string().contains(found.describe()), "{err}");
        if expected == Expected::Message {
            assert_eq!(read_message(&file, COMPACT_CAP).unwrap_err(), err);
        } else {
            assert_eq!(read_descriptor(&file).unwrap_err(), err);
            assert_eq!(check_descriptor_file(&file, None).unwrap_err(), err);
        }
    }
}

#[test]
fn names_match_the_sealed_sidecars() {
    let v = support::vectors();
    // The 8 stored valid vectors and xwing-three-chunk-part.
    assert_eq!(v.names.len(), 9);
    for n in &v.names {
        let sidecar = if n.envelope == support::streamed::REF {
            // Its entry in sealed/index.json, `streamed`, holds what a
            // sidecar holds.
            let index = fs::read_to_string(v1_dir().join("sealed/index.json")).unwrap();
            index[index.find("\"streamed\"").unwrap()..index.find("\"valid\"").unwrap()].to_owned()
        } else {
            fs::read_to_string(v1_dir().join(n.envelope.replace(".cbor", ".json"))).unwrap()
        };
        let id: [u8; 32] = unhex(&sidecar_field(&sidecar, "envelope_id"))
            .try_into()
            .unwrap();
        assert_eq!(message_file_name(&id), n.file_name, "{}", n.name);
        let bytes = n.bytes();
        let m = read_message(&bytes, u64::MAX).unwrap();
        assert_eq!(m.id().unwrap().as_bytes(), &id);
        assert_eq!(m.file_name().unwrap(), n.file_name);
        // The same name for the armored copy of the envelope.
        if bytes.len() <= 262_144 {
            let armored = nightside_armor::armor(&bytes).unwrap();
            let a = read_message(armored.as_bytes(), u64::MAX).unwrap();
            assert_eq!(a.form(), Form::Armored);
            assert_eq!(a.file_name().unwrap(), n.file_name);
        }
    }
}

#[test]
fn a_large_envelope_opens_the_same_chunk_by_chunk_and_whole() {
    for s in support::vectors().streaming {
        let bytes = read_v1(s.file);
        let sidecar = fs::read_to_string(v1_dir().join(s.sidecar)).unwrap();
        let m = read_message(&bytes, u64::MAX).unwrap();
        let envelope = m.envelope().unwrap();
        let chunks: Vec<usize> = envelope.parts().iter().map(Vec::len).collect();
        assert_eq!(chunks, s.chunks);

        let key = PrivateKey::from_bytes(
            SuiteId::XWing,
            &unhex(&sidecar_field(&sidecar, "private_key")),
        )
        .unwrap();
        let keys = [RecipientKey {
            kid: Kid::new(&unhex(&sidecar_field(&sidecar, "kid"))).unwrap(),
            private_key: &key,
        }];

        // Whole.
        let whole = open(m.envelope_bytes(), &keys)
            .unwrap()
            .open_all_parts()
            .unwrap();

        // Chunk by chunk, in file order: the head, then each part's chunks
        // one at a time.
        let head =
            EnvelopeHead::from_header_bytes(m.header_bytes(), envelope.parts()[0].clone()).unwrap();
        let opened = open_head(&head, &keys).unwrap();
        assert_eq!(opened.envelope_id(), &m.id().unwrap());
        let mut streamed = Vec::new();
        for (i, part) in envelope.parts().iter().enumerate().skip(1) {
            let mut opener = opened.part(PartNo::new(i as u64).unwrap()).unwrap();
            let mut plaintext = Vec::new();
            for chunk in part {
                plaintext.extend_from_slice(opener.open_chunk(chunk).unwrap().provisional_bytes());
            }
            let accepted = opener.finish().unwrap();
            assert_eq!(accepted.size(), plaintext.len() as u64);
            streamed.push(plaintext);
        }
        assert_eq!(streamed, whole, "{}", s.name);
        // And as the sidecar says: byte j of part 1 is j mod 251.
        let expected: Vec<u8> = (0..whole[0].len()).map(|j| (j % 251) as u8).collect();
        assert_eq!(whole[0], expected);
    }
}

#[test]
fn messages_are_read_through_the_reader_steps() {
    for v in support::vectors().messages {
        let mut held = HeldIds::new();
        let got: Vec<String> = v
            .files
            .iter()
            .map(|f| {
                let bytes = read_v1(f);
                match read_message(&bytes, u64::MAX) {
                    Err(e) => e.name().to_owned(),
                    Ok(m) => match held.take(m.id().unwrap().as_bytes()) {
                        Ok(()) => "opened".to_owned(),
                        Err(e) => e.name().to_owned(),
                    },
                }
            })
            .collect();
        assert_eq!(got, v.expect, "{}", v.name);
    }
}

#[test]
fn descriptor_files() {
    for d in support::vectors().descriptors {
        let file = read_v1(d.file);
        let pinned = d
            .pinned
            .as_deref()
            .map(|t| Fingerprint::from_base32(t).unwrap());
        match check_descriptor_file(&file, pinned.as_ref()) {
            Ok(checked) => {
                assert_eq!(d.expect, "valid", "{}", d.name);
                assert_eq!(
                    Some(checked.fingerprint.to_base32()),
                    d.fingerprint,
                    "{}",
                    d.name
                );
                assert_eq!(checked.pinned, pinned.is_some());
            }
            Err(e) => assert_eq!(e.name(), d.expect, "{}: {e}", d.name),
        }
    }
    // The fingerprint matches the signed vector's sidecar.
    let sidecar = fs::read_to_string(v1_dir().join("signed/minimal.json")).unwrap();
    let checked = check_descriptor_file(&read_v1("signed/minimal.cbor"), None).unwrap();
    assert_eq!(
        checked.fingerprint.to_base32(),
        sidecar_field(&sidecar, "fingerprint_base32")
    );
}

#[test]
fn a_binary_file_over_the_cap_is_too_large() {
    let bytes = read_v1("sealed/xwing-one-recipient.cbor");
    let len = bytes.len() as u64;
    assert!(read_message(&bytes, len).is_ok());
    assert_eq!(
        read_message(&bytes, len - 1).unwrap_err().name(),
        "too-large"
    );
    let armored = read_v1("armor/encode/xwing-one-recipient.txt");
    assert_eq!(
        read_message(&armored, len - 1).unwrap_err().name(),
        "too-large"
    );
}
