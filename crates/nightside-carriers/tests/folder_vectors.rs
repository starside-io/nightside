// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Checks test-vectors/v1/folder/: every file is regenerated in memory and
//! compared byte for byte, and every expectation in it (names, classes,
//! reader decisions, the clock rules, the sender's write and the
//! descriptor verdicts) is checked against `nightside_carriers::folder`.

#![cfg(all(feature = "folder", feature = "drop"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use nightside_carriers::folder::{
    self, Class, Decision, DescriptorRefusal, EntryKind, check_descriptor, classify, is_stale,
    message_name, random_chars, read_decision, start_of_hour, temp_name,
};
use nightside_core::{Fingerprint, base32};

#[path = "support/folder.rs"]
mod support;

use support::{id_of, read_v1, sealed};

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

#[test]
fn files_match_definitions() {
    let dir = support::folder_dir();
    let files = support::all_files();
    let mut on_disk = BTreeSet::new();
    walk(&dir, "", &mut on_disk);
    let wanted: BTreeSet<String> = files.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(on_disk, wanted, "run the folder-vectors example");
    for (name, bytes) in files {
        assert_eq!(fs::read(dir.join(&name)).unwrap(), bytes, "{name}");
    }
}

#[test]
fn sealed_list_is_the_index() {
    let index = String::from_utf8(read_v1("sealed/index.json")).unwrap();
    let valid = &index[index.find("\"valid\"").unwrap()..index.find("\"invalid\"").unwrap()];
    let listed: Vec<&str> = valid
        .split("\"file\": \"")
        .skip(1)
        .map(|s| s.split(".cbor").next().unwrap())
        .collect();
    assert_eq!(listed, support::SEALED);
}

#[test]
fn names_of_every_sealed_vector() {
    for name in support::SEALED {
        let bytes = read_v1(&sealed(name));
        let id = id_of(&bytes);
        let text = base32::encode(&id);
        assert_eq!(message_name(&id), format!("{text}.nightside"), "{name}");
        // The name is the id of the header bytes and nothing else: any
        // reader of these bytes under it opens.
        assert_eq!(
            read_decision(&text, &bytes, false),
            Decision::Open,
            "{name}"
        );
    }
    // xwing-three-chunk-part, defined by rule in sealed/index.json.
    let bytes = support::streamed_envelope();
    let id = id_of(bytes);
    let text = base32::encode(&id);
    let index = String::from_utf8(read_v1("sealed/index.json")).unwrap();
    let streamed = &index[index.find("\"streamed\"").unwrap()..index.find("\"valid\"").unwrap()];
    let want: String = id.iter().map(|b| format!("{b:02x}")).collect();
    assert!(streamed.contains(&format!("\"envelope_id\": \"{want}\"")));
    assert_eq!(message_name(&id), format!("{text}.nightside"));
    assert_eq!(read_decision(&text, bytes, false), Decision::Open);
    for (env, random, name) in support::temp_names() {
        let id = id_of(&read_v1(&sealed(env)));
        let bytes: [u8; 5] = (0..5)
            .map(|i| u8::from_str_radix(&random[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let r = random_chars(&bytes);
        assert_eq!(temp_name(&id, &r).as_deref(), Some(name.as_str()));
    }
}

fn kind(text: &str) -> EntryKind {
    match text {
        "file" => EntryKind::File,
        "directory" => EntryKind::Directory,
        _ => EntryKind::Other,
    }
}

fn class_name(class: Class<'_>) -> &'static str {
    match class {
        Class::Message { .. } => "message",
        Class::Temporary { .. } => "temporary",
        Class::Descriptor => "descriptor",
        Class::Ignored => "ignored",
    }
}

#[test]
fn classes() {
    for (name, k, class) in support::names() {
        assert_eq!(class_name(classify(&name, kind(k))), class, "{name} ({k})");
    }
}

#[test]
fn listings() {
    for listing in support::listings() {
        let held: BTreeSet<&str> = listing.held.iter().map(String::as_str).collect();
        for e in &listing.entries {
            let class = classify(&e.name, kind(e.kind));
            assert_eq!(class_name(class), e.class, "{}", e.name);
            let now = 1_796_637_642u64;
            let modified = now - e.age;
            match class {
                Class::Message { id } => {
                    let bytes = read_v1(e.contents.as_deref().unwrap());
                    let decision = read_decision(id, &bytes, held.contains(id));
                    let name = match decision {
                        Decision::Skip => "skip",
                        Decision::Leave => "leave",
                        Decision::Report { found } => {
                            assert_eq!(found, id_of(&bytes));
                            "report"
                        }
                        Decision::Open => "open",
                    };
                    assert_eq!(name, e.decision, "{}", e.name);
                    assert_eq!(decision.removes(), e.removed, "{}", e.name);
                    let reported = matches!(decision, Decision::Report { .. })
                        || (decision == Decision::Leave && is_stale(modified, now));
                    assert_eq!(reported, e.reported, "{}", e.name);
                }
                Class::Temporary { .. } => {
                    let remove = is_stale(modified, now);
                    assert_eq!(if remove { "remove" } else { "keep" }, e.decision);
                    assert_eq!(remove, e.removed, "{}", e.name);
                }
                Class::Descriptor | Class::Ignored => {
                    assert_eq!(e.decision, "none");
                    assert!(!e.removed && !e.reported, "{}", e.name);
                }
            }
        }
    }
}

#[test]
fn clock() {
    for (modified, now, stale) in support::STALE {
        assert_eq!(is_stale(modified, now), stale, "{modified} {now}");
    }
    for (now, start) in support::HOURS {
        assert_eq!(start_of_hour(now), start);
        assert_eq!(start % folder::HOUR, 0);
    }
}

#[test]
fn writes() {
    for (env, present, write) in support::writes() {
        // F3 step 2: the only input is whether the name exists.
        assert_eq!(!present, write, "{env}");
        let id = id_of(&read_v1(&sealed(env)));
        assert!(message_name(&id).ends_with(".nightside"));
    }
}

#[test]
fn descriptors() {
    for case in support::descriptors() {
        let bytes = read_v1(case.file);
        let pinned = case
            .pinned
            .as_deref()
            .map(|p| Fingerprint::from_base32(p).unwrap());
        let got = check_descriptor(&bytes, pinned.as_ref());
        match (case.result, case.reason, got) {
            ("accept", None, Ok(_)) => {}
            ("refuse", Some("signature"), Err(DescriptorRefusal::Signature(_))) => {}
            ("refuse", Some("fingerprint"), Err(DescriptorRefusal::Fingerprint { found })) => {
                assert_eq!(found.to_base32(), support::fingerprint(case.file));
            }
            (result, reason, got) => panic!("{}: {result} {reason:?}, got {got:?}", case.name),
        }
    }
}
