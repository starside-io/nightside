// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Checks nightside-core against the wire version 1 test vectors in
//! test-vectors/v1, byte for byte.
//!
//! Every vector is listed once below and embedded with `include_bytes!`.
//! `table_matches_tree` fails if this list differs from the files on disk
//! or from the entries in index.json.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use nightside_core::{Descriptor, Envelope, Error, Header, Manifest, UnsignedDescriptor};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Object {
    Descriptor,
    UnsignedDescriptor,
    DescriptorToSign,
    Header,
    Manifest,
    Envelope,
}

impl Object {
    /// The `object` value index.json uses.
    fn index_name(self) -> &'static str {
        match self {
            Self::Descriptor => "descriptor",
            Self::UnsignedDescriptor => "unsigned-descriptor",
            Self::DescriptorToSign => "descriptor-to-sign",
            Self::Header => "header",
            Self::Manifest => "manifest",
            Self::Envelope => "envelope",
        }
    }
}

struct Vector {
    name: &'static str,
    object: Object,
    bytes: &'static [u8],
}

macro_rules! vectors {
    ($dir:literal; $($name:literal => $object:ident,)*) => {
        &[$(Vector {
            name: $name,
            object: Object::$object,
            bytes: include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/v1/",
                $dir,
                "/",
                $name,
                ".cbor"
            )),
        },)*]
    };
}

const VALID: &[Vector] = vectors!("valid";
    "descriptor-all-carrier-kinds" => Descriptor,
    "descriptor-all-profiles" => Descriptor,
    "descriptor-archive" => Descriptor,
    "descriptor-kid-lengths" => Descriptor,
    "descriptor-limits-boundaries" => Descriptor,
    "descriptor-maximal" => Descriptor,
    "descriptor-minimal" => Descriptor,
    "descriptor-schema-example" => Descriptor,
    "descriptor-to-sign-maximal" => DescriptorToSign,
    "descriptor-to-sign-minimal" => DescriptorToSign,
    "descriptor-xwing-first" => Descriptor,
    "envelope-maximal" => Envelope,
    "envelope-minimal" => Envelope,
    "envelope-multi-part" => Envelope,
    "envelope-schema-example" => Envelope,
    "header-byte-lengths" => Header,
    "header-empty-sizes" => Header,
    "header-invite-gate" => Header,
    "header-kid-lengths" => Header,
    "header-kids-shared-prefix" => Header,
    "header-maximal" => Header,
    "header-minimal" => Header,
    "header-no-receipt" => Header,
    "header-schema-example" => Header,
    "header-sealed-edge" => Header,
    "header-size-boundaries" => Header,
    "manifest-all-part-kinds" => Manifest,
    "manifest-from" => Manifest,
    "manifest-maximal" => Manifest,
    "manifest-minimal" => Manifest,
    "manifest-non-ascii" => Manifest,
    "manifest-reply-mlkem1024-p384" => Manifest,
    "manifest-reply-xwing" => Manifest,
    "manifest-schema-example" => Manifest,
    "manifest-size-boundaries" => Manifest,
    "manifest-text-lengths" => Manifest,
    "manifest-zero-parts" => Manifest,
    "unsigned-descriptor-maximal" => UnsignedDescriptor,
    "unsigned-descriptor-minimal" => UnsignedDescriptor,
);

const INVALID: &[Vector] = vectors!("invalid";
    "descriptor-archive-false" => Descriptor,
    "descriptor-carrier-missing-addrs" => Descriptor,
    "descriptor-carrier-unknown-key" => Descriptor,
    "descriptor-duplicate-kid" => Descriptor,
    "descriptor-empty-accepts" => Descriptor,
    "descriptor-empty-carrier-addrs" => Descriptor,
    "descriptor-empty-carriers" => Descriptor,
    "descriptor-empty-owner" => Descriptor,
    "descriptor-empty-profiles" => Descriptor,
    "descriptor-empty-recipient-keys" => Descriptor,
    "descriptor-empty-recipients" => Descriptor,
    "descriptor-empty-sig" => Descriptor,
    "descriptor-empty-suites" => Descriptor,
    "descriptor-form-31" => Descriptor,
    "descriptor-form-33" => Descriptor,
    "descriptor-kid-0" => Descriptor,
    "descriptor-kid-17" => Descriptor,
    "descriptor-limits-missing-message" => Descriptor,
    "descriptor-limits-unknown-key" => Descriptor,
    "descriptor-missing-sig" => Descriptor,
    "descriptor-profile-rules-unknown-key" => Descriptor,
    "descriptor-recipient-missing-keys" => Descriptor,
    "descriptor-recipient-unknown-key" => Descriptor,
    "descriptor-recipient-unknown-suite" => Descriptor,
    "descriptor-sig-extra-alg" => Descriptor,
    "descriptor-sig-missing-mldsa87" => Descriptor,
    "descriptor-unknown-carrier-kind" => Descriptor,
    "descriptor-unknown-key" => Descriptor,
    "descriptor-unknown-profile" => Descriptor,
    "descriptor-unknown-suite" => Descriptor,
    "descriptor-wrong-v" => Descriptor,
    "envelope-empty-part-chunks" => Envelope,
    "envelope-header-unknown-key" => Envelope,
    "envelope-header-wrong-v" => Envelope,
    "envelope-no-parts" => Envelope,
    "envelope-trailing-bytes" => Envelope,
    "header-duplicate-key" => Header,
    "header-duplicate-kid" => Header,
    "header-empty-wraps" => Header,
    "header-false" => Header,
    "header-float" => Header,
    "header-gate-extra-element" => Header,
    "header-gate-missing-element" => Header,
    "header-indefinite-length" => Header,
    "header-kid-0" => Header,
    "header-kid-17" => Header,
    "header-missing-sizes" => Header,
    "header-missing-v" => Header,
    "header-non-shortest-integer" => Header,
    "header-non-shortest-length" => Header,
    "header-null" => Header,
    "header-tag" => Header,
    "header-trailing-bytes" => Header,
    "header-truncated" => Header,
    "header-undefined" => Header,
    "header-unknown-gate-kind" => Header,
    "header-unknown-key" => Header,
    "header-unknown-profile" => Header,
    "header-unknown-sealing-mode" => Header,
    "header-unknown-suite" => Header,
    "header-unsorted-keys" => Header,
    "header-wrap-missing-enc" => Header,
    "header-wrap-unknown-key" => Header,
    "header-wrong-v" => Header,
    "manifest-body-0" => Manifest,
    "manifest-invalid-utf8" => Manifest,
    "manifest-missing-parts" => Manifest,
    "manifest-missing-type" => Manifest,
    "manifest-part-missing-sha256" => Manifest,
    "manifest-part-unknown-key" => Manifest,
    "manifest-reply-missing-key" => Manifest,
    "manifest-reply-unknown-key" => Manifest,
    "manifest-reply-unknown-suite" => Manifest,
    "manifest-sha256-31" => Manifest,
    "manifest-sha256-33" => Manifest,
    "manifest-unknown-key" => Manifest,
    "manifest-unknown-part-kind" => Manifest,
    "unsigned-descriptor-duplicate-kid" => UnsignedDescriptor,
    "unsigned-descriptor-missing-limits" => UnsignedDescriptor,
    "unsigned-descriptor-owner-missing-mldsa87" => UnsignedDescriptor,
    "unsigned-descriptor-owner-unknown-alg" => UnsignedDescriptor,
    "unsigned-descriptor-unknown-key" => UnsignedDescriptor,
    "unsigned-descriptor-with-sig" => UnsignedDescriptor,
    "unsigned-descriptor-wrong-v" => UnsignedDescriptor,
);

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

fn find(name: &str) -> Option<&'static Vector> {
    VALID.iter().find(|v| v.name == name)
}

/// Decodes `bytes` as `object` and re-encodes it. A descriptor-to-sign is
/// never decoded on its own, so it has no decoder here.
fn round_trip(object: Object, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    match object {
        Object::Descriptor => Descriptor::decode(bytes)?.encode(),
        Object::UnsignedDescriptor => UnsignedDescriptor::decode(bytes)?.encode(),
        Object::Header => Header::decode(bytes)?.encode(),
        Object::Manifest => Manifest::decode(bytes)?.encode(),
        Object::Envelope => Envelope::decode(bytes)?.encode(),
        Object::DescriptorToSign => panic!("a descriptor-to-sign vector is not decoded"),
    }
}

#[test]
fn valid_vectors_round_trip() {
    let mut failures = Vec::new();
    for v in VALID
        .iter()
        .filter(|v| v.object != Object::DescriptorToSign)
    {
        match round_trip(v.object, v.bytes) {
            Ok(bytes) if bytes == v.bytes => {}
            Ok(_) => failures.push(format!("{}: re-encoded bytes differ", v.name)),
            Err(e) => failures.push(format!("{}: decode failed: {e:?}", v.name)),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn descriptor_to_sign_vectors_match_signing_bytes() {
    let mut checked = 0;
    for v in VALID
        .iter()
        .filter(|v| v.object == Object::DescriptorToSign)
    {
        let suffix = v.name.strip_prefix("descriptor-to-sign-").unwrap();
        let unsigned = find(&format!("unsigned-descriptor-{suffix}"))
            .unwrap_or_else(|| panic!("{}: no matching unsigned-descriptor vector", v.name));
        let signing = UnsignedDescriptor::decode(unsigned.bytes)
            .unwrap()
            .signing_bytes()
            .unwrap();
        assert_eq!(signing, v.bytes, "{}", v.name);
        // A signed descriptor with the same suffix signs the same bytes.
        if let Some(signed) = find(&format!("descriptor-{suffix}")) {
            let signing = Descriptor::decode(signed.bytes)
                .unwrap()
                .signing_bytes()
                .unwrap();
            assert_eq!(signing, v.bytes, "{} via {}", v.name, signed.name);
        }
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn invalid_vectors_are_rejected() {
    let accepted: Vec<_> = INVALID
        .iter()
        .filter(|v| round_trip(v.object, v.bytes).is_ok())
        .map(|v| v.name)
        .collect();
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}

fn dir_entries(path: PathBuf) -> BTreeSet<String> {
    fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn table_matches_tree() {
    let dir = vectors_dir();
    // sealed/ holds the sealed vectors, checked by tests/sealed_vectors.rs,
    // signed/ the signed descriptors, checked by tests/signed_vectors.rs,
    // and http/ the HTTP carrier vectors, checked by nightside-carriers'
    // tests/http_vectors.rs. receipt/ and reply/ are checked by
    // tests/receipt_vectors.rs, discovery/ by nightside-discovery's
    // tests/vectors.rs. file/, qr/, dns/ and folder/ are the 0.5 carrier
    // vectors, each checked by its own test in nightside-carriers.
    let top: BTreeSet<String> = [
        "armor",
        "discovery",
        "dns",
        "file",
        "folder",
        "generate.py",
        "http",
        "index.json",
        "invalid",
        "qr",
        "receipt",
        "reply",
        "sealed",
        "signed",
        "valid",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(dir_entries(dir.clone()), top);

    let valid: BTreeSet<String> = VALID
        .iter()
        .flat_map(|v| [format!("{}.cbor", v.name), format!("{}.diag", v.name)])
        .collect();
    assert_eq!(valid.len(), VALID.len() * 2, "duplicate valid name");
    assert_eq!(dir_entries(dir.join("valid")), valid);

    let invalid: BTreeSet<String> = INVALID.iter().map(|v| format!("{}.cbor", v.name)).collect();
    assert_eq!(invalid.len(), INVALID.len(), "duplicate invalid name");
    assert_eq!(dir_entries(dir.join("invalid")), invalid);

    // generate.py writes index.json with one entry per line and a fixed key
    // order, so a substring search finds each entry exactly once.
    let index = fs::read_to_string(dir.join("index.json")).unwrap();
    for (kind, list) in [("valid", VALID), ("invalid", INVALID)] {
        for v in list {
            let entry = format!(
                r#"{{"name": "{}", "object": "{}", "file": "{kind}/{}.cbor", "#,
                v.name,
                v.object.index_name(),
                v.name
            );
            assert_eq!(index.matches(&entry).count(), 1, "index.json: {}", v.name);
        }
    }
    assert_eq!(
        index.matches(r#"{"name": "#).count(),
        VALID.len() + INVALID.len(),
        "index.json lists vectors this table does not"
    );
}
