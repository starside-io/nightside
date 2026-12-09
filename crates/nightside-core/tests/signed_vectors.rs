// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Checks test-vectors/v1/signed/: every valid descriptor decodes,
//! re-encodes to the identical bytes, verifies, and has the fingerprint
//! and signed bytes its JSON gives; every invalid one fails with the error
//! index.json names. Under `open`, every file is also regenerated in
//! memory and compared byte for byte, and each valid descriptor is signed
//! again from the seeds and entropy in its JSON.

#![cfg(any(feature = "seal", feature = "open"))]

use std::fs;
use std::path::PathBuf;

use nightside_core::{Descriptor, Error, Fingerprint, SigAlg};

#[path = "support/signed.rs"]
mod signed;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1/signed")
}

fn read_json(name: &str) -> String {
    fs::read_to_string(dir().join(format!("{name}.json"))).unwrap()
}

#[test]
fn valid_vectors_verify() {
    for def in signed::valid_defs() {
        let bytes = fs::read(dir().join(format!("{}.cbor", def.name))).unwrap();
        let json = read_json(def.name);
        let d = Descriptor::decode(&bytes).unwrap();
        assert_eq!(d.encode().unwrap(), bytes, "{}", def.name);
        assert_eq!(d.verify(), Ok(()), "{}", def.name);
        assert_eq!(
            signed::hex(&d.signing_bytes().unwrap()),
            signed::json_field(&json, "signing_bytes"),
            "{}",
            def.name
        );
        let fp = d.fingerprint().unwrap();
        assert_eq!(signed::hex(&fp.0), signed::json_field(&json, "fingerprint"));
        let text = signed::json_field(&json, "fingerprint_base32");
        assert_eq!(text.len(), 52);
        assert_eq!(fp.to_base32(), text);
        assert_eq!(Fingerprint::from_base32(text), Ok(fp));
        // The fingerprint is SHA-256 of the owner-key map exactly as it
        // sits inside the descriptor bytes.
        let owner_cbor = signed::unhex(signed::json_field(&json, "owner_key_cbor"));
        assert_eq!(fp.0, signed::sha256(&owner_cbor));
        assert!(bytes.windows(owner_cbor.len()).any(|w| w == owner_cbor));
    }
}

#[test]
fn invalid_vectors_fail() {
    let mut accepted = Vec::new();
    for d in signed::invalid_defs() {
        let bytes = fs::read(dir().join(format!("invalid/{}.cbor", d.name))).unwrap();
        match Descriptor::decode(&bytes).and_then(|desc| desc.verify()) {
            Ok(()) => accepted.push(d.name),
            Err(e) => assert_eq!(e, d.expect, "{}", d.name),
        }
        // Signature defects still decode: verify is what rejects them.
        if !matches!(d.expect, Error::AlgorithmSet | Error::ArchiveNotAllowed) {
            assert!(Descriptor::decode(&bytes).is_ok(), "{}", d.name);
        }
    }
    assert!(accepted.is_empty(), "accepted: {accepted:?}");
}

/// Each invalid vector differs from its base in the one place its reason
/// names; the body change is exactly one byte.
#[test]
fn body_change_is_one_byte() {
    let base = fs::read(dir().join("minimal.cbor")).unwrap();
    let changed = fs::read(dir().join("invalid/body-byte-changed.cbor")).unwrap();
    assert_eq!(base.len(), changed.len());
    let differ = base.iter().zip(&changed).filter(|(a, b)| a != b).count();
    assert_eq!(differ, 1);
}

/// The archive vectors are `minimal` with only its profiles entry changed,
/// and both signatures verify over that body: the one fault is archive
/// on a profile other than tip.
#[test]
fn archive_vectors_are_correctly_signed() {
    let base = fs::read(dir().join("minimal.cbor")).unwrap();
    let owner = Descriptor::decode(&base).unwrap().owner;
    let ed_key: [u8; 32] = owner
        .get(SigAlg::Ed25519)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let ml_key: [u8; 2_592] = owner
        .get(SigAlg::MlDsa87)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    // The sig entry: key 10, a two-entry map, -19 with a 64-byte bstr and
    // -50 with a 4,627-byte bstr.
    let sig_len = 1 + 1 + (1 + 2 + 64) + (2 + 3 + 4_627);
    let unsigned_of = |bytes: &[u8]| {
        let body = bytes.len() - sig_len;
        assert_eq!(bytes[body], 0x0a);
        let mut unsigned = vec![bytes[0] - 1];
        unsigned.extend_from_slice(&bytes[1..body]);
        (unsigned, bytes[body + 1..].to_vec())
    };
    let (base_unsigned, _) = unsigned_of(&base);
    for (name, profiles) in [
        ("archive-on-file", signed::ARCHIVE_ON_FILE_PROFILES),
        ("archive-on-secret", signed::ARCHIVE_ON_SECRET_PROFILES),
    ] {
        let bytes = fs::read(dir().join(format!("invalid/{name}.cbor"))).unwrap();
        assert_eq!(Descriptor::decode(&bytes), Err(Error::ArchiveNotAllowed));
        let (unsigned, sig) = unsigned_of(&bytes);
        // Only the profiles entry differs from minimal.
        let (from, to) = (
            signed::unhex(signed::MINIMAL_PROFILES),
            signed::unhex(profiles),
        );
        assert!(base_unsigned.ends_with(&from), "{name}");
        assert!(unsigned.ends_with(&to), "{name}");
        assert_eq!(
            base_unsigned[..base_unsigned.len() - from.len()],
            unsigned[..unsigned.len() - to.len()],
            "{name}"
        );
        // Both signatures verify over ["nightside descriptor", unsigned].
        let mut message = vec![0x82, 0x74];
        message.extend_from_slice(nightside_core::DESCRIPTOR_CONTEXT.as_bytes());
        message.extend_from_slice(&unsigned);
        assert_eq!(&sig[..4], [0xa2, 0x32, 0x58, 0x40]);
        let ed_sig: [u8; 64] = sig[4..68].try_into().unwrap();
        assert_eq!(&sig[68..73], [0x38, 0x31, 0x59, 0x12, 0x13]);
        let ml_sig: [u8; 4_627] = sig[73..].try_into().unwrap();
        libcrux_ed25519::verify(&message, &ed_key, &ed_sig).unwrap();
        libcrux_ml_dsa::ml_dsa_87::verify(
            &libcrux_ml_dsa::ml_dsa_87::MLDSA87VerificationKey::new(ml_key),
            &message,
            b"",
            &libcrux_ml_dsa::ml_dsa_87::MLDSA87Signature::new(ml_sig),
        )
        .unwrap();
    }
}

#[test]
fn index_matches_definitions() {
    let index = fs::read_to_string(dir().join("index.json")).unwrap();
    assert_eq!(index, signed::index_json());
}

#[cfg(feature = "open")]
mod regenerate {
    use std::collections::BTreeSet;
    use std::path::Path;

    use nightside_core::{Entropy, OwnerPrivateKey};

    use super::*;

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

    /// The files on disk are exactly the ones the definitions give, byte
    /// for byte.
    #[test]
    fn files_match_definitions() {
        let files = signed::all_files();
        let expected: BTreeSet<String> = files.iter().map(|(n, _)| n.clone()).collect();
        let mut on_disk = BTreeSet::new();
        walk(&dir(), "", &mut on_disk);
        assert_eq!(on_disk, expected, "signed/ differs from the definitions");
        let mut differ = Vec::new();
        for (name, bytes) in &files {
            if fs::read(dir().join(name)).unwrap() != *bytes {
                differ.push(name.clone());
            }
        }
        assert!(differ.is_empty(), "regenerated bytes differ: {differ:#?}");
        assert_eq!(
            files.len(),
            2 * signed::valid_defs().len() + signed::invalid_defs().len() + 1
        );
    }

    /// Signing the decoded descriptor again with the seeds and entropy of
    /// its JSON reproduces the file exactly.
    #[test]
    fn resign_from_json_seeds() {
        for def in signed::valid_defs() {
            let bytes = fs::read(dir().join(format!("{}.cbor", def.name))).unwrap();
            let json = read_json(def.name);
            let key = OwnerPrivateKey::from_bytes(
                &signed::unhex(signed::json_field(&json, "owner_ed25519_seed")),
                &signed::unhex(signed::json_field(&json, "owner_ml_dsa_87_seed")),
            )
            .unwrap();
            let entropy: [u8; 32] = signed::unhex(signed::json_field(&json, "sign_entropy"))
                .try_into()
                .unwrap();
            let rnd = signed::json_field(&json, "ml_dsa_87_rnd");
            assert_eq!(signed::hex(&signed::first_draw(entropy)), rnd);
            let unsigned = Descriptor::decode(&bytes).unwrap().unsigned();
            let again = unsigned
                .clone()
                .sign(&key, Entropy::new(entropy))
                .unwrap()
                .encode()
                .unwrap();
            assert_eq!(again, bytes, "{}", def.name);
            // The signatures follow from the seeds and rnd alone, straight
            // through libcrux.
            let message = unsigned.signing_bytes().unwrap();
            let (ed, ml) =
                signed::raw_sign(&key, &message, b"", signed::unhex(rnd).try_into().unwrap());
            let d = Descriptor::decode(&bytes).unwrap();
            assert_eq!(d.sig.get(nightside_core::SigAlg::Ed25519), Some(&ed));
            assert_eq!(d.sig.get(nightside_core::SigAlg::MlDsa87), Some(&ml));
            // The owner entropy gives the same seeds.
            let owner_entropy: [u8; 32] = signed::unhex(signed::json_field(&json, "owner_entropy"))
                .try_into()
                .unwrap();
            let pair = nightside_core::generate_owner_keys(Entropy::new(owner_entropy)).unwrap();
            assert_eq!(pair.private.ed25519_bytes(), key.ed25519_bytes());
            assert_eq!(pair.private.ml_dsa_87_bytes(), key.ml_dsa_87_bytes());
            assert_eq!(pair.public, d.owner);
        }
    }

    /// Signing refuses a private key whose public key is not `owner`.
    #[test]
    fn sign_refuses_other_owner() {
        let def = signed::valid_defs()[0];
        let bytes = fs::read(dir().join(format!("{}.cbor", def.name))).unwrap();
        let unsigned = Descriptor::decode(&bytes).unwrap().unsigned();
        let other = nightside_core::generate_owner_keys(Entropy::new([0x42; 32])).unwrap();
        assert_eq!(
            unsigned.sign(&other.private, Entropy::new([1; 32])),
            Err(Error::OwnerKeyMismatch)
        );
    }

    /// Signing refuses a descriptor with archive on a profile other than
    /// tip, even with the right owner key.
    #[test]
    fn sign_refuses_archive_off_tip() {
        let json = read_json("minimal");
        let key = OwnerPrivateKey::from_bytes(
            &signed::unhex(signed::json_field(&json, "owner_ed25519_seed")),
            &signed::unhex(signed::json_field(&json, "owner_ml_dsa_87_seed")),
        )
        .unwrap();
        let bytes = fs::read(dir().join("minimal.cbor")).unwrap();
        for profile in [
            nightside_core::ProfileId::Secret,
            nightside_core::ProfileId::File,
        ] {
            let mut unsigned = Descriptor::decode(&bytes).unwrap().unsigned();
            unsigned.profiles.insert(
                profile,
                nightside_core::ProfileRules {
                    ttl: None,
                    archive: true,
                },
            );
            assert_eq!(
                unsigned.sign(&key, Entropy::new([1; 32])),
                Err(Error::ArchiveNotAllowed)
            );
        }
    }

    /// The public key derived from the two seeds in each vector's JSON,
    /// through the public API, is the descriptor's `owner`, and its
    /// fingerprint is the one the JSON gives.
    #[test]
    fn public_key_from_json_seeds() {
        for def in signed::valid_defs() {
            let bytes = fs::read(dir().join(format!("{}.cbor", def.name))).unwrap();
            let json = read_json(def.name);
            let key = OwnerPrivateKey::from_bytes(
                &signed::unhex(signed::json_field(&json, "owner_ed25519_seed")),
                &signed::unhex(signed::json_field(&json, "owner_ml_dsa_87_seed")),
            )
            .unwrap();
            let public = key.public_key();
            assert_eq!(
                public,
                Descriptor::decode(&bytes).unwrap().owner,
                "{}",
                def.name
            );
            assert_eq!(
                Fingerprint::of(&public).unwrap().to_base32(),
                signed::json_field(&json, "fingerprint_base32")
            );
        }
    }
}
