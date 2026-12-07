// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The owner signature on the descriptor: two independent signatures,
//! Ed25519 (-19) and ML-DSA-87 (-50), over the same bytes, both required
//! (spec/schema.md, "Owner key, signature and fingerprint", decisions 7
//! and 9).
//!
//! - Ed25519 is pure Ed25519 (RFC 8032 section 5.1, no prehash, no
//!   context), through `libcrux_ed25519::sign` and `verify`.
//! - ML-DSA-87 is pure ML-DSA (FIPS 204 Algorithms 2 and 3, `ML-DSA.Sign`
//!   and `ML-DSA.Verify`, not HashML-DSA) with an empty context string,
//!   through `libcrux_ml_dsa::ml_dsa_87::sign` and `verify`. Signing is
//!   hedged: the 32-byte `rnd` comes from caller entropy.
//!
//! The bytes signed are always [`crate::Descriptor::signing_bytes`].

use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87Signature, MLDSA87VerificationKey};

use crate::descriptor::{LAUNCH_SIG_ALGS, OwnerKey, OwnerSig};
use crate::error::Error;
use crate::ids::SigAlg;

/// The length of an Ed25519 public key (-19), in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// The length of an ML-DSA-87 public key (-50), in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;
/// The length of an Ed25519 signature, in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// The length of an ML-DSA-87 signature, in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;

/// The ML-DSA context string: empty (decision 9).
pub(crate) const ML_DSA_CONTEXT: &[u8] = b"";

/// The owner public keys, checked: `owner` holds exactly the launch
/// algorithms, each key of its length.
pub(crate) struct OwnerPublic<'k> {
    pub(crate) ed25519: &'k [u8; ED25519_PUBLIC_KEY_LEN],
    pub(crate) ml_dsa_87: &'k [u8; ML_DSA_87_PUBLIC_KEY_LEN],
}

/// Checks `owner` against the first "Shape" bullet.
///
/// # Errors
///
/// [`Error::AlgorithmSet`] unless `owner` holds exactly -19 and -50,
/// [`Error::InvalidLength`] unless the keys are 32 and 2,592 bytes.
pub(crate) fn parse_owner_key(owner: &OwnerKey) -> Result<OwnerPublic<'_>, Error> {
    if !owner.keys().eq(LAUNCH_SIG_ALGS) {
        return Err(Error::AlgorithmSet);
    }
    let ed25519 = owner.get(SigAlg::Ed25519).ok_or(Error::AlgorithmSet)?;
    let ml_dsa_87 = owner.get(SigAlg::MlDsa87).ok_or(Error::AlgorithmSet)?;
    Ok(OwnerPublic {
        ed25519: ed25519
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidLength)?,
        ml_dsa_87: ml_dsa_87
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidLength)?,
    })
}

/// Verifies both owner signatures over `message`, in the order the
/// "Shape" rules give: the algorithms of `owner`, its key lengths, the
/// algorithms of `sig`, the signature lengths, then both signatures.
///
/// # Errors
///
/// [`Error::AlgorithmSet`], [`Error::InvalidLength`] for the structural
/// checks, and [`Error::SignatureInvalid`] if either signature does not
/// verify.
pub(crate) fn verify(owner: &OwnerKey, sig: &OwnerSig, message: &[u8]) -> Result<(), Error> {
    let public = parse_owner_key(owner)?;
    if !sig.same_keys(owner) {
        return Err(Error::AlgorithmSet);
    }
    let ed_sig: &[u8; ED25519_SIGNATURE_LEN] = sig
        .get(SigAlg::Ed25519)
        .ok_or(Error::AlgorithmSet)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength)?;
    let ml_sig: [u8; ML_DSA_87_SIGNATURE_LEN] = sig
        .get(SigAlg::MlDsa87)
        .ok_or(Error::AlgorithmSet)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength)?;
    verify_ed25519(public.ed25519, message, ed_sig)?;
    verify_ml_dsa_87(public.ml_dsa_87, message, ml_sig)
}

/// Pure Ed25519 verification (RFC 8032 section 5.1.7).
pub(crate) fn verify_ed25519(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
) -> Result<(), Error> {
    libcrux_ed25519::verify(message, public_key, signature).map_err(|_| Error::SignatureInvalid)
}

/// Pure ML-DSA-87 verification with an empty context (FIPS 204
/// Algorithm 3).
pub(crate) fn verify_ml_dsa_87(
    public_key: &[u8; ML_DSA_87_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: [u8; ML_DSA_87_SIGNATURE_LEN],
) -> Result<(), Error> {
    ml_dsa_87::verify(
        &MLDSA87VerificationKey::new(*public_key),
        message,
        ML_DSA_CONTEXT,
        &MLDSA87Signature::new(signature),
    )
    .map_err(|_| Error::SignatureInvalid)
}

#[cfg(test)]
pub(crate) mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::types::test_util::hex;

    /// RFC 8032 section 7.1, TEST 1 to 3: secret key, public key, message,
    /// signature.
    pub(crate) const RFC_8032: [(&str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    #[test]
    fn ed25519_rfc_8032_verify() {
        for (_, pk, msg, sig) in RFC_8032 {
            let pk: [u8; 32] = hex(pk).try_into().unwrap();
            let sig: [u8; 64] = hex(sig).try_into().unwrap();
            let msg = hex(msg);
            assert_eq!(verify_ed25519(&pk, &msg, &sig), Ok(()));
            let mut bad = sig;
            bad[0] ^= 1;
            assert_eq!(
                verify_ed25519(&pk, &msg, &bad),
                Err(Error::SignatureInvalid)
            );
            let mut other = msg.clone();
            other.push(0);
            assert_eq!(
                verify_ed25519(&pk, &other, &sig),
                Err(Error::SignatureInvalid)
            );
        }
    }

    /// One field of the ACVP data file, by `name.field`.
    pub(crate) fn acvp(field: &str) -> Vec<u8> {
        const DATA: &str = include_str!("../tests/data/mldsa87-acvp.txt");
        for line in DATA.lines() {
            if let Some((key, value)) = line.split_once(" = ")
                && key == field
            {
                return hex(value);
            }
        }
        panic!("no field {field}");
    }

    /// ACVP ML-DSA-sigVer-FIPS204, ML-DSA-87, pure, external interface:
    /// tcId 72 has an empty context and a modified commitment, and must
    /// fail. The two sigGen signatures below must verify.
    #[test]
    fn ml_dsa_87_acvp_verify() {
        for name in ["siggen-247", "siggen-66"] {
            let pk: [u8; ML_DSA_87_PUBLIC_KEY_LEN] =
                acvp(&alloc::format!("{name}.pk")).try_into().unwrap();
            let msg = acvp(&alloc::format!("{name}.message"));
            let sig: [u8; ML_DSA_87_SIGNATURE_LEN] = acvp(&alloc::format!("{name}.signature"))
                .try_into()
                .unwrap();
            assert_eq!(verify_ml_dsa_87(&pk, &msg, sig), Ok(()), "{name}");
            let mut bad = sig;
            bad[100] ^= 1;
            assert_eq!(
                verify_ml_dsa_87(&pk, &msg, bad),
                Err(Error::SignatureInvalid)
            );
        }
        let pk: [u8; ML_DSA_87_PUBLIC_KEY_LEN] = acvp("sigver-72.pk").try_into().unwrap();
        let msg = acvp("sigver-72.message");
        assert!(acvp("sigver-72.context").is_empty());
        let sig: [u8; ML_DSA_87_SIGNATURE_LEN] = acvp("sigver-72.signature").try_into().unwrap();
        assert_eq!(
            verify_ml_dsa_87(&pk, &msg, sig),
            Err(Error::SignatureInvalid)
        );
    }

    fn owner(ed: usize, ml: usize) -> OwnerKey {
        [
            (SigAlg::Ed25519, vec![1; ed]),
            (SigAlg::MlDsa87, vec![2; ml]),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn owner_key_checks() {
        assert!(parse_owner_key(&owner(32, 2_592)).is_ok());
        for (ed, ml) in [(31, 2_592), (33, 2_592), (32, 2_591), (32, 2_593), (0, 0)] {
            assert_eq!(
                parse_owner_key(&owner(ed, ml)).err(),
                Some(Error::InvalidLength)
            );
        }
        let mut only_ed = owner(32, 2_592);
        only_ed.remove(SigAlg::MlDsa87);
        assert_eq!(parse_owner_key(&only_ed).err(), Some(Error::AlgorithmSet));
        let mut only_ml = owner(32, 2_592);
        only_ml.remove(SigAlg::Ed25519);
        assert_eq!(parse_owner_key(&only_ml).err(), Some(Error::AlgorithmSet));
        assert_eq!(
            parse_owner_key(&OwnerKey::new()).err(),
            Some(Error::AlgorithmSet)
        );
    }

    #[test]
    fn verify_structure_errors_come_first() {
        let owner = owner(32, 2_592);
        let sig = |ed: usize, ml: usize| -> OwnerSig {
            [
                (SigAlg::Ed25519, vec![0; ed]),
                (SigAlg::MlDsa87, vec![0; ml]),
            ]
            .into_iter()
            .collect()
        };
        assert_eq!(
            verify(&owner, &sig(63, 4_627), b"m"),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            verify(&owner, &sig(64, 4_626), b"m"),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            verify(&owner, &sig(64, 4_627), b"m"),
            Err(Error::SignatureInvalid)
        );
        let mut missing = sig(64, 4_627);
        missing.remove(SigAlg::MlDsa87);
        assert_eq!(verify(&owner, &missing, b"m"), Err(Error::AlgorithmSet));
        let mut missing = sig(64, 4_627);
        missing.remove(SigAlg::Ed25519);
        assert_eq!(verify(&owner, &missing, b"m"), Err(Error::AlgorithmSet));
        assert_eq!(
            verify(&owner, &OwnerSig::new(), b"m"),
            Err(Error::AlgorithmSet)
        );
    }
}
