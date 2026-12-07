// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Owner signing keys: generating them and signing a descriptor with them
//! (spec/schema.md, "Owner key, signature and fingerprint", decisions 7
//! and 9). Verification is in [`crate::signature`].
//!
//! The private key is two 32-byte seeds, one per algorithm:
//!
//! - Ed25519: the 32-byte private key of RFC 8032 section 5.1.5, from
//!   which the signing scalar and prefix are hashed at every use.
//! - ML-DSA-87: the 32-byte seed `xi` of FIPS 204 `ML-DSA.KeyGen_internal`
//!   (Algorithm 6). The expanded signing key (4,896 bytes) is derived
//!   from it at every signature and wiped after use.

use core::fmt;

use hpke_rs_crypto::TryRng;
use hpke_rs_libcrux::HpkeLibcruxPrng;
use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87SigningKey};
use libcrux_ml_dsa::{KEY_GENERATION_RANDOMNESS_SIZE, SIGNING_RANDOMNESS_SIZE};
use zeroize::{Zeroize, Zeroizing};

use crate::descriptor::{OwnerKey, OwnerSig};
use crate::error::Error;
use crate::ids::SigAlg;
use crate::secret::Entropy;
use crate::signature::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SIGNATURE_LEN, ML_DSA_CONTEXT,
};

/// The length of each owner private key seed, in bytes.
pub const OWNER_SEED_LEN: usize = 32;

const _: () = assert!(KEY_GENERATION_RANDOMNESS_SIZE == OWNER_SEED_LEN);
const _: () = assert!(SIGNING_RANDOMNESS_SIZE == 32);

/// The owner's private signing key: an Ed25519 seed and an ML-DSA-87 seed.
/// Wiped on drop.
///
/// See the module documentation for the form of the two seeds.
pub struct OwnerPrivateKey {
    ed25519: [u8; OWNER_SEED_LEN],
    ml_dsa_87: [u8; OWNER_SEED_LEN],
}

impl OwnerPrivateKey {
    /// Imports a private key from its two seeds.
    ///
    /// Only the lengths are checked; any 32 bytes are a seed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless both are [`OWNER_SEED_LEN`] bytes.
    pub fn from_bytes(ed25519: &[u8], ml_dsa_87: &[u8]) -> Result<Self, Error> {
        let ed25519 =
            <[u8; OWNER_SEED_LEN]>::try_from(ed25519).map_err(|_| Error::InvalidLength)?;
        let ml_dsa_87 =
            <[u8; OWNER_SEED_LEN]>::try_from(ml_dsa_87).map_err(|_| Error::InvalidLength)?;
        Ok(Self { ed25519, ml_dsa_87 })
    }

    /// Exports the Ed25519 seed. The caller must keep and wipe it as a
    /// secret.
    pub const fn ed25519_bytes(&self) -> &[u8; OWNER_SEED_LEN] {
        &self.ed25519
    }

    /// Exports the ML-DSA-87 seed `xi`. The caller must keep and wipe it
    /// as a secret.
    pub const fn ml_dsa_87_bytes(&self) -> &[u8; OWNER_SEED_LEN] {
        &self.ml_dsa_87
    }

    /// The public `owner-key` of this private key, as published in the
    /// descriptor's `owner`: -19 (the 32-byte Ed25519 public key, RFC 8032
    /// section 5.1.5) and -50 (the 2,592-byte ML-DSA-87 public key, FIPS
    /// 204 `ML-DSA.KeyGen_internal` from the seed). Derived from the two
    /// seeds alone, so the seeds are all an owner needs to store.
    pub fn public_key(&self) -> OwnerKey {
        let mut ed25519 = [0u8; ED25519_PUBLIC_KEY_LEN];
        libcrux_ed25519::secret_to_public(&mut ed25519, &self.ed25519);
        let (_, ml_dsa_87) = expand_ml_dsa_87(&self.ml_dsa_87);
        [
            (SigAlg::Ed25519, ed25519.to_vec()),
            (SigAlg::MlDsa87, ml_dsa_87.to_vec()),
        ]
        .into_iter()
        .collect()
    }

    /// Signs `message` with both keys. `entropy` gives the ML-DSA-87
    /// `rnd`: the first 32 bytes drawn from its generator.
    pub(crate) fn sign(&self, message: &[u8], entropy: Entropy) -> Result<OwnerSig, Error> {
        let mut prng = entropy.into_prng()?;
        self.sign_with(message, &mut prng)
    }

    /// Signs `message` with both keys, drawing the ML-DSA-87 `rnd` (32
    /// bytes) from `prng`, which the caller may already have drawn from.
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        prng: &mut HpkeLibcruxPrng,
    ) -> Result<OwnerSig, Error> {
        let ed25519 = sign_ed25519(&self.ed25519, message)?;
        let mut rnd = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
        prng.try_fill_bytes(rnd.as_mut())
            .map_err(|_| Error::CryptoLibrary)?;
        let (signing_key, _) = expand_ml_dsa_87(&self.ml_dsa_87);
        let ml_dsa_87 = sign_ml_dsa_87(&signing_key.0, message, *rnd)?;
        Ok([
            (SigAlg::Ed25519, ed25519.to_vec()),
            (SigAlg::MlDsa87, ml_dsa_87.to_vec()),
        ]
        .into_iter()
        .collect())
    }
}

impl Drop for OwnerPrivateKey {
    fn drop(&mut self) {
        self.ed25519.zeroize();
        self.ml_dsa_87.zeroize();
    }
}

impl fmt::Debug for OwnerPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnerPrivateKey(..)")
    }
}

/// An owner key pair.
#[derive(Debug)]
pub struct OwnerKeyPair {
    /// The private key.
    pub private: OwnerPrivateKey,
    /// The public key, as published in the descriptor's `owner`: -19 (32
    /// bytes) and -50 (2,592 bytes).
    pub public: OwnerKey,
}

/// Generates an owner key pair from caller randomness (spec/sealing.md
/// S10).
///
/// `entropy` seeds the crate's generator (see [`Entropy`]), which is
/// drawn from twice: 32 bytes for the Ed25519 seed, then 32 bytes for the
/// ML-DSA-87 seed `xi`. The same entropy gives the same key pair, so use fresh entropy.
///
/// # Errors
///
/// [`Error::CryptoLibrary`] if the generator refuses its seed.
pub fn generate_owner_keys(entropy: Entropy) -> Result<OwnerKeyPair, Error> {
    let mut prng = entropy.into_prng()?;
    let mut private = OwnerPrivateKey {
        ed25519: [0u8; OWNER_SEED_LEN],
        ml_dsa_87: [0u8; OWNER_SEED_LEN],
    };
    prng.try_fill_bytes(&mut private.ed25519)
        .map_err(|_| Error::CryptoLibrary)?;
    prng.try_fill_bytes(&mut private.ml_dsa_87)
        .map_err(|_| Error::CryptoLibrary)?;
    let public = private.public_key();
    Ok(OwnerKeyPair { private, public })
}

/// An expanded ML-DSA-87 signing key, wiped on drop.
struct ExpandedMlDsa87(MLDSA87SigningKey);

impl Drop for ExpandedMlDsa87 {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// FIPS 204 `ML-DSA.KeyGen_internal(xi)`: the expanded signing key and the
/// public key.
fn expand_ml_dsa_87(
    xi: &[u8; OWNER_SEED_LEN],
) -> (ExpandedMlDsa87, [u8; ML_DSA_87_PUBLIC_KEY_LEN]) {
    let pair = ml_dsa_87::generate_key_pair(*xi);
    let public = *pair.verification_key.as_ref();
    (ExpandedMlDsa87(pair.signing_key), public)
}

/// Pure Ed25519 signing (RFC 8032 section 5.1.6).
fn sign_ed25519(
    seed: &[u8; OWNER_SEED_LEN],
    message: &[u8],
) -> Result<[u8; ED25519_SIGNATURE_LEN], Error> {
    libcrux_ed25519::sign(message, seed).map_err(|_| Error::CryptoLibrary)
}

/// Pure ML-DSA-87 signing with an empty context and the hedged `rnd`
/// (FIPS 204 Algorithm 2).
fn sign_ml_dsa_87(
    signing_key: &MLDSA87SigningKey,
    message: &[u8],
    rnd: [u8; SIGNING_RANDOMNESS_SIZE],
) -> Result<[u8; ML_DSA_87_SIGNATURE_LEN], Error> {
    ml_dsa_87::sign(signing_key, message, ML_DSA_CONTEXT, rnd)
        .map(|sig| *sig.as_ref())
        .map_err(|_| Error::CryptoLibrary)
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;
    use crate::signature::tests::{RFC_8032, acvp};
    use crate::signature::{verify, verify_ed25519, verify_ml_dsa_87};
    use crate::types::test_util::hex;

    #[test]
    fn ed25519_rfc_8032_sign() {
        for (sk, pk, msg, sig) in RFC_8032 {
            let sk: [u8; 32] = hex(sk).try_into().unwrap();
            let msg = hex(msg);
            let mut public = [0u8; 32];
            libcrux_ed25519::secret_to_public(&mut public, &sk);
            assert_eq!(public.to_vec(), hex(pk));
            assert_eq!(sign_ed25519(&sk, &msg).unwrap().to_vec(), hex(sig));
            // Through the private key type as well.
            let key = OwnerPrivateKey::from_bytes(&sk, &[0; 32]).unwrap();
            assert_eq!(key.public_key().get(SigAlg::Ed25519).unwrap(), &hex(pk));
        }
    }

    /// ACVP ML-DSA-keyGen-FIPS204, ML-DSA-87, tcId 51: `xi` gives the
    /// published public and signing keys.
    #[test]
    fn ml_dsa_87_acvp_key_gen() {
        let xi: [u8; 32] = acvp("keygen-51.seed").try_into().unwrap();
        let (sk, pk) = expand_ml_dsa_87(&xi);
        assert_eq!(pk.to_vec(), acvp("keygen-51.pk"));
        assert_eq!(sk.0.as_slice(), acvp("keygen-51.sk"));
        let key = OwnerPrivateKey::from_bytes(&[0; 32], &xi).unwrap();
        assert_eq!(
            key.public_key().get(SigAlg::MlDsa87).unwrap(),
            &acvp("keygen-51.pk")
        );
    }

    /// ACVP ML-DSA-sigGen-FIPS204, ML-DSA-87, pure, external interface,
    /// empty context: tcId 247 is hedged (a given `rnd`), tcId 66 is
    /// deterministic (`rnd` all zeros).
    #[test]
    fn ml_dsa_87_acvp_sign() {
        for name in ["siggen-247", "siggen-66"] {
            assert!(acvp(&format!("{name}.context")).is_empty());
            let sk: [u8; 4_896] = acvp(&format!("{name}.sk")).try_into().unwrap();
            let rnd: [u8; 32] = acvp(&format!("{name}.rnd")).try_into().unwrap();
            let msg = acvp(&format!("{name}.message"));
            let sig = sign_ml_dsa_87(&MLDSA87SigningKey::new(sk), &msg, rnd).unwrap();
            assert_eq!(sig.to_vec(), acvp(&format!("{name}.signature")), "{name}");
        }
    }

    #[test]
    fn generation_is_deterministic_and_ordered() {
        let a = generate_owner_keys(Entropy::new([3; 32])).unwrap();
        let b = generate_owner_keys(Entropy::new([3; 32])).unwrap();
        let c = generate_owner_keys(Entropy::new([4; 32])).unwrap();
        assert_eq!(a.public, b.public);
        assert_eq!(a.private.ed25519_bytes(), b.private.ed25519_bytes());
        assert_eq!(a.private.ml_dsa_87_bytes(), b.private.ml_dsa_87_bytes());
        assert_ne!(a.public, c.public);
        assert_eq!(a.public.get(SigAlg::Ed25519).unwrap().len(), 32);
        assert_eq!(a.public.get(SigAlg::MlDsa87).unwrap().len(), 2_592);
        // Ed25519 seed first, ML-DSA-87 seed next: two 32-byte draws from
        // one generator.
        let mut prng = Entropy::new([3; 32]).into_prng().unwrap();
        let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
        prng.try_fill_bytes(&mut first).unwrap();
        prng.try_fill_bytes(&mut second).unwrap();
        assert_eq!(a.private.ed25519_bytes(), &first);
        assert_eq!(a.private.ml_dsa_87_bytes(), &second);
        // The public key follows from the seeds alone.
        let again =
            OwnerPrivateKey::from_bytes(a.private.ed25519_bytes(), a.private.ml_dsa_87_bytes())
                .unwrap();
        assert_eq!(again.public_key(), a.public);
    }

    #[test]
    fn sign_is_deterministic_and_verifies() {
        let pair = generate_owner_keys(Entropy::new([9; 32])).unwrap();
        let msg = b"nightside";
        let a = pair.private.sign(msg, Entropy::new([1; 32])).unwrap();
        let b = pair.private.sign(msg, Entropy::new([1; 32])).unwrap();
        let c = pair.private.sign(msg, Entropy::new([2; 32])).unwrap();
        assert_eq!(a, b);
        // Ed25519 is deterministic; ML-DSA-87 is hedged by the entropy.
        assert_eq!(a.get(SigAlg::Ed25519), c.get(SigAlg::Ed25519));
        assert_ne!(a.get(SigAlg::MlDsa87), c.get(SigAlg::MlDsa87));
        for sig in [&a, &c] {
            assert_eq!(sig.get(SigAlg::Ed25519).unwrap().len(), 64);
            assert_eq!(sig.get(SigAlg::MlDsa87).unwrap().len(), 4_627);
            assert_eq!(verify(&pair.public, sig, msg), Ok(()));
            assert_eq!(
                verify(&pair.public, sig, b"nightsidf"),
                Err(Error::SignatureInvalid)
            );
        }
        // The ML-DSA rnd is the first 32 bytes drawn from the entropy.
        let mut prng = Entropy::new([1; 32]).into_prng().unwrap();
        let mut rnd = [0u8; 32];
        prng.try_fill_bytes(&mut rnd).unwrap();
        let (sk, _) = expand_ml_dsa_87(pair.private.ml_dsa_87_bytes());
        assert_eq!(
            a.get(SigAlg::MlDsa87).unwrap(),
            &sign_ml_dsa_87(&sk.0, msg, rnd).unwrap().to_vec()
        );
    }

    /// A signature made with a non-empty ML-DSA context does not verify
    /// under the empty context, and a HashML-DSA one does not either.
    #[test]
    fn ml_dsa_context_and_prehash_do_not_verify() {
        let pair = generate_owner_keys(Entropy::new([5; 32])).unwrap();
        let (sk, pk) = expand_ml_dsa_87(pair.private.ml_dsa_87_bytes());
        let msg = b"descriptor";
        let with_ctx = ml_dsa_87::sign(&sk.0, msg, b"nightside descriptor", [7; 32]).unwrap();
        assert_eq!(
            verify_ml_dsa_87(&pk, msg, *with_ctx.as_ref()),
            Err(Error::SignatureInvalid)
        );
        let prehashed = ml_dsa_87::sign_pre_hashed_shake128(&sk.0, msg, b"", [7; 32]).unwrap();
        assert_eq!(
            verify_ml_dsa_87(&pk, msg, *prehashed.as_ref()),
            Err(Error::SignatureInvalid)
        );
        let pure = sign_ml_dsa_87(&sk.0, msg, [7; 32]).unwrap();
        assert_eq!(verify_ml_dsa_87(&pk, msg, pure), Ok(()));
        let ed: [u8; 32] = pair.public.get(SigAlg::Ed25519).unwrap()[..]
            .try_into()
            .unwrap();
        let ed_sig = sign_ed25519(pair.private.ed25519_bytes(), msg).unwrap();
        assert_eq!(verify_ed25519(&ed, msg, &ed_sig), Ok(()));
    }

    #[test]
    fn import_checks_length() {
        for (a, b) in [(31, 32), (33, 32), (32, 31), (32, 33), (0, 0)] {
            assert_eq!(
                OwnerPrivateKey::from_bytes(&vec![0; a], &vec![0; b]).unwrap_err(),
                Error::InvalidLength
            );
        }
        let key = OwnerPrivateKey::from_bytes(&[1; 32], &[2; 32]).unwrap();
        assert_eq!(key.ed25519_bytes(), &[1; 32]);
        assert_eq!(key.ml_dsa_87_bytes(), &[2; 32]);
    }

    #[test]
    fn debug_hides_bytes() {
        let key = OwnerPrivateKey::from_bytes(&[0xee; 32], &[0xee; 32]).unwrap();
        assert_eq!(format!("{key:?}"), "OwnerPrivateKey(..)");
        let pair = generate_owner_keys(Entropy::new([1; 32])).unwrap();
        let text = format!("{pair:?}");
        assert!(text.contains("OwnerPrivateKey(..)"));
    }
}
