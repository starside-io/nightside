// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Wrapping the content key for one recipient with HPKE (spec/sealing.md
//! S1, S2).
//!
//! ```text
//! enc, key = SealBase(pkR, info = WRAP_INFO, aad = "", pt = CEK)
//! CEK      = OpenBase(enc, skR, info = WRAP_INFO, aad = "", ct = key)
//! ```
//!
//! HPKE comes from `hpke-rs` on its libcrux backend, in base mode, single
//! shot, with the suite's KEM and KDF and ChaCha20Poly1305 (S2 table).

use hpke_rs::Hpke;
use hpke_rs::Mode;
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_libcrux::{HpkeLibcrux, HpkeLibcruxPrng};

#[cfg(feature = "seal")]
use alloc::vec::Vec;
#[cfg(feature = "open")]
use zeroize::Zeroizing;

use crate::error::Error;
use crate::ids::SuiteId;
#[cfg(feature = "seal")]
use crate::secret::Entropy;
use crate::secret::{ContentKey, SECRET_LEN};

#[cfg(feature = "open")]
use crate::recipient_key::PrivateKey;

/// `WRAP_INFO`: the HPKE `info`, `nightside v1 wrap` (17 bytes,
/// spec/sealing.md, Notation).
pub const WRAP_INFO: &[u8; 17] = b"nightside v1 wrap";

/// The length of a wrap's `key`: the 32-byte content key and the 16-byte
/// ChaCha20Poly1305 tag (spec/sealing.md S2).
pub const WRAPPED_KEY_LEN: usize = SECRET_LEN + 16;

/// The length of a wrap's `enc` for a suite: the KEM's Nenc (spec/sealing.md
/// S2): 1,665 bytes for `mlkem1024-p384`, 1,120 for `xwing`.
pub const fn enc_len(suite: SuiteId) -> usize {
    match suite {
        SuiteId::MlKem1024P384 => 1_665,
        SuiteId::XWing => 1_120,
    }
}

/// The length of a recipient public key for a suite, as published in a
/// descriptor recipient's `keys` (spec/suites.md, "Measured"): 1,665 bytes
/// for `mlkem1024-p384`, 1,216 for `xwing`.
pub const fn public_key_len(suite: SuiteId) -> usize {
    match suite {
        SuiteId::MlKem1024P384 => 1_665,
        SuiteId::XWing => 1_216,
    }
}

/// The public seed of the generator [`unwrap_content_key`] hands hpke-rs.
/// Opening never draws from it.
#[cfg(feature = "open")]
const OPEN_SEED: &[u8; 32] = b"nightside v1 open: no randomness";

/// The HPKE KEM of a suite (S2): 0x0051 or 0x647a.
pub(crate) const fn kem(suite: SuiteId) -> KemAlgorithm {
    match suite {
        SuiteId::MlKem1024P384 => KemAlgorithm::MlKem1024P384,
        SuiteId::XWing => KemAlgorithm::XWingDraft06,
    }
}

/// The HPKE KDF of a suite (S2): HKDF-SHA384 for 0x0051, HKDF-SHA256 for
/// 0x647a.
const fn kdf(suite: SuiteId) -> KdfAlgorithm {
    match suite {
        SuiteId::MlKem1024P384 => KdfAlgorithm::HkdfSha384,
        SuiteId::XWing => KdfAlgorithm::HkdfSha256,
    }
}

/// An HPKE base mode context for a suite with ChaCha20Poly1305 (S2),
/// drawing any randomness from `prng`.
pub(crate) fn hpke(suite: SuiteId, prng: HpkeLibcruxPrng) -> Hpke<HpkeLibcrux> {
    Hpke::new_with_rng(
        Mode::Base,
        kem(suite),
        kdf(suite),
        AeadAlgorithm::ChaCha20Poly1305,
        prng,
    )
}

/// The `enc` and `key` of a header `Wrap` (spec/schema.md, "Header"); the
/// caller adds the recipient's `kid`.
#[cfg(feature = "seal")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    /// The HPKE encapsulated key, [`enc_len`] bytes.
    pub enc: Vec<u8>,
    /// The HPKE ciphertext of the content key, [`WRAPPED_KEY_LEN`] bytes.
    pub key: Vec<u8>,
}

/// Wraps the content key for one recipient (spec/sealing.md S2):
/// `SealBase(pkR, info = WRAP_INFO, aad = "", pt = CEK)`.
///
/// `recipient_public_key` is the recipient's key for `suite`, from its
/// descriptor `keys` map. `entropy` seeds the generator that supplies the
/// HPKE encapsulation randomness (64 bytes for `xwing`, 80 for
/// `mlkem1024-p384`); use fresh entropy for every wrap (see [`Entropy`]).
/// The same inputs give the same bytes.
///
/// # Errors
///
/// - [`Error::InvalidLength`] if the public key is not
///   [`public_key_len`] bytes for the suite, or if HPKE returned an `enc`
///   or `key` of a length other than the S2 table's.
/// - [`Error::CryptoLibrary`] if HPKE refuses: a public key the KEM
///   rejects, or the generator refused its seed.
#[cfg(feature = "seal")]
pub fn wrap_content_key(
    suite: SuiteId,
    recipient_public_key: &[u8],
    cek: &ContentKey,
    entropy: Entropy,
) -> Result<WrappedKey, Error> {
    if recipient_public_key.len() != public_key_len(suite) {
        return Err(Error::InvalidLength);
    }
    let mut hpke = hpke(suite, entropy.into_prng()?);
    wrap_with(&mut hpke, suite, recipient_public_key, cek)
}

/// [`wrap_content_key`] with a caller-owned HPKE context, so one generator
/// can supply several wraps (spec/sealing.md S7 step 3).
#[cfg(feature = "seal")]
pub(crate) fn wrap_with(
    hpke: &mut Hpke<HpkeLibcrux>,
    suite: SuiteId,
    recipient_public_key: &[u8],
    cek: &ContentKey,
) -> Result<WrappedKey, Error> {
    if recipient_public_key.len() != public_key_len(suite) {
        return Err(Error::InvalidLength);
    }
    let pk = hpke_rs::HpkePublicKey::new(recipient_public_key.to_vec());
    let (enc, key) = hpke
        .seal(&pk, WRAP_INFO, &[], cek.as_bytes(), None, None, None)
        .map_err(|_| Error::CryptoLibrary)?;
    if enc.len() != enc_len(suite) || key.len() != WRAPPED_KEY_LEN {
        return Err(Error::InvalidLength);
    }
    Ok(WrappedKey { enc, key })
}

/// Unwraps the content key from one wrap (spec/sealing.md S2, S8 step 2):
/// `OpenBase(enc, skR, info = WRAP_INFO, aad = "", ct = key)`, accepted only
/// if it gives exactly 32 bytes.
///
/// `suite` is the header's suite, `private_key` the owner's key for it.
///
/// # Errors
///
/// - [`Error::SuiteMismatch`] if `private_key` belongs to another suite.
/// - [`Error::InvalidLength`] if `enc` is not [`enc_len`] bytes or `key`
///   is not [`WRAPPED_KEY_LEN`] bytes for the suite. Both are public
///   header lengths.
/// - [`Error::OpenFailed`] for every other failure, without saying which:
///   decapsulation or the AEAD failed (wrong private key, modified `enc`
///   or `key`), or the plaintext is not 32 bytes.
#[cfg(feature = "open")]
pub fn unwrap_content_key(
    suite: SuiteId,
    private_key: &PrivateKey,
    enc: &[u8],
    key: &[u8],
) -> Result<ContentKey, Error> {
    if private_key.suite() != suite {
        return Err(Error::SuiteMismatch);
    }
    if enc.len() != enc_len(suite) || key.len() != WRAPPED_KEY_LEN {
        return Err(Error::InvalidLength);
    }
    // OpenBase draws no randomness (decapsulation and the key schedule are
    // deterministic), but hpke-rs needs a generator value to build its
    // context. This one has a fixed, public seed and is never read.
    let prng = HpkeLibcruxPrng::try_from_seed(*OPEN_SEED).map_err(|_| Error::CryptoLibrary)?;
    let hpke = hpke(suite, prng);
    let sk = private_key.to_hpke();
    let plaintext = Zeroizing::new(
        hpke.open(enc, &sk, WRAP_INFO, &[], key, None, None, None)
            .map_err(|_| Error::OpenFailed)?,
    );
    if plaintext.len() != SECRET_LEN {
        return Err(Error::OpenFailed);
    }
    let mut bytes = Zeroizing::new([0u8; SECRET_LEN]);
    bytes.copy_from_slice(&plaintext);
    Ok(ContentKey::from_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
    use hpke_rs_crypto::HpkeCrypto;
    use hpke_rs_crypto::error::Error as CryptoError;
    use hpke_rs_crypto::{TryCryptoRng, TryRng};

    use super::*;
    use crate::hpke_pq_vectors::{a5, a6};
    use crate::types::test_util::hex;

    /// One draft-ietf-hpke-pq-05 Appendix A vector, decoded.
    struct Vector {
        kem: KemAlgorithm,
        kdf: KdfAlgorithm,
        aead: AeadAlgorithm,
        info: Vec<u8>,
        ikm_e: Vec<u8>,
        ikm_r: Vec<u8>,
        pk_rm: Vec<u8>,
        sk_rm: Vec<u8>,
        enc: Vec<u8>,
        shared_secret: Vec<u8>,
        pt: Vec<u8>,
        aad: Vec<u8>,
        ct: Vec<u8>,
    }

    macro_rules! vector {
        ($m:ident) => {
            Vector {
                kem: KemAlgorithm::try_from($m::KEM_ID).unwrap(),
                kdf: KdfAlgorithm::try_from($m::KDF_ID).unwrap(),
                aead: AeadAlgorithm::try_from($m::AEAD_ID).unwrap(),
                info: hex($m::INFO),
                ikm_e: hex($m::IKM_E),
                ikm_r: hex($m::IKM_R),
                pk_rm: hex($m::PK_RM),
                sk_rm: hex($m::SK_RM),
                enc: hex($m::ENC),
                shared_secret: hex($m::SHARED_SECRET),
                pt: hex($m::PT),
                aad: hex($m::AAD),
                ct: hex($m::CT),
            }
        };
    }

    /// A.5: exactly the `xwing` suite.
    fn a5() -> Vector {
        let v = vector!(a5);
        assert_eq!(v.kem, kem(SuiteId::XWing));
        assert_eq!(v.kdf, kdf(SuiteId::XWing));
        assert_eq!(v.aead, AeadAlgorithm::ChaCha20Poly1305);
        v
    }

    /// A.6: the KEM and KDF of `mlkem1024-p384`, with AES-256-GCM.
    fn a6() -> Vector {
        let v = vector!(a6);
        assert_eq!(v.kem, kem(SuiteId::MlKem1024P384));
        assert_eq!(v.kdf, kdf(SuiteId::MlKem1024P384));
        assert_eq!(v.aead, AeadAlgorithm::Aes256Gcm);
        v
    }

    /// A generator that hands out fixed bytes, then fails: replays a
    /// vector's `ikmE` as the encapsulation randomness.
    struct Replay(Vec<u8>);

    impl TryRng for Replay {
        type Error = CryptoError;

        fn try_next_u32(&mut self) -> Result<u32, CryptoError> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }

        fn try_next_u64(&mut self) -> Result<u64, CryptoError> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), CryptoError> {
            if dst.len() > self.0.len() {
                return Err(CryptoError::InsufficientRandomness);
            }
            let rest = self.0.split_off(dst.len());
            dst.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    impl TryCryptoRng for Replay {}

    #[test]
    fn constants() {
        assert_eq!(
            WRAP_INFO.to_vec(),
            hex("6e69676874736964652076312077726170")
        );
        assert_eq!(WRAPPED_KEY_LEN, 48);
        assert_eq!(enc_len(SuiteId::MlKem1024P384), 1_665);
        assert_eq!(enc_len(SuiteId::XWing), 1_120);
        assert_eq!(public_key_len(SuiteId::MlKem1024P384), 1_665);
        assert_eq!(public_key_len(SuiteId::XWing), 1_216);
        // S2 "Per recipient" column.
        assert_eq!(enc_len(SuiteId::MlKem1024P384) + WRAPPED_KEY_LEN, 1_713);
        assert_eq!(enc_len(SuiteId::XWing) + WRAPPED_KEY_LEN, 1_168);
        // The suite's KEM codepoints are the header suite ids.
        for &suite in SuiteId::ALL {
            assert_eq!(kem(suite) as u64, suite.to_wire());
        }
        assert_eq!(kdf(SuiteId::MlKem1024P384) as u16, 0x0002);
        assert_eq!(kdf(SuiteId::XWing) as u16, 0x0001);
    }

    /// KEM level, both vectors: `DeriveKeyPair(ikmR)` gives `pkRm`,
    /// `Decap(enc, skRm)` gives `shared_secret`, and `EncapDerand(pkRm,
    /// ikmE)` gives `enc` and `shared_secret`.
    #[test]
    fn kem_known_answers() {
        for v in [a5(), a6()] {
            let hpke = Hpke::<HpkeLibcrux>::new_with_rng(
                Mode::Base,
                v.kem,
                v.kdf,
                v.aead,
                HpkeLibcruxPrng::try_from_seed([0; 32]).unwrap(),
            );
            let pair = hpke.derive_key_pair(&v.ikm_r).unwrap();
            assert_eq!(pair.public_key().as_slice(), v.pk_rm.as_slice());
            assert_eq!(
                <HpkeLibcrux as HpkeCrypto>::kem_decaps(v.kem, &v.enc, &v.sk_rm).unwrap(),
                v.shared_secret
            );
            let (ss, enc) =
                <HpkeLibcrux as HpkeCrypto>::kem_encaps_derand(v.kem, &v.pk_rm, &v.ikm_e).unwrap();
            assert_eq!(enc, v.enc);
            assert_eq!(ss, v.shared_secret);
            // The private key form: kem_key_gen_derand of the seed gives
            // the vector's public key back, and the seed is the key.
            let (pk, sk) =
                <HpkeLibcrux as HpkeCrypto>::kem_key_gen_derand(v.kem, &v.sk_rm).unwrap();
            assert_eq!(pk, v.pk_rm);
            assert_eq!(sk, v.sk_rm);
        }
    }

    /// HPKE single-shot seal, both vectors, at the `hpke-rs` API level
    /// (the vectors' `info` and `aad` are not Nightside's): with `ikmE`
    /// replayed as the randomness, `SealBase(pkRm, info, aad, pt)` gives
    /// the vector's `enc` and the sequence 0 `ct`.
    #[test]
    fn hpke_seal_known_answers() {
        for v in [a5(), a6()] {
            let mut hpke = Hpke::<HpkeLibcrux<Replay>>::new_with_rng(
                Mode::Base,
                v.kem,
                v.kdf,
                v.aead,
                Replay(v.ikm_e.clone()),
            );
            let pk = hpke_rs::HpkePublicKey::new(v.pk_rm.clone());
            let (enc, ct) = hpke
                .seal(&pk, &v.info, &v.aad, &v.pt, None, None, None)
                .unwrap();
            assert_eq!(enc, v.enc);
            assert_eq!(ct, v.ct);
        }
    }

    /// HPKE single-shot open, both vectors, at the `hpke-rs` API level,
    /// with the private key imported through [`PrivateKey`]:
    /// `OpenBase(enc, skRm, info, aad, ct)` gives `pt`.
    #[cfg(feature = "open")]
    #[test]
    fn hpke_open_known_answers() {
        for (suite, v) in [(SuiteId::XWing, a5()), (SuiteId::MlKem1024P384, a6())] {
            let sk = PrivateKey::from_bytes(suite, &v.sk_rm).unwrap();
            let hpke = Hpke::<HpkeLibcrux>::new_with_rng(
                Mode::Base,
                v.kem,
                v.kdf,
                v.aead,
                HpkeLibcruxPrng::try_from_seed(*OPEN_SEED).unwrap(),
            );
            let pt = hpke
                .open(
                    &v.enc,
                    &sk.to_hpke(),
                    &v.info,
                    &v.aad,
                    &v.ct,
                    None,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(pt, v.pt);
            let mut bad = v.ct.clone();
            bad[0] ^= 1;
            assert!(
                hpke.open(
                    &v.enc,
                    &sk.to_hpke(),
                    &v.info,
                    &v.aad,
                    &bad,
                    None,
                    None,
                    None
                )
                .is_err()
            );
        }
    }

    /// Nightside `wrap_content_key` to the vectors' recipient keys: the
    /// lengths of the S2 table, deterministic for fixed entropy, different
    /// for different entropy, CEK or suite key.
    #[cfg(feature = "seal")]
    #[test]
    fn wrap_lengths_and_determinism() {
        for (suite, v) in [(SuiteId::XWing, a5()), (SuiteId::MlKem1024P384, a6())] {
            let cek = ContentKey::from_bytes_for_test([0x42; 32]);
            let w = wrap_content_key(suite, &v.pk_rm, &cek, Entropy::new([1; 32])).unwrap();
            assert_eq!(w.enc.len(), enc_len(suite));
            assert_eq!(w.key.len(), 48);
            let again = wrap_content_key(suite, &v.pk_rm, &cek, Entropy::new([1; 32])).unwrap();
            assert_eq!(again, w);
            let other = wrap_content_key(suite, &v.pk_rm, &cek, Entropy::new([2; 32])).unwrap();
            assert_ne!(other.enc, w.enc);
            assert_ne!(other.key, w.key);
            let other_cek = ContentKey::from_bytes_for_test([0x43; 32]);
            let w2 = wrap_content_key(suite, &v.pk_rm, &other_cek, Entropy::new([1; 32])).unwrap();
            // Same encapsulation randomness, same enc; different CEK.
            assert_eq!(w2.enc, w.enc);
            assert_ne!(w2.key, w.key);
        }
    }

    /// Equivalent to SealBase with Nightside's `info` and `aad` at the
    /// `hpke-rs` level, with the DRBG output replayed.
    #[cfg(feature = "seal")]
    #[test]
    fn wrap_is_seal_base() {
        for (suite, v) in [(SuiteId::XWing, a5()), (SuiteId::MlKem1024P384, a6())] {
            let cek = ContentKey::from_bytes_for_test([0x42; 32]);
            let w = wrap_content_key(suite, &v.pk_rm, &cek, Entropy::new([9; 32])).unwrap();
            let mut drbg = Entropy::new([9; 32]).into_prng().unwrap();
            let n = kem(suite).encaps_randomness_len().unwrap();
            let mut randomness = alloc::vec![0u8; n];
            drbg.try_fill_bytes(&mut randomness).unwrap();
            let mut hpke = Hpke::<HpkeLibcrux<Replay>>::new_with_rng(
                Mode::Base,
                kem(suite),
                kdf(suite),
                AeadAlgorithm::ChaCha20Poly1305,
                Replay(randomness),
            );
            let pk = hpke_rs::HpkePublicKey::new(v.pk_rm.clone());
            let (enc, key) = hpke
                .seal(&pk, WRAP_INFO, b"", &[0x42; 32], None, None, None)
                .unwrap();
            assert_eq!(w, WrappedKey { enc, key });
        }
    }

    #[cfg(feature = "seal")]
    #[test]
    fn wrap_rejects_bad_public_keys() {
        let cek = ContentKey::from_bytes_for_test([0x42; 32]);
        let xwing_pk = a5().pk_rm;
        let p384_pk = a6().pk_rm;
        // Wrong length for the suite, including the other suite's key.
        for (suite, pk) in [
            (SuiteId::XWing, &p384_pk[..]),
            (SuiteId::MlKem1024P384, &xwing_pk[..]),
            (SuiteId::XWing, &xwing_pk[..1_215]),
            (SuiteId::XWing, &[][..]),
        ] {
            assert_eq!(
                wrap_content_key(suite, pk, &cek, Entropy::new([1; 32])),
                Err(Error::InvalidLength)
            );
        }
        // Right length, but the P-384 point is not on the curve.
        let mut bad = p384_pk.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(
            wrap_content_key(SuiteId::MlKem1024P384, &bad, &cek, Entropy::new([1; 32])),
            Err(Error::CryptoLibrary)
        );
    }

    /// Nightside `unwrap_content_key` length and suite checks, which need
    /// no wrap.
    #[cfg(feature = "open")]
    #[test]
    fn unwrap_checks_lengths_and_suite() {
        let v = a5();
        let sk = PrivateKey::from_bytes(SuiteId::XWing, &v.sk_rm).unwrap();
        let enc = alloc::vec![0u8; 1_120];
        let key = [0u8; 48];
        assert_eq!(
            unwrap_content_key(SuiteId::MlKem1024P384, &sk, &enc, &key).unwrap_err(),
            Error::SuiteMismatch
        );
        assert_eq!(
            unwrap_content_key(SuiteId::XWing, &sk, &enc[..1_119], &key).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            unwrap_content_key(SuiteId::XWing, &sk, &enc, &key[..47]).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            unwrap_content_key(SuiteId::XWing, &sk, &v.enc, &[0u8; 49]).unwrap_err(),
            Error::InvalidLength
        );
        // Right lengths, nothing that opens.
        assert_eq!(
            unwrap_content_key(SuiteId::XWing, &sk, &v.enc, &key).unwrap_err(),
            Error::OpenFailed
        );
    }

    #[cfg(all(feature = "seal", feature = "open"))]
    mod round_trip {
        use super::*;
        use crate::recipient_key::generate_key_pair;

        fn check(suite: SuiteId, pk: &[u8], sk: &PrivateKey) {
            let cek = ContentKey::from_bytes_for_test([0x5a; 32]);
            let w = wrap_content_key(suite, pk, &cek, Entropy::new([3; 32])).unwrap();
            let opened = unwrap_content_key(suite, sk, &w.enc, &w.key).unwrap();
            assert_eq!(opened.as_bytes(), cek.as_bytes());
            // Every byte of enc and of key matters.
            for i in [0, w.enc.len() / 2, w.enc.len() - 1] {
                let mut enc = w.enc.clone();
                enc[i] ^= 1;
                assert_eq!(
                    unwrap_content_key(suite, sk, &enc, &w.key).unwrap_err(),
                    Error::OpenFailed,
                    "{suite} enc byte {i}"
                );
            }
            for i in 0..w.key.len() {
                let mut key = w.key.clone();
                key[i] ^= 0x10;
                assert_eq!(
                    unwrap_content_key(suite, sk, &w.enc, &key).unwrap_err(),
                    Error::OpenFailed,
                    "{suite} key byte {i}"
                );
            }
        }

        #[test]
        fn vector_keys() {
            let v = a5();
            check(
                SuiteId::XWing,
                &v.pk_rm,
                &PrivateKey::from_bytes(SuiteId::XWing, &v.sk_rm).unwrap(),
            );
            let v = a6();
            check(
                SuiteId::MlKem1024P384,
                &v.pk_rm,
                &PrivateKey::from_bytes(SuiteId::MlKem1024P384, &v.sk_rm).unwrap(),
            );
        }

        #[test]
        fn generated_keys() {
            for &suite in SuiteId::ALL {
                let pair = generate_key_pair(suite, Entropy::new([7; 32])).unwrap();
                check(suite, &pair.public_key, &pair.private_key);
                // Exported and imported again, the key still opens.
                let again = PrivateKey::from_bytes(suite, pair.private_key.as_bytes()).unwrap();
                check(suite, &pair.public_key, &again);
            }
        }

        #[test]
        fn wrong_private_key_fails() {
            for &suite in SuiteId::ALL {
                let alice = generate_key_pair(suite, Entropy::new([1; 32])).unwrap();
                let bob = generate_key_pair(suite, Entropy::new([2; 32])).unwrap();
                let cek = ContentKey::from_bytes_for_test([0x5a; 32]);
                let w = wrap_content_key(suite, &alice.public_key, &cek, Entropy::new([3; 32]))
                    .unwrap();
                assert_eq!(
                    unwrap_content_key(suite, &bob.private_key, &w.enc, &w.key).unwrap_err(),
                    Error::OpenFailed
                );
                assert!(unwrap_content_key(suite, &alice.private_key, &w.enc, &w.key).is_ok());
            }
        }

        #[test]
        fn across_suites_fails() {
            let x = generate_key_pair(SuiteId::XWing, Entropy::new([1; 32])).unwrap();
            let p = generate_key_pair(SuiteId::MlKem1024P384, Entropy::new([2; 32])).unwrap();
            let cek = ContentKey::from_bytes_for_test([0x5a; 32]);
            let wx = wrap_content_key(SuiteId::XWing, &x.public_key, &cek, Entropy::new([3; 32]))
                .unwrap();
            let wp = wrap_content_key(
                SuiteId::MlKem1024P384,
                &p.public_key,
                &cek,
                Entropy::new([3; 32]),
            )
            .unwrap();
            // The header claims the other suite: the key does not match it.
            assert_eq!(
                unwrap_content_key(SuiteId::MlKem1024P384, &x.private_key, &wx.enc, &wx.key)
                    .unwrap_err(),
                Error::SuiteMismatch
            );
            // The right suite and key, but a wrap made for the other suite:
            // its enc has the other suite's length.
            assert_eq!(
                unwrap_content_key(SuiteId::XWing, &x.private_key, &wp.enc, &wp.key).unwrap_err(),
                Error::InvalidLength
            );
            assert_eq!(
                unwrap_content_key(SuiteId::MlKem1024P384, &p.private_key, &wx.enc, &wx.key)
                    .unwrap_err(),
                Error::InvalidLength
            );
            // A private key imported under the wrong suite opens nothing.
            let x_as_p =
                PrivateKey::from_bytes(SuiteId::MlKem1024P384, x.private_key.as_bytes()).unwrap();
            assert_eq!(
                unwrap_content_key(SuiteId::MlKem1024P384, &x_as_p, &wp.enc, &wp.key).unwrap_err(),
                Error::OpenFailed
            );
        }
    }
}
