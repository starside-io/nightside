// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Part keys: HKDF-SHA256 from the content key and the envelope id
//! (spec/sealing.md S4).
//!
//! ```text
//! PRK      = HKDF-Extract(salt = envelope_id, IKM = CEK)
//! part_key = HKDF-Expand(PRK, info = PART_INFO || be(n, 8), L = 32)
//! ```

use core::fmt;

use libcrux_hkdf::{Hkdf, Sha2_256};
use libcrux_secrets::{ClassifyRef, ClassifyRefMut};
use zeroize::Zeroize;

use crate::envelope_id::EnvelopeId;
use crate::error::Error;
use crate::secret::{ContentKey, SECRET_LEN};

/// `PART_INFO`: the HKDF `info` prefix, `nightside v1 part` (17 bytes,
/// spec/sealing.md, Notation).
pub const PART_INFO: &[u8; 17] = b"nightside v1 part";

/// The length of a part key's HKDF `info`: `PART_INFO || be(n, 8)`.
const INFO_LEN: usize = 25;

/// `PART_INFO || be(n, 8)` (S4).
pub(crate) fn part_info(part: u64) -> [u8; INFO_LEN] {
    let mut info = [0u8; INFO_LEN];
    let (prefix, number) = info.split_at_mut(PART_INFO.len());
    prefix.copy_from_slice(PART_INFO);
    number.copy_from_slice(&part.to_be_bytes());
    info
}

/// HKDF-Extract with SHA-256 (RFC 5869 section 2.2), written straight into
/// `prk`.
pub(crate) fn hkdf_extract(
    prk: &mut [u8; SECRET_LEN],
    salt: &[u8],
    ikm: &[u8],
) -> Result<(), Error> {
    Hkdf::<Sha2_256>::extract_arrayref(
        prk.classify_ref_mut(),
        salt.classify_ref(),
        ikm.classify_ref(),
    )
    .map_err(|_| Error::CryptoLibrary)
}

/// HKDF-Expand with SHA-256 (RFC 5869 section 2.3), written straight into
/// `okm`.
pub(crate) fn hkdf_expand(
    okm: &mut [u8],
    prk: &[u8; SECRET_LEN],
    info: &[u8],
) -> Result<(), Error> {
    Hkdf::<Sha2_256>::expand_arrayref(okm.classify_ref_mut(), prk.classify_ref(), info)
        .map_err(|_| Error::CryptoLibrary)
}

/// The pseudorandom key of one message (spec/sealing.md S4): HKDF-Extract
/// with the envelope id as salt and the content key as input key material.
///
/// Computed once per message; [`Prk::part_key`] then gives the key of any
/// part. Wiped on drop.
pub struct Prk([u8; SECRET_LEN]);

impl Prk {
    /// `PRK = HKDF-Extract(salt = envelope_id, IKM = CEK)` with HKDF-SHA256
    /// (S4).
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if the HKDF implementation refuses its
    /// input, which it does not for these fixed lengths.
    pub fn derive(cek: &ContentKey, envelope_id: &EnvelopeId) -> Result<Self, Error> {
        let mut prk = Self([0u8; SECRET_LEN]);
        hkdf_extract(&mut prk.0, envelope_id.as_bytes(), cek.as_bytes())?;
        Ok(prk)
    }

    /// The key of part `part`: `HKDF-Expand(PRK, PART_INFO || be(part, 8),
    /// 32)` (S4). Part 0 is the manifest; parts 1 to N follow the header's
    /// `sizes`.
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if the HKDF implementation refuses its
    /// input, which it does not for these fixed lengths.
    pub fn part_key(&self, part: u64) -> Result<PartKey, Error> {
        let mut key = PartKey([0u8; SECRET_LEN]);
        hkdf_expand(&mut key.0, &self.0, &part_info(part))?;
        Ok(key)
    }

    /// **Hazmat: exports secret key material.** Only with the `hazmat`
    /// feature, and only for test vector generation and interoperability
    /// debugging. Anyone holding these bytes can open every part of the message. Keep and wipe
    /// them as a secret.
    #[cfg(feature = "hazmat")]
    pub const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl Drop for Prk {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Prk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Prk(..)")
    }
}

/// The ChaCha20-Poly1305 key of one part of one message (spec/sealing.md
/// S4), used to seal and open its chunks (S5). Wiped on drop.
pub struct PartKey([u8; SECRET_LEN]);

impl PartKey {
    /// **Hazmat: exports secret key material.** Only with the `hazmat`
    /// feature, and only for test vector generation and interoperability
    /// debugging. Anyone holding these bytes can open this part. Keep and wipe
    /// them as a secret.
    #[cfg(feature = "hazmat")]
    pub const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }

    /// The key bytes, inside the crate.
    #[cfg(not(feature = "hazmat"))]
    pub(crate) const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl Drop for PartKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for PartKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PartKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;
    use crate::types::test_util::hex;

    /// RFC 5869 Appendix A.1, test case 1 (SHA-256), through the same
    /// extract and expand functions part key derivation calls. The only
    /// difference is the lengths: the test case has a 13-byte salt, a
    /// 22-byte IKM and L = 42, where S4 has 32, 32 and 32.
    #[test]
    fn rfc5869_test_case_1() {
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let mut prk = [0u8; 32];
        hkdf_extract(&mut prk, &salt, &ikm).unwrap();
        assert_eq!(
            prk.to_vec(),
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let mut okm = vec![0u8; 42];
        hkdf_expand(&mut okm, &prk, &info).unwrap();
        assert_eq!(
            okm,
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )
        );
    }

    /// The fixed `info` bytes quoted in spec/sealing.md S4.
    #[test]
    fn spec_info_bytes() {
        assert_eq!(
            PART_INFO.to_vec(),
            hex("6e69676874736964652076312070617274")
        );
        assert_eq!(
            part_info(1).to_vec(),
            hex("6e696768747369646520763120706172740000000000000001")
        );
        assert_eq!(
            part_info(0).to_vec(),
            hex("6e696768747369646520763120706172740000000000000000")
        );
        assert_eq!(
            part_info(u64::MAX).to_vec(),
            hex("6e69676874736964652076312070617274ffffffffffffffff")
        );
    }

    /// The typed API gives the same bytes as extract and expand called by
    /// hand with the S4 inputs, and different parts, CEKs and ids give
    /// different keys.
    #[test]
    fn part_keys_follow_s4() {
        use crate::secret::ContentKey;
        let cek = ContentKey::from_bytes_for_test([0x11; 32]);
        let id = EnvelopeId([0x22; 32]);
        let prk = Prk::derive(&cek, &id).unwrap();
        let mut by_hand = [0u8; 32];
        hkdf_extract(&mut by_hand, &[0x22; 32], &[0x11; 32]).unwrap();
        assert_eq!(prk.0, by_hand);
        let mut key = [0u8; 32];
        hkdf_expand(&mut key, &by_hand, &part_info(3)).unwrap();
        assert_eq!(prk.part_key(3).unwrap().0, key);

        assert_ne!(prk.part_key(0).unwrap().0, prk.part_key(1).unwrap().0);
        let other_id = Prk::derive(&cek, &EnvelopeId([0x23; 32])).unwrap();
        assert_ne!(other_id.part_key(1).unwrap().0, prk.part_key(1).unwrap().0);
        let other_cek = Prk::derive(&ContentKey::from_bytes_for_test([0x12; 32]), &id).unwrap();
        assert_ne!(other_cek.part_key(1).unwrap().0, prk.part_key(1).unwrap().0);
    }

    #[test]
    fn debug_hides_bytes() {
        let cek = crate::secret::ContentKey::from_bytes_for_test([0x11; 32]);
        let prk = Prk::derive(&cek, &EnvelopeId([0; 32])).unwrap();
        assert_eq!(format!("{prk:?}"), "Prk(..)");
        assert_eq!(format!("{:?}", prk.part_key(0).unwrap()), "PartKey(..)");
    }
}
