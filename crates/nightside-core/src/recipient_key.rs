// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Recipient key pairs: the HPKE keys an owner publishes in a descriptor
//! recipient's `keys` and opens wraps with (spec/sealing.md S2, S8).
//!
//! Generation uses the KEM key generation of `hpke-rs-libcrux`, the
//! provider `hpke-rs` calls for HPKE itself, so the key bytes are exactly
//! the form `hpke-rs` serializes and accepts.

use alloc::vec::Vec;
use core::fmt;

use hpke_rs::HpkePrivateKey;
use hpke_rs_crypto::HpkeCrypto;
use hpke_rs_libcrux::HpkeLibcrux;
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;
use crate::ids::SuiteId;
use crate::secret::{Entropy, SECRET_LEN};
use crate::wrap::{kem, public_key_len};

/// The length of a private key, for both launch suites.
pub const PRIVATE_KEY_LEN: usize = SECRET_LEN;

/// A recipient's HPKE private key for one suite. Wiped on drop.
///
/// The bytes are the KEM private key exactly as `hpke-rs` 0.8.1 with
/// `hpke-rs-libcrux` serializes it (`SerializePrivateKey`), which for both
/// launch suites is the 32-byte decapsulation key seed the KEM expands at
/// every decapsulation:
///
/// - `xwing` (0x647a): the X-Wing private key, the 32-byte seed of
///   draft-connolly-cfrg-xwing-kem (libcrux `XWingKemDraft06PrivateKey`).
/// - `mlkem1024-p384` (0x0051): the 32-byte seed of MLKEM1024-P384 in
///   draft-irtf-cfrg-concrete-hybrid-kems, expanded with SHAKE256 into the
///   ML-KEM-1024 seed and the P-384 scalar.
///
/// These are the `skRm` values of the draft-ietf-hpke-pq-05 test vectors.
pub struct PrivateKey {
    suite: SuiteId,
    seed: [u8; PRIVATE_KEY_LEN],
}

impl PrivateKey {
    /// Imports a private key for `suite` from its bytes (see the type
    /// documentation for their form).
    ///
    /// Only the length is checked; any 32 bytes are a seed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is [`PRIVATE_KEY_LEN`] bytes.
    pub fn from_bytes(suite: SuiteId, bytes: &[u8]) -> Result<Self, Error> {
        let seed = <[u8; PRIVATE_KEY_LEN]>::try_from(bytes).map_err(|_| Error::InvalidLength)?;
        Ok(Self { suite, seed })
    }

    /// Exports the private key bytes (see the type documentation for their
    /// form). The caller must keep and wipe them as a secret.
    pub const fn as_bytes(&self) -> &[u8; PRIVATE_KEY_LEN] {
        &self.seed
    }

    /// The suite this key belongs to.
    pub const fn suite(&self) -> SuiteId {
        self.suite
    }

    /// The key in the form `hpke-rs` takes. `HpkePrivateKey` wipes its copy
    /// on drop.
    pub(crate) fn to_hpke(&self) -> HpkePrivateKey {
        HpkePrivateKey::new(self.seed.to_vec())
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// A recipient key pair for one suite.
#[derive(Debug)]
pub struct KeyPair {
    /// The public key, as published in a descriptor recipient's `keys` map
    /// under the suite: [`public_key_len`] bytes (1,665 for
    /// `mlkem1024-p384`, 1,216 for `xwing`).
    pub public_key: Vec<u8>,
    /// The private key.
    pub private_key: PrivateKey,
}

/// Generates a recipient key pair for `suite` from caller randomness
/// (spec/sealing.md S10).
///
/// `entropy` seeds the generator the KEM key generation draws its 32-byte
/// seed from. The same entropy gives the same key pair, so use fresh
/// entropy for every key (see [`Entropy`]). That includes keys for
/// different suites: both suites draw the same first 32 bytes, so the same
/// entropy would give both keys the same private seed.
///
/// This is the KEM's own key generation, not HPKE `DeriveKeyPair`, which
/// spec/sealing.md S2 notes the protocol never uses.
///
/// # Errors
///
/// - [`Error::CryptoLibrary`] if key generation fails, which happens only
///   if the generator refuses its seed or, with negligible probability, if
///   the P-384 scalar sampling of `mlkem1024-p384` rejects every candidate.
/// - [`Error::InvalidLength`] if the library returned keys of unexpected
///   lengths.
pub fn generate_key_pair(suite: SuiteId, entropy: Entropy) -> Result<KeyPair, Error> {
    let mut prng = entropy.into_prng()?;
    let (public_key, private_key) = <HpkeLibcrux as HpkeCrypto>::kem_key_gen(kem(suite), &mut prng)
        .map_err(|_| Error::CryptoLibrary)?;
    let private_key = Zeroizing::new(private_key);
    if public_key.len() != public_key_len(suite) {
        return Err(Error::InvalidLength);
    }
    let private_key = PrivateKey::from_bytes(suite, &private_key)?;
    Ok(KeyPair {
        public_key,
        private_key,
    })
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn deterministic_with_spec_lengths() {
        for (suite, pk_len) in [(SuiteId::MlKem1024P384, 1_665), (SuiteId::XWing, 1_216)] {
            let a = generate_key_pair(suite, Entropy::new([5; 32])).unwrap();
            let b = generate_key_pair(suite, Entropy::new([5; 32])).unwrap();
            let c = generate_key_pair(suite, Entropy::new([6; 32])).unwrap();
            assert_eq!(a.public_key.len(), pk_len);
            assert_eq!(a.private_key.as_bytes().len(), 32);
            assert_eq!(a.private_key.suite(), suite);
            assert_eq!(a.public_key, b.public_key);
            assert_eq!(a.private_key.as_bytes(), b.private_key.as_bytes());
            assert_ne!(a.public_key, c.public_key);
            assert_ne!(a.private_key.as_bytes(), c.private_key.as_bytes());
        }
    }

    /// The private key is the seed the KEM expands: expanding it again
    /// gives the same public key.
    #[test]
    fn private_key_is_the_seed() {
        for &suite in SuiteId::ALL {
            let pair = generate_key_pair(suite, Entropy::new([8; 32])).unwrap();
            let (pk, sk) = <HpkeLibcrux as HpkeCrypto>::kem_key_gen_derand(
                kem(suite),
                pair.private_key.as_bytes(),
            )
            .unwrap();
            assert_eq!(pk, pair.public_key);
            assert_eq!(sk.as_slice(), pair.private_key.as_bytes());
        }
    }

    #[test]
    fn import_checks_length() {
        for &suite in SuiteId::ALL {
            assert_eq!(
                PrivateKey::from_bytes(suite, &[0; 31]).unwrap_err(),
                Error::InvalidLength
            );
            assert_eq!(
                PrivateKey::from_bytes(suite, &[0; 33]).unwrap_err(),
                Error::InvalidLength
            );
            let key = PrivateKey::from_bytes(suite, &[0x77; 32]).unwrap();
            assert_eq!(key.as_bytes(), &[0x77; 32]);
            assert_eq!(key.suite(), suite);
        }
    }

    #[test]
    fn debug_hides_bytes() {
        let key = PrivateKey::from_bytes(SuiteId::XWing, &[0xee; 32]).unwrap();
        let text = format!("{key:?}");
        assert_eq!(text, "PrivateKey { suite: XWing, .. }");
        let pair = generate_key_pair(SuiteId::XWing, Entropy::new([1; 32])).unwrap();
        let text = format!("{pair:?}");
        assert!(text.contains("PrivateKey { suite: XWing, .. }"));
    }
}
