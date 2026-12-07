// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Caller randomness (spec/sealing.md S10) and the content key (S1).
//!
//! Every secret type in this crate holds its bytes in a fixed array that is
//! overwritten with zeros when the value is dropped (through `zeroize`, so
//! the compiler cannot drop the writes). None of them implements
//! `PartialEq`, `Clone`, `Display`, or a `Debug` that prints its bytes.

use core::fmt;

use hpke_rs_libcrux::HpkeLibcruxPrng;
use zeroize::Zeroize;

use crate::error::Error;

/// The length of every secret in this module, in bytes.
pub const SECRET_LEN: usize = 32;

/// 32 bytes of fresh randomness from the caller, for one operation
/// (spec/sealing.md S10).
///
/// This crate never reads a system random number generator. Every
/// operation that needs randomness takes one `Entropy` by value: sealing a
/// whole message (`crate::sealing::seal`, under `seal`), wrapping a
/// content key for one recipient (`crate::wrap::wrap_content_key`, under
/// `seal`), generating a recipient key pair
/// (`crate::recipient_key::generate_key_pair`, under `open`), generating
/// an owner key pair (`crate::owner_key::generate_owner_keys`, under
/// `open`: the Ed25519 seed, then the ML-DSA-87 seed, two 32-byte draws),
/// signing a descriptor (`crate::UnsignedDescriptor::sign`, under
/// `open`: one 32-byte draw for the ML-DSA-87 `rnd`), and signing an
/// owner request (`crate::owner_request::sign_owner_request`, under
/// `open`: the 16-byte nonce, then the 32-byte ML-DSA-87 `rnd`). The crate
/// seeds exactly one generator per operation, the HMAC-DRBG (HMAC-SHA-256, SP 800-90A) that `hpke-rs-libcrux`
/// provides, `HpkeLibcruxPrng::try_from_seed`, with these 32 bytes and
/// draws everything that operation needs from it. For a whole message the
/// content key is the first 32 bytes drawn, then every wrap's HPKE
/// encapsulation randomness follows from the same generator, in header
/// order. The generator is never reseeded and is dropped (its state
/// wiped) when the operation ends.
///
/// # The bytes must be secret, uniform and never reused
///
/// - **Source.** Take them from a cryptographically secure random number
///   generator: `getrandom`, `crypto.getRandomValues` in a browser,
///   `SecRandomCopyBytes`, `BCryptGenRandom`. Never from a clock, a
///   counter, a hash of public data, or a non-cryptographic generator. The
///   output is exactly as unpredictable as these bytes are.
/// - **One `Entropy` per call, never reused.** The operations are
///   deterministic: the same bytes give the same output (test vectors
///   depend on that). Reusing them across calls therefore breaks things
///   concretely:
///   - two messages sealed with the same entropy have the same content key
///     (S1 forbids that). If their headers are the same, every
///     part key and nonce repeats, and ChaCha20-Poly1305 under a repeated
///     key and nonce leaks the XOR of the two plaintexts and lets anyone
///     forge tags;
///   - two wraps with the same entropy reuse the HPKE encapsulation
///     randomness: for the same recipient key they produce the same `enc`
///     and shared secret, which links the two messages to each other and,
///     for different content keys under the same HPKE key and nonce, leaks
///     their XOR and allows forgery;
///   - two key pairs generated from the same entropy are the same key pair.
/// - **Secret.** Anyone who learns these bytes can recompute the content
///   key, the HPKE shared secret or the private key they produced.
///
/// The bytes are wiped when the value is dropped.
pub struct Entropy([u8; SECRET_LEN]);

impl Entropy {
    /// Takes 32 bytes of fresh randomness from a cryptographically secure
    /// source. See the type documentation for what breaks if they are not
    /// fresh.
    pub const fn new(bytes: [u8; SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// The deterministic generator for one operation, seeded with these
    /// bytes. Consumes `self`, so the bytes cannot seed a second one.
    pub(crate) fn into_prng(self) -> Result<HpkeLibcruxPrng, Error> {
        HpkeLibcruxPrng::try_from_seed(self.0).map_err(|_| Error::CryptoLibrary)
    }
}

impl Drop for Entropy {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Entropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Entropy(..)")
    }
}

/// The content key (CEK) of one message: 32 bytes that seal every part
/// (spec/sealing.md S1).
///
/// A CEK seals exactly one message. It is wrapped once per recipient (S2)
/// and is the input key material of the part keys (S4).
pub struct ContentKey([u8; SECRET_LEN]);

impl ContentKey {
    /// The content key for a new message: the first 32 bytes drawn from
    /// the message's generator (S1, S10). [`crate::sealing::seal`] then
    /// draws every wrap's randomness from the same generator.
    #[cfg(feature = "seal")]
    pub(crate) fn draw(prng: &mut HpkeLibcruxPrng) -> Result<Self, Error> {
        use hpke_rs_crypto::TryRng;
        let mut key = Self([0u8; SECRET_LEN]);
        prng.try_fill_bytes(&mut key.0)
            .map_err(|_| Error::CryptoLibrary)?;
        Ok(key)
    }

    /// Builds a content key from bytes the crate obtained itself (an
    /// unwrapped CEK). The caller wipes its copy.
    #[cfg(feature = "open")]
    pub(crate) const fn from_bytes(bytes: [u8; SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// A fixed key for tests.
    #[cfg(test)]
    pub(crate) const fn from_bytes_for_test(bytes: [u8; SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// **Hazmat: exports secret key material.** Only with the `hazmat`
    /// feature, and only for test vector generation and interoperability
    /// debugging. Anyone holding these bytes can open the whole message. Keep and wipe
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

impl Drop for ContentKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContentKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn debug_hides_bytes() {
        let entropy = Entropy::new([0xab; 32]);
        assert_eq!(format!("{entropy:?}"), "Entropy(..)");
        let cek = ContentKey([0xcd; 32]);
        assert_eq!(format!("{cek:?}"), "ContentKey(..)");
    }

    /// The content key is the first 32 bytes the generator gives.
    #[cfg(feature = "seal")]
    #[test]
    fn content_key_is_drawn_first() {
        use hpke_rs_crypto::TryRng;
        let mut prng = Entropy::new([7; 32]).into_prng().unwrap();
        let cek = ContentKey::draw(&mut prng).unwrap();
        let mut fresh = Entropy::new([7; 32]).into_prng().unwrap();
        let mut first = [0u8; 32];
        fresh.try_fill_bytes(&mut first).unwrap();
        assert_eq!(cek.as_bytes(), &first);
        assert_ne!(cek.as_bytes(), &[7; 32]);
    }

    #[test]
    fn prng_is_deterministic() {
        use hpke_rs_crypto::TryRng;
        let mut a = Entropy::new([1; 32]).into_prng().unwrap();
        let mut b = Entropy::new([1; 32]).into_prng().unwrap();
        let mut c = Entropy::new([2; 32]).into_prng().unwrap();
        let (mut x, mut y, mut z) = ([0u8; 64], [0u8; 64], [0u8; 64]);
        a.try_fill_bytes(&mut x).unwrap();
        b.try_fill_bytes(&mut y).unwrap();
        c.try_fill_bytes(&mut z).unwrap();
        assert_eq!(x, y);
        assert_ne!(x, z);
    }
}
