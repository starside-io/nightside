// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The owner fingerprint (spec/schema.md, "Fingerprint and DNS",
//! decisions 10 and 11): SHA-256 over the deterministic CBOR of
//! `owner-key`, written as lowercase base32 without padding.

use alloc::string::String;

use crate::base32;
#[cfg(any(feature = "seal", feature = "open"))]
use crate::cbor;
#[cfg(any(feature = "seal", feature = "open"))]
use crate::descriptor::OwnerKey;
use crate::error::Error;
#[cfg(any(feature = "seal", feature = "open"))]
use crate::signature::parse_owner_key;
#[cfg(any(feature = "seal", feature = "open"))]
use crate::types::write_bytes_map;

/// The length of a fingerprint, in bytes.
pub const FINGERPRINT_LEN: usize = 32;

/// The length of a fingerprint's text form, in characters.
pub const FINGERPRINT_TEXT_LEN: usize = base32::encoded_len(FINGERPRINT_LEN);

/// An owner fingerprint: SHA-256 of the deterministic CBOR of the
/// `owner-key` map, exactly as it is encoded inside the descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; FINGERPRINT_LEN]);

impl Fingerprint {
    /// The fingerprint of `owner`.
    ///
    /// # Errors
    ///
    /// [`Error::AlgorithmSet`] unless `owner` holds exactly -19 and -50,
    /// and [`Error::InvalidLength`] unless their keys are 32 and 2,592
    /// bytes: only a well-formed owner key has a fingerprint.
    ///
    /// Needs `seal` or `open` (SHA-256). The type, its text form and its
    /// comparison need no feature.
    #[cfg(any(feature = "seal", feature = "open"))]
    pub fn of(owner: &OwnerKey) -> Result<Self, Error> {
        parse_owner_key(owner)?;
        let bytes = cbor::encode(|e| write_bytes_map(e, owner))?;
        Ok(Self(libcrux_sha2::sha256(&bytes)))
    }

    /// The text form: lowercase base32 without padding,
    /// [`FINGERPRINT_TEXT_LEN`] (52) characters.
    pub fn to_base32(&self) -> String {
        base32::encode(&self.0)
    }

    /// Parses the text form strictly.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `text` is 52 characters, and
    /// [`Error::InvalidBase32`] for uppercase, padding, any other character
    /// outside the alphabet, or non-zero unused trailing bits.
    pub fn from_base32(text: &str) -> Result<Self, Error> {
        if text.len() != FINGERPRINT_TEXT_LEN {
            return Err(Error::InvalidLength);
        }
        let bytes = base32::decode(text)?;
        <[u8; FINGERPRINT_LEN]>::try_from(bytes.as_slice())
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }
}

#[cfg(all(test, any(feature = "seal", feature = "open")))]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::ids::SigAlg;
    use crate::types::test_util::hex;

    fn owner() -> OwnerKey {
        [
            (SigAlg::MlDsa87, vec![0x22; 2_592]),
            (SigAlg::Ed25519, vec![0x11; 32]),
        ]
        .into_iter()
        .collect()
    }

    /// The hashed bytes are the `owner-key` map alone, built here by hand:
    /// a2, -19 (32) with a 32-byte bstr (5820), -50 (3831) with a 2,592-byte
    /// bstr (590a20).
    #[test]
    fn hashes_the_owner_key_map() {
        let mut expected: Vec<u8> = hex("a2325820");
        expected.extend([0x11; 32]);
        expected.extend(hex("3831590a20"));
        expected.extend([0x22; 2_592]);
        let fp = Fingerprint::of(&owner()).unwrap();
        assert_eq!(fp.0, libcrux_sha2::sha256(&expected));
        let text = fp.to_base32();
        assert_eq!(text.len(), 52);
        assert_eq!(FINGERPRINT_TEXT_LEN, 52);
        assert!(
            text.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
        );
        assert_eq!(Fingerprint::from_base32(&text), Ok(fp));
    }

    #[test]
    fn rejects_malformed_owner_keys() {
        let mut short = owner();
        short.insert(SigAlg::Ed25519, vec![0x11; 31]);
        assert_eq!(Fingerprint::of(&short), Err(Error::InvalidLength));
        let mut one = owner();
        one.remove(SigAlg::MlDsa87);
        assert_eq!(Fingerprint::of(&one), Err(Error::AlgorithmSet));
    }

    #[test]
    fn text_form_is_strict() {
        let text = Fingerprint([0xa5; 32]).to_base32();
        assert_eq!(Fingerprint::from_base32(&text), Ok(Fingerprint([0xa5; 32])));
        assert_eq!(
            Fingerprint::from_base32(&text.to_uppercase()),
            Err(Error::InvalidBase32)
        );
        assert_eq!(
            Fingerprint::from_base32(&text[..51]),
            Err(Error::InvalidLength)
        );
        let padded = alloc::format!("{text}====");
        assert_eq!(Fingerprint::from_base32(&padded), Err(Error::InvalidLength));
        let mut with_pad = String::from(&text[..48]);
        with_pad.push_str("====");
        assert_eq!(
            Fingerprint::from_base32(&with_pad),
            Err(Error::InvalidBase32)
        );
        // 32 bytes are 256 bits in 52 characters (260 bits): the last
        // character's low 4 bits are unused and must be zero.
        let zero = Fingerprint([0; 32]).to_base32();
        assert_eq!(zero, "a".repeat(52));
        let mut flipped = String::from(&zero[..51]);
        flipped.push('b');
        assert_eq!(
            Fingerprint::from_base32(&flipped),
            Err(Error::InvalidBase32)
        );
    }
}
