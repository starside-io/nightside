// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The envelope id of spec/sealing.md S3: SHA-256 of the header bytes.

use crate::error::Error;

/// The length of an envelope id, in bytes.
pub const ENVELOPE_ID_LEN: usize = 32;

/// The envelope id: SHA-256 (FIPS 180-4) over the deterministic CBOR bytes
/// of a header (spec/sealing.md S3; spec/schema.md, "Envelope id").
///
/// Public: the carrier computes it too. It is the HKDF salt of every part
/// key (S4), so it binds every part to the whole header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopeId(pub [u8; ENVELOPE_ID_LEN]);

impl EnvelopeId {
    /// Hashes the exact header bytes (S3). The caller passes the bytes it
    /// sent or received, for example [`crate::Envelope::header_bytes`]; this
    /// function does not re-encode anything.
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if the SHA-256 implementation refuses its
    /// input, which it does not: it is fed at most 1 MiB per call.
    pub fn from_header_bytes(header: &[u8]) -> Result<Self, Error> {
        sha256(header).map(Self)
    }

    /// The 32 id bytes.
    pub const fn as_bytes(&self) -> &[u8; ENVELOPE_ID_LEN] {
        &self.0
    }
}

/// SHA-256 (FIPS 180-4) of `data` of any length, fed to the incremental
/// hasher in pieces of at most [`crate::CHUNK`] bytes (one call of the
/// library takes at most `u32::MAX` bytes).
pub(crate) fn sha256(data: &[u8]) -> Result<[u8; 32], Error> {
    let mut hasher = libcrux_sha2::Sha256Hasher::new();
    for piece in data.chunks(crate::chunk::CHUNK) {
        hasher.update(piece).map_err(|_| Error::CryptoLibrary)?;
    }
    let mut digest = [0u8; 32];
    hasher.finish(&mut digest);
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_util::hex;

    /// FIPS 180-4 / NIST CSRC example "SHA256.pdf", one-block message
    /// "abc", and the two-block message
    /// "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".
    #[test]
    fn sha256_known_answers() {
        assert_eq!(
            EnvelopeId::from_header_bytes(b"abc").unwrap().0.to_vec(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            EnvelopeId::from_header_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )
            .unwrap()
            .0
            .to_vec(),
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
        assert_eq!(
            EnvelopeId::from_header_bytes(b"").unwrap().0.to_vec(),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    /// The id is the hash of exactly the bytes given: the schema example
    /// header from test-vectors/v1, as the codec writes it again.
    #[test]
    fn hashes_exact_header_bytes() {
        use crate::header::Header;
        let bytes: &[u8] =
            include_bytes!("../../../test-vectors/v1/valid/header-schema-example.cbor");
        let header = Header::decode(bytes).unwrap();
        let id = EnvelopeId::from_header_bytes(bytes).unwrap();
        assert_eq!(
            id,
            EnvelopeId::from_header_bytes(&header.encode().unwrap()).unwrap()
        );
        let mut changed = bytes.to_vec();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_ne!(id, EnvelopeId::from_header_bytes(&changed).unwrap());
    }
}
