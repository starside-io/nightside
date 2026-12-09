// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The envelope id of spec/sealing.md S3: SHA-256 of the header bytes.

use alloc::string::String;

use crate::base32;
use crate::error::Error;

/// The length of an envelope id, in bytes.
pub const ENVELOPE_ID_LEN: usize = 32;

/// The length of an envelope id's text form, in characters.
pub const ENVELOPE_ID_TEXT_LEN: usize = base32::encoded_len(ENVELOPE_ID_LEN);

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

    /// The text form of spec/carriers/http.md H3: lowercase base32
    /// without padding, [`ENVELOPE_ID_TEXT_LEN`] (52) characters, the same
    /// form as the owner fingerprint.
    pub fn to_base32(&self) -> String {
        base32::encode(&self.0)
    }

    /// Parses the text form strictly. Uppercase or padded forms are not
    /// the same id (H3).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `text` is 52 characters, and
    /// [`Error::InvalidBase32`] for uppercase, padding, any other character
    /// outside the alphabet, or non-zero unused trailing bits.
    pub fn from_base32(text: &str) -> Result<Self, Error> {
        if text.len() != ENVELOPE_ID_TEXT_LEN {
            return Err(Error::InvalidLength);
        }
        let bytes = base32::decode(text)?;
        <[u8; ENVELOPE_ID_LEN]>::try_from(bytes.as_slice())
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }
}

/// SHA-256 (FIPS 180-4) computed incrementally over data given in pieces,
/// for the streaming sealer and opener: the part hash of spec/sealing.md
/// S6 without holding the part. The same library hasher as [`sha256`].
pub(crate) struct Sha256Stream(libcrux_sha2::Sha256Hasher);

impl Sha256Stream {
    /// A hasher over no data yet.
    pub(crate) fn new() -> Self {
        Self(libcrux_sha2::Sha256Hasher::new())
    }

    /// Feeds `data`, in pieces of at most [`crate::CHUNK`] bytes.
    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        for piece in data.chunks(crate::chunk::CHUNK) {
            self.0.update(piece).map_err(|_| Error::CryptoLibrary)?;
        }
        Ok(())
    }

    /// The digest of everything fed.
    pub(crate) fn finish(self) -> [u8; 32] {
        let mut digest = [0u8; 32];
        self.0.finish(&mut digest);
        digest
    }
}

impl core::fmt::Debug for Sha256Stream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sha256Stream(..)")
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

    /// Fed in any pieces, the stream gives the one-shot digest.
    #[test]
    fn stream_equals_one_shot() {
        let data: alloc::vec::Vec<u8> = (0..3_000u32).map(|i| (i % 251) as u8).collect();
        for cut in [0, 1, 63, 64, 65, 1_000, 2_999, 3_000] {
            let mut s = Sha256Stream::new();
            s.update(&data[..cut]).unwrap();
            s.update(&[]).unwrap();
            s.update(&data[cut..]).unwrap();
            assert_eq!(s.finish(), sha256(&data).unwrap(), "cut {cut}");
        }
    }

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

    /// spec/carriers/http.md H9: the id of xwing-one-recipient and its
    /// 52-character text form.
    #[test]
    fn text_form() {
        let id = EnvelopeId(
            hex("2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5")
                .try_into()
                .unwrap(),
        );
        let text = "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq";
        assert_eq!(id.to_base32(), text);
        assert_eq!(EnvelopeId::from_base32(text), Ok(id));
        assert_eq!(ENVELOPE_ID_TEXT_LEN, 52);
        let upper = text.to_ascii_uppercase();
        assert_eq!(EnvelopeId::from_base32(&upper), Err(Error::InvalidBase32));
        assert_eq!(
            EnvelopeId::from_base32(&text[..51]),
            Err(Error::InvalidLength)
        );
        let padded = alloc::format!("{text}====");
        assert_eq!(EnvelopeId::from_base32(&padded), Err(Error::InvalidLength));
        // The last character holds 3 unused bits; setting one fails.
        let mut bad = alloc::string::String::from(&text[..51]);
        bad.push('r');
        assert_eq!(EnvelopeId::from_base32(&bad), Err(Error::InvalidBase32));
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
