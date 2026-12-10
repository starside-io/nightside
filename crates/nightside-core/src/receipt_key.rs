// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The derivations from a receipt phrase (spec/sealing.md S17, S18), and
//! sealing a message that carries a receipt.
//!
//! ```text
//! PRK_r = HKDF-Extract(salt = RECEIPT_SALT, IKM = phrase bytes)
//! token = HKDF-Expand(PRK_r, info = TOKEN_INFO, L = 32)
//! id    = SHA-256(ID_PREFIX || token)
//! seed  = HKDF-Expand(PRK_r, info = REPLY_INFO || be(suite, 2), L = 32)
//! ```
//!
//! The reply key pair is the KEM's own key generation from `seed`
//! (`kem_key_gen_derand` of `hpke-rs-libcrux`), and `seed` is the private
//! key itself, in the form [`crate::PrivateKey`] already has.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use hpke_rs_crypto::HpkeCrypto;
use hpke_rs_libcrux::HpkeLibcrux;
use zeroize::{Zeroize, Zeroizing};

use crate::base32;
use crate::envelope_id::sha256;
use crate::error::Error;
use crate::ids::SuiteId;
use crate::part_key::{hkdf_expand, hkdf_extract};
use crate::phrase::ReceiptPhrase;
use crate::receipt::{
    ID_PREFIX, RECEIPT_SALT, RECEIPT_TOKEN_LEN, REPLY_INFO, ReceiptId, TOKEN_INFO, parse_text,
};
use crate::secret::SECRET_LEN;
use crate::types::HpkePublic;
use crate::wrap::{kem, public_key_len};

/// `PRK_r`: the pseudorandom key every receipt value is expanded from
/// (S17). Wiped on drop; never printed.
///
/// The sender derives it from the phrase. The drop never has it: it gets
/// only the token, from which `PRK_r` cannot be recovered.
pub struct ReceiptSecret([u8; SECRET_LEN]);

impl ReceiptSecret {
    /// `PRK_r = HKDF-Extract(salt = "nightside v1 receipt", IKM = phrase
    /// bytes)` with HKDF-SHA256 (S17).
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if the HKDF implementation refuses its
    /// input, which it does not.
    pub fn derive(phrase: &ReceiptPhrase) -> Result<Self, Error> {
        let mut prk = Self([0u8; SECRET_LEN]);
        hkdf_extract(&mut prk.0, RECEIPT_SALT, phrase.as_bytes())?;
        Ok(prk)
    }

    /// The receipt token: `HKDF-Expand(PRK_r, "nightside v1 receipt
    /// token", 32)` (S17).
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if the HKDF implementation refuses its
    /// input, which it does not.
    pub fn token(&self) -> Result<ReceiptToken, Error> {
        let mut token = ReceiptToken([0u8; RECEIPT_TOKEN_LEN]);
        hkdf_expand(&mut token.0, &self.0, TOKEN_INFO)?;
        Ok(token)
    }

    /// The receipt id of this phrase: the id of its token (S17).
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if HKDF or SHA-256 refuse their input,
    /// which they do not.
    pub fn receipt_id(&self) -> Result<ReceiptId, Error> {
        self.token()?.receipt_id()
    }

    /// The reply key seed for `suite`: `HKDF-Expand(PRK_r, "nightside v1
    /// reply key" || be(suite, 2), 32)` (S18). It is the reply private key.
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if the HKDF implementation refuses its
    /// input, which it does not.
    pub fn reply_seed(&self, suite: SuiteId) -> Result<ReplySeed, Error> {
        let mut seed = ReplySeed {
            suite,
            seed: [0u8; SECRET_LEN],
        };
        hkdf_expand(&mut seed.seed, &self.0, &reply_info(suite)?)?;
        Ok(seed)
    }

    /// The reply public key for `suite`, as the manifest's `reply`
    /// (`{1: suite, 2: public}`, S18).
    ///
    /// # Errors
    ///
    /// As [`ReplySeed::public_key`].
    pub fn reply_public_key(&self, suite: SuiteId) -> Result<HpkePublic, Error> {
        self.reply_seed(suite)?.public_key()
    }

    /// The reply private key for `suite`, to open the reply with kid
    /// `reply` (S18).
    ///
    /// # Errors
    ///
    /// As [`ReplySeed::private_key`].
    #[cfg(feature = "open")]
    pub fn reply_private_key(&self, suite: SuiteId) -> Result<crate::PrivateKey, Error> {
        self.reply_seed(suite)?.private_key()
    }

    /// **Hazmat: exports secret key material.** Only with the `hazmat`
    /// feature, for test vector generation. Anyone holding these bytes can
    /// ask the drop about the receipt and open the reply.
    #[cfg(feature = "hazmat")]
    pub const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl Drop for ReceiptSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ReceiptSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReceiptSecret(..)")
    }
}

/// `REPLY_INFO || be(suite, 2)` (S18).
fn reply_info(suite: SuiteId) -> Result<[u8; 24], Error> {
    let mut info = [0u8; 24];
    let (prefix, id) = info.split_at_mut(REPLY_INFO.len());
    prefix.copy_from_slice(REPLY_INFO);
    let wire = u16::try_from(suite.to_wire()).map_err(|_| Error::OutOfRange)?;
    id.copy_from_slice(&wire.to_be_bytes());
    Ok(info)
}

/// A receipt token (S17): what the sender shows the drop in
/// `GET {addr}/receipts/{token}` (spec/carriers/http.md H32).
///
/// A capability: whoever holds it can read the receipt's status and fetch
/// the sealed reply. Wiped on drop; its `Debug` prints no bytes. A
/// distinct type from [`ReceiptId`], so it cannot be passed where an id is
/// expected.
pub struct ReceiptToken([u8; RECEIPT_TOKEN_LEN]);

impl ReceiptToken {
    /// Takes the 32 bytes of a token.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; RECEIPT_TOKEN_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }

    /// Parses the 52-character text form of H32 strictly (lowercase base32
    /// without padding).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `text` is 52 characters, and
    /// [`Error::InvalidBase32`] for any character outside the lowercase
    /// alphabet or non-zero unused trailing bits.
    pub fn from_base32(text: &str) -> Result<Self, Error> {
        let mut bytes = parse_text(text)?;
        let token = Self(bytes);
        bytes.zeroize();
        Ok(token)
    }

    /// The text form of H32, for the request path: lowercase base32
    /// without padding, 52 characters. The string is not wiped; the
    /// caller drops it as soon as the request is sent.
    pub fn to_base32(&self) -> String {
        base32::encode(&self.0)
    }

    /// The token bytes.
    pub const fn as_bytes(&self) -> &[u8; RECEIPT_TOKEN_LEN] {
        &self.0
    }

    /// The receipt id of this token: `SHA-256("nightside v1 receipt id" ||
    /// token)` (S17), as a drop computes it to find the receipt (H32).
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if SHA-256 refuses its input, which it
    /// does not.
    pub fn receipt_id(&self) -> Result<ReceiptId, Error> {
        let mut input = Zeroizing::new([0u8; ID_PREFIX.len() + RECEIPT_TOKEN_LEN]);
        let (prefix, token) = input.split_at_mut(ID_PREFIX.len());
        prefix.copy_from_slice(ID_PREFIX);
        token.copy_from_slice(&self.0);
        sha256(input.as_slice()).map(ReceiptId)
    }
}

impl Drop for ReceiptToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ReceiptToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReceiptToken(..)")
    }
}

/// The reply key seed of one suite (S18): the reply private key, in
/// exactly the form recipient private keys have (the 32-byte seed the KEM
/// expands). Wiped on drop; never printed.
pub struct ReplySeed {
    suite: SuiteId,
    seed: [u8; SECRET_LEN],
}

impl ReplySeed {
    /// The suite this seed was derived for.
    pub const fn suite(&self) -> SuiteId {
        self.suite
    }

    /// The KEM key pair from the seed: `kem_key_gen_derand` of
    /// `hpke-rs-libcrux` 0.8.1 (X-Wing `GenerateKeyPairDerand`, or
    /// MLKEM1024-P384 expanded from its 32-byte seed), checked to give a
    /// public key of the suite's length and the seed back as private key.
    fn key_pair(&self) -> Result<Vec<u8>, Error> {
        let (public, private) =
            <HpkeLibcrux as HpkeCrypto>::kem_key_gen_derand(kem(self.suite), &self.seed)
                .map_err(|_| Error::CryptoLibrary)?;
        let private = Zeroizing::new(private);
        if public.len() != public_key_len(self.suite) {
            return Err(Error::InvalidLength);
        }
        if private.as_slice() != self.seed.as_slice() {
            return Err(Error::CryptoLibrary);
        }
        Ok(public)
    }

    /// The reply public key, `{1: suite, 2: public}` (S18).
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if key generation from the seed fails
    /// (for `mlkem1024-p384`, with negligible probability, when the P-384
    /// scalar sampling rejects every candidate: the redraw rule of S18,
    /// which [`ReceiptPhrase::draw`] applies), and
    /// [`Error::InvalidLength`] if the library returned a key of an
    /// unexpected length.
    pub fn public_key(&self) -> Result<HpkePublic, Error> {
        Ok(HpkePublic {
            suite: self.suite,
            key: self.key_pair()?,
        })
    }

    /// The reply private key: the seed itself, for the suite. Checks first
    /// that the KEM accepts the seed.
    ///
    /// # Errors
    ///
    /// As [`ReplySeed::public_key`].
    #[cfg(feature = "open")]
    pub fn private_key(&self) -> Result<crate::PrivateKey, Error> {
        self.key_pair()?;
        crate::PrivateKey::from_bytes(self.suite, &self.seed)
    }

    /// **Hazmat: exports secret key material.** Only with the `hazmat`
    /// feature, for test vector generation. Anyone holding these bytes can
    /// open the reply.
    #[cfg(feature = "hazmat")]
    pub const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.seed
    }
}

impl Drop for ReplySeed {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for ReplySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplySeed")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// The header `receipt` and manifest `reply` a receipt sets on a message
/// of `suite` and `profile`, after the checks of S18.
#[cfg(feature = "seal")]
fn receipt_fields(
    receipt: &ReceiptSecret,
    suite: SuiteId,
    profile: crate::ids::ProfileId,
    existing_receipt: Option<&[u8]>,
    existing_reply: Option<&HpkePublic>,
) -> Result<(Vec<u8>, HpkePublic), Error> {
    if !crate::reply::allows_replies(profile)
        || existing_receipt.is_some()
        || existing_reply.is_some()
    {
        return Err(Error::ReceiptNotAllowed);
    }
    let id = receipt.receipt_id()?;
    let reply = receipt.reply_public_key(suite)?;
    Ok((id.as_bytes().to_vec(), reply))
}

/// Seals a message that carries a receipt (S17, S18): exactly
/// [`crate::seal`], with the header's `receipt` (key 3) set to the receipt
/// id and the manifest's `reply` (key 4) set to the reply public key for
/// the message's suite.
///
/// `message.receipt` and `message.reply` must be `None`: the receipt sets
/// them. `entropy` is used exactly as [`crate::seal`] uses it.
///
/// # Errors
///
/// - [`Error::ReceiptNotAllowed`] if the profile has no replies (`secret`,
///   `file`, `report`, `hook`), or the message already sets `receipt` or
///   `reply`.
/// - [`Error::CryptoLibrary`] if the reply key cannot be generated for the
///   suite (draw the phrase with [`ReceiptPhrase::draw`] for this suite and
///   it always can).
/// - Every error of [`crate::seal`].
#[cfg(feature = "seal")]
pub fn seal_with_receipt(
    message: &crate::Message<'_>,
    recipients: &[crate::RecipientPublicKey<'_>],
    receipt: &ReceiptSecret,
    entropy: crate::Entropy,
) -> Result<crate::Sealed, Error> {
    let (id, reply) = receipt_fields(
        receipt,
        message.suite,
        message.profile,
        message.receipt.as_deref(),
        message.reply.as_ref(),
    )?;
    let mut with = message.clone();
    with.receipt = Some(id);
    with.reply = Some(reply);
    crate::seal(&with, recipients, entropy)
}

#[cfg(feature = "seal")]
impl crate::Sealer {
    /// [`crate::Sealer::new`] for a message that carries a receipt: the
    /// header's `receipt` is the receipt id and the manifest's `reply` the
    /// reply public key for the message's suite (S17, S18). The bytes are
    /// those of [`seal_with_receipt`] for the same message.
    ///
    /// # Errors
    ///
    /// [`Error::ReceiptNotAllowed`] as for [`seal_with_receipt`], and
    /// every error of [`crate::Sealer::new`].
    pub fn new_with_receipt(
        message: &crate::StreamMessage<'_>,
        recipients: &[crate::RecipientPublicKey<'_>],
        receipt: &ReceiptSecret,
        entropy: crate::Entropy,
    ) -> Result<Self, Error> {
        let (id, reply) = receipt_fields(
            receipt,
            message.suite,
            message.profile,
            message.receipt.as_deref(),
            message.reply.as_ref(),
        )?;
        let mut with = message.clone();
        with.receipt = Some(id);
        with.reply = Some(reply);
        Self::new(&with, recipients, entropy)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::types::test_util::hex;

    const S17: &str = "absurd baffle cable dagger eagle fabric gadget habitat ice jaguar";

    fn secret(text: &str) -> ReceiptSecret {
        ReceiptSecret::derive(&ReceiptPhrase::from_canonical_bytes(text.as_bytes()).unwrap())
            .unwrap()
    }

    /// The earlier S17 example (`s17-example`, derivation only: two of its
    /// words are not on the list), with the values the spec printed for
    /// it. spec/sealing.md now prints `s17-listed`, checked by the vector
    /// tests.
    #[test]
    fn s17_worked_example() {
        let s = secret(S17);
        let mut prk = [0u8; 32];
        hkdf_extract(&mut prk, RECEIPT_SALT, S17.as_bytes()).unwrap();
        assert_eq!(
            prk.to_vec(),
            hex("b2c9c5d5f48c675f80bbf5ed8ccccedd6b13be34820dcf584c5d3e4df79ed365")
        );
        assert_eq!(s.0, prk);
        let token = s.token().unwrap();
        assert_eq!(
            token.as_bytes().to_vec(),
            hex("52cf1db292ed72610ace15d4d40dc4c535cad1110e4d75f1641afd88502ba97a")
        );
        assert_eq!(
            token.to_base32(),
            "klhr3mus5vzgccwocxknidoeyu24vuirbzgxl4ledl6yqublvf5a"
        );
        let id = s.receipt_id().unwrap();
        assert_eq!(
            id.as_bytes().to_vec(),
            hex("6164b221c1139522cd5b7b395b0e181bc80c0715512821124046277f867a52f4")
        );
        assert_eq!(token.receipt_id().unwrap(), id);
        let parsed = ReceiptToken::from_base32(&token.to_base32()).unwrap();
        assert_eq!(parsed.as_bytes(), token.as_bytes());
    }

    /// The worked example spec/sealing.md S17 prints now (`s17-listed`):
    /// the phrase and its values, copied from the spec text.
    #[test]
    fn s17_listed_example_as_spec_prints() {
        const PHRASE: &str = "absurd baffle cable dagger eagle fabric gallery habitat ice jacket";
        const PRK_R: &str = "5ed8b0f2030bb7a4de7c43b25664aca85487d89d191fff96d7c22e9bfa8c3ad4";
        const TOKEN: &str = "f1f794655d2d0ff6d7e6f5aba9670885d1c490b4f3588db1d3621bfabb152a1a";
        const TOKEN_TEXT: &str = "6h3zizk5fuh7nv7g6wv2szyiqxi4jefu6nmi3motmin7voyvfina";
        const ID: &str = "c3d8aa44c3d69718666c672f15bdfcd72ebb69474a57105b12e3c05a3f9863aa";
        assert_eq!(PHRASE.len(), 66);
        #[cfg(feature = "receipt")]
        assert_eq!(ReceiptPhrase::parse(PHRASE).unwrap().as_str(), PHRASE);
        let s = secret(PHRASE);
        assert_eq!(s.0.to_vec(), hex(PRK_R));
        let token = s.token().unwrap();
        assert_eq!(token.as_bytes().to_vec(), hex(TOKEN));
        assert_eq!(token.to_base32(), TOKEN_TEXT);
        assert_eq!(s.receipt_id().unwrap().as_bytes().to_vec(), hex(ID));
        assert_eq!(token.receipt_id().unwrap(), s.receipt_id().unwrap());
    }

    #[test]
    fn reply_info_bytes() {
        assert_eq!(
            reply_info(SuiteId::MlKem1024P384).unwrap().to_vec(),
            hex("6e6967687473696465207631207265706c79206b65790051")
        );
        assert_eq!(
            reply_info(SuiteId::XWing).unwrap().to_vec(),
            hex("6e6967687473696465207631207265706c79206b6579647a")
        );
    }

    /// The seed is the KEM private key: expanding it gives the public key,
    /// and each suite has its own seed.
    #[test]
    fn reply_keys_per_suite() {
        let s = secret(S17);
        let a = s.reply_seed(SuiteId::MlKem1024P384).unwrap();
        let b = s.reply_seed(SuiteId::XWing).unwrap();
        assert_ne!(a.seed, b.seed);
        assert_eq!(a.suite(), SuiteId::MlKem1024P384);
        for seed in [a, b] {
            let pk = seed.public_key().unwrap();
            assert_eq!(pk.suite, seed.suite());
            assert_eq!(pk.key.len(), public_key_len(seed.suite()));
            let (again, sk) =
                <HpkeLibcrux as HpkeCrypto>::kem_key_gen_derand(kem(seed.suite()), &seed.seed)
                    .unwrap();
            assert_eq!(again, pk.key);
            assert_eq!(sk.as_slice(), &seed.seed);
            assert_eq!(s.reply_public_key(seed.suite()).unwrap(), pk);
        }
    }

    #[test]
    fn debug_hides_secrets() {
        let s = secret(S17);
        assert_eq!(format!("{s:?}"), "ReceiptSecret(..)");
        assert_eq!(format!("{:?}", s.token().unwrap()), "ReceiptToken(..)");
        assert_eq!(
            format!("{:?}", s.reply_seed(SuiteId::XWing).unwrap()),
            "ReplySeed { suite: XWing, .. }"
        );
    }

    /// Changing any context string, or the phrase, changes every output.
    #[test]
    fn domain_separation() {
        let s = secret(S17);
        let token = s.token().unwrap();
        let id = s.receipt_id().unwrap();
        let seeds = [
            s.reply_seed(SuiteId::MlKem1024P384).unwrap().seed,
            s.reply_seed(SuiteId::XWing).unwrap().seed,
        ];
        // Another salt gives another PRK_r, so every output moves.
        let mut other = [0u8; 32];
        hkdf_extract(&mut other, b"nightside v1 receipT", S17.as_bytes()).unwrap();
        assert_ne!(other, s.0);
        let mut other_token = [0u8; 32];
        hkdf_expand(&mut other_token, &other, TOKEN_INFO).unwrap();
        assert_ne!(&other_token, token.as_bytes());
        // Another token info.
        let mut t2 = [0u8; 32];
        hkdf_expand(&mut t2, &s.0, b"nightside v1 receipt tokeN").unwrap();
        assert_ne!(&t2, token.as_bytes());
        // Another id prefix.
        let mut input = alloc::vec::Vec::from(&b"nightside v1 receipt iD"[..]);
        input.extend_from_slice(token.as_bytes());
        assert_ne!(sha256(&input).unwrap(), id.0);
        // The token, the id and both seeds are all distinct.
        let all = [*token.as_bytes(), id.0, seeds[0], seeds[1], s.0];
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
        // Another reply info.
        let mut seed = [0u8; 32];
        let mut info = reply_info(SuiteId::XWing).unwrap();
        info[0] ^= 1;
        hkdf_expand(&mut seed, &s.0, &info).unwrap();
        assert_ne!(seed, seeds[1]);
        // One letter of the phrase changes everything.
        let t = secret("absurd baffle cable dagger eagle fabric gadget habitat ice jaguars");
        assert_ne!(t.token().unwrap().as_bytes(), token.as_bytes());
        assert_ne!(t.receipt_id().unwrap(), id);
        assert_ne!(t.reply_seed(SuiteId::XWing).unwrap().seed, seeds[1]);
    }

    #[test]
    fn token_text_is_strict() {
        let token = secret(S17).token().unwrap();
        let text = token.to_base32();
        assert!(ReceiptToken::from_base32(&text.to_ascii_uppercase()).is_err());
        assert_eq!(
            ReceiptToken::from_base32(&text[..51]).err(),
            Some(Error::InvalidLength)
        );
        assert_eq!(
            ReceiptToken::from_bytes(&[0; 31]).err(),
            Some(Error::InvalidLength)
        );
    }
}
