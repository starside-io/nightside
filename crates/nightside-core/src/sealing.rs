// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sealing a whole message into a compact envelope (spec/sealing.md S7).
//!
//! In memory: every part is held by the caller and the envelope is
//! returned as one byte string. The steps are those of S7, in its order:
//!
//! 1. build the manifest (each part's `size` and `sha256`);
//! 2. take the content key from the caller's randomness;
//! 3. wrap it once per recipient;
//! 4. build the header, with `sizes[n-1] = Padme(size of part n)`;
//! 5. hash the header bytes: the envelope id;
//! 6. derive the part keys;
//! 7. seal part 0 (the manifest, unpadded) and parts 1 to N, each padded
//!    with zeros to its header size, as chunks.

use alloc::string::String;
use alloc::vec::Vec;

use hpke_rs_libcrux::HpkeLibcruxPrng;
use zeroize::Zeroizing;

use crate::chunk::{CHUNK, chunk_count, chunk_plaintext_len, seal_chunk};
use crate::envelope::Envelope;
use crate::envelope_id::{EnvelopeId, sha256};
use crate::error::Error;
use crate::header::{Gate, Header, Wrap};
use crate::ids::{PartKind, ProfileId, SealingMode, SuiteId, WIRE_VERSION};
use crate::manifest::{Manifest, PartEntry, PartNo};
use crate::padme::padme;
use crate::part_key::{PartKey, Prk};
use crate::secret::{ContentKey, Entropy};
use crate::types::{HpkePublic, Kid, Sha256};
use crate::wrap::{hpke, public_key_len, wrap_with};

/// One recipient of a message: its kid and its public key for the
/// message's suite, both from the owner's descriptor.
#[derive(Clone, Debug)]
pub struct RecipientPublicKey<'a> {
    /// The recipient's kid.
    pub kid: Kid,
    /// The recipient's public key for the message's suite
    /// ([`crate::wrap::public_key_len`] bytes).
    pub public_key: &'a [u8],
}

/// One part of a message to seal: its manifest description and its
/// plaintext.
#[derive(Clone, Debug)]
pub struct MessagePart<'a> {
    /// Manifest `kind`.
    pub kind: PartKind,
    /// Manifest `name`, optional.
    pub name: Option<String>,
    /// Manifest `media`, optional.
    pub media: Option<String>,
    /// The plaintext. Its length becomes the manifest `size`, its SHA-256
    /// the manifest `sha256`.
    pub plaintext: &'a [u8],
}

/// Everything the sender chooses about a message.
#[derive(Clone, Debug)]
pub struct Message<'a> {
    /// Header `suite`: the suite of every recipient key.
    pub suite: SuiteId,
    /// Header `profile`.
    pub profile: ProfileId,
    /// Header `receipt`, optional, passed through unchanged.
    pub receipt: Option<Vec<u8>>,
    /// Header `gate`, optional, passed through unchanged.
    pub gate: Option<Gate>,
    /// Header `sealed`, optional, passed through unchanged.
    pub sealed: Option<SealingMode>,
    /// Manifest `type`.
    pub msg_type: String,
    /// Manifest `from`, optional.
    pub from: Option<String>,
    /// Manifest `body`, optional: a part number from 1 to the number of
    /// parts.
    pub body: Option<PartNo>,
    /// Manifest `reply`, optional.
    pub reply: Option<HpkePublic>,
    /// Parts 1 to N, in order. May be empty.
    pub parts: &'a [MessagePart<'a>],
}

/// A sealed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The compact envelope in deterministic CBOR: the body of
    /// `POST /v1/messages` and the contents of a `.nightside` file.
    pub envelope: Vec<u8>,
    /// The envelope id (S3).
    pub envelope_id: EnvelopeId,
}

/// Seals a message for its recipients into a compact envelope
/// (spec/sealing.md S7).
///
/// `entropy` is the only randomness (S10). It seeds one generator: the
/// content key is the first 32 bytes drawn from it, and every wrap's HPKE
/// encapsulation randomness follows from the same generator, in
/// recipient (header) order. The same message, recipients and entropy
/// give the same bytes; use fresh entropy for every message (see
/// [`Entropy`]).
///
/// The input is checked before any cryptography.
///
/// # Errors
///
/// - [`Error::Empty`] if `recipients` is empty.
/// - [`Error::DuplicateKid`] if two recipients share a kid (S13).
/// - [`Error::InvalidLength`] if a public key is not
///   [`crate::wrap::public_key_len`] bytes for the suite.
/// - [`Error::OutOfRange`] if `body` names no part, or a part is too long
///   for Padme or the header to represent.
/// - [`Error::InvalidUtf8`] if a part of kind `text` is not valid UTF-8
///   (S16).
/// - [`Error::CryptoLibrary`] if a recipient key is rejected by the KEM.
/// - Any encoding error of the header or manifest (for example a header
///   that breaks a schema rule).
pub fn seal(
    message: &Message<'_>,
    recipients: &[RecipientPublicKey<'_>],
    entropy: Entropy,
) -> Result<Sealed, Error> {
    // Checks first, before any cryptography.
    check_recipients_and_body(message.suite, recipients, message.body, message.parts.len())?;
    let mut sizes = Vec::with_capacity(message.parts.len());
    for part in message.parts {
        // A part of kind `text` is valid UTF-8 (S16).
        if part.kind == PartKind::Text && core::str::from_utf8(part.plaintext).is_err() {
            return Err(Error::InvalidUtf8);
        }
        let size = u64::try_from(part.plaintext.len()).map_err(|_| Error::OutOfRange)?;
        let padded = padme(size)?;
        // Every padded byte is sealed into memory here, so it must fit.
        usize::try_from(padded).map_err(|_| Error::OutOfRange)?;
        sizes.push(padded);
    }

    // Step 1: the manifest.
    let mut entries = Vec::with_capacity(message.parts.len());
    for part in message.parts {
        entries.push(PartEntry {
            kind: part.kind,
            name: part.name.clone(),
            media: part.media.clone(),
            size: u64::try_from(part.plaintext.len()).map_err(|_| Error::OutOfRange)?,
            sha256: Sha256(sha256(part.plaintext)?),
        });
    }
    let manifest = Manifest {
        msg_type: message.msg_type.clone(),
        from: message.from.clone(),
        body: message.body,
        reply: message.reply.clone(),
        parts: entries,
    };
    let manifest_bytes = Zeroizing::new(manifest.encode()?);

    // Steps 2 to 6: the content key, the wraps, the header, the envelope
    // id and the part keys.
    let SealedHeader {
        header,
        envelope_id,
        prk,
        ..
    } = seal_header(
        Header {
            v: WIRE_VERSION,
            suite: message.suite,
            receipt: message.receipt.clone(),
            profile: message.profile,
            wraps: Vec::new(),
            sizes,
            gate: message.gate.clone(),
            sealed: message.sealed,
        },
        recipients,
        entropy,
    )?;

    // Step 7: part 0, then parts 1 to N.
    let mut sealed_parts: Vec<Vec<Vec<u8>>> = Vec::with_capacity(message.parts.len() + 1);
    sealed_parts.push(seal_part(&prk.part_key(0)?, &manifest_bytes, None)?);
    for (index, (part, padded)) in message.parts.iter().zip(&header.sizes).enumerate() {
        let number = u64::try_from(index + 1).map_err(|_| Error::OutOfRange)?;
        sealed_parts.push(seal_part(
            &prk.part_key(number)?,
            part.plaintext,
            Some(*padded),
        )?);
    }

    let borrowed = sealed_parts
        .iter()
        .map(|chunks| chunks.iter().map(Vec::as_slice).collect())
        .collect();
    // Envelope::new encodes the header with the same deterministic encoder,
    // so its bytes are exactly the ones hashed above.
    let envelope = Envelope::new(header, borrowed)?;
    Ok(Sealed {
        envelope: envelope.encode()?,
        envelope_id,
    })
}

/// The input checks of S7 that need no part bytes, shared by [`seal`] and
/// [`crate::Sealer`]: at least one recipient, unique kids (S13), public
/// keys of the suite's length, and a `body` that names a part.
pub(crate) fn check_recipients_and_body(
    suite: SuiteId,
    recipients: &[RecipientPublicKey<'_>],
    body: Option<PartNo>,
    parts: usize,
) -> Result<(), Error> {
    if recipients.is_empty() {
        return Err(Error::Empty);
    }
    crate::types::check_unique_kids(recipients.iter().map(|r| &r.kid))?;
    if recipients
        .iter()
        .any(|r| r.public_key.len() != public_key_len(suite))
    {
        return Err(Error::InvalidLength);
    }
    let body_out_of_range =
        body.is_some_and(|b| usize::try_from(b.get()).map_or(true, |b| b > parts));
    if body_out_of_range {
        return Err(Error::OutOfRange);
    }
    Ok(())
}

/// The output of S7 steps 2 to 6.
pub(crate) struct SealedHeader {
    /// The header, wraps included.
    pub(crate) header: Header,
    /// Its deterministic CBOR, as hashed.
    pub(crate) header_bytes: Vec<u8>,
    /// The envelope id (S3).
    pub(crate) envelope_id: EnvelopeId,
    /// The PRK every part key is expanded from (S4).
    pub(crate) prk: Prk,
}

/// S7 steps 2 to 6, shared by [`seal`] and [`crate::Sealer`]. `header`
/// holds every field but the wraps, which must be empty.
///
/// `entropy` seeds the one generator: the content key is its first 32
/// bytes, then every wrap's encapsulation randomness in recipient order
/// (S10). The content key is dropped (wiped) before this returns; only the
/// PRK leaves.
pub(crate) fn seal_header(
    mut header: Header,
    recipients: &[RecipientPublicKey<'_>],
    entropy: Entropy,
) -> Result<SealedHeader, Error> {
    // Step 2: the content key, the first 32 bytes of the one generator.
    let mut prng: HpkeLibcruxPrng = entropy.into_prng()?;
    let cek = ContentKey::draw(&mut prng)?;

    // Step 3: one wrap per recipient, in order, from the same generator.
    let mut context = hpke(header.suite, prng);
    let mut wraps = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let wrapped = wrap_with(&mut context, header.suite, recipient.public_key, &cek)?;
        wraps.push(Wrap {
            kid: recipient.kid.clone(),
            enc: wrapped.enc,
            key: wrapped.key,
        });
    }
    drop(context);

    // Step 4: the header.
    header.wraps = wraps;
    let header_bytes = header.encode()?;

    // Step 5: the envelope id.
    let envelope_id = EnvelopeId::from_header_bytes(&header_bytes)?;

    // Step 6: the part keys.
    let prk = Prk::derive(&cek, &envelope_id)?;
    Ok(SealedHeader {
        header,
        header_bytes,
        envelope_id,
        prk,
    })
}

/// Seals one part as chunks (S5). With `padded` set, the plaintext is
/// padded with zeros to that size first (S6, parts 1 to N); without it the
/// plaintext is sealed as is (S12, part 0).
pub(crate) fn seal_part(
    key: &PartKey,
    plaintext: &[u8],
    padded: Option<u64>,
) -> Result<Vec<Vec<u8>>, Error> {
    let total = match padded {
        Some(p) => p,
        None => u64::try_from(plaintext.len()).map_err(|_| Error::OutOfRange)?,
    };
    let count = chunk_count(total);
    let mut chunks = Vec::new();
    let mut buffer = Zeroizing::new(Vec::with_capacity(CHUNK));
    let mut offset = 0usize;
    for index in 0..count {
        let len = chunk_plaintext_len(total, index)?;
        let end = offset.checked_add(len).ok_or(Error::OutOfRange)?;
        buffer.clear();
        // The plaintext bytes in this chunk, then zeros up to its length.
        let available = plaintext.get(offset.min(plaintext.len())..end.min(plaintext.len()));
        buffer.extend_from_slice(available.unwrap_or_default());
        buffer.resize(len, 0);
        chunks.push(seal_chunk(key, index, index + 1 == count, &buffer)?);
        offset = end;
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::chunk::{FULL, TAG, sealed_part_len};
    use crate::hpke_pq_vectors::a5;
    use crate::types::test_util::hex;

    fn message<'a>(parts: &'a [MessagePart<'a>]) -> Message<'a> {
        Message {
            suite: SuiteId::XWing,
            profile: ProfileId::Tip,
            receipt: None,
            gate: None,
            sealed: None,
            msg_type: "tip/v1".into(),
            from: None,
            body: None,
            reply: None,
            parts,
        }
    }

    fn part(plaintext: &[u8]) -> MessagePart<'_> {
        MessagePart {
            kind: PartKind::Text,
            name: None,
            media: None,
            plaintext,
        }
    }

    /// A recipient with A.5's public key, a real xwing key.
    fn recipient<'a>(pk: &'a [u8], kid: &[u8]) -> RecipientPublicKey<'a> {
        RecipientPublicKey {
            kid: Kid::new(kid).unwrap(),
            public_key: pk,
        }
    }

    #[test]
    fn rejects_bad_input_before_cryptography() {
        let pk = hex(a5::PK_RM);
        let r1 = recipient(&pk, b"k1");
        let parts = [part(b"hi")];
        let msg = message(&parts);
        assert_eq!(
            seal(&msg, &[], Entropy::new([1; 32])).unwrap_err(),
            Error::Empty
        );
        assert_eq!(
            seal(&msg, &[r1.clone(), r1.clone()], Entropy::new([1; 32])).unwrap_err(),
            Error::DuplicateKid
        );
        let short = recipient(&pk[..1_215], b"k2");
        assert_eq!(
            seal(&msg, &[r1.clone(), short], Entropy::new([1; 32])).unwrap_err(),
            Error::InvalidLength
        );
        let mut other_suite = message(&parts);
        other_suite.suite = SuiteId::MlKem1024P384;
        assert_eq!(
            seal(
                &other_suite,
                core::slice::from_ref(&r1),
                Entropy::new([1; 32])
            )
            .unwrap_err(),
            Error::InvalidLength
        );
        let mut body = message(&parts);
        body.body = PartNo::new(2);
        assert_eq!(
            seal(&body, core::slice::from_ref(&r1), Entropy::new([1; 32])).unwrap_err(),
            Error::OutOfRange
        );
        body.body = PartNo::new(1);
        assert!(seal(&body, &[r1], Entropy::new([1; 32])).is_ok());
    }

    /// S16: a `text` part is valid UTF-8, checked strictly before any
    /// cryptography; other kinds take any bytes.
    #[test]
    fn text_parts_are_utf8() {
        let pk = hex(a5::PK_RM);
        let r1 = recipient(&pk, b"k1");
        let entropy = || Entropy::new([1; 32]);
        // A stray continuation byte, 0xff, an overlong '.', a surrogate
        // (U+D800), and a sequence cut short.
        let bad: [&[u8]; 5] = [b"a\x80", b"\xff", b"\xc0\xae", b"\xed\xa0\x80", b"\xe2\x9c"];
        for bytes in bad {
            let parts = [part(bytes)];
            assert_eq!(
                seal(&message(&parts), core::slice::from_ref(&r1), entropy()).unwrap_err(),
                Error::InvalidUtf8,
                "{bytes:02x?}"
            );
            // A valid text part before it does not help.
            let parts = [part(b"ok"), part(bytes)];
            assert_eq!(
                seal(&message(&parts), core::slice::from_ref(&r1), entropy()).unwrap_err(),
                Error::InvalidUtf8
            );
            for kind in [
                PartKind::Json,
                PartKind::File,
                PartKind::Secret,
                PartKind::Ref,
            ] {
                let parts = [MessagePart {
                    kind,
                    ..part(bytes)
                }];
                assert!(seal(&message(&parts), core::slice::from_ref(&r1), entropy()).is_ok());
            }
        }
        // Empty, ASCII, and multi-byte UTF-8 up to four bytes.
        let good: [&[u8]; 3] = [b"", b"plain", "caf\u{e9} \u{2713} \u{1f319}".as_bytes()];
        for bytes in good {
            let parts = [part(bytes)];
            assert!(seal(&message(&parts), core::slice::from_ref(&r1), entropy()).is_ok());
        }
    }

    #[test]
    fn deterministic_and_s5_shaped() {
        let pk = hex(a5::PK_RM);
        let recipients = [recipient(&pk, b"k1"), recipient(&pk, b"k2")];
        let big = vec![7u8; CHUNK + 1];
        let parts = [part(b""), part(b"123456789"), part(&big)];
        let msg = message(&parts);
        let one = seal(&msg, &recipients, Entropy::new([1; 32])).unwrap();
        let two = seal(&msg, &recipients, Entropy::new([1; 32])).unwrap();
        assert_eq!(one, two);
        let three = seal(&msg, &recipients, Entropy::new([2; 32])).unwrap();
        assert_ne!(one.envelope, three.envelope);

        let env = Envelope::decode(&one.envelope).unwrap();
        assert_eq!(
            one.envelope_id,
            EnvelopeId::from_header_bytes(env.header_bytes()).unwrap()
        );
        let header = env.header();
        assert_eq!(header.sizes, [0, 10, 1_081_344]);
        assert_eq!(header.wraps.len(), 2);
        // Two wraps to the same key from one generator still differ.
        assert_ne!(header.wraps[0].enc, header.wraps[1].enc);
        assert_eq!(env.parts().len(), 4);
        let lens: vec::Vec<vec::Vec<usize>> = env
            .parts()
            .iter()
            .map(|p| p.iter().map(|c| c.len()).collect())
            .collect();
        assert_eq!(lens[1], [TAG]);
        assert_eq!(lens[2], [10 + TAG]);
        assert_eq!(lens[3], [FULL, 32_768 + TAG]);
        assert_eq!(sealed_part_len(1_081_344), Ok(1_081_376));
    }

    #[test]
    fn sha256_of_long_input() {
        let data: vec::Vec<u8> = (0..2 * CHUNK + 7).map(|i| (i % 251) as u8).collect();
        // Python hashlib.sha256(bytes(i % 251 for i in range(2097159))).
        assert_eq!(
            sha256(&data).unwrap().to_vec(),
            hex("5320ee3c6626320e5adcd97873e01fecf5ee83d0771a64fa0598da11d4f7e20c")
        );
    }
}
