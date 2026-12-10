// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The folder rules that hash or verify, with the `drop` or `client`
//! feature: the reader decision from a file's bytes (F4), the sender's
//! checks before writing (F5) and the descriptor in the folder (F6).

use core::fmt;

use nightside_core::{
    Descriptor, Envelope, EnvelopeId, Error, FULL, Fingerprint, Header, TAG, WRAPPED_KEY_LEN,
    chunk_count, enc_len, sealed_chunk_len,
};

use super::{Decision, decide, first_byte_ok};
use crate::http::ErrorCode;

/// F4 steps 2 to 5 for the file named `{name_id}.nightside` whose bytes
/// are `bytes`: [`Decision::Skip`] when `held` (the bytes are not looked
/// at), [`Decision::Leave`] when they do not start with a CBOR array head
/// or do not decode strictly as an `envelope` (spec/schema.md), and
/// otherwise [`Decision::Open`] or [`Decision::Report`] by the envelope id
/// of the exact header bytes (spec/sealing.md S3).
pub fn read_decision(name_id: &str, bytes: &[u8], held: bool) -> Decision {
    if held {
        return decide(name_id, true, None);
    }
    let found = first_byte_ok(bytes)
        .then(|| Envelope::decode(bytes).ok())
        .flatten()
        .and_then(|envelope| EnvelopeId::from_header_bytes(envelope.header_bytes()).ok());
    decide(name_id, false, found.as_ref().map(EnvelopeId::as_bytes))
}

/// The public checks of spec/carriers/http.md H6 steps 5, 7 and 8 on a
/// header, and step 6 as a folder makes it (F5): the profile is one the
/// descriptor offers, whether or not a drop takes it (folder.md,
/// "Profiles"). In H6 order, the first failing:
///
/// - suite: the header's suite is in `suites`, or [`ErrorCode::Suite`];
/// - profile: the header's profile is a key of `profiles`, or
///   [`ErrorCode::Profile`];
/// - sealing marker: no `sealed` field, or [`ErrorCode::Sealed`];
/// - recipients: every wrap's kid is a recipient with a key for the
///   suite, its `enc` is the suite's Nenc and its `key` 48 bytes, or
///   [`ErrorCode::Recipient`].
///
/// # Errors
///
/// The [`ErrorCode`] of the first failing check.
pub fn check_header(descriptor: &Descriptor, header: &Header) -> Result<(), ErrorCode> {
    if !descriptor.suites.contains(&header.suite) {
        return Err(ErrorCode::Suite);
    }
    if !descriptor.profiles.keys().any(|p| p == header.profile) {
        return Err(ErrorCode::Profile);
    }
    if header.sealed.is_some() {
        return Err(ErrorCode::Sealed);
    }
    for wrap in &header.wraps {
        let has_key = descriptor
            .recipients
            .iter()
            .find(|r| r.kid == wrap.kid)
            .is_some_and(|r| r.keys.contains_key(header.suite));
        if !has_key || wrap.enc.len() != enc_len(header.suite) || wrap.key.len() != WRAPPED_KEY_LEN
        {
            return Err(ErrorCode::Recipient);
        }
    }
    Ok(())
}

/// The sender's checks before writing a compact envelope into a folder
/// (F3 "Size", F5), in this order, the first failing:
///
/// - size: at most the descriptor's `limits.message`, or
///   [`ErrorCode::TooLarge`] (a folder has no compact cap);
/// - H6 step 4, decode: strictly one `envelope`, or
///   [`ErrorCode::Malformed`];
/// - H6 steps 5 to 8 as [`check_header`] makes them;
/// - H6 step 9, layout: the part count and every chunk length match the
///   header, and part 0's chunks are whole but the last, which is 17 to
///   1,048,592 bytes, or [`ErrorCode::Layout`].
///
/// Returns the envelope id. A sealer that follows spec/sealing.md passes
/// every check by construction.
///
/// # Errors
///
/// The [`ErrorCode`] of the first failing check.
pub fn check_envelope(descriptor: &Descriptor, bytes: &[u8]) -> Result<EnvelopeId, ErrorCode> {
    if bytes.len() as u64 > descriptor.limits.message {
        return Err(ErrorCode::TooLarge);
    }
    let envelope = Envelope::decode(bytes).map_err(|_| ErrorCode::Malformed)?;
    check_header(descriptor, envelope.header())?;
    if !layout_ok(&envelope) {
        return Err(ErrorCode::Layout);
    }
    EnvelopeId::from_header_bytes(envelope.header_bytes()).map_err(|_| ErrorCode::Malformed)
}

/// H6 step 9 (decision 20 of spec/carriers/http.md).
fn layout_ok(envelope: &Envelope<'_>) -> bool {
    let sizes = &envelope.header().sizes;
    let parts = envelope.parts();
    if Some(parts.len()) != sizes.len().checked_add(1) {
        return false;
    }
    let Some((part0, rest)) = parts.split_first() else {
        return false;
    };
    for (&padded, chunks) in sizes.iter().zip(rest) {
        if chunks.len() as u64 != chunk_count(padded) {
            return false;
        }
        for (i, chunk) in chunks.iter().enumerate() {
            if sealed_chunk_len(padded, i as u64).ok() != Some(chunk.len()) {
                return false;
            }
        }
    }
    match part0.split_last() {
        Some((last, full)) => {
            full.iter().all(|c| c.len() == FULL) && (TAG + 1..=FULL).contains(&last.len())
        }
        None => false,
    }
}

/// Why a sender's client refuses `nightside-descriptor.cbor` (F6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorRefusal {
    /// The bytes do not decode strictly as a descriptor.
    Decode(Error),
    /// An owner signature does not verify.
    Signature(Error),
    /// Both signatures verify, but the owner fingerprint is not the one
    /// the sender pinned.
    Fingerprint {
        /// The descriptor's owner fingerprint.
        found: Fingerprint,
    },
}

impl fmt::Display for DescriptorRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "the descriptor does not decode: {e}"),
            Self::Signature(e) => write!(f, "the descriptor's signatures do not verify: {e}"),
            Self::Fingerprint { found } => write!(
                f,
                "the descriptor's owner fingerprint {} is not the pinned one",
                found.to_base32()
            ),
        }
    }
}

/// F6: decodes `nightside-descriptor.cbor` strictly, verifies both owner
/// signatures, and checks its owner fingerprint against `pinned`, a
/// fingerprint the sender has from somewhere other than the folder, when
/// there is one. With `pinned` `None` the caller shows the fingerprint and
/// says it is unpinned.
///
/// # Errors
///
/// The first [`DescriptorRefusal`], in that order.
pub fn check_descriptor(
    bytes: &[u8],
    pinned: Option<&Fingerprint>,
) -> Result<Descriptor, DescriptorRefusal> {
    let descriptor = Descriptor::decode(bytes).map_err(DescriptorRefusal::Decode)?;
    descriptor.verify().map_err(DescriptorRefusal::Signature)?;
    let found = descriptor
        .fingerprint()
        .map_err(DescriptorRefusal::Signature)?;
    match pinned {
        Some(pin) if *pin != found => Err(DescriptorRefusal::Fingerprint { found }),
        _ => Ok(descriptor),
    }
}
