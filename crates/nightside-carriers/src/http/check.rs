// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The drop's checks that need no store (spec/carriers/http.md): the
//! descriptor a drop starts with (H5, H11), and the checks on a `POST
//! {addr}/messages` body (H6, steps 3 to 9).
//!
//! Nothing here opens, decrypts or parses a chunk: every check uses the
//! header, the chunk lengths and the descriptor, and nothing else.

use core::fmt;

use nightside_core::{
    Carrier, CarrierKind, Descriptor, Envelope, EnvelopeId, Error, FULL, Header, ProfileId,
    REPLY_KID, ReceiptId, ReplyObject, TAG, WRAPPED_KEY_LEN, chunk_count, compact_envelope_len,
    enc_len, sealed_chunk_len, verify_reply,
};

use super::addr::{AddrError, check_addr};
use super::error::ErrorCode;
use super::expiry::{is_taken, ttl};

/// Why a drop refuses to start with a descriptor (H5, H11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// The bytes do not decode strictly as a descriptor.
    Decode(Error),
    /// An owner signature does not verify, or the owner key or signature
    /// set is malformed (H5: refuse to start if either fails).
    Signature(Error),
    /// The descriptor offers a profile a 0.1 drop refuses: `secret`,
    /// `report`, `hook` or `agent` (H11, decision 18).
    Profile(ProfileId),
    /// An `addrs` entry of an `http` or `onion` carrier breaks H2.
    Address(AddrError),
    /// No `http` or `onion` carrier, so no owner request could ever name
    /// an address of this drop (H7 check 3).
    NoAddress,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "descriptor does not decode: {e}"),
            Self::Signature(e) => write!(f, "descriptor signature check failed: {e}"),
            Self::Profile(p) => write!(
                f,
                "descriptor offers the {p} profile, which a 0.1 drop does not take"
            ),
            Self::Address(e) => write!(f, "descriptor carrier address: {e}"),
            Self::NoAddress => f.write_str("descriptor has no http or onion carrier"),
        }
    }
}

/// The carriers of kind `http` or `onion`: the ones this API serves.
pub(crate) fn api_carriers(descriptor: &Descriptor) -> impl Iterator<Item = &Carrier> + '_ {
    descriptor
        .carriers
        .iter()
        .filter(|c| matches!(c.kind, CarrierKind::Http | CarrierKind::Onion))
}

/// The checks a drop makes on its descriptor before serving anything:
/// strict decode and both owner signatures (H5), every profile offered is
/// one a 0.1 drop takes (H11, a SHOULD this crate makes a refusal), every
/// `http` and `onion` address is well formed (H2), and there is at least
/// one.
///
/// # Errors
///
/// The first [`StartError`] found, in that order.
pub fn check_descriptor(bytes: &[u8]) -> Result<Descriptor, StartError> {
    let descriptor = Descriptor::decode(bytes).map_err(StartError::Decode)?;
    descriptor.verify().map_err(StartError::Signature)?;
    if let Some(profile) = descriptor.profiles.keys().find(|p| !is_taken(*p)) {
        return Err(StartError::Profile(profile));
    }
    let mut any = false;
    for carrier in api_carriers(&descriptor) {
        for addr in &carrier.addrs {
            check_addr(carrier.kind, addr).map_err(StartError::Address)?;
            any = true;
        }
    }
    if !any {
        return Err(StartError::NoAddress);
    }
    Ok(descriptor)
}

/// The compact cap of H6 step 3: the smaller of `limits.compact` and the
/// `max` of the carrier entry the request came through, if it has one.
/// With `carrier` `None` (the drop cannot tell), the smallest `max` of
/// the `http` and `onion` entries is used.
pub fn compact_cap(descriptor: &Descriptor, carrier: Option<&Carrier>) -> u64 {
    let max = match carrier {
        Some(c) => c.max,
        None => api_carriers(descriptor).filter_map(|c| c.max).min(),
    };
    let compact = descriptor.limits.compact;
    max.map_or(compact, |m| m.min(compact))
}

/// The message cap `M` of H23 (decision 51): the smaller of
/// `limits.message` and the `max` of the carrier entry the request came
/// through, if it has one; with `carrier` `None`, the smallest `max` of
/// the `http` and `onion` entries, as [`compact_cap`] does.
pub fn message_cap(descriptor: &Descriptor, carrier: Option<&Carrier>) -> u64 {
    let max = match carrier {
        Some(c) => c.max,
        None => api_carriers(descriptor).filter_map(|c| c.max).min(),
    };
    let message = descriptor.limits.message;
    max.map_or(message, |m| m.min(message))
}

/// Whether the descriptor lets a drop take uploads: its `limits.message`
/// is larger than its `limits.compact` (H23, decision 51). A drop whose
/// descriptor sets them equal takes no uploads.
pub fn descriptor_takes_uploads(descriptor: &Descriptor) -> bool {
    descriptor.limits.message > descriptor.limits.compact
}

/// The most chunks of parts 1 to N one upload may declare. The drop's own
/// bound, under any message cap a descriptor sets: 1,048,576 chunks, a
/// message of 1 TiB, an `upload-state` of 128 KiB of bitmaps. A header
/// over it gets 413 `too-large` at open (H24 step 6), as a message over
/// `M` does.
pub const MAX_UPLOAD_CHUNKS: u64 = 1 << 20;

/// The number of chunks of parts 1 to N of a header, or `None` past
/// `u64::MAX`.
pub fn declared_chunks(header: &Header) -> Option<u64> {
    header
        .sizes
        .iter()
        .try_fold(0u64, |sum, &p| sum.checked_add(chunk_count(p)))
}

/// The bytes of the chunks of parts 1 to N of a header (the sum of every
/// sealed chunk length), or `None` past `u64::MAX`.
pub fn declared_bytes(header: &Header) -> Option<u64> {
    header.sizes.iter().try_fold(0u64, |sum, &p| {
        sum.checked_add(nightside_core::sealed_part_len(p).ok()?)
    })
}

/// What a drop learns from a header that passes H24 steps 3 to 6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedHeader {
    /// The decoded header.
    pub header: Header,
    /// SHA-256 of the exact header bytes as received (S3).
    pub envelope_id: EnvelopeId,
    /// The message's ttl in seconds (H11).
    pub ttl: u64,
}

/// H24 steps 3 to 6 on a `POST {addr}/uploads` body, in that order,
/// returning the code of the first that fails:
///
/// - 3, size: at most [`compact_cap`], or `too-large`.
/// - 4, decode: strictly one `header`, version 1, unique kids, or
///   `malformed`.
/// - 5, H6 steps 5 to 8: `suite`, `profile`, `sealed` or `recipient`.
/// - 6, message size: the compact envelope length with part 0 at its
///   smallest (one chunk of 17 bytes) is at most [`message_cap`], and the
///   header declares at most [`MAX_UPLOAD_CHUNKS`] chunks, or `too-large`.
///
/// # Errors
///
/// The [`ErrorCode`] of the first failing step.
pub fn check_upload_header(
    descriptor: &Descriptor,
    carrier: Option<&Carrier>,
    body: &[u8],
) -> Result<AcceptedHeader, ErrorCode> {
    if body.len() as u64 > compact_cap(descriptor, carrier) {
        return Err(ErrorCode::TooLarge);
    }
    let header = Header::decode(body).map_err(|_| ErrorCode::Malformed)?;
    let ttl = check_header(descriptor, &header)?;
    let smallest = compact_envelope_len(&header, &[TAG + 1]).map_err(|_| ErrorCode::TooLarge)?;
    let chunks = declared_chunks(&header).ok_or(ErrorCode::TooLarge)?;
    if smallest > message_cap(descriptor, carrier) || chunks > MAX_UPLOAD_CHUNKS {
        return Err(ErrorCode::TooLarge);
    }
    let envelope_id = EnvelopeId::from_header_bytes(body).map_err(|_| ErrorCode::Malformed)?;
    Ok(AcceptedHeader {
        header,
        envelope_id,
        ttl,
    })
}

/// H6 steps 5 to 8 on a decoded header: suite, profile, sealing marker
/// and recipients. Returns the message's ttl.
fn check_header(descriptor: &Descriptor, header: &Header) -> Result<u64, ErrorCode> {
    if !descriptor.suites.contains(&header.suite) {
        return Err(ErrorCode::Suite);
    }
    let ttl = ttl(&descriptor.profiles, header.profile).ok_or(ErrorCode::Profile)?;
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
    Ok(ttl)
}

/// H6 step 9 for part 0 alone (H26 step 6): every chunk but the last is
/// exactly 1,048,592 bytes and the last is from 17 to 1,048,592 bytes.
/// `false` for no chunk.
pub fn part0_layout_ok<C: AsRef<[u8]>>(part0: &[C]) -> bool {
    match part0.split_last() {
        Some((last, full)) => {
            full.iter().all(|c| c.as_ref().len() == FULL)
                && (TAG + 1..=FULL).contains(&last.as_ref().len())
        }
        None => false,
    }
}

/// What a drop learns from a body that passes H6 steps 3 to 9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// SHA-256 of the exact header bytes as received (S3).
    pub envelope_id: EnvelopeId,
    /// The header's profile, one a 0.1 drop takes.
    pub profile: ProfileId,
    /// The message's ttl in seconds (H11).
    pub ttl: u64,
    /// The header's `receipt` when it is exactly 32 bytes: the receipt id
    /// a drop that offers receipts files at commit (H32). `None` for no
    /// receipt or one of another length, which is ignored (decision 68).
    pub receipt: Option<ReceiptId>,
}

/// [`check_message_via`] with the carrier named by an address: `via` is
/// the carrier address the request came through, when the caller knows
/// it. An address that is not in an `http` or `onion` carrier of the
/// descriptor counts as unknown.
pub fn check_message(
    descriptor: &Descriptor,
    via: Option<&str>,
    body: &[u8],
) -> Result<Accepted, ErrorCode> {
    let carrier =
        via.and_then(|v| api_carriers(descriptor).find(|c| c.addrs.iter().any(|a| a == v)));
    check_message_via(descriptor, carrier, body)
}

/// H6 steps 3 to 9 on a `POST {addr}/messages` body, in that order,
/// against a verified descriptor, returning the code of the first that
/// fails:
///
/// - 3, size: the body is at most [`compact_cap`], or `too-large`.
/// - 4, decode: strict decode as an `envelope`, version 1, unique kids,
///   at least one part, at least one chunk per part, or `malformed`.
/// - 5, suite: the header's suite is in `suites`, or `suite`.
/// - 6, profile: the header's profile is offered and taken (H11), or
///   `profile`.
/// - 7, sealing marker: no `sealed` field, or `sealed`.
/// - 8, recipients: every wrap's kid is a recipient with a key for the
///   suite, its `enc` is the suite's Nenc and its `key` 48 bytes, or
///   `recipient`.
/// - 9, layout: the chunk lengths match the header, or `layout`.
///
/// Steps 1 (rate) and 2 (media type) come before and steps 10 (room) and
/// 11 (commit) after; they are the handler's.
///
/// # Errors
///
/// The [`ErrorCode`] of the first failing step.
pub fn check_message_via(
    descriptor: &Descriptor,
    carrier: Option<&Carrier>,
    body: &[u8],
) -> Result<Accepted, ErrorCode> {
    if body.len() as u64 > compact_cap(descriptor, carrier) {
        return Err(ErrorCode::TooLarge);
    }
    let envelope = Envelope::decode(body).map_err(|_| ErrorCode::Malformed)?;
    let header = envelope.header();
    let ttl = check_header(descriptor, header)?;
    check_layout(&envelope).map_err(|()| ErrorCode::Layout)?;
    let envelope_id =
        EnvelopeId::from_header_bytes(envelope.header_bytes()).map_err(|_| ErrorCode::Malformed)?;
    Ok(Accepted {
        envelope_id,
        profile: header.profile,
        ttl,
        receipt: ReceiptId::from_header(header),
    })
}

/// The extra bytes a `POST {addr}/replies/{receipt-id}` body may carry on
/// top of the compact cap: the two owner signatures and their framing
/// (H33 step 2, decision 74).
pub const REPLY_OVERHEAD: u64 = 8_192;

/// The body cap of `POST {addr}/replies/{receipt-id}` for a compact cap
/// `C`: `C + 8,192` (H33 step 2, H15).
pub const fn reply_body_cap(compact_cap: u64) -> u64 {
    compact_cap.saturating_add(REPLY_OVERHEAD)
}

/// H33 steps 4 to 7 on a `POST {addr}/replies/{receipt-id}` body, in that
/// order, for a receipt already found filed under `receipt_id` (step 3),
/// returning the code of the first that fails:
///
/// - 4, decode: strictly one `reply` object, its envelope decoding as H6
///   step 4 says, or `malformed`.
/// - 5, shape, in the order of H6: the header's suite is in `suites`, or
///   `suite`; no `receipt`, `gate` or `sealed` field, or `malformed`;
///   exactly one wrap, with kid `reply`, an `enc` of the suite's Nenc and a
///   48-byte `key`, or `recipient`; the chunk lengths match the header, or
///   `layout`.
/// - 6, envelope size: the envelope is at most `compact_cap` bytes, or
///   `too-large` (a reply is compact only).
/// - 7, signature: both owner signatures verify over `reply-to-sign`
///   (spec/sealing.md S19), or `malformed`.
///
/// The reply's profile is not checked: once the message is acknowledged,
/// the drop no longer knows the profile of the message it answers.
///
/// # Errors
///
/// The [`ErrorCode`] of the first failing step.
pub fn check_reply(
    descriptor: &Descriptor,
    compact_cap: u64,
    receipt_id: &ReceiptId,
    body: &[u8],
) -> Result<(), ErrorCode> {
    let reply = ReplyObject::decode(body).map_err(|_| ErrorCode::Malformed)?;
    let envelope = Envelope::decode(&reply.envelope).map_err(|_| ErrorCode::Malformed)?;
    let header = envelope.header();
    if !descriptor.suites.contains(&header.suite) {
        return Err(ErrorCode::Suite);
    }
    if header.receipt.is_some() || header.gate.is_some() || header.sealed.is_some() {
        return Err(ErrorCode::Malformed);
    }
    let one_reply_wrap = matches!(header.wraps.as_slice(), [w]
        if w.kid.as_bytes() == REPLY_KID
            && w.enc.len() == enc_len(header.suite)
            && w.key.len() == WRAPPED_KEY_LEN);
    if !one_reply_wrap {
        return Err(ErrorCode::Recipient);
    }
    check_layout(&envelope).map_err(|()| ErrorCode::Layout)?;
    if reply.envelope.len() as u64 > compact_cap {
        return Err(ErrorCode::TooLarge);
    }
    verify_reply(&descriptor.owner, receipt_id, &reply).map_err(|_| ErrorCode::Malformed)
}

/// H6 step 9 (decision 20): the part count and every chunk length.
fn check_layout(envelope: &Envelope<'_>) -> Result<(), ()> {
    let sizes = &envelope.header().sizes;
    let parts = envelope.parts();
    if parts.len() != sizes.len().checked_add(1).ok_or(())? {
        return Err(());
    }
    let (part0, rest) = parts.split_first().ok_or(())?;
    for (&padded, chunks) in sizes.iter().zip(rest) {
        if chunks.len() as u64 != chunk_count(padded) {
            return Err(());
        }
        for (i, chunk) in chunks.iter().enumerate() {
            if sealed_chunk_len(padded, i as u64).map_err(|_| ())? != chunk.len() {
                return Err(());
            }
        }
    }
    if !part0_layout_ok(part0) {
        return Err(());
    }
    Ok(())
}
