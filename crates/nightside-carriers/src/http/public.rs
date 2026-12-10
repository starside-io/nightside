// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The public checks of spec/carriers/http.md H6 that need only the
//! header, the chunk lengths and the descriptor: steps 5 to 8 on a header
//! and step 9 on a layout. Shared by the drop ([`super::check`]) and the
//! folder carrier (spec/carriers/folder.md, F5), which differ only in the
//! profile rule of step 6, passed in by the caller.

use nightside_core::{
    Descriptor, Envelope, FULL, Header, ProfileId, TAG, WRAPPED_KEY_LEN, chunk_count, enc_len,
    sealed_chunk_len,
};

use super::error::ErrorCode;

/// H6 steps 5 to 8 on a decoded header, in that order, the first failing:
///
/// - 5, suite: the header's suite is in `suites`, or `suite`;
/// - 6, profile: `profile` gives `Some` for the header's profile, or
///   `profile` (a drop: offered and taken by this drop, H11; a folder:
///   offered by the descriptor, folder.md "Profiles");
/// - 7, sealing marker: no `sealed` field, or `sealed`;
/// - 8, recipients: every wrap's kid is a recipient with a key for the
///   suite, its `enc` is the suite's Nenc and its `key` 48 bytes, or
///   `recipient`.
///
/// Returns what `profile` gave.
pub(crate) fn check_header<T>(
    descriptor: &Descriptor,
    header: &Header,
    profile: impl FnOnce(ProfileId) -> Option<T>,
) -> Result<T, ErrorCode> {
    if !descriptor.suites.contains(&header.suite) {
        return Err(ErrorCode::Suite);
    }
    let taken = profile(header.profile).ok_or(ErrorCode::Profile)?;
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
    Ok(taken)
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

/// H6 step 9 (decision 20): the part count and every chunk length match
/// the header, and part 0 is laid out as [`part0_layout_ok`] says.
pub(crate) fn layout_ok(envelope: &Envelope<'_>) -> bool {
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
    part0_layout_ok(part0)
}
