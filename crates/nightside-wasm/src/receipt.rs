// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Receipts in the sender build (spec/sealing.md S17, S18;
//! spec/carriers/http.md H32, H35), from a phrase already in canonical
//! bytes: no wordlist is compiled in. Drawing a phrase and reading one a
//! person typed need the list and live in the receipt build
//! ([`crate::words`]).
//!
//! The phrase crosses the boundary as its canonical bytes only where it
//! must: into the calls below, which take it as `&mut [u8]` and wipe it
//! (the glue copies the wiped bytes back over the caller's buffer). No
//! handle keeps it: a streaming seal keeps the sealer, which holds the
//! receipt id and the reply public key, never the phrase.

use alloc::vec::Vec;

use nightside_carriers::http::RECEIPTS_PATH;
use nightside_core::{
    Error as CoreError, ProfileId, ReceiptPhrase, ReceiptSecret, ReceiptState, ReceiptStatus,
    SuiteId,
};

use crate::carrier::{RESULT_OK, choose_address, write_request, write_status_error};
use crate::error::{Code, Error};
use crate::layout::{Reader, Writer};
use crate::sender::{
    check_fingerprint, choose_profile, choose_suite, choose_type, parse_fingerprint, parse_profile,
    parse_suite, verified,
};

/// The receipt state `u32` for a 404: the drop knows nothing of the
/// receipt.
pub const STATE_UNKNOWN: u32 = 0;

/// The phrase from its canonical bytes (S17), checked for form only.
pub fn phrase(bytes: &[u8]) -> Result<ReceiptPhrase, Error> {
    ReceiptPhrase::from_canonical_bytes(bytes).map_err(Error::core(Code::PhraseInvalid))
}

/// `PRK_r` of a phrase given as canonical bytes.
pub fn secret(bytes: &[u8]) -> Result<ReceiptSecret, Error> {
    ReceiptSecret::derive(&phrase(bytes)?).map_err(Error::core(Code::Internal))
}

/// A core error of sealing with a receipt, under its code.
pub fn receipt_error(e: CoreError) -> Error {
    let code = match e {
        CoreError::ReceiptNotAllowed => Code::ReceiptRefused,
        CoreError::InvalidUtf8 => Code::TextInvalid,
        CoreError::PartSize => Code::PartSize,
        _ => Code::Internal,
    };
    Error::Core(code, e)
}

/// The `receipt_derive` export: `token (32 bytes), token text (52 bytes),
/// receipt id (32 bytes), receipt id text (52 bytes)` of a phrase in
/// canonical bytes (S17). `PRK_r` stays in the module.
pub fn derive(phrase_bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let secret = secret(phrase_bytes)?;
    let token = secret.token().map_err(Error::core(Code::Internal))?;
    let id = secret.receipt_id().map_err(Error::core(Code::Internal))?;
    let mut w = Writer::with_capacity(168);
    w.raw(token.as_bytes());
    w.raw(token.to_base32().as_bytes());
    w.raw(id.as_bytes());
    w.raw(id.to_base32().as_bytes());
    Ok(w.finish())
}

/// The `reply_public_key` export: the reply public key of a phrase for a
/// suite (S18), the manifest's `reply` key bytes.
pub fn reply_public_key(phrase_bytes: &[u8], suite: &str) -> Result<Vec<u8>, Error> {
    let suite = parse_suite(suite)?;
    let key = secret(phrase_bytes)?
        .reply_public_key(suite)
        .map_err(Error::core(Code::Internal))?;
    Ok(key.key.clone())
}

/// The `receipt_choice` export: the profile and suite a seal with these
/// options would use (the selection rules of `seal`), and whether that
/// profile takes replies (S18). The wrapper uses it to apply the default of
/// decision 77 (a receipt for `tip` and `contact`) before drawing a phrase.
///
/// `request = opt text fingerprint, opt text type, opt text profile, opt
/// text suite`, checked in the order `seal` checks them, so a failure is
/// the one `seal` would report; returns `text profile, text suite, u32
/// replies (0 or 1)`.
pub fn choice(descriptor: &[u8], request: &[u8]) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(request);
    let expected = r.opt_text()?.map(parse_fingerprint).transpose()?;
    let msg_type = r.opt_text()?;
    let profile = r.opt_text()?.map(parse_profile).transpose()?;
    let suite = r.opt_text()?.map(parse_suite).transpose()?;
    r.finish()?;
    let d = verified(descriptor)?;
    check_fingerprint(expected.as_ref(), &d)?;
    choose_type(msg_type, &d)?;
    let profile: ProfileId = choose_profile(profile, &d)?;
    let suite: SuiteId = choose_suite(suite, &d)?;
    let mut w = Writer::with_capacity(48);
    w.text(profile.name())?;
    w.text(suite.name())?;
    w.u32(u32::from(nightside_core::reply::allows_replies(profile)));
    Ok(w.finish())
}

/// The `receipt_request` export: `GET {addr}/receipts/{token}` (H32) for
/// the phrase, through `address` if the descriptor lists it, else its
/// first `http` address. Verifies the descriptor first. Returns `receipt id
/// (32 bytes), request`; the token is only in the request's URL.
pub fn receipt_request(
    descriptor: &[u8],
    phrase_bytes: &[u8],
    address: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let d = verified(descriptor)?;
    let (addr, _) = choose_address(&d, address)?;
    let secret = secret(phrase_bytes)?;
    let token = secret.token().map_err(Error::core(Code::Internal))?;
    let id = secret.receipt_id().map_err(Error::core(Code::Internal))?;
    let text = token.to_base32();
    let mut url = alloc::string::String::with_capacity(addr.len() + RECEIPTS_PATH.len() + 53);
    url.push_str(addr);
    url.push_str(RECEIPTS_PATH);
    url.push('/');
    url.push_str(&text);
    let mut w = Writer::with_capacity(url.len() + 64);
    w.raw(id.as_bytes());
    write_request(&mut w, "GET", &url, &[])?;
    Ok(w.finish())
}

/// The `read_receipt` export: the answer to `GET {addr}/receipts/{token}`
/// (H32). Success is 200 and a `receipt-state` that decodes strictly, or a
/// 404, which is not an error: the drop knows nothing of the receipt
/// (never filed, expired, or a drop that keeps no receipts, H35). The
/// payload is `u32 state (0 unknown, 1 held, 2 acknowledged), opt reply`,
/// the reply object exactly as the drop sent it, not verified yet.
pub fn read_receipt(status: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut w = Writer::with_capacity(16 + body.len());
    match status {
        404 => {
            w.u32(RESULT_OK);
            w.u32(STATE_UNKNOWN);
            w.opt_bytes(None)?;
        }
        200 => {
            let state = ReceiptState::decode(body).map_err(|e| {
                Error::Rule(
                    Code::ResponseInvalid,
                    alloc::format!("receipt: response body: {e}"),
                )
            })?;
            let reply = state
                .reply
                .as_ref()
                .map(|r| r.encode().map_err(Error::core(Code::ResponseInvalid)))
                .transpose()?;
            w.u32(RESULT_OK);
            w.u32(match state.status {
                ReceiptStatus::Held => 1,
                ReceiptStatus::Acknowledged => 2,
            });
            w.opt_bytes(reply.as_deref())?;
        }
        _ => write_status_error(&mut w, body)?,
    }
    Ok(w.finish())
}
