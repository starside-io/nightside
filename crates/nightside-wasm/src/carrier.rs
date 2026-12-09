// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTTP carrier for senders (spec/carriers/http.md H2, H5, H6): the
//! descriptor URL and its response, and `POST {addr}/messages` and its
//! response.
//!
//! Built from the parts of nightside-carriers that need no feature, so the
//! sender build compiles no signing or opening code. The `client` module
//! of nightside-carriers does the same jobs but its feature enables
//! nightside-core's `open`; the owner build uses it for the owner calls
//! ([`crate::owner_carrier`]).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use nightside_carriers::http::{
    COMMIT_SEGMENT, MEDIA_TYPE, MESSAGES_PATH, UPLOADS_PATH, UploadState, check_addr, decode_error,
    descriptor_url as origin_descriptor_url, origin,
};
use nightside_core::{Carrier, CarrierKind, Descriptor, Envelope, EnvelopeId, Header};

use crate::error::{Code, Error};
use crate::layout::{ABSENT, Reader, Writer};
use crate::sender::{parse_fingerprint, verified, write_description};

/// The first `u32` of a response reader's result when the status is the
/// endpoint's success status.
pub const RESULT_OK: u32 = 0;

/// The first `u32` of a response reader's result when it is not.
pub const RESULT_STATUS: u32 = 1;

/// Every well-formed address (H2) of the descriptor's `http` and `onion`
/// carriers, with its carrier, in descriptor order. An address that
/// breaks H2 (an `http` carrier with a plain `http` address, say) is left
/// out, so no caller can ever pick it.
pub fn addresses(d: &Descriptor) -> impl Iterator<Item = (&str, &Carrier)> + '_ {
    d.carriers
        .iter()
        .filter(|c| matches!(c.kind, CarrierKind::Http | CarrierKind::Onion))
        .flat_map(|c| {
            c.addrs
                .iter()
                .filter(move |a| check_addr(c.kind, a).is_ok())
                .map(move |a| (a.as_str(), c))
        })
}

/// The carrier address a call goes to: `given` if the descriptor lists it
/// (an `onion` address only this way, since a browser reaches one only
/// through Tor Browser), else the first address of an `http` carrier.
pub fn choose_address<'d>(
    d: &'d Descriptor,
    given: Option<&str>,
) -> Result<(&'d str, &'d Carrier), Error> {
    match given {
        Some(given) => {
            if let Some(found) = addresses(d).find(|(a, _)| *a == given) {
                return Ok(found);
            }
            let listed = d
                .carriers
                .iter()
                .find(|c| c.addrs.iter().any(|a| a == given));
            Err(Error::Rule(
                Code::AddressRefused,
                match listed {
                    Some(c) => match check_addr(c.kind, given) {
                        Err(e) => format!("the address given is refused: {e}"),
                        Ok(()) => {
                            "the address given is not an http or onion carrier address".into()
                        }
                    },
                    None => "the descriptor does not list the address given".into(),
                },
            ))
        }
        None => addresses(d)
            .find(|(_, c)| c.kind == CarrierKind::Http)
            .ok_or_else(|| {
                Error::Rule(
                    Code::AddressRefused,
                    "the descriptor lists no http carrier address; give an onion address explicitly"
                        .into(),
                )
            }),
    }
}

/// The compact cap of H6 step 3 for a request sent through `carrier`: the
/// smaller of the descriptor's `limits.compact` and the carrier's `max`,
/// if it has one (decision 23). nightside-carriers has this rule as
/// `compact_cap`, behind its `drop` feature.
pub fn compact_cap(d: &Descriptor, carrier: &Carrier) -> u64 {
    let compact = d.limits.compact;
    carrier.max.map_or(compact, |m| m.min(compact))
}

/// The URL of the descriptor for a carrier address or an origin: `GET
/// /.well-known/nightside` on its origin (H2, H5). The origin must be
/// `https`, or `http` with a `.onion` host (H15, decision 26).
pub fn descriptor_url(location: &str) -> Result<String, Error> {
    let not_absolute = || {
        Error::Rule(
            Code::AddressRefused,
            "the descriptor location is not an absolute URL".into(),
        )
    };
    let origin = origin(location).ok_or_else(not_absolute)?;
    check_addr(CarrierKind::Onion, origin).map_err(|e| {
        Error::Rule(
            Code::AddressRefused,
            format!("the descriptor location is refused: {e}"),
        )
    })?;
    origin_descriptor_url(origin).ok_or_else(not_absolute)
}

/// Writes the result of a response whose status is not the endpoint's
/// success: [`RESULT_STATUS`], then the error code's name when the body
/// decodes strictly as an `error` (H4), else absent.
pub fn write_status_error(w: &mut Writer, body: &[u8]) -> Result<(), Error> {
    w.u32(RESULT_STATUS);
    match decode_error(body) {
        Ok(code) => w.text(code.name()),
        Err(_) => {
            w.u32(ABSENT);
            Ok(())
        }
    }
}

/// Reads the response to the descriptor request (H5): 200 and a
/// descriptor that decodes strictly, whose owner signatures verify, and
/// whose fingerprint is `pin` when one is given. The result holds the
/// `describe` layout.
pub fn read_descriptor(status: u16, body: &[u8], pin: Option<&str>) -> Result<Vec<u8>, Error> {
    let pin = pin.map(parse_fingerprint).transpose()?;
    let mut w = Writer::with_capacity(256);
    if status != 200 {
        write_status_error(&mut w, body)?;
        return Ok(w.finish());
    }
    let d = verified(body)?;
    if let Some(pin) = pin
        && d.fingerprint()
            .map_err(Error::core(Code::DescriptorInvalid))?
            != pin
    {
        return Err(Error::Rule(
            Code::FingerprintMismatch,
            "the descriptor's owner fingerprint is not the pinned fingerprint".into(),
        ));
    }
    w.u32(RESULT_OK);
    write_description(&d, &mut w)?;
    Ok(w.finish())
}

/// Writes a request without its body: method, URL and header fields.
pub fn write_request(
    w: &mut Writer,
    method: &str,
    url: &str,
    headers: &[(String, String)],
) -> Result<(), Error> {
    w.text(method)?;
    w.text(url)?;
    w.len(headers.len())?;
    for (name, value) in headers {
        w.text(name)?;
        w.text(value)?;
    }
    Ok(())
}

/// Builds `POST {addr}/messages` for one compact envelope (H6): verifies
/// the descriptor, picks the address ([`choose_address`]), refuses an
/// envelope over the compact cap before anything is sent, and computes
/// the envelope id. The body is the envelope itself, which the caller
/// already holds.
pub fn send_request(
    descriptor: &[u8],
    envelope: &[u8],
    address: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let d = verified(descriptor)?;
    let (addr, carrier) = choose_address(&d, address)?;
    let cap = compact_cap(&d, carrier);
    if envelope.len() as u64 > cap {
        return Err(Error::Rule(
            Code::OverCompactCap,
            format!(
                "the envelope is {} bytes, over the drop's compact cap of {cap} bytes; nothing sent",
                envelope.len()
            ),
        ));
    }
    let decoded = Envelope::decode(envelope).map_err(Error::core(Code::EnvelopeInvalid))?;
    let id = EnvelopeId::from_header_bytes(decoded.header_bytes())
        .map_err(Error::core(Code::EnvelopeInvalid))?;
    let mut url = String::with_capacity(addr.len() + MESSAGES_PATH.len());
    url.push_str(addr);
    url.push_str(MESSAGES_PATH);
    let mut w = Writer::with_capacity(160);
    w.raw(id.as_bytes());
    w.text(&id.to_base32())?;
    let headers = [("Content-Type".to_string(), MEDIA_TYPE.to_string())];
    write_request(&mut w, "POST", &url, &headers)?;
    Ok(w.finish())
}

/// Reads the response to `POST {addr}/messages` (H6, "Response"): any 2xx
/// is committed and its body is ignored.
pub fn read_send(status: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut w = Writer::with_capacity(16);
    if (200..300).contains(&status) {
        w.u32(RESULT_OK);
    } else {
        write_status_error(&mut w, body)?;
    }
    Ok(w.finish())
}

/// The message cap `M` for a request sent through `carrier`: the smaller
/// of the descriptor's `limits.message` and the carrier's `max`, if it has
/// one (H23, decision 51). nightside-carriers has both caps as
/// `send_caps`, behind its `client` feature.
pub fn message_cap(d: &Descriptor, carrier: &Carrier) -> u64 {
    let message = d.limits.message;
    carrier.max.map_or(message, |m| m.min(message))
}

/// The `upload_target` export: verifies the descriptor, picks the address
/// as `send_request` does ([`choose_address`]) and returns `text address,
/// u64 C, u64 M`, the compact cap and the message cap through it (H23).
pub fn upload_target(descriptor: &[u8], address: Option<&str>) -> Result<Vec<u8>, Error> {
    let d = verified(descriptor)?;
    let (addr, carrier) = choose_address(&d, address)?;
    let mut w = Writer::with_capacity(addr.len() + 24);
    w.text(addr)?;
    w.u64(compact_cap(&d, carrier));
    w.u64(message_cap(&d, carrier));
    Ok(w.finish())
}

/// `call` kind of `POST {addr}/uploads` (H24).
pub const UPLOAD_OPEN: u32 = 0;
/// `call` kind of `PUT {addr}/uploads/{id}/{part}/{n}` (H25).
pub const UPLOAD_CHUNK: u32 = 1;
/// `call` kind of `POST {addr}/uploads/{id}/commit` (H26).
pub const UPLOAD_COMMIT: u32 = 2;

/// The `upload_request` export: one request of an upload, without its
/// body, which the wrapper holds (the header, a bare chunk, or part 0).
/// `call = u32 kind, text address (from upload_target), id (32 bytes),
/// u64 part, u64 index` (part and index for a chunk only; 0 otherwise).
pub fn upload_request(call: &[u8]) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(call);
    let kind = r.u32()?;
    let addr = r.text()?;
    let id = EnvelopeId(<[u8; 32]>::try_from(r.raw(32)?).map_err(|_| Error::Layout)?);
    let part = r.u64()?;
    let index = r.u64()?;
    r.finish()?;
    let mut url = String::with_capacity(addr.len() + 96);
    url.push_str(addr);
    url.push_str(UPLOADS_PATH);
    let content_type = match kind {
        UPLOAD_OPEN => MEDIA_TYPE,
        UPLOAD_CHUNK | UPLOAD_COMMIT => {
            url.push('/');
            url.push_str(&id.to_base32());
            url.push('/');
            if kind == UPLOAD_CHUNK {
                if part == 0 {
                    return Err(Error::Layout);
                }
                url.push_str(&format!("{part}/{index}"));
                "application/octet-stream"
            } else {
                url.push_str(COMMIT_SEGMENT);
                MEDIA_TYPE
            }
        }
        _ => return Err(Error::Layout),
    };
    let method = if kind == UPLOAD_CHUNK { "PUT" } else { "POST" };
    let mut w = Writer::with_capacity(url.len() + 64);
    let headers = [("Content-Type".to_string(), content_type.to_string())];
    write_request(&mut w, method, &url, &headers)?;
    Ok(w.finish())
}

/// The `read_upload_state` export: reads the response to an open (H24)
/// for the header that was sent. Success is 200 and an `upload-state`
/// whose bitmaps fit the header; the payload is `u64 expires, u32 n, n x
/// (u64 part, u64 index)`, the chunks the drop does not hold yet.
pub fn read_upload_state(status: u16, body: &[u8], header: &[u8]) -> Result<Vec<u8>, Error> {
    let header = Header::decode(header).map_err(Error::core(Code::EnvelopeInvalid))?;
    let mut w = Writer::with_capacity(64);
    if status != 200 {
        write_status_error(&mut w, body)?;
        return Ok(w.finish());
    }
    let state = UploadState::decode(body)
        .and_then(|s| s.check(&header.sizes).map(|()| s))
        .map_err(|e| {
            Error::Rule(
                Code::ResponseInvalid,
                format!("upload state: response body: {e}"),
            )
        })?;
    let missing: Vec<(u64, u64)> = state.missing(&header.sizes).collect();
    w.u32(RESULT_OK);
    w.u64(state.expires);
    w.len(missing.len())?;
    for (part, index) in missing {
        w.u64(part);
        w.u64(index);
    }
    Ok(w.finish())
}
