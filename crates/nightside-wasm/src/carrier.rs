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
    MEDIA_TYPE, MESSAGES_PATH, check_addr, decode_error, descriptor_url as origin_descriptor_url,
    origin,
};
use nightside_core::{Carrier, CarrierKind, Descriptor, Envelope, EnvelopeId};

use crate::error::{Code, Error};
use crate::layout::{ABSENT, Writer};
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
