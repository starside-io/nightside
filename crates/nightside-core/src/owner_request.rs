// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Owner request authentication (spec/carriers/http.md, H7): the
//! `owner-request` an owner signs for every inbox, fetch and ack call, its
//! signed bytes `request-to-sign`, the `owner-auth` that carries both, and
//! the `Authorization: Nightside <token>` form.
//!
//! - Encoding and decoding need no feature.
//! - Verifying ([`verify_owner_auth`], [`verify_authorization`]) needs
//!   `seal` or `open`, like `Descriptor::verify`. It makes checks 2 to 8
//!   of H7 "Verifying", plus the size, scheme and base64url parts of the
//!   first check, and returns the SHA-256 of the `request-to-sign` bytes,
//!   which the drop keeps in its replay cache (check 9, storage, not this
//!   crate's). Every failure is the one error [`Error::RequestAuth`].
//! - Signing ([`sign_owner_request`]) needs `open`.
//!
//! The signatures are made and checked exactly as the descriptor's
//! (`crate::signature`): pure Ed25519, and pure ML-DSA-87 with an empty
//! context, over another context string.

use alloc::string::String;
use alloc::vec::Vec;

use crate::base64url;
use crate::cbor::{self, Decoder, Encoder};
use crate::descriptor::OwnerSig;
use crate::error::Error;
use crate::types::{
    Sha256, check_non_empty, read_byte_vec, read_id_map, read_string, write_bytes_map,
};

/// The context string in front of the `owner-request` in
/// `request-to-sign`.
pub const REQUEST_CONTEXT: &str = "nightside request";

/// The length of an `owner-request` nonce, in bytes.
pub const REQUEST_NONCE_LEN: usize = 16;

/// `WINDOW`: how far, in seconds, a request's `time` may be from the
/// drop's clock (decision 7).
pub const REQUEST_WINDOW: u64 = 300;

/// The authentication scheme of the `Authorization` field.
pub const AUTHORIZATION_SCHEME: &str = "Nightside";

/// The largest `Authorization` field value, in characters (decision 30).
pub const AUTHORIZATION_MAX_LEN: usize = 7_168;

/// The `owner-request` rule: what the owner signs for one call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerRequest {
    /// Key 1, `addr`: the carrier address used, exactly as in the
    /// descriptor.
    pub addr: String,
    /// Key 2, `method`: `"GET"` or `"POST"`. Not restricted here; the drop
    /// compares it with the request method.
    pub method: String,
    /// Key 3, `target`: path and query after `addr`, starting with `/`.
    pub target: String,
    /// Key 4, `body`: SHA-256 of the request body, of the empty string
    /// when there is none.
    pub body: Sha256,
    /// Key 5, `time`: when the owner signed, Unix time in seconds.
    pub time: u64,
    /// Key 6, `nonce`: 16 random bytes.
    pub nonce: [u8; REQUEST_NONCE_LEN],
}

impl OwnerRequest {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            m.text(1, &self.addr)?;
            m.text(2, &self.method)?;
            m.text(3, &self.target)?;
            m.entry(4, |e| {
                self.body.write(e);
                Ok(())
            })?;
            m.uint(5, self.time)?;
            m.bytes(6, &self.nonce)
        })
    }

    fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let addr = m.required(1, read_string)?;
            let method = m.required(2, read_string)?;
            let target = m.required(3, read_string)?;
            let body = m.required(4, Sha256::read)?;
            let time = m.required(5, |d| d.uint())?;
            let nonce = m.required(6, |d| {
                <[u8; REQUEST_NONCE_LEN]>::try_from(d.bytes()?).map_err(|_| Error::InvalidLength)
            })?;
            Ok(Self {
                addr,
                method,
                target,
                body,
                time,
                nonce,
            })
        })
    }

    /// The deterministic CBOR of the `owner-request` map.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| self.write(e))
    }

    /// Strictly decodes an `owner-request` map.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        cbor::decode(input, Self::read)
    }

    /// The bytes both owner signatures cover: the deterministic CBOR of
    /// `request-to-sign`, `["nightside request", owner-request]`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| {
            e.array(|e| {
                e.text(REQUEST_CONTEXT);
                self.write(e)
            })
        })
    }
}

/// The `owner-auth` rule: `[owner-request, owner-sig]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerAuth {
    /// Element 0: the signed request.
    pub request: OwnerRequest,
    /// Element 1: one signature per owner key algorithm. Decoding checks
    /// that it is not empty and that every key is a known algorithm; the
    /// algorithm set and the lengths are checked when verifying.
    pub sig: OwnerSig,
}

impl OwnerAuth {
    /// The deterministic CBOR of `owner-auth`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        check_non_empty(self.sig.len())?;
        cbor::encode(|e| {
            e.array(|e| {
                self.request.write(e)?;
                write_bytes_map(e, &self.sig)
            })
        })
    }

    /// Strictly decodes `owner-auth`.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        cbor::decode(input, |d| {
            d.array(|d, _| {
                let request = OwnerRequest::read(d)?;
                let sig = read_id_map(d, read_byte_vec)?;
                check_non_empty(sig.len())?;
                Ok(Self { request, sig })
            })
        })
    }
}

/// The token of the `Authorization` field: base64url without padding of
/// the `owner-auth` bytes.
pub fn token(owner_auth: &[u8]) -> String {
    base64url::encode(owner_auth)
}

/// The whole `Authorization` field value, `Nightside <token>`.
///
/// # Errors
///
/// [`Error::InvalidLength`] if the value would be longer than
/// [`AUTHORIZATION_MAX_LEN`] characters: a drop would refuse it.
pub fn authorization_value(owner_auth: &[u8]) -> Result<String, Error> {
    let token = token(owner_auth);
    let len = AUTHORIZATION_SCHEME.len() + 1 + token.len();
    if len > AUTHORIZATION_MAX_LEN {
        return Err(Error::InvalidLength);
    }
    let mut value = String::with_capacity(len);
    value.push_str(AUTHORIZATION_SCHEME);
    value.push(' ');
    value.push_str(&token);
    Ok(value)
}

/// Reads one `Authorization` field value: at most
/// [`AUTHORIZATION_MAX_LEN`] characters, the scheme `Nightside` (compared
/// without regard to ASCII case, as RFC 9110 section 11.1 says of every
/// scheme), one or more spaces, then a base64url token without padding.
/// Returns the decoded `owner-auth` bytes, not yet decoded as CBOR.
///
/// Whether the request had exactly one such field is the caller's to
/// check (H7 check 1).
///
/// # Errors
///
/// [`Error::RequestAuth`] for any failure.
pub fn parse_authorization(value: &str) -> Result<Vec<u8>, Error> {
    if value.len() > AUTHORIZATION_MAX_LEN {
        return Err(Error::RequestAuth);
    }
    let (scheme, rest) = value.split_once(' ').ok_or(Error::RequestAuth)?;
    if !scheme.eq_ignore_ascii_case(AUTHORIZATION_SCHEME) {
        return Err(Error::RequestAuth);
    }
    let token = rest.trim_start_matches(' ');
    if token.is_empty() {
        return Err(Error::RequestAuth);
    }
    base64url::decode(token).map_err(|_| Error::RequestAuth)
}

/// The path of a carrier address (spec/carriers/http.md H2): everything
/// from the first `/` after `scheme://`, or the empty string when the
/// address has no path. `None` if `addr` has no `://`.
///
/// No decoding or normalization: the path is a slice of `addr`.
pub fn addr_path(addr: &str) -> Option<&str> {
    let (_, after_scheme) = addr.split_once("://")?;
    Some(match after_scheme.find('/') {
        Some(i) => after_scheme.get(i..).unwrap_or(""),
        None => "",
    })
}

/// SHA-256 of a request body, the `body` field of an `owner-request`.
/// The empty body gives SHA-256 of the empty string.
///
/// # Errors
///
/// [`Error::CryptoLibrary`] if the SHA-256 implementation refuses its
/// input, which it does not.
#[cfg(any(feature = "seal", feature = "open"))]
pub fn body_hash(body: &[u8]) -> Result<Sha256, Error> {
    crate::envelope_id::sha256(body).map(Sha256)
}

/// What the owner's client signs for one call, besides the time and the
/// nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestParts<'a> {
    /// The carrier address the request goes to, exactly as in the
    /// descriptor.
    pub addr: &'a str,
    /// The request method.
    pub method: &'a str,
    /// The request target with the path of `addr` removed: the endpoint
    /// path and its query, starting with `/`.
    pub target: &'a str,
    /// SHA-256 of the request body (see [`body_hash`]).
    pub body: Sha256,
}

/// Signs one owner request (H7, "Core library") and returns the
/// `owner-auth` bytes.
///
/// `entropy` seeds the crate's generator (see [`crate::Entropy`]), which
/// is drawn from twice: the 16-byte nonce first, then the 32-byte
/// ML-DSA-87 `rnd`. `time` is the owner's clock, Unix time in seconds:
/// this crate reads no clock.
///
/// # Errors
///
/// [`Error::CryptoLibrary`] if the generator refuses its seed or a
/// library call fails.
#[cfg(feature = "open")]
pub fn sign_owner_request(
    key: &crate::owner_key::OwnerPrivateKey,
    parts: &RequestParts<'_>,
    time: u64,
    entropy: crate::secret::Entropy,
) -> Result<Vec<u8>, Error> {
    use hpke_rs_crypto::TryRng;

    let mut prng = entropy.into_prng()?;
    let mut nonce = [0u8; REQUEST_NONCE_LEN];
    prng.try_fill_bytes(&mut nonce)
        .map_err(|_| Error::CryptoLibrary)?;
    let request = OwnerRequest {
        addr: parts.addr.into(),
        method: parts.method.into(),
        target: parts.target.into(),
        body: parts.body,
        time,
        nonce,
    };
    let message = request.signing_bytes()?;
    let sig = key.sign_with(&message, &mut prng)?;
    OwnerAuth { request, sig }.encode()
}

/// The request a drop received, as the verifier compares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceivedRequest<'a> {
    /// The request method, exactly as received.
    pub method: &'a str,
    /// The request target exactly as received (RFC 9110 origin form: path
    /// and query), before the path of any address is removed.
    pub request_target: &'a str,
    /// SHA-256 of the exact body bytes received (see [`body_hash`]).
    pub body: Sha256,
}

/// Verifies `owner-auth` bytes (H7 "Verifying", checks 2 to 8) and
/// returns SHA-256 of the `request-to-sign` bytes for the replay cache
/// (check 9, which is the caller's).
///
/// - 2: `owner_auth` decodes strictly as `owner-auth`.
/// - 3: `addr` is exactly one of `addrs`. The caller passes the `addrs`
///   of the `http` and `onion` carriers of its descriptor.
/// - 4: `method` is exactly the received method.
/// - 5: the received request target is exactly the path of `addr`
///   followed by `target`.
/// - 6: `body` is the received body hash.
/// - 7: `now - 300 <= time <= now + 300`.
/// - 8: `owner-sig` has exactly the algorithm ids of `owner` and both
///   signatures verify over `request-to-sign`, rebuilt from the decoded
///   request.
///
/// # Errors
///
/// [`Error::RequestAuth`] for any failure, without saying which.
#[cfg(any(feature = "seal", feature = "open"))]
pub fn verify_owner_auth<A: AsRef<str>>(
    owner_auth: &[u8],
    owner: &crate::descriptor::OwnerKey,
    addrs: &[A],
    received: &ReceivedRequest<'_>,
    now: u64,
) -> Result<Sha256, Error> {
    check_owner_auth(owner_auth, owner, addrs, received, now).map_err(|_| Error::RequestAuth)
}

#[cfg(any(feature = "seal", feature = "open"))]
fn check_owner_auth<A: AsRef<str>>(
    owner_auth: &[u8],
    owner: &crate::descriptor::OwnerKey,
    addrs: &[A],
    received: &ReceivedRequest<'_>,
    now: u64,
) -> Result<Sha256, Error> {
    let auth = OwnerAuth::decode(owner_auth)?;
    let request = &auth.request;
    if !addrs.iter().any(|a| a.as_ref() == request.addr) {
        return Err(Error::RequestAuth);
    }
    if request.method != received.method {
        return Err(Error::RequestAuth);
    }
    let path = addr_path(&request.addr).ok_or(Error::RequestAuth)?;
    if received.request_target.strip_prefix(path) != Some(request.target.as_str()) {
        return Err(Error::RequestAuth);
    }
    if request.body != received.body {
        return Err(Error::RequestAuth);
    }
    if request.time < now.saturating_sub(REQUEST_WINDOW)
        || request.time > now.saturating_add(REQUEST_WINDOW)
    {
        return Err(Error::RequestAuth);
    }
    let message = request.signing_bytes()?;
    crate::signature::verify(owner, &auth.sig, &message)?;
    body_hash(&message)
}

/// Verifies one `Authorization` field value: [`parse_authorization`],
/// then [`verify_owner_auth`].
///
/// # Errors
///
/// [`Error::RequestAuth`] for any failure, without saying which.
#[cfg(any(feature = "seal", feature = "open"))]
pub fn verify_authorization<A: AsRef<str>>(
    value: &str,
    owner: &crate::descriptor::OwnerKey,
    addrs: &[A],
    received: &ReceivedRequest<'_>,
    now: u64,
) -> Result<Sha256, Error> {
    let bytes = parse_authorization(value)?;
    verify_owner_auth(&bytes, owner, addrs, received, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_util::hex;

    const ADDR: &str = "https://drop.example.com/v1";

    /// The H7 example: the signed bytes, 143 bytes, and the 124-byte
    /// request inside them.
    fn example() -> OwnerRequest {
        OwnerRequest {
            addr: ADDR.into(),
            method: "GET".into(),
            target: "/inbox?after=aaaaaadlcz2za".into(),
            body: Sha256(
                hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                    .try_into()
                    .unwrap(),
            ),
            time: 1_796_637_642,
            nonce: hex("7f3c9a51e2d04b86a1f05c3e9d2b7a14").try_into().unwrap(),
        }
    }

    const EXAMPLE_TO_SIGN: &str = "82716e69676874736964652072657175657374a601781b68747470733a2f2f\
        64726f702e6578616d706c652e636f6d2f7631026347455403781a2f696e626f783f61667465723d616161\
        616161646c637a327a61045820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8\
        55051a6b1683ca06507f3c9a51e2d04b86a1f05c3e9d2b7a14";

    #[test]
    fn h7_example_bytes() {
        let to_sign = example().signing_bytes().unwrap();
        assert_eq!(to_sign, hex(EXAMPLE_TO_SIGN));
        assert_eq!(to_sign.len(), 143);
        let encoded = example().encode().unwrap();
        assert_eq!(encoded.len(), 124);
        assert_eq!(OwnerRequest::decode(&encoded).unwrap(), example());
    }

    #[test]
    fn decode_is_strict() {
        let encoded = example().encode().unwrap();
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(OwnerRequest::decode(&trailing), Err(Error::TrailingBytes));
        // Nonce of 15 bytes.
        let mut short = example();
        short.nonce = [0; 16];
        let mut bytes = short.encode().unwrap();
        let at = bytes.len() - 17;
        assert_eq!(bytes[at], 0x50);
        bytes[at] = 0x4f;
        bytes.pop();
        assert_eq!(OwnerRequest::decode(&bytes), Err(Error::InvalidLength));
    }

    #[test]
    fn authorization_parsing() {
        let value = authorization_value(&[0x82, 0xa6]).unwrap();
        assert_eq!(value, "Nightside gqY");
        assert_eq!(parse_authorization(&value).unwrap(), [0x82, 0xa6]);
        assert_eq!(parse_authorization("nightside  gqY").unwrap(), [0x82, 0xa6]);
        for bad in [
            "Nightside",
            "Nightside ",
            "Nightside gqY=",
            "Nightside gq+",
            "Bearer gqY",
            "Nightsidegqy",
            "Nightside gqY ",
            "Nightside\tgqY",
        ] {
            assert_eq!(parse_authorization(bad), Err(Error::RequestAuth), "{bad}");
        }
        let long = alloc::format!("Nightside {}", "A".repeat(AUTHORIZATION_MAX_LEN - 9));
        assert_eq!(long.len(), AUTHORIZATION_MAX_LEN + 1);
        assert_eq!(parse_authorization(&long), Err(Error::RequestAuth));
        assert_eq!(
            authorization_value(&[0u8; 5_370]),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn addr_paths() {
        assert_eq!(addr_path(ADDR), Some("/v1"));
        assert_eq!(addr_path("https://drop.example.com"), Some(""));
        assert_eq!(addr_path("http://x.onion:8080/a/b"), Some("/a/b"));
        assert_eq!(addr_path("drop.example.com/v1"), None);
    }

    #[cfg(feature = "open")]
    mod signing {
        use super::*;
        use crate::owner_key::generate_owner_keys;
        use crate::secret::Entropy;

        fn received<'a>(method: &'a str, target: &'a str, body: &[u8]) -> ReceivedRequest<'a> {
            ReceivedRequest {
                method,
                request_target: target,
                body: body_hash(body).unwrap(),
            }
        }

        #[test]
        fn sign_then_verify() {
            let pair = generate_owner_keys(Entropy::new([3; 32])).unwrap();
            let parts = RequestParts {
                addr: ADDR,
                method: "POST",
                target: "/inbox/ack",
                body: body_hash(b"ack body").unwrap(),
            };
            let now = 1_796_637_642;
            let auth =
                sign_owner_request(&pair.private, &parts, now, Entropy::new([4; 32])).unwrap();
            // The same entropy gives the same bytes.
            let again =
                sign_owner_request(&pair.private, &parts, now, Entropy::new([4; 32])).unwrap();
            assert_eq!(auth, again);
            let addrs = [ADDR];
            let ok = received("POST", "/v1/inbox/ack", b"ack body");
            let hash = verify_owner_auth(&auth, &pair.public, &addrs, &ok, now).unwrap();
            let decoded = OwnerAuth::decode(&auth).unwrap();
            assert_eq!(
                hash,
                body_hash(&decoded.request.signing_bytes().unwrap()).unwrap()
            );
            // The window edges.
            for t in [now - 300, now + 300] {
                assert!(verify_owner_auth(&auth, &pair.public, &addrs, &ok, t).is_ok());
            }
            for t in [now - 301, now + 301] {
                assert_eq!(
                    verify_owner_auth(&auth, &pair.public, &addrs, &ok, t),
                    Err(Error::RequestAuth)
                );
            }
            let fail = |r: &ReceivedRequest<'_>, addrs: &[&str]| {
                verify_owner_auth(&auth, &pair.public, addrs, r, now)
            };
            assert_eq!(
                fail(&received("GET", "/v1/inbox/ack", b"ack body"), &addrs),
                Err(Error::RequestAuth)
            );
            assert_eq!(
                fail(&received("POST", "/v1/inbox", b"ack body"), &addrs),
                Err(Error::RequestAuth)
            );
            assert_eq!(
                fail(&received("POST", "/inbox/ack", b"ack body"), &addrs),
                Err(Error::RequestAuth)
            );
            assert_eq!(
                fail(&received("POST", "/v1/inbox/ack", b"other"), &addrs),
                Err(Error::RequestAuth)
            );
            assert_eq!(
                fail(&ok, &["https://drop.example.com/v2"]),
                Err(Error::RequestAuth)
            );
            // Another owner key.
            let other = generate_owner_keys(Entropy::new([5; 32])).unwrap();
            assert_eq!(
                verify_owner_auth(&auth, &other.public, &addrs, &ok, now),
                Err(Error::RequestAuth)
            );
            // The header form.
            let value = authorization_value(&auth).unwrap();
            assert!(
                value.starts_with("Nightside gqYBeBtodHRwczovL2Ryb3AuZXhhbXBsZS5jb20vdjECZFBP")
            );
            assert_eq!(
                verify_authorization(&value, &pair.public, &addrs, &ok, now),
                Ok(hash)
            );
        }

        /// Every failure of `verify_authorization`, the field value's
        /// length, scheme and base64url included, is the one error
        /// `RequestAuth` (H7, "Verifying").
        #[test]
        fn every_failure_is_request_auth() {
            let pair = generate_owner_keys(Entropy::new([3; 32])).unwrap();
            let parts = RequestParts {
                addr: ADDR,
                method: "GET",
                target: "/inbox",
                body: body_hash(b"").unwrap(),
            };
            let now = 1_796_637_642;
            let auth =
                sign_owner_request(&pair.private, &parts, now, Entropy::new([4; 32])).unwrap();
            let good = authorization_value(&auth).unwrap();
            let token = &good["Nightside ".len()..];
            let mut trailing = auth.clone();
            trailing.push(0);
            let values = [
                String::new(),
                "Nightside".into(),
                alloc::format!("Bearer {token}"),
                alloc::format!("Nightside {token}=="),
                alloc::format!("Nightside {}", token.replacen('-', "+", 1)),
                alloc::format!("Nightside {}", token.replacen('_', "/", 1)),
                alloc::format!("Nightside {token}!"),
                alloc::format!("Nightside {}", &token[..token.len() - 1]),
                alloc::format!("Nightside{}{token}", " ".repeat(800)),
                alloc::format!("Nightside {}", crate::owner_request::token(&trailing)),
                alloc::format!("Nightside {}", crate::owner_request::token(&[0x82, 0x01])),
            ];
            let ok = received_get();
            for value in &values {
                assert_ne!(value, &good);
                assert_eq!(
                    verify_authorization(value, &pair.public, &[ADDR], &ok, now),
                    Err(Error::RequestAuth),
                    "{value:.40}"
                );
            }
            assert!(verify_authorization(&good, &pair.public, &[ADDR], &ok, now).is_ok());
        }

        fn received_get() -> ReceivedRequest<'static> {
            ReceivedRequest {
                method: "GET",
                request_target: "/v1/inbox",
                body: body_hash(b"").unwrap(),
            }
        }

        /// The nonce is the first 16 bytes drawn, and the rest of the
        /// generator's output feeds the ML-DSA-87 signature.
        #[test]
        fn nonce_is_drawn_first() {
            use hpke_rs_crypto::TryRng;
            let pair = generate_owner_keys(Entropy::new([3; 32])).unwrap();
            let parts = RequestParts {
                addr: ADDR,
                method: "GET",
                target: "/inbox",
                body: body_hash(b"").unwrap(),
            };
            let auth = sign_owner_request(&pair.private, &parts, 7, Entropy::new([9; 32])).unwrap();
            let decoded = OwnerAuth::decode(&auth).unwrap();
            let mut prng = Entropy::new([9; 32]).into_prng().unwrap();
            let mut first = [0u8; 16];
            prng.try_fill_bytes(&mut first).unwrap();
            assert_eq!(decoded.request.nonce, first);
            let message = decoded.request.signing_bytes().unwrap();
            assert_eq!(
                pair.private.sign_with(&message, &mut prng).unwrap(),
                decoded.sig
            );
        }
    }
}
