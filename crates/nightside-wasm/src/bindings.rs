// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `wasm-bindgen` exports. Byte slices in, one boxed byte slice out,
//! and on failure a JavaScript `Error` whose message is the [`Error`] text
//! and whose `code` property is its [`Code`](crate::error::Code) name.
//!
//! Arguments holding secrets are `&mut [u8]`: the generated glue copies
//! them into WebAssembly memory and back out after the call, so wiping
//! them here wipes both the copy in WebAssembly memory and the caller's
//! buffer.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

#[cfg(any(feature = "sender", feature = "words"))]
use nightside_core::Entropy;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;
#[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
use zeroize::Zeroize;

use crate::error::Error;

#[wasm_bindgen]
extern "C" {
    /// The JavaScript `Error` class.
    #[wasm_bindgen(js_name = Error)]
    type JsErrorObject;

    #[wasm_bindgen(constructor, js_class = "Error")]
    fn new(message: &str) -> JsErrorObject;

    #[wasm_bindgen(method, setter = code, js_class = "Error")]
    fn set_code(this: &JsErrorObject, code: &str);

    #[cfg(any(
        feature = "sender",
        feature = "words",
        feature = "reply-open",
        feature = "discovery"
    ))]
    #[wasm_bindgen(method, setter = reason, js_class = "Error")]
    fn set_reason(this: &JsErrorObject, reason: &str);
}

/// A JavaScript `Error` with the error's text as its message and its code
/// as its `code` property. In the sender, owner, receipt and discovery
/// builds it also has a `reason`, the name of the core or discovery error
/// behind it, when there is one.
fn thrown(e: &Error) -> JsValue {
    let error = JsErrorObject::new(&e.to_string());
    error.set_code(e.code().name());
    #[cfg(any(
        feature = "sender",
        feature = "words",
        feature = "reply-open",
        feature = "discovery"
    ))]
    if let Some(reason) = e.reason() {
        error.set_reason(&reason);
    }
    error.into()
}

/// A result that holds plaintext, moved into the box without a copy; the
/// allocator wipes it when the glue frees it.
#[cfg(any(feature = "owner", feature = "words", feature = "reply-open"))]
fn secret_box(result: Result<zeroize::Zeroizing<Vec<u8>>, Error>) -> Result<Box<[u8]>, JsValue> {
    match result {
        Ok(mut out) => Ok(core::mem::take(&mut *out).into_boxed_slice()),
        Err(e) => Err(thrown(&e)),
    }
}

#[cfg(any(
    feature = "sender",
    feature = "drop",
    feature = "reply-open",
    feature = "discovery"
))]
fn boxed(result: Result<Vec<u8>, Error>) -> Result<Box<[u8]>, JsValue> {
    result.map(Vec::into_boxed_slice).map_err(|e| thrown(&e))
}

/// Takes exactly 32 bytes of caller entropy and wipes the argument, which
/// the glue copies back over the caller's buffer.
#[cfg(any(feature = "sender", feature = "words"))]
fn take_entropy(entropy: &mut [u8]) -> Result<Entropy, Error> {
    let mut seed = [0u8; 32];
    let sized = entropy.len() == seed.len();
    if sized {
        seed.copy_from_slice(entropy);
    }
    entropy.zeroize();
    if !sized {
        return Err(Error::Layout);
    }
    let fresh = Entropy::new(seed);
    seed.zeroize();
    Ok(fresh)
}

/// Decodes and verifies a descriptor; returns its fingerprint, suites,
/// accepted types, profiles and carrier addresses (layout in the crate
/// documentation).
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn describe(descriptor: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::sender::describe(descriptor))
}

/// Verifies the descriptor, applies the selection rules and seals the
/// request (layout in the crate documentation) with 32 bytes of entropy.
/// Wipes `request` and `entropy` before returning. Returns the envelope
/// id, then the envelope.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn seal(
    descriptor: &[u8],
    request: &mut [u8],
    entropy: &mut [u8],
) -> Result<Box<[u8]>, JsValue> {
    let result =
        take_entropy(entropy).and_then(|fresh| crate::sender::seal(descriptor, request, fresh));
    request.zeroize();
    boxed(result)
}

/// The descriptor URL for a carrier address or origin (H2, H5).
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn descriptor_url(location: &str) -> Result<alloc::string::String, JsValue> {
    crate::carrier::descriptor_url(location).map_err(|e| thrown(&e))
}

/// Reads a descriptor response (layout in the crate documentation).
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn read_descriptor(
    status: u16,
    body: &[u8],
    pin: Option<alloc::string::String>,
) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::carrier::read_descriptor(
        status,
        body,
        pin.as_deref(),
    ))
}

/// Builds `POST {addr}/messages` (layout in the crate documentation).
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn send_request(
    descriptor: &[u8],
    envelope: &[u8],
    address: Option<alloc::string::String>,
) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::carrier::send_request(
        descriptor,
        envelope,
        address.as_deref(),
    ))
}

/// Reads a `POST {addr}/messages` response.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn read_send(status: u16, body: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::carrier::read_send(status, body))
}

/// Builds and signs one owner request (layout in the crate
/// documentation). Wipes `seeds` and `entropy` before returning.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn owner_request(
    descriptor: &[u8],
    call: &[u8],
    seeds: &mut [u8],
    entropy: &mut [u8],
) -> Result<Box<[u8]>, JsValue> {
    let result = take_entropy(entropy)
        .and_then(|fresh| crate::owner_carrier::owner_request(descriptor, call, seeds, fresh));
    seeds.zeroize();
    boxed(result)
}

/// Reads an inbox response.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn read_inbox(status: u16, body: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::owner_carrier::read_inbox(status, body))
}

/// Reads a fetch response and checks the envelope's id.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn read_fetch(status: u16, body: &[u8], id: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::owner_carrier::read_fetch(status, body, id))
}

/// Reads an ack response.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn read_ack(status: u16, body: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::owner_carrier::read_ack(status, body))
}

/// Opens an envelope with the keys (layout in the crate documentation)
/// and verifies every part. Wipes `keys` before returning.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn open(envelope: &[u8], keys: &mut [u8]) -> Result<Box<[u8]>, JsValue> {
    let result = crate::owner::open(envelope, keys);
    keys.zeroize();
    secret_box(result)
}

/// Starts a streaming seal (layout in the crate documentation) with 32
/// bytes of entropy. Wipes `request` (which may hold a receipt phrase)
/// and `entropy`. Returns the handle, the envelope id, the header and the
/// compact envelope length.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn stream_seal(
    descriptor: &[u8],
    request: &mut [u8],
    entropy: &mut [u8],
) -> Result<Box<[u8]>, JsValue> {
    let result = take_entropy(entropy)
        .and_then(|fresh| crate::stream::stream_seal(descriptor, request, fresh));
    request.zeroize();
    boxed(result)
}

/// The next chunk a streaming seal takes.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn stream_next(handle: u32) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::stream::stream_next(handle))
}

/// Seals the next chunk from its share of plaintext.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn stream_chunk(handle: u32, data: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::stream::stream_chunk(handle, data))
}

/// Seals part 0 and frees the handle; returns part 0 as `part-chunks`.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn stream_finish(handle: u32) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::stream::stream_finish(handle))
}

/// Frees a handle of a streaming seal or open; true if one was freed.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn free_handle(handle: u32) -> bool {
    crate::handles::free(handle)
}

/// The compact envelope of a message from its pieces.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn compact_envelope(header: &[u8], part0: &[u8], parts: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::stream::compact_envelope(header, part0, parts))
}

/// Where the upload pieces are in a compact envelope.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn envelope_pieces(envelope: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::stream::envelope_pieces(envelope))
}

/// The address and the caps C and M of an upload (H23).
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn upload_target(
    descriptor: &[u8],
    address: Option<alloc::string::String>,
) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::carrier::upload_target(
        descriptor,
        address.as_deref(),
    ))
}

/// One request of an upload, without its body.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn upload_request(call: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::carrier::upload_request(call))
}

/// Reads the response to an upload open.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn read_upload_state(status: u16, body: &[u8], header: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::carrier::read_upload_state(status, body, header))
}

/// Reads a head response and checks its id.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn read_head(status: u16, body: &[u8], id: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::owner_carrier::read_head(status, body, id))
}

/// The envelope id of an envelope head.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn head_id(head: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::owner_carrier::head_id(head))
}

/// Reads a chunk response and checks its length against the head.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn read_chunk(
    status: u16,
    body: &[u8],
    head: &[u8],
    part: f64,
    index: f64,
) -> Result<Box<[u8]>, JsValue> {
    boxed(
        number(part)
            .and_then(|p| number(index).map(|i| (p, i)))
            .and_then(|(p, i)| crate::owner_carrier::read_chunk(status, body, head, p, i)),
    )
}

/// A part number or chunk index from JavaScript: a safe non-negative
/// integer.
#[cfg(feature = "owner")]
fn number(value: f64) -> Result<u64, Error> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= 9_007_199_254_740_991.0
    {
        Ok(value as u64)
    } else {
        Err(Error::Layout)
    }
}

/// Opens an envelope head (S8 steps 1 to 5) under a handle. Wipes `keys`.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn open_head(head: &[u8], keys: &mut [u8]) -> Result<Box<[u8]>, JsValue> {
    let result = crate::owner_stream::open_head(head, keys);
    keys.zeroize();
    boxed(result)
}

/// A part opener for one part of an opened head, under a new handle.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn open_part(head: u32, part: f64) -> Result<u32, JsValue> {
    number(part)
        .and_then(|p| crate::owner_stream::open_part(head, p))
        .map_err(|e| thrown(&e))
}

/// Opens the next chunk of a part: provisional plaintext (S15).
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn open_chunk(handle: u32, sealed: &[u8]) -> Result<Box<[u8]>, JsValue> {
    match crate::owner_stream::open_chunk(handle, sealed) {
        Ok(mut out) => Ok(core::mem::take(&mut *out).into_boxed_slice()),
        Err(e) => Err(thrown(&e)),
    }
}

/// Accepts or rejects a part and frees its handle; the whole plaintext of
/// a `secret` part.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn finish_part(handle: u32) -> Result<Box<[u8]>, JsValue> {
    match crate::owner_stream::finish_part(handle) {
        Ok(mut out) => Ok(core::mem::take(&mut *out).into_boxed_slice()),
        Err(e) => Err(thrown(&e)),
    }
}

/// The canonical armor block of an envelope (spec/armor.md, A2).
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn armor(envelope: &[u8]) -> Result<alloc::string::String, JsValue> {
    crate::armor::armor(envelope).map_err(|e| thrown(&e))
}

/// The envelope bytes of an armor block, for a compact cap (A3).
#[cfg(any(feature = "owner", feature = "drop"))]
#[wasm_bindgen]
pub fn dearmor(text: &[u8], compact_cap: f64) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::armor::dearmor(text, compact_cap))
}

/// The envelope of a `.nightside` file, binary or armored (A5).
#[cfg(any(feature = "owner", feature = "drop"))]
#[wasm_bindgen]
pub fn read_nightside_file(bytes: &[u8], compact_cap: f64) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::armor::read_file(bytes, compact_cap))
}

/// The armor cap of a compact cap (A4).
#[cfg(any(feature = "sender", feature = "drop"))]
#[wasm_bindgen]
pub fn armor_cap(compact_cap: f64) -> Result<f64, JsValue> {
    crate::armor::armor_cap(compact_cap).map_err(|e| thrown(&e))
}

/// A drop's request handler (see [`crate::handler`]).
#[cfg(feature = "drop")]
#[wasm_bindgen]
pub struct DropHandler {
    inner: crate::handler::Handler,
}

#[cfg(feature = "drop")]
#[wasm_bindgen]
impl DropHandler {
    /// A handler for the signed descriptor; throws if a drop must not
    /// start with it. `retry_after` is the `Retry-After` of 503 `full`, in
    /// seconds; absent keeps the handler's default.
    #[wasm_bindgen(constructor)]
    pub fn new(descriptor: &[u8], retry_after: Option<u32>) -> Result<DropHandler, JsValue> {
        crate::handler::Handler::new(descriptor, retry_after.map(u64::from))
            .map(|inner| DropHandler { inner })
            .map_err(|e| thrown(&e))
    }

    /// Turns on the no-script paths, `Onion-Location` (an onion address of
    /// the descriptor) and the form bundle (script and module, both or
    /// neither); throws `address-refused` or `descriptor-invalid`.
    pub fn configure(
        &mut self,
        no_script: bool,
        onion: Option<alloc::string::String>,
        script: Option<alloc::vec::Vec<u8>>,
        wasm: Option<alloc::vec::Vec<u8>>,
    ) -> Result<(), JsValue> {
        self.inner
            .configure(no_script, onion.as_deref(), script.zip(wasm))
            .map_err(|e| thrown(&e))
    }

    /// Serves the modules the form script loads on demand (reply and
    /// discovery), each when given; throws `request-invalid` without the
    /// bundle.
    pub fn configure_form_modules(
        &mut self,
        reply: Option<alloc::vec::Vec<u8>>,
        discovery: Option<alloc::vec::Vec<u8>>,
    ) -> Result<(), JsValue> {
        self.inner
            .configure_form_modules(reply, discovery)
            .map_err(|e| thrown(&e))
    }

    /// Turns uploads off (`false`), or on when the descriptor allows them,
    /// and caps the uploads held at once (absent for no cap).
    pub fn configure_uploads(&mut self, uploads: bool, max_open: Option<u32>) {
        self.inner.configure_uploads(uploads, max_open);
    }

    /// Whether the drop takes uploads.
    pub fn takes_uploads(&self) -> bool {
        self.inner.takes_uploads()
    }

    /// Turns receipts and replies off (`false`), or back on; on by default.
    pub fn configure_receipts(&mut self, receipts: bool) {
        self.inner.configure_receipts(receipts);
    }

    /// Starts a sweep of dead chunks after the chunk key `after` (empty
    /// for the first); returns the first step.
    pub fn sweep(&mut self, after: &[u8]) -> Result<Box<[u8]>, JsValue> {
        boxed(self.inner.sweep(after))
    }

    /// The chunk key a waiting sweep has fully handled, or absent.
    pub fn sweep_position(&self, handle: u32) -> Option<Box<[u8]>> {
        self.inner
            .sweep_position(handle)
            .map(alloc::vec::Vec::into_boxed_slice)
    }

    /// The most body bytes this request may carry, as a number (exact up
    /// to 2^53).
    pub fn body_limit(
        &self,
        method: &str,
        target: &str,
        via: Option<alloc::string::String>,
    ) -> f64 {
        self.inner.body_limit(method, target, via.as_deref()) as f64
    }

    /// Starts a request; returns the first step.
    pub fn start(&mut self, request: &[u8]) -> Result<Box<[u8]>, JsValue> {
        boxed(self.inner.start(request))
    }

    /// Commits an envelope that came by another carrier than a request
    /// body, with the compact cap `cap` (exact up to 2^53), at Unix time
    /// `now`; returns the first step, driven by `resume` until its
    /// `committed` step.
    pub fn commit(&mut self, now: f64, cap: f64, envelope: &[u8]) -> Result<Box<[u8]>, JsValue> {
        // Safe non-negative integers only.
        let whole = |v: f64| {
            (v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= 9_007_199_254_740_991.0)
                .then_some(v as u64)
        };
        match (whole(now), whole(cap)) {
            (Some(now), Some(cap)) => boxed(self.inner.commit(now, cap, envelope)),
            _ => boxed(Err(Error::Layout)),
        }
    }

    /// Resumes a waiting request with its store reply; returns the next
    /// step.
    pub fn resume(&mut self, reply: &[u8]) -> Result<Box<[u8]>, JsValue> {
        boxed(self.inner.resume(reply))
    }

    /// Forgets a waiting request.
    pub fn abort(&mut self, handle: u32) {
        self.inner.abort(handle);
    }

    /// The number of waiting requests.
    pub fn pending(&self) -> u32 {
        u32::try_from(self.inner.pending()).unwrap_or(u32::MAX)
    }
}

// Receipts in the sender build (spec/sealing.md S17, S18; H32). Each call
// that takes the phrase wipes it before returning.

/// The token, its text, the receipt id and its text of a phrase in
/// canonical bytes. Wipes `phrase`.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn receipt_derive(phrase: &mut [u8]) -> Result<Box<[u8]>, JsValue> {
    let result = crate::receipt::derive(phrase);
    phrase.zeroize();
    boxed(result)
}

/// The reply public key of a phrase for a suite (S18). Wipes `phrase`.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn reply_public_key(phrase: &mut [u8], suite: &str) -> Result<Box<[u8]>, JsValue> {
    let result = crate::receipt::reply_public_key(phrase, suite);
    phrase.zeroize();
    boxed(result)
}

/// The profile and suite a seal would use, and whether the profile takes
/// replies.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn receipt_choice(descriptor: &[u8], request: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::receipt::choice(descriptor, request))
}

/// Builds `GET {addr}/receipts/{token}` for a phrase. Wipes `phrase`.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn receipt_request(
    descriptor: &[u8],
    phrase: &mut [u8],
    address: Option<alloc::string::String>,
) -> Result<Box<[u8]>, JsValue> {
    let result = crate::receipt::receipt_request(descriptor, phrase, address.as_deref());
    phrase.zeroize();
    boxed(result)
}

/// Reads the answer to a receipt request.
#[cfg(feature = "sender")]
#[wasm_bindgen]
pub fn read_receipt(status: u16, body: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::receipt::read_receipt(status, body))
}

// The receipt build: the wordlist, and the sender's side of a reply.

/// Draws a phrase for a suite from 32 bytes of entropy, which it wipes.
/// Returns its canonical bytes.
#[cfg(feature = "words")]
#[wasm_bindgen]
pub fn draw_phrase(suite: &str, entropy: &mut [u8]) -> Result<Box<[u8]>, JsValue> {
    let result = take_entropy(entropy).and_then(|fresh| crate::words::draw(suite, fresh));
    secret_box(result.map(zeroize::Zeroizing::new))
}

/// The canonical bytes of a phrase a person typed, given as UTF-8. Wipes
/// `text`.
#[cfg(feature = "words")]
#[wasm_bindgen]
pub fn parse_phrase(text: &mut [u8]) -> Result<Box<[u8]>, JsValue> {
    let result = crate::words::parse(text);
    text.zeroize();
    secret_box(result.map(zeroize::Zeroizing::new))
}

/// Verifies a reply object against a verified descriptor's owner keys and
/// a receipt id; returns SHA-256 of its envelope, then the envelope.
#[cfg(feature = "reply-open")]
#[wasm_bindgen]
pub fn verify_reply(descriptor: &[u8], id: &[u8], reply: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::reply::verify_reply(descriptor, id, reply))
}

/// [`verify_reply`] with the two owner public keys as bytes.
#[cfg(feature = "reply-open")]
#[wasm_bindgen]
pub fn verify_reply_with(
    ed25519: &[u8],
    ml_dsa_87: &[u8],
    id: &[u8],
    reply: &[u8],
) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::reply::verify_reply_with(
        ed25519, ml_dsa_87, id, reply,
    ))
}

/// Opens a verified reply envelope with the phrase's reply key. Wipes
/// `phrase`.
#[cfg(feature = "reply-open")]
#[wasm_bindgen]
pub fn open_reply(phrase: &mut [u8], envelope: &[u8]) -> Result<Box<[u8]>, JsValue> {
    let result = crate::reply::open_reply(phrase, envelope);
    phrase.zeroize();
    secret_box(result)
}

// The owner's side of a reply (owner build).

/// Seals a reply to a reply target with 32 bytes of entropy. Wipes
/// `request` and `entropy`.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn seal_reply(request: &mut [u8], entropy: &mut [u8]) -> Result<Box<[u8]>, JsValue> {
    let result =
        take_entropy(entropy).and_then(|fresh| crate::owner_reply::seal_reply(request, fresh));
    request.zeroize();
    boxed(result)
}

/// Signs a reply envelope for a receipt id with the owner seeds. Wipes
/// `seeds` and `entropy`.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn sign_reply(
    descriptor: &[u8],
    id: &[u8],
    envelope: &[u8],
    seeds: &mut [u8],
    entropy: &mut [u8],
) -> Result<Box<[u8]>, JsValue> {
    let result = take_entropy(entropy)
        .and_then(|fresh| crate::owner_reply::sign_reply(descriptor, id, envelope, seeds, fresh));
    seeds.zeroize();
    boxed(result)
}

/// Reads the answer to `POST {addr}/replies/{receipt-id}`.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn read_reply_post(status: u16, body: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::owner_reply::read_reply_post(status, body))
}

/// The key file, reply-to and descriptor calls (crate documentation).
/// Wipes `input`.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn owner_local(kind: u32, input: &mut [u8]) -> Result<Box<[u8]>, JsValue> {
    // One export for the four calls keeps the glue small. The result of
    // kind 0 holds secrets.
    let result = crate::owner_local::owner_local(kind, input);
    input.zeroize();
    secret_box(result)
}

// The discovery build (spec/discovery.md).

/// Classifies and parses an address (D1 to D4).
#[cfg(feature = "discovery")]
#[wasm_bindgen]
pub fn parse_address(text: &str) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::discovery::address(text))
}

/// The DNS over HTTPS query for the TXT records at a name (D5).
#[cfg(feature = "discovery")]
#[wasm_bindgen]
pub fn dns_query(name: &str) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::discovery::query(name))
}

/// The TXT records of a DNS over HTTPS response for a name.
#[cfg(feature = "discovery")]
#[wasm_bindgen]
pub fn dns_answer(response: &[u8], name: &str) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::discovery::answer(response, name))
}

/// Selects and parses the one `v=ns1` record (D3).
#[cfg(feature = "discovery")]
#[wasm_bindgen]
pub fn select_record(records: &[u8]) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::discovery::record(records))
}

/// Reads a DNS over HTTPS answer for a name address up to the descriptor
/// URL (D3, D6).
#[cfg(feature = "discovery")]
#[wasm_bindgen]
pub fn lookup(response: &[u8], name: &str, route: u32) -> Result<Box<[u8]>, JsValue> {
    boxed(crate::discovery::lookup(response, name, route))
}

/// A fingerprint check of D2 or D3; throws `fingerprint-mismatch`.
#[cfg(feature = "discovery")]
#[wasm_bindgen]
pub fn check_fingerprint(kind: u32, pinned: &str, found: &str) -> Result<(), JsValue> {
    crate::discovery::check_fingerprint(kind, pinned, found).map_err(|e| thrown(&e))
}
