// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sender, owner and drop WebAssembly builds.
//!
//! A thin export layer over `nightside-core` and `nightside-carriers` for
//! `@starside-io/nightside` and `@starside-io/nightside-drop`. All cryptography, all wire
//! encoding and every rule of the HTTP carrier stay in those crates; this
//! crate reads and writes the small byte layouts below and applies the
//! selection rules of `nightside seal` (in [`sender`]).
//!
//! # Builds
//!
//! - `sender`: `describe` and `seal`, and the sender side of the HTTP
//!   carrier: `descriptor_url`, `read_descriptor`, `send_request`,
//!   `read_send`. No opening or signing code is compiled in: the carrier
//!   parts come from the featureless half of nightside-carriers. Also
//!   `armor` and `armor_cap` ([`armor`]).
//! - `owner`: `sender`, plus `open`, and the owner side of the HTTP
//!   carrier: `owner_request` (signs), `read_inbox`, `read_fetch`,
//!   `read_ack`. Also `dearmor` and `read_nightside_file`.
//! - `drop`: the drop's request handler, the class `DropHandler`. No
//!   sealing, opening or signing code: only what descriptor and owner
//!   request verification needs. Also `dearmor`, `read_nightside_file`
//!   and `armor_cap`.
//!
//! The `wasm-bindgen` exports exist only on `wasm32`. On other targets the
//! crate is plain Rust, so its tests run natively.
//!
//! # Randomness and time
//!
//! This crate reads no random number generator and no clock, and does not
//! link `getrandom`. The JavaScript wrapper reads 32 bytes from
//! `crypto.getRandomValues` for each `seal` and each signed owner request
//! and passes them in, with the time.
//!
//! # Errors
//!
//! A failed call throws a JavaScript `Error`. Its message is the core
//! error's `Display` text when the core rejected the input, or one
//! sentence naming the rule that failed. No message holds a secret.
//! Messages may change; callers branch on the `code` property instead,
//! one of the names of [`error::Code`]:
//!
//! ```text
//! descriptor-invalid    the descriptor does not decode or verify, or a
//!                       drop must not start with it (drop build)
//! fingerprint-invalid   a fingerprint given is not 52 characters of
//!                       lowercase base32
//! fingerprint-mismatch  the descriptor's fingerprint is not the expected
//!                       or pinned one
//! type-refused          the type is not accepted, or several are and
//!                       none was given
//! profile-refused       the profile is unknown or not offered, or several
//!                       are and none was given
//! suite-refused         the suite is unknown, reserved or not listed
//! recipient-missing     no recipient has a key for the suite
//! address-refused       the address or location cannot be used, or there
//!                       is no http address to default to
//! over-compact-cap      the envelope is over the compact cap; not sent
//! text-invalid          the message is not valid UTF-8
//! envelope-invalid      the envelope to send does not decode
//! open-failed           the envelope does not open with the keys, or
//!                       fails a check
//! key-invalid           a key is malformed, or the owner seeds are not
//!                       the descriptor's owner key
//! request-invalid       an owner call argument cannot be used (an id, a
//!                       cursor, an ack list)
//! response-invalid      a success response fails a check
//! armor-invalid         the text is not a valid armor block, or the file
//!                       neither a binary envelope nor a valid block
//! armor-too-large       the armor text is over the armor cap, or the
//!                       envelope over the compact cap
//! internal              anything else
//! ```
//!
//! # Byte layouts
//!
//! Field forms ([`layout`]): `u32` is four bytes little-endian; `u64` is
//! eight bytes little-endian; `bytes` is a `u32` length then the bytes;
//! `text` is `bytes` holding UTF-8; `opt` is the `u32` `0xffffffff` for no
//! value, else as `bytes`. `list` is a `u32` count then that many `text`.
//!
//! `describe(descriptor) -> out`:
//!
//! ```text
//! out = fingerprint (52 ASCII bytes, lowercase base32)
//!       list   suite names, in the owner's order
//!       list   accepted message types, in descriptor order
//!       list   profile names, in wire id order
//!       u32 n, n x (text address, text kind, opt max)
//!              addresses of the http and onion carriers that are well
//!              formed (spec/carriers/http.md H2), in descriptor order,
//!              each with its carrier's kind name and its `max` (8 bytes,
//!              little-endian; absent when the carrier has none)
//!       u64    limits.compact
//!       u64    limits.message
//! ```
//!
//! `seal(descriptor, request, entropy) -> out`, `entropy` exactly 32
//! bytes:
//!
//! ```text
//! request = opt text fingerprint   expected, 52 characters
//!           opt text type          message type
//!           opt text profile       profile name
//!           opt text suite         suite name
//!           opt text from          manifest `from`, as given
//!           opt message            part 1, kind text, manifest body 1
//!           u32 n, n x (opt text name, bytes data)
//!                                  files, parts 2.. (or 1..), kind file
//! out     = envelope id (32 bytes), then the compact envelope
//! ```
//!
//! `open(envelope, keys) -> out` (owner build only):
//!
//! ```text
//! keys = u32 n, n x (bytes kid, text suite name, bytes private key)
//! out  = envelope id (32 bytes)
//!        text type
//!        opt text from        manifest `from`, absent when it has none
//!        u32 body             0 when the manifest has none
//!        u32 n, n x (text kind, opt text name, opt text media, bytes data)
//! ```
//!
//! ## HTTP carrier, client side
//!
//! A request to send, and the result of reading a response:
//!
//! ```text
//! request = text method, text url,
//!           u32 n, n x (text name, text value)   header fields
//! result  = u32 0, then the reader's payload     the endpoint's success
//!         | u32 1, opt text code                 any other status; the
//!                                                H4 error code name when
//!                                                the body decodes as an
//!                                                `error`, else absent
//! ```
//!
//! A response that has the success status but fails a check (a bad
//! signature, a wrong fingerprint, a malformed body, an id mismatch)
//! throws instead.
//!
//! - `descriptor_url(location) -> text`: `/.well-known/nightside` on the
//!   origin of a carrier address or origin, which must be `https`, or
//!   `http` with a `.onion` host (H2, H15).
//! - `read_descriptor(status, body, opt pin) -> result`: success is 200
//!   with a descriptor whose signatures verify and whose fingerprint is
//!   the pinned one; the payload is the `describe` layout.
//! - `send_request(descriptor, envelope, opt address) -> out`:
//!   `out = envelope id (32 bytes), text id (52 characters), request`.
//!   Verifies the descriptor, picks the address (the one given if the
//!   descriptor lists it, else the first `http` address), refuses an
//!   envelope over the compact cap. The body is the envelope.
//! - `read_send(status, body) -> result`: any 2xx, empty payload.
//!
//! Owner build only:
//!
//! - `owner_request(descriptor, call, seeds, entropy) -> out`, `seeds` the
//!   Ed25519 seed then the ML-DSA-87 seed (64 bytes), `entropy` 32 bytes:
//!
//!   ```text
//!   call = u32 kind (0 inbox, 1 fetch, 2 ack), opt text address, u64 time,
//!          then for inbox:  opt cursor
//!               for fetch:  bytes id
//!               for ack:    u32 n, n x bytes id
//!   out  = request, bytes body (empty for none)
//!   ```
//!
//!   An id is its 32 bytes or its 52-character text.
//! - `read_inbox(status, body) -> result`, payload
//!   `u32 n, n x (id (32 bytes), id text (52 bytes), u64 size, u64 time),
//!   bytes next, u32 more (0 or 1)`.
//! - `read_fetch(status, body, id) -> result`: the computed id must equal
//!   `id`; empty payload, the envelope is the body.
//! - `read_ack(status, body) -> result`: 204, empty payload.
//!
//! ## Armor
//!
//! spec/armor.md, through `nightside-armor`. A compact cap `cap` is a
//! number: a non-negative integer up to 2^53 - 1.
//!
//! - `armor(envelope) -> text` (sender and owner builds): the canonical
//!   block; `envelope-invalid` when the bytes are not an envelope.
//! - `dearmor(text, cap) -> envelope` (owner and drop builds): `text` is
//!   the bytes of the armor text (UTF-8 for a string);
//!   `armor-invalid` or `armor-too-large`.
//! - `read_nightside_file(bytes, cap) -> envelope` (owner and drop
//!   builds): a binary envelope (first byte 0x80 to 0x9B) or an armor
//!   block; `armor-invalid` or `armor-too-large`.
//! - `armor_cap(cap) -> number` (every build): `A(C)` of spec/armor.md,
//!   A4.
//!
//! None of them decodes the envelope's CBOR but `armor`.
//!
//! ## Drop handler
//!
//! `new DropHandler(descriptor, retry_after)` refuses a descriptor a drop
//! must not start with. `configure(no_script, onion, script, wasm)` turns
//! on the no-script paths, `Onion-Location` and the form bundle
//! (spec/carriers/http.md H17 to H21, onion.md O7); it throws
//! `address-refused` or `descriptor-invalid` for what a drop must not start
//! with. The
//! multipart parsing, the unwrap and the pages run here, so a host passes
//! the raw body and `Content-Type` values as for any other request. `body_limit(method, target, via)` is the most body
//! bytes a request may carry (read at most one more). `start(request)`
//! and `resume(reply)` return a step; see [`handler`] for why the waiting
//! state stays inside the module under a handle. `abort(handle)` forgets
//! a waiting request; `pending()` counts them.
//!
//! `configure_uploads(uploads, max_open)` turns uploads off, or on when the
//! descriptor allows them, and caps the uploads held at once (H23, H27);
//! `takes_uploads()` says whether they are on. `sweep(after)` starts a
//! sweep of dead chunks (H29) after a chunk key (empty for the first),
//! driven by `resume` like a request until its `swept` step;
//! `sweep_position(handle)` is the chunk key a waiting sweep has handled,
//! for a host that stops a sweep part way and resumes it later.
//!
//! ```text
//! request = text method, text target (exactly as received),
//!           list Authorization values, list Content-Type values,
//!           opt Content-Length (8 bytes, little-endian),
//!           bytes body (at most body_limit + 1 bytes),
//!           opt text via (the carrier address, when the host knows it),
//!           u64 now,
//!           bytes random (16 fresh random bytes: the generation of an
//!           upload this request opens, H29)
//! step    = u32 0, u32 status, u32 n, n x (text name, text value), bytes body
//!         | u32 1, u32 handle, op
//!         | u32 2, u64 removed                          swept
//! op      = u32 0, bytes key, bytes value, u64 expiry     put
//!         | u32 1, bytes key                              get
//!         | u32 2, bytes prefix, bytes start, u32 limit   list
//!         | u32 3, bytes key                              delete
//!         | u32 4, u64 bytes                              hasRoom
//! reply   = u32 handle, then
//!           u32 0, u32 existed (0 or 1)                   put
//!         | u32 1, opt value                              get
//!         | u32 2, u32 n, n x bytes key                   list
//!         | u32 3                                         delete
//!         | u32 4, u32 room (0 or 1)                      hasRoom
//!         | u32 5                                         failed
//! ```
//!
//! # Wiping
//!
//! Arguments that hold secrets (`request` and `entropy` of `seal`, `keys`,
//! `seeds` and `entropy` of `owner_request`) are wiped before each call
//! returns. In the WebAssembly build the global allocator zeroes every
//! block it frees, so plaintext and keys left in WebAssembly memory
//! (including the copy of a result the glue has read out) do not outlive
//! their allocation.

#![deny(unsafe_code)]

extern crate alloc;

pub mod armor;
#[cfg(feature = "sender")]
pub mod carrier;
pub mod error;
#[cfg(feature = "drop")]
pub mod handler;
pub mod layout;
#[cfg(feature = "owner")]
pub mod owner;
#[cfg(feature = "owner")]
pub mod owner_carrier;
#[cfg(feature = "sender")]
pub mod sender;

#[cfg(all(target_arch = "wasm32", any(feature = "sender", feature = "drop")))]
mod bindings;

#[cfg(all(test, feature = "sender"))]
mod tests;

#[cfg(all(test, feature = "drop"))]
mod handler_tests;

#[cfg(all(test, feature = "sender"))]
mod carrier_tests;

#[cfg(all(target_arch = "wasm32", any(feature = "sender", feature = "drop")))]
#[allow(unsafe_code)]
mod wipe_alloc {
    //! A global allocator that zeroes each block before freeing it.

    use std::alloc::{GlobalAlloc, Layout, System};

    use zeroize::Zeroize;

    struct WipeOnFree;

    // SAFETY: every method forwards to `System` with the same arguments.
    // `dealloc` first zeroes the block, which the caller guarantees is a
    // live allocation of `layout.size()` bytes from this allocator.
    // `realloc` keeps the trait's default (allocate, copy, free), so the
    // old block is zeroed too.
    unsafe impl GlobalAlloc for WipeOnFree {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded unchanged; the caller upholds the contract.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded unchanged; the caller upholds the contract.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes from
            // `alloc`, so it is valid for writes of that length.
            unsafe { core::slice::from_raw_parts_mut(ptr, layout.size()) }.zeroize();
            // SAFETY: forwarded unchanged; the caller upholds the contract.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static GLOBAL: WipeOnFree = WipeOnFree;
}
