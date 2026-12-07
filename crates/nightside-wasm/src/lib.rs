// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sender and owner WebAssembly builds.
//!
//! A thin export layer over `nightside-core` for `@nightside/js`. All
//! cryptography and all wire encoding stay in the core; this crate reads
//! and writes the small byte layouts below and applies the selection
//! rules of `nightside seal` (in [`sender`]).
//!
//! # Builds
//!
//! - `sender`: `describe` and `seal`. No opening code is compiled in.
//! - `owner`: `sender`, plus `open`.
//!
//! The `wasm-bindgen` exports exist only on `wasm32`. On other targets the
//! crate is plain Rust, so its tests run natively.
//!
//! # Randomness
//!
//! This crate reads no random number generator and does not link
//! `getrandom`. The JavaScript wrapper reads 32 bytes from
//! `crypto.getRandomValues` for each `seal` and passes them in.
//!
//! # Errors
//!
//! A failed call throws a JavaScript `Error`. Its message is the core
//! error's `Display` text when the core rejected the input, or one
//! sentence naming the selection rule that failed. No message holds a
//! secret.
//!
//! # Byte layouts
//!
//! Field forms ([`layout`]): `u32` is four bytes little-endian; `bytes` is
//! a `u32` length then the bytes; `text` is `bytes` holding UTF-8; `opt`
//! is the `u32` `0xffffffff` for no value, else as `bytes`.
//!
//! `describe(descriptor) -> out`:
//!
//! ```text
//! out = fingerprint (52 ASCII bytes, lowercase base32)
//!       u32 n, n x text   suite names, in the owner's order
//!       u32 n, n x text   accepted message types, in descriptor order
//!       u32 n, n x text   profile names, in wire id order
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
//!        u32 body             0 when the manifest has none
//!        u32 n, n x (text kind, opt text name, opt text media, bytes data)
//! ```
//!
//! # Wiping
//!
//! Arguments that hold secrets (`request`, `entropy`, `keys`) are wiped
//! before each call returns. In the WebAssembly build the global allocator
//! zeroes every block it frees, so plaintext and keys left in WebAssembly
//! memory (including the copy of a result the glue has read out) do not
//! outlive their allocation.

#![deny(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod layout;
#[cfg(feature = "owner")]
pub mod owner;
#[cfg(feature = "sender")]
pub mod sender;

#[cfg(all(target_arch = "wasm32", feature = "sender"))]
mod bindings;

#[cfg(all(test, feature = "sender"))]
mod tests;

#[cfg(all(target_arch = "wasm32", feature = "sender"))]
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
