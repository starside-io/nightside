// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `wasm-bindgen` exports. Byte slices in, one boxed byte slice out,
//! and a JavaScript `Error` whose message is the [`Error`] text on failure.
//!
//! Arguments holding secrets are `&mut [u8]`: the generated glue copies
//! them into WebAssembly memory and back out after the call, so wiping
//! them here wipes both the copy in WebAssembly memory and the caller's
//! buffer.

use alloc::boxed::Box;
use alloc::string::ToString;

use nightside_core::Entropy;
use wasm_bindgen::prelude::{JsError, wasm_bindgen};
use zeroize::Zeroize;

use crate::error::Error;

fn thrown(e: &Error) -> JsError {
    JsError::new(&e.to_string())
}

/// Decodes and verifies a descriptor; returns its fingerprint, suites,
/// accepted types and profiles (layout in the crate documentation).
#[wasm_bindgen]
pub fn describe(descriptor: &[u8]) -> Result<Box<[u8]>, JsError> {
    crate::sender::describe(descriptor)
        .map(alloc::vec::Vec::into_boxed_slice)
        .map_err(|e| thrown(&e))
}

/// Verifies the descriptor, applies the selection rules and seals the
/// request (layout in the crate documentation) with 32 bytes of entropy.
/// Wipes `request` and `entropy` before returning. Returns the envelope
/// id, then the envelope.
#[wasm_bindgen]
pub fn seal(
    descriptor: &[u8],
    request: &mut [u8],
    entropy: &mut [u8],
) -> Result<Box<[u8]>, JsError> {
    let mut seed = [0u8; 32];
    let sized = entropy.len() == seed.len();
    if sized {
        seed.copy_from_slice(entropy);
    }
    entropy.zeroize();
    let result = if sized {
        let fresh = Entropy::new(seed);
        seed.zeroize();
        crate::sender::seal(descriptor, request, fresh)
    } else {
        Err(Error::Layout)
    };
    request.zeroize();
    result
        .map(alloc::vec::Vec::into_boxed_slice)
        .map_err(|e| thrown(&e))
}

/// Opens an envelope with the keys (layout in the crate documentation)
/// and verifies every part. Wipes `keys` before returning.
#[cfg(feature = "owner")]
#[wasm_bindgen]
pub fn open(envelope: &[u8], keys: &mut [u8]) -> Result<Box<[u8]>, JsError> {
    let result = crate::owner::open(envelope, keys);
    keys.zeroize();
    match result {
        // The plaintext moves into the box without a copy; the allocator
        // wipes it when the glue frees it.
        Ok(mut out) => Ok(core::mem::take(&mut *out).into_boxed_slice()),
        Err(e) => Err(thrown(&e)),
    }
}
