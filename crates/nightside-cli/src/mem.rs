// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Accounting of the chunk-sized buffers the command line holds.
//!
//! Every buffer that holds a chunk, or a request or response body that
//! carries one, is registered with [`hold`] for as long as it lives. The
//! peak is what the memory test checks: whatever the message size, it
//! stays at a few chunks. This counts buffers by construction; it is not
//! a measure of the process heap.

use std::sync::atomic::{AtomicUsize, Ordering};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// A registered buffer of some bytes, released on drop.
#[must_use]
pub(crate) struct Held(usize);

impl Drop for Held {
    fn drop(&mut self) {
        LIVE.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// Registers a buffer of `bytes` bytes until the returned value drops.
pub(crate) fn hold(bytes: usize) -> Held {
    let live = LIVE.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(live, Ordering::Relaxed);
    Held(bytes)
}

/// The largest number of bytes held in registered buffers at once since
/// the process started (or since [`reset_peak`]).
pub fn peak() -> usize {
    PEAK.load(Ordering::Relaxed)
}

/// Starts a new peak from what is held now.
pub fn reset_peak() {
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
}
