// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `SIGTERM` and `SIGINT` as a clean stop, on Unix.
//!
//! The standard library has no signal API, so this module calls three
//! POSIX functions through `libc` (already in the dependency tree): it
//! blocks both signals in the main thread before any other thread starts,
//! so every thread inherits the mask and none is interrupted, and one
//! thread waits for them with `sigwait`. No signal handler runs, so there
//! is nothing async-signal-unsafe to get wrong.
//!
//! This is the only `unsafe` code of the crate.

#![allow(unsafe_code)]

/// `SIGTERM` and `SIGINT`, blocked in the thread that made this and in
/// every thread it starts afterwards.
pub struct Signals {
    set: libc::sigset_t,
}

impl Signals {
    /// Blocks `SIGTERM` and `SIGINT` in the calling thread. Call it before
    /// starting any thread. `None` if the mask cannot be set, in which
    /// case the signals keep their default action (the process ends).
    pub fn block() -> Option<Self> {
        // SAFETY: `sigset_t` is a plain C struct for which all-zero bytes
        // are a valid value; `sigemptyset` then initialises it.
        let mut set: libc::sigset_t = unsafe { core::mem::zeroed() };
        // SAFETY: `set` is a valid, writable `sigset_t`; the signal numbers
        // are valid. Each call only writes `set` or this thread's mask.
        let ok = unsafe {
            libc::sigemptyset(&raw mut set) == 0
                && libc::sigaddset(&raw mut set, libc::SIGTERM) == 0
                && libc::sigaddset(&raw mut set, libc::SIGINT) == 0
                && libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, core::ptr::null_mut())
                    == 0
        };
        ok.then_some(Self { set })
    }

    /// Waits until `SIGTERM` or `SIGINT` arrives, and returns it.
    pub fn wait(&self) -> i32 {
        loop {
            let mut signal: libc::c_int = 0;
            // SAFETY: `self.set` was initialised by `block`, and `signal`
            // is a valid, writable `c_int`.
            if unsafe { libc::sigwait(&raw const self.set, &raw mut signal) } == 0 {
                return signal;
            }
        }
    }
}
