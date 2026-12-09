// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The handles of the streaming calls: a sealer (sender build), and an
//! opened head and a part opener (owner build), kept inside the module
//! under a `u32` number, as the drop handler keeps a waiting request.
//!
//! The objects never leave WebAssembly memory, so no key crosses the
//! boundary. A handle is freed explicitly ([`free`]) or by the call that
//! finishes it; freeing drops the object, whose own `Drop` wipes its keys,
//! and the wiping allocator zeroes its memory. Numbers are never reused, so
//! a freed or unknown handle is always [`Code::HandleInvalid`], never
//! another object.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;
use std::sync::{Mutex, MutexGuard};

use nightside_core::Sealer;
#[cfg(feature = "owner")]
use nightside_core::{OpenedHead, PartOpener};

use crate::error::{Code, Error};

/// One object behind a handle.
pub enum Entry {
    /// A message being sealed by streaming.
    Sealer(Box<Sealer>),
    /// A message whose head opened (owner build).
    #[cfg(feature = "owner")]
    Head(Box<OpenedHead>),
    /// A part being opened chunk by chunk (owner build).
    #[cfg(feature = "owner")]
    Part(Box<PartOpener>),
}

struct Table {
    /// The next number to hand out; 0 is never a handle.
    next: u32,
    /// Live objects by handle. A page holds a few at once, so a list
    /// searched in order is smaller than a map and as fast.
    entries: Vec<(u32, Entry)>,
}

impl Table {
    fn position(&self, handle: u32) -> Option<usize> {
        self.entries.iter().position(|(h, _)| *h == handle)
    }

    fn remove(&mut self, handle: u32) -> Option<Entry> {
        let at = self.position(handle)?;
        Some(self.entries.swap_remove(at).1)
    }
}

static TABLE: Mutex<Table> = Mutex::new(Table {
    next: 1,
    entries: Vec::new(),
});

fn table() -> MutexGuard<'static, Table> {
    // The WebAssembly build aborts on panic, so the lock is never
    // poisoned there; native tests take it back if one panicked.
    TABLE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The error of a handle that is not there, or not of the kind the call
/// takes.
pub fn invalid(handle: u32) -> Error {
    Error::Rule(
        Code::HandleInvalid,
        format!("handle {handle} is unknown, freed, finished or of another kind"),
    )
}

/// Keeps `entry` under a new handle.
pub fn insert(entry: Entry) -> Result<u32, Error> {
    let mut t = table();
    let handle = t.next;
    t.next = handle
        .checked_add(1)
        .ok_or_else(|| Error::Rule(Code::Internal, "no handle numbers are left".into()))?;
    t.entries.push((handle, entry));
    Ok(handle)
}

/// Runs `f` on the object behind `handle`.
pub fn with<R>(handle: u32, f: impl FnOnce(&mut Entry) -> Result<R, Error>) -> Result<R, Error> {
    let mut t = table();
    let at = t.position(handle).ok_or_else(|| invalid(handle))?;
    f(&mut t.entries[at].1)
}

/// Takes the object behind `handle` out of the table: the handle is freed.
pub fn take(handle: u32) -> Result<Entry, Error> {
    table().remove(handle).ok_or_else(|| invalid(handle))
}

/// Puts an object taken with [`take`] back under its handle, when the
/// call that took it found it of another kind.
pub fn restore(handle: u32, entry: Entry) {
    table().entries.push((handle, entry));
}

/// Frees `handle`, dropping and wiping its object. Freeing a handle that
/// is already freed or finished does nothing, so a `finally` may always
/// free; any other call on it fails with [`Code::HandleInvalid`]. Returns
/// whether an object was freed.
pub fn free(handle: u32) -> bool {
    // Dropped after the lock is released.
    let entry = table().remove(handle);
    entry.is_some()
}

/// How many handles are live: for tests and leak checks.
pub fn live() -> usize {
    table().entries.len()
}
