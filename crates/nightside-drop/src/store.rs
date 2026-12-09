// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A folder of files as the drop's store (spec/carriers/http.md, H13).
//!
//! # Layout
//!
//! The handler writes keys with eight prefixes (`m/`, `i/`, `r/`, `u/`,
//! `c/`, and for receipts `t/`, `a/`, `p/`). Each prefix is one directory
//! under the store root, and each entry is one file in it whose name is the
//! rest of the key in lowercase hex; a chunk is one level deeper, in a
//! directory per upload:
//!
//! ```text
//! STORE/m/<64 hex digits>    message: m/ and the envelope id
//! STORE/i/<80 hex digits>    index: i/, be(hour, 8) and the envelope id
//! STORE/r/<64 hex digits>    replay cache: r/ and a request hash
//! STORE/u/<64 hex digits>    upload: u/ and the envelope id
//! STORE/c/<96 hex digits>/<32 hex digits>
//!                            chunk: c/, the envelope id and the upload's
//!                            generation, then be(part, 8) and be(n, 8)
//! STORE/t/<64 hex digits>    receipt: t/ and the receipt id
//! STORE/a/<64 hex digits>    acknowledged: a/ and the receipt id
//! STORE/p/<64 hex digits>    reply: p/ and the receipt id
//! ```
//!
//! A file holds `be(expiry, 8)` followed by the entry's value. Lowercase
//! hex sorts like the bytes it encodes, so listing sorts file names. Only
//! the key becomes a path: nothing else from a request does.
//!
//! The directory per upload keeps a listing of one upload's chunks (to
//! build its state at open and to check it at commit, H29) to that
//! upload's own files, whatever else the store holds. Every value size
//! is taken: a chunk entry is 1,048,600 bytes at most.
//!
//! # The five operations
//!
//! - `put`: the value is written to a new temporary file in the same
//!   directory (`create_new`, mode 0600), synced, then published with
//!   `link(2)` (`std::fs::hard_link`) under the entry's name, and the
//!   directory is synced. `link` fails with `EEXIST` when the name exists,
//!   on Linux and macOS alike (POSIX), so publishing is atomic and create
//!   if absent: a reader opens either no file or a complete one, and of
//!   two racing puts exactly one links. An existing entry that has expired
//!   is removed and the link retried.
//! - `get`: absent when the file is missing or its expiry is at or before
//!   `now`.
//! - `list`: the directory's names, decoded, filtered by prefix and
//!   `start`, sorted, then read in order for their expiry up to `limit`.
//! - `delete`: removes the file; a missing file is success. The directory
//!   is synced.
//! - expire: [`FolderStore::sweep`] removes every expired file. The drop
//!   runs it at start and then every [`SWEEP_INTERVAL`] seconds, well
//!   inside the 86,400 seconds H13 allows.
//!
//! Replacing an expired entry, deleting, and the sweep's check-and-remove
//! hold one lock, so a sweep never removes an entry that a put has just
//! created under the same name.
//!
//! # Times
//!
//! Each new file gets its access and modification times set to the start
//! of the hour of `now` before it is published, and so does its directory
//! after each change. The inode change time (`ctime`) cannot be set and
//! stays precise; see README.md.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, UNIX_EPOCH};

use nightside_carriers::http::store::{
    ACKED_PREFIX, ANSWER_PREFIX, CHUNK_PREFIX, INDEX_PREFIX, MESSAGE_PREFIX, RECEIPT_PREFIX,
    REPLAY_PREFIX, UPLOAD_PREFIX,
};
use nightside_carriers::http::{KEY_MAX_LEN, PutOutcome, Store, StoreError};

use crate::time::{Clock, hour_of};

/// Seconds between two expiry sweeps.
pub const SWEEP_INTERVAL: u64 = 3_600;

/// The default storage quota, in bytes: 1 GiB.
pub const DEFAULT_QUOTA: u64 = 1 << 30;

/// The prefixes the handler writes and their directory names.
const PREFIXES: [(&[u8; 2], &str); 8] = [
    (MESSAGE_PREFIX, "m"),
    (INDEX_PREFIX, "i"),
    (REPLAY_PREFIX, "r"),
    (UPLOAD_PREFIX, "u"),
    (CHUNK_PREFIX, "c"),
    (RECEIPT_PREFIX, "t"),
    (ACKED_PREFIX, "a"),
    (ANSWER_PREFIX, "p"),
];

/// The directory of chunk entries.
const CHUNK_DIR: &str = "c";

/// Bytes of a chunk key after `c/` that name its upload's directory: the
/// envelope id and the generation.
const GROUP_LEN: usize = 48;

/// Bytes of a chunk key after the group: `be(part, 8)` and `be(n, 8)`.
const SLOT_LEN: usize = 16;

/// Temporary files start with this, which is not a hex digit.
const TMP_PREFIX: &str = ".tmp-";

/// Bytes before the value in an entry file.
const EXPIRY_LEN: usize = 8;

/// The folder store. Cloning is cheap and every clone is the same store,
/// so each request gets its own handle.
#[derive(Clone, Debug)]
pub struct FolderStore {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    root: PathBuf,
    quota: u64,
    /// The clock for the times of directories after a delete, which is
    /// not given `now`.
    clock: Clock,
    /// Bytes of entry files held, kept in step with every write.
    used: AtomicU64,
    /// Held to replace an expired entry, to delete, and by the sweep.
    replace: Mutex<()>,
    /// Makes temporary file names unique within this process.
    tmp_counter: AtomicU64,
}

/// Why a store could not be opened.
#[derive(Debug)]
pub struct OpenError(pub String);

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// Lowercase hex only: anything else is not an entry name.
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks(2)
        .map(|pair| match pair {
            [hi, lo] => Some(digit(*hi)? << 4 | digit(*lo)?),
            _ => None,
        })
        .collect()
}

/// The directory name of a key's prefix and the rest of the key.
fn split_key(key: &[u8]) -> Option<(&'static str, &[u8])> {
    PREFIXES
        .iter()
        .find(|(prefix, _)| key.starts_with(prefix.as_slice()))
        .map(|(prefix, dir)| (*dir, &key[prefix.len()..]))
}

fn lock(mutex: &Mutex<()>) -> MutexGuard<'_, ()> {
    // The lock guards no data, so a poisoned lock is still usable.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn system_time(t: u64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_secs(t)
}

/// Sets a file's access and modification times to the hour of `now`.
fn set_hour_times(file: &File, now: u64) -> io::Result<()> {
    let hour = system_time(hour_of(now));
    file.set_times(fs::FileTimes::new().set_accessed(hour).set_modified(hour))
}

/// Syncs a directory so a link or unlink in it is durable, and sets its
/// times to the hour of `now`.
fn sync_dir(dir: &Path, now: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        let file = File::open(dir)?;
        set_hour_times(&file, now)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = (dir, now);
    Ok(())
}

/// Creates `dir` with mode 0700 if missing.
fn create_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// The expiry stored at the start of an entry file. `Ok(None)` for a file
/// too short to hold one, which counts as expired.
fn read_expiry(path: &Path) -> io::Result<Option<u64>> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; EXPIRY_LEN];
    match file.read_exact(&mut buf) {
        Ok(()) => Ok(Some(u64::from_be_bytes(buf))),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

/// The upload directories under the chunk directory `dir`: the names of
/// exactly the group's 96 lowercase hex digits.
fn group_dirs(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let named = entry
            .file_name()
            .to_str()
            .and_then(unhex)
            .is_some_and(|g| g.len() == GROUP_LEN);
        if named && entry.file_type().is_ok_and(|t| t.is_dir()) {
            out.push(entry.path());
        }
    }
    Ok(out)
}

/// The keys of the entry files in `dir`, each `head` followed by its
/// decoded name, that start with `prefix` and sort after `start`, sorted.
/// A missing directory has no keys.
fn dir_keys(
    dir: &Path,
    head: &[u8],
    prefix: &[u8],
    start: &[u8],
) -> Result<Vec<Vec<u8>>, StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(StoreError),
    };
    let mut keys = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| StoreError)?;
        let file_name = entry.file_name();
        let Some(rest) = file_name.to_str().and_then(unhex) else {
            continue;
        };
        let mut key = head.to_vec();
        key.extend_from_slice(&rest);
        if key.starts_with(prefix) && key.as_slice() > start {
            keys.push(key);
        }
    }
    keys.sort_unstable();
    Ok(keys)
}

impl FolderStore {
    /// Opens the store at `root`, creating it (mode 0700) and its
    /// directories if missing, with a storage quota of `quota` bytes.
    /// Removes the temporary files a crash left and counts the bytes held.
    ///
    /// # Errors
    ///
    /// A directory cannot be created or read, or (on unix) the root is
    /// accessible by group or others.
    pub fn open(root: &Path, quota: u64) -> Result<Self, OpenError> {
        Self::open_with_clock(root, quota, Clock::System)
    }

    /// [`FolderStore::open`], with the clock the drop uses.
    ///
    /// # Errors
    ///
    /// As [`FolderStore::open`].
    pub fn open_with_clock(root: &Path, quota: u64, clock: Clock) -> Result<Self, OpenError> {
        let shown = root.display();
        create_dir(root).map_err(|e| OpenError(format!("cannot create {shown}: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(root)
                .map_err(|e| OpenError(format!("cannot read {shown}: {e}")))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(OpenError(format!(
                    "store directory {shown} is accessible by group or others; run: chmod 700 {shown}"
                )));
            }
        }
        let mut used = 0u64;
        for (_, name) in PREFIXES {
            let dir = root.join(name);
            create_dir(&dir).map_err(|e| OpenError(format!("cannot create {shown}: {e}")))?;
            let dirs = if name == CHUNK_DIR {
                group_dirs(&dir).map_err(|e| OpenError(format!("cannot read {shown}: {e}")))?
            } else {
                vec![dir]
            };
            for dir in dirs {
                let entries = fs::read_dir(&dir)
                    .map_err(|e| OpenError(format!("cannot read {shown}: {e}")))?;
                for entry in entries {
                    let entry =
                        entry.map_err(|e| OpenError(format!("cannot read {shown}: {e}")))?;
                    let file_name = entry.file_name();
                    if file_name.to_string_lossy().starts_with(TMP_PREFIX) {
                        let _ = fs::remove_file(entry.path());
                        continue;
                    }
                    if let Ok(meta) = entry.metadata() {
                        used = used.saturating_add(meta.len());
                    }
                }
            }
        }
        Ok(Self {
            inner: Arc::new(Inner {
                root: root.to_path_buf(),
                quota,
                clock,
                used: AtomicU64::new(used),
                replace: Mutex::new(()),
                tmp_counter: AtomicU64::new(0),
            }),
        })
    }

    /// The store root.
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// Bytes of entry files the store holds.
    pub fn used(&self) -> u64 {
        self.inner.used.load(Ordering::Relaxed)
    }

    fn add_used(&self, bytes: u64) {
        self.inner.used.fetch_add(bytes, Ordering::Relaxed);
    }

    fn sub_used(&self, bytes: u64) {
        let _ = self
            .inner
            .used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |u| {
                Some(u.saturating_sub(bytes))
            });
    }

    /// The directory and the file path of `key`.
    fn path(&self, key: &[u8]) -> Result<(PathBuf, PathBuf), StoreError> {
        if key.len() > KEY_MAX_LEN {
            return Err(StoreError);
        }
        let (dir_name, rest) = split_key(key).ok_or(StoreError)?;
        if rest.is_empty() {
            return Err(StoreError);
        }
        let dir = self.inner.root.join(dir_name);
        if dir_name == CHUNK_DIR {
            if rest.len() != GROUP_LEN + SLOT_LEN {
                return Err(StoreError);
            }
            let (group, slot) = rest.split_at(GROUP_LEN);
            let group = dir.join(hex(group));
            let file = group.join(hex(slot));
            return Ok((group, file));
        }
        let file = dir.join(hex(rest));
        Ok((dir, file))
    }

    /// Writes `be(expiry, 8)` and `value` to a new temporary file in
    /// `dir`, with mode 0600 and the hour's times, and syncs it.
    fn write_temp(&self, dir: &Path, expiry: u64, value: &[u8], now: u64) -> io::Result<PathBuf> {
        let n = self.inner.tmp_counter.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("{TMP_PREFIX}{}-{n}", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        let result = file
            .write_all(&expiry.to_be_bytes())
            .and_then(|()| file.write_all(value))
            .and_then(|()| set_hour_times(&file, now))
            .and_then(|()| file.sync_all());
        if let Err(e) = result {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(tmp)
    }

    /// Links `tmp` as `path`, create if absent (see the module
    /// documentation).
    fn publish(
        &self,
        dir: &Path,
        tmp: &Path,
        path: &Path,
        size: u64,
        now: u64,
    ) -> io::Result<PutOutcome> {
        // A few rounds: an expired entry is removed between two, and a
        // concurrent put may win the next link.
        for _ in 0..4 {
            match fs::hard_link(tmp, path) {
                Ok(()) => {
                    self.add_used(size);
                    return Ok(PutOutcome::Created);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _guard = lock(&self.inner.replace);
                    match read_expiry(path) {
                        Ok(Some(expiry)) if expiry > now => return Ok(PutOutcome::Existed),
                        // Expired, or too short to be an entry: replace it.
                        Ok(_) => self.remove(dir, path, now)?,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("entry kept changing"))
    }

    /// Removes one entry file, keeping the byte count, and syncs the
    /// directory. A missing file is not an error. The caller holds the
    /// replace lock.
    fn remove(&self, dir: &Path, path: &Path, now: u64) -> io::Result<()> {
        let size = match fs::metadata(path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        match fs::remove_file(path) {
            Ok(()) => {
                self.sub_used(size);
                sync_dir(dir, now)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Removes every entry whose expiry is at or before `now`, and every
    /// file too short to be an entry. Returns how many were removed.
    ///
    /// # Errors
    ///
    /// A directory cannot be read. A file that cannot be read or removed
    /// is skipped and tried again by the next sweep.
    pub fn sweep(&self, now: u64) -> io::Result<usize> {
        let mut removed = 0;
        for (_, name) in PREFIXES {
            let dir = self.inner.root.join(name);
            if name != CHUNK_DIR {
                removed += self.sweep_dir(&dir, now)?;
                continue;
            }
            for group in group_dirs(&dir)? {
                removed += self.sweep_dir(&group, now).unwrap_or(0);
                // An upload's directory left empty goes too. A put into it
                // that loses this race creates it again (see `put_io`).
                let _guard = lock(&self.inner.replace);
                if fs::remove_dir(&group).is_ok() {
                    let _ = sync_dir(&dir, now);
                }
            }
        }
        Ok(removed)
    }

    /// Removes the expired entry files of one directory.
    fn sweep_dir(&self, dir: &Path, now: u64) -> io::Result<usize> {
        let mut removed = 0;
        for entry in fs::read_dir(dir)? {
            let Ok(entry) = entry else { continue };
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            if unhex(file_name).is_none() {
                continue;
            }
            let path = entry.path();
            let _guard = lock(&self.inner.replace);
            let expired = match read_expiry(&path) {
                Ok(Some(expiry)) => expiry <= now,
                Ok(None) => true,
                Err(_) => false,
            };
            if expired && self.remove(dir, &path, now).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn put_io(&self, key: &[u8], value: &[u8], expiry: u64, now: u64) -> io::Result<PutOutcome> {
        let (dir, path) = self
            .path(key)
            .map_err(|_| io::Error::other("key not stored by this store"))?;
        // A chunk's upload directory is created on its first chunk; a sweep
        // may remove it again while empty, so a write that finds it gone
        // creates it once more.
        let tmp = match self.write_temp(&dir, expiry, value, now) {
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && dir.parent() != Some(&self.inner.root) =>
            {
                create_dir(&dir)?;
                self.write_temp(&dir, expiry, value, now)?
            }
            other => other?,
        };
        let size = (EXPIRY_LEN + value.len()) as u64;
        let result = self.publish(&dir, &tmp, &path, size, now);
        let _ = fs::remove_file(&tmp);
        // Makes the link durable before the put returns (a 2xx means
        // committed, H6), and sets the directory's times after the last
        // change to it.
        let synced = sync_dir(&dir, now);
        let outcome = result?;
        synced?;
        Ok(outcome)
    }

    fn list_io(
        &self,
        prefix: &[u8],
        start: &[u8],
        limit: usize,
        now: u64,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        // Every key of this store starts with one of the three prefixes,
        // so a prefix of another shape matches nothing.
        let Some((dir_name, _)) = split_key(prefix) else {
            return Ok(Vec::new());
        };
        let Some((head, _)) = PREFIXES.iter().find(|(_, d)| *d == dir_name) else {
            return Ok(Vec::new());
        };
        let dir = self.inner.root.join(dir_name);
        let mut out = Vec::new();
        if dir_name != CHUNK_DIR {
            let keys = dir_keys(&dir, head.as_slice(), prefix, start)?;
            self.live_keys(keys, limit, now, &mut out)?;
            return Ok(out);
        }
        // Chunks: one directory per upload. A prefix that names an upload
        // reads that directory only; a shorter one walks the uploads in
        // order and stops once the page is full.
        let group_prefix_len = CHUNK_PREFIX.len() + GROUP_LEN;
        if let Some(group) = prefix.get(CHUNK_PREFIX.len()..group_prefix_len) {
            let keys = dir_keys(
                &dir.join(hex(group)),
                &prefix[..group_prefix_len],
                prefix,
                start,
            )?;
            self.live_keys(keys, limit, now, &mut out)?;
            return Ok(out);
        }
        let floor = start.get(..group_prefix_len).unwrap_or(start);
        let mut groups: Vec<Vec<u8>> = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|_| StoreError)? {
            let entry = entry.map_err(|_| StoreError)?;
            let Some(group) = entry
                .file_name()
                .to_str()
                .and_then(unhex)
                .filter(|g| g.len() == GROUP_LEN)
            else {
                continue;
            };
            let mut head = CHUNK_PREFIX.to_vec();
            head.extend_from_slice(&group);
            if head.starts_with(prefix) && head.as_slice() >= floor {
                groups.push(head);
            }
        }
        groups.sort_unstable();
        for head in groups {
            if out.len() >= limit {
                break;
            }
            let group_dir = dir.join(hex(&head[CHUNK_PREFIX.len()..]));
            let keys = match dir_keys(&group_dir, &head, prefix, start) {
                Ok(keys) => keys,
                // Removed by a sweep since the listing: no keys.
                Err(_) if !group_dir.exists() => continue,
                Err(e) => return Err(e),
            };
            self.live_keys(keys, limit, now, &mut out)?;
        }
        Ok(out)
    }

    /// Appends to `out`, in order, the keys of `keys` whose entry is
    /// unexpired at `now`, until `out` holds `limit`.
    fn live_keys(
        &self,
        keys: Vec<Vec<u8>>,
        limit: usize,
        now: u64,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), StoreError> {
        for key in keys {
            if out.len() >= limit {
                break;
            }
            let (_, path) = self.path(&key)?;
            match read_expiry(&path) {
                Ok(Some(expiry)) if expiry > now => out.push(key),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(StoreError),
            }
        }
        Ok(())
    }
}

impl Store for FolderStore {
    fn put(
        &mut self,
        key: &[u8],
        value: &[u8],
        expiry: u64,
        now: u64,
    ) -> Result<PutOutcome, StoreError> {
        self.put_io(key, value, expiry, now).map_err(|_| StoreError)
    }

    fn get(&mut self, key: &[u8], now: u64) -> Result<Option<Vec<u8>>, StoreError> {
        let (_, path) = self.path(key)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError),
        };
        let Some((expiry, value)) = bytes.split_first_chunk::<EXPIRY_LEN>() else {
            return Ok(None);
        };
        if u64::from_be_bytes(*expiry) <= now {
            return Ok(None);
        }
        Ok(Some(value.to_vec()))
    }

    fn list(
        &mut self,
        prefix: &[u8],
        start: &[u8],
        limit: usize,
        now: u64,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        self.list_io(prefix, start, limit, now)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StoreError> {
        let (dir, path) = self.path(key)?;
        let _guard = lock(&self.inner.replace);
        let now = self.inner.clock.now();
        self.remove(&dir, &path, now).map_err(|_| StoreError)
    }

    fn has_room(&mut self, bytes: u64) -> Result<bool, StoreError> {
        Ok(self.used().saturating_add(bytes) <= self.inner.quota)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nightside_carriers::http::MemoryStore;
    use std::sync::atomic::AtomicU32;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "nightside-drop-store-{}-{name}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open(dir: &Dir, quota: u64) -> FolderStore {
        FolderStore::open(&dir.0, quota).unwrap()
    }

    fn key(prefix: &[u8; 2], rest: &[u8]) -> Vec<u8> {
        let mut k = prefix.to_vec();
        k.extend_from_slice(rest);
        k
    }

    /// The same calls on the folder store and on the carriers crate's
    /// MemoryStore give the same results.
    fn both<T: PartialEq + std::fmt::Debug>(
        f: &mut FolderStore,
        m: &mut MemoryStore,
        op: impl Fn(&mut dyn Store) -> T,
    ) -> T {
        let a = op(f);
        let b = op(m);
        assert_eq!(a, b);
        a
    }

    #[test]
    fn matches_memory_store() {
        let dir = Dir::new("contract");
        let mut f = open(&dir, u64::MAX);
        let mut m = MemoryStore::new();
        let a = key(INDEX_PREFIX, b"a");
        let b = key(INDEX_PREFIX, b"b");
        let c = key(INDEX_PREFIX, b"c");
        let mm = key(MESSAGE_PREFIX, b"a");
        // Create if absent.
        assert_eq!(
            both(&mut f, &mut m, |s| s.put(&a, b"1", 100, 10)),
            Ok(PutOutcome::Created)
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.put(&a, b"2", 200, 10)),
            Ok(PutOutcome::Existed)
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.get(&a, 10)),
            Ok(Some(b"1".to_vec()))
        );
        // Expiry at the exact second.
        assert_eq!(
            both(&mut f, &mut m, |s| s.get(&a, 99)),
            Ok(Some(b"1".to_vec()))
        );
        assert_eq!(both(&mut f, &mut m, |s| s.get(&a, 100)), Ok(None));
        // An expired entry is replaced by a put.
        assert_eq!(
            both(&mut f, &mut m, |s| s.put(&a, b"3", 300, 100)),
            Ok(PutOutcome::Created)
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.get(&a, 100)),
            Ok(Some(b"3".to_vec()))
        );
        both(&mut f, &mut m, |s| s.put(&b, b"", 300, 0)).unwrap();
        both(&mut f, &mut m, |s| s.put(&c, b"", 50, 0)).unwrap();
        both(&mut f, &mut m, |s| s.put(&mm, b"", 300, 0)).unwrap();
        // Ordered list with prefix, start, limit and expiry.
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(
                INDEX_PREFIX,
                INDEX_PREFIX,
                10,
                60
            )),
            Ok(vec![a.clone(), b.clone()])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(
                INDEX_PREFIX,
                INDEX_PREFIX,
                10,
                0
            )),
            Ok(vec![a.clone(), b.clone(), c.clone()])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(INDEX_PREFIX, &a, 10, 0)),
            Ok(vec![b.clone(), c.clone()])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(INDEX_PREFIX, INDEX_PREFIX, 1, 0)),
            Ok(vec![a.clone()])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(
                &key(INDEX_PREFIX, b"b"),
                b"",
                10,
                0
            )),
            Ok(vec![b.clone()])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(MESSAGE_PREFIX, b"", 10, 0)),
            Ok(vec![mm.clone()])
        );
        // Idempotent delete.
        assert_eq!(both(&mut f, &mut m, |s| s.delete(&a)), Ok(()));
        assert_eq!(both(&mut f, &mut m, |s| s.delete(&a)), Ok(()));
        assert_eq!(
            both(&mut f, &mut m, |s| s.delete(&key(INDEX_PREFIX, b"zz"))),
            Ok(())
        );
        assert_eq!(both(&mut f, &mut m, |s| s.get(&a, 0)), Ok(None));
        // Keys this store does not hold.
        assert_eq!(f.put(b"x/1", b"", 1, 0), Err(StoreError));
        assert_eq!(f.put(&[b'i'; 200], b"", 1, 0), Err(StoreError));
    }

    fn chunk(group: u8, part: u64, index: u64) -> Vec<u8> {
        let mut k = CHUNK_PREFIX.to_vec();
        k.extend_from_slice(&[group; GROUP_LEN]);
        k.extend_from_slice(&part.to_be_bytes());
        k.extend_from_slice(&index.to_be_bytes());
        k
    }

    /// Chunk keys live in a directory per upload and list in key order,
    /// by upload prefix and across uploads, as the MemoryStore lists them.
    #[test]
    fn chunks_match_memory_store() {
        let dir = Dir::new("chunks");
        let mut f = open(&dir, u64::MAX);
        let mut m = MemoryStore::new();
        let big = vec![7u8; nightside_core::FULL];
        for (group, part, index) in [(2, 1, 0), (1, 1, 1), (1, 1, 0), (2, 3, 9), (1, 2, 0)] {
            assert_eq!(
                both(&mut f, &mut m, |s| s.put(
                    &chunk(group, part, index),
                    &big,
                    1_000,
                    0
                )),
                Ok(PutOutcome::Created)
            );
        }
        both(&mut f, &mut m, |s| s.put(&chunk(3, 1, 0), b"x", 50, 0)).unwrap();
        assert_eq!(
            both(&mut f, &mut m, |s| s.get(&chunk(1, 1, 1), 0)),
            Ok(Some(big.clone()))
        );
        let group1 = &chunk(1, 0, 0)[..2 + GROUP_LEN];
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(group1, group1, 10, 0)),
            Ok(vec![chunk(1, 1, 0), chunk(1, 1, 1), chunk(1, 2, 0)])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(group1, &chunk(1, 1, 0), 1, 0)),
            Ok(vec![chunk(1, 1, 1)])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(
                CHUNK_PREFIX,
                CHUNK_PREFIX,
                10,
                60
            )),
            Ok(vec![
                chunk(1, 1, 0),
                chunk(1, 1, 1),
                chunk(1, 2, 0),
                chunk(2, 1, 0),
                chunk(2, 3, 9)
            ])
        );
        assert_eq!(
            both(&mut f, &mut m, |s| s.list(
                CHUNK_PREFIX,
                &chunk(1, 2, 0),
                2,
                0
            )),
            Ok(vec![chunk(2, 1, 0), chunk(2, 3, 9)])
        );
        assert!(dir.0.join("c").join(hex(&[1; GROUP_LEN])).is_dir());
        // A key of another length under c/ is not one this store holds.
        assert_eq!(f.put(b"c/short", b"", 1, 0), Err(StoreError));
        // The sweep removes the expired chunk and its emptied directory.
        assert_eq!(f.sweep(60).unwrap(), 1);
        assert!(!dir.0.join("c").join(hex(&[3; GROUP_LEN])).exists());
        for (group, part, index) in [(1, 1, 0), (1, 1, 1), (1, 2, 0)] {
            f.delete(&chunk(group, part, index)).unwrap();
        }
        assert_eq!(f.sweep(60).unwrap(), 0);
        assert!(!dir.0.join("c").join(hex(&[1; GROUP_LEN])).exists());
        // A put after the sweep creates the directory again.
        f.put(&chunk(1, 1, 0), b"y", 1_000, 60).unwrap();
        assert_eq!(f.get(&chunk(1, 1, 0), 60), Ok(Some(b"y".to_vec())));
        // Reopening counts the bytes of every directory.
        let used = f.used();
        assert_eq!(open(&dir, u64::MAX).used(), used);
    }

    #[test]
    fn sweep_removes_bytes_and_counts() {
        let dir = Dir::new("sweep");
        let mut f = open(&dir, u64::MAX);
        let live = key(MESSAGE_PREFIX, &[1; 32]);
        let dead = key(MESSAGE_PREFIX, &[2; 32]);
        f.put(&live, &[7; 100], 1_000, 0).unwrap();
        f.put(&dead, &[9; 50], 500, 0).unwrap();
        assert_eq!(f.used(), 108 + 58);
        let dead_path = dir.0.join("m").join(hex(&[2; 32]));
        assert!(dead_path.exists());
        // The entry is absent from its expiry on, before any sweep.
        assert_eq!(f.get(&dead, 500), Ok(None));
        assert_eq!(f.sweep(499).unwrap(), 0);
        assert_eq!(f.sweep(500).unwrap(), 1);
        assert!(!dead_path.exists());
        assert_eq!(f.used(), 108);
        // A file too short to be an entry is removed too.
        fs::write(dir.0.join("i").join("00"), b"abc").unwrap();
        assert_eq!(f.sweep(0).unwrap(), 1);
        // Reopening counts the same bytes and removes leftover temp files.
        fs::write(dir.0.join("m").join(".tmp-1-1"), b"partial").unwrap();
        let again = open(&dir, u64::MAX);
        assert_eq!(again.used(), 108);
        assert!(!dir.0.join("m").join(".tmp-1-1").exists());
    }

    #[test]
    fn quota() {
        let dir = Dir::new("quota");
        let mut f = open(&dir, 100);
        assert_eq!(f.has_room(100), Ok(true));
        assert_eq!(f.has_room(101), Ok(false));
        f.put(&key(MESSAGE_PREFIX, b"a"), &[0; 42], 10, 0).unwrap();
        assert_eq!(f.used(), 50);
        assert_eq!(f.has_room(50), Ok(true));
        assert_eq!(f.has_room(51), Ok(false));
        f.delete(&key(MESSAGE_PREFIX, b"a")).unwrap();
        assert_eq!(f.has_room(100), Ok(true));
        let mut none = open(&Dir::new("quota-zero"), 0);
        assert_eq!(none.has_room(1), Ok(false));
    }

    #[test]
    fn racing_puts_create_once() {
        let dir = Dir::new("race");
        let store = open(&dir, u64::MAX);
        for round in 0u8..20 {
            let k = key(MESSAGE_PREFIX, &[round; 32]);
            let threads: Vec<_> = (0u8..8)
                .map(|t| {
                    let mut s = store.clone();
                    let k = k.clone();
                    std::thread::spawn(move || s.put(&k, &[t; 64], 1_000, 0))
                })
                .collect();
            let outcomes: Vec<_> = threads
                .into_iter()
                .map(|h| h.join().unwrap().unwrap())
                .collect();
            let created = outcomes
                .iter()
                .filter(|o| **o == PutOutcome::Created)
                .count();
            assert_eq!(created, 1, "round {round}: {outcomes:?}");
            // The value is one writer's, whole.
            let mut s = store.clone();
            let value = s.get(&k, 0).unwrap().unwrap();
            assert_eq!(value.len(), 64);
            assert!(value.iter().all(|b| *b == value[0]));
        }
        // No temporary file is left behind.
        let names: Vec<String> = fs::read_dir(dir.0.join("m"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 20);
        assert!(names.iter().all(|n| unhex(n).is_some()));
    }

    #[cfg(unix)]
    #[test]
    fn modes_names_and_times() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = Dir::new("modes");
        let mut f = open(&dir, u64::MAX);
        let now = 1_796_637_642;
        f.put(&key(INDEX_PREFIX, &[0xab; 40]), b"v", now + 10, now)
            .unwrap();
        let meta = fs::metadata(&dir.0).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        let i_dir = dir.0.join("i");
        assert_eq!(
            fs::metadata(&i_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = i_dir.join("ab".repeat(40));
        let meta = fs::metadata(&file).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let hour = (now - now % 3_600) as i64;
        assert_eq!(meta.mtime(), hour);
        assert_eq!(fs::metadata(&i_dir).unwrap().mtime(), hour);
        // A root that others can read is refused.
        let open_dir = Dir::new("open");
        fs::create_dir_all(&open_dir.0).unwrap();
        fs::set_permissions(&open_dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(FolderStore::open(&open_dir.0, 0).is_err());
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(hex(&[0, 0xff, 0x1a]), "00ff1a");
        assert_eq!(unhex("00ff1a"), Some(vec![0, 0xff, 0x1a]));
        assert_eq!(unhex("00FF"), None);
        assert_eq!(unhex("0"), None);
        assert_eq!(unhex(".tmp-1"), None);
        // Hex order is byte order.
        let mut names = vec![hex(&[0x10]), hex(&[0x0f]), hex(&[0xa0])];
        names.sort();
        assert_eq!(names, ["0f", "10", "a0"]);
    }
}
