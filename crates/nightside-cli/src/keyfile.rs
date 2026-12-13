// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The key file: the owner's private keys, in one plain file.
//!
//! The format, its decoder and its encoder are
//! `nightside_core::key_file`, which the owner WebAssembly build behind
//! `@starside-io/nightside` uses too, so the file has one decoder. This
//! module adds what needs the operating system: generating keys from OS
//! entropy, and reading and writing the file.
//!
//! The file is created with mode 0600 and never overwritten; a key file
//! that group or others can access is refused on unix. There is no
//! passphrase and no keychain. Secret buffers are wiped after use.

use std::fs::File;
use std::io::Read;
use std::ops::Deref;
use std::path::Path;

pub use nightside_core::key_file::{Device, KEY_FILE_VERSION, SuiteKey};
use nightside_core::{
    Error, Fingerprint, Kid, SuiteId, generate_key_pair, generate_owner_keys, key_file,
};
use zeroize::Zeroizing;

use crate::entropy::{entropy, public_bytes};
use crate::error::CliError;
use crate::files::{Mode, create_file};

/// The key file name inside the key directory.
pub const KEY_FILE_NAME: &str = "key.cbor";

/// The suites `init` generates a device key for, in descriptor order.
pub const LAUNCH_SUITES: [SuiteId; 2] = [SuiteId::MlKem1024P384, SuiteId::XWing];

/// The length of the kid `init` picks, in bytes.
pub const NEW_KID_LEN: usize = 8;

/// The largest key file read, in bytes. A real one is about 3 KiB.
const MAX_KEY_FILE_LEN: u64 = 1 << 20;

/// A decoded key file ([`key_file::KeyFile`]), with the CLI's errors.
#[derive(Debug)]
pub struct KeyFile(key_file::KeyFile);

impl Deref for KeyFile {
    type Target = key_file::KeyFile;

    fn deref(&self) -> &key_file::KeyFile {
        &self.0
    }
}

impl KeyFile {
    /// Generates owner keys and one device with a key pair for each
    /// launch suite and a random kid, all from OS entropy.
    pub fn generate() -> Result<Self, CliError> {
        let owner = generate_owner_keys(entropy()?).map_err(core("cannot generate owner keys"))?;
        let kid = Kid::new(&public_bytes::<NEW_KID_LEN>()?).map_err(core("cannot make a kid"))?;
        let mut keys = Vec::new();
        for suite in LAUNCH_SUITES {
            let pair = generate_key_pair(suite, entropy()?)
                .map_err(core("cannot generate a device key"))?;
            keys.push(SuiteKey {
                suite,
                private_key: pair.private_key,
                public_key: pair.public_key,
            });
        }
        key_file::KeyFile::new(owner.private, vec![Device { kid, keys }])
            .map(Self)
            .map_err(|e| CliError::failure(e.to_string()))
    }

    /// The owner fingerprint.
    pub fn fingerprint(&self) -> Result<Fingerprint, CliError> {
        self.0
            .fingerprint()
            .map_err(core("cannot compute the fingerprint"))
    }

    /// The deterministic CBOR of this key file. The buffer is wiped on
    /// drop.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError> {
        self.0.encode().map_err(core("cannot encode the key file"))
    }

    /// Strictly decodes a key file.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        key_file::KeyFile::decode(bytes)
            .map(Self)
            .map_err(|e| e.to_string())
    }

    /// Writes this key file to a new file at `path`, mode 0600 on unix.
    /// Never overwrites an existing file.
    pub fn create(&self, path: &Path) -> Result<(), CliError> {
        let bytes = self.encode()?;
        create_file(path, &bytes, Mode::Private)
    }

    /// Reads and decodes the key file at `path`. On unix, refuses a file
    /// that group or others can access.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let bytes = read_key_bytes(path)?;
        Self::decode(&bytes).map_err(|e| {
            CliError::failure(format!("{} is not a valid key file: {e}", path.display()))
        })
    }
}

/// Reads the key file bytes at `path` after the permission check, into a
/// buffer wiped on drop.
pub fn read_key_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let shown = path.display();
    let file =
        File::open(path).map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
    check_permissions(path, &meta)?;
    if meta.len() > MAX_KEY_FILE_LEN {
        return Err(CliError::failure(format!(
            "{shown} is too large to be a key file"
        )));
    }
    let capacity = usize::try_from(meta.len()).unwrap_or(0).saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(MAX_KEY_FILE_LEN)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
    Ok(buf)
}

/// Refuses a key file that group or others can read, write or execute.
#[cfg(unix)]
pub fn check_permissions(path: &Path, meta: &std::fs::Metadata) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(CliError::failure(format!(
            "key file {} has mode {mode:04o}, so group or others can access it; \
             run 'chmod 600 {}' and use it again",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// Permissions are not checked on this platform.
#[cfg(not(unix))]
pub fn check_permissions(_path: &Path, _meta: &std::fs::Metadata) -> Result<(), CliError> {
    Ok(())
}

/// Maps a core error to a failure with context.
fn core(context: &'static str) -> impl Fn(Error) -> CliError {
    move |e| CliError::failure(format!("{context}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Result<KeyFile, CliError> {
        KeyFile::generate()
    }

    #[test]
    fn round_trips() -> Result<(), CliError> {
        let file = sample()?;
        let bytes = file.encode()?;
        let back = KeyFile::decode(&bytes).map_err(CliError::failure)?;
        assert_eq!(*back.encode()?, *bytes);
        assert_eq!(back.owner_public(), file.owner_public());
        assert_eq!(back.devices().len(), 1);
        let device = &back.devices()[0];
        assert_eq!(device.kid.as_bytes().len(), NEW_KID_LEN);
        let suites: Vec<_> = device.keys.iter().map(|k| k.suite).collect();
        assert_eq!(suites, LAUNCH_SUITES);
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_and_truncation() -> Result<(), CliError> {
        let bytes = sample()?.encode()?;
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(KeyFile::decode(&longer).is_err());
        assert!(KeyFile::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(KeyFile::decode(&[]).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unknown_key_and_wrong_version() -> Result<(), CliError> {
        // {1: 2, 2: {...}, 3: [...]} with version 2: byte 2 is the version.
        let bytes = sample()?.encode()?;
        let mut wrong = bytes.to_vec();
        assert_eq!(&wrong[..3], &[0xa3, 0x01, 0x01]);
        wrong[2] = 0x02;
        assert!(KeyFile::decode(&wrong).is_err());
        // An extra key 4 (map of 4 entries, trailing 04 00).
        let mut extra = bytes.to_vec();
        extra[0] = 0xa4;
        extra.extend([0x04, 0x00]);
        assert!(KeyFile::decode(&extra).is_err());
        Ok(())
    }
}
