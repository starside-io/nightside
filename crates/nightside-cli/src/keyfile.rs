// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The key file: the owner's private keys, in one plain file.
//!
//! This is a CLI-private format, not a wire object, and not part of the
//! protocol. It is deterministic CBOR written and read with the core codec
//! (`nightside_core::cbor`), with the same strictness as every wire
//! object: unknown keys, missing keys and trailing bytes are rejected.
//!
//! ```text
//! key-file = {
//!   1 => 1,                                ; version of this format
//!   2 => { -19 => bstr .size 32,           ; owner Ed25519 seed
//!          -50 => bstr .size 32 },         ; owner ML-DSA-87 seed (xi)
//!   3 => [+ device],                       ; device (recipient) keys
//! }
//! device = {
//!   1 => bstr .size (1..16),               ; kid
//!   2 => { + suite-id => bstr .size 32 },  ; private KEM seed per suite
//!   3 => { + suite-id => bstr },           ; public key per suite
//! }
//! ```
//!
//! The owner public key is derived from the two seeds. Device public keys
//! are stored next to their private seeds, because `nightside-core` has no
//! call that derives a recipient public key from its private key. Kids are
//! unique, and keys 2 and 3 of a device hold the same suites.
//!
//! The file is created with mode 0600 and never overwritten; a key file
//! that group or others can access is refused on unix. There is no
//! passphrase and no keychain. Secret buffers are wiped after use.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use nightside_core::cbor::{self, Decoder};
use nightside_core::{
    Error, Fingerprint, Kid, OwnerKey, OwnerPrivateKey, PrivateKey, RecipientKey, SigAlg, SuiteId,
    generate_key_pair, generate_owner_keys, public_key_len,
};
use zeroize::Zeroizing;

use crate::entropy::{entropy, public_bytes};
use crate::error::CliError;
use crate::files::{Mode, create_file};

/// The version of the key file format this crate reads and writes.
pub const KEY_FILE_VERSION: u64 = 1;

/// The key file name inside the key directory.
pub const KEY_FILE_NAME: &str = "key.cbor";

/// The suites `init` generates a device key for, in descriptor order.
pub const LAUNCH_SUITES: [SuiteId; 2] = [SuiteId::MlKem1024P384, SuiteId::XWing];

/// The length of the kid `init` picks, in bytes.
pub const NEW_KID_LEN: usize = 8;

/// The largest key file read, in bytes. A real one is about 3 KiB.
const MAX_KEY_FILE_LEN: u64 = 1 << 20;

/// One device key for one suite.
#[derive(Debug)]
pub struct SuiteKey {
    /// The suite.
    pub suite: SuiteId,
    /// The private key, wiped on drop.
    pub private_key: PrivateKey,
    /// The public key, as published in a descriptor recipient's `keys`.
    pub public_key: Vec<u8>,
}

/// One device (a descriptor recipient): its kid and its keys.
#[derive(Debug)]
pub struct Device {
    /// The kid published in the descriptor.
    pub kid: Kid,
    /// One key per suite, in encoded suite order.
    pub keys: Vec<SuiteKey>,
}

impl Device {
    /// The key for `suite`, if this device has one.
    pub fn key(&self, suite: SuiteId) -> Option<&SuiteKey> {
        self.keys.iter().find(|k| k.suite == suite)
    }
}

/// A decoded key file.
#[derive(Debug)]
pub struct KeyFile {
    owner: OwnerPrivateKey,
    devices: Vec<Device>,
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
        let file = Self {
            owner: owner.private,
            devices: vec![Device { kid, keys }],
        };
        file.validate().map_err(CliError::failure)?;
        Ok(file)
    }

    /// The owner private key.
    pub fn owner(&self) -> &OwnerPrivateKey {
        &self.owner
    }

    /// The owner public key, derived from the seeds.
    pub fn owner_public(&self) -> OwnerKey {
        self.owner.public_key()
    }

    /// The owner fingerprint.
    pub fn fingerprint(&self) -> Result<Fingerprint, CliError> {
        Fingerprint::of(&self.owner_public()).map_err(core("cannot compute the fingerprint"))
    }

    /// The devices, in file order.
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// Every device key, in the form `nightside_core::open` takes.
    pub fn recipient_keys(&self) -> Vec<RecipientKey<'_>> {
        self.devices
            .iter()
            .flat_map(|d| {
                d.keys.iter().map(|k| RecipientKey {
                    kid: d.kid.clone(),
                    private_key: &k.private_key,
                })
            })
            .collect()
    }

    /// The deterministic CBOR of this key file. The buffer is wiped on
    /// drop.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError> {
        let bytes = cbor::encode(|e| {
            e.map(|m| {
                m.uint(1, KEY_FILE_VERSION)?;
                m.entry(2, |e| {
                    e.map(|m| {
                        m.bytes(SigAlg::Ed25519.to_wire(), self.owner.ed25519_bytes())?;
                        m.bytes(SigAlg::MlDsa87.to_wire(), self.owner.ml_dsa_87_bytes())
                    })
                })?;
                m.entry(3, |e| {
                    e.array(|e| {
                        for device in &self.devices {
                            e.map(|m| {
                                m.bytes(1, device.kid.as_bytes())?;
                                m.entry(2, |e| {
                                    e.map(|m| {
                                        for k in &device.keys {
                                            m.bytes(k.suite.into(), k.private_key.as_bytes())?;
                                        }
                                        Ok(())
                                    })
                                })?;
                                m.entry(3, |e| {
                                    e.map(|m| {
                                        for k in &device.keys {
                                            m.bytes(k.suite.into(), &k.public_key)?;
                                        }
                                        Ok(())
                                    })
                                })
                            })?;
                        }
                        Ok(())
                    })
                })
            })
        });
        bytes
            .map(Zeroizing::new)
            .map_err(core("cannot encode the key file"))
    }

    /// Strictly decodes a key file.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let raw = cbor::decode(bytes, read_key_file).map_err(|e| e.to_string())?;
        let mut devices = Vec::new();
        for (kid, private, public) in raw.devices {
            if private.len() != public.len()
                || private.iter().zip(&public).any(|(a, b)| a.suite() != b.0)
            {
                return Err("a device's private and public keys name different suites".into());
            }
            let keys = private
                .into_iter()
                .zip(public)
                .map(|(private_key, (suite, public_key))| SuiteKey {
                    suite,
                    private_key,
                    public_key,
                })
                .collect();
            devices.push(Device { kid, keys });
        }
        let file = Self {
            owner: raw.owner,
            devices,
        };
        file.validate()?;
        Ok(file)
    }

    /// The rules decoding and encoding share.
    fn validate(&self) -> Result<(), String> {
        if self.devices.is_empty() {
            return Err("no device keys".into());
        }
        for (i, device) in self.devices.iter().enumerate() {
            if self.devices.iter().skip(i + 1).any(|d| d.kid == device.kid) {
                return Err(Error::DuplicateKid.to_string());
            }
            if device.keys.is_empty() {
                return Err(Error::Empty.to_string());
            }
            if device
                .keys
                .iter()
                .any(|k| k.public_key.len() != public_key_len(k.suite))
            {
                return Err(Error::InvalidLength.to_string());
            }
        }
        Ok(())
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

type RawDevice = (Kid, Vec<PrivateKey>, Vec<(SuiteId, Vec<u8>)>);

struct RawKeyFile {
    owner: OwnerPrivateKey,
    devices: Vec<RawDevice>,
}

fn read_key_file(d: &mut Decoder<'_>) -> Result<RawKeyFile, Error> {
    d.map(|m| {
        if m.required(1, |d| d.uint())? != KEY_FILE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let owner = m.required(2, |d| {
            d.map(|m| {
                let ed25519 = m.required(SigAlg::Ed25519.to_wire(), |d| d.bytes())?;
                let ml_dsa_87 = m.required(SigAlg::MlDsa87.to_wire(), |d| d.bytes())?;
                OwnerPrivateKey::from_bytes(ed25519, ml_dsa_87)
            })
        })?;
        let devices = m.required(3, |d| d.array_of(read_device))?;
        Ok(RawKeyFile { owner, devices })
    })
}

fn read_device(d: &mut Decoder<'_>) -> Result<RawDevice, Error> {
    d.map(|m| {
        let kid = m.required(1, |d| Kid::new(d.bytes()?))?;
        let private = m.required(2, |d| {
            d.map(|m| {
                let mut keys = Vec::new();
                while let Some(key) = m.next_entry(|key, d| {
                    PrivateKey::from_bytes(SuiteId::try_from(key)?, d.bytes()?)
                })? {
                    keys.push(key);
                }
                Ok(keys)
            })
        })?;
        let public = m.required(3, |d| {
            d.map(|m| {
                let mut keys = Vec::new();
                while let Some(key) =
                    m.next_entry(|key, d| Ok((SuiteId::try_from(key)?, d.bytes()?.to_vec())))?
                {
                    keys.push(key);
                }
                Ok(keys)
            })
        })?;
        Ok((kid, private, public))
    })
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
