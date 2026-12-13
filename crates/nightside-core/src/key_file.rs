// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The key file of `nightside init`: the owner's private keys, as bytes.
//!
//! This is the CLI's key file format, not a wire object and not part of
//! the protocol. It lives here, with no I/O, so that every reader of the
//! file (the CLI, and the owner WebAssembly build behind
//! `@starside-io/nightside`) uses this one decoder (spec/plugins.md, P8,
//! decision 29). Reading the file, and refusing one that group or others
//! can access, is the caller's.
//!
//! It is deterministic CBOR written and read with the core codec
//! ([`crate::cbor`]), with the same strictness as every wire object:
//! unknown keys, missing keys and trailing bytes are rejected.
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
//! are stored next to their private seeds, because this crate has no call
//! that derives a recipient public key from its private key. Kids are
//! unique, and keys 2 and 3 of a device hold the same suites. Every
//! private key is wiped on drop, and so is the encoded form.

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::cbor::{self, Decoder};
use crate::descriptor::OwnerKey;
use crate::error::Error;
use crate::fingerprint::Fingerprint;
use crate::ids::{SigAlg, SuiteId};
use crate::opening::RecipientKey;
use crate::owner_key::OwnerPrivateKey;
use crate::recipient_key::PrivateKey;
use crate::types::Kid;
use crate::wrap::public_key_len;

/// The version of the key file format this module reads and writes.
pub const KEY_FILE_VERSION: u64 = 1;

/// Why a key file does not decode, or cannot be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFileError {
    /// The bytes break the format, or a rule shared with the wire
    /// ([`Error::DuplicateKid`], [`Error::Empty`],
    /// [`Error::InvalidLength`], [`Error::UnsupportedVersion`] for a
    /// version other than [`KEY_FILE_VERSION`]).
    Format(Error),
    /// A device's private and public keys name different suites.
    SuiteMismatch,
    /// The file holds no device.
    NoDevices,
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(e) => e.fmt(f),
            Self::SuiteMismatch => {
                f.write_str("a device's private and public keys name different suites")
            }
            Self::NoDevices => f.write_str("no device keys"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for KeyFileError {}

impl From<Error> for KeyFileError {
    fn from(e: Error) -> Self {
        Self::Format(e)
    }
}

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

/// A decoded key file. Its private keys are wiped on drop.
#[derive(Debug)]
pub struct KeyFile {
    owner: OwnerPrivateKey,
    devices: Vec<Device>,
}

impl KeyFile {
    /// A key file of these keys, checked as [`KeyFile::decode`] checks a
    /// decoded one.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::NoDevices`], or [`KeyFileError::Format`] with
    /// [`Error::DuplicateKid`], [`Error::Empty`] (a device without keys)
    /// or [`Error::InvalidLength`] (a public key of the wrong length for
    /// its suite).
    pub fn new(owner: OwnerPrivateKey, devices: Vec<Device>) -> Result<Self, KeyFileError> {
        let file = Self { owner, devices };
        file.validate()?;
        Ok(file)
    }

    /// The owner private key.
    pub const fn owner(&self) -> &OwnerPrivateKey {
        &self.owner
    }

    /// The owner public key, derived from the seeds.
    pub fn owner_public(&self) -> OwnerKey {
        self.owner.public_key()
    }

    /// The owner fingerprint.
    ///
    /// # Errors
    ///
    /// As [`Fingerprint::of`].
    pub fn fingerprint(&self) -> Result<Fingerprint, Error> {
        Fingerprint::of(&self.owner_public())
    }

    /// The devices, in file order.
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// Every device key, in the form [`crate::open`] takes.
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
    ///
    /// # Errors
    ///
    /// An encoder error.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        cbor::encode(|e| {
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
        })
        .map(Zeroizing::new)
    }

    /// Strictly decodes a key file.
    ///
    /// # Errors
    ///
    /// A [`KeyFileError`] for bytes that are not a key file of version
    /// [`KEY_FILE_VERSION`] as the module documentation gives it.
    pub fn decode(bytes: &[u8]) -> Result<Self, KeyFileError> {
        let raw = cbor::decode(bytes, read_key_file)?;
        let mut devices = Vec::new();
        for (kid, private, public) in raw.devices {
            if private.len() != public.len()
                || private.iter().zip(&public).any(|(a, b)| a.suite() != b.0)
            {
                return Err(KeyFileError::SuiteMismatch);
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
        Self::new(raw.owner, devices)
    }

    /// The rules decoding and making share.
    fn validate(&self) -> Result<(), KeyFileError> {
        if self.devices.is_empty() {
            return Err(KeyFileError::NoDevices);
        }
        for (i, device) in self.devices.iter().enumerate() {
            if self.devices.iter().skip(i + 1).any(|d| d.kid == device.kid) {
                return Err(Error::DuplicateKid.into());
            }
            if device.keys.is_empty() {
                return Err(Error::Empty.into());
            }
            if device
                .keys
                .iter()
                .any(|k| k.public_key.len() != public_key_len(k.suite))
            {
                return Err(Error::InvalidLength.into());
            }
        }
        Ok(())
    }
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
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;
    use crate::recipient_key::generate_key_pair;
    use crate::secret::Entropy;
    use crate::{generate_owner_keys, owner_key::OwnerKeyPair};

    const SUITES: [SuiteId; 2] = [SuiteId::MlKem1024P384, SuiteId::XWing];

    fn sample() -> KeyFile {
        let OwnerKeyPair { private, .. } = generate_owner_keys(Entropy::new([1; 32])).unwrap();
        let keys = SUITES
            .iter()
            .zip([2u8, 3])
            .map(|(&suite, seed)| {
                let pair = generate_key_pair(suite, Entropy::new([seed; 32])).unwrap();
                SuiteKey {
                    suite,
                    private_key: pair.private_key,
                    public_key: pair.public_key,
                }
            })
            .collect();
        let kid = Kid::new(&[9; 8]).unwrap();
        KeyFile::new(private, vec![Device { kid, keys }]).unwrap()
    }

    #[test]
    fn round_trips() {
        let file = sample();
        let bytes = file.encode().unwrap();
        let back = KeyFile::decode(&bytes).unwrap();
        assert_eq!(*back.encode().unwrap(), *bytes);
        assert_eq!(back.owner_public(), file.owner_public());
        assert_eq!(back.fingerprint().unwrap(), file.fingerprint().unwrap());
        assert_eq!(back.devices().len(), 1);
        let suites: Vec<_> = back.devices()[0].keys.iter().map(|k| k.suite).collect();
        assert_eq!(suites, SUITES);
        assert_eq!(back.recipient_keys().len(), 2);
        assert!(back.devices()[0].key(SuiteId::XWing).is_some());
    }

    #[test]
    fn rejects_trailing_bytes_and_truncation() {
        let bytes = sample().encode().unwrap();
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(
            KeyFile::decode(&longer).unwrap_err(),
            KeyFileError::Format(Error::TrailingBytes)
        );
        assert!(KeyFile::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(KeyFile::decode(&[]).is_err());
    }

    #[test]
    fn rejects_unknown_key_and_wrong_version() {
        // {1: 2, 2: {...}, 3: [...]} with version 2: byte 2 is the version.
        let bytes = sample().encode().unwrap();
        let mut wrong = bytes.to_vec();
        assert_eq!(&wrong[..3], &[0xa3, 0x01, 0x01]);
        wrong[2] = 0x02;
        assert_eq!(
            KeyFile::decode(&wrong).unwrap_err(),
            KeyFileError::Format(Error::UnsupportedVersion)
        );
        // An extra key 4 (map of 4 entries, trailing 04 00).
        let mut extra = bytes.to_vec();
        extra[0] = 0xa4;
        extra.extend([0x04, 0x00]);
        assert!(KeyFile::decode(&extra).is_err());
    }

    #[test]
    fn new_checks_what_decode_checks() {
        let owner = || OwnerPrivateKey::from_bytes(&[1; 32], &[2; 32]).unwrap();
        assert_eq!(
            KeyFile::new(owner(), Vec::new()).unwrap_err(),
            KeyFileError::NoDevices
        );
        let kid = Kid::new(&[1]).unwrap();
        let empty = Device {
            kid,
            keys: Vec::new(),
        };
        assert_eq!(
            KeyFile::new(owner(), vec![empty]).unwrap_err(),
            KeyFileError::Format(Error::Empty)
        );
        assert_eq!(
            KeyFileError::SuiteMismatch.to_string(),
            "a device's private and public keys name different suites"
        );
        assert_eq!(KeyFileError::NoDevices.to_string(), "no device keys");
        assert_eq!(
            KeyFileError::Format(Error::DuplicateKid).to_string(),
            "duplicate kid"
        );
    }
}
