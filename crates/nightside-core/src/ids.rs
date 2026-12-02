// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The id registries of wire version 1, from the "Shared types and
//! registries" section of the wire schema.
//!
//! Each id converts to and from its wire integer, prints the name
//! `nightside inspect` shows, and encodes and decodes through the codec.
//! An integer that names no entry is [`Error::UnknownId`], never a
//! catch-all variant. Each id also converts to and from `i64` for use as a
//! map key.

use core::fmt;

use crate::cbor::{Decoder, Encoder};
use crate::error::Error;

/// The wire version this crate reads and writes.
pub const WIRE_VERSION: u64 = 1;

/// Suite names reserved for FrodoKEM and HQC. They have no codepoint until
/// the IANA HPKE KEM registry assigns one, and no code path.
pub const RESERVED_SUITE_NAMES: [&str; 2] = ["frodokem976", "hqc"];

macro_rules! uint_registry {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $value:literal => $text:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
        }

        impl $name {
            /// Every entry in this registry.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The unsigned integer this id has on the wire.
            pub const fn to_wire(self) -> u64 {
                match self {
                    $(Self::$variant => $value,)+
                }
            }

            /// Looks up an id by its wire integer.
            pub const fn from_wire(value: u64) -> Result<Self, Error> {
                match value {
                    $($value => Ok(Self::$variant),)+
                    _ => Err(Error::UnknownId),
                }
            }

            /// The name `nightside inspect` prints.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            /// Writes this id as an unsigned integer.
            pub fn encode(self, encoder: &mut Encoder) {
                encoder.uint(self.to_wire());
            }

            /// Reads this id from an unsigned integer.
            pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
                Self::from_wire(decoder.uint()?)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name())
            }
        }

        impl From<$name> for i64 {
            fn from(id: $name) -> i64 {
                match id {
                    $($name::$variant => $value,)+
                }
            }
        }

        impl TryFrom<i64> for $name {
            type Error = Error;

            fn try_from(key: i64) -> Result<Self, Error> {
                let value = u64::try_from(key).map_err(|_| Error::UnknownId)?;
                Self::from_wire(value)
            }
        }
    };
}

uint_registry! {
    /// An HPKE KEM id naming a suite (IANA HPKE KEM Identifiers).
    SuiteId {
        /// HPKE KEM MLKEM1024-P384.
        MlKem1024P384 = 0x0051 => "mlkem1024-p384",
        /// HPKE KEM X-Wing.
        XWing = 0x647a => "xwing",
    }
}

uint_registry! {
    /// A profile id, from the profile table.
    ProfileId {
        /// The `tip` profile.
        Tip = 1 => "tip",
        /// The `secret` profile.
        Secret = 2 => "secret",
        /// The `contact` profile.
        Contact = 3 => "contact",
        /// The `file` profile.
        File = 4 => "file",
        /// The `report` profile.
        Report = 5 => "report",
        /// The `hook` profile.
        Hook = 6 => "hook",
        /// The `agent` profile.
        Agent = 7 => "agent",
    }
}

uint_registry! {
    /// The kind of a part in the manifest.
    PartKind {
        /// Text.
        Text = 1 => "text",
        /// JSON.
        Json = 2 => "json",
        /// A file.
        File = 3 => "file",
        /// A secret.
        Secret = 4 => "secret",
        /// A reference.
        Ref = 5 => "ref",
    }
}

uint_registry! {
    /// The kind of a carrier in the descriptor.
    CarrierKind {
        /// HTTP.
        Http = 1 => "http",
        /// Onion service.
        Onion = 2 => "onion",
        /// DNS.
        Dns = 3 => "dns",
        /// Relay.
        Relay = 4 => "relay",
    }
}

uint_registry! {
    /// The kind of gate in a header.
    GateKind {
        /// Proof of work.
        Pow = 1 => "pow",
        /// Invite token.
        Invite = 2 => "invite",
    }
}

uint_registry! {
    /// How a message was sealed, when not by the sender. Absent on the
    /// wire means sealed by the sender.
    SealingMode {
        /// Sealed by the drop on arrival.
        Edge = 1 => "edge",
    }
}

/// A signature algorithm, by its COSE algorithm value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigAlg {
    /// COSE Ed25519, -19.
    Ed25519,
    /// COSE ML-DSA-87, -50.
    MlDsa87,
}

impl SigAlg {
    /// Every entry in this registry.
    pub const ALL: &'static [Self] = &[Self::Ed25519, Self::MlDsa87];

    /// The COSE algorithm value this id has on the wire.
    pub const fn to_wire(self) -> i64 {
        match self {
            Self::Ed25519 => -19,
            Self::MlDsa87 => -50,
        }
    }

    /// Looks up an id by its COSE algorithm value.
    pub const fn from_wire(value: i64) -> Result<Self, Error> {
        match value {
            -19 => Ok(Self::Ed25519),
            -50 => Ok(Self::MlDsa87),
            _ => Err(Error::UnknownId),
        }
    }

    /// The name `nightside inspect` prints.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa87 => "mldsa87",
        }
    }

    /// Writes this id as an integer.
    pub fn encode(self, encoder: &mut Encoder) {
        encoder.int(self.to_wire());
    }

    /// Reads this id from an integer.
    pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        Self::from_wire(decoder.int()?)
    }
}

impl fmt::Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl From<SigAlg> for i64 {
    fn from(id: SigAlg) -> i64 {
        id.to_wire()
    }
}

impl TryFrom<i64> for SigAlg {
    type Error = Error;

    fn try_from(key: i64) -> Result<Self, Error> {
        Self::from_wire(key)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::cbor::{decode, encode};

    fn round_trip_uint<T: Copy + PartialEq + core::fmt::Debug + core::fmt::Display>(
        all: &[T],
        to_wire: fn(T) -> u64,
        from_wire: fn(u64) -> Result<T, Error>,
        name: fn(T) -> &'static str,
        enc: fn(T, &mut Encoder),
        dec: fn(&mut Decoder<'_>) -> Result<T, Error>,
    ) {
        for &id in all {
            assert_eq!(from_wire(to_wire(id)), Ok(id));
            assert_eq!(id.to_string(), name(id));
            let bytes = encode(|e| {
                enc(id, e);
                Ok(())
            })
            .unwrap();
            let expected = encode(|e| {
                e.uint(to_wire(id));
                Ok(())
            })
            .unwrap();
            assert_eq!(bytes, expected);
            assert_eq!(decode(&bytes, dec), Ok(id));
        }
    }

    #[test]
    fn suite_id() {
        round_trip_uint(
            SuiteId::ALL,
            SuiteId::to_wire,
            SuiteId::from_wire,
            SuiteId::name,
            SuiteId::encode,
            SuiteId::decode,
        );
        assert_eq!(SuiteId::MlKem1024P384.to_wire(), 0x0051);
        assert_eq!(SuiteId::XWing.to_wire(), 0x647a);
        assert_eq!(SuiteId::MlKem1024P384.name(), "mlkem1024-p384");
        assert_eq!(SuiteId::XWing.name(), "xwing");
        let enc = |id: SuiteId| {
            encode(|e| {
                id.encode(e);
                Ok(())
            })
            .unwrap()
        };
        assert_eq!(enc(SuiteId::MlKem1024P384), vec![0x18, 0x51]);
        assert_eq!(enc(SuiteId::XWing), vec![0x19, 0x64, 0x7a]);
        assert_eq!(SuiteId::ALL.len(), 2);
        for unknown in [0u64, 0x0010, 0x0050, 0x0052, 0x647b] {
            assert_eq!(SuiteId::from_wire(unknown), Err(Error::UnknownId));
        }
        assert_eq!(
            decode(&[0x18, 0x50], SuiteId::decode),
            Err(Error::UnknownId)
        );
        assert_eq!(RESERVED_SUITE_NAMES, ["frodokem976", "hqc"]);
        for reserved in RESERVED_SUITE_NAMES {
            assert!(SuiteId::ALL.iter().all(|s| s.name() != reserved));
        }
    }

    #[test]
    fn sig_alg() {
        for &id in SigAlg::ALL {
            assert_eq!(SigAlg::from_wire(id.to_wire()), Ok(id));
            assert_eq!(SigAlg::try_from(i64::from(id)), Ok(id));
            assert_eq!(id.to_string(), id.name());
            let bytes = encode(|e| {
                id.encode(e);
                Ok(())
            })
            .unwrap();
            assert_eq!(decode(&bytes, SigAlg::decode), Ok(id));
        }
        assert_eq!(SigAlg::Ed25519.to_wire(), -19);
        assert_eq!(SigAlg::MlDsa87.to_wire(), -50);
        assert_eq!(SigAlg::Ed25519.name(), "ed25519");
        assert_eq!(SigAlg::MlDsa87.name(), "mldsa87");
        let enc = |id: SigAlg| {
            encode(|e| {
                id.encode(e);
                Ok(())
            })
            .unwrap()
        };
        assert_eq!(enc(SigAlg::Ed25519), vec![0x32]);
        assert_eq!(enc(SigAlg::MlDsa87), vec![0x38, 0x31]);
        assert_eq!(SigAlg::ALL.len(), 2);
        for unknown in [-7i64, -8, -48, -49, -51, 0, 19] {
            assert_eq!(SigAlg::from_wire(unknown), Err(Error::UnknownId));
        }
        // -7 (ES256) is a real COSE value but not in this registry.
        assert_eq!(decode(&[0x26], SigAlg::decode), Err(Error::UnknownId));
    }

    #[test]
    fn profile_id() {
        round_trip_uint(
            ProfileId::ALL,
            ProfileId::to_wire,
            ProfileId::from_wire,
            ProfileId::name,
            ProfileId::encode,
            ProfileId::decode,
        );
        let names: Vec<_> = ProfileId::ALL
            .iter()
            .map(|p| (p.to_wire(), p.name()))
            .collect();
        assert_eq!(
            names,
            vec![
                (1, "tip"),
                (2, "secret"),
                (3, "contact"),
                (4, "file"),
                (5, "report"),
                (6, "hook"),
                (7, "agent"),
            ]
        );
        assert_eq!(ProfileId::from_wire(0), Err(Error::UnknownId));
        assert_eq!(ProfileId::from_wire(8), Err(Error::UnknownId));
        assert_eq!(decode(&[0x08], ProfileId::decode), Err(Error::UnknownId));
    }

    #[test]
    fn part_kind() {
        round_trip_uint(
            PartKind::ALL,
            PartKind::to_wire,
            PartKind::from_wire,
            PartKind::name,
            PartKind::encode,
            PartKind::decode,
        );
        let names: Vec<_> = PartKind::ALL
            .iter()
            .map(|p| (p.to_wire(), p.name()))
            .collect();
        assert_eq!(
            names,
            vec![
                (1, "text"),
                (2, "json"),
                (3, "file"),
                (4, "secret"),
                (5, "ref")
            ]
        );
        assert_eq!(PartKind::from_wire(0), Err(Error::UnknownId));
        assert_eq!(PartKind::from_wire(6), Err(Error::UnknownId));
        assert_eq!(decode(&[0x06], PartKind::decode), Err(Error::UnknownId));
    }

    #[test]
    fn carrier_kind() {
        round_trip_uint(
            CarrierKind::ALL,
            CarrierKind::to_wire,
            CarrierKind::from_wire,
            CarrierKind::name,
            CarrierKind::encode,
            CarrierKind::decode,
        );
        let names: Vec<_> = CarrierKind::ALL
            .iter()
            .map(|p| (p.to_wire(), p.name()))
            .collect();
        assert_eq!(
            names,
            vec![(1, "http"), (2, "onion"), (3, "dns"), (4, "relay")]
        );
        assert_eq!(CarrierKind::from_wire(0), Err(Error::UnknownId));
        assert_eq!(CarrierKind::from_wire(5), Err(Error::UnknownId));
        assert_eq!(decode(&[0x05], CarrierKind::decode), Err(Error::UnknownId));
    }

    #[test]
    fn gate_kind() {
        round_trip_uint(
            GateKind::ALL,
            GateKind::to_wire,
            GateKind::from_wire,
            GateKind::name,
            GateKind::encode,
            GateKind::decode,
        );
        let names: Vec<_> = GateKind::ALL
            .iter()
            .map(|p| (p.to_wire(), p.name()))
            .collect();
        assert_eq!(names, vec![(1, "pow"), (2, "invite")]);
        assert_eq!(GateKind::from_wire(0), Err(Error::UnknownId));
        assert_eq!(GateKind::from_wire(3), Err(Error::UnknownId));
        assert_eq!(decode(&[0x03], GateKind::decode), Err(Error::UnknownId));
    }

    #[test]
    fn sealing_mode() {
        round_trip_uint(
            SealingMode::ALL,
            SealingMode::to_wire,
            SealingMode::from_wire,
            SealingMode::name,
            SealingMode::encode,
            SealingMode::decode,
        );
        assert_eq!(SealingMode::ALL, &[SealingMode::Edge]);
        assert_eq!(SealingMode::Edge.to_wire(), 1);
        assert_eq!(SealingMode::Edge.name(), "edge");
        assert_eq!(SealingMode::from_wire(0), Err(Error::UnknownId));
        assert_eq!(SealingMode::from_wire(2), Err(Error::UnknownId));
        assert_eq!(decode(&[0x02], SealingMode::decode), Err(Error::UnknownId));
    }

    #[test]
    fn wire_version() {
        assert_eq!(WIRE_VERSION, 1);
    }

    #[test]
    fn map_key_conversions() {
        for &id in SuiteId::ALL {
            assert_eq!(SuiteId::try_from(i64::from(id)), Ok(id));
        }
        for &id in ProfileId::ALL {
            assert_eq!(ProfileId::try_from(i64::from(id)), Ok(id));
        }
        assert_eq!(SuiteId::try_from(-1), Err(Error::UnknownId));
        assert_eq!(ProfileId::try_from(-1), Err(Error::UnknownId));
        assert_eq!(SigAlg::try_from(1), Err(Error::UnknownId));
    }

    #[test]
    fn wrong_wire_type() {
        // A suite id is an unsigned integer; a negative one is a type error.
        assert_eq!(decode(&[0x20], SuiteId::decode), Err(Error::UnexpectedType));
        // A text string is not a signature algorithm.
        assert_eq!(decode(&[0x60], SigAlg::decode), Err(Error::UnexpectedType));
    }
}
