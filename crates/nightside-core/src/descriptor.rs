// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The descriptor, from the "Descriptor" section of the wire schema, and
//! its signed bytes, from "Owner key, signature and fingerprint", "Shape".
//!
//! This module encodes and decodes; decoding checks no signature and no
//! key length. Signing (`UnsignedDescriptor::sign`, under `open`),
//! verifying (`Descriptor::verify`) and the owner fingerprint
//! (`Descriptor::fingerprint`), both under `seal` or `open`, are thin
//! calls into `crate::owner_key`, `crate::signature` and
//! `crate::fingerprint`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::cbor::{self, Decoder, Encoder, MapDecoder, MapEncoder};
use crate::error::Error;
use crate::ids::{CarrierKind, ProfileId, SigAlg, SuiteId};
use crate::types::{
    IdMap, Kid, Sha256, check_non_empty, check_unique_kids, check_version, read_byte_vec,
    read_id_map, read_string, read_version, write_bytes_map, write_id_map, write_opt_uint,
    write_text_array,
};

/// The context string in front of the unsigned descriptor in
/// `descriptor-to-sign`.
pub const DESCRIPTOR_CONTEXT: &str = "nightside descriptor";

/// The algorithms `owner` holds at launch, in encoded order: exactly -19
/// (Ed25519) and -50 (ML-DSA-87), from the first "Shape" bullet.
pub const LAUNCH_SIG_ALGS: [SigAlg; 2] = [SigAlg::Ed25519, SigAlg::MlDsa87];

/// `owner-key = { + sig-alg => bstr }`: one public key per algorithm.
///
/// Decoding does not check key lengths. `Descriptor::verify` and
/// `Fingerprint::of` (under `seal` or `open`) do: 32 bytes for -19 and
/// 2,592 bytes for -50.
pub type OwnerKey = IdMap<SigAlg, Vec<u8>>;

/// `owner-sig = { + sig-alg => bstr }`: one signature per algorithm.
///
/// Decoding does not check signature lengths. `Descriptor::verify`
/// (under `seal` or `open`) does: 64 bytes for -19 and 4,627 bytes for
/// -50.
pub type OwnerSig = IdMap<SigAlg, Vec<u8>>;

/// `profiles = { + profile-id => profile-rules }`.
pub type Profiles = IdMap<ProfileId, ProfileRules>;

/// The `recipient` rule: one device and its public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// Key 1, `kid`: the recipient key id (decision 12).
    pub kid: Kid,
    /// Key 2, `keys`: `{ + suite-id => bstr }`, one public key per suite
    /// (decision 13). Key lengths are checked in Phase 3.
    pub keys: IdMap<SuiteId, Vec<u8>>,
}

impl Recipient {
    fn validate(&self) -> Result<(), Error> {
        check_non_empty(self.keys.len())
    }

    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        self.validate()?;
        e.map(|m| {
            m.entry(1, |e| self.kid.write(e))?;
            m.entry(2, |e| write_bytes_map(e, &self.keys))
        })
    }

    fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        let recipient = d.map(|m| {
            let kid = m.required(1, Kid::read)?;
            let keys = m.required(2, |d| read_id_map(d, read_byte_vec))?;
            Ok(Self { kid, keys })
        })?;
        recipient.validate()?;
        Ok(recipient)
    }
}

/// The `carrier` rule: where to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carrier {
    /// Key 1, `kind`.
    pub kind: CarrierKind,
    /// Key 2, `addrs`: `[+ tstr]`, URLs, or the zone for dns. The text is
    /// not validated here.
    pub addrs: Vec<String>,
    /// Key 3, `max`, optional: largest message this carrier takes, bytes.
    pub max: Option<u64>,
}

impl Carrier {
    fn validate(&self) -> Result<(), Error> {
        check_non_empty(self.addrs.len())
    }

    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        self.validate()?;
        e.map(|m| {
            m.entry(1, |e| {
                self.kind.encode(e);
                Ok(())
            })?;
            m.entry(2, |e| write_text_array(e, &self.addrs))?;
            write_opt_uint(m, 3, self.max)
        })
    }

    fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        let carrier = d.map(|m| {
            let kind = m.required(1, CarrierKind::decode)?;
            let addrs = m.required(2, |d| d.array_of(read_string))?;
            let max = m.optional(3, |d| d.uint())?;
            Ok(Self { kind, addrs, max })
        })?;
        carrier.validate()?;
        Ok(carrier)
    }
}

/// The `limits` rule: size limits in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Key 1, `compact`: largest compact envelope, bytes.
    pub compact: u64,
    /// Key 2, `message`: largest message, bytes.
    pub message: u64,
}

impl Limits {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            m.uint(1, self.compact)?;
            m.uint(2, self.message)
        })
    }

    fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let compact = m.required(1, |d| d.uint())?;
            let message = m.required(2, |d| d.uint())?;
            Ok(Self { compact, message })
        })
    }
}

/// The `profile-rules` rule: per-profile overrides (decision 17).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProfileRules {
    /// Key 1, `ttl`, optional: seconds, overrides the profile table.
    pub ttl: Option<u64>,
    /// Key 2, `archive`: `? 2 => true`. `true` encodes the key with the
    /// value `true`; `false` leaves it absent. `false` never goes on the
    /// wire, and a decoder rejects it. Only the `tip` entry may set it: a
    /// descriptor with `archive` on any other profile fails to decode,
    /// encode or sign with [`Error::ArchiveNotAllowed`].
    pub archive: bool,
}

impl ProfileRules {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            write_opt_uint(m, 1, self.ttl)?;
            if self.archive {
                m.entry(2, |e| {
                    e.simple_true();
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let ttl = m.optional(1, |d| d.uint())?;
            let archive = m.optional(2, |d| d.simple_true())?.is_some();
            Ok(Self { ttl, archive })
        })
    }
}

/// The `unsigned-descriptor` rule: the descriptor without key 10. The
/// owner builds this, takes [`UnsignedDescriptor::signing_bytes`], signs
/// them, and attaches the signatures with [`UnsignedDescriptor::with_sig`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedDescriptor {
    /// Key 1, `v`: wire version, must be 1.
    pub v: u64,
    /// Key 2, `owner`: owner signing keys, exactly -19 and -50 at launch.
    pub owner: OwnerKey,
    /// Key 3, `suites`: `[+ suite-id]`, in the owner's order of preference.
    pub suites: Vec<SuiteId>,
    /// Key 4, `recipients`: `[+ recipient]`. No two recipients share a
    /// kid (spec/sealing.md, S13).
    pub recipients: Vec<Recipient>,
    /// Key 5, `carriers`: `[+ carrier]`.
    pub carriers: Vec<Carrier>,
    /// Key 6, `limits`.
    pub limits: Limits,
    /// Key 7, `accepts`: `[+ msg-type]`. The text is not validated here.
    pub accepts: Vec<String>,
    /// Key 8, `profiles`: `{ + profile-id => profile-rules }`.
    pub profiles: Profiles,
    /// Key 9, `form`, optional: hash of the form bundle the drop serves.
    pub form: Option<Sha256>,
}

/// The `descriptor` rule: the unsigned descriptor plus key 10, `sig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// Key 1, `v`: wire version, must be 1.
    pub v: u64,
    /// Key 2, `owner`: owner signing keys, exactly -19 and -50 at launch.
    pub owner: OwnerKey,
    /// Key 3, `suites`: `[+ suite-id]`, in the owner's order of preference.
    pub suites: Vec<SuiteId>,
    /// Key 4, `recipients`: `[+ recipient]`. No two recipients share a
    /// kid (spec/sealing.md, S13).
    pub recipients: Vec<Recipient>,
    /// Key 5, `carriers`: `[+ carrier]`.
    pub carriers: Vec<Carrier>,
    /// Key 6, `limits`.
    pub limits: Limits,
    /// Key 7, `accepts`: `[+ msg-type]`. The text is not validated here.
    pub accepts: Vec<String>,
    /// Key 8, `profiles`: `{ + profile-id => profile-rules }`.
    pub profiles: Profiles,
    /// Key 9, `form`, optional: hash of the form bundle the drop serves.
    pub form: Option<Sha256>,
    /// Key 10, `sig`: owner signatures, with exactly the algorithm ids of
    /// `owner`. Not verified here.
    pub sig: OwnerSig,
}

/// Borrowed view of the `descriptor-body` group, shared by both forms.
struct Body<'s> {
    v: u64,
    owner: &'s OwnerKey,
    suites: &'s [SuiteId],
    recipients: &'s [Recipient],
    carriers: &'s [Carrier],
    limits: &'s Limits,
    accepts: &'s [String],
    profiles: &'s Profiles,
    form: Option<&'s Sha256>,
}

impl Body<'_> {
    /// The descriptor-body rules the schema states.
    fn validate(&self) -> Result<(), Error> {
        check_version(self.v)?;
        check_non_empty(self.owner.len())?;
        if !self.owner.keys().eq(LAUNCH_SIG_ALGS) {
            return Err(Error::AlgorithmSet);
        }
        check_non_empty(self.suites.len())?;
        check_non_empty(self.recipients.len())?;
        // No two recipients share a kid (spec/sealing.md, S13).
        check_unique_kids(self.recipients.iter().map(|r| &r.kid))?;
        check_non_empty(self.carriers.len())?;
        check_non_empty(self.accepts.len())?;
        check_non_empty(self.profiles.len())?;
        // Archive only on tip (spec/schema.md, "Archive only on tip").
        if self
            .profiles
            .iter()
            .any(|(profile, rules)| rules.archive && profile != ProfileId::Tip)
        {
            return Err(Error::ArchiveNotAllowed);
        }
        Ok(())
    }

    /// Writes keys 1 to 9. Nested objects validate themselves as they
    /// write.
    fn write_entries(&self, m: &mut MapEncoder) -> Result<(), Error> {
        self.validate()?;
        m.uint(1, self.v)?;
        m.entry(2, |e| write_bytes_map(e, self.owner))?;
        m.entry(3, |e| {
            e.array(|e| {
                for suite in self.suites {
                    suite.encode(e);
                }
                Ok(())
            })
        })?;
        m.entry(4, |e| {
            e.array(|e| self.recipients.iter().try_for_each(|r| r.write(e)))
        })?;
        m.entry(5, |e| {
            e.array(|e| self.carriers.iter().try_for_each(|c| c.write(e)))
        })?;
        m.entry(6, |e| self.limits.write(e))?;
        m.entry(7, |e| write_text_array(e, self.accepts))?;
        m.entry(8, |e| {
            write_id_map(e, self.profiles, |e, rules| rules.write(e))
        })?;
        if let Some(form) = self.form {
            m.entry(9, |e| {
                form.write(e);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// The deterministic CBOR of `descriptor-to-sign`.
    fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| {
            e.array(|e| {
                e.text(DESCRIPTOR_CONTEXT);
                e.map(|m| self.write_entries(m))
            })
        })
    }
}

/// Reads keys 1 to 9 without the cross-field checks, which run once the
/// whole object is read.
fn read_body(m: &mut MapDecoder<'_, '_>) -> Result<UnsignedDescriptor, Error> {
    let v = read_version(m)?;
    let owner = m.required(2, |d| read_id_map(d, read_byte_vec))?;
    let suites = m.required(3, |d| d.array_of(SuiteId::decode))?;
    let recipients = m.required(4, |d| d.array_of(Recipient::read))?;
    let carriers = m.required(5, |d| d.array_of(Carrier::read))?;
    let limits = m.required(6, Limits::read)?;
    let accepts = m.required(7, |d| d.array_of(read_string))?;
    let profiles = m.required(8, |d| read_id_map(d, ProfileRules::read))?;
    let form = m.optional(9, Sha256::read)?;
    Ok(UnsignedDescriptor {
        v,
        owner,
        suites,
        recipients,
        carriers,
        limits,
        accepts,
        profiles,
        form,
    })
}

impl UnsignedDescriptor {
    fn body(&self) -> Body<'_> {
        Body {
            v: self.v,
            owner: &self.owner,
            suites: &self.suites,
            recipients: &self.recipients,
            carriers: &self.carriers,
            limits: &self.limits,
            accepts: &self.accepts,
            profiles: &self.profiles,
            form: self.form.as_ref(),
        }
    }

    /// The deterministic CBOR of the `unsigned-descriptor` map. Fails if a
    /// schema rule does not hold.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| e.map(|m| self.body().write_entries(m)))
    }

    /// Strictly decodes an `unsigned-descriptor` map. Key 10 is an unknown
    /// key here.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let unsigned = cbor::decode(input, |d| d.map(read_body))?;
        unsigned.body().validate()?;
        Ok(unsigned)
    }

    /// The bytes the owner signs: the deterministic CBOR of
    /// `descriptor-to-sign`, `["nightside descriptor", unsigned-descriptor]`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        self.body().signing_bytes()
    }

    /// Signs this descriptor with the owner private key: pure Ed25519 and
    /// pure ML-DSA-87 with an empty context, both over
    /// [`UnsignedDescriptor::signing_bytes`]. `entropy` gives the ML-DSA-87
    /// hedged randomness `rnd`; the same inputs and entropy give the same
    /// signatures.
    ///
    /// # Errors
    ///
    /// - [`Error::OwnerKeyMismatch`] if `owner` is not the public key of
    ///   `private`.
    /// - Any error [`UnsignedDescriptor::signing_bytes`] returns.
    /// - [`Error::CryptoLibrary`] if the generator refuses its seed or a
    ///   library call fails.
    #[cfg(feature = "open")]
    pub fn sign(
        self,
        private: &crate::owner_key::OwnerPrivateKey,
        entropy: crate::secret::Entropy,
    ) -> Result<Descriptor, Error> {
        if self.owner != private.public_key() {
            return Err(Error::OwnerKeyMismatch);
        }
        let message = self.signing_bytes()?;
        let sig = private.sign(&message, entropy)?;
        Ok(self.with_sig(sig))
    }

    /// Attaches the owner signatures, making a full descriptor. The
    /// signatures are not verified.
    pub fn with_sig(self, sig: OwnerSig) -> Descriptor {
        Descriptor {
            v: self.v,
            owner: self.owner,
            suites: self.suites,
            recipients: self.recipients,
            carriers: self.carriers,
            limits: self.limits,
            accepts: self.accepts,
            profiles: self.profiles,
            form: self.form,
            sig,
        }
    }
}

impl Descriptor {
    fn body(&self) -> Body<'_> {
        Body {
            v: self.v,
            owner: &self.owner,
            suites: &self.suites,
            recipients: &self.recipients,
            carriers: &self.carriers,
            limits: &self.limits,
            accepts: &self.accepts,
            profiles: &self.profiles,
            form: self.form.as_ref(),
        }
    }

    /// The body rules plus the "Shape" rule for `sig`: it holds exactly the
    /// algorithm ids of `owner`.
    fn validate(&self) -> Result<(), Error> {
        self.body().validate()?;
        check_non_empty(self.sig.len())?;
        if !self.sig.same_keys(&self.owner) {
            return Err(Error::AlgorithmSet);
        }
        Ok(())
    }

    fn write_entries(&self, m: &mut MapEncoder) -> Result<(), Error> {
        self.validate()?;
        self.body().write_entries(m)?;
        m.entry(10, |e| write_bytes_map(e, &self.sig))
    }

    /// The deterministic CBOR of the `descriptor` map. Fails if a schema
    /// rule does not hold.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| e.map(|m| self.write_entries(m)))
    }

    /// Strictly decodes a `descriptor` map. Signatures are not verified.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let descriptor = cbor::decode(input, |d| {
            d.map(|m| {
                let unsigned = read_body(m)?;
                let sig = m.required(10, |d| read_id_map(d, read_byte_vec))?;
                Ok(unsigned.with_sig(sig))
            })
        })?;
        descriptor.validate()?;
        Ok(descriptor)
    }

    /// The bytes the owner signed: the deterministic CBOR of
    /// `descriptor-to-sign`, which leaves out key 10. Only the unsigned
    /// part is validated, since `sig` is not in these bytes.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        self.body().signing_bytes()
    }

    /// Verifies the owner signatures (spec/schema.md, "Shape"): `owner`
    /// holds exactly -19 and -50 with 32- and 2,592-byte keys, `sig` holds
    /// exactly the same algorithms with 64- and 4,627-byte signatures, and
    /// both signatures verify over [`Descriptor::signing_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::AlgorithmSet`] or [`Error::InvalidLength`] for the
    /// structural checks, any error [`Descriptor::signing_bytes`] returns,
    /// and [`Error::SignatureInvalid`] if either signature does not verify.
    #[cfg(any(feature = "seal", feature = "open"))]
    pub fn verify(&self) -> Result<(), Error> {
        crate::signature::parse_owner_key(&self.owner)?;
        let message = self.signing_bytes()?;
        crate::signature::verify(&self.owner, &self.sig, &message)
    }

    /// The owner fingerprint of this descriptor's `owner`. Does not verify
    /// the signatures.
    ///
    /// # Errors
    ///
    /// As [`crate::Fingerprint::of`].
    #[cfg(any(feature = "seal", feature = "open"))]
    pub fn fingerprint(&self) -> Result<crate::fingerprint::Fingerprint, Error> {
        crate::fingerprint::Fingerprint::of(&self.owner)
    }

    /// A copy of this descriptor without key 10.
    pub fn unsigned(&self) -> UnsignedDescriptor {
        self.clone().into_parts().0
    }

    /// Splits this descriptor into its unsigned part and its signatures.
    pub fn into_parts(self) -> (UnsignedDescriptor, OwnerSig) {
        (
            UnsignedDescriptor {
                v: self.v,
                owner: self.owner,
                suites: self.suites,
                recipients: self.recipients,
                carriers: self.carriers,
                limits: self.limits,
                accepts: self.accepts,
                profiles: self.profiles,
                form: self.form,
            },
            self.sig,
        )
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::types::test_util::{hex, map_of, set, text_hex, without};

    // Expected bytes from a throwaway Python script with hand-rolled CBOR
    // head encoding (no third-party packages), fed the schema's
    // diagnostic examples ("Descriptor" and "Shape" sections).
    const DESCRIPTOR_HEX: &str = "aa010102a2324401020304383144050607080382185119647a0482a20141010\
        2a21851440a0b0c0d19647a441a1b1c1da201410202a11851440e0f10110584a201010281781b68747470733a2f\
        2f64726f702e6578616d706c652e636f6d2f7631a201020281781d687474703a2f2f6578616d706c6561626378\
        797a2e6f6e696f6e2f7631a30103028173696e2e64726f702e6578616d706c652e636f6d03190800a201040282\
        777773733a2f2f72656c61792d6f6e652e6578616d706c65777773733a2f2f72656c61792d74776f2e6578616d\
        706c6506a2011a00040000021a8000000007836a636f6e746163742f7631667469702f7631697365637265742f\
        763108a301a2011a0076a70002f502a003a0095820b51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51e\
        b51eb51eb51eb51e0aa232445152535438314455565758";

    const TO_SIGN_HEX: &str = "82746e69676874736964652064657363726970746f72a8010102a23244010203\
        0438314405060708038118510481a201410102a11851440a0b0c0d0581a201010281781b68747470733a2f2f64\
        726f702e6578616d706c652e636f6d2f763106a2011a00040000021a800000000781667469702f763108a101a0";

    // The unsigned descriptor of the "Shape" example, one entry per
    // segment, plus a signature entry. Their concatenation is checked
    // against TO_SIGN_HEX below.
    const V: &str = "0101";
    const OWNER: &str = "02a232440102030438314405060708";
    const SUITES: &str = "03811851";
    const RECIPIENTS: &str = "0481a201410102a11851440a0b0c0d";
    const CARRIERS: &str =
        "0581a201010281781b68747470733a2f2f64726f702e6578616d706c652e636f6d2f7631";
    const LIMITS: &str = "06a2011a00040000021a80000000";
    const ACCEPTS: &str = "0781667469702f7631";
    const PROFILES: &str = "08a101a0";
    const SIG: &str = "0aa232445152535438314455565758";

    const UNSIGNED: [&str; 8] = [
        V, OWNER, SUITES, RECIPIENTS, CARRIERS, LIMITS, ACCEPTS, PROFILES,
    ];

    fn signed() -> Vec<&'static str> {
        let mut segs = UNSIGNED.to_vec();
        segs.push(SIG);
        segs
    }

    fn kid(b: u8) -> Kid {
        Kid::new(&[b]).unwrap()
    }

    fn owner() -> OwnerKey {
        // Inserted out of encoded order on purpose.
        [
            (SigAlg::MlDsa87, vec![5, 6, 7, 8]),
            (SigAlg::Ed25519, vec![1, 2, 3, 4]),
        ]
        .into_iter()
        .collect()
    }

    fn sig() -> OwnerSig {
        [
            (SigAlg::MlDsa87, vec![0x55, 0x56, 0x57, 0x58]),
            (SigAlg::Ed25519, vec![0x51, 0x52, 0x53, 0x54]),
        ]
        .into_iter()
        .collect()
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn example() -> Descriptor {
        Descriptor {
            v: 1,
            owner: owner(),
            suites: vec![SuiteId::MlKem1024P384, SuiteId::XWing],
            recipients: vec![
                Recipient {
                    kid: kid(1),
                    keys: [
                        (SuiteId::XWing, hex("1a1b1c1d")),
                        (SuiteId::MlKem1024P384, hex("0a0b0c0d")),
                    ]
                    .into_iter()
                    .collect(),
                },
                Recipient {
                    kid: kid(2),
                    keys: [(SuiteId::MlKem1024P384, hex("0e0f1011"))]
                        .into_iter()
                        .collect(),
                },
            ],
            carriers: vec![
                Carrier {
                    kind: CarrierKind::Http,
                    addrs: strings(&["https://drop.example.com/v1"]),
                    max: None,
                },
                Carrier {
                    kind: CarrierKind::Onion,
                    addrs: strings(&["http://exampleabcxyz.onion/v1"]),
                    max: None,
                },
                Carrier {
                    kind: CarrierKind::Dns,
                    addrs: strings(&["in.drop.example.com"]),
                    max: Some(2048),
                },
                Carrier {
                    kind: CarrierKind::Relay,
                    addrs: strings(&["wss://relay-one.example", "wss://relay-two.example"]),
                    max: None,
                },
            ],
            limits: Limits {
                compact: 262_144,
                message: 2_147_483_648,
            },
            accepts: strings(&["contact/v1", "tip/v1", "secret/v1"]),
            profiles: [
                (ProfileId::Contact, ProfileRules::default()),
                (
                    ProfileId::Tip,
                    ProfileRules {
                        ttl: Some(7_776_000),
                        archive: true,
                    },
                ),
                (ProfileId::Secret, ProfileRules::default()),
            ]
            .into_iter()
            .collect(),
            form: Some(Sha256(
                <[u8; 32]>::try_from(hex(&"b51e".repeat(16))).unwrap(),
            )),
            sig: sig(),
        }
    }

    fn shape_example() -> UnsignedDescriptor {
        UnsignedDescriptor {
            v: 1,
            owner: owner(),
            suites: vec![SuiteId::MlKem1024P384],
            recipients: vec![Recipient {
                kid: kid(1),
                keys: [(SuiteId::MlKem1024P384, hex("0a0b0c0d"))]
                    .into_iter()
                    .collect(),
            }],
            carriers: vec![Carrier {
                kind: CarrierKind::Http,
                addrs: strings(&["https://drop.example.com/v1"]),
                max: None,
            }],
            limits: Limits {
                compact: 262_144,
                message: 2_147_483_648,
            },
            accepts: strings(&["tip/v1"]),
            profiles: [(ProfileId::Tip, ProfileRules::default())]
                .into_iter()
                .collect(),
            form: None,
        }
    }

    fn decode_err(segs: &[&str]) -> Error {
        Descriptor::decode(&map_of(segs)).unwrap_err()
    }

    /// Decode then re-encode reproduces the input exactly.
    fn round_trip(bytes: &[u8]) -> Descriptor {
        let d = Descriptor::decode(bytes).unwrap();
        assert_eq!(d.encode().unwrap(), bytes);
        d
    }

    #[test]
    fn schema_example() {
        let value = example();
        let bytes = value.encode().unwrap();
        assert_eq!(bytes, hex(DESCRIPTOR_HEX));
        assert_eq!(round_trip(&bytes), value);
    }

    #[test]
    fn shape_example_signing_bytes() {
        let unsigned = shape_example();
        let expected = hex(TO_SIGN_HEX);
        assert_eq!(unsigned.signing_bytes().unwrap(), expected);

        // The unsigned descriptor alone is the second array element, which
        // the segments reproduce.
        let inner = map_of(&UNSIGNED);
        assert!(expected.ends_with(&inner));
        assert_eq!(expected.len(), inner.len() + 22);
        assert_eq!(unsigned.encode().unwrap(), inner);
        let decoded = UnsignedDescriptor::decode(&inner).unwrap();
        assert_eq!(decoded, unsigned);
        assert_eq!(decoded.encode().unwrap(), inner);

        // A signed descriptor gives the same bytes: key 10 is left out.
        let signed_value = unsigned.clone().with_sig(sig());
        assert_eq!(signed_value.signing_bytes().unwrap(), expected);
        let signed_bytes = signed_value.encode().unwrap();
        assert_eq!(signed_bytes, map_of(&signed()));
        assert_eq!(round_trip(&signed_bytes), signed_value);
        assert_eq!(signed_value.unsigned(), unsigned);
        assert_eq!(signed_value.into_parts(), (unsigned, sig()));
    }

    #[test]
    fn full_example_signing_bytes_leave_out_sig() {
        let d = example();
        let unsigned = d.unsigned().encode().unwrap();
        let mut expected = hex("82");
        expected.extend(hex(&text_hex(DESCRIPTOR_CONTEXT)));
        expected.extend(&unsigned);
        assert_eq!(d.signing_bytes().unwrap(), expected);
        // The descriptor is the unsigned map plus key 10, with a count one
        // higher.
        let full = d.encode().unwrap();
        assert_eq!(full[0], unsigned[0] + 1);
        assert_eq!(full[1..unsigned.len()], unsigned[1..]);
    }

    #[test]
    fn round_trip_variants() {
        round_trip(&map_of(&signed()));
        // archive true, ttl, max, form.
        round_trip(&map_of(&set(
            &signed(),
            "08",
            "08a201a2011a0076a70002f502a0",
        )));
        let dns = alloc::format!("0581a301030281{}0319ffff", text_hex("in.a.example"));
        round_trip(&map_of(&set(&signed(), "05", &dns)));
        let form = alloc::format!("095820{}", "11".repeat(32));
        let mut segs = UNSIGNED.to_vec();
        segs.push(&form);
        segs.push(SIG);
        round_trip(&map_of(&segs));
        // Suite list kept in the owner's order, even when not ascending.
        round_trip(&map_of(&set(&signed(), "03", "038219647a1851")));
    }

    #[test]
    fn rejects_wrong_version() {
        assert_eq!(
            decode_err(&set(&signed(), "01", "0102")),
            Error::UnsupportedVersion
        );
        assert_eq!(
            decode_err(&set(&signed(), "01", "0100")),
            Error::UnsupportedVersion
        );
        let mut d = example();
        d.v = 2;
        assert_eq!(d.encode(), Err(Error::UnsupportedVersion));
        assert_eq!(d.signing_bytes(), Err(Error::UnsupportedVersion));
        let mut u = shape_example();
        u.v = 0;
        assert_eq!(u.encode(), Err(Error::UnsupportedVersion));
        assert_eq!(u.signing_bytes(), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn rejects_owner_algorithm_set() {
        // Missing -50.
        assert_eq!(
            decode_err(&set(&signed(), "02", "02a1324401020304")),
            Error::AlgorithmSet
        );
        // Missing -19.
        assert_eq!(
            decode_err(&set(&signed(), "02", "02a1383144050607 08")),
            Error::AlgorithmSet
        );
        // Empty.
        assert_eq!(decode_err(&set(&signed(), "02", "02a0")), Error::Empty);
        // An extra, unknown algorithm (-7).
        assert_eq!(
            decode_err(&set(&signed(), "02", "02a32640324401020304383144 05060708")),
            Error::UnknownId
        );
        let mut d = example();
        d.owner.remove(SigAlg::MlDsa87);
        d.sig.remove(SigAlg::MlDsa87);
        assert_eq!(d.encode(), Err(Error::AlgorithmSet));
        let mut u = shape_example();
        u.owner = OwnerKey::new();
        assert_eq!(u.encode(), Err(Error::Empty));
        assert_eq!(u.signing_bytes(), Err(Error::Empty));
    }

    #[test]
    fn rejects_sig_algorithm_set() {
        // One algorithm missing.
        assert_eq!(
            decode_err(&set(&signed(), "0a", "0aa1324451525354")),
            Error::AlgorithmSet
        );
        assert_eq!(
            decode_err(&set(&signed(), "0a", "0aa1383144 55565758")),
            Error::AlgorithmSet
        );
        // An extra, unknown algorithm (-7, then -100).
        assert_eq!(
            decode_err(&set(&signed(), "0a", "0aa3264032445152535438314455565758")),
            Error::UnknownId
        );
        assert_eq!(
            decode_err(&set(
                &signed(),
                "0a",
                "0aa33244515253543831445556575838634100"
            )),
            Error::UnknownId
        );
        // Empty, and absent.
        assert_eq!(decode_err(&set(&signed(), "0a", "0aa0")), Error::Empty);
        assert_eq!(decode_err(&UNSIGNED), Error::MissingKey);

        let mut d = example();
        d.sig.remove(SigAlg::Ed25519);
        assert_eq!(d.encode(), Err(Error::AlgorithmSet));
        // The signed bytes do not cover `sig`, so they are still available.
        assert!(d.signing_bytes().is_ok());
        d.sig = OwnerSig::new();
        assert_eq!(d.encode(), Err(Error::Empty));
    }

    #[test]
    fn rejects_empty_lists() {
        for (key, empty) in [
            ("03", "0380"),
            ("04", "0480"),
            ("05", "0580"),
            ("07", "0780"),
            ("08", "08a0"),
        ] {
            assert_eq!(
                decode_err(&set(&signed(), key, empty)),
                Error::Empty,
                "{key}"
            );
        }
        // A recipient with no keys, a carrier with no addresses.
        assert_eq!(
            decode_err(&set(&signed(), "04", "0481a201410102a0")),
            Error::Empty
        );
        assert_eq!(
            decode_err(&set(&signed(), "05", "0581a201010280")),
            Error::Empty
        );

        let cases: [fn(&mut Descriptor); 7] = [
            |d| d.suites.clear(),
            |d| d.recipients.clear(),
            |d| d.carriers.clear(),
            |d| d.accepts.clear(),
            |d| d.profiles = Profiles::new(),
            |d| d.recipients[0].keys = IdMap::new(),
            |d| d.carriers[0].addrs.clear(),
        ];
        for case in cases {
            let mut d = example();
            case(&mut d);
            assert_eq!(d.encode(), Err(Error::Empty));
            let u = d.unsigned();
            assert_eq!(u.encode(), Err(Error::Empty));
            assert_eq!(u.signing_bytes(), Err(Error::Empty));
        }
    }

    #[test]
    fn rejects_kid_length() {
        assert_eq!(
            decode_err(&set(&signed(), "04", "0481a2014002a11851440a0b0c0d")),
            Error::InvalidLength
        );
        let long = alloc::format!("0481a20151{}02a11851440a0b0c0d", "00".repeat(17));
        assert_eq!(
            decode_err(&set(&signed(), "04", &long)),
            Error::InvalidLength
        );
        let ok = alloc::format!("0481a20150{}02a11851440a0b0c0d", "00".repeat(16));
        round_trip(&map_of(&set(&signed(), "04", &ok)));
    }

    #[test]
    fn rejects_form_length() {
        for len in [0usize, 31, 33] {
            let head = if len < 24 {
                alloc::format!("{:02x}", 0x40 + len)
            } else {
                alloc::format!("58{len:02x}")
            };
            let form = alloc::format!("09{head}{}", "11".repeat(len));
            let mut segs = UNSIGNED.to_vec();
            segs.push(&form);
            segs.push(SIG);
            assert_eq!(decode_err(&segs), Error::InvalidLength, "{len}");
        }
    }

    #[test]
    fn rejects_unknown_registry_values() {
        // Suite 0x0050 in `suites`.
        assert_eq!(
            decode_err(&set(&signed(), "03", "03811850")),
            Error::UnknownId
        );
        // Suite 0x0050 as a recipient key.
        assert_eq!(
            decode_err(&set(&signed(), "04", "0481a201410102a11850440a0b0c0d")),
            Error::UnknownId
        );
        // Carrier kind 5.
        assert_eq!(
            decode_err(&set(&signed(), "05", "0581a2010502816161")),
            Error::UnknownId
        );
        // Profile id 8.
        assert_eq!(
            decode_err(&set(&signed(), "08", "08a108a0")),
            Error::UnknownId
        );
    }

    #[test]
    fn rejects_unknown_keys() {
        // Top level: key 11 on a descriptor, key 10 or 11 on an unsigned one.
        assert_eq!(decode_err(&set(&signed(), "0b", "0b00")), Error::UnknownKey);
        assert_eq!(
            UnsignedDescriptor::decode(&map_of(&signed())),
            Err(Error::UnknownKey)
        );
        assert_eq!(
            UnsignedDescriptor::decode(&map_of(&set(&UNSIGNED, "0b", "0b00"))),
            Err(Error::UnknownKey)
        );
        // Recipient, carrier, limits, profile rules.
        assert_eq!(
            decode_err(&set(&signed(), "04", "0481a301410102a11851440a0b0c0d0300")),
            Error::UnknownKey
        );
        assert_eq!(
            decode_err(&set(&signed(), "05", "0581a30101028161610400")),
            Error::UnknownKey
        );
        assert_eq!(
            decode_err(&set(&signed(), "06", "06a3011a00040000021a80000000030a")),
            Error::UnknownKey
        );
        assert_eq!(
            decode_err(&set(&signed(), "08", "08a101a10300")),
            Error::UnknownKey
        );
    }

    #[test]
    fn rejects_missing_keys() {
        assert_eq!(decode_err(&without(&signed(), "06")), Error::MissingKey);
        assert_eq!(
            decode_err(&set(&signed(), "06", "06a1011a00040000")),
            Error::MissingKey
        );
    }

    #[test]
    fn rejects_false_and_null() {
        assert_eq!(
            decode_err(&set(&signed(), "08", "08a101a102f4")),
            Error::False
        );
        assert_eq!(
            decode_err(&set(&signed(), "08", "08a101a101f6")),
            Error::Null
        );
        assert_eq!(
            decode_err(&set(&signed(), "05", "0581a3010102816161 03f6")),
            Error::Null
        );
        let mut segs = UNSIGNED.to_vec();
        segs.push("09f6");
        segs.push(SIG);
        assert_eq!(decode_err(&segs), Error::Null);
    }

    #[test]
    fn rejects_keys_out_of_order() {
        // A required key that arrives after a later one is reported as
        // missing, since the decoder asks for keys in order.
        let mut segs = signed();
        segs.swap(0, 1);
        assert_eq!(decode_err(&segs), Error::MissingKey);
        // Optional `form` after `sig`.
        let form = alloc::format!("095820{}", "11".repeat(32));
        let mut segs = signed();
        segs.push(&form);
        assert_eq!(decode_err(&segs), Error::UnsortedKeys);
        // `archive` before `ttl` in profile rules.
        assert_eq!(
            decode_err(&set(&signed(), "08", "08a101a202f50105")),
            Error::UnsortedKeys
        );
        // Registry keys too: -50 before -19 in `owner`.
        assert_eq!(
            decode_err(&set(&signed(), "02", "02a238314405060708324401020304")),
            Error::UnsortedKeys
        );
    }

    #[test]
    fn archive_false_never_encodes() {
        let mut d = shape_example();
        d.profiles.insert(
            ProfileId::Tip,
            ProfileRules {
                ttl: None,
                archive: false,
            },
        );
        assert_eq!(d.encode().unwrap(), map_of(&UNSIGNED));
    }

    #[test]
    fn rejects_archive_off_tip() {
        // Tip with archive decodes (round_trip_variants); every other
        // profile id, 2 (secret) to 7 (agent), with archive does not.
        for profile in 2..=7u8 {
            let profiles = alloc::format!("08a201a0{profile:02x}a102f5");
            assert_eq!(
                decode_err(&set(&signed(), "08", &profiles)),
                Error::ArchiveNotAllowed,
                "{profile}"
            );
            assert_eq!(
                UnsignedDescriptor::decode(&map_of(&set(&UNSIGNED, "08", &profiles))),
                Err(Error::ArchiveNotAllowed),
                "{profile}"
            );
        }
        // Encoding, the signed bytes and so signing refuse it too.
        for profile in [ProfileId::Secret, ProfileId::File] {
            let mut d = example();
            d.profiles.insert(
                profile,
                ProfileRules {
                    ttl: None,
                    archive: true,
                },
            );
            assert_eq!(d.encode(), Err(Error::ArchiveNotAllowed));
            assert_eq!(d.signing_bytes(), Err(Error::ArchiveNotAllowed));
            let u = d.unsigned();
            assert_eq!(u.encode(), Err(Error::ArchiveNotAllowed));
            assert_eq!(u.signing_bytes(), Err(Error::ArchiveNotAllowed));
        }
    }

    #[test]
    fn rejects_duplicate_kid() {
        // Two recipients under kid 01 (spec/sealing.md, S13).
        let dup = "0482a201410102a11851440a0b0c0da201410102a11851440e0f1011";
        assert_eq!(decode_err(&set(&signed(), "04", dup)), Error::DuplicateKid);
        assert_eq!(
            UnsignedDescriptor::decode(&map_of(&set(&UNSIGNED, "04", dup))),
            Err(Error::DuplicateKid)
        );
        let mut d = example();
        d.recipients[1].kid = kid(1);
        assert_eq!(d.encode(), Err(Error::DuplicateKid));
        assert_eq!(d.signing_bytes(), Err(Error::DuplicateKid));
        let u = d.unsigned();
        assert_eq!(u.encode(), Err(Error::DuplicateKid));
        assert_eq!(u.signing_bytes(), Err(Error::DuplicateKid));
    }

    #[test]
    fn kids_sharing_a_prefix_are_distinct() {
        let recipients = "0482a201410102a11851440a0b0c0da20142010202a11851440e0f1011";
        round_trip(&map_of(&set(&signed(), "04", recipients)));
    }
}
