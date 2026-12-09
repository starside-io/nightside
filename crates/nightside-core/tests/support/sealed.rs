// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The sealed test vectors of test-vectors/v1/sealed/, defined once.
//!
//! Shared by tests/sealed_vectors.rs (checks the files), tests/seal_open.rs
//! (the S8 reject table) and examples/sealed-vectors.rs (writes the
//! files), each through `#[path]`. It holds every input, key seed and
//! entropy seed, builds each vector in memory, and writes its JSON by hand,
//! so nothing ever parses JSON.
//!
//! Valid vectors are sealed with `nightside_core::seal`. Invalid vectors
//! start from a valid one and apply exactly one defect: carrier defects at
//! the byte or structure level, sender defects (which need the content
//! key) by sealing chunks again with the low-level primitives.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::string::String;
use std::vec::Vec;

#[cfg(feature = "hazmat")]
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
#[cfg(feature = "hazmat")]
use hpke_rs::{Hpke, HpkePublicKey, Mode};
#[cfg(feature = "hazmat")]
use hpke_rs_libcrux::{HpkeLibcrux, HpkeLibcruxPrng};
use nightside_core::chunk::{CHUNK, chunk_count, chunk_plaintext_len};
#[cfg(feature = "hazmat")]
use nightside_core::chunk::{TAG, chunk_nonce};
use nightside_core::{
    ContentKey, Entropy, Envelope, Error, Gate, GateKind, Header, HpkePublic, KeyPair, Kid,
    Manifest, Message, MessagePart, Opened, PartKind, PartNo, PartSpec, ProfileId, RecipientKey,
    RecipientPublicKey, Sealed, Sealer, SealingMode, StreamMessage, SuiteId, generate_key_pair,
    open, seal, unwrap_content_key,
};
#[cfg(feature = "hazmat")]
use nightside_core::{EnvelopeId, Prk};

// ---- small helpers ----

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

/// SHA-256 through libcrux.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    libcrux_sha2::sha256(data)
}

/// A fixed 32-byte seed: SHA-256 of a label.
pub fn seed(label: &str) -> [u8; 32] {
    sha256(label.as_bytes())
}

/// The plaintext rule of large parts.
pub const RULE: &str = "byte i is i mod 251, for i from 0 to size - 1";

/// `size` bytes following [`RULE`].
pub fn rule_bytes(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

/// Parts up to this many bytes are written out as hex in the JSON.
pub const INLINE_MAX: usize = 4096;

pub const PRIVATE_KEY_NOTE: &str = "private_key is the 32-byte KEM private key seed defined by the HPKE KEM (draft-ietf-hpke-pq-05 SerializePrivateKey): the X-Wing seed for xwing, the MLKEM1024-P384 seed for mlkem1024-p384.";

pub const SEED_NOTE: &str = "Informative, for this implementation only: the 32 bytes of entropy nightside-core seeded its HMAC-DRBG with. spec/sealing.md S10 specifies no DRBG, so another implementation is not expected to reproduce the envelope; it is expected to open it.";

// ---- valid vector definitions ----

#[derive(Clone)]
pub enum Plain {
    Bytes(&'static [u8]),
    Rule(usize),
}

impl Plain {
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Plain::Bytes(b) => b.to_vec(),
            Plain::Rule(n) => rule_bytes(*n),
        }
    }
}

#[derive(Clone)]
pub struct PartDef {
    pub kind: PartKind,
    pub name: Option<&'static str>,
    pub media: Option<&'static str>,
    pub plain: Plain,
}

#[derive(Clone)]
pub struct ValidDef {
    pub name: &'static str,
    pub description: &'static str,
    pub suite: SuiteId,
    pub profile: ProfileId,
    pub kids: Vec<&'static [u8]>,
    pub msg_type: &'static str,
    pub from: Option<&'static str>,
    pub body: Option<u64>,
    /// Suite of a reply key generated from a fixed seed.
    pub reply: Option<SuiteId>,
    pub parts: Vec<PartDef>,
    pub receipt: Option<&'static [u8]>,
    pub gate: Option<(GateKind, &'static [u8])>,
    pub sealed: Option<SealingMode>,
}

const NOTE: &[u8] = b"Meet at the north gate at nine.";

fn text(plain: &'static [u8]) -> PartDef {
    PartDef {
        kind: PartKind::Text,
        name: None,
        media: Some("text/plain"),
        plain: Plain::Bytes(plain),
    }
}

fn base(name: &'static str, description: &'static str, suite: SuiteId) -> ValidDef {
    ValidDef {
        name,
        description,
        suite,
        profile: ProfileId::Tip,
        kids: vec![b"k1"],
        msg_type: "tip/v1",
        from: None,
        body: Some(1),
        reply: None,
        parts: vec![text(NOTE)],
        receipt: None,
        gate: None,
        sealed: None,
    }
}

/// Every valid sealed vector, sorted by name.
pub fn valid_defs() -> Vec<ValidDef> {
    let mut defs = vec![
        base(
            "mlkem1024-p384-one-recipient",
            "mlkem1024-p384, one recipient, one 31-byte text part.",
            SuiteId::MlKem1024P384,
        ),
        ValidDef {
            kids: vec![b"k1", b"k2", b"k3"],
            profile: ProfileId::File,
            ..base(
                "mlkem1024-p384-three-recipients",
                "mlkem1024-p384, three recipients (each opens), one text part.",
                SuiteId::MlKem1024P384,
            )
        },
        ValidDef {
            body: None,
            parts: vec![
                PartDef {
                    kind: PartKind::File,
                    name: Some("empty.txt"),
                    media: Some("text/plain"),
                    plain: Plain::Bytes(b""),
                },
                PartDef {
                    kind: PartKind::Text,
                    name: None,
                    media: None,
                    plain: Plain::Bytes(b"!"),
                },
            ],
            ..base(
                "mlkem1024-p384-zero-and-one-byte-parts",
                "mlkem1024-p384, a zero-length part (padded size 0, one 16-byte chunk) and a one-byte part.",
                SuiteId::MlKem1024P384,
            )
        },
        ValidDef {
            kids: vec![b"k1", b"owner-laptop"],
            profile: ProfileId::Secret,
            msg_type: "secret/v1",
            from: Some("Ana, desk 4"),
            body: Some(1),
            reply: Some(SuiteId::XWing),
            parts: vec![
                PartDef {
                    kind: PartKind::Text,
                    name: Some("note"),
                    media: Some("text/markdown"),
                    plain: Plain::Bytes(b"# Rotation\n\nThe staging key below expires Friday.\n"),
                },
                PartDef {
                    kind: PartKind::Json,
                    name: Some("meta.json"),
                    media: Some("application/json"),
                    plain: Plain::Bytes(b"{\"env\":\"staging\",\"ttl\":3600}"),
                },
                PartDef {
                    kind: PartKind::File,
                    name: Some("report.csv"),
                    media: Some("text/csv"),
                    plain: Plain::Rule(1_000),
                },
                PartDef {
                    kind: PartKind::Secret,
                    name: Some("Staging API key"),
                    media: None,
                    plain: Plain::Bytes(b"sk_test_0123456789abcdef0123456789abcdef"),
                },
                PartDef {
                    kind: PartKind::Ref,
                    name: Some("ticket"),
                    media: Some("text/uri-list"),
                    plain: Plain::Bytes(b"https://example.org/t/42"),
                },
            ],
            receipt: Some(b"\x2a\x2b\x2c\x2d"),
            gate: Some((GateKind::Pow, b"\x0f\x0e\x0d\x0c")),
            sealed: Some(SealingMode::Edge),
            ..base(
                "mlkem1024-p384-all-fields",
                "mlkem1024-p384, every part kind and every optional manifest and header field (from, body, reply, receipt, gate, sealed), two recipients.",
                SuiteId::MlKem1024P384,
            )
        },
        ValidDef {
            profile: ProfileId::File,
            msg_type: "file/v1",
            body: None,
            parts: vec![PartDef {
                kind: PartKind::File,
                name: Some("large.bin"),
                media: Some("application/octet-stream"),
                plain: Plain::Rule(1_048_577),
            }],
            ..base(
                "xwing-large-part",
                "xwing, one part of 1,048,577 bytes (padded to 1,081,344, two chunks).",
                SuiteId::XWing,
            )
        },
        base(
            "xwing-one-recipient",
            "xwing, one recipient, one 31-byte text part.",
            SuiteId::XWing,
        ),
        ValidDef {
            kids: vec![b"k1", b"k2", b"k3"],
            profile: ProfileId::Contact,
            msg_type: "contact/v1",
            ..base(
                "xwing-three-recipients",
                "xwing, three recipients (each opens), one text part.",
                SuiteId::XWing,
            )
        },
        ValidDef {
            profile: ProfileId::Hook,
            msg_type: "hook/v1",
            body: None,
            parts: vec![],
            ..base(
                "xwing-zero-parts",
                "xwing, zero parts: the manifest (part 0) only, header sizes empty.",
                SuiteId::XWing,
            )
        },
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

pub fn valid_def(name: &str) -> ValidDef {
    valid_defs()
        .into_iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("no valid vector {name}"))
}

/// The vectors defined by rule in index.json, under `streamed`: too large
/// to store (sealed/ keeps to about 1.5 MiB), so their envelope is not a
/// file. Each is sealed by streaming (`Sealer`), and the in-memory `seal`
/// must give the same bytes.
pub fn streamed_defs() -> Vec<ValidDef> {
    vec![ValidDef {
        profile: ProfileId::File,
        msg_type: "file/v1",
        body: None,
        parts: vec![PartDef {
            kind: PartKind::File,
            name: Some("three-chunks.bin"),
            media: Some("application/octet-stream"),
            plain: Plain::Rule(2 * CHUNK + 1),
        }],
        ..base(
            "xwing-three-chunk-part",
            "xwing, one part of 2,097,153 bytes (padded to 2,162,688: three chunks of 1,048,592, 1,048,592 and 65,552 sealed bytes), sealed by streaming. Defined by rule: the envelope is not stored; its header, part 0, every chunk's SHA-256 and the envelope's length and SHA-256 are given here.",
            SuiteId::XWing,
        )
    }]
}

// ---- building ----

pub struct Recipient {
    pub kid: Kid,
    pub pair: KeyPair,
}

/// A valid vector, sealed.
pub struct Built {
    pub def: ValidDef,
    pub keys: Vec<Recipient>,
    pub plaintexts: Vec<Vec<u8>>,
    pub seed: [u8; 32],
    pub sealed: Sealed,
    pub reply_key: Option<HpkePublic>,
}

impl Built {
    pub fn owner_keys(&self) -> Vec<RecipientKey<'_>> {
        self.keys
            .iter()
            .map(|r| RecipientKey {
                kid: r.kid.clone(),
                private_key: &r.pair.private_key,
            })
            .collect()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.sealed.envelope
    }

    pub fn header(&self) -> Header {
        Envelope::decode(self.bytes()).unwrap().header().clone()
    }

    /// The content key, unwrapped with the first recipient's key.
    pub fn cek(&self) -> ContentKey {
        let header = self.header();
        let wrap = &header.wraps[0];
        unwrap_content_key(
            header.suite,
            &self.keys[0].pair.private_key,
            &wrap.enc,
            &wrap.key,
        )
        .unwrap()
    }

    pub fn manifest(&self) -> Manifest {
        open(self.bytes(), &self.owner_keys())
            .unwrap()
            .manifest()
            .clone()
    }
}

pub fn recipient_keys(def: &ValidDef) -> Vec<Recipient> {
    def.kids
        .iter()
        .map(|kid| Recipient {
            kid: Kid::new(kid).unwrap(),
            pair: generate_key_pair(
                def.suite,
                Entropy::new(seed(&format!(
                    "nightside sealed vector key {} {}",
                    def.name,
                    hex(kid)
                ))),
            )
            .unwrap(),
        })
        .collect()
}

pub fn message_seed(name: &str) -> [u8; 32] {
    seed(&format!("nightside sealed vector seed {name}"))
}

pub fn build(def: &ValidDef) -> Built {
    let keys = recipient_keys(def);
    let plaintexts: Vec<Vec<u8>> = def.parts.iter().map(|p| p.plain.bytes()).collect();
    let parts: Vec<MessagePart<'_>> = def
        .parts
        .iter()
        .zip(&plaintexts)
        .map(|(p, plain)| MessagePart {
            kind: p.kind,
            name: p.name.map(String::from),
            media: p.media.map(String::from),
            plaintext: plain,
        })
        .collect();
    let reply_key = def.reply.map(|suite| HpkePublic {
        suite,
        key: generate_key_pair(
            suite,
            Entropy::new(seed(&format!("nightside sealed vector reply {}", def.name))),
        )
        .unwrap()
        .public_key,
    });
    let message = Message {
        suite: def.suite,
        profile: def.profile,
        receipt: def.receipt.map(<[u8]>::to_vec),
        gate: def.gate.map(|(kind, data)| Gate {
            kind,
            data: data.to_vec(),
        }),
        sealed: def.sealed,
        msg_type: def.msg_type.into(),
        from: def.from.map(String::from),
        body: def.body.and_then(PartNo::new),
        reply: reply_key.clone(),
        parts: &parts,
    };
    let recipients: Vec<RecipientPublicKey<'_>> = keys
        .iter()
        .map(|r| RecipientPublicKey {
            kid: r.kid.clone(),
            public_key: &r.pair.public_key,
        })
        .collect();
    let seed = message_seed(def.name);
    let sealed = seal(&message, &recipients, Entropy::new(seed)).unwrap();
    drop(recipients);
    drop(parts);
    Built {
        def: def.clone(),
        keys,
        plaintexts,
        seed,
        sealed,
        reply_key,
    }
}

/// A vector of `streamed_defs`, sealed both ways.
pub struct StreamedBuilt {
    /// The in-memory seal of the same inputs, entropy included.
    pub built: Built,
    /// The header bytes the sealer gave.
    pub header: Vec<u8>,
    /// Every sealed part, part 0 first, from the sealer.
    pub parts: Vec<Vec<Vec<u8>>>,
}

/// Seals `def` with `Sealer`, feeding each part one chunk's share at a
/// time, and checks the result against `build(def)` byte for byte.
pub fn build_streamed(def: &ValidDef) -> StreamedBuilt {
    let built = build(def);
    let specs: Vec<PartSpec> = def
        .parts
        .iter()
        .zip(&built.plaintexts)
        .map(|(p, pt)| PartSpec {
            kind: p.kind,
            name: p.name.map(String::from),
            media: p.media.map(String::from),
            size: pt.len() as u64,
        })
        .collect();
    let message = StreamMessage {
        suite: def.suite,
        profile: def.profile,
        receipt: def.receipt.map(<[u8]>::to_vec),
        gate: def.gate.map(|(kind, data)| Gate {
            kind,
            data: data.to_vec(),
        }),
        sealed: def.sealed,
        msg_type: def.msg_type.into(),
        from: def.from.map(String::from),
        body: def.body.and_then(PartNo::new),
        reply: built.reply_key.clone(),
        parts: &specs,
    };
    let recipients: Vec<RecipientPublicKey<'_>> = built
        .keys
        .iter()
        .map(|r| RecipientPublicKey {
            kid: r.kid.clone(),
            public_key: &r.pair.public_key,
        })
        .collect();
    let mut sealer = Sealer::new(&message, &recipients, Entropy::new(built.seed)).unwrap();
    let header = sealer.header_bytes().to_vec();
    let mut parts: Vec<Vec<Vec<u8>>> = vec![Vec::new(); def.parts.len()];
    let mut offsets = vec![0usize; def.parts.len()];
    while let Some(slot) = sealer.next_chunk() {
        let n = slot.part.get() as usize - 1;
        let data = &built.plaintexts[n][offsets[n]..offsets[n] + slot.data_len];
        offsets[n] += slot.data_len;
        parts[n].push(sealer.seal_chunk(data).unwrap().chunk);
    }
    parts.insert(0, sealer.finish().unwrap());
    drop(recipients);
    assert!(
        join(Header::decode(&header).unwrap(), &parts) == built.sealed.envelope,
        "streamed and in-memory sealing differ for {}",
        def.name
    );
    StreamedBuilt {
        built,
        header,
        parts,
    }
}

/// Opens the whole message: stage 1, then every part.
pub fn open_fully(
    bytes: &[u8],
    keys: &[RecipientKey<'_>],
) -> Result<(Manifest, Vec<Vec<u8>>), Error> {
    let opened: Opened<'_> = open(bytes, keys)?;
    let parts = opened.open_all_parts()?;
    Ok((opened.manifest().clone(), parts))
}

// ---- envelope surgery ----

/// The envelope as owned header and chunks.
pub fn split(bytes: &[u8]) -> (Header, Vec<Vec<Vec<u8>>>) {
    let env = Envelope::decode(bytes).unwrap();
    let parts = env
        .parts()
        .iter()
        .map(|p| p.iter().map(|c| c.to_vec()).collect())
        .collect();
    (env.header().clone(), parts)
}

/// Encodes an envelope from owned header and chunks.
pub fn join(header: Header, parts: &[Vec<Vec<u8>>]) -> Vec<u8> {
    let borrowed = parts
        .iter()
        .map(|p| p.iter().map(Vec::as_slice).collect())
        .collect();
    Envelope::new(header, borrowed).unwrap().encode().unwrap()
}

/// The offset of the header in the envelope bytes.
pub fn header_range(bytes: &[u8]) -> std::ops::Range<usize> {
    let env = Envelope::decode(bytes).unwrap();
    let start = env.header_bytes().as_ptr() as usize - bytes.as_ptr() as usize;
    start..start + env.header_bytes().len()
}

/// One chunk to seal: its index, its final flag and its plaintext.
#[derive(Clone)]
pub struct ChunkPlan {
    pub index: u64,
    pub last: bool,
    pub plaintext: Vec<u8>,
}

/// The S5 split of `data` (its length is the padded size).
pub fn chunk_plan(data: &[u8]) -> Vec<ChunkPlan> {
    let total = data.len() as u64;
    let count = chunk_count(total);
    let mut offset = 0;
    (0..count)
        .map(|i| {
            let len = chunk_plaintext_len(total, i).unwrap();
            let plaintext = data[offset..offset + len].to_vec();
            offset += len;
            ChunkPlan {
                index: i,
                last: i + 1 == count,
                plaintext,
            }
        })
        .collect()
}

/// A whole message laid out for sealing by hand.
pub struct Plan {
    pub header: Header,
    pub part0: Vec<ChunkPlan>,
    pub parts: Vec<Vec<ChunkPlan>>,
}

/// `pt` padded with zeros to `padded` bytes.
pub fn pad(pt: &[u8], padded: u64) -> Vec<u8> {
    let mut out = pt.to_vec();
    out.resize(padded as usize, 0);
    out
}

/// The plan that reproduces `built`'s chunks exactly.
pub fn plan(built: &Built) -> Plan {
    let header = built.header();
    let manifest = built.manifest().encode().unwrap();
    let parts = built
        .plaintexts
        .iter()
        .zip(&header.sizes)
        .map(|(pt, &padded)| chunk_plan(&pad(pt, padded)))
        .collect();
    Plan {
        header,
        part0: chunk_plan(&manifest),
        parts,
    }
}

#[cfg(feature = "hazmat")]
/// `AEAD.Seal(part_key, nonce, "", pt)`, by the library call, without the
/// length rules of `seal_chunk`.
pub fn raw_seal_chunk(key: &[u8; 32], c: &ChunkPlan) -> Vec<u8> {
    let mut out = vec![0u8; c.plaintext.len() + TAG];
    libcrux_chacha20poly1305::encrypt(
        key,
        &c.plaintext,
        &mut out,
        &[],
        &chunk_nonce(c.index, c.last),
    )
    .unwrap();
    out
}

#[cfg(feature = "hazmat")]
/// Seals a plan under `cek` (the sender's view): envelope id from the
/// plan's header, part keys, every chunk.
pub fn seal_plan(plan: &Plan, cek: &ContentKey) -> Vec<u8> {
    let id = EnvelopeId::from_header_bytes(&plan.header.encode().unwrap()).unwrap();
    let prk = Prk::derive(cek, &id).unwrap();
    let mut parts = Vec::new();
    for (n, chunks) in std::iter::once(&plan.part0).chain(&plan.parts).enumerate() {
        let key = prk.part_key(n as u64).unwrap();
        parts.push(
            chunks
                .iter()
                .map(|c| raw_seal_chunk(key.as_bytes(), c))
                .collect(),
        );
    }
    join(plan.header.clone(), &parts)
}

#[cfg(feature = "hazmat")]
/// Seals `built` again after `edit` changes its plan (a sender defect).
pub fn reseal(built: &Built, edit: impl FnOnce(&mut Plan)) -> Vec<u8> {
    let mut p = plan(built);
    edit(&mut p);
    seal_plan(&p, &built.cek())
}

/// Rebuilds `built` after `edit` changes its header or chunks without the
/// content key (a carrier defect).
pub fn restructure(
    built: &Built,
    edit: impl FnOnce(&mut Header, &mut Vec<Vec<Vec<u8>>>),
) -> Vec<u8> {
    let (mut header, mut parts) = split(built.bytes());
    edit(&mut header, &mut parts);
    join(header, &parts)
}

#[cfg(feature = "hazmat")]
fn hpke_kem(suite: SuiteId) -> (KemAlgorithm, KdfAlgorithm) {
    match suite {
        SuiteId::MlKem1024P384 => (KemAlgorithm::MlKem1024P384, KdfAlgorithm::HkdfSha384),
        SuiteId::XWing => (KemAlgorithm::XWingDraft06, KdfAlgorithm::HkdfSha256),
    }
}

#[cfg(feature = "hazmat")]
/// HPKE SealBase with the Nightside `info` and empty `aad`, of any
/// plaintext, straight through hpke-rs.
pub fn hpke_seal(suite: SuiteId, pk: &[u8], pt: &[u8], seed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (kem, kdf) = hpke_kem(suite);
    let mut hpke = Hpke::<HpkeLibcrux>::new_with_rng(
        Mode::Base,
        kem,
        kdf,
        AeadAlgorithm::ChaCha20Poly1305,
        HpkeLibcruxPrng::try_from_seed(seed).unwrap(),
    );
    hpke.seal(
        &HpkePublicKey::new(pk.to_vec()),
        b"nightside v1 wrap",
        b"",
        pt,
        None,
        None,
        None,
    )
    .unwrap()
}

// ---- invalid vector definitions ----

pub struct InvalidDef {
    pub name: &'static str,
    pub base: &'static str,
    /// The S8 reject-table row, quoted.
    pub row: &'static str,
    pub reason: &'static str,
    pub expect: Error,
    /// The defect. `None` for a sender defect without the `hazmat`
    /// feature, which it needs to seal chunks again.
    pub build: Option<fn(&Built) -> Vec<u8>>,
}

pub const ROW_DUP_KID: &str = "The header has two wraps with the same kid";
pub const ROW_SUITE: &str = "The header suite is not one the owner holds a key for";
pub const ROW_NO_KID: &str = "No wrap has a kid of one of the owner's keys for the header's suite";
pub const ROW_HPKE: &str = "No matching wrap opens under HPKE";
pub const ROW_CEK_LEN: &str = "No matching wrap gives a CEK of exactly 32 bytes";
pub const ROW_TAG: &str = "Any chunk's tag fails";
pub const ROW_NON_FINAL: &str = "A non-final chunk is not exactly 1,048,592 bytes";
pub const ROW_FLAG: &str = "The final flag is in the wrong place, or chunks follow a final chunk";
pub const ROW_EMPTY_FINAL: &str =
    "The final chunk of a part is empty and the part has more than one chunk";
pub const ROW_COUNT: &str = "For parts 1 to N, the chunk count or the total opened length does not match the padded size in the header";
pub const ROW_DECODE: &str = "The manifest fails strict decode";
pub const ROW_TRAILING: &str = "Any byte follows the manifest in part 0's plaintext";
pub const ROW_PARTS: &str = "The number of manifest parts differs from the number of header sizes";
pub const ROW_PADME: &str = "Header sizes[n-1] is not Padme(size) of manifest entry n";
pub const ROW_PADDING: &str = "A padding byte is not zero";
pub const ROW_SHA: &str = "SHA-256 of the unpadded part differs from the manifest's sha256";
pub const ROW_TEXT_UTF8: &str = "A part of kind text is not valid UTF-8";
pub const ROW_PART_CHUNKS: &str =
    "The envelope does not hold one part-chunks per part 0 to N (spec/schema.md, Compact envelope)";

/// Every invalid sealed vector, sorted by name.
/// A builder that needs no secret bytes (a carrier defect).
macro_rules! carrier {
    ($f:expr) => {
        Some($f as fn(&Built) -> Vec<u8>)
    };
}

/// A builder that seals chunks again with exported part keys (a sender
/// defect). It exists only with the `hazmat` feature.
#[cfg(feature = "hazmat")]
macro_rules! sender {
    ($f:expr) => {
        Some($f as fn(&Built) -> Vec<u8>)
    };
}

#[cfg(not(feature = "hazmat"))]
macro_rules! sender {
    ($f:expr) => {
        None
    };
}

pub fn invalid_defs() -> Vec<InvalidDef> {
    let mut defs = vec![
        InvalidDef {
            name: "invalid-chunk-after-final",
            base: "xwing-one-recipient",
            row: ROW_FLAG,
            reason: "Part 1 holds a second chunk, sealed with index 1 and flag 1, after its final chunk, so it has more chunks than its padded size gives.",
            expect: Error::ChunkCount,
            build: sender!(|b| {
                reseal(b, |p| {
                    p.parts[0].push(ChunkPlan {
                        index: 1,
                        last: true,
                        plaintext: b"extra".to_vec(),
                    })
                })
            }),
        },
        InvalidDef {
            name: "invalid-chunk-duplicated",
            base: "xwing-one-recipient",
            row: ROW_COUNT,
            reason: "Part 1's only chunk is sent twice, so its chunk count does not match its padded size.",
            expect: Error::ChunkCount,
            build: carrier!(|b| {
                restructure(b, |_, parts| {
                    let c = parts[1][0].clone();
                    parts[1].push(c);
                })
            }),
        },
        InvalidDef {
            name: "invalid-chunk-tag",
            base: "xwing-one-recipient",
            row: ROW_TAG,
            reason: "One ciphertext byte of part 1, chunk 0 is flipped, so its tag fails.",
            expect: Error::OpenFailed,
            build: carrier!(|b| restructure(b, |_, parts| parts[1][0][3] ^= 0x01)),
        },
        InvalidDef {
            name: "invalid-final-chunk-short",
            base: "xwing-one-recipient",
            row: ROW_COUNT,
            reason: "Part 1's final chunk is sealed with 31 plaintext bytes where its padded size of 32 gives 32, so the opened length does not match.",
            expect: Error::ChunkLength,
            build: sender!(|b| {
                reseal(b, |p| {
                    p.parts[0][0].plaintext.pop();
                })
            }),
        },
        InvalidDef {
            name: "invalid-header-byte-changed",
            base: "xwing-one-recipient",
            row: ROW_TAG,
            reason: "The header profile is changed from tip to secret, so the envelope id and every part key change and part 0's tag fails.",
            expect: Error::OpenFailed,
            build: carrier!(|b| restructure(b, |h, _| h.profile = ProfileId::Secret)),
        },
        InvalidDef {
            name: "invalid-manifest-non-shortest",
            base: "xwing-one-recipient",
            row: ROW_DECODE,
            reason: "Part 0's plaintext is the manifest with its map head written in a non-shortest form (0xb8 0x03 for 0xa3), which strict decode rejects.",
            expect: Error::NonShortest,
            build: sender!(|b| {
                reseal(b, |p| {
                    let mut m = b.manifest().encode().unwrap();
                    assert_eq!(m[0], 0xa3);
                    m.splice(0..1, [0xb8, 0x03]);
                    p.part0 = chunk_plan(&m);
                })
            }),
        },
        InvalidDef {
            name: "invalid-manifest-part-count",
            base: "xwing-one-recipient",
            row: ROW_PARTS,
            reason: "The manifest lists no part while the header has one size.",
            expect: Error::PartCount,
            build: sender!(|b| {
                reseal(b, |p| {
                    let mut m = b.manifest();
                    m.parts.clear();
                    m.body = None;
                    p.part0 = chunk_plan(&m.encode().unwrap());
                })
            }),
        },
        InvalidDef {
            name: "invalid-manifest-sha256",
            base: "xwing-one-recipient",
            row: ROW_SHA,
            reason: "The manifest's sha256 for part 1 has one bit flipped.",
            expect: Error::PartHash,
            build: sender!(|b| {
                reseal(b, |p| {
                    let mut m = b.manifest();
                    m.parts[0].sha256.0[0] ^= 0x01;
                    p.part0 = chunk_plan(&m.encode().unwrap());
                })
            }),
        },
        InvalidDef {
            name: "invalid-manifest-trailing-byte",
            base: "xwing-one-recipient",
            row: ROW_TRAILING,
            reason: "Part 0's plaintext is the manifest followed by one 0x00 byte.",
            expect: Error::TrailingBytes,
            build: sender!(|b| {
                reseal(b, |p| {
                    let mut m = b.manifest().encode().unwrap();
                    m.push(0);
                    p.part0 = chunk_plan(&m);
                })
            }),
        },
        InvalidDef {
            name: "invalid-padding-not-zero",
            base: "xwing-one-recipient",
            row: ROW_PADDING,
            reason: "Part 1 (31 bytes, padded to 32) has its padding byte set to 0x01.",
            expect: Error::Padding,
            build: sender!(|b| reseal(b, |p| *p.parts[0][0].plaintext.last_mut().unwrap() = 0x01)),
        },
        InvalidDef {
            name: "invalid-part-missing",
            base: "xwing-one-recipient",
            row: ROW_PART_CHUNKS,
            reason: "The envelope holds part 0 only while the header has one size.",
            expect: Error::PartCount,
            build: carrier!(|b| restructure(b, |_, parts| parts.truncate(1))),
        },
        InvalidDef {
            name: "invalid-part0-final-flag",
            base: "xwing-one-recipient",
            row: ROW_FLAG,
            reason: "Part 0's only chunk is sealed with final flag 0, so no final chunk is delivered.",
            expect: Error::OpenFailed,
            build: sender!(|b| reseal(b, |p| p.part0[0].last = false)),
        },
        InvalidDef {
            name: "invalid-part0-short-non-final",
            base: "xwing-one-recipient",
            row: ROW_NON_FINAL,
            reason: "Part 0 is sealed as two chunks, a 10-byte non-final chunk 0 and a final chunk 1, so a non-final chunk is not 1,048,592 bytes.",
            expect: Error::ChunkLength,
            build: sender!(|b| {
                reseal(b, |p| {
                    let m = b.manifest().encode().unwrap();
                    p.part0 = vec![
                        ChunkPlan {
                            index: 0,
                            last: false,
                            plaintext: m[..10].to_vec(),
                        },
                        ChunkPlan {
                            index: 1,
                            last: true,
                            plaintext: m[10..].to_vec(),
                        },
                    ];
                })
            }),
        },
        InvalidDef {
            name: "invalid-size-not-padme",
            base: "xwing-one-recipient",
            row: ROW_PADME,
            reason: "Header sizes[0] is 40 while Padme of the manifest size 31 is 32; part 1 is padded and sealed to 40 bytes.",
            expect: Error::PaddedSize,
            build: sender!(|b| {
                reseal(b, |p| {
                    p.header.sizes[0] = 40;
                    p.parts[0] = chunk_plan(&pad(&b.plaintexts[0], 40));
                })
            }),
        },
        InvalidDef {
            name: "invalid-suite-not-held",
            base: "xwing-one-recipient",
            row: ROW_SUITE,
            reason: "The header suite is changed to mlkem1024-p384 while the owner holds xwing keys only.",
            expect: Error::SuiteNotHeld,
            build: carrier!(|b| restructure(b, |h, _| h.suite = SuiteId::MlKem1024P384)),
        },
        InvalidDef {
            name: "invalid-text-not-utf8",
            base: "xwing-one-recipient",
            row: ROW_TEXT_UTF8,
            reason: "Part 1, of kind text, ends in 0xc0 0xae (an overlong encoding of '.') instead of '.', which is not valid UTF-8; its manifest size (32) and sha256 match those bytes, so every other check passes.",
            expect: Error::InvalidUtf8,
            build: sender!(|b| {
                let mut text = b.plaintexts[0].clone();
                assert_eq!(text.pop(), Some(b'.'));
                text.extend_from_slice(&[0xc0, 0xae]);
                reseal(b, |p| {
                    let mut m = b.manifest();
                    m.parts[0].size = text.len() as u64;
                    m.parts[0].sha256.0 = sha256(&text);
                    p.part0 = chunk_plan(&m.encode().unwrap());
                    assert_eq!(p.header.sizes[0], text.len() as u64);
                    p.parts[0] = chunk_plan(&text);
                })
            }),
        },
        InvalidDef {
            name: "invalid-wrap-cek-31-bytes",
            base: "xwing-one-recipient",
            row: ROW_CEK_LEN,
            reason: "The only wrap is a valid HPKE seal of 31 bytes (key 47 bytes), so no wrap gives a 32-byte content key.",
            expect: Error::OpenFailed,
            build: sender!(|b| {
                let cek = b.cek();
                reseal(b, |p| {
                    let (enc, key) = hpke_seal(
                        b.def.suite,
                        &b.keys[0].pair.public_key,
                        &cek.as_bytes()[..31],
                        seed("nightside sealed vector invalid-wrap-cek-31-bytes"),
                    );
                    p.header.wraps[0].enc = enc;
                    p.header.wraps[0].key = key;
                })
            }),
        },
        InvalidDef {
            name: "invalid-wrap-does-not-open",
            base: "xwing-one-recipient",
            row: ROW_HPKE,
            reason: "One byte of the only wrap's key is flipped, so HPKE open fails.",
            expect: Error::OpenFailed,
            build: carrier!(|b| restructure(b, |h, _| h.wraps[0].key[0] ^= 0x01)),
        },
        InvalidDef {
            name: "invalid-wrap-kid-changed",
            base: "xwing-one-recipient",
            row: ROW_NO_KID,
            reason: "The only wrap's kid is changed from k1 to k9, so no wrap matches the owner's kid.",
            expect: Error::NoMatchingWrap,
            build: carrier!(|b| restructure(b, |h, _| h.wraps[0].kid = Kid::new(b"k9").unwrap())),
        },
        InvalidDef {
            name: "invalid-wrap-kid-duplicated",
            base: "xwing-three-recipients",
            row: ROW_DUP_KID,
            reason: "The second wrap's kid is changed from k2 to k1, so two wraps share a kid.",
            expect: Error::DuplicateKid,
            build: carrier!(|b| {
                let mut bytes = b.bytes().to_vec();
                let range = header_range(&bytes);
                let pattern = [0xa3, 0x01, 0x42, b'k', b'2'];
                let hits: Vec<usize> = (range.start..range.end - pattern.len())
                    .filter(|&i| bytes[i..i + pattern.len()] == pattern)
                    .collect();
                assert_eq!(hits.len(), 1);
                bytes[hits[0] + 4] = b'1';
                bytes
            }),
        },
    ];
    defs.sort_by_key(|d| d.name);
    defs
}

// ---- JSON, by hand ----

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn recipients_json(out: &mut String, keys: &[Recipient]) {
    out.push_str("  \"recipients\": [\n");
    for (i, r) in keys.iter().enumerate() {
        writeln!(
            out,
            "    {{\"kid\": \"{}\", \"public_key\": \"{}\", \"private_key\": \"{}\"}}{}",
            hex(r.kid.as_bytes()),
            hex(&r.pair.public_key),
            hex(r.pair.private_key.as_bytes()),
            if i + 1 < keys.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n");
    writeln!(
        out,
        "  \"private_key_note\": {},",
        json_str(PRIVATE_KEY_NOTE)
    )
    .unwrap();
}

#[cfg(feature = "hazmat")]
/// NAME.json of a valid vector.
pub fn valid_json(b: &Built) -> String {
    let header = Envelope::decode(b.bytes()).unwrap();
    let header_bytes = header.header_bytes();
    let cek = b.cek();
    let prk = Prk::derive(&cek, &b.sealed.envelope_id).unwrap();
    let manifest = b.manifest();
    let mut out = String::from("{\n");
    writeln!(out, "  \"name\": {},", json_str(b.def.name)).unwrap();
    writeln!(out, "  \"description\": {},", json_str(b.def.description)).unwrap();
    writeln!(out, "  \"suite\": {},", json_str(b.def.suite.name())).unwrap();
    writeln!(out, "  \"profile\": {},", json_str(b.def.profile.name())).unwrap();
    recipients_json(&mut out, &b.keys);
    writeln!(out, "  \"seed\": \"{}\",", hex(&b.seed)).unwrap();
    writeln!(out, "  \"seed_note\": {},", json_str(SEED_NOTE)).unwrap();
    writeln!(out, "  \"cek\": \"{}\",", hex(cek.as_bytes())).unwrap();
    writeln!(
        out,
        "  \"envelope_id\": \"{}\",",
        hex(&b.sealed.envelope_id.0)
    )
    .unwrap();
    writeln!(out, "  \"prk\": \"{}\",", hex(prk.as_bytes())).unwrap();
    out.push_str("  \"part_keys\": [\n");
    let n = b.plaintexts.len();
    for i in 0..=n {
        writeln!(
            out,
            "    \"{}\"{}",
            hex(prk.part_key(i as u64).unwrap().as_bytes()),
            if i < n { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n");
    writeln!(out, "  \"header\": \"{}\",", hex(header_bytes)).unwrap();
    writeln!(
        out,
        "  \"manifest\": \"{}\",",
        hex(&manifest.encode().unwrap())
    )
    .unwrap();
    out.push_str("  \"parts\": [");
    if n == 0 {
        out.push_str("]\n");
    } else {
        out.push('\n');
    }
    for (i, (pt, padded)) in b.plaintexts.iter().zip(&header.header().sizes).enumerate() {
        write!(
            out,
            "    {{\"part\": {}, \"size\": {}, \"padded\": {}, \"sha256\": \"{}\", ",
            i + 1,
            pt.len(),
            padded,
            hex(&sha256(pt))
        )
        .unwrap();
        if pt.len() <= INLINE_MAX {
            write!(out, "\"plaintext\": \"{}\"}}", hex(pt)).unwrap();
        } else {
            assert_eq!(*pt, rule_bytes(pt.len()));
            write!(out, "\"plaintext_rule\": {}}}", json_str(RULE)).unwrap();
        }
        out.push_str(if i + 1 < n { ",\n" } else { "\n  ]\n" });
    }
    out.push_str("}\n");
    out
}

/// invalid/NAME.json.
pub fn invalid_json(d: &InvalidDef, base: &Built) -> String {
    let mut out = String::from("{\n");
    writeln!(out, "  \"name\": {},", json_str(d.name)).unwrap();
    writeln!(out, "  \"base\": {},", json_str(d.base)).unwrap();
    writeln!(out, "  \"reason\": {},", json_str(d.reason)).unwrap();
    writeln!(out, "  \"row\": {},", json_str(d.row)).unwrap();
    writeln!(out, "  \"suite\": {},", json_str(base.def.suite.name())).unwrap();
    recipients_json(&mut out, &base.keys);
    // recipients_json ends with a comma; close with the expectation.
    out.push_str("  \"expect\": \"open fails\"\n}\n");
    out
}

#[cfg(feature = "hazmat")]
/// The index.json entry of a vector defined by rule: what NAME.json holds
/// for a stored vector, with part 0 in full and, in place of the
/// envelope, the length and SHA-256 of every chunk and of the envelope.
pub fn streamed_json(s: &StreamedBuilt) -> String {
    let b = &s.built;
    let cek = b.cek();
    let prk = Prk::derive(&cek, &b.sealed.envelope_id).unwrap();
    let manifest = b.manifest();
    let header = Header::decode(&s.header).unwrap();
    let q = |v: &[u8]| format!("\"{}\"", hex(v));
    let list = |items: Vec<String>, indent: &str| {
        let mut out = String::from("[\n");
        let n = items.len();
        for (i, item) in items.into_iter().enumerate() {
            writeln!(out, "{indent}  {item}{}", if i + 1 < n { "," } else { "" }).unwrap();
        }
        out.push_str(indent);
        out.push(']');
        out
    };
    let mut f: Vec<(&str, String)> = vec![
        ("name", json_str(b.def.name)),
        ("description", json_str(b.def.description)),
        ("suite", json_str(b.def.suite.name())),
        ("profile", json_str(b.def.profile.name())),
        (
            "recipients",
            list(
                b.keys
                    .iter()
                    .map(|r| {
                        format!(
                            "{{\"kid\": {}, \"public_key\": {}, \"private_key\": {}}}",
                            q(r.kid.as_bytes()),
                            q(&r.pair.public_key),
                            q(r.pair.private_key.as_bytes())
                        )
                    })
                    .collect(),
                "      ",
            ),
        ),
        ("private_key_note", json_str(PRIVATE_KEY_NOTE)),
        ("seed", q(&b.seed)),
        ("seed_note", json_str(SEED_NOTE)),
        ("cek", q(cek.as_bytes())),
        ("envelope_id", q(&b.sealed.envelope_id.0)),
        ("prk", q(prk.as_bytes())),
        (
            "part_keys",
            list(
                (0..s.parts.len())
                    .map(|n| q(prk.part_key(n as u64).unwrap().as_bytes()))
                    .collect(),
                "      ",
            ),
        ),
        ("header", q(&s.header)),
        ("manifest", q(&manifest.encode().unwrap())),
        (
            "part0",
            list(s.parts[0].iter().map(|c| q(c)).collect(), "      "),
        ),
    ];
    let parts = b
        .plaintexts
        .iter()
        .zip(&header.sizes)
        .zip(&s.parts[1..])
        .enumerate()
        .map(|(i, ((pt, padded), chunks))| {
            assert_eq!(*pt, rule_bytes(pt.len()));
            let chunks = chunks
                .iter()
                .enumerate()
                .map(|(index, c)| {
                    format!(
                        "{{\"index\": {index}, \"length\": {}, \"sha256\": {}}}",
                        c.len(),
                        q(&sha256(c))
                    )
                })
                .collect();
            format!(
                "{{\"part\": {}, \"size\": {}, \"padded\": {}, \"sha256\": {}, \"plaintext_rule\": {}, \"chunks\": {}}}",
                i + 1,
                pt.len(),
                padded,
                q(&sha256(pt)),
                json_str(RULE),
                list(chunks, "        ")
            )
        })
        .collect();
    f.push(("parts", list(parts, "      ")));
    f.push((
        "envelope",
        format!(
            "{{\"length\": {}, \"sha256\": {}}}",
            b.sealed.envelope.len(),
            q(&sha256(&b.sealed.envelope))
        ),
    ));
    let mut out = String::from("    {\n");
    let n = f.len();
    for (i, (key, value)) in f.into_iter().enumerate() {
        writeln!(
            out,
            "      \"{key}\": {value}{}",
            if i + 1 < n { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("    }");
    out
}

/// index.json. `streamed` holds the rendered entries of the vectors
/// defined by rule ([`streamed_json`]); they come first, before `valid`.
pub fn index_json(
    streamed: &[String],
    valid: &[ValidDef],
    invalid: &[InvalidDef],
    suite_of: impl Fn(&str) -> SuiteId,
) -> String {
    let mut out = String::from("{\n");
    if !streamed.is_empty() {
        out.push_str("  \"streamed\": [\n");
        for (i, entry) in streamed.iter().enumerate() {
            out.push_str(entry);
            out.push_str(if i + 1 < streamed.len() { ",\n" } else { "\n" });
        }
        out.push_str("  ],\n");
    }
    out.push_str("  \"valid\": [\n");
    for (i, d) in valid.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"suite\": {}, \"description\": {}}}{}",
            json_str(d.name),
            json_str(&format!("{}.cbor", d.name)),
            json_str(d.suite.name()),
            json_str(d.description),
            if i + 1 < valid.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"invalid\": [\n");
    for (i, d) in invalid.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"suite\": {}, \"base\": {}, \"reason\": {}}}{}",
            json_str(d.name),
            json_str(&format!("invalid/{}.cbor", d.name)),
            json_str(suite_of(d.base).name()),
            json_str(d.base),
            json_str(d.reason),
            if i + 1 < invalid.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ]\n}\n");
    out
}

#[cfg(feature = "hazmat")]
/// Every file of test-vectors/v1/sealed/, path relative to it, with its
/// contents.
pub fn all_files() -> Vec<(String, Vec<u8>)> {
    let valid = valid_defs();
    let invalid = invalid_defs();
    let built: Vec<Built> = valid.iter().map(build).collect();
    let find = |name: &str| built.iter().find(|b| b.def.name == name).unwrap();
    let mut files = Vec::new();
    for b in &built {
        files.push((format!("{}.cbor", b.def.name), b.bytes().to_vec()));
        files.push((format!("{}.json", b.def.name), valid_json(b).into_bytes()));
    }
    for d in &invalid {
        let base = find(d.base);
        files.push((
            format!("invalid/{}.cbor", d.name),
            (d.build.expect("every builder exists with hazmat"))(base),
        ));
        files.push((
            format!("invalid/{}.json", d.name),
            invalid_json(d, base).into_bytes(),
        ));
    }
    let streamed: Vec<String> = streamed_defs()
        .iter()
        .map(|d| streamed_json(&build_streamed(d)))
        .collect();
    files.push((
        "index.json".into(),
        index_json(&streamed, &valid, &invalid, |n| find(n).def.suite).into_bytes(),
    ));
    files.sort();
    files
}

/// The chunk size, re-exported for tests.
pub const CHUNK_LEN: usize = CHUNK;
