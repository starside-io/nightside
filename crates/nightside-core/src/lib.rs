// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The Nightside protocol core: seal, open, chunks, descriptor.
//!
//! This crate takes bytes and returns bytes. It does no I/O: no network,
//! no files, and no clock it is not given.
//!
//! # Features
//!
//! With no feature, the crate is the wire format only: the deterministic
//! CBOR codec, the id registries, the wire objects, Padme
//! ([`padme()`]), the chunk layout arithmetic ([`chunk`]), the envelope
//! head and the compact envelope length ([`envelope_head`]), base64url
//! ([`base64url`]) and the owner request objects of
//! spec/carriers/http.md H7 ([`owner_request`]), without signing or
//! verifying, and the CLI's `reply-to` file ([`reply_file`]). It has no
//! dependency.
//!
//! - `seal`: whole-message sealing (`sealing::seal`, spec/sealing.md
//!   S7), sealing by streaming, part by part and chunk by chunk
//!   (`sealer::Sealer`, S7 "Streaming", spec/carriers/http.md H30), and
//!   the primitives they use: the envelope id, part keys, sealing
//!   one chunk, and wrapping a content key for one recipient (HPKE). Also
//!   verifying the owner signatures on a descriptor and its owner
//!   fingerprint, since a sender checks a descriptor before sealing to it,
//!   and verifying an owner request (spec/carriers/http.md, H7), which an
//!   HTTP drop needs and which uses the same verification code.
//! - `open`: whole-message opening in two stages (`opening::open` and
//!   `opening::Opened::open_part`, S8), opening from the envelope head and
//!   then chunk by chunk (`opener::open_head`, `opener::PartOpener`, S8,
//!   S15, H28, H30), recipient key pairs, and the
//!   primitives it uses: the envelope id, part keys, opening one chunk,
//!   and unwrapping a content key. Also owner key generation, signing a
//!   descriptor, everything `seal` offers for descriptors, and the CLI's
//!   key file as bytes (`key_file`).
//! - `archive-suites`: reserved for the reserved suites (FrodoKEM, HQC).
//!   It currently enables no code.
//! - `hazmat`: exports secret key material as bytes (`as_bytes` on the
//!   content key, PRK and part keys) for test vector generation and
//!   interoperability debugging only. Enables no dependency.
//! - `std`: links the standard library and forwards `std` to the HPKE
//!   crates. Nothing requires it.
//!
//! `seal` and `open` each pull in libcrux and hpke-rs on its libcrux
//! backend. The crate never reads a system random number generator: every
//! operation that needs randomness takes 32 bytes of caller entropy.
//!
//! # Example
//!
//! Seal a message for one recipient, then open it as the owner.
//!
//! ```
//! # #[cfg(all(feature = "seal", feature = "open"))]
//! # fn main() -> Result<(), nightside_core::Error> {
//! use nightside_core::{
//!     Entropy, Kid, Message, MessagePart, PartKind, PartNo, ProfileId, RecipientKey,
//!     RecipientPublicKey, SuiteId, generate_key_pair, open, seal,
//! };
//!
//! // The owner's key pair, published in its descriptor under kid "k1".
//! // Real entropy comes from a CSPRNG; fixed bytes keep this example short.
//! let pair = generate_key_pair(SuiteId::XWing, Entropy::new([1; 32]))?;
//! let kid = Kid::new(b"k1")?;
//!
//! // The sender seals one text part to that key.
//! let parts = [MessagePart {
//!     kind: PartKind::Text,
//!     name: None,
//!     media: Some("text/plain".into()),
//!     plaintext: b"Meet at the north gate at nine.",
//! }];
//! let message = Message {
//!     suite: SuiteId::XWing,
//!     profile: ProfileId::Tip,
//!     receipt: None,
//!     gate: None,
//!     sealed: None,
//!     msg_type: "tip/v1".into(),
//!     from: None,
//!     body: PartNo::new(1),
//!     reply: None,
//!     parts: &parts,
//! };
//! let recipients = [RecipientPublicKey { kid: kid.clone(), public_key: &pair.public_key }];
//! let sealed = seal(&message, &recipients, Entropy::new([2; 32]))?;
//!
//! // The owner opens the manifest (stage 1), then the part (stage 2).
//! let keys = [RecipientKey { kid, private_key: &pair.private_key }];
//! let opened = open(&sealed.envelope, &keys)?;
//! assert_eq!(opened.envelope_id(), &sealed.envelope_id);
//! assert_eq!(opened.manifest().msg_type, "tip/v1");
//! let part = opened.open_part(PartNo::new(1).ok_or(nightside_core::Error::OutOfRange)?)?;
//! assert_eq!(part, b"Meet at the north gate at nine.");
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "seal", feature = "open")))]
//! # fn main() {}
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod base32;
pub mod base64url;
pub mod cbor;
pub mod chunk;
pub mod descriptor;
pub mod envelope;
pub mod envelope_head;
#[cfg(any(feature = "seal", feature = "open"))]
pub mod envelope_id;
pub mod error;
pub mod fingerprint;
pub mod header;
pub mod ids;
#[cfg(feature = "open")]
pub mod key_file;
pub mod manifest;
#[cfg(feature = "open")]
pub mod opener;
#[cfg(feature = "open")]
pub mod opening;
#[cfg(feature = "open")]
pub mod owner_key;
pub mod owner_request;
pub mod padme;
#[cfg(any(feature = "seal", feature = "open"))]
pub mod part_key;
#[cfg(any(feature = "receipt", feature = "seal", feature = "open"))]
pub mod phrase;
pub mod receipt;
#[cfg(any(feature = "seal", feature = "open"))]
pub mod receipt_key;
#[cfg(feature = "open")]
pub mod recipient_key;
pub mod reply;
pub mod reply_file;
#[cfg(feature = "seal")]
pub mod sealer;
#[cfg(feature = "seal")]
pub mod sealing;
#[cfg(any(feature = "seal", feature = "open"))]
pub mod secret;
#[cfg(any(feature = "seal", feature = "open"))]
pub mod signature;
pub mod types;
#[cfg(any(feature = "seal", feature = "open"))]
mod utf8;
#[cfg(any(feature = "seal", feature = "open"))]
pub mod wrap;

#[cfg(all(test, any(feature = "seal", feature = "open")))]
mod hpke_pq_vectors;

#[cfg(feature = "open")]
pub use chunk::open_chunk;
#[cfg(feature = "seal")]
pub use chunk::seal_chunk;
pub use chunk::{
    CHUNK, FULL, TAG, chunk_count, chunk_nonce, chunk_plaintext_len, sealed_chunk_len,
    sealed_part_len,
};
pub use descriptor::{
    Carrier, DESCRIPTOR_CONTEXT, Descriptor, LAUNCH_SIG_ALGS, Limits, OwnerKey, OwnerSig,
    ProfileRules, Profiles, Recipient, UnsignedDescriptor,
};
pub use envelope::{Chunk, Envelope, PartChunks};
pub use envelope_head::{EnvelopeHead, compact_envelope_len};
#[cfg(any(feature = "seal", feature = "open"))]
pub use envelope_id::{ENVELOPE_ID_LEN, ENVELOPE_ID_TEXT_LEN, EnvelopeId};
pub use error::Error;
pub use fingerprint::{FINGERPRINT_LEN, FINGERPRINT_TEXT_LEN, Fingerprint};
pub use header::{Gate, Header, Wrap};
pub use ids::{
    CarrierKind, GateKind, PartKind, ProfileId, RESERVED_SUITE_NAMES, SealingMode, SigAlg, SuiteId,
    WIRE_VERSION,
};
pub use manifest::{Manifest, PartEntry, PartNo};
#[cfg(feature = "open")]
pub use opener::{AcceptedPart, OpenedHead, PartOpener, Provisional, open_head};
#[cfg(feature = "open")]
pub use opening::{Opened, RecipientKey, open};
#[cfg(feature = "open")]
pub use owner_key::{OWNER_SEED_LEN, OwnerKeyPair, OwnerPrivateKey, generate_owner_keys};
#[cfg(feature = "open")]
pub use owner_request::sign_owner_request;
pub use owner_request::{
    AUTHORIZATION_MAX_LEN, AUTHORIZATION_SCHEME, OwnerAuth, OwnerRequest, REQUEST_CONTEXT,
    REQUEST_NONCE_LEN, REQUEST_WINDOW, ReceivedRequest, RequestParts,
};
#[cfg(any(feature = "seal", feature = "open"))]
pub use owner_request::{body_hash, verify_authorization, verify_owner_auth};
pub use padme::padme;
#[cfg(any(feature = "seal", feature = "open"))]
pub use part_key::{PART_INFO, PartKey, Prk};
#[cfg(any(feature = "receipt", feature = "seal", feature = "open"))]
pub use phrase::ReceiptPhrase;
#[cfg(feature = "receipt")]
pub use phrase::eff_large_wordlist;
pub use receipt::{
    ID_PREFIX, PHRASE_MAX_LEN, PHRASE_WORDS, RECEIPT_ID_LEN, RECEIPT_SALT, RECEIPT_TEXT_LEN,
    RECEIPT_TOKEN_LEN, REPLY_INFO, ReceiptId, ReceiptState, ReceiptStatus, TOKEN_INFO,
    WORD_MAX_LEN, WORDLIST_LEN,
};
#[cfg(feature = "seal")]
pub use receipt_key::seal_with_receipt;
#[cfg(any(feature = "seal", feature = "open"))]
pub use receipt_key::{ReceiptSecret, ReceiptToken, ReplySeed};
#[cfg(feature = "open")]
pub use recipient_key::{KeyPair, PrivateKey, generate_key_pair};
#[cfg(any(feature = "seal", feature = "open"))]
pub use reply::verify_reply;
pub use reply::{
    REPLY_CONTEXT, REPLY_KID, REPLY_MSG_TYPE, ReplyObject, ReplyTarget, allows_replies,
    check_reply_header, check_reply_manifest, reply_signing_bytes,
};
#[cfg(feature = "seal")]
pub use reply::{ReplyMessage, seal_reply};
#[cfg(feature = "open")]
pub use reply::{open_reply, open_verified_reply, sign_reply};
#[cfg(feature = "seal")]
pub use sealer::{ChunkSlot, PartSpec, SealedChunk, Sealer, StreamMessage};
#[cfg(feature = "seal")]
pub use sealing::{Message, MessagePart, RecipientPublicKey, Sealed, seal};
#[cfg(any(feature = "seal", feature = "open"))]
pub use secret::{ContentKey, Entropy};
#[cfg(any(feature = "seal", feature = "open"))]
pub use signature::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SIGNATURE_LEN,
};
pub use types::{HpkePublic, IdMap, KID_MAX_LEN, KID_MIN_LEN, Kid, Sha256};
#[cfg(feature = "open")]
pub use wrap::unwrap_content_key;
#[cfg(any(feature = "seal", feature = "open"))]
pub use wrap::{WRAP_INFO, WRAPPED_KEY_LEN, enc_len, public_key_len};
#[cfg(feature = "seal")]
pub use wrap::{WrappedKey, wrap_content_key};
