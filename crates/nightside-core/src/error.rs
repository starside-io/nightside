// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The error type shared by the codec, the id registries and the
//! cryptographic primitives.

use core::fmt;

/// Everything that can go wrong while encoding or decoding wire bytes, or
/// in a cryptographic primitive.
///
/// Every error is fatal for the value being decoded. After a decoder
/// returns one, its state is unspecified and the caller must drop it.
///
/// No error carries data, so none can carry secret bytes. Every failure to
/// open (an AEAD tag that does not verify, an HPKE open that fails, an
/// unwrapped key of the wrong length) is the one variant
/// [`Error::OpenFailed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input ended inside an item head or its argument.
    Truncated,
    /// Bytes follow the single top-level item.
    TrailingBytes,
    /// A declared string, array or map length is larger than the input left.
    LengthExceedsInput,
    /// An integer or length head is not in its shortest form.
    NonShortest,
    /// An indefinite-length string, array or map.
    Indefinite,
    /// Additional information 28 to 30, or 31 on an integer.
    ReservedAdditionalInfo,
    /// A floating-point number.
    Float,
    /// A tag (major type 6).
    Tag,
    /// The simple value `false`. Optional flags are absent instead.
    False,
    /// The simple value `null`. Optional fields are absent instead.
    Null,
    /// The simple value `undefined`.
    Undefined,
    /// A simple value other than `true`, `false`, `null` or `undefined`.
    SimpleValue,
    /// A break code (0xff) outside an indefinite-length item.
    Break,
    /// A text string that is not valid UTF-8, or the plaintext of a part
    /// of kind `text` that is not valid UTF-8 (spec/sealing.md, S16).
    InvalidUtf8,
    /// A well-formed item of a different type than the caller asked for.
    UnexpectedType,
    /// An integer that does not fit the type the caller asked for.
    OutOfRange,
    /// Map keys are not in bytewise order of their encoded form.
    UnsortedKeys,
    /// The same map key appears twice.
    DuplicateKey,
    /// A map holds a key the caller did not ask for.
    UnknownKey,
    /// A required map key is absent.
    MissingKey,
    /// The caller asked for map keys out of their encoded order.
    KeyRequestOrder,
    /// A container or map value closure wrote or read a number of items
    /// different from what the container holds or requires.
    ItemCount,
    /// Containers nest deeper than [`crate::cbor::MAX_DEPTH`].
    DepthExceeded,
    /// An integer that names no entry in its id registry.
    UnknownId,
    /// A `v` field other than [`crate::WIRE_VERSION`].
    UnsupportedVersion,
    /// An array or map the schema marks `+` (one or more) is empty.
    Empty,
    /// A byte string whose length is outside the size the schema or
    /// spec/sealing.md gives it: a `kid` (1 to 16 bytes), a `sha256` (32
    /// bytes), a wrap's `enc` or `key` (S2), a recipient public key, or a
    /// private key.
    InvalidLength,
    /// The descriptor's `owner` does not hold exactly the launch algorithms
    /// (-19 and -50), or its `sig` does not hold exactly the algorithms of
    /// `owner`.
    AlgorithmSet,
    /// An owner signature on the descriptor does not verify (spec/schema.md,
    /// "Owner key, signature and fingerprint"). Deliberately one variant
    /// for either algorithm.
    SignatureInvalid,
    /// The descriptor's `owner` is not the public key of the owner private
    /// key asked to sign it.
    OwnerKeyMismatch,
    /// Text that is not lowercase unpadded base32 in canonical form: a
    /// character outside the alphabet (uppercase and `=` included), a
    /// length no byte string encodes to, or non-zero unused trailing bits.
    InvalidBase32,
    /// Two wraps in a header, or two recipients in a descriptor, share a
    /// `kid` (spec/sealing.md, S13).
    DuplicateKid,
    /// A chunk whose length spec/sealing.md S5 does not allow: plaintext
    /// longer than `CHUNK`, a non-final chunk that is not full, a sealed
    /// chunk shorter than `TAG` or longer than `FULL`, a chunk of a part
    /// 1 to N whose length is not the one its padded size gives, or an
    /// empty final chunk in a part of more than one chunk.
    ChunkLength,
    /// Opening failed: a chunk tag or an HPKE open did not verify, or an
    /// unwrapped content key is not 32 bytes (spec/sealing.md S5, S8).
    /// Deliberately one variant, so a failure says nothing about why.
    OpenFailed,
    /// A private key used with a suite it does not belong to.
    SuiteMismatch,
    /// The cryptographic library refused an operation that is not an
    /// open: for example a public key the KEM rejects, or a generator that
    /// refused its seed.
    CryptoLibrary,
    /// The owner holds no private key for the header's suite
    /// (spec/sealing.md S8 step 1).
    SuiteNotHeld,
    /// No wrap in the header has the kid of one of the owner's keys for
    /// the header's suite (S8 step 1).
    NoMatchingWrap,
    /// A part count does not match: the manifest's `parts` and the
    /// header's `sizes` differ in length (S8 step 5), or the envelope does
    /// not hold exactly one `part-chunks` per part 0 to N.
    PartCount,
    /// A header `sizes[n-1]` is not Padme of manifest entry n's `size`
    /// (S6, S8 steps 5 and 6).
    PaddedSize,
    /// A part 1 to N does not have the number of chunks its padded size
    /// gives (S5, S8 step 6).
    ChunkCount,
    /// A padding byte of a part is not zero (S6, S8 step 6).
    Padding,
    /// The SHA-256 of a part's unpadded plaintext differs from the
    /// manifest's `sha256` (S8 step 6).
    PartHash,
    /// Owner request authentication failed (spec/carriers/http.md, H7,
    /// "Verifying"). Deliberately one variant for every check, so a
    /// failure says nothing about which check failed.
    RequestAuth,
    /// Text that is not base64url without padding in canonical form
    /// (RFC 4648 section 5): a character outside the URL-safe alphabet
    /// (`+`, `/` and `=` included), a length no byte string encodes to, or
    /// non-zero unused trailing bits.
    InvalidBase64,
    /// A descriptor's `profiles` sets `archive` on a profile other than
    /// `tip` (spec/schema.md, "Archive only on tip").
    ArchiveNotAllowed,
    /// A part streamed to a `Sealer` (feature `seal`) is not exactly the size
    /// declared for it (spec/carriers/http.md, H30): a slice longer or
    /// shorter than the next chunk's share of the part, a chunk after the
    /// last one, or `finish` before every part is complete.
    PartSize,
    /// A receipt phrase that is not exactly ten words of the EFF large
    /// wordlist in canonical form (spec/sealing.md S17, schema decision
    /// 39): another number of words, a word not on the list, a character
    /// outside ASCII, or bytes that are not the canonical lowercase,
    /// single-space form.
    InvalidPhrase,
    /// A receipt or reply key asked for where spec/sealing.md S18 forbids
    /// one: on a profile whose "Replies" column says No (`secret`, `file`,
    /// `report`, `hook`), or on a message that already sets the header's
    /// `receipt` or the manifest's `reply` itself.
    ReceiptNotAllowed,
    /// A reply whose envelope does not have the shape of spec/sealing.md
    /// S18: not exactly one wrap with kid `reply`, a `receipt`, `gate` or
    /// `sealed` field, a manifest type other than `reply/v1`, or a manifest
    /// with a `reply` key of its own.
    ReplyShape,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "input truncated",
            Self::TrailingBytes => "trailing bytes after the top-level item",
            Self::LengthExceedsInput => "declared length is larger than the input",
            Self::NonShortest => "integer or length not in shortest form",
            Self::Indefinite => "indefinite length",
            Self::ReservedAdditionalInfo => "reserved additional information value",
            Self::Float => "floating-point value",
            Self::Tag => "tag",
            Self::False => "simple value false",
            Self::Null => "simple value null",
            Self::Undefined => "simple value undefined",
            Self::SimpleValue => "unsupported simple value",
            Self::Break => "break code",
            Self::InvalidUtf8 => "text string is not valid UTF-8",
            Self::UnexpectedType => "unexpected item type",
            Self::OutOfRange => "integer out of range",
            Self::UnsortedKeys => "map keys out of order",
            Self::DuplicateKey => "duplicate map key",
            Self::UnknownKey => "unknown map key",
            Self::MissingKey => "missing map key",
            Self::KeyRequestOrder => "map keys requested out of order",
            Self::ItemCount => "wrong number of items in a container",
            Self::DepthExceeded => "nesting too deep",
            Self::UnknownId => "unknown registry id",
            Self::UnsupportedVersion => "unsupported wire version",
            Self::Empty => "empty list where one or more entries are required",
            Self::InvalidLength => "byte string length outside its schema size",
            Self::AlgorithmSet => "owner key or signature algorithms do not match",
            Self::SignatureInvalid => "owner signature does not verify",
            Self::OwnerKeyMismatch => "owner key does not match the private key",
            Self::InvalidBase32 => "invalid base32 text",
            Self::DuplicateKid => "duplicate kid",
            Self::ChunkLength => "chunk length not allowed",
            Self::OpenFailed => "open failed",
            Self::SuiteMismatch => "key belongs to another suite",
            Self::CryptoLibrary => "cryptographic library error",
            Self::SuiteNotHeld => "no private key for the header suite",
            Self::NoMatchingWrap => "no wrap for any of the owner's kids",
            Self::PartCount => "part count mismatch",
            Self::PaddedSize => "padded size is not Padme of the part size",
            Self::ChunkCount => "chunk count does not match the padded size",
            Self::Padding => "non-zero padding byte",
            Self::PartHash => "part SHA-256 mismatch",
            Self::RequestAuth => "owner request authentication failed",
            Self::InvalidBase64 => "invalid base64url text",
            Self::ArchiveNotAllowed => "archive set on a profile other than tip",
            Self::PartSize => "part is not the size declared for it",
            Self::InvalidPhrase => "not a receipt phrase of ten listed words",
            Self::ReceiptNotAllowed => "receipt not allowed for this message",
            Self::ReplyShape => "reply envelope does not have the reply shape",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
