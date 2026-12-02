// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The error type shared by the codec and the id registries.

use core::fmt;

/// Everything that can go wrong while encoding or decoding wire bytes.
///
/// Every error is fatal for the value being decoded. After a decoder
/// returns one, its state is unspecified and the caller must drop it.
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
    /// A text string that is not valid UTF-8.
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
    /// A byte string whose length is outside the size the schema gives it:
    /// a `kid` (1 to 16 bytes) or a `sha256` (32 bytes).
    InvalidLength,
    /// The descriptor's `owner` does not hold exactly the launch algorithms
    /// (-19 and -50), or its `sig` does not hold exactly the algorithms of
    /// `owner`.
    AlgorithmSet,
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
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
