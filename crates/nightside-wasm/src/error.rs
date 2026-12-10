// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The one error type of this crate. Its `Display` text is the message of
//! the JavaScript `Error` a call throws, and its [`Code`] the `code`
//! property of that `Error`.

use alloc::string::String;
use core::fmt;

/// A stable, machine-readable name for why a call failed. Callers branch
/// on these; the message text may change at any time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// The descriptor does not decode strictly, its owner signatures do not
    /// verify, or (drop build) a drop must not start with it.
    DescriptorInvalid,
    /// A fingerprint given is not 52 characters of lowercase base32.
    FingerprintInvalid,
    /// The descriptor's owner fingerprint is not the expected or pinned
    /// one.
    FingerprintMismatch,
    /// The message type given is not one the descriptor accepts, or none
    /// was given and it accepts several.
    TypeRefused,
    /// The profile given is unknown or not offered, or none was given and
    /// the descriptor offers several.
    ProfileRefused,
    /// The suite given is unknown, reserved or not listed.
    SuiteRefused,
    /// No recipient in the descriptor has a key for the suite.
    RecipientMissing,
    /// The address or location given cannot be used, or the descriptor
    /// has no `http` carrier address to default to.
    AddressRefused,
    /// The envelope is over the drop's compact cap; nothing was sent.
    OverCompactCap,
    /// The message text is not valid UTF-8 (spec/sealing.md, S16).
    TextInvalid,
    /// The envelope to send does not decode.
    EnvelopeInvalid,
    /// The envelope does not open with the keys given, or fails a check.
    OpenFailed,
    /// A key given is malformed, or the owner seeds are not the
    /// descriptor's owner key.
    KeyInvalid,
    /// An argument of an owner call cannot be used: an envelope id that is
    /// not 32 bytes or its 52-character text, a cursor or an ack list out
    /// of range.
    RequestInvalid,
    /// A response with the success status fails a check: a malformed
    /// body, or a fetched envelope whose id is not the one requested.
    ResponseInvalid,
    /// The text is not a valid armor block, or the file neither a binary
    /// envelope nor a valid armor block (spec/armor.md, A3 and A5).
    ArmorInvalid,
    /// The armor text is longer than the armor cap of the compact cap, or
    /// the envelope (armored or binary) is longer than the compact cap
    /// (spec/armor.md, A3 and A4).
    ArmorTooLarge,
    /// A part fed to a streaming seal is not exactly the size declared for
    /// it: its source ended early or went on past its size (spec/carriers/
    /// http.md H30), or a slice is not the next chunk's share.
    #[cfg(feature = "sender")]
    PartSize,
    /// A handle of a streaming seal or open is unknown, already freed or
    /// finished, or of another kind than the call takes.
    #[cfg(feature = "sender")]
    HandleInvalid,
    /// A receipt phrase is not ten words of the EFF large wordlist, or
    /// phrase bytes are not in canonical form (spec/sealing.md S17).
    #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
    PhraseInvalid,
    /// A receipt was asked for on a profile without replies (S18:
    /// `secret`, `file`, `report`, `hook`).
    #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
    ReceiptRefused,
    /// A reply does not verify against the owner keys and the receipt id,
    /// does not have the reply shape, or does not open with the reply key
    /// (S18, S19). Nothing of it is returned.
    #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
    ReplyInvalid,
    /// The text is not a drop URL, key address or name address, or breaks
    /// the grammar of the form it starts as (spec/discovery.md D1 to D4).
    #[cfg(feature = "discovery")]
    AddressInvalid,
    /// The TXT records at the name give no usable `_nightside` record:
    /// none, several, or one that breaks D3, or none for the route.
    #[cfg(feature = "discovery")]
    RecordInvalid,
    /// The DNS over HTTPS answer cannot be used: malformed, not the answer
    /// to the query, SERVFAIL (a bogus answer under DNSSEC, D6) or another
    /// error RCODE.
    #[cfg(feature = "discovery")]
    LookupFailed,
    /// Anything else: a malformed call from the wrapper, or a failure no
    /// caller can act on.
    Internal,
}

impl Code {
    /// Every code of this build, for tests and documentation. The
    /// streaming codes exist in the sender and owner builds only, so the
    /// drop build is unchanged by them.
    pub const ALL: &'static [Self] = &[
        Self::DescriptorInvalid,
        Self::FingerprintInvalid,
        Self::FingerprintMismatch,
        Self::TypeRefused,
        Self::ProfileRefused,
        Self::SuiteRefused,
        Self::RecipientMissing,
        Self::AddressRefused,
        Self::OverCompactCap,
        Self::TextInvalid,
        Self::EnvelopeInvalid,
        Self::OpenFailed,
        Self::KeyInvalid,
        Self::RequestInvalid,
        Self::ResponseInvalid,
        Self::ArmorInvalid,
        Self::ArmorTooLarge,
        #[cfg(feature = "sender")]
        Self::PartSize,
        #[cfg(feature = "sender")]
        Self::HandleInvalid,
        #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
        Self::PhraseInvalid,
        #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
        Self::ReceiptRefused,
        #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
        Self::ReplyInvalid,
        #[cfg(feature = "discovery")]
        Self::AddressInvalid,
        #[cfg(feature = "discovery")]
        Self::RecordInvalid,
        #[cfg(feature = "discovery")]
        Self::LookupFailed,
        Self::Internal,
    ];

    /// The code's name: kebab-case ASCII, stable across versions.
    pub const fn name(self) -> &'static str {
        match self {
            Self::DescriptorInvalid => "descriptor-invalid",
            Self::FingerprintInvalid => "fingerprint-invalid",
            Self::FingerprintMismatch => "fingerprint-mismatch",
            Self::TypeRefused => "type-refused",
            Self::ProfileRefused => "profile-refused",
            Self::SuiteRefused => "suite-refused",
            Self::RecipientMissing => "recipient-missing",
            Self::AddressRefused => "address-refused",
            Self::OverCompactCap => "over-compact-cap",
            Self::TextInvalid => "text-invalid",
            Self::EnvelopeInvalid => "envelope-invalid",
            Self::OpenFailed => "open-failed",
            Self::KeyInvalid => "key-invalid",
            Self::RequestInvalid => "request-invalid",
            Self::ResponseInvalid => "response-invalid",
            Self::ArmorInvalid => "armor-invalid",
            Self::ArmorTooLarge => "armor-too-large",
            #[cfg(feature = "sender")]
            Self::PartSize => "part-size",
            #[cfg(feature = "sender")]
            Self::HandleInvalid => "handle-invalid",
            #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
            Self::PhraseInvalid => "phrase-invalid",
            #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
            Self::ReceiptRefused => "receipt-refused",
            #[cfg(any(feature = "sender", feature = "words", feature = "reply-open"))]
            Self::ReplyInvalid => "reply-invalid",
            #[cfg(feature = "discovery")]
            Self::AddressInvalid => "address-invalid",
            #[cfg(feature = "discovery")]
            Self::RecordInvalid => "record-invalid",
            #[cfg(feature = "discovery")]
            Self::LookupFailed => "lookup-failed",
            Self::Internal => "internal",
        }
    }
}

/// Why a call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The core rejected the input, in the step named by the code. Shown
    /// as the core error's own text.
    Core(Code, nightside_core::Error),
    /// A selection or carrier rule rejected the call (no secret in the
    /// text).
    Rule(Code, String),
    /// Armor text or a `.nightside` file was refused, in one of the two
    /// ways of spec/armor.md, A3. Shown as the armor error's own text.
    Armor(nightside_armor::ArmorError),
    /// A byte layout from JavaScript is malformed. The wrapper builds every
    /// layout, so this is a bug in the wrapper, not bad user input.
    Layout,
    /// Discovery refused an address, a record, a DNS answer or a
    /// fingerprint (spec/discovery.md). Shown as the discovery error's own
    /// text, which holds no input but the two public fingerprints of a pin
    /// mismatch.
    #[cfg(feature = "discovery")]
    Discovery(nightside_discovery::Error),
}

impl Error {
    /// A closure for `map_err` that files a core error under `code`.
    pub fn core(code: Code) -> impl FnOnce(nightside_core::Error) -> Self {
        move |e| Self::Core(code, e)
    }

    /// The stable code of this error.
    pub const fn code(&self) -> Code {
        match self {
            Self::Core(code, _) | Self::Rule(code, _) => *code,
            Self::Armor(nightside_armor::ArmorError::Invalid) => Code::ArmorInvalid,
            Self::Armor(nightside_armor::ArmorError::TooLarge) => Code::ArmorTooLarge,
            Self::Layout => Code::Internal,
            #[cfg(feature = "discovery")]
            Self::Discovery(e) => discovery_code(*e),
        }
    }

    /// The name of the nightside-core or nightside-discovery error behind
    /// this one, when there is one: the `reason` property of the
    /// JavaScript `Error`, for callers and conformance checks that need
    /// the exact rule (`InvalidPhrase`, `SignatureInvalid`, `ServFail`,
    /// `Rcode(5)`, `PinMismatch`). Absent for the drop build's errors,
    /// which keep the drop module unchanged.
    #[cfg(any(
        feature = "sender",
        feature = "words",
        feature = "reply-open",
        feature = "discovery"
    ))]
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::Core(_, e) => Some(alloc::format!("{e:?}")),
            #[cfg(feature = "discovery")]
            Self::Discovery(nightside_discovery::Error::PinMismatch { .. }) => {
                Some("PinMismatch".into())
            }
            #[cfg(feature = "discovery")]
            Self::Discovery(e) => Some(alloc::format!("{e:?}")),
            _ => None,
        }
    }
}

/// The code of a discovery error: the address, the record, the lookup, or
/// a fingerprint.
#[cfg(feature = "discovery")]
const fn discovery_code(e: nightside_discovery::Error) -> Code {
    use nightside_discovery::Error as D;
    match e {
        D::NotAnAddress
        | D::InvalidKeyAddress
        | D::InvalidNameAddress
        | D::InvalidHost
        | D::ULabel
        | D::InvalidName => Code::AddressInvalid,
        D::NoRecord
        | D::SeveralRecords
        | D::RecordTooLong
        | D::RecordNotPrintable
        | D::RecordSyntax
        | D::DuplicateTag
        | D::MissingTag
        | D::InvalidTagValue
        | D::NoAddressForRoute => Code::RecordInvalid,
        D::FingerprintMismatch | D::PinMismatch { .. } => Code::FingerprintMismatch,
        _ => Code::LookupFailed,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(_, e) => fmt::Display::fmt(e, f),
            Self::Rule(_, text) => f.write_str(text),
            Self::Armor(e) => fmt::Display::fmt(e, f),
            Self::Layout => f.write_str("malformed call from the JavaScript wrapper"),
            #[cfg(feature = "discovery")]
            Self::Discovery(e) => fmt::Display::fmt(e, f),
        }
    }
}
