// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The DNS carrier of spec/carriers/dns.md, without I/O.
//!
//! | Module | Section | Needs |
//! |---|---|---|
//! | [`name`] | N2, N3, N7: zones, the cap `C`, frame names, reading a frame name | `dns` |
//! | [`answer`] | N5: the answer texts | `dns` |
//! | [`sender`] | N3, N5: which frame to send next, retries, when to stop | `dns` |
//! | [`limit`] | N12: source keys, the response rate, the limit numbers | `dns` |
//! | `assembly` | N4: the per-tag assemblies, steps 1 to 7 | `dns` and `drop` or `client` |
//! | `server` | N4, N5, N12: a query in, an answer out, for the zones of a descriptor | `dns` and `drop` or `client` |
//!
//! The tag of N3 is the first 10 bytes of SHA-256 of the envelope. This
//! crate hashes through nightside-core, whose SHA-256 is there with its
//! `seal` or `open` feature, which `drop` and `client` turn on: with
//! `dns` alone, frame names are built from a tag the caller computed
//! ([`frame_names_with_tag`]), and the assembly and the name server are
//! not compiled.
//!
//! The DNS messages themselves (queries, TXT, NS and SOA answers, the TCP
//! length prefix) are the codec of `nightside_discovery::dns`. Sockets,
//! the clock and the store are the caller's: a drop runs a
//! [`NameServer`] on its UDP and TCP listeners and commits each joined
//! envelope through `HttpDrop::commit_envelope`.

pub mod answer;
#[cfg(any(feature = "drop", feature = "client"))]
pub mod assembly;
pub mod limit;
pub mod name;
pub mod sender;
#[cfg(any(feature = "drop", feature = "client"))]
pub mod server;

/// The DNS message codec of nightside-discovery (queries, TXT, NS and SOA
/// answers, the TCP length prefix), for callers that do not depend on it
/// themselves.
pub use nightside_discovery::dns as codec;

pub use answer::Answer;
#[cfg(any(feature = "drop", feature = "client"))]
pub use assembly::{Assembler, DEFAULT_MAX_DONE, DEFAULT_MAX_OPEN, LIFETIME};
pub use limit::{
    ANSWER_FACTOR, DEFAULT_BURST, DEFAULT_OPEN_PER_SOURCE, DEFAULT_RATE, KEY_IDLE_MS, KEYS_MAX,
    Limits, SourceKey, Sources, Verdict,
};
pub use name::{
    CAP_MAX, COUNT_MAX, Classified, DATA_LABEL_MAX, Frame, FrameError, NAME_MAX_LEN, TAG_LEN,
    TAG_TEXT_LEN, Tag, ZONE_MAX_LEN, cap, check_zone, classify, classify_name, first_zone,
    frame_bytes, frame_count, frame_names_with_tag,
};
#[cfg(any(feature = "drop", feature = "client"))]
pub use name::{frame_names, tag_of};
pub use sender::{BUSY_WAIT_MS, MAX_RESENDS, Outcome, RESEND_AFTER_MS, Sender, Step, WINDOW_MAX};
#[cfg(any(feature = "drop", feature = "client"))]
pub use server::{Exchange, NameServer, ServerError, Transport, Zone};
