// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Nightside discovery (spec/discovery.md, D1 to D8): the addresses a
//! person shares instead of a drop URL, the `_nightside` DNS TXT record
//! behind a name address, the DNS over HTTPS messages that look it up, and
//! the fingerprint checks a client makes before it seals anything.
//!
//! The crate is sans-I/O: it builds and reads bytes, and the caller does
//! every lookup and fetch. It is `no_std` (it needs `alloc`), has no
//! feature and no unsafe code, and links no cryptography: its one
//! dependency is `nightside-core` without features, for the
//! [`Fingerprint`] type and its base32 text form.
//!
//! A client resolving a name address:
//!
//! 1. [`parse_address`] tells the three forms apart (D1).
//! 2. For a name address, [`encode_query`] on
//!    [`NameAddress::record_name`] gives the DNS over HTTPS query (D5);
//!    the caller sends it, and [`decode_response`] reads the answer.
//! 3. [`select_record`] picks and parses the one `v=ns1` record (D3).
//! 4. [`check_pin`] compares its `k` with a fingerprint the user gave
//!    (D3 step 4), before anything else is fetched.
//! 5. [`Record::source`] picks `o` or `d` for the route (O4); the caller
//!    fetches the descriptor from [`DescriptorSource::descriptor_url`],
//!    verifies it with `nightside-core`, and [`check_record_descriptor`]
//!    pins it to `k` (D3 step 3).
//!
//! A key address needs no lookup: fetch [`KeyAddress::descriptor_url`],
//! verify it, and [`check_key_address_descriptor`] (D2).
//!
//! Only A-labels are taken (D4): a domain with characters outside ASCII is
//! [`Error::ULabel`], and the caller converts it with IDNA2008 first.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod address;
pub mod dns;
pub mod error;
pub mod record;
pub mod trust;

pub use address::{
    Address, HOST_MAX_LEN, KEY_ADDRESS_PREFIX, KeyAddress, LABEL_MAX_LEN, NameAddress,
    RECORD_LABEL, WELL_KNOWN_PATH, is_onion, parse_address,
};
pub use dns::{
    CLASS_IN, EDNS_PAYLOAD_SIZE, MAX_CNAME_HOPS, NAME_MAX_WIRE_LEN, TYPE_CNAME, TYPE_OPT, TYPE_TXT,
    TxtAnswer, decode_response, encode_query,
};
pub use error::Error;
pub use nightside_core::{FINGERPRINT_TEXT_LEN, Fingerprint};
pub use record::{
    DescriptorSource, RECORD_MAX_LEN, RECORD_PREFIX, Record, Route, join_strings, select_record,
};
pub use trust::{check_key_address_descriptor, check_pin, check_record_descriptor};
