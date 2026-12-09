// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The three address forms a person shares (spec/discovery.md D1), the
//! key address (D2) and the name address with its record name (D3), in
//! A-label form only (D4).

use alloc::format;
use alloc::string::{String, ToString};

use nightside_core::{FINGERPRINT_TEXT_LEN, Fingerprint};

use crate::error::Error;

/// The prefix of a key address (D2).
pub const KEY_ADDRESS_PREFIX: &str = "ns1:";

/// The underscored label of the record name (D3, decision 3).
pub const RECORD_LABEL: &str = "_nightside";

/// The path of the descriptor on an origin (spec/carriers/http.md H5).
pub const WELL_KNOWN_PATH: &str = "/.well-known/nightside";

/// The longest host or domain, in characters (D2).
pub const HOST_MAX_LEN: usize = 253;

/// The longest label, in characters.
pub const LABEL_MAX_LEN: usize = 63;

/// An address a person shares, told apart by its first characters (D1,
/// decision 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// A drop URL (`https://` or `http://`), exactly as given. Its form is
    /// checked where it is used (spec/carriers/http.md H2).
    DropUrl(String),
    /// A key address, `ns1:{fingerprint}@{host}` (D2).
    Key(KeyAddress),
    /// A name address, `{local}@{domain}` (D3).
    Name(NameAddress),
}

/// Classifies and parses an address (D1).
///
/// - Starts with `https://` or `http://` (ASCII case ignored): a drop URL,
///   returned unchanged.
/// - Starts with `ns1:` (ASCII case ignored): a key address, parsed by
///   [`KeyAddress::parse`].
/// - Otherwise, exactly one `@`: a name address, parsed by
///   [`NameAddress::parse`].
///
/// A form that matches one row but breaks its grammar is that row's error,
/// never tried as another form. Nothing is trimmed: whitespace around the
/// address is the caller's to remove.
///
/// # Errors
///
/// [`Error::NotAnAddress`] for anything else, and the errors of
/// [`KeyAddress::parse`] and [`NameAddress::parse`].
pub fn parse_address(input: &str) -> Result<Address, Error> {
    if starts_with_folded(input, "https://") || starts_with_folded(input, "http://") {
        return Ok(Address::DropUrl(input.to_string()));
    }
    if starts_with_folded(input, KEY_ADDRESS_PREFIX) {
        return KeyAddress::parse(input).map(Address::Key);
    }
    if input.bytes().filter(|&b| b == b'@').count() == 1 {
        return NameAddress::parse(input).map(Address::Name);
    }
    Err(Error::NotAnAddress)
}

fn starts_with_folded(input: &str, prefix: &str) -> bool {
    input
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// `let-dig`: a lowercase letter or a digit.
const fn let_dig(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// `label = let-dig [*61(let-dig / "-") let-dig]`, lowercase.
pub(crate) fn is_label(label: &str) -> bool {
    let b = label.as_bytes();
    match (b.first(), b.last()) {
        (Some(&first), Some(&last)) => {
            b.len() <= LABEL_MAX_LEN
                && let_dig(first)
                && let_dig(last)
                && b.iter().all(|&c| let_dig(c) || c == b'-')
        }
        _ => false,
    }
}

/// `host = label 1*("." label)`, at most 253 characters, lowercase.
pub(crate) fn is_host(host: &str) -> bool {
    host.len() <= HOST_MAX_LEN && host.split('.').count() >= 2 && host.split('.').all(is_label)
}

/// Checks a host or domain, already folded to lowercase: [`Error::ULabel`]
/// for any character outside ASCII (D4), `invalid` for the grammar.
fn check_host(host: &str, invalid: Error) -> Result<(), Error> {
    if !host.is_ascii() {
        return Err(Error::ULabel);
    }
    if !is_host(host) {
        return Err(invalid);
    }
    Ok(())
}

/// Whether a host is an onion address: its last label is `onion`.
pub fn is_onion(host: &str) -> bool {
    host.ends_with(".onion")
}

/// A key address (D2): the owner fingerprint and the host of the drop,
/// in canonical lowercase form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAddress {
    /// The owner fingerprint the descriptor must have.
    pub fingerprint: Fingerprint,
    /// The host the descriptor is fetched from: a DNS name or onion host
    /// in A-label form, no port, no path (decision 2).
    pub host: String,
}

impl KeyAddress {
    /// Parses a key address (D2). ASCII letters are folded to lowercase in
    /// the whole address first, so `NS1:` and an uppercase fingerprint are
    /// accepted.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidKeyAddress`] without the `ns1:` prefix, without
    ///   exactly one `@`, or with a fingerprint that is not 52 characters
    ///   of base32.
    /// - [`Error::ULabel`] for a host with characters outside ASCII.
    /// - [`Error::InvalidHost`] for a host that breaks the grammar,
    ///   including one with a port, a path or user information.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let folded = input.to_ascii_lowercase();
        let rest = folded
            .strip_prefix(KEY_ADDRESS_PREFIX)
            .ok_or(Error::InvalidKeyAddress)?;
        let (fingerprint, host) = rest.split_once('@').ok_or(Error::InvalidKeyAddress)?;
        if host.contains('@') || fingerprint.len() != FINGERPRINT_TEXT_LEN {
            return Err(Error::InvalidKeyAddress);
        }
        let fingerprint =
            Fingerprint::from_base32(fingerprint).map_err(|_| Error::InvalidKeyAddress)?;
        check_host(host, Error::InvalidHost)?;
        Ok(Self {
            fingerprint,
            host: host.to_string(),
        })
    }

    /// The URL of the descriptor (D2): `https://{host}/.well-known/nightside`,
    /// or `http://` when the host ends in `.onion`.
    pub fn descriptor_url(&self) -> String {
        let scheme = if is_onion(&self.host) {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{}{WELL_KNOWN_PATH}", self.host)
    }

    /// Whether the host is an onion address (spec/carriers/onion.md, O2).
    pub fn is_onion(&self) -> bool {
        is_onion(&self.host)
    }
}

impl core::fmt::Display for KeyAddress {
    /// The canonical form a client prints: all lowercase.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{KEY_ADDRESS_PREFIX}{}@{}",
            self.fingerprint.to_base32(),
            self.host
        )
    }
}

/// A name address (D3): one local label and a domain, in canonical
/// lowercase A-label form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameAddress {
    /// The local part: 1 to 63 lowercase letters, digits and hyphens.
    pub local: String,
    /// The domain, in A-label form.
    pub domain: String,
}

impl NameAddress {
    /// Parses a name address (D3), folding ASCII letters to lowercase.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidNameAddress`] without exactly one `@`, for a local
    ///   part that is not one label of ASCII letters, digits and hyphens
    ///   (a local part with any other character is not a name address),
    ///   for a domain that breaks the grammar, or for a record name over
    ///   253 characters.
    /// - [`Error::ULabel`] for a domain with characters outside ASCII
    ///   (D4).
    pub fn parse(input: &str) -> Result<Self, Error> {
        let (local, domain) = input.split_once('@').ok_or(Error::InvalidNameAddress)?;
        if domain.contains('@') || !local.is_ascii() {
            return Err(Error::InvalidNameAddress);
        }
        let local = local.to_ascii_lowercase();
        if !is_label(&local) {
            return Err(Error::InvalidNameAddress);
        }
        let domain = domain.to_ascii_lowercase();
        check_host(&domain, Error::InvalidNameAddress)?;
        let address = Self { local, domain };
        if address.record_name().len() > HOST_MAX_LEN {
            return Err(Error::InvalidNameAddress);
        }
        Ok(address)
    }

    /// The name of the TXT record (D3, decision 3):
    /// `{local}._nightside.{domain}`.
    pub fn record_name(&self) -> String {
        format!("{}.{RECORD_LABEL}.{}", self.local, self.domain)
    }
}

impl core::fmt::Display for NameAddress {
    /// The canonical form: all lowercase.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";

    #[test]
    fn spec_examples() {
        assert_eq!(
            parse_address("https://drop.example.com/v1"),
            Ok(Address::DropUrl("https://drop.example.com/v1".into()))
        );
        let key = format!("ns1:{FP}@exampleabcxyz.onion");
        let Ok(Address::Key(k)) = parse_address(&key) else {
            panic!("key address");
        };
        assert_eq!(k.to_string(), key);
        assert_eq!(
            k.descriptor_url(),
            "http://exampleabcxyz.onion/.well-known/nightside"
        );
        let Ok(Address::Name(n)) = parse_address("tips@example.com") else {
            panic!("name address");
        };
        assert_eq!(n.record_name(), "tips._nightside.example.com");
        assert_eq!(n.to_string(), "tips@example.com");
    }

    #[test]
    fn folds_case() {
        let upper = format!("NS1:{}@Drop.Example.COM", FP.to_ascii_uppercase());
        let Ok(Address::Key(k)) = parse_address(&upper) else {
            panic!("key address");
        };
        assert_eq!(k.to_string(), format!("ns1:{FP}@drop.example.com"));
        assert_eq!(
            k.descriptor_url(),
            "https://drop.example.com/.well-known/nightside"
        );
        assert_eq!(
            parse_address("Tips@Example.Com").map(|a| match a {
                Address::Name(n) => n.to_string(),
                _ => String::new(),
            }),
            Ok("tips@example.com".into())
        );
        assert!(matches!(
            parse_address("HTTPS://x.example"),
            Ok(Address::DropUrl(_))
        ));
    }

    #[test]
    fn errors_stay_in_their_row() {
        assert_eq!(parse_address("example.com"), Err(Error::NotAnAddress));
        assert_eq!(parse_address("a@b@c.com"), Err(Error::NotAnAddress));
        assert_eq!(parse_address(""), Err(Error::NotAnAddress));
        // ns1: with a bad fingerprint is not retried as a name address.
        assert_eq!(
            parse_address("ns1:abc@example.com"),
            Err(Error::InvalidKeyAddress)
        );
        assert_eq!(
            parse_address(&format!("ns1:{FP}")),
            Err(Error::InvalidKeyAddress)
        );
        assert_eq!(
            parse_address(&format!("ns1:{FP}@example.com:443")),
            Err(Error::InvalidHost)
        );
        assert_eq!(
            parse_address(&format!("ns1:{FP}@example.com/v1")),
            Err(Error::InvalidHost)
        );
        assert_eq!(
            parse_address(&format!("ns1:{FP}@localhost")),
            Err(Error::InvalidHost)
        );
        assert_eq!(
            parse_address(&format!("ns1:{FP}@b\u{fc}cher.example")),
            Err(Error::ULabel)
        );
        assert_eq!(
            parse_address("tips@b\u{fc}cher.example"),
            Err(Error::ULabel)
        );
        assert_eq!(
            parse_address("t\u{fc}ps@example.com"),
            Err(Error::InvalidNameAddress)
        );
        assert_eq!(
            parse_address("tips.desk@example.com"),
            Err(Error::InvalidNameAddress)
        );
        assert_eq!(
            parse_address("-tips@example.com"),
            Err(Error::InvalidNameAddress)
        );
        assert_eq!(
            parse_address("@example.com"),
            Err(Error::InvalidNameAddress)
        );
        assert_eq!(parse_address("tips@com"), Err(Error::InvalidNameAddress));
        assert_eq!(
            parse_address("tips@example.com."),
            Err(Error::InvalidNameAddress)
        );
    }

    #[test]
    fn length_limits() {
        let label63 = "a".repeat(63);
        assert!(is_label(&label63));
        assert!(!is_label(&"a".repeat(64)));
        // A 253-character domain is a host, but its record name is too
        // long for a name address.
        let domain = format!("{0}.{0}.{0}.{1}", label63, "b".repeat(61));
        assert_eq!(domain.len(), 253);
        assert!(KeyAddress::parse(&format!("ns1:{FP}@{domain}")).is_ok());
        assert!(KeyAddress::parse(&format!("ns1:{FP}@{domain}x")).is_err());
        assert_eq!(
            NameAddress::parse(&format!("t@{domain}")),
            Err(Error::InvalidNameAddress)
        );
        // "t._nightside." is 13 characters, so a 240-character domain is
        // the longest that fits.
        let fits = format!("{0}.{0}.{0}.{1}", label63, "b".repeat(48));
        assert_eq!(fits.len(), 240);
        let n = NameAddress::parse(&format!("t@{fits}")).unwrap();
        assert_eq!(n.record_name().len(), 253);
        let over = format!("{0}.{0}.{0}.{1}", label63, "b".repeat(49));
        assert_eq!(
            NameAddress::parse(&format!("t@{over}")),
            Err(Error::InvalidNameAddress)
        );
    }

    #[test]
    fn a_labels_pass() {
        let Ok(Address::Name(n)) = parse_address("tips@xn--bcher-kva.example") else {
            panic!("A-label domain");
        };
        assert_eq!(n.record_name(), "tips._nightside.xn--bcher-kva.example");
    }
}
