// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The armor test vectors of test-vectors/v1/armor/ (spec/armor.md, A6),
//! defined once for the generator (examples/armor-vectors.rs) and for the
//! crate's tests, which regenerate every file in memory and compare it
//! with the one on disk.
//!
//! Every input is built from existing envelopes in test-vectors/v1/sealed/
//! and test-vectors/v1/http/envelopes/, which are read and never written.
//! Paths in the index are relative to test-vectors/v1/.

#![allow(dead_code)]

use std::borrow::ToOwned;
use std::format;
use std::fs;
use std::path::PathBuf;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use nightside_armor::{BEGIN, END, armor, armor_cap};

/// The compact cap of the schema example's `limits.compact`.
pub const CAP: u64 = 262_144;

/// The root of the vectors, test-vectors/v1.
pub fn v1() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

/// An existing file under test-vectors/v1.
pub fn read(rel: &str) -> Vec<u8> {
    fs::read(v1().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// The valid sealed vectors, by name, as listed in sealed/index.json.
pub const SEALED: [&str; 8] = [
    "mlkem1024-p384-all-fields",
    "mlkem1024-p384-one-recipient",
    "mlkem1024-p384-three-recipients",
    "mlkem1024-p384-zero-and-one-byte-parts",
    "xwing-large-part",
    "xwing-one-recipient",
    "xwing-three-recipients",
    "xwing-zero-parts",
];

/// The sealed vectors with an encoder vector: all but `xwing-large-part`,
/// whose 1.4 MB block would more than double the size of the vectors.
pub fn encoded() -> impl Iterator<Item = &'static str> {
    SEALED.into_iter().filter(|n| *n != "xwing-large-part")
}

/// An encoder vector: the canonical block of a sealed vector.
pub struct Encode {
    pub name: String,
    /// The envelope, relative to v1.
    pub envelope: String,
    /// The block, relative to v1.
    pub file: String,
    pub bytes: Vec<u8>,
    pub description: String,
}

/// What decoding an input must give.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expect {
    /// The envelope at this path, relative to v1.
    Valid(String),
    /// `invalid` or `too-large`, and the rule of A3 broken.
    Fail(&'static str, &'static str),
}

/// A decoder or file vector.
pub struct Case {
    pub name: String,
    /// The input, relative to v1.
    pub file: String,
    /// The input bytes, and whether this vector writes the file (false
    /// when it names an existing file).
    pub bytes: Vec<u8>,
    pub writes: bool,
    pub compact_cap: u64,
    pub expect: Expect,
    pub description: String,
}

/// Every vector.
pub struct Set {
    pub encode: Vec<Encode>,
    pub decode: Vec<Case>,
    pub file: Vec<Case>,
}

fn sealed_path(name: &str) -> String {
    format!("sealed/{name}.cbor")
}

/// The canonical block of a sealed vector.
fn block(name: &str) -> String {
    armor(&read(&sealed_path(name))).expect("a sealed vector is an envelope")
}

/// The body lines of a canonical block, without line breaks.
fn body_lines(block: &str) -> Vec<String> {
    let lines: Vec<&str> = block.split_terminator('\n').collect();
    lines[1..lines.len() - 1]
        .iter()
        .map(|l| (*l).to_owned())
        .collect()
}

/// The body of a canonical block on one line.
fn body(block: &str) -> String {
    body_lines(block).concat()
}

/// A block of BEGIN, the given body lines and END, each followed by LF.
fn assemble<S: AsRef<str>>(begin: &str, lines: &[S], end: &str) -> String {
    let mut out = String::new();
    for line in core::iter::once(begin)
        .chain(lines.iter().map(AsRef::as_ref))
        .chain(core::iter::once(end))
    {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `text` split into lines of `width` characters.
fn wrap(text: &str, width: usize) -> Vec<String> {
    text.as_bytes()
        .chunks(width)
        .map(|c| String::from_utf8(c.to_vec()).expect("ASCII"))
        .collect()
}

/// The base64 alphabet, to compute pad bit changes.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The character whose value is `c`'s with its lowest bit set.
fn low_bit_set(c: u8) -> u8 {
    let v = ALPHABET.iter().position(|&a| a == c).expect("alphabet");
    ALPHABET[v | 1]
}

/// `body` with the character at `at` replaced.
fn replace_at(body: &str, at: usize, with: &str) -> String {
    format!("{}{}{}", &body[..at], with, &body[at + 1..])
}

fn base_counts(n: usize) -> (usize, usize, usize, usize) {
    let b = 4 * n.div_ceil(3);
    let l = b.div_ceil(64);
    let last = b - 64 * (l - 1);
    let pad = (3 - n % 3) % 3;
    (b, l, last, pad)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A number with commas, as the spec writes them.
fn commas(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn encode_vectors() -> Vec<Encode> {
    encoded()
        .map(|name| {
            let envelope = read(&sealed_path(name));
            let bytes = block(name).into_bytes();
            let (b, l, last, pad) = base_counts(envelope.len());
            let description = format!(
                "The canonical block of sealed/{name}.cbor: {} bytes, {} base64 characters in {}, the last of {}, with {}; the block is {} bytes.",
                commas(envelope.len()),
                commas(b),
                plural(l, "line", "lines"),
                plural(last, "character", "characters"),
                plural(pad, "padding character", "padding characters"),
                commas(bytes.len()),
            );
            Encode {
                name: name.to_owned(),
                envelope: sealed_path(name),
                file: format!("armor/encode/{name}.txt"),
                bytes,
                description,
            }
        })
        .collect()
}

const X: &str = "xwing-one-recipient";
/// 1,876 bytes: two padding characters.
const TWO_PAD: &str = "mlkem1024-p384-one-recipient";
/// 1,910 bytes: one padding character.
const ONE_PAD: &str = "mlkem1024-p384-zero-and-one-byte-parts";

fn valid(name: &str, text: Vec<u8>, cap: u64, envelope: &str, description: &str) -> Case {
    Case {
        name: name.to_owned(),
        file: format!("armor/valid/{name}.txt"),
        bytes: text,
        writes: true,
        compact_cap: cap,
        expect: Expect::Valid(envelope.to_owned()),
        description: description.to_owned(),
    }
}

fn invalid(
    name: &str,
    text: Vec<u8>,
    cap: u64,
    class: &'static str,
    rule: &'static str,
    reason: &str,
) -> Case {
    Case {
        name: name.to_owned(),
        file: format!("armor/invalid/{name}.txt"),
        bytes: text,
        writes: true,
        compact_cap: cap,
        expect: Expect::Fail(class, rule),
        description: reason.to_owned(),
    }
}

/// Text before the block, at the cap: lines of prose, filled to `len`
/// bytes with CR LF line endings.
fn filler(len: usize) -> Vec<u8> {
    let line = b"Text before the block, as a mail client quotes it.\r\n";
    let mut out = Vec::new();
    while out.len() + line.len() + 2 <= len {
        out.extend_from_slice(line);
    }
    while out.len() + 2 < len {
        out.push(b'.');
    }
    out.extend_from_slice(b"\r\n");
    assert_eq!(out.len(), len);
    out
}

fn decode_vectors(encode: &[Encode]) -> Vec<Case> {
    let k = block(X);
    let x_env = sealed_path(X);
    let lines = body_lines(&k);
    let one = body(&k);
    let crlf = k.replace('\n', "\r\n");
    let mut out = Vec::new();

    // Every canonical block decodes to its envelope.
    for e in encode {
        out.push(Case {
            name: format!("canonical-{}", e.name),
            file: e.file.clone(),
            bytes: e.bytes.clone(),
            writes: false,
            compact_cap: CAP,
            expect: Expect::Valid(e.envelope.clone()),
            description: format!(
                "The canonical block of {}, as the encoder writes it.",
                e.envelope
            ),
        });
    }

    // Valid: what text goes through.
    out.push(valid(
        "crlf",
        crlf.clone().into_bytes(),
        CAP,
        &x_env,
        "The canonical block with CR LF line endings, as a browser sends a textarea.",
    ));
    out.push(valid(
        "cr",
        k.replace('\n', "\r").into_bytes(),
        CAP,
        &x_env,
        "The canonical block with CR line endings only.",
    ));
    out.push(valid(
        "no-final-line-break",
        k.trim_end_matches('\n').as_bytes().to_vec(),
        CAP,
        &x_env,
        "The canonical block with no line ending after END.",
    ));
    {
        let mut text = String::new();
        for (i, line) in k.split_terminator('\n').enumerate() {
            let (before, after) = [(" ", "\t"), ("\t ", "  "), ("  \t", " \t ")][i % 3];
            text.push_str(before);
            text.push_str(line);
            text.push_str(after);
            text.push('\n');
        }
        out.push(valid(
            "spaces-and-tabs",
            text.into_bytes(),
            CAP,
            &x_env,
            "Spaces and tabs before and after every line, the BEGIN and END lines included.",
        ));
    }
    {
        let mut text = String::from("\n\n");
        text.push_str(BEGIN);
        text.push_str("\n\n");
        for (i, line) in lines.iter().enumerate() {
            text.push_str(line);
            text.push('\n');
            if i == 9 {
                text.push('\n');
            }
            if i == 19 {
                text.push_str(" \t \n");
            }
        }
        text.push('\n');
        text.push_str(END);
        text.push_str("\n\n\n");
        out.push(valid(
            "blank-lines",
            text.into_bytes(),
            CAP,
            &x_env,
            "Blank lines before BEGIN, right after BEGIN, inside the body (one empty, one of spaces and a tab), before END and after END.",
        ));
    }
    {
        let text = format!(
            "Hello,\n\nHere is the message, sealed with the nightside CLI. \u{00dc}ber den Br\u{00fc}cken: \u{591c}\u{306e}\u{9580}\u{3067}.\n\n{k}\nThanks,\nAda\n\n-----BEGIN PGP SIGNATURE-----\n\niHUEARYKAB0WIQTqY2Zs0wR2bGxvIHdvcmxkIQAKCRBhYmNkZWZnaA==\n=ab1Z\n-----END PGP SIGNATURE-----\n"
        );
        out.push(valid(
            "text-around",
            text.into_bytes(),
            CAP,
            &x_env,
            "Text before BEGIN and after END, with non-ASCII UTF-8 before the block and another tool's -----BEGIN PGP SIGNATURE----- block after END.",
        ));
    }
    {
        let mut text = b"\xef\xbb\xbf".to_vec();
        text.extend_from_slice(k.as_bytes());
        out.push(valid(
            "byte-order-mark",
            text,
            CAP,
            &x_env,
            "A UTF-8 byte order mark (EF BB BF) before BEGIN.",
        ));
    }
    out.push(valid(
        "rewrapped-76",
        assemble(BEGIN, &wrap(&one, 76), END).into_bytes(),
        CAP,
        &x_env,
        "The body rewrapped at 76 characters per line.",
    ));
    out.push(valid(
        "one-line",
        assemble(BEGIN, &[one.as_str()], END).into_bytes(),
        CAP,
        &x_env,
        "The whole body, 1,776 characters, on one line.",
    ));
    {
        let spaced: Vec<String> = lines
            .iter()
            .map(|l| {
                let w = wrap(l, 16);
                w.join(if l.len() % 2 == 0 { " " } else { "\t \t" })
            })
            .collect();
        out.push(valid(
            "spaces-inside-lines",
            assemble(BEGIN, &spaced, END).into_bytes(),
            CAP,
            &x_env,
            "Spaces and tabs inside every body line, every 16 characters.",
        ));
    }
    let at_cap = {
        let cap = read(&x_env).len();
        let limit = armor_cap(cap as u64);
        let mut text = filler(limit - crlf.len());
        text.extend_from_slice(crlf.as_bytes());
        // The numbers the description gives.
        assert_eq!(
            (cap, limit, crlf.len(), limit - crlf.len()),
            (1332, 2856, 1900, 956)
        );
        text
    };
    out.push(valid(
        "at-armor-cap",
        at_cap.clone(),
        1332,
        &x_env,
        "Exactly A(C) = 2,856 bytes with C = 1,332, the envelope's own length: the block with CR LF line endings (1,900 bytes) after 956 bytes of text.",
    ));
    {
        // http/envelopes/trailing-byte.cbor is sealed/xwing-one-recipient.cbor
        // and one 0x00 byte: its body is the canonical body and "AA==".
        let mut l = lines.clone();
        let last = l.len() - 1;
        l[last].push_str("AA==");
        out.push(valid(
            "not-an-envelope",
            assemble(BEGIN, &l, END).into_bytes(),
            CAP,
            "http/envelopes/trailing-byte.cbor",
            "A valid block of bytes that are not an envelope (an envelope and one trailing 0x00 byte): the decoder returns them, and the strict CBOR decode that follows rejects them. The encoder would refuse to write it.",
        ));
    }

    // Invalid: boundaries.
    let without = |skip: &str| -> Vec<u8> {
        k.split_terminator('\n')
            .filter(|l| *l != skip)
            .map(|l| format!("{l}\n"))
            .collect::<String>()
            .into_bytes()
    };
    out.push(invalid(
        "no-begin",
        without(BEGIN),
        CAP,
        "invalid",
        "no-begin",
        "The canonical block without its BEGIN line.",
    ));
    out.push(invalid(
        "no-end",
        without(END),
        CAP,
        "invalid",
        "no-end",
        "The canonical block without its END line.",
    ));
    out.push(invalid(
        "empty-body",
        assemble::<&str>(BEGIN, &[], END).into_bytes(),
        CAP,
        "invalid",
        "empty-body",
        "BEGIN directly followed by END.",
    ));
    out.push(invalid(
        "blank-body",
        assemble(BEGIN, &["", "  \t", ""], END).into_bytes(),
        CAP,
        "invalid",
        "empty-body",
        "BEGIN and END with only blank lines and whitespace between them.",
    ));
    let relabel = |begin: &str, end: &str| assemble(begin, &lines, end).into_bytes();
    out.push(invalid(
        "begin-lower-case",
        relabel("-----begin nightside message-----", END),
        CAP,
        "invalid",
        "no-begin",
        "The BEGIN line in lower case: labels are case-sensitive.",
    ));
    out.push(invalid(
        "begin-four-hyphens",
        relabel("----BEGIN NIGHTSIDE MESSAGE-----", END),
        CAP,
        "invalid",
        "no-begin",
        "The BEGIN line with four leading hyphens instead of five.",
    ));
    out.push(invalid(
        "begin-two-spaces",
        relabel("-----BEGIN  NIGHTSIDE MESSAGE-----", END),
        CAP,
        "invalid",
        "no-begin",
        "The BEGIN line with two spaces after BEGIN.",
    ));
    out.push(invalid(
        "label-nightside-file",
        relabel(
            "-----BEGIN NIGHTSIDE FILE-----",
            "-----END NIGHTSIDE FILE-----",
        ),
        CAP,
        "invalid",
        "no-begin",
        "The body between -----BEGIN NIGHTSIDE FILE----- and -----END NIGHTSIDE FILE-----.",
    ));
    out.push(invalid(
        "label-pgp-message",
        relabel("-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----"),
        CAP,
        "invalid",
        "no-begin",
        "The body between -----BEGIN PGP MESSAGE----- and -----END PGP MESSAGE-----.",
    ));
    out.push(invalid(
        "pgp-end-no-end",
        relabel(BEGIN, "-----END PGP MESSAGE-----"),
        CAP,
        "invalid",
        "boundary-in-body",
        "BEGIN, the body, then -----END PGP MESSAGE----- and no END line.",
    ));
    {
        let mut l: Vec<String> = lines[..10].to_vec();
        l.push(BEGIN.to_owned());
        l.extend(lines.iter().cloned());
        out.push(invalid(
            "second-begin",
            assemble(BEGIN, &l, END).into_bytes(),
            CAP,
            "invalid",
            "boundary-in-body",
            "A second BEGIN line before END: ten body lines, then a whole second block.",
        ));
    }

    // Invalid: body.
    {
        let mut l = vec!["Version: 1".to_owned()];
        l.extend(lines.iter().cloned());
        out.push(invalid(
            "header-line",
            assemble(BEGIN, &l, END).into_bytes(),
            CAP,
            "invalid",
            "character",
            "A header line, Version: 1, right after BEGIN: ':' is not in the base64 alphabet.",
        ));
    }
    {
        let mut l = lines.clone();
        l.push("=ab1Z".to_owned());
        out.push(invalid(
            "checksum-line",
            assemble(BEGIN, &l, END).into_bytes(),
            CAP,
            "invalid",
            "padding",
            "An OpenPGP style checksum line, =ab1Z, before END: it puts '=' inside the body.",
        ));
    }
    let body_with = |at: usize, with: &str| -> Vec<u8> {
        assemble(BEGIN, &wrap(&replace_at(&one, at, with), 64), END).into_bytes()
    };
    let plus = one.find('+').expect("a '+' in the body");
    let slash = one.find('/').expect("a '/' in the body");
    out.push(invalid(
        "base64url-minus",
        body_with(plus, "-"),
        CAP,
        "invalid",
        "character",
        "The first '+' of the body replaced with '-', its base64url counterpart.",
    ));
    out.push(invalid(
        "base64url-underscore",
        body_with(slash, "_"),
        CAP,
        "invalid",
        "character",
        "The first '/' of the body replaced with '_', its base64url counterpart.",
    ));
    out.push(invalid(
        "dot",
        body_with(100, "."),
        CAP,
        "invalid",
        "character",
        "Body character 101 replaced with '.'.",
    ));
    out.push(invalid(
        "byte-over-0x7f",
        body_with(100, "\u{00e9}"),
        CAP,
        "invalid",
        "character",
        "Body character 101 replaced with U+00E9 in UTF-8 (C3 A9), two bytes above 0x7F.",
    ));
    out.push(invalid(
        "length-not-multiple-of-4",
        assemble(
            BEGIN,
            &wrap(&format!("{}{}", &one[..100], &one[101..]), 64),
            END,
        )
        .into_bytes(),
        CAP,
        "invalid",
        "length",
        "Body character 101 removed, so the body has 1,775 characters.",
    ));
    out.push(invalid(
        "equals-in-middle",
        body_with(100, "="),
        CAP,
        "invalid",
        "padding",
        "Body character 101 replaced with '='.",
    ));
    {
        let two = body(&block(TWO_PAD));
        assert!(two.ends_with("==") && !two.ends_with("==="));
        let missing = two.trim_end_matches('=');
        out.push(invalid(
            "missing-padding",
            assemble(BEGIN, &wrap(missing, 64), END).into_bytes(),
            CAP,
            "invalid",
            "length",
            "The canonical block of sealed/mlkem1024-p384-one-recipient.cbor without its two padding characters.",
        ));
        let n = two.len();
        out.push(invalid(
            "three-equals",
            assemble(BEGIN, &wrap(&replace_at(&two, n - 3, "="), 64), END).into_bytes(),
            CAP,
            "invalid",
            "padding",
            "The canonical block of sealed/mlkem1024-p384-one-recipient.cbor with the character before its two '=' replaced by a third '='.",
        ));
        let c = two.as_bytes()[n - 3];
        let bad = char::from(low_bit_set(c)).to_string();
        out.push(invalid(
            "pad-bits-two-padding",
            assemble(BEGIN, &wrap(&replace_at(&two, n - 3, &bad), 64), END).into_bytes(),
            CAP,
            "invalid",
            "pad-bits",
            &format!(
                "The canonical block of sealed/mlkem1024-p384-one-recipient.cbor with its last group's second character changed from '{}' to '{}', so one of its four pad bits is 1.",
                char::from(c),
                bad
            ),
        ));
    }
    {
        let single = body(&block(ONE_PAD));
        assert!(single.ends_with('=') && !single.ends_with("=="));
        let n = single.len();
        let c = single.as_bytes()[n - 2];
        let bad = char::from(low_bit_set(c)).to_string();
        out.push(invalid(
            "pad-bits-one-padding",
            assemble(BEGIN, &wrap(&replace_at(&single, n - 2, &bad), 64), END).into_bytes(),
            CAP,
            "invalid",
            "pad-bits",
            &format!(
                "The canonical block of sealed/mlkem1024-p384-zero-and-one-byte-parts.cbor with its last group's third character changed from '{}' to '{}', so one of its two pad bits is 1.",
                char::from(c),
                bad
            ),
        ));
    }

    // Too large.
    {
        let mut text = vec![b'.'];
        text.extend_from_slice(&at_cap);
        out.push(invalid(
            "over-armor-cap",
            text,
            1332,
            "too-large",
            "too-long",
            "The input of at-armor-cap with one more byte before it: 2,857 bytes, one over A(C) = 2,856 with C = 1,332.",
        ));
    }
    out.push(Case {
        name: "envelope-over-cap".to_owned(),
        file: format!("armor/encode/{X}.txt"),
        bytes: k.clone().into_bytes(),
        writes: false,
        compact_cap: 1331,
        expect: Expect::Fail("too-large", "envelope-over-cap"),
        description: "The canonical block of sealed/xwing-one-recipient.cbor, a valid block of a 1,332-byte envelope, with C = 1,331.".to_owned(),
    });

    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn file_vectors(encode: &[Encode], decode: &[Case]) -> Vec<Case> {
    let x_env = sealed_path(X);
    // An input another vector defines, or an existing file under v1.
    let bytes_of = |file: &str| -> Vec<u8> {
        encode
            .iter()
            .find(|e| e.file == file)
            .map(|e| e.bytes.clone())
            .or_else(|| {
                decode
                    .iter()
                    .find(|c| c.file == file)
                    .map(|c| c.bytes.clone())
            })
            .unwrap_or_else(|| read(file))
    };
    let existing = |name: &str, file: &str, cap: u64, expect: Expect, description: &str| Case {
        name: name.to_owned(),
        file: file.to_owned(),
        bytes: bytes_of(file),
        writes: false,
        compact_cap: cap,
        expect,
        description: description.to_owned(),
    };
    let mut out = vec![
        existing(
            "binary",
            &x_env,
            CAP,
            Expect::Valid(x_env.clone()),
            "A binary envelope: its first byte is 0x83, a CBOR array head, so its bytes are the envelope.",
        ),
        existing(
            "binary-over-cap",
            &x_env,
            1331,
            Expect::Fail("too-large", "envelope-over-cap"),
            "A binary envelope of 1,332 bytes with C = 1,331: too large, as a drop answers it.",
        ),
        existing(
            "armored",
            &format!("armor/encode/{X}.txt"),
            CAP,
            Expect::Valid(x_env.clone()),
            "The canonical block as a file: its first byte is '-', so it is read as armor.",
        ),
        existing(
            "text-before-begin",
            "armor/valid/text-around.txt",
            CAP,
            Expect::Valid(x_env.clone()),
            "A block with text before BEGIN as a file: its first byte is 'H'.",
        ),
        existing(
            "byte-order-mark",
            "armor/valid/byte-order-mark.txt",
            CAP,
            Expect::Valid(x_env.clone()),
            "A file that starts with a UTF-8 byte order mark: its first byte is 0xEF, so it is read as armor.",
        ),
    ];
    out.push(Case {
        name: "empty".to_owned(),
        file: "armor/file/empty.nightside".to_owned(),
        bytes: Vec::new(),
        writes: true,
        compact_cap: CAP,
        expect: Expect::Fail("invalid", "no-begin"),
        description: "An empty file: read as armor, it has no BEGIN line.".to_owned(),
    });
    out.push(Case {
        name: "binary-not-envelope".to_owned(),
        file: "armor/file/binary-not-envelope.nightside".to_owned(),
        bytes: read(&x_env)[1..].to_vec(),
        writes: true,
        compact_cap: CAP,
        expect: Expect::Fail("invalid", "no-begin"),
        description: "sealed/xwing-one-recipient.cbor without its first byte: it starts with 0xA5, a CBOR map head and not an array head, so it is read as armor and has no BEGIN line.".to_owned(),
    });
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Every vector, built from the existing envelopes.
pub fn all() -> Set {
    let encode = encode_vectors();
    let decode = decode_vectors(&encode);
    let file = file_vectors(&encode, &decode);
    Set {
        encode,
        decode,
        file,
    }
}

/// A JSON string. The texts above are ASCII but for the non-ASCII
/// characters, written as is, and need escaping only for quotes and
/// backslashes.
fn json(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn case_json(c: &Case) -> String {
    let head = format!(
        "{{\"name\": {}, \"file\": {}, \"compact_cap\": {}",
        json(&c.name),
        json(&c.file),
        c.compact_cap
    );
    match &c.expect {
        Expect::Valid(envelope) => format!(
            "{head}, \"expect\": \"valid\", \"envelope\": {}, \"description\": {}}}",
            json(envelope),
            json(&c.description)
        ),
        Expect::Fail(class, rule) => format!(
            "{head}, \"expect\": {}, \"rule\": {}, \"reason\": {}}}",
            json(class),
            json(rule),
            json(&c.description)
        ),
    }
}

fn list(name: &str, items: &[String]) -> String {
    format!("  {}: [\n    {}\n  ]", json(name), items.join(",\n    "))
}

/// index.json.
pub fn index(set: &Set) -> Vec<u8> {
    let encode: Vec<String> = set
        .encode
        .iter()
        .map(|e| {
            format!(
                "{{\"name\": {}, \"envelope\": {}, \"file\": {}, \"description\": {}}}",
                json(&e.name),
                json(&e.envelope),
                json(&e.file),
                json(&e.description)
            )
        })
        .collect();
    let decode: Vec<String> = set.decode.iter().map(case_json).collect();
    let file: Vec<String> = set.file.iter().map(case_json).collect();
    format!(
        "{{\n{},\n{},\n{}\n}}\n",
        list("encode", &encode),
        list("decode", &decode),
        list("file", &file)
    )
    .into_bytes()
}

/// Every file the vectors write, relative to test-vectors/v1, index.json
/// included.
pub fn files(set: &Set) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = set
        .encode
        .iter()
        .map(|e| (e.file.clone(), e.bytes.clone()))
        .collect();
    for c in set.decode.iter().chain(&set.file) {
        if c.writes {
            out.push((c.file.clone(), c.bytes.clone()));
        }
    }
    out.push(("armor/index.json".to_owned(), index(set)));
    out.sort();
    out
}
