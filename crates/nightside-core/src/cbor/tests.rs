// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Codec tests. Expected bytes follow RFC 8949: section 3 for head layout,
//! section 4.2.1 for deterministic form, and Appendix A where it has an
//! example (marked "App. A").

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn enc<F: FnOnce(&mut Encoder)>(f: F) -> Vec<u8> {
    encode(|e| {
        f(e);
        Ok(())
    })
    .unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---- Encoding at every head-size boundary ----

const UINT_CASES: &[(u64, &str)] = &[
    (0, "00"),     // App. A
    (1, "01"),     // App. A
    (10, "0a"),    // App. A
    (23, "17"),    // App. A
    (24, "1818"),  // App. A
    (25, "1819"),  // App. A
    (100, "1864"), // App. A
    (255, "18ff"),
    (256, "190100"),
    (1000, "1903e8"), // App. A
    (65535, "19ffff"),
    (65536, "1a00010000"),
    (1_000_000, "1a000f4240"), // App. A
    (4_294_967_295, "1affffffff"),
    (4_294_967_296, "1b0000000100000000"),
    (1_000_000_000_000, "1b000000e8d4a51000"), // App. A
    (18_446_744_073_709_551_615, "1bffffffffffffffff"), // App. A
];

#[test]
fn uint_boundaries() {
    for &(value, expected) in UINT_CASES {
        let bytes = enc(|e| e.uint(value));
        assert_eq!(bytes, hex(expected), "uint {value}");
        assert_eq!(decode(&bytes, |d| d.uint()), Ok(value), "uint {value}");
    }
}

const INT_CASES: &[(i64, &str)] = &[
    (-1, "20"),  // App. A
    (-10, "29"), // App. A
    (-24, "37"),
    (-25, "3818"),
    (-100, "3863"), // App. A
    (-256, "38ff"),
    (-257, "390100"),
    (-1000, "3903e7"), // App. A
    (-65536, "39ffff"),
    (-65537, "3a00010000"),
    (-4_294_967_296, "3affffffff"),
    (-4_294_967_297, "3b0000000100000000"),
    (i64::MIN, "3b7fffffffffffffff"),
    (i64::MAX, "1b7fffffffffffffff"),
];

#[test]
fn int_boundaries() {
    for &(value, expected) in INT_CASES {
        let bytes = enc(|e| e.int(value));
        assert_eq!(bytes, hex(expected), "int {value}");
        assert_eq!(decode(&bytes, |d| d.int()), Ok(value), "int {value}");
    }
}

#[test]
fn negative_full_range() {
    // -18446744073709551616 is "3bffffffffffffffff" (App. A).
    let bytes = enc(|e| e.negative(u64::MAX));
    assert_eq!(bytes, hex("3bffffffffffffffff"));
    assert_eq!(decode(&bytes, |d| d.negative()), Ok(u64::MAX));
    // Outside i64, so int() refuses it.
    assert_eq!(decode(&bytes, |d| d.int()), Err(Error::OutOfRange));
    assert_eq!(
        decode(&hex("1b8000000000000000"), |d| d.int()),
        Err(Error::OutOfRange)
    );
    assert_eq!(enc(|e| e.negative(0)), hex("20"));
}

#[test]
fn head_boundaries_every_major() {
    // Lengths of 2^32 and above cannot be built in a test, so check the
    // head writer directly for each major type the encoder uses.
    let cases: &[(u64, &str)] = &[
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65535, "19ffff"),
        (65536, "1a00010000"),
        (4_294_967_295, "1affffffff"),
        (4_294_967_296, "1b0000000100000000"),
        (u64::MAX, "1bffffffffffffffff"),
    ];
    for major in [
        MAJOR_UINT,
        MAJOR_NINT,
        MAJOR_BYTES,
        MAJOR_TEXT,
        MAJOR_ARRAY,
        MAJOR_MAP,
    ] {
        for &(arg, expected) in cases {
            let mut want = hex(expected);
            want[0] |= major << 5;
            let mut got = Vec::new();
            write_head(&mut got, major, arg);
            assert_eq!(got, want, "major {major} arg {arg}");
        }
    }
}

#[test]
fn rfc_examples() {
    // All from App. A.
    assert_eq!(enc(|e| e.bytes(&[])), hex("40"));
    assert_eq!(enc(|e| e.bytes(&[1, 2, 3, 4])), hex("4401020304"));
    assert_eq!(enc(|e| e.text("")), hex("60"));
    assert_eq!(enc(|e| e.text("a")), hex("6161"));
    assert_eq!(enc(|e| e.text("IETF")), hex("6449455446"));
    assert_eq!(enc(|e| e.text("\u{fc}")), hex("62c3bc"));
    assert_eq!(enc(|e| e.text("\u{6c34}")), hex("63e6b0b4"));
    assert_eq!(enc(|e| e.simple_true()), hex("f5"));
    assert_eq!(enc(|e| e.array(|_| Ok(())).unwrap()), hex("80"));
    assert_eq!(
        enc(|e| e
            .array(|a| {
                a.uint(1);
                a.uint(2);
                a.uint(3);
                Ok(())
            })
            .unwrap()),
        hex("83010203")
    );
    assert_eq!(
        enc(|e| e
            .array(|a| {
                a.uint(1);
                a.array(|b| {
                    b.uint(2);
                    b.uint(3);
                    Ok(())
                })?;
                a.array(|b| {
                    b.uint(4);
                    b.uint(5);
                    Ok(())
                })
            })
            .unwrap()),
        hex("8301820203820405")
    );
    assert_eq!(enc(|e| e.map(|_| Ok(())).unwrap()), hex("a0"));
    assert_eq!(
        enc(|e| e
            .map(|m| {
                m.uint(1, 2)?;
                m.uint(3, 4)
            })
            .unwrap()),
        hex("a201020304")
    );
    // [1, 2, ..., 25]: a 25-item array has a one-byte length.
    let bytes = enc(|e| {
        e.array(|a| {
            for i in 1..=25 {
                a.uint(i);
            }
            Ok(())
        })
        .unwrap()
    });
    assert_eq!(
        bytes,
        hex("98190102030405060708090a0b0c0d0e0f101112131415161718181819")
    );
}

#[test]
fn string_length_boundaries() {
    for (len, head) in [
        (0usize, "40"),
        (23, "57"),
        (24, "5818"),
        (255, "58ff"),
        (256, "590100"),
        (65535, "59ffff"),
        (65536, "5a00010000"),
    ] {
        let data = vec![0xabu8; len];
        let bytes = enc(|e| e.bytes(&data));
        let mut want = hex(head);
        want.extend_from_slice(&data);
        assert_eq!(bytes, want, "bytes len {len}");
        assert_eq!(decode(&bytes, |d| d.bytes()), Ok(&data[..]));

        let text = "x".repeat(len);
        let bytes = enc(|e| e.text(&text));
        let mut want = hex(head);
        want[0] = (want[0] & 0x1f) | (MAJOR_TEXT << 5);
        want.extend_from_slice(text.as_bytes());
        assert_eq!(bytes, want, "text len {len}");
        assert_eq!(decode(&bytes, |d| d.text()), Ok(text.as_str()));
    }
}

#[test]
fn container_length_boundaries() {
    for (len, head) in [(0u64, "80"), (23, "97"), (24, "9818"), (256, "990100")] {
        let bytes = enc(|e| {
            e.array(|a| {
                for _ in 0..len {
                    a.uint(0);
                }
                Ok(())
            })
            .unwrap()
        });
        assert_eq!(bytes.get(..head.len() / 2), Some(&hex(head)[..]));
        assert_eq!(bytes.len() as u64, head.len() as u64 / 2 + len);
        let got = decode(&bytes, |d| d.array_of(|d| d.uint())).unwrap();
        assert_eq!(got.len() as u64, len);
    }
    // A map with 24 entries has a one-byte length.
    let bytes = enc(|e| {
        e.map(|m| {
            for k in 0..24 {
                m.uint(k, 0)?;
            }
            Ok(())
        })
        .unwrap()
    });
    assert_eq!(bytes.get(..2), Some(&hex("b818")[..]));
}

// ---- Map ordering ----

#[test]
fn map_sorts_cose_keys() {
    let bytes = enc(|e| {
        e.map(|m| {
            m.bytes(-50, &[5, 6, 7, 8])?;
            m.bytes(-19, &[1, 2, 3, 4])
        })
        .unwrap()
    });
    // {-19: h'01020304', -50: h'05060708'}: 0x32 sorts before 0x38 0x31.
    assert_eq!(bytes, hex("a2 32 4401020304 3831 4405060708"));
}

#[test]
fn map_sorts_suite_keys() {
    let bytes = enc(|e| {
        e.map(|m| {
            m.bytes(25722, &[0x1a])?;
            m.bytes(81, &[0x0a])
        })
        .unwrap()
    });
    // 81 (0x18 0x51) sorts before 25722 (0x19 0x64 0x7a).
    assert_eq!(bytes, hex("a2 1851 410a 19647a 411a"));
}

#[test]
fn map_sorts_field_keys() {
    let bytes = enc(|e| {
        e.map(|m| {
            for k in (1..=10).rev() {
                m.uint(k, 0)?;
            }
            Ok(())
        })
        .unwrap()
    });
    assert_eq!(
        bytes,
        hex("aa 0100 0200 0300 0400 0500 0600 0700 0800 0900 0a00")
    );
}

#[test]
fn map_sorts_bytewise_not_numerically() {
    // Unsigned keys sort before negative ones, and 23 (0x17) before
    // 24 (0x18 0x18).
    let bytes = enc(|e| {
        e.map(|m| {
            m.uint(-1, 0)?;
            m.uint(24, 0)?;
            m.uint(23, 0)
        })
        .unwrap()
    });
    assert_eq!(bytes, hex("a3 1700 181800 2000"));
}

#[test]
fn map_duplicate_key_rejected_on_encode() {
    let result = encode(|e| {
        e.map(|m| {
            m.uint(1, 0)?;
            m.uint(1, 1)
        })
    });
    assert_eq!(result, Err(Error::DuplicateKey));
}

#[test]
fn map_value_must_be_one_item() {
    assert_eq!(
        encode(|e| e.map(|m| m.entry(1, |_| Ok(())))),
        Err(Error::ItemCount)
    );
    assert_eq!(
        encode(|e| e.map(|m| m.entry(1, |v| {
            v.uint(1);
            v.uint(2);
            Ok(())
        }))),
        Err(Error::ItemCount)
    );
}

#[test]
fn encode_needs_one_top_level_item() {
    assert_eq!(encode(|_| Ok(())), Err(Error::ItemCount));
    assert_eq!(
        encode(|e| {
            e.uint(1);
            e.uint(2);
            Ok(())
        }),
        Err(Error::ItemCount)
    );
}

#[test]
fn schema_owner_key_example() {
    // spec/schema.md descriptor key 2: {-19: h'01020304', -50: h'05060708'}.
    let bytes = hex("a2 32 4401020304 3831 4405060708");
    let decoded = decode(&bytes, |d| {
        d.map(|m| {
            let mut out = Vec::new();
            while let Some(entry) = m.next_entry(|k, d| Ok((k, d.bytes()?)))? {
                out.push(entry);
            }
            Ok(out)
        })
    })
    .unwrap();
    assert_eq!(
        decoded,
        vec![(-19, &[1u8, 2, 3, 4][..]), (-50, &[5u8, 6, 7, 8][..])]
    );
}

// ---- Map decoding with named keys ----

/// Decodes `{1: uint, ? 2: tstr, 3: bstr}`.
fn field_map(input: &[u8]) -> Result<(u64, Option<&str>, &[u8]), Error> {
    decode(input, |d| {
        d.map(|m| {
            let a = m.required(1, |d| d.uint())?;
            let b = m.optional(2, |d| d.text())?;
            let c = m.required(3, |d| d.bytes())?;
            Ok((a, b, c))
        })
    })
}

#[test]
fn map_named_keys() {
    assert_eq!(
        field_map(&hex("a3 0105 026161 034101")),
        Ok((5, Some("a"), &[1u8][..]))
    );
    assert_eq!(field_map(&hex("a2 0105 034101")), Ok((5, None, &[1u8][..])));
    assert_eq!(field_map(&hex("a1 0105")), Err(Error::MissingKey));
    // Key 4 was not asked for.
    assert_eq!(
        field_map(&hex("a3 0105 034101 0400")),
        Err(Error::UnknownKey)
    );
    // Key 0 sorts before key 1 and was not asked for.
    assert_eq!(
        field_map(&hex("a3 0000 0105 034101")),
        Err(Error::UnknownKey)
    );
    // An empty closure leaves every key unread.
    assert_eq!(
        decode(&hex("a1 0100"), |d| d.map(|_| Ok(()))),
        Err(Error::UnknownKey)
    );
}

#[test]
fn map_key_request_order() {
    let bytes = hex("a1 0200");
    let result = decode(&bytes, |d| {
        d.map(|m| {
            m.required(2, |d| d.uint())?;
            m.optional(1, |d| d.uint())
        })
    });
    assert_eq!(result, Err(Error::KeyRequestOrder));
}

#[test]
fn map_value_read_must_be_one_item() {
    let bytes = hex("a1 0100");
    let result = decode(&bytes, |d| d.map(|m| m.required(1, |_| Ok(()))));
    assert_eq!(result, Err(Error::ItemCount));
}

#[test]
fn map_text_key_rejected() {
    assert_eq!(
        decode(&hex("a1 6161 00"), |d| d
            .map(|m| m.optional(1, |d| d.uint()))),
        Err(Error::UnexpectedType)
    );
}

// ---- Rejection, one test per class ----

fn reject_uint(input: &str) -> Error {
    decode(&hex(input), |d| d.uint()).unwrap_err()
}

#[test]
fn reject_non_shortest_integer() {
    assert_eq!(reject_uint("1817"), Error::NonShortest);
    assert_eq!(reject_uint("1800"), Error::NonShortest);
    assert_eq!(reject_uint("1900ff"), Error::NonShortest);
    assert_eq!(reject_uint("1a0000ffff"), Error::NonShortest);
    assert_eq!(reject_uint("1b00000000ffffffff"), Error::NonShortest);
    assert_eq!(decode(&hex("3817"), |d| d.int()), Err(Error::NonShortest));
}

#[test]
fn reject_non_shortest_length() {
    assert_eq!(decode(&hex("5800"), |d| d.bytes()), Err(Error::NonShortest));
    assert_eq!(
        decode(&hex("780161"), |d| d.text()),
        Err(Error::NonShortest)
    );
    assert_eq!(
        decode(&hex("980100"), |d| d.array_of(|d| d.uint())),
        Err(Error::NonShortest)
    );
    assert_eq!(
        decode(&hex("b8010100"), |d| d.map(|m| m.optional(1, |d| d.uint()))),
        Err(Error::NonShortest)
    );
    // Non-shortest map key.
    assert_eq!(
        decode(&hex("a1 1801 00"), |d| d
            .map(|m| m.optional(1, |d| d.uint()))),
        Err(Error::NonShortest)
    );
}

#[test]
fn reject_indefinite_length() {
    assert_eq!(
        decode(&hex("5f4101ff"), |d| d.bytes()),
        Err(Error::Indefinite)
    );
    assert_eq!(
        decode(&hex("7f6161ff"), |d| d.text()),
        Err(Error::Indefinite)
    );
    assert_eq!(
        decode(&hex("9f01ff"), |d| d.array_of(|d| d.uint())),
        Err(Error::Indefinite)
    );
    assert_eq!(
        decode(&hex("bf0100ff"), |d| d.map(|m| m.optional(1, |d| d.uint()))),
        Err(Error::Indefinite)
    );
}

#[test]
fn reject_unsorted_map_keys() {
    let one_two = |d: &mut Decoder<'_>| {
        d.map(|m| {
            m.optional(1, |d| d.uint())?;
            m.optional(2, |d| d.uint())
        })
    };
    assert_eq!(
        decode(&hex("a2 0200 0100"), one_two),
        Err(Error::UnsortedKeys)
    );
    // {-50: .., -19: ..}: 0x38 0x31 must come after 0x32.
    let cose = hex("a2 3831 40 32 40");
    let result = decode(&cose, |d| {
        d.map(|m| {
            while m.next_entry(|_, d| d.bytes())?.is_some() {}
            Ok(())
        })
    });
    assert_eq!(result, Err(Error::UnsortedKeys));
    // 25722 before 81.
    let suites = hex("a2 19647a 40 1851 40");
    let result = decode(&suites, |d| {
        d.map(|m| {
            while m.next_entry(|_, d| d.bytes())?.is_some() {}
            Ok(())
        })
    });
    assert_eq!(result, Err(Error::UnsortedKeys));
}

#[test]
fn reject_duplicate_map_keys() {
    let result = decode(&hex("a2 0100 0101"), |d| {
        d.map(|m| {
            while m.next_entry(|_, d| d.uint())?.is_some() {}
            Ok(())
        })
    });
    assert_eq!(result, Err(Error::DuplicateKey));
}

#[test]
fn reject_float() {
    assert_eq!(reject_uint("f93c00"), Error::Float); // 1.0, App. A
    assert_eq!(reject_uint("fa47c35000"), Error::Float); // 100000.0, App. A
    assert_eq!(reject_uint("fb3ff199999999999a"), Error::Float); // 1.1, App. A
}

#[test]
fn reject_tag() {
    assert_eq!(reject_uint("c11a514b67b0"), Error::Tag); // 1(1363896240), App. A
    assert_eq!(reject_uint("d9d9f700"), Error::Tag); // self-described CBOR
}

#[test]
fn reject_false() {
    assert_eq!(decode(&hex("f4"), |d| d.simple_true()), Err(Error::False));
}

#[test]
fn reject_null() {
    assert_eq!(decode(&hex("f6"), |d| d.simple_true()), Err(Error::Null));
}

#[test]
fn reject_undefined() {
    assert_eq!(
        decode(&hex("f7"), |d| d.simple_true()),
        Err(Error::Undefined)
    );
}

#[test]
fn reject_other_simple_values() {
    for input in ["f0", "e0", "f3", "f820", "f8ff", "f815"] {
        assert_eq!(
            decode(&hex(input), |d| d.simple_true()),
            Err(Error::SimpleValue),
            "{input}"
        );
    }
}

#[test]
fn reject_break() {
    assert_eq!(reject_uint("ff"), Error::Break);
}

#[test]
fn reject_reserved_additional_info() {
    for input in [
        "1c", "1d", "1e", "3c", "5c", "7d", "9e", "bc", "dc", "fc", "fd", "fe",
    ] {
        assert_eq!(reject_uint(input), Error::ReservedAdditionalInfo, "{input}");
    }
    // 31 on an integer is not well-formed either.
    assert_eq!(reject_uint("1f"), Error::ReservedAdditionalInfo);
    assert_eq!(reject_uint("3f"), Error::ReservedAdditionalInfo);
}

#[test]
fn reject_invalid_utf8() {
    assert_eq!(
        decode(&hex("62c328"), |d| d.text()),
        Err(Error::InvalidUtf8)
    );
    assert_eq!(decode(&hex("61ff"), |d| d.text()), Err(Error::InvalidUtf8));
}

#[test]
fn reject_truncated() {
    assert_eq!(reject_uint(""), Error::Truncated);
    assert_eq!(reject_uint("18"), Error::Truncated);
    assert_eq!(reject_uint("1901"), Error::Truncated);
    assert_eq!(reject_uint("1b00000001000000"), Error::Truncated);
    // A map whose second value is missing.
    assert_eq!(
        decode(&hex("a2 0100 0218"), |d| d.map(|m| {
            m.optional(1, |d| d.uint())?;
            m.optional(2, |d| d.uint())
        })),
        Err(Error::Truncated)
    );
}

#[test]
fn reject_trailing_bytes() {
    assert_eq!(
        decode(&hex("0100"), |d| d.uint()),
        Err(Error::TrailingBytes)
    );
    assert_eq!(
        decode(&hex("80 80"), |d| d.array_of(|d| d.uint())),
        Err(Error::TrailingBytes)
    );
}

#[test]
fn reject_wrong_type() {
    assert_eq!(decode(&hex("20"), |d| d.uint()), Err(Error::UnexpectedType));
    assert_eq!(
        decode(&hex("6161"), |d| d.bytes()),
        Err(Error::UnexpectedType)
    );
    assert_eq!(decode(&hex("f5"), |d| d.uint()), Err(Error::UnexpectedType));
    assert_eq!(
        decode(&hex("00"), |d| d.simple_true()),
        Err(Error::UnexpectedType)
    );
    assert_eq!(decode(&hex("f5"), |d| d.simple_true()), Ok(()));
}

// ---- Hostile input ----

#[test]
fn reject_declared_length_larger_than_input() {
    // Byte string of 2^32 bytes with none present.
    assert_eq!(
        decode(&hex("5b0000000100000000"), |d| d.bytes()),
        Err(Error::LengthExceedsInput)
    );
    assert_eq!(
        decode(&hex("4401"), |d| d.bytes()),
        Err(Error::LengthExceedsInput)
    );
    assert_eq!(
        decode(&hex("7a7fffffff"), |d| d.text()),
        Err(Error::LengthExceedsInput)
    );
    // Array of 2^64 - 1 items: refused before any allocation.
    assert_eq!(
        decode(&hex("9bffffffffffffffff"), |d| d.array_of(|d| d.uint())),
        Err(Error::LengthExceedsInput)
    );
    assert_eq!(
        decode(&hex("82 00"), |d| d.array_of(|d| d.uint())),
        Err(Error::LengthExceedsInput)
    );
    // Map of 2 entries with 3 bytes left.
    assert_eq!(
        decode(&hex("a2 0100 02"), |d| d.map(|_| Ok(()))),
        Err(Error::LengthExceedsInput)
    );
    assert_eq!(
        decode(&hex("bbffffffffffffffff"), |d| d.map(|_| Ok(()))),
        Err(Error::LengthExceedsInput)
    );
}

fn nested(d: &mut Decoder<'_>, levels: usize) -> Result<u64, Error> {
    if levels == 0 {
        d.uint()
    } else {
        d.array(|d, _| nested(d, levels - 1))
    }
}

#[test]
fn depth_limit() {
    let mut ok = vec![0x81u8; MAX_DEPTH];
    ok.push(0x07);
    assert_eq!(decode(&ok, |d| nested(d, MAX_DEPTH)), Ok(7));

    let mut deep = vec![0x81u8; MAX_DEPTH + 1];
    deep.push(0x07);
    assert_eq!(
        decode(&deep, |d| nested(d, MAX_DEPTH + 1)),
        Err(Error::DepthExceeded)
    );

    // Maps count toward the same limit.
    let mut maps = Vec::new();
    for _ in 0..=MAX_DEPTH {
        maps.extend_from_slice(&[0xa1, 0x01]);
    }
    maps.push(0x00);
    fn nested_map(d: &mut Decoder<'_>, levels: usize) -> Result<u64, Error> {
        if levels == 0 {
            d.uint()
        } else {
            d.map(|m| m.required(1, |d| nested_map(d, levels - 1)))
        }
    }
    assert_eq!(
        decode(&maps, |d| nested_map(d, MAX_DEPTH + 1)),
        Err(Error::DepthExceeded)
    );
}

#[test]
fn array_closure_must_read_every_item() {
    assert_eq!(
        decode(&hex("82 01 02"), |d| d.array(|d, _| d.uint())),
        Err(Error::ItemCount)
    );
    // Reading past the end of an array never reads into the parent.
    assert_eq!(
        decode(&hex("82 81 01 02"), |d| {
            d.array(|d, _| {
                d.array(|d, _| {
                    d.uint()?;
                    d.uint()
                })
            })
        }),
        Err(Error::ItemCount)
    );
}

#[test]
fn decode_needs_one_top_level_item() {
    assert_eq!(decode(&hex("01"), |_| Ok(())), Err(Error::ItemCount));
    assert_eq!(
        decode(&hex("0102"), |d| {
            d.uint()?;
            d.uint()
        }),
        Err(Error::ItemCount)
    );
}

#[test]
fn schema_header_example_round_trip() {
    // The compact envelope's header from spec/schema.md:
    // {1: 1, 2: 25722, 4: 3, 5: [{1: h'01', 2: h'c1c2', 3: h'd1d2'}],
    //  6: [1024], 7: [1, h'0f0e']}
    let bytes = enc(|e| {
        e.map(|m| {
            m.entry(7, |e| {
                e.array(|a| {
                    a.uint(1);
                    a.bytes(&[0x0f, 0x0e]);
                    Ok(())
                })
            })?;
            m.uint(1, 1)?;
            m.entry(6, |e| {
                e.array(|a| {
                    a.uint(1024);
                    Ok(())
                })
            })?;
            m.uint(2, 25722)?;
            m.uint(4, 3)?;
            m.entry(5, |e| {
                e.array(|a| {
                    a.map(|w| {
                        w.bytes(3, &[0xd1, 0xd2])?;
                        w.bytes(1, &[0x01])?;
                        w.bytes(2, &[0xc1, 0xc2])
                    })
                })
            })
        })
        .unwrap()
    });
    let want =
        hex("a6 0101 0219647a 0403 0581a3 014101 0242c1c2 0342d1d2 06811904 00 07820142 0f0e");
    assert_eq!(bytes, want);

    type Wrap<'a> = (&'a [u8], &'a [u8], &'a [u8]);
    let decoded = decode(&bytes, |d| {
        d.map(|m| {
            let v = m.required(1, |d| d.uint())?;
            let suite = m.required(2, |d| d.uint())?;
            let receipt = m.optional(3, |d| d.bytes())?;
            let profile = m.required(4, |d| d.uint())?;
            let wraps: Vec<Wrap<'_>> = m.required(5, |d| {
                d.array_of(|d| {
                    d.map(|w| {
                        Ok((
                            w.required(1, |d| d.bytes())?,
                            w.required(2, |d| d.bytes())?,
                            w.required(3, |d| d.bytes())?,
                        ))
                    })
                })
            })?;
            let sizes = m.required(6, |d| d.array_of(|d| d.uint()))?;
            let gate = m.optional(7, |d| {
                d.array(|d, len| {
                    if len != 2 {
                        return Err(Error::ItemCount);
                    }
                    Ok((d.uint()?, d.bytes()?))
                })
            })?;
            let sealed = m.optional(8, |d| d.uint())?;
            Ok((v, suite, receipt, profile, wraps, sizes, gate, sealed))
        })
    })
    .unwrap();
    assert_eq!(decoded.0, 1);
    assert_eq!(decoded.1, 25722);
    assert_eq!(decoded.2, None);
    assert_eq!(decoded.3, 3);
    assert_eq!(
        decoded.4,
        vec![(&[1u8][..], &[0xc1u8, 0xc2][..], &[0xd1u8, 0xd2][..])]
    );
    assert_eq!(decoded.5, vec![1024]);
    assert_eq!(decoded.6, Some((1, &[0x0fu8, 0x0e][..])));
    assert_eq!(decoded.7, None);
}

#[test]
fn key_cmp_matches_encoding() {
    let keys = [
        0i64, 1, 23, 24, 255, 256, 25722, 65536, -1, -19, -24, -25, -50, -257,
    ];
    for &a in &keys {
        for &b in &keys {
            let ea = enc(|e| e.int(a));
            let eb = enc(|e| e.int(b));
            assert_eq!(key_cmp(a, b), ea.cmp(&eb), "{a} vs {b}");
        }
    }
}
