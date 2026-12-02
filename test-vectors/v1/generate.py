# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Generates the wire version 1 test vectors from spec/schema.md.

Python 3 standard library only. CBOR is encoded by hand here (RFC 8949,
core deterministic encoding, section 4.2.1) so the vectors do not depend on
the reference implementation. Running this twice gives identical files.

Usage: python3 test-vectors/v1/generate.py
"""

import copy
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


# ---- CBOR ----


class Raw(bytes):
    """Bytes written verbatim, to build invalid input."""


class Pairs(list):
    """A map written in the given entry order, unsorted, duplicates kept."""


def head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < 1 << (8 * size):
            return bytes([(major << 5) | info]) + arg.to_bytes(size, "big")
    raise ValueError(arg)


def enc(v):
    if isinstance(v, Raw):
        return bytes(v)
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, Pairs):
        return head(5, len(v)) + b"".join(enc(k) + enc(x) for k, x in v)
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(v)


def diag(v):
    """CBOR diagnostic notation (RFC 8949 section 8), map keys in encoded order."""
    if v is True:
        return "true"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, bytes):
        return "h'" + v.hex() + "'"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(diag(x) for x in v) + "]"
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: enc(kv[0]))
        return "{" + ", ".join(diag(k) + ": " + diag(x) for k, x in items) + "}"
    raise TypeError(v)


# ---- Building blocks ----

h = bytes.fromhex
MLKEM, XWING = 0x0051, 0x647A
OWNER = {-19: h("01020304"), -50: h("05060708")}
SIG = {-19: h("51525354"), -50: h("55565758")}
CONTEXT = "nightside descriptor"
U64_MAX = (1 << 64) - 1
BOUNDARY_INTS = [23, 24, 255, 256, 65535, 65536, 1 << 32, U64_MAX]


def signed(unsigned):
    d = copy.deepcopy(unsigned)
    d[10] = dict(SIG)
    return d


def unsigned_min():
    """The schema's "Shape" example: every list at its smallest."""
    return {
        1: 1,
        2: dict(OWNER),
        3: [MLKEM],
        4: [{1: h("01"), 2: {MLKEM: h("0a0b0c0d")}}],
        5: [{1: 1, 2: ["https://drop.example.com/v1"]}],
        6: {1: 262144, 2: 2147483648},
        7: ["tip/v1"],
        8: {1: {}},
    }


def descriptor_schema():
    return {
        1: 1,
        2: dict(OWNER),
        3: [MLKEM, XWING],
        4: [
            {1: h("01"), 2: {MLKEM: h("0a0b0c0d"), XWING: h("1a1b1c1d")}},
            {1: h("02"), 2: {MLKEM: h("0e0f1011")}},
        ],
        5: [
            {1: 1, 2: ["https://drop.example.com/v1"]},
            {1: 2, 2: ["http://exampleabcxyz.onion/v1"]},
            {1: 3, 2: ["in.drop.example.com"], 3: 2048},
            {1: 4, 2: ["wss://relay-one.example", "wss://relay-two.example"]},
        ],
        6: {1: 262144, 2: 2147483648},
        7: ["contact/v1", "tip/v1", "secret/v1"],
        8: {1: {1: 7776000, 2: True}, 2: {}, 3: {}},
        9: h("b51e" * 16),
        10: dict(SIG),
    }


def all_carriers():
    return [
        {1: 1, 2: ["https://drop.example.com/v1"], 3: 2147483648},
        {1: 2, 2: ["http://exampleabcxyz.onion/v1"], 3: 1073741824},
        {1: 3, 2: ["in.drop.example.com"], 3: 2048},
        {1: 4, 2: ["wss://relay-one.example", "wss://relay-two.example"], 3: 262144},
    ]


def descriptor_max():
    d = descriptor_schema()
    d[5] = all_carriers()
    # ttl on every profile; archive only on tip, as in the schema example,
    # since the profile table decides where archive is allowed.
    d[8] = {p: {1: 86400 * p} for p in range(1, 8)}
    d[8][1][2] = True
    return d


def wrap(kid, enc_, key):
    return {1: kid, 2: enc_, 3: key}


def padme(n):
    """Padme from spec/sealing.md S6, with Padme(0) = 0 and Padme(1) = 1 (S11)."""
    if n < 2:
        return n
    e = n.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    return (n + mask) & ~mask


def header_schema():
    return {
        1: 1,
        2: MLKEM,
        3: h("2a2b2c2d"),
        4: 1,
        5: [wrap(h("01"), h("c1c2c3c4"), h("d1d2d3d4")), wrap(h("02"), h("c5c6c7c8"), h("d5d6d7d8"))],
        6: [2048, 3604480, 40],
        7: [1, h("0f0e0d0c")],
    }


def header_min():
    return {1: 1, 2: MLKEM, 4: 3, 5: [wrap(h("01"), h("c1c2"), h("d1d2"))], 6: []}


def header_max():
    return {
        1: 1,
        2: XWING,
        3: h("2a2b2c2d"),
        4: 2,
        5: [wrap(h("01"), h("c1c2c3c4"), h("d1d2d3d4")), wrap(h("02"), h("c5c6c7c8"), h("d5d6d7d8"))],
        6: [4096, 1048576],
        7: [2, h("0f0e0d0c")],
        8: 1,
    }


def part(kind, size, fill, name=None, media=None):
    p = {1: kind, 4: size, 5: bytes([fill]) * 32}
    if name is not None:
        p[2] = name
    if media is not None:
        p[3] = media
    return p


def manifest_schema():
    return {
        1: "tip/v1",
        3: 1,
        4: {1: MLKEM, 2: h("e1e2e3e4")},
        5: [
            {1: 1, 3: "text/markdown", 4: 2048, 5: h("a91f" * 16)},
            {1: 3, 2: "invoices-q3.pdf", 3: "application/pdf", 4: 3565158, 5: h("07cc" * 16)},
            {1: 4, 2: "Staging API key", 4: 40, 5: h("5e" * 32)},
        ],
    }


def manifest_min():
    return {1: "tip/v1", 5: []}


def manifest_max():
    return {
        1: "file/v1",
        2: "Ada, ada@example.com",
        3: 1,
        4: {1: XWING, 2: h("e1e2e3e4")},
        5: [
            part(1, 512, 0x11, "note.md", "text/markdown"),
            part(3, 3565158, 0x22, "invoices-q3.pdf", "application/pdf"),
        ],
    }


def envelope(header, *parts):
    return [header, *parts]


def envelope_schema():
    h_ = {1: 1, 2: XWING, 4: 3, 5: [wrap(h("01"), h("c1c2"), h("d1d2"))], 6: [1024], 7: [1, h("0f0e")]}
    return envelope(h_, [h("a0a1a2a3")], [h("b0b1b2b3")])


def envelope_many():
    hd = header_max()
    hd[6] = [4096, 1048576]
    return envelope(
        hd,
        [h("a0a1a2a3a4a5"), h("a6a7a8a9")],
        [h("b0b1b2b3"), h("b4b5b6b7"), h("b8b9")],
        [h("c0c1c2c3c4c5c6c7")],
    )


def with_(base, path, value):
    """A deep copy of `base` with the item at `path` set, or deleted when
    `value` is DELETE."""
    v = copy.deepcopy(base)
    target = v
    for key in path[:-1]:
        target = target[key]
    if value is DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return v


DELETE = object()


def pairs(d, order):
    return Pairs((k, d[k]) for k in order)


# ---- Valid vectors: (name, object, value, description) ----

VALID = [
    # Descriptor
    ("descriptor-schema-example", "descriptor", descriptor_schema(),
     "The descriptor example from spec/schema.md."),
    ("descriptor-minimal", "descriptor", signed(unsigned_min()),
     "Only required keys, every list and map at one entry."),
    ("descriptor-maximal", "descriptor", descriptor_max(),
     "Every optional key present: form, max on every carrier, ttl on every profile, archive on tip."),
    ("descriptor-all-carrier-kinds", "descriptor", signed(with_(unsigned_min(), [5], all_carriers())),
     "One carrier of each kind (http, onion, dns, relay), each with max."),
    ("descriptor-all-profiles", "descriptor", signed(with_(unsigned_min(), [8], {p: {} for p in range(1, 8)})),
     "Every profile id from 1 (tip) to 7 (agent), with empty rules."),
    ("descriptor-archive", "descriptor", signed(with_(unsigned_min(), [8], {1: {2: True}})),
     "A profile with archive set to true and no ttl."),
    ("descriptor-xwing-first", "descriptor",
     signed(with_(with_(unsigned_min(), [3], [XWING, MLKEM]), [4, 0, 2], {MLKEM: h("0a0b"), XWING: h("1a1b")})),
     "Suites in preference order, X-Wing first, not ascending."),
    ("descriptor-kid-lengths", "descriptor",
     signed(with_(unsigned_min(), [4], [{1: h("01"), 2: {MLKEM: h("0a")}}, {1: bytes(range(16)), 2: {XWING: h("1a")}}])),
     "Recipient key ids of 1 byte and of 16 bytes."),
    ("descriptor-limits-boundaries", "descriptor", signed(with_(unsigned_min(), [6], {1: 65535, 2: U64_MAX})),
     "Limits at 65535 and at 2^64-1."),
    ("unsigned-descriptor-minimal", "unsigned-descriptor", unsigned_min(),
     "The unsigned descriptor inside the descriptor-to-sign example from spec/schema.md; descriptor-minimal without key 10."),
    ("descriptor-to-sign-minimal", "descriptor-to-sign", [CONTEXT, unsigned_min()],
     "The descriptor-to-sign example from spec/schema.md: the bytes signed for unsigned-descriptor-minimal and descriptor-minimal."),
    ("unsigned-descriptor-maximal", "unsigned-descriptor", with_(descriptor_max(), [10], DELETE),
     "descriptor-maximal without key 10."),
    ("descriptor-to-sign-maximal", "descriptor-to-sign", [CONTEXT, with_(descriptor_max(), [10], DELETE)],
     "The bytes signed for unsigned-descriptor-maximal and descriptor-maximal."),
    # Header
    ("header-schema-example", "header", header_schema(), "The header example from spec/schema.md."),
    ("header-minimal", "header", header_min(), "Only required keys: one wrap, empty sizes."),
    ("header-maximal", "header", header_max(), "Every optional key present: receipt, gate and sealed."),
    ("header-sealed-edge", "header", with_(header_schema(), [8], 1), "Sealed by the drop on arrival (edge)."),
    ("header-invite-gate", "header", with_(header_schema(), [7], [2, h("1d1c1b1a")]), "An invite token gate."),
    ("header-empty-sizes", "header", with_(header_schema(), [6], []), "No parts besides the manifest: sizes is empty."),
    ("header-no-receipt", "header", with_(header_schema(), [3], DELETE), "The sender keeps no receipt."),
    ("header-size-boundaries", "header", with_(header_min(), [6], BOUNDARY_INTS),
     "Sizes at every integer head boundary: 23, 24, 255, 256, 65535, 65536, 2^32, 2^64-1."),
    ("header-kids-shared-prefix", "header",
     with_(header_min(), [5], [wrap(h("01"), h("c1"), h("d1")), wrap(h("0102"), h("c2"), h("d2"))]),
     "Two wraps whose kids share a prefix (01 and 0102) but differ: kids are compared whole."),
    ("header-kid-lengths", "header",
     with_(header_min(), [5], [wrap(h("01"), h("c1"), h("d1")), wrap(bytes(range(16)), h("c2"), h("d2"))]),
     "Wraps with key ids of 1 byte and of 16 bytes."),
    ("header-byte-lengths", "header",
     with_(header_min(), [5], [wrap(h("01"), b"\xc1" * 23, b"\xd1" * 24), wrap(h("02"), b"\xc2" * 255, b"\xd2" * 256)]),
     "Byte strings of 23, 24, 255 and 256 bytes."),
    # Manifest
    ("manifest-schema-example", "manifest", manifest_schema(), "The manifest example from spec/schema.md."),
    ("manifest-minimal", "manifest", manifest_min(), "Only required keys: type and an empty part list."),
    ("manifest-maximal", "manifest", manifest_max(), "Every optional key present: from, body, reply, name, media."),
    ("manifest-zero-parts", "manifest", {1: "contact/v1", 2: "Ada", 5: []}, "A message with no parts."),
    ("manifest-all-part-kinds", "manifest",
     {1: "report/v1", 3: 1, 5: [part(k, 16 * k, k) for k in range(1, 6)]},
     "One part of each kind: text, json, file, secret, ref."),
    ("manifest-from", "manifest", with_(manifest_min(), [2], "Ada, ada@example.com"), "Sender details present."),
    ("manifest-reply-mlkem1024-p384", "manifest", with_(manifest_min(), [4], {1: MLKEM, 2: h("e1e2e3e4")}),
     "A reply key for suite mlkem1024-p384."),
    ("manifest-reply-xwing", "manifest", with_(manifest_min(), [4], {1: XWING, 2: h("e5e6e7e8")}),
     "A reply key for suite xwing."),
    ("manifest-text-lengths", "manifest",
     {1: "file/v1", 5: [part(3, 1, 1, "a" * 23), part(3, 1, 2, "b" * 24), part(3, 1, 3, "c" * 255), part(3, 1, 4, "d" * 256)]},
     "Text strings of 23, 24, 255 and 256 bytes."),
    ("manifest-non-ascii", "manifest", with_(manifest_min(), [2], "Zoë Müller, 東京"),
     "Non-ASCII UTF-8 text (two-byte and three-byte sequences)."),
    ("manifest-size-boundaries", "manifest",
     {1: "file/v1", 5: [part(1, n, i) for i, n in enumerate(BOUNDARY_INTS)]},
     "Part sizes at every integer head boundary: 23, 24, 255, 256, 65535, 65536, 2^32, 2^64-1."),
    # Envelope
    ("envelope-schema-example", "envelope", envelope_schema(), "The compact envelope example from spec/schema.md."),
    ("envelope-minimal", "envelope", envelope(header_min(), [h("a0a1a2a3")]),
     "A single part (the manifest) of one chunk."),
    ("envelope-maximal", "envelope", envelope_many(), "Maximal header, several parts of several chunks."),
    ("envelope-multi-part", "envelope",
     envelope(with_(header_min(), [6], [8, 8]), [h("a0a1"), h("a2a3")], [h("b0b1"), h("b2b3"), h("b4")], [h("c0"), h("c1")]),
     "Three parts, each of several chunks."),
]


# ---- Invalid vectors: (name, object, bytes, reason) ----


def subst(value, path, raw):
    return enc(with_(value, path, Raw(raw)))


UMIN = unsigned_min()
DMIN = signed(UMIN)
HMAX = header_max()
HMIN = header_min()
MMAX = manifest_max()
EMIN = envelope(header_min(), [h("a0a1a2a3")])

INVALID = [
    # Encoding rules
    ("header-non-shortest-integer", "header", subst(HMAX, [1], b"\x18\x01"), "An integer is not in its shortest form."),
    ("header-non-shortest-length", "header", subst(HMAX, [3], b"\x58\x04" + HMAX[3]), "A byte string length is not in its shortest form."),
    ("header-indefinite-length", "header", subst(HMAX, [6], b"\x9f" + enc(4096) + enc(1048576) + b"\xff"), "An array has indefinite length."),
    ("header-unsorted-keys", "header", enc(pairs(HMAX, [1, 2, 3, 4, 5, 6, 8, 7])), "Map keys are not in ascending encoded order."),
    ("header-duplicate-key", "header", enc(pairs(HMAX, [1, 2, 3, 3, 4, 5, 6, 7, 8])), "A map key appears twice."),
    ("header-float", "header", subst(HMAX, [1], b"\xf9\x3c\x00"), "A floating-point value."),
    ("header-tag", "header", subst(HMAX, [3], b"\xc2" + enc(HMAX[3])), "A tagged value."),
    ("header-false", "header", enc(with_(HMAX, [8], False)), "The simple value false."),
    ("header-null", "header", enc(with_(HMAX, [3], None)), "The simple value null for an optional field."),
    ("header-undefined", "header", subst(HMAX, [3], b"\xf7"), "The simple value undefined."),
    ("manifest-invalid-utf8", "manifest", subst(MMAX, [1], b"\x67file/v\xff"), "A text string is not valid UTF-8."),
    ("header-trailing-bytes", "header", enc(HMAX) + b"\x00", "Bytes follow the top-level item."),
    ("header-truncated", "header", enc(HMAX)[:-1], "The input ends inside an item."),
    ("envelope-trailing-bytes", "envelope", enc(EMIN) + b"\x00", "Bytes follow the envelope."),
    # Unknown keys
    ("descriptor-unknown-key", "descriptor", enc(with_(DMIN, [11], 0)), "Key 11 is not a descriptor field."),
    ("unsigned-descriptor-unknown-key", "unsigned-descriptor", enc(with_(UMIN, [11], 0)), "Key 11 is not an unsigned descriptor field."),
    ("unsigned-descriptor-with-sig", "unsigned-descriptor", enc(DMIN), "Key 10 is not an unsigned descriptor field."),
    ("descriptor-recipient-unknown-key", "descriptor", enc(with_(DMIN, [4, 0, 3], 0)), "Key 3 is not a recipient field."),
    ("descriptor-carrier-unknown-key", "descriptor", enc(with_(DMIN, [5, 0, 4], 0)), "Key 4 is not a carrier field."),
    ("descriptor-limits-unknown-key", "descriptor", enc(with_(DMIN, [6, 3], 0)), "Key 3 is not a limits field."),
    ("descriptor-profile-rules-unknown-key", "descriptor", enc(with_(DMIN, [8, 1, 3], 0)), "Key 3 is not a profile rules field."),
    ("header-unknown-key", "header", enc(with_(HMAX, [9], 0)), "Key 9 is not a header field."),
    ("header-wrap-unknown-key", "header", enc(with_(HMAX, [5, 0, 4], 0)), "Key 4 is not a wrap field."),
    ("header-gate-extra-element", "header", enc(with_(HMAX, [7], [2, h("0f0e0d0c"), 0])), "A gate has more than two elements."),
    ("manifest-unknown-key", "manifest", enc(with_(MMAX, [6], 0)), "Key 6 is not a manifest field."),
    ("manifest-part-unknown-key", "manifest", enc(with_(MMAX, [5, 0, 6], 0)), "Key 6 is not a part entry field."),
    ("manifest-reply-unknown-key", "manifest", enc(with_(MMAX, [4, 3], 0)), "Key 3 is not a reply key field."),
    ("envelope-header-unknown-key", "envelope", enc(with_(EMIN, [0, 9], 0)), "Key 9 is not a header field."),
    # Missing required keys
    ("descriptor-missing-sig", "descriptor", enc(UMIN), "The descriptor has no sig (key 10)."),
    ("unsigned-descriptor-missing-limits", "unsigned-descriptor", enc(with_(UMIN, [6], DELETE)), "The unsigned descriptor has no limits (key 6)."),
    ("descriptor-recipient-missing-keys", "descriptor", enc(with_(DMIN, [4, 0, 2], DELETE)), "A recipient has no keys (key 2)."),
    ("descriptor-carrier-missing-addrs", "descriptor", enc(with_(DMIN, [5, 0, 2], DELETE)), "A carrier has no addrs (key 2)."),
    ("descriptor-limits-missing-message", "descriptor", enc(with_(DMIN, [6, 2], DELETE)), "Limits has no message (key 2)."),
    ("header-missing-v", "header", enc(with_(HMAX, [1], DELETE)), "The header has no v (key 1)."),
    ("header-missing-sizes", "header", enc(with_(HMAX, [6], DELETE)), "The header has no sizes (key 6)."),
    ("header-wrap-missing-enc", "header", enc(with_(HMAX, [5, 0, 2], DELETE)), "A wrap has no enc (key 2)."),
    ("header-gate-missing-element", "header", enc(with_(HMAX, [7], [2])), "A gate has one element instead of two."),
    ("manifest-missing-type", "manifest", enc(with_(MMAX, [1], DELETE)), "The manifest has no type (key 1)."),
    ("manifest-missing-parts", "manifest", enc(with_(MMAX, [5], DELETE)), "The manifest has no parts (key 5)."),
    ("manifest-part-missing-sha256", "manifest", enc(with_(MMAX, [5, 0, 5], DELETE)), "A part entry has no sha256 (key 5)."),
    ("manifest-reply-missing-key", "manifest", enc(with_(MMAX, [4, 2], DELETE)), "A reply key has no key (key 2)."),
    # Wrong version
    ("descriptor-wrong-v", "descriptor", enc(with_(DMIN, [1], 2)), "v is 2, not 1."),
    ("unsigned-descriptor-wrong-v", "unsigned-descriptor", enc(with_(UMIN, [1], 0)), "v is 0, not 1."),
    ("header-wrong-v", "header", enc(with_(HMAX, [1], 2)), "v is 2, not 1."),
    ("envelope-header-wrong-v", "envelope", enc(with_(EMIN, [0, 1], 2)), "The header's v is 2, not 1."),
    # Empty one-or-more lists
    ("descriptor-empty-owner", "descriptor", enc(with_(DMIN, [2], {})), "owner is empty."),
    ("descriptor-empty-suites", "descriptor", enc(with_(DMIN, [3], [])), "suites is empty."),
    ("descriptor-empty-recipients", "descriptor", enc(with_(DMIN, [4], [])), "recipients is empty."),
    ("descriptor-empty-recipient-keys", "descriptor", enc(with_(DMIN, [4, 0, 2], {})), "A recipient's keys map is empty."),
    ("descriptor-empty-carriers", "descriptor", enc(with_(DMIN, [5], [])), "carriers is empty."),
    ("descriptor-empty-carrier-addrs", "descriptor", enc(with_(DMIN, [5, 0, 2], [])), "A carrier's addrs is empty."),
    ("descriptor-empty-accepts", "descriptor", enc(with_(DMIN, [7], [])), "accepts is empty."),
    ("descriptor-empty-profiles", "descriptor", enc(with_(DMIN, [8], {})), "profiles is empty."),
    ("descriptor-empty-sig", "descriptor", enc(with_(DMIN, [10], {})), "sig is empty."),
    ("header-empty-wraps", "header", enc(with_(HMAX, [5], [])), "wraps is empty."),
    ("envelope-no-parts", "envelope", enc([header_min()]), "The envelope has a header and no parts."),
    ("envelope-empty-part-chunks", "envelope", enc(envelope(header_min(), [h("a0a1a2a3")], [])), "A part has no chunks."),
    # Sizes
    ("descriptor-kid-0", "descriptor", enc(with_(DMIN, [4, 0, 1], b"")), "A recipient kid is 0 bytes, not 1 to 16."),
    ("descriptor-kid-17", "descriptor", enc(with_(DMIN, [4, 0, 1], bytes(17))), "A recipient kid is 17 bytes, not 1 to 16."),
    ("header-kid-0", "header", enc(with_(HMAX, [5, 0, 1], b"")), "A wrap kid is 0 bytes, not 1 to 16."),
    ("header-kid-17", "header", enc(with_(HMAX, [5, 0, 1], bytes(17))), "A wrap kid is 17 bytes, not 1 to 16."),
    ("descriptor-form-31", "descriptor", enc(with_(descriptor_max(), [9], bytes(31))), "form is 31 bytes, not 32."),
    ("descriptor-form-33", "descriptor", enc(with_(descriptor_max(), [9], bytes(33))), "form is 33 bytes, not 32."),
    ("manifest-sha256-31", "manifest", enc(with_(MMAX, [5, 0, 5], bytes(31))), "A part sha256 is 31 bytes, not 32."),
    ("manifest-sha256-33", "manifest", enc(with_(MMAX, [5, 0, 5], bytes(33))), "A part sha256 is 33 bytes, not 32."),
    ("manifest-body-0", "manifest", enc(with_(MMAX, [3], 0)), "body is 0; a part number is at least 1."),
    # Unknown registry ids
    ("descriptor-unknown-suite", "descriptor", enc(with_(DMIN, [3], [0x50])), "Suite id 0x0050 is not in the registry."),
    ("descriptor-recipient-unknown-suite", "descriptor", enc(with_(DMIN, [4, 0, 2], {0x50: h("0a0b0c0d")})), "A recipient key is under suite id 0x0050, not in the registry."),
    ("header-unknown-suite", "header", enc(with_(HMAX, [2], 0x50)), "Suite id 0x0050 is not in the registry."),
    ("manifest-reply-unknown-suite", "manifest", enc(with_(MMAX, [4, 1], 0x50)), "The reply key's suite id 0x0050 is not in the registry."),
    ("unsigned-descriptor-owner-unknown-alg", "unsigned-descriptor", enc(with_(UMIN, [2, -7], h("09"))), "Signature algorithm -7 is not in the registry."),
    ("descriptor-unknown-profile", "descriptor", enc(with_(DMIN, [8], {8: {}})), "Profile id 8 is not in the registry."),
    ("header-unknown-profile", "header", enc(with_(HMAX, [4], 8)), "Profile id 8 is not in the registry."),
    ("manifest-unknown-part-kind", "manifest", enc(with_(MMAX, [5, 0, 1], 6)), "Part kind 6 is not in the registry."),
    ("descriptor-unknown-carrier-kind", "descriptor", enc(with_(DMIN, [5, 0, 1], 5)), "Carrier kind 5 is not in the registry."),
    ("header-unknown-gate-kind", "header", enc(with_(HMAX, [7, 0], 3)), "Gate kind 3 is not in the registry."),
    ("header-unknown-sealing-mode", "header", enc(with_(HMAX, [8], 2)), "Sealing mode 2 is not in the registry."),
    # Owner keys and signatures
    ("unsigned-descriptor-owner-missing-mldsa87", "unsigned-descriptor", enc(with_(UMIN, [2, -50], DELETE)), "owner lacks algorithm -50 (ML-DSA-87)."),
    ("descriptor-sig-missing-mldsa87", "descriptor", enc(with_(DMIN, [10, -50], DELETE)), "sig lacks algorithm -50, which owner has."),
    ("descriptor-sig-extra-alg", "descriptor", enc(with_(DMIN, [10, -7], h("09"))), "sig holds algorithm -7, which owner does not."),
    # Unique kids (spec/sealing.md, S13)
    ("header-duplicate-kid", "header", enc(with_(HMAX, [5, 1, 1], h("01"))), "Two wraps share kid 01."),
    ("descriptor-duplicate-kid", "descriptor", enc(with_(descriptor_schema(), [4, 1, 1], h("01"))), "Two recipients share kid 01."),
    ("unsigned-descriptor-duplicate-kid", "unsigned-descriptor",
     enc(with_(with_(descriptor_max(), [10], DELETE), [4, 1, 1], h("01"))), "Two recipients share kid 01."),
    # Flags
    ("descriptor-archive-false", "descriptor", enc(with_(DMIN, [8, 1, 2], False)), "archive is false; it must be absent or true."),
]


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def main():
    # The header example's sizes are Padme of the manifest example's part sizes.
    assert header_schema()[6] == [padme(p[4]) for p in manifest_schema()[5]]
    names = [v[0] for v in VALID] + [v[0] for v in INVALID]
    assert len(names) == len(set(names)), "duplicate vector name"
    entries = {"valid": [], "invalid": []}
    for kind in entries:
        directory = os.path.join(HERE, kind)
        os.makedirs(directory, exist_ok=True)
        for old in os.listdir(directory):
            if old.endswith((".cbor", ".diag")):
                os.remove(os.path.join(directory, old))
    for name, obj, value, description in VALID:
        write(os.path.join(HERE, "valid", name + ".cbor"), enc(value))
        write(os.path.join(HERE, "valid", name + ".diag"), (diag(value) + "\n").encode("utf-8"))
        entries["valid"].append({"name": name, "object": obj, "file": "valid/" + name + ".cbor", "description": description})
    for name, obj, data, reason in INVALID:
        write(os.path.join(HERE, "invalid", name + ".cbor"), data)
        entries["invalid"].append({"name": name, "object": obj, "file": "invalid/" + name + ".cbor", "reason": reason})
    lines = ["{"]
    for i, kind in enumerate(("valid", "invalid")):
        rows = sorted(entries[kind], key=lambda e: e["name"])
        lines.append('  "%s": [' % kind)
        lines.extend("    " + json.dumps(r, ensure_ascii=False) + ("," if j < len(rows) - 1 else "") for j, r in enumerate(rows))
        lines.append("  ]" + ("," if i == 0 else ""))
    lines.append("}")
    write(os.path.join(HERE, "index.json"), ("\n".join(lines) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
