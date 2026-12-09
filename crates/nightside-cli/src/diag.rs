// SPDX-License-Identifier: Apache-2.0 OR MIT
//! CBOR diagnostic notation (RFC 8949 section 8) for decoded Nightside
//! objects, with names as comments.
//!
//! Objects are decoded by `nightside-core` first; this module only prints
//! the decoded values, field by field in encoded key order, so the output
//! follows the wire bytes. Each field name is a comment before its integer
//! key, `/ v / 1: 1`, and registry values get their name after them,
//! `81 / mlkem1024-p384 /`. Comments are whitespace in diagnostic
//! notation, so the output stays valid.
//!
//! Byte strings longer than [`SHORT_LIMIT`] bytes are shortened to their
//! first [`SHORT_PREFIX`] bytes followed by `...` and their length in a
//! comment, unless `full` is set. A shortened string is deliberately not
//! valid notation, so it cannot be mistaken for the real value.

use std::fmt::Write as _;

use nightside_core::{
    Carrier, Descriptor, Envelope, Header, HpkePublic, Limits, Manifest, OwnerKey, PartEntry,
    ProfileRules, Profiles, Recipient, UnsignedDescriptor, Wrap,
};

/// Byte strings longer than this are shortened unless `full` is set.
pub const SHORT_LIMIT: usize = 32;
/// How many bytes a shortened byte string keeps.
pub const SHORT_PREFIX: usize = 16;

/// A value to print, with optional comments around it.
#[derive(Clone, Debug)]
pub struct Item {
    /// Comment printed before the value.
    pub before: Option<String>,
    /// The value.
    pub node: Node,
    /// Comment printed after the value.
    pub after: Option<String>,
}

/// One printed value.
#[derive(Clone, Debug)]
pub enum Node {
    /// An unsigned or negative integer.
    Int(i128),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string.
    Text(String),
    /// The simple value `true`.
    True,
    /// An array.
    Array(Vec<Item>),
    /// A map with integer keys, in encoded key order.
    Map(Vec<Entry>),
}

/// One map entry.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Comment before the key: the field name, or a registry name.
    pub name: Option<String>,
    /// The integer key.
    pub key: i64,
    /// The value.
    pub value: Item,
}

impl Item {
    fn new(node: Node) -> Self {
        Self {
            before: None,
            node,
            after: None,
        }
    }

    fn after(mut self, comment: impl Into<String>) -> Self {
        self.after = Some(comment.into());
        self
    }

    fn before(mut self, comment: impl Into<String>) -> Self {
        self.before = Some(comment.into());
        self
    }
}

fn uint(v: u64) -> Item {
    Item::new(Node::Int(i128::from(v)))
}

fn named_uint(v: u64, name: &str) -> Item {
    uint(v).after(name)
}

fn bytes(v: &[u8]) -> Item {
    Item::new(Node::Bytes(v.to_vec()))
}

fn text(v: &str) -> Item {
    Item::new(Node::Text(v.to_owned()))
}

fn array(items: Vec<Item>) -> Item {
    Item::new(Node::Array(items))
}

fn map(entries: Vec<Entry>) -> Item {
    Item::new(Node::Map(entries))
}

fn field(name: &str, key: i64, value: Item) -> Entry {
    Entry {
        name: Some(name.to_owned()),
        key,
        value,
    }
}

/// A comment, made safe: no `/` (which would end it) and no control
/// characters.
pub fn comment(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c == '/' || c.is_control() { ' ' } else { c })
        .collect();
    format!("/ {} /", clean.trim())
}

/// Renders `item` as indented diagnostic notation, ending with a newline.
pub fn render(item: &Item, full: bool) -> String {
    let mut out = String::new();
    write_item(&mut out, item, 0, full);
    out.push('\n');
    out
}

/// Renders `item` as it appears nested at `level` (its own lines indented
/// for that depth), with no indent before it and no final newline: for
/// output written piece by piece.
pub(crate) fn render_at(item: &Item, level: usize, full: bool) -> String {
    let mut out = String::new();
    write_item(&mut out, item, level, full);
    out
}

/// An array item.
pub(crate) fn array_item(items: Vec<Item>) -> Item {
    array(items)
}

/// A byte string item, with an optional comment before it.
pub(crate) fn bytes_item(v: &[u8], before: Option<String>) -> Item {
    let mut item = bytes(v);
    item.before = before;
    item
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_item(out: &mut String, item: &Item, level: usize, full: bool) {
    if let Some(before) = &item.before {
        out.push_str(&comment(before));
        out.push(' ');
    }
    let mut after = item.after.clone();
    match &item.node {
        Node::Int(v) => {
            let _ = write!(out, "{v}");
        }
        Node::Bytes(b) => {
            out.push_str("h'");
            if full || b.len() <= SHORT_LIMIT {
                push_hex(out, b);
                out.push('\'');
            } else {
                push_hex(out, b.get(..SHORT_PREFIX).unwrap_or(b));
                out.push_str("...'");
                let len = format!("{} bytes", b.len());
                after = Some(match after {
                    Some(a) => format!("{a}, {len}"),
                    None => len,
                });
            }
        }
        Node::Text(t) => push_text(out, t),
        Node::True => out.push_str("true"),
        Node::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
            } else {
                out.push_str("[\n");
                for (i, it) in items.iter().enumerate() {
                    indent(out, level + 1);
                    write_item(out, it, level + 1, full);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                indent(out, level);
                out.push(']');
            }
        }
        Node::Map(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
            } else {
                out.push_str("{\n");
                for (i, entry) in entries.iter().enumerate() {
                    indent(out, level + 1);
                    if let Some(name) = &entry.name {
                        out.push_str(&comment(name));
                        out.push(' ');
                    }
                    let _ = write!(out, "{}: ", entry.key);
                    write_item(out, &entry.value, level + 1, full);
                    if i + 1 < entries.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                indent(out, level);
                out.push('}');
            }
        }
    }
    if let Some(after) = after {
        out.push(' ');
        out.push_str(&comment(&after));
    }
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

/// A text string in double quotes, escaped as JSON escapes it (the
/// notation's text string syntax), and also escaping DEL and the C1
/// controls so a sender's text cannot drive the terminal.
fn push_text(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn owner_key(owner: &OwnerKey) -> Item {
    map(owner
        .iter()
        .map(|(alg, key)| Entry {
            name: Some(alg.name().to_owned()),
            key: alg.to_wire(),
            value: bytes(key),
        })
        .collect())
}

fn recipient(r: &Recipient) -> Item {
    map(vec![
        field("kid", 1, bytes(r.kid.as_bytes())),
        field(
            "keys",
            2,
            map(r
                .keys
                .iter()
                .map(|(suite, key)| Entry {
                    name: Some(suite.name().to_owned()),
                    key: suite.into(),
                    value: bytes(key),
                })
                .collect()),
        ),
    ])
}

fn carrier(c: &Carrier) -> Item {
    let mut entries = vec![
        field("kind", 1, named_uint(c.kind.to_wire(), c.kind.name())),
        field("addrs", 2, array(c.addrs.iter().map(|a| text(a)).collect())),
    ];
    if let Some(max) = c.max {
        entries.push(field("max", 3, uint(max)));
    }
    map(entries)
}

fn limits(l: &Limits) -> Item {
    map(vec![
        field("compact", 1, uint(l.compact)),
        field("message", 2, uint(l.message)),
    ])
}

fn profile_rules(r: &ProfileRules) -> Item {
    let mut entries = Vec::new();
    if let Some(ttl) = r.ttl {
        entries.push(field("ttl", 1, uint(ttl)));
    }
    if r.archive {
        entries.push(field("archive", 2, Item::new(Node::True)));
    }
    map(entries)
}

fn profiles(p: &Profiles) -> Item {
    map(p
        .iter()
        .map(|(id, rules)| Entry {
            name: Some(id.name().to_owned()),
            key: id.into(),
            value: profile_rules(rules),
        })
        .collect())
}

fn body_entries(d: &UnsignedDescriptor) -> Vec<Entry> {
    let mut entries = vec![
        field("v", 1, uint(d.v)),
        field("owner", 2, owner_key(&d.owner)),
        field(
            "suites",
            3,
            array(
                d.suites
                    .iter()
                    .map(|s| named_uint(s.to_wire(), s.name()))
                    .collect(),
            ),
        ),
        field(
            "recipients",
            4,
            array(d.recipients.iter().map(recipient).collect()),
        ),
        field(
            "carriers",
            5,
            array(d.carriers.iter().map(carrier).collect()),
        ),
        field("limits", 6, limits(&d.limits)),
        field(
            "accepts",
            7,
            array(d.accepts.iter().map(|a| text(a)).collect()),
        ),
        field("profiles", 8, profiles(&d.profiles)),
    ];
    if let Some(form) = &d.form {
        entries.push(field("form", 9, bytes(&form.0)));
    }
    entries
}

/// A descriptor.
pub fn descriptor(d: &Descriptor) -> Item {
    let mut entries = body_entries(&d.unsigned());
    entries.push(field("sig", 10, owner_key(&d.sig)));
    map(entries)
}

/// An unsigned descriptor.
pub fn unsigned_descriptor(d: &UnsignedDescriptor) -> Item {
    map(body_entries(d))
}

/// The `descriptor-to-sign` array of an unsigned descriptor.
pub fn descriptor_to_sign(d: &UnsignedDescriptor) -> Item {
    array(vec![
        text(nightside_core::DESCRIPTOR_CONTEXT).before("context"),
        unsigned_descriptor(d).before("unsigned descriptor"),
    ])
}

fn wrap(w: &Wrap) -> Item {
    map(vec![
        field("kid", 1, bytes(w.kid.as_bytes())),
        field("enc", 2, bytes(&w.enc)),
        field("key", 3, bytes(&w.key)),
    ])
}

/// A header.
pub fn header(h: &Header) -> Item {
    let mut entries = vec![
        field("v", 1, uint(h.v)),
        field("suite", 2, named_uint(h.suite.to_wire(), h.suite.name())),
    ];
    if let Some(receipt) = &h.receipt {
        entries.push(field("receipt", 3, bytes(receipt)));
    }
    entries.push(field(
        "profile",
        4,
        named_uint(h.profile.to_wire(), h.profile.name()),
    ));
    entries.push(field("wraps", 5, array(h.wraps.iter().map(wrap).collect())));
    entries.push(field(
        "sizes",
        6,
        array(h.sizes.iter().map(|s| uint(*s)).collect()),
    ));
    if let Some(gate) = &h.gate {
        entries.push(field(
            "gate",
            7,
            array(vec![
                named_uint(gate.kind.to_wire(), gate.kind.name()),
                bytes(&gate.data),
            ]),
        ));
    }
    if let Some(sealed) = h.sealed {
        entries.push(field(
            "sealed",
            8,
            named_uint(sealed.to_wire(), sealed.name()),
        ));
    }
    map(entries)
}

fn hpke_public(p: &HpkePublic) -> Item {
    map(vec![
        field("suite", 1, named_uint(p.suite.to_wire(), p.suite.name())),
        field("key", 2, bytes(&p.key)),
    ])
}

fn part_entry(p: &PartEntry) -> Item {
    let mut entries = vec![field(
        "kind",
        1,
        named_uint(p.kind.to_wire(), p.kind.name()),
    )];
    if let Some(name) = &p.name {
        entries.push(field("name", 2, text(name)));
    }
    if let Some(media) = &p.media {
        entries.push(field("media", 3, text(media)));
    }
    entries.push(field("size", 4, uint(p.size)));
    entries.push(field("sha256", 5, bytes(&p.sha256.0)));
    map(entries)
}

/// A manifest. Each part entry is preceded by its part number.
pub fn manifest(m: &Manifest) -> Item {
    let mut entries = vec![field("type", 1, text(&m.msg_type))];
    if let Some(from) = &m.from {
        entries.push(field("from", 2, text(from)));
    }
    if let Some(body) = m.body {
        entries.push(field("body", 3, uint(body.get())));
    }
    if let Some(reply) = &m.reply {
        entries.push(field("reply", 4, hpke_public(reply)));
    }
    entries.push(field(
        "parts",
        5,
        array(
            m.parts
                .iter()
                .enumerate()
                .map(|(i, p)| part_entry(p).before(format!("part {}", i + 1)))
                .collect(),
        ),
    ));
    map(entries)
}

/// A compact envelope: the header, then each part's chunks.
pub fn envelope(e: &Envelope<'_>) -> Item {
    let mut items = vec![header(e.header()).before("header")];
    for (i, part) in e.parts().iter().enumerate() {
        let label = if i == 0 {
            "part 0, manifest".to_owned()
        } else {
            format!("part {i}")
        };
        items.push(array(part.iter().map(|c| bytes(c)).collect()).before(label));
    }
    array(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_nested_values_with_comments() {
        let item = map(vec![
            field("v", 1, uint(1)),
            field("suite", 2, named_uint(81, "mlkem1024-p384")),
            field(
                "list",
                3,
                array(vec![text("a\"b\\c\n\u{7f}\u{85}"), Item::new(Node::True)]),
            ),
            field("empty", 4, map(vec![])),
            Entry {
                name: Some("ed25519".into()),
                key: -19,
                value: bytes(&[0xab; 4]),
            },
        ]);
        let out = render(&item, false);
        assert_eq!(
            out,
            "{\n  / v / 1: 1,\n  / suite / 2: 81 / mlkem1024-p384 /,\n  / list / 3: [\n    \
             \"a\\\"b\\\\c\\n\\u007f\\u0085\",\n    true\n  ],\n  / empty / 4: {},\n  \
             / ed25519 / -19: h'abababab'\n}\n"
        );
    }

    #[test]
    fn shortens_long_bytes_unless_full() {
        let long = bytes(&[0x11; 33]);
        assert_eq!(
            render(&long, false),
            format!("h'{}...' / 33 bytes /\n", "11".repeat(SHORT_PREFIX))
        );
        assert_eq!(render(&long, true), format!("h'{}'\n", "11".repeat(33)));
        assert_eq!(
            render(&bytes(&[0x22; 32]), false),
            format!("h'{}'\n", "22".repeat(32))
        );
    }

    #[test]
    fn comments_cannot_be_closed_early() {
        assert_eq!(comment("a/b\nc"), "/ a b c /");
    }
}
