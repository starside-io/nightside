// SPDX-License-Identifier: Apache-2.0 OR MIT
//! test-vectors/v1/dns/ (spec/carriers/dns.md, "Test vectors"): the files
//! on disk are exactly what tests/support/dns.rs builds, every sender
//! vector's frames are this crate's frame names, and every drop script
//! gets its answers again through the name server, as DNS messages, with
//! the H6 checks and an in-memory store. Also: the name server's answers
//! to the zone's own records and to names outside it.

#![cfg(all(feature = "dns", feature = "drop", feature = "test-util"))]

use std::fs;

use nightside_carriers::dns::codec::{
    RCODE_NOERROR, RCODE_REFUSED, TYPE_A, TYPE_NS, TYPE_SOA, TYPE_TXT, decode_response_with_id,
    encode_query_with_id,
};
use nightside_carriers::dns::{
    Answer, CAP_MAX, Classified, DEFAULT_MAX_DONE, NameServer, Zone, classify_name, frame_names,
    tag_of,
};
use nightside_carriers::http::{HttpDrop, MemoryStore};

#[path = "support/dns.rs"]
mod support;

use support::{NOW, Script, ZONE, read};

#[test]
fn files_on_disk_match() {
    let dir = support::dns_dir();
    for (name, bytes) in support::all_files() {
        let disk = fs::read(dir.join(&name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(disk == bytes, "{name} differs: run the dns-vectors example");
    }
}

#[test]
fn sender_vectors() {
    let senders = support::senders();
    assert_eq!(senders.len(), 10);
    for s in &senders {
        let env = read(&s.envelope);
        assert_eq!(frame_names(&env, &s.zone).unwrap(), s.frames, "{}", s.name);
        let tag = tag_of(&env).to_text();
        for (i, name) in s.frames.iter().enumerate() {
            assert!(name.len() <= 253);
            assert!(name.ends_with(&format!(".{}-{}.{tag}.{}", i + 1, s.frames.len(), s.zone)));
        }
        assert!(env.len() as u64 <= CAP_MAX);
    }
    // The last frame of each remainder vector ends its base32 as named.
    for s in senders.iter().filter(|s| s.name.starts_with("remainder-")) {
        let rem: usize = s.name["remainder-".len()..].parse().unwrap();
        let last = s.frames.last().unwrap();
        let data = last.split('.').next().unwrap();
        assert_eq!(data.len() % 8, rem, "{}", s.name);
    }
    for r in support::refused() {
        assert!(read(&r.envelope).len() as u64 > r.cap);
    }
}

/// A query of `qtype` for `name` with the case as given, any label
/// length, and the OPT record of `encode_query_with_id`.
fn query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut msg = encode_query_with_id("a", id).unwrap();
    let opt = msg.split_off(12 + 3 + 4);
    msg.truncate(12);
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&opt);
    msg
}

fn qtype(name: &str) -> u16 {
    match name {
        "TXT" => TYPE_TXT,
        "A" => TYPE_A,
        "AAAA" => 28,
        other => panic!("{other}"),
    }
}

fn replay(script: &Script) {
    let drop = HttpDrop::new(read(&script.descriptor)).unwrap();
    let mut store = MemoryStore::new();
    for file in &script.preload {
        let r = drop.commit_envelope_sync(NOW, script.cap, &read(file), &mut store);
        assert_eq!(r.code, None);
    }
    let zone = Zone::new(&script.zone, script.cap, script.max_open, DEFAULT_MAX_DONE).unwrap();
    let mut server = NameServer::new(vec![zone]);
    for (k, step) in script.steps.iter().enumerate() {
        let id = k as u16;
        if step.name.split('.').any(|l| l.len() > 63) {
            // A label over 63 octets cannot be sent: read as a name only.
            assert_eq!(
                classify_name(&step.name, &script.zone),
                Classified::Malformed
            );
            assert_eq!(step.answer.as_deref(), Some("malformed"));
            continue;
        }
        let msg = query(&step.name, qtype(step.qtype), id);
        let exchange = server.answer(&msg, NOW, None, |env, cap| {
            let r = drop.commit_envelope_sync(NOW, cap, env, &mut store);
            Answer::from_commit(r.status, r.code)
        });
        let reply = exchange.reply.unwrap();
        assert_eq!(reply[3] & 0x0f, RCODE_NOERROR, "{} step {k}", script.name);
        assert_eq!(&reply[..2], &id.to_be_bytes());
        // The question is echoed as sent.
        assert_eq!(
            &reply[12..12 + msg.len() - 12 - 11],
            &msg[12..msg.len() - 11]
        );
        let ancount = u16::from_be_bytes([reply[6], reply[7]]);
        match &step.answer {
            None => {
                assert_eq!(ancount, 0, "{} step {k}", script.name);
                assert_eq!(exchange.frame, None);
            }
            Some(text) => {
                let mut lower = reply.clone();
                lower[12..12 + msg.len() - 23].make_ascii_lowercase();
                let answer =
                    decode_response_with_id(&lower, &step.name.to_ascii_lowercase(), id).unwrap();
                assert_eq!(
                    answer.records,
                    [vec![text.as_bytes().to_vec()]],
                    "{} step {k}",
                    script.name
                );
                assert_eq!(answer.ttl, Some(0));
                assert_eq!(exchange.frame.map(Answer::text), Some(text.as_str()));
            }
        }
    }
    support::check_store(script, &store);
}

#[test]
fn scripts_through_the_name_server() {
    let scripts = support::scripts();
    assert_eq!(scripts.len(), 19);
    for script in &scripts {
        replay(script);
    }
}

#[test]
fn zone_records_and_other_zones() {
    let zone = Zone::new(ZONE, 4_096, 4, 4).unwrap();
    let mut server = NameServer::new(vec![zone]);
    let header = |reply: &[u8]| {
        (
            reply[3] & 0x0f,
            u16::from_be_bytes([reply[6], reply[7]]),
            u16::from_be_bytes([reply[8], reply[9]]),
        )
    };
    let never = |_: &[u8], _: u64| -> Answer { unreachable!() };
    for (qt, want) in [
        (TYPE_SOA, (0, 1, 0)),
        (TYPE_NS, (0, 1, 0)),
        (TYPE_A, (0, 0, 1)),
    ] {
        let reply = server
            .answer(&query(ZONE, qt, 1), NOW, None, never)
            .reply
            .unwrap();
        assert_eq!(header(&reply), want);
    }
    // The SOA's MINIMUM is 0: its last four bytes.
    let soa = server
        .answer(&query("IN.drop.example.com", TYPE_SOA, 1), NOW, None, never)
        .reply
        .unwrap();
    assert_eq!(&soa[soa.len() - 11 - 4..soa.len() - 11], &[0, 0, 0, 0]);
    for other in ["example.com", "drop.example.com", "xin.drop.example.com"] {
        let reply = server
            .answer(&query(other, TYPE_TXT, 2), NOW, None, never)
            .reply
            .unwrap();
        assert_eq!(header(&reply).0, RCODE_REFUSED, "{other}");
    }
    // Class CH: refused.
    let mut chaos = query(ZONE, TYPE_TXT, 3);
    let at = 12 + ZONE.len() + 2 + 2;
    chaos[at..at + 2].copy_from_slice(&3u16.to_be_bytes());
    let reply = server.answer(&chaos, NOW, None, never).reply.unwrap();
    assert_eq!(header(&reply).0, RCODE_REFUSED);
    // A response is never answered.
    let mut response = query(ZONE, TYPE_TXT, 4);
    response[2] |= 0x80;
    assert_eq!(server.answer(&response, NOW, None, never).reply, None);
}

#[test]
fn from_descriptor_needs_a_zone() {
    let d = nightside_core::Descriptor::decode(&read(support::DROP)).unwrap();
    assert_eq!(
        NameServer::from_descriptor(&d, 4, 4).unwrap_err(),
        nightside_carriers::dns::ServerError::NoZone
    );
}
