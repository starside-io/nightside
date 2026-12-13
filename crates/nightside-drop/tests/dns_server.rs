// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The DNS carrier's name server (`--dns-listen`, spec/carriers/dns.md N4
//! to N6) of the `nightside-drop` binary, over real UDP and TCP sockets on
//! 127.0.0.1: frames in any order and case, the answers of N5, the zone's
//! own records, names that are not frames, the start-up refusal without a
//! dns carrier, the log lines N6 allows, the TCP limits, random,
//! truncated and mutated packets that never stop the server, and the
//! abuse limits of N12 at their defaults (a flood from one source, the
//! opening limit, a real send under both).
//!
//! Every client socket here is on 127.0.0.1, one source key (127.0.0/24),
//! except the second source of the N12 tests: a socket on 127.0.1.1, in
//! another /24. Linux routes all of 127.0.0.0/8 to loopback, so there it
//! must bind; macOS has only 127.0.0.1 unless an alias is added, so there
//! the second-source parts are skipped with a message, and the unit
//! tests of `nightside_carriers::dns::server` show them with given
//! addresses.

#![cfg(feature = "dns")]

mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use nightside_carriers::dns::codec::{
    RCODE_FORMERR, RCODE_NOERROR, RCODE_REFUSED, TYPE_A, TYPE_NS, TYPE_SOA, TYPE_TXT,
    decode_response_with_id, encode_query_with_id,
};
use nightside_carriers::dns::{frame_names, tag_of};
use nightside_core::{Carrier, CarrierKind, Descriptor, Entropy, UnsignedDescriptor};
use support::{Json, Scratch, Server, read_v1, run_bin, unhex};

/// The `now` of the vectors: 2026-12-07T10:00:42Z.
const NOW: u64 = 1_796_637_642;
const ZONE: &str = "in.drop.example.com";

/// The `drop` descriptor of test-vectors/v1/http with a dns carrier for
/// `zone` added, signed by the owner of signed/minimal.
fn descriptor_with_zone(zone: Option<&str>) -> Vec<u8> {
    let d = Descriptor::decode(&read_v1("http/descriptors/drop.cbor")).unwrap();
    let json = Json::parse(&String::from_utf8(read_v1("signed/minimal.json")).unwrap());
    let owner = nightside_core::OwnerPrivateKey::from_bytes(
        &unhex(json.get("owner_ed25519_seed").str().unwrap()),
        &unhex(json.get("owner_ml_dsa_87_seed").str().unwrap()),
    )
    .unwrap();
    let mut carriers = d.carriers.clone();
    if let Some(zone) = zone {
        carriers.push(Carrier {
            kind: CarrierKind::Dns,
            addrs: vec![zone.into()],
            max: None,
        });
    }
    UnsignedDescriptor {
        v: d.v,
        owner: d.owner,
        suites: d.suites,
        recipients: d.recipients,
        carriers,
        limits: d.limits,
        accepts: d.accepts,
        profiles: d.profiles,
        form: d.form,
    }
    .sign(&owner, Entropy::new([0x44; 32]))
    .unwrap()
    .encode()
    .unwrap()
}

/// A drop with the dns carrier, `--log` and the vectors' clock, and the
/// port its name server took.
struct DnsDrop {
    server: Server,
    scratch: Scratch,
    dns: SocketAddr,
}

fn start(name: &str) -> DnsDrop {
    let scratch = Scratch::new(name);
    let descriptor = scratch.path("d.cbor");
    fs::write(&descriptor, descriptor_with_zone(Some(ZONE))).unwrap();
    let server = Server::start(
        &descriptor,
        &scratch.path("store"),
        &[
            "--log",
            "--insecure-test-clock",
            &NOW.to_string(),
            "--dns-listen",
            "127.0.0.1:0",
        ],
    );
    let mut dns = None;
    for _ in 0..50 {
        let output = String::from_utf8(server.output()).unwrap();
        if let Some(line) = output
            .lines()
            .find_map(|l| l.strip_prefix("dns listening "))
        {
            dns = Some(line.parse().unwrap());
            break;
        }
    }
    DnsDrop {
        server,
        scratch,
        dns: dns.expect("the name server did not start"),
    }
}

/// One query over UDP, sent once; the raw answer. Only for a claim that
/// the server does not answer: see [`udp_ask`].
fn udp_raw(dns: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(1_500)))
        .unwrap();
    socket.send_to(msg, dns).unwrap();
    let mut buf = vec![0u8; 65_536];
    let (len, _) = socket.recv_from(&mut buf).ok()?;
    Some(buf[..len].to_vec())
}

/// One query over UDP from `socket`, sent again up to 5 times while no
/// answer with its ID comes within 1.5 seconds: UDP may lose a datagram.
fn ask_from(socket: &UdpSocket, dns: SocketAddr, msg: &[u8]) -> Option<Vec<u8>> {
    socket
        .set_read_timeout(Some(Duration::from_millis(1_500)))
        .unwrap();
    let mut buf = vec![0u8; 65_536];
    for _ in 0..5 {
        socket.send_to(msg, dns).unwrap();
        while let Ok((len, _)) = socket.recv_from(&mut buf) {
            if len >= 2 && buf[..2] == msg[..2] {
                return Some(buf[..len].to_vec());
            }
        }
    }
    None
}

/// One query over UDP from a new socket on 127.0.0.1, with the retries of
/// [`ask_from`]; the raw answer.
fn udp_ask(dns: SocketAddr, msg: &[u8]) -> Vec<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    ask_from(&socket, dns, msg).expect("no answer after 5 tries")
}

/// A query of `qtype` for `name`, with ID `id`, the name in the case
/// given (DNS 0x20) and any label length (for malformed names), and an
/// OPT record, as `encode_query_with_id` writes one.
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

/// The TXT answer text of a frame over UDP.
fn txt_udp(dns: SocketAddr, name: &str) -> String {
    let reply = udp_ask(dns, &query(name, TYPE_TXT, 0x1234));
    // The question is echoed as sent, so the client sees its own case.
    let first = name.split('.').next().unwrap().as_bytes();
    assert_eq!(&reply[13..13 + first.len()], first);
    text_of(&reply, &name.to_ascii_lowercase(), 0x1234)
}

fn text_of(reply: &[u8], name: &str, id: u16) -> String {
    let answer = decode_response_with_id(reply, name, id).unwrap();
    assert_eq!(answer.ttl, Some(0));
    match answer.records.as_slice() {
        [strings] => match strings.as_slice() {
            [text] => String::from_utf8(text.clone()).unwrap(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// Header fields of an answer: RCODE, ANCOUNT, NSCOUNT, AA.
fn header(reply: &[u8]) -> (u8, u16, u16, bool) {
    (
        reply[3] & 0x0f,
        u16::from_be_bytes([reply[6], reply[7]]),
        u16::from_be_bytes([reply[8], reply[9]]),
        reply[2] & 0x04 != 0,
    )
}

fn tree_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                out.extend(tree_bytes(&entry.path()));
            } else {
                out.extend(fs::read(entry.path()).unwrap());
            }
        }
    }
    out
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

/// The log lines after the three start lines.
fn log_lines(drop: &DnsDrop) -> Vec<String> {
    String::from_utf8(drop.server.output())
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("fingerprint ") && !l.contains("listening "))
        .filter(|l| !l.starts_with("nightside-drop: warning"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn refuses_to_start_without_a_dns_carrier() {
    let scratch = Scratch::new("dns-no-zone");
    let path = scratch.path("d.cbor");
    fs::write(&path, descriptor_with_zone(None)).unwrap();
    let store = scratch.path("store");
    let (code, _, err) = run_bin(&[
        "--descriptor".as_ref(),
        path.as_os_str(),
        "--store".as_ref(),
        store.as_os_str(),
        "--listen".as_ref(),
        "127.0.0.1:0".as_ref(),
        "--dns-listen".as_ref(),
        "127.0.0.1:0".as_ref(),
    ]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("no dns carrier"), "{err}");
    // A zone that breaks N2.
    fs::write(&path, descriptor_with_zone(Some("In.Example.com"))).unwrap();
    let (code, _, err) = run_bin(&[
        "--descriptor".as_ref(),
        path.as_os_str(),
        "--store".as_ref(),
        store.as_os_str(),
        "--listen".as_ref(),
        "127.0.0.1:0".as_ref(),
        "--dns-listen".as_ref(),
        "127.0.0.1:0".as_ref(),
    ]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("is not a zone"), "{err}");
}

#[test]
fn frames_over_udp_commit_once() {
    let drop = start("dns-udp");
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let names = frame_names(&envelope, ZONE).unwrap();
    assert!(names.len() > 2);
    // In reverse order, in upper case: every frame but the last is `more`.
    let last = names.len() - 1;
    for (k, name) in names.iter().enumerate().rev() {
        let want = if k == 0 { "done" } else { "more" };
        assert_eq!(txt_udp(drop.dns, &name.to_ascii_uppercase()), want, "{k}");
    }
    // Asked again, any frame gets `done`.
    assert_eq!(txt_udp(drop.dns, &names[last]), "done");
    assert_eq!(txt_udp(drop.dns, &names[1]), "done");
    let stored = tree_bytes(&drop.scratch.path("store"));
    assert_eq!(count(&stored, &envelope), 1);
    // The log holds the hour and the answer, and nothing of the frames.
    let lines = log_lines(&drop);
    assert_eq!(lines.len(), names.len() + 2, "{lines:?}");
    let more = lines
        .iter()
        .filter(|l| *l == "2026-12-07T10:00:00Z dns more")
        .count();
    assert_eq!(more, names.len() - 1);
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("2026-12-07T10:00:00Z dns "))
    );
    let output = String::from_utf8(drop.server.output()).unwrap();
    let tag = tag_of(&envelope).to_text();
    assert!(!output.contains(&tag));
    assert!(!output.to_ascii_lowercase().contains(ZONE));
    assert_eq!(output.matches("127.0.0.1:").count(), 2);
}

/// Sends `msg` over `stream` with its length prefix and reads one answer.
fn tcp_exchange(stream: &mut TcpStream, msg: &[u8]) -> Vec<u8> {
    let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(msg);
    stream.write_all(&framed).unwrap();
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).unwrap();
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut reply).unwrap();
    reply
}

#[test]
fn frames_over_tcp_on_one_connection() {
    let drop = start("dns-tcp");
    let envelope = read_v1("sealed/mlkem1024-p384-one-recipient.cbor");
    let names = frame_names(&envelope, ZONE).unwrap();
    let mut stream = TcpStream::connect(drop.dns).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // Frame 2 twice before completion: `more` both times.
    let second = tcp_exchange(&mut stream, &query(&names[1], TYPE_TXT, 2));
    assert_eq!(text_of(&second, &names[1], 2), "more");
    let again = tcp_exchange(&mut stream, &query(&names[1], TYPE_TXT, 3));
    assert_eq!(text_of(&again, &names[1], 3), "more");
    let mut answers = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if i == 1 {
            continue;
        }
        let id = 100 + i as u16;
        answers.push(text_of(
            &tcp_exchange(&mut stream, &query(name, TYPE_TXT, id)),
            name,
            id,
        ));
    }
    assert_eq!(answers.last().unwrap(), "done");
    assert!(answers[..answers.len() - 1].iter().all(|a| a == "more"));
    drop_stream(stream);
    let stored = tree_bytes(&drop.scratch.path("store"));
    assert_eq!(count(&stored, &envelope), 1);
}

fn drop_stream(stream: TcpStream) {
    let _ = stream.shutdown(Shutdown::Both);
}

#[test]
fn conflict_and_malformed_answers() {
    let drop = start("dns-answers");
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let names = frame_names(&envelope, ZONE).unwrap();
    assert_eq!(txt_udp(drop.dns, &names[0]), "more");
    // The same index and tag, other data.
    let (data, rest) = names[0].split_once('.').unwrap();
    let flipped = if data.starts_with('a') { "b" } else { "a" };
    let other = format!("{flipped}{}.{rest}", &data[1..]);
    assert_eq!(txt_udp(drop.dns, &other), "conflict");
    let tag = tag_of(&envelope).to_text();
    // A label of 64 octets cannot be on the wire (its length byte is an
    // extended label type): FORMERR, header only.
    let long = format!("{}.1-1.{tag}.{ZONE}", "a".repeat(64));
    let reply = udp_ask(drop.dns, &query(&long, TYPE_TXT, 8));
    assert_eq!((reply.len(), header(&reply).0), (12, RCODE_FORMERR));
    for bad in [
        format!("me.0-1.{tag}.{ZONE}"),
        format!("me.2-1.{tag}.{ZONE}"),
        format!("me.1-100.{tag}.{ZONE}"),
        format!("me.01-2.{tag}.{ZONE}"),
        format!("m1.1-1.{tag}.{ZONE}"),
        format!("me.1-1.{}.{ZONE}", &tag[1..]),
        format!("mf.1-1.{tag}.{ZONE}"),
    ] {
        assert_eq!(txt_udp(drop.dns, &bad), "malformed", "{bad}");
    }
}

#[test]
fn zone_records_and_names_that_are_not_frames() {
    let drop = start("dns-zone");
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let names = frame_names(&envelope, ZONE).unwrap();
    let tag = tag_of(&envelope).to_text();
    // An A query for a frame name, a TXT query for {tag}.{zone}, for
    // {index}-{count}.{tag}.{zone} and for {zone}: NOERROR, no answer,
    // the zone's SOA in authority, and nothing processed.
    for (name, qtype) in [
        (names[0].as_str(), TYPE_A),
        (&format!("{tag}.{ZONE}"), TYPE_TXT),
        (&format!("1-11.{tag}.{ZONE}"), TYPE_TXT),
        (ZONE, TYPE_TXT),
        ("IN.Drop.Example.COM", TYPE_A),
    ] {
        let reply = udp_ask(drop.dns, &query(name, qtype, 5));
        assert_eq!(header(&reply), (RCODE_NOERROR, 0, 1, true), "{name}");
    }
    // The zone's SOA and NS.
    for qtype in [TYPE_SOA, TYPE_NS] {
        let reply = udp_ask(drop.dns, &query(ZONE, qtype, 6));
        assert_eq!(header(&reply), (RCODE_NOERROR, 1, 0, true));
    }
    // Another zone: REFUSED.
    let reply = udp_ask(drop.dns, &query("example.org", TYPE_TXT, 7));
    assert_eq!(header(&reply).0, RCODE_REFUSED);
    // Nothing was processed: the first frame now opens an assembly.
    assert_eq!(txt_udp(drop.dns, &names[0]), "more");
    assert_eq!(log_lines(&drop), ["2026-12-07T10:00:00Z dns more"]);
}

/// xorshift64*, seeded with a constant.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn hostile_packets_never_stop_the_server() {
    let mut drop = start("dns-fuzz");
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let names = frame_names(&envelope, ZONE).unwrap();
    let base = query(&names[0], TYPE_TXT, 9);
    let mut rng = Rng(0x6675_7a7a_646e_7321);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 2_048];
    for round in 0..3_000 {
        let msg: Vec<u8> = match round % 4 {
            0 => (0..rng.below(600)).map(|_| rng.next() as u8).collect(),
            1 => base[..rng.below(base.len() + 1)].to_vec(),
            2 => {
                let mut m = base.clone();
                for _ in 0..=rng.below(6) {
                    let i = rng.below(m.len());
                    m[i] = rng.next() as u8;
                }
                m
            }
            _ => {
                let mut m = base.clone();
                let i = 12 + rng.below(m.len() - 13);
                m[i] = 0xc0 | (rng.next() as u8 & 0x3f);
                m[i + 1] = rng.next() as u8;
                m
            }
        };
        let _ = socket.send_to(&msg, drop.dns);
        while socket.recv_from(&mut buf).is_ok() {}
        if round % 500 == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // A FORMERR for a cut question. UDP may drop a datagram that arrives
    // while the server's receive buffer still holds the flood, so the
    // probe is sent again, at most 5 times (7.5 seconds in all).
    let reply = (0..5)
        .find_map(|_| udp_raw(drop.dns, &base[..20]))
        .expect("no answer to a cut question after the flood");
    assert_eq!(header(&reply).0, RCODE_FORMERR);
    // A response sent to the server is not answered.
    let mut response = base.clone();
    response[2] |= 0x80;
    assert_eq!(udp_raw(drop.dns, &response), None);
    // Over TCP: garbage, a length past the limit, a cut message.
    for bytes in [vec![0xff, 0xff, 1, 2, 3], vec![0, 3, 1, 2, 3], {
        let mut v = (base.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(&base[..10]);
        v
    }] {
        let mut stream = TcpStream::connect(drop.dns).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let _ = stream.write_all(&bytes);
        let _ = stream.shutdown(Shutdown::Write);
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink);
    }
    // Still alive, and still answering frames and HTTP.
    assert!(drop.server.alive());
    let text = txt_udp(drop.dns, &names[1]);
    assert!(text == "more" || text == "done", "{text}");
    let reply = support::request(drop.server.port, "GET", "/.well-known/nightside", &[], b"");
    assert_eq!(reply.status, 200);
}

#[test]
fn tcp_connections_are_bounded() {
    let drop = start("dns-tcp-limit");
    // Many idle connections: the server keeps at most its limit open and
    // closes the rest at once.
    let mut streams = Vec::new();
    for _ in 0..40 {
        streams.push(TcpStream::connect(drop.dns).unwrap());
    }
    std::thread::sleep(Duration::from_millis(500));
    let mut closed = 0;
    for s in &mut streams {
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut b = [0u8; 1];
        if matches!(s.read(&mut b), Ok(0)) {
            closed += 1;
        }
    }
    assert!(closed >= 40 - 16, "{closed}");
    // UDP still answers.
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let names = frame_names(&envelope, ZONE).unwrap();
    assert_eq!(txt_udp(drop.dns, &names[0]), "more");
}

/// A second source for the N12 tests: a socket on 127.0.1.1, in another
/// /24 than 127.0.0.1. Linux routes 127.0.0.0/8 to loopback, so there a
/// failure to bind fails the test; elsewhere (macOS has only 127.0.0.1
/// unless an alias is added) the caller skips the second-source part.
fn second_source() -> Option<UdpSocket> {
    match UdpSocket::bind("127.0.1.1:0") {
        Ok(socket) => Some(socket),
        Err(e) if cfg!(target_os = "linux") => {
            panic!("cannot bind 127.0.1.1, which Linux routes to loopback: {e}")
        }
        Err(e) => {
            eprintln!(
                "skipped: the second source of this test, because 127.0.1.1 cannot be bound \
                 here ({e}); add it with 'sudo ifconfig lo0 alias 127.0.1.1' to run it. The \
                 unit tests of nightside_carriers::dns::server show it with given addresses"
            );
            None
        }
    }
}

/// What a query got under the response rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Got {
    Full,
    Truncated,
    Nothing,
}

fn got(reply: Option<&Vec<u8>>, msg: &[u8]) -> Got {
    match reply {
        None => Got::Nothing,
        Some(r) if r[2] & 0x02 == 0 => Got::Full,
        Some(r) => {
            // The question alone, NOERROR, TC, no record but the OPT the
            // query had (11 bytes, flags of the server's own): the query's
            // own size.
            assert_eq!(header(r), (RCODE_NOERROR, 0, 0, true));
            assert_eq!(r.len(), msg.len());
            assert_eq!(r[12..r.len() - 11], msg[12..msg.len() - 11]);
            Got::Truncated
        }
    }
}

/// Sends the `n` queries `msg(0)` to `msg(n - 1)` (each with its index as
/// ID) from `socket` in batches of 20, and returns what each got. After
/// each batch it waits, at most 2 seconds, for the answer to one of the
/// batch's last two queries, which the rate always answers (a query gets
/// nothing only right after one that got TC), so the server never holds
/// more than a batch; then calls `between` with the batch number. The
/// server answers in order on one thread, so once that answer is in,
/// every earlier one is too.
fn flood(
    socket: &UdpSocket,
    dns: SocketAddr,
    n: u16,
    msg: impl Fn(u16) -> Vec<u8>,
    mut between: impl FnMut(u16),
) -> Vec<Option<Vec<u8>>> {
    const BATCH: u16 = 20;
    let mut replies: Vec<Option<Vec<u8>>> = vec![None; usize::from(n)];
    let mut buf = vec![0u8; 65_536];
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for batch in 0..n.div_ceil(BATCH) {
        let first = batch * BATCH;
        let last = (first + BATCH).min(n) - 1;
        for id in first..=last {
            socket.send_to(&msg(id), dns).unwrap();
        }
        while let Ok((len, _)) = socket.recv_from(&mut buf) {
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            if let Some(slot) = replies.get_mut(usize::from(id)) {
                *slot = Some(buf[..len].to_vec());
            }
            if id + 1 >= last {
                break;
            }
        }
        between(batch);
    }
    socket.set_nonblocking(true).unwrap();
    while let Ok((len, _)) = socket.recv_from(&mut buf) {
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        if let Some(slot) = replies.get_mut(usize::from(id)) {
            *slot = Some(buf[..len].to_vec());
        }
    }
    socket.set_nonblocking(false).unwrap();
    replies
}

#[test]
fn a_flood_from_one_source_is_truncated_and_dropped() {
    let drop = start("dns-flood");
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = second_source();
    let mut b_answers = 0;
    let started = Instant::now();
    let replies = flood(
        &a,
        drop.dns,
        1_000,
        |id| query(ZONE, TYPE_SOA, id),
        |batch| {
            // A second source during the flood gets every answer, in full.
            if let Some(b) = &b {
                let reply = ask_from(b, drop.dns, &query(ZONE, TYPE_SOA, 50_000 + batch))
                    .expect("the second source got no answer during the flood");
                assert_eq!(header(&reply), (RCODE_NOERROR, 1, 0, true));
                assert_eq!(reply[2] & 0x02, 0);
                b_answers += 1;
            }
        },
    );
    let elapsed = started.elapsed();
    let mut counts = [0u64; 3];
    for (id, reply) in (0u16..).zip(&replies) {
        counts[got(reply.as_ref(), &query(ZONE, TYPE_SOA, id)) as usize] += 1;
    }
    let [full, truncated, nothing] = counts; // At most 200 plus 50 per second of elapsed clock were processed.
    let allowed = 200 + 50 * (elapsed.as_secs() + 1);
    assert!(full <= allowed, "{counts:?} in {elapsed:?}");
    assert!(full >= 200, "{counts:?} in {elapsed:?}");
    // Of the rest, TC and nothing in turn; a query within the rate
    // between two refused ones starts a new pair with TC.
    assert!(truncated >= 1 && nothing >= 1, "{counts:?}");
    assert!(truncated <= nothing + (full - 200) + 1, "{counts:?}");
    if b.is_some() {
        assert_eq!(b_answers, 50);
    }
    // Over TCP the flooded source is answered in full: TCP is not counted.
    let mut stream = TcpStream::connect(drop.dns).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let reply = tcp_exchange(&mut stream, &query(ZONE, TYPE_SOA, 7));
    assert_eq!(header(&reply), (RCODE_NOERROR, 1, 0, true));
    drop_stream(stream);
    // No address and no key in the output: only the two start lines.
    let output = String::from_utf8(drop.server.output()).unwrap();
    assert_eq!(output.matches("127.0.").count(), 2, "{output}");
    assert!(log_lines(&drop).is_empty());
}

#[test]
fn the_ninth_opening_from_one_source_is_busy() {
    let drop = start("dns-open");
    let real = read_v1("sealed/xwing-one-recipient.cbor");
    let real_names = frame_names(&real, ZONE).unwrap();
    // Envelopes of two frames, never completed.
    let others: Vec<Vec<String>> = (0..9u8)
        .map(|i| frame_names(&[i; 200], ZONE).unwrap())
        .collect();
    let ask = |socket: &UdpSocket, name: &str, id: u16| {
        let reply = ask_from(socket, drop.dns, &query(name, TYPE_TXT, id))
            .unwrap_or_else(|| panic!("no answer to query {id} after 5 tries"));
        text_of(&reply, name, id)
    };
    // Eight openings from 127.0.0.1: the first frame of a real message,
    // and of seven others.
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(ask(&a, &real_names[0], 1), "more");
    for (id, set) in (10u16..).zip(&others[..7]) {
        assert_eq!(ask(&a, &set[0], id), "more");
    }
    // The ninth: busy, from another port of the same /24, over UDP and
    // over TCP, which count together.
    let a2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(ask(&a2, &others[7][0], 20), "busy");
    let mut stream = TcpStream::connect(drop.dns).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let reply = tcp_exchange(&mut stream, &query(&others[7][0], TYPE_TXT, 21));
    assert_eq!(text_of(&reply, &others[7][0], 21), "busy");
    // Another source opens.
    if let Some(b) = second_source() {
        assert_eq!(ask(&b, &others[7][0], 22), "more");
    }
    // The real message goes on from the source that holds eight, half
    // over UDP and half over TCP, and is committed once.
    let last = real_names.len() - 1;
    for (k, name) in real_names.iter().enumerate().skip(1) {
        let id = 100 + k as u16;
        let text = if k % 2 == 0 {
            ask(&a, name, id)
        } else {
            text_of(
                &tcp_exchange(&mut stream, &query(name, TYPE_TXT, id)),
                name,
                id,
            )
        };
        assert_eq!(text, if k == last { "done" } else { "more" }, "{k}");
    }
    drop_stream(stream);
    let stored = tree_bytes(&drop.scratch.path("store"));
    assert_eq!(count(&stored, &real), 1);
    // That freed a slot: a ninth tag opens.
    assert_eq!(ask(&a, &others[8][0], 30), "more");
    // The log holds the hour and the answer text, nothing that says which
    // limit, and no address.
    let lines = log_lines(&drop);
    assert!(
        lines.iter().all(|l| [
            "2026-12-07T10:00:00Z dns more",
            "2026-12-07T10:00:00Z dns busy",
            "2026-12-07T10:00:00Z dns done"
        ]
        .contains(&l.as_str())),
        "{lines:?}"
    );
    assert!(lines.iter().filter(|l| l.ends_with(" busy")).count() >= 2);
    let output = String::from_utf8(drop.server.output()).unwrap();
    assert_eq!(output.matches("127.0.").count(), 2, "{output}");
}
