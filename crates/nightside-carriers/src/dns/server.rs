// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The name server of a DNS drop (spec/carriers/dns.md, N4 and N5), with
//! no I/O: a DNS message in, the answer to send out, for the zones of the
//! descriptor's `dns` carriers.
//!
//! - A query that cannot be read: FORMERR, or nothing for a message that
//!   is not a query (`nightside_discovery::dns::parse_query`).
//! - A name outside every zone, or a class other than IN: REFUSED.
//! - The zone itself: its SOA or NS record for those types; anything else
//!   at or under the zone that is not a TXT query for a frame name:
//!   NOERROR with no answer record and the zone's SOA (MINIMUM 0) in the
//!   authority section, never NXDOMAIN (N4, decision 7).
//! - A TXT query with three or more labels below the zone: a frame (N4
//!   step 2 onwards), answered with one TXT record of TTL 0 holding the
//!   answer text (N5).
//!
//! The SOA and NS records name the zone itself as the name server, since
//! the descriptor does not say which host runs it; resolvers reach the
//! server through the parent zone's delegation, never through these.
//!
//! [`NameServer::answer_from`] adds the abuse limits of N12 for a query
//! whose source key and time the caller gives: over UDP, the response
//! rate (rule 3) before anything else, and an answer of at most 4 times
//! the query (rule 2); over UDP and TCP, the opening limit (rule 4) at
//! N4 step 1. [`NameServer::answer`] has no source and applies rule 2
//! only.

use alloc::string::String;
use alloc::vec::Vec;

use nightside_core::{CarrierKind, Descriptor};
use nightside_discovery::dns::{
    CLASS_IN, MESSAGE_MAX, Name, RCODE_NOERROR, RCODE_REFUSED, Rdata, ResourceRecord, Response,
    TYPE_NS, TYPE_SOA, TYPE_TXT, encode_response, parse_query,
};

use super::answer::Answer;
use super::assembly::Assembler;
use super::limit::{ANSWER_FACTOR, Limits, SourceKey, Sources, Verdict};
use super::name::{Classified, FrameError, cap, check_zone, classify};

/// The TTL of the NS answer, seconds. Every other record has TTL 0.
const NS_TTL: u32 = 3_600;

/// Why a name server cannot start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerError {
    /// The descriptor lists no `dns` carrier, so there is no zone to
    /// serve.
    NoZone,
    /// A `dns` carrier address is not a zone as N2 defines it.
    Zone(String),
}

impl core::fmt::Display for ServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoZone => {
                f.write_str("the descriptor lists no dns carrier, so there is no zone to serve")
            }
            Self::Zone(zone) => write!(
                f,
                "the dns carrier address '{zone}' is not a zone (lowercase letters, digits and inner hyphens in dot-separated labels, at most 100 characters, no trailing dot)"
            ),
        }
    }
}

/// One zone served, with its own assemblies and cap.
#[derive(Debug)]
pub struct Zone {
    text: String,
    labels: Vec<Vec<u8>>,
    rname: String,
    assembler: Assembler,
}

impl Zone {
    /// The zone `zone`, taking envelopes of at most `cap` bytes, with at
    /// most `max_open` open and `max_done` done assemblies.
    ///
    /// # Errors
    ///
    /// [`FrameError::Zone`] if `zone` breaks N2.
    pub fn new(zone: &str, cap: u64, max_open: usize, max_done: usize) -> Result<Self, FrameError> {
        check_zone(zone)?;
        Ok(Self {
            text: zone.into(),
            labels: zone.split('.').map(|l| l.as_bytes().to_vec()).collect(),
            rname: alloc::format!("hostmaster.{zone}"),
            assembler: Assembler::new(cap, max_open, max_done),
        })
    }

    /// The zone, as text.
    pub fn name(&self) -> &str {
        &self.text
    }

    /// Its assemblies.
    pub fn assembler(&self) -> &Assembler {
        &self.assembler
    }

    /// The zone's SOA record: TTL 0 and MINIMUM 0, so that no resolver
    /// caches an empty answer for a frame name (RFC 2308, section 5).
    fn soa(&self) -> ResourceRecord<'_> {
        ResourceRecord {
            owner: Name::Text(&self.text),
            ttl: 0,
            data: Rdata::Soa {
                mname: &self.text,
                rname: &self.rname,
                serial: 1,
                refresh: 3_600,
                retry: 600,
                expire: 86_400,
                minimum: 0,
            },
        }
    }
}

/// What one DNS message got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    /// The message to send back, if any.
    pub reply: Option<Vec<u8>>,
    /// The answer of a frame, when the message was a frame (for a log,
    /// which may keep this and the hour, and nothing else, N6).
    pub frame: Option<Answer>,
}

/// How a query came (N12: the response rate and the answer size are
/// for UDP only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// A datagram.
    Udp,
    /// A TCP connection, whose handshake proved the address.
    Tcp,
}

/// The name server of a DNS drop: the zones it serves, their
/// assemblies, and the source keys of N12.
#[derive(Debug)]
pub struct NameServer {
    zones: Vec<Zone>,
    limits: Limits,
    sources: Sources,
}

impl NameServer {
    /// A name server for `zones`, with the limits of N12 at their
    /// defaults ([`Limits::default`]).
    pub fn new(zones: Vec<Zone>) -> Self {
        let limits = Limits::default();
        Self {
            zones,
            limits,
            sources: Sources::new(limits.rate, limits.burst),
        }
    }

    /// This name server with the limits `limits` (N12, rule 7), and no
    /// source key held.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self.sources = Sources::new(limits.rate, limits.burst);
        self
    }

    /// Its limits.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The source keys it holds (N12, rule 1).
    pub fn sources(&self) -> &Sources {
        &self.sources
    }

    /// Forgets every source key idle for 600 seconds at `now_ms`, the
    /// clock of [`NameServer::answer_from`]. A listener calls it when no
    /// query comes, so that no key outlives its 600 seconds for want of
    /// traffic.
    pub fn expire_sources(&mut self, now_ms: u64) {
        self.sources.expire(now_ms);
    }

    /// The name server for every zone of every `dns` carrier of a
    /// verified descriptor, each with the cap `C` of its carrier (N7).
    ///
    /// # Errors
    ///
    /// [`ServerError::NoZone`] for a descriptor with no `dns` carrier, and
    /// [`ServerError::Zone`] for an address that is not a zone.
    pub fn from_descriptor(
        descriptor: &Descriptor,
        max_open: usize,
        max_done: usize,
    ) -> Result<Self, ServerError> {
        let mut zones = Vec::new();
        for carrier in descriptor
            .carriers
            .iter()
            .filter(|c| c.kind == CarrierKind::Dns)
        {
            let c = cap(descriptor, carrier.max);
            for addr in &carrier.addrs {
                if zones.iter().any(|z: &Zone| z.text == *addr) {
                    continue;
                }
                let zone = Zone::new(addr, c, max_open, max_done)
                    .map_err(|_| ServerError::Zone(addr.clone()))?;
                zones.push(zone);
            }
        }
        if zones.is_empty() {
            return Err(ServerError::NoZone);
        }
        Ok(Self::new(zones))
    }

    /// The zones served.
    pub fn zones(&self) -> &[Zone] {
        &self.zones
    }

    /// Answers one DNS message received at `now`. `max_len` is the most
    /// the answer may be: `None` over UDP (the query's own limit, see
    /// `Query::udp_max`), or the transport's own limit over TCP.
    /// `commit` gets each envelope an assembly completes, with the cap of
    /// its zone, and returns the result of H6 steps 3 to 11 (for a drop,
    /// `Answer::from_commit` of `HttpDrop::commit_envelope_sync`).
    ///
    /// No limit of N12 applies but the answer size of rule 2: an answer
    /// over UDP is at most 4 times `msg`.
    pub fn answer(
        &mut self,
        msg: &[u8],
        now: u64,
        max_len: Option<usize>,
        commit: impl FnOnce(&[u8], u64) -> Answer,
    ) -> Exchange {
        self.respond(msg, now, max_len, None, commit)
    }

    /// [`NameServer::answer`] for a message from `source` that came over
    /// `transport`, under the limits of N12. `now` is the time in seconds
    /// of the assemblies (N4); `now_ms` is the time of the response rate,
    /// in milliseconds of any clock of the caller's that does not go
    /// back.
    ///
    /// - Over UDP, the response rate first (rule 3): a message over it is
    ///   not processed, and gets either the question alone with TC set
    ///   and no record (`reply` holds it; nothing if the message cannot
    ///   be read as a query) or nothing at all, in turn.
    /// - Then as [`NameServer::answer`], over UDP at most the query's
    ///   limit and 4 times `msg` (rule 2), over TCP at most a DNS
    ///   message; a first frame from a source key that holds as many open
    ///   assemblies of its zone as the limit gets `busy` (rule 4).
    pub fn answer_from(
        &mut self,
        msg: &[u8],
        now: u64,
        source: SourceKey,
        now_ms: u64,
        transport: Transport,
        commit: impl FnOnce(&[u8], u64) -> Answer,
    ) -> Exchange {
        let max_len = match transport {
            Transport::Udp => match self.sources.check(source, now_ms) {
                Verdict::Answer => None,
                Verdict::Truncate => {
                    return Exchange {
                        reply: truncated(msg),
                        frame: None,
                    };
                }
                Verdict::Drop => {
                    return Exchange {
                        reply: None,
                        frame: None,
                    };
                }
            },
            Transport::Tcp => Some(MESSAGE_MAX),
        };
        self.respond(msg, now, max_len, Some(source), commit)
    }

    /// Answers one message; `source` is the key of N12 rule 4, if any.
    fn respond(
        &mut self,
        msg: &[u8],
        now: u64,
        max_len: Option<usize>,
        source: Option<SourceKey>,
        commit: impl FnOnce(&[u8], u64) -> Answer,
    ) -> Exchange {
        let query = match parse_query(msg) {
            Ok(q) => q,
            Err(e) => {
                return Exchange {
                    reply: e.reply(),
                    frame: None,
                };
            }
        };
        // Over UDP, at most the query's limit and 4 times the query (N12,
        // rule 2); a longer answer is cut to the question with TC set.
        let max_len = max_len
            .unwrap_or_else(|| query.udp_max().min(msg.len().saturating_mul(ANSWER_FACTOR)))
            .min(MESSAGE_MAX);
        let per_source = self.limits.open;
        let labels: Vec<&[u8]> = query.labels.iter().map(Vec::as_slice).collect();
        let found = (query.qclass == CLASS_IN)
            .then(|| {
                self.zones.iter_mut().find_map(|zone| {
                    let zl: Vec<&[u8]> = zone.labels.iter().map(Vec::as_slice).collect();
                    match classify(&labels, &zl) {
                        Classified::OutOfZone => None,
                        other => Some((zone, other)),
                    }
                })
            })
            .flatten();
        let Some((zone, classified)) = found else {
            let reply = encode_response(
                &query,
                &Response {
                    rcode: RCODE_REFUSED,
                    answers: &[],
                    authority: &[],
                },
                max_len,
            )
            .ok();
            return Exchange { reply, frame: None };
        };
        let apex = labels.len() == zone.labels.len();
        let frame_answer = match classified {
            _ if query.qtype != TYPE_TXT => None,
            Classified::Frame(frame) => {
                let c = zone.assembler.cap();
                Some(
                    zone.assembler
                        .frame_from(now, frame, source, per_source, |env| commit(env, c)),
                )
            }
            Classified::Malformed => Some(Answer::Error(crate::http::ErrorCode::Malformed)),
            Classified::NotAFrame | Classified::OutOfZone => None,
        };
        let zone = &*zone;
        let text_store;
        let soa = [zone.soa()];
        let ns = [ResourceRecord {
            owner: Name::Text(&zone.text),
            ttl: NS_TTL,
            data: Rdata::Ns(&zone.text),
        }];
        let txt;
        let (answers, authority): (&[ResourceRecord<'_>], &[ResourceRecord<'_>]) =
            match frame_answer {
                Some(answer) => {
                    text_store = [answer.text().as_bytes()];
                    txt = [ResourceRecord {
                        owner: Name::Question,
                        ttl: 0,
                        data: Rdata::Txt(&text_store),
                    }];
                    (&txt, &[])
                }
                None if apex && query.qtype == TYPE_SOA => (&soa, &[]),
                None if apex && query.qtype == TYPE_NS => (&ns, &[]),
                None => (&[], &soa),
            };
        let reply = encode_response(
            &query,
            &Response {
                rcode: RCODE_NOERROR,
                answers,
                authority,
            },
            max_len,
        )
        .ok();
        Exchange {
            reply,
            frame: frame_answer,
        }
    }
}

/// The answer to a query over the response rate (N12, rule 3): the
/// question alone, NOERROR, TC set and no record (an OPT record if the
/// query had one, as for any answer cut to the question). `None` for a
/// message that cannot be read as a query.
fn truncated(msg: &[u8]) -> Option<Vec<u8>> {
    let query = parse_query(msg).ok()?;
    encode_response(
        &query,
        &Response {
            rcode: RCODE_NOERROR,
            answers: &[],
            authority: &[],
        },
        0,
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::name::frame_names;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use nightside_discovery::dns::{TYPE_A, decode_response_with_id};

    const ZONE: &str = "in.drop.example.com";
    const NOW: u64 = 1_796_637_642;
    const TC: u16 = 0x0200;

    fn server() -> NameServer {
        NameServer::new(alloc::vec![Zone::new(ZONE, 4_096, 64, 4_096).unwrap()])
    }

    /// A query of `qtype` for `name` with ID `id`; with an OPT record of
    /// payload size 1,232 when `edns`.
    fn query(name: &str, qtype: u16, id: u16, edns: bool) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(edns)]);
        if !name.is_empty() {
            for label in name.split('.') {
                msg.push(u8::try_from(label.len()).unwrap());
                msg.extend_from_slice(label.as_bytes());
            }
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        if edns {
            msg.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        msg
    }

    /// A source in 127.0.0.0/24.
    fn a() -> SourceKey {
        SourceKey::of(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    }

    /// A source in ::/56.
    fn b() -> SourceKey {
        SourceKey::of(IpAddr::V6(Ipv6Addr::LOCALHOST))
    }

    fn text(reply: &[u8], name: &str, id: u16) -> String {
        let answer = decode_response_with_id(reply, name, id).unwrap();
        String::from_utf8(answer.records[0][0].clone()).unwrap()
    }

    /// The flags word, ANCOUNT and NSCOUNT of an answer.
    fn header(reply: &[u8]) -> (u16, u16, u16) {
        let word = |i: usize| u16::from_be_bytes([reply[i], reply[i + 1]]);
        (word(2), word(6), word(8))
    }

    fn never(_: &[u8], _: u64) -> Answer {
        unreachable!()
    }

    #[test]
    fn a_flood_is_truncated_and_dropped_and_another_source_is_not() {
        let mut s = server();
        let names = frame_names(&[7u8; 300], ZONE).unwrap();
        let other = alloc::format!("x.{ZONE}");
        let mut counts = [0usize; 3];
        // 1,000 queries from one source over 1 second of the clock given,
        // one every millisecond, each a TXT query for a name that is not
        // a frame; and a frame from another source every 10 milliseconds.
        for i in 0..1_000u16 {
            let msg = query(&other, TYPE_TXT, i, true);
            let ex = s.answer_from(&msg, NOW, a(), u64::from(i), Transport::Udp, never);
            match ex.reply {
                Some(reply) if header(&reply).0 & TC == 0 => {
                    // Processed: the empty NOERROR with the SOA.
                    assert_eq!(header(&reply).2, 1);
                    counts[0] += 1;
                }
                Some(reply) => {
                    // The question alone, NOERROR, TC, no record but the
                    // OPT the query had: the query's own size.
                    let (flags, an, ns) = header(&reply);
                    assert_eq!((flags & 0x0f, an, ns), (0, 0, 0));
                    assert_eq!(reply.len(), msg.len());
                    assert_eq!(reply[12..], msg[12..]);
                    counts[1] += 1;
                }
                None => counts[2] += 1,
            }
            if i % 10 == 0 {
                let id = 5_000 + i;
                let msg = query(&names[0], TYPE_TXT, id, true);
                let ex = s.answer_from(&msg, NOW, b(), u64::from(i), Transport::Udp, never);
                assert_eq!(text(&ex.reply.unwrap(), &names[0], id), "more");
            }
        }
        // At most 200 plus 50 per second of the clock: over 999 ms, the
        // burst and 49 more (the 50th token is due at 1,000 ms).
        assert_eq!(counts[0], 249, "{counts:?}");
        // Of the rest, TC and nothing in turn: a query within the rate
        // between two refused ones starts a new pair with TC.
        assert!(counts[1] >= counts[2], "{counts:?}");
        assert!(counts[1] - counts[2] <= counts[0] - 200 + 1, "{counts:?}");
        assert_eq!(counts.iter().sum::<usize>(), 1_000);
        // Nothing over the rate was processed: one assembly, from b.
        assert_eq!(s.zones()[0].assembler().open_count(), 1);
        assert_eq!(s.sources().len(), 2);
    }

    #[test]
    fn queries_1_to_260_at_one_instant() {
        let mut s = server();
        let mut seen = String::new();
        for i in 0..260u16 {
            let msg = query(ZONE, TYPE_SOA, i, false);
            let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Udp, never);
            seen.push(match ex.reply {
                Some(r) if header(&r).0 & TC == 0 => 'A',
                Some(_) => 'T',
                None => 'D',
            });
        }
        let want: String = (1..=260)
            .map(|n| match n {
                1..=200 => 'A',
                n if n % 2 == 1 => 'T',
                _ => 'D',
            })
            .collect();
        assert_eq!(seen, want);
        // Over TCP the same source is answered in full.
        let msg = query(ZONE, TYPE_SOA, 1, false);
        let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Tcp, never);
        assert_eq!(header(&ex.reply.unwrap()).1, 1);
        // A message over the rate that is not a query gets nothing, in
        // either turn.
        for _ in 0..2 {
            let ex = s.answer_from(&[1, 2, 3], NOW, a(), 0, Transport::Udp, never);
            assert_eq!(ex.reply, None);
        }
    }

    #[test]
    fn the_ninth_opening_is_busy_over_udp_and_tcp_together() {
        let mut s = server();
        let sets: Vec<Vec<String>> = (0..10u8)
            .map(|i| frame_names(&[i; 200], ZONE).unwrap())
            .collect();
        let mut answers = Vec::new();
        for (i, set) in (0u16..).zip(&sets) {
            let transport = if i % 2 == 0 {
                Transport::Udp
            } else {
                Transport::Tcp
            };
            let msg = query(&set[0], TYPE_TXT, i, true);
            let ex = s.answer_from(&msg, NOW, a(), 0, transport, never);
            answers.push(text(&ex.reply.unwrap(), &set[0], i));
        }
        assert_eq!(answers[..8], ["more"; 8]);
        assert_eq!(answers[8..], ["busy", "busy"]);
        // Another source opens the ninth.
        let msg = query(&sets[8][0], TYPE_TXT, 9, true);
        let ex = s.answer_from(&msg, NOW, b(), 0, Transport::Udp, never);
        assert_eq!(text(&ex.reply.unwrap(), &sets[8][0], 9), "more");
        // The frames of the first source's assemblies still go in, and a
        // done one frees a slot.
        let msg = query(&sets[0][1], TYPE_TXT, 10, true);
        let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Udp, |_, _| Answer::Done);
        assert_eq!(text(&ex.reply.unwrap(), &sets[0][1], 10), "done");
        let msg = query(&sets[9][0], TYPE_TXT, 11, true);
        let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Tcp, never);
        assert_eq!(text(&ex.reply.unwrap(), &sets[9][0], 11), "more");
        // A repeat of the done one is not an opening.
        let msg = query(&sets[0][0], TYPE_TXT, 12, true);
        let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Udp, never);
        assert_eq!(ex.frame, Some(Answer::Done));
    }

    #[test]
    fn udp_answers_are_at_most_four_times_the_query() {
        let names = frame_names(&[9u8; 300], ZONE).unwrap();
        let tag = names[0].split('.').rev().nth(3).unwrap();
        let cases = [
            (names[0].clone(), TYPE_TXT),
            (alloc::format!("{tag}.{ZONE}"), TYPE_TXT),
            (String::from(ZONE), TYPE_SOA),
            (String::from(ZONE), TYPE_NS),
            (names[0].clone(), TYPE_A),
            (String::from("example.org"), TYPE_TXT),
            (String::new(), TYPE_TXT),
        ];
        for edns in [false, true] {
            let mut s = server();
            for (k, (name, qtype)) in (0u16..).zip(&cases) {
                let msg = query(name, *qtype, k, edns);
                let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Udp, never);
                let reply = ex.reply.unwrap();
                assert!(header(&reply).0 & TC == 0, "{name} {qtype}");
                assert!(
                    reply.len() <= ANSWER_FACTOR * msg.len(),
                    "{name} {qtype}: {} over 4 times {}",
                    reply.len(),
                    msg.len()
                );
            }
        }
        // The shortest zone asked for its SOA without EDNS: 22 bytes, its
        // answer under 88. With a limit of the query's own size, the same
        // answer is cut to the question with TC, as rule 2 cuts any
        // answer over 4 times its query.
        let mut s = NameServer::new(alloc::vec![Zone::new("x.io", 4_096, 64, 4_096).unwrap()]);
        let msg = query("x.io", TYPE_SOA, 1, false);
        let reply = s.answer(&msg, NOW, None, never).reply.unwrap();
        assert!(reply.len() <= 4 * msg.len() && header(&reply).1 == 1);
        let reply = s.answer(&msg, NOW, Some(msg.len()), never).reply.unwrap();
        assert_eq!((header(&reply).0 & TC, reply.len()), (TC, msg.len()));
    }

    #[test]
    fn zero_turns_every_limit_off() {
        let mut s = server().with_limits(Limits::OFF);
        for i in 0..1_000u16 {
            let msg = query(ZONE, TYPE_SOA, i, false);
            let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Udp, never);
            assert_eq!(header(&ex.reply.unwrap()).1, 1);
        }
        for i in 0..20u8 {
            let set = frame_names(&[i; 200], ZONE).unwrap();
            let msg = query(&set[0], TYPE_TXT, 1, true);
            let ex = s.answer_from(&msg, NOW, a(), 0, Transport::Udp, never);
            assert_eq!(ex.frame, Some(Answer::More));
        }
        assert!(s.sources().is_empty());
    }

    #[test]
    fn source_keys_expire_600_seconds_after_their_last_query() {
        let mut s = server();
        let msg = query(ZONE, TYPE_SOA, 1, false);
        s.answer_from(&msg, NOW, a(), 5, Transport::Udp, never);
        s.expire_sources(600_004);
        assert_eq!(s.sources().len(), 1);
        s.expire_sources(600_005);
        assert!(s.sources().is_empty());
        // TCP queries keep no key.
        s.answer_from(&msg, NOW, a(), 5, Transport::Tcp, never);
        assert!(s.sources().is_empty());
    }
}
