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

use alloc::string::String;
use alloc::vec::Vec;

use nightside_core::{CarrierKind, Descriptor};
use nightside_discovery::dns::{
    CLASS_IN, MESSAGE_MAX, Name, RCODE_NOERROR, RCODE_REFUSED, Rdata, ResourceRecord, Response,
    TYPE_NS, TYPE_SOA, TYPE_TXT, encode_response, parse_query,
};

use super::answer::Answer;
use super::assembly::Assembler;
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

/// The name server of a DNS drop: the zones it serves and their
/// assemblies.
#[derive(Debug)]
pub struct NameServer {
    zones: Vec<Zone>,
}

impl NameServer {
    /// A name server for `zones`.
    pub fn new(zones: Vec<Zone>) -> Self {
        Self { zones }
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
        Ok(Self { zones })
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
    pub fn answer(
        &mut self,
        msg: &[u8],
        now: u64,
        max_len: Option<usize>,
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
        let max_len = max_len.unwrap_or_else(|| query.udp_max()).min(MESSAGE_MAX);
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
                Some(zone.assembler.frame(now, frame, |env| commit(env, c)))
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
