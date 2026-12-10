// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The server side of the DNS message codec (spec/carriers/dns.md, N4 and
//! N5): queries read strictly, answers written with TXT, NS and SOA
//! records and read back by the client side, truncation, the TCP length
//! prefix, and fuzz-style inputs that never panic.

use nightside_discovery::Error;
use nightside_discovery::dns::{
    EDNS_PAYLOAD_SIZE, Name, QueryError, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP, Rdata,
    ResourceRecord, Response, TYPE_A, TYPE_OPT, TYPE_SOA, TYPE_TXT, UDP_PLAIN_MAX,
    decode_response_with_id, encode_query_with_id, encode_response, parse_query, tcp_frame,
    tcp_length,
};

const NAME: &str = "AbCd.1-2.TagTagTagTagTag2.in.drop.example.com";

fn soa<'a>() -> ResourceRecord<'a> {
    ResourceRecord {
        owner: Name::Text("in.drop.example.com"),
        ttl: 0,
        data: Rdata::Soa {
            mname: "in.drop.example.com",
            rname: "hostmaster.in.drop.example.com",
            serial: 1,
            refresh: 3_600,
            retry: 600,
            expire: 86_400,
            minimum: 0,
        },
    }
}

#[test]
fn query_round_trip_keeps_case() {
    let msg = encode_query_with_id(NAME, 0xbeef).unwrap();
    let q = parse_query(&msg).unwrap();
    assert_eq!(q.id, 0xbeef);
    assert!(q.rd);
    assert_eq!(q.qtype, TYPE_TXT);
    assert_eq!(q.edns, Some(EDNS_PAYLOAD_SIZE));
    // encode_query lowercases; a query sent in mixed case keeps it.
    let mut mixed = msg.clone();
    mixed[13] = b'A';
    let q = parse_query(&mixed).unwrap();
    assert_eq!(q.labels[0], b"Abcd");
    assert_eq!(q.lower_labels()[0], b"abcd");
    assert_eq!(q.udp_max(), usize::from(EDNS_PAYLOAD_SIZE));
}

#[test]
fn txt_answer_reads_back() {
    let msg = encode_query_with_id(NAME, 7).unwrap();
    let q = parse_query(&msg).unwrap();
    let text: &[&[u8]] = &[b"more"];
    let answers = [ResourceRecord {
        owner: Name::Question,
        ttl: 0,
        data: Rdata::Txt(text),
    }];
    let response = Response {
        rcode: RCODE_NOERROR,
        answers: &answers,
        authority: &[],
    };
    let bytes = encode_response(&q, &response, q.udp_max()).unwrap();
    let answer = decode_response_with_id(&bytes, NAME, 7).unwrap();
    assert_eq!(answer.records, [vec![b"more".to_vec()]]);
    assert_eq!(answer.ttl, Some(0));
    // The wrong ID is not the answer.
    assert_eq!(
        decode_response_with_id(&bytes, NAME, 8),
        Err(Error::DnsMismatch)
    );
}

#[test]
fn empty_answer_with_soa_compressed() {
    let mut msg = encode_query_with_id(NAME, 1).unwrap();
    // An A query.
    let qtype_at = msg.len() - 11 - 4;
    msg[qtype_at..qtype_at + 2].copy_from_slice(&TYPE_A.to_be_bytes());
    let q = parse_query(&msg).unwrap();
    let authority = [soa()];
    let response = Response {
        rcode: RCODE_NOERROR,
        answers: &[],
        authority: &authority,
    };
    let bytes = encode_response(&q, &response, UDP_PLAIN_MAX).unwrap();
    // Owner, MNAME and RNAME all point into the question: far smaller
    // than three names written out.
    assert!(bytes.len() < msg.len() + 60, "{}", bytes.len());
    assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 0);
    assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 1);
    assert!(bytes.windows(2).any(|w| w == TYPE_SOA.to_be_bytes()));
    // A client reading it as a TXT answer finds no record, and every
    // pointer resolves.
    let mut as_txt = bytes.clone();
    as_txt[qtype_at..qtype_at + 2].copy_from_slice(&TYPE_TXT.to_be_bytes());
    let answer = decode_response_with_id(&as_txt, NAME, 1).unwrap();
    assert!(answer.records.is_empty());
}

#[test]
fn too_long_is_truncated() {
    let msg = encode_query_with_id(NAME, 2).unwrap();
    let q = parse_query(&msg).unwrap();
    let long = [b'x'; 255];
    let strings: Vec<&[u8]> = vec![&long; 6];
    let answers = [ResourceRecord {
        owner: Name::Question,
        ttl: 0,
        data: Rdata::Txt(&strings),
    }];
    let response = Response {
        rcode: RCODE_NOERROR,
        answers: &answers,
        authority: &[],
    };
    let cut = encode_response(&q, &response, 512).unwrap();
    assert!(cut.len() <= 512);
    assert_eq!(
        decode_response_with_id(&cut, NAME, 2),
        Err(Error::DnsTruncatedFlag)
    );
    let whole = encode_response(&q, &response, 65_535).unwrap();
    assert_eq!(
        decode_response_with_id(&whole, NAME, 2)
            .unwrap()
            .records
            .len(),
        1
    );
}

#[test]
fn client_subnet_is_not_echoed() {
    let mut msg = encode_query_with_id(NAME, 3).unwrap();
    // Replace the empty OPT RDATA with an ECS option (code 8).
    let ecs = [0u8, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2];
    let rdlen_at = msg.len() - 2;
    msg[rdlen_at..].copy_from_slice(&(ecs.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ecs);
    let q = parse_query(&msg).unwrap();
    let text: &[&[u8]] = &[b"done"];
    let answers = [ResourceRecord {
        owner: Name::Question,
        ttl: 0,
        data: Rdata::Txt(text),
    }];
    let bytes = encode_response(
        &q,
        &Response {
            rcode: RCODE_NOERROR,
            answers: &answers,
            authority: &[],
        },
        q.udp_max(),
    )
    .unwrap();
    assert!(!bytes.windows(4).any(|w| w == [192, 0, 2, 0]));
    assert!(!bytes.windows(4).any(|w| w == [0, 8, 0, 7]));
    // An OPT record answers the OPT record, with no option.
    assert_eq!(&bytes[bytes.len() - 11..][..3], &[0, 0, TYPE_OPT as u8]);
    assert_eq!(&bytes[bytes.len() - 2..], &[0, 0]);
}

#[test]
fn bad_queries() {
    let ok = encode_query_with_id(NAME, 9).unwrap();
    // Too short, or a response: not answered.
    assert_eq!(parse_query(&ok[..11]), Err(QueryError::Ignored));
    let mut response = ok.clone();
    response[2] |= 0x80;
    assert_eq!(parse_query(&response), Err(QueryError::Ignored));
    // Another opcode: NOTIMP, header only.
    let mut notify = ok.clone();
    notify[2] |= 4 << 3;
    let err = parse_query(&notify).unwrap_err();
    let reply = err.reply().unwrap();
    assert_eq!(reply.len(), 12);
    assert_eq!(reply[3] & 0x0f, RCODE_NOTIMP);
    assert_eq!(&reply[..2], &[0, 9]);
    // Two questions, trailing bytes, a cut name: FORMERR.
    let mut two = ok.clone();
    two[5] = 2;
    let mut trailing = ok.clone();
    trailing.push(0);
    for bad in [two, trailing, ok[..20].to_vec()] {
        match parse_query(&bad) {
            Err(e @ QueryError::Refused { rcode, .. }) => {
                assert_eq!(rcode, RCODE_FORMERR);
                assert_eq!(e.reply().unwrap()[3] & 0x0f, RCODE_FORMERR);
            }
            other => panic!("{other:?}"),
        }
    }
    // Two OPT records.
    let mut two_opt = ok.clone();
    two_opt[11] = 2;
    two_opt.extend_from_slice(&ok[ok.len() - 11..]);
    assert!(matches!(
        parse_query(&two_opt),
        Err(QueryError::Refused { .. })
    ));
}

#[test]
fn tcp_prefix() {
    let framed = tcp_frame(b"abc").unwrap();
    assert_eq!(framed, [0, 3, b'a', b'b', b'c']);
    assert_eq!(tcp_length([1, 2]), 258);
    assert_eq!(tcp_frame(&vec![0; 65_536]), Err(Error::DnsMalformed));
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
fn random_and_mutated_queries_never_panic() {
    let mut rng = Rng(0x646e_735f_7365_7276);
    let base = encode_query_with_id(NAME, 4).unwrap();
    let text: &[&[u8]] = &[b"malformed"];
    let answers = [ResourceRecord {
        owner: Name::Question,
        ttl: 0,
        data: Rdata::Txt(text),
    }];
    let authority = [soa()];
    let mut parsed = 0;
    for round in 0..60_000 {
        let msg: Vec<u8> = if round % 3 == 0 {
            let len = rng.below(400);
            (0..len).map(|_| rng.next() as u8).collect()
        } else {
            let mut m = base.clone();
            match rng.below(4) {
                0 => {
                    for _ in 0..=rng.below(4) {
                        let i = rng.below(m.len());
                        m[i] = rng.next() as u8;
                    }
                }
                1 => m.truncate(rng.below(m.len() + 1)),
                2 => {
                    let i = rng.below(m.len() - 1);
                    m[i] = 0xc0 | (rng.next() as u8 & 0x3f);
                    m[i + 1] = rng.next() as u8;
                }
                _ => {
                    for _ in 0..rng.below(8) {
                        m.push(rng.next() as u8);
                    }
                }
            }
            m
        };
        match parse_query(&msg) {
            Ok(q) => {
                parsed += 1;
                for max in [12, 100, 512, 1_232] {
                    let response = Response {
                        rcode: RCODE_NOERROR,
                        answers: &answers,
                        authority: &authority,
                    };
                    if let Ok(bytes) = encode_response(&q, &response, max) {
                        // Written answers are always well formed.
                        assert!(bytes.len() >= 12);
                    }
                }
            }
            Err(e) => {
                let _ = e.reply();
            }
        }
    }
    assert!(parsed > 0);
}
