// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Fuzz-style tests with a fixed seed: no input panics the DNS message
//! reader, the record parser or the address parser, and the reader always
//! ends. Inputs are random bytes, and the vector responses with random
//! bytes changed, cut short or extended.

use nightside_discovery::{Record, decode_response, parse_address, select_record};

#[path = "support/vectors.rs"]
mod vectors;

/// xorshift64*, enough to spread inputs; seeded with a constant.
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

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

const SEED: u64 = 0x6e69_6768_7473_6964;

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(SEED);
    for _ in 0..20_000 {
        let len = rng.below(300);
        let mut msg: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        // Half the time, a plausible header: ID 0, QR set, NOERROR.
        if rng.below(2) == 0 && msg.len() >= 12 {
            msg[..4].copy_from_slice(&[0, 0, 0x81, 0x80]);
            msg[4] = 0;
            msg[5] = 1;
        }
        let _ = decode_response(&msg, vectors::QNAME);
        let _ = Record::parse(&msg);
    }
}

#[test]
fn mutated_responses_never_panic() {
    let mut rng = Rng(SEED ^ 1);
    let bases: Vec<Vec<u8>> = vectors::doh_cases()
        .into_iter()
        .map(|c| c.response)
        .collect();
    let mut decoded = 0;
    for _ in 0..50_000 {
        let mut msg = bases[rng.below(bases.len())].clone();
        match rng.below(4) {
            0 => {
                for _ in 0..=rng.below(4) {
                    if !msg.is_empty() {
                        let i = rng.below(msg.len());
                        msg[i] = rng.byte();
                    }
                }
            }
            1 => {
                let cut = rng.below(msg.len() + 1);
                msg.truncate(cut);
            }
            2 => {
                // Plant a compression pointer anywhere.
                if msg.len() > 2 {
                    let i = rng.below(msg.len() - 1);
                    msg[i] = 0xc0 | (rng.byte() & 0x3f);
                    msg[i + 1] = rng.byte();
                }
            }
            _ => {
                for _ in 0..rng.below(8) {
                    msg.push(rng.byte());
                }
            }
        }
        if let Ok(answer) = decode_response(&msg, vectors::QNAME) {
            decoded += 1;
            let _ = select_record(&answer.records);
        }
    }
    assert!(decoded > 0, "some mutations still decode");
}

#[test]
fn random_text_never_panics() {
    let mut rng = Rng(SEED ^ 2);
    let alphabet = b"ns1:@.-_ abcxyz0123456789ABC/\xc3\xbc";
    for _ in 0..20_000 {
        let len = rng.below(80);
        let bytes: Vec<u8> = (0..len)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect();
        let text = String::from_utf8_lossy(&bytes);
        let _ = parse_address(&text);
        let mut record = b"v=ns1; ".to_vec();
        record.extend(&bytes);
        let _ = Record::parse(&record);
    }
}
