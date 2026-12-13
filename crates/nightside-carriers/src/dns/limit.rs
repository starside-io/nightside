// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The abuse limits of a DNS drop (spec/carriers/dns.md, N12), with no
//! I/O and no clock: the caller gives the address a query came from (cut
//! to its [`SourceKey`]) and the time, in milliseconds of a clock of its
//! own choosing that does not go back.
//!
//! - Rule 1, the source key: an IPv4 address cut to its first 24 bits,
//!   an IPv6 address to its first 56 bits. An IPv4 address mapped into
//!   IPv6 (`::ffff:a.b.c.d`, as a dual-stack socket reports one) is taken
//!   as the IPv4 address. [`Sources`] keeps at most [`KEYS_MAX`] keys,
//!   each at most [`KEY_IDLE_MS`] after its last query; when a new key
//!   would pass [`KEYS_MAX`], the key idle longest is forgotten first.
//! - Rule 3, the response rate over UDP: a token bucket per source key,
//!   [`Limits::rate`] answers per second on average with bursts of up to
//!   [`Limits::burst`]. A query over it is not processed; of every two
//!   such queries in a row the first gets [`Verdict::Truncate`] and the
//!   second [`Verdict::Drop`]. A query within the rate starts the pairs
//!   again.
//! - Rule 4, the opening limit: [`Limits::open`] open assemblies per
//!   source key per zone, counted by the assemblies themselves
//!   (`Assembler::frame_from`); this module only carries the number.
//!
//! A source key is never written anywhere by this crate, and its `Debug`
//! form shows no part of the address, so that a log line cannot hold one
//! by mistake (N12 rule 1, H14).

use alloc::collections::{BTreeMap, BTreeSet};
use core::net::IpAddr;

/// The most source keys kept (N12, rule 1).
pub const KEYS_MAX: usize = 4_096;
/// How long a source key is kept after its last query, in milliseconds
/// (N12, rule 1: 600 seconds).
pub const KEY_IDLE_MS: u64 = 600_000;
/// The answers per second per source key over UDP by default (N12, rule
/// 3, decision 21).
pub const DEFAULT_RATE: u32 = 50;
/// The burst per source key over UDP by default (N12, rule 3, decision
/// 21).
pub const DEFAULT_BURST: u32 = 200;
/// The open assemblies per source key per zone by default (N12, rule 4,
/// decision 21).
pub const DEFAULT_OPEN_PER_SOURCE: usize = 8;
/// The most a UDP answer may be, as a multiple of its query's size (N12,
/// rule 2).
pub const ANSWER_FACTOR: usize = 4;

/// One token of the bucket, in thousandths: with the rate in tokens per
/// second, a millisecond refills exactly `rate` thousandths.
const TOKEN: u64 = 1_000;

/// The source key of N12 rule 1: the first 24 bits of an IPv4 address,
/// or the first 56 bits of an IPv6 address, and which of the two.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceKey([u8; 8]);

impl SourceKey {
    /// The key of `addr`. An IPv4-mapped IPv6 address is cut as the IPv4
    /// address it maps.
    pub fn of(addr: IpAddr) -> Self {
        let mut key = [0u8; 8];
        match addr.to_canonical() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                key[0] = 4;
                key[1..4].copy_from_slice(&o[..3]);
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                key[0] = 6;
                key[1..8].copy_from_slice(&o[..7]);
            }
        }
        Self(key)
    }
}

impl core::fmt::Debug for SourceKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SourceKey(..)")
    }
}

/// The limit numbers of N12 rules 3 and 4. A `0` turns that limit off
/// (rule 7): a `rate` or a `burst` of `0` turns the response rate off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Answers per second per source key over UDP, on average.
    pub rate: u32,
    /// The most answers per source key over UDP in a burst.
    pub burst: u32,
    /// The most open assemblies per source key per zone.
    pub open: usize,
}

impl Limits {
    /// No limit at all.
    pub const OFF: Self = Self {
        rate: 0,
        burst: 0,
        open: 0,
    };
}

impl Default for Limits {
    /// The numbers of N12: 50 per second, bursts of 200, 8 open.
    fn default() -> Self {
        Self {
            rate: DEFAULT_RATE,
            burst: DEFAULT_BURST,
            open: DEFAULT_OPEN_PER_SOURCE,
        }
    }
}

/// What a UDP query gets under the response rate (N12, rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Within the rate: processed and answered.
    Answer,
    /// Over the rate, the first of two: not processed, answered with the
    /// question alone, NOERROR, TC set and no record.
    Truncate,
    /// Over the rate, the second of two: not processed, not answered.
    Drop,
}

/// One source key's bucket.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    /// Tokens left, in thousandths.
    tokens: u64,
    /// The time of its last query, and of its last refill.
    last: u64,
    /// Whether the last query over the rate got [`Verdict::Truncate`].
    truncated: bool,
}

/// The source keys of one name server and their response rate buckets
/// (N12, rules 1 and 3). Bounded: at most [`KEYS_MAX`] keys, each a few
/// dozen bytes.
#[derive(Debug)]
pub struct Sources {
    rate: u32,
    burst: u32,
    buckets: BTreeMap<SourceKey, Bucket>,
    /// The keys by the time of their last query, oldest first.
    idle: BTreeSet<(u64, SourceKey)>,
}

impl Sources {
    /// Buckets of `rate` answers per second with bursts of `burst`; with
    /// either `0`, no limit and no key kept.
    pub fn new(rate: u32, burst: u32) -> Self {
        Self {
            rate,
            burst,
            buckets: BTreeMap::new(),
            idle: BTreeSet::new(),
        }
    }

    /// Whether the response rate is on.
    pub fn is_on(&self) -> bool {
        self.rate > 0 && self.burst > 0
    }

    /// The number of source keys held.
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Whether no source key is held.
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Forgets every key whose last query is [`KEY_IDLE_MS`] or more
    /// before `now`.
    pub fn expire(&mut self, now: u64) {
        while let Some(&(last, key)) = self.idle.first() {
            if now.saturating_sub(last) < KEY_IDLE_MS {
                break;
            }
            self.idle.pop_first();
            self.buckets.remove(&key);
        }
    }

    /// What a UDP query from `key` at `now` (milliseconds) gets, and
    /// counts it.
    pub fn check(&mut self, key: SourceKey, now: u64) -> Verdict {
        if !self.is_on() {
            return Verdict::Answer;
        }
        self.expire(now);
        let full = u64::from(self.burst) * TOKEN;
        let bucket = match self.buckets.get_mut(&key) {
            Some(bucket) => {
                self.idle.remove(&(bucket.last, key));
                let elapsed = now.saturating_sub(bucket.last);
                bucket.tokens = bucket
                    .tokens
                    .saturating_add(elapsed.saturating_mul(u64::from(self.rate)))
                    .min(full);
                bucket.last = bucket.last.max(now);
                bucket
            }
            None => {
                if self.buckets.len() >= KEYS_MAX
                    && let Some((_, oldest)) = self.idle.pop_first()
                {
                    self.buckets.remove(&oldest);
                }
                self.buckets.entry(key).or_insert(Bucket {
                    tokens: full,
                    last: now,
                    truncated: false,
                })
            }
        };
        self.idle.insert((bucket.last, key));
        if bucket.tokens >= TOKEN {
            bucket.tokens -= TOKEN;
            bucket.truncated = false;
            Verdict::Answer
        } else if bucket.truncated {
            bucket.truncated = false;
            Verdict::Drop
        } else {
            bucket.truncated = true;
            Verdict::Truncate
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use core::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> SourceKey {
        SourceKey::of(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
    }

    fn v6(text: &str) -> SourceKey {
        SourceKey::of(IpAddr::V6(text.parse::<Ipv6Addr>().unwrap()))
    }

    #[test]
    fn keys_are_a_24_or_56_bit_prefix() {
        assert_eq!(v4(192, 0, 2, 1), v4(192, 0, 2, 254));
        assert_ne!(v4(192, 0, 2, 1), v4(192, 0, 3, 1));
        assert_ne!(v4(127, 0, 0, 1), v4(127, 0, 1, 1));
        // The 56th bit is the last one kept: 2001:db8:0:ff00::/56.
        assert_eq!(v6("2001:db8:0:ff00::1"), v6("2001:db8:0:ffff:1:2:3:4"));
        assert_ne!(v6("2001:db8:0:ff00::1"), v6("2001:db8:0:fe00::1"));
        assert_ne!(v6("2001:db8::1"), v6("2001:db9::1"));
        // An IPv4-mapped address is the IPv4 address.
        assert_eq!(v6("::ffff:192.0.2.7"), v4(192, 0, 2, 9));
        // IPv4 and IPv6 never share a key, even with the same first bytes.
        assert_ne!(v6("c000:200::"), v4(192, 0, 2, 0));
        assert_ne!(v6("::1"), v4(127, 0, 0, 1));
        // The Debug form shows nothing of the address.
        assert_eq!(alloc::format!("{:?}", v4(192, 0, 2, 1)), "SourceKey(..)");
    }

    /// The verdicts of `n` queries from `key`, all at `now`.
    fn burst(s: &mut Sources, key: SourceKey, now: u64, n: usize) -> Vec<Verdict> {
        (0..n).map(|_| s.check(key, now)).collect()
    }

    #[test]
    fn burst_then_every_other_truncated() {
        let mut s = Sources::new(50, 200);
        let a = v4(192, 0, 2, 1);
        let got = burst(&mut s, a, 1_000, 260);
        assert!(got[..200].iter().all(|v| *v == Verdict::Answer));
        for (k, v) in got[200..].iter().enumerate() {
            let want = if k % 2 == 0 {
                Verdict::Truncate
            } else {
                Verdict::Drop
            };
            assert_eq!(*v, want, "query {}", 201 + k);
        }
        // Another source key is not affected.
        let b = v4(192, 0, 3, 1);
        assert!(
            burst(&mut s, b, 1_000, 200)
                .iter()
                .all(|v| *v == Verdict::Answer)
        );
        assert_eq!(s.check(b, 1_000), Verdict::Truncate);
    }

    #[test]
    fn refill_is_50_per_second() {
        let mut s = Sources::new(50, 200);
        let a = v6("2001:db8::1");
        burst(&mut s, a, 0, 200);
        assert_eq!(s.check(a, 0), Verdict::Truncate);
        // 20 ms is one token.
        assert_eq!(s.check(a, 19), Verdict::Drop);
        assert_eq!(s.check(a, 20), Verdict::Answer);
        // A query within the rate starts the pairs again: TC first.
        assert_eq!(s.check(a, 20), Verdict::Truncate);
        assert_eq!(s.check(a, 20), Verdict::Drop);
        // One second later: 50 tokens, no more.
        let got = burst(&mut s, a, 1_020, 51);
        assert!(got[..50].iter().all(|v| *v == Verdict::Answer));
        assert_eq!(got[50], Verdict::Truncate);
        // Never more than the burst, however long the wait.
        let got = burst(&mut s, a, 500_000, 201);
        assert!(got[..200].iter().all(|v| *v == Verdict::Answer));
        assert_eq!(got[200], Verdict::Truncate);
        // A clock that goes back refills nothing and breaks nothing.
        assert_eq!(s.check(a, 400_000), Verdict::Drop);
        assert_eq!(s.check(a, 400_000), Verdict::Truncate);
    }

    #[test]
    fn a_flood_gets_at_most_the_burst_plus_the_rate() {
        // 1,000 queries over 2 seconds, evenly: at most 200 + 50 * 2
        // answered, half of the rest truncated, half dropped.
        let mut s = Sources::new(50, 200);
        let a = v4(198, 51, 100, 1);
        let mut counts = [0usize; 3];
        for i in 0..1_000u64 {
            let at = i * 2;
            counts[match s.check(a, at) {
                Verdict::Answer => 0,
                Verdict::Truncate => 1,
                Verdict::Drop => 2,
            }] += 1;
        }
        assert!(counts[0] <= 200 + 50 * 2, "{counts:?}");
        assert!(counts[0] >= 200 + 50 * 2 - 2, "{counts:?}");
        assert!(counts[1].abs_diff(counts[2]) <= counts[0], "{counts:?}");
        assert_eq!(counts.iter().sum::<usize>(), 1_000);
    }

    #[test]
    fn keys_expire_600_seconds_after_their_last_query() {
        let mut s = Sources::new(50, 200);
        let a = v4(192, 0, 2, 1);
        burst(&mut s, a, 0, 201);
        assert_eq!(s.len(), 1);
        // A query at 599,999 keeps the key alive from then on.
        s.check(a, KEY_IDLE_MS - 1);
        s.expire(KEY_IDLE_MS + 10);
        assert_eq!(s.len(), 1);
        s.expire(2 * KEY_IDLE_MS - 2);
        assert_eq!(s.len(), 1);
        s.expire(2 * KEY_IDLE_MS - 1);
        assert!(s.is_empty());
        // A key seen again after it was forgotten starts with a full
        // bucket.
        burst(&mut s, a, 3 * KEY_IDLE_MS, 1);
        assert_eq!(s.len(), 1);
        // check expires the others too.
        let b = v4(192, 0, 3, 1);
        s.check(b, 4 * KEY_IDLE_MS);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn a_full_table_forgets_the_key_idle_longest() {
        let mut s = Sources::new(50, 200);
        let key = |i: usize| {
            let i = u32::try_from(i).unwrap();
            SourceKey::of(IpAddr::V4(Ipv4Addr::from(i << 8)))
        };
        // Key 0 is drained at 0; key 1 is seen at 1; key 2 is drained at
        // 2; every other key is seen once at 2.
        burst(&mut s, key(0), 0, 200);
        assert_eq!(s.check(key(0), 0), Verdict::Truncate);
        s.check(key(1), 1);
        burst(&mut s, key(2), 2, 200);
        for i in 3..KEYS_MAX {
            s.check(key(i), 2);
        }
        assert_eq!(s.len(), KEYS_MAX);
        // A new key forgets key 0, the one idle longest.
        s.check(key(KEYS_MAX), 2);
        assert_eq!(s.len(), KEYS_MAX);
        // Key 0 comes back with a full bucket, and forgets key 1.
        assert!(
            burst(&mut s, key(0), 2, 200)
                .iter()
                .all(|v| *v == Verdict::Answer)
        );
        assert_eq!(s.len(), KEYS_MAX);
        // Key 2 was kept: its bucket is the one it had, empty.
        assert_eq!(s.check(key(2), 2), Verdict::Truncate);
        // Key 1 was forgotten: it comes back full, and forgets another.
        assert_eq!(s.check(key(1), 2), Verdict::Answer);
        assert_eq!(s.len(), KEYS_MAX);
    }

    #[test]
    fn zero_turns_the_rate_off() {
        for (rate, burst_size) in [(0, 200), (50, 0)] {
            let mut s = Sources::new(rate, burst_size);
            let a = v4(192, 0, 2, 1);
            assert!(
                burst(&mut s, a, 0, 1_000)
                    .iter()
                    .all(|v| *v == Verdict::Answer)
            );
            assert!(s.is_empty());
        }
    }
}
