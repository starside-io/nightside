// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The assemblies of spec/carriers/dns.md, N4: one per tag, in memory
//! only, each living [`LIFETIME`] seconds from its first frame.
//!
//! [`Assembler::frame`] runs steps 3 to 7 on a frame that passed step 2
//! ([`super::classify`]); [`Assembler::frame_from`] also runs the opening
//! limit of step 1 (N12, rule 4) for the source key it is given. The
//! response rate of step 1 (N12, rule 3) is the name server's. When an assembly holds every index, the joined bytes
//! are checked against the tag and handed to the caller's commit
//! function, which runs H6 steps 3 to 11 and commits (for a drop,
//! `HttpDrop::commit_envelope`). Nothing is written anywhere: a restart
//! loses every assembly, and a sender sends again.
//!
//! # Bounds
//!
//! At most `max_open` assemblies are open at once, each holding at most
//! `cap` bytes of data (a frame that passes `cap` drops its assembly), so
//! open assemblies hold at most `max_open * cap` bytes of data. At most
//! `max_done` done assemblies are kept, each a tag, a time and an answer;
//! past that, the oldest is forgotten first (a sender asking again then
//! opens a new assembly and, by N5, sends every frame once more, which
//! commits a repeat as `done`).
//!
//! With a source key and a limit `n` ([`Assembler::frame_from`]), one
//! source key holds at most `n` of the open assemblies: an assembly
//! counts for the key of its first frame until it is done or dropped.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::answer::Answer;
use super::limit::SourceKey;
use super::name::{Frame, Tag, tag_of};
use crate::http::ErrorCode;

/// How long an assembly lives from its first frame, done or not, in
/// seconds (N4, decision 8).
pub const LIFETIME: u64 = 600;
/// The most open assemblies a drop holds unless told otherwise. With the
/// 4,096-byte cap, at most 256 KiB of frame data.
pub const DEFAULT_MAX_OPEN: usize = 64;
/// The most done assemblies kept unless told otherwise.
pub const DEFAULT_MAX_DONE: usize = 4_096;

/// An assembly still waiting for frames.
#[derive(Debug)]
struct Open {
    /// The time of its first frame.
    started: u64,
    /// `count` of its first frame.
    count: u8,
    /// The data of each index, 1 to `count`.
    slots: Vec<Option<Vec<u8>>>,
    /// The data bytes held.
    stored: u64,
    /// The indexes held.
    filled: u8,
    /// The source key of its first frame, if the caller gave one.
    source: Option<SourceKey>,
}

/// A done assembly: its answer, for repeats (N4 step 3).
#[derive(Clone, Copy, Debug)]
struct Done {
    started: u64,
    answer: Answer,
}

/// The assemblies of one zone (N4).
#[derive(Debug)]
pub struct Assembler {
    cap: u64,
    max_open: usize,
    max_done: usize,
    open: BTreeMap<Tag, Open>,
    done: BTreeMap<Tag, Done>,
}

impl Assembler {
    /// An assembler for envelopes of at most `cap` bytes (`C`, N7), with
    /// at most `max_open` open and `max_done` done assemblies.
    pub fn new(cap: u64, max_open: usize, max_done: usize) -> Self {
        Self {
            cap,
            max_open,
            max_done,
            open: BTreeMap::new(),
            done: BTreeMap::new(),
        }
    }

    /// `C`, the largest envelope taken.
    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// The number of open assemblies.
    pub fn open_count(&self) -> usize {
        self.open.len()
    }

    /// The number of done assemblies kept.
    pub fn done_count(&self) -> usize {
        self.done.len()
    }

    /// The number of open assemblies opened by `source`.
    pub fn open_by(&self, source: SourceKey) -> usize {
        self.open
            .values()
            .filter(|o| o.source == Some(source))
            .count()
    }

    /// The data bytes held by open assemblies.
    pub fn stored(&self) -> u64 {
        self.open.values().map(|o| o.stored).sum()
    }

    /// Drops every assembly whose lifetime is over at `now`.
    pub fn expire(&mut self, now: u64) {
        let alive = |started: u64| now < started.saturating_add(LIFETIME);
        self.open.retain(|_, o| alive(o.started));
        self.done.retain(|_, d| alive(d.started));
    }

    /// Steps 3 to 7 of N4 for `frame`, received at `now`: the answer the
    /// frame gets. `commit` gets the joined envelope once it is complete
    /// and matches its tag, and returns the result of H6 steps 3 to 11
    /// (see [`Answer::from_commit`]); it is called at most once per call.
    pub fn frame(
        &mut self,
        now: u64,
        frame: Frame,
        commit: impl FnOnce(&[u8]) -> Answer,
    ) -> Answer {
        self.frame_from(now, frame, None, 0, commit)
    }

    /// [`Assembler::frame`] for a frame from `source`, with the opening
    /// limit of N12 rule 4: a frame that would open an assembly gets
    /// `busy`, and is not stored, when `source` already holds
    /// `max_per_source` open assemblies. A `max_per_source` of `0`, or no
    /// `source`, is no limit.
    pub fn frame_from(
        &mut self,
        now: u64,
        frame: Frame,
        source: Option<SourceKey>,
        max_per_source: usize,
        commit: impl FnOnce(&[u8]) -> Answer,
    ) -> Answer {
        self.expire(now);
        // Step 3: a done assembly answers every frame of its tag.
        if let Some(done) = self.done.get(&frame.tag) {
            return done.answer;
        }
        // Step 4: open an assembly, or check this one's count.
        let tag = frame.tag;
        match self.open.get(&tag).map(|o| o.count) {
            Some(count) if count != frame.count => {
                self.open.remove(&tag);
                return Answer::Error(ErrorCode::Malformed);
            }
            Some(_) => {}
            None => {
                // Step 1, the opening limit (N12, rule 4), then the bound
                // of step 4. Both answer `busy`, and neither says which.
                if let Some(key) = source.filter(|_| max_per_source > 0)
                    && self.open_by(key) >= max_per_source
                {
                    return Answer::Error(ErrorCode::Busy);
                }
                if self.open.len() >= self.max_open {
                    return Answer::Error(ErrorCode::Busy);
                }
                let mut slots = Vec::new();
                slots.resize(usize::from(frame.count), None);
                self.open.insert(
                    tag,
                    Open {
                        started: now,
                        count: frame.count,
                        slots,
                        stored: 0,
                        filled: 0,
                        source,
                    },
                );
            }
        }
        let Some(open) = self.open.get_mut(&tag) else {
            return Answer::More;
        };
        // Step 5: the slot.
        let Some(slot) = usize::from(frame.index)
            .checked_sub(1)
            .and_then(|i| open.slots.get_mut(i))
        else {
            // classify never gives an index outside 1 to count.
            return Answer::Error(ErrorCode::Malformed);
        };
        match slot {
            Some(held) if *held == frame.data => return Answer::More,
            Some(_) => return Answer::Error(ErrorCode::Conflict),
            None => {
                open.stored += frame.data.len() as u64;
                *slot = Some(frame.data);
                open.filled += 1;
            }
        }
        // Step 6: the size.
        if open.stored > self.cap {
            self.open.remove(&tag);
            return Answer::Error(ErrorCode::TooLarge);
        }
        // Step 7: complete.
        if open.filled < open.count {
            return Answer::More;
        }
        let started = open.started;
        let Some(open) = self.open.remove(&tag) else {
            return Answer::More;
        };
        let mut joined = Vec::with_capacity(usize::try_from(open.stored).unwrap_or(0));
        for data in open.slots.into_iter().flatten() {
            joined.extend_from_slice(&data);
        }
        let answer = if tag_of(&joined) == tag {
            commit(&joined)
        } else {
            Answer::Error(ErrorCode::Malformed)
        };
        if self.done.len() >= self.max_done {
            let oldest = self
                .done
                .iter()
                .min_by_key(|(_, d)| d.started)
                .map(|(t, _)| *t);
            if let Some(oldest) = oldest {
                self.done.remove(&oldest);
            }
        }
        if self.max_done > 0 {
            self.done.insert(tag, Done { started, answer });
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::name::{Classified, classify_name, frame_names};

    const ZONE: &str = "in.drop.example.com";

    fn frames(envelope: &[u8]) -> Vec<Frame> {
        frame_names(envelope, ZONE)
            .unwrap()
            .iter()
            .map(|n| match classify_name(n, ZONE) {
                Classified::Frame(f) => f,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn envelope(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 253) as u8).collect()
    }

    #[test]
    fn in_any_order_then_repeats() {
        let env = envelope(600);
        let fs = frames(&env);
        assert_eq!(fs.len(), 5);
        let mut a = Assembler::new(4_096, 4, 16);
        let mut commits = 0;
        let order = [3, 0, 4, 1, 2];
        for (k, &i) in order.iter().enumerate() {
            let got = a.frame(10, fs[i].clone(), |bytes| {
                commits += 1;
                assert_eq!(bytes, env.as_slice());
                Answer::Done
            });
            let want = if k + 1 == order.len() {
                Answer::Done
            } else {
                Answer::More
            };
            assert_eq!(got, want);
        }
        // Repeats of any frame get the done answer, without a commit.
        for f in &fs {
            assert_eq!(a.frame(20, f.clone(), |_| unreachable!()), Answer::Done);
        }
        assert_eq!(commits, 1);
        assert_eq!((a.open_count(), a.done_count()), (0, 1));
        // After the lifetime, the assembly is gone.
        assert_eq!(
            a.frame(10 + LIFETIME, fs[0].clone(), |_| Answer::Done),
            Answer::More
        );
    }

    #[test]
    fn steps_4_to_6() {
        let env = envelope(300);
        let fs = frames(&env);
        let mut a = Assembler::new(4_096, 1, 16);
        assert_eq!(a.frame(0, fs[0].clone(), |_| Answer::Done), Answer::More);
        assert_eq!(a.frame(0, fs[0].clone(), |_| Answer::Done), Answer::More);
        let mut other = fs[0].clone();
        other.data[0] ^= 1;
        assert_eq!(
            a.frame(0, other, |_| Answer::Done),
            Answer::Error(ErrorCode::Conflict)
        );
        // A second tag finds no room.
        let more = frames(&envelope(301));
        assert_eq!(
            a.frame(0, more[0].clone(), |_| Answer::Done),
            Answer::Error(ErrorCode::Busy)
        );
        // Another count drops the assembly.
        let mut recount = fs[1].clone();
        recount.count += 1;
        assert_eq!(
            a.frame(0, recount, |_| Answer::Done),
            Answer::Error(ErrorCode::Malformed)
        );
        assert_eq!(a.open_count(), 0);
        // Over the cap.
        let mut small = Assembler::new(200, 4, 16);
        assert_eq!(
            small.frame(0, fs[0].clone(), |_| Answer::Done),
            Answer::More
        );
        assert_eq!(
            small.frame(0, fs[1].clone(), |_| Answer::Done),
            Answer::Error(ErrorCode::TooLarge)
        );
        assert_eq!(small.open_count(), 0);
    }

    #[test]
    fn wrong_tag_is_malformed_and_done() {
        let env = envelope(100);
        let mut f = frames(&env).remove(0);
        f.tag = Tag([0; 10]);
        let mut a = Assembler::new(4_096, 4, 16);
        assert_eq!(
            a.frame(0, f.clone(), |_| unreachable!()),
            Answer::Error(ErrorCode::Malformed)
        );
        assert_eq!(
            a.frame(1, f, |_| unreachable!()),
            Answer::Error(ErrorCode::Malformed)
        );
    }

    #[test]
    fn eight_open_assemblies_per_source() {
        use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let a = SourceKey::of(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let a2 = SourceKey::of(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)));
        let b = SourceKey::of(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let mut asm = Assembler::new(4_096, 64, 16);
        // Ten envelopes of two frames each.
        let sets: Vec<Vec<Frame>> = (0..10).map(|i| frames(&envelope(200 + i))).collect();
        assert!(sets.iter().all(|s| s.len() == 2));
        for set in &sets[..8] {
            let got = asm.frame_from(0, set[0].clone(), Some(a), 8, |_| unreachable!());
            assert_eq!(got, Answer::More);
        }
        // The ninth opening from the same /24 is busy and keeps nothing.
        let got = asm.frame_from(0, sets[8][0].clone(), Some(a2), 8, |_| unreachable!());
        assert_eq!(got, Answer::Error(ErrorCode::Busy));
        assert_eq!((asm.open_count(), asm.open_by(a)), (8, 8));
        // Another source opens.
        let got = asm.frame_from(0, sets[8][0].clone(), Some(b), 8, |_| unreachable!());
        assert_eq!(got, Answer::More);
        // The frames of an assembly a source holds are not limited, from
        // any source; completing one frees a slot of the source that
        // opened it.
        let got = asm.frame_from(1, sets[0][1].clone(), Some(b), 8, |_| Answer::Done);
        assert_eq!(got, Answer::Done);
        assert_eq!(asm.open_by(a), 7);
        let got = asm.frame_from(1, sets[9][0].clone(), Some(a), 8, |_| unreachable!());
        assert_eq!(got, Answer::More);
        // A repeat of a done assembly is not an opening.
        let got = asm.frame_from(1, sets[0][0].clone(), Some(a), 8, |_| unreachable!());
        assert_eq!(got, Answer::Done);
        // The seven opened at 0 are dropped at 600: the source opens
        // again.
        let late = frames(&envelope(300)).remove(0);
        let got = asm.frame_from(599, late.clone(), Some(a), 8, |_| unreachable!());
        assert_eq!(got, Answer::Error(ErrorCode::Busy));
        let got = asm.frame_from(600, late, Some(a), 8, |_| unreachable!());
        assert_eq!(got, Answer::More);
        assert_eq!(asm.open_by(a), 2);
        // 0 is no limit, and so is no source.
        let mut free = Assembler::new(4_096, 64, 16);
        for set in &sets {
            let got = free.frame_from(0, set[0].clone(), Some(a), 0, |_| unreachable!());
            assert_eq!(got, Answer::More);
        }
        assert_eq!(free.open_by(a), 10);
    }

    #[test]
    fn done_assemblies_are_bounded() {
        let mut a = Assembler::new(4_096, 4, 3);
        for len in 1..=10 {
            let env = envelope(len);
            let f = frames(&env).remove(0);
            assert_eq!(a.frame(len as u64, f, |_| Answer::Done), Answer::Done);
            assert!(a.done_count() <= 3);
        }
        assert_eq!(a.stored(), 0);
    }
}
