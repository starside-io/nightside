// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The sender loop of spec/carriers/dns.md, N3 and N5, as a state
//! machine with no I/O and no clock of its own: the caller asks
//! [`Sender::next`] what to do at a time it gives (milliseconds on any
//! monotonic clock), sends the frame it names, and reports each answer
//! with [`Sender::answered`].
//!
//! The rules:
//!
//! - At most `window` frames (1 to [`WINDOW_MAX`]) are in flight at once.
//! - A frame with no answer [`RESEND_AFTER_MS`] after it was sent is sent
//!   again, up to [`MAX_RESENDS`] times, then the sender gives up
//!   ([`Outcome::NoAnswer`]).
//! - `done` for any frame: the message is sent ([`Outcome::Sent`]).
//! - An error code other than `busy` and `full`: stop and report it
//!   ([`Outcome::Refused`]).
//! - `busy` or `full`: send the same frame again no sooner than
//!   [`BUSY_WAIT_MS`] later. The spec sets no bound; this machine gives up
//!   after [`MAX_RESENDS`] such waits for one frame
//!   ([`Outcome::Refused`] with that code).
//! - Every frame answered, none `done` and none an error: send frame 1
//!   again. `done` ends it; `more` (the drop lost the assembly) sends
//!   every frame once more, and if that round also ends with no `done`,
//!   the sender gives up ([`Outcome::Lost`]).

use alloc::vec::Vec;

use super::answer::Answer;
use crate::http::ErrorCode;

/// How long a frame waits for its answer before it is sent again, in
/// milliseconds (N3: 10 seconds).
pub const RESEND_AFTER_MS: u64 = 10_000;
/// How many times a frame is sent again for lack of an answer before the
/// sender gives up (N3: 5).
pub const MAX_RESENDS: u32 = 5;
/// The least wait after `busy` or `full` before the same frame is sent
/// again, in milliseconds (N5: 60 seconds).
pub const BUSY_WAIT_MS: u64 = 60_000;
/// The most frames in flight at once (N3: 4).
pub const WINDOW_MAX: usize = 4;

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send frame `index` (1 to `count`) now, and report its answer.
    Send(usize),
    /// Nothing to send before this time: wait for an answer to a frame in
    /// flight, or until then.
    Wait(u64),
    /// The loop is over.
    Finished(Outcome),
}

/// How the loop ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A frame got `done`: the message is committed (or was already held).
    Sent,
    /// A frame got an error code: the message is not sent, and sending it
    /// again will not help (or the drop stayed `busy` or `full`).
    Refused(ErrorCode),
    /// Frame `index` got no answer after [`MAX_RESENDS`] resends.
    NoAnswer(usize),
    /// Every frame was answered twice over and no frame got `done`.
    Lost,
}

/// One frame's state in the current round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Not answered yet, to send at or after this time.
    Ready(u64),
    /// Sent at this time, no answer yet.
    InFlight(u64),
    /// Answered `more`.
    Held,
    /// Not part of the current round (the probe of frame 1).
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Round {
    /// Every frame, once.
    First,
    /// Frame 1 again, after every frame got `more`.
    Probe,
    /// Every frame once more, after the probe got `more`.
    Last,
}

/// The sender loop for one envelope of `count` frames.
#[derive(Clone, Debug)]
pub struct Sender {
    window: usize,
    states: Vec<State>,
    /// Sends of each frame in this round, the first included.
    sends: Vec<u32>,
    /// `busy` or `full` answers of each frame.
    waits: Vec<u32>,
    round: Round,
    outcome: Option<Outcome>,
}

impl Sender {
    /// A loop over frames 1 to `count`, with at most `window` in flight
    /// (clamped to 1 to [`WINDOW_MAX`]). A `count` of 0 is
    /// [`Outcome::Lost`] at once.
    pub fn new(count: usize, window: usize) -> Self {
        let mut sender = Self {
            window: window.clamp(1, WINDOW_MAX),
            states: alloc::vec![State::Ready(0); count],
            sends: alloc::vec![0; count],
            waits: alloc::vec![0; count],
            round: Round::First,
            outcome: None,
        };
        if count == 0 {
            sender.outcome = Some(Outcome::Lost);
        }
        sender
    }

    /// The outcome, once the loop is over.
    pub fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }

    /// What to do at `now`.
    pub fn next(&mut self, now: u64) -> Step {
        if let Some(outcome) = self.outcome {
            return Step::Finished(outcome);
        }
        // Frames past their wait for an answer are sent again, or the
        // sender gives up.
        for i in 0..self.states.len() {
            if let State::InFlight(at) = self.states[i]
                && now >= at.saturating_add(RESEND_AFTER_MS)
            {
                if self.sends[i] > MAX_RESENDS {
                    let outcome = Outcome::NoAnswer(i + 1);
                    self.outcome = Some(outcome);
                    return Step::Finished(outcome);
                }
                self.states[i] = State::Ready(now);
            }
        }
        let in_flight = self
            .states
            .iter()
            .filter(|s| matches!(s, State::InFlight(_)))
            .count();
        if in_flight < self.window {
            let ready = self
                .states
                .iter()
                .position(|s| matches!(*s, State::Ready(at) if at <= now));
            if let Some(i) = ready {
                self.states[i] = State::InFlight(now);
                self.sends[i] += 1;
                return Step::Send(i + 1);
            }
        }
        let round_over = self
            .states
            .iter()
            .all(|s| matches!(s, State::Held | State::Idle));
        if round_over {
            match self.round {
                Round::First => {
                    self.round = Round::Probe;
                    self.restart(Some(0), now);
                }
                Round::Probe => {
                    self.round = Round::Last;
                    self.restart(None, now);
                }
                Round::Last => {
                    self.outcome = Some(Outcome::Lost);
                    return Step::Finished(Outcome::Lost);
                }
            }
            return self.next(now);
        }
        let until = self
            .states
            .iter()
            .filter_map(|s| match *s {
                State::InFlight(at) => Some(at.saturating_add(RESEND_AFTER_MS)),
                // A frame ready to go waits for room in the window.
                State::Ready(at) if in_flight < self.window => Some(at),
                State::Ready(_) | State::Held | State::Idle => None,
            })
            .min()
            .unwrap_or(now);
        Step::Wait(until.max(now))
    }

    /// Starts a round of frame `only`, or of every frame.
    fn restart(&mut self, only: Option<usize>, now: u64) {
        for (i, state) in self.states.iter_mut().enumerate() {
            *state = match only {
                Some(j) if j != i => State::Idle,
                _ => State::Ready(now),
            };
        }
        self.sends.iter_mut().for_each(|s| *s = 0);
    }

    /// Reports the answer to frame `index` (1 to `count`), received at
    /// `now`. An answer for a frame that is not in flight (a late copy)
    /// still counts when it is `done` or an error; a late `more` is
    /// ignored.
    pub fn answered(&mut self, index: usize, answer: Answer, now: u64) {
        if self.outcome.is_some() {
            return;
        }
        let Some(i) = index.checked_sub(1).filter(|&i| i < self.states.len()) else {
            return;
        };
        match answer {
            Answer::Done => self.outcome = Some(Outcome::Sent),
            Answer::Error(code) if answer.is_wait() => {
                if !matches!(self.states[i], State::InFlight(_)) {
                    return;
                }
                self.waits[i] += 1;
                if self.waits[i] > MAX_RESENDS {
                    self.outcome = Some(Outcome::Refused(code));
                } else {
                    self.states[i] = State::Ready(now.saturating_add(BUSY_WAIT_MS));
                    // A wait is not a lost answer.
                    self.sends[i] = 0;
                }
            }
            Answer::Error(code) => self.outcome = Some(Outcome::Refused(code)),
            Answer::More => {
                if matches!(self.states[i], State::InFlight(_)) {
                    self.states[i] = State::Held;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the loop against `drop`, which answers each send (or not, with
    /// `None`); returns the outcome and the frames sent in order.
    fn run(
        count: usize,
        window: usize,
        mut drop: impl FnMut(usize, usize) -> Option<Answer>,
    ) -> (Outcome, Vec<usize>) {
        let mut s = Sender::new(count, window);
        let mut now = 0;
        let mut sent = Vec::new();
        let mut pending = Vec::new();
        for _ in 0..10_000 {
            match s.next(now) {
                Step::Send(i) => {
                    sent.push(i);
                    pending.push(i);
                }
                Step::Wait(until) => {
                    // Answer what is in flight, one at a time.
                    if let Some(i) = pending.pop() {
                        if let Some(a) = drop(i, sent.len()) {
                            s.answered(i, a, now);
                        }
                    } else {
                        now = until;
                    }
                }
                Step::Finished(o) => return (o, sent),
            }
        }
        panic!("no end");
    }

    #[test]
    fn last_frame_done() {
        let (o, sent) = run(3, 1, |i, _| {
            Some(if i == 3 { Answer::Done } else { Answer::More })
        });
        assert_eq!((o, sent), (Outcome::Sent, alloc::vec![1, 2, 3]));
    }

    #[test]
    fn window_of_four() {
        let mut s = Sender::new(6, 4);
        let sends: Vec<Step> = (0..5).map(|_| s.next(0)).collect();
        assert_eq!(
            sends,
            [
                Step::Send(1),
                Step::Send(2),
                Step::Send(3),
                Step::Send(4),
                Step::Wait(RESEND_AFTER_MS)
            ]
        );
        s.answered(2, Answer::More, 1);
        assert_eq!(s.next(1), Step::Send(5));
        assert_eq!(Sender::new(6, 9).window, WINDOW_MAX);
        assert_eq!(Sender::new(6, 0).window, 1);
    }

    #[test]
    fn errors_stop() {
        let (o, sent) = run(4, 1, |i, _| {
            Some(if i == 2 {
                Answer::Error(ErrorCode::Suite)
            } else {
                Answer::More
            })
        });
        assert_eq!(
            (o, sent),
            (Outcome::Refused(ErrorCode::Suite), alloc::vec![1, 2])
        );
    }

    #[test]
    fn lost_completion_probes_frame_one() {
        // Every frame gets `more` (the completing answer was lost); the
        // probe of frame 1 gets `done`.
        let (o, sent) = run(3, 1, |i, n| {
            Some(if n > 3 && i == 1 {
                Answer::Done
            } else {
                Answer::More
            })
        });
        assert_eq!((o, sent), (Outcome::Sent, alloc::vec![1, 2, 3, 1]));
    }

    #[test]
    fn restarted_drop_gets_every_frame_once_more() {
        let (o, sent) = run(2, 1, |_, n| {
            Some(if n == 5 { Answer::Done } else { Answer::More })
        });
        assert_eq!((o, sent), (Outcome::Sent, alloc::vec![1, 2, 1, 1, 2]));
        let (o, sent) = run(2, 1, |_, _| Some(Answer::More));
        assert_eq!((o, sent), (Outcome::Lost, alloc::vec![1, 2, 1, 1, 2]));
    }

    #[test]
    fn no_answer_is_resent_five_times() {
        let (o, sent) = run(2, 1, |i, _| if i == 2 { None } else { Some(Answer::More) });
        assert_eq!(o, Outcome::NoAnswer(2));
        assert_eq!(sent, alloc::vec![1, 2, 2, 2, 2, 2, 2]);
    }

    #[test]
    fn busy_waits_a_minute() {
        let mut s = Sender::new(1, 1);
        assert_eq!(s.next(0), Step::Send(1));
        s.answered(1, Answer::Error(ErrorCode::Busy), 5);
        assert_eq!(s.next(6), Step::Wait(5 + BUSY_WAIT_MS));
        assert_eq!(s.next(5 + BUSY_WAIT_MS), Step::Send(1));
        s.answered(1, Answer::Done, 5 + BUSY_WAIT_MS + 1);
        assert_eq!(s.next(0), Step::Finished(Outcome::Sent));
        let (o, sent) = run(1, 1, |_, _| Some(Answer::Error(ErrorCode::Full)));
        assert_eq!(o, Outcome::Refused(ErrorCode::Full));
        assert_eq!(sent.len(), 6);
    }

    #[test]
    fn late_done_counts() {
        let mut s = Sender::new(2, 1);
        assert_eq!(s.next(0), Step::Send(1));
        assert_eq!(s.next(RESEND_AFTER_MS), Step::Send(1));
        s.answered(2, Answer::Done, 1);
        assert_eq!(s.outcome(), Some(Outcome::Sent));
        assert_eq!(Sender::new(0, 1).next(0), Step::Finished(Outcome::Lost));
    }
}
