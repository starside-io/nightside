// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The answers of spec/carriers/dns.md, N5: the one TXT string a frame
//! gets, `more`, `done` or the name of an H4 error code.

use crate::http::ErrorCode;

/// The answer to a frame (N5, decision 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Answer {
    /// `more`: the frame is held; the message is not complete.
    More,
    /// `done`: the message is committed, or was already held.
    Done,
    /// The name of an H4 error code: `malformed`, `too-large`, `suite`,
    /// `profile`, `sealed`, `recipient`, `layout` and `conflict` stop the
    /// sender; `busy` and `full` make it wait at least 60 seconds.
    Error(ErrorCode),
}

impl Answer {
    /// The TXT string sent.
    pub const fn text(self) -> &'static str {
        match self {
            Self::More => "more",
            Self::Done => "done",
            Self::Error(code) => code.name(),
        }
    }

    /// Reads a TXT string: `more`, `done` or an H4 code name, exactly, in
    /// lowercase. Anything else is `None`.
    pub fn parse(text: &[u8]) -> Option<Self> {
        match text {
            b"more" => Some(Self::More),
            b"done" => Some(Self::Done),
            _ => ErrorCode::ALL
                .iter()
                .find(|c| c.name().as_bytes() == text)
                .map(|c| Self::Error(*c)),
        }
    }

    /// The answer for the result of committing a joined envelope: `done`
    /// for a 2xx status (committed or already held, H6), otherwise the
    /// code of the first check that failed (`malformed` if none is named).
    pub const fn from_commit(status: u16, code: Option<ErrorCode>) -> Self {
        if status >= 200 && status < 300 {
            return Self::Done;
        }
        match code {
            Some(code) => Self::Error(code),
            None => Self::Error(ErrorCode::Malformed),
        }
    }

    /// Whether the sender waits at least 60 seconds and sends the same
    /// frame again: `busy` and `full`.
    pub const fn is_wait(self) -> bool {
        matches!(self, Self::Error(ErrorCode::Busy | ErrorCode::Full))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_round_trip() {
        for answer in [Answer::More, Answer::Done]
            .into_iter()
            .chain(ErrorCode::ALL.iter().map(|c| Answer::Error(*c)))
        {
            assert_eq!(Answer::parse(answer.text().as_bytes()), Some(answer));
        }
        assert_eq!(Answer::parse(b"MORE"), None);
        assert_eq!(Answer::parse(b""), None);
        assert_eq!(Answer::parse(b"done "), None);
    }

    #[test]
    fn commit_results() {
        assert_eq!(Answer::from_commit(204, None), Answer::Done);
        assert_eq!(Answer::from_commit(201, None), Answer::Done);
        assert_eq!(
            Answer::from_commit(422, Some(ErrorCode::Suite)),
            Answer::Error(ErrorCode::Suite)
        );
        assert_eq!(
            Answer::from_commit(500, None),
            Answer::Error(ErrorCode::Malformed)
        );
        assert!(Answer::Error(ErrorCode::Full).is_wait());
        assert!(!Answer::Error(ErrorCode::Conflict).is_wait());
    }
}
