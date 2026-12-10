// SPDX-License-Identifier: Apache-2.0 OR MIT
//! One frame over plain DNS (RFC 1035, RFC 7766): a TXT query over UDP
//! with a random message ID, again over TCP when the answer has TC set.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use nightside_carriers::dns::Answer;
use nightside_discovery::Error;
use nightside_discovery::dns::{
    decode_response_with_id, encode_query_with_id, tcp_frame, tcp_length,
};

use crate::error::CliError;

/// The largest UDP answer read.
const UDP_MAX: usize = 4_096;

/// The answer of a frame: exactly one TXT record holding exactly one
/// string that is `more`, `done` or an H4 code name (N5). Anything else
/// is not an answer of the DNS carrier.
pub(super) fn answer_of(records: &[Vec<Vec<u8>>]) -> Option<Answer> {
    match records {
        [strings] => match strings.as_slice() {
            [text] => Answer::parse(text),
            _ => None,
        },
        _ => None,
    }
}

/// A random message ID.
fn random_id() -> Result<u16, CliError> {
    crate::entropy::public_bytes::<2>().map(u16::from_be_bytes)
}

/// Sends the TXT query for `name` to `server` and waits at most `timeout`
/// for its answer. `None` when no usable answer came in time: silence, a
/// SERVFAIL or other error, or a TXT record that is not an answer of N5.
/// Datagrams from elsewhere, or with another ID or question, are ignored.
///
/// # Errors
///
/// A local socket cannot be opened, or no randomness.
pub(super) fn exchange(
    server: SocketAddr,
    name: &str,
    timeout: Duration,
) -> Result<Option<Answer>, CliError> {
    let id = random_id()?;
    let query = encode_query_with_id(name, id)
        .map_err(|e| CliError::failure(format!("cannot build a DNS query: {e}")))?;
    let local: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(local)
        .and_then(|s| s.connect(server).map(|()| s))
        .map_err(|e| CliError::failure(format!("cannot open a UDP socket to {server}: {e}")))?;
    let deadline = Instant::now() + timeout;
    if socket.send(&query).is_err() {
        return Ok(None);
    }
    let mut buf = vec![0u8; UDP_MAX];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || socket.set_read_timeout(Some(left)).is_err() {
            return Ok(None);
        }
        let len = match socket.recv(&mut buf) {
            Ok(len) => len,
            // A timeout, or an ICMP error such as a closed port: no
            // answer, after the wait for a closed port too.
            Err(_) => {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                return Ok(None);
            }
        };
        let Some(msg) = buf.get(..len) else {
            continue;
        };
        match decode_response_with_id(msg, name, id) {
            Ok(answer) => return Ok(answer_of(&answer.records)),
            Err(Error::DnsTruncatedFlag) => {
                return Ok(over_tcp(server, &query, name, id, deadline));
            }
            // Another ID or question: someone else's datagram, or a forged
            // one. Wait on.
            Err(Error::DnsMismatch) => {}
            Err(_) => return Ok(None),
        }
    }
}

/// The same query over TCP, before `deadline`.
fn over_tcp(
    server: SocketAddr,
    query: &[u8],
    name: &str,
    id: u16,
    deadline: Instant,
) -> Option<Answer> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&server, left).ok()?;
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return None;
    }
    stream.set_read_timeout(Some(left)).ok()?;
    stream.set_write_timeout(Some(left)).ok()?;
    stream.write_all(&tcp_frame(query).ok()?).ok()?;
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).ok()?;
    let mut msg = vec![0u8; tcp_length(prefix)];
    stream.read_exact(&mut msg).ok()?;
    let answer = decode_response_with_id(&msg, name, id).ok()?;
    answer_of(&answer.records)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use nightside_carriers::http::ErrorCode;

    #[test]
    fn answers() {
        let one = |s: &[u8]| vec![vec![s.to_vec()]];
        assert_eq!(answer_of(&one(b"more")), Some(Answer::More));
        assert_eq!(answer_of(&one(b"done")), Some(Answer::Done));
        assert_eq!(
            answer_of(&one(b"conflict")),
            Some(Answer::Error(ErrorCode::Conflict))
        );
        assert_eq!(answer_of(&one(b"hello")), None);
        assert_eq!(answer_of(&[]), None);
        assert_eq!(
            answer_of(&[vec![b"more".to_vec()], vec![b"more".to_vec()]]),
            None
        );
        assert_eq!(answer_of(&[vec![b"mo".to_vec(), b"re".to_vec()]]), None);
    }

    /// A server that answers nothing: no answer, after the timeout.
    #[test]
    fn silence_is_no_answer() {
        let quiet = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = quiet.local_addr().unwrap();
        let start = Instant::now();
        let got = exchange(
            addr,
            "a.1-1.aaaaaaaaaaaaaaaa.example.com",
            Duration::from_millis(200),
        );
        assert_eq!(got.unwrap(), None);
        assert!(start.elapsed() >= Duration::from_millis(200));
    }
}
