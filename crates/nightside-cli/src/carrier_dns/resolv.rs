// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The system resolver's addresses: the `nameserver` lines of
//! /etc/resolv.conf (resolv.conf(5)), on Unix. The standard library has
//! no TXT lookup, so the CLI asks these servers itself, over UDP on port
//! 53.

use std::net::{IpAddr, SocketAddr};

use crate::error::CliError;

/// The most resolvers read, as a C library reads (MAXNS is 3); a few more
/// do no harm.
const MAX_SERVERS: usize = 8;

/// The most bytes of resolv.conf read.
#[cfg(unix)]
const FILE_MAX: u64 = 64 * 1024;

/// What to tell the person when there is no system resolver to use.
const NONE: &str = "no system resolver found to send the DNS queries through: give --dns-server ADDR:PORT (a resolver, or the zone's name server) or --doh URL (a DNS over HTTPS server); nothing sealed or sent";

/// The addresses of the `nameserver` lines of resolv.conf text, in order,
/// port 53: an IPv4 or IPv6 address each. Comments (`#` or `;` to the
/// end of the line) and other lines are skipped, and so are addresses
/// with a zone index (`fe80::1%en0`), which a socket address cannot carry
/// here.
pub(super) fn parse(text: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut words = line.split_ascii_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(addr) = words.next().and_then(|w| w.parse::<IpAddr>().ok()) else {
            continue;
        };
        let addr = SocketAddr::new(addr, 53);
        if !out.contains(&addr) {
            out.push(addr);
        }
        if out.len() == MAX_SERVERS {
            break;
        }
    }
    out
}

/// The system resolvers, from /etc/resolv.conf.
///
/// # Errors
///
/// A failure that asks for `--dns-server` or `--doh` when the file cannot
/// be read or lists no resolver.
#[cfg(unix)]
pub(super) fn system_resolvers() -> Result<Vec<SocketAddr>, CliError> {
    use std::io::Read;
    let mut text = String::new();
    let read = std::fs::File::open("/etc/resolv.conf")
        .and_then(|f| f.take(FILE_MAX).read_to_string(&mut text));
    match read {
        Ok(_) => {
            let servers = parse(&text);
            if servers.is_empty() {
                Err(CliError::failure(NONE))
            } else {
                Ok(servers)
            }
        }
        Err(_) => Err(CliError::failure(NONE)),
    }
}

/// No system resolver is read on this platform.
///
/// # Errors
///
/// Always: a failure that asks for `--dns-server` or `--doh`.
#[cfg(not(unix))]
pub(super) fn system_resolvers() -> Result<Vec<SocketAddr>, CliError> {
    Err(CliError::failure(NONE))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn nameserver_lines() {
        let text = "\
# a comment
; another
domain example.com
search a.example b.example
nameserver 192.0.2.53
nameserver   2001:db8::53   # trailing comment
nameserver fe80::1%en0
nameserver not-an-address
nameserver 192.0.2.53
options ndots:2
 nameserver 198.51.100.1
nameserver;198.51.100.2
";
        assert_eq!(
            parse(text),
            [
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
                "198.51.100.1:53".parse().unwrap(),
            ]
        );
        assert!(parse("").is_empty());
        let many: String = (1..=20)
            .map(|i| format!("nameserver 192.0.2.{i}\n"))
            .collect();
        assert_eq!(parse(&many).len(), MAX_SERVERS);
    }
}
