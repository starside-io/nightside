// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A SOCKS5 client for reaching a drop through a Tor the user runs
//! (spec/carriers/onion.md, O2, O3 and O5).
//!
//! - The CONNECT request always carries the host as a name, address type
//!   `X'03'` DOMAINNAME (RFC 1928, sections 4 and 5), so Tor resolves it
//!   and this program never looks up an onion name (RFC 7686, section 2).
//! - Every connection offers username and password authentication
//!   (RFC 1929) and "no authentication"; when the proxy selects the first,
//!   it gets the pair of the current operation, which Tor's default
//!   `IsolateSOCKSAuth` turns into a circuit of its own (O3). A proxy that
//!   selects "no authentication" still works, and the caller warns once.
//! - [`SocksConnector`] plugs the tunnel into ureq as the first connector
//!   of a chain; ureq's own rustls connector then runs TLS over it for an
//!   `https` address, validating the certificate as for any other.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, ShutdownHandle, Transport,
};

use crate::entropy::public_bytes;
use crate::error::CliError;

/// SOCKS protocol version 5.
const VERSION: u8 = 0x05;
/// Method `X'00'`: no authentication required.
const NO_AUTH: u8 = 0x00;
/// Method `X'02'`: username and password (RFC 1929).
const USER_PASS: u8 = 0x02;
/// Method `X'FF'`: no acceptable methods.
const NO_ACCEPTABLE: u8 = 0xff;
/// The version of the username and password subnegotiation.
const AUTH_VERSION: u8 = 0x01;
/// Command `X'01'`: CONNECT.
const CONNECT: u8 = 0x01;
/// Address type `X'01'`: IPv4.
const ATYP_IPV4: u8 = 0x01;
/// Address type `X'03'`: DOMAINNAME.
const ATYP_DOMAIN: u8 = 0x03;
/// Address type `X'04'`: IPv6.
const ATYP_IPV6: u8 = 0x04;

/// The SOCKS username and password of one operation: each 32 lowercase
/// hexadecimal characters of 16 fresh random bytes (O3, decision 4). They
/// are labels for a circuit, not secrets, and derive from nothing about
/// the user or the message.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Credentials {
    pub(crate) username: String,
    pub(crate) password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(..)")
    }
}

impl Credentials {
    /// A new pair from the OS random number generator.
    pub(crate) fn fresh() -> Result<Self, CliError> {
        Ok(Self {
            username: hex(&public_bytes::<16>()?),
            password: hex(&public_bytes::<16>()?),
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The authentication method the proxy selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    /// Username and password: this connection is isolated by its pair.
    UserPass,
    /// No authentication: no stream isolation.
    NoAuth,
}

/// Why the tunnel through the proxy could not be set up.
#[derive(Debug)]
pub(crate) enum SocksError {
    /// The TCP connection to the proxy itself failed.
    Connect(SocketAddr, io::Error),
    /// Reading or writing the handshake failed.
    Io(io::Error),
    /// The proxy closed the connection in the middle of the handshake.
    Closed,
    /// The handshake took longer than the connect timeout.
    Timeout,
    /// The proxy answered with another SOCKS version.
    Version(u8),
    /// The proxy took none of the offered methods (`X'FF'`).
    NoAcceptableMethod,
    /// The proxy selected a method that was not offered.
    UnofferedMethod(u8),
    /// The username and password reply has another version.
    AuthVersion(u8),
    /// The proxy refused the username and password.
    AuthRejected(u8),
    /// The CONNECT reply is not success.
    Reply(u8),
    /// The CONNECT reply has an address type RFC 1928 does not define.
    AddressType(u8),
    /// The host name is empty or longer than 255 bytes.
    HostLength(usize),
    /// The host name has a byte that is not printable ASCII (a NUL, say).
    HostByte,
}

/// The meaning of a CONNECT reply code (RFC 1928, section 6).
fn reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unassigned reply code",
    }
}

impl fmt::Display for SocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(addr, e) => write!(
                f,
                "cannot connect to the Tor proxy at {addr}: {e}; check that Tor is running and that this is its SOCKS port"
            ),
            Self::Io(e) => write!(f, "the SOCKS handshake with the Tor proxy failed: {e}"),
            Self::Closed => f.write_str("the Tor proxy closed the connection during the SOCKS handshake"),
            Self::Timeout => f.write_str("the Tor proxy did not complete the connection in time"),
            Self::Version(v) => write!(
                f,
                "the proxy answered with SOCKS version {v}, not 5; is that port a SOCKS5 proxy?"
            ),
            Self::NoAcceptableMethod => f.write_str(
                "the proxy accepts neither username and password nor no authentication (method X'FF')",
            ),
            Self::UnofferedMethod(m) => write!(
                f,
                "the proxy selected authentication method X'{m:02X}', which was not offered"
            ),
            Self::AuthVersion(v) => write!(
                f,
                "the proxy answered the username and password with version {v}, not 1"
            ),
            Self::AuthRejected(s) => write!(
                f,
                "the proxy refused the SOCKS username and password (status X'{s:02X}')"
            ),
            Self::Reply(code) => write!(
                f,
                "the Tor proxy could not connect: {} (SOCKS reply X'{code:02X}')",
                reply_text(*code)
            ),
            Self::AddressType(t) => write!(
                f,
                "the proxy's reply has an unknown address type X'{t:02X}'"
            ),
            Self::HostLength(n) => write!(
                f,
                "the host name is {n} bytes; SOCKS5 takes 1 to 255"
            ),
            Self::HostByte => f.write_str("the host name has a byte that is not printable ASCII"),
        }
    }
}

impl std::error::Error for SocksError {}

impl From<io::Error> for SocksError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Self::Closed,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            _ => Self::Io(e),
        }
    }
}

/// Runs the client side of a SOCKS5 handshake on `stream`: method
/// selection, username and password if selected, then CONNECT to `host`
/// and `port` with the host as a name. On success the stream carries the
/// connection to the target.
pub(crate) fn handshake<S: Read + Write>(
    stream: &mut S,
    host: &str,
    port: u16,
    credentials: &Credentials,
) -> Result<Method, SocksError> {
    // Checked before anything is sent.
    let name = host.as_bytes();
    let name_len = u8::try_from(name.len())
        .ok()
        .filter(|n| *n > 0)
        .ok_or(SocksError::HostLength(name.len()))?;
    if name.iter().any(|b| !(0x21..=0x7e).contains(b)) {
        return Err(SocksError::HostByte);
    }
    let user = field(&credentials.username)?;
    let pass = field(&credentials.password)?;

    // Method selection: username and password, and no authentication.
    stream.write_all(&[VERSION, 2, NO_AUTH, USER_PASS])?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply)?;
    if reply[0] != VERSION {
        return Err(SocksError::Version(reply[0]));
    }
    let method = match reply[1] {
        USER_PASS => Method::UserPass,
        NO_AUTH => Method::NoAuth,
        NO_ACCEPTABLE => return Err(SocksError::NoAcceptableMethod),
        other => return Err(SocksError::UnofferedMethod(other)),
    };

    if method == Method::UserPass {
        let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
        auth.push(AUTH_VERSION);
        auth.push(user.len() as u8);
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        stream.write_all(&auth)?;
        let mut status = [0u8; 2];
        stream.read_exact(&mut status)?;
        if status[0] != AUTH_VERSION {
            return Err(SocksError::AuthVersion(status[0]));
        }
        if status[1] != 0 {
            return Err(SocksError::AuthRejected(status[1]));
        }
    }

    let mut request = Vec::with_capacity(7 + name.len());
    request.extend_from_slice(&[VERSION, CONNECT, 0x00, ATYP_DOMAIN, name_len]);
    request.extend_from_slice(name);
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    stream.flush()?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != VERSION {
        return Err(SocksError::Version(head[0]));
    }
    if head[1] != 0x00 {
        return Err(SocksError::Reply(head[1]));
    }
    // The bound address, read and dropped: Tor gives no useful one.
    let rest = match head[3] {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            usize::from(len[0]) + 2
        }
        other => return Err(SocksError::AddressType(other)),
    };
    let mut bound = [0u8; 255 + 2];
    stream.read_exact(&mut bound[..rest])?;
    Ok(method)
}

/// Opens a tunnel to `host` and `port` through the proxy at `proxy`, for a
/// connection made outside ureq (DNS over HTTPS over HTTP/2, `doh_h2`):
/// the same handshake as [`SocksConnector`], with the host as a name, all
/// within `budget`. The stream is returned with no read or write timeout.
pub(crate) fn open(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    credentials: &Credentials,
    budget: Duration,
) -> Result<(TcpStream, Method), SocksError> {
    let start = Instant::now();
    let stream =
        TcpStream::connect_timeout(&proxy, budget).map_err(|e| SocksError::Connect(proxy, e))?;
    let left = budget
        .checked_sub(start.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or(SocksError::Timeout)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(left))?;
    stream.set_write_timeout(Some(left))?;
    let mut io = &stream;
    let method = handshake(&mut io, host, port, credentials)?;
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok((stream, method))
}

/// A username or password field: 1 to 255 bytes (RFC 1929, section 2).
fn field(text: &str) -> Result<&[u8], SocksError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(SocksError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a SOCKS username or password must be 1 to 255 bytes",
        )));
    }
    Ok(bytes)
}

/// The first connector of the agent's chain when a Tor proxy is set: every
/// connection of the agent is a SOCKS5 tunnel through `proxy`, with the
/// operation's pair. It never uses the addresses ureq's resolver gives,
/// which are empty in this mode (see `net::GuardResolver`).
#[derive(Debug)]
pub(crate) struct SocksConnector {
    pub(crate) proxy: SocketAddr,
    pub(crate) credentials: Credentials,
    /// Set when a proxy selected "no authentication", for the one warning.
    pub(crate) no_auth: Arc<AtomicBool>,
    /// The longest time to set up one tunnel when ureq gives no budget.
    pub(crate) connect_timeout: Duration,
}

impl Connector<()> for SocksConnector {
    type Out = Tunnel;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let other = |e: SocksError| ureq::Error::Other(Box::new(e));
        let uri = details.uri;
        let host = uri.host().unwrap_or("");
        // An IPv6 literal is sent as its text, without the brackets.
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let port = uri
            .port_u16()
            .unwrap_or(if details.needs_tls() { 443 } else { 80 });

        let budget = if details.timeout.after.is_not_happening() {
            self.connect_timeout
        } else {
            *details.timeout.after
        };
        if budget.is_zero() {
            return Err(ureq::Error::Timeout(details.timeout.reason));
        }
        let start = Instant::now();
        let stream = TcpStream::connect_timeout(&self.proxy, budget)
            .map_err(|e| other(SocksError::Connect(self.proxy, e)))?;
        let stream = Arc::new(stream);
        (details.register_shutdown)(Arc::downgrade(&stream) as Weak<dyn ShutdownHandle>)?;
        let left = budget
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| other(SocksError::Timeout))?;
        let setup = stream
            .set_nodelay(true)
            .and_then(|()| stream.set_read_timeout(Some(left)))
            .and_then(|()| stream.set_write_timeout(Some(left)));
        setup.map_err(|e| other(SocksError::Io(e)))?;
        let mut io = &*stream;
        let method = handshake(&mut io, host, port, &self.credentials).map_err(other)?;
        if method == Method::NoAuth {
            self.no_auth.store(true, Ordering::Relaxed);
        }
        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Tunnel { stream, buffers }))
    }
}

/// An open tunnel through the proxy: a TCP stream that now carries the
/// connection to the target, with ureq's buffers.
pub(crate) struct Tunnel {
    stream: Arc<TcpStream>,
    buffers: LazyBuffers,
}

impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tunnel")
    }
}

/// The timeout of one read or write, or a timeout error when the budget
/// is spent. `None` means no limit.
fn io_timeout(timeout: NextTimeout) -> Result<Option<Duration>, ureq::Error> {
    if timeout.after.is_not_happening() {
        return Ok(None);
    }
    if timeout.after.is_zero() {
        return Err(ureq::Error::Timeout(timeout.reason));
    }
    Ok(Some(*timeout.after))
}

fn timed_out(e: io::Error, timeout: NextTimeout) -> ureq::Error {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ureq::Error::Timeout(timeout.reason),
        _ => ureq::Error::Io(e),
    }
}

impl Transport for Tunnel {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let timeout = timeout.for_write();
        self.stream.set_write_timeout(io_timeout(timeout)?)?;
        let output = self.buffers.output().get(..amount).unwrap_or_default();
        (&*self.stream)
            .write_all(output)
            .map_err(|e| timed_out(e, timeout))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = timeout.for_read();
        self.stream.set_read_timeout(io_timeout(timeout)?)?;
        let input = self.buffers.input_append_buf();
        let amount = loop {
            match (&*self.stream).read(input) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(timed_out(e, timeout)),
            }
        };
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        // Open when a read would block: no bytes waiting, not closed.
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0u8; 1];
        let open = matches!(
            self.stream.peek(&mut probe),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock
        );
        self.stream.set_nonblocking(false).is_ok() && open
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A scripted proxy: what it answers, and what the client wrote.
    struct Script {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn creds() -> Credentials {
        Credentials {
            username: "00112233445566778899aabbccddeeff".into(),
            password: "ffeeddccbbaa99887766554433221100".into(),
        }
    }

    fn run(answer: &[u8], host: &str) -> (Result<Method, SocksError>, Vec<u8>) {
        let mut script = Script {
            input: io::Cursor::new(answer.to_vec()),
            output: Vec::new(),
        };
        let result = handshake(&mut script, host, 80, &creds());
        (result, script.output)
    }

    const HOST: &str = "exampleabcxyz.onion";

    /// What the client sends, in order, for `HOST` port 80 with
    /// `creds()`: method selection, RFC 1929 request, CONNECT.
    fn greeting() -> Vec<u8> {
        vec![0x05, 0x02, 0x00, 0x02]
    }

    fn auth() -> Vec<u8> {
        let c = creds();
        let mut v = vec![0x01, 32];
        v.extend_from_slice(c.username.as_bytes());
        v.push(32);
        v.extend_from_slice(c.password.as_bytes());
        v
    }

    fn connect() -> Vec<u8> {
        let mut v = vec![0x05, 0x01, 0x00, 0x03, 19];
        v.extend_from_slice(HOST.as_bytes());
        v.extend_from_slice(&[0x00, 0x50]);
        v
    }

    /// A success reply with an IPv4 bound address.
    const OK_V4: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn user_pass_success_is_byte_exact() {
        let answer = cat(&[&[0x05, 0x02], &[0x01, 0x00], &OK_V4]);
        let (result, sent) = run(&answer, HOST);
        assert_eq!(result.ok(), Some(Method::UserPass));
        assert_eq!(sent, cat(&[&greeting(), &auth(), &connect()]));
    }

    #[test]
    fn no_auth_success_sends_no_credentials() {
        let answer = cat(&[&[0x05, 0x00], &OK_V4]);
        let (result, sent) = run(&answer, HOST);
        assert_eq!(result.ok(), Some(Method::NoAuth));
        assert_eq!(sent, cat(&[&greeting(), &connect()]));
    }

    #[test]
    fn bound_address_of_every_type_is_consumed() {
        let v6 = cat(&[&[0x05, 0x00, 0x00, 0x04], &[0; 18]]);
        let name = cat(&[&[0x05, 0x00, 0x00, 0x03, 3], b"abc", &[0, 80]]);
        for reply in [v6, name] {
            let answer = cat(&[&[0x05, 0x02], &[0x01, 0x00], &reply]);
            assert_eq!(run(&answer, HOST).0.ok(), Some(Method::UserPass));
        }
    }

    #[test]
    fn every_failure_reply_code() {
        for code in 0x01..=0x09u8 {
            let answer = cat(&[
                &[0x05, 0x02],
                &[0x01, 0x00],
                &[0x05, code, 0x00, 0x01],
                &[0; 6],
            ]);
            let (result, sent) = run(&answer, HOST);
            assert!(
                matches!(result, Err(SocksError::Reply(c)) if c == code),
                "{code}"
            );
            assert_eq!(sent, cat(&[&greeting(), &auth(), &connect()]));
        }
        let text = SocksError::Reply(0x05).to_string();
        assert_eq!(
            text,
            "the Tor proxy could not connect: connection refused (SOCKS reply X'05')"
        );
    }

    #[test]
    fn refused_credentials_and_bad_versions() {
        let (result, sent) = run(&[0x05, 0x02, 0x01, 0x01], HOST);
        assert!(matches!(result, Err(SocksError::AuthRejected(1))));
        assert_eq!(
            sent,
            cat(&[&greeting(), &auth()]),
            "no CONNECT after a refusal"
        );
        let (result, _) = run(&[0x05, 0x02, 0x02, 0x00], HOST);
        assert!(matches!(result, Err(SocksError::AuthVersion(2))));
        let (result, sent) = run(&[0x04, 0x5a], HOST);
        assert!(matches!(result, Err(SocksError::Version(4))));
        assert_eq!(sent, greeting());
        let answer = cat(&[&[0x05, 0x00], &[0x04, 0x00, 0x00, 0x01], &[0; 6]]);
        assert!(matches!(run(&answer, HOST).0, Err(SocksError::Version(4))));
        let answer = cat(&[&[0x05, 0x00], &[0x05, 0x00, 0x00, 0x02]]);
        assert!(matches!(
            run(&answer, HOST).0,
            Err(SocksError::AddressType(2))
        ));
    }

    #[test]
    fn unoffered_and_refused_methods() {
        for method in [0x01u8, 0x03, 0x80] {
            let (result, sent) = run(&[0x05, method], HOST);
            assert!(matches!(result, Err(SocksError::UnofferedMethod(m)) if m == method));
            assert_eq!(sent, greeting(), "nothing after the method reply");
        }
        let (result, _) = run(&[0x05, 0xff], HOST);
        assert!(matches!(result, Err(SocksError::NoAcceptableMethod)));
    }

    #[test]
    fn short_reads_are_closed() {
        let full = cat(&[&[0x05, 0x02], &[0x01, 0x00], &OK_V4]);
        for cut in 0..full.len() {
            let (result, _) = run(&full[..cut], HOST);
            assert!(matches!(result, Err(SocksError::Closed)), "cut at {cut}");
        }
        let name = cat(&[
            &[0x05, 0x02],
            &[0x01, 0x00],
            &[0x05, 0x00, 0x00, 0x03, 9],
            b"abc",
        ]);
        assert!(matches!(run(&name, HOST).0, Err(SocksError::Closed)));
    }

    #[test]
    fn host_names_are_checked_before_anything_is_sent() {
        let long = "a".repeat(256);
        let (result, sent) = run(&[], &long);
        assert!(matches!(result, Err(SocksError::HostLength(256))));
        assert!(sent.is_empty());
        let (result, sent) = run(&[], "");
        assert!(matches!(result, Err(SocksError::HostLength(0))));
        assert!(sent.is_empty());
        let (result, sent) = run(&[], "exa\0mple.onion");
        assert!(matches!(result, Err(SocksError::HostByte)));
        assert!(sent.is_empty());
        // 255 bytes is the longest name.
        let max = "a".repeat(255);
        let answer = cat(&[&[0x05, 0x00], &OK_V4]);
        let (result, sent) = run(&answer, &max);
        assert_eq!(result.ok(), Some(Method::NoAuth));
        assert_eq!(sent[4 + 3], 0x03);
        assert_eq!(sent[4 + 4], 255);
    }

    #[test]
    fn fresh_credentials_are_32_lowercase_hex_and_differ() -> Result<(), CliError> {
        let a = Credentials::fresh()?;
        let b = Credentials::fresh()?;
        for text in [&a.username, &a.password, &b.username, &b.password] {
            assert_eq!(text.len(), 32);
            assert!(text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        }
        assert_ne!(a.username, a.password);
        assert_ne!(a, b);
        assert_eq!(format!("{a:?}"), "Credentials(..)");
        Ok(())
    }
}
