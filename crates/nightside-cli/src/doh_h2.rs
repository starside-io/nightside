// SPDX-License-Identifier: Apache-2.0 OR MIT
//! HTTP/2 for DNS over HTTPS (RFC 8484, section 5.2, names HTTP/2 as the
//! minimum recommended version, and some public servers refuse HTTP/1.1).
//!
//! [`exchange`] opens one connection for one request: TCP straight to the
//! server, or a SOCKS5 tunnel through the run's Tor proxy with the run's
//! username and password ([`crate::socks::open`], the same handshake as
//! every other request through Tor: the proxy gets the host as a name, and
//! nothing is resolved on this computer). TLS is rustls with the ring
//! provider and the bundled webpki-roots trust anchors, set up as ureq sets
//! it up, offering ALPN `h2` then `http/1.1`. When the server picks `h2`,
//! the request goes over HTTP/2 with the h2 crate, on a current-thread
//! tokio runtime made for this request only. When it picks `http/1.1` or
//! nothing, the connection is closed and the caller sends the request
//! through ureq over HTTP/1.1, as for every other request.
//!
//! The request (method, URL, header fields, body), the caps on the
//! response body and the timeouts are the ones `net::Client::exchange`
//! uses, and so is the [`Reply`].

use std::io::Cursor;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nightside_carriers::http::ClientRequest;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};
use ureq::http::{Request, Uri};

use crate::error::CliError;
use crate::net::{ERROR_MAX, NetError, Reply, header_field, retry_after};
use crate::socks::{self, Credentials, Method};

/// The ALPN id of HTTP/2 (RFC 9113, section 3.1).
const H2: &[u8] = b"h2";

/// The ALPN id of HTTP/1.1 (RFC 7301, section 6).
const HTTP1: &[u8] = b"http/1.1";

/// The largest header list taken in a response, in bytes: ureq's limit
/// on response headers.
const HEADER_MAX: u32 = 64 * 1024;

/// How the connection leaves this computer.
pub(crate) enum Dial<'a> {
    /// Straight to the server; the host goes to the system resolver,
    /// counted in `lookups`.
    Direct { lookups: &'a AtomicUsize },
    /// Through the Tor proxy at `proxy`, with the run's pair; `no_auth` is
    /// set when the proxy selected "no authentication".
    Tor {
        proxy: SocketAddr,
        credentials: &'a Credentials,
        no_auth: &'a AtomicBool,
    },
}

/// The time limits of one request: to connect (the SOCKS handshake
/// included), and in all.
pub(crate) struct Limits {
    pub(crate) connect: Duration,
    pub(crate) total: Duration,
}

/// What came of a request.
pub(crate) enum Outcome {
    /// The server picked `h2` and answered.
    Reply(Reply),
    /// The server picked `http/1.1` or no protocol: nothing was sent, and
    /// the request is for the HTTP/1.1 client.
    Http1,
}

/// The rustls configuration of ureq (the ring provider, every TLS version
/// rustls has, no client certificate) with `roots`, offering `h2` then
/// `http/1.1`.
pub(crate) fn tls_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, rustls::Error> {
    // The provider ureq's rustls connector builds. rustls 0.23.48 marks it
    // deprecated for its lack of post-quantum key exchange; it stays the
    // same as the rest of the CLI's TLS.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::ALL_VERSIONS)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![H2.to_vec(), HTTP1.to_vec()];
    Ok(Arc::new(config))
}

/// The bundled webpki-roots trust anchors, as ureq uses them.
pub(crate) fn webpki_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Sends `request` to the `https` URL `url` over HTTP/2 when the server
/// picks it. `shown` and `through` name the server and the route in error
/// messages, as `net::Client::exchange` does.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange(
    dial: &Dial<'_>,
    tls: Arc<ClientConfig>,
    limits: &Limits,
    url: &str,
    request: &ClientRequest,
    success_max: u64,
    shown: &str,
    through: &str,
) -> Result<Outcome, NetError> {
    let start = Instant::now();
    let unreachable = |detail: String| {
        NetError::Transport(CliError::failure(format!(
            "cannot reach {shown}{through}: {detail}"
        )))
    };
    let unbuildable = |detail: String| {
        NetError::Refused(CliError::failure(format!(
            "cannot build the request to {shown}: {detail}"
        )))
    };
    let uri: Uri = url.parse().map_err(|e| unbuildable(format!("{e}")))?;
    let host = uri.host().unwrap_or("");
    // An IPv6 literal without its brackets, for TLS and the socket.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port = uri.port_u16().unwrap_or(443);
    let name = ServerName::try_from(host.to_owned()).map_err(|e| unbuildable(format!("{e}")))?;

    let stream = match dial {
        Dial::Direct { lookups } => {
            connect(host, port, limits.connect, lookups).map_err(unreachable)?
        }
        Dial::Tor {
            proxy,
            credentials,
            no_auth,
        } => {
            let (stream, method) = socks::open(*proxy, host, port, credentials, limits.connect)
                .map_err(|e| unreachable(e.to_string()))?;
            if method == Method::NoAuth {
                no_auth.store(true, Ordering::Relaxed);
            }
            stream
        }
    };
    stream
        .set_nodelay(true)
        .and_then(|()| stream.set_nonblocking(true))
        .map_err(|e| unreachable(format!("io: {e}")))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| unreachable(format!("cannot start the HTTP/2 client: {e}")))?;
    let left = limits.total.saturating_sub(start.elapsed());
    runtime.block_on(async {
        let run = send(stream, tls, name, url, request, success_max, shown, through);
        tokio::time::timeout(left, run)
            .await
            .unwrap_or_else(|_| Err(unreachable("the request timed out".into())))
    })
}

/// A TCP connection to `host` and `port`, trying each address the system
/// resolver gives in turn.
fn connect(
    host: &str,
    port: u16,
    timeout: Duration,
    lookups: &AtomicUsize,
) -> Result<TcpStream, String> {
    lookups.fetch_add(1, Ordering::Relaxed);
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("host not found ({e})"))?;
    let mut last = "host not found".to_owned();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = format!("io: {e}"),
        }
    }
    Err(last)
}

/// TLS, then the request over HTTP/2 when the server picks `h2`.
#[allow(clippy::too_many_arguments)]
async fn send(
    stream: TcpStream,
    tls: Arc<ClientConfig>,
    name: ServerName<'static>,
    url: &str,
    request: &ClientRequest,
    success_max: u64,
    shown: &str,
    through: &str,
) -> Result<Outcome, NetError> {
    let unreachable = |detail: String| {
        NetError::Transport(CliError::failure(format!(
            "cannot reach {shown}{through}: {detail}"
        )))
    };
    let failed = |e: h2::Error| unreachable(format!("the HTTP/2 exchange failed: {e}"));

    let stream =
        tokio::net::TcpStream::from_std(stream).map_err(|e| unreachable(format!("io: {e}")))?;
    let tls = TlsConnector::from(tls)
        .connect(name, stream)
        .await
        .map_err(|e| {
            unreachable(
                match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
                    Some(inner) => format!("rustls: {inner}"),
                    None => format!("io: {e}"),
                },
            )
        })?;
    if tls.get_ref().1.alpn_protocol() != Some(H2) {
        return Ok(Outcome::Http1);
    }

    let (client, connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(HEADER_MAX)
        .handshake::<_, Cursor<Vec<u8>>>(tls)
        .await
        .map_err(failed)?;
    // The connection runs beside the request; its errors reach the
    // request's futures.
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.map_err(failed)?;

    let mut builder = Request::builder().method(request.method.as_str()).uri(url);
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if !request.body.is_empty() {
        builder = builder.header("content-length", request.body.len());
    }
    let http_request = builder.body(()).map_err(|e| {
        NetError::Refused(CliError::failure(format!(
            "cannot build the request to {shown}: {e}"
        )))
    })?;
    let (response, mut body_out) = client
        .send_request(http_request, request.body.is_empty())
        .map_err(failed)?;
    if !request.body.is_empty() {
        body_out
            .send_data(Cursor::new(request.body.clone()), true)
            .map_err(failed)?;
    }
    let response = response.await.map_err(failed)?;

    let status = response.status().as_u16();
    let date = header_field(response.headers(), "date");
    let retry_after = retry_after(response.headers());
    let success = (200..300).contains(&status);
    let cap = if success { success_max } else { ERROR_MAX };
    let mut stream = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(_) if !success => {
                body.clear();
                break;
            }
            Err(e) => {
                return Err(NetError::Transport(CliError::failure(format!(
                    "cannot read the response from {shown} (at most {cap} bytes taken): {e}"
                ))));
            }
        };
        let _ = stream.flow_control().release_capacity(chunk.len());
        if (body.len() + chunk.len()) as u64 > cap {
            if success {
                return Err(NetError::Refused(CliError::failure(format!(
                    "cannot read the response from {shown} (at most {cap} bytes taken): the response body is larger"
                ))));
            }
            // A body that is not a success and over its cap is dropped.
            body.clear();
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Outcome::Reply(Reply {
        status,
        date,
        retry_after,
        body,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::sync::Mutex;

    use nightside_discovery::NameAddress;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use crate::Io;
    use crate::net::{Client, Route};

    /// A test CA, and a certificate it signed for `localhost`,
    /// `doh.example` and 127.0.0.1 with its PKCS #8 key (ECDSA P-256,
    /// valid until 2126). For these tests only.
    const CA: &[u8] = include_bytes!("../tests/data/doh-tls/ca.der");
    const LEAF: &[u8] = include_bytes!("../tests/data/doh-tls/leaf.der");
    const LEAF_KEY: &[u8] = include_bytes!("../tests/data/doh-tls/leaf.key.der");

    /// The name address whose record the test vectors answer for.
    const NAME: &str = "tips@example.com";

    fn vector(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../test-vectors/v1/discovery/doh/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).unwrap()
    }

    /// One request a test server took: the HTTP version, method, path,
    /// content type, accept and body.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Seen {
        version: &'static str,
        method: String,
        path: String,
        content_type: String,
        accept: String,
        body: Vec<u8>,
    }

    /// A test TLS server on 127.0.0.1 that answers every request with
    /// `answer` as a DNS message, counting connections.
    struct Server {
        port: u16,
        connections: Arc<AtomicUsize>,
        seen: Arc<Mutex<Vec<Seen>>>,
    }

    fn server_config(alpn: &[&[u8]]) -> Arc<ServerConfig> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(rustls::ALL_VERSIONS)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(LEAF.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY.to_vec())),
            )
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }

    /// A server that speaks HTTP/2 only (ALPN `h2`).
    fn h2_server(answer: Vec<u8>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (count, record) = (Arc::clone(&connections), Arc::clone(&seen));
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let acceptor = TlsAcceptor::from(server_config(&[H2]));
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::Relaxed);
                    let (acceptor, record, answer) =
                        (acceptor.clone(), Arc::clone(&record), answer.clone());
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let Ok(mut conn) = h2::server::Builder::new()
                            .handshake::<_, Cursor<Vec<u8>>>(tls)
                            .await
                        else {
                            return;
                        };
                        while let Some(Ok((request, mut respond))) = conn.accept().await {
                            let (parts, mut stream) = request.into_parts();
                            let mut body = Vec::new();
                            while let Some(Ok(chunk)) = stream.data().await {
                                let _ = stream.flow_control().release_capacity(chunk.len());
                                body.extend_from_slice(&chunk);
                            }
                            let field = |name: &str| {
                                parts
                                    .headers
                                    .get(name)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned()
                            };
                            record.lock().unwrap().push(Seen {
                                version: "HTTP/2",
                                method: parts.method.to_string(),
                                path: parts.uri.path().to_owned(),
                                content_type: field("content-type"),
                                accept: field("accept"),
                                body,
                            });
                            let response = ureq::http::Response::builder()
                                .status(200)
                                .header("content-type", "application/dns-message")
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(response, false).unwrap();
                            send.send_data(Cursor::new(answer.clone()), true).unwrap();
                        }
                    });
                }
            });
        });
        Server {
            port,
            connections,
            seen,
        }
    }

    /// A server that speaks HTTP/1.1 only: ALPN `http/1.1` when `alpn`,
    /// else no ALPN at all. One request per connection.
    fn http1_server(answer: Vec<u8>, alpn: bool) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (count, record) = (Arc::clone(&connections), Arc::clone(&seen));
        let config = server_config(if alpn { &[HTTP1] } else { &[] });
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { return };
                count.fetch_add(1, Ordering::Relaxed);
                let (config, record, answer) =
                    (Arc::clone(&config), Arc::clone(&record), answer.clone());
                std::thread::spawn(move || {
                    let conn = rustls::ServerConnection::new(config).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        // The ALPN probe closes after the handshake.
                        if tls.read_exact(&mut byte).is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let head = String::from_utf8(head).unwrap();
                    let mut lines = head.split("\r\n");
                    let mut start = lines.next().unwrap().split(' ');
                    let (method, path) = (start.next().unwrap(), start.next().unwrap());
                    let field = |name: &str| {
                        head.split("\r\n")
                            .filter_map(|l| l.split_once(':'))
                            .find(|(n, _)| n.eq_ignore_ascii_case(name))
                            .map(|(_, v)| v.trim().to_owned())
                            .unwrap_or_default()
                    };
                    let mut body = vec![0u8; field("content-length").parse().unwrap_or(0)];
                    tls.read_exact(&mut body).unwrap();
                    record.lock().unwrap().push(Seen {
                        version: "HTTP/1.1",
                        method: method.to_owned(),
                        path: path.to_owned(),
                        content_type: field("content-type"),
                        accept: field("accept"),
                        body,
                    });
                    let mut response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        answer.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(&answer);
                    tls.write_all(&response).unwrap();
                    tls.flush().unwrap();
                    tls.conn.send_close_notify();
                    let _ = tls.conn.complete_io(&mut tls.sock);
                });
            }
        });
        Server {
            port,
            connections,
            seen,
        }
    }

    /// One CONNECT a fake proxy took: host, port, username, password.
    type Connect = (String, u16, String, String);

    /// A SOCKS5 proxy on 127.0.0.1 standing for Tor: it takes username and
    /// password, records each CONNECT, and relays the tunnel to 127.0.0.1
    /// at `target`, whatever the name asked for.
    fn relay_proxy(target: u16) -> (SocketAddr, Arc<Mutex<Vec<Connect>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(mut s) = s else { return };
                let record = Arc::clone(&record);
                std::thread::spawn(move || {
                    let mut b = [0u8; 512];
                    s.read_exact(&mut b[..4]).unwrap();
                    s.write_all(&[5, 2]).unwrap();
                    s.read_exact(&mut b[..2]).unwrap();
                    let ulen = usize::from(b[1]);
                    s.read_exact(&mut b[..ulen + 1]).unwrap();
                    let user = String::from_utf8(b[..ulen].to_vec()).unwrap();
                    let plen = usize::from(b[ulen]);
                    s.read_exact(&mut b[..plen]).unwrap();
                    let pass = String::from_utf8(b[..plen].to_vec()).unwrap();
                    s.write_all(&[1, 0]).unwrap();
                    s.read_exact(&mut b[..5]).unwrap();
                    assert_eq!(b[3], 3, "the host goes to the proxy as a name");
                    let len = usize::from(b[4]);
                    s.read_exact(&mut b[..len + 2]).unwrap();
                    let host = String::from_utf8(b[..len].to_vec()).unwrap();
                    let port = u16::from_be_bytes([b[len], b[len + 1]]);
                    record.lock().unwrap().push((host, port, user, pass));
                    let up = TcpStream::connect(("127.0.0.1", target)).unwrap();
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    let (mut down_r, mut up_w) = (s.try_clone().unwrap(), up.try_clone().unwrap());
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut down_r, &mut up_w);
                        let _ = up_w.shutdown(Shutdown::Write);
                    });
                    let (mut up_r, mut down_w) = (up, s);
                    let _ = std::io::copy(&mut up_r, &mut down_w);
                    let _ = down_w.shutdown(Shutdown::Write);
                });
            }
        });
        (addr, seen)
    }

    fn with_io<T>(f: impl FnOnce(&mut Io<'_>) -> T) -> T {
        let mut stdin: &[u8] = &[];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        f(&mut Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        })
    }

    /// Looks up the record of [`NAME`] at `url` through `client`.
    fn lookup(client: &Client, url: &str) -> Result<nightside_discovery::Record, CliError> {
        let name = NameAddress::parse(NAME).unwrap();
        with_io(|io| crate::doh::lookup(client, url, &name, io))
    }

    fn expected_query() -> Seen {
        Seen {
            version: "HTTP/2",
            method: "POST".into(),
            path: "/dns-query".into(),
            content_type: "application/dns-message".into(),
            accept: "application/dns-message".into(),
            body: vector("query.bin"),
        }
    }

    fn direct() -> Client {
        Client::trusting(
            Route::Direct {
                plain_loopback: false,
            },
            CA,
        )
    }

    #[test]
    fn a_server_that_picks_h2_is_asked_over_http2() {
        let server = h2_server(vector("ok-one-record.bin"));
        let client = direct();
        let url = format!("https://127.0.0.1:{}/dns-query", server.port);
        lookup(&client, &url).unwrap();
        assert_eq!(server.seen.lock().unwrap().as_slice(), &[expected_query()]);
        assert_eq!(server.connections.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_server_that_picks_http1_is_asked_over_http1() {
        for alpn in [true, false] {
            let server = http1_server(vector("ok-one-record.bin"), alpn);
            let client = direct();
            let url = format!("https://127.0.0.1:{}/dns-query", server.port);
            lookup(&client, &url).unwrap();
            let http1 = Seen {
                version: "HTTP/1.1",
                ..expected_query()
            };
            assert_eq!(
                server.seen.lock().unwrap().as_slice(),
                std::slice::from_ref(&http1)
            );
            // The TLS handshake that offered h2, then ureq's connection.
            assert_eq!(server.connections.load(Ordering::Relaxed), 2);
            // The next lookup of the run goes straight to HTTP/1.1.
            lookup(&client, &url).unwrap();
            assert_eq!(server.seen.lock().unwrap().len(), 2);
            assert_eq!(server.connections.load(Ordering::Relaxed), 3);
        }
    }

    #[test]
    fn the_certificate_is_checked_over_http2() {
        let server = h2_server(vector("ok-one-record.bin"));
        // Trusting nothing but the leaf as a root: not the CA that signed it.
        let client = Client::trusting(
            Route::Direct {
                plain_loopback: false,
            },
            LEAF,
        );
        let url = format!("https://127.0.0.1:{}/dns-query", server.port);
        let err = lookup(&client, &url).err().unwrap();
        assert!(err.message().contains("cannot reach"), "{err}");
        assert!(err.message().contains("rustls"), "{err}");
        assert!(server.seen.lock().unwrap().is_empty());
        // A name the certificate does not cover, which the proxy takes to
        // the same server.
        let (proxy, _) = relay_proxy(server.port);
        let client = Client::trusting(
            Route::Tor {
                proxy,
                credentials: Credentials::fresh().unwrap(),
            },
            CA,
        );
        let err = lookup(&client, "https://other.example/dns-query")
            .err()
            .unwrap();
        assert!(err.message().contains("rustls"), "{err}");
        assert!(server.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn answers_over_http2_keep_their_checks() {
        // A DNS error, an empty answer and a status other than 200.
        let server = h2_server(vector("servfail.bin"));
        let url = format!("https://127.0.0.1:{}/dns-query", server.port);
        let err = lookup(&direct(), &url).err().unwrap();
        assert!(err.message().contains("answered SERVFAIL"), "{err}");
        let server = h2_server(vec![0; 70_000]);
        let url = format!("https://127.0.0.1:{}/dns-query", server.port);
        let err = lookup(&direct(), &url).err().unwrap();
        assert!(
            err.message()
                .contains("(at most 65535 bytes taken): the response body is larger"),
            "{err}"
        );
    }

    #[test]
    fn through_tor_http2_goes_through_the_tunnel() {
        let server = h2_server(vector("ok-one-record.bin"));
        let (proxy, connects) = relay_proxy(server.port);
        let credentials = Credentials::fresh().unwrap();
        let client = Client::trusting(
            Route::Tor {
                proxy,
                credentials: credentials.clone(),
            },
            CA,
        );
        lookup(&client, "https://doh.example/dns-query").unwrap();
        assert_eq!(server.seen.lock().unwrap().as_slice(), &[expected_query()]);
        // One connection to the server, the proxy's; the name went to the
        // proxy unresolved, with the run's pair; nothing was resolved here.
        assert_eq!(server.connections.load(Ordering::Relaxed), 1);
        assert_eq!(
            connects.lock().unwrap().as_slice(),
            &[(
                "doh.example".to_owned(),
                443,
                credentials.username,
                credentials.password
            )]
        );
        assert_eq!(client.system_lookups(), 0);
    }

    #[test]
    fn through_tor_a_dead_proxy_fails_closed() {
        let server = h2_server(vector("ok-one-record.bin"));
        // A port nothing listens on.
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let client = Client::trusting(
            Route::Tor {
                proxy: dead,
                credentials: Credentials::fresh().unwrap(),
            },
            CA,
        );
        let url = format!("https://127.0.0.1:{}/dns-query", server.port);
        let err = lookup(&client, &url).err().unwrap();
        assert!(
            err.message().contains("cannot connect to the Tor proxy"),
            "{err}"
        );
        assert_eq!(server.connections.load(Ordering::Relaxed), 0);
        assert_eq!(client.system_lookups(), 0);
    }
}
