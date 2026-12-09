// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A fake Tor SOCKS5 proxy for the end-to-end tests, on 127.0.0.1 with an
//! OS-assigned port. It speaks the server side of RFC 1928 and RFC 1929,
//! records every CONNECT (the methods offered, the address type, the host
//! as sent, the port, and the username and password), and then forwards
//! the connection to a local port, answers with a failure code, or closes.
//! It resolves nothing: a host is recorded as given and every forward goes
//! to the port it was started with. Dropping it stops its listener.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// One CONNECT the proxy took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connect {
    /// The methods the client offered.
    pub methods: Vec<u8>,
    /// `Some` when username and password authentication ran.
    pub user: Option<String>,
    pub pass: Option<String>,
    /// The address type of the request.
    pub atyp: u8,
    /// The host as sent: the name for type 3, the IP text otherwise.
    pub host: String,
    pub port: u16,
}

/// What the proxy does after a CONNECT.
#[derive(Clone, Copy, Debug)]
pub enum Mode {
    /// Select username and password, then forward to 127.0.0.1:port.
    Forward(u16),
    /// Select only "no authentication", then forward to 127.0.0.1:port.
    NoAuthOnly(u16),
    /// Select username and password, then answer with this reply code.
    Reply(u8),
}

pub struct FakeTor {
    pub port: u16,
    seen: Arc<Mutex<Vec<Connect>>>,
    stop: Arc<AtomicBool>,
}

impl FakeTor {
    pub fn start(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let seen = Arc::clone(&seen);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let seen = Arc::clone(&seen);
                    std::thread::spawn(move || {
                        let _ = serve(stream, mode, &seen);
                    });
                }
            });
        }
        Self { port, seen, stop }
    }

    /// The `--tor-proxy` value for this proxy.
    pub fn arg(&self) -> String {
        format!("socks5h://127.0.0.1:{}", self.port)
    }

    /// Every CONNECT so far, in arrival order.
    pub fn seen(&self) -> Vec<Connect> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeTor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn read_n(s: &mut TcpStream, n: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

fn serve(mut s: TcpStream, mode: Mode, seen: &Mutex<Vec<Connect>>) -> std::io::Result<()> {
    let head = read_n(&mut s, 2)?;
    assert_eq!(head[0], 5, "SOCKS version");
    let methods = read_n(&mut s, usize::from(head[1]))?;
    let no_auth_only = matches!(mode, Mode::NoAuthOnly(_));
    let (mut user, mut pass) = (None, None);
    if no_auth_only {
        s.write_all(&[5, if methods.contains(&0) { 0 } else { 0xff }])?;
    } else if methods.contains(&2) {
        s.write_all(&[5, 2])?;
        let v = read_n(&mut s, 2)?;
        assert_eq!(v[0], 1, "RFC 1929 version");
        let u = read_n(&mut s, usize::from(v[1]))?;
        let plen = read_n(&mut s, 1)?;
        let p = read_n(&mut s, usize::from(plen[0]))?;
        user = Some(String::from_utf8(u).unwrap());
        pass = Some(String::from_utf8(p).unwrap());
        s.write_all(&[1, 0])?;
    } else {
        s.write_all(&[5, 0xff])?;
        return Ok(());
    }
    let req = read_n(&mut s, 4)?;
    assert_eq!(&req[..3], &[5, 1, 0], "CONNECT");
    let host = match req[3] {
        3 => {
            let len = read_n(&mut s, 1)?;
            String::from_utf8(read_n(&mut s, usize::from(len[0]))?).unwrap()
        }
        1 => {
            let ip = read_n(&mut s, 4)?;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        4 => format!("{:?}", read_n(&mut s, 16)?),
        other => panic!("address type {other}"),
    };
    let port = read_n(&mut s, 2)?;
    seen.lock().unwrap().push(Connect {
        methods,
        user,
        pass,
        atyp: req[3],
        host,
        port: u16::from_be_bytes([port[0], port[1]]),
    });
    let target = match mode {
        Mode::Forward(p) | Mode::NoAuthOnly(p) => p,
        Mode::Reply(code) => {
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Ok(());
        }
    };
    let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target)) else {
        s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    };
    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
    let mut client_read = s.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut upstream, &mut s);
    let _ = s.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}
