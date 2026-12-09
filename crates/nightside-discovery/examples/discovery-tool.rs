// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A command line wrapper around this crate, for the conformance suite's
//! Rust adapter (conformance/adapters/rust.mjs) until the `nightside` CLI
//! resolves addresses itself. Not a user tool.
//!
//! ```text
//! discovery-tool address FILE           classify and parse the address in FILE (D1 to D4)
//! discovery-tool records FILE           select and parse a TXT record set (D3)
//! discovery-tool query NAME             the DNS over HTTPS query, in hex (D5)
//! discovery-tool response FILE NAME     read a DNS response to that query (D5, D6)
//! ```
//!
//! FILE for `records` holds one line per TXT record, each the record's
//! character-strings in lowercase hex separated by single spaces; an
//! empty file is an empty record set.
//!
//! Results are `name value` lines on stdout (`-` for an absent value).
//! Exit 0 on success. Exit 1 when the input is refused, with one line on
//! stderr that starts with the error name (`InvalidHost`, `NoRecord`,
//! `Rcode(5)`, ...). Exit 2 on a usage error.

use std::fmt::Write as _;
use std::process::ExitCode;

use nightside_discovery::{
    Address, Error, decode_response, encode_query, parse_address, select_record,
};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: discovery-tool address FILE | records FILE | query NAME | response FILE NAME"
    );
    ExitCode::from(2)
}

fn refused(e: Error) -> ExitCode {
    eprintln!("{e:?}: {e}");
    ExitCode::from(1)
}

fn run(args: &[&str]) -> Result<String, ExitCode> {
    let read = |path: &str| {
        std::fs::read(path).map_err(|e| {
            eprintln!("cannot read {path}: {e}");
            ExitCode::from(2)
        })
    };
    match *args {
        ["address", path] => {
            let text = String::from_utf8(read(path)?).map_err(|_| usage())?;
            Ok(match parse_address(&text).map_err(refused)? {
                Address::DropUrl(url) => format!("kind drop-url\nurl {url}\n"),
                Address::Key(k) => format!(
                    "kind key\ncanonical {k}\nfingerprint {}\nhost {}\ndescriptor_url {}\n",
                    k.fingerprint.to_base32(),
                    k.host,
                    k.descriptor_url()
                ),
                Address::Name(n) => {
                    format!(
                        "kind name\ncanonical {n}\nrecord_name {}\n",
                        n.record_name()
                    )
                }
            })
        }
        ["records", path] => {
            let text = String::from_utf8(read(path)?).map_err(|_| usage())?;
            let mut records = Vec::new();
            for line in text.lines() {
                let strings: Option<Vec<Vec<u8>>> = line.split(' ').map(unhex).collect();
                records.push(strings.ok_or_else(usage)?);
            }
            let record = select_record(&records).map_err(refused)?;
            let origin = |s: &Option<nightside_discovery::DescriptorSource>| {
                s.as_ref().map_or("-".to_string(), |s| s.origin.clone())
            };
            Ok(format!(
                "k {}\nd_origin {}\no_origin {}\n",
                record.fingerprint.to_base32(),
                origin(&record.d),
                origin(&record.o)
            ))
        }
        ["query", name] => Ok(format!(
            "query {}\n",
            hex(&encode_query(name).map_err(refused)?)
        )),
        ["response", path, name] => {
            let answer = decode_response(&read(path)?, name).map_err(refused)?;
            let records: Vec<String> = answer
                .records
                .iter()
                .map(|r| r.iter().map(|s| hex(s)).collect::<Vec<_>>().join(","))
                .collect();
            Ok(format!(
                "records {}\nauthenticated {}\nttl {}\n",
                if records.is_empty() {
                    "-".to_string()
                } else {
                    records.join(";")
                },
                answer.authenticated,
                answer.ttl.map_or("-".to_string(), |t| t.to_string())
            ))
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}
