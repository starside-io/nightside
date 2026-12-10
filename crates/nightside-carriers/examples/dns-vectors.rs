// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Writes test-vectors/v1/dns/ (spec/carriers/dns.md, "Test vectors")
//! from tests/support/dns.rs.
//!
//! Usage: cargo run -p nightside-carriers --example dns-vectors --features dns,drop,test-util
//!
//! With `--check`, writes nothing and exits with status 1 if any file on
//! disk differs from what it would write (the conformance suite runs it
//! so). Everything is built from files already under test-vectors/v1 and
//! from fixed byte patterns, so running it twice writes identical files.
//! Files in dns/ that are not part of the set are removed. Every answer of
//! a drop script is written by hand in the support file and checked
//! against the assembly and the H6 checks before anything is written.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[path = "../tests/support/dns.rs"]
mod support;

fn existing(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read dns/ entry");
        let name = entry.file_name().into_string().expect("UTF-8 file name");
        if entry.file_type().expect("file type").is_dir() {
            existing(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn main() {
    let check = std::env::args().skip(1).any(|a| a == "--check");
    let dir = support::dns_dir();
    let files = support::all_files();
    let wanted: BTreeSet<String> = files.iter().map(|(name, _)| name.clone()).collect();
    let mut on_disk = BTreeSet::new();
    existing(&dir, "", &mut on_disk);
    if check {
        let mut differ = Vec::new();
        for stale in on_disk.difference(&wanted) {
            differ.push(format!("{stale} is not part of the set"));
        }
        for (name, bytes) in &files {
            if fs::read(dir.join(name)).ok().as_deref() != Some(bytes.as_slice()) {
                differ.push(format!("{name} differs"));
            }
        }
        if differ.is_empty() {
            println!("dns vectors: {} files match", files.len());
            return;
        }
        for line in differ {
            eprintln!("dns vectors: {line}");
        }
        std::process::exit(1);
    }
    for stale in on_disk.difference(&wanted) {
        fs::remove_file(dir.join(stale)).expect("remove stale file");
        println!("removed {stale}");
    }
    let mut total = 0;
    for (name, bytes) in &files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create directory");
        }
        fs::write(path, bytes).expect("write vector");
        total += bytes.len();
    }
    println!("wrote {} files, {} bytes", files.len(), total);
}
