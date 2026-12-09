// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Writes test-vectors/v1/armor/ from tests/support/vectors.rs.
//!
//! Usage: cargo run -p nightside-armor --example armor-vectors
//!
//! The inputs are built from the existing envelopes in sealed/ and
//! http/envelopes/, which are only read, so running it twice writes
//! identical files. Files in armor/ that are not part of the vector set
//! are removed.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[path = "../tests/support/vectors.rs"]
mod vectors;

fn existing(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read armor/ entry");
        let name = entry.file_name().into_string().expect("UTF-8 file name");
        if entry.file_type().expect("file type").is_dir() {
            existing(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn main() {
    let v1 = vectors::v1();
    let files = vectors::files(&vectors::all());
    let wanted: BTreeSet<String> = files.iter().map(|(name, _)| name.clone()).collect();
    let mut on_disk = BTreeSet::new();
    existing(&v1.join("armor"), "armor/", &mut on_disk);
    for stale in on_disk.difference(&wanted) {
        fs::remove_file(v1.join(stale)).expect("remove stale file");
        println!("removed {stale}");
    }
    let mut total = 0;
    for (name, bytes) in &files {
        let path = v1.join(name);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create directory");
        fs::write(path, bytes).expect("write vector");
        total += bytes.len();
    }
    println!("wrote {} files, {} bytes", files.len(), total);
}
