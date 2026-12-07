// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Writes test-vectors/v1/signed/ from tests/support/signed.rs.
//!
//! Usage: cargo run -p nightside-core --example signed-vectors --features open
//!
//! The vectors are signed by this implementation with fixed seeds, so
//! running it twice writes identical files. Files in signed/ that are not
//! part of the vector set are removed.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "../tests/support/signed.rs"]
mod signed;

fn existing(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read signed/ entry");
        let name = entry.file_name().into_string().expect("UTF-8 file name");
        if entry.file_type().expect("file type").is_dir() {
            existing(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1/signed");
    fs::create_dir_all(dir.join("invalid")).expect("create signed/invalid");
    let files = signed::all_files();
    let wanted: BTreeSet<String> = files.iter().map(|(name, _)| name.clone()).collect();
    let mut on_disk = BTreeSet::new();
    existing(&dir, "", &mut on_disk);
    for stale in on_disk.difference(&wanted) {
        fs::remove_file(dir.join(stale)).expect("remove stale file");
        println!("removed {stale}");
    }
    let mut total = 0;
    for (name, bytes) in &files {
        fs::write(dir.join(name), bytes).expect("write vector");
        total += bytes.len();
    }
    println!("wrote {} files, {} bytes", files.len(), total);
}
