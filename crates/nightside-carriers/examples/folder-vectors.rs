// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Writes test-vectors/v1/folder/ (spec/carriers/folder.md, "Test vectors")
//! from tests/support/folder.rs.
//!
//! Usage: cargo run -p nightside-carriers --example folder-vectors --features folder,drop
//!
//! Everything is built from files already under test-vectors/v1/sealed/,
//! signed/ and armor/, so running it twice writes identical files. Files in
//! folder/ that are not part of the vector set are removed.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[path = "../tests/support/folder.rs"]
mod support;

fn existing(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read folder/ entry");
        let name = entry.file_name().into_string().expect("UTF-8 file name");
        if entry.file_type().expect("file type").is_dir() {
            existing(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn main() {
    let dir = support::folder_dir();
    let files = support::all_files();
    let wanted: BTreeSet<String> = files.iter().map(|(name, _)| name.clone()).collect();
    let mut on_disk = BTreeSet::new();
    existing(&dir, "", &mut on_disk);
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
    println!(
        "folder vectors: wrote {} files, {} bytes",
        files.len(),
        total
    );
}
