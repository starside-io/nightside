// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Writes test-vectors/v1/receipt/ and test-vectors/v1/reply/ from
//! tests/support/receipt.rs.
//!
//! Usage: cargo run -p nightside-core --example receipt-vectors --features seal,open,receipt,hazmat
//!
//! Every input is fixed, so running it twice writes identical files.
//! Files in either directory that are not part of the vector set are
//! removed.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "../tests/support/receipt.rs"]
mod receipt;

fn existing(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read entry");
        let name = entry.file_name().into_string().expect("UTF-8 file name");
        if entry.file_type().expect("file type").is_dir() {
            existing(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn write_dir(dir: &Path, files: &[(String, Vec<u8>)]) {
    let wanted: BTreeSet<String> = files.iter().map(|(name, _)| name.clone()).collect();
    let mut on_disk = BTreeSet::new();
    existing(dir, "", &mut on_disk);
    for stale in on_disk.difference(&wanted) {
        fs::remove_file(dir.join(stale)).expect("remove stale file");
        println!("removed {stale}");
    }
    let mut total = 0;
    for (name, bytes) in files {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
        fs::write(path, bytes).expect("write vector");
        total += bytes.len();
    }
    println!(
        "{}: wrote {} files, {} bytes",
        dir.display(),
        files.len(),
        total
    );
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1");
    write_dir(&root.join("receipt"), &receipt::receipt_files());
    write_dir(&root.join("reply"), &receipt::reply_files());
}
