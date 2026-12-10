// SPDX-License-Identifier: Apache-2.0 OR MIT
//! F3 on a real directory: a message written twice is one file, a target
//! that appears during the write wins, and a failed write leaves nothing.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

use nightside_core::EnvelopeId;

use super::send::{Written, write_message};
use crate::error::CliError;

/// A fresh directory under target/tmp, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp")
            .join(format!("nightside-folder-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const ID: EnvelopeId = EnvelopeId([0x42; 32]);

fn fill(bytes: &'static [u8]) -> impl FnOnce(&Path) -> Result<(), CliError> {
    move |tmp| {
        assert!(tmp.file_name().unwrap().to_str().unwrap().ends_with(".tmp"));
        fs::write(tmp, bytes).map_err(|e| CliError::failure(e.to_string()))
    }
}

#[test]
fn a_second_write_leaves_one_file() {
    let dir = Dir::new("twice");
    let name = format!("{}.nightside", ID.to_base32());
    let (first, path) = write_message(&dir.0, &ID, fill(b"first")).unwrap();
    assert_eq!(first, Written::New);
    assert_eq!(path, dir.0.join(&name));
    let (second, _) = write_message(&dir.0, &ID, |_| panic!("nothing is written")).unwrap();
    assert_eq!(second, Written::AlreadyThere);
    assert_eq!(dir.names(), vec![name.clone()]);
    assert_eq!(fs::read(dir.0.join(&name)).unwrap(), b"first");
}

#[test]
fn a_target_that_appears_during_the_write_wins() {
    let dir = Dir::new("race");
    let name = format!("{}.nightside", ID.to_base32());
    let target = dir.0.join(&name);
    let (written, _) = write_message(&dir.0, &ID, |tmp| {
        fs::write(tmp, b"mine").unwrap();
        // Another sender's copy of the same message gets there first.
        fs::write(&target, b"theirs").unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(written, Written::AlreadyThere);
    assert_eq!(dir.names(), vec![name]);
    assert_eq!(fs::read(&target).unwrap(), b"theirs");
}

#[test]
fn a_failed_write_leaves_nothing() {
    let dir = Dir::new("fail");
    let err = write_message(&dir.0, &ID, |tmp| {
        fs::write(tmp, b"half").unwrap();
        Err(CliError::failure("sealing failed"))
    })
    .unwrap_err();
    assert_eq!(err.message(), "sealing failed");
    assert!(dir.names().is_empty());
}
