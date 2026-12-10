// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What the sender, owner and receipt builds share: a verified descriptor
//! and a suite by name.

use alloc::format;

use nightside_core::{Descriptor, RESERVED_SUITE_NAMES, SuiteId};

use crate::error::{Code, Error};

/// Decodes a descriptor and verifies both owner signatures.
pub fn verified(bytes: &[u8]) -> Result<Descriptor, Error> {
    let descriptor = Descriptor::decode(bytes).map_err(Error::core(Code::DescriptorInvalid))?;
    descriptor
        .verify()
        .map_err(Error::core(Code::DescriptorInvalid))?;
    Ok(descriptor)
}

/// A suite by name. The reserved suites have names but no code.
pub fn parse_suite(name: &str) -> Result<SuiteId, Error> {
    if RESERVED_SUITE_NAMES.contains(&name) {
        return Err(Error::Rule(
            Code::SuiteRefused,
            format!("suite {name} is reserved and not supported"),
        ));
    }
    SuiteId::ALL
        .iter()
        .copied()
        .find(|s| s.name() == name)
        .ok_or_else(|| Error::Rule(Code::SuiteRefused, format!("unknown suite '{name}'")))
}
