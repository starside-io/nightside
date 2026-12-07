// SPDX-License-Identifier: Apache-2.0 OR MIT
//! OS entropy through `getrandom`.
//!
//! Each operation that needs randomness reads exactly what it needs: 32
//! bytes per [`Entropy`] handed to the core (spec/sealing.md S10), and the
//! length of a new kid. A failed read is an error, never a fallback.

use nightside_core::Entropy;
use zeroize::Zeroizing;

use crate::error::CliError;

/// Fills `buf` from the operating system's random number generator.
fn fill(buf: &mut [u8]) -> Result<(), CliError> {
    getrandom::fill(buf).map_err(|e| CliError::failure(format!("cannot read OS randomness: {e}")))
}

/// 32 fresh bytes of OS randomness for one core operation.
pub(crate) fn entropy() -> Result<Entropy, CliError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    fill(bytes.as_mut())?;
    Ok(Entropy::new(*bytes))
}

/// `N` fresh bytes of OS randomness that are not secret (a kid).
pub(crate) fn public_bytes<const N: usize>() -> Result<[u8; N], CliError> {
    let mut bytes = [0u8; N];
    fill(&mut bytes)?;
    Ok(bytes)
}
