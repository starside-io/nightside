// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The fingerprint checks of spec/discovery.md D2, D3 and D6.
//!
//! The caller verifies the descriptor (strict decode, both owner
//! signatures) and computes its fingerprint with `nightside-core`
//! (`Descriptor::verify` and `Descriptor::fingerprint`, features `seal` or
//! `open`), then passes the fingerprint here. Sealing nothing until these
//! checks pass is the caller's duty.

use nightside_core::Fingerprint;

use crate::address::KeyAddress;
use crate::error::Error;
use crate::record::Record;

/// D3 step 4 (decision 6): when the user also gave a fingerprint, the
/// record's `k` must equal it, checked before anything else is fetched.
/// `None` (no fingerprint given) passes.
///
/// # Errors
///
/// [`Error::PinMismatch`] with both values: the client stops, sends
/// nothing, and shows both, since it cannot tell which source is wrong.
pub fn check_pin(record: &Record, pin: Option<&Fingerprint>) -> Result<(), Error> {
    match pin {
        Some(pin) if *pin != record.fingerprint => Err(Error::PinMismatch {
            record: record.fingerprint,
            pin: *pin,
        }),
        _ => Ok(()),
    }
}

/// D3 step 3: the verified descriptor's fingerprint must be exactly the
/// record's `k`.
///
/// # Errors
///
/// [`Error::FingerprintMismatch`] otherwise: refuse the descriptor and
/// seal nothing.
pub fn check_record_descriptor(record: &Record, descriptor: &Fingerprint) -> Result<(), Error> {
    check_fingerprint(&record.fingerprint, descriptor)
}

/// D2: the verified descriptor's fingerprint must be exactly the key
/// address's.
///
/// # Errors
///
/// [`Error::FingerprintMismatch`] otherwise: refuse the descriptor and
/// seal nothing.
pub fn check_key_address_descriptor(
    address: &KeyAddress,
    descriptor: &Fingerprint,
) -> Result<(), Error> {
    check_fingerprint(&address.fingerprint, descriptor)
}

/// The one comparison every check makes.
fn check_fingerprint(pinned: &Fingerprint, descriptor: &Fingerprint) -> Result<(), Error> {
    if pinned == descriptor {
        Ok(())
    } else {
        Err(Error::FingerprintMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(fp: Fingerprint) -> Record {
        Record {
            fingerprint: fp,
            d: None,
            o: None,
        }
    }

    #[test]
    fn checks() {
        let a = Fingerprint([1; 32]);
        let b = Fingerprint([2; 32]);
        let r = record(a);
        assert_eq!(check_pin(&r, None), Ok(()));
        assert_eq!(check_pin(&r, Some(&a)), Ok(()));
        assert_eq!(
            check_pin(&r, Some(&b)),
            Err(Error::PinMismatch { record: a, pin: b })
        );
        assert_eq!(check_record_descriptor(&r, &a), Ok(()));
        assert_eq!(
            check_record_descriptor(&r, &b),
            Err(Error::FingerprintMismatch)
        );
        let key = KeyAddress {
            fingerprint: a,
            host: "drop.example.com".into(),
        };
        assert_eq!(check_key_address_descriptor(&key, &a), Ok(()));
        assert_eq!(
            check_key_address_descriptor(&key, &b),
            Err(Error::FingerprintMismatch)
        );
    }
}
