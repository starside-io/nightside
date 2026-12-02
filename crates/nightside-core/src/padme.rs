// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Padme, the padding length function of spec/sealing.md S6 and S11.
//!
//! Pure integer arithmetic. It needs no feature and no dependency.

use crate::error::Error;

/// The padded size of a part whose plaintext is `len` bytes long
/// (spec/sealing.md S6, with S11 for `len` below 2).
///
/// This is Algorithm 1 of the PURBs paper (Nikitin et al., PoPETs 2019),
/// in integer form, where `floor(log2(x))` is the bit length of `x` minus
/// one:
///
/// ```text
/// E  = floor(log2(L))
/// S  = floor(log2(E)) + 1
/// z  = E - S
/// m  = (1 << z) - 1
/// L' = (L + m) & !m
/// ```
///
/// `padme(0) = 0` and `padme(1) = 1` (S11, a Nightside definition: the
/// paper leaves both undefined).
///
/// # Errors
///
/// [`Error::OutOfRange`] when rounding up would exceed `u64::MAX`. That
/// happens exactly for `len` above `2^64 - 2^57` (the largest padded size
/// a `u64` holds, which is its own Padme) and never for a length a real
/// part can have. The function never overflows and never panics.
pub const fn padme(len: u64) -> Result<u64, Error> {
    if len < 2 {
        // S11: the identity, which is what the formula gives with z = 0.
        return Ok(len);
    }
    // len >= 2, so e is 1 to 63.
    let e = u64::BITS - 1 - len.leading_zeros();
    // The bit length of e: 1 to 6.
    let s = u32::BITS - e.leading_zeros();
    // The bit length of e is never more than e when e >= 1, so z >= 0
    // (spec/sealing.md S6: "For every L >= 2, z >= 0"). z is at most 57.
    let z = e.saturating_sub(s);
    let mask = (1u64 << z) - 1;
    match len.checked_add(mask) {
        Some(sum) => Ok(sum & !mask),
        None => Err(Error::OutOfRange),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked table of spec/sealing.md S6, every row.
    #[test]
    fn spec_table() {
        let rows: [(u64, u64); 13] = [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, 3),
            (8, 8),
            (9, 10),
            (40, 40),
            (1_000, 1_024),
            (2_048, 2_048),
            (1_048_576, 1_048_576),
            (1_048_577, 1_081_344),
            (3_565_158, 3_604_480),
            (1 << 30, 1 << 30),
        ];
        for (len, padded) in rows {
            assert_eq!(padme(len), Ok(padded), "Padme({len})");
        }
    }

    /// Bit length minus one, written independently of `padme`.
    fn floor_log2(x: u64) -> u32 {
        let mut e = 0;
        let mut v = x;
        while v > 1 {
            v >>= 1;
            e += 1;
        }
        e
    }

    /// The lengths every sweep checks: all of 0 to 70,000, then every power
    /// of two from 2^17 to 2^63 with its neighbours and a few values in
    /// between.
    fn sweep() -> impl Iterator<Item = u64> {
        let dense = 0u64..=70_000;
        let sparse = (17..64).flat_map(|k| {
            let p = 1u64 << k;
            [p - 1, p, p + 1, p + p / 3, p + p / 2 + 7, p + (p - 1) / 2]
        });
        dense.chain(sparse)
    }

    #[test]
    fn never_shrinks_and_is_idempotent() {
        for len in sweep() {
            let Ok(padded) = padme(len) else {
                panic!("Padme({len}) failed");
            };
            assert!(padded >= len, "Padme({len}) = {padded}");
            assert_eq!(padme(padded), Ok(padded), "Padme(Padme({len}))");
        }
    }

    /// Overhead bounds.
    ///
    /// 1. Exact, from the algorithm: Padme(L) - L <= 2^z - 1, with
    ///    z = E - S, because only the low z bits are rounded up.
    /// 2. The paper's bound, as spec/sealing.md S6 quotes it ("The paper
    ///    bounds the overhead at 12%"; PURBs paper, section 4.4):
    ///    100 * (Padme(L) - L) <= 12 * L for every L.
    ///
    /// Bound 2 follows from bound 1: overhead / L < 2^z / 2^E = 2^-S. For
    /// S >= 4 that is below 6.25%, and the S = 2 and S = 3 rows (E = 2 to
    /// 7) peak at L = 2^7 + 1, (2^4 - 1) / (2^7 + 1) = 11.63%. The test also
    /// checks that this peak is the largest ratio in the sweep.
    #[test]
    fn overhead_bounds() {
        let mut worst = (0u64, 1u64); // (overhead, len)
        for len in sweep().filter(|&l| l >= 2) {
            let Ok(padded) = padme(len) else {
                panic!("Padme({len}) failed");
            };
            let overhead = padded - len;
            let e = floor_log2(len);
            let s = floor_log2(u64::from(e)) + 1;
            let z = e - s;
            assert!(
                overhead < (1u64 << z),
                "Padme({len}) rounds more than z bits"
            );
            assert_eq!(padded & ((1u64 << z) - 1), 0, "low z bits of Padme({len})");
            assert!(
                u128::from(overhead) * 100 <= u128::from(len) * 12,
                "Padme({len}) overhead above 12%"
            );
            if u128::from(overhead) * u128::from(worst.1) > u128::from(worst.0) * u128::from(len) {
                worst = (overhead, len);
            }
        }
        assert_eq!(worst, (15, 129));
    }

    #[test]
    fn at_and_near_u64_max() {
        // E = 63, S = 6, z = 57: the largest result is 2^64 - 2^57.
        let largest = u64::MAX - ((1u64 << 57) - 1);
        assert_eq!(largest, (u64::MAX >> 57) << 57);
        assert_eq!(padme(largest), Ok(largest));
        assert_eq!(padme(largest - 1), Ok(largest));
        assert_eq!(padme(largest - (1u64 << 57) + 1), Ok(largest));
        assert_eq!(padme(largest + 1), Err(Error::OutOfRange));
        assert_eq!(padme(u64::MAX - 1), Err(Error::OutOfRange));
        assert_eq!(padme(u64::MAX), Err(Error::OutOfRange));
        assert_eq!(padme(1u64 << 63), Ok(1u64 << 63));
        assert_eq!(padme((1u64 << 63) + 1), Ok((1u64 << 63) + (1u64 << 57)));
        assert_eq!(padme((1u64 << 63) - 1), Ok(1u64 << 63));
    }
}
