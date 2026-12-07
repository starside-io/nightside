// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `Date` field value (RFC 9110 section 5.6.7, IMF-fixdate) for a
//! time the caller passes in.

use alloc::string::String;
use core::fmt::Write as _;

const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `now`, Unix time in seconds, as an IMF-fixdate such as
/// `Mon, 07 Dec 2026 10:00:42 GMT`.
pub(crate) fn http_date(now: u64) -> String {
    let days = now / 86_400;
    let secs = now % 86_400;
    // 1970-01-01 was a Thursday.
    let weekday = DAYS
        .get(((days + 4) % 7) as usize)
        .copied()
        .unwrap_or("Thu");
    // Civil date from days since 1970-01-01, proleptic Gregorian (the
    // days_from_civil inverse of H. Hinnant's chrono algorithms), with
    // unsigned arithmetic since every input here is after 1970.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let month_name = MONTHS.get((month - 1) as usize).copied().unwrap_or("Jan");
    let mut out = String::with_capacity(29);
    let _ = write!(
        out,
        "{weekday}, {day:02} {month_name} {year:04} {:02}:{:02}:{:02} GMT",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        // RFC 9110 section 5.6.7's example.
        assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        // The H7 example time.
        assert_eq!(http_date(1_796_637_642), "Mon, 07 Dec 2026 10:00:42 GMT");
        assert_eq!(http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(http_date(4_107_542_399), "Sun, 28 Feb 2100 23:59:59 GMT");
        assert_eq!(http_date(4_133_980_799), "Fri, 31 Dec 2100 23:59:59 GMT");
    }
}
