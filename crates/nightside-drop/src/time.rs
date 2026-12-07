// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The drop's clock, and the two time formats it writes: the HTTP `Date`
//! of the responses it builds itself, and the hour of a log line.

use std::time::{SystemTime, UNIX_EPOCH};

/// One hour, in seconds (spec/carriers/http.md, `HOUR`).
pub const HOUR: u64 = 3_600;

/// Where the drop reads the time from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    /// The system clock.
    System,
    /// A fixed time, Unix seconds. For tests only
    /// (`--insecure-test-clock`): the drop answers every request as if
    /// it were this second.
    Fixed(u64),
}

impl Clock {
    /// Unix time in seconds. A system clock before 1970 reads as 0.
    pub fn now(&self) -> u64 {
        match self {
            Self::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            Self::Fixed(t) => *t,
        }
    }
}

/// `t` rounded down to a multiple of [`HOUR`].
pub const fn hour_of(t: u64) -> u64 {
    t - t % HOUR
}

/// The civil date and time of Unix time `t`: year, month (1 to 12), day
/// (1 to 31), hour, minute, second, and the weekday (0 is Sunday).
fn civil(t: u64) -> (u64, u64, u64, u64, u64, u64, u64) {
    let days = t / 86_400;
    let rem = t % 86_400;
    // Howard Hinnant's civil_from_days, for days since 1970-01-01, which
    // are never negative here.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    // 1970-01-01 was a Thursday.
    let weekday = (days + 4) % 7;
    (
        year,
        month,
        day,
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60,
        weekday,
    )
}

/// The IMF-fixdate of RFC 9110, section 5.6.7: `Sun, 06 Nov 1994
/// 08:49:37 GMT`.
pub fn http_date(t: u64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day, h, m, s, weekday) = civil(t);
    let name = |list: &[&'static str], i: u64| -> &'static str {
        usize::try_from(i)
            .ok()
            .and_then(|i| list.get(i))
            .copied()
            .unwrap_or("")
    };
    format!(
        "{}, {day:02} {} {year:04} {h:02}:{m:02}:{s:02} GMT",
        name(&DAYS, weekday),
        name(&MONTHS, month.saturating_sub(1)),
    )
}

/// `t` in RFC 3339 form, `2026-12-07T10:00:00Z`.
pub fn rfc3339(t: u64) -> String {
    let (year, month, day, h, m, s, _) = civil(t);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(rfc3339(1_796_637_642), "2026-12-07T10:00:42Z");
        assert_eq!(rfc3339(hour_of(1_796_637_642)), "2026-12-07T10:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(Clock::Fixed(7).now(), 7);
        assert!(Clock::System.now() > 1_700_000_000);
    }
}
