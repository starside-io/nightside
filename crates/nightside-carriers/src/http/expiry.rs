// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Profiles, expiry and archive on a 0.1 drop (spec/carriers/http.md,
//! H11).

use nightside_core::{ProfileId, Profiles};

/// `HOUR`: the granularity of every time a drop keeps, in seconds.
pub const HOUR: u64 = 3_600;

/// The profiles a 0.1 drop commits, when the descriptor offers them
/// (decision 18). It refuses `secret`, `report`, `hook` and `agent`.
pub const TAKEN_PROFILES: [ProfileId; 3] = [ProfileId::Tip, ProfileId::Contact, ProfileId::File];

/// Whether a 0.1 drop takes messages of `profile`.
pub fn is_taken(profile: ProfileId) -> bool {
    TAKEN_PROFILES.contains(&profile)
}

/// The default ttl of a profile a 0.1 drop takes, in seconds: the "Keeps
/// for" column of the profile table in spec/nightside.md. `None` for a
/// profile a 0.1 drop refuses.
pub const fn default_ttl(profile: ProfileId) -> Option<u64> {
    match profile {
        ProfileId::Tip => Some(7_776_000),
        ProfileId::Contact => Some(2_592_000),
        ProfileId::File => Some(604_800),
        _ => None,
    }
}

/// The ttl of a message of `profile`: the profile's `ttl` in the
/// descriptor's `profiles` if present, else [`default_ttl`]. `None` if
/// the descriptor does not offer the profile or a 0.1 drop does not take
/// it.
pub fn ttl(profiles: &Profiles, profile: ProfileId) -> Option<u64> {
    let rules = profiles.get(profile)?;
    let default = default_ttl(profile)?;
    Some(rules.ttl.unwrap_or(default))
}

/// Whether an ack of a message of `profile` leaves it in place: the
/// descriptor's `profiles` entry has `archive: true` (decision 16).
pub fn archives(profiles: &Profiles, profile: ProfileId) -> bool {
    profiles.get(profile).is_some_and(|rules| rules.archive)
}

/// The commit hour: `now` rounded down to a multiple of [`HOUR`]. It is
/// the inbox entry's `time` and the only time a drop keeps (H14).
pub const fn commit_hour(now: u64) -> u64 {
    now - now % HOUR
}

/// When a message committed in `hour` with `ttl` expires:
/// `hour + 3,600 + ttl` (decision 17). From that second on, it is absent.
/// Saturates at `u64::MAX` for a ttl too large to add.
pub const fn expires_at(hour: u64, ttl: u64) -> u64 {
    hour.saturating_add(HOUR).saturating_add(ttl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nightside_core::ProfileRules;

    #[test]
    fn ttl_lookup() {
        let profiles: Profiles = [
            (
                ProfileId::Tip,
                ProfileRules {
                    ttl: None,
                    archive: true,
                },
            ),
            (
                ProfileId::Contact,
                ProfileRules {
                    ttl: Some(60),
                    archive: false,
                },
            ),
            (ProfileId::File, ProfileRules::default()),
            (ProfileId::Secret, ProfileRules::default()),
        ]
        .into_iter()
        .collect();
        assert_eq!(ttl(&profiles, ProfileId::Tip), Some(7_776_000));
        assert_eq!(ttl(&profiles, ProfileId::Contact), Some(60));
        assert_eq!(ttl(&profiles, ProfileId::File), Some(604_800));
        assert_eq!(ttl(&profiles, ProfileId::Secret), None);
        assert_eq!(ttl(&profiles, ProfileId::Hook), None);
        assert!(archives(&profiles, ProfileId::Tip));
        assert!(!archives(&profiles, ProfileId::File));
        assert!(!archives(&profiles, ProfileId::Agent));
        assert!(is_taken(ProfileId::Contact));
        for p in [
            ProfileId::Secret,
            ProfileId::Report,
            ProfileId::Hook,
            ProfileId::Agent,
        ] {
            assert!(!is_taken(p));
            assert_eq!(default_ttl(p), None);
        }
    }

    #[test]
    fn hours_and_expiry() {
        // 2026-12-07T10:00:42Z, from the H7 example.
        assert_eq!(commit_hour(1_796_637_642), 1_796_637_600);
        assert_eq!(commit_hour(1_796_637_600), 1_796_637_600);
        assert_eq!(commit_hour(1_796_637_599), 1_796_634_000);
        assert_eq!(
            expires_at(1_796_637_600, 7_776_000),
            1_796_637_600 + 3_600 + 7_776_000
        );
        assert_eq!(expires_at(u64::MAX - 10, 5), u64::MAX);
    }
}
