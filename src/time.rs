//! Wall-clock time for capture timestamps.
//!
//! Everything here is in the system's local zone, like a log file. Both
//! renderings are derived from one reading of the clock ([`now`]) so they
//! always agree:
//!
//! - [`rfc3339_millis`]: RFC 3339 with exactly three fractional digits, in
//!   the local offset (`Z` when that offset is zero). This is the
//!   `timestamp` of every saved-session record (see `docs/session-format.md`)
//!   and the capture time the TUI keeps for each event.
//! - [`display_time`]: `HH:MM:SS.mmm`, the prefix of every log line.
//!
//! [`parse_rfc3339`] is the reader-side counterpart: it accepts what
//! [`rfc3339_millis`] writes and rejects anything without a date or offset.

use jiff::Timestamp;
use jiff::ZonedDateTime;
use jiff::fmt::temporal::DateTimePrinter;

/// Temporal (RFC 3339 / ISO 8601) printer with the fraction fixed at three
/// digits, so `.500` never collapses to `.5` and never grows to `.500000`.
const MILLIS: DateTimePrinter = DateTimePrinter::new().precision(Some(3));

/// Current wall-clock time in the system's local zone.
pub fn now() -> ZonedDateTime {
    ZonedDateTime::now()
}

/// `HH:MM:SS.mmm` in local time, for log line prefixes.
pub fn display_time(at: &ZonedDateTime) -> String {
    MILLIS.time_to_string(&at.time())
}

/// RFC 3339 with millisecond precision, in `at`'s UTC offset.
///
/// A zero offset is written `Z` and any other as `+HH:MM`/`-HH:MM`; the
/// offset of the *instant* is used, so a zone observing DST changes its
/// offset at the transition. No zone name is emitted: jiff's own `Display`
/// appends an RFC 9557 `[Region/City]` annotation, which is not plain
/// RFC 3339 and so is left out here.
pub fn rfc3339_millis(at: &ZonedDateTime) -> String {
    let ts = at.timestamp();
    if at.offset().is_zero() {
        MILLIS.timestamp_to_string(&ts)
    } else {
        MILLIS.timestamp_with_offset_to_string(&ts, at.offset())
    }
}

/// Parse an RFC 3339 timestamp. A UTC offset (or `Z`) is required; a
/// trailing RFC 9557 `[zone]` annotation is tolerated but ignored.
pub fn parse_rfc3339(s: &str) -> Result<Timestamp, jiff::Error> {
    s.parse()
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::tz::{Offset, TimeZone};

    fn at(ts: &str, offset_seconds: i32) -> ZonedDateTime {
        ts.parse::<Timestamp>()
            .unwrap()
            .to_zoned_datetime(TimeZone::fixed(
                Offset::from_seconds(offset_seconds).unwrap(),
            ))
    }

    #[test]
    fn rfc3339_uses_z_only_for_zero_offset() {
        let cases = [
            ("2026-07-17T12:34:56Z", 0, "2026-07-17T12:34:56.000Z"),
            ("2026-07-17T12:34:56.789Z", 0, "2026-07-17T12:34:56.789Z"),
            (
                "2026-07-17T11:34:56.789Z",
                3600,
                "2026-07-17T12:34:56.789+01:00",
            ),
            (
                "2026-07-17T17:34:56.789Z",
                -5 * 3600,
                "2026-07-17T12:34:56.789-05:00",
            ),
            (
                "2026-07-17T07:04:56.789Z",
                5 * 3600 + 1800,
                "2026-07-17T12:34:56.789+05:30",
            ),
            (
                "2026-07-16T22:34:56.789Z",
                14 * 3600,
                "2026-07-17T12:34:56.789+14:00",
            ),
        ];
        for (ts, offset, want) in cases {
            assert_eq!(rfc3339_millis(&at(ts, offset)), want, "offset {offset}s");
        }
    }

    #[test]
    fn fraction_is_exactly_milliseconds() {
        // Truncated, never rounded up into the next second.
        let precise = at("2026-07-17T12:34:56.123999999Z", 3600);
        assert_eq!(rfc3339_millis(&precise), "2026-07-17T13:34:56.123+01:00");
        assert_eq!(display_time(&precise), "13:34:56.123");
        // Zero fraction still prints three digits.
        let whole = at("2026-07-17T12:34:56Z", 0);
        assert_eq!(display_time(&whole), "12:34:56.000");
    }

    #[test]
    fn display_time_is_local_wall_clock() {
        assert_eq!(
            display_time(&at("2026-07-17T23:59:59.5Z", 3600)),
            "00:59:59.500"
        );
    }

    #[test]
    fn written_timestamps_round_trip() {
        let now = now();
        let parsed = parse_rfc3339(&rfc3339_millis(&now)).unwrap();
        assert_eq!(parsed.as_millisecond(), now.timestamp().as_millisecond());
        assert_eq!(
            parsed.to_zoned_datetime(now.time_zone().clone()).offset(),
            now.offset()
        );
        assert_eq!(display_time(&now).len(), 12);
    }

    #[test]
    fn parse_requires_date_and_offset() {
        for s in [
            "2026-07-17T12:34:56.789+01:00",
            "2026-07-17T12:34:56.789Z",
            "2026-07-17T12:34:56.789+00:00",
            "2026-07-17T12:34:56.789+01:00[Europe/Paris]",
        ] {
            assert!(parse_rfc3339(s).is_ok(), "{s:?}");
        }
        for s in ["now", "12:34", "2026-07-17", "2026-07-17T12:34:56.789", ""] {
            assert!(parse_rfc3339(s).is_err(), "{s:?}");
        }
    }
}
