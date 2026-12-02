//! Pure RFC 3339 timestamp parser and comparator (Sans-IO, WASM-safe).
//!
//! Used by AWS `Date*` condition operators (`aws:CurrentTime`), Azure exemption
//! `expiresOn` checks, and GCP `request.time < timestamp('...')` CEL conditions.
//! Every simulated clock value is injected through `ConformanceVector::now_utc`.

use std::cmp::Ordering;
use std::fmt;

/// An instant normalized to UTC: whole seconds since the Unix epoch plus nanoseconds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Instant {
    pub unix_seconds: i64,
    pub nanos: u32,
}

impl Ord for Instant {
    fn cmp(&self, other: &Self) -> Ordering {
        self.unix_seconds
            .cmp(&other.unix_seconds)
            .then(self.nanos.cmp(&other.nanos))
    }
}

impl PartialOrd for Instant {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.unix_seconds.div_euclid(86_400);
        let secs_of_day = self.unix_seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            secs_of_day / 3600,
            (secs_of_day / 60) % 60,
            secs_of_day % 60
        )
    }
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into a UTC `Instant`.
pub fn parse_rfc3339(raw: &str) -> Result<Instant, String> {
    let b = raw.trim().as_bytes();
    if b.len() < 20 {
        return Err(format!("invalid RFC 3339 timestamp `{raw}`: too short"));
    }
    let separators_ok = b[4] == b'-'
        && b[7] == b'-'
        && matches!(b[10], b'T' | b't' | b' ')
        && b[13] == b':'
        && b[16] == b':';
    if !separators_ok {
        return Err(format!(
            "invalid RFC 3339 timestamp `{raw}`: malformed separators"
        ));
    }
    let year = digits(&b[0..4], raw)?;
    let month = digits(&b[5..7], raw)?;
    let day = digits(&b[8..10], raw)?;
    let hour = digits(&b[11..13], raw)?;
    let minute = digits(&b[14..16], raw)?;
    let second = digits(&b[17..19], raw)?;
    validate_fields(year, month, day, hour, minute, second, raw)?;

    let (nanos, rest) = parse_fraction(&b[19..], raw)?;
    let offset_seconds = parse_offset(rest, raw)?;

    let days = days_from_civil(year, month, day);
    let local = days * 86_400 + hour * 3600 + minute * 60 + second;
    let instant = Instant {
        unix_seconds: local - offset_seconds,
        nanos,
    };
    assert!(
        instant.nanos < 1_000_000_000,
        "nanos are a sub-second fraction"
    );
    Ok(instant)
}

/// Parse either an RFC 3339 timestamp or an integer epoch-seconds value (AWS accepts both).
pub fn parse_aws_date(raw: &str) -> Result<Instant, String> {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|c| c.is_ascii_digit()) {
        let unix_seconds = trimmed
            .parse::<i64>()
            .map_err(|e| format!("invalid epoch seconds `{raw}`: {e}"))?;
        return Ok(Instant {
            unix_seconds,
            nanos: 0,
        });
    }
    parse_rfc3339(trimmed)
}

fn digits(bytes: &[u8], raw: &str) -> Result<i64, String> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(format!(
            "invalid RFC 3339 timestamp `{raw}`: expected digits"
        ));
    }
    let mut value: i64 = 0;
    for byte in bytes {
        value = value * 10 + i64::from(byte - b'0');
    }
    Ok(value)
}

fn validate_fields(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    raw: &str,
) -> Result<(), String> {
    if !(1..=12).contains(&month) {
        return Err(format!("invalid month in `{raw}`"));
    }
    if day < 1 || day > days_in_month(year, month) {
        return Err(format!("invalid day in `{raw}`"));
    }
    // RFC 3339 permits a leap second (`60`); we fold it into the following second.
    if hour > 23 || minute > 59 || second > 60 {
        return Err(format!("invalid time of day in `{raw}`"));
    }
    Ok(())
}

fn parse_fraction<'a>(b: &'a [u8], raw: &str) -> Result<(u32, &'a [u8]), String> {
    let Some((&b'.', rest)) = b.split_first() else {
        return Ok((0, b));
    };
    let count = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    if count == 0 {
        return Err(format!("invalid fractional seconds in `{raw}`"));
    }
    let mut nanos: u32 = 0;
    for (index, byte) in rest[..count].iter().enumerate() {
        if index < 9 {
            nanos = nanos * 10 + u32::from(byte - b'0');
        }
    }
    for _ in count..9 {
        nanos *= 10;
    }
    Ok((nanos, &rest[count..]))
}

fn parse_offset(b: &[u8], raw: &str) -> Result<i64, String> {
    match b {
        [b'Z'] | [b'z'] => Ok(0),
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let hours = digits(&[*h1, *h2], raw)?;
            let minutes = digits(&[*m1, *m2], raw)?;
            if hours > 23 || minutes > 59 {
                return Err(format!("invalid UTC offset in `{raw}`"));
            }
            let magnitude = hours * 3600 + minutes * 60;
            Ok(if *sign == b'-' { -magnitude } else { magnitude })
        }
        _ => Err(format!(
            "invalid RFC 3339 timestamp `{raw}`: expected `Z` or `±HH:MM` offset"
        )),
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(raw: &str) -> Instant {
        match parse_rfc3339(raw) {
            Ok(instant) => instant,
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn parses_epoch_and_round_trips() {
        assert_eq!(at("1970-01-01T00:00:00Z").unix_seconds, 0);
        assert_eq!(
            at("2027-06-01T00:00:00Z").to_string(),
            "2027-06-01T00:00:00Z"
        );
        assert_eq!(
            at("2000-02-29T12:34:56Z").to_string(),
            "2000-02-29T12:34:56Z"
        );
    }

    #[test]
    fn normalizes_offsets_and_fractions() {
        assert_eq!(at("2026-12-02T01:00:00+01:00"), at("2026-12-02T00:00:00Z"));
        assert_eq!(at("2026-12-01T19:00:00-05:00"), at("2026-12-02T00:00:00Z"));
        assert_eq!(at("2026-12-02T00:00:00.5Z").nanos, 500_000_000);
        assert!(at("2026-12-02T00:00:00.000000001Z") > at("2026-12-02T00:00:00Z"));
    }

    #[test]
    fn orders_instants() {
        assert!(at("2026-12-02T00:00:00Z") < at("2027-06-01T00:00:00Z"));
        assert!(at("2027-06-02T00:00:00Z") > at("2027-06-01T00:00:00Z"));
    }

    #[test]
    fn rejects_malformed_timestamps() {
        for bad in [
            "",
            "2026-12-02",
            "2026-13-02T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-12-02T24:00:00Z",
            "2026-12-02T00:00:00",
            "2026-12-02T00:00:00.Z",
            "2026/12/02T00:00:00Z",
        ] {
            assert!(parse_rfc3339(bad).is_err(), "`{bad}` must be rejected");
        }
    }

    #[test]
    fn aws_dates_accept_epoch_seconds() {
        assert_eq!(parse_aws_date("0").map(|i| i.unix_seconds), Ok(0));
        assert_eq!(
            parse_aws_date("2026-12-02T00:00:00Z"),
            Ok(at("2026-12-02T00:00:00Z"))
        );
    }
}
