//! Pure, deterministic RFC 3339 UTC timestamp parser (Sans-IO, WASM-safe).

/// Parsed UTC timestamp normalized to `(year, month, day, hour, minute, second)` in UTC.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_u16(bytes: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(bytes).ok()?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok()
}

fn parse_u8(bytes: &[u8]) -> Option<u8> {
    let s = std::str::from_utf8(bytes).ok()?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u8>().ok()
}

impl UtcTimestamp {
    /// Strictly parse an RFC 3339 UTC timestamp ending in `Z` (with optional fractional seconds),
    /// e.g. `"2026-12-02T15:00:00Z"` or `"2026-12-02T15:00:00.123Z"`.
    pub fn parse_rfc3339_utc(raw: &str) -> Result<Self, String> {
        let b = raw.as_bytes();
        if b.len() < 20 {
            return Err(format!(
                "invalid RFC 3339 UTC timestamp `{raw}`: expected `YYYY-MM-DDTHH:MM:SSZ`"
            ));
        }
        if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
            return Err(format!(
                "invalid RFC 3339 UTC timestamp `{raw}`: malformed separators"
            ));
        }

        let year = parse_u16(&b[0..4]).ok_or_else(|| format!("invalid year in `{raw}`"))?;
        let month = parse_u8(&b[5..7]).ok_or_else(|| format!("invalid month in `{raw}`"))?;
        let day = parse_u8(&b[8..10]).ok_or_else(|| format!("invalid day in `{raw}`"))?;
        let hour = parse_u8(&b[11..13]).ok_or_else(|| format!("invalid hour in `{raw}`"))?;
        let minute = parse_u8(&b[14..16]).ok_or_else(|| format!("invalid minute in `{raw}`"))?;
        let second = parse_u8(&b[17..19]).ok_or_else(|| format!("invalid second in `{raw}`"))?;

        // Validate suffix: `Z` or `.digitsZ`
        let suffix = &b[19..];
        let valid_suffix = match suffix {
            [b'Z'] | [b'z'] => true,
            [b'.', rest @ .., b'Z'] | [b'.', rest @ .., b'z'] => {
                !rest.is_empty() && rest.iter().all(u8::is_ascii_digit)
            }
            _ => false,
        };
        if !valid_suffix {
            return Err(format!(
                "invalid RFC 3339 UTC timestamp `{raw}`: timestamp must end in `Z` (UTC)"
            ));
        }

        let max_day = days_in_month(year, month);
        if !(1..=12).contains(&month) || day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
            return Err(format!(
                "invalid RFC 3339 UTC timestamp `{raw}`: calendar or clock field out of range"
            ));
        }

        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }
}
