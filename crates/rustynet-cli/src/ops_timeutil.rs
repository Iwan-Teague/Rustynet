//! Pure date and path helpers shared by `ops_phase1` and `ops_phase9`: the
//! calendar arithmetic behind `parse_utc_to_unix` and the trim-then-resolve
//! check for a required path. The two phases keep their own
//! `parse_utc_to_unix` and `env_optional_string` (those differ).

use std::path::PathBuf;

pub(crate) fn parse_two_digits(value: &str, field: &str) -> Result<u32, String> {
    if value.len() != 2 || !value.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(format!("invalid numeric field for {field}: {value}"));
    }
    value
        .parse::<u32>()
        .map_err(|err| format!("invalid numeric field for {field}: {err}"))
}

pub(crate) fn parse_four_digits(value: &str, field: &str) -> Result<i32, String> {
    if value.len() != 4 || !value.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(format!("invalid numeric field for {field}: {value}"));
    }
    value
        .parse::<i32>()
        .map_err(|err| format!("invalid numeric field for {field}: {err}"))
}

pub(crate) fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub(crate) fn days_in_month(year: i32, month: u32) -> Option<u32> {
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return None,
    };
    Some(days)
}

pub(crate) fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let mut y = i64::from(year);
    let m = i64::from(month);
    let d = i64::from(day);
    y -= if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Resolve a required path: trimmed, non-empty, absolute or joined to the
/// process cwd.
pub(crate) fn resolve_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("path must not be empty".to_owned());
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() {
        return Ok(path);
    }
    let cwd = std::env::current_dir()
        .map_err(|err| format!("resolve current directory failed: {err}"))?;
    Ok(cwd.join(path))
}
