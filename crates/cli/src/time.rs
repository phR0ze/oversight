//! Parsing `--since` / `--until`

use chrono::{DateTime, Duration, Local, NaiveDate, TimeZone, Utc};

/// `30s`, `30m`, `24h`, `7d`, `2w` before now; an RFC 3339 time; or a date (local midnight)
pub fn parse_since(s: &str) -> Result<DateTime<Utc>, String> {
    parse_at(s, Utc::now())
}

fn parse_at(s: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>, String> {
    let s = s.trim();
    if let Some(ago) = parse_duration(s) {
        return Ok(now - ago);
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Ok(t.to_utc());
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        let midnight = d.and_hms_opt(0, 0, 0).expect("valid time");
        return Local
            .from_local_datetime(&midnight)
            .earliest()
            .map(|t| t.to_utc())
            .ok_or_else(|| format!("{s} doesn't exist in the local time zone"));
    }
    Err("expected a duration like 30m, 24h or 7d, an RFC 3339 time, or a date like 2026-01-31".into())
}

fn parse_duration(s: &str) -> Option<Duration> {
    let unit = s.chars().last()?;
    let n: i64 = s[..s.len() - unit.len_utf8()].parse().ok()?;
    match unit {
        's' => Duration::try_seconds(n),
        'm' => Duration::try_minutes(n),
        'h' => Duration::try_hours(n),
        'd' => Duration::try_days(n),
        'w' => Duration::try_weeks(n),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_count_back_from_now() {
        let now = Utc::now();
        assert_eq!(parse_at("30m", now).unwrap(), now - Duration::minutes(30));
        assert_eq!(parse_at("7d", now).unwrap(), now - Duration::days(7));
        assert_eq!(parse_at("2w", now).unwrap(), now - Duration::weeks(2));
    }

    #[test]
    fn absolute_times() {
        let now = Utc::now();
        assert_eq!(
            parse_at("2026-01-02T03:04:05Z", now).unwrap(),
            DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z").unwrap()
        );
        assert!(parse_at("2026-01-02", now).is_ok());
    }

    #[test]
    fn rejects_nonsense() {
        let now = Utc::now();
        for bad in ["", "m", "5x", "yesterday", "1.5h"] {
            assert!(parse_at(bad, now).is_err(), "{bad}");
        }
    }
}
