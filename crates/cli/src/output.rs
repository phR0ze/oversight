//! Human-readable output. Kept apart from the client so a terminal dashboard can reuse the same
//! queries later.
//!
//! Events carry text chosen by whoever caused them, so nothing from the agent is printed as is:
//! [`printable`] escapes whatever a terminal could act on.

use std::borrow::Cow;
use std::fmt::Write;

use chrono::{DateTime, Local, Utc};
use oversight_client::Status;
use oversight_core::api::{CheckStatus, Dimension, EventDetail, HostChecks, Stats};
use oversight_core::event::{Entity, Event, Origin, Outcome, Severity};

/// Widest a free-text column gets before it's cut short
const MAX_CELL: usize = 28;

/// Most characters in a statistics sparkline; longer series are summed into fewer cells
const SPARK_WIDTH: usize = 48;

/// Text with control characters (terminal escape sequences, line breaks) and invisible formatting
/// characters (text direction, zero width) written out, e.g. `\u{1b}`
pub fn printable(s: &str) -> Cow<'_, str> {
    if !s.chars().any(is_unsafe) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        if is_unsafe(c) {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// [`printable`] for text of several lines, whose line breaks are kept
pub fn printable_lines(s: &str) -> String {
    s.split('\n').map(printable).collect::<Vec<_>>().join("\n")
}

/// A value as one line of JSON
pub fn json_line<T: serde::Serialize>(value: &T) -> serde_json::Result<String> {
    serde_json::to_string(value).map(|s| printable_json(&s))
}

/// A value as indented JSON
pub fn json_pretty<T: serde::Serialize>(value: &T) -> serde_json::Result<String> {
    serde_json::to_string_pretty(value).map(|s| printable_json(&s))
}

/// JSON text with the unsafe characters it doesn't escape itself escaped. They can only be inside
/// strings, so it's still the same JSON.
fn printable_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '\n' && is_unsafe(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

pub fn events_table(events: &[Event]) -> String {
    if events.is_empty() {
        return "no matching events\n".into();
    }
    let header = ["TIME", "HOST", "SEVERITY", "CATEGORY", "ACTION", "OUTCOME", "ACTOR", "TARGET", "ORIGIN", "ID"];
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|e| {
            vec![
                local_time(e.ts),
                e.host.clone(),
                severity(e.severity).into(),
                e.category.to_string(),
                cut(&e.action),
                outcome(e.outcome).into(),
                cut(&e.actor.as_ref().map(entity_short).unwrap_or_default()),
                cut(&e.target.as_ref().map(entity_short).unwrap_or_default()),
                e.origin.as_ref().map(origin).unwrap_or_default(),
                e.id.to_string(),
            ]
        })
        .collect();
    table(&header, &rows)
}

/// One event on one line with fixed-width columns, for following new events as they arrive
pub fn event_line(e: &Event) -> String {
    let actor = e.actor.as_ref().map(entity_short).unwrap_or_default();
    let target = e.target.as_ref().map(entity_short).unwrap_or_default();
    let who = match (actor.is_empty(), target.is_empty()) {
        (false, false) => format!("{actor} -> {target}"),
        (false, true) => actor,
        (true, false) => format!("-> {target}"),
        (true, true) => String::new(),
    };
    let line = format!(
        "{}  {:<10}  {:<6}  {:<28}  {:<7}  {:<28}  {:<24}  {}",
        local_time(e.ts),
        cut(&e.host),
        severity(e.severity),
        cut(&format!("{}/{}", e.category, e.action)),
        outcome(e.outcome),
        cut(&who),
        e.origin.as_ref().map(origin).unwrap_or_default(),
        e.id
    );
    printable(&line).into_owned()
}

/// Statistics as a table: one row per series with its total and a sparkline
pub fn stats(s: &Stats) -> String {
    let mut out = format!(
        "{} event(s) since {}, per {} ({} bucket(s), oldest left)\n\n",
        s.total,
        local_time(s.start),
        s.bucket,
        s.buckets
    );
    if s.series.is_empty() {
        out.push_str("no matching events\n");
        return out;
    }
    let mut header: Vec<String> = s.group_by.iter().map(|d| d.as_str().to_uppercase()).collect();
    if header.is_empty() {
        header.push("EVENTS".into());
    }
    header.extend(["TOTAL".into(), "TREND".into()]);
    let rows: Vec<Vec<String>> = s
        .series
        .iter()
        .map(|series| {
            let mut row: Vec<String> = if series.other {
                let mut row = vec!["(other)".to_owned()];
                row.resize(s.group_by.len().max(1), String::new());
                row
            } else if s.group_by.is_empty() {
                vec!["all".into()]
            } else {
                s.group_by
                    .iter()
                    .map(|d: &Dimension| cut(series.group.get(d).map(String::as_str).unwrap_or("")))
                    .collect()
            };
            row.push(series.total.to_string());
            row.push(sparkline(&series.counts));
            row
        })
        .collect();
    let header: Vec<&str> = header.iter().map(String::as_str).collect();
    out.push_str(&table(&header, &rows));
    out
}

/// Counts as block characters, scaled to the largest cell. A zero is the lowest block, any count
/// at least the second lowest, so quiet and empty stretches can be told apart.
pub fn sparkline(counts: &[u64]) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let per_cell = counts.len().div_ceil(SPARK_WIDTH).max(1);
    let cells: Vec<u64> = counts.chunks(per_cell).map(|c| c.iter().sum()).collect();
    let max = cells.iter().copied().max().unwrap_or(0);
    cells
        .iter()
        .map(|&n| {
            if n == 0 || max == 0 {
                return BLOCKS[0];
            }
            let level = (n * 7).div_ceil(max) as usize;
            BLOCKS[level.clamp(1, 7)]
        })
        .collect()
}

pub fn checks(hosts: &[HostChecks]) -> String {
    let rows: Vec<Vec<String>> = hosts
        .iter()
        .flat_map(|h| {
            h.checks.iter().map(|c| {
                vec![
                    h.host.clone(),
                    c.id.clone(),
                    check_status(c.status).into(),
                    local_time(c.since),
                    c.detail.clone().unwrap_or_default(),
                ]
            })
        })
        .collect();
    if rows.is_empty() {
        return "no matching checks\n".into();
    }
    table(&["HOST", "CHECK", "STATUS", "SINCE", "DETAIL"], &rows)
}

pub fn status(s: &Status) -> String {
    let mut out = format!("{}: oversight {}\n", printable(&s.health.host), printable(&s.health.version));
    if let Some(identity) = &s.health.identity {
        let _ = writeln!(out, "identity: {}", printable(identity));
    }
    out.push('\n');

    let all: Vec<_> = s.checks.iter().flat_map(|h| &h.checks).collect();
    let count = |st: CheckStatus| all.iter().filter(|c| c.status == st).count();
    let _ = writeln!(
        out,
        "checks: {} ok, {} warn, {} crit, {} unknown",
        count(CheckStatus::Ok),
        count(CheckStatus::Warn),
        count(CheckStatus::Crit),
        count(CheckStatus::Unknown)
    );
    let failing: Vec<HostChecks> = s
        .checks
        .iter()
        .map(|h| HostChecks {
            host: h.host.clone(),
            checks: h.checks.iter().filter(|c| c.status != CheckStatus::Ok).cloned().collect(),
        })
        .filter(|h| !h.checks.is_empty())
        .collect();
    if !failing.is_empty() {
        out.push('\n');
        out.push_str(&indent(&checks(&failing)));
        out.push('\n');
    }

    let by_severity = |name: &str| {
        s.last_day
            .series
            .iter()
            .find(|x| x.group.get(&Dimension::Severity).map(String::as_str) == Some(name))
            .map_or(0, |x| x.total)
    };
    let _ = writeln!(
        out,
        "\nlast 24 hours: {} event(s): {} crit, {} warn, {} notice, {} info, {} debug (incl. allowed requests)",
        s.last_day.total,
        by_severity("crit"),
        by_severity("warn"),
        by_severity("notice"),
        by_severity("info"),
        by_severity("debug"),
    );

    if s.recent.is_empty() {
        out.push_str("\nno warn or crit events in the last 24 hours\n");
    } else {
        out.push_str("\nlatest warn and crit events:\n");
        out.push_str(&indent(&events_table(&s.recent)));
        out.push('\n');
    }
    out
}

pub fn event_detail(d: &EventDetail) -> String {
    let e = &d.event;
    let mut out = String::new();
    let mut line = |label: &str, value: String| {
        if !value.is_empty() {
            let _ = writeln!(out, "{label:<12}{}", printable(&value));
        }
    };
    line("id", e.id.to_string());
    line("time", format!("{} (received {})", local_time(e.ts), local_time(e.recv)));
    line("host", e.host.clone());
    line("source", e.source.clone());
    line("category", e.category.to_string());
    line("action", e.action.clone());
    line("outcome", outcome(e.outcome).into());
    line("severity", severity(e.severity).into());
    line("actor", e.actor.as_ref().map(entity_long).unwrap_or_default());
    line("target", e.target.as_ref().map(entity_long).unwrap_or_default());
    line("origin", e.origin.as_ref().map(origin).unwrap_or_default());
    line("fingerprint", e.fingerprint.clone().unwrap_or_default());
    if !e.attrs.is_empty() {
        let _ = writeln!(out, "attrs");
        let _ =
            writeln!(out, "{}", indent(&printable_lines(&serde_json::to_string_pretty(&e.attrs).unwrap_or_default())));
    }
    match &d.raw {
        Some(raw) => {
            let _ = writeln!(
                out,
                "raw         {} bytes of {}, received {} ({})",
                raw.body.len(),
                printable(&raw.content_type),
                local_time(raw.recv),
                raw.id.0
            );
            let _ = writeln!(out, "{}", indent(&pretty_body(&raw.body)));
        }
        None if e.raw_ref.is_some() => {
            let _ = writeln!(out, "raw         no longer retained");
        }
        None => {}
    }
    out
}

/// A payload pretty-printed if it's JSON, line by line otherwise
pub fn pretty_body(body: &str) -> String {
    let text = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| body.trim_end().to_owned());
    printable_lines(&text)
}

fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let rows: Vec<Vec<Cow<str>>> = rows.iter().map(|row| row.iter().map(|cell| printable(cell)).collect()).collect();
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let mut emit = |cells: &mut dyn Iterator<Item = &str>| {
        let mut line = String::new();
        for (i, cell) in cells.enumerate() {
            if i + 1 == widths.len() {
                line.push_str(cell);
            } else {
                let pad = widths[i] - cell.chars().count();
                line.push_str(cell);
                line.push_str(&" ".repeat(pad + 2));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    };
    emit(&mut header.iter().copied());
    for row in &rows {
        emit(&mut row.iter().map(|cell| cell.as_ref()));
    }
    out
}

fn local_time(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string()
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Debug => "debug",
        Severity::Info => "info",
        Severity::Notice => "notice",
        Severity::Warn => "warn",
        Severity::Crit => "crit",
    }
}

fn check_status(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Ok => "ok",
        CheckStatus::Unknown => "unknown",
        CheckStatus::Warn => "warn",
        CheckStatus::Crit => "crit",
    }
}

fn outcome(o: Outcome) -> &'static str {
    match o {
        Outcome::Success => "success",
        Outcome::Failure => "failure",
        Outcome::Unknown => "unknown",
    }
}

/// The name if known, else `<type> <id>`
fn entity_short(e: &Entity) -> String {
    match (&e.name, &e.id) {
        (Some(name), _) => name.clone(),
        (None, Some(id)) => format!("{} {id}", e.kind),
        (None, None) => e.kind.clone(),
    }
}

/// `<type> <name> (<id>)`
fn entity_long(e: &Entity) -> String {
    match (&e.name, &e.id) {
        (Some(name), Some(id)) => format!("{} {name} ({id})", e.kind),
        (Some(name), None) => format!("{} {name}", e.kind),
        (None, Some(id)) => format!("{} {id}", e.kind),
        (None, None) => e.kind.clone(),
    }
}

fn origin(o: &Origin) -> String {
    let ip = o.ip.map(|ip| ip.to_string());
    match (ip, &o.country) {
        (Some(ip), Some(c)) => format!("{ip} ({c})"),
        (Some(ip), None) => ip,
        (None, Some(c)) => c.clone(),
        (None, None) => String::new(),
    }
}

fn cut(s: &str) -> String {
    if s.chars().count() <= MAX_CELL {
        return s.to_owned();
    }
    let mut cut: String = s.chars().take(MAX_CELL - 1).collect();
    cut.push('…');
    cut
}

fn indent(s: &str) -> String {
    s.lines().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oversight_core::event::Category;

    #[test]
    fn table_aligns_columns_and_cuts_long_cells() {
        let mut e = Event::new("vps-a", "pangolin", Category::Auth, "access");
        e.actor = Some(Entity { kind: "user".into(), id: Some("u1".into()), name: Some("a".repeat(40)) });
        e.origin = Some(Origin { ip: Some("192.0.2.1".parse().unwrap()), country: Some("US".into()), asn: None });
        let out = events_table(&[e.clone()]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("TIME"));
        assert_eq!(lines[0].find("HOST"), lines[1].find("vps-a"));
        assert!(lines[1].contains('…'));
        assert!(lines[1].contains("192.0.2.1 (US)"));
        assert!(lines[1].ends_with(&e.id.to_string()));
        assert_eq!(events_table(&[]), "no matching events\n");
    }

    #[test]
    fn text_from_events_cant_control_the_terminal() {
        assert_eq!(printable("/index.php ünïcödé 日本"), "/index.php ünïcödé 日本");
        assert_eq!(
            printable("a\x1b[31m\r\n\u{9b}2J\x7f\u{202e}b"),
            "a\\u{1b}[31m\\u{d}\\u{a}\\u{9b}2J\\u{7f}\\u{202e}b"
        );

        let evil = "x\x1b]0;pwned\x07\u{9b}31m\u{202e}\ny";
        let mut e = Event::new(evil, evil, Category::Other(evil.into()), evil);
        e.actor = Some(Entity { kind: evil.into(), id: Some(evil.into()), name: Some(evil.into()) });
        e.target = Some(Entity { kind: evil.into(), id: None, name: None });
        e.origin = Some(Origin { ip: None, country: Some(evil.into()), asn: None });
        e.fingerprint = Some(evil.into());
        e.attrs.insert(evil.into(), evil.into());
        let raw = oversight_core::api::RawPayload {
            id: oversight_core::event::RawRef(e.id),
            recv: Utc::now(),
            source: evil.into(),
            content_type: evil.into(),
            body: evil.into(),
        };
        let check = oversight_core::api::Check {
            id: evil.into(),
            kind: evil.into(),
            status: CheckStatus::Warn,
            since: Utc::now(),
            detail: Some(evil.into()),
        };
        let hosts = [HostChecks { host: evil.into(), checks: vec![check] }];
        let series = oversight_core::api::StatsSeries {
            group: [(Dimension::Action, evil.to_owned())].into(),
            other: false,
            total: 1,
            counts: vec![1],
        };
        let st = Stats {
            start: Utc::now(),
            bucket: oversight_core::api::Bucket::Hour,
            buckets: 1,
            group_by: vec![Dimension::Action],
            series: vec![series],
            total: 1,
        };
        let health = oversight_core::api::Health { host: evil.into(), version: evil.into(), identity: None };
        let outputs = [
            events_table(std::slice::from_ref(&e)),
            event_line(&e),
            event_detail(&EventDetail { event: e.clone(), raw: Some(raw) }),
            pretty_body(evil),
            checks(&hosts),
            stats(&st),
            status(&Status { health, checks: hosts.to_vec(), last_day: st, recent: vec![e.clone()] }),
        ];
        for out in &outputs {
            assert!(out.contains("pwned") || out.contains("x\\u{1b}"), "{out:?}");
            assert!(!out.chars().any(|c| c != '\n' && is_unsafe(c)), "{out:?}");
        }
        assert_eq!(outputs[0].lines().count(), 2, "a line break in a cell doesn't start a new row");
        assert_eq!(outputs[1].lines().count(), 1);

        let odd = "\u{9b}31m\u{202e}\u{e0041}\x1b\n\x7f";
        e.action = odd.into();
        for json in [json_line(&e).unwrap(), json_pretty(&e).unwrap()] {
            assert!(!json.chars().any(|c| c != '\n' && is_unsafe(c)), "{json:?}");
            assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e, "still the same JSON");
        }
    }

    #[test]
    fn detail_skips_empty_fields() {
        let e = Event::new("vps-a", "pangolin", Category::Auth, "access");
        let out = event_detail(&EventDetail { event: e, raw: None });
        assert!(out.contains("action      access"));
        assert!(!out.contains("actor"));
        assert!(!out.contains("raw"));
    }

    #[test]
    fn sparkline_scales_and_compresses() {
        assert_eq!(sparkline(&[0, 1, 2, 4, 8]), "▁▂▃▅█");
        assert_eq!(sparkline(&[0, 0]), "▁▁");
        assert_eq!(sparkline(&[1, 1000]), "▂█", "any count shows above zero");
        let long = vec![1; 169];
        assert_eq!(sparkline(&long).chars().count(), 43);
    }

    #[test]
    fn stats_table_lists_series_and_other() {
        use oversight_core::api::{Bucket, StatsSeries};
        let series = |action: &str, counts: Vec<u64>| StatsSeries {
            group: [(Dimension::Action, action.to_owned())].into(),
            other: false,
            total: counts.iter().sum(),
            counts,
        };
        let s = Stats {
            start: Utc::now(),
            bucket: Bucket::Hour,
            buckets: 3,
            group_by: vec![Dimension::Action],
            series: vec![
                series("access", vec![3, 0, 1]),
                StatsSeries { group: Default::default(), other: true, total: 1, counts: vec![0, 1, 0] },
            ],
            total: 5,
        };
        let out = stats(&s);
        assert!(out.starts_with("5 event(s) since"), "{out}");
        assert!(out.contains("ACTION   TOTAL  TREND"), "{out}");
        assert!(out.contains("access   4      █▁▄"), "{out}");
        assert!(out.contains("(other)  1      ▁█▁"), "{out}");
    }

    #[test]
    fn event_line_has_fixed_columns() {
        let mut a = Event::new("vps-a", "pangolin", Category::Auth, "access");
        a.actor = Some(Entity { kind: "user".into(), id: None, name: Some("alice".into()) });
        a.target = Some(Entity { kind: "resource".into(), id: Some("7".into()), name: None });
        let b = Event::new("homelab", "pangolin", Category::Network, "connection");
        let (la, lb) = (event_line(&a), event_line(&b));
        assert!(la.contains("alice -> resource 7"), "{la}");
        assert_eq!(la.find(&a.id.to_string()), lb.find(&b.id.to_string()));
    }

    #[test]
    fn pretty_prints_json_bodies_only() {
        assert_eq!(pretty_body(r#"{"a":1}"#), "{\n  \"a\": 1\n}");
        assert_eq!(pretty_body("plain text\n"), "plain text");
    }
}
