//! Human-readable output. Kept apart from the client so a terminal dashboard can reuse the same
//! queries later.

use std::fmt::Write;

use chrono::{DateTime, Local, Utc};
use oversight_core::api::EventDetail;
use oversight_core::event::{Entity, Event, Origin, Outcome, Severity};

/// Widest a free-text column gets before it's cut short
const MAX_CELL: usize = 28;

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

pub fn event_detail(d: &EventDetail) -> String {
    let e = &d.event;
    let mut out = String::new();
    let mut line = |label: &str, value: String| {
        if !value.is_empty() {
            let _ = writeln!(out, "{label:<12}{value}");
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
        let _ = writeln!(out, "{}", indent(&serde_json::to_string_pretty(&e.attrs).unwrap_or_default()));
    }
    match &d.raw {
        Some(raw) => {
            let _ = writeln!(
                out,
                "raw         {} bytes of {}, received {} ({})",
                raw.body.len(),
                raw.content_type,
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

/// A payload pretty-printed if it's JSON, as is otherwise
pub fn pretty_body(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| body.trim_end().to_owned())
}

fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for row in rows {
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
    for row in rows {
        emit(&mut row.iter().map(String::as_str));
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
    fn detail_skips_empty_fields() {
        let e = Event::new("vps-a", "pangolin", Category::Auth, "access");
        let out = event_detail(&EventDetail { event: e, raw: None });
        assert!(out.contains("action      access"));
        assert!(!out.contains("actor"));
        assert!(!out.contains("raw"));
    }

    #[test]
    fn pretty_prints_json_bodies_only() {
        assert_eq!(pretty_body(r#"{"a":1}"#), "{\n  \"a\": 1\n}");
        assert_eq!(pretty_body("plain text\n"), "plain text");
    }
}
