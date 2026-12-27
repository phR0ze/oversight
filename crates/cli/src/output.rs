//! Human-readable output. Kept apart from the client so a terminal dashboard can reuse the same
//! queries later.
//!
//! Events carry text chosen by whoever caused them, so nothing from the agent is printed as is:
//! [`printable`] escapes whatever a terminal could act on. Text is escaped before it's styled
//! (see [`Cell`]), so the only escape sequences that reach the terminal are the colours below.

use std::borrow::Cow;
use std::fmt::Write;

use anstyle::{AnsiColor, Style};
use chrono::{DateTime, Datelike, Local, Utc};
use oversight_client::Status;
use oversight_core::api::{CheckStatus, Dimension, EventDetail, HostChecks, Stats};
use oversight_core::event::{Entity, Event, Origin, Outcome, Severity};

/// Widest a free-text column gets before it's cut short
const MAX_CELL: usize = 28;

/// Most characters in a statistics sparkline; longer series are summed into fewer cells
const SPARK_WIDTH: usize = 48;

/// Characters of an identity key kept at each end when `status` shortens its pin
const PIN_HEAD: usize = 8;
const PIN_TAIL: usize = 4;

const PLAIN: Style = Style::new();
const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::Red.on_default();
const BOLD_RED: Style = AnsiColor::Red.on_default().bold();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const CYAN: Style = AnsiColor::Cyan.on_default();
const GREEN: Style = AnsiColor::Green.on_default();

/// Every style used, for the test that nothing else reaches the terminal
#[cfg(test)]
const STYLES: [Style; 7] = [BOLD, DIM, RED, BOLD_RED, YELLOW, CYAN, GREEN];

/// How to print: whether to colour, and the time that short timestamps are relative to
#[derive(Clone, Copy)]
pub struct Paint {
    color: bool,
    now: DateTime<Local>,
}

impl Paint {
    pub fn new(color: bool) -> Self {
        Self { color, now: Local::now() }
    }

    /// A cell's text with its style around it, if colour is on
    fn paint(&self, cell: &Cell) -> String {
        if self.color && !cell.style.is_plain() {
            format!("{}{}{}", cell.style.render(), cell.text, cell.style.render_reset())
        } else {
            cell.text.clone()
        }
    }

    /// Text made [`printable`] and styled
    fn styled(&self, text: &str, style: Style) -> String {
        self.paint(&Cell::new(text, style))
    }

    /// A local time to the minute, with the year only when it isn't this one: `Dec 26 01:01`
    fn time(&self, t: DateTime<Utc>) -> String {
        let t = t.with_timezone(&Local);
        let format = if t.year() == self.now.year() { "%b %e %H:%M" } else { "%b %e %Y %H:%M" };
        t.format(format).to_string()
    }

    /// A local date, or the time of day if it's today: `Oct 13`, `18:34`
    fn day(&self, t: DateTime<Utc>) -> String {
        let t = t.with_timezone(&Local);
        let format = if t.date_naive() == self.now.date_naive() {
            "%H:%M"
        } else if t.year() == self.now.year() {
            "%b %-d"
        } else {
            "%b %-d %Y"
        };
        t.format(format).to_string()
    }
}

/// Text already made [`printable`], and how to style it. Widths are measured on the text alone, and
/// padding goes outside the styling, so colours never shift a column.
struct Cell {
    text: String,
    style: Style,
}

impl Cell {
    fn new(text: &str, style: Style) -> Self {
        Self { text: printable(text).into_owned(), style }
    }

    fn plain(text: &str) -> Self {
        Self::new(text, PLAIN)
    }

    fn empty() -> Self {
        Self::plain("")
    }

    fn width(&self) -> usize {
        self.text.chars().count()
    }
}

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

pub fn events_table(events: &[Event], paint: &Paint) -> String {
    if events.is_empty() {
        return "no matching events\n".into();
    }
    let header = ["TIME", "HOST", "SEVERITY", "CATEGORY", "ACTION", "OUTCOME", "ACTOR", "TARGET", "ORIGIN", "ID"];
    let host = !same(events.iter().map(|e| e.host.as_str()));
    let rows = events.iter().map(|e| event_row(e, paint, host, true)).collect();
    table(paint, Some(&header), rows, "")
}

/// An event's cells for [`events_table`]. A column left out is an empty cell, which [`table`]
/// drops when the whole column is empty.
fn event_row(e: &Event, paint: &Paint, host: bool, category: bool) -> Vec<Cell> {
    vec![
        Cell::new(&paint.time(e.ts), DIM),
        if host { Cell::plain(&cut(&e.host)) } else { Cell::empty() },
        Cell::new(severity(e.severity), severity_style(severity(e.severity))),
        if category { Cell::plain(&e.category.to_string()) } else { Cell::empty() },
        Cell::plain(&cut(&e.action)),
        Cell::new(outcome(e.outcome), outcome_style(outcome(e.outcome))),
        Cell::plain(&cut(&e.actor.as_ref().map(entity_short).unwrap_or_default())),
        Cell::plain(&cut(&e.target.as_ref().map(entity_short).unwrap_or_default())),
        Cell::plain(&e.origin.as_ref().map(origin).unwrap_or_default()),
        Cell::new(&e.id.to_string(), DIM),
    ]
}

/// Events one per line with fixed-width columns, for following new events as they arrive. The
/// host is left out until a second one appears.
pub struct EventLines {
    paint: Paint,
    first_host: Option<String>,
    many_hosts: bool,
}

impl EventLines {
    pub fn new(paint: Paint) -> Self {
        Self { paint, first_host: None, many_hosts: false }
    }

    pub fn line(&mut self, e: &Event) -> String {
        match &self.first_host {
            None => self.first_host = Some(e.host.clone()),
            Some(host) if *host != e.host => self.many_hosts = true,
            Some(_) => {}
        }
        self.paint.now = Local::now();
        let paint = &self.paint;
        let actor = e.actor.as_ref().map(entity_short).unwrap_or_default();
        let target = e.target.as_ref().map(entity_short).unwrap_or_default();
        let who = match (actor.is_empty(), target.is_empty()) {
            (false, false) => format!("{actor} -> {target}"),
            (false, true) => actor,
            (true, false) => format!("-> {target}"),
            (true, true) => String::new(),
        };
        let mut cells = vec![(Cell::new(&paint.time(e.ts), DIM), 12)];
        if self.many_hosts {
            cells.push((Cell::plain(&cut(&e.host)), 10));
        }
        cells.extend([
            (Cell::new(severity(e.severity), severity_style(severity(e.severity))), 6),
            (Cell::plain(&cut(&format!("{}/{}", e.category, e.action))), MAX_CELL),
            (Cell::new(outcome(e.outcome), outcome_style(outcome(e.outcome))), 7),
            (Cell::plain(&cut(&who)), MAX_CELL),
            (Cell::plain(&e.origin.as_ref().map(origin).unwrap_or_default()), 24),
            (Cell::new(&e.id.to_string(), DIM), 0),
        ]);
        let mut line = String::new();
        for (i, (cell, width)) in cells.iter().enumerate() {
            line.push_str(&paint.paint(cell));
            if i + 1 < cells.len() {
                line.push_str(&" ".repeat(width.saturating_sub(cell.width()) + 2));
            }
        }
        line
    }
}

/// Statistics as a table: one row per series with its total and a sparkline
pub fn stats(s: &Stats, paint: &Paint) -> String {
    let mut out = format!(
        "{} since {}, per {} ({}, oldest left)\n\n",
        plural(s.total, "event"),
        paint.time(s.start),
        s.bucket,
        plural(s.buckets as u64, "bucket")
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
    let rows: Vec<Vec<Cell>> = s
        .series
        .iter()
        .map(|series| {
            let mut row: Vec<Cell> = if series.other {
                let mut row = vec![Cell::new("(other)", DIM)];
                row.resize_with(s.group_by.len().max(1), Cell::empty);
                row
            } else if s.group_by.is_empty() {
                vec![Cell::plain("all")]
            } else {
                s.group_by
                    .iter()
                    .map(|d: &Dimension| {
                        let value = series.group.get(d).map(String::as_str).unwrap_or("");
                        let style = match d {
                            Dimension::Severity => severity_style(value),
                            Dimension::Outcome => outcome_style(value),
                            _ => PLAIN,
                        };
                        Cell::new(&cut(value), style)
                    })
                    .collect()
            };
            row.push(Cell::plain(&series.total.to_string()));
            row.push(Cell::plain(&sparkline(&series.counts)));
            row
        })
        .collect();
    let header: Vec<&str> = header.iter().map(String::as_str).collect();
    out.push_str(&table(paint, Some(&header), rows, ""));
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

pub fn checks(hosts: &[HostChecks], paint: &Paint) -> String {
    let host = !same(hosts.iter().filter(|h| !h.checks.is_empty()).map(|h| h.host.as_str()));
    let rows: Vec<Vec<Cell>> = hosts
        .iter()
        .flat_map(|h| {
            h.checks.iter().map(move |c| {
                vec![
                    if host { Cell::plain(&h.host) } else { Cell::empty() },
                    Cell::plain(&c.id),
                    Cell::new(check_status(c.status), check_style(c.status)),
                    Cell::new(&paint.time(c.since), DIM),
                    Cell::plain(c.detail.as_deref().unwrap_or_default()),
                ]
            })
        })
        .collect();
    if rows.is_empty() {
        return "no matching checks\n".into();
    }
    table(paint, Some(&["HOST", "CHECK", "STATUS", "SINCE", "DETAIL"]), rows, "")
}

pub fn status(s: &Status, paint: &Paint) -> String {
    let h = &s.health;
    let mut out = format!("{}  oversight {}", paint.styled(&h.host, BOLD), printable(&h.version));
    if let Some(identity) = &h.identity {
        let _ = write!(out, "  identity {}", printable(&short_pin(identity)));
    }
    out.push_str("\n\n");

    let all: Vec<_> = s.checks.iter().flat_map(|h| &h.checks).collect();
    let counts: Vec<String> = [CheckStatus::Ok, CheckStatus::Warn, CheckStatus::Crit, CheckStatus::Unknown]
        .into_iter()
        .map(|st| (st, all.iter().filter(|c| c.status == st).count()))
        .filter(|&(_, n)| n > 0)
        .map(|(st, n)| paint.styled(&format!("{n} {}", check_status(st)), check_style(st)))
        .collect();
    let counts = if counts.is_empty() { "none".to_owned() } else { counts.join("  ") };
    let _ = writeln!(out, "{}  {counts}", paint.styled("Checks", BOLD));
    let failing: Vec<(&str, _)> = s
        .checks
        .iter()
        .flat_map(|h| h.checks.iter().filter(|c| c.status != CheckStatus::Ok).map(|c| (h.host.as_str(), c)))
        .collect();
    let host = !same(failing.iter().map(|(h, _)| *h));
    let rows = failing
        .iter()
        .map(|(h, c)| {
            vec![
                if host { Cell::plain(h) } else { Cell::empty() },
                Cell::new(check_status(c.status), check_style(c.status)),
                Cell::plain(&c.id),
                Cell::plain(c.detail.as_deref().unwrap_or_default()),
                Cell::new(&format!("since {}", paint.day(c.since)), DIM),
            ]
        })
        .collect();
    out.push_str(&table(paint, None, rows, "  "));

    let day = &s.last_day;
    let _ = write!(out, "\n{}  ", paint.styled("Last 24 hours", BOLD));
    if day.total == 0 {
        out.push_str("no events\n");
        return out;
    }
    out.push_str(&plural(day.total, "event"));
    for sev in [Severity::Crit, Severity::Warn, Severity::Notice, Severity::Info, Severity::Debug] {
        let name = severity(sev);
        let n = day
            .series
            .iter()
            .find(|x| x.group.get(&Dimension::Severity).map(String::as_str) == Some(name))
            .map_or(0, |x| x.total);
        if n > 0 {
            let _ = write!(out, "  {}", paint.styled(&format!("{n} {name}"), severity_style(name)));
        }
    }
    out.push('\n');
    let host = !same(s.recent.iter().map(|e| e.host.as_str()));
    let rows = s.recent.iter().map(|e| event_row(e, paint, host, false)).collect();
    out.push_str(&table(paint, None, rows, "  "));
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

/// Rows as aligned columns under an optional bold header, each line indented. Columns empty in
/// every row are left out, and so are trailing empty cells.
fn table(paint: &Paint, header: Option<&[&str]>, rows: Vec<Vec<Cell>>, indent: &str) -> String {
    let columns = header.map_or_else(|| rows.first().map_or(0, Vec::len), <[_]>::len);
    let keep: Vec<bool> = (0..columns).map(|i| rows.iter().any(|row| !row[i].text.is_empty())).collect();
    let header: Option<Vec<Cell>> = header.map(|h| h.iter().map(|t| Cell::new(t, BOLD)).collect());
    let lines: Vec<&Vec<Cell>> = header.iter().chain(&rows).collect();
    let widths: Vec<usize> = (0..columns).map(|i| lines.iter().map(|row| row[i].width()).max().unwrap_or(0)).collect();
    let mut out = String::new();
    for row in lines {
        let cells: Vec<(usize, &Cell)> = row.iter().enumerate().filter(|&(i, _)| keep[i]).collect();
        let Some(last) = cells.iter().rposition(|(_, cell)| !cell.text.is_empty()) else { continue };
        out.push_str(indent);
        for (j, &(i, cell)) in cells[..=last].iter().enumerate() {
            out.push_str(&paint.paint(cell));
            if j < last {
                out.push_str(&" ".repeat(widths[i] - cell.width() + 2));
            }
        }
        out.push('\n');
    }
    out
}

/// Whether every item is the same
fn same<'a>(mut items: impl Iterator<Item = &'a str>) -> bool {
    match items.next() {
        Some(first) => items.all(|x| x == first),
        None => true,
    }
}

fn plural(n: u64, noun: &str) -> String {
    if n == 1 { format!("1 {noun}") } else { format!("{n} {noun}s") }
}

/// An identity pin with the middle of its key left out: `mldsa87:xYoGLQ0H…gkr7`
fn short_pin(pin: &str) -> String {
    let (prefix, key) = match pin.split_once(':') {
        Some((alg, key)) => (format!("{alg}:"), key),
        None => (String::new(), pin),
    };
    let n = key.chars().count();
    if n <= PIN_HEAD + PIN_TAIL + 1 {
        return pin.to_owned();
    }
    let head: String = key.chars().take(PIN_HEAD).collect();
    let tail: String = key.chars().skip(n - PIN_TAIL).collect();
    format!("{prefix}{head}…{tail}")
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

/// By name, so `stats --by severity` can colour its groups too
fn severity_style(name: &str) -> Style {
    match name {
        "crit" => BOLD_RED,
        "warn" => YELLOW,
        "notice" => CYAN,
        "debug" => DIM,
        _ => PLAIN,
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

fn check_style(s: CheckStatus) -> Style {
    match s {
        CheckStatus::Ok => GREEN,
        CheckStatus::Warn => YELLOW,
        CheckStatus::Crit => BOLD_RED,
        CheckStatus::Unknown => DIM,
    }
}

fn outcome(o: Outcome) -> &'static str {
    match o {
        Outcome::Success => "success",
        Outcome::Failure => "failure",
        Outcome::Unknown => "unknown",
    }
}

fn outcome_style(name: &str) -> Style {
    if name == "failure" { RED } else { PLAIN }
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
    use chrono::TimeZone;
    use oversight_core::api::{Bucket, Check, Health, StatsSeries};
    use oversight_core::event::Category;

    impl Paint {
        fn at(color: bool, now: DateTime<Local>) -> Self {
            Self { color, now }
        }
    }

    /// The text without our SGR sequences, and the sequences. Panics on any other escape sequence.
    fn strip_sgr(s: &str) -> (String, Vec<String>) {
        let (mut text, mut codes) = (String::new(), Vec::new());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '\x1b' {
                text.push(c);
                continue;
            }
            let mut code = String::from(c);
            assert_eq!(chars.next(), Some('['), "not an SGR sequence in {s:?}");
            code.push('[');
            loop {
                match chars.next() {
                    Some(c @ ('0'..='9' | ';')) => code.push(c),
                    Some('m') => break,
                    other => panic!("not an SGR sequence ({other:?}) in {s:?}"),
                }
            }
            code.push('m');
            codes.push(code);
        }
        (text, codes)
    }

    /// Every sequence our styles render
    fn our_codes() -> Vec<String> {
        STYLES.iter().flat_map(|s| strip_sgr(&format!("{}x{}", s.render(), s.render_reset())).1).collect()
    }

    fn sample_status(now: DateTime<Utc>) -> Status {
        let check = |id: &str, status, detail: &str| Check {
            id: id.into(),
            kind: "site".into(),
            status,
            since: now,
            detail: Some(detail.into()),
        };
        let mut checks: Vec<Check> = (0..19).map(|i| check(&format!("ok.{i}"), CheckStatus::Ok, "fine")).collect();
        checks.push(check("site.1", CheckStatus::Crit, "site-b: offline"));
        let mut a = Event::new("vps-a", "pangolin", Category::Service, "resource.unhealthy");
        a.severity = Severity::Warn;
        a.outcome = Outcome::Failure;
        a.target = Some(Entity { kind: "resource".into(), id: None, name: Some("media".into()) });
        let mut b = a.clone();
        b.action = "health_check.unhealthy".into();
        b.target = Some(Entity { kind: "resource".into(), id: None, name: Some("x".repeat(40)) });
        let severities = [("warn", 2), ("notice", 2), ("debug", 771)];
        Status {
            health: Health {
                host: "vps-a".into(),
                version: "0.9.0".into(),
                identity: Some(format!("mldsa87:xYoGLQ0H{}gkr7", "A".repeat(52))),
            },
            checks: vec![HostChecks { host: "vps-a".into(), checks }],
            last_day: Stats {
                start: now,
                bucket: Bucket::Hour,
                buckets: 24,
                group_by: vec![Dimension::Severity],
                series: severities
                    .iter()
                    .map(|&(sev, total)| StatsSeries {
                        group: [(Dimension::Severity, sev.to_owned())].into(),
                        other: false,
                        total,
                        counts: vec![total],
                    })
                    .collect(),
                total: 775,
            },
            recent: vec![a, b],
        }
    }

    #[test]
    fn status_leaves_out_zero_counts_empty_columns_and_one_host() {
        let s = sample_status(Utc::now());
        let out = status(&s, &Paint::new(false));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "vps-a  oversight 0.9.0  identity mldsa87:xYoGLQ0H…gkr7", "{out}");
        assert_eq!(lines[2], "Checks  19 ok  1 crit", "{out}");
        assert!(lines[3].starts_with("  crit  site.1  site-b: offline  since "), "{out}");
        assert_eq!(lines[5], "Last 24 hours  775 events  2 warn  2 notice  771 debug", "{out}");
        assert_eq!(lines.len(), 8, "{out}");
        for (line, e) in lines[6..].iter().zip(&s.recent) {
            assert!(!line.contains("vps-a") && !line.contains("service"), "{line}");
            assert!(line.ends_with(&e.id.to_string()), "full IDs: {line}");
        }
        assert!(lines[6].contains("  warn  resource.unhealthy      failure  media"), "{out}");
        assert_eq!(lines[6].find("failure"), lines[7].find("failure"), "{out}");
        assert!(lines[7].contains('…'), "{out}");
    }

    #[test]
    fn status_without_failures_or_events() {
        let mut s = sample_status(Utc::now());
        s.checks[0].checks.retain(|c| c.status == CheckStatus::Ok);
        s.last_day.series.clear();
        s.last_day.total = 0;
        s.recent.clear();
        s.health.identity = None;
        assert_eq!(
            status(&s, &Paint::new(false)),
            "vps-a  oversight 0.9.0\n\nChecks  19 ok\n\nLast 24 hours  no events\n"
        );
    }

    #[test]
    fn hosts_show_once_there_are_several() {
        let a = Event::new("vps-a", "pangolin", Category::Auth, "access");
        let b = Event::new("homelab", "pangolin", Category::Auth, "access");
        let one = events_table(&[a.clone(), a.clone()], &Paint::new(false));
        assert!(!one.contains("HOST") && !one.contains("vps-a"), "{one}");
        let two = events_table(&[a.clone(), b.clone()], &Paint::new(false));
        assert!(two.starts_with("TIME") && two.contains("HOST") && two.contains("homelab"), "{two}");

        let mut lines = EventLines::new(Paint::new(false));
        assert!(!lines.line(&a).contains("vps-a"));
        assert!(!lines.line(&a).contains("vps-a"));
        assert!(lines.line(&b).contains("homelab"), "back once a second host appears");
        assert!(lines.line(&a).contains("vps-a"));

        let check =
            Check { id: "disk".into(), kind: "disk".into(), status: CheckStatus::Ok, since: Utc::now(), detail: None };
        let host = |name: &str| HostChecks { host: name.into(), checks: vec![check.clone()] };
        let one = checks(&[host("vps-a")], &Paint::new(false));
        assert_eq!(one.lines().next(), Some("CHECK  STATUS  SINCE"), "no HOST, no empty DETAIL: {one}");
        let two = checks(&[host("vps-a"), host("homelab")], &Paint::new(false));
        assert!(two.starts_with("HOST     CHECK"), "{two}");
    }

    #[test]
    fn table_aligns_columns_and_cuts_long_cells() {
        let mut e = Event::new("vps-a", "pangolin", Category::Auth, "access");
        e.actor = Some(Entity { kind: "user".into(), id: Some("u1".into()), name: Some("a".repeat(40)) });
        e.origin = Some(Origin { ip: Some("192.0.2.1".parse().unwrap()), country: Some("US".into()), asn: None });
        let f = Event::new("homelab", "pangolin", Category::Auth, "access");
        let out = events_table(&[e.clone(), f], &Paint::new(false));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            format!(
                "TIME          HOST     SEVERITY  CATEGORY  ACTION  OUTCOME  ACTOR{}  ORIGIN          ID",
                " ".repeat(23)
            )
        );
        assert_eq!(lines[0].find("HOST"), lines[1].find("vps-a"));
        assert!(!lines[0].contains("TARGET"), "empty in every row: {out}");
        assert!(lines[1].contains('…'));
        assert!(lines[1].contains("192.0.2.1 (US)"));
        assert!(lines[1].ends_with(&e.id.to_string()));
        assert_eq!(events_table(&[], &Paint::new(false)), "no matching events\n");
    }

    #[test]
    fn colour_never_shifts_a_column() {
        let now = Utc::now();
        let s = sample_status(now);
        let mut e = s.recent[0].clone();
        e.severity = Severity::Crit;
        e.origin = Some(Origin { ip: Some("192.0.2.1".parse().unwrap()), country: None, asn: None });
        let events = [s.recent[0].clone(), s.recent[1].clone(), e.clone()];
        let st = Stats { group_by: vec![Dimension::Severity], ..s.last_day.clone() };
        let render = |paint: &Paint| {
            let mut lines = EventLines::new(*paint);
            [
                status(&s, paint),
                events_table(&events, paint),
                checks(&s.checks, paint),
                stats(&st, paint),
                events.iter().map(|e| lines.line(e)).collect::<Vec<_>>().join("\n"),
            ]
        };
        let local = now.with_timezone(&Local);
        let plain = render(&Paint::at(false, local));
        let coloured = render(&Paint::at(true, local));
        for (plain, coloured) in plain.iter().zip(&coloured) {
            let (text, codes) = strip_sgr(coloured);
            assert!(!codes.is_empty(), "{coloured:?}");
            assert_eq!(&text, plain);
        }
        assert!(coloured[1].contains(&format!("{}crit{}", BOLD_RED.render(), BOLD_RED.render_reset())));
        assert!(coloured[1].contains(&format!("{}failure{}", RED.render(), RED.render_reset())));
        assert!(coloured[2].contains(&format!("{}ok{}", GREEN.render(), GREEN.render_reset())));
    }

    #[test]
    fn short_times_add_the_year_only_when_needed() {
        let now = Local.with_ymd_and_hms(2026, 12, 26, 18, 0, 0).unwrap();
        let paint = Paint::at(false, now);
        let at = |y, m, d, h| Local.with_ymd_and_hms(y, m, d, h, 1, 2).unwrap().to_utc();
        assert_eq!(paint.time(at(2026, 12, 26, 1)), "Dec 26 01:01");
        assert_eq!(paint.time(at(2026, 3, 5, 1)), "Mar  5 01:01");
        assert_eq!(paint.time(at(2025, 12, 26, 1)), "Dec 26 2025 01:01");
        assert_eq!(paint.day(at(2026, 12, 26, 1)), "01:01");
        assert_eq!(paint.day(at(2026, 10, 3, 1)), "Oct 3");
        assert_eq!(paint.day(at(2025, 10, 13, 1)), "Oct 13 2025");
    }

    #[test]
    fn identity_pin_is_shortened() {
        assert_eq!(short_pin("mldsa87:abcdefghijklmnopqrstuvwxyz"), "mldsa87:abcdefgh…wxyz");
        assert_eq!(short_pin("mldsa87:short"), "mldsa87:short");
        assert_eq!(short_pin("abcdefghijklmnopqrstuvwxyz"), "abcdefgh…wxyz");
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
        e.severity = Severity::Crit;
        e.outcome = Outcome::Failure;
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
        let check = Check {
            id: evil.into(),
            kind: evil.into(),
            status: CheckStatus::Warn,
            since: Utc::now(),
            detail: Some(evil.into()),
        };
        let hosts = [
            HostChecks { host: evil.into(), checks: vec![check] },
            HostChecks { host: "vps-a".into(), checks: vec![] },
        ];
        let series = |d: Dimension| StatsSeries {
            group: [(d, evil.to_owned())].into(),
            other: false,
            total: 1,
            counts: vec![1],
        };
        let st = Stats {
            start: Utc::now(),
            bucket: Bucket::Hour,
            buckets: 1,
            group_by: vec![Dimension::Action, Dimension::Severity],
            series: vec![series(Dimension::Action), series(Dimension::Severity)],
            total: 1,
        };
        let health = Health { host: evil.into(), version: evil.into(), identity: Some(evil.into()) };
        let status_in = Status { health, checks: hosts.to_vec(), last_day: st.clone(), recent: vec![e.clone()] };
        let allowed = our_codes();
        for color in [false, true] {
            let paint = Paint::new(color);
            let mut lines = EventLines::new(paint);
            let outputs = [
                events_table(std::slice::from_ref(&e), &paint),
                lines.line(&e),
                event_detail(&EventDetail { event: e.clone(), raw: Some(raw.clone()) }),
                pretty_body(evil),
                checks(&hosts, &paint),
                stats(&st, &paint),
                status(&status_in, &paint),
            ];
            for out in &outputs {
                let (text, codes) = strip_sgr(out);
                assert!(codes.iter().all(|c| allowed.contains(c)), "only our own SGR codes: {out:?}");
                assert!(color || codes.is_empty(), "{out:?}");
                assert!(text.contains("pwned") || text.contains("x\\u{1b}"), "{out:?}");
                assert!(!text.chars().any(|c| c != '\n' && is_unsafe(c)), "{out:?}");
            }
            assert_eq!(outputs[0].lines().count(), 2, "a line break in a cell doesn't start a new row");
            assert_eq!(outputs[1].lines().count(), 1);
        }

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
        let out = stats(&s, &Paint::new(false));
        assert!(out.starts_with("5 events since"), "{out}");
        assert!(out.contains("(3 buckets, oldest left)"), "{out}");
        assert!(out.contains("ACTION   TOTAL  TREND"), "{out}");
        assert!(out.contains("access   4      █▁▄"), "{out}");
        assert!(out.contains("(other)  1      ▁█▁"), "{out}");
    }

    #[test]
    fn event_line_has_fixed_columns() {
        let mut a = Event::new("vps-a", "pangolin", Category::Auth, "access");
        a.actor = Some(Entity { kind: "user".into(), id: None, name: Some("alice".into()) });
        a.target = Some(Entity { kind: "resource".into(), id: Some("7".into()), name: None });
        let b = Event::new("vps-a", "pangolin", Category::Network, "connection");
        let mut lines = EventLines::new(Paint::new(false));
        let (la, lb) = (lines.line(&a), lines.line(&b));
        assert!(la.contains("alice -> resource 7"), "{la}");
        assert_eq!(la.find(&a.id.to_string()), lb.find(&b.id.to_string()));
    }

    #[test]
    fn pretty_prints_json_bodies_only() {
        assert_eq!(pretty_body(r#"{"a":1}"#), "{\n  \"a\": 1\n}");
        assert_eq!(pretty_body("plain text\n"), "plain text");
    }
}
