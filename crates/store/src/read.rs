//! Queries, run on read-only connections

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Utc};
use oversight_core::api::{
    Bucket, Cursor, Dimension, EventDetail, EventFilter, EventPage, EventQuery, RawPayload, Stats, StatsQuery,
    StatsSeries, StreamedEvent,
};
use oversight_core::event::RawRef;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value};

use crate::writer::{outcome_str, severity_level, severity_name};
use crate::{Lookup, Result, StoreError, parse_event};

/// `WHERE` clauses and their arguments, numbered in order
#[derive(Default)]
struct Where {
    sql: String,
    args: Vec<Value>,
}

impl Where {
    fn push(&mut self, clause: &str, value: Value) {
        self.args.push(value);
        let n = self.args.len();
        self.sql.push_str(&format!(" AND {}", clause.replace('?', &format!("?{n}"))));
    }

    /// The filters that exist in the rollup tables as well as in `events`. Times are left to the
    /// caller, since they're a different column in each.
    fn common(&mut self, f: &EventFilter) {
        let text = |s: &String| Value::Text(s.clone());
        if let Some(v) = &f.host {
            self.push("host = ?", text(v));
        }
        if let Some(v) = &f.source {
            self.push("source = ?", text(v));
        }
        if let Some(v) = &f.category {
            self.push("category = ?", text(v));
        }
        if let Some(v) = &f.action {
            self.push("action = ?", text(v));
        }
        if let Some(o) = f.outcome {
            self.push("outcome = ?", Value::Text(outcome_str(o).into()));
        }
        if let Some(s) = f.severity {
            self.push("severity >= ?", Value::Integer(severity_level(s)));
        }
    }

    /// Every filter, for the `events` table
    fn events(f: &EventFilter) -> Self {
        let mut w = Self::default();
        if let Some(t) = f.since {
            w.push("ts >= ?", Value::Integer(t.timestamp_millis()));
        }
        if let Some(t) = f.until {
            w.push("ts < ?", Value::Integer(t.timestamp_millis()));
        }
        w.common(f);
        if let Some(v) = &f.ip {
            w.push("origin_ip = ?", Value::Text(v.clone()));
        }
        if let Some(v) = &f.actor {
            w.push("actor = ?", Value::Text(v.clone()));
        }
        if let Some(v) = &f.target {
            w.push("target = ?", Value::Text(v.clone()));
        }
        w
    }
}

/// An FTS5 query requiring every term as a substring. Each term is quoted, so FTS5's query
/// syntax in the input is matched literally rather than interpreted.
fn fts_match(q: &str) -> Result<Option<String>> {
    let terms: Vec<&str> = q.split_whitespace().collect();
    if let Some(short) = terms.iter().find(|t| t.chars().count() < EventQuery::MIN_TERM) {
        return Err(StoreError::BadQuery(format!(
            "search terms need at least {} characters: {short:?}",
            EventQuery::MIN_TERM
        )));
    }
    if terms.is_empty() {
        return Ok(None);
    }
    Ok(Some(terms.iter().map(|t| format!("\"{}\"", t.replace('"', "\"\""))).collect::<Vec<_>>().join(" AND ")))
}

pub fn events(conn: &Connection, q: &EventQuery) -> Result<EventPage> {
    let mut w = Where::events(&q.filter);
    if let Some(m) = q.q.as_deref().map(fts_match).transpose()?.flatten() {
        w.push("seq IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)", Value::Text(m));
    }
    if let Some(c) = &q.cursor {
        let c: Cursor = c.parse().map_err(StoreError::BadQuery)?;
        w.args.push(Value::Integer(c.ts_ms));
        w.args.push(Value::Text(c.id));
        let (t, i) = (w.args.len() - 1, w.args.len());
        w.sql.push_str(&format!(" AND (ts < ?{t} OR (ts = ?{t} AND id < ?{i}))"));
    }
    let limit = q.effective_limit() as usize;
    w.args.push(Value::Integer(limit as i64 + 1));
    let sql = format!("SELECT data FROM events WHERE 1 = 1{} ORDER BY ts DESC, id DESC LIMIT ?{}", w.sql, w.args.len());

    // One snapshot for the page and the head, so streaming from `head_seq` misses nothing
    let tx = conn.unchecked_transaction()?;
    let mut events = {
        let mut stmt = tx.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(w.args), |r| r.get::<_, String>(0))?;
        rows.map(|row| parse_event(&row?)).collect::<Result<Vec<_>>>()?
    };
    let head_seq = head_seq(&tx)?;
    tx.finish()?;

    let next_cursor = (events.len() > limit).then(|| {
        events.truncate(limit);
        let last = events.last().expect("a full page");
        Cursor { ts_ms: last.ts.timestamp_millis(), id: last.id.to_string() }.to_string()
    });
    Ok(EventPage { events, next_cursor, head_seq })
}

/// Stored events committed after `after` that match `filter`, oldest first
pub fn events_after(conn: &Connection, after: u64, filter: &EventFilter, limit: usize) -> Result<Vec<StreamedEvent>> {
    let mut w = Where::events(filter);
    w.push("seq > ?", Value::Integer(after as i64));
    w.args.push(Value::Integer(limit as i64));
    let sql = format!("SELECT seq, data FROM events WHERE 1 = 1{} ORDER BY seq LIMIT ?{}", w.sql, w.args.len());
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(w.args), |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
    rows.map(|row| {
        let (seq, data) = row?;
        Ok(StreamedEvent { seq: seq as u64, event: parse_event(&data)? })
    })
    .collect()
}

pub fn head_seq(conn: &Connection) -> Result<u64> {
    Ok(conn.query_row("SELECT value FROM meta WHERE key = 'seq'", [], |r| r.get::<_, i64>(0))? as u64)
}

pub fn stats(conn: &Connection, q: &StatsQuery, now: DateTime<Utc>) -> Result<Stats> {
    let bad = |m: String| Err(StoreError::BadQuery(m));
    let f = &q.filter;
    if f.ip.is_some() || f.actor.is_some() || f.target.is_some() {
        return bad("statistics can't filter by ip, actor or target".into());
    }
    let group_by = Dimension::parse_list(q.group_by.as_deref().unwrap_or("")).map_err(StoreError::BadQuery)?;
    let since = f.since.unwrap_or(now - Duration::hours(24));
    let until = f.until.unwrap_or(now);
    if until <= since {
        return bad("the time range is empty: until must be after since".into());
    }
    let bucket = q.bucket.unwrap_or_else(|| Bucket::auto((until - since).num_seconds()));
    let minutes = bucket < Bucket::Hour;
    if minutes && since < now - Duration::days(StatsQuery::MINUTE_DAYS) {
        return bad(format!(
            "buckets under an hour reach back {} days; use a bucket of 1h or more",
            StatsQuery::MINUTE_DAYS
        ));
    }
    let width = bucket.secs();
    let start = since.timestamp().div_euclid(width) * width;
    let buckets = (until.timestamp() - start + width - 1).div_euclid(width).max(1);
    if buckets > StatsQuery::MAX_BUCKETS {
        return bad(format!("{buckets} buckets of {bucket} is too many; use a wider bucket or a shorter range"));
    }
    let end = start + buckets * width;

    let mut w = Where::default();
    w.push("bucket >= ?", Value::Integer(start));
    w.push("bucket < ?", Value::Integer(end));
    w.common(f);
    w.args.push(Value::Integer(start));
    w.args.push(Value::Integer(width));
    let (s, wd) = (w.args.len() - 1, w.args.len());
    let dims: Vec<&str> = group_by.iter().map(|d| d.as_str()).collect();
    let select_dims: String = dims.iter().map(|d| format!(", {d}")).collect();
    let table = if minutes { "rollup_1m" } else { "rollup_1h" };
    let sql = format!(
        "SELECT (bucket - ?{s}) / ?{wd} AS i{select_dims}, sum(n) FROM {table} WHERE 1 = 1{} GROUP BY i{select_dims}",
        w.sql
    );

    let mut by_group: HashMap<Vec<String>, Vec<u64>> = HashMap::new();
    if group_by.is_empty() {
        by_group.insert(Vec::new(), vec![0; buckets as usize]);
    }
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(w.args))?;
    while let Some(row) = rows.next()? {
        let i: i64 = row.get(0)?;
        let mut key = Vec::with_capacity(group_by.len());
        for (n, dim) in group_by.iter().enumerate() {
            key.push(match dim {
                Dimension::Severity => severity_name(row.get(n + 1)?).to_owned(),
                _ => row.get(n + 1)?,
            });
        }
        let n: i64 = row.get(group_by.len() + 1)?;
        by_group.entry(key).or_insert_with(|| vec![0; buckets as usize])[i as usize] += n as u64;
    }

    let mut series: Vec<StatsSeries> = by_group
        .into_iter()
        .map(|(key, counts)| StatsSeries {
            group: group_by.iter().copied().zip(key).collect::<BTreeMap<_, _>>(),
            other: false,
            total: counts.iter().sum(),
            counts,
        })
        .collect();
    series.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.group.cmp(&b.group)));
    if series.len() > StatsQuery::MAX_SERIES {
        let rest = series.split_off(StatsQuery::MAX_SERIES - 1);
        let mut counts = vec![0; buckets as usize];
        for s in &rest {
            counts.iter_mut().zip(&s.counts).for_each(|(a, b)| *a += b);
        }
        series.push(StatsSeries { group: BTreeMap::new(), other: true, total: counts.iter().sum(), counts });
    }
    Ok(Stats {
        start: DateTime::from_timestamp(start, 0).unwrap_or_default(),
        bucket,
        buckets: buckets as usize,
        group_by,
        total: series.iter().map(|s| s.total).sum(),
        series,
    })
}

pub fn lookup_event(conn: &Connection, id: &str) -> Result<Lookup> {
    if id.is_empty() {
        return Ok(Lookup::NotFound);
    }
    // IDs only contain hex digits and '-', all below '~', so this range is exactly the prefix
    let mut stmt = conn.prepare("SELECT data FROM events WHERE id >= ?1 AND id < ?2 ORDER BY id LIMIT 2")?;
    let found: Vec<String> =
        stmt.query_map(params![id, format!("{id}~")], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    let data = match found.as_slice() {
        [] => return Ok(Lookup::NotFound),
        [one] => one,
        _ => return Ok(Lookup::Ambiguous),
    };
    let event = parse_event(data)?;
    let raw = match event.raw_ref {
        Some(r) => load_raw(conn, r)?,
        None => None,
    };
    Ok(Lookup::Found(Box::new(EventDetail { event, raw })))
}

fn load_raw(conn: &Connection, id: RawRef) -> Result<Option<RawPayload>> {
    let row = conn
        .query_row("SELECT recv, source, content_type, body FROM raw WHERE id = ?1", [id.0.to_string()], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Vec<u8>>(3)?))
        })
        .optional()?;
    let Some((recv, source, content_type, body)) = row else { return Ok(None) };
    let body = zstd::decode_all(body.as_slice()).map_err(|e| StoreError::Corrupt(format!("raw payload: {e}")))?;
    Ok(Some(RawPayload {
        id,
        recv: DateTime::from_timestamp_millis(recv).unwrap_or_default(),
        source,
        content_type,
        body: String::from_utf8_lossy(&body).into_owned(),
    }))
}
