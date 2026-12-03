//! The writer thread: every change to the database goes through it. Each time it wakes it takes
//! every job queued at that moment and runs them in one transaction (group commit).

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use oversight_core::api::StreamedEvent;
use oversight_core::event::{Event, Outcome, Severity};
use rusqlite::{CachedStatement, Connection, Transaction, params};
use serde_json::Value;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::{Count, Cutoffs, Pruned, Result, StoreError, Trimmed, WriteBatch, WriteResult};

/// Most jobs committed in one transaction
const MAX_GROUP: usize = 256;

/// zstd level for raw payloads: fast, still a large saving on JSON
const ZSTD_LEVEL: i32 = 3;

/// Most events or payloads one prune job deletes, so writes queued behind it aren't held up long
pub const PRUNE_CHUNK: usize = 2000;

/// Payloads one trim job deletes. They're large, so fewer at a time avoids deleting too much.
const TRIM_RAW: usize = 100;

/// Events one trim job deletes
const TRIM_EVENTS: usize = 1000;

/// Highest severity deleted before the rest when the database is too large: `info`
const TRIM_FIRST: Severity = Severity::Info;

pub const INSERT_FTS: &str = "INSERT INTO events_fts (rowid, text) VALUES (?1, ?2)";

pub enum Job {
    Write { batch: WriteBatch, reply: oneshot::Sender<Result<WriteResult>> },
    Prune { cutoffs: Cutoffs, reply: oneshot::Sender<Result<Pruned>> },
    Trim { reply: oneshot::Sender<Result<Trimmed>> },
    Vacuum { reply: oneshot::Sender<Result<()>> },
}

enum Done {
    Write(WriteResult),
    Prune(Pruned),
    Trim(Trimmed),
    Vacuum,
}

/// Run until every [`crate::Store`] is dropped
pub fn run(mut conn: Connection, mut rx: mpsc::Receiver<Job>, live: broadcast::Sender<Arc<StreamedEvent>>) {
    let mut last_seq = match conn.query_row("SELECT value FROM meta WHERE key = 'seq'", [], |r| r.get::<_, i64>(0)) {
        Ok(seq) => seq,
        Err(e) => {
            tracing::error!("store writer can't start: {e}");
            return;
        }
    };
    while let Some(first) = rx.blocking_recv() {
        let mut jobs = vec![first];
        while jobs.len() < MAX_GROUP {
            match rx.try_recv() {
                Ok(job) => jobs.push(job),
                Err(_) => break,
            }
        }

        let mut seq = last_seq;
        let mut committed = Vec::new();
        match commit(&mut conn, &jobs, &mut seq, &mut committed) {
            Ok(done) => {
                last_seq = seq;
                for (job, done) in jobs.into_iter().zip(done) {
                    match (job, done) {
                        (Job::Write { reply, .. }, Done::Write(r)) => drop(reply.send(Ok(r))),
                        (Job::Prune { reply, .. }, Done::Prune(r)) => drop(reply.send(Ok(r))),
                        (Job::Trim { reply }, Done::Trim(r)) => drop(reply.send(Ok(r))),
                        (Job::Vacuum { reply }, Done::Vacuum) => drop(reply.send(Ok(()))),
                        _ => unreachable!("results are in job order"),
                    }
                }
                for event in committed {
                    // No subscribers is fine
                    let _ = live.send(Arc::new(event));
                }
            }
            Err(e) => {
                tracing::error!("store commit failed: {e}");
                let msg = e.to_string();
                let err = || StoreError::Task(msg.clone());
                for job in jobs {
                    match job {
                        Job::Write { reply, .. } => drop(reply.send(Err(err()))),
                        Job::Prune { reply, .. } => drop(reply.send(Err(err()))),
                        Job::Trim { reply } => drop(reply.send(Err(err()))),
                        Job::Vacuum { reply } => drop(reply.send(Err(err()))),
                    }
                }
            }
        }
    }
    tracing::debug!("store writer stopped");
}

fn commit(conn: &mut Connection, jobs: &[Job], seq: &mut i64, committed: &mut Vec<StreamedEvent>) -> Result<Vec<Done>> {
    let tx = conn.transaction()?;
    let mut done = Vec::with_capacity(jobs.len());
    let mut rollups = Rollups::default();
    for job in jobs {
        done.push(match job {
            Job::Write { batch, .. } => Done::Write(write(&tx, batch, seq, &mut rollups, committed)?),
            Job::Prune { cutoffs, .. } => Done::Prune(prune(&tx, cutoffs)?),
            Job::Trim { .. } => Done::Trim(trim(&tx)?),
            Job::Vacuum { .. } => {
                tx.execute_batch("PRAGMA incremental_vacuum")?;
                Done::Vacuum
            }
        });
    }
    rollups.flush(&tx)?;
    tx.execute("UPDATE meta SET value = ?1 WHERE key = 'seq'", [*seq])?;
    tx.commit()?;
    Ok(done)
}

fn write(
    tx: &Transaction,
    batch: &WriteBatch,
    seq: &mut i64,
    rollups: &mut Rollups,
    committed: &mut Vec<StreamedEvent>,
) -> Result<WriteResult> {
    let mut insert_event = tx.prepare_cached(
        "INSERT OR IGNORE INTO events
         (id, seq, ts, recv, host, source, category, action, outcome, severity, fingerprint, raw_id, data)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    let mut insert_fts_row = tx.prepare_cached(INSERT_FTS)?;
    let mut insert_raw = tx.prepare_cached(
        "INSERT OR IGNORE INTO raw (id, recv, source, content_type, body) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    let mut upsert_checkpoint = tx.prepare_cached(
        "INSERT INTO checkpoints (source, value, updated) VALUES (?1, ?2, ?3)
         ON CONFLICT (source) DO UPDATE SET value = excluded.value, updated = excluded.updated",
    )?;

    let mut result = WriteResult::default();
    for event in &batch.events {
        let data = serde_json::to_string(event).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let next = *seq + 1;
        let changed = insert_event.execute(params![
            event.id.to_string(),
            next,
            event.ts.timestamp_millis(),
            event.recv.timestamp_millis(),
            event.host,
            event.source,
            event.category.as_str(),
            event.action,
            outcome_str(event.outcome),
            severity_level(event.severity),
            event.fingerprint,
            event.raw_ref.map(|r| r.0.to_string()),
            data,
        ])?;
        if changed == 1 {
            *seq = next;
            result.inserted += 1;
            rollups.add_event(event);
            insert_fts(&mut insert_fts_row, next, &fts_text(event))?;
            committed.push(StreamedEvent { seq: next as u64, event: event.clone() });
        } else {
            result.duplicates += 1;
        }
    }
    for count in &batch.counts {
        rollups.add_count(count);
    }
    if let Some(raw) = &batch.raw
        && result.inserted > 0
    {
        let body = zstd::encode_all(raw.body.as_slice(), ZSTD_LEVEL)
            .map_err(|e| StoreError::Task(format!("compressing raw payload: {e}")))?;
        insert_raw.execute(params![
            raw.id.0.to_string(),
            raw.recv.timestamp_millis(),
            raw.source,
            raw.content_type,
            body
        ])?;
    }
    if let Some((source, value)) = &batch.checkpoint {
        upsert_checkpoint.execute(params![source, value, Utc::now().timestamp_millis()])?;
    }
    Ok(result)
}

/// Delete one chunk of everything older than the cutoffs
fn prune(tx: &Transaction, c: &Cutoffs) -> Result<Pruned> {
    let seqs: Vec<i64> = tx
        .prepare_cached("SELECT seq FROM events WHERE ts < ?1 ORDER BY ts LIMIT ?2")?
        .query_map(params![c.events.timestamp_millis(), PRUNE_CHUNK as i64], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    delete_events(tx, &seqs)?;
    let raw = tx.execute(
        "DELETE FROM raw WHERE id IN (SELECT id FROM raw WHERE recv < ?1 LIMIT ?2)",
        params![c.raw.timestamp_millis(), PRUNE_CHUNK as i64],
    )?;
    let rollups = tx.execute("DELETE FROM rollup_1m WHERE bucket < ?1", [c.minute_rollups.timestamp()])?
        + tx.execute("DELETE FROM rollup_1h WHERE bucket < ?1", [c.hour_rollups.timestamp()])?;
    Ok(Pruned { events: seqs.len(), raw, rollups })
}

/// Delete the oldest chunk of whatever goes first: payloads, then events up to [`TRIM_FIRST`],
/// then any events
fn trim(tx: &Transaction) -> Result<Trimmed> {
    let raw =
        tx.execute("DELETE FROM raw WHERE id IN (SELECT id FROM raw ORDER BY recv LIMIT ?1)", [TRIM_RAW as i64])?;
    if raw > 0 {
        return Ok(Trimmed { raw, events: 0 });
    }
    for up_to in [TRIM_FIRST, Severity::Crit] {
        let seqs: Vec<i64> = tx
            .prepare_cached("SELECT seq FROM events WHERE severity <= ?1 ORDER BY ts LIMIT ?2")?
            .query_map(params![severity_level(up_to), TRIM_EVENTS as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if !seqs.is_empty() {
            delete_events(tx, &seqs)?;
            // Deleting from the search index only marks entries; merging is what frees their pages
            tx.execute("INSERT INTO events_fts (events_fts, rank) VALUES ('merge', 2000)", [])?;
            return Ok(Trimmed { raw: 0, events: seqs.len() });
        }
    }
    Ok(Trimmed::default())
}

fn delete_events(tx: &Transaction, seqs: &[i64]) -> Result<()> {
    let mut del_fts = tx.prepare_cached("DELETE FROM events_fts WHERE rowid = ?1")?;
    let mut del_event = tx.prepare_cached("DELETE FROM events WHERE seq = ?1")?;
    for seq in seqs {
        del_fts.execute([seq])?;
        del_event.execute([seq])?;
    }
    Ok(())
}

/// Bytes in pages that hold data
pub fn used_bytes(conn: &Connection) -> Result<u64> {
    let pragma = |name: &str| conn.pragma_query_value(None, name, |r| r.get::<_, i64>(0));
    Ok(((pragma("page_count")? - pragma("freelist_count")?).max(0) * pragma("page_size")?) as u64)
}

type RollupKey = (String, String, String, String, &'static str, i64);

/// Counts gathered during one transaction, added to the rollup tables at the end of it
#[derive(Default)]
pub struct Rollups {
    minute: HashMap<(i64, RollupKey), u64>,
    hour: HashMap<(i64, RollupKey), u64>,
}

impl Rollups {
    pub fn add_event(&mut self, e: &Event) {
        let key = (
            e.host.clone(),
            e.source.clone(),
            e.category.as_str().to_owned(),
            e.action.clone(),
            outcome_str(e.outcome),
            severity_level(e.severity),
        );
        self.add(e.ts, key, 1);
    }

    pub fn add_count(&mut self, c: &Count) {
        let key = (
            c.host.clone(),
            c.source.clone(),
            c.category.as_str().to_owned(),
            c.action.clone(),
            outcome_str(c.outcome),
            severity_level(c.severity),
        );
        self.add(c.ts, key, c.n);
    }

    fn add(&mut self, ts: DateTime<Utc>, key: RollupKey, n: u64) {
        let secs = ts.timestamp();
        *self.minute.entry((secs.div_euclid(60) * 60, key.clone())).or_default() += n;
        *self.hour.entry((secs.div_euclid(3600) * 3600, key)).or_default() += n;
    }

    pub fn flush(self, tx: &Transaction) -> Result<()> {
        for (table, counts) in [("rollup_1m", self.minute), ("rollup_1h", self.hour)] {
            if counts.is_empty() {
                continue;
            }
            let mut upsert = tx.prepare_cached(&format!(
                "INSERT INTO {table} (bucket, host, source, category, action, outcome, severity, n)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (bucket, host, source, category, action, outcome, severity) DO UPDATE SET n = n + excluded.n"
            ))?;
            for ((bucket, (host, source, category, action, outcome, severity)), n) in counts {
                upsert.execute(params![bucket, host, source, category, action, outcome, severity, n as i64])?;
            }
        }
        Ok(())
    }
}

pub fn insert_fts(stmt: &mut CachedStatement, seq: i64, text: &str) -> Result<()> {
    stmt.execute(params![seq, text])?;
    Ok(())
}

/// What full-text search looks in: host, action, actor, target, origin and every attribute value
pub fn fts_text(e: &Event) -> String {
    let mut parts: Vec<String> = vec![e.host.clone(), e.action.clone()];
    for entity in [&e.actor, &e.target].into_iter().flatten() {
        parts.extend(entity.id.iter().cloned());
        parts.extend(entity.name.iter().cloned());
    }
    if let Some(o) = &e.origin {
        parts.extend(o.ip.map(|ip| ip.to_string()));
        parts.extend(o.country.iter().cloned());
    }
    fn values(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Number(n) => out.push(n.to_string()),
            Value::Array(a) => a.iter().for_each(|v| values(v, out)),
            Value::Object(m) => m.values().for_each(|v| values(v, out)),
            Value::Null | Value::Bool(_) => {}
        }
    }
    e.attrs.values().for_each(|v| values(v, &mut parts));
    parts.join("\n")
}

pub fn outcome_str(o: Outcome) -> &'static str {
    match o {
        Outcome::Success => "success",
        Outcome::Failure => "failure",
        Outcome::Unknown => "unknown",
    }
}

pub fn severity_level(s: Severity) -> i64 {
    match s {
        Severity::Debug => 0,
        Severity::Info => 1,
        Severity::Notice => 2,
        Severity::Warn => 3,
        Severity::Crit => 4,
    }
}

pub fn severity_name(level: i64) -> &'static str {
    match level {
        0 => "debug",
        1 => "info",
        2 => "notice",
        3 => "warn",
        _ => "crit",
    }
}
