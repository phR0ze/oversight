use super::*;
use chrono::Duration;
use oversight_core::api::{Bucket, Dimension};
use oversight_core::event::{Entity, Origin};
use serde_json::json;

fn event(action: &str, fingerprint: Option<&str>) -> Event {
    let mut e = Event::new("vps-a", "test", Category::Auth, action);
    e.fingerprint = fingerprint.map(str::to_owned);
    e
}

fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("events.db")).unwrap();
    (dir, store)
}

async fn put(store: &Store, events: Vec<Event>) -> WriteResult {
    store.write(WriteBatch { events, ..Default::default() }).await.unwrap()
}

async fn list(store: &Store, q: EventQuery) -> Vec<Event> {
    store.events(q).await.unwrap().events
}

fn filter(f: EventFilter) -> EventQuery {
    EventQuery { filter: f, ..Default::default() }
}

fn search(q: &str) -> EventQuery {
    EventQuery { q: Some(q.into()), ..Default::default() }
}

fn raw_count(store: &Store, sql: &str) -> i64 {
    Connection::open(store.path()).unwrap().query_row(sql, [], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn writes_and_reads_back_newest_first() {
    let (_dir, store) = open();
    let mut older = event("login", None);
    older.ts -= Duration::minutes(5);
    let newer = event("logout", None);
    assert_eq!(put(&store, vec![older.clone(), newer.clone()]).await, WriteResult { inserted: 2, duplicates: 0 });

    let page = store.events(EventQuery::default()).await.unwrap();
    assert_eq!(page.events, vec![newer, older]);
    assert_eq!(page.next_cursor, None);
    assert_eq!(page.head_seq, 2);
}

#[tokio::test]
async fn skips_duplicate_fingerprints() {
    let (_dir, store) = open();
    put(&store, vec![event("access", Some("vps-a/pangolin/access/1"))]).await;
    let r = put(&store, vec![event("access", Some("vps-a/pangolin/access/1"))]).await;
    assert_eq!(r, WriteResult { inserted: 0, duplicates: 1 });
    assert_eq!(list(&store, EventQuery::default()).await.len(), 1);
    assert_eq!(store.head_seq().await.unwrap(), 1, "a duplicate takes no sequence number");
}

#[tokio::test]
async fn filters() {
    let (_dir, store) = open();
    let mut warn = event("access", None);
    warn.severity = Severity::Warn;
    warn.outcome = Outcome::Failure;
    warn.origin = Some(Origin { ip: Some("192.0.2.7".parse().unwrap()), ..Default::default() });
    let mut other_host = event("access", None);
    other_host.host = "homelab".into();
    other_host.actor = Some(Entity { kind: "user".into(), id: Some("u1".into()), name: Some("alice".into()) });
    let mut info = event("login", None);
    info.target = Some(Entity { kind: "resource".into(), id: Some("7".into()), name: None });
    put(&store, vec![warn, other_host, info]).await;

    let n = |f: EventFilter| {
        let store = store.clone();
        async move { list(&store, filter(f)).await.len() }
    };
    assert_eq!(n(EventFilter { severity: Some(Severity::Warn), ..Default::default() }).await, 1);
    assert_eq!(n(EventFilter { host: Some("homelab".into()), ..Default::default() }).await, 1);
    assert_eq!(n(EventFilter { action: Some("access".into()), ..Default::default() }).await, 2);
    assert_eq!(n(EventFilter { category: Some("auth".into()), ..Default::default() }).await, 3);
    assert_eq!(n(EventFilter { outcome: Some(Outcome::Failure), ..Default::default() }).await, 1);
    assert_eq!(n(EventFilter { ip: Some("192.0.2.7".into()), ..Default::default() }).await, 1);
    assert_eq!(n(EventFilter { actor: Some("alice".into()), ..Default::default() }).await, 1);
    assert_eq!(n(EventFilter { target: Some("7".into()), ..Default::default() }).await, 1);
    let future = Utc::now() + Duration::hours(1);
    assert_eq!(n(EventFilter { since: Some(future), ..Default::default() }).await, 0);
    assert_eq!(list(&store, EventQuery { limit: Some(2), ..Default::default() }).await.len(), 2);
}

#[tokio::test]
async fn pages_through_everything_once() {
    let (_dir, store) = open();
    // Groups of events sharing a timestamp, so the cursor has to break ties by ID
    let base = Utc::now();
    let mut all = Vec::new();
    for i in 0..25 {
        let mut e = event("tick", None);
        e.ts = base - Duration::seconds(i / 4);
        all.push(e);
    }
    put(&store, all.clone()).await;

    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page =
            store.events(EventQuery { cursor: cursor.clone(), limit: Some(7), ..Default::default() }).await.unwrap();
        seen.extend(page.events.iter().map(|e| e.id));
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    let mut expected: Vec<_> = all.iter().map(|e| (e.ts, e.id)).collect();
    expected.sort_by(|a, b| b.cmp(a));
    assert_eq!(seen, expected.into_iter().map(|(_, id)| id).collect::<Vec<_>>());

    let bad = store.events(EventQuery { cursor: Some("nonsense".into()), ..Default::default() }).await;
    assert!(matches!(bad, Err(StoreError::BadQuery(_))));
}

#[tokio::test]
async fn full_text_search_matches_substrings() {
    let (_dir, store) = open();
    let mut probe = event("request.denied", None);
    probe.origin = Some(Origin { ip: Some("203.0.113.9".parse().unwrap()), country: Some("NL".into()), asn: None });
    probe.attrs.insert("path".into(), json!("/wp-login.php"));
    probe.attrs.insert("nested".into(), json!({"ua": ["scanner/1.0"]}));
    let mut login = event("access", None);
    login.actor = Some(Entity { kind: "user".into(), id: None, name: Some("Alice".into()) });
    put(&store, vec![probe.clone(), login.clone()]).await;

    let ids = |q: &str| {
        let store = store.clone();
        let q = q.to_owned();
        async move { list(&store, search(&q)).await.into_iter().map(|e| e.id).collect::<Vec<_>>() }
    };
    assert_eq!(ids("203.0.113").await, vec![probe.id]);
    assert_eq!(ids("wp-login").await, vec![probe.id]);
    assert_eq!(ids("scanner").await, vec![probe.id]);
    assert_eq!(ids("alice").await, vec![login.id], "case-insensitive");
    assert_eq!(ids("wp-login 203.0").await, vec![probe.id], "every term");
    assert!(ids("wp-login alice").await.is_empty());
    // FTS5 syntax is matched literally, not interpreted
    assert!(ids("\"wp-login\" NEAR(abc)").await.is_empty());
    assert!(ids("NOT wp-login").await.is_empty());
    assert!(ids("login*").await.is_empty());
    assert!(matches!(store.events(search("ab")).await, Err(StoreError::BadQuery(_))));
    assert_eq!(list(&store, search("  ")).await.len(), 2, "no terms: no search");
}

#[tokio::test]
async fn raw_payload_is_stored_only_with_new_events() {
    let (_dir, store) = open();
    let raw = NewRaw::new("pangolin", "application/json", br#"[{"event":"access"}]"#.to_vec());
    let mut e = event("access", Some("fp-1"));
    e.raw_ref = Some(raw.id);
    store.write(WriteBatch { raw: Some(raw.clone()), events: vec![e.clone()], ..Default::default() }).await.unwrap();

    let Lookup::Found(detail) = store.event(&e.id.to_string()).await.unwrap() else { panic!("not found") };
    let got = detail.raw.expect("raw stored");
    assert_eq!(got.body, r#"[{"event":"access"}]"#);
    assert_eq!(got.id, raw.id);

    // A redelivery of the same payload: all duplicates, so its raw copy isn't kept
    let again = NewRaw::new("pangolin", "application/json", b"again".to_vec());
    let mut dup = event("access", Some("fp-1"));
    dup.raw_ref = Some(again.id);
    store.write(WriteBatch { raw: Some(again.clone()), events: vec![dup], ..Default::default() }).await.unwrap();
    assert_eq!(raw_count(&store, "SELECT count(*) FROM raw"), 1);
}

#[tokio::test]
async fn lookup_by_prefix() {
    let (_dir, store) = open();
    let e = event("login", None);
    put(&store, vec![e.clone()]).await;
    let id = e.id.to_string();
    assert!(matches!(store.event(&id[..13].to_uppercase()).await.unwrap(), Lookup::Found(_)));
    assert_eq!(store.event("ffffffff").await.unwrap(), Lookup::NotFound);
    assert_eq!(store.event("").await.unwrap(), Lookup::NotFound);

    // Two events created back to back share their leading (timestamp) digits
    put(&store, vec![event("login", None)]).await;
    assert_eq!(store.event(&id[..4]).await.unwrap(), Lookup::Ambiguous);
}

#[tokio::test]
async fn checkpoints_commit_with_events() {
    let (_dir, store) = open();
    assert_eq!(store.checkpoint("src").await.unwrap(), None);
    let batch = WriteBatch {
        events: vec![event("x", None)],
        checkpoint: Some(("src".into(), "42".into())),
        ..Default::default()
    };
    store.write(batch).await.unwrap();
    assert_eq!(store.checkpoint("src").await.unwrap().as_deref(), Some("42"));
    store.write(WriteBatch { checkpoint: Some(("src".into(), "43".into())), ..Default::default() }).await.unwrap();
    assert_eq!(store.checkpoint("src").await.unwrap().as_deref(), Some("43"));
}

#[tokio::test]
async fn concurrent_writers_are_grouped_safely() {
    let (_dir, store) = open();
    let mut live = store.subscribe();
    let mut tasks = Vec::new();
    for i in 0..50 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store.write(WriteBatch { events: vec![event(&format!("a{i}"), None)], ..Default::default() }).await
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap().unwrap().inserted, 1);
    }
    assert_eq!(list(&store, EventQuery { limit: Some(100), ..Default::default() }).await.len(), 50);

    // Subscribers see every event once, in sequence order
    let seqs: Vec<u64> = (0..50).map(|_| live.try_recv().unwrap().seq).collect();
    assert_eq!(seqs, (1..=50).collect::<Vec<_>>());
    assert!(live.try_recv().is_err());
}

#[tokio::test]
async fn events_after_a_sequence_number() {
    let (_dir, store) = open();
    let mut warn = event("b", None);
    warn.severity = Severity::Warn;
    put(&store, vec![event("a", None), warn, event("c", None)]).await;
    let after = |after, f: EventFilter| {
        let store = store.clone();
        async move {
            store
                .events_after(after, f, 10)
                .await
                .unwrap()
                .into_iter()
                .map(|s| (s.seq, s.event.action))
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(after(1, EventFilter::default()).await, vec![(2, "b".into()), (3, "c".into())]);
    assert_eq!(
        after(0, EventFilter { severity: Some(Severity::Warn), ..Default::default() }).await,
        vec![(2, "b".into())]
    );
    assert!(after(3, EventFilter::default()).await.is_empty());
}

fn at(ts: DateTime<Utc>, action: &str, severity: Severity) -> Event {
    let mut e = event(action, None);
    e.ts = ts;
    e.severity = severity;
    e
}

fn allowed(ts: DateTime<Utc>, n: u64) -> Count {
    Count {
        ts,
        host: "vps-a".into(),
        source: "pangolin".into(),
        category: Category::Network,
        action: "request.allowed".into(),
        outcome: Outcome::Success,
        severity: Severity::Debug,
        n,
    }
}

fn stats_query(since: DateTime<Utc>, until: DateTime<Utc>, bucket: Bucket, group_by: &str) -> StatsQuery {
    StatsQuery {
        filter: EventFilter { since: Some(since), until: Some(until), ..Default::default() },
        group_by: Some(group_by.into()),
        bucket: Some(bucket),
    }
}

#[tokio::test]
async fn rollups_count_new_events_and_counters() {
    let (_dir, store) = open();
    let hour = DateTime::from_timestamp(Utc::now().timestamp().div_euclid(3600) * 3600 - 3600, 0).unwrap();
    let mut dup = at(hour + Duration::seconds(30), "access", Severity::Info);
    dup.fingerprint = Some("fp".into());
    let batch = WriteBatch {
        events: vec![dup.clone(), at(hour + Duration::seconds(90), "access", Severity::Warn)],
        counts: vec![allowed(hour + Duration::seconds(10), 5), allowed(hour + Duration::seconds(70), 2)],
        ..Default::default()
    };
    store.write(batch).await.unwrap();
    // The duplicate isn't counted again
    let mut again = dup.clone();
    again.id = Uuid::now_v7();
    put(&store, vec![again]).await;

    let s = store.stats(stats_query(hour, hour + Duration::minutes(3), Bucket::Minute, "action")).await.unwrap();
    assert_eq!(s.start, hour);
    assert_eq!(s.buckets, 3);
    assert_eq!(s.group_by, vec![Dimension::Action]);
    assert_eq!(s.total, 9);
    assert_eq!(s.series[0].group[&Dimension::Action], "request.allowed");
    assert_eq!(s.series[0].counts, vec![5, 2, 0]);
    assert_eq!(s.series[1].counts, vec![1, 1, 0]);

    let s = store.stats(stats_query(hour, hour + Duration::hours(1), Bucket::Hour, "severity")).await.unwrap();
    let by_sev: Vec<(&str, u64)> = s.series.iter().map(|s| (s.group[&Dimension::Severity].as_str(), s.total)).collect();
    assert_eq!(by_sev, vec![("debug", 7), ("info", 1), ("warn", 1)]);

    // Filters apply to rollups too
    let mut q = stats_query(hour, hour + Duration::hours(1), Bucket::Hour, "");
    q.filter.severity = Some(Severity::Info);
    let s = store.stats(q).await.unwrap();
    assert_eq!(s.series.len(), 1);
    assert!(s.series[0].group.is_empty());
    assert_eq!(s.total, 2);
}

#[tokio::test]
async fn stats_for_a_week() {
    let (_dir, store) = open();
    let now = Utc::now();
    let week_ago = now - Duration::days(7);
    // One denied and three allowed accesses every hour for a week
    let mut events = Vec::new();
    for h in 0..7 * 24 {
        let t = week_ago + Duration::hours(h) + Duration::minutes(1);
        events.push(at(t, "access", Severity::Warn));
        for _ in 0..3 {
            events.push(at(t, "access.ok", Severity::Notice));
        }
    }
    put(&store, events).await;

    let s = store.stats(stats_query(week_ago, now, Bucket::Hour, "action")).await.unwrap();
    assert_eq!(s.buckets, 7 * 24 + 1);
    assert_eq!(s.total, 4 * 7 * 24);
    assert_eq!(s.series[0].group[&Dimension::Action], "access.ok");
    assert_eq!(s.series[0].total, 3 * 7 * 24);
    assert_eq!(s.series[1].total, 7 * 24);
    assert!(s.series[1].counts.iter().all(|&n| n <= 1));

    let s = store.stats(stats_query(week_ago, now, Bucket::Day, "")).await.unwrap();
    assert_eq!(s.buckets, 8);
    assert_eq!(s.total, 4 * 7 * 24);

    // The bucket is picked from the range when left out
    let auto = StatsQuery { filter: EventFilter { since: Some(week_ago), ..Default::default() }, ..Default::default() };
    assert_eq!(store.stats(auto).await.unwrap().bucket, Bucket::Hour);
}

#[tokio::test]
async fn stats_keep_the_largest_series() {
    let (_dir, store) = open();
    let now = Utc::now();
    let mut events = Vec::new();
    for i in 0..25 {
        for _ in 0..=i {
            events.push(at(now - Duration::minutes(5), &format!("a{i:02}"), Severity::Info));
        }
    }
    put(&store, events).await;
    let s = store.stats(stats_query(now - Duration::hours(1), now, Bucket::Hour, "action")).await.unwrap();
    assert_eq!(s.series.len(), StatsQuery::MAX_SERIES);
    assert_eq!(s.series[0].group[&Dimension::Action], "a24");
    let other = s.series.last().unwrap();
    assert!(other.other && other.group.is_empty());
    // a00..a05 (1 + 2 + ... + 6) are summed into `other`
    assert_eq!(other.total, 21);
    assert_eq!(s.total, (1..=25).sum::<u64>());
}

#[tokio::test]
async fn stats_reject_what_rollups_cant_answer() {
    let (_dir, store) = open();
    let now = Utc::now();
    let bad = |q: StatsQuery| {
        let store = store.clone();
        async move { matches!(store.stats(q).await, Err(StoreError::BadQuery(_))) }
    };
    assert!(bad(stats_query(now - Duration::days(20), now, Bucket::FiveMinutes, "")).await, "minute rollups end");
    assert!(!bad(stats_query(now - Duration::days(20), now, Bucket::Hour, "")).await);
    assert!(bad(stats_query(now, now - Duration::hours(1), Bucket::Hour, "")).await, "empty range");
    assert!(bad(stats_query(now - Duration::days(4), now, Bucket::Minute, "")).await, "too many buckets");
    assert!(bad(stats_query(now - Duration::hours(1), now, Bucket::Hour, "ip")).await);
    let mut q = stats_query(now - Duration::hours(1), now, Bucket::Hour, "");
    q.filter.actor = Some("alice".into());
    assert!(bad(q).await);
}

#[tokio::test]
async fn prune_deletes_old_data_and_keeps_sequence_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.db");
    let store = Store::open(&path).unwrap();
    let now = Utc::now();
    let old_raw = NewRaw { recv: now - Duration::days(20), ..NewRaw::new("p", "text/plain", b"old".to_vec()) };
    let mut old = at(now - Duration::days(400), "old", Severity::Info);
    old.raw_ref = Some(old_raw.id);
    old.attrs.insert("word".into(), json!("ancient"));
    store.write(WriteBatch { raw: Some(old_raw), events: vec![old], ..Default::default() }).await.unwrap();
    let new_raw = NewRaw::new("p", "text/plain", b"new".to_vec());
    let mut recent = at(now - Duration::days(1), "recent", Severity::Info);
    recent.raw_ref = Some(new_raw.id);
    store.write(WriteBatch { raw: Some(new_raw), events: vec![recent], ..Default::default() }).await.unwrap();

    let cutoffs = Cutoffs {
        events: now - Duration::days(365),
        raw: now - Duration::days(14),
        minute_rollups: now - Duration::days(14),
        hour_rollups: now - Duration::days(365),
    };
    let pruned = store.prune(cutoffs).await.unwrap();
    assert_eq!(pruned.events, 1);
    assert_eq!(pruned.raw, 1);
    // The old event's minute and hour rows, and the recent one's minute row is kept
    assert_eq!(pruned.rollups, 2);
    assert_eq!(
        list(&store, EventQuery::default()).await.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
        ["recent"]
    );
    assert!(list(&store, search("ancient")).await.is_empty());
    assert_eq!(raw_count(&store, "SELECT count(*) FROM raw"), 1);
    assert_eq!(raw_count(&store, "SELECT count(*) FROM rollup_1m"), 1);
    assert_eq!(store.prune(cutoffs).await.unwrap(), Pruned::default());

    // Pruning everything doesn't make sequence numbers start over
    let all = Cutoffs { events: now, ..cutoffs };
    store.prune(all).await.unwrap();
    drop(store);
    let store = Store::open(&path).unwrap();
    put(&store, vec![event("next", None)]).await;
    assert_eq!(store.head_seq().await.unwrap(), 3);
}

#[test]
fn migrates_from_version_1() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.db");
    let mut a = event("access", Some("fp-a"));
    a.ts = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    a.origin = Some(Origin { ip: Some("198.51.100.7".parse().unwrap()), ..Default::default() });
    let mut b = event("request.denied", Some("fp-b"));
    b.ts = a.ts + Duration::minutes(90);
    b.attrs.insert("path".into(), json!("/wp-login.php"));
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL; {} CREATE TABLE raw (id TEXT PRIMARY KEY, recv INTEGER NOT NULL, \
             source TEXT NOT NULL, content_type TEXT NOT NULL, body BLOB NOT NULL) WITHOUT ROWID; \
             CREATE TABLE checkpoints (source TEXT PRIMARY KEY, value TEXT NOT NULL, updated INTEGER NOT NULL) \
             WITHOUT ROWID; PRAGMA user_version = 1;",
            schema::V1
        ))
        .unwrap();
        for e in [&b, &a] {
            conn.execute(
                "INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11)",
                rusqlite::params![
                    e.id.to_string(),
                    e.ts.timestamp_millis(),
                    e.recv.timestamp_millis(),
                    e.host,
                    e.source,
                    e.category.as_str(),
                    e.action,
                    "unknown",
                    1,
                    e.fingerprint,
                    serde_json::to_string(e).unwrap()
                ],
            )
            .unwrap();
        }
        conn.execute("INSERT INTO checkpoints VALUES ('src', '7', 0)", []).unwrap();
    }

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let store = Store::open(&path).unwrap();
        assert_eq!(list(&store, EventQuery::default()).await, vec![b.clone(), a.clone()]);
        assert_eq!(store.checkpoint("src").await.unwrap().as_deref(), Some("7"));
        // Sequence numbers follow ID order
        let seqs: Vec<_> = store.events_after(0, EventFilter::default(), 10).await.unwrap();
        assert_eq!(seqs.iter().map(|s| (s.seq, s.event.id)).collect::<Vec<_>>(), vec![(1, a.id), (2, b.id)]);
        assert_eq!(list(&store, search("wp-login")).await, vec![b.clone()]);
        assert_eq!(
            list(&store, filter(EventFilter { ip: Some("198.51.100.7".into()), ..Default::default() })).await,
            vec![a.clone()]
        );
        let s = store.stats(stats_query(a.ts - Duration::hours(1), b.ts + Duration::hours(1), Bucket::Hour, "")).await;
        assert_eq!(s.unwrap().total, 2);
        // Still deduplicates by the migrated fingerprints, and numbering continues
        assert_eq!(put(&store, vec![event("access", Some("fp-a")), event("new", None)]).await.inserted, 1);
        assert_eq!(store.head_seq().await.unwrap(), 3);
    });
    let auto_vacuum: i64 =
        Connection::open(&path).unwrap().pragma_query_value(None, "auto_vacuum", |r| r.get(0)).unwrap();
    assert_eq!(auto_vacuum, 2, "incremental");
    // Reopening a migrated database is a no-op
    drop(Store::open(&path).unwrap());
}

#[test]
fn reopening_keeps_data_and_rejects_newer_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.db");
    drop(Store::open(&path).unwrap());
    drop(Store::open(&path).unwrap());
    let auto_vacuum: i64 =
        Connection::open(&path).unwrap().pragma_query_value(None, "auto_vacuum", |r| r.get(0)).unwrap();
    assert_eq!(auto_vacuum, 2, "incremental");
    Connection::open(&path).unwrap().pragma_update(None, "user_version", 99).unwrap();
    assert!(matches!(Store::open(&path), Err(StoreError::SchemaVersion { found: 99, .. })));
}

#[tokio::test]
async fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.db");
    // Left world-readable by an earlier version
    std::fs::write(&path, "").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let store = Store::open(&path).unwrap();
    store
        .write(WriteBatch { events: vec![Event::new("h", "s", Category::Auth, "a")], ..Default::default() })
        .await
        .unwrap();
    for file in ["events.db", "events.db-wal", "events.db-shm"] {
        let mode = std::fs::metadata(dir.path().join(file)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{file}");
    }
}

#[tokio::test]
async fn trim_deletes_the_least_important_data_first() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("events.db")).unwrap();
    let start = Utc::now() - chrono::Duration::days(1);
    let mut n = 0u32;
    for chunk in 0..16 {
        let mut events = Vec::new();
        for i in 0..250u32 {
            let mut e = Event::new("h", "s", Category::Auth, "a");
            e.ts = start + chrono::Duration::seconds(i64::from(n));
            n += 1;
            e.severity = if i % 10 == 0 { Severity::Warn } else { Severity::Info };
            e.attrs.insert("text".into(), format!("{:x}", scramble(n)).repeat(12).into());
            events.push(e);
        }
        let body: Vec<u8> = (0..20_000u32).map(|i| scramble(i.wrapping_mul(31) ^ chunk) as u8).collect();
        let raw = NewRaw::new("s", "text/plain", body);
        store.write(WriteBatch { raw: Some(raw), events, ..Default::default() }).await.unwrap();
    }
    let full = store.size().await.unwrap();
    assert_eq!(store.trim(full).await.unwrap(), Trimmed::default(), "at the limit");

    let first = store.trim(full - 4096).await.unwrap();
    assert_eq!(first.raw, 16, "payloads go first");
    assert!(store.size().await.unwrap() < full);

    let limit = full / 2;
    let t = store.trim(limit).await.unwrap();
    assert!(t.events > 0 && t.raw == 0, "{t:?}");
    assert!(store.size().await.unwrap() <= limit / 10 * 9);
    let count = async |severity: Severity| {
        let filter = EventFilter { severity: Some(severity), ..Default::default() };
        store.events_after(0, filter, 10_000).await.unwrap().len()
    };
    assert_eq!(count(Severity::Warn).await, 400, "warnings outlive info events");
    let left = count(Severity::Debug).await;
    assert_eq!(left, 4000 - first.events - t.events);
    // The newest are the ones left
    let newest = store.events(EventQuery { limit: Some(1), ..Default::default() }).await.unwrap().events;
    assert_eq!(newest[0].ts.timestamp(), start.timestamp() + 3999);

    // Too small for anything: everything goes, and it ends
    store.trim(1).await.unwrap();
    assert_eq!(count(Severity::Debug).await, 0);
}

/// A cheap scrambler, so test data doesn't compress or deduplicate
fn scramble(n: u32) -> u64 {
    let mut x = u64::from(n).wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
