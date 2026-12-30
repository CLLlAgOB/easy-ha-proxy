//! Persistent SQLite `security.db`, a line-for-line port of Python
//! `guardd.storage.SecurityDatabase`. Same schema (v3), same queries, same
//! ordering -- the score depends on the order events are read in.

use crate::constants::{
    utc_now, DECISION_REASON_MAX_BYTES, EVENT_BAN_APPLIED, EVENT_BAN_LIFTED, EVENT_LEGACY_BAN,
    EVENT_LEGACY_BAN_LIFTED, EVENT_QUERY_INJECTION, EVENT_SCANNER_DECISIVE, EVENT_SCANNER_PATH,
    QUALITY_AT_ONCE_SECONDS, QUALITY_NETWORKS_SHOWN, QUALITY_NETWORK_MIN,
};
use crate::haconfig::decision_summary;
use crate::scoring::{enforceable, StoredEvent, Verdict};
use crate::watchers::{Episode, RATE_WARNING};
use regex::Regex;
use rusqlite::types::Value as SqlValue;
use rusqlite::{
    params, params_from_iter, Connection, ErrorCode, OpenFlags, OptionalExtension, Row,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub const SCHEMA_VERSION: i64 = 3;
pub const MAX_PATH_LENGTH: usize = 200;
pub const MANUAL_BAN_REPLACED_MARGIN: i64 = 120;
/// A held manual ban's seen_at is written at most this often (the engine
/// keeps the exact time in memory and writes it at shutdown).
pub const MANUAL_SEEN_WRITE_SECONDS: i64 = 300;
/// How far ahead of the wall clock a stored stamp may be before it is taken
/// for one written by a clock that has since been stepped back.
pub const CLOCK_SLACK_SECONDS: i64 = 300;
/// Event cooldowns are kept this long: the longest cooldown is 6 h.
pub const COOLDOWN_KEEP_SECONDS: i64 = 86400;
const OWN_BAN_DETAILS: [&str; 3] = ["code=40", "code=41", "code=50"];
const SIGNATURE_EVENTS_SORTED: [&str; 3] = [
    EVENT_QUERY_INJECTION,
    EVENT_SCANNER_PATH,
    EVENT_SCANNER_DECISIVE,
];

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS ip_state (
        ip               TEXT PRIMARY KEY,
        family           INTEGER NOT NULL,
        enforceable      INTEGER NOT NULL,
        first_seen       INTEGER NOT NULL,
        last_seen        INTEGER NOT NULL,
        excluded         INTEGER NOT NULL DEFAULT 0,
        exclusion_reason TEXT    NOT NULL DEFAULT '',
        banned_until     INTEGER NOT NULL DEFAULT 0,
        ban_code         INTEGER NOT NULL DEFAULT 0,
        authenticated_at INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS idx_ip_state_banned ON ip_state (banned_until) WHERE banned_until > 0",
    "CREATE INDEX IF NOT EXISTS idx_ip_state_first_seen ON ip_state (first_seen, ip)",
    "CREATE TABLE IF NOT EXISTS security_events (
        id         INTEGER PRIMARY KEY,
        ts         INTEGER NOT NULL,
        ip         TEXT    NOT NULL,
        event_type TEXT    NOT NULL,
        source     TEXT    NOT NULL,
        site       TEXT    NOT NULL DEFAULT '',
        category   TEXT    NOT NULL DEFAULT '',
        detail     TEXT    NOT NULL DEFAULT '',
        handled    INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON security_events (ip, ts)",
    "CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events (ts)",
    "CREATE TABLE IF NOT EXISTS event_cooldowns (
        fingerprint TEXT PRIMARY KEY,
        last_ts     INTEGER NOT NULL
    ) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS guard_state (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS rate_warnings (
        id           INTEGER PRIMARY KEY,
        ip           TEXT    NOT NULL,
        site         TEXT    NOT NULL,
        trust        TEXT    NOT NULL,
        rate_limit   INTEGER NOT NULL,
        window_s     INTEGER NOT NULL,
        enforced     INTEGER NOT NULL DEFAULT 1,
        started      INTEGER NOT NULL,
        ended        INTEGER NOT NULL,
        peak         INTEGER NOT NULL,
        over_limit   INTEGER NOT NULL,
        requests     INTEGER NOT NULL,
        rate_limited INTEGER NOT NULL DEFAULT 0,
        banned       INTEGER NOT NULL DEFAULT 0,
        rate_ban     INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE INDEX IF NOT EXISTS idx_rate_warnings_ended ON rate_warnings (ended)",
    "CREATE TABLE IF NOT EXISTS manual_bans (
        ip          TEXT    PRIMARY KEY,
        placed_at   INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL,
        seen_at     INTEGER NOT NULL,
        reasserted  INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS ban_decisions (
        id       INTEGER PRIMARY KEY,
        ts       INTEGER NOT NULL,
        ip       TEXT    NOT NULL,
        action   TEXT    NOT NULL,
        source   TEXT    NOT NULL,
        code     INTEGER NOT NULL DEFAULT 0,
        until    INTEGER NOT NULL DEFAULT 0,
        strike   INTEGER NOT NULL DEFAULT 0,
        score    INTEGER NOT NULL DEFAULT 0,
        policy   TEXT    NOT NULL DEFAULT '',
        outcome  TEXT    NOT NULL,
        reason   TEXT    NOT NULL DEFAULT '{}'
    )",
    "CREATE INDEX IF NOT EXISTS idx_ban_decisions_ip ON ban_decisions (ip, ts)",
    // Every cycle asks for the pending ones; without this it scanned and
    // sorted the whole table (up to 20000 rows with their reasons).
    "CREATE INDEX IF NOT EXISTS idx_ban_decisions_pending ON ban_decisions (ts) WHERE outcome = 'pending'",
    // Every address seen signed in (tbl_ip_auth), with or without a finding.
    // ip_state.authenticated_at only reached addresses that already had a
    // row, i.e. a finding before the sign-in, so the trust after a sign-in
    // lapsed with tbl_ip_auth's entry for everyone else. A table of its own
    // rather than ip_state rows: those would join the enforcement sweep.
    // Created here, not by a schema version bump, so an older guardd still
    // opens the database after a rollback.
    "CREATE TABLE IF NOT EXISTS sign_ins (
        ip TEXT    PRIMARY KEY,
        at INTEGER NOT NULL
    ) WITHOUT ROWID",
];

/// A signed-in address is written again only once its record is this old:
/// the trust it gives lasts days, and the table is touched every cycle.
pub const SIGN_IN_REFRESH_SECONDS: i64 = 3600;

const RATE_WARNING_COLUMNS: [&str; 14] = [
    "ip",
    "site",
    "trust",
    "rate_limit",
    "window_s",
    "enforced",
    "started",
    "ended",
    "peak",
    "over_limit",
    "requests",
    "rate_limited",
    "banned",
    "rate_ban",
];

pub type DbResult<T> = Result<T, String>;

/// Set once SQLite has called the database damaged; serve.rs clears it when
/// it opens one and leaves the next start a check when it is set.
pub static DAMAGE_SEEN: AtomicBool = AtomicBool::new(false);

fn e(err: rusqlite::Error) -> String {
    if matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
    ) {
        DAMAGE_SEEN.store(true, Ordering::SeqCst);
    }
    err.to_string()
}

// Every statement goes through the connection's prepared-statement cache:
// the engine runs the same few dozen queries every cycle and for every
// finding, and compiling each again cost a fifth of an idle cycle.
fn ex(conn: &Connection, sql: &str, p: impl rusqlite::Params) -> rusqlite::Result<usize> {
    conn.prepare_cached(sql)?.execute(p)
}

fn qr<T, F>(conn: &Connection, sql: &str, p: impl rusqlite::Params, f: F) -> rusqlite::Result<T>
where
    F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
{
    conn.prepare_cached(sql)?.query_row(p, f)
}

/// A manual ban as remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManualBan {
    pub placed_at: i64,
    pub expires_at: i64,
    pub seen_at: i64,
    pub reasserted: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Decision<'a> {
    pub code: i64,
    pub until: i64,
    pub strike: i64,
    pub score: i64,
    pub policy: &'a str,
    pub reason: Option<Value>,
}

/// A JSON object row from named columns.
fn row_object(row: &Row<'_>, names: &[&str]) -> rusqlite::Result<Value> {
    let mut m = Map::new();
    for (i, name) in names.iter().enumerate() {
        let v: SqlValue = row.get(i)?;
        m.insert((*name).to_string(), sql_to_json(v));
    }
    Ok(Value::Object(m))
}

fn sql_to_json(v: SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(i) => json!(i),
        SqlValue::Real(f) => json!(f),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!(String::from_utf8_lossy(&b)),
    }
}

fn parse_reason(text: &str) -> Value {
    match serde_json::from_str::<Value>(text) {
        Ok(v @ Value::Object(_)) => v,
        _ => json!({}),
    }
}

/// Python's `json.dumps(obj, sort_keys=True, ensure_ascii=False)`, compact
/// separators aside: keys sorted at every level.
pub fn sorted_json(v: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let ordered: BTreeMap<&String, Value> =
                    m.iter().map(|(k, v)| (k, sort(v))).collect();
                let mut out = Map::new();
                for (k, v) in ordered {
                    out.insert(k.clone(), v);
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    python_json(&sort(v))
}

/// Serialise like Python's default `json.dumps` (", " and ": " separators),
/// so stored text matches what the Python daemon wrote.
pub fn python_json(v: &Value) -> String {
    let mut out = String::new();
    write_py(v, &mut out);
    out
}

fn write_py(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            out.push('{');
            for (i, (k, val)) in m.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push_str(": ");
                write_py(val, out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, val) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py(val, out);
            }
            out.push(']');
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64().filter(|_| n.is_f64()) {
                if f.fract() == 0.0 && f.is_finite() && f.abs() < 1e16 {
                    out.push_str(&format!("{f:.1}"));
                } else {
                    out.push_str(&n.to_string());
                }
            } else {
                out.push_str(&n.to_string());
            }
        }
        other => out.push_str(&other.to_string()),
    }
}

pub struct SecurityDatabase {
    conn: Mutex<Connection>,
    pub path: PathBuf,
    /// The last stats() answer and when: /health is asked on every Prometheus
    /// scrape, and the counts scan the whole events table.
    stats_cache: Mutex<Option<(i64, Value)>>,
    /// Hash of the value last written per guard_state key: a value that did
    /// not change (the log cursor on a quiet minute, an unchanged detection
    /// blob) is not committed again. Read and written under `conn`.
    state_written: Mutex<HashMap<String, u64>>,
}

fn value_hash(value: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

/// How long a stats() answer is reused.
pub const STATS_CACHE_SECONDS: i64 = 60;

impl SecurityDatabase {
    pub fn open(path: impl AsRef<Path>) -> DbResult<Self> {
        let p = path.as_ref().to_path_buf();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|err| format!("mkdir failed: {err}"))?;
        }
        let fresh = !p.exists();
        let conn = Connection::open(&p).map_err(|err| format!("sqlite open failed: {err}"))?;
        if fresh {
            conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")
                .map_err(e)?;
        }
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; \
             PRAGMA cache_size=-8192; PRAGMA journal_size_limit=8388608;",
        )
        .map_err(e)?;
        // About 45 distinct statements: the default of 16 would evict on every cycle.
        conn.set_prepared_statement_cache_capacity(64);
        let db = Self {
            conn: Mutex::new(conn),
            path: p,
            stats_cache: Mutex::new(None),
            state_written: Mutex::new(HashMap::new()),
        };
        db.migrate()?;
        Ok(db)
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `PRAGMA quick_check(1)`: Ok(None) when the file is sound, Ok(Some)
    /// with what it found when damaged, Err when the check itself could not
    /// run (which says nothing about the file).
    pub fn quick_check(&self) -> DbResult<Option<String>> {
        let answer: String = self
            .lock()
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
            .map_err(e)?;
        Ok((answer != "ok").then_some(answer))
    }

    /// Tests: every later write fails, as on a full disk or a read-only file.
    #[cfg(test)]
    pub(crate) fn refuse_writes(&self) {
        self.lock().execute_batch("PRAGMA query_only = ON").unwrap();
    }

    fn migrate(&self) -> DbResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        for stmt in SCHEMA {
            ex(&tx, stmt, []).map_err(e)?;
        }
        let current: Option<i64> = qr(&tx, "SELECT version FROM schema_version", [], |r| r.get(0))
            .optional()
            .map_err(e)?;
        match current {
            None => {
                // An older database can have tables but no version row.
                // CREATE TABLE IF NOT EXISTS does not add their new columns.
                add_column(
                    &tx,
                    "security_events",
                    "handled",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
                add_column(
                    &tx,
                    "ip_state",
                    "authenticated_at",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
                ex(
                    &tx,
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    params![SCHEMA_VERSION],
                )
                .map_err(e)?;
            }
            Some(v) if v > SCHEMA_VERSION => {
                return Err(format!(
                    "security database schema v{v} is newer than the supported v{SCHEMA_VERSION}"
                ));
            }
            Some(mut v) => {
                while v < SCHEMA_VERSION {
                    match v + 1 {
                        2 => add_column(
                            &tx,
                            "security_events",
                            "handled",
                            "INTEGER NOT NULL DEFAULT 0",
                        )?,
                        3 => add_column(
                            &tx,
                            "ip_state",
                            "authenticated_at",
                            "INTEGER NOT NULL DEFAULT 0",
                        )?,
                        _ => {}
                    }
                    v += 1;
                }
                ex(&tx, "UPDATE schema_version SET version = ?1", params![v]).map_err(e)?;
            }
        }
        tx.commit().map_err(e)
    }

    pub fn get_state(&self, key: &str, default: &str) -> String {
        self.read_state(key)
            .ok()
            .flatten()
            .unwrap_or_else(|| default.to_string())
    }

    /// `get_state` for a value that must not be mistaken for missing.
    pub fn read_state(&self, key: &str) -> DbResult<Option<String>> {
        qr(
            &self.lock(),
            "SELECT value FROM guard_state WHERE key = ?1",
            params![key],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(e)
    }

    fn written(&self) -> MutexGuard<'_, HashMap<String, u64>> {
        self.state_written.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set_state(&self, key: &str, value: &str) -> DbResult<()> {
        self.set_states(&[(key.to_string(), value.to_string())])
    }

    /// Write the values that changed since they were last written, in one
    /// transaction.
    pub fn set_states(&self, values: &[(String, String)]) -> DbResult<()> {
        let mut conn = self.lock();
        let mut written = self.written();
        let changed: Vec<(&String, &String, u64)> = values
            .iter()
            .map(|(k, v)| (k, v, value_hash(v)))
            .filter(|(k, _, h)| written.get(*k) != Some(h))
            .collect();
        if changed.is_empty() {
            return Ok(());
        }
        let tx = conn.transaction().map_err(e)?;
        for (k, v, _) in &changed {
            ex(
                &tx,
                "INSERT INTO guard_state (key, value) VALUES (?1, ?2) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        for (k, _, h) in changed {
            written.insert(k.clone(), h);
        }
        Ok(())
    }

    pub fn observe_ip(&self, ip: &str, ts: i64, verdict: &Verdict) -> DbResult<()> {
        let Ok(addr) = ip.parse::<IpAddr>() else {
            return Ok(());
        };
        let family = if addr.is_ipv4() { 4 } else { 6 };
        ex(
            &self.lock(),
            "INSERT INTO ip_state \
                 (ip, family, enforceable, first_seen, last_seen, excluded, exclusion_reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT (ip) DO UPDATE SET last_seen = excluded.last_seen, \
                 excluded = excluded.excluded, exclusion_reason = excluded.exclusion_reason",
            params![
                ip,
                family,
                i64::from(enforceable(ip)),
                ts,
                ts,
                i64::from(verdict.excluded),
                verdict.reason
            ],
        )
        .map(|_| ())
        .map_err(e)
    }

    /// Write events; `detail` is cut to the path limit like Python.
    pub fn record_events(&self, events: &[NewEvent]) -> DbResult<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        for ev in events {
            ex(&tx,
                "INSERT INTO security_events (ts, ip, event_type, source, site, category, detail, handled) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    ev.ts,
                    ev.ip,
                    ev.event_type,
                    ev.source,
                    ev.site,
                    ev.category,
                    truncate(&ev.detail, MAX_PATH_LENGTH),
                    i64::from(ev.handled)
                ],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok(events.len())
    }

    pub fn record_authenticated(&self, ips: &[String], ts: i64) -> DbResult<usize> {
        if ips.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        let mut updated = 0;
        for ip in ips {
            updated += ex(
                &tx,
                "UPDATE ip_state SET authenticated_at = ?1 \
                 WHERE ip = ?2 AND authenticated_at <= ?1 - ?3",
                params![ts, ip, SIGN_IN_REFRESH_SECONDS],
            )
            .map_err(e)?;
            // Kept for every signed-in address; rewritten at most hourly.
            ex(
                &tx,
                "INSERT INTO sign_ins (ip, at) VALUES (?1, ?2) \
                 ON CONFLICT (ip) DO UPDATE SET at = excluded.at \
                 WHERE sign_ins.at <= excluded.at - ?3",
                params![ip, ts, SIGN_IN_REFRESH_SECONDS],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok(updated)
    }

    /// When the address was last seen signed in, 0 if never (within retention).
    /// The engine reads it through `ip_facts`; this is for the tests.
    #[cfg(test)]
    pub fn signed_in_at(&self, ip: &str) -> i64 {
        qr(
            &self.lock(),
            "SELECT MAX(COALESCE((SELECT authenticated_at FROM ip_state WHERE ip = ?1), 0), \
                            COALESCE((SELECT at FROM sign_ins WHERE ip = ?1), 0))",
            params![ip],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
    }

    pub fn set_ban(&self, ip: &str, until: i64, code: i64, now: i64) -> DbResult<()> {
        self.exec(
            "UPDATE ip_state SET banned_until = ?1, ban_code = ?2, last_seen = ?3 WHERE ip = ?4",
            params![until, code, now, ip],
        )
    }

    pub fn clear_ban(&self, ip: &str) -> DbResult<()> {
        self.exec(
            "UPDATE ip_state SET banned_until = 0, ban_code = 0 WHERE ip = ?1",
            params![ip],
        )
    }

    fn exec(&self, sql: &str, p: impl rusqlite::Params) -> DbResult<()> {
        ex(&self.lock(), sql, p).map(|_| ()).map_err(e)
    }

    // -- ban decisions ------------------------------------------------------

    pub fn record_decision(
        &self,
        ip: &str,
        ts: i64,
        action: &str,
        source: &str,
        outcome: &str,
        d: Decision<'_>,
    ) -> DbResult<i64> {
        let reason = d.reason.unwrap_or_else(|| json!({}));
        let mut text = sorted_json(&reason);
        if text.len() > DECISION_REASON_MAX_BYTES {
            text = sorted_json(&json!({"truncated": true}));
        }
        let conn = self.lock();
        ex(
            &conn,
            "INSERT INTO ban_decisions \
             (ts, ip, action, source, code, until, strike, score, policy, outcome, reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                ts, ip, action, source, d.code, d.until, d.strike, d.score, d.policy, outcome, text
            ],
        )
        .map_err(e)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn settle_decision(&self, id: i64, outcome: &str) -> DbResult<()> {
        self.exec(
            "UPDATE ban_decisions SET outcome = ?1 WHERE id = ?2 AND outcome = 'pending'",
            params![outcome, id],
        )
    }

    pub fn commit_ban(
        &self,
        decision_id: i64,
        ip: &str,
        until: i64,
        code: i64,
        now: i64,
        detail: &str,
    ) -> DbResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        ex(
            &tx,
            "UPDATE ip_state SET banned_until = ?1, ban_code = ?2, last_seen = ?3 WHERE ip = ?4",
            params![until, code, now, ip],
        )
        .map_err(e)?;
        ex(&tx,
            "INSERT INTO security_events (ts, ip, event_type, source, site, category, detail, handled) \
             VALUES (?1, ?2, ?3, 'guardd', '', '', ?4, 0)",
            params![now, ip, EVENT_BAN_APPLIED, truncate(detail, MAX_PATH_LENGTH)],
        )
        .map_err(e)?;
        ex(
            &tx,
            "UPDATE ban_decisions SET outcome = 'applied' WHERE id = ?1 AND outcome = 'pending'",
            params![decision_id],
        )
        .map_err(e)?;
        tx.commit().map_err(e)
    }

    pub fn pending_decisions(&self, before: i64) -> DbResult<Vec<Value>> {
        self.rows(
            "SELECT id, ts, ip, code, until, strike, score FROM ban_decisions \
             WHERE outcome = 'pending' AND ts < ?1 ORDER BY ts",
            &[SqlValue::Integer(before)],
            &["id", "ts", "ip", "code", "until", "strike", "score"],
        )
    }

    fn rows(&self, sql: &str, args: &[SqlValue], names: &[&str]) -> DbResult<Vec<Value>> {
        Self::read_rows(&self.lock(), sql, args, names)
    }

    fn read_rows(
        conn: &Connection,
        sql: &str,
        args: &[SqlValue],
        names: &[&str],
    ) -> DbResult<Vec<Value>> {
        let mut stmt = conn.prepare_cached(sql).map_err(e)?;
        let mapped = stmt
            .query_map(params_from_iter(args.iter()), |r| row_object(r, names))
            .map_err(e)?;
        mapped.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    fn scalar_i64(&self, sql: &str, args: &[SqlValue]) -> i64 {
        qr(&self.lock(), sql, params_from_iter(args.iter()), |r| {
            r.get::<_, Option<i64>>(0)
        })
        .ok()
        .flatten()
        .unwrap_or(0)
    }

    const DECISION_COLUMNS: [&'static str; 12] = [
        "id", "ts", "ip", "action", "source", "code", "until", "strike", "score", "policy",
        "outcome", "reason",
    ];

    pub fn ban_decisions(&self, ip: &str, limit: i64) -> DbResult<Vec<Value>> {
        let mut rows = self.rows(
            "SELECT id, ts, ip, action, source, code, until, strike, score, policy, outcome, reason \
             FROM ban_decisions WHERE ip = ?1 ORDER BY ts DESC, id DESC LIMIT ?2",
            &[SqlValue::Text(ip.into()), SqlValue::Integer(limit)],
            &Self::DECISION_COLUMNS,
        )?;
        for row in rows.iter_mut() {
            let text = row["reason"].as_str().unwrap_or("{}").to_string();
            row["reason"] = parse_reason(if text.is_empty() { "{}" } else { &text });
        }
        Ok(rows)
    }

    pub fn decision_feed(&self, before: i64, limit: i64, actions: &[&str]) -> DbResult<Vec<Value>> {
        let mut clauses = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        if before > 0 {
            clauses.push("id < ?".to_string());
            values.push(SqlValue::Integer(before));
        }
        if !actions.is_empty() {
            clauses.push(format!(
                "action IN ({})",
                vec!["?"; actions.len()].join(", ")
            ));
            values.extend(actions.iter().map(|a| SqlValue::Text((*a).into())));
        }
        let where_ = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {} ", clauses.join(" AND "))
        };
        values.push(SqlValue::Integer(limit + 1));
        let sql = format!(
            "SELECT id, ts, ip, action, source, code, until, strike, score, policy, outcome, reason \
             FROM ban_decisions {where_}ORDER BY id DESC LIMIT ?"
        );
        let mut rows = self.rows(&sql, &values, &Self::DECISION_COLUMNS)?;
        for row in rows.iter_mut() {
            let obj = row.as_object_mut().expect("row object");
            let reason = obj
                .remove("reason")
                .and_then(|v| v.as_str().map(parse_reason))
                .unwrap_or_else(|| json!({}));
            obj.insert("summary".into(), decision_summary(&reason));
        }
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn adaptive_ban_history(
        &self,
        query: &str,
        since: i64,
        sort: &str,
        direction: &str,
        offset: i64,
        snapshot: i64,
        limit: i64,
        terms: &[String],
    ) -> DbResult<Value> {
        let column = match sort {
            "ts" | "ip" | "score" | "strike" | "until" => sort,
            _ => return Err("Invalid ban history sort".into()),
        };
        if direction != "asc" && direction != "desc" {
            return Err("Invalid ban history sort".into());
        }
        let snapshot = if snapshot != 0 {
            snapshot
        } else {
            self.scalar_i64("SELECT COALESCE(MAX(id), 0) FROM ban_decisions", &[])
        };
        let mut where_ = "source = 'adaptive' AND action = 'applied' AND outcome = 'applied' AND id <= ? AND ts >= ?".to_string();
        let mut values = vec![SqlValue::Integer(snapshot), SqlValue::Integer(since)];
        if !query.is_empty() {
            static TERM: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let term_re = TERM.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,64}$").expect("regex"));
            where_.push_str(" AND (instr(ip, ?) > 0 OR instr(lower(reason), lower(?)) > 0");
            values.push(SqlValue::Text(query.into()));
            values.push(SqlValue::Text(query.into()));
            for term in terms.iter().take(32).filter(|t| term_re.is_match(t)) {
                where_.push_str(" OR instr(lower(reason), lower(?)) > 0");
                values.push(SqlValue::Text(term.clone()));
            }
            where_.push(')');
        }
        // Built text (sort, direction, a term count): run without the
        // statement cache, which these one-off shapes would flush.
        let total = self
            .lock()
            .prepare(&format!(
                "SELECT COUNT(*) FROM ban_decisions WHERE {where_}"
            ))
            .and_then(|mut st| {
                st.query_row(params_from_iter(values.iter()), |r| {
                    r.get::<_, Option<i64>>(0)
                })
            })
            .ok()
            .flatten()
            .unwrap_or(0);
        let mut page = values.clone();
        page.push(SqlValue::Integer(limit));
        page.push(SqlValue::Integer(offset));
        let sql = format!(
            "SELECT id, ts, ip, until, strike, score, reason FROM ban_decisions \
             WHERE {where_} ORDER BY {column} {direction}, id {direction} LIMIT ? OFFSET ?"
        );
        let mut rows = {
            let conn = self.lock();
            let mut stmt = conn.prepare(&sql).map_err(e)?;
            let names = ["id", "ts", "ip", "until", "strike", "score", "reason"];
            let mapped = stmt
                .query_map(params_from_iter(page.iter()), |r| row_object(r, &names))
                .map_err(e)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(e)?
        };
        for row in rows.iter_mut() {
            let obj = row.as_object_mut().expect("row object");
            let reason = obj
                .remove("reason")
                .and_then(|v| v.as_str().map(parse_reason))
                .unwrap_or_else(|| json!({}));
            let cats = decision_summary(&reason)
                .get("categories")
                .cloned()
                .unwrap_or_else(|| json!([]));
            obj.insert("categories".into(), cats);
        }
        Ok(
            json!({"bans": rows, "total": total, "snapshot": snapshot, "offset": offset, "limit": limit}),
        )
    }

    pub fn adaptive_ban_detail(
        &self,
        decision_id: i64,
        ip: &str,
        at: i64,
        until: i64,
    ) -> DbResult<Option<Value>> {
        let (where_, values) = if decision_id != 0 {
            ("id = ?", vec![SqlValue::Integer(decision_id)])
        } else if until != 0 {
            (
                "ip = ? AND until = ?",
                vec![SqlValue::Text(ip.into()), SqlValue::Integer(until)],
            )
        } else {
            (
                "ip = ? AND ts = ?",
                vec![SqlValue::Text(ip.into()), SqlValue::Integer(at)],
            )
        };
        let sql = format!(
            "SELECT id, ts, ip, until, strike, score, reason FROM ban_decisions \
             WHERE {where_} AND source = 'adaptive' AND action = 'applied' AND outcome = 'applied' \
             ORDER BY id DESC LIMIT 1"
        );
        let mut rows = self.rows(
            &sql,
            &values,
            &["id", "ts", "ip", "until", "strike", "score", "reason"],
        )?;
        let Some(mut row) = rows.pop() else {
            return Ok(None);
        };
        let text = row["reason"].as_str().unwrap_or("{}").to_string();
        row["reason"] = parse_reason(if text.is_empty() { "{}" } else { &text });
        Ok(Some(row))
    }

    pub fn prune_decisions(&self, before: i64, keep: i64, now: i64) -> DbResult<i64> {
        let now = if now != 0 { now } else { utc_now() };
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        let mut deleted = ex(
            &tx,
            "DELETE FROM ban_decisions WHERE ts < ?1 AND until <= ?2",
            params![before, now],
        )
        .map_err(e)?;
        deleted += ex(
            &tx,
            "DELETE FROM ban_decisions WHERE until <= ?1 AND id NOT IN \
                 (SELECT id FROM ban_decisions ORDER BY ts DESC, id DESC LIMIT ?2)",
            params![now, keep],
        )
        .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(deleted as i64)
    }

    // -- the operator's bans -------------------------------------------------

    pub fn manual_bans(&self) -> DbResult<BTreeMap<String, ManualBan>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT ip, placed_at, expires_at, seen_at, reasserted FROM manual_bans",
            )
            .map_err(e)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    ManualBan {
                        placed_at: r.get(1)?,
                        expires_at: r.get(2)?,
                        seen_at: r.get(3)?,
                        reasserted: r.get(4)?,
                    },
                ))
            })
            .map_err(e)?;
        rows.collect::<Result<BTreeMap<_, _>, _>>().map_err(e)
    }

    pub fn note_manual_ban(&self, ip: &str, now: i64, expires_at: i64) -> DbResult<()> {
        self.exec(
            "INSERT INTO manual_bans (ip, placed_at, expires_at, seen_at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (ip) DO UPDATE SET seen_at = excluded.seen_at, \
             expires_at = CASE WHEN manual_bans.reasserted = 0 \
             AND excluded.expires_at > manual_bans.expires_at + ?5 \
             THEN excluded.expires_at ELSE manual_bans.expires_at END",
            params![ip, now, expires_at, now, MANUAL_BAN_REPLACED_MARGIN],
        )
    }

    pub fn write_manual_ban(
        &self,
        ip: &str,
        placed_at: i64,
        expires_at: i64,
        seen_at: i64,
        reasserted: i64,
    ) -> DbResult<()> {
        self.exec(
            "INSERT INTO manual_bans (ip, placed_at, expires_at, seen_at, reasserted) \
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (ip) DO UPDATE SET \
             placed_at = excluded.placed_at, expires_at = excluded.expires_at, \
             seen_at = excluded.seen_at, reasserted = excluded.reasserted",
            params![ip, placed_at, expires_at, seen_at, reasserted],
        )
    }

    pub fn mark_manual_reasserted(&self, ip: &str) -> DbResult<()> {
        self.exec(
            "UPDATE manual_bans SET reasserted = 1 WHERE ip = ?1",
            params![ip],
        )
    }

    pub fn forget_manual_ban(&self, ip: &str) -> DbResult<bool> {
        ex(
            &self.lock(),
            "DELETE FROM manual_bans WHERE ip = ?1",
            params![ip],
        )
        .map(|n| n > 0)
        .map_err(e)
    }

    pub(crate) fn scheduled_ban(&self, ip: &str) -> DbResult<Option<(i64, i64)>> {
        self.lock()
            .query_row(
                "SELECT banned_until, COALESCE(ban_code, 0) FROM ip_state WHERE ip = ?1 AND banned_until > 0",
                params![ip],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(e)
    }

    pub fn scheduled_bans(&self) -> DbResult<BTreeMap<String, i64>> {
        self.ip_pairs("SELECT ip, banned_until FROM ip_state WHERE banned_until > 0")
    }

    pub fn scheduled_ban_codes(&self) -> DbResult<BTreeMap<String, i64>> {
        self.ip_pairs("SELECT ip, COALESCE(ban_code, 0) FROM ip_state WHERE banned_until > 0")
    }

    fn ip_pairs(&self, sql: &str) -> DbResult<BTreeMap<String, i64>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(sql).map_err(e)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(e)?;
        rows.collect::<Result<BTreeMap<_, _>, _>>().map_err(e)
    }

    pub fn set_ban_code(&self, ip: &str, code: i64) -> DbResult<()> {
        self.exec(
            "UPDATE ip_state SET ban_code = ?1 WHERE ip = ?2",
            params![code, ip],
        )
    }

    pub fn last_ban_ts(&self, ip: &str) -> i64 {
        self.scalar_i64(
            "SELECT MAX(ts) FROM security_events WHERE ip = ?1 AND event_type = ?2",
            &[
                SqlValue::Text(ip.into()),
                SqlValue::Text(EVENT_BAN_APPLIED.into()),
            ],
        )
    }

    pub fn last_ban_detail(&self, ip: &str) -> String {
        qr(&self.lock(),
                "SELECT detail FROM security_events WHERE ip = ?1 AND event_type = ?2 ORDER BY ts DESC LIMIT 1",
                params![ip, EVENT_BAN_APPLIED],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten()
            .unwrap_or_default()
    }

    pub fn newest_finding_ts(&self, ip: &str) -> i64 {
        let mut args = vec![
            SqlValue::Text(ip.into()),
            SqlValue::Text(EVENT_BAN_APPLIED.into()),
            SqlValue::Text(EVENT_BAN_LIFTED.into()),
            SqlValue::Text(EVENT_LEGACY_BAN.into()),
        ];
        args.extend(OWN_BAN_DETAILS.iter().map(|d| SqlValue::Text((*d).into())));
        self.scalar_i64(
            "SELECT MAX(ts) FROM security_events WHERE ip = ? AND event_type NOT IN (?, ?) \
             AND NOT (event_type = ? AND detail IN (?,?,?))",
            &args,
        )
    }

    /// After `after` (the end of a ban): the longest quiet stretch, from
    /// `after` through each finding to the next, and the newest finding.
    /// None when there is none. Own ban bookkeeping is not a finding.
    pub fn finding_gaps_after(&self, ip: &str, after: i64) -> DbResult<Option<(i64, i64)>> {
        let mut args = vec![
            SqlValue::Integer(after),
            SqlValue::Text(ip.into()),
            SqlValue::Integer(after),
            SqlValue::Text(EVENT_BAN_APPLIED.into()),
            SqlValue::Text(EVENT_BAN_LIFTED.into()),
            SqlValue::Text(EVENT_LEGACY_BAN.into()),
        ];
        args.extend(OWN_BAN_DETAILS.iter().map(|d| SqlValue::Text((*d).into())));
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT MAX(gap), MAX(ts) FROM (\
                 SELECT ts, ts - LAG(ts, 1, ?) OVER (ORDER BY ts) AS gap \
                 FROM security_events WHERE ip = ? AND ts > ? \
                 AND event_type NOT IN (?, ?) AND NOT (event_type = ? AND detail IN (?,?,?)))",
            )
            .map_err(e)?;
        let row = stmt
            .query_row(params_from_iter(args.iter()), |r| {
                Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?))
            })
            .map_err(e)?;
        Ok(match row {
            (Some(gap), Some(newest)) => Some((gap, newest)),
            _ => None,
        })
    }

    /// Applied bans, oldest first, with the length each was given
    /// ("seconds=N" in the event's detail; 0 when the detail lacks it).
    pub fn ban_history(&self, ip: &str, limit: i64) -> DbResult<Vec<(i64, i64)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached("SELECT ts, detail FROM security_events WHERE ip = ?1 AND event_type = ?2 ORDER BY ts DESC LIMIT ?3")
            .map_err(e)?;
        let mut out: Vec<(i64, i64)> = stmt
            .query_map(params![ip, EVENT_BAN_APPLIED, limit], |r| {
                Ok((r.get::<_, i64>(0)?, ban_seconds(&r.get::<_, String>(1)?)))
            })
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?;
        out.sort_unstable();
        Ok(out)
    }

    pub fn ip_facts(&self, ip: &str) -> Value {
        self.rows(
            "SELECT s.first_seen, s.last_seen, s.excluded, s.exclusion_reason, \
             MAX(s.authenticated_at, COALESCE((SELECT g.at FROM sign_ins g WHERE g.ip = s.ip), 0)) \
             AS authenticated_at FROM ip_state s WHERE s.ip = ?1",
            &[SqlValue::Text(ip.into())],
            &[
                "first_seen",
                "last_seen",
                "excluded",
                "exclusion_reason",
                "authenticated_at",
            ],
        )
        .ok()
        .and_then(|mut r| r.pop())
        .unwrap_or_else(|| json!({}))
    }

    pub fn last_applied_ban(&self, ip: &str) -> Option<(i64, i64)> {
        qr(
            &self.lock(),
            "SELECT code, until FROM ban_decisions WHERE ip = ?1 AND action = 'applied' \
                 AND outcome = 'applied' ORDER BY ts DESC, id DESC LIMIT 1",
            params![ip],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn signature_paths_since(&self, ip: &str, since: i64) -> i64 {
        let mut args = vec![SqlValue::Text(ip.into()), SqlValue::Integer(since)];
        args.extend(
            SIGNATURE_EVENTS_SORTED
                .iter()
                .map(|s| SqlValue::Text((*s).into())),
        );
        self.scalar_i64(
            // A path counts once, with or without the " [answered NNN]" mark.
            "SELECT COUNT(DISTINCT CASE WHEN instr(detail, ' [answered ') > 0 \
             THEN substr(detail, 1, instr(detail, ' [answered ') - 1) ELSE detail END) \
             FROM security_events WHERE ip = ? AND ts > ? AND event_type IN (?,?,?)",
            &args,
        )
    }

    pub fn last_signature(&self, ip: &str, since: i64, until: i64) -> i64 {
        let mut args = vec![
            SqlValue::Text(ip.into()),
            SqlValue::Integer(since),
            SqlValue::Integer(until),
        ];
        args.extend(
            SIGNATURE_EVENTS_SORTED
                .iter()
                .map(|s| SqlValue::Text((*s).into())),
        );
        self.scalar_i64(
            "SELECT MAX(ts) FROM security_events WHERE ip = ? AND ts BETWEEN ? AND ? AND event_type IN (?,?,?)",
            &args,
        )
    }

    /// Newest first, at most `limit`: the order the score is computed in.
    pub fn events_for(&self, ip: &str, since: i64, limit: i64) -> DbResult<Vec<StoredEvent>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT ts, event_type, source, site, category, detail, handled \
                 FROM security_events WHERE ip = ?1 AND ts >= ?2 ORDER BY ts DESC, id DESC LIMIT ?3",
            )
            .map_err(e)?;
        let rows = stmt
            .query_map(params![ip, since, limit], |r| {
                Ok(StoredEvent {
                    ts: r.get(0)?,
                    event_type: r.get(1)?,
                    site: r.get(3)?,
                    category: r.get(4)?,
                    detail: r.get(5)?,
                    handled: r.get::<_, i64>(6)? != 0,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    /// Like events_for, but only events at or before `until`, newest first.
    pub fn events_until(
        &self,
        ip: &str,
        since: i64,
        until: i64,
        limit: i64,
    ) -> DbResult<Vec<StoredEvent>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT ts, event_type, site, category, detail, handled \
                 FROM security_events WHERE ip = ?1 AND ts >= ?2 AND ts <= ?3 \
                 ORDER BY ts DESC, id DESC LIMIT ?4",
            )
            .map_err(e)?;
        let rows = stmt
            .query_map(params![ip, since, until, limit], |r| {
                Ok(StoredEvent {
                    ts: r.get(0)?,
                    event_type: r.get(1)?,
                    site: r.get(2)?,
                    category: r.get(3)?,
                    detail: r.get(4)?,
                    handled: r.get::<_, i64>(5)? != 0,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    /// The same rows with `source`, as the API shows them.
    pub fn events_for_json(&self, ip: &str, since: i64, limit: i64) -> DbResult<Vec<Value>> {
        self.rows(
            "SELECT ts, event_type, source, site, category, detail, handled \
             FROM security_events WHERE ip = ?1 AND ts >= ?2 ORDER BY ts DESC, id DESC LIMIT ?3",
            &[
                SqlValue::Text(ip.into()),
                SqlValue::Integer(since),
                SqlValue::Integer(limit),
            ],
            &[
                "ts",
                "event_type",
                "source",
                "site",
                "category",
                "detail",
                "handled",
            ],
        )
    }

    pub fn active_addresses(&self, since: i64, limit: i64) -> DbResult<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached("SELECT ip, COUNT(*) AS hits FROM security_events WHERE ts >= ?1 GROUP BY ip ORDER BY hits DESC LIMIT ?2")
            .map_err(e)?;
        let rows = stmt
            .query_map(params![since, limit], |r| r.get::<_, String>(0))
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    /// Known addresses for the sweep, in (first_seen, ip) order after the
    /// cursor, seen since `active_since`: an address with no finding inside
    /// the scoring window scores nothing, so judging it again is wasted work
    /// (~4% of the table had events in a day on a production gateway).
    pub fn enforcement_addresses(
        &self,
        after: (i64, &str),
        before: i64,
        limit: i64,
        active_since: i64,
    ) -> DbResult<Vec<(i64, String)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT first_seen, ip FROM ip_state WHERE (first_seen, ip) > (?1, ?2) AND first_seen <= ?3 \
                 AND last_seen >= ?5 ORDER BY first_seen, ip LIMIT ?4",
            )
            .map_err(e)?;
        let rows = stmt
            .query_map(
                params![after.0, after.1, before, limit, active_since],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    pub fn recent_findings(&self, limit: i64) -> DbResult<Vec<(String, i64, String, bool)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT ip, ts, event_type, handled FROM security_events ORDER BY id DESC LIMIT ?1",
            )
            .map_err(e)?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? != 0,
                ))
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    pub fn cooldown_passed(&self, fingerprint: &str, ts: i64, window: i64) -> DbResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        let last: Option<i64> = qr(
            &tx,
            "SELECT last_ts FROM event_cooldowns WHERE fingerprint = ?1",
            params![fingerprint],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
        if let Some(last) = last {
            // A stamp ahead of the wall clock was written while the clock was
            // ahead (a board without a battery clock before its time sync, a
            // clock stepped back): it held every finding of that kind until
            // the clock caught up, possibly hours. It no longer counts.
            let from_the_future = last > crate::constants::utc_now() + CLOCK_SLACK_SECONDS;
            if ts - last < window && !from_the_future {
                return Ok(false);
            }
        }
        ex(
            &tx,
            "INSERT INTO event_cooldowns (fingerprint, last_ts) VALUES (?1, ?2) \
             ON CONFLICT (fingerprint) DO UPDATE SET last_ts = excluded.last_ts",
            params![fingerprint, ts],
        )
        .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(true)
    }

    /// Keep security_events and ip_state under a row limit: a scan from
    /// hundreds of thousands of addresses grew them without bound for the
    /// whole retention time. Only rows older than `keep_after` go, oldest
    /// first, down to 90% of the limit and at most CAP_ROWS_PER_PASS a pass.
    /// Kept: ban events and every finding of an address that was ever banned
    /// (the step ladder and the quality report read them); signature
    /// findings go only when the rest was not enough (they let a returning
    /// scanner be recognised); addresses with a sign-in. Returns (events,
    /// addresses) deleted.
    pub fn cap_rows(
        &self,
        max_events: i64,
        max_addresses: i64,
        keep_after: i64,
    ) -> DbResult<(i64, i64)> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        let count = |tx: &rusqlite::Transaction, sql: &str| -> DbResult<i64> {
            qr(tx, sql, [], |r| r.get(0)).map_err(e)
        };
        let cap = crate::constants::CAP_ROWS_PER_PASS;
        let mut events = 0i64;
        if count(&tx, "SELECT count(*) FROM security_events")? > max_events {
            for signatures in [false, true] {
                let total = count(&tx, "SELECT count(*) FROM security_events")?;
                // Signature findings only while still over the limit itself.
                if signatures && total <= max_events {
                    break;
                }
                let limit = (total - max_events * 9 / 10).min(cap - events);
                if limit <= 0 {
                    break;
                }
                let kinds = if signatures { "IN" } else { "NOT IN" };
                let sql = format!(
                    "DELETE FROM security_events WHERE id IN (SELECT id FROM security_events \
                     WHERE ts < ?1 AND event_type NOT IN (?2, ?3) \
                     AND event_type {kinds} (?4, ?5, ?6) \
                     AND NOT EXISTS (SELECT 1 FROM ban_decisions d \
                     WHERE d.ip = security_events.ip AND d.action = 'applied') \
                     ORDER BY ts LIMIT ?7)"
                );
                events += tx
                    .execute(
                        &sql,
                        params![
                            keep_after,
                            EVENT_BAN_APPLIED,
                            EVENT_BAN_LIFTED,
                            EVENT_SCANNER_PATH,
                            EVENT_SCANNER_DECISIVE,
                            EVENT_QUERY_INJECTION,
                            limit
                        ],
                    )
                    .map_err(e)? as i64;
            }
        }
        let mut addresses = 0i64;
        let total = count(&tx, "SELECT count(*) FROM ip_state")?;
        if total > max_addresses {
            addresses = ex(
                &tx,
                "DELETE FROM ip_state WHERE ip IN (SELECT ip FROM ip_state \
                 WHERE last_seen < ?1 AND banned_until = 0 AND authenticated_at = 0 \
                 AND NOT EXISTS (SELECT 1 FROM sign_ins g WHERE g.ip = ip_state.ip) \
                 ORDER BY last_seen LIMIT ?2)",
                params![keep_after, (total - max_addresses * 9 / 10).min(cap)],
            )
            .map_err(e)? as i64;
        }
        tx.commit().map_err(e)?;
        Ok((events, addresses))
    }

    pub fn apply_retention(
        &self,
        events_before: i64,
        bans_before: i64,
        sign_ins_before: i64,
        cooldowns_before: i64,
    ) -> DbResult<BTreeMap<String, i64>> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        let mut events = ex(
            &tx,
            "DELETE FROM security_events WHERE ts < ?1 AND event_type NOT IN (?2, ?3)",
            params![events_before, EVENT_BAN_APPLIED, EVENT_BAN_LIFTED],
        )
        .map_err(e)?;
        events += ex(
            &tx,
            "DELETE FROM security_events WHERE ts < ?1 AND event_type IN (?2, ?3)",
            params![bans_before, EVENT_BAN_APPLIED, EVENT_BAN_LIFTED],
        )
        .map_err(e)?;
        let cooldowns = ex(
            &tx,
            "DELETE FROM event_cooldowns WHERE last_ts < ?1",
            params![cooldowns_before],
        )
        .map_err(e)?;
        let addresses = ex(
            &tx,
            "DELETE FROM ip_state WHERE last_seen < ?1 AND banned_until = 0",
            params![events_before],
        )
        .map_err(e)?;
        let sign_ins = ex(
            &tx,
            "DELETE FROM sign_ins WHERE at < ?1",
            params![sign_ins_before],
        )
        .map_err(e)?;
        tx.commit().map_err(e)?;
        let mut out = BTreeMap::new();
        out.insert("events".to_string(), events as i64);
        out.insert("cooldowns".to_string(), cooldowns as i64);
        out.insert("addresses".to_string(), addresses as i64);
        out.insert("sign_ins".to_string(), sign_ins as i64);
        Ok(out)
    }

    // -- rate warnings --------------------------------------------------------

    pub fn record_rate_warnings(&self, episodes: &[Episode]) -> DbResult<usize> {
        if episodes.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        let sql = format!(
            "INSERT INTO rate_warnings ({}) VALUES ({})",
            RATE_WARNING_COLUMNS.join(", "),
            vec!["?"; RATE_WARNING_COLUMNS.len()].join(", ")
        );
        for ep in episodes {
            ex(
                &tx,
                &sql,
                params![
                    ep.ip,
                    ep.site,
                    ep.trust,
                    ep.limit,
                    ep.window,
                    i64::from(ep.enforced),
                    ep.started,
                    ep.ended,
                    ep.peak,
                    ep.over_limit,
                    ep.requests,
                    ep.rate_limited,
                    ep.banned,
                    i64::from(ep.rate_ban)
                ],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok(episodes.len())
    }

    pub fn rate_warnings(&self, limit: i64) -> DbResult<Vec<Value>> {
        let sql = format!(
            "SELECT {} FROM rate_warnings ORDER BY ended DESC, id DESC LIMIT ?1",
            RATE_WARNING_COLUMNS.join(", ")
        );
        let mut rows = self.rows(
            &sql,
            &[SqlValue::Integer(limit.max(1))],
            &RATE_WARNING_COLUMNS,
        )?;
        for row in rows.iter_mut() {
            let obj = row.as_object_mut().expect("row object");
            obj.insert("kind".into(), json!(RATE_WARNING));
            let limit = obj.remove("rate_limit").unwrap_or(Value::Null);
            obj.insert("limit".into(), limit);
            let window = obj.remove("window_s").unwrap_or(Value::Null);
            obj.insert("window".into(), window);
            let enforced = obj.get("enforced").and_then(Value::as_i64).unwrap_or(0) != 0;
            obj.insert("enforced".into(), json!(enforced));
            let rate_ban = obj.get("rate_ban").and_then(Value::as_i64).unwrap_or(0) != 0;
            obj.insert("rate_ban".into(), json!(rate_ban));
            obj.insert("open".into(), json!(false));
        }
        Ok(rows)
    }

    pub fn rate_warning_count(&self, since: i64) -> i64 {
        self.scalar_i64(
            "SELECT COUNT(*) FROM rate_warnings WHERE ended >= ?1",
            &[SqlValue::Integer(since)],
        )
    }

    pub fn prune_rate_warnings(&self, before: i64, keep: i64) -> DbResult<i64> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        let mut deleted = ex(
            &tx,
            "DELETE FROM rate_warnings WHERE ended < ?1",
            params![before],
        )
        .map_err(e)?;
        deleted += ex(&tx,
                "DELETE FROM rate_warnings WHERE id NOT IN (SELECT id FROM rate_warnings ORDER BY id DESC LIMIT ?1)",
                params![keep.max(0)],
            )
            .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(deleted as i64)
    }

    /// Give free pages back to the filesystem, only when more than a tenth
    /// of the file is free: in steady state new rows reuse them, and moving
    /// pages from the file's tail every five minutes was write churn.
    pub fn incremental_vacuum(&self, pages: i64) {
        let conn = self.lock();
        let get = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
        if get("PRAGMA freelist_count") * 10 <= get("PRAGMA page_count") {
            return;
        }
        let _ = crate::reqlog::incremental_vacuum(&conn, pages);
    }

    /// Write the exact last-seen time of held manual bans (at shutdown).
    pub fn touch_manual_bans(&self, seen: &HashMap<String, i64>) -> DbResult<()> {
        if seen.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(e)?;
        for (ip, at) in seen {
            ex(
                &tx,
                "UPDATE manual_bans SET seen_at = ?2 WHERE ip = ?1 AND seen_at < ?2",
                params![ip, at],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    // -- reporting --------------------------------------------------------------

    fn open_reader(&self) -> DbResult<Connection> {
        let reader = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(e)?;
        reader.busy_timeout(Duration::from_secs(5)).map_err(e)?;
        // One read transaction for the whole report: autocommit reads
        // could otherwise see different WAL snapshots mid-report. The
        // connection is read-only; dropping it rolls the transaction back.
        reader.execute_batch("BEGIN DEFERRED;").map_err(e)?;
        Ok(reader)
    }

    pub fn quality(&self, since: i64, now: i64) -> DbResult<Value> {
        // The report walks many bans. Keep the ingestion writer available
        // throughout these reads. In-memory test databases have one connection.
        let reader;
        let memory;
        let conn = if self.path == Path::new(":memory:") {
            memory = self.lock();
            &*memory
        } else {
            reader = self.open_reader()?;
            &reader
        };
        let bans = Self::read_rows(
            conn,
            "SELECT ip, ts, until, strike, score, reason FROM ban_decisions \
             WHERE action = 'applied' AND source = 'adaptive' AND ts >= ?1 ORDER BY ts",
            &[SqlValue::Integer(since)],
            &["ip", "ts", "until", "strike", "score", "reason"],
        )?;
        let first = conn
            .query_row("SELECT MIN(ts) FROM ban_decisions", [], |r| {
                r.get::<_, Option<i64>>(0)
            })
            .map_err(e)?;
        let operator_lifts = Self::read_rows(
            conn,
            "SELECT ip, ts FROM ban_decisions WHERE action = 'lifted' AND source = 'operator' AND ts >= ?1",
            &[SqlValue::Integer(since)],
            &["ip", "ts"],
        )?;
        let lifted_by_operator = operator_lifts.len();
        let mut lifted_ts_by_ip: HashMap<String, Vec<i64>> = HashMap::new();
        for row in &operator_lifts {
            lifted_ts_by_ip
                .entry(row["ip"].as_str().unwrap_or("").to_string())
                .or_default()
                .push(row["ts"].as_i64().unwrap_or(0));
        }
        let auth_at_by_ip: HashMap<String, i64> = Self::read_rows(
            conn,
            "SELECT ip, MAX(at) AS authenticated_at FROM ( \
                 SELECT ip, authenticated_at AS at FROM ip_state WHERE authenticated_at > 0 \
                 UNION ALL SELECT ip, at FROM sign_ins) GROUP BY ip",
            &[],
            &["ip", "authenticated_at"],
        )?
        .into_iter()
        .map(|r| {
            (
                r["ip"].as_str().unwrap_or("").to_string(),
                r["authenticated_at"].as_i64().unwrap_or(0),
            )
        })
        .collect();
        let quiet = [
            EVENT_BAN_APPLIED,
            EVENT_BAN_LIFTED,
            EVENT_LEGACY_BAN,
            EVENT_LEGACY_BAN_LIFTED,
        ];
        let mut at_once = 0i64;
        let mut single = 0i64;
        let mut ended = 0i64;
        let mut came_back = 0i64;
        let mut seen = HashSet::new();
        for ban in &bans {
            let ip = ban["ip"].as_str().unwrap_or("");
            let ts = ban["ts"].as_i64().unwrap_or(0);
            let (first_ts, findings): (Option<i64>, i64) = qr(
                conn,
                "SELECT MIN(ts), COUNT(*) FROM security_events \
                 WHERE ip = ?1 AND ts BETWEEN ?2 AND ?3 AND event_type NOT IN (?4,?5,?6,?7)",
                params![
                    ip,
                    ts - 86400,
                    ts + 5,
                    quiet[0],
                    quiet[1],
                    quiet[2],
                    quiet[3]
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(e)?;
            if let Some(f) = first_ts {
                at_once += i64::from(ts - f <= QUALITY_AT_ONCE_SECONDS);
                single += i64::from(findings == 1);
            }
            let until = ban["until"].as_i64().unwrap_or(0);
            if 0 < until && until < now && seen.insert(ip) {
                ended += 1;
                let again: Option<i64> = qr(
                    conn,
                    "SELECT 1 FROM security_events WHERE ip = ?1 AND ts > ?2 \
                         AND event_type NOT IN (?3,?4,?5,?6) LIMIT 1",
                    params![ip, until, quiet[0], quiet[1], quiet[2], quiet[3]],
                    |r| r.get(0),
                )
                .optional()
                .map_err(e)?;
                came_back += i64::from(again.is_some());
            }
        }
        let mut sig_args = vec![SqlValue::Integer(since)];
        sig_args.extend(
            SIGNATURE_EVENTS_SORTED
                .iter()
                .map(|s| SqlValue::Text((*s).into())),
        );
        let unbanned: i64 = qr(
            conn,
            "SELECT COUNT(DISTINCT e.ip) FROM security_events e \
             WHERE e.ts >= ? AND e.handled = 0 AND e.event_type IN (?,?,?) \
             AND NOT EXISTS (SELECT 1 FROM ban_decisions d WHERE d.ip = e.ip AND d.action = 'applied')",
            params_from_iter(sig_args.iter()),
            |r| r.get(0),
        )
        .map_err(e)?;
        let addresses: HashSet<String> = bans
            .iter()
            .map(|b| b["ip"].as_str().unwrap_or("").to_string())
            .collect();
        let mut networks: HashMap<String, i64> = HashMap::new();
        for ip in &addresses {
            if let Some((head, _)) = ip.rsplit_once('.') {
                *networks.entry(format!("{head}.0/24")).or_insert(0) += 1;
            }
        }
        let mut crowded: Vec<(i64, String)> = networks
            .into_iter()
            .filter(|(_, c)| *c >= QUALITY_NETWORK_MIN)
            .map(|(n, c)| (c, n))
            .collect();
        crowded.sort_by(|a, b| b.cmp(a));
        let mut steps: BTreeMap<String, i64> = BTreeMap::new();
        let mut signal_stats: BTreeMap<String, [i64; 4]> = BTreeMap::new();
        for ban in &bans {
            *steps
                .entry(ban["strike"].as_i64().unwrap_or(0).to_string())
                .or_insert(0) += 1;
            let ip = ban["ip"].as_str().unwrap_or("");
            let ts = ban["ts"].as_i64().unwrap_or(0);
            let until = ban["until"].as_i64().unwrap_or(0).max(ts + 86400);
            let was_lifted = lifted_ts_by_ip
                .get(ip)
                .is_some_and(|l| l.iter().any(|t| ts <= *t && *t <= until));
            let auth_after = auth_at_by_ip.get(ip).copied().unwrap_or(0) > ts;
            let disputed = was_lifted || auth_after;
            let reason = parse_reason(ban["reason"].as_str().unwrap_or("{}"));
            let mut seen_signals: HashSet<String> = HashSet::new();
            if let Some(evidence) = reason.get("evidence").and_then(Value::as_array) {
                for item in evidence {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let ev = obj.get("event_type").and_then(Value::as_str).unwrap_or("");
                    if ev.is_empty() {
                        continue;
                    }
                    let cat = obj.get("category").and_then(Value::as_str).unwrap_or("");
                    seen_signals.insert(if cat.is_empty() {
                        ev.to_string()
                    } else {
                        format!("{ev}:{cat}")
                    });
                }
            }
            for sig in seen_signals {
                let entry = signal_stats.entry(sig).or_insert([0; 4]);
                entry[0] += 1;
                entry[1] += i64::from(was_lifted);
                entry[2] += i64::from(auth_after);
                entry[3] += i64::from(disputed);
            }
        }
        let mut by_signal: Vec<Value> = signal_stats
            .iter()
            .map(|(sig, st)| {
                let rate = if st[0] > 0 {
                    crate::livebuf::py_round((st[3] as f64 / st[0] as f64) * 1000.0) / 1000.0
                } else {
                    0.0
                };
                json!({
                    "signal": sig,
                    "bans": st[0],
                    "lifted_by_operator": st[1],
                    "authenticated_after": st[2],
                    "disputed": st[3],
                    "fp_rate": rate,
                })
            })
            .collect();
        by_signal.sort_by(|a, b| {
            let key = |v: &Value| {
                (
                    -v["disputed"].as_i64().unwrap_or(0),
                    -v["bans"].as_i64().unwrap_or(0),
                    v["signal"].as_str().unwrap_or("").to_string(),
                )
            };
            key(a).cmp(&key(b))
        });
        by_signal.truncate(25);
        let covered = (now - since.max(first.unwrap_or(now))).max(0);
        let bans_per_day = if covered >= 3600 {
            json!(
                crate::livebuf::py_round((bans.len() as f64 * 86400.0 / covered as f64) * 10.0)
                    / 10.0
            )
        } else {
            Value::Null
        };
        Ok(json!({
            "since": since,
            "until": now,
            "covered_seconds": covered,
            "bans": bans.len(),
            "banned_addresses": addresses.len(),
            "bans_per_day": bans_per_day,
            "decided_at_once": at_once,
            "on_a_single_finding": single,
            "steps": steps,
            "first_bans_ended": ended,
            "came_back_after_a_ban": came_back,
            "lifted_by_operator": lifted_by_operator,
            "probers_never_banned": unbanned,
            "networks": crowded.iter().take(QUALITY_NETWORKS_SHOWN)
                .map(|(c, n)| json!({"network": n, "addresses": c})).collect::<Vec<_>>(),
            "addresses_in_networks": crowded.iter().map(|(c, _)| c).sum::<i64>(),
            "by_signal": by_signal,
        }))
    }

    pub fn stats(&self) -> DbResult<Value> {
        let now = utc_now();
        let mut cache = self.stats_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, value)) = cache.as_ref() {
            if now - at < STATS_CACHE_SECONDS && now >= *at {
                return Ok(value.clone());
            }
        }
        let value = self.stats_uncached()?;
        *cache = Some((now, value.clone()));
        Ok(value)
    }

    fn stats_uncached(&self) -> DbResult<Value> {
        let conn = self.lock();
        let version: Option<i64> = qr(&conn, "SELECT version FROM schema_version", [], |r| {
            r.get(0)
        })
        .optional()
        .map_err(e)?;
        let (rows, oldest, newest): (i64, Option<i64>, Option<i64>) = qr(
            &conn,
            "SELECT COUNT(*), MIN(ts), MAX(ts) FROM security_events",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
        let (arows, excluded, unenf): (i64, Option<i64>, Option<i64>) = qr(
            &conn,
            "SELECT COUNT(*), SUM(CASE WHEN excluded = 1 THEN 1 ELSE 0 END), \
                 SUM(CASE WHEN enforceable = 0 THEN 1 ELSE 0 END) FROM ip_state",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
        let mut stmt = conn
            .prepare_cached("SELECT event_type, COUNT(*) AS value FROM security_events GROUP BY event_type ORDER BY value DESC LIMIT 20")
            .map_err(e)?;
        let mut by_type = Map::new();
        let rows_iter = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(e)?;
        for item in rows_iter {
            let (k, v) = item.map_err(e)?;
            by_type.insert(k, json!(v));
        }
        Ok(json!({
            "schema_version": version.unwrap_or(0),
            "events": {"rows": rows, "oldest_ts": oldest, "newest_ts": newest, "by_type": by_type},
            "addresses": {"rows": arows, "excluded": excluded.unwrap_or(0), "unenforceable": unenf.unwrap_or(0)},
        }))
    }

    pub fn storage(&self) -> Value {
        let size = |p: &Path| fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let database = size(&self.path);
        let wal = size(&self.path.with_file_name(format!("{name}-wal")));
        let shm = size(&self.path.with_file_name(format!("{name}-shm")));
        json!({
            "database_bytes": database,
            "wal_bytes": wal,
            "shm_bytes": shm,
            "total_bytes": database + wal + shm,
        })
    }
}

fn add_column(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    column: &str,
    definition: &str,
) -> DbResult<()> {
    let mut stmt = tx
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(e)?;
    let existing: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    if existing.iter().any(|c| c == column) {
        return Ok(());
    }
    // Built text, run once: not for the statement cache.
    tx.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
        [],
    )
    .map_err(e)?;
    Ok(())
}

pub fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The length a ban was given, from its BAN_APPLIED detail
/// ("score=60 seconds=3600 [...]"); 0 when the detail does not say.
fn ban_seconds(detail: &str) -> i64 {
    detail
        .split_whitespace()
        .find_map(|word| word.strip_prefix("seconds="))
        .and_then(|n| n.parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(0)
}

/// One event to write.
#[derive(Debug, Clone, Default)]
pub struct NewEvent {
    pub ts: i64,
    pub ip: String,
    pub event_type: String,
    pub source: String,
    pub site: String,
    pub category: String,
    pub detail: String,
    pub handled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> SecurityDatabase {
        let dir = std::env::temp_dir().join(format!("guardd-secdb-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        SecurityDatabase::open(dir.join("security.db")).expect("open")
    }

    #[test]
    fn events_come_back_newest_first() {
        let db = temp_db("order");
        let v = Verdict {
            excluded: false,
            reason: String::new(),
            source: String::new(),
        };
        db.observe_ip("203.0.113.5", 100, &v).unwrap();
        for ts in [100, 300, 200] {
            db.record_events(&[NewEvent {
                ts,
                ip: "203.0.113.5".into(),
                event_type: "SCANNER_PATH".into(),
                source: "t".into(),
                ..Default::default()
            }])
            .unwrap();
        }
        let ev = db.events_for("203.0.113.5", 0, 500).unwrap();
        assert_eq!(
            ev.iter().map(|e| e.ts).collect::<Vec<_>>(),
            vec![300, 200, 100]
        );
    }

    // A sign-in is remembered for an address with no ip_state row: the
    // row appears only with a finding, which a signed-in address does not
    // get while tbl_ip_auth still exempts it.
    #[test]
    fn sign_in_is_kept_without_a_finding_and_refreshed_hourly() {
        let db = temp_db("signin");
        let ip = "198.51.100.20".to_string();
        db.record_authenticated(std::slice::from_ref(&ip), 1_000)
            .unwrap();
        assert_eq!(db.signed_in_at(&ip), 1_000);
        // Every cycle sees the address again: no rewrite within the hour.
        db.record_authenticated(
            std::slice::from_ref(&ip),
            1_000 + SIGN_IN_REFRESH_SECONDS - 1,
        )
        .unwrap();
        assert_eq!(db.signed_in_at(&ip), 1_000);
        db.record_authenticated(std::slice::from_ref(&ip), 1_000 + SIGN_IN_REFRESH_SECONDS)
            .unwrap();
        assert_eq!(db.signed_in_at(&ip), 1_000 + SIGN_IN_REFRESH_SECONDS);

        // The finding comes later: its row reports the sign-in.
        let v = Verdict {
            excluded: false,
            reason: String::new(),
            source: String::new(),
        };
        db.observe_ip(&ip, 9_000, &v).unwrap();
        assert_eq!(
            db.ip_facts(&ip)["authenticated_at"],
            json!(1_000 + SIGN_IN_REFRESH_SECONDS)
        );

        // A value only in the old column (an older guardd wrote it) still counts.
        let old = "198.51.100.21".to_string();
        db.observe_ip(&old, 500, &v).unwrap();
        db.exec(
            "UPDATE ip_state SET authenticated_at = 700 WHERE ip = ?1",
            params![old],
        )
        .unwrap();
        assert_eq!(db.ip_facts(&old)["authenticated_at"], json!(700));
        assert_eq!(db.signed_in_at(&old), 700);

        let gone = db.apply_retention(0, 0, 2_000, 0).unwrap();
        assert_eq!(gone["sign_ins"], 0);
        let gone = db.apply_retention(0, 0, 10_000, 0).unwrap();
        assert_eq!(gone["sign_ins"], 1);
        assert_eq!(db.signed_in_at("198.51.100.20"), 0);
    }

    // The sweep reads only addresses seen inside the scoring window; the
    // rest score nothing however long they stay in ip_state.
    #[test]
    fn sweep_reads_only_recently_active_addresses() {
        let db = temp_db("sweep");
        let v = Verdict {
            excluded: false,
            reason: String::new(),
            source: String::new(),
        };
        db.observe_ip("203.0.113.1", 100, &v).unwrap(); // seen long ago
        db.observe_ip("203.0.113.2", 100, &v).unwrap();
        db.observe_ip("203.0.113.2", 9_000, &v).unwrap(); // seen again lately
        db.observe_ip("203.0.113.3", 9_500, &v).unwrap();
        let got: Vec<String> = db
            .enforcement_addresses((0, ""), 10_000, 100, 8_000)
            .unwrap()
            .into_iter()
            .map(|(_, ip)| ip)
            .collect();
        assert_eq!(
            got,
            vec!["203.0.113.2".to_string(), "203.0.113.3".to_string()]
        );
    }

    // /health's counts are reused for a minute.
    #[test]
    fn stats_are_cached_for_a_minute() {
        let db = temp_db("stats");
        let first = db.stats().unwrap();
        db.record_events(&[NewEvent {
            ts: 1,
            ip: "203.0.113.9".into(),
            event_type: "X".into(),
            source: "t".into(),
            ..Default::default()
        }])
        .unwrap();
        assert_eq!(db.stats().unwrap(), first, "cached answer");
        *db.stats_cache.lock().unwrap() = None;
        assert_ne!(
            db.stats().unwrap(),
            first,
            "recounted once the cache is gone"
        );
    }

    #[test]
    fn cooldown_and_decisions() {
        let db = temp_db("cool");
        assert!(db.cooldown_passed("k", 100, 60).unwrap());
        assert!(!db.cooldown_passed("k", 120, 60).unwrap());
        assert!(db.cooldown_passed("k", 161, 60).unwrap());
        let id = db
            .record_decision(
                "1.2.3.4",
                10,
                "applied",
                "adaptive",
                "pending",
                Decision {
                    code: 41,
                    until: 3610,
                    strike: 1,
                    score: 60,
                    policy: "legacy",
                    reason: Some(json!({"b": 1, "a": [1, 2]})),
                },
            )
            .unwrap();
        assert_eq!(db.pending_decisions(100).unwrap().len(), 1);
        db.settle_decision(id, "failed").unwrap();
        assert!(db.pending_decisions(100).unwrap().is_empty());
        let rows = db.ban_decisions("1.2.3.4", 5).unwrap();
        assert_eq!(rows[0]["reason"]["a"], json!([1, 2]));
    }

    #[test]
    fn python_json_format() {
        assert_eq!(
            sorted_json(&json!({"b": 1, "a": {"d": 2.5, "c": 3.0}})),
            r#"{"a": {"c": 3.0, "d": 2.5}, "b": 1}"#
        );
    }

    // Over the row limit, the oldest rows outside the kept window go first;
    // ban events stay.
    #[test]
    fn rows_over_the_limit_are_trimmed_oldest_first() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let mut events = Vec::new();
        for i in 0..100i64 {
            events.push(NewEvent {
                ts: 1000 + i,
                ip: format!("198.51.100.{}", i % 50),
                event_type: if i == 0 {
                    EVENT_BAN_APPLIED.into()
                } else if i % 2 == 0 {
                    "NOT_FOUND_ENUMERATION".into()
                } else {
                    "SCANNER_PATH".into()
                },
                source: "test".into(),
                category: String::new(),
                site: String::new(),
                detail: String::new(),
                handled: false,
            });
        }
        db.record_events(&events).unwrap();
        let (deleted, _) = db.cap_rows(50, 1_000_000, 1090).unwrap();
        let left: i64 = db
            .lock()
            .query_row("SELECT count(*) FROM security_events", [], |r| r.get(0))
            .unwrap();
        let ban_left: i64 = db
            .lock()
            .query_row(
                "SELECT count(*) FROM security_events WHERE event_type = ?1",
                [EVENT_BAN_APPLIED],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(deleted, 55);
        assert_eq!(left, 45);
        assert_eq!(ban_left, 1);
        let old_plain: i64 = db
            .lock()
            .query_row(
                "SELECT count(*) FROM security_events \
                 WHERE event_type = 'NOT_FOUND_ENUMERATION' AND ts < 1090",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old_plain, 0, "plain findings go before signature ones");
        assert_eq!(
            db.cap_rows(50, 1_000_000, 1090).unwrap(),
            (0, 0),
            "under the limit now"
        );
    }

    // A cooldown stamp from a clock that ran ahead no longer holds findings
    // until the clock catches up; an ordinary one still does.
    #[test]
    fn a_cooldown_from_the_future_does_not_hold() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let now = crate::constants::utc_now();
        assert!(db.cooldown_passed("a|X", now + 7200, 3600).unwrap());
        assert!(
            db.cooldown_passed("a|X", now, 3600).unwrap(),
            "stamp ahead of the clock"
        );
        assert!(
            !db.cooldown_passed("a|X", now + 60, 3600).unwrap(),
            "an ordinary cooldown holds"
        );
        assert_eq!(db.quick_check(), Ok(None));
    }

    // A value already written is not committed again; a changed one is.
    #[test]
    fn unchanged_state_is_not_written_again() {
        let db = temp_db("state-cache");
        db.set_state("k", "v").unwrap();
        ex(
            &db.lock(),
            "UPDATE guard_state SET value = 'x' WHERE key = 'k'",
            [],
        )
        .unwrap();
        db.set_state("k", "v").unwrap();
        assert_eq!(
            db.get_state("k", ""),
            "x",
            "the unchanged value was written"
        );
        db.set_states(&[("k".into(), "w".into()), ("j".into(), "1".into())])
            .unwrap();
        assert_eq!(db.get_state("k", ""), "w");
        assert_eq!(db.get_state("j", ""), "1");
    }

    // ip_state.authenticated_at moves at most hourly, like sign_ins.
    #[test]
    fn sign_in_stamps_are_written_hourly() {
        let db = temp_db("sign-in-hourly");
        let ip = "198.51.100.20".to_string();
        let v = Verdict {
            excluded: false,
            reason: String::new(),
            source: String::new(),
        };
        db.observe_ip(&ip, 1_000, &v).unwrap();
        let stamp = |db: &SecurityDatabase| -> i64 {
            qr(
                &db.lock(),
                "SELECT authenticated_at FROM ip_state WHERE ip = ?1",
                [&ip],
                |r| r.get(0),
            )
            .unwrap()
        };
        db.record_authenticated(std::slice::from_ref(&ip), 10_000)
            .unwrap();
        assert_eq!(stamp(&db), 10_000);
        db.record_authenticated(std::slice::from_ref(&ip), 10_600)
            .unwrap();
        assert_eq!(stamp(&db), 10_000);
        db.record_authenticated(std::slice::from_ref(&ip), 10_000 + SIGN_IN_REFRESH_SECONDS)
            .unwrap();
        assert_eq!(stamp(&db), 10_000 + SIGN_IN_REFRESH_SECONDS);
    }

    // Cooldowns go after their own cutoff (a day), not the events' one.
    #[test]
    fn cooldowns_have_their_own_cutoff() {
        let db = temp_db("cooldown-cutoff");
        assert!(db.cooldown_passed("old", 1_000, 60).unwrap());
        assert!(db.cooldown_passed("new", 90_000, 60).unwrap());
        let gone = db.apply_retention(0, 0, 0, 50_000).unwrap();
        assert_eq!(gone["cooldowns"], 1);
        assert!(
            db.cooldown_passed("old", 1_010, 60).unwrap(),
            "the old one was kept"
        );
        assert!(
            !db.cooldown_passed("new", 90_010, 60).unwrap(),
            "the new one was dropped"
        );
    }

    // Addresses whose sign-in lives in the sign_ins table (with ip_state.authenticated_at = 0)
    // must be kept when cap_rows trims ip_state.
    #[test]
    fn cap_rows_keeps_addresses_in_sign_ins_table() {
        let db = temp_db("cap-rows-signins");
        let v = Verdict {
            excluded: false,
            reason: String::new(),
            source: String::new(),
        };
        let signed = "203.0.113.10".to_string();
        let other = "203.0.113.11".to_string();
        db.record_authenticated(std::slice::from_ref(&signed), 1_000)
            .unwrap();
        db.observe_ip(&signed, 1_000, &v).unwrap();
        db.observe_ip(&other, 1_000, &v).unwrap();
        let (_, dropped) = db.cap_rows(1000, 1, 5_000).unwrap();
        assert_eq!(dropped, 1);
        assert!(
            !db.ip_facts(&signed).as_object().unwrap().is_empty(),
            "signed-in address must be kept in ip_state"
        );
        assert!(
            db.ip_facts(&other).as_object().unwrap().is_empty(),
            "unsigned address should be trimmed"
        );
    }

    #[test]
    fn quality_reader_sets_busy_timeout_and_read_transaction() {
        let db = temp_db("quality-reader");
        let reader = db.open_reader().expect("open_reader");
        let timeout: i64 = reader
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .expect("pragma busy_timeout");
        assert_eq!(timeout, 5000);
        assert!(!reader.is_autocommit(), "read transaction must be active");
        drop(reader);
        let report = db.quality(0, 1000).expect("quality");
        assert!(report.is_object());
    }
}
