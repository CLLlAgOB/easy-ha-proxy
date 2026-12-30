//! The adaptive protection engine: a port of Python `guardd.engine.GuardEngine`.
//!
//! Reads the HAProxy access log and stick tables, scores addresses from the
//! stored findings, and applies the ban policy -- the same decisions, the same
//! records and the same state keys as the Python daemon, so either can run on
//! the same `security.db`.

use crate::alerts::AlertClient;
use crate::constants::*;
use crate::context::{
    cursor_from_state, cursor_state, CatchAllPages, DetectionContext, LoginCorrelations,
    PathCandidates, UnknownHosts,
};
use crate::enforcer::{EnforcementQueue, Enforcer};
use crate::haconfig::{
    decision_summary, first_counter, legacy_ban_readings, normalize_host, read_site_names,
    read_thresholds, validate_trap_hosts, Tables, BAN_POLICY_LEGACY, BAN_POLICY_U02,
};
use crate::live::MinuteDigests;
use crate::livebuf::{
    host_memory_available, line_epoch, live_budget_ceiling, process_rss_bytes,
    service_memory_limit, LiveBuffer, LiveRecord, ENFORCEMENT_BATCH, ENFORCEMENT_CURSOR_KEY,
    ENFORCEMENT_QUEUE_LIMIT, ENFORCEMENT_RECOVERY_EVENTS, ENFORCEMENT_SWEEP_RESERVE,
    FAST_REACTION_TICK_SECONDS, LIVE_BUDGET_MAX_MIB, LIVE_BUDGET_MAX_SECONDS, LIVE_BUDGET_MIN_MIB,
    LIVE_BUDGET_STATE_KEY, LIVE_BUDGET_STEP_MIB, LIVE_FAST_TICK_SECONDS, LIVE_REFILL_BYTES,
    LIVE_REFILL_CHUNK_BYTES, LIVE_REFILL_FULL, MIB, SWEEP_EVERY_CYCLES,
};
use crate::parser::{is_unread_access_line, parse_access_line, ParsedRequest};
use crate::reqlog::RequestLog;
use crate::runtime::{
    list_tables_with_fill, parse_table, read_table, runtime_command, table_filter, GuardConfig,
    RuntimeError,
};
use crate::scoring::{enforceable, score_events, ExclusionModel, ScoreContribution, ScoringPolicy};
use crate::secdb::{
    Decision, NewEvent, SecurityDatabase, MANUAL_BAN_REPLACED_MARGIN, MANUAL_SEEN_WRITE_SECONDS,
};
use crate::shield::{shield_entries, PathShield, SHIELD_ENABLED_KEY};
use crate::signatures::{is_asset, SignatureEngine};
use crate::tracking::{IpActivity, IpMemory, LogCursor, SubnetCorrelator};
use crate::watchers::{
    BanPolicyWatch, HardFloorWatch, TrustedRates, BAN_POLICY_STATE_KEY, BAN_SNAPSHOTS_KEPT,
    LEGACY_LIFTS_PER_CYCLE, RATE_WARNINGS_KEEP_DAYS, RATE_WARNINGS_KEEP_ROWS,
    TRUST_AFTER_SIGN_IN_SECONDS,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// Errors the API maps to status codes, as the Python exceptions are.
#[derive(Debug)]
pub enum EngineError {
    /// ValueError: 400.
    Value(String),
    /// LookupError: 404.
    Lookup(String),
    /// LiveBudgetConflict: 409.
    Conflict(String),
    /// ManualBanRefused / OSError: 502.
    Refused(String),
    /// Anything else: 500.
    Other(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value(m)
            | Self::Lookup(m)
            | Self::Conflict(m)
            | Self::Refused(m)
            | Self::Other(m) => {
                write!(f, "{m}")
            }
        }
    }
}

impl From<String> for EngineError {
    fn from(m: String) -> Self {
        Self::Other(m)
    }
}

impl From<RuntimeError> for EngineError {
    fn from(e: RuntimeError) -> Self {
        Self::Refused(e.to_string())
    }
}

pub type EResult<T> = Result<T, EngineError>;

pub(crate) fn log_warn(msg: &str) {
    eprintln!("[WARNING] easy-ha-proxy-guardd: {msg}");
}

fn log_info(msg: &str) {
    eprintln!("[INFO] easy-ha-proxy-guardd: {msg}");
}

fn json_list_strings(raw: &str) -> Vec<String> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(String::from)
                    .unwrap_or_else(|| v.to_string())
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Everything `_emit` touches, kept apart so a finding can be written while
/// the address's activity is borrowed from the memory.
pub struct Sink {
    pub db: Arc<SecurityDatabase>,
    pub exclusions: ExclusionModel,
    pub queue: EnforcementQueue,
    pub subnets: SubnetCorrelator,
    pub promotions: Vec<String>,
    pub events_recorded: u64,
    pub policy: ScoringPolicy,
    pub ban_policy: &'static str,
}

impl Sink {
    pub fn scoring_policy(&self) -> ScoringPolicy {
        if self.ban_policy == BAN_POLICY_U02 {
            self.policy.u02()
        } else {
            self.policy.clone()
        }
    }

    fn queue_check(&mut self, ip: &str, event_type: &str, handled: bool) {
        if !is_weighted_event(event_type) {
            return;
        }
        if handled && !refusal_does_not_excuse(event_type) {
            return;
        }
        let urgent = self.scoring_policy().weight(event_type) >= WOULD_BAN_SCORE
            || event_type == EVENT_SUBNET_CAMPAIGN;
        self.queue.mark(ip, urgent);
    }

    /// Write one finding unless its cooldown holds; true when written.
    #[allow(clippy::too_many_arguments)]
    pub fn emit(
        &mut self,
        ip: &str,
        event_type: &str,
        now: i64,
        source: &str,
        category: &str,
        site: &str,
        detail: &str,
        handled: bool,
        fingerprint: Option<String>,
    ) -> Result<bool, String> {
        let window = cooldown_seconds(event_type);
        // A refused scan must not hold back the finding about a real one.
        let refused = if handled { "|1" } else { "" };
        let key = fingerprint.unwrap_or_else(|| format!("{ip}|{event_type}{refused}"));
        if !self.db.cooldown_passed(&key, now, window)? {
            return Ok(false);
        }
        let verdict = self.exclusions.verdict(ip);
        self.db.observe_ip(ip, now, &verdict)?;
        self.db.record_events(&[NewEvent {
            ts: now,
            ip: ip.into(),
            event_type: event_type.into(),
            source: source.into(),
            category: category.into(),
            site: site.into(),
            detail: detail.into(),
            handled,
        }])?;
        self.queue_check(ip, event_type, handled);
        self.events_recorded += 1;
        if is_weighted_event(event_type) {
            self.promotions.push(ip.to_string());
        }
        if !handled && is_subnet_campaign_trigger(event_type) {
            let (subnet, peers) = self.subnets.observe(ip, now);
            if peers >= self.subnets.min_ips {
                self.emit(
                    ip,
                    EVENT_SUBNET_CAMPAIGN,
                    now,
                    "guardd",
                    "subnet",
                    site,
                    &format!("subnet={subnet} peers={peers}"),
                    false,
                    Some(format!("{ip}|{EVENT_SUBNET_CAMPAIGN}|{subnet}")),
                )?;
            }
        }
        Ok(true)
    }
}

/// The reputation of one address, as `GuardEngine.reputation` returns it.
#[derive(Debug, Clone)]
pub struct Reputation {
    pub ip: String,
    pub score: i64,
    pub state: &'static str,
    pub recommended_action: &'static str,
    pub events_counted: usize,
    pub categories: HashMap<String, f64>,
    pub contributions: Vec<ScoreContribution>,
    pub enforceable: bool,
    pub excluded: bool,
    pub exclusion_reason: String,
    pub authenticated_at: i64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub event_count: usize,
    pub blockers: Vec<String>,
    pub would_ban: bool,
    pub banned_until: i64,
    pub likely_false_positive: bool,
    /// A finding worth a ban on its own is counted in the score: a sign-in
    /// from the address does not spare it then.
    pub decisive: bool,
}

fn round2(x: f64) -> f64 {
    crate::livebuf::py_round(x * 100.0) / 100.0
}

impl Reputation {
    pub fn to_json(&self, with_contributions: bool) -> Value {
        let cats: Map<String, Value> = self
            .categories
            .iter()
            .map(|(k, v)| (k.clone(), json!(round2(*v))))
            .collect();
        let mut v = json!({
            "ip": self.ip,
            "score": self.score,
            "state": self.state,
            "recommended_action": self.recommended_action,
            "events_counted": self.events_counted,
            "categories": cats,
            "enforceable": self.enforceable,
            "excluded": self.excluded,
            "exclusion_reason": self.exclusion_reason,
            "authenticated_at": self.authenticated_at,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "event_count": self.event_count,
            "blockers": self.blockers,
            "would_ban": self.would_ban,
            "banned_until": self.banned_until,
            "likely_false_positive": self.likely_false_positive,
        });
        if with_contributions {
            v["contributions"] = json!(self
                .contributions
                .iter()
                .map(|c| json!({
                    "ts": c.ts, "event_type": c.event_type, "category": c.category,
                    "points": round2(c.points), "reason": c.reason, "site": c.site, "detail": c.detail,
                }))
                .collect::<Vec<_>>());
        }
        v
    }
}

/// The mode chosen in the panel, else the deployed one.
pub fn effective_mode(db: &SecurityDatabase, config: &GuardConfig) -> String {
    let chosen = db.get_state("mode_override", "");
    if SUPPORTED_MODES.contains(&chosen.as_str()) {
        chosen
    } else {
        config.mode.clone()
    }
}

struct SiteNames {
    names: HashSet<String>,
    checked: Option<Instant>,
}

impl SiteNames {
    fn get(&mut self) -> &HashSet<String> {
        let due = match self.checked {
            None => true,
            Some(t) => t.elapsed().as_secs_f64() >= SITE_NAMES_RECHECK,
        };
        if due {
            self.checked = Some(Instant::now());
            self.names = read_site_names("");
        }
        &self.names
    }
}

#[derive(Debug, Clone)]
pub struct PendingAlert {
    pub rule: String,
    pub subject: String,
    pub active: Option<bool>,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct PreparedBan {
    ip: String,
    now: i64,
    duration: i64,
    code: i64,
    score: i64,
    after_page: bool,
    categories: String,
    decision: i64,
}

pub struct Engine {
    pub config: GuardConfig,
    pub db: Arc<SecurityDatabase>,
    pub sigs: Arc<RwLock<Arc<SignatureEngine>>>,
    pub requests: Arc<RwLock<Option<Arc<RequestLog>>>>,
    pub alerts: Option<Arc<AlertClient>>,
    pending_alerts: Vec<PendingAlert>,
    pub sink: Sink,
    pub enforcer: Enforcer,
    failing_reported: bool,
    /// The clear owed at start has not gone out yet (see report_failing).
    startup_clear: bool,
    started_at: i64,
    burst_bans: VecDeque<i64>,
    burst_reported: Option<i64>,
    pub ban_durations: Vec<i64>,
    pub ban_durations_changed_at: i64,
    /// When each long ban's tbl_ban entry was last written again (see
    /// entry_needs_renewal): at most every half hour, whatever the table's expire.
    pub ban_renewed_at: HashMap<String, i64>,
    pub shield: PathShield,
    pub first_step_page: bool,
    quality_cache: HashMap<i64, (i64, Value)>,
    pub shield_enabled: bool,
    pub detection: DetectionContext,
    pub login_correlations: LoginCorrelations,
    pub digests: MinuteDigests,
    pub trusted_rates: TrustedRates,
    pub hard_floor: HardFloorWatch,
    ban_policy_watch: BanPolicyWatch,
    pub legacy_bans: BTreeMap<String, i64>,
    pub legacy_lifted: u64,
    pub manual_restored: u64,
    pub memory: IpMemory,
    pub catch_all: CatchAllPages,
    pub candidates: PathCandidates,
    pub unknown_hosts: UnknownHosts,
    pub trap_hosts: BTreeSet<String>,
    site_names: SiteNames,
    pub cursor: LogCursor,
    /// The newest line stamp read from the log (0 = none yet); saved with
    /// the cursor.
    pub newest_line_ts: f64,
    /// Set at start when the log at the path is not the file the saved
    /// cursor points to: lines older than the newest one read before are
    /// skipped until the end of the file. A full restore puts yesterday's
    /// log back as a new file, and reading it again from the top fed a day
    /// of old requests to detection under today's clock.
    replay_before: Option<f64>,
    pub replay_skipped: u64,
    log_watch: LogWatch,
    pub live: Option<Arc<Mutex<LiveBuffer>>>,
    pub live_budget: Value,
    refill_resume: Option<(u64, u64, f64)>,
    pub unreadable_tables: BTreeSet<String>,
    /// tbl_ban's entries in use and size, and whether the fill warning is out.
    pub ban_table_fill: Option<(i64, i64)>,
    ban_table_warned: bool,
    cycle_bytes: usize,
    known_bans: BTreeSet<String>,
    legacy_observed: Vec<(String, i64)>,
    pub last_poll_ts: Option<i64>,
    /// The last cycle that ran to its end, failed or not.
    pub last_cycle_ts: Option<i64>,
    pub last_error: Option<String>,
    pub consecutive_failures: u64,
    pub polls_total: u64,
    pub lines_read: u64,
    pub lines_parsed: u64,
    /// Access lines no request could be read from: nothing looked at them.
    pub lines_unparsed: u64,
    pub excluded_observations: u64,
    enforcement_scan_after: (i64, String),
    enforcement_scan_before: i64,
    enforcement_checked: usize,
    /// Cycles since start; the periodic sweep runs every SWEEP_EVERY_CYCLES.
    sweep_cycle: u64,
    /// A full sweep is owed now: start, enforce switched on, a new ban policy,
    /// changed exclusion lists -- anything that can unblock a waiting address.
    pub sweep_forced: bool,
    /// The forced pass under way started from the first address.
    sweep_forced_running: bool,
    /// The queue's overflow count the last sweep saw: a rise means marks were
    /// dropped, and only a full sweep reaches those addresses.
    sweep_overflow_seen: u64,
    /// When each held manual ban was last seen in tbl_ban, exactly; the
    /// database copy is written at most every MANUAL_SEEN_WRITE_SECONDS.
    pub manual_seen: HashMap<String, i64>,
    /// Addresses with a finding read late (STALE_LINE_SECONDS), and that
    /// finding's time: their next ban decision scores them as of then.
    pub late_findings: HashMap<String, i64>,
    /// Addresses whose ban was placed or cleared by hand lately, and when:
    /// the manual-ban check works on a table read at the start of the cycle,
    /// and took a ban cleared since for a new one placed by hand, or dropped
    /// the record of one placed since as gone from the table.
    pub touched_by_hand: HashMap<String, i64>,
    /// When the cycle's tables were read (0: unknown, the cycle's clock).
    pub tables_read_at: i64,
    pub fast_enforcements: u64,
    pub running: Arc<AtomicBool>,
    pub lag_bytes: Arc<AtomicU64>,
}

/// One cycle's read of HAProxy's tables: the rows, the tables that could
/// not be read, and tbl_ban's (entries in use, size).
pub type TableRead = (Tables, BTreeSet<String>, Option<(i64, i64)>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Engine {
    /// The log cursor as saved in security.db, with the newest line stamp
    /// read (older binaries ignore the extra key).
    pub(super) fn cursor_json(&self) -> String {
        let mut state = cursor_state(&self.cursor);
        if self.newest_line_ts > 0.0 {
            state["newest"] = json!(self.newest_line_ts);
        }
        crate::secdb::python_json(&state)
    }

    /// How far behind the log's newest line the engine reads, in seconds:
    /// the age of the newest line read while more is waiting, else 0.
    pub fn lag_seconds(&self, now: i64) -> i64 {
        if self.cursor.lag_bytes == 0 || self.newest_line_ts <= 0.0 {
            return 0;
        }
        (now - self.newest_line_ts as i64).max(0)
    }

    /// Owe a full sweep, from the first address: something changed that can
    /// unblock an address anywhere in the table.
    pub fn force_sweep(&mut self) {
        self.sweep_forced = true;
        self.sweep_forced_running = false;
    }

    /// Whether this cycle sweeps, and whether it starts a forced pass from
    /// the first address (the caller resets its cursor then).
    pub(super) fn sweep_now(&mut self) -> (bool, bool) {
        self.sweep_cycle += 1;
        if self.sink.queue.overflowed > self.sweep_overflow_seen {
            self.sweep_overflow_seen = self.sink.queue.overflowed;
            self.force_sweep();
        }
        if self.sweep_forced && !self.sweep_forced_running {
            self.sweep_forced_running = true;
            return (true, true);
        }
        (
            self.sweep_forced || self.sweep_cycle.is_multiple_of(SWEEP_EVERY_CYCLES),
            false,
        )
    }

    /// A pass reached the end of the active addresses.
    pub(super) fn sweep_pass_done(&mut self) {
        if self.sweep_forced_running {
            self.sweep_forced = false;
            self.sweep_forced_running = false;
        }
    }

    pub fn new(
        config: GuardConfig,
        db: Arc<SecurityDatabase>,
        sigs: Arc<RwLock<Arc<SignatureEngine>>>,
        alerts: Option<Arc<AlertClient>>,
        requests: Arc<RwLock<Option<Arc<RequestLog>>>>,
    ) -> Self {
        let now = utc_now();
        let mut enforcer = Enforcer::new(&config, None);
        enforcer.mode = effective_mode(&db, &config);
        let ban_durations = load_ban_durations(&db);
        let ban_durations_changed_at = safe_int_str(&db.get_state(BAN_DURATIONS_CHANGED_KEY, "0"));
        let sig_snapshot = sigs.read().unwrap_or_else(|p| p.into_inner()).clone();
        let detection = DetectionContext::new(&db, &sig_snapshot, now);
        let login_correlations = LoginCorrelations::new(&config.authelia_log_file, &db, now);
        let mut unknown_hosts = UnknownHosts::default();
        if let Ok(v) = serde_json::from_str::<Value>(&db.get_state(UNKNOWN_HOSTS_KEY, "[]")) {
            unknown_hosts.restore(&v);
        }
        let trap_hosts: BTreeSet<String> = json_list_strings(&db.get_state(TRAP_HOSTS_KEY, "[]"))
            .into_iter()
            .collect();
        let mut candidates = PathCandidates::default();
        if let Ok(v) = serde_json::from_str::<Value>(&db.get_state(CANDIDATES_KEY, "[]")) {
            candidates.restore(&v);
        }
        let cursor_state: Value =
            serde_json::from_str(&db.get_state("log_cursor", "{}")).unwrap_or(json!({}));
        let cursor = cursor_from_state(&config.log_file, Some(&cursor_state));
        // A cursor saved without it (an older guardd, or no line read since
        // it started): the stamp of the last line before the saved offset,
        // while that file is still at the path.
        let saved_newest = cursor_state
            .get("newest")
            .and_then(Value::as_f64)
            .filter(|t| t.is_finite() && *t > 0.0)
            .or_else(|| last_stamp_before(&config.log_file, cursor.inode, cursor.offset))
            // Rotated while guardd was stopped: the cursor resumes from the
            // first generation, and its stamp is there.
            .or_else(|| {
                last_stamp_before(
                    &format!("{}.1", config.log_file),
                    cursor.inode,
                    cursor.offset,
                )
            })
            .unwrap_or(0.0);
        let replaced = cursor.inode != 0
            && stat_inode_size(&config.log_file).map(|(i, _)| i) != Some(cursor.inode);
        // A cursor without the stamp (saved by 1.3.3 or earlier, as in an
        // old backup put back by a restore): lines older than a quarter of
        // an hour before this start count as read already.
        let replay_before = if !replaced {
            None
        } else if saved_newest > 0.0 {
            Some(saved_newest)
        } else {
            Some((utc_now() - STALE_LINE_SECONDS) as f64)
        };
        let live = if config.live_buffer_records > 0 {
            Some(Arc::new(Mutex::new(LiveBuffer::new(
                config.live_buffer_records,
                config.live_buffer_seconds,
            ))))
        } else {
            None
        };
        let known_bans: BTreeSet<String> =
            json_list_strings(&db.get_state(KNOWN_BANS_STATE_KEY, "[]"))
                .into_iter()
                .collect();
        let legacy_observed = load_legacy_observed(&db);
        let (scan_after, scan_before) = {
            let scan: Value = serde_json::from_str(&db.get_state(ENFORCEMENT_CURSOR_KEY, "{}"))
                .unwrap_or(json!({}));
            let after = scan.get("after").and_then(Value::as_array);
            let a0 = after
                .and_then(|a| a.first())
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let a1 = after
                .and_then(|a| a.get(1))
                .map(|v| {
                    v.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| v.to_string())
                })
                .unwrap_or_default();
            let before = scan.get("before").and_then(Value::as_i64).unwrap_or(0);
            ((a0, a1), before)
        };
        let sink = Sink {
            db: db.clone(),
            exclusions: ExclusionModel::from_config(&config),
            queue: EnforcementQueue::new(config.max_tracked_ips.min(ENFORCEMENT_QUEUE_LIMIT)),
            subnets: SubnetCorrelator::default_config(),
            promotions: Vec::new(),
            events_recorded: 0,
            policy: ScoringPolicy::default(),
            ban_policy: BAN_POLICY_LEGACY,
        };
        let mut engine = Self {
            shield: PathShield::new(&config.haproxy_socket),
            first_step_page: db.get_state(FIRST_STEP_PAGE_KEY, "1") != "0",
            shield_enabled: db.get_state(SHIELD_ENABLED_KEY, "1") != "0",
            memory: IpMemory::new(config.max_tracked_ips, config.max_paths_per_ip),
            config,
            db,
            sigs,
            requests,
            alerts,
            pending_alerts: Vec::new(),
            sink,
            enforcer,
            // As if reported: the first healthy cycle of a process clears an
            // engine_failing alert left open by the one before it (a crash,
            // a watchdog restart, a database that would not open).
            failing_reported: true,
            startup_clear: true,
            started_at: 0,
            burst_bans: VecDeque::new(),
            burst_reported: None,
            ban_durations,
            ban_durations_changed_at,
            ban_renewed_at: HashMap::new(),
            quality_cache: HashMap::new(),
            detection,
            login_correlations,
            digests: MinuteDigests::new(),
            trusted_rates: TrustedRates::default(),
            hard_floor: HardFloorWatch::default(),
            ban_policy_watch: BanPolicyWatch::default(),
            legacy_bans: BTreeMap::new(),
            legacy_lifted: 0,
            manual_restored: 0,
            catch_all: CatchAllPages::default(),
            candidates,
            unknown_hosts,
            trap_hosts,
            site_names: SiteNames {
                names: HashSet::new(),
                checked: None,
            },
            cursor,
            newest_line_ts: saved_newest,
            replay_before,
            replay_skipped: 0,
            log_watch: LogWatch::default(),
            live,
            live_budget: json!({"budget_mib": 0, "revision": 0, "changed_at": 0}),
            refill_resume: None,
            unreadable_tables: BTreeSet::new(),
            ban_table_fill: None,
            ban_table_warned: false,
            cycle_bytes: 0,
            known_bans,
            legacy_observed,
            last_poll_ts: None,
            last_cycle_ts: None,
            last_error: None,
            consecutive_failures: 0,
            polls_total: 0,
            lines_read: 0,
            lines_parsed: 0,
            lines_unparsed: 0,
            excluded_observations: 0,
            enforcement_scan_after: scan_after,
            enforcement_scan_before: scan_before,
            sweep_cycle: 0,
            sweep_forced: true,
            sweep_forced_running: false,
            sweep_overflow_seen: 0,
            manual_seen: HashMap::new(),
            late_findings: HashMap::new(),
            touched_by_hand: HashMap::new(),
            tables_read_at: 0,
            enforcement_checked: 0,
            fast_enforcements: 0,
            running: Arc::new(AtomicBool::new(false)),
            lag_bytes: Arc::new(AtomicU64::new(0)),
        };
        engine.live_budget = engine.load_live_budget();
        engine.apply_live_budget_at_start();
        engine.recover_enforcement_checks();
        engine
    }

    fn sig(&self) -> Arc<SignatureEngine> {
        self.sigs.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn ban_policy(&self) -> &'static str {
        self.sink.ban_policy
    }

    pub fn scoring_policy(&self) -> ScoringPolicy {
        self.sink.scoring_policy()
    }

    fn queue_alert(
        &mut self,
        rule: &str,
        subject: &str,
        active: Option<bool>,
        summary: String,
        detail: String,
    ) {
        if self.alerts.is_none() {
            return;
        }
        self.pending_alerts.push(PendingAlert {
            rule: rule.to_string(),
            subject: subject.to_string(),
            active,
            summary,
            detail,
        });
    }

    pub fn take_pending_alerts(&mut self) -> Vec<PendingAlert> {
        std::mem::take(&mut self.pending_alerts)
    }

    /// Persist what a stop must not lose.
    pub fn stop(&mut self) {
        self.trusted_rates.finish_all();
        let finished = self.trusted_rates.take_finished();
        let _ = self.db.record_rate_warnings(&finished);
        let now = utc_now();
        if let Err(e) = self.detection.persist(now, true, &self.db) {
            log_warn(&format!("Could not save detection context: {e}"));
        }
        if let Err(e) = self.login_correlations.persist(now, &self.db) {
            log_warn(&format!("Could not save login correlations: {e}"));
        }
        let _ = self.db.set_state("log_cursor", &self.cursor_json());
        if let Err(e) = self.db.touch_manual_bans(&self.manual_seen) {
            log_warn(&format!(
                "Could not save when the manual bans were seen: {e}"
            ));
        }
    }
}

// -- state helpers ----------------------------------------------------------------

pub fn load_ban_durations(db: &SecurityDatabase) -> Vec<i64> {
    let raw = db.get_state(BAN_DURATIONS_KEY, "");
    if raw.is_empty() {
        return BAN_DURATIONS.to_vec();
    }
    match serde_json::from_str::<Value>(&raw)
        .map_err(|e| e.to_string())
        .and_then(|v| validate_ban_durations(&v))
    {
        Ok(steps) => steps,
        Err(e) => {
            log_warn(&format!(
                "stored ban durations are unusable ({e}); using defaults"
            ));
            BAN_DURATIONS.to_vec()
        }
    }
}

fn load_legacy_observed(db: &SecurityDatabase) -> Vec<(String, i64)> {
    match serde_json::from_str::<Value>(&db.get_state(LEGACY_OBSERVED_STATE_KEY, "{}")) {
        Ok(Value::Object(m)) => m
            .iter()
            .map(|(ip, code)| (ip.clone(), safe_int_value(Some(code))))
            .filter(|(_, c)| crate::watchers::is_legacy_code(*c))
            .collect(),
        _ => Vec::new(),
    }
}

pub fn dismissed_candidates(db: &SecurityDatabase) -> Vec<String> {
    json_list_strings(&db.get_state(CANDIDATES_DISMISSED_KEY, "[]"))
}

/// Hide a suggestion for good, or bring a hidden one back.
pub fn dismiss_candidate(
    db: &SecurityDatabase,
    path: &str,
    restore: bool,
    host: &str,
) -> EResult<Value> {
    let text = path.trim();
    if !text.starts_with('/') || text.chars().count() > CANDIDATE_MAX_PATH_LENGTH {
        return Err(EngineError::Value("expected a path".into()));
    }
    let key = if host.is_empty() {
        text.to_string()
    } else {
        let h = detection_host(host).map_err(EngineError::Value)?;
        serde_json::to_string(&json!([h, text])).unwrap_or_default()
    };
    let mut dismissed: Vec<String> = dismissed_candidates(db)
        .into_iter()
        .filter(|i| *i != key)
        .collect();
    if !restore {
        dismissed.push(key);
    }
    if dismissed.len() > CANDIDATES_MAX_DISMISSED {
        dismissed = dismissed[dismissed.len() - CANDIDATES_MAX_DISMISSED..].to_vec();
    }
    db.set_state(
        CANDIDATES_DISMISSED_KEY,
        &crate::secdb::python_json(&json!(dismissed)),
    )?;
    Ok(json!({"dismissed": dismissed}))
}

/// HAProxy's HTTP request counter (`pid`, `req_tot`) paired with the engine's
/// `lines_read` before the socket read, so a sample taken before a burst was
/// read from the log cannot become the baseline for the quiet spell after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CounterSample {
    pub pid: i64,
    pub requests: i64,
    pub lines_read: u64,
}

/// Whether the log stopped reaching the engine: no line read for
/// LOG_BLIND_SECONDS while HAProxy answered requests all along (its HTTP
/// frontends' `req_tot`, counted per process: a reload starts the count again).
#[derive(Debug, Default)]
pub(crate) struct LogWatch {
    lines_seen: u64,
    quiet_since: i64,
    base: Option<(i64, i64)>,
}

impl LogWatch {
    pub(crate) fn check(
        &mut self,
        now: i64,
        lines_read: u64,
        counters: Option<CounterSample>,
        cursor_error: Option<&str>,
        path: &str,
    ) -> Option<String> {
        let fresh = counters
            .filter(|c| c.lines_read == lines_read)
            .map(|c| (c.pid, c.requests));
        if lines_read != self.lines_seen || self.quiet_since == 0 || now < self.quiet_since {
            self.lines_seen = lines_read;
            self.quiet_since = now;
            self.base = fresh;
            return None;
        }
        let (pid, requests) = fresh?;
        let base = match self.base {
            Some((p, r)) if p == pid && r <= requests => r,
            _ => {
                self.base = Some((pid, requests));
                return None;
            }
        };
        let served = requests - base;
        let quiet = now - self.quiet_since;
        if quiet < LOG_BLIND_SECONDS || served < LOG_BLIND_MIN_REQUESTS {
            return None;
        }
        Some(format!(
            "HAProxy answered {served} requests in the last {} min, but no line reached {path}{}",
            quiet / 60,
            cursor_error.map(|e| format!(" ({e})")).unwrap_or_default()
        ))
    }
}

/// The stamp of the last whole line before `offset` in the file at `path`,
/// if that file is still `inode`.
fn last_stamp_before(path: &str, inode: u64, offset: u64) -> Option<f64> {
    if inode == 0 || offset == 0 || stat_inode_size(path).map(|(i, _)| i) != Some(inode) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let start = offset.saturating_sub(16 * 1024);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = vec![0u8; (offset - start) as usize];
    file.read_exact(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    text.trim_end_matches('\n')
        .rsplit('\n')
        .next()
        .and_then(line_epoch)
        .filter(|t| t.is_finite() && *t > 0.0)
}

#[cfg(unix)]
fn stat_inode_size(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.ino(), m.size()))
}

#[cfg(not(unix))]
fn stat_inode_size(path: &str) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (1, m.len()))
}

mod decisions;
mod ingest;
mod live;
mod shared;

pub use shared::{run, Shared};

#[cfg(test)]
mod tests;
