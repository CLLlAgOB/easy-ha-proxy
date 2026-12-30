//! Contextual detection, login correlations, catch-all pages, signature
//! candidates and unknown host names (Python `guardd.tracking`, the parts
//! beyond the per-IP memory and the log cursor).

use crate::constants::{
    address_key, default_weight, detection_host, is_served, CANDIDATE_MAX_ADDRESSES,
    CANDIDATE_MAX_PATHS, CANDIDATE_MAX_PATH_LENGTH, CANDIDATE_MAX_SERVED, CANDIDATE_MAX_STATUSES,
    CANDIDATE_MIN_ADDRESSES, CATCH_ALL_MAX_HOSTS, CATCH_ALL_MAX_SIZES, CATCH_ALL_MIN_PATHS,
    ENUMERATION_STATUSES, EVENT_LOW_AND_SLOW, EVENT_MASS_ENUM, EVENT_NOT_FOUND_ENUM,
    EVENT_QUERY_INJECTION, EVENT_RECURRING, EVENT_SCANNER_DECISIVE, EVENT_SCANNER_MULTI,
    EVENT_SCANNER_PATH, EVENT_SUBNET_CAMPAIGN, EVENT_WIDE_ENUM, LOW_AND_SLOW_MIN_CATEGORIES,
    LOW_AND_SLOW_MIN_HITS, LOW_AND_SLOW_WINDOW, MASS_ENUM_MIN, MULTI_CATEGORY_MIN,
    MULTI_CATEGORY_WINDOW, NOT_FOUND_MIN_DISTINCT, NOT_FOUND_WINDOW, RECURRING_GAP,
    RECURRING_WINDOW, SERVED_CATEGORY_MAX, SERVED_CATEGORY_REFRESH, SERVED_CATEGORY_TTL,
    SUBNET_CAMPAIGN_MIN_IPS, SUBNET_CAMPAIGN_WINDOW, UNKNOWN_HOSTS_MAX, WIDE_ENUM_MIN,
    WIDE_ENUM_WINDOW,
};
use crate::parser::{is_http_token, ParsedRequest, MAX_METHOD_LENGTH};
use crate::scoring::{ExclusionModel, ScoringPolicy};
use crate::secdb::SecurityDatabase;
use crate::signatures::{
    classify_raw_path, is_asset, is_proto_ua_mismatch, is_unusual_method_probe, normalize_path,
    SignatureEngine, MAX_HOST_LENGTH,
};
use crate::tracking::{hash32, LogCursor};
use hashlink::LinkedHashMap;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

pub const DETECTION_CONFIG_KEY: &str = "detection_context_v1";
/// The settings as they were stored when they could not be read whole.
pub const DETECTION_CONFIG_KEPT_KEY: &str = "detection_context_unreadable";
/// Which sites really have which probable kind of application.
pub const DETECTION_SERVED_KEY: &str = "detection_served_v1";
pub const DETECTION_STATS_KEY: &str = "detection_observations_v1";
pub const DETECTION_SLOW_KEY: &str = "detection_slow_v1";
pub const DETECTION_MAX_RULES: usize = 128;
pub const DETECTION_MAX_EXCEPTIONS: usize = 128;
pub const DETECTION_MAX_TRACKED: usize = 256;
/// (address, host) pairs the slow-enumeration tracker follows: a pair takes
/// a place only with its first missing page (404/410), so ordinary visitors
/// no longer pushed patient scanners out of 256 places shared by everyone.
pub const DETECTION_SLOW_TRACKED: usize = 4096;
/// The tracker is saved at most this often (it changes with every miss).
pub const DETECTION_SLOW_SAVE_SECONDS: i64 = 300;
pub const DETECTION_MAX_STATS: usize = 128;
pub const DETECTION_TTL: i64 = 24 * 3600;
pub const LOGIN_CORRELATIONS_KEY: &str = "detection_login_correlations_v1";

pub const DETECTION_NEW_RULES: [(&str, &str); 7] = [
    (
        "observe:sql-injection",
        "SQL query structure in a parameter; observation by default",
    ),
    (
        "observe:script-injection",
        "Script or event-handler markup in a parameter; observation by default",
    ),
    (
        "observe:encoded-sensitive-path",
        "A sensitive path appears after a second decode; observation by default",
    ),
    (
        "observe:service-api-probe",
        "Container, cloud metadata or diagnostic API route; observation by default",
    ),
    (
        "observe:proto-ua-mismatch",
        "Modern browser User-Agent over HTTP/1.0; observation by default",
    ),
    (
        "observe:unusual-method-probe",
        "Unusual or WebDAV HTTP method outside the host profile; observation by default",
    ),
    (
        "behavior:slow-enumeration",
        "24 distinct missing paths, 90% failures, three half-hour windows within six hours",
    ),
];
pub const DETECTION_WARNING_RULES: [(&str, &str); 3] = [
    (
        "auth:credential-spray",
        "Ten different usernames from one IP within fifteen minutes; observation by default, can count towards bans",
    ),
    (
        "auth:distributed-login",
        "Ten different IPs target one username within fifteen minutes; warning only",
    ),
    (
        "auth:failed-login-burst",
        "Twenty failed first-factor logins from one IP within fifteen minutes; warning only",
    ),
];

pub fn detection_profiles() -> Value {
    json!({
        "web": {"methods": ["GET", "HEAD", "POST"], "routes": []},
        "api": {"methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], "routes": ["/api"]},
        "webdav": {"methods": ["PROPFIND", "PROPPATCH", "REPORT", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"],
                   "routes": ["/remote.php/dav", "/ocs/v2.php", "/.well-known"]},
        "1c": {"methods": ["GET", "POST", "OPTIONS"], "routes": []},
        "docker": {"methods": ["GET", "POST", "DELETE"], "routes": ["/v1.47", "/containers", "/images", "/info", "/version", "/v2"]},
    })
}

fn is_new_rule(name: &str) -> bool {
    DETECTION_NEW_RULES.iter().any(|(n, _)| *n == name)
}

/// The login correlation that may count towards bans when the operator
/// says so; the other two stay warnings (a busy office NAT can reach them).
pub const ENFORCEABLE_LOGIN_RULE: &str = "auth:credential-spray";

fn is_warning_rule(name: &str) -> bool {
    name != ENFORCEABLE_LOGIN_RULE && DETECTION_WARNING_RULES.iter().any(|(n, _)| *n == name)
}

fn rx(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static regex"))
}

// ---------------------------------------------------------------------------
// Catch-all pages
// ---------------------------------------------------------------------------

/// Per host: response sizes that several scanner paths all received.
type SizesSeen = Vec<(u64, BTreeSet<u32>)>;

#[derive(Debug, Default)]
pub struct CatchAllPages {
    hosts: Vec<(String, SizesSeen)>,
}

impl CatchAllPages {
    pub fn known(&self, host: &str, size: u64) -> bool {
        self.hosts
            .iter()
            .find(|(h, _)| h == host)
            .and_then(|(_, sizes)| sizes.iter().find(|(s, _)| *s == size))
            .is_some_and(|(_, seen)| seen.len() >= CATCH_ALL_MIN_PATHS)
    }

    pub fn is_catch_all(&mut self, host: &str, size: u64, path: &str) -> bool {
        let pos = match self.hosts.iter().position(|(h, _)| h == host) {
            Some(p) => p,
            None => {
                self.hosts.push((host.to_string(), Vec::new()));
                while self.hosts.len() > CATCH_ALL_MAX_HOSTS {
                    self.hosts.remove(0);
                }
                self.hosts.len() - 1
            }
        };
        let entry = self.hosts.remove(pos);
        self.hosts.push(entry);
        let sizes = &mut self.hosts.last_mut().expect("just pushed").1;
        let spos = match sizes.iter().position(|(s, _)| *s == size) {
            Some(p) => p,
            None => {
                sizes.push((size, BTreeSet::new()));
                while sizes.len() > CATCH_ALL_MAX_SIZES {
                    sizes.remove(0);
                }
                sizes.len() - 1
            }
        };
        let item = sizes.remove(spos);
        sizes.push(item);
        let seen = &mut sizes.last_mut().expect("just pushed").1;
        if seen.len() < CATCH_ALL_MIN_PATHS {
            seen.insert(hash32(path));
        }
        seen.len() >= CATCH_ALL_MIN_PATHS
    }
}

// ---------------------------------------------------------------------------
// Applications a site really has
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct ServedCategory {
    last: i64,
    size: u64,
}

/// Per site: the probable categories it answered with a page of its own (a
/// 2xx that is not the catch-all page). Its redirects for that category (after a
/// sign-in, after a post is saved) are then the application at work. A site
/// that redirects every unknown path never serves one, so nothing is
/// excused there.
#[derive(Debug, Default)]
struct ServedCategories {
    seen: BTreeMap<(String, String), ServedCategory>,
}

impl ServedCategories {
    fn has(&self, host: &str, category: &str, now: i64) -> bool {
        self.seen
            .get(&(host.to_string(), category.to_string()))
            .is_some_and(|s| now - s.last <= SERVED_CATEGORY_TTL)
    }

    fn note(&mut self, host: &str, category: &str, size: u64, now: i64) {
        let key = (host.to_string(), category.to_string());
        // Renewed once a day, so the saved copy does not change every time.
        if let Some(s) = self.seen.get(&key) {
            if now - s.last < SERVED_CATEGORY_REFRESH {
                return;
            }
        }
        self.seen.insert(key, ServedCategory { last: now, size });
        if self.seen.len() > SERVED_CATEGORY_MAX {
            let oldest = self.seen.iter().min_by_key(|(_, s)| s.last);
            if let Some(key) = oldest.map(|(k, _)| k.clone()) {
                self.seen.remove(&key);
            }
        }
    }

    /// The page behind these turned out to answer any path.
    fn forget(&mut self, host: &str, size: u64) {
        self.seen
            .retain(|(h, _), s| h.as_str() != host || s.size != size);
    }

    fn prune(&mut self, now: i64) {
        self.seen.retain(|_, s| now - s.last <= SERVED_CATEGORY_TTL);
    }

    fn to_json(&self) -> Value {
        let rows: Vec<Value> = self
            .seen
            .iter()
            .map(|((host, category), s)| json!([host, category, s.last, s.size]))
            .collect();
        Value::from(rows)
    }

    fn restore(&mut self, row: &Value, now: i64) -> Result<(), ()> {
        let row = row.as_array().filter(|a| a.len() == 4).ok_or(())?;
        let host = detection_host(row[0].as_str().ok_or(())?).map_err(|_| ())?;
        let category = row[1].as_str().ok_or(())?.to_string();
        let last = row[2].as_i64().ok_or(())?.min(now);
        let size = row[3].as_u64().ok_or(())?;
        self.seen
            .insert((host, category), ServedCategory { last, size });
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Contextual detection settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Scope {
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    pub matcher: String,
    pub value: String,
    pub statuses: Vec<u16>,
}

impl Scope {
    fn matches(&self, request: &ParsedRequest) -> bool {
        let host = request.host.to_lowercase();
        let host = host.trim_end_matches('.');
        if !self.hosts.iter().any(|h| h == host) {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.contains(&request.method) {
            return false;
        }
        if !self.statuses.is_empty() && !self.statuses.contains(&request.status) {
            return false;
        }
        let path = request.path.as_str();
        match self.matcher.as_str() {
            "exact" => path == self.value,
            "segment" => path.split('/').any(|s| s == self.value),
            _ => path == self.value || path.starts_with(&format!("{}/", self.value)),
        }
    }

    fn to_json(&self, into: &mut Map<String, Value>) {
        into.insert("hosts".into(), json!(self.hosts));
        into.insert("methods".into(), json!(self.methods));
        into.insert("match".into(), json!(self.matcher));
        into.insert("value".into(), json!(self.value));
        into.insert("statuses".into(), json!(self.statuses));
    }
}

fn detection_scope(row: &Map<String, Value>) -> Result<Scope, String> {
    let hosts = row.get("hosts").and_then(Value::as_array);
    let Some(hosts) = hosts.filter(|h| (1..=8).contains(&h.len())) else {
        return Err("choose one to eight exact host names".into());
    };
    let methods = match row.get("methods") {
        None => Vec::new(),
        Some(Value::Array(m)) if m.len() <= 16 => m.clone(),
        _ => return Err("expected at most sixteen methods".into()),
    };
    static METHOD: OnceLock<Regex> = OnceLock::new();
    let mut method_list = Vec::new();
    for m in &methods {
        match m.as_str() {
            Some(s) if rx(&METHOD, r"^[A-Z]{3,16}$").is_match(s) => method_list.push(s.to_string()),
            _ => return Err("expected uppercase HTTP methods".into()),
        }
    }
    let statuses = match row.get("statuses") {
        None => Vec::new(),
        Some(Value::Array(s)) if s.len() <= 16 => s.clone(),
        _ => return Err("expected at most sixteen HTTP status codes".into()),
    };
    let mut status_list = Vec::new();
    for s in &statuses {
        match s.as_i64() {
            Some(n) if s.is_i64() || s.is_u64() => {
                if !(100..=599).contains(&n) {
                    return Err("expected at most sixteen HTTP status codes".into());
                }
                status_list.push(n as u16);
            }
            _ => return Err("expected at most sixteen HTTP status codes".into()),
        }
    }
    let matcher = match row.get("match") {
        None => "exact".to_string(),
        Some(Value::String(s)) if ["exact", "prefix", "segment"].contains(&s.as_str()) => s.clone(),
        _ => return Err("match must be exact, prefix or segment".into()),
    };
    let value = match row.get("value").and_then(Value::as_str) {
        Some(v)
            if (1..=200).contains(&v.chars().count())
                && !v
                    .chars()
                    .any(|c| "?#%\\ ".contains(c) || (c as u32) < 32 || c as u32 == 127) =>
        {
            v.to_string()
        }
        _ => return Err("expected a plain path without parameters or escapes".into()),
    };
    if matcher == "segment" {
        if value.contains('/') || value == "." || value == ".." {
            return Err("expected one path segment".into());
        }
    } else if !value.starts_with('/') || normalize_path(&value) != value {
        return Err("expected a canonical path starting with a slash".into());
    }
    if matcher == "prefix" && value == "/" {
        return Err("a prefix must name a route".into());
    }
    let mut host_set = BTreeSet::new();
    for h in hosts {
        let Some(s) = h.as_str() else {
            return Err("expected a host name without a port".into());
        };
        host_set.insert(detection_host(s)?);
    }
    let method_set: BTreeSet<String> = method_list.into_iter().collect();
    let status_set: BTreeSet<u16> = status_list.into_iter().collect();
    let trimmed = value.trim_end_matches('/');
    Ok(Scope {
        hosts: host_set.into_iter().collect(),
        methods: method_set.into_iter().collect(),
        matcher,
        value: if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        },
        statuses: status_set.into_iter().collect(),
    })
}

#[derive(Debug, Clone)]
pub struct CustomRule {
    pub id: String,
    pub scope: Scope,
    pub category: String,
    pub mode: String,
}

#[derive(Debug, Clone)]
pub struct RuleException {
    pub id: String,
    pub rule: String,
    pub scope: Scope,
    pub reason: String,
    pub expires: i64,
}

/// The validated settings document plus its lookup indexes.
#[derive(Debug, Clone, Default)]
pub struct DetectionSettings {
    pub revision: i64,
    pub rules: Vec<CustomRule>,
    pub exceptions: Vec<RuleException>,
    pub modes: BTreeMap<String, String>,
    pub profiles: BTreeMap<String, String>,
    rules_by_host: HashMap<String, Vec<usize>>,
    exceptions_by_scope: HashMap<(String, String), Vec<usize>>,
}

impl DetectionSettings {
    fn index(mut self) -> Self {
        self.rules_by_host.clear();
        self.exceptions_by_scope.clear();
        for (i, row) in self.rules.iter().enumerate() {
            for host in &row.scope.hosts {
                self.rules_by_host.entry(host.clone()).or_default().push(i);
            }
        }
        for (i, row) in self.exceptions.iter().enumerate() {
            for host in &row.scope.hosts {
                self.exceptions_by_scope
                    .entry((row.rule.clone(), host.clone()))
                    .or_default()
                    .push(i);
            }
        }
        self
    }

    pub fn to_json(&self) -> Value {
        let rules: Vec<Value> = self
            .rules
            .iter()
            .map(|r| {
                let mut m = Map::new();
                m.insert("id".into(), json!(r.id));
                r.scope.to_json(&mut m);
                m.insert("category".into(), json!(r.category));
                m.insert("mode".into(), json!(r.mode));
                Value::Object(m)
            })
            .collect();
        let exceptions: Vec<Value> = self
            .exceptions
            .iter()
            .map(|r| {
                let mut m = Map::new();
                m.insert("id".into(), json!(r.id));
                m.insert("rule".into(), json!(r.rule));
                r.scope.to_json(&mut m);
                m.insert("reason".into(), json!(r.reason));
                m.insert("expires".into(), json!(r.expires));
                Value::Object(m)
            })
            .collect();
        json!({
            "version": 1,
            "revision": self.revision,
            "rules": rules,
            "exceptions": exceptions,
            "modes": self.modes,
            "profiles": self.profiles,
        })
    }

    pub fn mode(&self, rule: &str) -> Option<&str> {
        self.modes.get(rule).map(String::as_str)
    }
}

pub fn builtin_detection_ids(sigs: &SignatureEngine) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for c in sigs.path_categories() {
        ids.insert(format!("path:{c}"));
    }
    for q in sigs.query_rule_names() {
        ids.insert(format!("query:{q}"));
    }
    for (token, _) in sigs.user_agents() {
        ids.insert(format!("ua:{token}"));
    }
    ids.insert("raw:path-traversal".into());
    for (n, _) in DETECTION_NEW_RULES {
        ids.insert(n.to_string());
    }
    for (n, _) in DETECTION_WARNING_RULES {
        ids.insert(n.to_string());
    }
    ids
}

/// Check settings coming from the panel: one bad entry refuses them all.
/// `used` names categories the current rules have although no signature is
/// left in them; without it such a rule would block every later save.
pub fn validate_detection_config(
    data: &Value,
    sigs: &SignatureEngine,
    used: &HashSet<String>,
) -> Result<DetectionSettings, String> {
    let categories = sigs.path_categories();
    let known = |c: &str| categories.contains(c) || used.contains(c);
    check_detection_config(data, sigs, &known, &mut |_, e| Err(e))
}

/// Read settings stored earlier, by this release or another: what can be
/// read is used, and the entries that cannot are named. The category of a
/// rule may be gone since (its last signature switched off, a new signature
/// list). An error means that nothing could be read.
pub fn read_stored_detection_config(
    text: &str,
    sigs: &SignatureEngine,
) -> Result<(DetectionSettings, Vec<String>), String> {
    let data: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    static CATEGORY: OnceLock<Regex> = OnceLock::new();
    let known = |c: &str| rx(&CATEGORY, r"^[a-z0-9-]{1,32}$").is_match(c);
    let mut dropped = Vec::new();
    let settings = check_detection_config(&data, sigs, &known, &mut |name, e| {
        dropped.push(format!("{}: {e}", crate::secdb::truncate(name, 160)));
        Ok(())
    })?;
    Ok((settings, dropped))
}

/// The value of one entry; a refused one goes to `refuse`, which either ends
/// the check with the error or has the entry left out.
fn entry<T>(
    name: &str,
    checked: Result<T, String>,
    refuse: &mut dyn FnMut(&str, String) -> Result<(), String>,
) -> Result<Option<T>, String> {
    match checked {
        Ok(v) => Ok(Some(v)),
        Err(e) => refuse(name, e).map(|()| None),
    }
}

fn row_name(kind: &str, row: &Value) -> String {
    match row.get("id") {
        Some(id) => value_text(id),
        None => format!("{kind} without an identifier"),
    }
}

fn detection_rule(
    row: &Value,
    ids: &BTreeSet<String>,
    known_category: &dyn Fn(&str) -> bool,
) -> Result<CustomRule, String> {
    static RULE_ID: OnceLock<Regex> = OnceLock::new();
    let Some(row) = row.as_object() else {
        return Err("expected a stable custom rule identifier".into());
    };
    let id = row.get("id").map(value_text).unwrap_or_default();
    if !rx(&RULE_ID, r"^custom:[a-z0-9-]{1,48}$").is_match(&id) {
        return Err("expected a stable custom rule identifier".into());
    }
    if ids.contains(&id) {
        return Err("duplicate rule identifier".into());
    }
    let category = match row.get("category") {
        None => "custom".to_string(),
        Some(Value::String(c)) if c == "custom" || known_category(c) => c.clone(),
        _ => return Err("unknown category".into()),
    };
    let mode = match row.get("mode") {
        None => "observe".to_string(),
        Some(Value::String(m)) if m == "observe" || m == "enforce" => m.clone(),
        _ => return Err("mode must be observe or enforce".into()),
    };
    Ok(CustomRule {
        id,
        scope: detection_scope(row)?,
        category,
        mode,
    })
}

fn detection_mode(
    rule: &str,
    mode: &Value,
    supported_id: &dyn Fn(&str) -> bool,
) -> Result<String, String> {
    let mode = match mode.as_str() {
        Some(m) if (m == "observe" || m == "enforce") && supported_id(rule) => m,
        _ => return Err("unknown rule or mode".into()),
    };
    if mode == "enforce"
        && (is_warning_rule(rule) || (rule.starts_with("auth:") && rule != ENFORCEABLE_LOGIN_RULE))
    {
        return Err("login correlations are warning-only".into());
    }
    Ok(mode.to_string())
}

fn detection_exception(
    row: &Value,
    ids: &BTreeSet<String>,
    supported_id: &dyn Fn(&str) -> bool,
) -> Result<RuleException, String> {
    static EXC_ID: OnceLock<Regex> = OnceLock::new();
    let Some(row) = row.as_object() else {
        return Err("expected an exception identifier".into());
    };
    let id = row.get("id").map(value_text).unwrap_or_default();
    if !rx(&EXC_ID, r"^exception:[a-z0-9-]{1,48}$").is_match(&id) {
        return Err("expected an exception identifier".into());
    }
    let rule = row.get("rule").and_then(Value::as_str).unwrap_or("");
    if ids.contains(&id) || !supported_id(rule) {
        return Err("duplicate exception or unknown rule".into());
    }
    let reason = match row.get("reason").and_then(Value::as_str) {
        Some(r) if (3..=200).contains(&r.trim().chars().count()) => r.trim().to_string(),
        _ => return Err("an exception needs a reason of 3 to 200 characters".into()),
    };
    let expires = match row.get("expires") {
        None => 0,
        Some(v) if v.is_i64() || v.is_u64() => {
            let n = v.as_i64().unwrap_or(-1);
            if !(0..=4_102_444_800).contains(&n) {
                return Err("expected an expiry timestamp or zero".into());
            }
            n
        }
        _ => return Err("expected an expiry timestamp or zero".into()),
    };
    Ok(RuleException {
        id,
        rule: rule.to_string(),
        scope: detection_scope(row)?,
        reason,
        expires,
    })
}

fn check_detection_config(
    data: &Value,
    sigs: &SignatureEngine,
    known_category: &dyn Fn(&str) -> bool,
    refuse: &mut dyn FnMut(&str, String) -> Result<(), String>,
) -> Result<DetectionSettings, String> {
    let Some(obj) = data.as_object() else {
        return Err("expected detection configuration version 1".into());
    };
    let version_ok = obj
        .get("version")
        .is_some_and(|v| (v.is_i64() || v.is_u64()) && v.as_i64() == Some(1));
    if !version_ok {
        return Err("expected detection configuration version 1".into());
    }
    let empty_list = Value::Array(Vec::new());
    let empty_obj = Value::Object(Map::new());
    let rules = obj.get("rules").unwrap_or(&empty_list);
    let exceptions = obj.get("exceptions").unwrap_or(&empty_list);
    let modes = obj.get("modes").unwrap_or(&empty_obj);
    let profiles = obj.get("profiles").unwrap_or(&empty_obj);
    let Some(rules) = rules.as_array().filter(|r| r.len() <= DETECTION_MAX_RULES) else {
        return Err("too many contextual rules".into());
    };
    let Some(exceptions) = exceptions
        .as_array()
        .filter(|r| r.len() <= DETECTION_MAX_EXCEPTIONS)
    else {
        return Err("too many exceptions".into());
    };
    let Some(modes) = modes.as_object().filter(|m| m.len() <= DETECTION_MAX_RULES) else {
        return Err("too many rule modes".into());
    };
    static SUPPORTED: OnceLock<Regex> = OnceLock::new();
    let mut checked = Vec::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for row in rules {
        let rule = detection_rule(row, &ids, known_category);
        if let Some(rule) = entry(&row_name("rule", row), rule, refuse)? {
            ids.insert(rule.id.clone());
            checked.push(rule);
        }
    }
    let mut known = builtin_detection_ids(sigs);
    known.extend(ids.iter().cloned());
    let supported_id = |s: &str| -> bool {
        known.contains(s)
            || rx(
                &SUPPORTED,
                r"^(?:path|query|ua|raw|observe|behavior|auth):[A-Za-z0-9_. /+:-]{1,100}$",
            )
            .is_match(s)
    };
    let mut mode_map = BTreeMap::new();
    for (k, v) in modes {
        if let Some(mode) = entry(k, detection_mode(k, v, &supported_id), refuse)? {
            mode_map.insert(k.clone(), mode);
        }
    }
    let mut exclusions = Vec::new();
    let mut exclusion_ids = BTreeSet::new();
    for row in exceptions {
        let exception = detection_exception(row, &exclusion_ids, &supported_id);
        if let Some(exception) = entry(&row_name("exception", row), exception, refuse)? {
            exclusion_ids.insert(exception.id.clone());
            exclusions.push(exception);
        }
    }
    let Some(profiles) = profiles.as_object().filter(|p| p.len() <= 64) else {
        return Err("unknown site profile or too many sites".into());
    };
    let revision = match obj.get("revision") {
        None => 0,
        Some(v) if v.is_i64() || v.is_u64() => {
            let n = v.as_i64().unwrap_or(-1);
            if !(0..(1i64 << 53)).contains(&n) {
                return Err("invalid settings revision".into());
            }
            n
        }
        _ => return Err("invalid settings revision".into()),
    };
    let profile_names = ["web", "api", "webdav", "1c", "docker"];
    let mut profile_map = BTreeMap::new();
    for (k, v) in profiles {
        let profile = match v.as_str() {
            Some(name) if profile_names.contains(&name) => {
                detection_host(k).map(|host| (host, name.to_string()))
            }
            _ => Err("unknown site profile or too many sites".into()),
        };
        if let Some((host, name)) = entry(k, profile, refuse)? {
            profile_map.insert(host, name);
        }
    }
    Ok(DetectionSettings {
        revision,
        rules: checked,
        exceptions: exclusions,
        modes: mode_map,
        profiles: profile_map,
        ..Default::default()
    }
    .index())
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Detection context
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct StatRow {
    first: i64,
    last: i64,
    hits: i64,
    trusted: i64,
    excepted: i64,
    observe: i64,
    enforce: i64,
    ips: BTreeSet<u32>,
    hosts: Vec<(String, i64)>,
}

#[derive(Debug, Clone, Default)]
struct SlowBucket {
    missing: i64,
    total: i64,
    good: i64,
    paths: Vec<u32>,
}

#[derive(Debug, Clone)]
struct SlowEntry {
    last: i64,
    buckets: BTreeMap<i64, SlowBucket>,
}

/// One match of a request against the detection rules.
#[derive(Debug, Clone)]
pub struct DetectionMatch {
    pub id: String,
    pub category: String,
    pub action: String,
    pub exception: String,
    pub event_type: String,
    pub points: i64,
}

impl DetectionMatch {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "category": self.category,
            "action": self.action,
            "exception": self.exception,
            "event_type": self.event_type,
            "points": self.points,
        })
    }
}

/// One bounded, non-scoring observation store; settings swap atomically.
#[derive(Debug)]
pub struct DetectionContext {
    pub config: DetectionSettings,
    /// Why the stored settings could not be read at all. They are not
    /// overwritten until the operator says so.
    pub settings_unreadable: Option<String>,
    /// Stored entries that could not be read and are not in use.
    pub settings_dropped: Vec<String>,
    served: ServedCategories,
    stats: Vec<(String, StatRow)>,
    slow: LinkedHashMap<SlowKey, SlowEntry>,
    slow_saved: i64,
    pub evictions: u64,
    pub state_errors: u64,
    pub last_saved: i64,
}

impl DetectionContext {
    pub fn new(database: &SecurityDatabase, sigs: &SignatureEngine, now: i64) -> Self {
        let mut ctx = Self {
            config: DetectionSettings::default(),
            settings_unreadable: None,
            settings_dropped: Vec::new(),
            served: ServedCategories::default(),
            stats: Vec::new(),
            slow: LinkedHashMap::new(),
            slow_saved: 0,
            evictions: 0,
            state_errors: 0,
            last_saved: 0,
        };
        ctx.load_settings(database, sigs);
        let mut known = builtin_detection_ids(sigs);
        known.extend(ctx.config.rules.iter().map(|r| r.id.clone()));
        for row in ctx.saved_rows(database, DETECTION_STATS_KEY, DETECTION_MAX_STATS) {
            match restore_stat(&row, &known, now) {
                Ok(Some((name, stat))) => ctx.stats.push((name, stat)),
                Ok(None) => {}
                Err(()) => ctx.state_errors += 1,
            }
        }
        for row in ctx.saved_rows(database, DETECTION_SLOW_KEY, DETECTION_SLOW_TRACKED) {
            match restore_slow(&row, now) {
                Ok(Some((key, entry))) => {
                    ctx.slow.insert(key, entry);
                }
                Ok(None) => {}
                Err(()) => ctx.state_errors += 1,
            }
        }
        for row in ctx.saved_rows(database, DETECTION_SERVED_KEY, SERVED_CATEGORY_MAX) {
            if ctx.served.restore(&row, now).is_err() {
                ctx.state_errors += 1;
            }
        }
        ctx
    }

    fn load_settings(&mut self, database: &SecurityDatabase, sigs: &SignatureEngine) {
        let read = match database.read_state(DETECTION_CONFIG_KEY) {
            Ok(None) => return,
            Ok(Some(raw)) => {
                let read = read_stored_detection_config(&raw, sigs);
                // Whatever is not used is kept: the next save writes only
                // what was read.
                if !matches!(&read, Ok((_, dropped)) if dropped.is_empty()) {
                    if let Err(e) = database.set_state(DETECTION_CONFIG_KEPT_KEY, &raw) {
                        eprintln!("[WARNING] easy-ha-proxy-guardd: cannot keep a copy of the detection settings: {e}");
                    }
                }
                read
            }
            Err(e) => Err(e),
        };
        match read {
            Ok((config, dropped)) => {
                self.config = config;
                self.state_errors += dropped.len() as u64;
                self.settings_dropped = dropped;
            }
            Err(e) => {
                self.state_errors += 1;
                self.settings_unreadable = Some(e);
            }
        }
        if let Some((summary, detail)) = self.settings_note() {
            eprintln!("[WARNING] easy-ha-proxy-guardd: {summary}. {detail}");
        }
    }

    /// Summary and detail for alertd when stored settings are not in use.
    pub fn settings_note(&self) -> Option<(String, String)> {
        let summary = "Detection settings could not be read";
        if let Some(e) = &self.settings_unreadable {
            return Some((
                summary.into(),
                format!(
                    "No exception, rule mode, site rule or profile is in use ({}). The stored settings are kept until you start over on the Detection rules page.",
                    crate::secdb::truncate(e, 200)
                ),
            ));
        }
        if self.settings_dropped.is_empty() {
            return None;
        }
        let named: Vec<&str> = self
            .settings_dropped
            .iter()
            .take(5)
            .map(String::as_str)
            .collect();
        Some((
            summary.into(),
            format!(
                "Saved entries that are not in use ({}): {}",
                self.settings_dropped.len(),
                named.join("; ")
            ),
        ))
    }

    /// A redirect from a site that really has this kind of application: its
    /// own users at work, not a probe. Never for a decisive category.
    pub fn own_redirect(
        &self,
        request: &ParsedRequest,
        category: &str,
        now: i64,
        sigs: &SignatureEngine,
    ) -> bool {
        (300..400).contains(&request.status)
            && !category.is_empty()
            && !sigs.category_is_decisive(category)
            && self.served.has(&request.host, category, now)
    }

    /// Whether the site is known to have this kind of application.
    pub fn has_application(&self, host: &str, category: &str, now: i64) -> bool {
        self.served.has(host, category, now)
    }

    /// The site answered a path of a probable category. Only a page it sent
    /// counts: a 304 has no size to tell a catch-all page by, and many
    /// servers answer OPTIONS for any path.
    pub fn note_served(&mut self, request: &ParsedRequest, category: &str, now: i64) {
        if (200..300).contains(&request.status)
            && matches!(request.method.as_str(), "GET" | "POST")
            && !request.host.is_empty()
        {
            self.served
                .note(&request.host, category, request.bytes_out, now);
        }
    }

    pub fn forget_served(&mut self, host: &str, size: u64) {
        self.served.forget(host, size);
    }

    fn saved_rows(&mut self, database: &SecurityDatabase, key: &str, limit: usize) -> Vec<Value> {
        match serde_json::from_str::<Value>(&database.get_state(key, "[]")) {
            Ok(Value::Array(rows)) => rows.into_iter().take(limit).collect(),
            _ => {
                self.state_errors += 1;
                Vec::new()
            }
        }
    }

    pub fn replace(
        &mut self,
        data: &Value,
        database: &SecurityDatabase,
        sigs: &SignatureEngine,
    ) -> Result<(), String> {
        if self.settings_unreadable.is_some() && data.get("start_over") != Some(&json!(true)) {
            return Err("the stored detection settings could not be read; start over first".into());
        }
        let used = self
            .config
            .rules
            .iter()
            .map(|r| r.category.clone())
            .collect();
        let mut checked = validate_detection_config(data, sigs, &used)?;
        if checked.revision != self.config.revision {
            return Err("settings changed; reload before saving".into());
        }
        checked.revision += 1;
        let reset_slow = checked
            .mode("behavior:slow-enumeration")
            .unwrap_or("observe")
            == "enforce"
            && self
                .config
                .mode("behavior:slow-enumeration")
                .unwrap_or("observe")
                != "enforce";
        let mut states: Vec<(String, String)> =
            vec![(DETECTION_CONFIG_KEY.into(), checked.to_json().to_string())];
        if reset_slow {
            states.push((DETECTION_SLOW_KEY.into(), "[]".into()));
        }
        database.set_states(&states)?;
        if reset_slow {
            self.slow.clear();
        }
        self.settings_unreadable = None;
        self.settings_dropped.clear();
        self.config = checked;
        Ok(())
    }

    /// The configured action for a rule on this request: an exception first,
    /// then the mode, then `default`.
    pub fn action(
        &self,
        rule: &str,
        request: &ParsedRequest,
        now: i64,
        default: &str,
    ) -> (String, String) {
        let host = request.host.to_lowercase();
        let host = host.trim_end_matches('.').to_string();
        if let Some(list) = self
            .config
            .exceptions_by_scope
            .get(&(rule.to_string(), host))
        {
            for &i in list {
                let exc = &self.config.exceptions[i];
                if exc.rule == rule
                    && (exc.expires == 0 || exc.expires > now)
                    && exc.scope.matches(request)
                {
                    return ("excepted".into(), exc.id.clone());
                }
            }
        }
        (
            self.config.mode(rule).unwrap_or(default).to_string(),
            String::new(),
        )
    }

    pub fn inspect(
        &mut self,
        request: &ParsedRequest,
        now: i64,
        trusted: bool,
        record: bool,
        catch_all: bool,
        sigs: &SignatureEngine,
    ) -> Vec<DetectionMatch> {
        let mut found: Vec<(String, String, &'static str, &'static str)> = Vec::new();
        let decisive_event = |c: &str| {
            if sigs.category_is_decisive(c) {
                EVENT_SCANNER_DECISIVE
            } else {
                EVENT_SCANNER_PATH
            }
        };
        let category = sigs.classify_path(&request.path).to_string();
        if !category.is_empty()
            && (sigs.category_is_decisive(&category) || !is_served(request.status) || catch_all)
            && !self.own_redirect(request, &category, now, sigs)
        {
            found.push((
                format!("path:{category}"),
                category.clone(),
                "enforce",
                decisive_event(&category),
            ));
        }
        if !request.query_flag.is_empty() {
            found.push((
                format!("query:{}", request.query_flag),
                request.query_flag.clone(),
                "enforce",
                EVENT_QUERY_INJECTION,
            ));
        }
        if !request.path_flag.is_empty() {
            found.push((
                "raw:path-traversal".into(),
                request.path_flag.clone(),
                "enforce",
                EVENT_SCANNER_DECISIVE,
            ));
        }
        let (agent, agent_category) = sigs.classify_user_agent(&request.user_agent);
        if !agent.is_empty() {
            found.push((
                format!("ua:{agent}"),
                agent_category.to_string(),
                "enforce",
                decisive_event(agent_category),
            ));
        }
        for name in &request.observation_flags {
            if is_new_rule(name) {
                let event = match name.as_str() {
                    "observe:service-api-probe" => EVENT_SCANNER_PATH,
                    "observe:encoded-sensitive-path" => EVENT_SCANNER_DECISIVE,
                    _ => EVENT_QUERY_INJECTION,
                };
                let short = name
                    .split_once(':')
                    .map(|(_, b)| b)
                    .unwrap_or("")
                    .to_string();
                found.push((name.clone(), short, "observe", event));
            }
        }
        if is_proto_ua_mismatch(&request.protocol, &request.user_agent) {
            found.push((
                "observe:proto-ua-mismatch".into(),
                "proto-ua-mismatch".into(),
                "observe",
                EVENT_SCANNER_PATH,
            ));
        }
        let host_key = request
            .host
            .to_lowercase()
            .trim_end_matches('.')
            .to_string();
        let profile = self
            .config
            .profiles
            .get(&host_key)
            .map(String::as_str)
            .unwrap_or("web");
        if is_unusual_method_probe(&request.method, profile) {
            found.push((
                "observe:unusual-method-probe".into(),
                "unusual-method-probe".into(),
                "observe",
                EVENT_SCANNER_PATH,
            ));
        }
        if let Some(indexes) = self.config.rules_by_host.get(&host_key) {
            for &i in indexes {
                let rule = &self.config.rules[i];
                if rule.scope.matches(request) {
                    let mode: &'static str = if rule.mode == "enforce" {
                        "enforce"
                    } else {
                        "observe"
                    };
                    found.push((
                        rule.id.clone(),
                        rule.category.clone(),
                        mode,
                        decisive_event(&rule.category),
                    ));
                }
            }
        }
        let mut results = Vec::with_capacity(found.len());
        for (rule, category, default, event) in found {
            let (mode, exception) = self.action(&rule, request, now, default);
            let action = if mode == "excepted" {
                mode
            } else if trusted {
                "trusted".to_string()
            } else {
                mode
            };
            let points = if action == "enforce" {
                default_weight(event)
            } else {
                0
            };
            if record {
                self.note(&rule, request, now, &action);
            }
            results.push(DetectionMatch {
                id: rule,
                category,
                action,
                exception,
                event_type: event.to_string(),
                points,
            });
        }
        results
    }

    pub fn note(&mut self, rule: &str, request: &ParsedRequest, now: i64, action: &str) {
        let pos = self.stats.iter().position(|(n, _)| n == rule);
        let fresh = || StatRow {
            first: now,
            last: now,
            hits: 0,
            trusted: 0,
            excepted: 0,
            observe: 0,
            enforce: 0,
            ips: BTreeSet::new(),
            hosts: Vec::new(),
        };
        let mut row = match pos {
            Some(p) => {
                let (_, r) = self.stats.remove(p);
                if now - r.first >= DETECTION_TTL {
                    fresh()
                } else {
                    r
                }
            }
            None => fresh(),
        };
        row.last = now;
        row.hits += 1;
        match action {
            "trusted" => row.trusted += 1,
            "excepted" => row.excepted += 1,
            "observe" => row.observe += 1,
            "enforce" => row.enforce += 1,
            _ => {}
        }
        if row.ips.len() < 64 {
            row.ips.insert(address_key(&request.client_ip));
        }
        let host: String = request.host.chars().take(253).collect();
        let known = row.hosts.iter().any(|(h, _)| *h == request.host);
        if known || row.hosts.len() < 8 {
            match row.hosts.iter_mut().find(|(h, _)| *h == host) {
                Some(entry) => entry.1 += 1,
                None => row.hosts.push((host, 1)),
            }
        }
        self.stats.push((rule.to_string(), row));
        while self.stats.len() > DETECTION_MAX_STATS {
            self.stats.remove(0);
            self.evictions += 1;
        }
    }

    pub fn observe_slow(&mut self, request: &ParsedRequest, now: i64, handled: bool) -> String {
        if handled
            || request.host.is_empty()
            || is_asset(&request.path)
            || request.path.is_empty()
            || request.path == "/"
        {
            return String::new();
        }
        let host: String = request.host.chars().take(253).collect();
        let key = (request.client_ip.clone(), host);
        let slot = now.div_euclid(1800);
        let miss = request.status == 404 || request.status == 410;
        if !miss && !self.slow.contains_key(&key) {
            return String::new();
        }
        let entry = self.slow.entry(key.clone()).or_insert_with(|| SlowEntry {
            last: now,
            buckets: BTreeMap::new(),
        });
        entry.last = entry.last.max(now);
        let newest = entry.last.div_euclid(1800);
        if slot < newest - 11 {
            // Too old for its windows: left where it was.
            return String::new();
        }
        entry.buckets.retain(|&b, _| b >= newest - 11);
        let bucket = entry.buckets.entry(slot).or_default();
        bucket.total += 1;
        if miss {
            bucket.missing += 1;
            let digest = address_key(&request.path);
            if bucket.paths.len() < 32 && !bucket.paths.contains(&digest) {
                bucket.paths.push(digest);
            }
        } else if is_served(request.status) {
            bucket.good += 1;
        }
        let missing: i64 = entry.buckets.values().map(|b| b.missing).sum();
        let total: i64 = entry.buckets.values().map(|b| b.total).sum();
        let distinct: HashSet<u32> = entry
            .buckets
            .values()
            .flat_map(|b| b.paths.iter().copied())
            .collect();
        let windows = entry
            .buckets
            .values()
            .filter(|b| !b.paths.is_empty())
            .count();
        self.slow.to_back(&key);
        while self.slow.len() > DETECTION_SLOW_TRACKED {
            self.slow.pop_front();
            self.evictions += 1;
        }
        if missing < 24 || missing * 10 < total * 9 {
            return String::new();
        }
        if distinct.len() < 24 || windows < 3 {
            return String::new();
        }
        let rule = "behavior:slow-enumeration";
        let (action, _) = self.action(rule, request, now, "observe");
        self.note(rule, request, now, &action);
        action
    }

    pub fn persist(
        &mut self,
        now: i64,
        force: bool,
        database: &SecurityDatabase,
    ) -> Result<(), String> {
        // Every five minutes (and at stop): the counters live in memory, the
        // copy only survives a restart.
        if !force && now - self.last_saved < 300 {
            return Ok(());
        }
        self.stats.retain(|(_, v)| v.last >= now - DETECTION_TTL);
        self.slow.retain(|_, v| v.last >= now - 6 * 3600);
        self.served.prune(now);
        let stats: Vec<Value> = self
            .stats
            .iter()
            .map(|(name, v)| stat_json(name, v, true))
            .collect();
        let mut states = vec![
            (
                DETECTION_STATS_KEY.to_string(),
                Value::from(stats).to_string(),
            ),
            (
                DETECTION_SERVED_KEY.to_string(),
                self.served.to_json().to_string(),
            ),
        ];
        // The tracker changes with every miss: saved every few minutes, and
        // only the pairs that missed something (a place a restart can lose
        // without harm otherwise).
        let save_slow = force || now - self.slow_saved >= DETECTION_SLOW_SAVE_SECONDS;
        if save_slow {
            states.push((DETECTION_SLOW_KEY.to_string(), self.slow_json().to_string()));
        }
        database.set_states(&states)?;
        if save_slow {
            self.slow_saved = now;
        }
        self.last_saved = now;
        Ok(())
    }

    fn slow_json(&self) -> Value {
        let slow: Vec<Value> = self
            .slow
            .iter()
            .filter(|(_, v)| v.buckets.values().any(|b| b.missing > 0))
            .map(|((ip, host), v)| {
                let buckets: Vec<Value> = v
                    .buckets
                    .iter()
                    .map(|(s, b)| {
                        let mut paths = b.paths.clone();
                        paths.sort_unstable();
                        json!([s, b.missing, b.total, b.good, paths])
                    })
                    .collect();
                json!([[ip, host], v.last, buckets])
            })
            .collect();
        Value::from(slow)
    }

    pub fn summary(&self, sigs: &SignatureEngine) -> Value {
        let mut new_rules = Map::new();
        for (k, v) in DETECTION_NEW_RULES
            .iter()
            .chain(DETECTION_WARNING_RULES.iter())
        {
            new_rules.insert((*k).into(), json!(v));
        }
        let mut warning: Vec<&str> = DETECTION_WARNING_RULES
            .iter()
            .map(|(k, _)| *k)
            .filter(|k| *k != ENFORCEABLE_LOGIN_RULE)
            .collect();
        warning.sort_unstable();
        let stats: Vec<Value> = self
            .stats
            .iter()
            .map(|(name, v)| {
                let mut row = stat_json(name, v, false);
                row["unique_ips"] = json!(v.ips.len());
                row["unique_ips_capped"] = json!(v.ips.len() >= 64);
                row
            })
            .collect();
        json!({
            "ok": true,
            "config": self.config.to_json(),
            "settings_unreadable": self.settings_unreadable,
            "settings_dropped": self.settings_dropped,
            "profiles": detection_profiles(),
            "builtin_ids": builtin_detection_ids(sigs).into_iter().collect::<Vec<_>>(),
            "new_rules": new_rules,
            "existing_behavior": [
                {"id": EVENT_SCANNER_MULTI, "categories": MULTI_CATEGORY_MIN, "hours": MULTI_CATEGORY_WINDOW / 3600},
                {"id": EVENT_LOW_AND_SLOW, "hits": LOW_AND_SLOW_MIN_HITS, "categories": LOW_AND_SLOW_MIN_CATEGORIES,
                 "hours": LOW_AND_SLOW_WINDOW / 3600},
                {"id": EVENT_NOT_FOUND_ENUM, "paths": NOT_FOUND_MIN_DISTINCT, "minutes": NOT_FOUND_WINDOW / 60},
                {"id": EVENT_WIDE_ENUM, "paths": WIDE_ENUM_MIN, "minutes": WIDE_ENUM_WINDOW / 60},
                {"id": EVENT_MASS_ENUM, "paths": MASS_ENUM_MIN, "minutes": WIDE_ENUM_WINDOW / 60},
                {"id": EVENT_RECURRING, "gap_hours": RECURRING_GAP / 3600, "days": RECURRING_WINDOW / 86400},
                {"id": EVENT_SUBNET_CAMPAIGN, "addresses": SUBNET_CAMPAIGN_MIN_IPS, "minutes": SUBNET_CAMPAIGN_WINDOW / 60},
            ],
            "warning_only": warning,
            "stats": stats,
            "limits": {
                "tracked": DETECTION_SLOW_TRACKED,
                "tracked_now": self.slow.len(),
                "evictions": self.evictions,
                "window_hours": 24,
                "stats_capacity": DETECTION_MAX_STATS,
                "state_errors": self.state_errors,
            },
        })
    }

    /// What one hand-made request would match, without recording anything.
    pub fn preview(
        &mut self,
        data: &Value,
        exclusions: &ExclusionModel,
        now: i64,
        policy: Option<&ScoringPolicy>,
        sigs: &SignatureEngine,
    ) -> Result<Value, String> {
        let Some(obj) = data.as_object() else {
            return Err("expected an object".into());
        };
        let uri = obj.get("url").cloned().unwrap_or_else(|| json!("/"));
        let method = obj.get("method").cloned().unwrap_or_else(|| json!("GET"));
        let status = obj.get("status").cloned().unwrap_or_else(|| json!(404));
        let agent = obj.get("user_agent").cloned().unwrap_or_else(|| json!(""));
        let protocol = obj
            .get("protocol")
            .cloned()
            .unwrap_or_else(|| json!("HTTP/1.1"));
        let host = detection_host(obj.get("host").and_then(Value::as_str).unwrap_or(""))?;
        let uri = match uri.as_str() {
            Some(u) if u.chars().count() <= 4096 && u.starts_with('/') && !u.starts_with("//") => {
                u.to_string()
            }
            _ => return Err("expected a request path of at most 4096 characters".into()),
        };
        let status = match status.as_i64() {
            Some(n) if (status.is_i64() || status.is_u64()) && (100..=599).contains(&n) => n as u16,
            _ => return Err("invalid HTTP method or status".into()),
        };
        let method = match method.as_str() {
            Some(m) if is_http_token(m) && m.len() <= MAX_METHOD_LENGTH => m.to_string(),
            _ => return Err("invalid HTTP method or status".into()),
        };
        let protocol = match protocol.as_str() {
            Some(p) if ["HTTP/1.0", "HTTP/1.1", "HTTP/2.0"].contains(&p) => p.to_string(),
            _ => return Err("invalid HTTP protocol".into()),
        };
        let agent = match agent.as_str() {
            Some(a) if a.chars().count() <= 512 => a.to_string(),
            _ => return Err("User-Agent must be at most 512 characters".into()),
        };
        let raw_ip = obj
            .get("ip")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("203.0.113.254");
        let ip: std::net::IpAddr = raw_ip
            .parse()
            .map_err(|_| "invalid client IP".to_string())?;
        let ip = ip.to_string();
        let verdict = exclusions.verdict(&ip);
        let request = ParsedRequest {
            client_ip: ip,
            status,
            frontend: "preview".into(),
            backend: "preview/srv1".into(),
            method,
            path: normalize_path(&uri),
            host: host.clone(),
            bad_request: false,
            query_flag: sigs.classify_query(&uri).to_string(),
            path_flag: classify_raw_path(&uri).to_string(),
            observation_flags: sigs
                .observation_flags(&uri)
                .into_iter()
                .map(String::from)
                .collect(),
            ts: 0,
            request_id: String::new(),
            bytes_out: 0,
            duration_ms: -1,
            response_ms: -1,
            times: String::new(),
            term: String::new(),
            ban_reason: String::new(),
            user_agent: agent,
            authenticated_user: String::new(),
            protocol,
        };
        let mut matches = self.inspect(&request, now, verdict.excluded, false, false, sigs);
        let mut categories: BTreeMap<String, i64> = BTreeMap::new();
        for row in matches.iter_mut() {
            if let Some(p) = policy {
                if row.action == "enforce" {
                    row.points = p.weight(&row.event_type);
                }
            }
            let e = categories.entry(row.category.clone()).or_insert(0);
            *e = (*e).max(row.points);
        }
        Ok(json!({
            "ok": true,
            "matches": matches.iter().map(DetectionMatch::to_json).collect::<Vec<_>>(),
            "path": request.path,
            "trusted": verdict.excluded,
            "trust_reason": verdict.reason,
            "profile": self.config.profiles.get(&host).cloned().unwrap_or_else(|| "web".into()),
            "nominal_points": categories.values().sum::<i64>(),
            "engine_mode": "preview",
            "note": "Single request only; live score also depends on policy, cooldowns, history and gateway refusals. Nothing was saved.",
        }))
    }
}

fn stat_json(name: &str, v: &StatRow, with_ips: bool) -> Value {
    let mut hosts = Map::new();
    for (h, n) in &v.hosts {
        hosts.insert(h.clone(), json!(n));
    }
    let mut row = json!({
        "id": name,
        "first": v.first,
        "last": v.last,
        "hits": v.hits,
        "trusted": v.trusted,
        "excepted": v.excepted,
        "observe": v.observe,
        "enforce": v.enforce,
        "hosts": hosts,
    });
    if with_ips {
        row["ips"] = json!(v.ips.iter().collect::<Vec<_>>());
    }
    row
}

fn restore_stat(
    row: &Value,
    known: &BTreeSet<String>,
    now: i64,
) -> Result<Option<(String, StatRow)>, ()> {
    let obj = row.as_object().ok_or(())?;
    let name = obj.get("id").and_then(Value::as_str).ok_or(())?.to_string();
    let first = obj.get("first").and_then(Value::as_i64).ok_or(())?;
    let last = obj.get("last").and_then(Value::as_i64).ok_or(())?;
    if !known.contains(&name) || !(now - DETECTION_TTL..=now + 60).contains(&last) || first > last {
        return Ok(None);
    }
    let mut counts = [0i64; 5];
    for (i, k) in ["hits", "trusted", "excepted", "observe", "enforce"]
        .iter()
        .enumerate()
    {
        let n = obj.get(*k).and_then(Value::as_i64).ok_or(())?;
        if !(0..=1_000_000_000_000).contains(&n) {
            return Err(());
        }
        counts[i] = n;
    }
    let mut ips = BTreeSet::new();
    for v in obj
        .get("ips")
        .and_then(Value::as_array)
        .ok_or(())?
        .iter()
        .take(64)
    {
        let n = v.as_i64().ok_or(())?;
        if !(0..(1i64 << 32)).contains(&n) {
            return Err(());
        }
        ips.insert(n as u32);
    }
    let mut hosts = Vec::new();
    for (k, v) in obj
        .get("hosts")
        .and_then(Value::as_object)
        .ok_or(())?
        .iter()
        .take(8)
    {
        let n = v.as_i64().ok_or(())?;
        if n < 0 {
            return Err(());
        }
        hosts.push((detection_host(k).map_err(|_| ())?, n));
    }
    Ok(Some((
        name,
        StatRow {
            first,
            last,
            hits: counts[0],
            trusted: counts[1],
            excepted: counts[2],
            observe: counts[3],
            enforce: counts[4],
            ips,
            hosts,
        },
    )))
}

type SlowKey = (String, String);

fn restore_slow(row: &Value, now: i64) -> Result<Option<(SlowKey, SlowEntry)>, ()> {
    let parts = row.as_array().filter(|a| a.len() == 3).ok_or(())?;
    let key = parts[0].as_array().filter(|a| a.len() == 2).ok_or(())?;
    let ip = key[0].as_str().ok_or(())?;
    ip.parse::<std::net::IpAddr>().map_err(|_| ())?;
    let host = detection_host(key[1].as_str().ok_or(())?).map_err(|_| ())?;
    let last = parts[1].as_i64().ok_or(())?;
    let mut restored = BTreeMap::new();
    for b in parts[2].as_array().ok_or(())?.iter().take(12) {
        let b = b.as_array().filter(|a| a.len() == 5).ok_or(())?;
        let slot = b[0].as_i64().ok_or(())?;
        if !(now.div_euclid(1800) - 11..=now.div_euclid(1800)).contains(&slot) {
            continue;
        }
        let missing = b[1].as_i64().ok_or(())?;
        let total = b[2].as_i64().ok_or(())?;
        let good = b[3].as_i64().ok_or(())?;
        if [missing, total, good]
            .iter()
            .any(|n| !(0..=1_000_000_000_000).contains(n))
            || missing + good > total
        {
            return Err(());
        }
        let paths: Vec<u32> = b[4]
            .as_array()
            .ok_or(())?
            .iter()
            .take(32)
            .map(|v| v.as_u64().map(|n| n as u32).ok_or(()))
            .collect::<Result<_, _>>()?;
        restored.insert(
            slot,
            SlowBucket {
                missing,
                total,
                good,
                paths,
            },
        );
    }
    if !restored.is_empty() && (now - 6 * 3600..=now + 60).contains(&last) {
        Ok(Some((
            (ip.to_string(), host),
            SlowEntry {
                last,
                buckets: restored,
            },
        )))
    } else {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Login correlations
// ---------------------------------------------------------------------------

type LoginBuckets = BTreeMap<i64, (i64, Vec<u32>)>;

/// Failed first-factor logins from Authelia's JSON log, correlated by address
/// and by user (hashed). Warning only: never bans, never locks an account.
#[derive(Debug)]
pub struct LoginCorrelations {
    entries: Vec<(String, LoginBuckets)>,
    /// Addresses auth:credential-spray matched in "count towards bans" mode;
    /// the engine records their findings (it owns the event sink).
    pub enforced: Vec<String>,
    /// Names an address just tried that do not exist: Authelia logs each
    /// on a line of its own and the failed attempt after it with user ''.
    /// A small per-IP queue keeps concurrent login probes from overwriting
    /// one another before their failure lines arrive.
    unknown_names: HashMap<String, std::collections::VecDeque<(String, i64)>>,
    pub cursor: LogCursor,
    pub enabled: bool,
    pub dropped: u64,
    pub last_saved: i64,
}

impl LoginCorrelations {
    pub fn new(path: &str, database: &SecurityDatabase, now: i64) -> Self {
        let saved: Value = serde_json::from_str(&database.get_state(LOGIN_CORRELATIONS_KEY, "{}"))
            .unwrap_or(Value::Null);
        let saved = if saved.is_object() { saved } else { json!({}) };
        let cursor = cursor_from_state(path, saved.get("cursor"));
        let mut lc = Self {
            entries: Vec::new(),
            enforced: Vec::new(),
            unknown_names: HashMap::new(),
            cursor,
            enabled: !path.is_empty(),
            dropped: 0,
            last_saved: 0,
        };
        if let Some(rows) = saved.get("entries").and_then(Value::as_array) {
            for row in rows.iter().take(256) {
                let Some(pair) = row.as_array().filter(|a| a.len() == 2) else {
                    break;
                };
                let Some(key) = pair[0].as_str() else { break };
                let Some(buckets) = pair[1].as_array() else {
                    break;
                };
                let mut clean = BTreeMap::new();
                let mut bad = false;
                for b in buckets.iter().take(3) {
                    let Some(b) = b.as_array().filter(|a| a.len() == 3) else {
                        bad = true;
                        break;
                    };
                    let (Some(slot), Some(count), Some(peers)) =
                        (b[0].as_i64(), b[1].as_i64(), b[2].as_array())
                    else {
                        bad = true;
                        break;
                    };
                    if now / 300 - 2 <= slot && slot <= now / 300 {
                        let peers: Vec<u32> = peers
                            .iter()
                            .take(32)
                            .filter_map(|v| v.as_u64().map(|n| n as u32))
                            .collect();
                        clean.insert(slot, (count, peers));
                    }
                }
                if bad {
                    break;
                }
                if !clean.is_empty()
                    && key.chars().count() <= 80
                    && (key.starts_with("ip:") || key.starts_with("user:"))
                {
                    lc.entries.push((key.to_string(), clean));
                }
            }
        }
        lc
    }

    pub fn observe(
        &mut self,
        line: &str,
        now: i64,
        exclusions: &ExclusionModel,
        context: &mut DetectionContext,
    ) {
        if line.len() > 16384 {
            self.dropped += 1;
            return;
        }
        let Ok(data) = serde_json::from_str::<Value>(line) else {
            self.dropped += 1;
            return;
        };
        let Some(obj) = data.as_object() else { return };
        if obj.get("path").and_then(Value::as_str) != Some("/api/firstfactor")
            || obj.get("method").and_then(Value::as_str) != Some("POST")
        {
            return;
        }
        static MSG: OnceLock<Regex> = OnceLock::new();
        static UNKNOWN: OnceLock<Regex> = OnceLock::new();
        let msg = obj.get("msg").map(value_text).unwrap_or_default();
        // A name that does not exist: Authelia names it here only, and the
        // failed attempt that follows says user ''. Spraying made-up names,
        // the common case, counted as one nameless address before.
        if let Some(m) = rx(&UNKNOWN, r"with username input '([^']{1,256})'").captures(&msg) {
            let seen = (|| -> Option<(String, i64)> {
                let ip: std::net::IpAddr =
                    obj.get("remote_ip").and_then(Value::as_str)?.parse().ok()?;
                let stamp = parse_iso_time(obj.get("time").map(value_text)?.as_str())?;
                Some((ip.to_string(), stamp))
            })();
            if let Some((ip, stamp)) = seen {
                if self.unknown_names.len() >= 1024 && !self.unknown_names.contains_key(&ip) {
                    self.unknown_names.clear();
                }
                let q = self.unknown_names.entry(ip).or_default();
                while q.len() >= 16 {
                    q.pop_front();
                }
                q.push_back((m[1].to_string(), stamp));
            }
            return;
        }
        let Some(m) = rx(
            &MSG,
            r"^Unsuccessful 1FA authentication attempt by user '([^']{0,256})'",
        )
        .captures(&msg) else {
            return;
        };
        let parsed = (|| -> Option<(String, i64, String)> {
            let ip: std::net::IpAddr =
                obj.get("remote_ip").and_then(Value::as_str)?.parse().ok()?;
            let stamp = parse_iso_time(obj.get("time").map(value_text)?.as_str())?;
            let mut username: String = obj
                .get("username")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&m[1])
                .chars()
                .take(256)
                .collect();
            if username.is_empty() {
                let key = ip.to_string();
                if let Some(q) = self.unknown_names.get_mut(&key) {
                    while let Some((name, at)) = q.pop_front() {
                        if (stamp - at).abs() <= 5 {
                            username = name;
                            break;
                        }
                    }
                    if q.is_empty() {
                        self.unknown_names.remove(&key);
                    }
                }
            }
            Some((ip.to_string(), stamp, username))
        })();
        let Some((ip, stamp, username)) = parsed else {
            self.dropped += 1;
            return;
        };
        if !(now - 900 <= stamp && stamp <= now + 30) {
            return;
        }
        let stamp = stamp.min(now);
        let mut keys: Vec<(String, Option<u32>)> = vec![(
            format!("ip:{ip}"),
            if username.is_empty() {
                None
            } else {
                Some(address_key(&username))
            },
        )];
        if !username.is_empty() {
            keys.push((
                format!("user:{}", sha256_hex(username.as_bytes())),
                Some(address_key(&ip)),
            ));
        }
        let slot = stamp / 300;
        for (key, peer) in keys {
            let pos = self.entries.iter().position(|(k, _)| *k == key);
            let mut buckets = match pos {
                Some(p) => self.entries.remove(p).1,
                None => BTreeMap::new(),
            };
            buckets.retain(|&s, _| !(s < now / 300 - 2 || s > now / 300));
            let bucket = buckets.entry(slot).or_insert((0, Vec::new()));
            bucket.0 += 1;
            if let Some(p) = peer {
                if !bucket.1.contains(&p) && bucket.1.len() < 32 {
                    bucket.1.push(p);
                }
            }
            let distinct: HashSet<u32> =
                buckets.values().flat_map(|b| b.1.iter().copied()).collect();
            let count: i64 = buckets.values().map(|b| b.0).sum();
            self.entries.push((key.clone(), buckets));
            while self.entries.len() > 256 {
                self.entries.remove(0);
                self.dropped += 1;
            }
            let mut rules = Vec::new();
            if key.starts_with("ip:") {
                if distinct.len() >= 10 {
                    rules.push("auth:credential-spray");
                }
                if count >= 20 {
                    rules.push("auth:failed-login-burst");
                }
            } else if distinct.len() >= 10 {
                rules.push("auth:distributed-login");
            }
            if !rules.is_empty() {
                let request = auth_request(&ip);
                for rule in rules {
                    let (mut action, _) = context.action(rule, &request, now, "observe");
                    if action != "excepted" && exclusions.verdict(&ip).excluded {
                        action = "trusted".into();
                    }
                    if action == "enforce" && rule == ENFORCEABLE_LOGIN_RULE {
                        self.enforced.push(ip.to_string());
                    }
                    context.note(rule, &request, now, &action);
                }
            }
        }
    }

    pub fn poll(
        &mut self,
        now: i64,
        exclusions: &ExclusionModel,
        context: &mut DetectionContext,
        database: &SecurityDatabase,
    ) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        for line in self.cursor.read(256 * 1024) {
            self.observe(&line, now, exclusions, context);
        }
        if now - self.last_saved >= 300 {
            self.persist(now, database)?;
        }
        Ok(())
    }

    pub fn persist(&mut self, now: i64, database: &SecurityDatabase) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        self.entries.retain(|(_, b)| {
            !b.is_empty() && b.keys().max().copied().unwrap_or(i64::MIN) >= now / 300 - 2
        });
        let rows: Vec<Value> = self
            .entries
            .iter()
            .map(|(k, b)| {
                let buckets: Vec<Value> = b.iter().map(|(s, (c, p))| json!([s, c, p])).collect();
                json!([k, buckets])
            })
            .collect();
        database.set_state(
            LOGIN_CORRELATIONS_KEY,
            &json!({"cursor": cursor_state(&self.cursor), "entries": rows}).to_string(),
        )?;
        self.last_saved = now;
        Ok(())
    }

    pub fn health(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "error": if self.cursor.last_error.is_some() { "log unavailable" } else { "" },
            "lag_bytes": self.cursor.lag_bytes,
            "tracked": self.entries.len(),
            "dropped": self.dropped,
        })
    }
}

fn auth_request(ip: &str) -> ParsedRequest {
    ParsedRequest {
        client_ip: ip.to_string(),
        status: 401,
        frontend: "authelia".into(),
        backend: "authelia/srv1".into(),
        method: "POST".into(),
        path: "/api/firstfactor".into(),
        host: "authelia".into(),
        bad_request: false,
        query_flag: String::new(),
        path_flag: String::new(),
        observation_flags: Vec::new(),
        ts: 0,
        request_id: String::new(),
        bytes_out: 0,
        duration_ms: -1,
        response_ms: -1,
        times: String::new(),
        term: String::new(),
        ban_reason: String::new(),
        user_agent: String::new(),
        authenticated_user: String::new(),
        protocol: String::new(),
    }
}

pub fn cursor_from_state(path: &str, state: Option<&Value>) -> LogCursor {
    let get =
        |k: &str| crate::constants::safe_int_value(state.and_then(|s| s.get(k))).max(0) as u64;
    LogCursor::new(path, get("inode"), get("offset"), get("rotations"))
}

pub fn cursor_state(cursor: &LogCursor) -> Value {
    json!({"inode": cursor.inode, "offset": cursor.offset, "rotations": cursor.rotations})
}

/// `datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()` for the
/// shapes Authelia writes: `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`.
pub fn parse_iso_time(text: &str) -> Option<i64> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = rx(
        &R,
        r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$",
    );
    let c = r.captures(text.trim())?;
    let n = |i: usize| c[i].parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (n(1)?, n(2)?, n(3)?, n(4)?, n(5)?, n(6)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    let mut epoch = days * 86400 + h * 3600 + mi * 60 + s;
    match c.get(7).map(|m| m.as_str()) {
        None | Some("Z") => {
            if c.get(7).is_none() {
                // Naive time: Python treats it as local time.
                epoch -= local_offset_seconds(epoch);
            }
        }
        Some(z) => {
            let sign = if z.starts_with('-') { -1 } else { 1 };
            let digits: String = z[1..].chars().filter(char::is_ascii_digit).collect();
            let oh: i64 = digits.get(0..2)?.parse().ok()?;
            let om: i64 = digits.get(2..4)?.parse().ok()?;
            epoch -= sign * (oh * 3600 + om * 60);
        }
    }
    Some(epoch)
}

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The host's UTC offset at `epoch`, in seconds east of UTC.
pub fn local_offset_seconds(epoch: i64) -> i64 {
    crate::localtime::offset_at(epoch)
}

pub fn sha256_hex(data: &[u8]) -> String {
    crate::sha256::hex(data)
}

// ---------------------------------------------------------------------------
// Signature candidates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Candidate {
    first: i64,
    last: i64,
    ips: BTreeSet<u32>,
    clients: BTreeSet<u32>,
    status: Vec<(String, i64)>,
    hosts: Vec<(String, i64)>,
}

/// Paths refused to many addresses that no signature matches.
#[derive(Debug, Default)]
pub struct PathCandidates {
    paths: LinkedHashMap<(String, String), Candidate>,
    served: LinkedHashMap<u64, i64>,
}

fn key_digest(host: &str, path: &str) -> u64 {
    (u64::from(crate::constants::crc32(host.as_bytes())) << 32)
        | u64::from(crate::constants::crc32(path.as_bytes()))
}

impl PathCandidates {
    #[allow(clippy::too_many_arguments)]
    pub fn note(
        &mut self,
        path: &str,
        ip: &str,
        host: &str,
        status: u16,
        served: bool,
        client: bool,
        ts: i64,
    ) {
        if path.chars().count() > CANDIDATE_MAX_PATH_LENGTH {
            return;
        }
        let host = host.to_lowercase().trim_end_matches('.').to_string();
        let key = (host.clone(), path.to_string());
        let digest = key_digest(&host, path);
        if served {
            self.served.insert(digest, ts);
            if self.served.len() > CANDIDATE_MAX_SERVED {
                self.served.pop_front();
            }
            self.paths.remove(&key);
            return;
        }
        if !ENUMERATION_STATUSES.contains(&status) || self.served.contains_key(&digest) {
            return;
        }
        let mut entry = match self.paths.remove(&key) {
            Some(entry) => entry,
            None => Candidate {
                first: ts,
                last: ts,
                ips: BTreeSet::new(),
                clients: BTreeSet::new(),
                status: Vec::new(),
                hosts: Vec::new(),
            },
        };
        entry.last = ts;
        let akey = address_key(ip);
        if entry.ips.len() < CANDIDATE_MAX_ADDRESSES {
            entry.ips.insert(akey);
        }
        if client && entry.clients.len() < CANDIDATE_MAX_ADDRESSES {
            entry.clients.insert(akey);
        }
        let code = status.to_string();
        match entry.status.iter_mut().find(|(c, _)| *c == code) {
            Some(e) => e.1 += 1,
            None => entry.status.push((code, 1)),
        }
        if !host.is_empty() {
            let known = entry.hosts.iter().any(|(h, _)| *h == host);
            if known || entry.hosts.len() < 5 {
                match entry.hosts.iter_mut().find(|(h, _)| *h == host) {
                    Some(e) => e.1 += 1,
                    None => entry.hosts.push((host, 1)),
                }
            }
        }
        self.paths.insert(key, entry);
        while self.paths.len() > CANDIDATE_MAX_PATHS {
            self.paths.pop_front();
        }
    }

    pub fn prune(&mut self, before: i64) -> usize {
        let n = self.paths.len();
        self.paths.retain(|_, e| e.last >= before);
        self.served.retain(|_, s| *s >= before);
        n - self.paths.len()
    }

    pub fn suggestions(
        &self,
        dismissed: &HashSet<String>,
        limit: usize,
        sigs: &SignatureEngine,
    ) -> Vec<Value> {
        let mut rows: Vec<(bool, i64, i64, Value)> = Vec::new();
        for ((host, path), e) in &self.paths {
            if e.ips.len() < CANDIDATE_MIN_ADDRESSES || dismissed.contains(path) {
                continue;
            }
            let compact = serde_json::to_string(&json!([host, path])).unwrap_or_default();
            if dismissed.contains(&compact) {
                continue;
            }
            if !sigs.classify_path(path).is_empty() {
                continue;
            }
            let mut hosts = e.hosts.clone();
            hosts.sort_by_key(|h| std::cmp::Reverse(h.1));
            let mut status = Map::new();
            for (c, n) in &e.status {
                status.insert(c.clone(), json!(n));
            }
            rows.push((
                !e.clients.is_empty(),
                -(e.ips.len() as i64),
                -e.last,
                json!({
                    "path": path,
                    "host": host,
                    "addresses": e.ips.len(),
                    "clients": e.clients.len(),
                    "first": e.first,
                    "last": e.last,
                    "status": status,
                    "hosts": hosts.into_iter().map(|(h, _)| h).collect::<Vec<_>>(),
                }),
            ));
        }
        rows.sort_by_key(|r| (r.0, r.1, r.2));
        rows.into_iter().take(limit).map(|r| r.3).collect()
    }

    pub fn snapshot(&self, limit: usize) -> Value {
        let mut ranked: Vec<_> = self.paths.iter().collect();
        ranked.sort_by_key(|x| std::cmp::Reverse(x.1.ips.len()));
        let rows: Vec<Value> = ranked
            .into_iter()
            .take(limit)
            .filter(|(_, e)| e.ips.len() >= 2)
            .map(|((_, path), e)| {
                let mut status = Map::new();
                for (c, n) in &e.status {
                    status.insert(c.clone(), json!(n));
                }
                let mut hosts = Map::new();
                for (h, n) in &e.hosts {
                    hosts.insert(h.clone(), json!(n));
                }
                json!([path, e.first, e.last, e.ips, e.clients, status, hosts])
            })
            .collect();
        Value::from(rows)
    }

    pub fn restore(&mut self, rows: &Value) {
        let Some(rows) = rows.as_array() else { return };
        for row in rows.iter().take(CANDIDATE_MAX_PATHS) {
            let Some(r) = row.as_array().filter(|a| a.len() == 7) else {
                continue;
            };
            let Some(hosts) = r[6].as_object().filter(|h| h.len() == 1) else {
                continue;
            };
            let host = hosts.keys().next().cloned().unwrap_or_default();
            if host.chars().count() > MAX_HOST_LENGTH {
                continue;
            }
            let path = value_text(&r[0]);
            if path.chars().count() > CANDIDATE_MAX_PATH_LENGTH {
                continue;
            }
            let (Some(first), Some(last)) = (r[1].as_i64(), r[2].as_i64()) else {
                continue;
            };
            let ips: Option<BTreeSet<u32>> = r[3].as_array().map(|a| {
                a.iter()
                    .take(CANDIDATE_MAX_ADDRESSES)
                    .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect()
            });
            let clients: Option<BTreeSet<u32>> = r[4].as_array().map(|a| {
                a.iter()
                    .take(CANDIDATE_MAX_ADDRESSES)
                    .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect()
            });
            let (Some(ips), Some(clients)) = (ips, clients) else {
                continue;
            };
            let status: Vec<(String, i64)> = r[5]
                .as_object()
                .map(|m| {
                    m.iter()
                        .take(CANDIDATE_MAX_STATUSES)
                        .map(|(k, v)| (k.clone(), v.as_i64().unwrap_or(0)))
                        .collect()
                })
                .unwrap_or_default();
            let hosts_v: Vec<(String, i64)> = hosts
                .iter()
                .map(|(k, v)| (k.clone(), v.as_i64().unwrap_or(0)))
                .collect();
            self.paths.insert(
                (host, path),
                Candidate {
                    first,
                    last,
                    ips,
                    clients,
                    status,
                    hosts: hosts_v,
                },
            );
        }
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Unknown host names
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct UnknownHost {
    first: i64,
    last: i64,
    requests: i64,
    ips: BTreeSet<u32>,
    clients: BTreeSet<u32>,
}

/// Names asked for that serve no site, and who asked.
#[derive(Debug, Default)]
pub struct UnknownHosts {
    hosts: LinkedHashMap<String, UnknownHost>,
}

impl UnknownHosts {
    pub fn note(&mut self, host: &str, ip: &str, client: bool, ts: i64) {
        let mut entry = match self.hosts.remove(host) {
            Some(entry) => entry,
            None => UnknownHost {
                first: ts,
                last: ts,
                requests: 0,
                ips: BTreeSet::new(),
                clients: BTreeSet::new(),
            },
        };
        entry.last = ts;
        entry.requests += 1;
        let key = address_key(ip);
        if entry.ips.len() < CANDIDATE_MAX_ADDRESSES {
            entry.ips.insert(key);
        }
        if client && entry.clients.len() < CANDIDATE_MAX_ADDRESSES {
            entry.clients.insert(key);
        }
        self.hosts.insert(host.to_string(), entry);
        while self.hosts.len() > UNKNOWN_HOSTS_MAX {
            self.hosts.pop_front();
        }
    }

    pub fn prune(&mut self, before: i64) {
        self.hosts.retain(|_, e| e.last >= before);
    }

    pub fn listing(&self, limit: usize) -> Vec<Value> {
        let mut rows: Vec<(i64, i64, Value)> = self
            .hosts
            .iter()
            .map(|(h, e)| {
                (
                    -(e.ips.len() as i64),
                    -e.last,
                    json!({
                        "host": h,
                        "requests": e.requests,
                        "addresses": e.ips.len(),
                        "clients": e.clients.len(),
                        "first": e.first,
                        "last": e.last,
                    }),
                )
            })
            .collect();
        rows.sort_by_key(|r| (r.0, r.1));
        rows.into_iter().take(limit).map(|r| r.2).collect()
    }

    pub fn snapshot(&self) -> Value {
        Value::from(
            self.hosts
                .iter()
                .map(|(h, e)| json!([h, e.first, e.last, e.requests, e.ips, e.clients]))
                .collect::<Vec<_>>(),
        )
    }

    pub fn restore(&mut self, rows: &Value) {
        let Some(rows) = rows.as_array() else { return };
        for row in rows.iter().take(UNKNOWN_HOSTS_MAX) {
            let Some(r) = row.as_array().filter(|a| a.len() == 6) else {
                continue;
            };
            let (Some(first), Some(last), Some(requests)) =
                (r[1].as_i64(), r[2].as_i64(), r[3].as_i64())
            else {
                continue;
            };
            let ips: Option<BTreeSet<u32>> = r[4].as_array().map(|a| {
                a.iter()
                    .take(CANDIDATE_MAX_ADDRESSES)
                    .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect()
            });
            let clients: Option<BTreeSet<u32>> = r[5].as_array().map(|a| {
                a.iter()
                    .take(CANDIDATE_MAX_ADDRESSES)
                    .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect()
            });
            let (Some(ips), Some(clients)) = (ips, clients) else {
                continue;
            };
            let host = value_text(&r[0]);
            if host.chars().count() > MAX_HOST_LENGTH {
                continue;
            }
            self.hosts.insert(
                host,
                UnknownHost {
                    first,
                    last,
                    requests,
                    ips,
                    clients,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_for(ip: &str, path: &str, status: u16) -> ParsedRequest {
        static SIGS: OnceLock<SignatureEngine> = OnceLock::new();
        let sigs = SIGS.get_or_init(SignatureEngine::builtin);
        crate::parser::parse_access_line(
            &format!(
                "2027-01-15T08:00:00+00:00 gw haproxy[1]: {ip}:40000 [15/Jan/2027:08:00:00.000] \
                 fe_https~ be_app/s1 0/0/1/2/3 {status} 120 ---- 1/1/0/0/0 0/0 id=r1 host=app.example \
                 ua=curl/8.0 auth_user=- GET {path} HTTP/1.1"
            ),
            sigs,
        )
        .expect("parse")
    }

    #[test]
    fn restore_caps_host_length_and_statuses() {
        let long_host = "h".repeat(MAX_HOST_LENGTH + 1);
        let mut status = serde_json::Map::new();
        for i in 0..(CANDIDATE_MAX_STATUSES + 10) {
            status.insert(format!("s{i}"), json!(1));
        }
        let rows = json!([
            ["/x", 1, 2, [1], [1], {"200": 1}, {long_host.clone(): 1}],
            ["/y", 1, 2, [1, 2], [1], status, {"ok.example": 1}],
        ]);
        let mut c = PathCandidates::default();
        c.restore(&rows);
        assert_eq!(c.len(), 1, "the over-long host row must be skipped");
        let snap = c.snapshot(10);
        let kept = snap.as_array().unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept[0][5].as_object().unwrap().len(),
            CANDIDATE_MAX_STATUSES,
            "the status map must be capped on restore"
        );

        let mut u = UnknownHosts::default();
        u.restore(&json!([
            [long_host, 1, 2, 3, [1], [1]],
            ["ok.example", 1, 2, 3, [1], [1]],
        ]));
        assert_eq!(u.snapshot().as_array().unwrap().len(), 1);
    }

    // Ordinary visitors take no place in the slow-enumeration tracker: only
    // a missing page does, so patient scanners are not pushed out by them.
    #[test]
    fn only_misses_take_a_place_in_the_slow_tracker() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let sigs = SignatureEngine::builtin();
        let mut ctx = DetectionContext::new(&db, &sigs, 1000);
        for i in 0..5000 {
            ctx.observe_slow(
                &request_for(&format!("198.51.{}.{}", i / 250, i % 250), "/page", 200),
                1000,
                false,
            );
        }
        assert_eq!(ctx.slow.len(), 0, "served pages take no place");
        ctx.observe_slow(&request_for("203.0.113.5", "/missing", 404), 1000, false);
        ctx.observe_slow(&request_for("203.0.113.5", "/page", 200), 1001, false);
        assert_eq!(ctx.slow.len(), 1);
        for i in 0..(DETECTION_SLOW_TRACKED as i64) {
            ctx.observe_slow(
                &request_for(&format!("198.51.{}.{}", i / 250, i % 250), "/missing", 404),
                1002,
                false,
            );
        }
        assert_eq!(ctx.slow.len(), DETECTION_SLOW_TRACKED);
        assert!(
            !ctx.slow
                .contains_key(&("203.0.113.5".to_string(), "app.example".to_string())),
            "the least recent pair goes first"
        );
    }

    // Made-up names: Authelia names them on their own line and logs the
    // failed attempt after it with user ''. Twelve of them from one address
    // are a credential spray, counted towards bans when set so.
    #[test]
    fn spraying_made_up_names_is_seen() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let sigs = SignatureEngine::builtin();
        let now = 1_800_000_000;
        let mut ctx = DetectionContext::new(&db, &sigs, now);
        let mut config = ctx.config.to_json();
        config["modes"] = json!({"auth:credential-spray": "enforce"});
        ctx.replace(&config, &db, &sigs).unwrap();
        let mut lc = LoginCorrelations::new("/nonexistent/authelia.log", &db, now);
        let exclusions = ExclusionModel::from_config(&crate::runtime::GuardConfig::default());
        let time = "2027-01-15T08:00:00Z";
        let stamp = parse_iso_time(time).unwrap();
        for i in 0..12 {
            for msg in [
                format!("Error occurred getting details for user with username input 'nobody{i}' which usually indicates they do not exist"),
                "Unsuccessful 1FA authentication attempt by user ''".to_string(),
            ] {
                let line = json!({"error": "user not found", "level": "error", "method": "POST",
                    "msg": msg, "path": "/api/firstfactor", "remote_ip": "203.0.113.77", "time": time});
                lc.observe(&line.to_string(), stamp, &exclusions, &mut ctx);
            }
        }
        assert!(
            lc.enforced.iter().any(|ip| ip == "203.0.113.77"),
            "{:?}",
            lc.enforced
        );
    }

    // auth:credential-spray may count towards bans; the other login
    // correlations stay warnings.
    #[test]
    fn only_credential_spray_may_count_towards_bans() {
        let sigs = SignatureEngine::builtin();
        let ok = json!({"version": 1, "modes": {"auth:credential-spray": "enforce"}});
        assert!(validate_detection_config(&ok, &sigs, &HashSet::new()).is_ok());
        for rule in ["auth:distributed-login", "auth:failed-login-burst"] {
            let bad = json!({"version": 1, "modes": {rule: "enforce"}});
            assert!(
                validate_detection_config(&bad, &sigs, &HashSet::new()).is_err(),
                "{rule}"
            );
        }
    }

    fn settings(category: &str) -> Value {
        json!({
            "version": 1, "revision": 0,
            "rules": [{"id": "custom:one", "hosts": ["git.example"], "value": "/x", "category": category}],
            "exceptions": [{"id": "exception:one", "rule": "path:vcs", "hosts": ["git.example"],
                            "match": "prefix", "value": "/repo", "reason": "our git server"}],
            "modes": {"path:wordpress": "observe"},
            "profiles": {"dav.example": "webdav"},
        })
    }

    // Switching off the last signature of a category must not take every
    // exception, mode and profile with it at the next start.
    #[test]
    fn settings_survive_a_category_that_is_gone() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let all = SignatureEngine::builtin();
        let mut ctx = DetectionContext::new(&db, &all, 1000);
        ctx.replace(&settings("dependency"), &db, &all).unwrap();
        let stored = ctx.config.to_json();

        let gone = crate::api::apply_overrides(&all, &json!({"added": {}, "disabled": ["vendor"]}));
        assert!(!gone.path_categories().contains("dependency"));
        let mut ctx = DetectionContext::new(&db, &gone, 2000);
        assert_eq!(ctx.config.to_json(), stored);
        assert_eq!(ctx.state_errors, 0);
        assert!(ctx.settings_note().is_none());

        // The page can still be saved with that rule in place, but no new
        // rule gets a category that does not exist.
        let mut next = ctx.config.to_json();
        next["modes"] = json!({});
        ctx.replace(&next, &db, &gone).unwrap();
        let mut next = ctx.config.to_json();
        next["rules"][0]["category"] = json!("made-up");
        assert_eq!(
            ctx.replace(&next, &db, &gone).unwrap_err(),
            "unknown category"
        );
        assert_eq!(ctx.config.revision, 2);
    }

    // One entry a release cannot read costs that entry, not the others, and
    // what was stored is kept.
    #[test]
    fn one_unreadable_entry_does_not_drop_the_rest() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let sigs = SignatureEngine::builtin();
        let mut stored = settings("custom");
        stored["revision"] = json!(7);
        stored["rules"].as_array_mut().unwrap().push(
            json!({"id": "custom:two", "hosts": ["a.example"], "value": "/x", "match": "regex"}),
        );
        stored["modes"]["ghost:rule"] = json!("observe");
        stored["profiles"]["b.example"] = json!("gopher");
        db.set_state(DETECTION_CONFIG_KEY, &stored.to_string())
            .unwrap();

        let mut ctx = DetectionContext::new(&db, &sigs, 1000);
        assert_eq!(ctx.config.revision, 7);
        assert_eq!(ctx.config.rules.len(), 1);
        assert_eq!(ctx.config.exceptions.len(), 1);
        assert_eq!(ctx.config.mode("path:wordpress"), Some("observe"));
        assert_eq!(ctx.config.profiles.len(), 1);
        assert_eq!(ctx.settings_dropped.len(), 3, "{:?}", ctx.settings_dropped);
        assert!(ctx.settings_dropped[0].starts_with("custom:two: "));
        assert!(ctx
            .settings_note()
            .unwrap()
            .1
            .starts_with("Saved entries that are not in use (3): "));
        assert_eq!(
            db.get_state(DETECTION_CONFIG_KEPT_KEY, ""),
            stored.to_string()
        );

        let next = ctx.config.to_json();
        ctx.replace(&next, &db, &sigs).unwrap();
        assert!(ctx.settings_note().is_none());
        assert_eq!(
            db.get_state(DETECTION_CONFIG_KEPT_KEY, ""),
            stored.to_string()
        );
        // From the panel, the same bad entry still refuses the save.
        stored["revision"] = json!(8);
        assert!(ctx.replace(&stored, &db, &sigs).is_err());
    }

    // Settings that cannot be read at all are not overwritten by an ordinary
    // save, only when the operator starts over, and a copy stays.
    #[test]
    fn unreadable_settings_are_not_overwritten_silently() {
        let sigs = SignatureEngine::builtin();
        for stored in ["{\"version\": 2, \"rules\": {}}", "{\"version\": 1,"] {
            let db = SecurityDatabase::open(":memory:").unwrap();
            db.set_state(DETECTION_CONFIG_KEY, stored).unwrap();
            let mut ctx = DetectionContext::new(&db, &sigs, 1000);
            assert!(ctx.summary(&sigs)["settings_unreadable"].is_string());
            assert!(ctx.settings_note().is_some());
            let mut next = ctx.config.to_json();
            assert!(ctx.replace(&next, &db, &sigs).is_err());
            assert_eq!(db.get_state(DETECTION_CONFIG_KEY, ""), stored);

            next["start_over"] = json!(true);
            ctx.replace(&next, &db, &sigs).unwrap();
            assert!(ctx.summary(&sigs)["settings_unreadable"].is_null());
            assert_eq!(db.get_state(DETECTION_CONFIG_KEPT_KEY, ""), stored);
            next = ctx.config.to_json();
            ctx.replace(&next, &db, &sigs).unwrap();
        }
    }

    #[test]
    fn served_applications_are_forgotten_in_time_and_bounded() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let sigs = SignatureEngine::builtin();
        let now = 1_800_000_000;
        let mut ctx = DetectionContext::new(&db, &sigs, now);
        for i in 0..=SERVED_CATEGORY_MAX as i64 {
            ctx.served
                .note(&format!("h{i}.example"), "wordpress", 9, now + i);
        }
        assert_eq!(ctx.served.seen.len(), SERVED_CATEGORY_MAX);
        assert!(!ctx.has_application("h0.example", "wordpress", now));
        assert!(ctx.has_application("h1.example", "wordpress", now));
        ctx.persist(now, true, &db).unwrap();
        let mut ctx = DetectionContext::new(&db, &sigs, now + 600);
        assert!(ctx.has_application("h1.example", "wordpress", now + 600));
        let late = now + SERVED_CATEGORY_TTL + 2;
        assert!(!ctx.has_application("h1.example", "wordpress", late));
        ctx.persist(late, true, &db).unwrap();
        assert!(!ctx.served.seen.keys().any(|(h, _)| h == "h1.example"));

        // A category made decisive since is never excused.
        let redirect = request_for("192.0.2.9", "/x", 302);
        for (category, own) in [("wordpress", true), ("vcs", false)] {
            ctx.served.note("app.example", category, 9, late);
            assert_eq!(ctx.own_redirect(&redirect, category, late, &sigs), own);
        }
    }

    #[test]
    fn candidates_refresh_order_and_drop_previously_served_paths() {
        let mut names = UnknownHosts::default();
        names.note("one.test", "192.0.2.1", false, 1);
        names.note("two.test", "192.0.2.2", false, 2);
        names.note("one.test", "192.0.2.3", true, 3);
        let saved = names.snapshot();
        assert_eq!(saved[0][0], "two.test");
        assert_eq!(saved[1][3], 2);
        let mut restored = UnknownHosts::default();
        restored.restore(&saved);
        assert_eq!(restored.snapshot(), saved);

        let mut paths = PathCandidates::default();
        paths.note("/sample", "192.0.2.1", "one.test", 404, false, false, 1);
        assert_eq!(paths.len(), 1);
        paths.note("/sample", "192.0.2.1", "one.test", 200, true, false, 2);
        paths.note("/sample", "192.0.2.2", "one.test", 404, false, false, 3);
        assert!(paths.is_empty());
        paths.prune(3);
        paths.note("/sample", "192.0.2.2", "one.test", 404, false, false, 4);
        assert_eq!(paths.len(), 1);
    }

    #[test]
    fn iso_time_parses_authelia_stamps() {
        assert_eq!(parse_iso_time("2026-11-22T10:00:00Z"), Some(1_795_341_600));
        assert_eq!(
            parse_iso_time("2026-11-22T11:00:00+01:00"),
            Some(1_795_341_600)
        );
        assert_eq!(
            parse_iso_time("2026-11-22T10:00:00.123456Z"),
            Some(1_795_341_600)
        );
        assert_eq!(parse_iso_time("nonsense"), None);
    }

    #[test]
    fn catch_all_needs_three_paths() {
        let mut c = CatchAllPages::default();
        assert!(!c.is_catch_all("h", 1477, "/.env"));
        assert!(!c.is_catch_all("h", 1477, "/backup.sql"));
        assert!(!c.known("h", 1477));
        assert!(c.is_catch_all("h", 1477, "/phpinfo.php"));
        assert!(c.known("h", 1477));
        assert!(!c.known("other", 1477));
    }

    // Concurrent failed logins with made-up usernames from the same IP must
    // not overwrite each other before their matching user '' failure lines arrive.
    #[test]
    fn concurrent_made_up_usernames_are_all_counted() {
        let db = SecurityDatabase::open(":memory:").unwrap();
        let sigs = SignatureEngine::builtin();
        let now = 1_800_000_000i64;
        let mut ctx = DetectionContext::new(&db, &sigs, now);
        let mut config = ctx.config.to_json();
        config["modes"] = json!({"auth:credential-spray": "enforce"});
        ctx.replace(&config, &db, &sigs).unwrap();
        let exclusions = ExclusionModel::from_config(&crate::runtime::GuardConfig::default());
        let mut lc = LoginCorrelations::new("/nonexistent/authelia.log", &db, now);
        let time = "2027-01-15T08:00:00Z";
        let stamp = parse_iso_time(time).unwrap();
        // Send 12 unknown-username lines first, then 12 empty-user failure lines.
        for i in 0..12 {
            let pre = json!({
                "method": "POST",
                "path": "/api/firstfactor",
                "remote_ip": "198.51.100.77",
                "time": time,
                "msg": format!("Error occurred getting details for user with username input 'ghost{i}': user not found")
            })
            .to_string();
            lc.observe(&pre, stamp, &exclusions, &mut ctx);
        }
        for _ in 0..12 {
            let fail = json!({
                "method": "POST",
                "path": "/api/firstfactor",
                "remote_ip": "198.51.100.77",
                "time": time,
                "msg": "Unsuccessful 1FA authentication attempt by user ''"
            })
            .to_string();
            lc.observe(&fail, stamp, &exclusions, &mut ctx);
        }
        assert!(
            lc.enforced.iter().any(|ip| ip == "198.51.100.77"),
            "all 12 concurrent made-up usernames should trigger credential spray: {:?}",
            lc.enforced
        );
    }
}
