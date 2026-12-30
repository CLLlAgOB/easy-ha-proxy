use super::*;

fn test_shared() -> Shared {
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    let sigs = Arc::new(RwLock::new(Arc::new(SignatureEngine::builtin())));
    let requests = Arc::new(RwLock::new(None));
    let engine = Engine::new(
        GuardConfig::default(),
        db.clone(),
        sigs.clone(),
        None,
        requests.clone(),
    );
    Shared {
        engine: Mutex::new(engine),
        decisions: Mutex::new(()),
        alerts: None,
        stop: Arc::new(AtomicBool::new(false)),
        lag_bytes: Arc::new(AtomicU64::new(0)),
        db,
        live: None,
        requests,
        sigs,
        shipped: Mutex::new(Arc::new(SignatureEngine::builtin())),
        overrides: Mutex::new(json!({})),
        config: GuardConfig::default(),
        token: String::new(),
        request_log_path: String::new(),
        signatures_path: String::new(),
    }
}

#[test]
fn invalid_unban_is_rejected_before_touching_haproxy() {
    let shared = test_shared();
    assert!(matches!(
        shared.forget_ban("not an address", Some(1)),
        Err(EngineError::Value(_))
    ));
    assert!(matches!(
        shared.forget_ban("", Some(1)),
        Err(EngineError::Value(_))
    ));
}

#[cfg(unix)]
#[test]
fn operator_unban_records_the_adaptive_code() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let ip = "198.51.100.31";
    let socket = std::env::temp_dir().join(format!("guardd-unban-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    for (active, scheduled, expected) in [
        (Some(41), 40, 41),
        (Some(40), 41, 40),
        (Some(50), 41, 50),
        (None, 41, 41),
        (None, 0, 40),
    ] {
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let mut active = active;
            let commands = if active.is_some() { 3 } else { 2 };
            for _ in 0..commands {
                let (mut stream, _) = listener.accept().unwrap();
                let mut command = String::new();
                BufReader::new(&stream).read_line(&mut command).unwrap();
                match command.trim() {
                    cmd if cmd == format!("show table tbl_ban key {ip}") => {
                        writeln!(stream, "# table: tbl_ban, type: ip, size:1024, used:0").unwrap();
                        if let Some(code) = active {
                            writeln!(stream, "0x1: key={ip} exp=1000 gpc0=1 gpt0={code}").unwrap();
                        }
                    }
                    cmd if cmd == format!("clear table tbl_ban key {ip}") => active = None,
                    cmd if cmd
                        == format!("set table tbl_ban key {ip} data.gpc0 0 data.gpt0 50") =>
                    {
                        active = None;
                    }
                    other => panic!("unexpected HAProxy command: {other}"),
                }
            }
        });
        let shared = test_shared();
        shared.engine().enforcer.haproxy_socket = socket.to_string_lossy().into_owned();
        let verdict = crate::scoring::Verdict {
            excluded: false,
            reason: String::new(),
            source: String::new(),
        };
        shared.db.observe_ip(ip, 1, &verdict).unwrap();
        shared.db.set_ban(ip, 3600, scheduled, 1).unwrap();
        let result = shared.forget_ban(ip, Some(2)).unwrap();
        assert_eq!(result["cleared"], true);
        assert_eq!(result["lifted"], active.is_some());
        assert!(shared.db.scheduled_ban(ip).unwrap().is_none());
        let decisions = shared.db.ban_decisions(ip, 1).unwrap();
        assert_eq!(decisions[0]["action"], "lifted");
        assert_eq!(decisions[0]["source"], "operator");
        assert_eq!(decisions[0]["code"], expected);
        server.join().unwrap();
        std::fs::remove_file(&socket).unwrap();
    }
}

// Shared::apply_enforcement_locked acknowledges a queued address only
// after its check succeeded: a failed check returns first, and the
// address must still be in the next batch.
#[test]
fn failed_check_stays_queued() {
    let shared = test_shared();
    let mut e = shared.engine();
    e.sink.queue.mark("192.0.2.1", false);
    e.sink.queue.mark("192.0.2.2", false);
    let pending = e.sink.queue.batch(10);
    assert_eq!(pending.len(), 2);
    for (ip, generation) in &pending {
        if ip == "192.0.2.2" {
            break; // the check failed: no acknowledgement
        }
        e.sink.queue.acknowledge(ip, *generation);
    }
    let retry = e.sink.queue.batch(10);
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].0, "192.0.2.2");
}

// Moved from Engine to Shared: the switch is validated, stored and
// applied to the engine without holding the engine lock afterwards.
#[test]
fn first_step_page_switch_goes_through_shared() {
    let shared = test_shared();
    assert!(matches!(
        shared.set_first_step_page(&json!("yes")),
        Err(EngineError::Value(_))
    ));
    shared.engine().first_step_page = false;
    let state = shared.set_first_step_page(&json!(true)).unwrap();
    assert_eq!(state["enabled"], json!(true));
    assert_eq!(state["changed"], json!(0));
    assert!(shared.engine().first_step_page);
    assert_eq!(shared.db.get_state(FIRST_STEP_PAGE_KEY, ""), "1");
    // The decisions lock is free again for the next ban change.
    assert!(shared.decisions.try_lock().is_ok());
}

// A user signed in yesterday; their tbl_ip_auth entry (9 h) is gone and
// they had no finding before, so they never had an ip_state row. One
// finding worth 60 must still meet the sign-in trust, not a ban.
#[test]
fn sign_in_trust_holds_for_an_address_without_earlier_findings() {
    let shared = test_shared();
    let ip = "198.51.100.30";
    let now = utc_now();
    shared
        .db
        .record_authenticated(&[ip.to_string()], now - 86_400)
        .unwrap();
    let verdict = crate::scoring::Verdict {
        excluded: false,
        reason: String::new(),
        source: String::new(),
    };
    shared.db.observe_ip(ip, now, &verdict).unwrap();
    let finding = |ts: i64, event_type: &str, category: &str| crate::secdb::NewEvent {
        ts,
        ip: ip.into(),
        event_type: event_type.into(),
        category: category.into(),
        source: "test".into(),
        ..Default::default()
    };
    // Minor findings from a NAT neighbour add up past the ban score: the
    // sign-in spares the address.
    shared
        .db
        .record_events(&[
            finding(now, crate::constants::EVENT_SCANNER_PATH, "wordpress"),
            finding(now, crate::constants::EVENT_SCANNER_PATH, "config"),
        ])
        .unwrap();
    let mut e = shared.engine();
    e.sink.ban_policy = crate::haconfig::BAN_POLICY_U02;
    let rep = e.reputation(ip, now, None, None).unwrap();
    assert!(rep.score >= 60, "the findings score {}", rep.score);
    assert_eq!(rep.authenticated_at, now - 86_400);
    assert!(!rep.would_ban);
    assert!(
        rep.blockers
            .iter()
            .any(|b| b == "signed in within the last 7 days"),
        "{:?}",
        rep.blockers
    );

    // A decisive one (a secrets probe) bans it like any other address.
    shared
        .db
        .record_events(&[finding(
            now,
            crate::constants::EVENT_SCANNER_DECISIVE,
            "secrets",
        )])
        .unwrap();
    let rep = e.reputation(ip, now, None, None).unwrap();
    assert!(rep.decisive);
    assert!(rep.blockers.is_empty(), "{:?}", rep.blockers);
    assert!(rep.would_ban);

    // Under the older policy a sign-in spares minor findings for good, and a
    // decisive one still bans.
    e.sink.ban_policy = crate::haconfig::BAN_POLICY_LEGACY;
    let rep = e.reputation(ip, now, None, None).unwrap();
    assert!(rep.blockers.is_empty(), "{:?}", rep.blockers);
    assert!(rep.would_ban);

    // Eight days later the trust is over: minor findings alone ban.
    e.sink.ban_policy = crate::haconfig::BAN_POLICY_U02;
    let later = now + 8 * 86_400;
    shared
        .db
        .record_events(&[
            finding(later, crate::constants::EVENT_SCANNER_PATH, "wordpress"),
            finding(later, crate::constants::EVENT_SCANNER_PATH, "config"),
        ])
        .unwrap();
    let rep = e.reputation(ip, later, None, None).unwrap();
    assert!(!rep.decisive);
    assert!(rep.blockers.is_empty(), "{:?}", rep.blockers);
    assert!(rep.would_ban);
}

// The older policy: a sign-in spares an address minor findings for good.
#[test]
fn older_policy_spares_a_signed_in_address_minor_findings_for_good() {
    let shared = test_shared();
    let ip = "198.51.100.31";
    let now = utc_now();
    shared
        .db
        .record_authenticated(&[ip.to_string()], now - 30 * 86_400)
        .unwrap();
    let verdict = crate::scoring::Verdict {
        excluded: false,
        reason: String::new(),
        source: String::new(),
    };
    shared.db.observe_ip(ip, now, &verdict).unwrap();
    let finding = |event_type: &str, category: &str| crate::secdb::NewEvent {
        ts: now,
        ip: ip.into(),
        event_type: event_type.into(),
        category: category.into(),
        source: "test".into(),
        ..Default::default()
    };
    shared
        .db
        .record_events(&[
            finding(crate::constants::EVENT_SCANNER_PATH, "wordpress"),
            finding(crate::constants::EVENT_SCANNER_PATH, "config"),
        ])
        .unwrap();
    let mut e = shared.engine();
    e.sink.ban_policy = crate::haconfig::BAN_POLICY_LEGACY;
    let rep = e.reputation(ip, now, None, None).unwrap();
    assert!(!rep.would_ban);
    assert!(rep.blockers.iter().any(|b| b == "has authenticated before"));
}

// The ladder, played out: after every ban the address comes back `gap`
// seconds after the ban ended with a new finding, and gets the step
// strike_level picks. Returns the lengths given, in hours.
fn ladder_with_gap(gap: i64, bans: usize) -> Vec<i64> {
    let shared = test_shared();
    let e = shared.engine();
    let ip = "203.0.113.77";
    let ladder = e.ban_durations.clone();
    let mut now = 1_800_000_000;
    let mut given = Vec::new();
    for _ in 0..bans {
        shared
            .db
            .record_events(&[crate::secdb::NewEvent {
                ts: now,
                ip: ip.into(),
                event_type: crate::constants::EVENT_SCANNER_DECISIVE.into(),
                source: "test".into(),
                ..Default::default()
            }])
            .unwrap();
        let level = e.strike_level(ip, now).unwrap();
        let seconds = ladder[(level as usize).min(ladder.len() - 1)];
        shared
            .db
            .record_events(&[crate::secdb::NewEvent {
                ts: now,
                ip: ip.into(),
                event_type: crate::constants::EVENT_BAN_APPLIED.into(),
                source: "guardd".into(),
                detail: format!("score=60 seconds={seconds} [scanner]"),
                ..Default::default()
            }])
            .unwrap();
        given.push(seconds / 3600);
        now += seconds + gap;
    }
    given
}

#[test]
fn ladder_climbs_for_returners_and_forgets_after_silence() {
    // Back at once, or a day after each ban ended: every step is reached
    // (it used to circle at 7 days for the daily returner).
    assert_eq!(ladder_with_gap(60, 5), vec![1, 168, 720, 2160, 2160]);
    assert_eq!(ladder_with_gap(20 * 3600, 5), vec![1, 168, 720, 2160, 2160]);
    // Silent for 25 days after a 1 h ban: a new start, so the first step
    // (and its page) again, not 7 days without warning.
    assert_eq!(ladder_with_gap(25 * 86400, 3), vec![1, 1, 1]);
}

#[test]
fn ladder_keeps_the_step_inside_its_memory() {
    let shared = test_shared();
    let e = shared.engine();
    let ip = "203.0.113.78";
    let t = 1_800_000_000;
    let ev = |ts: i64, kind: &str, detail: &str| crate::secdb::NewEvent {
        ts,
        ip: ip.into(),
        event_type: kind.into(),
        source: "test".into(),
        detail: detail.into(),
        ..Default::default()
    };
    // A 7-day ban (second step) that ended 10 days ago: within its 21-day
    // memory the next ban is the third step.
    shared
        .db
        .record_events(&[
            ev(t, crate::constants::EVENT_SCANNER_DECISIVE, ""),
            ev(
                t,
                crate::constants::EVENT_BAN_APPLIED,
                "score=60 seconds=3600 [x]",
            ),
            ev(t + 3700, crate::constants::EVENT_SCANNER_DECISIVE, ""),
            ev(
                t + 3700,
                crate::constants::EVENT_BAN_APPLIED,
                "score=60 seconds=604800 [x]",
            ),
        ])
        .unwrap();
    let ended = t + 3700 + 604_800;
    let back = ended + 10 * 86400;
    assert_eq!(e.strike_level(ip, back).unwrap(), 2);
    // The same return 30 days after: forgotten.
    assert_eq!(e.strike_level(ip, ended + 30 * 86400).unwrap(), 0);
    // A ban escalated while the previous one still runs keeps its step.
    assert_eq!(e.strike_level(ip, t + 3700 + 600).unwrap(), 2);
}

// A 30-day ban's table entry lives 168 h from its last write: written again
// in its last hour, never while it has time left, never over another code,
// and not when the ban ends before the entry does.
#[test]
fn long_bans_are_renewed_before_their_entry_expires() {
    use super::shared::entry_needs_renewal;
    let now = 1_800_000_000;
    let month = now + 30 * 86400;
    let never = 0;
    let renew = |standing, left, code, until, renewed_at| {
        entry_needs_renewal(standing, left, code, until, now, renewed_at)
    };
    assert!(renew(40, 1800, 40, month, never));
    assert!(renew(41, 0, 41, month, never));
    assert!(!renew(40, 7200, 40, month, never), "an hour or more left");
    assert!(!renew(30, 1800, 40, month, never), "HAProxy's own code");
    assert!(!renew(40, -1, 40, month, never), "expiry unknown");
    assert!(
        !renew(40, 1800, 40, now + 1200, never),
        "the ban ends first"
    );
    // A table expire of an hour or less: every write leaves under an hour,
    // so the half-hour pause is what stops a write on every cycle.
    assert!(!renew(40, 3500, 40, month, now - 600), "renewed 10 min ago");
    assert!(renew(40, 1700, 40, month, now - 1900));
}

// After an outage the backlog of an hour is read in one cycle. Windows run
// on each line's own time, so 120 refused paths spread over an hour are not
// a burst; the same 120 within a minute still are.
fn enumeration_events(spread_seconds: i64) -> Vec<String> {
    let shared = test_shared();
    let ip = "203.0.113.90";
    let sigs = SignatureEngine::builtin();
    let now = 1_800_003_600;
    let first = now - 3600;
    let mut e = shared.engine();
    for i in 0..120i64 {
        let stamp = first + i * spread_seconds / 120;
        let line = format!(
            "2027-01-15T08:00:00+00:00 gw haproxy[1]: {ip}:40000 [15/Jan/2027:08:00:00.000] \
             fe_https~ be_app/s1 0/0/1/2/3 404 120 ---- 1/1/0/0/0 0/0 id=r{i} host=app.example \
             ua=curl/8.0 auth_user=- GET /missing/page-{i} HTTP/1.1"
        );
        let req = crate::parser::parse_access_line(&line, &sigs).expect("parse");
        e.observe_request(&req, now, Some(stamp as f64), &sigs)
            .unwrap();
    }
    shared
        .db
        .events_for(ip, 0, 500)
        .unwrap()
        .into_iter()
        .map(|ev| ev.event_type)
        .filter(|t| t == EVENT_WIDE_ENUM || t == EVENT_MASS_ENUM)
        .collect()
}

#[test]
fn a_backlog_read_late_is_not_a_burst() {
    assert!(enumeration_events(3600).is_empty(), "spread over an hour");
    let burst = enumeration_events(60);
    assert!(burst.iter().any(|t| t == EVENT_MASS_ENUM), "{burst:?}");
}

// One stray small finding a few hours after a ban, then weeks of silence:
// the address went quiet for longer than the step's memory, so it starts
// over (the first step and its page), whatever the stray row's age.
#[test]
fn a_stray_finding_does_not_keep_the_chain_alive() {
    let shared = test_shared();
    let e = shared.engine();
    let ip = "203.0.113.79";
    let t = 1_800_000_000;
    let ev = |ts: i64, kind: &str, detail: &str| crate::secdb::NewEvent {
        ts,
        ip: ip.into(),
        event_type: kind.into(),
        source: "test".into(),
        detail: detail.into(),
        ..Default::default()
    };
    shared
        .db
        .record_events(&[
            ev(t, crate::constants::EVENT_SCANNER_DECISIVE, ""),
            ev(
                t,
                crate::constants::EVENT_BAN_APPLIED,
                "score=60 seconds=3600 [x]",
            ),
            ev(
                t + 3 * 3600,
                crate::constants::EVENT_INVALID_HOST,
                "distinct=5",
            ),
        ])
        .unwrap();
    assert_eq!(e.strike_level(ip, t + 20 * 86400).unwrap(), 0);
    // Back the next morning instead: still the same offender.
    assert_eq!(e.strike_level(ip, t + 20 * 3600).unwrap(), 1);
}

// Only the global and the admin allow lists lift a standing ban: HAProxy
// stops refusing those (!ip_whitelist / !allowed_admin) and so does the
// firewall. The GeoIP allow list and a sign-in do not, as in HAProxy.
#[test]
fn only_the_allow_lists_lift_a_ban() {
    let dir = std::env::temp_dir().join(format!("guardd-allow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().to_string()
    };
    let cfg = GuardConfig {
        whitelist_files: vec![
            write("whitelist.ip", "198.51.100.0/24\n"),
            write("admin.allow", "192.0.2.10\n"),
            write("whitelist-geo.ip", "203.0.113.0/24\n"),
        ],
        ..GuardConfig::default()
    };
    let shared = test_shared();
    shared.engine().sink.exclusions = crate::scoring::ExclusionModel::from_config(&cfg);
    assert!(shared.allow_listed("198.51.100.7"), "global allow list");
    assert!(!shared.allow_listed("203.0.113.9"), "GeoIP allow list");
    assert!(!shared.allow_listed("192.0.2.99"), "listed nowhere");
    // The admin list only while HAProxy exempts it (admin IPs on).
    assert!(
        !shared.allow_listed("192.0.2.10"),
        "admin list, admin IPs off"
    );
    shared.engine().sink.exclusions.admin_exempts_bans = true;
    assert!(
        shared.allow_listed("192.0.2.10"),
        "admin list, admin IPs on"
    );
    // Signed in as well as listed: still lifted (verdict says "authenticated").
    let mut auth = HashMap::new();
    let mut row = HashMap::new();
    row.insert("gpc0".to_string(), "1".to_string());
    auth.insert("198.51.100.7".to_string(), row);
    shared.engine().sink.exclusions.refresh_authenticated(&auth);
    assert!(shared.allow_listed("198.51.100.7"), "listed and signed in");
    let _ = std::fs::remove_dir_all(&dir);
}

// An address whose sign-in lapses is queued at once, not left to the
// periodic sweep (which now runs every few cycles).
#[test]
fn a_lapsed_sign_in_is_queued_for_judgement() {
    let shared = test_shared();
    let row = |gpc0: &str| {
        let mut f = HashMap::new();
        f.insert("gpc0".to_string(), gpc0.to_string());
        f
    };
    let mut e = shared.engine();
    let mut both = HashMap::new();
    both.insert("192.0.2.31".to_string(), row("1"));
    both.insert("192.0.2.32".to_string(), row("1"));
    assert!(e.sink.exclusions.refresh_authenticated(&both).is_empty());
    let mut one = HashMap::new();
    one.insert("192.0.2.32".to_string(), row("1"));
    one.insert("192.0.2.33".to_string(), row("0"));
    assert_eq!(
        e.sink.exclusions.refresh_authenticated(&one),
        vec!["192.0.2.31".to_string()]
    );
}

// The sweep: a forced pass from the first address at start, then every
// SWEEP_EVERY_CYCLES cycles; a queue overflow forces a new pass from the start.
#[test]
fn sweep_runs_forced_from_the_start_then_periodically() {
    let shared = test_shared();
    let mut e = shared.engine();
    assert_eq!(
        e.sweep_now(),
        (true, true),
        "start: forced, from the first address"
    );
    assert_eq!(e.sweep_now(), (true, false), "the forced pass continues");
    e.sweep_pass_done();
    let due: Vec<bool> = (0..12).map(|_| e.sweep_now().0).collect();
    assert_eq!(due.iter().filter(|d| **d).count(), 2, "{due:?}");
    e.sink.queue.overflowed += 1;
    assert_eq!(
        e.sweep_now(),
        (true, true),
        "marks were dropped: a full pass"
    );
    e.sweep_pass_done();
    e.force_sweep();
    assert_eq!(
        e.sweep_now(),
        (true, true),
        "a mode or list change: from the start again"
    );
}

// A held manual ban is noted in the database when new and then every
// MANUAL_SEEN_WRITE_SECONDS, not every cycle; the engine keeps the exact
// time and writes it at shutdown.
#[test]
fn held_manual_bans_are_written_every_few_minutes() {
    let shared = test_shared();
    let mut e = shared.engine();
    let ip = "203.0.113.50".to_string();
    let mut fields = HashMap::new();
    fields.insert("gpc0".to_string(), "1".to_string());
    fields.insert("gpt0".to_string(), MANUAL_BAN_CODE.to_string());
    fields.insert("exp".to_string(), "86400000".to_string());
    let bans: HashMap<String, HashMap<String, String>> = [(ip.clone(), fields)].into();
    let seen = |e: &Engine| e.db.manual_bans().unwrap()[&ip].seen_at;
    let t = 1_000_000;
    e.keep_manual_bans(&bans, t).unwrap();
    assert_eq!(seen(&e), t);
    e.keep_manual_bans(&bans, t + 10).unwrap();
    e.keep_manual_bans(&bans, t + 20).unwrap();
    assert_eq!(seen(&e), t, "written every cycle");
    assert_eq!(e.manual_seen[&ip], t + 20);
    e.keep_manual_bans(&bans, t + MANUAL_SEEN_WRITE_SECONDS)
        .unwrap();
    assert_eq!(seen(&e), t + MANUAL_SEEN_WRITE_SECONDS);
    e.keep_manual_bans(&bans, t + MANUAL_SEEN_WRITE_SECONDS + 10)
        .unwrap();
    e.stop();
    assert_eq!(
        seen(&e),
        t + MANUAL_SEEN_WRITE_SECONDS + 10,
        "not written at shutdown"
    );
}

fn line_at(second: u32, ip: &str, path: &str, status: u16) -> String {
    format!(
        "2027-01-15T08:00:{second:02}+00:00 gw haproxy[1]: {ip}:40000 [15/Jan/2027:08:00:{second:02}.000] \
         fe_https~ be_app/s1 0/0/1/2/3 {status} 120 ---- 1/1/0/0/0 0/0 id=r{second} host=app.example \
         ua=curl/8.0 auth_user=- GET {path} HTTP/1.1"
    )
}

// security.db refusing writes stops detection for the rest of a batch, not
// Live: every line of it still reaches the buffer.
#[test]
fn a_database_error_does_not_lose_the_batch() {
    let shared = test_shared();
    let lines: Vec<String> = (0..20)
        .map(|i| line_at(i, &format!("203.0.113.{}", 10 + i), "/.env", 404))
        .collect();
    shared.db.refuse_writes();
    let mut e = shared.engine();
    let result = e.ingest_log_lines(&lines, 1_800_000_000);
    let records = lock(e.live.as_ref().unwrap()).status()["records"].as_u64();
    assert!(result.is_err(), "the failure is reported");
    assert_eq!(records, Some(20));
    assert_eq!(e.lines_parsed, 20);
}

// An access line no request can be read from is counted; other lines of
// the log are not.
#[test]
fn unread_access_lines_are_counted() {
    let shared = test_shared();
    let whole = line_at(1, "203.0.113.9", "/", 200);
    let cut = whole.split(" GET ").next().unwrap().to_string();
    let notice = "2027-01-15T08:00:02+00:00 gw haproxy[1]: Server be_app/s1 is UP".to_string();
    let mut e = shared.engine();
    e.ingest_log_lines(&[whole, cut, notice], 1_800_000_000)
        .unwrap();
    assert_eq!((e.lines_read, e.lines_parsed, e.lines_unparsed), (3, 1, 1));
    assert_eq!(e.health().unwrap()["log"]["lines_unparsed"], 1);
    assert_eq!(e.detection_state()["limits"]["lines_unparsed"], 1);
}

/// An engine as after a start on this database.
fn engine_on(db: &Arc<SecurityDatabase>) -> Engine {
    Engine::new(
        GuardConfig::default(),
        db.clone(),
        Arc::new(RwLock::new(Arc::new(SignatureEngine::builtin()))),
        None,
        Arc::new(RwLock::new(None)),
    )
}

/// One request at `at`: what it asked, the answer and its size.
fn visit(e: &mut Engine, at: i64, ip: &str, host: &str, what: &str, status: u16, size: u64) {
    let sigs = e.sig();
    let line = format!(
        "2027-01-15T08:00:00+00:00 gw haproxy[1]: {ip}:40000 [15/Jan/2027:08:00:00.000] \
         fe_https~ be_app/s1 0/0/1/2/3 {status} {size} ---- 1/1/0/0/0 0/0 id=r1 host={host} \
         ua=curl/8.0 auth_user=- {what} HTTP/1.1"
    );
    let request = parse_access_line(&line, &sigs).expect("parse");
    e.observe_request(&request, at, Some(at as f64), &sigs)
        .unwrap();
}

fn score(e: &Engine, ip: &str, at: i64) -> i64 {
    e.reputation(ip, at, None, None).unwrap().score
}

// The owner of a WordPress site signs in, saves a post and comes back after
// a few hours, also after guardd was restarted: none of it is scanning.
#[test]
fn a_sites_own_users_are_not_scanners() {
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    let owner = "203.0.113.21";
    let start = utc_now() - 6 * 3600;
    let mut e = engine_on(&db);
    visit(
        &mut e,
        start,
        owner,
        "blog.example",
        "GET /wp-login.php",
        200,
        5120,
    );
    visit(
        &mut e,
        start + 9,
        owner,
        "blog.example",
        "POST /wp-login.php",
        302,
        900,
    );
    assert_eq!(score(&e, owner, start + 10), 0);
    e.stop();

    let mut e = engine_on(&db);
    let later = start + 3 * 3600;
    visit(
        &mut e,
        later,
        owner,
        "blog.example",
        "POST /wp-login.php",
        302,
        900,
    );
    visit(
        &mut e,
        later + 5,
        owner,
        "blog.example",
        "POST /wp-admin/post.php",
        302,
        800,
    );
    assert_eq!(score(&e, owner, later + 6), 0);
    // The statistics on the rules page agree.
    assert_eq!(e.detection_state()["stats"], json!([]));

    // The same redirect from a site that never served a WordPress page.
    visit(
        &mut e,
        later,
        owner,
        "shop.example",
        "GET /wp-login.php",
        302,
        300,
    );
    assert_eq!(score(&e, owner, later + 1), 35);
}

// A 304 is the application answering, on every path under it.
#[test]
fn an_unchanged_page_is_a_served_page() {
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    let mut e = engine_on(&db);
    let (user, now) = ("203.0.113.22", utc_now());
    visit(
        &mut e,
        now - 9000,
        user,
        "ci.example",
        "GET /jenkins/",
        304,
        180,
    );
    assert_eq!(score(&e, user, now - 9000), 0);
    visit(
        &mut e,
        now - 8000,
        user,
        "ci.example",
        "GET /jenkins/",
        200,
        9000,
    );
    for page in ["a", "b", "c", "d", "e"] {
        let what = format!("GET /jenkins/job/{page}/");
        visit(&mut e, now, user, "ci.example", &what, 304, 180);
    }
    assert_eq!(score(&e, user, now), 0, "304s are all of one size");
}

// Coming back is not scanning by itself: one kind of guessable path,
// answered by a redirect or by the application that is there.
#[test]
fn coming_back_to_one_application_is_not_a_ban() {
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    let mut e = engine_on(&db);
    let (at, later) = (utc_now() - 4 * 3600, utc_now());
    // Nobody has seen this site serve WordPress: counted, but not twice.
    for t in [at, later] {
        visit(
            &mut e,
            t,
            "203.0.113.23",
            "new.example",
            "GET /wp-admin/",
            302,
            300,
        );
    }
    assert_eq!(score(&e, "203.0.113.23", later), 35);
    // Jenkins sends a visitor without a session to its sign-in with a 403.
    visit(
        &mut e,
        at,
        "203.0.113.24",
        "ci.example",
        "GET /jenkins/login",
        200,
        7000,
    );
    for t in [at, later] {
        visit(
            &mut e,
            t,
            "203.0.113.25",
            "ci.example",
            "GET /jenkins/",
            403,
            300,
        );
    }
    assert_eq!(score(&e, "203.0.113.25", later), 35);
    // Nor a sign-in challenge before the page, or a page that is gone.
    let user = "192.0.2.31";
    for t in [at, later] {
        for status in [401, 404, 410] {
            visit(&mut e, t, user, "ci.example", "GET /jenkins/x", status, 300);
        }
        visit(&mut e, t, user, "ci.example", "GET /jenkins/", 200, 9000);
    }
    assert_eq!(score(&e, user, later), 35);
    // A scanner is still one: missing pages where there is no such
    // application, or more than one kind.
    let (missing, wide) = ("198.51.100.26", "192.0.2.27");
    for t in [at, later] {
        visit(
            &mut e,
            t,
            missing,
            "new.example",
            "GET /jenkins/x",
            404,
            300,
        );
        visit(&mut e, t, wide, "new.example", "GET /wp-admin/", 302, 300);
        visit(&mut e, t, wide, "new.example", "GET /jenkins/", 302, 300);
    }
    assert_eq!(score(&e, missing, later), 65);
    let recurring = |ip: &str| {
        let events = db.events_for(ip, 0, 50).unwrap();
        events.iter().any(|ev| ev.event_type == EVENT_RECURRING)
    };
    assert!(recurring(missing) && recurring(wide));
    assert!(!recurring("203.0.113.23") && !recurring("203.0.113.25"));
}

// Only a page of the site's own is remembered: not a catch-all page, an
// answer to OPTIONS, or a decisive path.
#[test]
fn only_a_real_application_excuses_its_redirects() {
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    let mut e = engine_on(&db);
    let (someone, scanner, now) = ("203.0.113.28", "198.51.100.29", utc_now());
    for path in ["/wp-login.php", "/jenkins/", "/phpmyadmin/"] {
        let what = format!("GET {path}");
        visit(&mut e, now, someone, "spa.example", &what, 200, 1477);
    }
    visit(
        &mut e,
        now,
        someone,
        "api.example",
        "OPTIONS /wp-login.php",
        200,
        100,
    );
    visit(
        &mut e,
        now,
        someone,
        "leak.example",
        "GET /.git/config",
        200,
        500,
    );
    for (ip, host, what) in [
        ("192.0.2.29", "spa.example", "GET /wp-login.php"),
        ("192.0.2.30", "api.example", "GET /wp-admin/"),
    ] {
        visit(&mut e, now, ip, host, what, 301, 200);
        assert_eq!(score(&e, ip, now), 35, "{host}");
    }
    visit(
        &mut e,
        now,
        scanner,
        "leak.example",
        "GET /.git/config",
        302,
        200,
    );
    assert!(score(&e, scanner, now) >= 60);
}

// A log file put back by a restore (a new inode, yesterday's lines) is
// not fed to detection again: lines older than the newest one read before
// are skipped up to the end of the file, and what comes after is read.
#[cfg(unix)]
#[test]
fn a_replaced_log_is_not_read_twice() {
    let dir = std::env::temp_dir().join(format!("guardd-replay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("haproxy.log");
    let text: String = (0..10)
        .map(|i| line_at(i, "203.0.113.7", "/", 200) + "\n")
        .collect();
    std::fs::write(&path, text).unwrap();
    let newest = crate::livebuf::line_epoch(&line_at(5, "203.0.113.7", "/", 200)).unwrap();
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    db.set_state(
        "log_cursor",
        &json!({"inode": 1, "offset": 4096, "rotations": 0, "newest": newest}).to_string(),
    )
    .unwrap();
    let config = GuardConfig {
        log_file: path.to_string_lossy().into_owned(),
        ..GuardConfig::default()
    };
    let sigs = Arc::new(RwLock::new(Arc::new(SignatureEngine::builtin())));
    let mut e = Engine::new(config, db, sigs, None, Arc::new(RwLock::new(None)));
    e.ingest_log(1_800_000_000, None).unwrap();
    let (skipped, parsed, guarded) = (e.replay_skipped, e.lines_parsed, e.replay_before);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| {
            std::io::Write::write_all(
                &mut f,
                (line_at(1, "203.0.113.7", "/", 200) + "\n").as_bytes(),
            )
        })
        .unwrap();
    e.ingest_log(1_800_000_000, None).unwrap();
    let after = e.lines_parsed;
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(skipped, 5);
    assert_eq!(parsed, 5);
    assert!(guarded.is_none(), "ends at the end of the file");
    assert_eq!(after, 6, "a later line is read whatever its stamp");
}

#[test]
fn a_log_that_stops_growing_under_traffic_is_blind() {
    let sample = |pid, requests, lines_read| {
        Some(CounterSample {
            pid,
            requests,
            lines_read,
        })
    };
    let mut w = LogWatch::default();
    let path = "/var/log/haproxy.log";
    assert!(w.check(1000, 5, sample(10, 100, 5), None, path).is_none());
    // Quiet and no requests: a quiet gateway, not a blind log.
    assert!(w.check(1400, 5, sample(10, 120, 5), None, path).is_none());
    // Requests kept coming for five minutes, no line was read.
    let blind = w.check(
        1400,
        5,
        sample(10, 160, 5),
        Some("x is not a regular file"),
        path,
    );
    assert!(
        blind
            .as_deref()
            .is_some_and(|b| b.contains("60 requests") && b.contains("regular file")),
        "{blind:?}"
    );
    // A reload starts HAProxy's count again: no verdict on a new process.
    assert!(w.check(1500, 5, sample(11, 3, 5), None, path).is_none());
    // A line read clears it.
    assert!(w.check(1510, 6, sample(11, 500, 6), None, path).is_none());
}

#[test]
fn a_burst_read_before_counters_refresh_is_not_blind() {
    let sample = |pid, requests, lines_read| {
        Some(CounterSample {
            pid,
            requests,
            lines_read,
        })
    };
    let mut w = LogWatch::default();
    let path = "/var/log/haproxy.log";
    // Baseline before a burst: 5 lines read, 100 requests counted.
    assert!(w.check(1000, 5, sample(10, 100, 5), None, path).is_none());
    // A 53-request burst is read from the log across two 10 s cycles while the
    // cached HAProxy counter sample is still the pre-burst reading (taken at
    // lines_read == 5, within the 30 s counter refresh interval).
    assert!(w.check(1010, 37, sample(10, 100, 5), None, path).is_none());
    assert!(w.check(1020, 58, sample(10, 100, 5), None, path).is_none());
    // Next cycle is quiet; the stale sample is still ignored until refreshed.
    assert!(w.check(1030, 58, sample(10, 100, 5), None, path).is_none());
    // Counter refresh after the 30 s interval finally reports 153 requests at
    // lines_read == 58, followed by 11 minutes of total silence.
    assert!(w.check(1040, 58, sample(10, 153, 58), None, path).is_none());
    assert!(w.check(1320, 58, sample(10, 153, 58), None, path).is_none());
    assert!(w.check(1680, 58, sample(10, 153, 58), None, path).is_none());
    // If unlogged traffic really arrives after the quiet baseline was latched,
    // LogWatch still reports it.
    let blind = w.check(1700, 58, sample(10, 203, 58), None, path);
    assert!(
        blind.as_deref().is_some_and(|b| b.contains("50 requests")),
        "{blind:?}"
    );
}

// A cursor saved by an older guardd has no newest stamp: it is taken from
// the last line before the saved offset, so the next save carries it.
#[cfg(unix)]
#[test]
fn a_cursor_without_its_stamp_gets_one_from_the_log() {
    use std::os::unix::fs::MetadataExt;
    let dir = std::env::temp_dir().join(format!("guardd-seed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("haproxy.log");
    let text: String = (0..10)
        .map(|i| line_at(i, "203.0.113.7", "/", 200) + "\n")
        .collect();
    std::fs::write(&path, &text).unwrap();
    let inode = std::fs::metadata(&path).unwrap().ino();
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    db.set_state(
        "log_cursor",
        &json!({"inode": inode, "offset": text.len(), "rotations": 0}).to_string(),
    )
    .unwrap();
    let config = GuardConfig {
        log_file: path.to_string_lossy().into_owned(),
        ..GuardConfig::default()
    };
    let sigs = Arc::new(RwLock::new(Arc::new(SignatureEngine::builtin())));
    let e = Engine::new(config, db, sigs, None, Arc::new(RwLock::new(None)));
    let saved: Value = serde_json::from_str(&e.cursor_json()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let last = crate::livebuf::line_epoch(&line_at(9, "203.0.113.7", "/", 200)).unwrap();
    assert_eq!(saved["newest"].as_f64(), Some(last));
    assert!(e.replay_before.is_none(), "the same file: nothing to skip");
}

// The clear a start owes goes out after a healthy cycle, and only once a
// blind log could have been told (counted from the first cycle); a cycle
// that failed below the threshold never clears.
#[test]
fn the_start_up_clear_waits_for_a_healthy_quiet_spell() {
    let shared = test_shared();
    let mut e = shared.engine();
    let now = utc_now();
    e.last_cycle_ts = Some(now);
    e.consecutive_failures = 1;
    e.report_failing();
    assert!(
        e.failing_reported && e.startup_clear,
        "a failed cycle does not clear"
    );
    e.consecutive_failures = 0;
    e.report_failing();
    assert!(
        e.startup_clear,
        "not before the blind-log check could speak"
    );
    assert_eq!(e.started_at, now);
    e.started_at = now - LOG_BLIND_SECONDS - 3600;
    e.report_failing();
    assert!(!e.startup_clear && !e.failing_reported, "cleared once");
}

// A finding from a line read long after it was written (a backlog after a
// stop, a log read again) is recorded at the line's own time, so the
// decision window counts only what really happened lately.
#[test]
fn findings_from_old_lines_keep_their_own_time() {
    let shared = test_shared();
    let sigs = SignatureEngine::builtin();
    let now = 1_800_003_600;
    let old = now - 2 * 3600;
    let line = line_at(5, "203.0.113.44", "/.env", 404);
    let req = crate::parser::parse_access_line(&line, &sigs).expect("parse");
    let mut e = shared.engine();
    e.observe_request(&req, now, Some(old as f64), &sigs)
        .unwrap();
    let fresh = line_at(6, "203.0.113.45", "/.env", 404);
    let req = crate::parser::parse_access_line(&fresh, &sigs).expect("parse");
    e.observe_request(&req, now, Some((now - 5) as f64), &sigs)
        .unwrap();
    drop(e);
    let stale: Vec<i64> = shared
        .db
        .events_for("203.0.113.44", 0, 50)
        .unwrap()
        .iter()
        .map(|ev| ev.ts)
        .collect();
    let recent: Vec<i64> = shared
        .db
        .events_for("203.0.113.45", 0, 50)
        .unwrap()
        .iter()
        .map(|ev| ev.ts)
        .collect();
    assert!(
        !stale.is_empty() && stale.iter().all(|t| *t == old),
        "{stale:?}"
    );
    assert!(
        !recent.is_empty() && recent.iter().all(|t| *t == now),
        "{recent:?}"
    );
}

// A cursor saved without its stamp (an old backup restored) and a log file
// that is not the one it points to: lines older than a quarter of an hour
// before the start are taken as read.
#[cfg(unix)]
#[test]
fn a_replaced_log_without_a_stamp_skips_what_is_old() {
    let dir = std::env::temp_dir().join(format!("guardd-replay-old-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("haproxy.log");
    std::fs::write(&path, line_at(1, "203.0.113.7", "/", 200) + "\n").unwrap();
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    db.set_state(
        "log_cursor",
        &json!({"inode": 1, "offset": 4096, "rotations": 0}).to_string(),
    )
    .unwrap();
    let config = GuardConfig {
        log_file: path.to_string_lossy().into_owned(),
        ..GuardConfig::default()
    };
    let sigs = Arc::new(RwLock::new(Arc::new(SignatureEngine::builtin())));
    let e = Engine::new(config, db, sigs, None, Arc::new(RwLock::new(None)));
    std::fs::remove_dir_all(&dir).unwrap();
    let before = e.replay_before.expect("a guard without a stamp");
    let expected = (utc_now() - STALE_LINE_SECONDS) as f64;
    assert!((before - expected).abs() < 5.0, "{before} vs {expected}");
}

// One decisive probe read twenty minutes late is still judged as it would
// have been live: scored at its own time it reaches the ban score, scored
// at the wall clock it had decayed below it.
#[test]
fn a_late_finding_is_judged_at_its_own_time() {
    let shared = test_shared();
    let sigs = SignatureEngine::builtin();
    let now = utc_now();
    let old = now - 20 * 60;
    let req = crate::parser::parse_access_line(&line_at(7, "203.0.113.46", "/.env", 404), &sigs)
        .expect("parse");
    let mut e = shared.engine();
    e.observe_request(&req, now, Some(old as f64), &sigs)
        .unwrap();
    let at = e.judge_at("203.0.113.46", now);
    let judged = e
        .reputation_judged("203.0.113.46", now, at, None, None)
        .unwrap()
        .score;
    let walled = e.reputation("203.0.113.46", now, None, None).unwrap().score;
    assert_eq!(at, old);
    assert!(judged >= WOULD_BAN_SCORE, "judged {judged}");
    assert!(walled < WOULD_BAN_SCORE, "on the wall clock {walled}");
    assert_eq!(
        e.judge_at("203.0.113.99", now),
        now,
        "an address without late findings"
    );
}

// Rotated while guardd was stopped, with a cursor from an older guardd:
// the cursor resumes from the first generation, so its stamp is taken
// there and nothing after the offset is skipped as old.
#[cfg(unix)]
#[test]
fn a_cursor_that_resumes_from_the_rotated_file_keeps_its_backlog() {
    use std::os::unix::fs::MetadataExt;
    let dir = std::env::temp_dir().join(format!("guardd-replay-rot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("haproxy.log");
    let first: String = (0..3)
        .map(|i| line_at(i, "203.0.113.7", "/", 200) + "\n")
        .collect();
    std::fs::write(&path, &first).unwrap();
    let inode = std::fs::metadata(&path).unwrap().ino();
    std::fs::rename(&path, dir.join("haproxy.log.1")).unwrap();
    std::fs::write(&path, line_at(9, "203.0.113.7", "/", 200) + "\n").unwrap();
    let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
    db.set_state(
        "log_cursor",
        &json!({"inode": inode, "offset": first.len(), "rotations": 0}).to_string(),
    )
    .unwrap();
    let config = GuardConfig {
        log_file: path.to_string_lossy().into_owned(),
        ..GuardConfig::default()
    };
    let sigs = Arc::new(RwLock::new(Arc::new(SignatureEngine::builtin())));
    let e = Engine::new(config, db, sigs, None, Arc::new(RwLock::new(None)));
    std::fs::remove_dir_all(&dir).unwrap();
    let last = crate::livebuf::line_epoch(&line_at(2, "203.0.113.7", "/", 200)).unwrap();
    assert_eq!(e.replay_before, Some(last));
}

// A manual ban cleared by hand while the cycle worked on a table read
// before is not taken for a new one placed by hand; a ban nobody cleared is.
#[test]
fn a_manual_ban_cleared_meanwhile_is_not_taken_on_again() {
    let shared = test_shared();
    let now = utc_now();
    let mut bans: HashMap<String, HashMap<String, String>> = HashMap::new();
    for ip in ["198.51.100.31", "198.51.100.32"] {
        let fields: HashMap<String, String> = [
            ("gpt0".to_string(), MANUAL_BAN_CODE.to_string()),
            ("gpc0".to_string(), "1".to_string()),
            ("exp".to_string(), "600000".to_string()),
        ]
        .into();
        bans.insert(ip.to_string(), fields);
    }
    let mut e = shared.engine();
    e.touched_by_hand
        .insert("198.51.100.31".to_string(), now - 5);
    e.keep_manual_bans(&bans, now).unwrap();
    drop(e);
    let known = shared.db.manual_bans().unwrap();
    assert!(
        !known.contains_key("198.51.100.31"),
        "cleared by hand meanwhile"
    );
    assert!(
        known.contains_key("198.51.100.32"),
        "placed by hand and kept"
    );
}

// A decisive signature on content the site served is marked in the
// evidence; the same path with and without the mark counts once.
#[test]
fn a_served_decisive_finding_is_marked() {
    let shared = test_shared();
    let sigs = SignatureEngine::builtin();
    let now = utc_now();
    let mut e = shared.engine();
    for status in [200, 404] {
        let req = crate::parser::parse_access_line(
            &line_at(3, "203.0.113.61", "/.git/config", status),
            &sigs,
        )
        .expect("parse");
        e.observe_request(&req, now + i64::from(status), Some(now as f64), &sigs)
            .unwrap();
    }
    drop(e);
    let details: Vec<String> = shared
        .db
        .events_for("203.0.113.61", 0, 50)
        .unwrap()
        .into_iter()
        .filter(|ev| ev.event_type == EVENT_SCANNER_DECISIVE)
        .map(|ev| ev.detail)
        .collect();
    assert!(
        details.contains(&"/.git/config [answered 200]".to_string()),
        "{details:?}"
    );
    assert!(details.contains(&"/.git/config".to_string()), "{details:?}");
    assert_eq!(shared.db.signature_paths_since("203.0.113.61", 0), 1);
}

// A late finding and a fresh one are not added at full weight: scoring at the
// late time ignores what came after, and the fresh one keeps the late stamp.
#[test]
fn fresh_finding_keeps_late_stamp_and_historical_scoring_ignores_future_events() {
    let shared = test_shared();
    let sigs = SignatureEngine::builtin();
    let now = utc_now();
    let old = now - 5 * 3600;
    let ip = "203.0.113.71";
    let r1 = crate::parser::parse_access_line(&line_at(7, ip, "/wp-login.php", 404), &sigs)
        .expect("parse");
    let mut e = shared.engine();
    e.observe_request(&r1, now, Some(old as f64), &sigs)
        .unwrap();
    assert_eq!(e.judge_at(ip, now), old);

    // A fresh finding at `now` (different event type, e.g. from rate tables)
    // must not be folded into historical scoring at `old`.
    shared
        .db
        .record_events(&[crate::secdb::NewEvent {
            ts: now,
            ip: ip.into(),
            event_type: EVENT_RATE_EXCEEDED.into(),
            source: "stick-table".into(),
            category: "".into(),
            site: "app.example".into(),
            detail: "http_req_rate=90 limit=60".into(),
            handled: false,
        }])
        .unwrap();
    let hist_score = e.reputation_judged(ip, now, old, None, None).unwrap().score;
    assert_eq!(
        hist_score, 35,
        "historical scoring at old must ignore future events"
    );

    // Neither time reaches the ban score: 35 then, about 41 now.
    let (rep, at) = e.reputation_for_decision(ip, now, None, None).unwrap();
    assert_eq!(at, old);
    assert!(!rep.would_ban, "score {}", rep.score);

    // A fresh observe_request finding keeps the late stamp until it is judged.
    let r2 = crate::parser::parse_access_line(&line_at(8, ip, "/cgi-bin/test", 404), &sigs)
        .expect("parse");
    e.observe_request(&r2, now, Some(now as f64), &sigs)
        .unwrap();
    assert_eq!(
        e.judge_at(ip, now),
        old,
        "a live finding keeps the late stamp"
    );
    e.judged(ip, old);
    assert_eq!(
        e.judge_at(ip, now),
        now,
        "judged at its time, the stamp goes"
    );
}

// A decisive probe read late still bans when a fresh finding for the same
// address arrives before the decision: the fresh one used to drop the late
// stamp, and the probe, judged on the wall clock, had faded below the score.
#[test]
fn a_late_probe_still_bans_after_a_fresh_finding() {
    let shared = test_shared();
    let sigs = SignatureEngine::builtin();
    let now = utc_now();
    let old = now - 20 * 60;
    let ip = "203.0.113.74";
    // Someone signed in from it this morning: only a decisive attack bans.
    shared
        .db
        .record_authenticated(&[ip.to_string()], now - 3 * 3600)
        .unwrap();
    let req =
        crate::parser::parse_access_line(&line_at(7, ip, "/.env", 404), &sigs).expect("parse");
    let mut e = shared.engine();
    e.observe_request(&req, now, Some(old as f64), &sigs)
        .unwrap();
    // A rate finding written now, as ingest_rate_tables would.
    shared
        .db
        .record_events(&[crate::secdb::NewEvent {
            ts: now,
            ip: ip.into(),
            event_type: EVENT_RATE_EXCEEDED.into(),
            source: "stick-table".into(),
            category: "".into(),
            site: "app".into(),
            detail: "http_req_rate=999 limit=60".into(),
            handled: false,
        }])
        .unwrap();
    assert_eq!(e.judge_at(ip, now), old);
    // On the wall clock the faded probe is no longer decisive, so the
    // sign-in spares the address however high the minor findings go.
    let walled = e.reputation(ip, now, None, None).unwrap();
    assert!(!walled.decisive && !walled.would_ban, "{walled:?}");
    let (rep, at) = e.reputation_for_decision(ip, now, None, None).unwrap();
    assert_eq!(at, old);
    assert!(rep.decisive && rep.would_ban, "{rep:?}");
}

// A burst of more than 500 findings after a late probe does not push the
// probe out of what its late scoring reads.
#[test]
fn a_late_probe_is_scored_past_a_burst_after_it() {
    let shared = test_shared();
    let sigs = SignatureEngine::builtin();
    let now = utc_now();
    let old = now - 20 * 60;
    let ip = "203.0.113.75";
    shared
        .db
        .record_authenticated(&[ip.to_string()], now - 3 * 3600)
        .unwrap();
    let req =
        crate::parser::parse_access_line(&line_at(7, ip, "/.env", 404), &sigs).expect("parse");
    let mut e = shared.engine();
    e.observe_request(&req, now, Some(old as f64), &sigs)
        .unwrap();
    let burst: Vec<crate::secdb::NewEvent> = (0..600)
        .map(|i| crate::secdb::NewEvent {
            ts: old + 1 + i,
            ip: ip.into(),
            event_type: EVENT_RATE_EXCEEDED.into(),
            source: "stick-table".into(),
            category: "".into(),
            site: "app".into(),
            detail: format!("http_req_rate=99 limit=60 n={i}"),
            handled: false,
        })
        .collect();
    shared.db.record_events(&burst).unwrap();
    let (rep, at) = e.reputation_for_decision(ip, now, None, None).unwrap();
    assert_eq!(at, old);
    assert!(rep.decisive && rep.would_ban, "{rep:?}");
}

// A late backlog line older than policy.window_seconds must not be judged at
// its own time to trigger a ban today.
#[test]
fn late_finding_older_than_window_is_not_judged_as_live() {
    let shared = test_shared();
    let sigs = SignatureEngine::builtin();
    let now = utc_now();
    let ancient = now - 26 * 3600;
    let ip = "203.0.113.72";
    let req =
        crate::parser::parse_access_line(&line_at(7, ip, "/.env", 404), &sigs).expect("parse");
    let mut e = shared.engine();
    e.observe_request(&req, now, Some(ancient as f64), &sigs)
        .unwrap();
    let at = e.judge_at(ip, now);
    assert_eq!(at, now);
    let rep = e.reputation_judged(ip, now, at, None, None).unwrap();
    assert_eq!(rep.score, 0);
    assert!(!rep.would_ban);
}

// A single 60-point decisive finding still has score 60 after 10 seconds of
// decay; decisive must use the same rounding so a prior sign-in does not spare it.
#[test]
fn decisive_attack_still_outweighs_sign_in_after_seconds_of_decay() {
    let shared = test_shared();
    let now = utc_now();
    let ip = "203.0.113.73";
    shared
        .db
        .record_authenticated(&[ip.to_string()], now - 3600)
        .unwrap();
    shared
        .db
        .record_events(&[crate::secdb::NewEvent {
            ts: now - 10,
            ip: ip.into(),
            event_type: EVENT_SCANNER_DECISIVE.into(),
            source: "access-log".into(),
            category: "secrets".into(),
            site: "app.example.com".into(),
            detail: "/.env".into(),
            handled: false,
        }])
        .unwrap();
    let e = shared.engine();
    let rep = e.reputation(ip, now, None, None).unwrap();
    assert_eq!(rep.score, WOULD_BAN_SCORE);
    assert!(
        rep.decisive,
        "10s decay must remain decisive while score is 60"
    );
    assert!(rep.would_ban, "blockers={:?}", rep.blockers);
}

// Manual bans must be refused by guardd itself for global allow-list and
// ban-exempt admin allow-list addresses.
#[test]
fn manual_ban_refuses_allow_listed_and_admin_exempt_addresses() {
    let dir = std::env::temp_dir().join(format!("guardd-manual-exempt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wl = dir.join("whitelist.ip");
    let admin = dir.join("admin.allow");
    let cfg_path = dir.join("haproxy.cfg");
    std::fs::write(&wl, "203.0.113.20/32\n").unwrap();
    std::fs::write(&admin, "203.0.113.10/32\n").unwrap();
    std::fs::write(&cfg_path, "# guardd-ban-exempt allow-list admin-list\n").unwrap();

    let config = GuardConfig {
        whitelist_files: vec![
            wl.to_string_lossy().into_owned(),
            admin.to_string_lossy().into_owned(),
        ],
        ..GuardConfig::default()
    };
    let shared = test_shared();
    {
        let mut e = shared.engine();
        e.sink.exclusions = ExclusionModel::from_config(&config);
        e.ban_policy_watch.config_path = cfg_path.to_string_lossy().into_owned();
    }

    match shared.place_manual_ban("203.0.113.10", None) {
        Err(EngineError::Conflict(msg)) => assert!(msg.contains("admin allow list"), "{msg}"),
        other => panic!("expected admin allow-list conflict, got {other:?}"),
    }
    match shared.place_manual_ban("203.0.113.20", None) {
        Err(EngineError::Conflict(msg)) => assert!(msg.contains("global allow list"), "{msg}"),
        other => panic!("expected global allow-list conflict, got {other:?}"),
    }
}

// Even when an IP generated more than 2000 findings in a burst
// after a ban, long silence after the last finding still resets strike_level.
#[test]
fn strike_level_resets_after_silence_even_past_finding_cap() {
    let shared = test_shared();
    let ip = "203.0.113.79";
    let ban_ts = 1_700_000_000i64;
    let mut events = Vec::with_capacity(2010);
    events.push(crate::secdb::NewEvent {
        ts: ban_ts,
        ip: ip.into(),
        event_type: EVENT_BAN_APPLIED.into(),
        source: "guardd".into(),
        category: "".into(),
        site: "".into(),
        detail: "seconds=300".into(),
        handled: false,
    });
    for i in 0..2005 {
        events.push(crate::secdb::NewEvent {
            ts: ban_ts + 400 + i,
            ip: ip.into(),
            event_type: EVENT_SCANNER_PATH.into(),
            source: "access-log".into(),
            category: "wordpress".into(),
            site: "app.example".into(),
            detail: "/wp-login.php".into(),
            handled: false,
        });
    }
    shared.db.record_events(&events).unwrap();
    let e = shared.engine();
    let last_finding = ban_ts + 400 + 2004;
    assert_eq!(
        e.strike_level(ip, last_finding + 60).unwrap(),
        1,
        "still active right after burst"
    );
    assert_eq!(
        e.strike_level(ip, last_finding + STRIKE_MEMORY_MIN_SECONDS + 60)
            .unwrap(),
        0,
        "long silence past memory must reset strike level even when findings exceeded cap"
    );
}

// A quiet stretch after the first few thousand findings counts too: an
// address that went silent after a long burst and came back starts over.
#[test]
fn strike_level_sees_a_gap_after_a_long_burst() {
    let shared = test_shared();
    let ip = "203.0.113.80";
    let ban_ts = 1_700_000_000i64;
    let finding = |ts: i64| crate::secdb::NewEvent {
        ts,
        ip: ip.into(),
        event_type: EVENT_SCANNER_PATH.into(),
        source: "access-log".into(),
        category: "wordpress".into(),
        site: "app.example".into(),
        detail: "/wp-login.php".into(),
        handled: false,
    };
    let mut events = vec![crate::secdb::NewEvent {
        ts: ban_ts,
        ip: ip.into(),
        event_type: EVENT_BAN_APPLIED.into(),
        source: "guardd".into(),
        category: "".into(),
        site: "".into(),
        detail: "seconds=300".into(),
        handled: false,
    }];
    events.extend((0..2500).map(|i| finding(ban_ts + 400 + i)));
    let e = shared.engine();
    let memory = e.strike_memory(1);
    let back = ban_ts + 400 + 2499 + memory + 3600;
    events.push(finding(back));
    shared.db.record_events(&events).unwrap();
    assert_eq!(
        e.strike_level(ip, back + 60).unwrap(),
        0,
        "a silence longer than the memory after the burst starts the ladder over"
    );
    // Without the silence the step holds.
    let ip2 = "203.0.113.81";
    let mut busy: Vec<crate::secdb::NewEvent> = events
        .iter()
        .filter(|ev| ev.ts != back)
        .map(|ev| crate::secdb::NewEvent {
            ip: ip2.into(),
            ..ev.clone()
        })
        .collect();
    busy.push(crate::secdb::NewEvent {
        ip: ip2.into(),
        ..finding(ban_ts + 400 + 2600)
    });
    shared.db.record_events(&busy).unwrap();
    assert_eq!(e.strike_level(ip2, ban_ts + 400 + 2660).unwrap(), 1);
}

/// One request as HAProxy logged it: `answer` is the frontend, the backend,
/// the times, the status, the size and how it ended.
fn logged(e: &mut Engine, at: i64, ip: &str, answer: &str, host: &str, path: &str) {
    let sigs = e.sig();
    let line = format!(
        "2027-01-15T08:00:00+00:00 gw haproxy[1]: {ip}:40000 [15/Jan/2027:08:00:00.000] \
         {answer} 1/1/0/0/0 0/0 id=r1 host={host} ua=curl/8.0 auth_user=- GET {path} HTTP/1.1"
    );
    let request = parse_access_line(&line, &sigs).expect("parse");
    e.observe_request(&request, at, Some(at as f64), &sigs)
        .unwrap();
}

const REFUSED_BY_ZERO_TRUST: &str = "fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 401 120 PR--";
const MISSING_ON_A_SITE: &str = "fe_https~ be_open/s1 0/0/1/2/3 404 120 ----";

fn findings(e: &Engine, ip: &str, kind: &str) -> usize {
    let events = e.db.events_for(ip, 0, 500).unwrap();
    events.iter().filter(|ev| ev.event_type == kind).count()
}

// A client that asks the same refused addresses again and again is not one
// that tries a hundred of them.
#[test]
fn repeated_paths_are_not_distinct_ones() {
    for (paths, rounds, mass) in [(61, 4, 0), (99, 3, 0), (100, 1, 1)] {
        let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
        let mut e = engine_on(&db);
        let (ip, start) = ("192.0.2.61", utc_now() - 3600);
        for i in 0..paths * rounds {
            let path = format!("/api/item-{}", i % paths);
            logged(
                &mut e,
                start + i,
                ip,
                MISSING_ON_A_SITE,
                "open.example",
                &path,
            );
        }
        assert_eq!(
            findings(&e, ip, EVENT_MASS_ENUM),
            mass,
            "{paths} paths, {rounds} rounds"
        );
        assert!(findings(&e, ip, EVENT_WIDE_ENUM) > 0, "{paths} paths");
    }
}

// What a zero-trust site refused neither hides the same address's scan of an
// open site nor counts towards one.
#[test]
fn a_refused_scan_is_counted_apart_from_a_real_one() {
    for (refused, open, banned) in [(100, 100, true), (100, 1, false), (0, 100, true)] {
        let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
        let mut e = engine_on(&db);
        let (ip, start) = ("192.0.2.62", utc_now() - 3600);
        for i in 0..refused + open {
            let (answer, host) = if i < refused {
                (REFUSED_BY_ZERO_TRUST, "closed.example")
            } else {
                (MISSING_ON_A_SITE, "open.example")
            };
            logged(&mut e, start + i, ip, answer, host, &format!("/item-{i}"));
        }
        let now = start + refused + open;
        let verdict = e.reputation(ip, now, None, None).unwrap();
        assert_eq!(
            verdict.would_ban, banned,
            "{refused} refused, {open} open: {}",
            verdict.score
        );
    }
}

// Only a request for a name the gateway does not serve is one for a host
// that does not exist.
#[test]
fn only_unknown_names_count_as_invalid_hosts() {
    let cases = [
        // The visitor left while the page was loading.
        (
            "fe_https~ be_app/s1 56/0/1/-1/301 400 0 CH--",
            "app.example",
            0,
        ),
        // The page of the ban, and a site's own list of addresses.
        (
            "fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 403 900 PR--",
            "app.example",
            0,
        ),
        (
            "fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 403 900 PR--",
            "APP.example:443",
            0,
        ),
        (
            "fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 400 0 PR--",
            "other.example",
            1,
        ),
        (
            "fe_https~ fe_https/<NOSRV> 0/-1/-1/-1/0 400 0 PR--",
            "192.0.2.1",
            1,
        ),
    ];
    let known = HashSet::from(["app.example".to_string()]);
    // The last one: the names could not be read, the site answered itself.
    let unknown = (cases[0], HashSet::new());
    let cases = cases.into_iter().map(|case| (case, known.clone()));
    for ((answer, host, expected), names) in cases.chain([unknown]) {
        let db = Arc::new(SecurityDatabase::open(":memory:").unwrap());
        let mut e = engine_on(&db);
        e.site_names = SiteNames {
            names,
            checked: Some(Instant::now()),
        };
        let (ip, start) = ("192.0.2.63", utc_now() - 3600);
        for i in 0..8 {
            logged(&mut e, start + i, ip, answer, host, &format!("/page-{i}"));
        }
        assert_eq!(
            findings(&e, ip, crate::constants::EVENT_INVALID_HOST),
            expected,
            "{answer} {host}"
        );
    }
}
