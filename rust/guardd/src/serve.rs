//! `guardd-core serve`: the daemon (Python `guardd.api.main`).

use guardd_core::alerts::AlertClient;
use guardd_core::api::{
    apply_overrides, load_overrides, load_shipped_signatures, request_log_wanted,
};
use guardd_core::constants::{
    utc_now_f, DATABASE_RESET_RULE, ENGINE_FAILING_RULE, MODE_OFF, SETTINGS_UNREADABLE_RULE,
};
use guardd_core::engine::{self, effective_mode, Engine, Shared};
use guardd_core::reqlog::RequestLog;
use guardd_core::runtime::{load_config, GuardConfig};
use guardd_core::secdb::{SecurityDatabase, DAMAGE_SEEN};
use guardd_core::watchdog;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// How often a database that would not open is tried again.
const DATABASE_RETRY: Duration = Duration::from_secs(30);

/// Set while guardd has told systemd it is up but its keeper does not run
/// yet (READY went out early, for a database that would not open): the
/// start that follows gets pings for up to the unit's start allowance.
static EARLY_PINGS: AtomicBool = AtomicBool::new(false);

struct ClearEarlyPings;

impl Drop for ClearEarlyPings {
    fn drop(&mut self) {
        EARLY_PINGS.store(false, Ordering::SeqCst);
    }
}

fn ping_until_the_keeper_runs() {
    if EARLY_PINGS.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| {
        let _clear = ClearEarlyPings;
        let started = Instant::now();
        while EARLY_PINGS.load(Ordering::SeqCst)
            && !STOP.load(Ordering::SeqCst)
            && started.elapsed() < Duration::from_secs(300)
        {
            watchdog::notify("WATCHDOG=1");
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

pub struct Paths {
    pub config: String,
    pub database: String,
    pub socket: String,
    pub signatures: String,
    pub request_log: String,
}

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    // SAFETY: sigaction struct is zero-initialized, sa_mask is cleared via sigemptyset,
    // and on_signal only performs an async-signal-safe atomic store.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_sigaction = on_signal as *const () as libc::sighandler_t;
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

/// Wait in small steps until `deadline`, pinging systemd's watchdog;
/// true when a stop signal came first.
fn wait_with_pings(deadline: Instant) -> bool {
    while Instant::now() < deadline {
        if STOP.load(Ordering::SeqCst) {
            return true;
        }
        watchdog::notify("WATCHDOG=1");
        std::thread::sleep(Duration::from_millis(500));
    }
    STOP.load(Ordering::SeqCst)
}

/// Present while guardd runs; still there at a start means the last run did
/// not end cleanly, and the database is checked before it is used.
fn running_marker(path: &str) -> String {
    format!("{path}.running")
}

/// Ends a run: the marker goes, unless the database was found damaged. The
/// next start then checks it as after a crash, and replaces it.
fn clear_running_marker(path: &str) {
    if DAMAGE_SEEN.load(Ordering::SeqCst) {
        eprintln!("[WARNING] easy-ha-proxy-guardd: security database {path} is damaged; the next start checks it");
        return;
    }
    let _ = std::fs::remove_file(running_marker(path));
}

/// Nothing to do: protection is off, in the file and in the panel's choice,
/// and requests are not recorded. Switched off only in the panel, guardd
/// still runs, or the panel could not switch it on again.
fn stays_idle(db: &SecurityDatabase, config: &GuardConfig, want_requests: bool) -> bool {
    config.mode == MODE_OFF && effective_mode(db, config) == MODE_OFF && !want_requests
}

/// Whether an open error says the file is damaged, not merely unreachable.
fn damaged(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    e.contains("malformed") || e.contains("not a database") || e.contains("corrupt")
}

/// What a one-time notice tells alertd: summary and detail.
type AlertNote = (String, String);

/// Move a damaged database aside so a new one can start: kept for a look,
/// only the newest such copy (older ones are removed, they only fill the
/// disk). None when it could not be moved, else the note for alertd.
fn quarantine(path: &str, why: &str) -> Option<AlertNote> {
    let stamp = utc_now_f() as i64;
    let aside = format!("{path}.damaged-{stamp}");
    if let Err(e) = std::fs::rename(path, &aside) {
        eprintln!("[ERROR] easy-ha-proxy-guardd: security database {path} is damaged ({why}) and could not be moved aside: {e}");
        return None;
    }
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::rename(format!("{path}{suffix}"), format!("{aside}{suffix}"));
    }
    let p = std::path::Path::new(path);
    if let (Some(dir), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) {
        let prefix = format!("{name}.damaged-");
        let keep = format!("{name}.damaged-{stamp}");
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let file = entry.file_name().to_string_lossy().into_owned();
                if file.starts_with(&prefix) && !file.starts_with(&keep) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
    eprintln!("[ERROR] easy-ha-proxy-guardd: security database {path} is damaged ({why}); moved to {aside}, starting a new one");
    Some((
        "Adaptive protection started a new database".to_string(),
        format!(
            "{path} was damaged ({}); it was kept as {aside}. Ban history and schedules start over: bans standing in HAProxy are taken on again, manual bans are remembered from the table.",
            why.chars().take(160).collect::<String>()
        ),
    ))
}

/// Tell alertd about a reset, or settings not in use, until it takes it (it
/// may not listen yet at boot), for at most an hour.
fn send_note(alerts: Arc<AlertClient>, rule: &'static str, note: AlertNote) {
    std::thread::spawn(move || {
        let started = Instant::now();
        while !STOP.load(Ordering::SeqCst) && started.elapsed() < Duration::from_secs(3600) {
            if alerts.observe(rule, "guardd", None, &note.0, &note.1) {
                return;
            }
            std::thread::sleep(Duration::from_secs(15));
        }
    });
}

/// Open security.db, or keep trying: a database that will not open (a full
/// disk, a damaged file, a permission) no longer ends the process for
/// systemd to start it again every few seconds without anyone told. guardd
/// says it is up, raises engine_failing and tries every half minute; it
/// touches no ban in the meantime. None when stopped while waiting.
fn open_database(
    path: &str,
    alerts: Option<&AlertClient>,
) -> Option<(SecurityDatabase, Option<AlertNote>)> {
    let mut failed = 0u64;
    let mut moved_aside = false;
    let mut note = None;
    let record_failure = |failed: &mut u64, reason: &str| -> bool {
        *failed += 1;
        if *failed == 1 || (*failed).is_multiple_of(120) {
            eprintln!(
                "[ERROR] easy-ha-proxy-guardd: cannot open security database {path}: {reason}; trying again every {}s",
                DATABASE_RETRY.as_secs()
            );
        }
        if *failed == 1 {
            watchdog::notify("READY=1");
        }
        if let Some(a) = alerts {
            let detail: String = reason.chars().take(200).collect();
            a.observe(
                ENGINE_FAILING_RULE,
                "guardd",
                Some(true),
                "Adaptive protection cannot open its database",
                &format!("{path}: {detail}. No ban is placed or lifted until it opens."),
            );
        }
        wait_with_pings(Instant::now() + DATABASE_RETRY)
    };
    loop {
        match SecurityDatabase::open(path) {
            Ok(db) => {
                if failed > 0 {
                    // READY went out already: what follows (the check, the
                    // engine's start) has no start allowance, only the
                    // watchdog's.
                    ping_until_the_keeper_runs();
                }
                // After an unclean end (a crash, a power cut) a check before
                // use: a damaged file otherwise failed every cycle until
                // someone repaired it by hand.
                if !moved_aside && std::path::Path::new(&running_marker(path)).exists() {
                    match db.quick_check() {
                        Ok(None) => {}
                        Ok(Some(why)) => {
                            drop(db);
                            if let Some(n) = quarantine(path, &why) {
                                moved_aside = true;
                                note = Some(n);
                                continue;
                            }
                            if record_failure(
                                &mut failed,
                                &format!("damaged ({why}) and could not be moved aside"),
                            ) {
                                return None;
                            }
                            continue;
                        }
                        // The check could not run: if it reports corruption,
                        // move the file aside; otherwise retry like a failed open.
                        Err(e) => {
                            drop(db);
                            if !moved_aside && damaged(&e) {
                                if let Some(n) = quarantine(path, &e) {
                                    moved_aside = true;
                                    note = Some(n);
                                    continue;
                                }
                            }
                            if record_failure(&mut failed, &format!("could not check: {e}")) {
                                return None;
                            }
                            continue;
                        }
                    }
                }
                DAMAGE_SEEN.store(false, Ordering::SeqCst);
                let _ = std::fs::write(running_marker(path), std::process::id().to_string());
                if failed > 0 {
                    eprintln!("[INFO] easy-ha-proxy-guardd: security database {path} opened");
                    if let Some(a) = alerts {
                        a.clear(
                            ENGINE_FAILING_RULE,
                            "guardd",
                            "The security database opened",
                        );
                    }
                }
                return Some((db, note));
            }
            Err(e) => {
                if !moved_aside && damaged(&e) {
                    if let Some(n) = quarantine(path, &e) {
                        moved_aside = true;
                        note = Some(n);
                        continue;
                    }
                }
                if record_failure(&mut failed, &e) {
                    return None;
                }
            }
        }
    }
}

/// Marks the collector gone when its thread ends, by return or by panic.
struct Alive(Arc<AtomicBool>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Left next to the socket while guardd idles on purpose (protection off,
/// request log off): metricsd then expects no answer. It cannot tell that
/// from guardd.json alone, since the panel's request-log switch lives in
/// the database. Gone from the moment guardd starts again.
fn idle_marker(socket: &str) -> std::path::PathBuf {
    std::path::Path::new(socket).with_file_name("guardd-idle")
}

pub fn run(paths: Paths) -> ExitCode {
    #[cfg(unix)]
    let _socket_lock = match guardd_core::api::lock_socket(&paths.socket) {
        Ok(lock) => lock,
        Err(err) => {
            eprintln!(
                "[ERROR] easy-ha-proxy-guardd: cannot claim {}: {err}",
                paths.socket
            );
            return ExitCode::FAILURE;
        }
    };
    install_signal_handlers();
    let _ = std::fs::remove_file(idle_marker(&paths.socket));
    let shipped = load_shipped_signatures(&paths.signatures);
    let config = load_config(&paths.config);
    let alerts = AlertClient::from_env().map(Arc::new);
    let Some((db, reset)) = open_database(&paths.database, alerts.as_deref()) else {
        return ExitCode::SUCCESS;
    };
    if let (Some(a), Some(note)) = (&alerts, reset) {
        send_note(a.clone(), DATABASE_RESET_RULE, note);
    }
    let db = Arc::new(db);
    let overrides = load_overrides(&db);
    let merged = Arc::new(apply_overrides(&shipped, &overrides));
    let want_requests = request_log_wanted(&db, &config);
    if stays_idle(&db, &config, want_requests) {
        eprintln!(
            "[INFO] easy-ha-proxy-guardd: Adaptive protection is off in {}; idling",
            paths.config
        );
        watchdog::notify("READY=1");
        EARLY_PINGS.store(false, Ordering::SeqCst);
        // Switched off on purpose: an engine_failing alert left by an
        // earlier run no longer applies.
        if let Some(a) = &alerts {
            a.clear(ENGINE_FAILING_RULE, "guardd", "Adaptive protection is off");
        }
        if let Err(e) = std::fs::write(idle_marker(&paths.socket), b"off\n") {
            eprintln!("[WARNING] easy-ha-proxy-guardd: cannot leave the idle marker: {e}");
        }
        while !STOP.load(Ordering::SeqCst) {
            wait_with_pings(Instant::now() + Duration::from_secs(5));
        }
        clear_running_marker(&paths.database);
        return ExitCode::SUCCESS;
    }
    let requests = if want_requests {
        match RequestLog::open(&paths.request_log, &config) {
            Ok(r) => Some(Arc::new(r)),
            Err(e) => {
                eprintln!("[WARNING] easy-ha-proxy-guardd: request log unavailable: {e}");
                None
            }
        }
    } else {
        None
    };
    let requests = Arc::new(RwLock::new(requests));
    let sigs = Arc::new(RwLock::new(merged));
    let engine = Engine::new(
        config.clone(),
        db.clone(),
        sigs.clone(),
        alerts.clone(),
        requests.clone(),
    );
    if let (Some(a), Some(note)) = (&alerts, engine.detection.settings_note()) {
        send_note(a.clone(), SETTINGS_UNREADABLE_RULE, note);
    }
    eprintln!(
        "[INFO] easy-ha-proxy-guardd: Starting easy-ha-proxy-guardd (Rust): mode={} (configured {}) socket={} db={} log={} interval={}s exclusions={} networks",
        engine.enforcer.mode,
        config.mode,
        paths.socket,
        paths.database,
        config.log_file,
        config.poll_interval_seconds,
        engine.sink.exclusions.network_count()
    );
    let stop = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(Shared {
        live: engine.live.clone(),
        lag_bytes: engine.lag_bytes.clone(),
        engine: Mutex::new(engine),
        decisions: Mutex::new(()),
        alerts,
        stop: stop.clone(),
        db: db.clone(),
        requests,
        sigs,
        shipped: Mutex::new(Arc::new(shipped)),
        overrides: Mutex::new(overrides),
        config,
        token: std::env::var("GUARDD_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string(),
        request_log_path: paths.request_log.clone(),
        signatures_path: paths.signatures.clone(),
    });
    // Mirror the process-wide signal into the shared stop flag.
    let signal_watcher = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if STOP.load(Ordering::SeqCst) {
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })
    };
    watchdog::beat();
    let collector_alive = Arc::new(AtomicBool::new(true));
    let collector = {
        let s = shared.clone();
        let alive = Alive(collector_alive.clone());
        std::thread::spawn(move || {
            let _alive = alive;
            engine::run(s)
        })
    };
    // The collector's keeper: pings systemd's watchdog while the collector
    // beats, and stops the service when the collector is gone. Before, a
    // panicked collector left the API answering running=true with nothing
    // read, banned or lifted until someone restarted guardd by hand.
    let crashed = Arc::new(AtomicBool::new(false));
    let keeper = {
        let stop = stop.clone();
        let alive = collector_alive.clone();
        let crashed = crashed.clone();
        std::thread::spawn(move || {
            let every = watchdog::interval()
                .map(|i| (i / 3).clamp(Duration::from_secs(1), Duration::from_secs(10)));
            let mut pinged: Option<Instant> = None;
            let mut stalled = false;
            while !stop.load(Ordering::SeqCst) {
                if !alive.load(Ordering::SeqCst) {
                    if !stop.load(Ordering::SeqCst) {
                        crashed.store(true, Ordering::SeqCst);
                        eprintln!("[ERROR] easy-ha-proxy-guardd: the collector stopped; exiting for systemd to start guardd again");
                        stop.store(true, Ordering::SeqCst);
                    }
                    break;
                }
                let quiet = watchdog::since_beat();
                if quiet < watchdog::STALL_LIMIT {
                    stalled = false;
                    if let Some(every) = every {
                        if pinged.is_none_or(|p| p.elapsed() >= every) {
                            watchdog::notify("WATCHDOG=1");
                            pinged = Some(Instant::now());
                        }
                    }
                } else if !stalled {
                    stalled = true;
                    eprintln!(
                        "[ERROR] easy-ha-proxy-guardd: the collector has not moved for {}s; the watchdog will restart guardd",
                        quiet.as_secs()
                    );
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        })
    };
    watchdog::notify("READY=1");
    EARLY_PINGS.store(false, Ordering::SeqCst);
    // Request-log maintenance (retention, budget, free-space pause) once a
    // minute on its own thread: under the engine lock its deletes held up
    // log reading and enforcement. Every half second it also writes queued
    // rows that are due: the collector only does so when it read lines, and
    // the last rows before a quiet spell must not wait for the next one.
    let maintenance = {
        let requests = shared.requests.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut ticks = 100u32; // the first pass ten seconds after start
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(500));
                let store = requests.read().unwrap_or_else(|p| p.into_inner()).clone();
                let Some(store) = store else {
                    continue;
                };
                let now = utc_now_f() as i64;
                store.flush_due(now);
                ticks += 1;
                if ticks >= 120 {
                    ticks = 0;
                    store.maintain(now);
                }
            }
        })
    };
    #[cfg(unix)]
    let served = guardd_core::api::serve(&paths.socket, shared.clone());
    #[cfg(not(unix))]
    let served: Result<(), String> = Err("serve requires Unix sockets".into());
    stop.store(true, Ordering::SeqCst);
    watchdog::notify("STOPPING=1");
    let _ = signal_watcher.join();
    let _ = keeper.join();
    let collected = collector.join();
    // State first, then wait for maintenance: a long pass (the budget just
    // lowered) must not keep the cursor and the queued rows unsaved until
    // systemd's stop timeout kills guardd.
    let store = shared
        .requests
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(store) = &store {
        store.stop_maintenance();
    }
    shared.engine().stop();
    if let Some(store) = &store {
        store.flush(utc_now_f() as i64);
    }
    let _ = maintenance.join();
    eprintln!("[INFO] easy-ha-proxy-guardd: Received signal; shutting down");
    match served {
        Ok(()) if collected.is_ok() && !crashed.load(Ordering::SeqCst) => {
            clear_running_marker(&paths.database);
            ExitCode::SUCCESS
        }
        Ok(()) => {
            eprintln!("[ERROR] easy-ha-proxy-guardd: collector ended unexpectedly");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[ERROR] easy-ha-proxy-guardd: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardd_core::secdb::NewEvent;

    // Damage that appears while guardd runs is repaired by the next start,
    // though the stop before it was a clean one.
    #[test]
    fn a_database_damaged_while_running_is_replaced_at_the_next_start() {
        let dir = std::env::temp_dir().join(format!("guardd-damage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("security.db").to_string_lossy().into_owned();
        let events: Vec<NewEvent> = (0..5000)
            .map(|i| NewEvent {
                ts: 1_800_000_000 + i,
                ip: format!("192.0.2.{}", i % 250),
                event_type: "SCANNER_PATH_PROBE".into(),
                source: "test".into(),
                detail: format!("/path-{i}"),
                ..Default::default()
            })
            .collect();

        let (db, note) = open_database(&path, None).unwrap();
        assert!(note.is_none());
        db.record_events(&events).unwrap();
        drop(db);
        clear_running_marker(&path);
        assert!(!std::path::Path::new(&running_marker(&path)).exists());

        let mut bytes = std::fs::read(&path).unwrap();
        let from = bytes.len() * 3 / 4;
        bytes[from..].fill(0xA5);
        std::fs::write(&path, bytes).unwrap();
        let (db, note) = open_database(&path, None).unwrap();
        assert!(note.is_none(), "nothing says so yet");
        assert!(db.record_events(&events).is_err());
        drop(db);
        clear_running_marker(&path);

        let (db, note) = open_database(&path, None).unwrap();
        assert!(note.is_some(), "replaced");
        db.record_events(&events).unwrap();
        drop(db);
        clear_running_marker(&path);
        assert!(!std::path::Path::new(&running_marker(&path)).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_mode_chosen_in_the_panel_keeps_guardd_running() {
        for (file, chosen, want_requests, idle) in [
            ("off", "enforce", false, false),
            ("off", "monitor", false, false),
            ("off", "", false, true),
            ("off", "off", false, true),
            ("off", "", true, false),
            // The panel must be able to switch it on again.
            ("enforce", "off", false, false),
        ] {
            let db = SecurityDatabase::open(":memory:").unwrap();
            db.set_state("mode_override", chosen).unwrap();
            let config = GuardConfig {
                mode: file.into(),
                ..Default::default()
            };
            assert_eq!(
                stays_idle(&db, &config, want_requests),
                idle,
                "file {file}, panel {chosen:?}, request log {want_requests}"
            );
        }
    }
}
