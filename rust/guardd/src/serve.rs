//! `guardd-core serve`: the daemon (Python `guardd.api.main`).

use guardd_core::alerts::AlertClient;
use guardd_core::api::{
    apply_overrides, load_overrides, load_shipped_signatures, request_log_wanted,
};
use guardd_core::constants::{utc_now_f, MODE_OFF};
use guardd_core::engine::{self, Engine, Shared};
use guardd_core::reqlog::RequestLog;
use guardd_core::runtime::load_config;
use guardd_core::secdb::SecurityDatabase;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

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

pub fn run(paths: Paths) -> ExitCode {
    install_signal_handlers();
    let shipped = load_shipped_signatures(&paths.signatures);
    let config = load_config(&paths.config);
    let db = match SecurityDatabase::open(&paths.database) {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!(
                "[ERROR] easy-ha-proxy-guardd: cannot open security database {}: {e}",
                paths.database
            );
            return ExitCode::FAILURE;
        }
    };
    let overrides = load_overrides(&db);
    let merged = Arc::new(apply_overrides(&shipped, &overrides));
    let want_requests = request_log_wanted(&db, &config);
    if config.mode == MODE_OFF && !want_requests {
        eprintln!(
            "[INFO] easy-ha-proxy-guardd: Adaptive protection is off in {}; idling",
            paths.config
        );
        while !STOP.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(500));
        }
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
    let alerts = AlertClient::from_env().map(Arc::new);
    let engine = Engine::new(
        config.clone(),
        db.clone(),
        sigs.clone(),
        alerts.clone(),
        requests.clone(),
    );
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
    let collector = {
        let s = shared.clone();
        std::thread::spawn(move || engine::run(s))
    };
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
    let _ = signal_watcher.join();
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
        Ok(()) if collected.is_ok() => ExitCode::SUCCESS,
        Ok(()) => {
            eprintln!("[ERROR] easy-ha-proxy-guardd: collector panicked");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[ERROR] easy-ha-proxy-guardd: {e}");
            ExitCode::FAILURE
        }
    }
}
