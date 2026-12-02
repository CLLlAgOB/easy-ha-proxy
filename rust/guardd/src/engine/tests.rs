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
