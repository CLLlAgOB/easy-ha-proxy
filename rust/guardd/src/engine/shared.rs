use super::*;

// -- the collector thread -----------------------------------------------------------

/// What the collector and the API share. The live buffer, the request log
/// and the database are reachable without the engine's lock, so a search or
/// the live page never waits for a poll.
pub struct Shared {
    pub engine: Mutex<Engine>,
    pub decisions: Mutex<()>,
    pub alerts: Option<Arc<AlertClient>>,
    pub stop: Arc<AtomicBool>,
    pub lag_bytes: Arc<AtomicU64>,
    pub db: Arc<SecurityDatabase>,
    pub live: Option<Arc<Mutex<LiveBuffer>>>,
    pub requests: Arc<RwLock<Option<Arc<RequestLog>>>>,
    pub sigs: Arc<RwLock<Arc<SignatureEngine>>>,
    pub shipped: Mutex<Arc<SignatureEngine>>,
    pub overrides: Mutex<Value>,
    pub config: GuardConfig,
    pub token: String,
    pub request_log_path: String,
    pub signatures_path: String,
}

impl Shared {
    pub fn engine(&self) -> MutexGuard<'_, Engine> {
        lock(&self.engine)
    }

    pub fn flush_alerts(&self) {
        let batch = self.engine().take_pending_alerts();
        if batch.is_empty() {
            return;
        }
        let Some(alerts) = &self.alerts else { return };
        for a in batch {
            alerts.send(&a.rule, &a.subject, a.active, &a.summary, &a.detail);
        }
    }

    fn merge_enforcer_deltas(&self, before: &Enforcer, after: &Enforcer) {
        let mut e = self.engine();
        e.enforcer.refused += after.refused.saturating_sub(before.refused);
        e.enforcer.applied += after.applied.saturating_sub(before.applied);
        e.enforcer.failed += after.failed.saturating_sub(before.failed);
        e.enforcer.lifted += after.lifted.saturating_sub(before.lifted);
    }

    pub fn continue_refill_step(&self) -> Option<Duration> {
        let (inode, boundary, horizon, log_file, live, sigs) = {
            let mut e = self.engine();
            let (inode, boundary, horizon) = e.refill_resume.take()?;
            let live = e.live.clone()?;
            if boundary == 0 || e.live_full() {
                return None;
            }
            (
                inode,
                boundary,
                horizon,
                e.config.log_file.clone(),
                live,
                e.sig(),
            )
        };
        if stat_inode_size(&log_file).map(|(i, _)| i) != Some(inode) {
            return None;
        }
        let started = Instant::now();
        let start = boundary.saturating_sub(LIVE_REFILL_CHUNK_BYTES);
        let Ok((records, reached_back, first)) =
            Engine::read_back_file(&log_file, &sigs, start, boundary, horizon)
        else {
            return None;
        };
        if let Some(first_ts) = records.first().map(|r| r.ts) {
            lock(&live).refill(records, if reached_back { horizon } else { first_ts });
        }
        if reached_back {
            return None;
        }
        let next = if first < boundary { first } else { start };
        self.engine().refill_resume = Some((inode, next, horizon));
        Some(started.elapsed().max(Duration::from_millis(50)))
    }

    fn ingest_log_detached(&self, now: i64, max_bytes: Option<usize>) -> Result<usize, String> {
        let (mut cursor, budget) = {
            let e = self.engine();
            let limit = max_bytes.unwrap_or(e.config.log_read_bytes_per_cycle);
            (e.cursor.clone(), limit)
        };
        let before = cursor.offset;
        let lines = cursor.read(budget);
        let delta = cursor.offset.saturating_sub(before) as usize;
        self.lag_bytes.store(cursor.lag_bytes, Ordering::Relaxed);
        let mut e = self.engine();
        e.cursor = cursor;
        e.cycle_bytes += delta;
        e.ingest_log_lines(&lines, now)
    }

    fn sync_shield_locked(&self, _decisions: &MutexGuard<'_, ()>, now: i64) -> Value {
        let (haproxy_socket, config_path, prev_status, wanted) = {
            let e = self.engine();
            let sigs = e.sig();
            let wanted = shield_entries(
                &e.enforcer.mode,
                e.shield_enabled,
                &e.detection.config.modes,
                &e.detection.config.exceptions,
                now,
                &sigs,
            );
            (
                e.shield.haproxy_socket.clone(),
                e.shield.config_path.clone(),
                e.shield.status.clone(),
                wanted,
            )
        };
        let status = match wanted {
            Ok(w) => {
                let mut detached = PathShield {
                    haproxy_socket,
                    config_path,
                    status: prev_status,
                };
                detached.sync(&w, now)
            }
            Err(err) => {
                let mut s = prev_status;
                s["active"] = json!(false);
                s["error"] = json!(err.chars().take(300).collect::<String>());
                s
            }
        };
        self.engine().shield.status = status.clone();
        status
    }

    pub fn set_shield(&self, enabled: &Value, now: Option<i64>) -> EResult<Value> {
        let Some(enabled) = enabled.as_bool() else {
            return Err(EngineError::Value("enabled must be true or false".into()));
        };
        let decisions = lock(&self.decisions);
        {
            let mut e = self.engine();
            e.db.set_state(SHIELD_ENABLED_KEY, if enabled { "1" } else { "0" })?;
            e.shield_enabled = enabled;
        }
        log_warn(&format!(
            "Path shield switched {}",
            if enabled { "on" } else { "off" }
        ));
        self.sync_shield_locked(&decisions, now.unwrap_or_else(utc_now));
        Ok(self.engine().shield_state())
    }

    /// The operator's first-step-page switch. Turning it off re-bans every
    /// address that is shown the page with the hard ban code: HAProxy I/O,
    /// so it runs on a detached enforcer under the decisions lock, like the
    /// other ban changes, and never holds the engine while it waits.
    pub fn set_first_step_page(&self, enabled: &Value) -> EResult<Value> {
        let Some(enabled) = enabled.as_bool() else {
            return Err(EngineError::Value("enabled must be true or false".into()));
        };
        let _decisions = lock(&self.decisions);
        let mut enforcer = {
            let mut e = self.engine();
            e.db.set_state(FIRST_STEP_PAGE_KEY, if enabled { "1" } else { "0" })?;
            e.first_step_page = enabled;
            e.enforcer.clone()
        };
        let before = enforcer.clone();
        let mut changed = 0;
        let result: EResult<()> = (|| {
            if !enabled {
                let standing = enforcer.active_bans()?;
                for (ip, code) in self.db.scheduled_ban_codes()? {
                    if code != ADAPTIVE_PAGE_CODE {
                        continue;
                    }
                    if standing.get(&ip) == Some(&ADAPTIVE_PAGE_CODE)
                        && !enforcer.ban(&ip, ADAPTIVE_BAN_CODE)?
                    {
                        continue;
                    }
                    self.db.set_ban_code(&ip, ADAPTIVE_BAN_CODE)?;
                    changed += 1;
                }
            }
            Ok(())
        })();
        self.merge_enforcer_deltas(&before, &enforcer);
        result?;
        log_warn(&format!(
            "First-step page switched {}{}",
            if enabled { "on" } else { "off" },
            if changed > 0 {
                format!("; {changed} first steps now cut off")
            } else {
                String::new()
            }
        ));
        let mut state = self.engine().first_step_state();
        state["changed"] = json!(changed);
        Ok(state)
    }

    fn settle_pending_decisions_locked(
        &self,
        _decisions: &MutexGuard<'_, ()>,
        now: i64,
    ) -> Result<(), String> {
        let pending = self.db.pending_decisions(now - DECISION_PENDING_GRACE)?;
        if pending.is_empty() {
            return Ok(());
        }
        let mut enforcer = self.engine().enforcer.clone();
        let before = enforcer.clone();
        let standing = match enforcer.active_bans() {
            Ok(s) => s,
            Err(e) => {
                log_warn(&format!(
                    "Could not read the ban table to settle decisions: {e}"
                ));
                return Ok(());
            }
        };
        let scheduled = self.db.scheduled_bans()?;
        let outcome = (|| -> Result<(), String> {
            for d in pending {
                let ip = d["ip"].as_str().unwrap_or("").to_string();
                let id = d["id"].as_i64().unwrap_or(0);
                let until = d["until"].as_i64().unwrap_or(0);
                let ts = d["ts"].as_i64().unwrap_or(0);
                let code = standing.get(&ip).copied();
                let adaptive =
                    code.is_some_and(|c| c == ADAPTIVE_BAN_CODE || c == ADAPTIVE_PAGE_CODE);
                if adaptive && !scheduled.contains_key(&ip) && until > now {
                    self.db.commit_ban(
                        id,
                        &ip,
                        until,
                        code.unwrap_or(ADAPTIVE_BAN_CODE),
                        ts,
                        &format!("score={} seconds={} [settled]", d["score"], until - ts),
                    )?;
                    log_warn(&format!("Recorded the ban on {ip} applied before a crash"));
                    continue;
                }
                if adaptive && !scheduled.contains_key(&ip) {
                    if let Err(e) = enforcer.lift(&ip) {
                        if e.ban_table_unsure() {
                            log_warn(&e.to_string());
                            continue;
                        }
                        return Err(e.to_string());
                    }
                }
                self.db.settle_decision(id, "abandoned")?;
            }
            Ok(())
        })();
        self.merge_enforcer_deltas(&before, &enforcer);
        outcome
    }

    fn apply_enforcement_locked(&self, decisions: &MutexGuard<'_, ()>, now: i64) -> EResult<Value> {
        let mut applied: Vec<String> = Vec::new();
        let mut lifted: Vec<String> = Vec::new();
        // A write to security.db that fails for one address (a full disk, a
        // read-only file) is logged and kept for the cycle's result; the
        // other addresses still have their bans lifted. Returning at once
        // left every expired ban behind the first one standing, in HAProxy
        // and in the firewall, for as long as the database kept failing.
        // After the first failure the pass writes nothing more (each write
        // would fail too, a locked database after its 5 s wait, under the
        // engine lock): only the lifts in HAProxy go on. The ban rows are
        // cleared on a later cycle; the event and decision of a lift made
        // meanwhile are not recorded (the address is gone from the table by
        // then) -- the price of not leaving expired bans standing.
        let mut deferred: Option<EngineError> = None;
        // Settling can fail on HAProxy as well as on the database: kept for
        // the result, but it does not stop this pass from recording.
        if let Err(err) = self.settle_pending_decisions_locked(decisions, now) {
            log_warn(&format!("Could not settle pending decisions: {err}"));
            deferred = Some(EngineError::from(err));
        }
        let db_failed = std::cell::Cell::new(false);
        let mut defer = |what: &str, ip: &str, r: Result<(), String>| {
            if let Err(err) = r {
                log_warn(&format!(
                    "{what} for {ip}: {err}; this pass records nothing more"
                ));
                db_failed.set(true);
                deferred.get_or_insert(EngineError::from(err));
            }
        };
        let mut scheduled = self.db.scheduled_bans()?;
        let mut codes = self.db.scheduled_ban_codes()?;
        let manual = self.db.manual_bans()?;
        for ip in manual.keys() {
            if scheduled.remove(ip).is_some() && !db_failed.get() {
                defer(
                    "Could not clear the superseded adaptive ban",
                    ip,
                    self.db.clear_ban(ip),
                );
            }
            codes.remove(ip);
        }
        let (mut enforcer, ban_policy) = {
            let mut e = self.engine();
            e.enforcement_checked = 0;
            (e.enforcer.clone(), e.sink.ban_policy)
        };
        let before = enforcer.clone();
        let enforcing = enforcer.allowed();

        let result: EResult<Value> = (|| {
            // Out of enforce, every scheduled ban is lifted; one read of the
            // table says which are still in it, instead of one per ban per cycle.
            let present: Option<HashSet<String>> = if enforcing {
                None
            } else {
                Some(enforcer.adaptive_bans()?.into_keys().collect())
            };
            for (ip, until) in scheduled.clone() {
                let served = until <= now;
                // Put on the global or the admin allow list since: HAProxy no
                // longer refuses it for the ban and the firewall lets it through
                // (haproxy_ban_exempt), so the ban is lifted here too, with the
                // reason recorded -- and taken out of this cycle's schedule, or
                // the re-assertion below would write it straight back.
                let allowed = !served && self.allow_listed(&ip);
                if let Some(present) = &present {
                    if !present.contains(&ip) {
                        if (served || allowed) && !db_failed.get() {
                            defer("Could not clear the ban", &ip, self.db.clear_ban(&ip));
                        }
                        if allowed {
                            scheduled.remove(&ip);
                            codes.remove(&ip);
                        }
                        continue;
                    }
                }
                if enforcing && !served && !allowed {
                    continue;
                }
                let taken_off = match enforcer.lift(&ip) {
                    Ok(t) => t,
                    Err(e) if e.ban_table_unsure() => {
                        log_warn(&format!("{e}; trying again next cycle"));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                if taken_off {
                    lifted.push(ip.clone());
                }
                if taken_off && !db_failed.get() {
                    let code = codes
                        .get(&ip)
                        .copied()
                        .filter(|c| *c == ADAPTIVE_BAN_CODE || *c == ADAPTIVE_PAGE_CODE)
                        .unwrap_or(ADAPTIVE_BAN_CODE);
                    let mut e = self.engine();
                    let emitted = e.sink.emit(
                        &ip,
                        EVENT_BAN_LIFTED,
                        now,
                        "guardd",
                        "",
                        "",
                        if allowed {
                            "allow list"
                        } else if enforcing {
                            "expired"
                        } else {
                            "enforcement disabled"
                        },
                        false,
                        Some(format!("{ip}|{EVENT_BAN_LIFTED}|{until}")),
                    );
                    drop(e);
                    defer("Could not record the lift", &ip, emitted.map(|_| ()));
                    if !db_failed.get() {
                        let e = self.engine();
                        let recorded = e.db.record_decision(
                            &ip,
                            now,
                            "lifted",
                            if served {
                                "expiry"
                            } else if allowed {
                                "allow-list"
                            } else {
                                "mode"
                            },
                            "applied",
                            Decision {
                                code,
                                until,
                                policy: ban_policy,
                                ..Default::default()
                            },
                        );
                        drop(e);
                        defer("Could not record the decision", &ip, recorded.map(|_| ()));
                    }
                }
                if (served || allowed) && !db_failed.get() {
                    defer("Could not clear the ban", &ip, self.db.clear_ban(&ip));
                }
                if allowed {
                    scheduled.remove(&ip);
                    codes.remove(&ip);
                }
            }
            if !enforcing {
                let mut extra: Vec<String> = enforcer.adaptive_bans()?.into_keys().collect();
                extra.sort();
                for ip in extra {
                    if scheduled.contains_key(&ip) {
                        continue;
                    }
                    match enforcer.lift(&ip) {
                        Ok(true) => lifted.push(ip),
                        Ok(false) => {}
                        Err(e) if e.ban_table_unsure() => {
                            log_warn(&format!("{e}; trying again next cycle"))
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                self.engine().apply_promotions();
                return Ok(json!({"applied": applied, "lifted": lifted, "enforcing": false}));
            }
            let with_expiry = enforcer.active_bans_with_expiry()?;
            let mut standing: HashMap<String, i64> = with_expiry
                .iter()
                .map(|(ip, (code, _))| (ip.clone(), *code))
                .collect();
            // Orphans: our code in the table, no schedule row and no decision
            // waiting to be settled (a lost or restored security.db, a failed
            // write). Nothing lifted them before their table entry aged out
            // (168 h). An allow-listed one is lifted; any other is taken on
            // with what the table has left, and runs out like any ban.
            if !db_failed.get() {
                let waiting: HashSet<String> = self
                    .db
                    .pending_decisions(i64::MAX)?
                    .iter()
                    .filter_map(|d| d["ip"].as_str().map(str::to_string))
                    .collect();
                let mut orphans: Vec<(&String, i64, i64)> = with_expiry
                    .iter()
                    .filter(|(ip, (code, _))| {
                        (*code == ADAPTIVE_BAN_CODE || *code == ADAPTIVE_PAGE_CODE)
                            && !scheduled.contains_key(*ip)
                            && !waiting.contains(*ip)
                            && !manual.contains_key(*ip)
                    })
                    .map(|(ip, (code, left))| (ip, *code, *left))
                    .collect();
                orphans.sort();
                for (ip, code, left) in orphans {
                    if self.allow_listed(ip) {
                        match enforcer.lift(ip) {
                            Ok(true) => {
                                lifted.push(ip.clone());
                                standing.remove(ip);
                                log_info(&format!(
                                    "Lifted the ban on {ip}: no schedule, and the address is on an allow list"
                                ));
                            }
                            Ok(false) => {}
                            Err(e) => log_warn(&format!("{e}; trying again next cycle")),
                        }
                        continue;
                    }
                    if db_failed.get() {
                        continue;
                    }
                    // `left` is in seconds already (active_bans_with_expiry).
                    let until = now + if left > 0 { left.max(60) } else { 3600 };
                    let verdict = self.engine().sink.exclusions.verdict(ip);
                    let taken = self
                        .db
                        .observe_ip(ip, now, &verdict)
                        .and_then(|_| self.db.set_ban(ip, until, code, now));
                    defer("Could not take on the ban", ip, taken);
                    if !db_failed.get() {
                        scheduled.insert(ip.clone(), until);
                        codes.insert(ip.clone(), code);
                        log_info(&format!(
                            "Took on the ban on {ip} found without a schedule, until {until}"
                        ));
                    }
                }
            }
            for (ip, until) in &scheduled {
                if *until <= now {
                    continue;
                }
                let code = codes
                    .get(ip)
                    .copied()
                    .filter(|c| *c == ADAPTIVE_BAN_CODE || *c == ADAPTIVE_PAGE_CODE)
                    .unwrap_or(ADAPTIVE_BAN_CODE);
                let renewed_at = self.engine().ban_renewed_at.get(ip).copied().unwrap_or(0);
                match with_expiry.get(ip) {
                    None => {
                        if enforcer.ban(ip, code)? {
                            log_info(&format!("Re-asserted the ban on {ip}, gone from the table"));
                        }
                    }
                    // Our own entry about to age out of the table (168 h
                    // from its last write) before the ban is over: write it
                    // again now, rather than after it vanished -- the gap
                    // opened the firewall for a pass and let HAProxy's own
                    // codes take the key.
                    Some((standing_code, left))
                        if entry_needs_renewal(
                            *standing_code,
                            *left,
                            code,
                            *until,
                            now,
                            renewed_at,
                        ) =>
                    {
                        if enforcer.ban(ip, code)? {
                            self.engine().ban_renewed_at.insert(ip.clone(), now);
                            log_info(&format!(
                                "Renewed the ban on {ip} before its table entry expired"
                            ));
                        }
                    }
                    Some(_) => {}
                }
            }
            self.engine()
                .ban_renewed_at
                .retain(|ip, _| scheduled.get(ip).is_some_and(|until| *until > now));
            let (policy, pending, scan_after, mut scan_before) = {
                let mut e = self.engine();
                e.enforcement_checked = 0;
                let policy = e.scoring_policy();
                let pending = e
                    .sink
                    .queue
                    .batch(ENFORCEMENT_BATCH - ENFORCEMENT_SWEEP_RESERVE);
                if e.enforcement_scan_before == 0 {
                    e.enforcement_scan_before = now;
                }
                (
                    policy,
                    pending,
                    e.enforcement_scan_after.clone(),
                    e.enforcement_scan_before,
                )
            };

            let mut check_ip = |ip: &str,
                                scheduled: &mut BTreeMap<String, i64>,
                                codes: &mut BTreeMap<String, i64>,
                                standing: &mut HashMap<String, i64>,
                                applied: &mut Vec<String>|
             -> EResult<()> {
                let (prep, at) = {
                    let e = self.engine();
                    let (row, at) =
                        e.reputation_for_decision(ip, now, Some(&policy), Some(scheduled))?;
                    (
                        e.prepare_row_decision(&row, now, scheduled, codes, standing)?,
                        at,
                    )
                };
                if let Some(prep) = prep {
                    let banned = enforcer.ban(&prep.ip, prep.code)?;
                    let mut e = self.engine();
                    e.finish_row_decision(prep, banned, scheduled, codes, standing, applied)?;
                }
                self.engine().judged(ip, at);
                Ok(())
            };

            let mut seen = HashSet::new();
            for (ip, generation) in &pending {
                seen.insert(ip.clone());
                self.engine().enforcement_checked += 1;
                check_ip(ip, &mut scheduled, &mut codes, &mut standing, &mut applied)?;
                self.engine().sink.queue.acknowledge(ip, *generation);
            }
            // The sweep of known addresses: every SWEEP_EVERY_CYCLES cycles, or
            // at once when something that can unblock an address changed.
            let (sweep, from_start) = self.engine().sweep_now();
            if sweep {
                let allowance = (ENFORCEMENT_BATCH - pending.len()) as i64;
                let active_since = now - policy.window_seconds;
                let mut after = scan_after;
                if from_start {
                    // A forced pass covers every active address, not the
                    // rest of an interrupted periodic one.
                    after = (0, String::new());
                    scan_before = now;
                    let mut e = self.engine();
                    e.enforcement_scan_after = after.clone();
                    e.enforcement_scan_before = scan_before;
                }
                let addresses = self.db.enforcement_addresses(
                    (after.0, &after.1),
                    scan_before,
                    allowance,
                    active_since,
                )?;
                let mut pass_done = false;
                if addresses.is_empty() && after != (0, String::new()) {
                    // The cursor landed right on the last active address on the
                    // previous page: the pass is finished.
                    after = (0, String::new());
                    scan_before = 0;
                    pass_done = true;
                    let mut e = self.engine();
                    e.enforcement_scan_after = after.clone();
                    e.enforcement_scan_before = 0;
                    e.sweep_pass_done();
                }
                for (first_seen, ip) in &addresses {
                    if !seen.contains(ip) {
                        self.engine().enforcement_checked += 1;
                        check_ip(ip, &mut scheduled, &mut codes, &mut standing, &mut applied)?;
                    }
                    after = (*first_seen, ip.clone());
                    self.engine().enforcement_scan_after = after.clone();
                }
                if !pass_done && (addresses.len() as i64) < allowance {
                    // The end of the active addresses: a forced pass that began
                    // at the first one has judged them all.
                    after = (0, String::new());
                    scan_before = 0;
                    let mut e = self.engine();
                    e.enforcement_scan_after = after.clone();
                    e.enforcement_scan_before = 0;
                    e.sweep_pass_done();
                }
                self.db.set_state(
                    ENFORCEMENT_CURSOR_KEY,
                    &crate::secdb::python_json(&json!({
                        "after": [after.0, after.1],
                        "before": scan_before,
                    })),
                )?;
            }
            {
                let mut e = self.engine();
                if !applied.is_empty() {
                    e.check_burst(applied.len(), now);
                }
                e.apply_promotions();
            }
            let new_bans: HashMap<String, i64> = applied
                .iter()
                .map(|ip| {
                    (
                        ip.clone(),
                        codes.get(ip).copied().unwrap_or(ADAPTIVE_BAN_CODE),
                    )
                })
                .collect();
            cut_tcp_sessions(&enforcer, &new_bans);
            Ok(json!({"applied": applied, "lifted": lifted, "enforcing": true}))
        })();
        self.merge_enforcer_deltas(&before, &enforcer);
        match (result, deferred) {
            (Ok(_), Some(err)) => Err(err),
            (result, _) => result,
        }
    }

    pub fn apply_urgent_enforcement(&self, now: Option<i64>) -> EResult<Value> {
        let now = now.unwrap_or_else(utc_now);
        let decisions = lock(&self.decisions);
        let (mut enforcer, policy, urgent_batch) = {
            let e = self.engine();
            if !e.enforcer.allowed() || !e.sink.queue.has_urgent() {
                return Ok(json!({"applied": [], "enforcing": e.enforcer.allowed()}));
            }
            (
                e.enforcer.clone(),
                e.scoring_policy(),
                e.sink.queue.urgent_batch(ENFORCEMENT_BATCH),
            )
        };
        let before = enforcer.clone();
        let result: EResult<Value> = (|| {
            let mut scheduled = self.db.scheduled_bans()?;
            let mut codes = self.db.scheduled_ban_codes()?;
            let mut standing = enforcer.active_bans()?;
            let mut applied = Vec::new();
            for (ip, generation) in urgent_batch {
                let (prep, at) = {
                    let e = self.engine();
                    let (row, at) =
                        e.reputation_for_decision(&ip, now, Some(&policy), Some(&scheduled))?;
                    (
                        e.prepare_row_decision(&row, now, &scheduled, &codes, &standing)?,
                        at,
                    )
                };
                if let Some(prep) = prep {
                    let banned = enforcer.ban(&prep.ip, prep.code)?;
                    let mut e = self.engine();
                    e.finish_row_decision(
                        prep,
                        banned,
                        &mut scheduled,
                        &mut codes,
                        &mut standing,
                        &mut applied,
                    )?;
                }
                let mut e = self.engine();
                e.judged(&ip, at);
                e.sink.queue.acknowledge(&ip, generation);
            }
            if !applied.is_empty() {
                let mut e = self.engine();
                e.fast_enforcements += applied.len() as u64;
                e.check_burst(applied.len(), now);
            }
            let new_bans: HashMap<String, i64> = applied
                .iter()
                .map(|ip: &String| {
                    (
                        ip.clone(),
                        codes.get(ip).copied().unwrap_or(ADAPTIVE_BAN_CODE),
                    )
                })
                .collect();
            cut_tcp_sessions(&enforcer, &new_bans);
            Ok(json!({"applied": applied, "enforcing": true}))
        })();
        self.merge_enforcer_deltas(&before, &enforcer);
        // Alerts go to alertd over a socket; ban and unban requests need not
        // wait for it.
        drop(decisions);
        self.flush_alerts();
        result
    }

    pub fn place_manual_ban(&self, ip: &str, now: Option<i64>) -> EResult<Value> {
        let marked = ip.trim().to_string();
        self.engine().mark_touched_by_hand(&marked);
        let result = self.place_manual_ban_now(ip, now);
        self.engine().mark_touched_by_hand(&marked);
        result
    }

    fn place_manual_ban_now(&self, ip: &str, now: Option<i64>) -> EResult<Value> {
        let now = now.unwrap_or_else(utc_now);
        let checked = ip.trim().to_string();
        if !enforceable(&checked) {
            return Err(EngineError::Value(
                "only an IPv4 address can be banned".into(),
            ));
        }
        let _decisions = lock(&self.decisions);
        let (enforcer, haproxy_socket, ban_policy, exempt_source) = {
            let mut e = self.engine();
            // Refresh the hold after waiting on `decisions` so a long wait
            // cannot expire the grace window before we touch HAProxy/DB.
            e.mark_touched_by_hand(&checked);
            // A list edit seen here first still starts the sweep poll_cycle
            // would have started; the forced read catches a same-second edit.
            if e.sink.exclusions.reload_files(false) {
                e.force_sweep();
            } else {
                e.sink.exclusions.reload_files(true);
            }
            let _ = e.refresh_ban_policy(now);
            let exempt = e.sink.exclusions.ban_exempt_source(&checked);
            (
                e.enforcer.clone(),
                e.config.haproxy_socket.clone(),
                e.sink.ban_policy,
                exempt,
            )
        };
        if let Some(source) = exempt_source {
            let msg = if source == "admin" {
                "The address is on the admin allow list, so a ban would not apply"
            } else {
                "The address is on the global allow list, so a ban would not apply"
            };
            return Err(EngineError::Conflict(msg.into()));
        }
        let mut remembered = true;
        let previous = self
            .db
            .manual_bans()
            .ok()
            .and_then(|m| m.get(&checked).copied());
        if let Err(e) =
            self.db
                .write_manual_ban(&checked, now, now + MANUAL_BAN_DEFAULT_SECONDS, now, 0)
        {
            remembered = false;
            log_warn(&format!(
                "Could not remember the manual ban on {checked}: {e}"
            ));
        }
        let put_back = |db: &SecurityDatabase| {
            if !remembered {
                return;
            }
            match previous {
                Some(p) => {
                    let _ = db.write_manual_ban(
                        &checked,
                        p.placed_at,
                        p.expires_at,
                        p.seen_at,
                        p.reasserted,
                    );
                }
                None => {
                    let _ = db.forget_manual_ban(&checked);
                }
            }
        };
        let placed = match enforcer.restore(&checked, MANUAL_BAN_CODE) {
            Ok(p) => p,
            Err(e) => {
                put_back(&self.db);
                return Err(EngineError::Refused(e.to_string()));
            }
        };
        if !placed {
            put_back(&self.db);
            return Err(EngineError::Refused(format!(
                "HAProxy refused the ban on {checked}"
            )));
        }
        cut_tcp_sessions(
            &enforcer,
            &[(checked.clone(), MANUAL_BAN_CODE)].into_iter().collect(),
        );
        let mut until = now + MANUAL_BAN_DEFAULT_SECONDS;
        if let Ok(rows) = read_table(&haproxy_socket, "tbl_ban", &format!("key {checked}")) {
            if let Some(fields) = rows.get(&checked) {
                let exp = field_int(fields, "exp");
                if exp > 0 {
                    until = now + exp / 1000;
                }
            }
        }
        let outcome = self
            .db
            .clear_ban(&checked)
            .and_then(|_| self.db.write_manual_ban(&checked, now, until, now, 0))
            .and_then(|_| {
                self.db.record_decision(
                    &checked,
                    now,
                    "applied",
                    "operator",
                    "applied",
                    Decision {
                        code: MANUAL_BAN_CODE,
                        until,
                        policy: ban_policy,
                        ..Default::default()
                    },
                )
            });
        if let Err(e) = outcome {
            remembered = false;
            log_warn(&format!(
                "Banned {checked} by hand, but could not remember it: {e}"
            ));
        }
        log_warn(&format!("Ban placed by hand on {checked} until {until}"));
        self.engine().mark_touched_by_hand(&checked);
        Ok(
            json!({"ok": true, "ip": checked, "code": MANUAL_BAN_CODE, "until": until, "remembered": remembered}),
        )
    }

    /// On a list HAProxy never refuses for a ban: the global allow list, and
    /// the admin list when admin IPs are on (`!allowed_admin` in its rules).
    /// Not the other exclusions (signed in, local, the GeoIP allow list under
    /// the legacy policy): HAProxy keeps refusing those when banned.
    pub(crate) fn allow_listed(&self, ip: &str) -> bool {
        self.engine().sink.exclusions.exempts_from_bans(ip)
    }

    pub fn forget_ban(&self, ip: &str, now: Option<i64>) -> EResult<Value> {
        let marked = ip.trim().to_string();
        self.engine().mark_touched_by_hand(&marked);
        let result = self.forget_ban_now(ip, now);
        self.engine().mark_touched_by_hand(&marked);
        result
    }

    fn forget_ban_now(&self, ip: &str, now: Option<i64>) -> EResult<Value> {
        let now = now.unwrap_or_else(utc_now);
        let checked = ip.trim().to_string();
        if checked.is_empty() {
            return Err(EngineError::Value("an address is required".into()));
        }
        if checked.parse::<std::net::IpAddr>().is_err() {
            return Err(EngineError::Value("invalid IP address".into()));
        }
        let _decisions = lock(&self.decisions);
        let mut enforcer = {
            let mut e = self.engine();
            e.mark_touched_by_hand(&checked);
            e.enforcer.clone()
        };
        let before = enforcer.clone();
        let (held, scheduled_code) = self.db.scheduled_ban(&checked)?.unwrap_or_default();
        let mut refused = String::new();
        let mut lifted_code = None;
        let mut released_code = None;
        let io_res: EResult<()> = (|| {
            match enforcer.lift_with_code(&checked) {
                Ok(code) => {
                    lifted_code = code;
                    match enforcer.release(&checked) {
                        Ok(code) => released_code = code,
                        Err(e) if e.ban_table_unsure() => {
                            refused = e.to_string();
                            log_warn(&refused);
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) if e.ban_table_unsure() => {
                    refused = e.to_string();
                    log_warn(&refused);
                }
                Err(e) => return Err(e.into()),
            }
            Ok(())
        })();
        self.merge_enforcer_deltas(&before, &enforcer);
        let actual_code = lifted_code.or(released_code);
        let lifted = actual_code.is_some();
        // The schedule stays when HAProxy answered but would not let the ban
        // go (refused, table unreadable): a ban left in the table without
        // its schedule is an orphan, which the enforcement pass takes on
        // again. When HAProxy did not answer at all, the schedule goes as
        // before: the panel then clears the table entry itself.
        let manual = if refused.is_empty() || lifted {
            self.db.clear_ban(&checked)?;
            self.db.forget_manual_ban(&checked)?
        } else {
            false
        };
        io_res?;
        let mut e = self.engine();
        if refused.is_empty() && (held != 0 || lifted) {
            e.sink.emit(
                &checked,
                EVENT_BAN_LIFTED,
                now,
                "operator",
                "",
                "",
                "cleared by hand",
                false,
                Some(format!("{checked}|{EVENT_BAN_LIFTED}|{now}")),
            )?;
            log_warn(&format!(
                "Ban on {checked} cleared by hand; the schedule is dropped"
            ));
        }
        let legacy = e.settle_legacy_observed(&checked);
        if held != 0 || lifted || manual || legacy != 0 {
            let code = actual_code.unwrap_or_else(|| {
                if manual {
                    MANUAL_BAN_CODE
                } else if held != 0 {
                    if crate::enforcer::is_adaptive_code(scheduled_code) {
                        scheduled_code
                    } else {
                        ADAPTIVE_BAN_CODE
                    }
                } else {
                    legacy
                }
            });
            e.db.record_decision(
                &checked,
                now,
                "lifted",
                "operator",
                if refused.is_empty() {
                    "applied"
                } else {
                    "failed"
                },
                Decision {
                    code,
                    until: held,
                    policy: e.sink.ban_policy,
                    ..Default::default()
                },
            )?;
        }
        e.apply_promotions();
        e.mark_touched_by_hand(&checked);
        Ok(json!({
            "ok": true,
            "refused": refused,
            "ip": checked,
            "was_scheduled": held != 0,
            "lifted": lifted,
            "cleared": refused.is_empty(),
        }))
    }

    pub fn set_mode(&self, mode: &str, now: Option<i64>) -> EResult<Value> {
        let mode = mode.trim().to_lowercase();
        if !SUPPORTED_MODES.contains(&mode.as_str()) {
            return Err(EngineError::Value(format!(
                "mode must be one of {}",
                SUPPORTED_MODES.join(", ")
            )));
        }
        let now = now.unwrap_or_else(utc_now);
        let decisions = lock(&self.decisions);
        let previous = {
            let mut e = self.engine();
            let prev = e.enforcer.mode.clone();
            e.db.set_state("mode_override", &mode)?;
            e.enforcer.mode = mode.clone();
            e.force_sweep();
            prev
        };
        log_warn(&format!(
            "Adaptive protection mode changed: {previous} -> {mode}"
        ));
        let mut result = self.apply_enforcement_locked(&decisions, now)?;
        self.sync_shield_locked(&decisions, now);
        drop(decisions);
        self.flush_alerts();
        result["mode"] = json!(mode);
        result["previous"] = json!(previous);
        Ok(result)
    }

    pub fn run_maintenance(&self) -> Result<Value, String> {
        let now = utc_now();
        let (retention_days, longest_strike) = {
            let e = self.engine();
            (e.config.event_retention_days, e.longest_strike_retention())
        };
        let cutoff = now - retention_days * 86400;
        let ban_cutoff = cutoff.min(now - longest_strike);
        // A sign-in is kept as long as events (the legacy policy's "has
        // authenticated before"), and never less than the u02 trust window.
        let sign_in_cutoff = cutoff.min(now - TRUST_AFTER_SIGN_IN_SECONDS);
        // Cooldowns last 6 h at most; a day of them is plenty.
        let cooldown_cutoff = cutoff.max(now - crate::secdb::COOLDOWN_KEEP_SECONDS);
        let mut deleted =
            self.db
                .apply_retention(cutoff, ban_cutoff, sign_in_cutoff, cooldown_cutoff)?;
        // Rows a late finding can still be scored against stay: the window
        // and the decay before it.
        let (window, decay) = {
            let e = self.engine();
            (e.sink.policy.window_seconds, e.sink.policy.decay_seconds)
        };
        let (events, addresses) =
            self.db
                .cap_rows(EVENTS_MAX_ROWS, ADDRESSES_MAX_ROWS, now - window - decay)?;
        if events + addresses > 0 {
            log_warn(&format!(
                "security.db over its row limit: {events} old findings and {addresses} old addresses deleted"
            ));
            *deleted.entry("events".into()).or_insert(0) += events;
            *deleted.entry("addresses".into()).or_insert(0) += addresses;
        }
        deleted.insert(
            "rate_warnings".into(),
            self.db.prune_rate_warnings(
                now - RATE_WARNINGS_KEEP_DAYS * 86400,
                RATE_WARNINGS_KEEP_ROWS,
            )?,
        );
        deleted.insert(
            "ban_decisions".into(),
            self.db
                .prune_decisions(ban_cutoff, DECISIONS_KEEP_ROWS, now)?,
        );
        if deleted.values().any(|v| *v != 0) {
            self.db.incremental_vacuum(256);
        }
        let (pruned, tracked) = {
            let mut e = self.engine();
            let pruned = e.memory.prune(now - 6 * 3600);
            let window = e.sink.policy.window_seconds;
            e.late_findings.retain(|_, t| *t > now - window);
            e.sink.subnets.prune(now);
            e.candidates.prune(now - CANDIDATE_TTL);
            e.unknown_hosts.prune(now - UNKNOWN_HOSTS_TTL);
            e.detection.persist(now, true, &self.db)?;
            let _ =
                e.db.set_state(CANDIDATES_KEY, &e.candidates.snapshot(2000).to_string());
            let _ =
                e.db.set_state(UNKNOWN_HOSTS_KEY, &e.unknown_hosts.snapshot().to_string());
            (pruned, e.memory.len())
        };
        let ordered = [
            "events",
            "cooldowns",
            "addresses",
            "rate_warnings",
            "ban_decisions",
        ];
        let text = format!(
            "{{{}}}",
            ordered
                .iter()
                .map(|k| format!("\"{k}\": {}", deleted.get(*k).copied().unwrap_or(0)))
                .collect::<Vec<_>>()
                .join(", ")
        );
        log_info(&format!(
            "Maintenance: deleted={text} pruned_ips={pruned} tracked={tracked}"
        ));
        Ok(json!({"deleted": deleted, "pruned_ips": pruned}))
    }

    /// One collector cycle. A failing part no longer ends the cycle: bans
    /// that ran out are lifted and the cursor saved even when security.db
    /// refuses writes or HAProxy's tables cannot be read. Every failure is
    /// returned (joined), so the failure count and engine_failing see it.
    fn poll_cycle(
        &self,
        tables: Result<TableRead, String>,
        counters: Option<CounterSample>,
        read_at: i64,
    ) -> Result<Value, String> {
        let mut problems: Vec<String> = Vec::new();
        let (now, from_tables, budget) = {
            let mut e = self.engine();
            let now = utc_now();
            e.tables_read_at = read_at;
            if e.sink.exclusions.reload_files(false) {
                e.force_sweep();
            }
            if let Err(err) = e.refresh_ban_policy(now) {
                problems.push(err);
            }
            let mut from_tables = 0;
            match tables {
                Ok((tables, unreadable, fill)) => {
                    e.unreadable_tables = unreadable;
                    e.note_ban_table_fill(fill);
                    match e.ingest_tables(&tables, now) {
                        Ok(n) => from_tables += n,
                        Err(err) => problems.push(err),
                    }
                }
                Err(err) => problems.push(err),
            }
            match e.ingest_hard_floor(now) {
                Ok(n) => from_tables += n,
                Err(err) => problems.push(err),
            }
            let budget = (64 * 1024).max(
                e.config
                    .log_read_bytes_per_cycle
                    .saturating_sub(e.cycle_bytes),
            );
            (now, from_tables, budget)
        };
        let from_log = match self.ingest_log_detached(now, Some(budget)) {
            Ok(n) => n,
            Err(err) => {
                problems.push(err);
                0
            }
        };
        self.engine().flush_rate_warnings(now, from_log == 0);
        let decisions = lock(&self.decisions);
        let enforcement = match self.apply_enforcement_locked(&decisions, now) {
            Ok(v) => v,
            Err(err) => {
                problems.push(err.to_string());
                json!({})
            }
        };
        {
            let e = self.engine();
            if let Err(err) = e.db.set_state("log_cursor", &e.cursor_json()) {
                problems.push(err);
            }
        }
        self.sync_shield_locked(&decisions, now);
        drop(decisions);
        let sprayed: bool;
        {
            let mut e = self.engine();
            e.weekly_summary_tick(Some(now));
            let Engine {
                login_correlations,
                sink,
                detection,
                db,
                ..
            } = &mut *e;
            if let Err(err) = login_correlations.poll(now, &sink.exclusions, detection, db) {
                problems.push(err);
            }
            // auth:credential-spray set to count towards bans: a finding.
            sprayed = !login_correlations.enforced.is_empty();
            for ip in std::mem::take(&mut login_correlations.enforced) {
                match sink.emit(
                    &ip,
                    EVENT_CREDENTIAL_SPRAY,
                    now,
                    "authelia",
                    "auth",
                    "",
                    "ten or more usernames tried within fifteen minutes",
                    false,
                    Some(format!("{ip}|{EVENT_CREDENTIAL_SPRAY}")),
                ) {
                    Ok(_) => {}
                    Err(err) => problems.push(err),
                }
            }
            if let Err(err) = detection.persist(now, false, db) {
                problems.push(err);
            }
            // While a replaced log is skipped, the age of the newest line
            // read is the age of the backup, not a reader falling behind.
            let lag = if e.replay_before.is_some() {
                0
            } else {
                e.lag_seconds(now)
            };
            if lag > LOG_LAG_ALERT_SECONDS {
                problems.push(format!(
                    "reading the log {lag} s behind its newest line ({} MiB still to read)",
                    e.cursor.lag_bytes / (1024 * 1024)
                ));
            }
            let lines_read = e.lines_read;
            let cursor_error = e.cursor.last_error.clone();
            let path = e.config.log_file.clone();
            if let Some(blind) =
                e.log_watch
                    .check(now, lines_read, counters, cursor_error.as_deref(), &path)
            {
                problems.push(blind);
            }
        }
        // A credential spray found now is banned now, not a cycle later.
        // Run before health bookkeeping so urgent-enforcement failures count
        // towards consecutive_failures.
        if sprayed {
            if let Err(err) = self.apply_urgent_enforcement(Some(now)) {
                problems.push(err.to_string());
            }
        }
        {
            let mut e = self.engine();
            e.last_cycle_ts = Some(now);
            if problems.is_empty() {
                e.polls_total += 1;
                e.last_poll_ts = Some(now);
                e.consecutive_failures = 0;
                e.last_error = None;
            }
        }
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        Ok(json!({
            "table_events": from_tables,
            "log_lines": from_log,
            "banned": enforcement["applied"].as_array().map(Vec::len).unwrap_or(0),
            "lifted": enforcement["lifted"].as_array().map(Vec::len).unwrap_or(0),
        }))
    }
}

/// Close the open sessions of newly banned addresses (address -> code) on
/// the TCP proxies that check bans (see Enforcer::cut_sessions).
fn cut_tcp_sessions(enforcer: &Enforcer, targets: &HashMap<String, i64>) {
    if targets.is_empty() {
        return;
    }
    let frontends = crate::haconfig::read_ban_checked_tcp_frontends("");
    let cut = enforcer.cut_sessions(targets, &frontends);
    if cut > 0 {
        let mut who: Vec<&String> = targets.keys().collect();
        who.sort();
        log_info(&format!(
            "Closed {cut} open TCP proxy session(s) of {}, banned now",
            who.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

/// Whether a standing tbl_ban entry of ours must be written again now: it
/// still carries our code, HAProxy keeps it less than an hour longer
/// (`left` seconds; -1 = unknown), the ban has longer than that to run, and
/// it was not renewed in the last half hour (a table expire of an hour or
/// less would otherwise renew every cycle).
pub(crate) fn entry_needs_renewal(
    standing: i64,
    left: i64,
    code: i64,
    until: i64,
    now: i64,
    renewed_at: i64,
) -> bool {
    standing == code
        && (0..BAN_ENTRY_RENEW_SECONDS).contains(&left)
        && until - now > left
        && now - renewed_at >= BAN_ENTRY_RENEW_SECONDS / 2
}

fn sleep_unless_stopped(stop: &AtomicBool, d: Duration) -> bool {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if stop.load(Ordering::SeqCst) {
            return true;
        }
        std::thread::sleep((end - Instant::now()).min(Duration::from_millis(200)));
    }
    stop.load(Ordering::SeqCst)
}

/// The collector loop (Python `GuardEngine._run`).
pub fn run(shared: Arc<Shared>) {
    let (interval, maintenance_every, read_budget, running) = {
        let mut e = shared.engine();
        let refilled = e.refill_live(utc_now_f());
        if refilled > 0 {
            log_info(&format!(
                "Live activity: {refilled} requests from before the start read back"
            ));
        }
        (
            e.config.poll_interval_seconds.max(1) as f64,
            e.config.maintenance_interval_seconds as f64,
            e.config.log_read_bytes_per_cycle,
            e.running.clone(),
        )
    };
    running.store(true, Ordering::SeqCst);
    // The rest of the read-back, a piece at a time, with the engine free in between.
    let refill = {
        let bg = shared.clone();
        std::thread::spawn(move || {
            let mut added = 0usize;
            loop {
                if bg.stop.load(Ordering::SeqCst) {
                    break;
                }
                let wait = bg.continue_refill_step();
                match wait {
                    Some(d) => {
                        added += 1;
                        if sleep_unless_stopped(&bg.stop, d) {
                            break;
                        }
                    }
                    None => break,
                }
            }
            if added > 0 {
                log_info("Live activity: older requests read back from the log");
            }
        })
    };
    let mut next_maintenance = Instant::now() + Duration::from_secs_f64(maintenance_every);
    let mut counters: Option<CounterSample> = None;
    let mut counters_read: Option<Instant> = None;
    while !shared.stop.load(Ordering::SeqCst) {
        crate::watchdog::beat();
        let started = Instant::now();
        let read_at = utc_now();
        let tables = Engine::read_tables(&shared.config.haproxy_socket, &shared.stop);
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        match shared.poll_cycle(tables, counters, read_at) {
            Ok(_) => {}
            Err(err) => {
                let n = {
                    let mut e = shared.engine();
                    e.consecutive_failures += 1;
                    e.last_error = Some(err.clone());
                    e.consecutive_failures
                };
                if n == 1 || n == 10 || n.is_multiple_of(60) {
                    log_warn(&format!("Poll failed ({n} in a row): {err}"));
                }
            }
        }
        crate::watchdog::beat();
        shared.engine().report_failing();
        shared.flush_alerts();
        // HAProxy's request count for the blind-log check, read after the
        // cycle (the next one judges with it) and at most every half
        // minute: the check works in minutes.
        if !shared.stop.load(Ordering::SeqCst)
            && counters_read.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(30))
        {
            let lines_read = shared.engine().lines_read;
            counters = crate::runtime::request_counters(&shared.config.haproxy_socket).map(
                |(pid, requests)| CounterSample {
                    pid,
                    requests,
                    lines_read,
                },
            );
            counters_read = Some(Instant::now());
        }
        if Instant::now() >= next_maintenance {
            if let Err(err) = shared.run_maintenance() {
                log_warn(&format!("Maintenance pass failed: {err}"));
            }
            crate::watchdog::beat();
            next_maintenance = Instant::now() + Duration::from_secs_f64(maintenance_every);
        }
        let deadline = started + Duration::from_secs_f64(interval);
        let tick = FAST_REACTION_TICK_SECONDS.min(LIVE_FAST_TICK_SECONDS);
        loop {
            if shared.stop.load(Ordering::SeqCst) {
                break;
            }
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_secs_f64();
            if remaining <= 0.25 {
                break;
            }
            if sleep_unless_stopped(&shared.stop, Duration::from_secs_f64(tick.min(remaining))) {
                break;
            }
            crate::watchdog::beat();
            let (allowance, behind) = {
                let e = shared.engine();
                let live_watching = e.live.as_ref().is_some_and(|l| lock(l).wanted());
                if !live_watching && !e.cursor.has_pending() {
                    continue;
                }
                let share =
                    (64 * 1024).max((read_budget as f64 * tick / interval.max(1.0)) as usize);
                (
                    share.min(read_budget.saturating_sub(e.cycle_bytes)),
                    e.cursor.lag_bytes > 0,
                )
            };
            if behind {
                // A backlog (a flood, a stop, a long cycle) is read by time,
                // not by the cycle's byte budget, which left the fast ticks
                // nothing once the poll had used it: pieces of
                // CATCH_UP_CHUNK_BYTES for up to CATCH_UP_SLICE_MS a second,
                // the engine free between pieces and urgent bans placed after
                // each one.
                let slice = Instant::now();
                loop {
                    let now_tick = utc_now();
                    let _ = shared.ingest_log_detached(now_tick, Some(CATCH_UP_CHUNK_BYTES));
                    let (urgent, behind) = {
                        let e = shared.engine();
                        (
                            e.enforcer.allowed() && e.sink.queue.has_urgent(),
                            e.cursor.lag_bytes > 0,
                        )
                    };
                    if urgent {
                        let _ = shared.apply_urgent_enforcement(Some(now_tick));
                    }
                    if !behind
                        || shared.stop.load(Ordering::SeqCst)
                        || slice.elapsed() >= Duration::from_millis(CATCH_UP_SLICE_MS)
                    {
                        break;
                    }
                }
            } else if allowance > 0 {
                let now_tick = utc_now();
                let _ = shared.ingest_log_detached(now_tick, Some(allowance));
                let urgent = {
                    let e = shared.engine();
                    e.enforcer.allowed() && e.sink.queue.has_urgent()
                };
                if urgent {
                    let _ = shared.apply_urgent_enforcement(Some(now_tick));
                }
            }
        }
        shared.engine().cycle_bytes = 0;
    }
    let _ = refill.join();
    running.store(false, Ordering::SeqCst);
}
