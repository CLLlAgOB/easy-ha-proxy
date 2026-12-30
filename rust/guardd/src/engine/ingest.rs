use super::*;

impl Engine {
    // -- collection -----------------------------------------------------------------

    pub(super) fn read_tables(socket: &str, stop: &AtomicBool) -> Result<TableRead, String> {
        let available = list_tables_with_fill(socket).map_err(|e| e.to_string())?;
        let ban_fill = available
            .iter()
            .find(|(n, _, _)| n == "tbl_ban")
            .map(|(_, used, size)| (*used, *size));
        let wanted: Vec<String> = available
            .into_iter()
            .map(|(name, _, _)| name)
            .filter(|n| {
                ["tbl_ban", "tbl_ip_auth", "tbl_err_other", "tbl_nosni_tcp"].contains(&n.as_str())
                    || n.starts_with("tbl_err_")
                    || n.starts_with("tbl_rate_")
            })
            .collect();
        let mut result: Tables = HashMap::new();
        let mut unreadable = BTreeSet::new();
        let thresholds = read_thresholds("");
        for name in wanted {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            // Only the rows guardd reads, filtered by HAProxy: bans and
            // sign-ins that hold (gpc0 > 0; a ban lifted stays in tbl_ban for
            // its week), counters over their limit. A busy gateway's full
            // tables were dumped every ten seconds, and tbl_ban past 8 MiB
            // could not be read at all.
            let selector = table_filter(&name, &thresholds);
            let read = match read_table(socket, &name, &selector) {
                Err(RuntimeError::TableUnreadable(_)) if !selector.is_empty() => {
                    read_table(socket, &name, "")
                }
                other => other,
            };
            match read {
                Ok(rows) => {
                    result.insert(name, rows);
                }
                Err(e @ (RuntimeError::TableUnreadable(_) | RuntimeError::AnswerTooLarge(_))) => {
                    log_warn(&format!("{e}; left out of this cycle"));
                    unreadable.insert(name);
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok((result, unreadable, ban_fill))
    }

    /// The rows of each counter table HAProxy keeps for one address: the
    /// readings recorded with a legacy ban, which the filtered tables lack.
    fn readings_for(&self, ip: &str, tables: &Tables) -> Tables {
        let mut out: Tables = HashMap::new();
        for name in tables.keys() {
            if !(name.starts_with("tbl_rate_") || name.starts_with("tbl_err_")) {
                continue;
            }
            if let Ok(rows) = read_table(&self.config.haproxy_socket, name, &format!("key {ip}")) {
                out.insert(name.clone(), rows);
            }
        }
        out
    }

    fn save_legacy_observed(&mut self) -> Result<(), String> {
        while self.legacy_observed.len() > KNOWN_BANS_MAX {
            self.legacy_observed.remove(0);
        }
        let mut m = Map::new();
        for (ip, code) in &self.legacy_observed {
            m.insert(ip.clone(), json!(code));
        }
        self.db.set_state(
            LEGACY_OBSERVED_STATE_KEY,
            &crate::secdb::python_json(&Value::Object(m)),
        )
    }

    fn observe_legacy_bans(
        &mut self,
        bans: &HashMap<String, HashMap<String, String>>,
        newly: &BTreeSet<String>,
        tables: &Tables,
        now: i64,
    ) -> Result<usize, String> {
        let mut written = 0;
        let mut changed = false;
        let mut thresholds: Option<HashMap<String, i64>> = None;
        // Readings are read per address and table, under the engine lock: a
        // few per cycle (after a restart every standing ban is new).
        let mut read_back = 0;
        for ip in newly {
            let empty = HashMap::new();
            let fields = bans.get(ip).unwrap_or(&empty);
            let code = field_int(fields, "gpt0");
            if !crate::watchers::is_legacy_code(code) {
                continue;
            }
            let th = thresholds.get_or_insert_with(|| read_thresholds(""));
            let remaining = (field_int(fields, "exp") / 1000).max(0);
            self.db.record_decision(
                ip,
                now,
                "observed",
                "haproxy",
                "observed",
                Decision {
                    code,
                    until: now + remaining,
                    policy: self.sink.ban_policy,
                    reason: Some(json!({
                        "first_seen": now,
                        "decided_at": null,
                        "readings": legacy_ban_readings(
                            ip,
                            &if read_back < LEGACY_READINGS_PER_CYCLE {
                                read_back += 1;
                                self.readings_for(ip, tables)
                            } else {
                                HashMap::new()
                            },
                            th,
                        ),
                    })),
                    ..Default::default()
                },
            )?;
            match self.legacy_observed.iter_mut().find(|(i, _)| i == ip) {
                Some(e) => e.1 = code,
                None => self.legacy_observed.push((ip.clone(), code)),
            }
            written += 1;
            changed = true;
        }
        let observed = self.legacy_observed.clone();
        for (ip, code) in observed {
            let empty = HashMap::new();
            let fields = bans.get(&ip).unwrap_or(&empty);
            if field_int(fields, "gpc0") > 0 && field_int(fields, "gpt0") == code {
                continue;
            }
            self.legacy_observed.retain(|(i, _)| *i != ip);
            // HAProxy's own ban is over: adaptive protection may act now.
            self.sink.queue.mark(&ip, false);
            self.db.record_decision(
                &ip,
                now,
                "ended",
                "haproxy",
                "observed",
                Decision {
                    code,
                    policy: self.sink.ban_policy,
                    ..Default::default()
                },
            )?;
            written += 1;
            changed = true;
        }
        if changed {
            self.save_legacy_observed()?;
        }
        Ok(written)
    }

    pub(super) fn settle_legacy_observed(&mut self, ip: &str) -> i64 {
        let code = self
            .legacy_observed
            .iter()
            .find(|(i, _)| i == ip)
            .map(|(_, c)| *c)
            .unwrap_or(0);
        if code != 0 {
            self.legacy_observed.retain(|(i, _)| i != ip);
            let _ = self.save_legacy_observed();
        }
        code
    }

    pub fn ingest_tables(&mut self, tables: &Tables, now: i64) -> Result<usize, String> {
        if !self.unreadable_tables.contains("tbl_ip_auth") {
            let empty = HashMap::new();
            let auth_rows = tables.get("tbl_ip_auth").unwrap_or(&empty);
            // An address leaving tbl_ip_auth is judged again now. Its recorded
            // sign-in still protects it (legacy: always; u02: 7 days), so this
            // mostly confirms that; trust running out is left to the sweep.
            for ip in self.sink.exclusions.refresh_authenticated(auth_rows) {
                self.sink.queue.mark(&ip, false);
            }
            let mut authenticated: Vec<String> = auth_rows
                .iter()
                .filter(|(_, f)| field_int(f, "gpc0") > 0)
                .map(|(ip, _)| ip.clone())
                .collect();
            authenticated.sort();
            if !authenticated.is_empty() {
                self.db.record_authenticated(&authenticated, now)?;
            }
        }
        if self.unreadable_tables.contains("tbl_ban") {
            return self.ingest_rate_tables(tables, now);
        }
        let empty = HashMap::new();
        let bans = tables.get("tbl_ban").unwrap_or(&empty);
        let active: BTreeSet<String> = bans
            .iter()
            .filter(|(_, f)| field_int(f, "gpc0") > 0)
            .map(|(ip, _)| ip.clone())
            .collect();
        let newly: BTreeSet<String> = active.difference(&self.known_bans).cloned().collect();
        if let Err(e) = self.observe_legacy_bans(bans, &newly, tables, now) {
            log_warn(&format!(
                "Could not write HAProxy's own bans into the decision history: {e}"
            ));
        }
        let mut events = Vec::new();
        for ip in &newly {
            let code = field_int(&bans[ip], "gpt0");
            if code == ADAPTIVE_BAN_CODE || code == ADAPTIVE_PAGE_CODE || code == MANUAL_BAN_CODE {
                continue;
            }
            events.push(NewEvent {
                ts: now,
                ip: ip.clone(),
                event_type: EVENT_LEGACY_BAN.into(),
                source: "stick-table".into(),
                category: "ban".into(),
                site: String::new(),
                detail: format!("code={code}"),
                handled: false,
            });
            let verdict = self.sink.exclusions.verdict(ip);
            self.db.observe_ip(ip, now, &verdict)?;
            // Weighed under the legacy policy: judged now (it was only ever
            // reached by the periodic sweep, which no longer runs every cycle).
            self.sink.queue.mark(ip, false);
        }
        if active != self.known_bans {
            let list: Vec<&String> = active.iter().take(KNOWN_BANS_MAX).collect();
            self.db.set_state(
                KNOWN_BANS_STATE_KEY,
                &crate::secdb::python_json(&json!(list)),
            )?;
        }
        self.known_bans = active.clone();
        let written = self.db.record_events(&events)?;
        self.sink.events_recorded += written as u64;
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        for ip in &active {
            let code = field_int(&bans[ip], "gpt0");
            if crate::watchers::is_legacy_code(code) {
                *counts.entry(code.to_string()).or_insert(0) += 1;
            }
        }
        self.legacy_bans = counts.clone();
        if !counts.is_empty() && self.sink.ban_policy == BAN_POLICY_U02 && self.switch_recorded() {
            self.reconcile_legacy_bans(bans, now)?;
        }
        if let Err(e) = self.keep_manual_bans(bans, now) {
            log_warn(&format!(
                "Could not check the manual bans against HAProxy: {e}"
            ));
        }
        Ok(written + self.ingest_rate_tables(tables, now)?)
    }

    /// Placed or cleared by hand since a minute before the tables were read
    /// (the mark can come before the read while the change comes after it).
    /// A mark from the future (a clock stepped back) does not count.
    fn touched_lately(&self, ip: &str, now: i64) -> bool {
        let read_at = if self.tables_read_at > 0 {
            self.tables_read_at.min(now)
        } else {
            now
        };
        self.touched_by_hand
            .get(ip)
            .is_some_and(|at| *at > read_at - FORGET_HOLD_SECONDS && *at <= now + 5)
    }

    pub fn keep_manual_bans(
        &mut self,
        bans: &HashMap<String, HashMap<String, String>>,
        now: i64,
    ) -> Result<u64, String> {
        let known = self.db.manual_bans()?;
        // HAProxy's start time, asked once per call and only when needed.
        let mut started: Option<i64> = None;
        let mut ips: Vec<&String> = bans.keys().collect();
        ips.sort();
        for ip in ips {
            if self.touched_lately(ip, now) {
                continue;
            }
            let fields = &bans[ip];
            if field_int(fields, "gpc0") > 0 && field_int(fields, "gpt0") == MANUAL_BAN_CODE {
                let remaining = (field_int(fields, "exp") / 1000).max(0);
                self.manual_seen.insert(ip.clone(), now);
                // Written when new, when HAProxy's expiry moved it later, and
                // every few minutes; not every cycle for every held ban.
                // Also when HAProxy (re)started after the stored time while the
                // ban was kept (peers carry it over a reload): if guardd then
                // died before writing, the next start would take a ban removed
                // since for one lost in that restart and put it back.
                let write = match known.get(ip) {
                    None => true,
                    Some(r) => {
                        now - r.seen_at >= MANUAL_SEEN_WRITE_SECONDS
                            || (r.reasserted == 0
                                && now + remaining > r.expires_at + MANUAL_BAN_REPLACED_MARGIN)
                            || *started.get_or_insert_with(|| self.enforcer.started_at())
                                > r.seen_at
                    }
                };
                if write {
                    self.db.note_manual_ban(ip, now, now + remaining)?;
                }
                if !known.contains_key(ip) {
                    self.db.record_decision(
                        ip,
                        now,
                        "applied",
                        "operator",
                        "applied",
                        Decision {
                            code: MANUAL_BAN_CODE,
                            until: now + remaining,
                            policy: self.sink.ban_policy,
                            ..Default::default()
                        },
                    )?;
                }
            }
        }
        let records = self.db.manual_bans()?;
        let mut restored = 0;
        self.manual_seen.retain(|ip, _| records.contains_key(ip));
        for (ip, mut record) in records {
            let touched = self.touched_lately(&ip, now);
            if let Some(seen) = self.manual_seen.get(&ip) {
                record.seen_at = record.seen_at.max(*seen);
            }
            let empty = HashMap::new();
            let entry = bans.get(&ip).unwrap_or(&empty);
            let held = field_int(entry, "gpc0") > 0;
            let code = field_int(entry, "gpt0");
            if record.expires_at <= now {
                if record.reasserted != 0 && held && code == MANUAL_BAN_CODE {
                    self.enforcer
                        .lift_code(&ip, MANUAL_BAN_CODE)
                        .map_err(|e| e.to_string())?;
                }
                self.db.forget_manual_ban(&ip)?;
                self.manual_seen.remove(&ip);
                // The hand ban is over: its findings count again.
                self.sink.queue.mark(&ip, false);
                continue;
            }
            if (held && code == MANUAL_BAN_CODE) || record.seen_at >= now {
                continue;
            }
            let s = *started.get_or_insert_with(|| self.enforcer.started_at());
            if s == 0 {
                continue;
            }
            if s >= record.seen_at {
                if self
                    .enforcer
                    .restore(&ip, MANUAL_BAN_CODE)
                    .map_err(|e| e.to_string())?
                {
                    self.db.mark_manual_reasserted(&ip)?;
                    restored += 1;
                    log_warn(&format!(
                        "Restored the manual ban on {ip}, lost when HAProxy restarted"
                    ));
                    self.db.record_decision(
                        &ip,
                        now,
                        "restored",
                        "restart",
                        "applied",
                        Decision {
                            code: MANUAL_BAN_CODE,
                            until: record.expires_at,
                            policy: self.sink.ban_policy,
                            ..Default::default()
                        },
                    )?;
                }
            } else if !touched {
                // A stale table snapshot immediately after a panel action
                // must not discard the just-written record.
                self.db.forget_manual_ban(&ip)?;
            }
        }
        self.manual_restored += restored;
        Ok(restored)
    }

    // -- the ban policy (U02) --------------------------------------------------------

    pub fn detection_state(&self) -> Value {
        let policy = self.scoring_policy();
        let mut v = self.detection.summary(&self.sig());
        v["limits"]["lines_unparsed"] = json!(self.lines_unparsed);
        v["login_source"] = self.login_correlations.health();
        v["active_mode"] = json!(self.enforcer.mode);
        v["scoring"] = json!({
            "window_hours": policy.window_seconds as f64 / 3600.0,
            "decay_hours": policy.decay_seconds as f64 / 3600.0,
            "ban_score": WOULD_BAN_SCORE,
        });
        v
    }

    pub fn ban_policy_state(&self) -> Value {
        match serde_json::from_str::<Value>(&self.db.get_state(BAN_POLICY_STATE_KEY, "")) {
            Ok(v @ Value::Object(_)) => v,
            _ => json!({}),
        }
    }

    pub fn refresh_ban_policy(&mut self, now: i64) -> Result<&'static str, String> {
        let policy = self.ban_policy_watch.current();
        self.sink.ban_policy = policy;
        self.sink.exclusions.geo_trusted = policy != BAN_POLICY_U02;
        self.sink.exclusions.admin_exempts_bans = self.ban_policy_watch.admin_exempt();
        let state = self.ban_policy_state();
        let previous = state
            .get("policy")
            .and_then(Value::as_str)
            .unwrap_or(BAN_POLICY_LEGACY)
            .to_string();
        if previous == policy {
            return Ok(policy);
        }
        self.force_sweep();
        let mut record = json!({"policy": policy, "since": now, "previous": previous});
        if policy == BAN_POLICY_U02 {
            match self.snapshot_bans(now) {
                Ok(path) => record["snapshot"] = json!(path),
                Err(e) => {
                    log_warn(&format!(
                        "Ban policy {policy} seen, but the ban table snapshot failed: {e}"
                    ));
                    return Ok(policy);
                }
            }
        }
        self.db
            .set_state(BAN_POLICY_STATE_KEY, &crate::secdb::python_json(&record))?;
        log_warn(&format!("Ban policy is now {policy} (was {previous})"));
        Ok(policy)
    }

    pub fn switch_recorded(&self) -> bool {
        self.ban_policy_state()
            .get("policy")
            .and_then(Value::as_str)
            == Some(BAN_POLICY_U02)
    }

    fn snapshot_bans(&self, now: i64) -> Result<String, String> {
        // The bans that hold: the table also keeps lifted ones for a week,
        // and a full table past the answer limit kept the switch from ever
        // being recorded.
        let rows = read_table(&self.config.haproxy_socket, "tbl_ban", "data.gpc0 gt 0")
            .map_err(|e| e.to_string())?;
        let dir = self
            .db
            .path
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let target = dir.join(format!("ban-policy-u02-{now}.json"));
        let mut entries = Map::new();
        let mut keys: Vec<&String> = rows.keys().collect();
        keys.sort();
        for k in keys {
            let mut f = Map::new();
            let mut names: Vec<&String> = rows[k].keys().collect();
            names.sort();
            for n in names {
                f.insert(n.clone(), json!(rows[k][n]));
            }
            entries.insert(k.clone(), Value::Object(f));
        }
        let payload = json!({"entries": entries, "ts": now});
        write_ban_snapshot(&target, crate::secdb::python_json(&payload).as_bytes())
            .map_err(|e| e.to_string())?;
        if let Ok(read) = std::fs::read_dir(&dir) {
            let mut old: Vec<std::path::PathBuf> = read
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("ban-policy-u02-") && n.ends_with(".json"))
                })
                .collect();
            old.sort();
            if old.len() > BAN_SNAPSHOTS_KEPT {
                for p in &old[..old.len() - BAN_SNAPSHOTS_KEPT] {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        Ok(target.display().to_string())
    }

    fn reconcile_legacy_bans(
        &mut self,
        bans: &HashMap<String, HashMap<String, String>>,
        now: i64,
    ) -> Result<usize, String> {
        let mut legacy: Vec<&String> = bans
            .iter()
            .filter(|(_, f)| {
                field_int(f, "gpc0") > 0 && crate::watchers::is_legacy_code(field_int(f, "gpt0"))
            })
            .map(|(ip, _)| ip)
            .collect();
        legacy.sort();
        let mut lifted = 0;
        for ip in legacy.into_iter().take(LEGACY_LIFTS_PER_CYCLE) {
            let code = match self.enforcer.lift_legacy(ip) {
                Ok(c) => c,
                Err(e) => {
                    log_warn(&format!("Could not lift the legacy ban on {ip}: {e}"));
                    break;
                }
            };
            if code == 0 {
                continue;
            }
            // Its legacy ban was all that stood in the way of an adaptive one.
            self.sink.queue.mark(ip, false);
            lifted += 1;
            let key = code.to_string();
            let left = self.legacy_bans.get(&key).copied().unwrap_or(0) - 1;
            if left > 0 {
                self.legacy_bans.insert(key, left);
            } else {
                self.legacy_bans.remove(&key);
            }
            self.sink.emit(
                ip,
                EVENT_LEGACY_BAN_LIFTED,
                now,
                "guardd",
                "",
                "",
                &format!("code={code} policy={BAN_POLICY_U02}"),
                false,
                Some(format!("{ip}|{EVENT_LEGACY_BAN_LIFTED}|{now}")),
            )?;
            self.db.record_decision(
                ip,
                now,
                "lifted",
                "policy",
                "applied",
                Decision {
                    code,
                    policy: BAN_POLICY_U02,
                    ..Default::default()
                },
            )?;
            self.settle_legacy_observed(ip);
        }
        if lifted > 0 {
            self.legacy_lifted += lifted as u64;
            log_warn(&format!(
                "Lifted {lifted} bans HAProxy wrote under the old rules"
            ));
        }
        self.apply_promotions();
        Ok(lifted)
    }

    pub fn ingest_hard_floor(&mut self, now: i64) -> Result<usize, String> {
        let queries = self.hard_floor.queries();
        if queries.is_empty() {
            return Ok(0);
        }
        let mut over: BTreeMap<(String, String, String), (i64, i64)> = BTreeMap::new();
        for (table, counter, limit) in queries {
            let payload = match runtime_command(
                &self.config.haproxy_socket,
                &format!("show table {table} data.{counter} gt {limit}"),
            ) {
                Ok(p) => p,
                Err(_) => continue,
            };
            for (ip, fields) in parse_table(&payload) {
                let value = first_counter(&fields, &counter);
                if value > limit {
                    over.insert((ip, table.clone(), counter.clone()), (value, limit));
                }
            }
        }
        let mut written = 0;
        for ((ip, table, counter), (value, limit)) in self.hard_floor.update(&over) {
            let verdict = self.sink.exclusions.verdict(&ip);
            let event_type = if verdict.excluded {
                EVENT_HARD_FLOOR_TRUSTED
            } else {
                EVENT_HARD_FLOOR
            };
            let mut detail = format!("{counter}={value} limit={limit} table={table}");
            if verdict.excluded {
                let src = if verdict.source.is_empty() {
                    verdict.reason.clone()
                } else {
                    verdict.source.clone()
                };
                detail.push_str(&format!(" trusted={src}"));
            }
            if self.sink.emit(
                &ip,
                event_type,
                now,
                "stick-table",
                "flood",
                "",
                &detail,
                false,
                None,
            )? {
                written += 1;
            }
        }
        self.apply_promotions();
        Ok(written)
    }

    pub fn ingest_rate_tables(&mut self, tables: &Tables, now: i64) -> Result<usize, String> {
        let mut written = 0;
        let thresholds = read_thresholds("");
        let mut names: Vec<&String> = tables.keys().collect();
        names.sort();
        for name in names {
            let (event_type, prefix) = if name.starts_with("tbl_rate_") {
                (EVENT_RATE_EXCEEDED, "http_req_rate")
            } else if name.starts_with("tbl_err_") {
                (EVENT_ERROR_RATE_EXCEEDED, "http_err_rate")
            } else if name == "tbl_nosni_tcp" {
                (EVENT_NOSNI_PROBING, "conn_rate")
            } else {
                continue;
            };
            let site = if name.matches('_').count() >= 2 {
                name.splitn(3, '_').last().unwrap_or("").to_string()
            } else {
                String::new()
            };
            let Some(&limit) = thresholds.get(name) else {
                continue;
            };
            let mut ips: Vec<&String> = tables[name].keys().collect();
            ips.sort();
            for ip in ips {
                let value = first_counter(&tables[name][ip], prefix);
                if value <= limit || self.sink.exclusions.verdict(ip).excluded {
                    continue;
                }
                if self.sink.emit(
                    ip,
                    event_type,
                    now,
                    "stick-table",
                    "",
                    &site,
                    &format!("{prefix}={value} limit={limit}"),
                    false,
                    Some(format!("{ip}|{event_type}|{name}")),
                )? {
                    written += 1;
                }
            }
        }
        self.apply_promotions();
        Ok(written)
    }

    pub(super) fn flush_rate_warnings(&mut self, now: i64, idle: bool) -> usize {
        self.trusted_rates.tick(now, idle);
        let finished = self.trusted_rates.take_finished();
        match self.db.record_rate_warnings(&finished) {
            Ok(n) => n,
            Err(e) => {
                self.trusted_rates.dropped += finished.len() as u64;
                log_warn(&format!(
                    "Could not record {} rate warnings: {e}",
                    finished.len()
                ));
                0
            }
        }
    }

    pub fn ingest_log(&mut self, now: i64, max_bytes: Option<usize>) -> Result<usize, String> {
        let before = self.cursor.offset;
        let lines = self
            .cursor
            .read(max_bytes.unwrap_or(self.config.log_read_bytes_per_cycle));
        self.lag_bytes
            .store(self.cursor.lag_bytes, Ordering::Relaxed);
        self.cycle_bytes += self.cursor.offset.saturating_sub(before) as usize;
        self.ingest_log_lines(&lines, now)
    }

    pub(super) fn ingest_log_lines(&mut self, lines: &[String], now: i64) -> Result<usize, String> {
        let result = self.ingest_lines(lines, now);
        // Read to the end of the file at the path: the lines a replaced log
        // repeated are behind us, whatever comes now is new.
        if let Some(before) = self.replay_before {
            if self.cursor.lag_bytes == 0
                && self.cursor.last_error.is_none()
                && !self.cursor.reading_old_file()
            {
                self.end_replay(before);
            }
        }
        // While behind, a minute is complete only once the reader is past it:
        // the wall clock closed minutes whose lines were still unread, and
        // they reached the digests as late and were dropped.
        self.digests.watermark = (self.cursor.lag_bytes > 0 && self.newest_line_ts > 0.0)
            .then_some(self.newest_line_ts as i64);
        result
    }

    fn end_replay(&mut self, before: f64) {
        self.replay_before = None;
        if self.replay_skipped > 0 {
            log_info(&format!(
                "Skipped {} log lines older than the newest one read before the log file was replaced ({before:.0})",
                self.replay_skipped
            ));
        }
    }

    fn ingest_lines(&mut self, lines: &[String], now: i64) -> Result<usize, String> {
        if lines.is_empty() {
            return Ok(0);
        }
        self.lines_read += lines.len() as u64;
        let sigs = self.sig();
        let requests = self
            .requests
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut parsed = 0u64;
        let mut live_batch = Vec::new();
        let mut failure = None;
        let mut newest = self.newest_line_ts;
        if newest > 0.0 {
            self.digests.watermark = Some((newest as i64).min(now));
        }
        for line in lines {
            // The stamp alone decides a replayed line: no parse for it.
            let ts = line_epoch(line);
            if let (Some(before), Some(t)) = (self.replay_before, ts) {
                if t < before {
                    self.replay_skipped += 1;
                    continue;
                }
                // Lines come in stamp order: the first new one in the file
                // at the path ends the replay (one still read from the old,
                // rotated file does not: the replaced file comes after it).
                if !self.cursor.reading_old_file() {
                    self.end_replay(before);
                }
            }
            let Some(request) = parse_access_line(line, &sigs) else {
                if is_unread_access_line(line) {
                    self.lines_unparsed += 1;
                }
                continue;
            };
            parsed += 1;
            if let Some(t) = ts {
                if t > newest && t.is_finite() {
                    newest = t;
                    // Minutes close against the reader's place while this
                    // batch is read: a backlog read in one go (the first
                    // read after a stop) fills its own minutes.
                    self.digests.watermark = Some((newest as i64).min(now));
                }
            }
            let ended = ts.unwrap_or(now as f64);
            self.digests.add(&request, ended, now);
            if self.live.is_some() {
                live_batch.push(LiveRecord::from_parsed(&request, ended));
            }
            if let Some(store) = &requests {
                store.add(&request, ts);
            }
            // After a security.db error the rest of the batch still reaches
            // Live, the digests and the request log; only detection, which
            // writes to the database, stops until the next batch.
            if failure.is_none() {
                if let Err(e) = self.observe_request(&request, now, ts, &sigs) {
                    failure = Some(e);
                }
            }
        }
        self.newest_line_ts = newest;
        self.lines_parsed += parsed;
        if let Some(live) = &self.live {
            lock(live).extend(live_batch);
        }
        // Written even when security.db failed: the cursor has moved past
        // these lines, and rows kept for a flush that never came piled up in
        // memory for as long as the database kept failing. Batched: written
        // once the oldest waited half a minute (see REQUEST_FLUSH_SECONDS).
        if let Some(store) = &requests {
            store.flush_due(now);
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(lines.len()),
        }
    }

    pub(super) fn apply_promotions(&mut self) {
        for ip in std::mem::take(&mut self.sink.promotions) {
            self.memory.promote(&ip);
        }
    }

    /// Fold one request into the address's memory and emit any findings.
    pub fn observe_request(
        &mut self,
        request: &ParsedRequest,
        now: i64,
        stamp: Option<f64>,
        sigs: &SignatureEngine,
    ) -> Result<(), String> {
        let ip = request.client_ip.clone();
        let verdict = self.sink.exclusions.verdict(&ip);
        let trust = if verdict.reason == "authenticated" {
            "signed-in".to_string()
        } else if verdict.reason == "whitelisted" {
            if verdict.source.is_empty() {
                "whitelist".to_string()
            } else {
                verdict.source.clone()
            }
        } else {
            String::new()
        };
        self.trusted_rates.observe(request, &trust, now, stamp);
        let catch_known = self.catch_all.known(&request.host, request.bytes_out);
        let matches =
            self.detection
                .inspect(request, now, verdict.excluded, true, catch_known, sigs);
        let actions: HashMap<String, String> = matches
            .iter()
            .map(|m| (m.id.clone(), m.action.clone()))
            .collect();
        if verdict.excluded {
            self.excluded_observations += 1;
            return Ok(());
        }
        let event_now = match stamp {
            Some(t) if t.is_finite() && (t as i64) < now - STALE_LINE_SECONDS => t as i64,
            _ => now,
        };
        let recorded = self.sink.events_recorded;
        let result =
            self.observe_unexcluded(request, now, event_now, stamp, sigs, &matches, &actions);
        // A late finding is judged at its own time as well as now (see
        // reputation_for_decision); a fresh one does not drop that stamp.
        if self.sink.events_recorded > recorded
            && event_now < now
            && event_now > now - self.sink.policy.window_seconds
        {
            let at = self
                .late_findings
                .entry(request.client_ip.clone())
                .or_insert(event_now);
            *at = (*at).max(event_now);
            if self.late_findings.len() > LATE_FINDINGS_MAX {
                // The oldest tenth goes at once, not one per new address.
                let mut times: Vec<i64> = self.late_findings.values().copied().collect();
                let cut = times.len() / 10;
                times.select_nth_unstable(cut);
                let bound = times[cut];
                self.late_findings.retain(|_, t| *t > bound);
            }
        }
        self.apply_promotions();
        result
    }

    fn permitted(
        &self,
        actions: &HashMap<String, String>,
        rule: &str,
        request: &ParsedRequest,
        now: i64,
    ) -> bool {
        match actions.get(rule) {
            Some(a) => a == "enforce",
            None => self.detection.action(rule, request, now, "enforce").0 == "enforce",
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// `now` is the time findings are recorded at (the line's own for a
    /// line read late), `wall_now` the clock.
    fn observe_unexcluded(
        &mut self,
        request: &ParsedRequest,
        wall_now: i64,
        now: i64,
        stamp: Option<f64>,
        sigs: &SignatureEngine,
        matches: &[crate::context::DetectionMatch],
        actions: &HashMap<String, String>,
    ) -> Result<(), String> {
        let ip = request.client_ip.as_str();
        let permit_query = !request.query_flag.is_empty()
            && self.permitted(
                actions,
                &format!("query:{}", request.query_flag),
                request,
                now,
            );
        let permit_path_flag = !request.path_flag.is_empty()
            && self.permitted(actions, "raw:path-traversal", request, now);
        let (agent, agent_category) = sigs.classify_user_agent(&request.user_agent);
        let permit_agent =
            !agent.is_empty() && self.permitted(actions, &format!("ua:{agent}"), request, now);
        let max_paths = self.config.max_paths_per_ip;
        let Self {
            memory,
            sink,
            detection,
            catch_all,
            candidates,
            unknown_hosts,
            site_names,
            trap_hosts,
            db,
            ..
        } = self;
        // Windows run on the line's own time: after an outage the backlog of
        // an hour is read in a few cycles, and on the cycle's clock it looked
        // like one burst (a mass-enumeration ban for a client that made its
        // refused requests over that hour). Events and cooldowns stay on `now`.
        let observed_at = match stamp {
            Some(s) => (now as f64).min(s) as i64,
            None => now,
        };
        let activity = memory.touch(ip, observed_at);
        activity.requests += 1;
        check_unknown_host(
            sink,
            unknown_hosts,
            trap_hosts,
            site_names.get(),
            ip,
            activity,
            now,
            request,
        )?;
        if request.bad_request {
            activity.bad_requests += 1;
            note_invalid_host(sink, ip, activity, observed_at, now, request, max_paths)?;
            return Ok(());
        }
        if !request.backend.ends_with("/<NOSRV>") {
            activity.reached_backend = true;
        }
        let handled = request.denied_by_gateway() && !activity.reached_backend;
        let slow_action = if observed_at >= wall_now - 6 * 3600 {
            detection.observe_slow(request, observed_at, handled)
        } else {
            String::new()
        };
        if slow_action == "enforce" {
            sink.emit(
                ip,
                EVENT_SCANNER_PATH,
                now,
                "haproxy-log",
                "slow-enumeration",
                &request.host,
                &request.path,
                false,
                Some(format!("{ip}|behavior:slow-enumeration|{}", request.host)),
            )?;
        }
        let mut emitted_context: HashSet<(String, String)> = HashSet::new();
        for m in matches {
            if (m.id.starts_with("custom:") || m.id.starts_with("observe:"))
                && m.action == "enforce"
            {
                let finding = (m.event_type.clone(), m.category.clone());
                if emitted_context.contains(&finding) {
                    continue;
                }
                emitted_context.insert(finding);
                activity.scanner_hits += 1;
                activity.scanner_hits_denied += u64::from(handled);
                let detail: String = format!("{} {}", m.id, request.path)
                    .chars()
                    .take(300)
                    .collect();
                sink.emit(
                    ip,
                    &m.event_type,
                    now,
                    "haproxy-log",
                    &m.category,
                    &request.host,
                    &detail,
                    handled,
                    Some(format!(
                        "{ip}|{}|{}|{}",
                        m.event_type,
                        m.category,
                        i64::from(handled)
                    )),
                )?;
                activity.note_category(&m.category, observed_at, 16);
                check_multi_category(sink, ip, activity, observed_at, now)?;
                if m.id.starts_with("custom:") {
                    check_low_and_slow(sink, ip, activity, observed_at, now)?;
                    check_recurring(sink, db, ip, activity, now)?;
                }
            }
        }
        if request.status == 404 {
            activity.not_found += 1;
        } else if request.denied_by_gateway() {
            activity.gateway_denied += 1;
        } else if request.status >= 400 {
            activity.errors += 1;
        }
        if !request.path.is_empty() {
            activity.note_path(&request.path, observed_at, max_paths);
        }
        if !request.host.is_empty() && activity.hosts.len() < 16 {
            activity.hosts.insert(request.host.clone());
        }
        if permit_query {
            activity.scanner_hits += 1;
            if handled {
                activity.scanner_hits_denied += 1;
            }
            activity.note_category(&request.query_flag, observed_at, 16);
            sink.emit(
                ip,
                EVENT_QUERY_INJECTION,
                now,
                "haproxy-log",
                &request.query_flag,
                &request.host,
                &request.path,
                handled,
                Some(format!(
                    "{ip}|{EVENT_QUERY_INJECTION}|{}|{}",
                    request.query_flag,
                    u8::from(handled)
                )),
            )?;
            check_multi_category(sink, ip, activity, observed_at, now)?;
        }
        if permit_path_flag {
            activity.scanner_hits += 1;
            activity.scanner_hits_denied += u64::from(handled);
            activity.note_category(&request.path_flag, observed_at, 16);
            sink.emit(
                ip,
                EVENT_SCANNER_DECISIVE,
                now,
                "haproxy-log",
                &request.path_flag,
                &request.host,
                &request.path,
                handled,
                Some(format!(
                    "{ip}|path|{}|{}",
                    request.path_flag,
                    i64::from(handled)
                )),
            )?;
        }
        if permit_agent {
            activity.scanner_hits += 1;
            if handled {
                activity.scanner_hits_denied += 1;
            }
            activity.note_category(agent_category, observed_at, 16);
            let event = if sigs.category_is_decisive(agent_category) {
                EVENT_SCANNER_DECISIVE
            } else {
                EVENT_SCANNER_PATH
            };
            sink.emit(
                ip,
                event,
                now,
                "haproxy-log",
                agent_category,
                &request.host,
                &format!("user agent {agent}"),
                handled,
                Some(format!("{ip}|ua|{agent}|{}", i64::from(handled))),
            )?;
            check_multi_category(sink, ip, activity, observed_at, now)?;
        }
        let mut category = sigs.classify_path(&request.path).to_string();
        if category.is_empty()
            && !request.path.is_empty()
            && request.path != "/"
            && !is_asset(&request.path)
        {
            let served =
                is_served(request.status) && !catch_all.known(&request.host, request.bytes_out);
            let good = activity.requests as i64
                - activity.errors as i64
                - activity.not_found as i64
                - activity.gateway_denied as i64
                - activity.bad_requests as i64;
            let looks_like_client = activity.requests >= 20 && good * 2 >= activity.requests as i64;
            candidates.note(
                &request.path,
                ip,
                &request.host,
                request.status,
                served,
                looks_like_client,
                now,
            );
        }
        if detection.own_redirect(request, &category, now, sigs) {
            category.clear();
        } else if !category.is_empty()
            && is_served(request.status)
            && !sigs.category_is_decisive(&category)
        {
            if catch_all.is_catch_all(&request.host, request.bytes_out, &request.path) {
                detection.forget_served(&request.host, request.bytes_out);
            } else {
                detection.note_served(request, &category, now);
                category.clear();
            }
        }
        let permit_path = !category.is_empty() && {
            let rule = format!("path:{category}");
            match actions.get(&rule) {
                Some(a) => a == "enforce",
                None => detection.action(&rule, request, now, "enforce").0 == "enforce",
            }
        };
        if permit_path {
            activity.scanner_hits += 1;
            if handled {
                activity.scanner_hits_denied += 1;
            }
            activity.note_category(&category, observed_at, 16);
            let event = if sigs.category_is_decisive(&category) {
                EVENT_SCANNER_DECISIVE
            } else {
                EVENT_SCANNER_PATH
            };
            // A decisive signature on content the site served: marked in the
            // evidence, so a ban for a file the site really has (an example
            // config, a CI file) shows as such.
            let detail = if event == EVENT_SCANNER_DECISIVE && is_served(request.status) {
                // The mark survives the stored length limit: the path gives way.
                let mark = format!(" [answered {}]", request.status);
                let keep = crate::secdb::MAX_PATH_LENGTH.saturating_sub(mark.chars().count());
                format!("{}{mark}", crate::secdb::truncate(&request.path, keep))
            } else {
                request.path.clone()
            };
            sink.emit(
                ip,
                event,
                now,
                "haproxy-log",
                &category,
                &request.host,
                &detail,
                handled,
                Some(format!("{ip}|{event}|{category}|{}", i64::from(handled))),
            )?;
            check_multi_category(sink, ip, activity, observed_at, now)?;
            check_low_and_slow(sink, ip, activity, observed_at, now)?;
            // One kind of guessable path, answered by a redirect or by an
            // application that is there, is what its own users do every day:
            // coming back does not make it scanning. A missing page or a sign-in
            // challenge there is part of it.
            let maybe_a_user = event != EVENT_SCANNER_DECISIVE
                && activity
                    .recent_categories(observed_at - LOW_AND_SLOW_WINDOW)
                    .len()
                    < 2
                && ((300..400).contains(&request.status)
                    || detection.has_application(&request.host, &category, now));
            if !maybe_a_user {
                check_recurring(sink, db, ip, activity, now)?;
            }
        } else if category.is_empty()
            && ENUMERATION_STATUSES.contains(&request.status)
            && !is_asset(&request.path)
        {
            if request.status == 404 && activity.note_missing(&request.path, observed_at, max_paths)
            {
                let distinct = activity.distinct_missing(observed_at - NOT_FOUND_WINDOW);
                if distinct >= NOT_FOUND_MIN_DISTINCT {
                    sink.emit(
                        ip,
                        EVENT_NOT_FOUND_ENUM,
                        now,
                        "haproxy-log",
                        "",
                        "",
                        &format!("distinct={distinct}"),
                        false,
                        None,
                    )?;
                }
            }
            if let Some(count) = activity.note_refused(
                &request.path,
                observed_at,
                max_paths.max(2 * WIDE_ENUM_MIN as usize),
                WIDE_ENUM_WINDOW,
                handled,
            ) {
                if count >= WIDE_ENUM_MIN {
                    let detail = format!("distinct={count} within {WIDE_ENUM_WINDOW}s");
                    sink.emit(
                        ip,
                        EVENT_WIDE_ENUM,
                        now,
                        "haproxy-log",
                        "",
                        "",
                        &detail,
                        handled,
                        None,
                    )?;
                    if count >= MASS_ENUM_MIN {
                        sink.emit(
                            ip,
                            EVENT_MASS_ENUM,
                            now,
                            "haproxy-log",
                            "",
                            "",
                            &detail,
                            handled,
                            None,
                        )?;
                    }
                }
            }
        }
        // Requests for names HAProxy does not serve. Counting every <NOSRV>
        // also counted the gateway's own redirects to https and to the
        // sign-in page, and a site's 503 while its server is down: a user
        // opening a few pages scored like a host scanner. So did a 400 of a
        // chosen site: a page load the visitor gave up on is logged as one.
        if request.refused_by_frontend()
            && !site_names.get().contains(&normalize_host(&request.host))
        {
            note_invalid_host(sink, ip, activity, observed_at, now, request, max_paths)?;
        }
        Ok(())
    }

    pub fn site_names(&mut self) -> HashSet<String> {
        self.site_names.get().clone()
    }

    pub fn set_trap_hosts(&mut self, hosts: &Value) -> EResult<Vec<String>> {
        let sites = self.site_names();
        let checked = validate_trap_hosts(hosts, &sites).map_err(EngineError::Value)?;
        self.db
            .set_state(TRAP_HOSTS_KEY, &crate::secdb::python_json(&json!(checked)))?;
        self.trap_hosts = checked.iter().cloned().collect();
        log_info(&format!(
            "trap names set: {}",
            if checked.is_empty() {
                "none".into()
            } else {
                checked.join(", ")
            }
        ));
        Ok(checked)
    }
}

// -- derived detections (free functions over the split borrows) ----------------

fn check_multi_category(
    sink: &mut Sink,
    ip: &str,
    a: &IpActivity,
    at: i64,
    now: i64,
) -> Result<(), String> {
    let n = a.recent_categories(at - MULTI_CATEGORY_WINDOW).len();
    if n < MULTI_CATEGORY_MIN {
        return Ok(());
    }
    sink.emit(
        ip,
        EVENT_SCANNER_MULTI,
        now,
        "haproxy-log",
        "",
        "",
        &format!("categories={n}"),
        a.scanning_was_all_refused(),
        None,
    )?;
    Ok(())
}

fn check_low_and_slow(
    sink: &mut Sink,
    ip: &str,
    a: &IpActivity,
    at: i64,
    now: i64,
) -> Result<(), String> {
    let n = a.recent_categories(at - LOW_AND_SLOW_WINDOW).len();
    if a.scanner_hits < LOW_AND_SLOW_MIN_HITS || n < LOW_AND_SLOW_MIN_CATEGORIES {
        return Ok(());
    }
    sink.emit(
        ip,
        EVENT_LOW_AND_SLOW,
        now,
        "haproxy-log",
        "",
        "",
        &format!("hits={} categories={n}", a.scanner_hits),
        a.scanning_was_all_refused(),
        None,
    )?;
    Ok(())
}

fn check_recurring(
    sink: &mut Sink,
    db: &SecurityDatabase,
    ip: &str,
    a: &mut IpActivity,
    now: i64,
) -> Result<(), String> {
    if now - a.recurring_checked < RECURRING_RECHECK {
        return Ok(());
    }
    a.recurring_checked = now;
    let earlier = db.last_signature(ip, now - RECURRING_WINDOW, now - RECURRING_GAP);
    if earlier == 0 {
        return Ok(());
    }
    let hours = (now - earlier) / 3600;
    sink.emit(
        ip,
        EVENT_RECURRING,
        now,
        "haproxy-log",
        "",
        "",
        &format!("back after {hours}h"),
        a.scanning_was_all_refused(),
        None,
    )?;
    Ok(())
}

fn write_ban_snapshot(target: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::ffi::{CStr, CString, OsStr};
    use std::io::{Error, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let pattern = target.with_file_name(".ban-snapshot-XXXXXX");
    let mut name = CString::new(pattern.as_os_str().as_bytes())?.into_bytes_with_nul();
    // mkostemp creates a unique temporary file with permissions 0600.
    let fd = unsafe { libc::mkostemp(name.as_mut_ptr().cast(), libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // The returned descriptor and the NUL-terminated name are owned here.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let path = std::path::Path::new(OsStr::from_bytes(
        unsafe { CStr::from_ptr(name.as_ptr().cast()) }.to_bytes(),
    ));
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        std::fs::rename(path, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn check_unknown_host(
    sink: &mut Sink,
    unknown_hosts: &mut UnknownHosts,
    trap_hosts: &BTreeSet<String>,
    sites: &HashSet<String>,
    ip: &str,
    a: &IpActivity,
    now: i64,
    request: &ParsedRequest,
) -> Result<(), String> {
    let host = normalize_host(&request.host);
    if host.is_empty() || sites.is_empty() || sites.contains(&host) {
        return Ok(());
    }
    let good = a.requests as i64
        - a.errors as i64
        - a.not_found as i64
        - a.gateway_denied as i64
        - a.bad_requests as i64;
    let client = a.requests >= 20 && good * 2 >= a.requests as i64;
    unknown_hosts.note(&host, ip, client, now);
    if trap_hosts.contains(&host) && !client {
        sink.emit(
            ip,
            EVENT_SCANNER_DECISIVE,
            now,
            "haproxy-log",
            "trap",
            "",
            &format!("trap name {host}"),
            false,
            Some(format!("{ip}|trap|{host}")),
        )?;
    }
    Ok(())
}

fn note_invalid_host(
    sink: &mut Sink,
    ip: &str,
    a: &mut IpActivity,
    at: i64,
    now: i64,
    request: &ParsedRequest,
    max_paths: usize,
) -> Result<(), String> {
    let distinct = a.note_invalid_host(
        &format!("{}|{}", request.host, request.path),
        at,
        max_paths,
        INVALID_HOST_WINDOW,
    );
    let Some(d) = distinct.filter(|d| *d >= INVALID_HOST_MIN) else {
        return Ok(());
    };
    let handled = request.denied_by_gateway() && !a.reached_backend;
    sink.emit(
        ip,
        EVENT_INVALID_HOST,
        now,
        "haproxy-log",
        "",
        "",
        &format!("distinct={d}"),
        handled,
        None,
    )?;
    Ok(())
}
