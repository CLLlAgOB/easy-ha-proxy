use super::*;

impl Engine {
    // -- the live buffer after a restart ---------------------------------------

    pub fn refill_live(&mut self, now: f64) -> usize {
        let Some(live) = self.live.clone() else {
            return 0;
        };
        let Some((inode, size)) = stat_inode_size(&self.config.log_file) else {
            return 0;
        };
        let end = if self.cursor.inode == 0 {
            size
        } else if self.cursor.inode == inode {
            self.cursor.offset.min(size)
        } else {
            return 0;
        };
        let start = end.saturating_sub(LIVE_REFILL_BYTES);
        if end <= start {
            return 0;
        }
        let horizon = now - lock(&live).max_seconds as f64;
        let Ok((records, reached_back, boundary)) = self.read_back(start, end, horizon) else {
            return 0;
        };
        let n = records.len();
        if let Some(first) = records.first().map(|r| r.ts) {
            lock(&live).refill(records, if reached_back { horizon } else { first });
        }
        if !reached_back && boundary > 0 {
            self.refill_resume = Some((inode, boundary, horizon));
        }
        n
    }

    pub(super) fn read_back_file(
        log_file: &str,
        sigs: &SignatureEngine,
        start: u64,
        end: u64,
        horizon: f64,
    ) -> std::io::Result<(Vec<LiveRecord>, bool, u64)> {
        let mut f = File::open(log_file)?;
        f.seek(SeekFrom::Start(start))?;
        let mut data = vec![0u8; (end - start) as usize];
        let n = f.read(&mut data)?;
        data.truncate(n);
        let mut boundary = start;
        let mut slice: &[u8] = &data;
        if start > 0 {
            let cut = memchr::memchr(b'\n', slice)
                .map(|p| p + 1)
                .unwrap_or(slice.len());
            slice = &slice[cut..];
            boundary = start + cut as u64;
        }
        let mut records = Vec::new();
        let mut reached_back = start == 0;
        for raw in slice.split(|&b| b == b'\n') {
            if raw.is_empty() {
                continue;
            }
            let bounded = &raw[..raw.len().min(crate::signatures::MAX_LOG_LINE_BYTES)];
            let line = String::from_utf8_lossy(bounded);
            let Some(ts) = line_epoch(&line) else {
                continue;
            };
            if ts < horizon {
                reached_back = true;
                continue;
            }
            if let Some(req) = parse_access_line(&line, sigs) {
                records.push(LiveRecord::from_parsed(&req, ts));
            }
        }
        Ok((records, reached_back, boundary))
    }

    fn read_back(
        &self,
        start: u64,
        end: u64,
        horizon: f64,
    ) -> std::io::Result<(Vec<LiveRecord>, bool, u64)> {
        let sigs = self.sig();
        Self::read_back_file(&self.config.log_file, &sigs, start, end, horizon)
    }

    pub(super) fn live_full(&self) -> bool {
        let Some(live) = &self.live else { return true };
        let b = lock(live);
        if b.max_bytes != 0 {
            b.bytes() as f64 >= b.max_bytes as f64 * LIVE_REFILL_FULL
        } else {
            b.len() as f64 >= b.max_records as f64 * LIVE_REFILL_FULL
        }
    }

    /// One piece of the background read-back; Some(wait) while more remains.
    pub fn continue_refill_step(&mut self) -> Option<Duration> {
        let (inode, boundary, horizon) = self.refill_resume.take()?;
        let live = self.live.clone()?;
        if boundary == 0 || self.live_full() {
            return None;
        }
        if stat_inode_size(&self.config.log_file).map(|(i, _)| i) != Some(inode) {
            return None;
        }
        let started = Instant::now();
        let start = boundary.saturating_sub(LIVE_REFILL_CHUNK_BYTES);
        let Ok((records, reached_back, first)) = self.read_back(start, boundary, horizon) else {
            return None;
        };
        if let Some(first_ts) = records.first().map(|r| r.ts) {
            lock(&live).refill(records, if reached_back { horizon } else { first_ts });
        }
        if reached_back {
            return None;
        }
        let next = if first < boundary { first } else { start };
        self.refill_resume = Some((inode, next, horizon));
        Some(started.elapsed().max(Duration::from_millis(50)))
    }

    // -- the live buffer's memory -------------------------------------------------

    pub(super) fn load_live_budget(&self) -> Value {
        let stored: Value = serde_json::from_str(&self.db.get_state(LIVE_BUDGET_STATE_KEY, ""))
            .unwrap_or(json!({}));
        let mut budget = clamp_int(stored.get("budget_mib"), 0, 0, LIVE_BUDGET_MAX_MIB);
        let revision = clamp_int(stored.get("revision"), 0, 0, 1 << 31);
        let changed_at = clamp_int(stored.get("changed_at"), 0, 0, 1 << 33);
        if 0 < budget && budget < LIVE_BUDGET_MIN_MIB {
            budget = LIVE_BUDGET_MIN_MIB;
        }
        json!({"budget_mib": budget, "revision": revision, "changed_at": changed_at})
    }

    pub(super) fn apply_live_budget_at_start(&mut self) {
        let wanted = self.live_budget["budget_mib"].as_i64().unwrap_or(0);
        let Some(live) = &self.live else { return };
        if wanted == 0 {
            return;
        }
        let (ceiling, _) = live_budget_ceiling(0, false);
        let applied = LIVE_BUDGET_MIN_MIB.max(wanted.min(ceiling));
        if applied < wanted {
            log_warn(&format!(
                "Live buffer: {wanted} MiB chosen, {applied} MiB fit the service's memory limit"
            ));
        }
        lock(live).set_budget(applied * MIB);
    }

    pub fn live_memory(&self) -> EResult<Value> {
        let live = self
            .live
            .as_ref()
            .ok_or_else(|| EngineError::Lookup("the live buffer is off".into()))?;
        let b = lock(live);
        let status = b.status();
        let (ceiling, reason) = live_budget_ceiling(b.bytes(), true);
        Ok(json!({
            "budget_mib": self.live_budget["budget_mib"],
            "applied_mib": b.max_bytes / MIB,
            "revision": self.live_budget["revision"],
            "changed_at": self.live_budget["changed_at"],
            "default": {"records": b.default_records, "seconds": b.default_seconds},
            "limits": {
                "min_mib": LIVE_BUDGET_MIN_MIB,
                "max_mib": ceiling,
                "cap_mib": LIVE_BUDGET_MAX_MIB,
                "step_mib": LIVE_BUDGET_STEP_MIB,
                "limited_by": reason,
                "max_seconds": LIVE_BUDGET_MAX_SECONDS,
                "refill_bytes": LIVE_REFILL_BYTES,
            },
            "buffer": status,
            "process": {
                "rss_bytes": process_rss_bytes(),
                "service_limit_bytes": service_memory_limit(),
                "host_available_bytes": host_memory_available(),
            },
        }))
    }

    pub fn set_live_memory(
        &mut self,
        budget_mib: Option<&Value>,
        revision: Option<&Value>,
    ) -> EResult<Value> {
        let live = self
            .live
            .clone()
            .ok_or_else(|| EngineError::Lookup("the live buffer is off".into()))?;
        let wanted = match budget_mib {
            Some(Value::Number(n)) if n.is_i64() || n.is_u64() => n.as_i64().unwrap_or(-1),
            Some(Value::String(s)) => s.trim().parse::<i64>().map_err(|_| {
                EngineError::Value("budget_mib and revision must be whole numbers".into())
            })?,
            _ => {
                return Err(EngineError::Value(
                    "budget_mib must be a whole number of MiB".into(),
                ))
            }
        };
        let seen = match revision {
            Some(Value::Number(n)) => n.as_i64().ok_or_else(|| {
                EngineError::Value("budget_mib and revision must be whole numbers".into())
            })?,
            Some(Value::String(s)) => s.trim().parse::<i64>().map_err(|_| {
                EngineError::Value("budget_mib and revision must be whole numbers".into())
            })?,
            _ => {
                return Err(EngineError::Value(
                    "budget_mib and revision must be whole numbers".into(),
                ))
            }
        };
        if wanted != 0 && !(LIVE_BUDGET_MIN_MIB..=LIVE_BUDGET_MAX_MIB).contains(&wanted) {
            return Err(EngineError::Value(format!(
                "budget_mib must be 0 or from {LIVE_BUDGET_MIN_MIB} to {LIVE_BUDGET_MAX_MIB}"
            )));
        }
        if seen != self.live_budget["revision"].as_i64().unwrap_or(0) {
            return Err(EngineError::Conflict(
                "changed by someone else in the meantime".into(),
            ));
        }
        let dropped = {
            let mut b = lock(&live);
            if wanted != 0 {
                let (ceiling, reason) = live_budget_ceiling(b.bytes(), true);
                if wanted > ceiling && wanted > b.max_bytes / MIB {
                    return Err(EngineError::Value(format!(
                        "at most {ceiling} MiB can be given now ({reason})"
                    )));
                }
            }
            let state =
                json!({"budget_mib": wanted, "revision": seen + 1, "changed_at": utc_now()});
            self.db
                .set_state(LIVE_BUDGET_STATE_KEY, &crate::secdb::python_json(&state))?;
            self.live_budget = state;
            b.set_budget(wanted * MIB)
        };
        log_warn(&format!(
            "Live buffer: {} from the web interface; {dropped} older requests dropped",
            if wanted != 0 {
                format!("{wanted} MiB")
            } else {
                "back to its configured profile".into()
            }
        ));
        let mut out = self.live_memory()?;
        out["dropped"] = json!(dropped);
        Ok(out)
    }
}
