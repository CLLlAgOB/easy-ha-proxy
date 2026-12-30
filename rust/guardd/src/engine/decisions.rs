use super::*;

impl Engine {
    // -- reputation -----------------------------------------------------------------

    pub fn reputation(
        &self,
        ip: &str,
        now: i64,
        policy: Option<&ScoringPolicy>,
        scheduled: Option<&BTreeMap<String, i64>>,
    ) -> Result<Reputation, String> {
        self.reputation_judged(ip, now, now, policy, scheduled)
    }

    /// The time a ban decision scores an address at: the time of its newest
    /// finding when that was read late (a backlog), else now. A finding read
    /// twenty minutes late had decayed below the ban score before anyone
    /// judged it, so a one-probe attacker in a backlog was never banned.
    pub(super) fn judge_at(&self, ip: &str, now: i64) -> i64 {
        self.late_findings
            .get(ip)
            .copied()
            .filter(|t| *t < now && *t > now - self.sink.policy.window_seconds)
            .unwrap_or(now)
    }

    /// tbl_ban past 70% full: once full HAProxy drops the oldest entries,
    /// manual bans among them, and new bans no longer hold. Logged once per
    /// crossing; the fill is in the health answer.
    pub(super) fn note_ban_table_fill(&mut self, fill: Option<(i64, i64)>) {
        self.ban_table_fill = fill;
        let Some((used, size)) = fill else { return };
        if size <= 0 {
            return;
        }
        if used * 10 > size * 7 && !self.ban_table_warned {
            log_warn(&format!(
                "tbl_ban is {}% full ({used} of {size} entries); once full HAProxy drops the oldest bans",
                used * 100 / size
            ));
            self.ban_table_warned = true;
        } else if used * 10 < size * 6 {
            // Warned again only after it fell clearly below.
            self.ban_table_warned = false;
        }
    }

    /// A ban on `ip` is being placed or cleared by hand now (see
    /// touched_by_hand); marks older than the hold go.
    pub fn mark_touched_by_hand(&mut self, ip: &str) {
        let t = utc_now();
        self.touched_by_hand
            .retain(|_, at| (0..FORGET_HOLD_SECONDS * 3).contains(&(t - *at)));
        self.touched_by_hand.insert(ip.to_string(), t);
    }

    /// The reputation a ban decision goes by, and the time its late finding
    /// was scored at (for judged). An address with a late finding is scored
    /// both then, without what came after, and now: a backlog probe that had
    /// faded by now still bans, and a finding that arrived meanwhile is not
    /// lost while the late one waits (nor added at full weight to it).
    pub(super) fn reputation_for_decision(
        &self,
        ip: &str,
        now: i64,
        policy: Option<&ScoringPolicy>,
        scheduled: Option<&BTreeMap<String, i64>>,
    ) -> Result<(Reputation, i64), String> {
        let at = self.judge_at(ip, now);
        let live = self.reputation_judged(ip, now, now, policy, scheduled)?;
        if at >= now || live.would_ban {
            return Ok((live, at));
        }
        let late = self.reputation_judged(ip, now, at, policy, scheduled)?;
        Ok((if late.would_ban { late } else { live }, at))
    }

    /// A decision was made for `ip` scoring it at `at`: its late finding is
    /// done with, unless a newer one came in meanwhile.
    pub(super) fn judged(&mut self, ip: &str, at: i64) {
        if self.late_findings.get(ip) == Some(&at) {
            self.late_findings.remove(ip);
        }
    }

    /// The reputation with its findings scored at `score_at` (see judge_at);
    /// everything else -- exclusions, sign-ins, the schedule -- as of now.
    pub fn reputation_judged(
        &self,
        ip: &str,
        now: i64,
        score_at: i64,
        policy: Option<&ScoringPolicy>,
        scheduled: Option<&BTreeMap<String, i64>>,
    ) -> Result<Reputation, String> {
        let owned_policy;
        let policy = match policy {
            Some(p) => p,
            None => {
                owned_policy = self.scoring_policy();
                &owned_policy
            }
        };
        let owned_sched;
        let scheduled = match scheduled {
            Some(s) => s,
            None => {
                owned_sched = self.db.scheduled_bans()?;
                &owned_sched
            }
        };
        // Scored in the past (a late finding): only what had happened by
        // then, read up to that time, so a burst after it cannot push the
        // late finding out of the newest 500.
        let events = if score_at < now {
            self.db
                .events_until(ip, score_at - policy.window_seconds, score_at, 500)?
        } else {
            self.db
                .events_for(ip, score_at - policy.window_seconds, 500)?
        };
        let result = score_events(&events, score_at, policy);
        // An attack no ordinary visitor makes (a secrets or admin probe, an
        // injection, a spray of user names) that reaches the ban score on its
        // own: minor findings never add to it, and one that has faded does
        // not count.
        let attack_points: f64 = result
            .contributions
            .iter()
            .filter(|c| {
                matches!(
                    c.event_type.as_str(),
                    EVENT_SCANNER_DECISIVE | EVENT_QUERY_INJECTION | EVENT_CREDENTIAL_SPRAY
                )
            })
            .map(|c| c.points)
            .sum();
        let decisive = (crate::livebuf::py_round(attack_points) as i64) >= WOULD_BAN_SCORE;
        let verdict = self.sink.exclusions.verdict(ip);
        let facts = self.db.ip_facts(ip);
        let authenticated_at = facts
            .get("authenticated_at")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let mut rep = Reputation {
            ip: ip.to_string(),
            score: result.score,
            state: result.state,
            recommended_action: result.recommended_action,
            events_counted: result.events_counted,
            categories: result.categories,
            contributions: result.contributions,
            enforceable: enforceable(ip),
            excluded: verdict.excluded,
            exclusion_reason: verdict.reason.clone(),
            authenticated_at,
            first_seen: facts.get("first_seen").and_then(Value::as_i64).unwrap_or(0),
            last_seen: facts.get("last_seen").and_then(Value::as_i64).unwrap_or(0),
            event_count: events.len(),
            blockers: Vec::new(),
            would_ban: false,
            banned_until: scheduled.get(ip).copied().unwrap_or(0),
            likely_false_positive: false,
            decisive,
        };
        if verdict.excluded {
            rep.score = 0;
            rep.state = "NORMAL";
            rep.recommended_action = "none";
        }
        rep.blockers = self.ban_blockers(&rep, now, None);
        rep.would_ban = rep.score >= WOULD_BAN_SCORE && rep.blockers.is_empty();
        rep.likely_false_positive = authenticated_at != 0 && rep.score >= WATCH_SCORE;
        Ok(rep)
    }

    pub fn reputation_table(
        &self,
        now: i64,
        limit: i64,
        policy: Option<&ScoringPolicy>,
    ) -> Result<Vec<Reputation>, String> {
        let owned;
        let policy = match policy {
            Some(p) => p,
            None => {
                owned = self.scoring_policy();
                &owned
            }
        };
        let scheduled = self.db.scheduled_bans()?;
        let mut rows = Vec::new();
        for ip in self
            .db
            .active_addresses(now - policy.window_seconds, limit)?
        {
            rows.push(self.reputation(&ip, now, Some(policy), Some(&scheduled))?);
        }
        rows.sort_by_key(|r| std::cmp::Reverse(r.score));
        Ok(rows)
    }

    // -- enforcement ------------------------------------------------------------------

    pub(super) fn recover_enforcement_checks(&mut self) {
        let since = utc_now() - self.sink.policy.window_seconds;
        if let Ok(rows) = self.db.recent_findings(ENFORCEMENT_RECOVERY_EVENTS) {
            for (ip, ts, event_type, handled) in rows.into_iter().rev() {
                if ts >= since {
                    self.sink.queue_check(&ip, &event_type, handled);
                }
            }
        }
    }

    pub fn ban_blockers(&self, rep: &Reputation, now: i64, policy: Option<&str>) -> Vec<String> {
        let policy = policy.unwrap_or(self.sink.ban_policy);
        let mut blockers = Vec::new();
        if rep.excluded {
            blockers.push(format!("exempt ({})", rep.exclusion_reason));
        }
        // A sign-in from the address spares it minor findings (a busy office
        // NAT with one user signed in), not a decisive one: a secrets probe
        // or an injection from a neighbour behind the same NAT bans it like
        // any other. While someone is signed in it is exempt above, as in
        // HAProxy.
        if rep.authenticated_at != 0 && !rep.decisive {
            if policy != BAN_POLICY_U02 {
                blockers.push("has authenticated before".into());
            } else if rep.authenticated_at >= now - TRUST_AFTER_SIGN_IN_SECONDS {
                blockers.push("signed in within the last 7 days".into());
            }
        }
        if !rep.enforceable {
            blockers.push("IPv4-only ban path".into());
        }
        blockers
    }

    pub fn strike_retention(&self, level: i64) -> i64 {
        let ladder = &self.ban_durations;
        let index = (level - 1).max(0).min(ladder.len() as i64 - 1) as usize;
        ladder[index] * (level + STRIKE_RETENTION_BASE_MULTIPLIER)
    }

    /// How long after a ban at `level` ends a return still counts as the
    /// same offender: the step's retention, never less than a day, so a
    /// scanner coming back daily climbs the ladder.
    pub fn strike_memory(&self, level: i64) -> i64 {
        self.strike_retention(level).max(STRIKE_MEMORY_MIN_SECONDS)
    }

    /// How long a BAN_APPLIED event must be kept for the ladder: the
    /// longest step plus its memory after the ban ends.
    pub fn longest_strike_retention(&self) -> i64 {
        let ladder = &self.ban_durations;
        (1..=ladder.len() as i64)
            .map(|l| ladder[(l - 1) as usize] + self.strike_memory(l))
            .max()
            .unwrap_or(0)
    }

    /// The step the next ban starts from: how many bans in a row the
    /// address has had, each started within the previous one's memory
    /// after it ended, and the address back within the last one's memory.
    /// Silence is measured from the end of a ban, not from its start: from
    /// the start, a 7-day ban's return a day after it ended broke the chain
    /// (1 h memory), and the "still active" check read the finding being
    /// judged, so it always passed -- returners circled at 7 days and an
    /// address silent for a month got 7 days without the first-step page.
    pub fn strike_level(&self, ip: &str, now: i64) -> Result<i64, String> {
        let history: Vec<(i64, i64)> = self
            .db
            .ban_history(ip, 100)?
            .into_iter()
            .filter(|(ts, _)| *ts >= self.ban_durations_changed_at)
            .collect();
        if history.is_empty() {
            return Ok(0);
        }
        let ladder = &self.ban_durations;
        let mut level = 0i64;
        let mut ended = 0i64;
        for (ts, seconds) in history {
            if level != 0 && ts - ended > self.strike_memory(level) {
                level = 0;
            }
            level += 1;
            let given = if seconds > 0 {
                seconds
            } else {
                ladder[(level - 1).min(ladder.len() as i64 - 1) as usize]
            };
            ended = ended.max(ts + given);
        }
        // Still the same offender only if it never went quiet for longer than
        // the step's memory since the last ban ended: every gap from the end
        // of the ban through each finding to the one judged now. Only the
        // first gap was checked before, so one stray small finding after a
        // ban kept the chain alive for as long as events are kept. A ban
        // still running (a page being escalated) is never silence.
        let memory = self.strike_memory(level);
        // All of them, in SQL: reading the first few thousand left the gaps
        // after them unseen, so a scanner's burst kept its step for good.
        match self.db.finding_gaps_after(ip, ended)? {
            Some((largest_gap, newest)) => {
                if largest_gap > memory || now - newest.max(ended) > memory {
                    return Ok(0);
                }
            }
            None if now - ended > memory => return Ok(0),
            None => {}
        }
        Ok(level)
    }

    pub fn decision_reason(&self, rep: &Reputation) -> Value {
        let mut counted: Vec<&ScoreContribution> = rep
            .contributions
            .iter()
            .filter(|c| c.points > 0.0)
            .collect();
        counted.sort_by(|a, b| {
            b.points
                .partial_cmp(&a.points)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.ts.cmp(&a.ts))
        });
        let cats: Map<String, Value> = rep
            .categories
            .iter()
            .map(|(k, v)| (k.clone(), json!(round2(*v))))
            .collect();
        json!({
            "score": rep.score,
            "state": rep.state,
            "categories": cats,
            "evidence": counted.iter().take(DECISION_EVIDENCE_LISTED).map(|c| json!({
                "ts": c.ts,
                "event_type": c.event_type,
                "category": c.category,
                "points": round2(c.points),
                "site": c.site,
                "detail": c.detail.chars().take(DECISION_DETAIL_LENGTH).collect::<String>(),
            })).collect::<Vec<_>>(),
            "evidence_total": counted.len(),
        })
    }

    pub fn ban_duration(&self, ip: &str, now: i64) -> Result<i64, String> {
        let ladder = &self.ban_durations;
        let index = self.strike_level(ip, now)?.min(ladder.len() as i64 - 1) as usize;
        Ok(ladder[index])
    }

    pub fn set_ban_durations(&mut self, data: &Value) -> EResult<Vec<i64>> {
        let checked = validate_ban_durations(data).map_err(EngineError::Value)?;
        let now = utc_now();
        self.db.set_state(
            BAN_DURATIONS_KEY,
            &crate::secdb::python_json(&json!(checked)),
        )?;
        self.db
            .set_state(BAN_DURATIONS_CHANGED_KEY, &now.to_string())?;
        self.ban_durations = checked.clone();
        self.ban_durations_changed_at = now;
        log_warn(&format!(
            "Adaptive ban durations changed to {}",
            checked
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
        Ok(checked)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_row_decision(
        &self,
        row: &Reputation,
        now: i64,
        scheduled: &BTreeMap<String, i64>,
        codes: &BTreeMap<String, i64>,
        standing: &HashMap<String, i64>,
    ) -> EResult<Option<PreparedBan>> {
        let ip = row.ip.as_str();
        if row.score < WOULD_BAN_SCORE {
            return Ok(None);
        }
        let mut after_page = false;
        if scheduled.get(ip).copied().unwrap_or(0) > now {
            let escalate = codes.get(ip) == Some(&ADAPTIVE_PAGE_CODE)
                && standing.get(ip) == Some(&ADAPTIVE_PAGE_CODE)
                && self.db.signature_paths_since(ip, self.db.last_ban_ts(ip))
                    >= PAGE_ESCALATION_PATHS;
            if !escalate {
                return Ok(None);
            }
            after_page = true;
        }
        let standing_code = standing.get(ip).copied().unwrap_or(ADAPTIVE_BAN_CODE);
        if standing_code != ADAPTIVE_BAN_CODE && standing_code != ADAPTIVE_PAGE_CODE {
            return Ok(None);
        }
        if !self.ban_blockers(row, now, None).is_empty() {
            return Ok(None);
        }
        let last_ban = self.db.last_ban_ts(ip);
        let mut floor = last_ban;
        if !after_page {
            if let Some((code, until)) = self.db.last_applied_ban(ip) {
                if code == ADAPTIVE_PAGE_CODE {
                    floor = floor.max(until.min(now));
                }
            }
        }
        if last_ban != 0 && self.db.newest_finding_ts(ip) <= floor {
            return Ok(None);
        }
        let duration = self.ban_duration(ip, now)?;
        let level = self.strike_level(ip, now)?;
        let code = if self.first_step_page && level == 0 && !after_page {
            ADAPTIVE_PAGE_CODE
        } else {
            ADAPTIVE_BAN_CODE
        };
        let mut reason = self.decision_reason(row);
        if after_page {
            reason["after_page"] = json!(true);
        }
        let decision = self.db.record_decision(
            ip,
            now,
            "applied",
            "adaptive",
            "pending",
            Decision {
                code,
                until: now + duration,
                strike: level + 1,
                score: row.score,
                policy: self.sink.ban_policy,
                reason: Some(reason),
            },
        )?;
        let mut cats: Vec<&String> = row.categories.keys().collect();
        cats.sort();
        let categories = cats
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Some(PreparedBan {
            ip: ip.to_string(),
            now,
            duration,
            code,
            score: row.score,
            after_page,
            categories,
            decision,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_row_decision(
        &mut self,
        prep: PreparedBan,
        banned: bool,
        scheduled: &mut BTreeMap<String, i64>,
        codes: &mut BTreeMap<String, i64>,
        standing: &mut HashMap<String, i64>,
        applied: &mut Vec<String>,
    ) -> EResult<bool> {
        let ip = prep.ip.as_str();
        if !banned {
            self.db.settle_decision(prep.decision, "failed")?;
            self.sink.queue.mark(ip, true);
            return Ok(false);
        }
        self.db.commit_ban(
            prep.decision,
            ip,
            prep.now + prep.duration,
            prep.code,
            prep.now,
            &format!(
                "score={} seconds={} [{}]{}",
                prep.score,
                prep.duration,
                prep.categories,
                if prep.after_page {
                    " after the page"
                } else {
                    ""
                }
            ),
        )?;
        scheduled.insert(prep.ip.clone(), prep.now + prep.duration);
        codes.insert(prep.ip.clone(), prep.code);
        standing.insert(prep.ip.clone(), prep.code);
        self.sink.events_recorded += 1;
        applied.push(prep.ip.clone());
        log_warn(&format!(
            "Adaptive ban applied to {ip} for {}s (score {}){}",
            prep.duration,
            prep.score,
            if prep.code == ADAPTIVE_PAGE_CODE {
                " -- a page first"
            } else if prep.after_page {
                " -- went on after the page"
            } else {
                ""
            }
        ));
        self.queue_alert(
            "security.hostile_ip",
            ip,
            None,
            format!("Adaptive protection banned {ip} for {}s", prep.duration),
            format!(
                "score {} over {}; the ban lifts automatically when it expires",
                prep.score,
                if prep.categories.is_empty() {
                    "no category".to_string()
                } else {
                    prep.categories
                }
            ),
        );
        Ok(true)
    }

    pub(super) fn check_burst(&mut self, banned: usize, now: i64) {
        for _ in 0..banned {
            self.burst_bans.push_back(now);
        }
        while self
            .burst_bans
            .front()
            .is_some_and(|t| *t <= now - BURST_WINDOW_SECONDS)
        {
            self.burst_bans.pop_front();
        }
        let count = self.burst_bans.len();
        if count < BURST_MIN_BANS {
            return;
        }
        if self
            .burst_reported
            .is_some_and(|r| now - r < BURST_REPORT_GAP_SECONDS)
        {
            return;
        }
        self.burst_reported = Some(now);
        self.queue_alert(
            "security.burst",
            "gateway",
            None,
            format!(
                "{count} addresses banned in the last {} minutes",
                BURST_WINDOW_SECONDS / 60
            ),
            "Either a campaign is under way or a rule has started to match ordinary clients; the adaptive protection page shows who and why.".into(),
        );
    }

    pub fn report_failing(&mut self) {
        let failing = self.consecutive_failures >= ENGINE_FAILING_AFTER;
        if !failing && !self.failing_reported {
            return;
        }
        // A clear only after a cycle that succeeded; the start-up clear
        // (failing_reported starts true) also waits until a blind log
        // could have been told, or it would clear what comes back minutes
        // later on every restart.
        if self.startup_clear && self.started_at == 0 {
            // Counted from the first cycle, as the blind-log check is.
            self.started_at = self.last_cycle_ts.unwrap_or_else(utc_now);
        }
        let quiet_enough = LOG_BLIND_SECONDS + 2 * self.config.poll_interval_seconds.max(1);
        if !failing
            && (self.consecutive_failures > 0
                || (self.startup_clear && utc_now() < self.started_at + quiet_enough))
        {
            return;
        }
        self.startup_clear = false;
        self.failing_reported = failing;
        if self.alerts.is_none() {
            return;
        }
        if failing {
            let err: String = self
                .last_error
                .clone()
                .unwrap_or_else(|| "unknown error".into())
                .chars()
                .take(200)
                .collect();
            self.queue_alert(
                ENGINE_FAILING_RULE,
                "guardd",
                Some(true),
                format!("Adaptive protection keeps failing: {err}"),
                "The summary names what fails. Bans that run out are still lifted; a failing database keeps new findings and bans from being recorded (a full disk is the usual cause; a damaged file is replaced when guardd is restarted), a log read late or not at all keeps detection behind. The service journal of easy-ha-proxy-guardd has the details.".into(),
            );
        } else {
            self.queue_alert(
                ENGINE_FAILING_RULE,
                "guardd",
                Some(false),
                "Adaptive protection works again".into(),
                String::new(),
            );
        }
    }

    pub fn quality(&mut self, days: i64, now: Option<i64>) -> Result<Value, String> {
        let days = days.clamp(1, QUALITY_MAX_DAYS);
        let now = now.unwrap_or_else(utc_now);
        if let Some(report) = self.quality_cached(days, now) {
            return Ok(report);
        }
        let report = self.db.quality(now - days * 86400, now)?;
        Ok(self.quality_finish(days, now, report))
    }

    /// A report made in the last QUALITY_CACHE_SECONDS for these days.
    pub fn quality_cached(&self, days: i64, now: i64) -> Option<Value> {
        self.quality_cache
            .get(&days)
            .filter(|(at, _)| now - at < QUALITY_CACHE_SECONDS)
            .map(|(_, report)| report.clone())
    }

    /// The database's part of the report completed with what the engine
    /// holds, and cached. The database part runs without the engine lock
    /// (the API does so): it scans the findings of up to 30 days.
    pub fn quality_finish(&mut self, days: i64, now: i64, mut report: Value) -> Value {
        report["days"] = json!(days);
        report["mode"] = json!(self.enforcer.mode);
        let dismissed: HashSet<String> = dismissed_candidates(&self.db).into_iter().collect();
        let sigs = self.sig();
        report["signature_candidates"] =
            json!(self.candidates.suggestions(&dismissed, 100, &sigs).len());
        let names = self
            .unknown_hosts
            .listing(50)
            .into_iter()
            .filter(|row| {
                row["clients"].as_i64().unwrap_or(0) == 0
                    && row["addresses"].as_i64().unwrap_or(0) >= QUALITY_NETWORK_MIN
                    && !self.trap_hosts.contains(row["host"].as_str().unwrap_or(""))
            })
            .count();
        report["trap_candidates"] = json!(names);
        report["trap_names"] = json!(self.trap_hosts.len());
        let shield = self.shield_state();
        report["path_shield"] = json!({
            "enabled": shield.get("enabled").cloned().unwrap_or(Value::Null),
            "active": shield.get("active").cloned().unwrap_or(Value::Null),
            "segments": shield.get("segments").cloned().unwrap_or(Value::Null),
            "paths": shield.get("paths").cloned().unwrap_or(Value::Null),
        });
        self.quality_cache.insert(days, (now, report.clone()));
        report
    }

    pub fn weekly_summary_text(&self, report: &Value) -> (String, String) {
        let bans = report["bans"].as_i64().unwrap_or(0);
        let days = report["days"].as_i64().unwrap_or(7);
        let summary = if bans != 0 {
            format!(
                "Adaptive protection banned {} addresses in {days} days",
                report["banned_addresses"]
            )
        } else {
            format!("Adaptive protection banned nobody in {days} days")
        };
        let per_day = &report["bans_per_day"];
        let mut lines = vec![
            format!("Mode: {}.", report["mode"].as_str().unwrap_or("")),
            if per_day.is_null() {
                format!("Bans: {bans}.")
            } else {
                format!("Bans: {bans} ({per_day} a day).")
            },
            format!(
                "Decided within {QUALITY_AT_ONCE_SECONDS} s of the first finding: {} of {bans}.",
                report["decided_at_once"]
            ),
            format!(
                "Came back after a ban ended: {} of {}.",
                report["came_back_after_a_ban"], report["first_bans_ended"]
            ),
            format!(
                "Bans lifted by an operator: {}.",
                report["lifted_by_operator"]
            ),
            format!(
                "Probers that were never banned: {}.",
                report["probers_never_banned"]
            ),
        ];
        if let Some(nets) = report["networks"].as_array().filter(|n| !n.is_empty()) {
            lines.push(format!(
                "Networks with several banned addresses: {}.",
                nets.iter()
                    .map(|r| format!(
                        "{} ({})",
                        r["network"].as_str().unwrap_or(""),
                        r["addresses"]
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let mut waiting = Vec::new();
        let sc = report["signature_candidates"].as_i64().unwrap_or(0);
        if sc != 0 {
            waiting.push(format!("{sc} signature candidates"));
        }
        let tc = report["trap_candidates"].as_i64().unwrap_or(0);
        if tc != 0 {
            waiting.push(format!("{tc} host names that look like traps"));
        }
        if !waiting.is_empty() {
            lines.push(format!(
                "Waiting for your decision on the Detection rules page: {}.",
                waiting.join(" and ")
            ));
        }
        (summary, lines.join("\n"))
    }

    pub fn weekly_summary_tick(&mut self, now: Option<i64>) -> bool {
        if self.alerts.is_none() {
            return false;
        }
        let now = now.unwrap_or_else(utc_now);
        let local = crate::localtime::local(now);
        if local.weekday != WEEKLY_SUMMARY_WEEKDAY || local.hour < WEEKLY_SUMMARY_HOUR {
            return false;
        }
        let week = crate::localtime::iso_week(&local);
        if self.db.get_state(WEEKLY_SUMMARY_KEY, "") == week || self.enforcer.mode == MODE_OFF {
            return false;
        }
        let Ok(report) = self.quality(7, Some(now)) else {
            return false;
        };
        let (summary, detail) = self.weekly_summary_text(&report);
        self.queue_alert(WEEKLY_SUMMARY_RULE, &week, None, summary, detail);
        self.db.set_state(WEEKLY_SUMMARY_KEY, &week).is_ok()
    }

    pub fn first_step_state(&self) -> Value {
        let codes = self.db.scheduled_ban_codes().unwrap_or_default();
        json!({
            "enabled": self.first_step_page,
            "showing_page": codes.values().filter(|c| **c == ADAPTIVE_PAGE_CODE).count(),
        })
    }

    pub fn shield_state(&self) -> Value {
        let mut v = self.shield.status.clone();
        v["enabled"] = json!(self.shield_enabled);
        v["mode"] = json!(self.enforcer.mode);
        v
    }

    pub fn parse_ban_detail(detail: &str) -> (Option<i64>, Vec<String>) {
        static SCORE: OnceLock<Regex> = OnceLock::new();
        static CATS: OnceLock<Regex> = OnceLock::new();
        if detail.is_empty() {
            return (None, Vec::new());
        }
        let score = SCORE
            .get_or_init(|| Regex::new(r"score=(\d+)").expect("regex"))
            .captures(detail)
            .and_then(|c| c[1].parse().ok());
        let cats = CATS
            .get_or_init(|| Regex::new(r"\[([^\]]*)\]").expect("regex"))
            .captures(detail)
            .map(|c| {
                c[1].split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        (score, cats)
    }

    pub fn current_bans(&self, now: Option<i64>) -> Result<Vec<Value>, String> {
        let now = now.unwrap_or_else(utc_now);
        let scheduled = self.db.scheduled_bans()?;
        let mut rows: Vec<(i64, Value)> = Vec::new();
        for (ip, until) in &scheduled {
            let remaining = until - now;
            if remaining <= 0 {
                continue;
            }
            let decision = self.db.adaptive_ban_detail(0, ip, 0, *until)?;
            let last_ban = decision
                .as_ref()
                .and_then(|d| d["ts"].as_i64())
                .unwrap_or_else(|| self.db.last_ban_ts(ip));
            let (rec_score, rec_cats) = Self::parse_ban_detail(&self.db.last_ban_detail(ip));
            let reason = decision
                .as_ref()
                .map(|d| d["reason"].clone())
                .unwrap_or_else(|| json!({}));
            let standing = self.reputation(ip, now, None, Some(&scheduled))?;
            let score = match &decision {
                Some(d) => d["score"].clone(),
                None => json!(rec_score.unwrap_or(standing.score)),
            };
            let summary_cats = decision_summary(&reason)
                .get("categories")
                .cloned()
                .filter(|c| c.as_array().is_some_and(|a| !a.is_empty()));
            let categories = summary_cats.unwrap_or_else(|| {
                if !rec_cats.is_empty() {
                    json!(rec_cats)
                } else {
                    let mut c: Vec<&String> = standing.categories.keys().collect();
                    c.sort();
                    json!(c)
                }
            });
            rows.push((
                remaining,
                json!({
                    "ip": ip,
                    "id": decision.as_ref().map(|d| d["id"].clone()).unwrap_or(Value::Null),
                    "until": until,
                    "seconds_left": remaining,
                    "banned_at": last_ban,
                    "strikes": decision.as_ref().map(|d| d["strike"].clone()).unwrap_or(Value::Null),
                    "score": score,
                    "state": standing.state,
                    "categories": categories,
                    "likely_false_positive": standing.likely_false_positive,
                }),
            ));
        }
        rows.sort_by_key(|r| r.0);
        Ok(rows.into_iter().map(|r| r.1).collect())
    }

    pub fn shadow_review(
        &self,
        now: Option<i64>,
        limit: i64,
        policy: Option<&ScoringPolicy>,
        signatures: Value,
    ) -> Result<Value, String> {
        let now = now.unwrap_or_else(utc_now);
        let owned;
        let policy = match policy {
            Some(p) => p,
            None => {
                owned = self.scoring_policy();
                &owned
            }
        };
        let rows = self.reputation_table(now, limit, Some(policy))?;
        let mut by_state: BTreeMap<&str, i64> = BTreeMap::new();
        for r in &rows {
            *by_state.entry(r.state).or_insert(0) += 1;
        }
        let weights: Map<String, Value> = policy
            .weights
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        Ok(json!({
            "mode": self.enforcer.mode,
            "configured_mode": self.config.mode,
            "mode_overridden": self.enforcer.mode != self.config.mode,
            "supported_modes": SUPPORTED_MODES,
            "enforcement_possible": self.enforcer.allowed(),
            "ban_durations_seconds": self.ban_durations,
            "policy": {
                "weights": weights,
                "category_cap": policy.category_cap,
                "window_seconds": policy.window_seconds,
                "decay_seconds": policy.decay_seconds,
                "bands": DEFAULT_THRESHOLDS.iter().map(|(t, n)| json!({"from": t, "state": n, "bans": *t >= WOULD_BAN_SCORE})).collect::<Vec<_>>(),
                "would_ban_score": WOULD_BAN_SCORE,
            },
            "signatures": signatures,
            "bans": self.current_bans(Some(now))?,
            "summary": {
                "scored": rows.len(),
                "would_ban": rows.iter().filter(|r| r.would_ban).count(),
                "likely_false_positive": rows.iter().filter(|r| r.likely_false_positive).count(),
                "unenforceable": rows.iter().filter(|r| !r.enforceable && r.score > 0).count(),
                "excluded": rows.iter().filter(|r| r.excluded).count(),
                "banned_now": rows.iter().filter(|r| r.banned_until != 0).count(),
                "blocked_from_ban": rows.iter().filter(|r| r.score >= WOULD_BAN_SCORE && !r.blockers.is_empty()).count(),
                "by_state": by_state,
            },
            "addresses": rows.iter().map(|r| r.to_json(false)).collect::<Vec<_>>(),
        }))
    }

    pub fn health(&self) -> Result<Value, String> {
        let now = utc_now();
        let stale_after = 60i64.max(self.config.poll_interval_seconds * 6);
        let (protected, probation) = self.memory.segment_counts();
        let q = self.sink.queue.status();
        let live_health = self.live.as_ref().map(|l| {
            let s = lock(l).status();
            json!({
                "records": s["records"], "bytes": s["bytes"], "budget_mib": self.live_budget["budget_mib"],
                "max_bytes": s["max_bytes"], "max_records": s["max_records"], "max_seconds": s["max_seconds"],
            })
        });
        let manual = self.db.manual_bans().map(|m| m.len()).unwrap_or(0);
        Ok(json!({
            "mode": self.enforcer.mode,
            "configured_mode": self.config.mode,
            "mode_overridden": self.enforcer.mode != self.config.mode,
            "enforcement_possible": self.enforcer.allowed(),
            "enforcement_refusals": self.enforcer.refused,
            "bans_applied": self.enforcer.applied,
            "bans_lifted": self.enforcer.lifted,
            "bans_active": self.db.scheduled_bans()?.len(),
            "running": self.running.load(Ordering::SeqCst),
            "degraded": self.last_poll_ts.is_none_or(|t| now - t > stale_after),
            "last_poll_ts": self.last_poll_ts,
            "last_cycle_ts": self.last_cycle_ts,
            "polls_total": self.polls_total,
            "consecutive_failures": self.consecutive_failures,
            "startup_clear_pending": self.startup_clear,
            "last_error": self.last_error,
            "log": {
                "path": self.config.log_file,
                "lines_read": self.lines_read,
                "lines_parsed": self.lines_parsed,
                "lines_unparsed": self.lines_unparsed,
                "lag_bytes": self.cursor.lag_bytes,
                "lag_seconds": self.lag_seconds(now),
                "replay_skipped": self.replay_skipped,
                "rotations": self.cursor.rotations,
                "last_error": self.cursor.last_error,
            },
            "memory": {
                "tracked_ips": protected + probation,
                "protected_ips": protected,
                "probation_ips": probation,
                "max_tracked_ips": self.memory.max_ips,
                "max_paths_per_ip": self.memory.max_paths,
                "evictions": self.memory.evictions,
            },
            "subnet_correlation": serde_json::to_value(self.sink.subnets.summary(now)).unwrap_or(Value::Null),
            "exclusions": {
                "networks": self.sink.exclusions.network_count(),
                "authenticated": self.sink.exclusions.authenticated_count(),
                "observations_skipped": self.excluded_observations,
            },
            "events_recorded": self.sink.events_recorded,
            "enforcement_checks": {
                "urgent": q.urgent,
                "ordinary": q.ordinary,
                "limit": q.limit,
                "overflows": q.overflows,
                "checked_last_cycle": self.enforcement_checked,
                "fast_enforcements": self.fast_enforcements,
                "batch_limit": ENFORCEMENT_BATCH,
                "sweep_after": [self.enforcement_scan_after.0, self.enforcement_scan_after.1],
                "sweep_before": self.enforcement_scan_before,
            },
            "rate_warnings": self.trusted_rates.summary(),
            "hard_floor": self.hard_floor.summary(),
            "path_shield": self.shield_state(),
            "first_step_page": self.first_step_state(),
            "ban_policy": {
                "current": self.sink.ban_policy,
                "switch": self.ban_policy_state(),
                "legacy_bans": self.legacy_bans,
                "legacy_lifted": self.legacy_lifted,
            },
            "manual_bans": {"remembered": manual, "restored": self.manual_restored},
            "live_buffer": live_health,
            "unreadable_tables": self.unreadable_tables,
            "ban_table": self.ban_table_fill.map(|(used, size)| json!({"used": used, "size": size})),
        }))
    }
}
