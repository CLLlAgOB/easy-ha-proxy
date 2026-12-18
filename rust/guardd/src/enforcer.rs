//! HAProxy stick-table ban enforcer and bounded two-tier enforcement queue.

use crate::haconfig::TcpBanCheck;
use crate::runtime::{read_table, runtime_command, GuardConfig, RuntimeError, MODE_ENFORCE};
use crate::scoring::enforceable;
use hashlink::LinkedHashMap;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const ADAPTIVE_BAN_CODE: i64 = 40;
pub const ADAPTIVE_PAGE_CODE: i64 = 41;
pub const MANUAL_BAN_CODE: i64 = 50;

#[inline]
pub fn is_adaptive_code(code: i64) -> bool {
    code == ADAPTIVE_BAN_CODE || code == ADAPTIVE_PAGE_CODE
}

/// Isolated ban path preserving the monitor-mode guarantee: applying a ban is
/// refused unless `mode == "enforce"`, whereas lifting is always permitted.
#[derive(Debug, Clone)]
pub struct Enforcer {
    pub haproxy_socket: String,
    pub mode: String,
    pub refused: u64,
    pub applied: u64,
    pub failed: u64,
    pub lifted: u64,
}

type BanRows = HashMap<String, HashMap<String, String>>;

impl Enforcer {
    pub fn new(config: &GuardConfig, mode_override: Option<&str>) -> Self {
        let mode = mode_override
            .filter(|m| !m.is_empty())
            .unwrap_or(&config.mode)
            .to_string();
        Self {
            haproxy_socket: config.haproxy_socket.clone(),
            mode,
            refused: 0,
            applied: 0,
            failed: 0,
            lifted: 0,
        }
    }

    #[inline]
    pub fn allowed(&self) -> bool {
        self.mode == MODE_ENFORCE
    }

    pub fn set_mode(&mut self, mode: &str) -> Result<(), String> {
        if mode != "monitor" && mode != MODE_ENFORCE {
            return Err(format!("unsupported mode: {mode}"));
        }
        self.mode = mode.to_string();
        Ok(())
    }

    /// Place an adaptive ban (`gpc0=1`, `gpt0=<code>`) into HAProxy `tbl_ban`.
    pub fn ban(&mut self, ip: &str, code: i64) -> Result<bool, RuntimeError> {
        if !self.allowed() {
            self.refused += 1;
            return Ok(false);
        }
        if !enforceable(ip) {
            return Ok(false);
        }
        let cmd = format!("set table tbl_ban key {ip} data.gpc0 1 data.gpt0 {code}");
        let answer = runtime_command(&self.haproxy_socket, &cmd)?;
        if !answer.trim().is_empty() {
            self.failed += 1;
            return Ok(false);
        }
        self.applied += 1;
        Ok(true)
    }

    /// Put a ban entry back into `tbl_ban` regardless of active mode.
    pub fn restore(&self, ip: &str, code: i64) -> Result<bool, RuntimeError> {
        if !enforceable(ip) {
            return Ok(false);
        }
        let cmd = format!("set table tbl_ban key {ip} data.gpc0 1 data.gpt0 {code}");
        let answer = runtime_command(&self.haproxy_socket, &cmd)?;
        Ok(answer.trim().is_empty())
    }

    /// Read all active bans (`gpc0 > 0`) in `tbl_ban` mapped to their `gpt0` reason code.
    /// The bans in tbl_ban: rows with gpc0 > 0, filtered by HAProxy (a ban
    /// lifted stays in the table for its week; the full table could grow
    /// past the answer limit while the bans that hold were few).
    fn ban_rows(&self) -> Result<BanRows, RuntimeError> {
        read_table(&self.haproxy_socket, "tbl_ban", "data.gpc0 gt 0")
    }

    pub fn active_bans(&self) -> Result<HashMap<String, i64>, RuntimeError> {
        Ok(self
            .active_bans_with_expiry()?
            .into_iter()
            .map(|(ip, (code, _))| (ip, code))
            .collect())
    }

    /// Active bans with their code and the seconds HAProxy keeps the entry
    /// (`exp`, milliseconds in the table; -1 when the row does not say).
    /// An entry lives for the table's expire (168 h) from its last write, so
    /// a 30- or 90-day ban has to be written again before that runs out.
    pub fn active_bans_with_expiry(&self) -> Result<HashMap<String, (i64, i64)>, RuntimeError> {
        let rows = self.ban_rows()?;
        let mut out = HashMap::new();
        for (ip, fields) in rows {
            let int = |name: &str| fields.get(name).and_then(|v| v.parse::<i64>().ok());
            if int("gpc0").unwrap_or(0) > 0 {
                let expires_in = int("exp").map(|ms| ms / 1000).unwrap_or(-1);
                out.insert(ip, (int("gpt0").unwrap_or(0), expires_in));
            }
        }
        Ok(out)
    }

    /// Read only entries owned by guardd (`gpt0 in {40, 41}` and `gpc0 > 0`).
    pub fn adaptive_bans(&self) -> Result<HashMap<String, HashMap<String, String>>, RuntimeError> {
        let rows = self.ban_rows()?;
        let mut out = HashMap::new();
        for (ip, fields) in rows {
            let gpc0 = fields
                .get("gpc0")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let gpt0 = fields
                .get("gpt0")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            if gpc0 > 0 && is_adaptive_code(gpt0) {
                out.insert(ip, fields);
            }
        }
        Ok(out)
    }

    /// Lift an adaptive ban after re-reading `tbl_ban` to ensure we never clear
    /// a manual or legacy HAProxy ban.
    pub fn lift(&mut self, ip: &str) -> Result<bool, RuntimeError> {
        Ok(self.lift_with_code(ip)?.is_some())
    }

    pub(crate) fn lift_with_code(&mut self, ip: &str) -> Result<Option<i64>, RuntimeError> {
        if !enforceable(ip) {
            return Ok(None);
        }
        let rows = read_table(&self.haproxy_socket, "tbl_ban", &format!("key {ip}"))?;
        let Some(fields) = rows.get(ip) else {
            return Ok(None);
        };
        let code = field_i64(fields, "gpt0");
        if field_i64(fields, "gpc0") <= 0 || !is_adaptive_code(code) {
            return Ok(None);
        }
        self.clear_entry(ip)?;
        self.lifted += 1;
        Ok(Some(code))
    }

    /// Clear an entry only while it still carries `code`.
    pub fn lift_code(&mut self, ip: &str, code: i64) -> Result<bool, RuntimeError> {
        if !enforceable(ip) {
            return Ok(false);
        }
        let rows = read_table(&self.haproxy_socket, "tbl_ban", &format!("key {ip}"))?;
        let Some(fields) = rows.get(ip) else {
            return Ok(false);
        };
        let gpt0 = fields
            .get("gpt0")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        if gpt0 != code {
            return Ok(false);
        }
        self.clear_entry(ip)?;
        Ok(true)
    }

    /// Close the established sessions of newly banned addresses (`targets`:
    /// address -> ban code) on the TCP proxies that check bans. HAProxy
    /// refuses their new connections there, but a session opened before the
    /// ban -- a remote desktop, a shell -- lived on until it closed. What a
    /// frontend's rule lets through (a first-step page, a signed-in address)
    /// is left alone. One `show sess` for all of them; how many were closed.
    pub fn cut_sessions(
        &self,
        targets: &HashMap<String, i64>,
        frontends: &BTreeMap<String, TcpBanCheck>,
    ) -> usize {
        if targets.is_empty() || frontends.is_empty() {
            return 0;
        }
        let signed_in: HashSet<String> = targets
            .keys()
            .filter(|ip| {
                read_table(&self.haproxy_socket, "tbl_ip_auth", &format!("key {ip}"))
                    .ok()
                    .and_then(|rows| rows.get(ip.as_str()).map(|f| field_i64(f, "gpc0") > 0))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        let out = match runtime_command(&self.haproxy_socket, "show sess") {
            Ok(out) => out,
            Err(e) => {
                crate::engine::log_warn(&format!(
                    "Could not list HAProxy sessions to close those of new bans: {e}"
                ));
                return 0;
            }
        };
        let mut cut = 0;
        for line in out.lines() {
            // 0x55f1c0e4d000: proto=tcpv4 src=198.51.100.9:41234 fe=fe_tcp_x be=...
            let Some((ptr, rest)) = line.split_once(": ") else {
                continue;
            };
            if !ptr.starts_with("0x") {
                continue;
            }
            let (mut src, mut fe, mut be) = (None, None, None);
            for token in rest.split_whitespace() {
                if let Some(v) = token.strip_prefix("src=") {
                    src = Some(v);
                } else if let Some(v) = token.strip_prefix("fe=") {
                    fe = Some(v);
                } else if let Some(v) = token.strip_prefix("be=") {
                    be = Some(v);
                }
            }
            let (Some(src), Some(fe)) = (src, fe) else {
                continue;
            };
            let host = src.rsplit_once(':').map_or(src, |(h, _)| h);
            let (Some(code), Some(check)) = (targets.get(host), frontends.get(fe)) else {
                continue;
            };
            // On fe_tls_router, first-step bans (41) pass only to fe_https
            // (be_tls_terminator) to show the ban page; TLS-passthrough
            // backends (be_*_tcp) reject code 41 directly.
            let page_passes_here = check.page_passes && be.is_none_or(|b| b == "be_tls_terminator");
            if (*code == ADAPTIVE_PAGE_CODE && page_passes_here)
                || (check.signed_in_passes && *code != MANUAL_BAN_CODE && signed_in.contains(host))
            {
                continue;
            }
            if runtime_command(&self.haproxy_socket, &format!("shutdown session {ptr}")).is_ok() {
                cut += 1;
            }
        }
        cut
    }

    /// When the running HAProxy process started; 0 if it cannot be told.
    pub fn started_at(&self) -> i64 {
        let Ok(info) = runtime_command(&self.haproxy_socket, "show info") else {
            return 0;
        };
        for line in info.lines() {
            if let Some(rest) = line.strip_prefix("Start_time_sec:") {
                return rest.trim().parse().unwrap_or(0);
            }
        }
        0
    }

    /// Clear a ban HAProxy wrote under the old rules; 0 if it is not one.
    pub fn lift_legacy(&mut self, ip: &str) -> Result<i64, RuntimeError> {
        if !enforceable(ip) {
            return Ok(0);
        }
        let rows = read_table(&self.haproxy_socket, "tbl_ban", &format!("key {ip}"))?;
        let Some(fields) = rows.get(ip) else {
            return Ok(0);
        };
        if field_i64(fields, "gpc0") <= 0 {
            return Ok(0);
        }
        let code = field_i64(fields, "gpt0");
        if !crate::watchers::is_legacy_code(code) {
            return Ok(0);
        }
        self.clear_entry(ip)?;
        Ok(code)
    }

    /// Take whatever ban stands on this address off, whoever placed it: the
    /// entry keeps its code and loses its flag (R09).
    pub fn release(&mut self, ip: &str) -> Result<Option<i64>, RuntimeError> {
        if !enforceable(ip) {
            return Ok(None);
        }
        let rows = read_table(&self.haproxy_socket, "tbl_ban", &format!("key {ip}"))?;
        let Some(fields) = rows.get(ip) else {
            return Ok(None);
        };
        if field_i64(fields, "gpc0") <= 0 {
            return Ok(None);
        }
        let code = field_i64(fields, "gpt0");
        let answer = runtime_command(
            &self.haproxy_socket,
            &format!("set table tbl_ban key {ip} data.gpc0 0 data.gpt0 {code}"),
        )?;
        if !answer.trim().is_empty() {
            self.failed += 1;
            let snippet: String = answer.trim().chars().take(200).collect();
            return Err(RuntimeError::LiftRefused(format!(
                "HAProxy refused to lift the ban on {ip}: {snippet}"
            )));
        }
        Ok(Some(code))
    }

    fn clear_entry(&mut self, ip: &str) -> Result<(), RuntimeError> {
        let answer = runtime_command(
            &self.haproxy_socket,
            &format!("clear table tbl_ban key {ip}"),
        )?;
        if !answer.trim().is_empty() {
            self.failed += 1;
            let snippet: String = answer.trim().chars().take(200).collect();
            return Err(RuntimeError::LiftRefused(format!(
                "HAProxy refused to lift the ban on {ip}: {snippet}"
            )));
        }
        Ok(())
    }
}

fn field_i64(fields: &HashMap<String, String>, name: &str) -> i64 {
    fields
        .get(name)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct QueueStatus {
    pub urgent: usize,
    pub ordinary: usize,
    pub limit: usize,
    pub overflows: u64,
}

/// Bounded two-tier enforcement queue (`urgent` vs normal) matching Python `guardd.live.EnforcementQueue`.
#[derive(Debug)]
pub struct EnforcementQueue {
    limit: usize,
    urgent: LinkedHashMap<String, u64>,
    normal: LinkedHashMap<String, u64>,
    generation: u64,
    pub overflowed: u64,
}

impl EnforcementQueue {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            urgent: LinkedHashMap::new(),
            normal: LinkedHashMap::new(),
            generation: 0,
            overflowed: 0,
        }
    }

    pub fn mark(&mut self, ip: &str, is_urgent: bool) {
        self.generation += 1;
        let gen = self.generation;
        if let Some(g) = self.urgent.get_mut(ip) {
            *g = gen;
            return;
        }
        if let Some(g) = self.normal.get_mut(ip) {
            if is_urgent {
                self.normal.remove(ip);
                self.urgent.insert(ip.to_string(), gen);
            } else {
                *g = gen;
            }
            return;
        }
        if self.urgent.len() + self.normal.len() >= self.limit {
            if is_urgent {
                if self.normal.pop_front().is_some() {
                    self.overflowed += 1;
                } else {
                    self.overflowed += 1;
                    return;
                }
            } else {
                self.overflowed += 1;
                return;
            }
        }
        if is_urgent {
            self.urgent.insert(ip.to_string(), gen);
        } else {
            self.normal.insert(ip.to_string(), gen);
        }
    }

    pub fn has_urgent(&self) -> bool {
        !self.urgent.is_empty()
    }

    pub fn urgent_batch(&self, max_items: usize) -> Vec<(String, u64)> {
        self.urgent
            .iter()
            .take(max_items)
            .map(|(ip, &g)| (ip.clone(), g))
            .collect()
    }

    /// Ordinary findings keep a quarter of the batch even during a decisive
    /// flood (Python `EnforcementQueue.batch`).
    pub fn batch(&self, max_items: usize) -> Vec<(String, u64)> {
        let mut urgent: Vec<(String, u64)> = self
            .urgent
            .iter()
            .take(max_items - max_items / 4)
            .map(|(ip, &g)| (ip.clone(), g))
            .collect();
        let ordinary: Vec<(String, u64)> = self
            .normal
            .iter()
            .take(max_items - urgent.len())
            .map(|(ip, &g)| (ip.clone(), g))
            .collect();
        if urgent.len() + ordinary.len() < max_items {
            urgent = self
                .urgent
                .iter()
                .take(max_items - ordinary.len())
                .map(|(ip, &g)| (ip.clone(), g))
                .collect();
        }
        urgent.extend(ordinary);
        urgent
    }

    pub fn acknowledge(&mut self, ip: &str, generation: u64) {
        if self.urgent.get(ip) == Some(&generation) {
            self.urgent.remove(ip);
            return;
        }
        if self.normal.get(ip) == Some(&generation) {
            self.normal.remove(ip);
        }
    }

    pub fn status(&self) -> QueueStatus {
        QueueStatus {
            urgent: self.urgent.len(),
            ordinary: self.normal.len(),
            limit: self.limit,
            overflows: self.overflowed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcer_blocks_bans_in_monitor_mode() {
        let cfg = GuardConfig::default();
        let mut enf = Enforcer::new(&cfg, Some("monitor"));
        assert!(!enf.allowed());
        assert!(!enf.ban("198.51.100.1", ADAPTIVE_BAN_CODE).unwrap());
        assert_eq!(enf.refused, 1);
    }

    #[test]
    fn queue_prioritizes_urgent_and_respects_generations() {
        let mut q = EnforcementQueue::new(3);
        q.mark("198.51.100.1", false);
        q.mark("198.51.100.2", false);
        q.mark("198.51.100.3", true);
        assert!(q.has_urgent());

        // Urgent entry displaces oldest normal entry when full.
        q.mark("198.51.100.4", true);
        assert_eq!(q.overflowed, 1);
        let urgent = q.urgent_batch(10);
        assert_eq!(urgent.len(), 2);
        assert_eq!(urgent[0].0, "198.51.100.3");
        assert_eq!(urgent[1].0, "198.51.100.4");

        // Stale generation acknowledgement must not remove a re-marked IP.
        let (ip, old_gen) = urgent[0].clone();
        q.mark(&ip, true);
        q.acknowledge(&ip, old_gen);
        assert_eq!(q.status().urgent, 2);
    }

    #[test]
    fn queue_at_upper_volume_is_fast() {
        let limit = crate::livebuf::ENFORCEMENT_QUEUE_LIMIT;
        let mut q = EnforcementQueue::new(limit);
        let start = std::time::Instant::now();
        for i in 0..limit {
            let ip = format!("198.51.{}.{}", (i / 256) % 256, i % 256);
            q.mark(&ip, false);
        }
        // Promote half from normal to urgent, then drain in batches of 200.
        for i in 0..(limit / 2) {
            let ip = format!("198.51.{}.{}", (i / 256) % 256, i % 256);
            q.mark(&ip, true);
        }
        let mut drained = 0usize;
        loop {
            let batch = q.batch(200);
            if batch.is_empty() {
                break;
            }
            for (ip, gen) in batch {
                q.acknowledge(&ip, gen);
                drained += 1;
            }
        }
        let elapsed = start.elapsed();
        assert_eq!(drained, limit);
        assert_eq!(q.status().urgent, 0);
        assert_eq!(q.status().ordinary, 0);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "enforcement queue operations at {limit} took {elapsed:?}"
        );
    }

    // The open sessions of a newly banned address on the TCP proxies that
    // check bans are closed; its sessions elsewhere, and other addresses',
    // are left alone.
    #[cfg(unix)]
    #[test]
    fn a_ban_closes_open_tcp_proxy_sessions() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("guardd-cut-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("admin.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).unwrap_or(0);
                let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                if cmd.starts_with("show table tbl_ip_auth") {
                    let _ = s.write_all(b"# table: tbl_ip_auth, type: ip, size:1024, used:0\n");
                } else if cmd == "show sess" {
                    let _ = s.write_all(
                        b"0x1a: proto=tcpv4 src=198.51.100.9:40000 fe=fe_tcp_rdp be=be_tcp_rdp srv=s1 ts=00\n\
                          0x1b: proto=tcpv4 src=198.51.100.9:40001 fe=fe_https be=be_app srv=s1 ts=00\n\
                          0x1c: proto=tcpv4 src=198.51.100.10:40002 fe=fe_tcp_rdp be=be_tcp_rdp srv=s1 ts=00\n",
                    );
                }
                asked.push(cmd);
            }
            asked
        });
        let config = GuardConfig {
            haproxy_socket: sock.to_string_lossy().into_owned(),
            ..GuardConfig::default()
        };
        let enforcer = Enforcer::new(&config, Some("enforce"));
        let frontends: BTreeMap<String, crate::haconfig::TcpBanCheck> = [(
            "fe_tcp_rdp".to_string(),
            crate::haconfig::TcpBanCheck::default(),
        )]
        .into();
        let targets: HashMap<String, i64> = [("198.51.100.9".to_string(), 40)].into();
        let cut = enforcer.cut_sessions(&targets, &frontends);
        let asked = server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cut, 1);
        assert_eq!(
            asked,
            [
                "show table tbl_ip_auth key 198.51.100.9",
                "show sess",
                "shutdown session 0x1a"
            ]
        );
    }

    // On a frontend that lets signed-in addresses through, only a ban placed
    // by hand closes a signed-in address's session.
    #[test]
    fn a_manual_ban_closes_a_signed_in_session_an_automatic_one_does_not() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("guardd-cut50-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("admin.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).unwrap_or(0);
                let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                if let Some(ip) = cmd.strip_prefix("show table tbl_ip_auth key ") {
                    let _ = s.write_all(
                        format!(
                            "# table: tbl_ip_auth, type: ip, size:1024, used:1\n\
                             0x55: key={ip} use=0 exp=3600000 gpc0=1\n"
                        )
                        .as_bytes(),
                    );
                } else if cmd == "show sess" {
                    let _ = s.write_all(
                        b"0x1a: proto=tcpv4 src=198.51.100.9:40000 fe=fe_tcp_rdp be=be_tcp_rdp srv=s1 ts=00\n\
                          0x1c: proto=tcpv4 src=198.51.100.10:40002 fe=fe_tcp_rdp be=be_tcp_rdp srv=s1 ts=00\n",
                    );
                }
                asked.push(cmd);
            }
            asked
        });
        let config = GuardConfig {
            haproxy_socket: sock.to_string_lossy().into_owned(),
            ..GuardConfig::default()
        };
        let enforcer = Enforcer::new(&config, Some("enforce"));
        let frontends: BTreeMap<String, crate::haconfig::TcpBanCheck> = [(
            "fe_tcp_rdp".to_string(),
            crate::haconfig::TcpBanCheck {
                page_passes: false,
                signed_in_passes: true,
            },
        )]
        .into();
        let targets: HashMap<String, i64> = [
            ("198.51.100.9".to_string(), 40),
            ("198.51.100.10".to_string(), MANUAL_BAN_CODE),
        ]
        .into();
        let cut = enforcer.cut_sessions(&targets, &frontends);
        let asked = server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cut, 1);
        assert_eq!(
            asked.last().map(String::as_str),
            Some("shutdown session 0x1c")
        );
    }

    // On fe_tls_router, a first-step ban (code 41) leaves sessions bound for
    // be_tls_terminator open so fe_https can show the ban page, but closes
    // TLS-passthrough sessions (be_*_tcp) which reject code 41 directly.
    #[cfg(unix)]
    #[test]
    fn first_step_ban_closes_tls_passthrough_but_keeps_tls_terminator() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("guardd-cut41-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("admin.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).unwrap_or(0);
                let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                if cmd.starts_with("show table tbl_ip_auth") {
                    let _ = s.write_all(b"# table: tbl_ip_auth, type: ip, size:1024, used:0\n");
                } else if cmd == "show sess" {
                    let _ = s.write_all(
                        b"0x2a: proto=tcpv4 src=198.51.100.9:40000 fe=fe_tls_router be=be_tls_terminator srv=s1 ts=00\n\
                          0x2b: proto=tcpv4 src=198.51.100.9:40001 fe=fe_tls_router be=be_rdg_tcp srv=s1 ts=00\n",
                    );
                }
                asked.push(cmd);
            }
            asked
        });
        let config = GuardConfig {
            haproxy_socket: sock.to_string_lossy().into_owned(),
            ..GuardConfig::default()
        };
        let enforcer = Enforcer::new(&config, Some("enforce"));
        let frontends: BTreeMap<String, crate::haconfig::TcpBanCheck> = [(
            "fe_tls_router".to_string(),
            crate::haconfig::TcpBanCheck {
                page_passes: true,
                signed_in_passes: true,
            },
        )]
        .into();
        let targets: HashMap<String, i64> =
            [("198.51.100.9".to_string(), ADAPTIVE_PAGE_CODE)].into();
        let cut = enforcer.cut_sessions(&targets, &frontends);
        let asked = server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cut, 1);
        assert_eq!(
            asked.last().map(String::as_str),
            Some("shutdown session 0x2b")
        );
    }
}
