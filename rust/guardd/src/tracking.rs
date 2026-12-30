//! Bounded per-IP SLRU memory, IPv4 /24 subnet correlator, and rotation-safe log cursor.

use crate::constants::MASS_ENUM_MIN;
use crate::signatures::MAX_LOG_LINE_BYTES;
use serde::Serialize;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Stable 32-bit FNV-1a hash for compact path/key tracking inside `IpActivity`.
#[inline]
pub fn hash32(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Compact bounded LRU backed by a flat `Vec` (cache-friendly for <= 100 items).
#[derive(Debug, Clone, Default)]
struct SmallLru<K: PartialEq, V> {
    items: Vec<(K, V)>,
}

impl<K: PartialEq, V> SmallLru<K, V> {
    fn touch(&mut self, key: K, val: V, limit: usize) -> bool {
        if let Some(pos) = self.items.iter().position(|(k, _)| *k == key) {
            self.items.remove(pos);
            self.items.push((key, val));
            false
        } else {
            if limit > 0 && self.items.len() >= limit {
                self.items.remove(0);
            }
            if limit > 0 {
                self.items.push((key, val));
            }
            true
        }
    }

    /// Of what does not fit in `limit`, drop what was not touched since `before`.
    fn drop_aged(&mut self, limit: usize, before: i64)
    where
        V: Copy + Into<i64>,
    {
        let over = self.items.len().saturating_sub(limit);
        let aged = self.items[..over]
            .iter()
            .take_while(|(_, at)| (*at).into() < before)
            .count();
        self.items.drain(..aged);
    }

    fn clear(&mut self) {
        self.items.clear();
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    fn iter(&self) -> std::slice::Iter<'_, (K, V)> {
        self.items.iter()
    }
}

/// Distinct refused paths of one address, counted per window.
#[derive(Debug, Clone, Default)]
struct RefusedBurst {
    paths: SmallLru<u32, i64>,
    start: i64,
    misses: u64,
}

/// Fixed-memory per-IP activity record matching Python `guardd.tracking.IpActivity`.
#[derive(Debug, Clone, Default)]
pub struct IpActivity {
    pub first_seen: i64,
    pub last_seen: i64,
    pub requests: u64,
    pub errors: u64,
    pub not_found: u64,
    pub gateway_denied: u64,
    pub bad_requests: u64,
    pub reached_backend: bool,
    paths: SmallLru<u32, i64>,
    /// Up to 16 host names this address asked for.
    pub hosts: std::collections::HashSet<String>,
    categories: SmallLru<String, i64>,
    pub scanner_hits: u64,
    pub scanner_hits_denied: u64,
    missing_paths: SmallLru<u32, i64>,
    /// Paths a site refused, and paths the gateway refused on its own.
    refused: [RefusedBurst; 2],
    invalid_host_keys: SmallLru<u32, i64>,
    pub invalid_host_since: i64,
    pub recurring_checked: i64,
}

impl IpActivity {
    pub fn new(ts: i64) -> Self {
        Self {
            first_seen: ts,
            last_seen: ts,
            ..Self::default()
        }
    }

    pub fn scanning_was_all_refused(&self) -> bool {
        self.scanner_hits > 0 && self.scanner_hits_denied >= self.scanner_hits
    }

    pub fn note_path(&mut self, path: &str, ts: i64, limit: usize) -> bool {
        self.paths.touch(hash32(path), ts, limit)
    }

    pub fn note_category(&mut self, category: &str, ts: i64, limit: usize) {
        self.categories.touch(category.to_string(), ts, limit);
    }

    pub fn note_missing(&mut self, path: &str, ts: i64, limit: usize) -> bool {
        self.missing_paths.touch(hash32(path), ts, limit)
    }

    /// The number of distinct refused paths in this window, when `path` is a
    /// new one. What the gateway refused (`handled`) is counted apart: it
    /// must neither hide a scan of an open site nor add to one.
    pub fn note_refused(
        &mut self,
        path: &str,
        ts: i64,
        limit: usize,
        window: i64,
        handled: bool,
    ) -> Option<u64> {
        let burst = &mut self.refused[usize::from(handled)];
        // Up to the mass-enumeration mark every path of the window is
        // remembered: one forgotten earlier counted again at each repeat.
        burst.paths.drop_aged(limit, ts - window);
        if !burst
            .paths
            .touch(hash32(path), ts, limit.max(MASS_ENUM_MIN as usize))
        {
            return None;
        }
        if ts - burst.start > window {
            burst.start = ts;
            burst.misses = 0;
        }
        burst.misses += 1;
        Some(burst.misses)
    }

    pub fn note_invalid_host(
        &mut self,
        key: &str,
        ts: i64,
        limit: usize,
        window: i64,
    ) -> Option<usize> {
        if self.invalid_host_since < ts - window {
            self.invalid_host_since = ts;
            self.invalid_host_keys.clear();
        }
        let fresh = self.invalid_host_keys.touch(hash32(key), ts, limit);
        if fresh {
            Some(self.invalid_host_keys.len())
        } else {
            None
        }
    }

    pub fn recent_categories(&self, since: i64) -> Vec<&str> {
        self.categories
            .iter()
            .filter_map(|(name, ts)| {
                if *ts >= since {
                    Some(name.as_str())
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn distinct_missing(&self, since: i64) -> usize {
        self.missing_paths
            .iter()
            .filter(|(_, ts)| *ts >= since)
            .count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Segment {
    Probation,
    Protected,
}

#[derive(Debug)]
struct Slot {
    ip: String,
    activity: IpActivity,
    segment: Segment,
    prev: Option<usize>,
    next: Option<usize>,
    alive: bool,
}

#[derive(Debug, Default)]
struct SegmentList {
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

/// O(1) elastic two-segment LRU (SLRU) matching Python `guardd.tracking.IpMemory`.
///
/// One-hit addresses enter `probation`; repeat or promoted addresses live in
/// `protected` (capped at 75% of `max_ips`, leaving >= 25% for probation churn).
#[derive(Debug)]
pub struct IpMemory {
    pub max_ips: usize,
    pub max_paths: usize,
    protected_limit: usize,
    index: HashMap<String, usize>,
    slots: Vec<Slot>,
    free: Vec<usize>,
    probation: SegmentList,
    protected: SegmentList,
    pub evictions: u64,
}

impl IpMemory {
    pub fn new(max_ips: usize, max_paths: usize) -> Self {
        let cap = max_ips.max(1);
        let protected_limit = if cap > 1 {
            cap.saturating_sub((cap / 4).max(1))
        } else {
            0
        };
        Self {
            max_ips: cap,
            max_paths,
            protected_limit,
            index: HashMap::with_capacity(cap.min(4096)),
            slots: Vec::with_capacity(cap.min(4096)),
            free: Vec::new(),
            probation: SegmentList::default(),
            protected: SegmentList::default(),
            evictions: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.probation.len + self.protected.len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn segment_counts(&self) -> (usize, usize) {
        (self.protected.len, self.probation.len)
    }

    pub fn get(&self, ip: &str) -> Option<&IpActivity> {
        let &id = self.index.get(ip)?;
        Some(&self.slots[id].activity)
    }

    /// Touch an IP at timestamp `ts`, promoting from probation to protected on second hit.
    pub fn touch(&mut self, ip: &str, ts: i64) -> &mut IpActivity {
        if let Some(&id) = self.index.get(ip) {
            self.slots[id].activity.last_seen = ts;
            let seg = self.slots[id].segment;
            match seg {
                Segment::Protected => {
                    self.detach(id, Segment::Protected);
                    self.push_back(id, Segment::Protected);
                }
                Segment::Probation => {
                    self.detach(id, Segment::Probation);
                    self.promote_slot(id);
                    self.enforce_cap();
                }
            }
            return &mut self.slots[id].activity;
        }

        let id = self.alloc_slot(ip.to_string(), IpActivity::new(ts), Segment::Probation);
        self.index.insert(self.slots[id].ip.clone(), id);
        self.push_back(id, Segment::Probation);
        self.enforce_cap();
        &mut self.slots[id].activity
    }

    /// Explicitly promote a flagged one-hit address into the protected segment.
    pub fn promote(&mut self, ip: &str) {
        let Some(&id) = self.index.get(ip) else {
            return;
        };
        if self.slots[id].segment == Segment::Probation {
            self.detach(id, Segment::Probation);
            self.promote_slot(id);
            self.enforce_cap();
        }
    }

    /// Remove entries with `last_seen < older_than`.
    pub fn prune(&mut self, older_than: i64) -> usize {
        let mut stale = Vec::new();
        for (id, slot) in self.slots.iter().enumerate() {
            if slot.alive && slot.activity.last_seen < older_than {
                stale.push(id);
            }
        }
        let count = stale.len();
        for id in stale {
            let seg = self.slots[id].segment;
            self.detach(id, seg);
            self.remove_slot(id);
        }
        count
    }

    fn alloc_slot(&mut self, ip: String, activity: IpActivity, segment: Segment) -> usize {
        if let Some(id) = self.free.pop() {
            self.slots[id] = Slot {
                ip,
                activity,
                segment,
                prev: None,
                next: None,
                alive: true,
            };
            id
        } else {
            let id = self.slots.len();
            self.slots.push(Slot {
                ip,
                activity,
                segment,
                prev: None,
                next: None,
                alive: true,
            });
            id
        }
    }

    fn remove_slot(&mut self, id: usize) {
        let ip = std::mem::take(&mut self.slots[id].ip);
        self.index.remove(&ip);
        self.slots[id].alive = false;
        self.slots[id].prev = None;
        self.slots[id].next = None;
        self.free.push(id);
    }

    fn promote_slot(&mut self, id: usize) {
        if self.protected_limit == 0 {
            self.slots[id].segment = Segment::Probation;
            self.push_back(id, Segment::Probation);
            return;
        }
        self.slots[id].segment = Segment::Protected;
        self.push_back(id, Segment::Protected);
        while self.protected.len > self.protected_limit {
            if let Some(demoted) = self.pop_front(Segment::Protected) {
                self.slots[demoted].segment = Segment::Probation;
                self.push_back(demoted, Segment::Probation);
            }
        }
    }

    fn enforce_cap(&mut self) {
        while self.len() > self.max_ips {
            let victim = if self.probation.len > 0 {
                self.pop_front(Segment::Probation)
            } else {
                self.pop_front(Segment::Protected)
            };
            if let Some(id) = victim {
                self.remove_slot(id);
                self.evictions += 1;
            } else {
                break;
            }
        }
    }

    fn list_mut(&mut self, seg: Segment) -> &mut SegmentList {
        match seg {
            Segment::Probation => &mut self.probation,
            Segment::Protected => &mut self.protected,
        }
    }

    fn push_back(&mut self, id: usize, seg: Segment) {
        let old_tail = self.list_mut(seg).tail;
        self.slots[id].prev = old_tail;
        self.slots[id].next = None;
        if let Some(t) = old_tail {
            self.slots[t].next = Some(id);
        } else {
            self.list_mut(seg).head = Some(id);
        }
        let list = self.list_mut(seg);
        list.tail = Some(id);
        list.len += 1;
    }

    fn pop_front(&mut self, seg: Segment) -> Option<usize> {
        let head = self.list_mut(seg).head?;
        self.detach(head, seg);
        Some(head)
    }

    fn detach(&mut self, id: usize, seg: Segment) {
        let prev = self.slots[id].prev;
        let next = self.slots[id].next;
        if let Some(p) = prev {
            self.slots[p].next = next;
        } else {
            self.list_mut(seg).head = next;
        }
        if let Some(n) = next {
            self.slots[n].prev = prev;
        } else {
            self.list_mut(seg).tail = prev;
        }
        self.slots[id].prev = None;
        self.slots[id].next = None;
        self.list_mut(seg).len -= 1;
    }
}

/// Return the IPv4 `/24` prefix as `(u32_key, formatted_cidr)` for routable IPv4,
/// skipping IPv6, loopback, link-local, multicast, unspecified, and RFC 6598 CGNAT (`100.64.0.0/10`).
pub fn ipv4_subnet24_key(ip: &str) -> Option<u32> {
    let addr: Ipv4Addr = ip.parse().ok()?;
    if addr.is_loopback() || addr.is_link_local() || addr.is_multicast() || addr.is_unspecified() {
        return None;
    }
    let o = addr.octets();
    // RFC 6598 Carrier-Grade NAT: 100.64.0.0/10 -> first octet 100, second octet 64..=127
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return None;
    }
    Some(((o[0] as u32) << 24) | ((o[1] as u32) << 16) | ((o[2] as u32) << 8))
}

pub fn format_subnet24(key: u32) -> String {
    format!(
        "{}.{}.{}.0/24",
        (key >> 24) & 0xFF,
        (key >> 16) & 0xFF,
        (key >> 8) & 0xFF
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct SubnetSummary {
    pub tracked_subnets: usize,
    pub hot_subnets: usize,
    pub triggers: u64,
    pub min_ips: usize,
    pub window_seconds: i64,
}

/// Bounded IPv4 `/24` campaign correlator matching Python `guardd.tracking.SubnetCorrelator`.
#[derive(Debug)]
pub struct SubnetCorrelator {
    pub window_seconds: i64,
    pub min_ips: usize,
    pub max_subnets: usize,
    pub max_ips_per_subnet: usize,
    subnets: hashlink::LinkedHashMap<u32, Vec<(u32, i64)>>,
    pub triggers: u64,
}

impl SubnetCorrelator {
    pub fn new(
        window_seconds: i64,
        min_ips: usize,
        max_subnets: usize,
        max_ips_per_subnet: usize,
    ) -> Self {
        let min_ips = min_ips.max(2);
        Self {
            window_seconds: window_seconds.max(60),
            min_ips,
            max_subnets: max_subnets.max(16),
            max_ips_per_subnet: max_ips_per_subnet.max(min_ips),
            subnets: hashlink::LinkedHashMap::with_capacity(max_subnets.min(1024)),
            triggers: 0,
        }
    }

    pub fn default_config() -> Self {
        Self::new(1800, 3, 1024, 32)
    }

    /// Observe an offending IPv4 address. Returns `(subnet_cidr, active_peer_count)`.
    pub fn observe(&mut self, ip: &str, now: i64) -> (String, usize) {
        let Some(subnet_key) = ipv4_subnet24_key(ip) else {
            return (String::new(), 0);
        };
        let ip_u32 = u32::from(ip.parse::<Ipv4Addr>().expect("validated IPv4"));
        let cutoff = now - self.window_seconds;

        let mut peers = match self.subnets.remove(&subnet_key) {
            Some(existing) => existing,
            None => {
                while self.subnets.len() >= self.max_subnets {
                    if self.subnets.pop_front().is_none() {
                        break;
                    }
                }
                Vec::with_capacity(8)
            }
        };

        peers.retain(|&(_, seen)| seen >= cutoff);
        if let Some(pos) = peers.iter().position(|&(p, _)| p == ip_u32) {
            peers.remove(pos);
        }
        peers.push((ip_u32, now));
        while peers.len() > self.max_ips_per_subnet {
            peers.remove(0);
        }
        let count = peers.len();
        self.subnets.insert(subnet_key, peers);
        if count >= self.min_ips {
            self.triggers += 1;
        }
        (format_subnet24(subnet_key), count)
    }

    pub fn prune(&mut self, now: i64) -> usize {
        let cutoff = now - self.window_seconds;
        let mut empty = Vec::new();
        for (&subnet_key, peers) in self.subnets.iter_mut() {
            peers.retain(|&(_, seen)| seen >= cutoff);
            if peers.is_empty() {
                empty.push(subnet_key);
            }
        }
        let removed = empty.len();
        for key in empty {
            self.subnets.remove(&key);
        }
        removed
    }

    pub fn summary(&self, now: i64) -> SubnetSummary {
        let cutoff = now - self.window_seconds;
        let hot = self
            .subnets
            .values()
            .filter(|peers| {
                peers.iter().filter(|&&(_, seen)| seen >= cutoff).count() >= self.min_ips
            })
            .count();
        SubnetSummary {
            tracked_subnets: self.subnets.len(),
            hot_subnets: hot,
            triggers: self.triggers,
            min_ips: self.min_ips,
            window_seconds: self.window_seconds,
        }
    }
}

/// Incremental log-file reader tracking `(inode, offset)` across rotations and truncations.
///
/// The file being read stays open: when it is renamed away (rotation), the
/// lines written to it after the last read are still read to its end before
/// the new file at the path is started -- reopening by path lost them.
#[derive(Debug, Clone)]
pub struct LogCursor {
    pub path: PathBuf,
    pub inode: u64,
    pub offset: u64,
    pub rotations: u64,
    pub lag_bytes: u64,
    pub last_error: Option<String>,
    skipping_line: bool,
    file: Option<Arc<File>>,
    /// The last read came from a file no longer at the path (rotated away).
    old_file: bool,
}

/// The rotated file a restart may still have to finish: logrotate's first
/// generation (`haproxy.log.1`, compressed only a day later).
fn rotated_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

/// Whether an open file no longer has a name (deleted after a rotation).
fn unlinked(file: &File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().is_ok_and(|m| m.nlink() == 0)
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        false
    }
}

impl LogCursor {
    pub fn new(path: impl Into<PathBuf>, inode: u64, offset: u64, rotations: u64) -> Self {
        Self {
            path: path.into(),
            inode,
            offset,
            rotations,
            lag_bytes: 0,
            last_error: None,
            skipping_line: false,
            file: None,
            old_file: false,
        }
    }

    /// Whether the last read came from the file rotated away from the path.
    pub fn reading_old_file(&self) -> bool {
        self.old_file
    }

    fn inode_size(meta: std::fs::Metadata) -> (u64, u64) {
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        #[cfg(not(unix))]
        let inode = 1;
        (inode, meta.len())
    }

    /// What is at the path now: a regular file's `(inode, size)`, or why not.
    /// A directory opens fine on Linux and reads as empty, so it is named
    /// as the error it is (a compose bind mount can leave one there).
    fn at_path(&self) -> Result<(u64, u64), String> {
        match std::fs::metadata(&self.path) {
            Ok(m) if m.is_file() => Ok(Self::inode_size(m)),
            Ok(_) => Err(format!("{} is not a regular file", self.path.display())),
            Err(e) => Err(format!("{}: {e}", self.path.display())),
        }
    }

    /// The open file this cursor reads, if it is still the one at `inode`.
    fn held(&self) -> Option<(Arc<File>, u64)> {
        let file = self.file.clone()?;
        let (inode, size) = Self::inode_size(file.metadata().ok()?);
        (inode == self.inode).then_some((file, size))
    }

    pub fn has_pending(&self) -> bool {
        if let Some((_, size)) = self.held() {
            if size > self.offset {
                return true;
            }
        }
        let Ok((inode, size)) = self.at_path() else {
            return false;
        };
        if self.inode == 0 {
            return true;
        }
        inode != self.inode || size != self.offset
    }

    /// Read up to `max_bytes`, returning only complete newline-terminated lines.
    pub fn read(&mut self, max_bytes: usize) -> Vec<String> {
        if max_bytes == 0 {
            return Vec::new();
        }
        self.old_file = false;
        let current = self.at_path();
        let moved = self.inode != 0 && current.as_ref().ok().map(|c| c.0) != Some(self.inode);
        if moved {
            // After a restart nothing is held yet: the file read last may be
            // logrotate's first generation by now.
            if self.file.is_none() {
                let rotated = rotated_path(&self.path);
                if let Ok(file) = File::open(&rotated) {
                    if file
                        .metadata()
                        .is_ok_and(|m| m.is_file() && Self::inode_size(m).0 == self.inode)
                    {
                        self.file = Some(Arc::new(file));
                    }
                }
            }
            // The rest of the file read so far comes first. The logger
            // writes to it until it reopens the path (rsyslog on its HUP),
            // and writes nothing to the new file before: the old file is
            // final only once the new one has data.
            if let Some((file, size)) = self.held() {
                let new_size = current.as_ref().map(|c| c.1).unwrap_or(0);
                if size > self.offset {
                    let before = self.offset;
                    if current.is_ok() {
                        self.last_error = None;
                    }
                    let lines = self.read_from(&file, size, max_bytes);
                    if !lines.is_empty() || self.offset != before {
                        self.lag_bytes += new_size;
                        self.old_file = true;
                        return lines;
                    }
                    // Only an unfinished last line is left: wait for its
                    // end while the logger may still write it, drop it
                    // once the logger has moved on.
                    if new_size == 0 {
                        if let Err(e) = &current {
                            self.last_error = Some(e.clone());
                            if unlinked(&file) {
                                self.file = None;
                            }
                        }
                        return lines;
                    }
                } else if current.is_ok() && new_size == 0 {
                    self.last_error = None;
                    self.lag_bytes = 0;
                    return Vec::new();
                }
            }
        }
        let (inode, size) = match current {
            Ok(v) => v,
            Err(e) => {
                // Keep the file read so far: until the logger moves to the
                // new one, its lines still land in it -- unless it is read
                // to its end and deleted, when holding it only pins its
                // disk space.
                if let Some((file, size)) = self.held() {
                    if size <= self.offset && unlinked(&file) {
                        self.file = None;
                    }
                }
                self.last_error = Some(e);
                self.lag_bytes = 0;
                return Vec::new();
            }
        };
        self.last_error = None;

        if self.inode == 0 {
            self.inode = inode;
            self.offset = size;
            self.file = None;
            return Vec::new();
        }
        if inode != self.inode {
            self.inode = inode;
            self.offset = 0;
            self.rotations += 1;
            self.skipping_line = false;
            self.file = None;
        } else if size < self.offset {
            self.offset = 0;
            self.rotations += 1;
            self.skipping_line = false;
        }

        if size <= self.offset {
            self.lag_bytes = 0;
            return Vec::new();
        }
        let file = match self.held() {
            Some((file, _)) => file,
            None => match File::open(&self.path) {
                Ok(file) => {
                    // Renamed between the look at the path and the open: the
                    // next read starts over.
                    if file.metadata().map(|m| Self::inode_size(m).0).ok() != Some(inode) {
                        self.file = None;
                        return Vec::new();
                    }
                    let file = Arc::new(file);
                    self.file = Some(file.clone());
                    file
                }
                Err(e) => {
                    self.last_error = Some(format!("{}: {e}", self.path.display()));
                    return Vec::new();
                }
            },
        };
        self.read_from(&file, size, max_bytes)
    }

    fn read_from(&mut self, file: &File, size: u64, max_bytes: usize) -> Vec<String> {
        let remaining = size.saturating_sub(self.offset);
        self.lag_bytes = remaining;
        let mut reader: &File = file;
        if let Err(e) = reader.seek(SeekFrom::Start(self.offset)) {
            self.last_error = Some(e.to_string());
            return Vec::new();
        }
        let mut buf = vec![0u8; remaining.min(max_bytes as u64) as usize];
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                self.last_error = Some(e.to_string());
                return Vec::new();
            }
        };
        buf.truncate(n);

        let mut content = buf.as_slice();
        if self.skipping_line {
            if let Some(end) = memchr::memchr(b'\n', content) {
                let skipped = end + 1;
                self.offset += skipped as u64;
                content = &content[skipped..];
                self.skipping_line = false;
            } else {
                self.offset += content.len() as u64;
                self.lag_bytes = size.saturating_sub(self.offset);
                return Vec::new();
            }
        }
        let Some(last_nl) = memchr::memrchr(b'\n', content) else {
            // A line filling an entire read budget would otherwise
            // block every subsequent read at the same offset.
            if content.len() == max_bytes && max_bytes >= MAX_LOG_LINE_BYTES {
                self.offset += content.len() as u64;
                self.skipping_line = true;
            }
            self.lag_bytes = size.saturating_sub(self.offset);
            return Vec::new();
        };
        let consumed = last_nl + 1;
        self.offset += consumed as u64;
        self.lag_bytes = size.saturating_sub(self.offset);

        let mut lines = Vec::new();
        for raw in content[..consumed].split(|&b| b == b'\n') {
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            if raw.is_empty() {
                continue;
            }
            let bounded = if raw.len() > MAX_LOG_LINE_BYTES {
                &raw[..MAX_LOG_LINE_BYTES]
            } else {
                raw
            };
            lines.push(String::from_utf8_lossy(bounded).into_owned());
        }
        lines
    }
}

#[cfg(test)]
mod cursor_tests {
    use super::*;

    // The same paths asked for again after an hour are a new round of them;
    // a small set that is polled is not, as before.
    #[test]
    fn a_later_round_of_refused_paths_counts_again() {
        for (paths, again) in [(60, 0), (61, 61), (100, 100)] {
            let mut a = IpActivity::new(0);
            let mut round = |at: i64| {
                (0..paths)
                    .filter_map(|i| a.note_refused(&format!("/p{i}"), at, 60, 600, false))
                    .count()
            };
            assert_eq!(round(1000), paths);
            assert_eq!(round(1300), 0, "{paths} paths within the window");
            assert_eq!(round(5000), again, "{paths} paths an hour later");
        }
    }

    #[test]
    fn advances_past_a_line_that_exceeds_the_read_budget() {
        let path =
            std::env::temp_dir().join(format!("guardd-cursor-budget-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let mut cursor = LogCursor::new(&path, 0, 0, 0);
        assert!(cursor.read(MAX_LOG_LINE_BYTES).is_empty());
        let long = vec![b'a'; MAX_LOG_LINE_BYTES + 10];
        std::io::Write::write_all(&mut file, &long).unwrap();
        std::io::Write::write_all(&mut file, b"\nok\n").unwrap();
        assert!(cursor.read(8).is_empty());
        assert_eq!(cursor.offset, 0);
        let mut lines = Vec::new();
        for _ in 0..8 {
            lines.extend(cursor.read(MAX_LOG_LINE_BYTES));
        }
        let pending = cursor.has_pending();
        std::fs::remove_file(path).unwrap();
        assert_eq!(lines, ["ok"]);
        assert!(!pending);
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("guardd-cursor-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("haproxy.log")
    }

    fn append(path: &Path, text: &str) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut f, text.as_bytes()).unwrap();
    }

    #[test]
    fn a_directory_at_the_log_path_is_an_error() {
        let path = temp("dir");
        std::fs::create_dir(&path).unwrap();
        let mut cursor = LogCursor::new(&path, 0, 0, 0);
        assert!(cursor.read(4096).is_empty());
        let error = cursor.last_error.clone().unwrap_or_default();
        assert!(!cursor.has_pending());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert!(error.contains("not a regular file"), "{error}");
    }

    // Lines written to the old file after the last read and before the
    // rename are read before the new file is started.
    #[test]
    fn a_rotated_file_is_read_to_its_end() {
        let path = temp("rotate");
        append(&path, "one\n");
        let mut cursor = LogCursor::new(&path, 0, 0, 0);
        assert!(cursor.read(4096).is_empty()); // starts at the end
        append(&path, "two\n");
        assert_eq!(cursor.read(4096), ["two"]);
        append(&path, "three\n");
        std::fs::rename(&path, rotated_path(&path)).unwrap();
        append(&path, "four\n");
        assert!(cursor.has_pending());
        let mut lines = Vec::new();
        for _ in 0..4 {
            lines.extend(cursor.read(4096));
        }
        let rotations = cursor.rotations;
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(lines, ["three", "four"]);
        assert_eq!(rotations, 1);
    }

    // After a restart nothing is held: the rest of the file read last is
    // found as logrotate's first generation.
    #[test]
    fn a_restart_finishes_the_rotated_file() {
        let path = temp("restart");
        append(&path, "one\ntwo\n");
        let mut first = LogCursor::new(&path, 0, 0, 0);
        assert!(first.read(4096).is_empty());
        append(&path, "three\n");
        let (inode, offset) = (first.inode, first.offset);
        drop(first);
        std::fs::rename(&path, rotated_path(&path)).unwrap();
        append(&path, "four\n");
        let mut cursor = LogCursor::new(&path, inode, offset, 0);
        let mut lines = Vec::new();
        for _ in 0..4 {
            lines.extend(cursor.read(4096));
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(lines, ["three", "four"]);
    }

    // The old file ends in half a line (a full disk, a killed logger): it is
    // left once the logger writes to the new file, the half line dropped.
    #[test]
    fn an_unfinished_last_line_does_not_hold_the_reader() {
        let path = temp("tail");
        append(&path, "one\n");
        let mut cursor = LogCursor::new(&path, 0, 0, 0);
        assert!(cursor.read(4096).is_empty());
        append(&path, "two\nhal");
        std::fs::rename(&path, rotated_path(&path)).unwrap();
        append(&path, "");
        let mut lines = cursor.read(4096);
        lines.extend(cursor.read(4096));
        let waiting = cursor.read(4096).is_empty() && cursor.inode != 0;
        append(&path, "three\n");
        for _ in 0..3 {
            lines.extend(cursor.read(4096));
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert!(waiting);
        assert_eq!(lines, ["two", "three"]);
    }

    // Caught up with the renamed file before the logger reopened the path:
    // its later lines are still read, the empty new file is not started yet.
    #[test]
    fn the_new_file_is_started_once_it_has_data() {
        let path = temp("hup");
        append(&path, "one\n");
        let mut cursor = LogCursor::new(&path, 0, 0, 0);
        assert!(cursor.read(4096).is_empty());
        let rotated = rotated_path(&path);
        std::fs::rename(&path, &rotated).unwrap();
        append(&path, "");
        assert!(cursor.read(4096).is_empty());
        append(&rotated, "late\n");
        let mut lines = cursor.read(4096);
        append(&path, "new\n");
        for _ in 0..3 {
            lines.extend(cursor.read(4096));
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(lines, ["late", "new"]);
    }

    // A transient missing-file error during rotation must clear as soon as the
    // new empty log file appears at the path.
    #[test]
    fn empty_new_file_clears_transient_missing_error() {
        let path = temp("clear-err");
        append(&path, "one\n");
        let mut cursor = LogCursor::new(&path, 0, 0, 0);
        assert!(cursor.read(4096).is_empty());
        let rotated = rotated_path(&path);
        std::fs::rename(&path, &rotated).unwrap();
        // Path temporarily missing: sets last_error.
        assert!(cursor.read(4096).is_empty());
        assert!(cursor.last_error.is_some());
        // Logrotate creates the new empty file: last_error must clear.
        append(&path, "");
        assert!(cursor.read(4096).is_empty());
        assert_eq!(cursor.last_error, None);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
