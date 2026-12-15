//! systemd readiness and watchdog (`sd_notify` without libsystemd), and the
//! collector's heartbeat the watchdog pings depend on.
//!
//! The unit is `Type=notify` with `WatchdogSec`: guardd says READY once it
//! serves, and pings only while the collector keeps beating. A collector
//! that hangs (a socket that never answers, a stopped process) stops the
//! pings and systemd restarts the service; one that died ends the process.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The collector may go this long without a beat before the pings stop:
/// longer than any maintenance pass seen on ARM.
pub const STALL_LIMIT: Duration = Duration::from_secs(300);

static STARTED: OnceLock<Instant> = OnceLock::new();
static BEAT_MS: AtomicU64 = AtomicU64::new(0);

fn elapsed_ms() -> u64 {
    STARTED.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// The collector is alive: called from its loop, every tick.
pub fn beat() {
    BEAT_MS.store(elapsed_ms(), Ordering::Relaxed);
}

/// Time since the last beat (monotonic: a clock step does not count).
pub fn since_beat() -> Duration {
    Duration::from_millis(elapsed_ms().saturating_sub(BEAT_MS.load(Ordering::Relaxed)))
}

/// How often systemd wants a ping, when the unit has a watchdog for this
/// process (`WATCHDOG_USEC`, and `WATCHDOG_PID` naming it if set).
pub fn interval() -> Option<Duration> {
    if let Ok(pid) = std::env::var("WATCHDOG_PID") {
        if pid.trim().parse::<u32>().ok() != Some(std::process::id()) {
            return None;
        }
    }
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.trim().parse().ok()?;
    (usec > 0).then(|| Duration::from_micros(usec))
}

/// Send one state line to systemd; false when not run by it or not heard.
#[cfg(unix)]
pub fn notify(state: &str) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixDatagram;
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    let Ok(socket) = UnixDatagram::unbound() else {
        return false;
    };
    let bytes = path.as_bytes();
    if let Some(name) = bytes.strip_prefix(b"@") {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            return std::os::unix::net::SocketAddr::from_abstract_name(name)
                .and_then(|addr| socket.send_to_addr(state.as_bytes(), &addr))
                .is_ok();
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            return false;
        }
    }
    socket.send_to(state.as_bytes(), &path).is_ok()
}

#[cfg(not(unix))]
pub fn notify(_state: &str) -> bool {
    false
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn beats_are_measured_on_the_monotonic_clock() {
        beat();
        assert!(since_beat() < Duration::from_secs(5));
    }

    #[test]
    fn a_state_line_reaches_the_notify_socket() {
        use std::os::unix::net::UnixDatagram;
        let path = std::env::temp_dir().join(format!("guardd-notify-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let server = UnixDatagram::bind(&path).unwrap();
        // The only test touching NOTIFY_SOCKET in this binary.
        std::env::set_var("NOTIFY_SOCKET", &path);
        let sent = notify("READY=1");
        std::env::remove_var("NOTIFY_SOCKET");
        let mut buf = [0u8; 64];
        let n = server.recv(&mut buf).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(sent);
        assert_eq!(&buf[..n], b"READY=1");
    }
}
