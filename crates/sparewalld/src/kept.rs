//! When a kept list (a blocklist's, a DNS filter's) was fetched (#449).
//!
//! A kept copy's file time is its fetch time, by this node's clock. Its
//! age is judged against the same clock, the same way in both loops: a
//! time in the future reads as fetched just now, and once the clock is
//! synchronised it is set to now, so the copy ages from there instead of
//! staying fresh until the clock catches up. Until the clock is
//! synchronised (or [`CLOCK_WAIT`] has passed since start), the loops
//! judge no copy due or stale by its age: a node that boots with its
//! clock behind or ahead would otherwise fetch everything, or nothing.
//!
//! Between a pair's nodes a copy goes by its age, each by its own clock,
//! never by comparing one node's time with the other's: an offset
//! between the two clocks cancels out. The copy taken is stamped with the
//! time on the file before it's renamed into place, so a failure never
//! leaves it stamped now.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use sparewall_core::hostop::HostOp;

/// How long after start the loops wait for a synchronised clock before
/// judging ages by the clock as it is: a node with no time source still
/// refreshes its lists.
pub const CLOCK_WAIT: Duration = Duration::from_secs(600);

/// How far in the future a time may be and still count as now, without
/// being set back: a file system's and the clock's rounding.
const SLACK: Duration = Duration::from_secs(5);

/// A copy's age, as of `now`: zero for a time in the future.
pub fn age_at(p: &Path, now: SystemTime) -> Option<Duration> {
    let m = std::fs::metadata(p).ok()?.modified().ok()?;
    Some(now.duration_since(m).unwrap_or_default())
}

/// A copy's age now: none without a copy.
pub fn age(p: &Path) -> Option<Duration> {
    age_at(p, SystemTime::now())
}

/// Its age in whole seconds, for the peer.
pub fn age_secs(p: &Path) -> Option<i64> {
    age(p).map(|a| i64::try_from(a.as_secs()).unwrap_or(i64::MAX))
}

/// With a synchronised clock: a copy stamped in the future is stamped
/// now, so it ages from here. Whether it was.
pub fn settle(p: &Path, now: SystemTime) -> bool {
    let Ok(m) = std::fs::metadata(p).and_then(|m| m.modified()) else {
        return false;
    };
    if m.duration_since(now).is_ok_and(|d| d > SLACK) {
        let set = std::fs::File::options()
            .write(true)
            .open(p)
            .and_then(|f| f.set_modified(now));
        if let Err(e) = set {
            tracing::warn!(path = %p.display(), error = %e, "cannot set a list's fetch time to now");
            return false;
        }
        tracing::info!(path = %p.display(), "a list's fetch time was in the future: set to now");
        return true;
    }
    false
}

/// Keep `data` at `path`, fetched at `when`: written beside it, stamped,
/// then renamed into place, so the copy is never there with another time.
pub fn keep(path: &Path, data: &[u8], when: SystemTime) -> std::io::Result<()> {
    let dir = path.parent().expect("absolute path");
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let done = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.set_modified(when)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        sparewall_core::store::sync_dir(dir)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// The time a copy `age` seconds old (by the peer's clock) was fetched,
/// by this node's.
pub fn fetched_ago(age: i64, now: SystemTime) -> SystemTime {
    now.checked_sub(Duration::from_secs(age.max(0) as u64))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Whether ages may be judged: once the clock is synchronised, or
/// [`CLOCK_WAIT`] after start, whichever comes first; sticky after.
/// How long a round waits for the host to say whether the clock is
/// synchronised: a probe still running is waited on again next round,
/// never started twice (review of #484).
const PROBE_WAIT: Duration = Duration::from_secs(10);

type Probe = tokio::task::JoinHandle<Option<bool>>;

#[derive(Debug)]
pub struct Clock {
    started: Instant,
    ready: bool,
    warned: bool,
    probe: Option<Probe>,
    probe_wait: Duration,
}

impl Clock {
    pub fn new() -> Self {
        Clock {
            started: Instant::now(),
            ready: false,
            warned: false,
            probe: None,
            probe_wait: PROBE_WAIT,
        }
    }

    /// From whether the clock is synchronised now (`None`: unknown).
    pub fn update(&mut self, synced: Option<bool>) -> bool {
        if self.ready {
            return true;
        }
        if synced == Some(true) {
            self.ready = true;
        } else if self.started.elapsed() >= CLOCK_WAIT {
            if !self.warned {
                tracing::warn!(
                    "the clock still isn't synchronised: judging lists' ages by it as it is"
                );
                self.warned = true;
            }
            self.ready = true;
        }
        self.ready
    }

    /// Ask the host, for at most [`PROBE_WAIT`], then [`Clock::update`]:
    /// a host that doesn't answer is "unknown", so the fallback after
    /// [`CLOCK_WAIT`] still comes.
    pub async fn ready(&mut self) -> bool {
        if self.ready {
            return true;
        }
        let probe = self.probe.get_or_insert_with(|| {
            tokio::task::spawn_blocking(|| {
                crate::upgrade::host_run(&HostOp::ClockSynchronized)
                    .ok()
                    .map(|out| out.trim() == "yes")
            })
        });
        let synced = match tokio::time::timeout(self.probe_wait, probe).await {
            Ok(done) => {
                self.probe = None;
                done.ok().flatten()
            }
            Err(_) => None,
        };
        self.update(synced)
    }

    /// [`Clock::ready`] with a probe of the test's own.
    #[cfg(test)]
    async fn ready_with(&mut self, probe: impl FnOnce() -> Option<bool> + Send + 'static) -> bool {
        self.probe
            .get_or_insert_with(|| tokio::task::spawn_blocking(probe));
        self.ready().await
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether a copy is due for a fetch: none kept, or older than `refresh`
/// once the clock can be trusted.
pub fn due(p: &Path, refresh: Duration, clock_ready: bool) -> bool {
    match age(p) {
        None => true,
        Some(a) => clock_ready && a >= refresh,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_future_time_reads_as_now_and_is_settled_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.list");
        let now = SystemTime::now();
        keep(&p, b"192.0.2.1\n", now + Duration::from_secs(3600)).unwrap();
        assert_eq!(age_at(&p, now), Some(Duration::ZERO));
        // Not settled while the clock can't be trusted: the loops don't call it.
        let m = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert!(m > now);
        assert!(settle(&p, now));
        assert_eq!(
            age_at(&p, now + Duration::from_secs(60)),
            Some(Duration::from_secs(60))
        );
        // A time just ahead (rounding) is left alone.
        keep(&p, b"x\n", now + Duration::from_secs(1)).unwrap();
        assert!(!settle(&p, now));
    }

    #[test]
    fn a_kept_copy_carries_its_time_and_no_temporary_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("b.list");
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        keep(&p, b"192.0.2.1\n", when).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().modified().unwrap(), when);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        // Into a directory that can't be written: an error, nothing kept.
        let gone = dir.path().join("b.list").join("c.list");
        assert!(keep(&gone, b"x", when).is_err());
    }

    #[test]
    fn a_peers_age_is_its_copys_time_here() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(fetched_ago(600, now), now - Duration::from_secs(600));
        // A negative age (a peer's clock oddity) is now, never the future.
        assert_eq!(fetched_ago(-5, now), now);
    }

    #[test]
    fn ages_wait_for_the_clock_but_a_missing_copy_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("d.list");
        assert!(due(&p, Duration::from_secs(60), false));
        keep(&p, b"x\n", SystemTime::now() - Duration::from_secs(3600)).unwrap();
        assert!(!due(&p, Duration::from_secs(60), false));
        assert!(due(&p, Duration::from_secs(60), true));
        let mut c = Clock::new();
        assert!(!c.update(Some(false)));
        assert!(!c.update(None));
        assert!(c.update(Some(true)));
        // Sticky: a later loss of sync doesn't stop the loops again.
        assert!(c.update(Some(false)));
        let mut late = Clock {
            started: Instant::now() - CLOCK_WAIT,
            ready: false,
            warned: false,
            probe: None,
            probe_wait: PROBE_WAIT,
        };
        assert!(late.update(None));
    }

    /// Review of #484: a host that never answers doesn't hold the loop,
    /// and the fallback still comes.
    #[tokio::test]
    async fn a_hung_probe_neither_blocks_nor_repeats() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let mut c = Clock::new();
        c.probe_wait = Duration::from_millis(50);
        let hung = move || {
            let _ = rx.recv();
            Some(true)
        };
        assert!(!c.ready_with(hung).await);
        // Still running: waited on again, not started again.
        assert!(c.probe.is_some());
        c.started = Instant::now() - CLOCK_WAIT;
        assert!(
            c.ready_with(|| unreachable!("a second probe")).await,
            "the fallback"
        );
        drop(tx);
    }
}
