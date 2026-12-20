//! The `verified-boot` health check (#526): whether this node's disk is
//! ready for an image that requires fs-verity (#327), from what
//! `sparewall-verity-ready` found at boot; whether the running root
//! requires it; and any file of the image that failed verification since
//! boot, which the kernel refused to read.

use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};
use crate::verity_status::{PATH, State, Status};

pub const CHECK: &str = "verified-boot";
/// Read this often: the step finishes some seconds into a node's first
/// boot.
const ROUND: Duration = Duration::from_secs(15);
pub const DOCS: &str =
    "https://github.com/sparewall/sparewall/blob/main/docs/operations.md#moving-to-ext4";
const REFUSED_DOCS: &str = "https://github.com/sparewall/sparewall/blob/main/docs/operations.md#a-file-that-fails-verification";

/// What the running system says about verification.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Seen {
    /// `/` is composefs's overlay with fs-verity required: each file of
    /// the image is checked as it's read.
    pub required: bool,
    /// Files the kernel refused since boot, for a missing or wrong
    /// fs-verity digest, and the first of them.
    pub refused: usize,
    pub first: Option<String>,
}

/// Whether the root mount in `mountinfo` (`/proc/self/mountinfo`)
/// requires fs-verity. The last mount on `/` is the one in use.
fn requires_verity(mountinfo: &str) -> bool {
    mountinfo
        .lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            (left.split(' ').nth(4)? == "/").then_some(right)
        })
        .next_back()
        .is_some_and(|right| {
            let mut f = right.split(' ');
            f.next() == Some("overlay")
                && f.nth(1)
                    .is_some_and(|opts| opts.split(',').any(|o| o == "verity=require"))
        })
}

/// overlayfs's refusals of a lower file, in the kernel's messages:
/// `overlayfs: lower file 'ab/cdef….file' has the wrong fs-verity digest`
/// (or no digest at all).
const REFUSAL: &str = "overlayfs: .*(fs-verity digest|has no digest specified)";

/// Count the refusals in `kernel` (one message a line) and name the first
/// file.
fn refusals(kernel: &str) -> (usize, Option<String>) {
    let lines = kernel.lines().filter(|l| {
        l.contains("overlayfs: ")
            && (l.contains("fs-verity digest") || l.contains("has no digest specified"))
    });
    let first = lines.clone().next().and_then(|l| {
        let (_, rest) = l.split_once('\'')?;
        Some(rest.split_once('\'')?.0.to_owned())
    });
    (lines.count(), first)
}

/// Read `/` and, when it requires fs-verity, this boot's kernel messages.
fn seen() -> Seen {
    let required = std::fs::read_to_string("/proc/self/mountinfo")
        .map(|m| requires_verity(&m))
        .unwrap_or(false);
    if !required {
        return Seen::default();
    }
    let kernel = std::process::Command::new("journalctl")
        .args(["-k", "-b", "-o", "cat", "-q", "--no-pager"])
        .arg(format!("--grep={REFUSAL}"))
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let (refused, first) = refusals(&kernel);
    Seen {
        required,
        refused,
        first,
    }
}

/// `running`: no result yet, but the step is still at work (a first
/// boot's pass takes minutes) or the node is still starting. That's not
/// a fault, so it's ok until the step finishes.
pub fn assess(s: Option<&Status>, running: bool, seen: &Seen) -> Check {
    if seen.refused > 0 {
        return Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "{} of the image's files failed fs-verity verification since boot{}: \
                 a file on disk was changed or is corrupt, and reading it fails: {REFUSED_DOCS}",
                seen.refused,
                seen.first
                    .as_deref()
                    .map(|f| format!(" (first: {f})"))
                    .unwrap_or_default(),
            ),
        );
    }
    let Some(s) = s else {
        return if running {
            Check::new(
                CHECK,
                Level::Ok,
                "checking: sparewall-verity-ready.service is still running",
            )
        } else {
            Check::new(
                CHECK,
                Level::Degraded,
                "not checked yet: sparewall-verity-ready.service has not run",
            )
        };
    };
    match s.state {
        State::Ready if seen.required => Check::new(
            CHECK,
            Level::Ok,
            format!(
                "verified: each file of the image is checked as it's read ({}, fs-verity on all {} objects)",
                s.filesystem, s.objects
            ),
        ),
        State::Ready => Check::new(
            CHECK,
            Level::Ok,
            format!(
                "ready: {}, with fs-verity on all {} objects",
                s.filesystem, s.objects
            ),
        ),
        State::Unsupported => Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "this node's disk can't support verified boot ({}); \
                 rebuild it from 0.13.0 or later media: {DOCS}",
                s.reason
            ),
        ),
        State::Incomplete => Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "not ready for verified boot yet ({} of {} objects have fs-verity): {}; \
                 tried again at the next boot, or with systemctl restart sparewall-verity-ready",
                s.verity, s.objects, s.reason
            ),
        ),
    }
}

/// What the readiness step found, if it has written anything.
fn read(path: &Path) -> Option<Status> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Status>(&b).ok())
}

/// This node's readiness, as the upgrade check and the peer's hello read
/// it (#530).
pub fn local() -> Option<Status> {
    read(Path::new(PATH))
}

/// A state as the peer protocol names it.
pub fn name(s: State) -> &'static str {
    match s {
        State::Ready => "ready",
        State::Unsupported => "unsupported",
        State::Incomplete => "incomplete",
    }
}

fn current(path: &Path, running: impl FnOnce() -> bool, seen: &Seen) -> Check {
    let s = read(path);
    // Asked only without a result: one from an earlier boot stands while
    // the step runs again.
    let running = s.is_none() && running();
    assess(s.as_ref(), running, seen)
}

/// Whether the step is at work, or yet to start on a booting node.
fn running() -> bool {
    let out = |args: &[&str]| {
        std::process::Command::new("systemctl")
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    };
    out(&["is-active", "sparewall-verity-ready.service"]) == "activating"
        || matches!(
            out(&["is-system-running"]).as_str(),
            "initializing" | "starting"
        )
}

pub async fn verity_loop(core: Core, events: broadcast::Sender<Value>) {
    loop {
        let check = tokio::task::spawn_blocking(|| current(Path::new(PATH), running, &seen()))
            .await
            .unwrap_or_else(|_| assess(None, false, &Seen::default()));
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks(CHECK, vec![check]);
            Ok(())
        })
        .await;
        tokio::time::sleep(ROUND).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(state: State, reason: &str) -> Status {
        Status {
            state,
            filesystem: if state == State::Unsupported {
                "xfs"
            } else {
                "ext4"
            }
            .into(),
            objects: 100,
            verity: if state == State::Ready { 100 } else { 40 },
            enabled: 0,
            reason: reason.into(),
            at: 0,
        }
    }

    #[test]
    fn ready_is_ok() {
        let c = assess(Some(&status(State::Ready, "")), false, &Seen::default());
        assert_eq!(c.level, Level::Ok);
        assert_eq!(c.message, "ready: ext4, with fs-verity on all 100 objects");
    }

    #[test]
    fn xfs_is_told_to_rebuild() {
        let c = assess(
            Some(&status(
                State::Unsupported,
                "the root filesystem is xfs, which has no fs-verity",
            )),
            false,
            &Seen::default(),
        );
        assert_eq!(c.level, Level::Degraded);
        for what in ["xfs", "rebuild it from 0.13.0", "#moving-to-ext4"] {
            assert!(c.message.contains(what), "{what}: {}", c.message);
        }
    }

    #[test]
    fn incomplete_says_why_and_counts() {
        let c = assess(
            Some(&status(State::Incomplete, "an upgrade held the lock")),
            false,
            &Seen::default(),
        );
        assert_eq!(c.level, Level::Degraded);
        assert!(c.message.contains("40 of 100"), "{}", c.message);
        assert!(
            c.message.contains("an upgrade held the lock"),
            "{}",
            c.message
        );
    }

    #[test]
    fn reads_the_file_or_says_it_has_not_run() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("verity.json");
        assert!(
            current(&p, || false, &Seen::default())
                .message
                .contains("has not run")
        );
        // Still at work (a first boot): no fault yet.
        let c = current(&p, || true, &Seen::default());
        assert_eq!(c.level, Level::Ok);
        assert!(c.message.starts_with("checking"), "{}", c.message);
        std::fs::write(
            &p,
            serde_json::to_string(&status(State::Ready, "")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            current(&p, || panic!("asked with a result"), &Seen::default()).level,
            Level::Ok
        );
        std::fs::write(&p, "not json").unwrap();
        assert_eq!(
            current(&p, || false, &Seen::default()).level,
            Level::Degraded
        );
    }

    /// A booted verity image: composefs's overlay on `/` with fs-verity
    /// required, under the initramfs's mounts.
    const MOUNTINFO: &str = "\
1 1 0:1 / / rw - rootfs rootfs rw
23 1 252:3 / /sysroot ro,relatime - ext4 /dev/vda3 rw
24 23 0:28 / / ro,relatime shared:1 - overlay composefs ro,lowerdir+=/run/ostree/.private/cfsroot-lower,datadir+=/sysroot/ostree/repo/objects,redirect_dir=on,metacopy=on,verity=require
25 24 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw
";

    #[test]
    fn reads_whether_the_root_requires_verity() {
        assert!(requires_verity(MOUNTINFO));
        // 0.13's image: composefs without verity.
        assert!(!requires_verity(&MOUNTINFO.replace(",verity=require", "")));
        // An XFS root, no composefs.
        assert!(!requires_verity(
            "1 1 253:0 / / rw,relatime - xfs /dev/vda3 rw,attr2\n"
        ));
        assert!(!requires_verity(""));
    }

    #[test]
    fn counts_the_kernels_refusals() {
        let kernel = "\
overlayfs: lower file 'ab/0123.file' has the wrong fs-verity digest
overlayfs: lower file 'cd/4567.file' has no fs-verity digest
overlayfs: metacopy file 'usr/bin/x' has no digest specified
";
        assert_eq!(refusals(kernel), (3, Some("ab/0123.file".into())));
        assert_eq!(refusals(""), (0, None));
        assert_eq!(refusals("EXT4-fs (vda3): mounted filesystem\n"), (0, None));
    }

    #[test]
    fn a_verified_root_says_so() {
        let seen = Seen {
            required: true,
            ..Seen::default()
        };
        let c = assess(Some(&status(State::Ready, "")), false, &seen);
        assert_eq!(c.level, Level::Ok);
        assert!(c.message.starts_with("verified: "), "{}", c.message);
    }

    #[test]
    fn a_refused_file_is_degraded_and_named() {
        let seen = Seen {
            required: true,
            refused: 2,
            first: Some("ab/0123.file".into()),
        };
        let c = assess(Some(&status(State::Ready, "")), false, &seen);
        assert_eq!(c.level, Level::Degraded);
        for what in [
            "2 of the image's files",
            "ab/0123.file",
            "#a-file-that-fails-verification",
        ] {
            assert!(c.message.contains(what), "{what}: {}", c.message);
        }
    }

    /// It says nothing about carrying traffic or being upgraded (#452).
    #[test]
    fn is_advisory() {
        assert!(sparewall_core::health::ADVISORY.contains(&CHECK));
    }
}
