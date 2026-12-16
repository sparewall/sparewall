//! The `verified-boot` health check (#526): whether this node's disk is
//! ready for an image that requires fs-verity (#327), from what
//! `sparewall-verity-ready` found at boot.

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
const DOCS: &str =
    "https://github.com/sparewall/sparewall/blob/main/docs/operations.md#moving-to-ext4";

pub fn assess(s: Option<&Status>) -> Check {
    let Some(s) = s else {
        return Check::new(
            CHECK,
            Level::Degraded,
            "not checked yet: sparewall-verity-ready.service has not run",
        );
    };
    match s.state {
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

fn current(path: &Path) -> Check {
    let s = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Status>(&b).ok());
    assess(s.as_ref())
}

pub async fn verity_loop(core: Core, events: broadcast::Sender<Value>) {
    loop {
        let check = tokio::task::spawn_blocking(|| current(Path::new(PATH)))
            .await
            .unwrap_or_else(|_| assess(None));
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
        let c = assess(Some(&status(State::Ready, "")));
        assert_eq!(c.level, Level::Ok);
        assert_eq!(c.message, "ready: ext4, with fs-verity on all 100 objects");
    }

    #[test]
    fn xfs_is_told_to_rebuild() {
        let c = assess(Some(&status(
            State::Unsupported,
            "the root filesystem is xfs, which has no fs-verity",
        )));
        assert_eq!(c.level, Level::Degraded);
        for what in ["xfs", "rebuild it from 0.13.0", "#moving-to-ext4"] {
            assert!(c.message.contains(what), "{what}: {}", c.message);
        }
    }

    #[test]
    fn incomplete_says_why_and_counts() {
        let c = assess(Some(&status(State::Incomplete, "an upgrade held the lock")));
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
        assert!(current(&p).message.contains("has not run"));
        std::fs::write(
            &p,
            serde_json::to_string(&status(State::Ready, "")).unwrap(),
        )
        .unwrap();
        assert_eq!(current(&p).level, Level::Ok);
        std::fs::write(&p, "not json").unwrap();
        assert_eq!(current(&p).level, Level::Degraded);
    }

    /// It says nothing about carrying traffic or being upgraded (#452).
    #[test]
    fn is_advisory() {
        assert!(sparewall_core::health::ADVISORY.contains(&CHECK));
    }
}
