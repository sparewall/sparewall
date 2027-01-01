//! Backups off the node (design: "The bundle").
//!
//! `sparewall backup` (and the timer that runs it on `backup.schedule`)
//! writes a bundle and, when `backup.repository` is set, sends it with
//! restic. The repository password is the `backup-password` cluster
//! secret, which also seals the secrets inside the bundle; repository
//! credentials (S3 keys and the like) are `KEY=value` lines in the secret
//! `backup.credentials` names. The timer is a transient systemd timer,
//! recreated whenever the schedule changes and at every start.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;
use sparewall_api::{BackupReply, FirewallError};
use sparewall_core::backup::{Last, PASSWORD_SECRET, Sources};
use sparewall_core::host::{BackupRepository, Restic, SshFiles, SystemdTimers, TimerSpec, Timers};
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::service::{Core, booted_image_digest, with_core, with_core_raw};

const TIMER: &str = "sparewall-backup";
const DEFAULT_SCHEDULE: &str = "hourly";
const ROUND: Duration = Duration::from_secs(60);

/// `KEY=value` lines (blank lines and `#` comments skipped, `export`
/// allowed) as environment variables; `what` names them in errors, which
/// give a line's number and never any of its text: that may be the secret.
pub(crate) fn credentials_env(what: &str, text: &str) -> Result<Vec<(String, String)>, String> {
    text.lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(i, l)| {
            let (k, v) = l
                .split_once('=')
                .ok_or_else(|| format!("{what} are KEY=value lines; line {} isn't", i + 1))?;
            let k = k.trim().trim_start_matches("export ").trim();
            if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!(
                    "{what}: line {} has no variable name before the =",
                    i + 1
                ));
            }
            Ok((k.to_string(), v.trim().to_string()))
        })
        .collect()
}

/// The lease file of the DHCP provider a document chooses, if it keeps
/// one the coordinator reads.
fn lease_file(doc: Option<&sparewall_config::Document>) -> Option<std::path::PathBuf> {
    use sparewall_config::providers::{Role, chosen, find};
    let name = chosen(doc?, Role::Dhcp)?;
    find(Role::Dhcp, name)?.state?.path.map(Into::into)
}

/// Where a backup's ssh files go: never on the disk.
const SSH_DIR: &str = "/run/sparewall/sftp";

/// Remove the keys a run that was cut short left. Before anything can
/// start another.
pub fn clear_ssh_files() {
    if let Err(e) = SshFiles::clear(Path::new(SSH_DIR)) {
        tracing::warn!(error = %e, "cannot remove an earlier backup's ssh keys in {SSH_DIR}");
    }
}

/// Write a bundle and send it to the repository, if one is configured.
pub async fn run(
    core: &Core,
    events: &broadcast::Sender<Value>,
    pair: &crate::peer::Pair,
) -> Result<BackupReply, FirewallError> {
    // One prune per pair is enough, and prune locks the repository: the
    // master's (or a standalone node's). The backup forgets without it.
    let prune = pair
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .role
        .as_deref()
        != Some("BACKUP");
    let made = with_core(core, events, |c| {
        let doc = c.active_document()?;
        let cfg = doc.as_ref().and_then(|d| d.backup.clone());
        let upload = match cfg.as_ref().filter(|b| b.enabled) {
            Some(b) if b.repository.is_some() => {
                let password = c.secret_get(PASSWORD_SECRET)?.ok_or_else(|| {
                    sparewall_core::Error::invalid(format!(
                        "backup.repository needs the repository password: \
                         sparewall secret set {PASSWORD_SECRET}"
                    ))
                })?;
                let env = match &b.credentials {
                    Some(r) => {
                        let name = r.strip_prefix("secret:").unwrap_or(r);
                        let v = c.secret_get(name)?.ok_or_else(|| {
                            sparewall_core::Error::invalid(format!(
                                "backup.credentials: no secret {name:?}"
                            ))
                        })?;
                        credentials_env("backup credentials", &String::from_utf8_lossy(&v))
                            .map_err(sparewall_core::Error::invalid)?
                    }
                    None => vec![],
                };
                let ssh =
                    match &b.ssh {
                        Some(s)
                            if b.repository
                                .as_deref()
                                .is_some_and(|r| r.starts_with("sftp:")) =>
                        {
                            let name = s.key.strip_prefix("secret:").unwrap_or(&s.key);
                            let key = c.secret_get(name)?.ok_or_else(|| {
                                sparewall_core::Error::invalid(format!(
                                    "backup.ssh.key: no secret {name:?}"
                                ))
                            })?;
                            // The key stays off the disk, and has a type that
                            // only ssh's own domain reads.
                            let dir = Path::new(SSH_DIR);
                            Some(SshFiles::write(dir, &key, &s.host_keys).map_err(|e| {
                                sparewall_core::Error::Apply(format!("{SSH_DIR}: {e}"))
                            })?)
                        }
                        _ => None,
                    };
                let repo = Restic {
                    repository: b.repository.clone().expect("matched"),
                    password,
                    env,
                    cache: c.store().root().join("restic-cache"),
                    ssh,
                };
                let keep = b
                    .effective_retention()
                    .map(|r| r.keep_flags())
                    .filter(|k| !k.is_empty());
                Some((repo, c.node().to_string(), keep))
            }
            _ => None,
        };
        let src = Sources {
            leases: lease_file(doc.as_ref()),
            out_dir: c.store().root().join("backups"),
            image_digest: booted_image_digest(),
        };
        let keep = cfg
            .and_then(|b| b.generations)
            .map_or(sparewall_core::backup::DEFAULT_GENERATIONS, |g| g as usize);
        let (path, digest) = c.backup(&src, keep)?;
        let secrets = sparewall_core::backup::manifest(&path)?.secrets;
        Ok((path, digest, secrets, upload))
    })
    .await;
    let (path, digest, secrets, upload) = match made {
        Ok(m) => m,
        Err(e) => {
            finish(core, events, None, None, Some(format!("{e:?}"))).await;
            return Err(e);
        }
    };
    let mut retained = None;
    let snapshot = match upload {
        Some((repo, node, keep)) => {
            let p = path.clone();
            let sent = tokio::task::spawn_blocking(move || {
                let id = send(&repo, &p, &node)?;
                // Only after a send that worked, and never failing it.
                let kept = keep.map(|k| retain(&repo, &node, &k, prune));
                Ok::<_, String>((id, kept))
            })
            .await
            .map(|r| {
                r.map(|(id, kept)| {
                    retained = kept;
                    id
                })
            });
            match sent {
                Ok(Ok(id)) => Some(id),
                Ok(Err(e)) => {
                    finish(core, events, Some(&path), None, Some(e.clone())).await;
                    return Err(FirewallError::ApplyFailed {
                        message: format!(
                            "the bundle {} was written but not sent: {e}",
                            path.display()
                        ),
                    });
                }
                Err(e) => {
                    let e = e.to_string();
                    finish(core, events, Some(&path), None, Some(e.clone())).await;
                    return Err(FirewallError::ApplyFailed { message: e });
                }
            }
        }
        None => None,
    };
    finish(core, events, Some(&path), snapshot.clone(), None).await;
    if let Some(r) = retained {
        record_retention(core, events, r).await;
    }
    Ok(BackupReply {
        path: path.display().to_string(),
        digest,
        snapshot,
        secrets,
    })
}

/// Compare a backup password with the stored one, in constant time over
/// their digests, and try it on the newest bundle's sealed secrets.
pub fn check_password(
    c: &mut sparewall_core::Coordinator<Box<dyn sparewall_core::System>>,
    password: &[u8],
) -> sparewall_api::CheckBackupPasswordReply {
    use sha2::{Digest, Sha256};
    let mut notes = Vec::new();
    let matches_stored = match c.secret_get(PASSWORD_SECRET) {
        Ok(Some(stored)) => {
            let (a, b) = (Sha256::digest(&stored), Sha256::digest(password));
            a.iter().zip(b.iter()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
        }
        Ok(None) => {
            notes.push(format!("no {PASSWORD_SECRET} is stored on this node"));
            false
        }
        Err(e) => {
            notes.push(format!("cannot read {PASSWORD_SECRET}: {e}"));
            false
        }
    };
    let dir = c.store().root().join("backups");
    let bundle = sparewall_core::backup::newest(&dir);
    let (opens_bundle, secrets) = match &bundle {
        None => {
            notes.push("no bundle on the node yet: write one with sparewall backup".into());
            (None, vec![])
        }
        // A bundle written without a password has nothing to open.
        Some(b) if sparewall_core::backup::manifest(b).is_ok_and(|m| m.secrets.is_empty()) => {
            notes.push(format!(
                "the newest bundle holds no secrets: it was written without a {PASSWORD_SECRET}"
            ));
            (None, vec![])
        }
        Some(b) => match sparewall_core::backup::check_password(b, password) {
            Ok(names) => (Some(true), names),
            Err(_) => (Some(false), vec![]),
        },
    };
    sparewall_api::CheckBackupPasswordReply {
        matches_stored,
        bundle: bundle.map(|b| b.display().to_string()),
        opens_bundle,
        secrets,
        notes,
    }
}

/// Record the run and report it in health.
async fn finish(
    core: &Core,
    events: &broadcast::Sender<Value>,
    bundle: Option<&Path>,
    snapshot: Option<String>,
    error: Option<String>,
) {
    let bundle = bundle.map(Path::to_path_buf);
    let _ = with_core_raw(core, events, move |c| {
        let last =
            sparewall_core::backup::record(c.store().root(), bundle.as_deref(), snapshot, error)?;
        let mut t = trouble();
        t.missed &= last.error.is_some();
        c.set_named_checks("backup", check(Some(&last), &t).into_iter().collect());
        Ok(())
    })
    .await;
}

/// What is wrong with the schedule, as [`schedule_loop`] found it: one
/// check has it and the last run, so that there's one `backup` in health
/// and in the metrics.
#[derive(Debug, Default)]
struct Trouble {
    /// The timer can't be set.
    timer: Option<String>,
    /// Runs that should have come didn't.
    missed: bool,
}

static TROUBLE: Mutex<Trouble> = Mutex::new(Trouble {
    timer: None,
    missed: false,
});

fn trouble() -> std::sync::MutexGuard<'static, Trouble> {
    TROUBLE.lock().unwrap_or_else(|p| p.into_inner())
}

/// The `backup` check; none before the first run, if nothing's wrong.
fn check(last: Option<&Last>, t: &Trouble) -> Option<Check> {
    let (level, message) = if let Some(e) = &t.timer {
        (Level::Degraded, format!("backup timer: {e}"))
    } else if let Some(e) = last.and_then(|l| l.error.as_ref()) {
        (Level::Degraded, format!("the last backup failed: {e}"))
    } else if t.missed {
        let since = match last {
            Some(l) => format!("since {}", l.time),
            None => "yet".into(),
        };
        (
            Level::Degraded,
            format!(
                "no backup {since}, though {MISSED} or more were due: \
                 see systemctl status sparewall-backup.timer"
            ),
        )
    } else {
        (Level::Ok, format!("last backup {}", last?.time))
    };
    Some(Check::new("backup", level, message))
}

/// How many runs in a row may be missed before health says so.
const MISSED: usize = 3;
/// For the timer's random delay (5 minutes) and the run itself. After a
/// start too: the timer catches up on a run missed while the node was off.
const GRACE: jiff::SignedDuration = jiff::SignedDuration::from_mins(15);

/// Since when the schedule applies, kept beside the backup record: a run
/// that came before says nothing about it, also after a restart.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Since {
    schedule: String,
    since: jiff::Timestamp,
}

impl Since {
    /// The start of `schedule`: the stored one, or `now` for a new one,
    /// backups turned on again, or a stored one in the future, as the
    /// clock was set back. `None` turns backups off.
    fn keep(root: &Path, schedule: Option<&str>, now: jiff::Timestamp) -> jiff::Timestamp {
        let p = root.join("backups").join("schedule.json");
        let Some(schedule) = schedule else {
            let _ = std::fs::remove_file(&p);
            return now;
        };
        let kept = std::fs::read(&p)
            .ok()
            .and_then(|b| serde_json::from_slice::<Since>(&b).ok())
            .filter(|s| s.schedule == schedule && s.since <= now);
        if let Some(k) = kept {
            return k.since;
        }
        let new = Since {
            schedule: schedule.into(),
            since: now,
        };
        let written = std::fs::create_dir_all(root.join("backups"))
            .map_err(|e| e.to_string())
            .and_then(|()| {
                sparewall_core::store::write_atomic(&p, &serde_json::to_vec(&new).expect("json"))
                    .map_err(|e| e.to_string())
            });
        if let Err(e) = written {
            tracing::warn!(error = %e, "cannot record the backup schedule's start");
        }
        now
    }
}

/// What runs are counted from: the last that worked, or the schedule's
/// start if that's later. A run in the future was under a wrong clock.
fn baseline(active: jiff::Timestamp, last: Option<&Last>, now: jiff::Timestamp) -> jiff::Timestamp {
    last.and_then(|l| l.success.as_ref())
        .and_then(|t| t.parse().ok())
        .filter(|t| *t <= now)
        .map_or(active, |t: jiff::Timestamp| t.max(active))
}

/// When backups count as missed: a while after the [`MISSED`]th time that
/// `next` gives after `since`. `None` if the schedule ends before.
fn due(
    since: jiff::Timestamp,
    next: impl Fn(jiff::Timestamp) -> Result<Option<jiff::Timestamp>, String>,
) -> Result<Option<jiff::Timestamp>, String> {
    let mut t = since;
    for _ in 0..MISSED {
        match next(t)? {
            Some(n) => t = n,
            None => return Ok(None),
        }
    }
    Ok(t.checked_add(GRACE).ok())
}

/// Send a bundle, initialising the repository on first use; returns the
/// snapshot ID.
fn send(repo: &dyn BackupRepository, bundle: &Path, node: &str) -> Result<String, String> {
    if !repo.exists()? {
        tracing::info!("initialising the backup repository");
        repo.init()?;
    }
    let id = repo.backup(bundle, &format!("sparewall-{node}.tar.gz"), node)?;
    tracing::info!(snapshot = %id, "sent the backup bundle");
    Ok(id)
}

/// Apply the retention rules to this node's own snapshots.
fn retain(
    repo: &dyn BackupRepository,
    node: &str,
    keep: &[String],
    prune: bool,
) -> Result<Retained, String> {
    let removed = repo.forget(node, keep, prune)?;
    tracing::info!(removed, prune, "applied the backup retention");
    Ok(Retained {
        removed,
        pruned: prune,
    })
}

/// What a retention run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retained {
    pub removed: usize,
    pub pruned: bool,
}

const RETENTION_CHECK: &str = "backup-retention";
const RETENTION_FILE: &str = "retention.json";

/// The last retention run, kept beside the backup record.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct RetentionRecord {
    pub time: String,
    pub error: Option<String>,
    /// The last run that worked.
    pub success: Option<String>,
}

fn retention_path(root: &Path) -> std::path::PathBuf {
    root.join("backups").join(RETENTION_FILE)
}

pub fn read_retention(root: &Path) -> Option<RetentionRecord> {
    serde_json::from_slice(&std::fs::read(retention_path(root)).ok()?).ok()
}

fn retention_check(r: &RetentionRecord) -> Check {
    match &r.error {
        // The snapshot is in the repository; only pruning stopped.
        Some(e) => Check::new(
            RETENTION_CHECK,
            Level::Degraded,
            format!(
                "the backup was sent, but the repository's old snapshots were not removed: {e}"
            ),
        ),
        None => Check::new(
            RETENTION_CHECK,
            Level::Ok,
            format!("retention applied {}", r.time),
        ),
    }
}

async fn record_retention(
    core: &Core,
    events: &broadcast::Sender<Value>,
    r: Result<Retained, String>,
) {
    let _ = with_core_raw(core, events, move |c| {
        let root = c.store().root().to_path_buf();
        let now = jiff::Timestamp::now().to_string();
        let prev = read_retention(&root).unwrap_or_default();
        let rec = match &r {
            Ok(_) => RetentionRecord {
                time: now.clone(),
                error: None,
                success: Some(now),
            },
            Err(e) => {
                tracing::warn!(error = %e, "backup retention failed");
                RetentionRecord {
                    time: now,
                    error: Some(e.clone()),
                    success: prev.success,
                }
            }
        };
        let p = retention_path(&root);
        if let Err(e) =
            sparewall_core::store::write_atomic(&p, &serde_json::to_vec(&rec).expect("json"))
        {
            tracing::warn!(error = %e, "cannot record the backup retention");
        }
        c.set_named_checks(RETENTION_CHECK, vec![retention_check(&rec)]);
        Ok(())
    })
    .await;
}

/// The retention's line of `/metrics`.
pub fn metrics(root: &Path) -> String {
    let Some(t) = read_retention(root)
        .and_then(|r| r.success)
        .and_then(|t| t.parse::<jiff::Timestamp>().ok())
    else {
        return String::new();
    };
    format!(
        "# HELP sparewall_backup_retention_last_success_timestamp_seconds When the repository's retention last ran without error.\n\
         # TYPE sparewall_backup_retention_last_success_timestamp_seconds gauge\n\
         sparewall_backup_retention_last_success_timestamp_seconds {}\n",
        t.as_second()
    )
}

/// Keep the backup timer in line with `backup.schedule`, and watch that
/// backups come.
pub async fn schedule_loop(core: Core, events: broadcast::Sender<Value>) {
    let _ = with_core_raw(&core, &events, |c| {
        if let Some(r) = read_retention(c.store().root()) {
            c.set_named_checks(RETENTION_CHECK, vec![retention_check(&r)]);
        }
        Ok(())
    })
    .await;
    let started = std::time::Instant::now();
    let mut current: Option<Option<String>> = None;
    // What the time after which backups are missed was worked out from,
    // and that time.
    let mut deadline: Option<((String, jiff::Timestamp), Option<jiff::Timestamp>)> = None;
    loop {
        let found = with_core_raw(&core, &events, |c| {
            let want = c
                .active_document()?
                .and_then(|d| d.backup)
                .filter(|b| b.enabled)
                .map(|b| b.schedule.unwrap_or_else(|| DEFAULT_SCHEDULE.into()));
            let root = c.store().root();
            let since = Since::keep(root, want.as_deref(), jiff::Timestamp::now());
            Ok((want, since, sparewall_core::backup::read_last(root)))
        })
        .await;
        let Ok((want, active, last)) = found else {
            tokio::time::sleep(ROUND).await;
            continue;
        };
        if current.as_ref() != Some(&want) || trouble().timer.is_some() {
            let w = want.clone();
            let set = tokio::task::spawn_blocking(move || set_timer(&SystemdTimers, w.as_deref()))
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
            let failed = set.err();
            match &failed {
                None => tracing::info!(schedule = ?want, "backup timer"),
                // Tried again each round, and said once.
                Some(e) if trouble().timer.as_ref() == Some(e) => {}
                Some(e) => tracing::warn!(error = %e, "cannot set the backup timer"),
            }
            trouble().timer = failed;
            current = Some(want.clone());
        }
        let missed = match &want {
            Some(expr) => {
                let since = baseline(active, last.as_ref(), jiff::Timestamp::now());
                let key = (expr.clone(), since);
                if deadline.as_ref().is_none_or(|(k, _)| *k != key) {
                    let e = expr.clone();
                    let at = tokio::task::spawn_blocking(move || {
                        due(since, |t| crate::schedule::next_after(&e, t))
                    })
                    .await;
                    // Asked again next round if it couldn't be told.
                    deadline = match at {
                        Ok(Ok(at)) => Some((key, at)),
                        _ => None,
                    };
                }
                let at = deadline.as_ref().and_then(|(_, at)| *at);
                started.elapsed() > GRACE.unsigned_abs()
                    && at.is_some_and(|at| at < jiff::Timestamp::now())
            }
            None => false,
        };
        let _ = with_core_raw(&core, &events, move |c| {
            // Read again: a run may have ended meanwhile.
            let last = sparewall_core::backup::read_last(c.store().root());
            let mut t = trouble();
            if missed && !t.missed {
                tracing::warn!("no backup for {MISSED} runs or more");
            }
            t.missed = missed;
            c.set_named_checks("backup", check(last.as_ref(), &t).into_iter().collect());
            Ok(())
        })
        .await;
        tokio::time::sleep(ROUND).await;
    }
}

/// Replace the backup timer with one on `calendar`, or none.
fn set_timer(timers: &dyn Timers, calendar: Option<&str>) -> Result<(), String> {
    timers
        .remove(TIMER)
        .map_err(|e| format!("cannot remove the old timer: {e}"))?;
    let Some(cal) = calendar else { return Ok(()) };
    timers.create(&TimerSpec {
        unit: TIMER.into(),
        description: "Sparewall backup".into(),
        calendar: cal.into(),
        command: ["/usr/bin/sparewall", "backup", "--quiet"]
            .map(String::from)
            .to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials() {
        assert_eq!(
            credentials_env(
                "backup credentials",
                "# s3\nAWS_ACCESS_KEY_ID=abc\nexport AWS_SECRET_ACCESS_KEY = x=y\n\n"
            )
            .unwrap(),
            [
                ("AWS_ACCESS_KEY_ID".to_string(), "abc".to_string()),
                ("AWS_SECRET_ACCESS_KEY".to_string(), "x=y".to_string())
            ]
        );
        assert!(credentials_env("c", "no equals sign").is_err());
        assert!(credentials_env("c", "BAD-NAME=1").is_err());
        // Another secret, put here by mistake or not, stays out of the error.
        for text in ["A=1\nc2VjcmV0/a+b=", "c2VjcmV0/a+b", "k:c2VjcmV0/a+b=="] {
            let e = credentials_env("c", text).unwrap_err();
            assert!(!e.contains("c2VjcmV0") && e.contains("line "), "{e}");
        }
    }

    /// A repository whose operations fail as told; records the calls.
    #[derive(Default)]
    struct FakeRepo {
        exists: Option<Result<bool, String>>,
        init: Option<String>,
        backup: Option<String>,
        forget: Option<String>,
        calls: Mutex<Vec<String>>,
    }

    impl BackupRepository for FakeRepo {
        fn exists(&self) -> Result<bool, String> {
            self.calls.lock().unwrap().push("exists".into());
            self.exists.clone().unwrap_or(Ok(true))
        }
        fn init(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("init".into());
            self.init.clone().map_or(Ok(()), Err)
        }
        fn backup(&self, bundle: &Path, name: &str, host: &str) -> Result<String, String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("backup {} {name} {host}", bundle.display()));
            self.backup.clone().map_or(Ok("snap1".into()), Err)
        }
        fn forget(&self, host: &str, keep: &[String], prune: bool) -> Result<usize, String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("forget {host} {} prune={prune}", keep.join(" ")));
            self.forget.clone().map_or(Ok(3), Err)
        }
    }

    /// #140: retention forgets this node's own snapshots with the keep
    /// rules, prunes only where asked, and its failure is its own.
    #[test]
    fn retention() {
        let keep = ["--keep-daily=7".to_string()];
        let r = FakeRepo::default();
        assert_eq!(
            retain(&r, "fw1", &keep, true),
            Ok(Retained {
                removed: 3,
                pruned: true
            })
        );
        assert_eq!(
            *r.calls.lock().unwrap(),
            ["forget fw1 --keep-daily=7 prune=true"]
        );
        let r = FakeRepo::default();
        retain(&r, "fw2", &keep, false).unwrap();
        assert_eq!(
            *r.calls.lock().unwrap(),
            ["forget fw2 --keep-daily=7 prune=false"]
        );
        let r = FakeRepo {
            forget: Some("restic forget: repository is already locked".into()),
            ..Default::default()
        };
        let e = retain(&r, "fw1", &keep, true).unwrap_err();
        let c = retention_check(&RetentionRecord {
            time: "t2".into(),
            error: Some(e),
            success: Some("t1".into()),
        });
        assert_eq!(c.level, Level::Degraded);
        assert!(
            c.message.starts_with("the backup was sent, but"),
            "{}",
            c.message
        );
        assert_eq!(
            retention_check(&RetentionRecord {
                time: "t".into(),
                error: None,
                success: Some("t".into())
            })
            .level,
            Level::Ok
        );
    }

    #[test]
    fn retention_metric_follows_the_last_success() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(metrics(dir.path()), "");
        std::fs::create_dir_all(dir.path().join("backups")).unwrap();
        std::fs::write(
            retention_path(dir.path()),
            r#"{"time":"2026-11-02T01:00:00Z","error":"locked","success":"2026-11-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(
            metrics(dir.path())
                .contains("sparewall_backup_retention_last_success_timestamp_seconds 1793491200\n")
        );
    }

    /// #12: each restic failure stops the send with its own error, and a
    /// new repository is initialised once before the first backup.
    #[test]
    fn backup_send_failures() {
        let b = Path::new("/b.tar.gz");
        let calls = |r: &FakeRepo| r.calls.lock().unwrap().clone();
        let r = FakeRepo::default();
        assert_eq!(send(&r, b, "fw1"), Ok("snap1".into()));
        assert_eq!(
            calls(&r),
            ["exists", "backup /b.tar.gz sparewall-fw1.tar.gz fw1"]
        );

        let r = FakeRepo {
            exists: Some(Ok(false)),
            ..Default::default()
        };
        assert_eq!(send(&r, b, "fw1"), Ok("snap1".into()));
        assert_eq!(calls(&r)[..2], ["exists", "init"]);

        let r = FakeRepo {
            exists: Some(Err("restic: wrong password".into())),
            ..Default::default()
        };
        assert_eq!(send(&r, b, "fw1"), Err("restic: wrong password".into()));
        assert_eq!(calls(&r), ["exists"]);

        let r = FakeRepo {
            exists: Some(Ok(false)),
            init: Some("restic init: no space".into()),
            ..Default::default()
        };
        assert_eq!(send(&r, b, "fw1"), Err("restic init: no space".into()));
        assert_eq!(calls(&r), ["exists", "init"]);

        let r = FakeRepo {
            backup: Some("restic backup: timeout".into()),
            ..Default::default()
        };
        assert_eq!(send(&r, b, "fw1"), Err("restic backup: timeout".into()));

        // A failed run is reported in health as degraded, naming the error.
        let c = check(
            Some(&sparewall_core::backup::Last {
                time: "t".into(),
                bundle: None,
                snapshot: None,
                error: Some("restic backup: timeout".into()),
                success: None,
            }),
            &Trouble::default(),
        )
        .unwrap();
        assert_eq!(c.level, Level::Degraded);
        assert!(
            c.message.contains("restic backup: timeout"),
            "{}",
            c.message
        );
    }

    #[derive(Default)]
    struct FakeTimers {
        fail: Option<String>,
        remove_fails: Option<String>,
        calls: Mutex<Vec<String>>,
    }

    impl Timers for FakeTimers {
        fn remove(&self, unit: &str) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("remove {unit}"));
            self.remove_fails.clone().map_or(Ok(()), Err)
        }
        fn create(&self, t: &TimerSpec) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!(
                "create {} {} {}",
                t.unit,
                t.calendar,
                t.command.join(" ")
            ));
            self.fail.clone().map_or(Ok(()), Err)
        }
    }

    /// One check has the last run and the schedule's trouble (#596).
    #[test]
    fn the_check_says_what_is_wrong() {
        let last = |error: Option<&str>| Last {
            time: "2026-12-31T01:00:00Z".into(),
            bundle: None,
            snapshot: None,
            error: error.map(String::from),
            success: None,
        };
        let t = |timer: Option<&str>, missed| Trouble {
            timer: timer.map(String::from),
            missed,
        };
        let said = |l: Option<&Last>, t: &Trouble| check(l, t).map(|c| (c.level, c.message));
        assert_eq!(said(None, &t(None, false)), None);
        let (level, m) = said(Some(&last(None)), &t(None, false)).unwrap();
        assert_eq!(
            (level, m.as_str()),
            (Level::Ok, "last backup 2026-12-31T01:00:00Z")
        );
        for (l, t, want) in [
            (
                Some(last(None)),
                t(Some("denied"), false),
                "backup timer: denied",
            ),
            (
                Some(last(Some("no route"))),
                t(None, true),
                "failed: no route",
            ),
            (
                Some(last(None)),
                t(None, true),
                "since 2026-12-31T01:00:00Z",
            ),
            (None, t(None, true), "no backup yet"),
        ] {
            let (level, m) = said(l.as_ref(), &t).unwrap();
            assert_eq!(level, Level::Degraded);
            assert!(m.contains(want), "{m}");
        }
    }

    #[test]
    fn runs_are_counted_from_the_schedules_start() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let t = |h: &str| -> jiff::Timestamp { format!("2026-12-31T{h}:00Z").parse().unwrap() };
        let last = |h: &str| Last {
            time: t(h).to_string(),
            bundle: None,
            snapshot: None,
            error: None,
            success: Some(t(h).to_string()),
        };
        let keep = |s, h| Since::keep(root, s, t(h));
        assert_eq!(keep(Some("weekly"), "01:00"), t("01:00"));
        assert_eq!(keep(Some("weekly"), "02:00"), t("01:00"), "kept");
        // Changed, then read again as after a restart: the old success
        // doesn't make the new schedule's runs missed.
        assert_eq!(keep(Some("hourly"), "03:00"), t("03:00"));
        let active = keep(Some("hourly"), "03:20");
        assert_eq!(
            baseline(active, Some(&last("00:10")), t("03:20")),
            t("03:00")
        );
        assert_eq!(
            baseline(active, Some(&last("03:10")), t("03:20")),
            t("03:10")
        );
        assert_eq!(baseline(active, None, t("03:20")), t("03:00"));
        // Turned off and on again.
        keep(None, "04:00");
        assert_eq!(keep(Some("hourly"), "05:00"), t("05:00"));
        // The clock was set back: neither counts any more.
        let active = keep(Some("hourly"), "02:00");
        assert_eq!(active, t("02:00"));
        assert_eq!(
            baseline(active, Some(&last("05:30")), t("02:30")),
            t("02:00")
        );
    }

    /// Missed after the third run that didn't come, whatever the schedule.
    #[test]
    fn backups_are_missed_after_three_runs() {
        let since: jiff::Timestamp = "2026-12-31T01:20:00Z".parse().unwrap();
        let hourly = |t: jiff::Timestamp| {
            let s = t.as_second();
            Ok(Some(
                jiff::Timestamp::from_second(s - s % 3600 + 3600).unwrap(),
            ))
        };
        let at: jiff::Timestamp = "2026-12-31T04:15:00Z".parse().unwrap();
        assert_eq!(due(since, hourly), Ok(Some(at)));
        assert_eq!(due(since, |_| Ok(None)), Ok(None));
        assert_eq!(due(since, |_| Err("no".into())), Err("no".into()));
    }

    /// The timer is replaced, removed when backups are off, and a bad
    /// schedule's error is returned.
    #[test]
    fn backup_timer() {
        let t = FakeTimers::default();
        set_timer(&t, Some("daily")).unwrap();
        set_timer(&t, None).unwrap();
        assert_eq!(
            *t.calls.lock().unwrap(),
            [
                "remove sparewall-backup",
                "create sparewall-backup daily /usr/bin/sparewall backup --quiet",
                "remove sparewall-backup",
            ]
        );
        let t = FakeTimers {
            fail: Some("bad calendar".into()),
            ..Default::default()
        };
        assert_eq!(set_timer(&t, Some("never")), Err("bad calendar".into()));

        // The old timer cannot be stopped: reported, nothing new created
        // (also when turning backups off).
        let t = FakeTimers {
            remove_fails: Some("Access denied".into()),
            ..Default::default()
        };
        for cal in [Some("daily"), None] {
            assert_eq!(
                set_timer(&t, cal),
                Err("cannot remove the old timer: Access denied".into())
            );
        }
        assert!(
            t.calls
                .lock()
                .unwrap()
                .iter()
                .all(|c| c.starts_with("remove"))
        );
    }
}
