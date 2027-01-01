//! Host operations the daemon's orchestration needs beyond [`System`]:
//! conntrackd transitions, restic, systemd timers, RFC 2136 DNS updates
//! and lego. Each is a narrow trait at the level of the operation, with
//! its failure model in the signature, so the orchestration around it
//! (failover, backup, certificate challenges) is tested against fakes.
//! The implementations here run the real commands.
//!
//! [`System`]: crate::System

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::hostop::{HostOp, UnitAction};
use crate::linux::host_op;

/// One conntrackd command in a VRRP transition (the primary-backup
/// sequence shipped with conntrack-tools).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConntrackStep {
    /// `-c`: commit the external cache (the peer's state) to the kernel.
    Commit,
    /// `-f`: flush the internal and external caches.
    Flush,
    /// `-R`: resync the internal cache with the kernel table.
    Resync,
    /// `-B`: send a bulk update to the peer.
    BulkSend,
    /// `-n`: ask the peer for a full resync.
    RequestResync,
    /// `-t`: shorten kernel timers so stale entries expire.
    ShortenTimers,
}

impl ConntrackStep {
    pub fn flag(self) -> &'static str {
        match self {
            ConntrackStep::Commit => "-c",
            ConntrackStep::Flush => "-f",
            ConntrackStep::Resync => "-R",
            ConntrackStep::BulkSend => "-B",
            ConntrackStep::RequestResync => "-n",
            ConntrackStep::ShortenTimers => "-t",
        }
    }
}

/// conntrackd, the connection-state sync daemon.
pub trait Conntrackd: Send + Sync {
    /// Whether conntrackd is configured on this node (a pair).
    fn configured(&self) -> bool;
    /// Run one step; an error says why it failed.
    fn run(&self, step: ConntrackStep) -> Result<(), String>;
}

/// conntrackd through its command line, with the rendered configuration.
pub struct HostConntrackd {
    pub conf: PathBuf,
}

impl Conntrackd for HostConntrackd {
    fn configured(&self) -> bool {
        self.conf.exists()
    }

    fn run(&self, step: ConntrackStep) -> Result<(), String> {
        let out = Command::new("conntrackd")
            .arg("-C")
            .arg(&self.conf)
            .arg(step.flag())
            .output()
            .map_err(|e| format!("cannot run conntrackd: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

/// A backup repository.
pub trait BackupRepository: Send + Sync {
    /// Whether the repository has been initialised.
    fn exists(&self) -> Result<bool, String>;
    fn init(&self) -> Result<(), String>;
    /// Store `bundle` as `filename` for `host`; returns the snapshot ID.
    fn backup(&self, bundle: &Path, filename: &str, host: &str) -> Result<String, String>;
    /// Forget `host`'s snapshots that `keep` (restic's `--keep-*` flags)
    /// does not keep, and with `prune` remove the data nothing refers to
    /// any more; returns how many snapshots it removed (#140).
    fn forget(&self, host: &str, keep: &[String], prune: bool) -> Result<usize, String>;
}

/// How long restic waits for another client's repository lock (the pair's
/// other node, backing up or pruning at the same minute) before giving up.
pub const RETRY_LOCK: &str = "--retry-lock=10m";

/// A restic repository.
pub struct Restic {
    pub repository: String,
    pub password: Vec<u8>,
    /// Repository credentials (`AWS_ACCESS_KEY_ID` and the like).
    pub env: Vec<(String, String)>,
    pub cache: PathBuf,
    /// For the ssh that an `sftp:` repository goes through.
    pub ssh: Option<SshFiles>,
}

/// The name the server's host keys go by, whatever the repository calls it.
const BACKUP_SERVER: &str = "sparewall-backup";

/// The files ssh needs for a backup to an `sftp:` repository, for as long
/// as this lives: its settings, the node's key and the server's, and what
/// ssh says. (restic passes that on, but may miss it when ssh ends early.)
pub struct SshFiles(tempfile::TempDir);

impl SshFiles {
    /// In a directory of their own under `dir`, which is made, but not its
    /// parent: without the runtime directory there's no place for a key.
    pub fn write(dir: &Path, key: &[u8], host_keys: &[String]) -> std::io::Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        match std::fs::create_dir(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let d = tempfile::Builder::new()
            .prefix("run-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(dir)?;
        let put = |name: &str, text: &[u8]| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(d.path().join(name))?
                .write_all(text)
        };
        // ssh doesn't read a key without the newline at its end, which a
        // paste into `sparewall secret set` may have lost.
        let mut key = key.trim_ascii_end().to_vec();
        key.push(b'\n');
        put("key", &key)?;
        let known: String = host_keys
            .iter()
            .map(|k| format!("{BACKUP_SERVER} {k}\n"))
            .collect();
        put("known_hosts", known.as_bytes())?;
        put("config", Self::config(d.path()).as_bytes())?;
        put("log", b"")?;
        Ok(SshFiles(d))
    }

    /// Remove what runs that were cut short left under `dir`.
    pub fn clear(dir: &Path) -> std::io::Result<()> {
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Nothing of the system's ssh settings but its choice of ciphers, and
    /// never a question.
    fn config(d: &Path) -> String {
        let d = d.display();
        format!(
            "# Written by sparewalld for one backup (backup.ssh).\n\
             Host *\n\
             \x20 BatchMode yes\n\
             \x20 IdentityFile {d}/key\n\
             \x20 IdentitiesOnly yes\n\
             \x20 IdentityAgent none\n\
             \x20 PreferredAuthentications publickey\n\
             \x20 HostKeyAlias {BACKUP_SERVER}\n\
             \x20 UserKnownHostsFile {d}/known_hosts\n\
             \x20 GlobalKnownHostsFile /dev/null\n\
             \x20 StrictHostKeyChecking yes\n\
             \x20 UpdateHostKeys no\n\
             \x20 ConnectTimeout 30\n\
             \x20 ServerAliveInterval 15\n\
             \x20 ServerAliveCountMax 8\n\
             Include /etc/crypto-policies/back-ends/openssh.config\n"
        )
    }

    /// ssh's arguments, as restic's option `sftp.args` takes them.
    fn args(&self) -> String {
        let d = self.0.path().display();
        format!("-F {d}/config -E {d}/log")
    }

    /// What ssh said since the last time this was asked.
    fn said(&self) -> String {
        let log = self.0.path().join("log");
        let text = std::fs::read(&log).unwrap_or_default();
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&log);
        String::from_utf8_lossy(&text).into_owned()
    }
}

impl Restic {
    fn run(&self, args: &[&str], stdin: Option<&Path>) -> Result<(i32, String), String> {
        let (code, text) = self.restic(args, stdin)?;
        let said = self.ssh.as_ref().map(SshFiles::said).unwrap_or_default();
        Ok((
            code,
            if code == 0 {
                text
            } else {
                with_ssh(text, &said)
            },
        ))
    }

    fn restic(&self, args: &[&str], stdin: Option<&Path>) -> Result<(i32, String), String> {
        let mut cmd = Command::new("restic");
        cmd.arg("--cache-dir")
            .arg(&self.cache)
            .args(
                self.ssh
                    .iter()
                    .flat_map(|s| ["-o".to_string(), format!("sftp.args={}", s.args())]),
            )
            .args(args)
            .env("RESTIC_REPOSITORY", &self.repository)
            .env(
                "RESTIC_PASSWORD",
                String::from_utf8_lossy(&self.password).as_ref(),
            )
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| format!("restic: {e}"))?;
        if let Some(p) = stdin {
            let data = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let mut w = child.stdin.take().expect("piped");
            // A writer thread, so a full stdout pipe cannot deadlock us.
            let t = std::thread::spawn(move || w.write_all(&data));
            let out = child
                .wait_with_output()
                .map_err(|e| format!("restic: {e}"))?;
            let _ = t.join();
            return Ok(outcome(out));
        }
        Ok(outcome(
            child
                .wait_with_output()
                .map_err(|e| format!("restic: {e}"))?,
        ))
    }
}

fn outcome(out: Output) -> (i32, String) {
    let code = out.status.code().unwrap_or(-1);
    let text = if code == 0 { out.stdout } else { out.stderr };
    (code, String::from_utf8_lossy(&text).trim().to_string())
}

/// restic's error with what stopped ssh, in terms of `backup.ssh` where
/// that is it: ssh's own words are for someone at a terminal, and name
/// files that are gone by now.
fn with_ssh(error: String, said: &str) -> String {
    let lines = || said.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines().any(|l| l.starts_with("Host key verification failed")) {
        let sent = lines()
            .find(|l| l.starts_with("SHA256:"))
            .map(|l| format!(" ({})", l.trim_end_matches('.')))
            .unwrap_or_default();
        return format!("the server's host key{sent} is not one of backup.ssh.host_keys");
    }
    if let Some(l) = lines().find(|l| l.starts_with("Load key ")) {
        let why = l.rsplit("\": ").next().unwrap_or(l);
        return format!(
            "ssh cannot use backup.ssh.key ({why}): it needs a private key without a passphrase"
        );
    }
    if let Some(l) = lines().find(|l| l.contains("Permission denied (")) {
        return format!("the server refused backup.ssh.key ({l})");
    }
    match lines().next_back() {
        Some(l) => format!("{error} ({l})"),
        None => error,
    }
}

impl BackupRepository for Restic {
    fn exists(&self) -> Result<bool, String> {
        // A missing repository: exit code 10 since restic 0.17, only the
        // message before.
        match self.run(&["cat", "config"], None)? {
            (0, _) => Ok(true),
            (c, e) if c == 10 || e.contains("Is there a repository at the following location") => {
                Ok(false)
            }
            (_, e) => Err(format!("restic: {e}")),
        }
    }

    fn init(&self) -> Result<(), String> {
        match self.run(&["init"], None)? {
            (0, _) => Ok(()),
            (_, e) => Err(format!("restic init: {e}")),
        }
    }

    fn backup(&self, bundle: &Path, filename: &str, host: &str) -> Result<String, String> {
        match self.run(
            &[
                "backup",
                RETRY_LOCK,
                "--json",
                "--host",
                host,
                "--tag",
                "sparewall",
                "--stdin",
                "--stdin-filename",
                filename,
            ],
            Some(bundle),
        )? {
            (0, out) => Ok(out
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .find(|v| v["message_type"] == "summary")
                .and_then(|v| v["snapshot_id"].as_str().map(str::to_string))
                .unwrap_or_default()),
            (_, e) => Err(format!("restic backup: {e}")),
        }
    }

    fn forget(&self, host: &str, keep: &[String], prune: bool) -> Result<usize, String> {
        if keep.is_empty() {
            return Err("no keep rule: refusing to forget every snapshot".into());
        }
        let mut args = vec![
            "forget",
            RETRY_LOCK,
            "--json",
            "--host",
            host,
            "--tag",
            "sparewall",
        ];
        args.extend(keep.iter().map(String::as_str));
        if prune {
            args.push("--prune");
        }
        match self.run(&args, None)? {
            // A JSON array of groups, each with what it removes; with
            // --prune, prune's own report follows on later lines.
            (0, out) => Ok(out
                .lines()
                .find_map(|l| {
                    serde_json::from_str::<serde_json::Value>(l)
                        .ok()
                        .filter(|v| v.is_array())
                })
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default()
                .iter()
                .map(|g| g["remove"].as_array().map_or(0, Vec::len))
                .sum()),
            (_, e) => Err(format!("restic forget: {e}")),
        }
    }
}

/// A calendar timer that runs a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerSpec {
    /// The unit name, without `.timer`.
    pub unit: String,
    pub description: String,
    /// A systemd calendar expression (`hourly`, `*-*-* 03:00`).
    pub calendar: String,
    pub command: Vec<String>,
}

/// Transient systemd timers.
pub trait Timers: Send + Sync {
    /// Stop and forget the timer and its service. A timer that does not
    /// exist is already removed; any other failure is returned.
    fn remove(&self, unit: &str) -> Result<(), String>;
    fn create(&self, timer: &TimerSpec) -> Result<(), String>;
}

/// Timers made with `systemd-run`, outside the daemon's sandbox.
pub struct SystemdTimers;

impl Timers for SystemdTimers {
    fn remove(&self, unit: &str) -> Result<(), String> {
        match host_op(&HostOp::TimerStop { unit: unit.into() }) {
            Err(e) if !e.to_string().contains("not loaded") => return Err(e.to_string()),
            _ => {}
        }
        // Only clears a failed state; nothing to report if there is none.
        let _ = host_op(&HostOp::TimerResetFailed { unit: unit.into() });
        Ok(())
    }

    fn create(&self, t: &TimerSpec) -> Result<(), String> {
        host_op(&HostOp::TimerCreate {
            unit: t.unit.clone(),
            description: t.description.clone(),
            calendar: t.calendar.clone(),
            command: t.command.clone(),
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
}

/// A DNS zone that takes TXT updates, for ACME dns-01 challenges.
pub trait DnsZone: Send + Sync {
    /// Replace the TXT records at `record` with `value`.
    fn set_txt(&self, record: &str, value: &str) -> Result<(), String>;
    /// Remove the TXT records at `record`.
    fn delete_txt(&self, record: &str) -> Result<(), String>;
    /// The TXT values the authoritative server answers for `record`.
    fn txt(&self, record: &str) -> Result<Vec<String>, String>;
    /// The server, for messages.
    fn server(&self) -> &str;
}

/// lego, the ACME client that speaks to hosted DNS APIs (Google Cloud DNS,
/// Cloudflare, Route 53 and many more), for DNS-01 challenges the
/// coordinator cannot publish itself. It runs a whole order.
pub trait Lego: Send + Sync {
    /// Run `lego ARGS` with its data directory, `data`, at `/data` and the
    /// variables in `env_file` (credentials included) in its environment.
    fn run(&self, data: &Path, env_file: &Path, args: &[String]) -> Result<(), String>;
}

/// lego in its provider image, run by podman outside the coordinator's
/// sandbox.
pub struct LegoContainer {
    pub image: String,
}

impl LegoContainer {
    /// The image the node ships (`SPAREWALL_LEGO_IMAGE` overrides it).
    pub fn shipped() -> Result<LegoContainer, String> {
        crate::hostop::lego_image().map(|image| LegoContainer { image })
    }
}

impl Lego for LegoContainer {
    fn run(&self, data: &Path, env_file: &Path, args: &[String]) -> Result<(), String> {
        host_op(&HostOp::Lego {
            image: self.image.clone(),
            data: data.display().to_string(),
            env_file: env_file.display().to_string(),
            args: args.to_vec(),
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
}

/// RFC 2136 dynamic updates with `nsupdate`, read back with `dig`.
pub struct Rfc2136 {
    /// `host` or `host:port`.
    pub server: String,
    pub zone: Option<String>,
    /// `algorithm:name:secret`, as `nsupdate -y` takes it.
    pub tsig: String,
}

impl Rfc2136 {
    fn update(&self, record: &str, value: Option<&str>) -> Result<(), String> {
        let mut script = format!("server {}\n", self.server.replace(':', " "));
        if let Some(z) = &self.zone {
            script.push_str(&format!("zone {z}\n"));
        }
        script.push_str(&format!("update delete {record}. TXT\n"));
        if let Some(v) = value {
            script.push_str(&format!("update add {record}. 60 TXT \"{v}\"\n"));
        }
        script.push_str("send\n");
        let mut child = Command::new("nsupdate")
            .args(["-y", &self.tsig])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("nsupdate: {e}"))?;
        child
            .stdin
            .take()
            .expect("piped")
            .write_all(script.as_bytes())
            .map_err(|e| format!("nsupdate: {e}"))?;
        let out = child
            .wait_with_output()
            .map_err(|e| format!("nsupdate: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "nsupdate: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

impl DnsZone for Rfc2136 {
    fn set_txt(&self, record: &str, value: &str) -> Result<(), String> {
        self.update(record, Some(value))
    }

    fn delete_txt(&self, record: &str) -> Result<(), String> {
        self.update(record, None)
    }

    fn txt(&self, record: &str) -> Result<Vec<String>, String> {
        let (host, port) = self.server.split_once(':').unwrap_or((&self.server, "53"));
        let out = Command::new("dig")
            .args(["+short", "-p", port, &format!("@{host}"), "TXT", record])
            .output()
            .map_err(|e| format!("dig: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "dig: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().trim_matches('"').to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    fn server(&self) -> &str {
        &self.server
    }
}

/// What an OS upgrade does on this node: stage an image, reboot, and hand
/// the gateway addresses over by stopping keepalived.
pub trait UpgradeHost: Send + Sync {
    /// Stage `image` for the next boot. Returns the staged image, or
    /// `None` when the node already runs the newest one.
    fn stage(&self, image: &str) -> Result<Option<String>, String>;
    /// Download `image` and stage it without queueing it: a reboot
    /// discards it until [`Self::apply_downloaded`] queues it. Returns the
    /// downloaded image, or `None` when the node already runs the newest
    /// one (#175).
    fn download(&self, image: &str) -> Result<Option<String>, String>;
    /// Queue what [`Self::download`] staged for the next boot, without the
    /// network.
    fn apply_downloaded(&self) -> Result<(), String>;
    /// Remove what [`Self::download`] staged, if it's still `image`
    /// (`reference@digest`).
    fn discard(&self, image: &str) -> Result<(), String>;
    /// The booted image as `reference@digest`, if bootc says.
    fn booted(&self) -> Option<String>;
    /// Reboot in a few seconds, after the caller's reply has gone out.
    fn reboot_soon(&self) -> Result<(), String>;
    /// Queue keepalived's stop without waiting for the job.
    fn stop_keepalived(&self) -> Result<(), String>;
    /// keepalived's `ActiveState` (`active`, `deactivating`, `inactive`…).
    fn keepalived_state(&self) -> Result<String, String>;
    fn start_keepalived(&self) -> Result<(), String>;
}

/// bootc and systemctl, outside the daemon's sandbox.
pub struct HostUpgrade;

fn host(op: HostOp) -> Result<String, String> {
    host_op(&op).map_err(|e| e.to_string())
}

/// `bootc status` as JSON.
pub fn bootc_status() -> Option<serde_json::Value> {
    serde_json::from_str(&host(HostOp::BootcStatus).ok()?).ok()
}

/// The bootc command that stages `image`, given `bootc status`. `switch`
/// to a reference the node already tracks does nothing ("Image
/// specification is unchanged"), so a node that tracks it, with the
/// signature policy enforced, `upgrade`s instead (#116).
pub fn stage_args<'a>(status: Option<&serde_json::Value>, image: &'a str) -> Vec<&'a str> {
    let spec = status.map(|s| &s["spec"]["image"]);
    let tracked = spec.is_some_and(|s| {
        s["image"].as_str() == Some(image) && s["signature"].as_str() == Some("containerPolicy")
    });
    if tracked {
        vec!["upgrade"]
    } else {
        vec!["switch", "--enforce-container-sigpolicy", image]
    }
}

/// The operation that stages `image` ([`stage_args`]), optionally only
/// downloading it.
fn stage_op(status: Option<&serde_json::Value>, image: &str, download_only: bool) -> HostOp {
    let switch = stage_args(status, image).first() == Some(&"switch");
    HostOp::BootcStage {
        image: switch.then(|| image.to_string()),
        download_only,
    }
}

/// The staged image as `reference@digest`, if one is staged.
fn staged_image(image: &str) -> Result<Option<String>, String> {
    let st = bootc_status().ok_or("cannot read bootc status")?;
    let staged = &st["status"]["staged"]["image"];
    Ok(staged["imageDigest"]
        .as_str()
        .map(|d| format!("{}@{d}", staged["image"]["image"].as_str().unwrap_or(image))))
}

/// What a download of `image` left staged, from `bootc status` and the
/// download's own output: `None` if nothing is staged (the node runs the
/// newest image). A deployment staged before is not this download unless
/// it is the image bootc just resolved: one of another image, or of this
/// tag at an older digest (tags move), would be rebooted into, so it is
/// refused (#175). That holds for a download-only deployment too: one left
/// by an earlier run stays when bootc finds nothing new.
pub fn downloaded(
    status: &serde_json::Value,
    image: &str,
    output: &str,
) -> Result<Option<String>, String> {
    let staged = &status["status"]["staged"];
    if staged.is_null() {
        return Ok(None);
    }
    let reference = staged["image"]["image"]["image"]
        .as_str()
        .unwrap_or_default();
    let digest = staged["image"]["imageDigest"].as_str().unwrap_or_default();
    if reference != image || digest.is_empty() {
        return Err(format!(
            "another deployment is staged ({}@{}); remove it (ostree admin undeploy 0) or reboot into it first",
            if reference.is_empty() {
                "unknown"
            } else {
                reference
            },
            if digest.is_empty() { "?" } else { digest }
        ));
    }
    if !output.contains(digest) {
        return Err(format!(
            "a deployment of {reference}@{digest} is already staged, not the image just resolved; \
             remove it (ostree admin undeploy 0) or reboot into it first"
        ));
    }
    Ok(Some(format!("{reference}@{digest}")))
}

impl UpgradeHost for HostUpgrade {
    fn stage(&self, image: &str) -> Result<Option<String>, String> {
        host(stage_op(bootc_status().as_ref(), image, false))?;
        staged_image(image)
    }

    fn download(&self, image: &str) -> Result<Option<String>, String> {
        let out = host(stage_op(bootc_status().as_ref(), image, true))?;
        downloaded(
            &bootc_status().ok_or("cannot read bootc status")?,
            image,
            &out,
        )
    }

    fn apply_downloaded(&self) -> Result<(), String> {
        host(HostOp::BootcApplyDownloaded).map(|_| ())
    }

    fn discard(&self, image: &str) -> Result<(), String> {
        let st = bootc_status().ok_or("cannot read bootc status")?;
        // Only that one: with nothing staged, the first deployment is
        // another.
        match st["status"]["staged"]["image"]["imageDigest"].as_str() {
            Some(d) if image.rsplit_once('@').is_some_and(|(_, i)| i == d) => {
                host(HostOp::UndeployStaged).map(|_| ())
            }
            _ => Ok(()),
        }
    }

    fn booted(&self) -> Option<String> {
        let st = bootc_status()?;
        let img = &st["status"]["booted"]["image"];
        Some(format!(
            "{}@{}",
            img["image"]["image"].as_str().unwrap_or_default(),
            img["imageDigest"].as_str()?
        ))
    }

    fn reboot_soon(&self) -> Result<(), String> {
        host(HostOp::RebootSoon).map(|_| ())
    }

    fn stop_keepalived(&self) -> Result<(), String> {
        host(HostOp::Keepalived {
            action: UnitAction::Stop,
        })
        .map(|_| ())
    }

    fn keepalived_state(&self) -> Result<String, String> {
        host(HostOp::Keepalived {
            action: UnitAction::State,
        })
        .map(|s| s.trim().to_string())
    }

    fn start_keepalived(&self) -> Result<(), String> {
        host(HostOp::Keepalived {
            action: UnitAction::Start,
        })
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const STABLE: &str = "ghcr.io/sparewall/sparewall:stable";

    /// #595: ssh takes the settings written for it, and they go with the
    /// backup.
    #[test]
    fn ssh_reads_its_settings_for_a_backup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let keys = [
            "ssh-ed25519 AAAAkey1".to_string(),
            "ecdsa-sha2-nistp256 AAAAkey2 c".into(),
        ];
        let f = SshFiles::write(&dir.path().join("sftp"), b"KEY\n\n", &keys).unwrap();
        let args = f.args();
        let args: Vec<&str> = args.split(' ').collect();
        let d = f.0.path().to_path_buf();
        assert_eq!(std::fs::read(d.join("key")).unwrap(), b"KEY\n");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&d), mode(&d.join("key"))), (0o700, 0o600));
        assert_eq!(
            std::fs::read_to_string(d.join("known_hosts")).unwrap(),
            "sparewall-backup ssh-ed25519 AAAAkey1\n\
             sparewall-backup ecdsa-sha2-nistp256 AAAAkey2 c\n"
        );
        if let Ok(out) = Command::new("ssh")
            .arg("-G")
            .args(&args)
            .args(["-p", "2222", "nas"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            for want in [
                "batchmode yes",
                "port 2222",
                "hostkeyalias sparewall-backup",
                "stricthostkeychecking true",
                "identitiesonly yes",
                &format!("identityfile {}/key", d.display()),
                &format!("userknownhostsfile {}/known_hosts", d.display()),
            ] {
                assert!(text.lines().any(|l| l == want), "{want}:\n{text}");
            }
        }
        std::fs::write(d.join("log"), "one\n").unwrap();
        assert_eq!((f.said(), f.said()), ("one\n".into(), String::new()));
        drop(f);
        assert!(!d.exists());

        // A run that was cut short leaves its keys, until the next start.
        let run = dir.path().join("sftp");
        let f = SshFiles::write(&run, b"KEY", &keys).unwrap();
        let left = f.0.keep();
        assert!(left.join("key").exists());
        SshFiles::clear(&run).unwrap();
        assert!(!run.exists());
        SshFiles::clear(&run).unwrap();
        // Without the runtime directory no key is written.
        let missing = dir.path().join("none");
        assert!(SshFiles::write(&missing.join("sftp"), b"KEY", &keys).is_err());
        assert!(!missing.exists());
    }

    /// As ssh wrote them.
    #[test]
    fn what_stopped_ssh_names_the_setting() {
        let t = |said: &str| with_ssh("Fatal: unexpected EOF".into(), said);
        assert_eq!(
            t(
                "The fingerprint for the ED25519 key sent by the remote host is\n\
               SHA256:gplyd+Abcy.\n\
               Host key verification failed.\r\n"
            ),
            "the server's host key (SHA256:gplyd+Abcy) is not one of backup.ssh.host_keys"
        );
        let e = t(
            "Load key \"/run/sparewall/sftp/run-4Cx0es/key\": invalid format\n\
                   fw@nas: Permission denied (publickey).\n",
        );
        assert!(
            e.starts_with("ssh cannot use backup.ssh.key (invalid format)"),
            "{e}"
        );
        let e = t("fw@nas: Permission denied (publickey).\n");
        assert!(e.starts_with("the server refused backup.ssh.key"), "{e}");
        assert_eq!(
            t("ssh: connect to host nas port 22: Connection refused\n"),
            "Fatal: unexpected EOF (ssh: connect to host nas port 22: Connection refused)"
        );
        assert_eq!(t(""), "Fatal: unexpected EOF");
    }

    /// #140, with the real restic (skipped without it): a node's forget
    /// keeps what its rules keep of its own snapshots and never touches
    /// its peer's, in one repository.
    #[test]
    fn forget_keeps_the_peers_snapshots() {
        if Command::new("restic").arg("version").output().is_err() {
            eprintln!("skipping: restic is not installed");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = Restic {
            repository: dir.path().join("repo").display().to_string(),
            password: b"pw".to_vec(),
            env: vec![],
            cache: dir.path().join("cache"),
            ssh: None,
        };
        repo.init().unwrap();
        let bundle = dir.path().join("b.tar.gz");
        for (i, host) in ["fw1", "fw1", "fw1", "fw2", "fw2"].iter().enumerate() {
            std::fs::write(&bundle, format!("bundle {i}")).unwrap();
            repo.backup(&bundle, &format!("sparewall-{host}.tar.gz"), host)
                .unwrap();
        }
        let keep = ["--keep-last=1".to_string()];
        assert_eq!(repo.forget("fw1", &keep, true), Ok(2));
        let (code, out) = repo.run(&["snapshots", "--json"], None).unwrap();
        assert_eq!(code, 0, "{out}");
        let hosts: Vec<String> = serde_json::from_str::<serde_json::Value>(&out)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["hostname"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(hosts.iter().filter(|h| *h == "fw1").count(), 1, "{hosts:?}");
        assert_eq!(hosts.iter().filter(|h| *h == "fw2").count(), 2, "{hosts:?}");
        // No rule, no forget: never every snapshot.
        assert!(repo.forget("fw2", &[], false).is_err());
    }

    fn status(image: &str, signature: &str) -> serde_json::Value {
        json!({"spec": {"image": {"image": image, "signature": signature, "transport": "registry"}}})
    }

    fn staged(image: &str, digest: &str, download_only: bool) -> serde_json::Value {
        json!({"status": {"staged": {
            "image": {"image": {"image": image, "transport": "registry"}, "imageDigest": digest},
            "downloadOnly": download_only,
        }}})
    }

    /// #175: a download is what is staged for the image asked for. Nothing
    /// staged means nothing new; a deployment of another image, staged
    /// before, is refused rather than rebooted into.
    #[test]
    fn a_download_is_the_staged_deployment_of_that_image() {
        let got = "Staged but not queued for next boot: ostree-image-signed:docker://x\n  Digest: sha256:new";
        let unchanged =
            "No changes in ostree-image-signed:docker://x => sha256:new\nNo update available.";
        assert_eq!(
            downloaded(&json!({"status": {"staged": null}}), STABLE, unchanged),
            Ok(None)
        );
        assert_eq!(
            downloaded(&staged(STABLE, "sha256:new", true), STABLE, got),
            Ok(Some(format!("{STABLE}@sha256:new")))
        );
        // Queued already, by an earlier run or by hand, at the digest bootc
        // just resolved: applying it changes nothing, so it is this one.
        assert_eq!(
            downloaded(&staged(STABLE, "sha256:new", false), STABLE, unchanged),
            Ok(Some(format!("{STABLE}@sha256:new")))
        );
        // At an older digest of the same tag, queued or left downloaded by
        // an earlier run: refused.
        for download_only in [false, true] {
            let e = downloaded(
                &staged(STABLE, "sha256:old", download_only),
                STABLE,
                unchanged,
            )
            .unwrap_err();
            assert!(e.contains("sha256:old is already staged"), "{e}");
        }
        // Of another image: refused.
        let e = downloaded(
            &staged("ghcr.io/sparewall/sparewall:testing", "sha256:other", false),
            STABLE,
            got,
        )
        .unwrap_err();
        assert!(
            e.contains(
                "another deployment is staged (ghcr.io/sparewall/sparewall:testing@sha256:other)"
            ),
            "{e}"
        );
    }

    #[test]
    fn a_tracked_reference_is_upgraded() {
        let st = status(STABLE, "containerPolicy");
        assert_eq!(stage_args(Some(&st), STABLE), ["upgrade"]);
    }

    #[test]
    fn another_reference_is_switched_to() {
        let st = status(
            "ghcr.io/sparewall/sparewall:sha-f940ddacccb9",
            "containerPolicy",
        );
        assert_eq!(
            stage_args(Some(&st), STABLE),
            ["switch", "--enforce-container-sigpolicy", STABLE]
        );
    }

    #[test]
    fn a_tracked_reference_without_the_policy_is_switched_to() {
        // switch with the flag turns enforcement on.
        let st = status(STABLE, "insecure");
        assert_eq!(
            stage_args(Some(&st), STABLE),
            ["switch", "--enforce-container-sigpolicy", STABLE]
        );
        assert_eq!(
            stage_args(None, STABLE),
            ["switch", "--enforce-container-sigpolicy", STABLE]
        );
    }
}
