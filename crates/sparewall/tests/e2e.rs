//! The CLI against a real sparewalld (with its fake system adapter) over
//! the Varlink socket.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn bin(name: &str) -> Option<PathBuf> {
    let cli = PathBuf::from(env!("CARGO_BIN_EXE_sparewall"));
    let p = cli.parent()?.join(name);
    p.exists().then_some(p)
}

fn start() -> Option<Daemon> {
    start_in(tempfile::tempdir().unwrap())
}

/// Start a daemon whose state is `<dir>/state`.
fn start_in(dir: tempfile::TempDir) -> Option<Daemon> {
    start_with_files(dir, 1024)
}

/// The same, with at most `files` open files. It logs to `<dir>/log`.
fn start_with_files(dir: tempfile::TempDir, files: u32) -> Option<Daemon> {
    let Some(d) = bin("sparewalld") else {
        eprintln!("skipping: build sparewalld first (cargo test --workspace)");
        return None;
    };
    std::fs::write(
        dir.path().join("id.yaml"),
        "node: fw1\nmanagement: { nic: \"52:54:00:aa:00:01\" }\n",
    )
    .unwrap();
    let child = Command::new("sh")
        .args(["-c", &format!("ulimit -n {files} && exec \"$0\" \"$@\"")])
        .arg(d)
        .arg("--state")
        .arg(dir.path().join("state"))
        .arg("--socket")
        .arg(dir.path().join("fw.sock"))
        .arg("--api-socket")
        .arg(dir.path().join("api.sock"))
        .arg("--identity")
        .arg(dir.path().join("id.yaml"))
        .arg("--fake-system")
        .arg("--motd")
        .arg(dir.path().join("motd"))
        .arg("--issue")
        .arg(dir.path().join("issue"))
        .env("SPAREWALL_LOG", "info")
        .env_remove("JOURNAL_STREAM")
        .stderr(std::fs::File::create(dir.path().join("log")).unwrap())
        .spawn()
        .unwrap();
    let sock = dir.path().join("fw.sock");
    let t0 = Instant::now();
    while !sock.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "daemon did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(Daemon { child, dir })
}

fn sw(d: &Daemon, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(args)
        .env("SPAREWALL_SOCKET", d.dir.path().join("fw.sock"))
        .env("XDG_CONFIG_HOME", d.dir.path())
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap()
}

fn ok(d: &Daemon, args: &[&str]) -> String {
    let o = sw(d, args);
    assert!(
        o.status.success(),
        "sparewall {args:?} failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn example() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/standalone.yaml")
        .display()
        .to_string()
}

#[test]
fn apply_set_get_rollback() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    ok(
        &d,
        &[
            "set",
            "networks.users.mtu=1400",
            "policy.users->wan.log=true",
        ],
    );
    assert_eq!(ok(&d, &["get", "networks.users.mtu"]).trim(), "1400");
    let h = ok(&d, &["history", "-o", "json"]);
    let h: serde_json::Value = serde_json::from_str(&h).unwrap();
    assert_eq!(h.as_array().unwrap().len(), 2);
    assert_eq!(h[0]["summary"][0], "+ networks.users.mtu = 1400");
    ok(&d, &["rollback"]);
    assert_eq!(
        sw(&d, &["get", "networks.users.mtu"]).status.code(),
        Some(2)
    );
    // Export round-trips through apply as a no-op.
    let exported = d.dir.path().join("export.yaml");
    std::fs::write(&exported, ok(&d, &["export"])).unwrap();
    let o = sw(&d, &["apply", "-f", exported.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("No change"));
}

/// #470: `health -o json` (or yaml) always carries the checks, `-v` or
/// not; the text gives them only with `-v`.
#[test]
fn structured_health_has_its_checks() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    for args in [
        &["health", "-o", "json"][..],
        &["health", "-o", "json", "-v"],
    ] {
        // Its exit code follows the level, which the fake system sets.
        let o = sw(&d, args);
        let h: serde_json::Value = serde_json::from_slice(&o.stdout)
            .unwrap_or_else(|_| panic!("{args:?}: {}", String::from_utf8_lossy(&o.stderr)));
        assert!(
            h["checks"].as_array().is_some_and(|c| !c.is_empty()),
            "{args:?}: {h}"
        );
    }
    let y = String::from_utf8(sw(&d, &["health", "-o", "yaml"]).stdout).unwrap();
    assert!(y.contains("checks:") && !y.contains("checks: null"), "{y}");
    let text = String::from_utf8(sw(&d, &["health"]).stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
}

/// #567: `-o json` and `-o yaml` give the answer in that format, or are
/// refused where there is only text, never ignored.
#[test]
fn structured_output_is_never_ignored() {
    let Some(d) = start() else { return };
    let json = |args: &[&str]| -> serde_json::Value {
        let out = ok(&d, args);
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{args:?}: {e}: {out}"))
    };
    let a = json(&["apply", "-f", &example(), "--confirm", "0", "-o", "json"]);
    assert_eq!(a["generation"]["id"], 1);
    let y = ok(&d, &["set", "networks.users.mtu=1400", "-o", "yaml"]);
    assert!(y.contains("generation:") && !y.starts_with('+'), "{y}");
    let t = json(&["token", "create", "ci", "--role", "viewer", "-o", "json"]);
    assert_eq!(t["info"]["name"], "ci");
    assert!(t["token"].as_str().is_some_and(|t| !t.is_empty()));
    // A string stays one in YAML, and is bare without -o.
    let host = "dhcp.users.reservations.printer.hostname";
    ok(&d, &["set", &format!("{host}=true")]);
    let y = ok(&d, &["get", host, "-o", "yaml"]);
    let back = sparewall_config::parse_value(&y, sparewall_config::Format::Yaml).unwrap();
    assert_eq!(back, serde_json::json!("true"), "{y}");
    assert_eq!(ok(&d, &["get", host]), "true\n");
    assert_eq!(ok(&d, &["health", "ack", "selinux", "-o", "json"]), "");
    let b = json(&["backup", "-o", "json"]);
    assert!(b["path"].as_str().is_some_and(|p| p.ends_with(".tar.gz")));
    for args in [&["ping", "192.0.2.1"][..], &["explain"], &["upgrade"]] {
        let o = sw(&d, &[args, &["-o", "json"]].concat());
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty());
        assert!(String::from_utf8_lossy(&o.stderr).contains("prints text only"));
    }
}

/// With `SPAREWALL_TOKEN`, the CLI works through the restricted socket
/// with the token's role (#11).
#[test]
fn tokens_on_the_restricted_socket() {
    let Some(d) = start() else { return };
    let token = |name: &str, role: &str| {
        ok(&d, &["token", "create", name, "--role", role, "-q"])
            .trim()
            .to_string()
    };
    let (viewer, operator) = (token("ro", "viewer"), token("ci", "operator"));
    let as_token = |t: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sparewall"))
            .args(args)
            .env("SPAREWALL_SOCKET", d.dir.path().join("api.sock"))
            .env("SPAREWALL_TOKEN", t)
            .env("XDG_CONFIG_HOME", d.dir.path())
            .env_remove("SSH_CONNECTION")
            .output()
            .unwrap()
    };
    let o = as_token(&viewer, &["apply", "-f", &example(), "--confirm", "0"]);
    assert_eq!(o.status.code(), Some(6), "{o:?}");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("needs the operator role"),
        "{o:?}"
    );
    let o = as_token(&operator, &["apply", "-f", &example(), "--confirm", "0"]);
    assert!(o.status.success(), "{o:?}");
    let o = as_token(&viewer, &["history", "-o", "json"]);
    let h: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(h[0]["author"], "token ci");
    let o = as_token("swt_wrong", &["status"]);
    assert_eq!(o.status.code(), Some(6), "{o:?}");
    // The token commands themselves are an admin's.
    let o = as_token(&operator, &["token", "list"]);
    assert_eq!(o.status.code(), Some(6), "{o:?}");
}

/// Open `n` connections to `path`. Connecting blocks once the listen
/// backlog is full, so it's done on a thread, with a deadline.
fn flood(path: &Path, n: usize) -> Vec<std::os::unix::net::UnixStream> {
    let (tx, rx) = std::sync::mpsc::channel();
    let path = path.to_path_buf();
    std::thread::spawn(move || {
        let conns: Vec<_> = (0..n)
            .map(|_| std::os::unix::net::UnixStream::connect(&path).unwrap())
            .collect();
        let _ = tx.send(conns);
    });
    rx.recv_timeout(Duration::from_secs(20))
        .expect("the connections could not be opened")
}

/// Wait for `text` in the daemon's log, while it runs.
fn wait_for_log(d: &mut Daemon, text: &str) {
    let t0 = Instant::now();
    loop {
        let log = std::fs::read_to_string(d.dir.path().join("log")).unwrap();
        if log.contains(text) {
            return;
        }
        let ended = d.child.try_wait().unwrap();
        assert!(ended.is_none(), "the daemon ended:\n{log}");
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "no {text:?} in the log:\n{log}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `sparewall status` on `socket`, for 10 seconds at most.
fn status_on(d: &Daemon, socket: &str, token: Option<&str>) {
    let mut c = Command::new("timeout");
    c.args(["10", env!("CARGO_BIN_EXE_sparewall"), "status"])
        .env("SPAREWALL_SOCKET", d.dir.path().join(socket))
        .env("XDG_CONFIG_HOME", d.dir.path())
        .env_remove("SPAREWALL_TOKEN")
        .env_remove("SSH_CONNECTION");
    if let Some(t) = token {
        c.env("SPAREWALL_TOKEN", t.trim());
    }
    let o = c.output().unwrap();
    assert!(o.status.success(), "{socket}: {o:?}");
}

/// #622: with more connections to the restricted socket than it serves at
/// once, the other sockets answer, and so does it once they close.
#[test]
fn a_flood_on_the_restricted_socket() {
    let Some(d) = start() else { return };
    let token = ok(&d, &["token", "create", "ro", "--role", "viewer", "-q"]);
    let conns = flood(&d.dir.path().join("api.sock"), 300);
    status_on(&d, "fw.sock", None);
    status_on(&d, "org.sparewall.Health", None);
    drop(conns);
    status_on(&d, "api.sock", Some(&token));
}

/// #622: out of descriptors, no listener ends the daemon, and each goes on
/// once there are some again.
#[test]
fn out_of_descriptors() {
    let Some(mut d) = start_with_files(tempfile::tempdir().unwrap(), 100) else {
        return;
    };
    let token = ok(&d, &["token", "create", "ro", "--role", "viewer", "-q"]);
    let conns = flood(&d.dir.path().join("api.sock"), 150);
    wait_for_log(&mut d, "cannot accept a Varlink connection");
    // The peer service has a listener of another kind.
    let peer = flood(&d.dir.path().join("org.sparewall.Peer"), 1);
    wait_for_log(&mut d, "cannot accept a peer service connection");
    drop((conns, peer));
    status_on(&d, "api.sock", Some(&token));
    status_on(&d, "fw.sock", None);
    assert!(d.child.try_wait().unwrap().is_none(), "the daemon ended");
}

/// `sparewall user` adds, lists, changes and removes users.
#[test]
fn users_add_list_and_remove() {
    let Some(d) = start() else { return };
    let o = sw_stdin(&d, &["user", "add", "alice", "--role", "operator"], "pw\n");
    assert!(o.status.success(), "{o:?}");
    let o = sw_stdin(&d, &["user", "add", "alice"], "pw\n");
    assert_eq!(o.status.code(), Some(2), "exists: {o:?}");
    let users = |d: &Daemon| -> serde_json::Value {
        serde_json::from_str(&ok(d, &["user", "list", "-o", "json"])).unwrap()
    };
    let u = users(&d);
    assert_eq!(u[1]["name"], "alice");
    assert_eq!(
        (u[1]["role"].as_str(), u[1]["locked"].as_bool()),
        (Some("operator"), Some(false))
    );
    ok(&d, &["user", "role", "alice", "viewer"]);
    ok(&d, &["user", "passwd", "alice", "--lock"]);
    let u = users(&d);
    assert_eq!(
        (u[1]["role"].as_str(), u[1]["locked"].as_bool()),
        (Some("viewer"), Some(true))
    );
    ok(&d, &["user", "remove", "alice"]);
    assert_eq!(users(&d).as_array().unwrap().len(), 1);
    assert_eq!(
        sw(&d, &["user", "passwd", "alice", "--lock"]).status.code(),
        Some(2)
    );
}

#[test]
fn validation_errors_exit_3() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    let o = sw(&d, &["set", "zones.users.networks=[nope]"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no network named \"nope\""));
    let o = sw(&d, &["set", "networks.users.vlan=abc"]);
    assert_eq!(o.status.code(), Some(3));
}

#[test]
fn unconfirmed_change_reverts() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    let o = ok(
        &d,
        &[
            "set",
            "networks.users.mtu=1300",
            "--confirm",
            "1",
            "--no-prompt",
        ],
    );
    let _ = o;
    let s: serde_json::Value = serde_json::from_str(&ok(&d, &["status", "-o", "json"])).unwrap();
    assert_eq!(s["sync"]["pending"]["id"], 2);
    std::thread::sleep(Duration::from_millis(2500));
    let s: serde_json::Value = serde_json::from_str(&ok(&d, &["status", "-o", "json"])).unwrap();
    assert_eq!(s["sync"]["active"], 1);
    assert!(s["sync"]["pending"].is_null());
}

/// One raw call on the daemon's socket, and its reply.
fn varlink(d: &Daemon, method: &str, parameters: serde_json::Value) -> serde_json::Value {
    use std::io::{BufRead, Write};
    let mut s = std::os::unix::net::UnixStream::connect(d.dir.path().join("fw.sock")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let call = serde_json::json!({
        "method": format!("org.sparewall.Firewall.{method}"),
        "parameters": parameters,
    });
    s.write_all(format!("{call}\0").as_bytes()).unwrap();
    let mut reply = Vec::new();
    std::io::BufReader::new(s)
        .read_until(0, &mut reply)
        .unwrap();
    reply.pop();
    serde_json::from_slice(&reply).unwrap()
}

/// `Rollback` with `pending` discards that change or nothing (#558).
#[test]
fn rollback_of_a_pending_change_only() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    ok(&d, &["set", "networks.users.mtu=1300", "--confirm", "0"]);
    ok(
        &d,
        &[
            "set",
            "networks.users.mtu=1400",
            "--confirm",
            "600",
            "--no-prompt",
        ],
    );
    let both = varlink(&d, "Rollback", serde_json::json!({"id": 1, "pending": 3}));
    assert_eq!(
        both["error"], "org.sparewall.Firewall.ValidationFailed",
        "{both}"
    );
    let r = varlink(&d, "Rollback", serde_json::json!({"pending": 3}));
    assert_eq!(r["parameters"]["generation"]["id"], 2, "{r}");
    // Again: 2 is confirmed, and stays.
    for id in [3, 2] {
        let r = varlink(&d, "Rollback", serde_json::json!({"pending": id}));
        assert_eq!(r["error"], "org.sparewall.Firewall.NotPending", "{r}");
    }
    let s: serde_json::Value = serde_json::from_str(&ok(&d, &["status", "-o", "json"])).unwrap();
    assert_eq!(s["sync"]["active"], 2);
}

#[test]
fn confirm_keeps_change() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    ok(
        &d,
        &[
            "set",
            "networks.users.mtu=1300",
            "--confirm",
            "60",
            "--no-prompt",
        ],
    );
    ok(&d, &["confirm"]);
    let s: serde_json::Value = serde_json::from_str(&ok(&d, &["status", "-o", "json"])).unwrap();
    assert_eq!(
        (
            s["sync"]["active"].as_u64(),
            s["sync"]["confirmed"].as_u64()
        ),
        (Some(2), Some(2))
    );
}

fn have(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn sw_stdin(d: &Daemon, args: &[&str], input: &str) -> Output {
    use std::io::Write;
    let mut c = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(args)
        .env("SPAREWALL_SOCKET", d.dir.path().join("fw.sock"))
        .env("XDG_CONFIG_HOME", d.dir.path())
        .env_remove("SSH_CONNECTION")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}

/// Back up to a restic repository, lose the node, restore from the
/// repository onto a fresh state directory.
#[test]
fn backup_to_restic_and_restore() {
    if !have("restic") {
        eprintln!("skipping: restic is not installed");
        return;
    }
    let Some(d) = start() else { return };
    let repo = d.dir.path().join("repo");
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    for (name, value) in [("backup-password", "correct horse"), ("dns-key", "s3cret")] {
        let o = sw_stdin(&d, &["secret", "set", name], value);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    ok(
        &d,
        &[
            "set",
            "backup.enabled=true",
            &format!("backup.repository={}", repo.display()),
            "networks.users.mtu=1400",
        ],
    );
    let o = sw(&d, &["backup"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("snapshot"), "{err}");

    // The node is gone; a new one restores from the repository.
    let fresh = tempfile::tempdir().unwrap();
    let pw = fresh.path().join("pw");
    std::fs::write(&pw, "wrong\n").unwrap();
    let restore = |pw: &Path| {
        Command::new(env!("CARGO_BIN_EXE_sparewall"))
            .args(["restore", "--fake-system", "--node", "fw1", "--repository"])
            .arg(&repo)
            .arg("--password-file")
            .arg(pw)
            .arg("--state")
            .arg(fresh.path().join("state"))
            .arg("--leases")
            .arg(fresh.path().join("leases.csv"))
            .output()
            .unwrap()
    };
    let o = restore(&pw);
    assert!(!o.status.success());
    std::fs::write(&pw, "correct horse\n").unwrap();
    let o = restore(&pw);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("2 secrets"), "{err}");
    drop(d);

    let d = start_in(fresh).unwrap();
    assert_eq!(ok(&d, &["get", "networks.users.mtu"]).trim(), "1400");
    let secrets = ok(&d, &["secret", "list"]);
    assert!(
        secrets.contains("backup-password") && secrets.contains("dns-key"),
        "{secrets}"
    );
}

/// `secret set` says how long the stored value is, and the backup
/// password can be checked against the newest bundle.
#[test]
fn secret_length_and_backup_password_check() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    // A Windows line ending came with the paste: stored, with a warning,
    // and one byte longer than the password.
    let o = sw_stdin(
        &d,
        &["secret", "set", "backup-password", "--fingerprint"],
        "correct horse\r\n",
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("carriage return"), "{err}");
    assert!(err.contains(": 14 bytes, fingerprint "), "{err}");
    ok(&d, &["backup"]);

    let check = |pw: &str| {
        let f = d.dir.path().join("pw");
        std::fs::write(&f, format!("{pw}\n")).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
            .args(["backup", "--check-password", "--password-file"])
            .arg(&f)
            .arg("--state")
            .arg(d.dir.path().join("state"))
            .output()
            .unwrap();
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (good, err) = check("correct horse");
    assert!(!good, "{err}");
    assert!(err.contains("wrong backup password"), "{err}");
    let (good, err) = check("correct horse\r");
    assert!(good, "{err}");
    assert!(
        err.contains("node fw1") && err.ends_with(": backup-password.\n"),
        "{err}"
    );

    let o = sw_stdin(&d, &["secret", "set", "backup-password"], "correct horse");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains(": 13 bytes."), "{err}");
    assert!(!err.contains("warning"), "{err}");
}

#[test]
fn init_from_a_seed_file() {
    let dir = tempfile::tempdir().unwrap();
    let init = |file: &str, text: &str| {
        let seed = dir.path().join(file);
        std::fs::write(&seed, text).unwrap();
        let out = dir.path().join("identity.json");
        let _ = std::fs::remove_file(&out);
        let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
            .args(["init", "--from"])
            .arg(&seed)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap();
        (o, std::fs::read_to_string(&out).ok())
    };
    let (o, written) = init(
        "sparewall-identity.yaml",
        "node: fw1\nssh_keys: [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ci\"]\nmanagement: { nic: \"52:54:00:aa:00:01\", vlan: 99 }\n",
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_str(&written.unwrap()).unwrap();
    assert_eq!(
        (&v["node"], &v["management"]["vlan"]),
        (&"fw1".into(), &99.into())
    );

    // A broken identity is refused and nothing is written.
    let (o, written) = init("bad.json", r#"{"node": "fw1"}"#);
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(written.is_none());

    // --from stands alone.
    let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["init", "--from", "x.yaml", "--node", "fw1"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}

/// A fake `ssh` first in PATH: SCRIPT runs with ssh's arguments.
fn fake_ssh(dir: &Path, script: &str) -> std::ffi::OsString {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let ssh = bin.join("ssh");
    std::fs::write(&ssh, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    path
}

#[test]
fn over_ssh_through_the_bridge() {
    let Some(d) = start() else { return };
    // Stands in for `ssh host sudo -n sparewall bridge`.
    let path = fake_ssh(
        d.dir.path(),
        &format!(
            "exec '{}' --socket '{}' bridge",
            env!("CARGO_BIN_EXE_sparewall"),
            d.dir.path().join("fw.sock").display()
        ),
    );
    let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["--host", "admin@fw1", "status"])
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", d.dir.path())
        .env_remove("SPAREWALL_SOCKET")
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("fw1"));
}

#[test]
fn ssh_stderr_does_not_stall_the_relay() {
    let Some(d) = start() else { return };
    // Far more than a pipe holds, before ssh's stdout carries anything.
    let path = fake_ssh(
        d.dir.path(),
        &format!(
            "head -c 1000000 /dev/zero | tr '\\0' x >&2; echo >&2\n\
             exec '{}' --socket '{}' bridge",
            env!("CARGO_BIN_EXE_sparewall"),
            d.dir.path().join("fw.sock").display()
        ),
    );
    let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["--host", "admin@fw1", "status"])
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", d.dir.path())
        .env_remove("SPAREWALL_SOCKET")
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(o.stderr.len() > 1_000_000);
    assert!(String::from_utf8_lossy(&o.stdout).contains("fw1"));
}

#[test]
fn unknown_host_key_hint() {
    let dir = tempfile::tempdir().unwrap();
    let path = fake_ssh(
        dir.path(),
        "echo 'Host key verification failed.' >&2; exit 255",
    );
    let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["--host", "admin@fw1", "status"])
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", dir.path())
        .env_remove("SPAREWALL_SOCKET")
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap();
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    let (ssh, hint) = (
        err.find("Host key verification failed.").expect(&err),
        err.find("`ssh admin@fw1` once").expect(&err),
    );
    assert!(ssh < hint, "{err}");
}

#[test]
fn refused_key_hint() {
    let dir = tempfile::tempdir().unwrap();
    let path = fake_ssh(
        dir.path(),
        "echo 'admin@fw1: Permission denied (publickey).' >&2; exit 255",
    );
    let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["--host", "admin@fw1", "status"])
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", dir.path())
        .env_remove("SPAREWALL_SOCKET")
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap();
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    let (ssh, hint) = (
        err.find("Permission denied (publickey).").expect(&err),
        err.find("`ssh-add`").expect(&err),
    );
    assert!(ssh < hint, "{err}");
    assert!(!err.contains("host key"), "{err}");
}

#[test]
fn reconnects_after_the_change_cuts_the_session() {
    let Some(d) = start() else { return };
    // The second session carries the apply (the first reads the current
    // generation): it reaches the node, but the reply is lost and the
    // session ends, as when the change renames the management port.
    let path = fake_ssh(
        d.dir.path(),
        &format!(
            "n=$(($(cat '{dir}/n' 2>/dev/null || echo 0) + 1)); echo $n > '{dir}/n'\n\
             if [ $n = 2 ]; then timeout 2 '{cli}' --socket '{sock}' bridge >/dev/null; exit 255; fi\n\
             exec '{cli}' --socket '{sock}' bridge",
            dir = d.dir.path().display(),
            cli = env!("CARGO_BIN_EXE_sparewall"),
            sock = d.dir.path().join("fw.sock").display()
        ),
    );
    let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["--host", "admin@fw1", "apply", "-f", &example()])
        .args(["--confirm", "60", "--no-prompt"])
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", d.dir.path())
        .env_remove("SPAREWALL_SOCKET")
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("connection was lost"), "{err}");
    assert!(
        err.contains("Reconnected: generation 1; it reverts in"),
        "{err}"
    );
    let s = ok(&d, &["status", "-o", "json"]);
    let s: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert_eq!(s["sync"]["pending"]["id"], 1);
}

#[test]
fn reconnect_does_not_claim_another_change() {
    let Some(d) = start() else { return };
    // The session carrying this apply is lost before the node sees it,
    // and meanwhile someone else applies a different document: the CLI
    // must not offer to keep that one as its own.
    let other = d.dir.path().join("other.yaml");
    let text = std::fs::read_to_string(example()).unwrap();
    assert!(text.contains("lease_time: 3600"));
    std::fs::write(&other, text.replace("lease_time: 3600", "lease_time: 1800")).unwrap();
    let path = fake_ssh(
        d.dir.path(),
        &format!(
            "n=$(($(cat '{dir}/n' 2>/dev/null || echo 0) + 1)); echo $n > '{dir}/n'\n\
             if [ $n = 2 ]; then '{cli}' --socket '{sock}' apply -f '{other}' --confirm 60 --no-prompt -q; exit 255; fi\n\
             exec '{cli}' --socket '{sock}' bridge",
            dir = d.dir.path().display(),
            cli = env!("CARGO_BIN_EXE_sparewall"),
            sock = d.dir.path().join("fw.sock").display(),
            other = other.display(),
        ),
    );
    let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["--host", "admin@fw1", "apply", "-f", &example()])
        .args(["--confirm", "60", "--no-prompt"])
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", d.dir.path())
        .env_remove("SPAREWALL_SOCKET")
        .env_remove("SSH_CONNECTION")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{err}");
    assert!(err.contains("generation 1 is not this change"), "{err}");
    assert!(!err.contains("Reconnected: generation"), "{err}");
}

#[test]
fn login_banner_follows_health() {
    let Some(d) = start() else { return };
    let motd = d.dir.path().join("motd");
    let wait_for = |want: &str| {
        let t0 = Instant::now();
        loop {
            let text = std::fs::read_to_string(&motd).unwrap_or_default();
            if text.contains(want) {
                return text;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "no {want:?} in: {text}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let text = wait_for("Sparewall fw1: bootstrap, generation 0");
    assert!(text.contains("bootstrap mode"), "{text}");
    ok(
        &d,
        &["apply", "-f", &example(), "--confirm", "60", "--no-prompt"],
    );
    wait_for("generation 1 (pending confirmation)");
    ok(&d, &["confirm", "1"]);
    let text = wait_for("generation 1, health");
    assert!(text.contains("(as of "), "{text}");
}

#[test]
fn console_screen_follows_health() {
    let Some(d) = start() else { return };
    let issue = d.dir.path().join("issue");
    let wait_for = |wants: &[&str]| {
        let t0 = Instant::now();
        loop {
            let text = std::fs::read_to_string(&issue).unwrap_or_default();
            if wants.iter().all(|w| text.contains(w)) {
                return text;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "no {wants:?} in: {text}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    // A colour reset sits between a label and its value.
    let text = wait_for(&["Node", "fw1", "bootstrap"]);
    assert!(text.starts_with("\x1b[H\x1b[2J\n"), "{text:?}");
    assert!(!text.contains("(as of"), "{text}");
    // The banner, written from the same status, has the check's message.
    let banner = std::fs::read_to_string(d.dir.path().join("motd")).unwrap();
    assert!(banner.contains("bootstrap mode"), "{banner}");
    assert!(!text.contains("bootstrap mode"), "{text}");
    // The address comes from the applied document.
    ok(
        &d,
        &["apply", "-f", &example(), "--confirm", "60", "--no-prompt"],
    );
    ok(&d, &["confirm", "1"]);
    wait_for(&["admin@10.0.99.2"]);
}

#[test]
fn admin_password_set_and_locked() {
    let Some(d) = start() else { return };
    let version = |d: &Daemon| -> Option<u64> {
        let l: serde_json::Value =
            serde_json::from_str(&ok(d, &["secret", "list", "-o", "json"])).unwrap();
        l.as_array()?
            .iter()
            .find(|s| s["name"] == "admin-password")?["version"]
            .as_u64()
    };
    assert_eq!(version(&d), None);
    let o = sw_stdin(&d, &["passwd"], "correct horse\n");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(version(&d), Some(1));
    // Only a hash is stored: anything else through `secret set` is refused.
    let o = sw_stdin(&d, &["secret", "set", "admin-password"], "correct horse\n");
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("sparewall passwd"));
    // Deleting would not reach the peer: locking is a new version.
    let o = sw(&d, &["secret", "delete", "admin-password"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("passwd --lock"));
    ok(&d, &["passwd", "--lock"]);
    assert_eq!(version(&d), Some(2));
}

/// `secret set --generate` stores a new random WireGuard key each time,
/// read from nowhere, and says where it goes (#498).
#[test]
fn secret_set_generates_a_wireguard_key() {
    let Some(d) = start() else { return };
    ok(&d, &["apply", "-f", &example(), "--confirm", "0"]);
    let set = || {
        let o = sw(
            &d,
            &["secret", "set", "psk-laptop", "--generate", "--fingerprint"],
        );
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{err}");
        err
    };
    let first = set();
    assert!(
        first.contains("version 1") && first.contains(": 44 bytes"),
        "{first}"
    );
    assert!(
        first.contains("preshared_key to secret:psk-laptop"),
        "{first}"
    );
    let second = set();
    assert!(second.contains("version 2"), "{second}");
    let fp = |s: &str| s.split("fingerprint ").nth(1).map(|f| f[..8].to_string());
    assert_ne!(fp(&first), fp(&second), "{first}{second}");
    let o = sw(&d, &["secret", "set", "x", "--generate", "--no-confirm"]);
    assert!(!o.status.success());
}
