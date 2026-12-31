//! Two sparewalld instances (fake system adapters) as an HA pair, talking
//! over their sync-tunnel addresses inside a private network namespace.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const INSIDE: &str = "SPAREWALL_TEST_IN_NETNS";

fn reexec(name: &str) -> bool {
    if std::env::var_os(INSIDE).is_some() {
        return false;
    }
    let missing = if !Command::new("unshare")
        .args(["-rn", "true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        Some("no unprivileged user and network namespaces")
    } else if Command::new("ip").arg("-V").output().is_err() {
        // The test sets up its links with ip.
        Some("no ip command")
    } else if bin("sparewalld").is_none() {
        Some("sparewalld isn't built beside the CLI")
    } else {
        None
    };
    if let Some(why) = missing {
        // CI must run these, not skip them.
        assert!(
            std::env::var_os("SPAREWALL_REQUIRE_NETNS").is_none(),
            "{name} cannot run: {why}"
        );
        eprintln!("skipping {name}: {why}");
        return true;
    }
    let out = Command::new("unshare")
        .arg("-rn")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "inner test failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

/// A workspace binary: beside the CLI, or, where Cargo keeps test builds
/// apart from the final artifacts (a separate build directory), in the
/// target directory's profile directory.
fn bin(name: &str) -> Option<PathBuf> {
    let cli = PathBuf::from(env!("CARGO_BIN_EXE_sparewall"));
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    [cli.parent()?.join(name), target.join("debug").join(name)]
        .into_iter()
        .find(|p| p.exists())
}

struct Node {
    name: &'static str,
    dir: PathBuf,
    child: Option<Child>,
    /// Where it reads the sync tunnel's post-quantum key, which secrets
    /// and generations wait for (#512); none waits for nothing.
    pq: Option<PathBuf>,
}

impl Node {
    fn new(root: &Path, name: &'static str) -> Node {
        Node::with_pq(root, name, false)
    }

    fn with_pq(root: &Path, name: &'static str, pq: bool) -> Node {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("id.yaml"),
            format!("node: {name}\nmanagement: {{ nic: \"52:54:00:aa:00:01\" }}\n"),
        )
        .unwrap();
        let pq = pq.then(|| {
            let d = dir.join("pq");
            std::fs::create_dir_all(&d).unwrap();
            d
        });
        let mut n = Node {
            name,
            dir,
            child: None,
            pq,
        };
        n.start();
        n
    }

    fn start(&mut self) {
        let log = std::fs::File::create(self.dir.join("log")).unwrap();
        let child = Command::new(bin("sparewalld").unwrap())
            .arg("--state")
            .arg(self.dir.join("state"))
            .arg("--socket")
            .arg(self.dir.join("fw.sock"))
            .arg("--api-socket")
            .arg(self.dir.join("api.sock"))
            .arg("--identity")
            .arg(self.dir.join("id.yaml"))
            .args(["--fake-system", "--https", "off"])
            .args(
                self.pq
                    .iter()
                    .flat_map(|d| [std::ffi::OsStr::new("--pq-state"), d.as_os_str()]),
            )
            .env("SPAREWALL_LOG", "info")
            // To the log file, not the journal (a CI runner sets it).
            .env_remove("JOURNAL_STREAM")
            .stderr(log)
            .spawn()
            .unwrap();
        let sock = self.dir.join("fw.sock");
        let t0 = Instant::now();
        while !sock.exists() {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "{} did not start",
                self.name
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        self.child = Some(child);
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_file(self.dir.join("fw.sock"));
        let _ = std::fs::remove_file(self.dir.join("api.sock"));
    }

    fn sw(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sparewall"))
            .args(args)
            .env("SPAREWALL_SOCKET", self.dir.join("fw.sock"))
            .env("XDG_CONFIG_HOME", &self.dir)
            .env_remove("SSH_CONNECTION")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.sw(args);
        assert!(
            o.status.success(),
            "{}: sparewall {args:?}: {}\n--- log\n{}",
            self.name,
            String::from_utf8_lossy(&o.stderr),
            std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
        );
        String::from_utf8(o.stdout).unwrap()
    }

    fn status(&self) -> serde_json::Value {
        serde_json::from_str(&self.ok(&["status", "-o", "json"])).unwrap()
    }

    /// Wait until `f` holds for this node's status.
    fn wait(&self, what: &str, f: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        let t0 = Instant::now();
        loop {
            let s = self.status();
            if f(&s) {
                return s;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(40),
                "{}: timed out waiting for {what}: {}\n--- log\n{}",
                self.name,
                s["sync"],
                std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

fn pair_doc(root: &Path) -> PathBuf {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/pair.yaml"
    ))
    .unwrap();
    let keys = "  sync_keys:\n    fw1: \"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=\"\n    fw2: \"ZmVkY2JhWllYV1ZVVFNSUVBPTk1MS0pJSEdGRURDQkE=\"\n";
    let text = text.replacen(
        "  sync_network: sync\n",
        &format!("  sync_network: sync\n{keys}"),
        1,
    );
    let p = root.join("pair.yaml");
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn pair_pushes_refuses_and_catches_up() {
    if reexec("pair_pushes_refuses_and_catches_up") {
        return;
    }
    // The sync-tunnel addresses networkd would put on swsync.
    for a in ["169.254.77.1/30", "169.254.77.2/30"] {
        assert!(
            Command::new("ip")
                .args(["addr", "add", a, "dev", "lo"])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    let root = tempfile::tempdir().unwrap();
    let doc = pair_doc(root.path());
    let doc = doc.to_str().unwrap();
    let fw1 = Node::new(root.path(), "fw1");
    let mut fw2 = Node::new(root.path(), "fw2");

    // Pairing: the same document applied on each node.
    fw1.ok(&["apply", "-f", doc, "--confirm", "0"]);
    fw2.ok(&["apply", "-f", doc, "--confirm", "0"]);
    fw1.wait("in sync", |s| s["sync"]["state"] == "in-sync");
    fw2.wait("in sync", |s| s["sync"]["state"] == "in-sync");

    // The example's peer has a preshared key (#498): set it, once, on fw1.
    let mut set = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["secret", "set", "psk-alice-laptop"])
        .env("SPAREWALL_SOCKET", fw1.dir.join("fw.sock"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        set.stdin
            .take()
            .unwrap()
            .write_all(b"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=\n")
            .unwrap();
    }
    assert!(set.wait().unwrap().success());
    let t0 = Instant::now();
    while !fw2.ok(&["secret", "list"]).contains("psk-alice-laptop") {
        assert!(
            t0.elapsed() < Duration::from_secs(40),
            "the preshared key did not reach fw2"
        );
        std::thread::sleep(Duration::from_millis(500));
    }

    // Each node generated a VPN server key when it applied the pairing
    // document; they converge on the first one.
    let config = |n: &Node| n.ok(&["vpn", "client-config", "alice-laptop"]);
    let t0 = Instant::now();
    while config(&fw1) != config(&fw2) {
        assert!(
            t0.elapsed() < Duration::from_secs(40),
            "VPN keys did not converge"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(config(&fw1).contains("Endpoint = vpn.example.org:51820"));

    // A new cluster secret reaches the peer; values never come back out.
    let mut set = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["secret", "set", "dns-tsig"])
        .env("SPAREWALL_SOCKET", fw1.dir.join("fw.sock"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        set.stdin.take().unwrap().write_all(b"hunter2\n").unwrap();
    }
    assert!(set.wait().unwrap().success());
    let t0 = Instant::now();
    while !fw2.ok(&["secret", "list"]).contains("dns-tsig") {
        assert!(
            t0.elapsed() < Duration::from_secs(40),
            "secret did not reach fw2"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        !fw2.ok(&["secret", "list", "-o", "json"])
            .contains("hunter2")
    );

    // A change on fw1 reaches fw2 with the same generation id.
    fw1.ok(&["set", "networks.users.mtu=1400", "--confirm", "0"]);
    let s = fw2.wait("generation 2", |s| s["sync"]["active"] == 2);
    assert_eq!(
        s["sync"]["desired_hash"],
        fw1.status()["sync"]["desired_hash"]
    );
    assert_eq!(fw2.ok(&["get", "networks.users.mtu"]).trim(), "1400");

    // A change waiting for confirmation is not pushed until confirmed.
    fw1.ok(&[
        "set",
        "networks.users.mtu=1300",
        "--confirm",
        "60",
        "--no-prompt",
    ]);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(fw2.status()["sync"]["active"], 2);
    fw1.ok(&["confirm"]);
    fw2.wait("generation 3", |s| s["sync"]["active"] == 3);

    // With the peer down, changes need --allow-diverge.
    fw2.stop();
    fw1.wait("peer unreachable", |s| {
        s["sync"]["state"] == "peer-unreachable"
    });
    let o = fw1.sw(&["set", "networks.users.mtu=1200", "--confirm", "0"]);
    assert_eq!(
        o.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    fw1.ok(&[
        "set",
        "networks.users.mtu=1200",
        "--confirm",
        "0",
        "--allow-diverge",
    ]);

    // When it returns, it is behind and catches up.
    fw2.start();
    fw2.wait("catch-up", |s| {
        s["sync"]["active"] == 4 && s["sync"]["state"] == "in-sync"
    });
    assert_eq!(fw2.ok(&["get", "networks.users.mtu"]).trim(), "1200");
    let h: serde_json::Value = serde_json::from_str(&fw2.ok(&["history", "-o", "json"])).unwrap();
    assert_eq!(h[0]["id"], 4);

    // A rollback on either node becomes the pair's configuration, and
    // background sync does not undo it (#4).
    fw2.ok(&["rollback"]);
    fw1.wait("the rollback from fw2", |s| s["sync"]["active"] == 5);
    // Several sync passes later, both still run it.
    std::thread::sleep(Duration::from_secs(12));
    for n in [&fw1, &fw2] {
        let s = n.wait("in sync on the rollback", |s| {
            s["sync"]["state"] == "in-sync"
        });
        assert_eq!(s["sync"]["active"], 5, "{}", n.name);
        assert_eq!(
            n.ok(&["get", "networks.users.mtu"]).trim(),
            "1300",
            "{}",
            n.name
        );
    }
    let h: serde_json::Value = serde_json::from_str(&fw1.ok(&["history", "-o", "json"])).unwrap();
    assert_eq!(h[0]["summary"][0], "rollback to generation 3");
    assert_eq!(h[1]["id"], 4, "the rolled-back generation stays in history");
    fw1.ok(&["rollback", "4"]);
    fw2.wait("the rollback from fw1", |s| {
        s["sync"]["active"] == 6 && s["sync"]["state"] == "in-sync"
    });
    assert_eq!(fw2.ok(&["get", "networks.users.mtu"]).trim(), "1200");

    // With the peer down, a rollback needs --allow-diverge like any change,
    // but discarding an unconfirmed change (which never left) does not.
    fw2.stop();
    fw1.wait("peer unreachable", |s| {
        s["sync"]["state"] == "peer-unreachable"
    });
    assert_eq!(fw1.sw(&["rollback"]).status.code(), Some(5));
    fw1.ok(&[
        "set",
        "networks.users.mtu=1100",
        "--confirm",
        "60",
        "--no-prompt",
        "--allow-diverge",
    ]);
    fw1.ok(&["rollback"]);
    assert_eq!(fw1.status()["sync"]["active"], 6);
    assert_eq!(fw1.ok(&["get", "networks.users.mtu"]).trim(), "1200");

    // Still apart: fw1 makes a change and rolls it back. fw2 already runs
    // that content, but not that history; on its return it catches up
    // (storing generation 8 without running it; the discarded pending change
    // took 7), and a later change on
    // fw2 is an ordinary push, not divergence.
    fw1.ok(&[
        "set",
        "networks.users.mtu=1000",
        "--confirm",
        "0",
        "--allow-diverge",
    ]);
    fw1.ok(&["rollback", "--allow-diverge"]);
    assert_eq!(fw1.status()["sync"]["active"], 9);
    fw2.start();
    fw2.wait("catch-up to the rollback", |s| {
        s["sync"]["active"] == 9 && s["sync"]["state"] == "in-sync"
    });
    let h: serde_json::Value = serde_json::from_str(&fw2.ok(&["history", "-o", "json"])).unwrap();
    assert_eq!((&h[0]["id"], &h[1]["id"]), (&9.into(), &8.into()));
    assert_eq!(fw2.ok(&["get", "networks.users.mtu"]).trim(), "1200");
    fw2.ok(&["set", "networks.users.mtu=900", "--confirm", "0"]);
    fw1.wait("fw2's change", |s| {
        s["sync"]["active"] == 10 && s["sync"]["state"] == "in-sync"
    });
    assert_eq!(fw1.ok(&["get", "networks.users.mtu"]).trim(), "900");

    // A sync-link change waits on the peer inside an admin call. With fw2
    // stopped (connected, but silent) that call holds fw1's admin socket,
    // and keepalived's health check, on its own socket, still answers.
    let pid = fw2.child.as_ref().unwrap().id().to_string();
    let signal = |s: &str| {
        assert!(
            Command::new("kill")
                .args([s, &pid])
                .status()
                .unwrap()
                .success()
        )
    };
    signal("-STOP");
    let t0 = Instant::now();
    let change = std::thread::scope(|scope| {
        let change = scope.spawn(|| fw1.sw(&["set", "cluster.sync_port=51900", "--confirm", "0"]));
        let health = fw1.dir.join("org.sparewall.Health");
        while !change.is_finished() {
            let t = Instant::now();
            let o = Command::new(env!("CARGO_BIN_EXE_sparewall"))
                .arg("--socket")
                .arg(&health)
                .args(["health", "-o", "json"])
                .output()
                .unwrap();
            // An answer, whatever the fake system's level.
            let h: serde_json::Value = serde_json::from_slice(&o.stdout)
                .unwrap_or_else(|_| panic!("no health: {}", String::from_utf8_lossy(&o.stderr)));
            assert!(h["level"].is_string());
            assert!(
                t.elapsed() < Duration::from_secs(1),
                "health took {:?} behind a peer wait",
                t.elapsed()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        change.join().unwrap()
    });
    signal("-CONT");
    assert!(
        t0.elapsed() >= Duration::from_secs(4),
        "the change did not wait on the peer: {}",
        String::from_utf8_lossy(&change.stderr)
    );
    assert!(!change.status.success(), "a silent peer cannot take it");
    for n in [&fw1, &fw2] {
        n.wait("in sync after the refused move", |s| {
            s["sync"]["state"] == "in-sync"
        });
        assert_eq!(n.ok(&["get", "networks.users.mtu"]).trim(), "900");
    }
}

/// The pair's own check, from a node's status.
fn pair_check(n: &Node) -> String {
    let s = n.status();
    s["health"]["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["name"] == "pair"))
        .map(|c| {
            format!(
                "{} {}",
                c["level"].as_str().unwrap_or(""),
                c["message"].as_str().unwrap_or("")
            )
        })
        .unwrap_or_default()
}

/// Until a handshake on the sync tunnel has used a post-quantum key, a
/// node sends its peer neither cluster secrets nor a generation (#512,
/// #601).
#[test]
fn pair_holds_secrets_and_changes_until_a_post_quantum_key() {
    if reexec("pair_holds_secrets_and_changes_until_a_post_quantum_key") {
        return;
    }
    for a in ["169.254.77.1/30", "169.254.77.2/30"] {
        assert!(
            Command::new("ip")
                .args(["addr", "add", a, "dev", "lo"])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    let root = tempfile::tempdir().unwrap();
    let doc = pair_doc(root.path());
    let doc = doc.to_str().unwrap();
    let fw1 = Node::with_pq(root.path(), "fw1", true);
    let fw2 = Node::with_pq(root.path(), "fw2", true);
    fw1.ok(&["apply", "-f", doc, "--confirm", "0"]);
    fw2.ok(&["apply", "-f", doc, "--confirm", "0"]);

    // Paired, but no key yet: each says so, and holds.
    for n in [&fw1, &fw2] {
        let t0 = Instant::now();
        while !pair_check(n).contains("isn't protected by a post-quantum key yet") {
            assert!(
                t0.elapsed() < Duration::from_secs(40),
                "{}: the hold isn't reported: {}",
                n.name,
                pair_check(n)
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(pair_check(n).starts_with("degraded"), "{}", pair_check(n));
    }
    let mut set = Command::new(env!("CARGO_BIN_EXE_sparewall"))
        .args(["secret", "set", "dns-tsig"])
        .env("SPAREWALL_SOCKET", fw1.dir.join("fw.sock"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        set.stdin.take().unwrap().write_all(b"hunter2\n").unwrap();
    }
    assert!(set.wait().unwrap().success());
    fw1.ok(&["set", "networks.users.mtu=1400", "--confirm", "0"]);
    let active = fw1.status()["sync"]["active"].clone();
    // Two sync rounds (10 s each) with nothing crossing.
    std::thread::sleep(Duration::from_secs(22));
    assert!(
        !fw2.ok(&["secret", "list"]).contains("dns-tsig"),
        "the secret crossed before the key"
    );
    assert_ne!(
        fw2.status()["sync"]["active"],
        active,
        "the generation crossed before the key"
    );
    // `sync --from` moves no generation either way meanwhile.
    for (n, from) in [(&fw1, "fw1"), (&fw2, "fw1")] {
        let o = n.sw(&["sync", "--from", from]);
        assert!(
            !o.status.success(),
            "{}: sync --from {from} went through",
            n.name
        );
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("post-quantum"),
            "{}: {}",
            n.name,
            String::from_utf8_lossy(&o.stderr)
        );
    }

    // fw1's tunnel gets a key, agreed with fw2's current sync key, but no
    // handshake has used it: still held, for a sync round and more.
    let fw2_sync_key = "ZmVkY2JhWllYV1ZVVFNSUVBPTk1MS0pJSEdGRURDQkE=";
    let psk = "MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE=";
    std::fs::write(
        fw1.pq.as_ref().unwrap().join("psk"),
        format!("{fw2_sync_key} {psk}\n"),
    )
    .unwrap();
    std::thread::sleep(Duration::from_secs(12));
    assert!(
        pair_check(&fw1).contains("isn't protected by a post-quantum key yet"),
        "{}",
        pair_check(&fw1)
    );
    assert!(
        fw1.status()["sync"]["last_error"].is_null(),
        "fw1 sent something before a handshake used the key"
    );

    // A handshake uses it: fw1 sends both, and fw2, still without one,
    // refuses them, as it would from a peer that doesn't hold (0.12).
    std::fs::write(fw1.pq.as_ref().unwrap().join("proved"), fw2_sync_key).unwrap();
    fw1.wait("fw2's refusal", |s| {
        s["sync"]["last_error"].as_str().is_some_and(|e| {
            e.contains("not yet: the sync tunnel to fw1 isn't protected by a post-quantum key yet")
        })
    });
    assert!(!fw2.ok(&["secret", "list"]).contains("dns-tsig"));
    assert_ne!(fw2.status()["sync"]["active"], active);
    // Nor will fw2 hand fw1 a generation: fw1, keyed, asks; fw2 refuses.
    let o = fw1.sw(&["sync", "--from", "fw2"]);
    assert!(!o.status.success(), "fw1 took fw2's generation");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("post-quantum"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // Then fw2's: nothing is held, and both say so.
    let fw1_sync_key = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=";
    std::fs::write(
        fw2.pq.as_ref().unwrap().join("psk"),
        format!("{fw1_sync_key} {psk}\n"),
    )
    .unwrap();
    std::fs::write(fw2.pq.as_ref().unwrap().join("proved"), fw1_sync_key).unwrap();
    fw2.wait("fw1's generation", |s| s["sync"]["active"] == active);
    assert!(fw2.ok(&["secret", "list"]).contains("dns-tsig"));
    assert_eq!(fw2.ok(&["get", "networks.users.mtu"]).trim(), "1400");
    for n in [&fw1, &fw2] {
        let t0 = Instant::now();
        while !pair_check(n).starts_with("ok") {
            assert!(
                t0.elapsed() < Duration::from_secs(40),
                "{}: still held: {}",
                n.name,
                pair_check(n)
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// Ending a divergence by hand keeps one node's configuration, so what
/// only an admin may change, only an admin may bring in that way.
#[test]
fn an_operators_sync_brings_in_no_credentials() {
    if reexec("an_operators_sync_brings_in_no_credentials") {
        return;
    }
    for a in ["169.254.77.1/30", "169.254.77.2/30"] {
        assert!(
            Command::new("ip")
                .args(["addr", "add", a, "dev", "lo"])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success()
    );
    let root = tempfile::tempdir().unwrap();
    let doc = pair_doc(root.path());
    let doc = doc.to_str().unwrap();
    let mut fw1 = Node::new(root.path(), "fw1");
    let mut fw2 = Node::new(root.path(), "fw2");
    fw1.ok(&["apply", "-f", doc, "--confirm", "0"]);
    fw2.ok(&["apply", "-f", doc, "--confirm", "0"]);
    for n in [&fw1, &fw2] {
        n.wait("in sync", |s| s["sync"]["state"] == "in-sync");
    }
    let change = |n: &Node, set: &[&str]| {
        let mut args = vec!["set"];
        args.extend(set);
        args.extend(["--confirm", "0", "--allow-diverge"]);
        n.ok(&args);
    };
    let unreachable = |n: &Node| {
        n.wait("peer unreachable", |s| {
            s["sync"]["state"] == "peer-unreachable"
        });
    };
    // Apart, an admin gives fw1 credentials to use, and fw2 changes too.
    fw2.stop();
    unreachable(&fw1);
    change(
        &fw1,
        &[
            "backup.enabled=true",
            "backup.repository=rest:https://backup.example.org/fw",
            "backup.credentials=secret:backup-env",
        ],
    );
    fw1.stop();
    fw2.start();
    unreachable(&fw2);
    change(&fw2, &["networks.users.mtu=1400"]);
    fw1.start();
    for n in [&fw1, &fw2] {
        n.wait("divergence", |s| s["sync"]["state"] == "diverged");
    }

    let as_operator = |n: &Node, from: &str| {
        let token = n.ok(&["token", "create", from, "--role", "operator", "-q"]);
        Command::new(env!("CARGO_BIN_EXE_sparewall"))
            .args(["sync", "--from", from])
            .env("SPAREWALL_SOCKET", n.dir.join("api.sock"))
            .env("SPAREWALL_TOKEN", token.trim())
            .env("XDG_CONFIG_HOME", &n.dir)
            .env_remove("SSH_CONNECTION")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    // fw1's, taken by fw2: refused. Given by either node, whatever it
    // holds: only an admin may, as the other node's can change meanwhile.
    for (n, from, why) in [
        (&fw2, "fw1", "only an admin may set"),
        (&fw1, "fw1", "run `sparewall sync --from fw1` on fw2"),
        (&fw2, "fw2", "run `sparewall sync --from fw2` on fw1"),
    ] {
        let o = as_operator(n, from);
        let e = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(6), "{}: {e}", n.name);
        assert!(e.contains(why), "{}: {e}", n.name);
        assert_eq!(n.status()["sync"]["state"], "diverged", "{}", n.name);
    }
    assert_eq!(fw2.ok(&["get", "networks.users.mtu"]).trim(), "1400");
    // fw2's only takes the credentials away, which an operator may do.
    let o = as_operator(&fw1, "fw2");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    for n in [&fw1, &fw2] {
        n.wait("in sync", |s| s["sync"]["state"] == "in-sync");
        assert_eq!(n.ok(&["get", "networks.users.mtu"]).trim(), "1400");
    }
}
