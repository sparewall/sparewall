//! The login banner (#83): a `pam_motd` drop-in summarizing this node's
//! health, so a degraded node says so to whoever logs in. Written when
//! the summary changes, not on each login, so a login never waits on the
//! coordinator; it carries the time it was written, and is removed when
//! the coordinator stops. The same loop keeps the console login screen
//! (#590, [`crate::issue`]), which carries no time.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use sparewall_api::StatusReply;
use sparewall_config::model::Document;
use tokio::sync::broadcast;

use crate::issue;
use crate::peer::Pair;
use crate::service::{Core, status, with_core};

/// Where pam_motd picks it up.
pub const PATH: &str = "/run/motd.d/50-sparewall";

/// The banner for a status: one line when all is well, else one line per
/// check that is not `ok`, with its message (which says how to act).
pub fn render(s: &StatusReply) -> String {
    let level = s.health["level"].as_str().unwrap_or("unknown");
    let generation = match s.sync.get("pending").filter(|p| !p.is_null()) {
        Some(p) => format!("generation {} (pending confirmation)", p["id"]),
        None => format!("generation {}", s.sync["active"]),
    };
    let mut out = format!(
        "Sparewall {}: {}, {generation}, health {level}\n",
        s.node, s.role
    );
    // Informational: neither changes the health summary.
    for (name, line) in [
        ("update", sparewall_api::notice::update(s)),
        ("images", sparewall_api::notice::mixed_images(s)),
    ] {
        if let Some(l) = line {
            out.push_str(&format!("  {name:<11} {l}\n"));
        }
    }
    for c in s.health["checks"].as_array().into_iter().flatten() {
        let l = c["level"].as_str().unwrap_or("?");
        if l != "ok" {
            out.push_str(&format!(
                "  {:<11} {l:<9} {}\n",
                c["name"].as_str().unwrap_or("?"),
                c["message"].as_str().unwrap_or("")
            ));
        }
    }
    if level != "ok" {
        out.push_str("  (sparewall health -v for details)\n");
    }
    out
}

/// What the console login screen says, from a status and the live document.
pub fn facts(s: &StatusReply, doc: Option<&Document>) -> issue::Facts {
    issue::Facts {
        version: sparewall_core::VERSION.into(),
        node: s.node.clone(),
        role: s.role.clone(),
        peer: s.sync["peer"].as_str().map(Into::into),
        in_sync: s.sync["state"] == "in-sync",
        level: s.health["level"].as_str().unwrap_or("unknown").into(),
        starting: false,
        address: doc.and_then(|d| {
            d.management_addresses(&s.node, std::slice::from_ref(&d.management.network))
                .first()
                .copied()
        }),
        web: doc.is_some_and(|d| d.management.web),
    }
}

/// Failed status reads in a row after which the console screen stops showing
/// the last level as if it were current.
const STALE_AFTER: u32 = 3;

/// How long after the loop starts a pair may still be "starting". One that
/// has not said its role by then is not starting: the screen says what is
/// known.
const STARTING_FOR: Duration = Duration::from_secs(60);

/// Whether a pair has yet to say what the screen shows: its role, which
/// keepalived reports, and the first pass with the peer, before which
/// health has no pair check and would read `ok` unchecked. Every pass
/// names the peer, whatever came of it; not every one leaves a sync state
/// (a pair without sync keys has none), so that is not asked for. A single
/// node has neither to wait for.
pub fn starting(s: &StatusReply, doc: Option<&Document>) -> bool {
    if !doc.is_some_and(|d| d.is_pair()) {
        return false;
    }
    s.role == "unknown" || s.sync["peer"].is_null()
}

/// The console login screen's file, if one is kept, and what is known to
/// be in it.
struct Screen {
    path: Option<PathBuf>,
    /// Failed status reads in a row.
    failures: u32,
    /// The file's text, or empty when that is not known: nothing written
    /// yet, or a write failed, which can leave the file blank.
    on_disk: String,
    /// The facts last read.
    facts: Option<issue::Facts>,
}

impl Screen {
    fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            failures: 0,
            on_disk: String::new(),
            facts: None,
        }
    }

    /// The facts of a good read.
    fn show(&mut self, facts: issue::Facts) {
        self.failures = 0;
        let text = issue::render(&facts);
        self.facts = Some(facts);
        self.put(text);
    }

    /// The status could not be read. From the third time in a row the
    /// screen is the last facts with their level unknown, if there were
    /// any, and on each read after it too, so a write that failed is tried
    /// again. True at the third, once: the time to say so in the log.
    fn failed_read(&mut self) -> bool {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= STALE_AFTER
            && let Some(facts) = &mut self.facts
        {
            facts.level = "unknown".into();
            facts.starting = false;
            let text = issue::render(facts);
            self.put(text);
        }
        self.failures == STALE_AFTER
    }

    /// Write the text unless the file is known to hold it. In place, not
    /// renamed into place: a file made elsewhere would keep a label the
    /// consoles cannot read. It is a single small write.
    fn put(&mut self, text: String) {
        let Some(path) = &self.path else {
            return;
        };
        if text == self.on_disk {
            return;
        }
        match std::fs::write(path, &text) {
            Ok(()) => self.on_disk = text,
            Err(e) => {
                // The write empties the file first, so it may be blank now:
                // the next text is written whatever it is.
                self.on_disk.clear();
                tracing::warn!(path = %path.display(), error = %e, "cannot write the console login screen")
            }
        }
    }
}

/// Keep the banner at `path` and the console login screen at `issue` current.
pub async fn motd_loop(
    core: Core,
    events: broadcast::Sender<Value>,
    pair: Pair,
    path: Option<PathBuf>,
    issue: Option<PathBuf>,
) {
    let mut last = String::new();
    let mut screen = Screen::new(issue);
    let started = Instant::now();
    loop {
        let p = pair.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let read = with_core(&core, &events, move |c| {
            Ok((status(c, &p)?, c.active_document()?))
        });
        match read.await {
            Ok((s, doc)) => {
                if let Some(path) = &path {
                    let text = render(&s);
                    if text != last {
                        let stamped = format!(
                            "{}  (as of {})\n",
                            text.trim_end(),
                            jiff::Timestamp::now().strftime("%Y-%m-%d %H:%M:%S UTC")
                        );
                        // In place, not renamed into place: a file made
                        // elsewhere would keep a label login sessions cannot
                        // read. It is a single small write.
                        match std::fs::write(path, stamped) {
                            Ok(()) => last = text,
                            Err(e) => {
                                tracing::warn!(path = %path.display(), error = %e, "cannot write the login banner")
                            }
                        }
                    }
                }
                let mut facts = facts(&s, doc.as_ref());
                facts.starting = started.elapsed() < STARTING_FOR && starting(&s, doc.as_ref());
                screen.show(facts);
            }
            Err(e) => {
                tracing::debug!(error = %e, "cannot read status for the login banner and screen");
                if screen.failed_read() {
                    tracing::warn!(error = %e, "cannot read status for the login banner and screen, three times in a row");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Remove the banner or the console login screen, so a stopped coordinator
/// leaves no stale one.
pub fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn status(health: Value, pending: Value) -> StatusReply {
        StatusReply {
            node: "fw1".into(),
            role: "MASTER".into(),
            sync: json!({"active": 4, "pending": pending}),
            links: json!({}),
            vrrp: json!({}),
            conntrack: json!({}),
            services: json!({}),
            tls: json!({}),
            health,
            update: None,
            ipv6: None,
            dynamic_dns: None,
            schedules: None,
        }
    }

    #[test]
    fn one_line_when_ok_and_the_problems_otherwise() {
        let ok = status(
            json!({"level": "ok", "checks": [{"name": "nft", "level": "ok", "message": "53 chains"}]}),
            Value::Null,
        );
        assert_eq!(
            render(&ok),
            "Sparewall fw1: MASTER, generation 4, health ok\n"
        );
        let bad = status(
            json!({"level": "degraded", "checks": [
                {"name": "nft", "level": "ok", "message": "53 chains"},
                {"name": "selinux", "level": "degraded", "message": "2 denials; acknowledge with: sparewall health ack selinux"},
            ]}),
            json!({"id": 5, "reverts_in": 87}),
        );
        let text = render(&bad);
        assert!(text.starts_with(
            "Sparewall fw1: MASTER, generation 5 (pending confirmation), health degraded\n"
        ));
        assert!(text.contains(
            "  selinux     degraded  2 denials; acknowledge with: sparewall health ack selinux\n"
        ));
        assert!(!text.contains("nft"));
        // The countdown is left out, so the file is not rewritten each second.
        assert!(!text.contains("87"));
    }

    #[test]
    fn the_console_facts_come_from_status_and_the_document() {
        let mut s = status(json!({"level": "degraded", "checks": []}), Value::Null);
        s.sync = json!({"active": 4, "pending": null, "peer": "fw2", "state": "in-sync"});
        let f = facts(&s, None);
        assert_eq!(
            (f.node.as_str(), f.role.as_str(), f.level.as_str()),
            ("fw1", "MASTER", "degraded")
        );
        assert_eq!(
            (f.peer.as_deref(), f.in_sync, f.address, f.web),
            (Some("fw2"), true, None, false)
        );
        assert_eq!(f.version, sparewall_core::VERSION);
    }

    #[test]
    fn the_console_address_and_web_come_from_the_document() {
        let text = include_str!("../../../examples/standalone.yaml");
        let mut d = sparewall_config::parse(text, sparewall_config::Format::Yaml).unwrap();
        d.management.web = true;
        let s = status(json!({"level": "ok", "checks": []}), Value::Null);
        let f = facts(&s, Some(&d));
        assert_eq!(
            (f.address, f.web),
            (Some("10.0.99.2".parse().unwrap()), true)
        );
    }

    #[test]
    fn a_pairs_console_address_is_the_nodes_own_not_the_shared_one() {
        let text = include_str!("../../../examples/two-nic-pair.yaml");
        let d = sparewall_config::parse(text, sparewall_config::Format::Yaml).unwrap();
        let vip = d.networks[&d.management.network].vip.as_ref();
        let shared = std::net::IpAddr::V4(vip.unwrap().0.addr());
        for (node, own) in [("fw1", "192.168.1.2"), ("fw2", "192.168.1.3")] {
            let mut s = status(json!({"level": "ok", "checks": []}), Value::Null);
            s.node = node.into();
            let address = facts(&s, Some(&d)).address;
            assert_eq!(address, Some(own.parse().unwrap()), "{node}");
            assert_ne!(address, Some(shared), "{node}");
        }
    }

    #[test]
    fn a_pair_is_starting_until_it_has_a_role_and_has_made_a_pass_with_its_peer() {
        let parse = |t| sparewall_config::parse(t, sparewall_config::Format::Yaml).unwrap();
        let pair = parse(include_str!("../../../examples/two-nic-pair.yaml"));
        let single = parse(include_str!("../../../examples/standalone.yaml"));
        let reply = |role: &str, sync: Value| {
            let mut s = status(json!({"level": "ok", "checks": []}), Value::Null);
            s.role = role.into();
            s.sync = sync;
            s
        };
        let passed = json!({"peer": "fw2", "state": "in-sync"});

        // Just started: no role from keepalived, no pass with the peer.
        let first = json!({"peer": null, "state": "standalone"});
        assert!(starting(&reply("unknown", first.clone()), Some(&pair)));
        // Either one missing is still starting.
        assert!(starting(&reply("BACKUP", first), Some(&pair)));
        assert!(starting(&reply("unknown", passed.clone()), Some(&pair)));
        // A pass that left no sync state, as without sync keys, is a pass.
        let stateless = json!({"peer": "fw2", "state": "unknown"});
        assert!(!starting(&reply("MASTER", stateless), Some(&pair)));
        // Both there, whatever they say.
        assert!(!starting(&reply("MASTER", passed), Some(&pair)));
        let apart = json!({"peer": "fw2", "state": "peer-unreachable"});
        assert!(!starting(&reply("FAULT", apart), Some(&pair)));

        // A single node and one with no configuration wait for nothing.
        let alone = json!({"peer": null, "state": "standalone"});
        assert!(!starting(
            &reply("standalone", alone.clone()),
            Some(&single)
        ));
        assert!(!starting(&reply("bootstrap", alone), None));
    }

    fn text(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }

    fn unknown(s: &StatusReply) -> String {
        let mut f = facts(s, None);
        f.level = "unknown".into();
        issue::render(&f)
    }

    #[test]
    fn the_third_failed_read_in_a_row_makes_the_level_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("issue");
        let ok = status(json!({"level": "ok", "checks": []}), Value::Null);
        let healthy = issue::render(&facts(&ok, None));
        let mut screen = Screen::new(Some(path.clone()));
        screen.show(facts(&ok, None));
        assert_eq!(text(&path), healthy);
        // Not before the third, which is the one to log, once.
        assert!(!screen.failed_read());
        assert!(!screen.failed_read());
        assert_eq!(text(&path), healthy);
        assert!(screen.failed_read());
        assert_eq!(text(&path), unknown(&ok));
        assert!(!screen.failed_read());
        assert_eq!(text(&path), unknown(&ok));

        // A good read writes the real facts and starts the count again.
        screen.show(facts(&ok, None));
        assert_eq!(text(&path), healthy);
        assert!(!screen.failed_read());
        assert!(!screen.failed_read());
        assert_eq!(text(&path), healthy);
        assert!(screen.failed_read());
        assert_eq!(text(&path), unknown(&ok));
    }

    #[test]
    fn with_nothing_read_or_no_file_kept_there_is_none_to_make_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("issue");
        let mut screen = Screen::new(Some(path.clone()));
        assert!(!screen.failed_read());
        assert!(!screen.failed_read());
        assert!(screen.failed_read());
        assert!(!path.exists());

        // The banner alone: the reads are still counted for the log.
        let ok = status(json!({"level": "ok", "checks": []}), Value::Null);
        let mut screen = Screen::new(None);
        screen.show(facts(&ok, None));
        assert!(!screen.failed_read());
        assert!(!screen.failed_read());
        assert!(screen.failed_read());
    }

    #[test]
    fn a_stale_screen_that_was_starting_no_longer_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("issue");
        let ok = status(json!({"level": "ok", "checks": []}), Value::Null);
        let mut screen = Screen::new(Some(path.clone()));
        let mut f = facts(&ok, None);
        f.starting = true;
        screen.show(f);
        for _ in 0..STALE_AFTER {
            screen.failed_read();
        }
        assert_eq!(text(&path), unknown(&ok));
    }

    #[test]
    fn the_fourth_failed_read_writes_the_screen_when_the_thirds_write_failed() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("console");
        std::fs::create_dir(&sub).unwrap();
        let path = sub.join("issue");
        let ok = status(json!({"level": "ok", "checks": []}), Value::Null);
        let mut screen = Screen::new(Some(path.clone()));
        screen.show(facts(&ok, None));
        assert!(!screen.failed_read());
        assert!(!screen.failed_read());
        // The third's write fails.
        std::fs::remove_dir_all(&sub).unwrap();
        assert!(screen.failed_read());
        assert!(!path.exists());
        // The fourth's is made, and lands; the log is not told again.
        std::fs::create_dir(&sub).unwrap();
        assert!(!screen.failed_read());
        assert_eq!(text(&path), unknown(&ok));
    }

    #[test]
    fn after_a_failed_write_the_same_facts_are_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("console");
        std::fs::create_dir(&sub).unwrap();
        let path = sub.join("issue");
        let ok = status(json!({"level": "ok", "checks": []}), Value::Null);
        let bad = status(json!({"level": "degraded", "checks": []}), Value::Null);
        let healthy = issue::render(&facts(&ok, None));
        let mut screen = Screen::new(Some(path.clone()));
        screen.show(facts(&ok, None));
        assert_eq!(text(&path), healthy);
        // A write fails, which can leave the file blank or, here, gone.
        std::fs::remove_dir_all(&sub).unwrap();
        screen.show(facts(&bad, None));
        std::fs::create_dir(&sub).unwrap();
        // The facts are the ones last written successfully, and are
        // written all the same.
        screen.show(facts(&ok, None));
        assert_eq!(text(&path), healthy);

        // And a first write that fails is made up for too.
        let path = dir.path().join("absent").join("issue");
        let mut screen = Screen::new(Some(path.clone()));
        screen.show(facts(&ok, None));
        std::fs::create_dir(dir.path().join("absent")).unwrap();
        screen.show(facts(&ok, None));
        assert_eq!(text(&path), healthy);
    }

    #[test]
    fn an_update_is_a_line_of_its_own_and_not_a_health_problem() {
        let mut s = status(json!({"level": "ok", "checks": []}), Value::Null);
        s.update = Some(
            json!({"enabled": true, "running": "0.4.0", "available": "newer", "version": "0.4.1"}),
        );
        assert_eq!(
            render(&s),
            "Sparewall fw1: MASTER, generation 4, health ok\n  \
             update      0.4.1 is available (running 0.4.0); sparewall upgrade\n"
        );
        s.update = Some(json!({"enabled": true, "running": "0.4.0", "available": "none"}));
        assert_eq!(
            render(&s),
            "Sparewall fw1: MASTER, generation 4, health ok\n"
        );
    }
}
