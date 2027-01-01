//! The login banner (#83): a `pam_motd` drop-in summarizing this node's
//! health, so a degraded node says so to whoever logs in. Written when
//! the summary changes, not on each login, so a login never waits on the
//! coordinator; it carries the time it was written, and is removed when
//! the coordinator stops. The same loop keeps the console login screen
//! (#590, [`crate::issue`]), which carries no time.

use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// A running coordinator that cannot read its status: how often in a row,
/// and what the console screen last said.
#[derive(Default)]
struct ReadFailures {
    count: u32,
    /// The facts of the screen on disk.
    shown: Option<issue::Facts>,
}

impl ReadFailures {
    /// Count a failed read. True at the third in a row, once, with the
    /// screen to write then: the last one with its level unknown, if there
    /// was one.
    fn failed(&mut self) -> (bool, Option<String>) {
        self.count = self.count.saturating_add(1);
        if self.count != STALE_AFTER {
            return (false, None);
        }
        let screen = self.shown.as_mut().map(|f| {
            f.level = "unknown".into();
            issue::render(f)
        });
        (true, screen)
    }

    fn succeeded(&mut self) {
        self.count = 0;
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
    let mut last_screen = String::new();
    let mut failures = ReadFailures::default();
    loop {
        let p = pair.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let read = with_core(&core, &events, move |c| {
            Ok((status(c, &p)?, c.active_document()?))
        });
        match read.await {
            Ok((s, doc)) => {
                failures.succeeded();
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
                if let Some(path) = &issue {
                    let facts = facts(&s, doc.as_ref());
                    let screen = issue::render(&facts);
                    if screen != last_screen {
                        // In place, for the same reason as the banner.
                        match std::fs::write(path, &screen) {
                            Ok(()) => {
                                last_screen = screen;
                                failures.shown = Some(facts);
                            }
                            Err(e) => {
                                tracing::warn!(path = %path.display(), error = %e, "cannot write the console login screen")
                            }
                        }
                    }
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "cannot read status for the login banner and screen");
                let (third, screen) = failures.failed();
                if third {
                    tracing::warn!(error = %e, "cannot read status for the login banner and screen, three times in a row");
                }
                if let (Some(path), Some(screen)) = (&issue, screen) {
                    // `last_screen` is what is on disk, so the next good
                    // read writes the real facts again.
                    match std::fs::write(path, &screen) {
                        Ok(()) => last_screen = screen,
                        Err(e) => {
                            tracing::warn!(path = %path.display(), error = %e, "cannot write the console login screen")
                        }
                    }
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
    fn the_third_failed_read_in_a_row_makes_the_screen_unknown_once() {
        let ok = status(json!({"level": "ok", "checks": []}), Value::Null);
        let mut f = ReadFailures {
            shown: Some(facts(&ok, None)),
            ..Default::default()
        };
        assert_eq!(f.failed(), (false, None));
        assert_eq!(f.failed(), (false, None));
        let mut unknown = facts(&ok, None);
        unknown.level = "unknown".into();
        let want = (true, Some(issue::render(&unknown)));
        assert_eq!(f.failed(), want);
        assert_eq!(f.failed(), (false, None));

        // A good read starts the count again.
        f.succeeded();
        assert_eq!(f.failed(), (false, None));
        assert_eq!(f.failed(), (false, None));
        assert_eq!(f.failed(), want);
    }

    #[test]
    fn with_no_screen_written_there_is_none_to_make_unknown() {
        let mut f = ReadFailures::default();
        assert_eq!(f.failed(), (false, None));
        assert_eq!(f.failed(), (false, None));
        assert_eq!(f.failed(), (true, None));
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
