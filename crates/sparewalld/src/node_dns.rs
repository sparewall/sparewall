//! Which resolver the node's own lookups use (#659): its own, while that
//! one can answer, else the DNS servers DHCP gave its links, so that a
//! node whose resolver is down can still download what fixes it.
//!
//! systemd-resolved asks a global server with the domain `~.` before any
//! link's, and never falls back to them when it fails, so the choice is
//! made here: [`FILE`], which a drop-in of its links to, names loopback or
//! nothing, and resolved reloads it.
//!
//! The resolver is asked for the root zone's NS records. They are signed,
//! so an answer says that it runs, reaches the servers it asks, and that
//! the clock is close enough for DNSSEC (and for a forwarder's
//! certificate). A node that boots with a wrong clock therefore finds its
//! time servers through DHCP's, and changes over once chrony has set it.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use sparewall_config::Document;
use sparewall_config::providers::{self, Role};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

/// Linked from `/run/systemd/resolved.conf.d` (tmpfiles.d/sparewall.conf).
const FILE: &str = "/run/sparewall/resolved/node.conf";
const UNIT: &str = "systemd-resolved.service";
const ROUND: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(3);
/// Rounds in a row without an answer before it's left: an apply may
/// restart it.
const MISSES: u32 = 2;
/// How often a resolver that runs is asked for the root again, which it
/// may have to look up.
const ROOT_ROUND: Duration = Duration::from_secs(60);

/// Whether the document has the node use its own resolver.
fn wanted(doc: &Document) -> bool {
    doc.dns
        .as_ref()
        .is_some_and(|d| d.enabled && d.serve_node.unwrap_or(true))
        && providers::chosen(doc, Role::Dns) == Some("unbound")
}

/// What resolved reads. Empty settings undo the others: it keeps a domain
/// that's only gone from its files.
fn contents(own: bool) -> String {
    let (dns, domains) = if own { ("127.0.0.1", "~.") } else { ("", "") };
    format!("# Written by sparewalld (dns.serve_node).\n[Resolve]\nDNS={dns}\nDomains={domains}\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// The root's NS records.
    Root,
    /// `localhost.`, which the resolver knows by itself.
    Localhost,
}

fn query(id: u16, ask: Ask) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    match ask {
        Ask::Root => m.extend_from_slice(&[0, 0, 2, 0, 1]),
        Ask::Localhost => m.extend_from_slice(b"\x09localhost\x00\x00\x01\x00\x01"),
    }
    m
}

/// Whether `reply` answers query `id` without an error, or isn't a reply
/// to it.
fn good(id: u16, reply: &[u8]) -> Option<bool> {
    let ours =
        reply.len() >= 12 && u16::from_be_bytes([reply[0], reply[1]]) == id && reply[2] & 0x80 != 0;
    ours.then(|| reply[3] & 0x0f == 0)
}

async fn answers(server: SocketAddr, ask: Ask) -> bool {
    let run = async {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
        sock.connect(server).await.ok()?;
        let mut id = [0u8; 2];
        getrandom::fill(&mut id).ok()?;
        let id = u16::from_be_bytes(id);
        sock.send(&query(id, ask)).await.ok()?;
        let mut buf = [0u8; 1232];
        loop {
            let n = sock.recv(&mut buf).await.ok()?;
            if let Some(g) = good(id, &buf[..n]) {
                return Some(g);
            }
        }
    };
    matches!(tokio::time::timeout(TIMEOUT, run).await, Ok(Some(true)))
}

/// The choice so far.
#[derive(Debug, Default)]
struct Choice {
    own: bool,
    misses: u32,
    root_asked: Option<Instant>,
}

impl Choice {
    /// What to ask this round: the root before changing over, and now and
    /// then after.
    fn ask(&self, now: Instant) -> Ask {
        match self.root_asked {
            Some(t) if self.own && self.misses == 0 && now < t + ROOT_ROUND => Ask::Localhost,
            _ => Ask::Root,
        }
    }

    /// Take a round's answer.
    fn heard(&mut self, ask: Ask, good: bool, now: Instant) {
        if ask == Ask::Root {
            self.root_asked = Some(now);
        }
        if good {
            self.misses = 0;
            self.own |= ask == Ask::Root;
        } else {
            self.misses += 1;
            self.own &= self.misses < MISSES;
        }
    }
}

/// Write the choice and have resolved read it, unless it's there already
/// and the last reload worked.
async fn put(file: &Path, own: bool, reloaded: bool) -> Result<bool, String> {
    let text = contents(own);
    let there = std::fs::read_to_string(file).ok();
    if reloaded && (there.as_deref() == Some(&text) || (there.is_none() && !own)) {
        return Ok(false);
    }
    let err = |e: std::io::Error| format!("{}: {e}", file.display());
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d).map_err(err)?;
    }
    std::fs::write(file, &text).map_err(err)?;
    let ok = tokio::process::Command::new("systemctl")
        .args(["reload", UNIT])
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !ok {
        return Err(format!("cannot reload {UNIT}"));
    }
    Ok(true)
}

pub async fn node_dns_loop(core: Core, events: broadcast::Sender<Value>) {
    let file = Path::new(FILE);
    let mut choice = Choice {
        // As an earlier run of this process left it.
        own: std::fs::read_to_string(file).is_ok_and(|t| t == contents(true)),
        ..Choice::default()
    };
    let mut told: Option<String> = None;
    loop {
        let wanted = with_core_raw(&core, &events, |c| {
            Ok(c.active_document()?.is_some_and(|d| wanted(&d)))
        })
        .await;
        match wanted {
            Ok(true) => {
                let ask = choice.ask(Instant::now());
                let good = answers((Ipv4Addr::LOCALHOST, 53).into(), ask).await;
                choice.heard(ask, good, Instant::now());
            }
            Ok(false) => choice = Choice::default(),
            // Not known this time: as it was.
            Err(_) => {}
        }
        let done = put(file, choice.own, told.is_none()).await;
        let failed = done.as_ref().err().cloned();
        match done {
            Ok(false) => {}
            Ok(true) if choice.own => tracing::info!("the node's lookups use its own resolver"),
            Ok(true) if matches!(wanted, Ok(true)) => tracing::warn!(
                "the node's own resolver can't answer: its lookups use DHCP's DNS servers"
            ),
            Ok(true) => tracing::info!("the node's lookups use DHCP's DNS servers"),
            Err(e) if told.as_ref() == Some(&e) => {}
            Err(e) => tracing::warn!(error = e, "cannot change the node's DNS servers"),
        }
        told = failed;
        tokio::time::sleep(ROUND).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(c: &mut Choice, now: Instant, good: bool) -> Ask {
        let ask = c.ask(now);
        c.heard(ask, good, now);
        ask
    }

    #[test]
    fn it_changes_over_when_the_root_resolves_and_back_when_nothing_answers() {
        let t = Instant::now();
        let mut c = Choice::default();
        // Not up yet, or the clock is wrong.
        for _ in 0..3 {
            assert_eq!(run(&mut c, t, false), Ask::Root);
            assert!(!c.own);
        }
        assert_eq!(run(&mut c, t, true), Ask::Root);
        assert!(c.own);
        // Then it's only asked whether it's there.
        assert_eq!(run(&mut c, t + ROUND, true), Ask::Localhost);
        // A restart misses one round.
        run(&mut c, t + ROUND * 2, false);
        assert!(c.own);
        assert_eq!(run(&mut c, t + ROUND * 3, true), Ask::Root);
        assert!(c.own);
        // Gone: two in a row. It takes the root to come back.
        run(&mut c, t + ROUND * 4, false);
        run(&mut c, t + ROUND * 5, false);
        assert!(!c.own);
        assert_eq!(run(&mut c, t + ROUND * 6, true), Ask::Root);
        assert!(c.own);
    }

    #[test]
    fn a_resolver_that_runs_but_cannot_resolve_is_left() {
        let t = Instant::now();
        let mut c = Choice::default();
        run(&mut c, t, true);
        let later = t + ROOT_ROUND;
        assert_eq!(run(&mut c, later, false), Ask::Root);
        assert_eq!(run(&mut c, later + ROUND, false), Ask::Root);
        assert!(!c.own);
    }

    #[test]
    fn only_an_answer_without_an_error_is_good() {
        let mut r = query(7, Ask::Root);
        assert_eq!(good(7, &r), None, "a query");
        r[2] |= 0x80;
        assert_eq!(good(7, &r), Some(true));
        assert_eq!(good(8, &r), None);
        r[3] |= 2;
        assert_eq!(good(7, &r), Some(false), "SERVFAIL");
        assert_eq!(good(7, &r[..8]), None);
    }

    #[test]
    fn on_with_the_resolver_unless_turned_off() {
        let path = format!(
            "{}/../../examples/standalone.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(path).unwrap();
        let mut d = sparewall_config::parse(&text, sparewall_config::Format::Yaml).unwrap();
        assert!(wanted(&d));
        d.dns.as_mut().unwrap().serve_node = Some(false);
        assert!(!wanted(&d));
        d.dns.as_mut().unwrap().serve_node = None;
        d.dns.as_mut().unwrap().enabled = false;
        assert!(!wanted(&d));
    }

    #[tokio::test]
    async fn a_server_answers_or_not() {
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let at = s.local_addr().unwrap();
        let serve = async {
            let mut buf = [0u8; 512];
            for rcode in [0, 2] {
                let (n, from) = s.recv_from(&mut buf).await.unwrap();
                buf[2] |= 0x80;
                buf[3] |= rcode;
                s.send_to(&buf[..n], from).await.unwrap();
            }
        };
        let ask = async {
            assert!(answers(at, Ask::Root).await);
            assert!(!answers(at, Ask::Root).await);
        };
        tokio::join!(serve, ask);
        drop(s);
        // Nobody there: known at once.
        let t = Instant::now();
        assert!(!answers(at, Ask::Localhost).await);
        assert!(t.elapsed() < TIMEOUT);
    }
}
