//! Which resolver the node's own lookups use (#659): its own, while that
//! one can answer, else the DNS servers DHCP gave its links, so that a
//! node whose resolver is down can still download what fixes it.
//!
//! systemd-resolved asks a global server with the domain `~.` before any
//! link's, and never falls back to them when it fails, so the choice is
//! made here: [`FILE`], which a drop-in of its links to, names loopback or
//! nothing, and resolved reloads it.
//!
//! The resolver has to answer two questions. The root zone's NS records
//! are signed, so an answer says that the clock is close enough for DNSSEC:
//! a node that boots with a wrong clock finds its time servers through
//! DHCP's, and changes over once chrony has set it. They stay in its cache
//! for days, though. So it's asked for the host the node's image comes
//! from too, whose answer registries let be kept for a minute or so: that
//! says it reaches the servers it asks, and is the name that an update
//! needs.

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
/// How often a resolver that runs is asked for more than that.
const REACH_ROUND: Duration = Duration::from_secs(30);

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

/// A question, and with it what counts as an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Question {
    /// The root's NS records: some of them.
    Root,
    /// Any name's address: whether there is one doesn't matter.
    Name(String),
}

fn query(id: u16, q: &Question) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    let kind = match q {
        Question::Root => 2,
        Question::Name(n) => {
            for label in n.split('.').filter(|l| !l.is_empty() && l.len() < 64) {
                m.push(label.len() as u8);
                m.extend_from_slice(label.as_bytes());
            }
            1
        }
    };
    m.extend_from_slice(&[0, 0, kind, 0, 1]);
    m
}

/// Whether `reply` answers query `id`; `None` if it isn't a reply to it.
fn good(id: u16, q: &Question, reply: &[u8]) -> Option<bool> {
    let ours =
        reply.len() >= 12 && u16::from_be_bytes([reply[0], reply[1]]) == id && reply[2] & 0x80 != 0;
    let (rcode, answers) = (reply.get(3)? & 0x0f, reply.get(6..8)? != [0, 0]);
    ours.then_some(match q {
        Question::Root => rcode == 0 && answers,
        // No such name is an answer too; SERVFAIL isn't.
        Question::Name(_) => rcode == 0 || rcode == 3,
    })
}

/// The host of an image's name (`ghcr.io/sparewall/sparewall@sha256:…`), if
/// it's one DNS knows.
fn registry(image: &str) -> Option<String> {
    let host = image.split_once('/')?.0.split(':').next()?;
    let dns = host.contains('.') && host.parse::<Ipv4Addr>().is_err();
    dns.then(|| host.to_string())
}

async fn answers(server: SocketAddr, q: &Question) -> bool {
    let run = async {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
        sock.connect(server).await.ok()?;
        let mut id = [0u8; 2];
        getrandom::fill(&mut id).ok()?;
        let id = u16::from_be_bytes(id);
        sock.send(&query(id, q)).await.ok()?;
        let mut buf = [0u8; 1232];
        loop {
            let n = sock.recv(&mut buf).await.ok()?;
            if let Some(g) = good(id, q, &buf[..n]) {
                return Some(g);
            }
        }
    };
    matches!(tokio::time::timeout(TIMEOUT, run).await, Ok(Some(true)))
}

/// What a round asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// Whether the resolver is there: `localhost`, which it knows itself.
    There,
    /// Whether it can look names up.
    Reach,
}

async fn ask(server: SocketAddr, ask: Ask, registry: &str) -> bool {
    let name = |n: &str| Question::Name(n.into());
    match ask {
        Ask::There => answers(server, &name("localhost")).await,
        Ask::Reach => {
            answers(server, &Question::Root).await && answers(server, &name(registry)).await
        }
    }
}

/// The choice so far.
#[derive(Debug, Default)]
struct Choice {
    own: bool,
    misses: u32,
    reached: Option<Instant>,
}

impl Choice {
    /// What to ask this round: everything before changing over, and now
    /// and then after.
    fn next(&self, now: Instant) -> Ask {
        match self.reached {
            Some(t) if self.own && self.misses == 0 && now < t + REACH_ROUND => Ask::There,
            _ => Ask::Reach,
        }
    }

    /// Take a round's answer.
    fn heard(&mut self, asked: Ask, good: bool, now: Instant) {
        if good {
            self.misses = 0;
            if asked == Ask::Reach {
                self.reached = Some(now);
                self.own = true;
            }
        } else {
            self.misses += 1;
            self.own &= self.misses < MISSES;
        }
    }
}

/// Write the choice and have resolved read it, unless it's there already
/// and the last reload worked.
async fn put(
    file: &Path,
    own: bool,
    reloaded: bool,
    reload: impl AsyncFnOnce() -> bool,
) -> Result<bool, String> {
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
    if !reload().await {
        return Err(format!("cannot reload {UNIT}"));
    }
    // Only a change is news.
    Ok(there.as_deref() != Some(&text))
}

async fn reload_resolved() -> bool {
    tokio::process::Command::new("systemctl")
        .args(["reload", UNIT])
        .status()
        .await
        .is_ok_and(|s| s.success())
}

pub async fn node_dns_loop(core: Core, events: broadcast::Sender<Value>) {
    let file = Path::new(FILE);
    let mut choice = Choice {
        // As an earlier run of this process left it.
        own: std::fs::read_to_string(file).is_ok_and(|t| t == contents(true)),
        ..Choice::default()
    };
    let mut told: Option<String> = None;
    // Whether resolved has read a file an earlier run left isn't known: the
    // run may have ended before the reload, or the reload failed.
    let mut reloaded = !file.exists();
    loop {
        let wanted = with_core_raw(&core, &events, |c| {
            Ok(c.active_document()?.is_some_and(|d| wanted(&d)))
        })
        .await;
        match wanted {
            Ok(true) => {
                let asked = choice.next(Instant::now());
                let host = crate::service::booted_image_digest()
                    .and_then(|i| registry(&i))
                    .or_else(|| registry(crate::upgrade::IMAGE_REPO))
                    .unwrap_or_default();
                let good = ask((Ipv4Addr::LOCALHOST, 53).into(), asked, &host).await;
                choice.heard(asked, good, Instant::now());
            }
            Ok(false) => choice = Choice::default(),
            // Not known this time: as it was.
            Err(_) => {}
        }
        let done = put(file, choice.own, reloaded, reload_resolved).await;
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
        reloaded = failed.is_none();
        told = failed;
        tokio::time::sleep(ROUND).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(c: &mut Choice, now: Instant, good: bool) -> Ask {
        let asked = c.next(now);
        c.heard(asked, good, now);
        asked
    }

    #[test]
    fn it_changes_over_when_names_resolve_and_back_when_nothing_answers() {
        let t = Instant::now();
        let mut c = Choice::default();
        // Not up yet, or the clock is wrong.
        for _ in 0..3 {
            assert_eq!(run(&mut c, t, false), Ask::Reach);
            assert!(!c.own);
        }
        assert_eq!(run(&mut c, t, true), Ask::Reach);
        assert!(c.own);
        // Then it's only asked whether it's there.
        assert_eq!(run(&mut c, t + ROUND, true), Ask::There);
        // A restart misses one round.
        run(&mut c, t + ROUND * 2, false);
        assert!(c.own);
        assert_eq!(run(&mut c, t + ROUND * 3, true), Ask::Reach);
        assert!(c.own);
        // Gone: two in a row. It has to resolve to come back.
        run(&mut c, t + ROUND * 4, false);
        run(&mut c, t + ROUND * 5, false);
        assert!(!c.own);
        assert_eq!(run(&mut c, t + ROUND * 6, true), Ask::Reach);
        assert!(c.own);
    }

    #[test]
    fn a_resolver_that_runs_but_cannot_resolve_is_left() {
        let t = Instant::now();
        let mut c = Choice::default();
        run(&mut c, t, true);
        let later = t + REACH_ROUND;
        assert_eq!(run(&mut c, later, false), Ask::Reach);
        assert_eq!(run(&mut c, later + ROUND, false), Ask::Reach);
        assert!(!c.own);
    }

    #[test]
    fn what_counts_as_an_answer() {
        let name = Question::Name("ghcr.io".into());
        let mut r = query(7, &Question::Root);
        assert_eq!(good(7, &Question::Root, &r), None, "a query");
        r[2] |= 0x80;
        assert_eq!(good(7, &Question::Root, &r), Some(false), "no records");
        assert_eq!(good(7, &name, &r), Some(true));
        r[7] = 13;
        assert_eq!(good(7, &Question::Root, &r), Some(true));
        assert_eq!(good(8, &Question::Root, &r), None);
        r[3] |= 2;
        assert_eq!(good(7, &name, &r), Some(false), "SERVFAIL");
        r[3] |= 3;
        assert_eq!(good(7, &name, &r), Some(true), "NXDOMAIN");
        assert_eq!(good(7, &name, &r[..3]), None);
        assert_eq!(
            query(7, &name)[12..],
            *b"\x04ghcr\x02io\x00\x00\x01\x00\x01"
        );
    }

    #[test]
    fn the_registry_is_the_images() {
        for (image, want) in [
            ("ghcr.io/sparewall/sparewall@sha256:0", Some("ghcr.io")),
            (
                "registry.example.net:5000/sw:1",
                Some("registry.example.net"),
            ),
            ("10.0.2.2:5000/sparewall:next", None),
            ("localhost/sparewall:next", None),
            ("@sha256:0", None),
        ] {
            assert_eq!(registry(image).as_deref(), want, "{image}");
        }
        assert!(registry(crate::upgrade::IMAGE_REPO).is_some());
    }

    /// A resolver with the root in its cache and no way out isn't good
    /// enough.
    #[tokio::test]
    async fn a_warm_cache_does_not_hide_an_outage() {
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let at = s.local_addr().unwrap();
        let serve = async {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = s.recv_from(&mut buf).await.unwrap();
                buf[2] |= 0x80;
                if buf[12] == 0 {
                    buf[7] = 13;
                } else if &buf[13..22] != b"localhost" {
                    buf[3] |= 2;
                }
                s.send_to(&buf[..n], from).await.unwrap();
            }
        };
        let asks = async {
            assert!(ask(at, Ask::There, "ghcr.io").await);
            assert!(answers(at, &Question::Root).await);
            assert!(!ask(at, Ask::Reach, "ghcr.io").await);
        };
        tokio::select! {
            () = serve => unreachable!(),
            () = asks => {}
        }
        drop(s);
        // Nobody there: known at once.
        let t = Instant::now();
        assert!(!ask(at, Ask::There, "ghcr.io").await);
        assert!(t.elapsed() < TIMEOUT);
    }

    /// A reload that failed is tried again, also by the next run, though
    /// the file already says what it should.
    #[tokio::test]
    async fn a_failed_reload_is_made_up_for() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("resolved/node.conf");
        assert_eq!(put(&f, false, true, async || panic!()).await, Ok(false));
        assert_eq!(put(&f, true, true, async || true).await, Ok(true));
        assert_eq!(put(&f, true, true, async || panic!()).await, Ok(false));
        assert!(put(&f, false, true, async || false).await.is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), contents(false));
        let mut again = false;
        let r = put(&f, false, false, async || {
            again = true;
            true
        });
        assert_eq!(r.await, Ok(false));
        assert!(again);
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
}
