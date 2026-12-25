//! Whether the resolver answers where it should (#399): on each address
//! Unbound is configured to listen on that this node holds. A listener it
//! never opened (an address added by a reload, which opens no sockets)
//! leaves the clients DHCP sends there with a resolver that doesn't
//! answer, so health degrades, before the confirm of the apply that did it.
//!
//! Each address is asked, from itself, for `localhost.`, which Unbound
//! answers from its own local zone: the forwarders and the Internet don't
//! come into it. A pair's standby holds no gateway addresses, so it asks
//! loopback and any address of its own that DHCP hands out (#561), and
//! asks again when it becomes master (#402); IPv6
//! (`::0`, every address) is left to the IPv4 checks.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use serde_json::Value;
use sparewall_config::Document;
use sparewall_config::providers::{self, Role};
use sparewall_core::{Check, Level};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

const CHECK: &str = "dns-listen";
const ROUND: Duration = Duration::from_secs(300);
/// While an address is deaf, sooner: at boot the first round can come
/// before the resolver is up.
const RETRY: Duration = Duration::from_secs(30);
/// A restart after an apply takes a moment: an address is deaf only once
/// it hasn't answered for this many tries, [`PAUSE`] apart.
const TRIES: usize = 5;
const PAUSE: Duration = Duration::from_secs(3);
const TIMEOUT: Duration = Duration::from_secs(2);
/// After a change of VRRP state, before asking.
const SETTLE: Duration = Duration::from_secs(3);

/// The IPv4 addresses Unbound listens on, with the document's resolver
/// on this node.
pub fn targets(doc: &Document, node: &str) -> Vec<Ipv4Addr> {
    if !doc.dns.as_ref().is_some_and(|d| d.enabled)
        || providers::chosen(doc, Role::Dns) != Some("unbound")
    {
        return vec![];
    }
    sparewall_render::unbound::listen_addresses(doc, node)
        .iter()
        .filter_map(|a| a.parse().ok())
        .collect()
}

/// A query for `localhost. A`, recursion desired.
fn query(id: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(27);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    m.push(9);
    m.extend_from_slice(b"localhost");
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    m
}

/// Whether a reply answers query `id`: any rcode will do, since anything
/// that replies is listening.
fn answers(id: u16, reply: &[u8]) -> bool {
    reply.len() >= 12 && u16::from_be_bytes([reply[0], reply[1]]) == id && reply[2] & 0x80 != 0
}

/// What asking `a` from itself found: `None` when the node doesn't hold
/// it (not to be asked), else whether it answered on port `port`.
pub async fn probe(a: Ipv4Addr, port: u16, tries: usize) -> Option<Result<(), String>> {
    // Bound to the address itself: the query comes from it, so Unbound's
    // access control lets it in, and a bind fails where it isn't ours.
    let sock = UdpSocket::bind(SocketAddr::from((a, 0))).await.ok()?;
    let mut last = String::new();
    for i in 0..tries {
        if i > 0 {
            tokio::time::sleep(PAUSE).await;
        }
        let mut id = [0u8; 2];
        if let Err(e) = getrandom::fill(&mut id) {
            return Some(Err(e.to_string()));
        }
        let id = u16::from_be_bytes(id);
        let ask = async {
            sock.send_to(&query(id), (a, port)).await?;
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await?;
                if from == SocketAddr::from((a, port)) && answers(id, &buf[..n]) {
                    return Ok::<_, std::io::Error>(());
                }
            }
        };
        match tokio::time::timeout(TIMEOUT, ask).await {
            Ok(Ok(())) => return Some(Ok(())),
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = format!("no answer in {} s", TIMEOUT.as_secs()),
        }
    }
    Some(Err(last))
}

/// Health from each address's result: degraded while any doesn't answer.
pub fn assess(results: &[(Ipv4Addr, Result<(), String>)]) -> Vec<Check> {
    if results.is_empty() {
        return vec![];
    }
    let deaf: Vec<String> = results
        .iter()
        .filter_map(|(a, r)| r.as_ref().err().map(|e| format!("{a}: {e}")))
        .collect();
    let (level, message) = if deaf.is_empty() {
        (
            Level::Ok,
            format!("the resolver answers on {}", count(results.len())),
        )
    } else {
        (
            Level::Degraded,
            format!(
                "the resolver doesn't answer on {} of {} \
                 (restart sparewall-unbound to have it listen): {}",
                deaf.len(),
                count(results.len()),
                deaf.join("; ")
            ),
        )
    };
    vec![Check::new(CHECK, level, message)]
}

fn count(n: usize) -> String {
    if n == 1 {
        "1 address".into()
    } else {
        format!("{n} addresses")
    }
}

pub async fn dns_listen_loop(core: Core, events: broadcast::Sender<Value>) {
    let mut rx = events.subscribe();
    loop {
        let wanted = with_core_raw(&core, &events, |c| {
            let node = c.node().to_string();
            Ok(c.active_document()?.map(|d| targets(&d, &node)))
        })
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
        let results: Vec<(Ipv4Addr, Result<(), String>)> = futures_util::future::join_all(
            wanted
                .iter()
                .map(|a| async { (*a, probe(*a, 53, TRIES).await) }),
        )
        .await
        .into_iter()
        .filter_map(|(a, r)| Some((a, r?)))
        .collect();
        for (a, r) in &results {
            if let Err(e) = r {
                tracing::warn!(address = %a, error = e, "the resolver does not answer");
            }
        }
        let checks = assess(&results);
        let round = if results.iter().any(|(_, r)| r.is_err()) {
            RETRY
        } else {
            ROUND
        };
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks(CHECK, checks);
            Ok(())
        })
        .await;
        // Wake on an apply or a rollback, a change of VRRP state (a new
        // master holds the gateway addresses, a standby no longer does,
        // #402), or after a round.
        let woke = tokio::time::timeout(round, async {
            loop {
                match rx.recv().await {
                    Ok(v) => {
                        let t = v["type"].as_str().unwrap_or_default();
                        if ["applied", "rolled-back", "vrrp"].contains(&t) {
                            return t == "vrrp";
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                }
            }
        })
        .await;
        // keepalived adds the addresses as it changes state: give it a
        // moment, since an address not yet held isn't asked.
        if woke == Ok(true) {
            tokio::time::sleep(SETTLE).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_query_asks_for_localhost() {
        let q = query(0x1234);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[12..23], b"\x09localhost\x00");
        assert_eq!(&q[23..], &[0, 1, 0, 1]);
    }

    #[test]
    fn degraded_while_any_is_deaf() {
        assert!(assess(&[]).is_empty());
        let a: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let b: Ipv4Addr = "127.0.0.1".parse().unwrap();
        let ok = assess(&[(a, Ok(())), (b, Ok(()))]);
        assert_eq!(ok[0].level, Level::Ok);
        assert_eq!(ok[0].message, "the resolver answers on 2 addresses");
        assert_eq!(
            assess(&[(b, Ok(()))])[0].message,
            "the resolver answers on 1 address"
        );
        let c = assess(&[(a, Err("no answer in 2 s".into())), (b, Ok(()))]);
        assert_eq!(c[0].level, Level::Degraded);
        assert!(c[0].message.contains("1 of 2"), "{}", c[0].message);
        assert!(
            c[0].message.contains("192.0.2.1: no answer"),
            "{}",
            c[0].message
        );
    }

    #[test]
    fn the_standalone_example_listens_on_its_gateways_and_loopback() {
        let path = format!(
            "{}/../../examples/standalone.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let doc = sparewall_config::parse(
            &std::fs::read_to_string(path).unwrap(),
            sparewall_config::Format::Yaml,
        )
        .unwrap();
        let mut t = targets(&doc, "fw1");
        t.sort();
        assert_eq!(
            t,
            ["127.0.0.1", "192.0.2.1", "198.51.100.1"].map(|a| a.parse::<Ipv4Addr>().unwrap())
        );
    }

    /// A resolver on loopback that answers, a port where none listens,
    /// and an address this host doesn't hold.
    #[tokio::test]
    async fn an_address_answers_or_not() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = server.recv_from(&mut buf).await {
                buf[2] |= 0x80;
                let _ = server.send_to(&buf[..n], from).await;
            }
        });
        assert_eq!(probe(Ipv4Addr::LOCALHOST, port, 1).await, Some(Ok(())));
        // Nothing on the port: refused (ICMP).
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let none = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(matches!(
            probe(Ipv4Addr::LOCALHOST, none, 1).await,
            Some(Err(_))
        ));
        // An address that isn't the host's: not asked.
        assert_eq!(probe("192.0.2.123".parse().unwrap(), 53, 1).await, None);
    }
}
