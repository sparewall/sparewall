//! DHCP takeover by the VRRP master (design: "DHCP HA").
//!
//! Kea's hot-standby standby declares its partner down only after it has
//! seen `max-unacked-clients` distinct clients go unanswered, which on a
//! small network may never happen. VRRP already decides which node is
//! alive, over every client VLAN: when this node is the master, the peer
//! is unreachable over the sync tunnel, and it answers ARP on none of the
//! client networks either (`reach`), the coordinator has Kea serve the
//! primary's scope (`ha-scopes`).
//!
//! The client networks are the evidence (#438): after a role swap the
//! master is often Kea's standby, and a cut sync path alone (Kea's HA runs
//! through the tunnel too) would otherwise make both nodes serve the whole
//! pool, unreplicated. A peer that still answers ARP there is alive, and
//! its Kea goes on serving its scope. When the peer returns, the scopes go
//! back to this node's own (`ha-scopes` again), rather than waiting for a
//! Kea state change that may not come.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sparewall_config::model::DhcpHa;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;

use sparewall_core::{Check, Level};

use crate::peer::Pair;
use crate::service::{Core, with_core_raw};

pub const CONTROL_SOCKET: &str = "/run/kea/kea4-ctrl-socket";
/// How long the peer must be gone before taking over, so a node that is
/// merely restarting its coordinator is not mistaken for a dead one.
const GRACE: Duration = Duration::from_secs(15);

/// Send one command to Kea's control socket.
async fn kea(command: Value) -> Result<Value, String> {
    let mut s = tokio::net::UnixStream::connect(CONTROL_SOCKET)
        .await
        .map_err(|e| format!("{CONTROL_SOCKET}: {e}"))?;
    s.write_all(command.to_string().as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    // Kea answers and closes the connection.
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf))
        .await
        .map_err(|_| "kea did not answer".to_string())?
        .map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&buf).map_err(|e| format!("kea: {e}"))?;
    match v["result"].as_i64() {
        Some(0) => Ok(v),
        _ => Err(format!("kea: {}", v["text"].as_str().unwrap_or("error"))),
    }
}

/// Whether the local Kea already serves `primary`'s scope.
fn serving(status: &Value, primary: &str) -> bool {
    let local = &status["arguments"]["high-availability"][0]["ha-servers"]["local"];
    local["state"] == "partner-down"
        || local["scopes"]
            .as_array()
            .is_some_and(|s| s.iter().any(|x| x == primary))
}

/// What the takeover loop sees in a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub master: bool,
    /// Unreachable over the sync tunnel.
    pub unreachable: bool,
    /// How many client networks were probed, and on how many the peer
    /// answered ARP (`reach`).
    pub probed: usize,
    pub peer_answers: usize,
}

/// What to do about DHCP this round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Nothing,
    /// Serve the primary's scope too.
    TakeOver,
    /// The peer is back: serve this node's own scopes again.
    HandBack,
}

/// The decision, given how long the peer has looked dead and whether this
/// node took over (#438). Dead means: unreachable over the sync tunnel,
/// and silent on every client network probed. With nothing probed yet
/// (the first rounds), there is no evidence either way: wait.
pub fn decide(s: Seen, dead_for: Option<Duration>, took_over: bool) -> Act {
    let dead = s.unreachable && s.probed > 0 && s.peer_answers == 0;
    if s.master && dead && dead_for.is_some_and(|d| d >= GRACE) && !took_over {
        return Act::TakeOver;
    }
    if took_over && !s.unreachable && s.peer_answers > 0 {
        return Act::HandBack;
    }
    Act::Nothing
}

/// The `dhcp` check, from the local Kea's HA state (#438), and whether
/// this node serves the primary's scope after a takeover.
pub fn assess(status: &Value, took_over: bool, waiting_for: Option<Duration>) -> Check {
    let local = &status["arguments"]["high-availability"][0]["ha-servers"]["local"];
    let state = local["state"].as_str().unwrap_or("unknown");
    let (level, msg) = match state {
        // Before a takeover, which Kea forgets when it gets here (#541):
        // a terminated standby serves no scope, whatever the peer does.
        "terminated" => {
            let serves = took_over || local["scopes"].as_array().is_some_and(|s| !s.is_empty());
            let what = if serves {
                "this node still serves DHCP, without its peer"
            } else {
                "this node serves no DHCP clients"
            };
            (
                Level::Degraded,
                format!(
                    "Kea's HA terminated (the nodes' clocks differ by more than a minute?): {what}. Once fixed, restart sparewall-kea on both nodes, one right after the other: until both have restarted, DHCP may be down"
                ),
            )
        }
        _ if took_over => (
            Level::Degraded,
            "serving the whole pool: the peer looks down on every network".to_string(),
        ),
        "hot-standby" | "load-balancing" | "backup" => (Level::Ok, state.to_string()),
        "in-maintenance" | "partner-in-maintenance" => (
            Level::Degraded,
            format!("Kea is {state}: DHCP may be disabled on one server"),
        ),
        "partner-down" => (
            Level::Degraded,
            "Kea's partner is down: serving the whole pool".to_string(),
        ),
        "waiting" | "syncing" | "ready" if waiting_for.is_some_and(|d| d >= STUCK) => (
            Level::Degraded,
            format!(
                "Kea has been {state} for {} min",
                waiting_for.unwrap_or_default().as_secs() / 60
            ),
        ),
        "waiting" | "syncing" | "ready" => (Level::Ok, state.to_string()),
        // Unknown, or unreadable: not healthy (review of #463).
        other => (
            Level::Degraded,
            format!("Kea's HA state is {other}, not one this node knows"),
        ),
    };
    Check::new("dhcp", level, msg)
}

/// Both servers in hot-standby, as the local Kea sees them now: the
/// partner's state only counts while Kea is in touch with it, as
/// `last-state` can be from before an outage (review of #463).
pub fn partners_settled(status: &Value) -> bool {
    let servers = &status["arguments"]["high-availability"][0]["ha-servers"];
    let remote = &servers["remote"];
    servers["local"]["state"] == "hot-standby"
        && remote["in-touch"] == true
        && remote["communication-interrupted"] != true
        && remote["last-state"] == "hot-standby"
}

/// Whether this node serves the primary's scope while it isn't the
/// primary, outside partner-down: an `ha-scopes` override, ours (review
/// of #463: known from Kea itself, so a restart of sparewalld doesn't
/// forget it).
pub fn overridden(status: &Value, node: &str, primary: &str) -> bool {
    let local = &status["arguments"]["high-availability"][0]["ha-servers"]["local"];
    node != primary
        && local["state"] != "partner-down"
        && local["scopes"]
            .as_array()
            .is_some_and(|s| s.iter().any(|x| x == primary))
}

/// Whether a takeover still holds: ours from before a restart of
/// sparewalld, too, as Kea keeps it (review of #463), but not once Kea
/// has dropped the scope, on a restart of its own or when its HA
/// terminated (#541).
fn still_took_over(status: &Value, node: &str, primary: &str, took_over: bool) -> bool {
    overridden(status, node, primary) || (took_over && serving(status, primary))
}

/// How long Kea may wait or sync before the check says so.
const STUCK: Duration = Duration::from_secs(300);

pub async fn takeover_loop(core: Core, events: broadcast::Sender<Value>, pair: Pair) {
    let mut down_since: Option<Instant> = None;
    let mut took_over = false;
    let mut waiting_since: Option<Instant> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (seen, role) = {
            let p = pair.lock().unwrap_or_else(|p| p.into_inner());
            (
                Seen {
                    master: p.role.as_deref() == Some("MASTER"),
                    unreachable: p.paired && !p.reachable,
                    probed: p.reach.len(),
                    peer_answers: p.reach.iter().filter(|r| r.peer).count(),
                },
                p.role.clone(),
            )
        };
        let dead = seen.unreachable && seen.probed > 0 && seen.peer_answers == 0;
        if dead {
            down_since.get_or_insert_with(Instant::now);
        } else {
            down_since = None;
        }
        let Ok(ha) = with_core_raw(&core, &events, |c| {
            Ok(c.active_document()?.and_then(|d| {
                let dhcp = d.dhcp.as_ref()?;
                (d.is_pair() && dhcp.ha.unwrap_or(DhcpHa::HotStandby) == DhcpHa::HotStandby)
                    .then(|| {
                        d.cluster
                            .nodes
                            .first()
                            .cloned()
                            .zip(Some(c.node().to_string()))
                    })
                    .flatten()
            }))
        })
        .await
        else {
            continue;
        };
        let Some((primary, node)) = ha else {
            took_over = false;
            let _ = with_core_raw(&core, &events, |c| {
                c.set_named_checks("dhcp", vec![]);
                Ok(())
            })
            .await;
            continue;
        };
        let status = match kea(json!({"command": "status-get"})).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(error = %e, "kea status");
                let check = Check::new(
                    "dhcp",
                    Level::Degraded,
                    format!("cannot read Kea's HA status: {e}"),
                );
                let _ = with_core_raw(&core, &events, move |c| {
                    c.set_named_checks("dhcp", vec![check]);
                    Ok(())
                })
                .await;
                continue;
            }
        };
        took_over = still_took_over(&status, &node, &primary, took_over);
        let state = status["arguments"]["high-availability"][0]["ha-servers"]["local"]["state"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if ["waiting", "syncing", "ready"].contains(&state.as_str()) {
            waiting_since.get_or_insert_with(Instant::now);
        } else {
            waiting_since = None;
        }
        let mut act = if took_over || !serving(&status, &primary) {
            decide(seen, down_since.map(|t| t.elapsed()), took_over)
        } else {
            Act::Nothing
        };
        // Hand back only once both servers are in hot-standby again, so a
        // returning partner still negotiating never leaves the pool unserved.
        if act == Act::HandBack && !partners_settled(&status) {
            act = Act::Nothing;
        }
        match act {
            Act::TakeOver => {
                match kea(json!({"command": "ha-scopes", "arguments": {"scopes": [primary]}})).await
                {
                    Ok(_) => {
                        took_over = true;
                        tracing::warn!(
                            scope = %primary,
                            "the peer is down on every network and this node is the VRRP master: serving all DHCP clients"
                        );
                        let _ = events.send(json!({"type": "dhcp-takeover", "scope": primary}));
                    }
                    Err(e) => tracing::warn!(error = %e, "cannot take over DHCP"),
                }
            }
            Act::HandBack => {
                // The scopes hot-standby gives this node: the primary's own,
                // the standby none.
                let own: Vec<&str> = if node == primary {
                    vec![primary.as_str()]
                } else {
                    vec![]
                };
                match kea(json!({"command": "ha-scopes", "arguments": {"scopes": own}})).await {
                    Ok(_) => {
                        took_over = false;
                        tracing::info!(role = ?role, "the peer is back: serving this node's own DHCP scopes again");
                        let _ = events.send(json!({"type": "dhcp-handback"}));
                    }
                    Err(e) => tracing::warn!(error = %e, "cannot hand DHCP back"),
                }
            }
            Act::Nothing => {}
        }
        let check = assess(&status, took_over, waiting_since.map(|t| t.elapsed()));
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks("dhcp", vec![check]);
            Ok(())
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serving_scope() {
        let st = |state: &str, scopes: Value| {
            json!({"result": 0, "arguments": {"high-availability": [
                {"ha-servers": {"local": {"state": state, "scopes": scopes}}}
            ]}})
        };
        assert!(!serving(&st("communication-interrupted", json!([])), "fw1"));
        assert!(serving(&st("hot-standby", json!(["fw1"])), "fw1"));
        assert!(serving(&st("partner-down", json!([])), "fw1"));
        assert!(!serving(&json!({"result": 0}), "fw1"));
    }

    fn seen(master: bool, unreachable: bool, probed: usize, answers: usize) -> Seen {
        Seen {
            master,
            unreachable,
            probed,
            peer_answers: answers,
        }
    }

    /// #438: only a peer that is gone everywhere is taken over from.
    #[test]
    fn takes_over_only_from_a_peer_gone_everywhere() {
        let long = Some(GRACE);
        // Dead: unreachable, silent on both networks, past the grace time.
        assert_eq!(decide(seen(true, true, 2, 0), long, false), Act::TakeOver);
        // Scenario A: only the sync path cut; the peer answers ARP.
        assert_eq!(decide(seen(true, true, 2, 1), long, false), Act::Nothing);
        // Not yet the grace time, or nothing probed yet, or the backup.
        assert_eq!(
            decide(seen(true, true, 2, 0), Some(Duration::from_secs(3)), false),
            Act::Nothing
        );
        assert_eq!(decide(seen(true, true, 0, 0), long, false), Act::Nothing);
        assert_eq!(decide(seen(false, true, 2, 0), long, false), Act::Nothing);
        // Already taken over: not again.
        assert_eq!(decide(seen(true, true, 2, 0), long, true), Act::Nothing);
    }

    /// #438, scenario B: once the peer is back, the scopes go back too.
    #[test]
    fn hands_back_when_the_peer_returns() {
        assert_eq!(decide(seen(true, false, 2, 2), None, true), Act::HandBack);
        // Back on a network but not over the tunnel yet: not yet.
        assert_eq!(decide(seen(true, true, 2, 1), None, true), Act::Nothing);
        // Never took over: nothing to give back.
        assert_eq!(decide(seen(true, false, 2, 2), None, false), Act::Nothing);
    }

    #[test]
    fn the_dhcp_check() {
        let st = |state: &str| {
            json!({"result": 0, "arguments": {"high-availability": [
                {"ha-servers": {"local": {"state": state, "scopes": []}}}
            ]}})
        };
        assert_eq!(assess(&st("hot-standby"), false, None).level, Level::Ok);
        assert_eq!(
            assess(&st("hot-standby"), true, None).level,
            Level::Degraded
        );
        assert_eq!(
            assess(&st("partner-down"), false, None).level,
            Level::Degraded
        );
        assert_eq!(
            assess(&st("terminated"), false, None).level,
            Level::Degraded
        );
        assert_eq!(
            assess(&st("waiting"), false, Some(Duration::from_secs(10))).level,
            Level::Ok
        );
        assert_eq!(
            assess(&st("waiting"), false, Some(STUCK)).level,
            Level::Degraded
        );
    }

    /// #541: a standby that took over once, and whose HA then terminated,
    /// said it served the whole pool while it served nothing.
    #[test]
    fn a_terminated_standby_serves_nothing() {
        let st = |state: &str, scopes: Value| {
            json!({"result": 0, "arguments": {"high-availability": [
                {"ha-servers": {"local": {"state": state, "scopes": scopes}}}
            ]}})
        };
        let gone = st("terminated", json!([]));
        assert!(!still_took_over(&gone, "fw2", "fw1", true));
        let c = assess(&gone, false, None);
        assert_eq!(c.level, Level::Degraded);
        assert!(c.message.contains("HA terminated"), "{}", c.message);
        assert!(
            c.message.contains("serves no DHCP clients"),
            "{}",
            c.message
        );
        // The primary keeps its own scope.
        let own = st("terminated", json!(["fw1"]));
        let c = assess(&own, false, None);
        assert!(c.message.contains("still serves DHCP"), "{}", c.message);
        // So does a standby that takes over once terminated.
        assert!(still_took_over(&own, "fw2", "fw1", false));
        let c = assess(&own, true, None);
        assert!(c.message.contains("HA terminated"), "{}", c.message);
        assert!(c.message.contains("still serves DHCP"), "{}", c.message);
        // A takeover holds while Kea has the scope, or the partner is
        // down; a restarted Kea has forgotten it.
        assert!(still_took_over(
            &st("hot-standby", json!(["fw1"])),
            "fw2",
            "fw1",
            true
        ));
        assert!(still_took_over(
            &st("partner-down", json!([])),
            "fw2",
            "fw1",
            true
        ));
        assert!(!still_took_over(
            &st("waiting", json!([])),
            "fw2",
            "fw1",
            true
        ));
    }

    #[test]
    fn hand_back_waits_for_both_servers() {
        let st = |local: &str, remote: &str| {
            json!({"result": 0, "arguments": {"high-availability": [{"ha-servers": {
                "local": {"state": local}, "remote": {"last-state": remote, "in-touch": true}}}]}})
        };
        assert!(partners_settled(&st("hot-standby", "hot-standby")));
        assert!(!partners_settled(&st("hot-standby", "waiting")));
        assert!(!partners_settled(&st("partner-down", "hot-standby")));
    }

    /// Review of #463: the partner's state counts only while Kea is in
    /// touch with it; an override is known from Kea's own scopes; an
    /// unknown state isn't healthy.
    #[test]
    fn fresh_state_overrides_and_unknown_states() {
        let st = |in_touch: bool, interrupted: bool| {
            json!({"result": 0, "arguments": {"high-availability": [{"ha-servers": {
                "local": {"state": "hot-standby", "scopes": ["fw1"]},
                "remote": {"last-state": "hot-standby", "in-touch": in_touch,
                           "communication-interrupted": interrupted}}}]}})
        };
        assert!(partners_settled(&st(true, false)));
        assert!(!partners_settled(&st(false, false)), "stale");
        assert!(!partners_settled(&st(true, true)), "interrupted");
        // fw2 (the standby) serving fw1's scope in hot-standby: ours.
        assert!(overridden(&st(true, false), "fw2", "fw1"));
        assert!(
            !overridden(&st(true, false), "fw1", "fw1"),
            "the primary's own"
        );
        let odd = json!({"result": 0, "arguments": {"high-availability": [
            {"ha-servers": {"local": {"state": "in-maintenance"}}}]}});
        assert_eq!(assess(&odd, false, None).level, Level::Degraded);
        assert_eq!(
            assess(&json!({"result": 0}), false, None).level,
            Level::Degraded
        );
    }
}
