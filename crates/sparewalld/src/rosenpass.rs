//! The sync tunnel's post-quantum key (#497): Rosenpass, in its provider
//! container, agrees a fresh WireGuard preshared key with the peer every
//! two minutes and publishes it (only an *exchanged* key: never the
//! random one it writes after three minutes without an exchange). This
//! module installs each on the tunnel, keeps it and the peer's Rosenpass
//! public key, and says in health how old the key is.
//!
//! - **Installed as it comes.** `wg set` puts it on the tunnel's peer, and
//!   networkd's key file gets it too, so a netdev networkd recreates
//!   reads the same. WireGuard uses a new preshared key from its next
//!   handshake; the session in progress carries on, so the two nodes
//!   installing it a moment apart costs one retried handshake at most.
//! - **Replaced when the nodes disagree** (#549). Two exchanges started
//!   at once, one by each node, can leave each with the other's key
//!   (rosenpass#452), and every handshake fails from then on. Rosenpass
//!   can't tell, but WireGuard can: with no handshake since a new key
//!   went on and one overdue, a node restarts its Rosenpass for a fresh
//!   exchange ([`Proof`]). One node goes first, so that the two don't
//!   start together again. That usually fits in what is left of the
//!   session in progress, so the tunnel never stops. If handshakes fail
//!   for another reason, the restarts back off until one succeeds.
//! - **Kept.** The key last installed and the peer's public key are kept
//!   under [`STATE_DIR`], each with the peer's sync key they belong to. A
//!   node that reboots comes back with the key its peer still holds, and
//!   Rosenpass runs before the tunnel, which the peer's public key is
//!   fetched through, is up. For a peer with another sync key (a node
//!   replaced), the coordinator installs all zeros, WireGuard's "none",
//!   and the pair starts over.
//! - **Never broken by Rosenpass stopping.** Without an exchange the
//!   tunnel keeps the last key: still post-quantum against a recording,
//!   only no longer fresh. Health degrades after [`STALE`].
//! - **Turned off** (`cluster.sync_post_quantum: false`): back to zeros.
//! - **Nothing sensitive crosses before it** (#512): until a handshake
//!   with the peer's current sync key has used a key from Rosenpass, a
//!   node sends the peer neither cluster secrets nor a generation
//!   ([`hold`]). Having the key isn't enough (#601): the session in
//!   progress carries on without it for up to two minutes. So with the
//!   first key, a node takes the peer off the tunnel and puts it back
//!   ([`rejoin`]), which ends that session at once, and any handshake
//!   after it used the key. That is recorded ([`STATE_PROVED`]) until the
//!   tunnel goes back to "none" or the peer is replaced. A node rebuilt
//!   gets its secrets and its configuration only then, seconds after the
//!   tunnel comes up.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sparewall_api::RosenpassKeyReply;
use sparewall_config::Document;
use sparewall_config::topology::SYNC_TUNNEL_IFACE;
use sparewall_core::linux::forget_proof;
use sparewall_core::{Check, Level};
use sparewall_render::rosenpass::{
    OWN_PUBLIC_KEY, PEER_DIR, PEER_KEY, PUBLISHED, STATE_DIR, STATE_IGNORED, STATE_PEER_FOR,
    STATE_PEER_KEY, STATE_PROVED, STATE_PSK, UNIT, WAITING, is_key, kept_psk,
};
use sparewall_render::{SYNC_PSK_RUNTIME, ZERO_KEY};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

const CHECK: &str = "sync-pq";
const ROUND: Duration = Duration::from_secs(2);
/// How often to ask the peer whether its public key changed (a Rosenpass
/// state volume lost, say), once it has one.
const REASK: Duration = Duration::from_secs(600);
/// How often to ask a peer that has none yet, or didn't answer: often,
/// since secrets and configuration wait for the first key (#512), and the
/// first ask after pairing often comes before the tunnel is up.
const RETRY: Duration = Duration::from_secs(5);
/// A key older than this, or none this long after pairing, degrades
/// health. Rosenpass exchanges every two minutes; this rides out a
/// reboot of the peer.
const STALE: Duration = Duration::from_secs(600);
/// How long the tunnel may go without a handshake and without a new key
/// before this node drops its key for WireGuard's "none" (see
/// [`round`]), counted from when this process first wanted one, so a
/// node that just booted keeps its kept key.
const FALLBACK: Duration = Duration::from_secs(600);

/// How often to look whether the tunnel took a new key ([`Proof`]).
const LOOK: Duration = Duration::from_secs(5);
/// When a handshake is overdue. WireGuard makes a new one every two
/// minutes, trying every 5 s, and drops the session at three.
const OVERDUE: Duration = Duration::from_secs(140);
/// How long a new key gets before it's called into question.
const SETTLE: Duration = Duration::from_secs(15);
/// How much longer the second node waits than the first: enough for the
/// first's Rosenpass to restart and exchange a key.
const TURN: Duration = Duration::from_secs(20);
/// How long after restarting Rosenpass before doing it again with still no
/// handshake: doubled each time, up to [`BACKOFF_MAX`].
const BACKOFF: Duration = Duration::from_secs(60);
const BACKOFF_MAX: Duration = Duration::from_secs(1800);

/// The schema revision of the first release with Rosenpass (0.12.0). A
/// peer that reads less runs none: it is sent to as before (#512).
const PEER_SINCE: u32 = 11;

/// Where the tunnel's key and its proof are kept, for [`hold`]: [`STATE_DIR`] on a real
/// system. Unset (a fake system, with no Rosenpass), nothing is held.
static HOLD_STATE: OnceLock<PathBuf> = OnceLock::new();

pub fn set_hold_state(dir: PathBuf) {
    let _ = HOLD_STATE.set(dir);
}

/// Why this node must not send the peer its cluster secrets or a
/// generation yet (#512): the pair runs Rosenpass, and no handshake with
/// the peer's current sync key has used a key from it. `peer_reads` is the
/// schema revision the peer reads, from its hello.
pub fn hold(doc: &Document, node: &str, peer_reads: u32) -> Option<String> {
    let dir = HOLD_STATE.get()?;
    let kept = std::fs::read_to_string(dir.join(STATE_PSK)).ok();
    let proved = std::fs::read_to_string(dir.join(STATE_PROVED)).ok();
    hold_for(doc, node, peer_reads, kept.as_deref(), proved.as_deref())
}

fn hold_for(
    doc: &Document,
    node: &str,
    peer_reads: u32,
    kept: Option<&str>,
    proved: Option<&str>,
) -> Option<String> {
    let ends = sparewall_render::rosenpass::ends(doc, node)?;
    if peer_reads < PEER_SINCE {
        return None;
    }
    let peer_sync_key = doc.cluster.sync_keys.get(&ends.peer_name)?;
    if kept
        .and_then(|k| kept_psk(k, peer_sync_key))
        .is_some_and(|k| k != ZERO_KEY)
        && proved.and_then(|p| session_of(p, peer_sync_key)) == Some(Session::Proved)
    {
        return None;
    }
    Some(format!(
        "the sync tunnel to {} isn't protected by a post-quantum key yet: cluster secrets and \
         configuration wait for that (sync-pq says how it stands)",
        ends.peer_name
    ))
}

/// This node's public key for the peer, unless it holds it already.
pub fn key_for_peer(have: Option<&str>) -> RosenpassKeyReply {
    let Ok(key) = std::fs::read(OWN_PUBLIC_KEY) else {
        return RosenpassKeyReply {
            digest: None,
            key: None,
        };
    };
    let digest = hex::encode(Sha256::digest(&key));
    let key = (have != Some(digest.as_str()))
        .then(|| base64::engine::general_purpose::STANDARD.encode(&key));
    RosenpassKeyReply {
        digest: Some(digest),
        key,
    }
}

#[derive(Default)]
struct State {
    /// The key on the tunnel, and since when; for whose sync key.
    installed: Option<(String, SystemTime)>,
    for_peer: Option<String>,
    /// When this node last asked the peer for its public key.
    asked: Option<Instant>,
    /// Since when the pair has wanted a key.
    wanted_since: Option<Instant>,
    /// Why the peer's key couldn't be had, for health.
    ask_error: Option<String>,
    /// Back on WireGuard's "none" after a tunnel down for [`FALLBACK`].
    fell_back: bool,
    /// Whether the tunnel works with the key Rosenpass exchanged last.
    proof: Proof,
    /// When the tunnel's session was restarted without a record of it.
    unrecorded: Option<Instant>,
    /// Why to restart Rosenpass, once the coordinator's lock is released.
    restart: Option<&'static str>,
}

/// Whether a handshake has used the last key, and what was done about it
/// if not (#549).
#[derive(Default)]
struct Proof {
    /// When the last key went on, until a handshake uses it or Rosenpass
    /// is restarted for another.
    key: Option<Instant>,
    looked: Option<Instant>,
    /// Restarts since the last handshake, and when the last was. Kept
    /// across the keys they bring, which would otherwise allow another
    /// restart each.
    tried: Option<(u32, Instant)>,
}

impl Proof {
    fn new_key(&mut self, now: Instant) {
        self.key = Some(now);
        self.looked = Some(now);
    }

    /// Whether it's time to look at the last handshake.
    fn due(&self, now: Instant) -> bool {
        self.key.is_some() && self.looked.is_none_or(|t| now - t >= LOOK)
    }

    /// The last handshake was `handshake` ago: whether to restart
    /// Rosenpass now.
    fn look(&mut self, now: Instant, handshake: Duration, first: bool) -> bool {
        self.looked = Some(now);
        if self.tried.is_some_and(|(_, at)| handshake < now - at) {
            self.tried = None;
        }
        let Some(key_age) = self.key.map(|t| now - t) else {
            return false;
        };
        if handshake < key_age {
            self.key = None;
            return false;
        }
        let tries = match self.tried {
            Some((n, at)) if now - at < backoff(n) => return false,
            Some((n, _)) => n,
            None => 0,
        };
        if !disagree(key_age, handshake, first) {
            return false;
        }
        self.tried = Some((tries + 1, now));
        self.key = None;
        true
    }
}

/// How long to wait after the `n`th restart in a row.
fn backoff(n: u32) -> Duration {
    BACKOFF
        .saturating_mul(1 << n.saturating_sub(1).min(16))
        .min(BACKOFF_MAX)
}

/// Whether the two nodes look to hold different keys: this one has had
/// its key for `key_age`, and the last handshake, `handshake` ago, is
/// older than that and overdue. `first` is the node that acts first.
fn disagree(key_age: Duration, handshake: Duration, first: bool) -> bool {
    let turn = if first { Duration::ZERO } else { TURN };
    handshake > key_age && key_age >= SETTLE + turn && handshake >= OVERDUE + turn
}

/// A question to the peer, put to it without the coordinator's lock.
struct Ask {
    /// The peer it's for: an answer that comes after it was replaced is
    /// dropped.
    peer_sync_key: String,
    /// Its public key that this node has.
    have: Option<Vec<u8>>,
}

type Answer = (String, Result<Option<Vec<u8>>, String>);

pub async fn rosenpass_loop(core: Core, events: broadcast::Sender<Value>) {
    let mut st = State::default();
    let mut answer: Option<Answer> = None;
    loop {
        // Under the coordinator's lock, from the document it runs now (an
        // in-doubt node may be on the old link): it changes the tunnel, the
        // key file and the proof too, and a step based on the peer before
        // would undo that (#601).
        let (given, mut state) = (answer.take(), std::mem::take(&mut st));
        let r = with_core_raw(&core, &events, move |c| {
            let node = c.node().to_string();
            let doc = c.live_document().unwrap_or_default();
            let (checks, ask) = match &doc {
                Some(d) => step(d, &node, Path::new(STATE_DIR), &mut state, &mut Wg, given),
                None => (Vec::new(), None),
            };
            c.set_named_checks(CHECK, checks);
            Ok((state, ask.zip(doc), node))
        })
        .await;
        let ask = match r {
            Ok((state, ask, node)) => {
                st = state;
                ask.map(|(a, d)| (a, d, node))
            }
            // A new State finds out from the disk again.
            Err(e) => {
                tracing::warn!(error = %e, "cannot look after the sync tunnel's post-quantum key");
                None
            }
        };
        // These can take long, so without the lock.
        if let Some(why) = st.restart.take() {
            restart_rosenpass(why).await;
        }
        if let Some((a, doc, node)) = ask {
            let r = ask_peer(&doc, &node, a.have.as_deref()).await;
            answer = Some((a.peer_sync_key, r));
            continue;
        }
        tokio::time::sleep(ROUND).await;
    }
}

/// One look at the tunnel and its key: the health checks, and what to ask
/// the peer, whose answer the next step gets.
fn step(
    doc: &Document,
    node: &str,
    state_dir: &Path,
    st: &mut State,
    tunnel: &mut dyn Tunnel,
    answer: Option<Answer>,
) -> (Vec<Check>, Option<Ask>) {
    let mut ask = None;
    let checks = round(doc, node, state_dir, st, tunnel, answer, &mut ask);
    (checks, ask)
}

fn round(
    doc: &Document,
    node: &str,
    state_dir: &Path,
    st: &mut State,
    tunnel: &mut dyn Tunnel,
    answer: Option<Answer>,
    ask: &mut Option<Ask>,
) -> Vec<Check> {
    let Some(peer) = doc.peer_of(node) else {
        *st = State::default();
        return Vec::new();
    };
    let Some(peer_sync_key) = doc.cluster.sync_keys.get(peer).cloned() else {
        *st = State::default();
        return Vec::new();
    };
    if !doc.cluster.sync_keys.contains_key(node) {
        *st = State::default();
        return Vec::new();
    }
    let Some(ends) = sparewall_render::rosenpass::ends(doc, node) else {
        // Paired with it off: back to WireGuard's "none" on both nodes
        // (the change reaches each), once.
        if st.installed.as_ref().is_none_or(|(k, _)| k != ZERO_KEY) {
            if let Err(e) = forget_proof(state_dir) {
                return cannot_reset(&e);
            }
            let _ = std::fs::remove_file(state_dir.join(STATE_PSK));
            match install(tunnel, &peer_sync_key, ZERO_KEY) {
                Ok(()) => st.installed = Some((ZERO_KEY.into(), SystemTime::now())),
                Err(e) => {
                    tracing::warn!(error = %e, "cannot take the post-quantum key off the sync tunnel")
                }
            }
        }
        st.wanted_since = None;
        return Vec::new();
    };
    let now = Instant::now();
    let wanted_since = *st.wanted_since.get_or_insert(now);

    // Another peer (a node replaced): forget everything agreed with the
    // old one. The netdev, recreated with the new peer's sync key, reads
    // zeros (kept_psk() refuses the old key for it); Rosenpass waits for
    // the new peer's public key; and the key it published last, agreed
    // with the old peer, is never installed.
    if st.for_peer.as_deref() != Some(peer_sync_key.as_str()) {
        // A read that fails isn't a key that's gone: change nothing until
        // it works.
        let read = |f| read_state(&state_dir.join(f));
        let (kept_for, kept) = match read(STATE_PEER_FOR).and_then(|f| Ok((f, read(STATE_PSK)?))) {
            Ok(k) => k,
            Err(e) => return unreadable_key(&e),
        };
        let replaced = st.for_peer.is_some()
            || (!kept_for.trim().is_empty() && kept_for.trim() != peer_sync_key)
            || (!kept.trim().is_empty() && kept_psk(&kept, &peer_sync_key).is_none());
        if replaced {
            tracing::info!(peer, "a new peer: its post-quantum key starts over");
            // First, so that a restart midway still never installs it;
            // until it's recorded, nothing is dropped, and nothing new is
            // installed (st.for_peer still names the old peer, so the
            // next round comes back here).
            if let Err(e) =
                ignore_published(state_dir, tunnel).and_then(|()| forget_proof(state_dir))
            {
                return cannot_reset(&e);
            }
            for f in [STATE_PEER_KEY, STATE_PEER_FOR, STATE_PSK] {
                let _ = std::fs::remove_file(state_dir.join(f));
            }
            let _ = std::fs::remove_file(tunnel.peer_dir().join(PEER_KEY));
            st.restart = Some("the peer's new public key");
        }
        // What the tunnel holds now: the kept key, which the coordinator
        // installed when it wrote the netdev, or zeros. Set it live too,
        // in case the netdev predates the key file (an upgrade from 0.11).
        let kept = match read(STATE_PSK) {
            Ok(k) => k,
            Err(e) => return unreadable_key(&e),
        };
        let (psk, when) = match kept_psk(&kept, &peer_sync_key) {
            Some(k) => (
                k.to_string(),
                std::fs::metadata(state_dir.join(STATE_PSK))
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH),
            ),
            None => (ZERO_KEY.to_string(), SystemTime::UNIX_EPOCH),
        };
        if psk == ZERO_KEY
            && let Err(e) = forget_proof(state_dir)
        {
            return cannot_reset(&e);
        }
        if let Err(e) = install(tunnel, &peer_sync_key, &psk) {
            tracing::warn!(error = %e, "cannot put the kept post-quantum key on the sync tunnel");
        }
        st.installed = Some((psk, when));
        st.proof = Proof::default();
        st.for_peer = Some(peer_sync_key.clone());
        st.asked = None;
    }

    // The peer's public key, where the container reads it.
    let kept_peer_key = std::fs::read(state_dir.join(STATE_PEER_KEY)).ok();
    if let Some(k) = &kept_peer_key {
        let run = tunnel.peer_dir().join(PEER_KEY);
        if std::fs::read(&run).ok().as_ref() != Some(k)
            && let Err(e) = write_private(&run, k, 0o644)
        {
            tracing::warn!(error = %e, "cannot hand Rosenpass the peer's public key");
        }
    }
    if let Some((_, r)) = answer.filter(|(k, _)| *k == peer_sync_key) {
        st.asked = Some(now);
        st.ask_error = match r {
            Ok(None) => None,
            Ok(Some(key)) => {
                let changed = kept_peer_key.is_some();
                match keep_peer_key(state_dir, &peer_sync_key, &key) {
                    Ok(()) => {
                        let run = tunnel.peer_dir().join(PEER_KEY);
                        if let Err(e) = write_private(&run, &key, 0o644) {
                            tracing::warn!(error = %e, "cannot hand Rosenpass the peer's public key");
                        }
                        tracing::info!(peer, "have the peer's Rosenpass public key");
                        // A new key replaces the one Rosenpass started
                        // with; the first it picks up by itself.
                        if changed {
                            st.restart = Some("the peer's new public key");
                        }
                        None
                    }
                    Err(e) => Some(format!("cannot keep the peer's public key: {e}")),
                }
            }
            Err(e) => Some(e),
        };
    }
    let due = match st.asked {
        None => true,
        Some(t) if kept_peer_key.is_some() && st.ask_error.is_none() => now - t >= REASK,
        Some(t) => now - t >= RETRY,
    };
    if due {
        st.asked = Some(now);
        *ask = Some(Ask {
            peer_sync_key: peer_sync_key.clone(),
            have: kept_peer_key.clone(),
        });
    }

    // A newly exchanged key.
    // Not while Rosenpass is about to restart for another peer key: what it
    // has published may be the old one's.
    if st.restart.is_none()
        && let Ok(Some(published)) = tunnel.published()
    {
        let psk = published.trim();
        // A marker that can't be read might name this key: install nothing
        // until it can.
        let fresh = is_key(psk)
            && psk != ZERO_KEY
            && st.installed.as_ref().is_none_or(|(k, _)| k != psk)
            && match ignored(state_dir, psk) {
                Ok(ignore) => !ignore,
                Err(e) => return unreadable_marker(&e),
            };
        if fresh {
            // The first key after "none": the sessions so far had none, so
            // an older proof says nothing about them.
            if st.installed.as_ref().is_none_or(|(k, _)| k == ZERO_KEY) {
                if let Err(e) = forget_proof(state_dir) {
                    return cannot_reset(&e);
                }
                st.unrecorded = None;
            }
            match keep_psk(state_dir, &peer_sync_key, psk) {
                Ok(()) => match install(tunnel, &peer_sync_key, psk) {
                    Ok(()) => {
                        if st.installed.as_ref().is_none_or(|(k, _)| k == ZERO_KEY) {
                            tracing::info!(peer, "the sync tunnel has a post-quantum key");
                        }
                        st.installed = Some((psk.to_string(), SystemTime::now()));
                        st.fell_back = false;
                        // From now, not the round's start: a handshake in
                        // between used the key before.
                        st.proof.new_key(Instant::now());
                        let _ = std::fs::remove_file(state_dir.join(STATE_IGNORED));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot put a new post-quantum key on the sync tunnel")
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "cannot keep the sync tunnel's post-quantum key")
                }
            }
        }
    }

    // The key file, rewritten with each netdev, holds another when the
    // coordinator couldn't tell which to use: put the right one back.
    if let Some((psk, _)) = &st.installed
        && tunnel.key_file().is_some_and(|t| t.trim() != psk)
    {
        if psk == ZERO_KEY
            && let Err(e) = forget_proof(state_dir)
        {
            return cannot_reset(&e);
        }
        if let Err(e) = install(tunnel, &peer_sync_key, psk) {
            tracing::warn!(error = %e, "cannot put the sync tunnel's key back");
        }
    }

    // Whether the tunnel's sessions use a key from Rosenpass (#601).
    let mut protected = false;
    if let Some((psk, _)) = st.installed.clone().filter(|(k, _)| k != ZERO_KEY) {
        match proof_of(state_dir, &peer_sync_key) {
            Some(Session::Proved) => protected = true,
            Some(Session::Waiting) => {
                if tunnel
                    .handshake_age(&peer_sync_key)
                    .is_some_and(|a| a != Duration::MAX)
                {
                    match keep_proof(state_dir, &peer_sync_key, Session::Proved) {
                        Ok(()) => {
                            tracing::info!(peer, "{PROTECTED}");
                            protected = true;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "cannot record that the sync tunnel uses its post-quantum key")
                        }
                    }
                }
            }
            // Not each round, if it can't be recorded.
            None if st.unrecorded.is_some_and(|t| t.elapsed() < REASK) => {}
            None => match rejoin(tunnel, doc, node, &psk) {
                Ok(true) => {
                    // If the peer holds another key, this ends in a fresh
                    // exchange.
                    st.proof.new_key(Instant::now());
                    if let Err(e) = keep_proof(state_dir, &peer_sync_key, Session::Waiting) {
                        tracing::warn!(error = %e, "cannot record that the sync tunnel's session was restarted");
                        st.unrecorded = Some(Instant::now());
                    }
                }
                // No tunnel yet.
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(peer, error = %e, "cannot restart the sync tunnel's session with its post-quantum key")
                }
            },
        }
    }

    // A new key the peer may not hold (#549): settled by the first
    // handshake that uses it, or by a fresh exchange.
    if st.proof.due(Instant::now())
        && let Some(handshake) = tunnel.handshake_age(&peer_sync_key)
        && st.proof.look(Instant::now(), handshake, node < peer)
    {
        tracing::warn!(
            peer,
            "no handshake on the sync tunnel since its last post-quantum key: the peer may hold another; restarting Rosenpass to exchange a new one"
        );
        st.restart = Some("a fresh exchange");
    }

    // The tunnel down, holding a key the peer may not: one rolled back to
    // a release without Rosenpass, say, or whose kept key was lost. Each
    // node waits for the other's Rosenpass, which needs no tunnel; with
    // neither a handshake nor a new key for FALLBACK, it goes back to
    // WireGuard's own key exchange, which the next exchange replaces. A
    // node can't tell this from someone blocking the tunnel for as long:
    // that buys them no more than the pair had before Rosenpass, and
    // health says so.
    if let Some((k, at)) = &st.installed
        && k != ZERO_KEY
        && now - wanted_since >= FALLBACK
        && SystemTime::now().duration_since(*at).unwrap_or_default() >= FALLBACK
        && tunnel
            .handshake_age(&peer_sync_key)
            .is_some_and(|a| a >= FALLBACK)
    {
        tracing::warn!(
            peer,
            "no handshake on the sync tunnel for 10 minutes: back to WireGuard's own key exchange until Rosenpass exchanges a new key"
        );
        if let Err(e) = ignore_published(state_dir, tunnel).and_then(|()| forget_proof(state_dir)) {
            return cannot_reset(&e);
        }
        protected = false;
        let _ = std::fs::remove_file(state_dir.join(STATE_PSK));
        match install(tunnel, &peer_sync_key, ZERO_KEY) {
            Ok(()) => {
                st.installed = Some((ZERO_KEY.into(), SystemTime::now()));
                st.fell_back = true;
                st.proof = Proof::default();
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot take the post-quantum key off the sync tunnel")
            }
        }
    }

    vec![health(
        st,
        &ends.peer_name,
        now - wanted_since,
        kept_peer_key.is_some(),
        protected,
    )]
}

fn health(
    st: &State,
    peer: &str,
    wanted_for: Duration,
    have_peer_key: bool,
    protected: bool,
) -> Check {
    let age = st
        .installed
        .as_ref()
        .filter(|(k, _)| k != ZERO_KEY)
        .map(|(_, t)| SystemTime::now().duration_since(*t).unwrap_or_default());
    match age {
        // Secrets and configuration wait for the handshake.
        Some(_) if !protected => Check::new(
            CHECK,
            if wanted_for < STALE {
                Level::Ok
            } else {
                Level::Degraded
            },
            format!(
                "post-quantum key exchanged with {peer}: waiting for the sync tunnel's first handshake that uses it"
            ),
        ),
        Some(a) if a <= STALE => Check::new(
            CHECK,
            Level::Ok,
            format!(
                "post-quantum key exchanged with {peer} {}s ago",
                a.as_secs()
            ),
        ),
        Some(a) => Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "post-quantum key last exchanged with {peer} {} min ago: the tunnel keeps it until \
                 Rosenpass on both nodes exchanges again (is sparewall-rosenpass running on both?)",
                a.as_secs() / 60
            ),
        ),
        None if st.fell_back => Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "no post-quantum key on the sync tunnel: no handshake with {peer} for 10 minutes, so it went \
                 back to WireGuard's own key exchange until Rosenpass exchanges a new key \
                 (does {peer} run 0.12.0 or later, with sparewall-rosenpass running?)"
            ),
        ),
        None if wanted_for < STALE => Check::new(
            CHECK,
            Level::Ok,
            format!("waiting for the first post-quantum key exchange with {peer}"),
        ),
        None => Check::new(
            CHECK,
            Level::Degraded,
            match (&st.ask_error, have_peer_key) {
                (Some(e), _) => format!(
                    "no post-quantum key on the sync tunnel: no Rosenpass public key from {peer} ({e})"
                ),
                (None, false) => format!(
                    "no post-quantum key on the sync tunnel: {peer} has no Rosenpass public key yet \
                     (does it run 0.12.0 or later?)"
                ),
                (None, true) => format!(
                    "no post-quantum key on the sync tunnel: Rosenpass has not exchanged one with {peer} \
                     (is sparewall-rosenpass running on both nodes?)"
                ),
            },
        ),
    }
}

/// The peer's public key, if it has one and it isn't `have`'s.
async fn ask_peer(
    doc: &Document,
    node: &str,
    have: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, String> {
    use sparewall_api::PeerRosenpassProxy;
    let (own, peer, _) = crate::peer::tunnel_addrs(doc, node).ok_or("not paired")?;
    let mut conn = crate::peer::connect(crate::peer::Link { own, peer }).await?;
    let have = have.map(|k| hex::encode(Sha256::digest(k)));
    let r = tokio::time::timeout(Duration::from_secs(60), conn.rosenpass_key(have.as_deref()))
        .await
        .map_err(|_| "the peer did not answer in 60 s".to_string())?
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let Some(b64) = r.key else {
        return Ok(None);
    };
    let key = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("the peer's key is not base64: {e}"))?;
    if r.digest.as_deref() != Some(hex::encode(Sha256::digest(&key)).as_str()) {
        return Err("the peer's key does not match its digest".into());
    }
    Ok(Some(key))
}

/// Never install what Rosenpass has published now (see [`STATE_IGNORED`]).
/// An error means the marker may not be on disk: the caller must not go
/// on to drop what it would protect, but try again next round.
fn ignore_published(dir: &Path, tunnel: &dyn Tunnel) -> std::io::Result<()> {
    let Some(published) = tunnel.published()? else {
        return Ok(());
    };
    let digest = hex::encode(Sha256::digest(published.trim().as_bytes()));
    write_private(
        &dir.join(STATE_IGNORED),
        format!("{digest}\n").as_bytes(),
        0o600,
    )?;
    if ignored(dir, published.trim())? {
        Ok(())
    } else {
        Err(std::io::Error::other("the marker reads back wrong"))
    }
}

/// Health while a reset waits on [`ignore_published`].
fn cannot_reset(e: &std::io::Error) -> Vec<Check> {
    tracing::warn!(error = %e, "cannot keep which post-quantum key not to install; trying again");
    vec![Check::new(
        CHECK,
        Level::Degraded,
        format!(
            "cannot record which post-quantum key never to install again ({e}) under {}: \
             the sync tunnel's key is left as it is until that works",
            STATE_DIR
        ),
    )]
}

/// Health while the marker can't be read: no new key goes on.
fn unreadable_marker(e: &std::io::Error) -> Vec<Check> {
    tracing::warn!(error = %e, "cannot read which post-quantum key not to install; installing none");
    vec![Check::new(
        CHECK,
        Level::Degraded,
        format!(
            "cannot read which post-quantum key never to install ({e}) under {}: \
             no new key goes on the sync tunnel until it can",
            STATE_DIR
        ),
    )]
}

/// What the journal says once a handshake has used a key from Rosenpass.
const PROTECTED: &str = "the sync tunnel is protected by its post-quantum key";

/// How the tunnel's sessions with the peer stand (#601), as
/// [`STATE_PROVED`] has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Session {
    /// Restarted with a key from Rosenpass, so the next handshake uses one.
    Waiting,
    /// A handshake used one, and the tunnel has had one ever since.
    Proved,
}

fn session_of(state: &str, peer_sync_key: &str) -> Option<Session> {
    match state.trim().strip_prefix(peer_sync_key)?.trim() {
        "" => Some(Session::Proved),
        WAITING => Some(Session::Waiting),
        _ => None,
    }
}

fn proof_of(dir: &Path, peer_sync_key: &str) -> Option<Session> {
    session_of(
        &std::fs::read_to_string(dir.join(STATE_PROVED)).ok()?,
        peer_sync_key,
    )
}

fn keep_proof(dir: &Path, peer_sync_key: &str, s: Session) -> std::io::Result<()> {
    let text = match s {
        Session::Waiting => format!("{peer_sync_key} {WAITING}\n"),
        Session::Proved => format!("{peer_sync_key}\n"),
    };
    write_private(&dir.join(STATE_PROVED), text.as_bytes(), 0o600)
}

/// A state file's text: empty if there's none.
fn read_state(p: &Path) -> std::io::Result<String> {
    match std::fs::read_to_string(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        r => r,
    }
}

/// Health while the kept key can't be read: the tunnel is left alone.
fn unreadable_key(e: &std::io::Error) -> Vec<Check> {
    tracing::warn!(error = %e, "cannot read the sync tunnel's kept post-quantum key; trying again");
    vec![Check::new(
        CHECK,
        Level::Degraded,
        format!(
            "cannot read the sync tunnel's kept post-quantum key ({e}) under {STATE_DIR}: \
             the tunnel is left as it is until that works"
        ),
    )]
}

/// Whether the marker names `psk`. No marker names nothing; one that
/// can't be read is an error, never "not ignored".
fn ignored(dir: &Path, psk: &str) -> std::io::Result<bool> {
    match std::fs::read_to_string(dir.join(STATE_IGNORED)) {
        Ok(d) => Ok(d.trim() == hex::encode(Sha256::digest(psk.as_bytes()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn keep_peer_key(dir: &Path, peer_sync_key: &str, key: &[u8]) -> std::io::Result<()> {
    write_private(
        &dir.join(STATE_PEER_FOR),
        format!("{peer_sync_key}\n").as_bytes(),
        0o600,
    )?;
    write_private(&dir.join(STATE_PEER_KEY), key, 0o600)
}

fn keep_psk(dir: &Path, peer_sync_key: &str, psk: &str) -> std::io::Result<()> {
    write_private(
        &dir.join(STATE_PSK),
        format!("{peer_sync_key} {psk}\n").as_bytes(),
        0o600,
    )
}

/// Write `data` atomically and durably, the file created with `mode`.
fn write_private(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().expect("absolute path");
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.new",
        path.file_name().expect("file name").to_string_lossy()
    ));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}

/// The sync tunnel as it runs, its key file, and the key that Rosenpass
/// has published.
trait Tunnel {
    /// Where the container reads the peer's public key.
    fn peer_dir(&self) -> PathBuf;
    fn published(&self) -> std::io::Result<Option<String>>;
    fn key_file(&self) -> Option<String>;
    fn write_key_file(&mut self, psk: &str) -> Result<(), String>;
    /// The peers' keys; `None` without a tunnel.
    fn peers(&self) -> Result<Option<Vec<String>>, String>;
    fn wg(&mut self, args: &[String]) -> Result<(), String>;
    /// How long ago the last handshake with the peer was: `None` without
    /// one of that key, a very long time if there was none since it was
    /// added.
    fn handshake_age(&self, peer_sync_key: &str) -> Option<Duration>;
}

struct Wg;

fn output(program: &str, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

impl Tunnel for Wg {
    fn peer_dir(&self) -> PathBuf {
        PEER_DIR.into()
    }

    fn published(&self) -> std::io::Result<Option<String>> {
        match std::fs::read_to_string(PUBLISHED) {
            Ok(p) => Ok(Some(p)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn key_file(&self) -> Option<String> {
        std::fs::read_to_string(SYNC_PSK_RUNTIME).ok()
    }

    fn write_key_file(&mut self, psk: &str) -> Result<(), String> {
        write_private(
            Path::new(SYNC_PSK_RUNTIME),
            format!("{psk}\n").as_bytes(),
            0o640,
        )
        .map_err(|e| e.to_string())?;
        output("chgrp", &["systemd-network", SYNC_PSK_RUNTIME]).map(|_| ())
    }

    fn peers(&self) -> Result<Option<Vec<String>>, String> {
        if !Path::new("/sys/class/net").join(SYNC_TUNNEL_IFACE).exists() {
            return Ok(None);
        }
        let out = output("wg", &["show", SYNC_TUNNEL_IFACE, "peers"])?;
        Ok(Some(out.lines().map(|l| l.trim().to_string()).collect()))
    }

    fn wg(&mut self, args: &[String]) -> Result<(), String> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        output("wg", &args).map(|_| ())
    }

    fn handshake_age(&self, peer_sync_key: &str) -> Option<Duration> {
        let out = output("wg", &["show", SYNC_TUNNEL_IFACE, "latest-handshakes"]).ok()?;
        let when: u64 = out
            .lines()
            .find_map(|l| l.strip_prefix(peer_sync_key))?
            .trim()
            .parse()
            .ok()?;
        if when == 0 {
            return Some(Duration::MAX);
        }
        Some(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH + Duration::from_secs(when))
                .unwrap_or_default(),
        )
    }
}

/// How the tunnel stands to the peer that the document has.
#[derive(Debug, PartialEq, Eq)]
enum Peer {
    On,
    /// No peer at all: lost by a [`rejoin`] that failed halfway.
    Lost,
    /// No tunnel, or one still set up for another peer: networkd is about
    /// to change it, and reads the key file then.
    NotYet,
}

/// The tunnel has one peer only, so any other beside the right one is a
/// leftover, which would hold on to the tunnel's address: removed.
fn look_for(tunnel: &mut dyn Tunnel, peer_sync_key: &str) -> Result<Peer, String> {
    let Some(peers) = tunnel.peers()? else {
        return Ok(Peer::NotYet);
    };
    if peers.is_empty() {
        return Ok(Peer::Lost);
    }
    if !peers.iter().any(|p| p == peer_sync_key) {
        return Ok(Peer::NotYet);
    }
    for old in peers.iter().filter(|p| *p != peer_sync_key) {
        tracing::warn!(peer = %old, "removing another node's key from the sync tunnel");
        tunnel.wg(&["set", SYNC_TUNNEL_IFACE, "peer", old, "remove"].map(String::from))?;
    }
    Ok(Peer::On)
}

/// Put `psk` on the tunnel's peer, live and in networkd's key file.
fn install(tunnel: &mut dyn Tunnel, peer_sync_key: &str, psk: &str) -> Result<(), String> {
    tunnel.write_key_file(psk)?;
    if look_for(tunnel, peer_sync_key)? != Peer::On {
        // The file is enough.
        return Ok(());
    }
    tunnel.wg(&[
        "set",
        SYNC_TUNNEL_IFACE,
        "peer",
        peer_sync_key,
        "preshared-key",
        SYNC_PSK_RUNTIME,
    ]
    .map(String::from))
}

/// Take the peer off the tunnel and put it back with `psk` (#601). A new
/// preshared key leaves the session in progress alone, but this ends it,
/// along with any handshake under way, and clears the time of the last
/// handshake: one after this used a key from Rosenpass, as every key
/// installed since is one. The peer's settings are the document's, so a
/// try after one that failed halfway, or was cut off, puts it back whole.
/// False if there's no tunnel to this peer yet.
fn rejoin(tunnel: &mut dyn Tunnel, doc: &Document, node: &str, psk: &str) -> Result<bool, String> {
    let peer = sparewall_render::networkd::sync_peer(doc, node).ok_or("no peer")?;
    if look_for(tunnel, &peer.key)? == Peer::NotYet {
        return Ok(false);
    }
    // `wg set` reads the key from there.
    tunnel.write_key_file(psk)?;
    tunnel.wg(&rejoin_args(&peer))?;
    Ok(true)
}

/// `wg`'s arguments to remove the peer and add it, in one change.
fn rejoin_args(p: &sparewall_render::networkd::SyncPeer) -> Vec<String> {
    let keepalive = p.keepalive.to_string();
    [
        "set",
        SYNC_TUNNEL_IFACE,
        "peer",
        &p.key,
        "remove",
        "peer",
        &p.key,
        "preshared-key",
        SYNC_PSK_RUNTIME,
        "endpoint",
        &p.endpoint,
        "allowed-ips",
        &p.allowed_ips,
        "persistent-keepalive",
        &keepalive,
    ]
    .map(String::from)
    .to_vec()
}

async fn restart_rosenpass(why: &str) {
    let ok = tokio::process::Command::new("systemctl")
        .args(["try-restart", UNIT])
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !ok {
        tracing::warn!("cannot restart Rosenpass for {why}");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn st(installed: Option<(&str, Duration)>, ask_error: Option<&str>) -> State {
        State {
            installed: installed.map(|(k, ago)| (k.to_string(), SystemTime::now() - ago)),
            ask_error: ask_error.map(str::to_string),
            ..Default::default()
        }
    }

    const K: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=";

    #[test]
    fn health_says_how_old_the_key_is() {
        let min = |m: u64| Duration::from_secs(60 * m);
        let h = health(&st(Some((K, min(1))), None), "fw2", min(30), true, true);
        assert_eq!(h.level, Level::Ok, "{h:?}");
        assert!(h.message.contains("60s ago"), "{h:?}");
        // Rosenpass or the peer down: the old key stays, health degrades.
        let h = health(&st(Some((K, min(15))), None), "fw2", min(30), true, true);
        assert_eq!(h.level, Level::Degraded, "{h:?}");
        assert!(h.message.contains("15 min ago"), "{h:?}");
        // There, but no handshake has used it: secrets wait (#601).
        let h = health(&st(Some((K, min(1))), None), "fw2", min(1), true, false);
        assert_eq!(h.level, Level::Ok, "{h:?}");
        assert!(h.message.contains("first handshake"), "{h:?}");
        let h = health(&st(Some((K, min(1))), None), "fw2", min(11), true, false);
        assert_eq!(h.level, Level::Degraded, "{h:?}");
        // None yet: fine at first, then why not.
        let h = health(&st(None, None), "fw2", min(1), false, true);
        assert_eq!(h.level, Level::Ok, "{h:?}");
        let h = health(
            &st(Some((ZERO_KEY, min(1))), None),
            "fw2",
            min(20),
            false,
            true,
        );
        assert_eq!(h.level, Level::Degraded, "{h:?}");
        assert!(h.message.contains("0.12.0"), "{h:?}");
        let h = health(&st(None, Some("timed out")), "fw2", min(20), false, true);
        assert!(h.message.contains("timed out"), "{h:?}");
        let h = health(&st(None, None), "fw2", min(20), true, true);
        assert!(h.message.contains("sparewall-rosenpass"), "{h:?}");
        // Fell back: said at once.
        let mut s = st(Some((ZERO_KEY, min(0))), None);
        s.fell_back = true;
        let h = health(&s, "fw2", min(1), true, true);
        assert_eq!(h.level, Level::Degraded, "{h:?}");
        assert!(h.message.contains("went back to WireGuard's own"), "{h:?}");
    }

    #[test]
    fn nodes_that_hold_different_keys() {
        let s = Duration::from_secs;
        // A handshake has used the key, or isn't due yet.
        assert!(!disagree(s(200), s(100), true));
        assert!(!disagree(s(60), s(125), true));
        // Overdue since the key went on: the first node acts, and the
        // second only if that didn't help.
        assert!(disagree(s(60), s(140), true));
        assert!(!disagree(s(60), s(140), false));
        assert!(disagree(s(80), s(160), false));
        // Within the three minutes the session lasts.
        assert!(OVERDUE + TURN < s(180));
        // The tunnel already down when the key came (a long cut): the key
        // gets a moment first, and the nodes still take turns.
        assert!(!disagree(s(5), s(900), true));
        assert!(disagree(s(15), s(900), true));
        assert!(!disagree(s(15), s(900), false));
        assert!(disagree(s(35), Duration::MAX, false));
    }

    /// Both nodes' restarts over `secs`, with a fresh key on both 5 s
    /// after each and no handshake since `overdue` before the start.
    fn restarts(
        proofs: &mut [Proof; 2],
        t0: Instant,
        overdue: u64,
        secs: u64,
    ) -> Vec<(u64, usize)> {
        let s = Duration::from_secs;
        let (mut out, mut key_at) = (Vec::new(), None);
        for t in 0..secs {
            let now = t0 + s(t);
            if key_at == Some(t) {
                proofs.iter_mut().for_each(|p| p.new_key(now));
            }
            for (i, p) in proofs.iter_mut().enumerate() {
                if p.due(now) && p.look(now, s(overdue + t), i == 0) {
                    out.push((t, i));
                    key_at = Some(t + 5);
                }
            }
        }
        out
    }

    #[test]
    fn restarts_back_off_until_a_handshake() {
        let s = Duration::from_secs;
        let t0 = Instant::now();
        let mut p = [Proof::default(), Proof::default()];
        p.iter_mut().for_each(|p| p.new_key(t0));
        // Handshakes fail whatever the key: both get turns, never at
        // once, and fewer and fewer.
        let r = restarts(&mut p, t0, 100, 4 * 3600);
        assert_eq!(r[0], (40, 0), "{r:?}");
        assert_eq!(r[1].1, 1, "{r:?}");
        assert!(r.windows(2).all(|w| w[1].0 - w[0].0 >= 20), "{r:?}");
        for node in 0..2 {
            let of: Vec<_> = r.iter().filter(|x| x.1 == node).map(|x| x.0).collect();
            assert!((5..=14).contains(&of.len()), "{r:?}");
            assert!(of.windows(2).all(|w| w[1] - w[0] >= 60), "{r:?}");
            assert!(of[of.len() - 1] - of[of.len() - 2] >= 1800, "{r:?}");
        }
        // A handshake with the next key ends it: the next mismatch is
        // acted on at once again.
        let t1 = t0 + s(5 * 3600);
        let first = &mut p[0];
        first.new_key(t1);
        assert!(!first.look(t1 + s(10), s(2), true));
        assert!(first.tried.is_none() && first.key.is_none());
        first.new_key(t1 + s(70));
        assert!(!first.look(t1 + s(140), s(132), true));
        assert!(first.look(t1 + s(150), s(142), true));
    }

    #[test]
    fn a_clock_step_restarts_once() {
        // Set forward an hour: the last handshake looks that much older,
        // until the next.
        let s = Duration::from_secs;
        let t0 = Instant::now();
        let mut p = Proof::default();
        p.new_key(t0);
        assert!(p.look(t0 + s(20), s(3630), true));
        p.new_key(t0 + s(25));
        assert!(!p.look(t0 + s(45), s(3655), true));
        assert!(!p.look(t0 + s(60), s(3), true));
        assert!(p.tried.is_none() && p.key.is_none());
    }

    pub(crate) fn paired(extra: serde_json::Value) -> Document {
        let text = std::fs::read_to_string(format!(
            "{}/../../examples/pair.yaml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let d = sparewall_config::parse(&text, sparewall_config::Format::Yaml).unwrap();
        let mut v = sparewall_config::to_value(&d);
        sparewall_config::merge_patch(
            &mut v,
            &serde_json::json!({"cluster": {"sync_keys": {"fw1": K1, "fw2": K2}}}),
        );
        sparewall_config::merge_patch(&mut v, &extra);
        sparewall_config::from_value(v).unwrap()
    }

    const K1: &str = "MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE=";
    const K2: &str = "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjI=";

    #[test]
    fn nothing_crosses_before_the_tunnel_has_a_post_quantum_key() {
        let d = paired(serde_json::json!({}));
        let kept = format!("{K2} {K}\n");
        // fw1's view: the key it holds was agreed with fw2's current sync key.
        let proved = format!("{K2}\n");
        let hold_for = |d: &Document, node: &str, reads: u32, kept: Option<&str>| {
            super::hold_for(d, node, reads, kept, Some(&proved))
        };
        assert_eq!(hold_for(&d, "fw1", 11, Some(&kept)), None);
        // The key is there, but no handshake has used it (#601), or only
        // one with fw2's old sync key: held.
        let waiting = format!("{K2} {WAITING}\n");
        for p in [None, Some(K1), Some(""), Some(waiting.as_str())] {
            let why = super::hold_for(&d, "fw1", 11, Some(&kept), p).unwrap();
            assert!(why.contains("isn't protected"), "{why}");
        }
        // None yet (a node rebuilt, or this one's state lost): held.
        let why = hold_for(&d, "fw1", 11, None).unwrap();
        assert!(why.contains("fw2") && why.contains("post-quantum"), "{why}");
        // Fell back to WireGuard's "none": held.
        assert!(hold_for(&d, "fw1", 11, Some(&format!("{K2} {ZERO_KEY}"))).is_some());
        // A key agreed with fw2's old sync key (fw2 replaced): held.
        assert!(hold_for(&d, "fw1", 11, Some(&format!("{K1} {K}"))).is_some());
        // A peer on a release without Rosenpass (one rolled back to 0.11,
        // say) is sent to as before.
        assert_eq!(hold_for(&d, "fw1", 10, None), None);
        // Turned off: nothing to wait for.
        let off = paired(serde_json::json!({"cluster": {"sync_post_quantum": false}}));
        assert_eq!(hold_for(&off, "fw1", 11, None), None);
        // Not paired yet (no sync keys): nothing to hold for either.
        let text = std::fs::read_to_string(format!(
            "{}/../../examples/pair.yaml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let unkeyed = sparewall_config::parse(&text, sparewall_config::Format::Yaml).unwrap();
        assert_eq!(hold_for(&unkeyed, "fw1", 11, None), None);
    }

    #[test]
    fn a_proof_is_the_peers_until_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert_eq!(proof_of(d, K2), None);
        forget_proof(d).unwrap();
        for s in [Session::Waiting, Session::Proved] {
            keep_proof(d, K2, s).unwrap();
            assert_eq!(proof_of(d, K2), Some(s));
            assert_eq!(proof_of(d, K1), None);
        }
        forget_proof(d).unwrap();
        assert_eq!(proof_of(d, K2), None);
        assert_eq!(session_of(&format!("{K2} else"), K2), None);
    }

    /// A kept key that can't be read isn't one that's gone: nothing on
    /// the tunnel changes, and what was proved still holds (#601).
    #[test]
    fn an_unreadable_key_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let d = paired(serde_json::json!({}));
        keep_proof(dir.path(), K2, Session::Proved).unwrap();
        std::fs::create_dir(dir.path().join(STATE_PSK)).unwrap();
        let mut st = State::default();
        let mut t = Fake::with(K2, "10.255.0.2:51871");
        let (c, _) = step(&d, "fw1", dir.path(), &mut st, &mut t, None);
        assert_eq!(t.key_file, "");
        assert_eq!(c[0].level, Level::Degraded, "{c:?}");
        assert!(c[0].message.contains("cannot read"), "{c:?}");
        assert!(st.installed.is_none() && st.for_peer.is_none());
        assert_eq!(proof_of(dir.path(), K2), Some(Session::Proved));
    }

    /// The tunnel as `wg` would have it: each peer's preshared key,
    /// endpoint, and whether a handshake was made since it was added.
    struct Fake {
        run: tempfile::TempDir,
        peers: std::collections::BTreeMap<String, (String, String, bool)>,
        key_file: String,
        published: Option<String>,
    }

    impl Default for Fake {
        fn default() -> Fake {
            Fake {
                run: tempfile::tempdir().unwrap(),
                peers: Default::default(),
                key_file: String::new(),
                published: None,
            }
        }
    }

    impl Fake {
        fn with(peer: &str, endpoint: &str) -> Fake {
            let mut f = Fake::default();
            f.recreate(peer, endpoint);
            f
        }
        /// As networkd sets it up, from the key file.
        fn recreate(&mut self, peer: &str, endpoint: &str) {
            let p = (self.key_file.clone(), endpoint.to_string(), false);
            self.peers = [(peer.to_string(), p)].into();
        }
        fn handshake(&mut self, peer: &str) {
            self.peers.get_mut(peer).unwrap().2 = true;
        }
    }

    impl Tunnel for Fake {
        fn peer_dir(&self) -> PathBuf {
            self.run.path().into()
        }
        fn published(&self) -> std::io::Result<Option<String>> {
            Ok(self.published.clone())
        }
        fn key_file(&self) -> Option<String> {
            Some(self.key_file.clone())
        }
        fn write_key_file(&mut self, psk: &str) -> Result<(), String> {
            self.key_file = psk.to_string();
            Ok(())
        }
        fn peers(&self) -> Result<Option<Vec<String>>, String> {
            Ok(Some(self.peers.keys().cloned().collect()))
        }
        fn wg(&mut self, args: &[String]) -> Result<(), String> {
            assert_eq!(args[..2], ["set", SYNC_TUNNEL_IFACE]);
            let mut words = args[2..].iter().map(String::as_str);
            let mut peer = String::new();
            while let Some(w) = words.next() {
                if w == "remove" {
                    self.peers.remove(&peer);
                    continue;
                }
                let v = words.next().unwrap();
                if w == "peer" {
                    peer = v.to_string();
                    self.peers.entry(peer.clone()).or_default();
                    continue;
                }
                let p = self.peers.get_mut(&peer).unwrap();
                match w {
                    "preshared-key" => p.0 = self.key_file.clone(),
                    "endpoint" => p.1 = v.to_string(),
                    _ => {}
                }
            }
            Ok(())
        }
        fn handshake_age(&self, peer: &str) -> Option<Duration> {
            let made = self.peers.get(peer)?.2;
            Some(if made { Duration::ZERO } else { Duration::MAX })
        }
    }

    /// Review of #609: the peer is replaced while this node waits for the
    /// old one's answer. Only the new one stays on the tunnel, and it gets
    /// its own key and proof.
    #[test]
    fn a_peer_replaced_during_a_question_stays_replaced() {
        const K3: &str = "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=";
        const NEW: &str = "Tk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk4=";
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let old = paired(serde_json::json!({}));
        let new = paired(serde_json::json!({"cluster": {"sync_keys": {"fw2": K3}}}));
        let hold = |d: &Document| {
            let read = |f| std::fs::read_to_string(dir.join(f)).ok();
            let (kept, proved) = (read(STATE_PSK), read(STATE_PROVED));
            hold_for(d, "fw1", 11, kept.as_deref(), proved.as_deref())
        };
        keep_psk(dir, K2, K).unwrap();
        keep_proof(dir, K2, Session::Proved).unwrap();
        let mut t = Fake {
            key_file: K.into(),
            published: Some(K.into()),
            ..Fake::default()
        };
        t.recreate(K2, "old");
        let run_key = t.run.path().join(PEER_KEY);
        keep_peer_key(dir, K2, b"the old one's").unwrap();
        let mut st = State::default();
        let (_, ask) = step(&old, "fw1", dir, &mut st, &mut t, None);
        assert_eq!(ask.unwrap().peer_sync_key, K2);
        assert_eq!(hold(&old), None);
        assert_eq!(std::fs::read(&run_key).unwrap(), b"the old one's");

        // The coordinator brings in the new peer, and the old one's answer
        // comes after that.
        t.key_file = ZERO_KEY.into();
        t.recreate(K3, "new");
        assert!(hold(&new).is_some());
        let late = (K2.to_string(), Ok(Some(b"the old one's".to_vec())));
        let (_, ask) = step(&new, "fw1", dir, &mut st, &mut t, Some(late));
        assert_eq!(ask.unwrap().peer_sync_key, K3);
        assert!(!dir.join(STATE_PEER_KEY).exists() && !run_key.exists());
        assert!(st.restart.take().is_some());
        assert_eq!(t.peers.keys().collect::<Vec<_>>(), [K3]);
        // What the old one agreed is still published: never installed.
        step(&new, "fw1", dir, &mut st, &mut t, None);
        assert_eq!(t.peers[K3].0, ZERO_KEY);

        // Its first key: a new session, and nothing before its handshake.
        t.handshake(K3);
        t.published = Some(NEW.into());
        step(&new, "fw1", dir, &mut st, &mut t, None);
        assert_eq!((t.peers[K3].0.as_str(), t.peers[K3].2), (NEW, false));
        step(&new, "fw1", dir, &mut st, &mut t, None);
        assert!(hold(&new).is_some());
        t.handshake(K3);
        step(&new, "fw1", dir, &mut st, &mut t, None);
        assert_eq!(hold(&new), None);
    }

    /// A leftover peer beside the right one goes; a tunnel that is still
    /// another's is left to networkd.
    #[test]
    fn the_tunnel_keeps_one_peer() {
        let mut t = Fake::with(K1, "old");
        install(&mut t, K2, K).unwrap();
        assert_eq!(t.peers.keys().collect::<Vec<_>>(), [K1]);
        assert_eq!(t.key_file, K);
        t.peers.insert(K2.into(), Default::default());
        install(&mut t, K2, K).unwrap();
        assert_eq!(t.peers.keys().collect::<Vec<_>>(), [K2]);
        assert_eq!(t.peers[K2].0, K);
    }

    /// The session restarts with the settings the tunnel runs with: on the
    /// old link while a change of port is in doubt, then on the new one,
    /// also when the peer was lost.
    #[test]
    fn the_session_restarts_on_the_link_that_runs() {
        for port in [51871, 51999] {
            let dir = tempfile::tempdir().unwrap();
            let d = paired(serde_json::json!({"cluster": {"sync_port": port}}));
            keep_psk(dir.path(), K2, K).unwrap();
            for lost in [false, true] {
                forget_proof(dir.path()).unwrap();
                let mut t = Fake::with(K2, "x");
                if lost {
                    t.peers.clear();
                }
                step(&d, "fw1", dir.path(), &mut State::default(), &mut t, None);
                let (psk, endpoint, _) = &t.peers[K2];
                assert_eq!(psk, K);
                assert!(endpoint.ends_with(&format!(":{port}")), "{endpoint}");
                assert_eq!(proof_of(dir.path(), K2), Some(Session::Waiting));
            }
        }
    }

    #[test]
    fn the_peer_goes_back_as_the_document_has_it() {
        let d = paired(serde_json::json!({}));
        let p = sparewall_render::networkd::sync_peer(&d, "fw1").unwrap();
        assert_eq!(p.key, K2);
        assert_eq!(
            rejoin_args(&p).join(" "),
            format!(
                "set {SYNC_TUNNEL_IFACE} peer {K2} remove peer {K2} preshared-key {SYNC_PSK_RUNTIME} \
                 endpoint {} allowed-ips {} persistent-keepalive 5",
                p.endpoint, p.allowed_ips
            )
        );
        assert!(
            p.endpoint.ends_with(":51871") && p.allowed_ips.ends_with("/32"),
            "{p:?}"
        );
    }

    #[test]
    fn ignored_keys_stay_ignored() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!ignored(dir.path(), K).unwrap());
        write_private(
            &dir.path().join(STATE_IGNORED),
            format!("{}\n", hex::encode(Sha256::digest(K.as_bytes()))).as_bytes(),
            0o600,
        )
        .unwrap();
        // Read from disk each time: a restarted coordinator honours it.
        assert!(ignored(dir.path(), K).unwrap());
        assert!(!ignored(dir.path(), ZERO_KEY).unwrap());
        // Unreadable is an error, not "not ignored".
        std::fs::remove_file(dir.path().join(STATE_IGNORED)).unwrap();
        std::fs::create_dir(dir.path().join(STATE_IGNORED)).unwrap();
        assert!(ignored(dir.path(), K).is_err());
    }

    #[test]
    fn private_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        keep_psk(dir.path(), "PEER", K).unwrap();
        let p = dir.path().join(STATE_PSK);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("PEER {K}\n"));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            kept_psk(&std::fs::read_to_string(&p).unwrap(), "PEER"),
            Some(K)
        );
        // Rewritten in place, no leftovers.
        keep_psk(dir.path(), "PEER", ZERO_KEY).unwrap();
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [STATE_PSK]);
    }
}
