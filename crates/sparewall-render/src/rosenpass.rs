//! Rosenpass for a pair's sync tunnel (#497): a post-quantum key exchange
//! between the nodes that gives the tunnel a fresh WireGuard preshared
//! key every two minutes, so a recording of the tunnel can't be decrypted
//! later by a quantum computer.
//!
//! Rosenpass runs in its provider container with no capabilities and
//! touches no network device. Each key it exchanges it publishes in
//! [`PUBLISHED`]; the coordinator installs it on the tunnel (sparewalld's
//! `rosenpass` module). This renders its configuration and asks for its
//! unit. The peer's public key, 512 KiB, isn't in the document: the
//! coordinator fetches it over the peer link into [`PEER_DIR`].

use std::fmt::Write;

use sparewall_config::model::Document;
use sparewall_config::topology::{rosenpass_port, sync_post_quantum};

use crate::{Rendered, Service, Subsystem};

pub const UNIT: &str = "sparewall-rosenpass.service";
pub const CONF: &str = "config.toml";
/// Where the coordinator puts the peer's public key, as [`PEER_KEY`]; the
/// container reads it at [`PEER_KEY_IN_CONTAINER`].
pub const PEER_DIR: &str = "/run/sparewall/rosenpass-peer";
pub const PEER_KEY: &str = "peer.pk";
const PEER_KEY_IN_CONTAINER: &str = "/etc/rosenpass-peer/peer.pk";
/// Each exchanged key, base64, as the container publishes it. A stale
/// key, the random one Rosenpass writes after three minutes without an
/// exchange, never is.
pub const PUBLISHED: &str = "/run/rosenpass/psk";
/// This node's public key, which the container makes on its first start,
/// in its state volume.
pub const OWN_PUBLIC_KEY: &str =
    "/var/lib/containers/storage/volumes/sparewall-rosenpass-state/_data/pk";

/// What the coordinator keeps of the exchange, root's alone: the key
/// last installed ([`STATE_PSK`]) and the peer's public key
/// ([`STATE_PEER_KEY`]), each with the peer's sync-tunnel public key it
/// belongs to. A node that reboots comes back with the key the peer still
/// holds, so the tunnel is up at once; and Rosenpass can run before the
/// tunnel, through which the peer's key is fetched, is.
pub const STATE_DIR: &str = "/var/lib/sparewall/rosenpass";
/// `PEER-SYNC-KEY PRESHARED-KEY`, one line.
pub const STATE_PSK: &str = "psk";
pub const STATE_PEER_KEY: &str = "peer.pk";
/// The peer's sync-tunnel public key [`STATE_PEER_KEY`] belongs to.
pub const STATE_PEER_FOR: &str = "peer.for";
/// The SHA-256 (hex) of a published key never to install: the one
/// Rosenpass had published when this node fell back or its peer was
/// replaced. Kept on disk, since the published key outlives a restart of
/// the coordinator; only a fresh exchange is installed after either.
pub const STATE_IGNORED: &str = "ignored";
/// Whether the tunnel's sessions use a key from Rosenpass (#601): the
/// peer's sync-tunnel public key, followed by [`WAITING`] from when its
/// session was restarted with a key until a handshake used one. Removed
/// before the tunnel can go back to "none".
pub const STATE_PROVED: &str = "proved";
pub const WAITING: &str = "waiting";

/// The preshared key a kept [`STATE_PSK`] holds for the peer whose sync
/// key is `peer_sync_key`: none when it was agreed with another (a node
/// replaced), or isn't a key.
pub fn kept_psk<'a>(kept: &'a str, peer_sync_key: &str) -> Option<&'a str> {
    let (peer, psk) = kept.trim().split_once(' ')?;
    (peer == peer_sync_key && is_key(psk)).then_some(psk)
}

/// A WireGuard key: 32 bytes, base64 (44 characters, one '=').
pub fn is_key(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && s[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && matches!(
            s.as_bytes()[42],
            b'A' | b'E'
                | b'I'
                | b'M'
                | b'Q'
                | b'U'
                | b'Y'
                | b'c'
                | b'g'
                | b'k'
                | b'o'
                | b's'
                | b'w'
                | b'0'
                | b'4'
                | b'8'
        )
}

/// The two ends of Rosenpass's exchange, when the document wants it: a
/// pair with both sync keys and both sync addresses, and
/// `cluster.sync_post_quantum` not false.
pub struct Ends {
    pub own: std::net::Ipv4Addr,
    pub peer: std::net::Ipv4Addr,
    pub port: u16,
    pub peer_name: String,
}

pub fn ends(doc: &Document, node: &str) -> Option<Ends> {
    if !sync_post_quantum(doc) {
        return None;
    }
    let peer = doc.peer_of(node)?;
    if !doc.cluster.sync_keys.contains_key(node) || !doc.cluster.sync_keys.contains_key(peer) {
        return None;
    }
    let net = doc.networks.get(doc.cluster.sync_network.as_deref()?)?;
    Some(Ends {
        own: net.addresses.get(node)?.0.addr(),
        peer: net.addresses.get(peer)?.0.addr(),
        port: rosenpass_port(doc)?,
        peer_name: peer.to_string(),
    })
}

pub(crate) fn render(doc: &Document, node: &str, out: &mut Rendered) {
    let Some(e) = ends(doc, node) else {
        return;
    };
    let mut s = String::from(crate::HEADER);
    // key_out is the container's own /tmp: its start script publishes
    // only exchanged keys from there.
    write!(
        s,
        "public_key = \"/var/lib/rosenpass/pk\"\n\
         secret_key = \"/var/lib/rosenpass/sk\"\n\
         listen = [\"{own}:{port}\"]\n\
         verbosity = \"Quiet\"\n\n\
         [[peers]]\n\
         public_key = \"{PEER_KEY_IN_CONTAINER}\"\n\
         endpoint = \"{peer}:{port}\"\n\
         key_out = \"/tmp/psk\"\n",
        own = e.own,
        peer = e.peer,
        port = e.port,
    )
    .unwrap();
    out.add(Subsystem::Rosenpass, CONF, s);
    out.meta.services.insert(
        "sync-pq".into(),
        Service {
            provider: "rosenpass".into(),
            unit: UNIT.into(),
            subsystem: Subsystem::Rosenpass,
            reload: false,
            restart_key: None,
            // Down, the tunnel keeps its last key: health degrades, and
            // the pair never fails over for it.
            management: true,
            check: None,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_keys() {
        let peer = "ZmVkY2JhWllYV1ZVVFNSUVBPTk1MS0pJSEdGRURDQkE=";
        let psk = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=";
        assert_eq!(kept_psk(&format!("{peer} {psk}\n"), peer), Some(psk));
        // Agreed with a node since replaced.
        assert_eq!(kept_psk(&format!("{psk} {psk}\n"), peer), None);
        assert_eq!(kept_psk(&format!("{peer} nonsense"), peer), None);
        assert_eq!(kept_psk("", peer), None);
        assert!(is_key(crate::ZERO_KEY));
        assert!(is_key(psk));
        // 33 bytes' worth would end in another character before '='.
        assert!(!is_key("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZ="));
        assert!(!is_key(&psk[..43]));
    }
}
