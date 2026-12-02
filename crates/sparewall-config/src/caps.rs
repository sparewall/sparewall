//! Bandwidth caps (#330): who is capped, which links get an HTB tree for
//! them, and each class's rates.
//!
//! A tree is HTB at the link's root ([`HANDLE`]), with one class at the
//! parent rate ([`ROOT_MINOR`]) and under it a default class
//! ([`DEFAULT_MINOR`]) and a class per capped device or address. nft puts
//! each packet in its class with `meta priority`, so there's no tc
//! filter. Downloads are capped on each inside network's link, uploads on
//! the WAN's. A capped device or address has the same class number on
//! every link, so one nft map from address to class serves both
//! directions.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use crate::model::{Cap, Device, Document, NetworkRole};
use crate::qos::rate;

/// The trees' HTB handle ("SC"), so sparewalld tells a tree of
/// Sparewall's from someone else's root qdisc.
pub const HANDLE: u16 = 0x5343;
/// The class at the parent rate, under which the others borrow.
pub const ROOT_MINOR: u16 = 1;
/// The class for everything no cap matches.
pub const DEFAULT_MINOR: u16 = 2;
/// The first capped device's or address's class.
pub const FIRST_MINOR: u16 = 3;
/// The most capped devices and addresses there may be (HTB's minor
/// numbers allow 65535).
pub const MAX_CLASSES: usize = 4096;
/// The least a cap may be, bits per second: HTB's rates below it are
/// too coarse to hold.
pub const MIN_RATE: u64 = 8_000;
/// A tree's rate with nothing to hold it to: HTB needs one, and this
/// never limits. Downloads are already held to the WAN's `download` on
/// its IFB.
pub const UNLIMITED: u64 = 10_000_000_000;

/// What a cap is on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Who {
    /// A named device, matched through its sets (`@<device>`).
    Device(String),
    /// An address of a network with a `device_cap`, from its DHCP pool or
    /// reservations.
    Address(Ipv4Addr),
}

/// A capped device or address, with its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capped {
    pub who: Who,
    pub minor: u16,
    /// The inside networks it's on, whose links cap its downloads.
    pub networks: Vec<String>,
    /// Its rates, bits per second.
    pub down: Option<u64>,
    pub up: Option<u64>,
}

impl Capped {
    pub fn named(&self) -> bool {
        matches!(self.who, Who::Device(_))
    }
}

/// An HTB class's rates, bits per second: what it's guaranteed when the
/// link is busy, and what it may borrow up to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    pub minor: u16,
    pub rate: u64,
    pub ceil: u64,
    /// A named device's class, not an address's: few enough for CAKE as
    /// its queue (each takes most of a megabyte, all eight tins'
    /// queues allocated up front).
    pub named: bool,
}

/// A link's tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// The network whose link it's on.
    pub network: String,
    /// The WAN's (uploads), or an inside network's (downloads).
    pub wan: bool,
    /// The parent rate: the root class's, and the default class's ceiling.
    pub rate: u64,
    pub default: Class,
    pub classes: Vec<Class>,
}

/// A class as tc and nft write it, `5343:a` (hex).
pub fn classid(minor: u16) -> String {
    format!("{HANDLE:x}:{minor:x}")
}

fn rates(c: &Cap) -> (Option<u64>, Option<u64>) {
    (
        c.down.as_deref().and_then(rate),
        c.up.as_deref().and_then(rate),
    )
}

/// The inside networks whose links carry traffic to a device: its
/// reservation's, and those holding one of its fixed IPv4 addresses; or
/// every inside network, as its MACs may turn up on any.
pub fn device_networks(doc: &Document, d: &Device) -> Vec<String> {
    let inside = inside_networks(doc);
    let mut on: BTreeSet<String> = BTreeSet::new();
    if let Some((net, _)) = d.reservation.as_deref().and_then(|r| r.split_once('/')) {
        on.insert(net.to_string());
    }
    for a in &d.addresses {
        if let Ok(IpAddr::V4(a)) = a.parse::<IpAddr>() {
            on.extend(
                inside
                    .iter()
                    .filter(|n| doc.any_subnet(n).is_some_and(|s| s.contains(&a)))
                    .cloned(),
            );
        }
    }
    on.retain(|n| inside.contains(n));
    if on.is_empty() {
        inside
    } else {
        on.into_iter().collect()
    }
}

/// The networks devices are on, as their sets learn them: not the WAN,
/// and not a sync network of its own.
pub fn inside_networks(doc: &Document) -> Vec<String> {
    doc.networks
        .iter()
        .filter(|(_, n)| is_inside(n.role))
        .map(|(name, _)| name.clone())
        .collect()
}

pub fn is_inside(role: NetworkRole) -> bool {
    !matches!(role, NetworkRole::Wan | NetworkRole::Sync)
}

/// A network's addresses a `device_cap` covers: its DHCP pool, and its
/// reservations.
pub fn pool_addresses(doc: &Document, network: &str) -> Vec<Ipv4Addr> {
    let Some(d) = doc.dhcp.as_ref().and_then(|d| d.networks.get(network)) else {
        return vec![];
    };
    let mut out: BTreeSet<Ipv4Addr> = d.reservations.values().map(|r| r.address).collect();
    if let Some((a, b)) = crate::validate::parse_range(&d.pool) {
        // At most one more than the limit: validation refuses more.
        out.extend(
            (u32::from(a)..=u32::from(b))
                .take(MAX_CLASSES + 1)
                .map(Ipv4Addr::from),
        );
    }
    out.into_iter().collect()
}

/// Every cap, numbered: the named devices first, then each network's
/// addresses. Stops at [`MAX_CLASSES`] plus one, which validation
/// refuses.
pub fn capped(doc: &Document) -> Vec<Capped> {
    let mut out = Vec::new();
    let mut next = FIRST_MINOR as usize;
    let mut push = |out: &mut Vec<Capped>, who, networks, (down, up)| {
        if next > FIRST_MINOR as usize + MAX_CLASSES {
            return;
        }
        out.push(Capped {
            who,
            minor: next as u16,
            networks,
            down,
            up,
        });
        next += 1;
    };
    for (name, d) in &doc.devices {
        if let Some(c) = &d.cap {
            push(
                &mut out,
                Who::Device(name.clone()),
                device_networks(doc, d),
                rates(c),
            );
        }
    }
    for (name, net) in &doc.networks {
        let Some(c) = net.device_cap.as_ref().filter(|_| is_inside(net.role)) else {
            continue;
        };
        for a in pool_addresses(doc, name) {
            push(&mut out, Who::Address(a), vec![name.clone()], rates(c));
        }
    }
    out
}

/// How many MACs and IPv6 addresses the maps that carry a `device_cap`
/// to IPv6 hold: a MAC for each address, and a few IPv6 addresses each
/// (a host's temporary addresses come and go).
pub const LEARN_MACS: usize = MAX_CLASSES;
pub const LEARN_V6: usize = 4 * MAX_CLASSES;
/// How long a learned MAC or IPv6 address stays after its last packet.
pub const LEARN_TIMEOUT: &str = "1h";

/// The `device_cap` addresses' classes, for `caps_4`.
pub fn address_classes(doc: &Document) -> BTreeMap<Ipv4Addr, u16> {
    capped(doc)
        .into_iter()
        .filter_map(|c| match c.who {
            Who::Address(a) => Some((a, c.minor)),
            Who::Device(_) => None,
        })
        .collect()
}

/// The classes of the reservations' MACs on networks with a
/// `device_cap`, lower case: fixed in `caps_mac`, where the others are
/// learned from the address a MAC sends from.
pub fn reserved_macs(doc: &Document) -> BTreeMap<String, u16> {
    let classes = address_classes(doc);
    let mut out = BTreeMap::new();
    for (name, net) in &doc.networks {
        if net.device_cap.is_none() || !is_inside(net.role) {
            continue;
        }
        let Some(d) = doc.dhcp.as_ref().and_then(|d| d.networks.get(name)) else {
            continue;
        };
        for r in d.reservations.values() {
            if let Some(&m) = classes.get(&r.address) {
                out.insert(r.mac.to_ascii_lowercase(), m);
            }
        }
    }
    out
}

/// The links the hosts of networks with a `device_cap` send from, where
/// their MACs and IPv6 addresses are learned.
pub fn device_cap_ifaces(doc: &Document) -> Vec<String> {
    let mut out: Vec<String> = doc
        .networks
        .iter()
        .filter(|(_, n)| n.device_cap.is_some() && is_inside(n.role))
        .flat_map(|(name, _)| {
            doc.network_iface(name)
                .map(str::to_string)
                .into_iter()
                .chain(doc.ipv6_gateway_iface(name))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The WAN's rates, bits per second: upload, download.
pub fn wan_rates(doc: &Document) -> (Option<u64>, Option<u64>) {
    doc.networks
        .values()
        .find(|n| n.role == NetworkRole::Wan)
        .and_then(|n| n.cake.as_ref())
        .map(|c| {
            (
                c.upload().and_then(rate),
                c.download.as_deref().and_then(rate),
            )
        })
        .unwrap_or_default()
}

/// Each class's guarantee on a link with `classes` capped devices or
/// addresses: the parent rate over them and the default class, in whole
/// kbit/s where it's that much, else whole bytes a second (HTB's unit).
/// So the guarantees never add up to more than the parent rate. 0 when
/// the link is too slow to give each a byte a second, which validation
/// refuses.
pub fn share(parent: u64, classes: usize) -> u64 {
    let s = parent / (classes as u64 + 1);
    if s >= 1_000 {
        s / 1_000 * 1_000
    } else {
        s / 8 * 8
    }
}

/// The trees: one on each inside network with a download cap, and one on
/// the WAN with an upload cap.
pub fn trees(doc: &Document) -> Vec<Tree> {
    let caps = capped(doc);
    let (up, down) = wan_rates(doc);
    // Each class is guaranteed an equal share of the parent rate, the
    // default class's included, but never more than its cap; it may
    // borrow up to its cap.
    let build = |network: &str, wan: bool, parent: u64, members: Vec<(u16, u64, bool)>| {
        let share = share(parent, members.len());
        Tree {
            network: network.to_string(),
            wan,
            rate: parent,
            default: Class {
                minor: DEFAULT_MINOR,
                rate: share,
                ceil: parent,
                named: false,
            },
            classes: members
                .into_iter()
                .map(|(minor, cap, named)| Class {
                    minor,
                    // Never above its ceiling, which HTB can't honour.
                    rate: share.min(cap),
                    ceil: cap.min(parent),
                    named,
                })
                .collect(),
        }
    };
    let mut out = Vec::new();
    for net in inside_networks(doc) {
        let members: Vec<(u16, u64, bool)> = caps
            .iter()
            .filter(|c| c.networks.contains(&net))
            .filter_map(|c| Some((c.minor, c.down?, c.named())))
            .collect();
        if !members.is_empty() {
            out.push(build(&net, false, down.unwrap_or(UNLIMITED), members));
        }
    }
    let members: Vec<(u16, u64, bool)> = caps
        .iter()
        .filter_map(|c| Some((c.minor, c.up?, c.named())))
        .collect();
    if let Some((wan, _)) = doc
        .networks
        .iter()
        .find(|(_, n)| n.role == NetworkRole::Wan)
        && !members.is_empty()
    {
        out.push(build(wan, true, up.unwrap_or(UNLIMITED), members));
    }
    out
}

/// What sparewalld sets on a link for its tree, with `tc -batch`, in
/// order, parents before children: networkd adds a tree's classes in no
/// set order, and HTB quietly makes a class whose parent isn't there yet
/// a root class, which can't borrow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub link: String,
    /// The `tc -batch` lines.
    pub lines: Vec<String>,
    /// Each class, by minor, with its parent's (0: the qdisc itself).
    pub classes: std::collections::BTreeMap<u16, u16>,
    /// Each class's queue's kind (`cake`, `fq_codel`).
    pub leaves: std::collections::BTreeMap<u16, String>,
}

/// An address's queue's flows: one device's connections.
pub const ADDRESS_FLOWS: u32 = 64;

/// The trees to build, by link.
pub fn builds(doc: &Document) -> Vec<Build> {
    trees(doc).iter().filter_map(|t| build(doc, t)).collect()
}

/// A tree's build. Each class's queue: a named device's, and the WAN's
/// default class's, is CAKE, unshaped itself: on the WAN with the WAN's
/// framing, fairness and tins; on an inside network with its tins, when
/// it has some. So a capped device's priorities hold within its cap. An
/// address's, from a network's `device_cap`, is fq_codel, with few
/// flows: there may be thousands, and CAKE takes most of a megabyte each.
pub fn build(doc: &Document, t: &Tree) -> Option<Build> {
    use crate::model::{Diffserv, Overhead, OverheadPreset};
    use crate::qos::{Compensation, cake_leaf_args, framing};
    use std::collections::BTreeMap;
    let link = doc.network_iface(&t.network)?.to_string();
    let wan_cake = doc
        .networks
        .values()
        .find(|n| n.role == NetworkRole::Wan)
        .and_then(|n| n.cake.as_ref());
    let h = format!("{HANDLE:x}:");
    let mut lines = vec![format!(
        "qdisc replace dev {link} root handle {h} htb default {DEFAULT_MINOR:x}"
    )];
    // On the WAN, what its framing adds to each packet, so the tree counts
    // what the link carries (ATM's cells too; HTB has nothing for PTM's).
    let framing = wan_cake.filter(|_| t.wan).map(|c| {
        let (bytes, mpu, comp) = framing(
            c.overhead
                .unwrap_or(Overhead::Preset(OverheadPreset::Ethernet)),
        );
        let mut s = format!(" overhead {bytes}");
        if let Some(m) = mpu {
            s.push_str(&format!(" mpu {m}"));
        }
        if comp == Compensation::Atm {
            s.push_str(" linklayer atm");
        }
        s
    });
    let class = |parent: &str, minor: u16, rate: u64, ceil: u64| {
        // A millisecond's worth at its rate, within what HTB takes without
        // a warning per class.
        let quantum = (rate / 8 / 1_000).clamp(1_514, 200_000);
        format!(
            "class replace dev {link} parent {parent} classid {} htb rate {rate}bit ceil {ceil}bit quantum {quantum}{}",
            classid(minor),
            framing.as_deref().unwrap_or("")
        )
    };
    let mut classes = BTreeMap::new();
    let mut leaves = BTreeMap::new();
    lines.push(class(&h, ROOT_MINOR, t.rate, t.rate));
    classes.insert(ROOT_MINOR, 0);
    let tins = wan_cake
        .and_then(|c| c.diffserv)
        .filter(|d| *d != Diffserv::Besteffort);
    for c in std::iter::once(&t.default).chain(&t.classes) {
        lines.push(class(&classid(ROOT_MINOR), c.minor, c.rate, c.ceil));
        classes.insert(c.minor, ROOT_MINOR);
        let default = c.minor == DEFAULT_MINOR;
        let leaf: Vec<String> = match (t.wan, wan_cake, tins) {
            (true, Some(cake), _) if c.named || default => cake_leaf_args(cake),
            (false, _, Some(d)) if c.named => {
                let d = serde_json::to_value(d).unwrap_or_default();
                vec![
                    "cake".into(),
                    "unlimited".into(),
                    "flows".into(),
                    d.as_str().unwrap_or("besteffort").into(),
                ]
            }
            _ if !c.named && !default => {
                vec!["fq_codel".into(), "flows".into(), ADDRESS_FLOWS.to_string()]
            }
            _ => vec!["fq_codel".into()],
        };
        leaves.insert(c.minor, leaf[0].clone());
        lines.push(format!(
            "qdisc replace dev {link} parent {} {}",
            classid(c.minor),
            leaf.join(" ")
        ));
    }
    Some(Build {
        link,
        lines,
        classes,
        leaves,
    })
}
