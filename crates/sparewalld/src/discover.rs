//! What the node sees on its inside networks (#365), by MAC, so a device
//! is picked rather than typed: merged from DHCP leases (Kea's lease
//! file), reservations, and the neighbour table. Nothing is stored: it is
//! what the node sees now.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use sparewall_api::{DiscoveredDevice, Neighbour};
use sparewall_config::Document;
use sparewall_config::model::NetworkRole;

/// An active lease: its MAC, address and the hostname the client gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub mac: String,
    pub address: Ipv4Addr,
    pub hostname: Option<String>,
}

/// The active leases in Kea's lease file (its memfile CSV) at `now`
/// (Unix time). Kea appends a row for each change, so the last row for an
/// address wins; a lease that expired, or was released or declined (a
/// state other than 0), is not active.
pub fn leases(csv: &str, now: i64) -> Vec<Lease> {
    let mut lines = csv.lines();
    let Some(header) = lines.next() else {
        return vec![];
    };
    let col: BTreeMap<&str, usize> = header.split(',').enumerate().map(|(i, c)| (c, i)).collect();
    let (Some(&a), Some(&m), Some(&e)) = (col.get("address"), col.get("hwaddr"), col.get("expire"))
    else {
        return vec![];
    };
    let h = col.get("hostname").copied();
    let st = col.get("state").copied();
    let mut last: BTreeMap<Ipv4Addr, Option<Lease>> = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split(',').collect();
        let get = |i: usize| f.get(i).copied().unwrap_or_default();
        let Ok(address) = get(a).parse::<Ipv4Addr>() else {
            continue;
        };
        let active = get(e).parse::<i64>().is_ok_and(|x| x > now)
            && st.is_none_or(|i| matches!(get(i), "" | "0"));
        let mac = get(m).to_ascii_lowercase();
        let lease = (active && !mac.is_empty()).then(|| Lease {
            mac,
            address,
            // Kea escapes a comma in a hostname as &#x2c;.
            hostname: h
                .map(get)
                .map(|s| s.replace("&#x2c;", ",").trim_end_matches('.').to_string())
                .filter(|s| !s.is_empty()),
        });
        last.insert(address, lease);
    }
    last.into_values().flatten().collect()
}

/// The network of the document's inside networks that holds `a` on
/// `node`.
fn network_of(doc: &Document, node: &str, a: Ipv4Addr) -> Option<String> {
    doc.networks
        .iter()
        .filter(|(_, n)| n.role != NetworkRole::Wan)
        .find(|(name, _)| doc.subnet(name, node).is_some_and(|s| s.contains(&a)))
        .map(|(name, _)| name.clone())
}

fn entry<'a>(
    by_mac: &'a mut BTreeMap<String, DiscoveredDevice>,
    mac: &str,
) -> &'a mut DiscoveredDevice {
    by_mac
        .entry(mac.to_string())
        .or_insert_with(|| DiscoveredDevice {
            mac: mac.to_string(),
            hostname: None,
            network: None,
            ipv4: vec![],
            ipv6: vec![],
            reservation: None,
            device: None,
            sources: vec![],
        })
}

/// Every MAC the node sees on its inside networks, with what is known of
/// it, sorted by network and hostname. `network` keeps one network's.
pub fn discovered(
    doc: &Document,
    node: &str,
    leases: &[Lease],
    neighbours: &[Neighbour],
    network: Option<&str>,
) -> Vec<DiscoveredDevice> {
    let mut by_mac: BTreeMap<String, DiscoveredDevice> = BTreeMap::new();
    let mut sources: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    for (net, d) in doc.dhcp.iter().flat_map(|d| d.networks.iter()) {
        for (name, r) in &d.reservations {
            let mac = r.mac.to_ascii_lowercase();
            let e = entry(&mut by_mac, &mac);
            e.reservation = Some(format!("{net}/{name}"));
            e.network.get_or_insert_with(|| net.clone());
            e.hostname
                .get_or_insert_with(|| r.hostname.clone().unwrap_or_else(|| name.clone()));
            e.ipv4.push(r.address.to_string());
            sources.entry(mac).or_default().insert("reservation");
        }
    }
    for l in leases {
        let net = network_of(doc, node, l.address);
        let e = entry(&mut by_mac, &l.mac);
        if let Some(h) = &l.hostname {
            e.hostname = Some(h.clone());
        }
        if e.network.is_none() {
            e.network = net;
        }
        e.ipv4.push(l.address.to_string());
        sources.entry(l.mac.clone()).or_default().insert("lease");
    }
    for n in neighbours {
        let Some(mac) = n.mac.as_deref().map(str::to_ascii_lowercase) else {
            continue;
        };
        if n.state.iter().any(|s| s == "FAILED" || s == "INCOMPLETE") {
            continue;
        }
        // Inside networks only: the WAN's neighbours are the ISP's.
        let inside = n.network.as_deref().is_some_and(|net| {
            doc.networks
                .get(net)
                .is_some_and(|x| x.role != NetworkRole::Wan)
        });
        if !inside {
            continue;
        }
        let Ok(a) = n.address.parse::<IpAddr>() else {
            continue;
        };
        let e = entry(&mut by_mac, &mac);
        if e.network.is_none() {
            e.network = n.network.clone();
        }
        match a {
            IpAddr::V4(v4) => e.ipv4.push(v4.to_string()),
            IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) != 0xfe80 => e.ipv6.push(v6.to_string()),
            IpAddr::V6(_) => {}
        }
        sources.entry(mac).or_default().insert("neighbour");
    }
    for (name, d) in &doc.devices {
        for mac in sparewall_config::devices::macs(doc, d) {
            if let Some(e) = by_mac.get_mut(&mac) {
                e.device = Some(name.clone());
            }
        }
    }
    let mut out: Vec<DiscoveredDevice> = by_mac
        .into_iter()
        .map(|(mac, mut e)| {
            e.ipv4.sort();
            e.ipv4.dedup();
            e.ipv6.sort();
            e.ipv6.dedup();
            e.sources = sources
                .remove(&mac)
                .unwrap_or_default()
                .into_iter()
                .map(str::to_string)
                .collect();
            e
        })
        .filter(|e| network.is_none_or(|n| e.network.as_deref() == Some(n)))
        .collect();
    out.sort_by(|a, b| (&a.network, &a.hostname, &a.mac).cmp(&(&b.network, &b.hostname, &b.mac)));
    out
}

/// Every device's state, from its sets as nft lists them now.
pub async fn device_states(doc: &Document) -> Vec<sparewall_api::DeviceState> {
    let mut out = Vec::new();
    for (name, d) in &doc.devices {
        let (s4, s6) = sparewall_config::devices::set_names(name);
        let mut sets: Vec<Result<serde_json::Value, String>> = Vec::new();
        for s in [s4, s6] {
            let o = tokio::process::Command::new("nft")
                .args([
                    "-j",
                    "list",
                    "set",
                    "inet",
                    sparewall_render::nft::TABLE,
                    &s,
                ])
                .output()
                .await;
            sets.push(match o {
                Err(e) => Err(format!("{s}: {e}")),
                Ok(o) if !o.status.success() => Err(format!(
                    "{s}: {}",
                    String::from_utf8_lossy(&o.stderr)
                        .lines()
                        .next()
                        .unwrap_or("nft failed")
                )),
                Ok(o) => serde_json::from_slice(&o.stdout).map_err(|e| format!("{s}: {e}")),
            });
        }
        let mut st = device_state(
            doc,
            name,
            d,
            [
                sets[0].as_ref().map_err(String::as_str),
                sets[1].as_ref().map_err(String::as_str),
            ],
        );
        crate::qos_metrics::fill_caps(doc, &mut st);
        out.push(st);
    }
    out
}

/// The `devices` health check (#365): degraded while a device's set is
/// full, as its rules then miss the addresses it couldn't learn. A set
/// that can't be read is noted, not degraded: it's usually a moment
/// around an apply. No devices, no check.
pub fn assess(states: &[sparewall_api::DeviceState]) -> Vec<sparewall_core::health::Check> {
    use sparewall_core::health::{Check, Level};
    if states.is_empty() {
        return vec![];
    }
    let full: Vec<&str> = states
        .iter()
        .filter(|s| s.full)
        .map(|s| s.name.as_str())
        .collect();
    let unread: Vec<&str> = states
        .iter()
        .filter(|s| s.error.is_some())
        .map(|s| s.name.as_str())
        .collect();
    let n = states.len();
    let mut msg = if full.is_empty() {
        format!("{n} device{}", if n == 1 { "" } else { "s" })
    } else {
        format!(
            "full, so its rules miss what it sends beyond the limit: {}",
            full.join(", ")
        )
    };
    if !unread.is_empty() {
        msg.push_str(&format!("; can't read the sets of {}", unread.join(", ")));
    }
    let level = if full.is_empty() {
        Level::Ok
    } else {
        Level::Degraded
    };
    vec![Check::new(CHECK, level, msg)]
}

pub const CHECK: &str = "devices";

/// Learned IPv4 addresses that DHCP has since leased to another MAC (#456):
/// `(set, address)` to remove, so a rule for the old device stops
/// matching the device that has the address now. Fixed addresses are
/// left alone, and an address with no lease stays until it expires.
pub fn moved(states: &[sparewall_api::DeviceState], leases: &[Lease]) -> Vec<(String, Ipv4Addr)> {
    let by_addr: BTreeMap<Ipv4Addr, &str> =
        leases.iter().map(|l| (l.address, l.mac.as_str())).collect();
    let mut out = Vec::new();
    for s in states {
        let (s4, _) = sparewall_config::devices::set_names(&s.name);
        for a in s.learned.iter().filter_map(|a| a.parse::<Ipv4Addr>().ok()) {
            if by_addr
                .get(&a)
                .is_some_and(|m| !s.macs.iter().any(|x| x == m))
            {
                out.push((s4.clone(), a));
            }
        }
    }
    out
}

/// The learned elements of an nft map (`nft -j list map`), key and class
/// minor: those with a timeout, not the ones the ruleset fixed.
pub fn learned_classes(json: &serde_json::Value) -> Vec<(String, u16)> {
    let elems = json["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["map"]["elem"].as_array())
        .flatten();
    elems
        .filter_map(|e| {
            let key = e[0]["elem"]["val"].as_str()?;
            let minor = e[1].as_str()?.split_once(':')?.1;
            Some((key.to_string(), u16::from_str_radix(minor, 16).ok()?))
        })
        .collect()
}

/// A `device_cap`'s learned MACs (#330) whose class isn't their lease's
/// address's any more, and the IPv6 addresses learned in those classes:
/// to remove, as nft keeps a learned class while the MAC sends, and both
/// are learned again in the right class from the next packets. A lease of
/// an uncapped address counts: the MAC is no longer capped. A MAC with no
/// lease at all keeps its class until it expires.
pub fn caps_moved(
    classes: &BTreeMap<Ipv4Addr, u16>,
    leases: &[Lease],
    macs: &[(String, u16)],
    v6: &[(String, u16)],
) -> (Vec<String>, Vec<String>) {
    let mut stale: BTreeSet<u16> = BTreeSet::new();
    let mut out_macs = Vec::new();
    for (mac, class) in macs {
        let theirs: Vec<&Lease> = leases
            .iter()
            .filter(|l| l.mac.eq_ignore_ascii_case(mac))
            .collect();
        let now: BTreeSet<u16> = theirs
            .iter()
            .filter_map(|l| classes.get(&l.address).copied())
            .collect();
        if !theirs.is_empty() && !now.contains(class) {
            stale.insert(*class);
            out_macs.push(mac.clone());
        }
    }
    let out_v6 = v6
        .iter()
        .filter(|(_, c)| stale.contains(c))
        .map(|(a, _)| a.clone())
        .collect();
    (out_macs, out_v6)
}

async fn nft_map(name: &str) -> Option<serde_json::Value> {
    let out = tokio::process::Command::new("nft")
        .args([
            "-j",
            "list",
            "map",
            "inet",
            sparewall_render::nft::TABLE,
            name,
        ])
        .output()
        .await
        .ok()?;
    out.status
        .success()
        .then(|| serde_json::from_slice(&out.stdout).ok())
        .flatten()
}

/// Takes out of `caps_mac` and `caps_6` what [`caps_moved`] finds.
async fn caps_cleanup(classes: &BTreeMap<Ipv4Addr, u16>, leases: &[Lease]) {
    let (Some(m), Some(v6)) = (nft_map("caps_mac").await, nft_map("caps_6").await) else {
        return;
    };
    let (macs, addrs) = caps_moved(classes, leases, &learned_classes(&m), &learned_classes(&v6));
    for (map, keys) in [("caps_mac", macs), ("caps_6", addrs)] {
        if keys.is_empty() {
            continue;
        }
        let ok = tokio::process::Command::new("nft")
            .args([
                "delete",
                "element",
                "inet",
                sparewall_render::nft::TABLE,
                map,
                &format!("{{ {} }}", keys.join(", ")),
            ])
            .status()
            .await
            .is_ok_and(|s| s.success());
        tracing::info!(
            map,
            n = keys.len(),
            ok,
            "a capped host's address changed: its learned class removed"
        );
    }
}

/// Keeps the `devices` check current: each minute, and after an apply.
pub async fn devices_loop(
    core: crate::Core,
    events: tokio::sync::broadcast::Sender<serde_json::Value>,
) {
    let mut rx = events.subscribe();
    loop {
        let doc = crate::service::with_core_raw(&core, &events, |c| c.active_document())
            .await
            .ok()
            .flatten();
        let states = match &doc {
            Some(d) => device_states(d).await,
            None => vec![],
        };
        let caps = doc
            .as_ref()
            .map(sparewall_config::caps::address_classes)
            .unwrap_or_default();
        if !states.is_empty() || !caps.is_empty() {
            let csv = tokio::task::spawn_blocking(|| {
                std::fs::read_to_string(sparewall_config::providers::KEA_LEASES).unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            let leases = leases(&csv, jiff::Timestamp::now().as_second());
            if !caps.is_empty() {
                caps_cleanup(&caps, &leases).await;
            }
            for (set, a) in moved(&states, &leases) {
                let ok = tokio::process::Command::new("nft")
                    .args([
                        "delete",
                        "element",
                        "inet",
                        sparewall_render::nft::TABLE,
                        &set,
                        &format!("{{ {a} }}"),
                    ])
                    .status()
                    .await
                    .is_ok_and(|s| s.success());
                tracing::info!(set, address = %a, ok, "an address leased to another device: removed from the old one's set");
            }
        }
        let checks = assess(&states);
        let _ = crate::service::with_core_raw(&core, &events, move |c| {
            c.set_named_checks(CHECK, checks);
            Ok(())
        })
        .await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                match rx.recv().await {
                    Ok(v)
                        if ["applied", "rolled-back"]
                            .contains(&v["type"].as_str().unwrap_or_default()) =>
                    {
                        return;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        std::future::pending::<()>().await
                    }
                    _ => {}
                }
            }
        })
        .await;
    }
}

/// A device's state from its sets' listings (`nft -j list set`), IPv4
/// and IPv6: what is learned is what isn't fixed; a set is full at its
/// learning limit.
pub fn device_state(
    doc: &Document,
    name: &str,
    d: &sparewall_config::model::Device,
    sets: [Result<&serde_json::Value, &str>; 2],
) -> sparewall_api::DeviceState {
    use sparewall_config::devices::{LEARN_V4, LEARN_V6, fixed, macs};
    let (f4, f6) = fixed(doc, d);
    let mut learned = Vec::new();
    let mut full = false;
    let mut errors = Vec::new();
    for ((set, fx), limit) in sets.into_iter().zip([&f4, &f6]).zip([LEARN_V4, LEARN_V6]) {
        // Unreadable isn't empty: say so (review of #429).
        let els = match set {
            Ok(v) => crate::lease::set_elements(v),
            Err(e) => {
                errors.push(e.to_string());
                continue;
            }
        };
        let l: Vec<String> = els.into_iter().filter(|e| !fx.contains(e)).collect();
        full |= l.len() >= limit;
        learned.extend(l);
    }
    sparewall_api::DeviceState {
        name: name.to_string(),
        macs: macs(doc, d).into_iter().collect(),
        fixed: f4.into_iter().chain(f6).collect(),
        learned,
        full,
        error: (!errors.is_empty()).then(|| errors.join("; ")),
        cap_down: None,
        cap_up: None,
        rate_down: None,
        rate_up: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #456: a learned address leased to another MAC leaves the device's
    /// set; its own lease, no lease, and fixed addresses stay.
    #[test]
    fn an_address_leased_elsewhere_leaves_the_old_device() {
        let st = sparewall_api::DeviceState {
            name: "kids-tablet".into(),
            macs: vec!["aa:bb:cc:dd:ee:01".into()],
            fixed: vec!["192.0.2.9".into()],
            learned: vec![
                "192.0.2.20".into(),
                "192.0.2.21".into(),
                "192.0.2.22".into(),
                "2001:db8::20".into(),
            ],
            full: false,
            error: None,
            cap_down: None,
            cap_up: None,
            rate_down: None,
            rate_up: None,
        };
        let lease = |a: &str, m: &str| Lease {
            mac: m.into(),
            address: a.parse().unwrap(),
            hostname: None,
        };
        let leases = [
            lease("192.0.2.20", "aa:bb:cc:dd:ee:01"),
            lease("192.0.2.21", "aa:bb:cc:dd:ee:99"),
            lease("192.0.2.9", "aa:bb:cc:dd:ee:99"),
        ];
        assert_eq!(
            moved(&[st], &leases),
            [(
                "dev_kids_tablet_4".to_string(),
                "192.0.2.21".parse().unwrap()
            )]
        );
    }

    /// The `devices` check: none without devices, degraded only while a
    /// set is full, an unreadable set noted.
    #[test]
    fn devices_check_degrades_only_when_full() {
        use sparewall_core::health::Level;
        let st = |name: &str, full: bool, error: Option<&str>| sparewall_api::DeviceState {
            name: name.into(),
            macs: vec![],
            fixed: vec![],
            learned: vec![],
            full,
            error: error.map(String::from),
            cap_down: None,
            cap_up: None,
            rate_down: None,
            rate_up: None,
        };
        assert!(assess(&[]).is_empty());
        let c = &assess(&[st("tv", false, None)])[0];
        assert_eq!((c.level, c.message.as_str()), (Level::Ok, "1 device"));
        let c = &assess(&[st("tv", false, Some("nft failed")), st("nas", false, None)])[0];
        assert_eq!(c.level, Level::Ok);
        assert!(
            c.message.contains("can't read the sets of tv"),
            "{}",
            c.message
        );
        let c = &assess(&[st("tv", true, None), st("nas", false, None)])[0];
        assert_eq!(c.level, Level::Degraded);
        assert!(c.message.ends_with(": tv"), "{}", c.message);
    }

    const CSV: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.100,AA:BB:CC:DD:EE:01,,3600,2000,1,0,0,tablet,0,,0
192.0.2.101,aa:bb:cc:dd:ee:02,,3600,2000,1,0,0,old,0,,0
192.0.2.101,aa:bb:cc:dd:ee:02,,3600,500,1,0,0,old,0,,0
192.0.2.102,aa:bb:cc:dd:ee:03,,3600,2000,1,0,0,declined,1,,0
192.0.2.103,aa:bb:cc:dd:ee:04,,3600,2000,1,0,0,a&#x2c;b,0,,0
";

    #[test]
    fn a_capped_mac_leased_another_class_is_learned_again() {
        // As nft 1.1 prints a map: fixed elements bare, learned ones with
        // their timeout.
        let m = serde_json::json!({"nftables": [{"metainfo": {}}, {"map": {"name": "caps_mac", "elem": [
            ["52:54:00:00:00:01", "5343:a"],
            [{"elem": {"val": "52:54:00:00:00:02", "timeout": 3600, "expires": 10}}, "5343:3"],
            [{"elem": {"val": "52:54:00:00:00:03", "timeout": 3600, "expires": 10}}, "5343:4"],
            [{"elem": {"val": "52:54:00:00:00:04", "timeout": 3600, "expires": 10}}, "5343:5"],
            [{"elem": {"val": "52:54:00:00:00:05", "timeout": 3600, "expires": 10}}, "5343:7"]
        ]}}]});
        let macs = learned_classes(&m);
        assert_eq!(
            macs,
            [
                ("52:54:00:00:00:02".to_string(), 3),
                ("52:54:00:00:00:03".to_string(), 4),
                ("52:54:00:00:00:04".to_string(), 5),
                ("52:54:00:00:00:05".to_string(), 7),
            ]
        );
        let v6 = [
            ("2001:db8::2".to_string(), 3),
            ("2001:db8::3".to_string(), 4),
            ("2001:db8::4".to_string(), 5),
            ("2001:db8::5".to_string(), 7),
        ];
        let classes: BTreeMap<Ipv4Addr, u16> = [
            ("192.0.2.100".parse().unwrap(), 3),
            ("192.0.2.101".parse().unwrap(), 4),
            ("192.0.2.102".parse().unwrap(), 6),
        ]
        .into_iter()
        .collect();
        let lease = |mac: &str, a: &str| Lease {
            mac: mac.into(),
            address: a.parse().unwrap(),
            hostname: None,
        };
        // :02 keeps its address; :03 moved to :102's class; :04 has no
        // lease (it keeps its class until it expires); :05 moved to an
        // address no cap covers.
        let leases = [
            lease("52:54:00:00:00:02", "192.0.2.100"),
            lease("52:54:00:00:00:03", "192.0.2.102"),
            lease("52:54:00:00:00:05", "198.51.100.5"),
        ];
        let (m, a) = caps_moved(&classes, &leases, &macs, &v6);
        assert_eq!(m, ["52:54:00:00:00:03", "52:54:00:00:00:05"]);
        assert_eq!(a, ["2001:db8::3", "2001:db8::5"]);
    }

    #[test]
    fn active_leases_are_the_last_rows_not_expired_or_released() {
        let l = leases(CSV, 1000);
        let got: Vec<(&str, String, Option<&str>)> = l
            .iter()
            .map(|l| (l.mac.as_str(), l.address.to_string(), l.hostname.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "aa:bb:cc:dd:ee:01",
                    "192.0.2.100".to_string(),
                    Some("tablet")
                ),
                ("aa:bb:cc:dd:ee:04", "192.0.2.103".to_string(), Some("a,b")),
            ]
        );
        assert!(leases("", 0).is_empty());
        assert!(leases("nonsense\n1,2,3\n", 0).is_empty());
    }

    fn doc() -> Document {
        let path = format!(
            "{}/../../examples/standalone.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut v = sparewall_config::to_value(
            &sparewall_config::parse(
                &std::fs::read_to_string(path).unwrap(),
                sparewall_config::Format::Yaml,
            )
            .unwrap(),
        );
        sparewall_config::merge_patch(
            &mut v,
            &serde_json::json!({"devices": {"kids-tablet": {"mac": ["aa:bb:cc:dd:ee:01"]}}}),
        );
        sparewall_config::from_value(v).unwrap()
    }

    fn neighbour(address: &str, mac: &str, network: &str, state: &str) -> Neighbour {
        Neighbour {
            address: address.into(),
            family: if address.contains(':') { "6" } else { "4" }.into(),
            iface: network.into(),
            network: Some(network.into()),
            mac: Some(mac.into()),
            state: vec![state.into()],
            router: false,
        }
    }

    /// What `nft -j list set` gives: a plain element, and one with a
    /// timeout.
    fn listing(els: &[&str], timed: &[&str]) -> serde_json::Value {
        let mut elem: Vec<serde_json::Value> = els.iter().map(|e| serde_json::json!(e)).collect();
        elem.extend(
            timed
                .iter()
                .map(|e| serde_json::json!({"elem": {"val": e, "timeout": 3600, "expires": 3500}})),
        );
        serde_json::json!({"nftables": [{"set": {"name": "x", "elem": elem}}]})
    }

    #[test]
    fn a_devices_state_separates_fixed_and_learned() {
        let mut v = sparewall_config::to_value(&doc());
        sparewall_config::merge_patch(
            &mut v,
            &serde_json::json!({"devices": {"nas": {"mac": ["aa:bb:cc:dd:ee:05"], "addresses": ["192.0.2.30"]}}}),
        );
        let doc = sparewall_config::from_value(v).unwrap();
        let d = &doc.devices["nas"];
        let v4 = listing(&["192.0.2.30"], &["192.0.2.140"]);
        let v6 = listing(&[], &["2001:db8::140"]);
        let s = device_state(&doc, "nas", d, [Ok(&v4), Ok(&v6)]);
        assert_eq!(s.fixed, ["192.0.2.30"]);
        assert_eq!(s.learned, ["192.0.2.140", "2001:db8::140"]);
        assert_eq!(s.macs, ["aa:bb:cc:dd:ee:05"]);
        assert!(!s.full);
        assert_eq!(s.error, None);
        // Sixteen learned IPv4 addresses: full.
        let many: Vec<String> = (0..16).map(|i| format!("192.0.2.{}", 150 + i)).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let v4 = listing(&["192.0.2.30"], &refs);
        let empty = listing(&[], &[]);
        assert!(device_state(&doc, "nas", d, [Ok(&v4), Ok(&empty)]).full);
        // A set that can't be read: unknown, not empty.
        let s = device_state(
            &doc,
            "nas",
            d,
            [Err("No such file or directory"), Ok(&empty)],
        );
        assert!(s.learned.is_empty());
        assert_eq!(s.error.as_deref(), Some("No such file or directory"));
    }

    #[test]
    fn sources_merge_by_mac() {
        let doc = doc();
        let leases = leases(CSV, 1000);
        let neigh = [
            neighbour("192.0.2.100", "AA:BB:CC:DD:EE:01", "users", "REACHABLE"),
            neighbour("2001:db8::100", "aa:bb:cc:dd:ee:01", "users", "STALE"),
            neighbour("fe80::1", "aa:bb:cc:dd:ee:01", "users", "REACHABLE"),
            // A static address that never asked for a lease.
            neighbour("192.0.2.50", "aa:bb:cc:dd:ee:09", "users", "REACHABLE"),
            neighbour("192.0.2.51", "aa:bb:cc:dd:ee:0a", "users", "FAILED"),
            // The ISP's router, on the WAN.
            neighbour("203.0.113.1", "aa:bb:cc:dd:ee:0b", "wan", "REACHABLE"),
        ];
        let d = discovered(&doc, "fw1", &leases, &neigh, None);
        let tablet = d.iter().find(|e| e.mac == "aa:bb:cc:dd:ee:01").unwrap();
        assert_eq!(tablet.hostname.as_deref(), Some("tablet"));
        assert_eq!(tablet.network.as_deref(), Some("users"));
        assert_eq!(tablet.ipv4, ["192.0.2.100"]);
        assert_eq!(tablet.ipv6, ["2001:db8::100"], "no link-local");
        assert_eq!(tablet.device.as_deref(), Some("kids-tablet"));
        assert_eq!(tablet.sources, ["lease", "neighbour"]);
        // The example's reservation, by its name.
        let printer = d.iter().find(|e| e.reservation.is_some()).unwrap();
        assert_eq!(printer.reservation.as_deref(), Some("users/printer"));
        assert_eq!(printer.hostname.as_deref(), Some("printer"));
        assert_eq!(printer.sources, ["reservation"]);
        assert!(
            d.iter()
                .any(|e| e.mac == "aa:bb:cc:dd:ee:09" && e.sources == ["neighbour"])
        );
        assert!(
            !d.iter().any(|e| e.mac == "aa:bb:cc:dd:ee:0a"),
            "a failed entry"
        );
        assert!(!d.iter().any(|e| e.mac == "aa:bb:cc:dd:ee:0b"), "the WAN");
        // One network's.
        assert!(discovered(&doc, "fw1", &leases, &neigh, Some("guests")).is_empty());
    }
}
