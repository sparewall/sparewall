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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.100,AA:BB:CC:DD:EE:01,,3600,2000,1,0,0,tablet,0,,0
192.0.2.101,aa:bb:cc:dd:ee:02,,3600,2000,1,0,0,old,0,,0
192.0.2.101,aa:bb:cc:dd:ee:02,,3600,500,1,0,0,old,0,,0
192.0.2.102,aa:bb:cc:dd:ee:03,,3600,2000,1,0,0,declined,1,,0
192.0.2.103,aa:bb:cc:dd:ee:04,,3600,2000,1,0,0,a&#x2c;b,0,,0
";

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
