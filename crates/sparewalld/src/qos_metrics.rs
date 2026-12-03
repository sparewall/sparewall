//! Queue metrics for `/metrics` (#329, #330), from `tc -s -j`: each CAKE
//! queue's tins (sent, drops, ECN marks, backlog, delay), and each capped
//! device's class (sent, drops, times it hit its cap, backlog, the cap).
//!
//! CAKE's queues: the WAN's uploads (its root, or under a tree of caps,
//! the default class's and each named device's), the downloads on the
//! IFB, and a named device's on an inside network with tins. Caps: every
//! class of every tree but the root and the default; an address's (a
//! network's `device_cap`) only once it has carried traffic, so an idle
//! guest pool adds no series.

use std::collections::BTreeMap;
use std::fmt::Write;

use serde_json::Value;
use sparewall_config::Document;
use sparewall_config::caps::{self, Who};
use sparewall_config::model::NetworkRole;
use sparewall_config::qos::IFB_IFACE;

/// What `tc -s -j` reports on a link.
#[derive(Debug, Clone, Default)]
pub struct Link {
    pub qdiscs: Value,
    pub classes: Value,
}

/// The links to look at: the WAN's, and each tree's.
pub fn links(doc: &Document) -> Vec<String> {
    let mut out: Vec<String> = doc
        .networks
        .iter()
        .filter(|(_, n)| n.role == NetworkRole::Wan)
        .filter_map(|(name, _)| doc.network_iface(name).map(str::to_string))
        .chain(
            caps::trees(doc)
                .iter()
                .filter_map(|t| doc.network_iface(&t.network).map(str::to_string)),
        )
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether the document shapes anything, so there is something to read.
pub fn shapes(doc: &Document) -> bool {
    doc.networks.values().any(|n| n.cake.is_some()) || !caps::trees(doc).is_empty()
}

/// A metric family: its samples, grouped as the text format wants.
struct Family {
    name: &'static str,
    kind: &'static str,
    help: &'static str,
    samples: Vec<String>,
}

struct Out(Vec<Family>);

impl Out {
    fn add(&mut self, name: &'static str, kind: &'static str, help: &'static str) -> usize {
        self.0.push(Family {
            name,
            kind,
            help,
            samples: vec![],
        });
        self.0.len() - 1
    }

    fn sample(&mut self, f: usize, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        let l: Vec<String> = labels
            .iter()
            .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
            .collect();
        let name = self.0[f].name;
        self.0[f]
            .samples
            .push(format!("{name}{{{}}} {value}", l.join(",")));
    }

    fn text(self) -> String {
        let mut o = String::new();
        for f in self.0.into_iter().filter(|f| !f.samples.is_empty()) {
            let _ = writeln!(o, "# HELP {} {}", f.name, f.help);
            let _ = writeln!(o, "# TYPE {} {}", f.name, f.kind);
            for s in f.samples {
                let _ = writeln!(o, "{s}");
            }
        }
        o
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// CAKE's tins, in the order it reports them, named as rules' priorities.
fn tin_names(diffserv: &str, n: usize) -> Vec<String> {
    let named: &[&str] = match diffserv {
        "besteffort" => &["best-effort"],
        "diffserv3" => &["bulk", "best-effort", "voice"],
        "diffserv4" => &["bulk", "best-effort", "video", "voice"],
        _ => &[],
    };
    (0..n)
        .map(|i| {
            named
                .get(i)
                .filter(|_| named.len() == n)
                .map_or_else(|| format!("tin-{i}"), |s| s.to_string())
        })
        .collect()
}

/// A class or queue id's minor, if its major is the trees' handle.
fn minor_of(id: &Value) -> Option<u16> {
    let (major, minor) = id.as_str()?.split_once(':')?;
    if u16::from_str_radix(major, 16).ok()? != caps::HANDLE || minor.is_empty() {
        return None;
    }
    u16::from_str_radix(minor, 16).ok()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// The text, from what `tc` reported on each link (by name) and the IFB.
pub fn render(doc: &Document, seen: &BTreeMap<String, Link>) -> String {
    let wan = doc
        .networks
        .iter()
        .find(|(_, n)| n.role == NetworkRole::Wan)
        .map(|(name, _)| name.as_str());
    let wan_link = wan.and_then(|w| doc.network_iface(w));
    let capped: BTreeMap<u16, Who> = caps::capped(doc)
        .into_iter()
        .map(|c| (c.minor, c.who))
        .collect();
    // Each tree's link, with its network and direction.
    let trees: BTreeMap<String, (String, bool)> = caps::trees(doc)
        .into_iter()
        .filter_map(|t| {
            Some((
                doc.network_iface(&t.network)?.to_string(),
                (t.network, t.wan),
            ))
        })
        .collect();

    let mut o = Out(vec![]);
    let c_bytes = o.add(
        "sparewall_cake_sent_bytes_total",
        "counter",
        "Bytes CAKE sent, by queue and tin.",
    );
    let c_packets = o.add(
        "sparewall_cake_sent_packets_total",
        "counter",
        "Packets CAKE sent, by queue and tin.",
    );
    let c_drops = o.add(
        "sparewall_cake_drops_total",
        "counter",
        "Packets CAKE dropped, by queue and tin.",
    );
    let c_marks = o.add(
        "sparewall_cake_ecn_marks_total",
        "counter",
        "Packets CAKE marked with ECN instead of dropping, by queue and tin.",
    );
    let c_backlog = o.add(
        "sparewall_cake_backlog_bytes",
        "gauge",
        "Bytes waiting in CAKE's queue, by queue and tin.",
    );
    let c_peak = o.add(
        "sparewall_cake_peak_delay_seconds",
        "gauge",
        "The longest recent queueing delay in CAKE, by queue and tin.",
    );
    let c_avg = o.add(
        "sparewall_cake_average_delay_seconds",
        "gauge",
        "The average recent queueing delay in CAKE, by queue and tin.",
    );
    let k_cap = o.add(
        "sparewall_cap_bits_per_second",
        "gauge",
        "A capped device's cap, by direction.",
    );
    let k_bytes = o.add(
        "sparewall_cap_sent_bytes_total",
        "counter",
        "Bytes a capped device's class sent, by direction.",
    );
    let k_packets = o.add(
        "sparewall_cap_sent_packets_total",
        "counter",
        "Packets a capped device's class sent, by direction.",
    );
    let k_drops = o.add(
        "sparewall_cap_drops_total",
        "counter",
        "Packets dropped in a capped device's class and its queue, by direction.",
    );
    let k_over = o.add(
        "sparewall_cap_overlimits_total",
        "counter",
        "Times a capped device's class held a packet back at its cap, by direction.",
    );
    let k_backlog = o.add(
        "sparewall_cap_backlog_bytes",
        "gauge",
        "Bytes waiting in a capped device's queue, by direction.",
    );

    let who = |minor: u16| -> Option<(&'static str, String)> {
        match capped.get(&minor)? {
            Who::Device(d) => Some(("device", d.clone())),
            Who::Address(a) => Some(("address", a.to_string())),
        }
    };

    // CAKE: the WAN's link (uploads), the IFB (downloads), and the
    // inside networks' trees (a named device's downloads).
    for (link, l) in seen {
        let (network, direction) = if Some(link.as_str()) == wan_link {
            (wan, "upload")
        } else if link == IFB_IFACE {
            (wan, "download")
        } else if let Some((net, false)) = trees.get(link) {
            (Some(net.as_str()), "download")
        } else {
            continue;
        };
        let Some(network) = network else { continue };
        for q in l.qdiscs.as_array().into_iter().flatten() {
            if q["kind"] != "cake" {
                continue;
            }
            let device = minor_of(&q["parent"]).and_then(who);
            let tins = q["tins"].as_array().cloned().unwrap_or_default();
            let names = tin_names(q["options"]["diffserv"].as_str().unwrap_or(""), tins.len());
            for (t, name) in tins.iter().zip(&names) {
                let mut labels = vec![("network", network), ("direction", direction)];
                if let Some((k, v)) = &device {
                    labels.push((k, v));
                }
                labels.push(("tin", name));
                o.sample(c_bytes, &labels, u(&t["sent_bytes"]));
                o.sample(c_packets, &labels, u(&t["sent_packets"]));
                o.sample(c_drops, &labels, u(&t["drops"]));
                o.sample(c_marks, &labels, u(&t["ecn_mark"]));
                o.sample(c_backlog, &labels, u(&t["backlog_bytes"]));
                o.sample(c_peak, &labels, u(&t["peak_delay_us"]) as f64 / 1e6);
                o.sample(c_avg, &labels, u(&t["avg_delay_us"]) as f64 / 1e6);
            }
        }
    }

    // Caps: each capped class of each tree.
    for (link, (network, is_wan)) in &trees {
        let Some(l) = seen.get(link) else { continue };
        let direction = if *is_wan { "upload" } else { "download" };
        // Each queue's drops, by the class it's under.
        let leaf_drops: BTreeMap<u16, u64> = l
            .qdiscs
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|q| Some((minor_of(&q["parent"])?, u(&q["drops"]))))
            .collect();
        for c in l.classes.as_array().into_iter().flatten() {
            if c["class"] != "htb" {
                continue;
            }
            let Some(minor) = minor_of(&c["handle"]).filter(|m| *m >= caps::FIRST_MINOR) else {
                continue;
            };
            let Some((k, v)) = who(minor) else { continue };
            let s = &c["stats"];
            if k == "address" && u(&s["bytes"]) == 0 {
                continue;
            }
            let labels = [
                ("network", network.as_str()),
                ("direction", direction),
                (k, v.as_str()),
            ];
            o.sample(k_cap, &labels, u(&c["ceil"]) * 8);
            o.sample(k_bytes, &labels, u(&s["bytes"]));
            o.sample(k_packets, &labels, u(&s["packets"]));
            o.sample(
                k_drops,
                &labels,
                u(&s["drops"]) + leaf_drops.get(&minor).copied().unwrap_or(0),
            );
            o.sample(k_over, &labels, u(&s["overlimits"]));
            o.sample(k_backlog, &labels, u(&s["backlog"]));
        }
    }
    o.text()
}

/// A class's bytes at a look, and its rate since the look before, bits
/// per second.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Look {
    pub bytes: u64,
    pub at: std::time::Instant,
    pub rate: Option<u64>,
}

/// Each tree's classes' last look, by link and minor: the shaping loop
/// looks every round, and a device's state reads its rate from here.
static LOOKS: std::sync::Mutex<BTreeMap<(String, u16), Look>> =
    std::sync::Mutex::new(BTreeMap::new());

/// From `tc -s -j class show dev <link>`: each class's bytes, by minor.
pub fn class_bytes(classes: &Value) -> BTreeMap<u16, u64> {
    classes
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["class"] == "htb")
        .filter_map(|c| Some((minor_of(&c["handle"])?, u(&c["stats"]["bytes"]))))
        .collect()
}

/// The looks after a new one at `link`: each class's rate since the
/// last, when its counter only grew (a rebuilt tree starts again), and
/// none for the classes gone from it.
pub fn update(
    looks: &mut BTreeMap<(String, u16), Look>,
    link: &str,
    bytes: &BTreeMap<u16, u64>,
    at: std::time::Instant,
) {
    looks.retain(|(l, m), _| l != link || bytes.contains_key(m));
    for (&minor, &b) in bytes {
        let key = (link.to_string(), minor);
        let rate = looks.get(&key).and_then(|was| {
            let secs = at.saturating_duration_since(was.at).as_secs_f64();
            (b >= was.bytes && secs >= 1.0).then(|| ((b - was.bytes) as f64 * 8.0 / secs) as u64)
        });
        looks.insert(key, Look { bytes: b, at, rate });
    }
}

/// Look at the trees on `links`, and forget the rest.
pub async fn sample(links: &[String]) {
    let mut seen = Vec::new();
    for link in links {
        if let Some(c) = tc_json(&["class", "show", "dev", link]).await {
            seen.push((link.clone(), class_bytes(&c)));
        }
    }
    let at = std::time::Instant::now();
    let mut looks = LOOKS.lock().unwrap_or_else(|e| e.into_inner());
    // A link that couldn't be read is forgotten, not left at its last
    // rate (review of #483): it is measured again from its next look.
    looks.retain(|(l, _), _| seen.iter().any(|(s, _)| s == l));
    for (link, bytes) in &seen {
        update(&mut looks, link, bytes, at);
    }
}

/// How old a look may be for its rate to count: a few rounds.
pub const LOOK_FRESH: std::time::Duration = std::time::Duration::from_secs(30);

/// A device's caps, and its classes' rates from `looks` as of `now`:
/// downloads summed over the inside networks' trees it's in, uploads the
/// WAN's. A direction has a rate only when every tree it's in has a
/// fresh one: a sum over some of them would read as the whole (review of
/// #483).
pub fn caps_of(
    doc: &Document,
    name: &str,
    looks: &BTreeMap<(String, u16), Look>,
    now: std::time::Instant,
) -> [Option<i64>; 4] {
    let Some(c) = caps::capped(doc)
        .into_iter()
        .find(|c| c.who == Who::Device(name.to_string()))
    else {
        return [None; 4];
    };
    // Per direction: the sum so far, or None once a tree has no rate.
    let mut down: Option<Option<u64>> = None;
    let mut up: Option<Option<u64>> = None;
    for t in caps::trees(doc) {
        if !t.classes.iter().any(|k| k.minor == c.minor) {
            continue;
        }
        let r = doc.network_iface(&t.network).and_then(|link| {
            looks
                .get(&(link.to_string(), c.minor))
                .filter(|l| now.saturating_duration_since(l.at) <= LOOK_FRESH)
                .and_then(|l| l.rate)
        });
        let slot = if t.wan { &mut up } else { &mut down };
        *slot = Some(match (*slot, r) {
            (Some(None), _) | (_, None) => None,
            (sum, Some(r)) => Some(sum.flatten().unwrap_or(0) + r),
        });
    }
    let i = |v: Option<u64>| v.and_then(|v| i64::try_from(v).ok());
    [i(c.down), i(c.up), i(down.flatten()), i(up.flatten())]
}

/// Fill in a device's caps and rates.
pub fn fill_caps(doc: &Document, st: &mut sparewall_api::DeviceState) {
    let looks = LOOKS.lock().unwrap_or_else(|e| e.into_inner());
    [st.cap_down, st.cap_up, st.rate_down, st.rate_up] =
        caps_of(doc, &st.name, &looks, std::time::Instant::now());
}

async fn tc_json(args: &[&str]) -> Option<Value> {
    let out = tokio::process::Command::new("tc")
        .arg("-s")
        .arg("-j")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if text.trim().is_empty() {
        return Some(Value::Array(vec![]));
    }
    serde_json::from_str(&text).ok()
}

/// The queue metrics, from `tc`: nothing when the document shapes nothing.
pub async fn metrics(doc: Option<&Document>) -> String {
    let Some(doc) = doc.filter(|d| shapes(d)) else {
        return String::new();
    };
    let trees: Vec<String> = caps::trees(doc)
        .iter()
        .filter_map(|t| doc.network_iface(&t.network).map(str::to_string))
        .collect();
    let mut seen = BTreeMap::new();
    for link in links(doc).into_iter().chain([IFB_IFACE.to_string()]) {
        // A link that isn't there (an IFB not yet created) has nothing.
        let Some(qdiscs) = tc_json(&["qdisc", "show", "dev", &link]).await else {
            continue;
        };
        let classes = if trees.contains(&link) {
            tc_json(&["class", "show", "dev", &link])
                .await
                .unwrap_or_default()
        } else {
            Value::Null
        };
        seen.insert(link, Link { qdiscs, classes });
    }
    render(doc, &seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
            &json!({
                "networks": {"wan": {"cake": {"upload": "40mbit", "download": "400mbit",
                                              "diffserv": "diffserv4"}}},
                "devices": {"tv": {"mac": ["52:54:00:12:34:20"],
                                   "cap": {"down": "20mbit", "up": "5mbit"}}},
            }),
        );
        sparewall_config::from_value(v).unwrap()
    }

    fn tin(sent: u64, drops: u64, peak: u64) -> Value {
        json!({"sent_bytes": sent, "sent_packets": sent / 1000, "drops": drops,
               "ecn_mark": 1, "backlog_bytes": 0, "peak_delay_us": peak, "avg_delay_us": 100})
    }

    #[test]
    fn names_tins_as_priorities() {
        assert_eq!(
            tin_names("diffserv4", 4),
            ["bulk", "best-effort", "video", "voice"]
        );
        assert_eq!(tin_names("besteffort", 1), ["best-effort"]);
        assert_eq!(tin_names("diffserv8", 2), ["tin-0", "tin-1"]);
        // A count that doesn't match the mode: by number, not mislabelled.
        assert_eq!(tin_names("diffserv3", 4)[3], "tin-3");
    }

    #[test]
    fn reports_cake_tins_and_caps() {
        let d = doc();
        let minor = caps::capped(&d)[0].minor;
        let class = format!("{:x}:{minor:x}", caps::HANDLE);
        let cake = |parent: Option<&str>, tins: Vec<Value>| {
            let mut q = json!({"kind": "cake", "handle": "8001:", "drops": 5,
                "options": {"diffserv": "diffserv4"}, "tins": tins});
            match parent {
                Some(p) => q["parent"] = json!(p),
                None => q["root"] = json!(true),
            }
            q
        };
        let mut seen = BTreeMap::new();
        seen.insert(
            "wan".to_string(),
            Link {
                qdiscs: json!([
                    {"kind": "htb", "handle": "5343:", "root": true},
                    cake(Some("5343:2"), vec![tin(1, 0, 0), tin(2000, 3, 1500), tin(0, 0, 0), tin(7, 0, 0)]),
                    cake(Some(&class), vec![tin(10, 0, 0), tin(20, 0, 0), tin(30, 0, 0), tin(40, 0, 0)]),
                ]),
                classes: json!([
                    {"class": "htb", "handle": "5343:1", "root": true, "ceil": 5_000_000,
                     "stats": {"bytes": 999}},
                    {"class": "htb", "handle": "5343:2", "parent": "5343:1", "ceil": 5_000_000,
                     "stats": {"bytes": 999}},
                    {"class": "htb", "handle": class, "parent": "5343:1", "ceil": 625_000,
                     "stats": {"bytes": 4096, "packets": 4, "drops": 1, "overlimits": 9, "backlog": 1514}},
                ]),
            },
        );
        seen.insert(
            IFB_IFACE.to_string(),
            Link {
                qdiscs: json!([cake(
                    None,
                    vec![tin(0, 0, 0), tin(5, 0, 0), tin(0, 0, 0), tin(0, 0, 0)]
                )]),
                classes: Value::Null,
            },
        );
        let text = render(&d, &seen);
        assert!(text.contains(
            "sparewall_cake_sent_bytes_total{network=\"wan\",direction=\"upload\",tin=\"best-effort\"} 2000\n"
        ));
        assert!(text.contains(
            "sparewall_cake_peak_delay_seconds{network=\"wan\",direction=\"upload\",tin=\"best-effort\"} 0.0015\n"
        ));
        assert!(text.contains(
            "sparewall_cake_sent_bytes_total{network=\"wan\",direction=\"upload\",device=\"tv\",tin=\"voice\"} 40\n"
        ));
        assert!(text.contains(
            "sparewall_cake_sent_bytes_total{network=\"wan\",direction=\"download\",tin=\"best-effort\"} 5\n"
        ));
        let tv = "{network=\"wan\",direction=\"upload\",device=\"tv\"}";
        assert!(text.contains(&format!("sparewall_cap_bits_per_second{tv} 5000000\n")));
        assert!(text.contains(&format!("sparewall_cap_sent_bytes_total{tv} 4096\n")));
        // The class's drops and its CAKE's.
        assert!(text.contains(&format!("sparewall_cap_drops_total{tv} 6\n")));
        assert!(text.contains(&format!("sparewall_cap_overlimits_total{tv} 9\n")));
        // Neither the root nor the default class is a device's.
        assert_eq!(text.matches("sparewall_cap_sent_bytes_total{").count(), 1);
        // Each family once, its samples together.
        assert_eq!(
            text.matches("# TYPE sparewall_cake_sent_bytes_total counter")
                .count(),
            1
        );
    }

    /// `tc -s -j` from iproute2 7.0 on a tree as sparewalld builds the
    /// WAN's: the default class and a device's class (`5343:3`, the tv's),
    /// each with CAKE in diffserv4, after pings marked EF through the
    /// device's class, held at its cap, and others through the default.
    #[test]
    fn reads_what_tc_reports() {
        let d = doc();
        assert_eq!(caps::capped(&d)[0].minor, 3);
        let parse = |t: &str| serde_json::from_str::<Value>(t).unwrap();
        let mut seen = BTreeMap::new();
        seen.insert(
            "wan".to_string(),
            Link {
                qdiscs: parse(include_str!("testdata/tc-caps-qdiscs.json")),
                classes: parse(include_str!("testdata/tc-caps-classes.json")),
            },
        );
        let text = render(&d, &seen);
        let tv = "{network=\"wan\",direction=\"upload\",device=\"tv\"}";
        for want in [
            format!("sparewall_cap_bits_per_second{tv} 5000000\n"),
            format!("sparewall_cap_sent_bytes_total{tv} 865200\n"),
            format!("sparewall_cap_sent_packets_total{tv} 600\n"),
            format!("sparewall_cap_overlimits_total{tv} 599\n"),
            format!("sparewall_cap_drops_total{tv} 0\n"),
            "sparewall_cake_sent_bytes_total{network=\"wan\",direction=\"upload\",device=\"tv\",tin=\"voice\"} 865200\n".into(),
            "sparewall_cake_peak_delay_seconds{network=\"wan\",direction=\"upload\",device=\"tv\",tin=\"voice\"} 0.002415\n".into(),
            "sparewall_cake_sent_bytes_total{network=\"wan\",direction=\"upload\",tin=\"best-effort\"} 26200\n".into(),
        ] {
            assert!(text.contains(&want), "no {want} in\n{text}");
        }
        // CAKE's own classes (its flows) aren't caps.
        assert_eq!(text.matches("sparewall_cap_sent_bytes_total{").count(), 1);
        assert_eq!(
            class_bytes(&parse(include_str!("testdata/tc-caps-classes.json")))[&3],
            865200
        );
    }

    #[test]
    fn an_idle_address_adds_no_series() {
        let mut v = sparewall_config::to_value(&doc());
        sparewall_config::merge_patch(
            &mut v,
            &json!({"devices": null, "networks": {"guests": {"device_cap": {"down": "10mbit"}}}}),
        );
        let d: Document = sparewall_config::from_value(v).unwrap();
        let tree = caps::trees(&d);
        assert!(!tree.is_empty(), "the lan has a tree");
        let all = caps::capped(&d);
        let busy = all
            .iter()
            .find(|c| matches!(c.who, Who::Address(_)))
            .unwrap();
        let idle = all
            .iter()
            .filter(|c| matches!(c.who, Who::Address(_)))
            .nth(1)
            .unwrap();
        let id = |m: u16| format!("{:x}:{m:x}", caps::HANDLE);
        let mut seen = BTreeMap::new();
        seen.insert(
            "guests".to_string(),
            Link {
                qdiscs: json!([]),
                classes: json!([
                    {"class": "htb", "handle": id(busy.minor), "ceil": 1_250_000, "stats": {"bytes": 10}},
                    {"class": "htb", "handle": id(idle.minor), "ceil": 1_250_000, "stats": {"bytes": 0}},
                ]),
            },
        );
        let text = render(&d, &seen);
        let Who::Address(a) = busy.who else {
            unreachable!()
        };
        assert!(text.contains(&format!(
            "sparewall_cap_bits_per_second{{network=\"guests\",direction=\"download\",address=\"{a}\"}} 10000000\n"
        )));
        assert_eq!(text.matches("sparewall_cap_bits_per_second{").count(), 1);
    }

    #[test]
    fn a_devices_rate_is_from_its_classes_bytes() {
        let d = doc();
        let tv = caps::capped(&d)[0].minor;
        let mut links: Vec<String> = caps::trees(&d)
            .iter()
            .map(|t| d.network_iface(&t.network).unwrap().to_string())
            .collect();
        links.sort();
        // Known by its MAC only: in every inside network's tree.
        assert_eq!(
            links,
            ["guests", "uplink", "users", "wan"],
            "the tv's trees"
        );
        let t0 = std::time::Instant::now();
        let t = |s: u64| t0 + std::time::Duration::from_secs(s);
        let mut looks = BTreeMap::new();
        let b = |v: u64| BTreeMap::from([(tv, v), (caps::DEFAULT_MINOR, 7)]);
        update(&mut looks, "wan", &b(1_000), t(0));
        update(&mut looks, "users", &b(0), t(0));
        update(&mut looks, "guests", &b(0), t(0));
        update(&mut looks, "uplink", &b(0), t(0));
        // Nothing yet from one look.
        let caps = [Some(20_000_000), Some(5_000_000)];
        assert_eq!(
            caps_of(&d, "tv", &looks, t(1)),
            [caps[0], caps[1], None, None]
        );
        update(&mut looks, "wan", &b(626_000), t(10));
        update(&mut looks, "users", &b(1_250_000), t(10));
        update(&mut looks, "uplink", &b(0), t(10));
        // One inside tree measured, the other not yet: no download rate,
        // not the one tree's as if it were all (review of #483).
        assert_eq!(
            caps_of(&d, "tv", &looks, t(11)),
            [caps[0], caps[1], None, Some(500_000)]
        );
        update(&mut looks, "guests", &b(250_000), t(10));
        // 0.5 Mbit/s up; down over both inside networks, 1 + 0.2 Mbit/s.
        assert_eq!(
            caps_of(&d, "tv", &looks, t(11)),
            [caps[0], caps[1], Some(1_200_000), Some(500_000)]
        );
        // Looks too old to count: the loop stopped looking.
        assert_eq!(
            caps_of(&d, "tv", &looks, t(10) + LOOK_FRESH * 2)[2..],
            [None, None]
        );
        // A rebuilt tree's counter starts again: no rate, not a negative one.
        update(&mut looks, "wan", &b(10), t(20));
        assert_eq!(caps_of(&d, "tv", &looks, t(21))[3], None);
        // A class gone from the link is forgotten.
        update(&mut looks, "wan", &BTreeMap::new(), t(30));
        assert!(!looks.keys().any(|(l, _)| l == "wan"));
        assert_eq!(caps_of(&d, "nobody", &looks, t(31)), [None; 4]);
    }

    #[test]
    fn nothing_to_read_without_shaping() {
        let mut d = doc();
        d.devices.clear();
        d.networks.get_mut("wan").unwrap().cake = None;
        assert!(!shapes(&d));
        assert!(shapes(&doc()));
    }
}
