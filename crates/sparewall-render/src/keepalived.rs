//! keepalived for a pair (design: "keepalived").
//!
//! Every gateway address is a VRRPv3 instance in one sync group, so they
//! move together. All instances start as BACKUP with `nopreempt`, so the
//! pair does not bounce when the preferred node returns (unless
//! `cluster.vrrp.preempt_delay_s` asks for automatic failback); `sparewall
//! failover` moves them on request, through the `sparewall_yield` track
//! script. The health check
//! uses weight 0: a *failed* coordinator health puts the instances in
//! FAULT (with `nopreempt`, lowering priority would not move them), and
//! `fall`/`rise` give a hold-down so a briefly failing check cannot flap.

use std::fmt::Write;

use sparewall_config::model::{Document, Ipv6Mode};

use crate::{CheckSpec, Rendered, Service, Subsystem};

pub const UNIT: &str = "keepalived.service";
pub const CONF: &str = "keepalived.conf";
/// keepalived's runtime directory (labelled for it); the file is installed here.
pub const DIR: &str = "/run/keepalived";
/// Where keepalived reports state changes to the coordinator.
/// Where the notify script reports state changes to the coordinator.
pub const FIFO: &str = "/run/sparewall/keepalived.fifo";
/// keepalived's notify script (unconfined under SELinux by its location;
/// keepalived itself may neither create nor open the coordinator's FIFO).
pub const NOTIFY_SCRIPT: &str = "/usr/libexec/keepalived/sparewall-notify";
/// The track script (unconfined under SELinux by its location).
pub const HEALTH_SCRIPT: &str = "/usr/libexec/keepalived/sparewall-health";
/// A track script that always fails, for `cluster.hold`: every instance
/// stays in FAULT and claims no address.
pub const HELD_SCRIPT: &str = "/usr/libexec/keepalived/sparewall-held";
/// A track script that fails while [`YIELD_FILE`] asks this node to hand
/// over the gateway addresses (`sparewall failover`).
pub const YIELD_SCRIPT: &str = "/usr/libexec/keepalived/sparewall-yield";
/// Present while the coordinator makes this node yield; ignored once
/// older than [`YIELD_MAX_S`], so a coordinator that dies mid-failover
/// cannot leave the node in FAULT.
pub const YIELD_FILE: &str = "/run/sparewall/failover-yield";
pub const YIELD_MAX_S: u64 = 120;
/// How long the scripts that only look for a file may take. A single
/// failure moves the gateway addresses, and keepalived counts a script
/// that is too slow as failed, after one interval unless told otherwise:
/// on a node busy with a download, starting it can take that long (#613).
/// One that does find its file fails at once.
const ASK_TIMEOUT_S: u64 = 10;
pub const SYNC_GROUP: &str = "SPAREWALL";
pub const DEFAULT_PRIORITY: [u8; 2] = [150, 100];

pub fn instance_name(network: &str) -> String {
    format!("VI_{network}")
}

/// A node's VRRP priority: `cluster.vrrp.priority`, else the default for
/// its place in `cluster.nodes`.
pub fn priority(doc: &Document, node: &str) -> u8 {
    let idx = doc
        .cluster
        .nodes
        .iter()
        .position(|n| n == node)
        .unwrap_or(0);
    doc.cluster
        .vrrp
        .as_ref()
        .and_then(|v| v.priority.get(node).copied())
        .unwrap_or(DEFAULT_PRIORITY[idx.min(1)])
}

/// The node the operator sized for the job: the higher priority (the
/// first listed, on a tie).
pub fn preferred(doc: &Document) -> Option<&str> {
    let mut best: Option<&str> = None;
    for n in &doc.cluster.nodes {
        if best.is_none_or(|b| priority(doc, n) > priority(doc, b)) {
            best = Some(n);
        }
    }
    best
}

pub(crate) fn render(doc: &Document, node: &str, out: &mut Rendered) {
    if !doc.is_pair() {
        return;
    }
    let peer = doc.peer_of(node).expect("pair");
    let vrrp = doc.cluster.vrrp.as_ref();
    let priority = priority(doc, node);
    let preempt = match vrrp.and_then(|v| v.preempt_delay_s) {
        Some(d) => format!("preempt_delay {d}"),
        None => "nopreempt".into(),
    };
    let advert = f64::from(vrrp.and_then(|v| v.advert_interval_cs).unwrap_or(100)) / 100.0;
    let unicast = vrrp.and_then(|v| v.unicast).unwrap_or(false);
    let vmac = vrrp.and_then(|v| v.use_vmac).unwrap_or(false);

    let mut s = String::from(crate::HEADER);
    writeln!(
        s,
        "global_defs {{\n    router_id {node}\n    vrrp_version 3\n    enable_script_security\n    \
         script_user root\n    vrrp_garp_master_refresh 60\n}}\n"
    )
    .unwrap();
    writeln!(
        s,
        "vrrp_script sparewall_health {{\n    script \"{HEALTH_SCRIPT}\"\n    \
         interval 2\n    timeout 5\n    fall 3\n    rise 2\n}}\n"
    )
    .unwrap();
    writeln!(
        s,
        "vrrp_script sparewall_yield {{\n    script \"{YIELD_SCRIPT}\"\n    \
         interval 1\n    timeout {ASK_TIMEOUT_S}\n    fall 1\n    rise 1\n}}\n"
    )
    .unwrap();
    let hold = doc.cluster.hold;
    if hold {
        writeln!(
            s,
            "vrrp_script sparewall_held {{\n    script \"{HELD_SCRIPT}\"\n    \
             interval 2\n    timeout {ASK_TIMEOUT_S}\n    fall 1\n    rise 1\n}}\n"
        )
        .unwrap();
    }
    let instances: Vec<(&String, &sparewall_config::model::Network)> = doc
        .networks
        .iter()
        .filter(|(_, n)| n.vip.is_some() && n.vrid.is_some())
        .collect();
    if instances.is_empty() {
        return;
    }
    // keepalived rejects a sync group of one.
    if instances.len() > 1 {
        writeln!(s, "vrrp_sync_group {SYNC_GROUP} {{\n    group {{").unwrap();
        for (name, _) in &instances {
            writeln!(s, "        {}", instance_name(name)).unwrap();
        }
        writeln!(s, "    }}\n    notify \"{NOTIFY_SCRIPT}\"\n}}\n").unwrap();
    }
    for (name, net) in &instances {
        let iface = doc.network_iface(name).expect("exists");
        // Where the gateway addresses go: on a WAN with private node
        // addresses, the macvlan with the virtual MAC (#176). The
        // adverts stay on the network's own link, from the private
        // address.
        let public = doc.public_iface(name).expect("exists");
        let port = &net.port;
        writeln!(s, "vrrp_instance {} {{", instance_name(name)).unwrap();
        writeln!(s, "    state BACKUP\n    {preempt}\n    interface {iface}").unwrap();
        writeln!(s, "    virtual_router_id {}", net.vrid.expect("filtered")).unwrap();
        writeln!(s, "    priority {priority}\n    advert_int {advert}").unwrap();
        s.push_str("    garp_master_delay 1\n");
        if vmac {
            s.push_str("    use_vmac\n    vmac_xmit_base\n");
        }
        if unicast
            && let (Some(own), Some(other)) = (net.addresses.get(node), net.addresses.get(peer))
        {
            writeln!(
                s,
                "    unicast_src_ip {}\n    unicast_peer {{\n        {}\n    }}",
                own.0.addr(),
                other.0.addr()
            )
            .unwrap();
        }
        // keepalived tracks the instance's own interface already; add the
        // port a VLAN rides on.
        // A static block's macvlan is up on both nodes: losing it is a
        // fault. A leased WAN's is down on the backup by design and must
        // never be tracked (it has no gateway address, so no instance,
        // but say so here rather than lean on validation).
        let static_block = doc.split_wan(name).is_some();
        let tracked: Vec<&str> = [Some(port.as_str()), static_block.then_some(public)]
            .into_iter()
            .flatten()
            .filter(|l| *l != iface)
            .collect();
        if !tracked.is_empty() {
            s.push_str("    track_interface {\n");
            for l in tracked {
                writeln!(s, "        {l}").unwrap();
            }
            s.push_str("    }\n");
        }
        s.push_str("    track_script {\n        sparewall_health\n        sparewall_yield\n");
        if hold {
            s.push_str("        sparewall_held\n");
        }
        s.push_str("    }\n");
        writeln!(s, "    notify \"{NOTIFY_SCRIPT}\"").unwrap();
        // An instance a reload removes reports DELETED, not FAULT (the
        // default), which would read as this node's role.
        s.push_str("    notify_deleted\n");
        // Extra gateway addresses ride in the same instance, so they move
        // in the same step.
        s.push_str("    virtual_ipaddress {\n");
        for a in net.vip.iter().chain(&net.extra_vips) {
            writeln!(s, "        {a} dev {public}").unwrap();
        }
        s.push_str("    }\n");
        // A static block's IPv6 address (#215) moves in the same step, on
        // the same link. It is excluded from the adverts, which carry one
        // family. So does a link-local address: the kernel solicits a
        // forwarded packet's next hop from one, and the link has none
        // otherwise (the backup's must join no group, see sysctl.rs).
        let block_v6 = net
            .ipv6
            .as_ref()
            .filter(|v| v.mode == Ipv6Mode::Static && net.vmac && doc.split_wan(name).is_some());
        if let Some((vip, p)) = block_v6.and_then(|v| Some((v.vip?, v.prefix?))) {
            let ll = vmac_link_local(net.vrid.expect("filtered"));
            writeln!(
                s,
                "    virtual_ipaddress_excluded {{\n        {vip}/{} dev {public}\n        {ll}/64 dev {public}\n    }}",
                p.0.prefix_len()
            )
            .unwrap();
        }
        // A WAN with private node addresses: the public default route
        // moves with the public addresses (#54). With site-to-site peers,
        // WireGuard's own packets route from the gateway address (#148).
        let mut routes = Vec::new();
        if doc.split_wan(name).is_some()
            && let Some(gw) = net.gateway.as_ref().and_then(|g| g.of(node))
        {
            routes.push(format!(
                "0.0.0.0/0 via {gw} dev {public} metric {} onlink",
                crate::networkd::WAN_METRIC
            ));
        }
        if let Some(gw) = block_v6.and_then(|v| v.gateway) {
            routes.push(format!(
                "::/0 via {gw} dev {public} metric {}",
                crate::networkd::WAN_METRIC
            ));
        }
        if doc.site_source_wans().contains(&name.as_str())
            && let (Some(vip), Some(gw)) = (net.vip, net.gateway.as_ref().and_then(|g| g.of(node)))
        {
            let t = sparewall_config::topology::VPN_TABLE;
            let a = vip.0.addr();
            routes.push(format!("{} dev {public} src {a} table {t}", vip.0.trunc()));
            routes.push(format!(
                "0.0.0.0/0 via {gw} dev {public} src {a} table {t} onlink"
            ));
        }
        if !routes.is_empty() {
            s.push_str("    virtual_routes {\n");
            for r in routes {
                writeln!(s, "        {r}").unwrap();
            }
            s.push_str("    }\n");
        }
        s.push_str("}\n\n");
    }
    let mut links: Vec<String> = Vec::new();
    for (name, net) in &instances {
        links.push(doc.network_iface(name).expect("exists").to_string());
        links.push(doc.public_iface(name).expect("exists").to_string());
        links.push(net.port.clone());
    }
    links.sort();
    links.dedup();
    out.add(Subsystem::Keepalived, CONF, s);
    out.meta.services.insert(
        "vrrp".into(),
        Service {
            provider: "keepalived".into(),
            unit: UNIT.into(),
            subsystem: Subsystem::Keepalived,
            reload: true,
            restart_key: None,
            management: false,
            // keepalived insists the interfaces exist; check in a private
            // network namespace holding dummy links of the same names.
            check: Some(check_spec(&links)),
        },
    );
}

/// The modified EUI-64 link-local address of a VRRP ID's virtual MAC
/// (`00:00:5e:00:01:<vrid>`): a pair's WAN's on its master (#215).
pub fn vmac_link_local(vrid: u8) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::new(
        0xfe80,
        0,
        0,
        0,
        0x0200,
        0x5eff,
        0xfe00,
        0x0100 | u16::from(vrid),
    )
}

/// keepalived's config test, on the host, in a private network namespace
/// holding dummy links named `links` (it insists the interfaces exist).
/// `sparewall-run@` accepts this check, for links it can rebuild it from,
/// and no other for keepalived (#279).
pub fn check_spec(links: &[String]) -> CheckSpec {
    CheckSpec {
        container: None,
        mount: DIR.into(),
        command: vec![
            "unshare".into(),
            "--net".into(),
            "sh".into(),
            "-ec".into(),
            format!(
                "{CHECK_LINKS_START}{}{CHECK_LINKS_END}ip link add \"$i\" type dummy; ip link set \"$i\" multicast on up; done; \
                 exec keepalived --config-test --use-file {DIR}/{CONF}",
                links.join(" ")
            ),
        ],
        overrides: Default::default(),
    }
}

/// What precedes and follows the links in the check's script.
pub const CHECK_LINKS_START: &str = "for i in ";
pub const CHECK_LINKS_END: &str = "; do ";
