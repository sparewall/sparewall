//! Health levels and checks (design: "Health endpoints").

use serde::{Deserialize, Serialize};

/// `ok` and `degraded` mean the node can carry traffic; only `failed`
/// lowers VRRP priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Degraded,
    Failed,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Degraded => "degraded",
            Level::Failed => "failed",
        }
    }

    /// The HTTP status for `/readyz`.
    pub fn http_status(self) -> u16 {
        match self {
            Level::Ok | Level::Degraded => 200,
            Level::Failed => 503,
        }
    }
}

/// Checks whose `degraded` doesn't make a node unfit to hold the gateway
/// addresses, or to be upgraded (#452): an outside service's answer
/// (blocklists, DNS filters, certificates, dynamic DNS, backups, the NTS
/// probe), the host's crypto policy (#499: the peer's is likely the
/// same), a device set filled by its own device, a management-only unit
/// (`services` is degraded only for those; a data-plane one fails), a
/// condition only an upgrade clears (SELinux) or only a rebuild does
/// (`verified-boot`: a disk that can't hold fs-verity), or the peer's
/// fault seen from here (`reach`: the peer doesn't answer). `dns-tls` gates: a node
/// whose resolver can't answer is no target. Every other check, and any
/// new one, gates.
pub const ADVISORY: &[&str] = &[
    "backup",
    "backup-retention",
    "blocklists",
    "crypto-policy",
    "ddns",
    "devices",
    "dns-filters",
    "log-forwarding",
    "ntp-nts",
    "reach",
    "schedules",
    "seed",
    "selinux",
    "services",
    "shaping",
    "tls",
    "upgrade",
    "verified-boot",
];

/// The check a node has only while its Kea waits for the clock at boot
/// (#542). It gates.
pub const CLOCK_CHECK: &str = "clock";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub level: Level,
    pub message: String,
}

impl Check {
    pub fn new(name: &str, level: Level, message: impl Into<String>) -> Self {
        Check {
            name: name.to_string(),
            level,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub level: Level,
    pub checks: Vec<Check>,
}

impl Health {
    /// The level the gates go by (#452): failover's default and the
    /// scheduled upgrade's. A degraded check that says nothing about
    /// holding the gateway addresses or being upgraded ([`ADVISORY`]) is
    /// left out; a failed one never is.
    pub fn gate_level(&self) -> Level {
        self.checks
            .iter()
            .map(|c| match c.level {
                Level::Degraded if ADVISORY.contains(&c.name.as_str()) => Level::Ok,
                l => l,
            })
            .max()
            .unwrap_or(Level::Ok)
    }

    /// The level a node states to its peer: none while its Kea waits for
    /// the clock. The peer's rolling upgrade hands over to a degraded
    /// node, but not to one that states nothing, in 0.13.0 too: with
    /// "degraded", its Kea would stop before this one's starts.
    pub fn stated_level(&self) -> Option<Level> {
        self.check(CLOCK_CHECK).is_none().then_some(self.level)
    }

    pub fn from_checks(checks: Vec<Check>) -> Self {
        let level = checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok);
        Health { level, checks }
    }

    pub fn check(&self, name: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.name == name)
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    /// Checks that hold a node back on purpose while degraded: they bear on
    /// carrying traffic, or on the pair's or the configuration's state.
    const GATING: &[&str] = &[
        "applied",
        "bonds",
        "clock",
        "confirm",
        "dhcp",
        "dns-listen",
        "dns-tls",
        "generation",
        "held",
        "ipv6",
        "links",
        "nft",
        "pair",
        "peer-generation",
        "replication",
        "resolved",
        "sync-pq",
        "tunnels",
        "vpn",
        "vrrp",
    ];

    /// The names given to `Check::new` in the crates' sources, up to each
    /// file's test module: a literal, or a `CHECK` constant of the same file (or the one
    /// in this file).
    fn names_in_the_sources() -> std::collections::BTreeSet<String> {
        fn sources(dir: &std::path::Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    sources(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    out.push(text.split("#[cfg(test)]\nmod ").next().unwrap().to_string());
                }
            }
        }
        let mut files = Vec::new();
        for c in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).unwrap() {
            let src = c.unwrap().path().join("src");
            if src.is_dir() {
                sources(&src, &mut files);
            }
        }
        let literal = |s: &str| Some(s.strip_prefix('"')?.split_once('"')?.0.to_string());
        let mut names = std::collections::BTreeSet::new();
        for text in &files {
            for call in text.split("Check::new(").skip(1) {
                let arg = call.split(',').next().unwrap().trim();
                let name = if arg == "CLOCK_CHECK" {
                    Some(CLOCK_CHECK.to_string())
                } else {
                    literal(arg).or_else(|| {
                        let def = format!("const {arg}: &str = ");
                        literal(text.split_once(&def)?.1)
                    })
                };
                names.insert(name.unwrap_or_else(|| panic!("which check is {arg:?}?")));
            }
        }
        names
    }

    /// #593: a new check is put in one list or the other, on purpose: in
    /// neither, it would hold back failover and scheduled upgrades unseen.
    #[test]
    fn every_check_is_advisory_or_gates_on_purpose() {
        let names = names_in_the_sources();
        assert!(
            names.len() > 25 && names.contains("backup-retention"),
            "{names:?}"
        );
        for n in &names {
            let n = n.as_str();
            assert!(
                ADVISORY.contains(&n) != GATING.contains(&n),
                "{n}: put it in ADVISORY if a node with it degraded can still take the \
                 gateway addresses and be upgraded, or else in GATING (and in \
                 docs/operations.md, \"Scheduled upgrades\")"
            );
        }
    }

    /// #452: the gates' level leaves out degraded advisory checks only.
    #[test]
    fn the_gate_level_leaves_out_advisory_degradations() {
        let h = |checks: Vec<Check>| Health::from_checks(checks).gate_level();
        let c = |n: &str, l| Check::new(n, l, "");
        assert_eq!(h(vec![]), Level::Ok);
        assert_eq!(
            h(vec![
                c("blocklists", Level::Degraded),
                c("selinux", Level::Degraded)
            ]),
            Level::Ok
        );
        assert_eq!(h(vec![c("links", Level::Degraded)]), Level::Degraded);
        // A backup's clean-up, like the backup itself (#593).
        assert_eq!(h(vec![c("backup-retention", Level::Degraded)]), Level::Ok);
        assert_eq!(h(vec![c("backup-retention", Level::Failed)]), Level::Failed);
        assert_eq!(
            h(vec![c("tls", Level::Failed)]),
            Level::Failed,
            "failed always gates"
        );
        assert_eq!(
            h(vec![c("something-new", Level::Degraded)]),
            Level::Degraded
        );
    }
}
