//! The service providers each role can use (design: "Service providers"),
//! what each can do, and the state it keeps. Validation, the renderers and
//! the coordinator all go by this table, so a provider is either described
//! here or refused; none is accepted and then silently left out.

use crate::model::Document;

/// A role a provider fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Dhcp,
    Dns,
    LogForwarding,
    AcmeDns,
    /// Dynamic DNS (#316): sparewalld speaks each protocol itself. One
    /// run by a tool in a container (inadyn) would be another entry.
    DynamicDns,
}

impl Role {
    /// The document path that chooses the provider.
    pub fn path(self) -> &'static str {
        match self {
            Role::Dhcp => "dhcp.provider",
            Role::Dns => "dns.provider",
            Role::LogForwarding => "logging.remote.provider",
            Role::AcmeDns => "acme.dns.provider",
            Role::DynamicDns => "dns.dynamic.provider",
        }
    }
}

/// State a provider keeps that a switch would lose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// What it is, for messages: "Kea's lease database".
    pub what: &'static str,
    /// Where it lives on the node, if the coordinator reads it (backups).
    pub path: Option<&'static str>,
    /// Providers that can import it; switching to any other loses it.
    pub moves_to: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    pub role: Role,
    pub name: &'static str,
    /// The provider used when the document names none.
    pub default: bool,
    pub state: Option<State>,
}

/// Kea's lease file in its named volume.
pub const KEA_LEASES: &str =
    "/var/lib/containers/storage/volumes/sparewall-kea-leases/_data/kea-leases4.csv";

pub const PROVIDERS: &[Provider] = &[
    Provider {
        role: Role::Dhcp,
        name: "kea",
        default: true,
        state: Some(State {
            what: "Kea's lease database",
            path: Some(KEA_LEASES),
            moves_to: &["kea"],
        }),
    },
    Provider {
        role: Role::Dns,
        name: "unbound",
        default: true,
        state: None,
    },
    Provider {
        role: Role::LogForwarding,
        name: "journal-upload",
        default: true,
        state: None,
    },
    Provider {
        role: Role::LogForwarding,
        name: "syslog",
        default: false,
        state: None,
    },
    Provider {
        role: Role::AcmeDns,
        name: "rfc2136",
        default: true,
        state: None,
    },
    Provider {
        role: Role::DynamicDns,
        name: "dyndns2",
        default: false,
        state: None,
    },
    Provider {
        role: Role::DynamicDns,
        name: "cloudflare",
        default: false,
        state: None,
    },
    Provider {
        role: Role::DynamicDns,
        name: "duckdns",
        default: false,
        state: None,
    },
];

/// A provider of `role` by name.
pub fn find(role: Role, name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.role == role && p.name == name)
}

/// Whether an earlier release's document could name this provider, though
/// none ever had it: builds before 0.1.0 took `networkd` for DHCP, and
/// served none (#10, #570). Activating it is refused like any unknown
/// provider, but a node still reads, and runs, a generation that has it.
pub fn once_accepted(role: Role, name: &str) -> bool {
    role == Role::Dhcp && name == "networkd"
}

/// The names of `role`'s providers, for messages.
pub fn names(role: Role) -> Vec<&'static str> {
    let of_role = PROVIDERS.iter().filter(|p| p.role == role);
    of_role.map(|p| p.name).collect()
}

/// The provider a role uses when the document names none.
pub fn chosen_default(role: Role) -> &'static str {
    PROVIDERS
        .iter()
        .find(|p| p.role == role && p.default)
        .map_or("", |p| p.name)
}

/// The provider a document chooses for a role it uses (`None` when the
/// role is not used, or for ACME and dynamic DNS, which choose one per
/// certificate or name).
pub fn chosen(doc: &Document, role: Role) -> Option<&str> {
    let named = match role {
        Role::Dhcp => doc.dhcp.as_ref()?.provider.as_deref(),
        Role::Dns => doc.dns.as_ref()?.provider.as_deref(),
        Role::LogForwarding => doc.logging.as_ref()?.remote.as_ref()?.provider.as_deref(),
        Role::AcmeDns | Role::DynamicDns => return None,
    };
    Some(named.unwrap_or_else(|| chosen_default(role)))
}

/// Warnings for state a change of provider loses: one per role whose
/// provider changes away from one keeping state the new one cannot
/// import.
pub fn switch_warnings(old: &Document, new: &Document) -> Vec<String> {
    let mut out = Vec::new();
    for role in [Role::Dhcp, Role::Dns, Role::LogForwarding] {
        let (Some(from), Some(to)) = (chosen(old, role), chosen(new, role)) else {
            continue;
        };
        if from == to {
            continue;
        }
        if let Some(s) = find(role, from).and_then(|p| p.state)
            && !s.moves_to.contains(&to)
        {
            out.push(format!(
                "{}: switching from {from} to {to} does not carry over {}; it starts empty",
                role.path(),
                s.what
            ));
        }
    }
    out
}

/// Whether a certificate's job may set the environment variable `name`:
/// a DNS provider's own, or one of lego's that says how to reach the CA
/// and the DNS. lego reads the rest of its command line from `LEGO_*`
/// variables too, commands to run included, and the `exec` provider's
/// name a program.
pub fn lego_env_ok(name: &str) -> bool {
    const ALLOWED: &[&str] = &[
        "LEGO_CA_CERTIFICATES",
        "LEGO_CA_SERVER_NAME",
        "LEGO_CA_SYSTEM_CERT_POOL",
        "LEGO_CERT_TIMEOUT",
        "LEGO_DISABLE_CNAME_SUPPORT",
        "LEGO_EAB",
        "LEGO_EAB_HMAC",
        "LEGO_EAB_KID",
        "LEGO_HTTP_TIMEOUT",
        "LEGO_IPV4_ONLY",
        "LEGO_IPV6_ONLY",
        "LEGO_OVERALL_REQUEST_LIMIT",
        "LEGO_PREFERRED_CHAIN",
        "LEGO_PROFILE",
    ];
    if name.starts_with("LEGO_") {
        return name.starts_with("LEGO_DNS_") || ALLOWED.contains(&name);
    }
    !name.starts_with("EXEC_")
}

/// lego's provider that runs a program, which no node has a use for.
pub const LEGO_EXEC: &str = "exec";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_default_per_role() {
        // Dynamic DNS has none: each entry names its provider.
        for role in [Role::Dhcp, Role::Dns, Role::LogForwarding, Role::AcmeDns] {
            let defaults: Vec<_> = PROVIDERS
                .iter()
                .filter(|p| p.role == role && p.default)
                .collect();
            assert_eq!(defaults.len(), 1, "{role:?}");
        }
    }
}
