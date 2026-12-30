//! The names the resolver answers itself (#563): DHCP reservations, and
//! `dns.records` with its aliases.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::model::{DnsRecord, Document};

/// One address of one local name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LocalName {
    /// The full name, with no dot at the end.
    pub name: String,
    pub address: IpAddr,
    /// Whether the address gets a reverse record with this name. An
    /// alias's doesn't: its target has it.
    pub reverse: bool,
}

/// A name in full: one with no dot in it is in `dns.domain`, if there is
/// one.
pub(crate) fn full(name: &str, domain: Option<&str>) -> String {
    let n = name.trim_end_matches('.');
    match domain {
        Some(d) if !n.contains('.') => format!("{n}.{}", d.trim_end_matches('.')),
        _ => n.to_string(),
    }
}

/// The reservations' names and addresses. They resolve only with a
/// `dns.domain`.
pub(crate) fn reservations(doc: &Document) -> impl Iterator<Item = (&str, IpAddr)> {
    doc.dhcp
        .iter()
        .flat_map(|x| x.networks.values())
        .flat_map(|n| &n.reservations)
        .map(|(name, r)| (r.hostname.as_deref().unwrap_or(name), r.address.into()))
}

/// Every local name with its addresses, an alias with its target's.
pub fn local_names(doc: &Document) -> Vec<LocalName> {
    let Some(dns) = &doc.dns else {
        return Vec::new();
    };
    let domain = dns.domain.as_deref();
    let mut out = BTreeSet::new();
    if domain.is_some() {
        out.extend(reservations(doc).map(|(n, address)| LocalName {
            name: full(n, domain),
            address,
            reverse: true,
        }));
    }
    for (n, r) in &dns.records {
        out.extend(r.addresses().iter().map(|a| LocalName {
            name: full(n, domain),
            address: *a,
            reverse: true,
        }));
    }
    // Names are the same in any case.
    let mut targets: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    for l in &out {
        targets
            .entry(l.name.to_ascii_lowercase())
            .or_default()
            .push(l.address);
    }
    for (n, r) in &dns.records {
        let DnsRecord::Alias(a) = r else { continue };
        let target = full(&a.alias, domain).to_ascii_lowercase();
        out.extend(
            targets
                .get(&target)
                .into_iter()
                .flatten()
                .map(|address| LocalName {
                    name: full(n, domain),
                    address: *address,
                    reverse: false,
                }),
        );
    }
    out.into_iter().collect()
}
