//! Devices (#365): their sets' names, and what a device's MACs and fixed
//! addresses are, from its own fields and its DHCP reservation.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::model::{Device, Document};

/// How many addresses a device's sets learn, IPv4 and IPv6. Its fixed
/// addresses come on top.
pub const LEARN_V4: usize = 16;
pub const LEARN_V6: usize = 64;
/// How long a learned address stays after the device last sent from it.
pub const TIMEOUT: &str = "1h";
/// The most fixed addresses of a family a device may have.
pub const MAX_FIXED: usize = 64;

/// A device name: part of its sets' names, with `-` as `_` (so `_` itself
/// isn't taken, or two names could share a set).
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A device's sets, IPv4 and IPv6, and its learning chain.
pub fn set_names(device: &str) -> (String, String) {
    let base = device.replace('-', "_");
    (format!("dev_{base}_4"), format!("dev_{base}_6"))
}

pub fn chain_name(device: &str) -> String {
    format!("dev_{}", device.replace('-', "_"))
}

/// A device's MACs, lower case: its own, and its reservation's.
pub fn macs(doc: &Document, d: &Device) -> BTreeSet<String> {
    let mut m: BTreeSet<String> = d.mac.iter().map(|m| m.to_ascii_lowercase()).collect();
    if let Some(r) = reservation(doc, d) {
        m.insert(r.mac.to_ascii_lowercase());
    }
    m
}

/// A device's fixed addresses by family: its own, and its reservation's.
pub fn fixed(doc: &Document, d: &Device) -> (Vec<String>, Vec<String>) {
    let mut all: BTreeSet<IpAddr> = d.addresses.iter().filter_map(|a| a.parse().ok()).collect();
    if let Some(r) = reservation(doc, d) {
        all.insert(IpAddr::V4(r.address));
    }
    let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = all.into_iter().partition(IpAddr::is_ipv4);
    (
        v4.iter().map(ToString::to_string).collect(),
        v6.iter().map(ToString::to_string).collect(),
    )
}

/// The reservation a device names, if it exists.
pub fn reservation<'a>(doc: &'a Document, d: &Device) -> Option<&'a crate::model::Reservation> {
    let (net, name) = d.reservation.as_deref()?.split_once('/')?;
    doc.dhcp.as_ref()?.networks.get(net)?.reservations.get(name)
}
