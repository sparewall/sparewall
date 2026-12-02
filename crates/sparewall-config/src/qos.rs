//! Queue management (#329): rates, and CAKE's framing presets.

use crate::model::{Overhead, OverheadPreset};

/// The ATM or PTM compensation CAKE applies for a link's framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compensation {
    None,
    Atm,
    Ptm,
}

impl Compensation {
    pub fn as_str(self) -> &'static str {
        match self {
            Compensation::None => "none",
            Compensation::Atm => "atm",
            Compensation::Ptm => "ptm",
        }
    }
}

/// What a framing adds to each packet, the smallest a packet counts as,
/// and its compensation, as CAKE's keywords for it set them (tc-cake(8)).
pub fn framing(o: Overhead) -> (i16, Option<u16>, Compensation) {
    match o {
        Overhead::Preset(p) => match p {
            OverheadPreset::Ethernet => (38, Some(84), Compensation::None),
            OverheadPreset::Docsis => (18, Some(64), Compensation::None),
            OverheadPreset::PppoePtm => (30, None, Compensation::Ptm),
            OverheadPreset::BridgedPtm => (22, None, Compensation::Ptm),
            OverheadPreset::PppoeVcmux => (32, None, Compensation::Atm),
            OverheadPreset::PppoaLlc => (14, None, Compensation::Atm),
        },
        Overhead::Bytes(n) => (n, None, Compensation::None),
    }
}

/// The handle networkd gives the uploads' CAKE on the WAN ("SW"), so
/// sparewalld tells it from a root qdisc that isn't Sparewall's and
/// removes only its own once no document asks for it.
pub const UPLOAD_HANDLE: u16 = 0x5357;

/// The IFB downloads are redirected to, for CAKE on their way in.
pub const IFB_IFACE: &str = "swifb";

/// The conntrack mark bits that carry a connection's DSCP (the top six)
/// and that it was set (the flag under them), for priorities: the WAN's
/// ingress copies the DSCP onto each download before CAKE sees it.
pub const DSCP_MARK: u32 = 0xfc00_0000;
pub const DSCP_SET: u32 = 0x0100_0000;

/// A priority's DSCP, as a number and as nft names it: the code point
/// CAKE's diffserv4 puts in that tin (EF voice, AF41 video, CS0 best
/// effort, CS1 bulk).
pub fn dscp(p: crate::model::Priority) -> (u32, &'static str) {
    use crate::model::Priority::*;
    match p {
        Voice => (46, "ef"),
        Video => (34, "af41"),
        BestEffort => (0, "cs0"),
        Bulk => (8, "cs1"),
    }
}

/// The conntrack mark bits a priority sets: its DSCP in the top six, and
/// the flag that says one is set ([`DSCP_SET`]).
pub fn priority_mark(p: crate::model::Priority) -> u32 {
    (dscp(p).0 << 26) | DSCP_SET
}

/// CAKE's arguments for the downloads, after `tc qdisc replace dev
/// swifb root`: the rate, `ingress` (dropped packets count against it, as
/// a shaper behind the bottleneck must), the framing, fairness by inside
/// host behind the NAT, and the tins. `None` without a download rate.
pub fn download_args(cake: &crate::model::Cake) -> Option<Vec<String>> {
    cake_args(cake, rate(cake.download.as_deref()?)?, true)
}

/// CAKE's arguments for the uploads, after `tc qdisc replace dev <wan>
/// root handle 5357:`, as networkd sets them from the same `cake`: for
/// sparewalld to put them back where a tree of caps was (#330). `None`
/// without an upload rate.
pub fn upload_args(cake: &crate::model::Cake) -> Option<Vec<String>> {
    cake_args(cake, rate(cake.upload()?)?, false)
}

/// CAKE's arguments as a class's queue under the WAN's tree of caps
/// (#330): unshaped itself, the class holds it to its rate; with the
/// WAN's framing, fairness and tins.
pub fn cake_leaf_args(cake: &crate::model::Cake) -> Vec<String> {
    let mut a = cake_args(cake, 0, false).unwrap_or_default();
    a.splice(1..3, ["unlimited".to_string()]);
    a
}

fn cake_args(cake: &crate::model::Cake, bits: u64, ingress: bool) -> Option<Vec<String>> {
    use crate::model::{Fairness, OverheadPreset};
    let mut a = vec!["cake".into(), "bandwidth".into(), format!("{bits}bit")];
    if ingress {
        a.push("ingress".into());
    }
    let (bytes, mpu, comp) = framing(
        cake.overhead
            .unwrap_or(Overhead::Preset(OverheadPreset::Ethernet)),
    );
    a.extend(["overhead".into(), bytes.to_string()]);
    if let Some(m) = mpu {
        a.extend(["mpu".into(), m.to_string()]);
    }
    a.push(
        match comp {
            Compensation::None => "noatm",
            Compensation::Atm => "atm",
            Compensation::Ptm => "ptm",
        }
        .into(),
    );
    match cake.fairness.unwrap_or_default() {
        Fairness::Flows => a.push("flows".into()),
        // By the inside host behind the NAT, found through conntrack: the
        // destination of a download, the source of an upload.
        Fairness::Hosts => a.extend([
            if ingress {
                "dual-dsthost"
            } else {
                "dual-srchost"
            }
            .into(),
            "nat".into(),
        ]),
    }
    a.push(
        serde_json::to_value(cake.diffserv.unwrap_or_default())
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "besteffort".into()),
    );
    Some(a)
}

/// The bytes a framing may add: networkd's range for `OverheadBytes=`.
pub const OVERHEAD_BYTES: std::ops::RangeInclusive<i16> = -64..=256;

/// A rate in bits per second: a whole number with an optional unit, `k`,
/// `m` or `g` (units of 1000), with or without `bit`, in any case:
/// `40mbit`, `900M`, `1gbit`, `64000`.
pub fn rate(s: &str) -> Option<u64> {
    let lower = s.trim().to_ascii_lowercase();
    let body = lower.strip_suffix("bit").unwrap_or(&lower);
    let (digits, mult) = match body.chars().last()? {
        'k' => (&body[..body.len() - 1], 1_000),
        'm' => (&body[..body.len() - 1], 1_000_000),
        'g' => (&body[..body.len() - 1], 1_000_000_000),
        _ => (body, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u64>()
        .ok()?
        .checked_mul(mult)
        .filter(|&r| r > 0)
}

/// A rate as networkd takes it: `40M`, `1G`, `64K`, or bits.
pub fn networkd_rate(bits: u64) -> String {
    match bits {
        b if b % 1_000_000_000 == 0 => format!("{}G", b / 1_000_000_000),
        b if b % 1_000_000 == 0 => format!("{}M", b / 1_000_000),
        b if b % 1_000 == 0 => format!("{}K", b / 1_000),
        b => b.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priorities_fill_the_top_byte_only() {
        use crate::model::Priority::*;
        assert_eq!(priority_mark(Voice), 0xb900_0000);
        assert_eq!(priority_mark(Video), 0x8900_0000);
        assert_eq!(priority_mark(BestEffort), 0x0100_0000);
        assert_eq!(priority_mark(Bulk), 0x2100_0000);
        for p in [Voice, Video, BestEffort, Bulk] {
            // Clear of the schedules' bits (#331) and the low byte.
            assert_eq!(priority_mark(p) & 0x00ff_ffff, 0);
            assert_eq!(priority_mark(p) & !(DSCP_MARK | DSCP_SET), 0);
        }
    }

    #[test]
    fn download_args_say_what_networkd_says_for_uploads() {
        let cake: crate::model::Cake = serde_json::from_value(serde_json::json!({
            "download": "400mbit", "overhead": "docsis", "fairness": "hosts", "diffserv": "diffserv4"
        }))
        .unwrap();
        assert_eq!(
            download_args(&cake).unwrap().join(" "),
            "cake bandwidth 400000000bit ingress overhead 18 mpu 64 noatm dual-dsthost nat diffserv4"
        );
        let cake: crate::model::Cake = serde_json::from_value(
            serde_json::json!({"download": "20mbit", "overhead": "pppoe-vcmux"}),
        )
        .unwrap();
        assert_eq!(
            download_args(&cake).unwrap().join(" "),
            "cake bandwidth 20000000bit ingress overhead 32 atm flows besteffort"
        );
        let up: crate::model::Cake =
            serde_json::from_value(serde_json::json!({"upload": "20mbit"})).unwrap();
        assert_eq!(download_args(&up), None);
    }

    #[test]
    fn rates_read_as_tc_writes_them() {
        assert_eq!(rate("40mbit"), Some(40_000_000));
        assert_eq!(rate("900M"), Some(900_000_000));
        assert_eq!(rate("1gbit"), Some(1_000_000_000));
        assert_eq!(rate("1Gbit"), Some(1_000_000_000));
        assert_eq!(rate("500kbit"), Some(500_000));
        assert_eq!(rate("64000"), Some(64_000));
        assert_eq!(rate("64000bit"), Some(64_000));
        for bad in [
            "", "mbit", "0mbit", "1.5gbit", "-1M", "40 mbit", "40mb", "x",
        ] {
            assert_eq!(rate(bad), None, "{bad}");
        }
        assert_eq!(networkd_rate(40_000_000), "40M");
        assert_eq!(networkd_rate(1_000_000_000), "1G");
        assert_eq!(networkd_rate(1_500_000), "1500K");
        assert_eq!(networkd_rate(1_234), "1234");
    }
}
