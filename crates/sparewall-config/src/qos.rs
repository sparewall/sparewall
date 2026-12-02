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
