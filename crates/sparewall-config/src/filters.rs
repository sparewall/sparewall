//! DNS filters (#74): the names a blocklist holds, read from the formats
//! lists are published in, and the set a view blocks.
//!
//! A blocked name takes its subdomains with it (Unbound's
//! `always_nxdomain` zone), and an allowed one keeps them: so a list is
//! kept as the shortest names that cover it, less every allowed name and
//! what lies under one.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::Document;

/// The most names one view blocks. Past it the rest are left out, and
/// health says so: Unbound keeps every one in memory.
pub const MAX_NAMES: usize = 1_000_000;

/// The most names all views block together: Unbound takes about 400 MiB
/// for a million, and a node may have 2 GiB in all.
pub const MAX_NAMES_IN_ALL: usize = 2_000_000;

/// The most different names read for one view, and the most bytes of them,
/// before those that others cover are left out. It is what keeps a list
/// of very many names from taking a node's memory (#685).
pub const MAX_READ: usize = 2_000_000;
pub const MAX_READ_BYTES: usize = 64 * 1024 * 1024;

/// The most a list may take to download.
pub const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Whether `s` is a domain name a zone may be made of: dot-separated
/// labels of letters, digits, `-` and `_`, none empty or longer than 63,
/// at most 253 in all, and at least two labels (a bare `com` would block
/// a whole top-level domain).
pub fn is_name(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A name as it is compared: lower case, without a final dot.
pub fn normalize(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Different names, up to a limit that holds while they are read.
#[derive(Debug)]
pub struct Names {
    names: BTreeSet<String>,
    bytes: usize,
    max: usize,
    max_bytes: usize,
    /// How often a name was left out past the limit.
    pub left_out: usize,
}

impl Names {
    pub fn new(max: usize, max_bytes: usize) -> Names {
        Names {
            names: BTreeSet::new(),
            bytes: 0,
            max,
            max_bytes,
            left_out: 0,
        }
    }

    /// For the names of one view.
    pub fn of_view() -> Names {
        Names::new(MAX_READ, MAX_READ_BYTES)
    }

    /// For the names of one list: a little more than a view takes, so that
    /// a view of a list that was cut short is over its limit too, and
    /// says so.
    pub fn of_list() -> Names {
        Names::new(MAX_READ + 1, MAX_READ_BYTES + 256)
    }

    pub fn add(&mut self, name: &str) {
        if self.names.contains(name) {
            return;
        }
        if self.names.len() >= self.max || self.bytes + name.len() > self.max_bytes {
            self.left_out += 1;
            return;
        }
        self.bytes += name.len();
        self.names.insert(name.to_string());
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The names, sorted.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }
}

/// The names in a list, in any of the common formats: a hosts file
/// (`0.0.0.0 ads.example`), one name per line, adblock-style lines
/// (`||ads.example^`), or names with a `*.` in front. Comments (`#`,
/// `!`) and anything that isn't a name are skipped; `localhost` and its
/// kin too, which hosts files list for themselves.
pub fn parse_list(text: &str) -> Names {
    let mut out = Names::of_list();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let mut words = line.split_whitespace();
        let first = words.next().unwrap_or("");
        // A hosts line names an address first; each name after it is
        // blocked.
        let first = (first.parse::<std::net::IpAddr>().is_err()).then_some(first);
        let hosts = words.take_while(|_| first.is_none());
        for n in first.into_iter().chain(hosts) {
            let n = n.strip_prefix("||").unwrap_or(n);
            let n = n.strip_suffix('^').unwrap_or(n);
            let n = n.strip_prefix("*.").unwrap_or(n);
            let n = normalize(n);
            if is_name(&n) && !is_local(&n) && n.parse::<std::net::IpAddr>().is_err() {
                out.add(&n);
            }
        }
    }
    out
}

fn is_local(n: &str) -> bool {
    matches!(
        n,
        "localhost.localdomain" | "local.localdomain" | "ip6-localhost" | "broadcasthost"
    ) || n.ends_with(".localhost")
}

/// Whether `name` is `zone` or lies under it.
pub fn within(name: &str, zone: &str) -> bool {
    name == zone
        || (name.len() > zone.len()
            && name.ends_with(zone)
            && name.as_bytes()[name.len() - zone.len() - 1] == b'.')
}

/// The names a view blocks: every name given, less those an allowed name
/// covers, and less those a blocked parent already covers; sorted. Past
/// `max` the rest are left out, and the second value is how many.
pub fn compact<'a>(names: &'a mut Names, allow: &[String], max: usize) -> (Vec<&'a str>, usize) {
    let allow: BTreeSet<String> = allow.iter().map(|a| normalize(a)).collect();
    // Whether `n` or a name it lies under is in `set`.
    let under = |set: &BTreeSet<String>, n: &str| {
        let mut z = Some(n);
        while let Some(x) = z {
            if set.contains(x) {
                return true;
            }
            z = x.split_once('.').map(|(_, rest)| rest);
        }
        false
    };
    if !allow.is_empty() {
        names.names.retain(|n| !under(&allow, n));
    }
    let all = &names.names;
    let mut out = Vec::new();
    let mut dropped = 0;
    // A name whose parent is blocked too adds nothing.
    for n in all
        .iter()
        .filter(|n| !n.split_once('.').is_some_and(|(_, up)| under(all, up)))
    {
        if out.len() < max {
            out.push(n.as_str());
        } else {
            dropped += 1;
        }
    }
    (out, dropped)
}

/// Networks in the same filters share an Unbound view, named after
/// them (`ads`, or `ads+kids` for a network in both).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub name: String,
    pub filters: Vec<String>,
    pub networks: Vec<String>,
}

/// The views a document's filters make, by name.
pub fn views(doc: &Document) -> Vec<View> {
    let Some(d) = &doc.dns else { return vec![] };
    let mut of: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (f, x) in &d.filters {
        for n in &x.networks {
            of.entry(n).or_default().push(f.clone());
        }
    }
    let mut by: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for (n, mut fs) in of {
        fs.sort();
        fs.dedup();
        by.entry(fs).or_default().push(n.to_string());
    }
    by.into_iter()
        .map(|(filters, networks)| View {
            name: view_name(&filters),
            filters,
            networks,
        })
        .collect()
}

/// The longest view name made of its filters' names; past it, a name
/// from their hash, so a file name stays well inside the system's limit.
const MAX_VIEW_NAME: usize = 64;

fn view_name(filters: &[String]) -> String {
    let joined = filters.join("+");
    if joined.len() <= MAX_VIEW_NAME {
        return joined;
    }
    // FNV-1a: stable across releases and nodes, which must agree.
    let h = joined.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("filters-{h:016x}")
}

/// The file a view's names are in, in the resolver's configuration
/// directory: a dotfile, which an apply leaves alone.
pub fn view_file(view: &str) -> String {
    format!(".filter-{view}.conf")
}

/// Seconds in a duration such as `24h`, `1d`, `90m` or `1d12h`.
pub fn duration_secs(s: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut n: Option<u64> = None;
    for c in s.trim().chars() {
        if let Some(d) = c.to_digit(10) {
            n = Some(n.unwrap_or(0).checked_mul(10)?.checked_add(u64::from(d))?);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 7 * 86400,
            _ => return None,
        };
        total = total.checked_add(n.take()?.checked_mul(unit)?)?;
    }
    if n.is_some() || total == 0 {
        return None;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_in_every_format() {
        let text = "\
# A hosts file
127.0.0.1 localhost
0.0.0.0 ads.example.com tracker.example.net # two at once
::1 ip6-localhost
0.0.0.0 0.0.0.0
Pixel.Example.ORG.
! adblock comment
||adblock.example^
*.wild.example
[Adblock Plus 2.0]
not_a_name
-bad-.example
com
x.localhost
";
        assert_eq!(
            parse_list(text).iter().collect::<Vec<_>>(),
            [
                "adblock.example",
                "ads.example.com",
                "pixel.example.org",
                "tracker.example.net",
                "wild.example",
            ]
        );
    }

    #[test]
    fn names() {
        assert!(is_name("a.example"));
        assert!(is_name("_dmarc.example.com."));
        assert!(!is_name("example"));
        assert!(!is_name("a..example"));
        assert!(!is_name("a b.example"));
        assert!(!is_name(&format!("{}.example", "a".repeat(64))));
        assert!(within("a.b.example", "b.example"));
        assert!(within("b.example", "b.example"));
        assert!(!within("ab.example", "b.example"));
    }

    #[test]
    fn compacting_keeps_the_shortest_and_drops_the_allowed() {
        let names = [
            "ads.example.com",
            "x.ads.example.com",
            "cdn.example.net",
            "img.cdn.example.net",
            "tracker.example.org",
            "ok.example.org",
        ];
        let read = || {
            let mut n = Names::of_view();
            names.iter().for_each(|x| n.add(x));
            n
        };
        let allow = ["cdn.example.net".into(), "OK.example.org".into()];
        let mut n = read();
        let (out, dropped) = compact(&mut n, &allow, MAX_NAMES);
        assert_eq!(out, ["ads.example.com", "tracker.example.org"]);
        assert_eq!(dropped, 0);
        let mut n = read();
        assert_eq!(compact(&mut n, &allow, 1), (vec!["ads.example.com"], 1));
    }

    /// #685: the limit holds while names are read, by count and by size,
    /// and a name already there costs nothing.
    #[test]
    fn reading_stops_at_the_limit() {
        let mut n = Names::new(2, 1000);
        for x in [
            "a.example",
            "b.example",
            "a.example",
            "c.example",
            "b.example",
        ] {
            n.add(x);
        }
        assert_eq!((n.len(), n.left_out), (2, 1));
        let mut n = Names::new(100, 20);
        for x in ["a.example", "b.example", "c.example"] {
            n.add(x);
        }
        assert_eq!((n.len(), n.left_out), (2, 1));
        // A list cut short is more than a view takes, either way.
        let (l, v) = (Names::of_list(), Names::of_view());
        assert!(l.max > v.max && l.max_bytes - 253 > v.max_bytes);
    }

    #[test]
    fn long_view_names_are_hashed() {
        let few: Vec<String> = vec!["ads".into(), "kids".into()];
        assert_eq!(view_name(&few), "ads+kids");
        let many: Vec<String> = (0..20).map(|i| format!("filter-number-{i:02}")).collect();
        let n = view_name(&many);
        assert!(n.starts_with("filters-") && n.len() == 24, "{n}");
        assert_eq!(n, view_name(&many));
        assert_ne!(n, view_name(&many[1..]));
    }

    #[test]
    fn durations() {
        assert_eq!(duration_secs("24h"), Some(86400));
        assert_eq!(duration_secs("1d12h"), Some(129600));
        assert_eq!(duration_secs("90m"), Some(5400));
        for bad in ["", "24", "h", "0h", "1x", "-1h"] {
            assert_eq!(duration_secs(bad), None, "{bad}");
        }
    }
}
