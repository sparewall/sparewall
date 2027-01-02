//! The console login screen (#590): what `agetty` shows before `login:`,
//! the logo in colour with the node's facts beside it. It gives the health
//! level and never the reasons, since anyone at the console can read it,
//! and it holds nothing that changes by itself, so the file is written only
//! when a fact changes.

use std::net::IpAddr;

/// Where the banner loop writes it. `/run/issue` links here, and systemd
/// removes the directory when the coordinator stops.
pub const PATH: &str = "/run/sparewall-console/issue";

/// What the screen says about a node.
pub struct Facts {
    pub version: String,
    pub node: String,
    pub role: String,
    pub peer: Option<String>,
    pub in_sync: bool,
    pub level: String,
    /// A pair that has yet to say its role or to make its first pass with
    /// the peer: neither the role nor the level is shown as if it were read.
    pub starting: bool,
    /// This node's own management address, never the shared one.
    pub address: Option<IpAddr>,
    /// Whether `management.web` is on.
    pub web: bool,
}

/// Home the cursor and clear, or a redraw prints below the old screen.
const START: &str = "\x1b[H\x1b[2J\n";
const RESET: &str = "\x1b[0m";
const TITLE: &str = "\x1b[1;37m";
const YELLOW: &str = "\x1b[33m";
const GREEN: &str = "\x1b[1;32m";
const DEGRADED: &str = "\x1b[1;33m";
const RED: &str = "\x1b[1;31m";

/// The most a value after a label may take: the logo and margins are 25
/// columns and a label 9, which leaves this much of 80.
const VALUE: usize = 46;

/// Eight rows of 18 columns in coloured spaces, so no font is needed: `W`
/// is white, `A` amber and `.` the console's own background.
const LOGO: [&str; 8] = [
    "WWWWWWWW..WWWWWWWW",
    "WWWWWWWW..WWWWWWWW",
    "..................",
    "WWW..WWWWWWWW..WWW",
    "WWW..WWWWWWWW..WWW",
    "..................",
    "WWWWWWWW..AAAAAAAA",
    "WWWWWWWW..AAAAAAAA",
];

/// The screen for a running coordinator.
pub fn render(f: &Facts) -> String {
    // `agetty` expands backslash escapes, and a control character could
    // draw anything, so no value keeps either.
    let role = clean(&f.role);
    let level = clean(&f.level);
    let bootstrap = role == "bootstrap";

    let mut rows: [String; 8] = Default::default();
    // "Sparewall " is a column wider than the other labels.
    rows[0] = format!("{} {}", title(), cut(clean(&f.version), VALUE - 1));
    rows[1] = rule();
    rows[2] = labelled("Node", &cut(clean(&f.node), VALUE));
    if f.starting {
        // Nothing has been checked yet, so no level and no colour of one.
        rows[3] = labelled("Role", "starting");
        rows[4] = labelled("Health", "starting");
    } else {
        let role = match &f.peer {
            Some(peer) => {
                let how = if f.in_sync { "in sync" } else { "paired" };
                format!("{role}, {how} with {}", clean(peer))
            }
            None => role,
        };
        rows[3] = labelled("Role", &cut(role, VALUE));
        rows[4] = labelled("Health", &health(level));
    }
    if bootstrap {
        rows[6] = "Not configured yet. Log in as admin, then run:".into();
        rows[7] = "  sudo sparewall apply -f FILE".into();
    } else if let Some(address) = f.address {
        // An address is never cut: one that does not fit is left out.
        let line = |label: &str, value: String| {
            if value.len() <= VALUE {
                labelled(label, &value)
            } else {
                String::new()
            }
        };
        let ssh = line("SSH", format!("admin@{address}"));
        if f.web {
            let host = match address {
                IpAddr::V4(a) => a.to_string(),
                IpAddr::V6(a) => format!("[{a}]"),
            };
            rows[6] = line("Web", format!("https://{host}"));
            rows[7] = ssh;
        } else {
            rows[6] = ssh;
        }
    }
    screen(&rows)
}

/// The screen when there is no coordinator to say anything, which the image
/// ships as `/usr/lib/issue`. Only the test that keeps the file in step
/// calls it.
#[cfg_attr(not(test), allow(dead_code))]
pub fn not_running() -> String {
    let mut rows: [String; 8] = Default::default();
    rows[0] = title();
    rows[1] = rule();
    rows[3] = format!("{RED}Sparewall is not running on this node.{RESET}");
    rows[5] = "Log in as admin, then run:".into();
    rows[6] = "  sudo systemctl status sparewalld".into();
    screen(&rows)
}

/// The logo with a fact beside each row, and a blank line before the prompt.
fn screen(facts: &[String; 8]) -> String {
    let mut out = String::from(START);
    for (logo, fact) in LOGO.iter().zip(facts) {
        out.push_str("   ");
        // One escape sequence for each run of a colour.
        for run in logo.as_bytes().chunk_by(|a, b| a == b) {
            let spaces = " ".repeat(run.len());
            match run[0] {
                b'W' => out.push_str(&format!("\x1b[48;2;233;238;243m{spaces}{RESET}")),
                b'A' => out.push_str(&format!("\x1b[48;2;245;158;11m{spaces}{RESET}")),
                _ => out.push_str(&spaces),
            }
        }
        out.push_str("    ");
        out.push_str(fact);
        out.push('\n');
    }
    out.push('\n');
    out
}

fn title() -> String {
    format!("{TITLE}Sparewall{RESET}")
}

fn rule() -> String {
    format!("{YELLOW}{}{RESET}", "-".repeat(40))
}

fn labelled(label: &str, value: &str) -> String {
    format!("{YELLOW}{label:<9}{RESET}{value}")
}

/// The level in its colour, and where to read why when it is not `ok`.
fn health(level: String) -> String {
    const HINT: &str = "  (log in for details)";
    let (colour, hint) = match level.as_str() {
        "ok" => (GREEN, ""),
        "degraded" => (DEGRADED, HINT),
        _ => (RED, HINT),
    };
    format!("{colour}{}{RESET}{hint}", cut(level, VALUE - hint.len()))
}

/// Printable ASCII without backslashes.
fn clean(value: &str) -> String {
    value
        .chars()
        .filter(|c| matches!(c, ' '..='~') && *c != '\\')
        .collect()
}

/// The first `columns` of a cleaned value, which is all ASCII.
fn cut(mut value: String, columns: usize) -> String {
    value.truncate(columns);
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            version: "0.15.0".into(),
            node: "fw1".into(),
            role: "MASTER".into(),
            peer: Some("fw2".into()),
            in_sync: true,
            level: "ok".into(),
            starting: false,
            address: Some("172.31.250.11".parse().unwrap()),
            web: true,
        }
    }

    /// The text without its escape sequences.
    fn plain(text: &str) -> String {
        let mut parts = text.split("\x1b[");
        let mut out = parts.next().unwrap_or_default().to_string();
        for part in parts {
            let end = part.find(|c: char| c.is_ascii_alphabetic());
            out.push_str(&part[end.map_or(0, |i| i + 1)..]);
        }
        out
    }

    #[test]
    fn a_healthy_pair_shows_its_facts() {
        let p = plain(&render(&facts()));
        for want in [
            "Sparewall 0.15.0",
            "Node     fw1",
            "Role     MASTER, in sync with fw2",
            "Health   ok",
            "Web      https://172.31.250.11",
            "SSH      admin@172.31.250.11",
        ] {
            assert!(p.contains(want), "{want}: {p}");
        }
        assert!(!p.contains("log in for details"));
    }

    #[test]
    fn it_clears_the_screen_first_and_fits_80_by_24() {
        let starting = Facts {
            starting: true,
            ..facts()
        };
        for text in [render(&facts()), render(&starting), not_running()] {
            assert!(text.starts_with("\x1b[H\x1b[2J\n"));
            assert!(plain(&text).lines().all(|l| l.chars().count() <= 80));
            assert!(text.lines().count() <= 22); // leaves the prompt two rows
        }
    }

    #[test]
    fn degraded_gives_the_level_and_no_reason() {
        let mut f = facts();
        f.level = "degraded".into();
        f.in_sync = false;
        let p = plain(&render(&f));
        assert!(p.contains("Health   degraded  (log in for details)"));
        assert!(p.contains("Role     MASTER, paired with fw2"));
    }

    #[test]
    fn a_starting_pair_shows_neither_a_role_nor_a_level() {
        let f = Facts {
            starting: true,
            role: "unknown".into(),
            peer: None,
            ..facts()
        };
        let p = plain(&render(&f));
        assert!(p.contains("Node     fw1"));
        assert!(p.contains("Role     starting\n"), "{p}");
        assert!(p.contains("Health   starting\n"), "{p}");
        assert!(!p.contains("unknown") && !p.contains("ok"), "{p}");
        assert!(!p.contains("log in for details"));
        // Where to reach it does not wait for the pair.
        assert!(p.contains("SSH      admin@172.31.250.11"));
    }

    #[test]
    fn values_lose_backslashes_and_control_characters() {
        let mut f = facts();
        f.node = "fw\\1\x1b[31m\n".into();
        f.peer = Some("a\\nb".into());
        let text = render(&f);
        assert!(!text.contains('\\'));
        assert!(plain(&text).contains("Node     fw1[31m"));
        assert_eq!(
            text.matches('\n').count(),
            render(&facts()).matches('\n').count()
        );
    }

    #[test]
    fn long_values_are_cut_to_80_columns() {
        let long = "x".repeat(100);
        let f = Facts {
            version: long.clone(),
            node: long.clone(),
            role: long.clone(),
            peer: Some(long.clone()),
            level: long,
            ..facts()
        };
        let p = plain(&render(&f));
        assert!(p.lines().all(|l| l.chars().count() <= 80), "{p}");
        assert!(p.contains("  (log in for details)"));
    }

    #[test]
    fn bootstrap_says_how_to_configure_and_shows_no_address() {
        let mut f = facts();
        f.role = "bootstrap".into();
        f.peer = None;
        f.address = None;
        let p = plain(&render(&f));
        assert!(p.contains("Not configured yet. Log in as admin, then run:"));
        assert!(p.contains("  sudo sparewall apply -f FILE"));
        assert!(!p.contains("https://") && !p.contains("admin@"));
    }

    #[test]
    fn web_needs_an_address_and_ssh_stands_alone_without_web() {
        let mut f = facts();
        f.address = None;
        assert!(!plain(&render(&f)).contains("https://"));
        let mut f = facts();
        f.web = false;
        let p = plain(&render(&f));
        assert!(p.contains("SSH      admin@172.31.250.11") && !p.contains("Web"));
    }

    #[test]
    fn an_ipv6_address_is_bracketed_in_the_url_only() {
        let mut f = facts();
        f.address = Some("fd00::1".parse().unwrap());
        let p = plain(&render(&f));
        assert!(p.contains("Web      https://[fd00::1]"));
        assert!(p.contains("SSH      admin@fd00::1"));
    }

    #[test]
    fn a_long_address_is_left_out_not_cut() {
        let mut f = facts();
        f.address = Some("2001:db8:1234:5678:9abc:def0:1234:5678".parse().unwrap());
        let p = plain(&render(&f));
        assert!(p.lines().all(|l| l.chars().count() <= 80));
        // SSH fits it; the URL, which is longer, is left out.
        assert!(p.contains("SSH      admin@2001:db8:1234:5678:9abc:def0:1234:5678"));
        assert!(!p.contains("https://"));
        // Wherever it appears, it appears whole.
        assert_eq!(
            p.matches("2001:db8").count(),
            p.matches("2001:db8:1234:5678:9abc:def0:1234:5678").count()
        );
    }

    #[test]
    fn the_images_file_is_the_not_running_text() {
        assert_eq!(
            include_str!("../../../image/files/usr/lib/issue"),
            not_running()
        );
    }
}
