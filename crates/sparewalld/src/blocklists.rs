//! IP blocklists (#379): fetch each list, keep the last good copy of each
//! under the state directory, and load its addresses into the list's nft
//! sets ([`sparewall_config::blocklists::set_names`]), which the ruleset
//! drops traffic from (or to) and a reload keeps.
//!
//! A pair fetches each list once (#410): a publisher may limit requests
//! per integration (CrowdSec's answers the second node's fetch with 429),
//! and both nodes fetch through the same address. The master fetches;
//! the backup takes the master's kept copy over the sync link while it
//! reaches it, stored with the master's fetch time, so its sets are as
//! current as the master's when a failover makes it master. A node that
//! is master, standalone, or can't get a copy from its peer (unreachable,
//! or an older release) fetches for itself. A list that can't be fetched
//! keeps its last copy, and a reboot loads the kept copy before fetching.
//! Applying a configuration never waits for a list.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sparewall_config::Document;
use sparewall_config::blocklists::{self, Parsed};
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

/// How often the loop looks: lists are fetched every `refresh`, and the
/// sets are checked against what was loaded.
const ROUND: Duration = Duration::from_secs(60);
/// After start, how long a paired node waits to learn its role and reach
/// its peer before it fetches for itself (#410).
const STARTUP: Duration = Duration::from_secs(120);
/// How long a node waits for its peer's first copy before it fetches for
/// itself, and health degrades (#410).
const PEER_WAIT: Duration = Duration::from_secs(1800);

/// Where a node gets its lists this round (#410).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// Fetch them: standalone, the master, or the pair's designated node.
    Fetch,
    /// Take the peer's copies.
    Peer,
    /// Neither yet: just started, and not master, with the peer not
    /// reached yet.
    Defer,
}

/// One node of a pair fetches (#410): the master; with neither node master
/// (both starting, held, or in FAULT) while they reach each other, the one
/// whose name sorts first. A node that can't reach its peer fetches, once
/// it has had time to find the peer after start.
fn source(
    peer: Option<&str>,
    node: &str,
    own: Option<&str>,
    reachable: bool,
    peer_role: Option<&str>,
    since_start: Duration,
) -> Source {
    let Some(peer) = peer else {
        return Source::Fetch;
    };
    if reachable {
        // Exactly one master: it fetches. Both or neither (starting, held,
        // in FAULT, or a split the two still see across the sync link):
        // the first name does.
        return match (own == Some("MASTER"), peer_role == Some("MASTER")) {
            (true, false) => Source::Fetch,
            (false, true) => Source::Peer,
            _ if peer < node => Source::Peer,
            _ => Source::Fetch,
        };
    }
    if own == Some("MASTER") {
        return Source::Fetch;
    }
    // Just started, the peer not reached yet (the first hello takes a
    // moment, and a backup knows its role before then): wait for it.
    if since_start < STARTUP {
        return Source::Defer;
    }
    Source::Fetch
}
const CACHE_DIR: &str = "blocklists";
const CHECK: &str = "blocklists";

/// Where a list's last good copy is kept: its entries, one per line.
fn cached(dir: &Path, url: &str) -> PathBuf {
    let h = Sha256::digest(url.as_bytes());
    dir.join(format!("{}.list", hex::encode(&h[..16])))
}

use crate::kept::age;

/// A list's kept copy: its entries, IPv4 then IPv6, one per line.
fn kept(p: &Parsed) -> String {
    let mut s = String::new();
    for a in &p.v4 {
        s.push_str(&a.to_string());
        s.push('\n');
    }
    for a in &p.v6 {
        s.push_str(&a.to_string());
        s.push('\n');
    }
    s
}

/// How much younger a copy must be to count as newer than the peer's.
/// Ages go over in whole seconds, and a copy taken is stamped by its age,
/// so the same fetch may look a second or two younger on each node: with
/// no margin, each would take the other's back, round after round. Two
/// fetches of a list are at least its `refresh` apart (15 minutes or
/// more), well past this.
const SAME_FETCH: i64 = 30;

/// The kept copy of the list at `url` under `state_dir`, for the peer
/// (#410): when it was fetched, how long ago, and the copy itself if it
/// is newer than the caller's. By ages, each by its own node's clock
/// (`have_age`, #449); from an older caller, by its Unix time (`have`).
pub fn copy_for_peer(
    state_dir: &Path,
    url: &str,
    have: Option<i64>,
    have_age: Option<i64>,
) -> sparewall_api::BlocklistCopyReply {
    let path = cached(&state_dir.join(CACHE_DIR), url);
    // The list's old URL's (#627): not a copy of this one.
    if carried_path(&path).exists() {
        return sparewall_api::BlocklistCopyReply {
            fetched: None,
            age: None,
            entries: None,
            retry_in: retry_in(&path),
            confirmed: None,
        };
    }
    let fetched = fetched_at(&path);
    let own = crate::kept::age_secs(&path);
    let newer = match (own, have_age, fetched, have) {
        (Some(a), Some(theirs), _, _) => a.saturating_add(SAME_FETCH) < theirs,
        (_, None, Some(f), Some(h)) => f > h,
        (_, None, Some(_), None) => true,
        _ => false,
    };
    sparewall_api::BlocklistCopyReply {
        fetched,
        age: own,
        entries: newer.then(|| std::fs::read_to_string(&path).ok()).flatten(),
        retry_in: retry_in(&path),
        confirmed: fetched.map(|_| true),
    }
}

/// How long until this node asks the publisher again, by its own kept
/// back-off (#445), in seconds: none when it isn't backing off.
fn retry_in(copy: &Path) -> Option<i64> {
    let text = std::fs::read_to_string(retry_path(copy)).ok()?;
    let at: i64 = text.split_whitespace().next()?.parse().ok()?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    (at > now).then_some(at - now)
}

/// What the master said of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FromMaster {
    /// This node now holds the master's copy (taken just now, or already
    /// as new); false while the master has none yet.
    held: bool,
    /// The master's back-off, in seconds (#464).
    retry_in: Option<i64>,
}

/// When the kept copy at `p` was fetched (Unix time).
fn fetched_at(p: &Path) -> Option<i64> {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
}

/// What the peer, the master, says of a list: `Ok(true)` when this node
/// now holds its copy (taken just now, or already as new), `Ok(false)`
/// when the master has none yet, or why it couldn't be asked.
async fn from_master(
    link: crate::peer::Link,
    url: &str,
    path: &Path,
) -> Result<FromMaster, String> {
    use sparewall_api::PeerBlocklistProxy;
    // A copy carried over from the list's old URL isn't one of this URL's
    // (#627): any the peer has is newer.
    let own = !carried_path(path).exists();
    let have = fetched_at(path).filter(|_| own);
    let have_age = crate::kept::age_secs(path).filter(|_| own);
    let mut conn = crate::peer::connect(link).await?;
    let r = tokio::time::timeout(Duration::from_secs(60), conn.blocklist(url, have, have_age))
        .await
        .map_err(|_| "the peer did not answer in 60 s".to_string())?
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    take(path, r)
}

/// Keep the copy the peer sent, if it sent one.
///
/// An older peer can't say whether its copy is still the list's old URL's
/// (#627). Over a carried copy it's worth nothing, so it's left. Without
/// any copy it's better than none, but marked like a carried one, so the
/// list is still fetched from its own URL.
fn take(path: &Path, r: sparewall_api::BlocklistCopyReply) -> Result<FromMaster, String> {
    let sure = r.confirmed == Some(true);
    let carried = carried_path(path);
    let none = FromMaster {
        held: false,
        retry_in: r.retry_in,
    };
    if !sure && carried.exists() {
        return Ok(none);
    }
    let Some(fetched) = r.fetched else {
        return Ok(none);
    };
    if let Some(entries) = r.entries {
        // Its age by the peer's clock, as a time by this node's (#449);
        // an older peer gives only its own clock's time.
        let when = match r.age {
            Some(a) => crate::kept::fetched_ago(a, SystemTime::now()),
            None => SystemTime::UNIX_EPOCH + Duration::from_secs(fetched.max(0) as u64),
        };
        let fail = |e: std::io::Error| format!("cannot keep it: {e}");
        if !sure && !path.exists() {
            std::fs::create_dir_all(path.parent().expect("absolute path")).map_err(fail)?;
            std::fs::write(&carried, "").map_err(fail)?;
        }
        crate::kept::keep(path, entries.as_bytes(), when).map_err(fail)?;
        if sure {
            let _ = std::fs::remove_file(&carried);
        }
    }
    Ok(FromMaster {
        held: true,
        retry_in: r.retry_in,
    })
}

/// Whether to fetch now: due, not taken from the peer, and not inside a
/// back-off, this node's own or the peer's it took.
fn may_fetch(
    due: bool,
    taken: bool,
    failed: Option<&crate::filters::Failure>,
    now: Instant,
) -> bool {
    due && !taken && failed.is_none_or(|f| now >= f.next)
}

/// Take the master's back-off as this node's (#464): `clear`, with the
/// master's copy held, drops this node's own when the master has none.
/// Never shortens a wait this node already has.
fn adopt_backoff(
    failed: &mut Option<crate::filters::Failure>,
    path: &Path,
    key: &[u8],
    peer: &str,
    retry_in: Option<i64>,
    clear: bool,
) {
    match peers_backoff(peer, retry_in) {
        Some(f) if failed.as_ref().is_none_or(|own| own.next < f.next) => {
            save_retry(path, &f, key);
            *failed = Some(f);
        }
        Some(_) => {}
        None if clear => {
            *failed = None;
            let _ = std::fs::remove_file(retry_path(path));
        }
        None => {}
    }
}

/// The master's back-off, as this node's own (#464): kept in memory and
/// on disk, so if it takes over it doesn't ask the publisher inside a
/// `Retry-After` the master was given. None when the master isn't
/// backing off.
fn peers_backoff(peer: &str, retry_in: Option<i64>) -> Option<crate::filters::Failure> {
    let secs = u64::try_from(retry_in?).ok().filter(|s| *s > 0)?;
    let wait = Duration::from_secs(secs).min(crate::filters::MAX_RETRY_AFTER);
    Some(crate::filters::Failure {
        why: format!("waiting, as {peer} was told to"),
        count: 1,
        next: Instant::now() + wait,
    })
}

/// The `nft -f` script that makes a set hold exactly `els`: flushed and
/// refilled in one transaction, so it is never half loaded.
pub fn load_script(set: &str, els: &[String]) -> String {
    let table = sparewall_render::nft::TABLE;
    let mut s = format!("flush set inet {table} {set}\n");
    for chunk in els.chunks(4096) {
        s.push_str(&format!(
            "add element inet {table} {set} {{ {} }}\n",
            chunk.join(", ")
        ));
    }
    s
}

/// Entries per transaction when a set has to be loaded in parts.
const PART: usize = 8192;

/// Adding `els` to a set, as one transaction.
fn add_script(set: &str, els: &[String]) -> String {
    let table = sparewall_render::nft::TABLE;
    format!("add element inet {table} {set} {{ {} }}\n", els.join(", "))
}

async fn nft_load(script: &str) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(script.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// A list's `Authorization` header, from its credentials' secret.
async fn auth(
    core: &Core,
    events: &broadcast::Sender<Value>,
    b: &sparewall_config::model::Blocklist,
) -> Result<Option<String>, String> {
    let Some(r) = &b.credentials else {
        return Ok(None);
    };
    let name = r
        .strip_prefix("secret:")
        .ok_or("credentials are not a secret:<name> reference")?
        .to_string();
    let raw = with_core_raw(core, events, {
        let name = name.clone();
        move |c| c.secret_get(&name)
    })
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| format!("secret {name} is not set"))?;
    let creds = crate::backup::credentials_env(
        &format!("the {r} credentials"),
        &String::from_utf8_lossy(&raw),
    )?;
    let get = |k: &str| {
        creds
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("the {r} credentials have no {k}"))
    };
    let pair = format!("{}:{}", get("USERNAME")?, get("PASSWORD")?);
    Ok(Some(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair)
    )))
}

/// What the loop knows of a list between rounds.
#[derive(Default)]
struct State {
    /// The fetches failing in a row, why, and when to try again (#426).
    failed: Option<crate::filters::Failure>,
    /// What the last parse dropped or skipped, for health.
    dropped: usize,
    /// Rounds in a row a set of the list couldn't be loaded, and why. One
    /// is an apply on its way (the set isn't there yet); more is health's.
    load_failures: (u32, String),
    /// The peer whose copy this node holds, while it takes the master's
    /// (#410); none while it fetches for itself.
    from: Option<String>,
    /// Since when this node waits for its peer's first copy (#410).
    waiting: Option<Instant>,
    /// A digest of the list's settings and credentials: a change clears
    /// the back-off, so fixing the cause takes effect (#445).
    key: Option<Vec<u8>>,
    /// The URL the list had last round, to carry its copy over when only
    /// the URL changes (#444).
    url: Option<String>,
    /// The list came back empty once after having entries: kept the last
    /// copy; a second empty answer is taken (#447).
    empty_held: bool,
    /// The inside networks the list covers, which it never drops (#603).
    covers: Vec<String>,
    /// An entry so wide that the list is almost surely a mistake.
    wide: Option<String>,
}

/// The inside networks `p` holds an address of, by name.
fn covered(doc: &Document, p: &Parsed) -> Vec<String> {
    use ipnet::Ipv4Net;
    use sparewall_config::caps::is_inside;
    let overlap = |a: &Ipv4Net, b: &Ipv4Net| a.contains(b) || b.contains(a);
    doc.networks
        .iter()
        .filter(|(_, n)| is_inside(n.role))
        .filter(|(_, n)| {
            let v6 = n.ipv6.as_ref();
            n.addresses
                .values()
                .chain(&n.vip)
                .chain(&n.extra_vips)
                .any(|a| p.v4.iter().any(|e| overlap(&a.0.trunc(), e)))
                || v6
                    .into_iter()
                    .flat_map(|v| v.addresses.values().chain(&v.vip))
                    .any(|a| p.v6.iter().any(|e| e.contains(a)))
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// An entry of `p` that covers half of a family's addresses or more.
fn too_wide(p: &Parsed) -> Option<String> {
    let v4 = p.v4.iter().find(|e| e.prefix_len() <= 1);
    let v6 = p.v6.iter().find(|e| e.prefix_len() <= 1);
    v4.map(ToString::to_string)
        .or_else(|| v6.map(ToString::to_string))
}

/// How long a copy no list names any more is kept, so a change rolled
/// back, or not confirmed, still has it (#444).
const RETIRE: Duration = Duration::from_secs(24 * 3600);

/// The mark beside a copy carried over from the list's old URL: this one
/// was never fetched, so it's due whatever the copy's age (#627). A file,
/// so a restart doesn't lose it.
fn carried_path(copy: &Path) -> PathBuf {
    copy.with_extension("carried")
}

/// Carry the copy at `from`, a list's old URL's, over to its new one's
/// `path`, so the list goes on filtering until that is fetched (#444).
fn carry(from: &Path, path: &Path) -> std::io::Result<()> {
    let data = std::fs::read(from)?;
    let fetched = std::fs::metadata(from)?.modified()?;
    // The mark first: a copy without it would look fetched from here.
    std::fs::write(carried_path(path), "")?;
    crate::kept::keep(path, &data, fetched)
}

/// Whether the list is to be fetched, back-off aside.
fn due(path: &Path, refresh: Duration, clock_ready: bool) -> bool {
    carried_path(path).exists() || crate::kept::due(path, refresh, clock_ready)
}

/// Where a list's back-off is kept, beside its copy, so a restart honours
/// it (#445): the Unix time of the next try.
fn retry_path(copy: &Path) -> PathBuf {
    copy.with_extension("retry")
}

fn save_retry(copy: &Path, f: &crate::filters::Failure, key: &[u8]) {
    let wait = f.next.saturating_duration_since(Instant::now());
    let at = SystemTime::now() + wait;
    if let Ok(d) = at.duration_since(SystemTime::UNIX_EPOCH) {
        let line = format!("{} {}", d.as_secs(), hex::encode(key));
        let _ = sparewall_core::store::write_atomic(&retry_path(copy), line.as_bytes());
    }
}

/// A back-off kept from before a restart, if it hasn't passed and the
/// list's settings and credentials are what they were (review of #465).
/// A back-off kept for other settings, or one that has passed, is
/// removed: the peer reads the file too (#464), and mustn't be told to
/// wait for it (review of #487).
fn restored_failure(copy: &Path, key: &[u8]) -> Option<crate::filters::Failure> {
    let path = retry_path(copy);
    let text = std::fs::read_to_string(&path).ok()?;
    let mut parts = text.split_whitespace();
    let at: Option<u64> = parts.next().and_then(|a| a.parse().ok());
    let left = at
        .filter(|_| parts.next() == Some(hex::encode(key).as_str()))
        .and_then(|at| {
            (SystemTime::UNIX_EPOCH + Duration::from_secs(at))
                .duration_since(SystemTime::now())
                .ok()
        });
    let Some(left) = left else {
        let _ = std::fs::remove_file(&path);
        return None;
    };
    Some(crate::filters::Failure {
        why: "waiting, as before the restart".into(),
        count: 1,
        next: Instant::now() + left.min(crate::filters::MAX_RETRY_AFTER),
    })
}

/// Why a fetched body isn't taken as the list, if it isn't (#447): it had
/// lines but no address in them (an error or maintenance page), or it is
/// empty where the last copy had entries, for the first time.
fn refuse_body(p: &Parsed, had: usize, empty_held: bool) -> Option<String> {
    if p.v4.len() + p.v6.len() > 0 {
        return None;
    }
    if p.skipped > 0 {
        return Some(format!(
            "nothing usable in the answer: {} lines that aren't addresses (an error page?); kept the last copy",
            p.skipped
        ));
    }
    (had > 0 && !empty_held).then(|| {
        format!("the list came back empty after {had} entries; kept the last copy (taken if it is empty again)")
    })
}

/// Health: degraded for a list never fetched once a fetch failed, one
/// not fetched in three refreshes, or one cut at its entry cap.
fn assess(
    lists: &BTreeMap<String, (String, u64)>,
    dir: &Path,
    state: &BTreeMap<String, State>,
    counts: &BTreeMap<String, usize>,
    clock_ready: bool,
) -> Vec<Check> {
    if lists.is_empty() {
        return vec![];
    }
    let mut bad = Vec::new();
    let mut fine = Vec::new();
    for (name, (url, refresh)) in lists {
        let s = state.get(name);
        let why = s
            .and_then(|s| s.failed.as_ref())
            .map(|f| format!(" ({})", f.why))
            .unwrap_or_default();
        let n = counts.get(name).copied().unwrap_or(0);
        let waited = s.and_then(|s| s.waiting.map(|w| (s.from.clone(), w.elapsed())));
        match age(&cached(dir, url)) {
            None if s.is_some_and(|s| s.failed.is_some()) => {
                bad.push(format!("{name}: never fetched{why}"));
            }
            None if let Some((Some(peer), w)) = &waited => {
                if *w >= PEER_WAIT {
                    bad.push(format!(
                        "{name}: {peer} has had no copy for {} min",
                        w.as_secs() / 60
                    ));
                } else {
                    fine.push(format!("{name}: waiting for {peer}'s copy"));
                }
            }
            None => fine.push(format!("{name}: not fetched yet")),
            Some(a) if clock_ready && a.as_secs() > 3 * refresh => bad.push(format!(
                "{name}: last fetched {} h ago, {n} entries{why}",
                a.as_secs() / 3600
            )),
            Some(a) => fine.push(format!(
                "{name}: {n} entries, fetched {} min ago{}{}",
                a.as_secs() / 60,
                s.and_then(|s| s.from.as_deref())
                    .map(|p| format!(" by {p}"))
                    .unwrap_or_default(),
                s.filter(|s| !s.covers.is_empty())
                    .map(|s| format!(
                        " (it covers {}, which stay reachable from inside)",
                        s.covers.join(", ")
                    ))
                    .unwrap_or_default()
            )),
        }
        if let Some(w) = s.and_then(|s| s.wide.as_ref()) {
            bad.push(format!(
                "{name}: it holds {w}, which covers half of all addresses or more"
            ));
        }
        if let Some(s) = s
            && s.load_failures.0 > 1
        {
            bad.push(format!("{name}: not loaded ({})", s.load_failures.1));
        }
        if let Some(s) = s
            && s.dropped > 0
        {
            bad.push(format!(
                "{name}: {} entries past the limit of {} were left out",
                s.dropped,
                blocklists::MAX_ENTRIES
            ));
        }
    }
    if bad.is_empty() {
        vec![Check::new(CHECK, Level::Ok, fine.join("; "))]
    } else {
        vec![Check::new(CHECK, Level::Degraded, bad.join("; "))]
    }
}

pub async fn blocklist_loop(
    core: Core,
    events: broadcast::Sender<Value>,
    state_dir: PathBuf,
    pair: crate::peer::Pair,
) {
    let dir = state_dir.join(CACHE_DIR);
    let _ = std::fs::create_dir_all(&dir);
    let mut rx = events.subscribe();
    let mut state: BTreeMap<String, State> = BTreeMap::new();
    // What each set was last loaded with (a digest), so an unchanged list
    // isn't reloaded every round. Empty at start: a reboot reloads all.
    let mut loaded: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    // Copies no list names, and since when (#444).
    let mut retired: BTreeMap<PathBuf, Instant> = BTreeMap::new();
    let started = Instant::now();
    let mut clock = crate::kept::Clock::new();
    loop {
        let doc: Option<Document> = with_core_raw(&core, &events, |c| c.active_document())
            .await
            .ok()
            .flatten();
        let wanted = doc
            .as_ref()
            .map(|d| d.blocklists.clone())
            .unwrap_or_default();
        // Without a WAN, no sets are rendered: nothing to load, and health
        // says so.
        let has_wan = doc.as_ref().is_some_and(|d| {
            d.networks_with_role(sparewall_config::model::NetworkRole::Wan)
                .next()
                .is_some()
        });
        state.retain(|n, _| wanted.contains_key(n));
        // In a pair, one node fetches and the other takes its copies (#410).
        let node = with_core_raw(&core, &events, |c| Ok(c.node().to_string()))
            .await
            .unwrap_or_default();
        let (from, peer) = {
            let p = pair.lock().unwrap_or_else(|p| p.into_inner());
            let paired = doc
                .as_ref()
                .and_then(|d| d.peer_of(&node))
                .map(str::to_string);
            (
                source(
                    paired.as_deref(),
                    &node,
                    p.role.as_deref(),
                    p.reachable,
                    p.peer_role.as_deref(),
                    started.elapsed(),
                ),
                paired,
            )
        };
        // The fetching node asks its peer too, while it reaches it (#432):
        // after a role swap the old master may hold a copy the new one
        // has no other way to get while the publisher refuses it.
        let reachable = pair.lock().unwrap_or_else(|p| p.into_inner()).reachable;
        let link = match (&from, &doc) {
            (Source::Peer, Some(d)) => crate::peer::tunnel_addrs(d, &node)
                .map(|(own, peer, _)| crate::peer::Link { own, peer }),
            (Source::Fetch, Some(d)) if reachable => crate::peer::tunnel_addrs(d, &node)
                .map(|(own, peer, _)| crate::peer::Link { own, peer }),
            _ => None,
        };
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        // Ages aren't judged by a clock that may be wrong (#449).
        let clock_ready = !wanted.is_empty() && clock.ready().await;
        for (name, b) in &wanted {
            let path = cached(&dir, &b.url);
            let st = state.entry(name.clone()).or_default();
            // The URL changed, the name stayed: until the new URL's first
            // fetch, the old copy goes on filtering (#444).
            if let Some(old) = st.url.as_deref().filter(|u| *u != b.url)
                && !path.exists()
            {
                let from = cached(&dir, old);
                if from.exists()
                    && let Err(e) = carry(&from, &path)
                {
                    tracing::warn!(list = name, error = %e, "cannot carry a blocklist's copy to its new URL");
                }
            }
            st.url = Some(b.url.clone());
            // Its settings and credentials as they are: a change clears the
            // back-off (#445).
            let creds = auth(&core, &events, b).await;
            let mut h = Sha256::new();
            h.update(serde_json::to_vec(b).unwrap_or_default());
            h.update(format!("{creds:?}").as_bytes());
            let key = h.finalize().to_vec();
            match &st.key {
                // The first round since start: a back-off kept from before,
                // if the settings are the same (#445, review of #465).
                None => st.failed = restored_failure(&path, &key),
                Some(k) if *k != key => {
                    st.failed = None;
                    st.empty_held = false;
                    let _ = std::fs::remove_file(retry_path(&path));
                }
                Some(_) => {}
            }
            let key_now = key.clone();
            st.key = Some(key);
            if clock_ready {
                crate::kept::settle(&path, SystemTime::now());
            }
            let refresh = Duration::from_secs(b.refresh_secs());
            let mut is_due = due(&path, refresh, clock_ready);
            // The peer's copy, every round while it has one: cheap, as it's
            // sent only when newer than this node's.
            let mut taken = from == Source::Defer;
            match (from, &peer, link) {
                (Source::Peer, Some(peer), Some(link)) => {
                    match from_master(link, &b.url, &path).await {
                        Ok(FromMaster {
                            held: true,
                            retry_in,
                        }) => {
                            if st.from.as_deref() != Some(peer.as_str()) {
                                tracing::info!(
                                    list = name,
                                    peer,
                                    "taking a blocklist from the peer"
                                );
                            }
                            st.from = Some(peer.clone());
                            st.waiting = None;
                            taken = true;
                            adopt_backoff(&mut st.failed, &path, &key_now, peer, retry_in, true);
                        }
                        // Not fetched there yet: wait for it rather than
                        // fetch too, which a publisher could refuse (429),
                        // for a while.
                        Ok(FromMaster {
                            held: false,
                            retry_in,
                        }) => {
                            // Its own back-off stands, if it has fetched
                            // for itself: only a longer wait is taken.
                            adopt_backoff(&mut st.failed, &path, &key_now, peer, retry_in, false);
                            st.from = Some(peer.clone());
                            let since = *st.waiting.get_or_insert_with(Instant::now);
                            taken = since.elapsed() < PEER_WAIT;
                            if !taken {
                                // It fetches for itself now: its copy won't
                                // be the peer's.
                                st.from = None;
                            }
                        }
                        Err(e) => {
                            tracing::debug!(
                                list = name,
                                peer,
                                error = e,
                                "cannot take a blocklist from the peer"
                            );
                            st.from = None;
                            st.waiting = None;
                        }
                    }
                }
                // The fetching node takes its peer's copy when it is newer
                // than its own, or it has none (#432). It still fetches as
                // its refresh says: this only gives it something to apply
                // meanwhile.
                (Source::Fetch, Some(peer), Some(link)) => {
                    let before = fetched_at(&path);
                    match from_master(link, &b.url, &path).await {
                        Ok(FromMaster { held: true, .. }) if fetched_at(&path) != before => {
                            tracing::info!(
                                list = name,
                                peer,
                                "took the peer's newer copy of a blocklist"
                            );
                            st.from = Some(peer.clone());
                            is_due = due(&path, refresh, clock_ready);
                            // A fresh copy: whatever the publisher refused
                            // is behind it (review of #465).
                            st.failed = None;
                            let _ = std::fs::remove_file(retry_path(&path));
                        }
                        Ok(_) => {}
                        // An older peer, or unreachable: as before.
                        Err(e) => {
                            tracing::debug!(
                                list = name,
                                peer,
                                error = e,
                                "cannot ask the peer for its copy"
                            );
                        }
                    }
                    st.waiting = None;
                }
                _ => {
                    st.from = None;
                    st.waiting = None;
                }
            }
            // The back-off as it is now, after the peer's was taken
            // (review of #487): not as it was at the top of the round.
            if may_fetch(is_due, taken, st.failed.as_ref(), Instant::now()) {
                let got = match creds {
                    Ok(a) => crate::filters::fetch_with(&b.url, a.as_deref()).await,
                    Err(e) => Err(crate::filters::FetchError::other(e)),
                };
                // A body that isn't the list, and a copy that can't be kept,
                // count as failed fetches: back off (#446, #447).
                let had = blocklists::parse(&std::fs::read_to_string(&path).unwrap_or_default());
                let had = had.v4.len() + had.v6.len();
                let got = got.and_then(|text| {
                    let p = blocklists::parse(&text);
                    match refuse_body(&p, had, st.empty_held) {
                        Some(why) => {
                            if p.skipped == 0 {
                                st.empty_held = true;
                            }
                            Err(crate::filters::FetchError::other(why))
                        }
                        None => Ok(p),
                    }
                });
                let got = got.and_then(|p| {
                    sparewall_core::store::write_atomic(&path, kept(&p).as_bytes())
                        .map(|()| p)
                        .map_err(|e| {
                            crate::filters::FetchError::other(format!("cannot keep the copy: {e}"))
                        })
                });
                match got {
                    Ok(p) => {
                        st.dropped = p.dropped;
                        st.empty_held = false;
                        let _ = std::fs::remove_file(retry_path(&path));
                        let _ = std::fs::remove_file(carried_path(&path));
                        {
                            {
                                tracing::info!(
                                    list = name,
                                    v4 = p.v4.len(),
                                    v6 = p.v6.len(),
                                    skipped = p.skipped,
                                    dropped = p.dropped,
                                    "fetched a blocklist"
                                );
                                st.failed = None;
                                st.from = None;
                            }
                        }
                    }
                    Err(e) => {
                        let f = crate::filters::next_failure(
                            st.failed.as_ref(),
                            &e,
                            Duration::from_secs(b.refresh_secs()),
                            Instant::now(),
                        );
                        tracing::warn!(
                            list = name,
                            error = %e,
                            failures = f.count,
                            retry_in_min = (f.next - Instant::now()).as_secs() / 60,
                            "cannot fetch a blocklist"
                        );
                        save_retry(&path, &f, &key_now);
                        st.failed = Some(f);
                    }
                }
            }
            // Load the kept copy into the list's sets when it differs from
            // what they were loaded with.
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let p = blocklists::parse(&text);
            counts.insert(name.clone(), p.v4.len() + p.v6.len());
            let mut load_error: Option<String> = None;
            if !has_wan {
                load_error = Some("no WAN network: not enforced".into());
            }
            let (s4, s6) = blocklists::set_names(name);
            let v4: Vec<String> = p.v4.iter().map(ToString::to_string).collect();
            let v6: Vec<String> = p.v6.iter().map(ToString::to_string).collect();
            for (set, els) in [(s4, v4), (s6, v6)].into_iter().filter(|_| has_wan) {
                let digest = Sha256::digest(els.join(",").as_bytes()).to_vec();
                if loaded.get(&set) == Some(&digest) {
                    continue;
                }
                let mut r = nft_load(&load_script(&set, &els)).await;
                // Too big for one netlink message (a socket buffer cap
                // lower than the sysctl asks): in parts, which leaves the
                // set partly filled for the moment it takes.
                if matches!(&r, Err(e) if e.contains("Message too long")) {
                    tracing::warn!(set, entries = els.len(), "loading a blocklist set in parts");
                    r = nft_load(&load_script(&set, &[])).await;
                    for chunk in els.chunks(PART) {
                        if r.is_err() {
                            break;
                        }
                        r = nft_load(&add_script(&set, chunk)).await;
                    }
                }
                match r {
                    Ok(()) => {
                        loaded.insert(set, digest);
                    }
                    // Not there yet (an apply is on its way): next round.
                    Err(e) => {
                        tracing::debug!(set, error = e, "cannot load a blocklist set yet");
                        load_error = Some(e);
                    }
                }
            }
            let st = state.entry(name.clone()).or_default();
            st.covers = doc.as_ref().map(|d| covered(d, &p)).unwrap_or_default();
            st.wide = too_wide(&p);
            st.load_failures = match load_error {
                Some(e) => (st.load_failures.0 + 1, e),
                None => (0, String::new()),
            };
        }
        // Sets of lists no longer wanted go with the next apply; their
        // kept copies a day later, so a change that's rolled back or not
        // confirmed still has them (#444).
        let keep: BTreeSet<PathBuf> = wanted
            .values()
            .flat_map(|b| {
                let c = cached(&dir, &b.url);
                [retry_path(&c), carried_path(&c), c]
            })
            .collect();
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if keep.contains(&p) {
                retired.remove(&p);
            } else if retired
                .entry(p.clone())
                .or_insert_with(Instant::now)
                .elapsed()
                >= RETIRE
            {
                let _ = std::fs::remove_file(&p);
                retired.remove(&p);
            }
        }
        let lists: BTreeMap<String, (String, u64)> = wanted
            .iter()
            .map(|(n, b)| (n.clone(), (b.url.clone(), b.refresh_secs())))
            .collect();
        let checks = assess(&lists, &dir, &state, &counts, clock_ready);
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks(CHECK, checks);
            Ok(())
        })
        .await;
        // Wake on an apply or a rollback (a reload keeps the sets, but a
        // new list's are new and empty), or after a round.
        let woke = tokio::time::timeout(ROUND, async {
            loop {
                match rx.recv().await {
                    Ok(v)
                        // A failed apply restores the generation before
                        // it, whose sets may be new and empty (#448).
                        if ["applied", "rolled-back", "apply-failed"]
                            .contains(&v["type"].as_str().unwrap_or_default()) =>
                    {
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
                    _ => {}
                }
            }
        })
        .await;
        if woke.is_ok() {
            // Reload every set after an apply: one rendered anew starts
            // empty, and a reload's prelude keeps only those it preserves.
            loaded.clear();
            let _ = events.send(json!({"type": "blocklists"}));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #447: a body that isn't the list isn't taken; an empty one after
    /// entries is held once.
    #[test]
    fn a_body_that_isnt_the_list_is_refused() {
        let page = blocklists::parse("<html>\n<body>Maintenance</body>\n</html>\n");
        assert!(
            refuse_body(&page, 0, false)
                .unwrap()
                .contains("nothing usable")
        );
        let empty = blocklists::parse("");
        assert!(
            refuse_body(&empty, 3305, false)
                .unwrap()
                .contains("came back empty")
        );
        assert_eq!(refuse_body(&empty, 3305, true), None, "empty again: taken");
        assert_eq!(refuse_body(&empty, 0, false), None, "never had entries");
        let list = blocklists::parse("198.51.100.7\n");
        assert_eq!(refuse_body(&list, 0, false), None);
    }

    /// #445: the back-off survives a restart, on disk beside the copy.
    #[test]
    fn the_back_off_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("x.list");
        let f = crate::filters::Failure {
            why: "429".into(),
            count: 2,
            next: Instant::now() + Duration::from_secs(3600),
        };
        save_retry(&copy, &f, b"k1");
        // Other settings or credentials since: not restored, and removed
        // (review of #487).
        assert!(restored_failure(&copy, b"k2").is_none());
        assert!(!retry_path(&copy).exists());
        save_retry(&copy, &f, b"k1");
        let back = restored_failure(&copy, b"k1").unwrap();
        let left = back.next.saturating_duration_since(Instant::now());
        assert!(
            left > Duration::from_secs(3500) && left <= Duration::from_secs(3600),
            "{left:?}"
        );
        // One that has passed is forgotten.
        std::fs::write(retry_path(&copy), format!("1 {}", hex::encode(b"k1"))).unwrap();
        assert!(restored_failure(&copy, b"k1").is_none());
    }

    /// #627: a list's new URL is due at once, however fresh the old one's
    /// copy, which goes on filtering meanwhile.
    #[test]
    fn a_new_url_is_due_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (cached(dir.path(), "a"), cached(dir.path(), "b"));
        let day = Duration::from_secs(86400);
        std::fs::write(&old, "198.51.100.1\n").unwrap();
        assert!(!due(&old, day, true));
        carry(&old, &new).unwrap();
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "198.51.100.1\n");
        assert_eq!(fetched_at(&new), fetched_at(&old));
        assert!(due(&new, day, true) && due(&new, day, false));
        assert!(!due(&old, day, true), "the old one, after a rollback");
        // Fetched.
        std::fs::remove_file(carried_path(&new)).unwrap();
        assert!(!due(&new, day, true));
        // Nothing to carry: no mark is left.
        let (none, to) = (cached(dir.path(), "c"), cached(dir.path(), "d"));
        assert!(carry(&none, &to).is_err() && !carried_path(&to).exists());
    }

    /// #627, in a pair: a copy carried over from the old URL never passes
    /// for one of the new URL's, whichever node holds it.
    #[test]
    fn a_carried_copy_is_not_the_peers_new_one() {
        let (master, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ago = |s| SystemTime::now() - Duration::from_secs(s);
        let at = |d: &tempfile::TempDir, u| cached(&d.path().join(CACHE_DIR), u);
        for d in [&master, &backup] {
            crate::kept::keep(&at(d, "a"), b"198.51.100.1\n", ago(10)).unwrap();
            carry(&at(d, "a"), &at(d, "b")).unwrap();
        }
        let b = at(&backup, "b");
        let day = Duration::from_secs(86400);
        // The master hasn't fetched the new URL, and backs off: it has no
        // copy to give, only its wait.
        let f = crate::filters::Failure {
            why: "429".into(),
            count: 1,
            next: Instant::now() + Duration::from_secs(900),
        };
        save_retry(&at(&master, "b"), &f, b"key");
        let r = copy_for_peer(master.path(), "b", None, None);
        assert!(r.fetched.is_none() && r.entries.is_none() && r.retry_in.is_some());
        // Nor to a node with no copy at all.
        let empty = tempfile::tempdir().unwrap();
        let to = at(&empty, "b");
        assert!(!take(&to, r).unwrap().held && !to.exists());
        // It fetches it, seconds after the old URL's: the backup, which
        // says it has none, gets it, and it's no longer due there.
        let m = at(&master, "b");
        crate::kept::keep(&m, b"203.0.113.9\n", ago(0)).unwrap();
        std::fs::remove_file(carried_path(&m)).unwrap();
        let r = copy_for_peer(master.path(), "b", None, None);
        assert!(due(&b, day, true));
        assert!(take(&b, r).unwrap().held);
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "203.0.113.9\n");
        assert!(!due(&b, day, true));
        // An older peer doesn't say whose copy it is: left, over a carried
        // one; taken into an empty cache, and the list still due.
        let older = || sparewall_api::BlocklistCopyReply {
            confirmed: None,
            ..copy_for_peer(master.path(), "b", None, None)
        };
        carry(&at(&backup, "a"), &b).unwrap();
        assert!(!take(&b, older()).unwrap().held);
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "198.51.100.1\n");
        assert!(take(&to, older()).unwrap().held);
        assert!(to.exists() && due(&to, day, true));
    }

    /// #410: one node of a pair fetches.
    #[test]
    fn one_node_of_a_pair_fetches() {
        let t = Duration::from_secs(600);
        let early = Duration::from_secs(10);
        use Source::*;
        // Standalone, or the master: fetch.
        assert_eq!(source(None, "fw1", None, false, None, early), Fetch);
        assert_eq!(
            source(Some("fw2"), "fw1", Some("MASTER"), true, Some("BACKUP"), t),
            Fetch
        );
        // The backup, or a node in FAULT, whose peer is the master: take.
        assert_eq!(
            source(Some("fw1"), "fw2", Some("BACKUP"), true, Some("MASTER"), t),
            Peer
        );
        assert_eq!(
            source(Some("fw2"), "fw1", Some("FAULT"), true, Some("MASTER"), t),
            Peer
        );
        // Neither master (starting, held, FAULT): the first name fetches.
        for (own, peer_role) in [
            (None, None),
            (Some("FAULT"), Some("FAULT")),
            (Some("BACKUP"), None),
        ] {
            assert_eq!(
                source(Some("fw2"), "fw1", own, true, peer_role, early),
                Fetch
            );
            assert_eq!(
                source(Some("fw1"), "fw2", own, true, peer_role, early),
                Peer
            );
        }
        // Just started, no role, no peer reached yet: neither.
        assert_eq!(source(Some("fw1"), "fw2", None, false, None, early), Defer);
        // Both master, and still reaching each other: one fetches.
        assert_eq!(
            source(Some("fw2"), "fw1", Some("MASTER"), true, Some("MASTER"), t),
            Fetch
        );
        assert_eq!(
            source(Some("fw1"), "fw2", Some("MASTER"), true, Some("MASTER"), t),
            Peer
        );
        // Just started, a backup that knows it is, before its first hello
        // (a restart, #410's cold start): waits too.
        assert_eq!(
            source(Some("fw1"), "fw2", Some("BACKUP"), false, None, early),
            Defer
        );
        // The peer can't be reached once the start is past: fetch.
        assert_eq!(source(Some("fw1"), "fw2", None, false, None, t), Fetch);
        assert_eq!(
            source(Some("fw1"), "fw2", Some("BACKUP"), false, None, t),
            Fetch
        );
    }

    /// #410: a node hands its kept copy to the peer only when it is newer
    /// than the peer's, and says when it fetched it either way.
    #[test]
    fn a_kept_copy_goes_to_the_peer_when_newer() {
        let dir = tempfile::tempdir().unwrap();
        let url = "https://lists.example/x.txt";
        let none = copy_for_peer(dir.path(), url, None, None);
        assert!(none.fetched.is_none() && none.age.is_none() && none.entries.is_none());
        let path = cached(&dir.path().join(CACHE_DIR), url);
        let when = SystemTime::now() - Duration::from_secs(600);
        let unix = when
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        crate::kept::keep(&path, b"198.51.100.7\n", when).unwrap();
        let fresh = copy_for_peer(dir.path(), url, None, None);
        assert_eq!(fresh.fetched, Some(unix));
        assert!(fresh.age.is_some_and(|a| (600..610).contains(&a)));
        assert_eq!(fresh.entries.as_deref(), Some("198.51.100.7\n"));
        // By ages (#449): the caller's copy is older, or as new or newer.
        assert!(
            copy_for_peer(dir.path(), url, Some(0), Some(3600))
                .entries
                .is_some()
        );
        assert!(
            copy_for_peer(dir.path(), url, Some(0), Some(60))
                .entries
                .is_none()
        );
        // The same fetch, a few seconds younger after its trip: not sent
        // back, or the two nodes would trade it every round.
        assert!(
            copy_for_peer(dir.path(), url, Some(0), Some(615))
                .entries
                .is_none()
        );
        // An older caller, by its Unix time.
        assert!(
            copy_for_peer(dir.path(), url, Some(unix - 60), None)
                .entries
                .is_some()
        );
        let same = copy_for_peer(dir.path(), url, Some(unix), None);
        assert_eq!((same.fetched, same.entries), (Some(unix), None));
    }

    /// #464: the master says how long it is backing off, so the backup
    /// knows if it takes over; with or without a copy to give.
    #[test]
    fn the_masters_backoff_goes_with_its_answer() {
        let dir = tempfile::tempdir().unwrap();
        let url = "https://lists.example/z.txt";
        let path = cached(&dir.path().join(CACHE_DIR), url);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(copy_for_peer(dir.path(), url, None, None).retry_in, None);
        // Refused, with no copy yet: told to wait two hours.
        let f = crate::filters::Failure {
            why: "429".into(),
            count: 1,
            next: Instant::now() + Duration::from_secs(7200),
        };
        save_retry(&path, &f, b"k");
        let r = copy_for_peer(dir.path(), url, None, None);
        assert!(r.fetched.is_none());
        assert!(
            r.retry_in.is_some_and(|s| (7190..=7200).contains(&s)),
            "{r:?}"
        );
        // A wait that has passed isn't one.
        std::fs::write(retry_path(&path), "1 6b").unwrap();
        assert_eq!(copy_for_peer(dir.path(), url, None, None).retry_in, None);
    }

    /// Review of #487: the round the backup stops waiting for the
    /// master's first copy, a wait it takes from the master then holds
    /// the fetch.
    #[test]
    fn a_wait_taken_this_round_holds_the_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("y.list");
        let now = Instant::now();
        let mut failed = None;
        assert!(may_fetch(true, false, failed.as_ref(), now));
        adopt_backoff(&mut failed, &path, b"k", "fw1", Some(3600), false);
        assert!(!may_fetch(true, false, failed.as_ref(), now));
        assert!(!may_fetch(true, true, None, now));
        assert!(!may_fetch(false, false, None, now));
    }

    /// Review of #487: a kept back-off for other settings (after a
    /// restart with new credentials) is removed, not told to the peer.
    #[test]
    fn a_stale_backoff_is_removed_not_reported() {
        let dir = tempfile::tempdir().unwrap();
        let url = "https://lists.example/w.txt";
        let path = cached(&dir.path().join(CACHE_DIR), url);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let f = crate::filters::Failure {
            why: "429".into(),
            count: 1,
            next: Instant::now() + Duration::from_secs(7200),
        };
        save_retry(&path, &f, b"old");
        assert!(
            copy_for_peer(dir.path(), url, None, None)
                .retry_in
                .is_some()
        );
        assert!(restored_failure(&path, b"new").is_none());
        assert!(!retry_path(&path).exists());
        assert_eq!(copy_for_peer(dir.path(), url, None, None).retry_in, None);
        // Its own settings: kept.
        save_retry(&path, &f, b"new");
        assert!(restored_failure(&path, b"new").is_some());
        assert!(retry_path(&path).exists());
    }

    /// #464: the backup takes the master's wait as its own, on disk too,
    /// never shortening its own.
    #[test]
    fn the_backup_adopts_the_masters_wait() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.list");
        let mut failed = None;
        adopt_backoff(&mut failed, &path, b"k", "fw1", Some(3600), true);
        let f = failed.clone().expect("adopted");
        assert!(f.why.contains("fw1"));
        assert!(f.next > Instant::now() + Duration::from_secs(3500));
        // Kept for a restart, under this node's own key.
        assert!(restored_failure(&path, b"k").is_some());
        // A shorter wait from the master doesn't shorten it.
        adopt_backoff(&mut failed, &path, b"k", "fw1", Some(60), true);
        assert_eq!(failed.as_ref().map(|x| x.next), Some(f.next));
        // The master no longer waits, and its copy is held: none here.
        adopt_backoff(&mut failed, &path, b"k", "fw1", None, true);
        assert!(failed.is_none());
        assert!(!retry_path(&path).exists());
        // Without the master's copy, this node's own back-off stands.
        let own = crate::filters::Failure {
            why: "own".into(),
            count: 2,
            next: Instant::now() + Duration::from_secs(900),
        };
        failed = Some(own.clone());
        adopt_backoff(&mut failed, &path, b"k", "fw1", None, false);
        assert_eq!(failed.map(|x| x.why), Some("own".to_string()));
        // Absurd waits are capped as a Retry-After is.
        let mut capped = None;
        adopt_backoff(&mut capped, &path, b"k", "fw1", Some(i64::MAX), true);
        assert!(capped.unwrap().next <= Instant::now() + crate::filters::MAX_RETRY_AFTER);
    }

    /// #449: the backup's clock is a day ahead of the master's. By Unix
    /// times, the master's newer copy looked older than the backup's;
    /// by ages it is newer, and the backup stamps it by its own clock.
    #[test]
    fn copies_go_by_age_whatever_the_clocks_offset() {
        let master = tempfile::tempdir().unwrap();
        let url = "https://lists.example/y.txt";
        let now = SystemTime::now();
        let day = Duration::from_secs(86_400);
        // The master fetched a minute ago, by its clock.
        crate::kept::keep(
            &cached(&master.path().join(CACHE_DIR), url),
            b"203.0.113.9\n",
            now - Duration::from_secs(60),
        )
        .unwrap();
        // The backup's copy: an hour old by its clock, which reads a day
        // ahead, so its Unix time is later than the master's newer copy.
        let backup_have = now + day - Duration::from_secs(3600);
        let have = backup_have
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let r = copy_for_peer(master.path(), url, Some(have), Some(3600));
        assert!(r.entries.is_some(), "the master's minute-old copy is newer");
        // Stamped by the backup's clock: a minute before its now.
        let backup_now = now + day;
        let at = crate::kept::fetched_ago(r.age.unwrap(), backup_now);
        assert!(backup_now.duration_since(at).unwrap() < Duration::from_secs(70));
    }

    #[test]
    fn a_set_is_flushed_and_refilled_in_one_script() {
        let els: Vec<String> = (0..5000)
            .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
            .collect();
        let s = load_script("bl_x_4", &els);
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines[0], "flush set inet sparewall bl_x_4");
        assert_eq!(lines.len(), 3, "flush, then 4096 and 904");
        assert!(lines[1].starts_with("add element inet sparewall bl_x_4 { 10.0.0.0/24, "));
        assert_eq!(
            load_script("bl_x_6", &[]),
            "flush set inet sparewall bl_x_6\n"
        );
    }

    /// #603: a list that covers an inside network says so, and one as
    /// wide as a default route is degraded.
    #[test]
    fn a_list_that_covers_the_inside_says_so() {
        let text = include_str!("../../../examples/standalone.yaml");
        let doc = sparewall_config::parse(text, sparewall_config::Format::Yaml).unwrap();
        let p = blocklists::parse("10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n192.0.2.0/24\n");
        let inside = covered(&doc, &p);
        assert!(
            !inside.is_empty() && !inside.contains(&"wan".to_string()),
            "{inside:?}"
        );
        assert_eq!(too_wide(&p), None);
        assert!(covered(&doc, &blocklists::parse("203.0.113.77\n")).is_empty());
        assert_eq!(
            too_wide(&blocklists::parse("0.0.0.0/0\n")).as_deref(),
            Some("0.0.0.0/0")
        );
        assert_eq!(
            too_wide(&blocklists::parse("::/0\n")).as_deref(),
            Some("::/0")
        );
        assert_eq!(too_wide(&blocklists::parse("224.0.0.0/3\n")), None);

        let dir = tempfile::tempdir().unwrap();
        let url = "https://a.example/l".to_string();
        std::fs::write(cached(dir.path(), &url), "10.0.0.0/8\n").unwrap();
        let lists = [("a".to_string(), (url, 3600))].into();
        let counts = [("a".to_string(), 1)].into();
        let check = |s: State| {
            assess(
                &lists,
                dir.path(),
                &[("a".to_string(), s)].into(),
                &counts,
                true,
            )
            .remove(0)
        };
        let c = check(State {
            covers: vec!["users".into()],
            ..State::default()
        });
        assert_eq!(c.level, Level::Ok, "{}", c.message);
        assert!(c.message.contains("it covers users"), "{}", c.message);
        let c = check(State {
            wide: Some("0.0.0.0/0".into()),
            ..State::default()
        });
        assert_eq!(c.level, Level::Degraded);
        assert!(c.message.contains("0.0.0.0/0"), "{}", c.message);
    }

    #[test]
    fn health_by_list() {
        let dir = std::env::temp_dir().join(format!("sw-bl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lists: BTreeMap<String, (String, u64)> = [
            ("a".to_string(), ("https://a.example/l".to_string(), 3600)),
            ("b".to_string(), ("https://b.example/l".to_string(), 3600)),
        ]
        .into();
        std::fs::write(cached(&dir, "https://a.example/l"), "192.0.2.1/32\n").unwrap();
        let counts: BTreeMap<String, usize> = [("a".to_string(), 1)].into();
        let mut state: BTreeMap<String, State> = BTreeMap::new();
        let ok = assess(&lists, &dir, &state, &counts, true);
        assert_eq!(ok[0].level, Level::Ok, "{}", ok[0].message);
        assert!(
            ok[0].message.contains("a: 1 entries") && ok[0].message.contains("b: not fetched yet")
        );
        state.insert(
            "b".into(),
            State {
                failed: Some(crate::filters::Failure {
                    why: "403 Forbidden".into(),
                    count: 1,
                    next: Instant::now(),
                }),
                ..State::default()
            },
        );
        let bad = assess(&lists, &dir, &state, &counts, true);
        assert_eq!(bad[0].level, Level::Degraded);
        assert!(
            bad[0].message.contains("b: never fetched (403 Forbidden)"),
            "{}",
            bad[0].message
        );
        // A set that keeps failing to load is health's: once is an apply
        // on its way.
        state.insert(
            "a".into(),
            State {
                load_failures: (1, "No such file or directory".into()),
                ..State::default()
            },
        );
        state.remove("b");
        assert_eq!(
            assess(&lists, &dir, &state, &counts, true)[0].level,
            Level::Ok
        );
        state.get_mut("a").unwrap().load_failures.0 = 2;
        let unloaded = assess(&lists, &dir, &state, &counts, true);
        assert_eq!(unloaded[0].level, Level::Degraded);
        assert!(
            unloaded[0]
                .message
                .contains("a: not loaded (No such file or directory)")
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
