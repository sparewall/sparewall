//! DNS filters (#74): fetch each filter's lists, keep the last good copy
//! of each under the state directory, and give the resolver each view's
//! blocked names, in the dotfile its configuration includes
//! ([`sparewall_config::filters::view_file`]). Unbound is reloaded when a
//! view's names change.
//!
//! Every node fetches for itself, master or backup: both answer queries.
//! A list that can't be fetched keeps its last copy; with none, its names
//! are simply not blocked, and DNS never waits for a list.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sparewall_config::Document;
use sparewall_config::filters::{self, MAX_LIST_BYTES, Names, View};
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

const ROUND: Duration = Duration::from_secs(300);
/// After a failed fetch, how long until the next try.
const RETRY: Duration = Duration::from_secs(900);
const FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const DNS_DIR: &str = "/run/sparewall/dns";
const CACHE_DIR: &str = "dns-filters";

/// Where a list's last good copy is kept: its names, one per line.
fn cached(dir: &Path, url: &str) -> PathBuf {
    let h = Sha256::digest(url.as_bytes());
    dir.join(format!("{}.list", hex::encode(&h[..16])))
}

use crate::kept::age;

/// Each list the document's filters name, with the shortest `refresh` of
/// the filters that name it.
fn lists(doc: &Document) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for f in doc
        .dns
        .iter()
        .filter(|d| d.enabled)
        .flat_map(|d| d.filters.values())
    {
        for u in &f.lists {
            let r = f.refresh_secs();
            out.entry(u.clone())
                .and_modify(|x| *x = (*x).min(r))
                .or_insert(r);
        }
    }
    out
}

/// The names in a list's saved copy, read a line at a time: it may be from
/// before the limit on what is kept (#685).
fn saved(p: &Path) -> impl Iterator<Item = String> {
    std::fs::File::open(p)
        .into_iter()
        .flat_map(|f| std::io::BufReader::new(f).lines().map_while(Result::ok))
        .filter(|l| !l.trim().is_empty())
}

/// A view's file: its blocked names as Unbound zones, at most `max`, with
/// how many those are, and whether any were left out.
fn view_body(doc: &Document, v: &View, cache: &Path, max: usize) -> (String, usize, bool) {
    let Some(d) = &doc.dns else {
        return (String::new(), 0, false);
    };
    let mut names = Names::of_view();
    let mut allow: Vec<String> = Vec::new();
    let of = || v.filters.iter().filter_map(|f| d.filters.get(f));
    // The document's own names first: a list can't crowd them out.
    for f in of() {
        f.block
            .iter()
            .for_each(|n| names.add(&filters::normalize(n)));
        allow.extend(f.allow.iter().cloned());
    }
    for u in of().flat_map(|f| &f.lists) {
        saved(&cached(cache, u)).for_each(|n| names.add(&n));
    }
    let left_out = names.left_out > 0;
    let (kept, dropped) = filters::compact(&mut names, &allow, max);
    let mut body = String::with_capacity(kept.iter().map(|n| n.len() + 36).sum());
    for n in &kept {
        body.push_str("    local-zone: \"");
        body.push_str(n);
        body.push_str(".\" always_nxdomain\n");
    }
    (body, kept.len(), left_out || dropped > 0)
}

/// Write each view's file, and remove those of views no longer wanted.
/// Whether anything changed.
fn sync_views(doc: Option<&Document>, cache: &Path, dir: &Path) -> (bool, Vec<String>) {
    let write = |p: &Path, body: &str| {
        sparewall_core::store::write_atomic(p, body.as_bytes()).map_err(|e| e.to_string())
    };
    sync_views_with(doc, cache, dir, filters::MAX_NAMES_IN_ALL, &write)
}

/// [`sync_views`], with at most `room` names in all the files together.
/// The files that shrink are written first: one that can't be written
/// keeps its old names, and those that grow then grow by that much less.
/// None of those shrinks for it: that write may fail as well.
fn sync_views_with(
    doc: Option<&Document>,
    cache: &Path,
    dir: &Path,
    mut room: usize,
    write: &dyn Fn(&Path, &str) -> Result<(), String>,
) -> (bool, Vec<String>) {
    let views = doc.map(filters::views).unwrap_or_default();
    let mut changed = false;
    let mut full = Vec::new();
    let mut keep = BTreeSet::new();
    // Names in files that couldn't be made smaller, past what they'd have.
    let mut over = 0;
    let mut put = |v: &View, p: &Path, body: &str, full: &mut Vec<String>| match write(p, body) {
        Ok(()) => {
            changed = true;
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, view = v.name, "cannot write a DNS filter's names");
            full.push(format!("{}: cannot write its names: {e}", v.name));
            false
        }
    };
    let cut = |v: &View, kept: usize| {
        format!(
            "{}: its lists hold more names than a node takes, so some aren't blocked ({kept} are)",
            v.name
        )
    };
    let mut grow = Vec::new();
    for v in &views {
        let Some(doc) = doc else { break };
        let file = filters::view_file(&v.name);
        let p = dir.join(&file);
        keep.insert(file);
        let (body, kept, left_out) = view_body(doc, v, cache, room.min(filters::MAX_NAMES));
        room -= kept;
        let (same, had) = match std::fs::read_to_string(&p) {
            Ok(old) => (old == body, old.lines().count()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, 0),
            // It may hold as many as a view can.
            Err(_) => (false, filters::MAX_NAMES),
        };
        if !same && kept > had {
            // Its body isn't held meanwhile: they may be large.
            grow.push((doc, v, p, had, kept));
            continue;
        }
        if left_out {
            full.push(cut(v, kept));
        }
        if !same && !put(v, &p, &body, &mut full) {
            over += had - kept;
        }
    }
    for (doc, v, p, had, planned) in grow {
        let less = over.min(planned - had);
        over -= less;
        let (body, kept, left_out) = view_body(doc, v, cache, planned - less);
        if left_out {
            full.push(cut(v, kept));
        }
        put(v, &p, &body, &mut full);
    }
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(".filter-") && name.ends_with(".conf") && !keep.contains(&name) {
            let _ = std::fs::remove_file(e.path());
            changed = true;
        }
    }
    (changed, full)
}

/// Where a redirect from `at` to `loc` goes, resolving a relative
/// reference as RFC 3986 says (`ads.txt`, `../v2/ads.txt`, `/x`,
/// `//host/x`, `?v=2`). Never from HTTPS to plain HTTP: the list would
/// lose the protection the document asked for.
fn redirect(at: &str, loc: &str) -> Result<String, String> {
    let (scheme, rest) = at.split_once("://").ok_or("not a URL")?;
    let (authority, path_q) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    let base_path = path_q.split(['?', '#']).next().unwrap_or("/");
    let loc = loc.split('#').next().unwrap_or("");
    let next = if loc.starts_with("https://") || loc.starts_with("http://") {
        loc.to_string()
    } else if let Some(r) = loc.strip_prefix("//") {
        format!("{scheme}://{r}")
    } else if loc.is_empty() {
        return Err("to an empty location".into());
    } else if loc.starts_with('?') {
        format!("{scheme}://{authority}{base_path}{loc}")
    } else {
        let (lpath, query) = match loc.find('?') {
            Some(i) => loc.split_at(i),
            None => (loc, ""),
        };
        if lpath.contains(':') && !lpath.starts_with('/') && !lpath.contains('/') {
            return Err(format!("to {loc:?}, which isn't HTTP"));
        }
        let merged = if lpath.starts_with('/') {
            lpath.to_string()
        } else {
            let dir = &base_path[..=base_path.rfind('/').unwrap_or(0)];
            format!("{dir}{lpath}")
        };
        format!("{scheme}://{authority}{}{query}", remove_dots(&merged))
    };
    if scheme == "https" && !next.starts_with("https://") {
        return Err(format!("to {next:?}, which isn't HTTPS"));
    }
    Ok(next)
}

/// A path without its `.` and `..` segments (RFC 3986, 5.2.4).
fn remove_dots(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segs: Vec<&str> = path.split('/').skip(1).collect();
    for (i, seg) in segs.iter().enumerate() {
        let last = i + 1 == segs.len();
        match *seg {
            "." => {
                if last {
                    out.push("");
                }
            }
            ".." => {
                out.pop();
                if last {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    format!("/{}", out.join("/"))
}

/// The body at `url`, following up to five redirects; at most
/// [`MAX_LIST_BYTES`].
async fn fetch(url: &str) -> Result<String, FetchError> {
    fetch_with(url, None).await
}

/// After a refusal (429, 503), the first wait: a publisher that limits
/// requests isn't asked again soon (#426).
const REFUSED_RETRY: Duration = Duration::from_secs(3600);
/// The longest a `Retry-After` is honoured for.
/// How long a copy no filter names is kept (#444).
const RETIRE: Duration = Duration::from_secs(24 * 3600);
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(7 * 24 * 3600);

/// Why a fetch failed (#426): the reply, with what the publisher said of
/// its limits, and whether it refused the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FetchError {
    pub why: String,
    /// The publisher's `Retry-After`.
    pub retry_after: Option<Duration>,
    /// It refused the request (429 Too Many Requests, 503 Service
    /// Unavailable), rather than the network failing.
    pub refused: bool,
}

impl FetchError {
    pub(crate) fn other(why: impl Into<String>) -> FetchError {
        FetchError {
            why: why.into(),
            retry_after: None,
            refused: false,
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// A `Retry-After` value: seconds, or an HTTP date (RFC 9110), from `now`.
fn retry_after(v: &str, now: jiff::Timestamp) -> Option<Duration> {
    let v = v.trim();
    if let Ok(s) = v.parse::<u64>() {
        return Some(Duration::from_secs(s).min(MAX_RETRY_AFTER));
    }
    let at = jiff::fmt::rfc2822::parse(v).ok()?.timestamp();
    let secs = at.as_second() - now.as_second();
    Some(Duration::from_secs(secs.max(0) as u64).min(MAX_RETRY_AFTER))
}

/// A list that keeps failing (#426): how many times in a row, why, and
/// when to try again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub why: String,
    pub count: u32,
    pub next: Instant,
}

/// The failure after `prev` (if the list failed before too): the wait
/// doubles with each failure in a row, from 15 minutes (an hour after a
/// refusal) up to the list's `refresh`, so a list that can't be fetched
/// settles at about its normal schedule, and never comes before what
/// the publisher asked (`Retry-After`).
pub(crate) fn next_failure(
    prev: Option<&Failure>,
    e: &FetchError,
    refresh: Duration,
    now: Instant,
) -> Failure {
    let count = prev.map_or(1, |p| p.count.saturating_add(1));
    let base = if e.refused { REFUSED_RETRY } else { RETRY };
    let backoff = base
        .saturating_mul(1 << (count - 1).min(16))
        .min(refresh.max(base));
    let wait = e.retry_after.map_or(backoff, |r| r.max(backoff));
    Failure {
        why: e.why.clone(),
        count,
        next: now + wait,
    }
}

/// The authority (`host[:port]`) of a URL.
fn authority(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or_default()
}

/// [`fetch`], sending `auth` (an `Authorization` value) to `url`'s host
/// only: a redirect elsewhere goes without it (#379).
pub(crate) async fn fetch_with(url: &str, auth: Option<&str>) -> Result<String, FetchError> {
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(crate::crypto_provider())
        .map_err(|e| FetchError::other(format!("no trusted certificates: {e}")))?
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Empty<Bytes>> = Client::builder(TokioExecutor::new()).build(https);
    let mut at = url.to_string();
    for _ in 0..5 {
        let mut req = hyper::Request::get(&at).header(hyper::header::USER_AGENT, "sparewall");
        if let Some(a) = auth
            && authority(&at) == authority(url)
            && at.starts_with("https://")
        {
            req = req.header(hyper::header::AUTHORIZATION, a);
        }
        let req = req
            .body(Empty::new())
            .map_err(|e| FetchError::other(e.to_string()))?;
        let resp = tokio::time::timeout(FETCH_TIMEOUT, client.request(req))
            .await
            .map_err(|_| FetchError::other("timed out"))?
            .map_err(|e| FetchError::other(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .ok_or_else(|| FetchError::other(format!("{status} with no location")))?;
            at = redirect(&at, loc).map_err(|e| FetchError::other(format!("{status}: {e}")))?;
            continue;
        }
        if !status.is_success() {
            // What the publisher said of its limits, for the journal and
            // for when to ask again (#426).
            let said: Vec<String> = resp
                .headers()
                .iter()
                .filter(|(k, _)| {
                    let k = k.as_str();
                    k == "retry-after" || k.starts_with("x-ratelimit") || k.starts_with("ratelimit")
                })
                .filter_map(|(k, v)| Some(format!("{k}: {}", v.to_str().ok()?)))
                .collect();
            let retry = resp
                .headers()
                .get(hyper::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| retry_after(v, jiff::Timestamp::now()));
            let why = if said.is_empty() {
                status.to_string()
            } else {
                format!("{status} ({})", said.join("; "))
            };
            return Err(FetchError {
                why,
                retry_after: retry,
                refused: status == hyper::StatusCode::TOO_MANY_REQUESTS
                    || status == hyper::StatusCode::SERVICE_UNAVAILABLE,
            });
        }
        let body = tokio::time::timeout(
            FETCH_TIMEOUT,
            Limited::new(resp.into_body(), MAX_LIST_BYTES).collect(),
        )
        .await
        .map_err(|_| FetchError::other("timed out"))?
        .map_err(|e| FetchError::other(format!("{e} (at most {} MiB)", MAX_LIST_BYTES >> 20)))?
        .to_bytes();
        return Ok(String::from_utf8_lossy(&body).into_owned());
    }
    Err(FetchError::other("too many redirects"))
}

async fn reload_resolver() {
    let unit = sparewall_render::unbound::UNIT;
    let active = tokio::process::Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !active {
        return;
    }
    let ok = tokio::process::Command::new("systemctl")
        .args(["reload", unit])
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !ok {
        tracing::warn!("cannot reload the resolver after its DNS filters changed");
    }
}

/// Health: lists with no copy, or one older than three refreshes, and
/// views past the most names.
fn assess(
    wanted: &BTreeMap<String, u64>,
    cache: &Path,
    failed: &BTreeMap<String, Failure>,
    full: Vec<String>,
    clock_ready: bool,
) -> Vec<Check> {
    let mut stale = full;
    for (u, refresh) in wanted {
        let why = failed
            .get(u)
            .map(|f| format!(" ({})", f.why))
            .unwrap_or_default();
        match age(&cached(cache, u)) {
            None if failed.contains_key(u) => stale.push(format!("{u}: never fetched{why}")),
            // Not judged by a clock that may be wrong (#449).
            Some(a) if clock_ready && a.as_secs() > 3 * refresh => stale.push(format!(
                "{u}: last fetched {} h ago{why}",
                a.as_secs() / 3600
            )),
            _ => {}
        }
    }
    if stale.is_empty() {
        vec![]
    } else {
        vec![Check::new("dns-filters", Level::Degraded, stale.join("; "))]
    }
}

pub async fn filter_loop(core: Core, events: broadcast::Sender<Value>, state: PathBuf) {
    let cache = state.join(CACHE_DIR);
    let dir = Path::new(DNS_DIR);
    let mut rx = events.subscribe();
    let mut failed: BTreeMap<String, Failure> = BTreeMap::new();
    // Lists that came back empty once after having names (#447), and
    // copies no filter names, since when (#444).
    let mut empty_held: BTreeSet<String> = BTreeSet::new();
    let mut retired: BTreeMap<PathBuf, Instant> = BTreeMap::new();
    let mut clock = crate::kept::Clock::new();
    loop {
        let doc = with_core_raw(&core, &events, |c| c.active_document())
            .await
            .ok()
            .flatten();
        let wanted = doc.as_ref().map(lists).unwrap_or_default();
        failed.retain(|u, _| wanted.contains_key(u));
        let clock_ready = !wanted.is_empty() && clock.ready().await;
        for (u, refresh) in &wanted {
            let p = cached(&cache, u);
            if clock_ready {
                crate::kept::settle(&p, SystemTime::now());
            }
            let due = crate::kept::due(&p, Duration::from_secs(*refresh), clock_ready);
            let waiting = failed.get(u).is_some_and(|f| Instant::now() < f.next);
            if !due || waiting {
                continue;
            }
            // A body that isn't a list, and a copy that can't be kept, count
            // as failed fetches: back off (#446, #447).
            let had = saved(&p).count();
            let got = fetch(u).await.and_then(|text| {
                let names = filters::parse_list(&text);
                if names.left_out > 0 {
                    tracing::warn!(
                        list = u,
                        kept = names.len(),
                        "a DNS filter list holds more names than a node takes: kept the first"
                    );
                }
                let lines = text
                    .lines()
                    .filter(|l| {
                        let l = l.trim();
                        !l.is_empty() && !l.starts_with('#') && !l.starts_with('!')
                    })
                    .count();
                if names.is_empty() && lines > 0 {
                    return Err(FetchError::other(format!(
                        "nothing usable in the answer: {lines} lines that aren't names (an error page?); kept the last copy"
                    )));
                }
                if names.is_empty() && had > 0 && !empty_held.contains(u) {
                    empty_held.insert(u.clone());
                    return Err(FetchError::other(format!(
                        "the list came back empty after {had} names; kept the last copy (taken if it is empty again)"
                    )));
                }
                drop(text);
                let mut body = String::new();
                for n in names.iter() {
                    body.push_str(n);
                    body.push('\n');
                }
                sparewall_core::store::write_atomic(&p, body.as_bytes())
                    .map(|()| names.len())
                    .map_err(|e| FetchError::other(format!("cannot keep the copy: {e}")))
            });
            match got {
                Ok(n) => {
                    tracing::info!(list = u, names = n, "fetched a DNS filter list");
                    failed.remove(u);
                    empty_held.remove(u);
                }
                Err(e) => {
                    let f = next_failure(
                        failed.get(u),
                        &e,
                        Duration::from_secs(*refresh),
                        Instant::now(),
                    );
                    tracing::warn!(
                        list = u,
                        error = %e,
                        failures = f.count,
                        retry_in_min = (f.next - Instant::now()).as_secs() / 60,
                        "cannot fetch a DNS filter list"
                    );
                    failed.insert(u.clone(), f);
                }
            }
        }
        // Lists no filter names any more: kept a day, so a change that's
        // rolled back or not confirmed still has them (#444).
        let keep: BTreeSet<PathBuf> = wanted.keys().map(|u| cached(&cache, u)).collect();
        for e in std::fs::read_dir(&cache).into_iter().flatten().flatten() {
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
        let (changed, full) = sync_views(doc.as_ref(), &cache, dir);
        if changed {
            reload_resolver().await;
            let _ = events.send(json!({"type": "dns-filters"}));
        }
        let checks = assess(&wanted, &cache, &failed, full, clock_ready);
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks("dns-filters", checks);
            Ok(())
        })
        .await;
        // Wake on an apply or a rollback, or after a round.
        let _ = tokio::time::timeout(ROUND, async {
            loop {
                match rx.recv().await {
                    Ok(v)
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #426: the wait doubles with each failure in a row, from 15 minutes
    /// (an hour after a refusal) up to the list's refresh, and is never
    /// shorter than the publisher's Retry-After.
    #[test]
    fn failures_back_off() {
        let now = Instant::now();
        let refresh = Duration::from_secs(2 * 3600);
        let net = FetchError::other("timed out");
        let mut f = None;
        let mut waits = vec![];
        for _ in 0..5 {
            let n = next_failure(f.as_ref(), &net, refresh, now);
            waits.push((n.next - now).as_secs() / 60);
            f = Some(n);
        }
        assert_eq!(waits, [15, 30, 60, 120, 120]);
        assert_eq!(f.unwrap().count, 5);
        let refused = FetchError {
            why: "429 Too Many Requests".into(),
            retry_after: None,
            refused: true,
        };
        let n = next_failure(None, &refused, refresh, now);
        assert_eq!((n.next - now).as_secs() / 60, 60);
        // Retry-After longer than the backoff, even past the refresh.
        let later = FetchError {
            retry_after: Some(Duration::from_secs(6 * 3600)),
            ..refused.clone()
        };
        let n = next_failure(None, &later, refresh, now);
        assert_eq!((n.next - now).as_secs() / 3600, 6);
        // A refresh shorter than the first wait doesn't shorten it.
        let n = next_failure(None, &refused, Duration::from_secs(900), now);
        assert_eq!((n.next - now).as_secs() / 60, 60);
    }

    #[test]
    fn retry_after_reads_seconds_and_dates() {
        let now: jiff::Timestamp = "2026-11-29T12:00:00Z".parse().unwrap();
        assert_eq!(retry_after("120", now), Some(Duration::from_secs(120)));
        assert_eq!(
            retry_after("Sun, 29 Nov 2026 14:00:00 GMT", now),
            Some(Duration::from_secs(7200))
        );
        assert_eq!(
            retry_after("Sun, 29 Nov 2026 11:00:00 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(retry_after("99999999", now), Some(MAX_RETRY_AFTER));
        assert_eq!(retry_after("soon", now), None);
    }

    fn doc(filters: Value) -> Document {
        let text = include_str!("../../../examples/standalone.yaml");
        let mut v = sparewall_config::to_value(
            &sparewall_config::parse(text, sparewall_config::Format::Yaml).unwrap(),
        );
        sparewall_config::merge_patch(&mut v, &json!({"dns": {"filters": filters}}));
        sparewall_config::from_value(v).unwrap()
    }

    #[test]
    fn views_get_their_lists_blocks_and_allows() {
        let tmp = std::env::temp_dir().join(format!("sw-filters-{}", std::process::id()));
        let (cache, dir) = (tmp.join("cache"), tmp.join("dns"));
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let d = doc(json!({
            "ads": {"networks": ["users", "guests"], "lists": ["https://l.example/a"],
                "allow": ["ok.example.com"]},
            "kids": {"networks": ["users"], "block": ["Games.example."]},
        }));
        std::fs::write(
            cached(&cache, "https://l.example/a"),
            "ads.example.com\nx.ads.example.com\nok.example.com\nsub.ok.example.com\n",
        )
        .unwrap();
        std::fs::write(dir.join(".filter-gone.conf"), "x").unwrap();
        std::fs::write(dir.join("unbound.conf"), "x").unwrap();
        let (changed, full) = sync_views(Some(&d), &cache, &dir);
        assert!(changed && full.is_empty());
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
        assert_eq!(
            read(".filter-ads.conf"),
            "    local-zone: \"ads.example.com.\" always_nxdomain\n"
        );
        assert_eq!(
            read(".filter-ads+kids.conf"),
            "    local-zone: \"ads.example.com.\" always_nxdomain\n    local-zone: \"games.example.\" always_nxdomain\n"
        );
        assert!(!dir.join(".filter-gone.conf").exists());
        assert!(dir.join("unbound.conf").exists());
        // Nothing new: nothing to reload.
        assert!(!sync_views(Some(&d), &cache, &dir).0);
        // No filters: every view's file goes.
        assert!(sync_views(None, &cache, &dir).0);
        assert!(!dir.join(".filter-ads.conf").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Two lists that are only too long together, and the document's own
    /// names among them.
    #[test]
    fn a_view_is_cut_at_its_limit() {
        let tmp = std::env::temp_dir().join(format!("sw-filters-max-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let d = doc(json!({
            "ads": {"networks": ["users"], "lists": ["https://l.example/a", "https://l.example/b"]},
        }));
        std::fs::write(
            cached(&tmp, "https://l.example/a"),
            "a.example\nb.example\n",
        )
        .unwrap();
        std::fs::write(
            cached(&tmp, "https://l.example/b"),
            "b.example\n\nc.example\n",
        )
        .unwrap();
        let v = &filters::views(&d)[0];
        let (_, kept, left_out) = view_body(&d, v, &tmp, 3);
        assert_eq!((kept, left_out), (3, false));
        let (body, kept, left_out) = view_body(&d, v, &tmp, 2);
        assert_eq!((kept, left_out), (2, true));
        assert!(!body.contains("c.example"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A file that can't be made smaller keeps its names, which the others
    /// don't get then: no more in all than the limit, whatever fails.
    #[test]
    fn views_stay_within_their_limit_when_a_write_fails() {
        let tmp = std::env::temp_dir().join(format!("sw-filters-room-{}", std::process::id()));
        let (cache, dir) = (tmp.join("cache"), tmp.join("dns"));
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let d = doc(json!({
            "a": {"networks": ["users"], "lists": ["https://l.example/a"]},
            "b": {"networks": ["guests"], "lists": ["https://l.example/b"]},
            "c": {"networks": ["mgmt"], "lists": ["https://l.example/c"]},
        }));
        let list = |u: &str, n: usize| {
            let names: String = (0..n).map(|i| format!("n{i}.example\n")).collect();
            std::fs::write(cached(&cache, &format!("https://l.example/{u}")), names).unwrap();
        };
        let counts = || {
            ["a", "b", "c"].map(|v| {
                let f = std::fs::read_to_string(dir.join(filters::view_file(v)));
                f.map_or(0, |f| f.lines().count())
            })
        };
        let sync = |fail: &[&str]| {
            let write = |p: &Path, body: &str| {
                if fail.iter().any(|f| p.ends_with(filters::view_file(f))) {
                    return Err("no space left".to_string());
                }
                std::fs::write(p, body).map_err(|e| e.to_string())
            };
            sync_views_with(Some(&d), &cache, &dir, 6, &write)
        };
        list("a", 2);
        list("c", 4);
        assert_eq!(sync(&[]), (true, vec![]));
        assert_eq!(counts(), [2, 0, 4]);
        // a and b grow, and c has to shrink, but can't.
        list("a", 3);
        list("b", 3);
        let (_, full) = sync(&["c"]);
        assert_eq!(counts(), [2, 0, 4]);
        assert!(full.iter().any(|f| f.contains("no space left")), "{full:?}");
        // Nor can a be written, which then keeps its own.
        sync(&["c", "a"]);
        assert_eq!(counts(), [2, 0, 4]);
        // Once they can, each gets its share.
        assert!(sync(&[]).0);
        assert_eq!(counts(), [3, 3, 0]);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stale_and_missing_lists_degrade_health() {
        let tmp = std::env::temp_dir().join(format!("sw-filters-h-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let mut wanted = BTreeMap::new();
        wanted.insert("https://l.example/a".to_string(), 3600);
        wanted.insert("https://l.example/b".to_string(), 3600);
        std::fs::write(cached(&tmp, "https://l.example/b"), "x.example\n").unwrap();
        // Not tried yet: nothing to say.
        assert!(assess(&wanted, &tmp, &BTreeMap::new(), vec![], true).is_empty());
        let mut failed = BTreeMap::new();
        failed.insert(
            "https://l.example/a".to_string(),
            Failure {
                why: "404 Not Found".to_string(),
                count: 1,
                next: Instant::now(),
            },
        );
        let c = assess(&wanted, &tmp, &failed, vec![], true);
        assert_eq!(c.len(), 1);
        assert_eq!(
            c[0].message,
            "https://l.example/a: never fetched (404 Not Found)"
        );
        // A copy three refreshes old is stale, but only by a clock that
        // can be trusted (#449).
        failed.clear();
        crate::kept::keep(
            &cached(&tmp, "https://l.example/b"),
            b"x.example\n",
            SystemTime::now() - Duration::from_secs(4 * 3600),
        )
        .unwrap();
        let c = assess(&wanted, &tmp, &failed, vec![], true);
        assert!(
            c[0].message
                .starts_with("https://l.example/b: last fetched 4 h ago")
        );
        assert!(assess(&wanted, &tmp, &failed, vec![], false).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn authority_is_the_host_and_port() {
        assert_eq!(authority("https://a.example:8443/x?y"), "a.example:8443");
        assert_eq!(authority("https://user@b.example"), "user@b.example");
        assert_eq!(authority("http://c.example?q"), "c.example");
    }

    #[test]
    fn redirects_never_drop_tls() {
        let a = "https://lists.example/ads.txt";
        assert_eq!(
            redirect(a, "https://cdn.example/x").unwrap(),
            "https://cdn.example/x"
        );
        assert_eq!(
            redirect(a, "/v2/ads.txt").unwrap(),
            "https://lists.example/v2/ads.txt"
        );
        assert_eq!(
            redirect(a, "//cdn.example/x").unwrap(),
            "https://cdn.example/x"
        );
        assert!(
            redirect(a, "http://cdn.example/x")
                .unwrap_err()
                .contains("isn't HTTPS")
        );
        assert_eq!(
            redirect(a, "ads2.txt").unwrap(),
            "https://lists.example/ads2.txt"
        );
        let deep = "https://lists.example/a/b/ads.txt?x=1";
        assert_eq!(
            redirect(deep, "../lists/ads.txt").unwrap(),
            "https://lists.example/a/lists/ads.txt"
        );
        assert_eq!(
            redirect(deep, "./c.txt?v=2#top").unwrap(),
            "https://lists.example/a/b/c.txt?v=2"
        );
        assert_eq!(
            redirect(deep, "?v=2").unwrap(),
            "https://lists.example/a/b/ads.txt?v=2"
        );
        assert_eq!(
            redirect(deep, "../../../x").unwrap(),
            "https://lists.example/x"
        );
        assert_eq!(
            redirect("https://lists.example", "x").unwrap(),
            "https://lists.example/x"
        );
        assert!(redirect(a, "ftp:x").is_err());
        assert!(redirect(a, "").is_err());
        let h = "http://lists.example/ads.txt";
        assert_eq!(
            redirect(h, "https://cdn.example/x").unwrap(),
            "https://cdn.example/x"
        );
        assert_eq!(redirect(h, "/y").unwrap(), "http://lists.example/y");
    }

    #[test]
    fn the_shortest_refresh_wins() {
        let d = doc(json!({
            "a": {"networks": ["users"], "lists": ["https://l.example/x"], "refresh": "6h"},
            "b": {"networks": ["guests"], "lists": ["https://l.example/x"]},
        }));
        assert_eq!(lists(&d)["https://l.example/x"], 6 * 3600);
    }
}
