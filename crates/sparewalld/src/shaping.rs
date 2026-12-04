//! Queue management on the WAN (#329) that networkd can't set: the
//! redirect of the WAN's downloads to the IFB (a tc filter), and CAKE on
//! the IFB in its `ingress` mode. networkd creates the IFB and puts CAKE
//! on the WAN's uploads. Every round this compares what `tc` reports with
//! what the document asks for and sets what differs, so a link networkd
//! reconfigures, or an IFB it recreates, is shaped again within a round.
//! It also removes what a document no longer asks for, which networkd
//! leaves in place: the redirect, the IFB, and the uploads' CAKE. Only
//! what is Sparewall's: its ingress filter (a matchall with the
//! priority's ctinfo and a redirect), a root CAKE with the
//! handle networkd gives the uploads' ([`UPLOAD_HANDLE`]), and a root HTB
//! with the handle of the caps' trees (#330, [`caps::HANDLE`]).

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;
use sparewall_config::Document;
use sparewall_config::caps;
use sparewall_config::model::NetworkRole;
use sparewall_config::qos::{
    DSCP_MARK, DSCP_SET, IFB_IFACE, UPLOAD_HANDLE, download_args, upload_args,
};
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

const CHECK: &str = "shaping";
const ROUND: Duration = Duration::from_secs(10);

/// What the document asks of the WAN's link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// The WAN's own link (a pair's lower link, under its macvlan).
    pub link: String,
    /// CAKE's arguments for the IFB, with a download rate.
    pub download: Option<Vec<String>>,
    /// Whether networkd puts CAKE on the link's uploads.
    pub upload: bool,
    /// CAKE's arguments for them, for when it's missing: where a tree of
    /// caps was, which networkd doesn't replace once it's gone.
    pub upload_args: Option<Vec<String>>,
    /// The download rate as written, for health.
    pub rate: Option<String>,
    /// The links that may hold a tree of caps, and those that should
    /// (#330), with what to build there.
    pub links: Vec<String>,
    pub trees: Vec<String>,
    pub builds: Vec<caps::Build>,
}

pub fn wanted(doc: &Document) -> Option<Wanted> {
    let (name, net) = doc
        .networks
        .iter()
        .find(|(_, n)| n.role == NetworkRole::Wan)?;
    let link = doc.network_iface(name)?.to_string();
    let cake = net.cake.as_ref();
    let iface = |n: &str| doc.network_iface(n).map(str::to_string);
    let mut links: Vec<String> = doc
        .networks
        .iter()
        // The WAN's and the inside networks': not a sync network's.
        .filter(|(_, net)| net.role != NetworkRole::Sync)
        .filter_map(|(n, _)| iface(n))
        .collect();
    links.sort();
    links.dedup();
    let builds = caps::builds(doc);
    Some(Wanted {
        link,
        download: cake.and_then(download_args),
        upload: cake.is_some_and(|c| c.upload().is_some()),
        upload_args: cake.and_then(upload_args),
        rate: cake.and_then(|c| c.download.clone()),
        links,
        trees: builds.iter().map(|b| b.link.clone()).collect(),
        builds,
    })
}

/// What `tc` reports on the WAN's link and the IFB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// The link has an ingress qdisc.
    pub ingress: bool,
    /// Its ingress filters redirect to the IFB.
    pub redirect: bool,
    /// It has Sparewall's filter, whatever it redirects to now: once the
    /// IFB is gone, tc shows no target (`*`), and it is still ours.
    pub ours: bool,
    /// It has other filters too, someone else's: then only Sparewall's
    /// filter goes, not the ingress qdisc they share.
    pub others: bool,
    /// Its root qdisc is the uploads' CAKE, by its handle.
    pub root_cake: bool,
    /// The IFB exists.
    pub ifb: bool,
    /// The IFB's root qdisc is CAKE in ingress mode.
    pub ifb_cake: bool,
    /// The links whose root qdisc is a tree of caps, by its handle.
    pub trees: Vec<String>,
    /// What each holds: its classes, with their parents, and their queues.
    pub shapes: BTreeMap<String, Shape>,
}

/// A tree's classes as tc reports them, by minor, with their parent's (0
/// for none: a root class), and each class's queue's kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shape {
    pub classes: BTreeMap<u16, u16>,
    pub leaves: BTreeMap<u16, String>,
}

/// A class or qdisc id's minor, if its major is the trees' handle.
fn minor_of(id: &Value) -> Option<u16> {
    let (major, minor) = id.as_str()?.split_once(':')?;
    (u16::from_str_radix(major, 16).ok()? == caps::HANDLE)
        .then(|| u16::from_str_radix(if minor.is_empty() { "0" } else { minor }, 16).ok())?
}

/// From `tc -j class show dev <link>` and `tc -j qdisc show dev <link>`.
pub fn shape(classes: &Value, qdiscs: &Value) -> Shape {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    Shape {
        classes: list(classes)
            .iter()
            .filter(|c| c["class"] == "htb")
            .filter_map(|c| Some((minor_of(&c["handle"])?, minor_of(&c["parent"]).unwrap_or(0))))
            .collect(),
        leaves: list(qdiscs)
            .iter()
            .filter_map(|q| Some((minor_of(&q["parent"])?, q["kind"].as_str()?.to_string())))
            .collect(),
    }
}

/// What to do for a link's tree: build it, after taking off what's there
/// when its classes aren't the tree's (one under the wrong parent, or one
/// too many), or set its classes and queues again in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeStep {
    pub link: String,
    pub rebuild: bool,
    pub lines: Vec<String>,
}

/// The trees to set. `changed`: the links whose build differs from what
/// this sparewalld last set there (or it hasn't set one since it
/// started), so their classes and queues are set again in place.
pub fn tree_steps(want: &Wanted, seen: &Seen, changed: &[String]) -> Vec<TreeStep> {
    let mut out = Vec::new();
    for b in &want.builds {
        let there = seen.trees.contains(&b.link);
        let shape = seen.shapes.get(&b.link).cloned().unwrap_or_default();
        let rebuild = there && shape.classes != b.classes;
        if !there || rebuild || shape.leaves != b.leaves || changed.contains(&b.link) {
            out.push(TreeStep {
                link: b.link.clone(),
                rebuild,
                lines: if there && !rebuild {
                    in_place(b, &shape)
                } else {
                    b.lines.clone()
                },
            });
        }
    }
    out
}

/// A build's lines for a tree already there with its classes (#491): set
/// in place, its queues and counters kept. Without the root `qdisc
/// replace`, which the kernel takes as a change of the HTB root that HTB
/// refuses ("Change operation not supported"), and without an fq_codel
/// queue's where one is already there: it refuses a change of `flows`
/// ("Invalid argument"), and its settings never change for a class. The
/// classes' rates, and CAKE's settings, change in place.
pub fn in_place(b: &caps::Build, shape: &Shape) -> Vec<String> {
    let root = format!("qdisc replace dev {} root ", b.link);
    let kept: Vec<String> = b
        .leaves
        .iter()
        .filter(|(m, kind)| {
            *kind == "fq_codel" && shape.leaves.get(m).map(String::as_str) == Some("fq_codel")
        })
        .map(|(m, _)| format!("qdisc replace dev {} parent {} ", b.link, caps::classid(*m)))
        .collect();
    b.lines
        .iter()
        .filter(|l| !l.starts_with(&root) && !kept.iter().any(|k| l.starts_with(k)))
        .cloned()
        .collect()
}

/// The links whose tree isn't as built.
fn trees_missing<'a>(want: &'a Wanted, seen: &Seen) -> Vec<&'a str> {
    want.builds
        .iter()
        .filter(|b| {
            !seen.trees.contains(&b.link)
                || seen
                    .shapes
                    .get(&b.link)
                    .is_none_or(|s| s.classes != b.classes || s.leaves != b.leaves)
        })
        .map(|b| b.link.as_str())
        .collect()
}

/// From `tc -j qdisc show dev <link>`: its root is a tree of caps.
pub fn has_tree(qdiscs: &Value) -> bool {
    qdiscs.as_array().is_some_and(|qs| {
        qs.iter().any(|q| {
            q["kind"] == "htb"
                && q["root"].as_bool() == Some(true)
                && q["handle"] == format!("{:x}:", caps::HANDLE)
        })
    })
}

/// The ingress filter Sparewall sets, as `steps` sets it: a matchall at
/// pref 10 with handle 1, whose actions are ctinfo, then a mirred egress
/// redirect. Its target isn't part of it: once the IFB is gone, tc shows
/// none (`*`), and the filter is still Sparewall's.
const FILTER_PREF: u64 = 10;
const FILTER_HANDLE: u64 = 1;

/// A filter's handle as tc prints it: a number, or hex (`"0x1"`).
fn handle(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        let s = v.as_str()?;
        match s.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => s.parse().ok(),
        }
    })
}

fn is_ours(f: &Value) -> bool {
    let acts = f["options"]["actions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    f["kind"] == "matchall"
        && f["pref"].as_u64() == Some(FILTER_PREF)
        && handle(&f["options"]["handle"]) == Some(FILTER_HANDLE)
        && acts.len() == 2
        && acts[0]["kind"] == "ctinfo"
        && acts[1]["kind"] == "mirred"
        && acts[1]["mirred_action"] == "redirect"
        && acts[1]["direction"] == "egress"
}

/// From `tc -j qdisc show dev <link>`, `tc -j filter show dev <link>
/// ingress` and `tc -j qdisc show dev swifb` (`None` if there's no IFB).
pub fn seen(link_qdiscs: &Value, link_filters: &Value, ifb_qdiscs: Option<&Value>) -> Seen {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let qd = list(link_qdiscs);
    let is_root_cake = |q: &Value| q["kind"] == "cake" && q["root"].as_bool() == Some(true);
    Seen {
        ingress: qd.iter().any(|q| q["kind"] == "ingress"),
        redirect: list(link_filters).iter().any(|f| {
            f.to_string()
                .contains(&format!("\"to_dev\":\"{IFB_IFACE}\""))
        }),
        ours: list(link_filters).iter().any(is_ours),
        // tc lists a line per pref without options, then the filters.
        others: list(link_filters)
            .iter()
            .any(|f| f.get("options").is_some() && !is_ours(f)),
        root_cake: qd
            .iter()
            .any(|q| is_root_cake(q) && q["handle"] == format!("{UPLOAD_HANDLE:x}:")),
        ifb: ifb_qdiscs.is_some(),
        trees: vec![],
        shapes: BTreeMap::new(),
        ifb_cake: ifb_qdiscs.is_some_and(|v| {
            list(v)
                .iter()
                .any(|q| is_root_cake(q) && q["options"]["ingress"].as_bool() == Some(true))
        }),
    }
}

/// The `tc` and `ip` commands that bring `seen` to `want`. `changed`:
/// the download settings differ from what this sparewalld last set (or
/// it hasn't set any since it started), so the IFB's CAKE is set again
/// even though one is there, as it may be another's.
pub fn steps(want: &Wanted, seen: &Seen, changed: bool) -> Vec<Vec<String>> {
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    let link = want.link.as_str();
    let mut out = Vec::new();
    match &want.download {
        Some(args) => {
            if !seen.ingress {
                out.push(v(&[
                    "tc", "qdisc", "replace", "dev", link, "handle", "ffff:", "ingress",
                ]));
            }
            if !seen.ingress || !seen.redirect {
                // A connection's priority, in its mark, onto each
                // download's DSCP, then on to the IFB.
                let (mask, set) = (format!("{DSCP_MARK:#010x}"), format!("{DSCP_SET:#010x}"));
                out.push(v(&[
                    "tc",
                    "filter",
                    "replace",
                    "dev",
                    link,
                    "parent",
                    "ffff:",
                    "prio",
                    &FILTER_PREF.to_string(),
                    "handle",
                    &FILTER_HANDLE.to_string(),
                    "protocol",
                    "all",
                    "matchall",
                    "action",
                    "ctinfo",
                    "dscp",
                    &mask,
                    &set,
                    "action",
                    "mirred",
                    "egress",
                    "redirect",
                    "dev",
                    IFB_IFACE,
                ]));
            }
            if seen.ifb && (!seen.ifb_cake || changed) {
                let mut c = v(&["tc", "qdisc", "replace", "dev", IFB_IFACE, "root"]);
                c.extend(args.iter().cloned());
                out.push(c);
            }
        }
        None => {
            // An ingress qdisc with someone else's filters stays; only
            // Sparewall's filter goes from it.
            if seen.ingress && seen.ours {
                if seen.others {
                    out.push(v(&[
                        "tc",
                        "filter",
                        "del",
                        "dev",
                        link,
                        "parent",
                        "ffff:",
                        "prio",
                        &FILTER_PREF.to_string(),
                        "handle",
                        &FILTER_HANDLE.to_string(),
                        "protocol",
                        "all",
                        "matchall",
                    ]));
                } else {
                    out.push(v(&["tc", "qdisc", "del", "dev", link, "ingress"]));
                }
            }
            if seen.ifb {
                out.push(v(&["ip", "link", "del", "dev", IFB_IFACE]));
            }
        }
    }
    if !want.upload && seen.root_cake {
        let h = format!("{UPLOAD_HANDLE:x}:");
        out.push(v(&[
            "tc", "qdisc", "del", "dev", link, "root", "handle", &h,
        ]));
    }
    let handle = format!("{:x}:", caps::HANDLE);
    for l in seen.trees.iter().filter(|l| !want.trees.contains(l)) {
        // Only the tree: the kernel refuses a handle that isn't the root's
        // any more, as when networkd has put its own qdisc there since.
        // On the WAN with uploads to shape, their CAKE in its place.
        if *l != link || want.upload_args.is_none() {
            out.push(v(&[
                "tc", "qdisc", "del", "dev", l, "root", "handle", &handle,
            ]));
        }
    }
    if let Some(args) = uploads_missing(want, seen) {
        let mut c = v(&["tc", "qdisc", "replace", "dev", link, "root", "handle"]);
        c.push(format!("{UPLOAD_HANDLE:x}:"));
        c.extend(args.iter().cloned());
        out.push(c);
    }
    out
}

/// The uploads' CAKE, when the WAN should have it at its root and hasn't:
/// not under a tree of caps, which takes the root instead.
fn uploads_missing<'a>(want: &'a Wanted, seen: &Seen) -> Option<&'a Vec<String>> {
    want.upload_args
        .as_ref()
        .filter(|_| !want.trees.contains(&want.link) && !seen.root_cake)
}

/// Health while downloads are to be shaped.
/// Health. A round that failed to set something is degraded whatever tc
/// shows: a failed update can leave a tree as built in shape with its old
/// rates, or CAKE with its old options. The next round tries again.
pub fn assess(want: &Wanted, seen: &Seen, error: Option<&str>) -> Vec<Check> {
    let checks = assess_seen(want, seen, error);
    match error {
        Some(e) if checks.iter().all(|c| c.level == Level::Ok) => vec![Check::new(
            CHECK,
            Level::Degraded,
            format!("shaping couldn't be set: {e}"),
        )],
        _ => checks,
    }
}

fn assess_seen(want: &Wanted, seen: &Seen, error: Option<&str>) -> Vec<Check> {
    let up = uploads_missing(want, seen).is_some();
    let trees: Vec<String> = trees_missing(want, seen)
        .iter()
        .map(|l| format!("the caps' tree on {l}"))
        .collect();
    let Some(rate) = &want.rate else {
        // No downloads to shape: a check only while something is missing.
        let mut missing: Vec<String> = up
            .then(|| "the uploads' CAKE".to_string())
            .into_iter()
            .collect();
        missing.extend(trees);
        return if missing.is_empty() {
            vec![]
        } else {
            let why = error.map(|e| format!(": {e}")).unwrap_or_default();
            vec![Check::new(
                CHECK,
                Level::Degraded,
                format!("shaping is incomplete, missing {}{why}", missing.join(", ")),
            )]
        };
    };
    let mut missing: Vec<String> = [
        (!seen.ifb, "the IFB"),
        (!(seen.ingress && seen.redirect), "the redirect to it"),
        (seen.ifb && !seen.ifb_cake, "its CAKE"),
        (up, "the uploads' CAKE"),
    ]
    .into_iter()
    .filter(|(m, _)| *m)
    .map(|(_, what)| what.to_string())
    .collect();
    missing.extend(trees);
    let check = if missing.is_empty() {
        Check::new(
            CHECK,
            Level::Ok,
            format!("downloads shaped at {rate} on {IFB_IFACE}"),
        )
    } else {
        let why = error.map(|e| format!(": {e}")).unwrap_or_default();
        Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "downloads aren't shaped, missing {}{why}",
                missing.join(", ")
            ),
        )
    };
    vec![check]
}

async fn run(cmd: &[String]) -> Result<String, String> {
    run_with(cmd, None).await
}

/// `cmd`, with `input` on its standard input (`tc -batch -`).
async fn run_with(cmd: &[String], input: Option<String>) -> Result<String, String> {
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(if input.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", cmd[0]))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin
            .write_all(text.as_bytes())
            .await
            .map_err(|e| format!("{}: {e}", cmd[0]))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("{}: {e}", cmd[0]))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{}: {}",
            cmd.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

async fn tc_json(args: &[&str]) -> Result<Value, String> {
    let mut cmd = vec!["tc".to_string(), "-j".to_string()];
    cmd.extend(args.iter().map(|s| s.to_string()));
    let out = run(&cmd).await?;
    if out.trim().is_empty() {
        return Ok(Value::Array(vec![]));
    }
    serde_json::from_str(&out).map_err(|e| format!("tc -j {}: {e}", args.join(" ")))
}

async fn look(want: &Wanted) -> Result<Seen, String> {
    let link = want.link.as_str();
    let q = tc_json(&["qdisc", "show", "dev", link]).await?;
    let f = tc_json(&["filter", "show", "dev", link, "ingress"]).await?;
    // No IFB: tc says it can't find the device.
    let ifb = tc_json(&["qdisc", "show", "dev", IFB_IFACE]).await.ok();
    let mut s = seen(&q, &f, ifb.as_ref());
    for l in &want.links {
        // A link that isn't there (yet) holds no tree.
        if let Ok(q) = tc_json(&["qdisc", "show", "dev", l]).await
            && has_tree(&q)
        {
            s.trees.push(l.clone());
            if want.trees.contains(l) {
                let c = tc_json(&["class", "show", "dev", l]).await?;
                s.shapes.insert(l.clone(), shape(&c, &q));
            }
        }
    }
    Ok(s)
}

pub async fn shaping_loop(core: Core, events: broadcast::Sender<Value>) {
    let mut rx = events.subscribe();
    let mut last: Option<Wanted> = None;
    // A document with no shaping, once a look found nothing to remove:
    // no need to run tc again until the document changes.
    let mut clean: Option<Wanted> = None;
    loop {
        let want = with_core_raw(&core, &events, |c| {
            Ok(c.active_document()?.as_ref().and_then(wanted))
        })
        .await
        .ok()
        .flatten();
        let mut checks = vec![];
        if let Some(want) = want.as_ref().filter(|w| clean.as_ref() != Some(*w)) {
            let changed = last.as_ref().map(|l| &l.download) != Some(&want.download);
            let rebuilt: Vec<String> = want
                .builds
                .iter()
                .filter(|b| last.as_ref().is_none_or(|l| !l.builds.contains(b)))
                .map(|b| b.link.clone())
                .collect();
            let mut error = None;
            match look(want).await {
                Ok(before) => {
                    let todo = steps(want, &before, changed);
                    for cmd in &todo {
                        tracing::info!("shaping: {}", cmd.join(" "));
                        if let Err(e) = run(cmd).await {
                            tracing::warn!("couldn't set the WAN's shaping: {e}");
                            error = Some(e);
                            break;
                        }
                    }
                    let trees = tree_steps(want, &before, &rebuilt);
                    // Each link's tree is its own: one that fails doesn't
                    // stop the others (#491).
                    let trees = if error.is_some() { vec![] } else { trees };
                    for t in &trees {
                        if t.rebuild {
                            // Its classes aren't the tree's: from nothing.
                            let del = ["tc", "qdisc", "del", "dev", &t.link, "root", "handle"];
                            let mut del: Vec<String> = del.iter().map(|s| s.to_string()).collect();
                            del.push(format!("{:x}:", caps::HANDLE));
                            tracing::info!("shaping: {}", del.join(" "));
                            let _ = run(&del).await;
                        }
                        tracing::info!(
                            "shaping: the caps' tree on {}, {} tc lines",
                            t.link,
                            t.lines.len()
                        );
                        let batch: Vec<String> = ["tc", "-batch", "-"]
                            .iter()
                            .map(|s| s.to_string())
                            .collect();
                        if let Err(e) = run_with(&batch, Some(t.lines.join("\n") + "\n")).await {
                            tracing::warn!("couldn't set the caps' tree on {}: {e}", t.link);
                            error.get_or_insert(e);
                        }
                    }
                    // After a failure nothing counts as set: a batch that
                    // stopped partway may have put back a tree's shape with
                    // its old rates, so the next round sets it all again.
                    last = error.is_none().then(|| want.clone());
                    // Clean once a round finds nothing to remove: right
                    // after an apply, networkd may still be reloading,
                    // and put back what this round took off.
                    let idle = want.download.is_none() && !want.upload && want.trees.is_empty();
                    clean = (idle && todo.is_empty()).then(|| want.clone());
                    let after = look(want).await.unwrap_or_default();
                    checks = assess(want, &after, error.as_deref());
                    // Each capped class's rate, for the devices' states.
                    crate::qos_metrics::sample(&after.trees).await;
                }
                Err(e) => checks = assess(want, &Seen::default(), Some(&e)),
            }
        }
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks(CHECK, checks);
            Ok(())
        })
        .await;
        let _ = tokio::time::timeout(ROUND, async {
            loop {
                match rx.recv().await {
                    Ok(v)
                        if ["applied", "rolled-back"]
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
    use serde_json::json;

    fn want(download: bool, upload: bool) -> Wanted {
        Wanted {
            link: "wan0".into(),
            download: download.then(|| {
                vec![
                    "cake".into(),
                    "bandwidth".into(),
                    "400000000bit".into(),
                    "ingress".into(),
                ]
            }),
            upload,
            upload_args: upload
                .then(|| vec!["cake".into(), "bandwidth".into(), "40000000bit".into()]),
            rate: download.then(|| "400mbit".into()),
            links: vec!["lan0".into(), "wan0".into()],
            trees: vec![],
            builds: vec![],
        }
    }

    /// As tc 6.x prints them.
    fn shaped() -> (Value, Value, Value) {
        (
            json!([
                {"kind": "cake", "handle": "5357:", "root": true, "refcnt": 2, "options": {"bandwidth": 5000000, "ingress": false}},
                {"kind": "ingress", "handle": "ffff:", "parent": "ffff:fff1", "options": {}}
            ]),
            json!([
                {"protocol": "all", "pref": 10, "kind": "matchall", "chain": 0},
                {"protocol": "all", "pref": 10, "kind": "matchall", "chain": 0, "options": {"handle": 1, "actions": [
                    {"order": 1, "kind": "ctinfo"},
                    {"order": 2, "kind": "mirred", "mirred_action": "redirect", "direction": "egress", "to_dev": "swifb"}
                ]}}
            ]),
            json!([{"kind": "cake", "handle": "8002:", "root": true, "options": {"bandwidth": 50000000, "ingress": true}}]),
        )
    }

    #[test]
    fn reads_what_tc_reports() {
        let (q, f, i) = shaped();
        let s = seen(&q, &f, Some(&i));
        assert_eq!(
            s,
            Seen {
                ingress: true,
                redirect: true,
                ours: true,
                others: false,
                root_cake: true,
                ifb: true,
                ifb_cake: true,
                trees: vec![],
                shapes: BTreeMap::new(),
            }
        );
        assert!(steps(&want(true, true), &s, false).is_empty());
        let check = &assess(&want(true, true), &s, None)[0];
        assert_eq!(check.level, Level::Ok);
        assert_eq!(check.message, "downloads shaped at 400mbit on swifb");
    }

    fn build() -> caps::Build {
        caps::Build {
            link: "lan0".into(),
            lines: vec!["qdisc replace dev lan0 root handle 5343: htb default 2".into()],
            classes: [(1, 0), (2, 1), (3, 1)].into_iter().collect(),
            leaves: [(2, "fq_codel".to_string()), (3, "cake".to_string())]
                .into_iter()
                .collect(),
        }
    }

    #[test]
    fn builds_a_tree_parents_first_and_again_when_flat() {
        // As tc 6.x prints a tree networkd made, its classes added before
        // their parent: every one a root class.
        let flat = json!([
            {"class": "htb", "handle": "5343:1", "root": true, "prio": 0, "rate": 50000000},
            {"class": "htb", "handle": "5343:2", "root": true, "leaf": "8002:", "rate": 25000000},
            {"class": "htb", "handle": "5343:3", "root": true, "leaf": "8003:", "rate": 250000}
        ]);
        let qd = json!([
            {"kind": "htb", "handle": "5343:", "root": true, "options": {"default": "0x2"}},
            {"kind": "fq_codel", "handle": "8002:", "parent": "5343:2"},
            {"kind": "cake", "handle": "8003:", "parent": "5343:3"},
            {"kind": "ingress", "handle": "ffff:", "parent": "ffff:fff1"}
        ]);
        let s = shape(&flat, &qd);
        assert_eq!(s.classes, [(1, 0), (2, 0), (3, 0)].into_iter().collect());
        assert_eq!(s.leaves, build().leaves);
        let mut w = want(false, false);
        w.builds = vec![build()];
        w.trees = vec!["lan0".into()];
        let mut seen = Seen {
            trees: vec!["lan0".into()],
            shapes: [("lan0".to_string(), s)].into_iter().collect(),
            ..Seen::default()
        };
        // Flat: taken off and built again.
        let t = tree_steps(&w, &seen, &[]);
        assert_eq!(t.len(), 1);
        assert!(t[0].rebuild);
        assert_eq!(
            assess(&w, &seen, None)[0].message,
            "shaping is incomplete, missing the caps' tree on lan0"
        );
        // Nested as built: nothing to do, nothing to say; set again in
        // place when what's wanted there changed.
        let nested = json!([
            {"class": "htb", "handle": "5343:1", "root": true},
            {"class": "htb", "handle": "5343:2", "parent": "5343:1", "leaf": "8002:"},
            {"class": "htb", "handle": "5343:3", "parent": "5343:1", "leaf": "8003:"}
        ]);
        seen.shapes.insert("lan0".into(), shape(&nested, &qd));
        assert!(tree_steps(&w, &seen, &[]).is_empty());
        assert!(assess(&w, &seen, None).is_empty());
        // A round that failed: degraded, though the tree looks as built.
        let check = &assess(&w, &seen, Some("tc: RTNETLINK answers: Invalid argument"))[0];
        assert_eq!(check.level, Level::Degraded);
        assert_eq!(
            check.message,
            "shaping couldn't be set: tc: RTNETLINK answers: Invalid argument"
        );
        let t = tree_steps(&w, &seen, &["lan0".into()]);
        assert_eq!(t.len(), 1);
        assert!(!t[0].rebuild);
        // A queue gone: set again in place.
        let mut s = shape(&nested, &qd);
        s.leaves.remove(&3);
        seen.shapes.insert("lan0".into(), s);
        assert!(!tree_steps(&w, &seen, &[])[0].rebuild);
        // No tree there: built, nothing to take off.
        let t = tree_steps(&w, &Seen::default(), &[]);
        assert!(!t[0].rebuild);
        assert_eq!(t[0].lines, build().lines);
    }

    /// #491: a tree already there with its classes is set in place: no
    /// root `qdisc replace` (HTB refuses it as a change), and no fq_codel
    /// queue's line where one is there (it refuses a change of flows);
    /// classes and CAKE queues are set again, with their new rates.
    #[test]
    fn a_tree_there_is_set_in_place() {
        let b = caps::Build {
            link: "guests".into(),
            lines: vec![
                "qdisc replace dev guests root handle 5343: htb default 2".into(),
                "class replace dev guests parent 5343: classid 5343:1 htb rate 400000000bit ceil 400000000bit quantum 50000".into(),
                "class replace dev guests parent 5343:1 classid 5343:2 htb rate 1000000bit ceil 400000000bit quantum 1514".into(),
                "qdisc replace dev guests parent 5343:2 fq_codel".into(),
                "class replace dev guests parent 5343:1 classid 5343:3 htb rate 1000000bit ceil 5000000bit quantum 1514".into(),
                "qdisc replace dev guests parent 5343:3 cake unlimited flows diffserv4".into(),
                "class replace dev guests parent 5343:1 classid 5343:4 htb rate 1000000bit ceil 5000000bit quantum 1514".into(),
                "qdisc replace dev guests parent 5343:4 fq_codel flows 64".into(),
            ],
            classes: [(1, 0), (2, 1), (3, 1), (4, 1)].into_iter().collect(),
            leaves: [(2, "fq_codel"), (3, "cake"), (4, "fq_codel")]
                .into_iter()
                .map(|(m, k)| (m, k.to_string()))
                .collect(),
        };
        let mut w = want(false, false);
        w.builds = vec![b.clone()];
        w.trees = vec!["guests".into()];
        let shape = Shape {
            classes: b.classes.clone(),
            leaves: b.leaves.clone(),
        };
        let seen = Seen {
            trees: vec!["guests".into()],
            shapes: [("guests".to_string(), shape.clone())]
                .into_iter()
                .collect(),
            ..Seen::default()
        };
        // A rate changed: the same classes, so in place.
        let t = tree_steps(&w, &seen, &["guests".into()]);
        assert!(!t[0].rebuild);
        assert_eq!(
            t[0].lines,
            [
                b.lines[1].as_str(),
                b.lines[2].as_str(),
                b.lines[4].as_str(),
                b.lines[5].as_str(),
                b.lines[6].as_str(),
            ]
        );
        // A queue that is gone, or of another kind, is put there.
        let mut gone = shape.clone();
        gone.leaves.remove(&4);
        assert!(in_place(&b, &gone).contains(&b.lines[7]));
        let mut other = shape;
        other.leaves.insert(2, "cake".into());
        assert!(in_place(&b, &other).contains(&b.lines[3]));
        // Not there yet, or rebuilt: every line, the root's first.
        assert_eq!(tree_steps(&w, &Seen::default(), &[])[0].lines, b.lines);
    }

    #[test]
    fn removes_a_tree_no_longer_asked_for() {
        let htb = json!([{"kind": "htb", "handle": "5343:", "root": true, "options": {"r2q": 10, "default": "0x2"}}]);
        assert!(has_tree(&htb));
        // Someone else's HTB isn't a tree of Sparewall's.
        assert!(!has_tree(
            &json!([{"kind": "htb", "handle": "1:", "root": true}])
        ));
        let s = Seen {
            trees: vec!["lan0".into(), "wan0".into()],
            ..Seen::default()
        };
        let mut w = want(false, false);
        w.trees = vec!["wan0".into()];
        let cmds: Vec<String> = steps(&w, &s, false).iter().map(|c| c.join(" ")).collect();
        assert_eq!(cmds, ["tc qdisc del dev lan0 root handle 5343:"]);
        w.trees = vec!["lan0".into(), "wan0".into()];
        assert!(steps(&w, &s, false).is_empty());
        // The WAN's tree gone while it still shapes uploads: their CAKE
        // takes its place, as networkd won't put it back.
        let mut w = want(false, true);
        w.trees = vec!["lan0".into()];
        let cmds: Vec<String> = steps(&w, &s, false).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            cmds,
            ["tc qdisc replace dev wan0 root handle 5357: cake bandwidth 40000000bit"]
        );
        let check = &assess(&w, &s, None)[0];
        assert_eq!(check.level, Level::Degraded);
        assert_eq!(
            check.message,
            "shaping is incomplete, missing the uploads' CAKE"
        );
        // With it there, nothing to do and nothing to say.
        let done = Seen {
            root_cake: true,
            trees: vec!["lan0".into()],
            ..Seen::default()
        };
        assert!(steps(&w, &done, false).is_empty());
        assert!(assess(&w, &done, None).is_empty());
        // Under a tree of caps, the uploads' CAKE is each class's queue:
        // none at the root.
        w.trees = vec!["lan0".into(), "wan0".into()];
        assert!(steps(&w, &s, false).is_empty());
    }

    #[test]
    fn sets_what_is_missing() {
        // A fresh link: networkd made the IFB, nothing else is there.
        let fresh = Seen {
            ifb: true,
            ..Seen::default()
        };
        let cmds: Vec<String> = steps(&want(true, false), &fresh, false)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            cmds,
            [
                "tc qdisc replace dev wan0 handle ffff: ingress",
                "tc filter replace dev wan0 parent ffff: prio 10 handle 1 protocol all matchall \
                 action ctinfo dscp 0xfc000000 0x01000000 action mirred egress redirect dev swifb",
                "tc qdisc replace dev swifb root cake bandwidth 400000000bit ingress",
            ]
        );
        let check = &assess(&want(true, false), &fresh, Some("tc: busy"))[0];
        assert_eq!(check.level, Level::Degraded);
        assert_eq!(
            check.message,
            "downloads aren't shaped, missing the redirect to it, its CAKE: tc: busy"
        );
        // A changed rate: the IFB's CAKE again, nothing else.
        let (q, f, i) = shaped();
        let all = seen(&q, &f, Some(&i));
        let cmds = steps(&want(true, true), &all, true);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0][..4], ["tc", "qdisc", "replace", "dev"]);
        // No IFB yet: nothing to put CAKE on; the next round will.
        let none = Seen::default();
        assert!(
            !steps(&want(true, false), &none, false)
                .iter()
                .any(|c| c.contains(&"swifb".to_string()) && c[1] == "qdisc")
        );
    }

    #[test]
    fn removes_what_is_no_longer_asked_for() {
        let (q, f, i) = shaped();
        let all = seen(&q, &f, Some(&i));
        let cmds: Vec<String> = steps(&want(false, false), &all, false)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            cmds,
            [
                "tc qdisc del dev wan0 ingress",
                "ip link del dev swifb",
                "tc qdisc del dev wan0 root handle 5357:",
            ]
        );
        // Uploads only: the downloads' parts go, the uploads' CAKE stays.
        let cmds = steps(&want(false, true), &all, false);
        assert!(
            !cmds
                .iter()
                .any(|c| c.join(" ").starts_with("tc qdisc del dev wan0 root"))
        );
        assert!(assess(&want(false, true), &all, None).is_empty());
        // An ingress qdisc without the redirect isn't Sparewall's: it stays.
        let theirs = Seen {
            ingress: true,
            ..Seen::default()
        };
        assert!(steps(&want(false, false), &theirs, false).is_empty());
        // Sparewall's filter after the IFB went (networkd removes it with
        // its .netdev): no target any more, still Sparewall's to remove.
        let dangling = json!([{"protocol": "all", "pref": 10, "kind": "matchall", "chain": 0,
        "options": {"handle": 1, "actions": [
            {"order": 1, "kind": "ctinfo"},
            {"order": 2, "kind": "mirred", "mirred_action": "redirect", "direction": "egress"}
        ]}}]);
        let q = json!([{"kind": "ingress", "handle": "ffff:", "parent": "ffff:fff1"}]);
        let left = seen(&q, &dangling, None);
        assert!(left.ours && !left.redirect);
        let cmds: Vec<String> = steps(&want(false, false), &left, false)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(cmds, ["tc qdisc del dev wan0 ingress"]);
        assert_eq!(handle(&json!("0x1")), Some(1));
        assert_eq!(handle(&json!(1)), Some(1));
        assert_eq!(handle(&json!("x")), None);
        // Shared with someone else's filter: only Sparewall's goes.
        let mut shared = dangling.as_array().unwrap().clone();
        shared.push(json!({"protocol": "ip", "pref": 20, "kind": "u32", "chain": 0, "options": {"fh": "800::800"}}));
        let s2 = seen(&q, &Value::Array(shared), None);
        assert!(s2.ours && s2.others);
        let cmds: Vec<String> = steps(&want(false, false), &s2, false)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            cmds,
            ["tc filter del dev wan0 parent ffff: prio 10 handle 1 protocol all matchall"]
        );
        // A matchall redirect at another pref, or without ctinfo, isn't ours.
        let theirs = json!([{"pref": 10, "kind": "matchall", "options": {"handle": 2, "actions": [
            {"order": 1, "kind": "ctinfo"},
            {"order": 2, "kind": "mirred", "mirred_action": "redirect", "direction": "egress"}]}},
            {"pref": 10, "kind": "matchall", "options": {"handle": 1, "actions": [
            {"order": 1, "kind": "mirred", "mirred_action": "redirect", "direction": "egress"}]}}]);
        let s3 = seen(&q, &theirs, None);
        assert!(!s3.ours && s3.others);
        assert!(steps(&want(false, false), &s3, false).is_empty());
        // With the IFB back, a dangling redirect is set again.
        let back = Seen {
            ifb: true,
            ifb_cake: true,
            ..left
        };
        assert!(
            steps(&want(true, false), &back, false)
                .iter()
                .any(|c| c[1] == "filter")
        );
        // Nor is a root CAKE with another handle: it doesn't count as the
        // uploads', so it isn't removed.
        let other = json!([{"kind": "cake", "handle": "8001:", "root": true, "options": {}}]);
        assert!(!seen(&other, &json!([]), None).root_cake);
    }

    #[test]
    fn the_document_says_which_link() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/two-nic.yaml"
        ))
        .unwrap();
        let mut doc = sparewall_config::parse(&text, sparewall_config::Format::Yaml).unwrap();
        let w = wanted(&doc).unwrap();
        assert_eq!((w.download, w.upload), (None, false));
        doc.networks.get_mut("wan").unwrap().cake = Some(
            serde_json::from_value(json!({"download": "400mbit", "upload": "40mbit"})).unwrap(),
        );
        let w = wanted(&doc).unwrap();
        assert_eq!(w.link, doc.network_iface("wan").unwrap());
        assert!(w.upload && w.download.is_some());
    }
}
