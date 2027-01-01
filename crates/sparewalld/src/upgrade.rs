//! Rolling, health-gated OS upgrades (design: "Upgrade policy").
//!
//! Run by the pair's master: the standby stages the new image (bootc, with
//! the containers signature policy enforced) and reboots; once it is back,
//! healthy and in sync, the master hands over the gateway addresses and
//! upgrades itself. Started on the backup, the request goes to the master,
//! whose progress the backup relays as its own events. A standalone node
//! stages and reboots, accepting one reboot of downtime. A failed gate
//! stops the upgrade; `bootc rollback` returns a node.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures_util::{StreamExt, pin_mut};
use serde_json::{Value, json};
use sparewall_api::{HelloReply, PEER_PROTOCOL, PeerProxy, PeerUpgradeProxy};
use sparewall_core::host::{HostUpgrade, UpgradeHost, bootc_status};
use sparewall_core::hostop::HostOp;
use tokio::sync::{broadcast, oneshot};

use crate::peer::{Link, Pair, connect, tunnel_addrs};
use crate::service::{Core, with_core_raw};

/// Set once this node has staged an upgrade and is about to reboot.
pub static REBOOTING: AtomicBool = AtomicBool::new(false);
/// Set while this node runs an upgrade (#191): a second start, from the
/// CLI, the web UI or a schedule, is refused until it ends.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Clears [`RUNNING`] when a run ends, however it ends.
#[derive(Debug)]
struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Why a start is refused while another run holds [`RUNNING`]: the
/// scheduler tells it from other refusals by this text.
pub const ALREADY_RUNNING: &str =
    "an upgrade is already running on this node; follow it with sparewall events";

/// Whether this node runs an upgrade now.
pub fn running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

/// Take the run, or say why not.
fn claim_run() -> Result<Running, String> {
    RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .map(|_| Running)
        .map_err(|_| ALREADY_RUNNING.to_string())
}

pub const IMAGE_REPO: &str = "ghcr.io/sparewall/sparewall";
/// The channel of a node that names none and tracks no channel: a node
/// installed from release media tracks the build it came from (#170).
pub const DEFAULT_CHANNEL: &str = "stable";
/// The image label with the Sparewall version (`.github/version.sh`). Not
/// `org.opencontainers.image.version`, which is the base image's Fedora
/// version (`45.20261030.0`) in every image, older ones included.
pub const VERSION_LABEL: &str = "org.sparewall.version";
/// The label of an image that requires fs-verity (`[composefs] enabled =
/// verity`, #327), with the value [`VERITY_REQUIRED`]. Such an image
/// stops in the initramfs, with no rollback, on a node whose disk isn't
/// ready (#328), so it is deployed only on nodes that are (#530).
pub const VERITY_LABEL: &str = "org.sparewall.verified-boot";
pub const VERITY_REQUIRED: &str = "required";
/// The label with the oldest release that may move to the image (#619).
/// Within a major version it's for emergencies; across one it's needed.
pub const FROM_LABEL: &str = "org.sparewall.upgrade-from";

/// Run a host operation outside this service's sandbox (#279).
pub fn host_run(op: &HostOp) -> Result<String, String> {
    sparewall_core::linux::host_op(op).map_err(|e| e.to_string())
}

/// The image reference the node tracks, e.g. `ghcr.io/sparewall/sparewall:testing`.
pub fn tracked_ref() -> Option<String> {
    bootc_status()?["spec"]["image"]["image"]
        .as_str()
        .map(str::to_string)
}

/// Split a reference into repository and tag (`None` for a digest or no tag).
fn split_ref(r: &str) -> (&str, Option<&str>) {
    let r = r.split_once('@').map_or(r, |(repo, _)| repo);
    match r.rsplit_once(':') {
        // A colon after the last '/' starts the tag; before it, a port.
        Some((repo, tag)) if !tag.contains('/') => (repo, Some(tag)),
        _ => (r, None),
    }
}

/// A Sparewall version as semver. What builds before #170 report, git
/// describe's `0.3.0-1-gfe4180b` (one commit after 0.3.0), is read as the
/// prerelease of the next version it now is, `0.3.1-dev.1+gfe4180b`.
pub fn parse_version(v: &str) -> Option<semver::Version> {
    let v = v.trim().trim_start_matches('v');
    if let Some((rest, sha)) = v.rsplit_once("-g")
        && !sha.is_empty()
        && sha.chars().all(|c| c.is_ascii_hexdigit())
        && let Some((base, n)) = rest.rsplit_once('-')
        && n.parse::<u64>().is_ok()
    {
        let mut b = semver::Version::parse(base).ok()?;
        b.pre = if b.pre.is_empty() {
            b.patch += 1;
            semver::Prerelease::new(&format!("dev.{n}")).ok()?
        } else {
            semver::Prerelease::new(&format!("{}.dev.{n}", b.pre)).ok()?
        };
        b.build = semver::BuildMetadata::new(&format!("g{sha}")).ok()?;
        return Some(b);
    }
    semver::Version::parse(v).ok()
}

/// How a target image's version compares with this node's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compared {
    Newer,
    /// The same version, or a later rebuild of it (`+r2` after `+r1`):
    /// offered if its digest differs.
    Same,
    /// An earlier version, or an earlier rebuild of this one.
    Older,
    /// Either version cannot be read (an image from before #170, or a
    /// mirror that drops labels).
    Unknown,
}

/// Which rebuild of its release a version is (#187): 0 for the release
/// itself, `None` for what isn't either (a build between releases).
fn rebuild(v: &semver::Version) -> Option<u64> {
    match v.build.as_str() {
        "" => Some(0),
        b => b.strip_prefix('r')?.parse().ok(),
    }
}

pub fn compare_versions(running: &str, target: Option<&str>) -> Compared {
    match (parse_version(running), target.and_then(parse_version)) {
        (Some(r), Some(t)) => match t.cmp_precedence(&r) {
            std::cmp::Ordering::Greater => Compared::Newer,
            std::cmp::Ordering::Equal => match (rebuild(&r), rebuild(&t)) {
                (Some(r), Some(t)) if t < r => Compared::Older,
                _ => Compared::Same,
            },
            std::cmp::Ordering::Less => Compared::Older,
        },
        _ => Compared::Unknown,
    }
}

/// What the registry says of an image, without pulling it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Remote {
    /// The digest bootc gives the image once it's booted: this node's
    /// architecture's, when the reference is an index (#577).
    pub digest: Option<String>,
    pub version: Option<String>,
    /// It carries [`VERITY_LABEL`]`=`[`VERITY_REQUIRED`].
    pub requires_verity: bool,
    /// Its [`FROM_LABEL`].
    pub upgrade_from: Option<String>,
}

/// How long [`inspect`] may take, over both its calls: they read a
/// manifest and a config, then the manifest alone, so a registry that has
/// not answered by then is not going to.
pub const INSPECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// This node's architecture, as image indexes name it.
fn image_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// The digest of `arch`'s image, from a manifest as the registry has it
/// and that manifest's own digest: the entry for `arch` in an index, or
/// the manifest itself.
fn platform_digest(manifest: &Value, own: &str, arch: &str) -> Option<String> {
    let Some(entries) = manifest["manifests"].as_array() else {
        return Some(own.to_string());
    };
    entries
        .iter()
        .find(|m| m["platform"]["os"] == "linux" && m["platform"]["architecture"] == arch)
        .and_then(|m| m["digest"].as_str())
        .map(str::to_string)
}

/// The digest bootc will report for `image`, whose reference has the
/// digest `own`. A tag for several architectures points at an index:
/// `skopeo inspect` gives the index's digest, and bootc that of the image
/// it pulled, so the two never match (#577). Read by digest, so a tag that
/// moves meanwhile doesn't matter. `None` when it can't be told, and the
/// caller falls back to asking bootc.
/// Within what's `left` of the time.
fn booted_as(image: &str, own: &str, left: std::time::Duration) -> Option<String> {
    let out = host_run(&HostOp::SkopeoManifest {
        image: format!("{}@{own}", split_ref(image).0),
        timeout_s: left.as_secs().max(1),
    })
    .inspect_err(|e| tracing::warn!(image, error = %e, "cannot read the image's manifest"))
    .ok()?;
    platform_digest(&serde_json::from_str(&out).ok()?, own, image_arch())
}

/// Read an image's digest and version label (`skopeo inspect`).
pub fn inspect(image: &str) -> Result<Remote, String> {
    let started = std::time::Instant::now();
    let out = host_run(&HostOp::SkopeoInspect {
        image: image.into(),
        timeout_s: INSPECT_TIMEOUT.as_secs(),
    })?;
    let v: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    let text = |x: &Value| x.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    Ok(Remote {
        digest: text(&v["Digest"]).and_then(|own| {
            booted_as(
                image,
                &own,
                INSPECT_TIMEOUT.saturating_sub(started.elapsed()),
            )
        }),
        version: text(&v["Labels"][VERSION_LABEL]),
        requires_verity: v["Labels"][VERITY_LABEL].as_str() == Some(VERITY_REQUIRED),
        upgrade_from: text(&v["Labels"][FROM_LABEL]),
    })
}

/// Whether a target is offered, from its version and digest against this
/// node's: `available` is `None` when nothing can be compared (the caller
/// falls back to asking bootc), with a note when it is not plainly newer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub available: Option<bool>,
    pub note: Option<String>,
}

pub fn offer(running: &str, booted_digest: Option<&str>, remote: &Result<Remote, String>) -> Offer {
    let r = match remote {
        Ok(r) => r,
        Err(e) => {
            return Offer {
                available: None,
                note: Some(format!(
                    "cannot read the target's version ({e}), so it is not checked to be newer"
                )),
            };
        }
    };
    let version = r.version.as_deref().unwrap_or_default();
    match compare_versions(running, r.version.as_deref()) {
        Compared::Newer => Offer {
            available: Some(true),
            note: None,
        },
        Compared::Older => Offer {
            available: Some(false),
            note: Some(format!(
                "the target is {version}, older than this node's {running}; \
                 sparewall upgrade --allow-downgrade moves to it anyway"
            )),
        },
        Compared::Same => match (r.digest.as_deref(), booted_digest) {
            (Some(t), Some(b)) if t == b => Offer {
                available: Some(false),
                note: None,
            },
            (Some(_), Some(_)) => Offer {
                available: Some(true),
                note: Some(format!("the same version ({version}), rebuilt")),
            },
            _ => Offer {
                available: None,
                note: None,
            },
        },
        Compared::Unknown => Offer {
            available: None,
            note: Some(
                "the target does not say its version, so it may be an older one; \
                 sparewall upgrade --allow-downgrade moves to it anyway"
                    .into(),
            ),
        },
    }
}

/// Never backwards unless asked: an older release may not read the
/// configuration (#168), and lacks the fixes made since. `nodes`: those it
/// would be deployed on, this one first. An image that doesn't say its
/// version may be an older one (#686). One that can't be read is for the
/// caller to judge.
pub fn older_refusal(
    target: &str,
    remote: &Result<Remote, String>,
    nodes: &[(&str, Option<&str>)],
    allow_downgrade: bool,
) -> Option<String> {
    let r = remote.as_ref().ok()?;
    if allow_downgrade {
        return None;
    }
    let anyway = "sparewall upgrade --allow-downgrade moves to it anyway";
    let Some(version) = r.version.as_deref().filter(|v| parse_version(v).is_some()) else {
        return Some(format!(
            "{target} doesn't say its version, so it may be an older release: {anyway}"
        ));
    };
    let (name, runs) = nodes
        .iter()
        .filter_map(|(n, v)| Some((n, (*v)?)))
        .find(|(_, v)| compare_versions(v, Some(version)) == Compared::Older)?;
    Some(format!(
        "{target} is {version}, older than {name}'s {runs}: an older release may not read this \
         configuration; {anyway}"
    ))
}

/// Whether moving from `running` to `target` crosses a major version.
/// `None`: one of them can't be read.
pub fn crosses_major(running: &str, target: Option<&str>) -> Option<bool> {
    Some(parse_version(target?)?.major > parse_version(running)?.major)
}

/// Why a node can't move straight to an image (#619).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub why: String,
    /// The release to move to first, if the image names one.
    pub first: Option<String>,
    /// It's only that a node hasn't said its version.
    pub unsaid: bool,
}

impl Step {
    /// The image of the release to move to first, in `target`'s repository.
    pub fn image(&self, target: &str) -> Option<String> {
        Some(format!("{}:{}", split_ref(target).0, self.first.as_ref()?))
    }

    /// What to do about it, as a sentence.
    pub fn advice(&self, target: &str) -> String {
        match (&self.first, self.image(target)) {
            (Some(v), Some(image)) => {
                format!("upgrade to {v} first: sparewall upgrade --image {image}")
            }
            _ if self.unsaid => "try again once it has (sparewall status shows the pair)".into(),
            _ => "see its release notes for the release to upgrade to first".into(),
        }
    }
}

/// Whether every node may move straight to `remote`, by its [`FROM_LABEL`],
/// or without one, by staying within its major version (#619). `nodes`:
/// each node's name and version (`None`: not known). An image whose
/// version can't be read and that has no such label goes ahead, as before
/// versions were compared. A rebuild (`0.16.1+r3`) counts as its release.
pub fn step_first(remote: &Remote, nodes: &[(&str, Option<&str>)]) -> Option<Step> {
    let to = remote.version.as_deref().and_then(parse_version);
    let from = remote.upgrade_from.as_deref().and_then(parse_version);
    let held: Vec<String> = nodes
        .iter()
        .filter_map(|(name, version)| {
            let runs = version.and_then(parse_version);
            let ok = match (&runs, &to, &from) {
                // Not forwards: older_refusal's.
                (Some(r), Some(t), _) if t.cmp_precedence(r).is_le() => true,
                (Some(r), _, Some(f)) => r.cmp_precedence(f).is_ge(),
                (Some(r), Some(t), None) => t.major <= r.major,
                // It may be an older one, or of another major version.
                (None, _, Some(_)) | (None, Some(_), None) => false,
                (_, None, None) => true,
            };
            (!ok).then(|| match version {
                Some(v) => format!("{name} runs {v}"),
                None => format!("{name} hasn't said which version it runs"),
            })
        })
        .collect();
    if held.is_empty() {
        return None;
    }
    let version = remote.version.as_deref().unwrap_or("the target");
    let held = held.join(", and ");
    // Every version that is known is late enough.
    let known: Vec<_> = nodes.iter().copied().filter(|n| n.1.is_some()).collect();
    if known.len() < nodes.len() && step_first(remote, &known).is_none() {
        return Some(Step {
            why: format!("{version} can't be checked against each node's version: {held}"),
            first: None,
            unsaid: true,
        });
    }
    Some(match from {
        Some(mut f) => {
            // Its own tag, which a rebuild moves: a tag can't hold a `+`.
            f.build = semver::BuildMetadata::EMPTY;
            Step {
                why: format!("{version} upgrades from {f} or later, and {held}"),
                first: Some(f.to_string()),
                unsaid: false,
            }
        }
        None => Step {
            why: format!(
                "{version} is a new major version whose image doesn't say which releases \
                 upgrade to it, and {held}"
            ),
            first: None,
            unsaid: false,
        },
    })
}

/// The other node a run would deploy to, and its version if it has said:
/// none for a standalone node, or a held pair's, which is upgraded alone.
pub fn pair_peer(pair: &Pair, held: bool) -> Option<(String, Option<String>)> {
    let p = pair.lock().unwrap_or_else(|p| p.into_inner());
    if held || !p.paired {
        return None;
    }
    p.peer.clone().map(|n| (n, p.peer_version.clone()))
}

/// This node and `peer`, for [`step_first`].
pub fn both<'a>(
    running: &'a str,
    peer: Option<&'a (String, Option<String>)>,
) -> Vec<(&'a str, Option<&'a str>)> {
    let mut nodes = vec![("this node", Some(running))];
    nodes.extend(peer.map(|(n, v)| (n.as_str(), v.as_deref())));
    nodes
}

/// Marks a scheduled run's refusal as a skip, not a failure (`schedule`).
pub const NOT_SCHEDULED: &str = "not in a window: ";

/// Why a scheduled upgrade doesn't move to this image (#619): a new major
/// version for one of the nodes, or one that can't be ruled out, since it's
/// someone's to start; one older than a node runs; or one a node has to
/// reach through another release.
pub fn schedule_refusal(remote: &Remote, nodes: &[(&str, Option<&str>)]) -> Option<String> {
    let by_hand = "start it with sparewall upgrade";
    let Some(version) = remote
        .version
        .as_deref()
        .filter(|v| parse_version(v).is_some())
    else {
        return Some(format!(
            "the channel's image doesn't say its version, so it may be a new major one: {by_hand}"
        ));
    };
    for (name, runs) in nodes {
        match runs.and_then(|r| crosses_major(r, Some(version))) {
            // Nor backwards, for either: a pair left half upgraded by hand.
            Some(false)
                if compare_versions(runs.unwrap_or_default(), Some(version)) == Compared::Older =>
            {
                return Some(format!(
                    "{name} runs {}, newer than {version}: a window doesn't move a node back",
                    runs.unwrap_or_default()
                ));
            }
            Some(false) => {}
            Some(true) => {
                return Some(format!(
                    "{version} is a new major version for {name} ({}): read its release notes, \
                     then {by_hand}",
                    runs.unwrap_or_default()
                ));
            }
            None => return Some(format!("{name} hasn't said which version it runs")),
        }
    }
    step_first(remote, nodes).map(|s| s.why)
}

/// [`step_first`], as the refusal of an upgrade.
pub fn step_refusal(
    target: &str,
    remote: &Result<Remote, String>,
    nodes: &[(&str, Option<&str>)],
    allow_skip: bool,
) -> Option<String> {
    if allow_skip {
        return None;
    }
    let s = step_first(remote.as_ref().ok()?, nodes)?;
    Some(format!(
        "{}: {}. sparewall upgrade --allow-skip goes ahead anyway",
        s.why,
        s.advice(target)
    ))
}

/// Why `node`, whose readiness step found `state` (`None`: it hasn't
/// said), mustn't deploy an image that requires fs-verity; `None` when
/// it may.
pub fn unready(node: &str, state: Option<&str>) -> Option<String> {
    let docs = crate::verity::DOCS;
    match state {
        Some("ready") => None,
        Some("unsupported") => Some(format!(
            "{node}'s disk can't hold fs-verity (XFS, or ext4 made without the verity feature): \
             rebuild it from 0.13.0 or later media first: {docs}"
        )),
        Some("incomplete") => Some(format!(
            "{node} has ostree objects without fs-verity yet: see its verified-boot health check, \
             and run systemctl restart sparewall-verity-ready there"
        )),
        Some(other) => Some(format!("{node}'s readiness is {other:?}, not ready")),
        None => Some(format!(
            "{node} hasn't said that it's ready: it runs a release before 0.13.0, or its \
             sparewall-verity-ready.service hasn't finished; upgrade it to 0.13.x and wait for \
             its verified-boot health check to be ok"
        )),
    }
}

/// Refuse an image that requires fs-verity unless every node it would be
/// deployed on is ready (#530). `nodes`: each node's name and readiness.
/// No flag overrides it: past it is a node that doesn't boot.
pub fn verity_refusal(
    target: &str,
    remote: &Result<Remote, String>,
    nodes: &[(&str, Option<&str>)],
) -> Option<String> {
    let r = remote.as_ref().ok()?;
    if !r.requires_verity {
        return None;
    }
    let why: Vec<String> = nodes.iter().filter_map(|(n, s)| unready(n, *s)).collect();
    (!why.is_empty()).then(|| {
        format!(
            "{target} requires fs-verity on every ostree object (verified boot), and a node \
             without it stops at boot with no rollback: {}",
            why.join("; ")
        )
    })
}

/// What a start allows that is otherwise refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Allow {
    /// An older release than this node's (`--allow-downgrade`).
    pub downgrade: bool,
    /// Past the release the target says to go through (`--allow-skip`).
    pub skip: bool,
    /// Not a person's: a window's, which has rules of its own
    /// ([`schedule_refusal`]), and deploys only the image they passed.
    pub scheduled: bool,
}

/// Whether the versions of `nodes`, this one first, let them move to
/// `target`, and the digest a scheduled run may deploy. The tag may have
/// moved since the window looked at it, and the peer's version is asked
/// now, so a scheduled run's rules are checked here again, and a refusal is
/// a skip as it was there, not a failure that blocks the next windows.
fn version_rules(
    target: &str,
    remote: &Result<Remote, String>,
    allow: Allow,
    nodes: &[(&str, Option<&str>)],
) -> Result<Option<String>, String> {
    if allow.scheduled {
        let digest = match remote {
            Err(e) => Err(format!("cannot check the channel: {e}")),
            Ok(r) => match schedule_refusal(r, nodes) {
                Some(why) => Err(why),
                None => r
                    .digest
                    .clone()
                    .ok_or_else(|| format!("the registry gave no digest for {target}")),
            },
        };
        return digest.map(Some).map_err(|e| format!("{NOT_SCHEDULED}{e}"));
    }
    match older_refusal(target, remote, nodes, allow.downgrade)
        .or_else(|| step_refusal(target, remote, nodes, allow.skip))
    {
        Some(why) => Err(why),
        None => Ok(None),
    }
}

/// The checks of the target before anything is touched: never backwards,
/// and never past a release it has to go through, unless asked; and never
/// an image that requires fs-verity on a node that isn't ready. `peer`:
/// the other node the run deploys to, which has to qualify too. A target
/// that can't be read goes ahead, unless `scheduled`: the registry's word
/// on a tag isn't signed, so this only saves a download, and
/// [`Rules`] decide.
/// Returns the digest that a scheduled run may deploy.
async fn check_target(
    target: &str,
    allow: Allow,
    node: &str,
    peer: Option<(&str, Link)>,
) -> Result<Option<String>, String> {
    let t = target.to_string();
    let remote = tokio::task::spawn_blocking(move || inspect(&t))
        .await
        .map_err(|e| e.to_string())?;
    check_remote(target, remote, allow, node, peer).await
}

/// `target`'s repository at `image`'s digest.
pub fn at_digest(target: &str, image: &str) -> String {
    format!("{}@{}", split_ref(target).0, digest_of(image))
}

/// The checks of an image that was downloaded, before it's applied.
#[allow(async_fn_in_trait)]
pub trait Judge {
    /// Refuse `image` (`reference@digest`), and say why.
    async fn check(&self, image: &str) -> Result<(), String>;
}

/// What a start was allowed, and the nodes it deploys to.
struct Rules<'a> {
    target: &'a str,
    allow: Allow,
    node: &'a str,
    peer: Option<(&'a str, Link)>,
}

/// The same checks of what was downloaded (#686), by its digest: that
/// covers the version and the labels, and bootc has checked its signature.
/// What the registry says of a tag proves nothing, and may be about
/// another image than the one bootc got. So one that can't be read isn't
/// applied.
impl Judge for Rules<'_> {
    async fn check(&self, image: &str) -> Result<(), String> {
        let reference = at_digest(self.target, image);
        let mut tries = 0;
        let remote = loop {
            tries += 1;
            let i = reference.clone();
            match tokio::task::spawn_blocking(move || inspect(&i))
                .await
                .map_err(|e| e.to_string())?
            {
                Ok(r) => break r,
                Err(e) if tries >= TIMING.download_tries => {
                    return Err(format!(
                        "cannot read the version of {reference}, which was downloaded: {e}"
                    ));
                }
                Err(e) => {
                    tracing::warn!(tries, error = %e, "reading the downloaded image's version failed; retrying");
                    tokio::time::sleep(TIMING.download_retry).await;
                }
            }
        };
        check_remote(self.target, Ok(remote), self.allow, self.node, self.peer)
            .await
            .map(|_| ())
            .map_err(|e| e.trim_start_matches(NOT_SCHEDULED).to_string())
    }
}

async fn check_remote(
    target: &str,
    remote: Result<Remote, String>,
    allow: Allow,
    node: &str,
    peer: Option<(&str, Link)>,
) -> Result<Option<String>, String> {
    let running = sparewall_core::VERSION;
    // This node first: the peer needn't be asked for its refusal.
    let own = (node, Some(running));
    let mut digest = version_rules(target, &remote, allow, &[own])?;
    let Ok(r) = &remote else { return Ok(None) };
    let theirs = match peer {
        Some((name, link))
            if r.requires_verity || r.upgrade_from.is_some() || r.version.is_some() =>
        {
            let hello = LinkPeer {
                link,
                node: node.to_string(),
            }
            .hello()
            .await
            .map_err(|e| {
                let why = format!("{name} can't be asked whether it can move to {target}: {e}");
                match allow.scheduled {
                    true => format!("{NOT_SCHEDULED}{why}"),
                    false => why,
                }
            })?;
            Some((name, hello))
        }
        _ => None,
    };
    if let Some((name, h)) = &theirs {
        let nodes = [own, (*name, h.version.as_deref())];
        digest = version_rules(target, &remote, allow, &nodes)?;
    }
    if !r.requires_verity {
        return Ok(digest);
    }
    let own = tokio::task::spawn_blocking(crate::verity::local)
        .await
        .map_err(|e| e.to_string())?
        .map(|s| crate::verity::name(s.state));
    let mut nodes = vec![(node, own)];
    if let Some((name, h)) = &theirs {
        nodes.push((name, h.verified_boot.as_deref()));
    }
    match verity_refusal(target, &remote, &nodes) {
        Some(why) => Err(why),
        None => Ok(digest),
    }
}

/// A tag that names one build or release (`sha-…`, `0.3.1`, a rebuild's
/// `0.3.1_r2`), not a channel: an image installed from release media
/// tracks one, and it never moves, so it does not count as the node's
/// channel (#170, #187). An OCI tag cannot hold semver's `+`, so a
/// rebuild's is spelled with `_`.
fn build_tag(tag: &str) -> bool {
    let rebuild = tag.rsplit_once("_r").is_some_and(|(v, n)| {
        parse_version(v).is_some() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
    });
    tag.starts_with("sha-") || parse_version(tag).is_some() || rebuild
}

/// The image to move to: an explicit `image`, else the requested channel,
/// else the document's `updates.channel`, else the channel already
/// tracked, else `stable`. A channel is a tag of the repository the node
/// tracks (so a node installed from a mirror stays on it); a tracked build
/// or release tag is not one.
pub fn target_ref(
    image: Option<&str>,
    channel: Option<&str>,
    doc_channel: Option<&str>,
    tracked: Option<&str>,
) -> String {
    if let Some(i) = image {
        return i.to_string();
    }
    let (repo, tracked_tag) = tracked.map_or((IMAGE_REPO, None), split_ref);
    let tracked_tag = tracked_tag.filter(|t| !build_tag(t));
    let tag = channel
        .or(doc_channel)
        .or(tracked_tag)
        .unwrap_or(DEFAULT_CHANNEL);
    format!("{repo}:{tag}")
}

/// Wait for keepalived's stop. The job is queued without waiting on it
/// and its state polled: waiting holds a D-Bus call open across the
/// transition, and losing it ("D-Bus connection terminated while waiting
/// for jobs") stopped upgrades whose keepalived had in fact stopped (#29).
/// Even if queueing the stop reported an error, the unit may have
/// stopped; only a unit still running at the deadline fails.
async fn stop_keepalived(host: &Arc<dyn UpgradeHost>, t: &Timing) -> Result<(), String> {
    let queued = blocking(host, |h| h.stop_keepalived()).await;
    let deadline = Instant::now() + t.stop_timeout;
    loop {
        let last = match blocking(host, |h| h.keepalived_state()).await {
            Ok(s) if matches!(s.trim(), "inactive" | "failed") => return Ok(()),
            Ok(s) => s.trim().to_string(),
            Err(e) => e,
        };
        if Instant::now() >= deadline {
            let why = match queued {
                Err(e) => format!("stopping it failed ({e}) and it is still {last}"),
                Ok(()) => format!("it is still {last} after {}s", t.stop_timeout.as_secs()),
            };
            return Err(format!("keepalived did not stop: {why}"));
        }
        tokio::time::sleep(t.stop_poll).await;
    }
}

async fn blocking<T: Send + 'static>(
    host: &Arc<dyn UpgradeHost>,
    f: impl FnOnce(&dyn UpgradeHost) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let h = host.clone();
    tokio::task::spawn_blocking(move || f(&*h))
        .await
        .map_err(|e| e.to_string())?
}

/// The peer, as the upgrade sees it through the sync tunnel.
#[allow(async_fn_in_trait)]
pub trait UpgradePeer {
    async fn hello(&self) -> Result<HelloReply, String>;
    /// Ask the peer to stage `image` and reboot, only if it has `digest`
    /// when one is given.
    async fn upgrade(&self, image: &str, digest: Option<&str>) -> Result<(), String>;
}

/// How long the peer may take to download and stage an upgrade.
const STAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45 * 60);

/// How long a hello may take.
const HELLO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The peer over the sync tunnel.
pub struct LinkPeer {
    pub link: Link,
    /// This node's name, which `Hello` carries.
    pub node: String,
}

impl UpgradePeer for LinkPeer {
    async fn hello(&self) -> Result<HelloReply, String> {
        let mut conn = connect(self.link).await?;
        // Bounded (#419), as the sync loop's hello is: the failover gate
        // and its role poll call this, and their own deadlines are only
        // checked between calls.
        crate::peer::bounded(
            "hello",
            HELLO_TIMEOUT,
            conn.hello(&self.node, PEER_PROTOCOL),
        )
        .await
    }

    async fn upgrade(&self, image: &str, digest: Option<&str>) -> Result<(), String> {
        let mut conn = connect(self.link).await?;
        // Bounded (#419), generously: the peer downloads and stages the
        // image before it replies, which a slow link makes long, but a
        // stuck stage mustn't hold the upgrade forever.
        crate::peer::bounded(
            "stage the upgrade",
            STAGE_TIMEOUT,
            conn.upgrade(image, digest),
        )
        .await
        .map(|_| ())
    }
}

/// What a run reads of this node as it goes, not once at its start: the
/// configuration hash the peer must come back on (an apply during the run
/// changes it, #440), and the role, checked again before the peer is told
/// to reboot (#454).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    pub desired: String,
    pub role: Option<String>,
}

/// How long each gate waits.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// Before asking the rebooting peer at all.
    pub peer_settle: Duration,
    /// For the peer to come back healthy and in sync on the new image.
    pub peer_timeout: Duration,
    pub peer_poll: Duration,
    pub stop_timeout: Duration,
    pub stop_poll: Duration,
    /// For the peer to take over the gateway addresses.
    pub master_timeout: Duration,
    pub master_poll: Duration,
    /// Tries at downloading this node's image, and the wait between them.
    pub download_tries: u32,
    pub download_retry: Duration,
}

pub const TIMING: Timing = Timing {
    peer_settle: Duration::from_secs(30),
    peer_timeout: Duration::from_secs(20 * 60),
    peer_poll: Duration::from_secs(10),
    stop_timeout: Duration::from_secs(30),
    stop_poll: Duration::from_millis(500),
    master_timeout: Duration::from_secs(60),
    master_poll: Duration::from_secs(2),
    download_tries: 3,
    download_retry: Duration::from_secs(15),
};

fn event(events: &broadcast::Sender<Value>, step: &str, detail: impl Into<String>) {
    let detail = detail.into();
    tracing::info!(step, %detail, "upgrade");
    let _ = events.send(json!({"type": "upgrade", "step": step, "detail": detail}));
}

/// A planned upgrade.
pub enum Planned {
    /// Run it here: upgrade `peer` first, if there is one.
    Run {
        target: String,
        /// Deploy it only if it has this digest (a scheduled run).
        digest: Option<String>,
        /// The peer's name, and how to reach it.
        peer: Option<(String, Link)>,
        steps: Vec<String>,
    },
    /// This node is the backup: the master runs it.
    Forward { link: Link, master: String },
}

/// Plan an upgrade and check its preconditions; the work happens in
/// [`run`], or on the master.
pub async fn plan(
    core: &Core,
    events: &broadcast::Sender<Value>,
    pair: &Pair,
    channel: Option<String>,
    image: Option<String>,
    allow: Allow,
) -> Result<Planned, String> {
    let (doc, node) = with_core_raw(core, events, |c| {
        Ok((c.active_document()?, c.node().to_string()))
    })
    .await
    .map_err(|e| e.to_string())?;
    let doc_channel = doc
        .as_ref()
        .and_then(|d| d.updates.as_ref())
        .and_then(|u| u.channel.clone());
    let tracked = tokio::task::spawn_blocking(tracked_ref)
        .await
        .map_err(|e| e.to_string())?;
    let target = target_ref(
        image.as_deref(),
        channel.as_deref(),
        doc_channel.as_deref(),
        tracked.as_deref(),
    );
    let Some((own, peer_addr, peer)) = doc.as_ref().and_then(|d| tunnel_addrs(d, &node)) else {
        let digest = check_target(&target, allow, &node, None).await?;
        return Ok(Planned::Run {
            target: target.clone(),
            digest,
            peer: None,
            steps: vec![
                format!("stage {target} on {node}"),
                "reboot (one reboot of downtime)".into(),
            ],
        });
    };
    let link = Link {
        own,
        peer: peer_addr,
    };
    // A held pair (#453): neither node holds the gateway addresses, so
    // there is nothing to hand over, and nothing asked of the peer: its
    // sync state doesn't matter (review of #458). This node is upgraded
    // on its own; the peer is upgraded by running it there.
    if doc.as_ref().is_some_and(|d| d.cluster.hold) {
        let digest = check_target(&target, allow, &node, None).await?;
        return Ok(Planned::Run {
            target: target.clone(),
            digest,
            peer: None,
            steps: vec![
                format!("the pair is held (cluster.hold): upgrade {node} alone, with no handover"),
                format!("stage {target} on {node}"),
                format!("reboot {node}; then run sparewall upgrade on {peer} too"),
            ],
        });
    }
    let p = pair.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if p.state.as_ref().map(|s| s.name()) != Some("in-sync") {
        return Err(format!(
            "the pair is not in sync ({:?}); upgrade only an in-sync pair",
            p.state.map(|s| s.name())
        ));
    }
    match p.role.as_deref() {
        Some("MASTER") => {}
        Some("BACKUP") => return Ok(Planned::Forward { link, master: peer }),
        role => {
            return Err(format!(
                "run the upgrade on the master; this node is {}",
                role.unwrap_or("unknown")
            ));
        }
    }
    // Only where this node runs it: a backup forwards to the master above,
    // which compares with its own version (they may differ mid-upgrade),
    // and asks the backup whether it's ready, before either is touched.
    let digest = check_target(&target, allow, &node, Some((&peer, link))).await?;
    Ok(Planned::Run {
        target: target.clone(),
        digest,
        peer: Some((peer.clone(), link)),
        steps: vec![
            format!("download {target} on {node}, without applying it"),
            format!("stage {target} on {peer} (standby) and reboot it"),
            format!("wait for {peer} to return healthy and in sync"),
            format!("hand the gateway addresses to {peer}, unless {node} already runs {target}"),
            format!("apply the downloaded image on {node} and reboot it"),
        ],
    })
}

/// Plan an upgrade and start it. On the backup, `forward` sends it to the
/// master (a master that is asked never forwards it back). Returns the
/// plan, in words.
pub async fn start(
    core: &Core,
    events: &broadcast::Sender<Value>,
    pair: &Pair,
    channel: Option<String>,
    image: Option<String>,
    allow: Allow,
    forward: bool,
) -> Result<Vec<String>, String> {
    // The common case, before planning; claim_run() decides atomically.
    if running() {
        return Err(ALREADY_RUNNING.to_string());
    }
    match plan(core, events, pair, channel.clone(), image.clone(), allow).await? {
        Planned::Run {
            target,
            digest,
            peer,
            steps,
        } => {
            let running = claim_run()?;
            let (core, events, pair) = (core.clone(), events.clone(), pair.clone());
            tokio::spawn(async move {
                let _running = running;
                run(core, events, target, digest, allow, peer, pair).await;
            });
            Ok(steps)
        }
        Planned::Forward { link, master } if forward => {
            forward_to(link, master, channel, image, allow, events.clone()).await
        }
        Planned::Forward { master, .. } => Err(format!(
            "{master} asked this node to run the upgrade, but this node is the backup"
        )),
    }
}

/// Whether an upgrade event is its last.
pub fn ends(event: &Value) -> bool {
    matches!(event["step"].as_str(), Some("failed" | "done" | "reboot"))
}

type Started = oneshot::Sender<Result<Vec<String>, String>>;

/// Have the master run the upgrade, and relay its events here, named,
/// until it ends or the connection does (when this node reboots).
async fn forward_to(
    link: Link,
    master: String,
    channel: Option<String>,
    image: Option<String>,
    allow: Allow,
    events: broadcast::Sender<Value>,
) -> Result<Vec<String>, String> {
    let (tx, rx) = oneshot::channel();
    let name = master.clone();
    // The proxy's stream is not Send: the relay runs on a thread of its
    // own.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        rt.block_on(async move {
            let mut tx = Some(tx);
            let why = relay(link, &name, channel, image, allow, &events, &mut tx).await;
            match tx.take() {
                // The master never answered with a plan.
                Some(t) => {
                    let _ = t.send(Err(why));
                }
                // This node going down for its own upgrade ends the relay too.
                None if why.is_empty() || REBOOTING.load(Ordering::SeqCst) => {}
                None => event(
                    &events,
                    "failed",
                    format!("lost {name}, which runs the upgrade: {why}"),
                ),
            }
        })
    });
    rx.await
        .map_err(|_| format!("{master} did not answer"))?
        .map_err(|e| format!("{master} did not start the upgrade: {e}"))
}

/// The relay itself. Sends the plan on `tx` (taking it), then the events;
/// returns why it stopped, or "" at the upgrade's end.
async fn relay(
    link: Link,
    name: &str,
    channel: Option<String>,
    image: Option<String>,
    allow: Allow,
    events: &broadcast::Sender<Value>,
    tx: &mut Option<Started>,
) -> String {
    let mut conn = match connect(link).await {
        Ok(c) => c,
        Err(e) => return e,
    };
    let stream = match conn
        // Only when asked: a master from before #170 does not take the
        // first, nor one from before #619 the second.
        .start_upgrade(
            channel.as_deref(),
            image.as_deref(),
            allow.downgrade.then_some(true),
            allow.skip.then_some(true),
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return e.to_string(),
    };
    pin_mut!(stream);
    while let Some(item) = stream.next().await {
        let ev = match item {
            Ok(Ok(r)) => r.event,
            Ok(Err(e)) => return e.to_string(),
            Err(e) => return e.to_string(),
        };
        if ev["type"] != "upgrade" {
            continue;
        }
        let detail = ev["detail"].as_str().unwrap_or("");
        if let Some(t) = tx.take() {
            if ev["step"] != "plan" {
                *tx = Some(t);
                return if detail.is_empty() { "refused" } else { detail }.to_string();
            }
            let steps = ev["plan"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect();
            let _ = t.send(Ok(steps));
            continue;
        }
        event(
            events,
            ev["step"].as_str().unwrap_or(""),
            format!("{name}: {detail}"),
        );
        if ends(&ev) {
            return String::new();
        }
    }
    "the connection closed".into()
}

/// Carry out a planned upgrade.
pub async fn run(
    core: Core,
    events: broadcast::Sender<Value>,
    target: String,
    digest: Option<String>,
    allow: Allow,
    peer: Option<(String, Link)>,
    pair: Pair,
) {
    let node = match with_core_raw(&core, &events, |c| Ok(c.node().to_string())).await {
        Ok(v) => v,
        Err(e) => {
            event(&events, "failed", format!("upgrade stopped: {e}"));
            return;
        }
    };
    let rules = Rules {
        target: &target,
        allow,
        node: &node,
        peer: peer.as_ref().map(|(name, link)| (name.as_str(), *link)),
    };
    let link = peer.as_ref().map(|(_, link)| LinkPeer {
        link: *link,
        node: node.clone(),
    });
    let host: Arc<dyn UpgradeHost> = Arc::new(HostUpgrade);
    // Read under the lock each time: never across an await.
    let local = move || Local {
        desired: core
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .view()
            .map(|v| v.desired)
            .unwrap_or_default(),
        role: pair.lock().unwrap_or_else(|p| p.into_inner()).role.clone(),
    };
    let image = Image {
        target: &target,
        digest: digest.as_deref(),
    };
    let _ = run_with(
        &host,
        link.as_ref(),
        &local,
        image,
        &rules,
        &events,
        &TIMING,
    )
    .await;
}

/// What a run deploys: an image, and its digest if only that one will do
/// (a scheduled run: the image its rules passed, wherever the tag moves).
#[derive(Debug, Clone, Copy)]
pub struct Image<'a> {
    pub target: &'a str,
    pub digest: Option<&'a str>,
}

/// Refuse a `deployed` image other than the one that was checked.
pub fn as_checked(deployed: &str, digest: Option<&str>) -> Result<(), String> {
    match digest {
        Some(d) if digest_of(deployed) != d => Err(format!(
            "{deployed} isn't the image that was checked ({d}): its tag moved meanwhile"
        )),
        _ => Ok(()),
    }
}

/// Download this node's image and check it, before anything is applied or
/// the peer is asked: that it's the one that passed (`image.digest`, a
/// scheduled run's), and what it says of itself (`rules`). One that's
/// refused is removed again, so a later run doesn't find it staged.
/// `None` when this node already runs the newest image.
async fn download_checked(
    host: &Arc<dyn UpgradeHost>,
    Image { target, digest }: Image<'_>,
    rules: &impl Judge,
    t: &Timing,
) -> Result<Option<String>, String> {
    let Some(got) = download(host, target, t).await? else {
        return Ok(None);
    };
    let checked = match as_checked(&got, digest) {
        Ok(()) => rules.check(&got).await,
        e => e,
    };
    if let Err(e) = checked {
        let image = got.clone();
        let left = match blocking(host, move |h| h.discard(&image)).await {
            Ok(()) => String::new(),
            Err(e) => format!(
                ". It couldn't be removed ({e}); the next reboot discards it, or ostree admin undeploy 0"
            ),
        };
        return Err(format!("{e}. Nothing was applied{left}"));
    }
    Ok(Some(got))
}

/// The upgrade, against any host and peer. `local` reads this node's
/// desired configuration hash, which the peer must be running when it
/// returns, and its role.
/// Every gate that fails stops the upgrade; if this node had stopped
/// keepalived, it starts it again to take the addresses back.
pub async fn run_with<P: UpgradePeer>(
    host: &Arc<dyn UpgradeHost>,
    peer: Option<&P>,
    local: &(dyn Fn() -> Local + Sync),
    image: Image<'_>,
    rules: &impl Judge,
    events: &broadcast::Sender<Value>,
    t: &Timing,
) -> Result<(), String> {
    let target = image.target;
    let mut handed_over = false;
    let r = async {
        let Some(p) = peer else {
            event(events, "stage", format!("staging {target} on this node"));
            let staged = download_checked(host, image, rules, t).await?;
            if staged.is_none() {
                event(events, "done", "already running the newest image");
                return Ok(());
            }
            blocking(host, |h| h.apply_downloaded()).await?;
            return reboot(host, events).await;
        };
        // While this node still has its own WAN: once it hands over, its
        // traffic leaves through the peer, which may not reach out yet
        // (#175, #176). Nothing after the handover needs the network.
        event(
            events,
            "download",
            format!("downloading {target} on this node, without applying it"),
        );
        let ours_new = download_checked(host, image, rules, t).await?;
        // The one image both nodes are to run: the peer resolves the tag
        // for itself, and mustn't get another (#686).
        let ours = match &ours_new {
            Some(d) => d.clone(),
            None => {
                blocking(host, |h| {
                    h.booted()
                        .ok_or_else(|| "cannot tell which image this node runs".to_string())
                })
                .await?
            }
        };
        if ours_new.is_none() {
            // Nothing new here: if the peer runs the same image, so is
            // there. References may differ (a channel, a build tag); the
            // digest says.
            let peer_image = p.hello().await?.image;
            if peer_image.is_some_and(|pi| digest_of(&pi) == digest_of(&ours)) {
                event(events, "done", "both nodes already run the newest image");
                return Ok(());
            }
            as_checked(&ours, image.digest)?;
            // The peer may run a newer one.
            rules.check(&ours).await?;
        }
        let image = Image {
            target,
            digest: Some(digest_of(&ours)),
        };
        // The peer already on what this node downloaded (a run that stopped
        // after the peer's reboot, #439): no staging, straight to the gate.
        let first = match &ours_new {
            Some(_) => Some(p.hello().await?),
            None => None,
        };
        let peer_on_it = match (&ours_new, &first) {
            (Some(d), Some(h)) => h
                .image
                .as_deref()
                .is_some_and(|pi| digest_of(pi) == digest_of(d)),
            _ => false,
        };
        if peer_on_it {
            event(
                events,
                "peer-ready",
                "the peer already runs the new image; checking it before the handover",
            );
            peer_gate(p, None, image.digest, local, t).await?;
        } else {
            upgrade_peer(p, first, local, image, events, t).await?;
        }
        let Some(downloaded) = ours_new else {
            // Already on the target (a run that stopped after the
            // handover, say): only the peer needed it.
            event(
                events,
                "done",
                "this node already runs the newest image and keeps the gateway addresses",
            );
            return Ok(());
        };
        event(
            events,
            "failover",
            "stopping keepalived to hand over the gateway addresses",
        );
        handed_over = true;
        stop_keepalived(host, t).await?;
        wait_peer_master(p, t).await?;
        event(
            events,
            "stage",
            format!("applying {downloaded}, downloaded earlier, on this node"),
        );
        blocking(host, |h| h.apply_downloaded()).await?;
        reboot(host, events).await
    }
    .await;
    if let Err(e) = &r {
        event(events, "failed", format!("upgrade stopped: {e}"));
        if handed_over && let Err(e2) = blocking(host, |h| h.start_keepalived()).await {
            tracing::error!(error = %e2, "cannot start keepalived again");
        }
    }
    r
}

/// Reboot into the staged image. The `reboot` step is the last one, so it's
/// only sent once the reboot is on its way (#652): it starts seconds later
/// (`HostOp::RebootSoon`), and the step gets out before it.
async fn reboot(
    host: &Arc<dyn UpgradeHost>,
    events: &broadcast::Sender<Value>,
) -> Result<(), String> {
    blocking(host, |h| h.reboot_soon()).await.map_err(|e| {
        format!("the reboot could not be started: {e}. The new image runs from the next reboot on")
    })?;
    event(events, "reboot", "rebooting into the new image");
    Ok(())
}

/// Download this node's image, a few times before giving up: nothing has
/// moved yet, so a failure only stops the run.
async fn download(
    host: &Arc<dyn UpgradeHost>,
    target: &str,
    t: &Timing,
) -> Result<Option<String>, String> {
    let mut tries = 0;
    loop {
        tries += 1;
        let image = target.to_string();
        match blocking(host, move |h| h.download(&image)).await {
            Ok(r) => return Ok(r),
            Err(e) if tries >= t.download_tries => {
                return Err(format!("cannot download {target} on this node: {e}"));
            }
            Err(e) => {
                tracing::warn!(tries, error = %e, "downloading the image failed; retrying");
                tokio::time::sleep(t.download_retry).await;
            }
        }
    }
}

/// An image reference's digest, or the reference: references may differ
/// (a channel, a build tag) where the digest is the same.
fn digest_of(i: &str) -> &str {
    i.rsplit_once('@').map_or(i, |(_, d)| d)
}

/// The reference to ask the peer for. A node older than 0.15.0 (#619), or
/// one that doesn't say its version, ignores the digest beside it and
/// takes whatever the tag points at: it gets the image by digest. It then
/// tracks that and no channel, until the next upgrade names one.
fn peer_reference(target: &str, digest: Option<&str>, version: Option<&str>) -> String {
    let first = semver::Version::parse("0.15.0-rc1").expect("a version");
    match digest {
        Some(d)
            if version
                .and_then(parse_version)
                .is_none_or(|v| v.cmp_precedence(&first).is_lt()) =>
        {
            at_digest(target, d)
        }
        _ => target.to_string(),
    }
}

async fn upgrade_peer<P: UpgradePeer>(
    peer: &P,
    before: Option<HelloReply>,
    local: &(dyn Fn() -> Local + Sync),
    Image { target, digest }: Image<'_>,
    events: &broadcast::Sender<Value>,
    t: &Timing,
) -> Result<(), String> {
    let before = match before {
        Some(h) => h,
        None => peer.hello().await?,
    };
    if before.image.is_none() {
        return Err(format!("{} does not report its image yet", before.node));
    }
    // The roles again, now (#454): the download before this can take
    // minutes, and the node told to reboot must not hold the addresses.
    let me = local();
    if me.role.as_deref() != Some("MASTER") || before.role.as_deref() != Some("BACKUP") {
        return Err(format!(
            "the roles moved during the run: this node is {}, {} is {}; nothing was rebooted",
            me.role.as_deref().unwrap_or("unknown"),
            before.node,
            before.role.as_deref().unwrap_or("unknown")
        ));
    }
    event(
        events,
        "stage-peer",
        format!("staging {target} on {}", before.node),
    );
    let reference = peer_reference(target, digest, before.version.as_deref());
    peer.upgrade(&reference, digest)
        .await
        .map_err(|e| format!("{} rejected the upgrade: {e}", before.node))?;
    tokio::time::sleep(t.peer_settle).await;
    peer_gate(peer, before.image.as_deref(), digest, local, t).await?;
    event(
        events,
        "peer-ready",
        format!("{} is back on the new image", before.node),
    );
    Ok(())
}

/// Gate: the peer back (on another image than `old`, if given, and on the
/// one with `digest`: any other stops the run), the
/// backup, with a stated health that isn't failed, not applying, and on
/// this node's configuration as it is now (#440). A timeout says which
/// of these it wasn't.
async fn peer_gate<P: UpgradePeer>(
    peer: &P,
    old: Option<&str>,
    digest: Option<&str>,
    local: &(dyn Fn() -> Local + Sync),
    t: &Timing,
) -> Result<(), String> {
    let t0 = Instant::now();
    let mut why = "it did not answer".to_string();
    let mut name = "the peer".to_string();
    loop {
        if t0.elapsed() > t.peer_timeout {
            return Err(format!(
                "{name} was not ready within {} minutes: {why}",
                t.peer_timeout.as_secs() / 60
            ));
        }
        if let Ok(h) = peer.hello().await {
            name = h.node.clone();
            let ours = local().desired;
            let not = if h.image.is_none() {
                Some("it doesn't report its image yet".to_string())
            } else if old.is_some() && h.image.as_deref() == old {
                Some(
                    "it still runs the old image (if it didn't reboot, run bootc rollback there)"
                        .into(),
                )
            } else if let Some(i) = &h.image
                && let Err(e) = as_checked(i, digest)
            {
                return Err(format!("{name} came back on another image: {e}"));
            } else if h.health.is_none() || h.health.as_deref() == Some("failed") {
                Some(format!(
                    "its health is {}",
                    h.health.as_deref().unwrap_or("unknown")
                ))
            } else if h.role.as_deref() != Some("BACKUP") {
                Some(format!(
                    "it is {}, not BACKUP",
                    h.role.as_deref().unwrap_or("of unknown role")
                ))
            } else if h.applying || h.desired != ours || h.applied.as_deref() != Some(ours.as_str())
            {
                Some("it is not running this node's configuration yet".into())
            } else {
                None
            };
            match not {
                None => return Ok(()),
                Some(w) => why = w,
            }
        }
        tokio::time::sleep(t.peer_poll).await;
    }
}

async fn wait_peer_master<P: UpgradePeer>(peer: &P, t: &Timing) -> Result<(), String> {
    let t0 = Instant::now();
    while t0.elapsed() < t.master_timeout {
        if let Ok(h) = peer.hello().await
            && h.role.as_deref() == Some("MASTER")
        {
            return Ok(());
        }
        tokio::time::sleep(t.master_poll).await;
    }
    Err("the peer did not become master".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #170: versions sort as semver says, with what builds before #170
    /// reported (git describe) read as the dev prerelease they now are.
    #[test]
    fn versions_sort_as_releases_do() {
        let order = [
            "0.3.0",
            "0.3.0-1-gfe4180b",
            "0.3.1-dev.2+gabc",
            "0.3.1-rc1",
            "0.3.1-rc1-3-gabcdef1",
            "0.3.1-rc2",
            "0.3.1",
            "0.3.2-dev.1+gdef",
            "0.4.0-rc1",
            "v0.4.0",
        ];
        for w in order.windows(2) {
            assert_eq!(
                compare_versions(w[0], Some(w[1])),
                Compared::Newer,
                "{} < {}",
                w[0],
                w[1]
            );
            assert_eq!(
                compare_versions(w[1], Some(w[0])),
                Compared::Older,
                "{} > {}",
                w[1],
                w[0]
            );
        }
        assert_eq!(
            parse_version("0.3.0-1-gfe4180b").unwrap().to_string(),
            "0.3.1-dev.1+gfe4180b"
        );
        // Build metadata does not make a version newer.
        assert_eq!(
            compare_versions("0.3.2-dev.1+gaaa", Some("0.3.2-dev.1+gbbb")),
            Compared::Same
        );
        // A rebuild (#187) is the same version, and so is a later one.
        for (a, b) in [
            ("0.3.3", "0.3.3+r1"),
            ("0.3.3+r1", "0.3.3+r2"),
            ("0.3.3+r9", "0.3.3+r10"),
            ("0.3.3+r2", "0.3.3+r2"),
        ] {
            assert_eq!(compare_versions(a, Some(b)), Compared::Same, "{a} {b}");
        }
        // But never an earlier one (#686).
        for (a, b) in [
            ("0.3.3+r1", "0.3.3"),
            ("0.3.3+r2", "0.3.3+r1"),
            ("0.3.3+r10", "0.3.3+r9"),
        ] {
            assert_eq!(compare_versions(a, Some(b)), Compared::Older, "{a} {b}");
        }
        assert_eq!(compare_versions("0.3.3+r4", Some("0.3.4")), Compared::Newer);
        assert_eq!(compare_versions("0.3.1", None), Compared::Unknown);
        assert_eq!(
            compare_versions("0.3.1", Some("not a version")),
            Compared::Unknown
        );
    }

    /// #577: an index gives the digest of the node's own architecture,
    /// which is the one bootc reports, and a plain image its own.
    #[test]
    fn an_index_is_compared_by_this_architectures_digest() {
        let index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": "sha256:sbom", "platform": {"os": "unknown", "architecture": "unknown"}},
                {"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
                {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}},
            ],
        });
        let of = |arch| platform_digest(&index, "sha256:index", arch);
        assert_eq!(of("amd64").as_deref(), Some("sha256:amd"));
        assert_eq!(of("arm64").as_deref(), Some("sha256:arm"));
        assert_eq!(of("s390x"), None);
        let plain = json!({"schemaVersion": 2, "config": {}, "layers": []});
        assert_eq!(
            platform_digest(&plain, "sha256:own", "amd64").as_deref(),
            Some("sha256:own")
        );
        // The image this node runs isn't a rebuild of itself.
        let remote = Ok(Remote {
            digest: of("amd64"),
            version: Some("1.0.0".into()),
            ..Remote::default()
        });
        assert_eq!(
            offer("1.0.0", Some("sha256:amd"), &remote).available,
            Some(false)
        );
    }

    #[test]
    fn an_older_target_is_refused_unless_asked() {
        let at = |v: &str| -> Result<Remote, String> {
            Ok(Remote {
                digest: Some("sha256:x".into()),
                version: Some(v.into()),
                ..Remote::default()
            })
        };
        let refusal = |runs: &str, r: &Result<Remote, String>, allow| {
            older_refusal("r:stable", r, &[("fw1", Some(runs))], allow)
        };
        let e = refusal("0.3.2", &at("0.3.1"), false).unwrap();
        assert!(
            e.contains("r:stable is 0.3.1, older than fw1's 0.3.2"),
            "{e}"
        );
        assert_eq!(refusal("0.3.2", &at("0.3.1"), true), None);
        assert_eq!(refusal("0.3.1", &at("0.3.2"), false), None);
        assert_eq!(refusal("0.3.2", &at("0.3.2"), false), None);
        assert_eq!(refusal("0.3.2", &Err("no route".into()), false), None);
        // The peer, which the run deploys to as well.
        let nodes = [("fw1", Some("0.3.1")), ("fw2", Some("0.3.3"))];
        let e = older_refusal("r:stable", &at("0.3.2"), &nodes, false).unwrap();
        assert!(e.contains("older than fw2's 0.3.3"), "{e}");
        // One that doesn't say its version may be an older one (#686).
        let silent = Ok(Remote::default());
        for r in [&silent, &at("latest")] {
            let e = refusal("0.3.2", r, false).unwrap();
            assert!(e.contains("doesn't say its version"), "{e}");
            assert_eq!(refusal("0.3.2", r, true), None);
        }
    }

    #[test]
    fn an_image_requiring_verity_waits_for_every_node_to_be_ready() {
        let image = |verity: bool| -> Result<Remote, String> {
            Ok(Remote {
                digest: Some("sha256:x".into()),
                version: Some("0.14.0".into()),
                requires_verity: verity,
                upgrade_from: None,
            })
        };
        // Today's images: nothing changes, ready or not.
        assert_eq!(
            verity_refusal("r:stable", &image(false), &[("fw1", None)]),
            None
        );
        assert_eq!(
            verity_refusal("r:stable", &image(true), &[("fw1", Some("ready"))]),
            None
        );
        for (state, says) in [
            (None, "hasn't said that it's ready"),
            (Some("unsupported"), "rebuild it from 0.13.0"),
            (
                Some("incomplete"),
                "systemctl restart sparewall-verity-ready",
            ),
        ] {
            let e = verity_refusal("r:stable", &image(true), &[("fw1", state)]).unwrap();
            assert!(e.starts_with("r:stable requires fs-verity"), "{e}");
            assert!(e.contains(says), "{state:?}: {e}");
            assert!(e.contains("fw1"), "{e}");
        }
        assert!(
            verity_refusal("r:stable", &image(true), &[("fw1", Some("unsupported"))])
                .unwrap()
                .contains("#moving-to-ext4")
        );
        // A pair: one unready node refuses it, and only that one is named.
        let e = verity_refusal(
            "r:stable",
            &image(true),
            &[("fw1", Some("ready")), ("fw2", Some("unsupported"))],
        )
        .unwrap();
        assert!(e.contains("fw2's disk"), "{e}");
        assert!(!e.contains("fw1"), "{e}");
        let both = verity_refusal(
            "r:stable",
            &image(true),
            &[("fw1", Some("incomplete")), ("fw2", None)],
        )
        .unwrap();
        assert!(
            both.contains("fw1 has") && both.contains("fw2 hasn't"),
            "{both}"
        );
        // A target that can't be read goes ahead, as for versions.
        assert_eq!(
            verity_refusal("r:x", &Err("no route".into()), &[("fw1", None)]),
            None
        );
    }

    /// #619: past a release the image says to go through, or into a new
    /// major version whose image says nothing, only with the flag.
    #[test]
    fn a_major_version_is_reached_through_the_release_it_names() {
        const T: &str = "r:5000/sw:stable";
        let remote = |version: Option<&str>, from: Option<&str>| Remote {
            version: version.map(String::from),
            upgrade_from: from.map(String::from),
            ..Remote::default()
        };
        let one = |runs: &str, version: Option<&str>, from: Option<&str>| {
            step_first(&remote(version, from), &[("fw1", Some(runs))])
        };
        let v1 = |runs: &str| one(runs, Some("1.0.0"), Some("0.16.1"));
        // From the release named or later, a rebuild of it included.
        for ok in [
            "0.16.1",
            "0.16.1+r3",
            "0.16.2-dev.3+gabcdef1",
            "0.17.0",
            "1.0.0-rc1",
        ] {
            assert_eq!(v1(ok), None, "{ok}");
        }
        for no in ["0.15.2", "0.16.0", "0.16.0+r9", "0.16.1-rc1"] {
            let s = v1(no).unwrap_or_else(|| panic!("{no} went ahead"));
            assert_eq!(s.first.as_deref(), Some("0.16.1"));
            assert_eq!(s.image(T).as_deref(), Some("r:5000/sw:0.16.1"));
            assert_eq!(
                s.why,
                format!("1.0.0 upgrades from 0.16.1 or later, and fw1 runs {no}")
            );
        }
        // A rebuild named in the label is still reached by its release's tag.
        let s = one("0.15.0", Some("1.0.0"), Some("0.16.1+r2")).unwrap();
        assert_eq!(s.first.as_deref(), Some("0.16.1"));
        // Without the label (or one that can't be read): within a major
        // version, prereleases of it included, but not into the next.
        for from in [None, Some("soon")] {
            assert_eq!(one("0.13.0", Some("0.20.0"), from), None);
            assert_eq!(one("1.0.0-rc1", Some("1.9.0"), from), None);
            for to in ["1.0.0", "1.0.0-rc1", "2.0.0"] {
                let s = one("0.16.1", Some(to), from).unwrap();
                assert_eq!((s.first.as_deref(), s.image(T)), (None, None));
                assert!(s.advice(T).contains("release notes"));
            }
        }
        // A minor version's label counts too.
        assert!(one("0.15.0", Some("0.17.0"), Some("0.16.0")).is_some());
        // The same version, or an older one: not this check's.
        assert_eq!(one("1.0.0", Some("1.0.0"), Some("1.0.1")), None);
        assert_eq!(one("1.2.0", Some("0.16.1"), Some("0.13.0")), None);
        // A target that doesn't say its version goes ahead, unless its
        // label says no.
        assert_eq!(one("0.15.0", None, None), None);
        assert!(one("0.15.0", None, Some("0.16.1")).is_some());

        // Nor can a node that hasn't said show that it stays within one.
        let s = step_first(&remote(Some("0.17.0"), None), &[("fw2", None)]).unwrap();
        assert!(s.unsaid && s.first.is_none(), "{s:?}");

        // In a pair both have to qualify, and one that hasn't said doesn't.
        let r = remote(Some("1.0.0"), Some("0.16.1"));
        let pair = |a, b| step_first(&r, &[("fw1", a), ("fw2", b)]).map(|s| s.why);
        assert_eq!(pair(Some("0.16.1"), Some("0.16.1")), None);
        let both = pair(Some("0.15.0"), None).unwrap();
        assert!(
            both.ends_with("and fw1 runs 0.15.0, and fw2 hasn't said which version it runs"),
            "{both}"
        );
        let s = step_first(&r, &[("fw1", Some("0.16.1")), ("fw2", None)]).unwrap();
        assert_eq!((s.unsaid, s.first.as_deref()), (true, None));
        assert!(s.why.ends_with(": fw2 hasn't said which version it runs"));
        // The refusal gives the command, and the flag skips it.
        let r = Ok(r);
        let nodes = [("fw1", Some("0.16.1")), ("fw2", Some("0.15.0"))];
        let why = step_refusal(T, &r, &nodes, false).unwrap();
        assert!(
            why.contains("fw2 runs 0.15.0: upgrade to 0.16.1 first: "),
            "{why}"
        );
        assert!(
            why.contains("sparewall upgrade --image r:5000/sw:0.16.1."),
            "{why}"
        );
        assert_eq!(step_refusal(T, &r, &nodes, true), None);
        assert_eq!(
            step_refusal(T, &Err("no route".into()), &nodes, false),
            None
        );
        assert_eq!(crosses_major("0.16.1", Some("1.0.0-rc1")), Some(true));
        assert_eq!(crosses_major("0.16.1", None), None);
    }

    /// #619: a window never starts a new major version for either node, nor
    /// one it can't rule out, nor an image reached through another.
    #[test]
    fn a_window_stays_within_the_major_version() {
        let why = |nodes: &[(&str, Option<&str>)], version: Option<&str>, from: Option<&str>| {
            let r = Remote {
                version: version.map(String::from),
                upgrade_from: from.map(String::from),
                ..Remote::default()
            };
            schedule_refusal(&r, nodes).unwrap_or_default()
        };
        let one = [("fw1", Some("0.16.1"))];
        assert_eq!(why(&one, Some("0.16.2"), Some("0.13.0")), "");
        assert_eq!(why(&one, Some("0.17.0"), None), "");
        // Even for a node that may make the move by hand.
        assert!(why(&one, Some("1.0.0"), Some("0.16.1")).contains("new major version for fw1"));
        assert!(why(&one, None, None).contains("doesn't say its version"));
        assert!(why(&one, Some("0.17.0"), Some("0.16.2")).contains("fw1 runs 0.16.1"));
        // A pair an upgrade left half done: 1.0.1 is the standby's first 1.x.
        let half = [("fw1", Some("1.0.0")), ("fw2", Some("0.16.1"))];
        let w = why(&half, Some("1.0.1"), Some("0.16.1"));
        assert!(w.contains("new major version for fw2 (0.16.1)"), "{w}");
        // The other way round: the standby must not go back to 0.16.
        let ahead = [("fw1", Some("0.16.1")), ("fw2", Some("1.0.0"))];
        let w = why(&ahead, Some("0.16.2"), Some("0.13.0"));
        assert!(w.contains("fw2 runs 1.0.0, newer than 0.16.2"), "{w}");
        let ahead = [("fw1", Some("0.16.1")), ("fw2", Some("0.16.3"))];
        assert!(why(&ahead, Some("0.16.2"), None).contains("fw2 runs 0.16.3"));
        let unsaid = [("fw1", Some("1.0.0")), ("fw2", None)];
        assert!(why(&unsaid, Some("1.0.1"), None).contains("fw2 hasn't said"));
        let both = [("fw1", Some("1.0.0")), ("fw2", Some("1.0.0"))];
        assert_eq!(why(&both, Some("1.0.1"), Some("0.16.1")), "");
    }

    /// #619: what the start's own check refuses is a skip in a window, so
    /// the next one tries again, and a plain refusal for a person.
    #[test]
    fn a_windows_second_check_skips() {
        let window = Allow {
            scheduled: true,
            ..Default::default()
        };
        let image = |version: &str, from: &str| {
            Ok(Remote {
                version: Some(version.into()),
                upgrade_from: Some(from.into()),
                digest: Some("sha256:b".into()),
                ..Remote::default()
            })
        };
        let rules = |r: &Result<Remote, String>, allow, peer| {
            let nodes = [("fw1", Some("0.16.1")), ("fw2", peer)];
            version_rules("reg/sw:stable", r, allow, &nodes)
        };
        let same = Some("0.16.1");
        let fine = image("0.16.2", "0.13.0");
        assert_eq!(rules(&fine, window, same), Ok(Some("sha256:b".into())));
        assert_eq!(rules(&fine, Allow::default(), same), Ok(None));
        for (r, peer) in [
            // The tag moved: to a gated release, a new major, or back.
            (image("0.17.0", "0.16.2"), same),
            (image("1.0.0", "0.16.1"), same),
            (image("0.16.0", "0.13.0"), same),
            (Err("timed out".into()), same),
            // The peer: unknown, or past the target.
            (image("0.16.2", "0.13.0"), None),
            (image("0.16.2", "0.13.0"), Some("1.0.0")),
        ] {
            let e = rules(&r, window, peer).unwrap_err();
            assert!(e.starts_with(NOT_SCHEDULED), "{e}");
        }
        let e = rules(&image("0.17.0", "0.16.2"), Allow::default(), same).unwrap_err();
        assert!(!e.starts_with(NOT_SCHEDULED), "{e}");
    }

    /// #619: the channel moves between a scheduled run's check and its
    /// download: nothing but the image checked is deployed, on either node.
    #[tokio::test]
    async fn a_scheduled_run_deploys_only_what_was_checked() {
        let local = || Local {
            desired: "cfg".into(),
            role: Some("MASTER".into()),
        };
        let none: Option<&FakePeer> = None;
        let to = |d| upgrade_to(FakeHost::default(), none, &local, Some(d));
        let (r, log) = to("sha256:new").await;
        assert_eq!(r, Ok(()));
        assert_eq!(log, ["download reg/sw:next", "apply downloaded", "reboot"]);
        let (r, log) = to("sha256:checked").await;
        assert!(r.unwrap_err().contains("its tag moved"));
        let discarded = ["download reg/sw:next", "discard reg/sw:next@sha256:new"];
        assert_eq!(log, discarded);

        // A pair: stopped before the peer is told anything.
        let old = || hello("reg/sw:next@sha256:old", "ok", "cfg", "BACKUP");
        let new = |role| hello("reg/sw:next@sha256:new", "ok", "cfg", role);
        let p = peer(vec![old()], Ok(()));
        let host = FakeHost::default();
        let (r, log) = upgrade_to(host, Some(&p), &local, Some("sha256:checked")).await;
        assert!(r.unwrap_err().contains("its tag moved"));
        assert_eq!(log, discarded);
        assert!(p.log.lock().unwrap().is_empty());
        // The peer is told which image it has to be.
        let p = peer(
            vec![old(), new("BACKUP"), new("BACKUP"), new("MASTER")],
            Ok(()),
        );
        let host = FakeHost::default();
        let (r, _) = upgrade_to(host, Some(&p), &local, Some("sha256:new")).await;
        assert_eq!(r, Ok(()));
        assert_eq!(
            *p.log.lock().unwrap(),
            ["upgrade reg/sw:next only sha256:new"]
        );
        // An older one takes the tag's: caught before the handover.
        let moved = || hello("reg/sw:next@sha256:moved", "ok", "cfg", "BACKUP");
        let p = peer(vec![old(), moved()], Ok(()));
        let host = FakeHost::default();
        let (r, log) = upgrade_to(host, Some(&p), &local, Some("sha256:new")).await;
        assert!(r.unwrap_err().contains("its tag moved"));
        assert_eq!(log, ["download reg/sw:next"], "no handover");
        // Nor one that took it since it was seen on the right one.
        let p = peer(vec![new("BACKUP"), moved()], Ok(()));
        let (r, log) = upgrade_to(FakeHost::default(), Some(&p), &local, None).await;
        assert!(r.unwrap_err().contains("its tag moved"));
        assert_eq!(log, ["download reg/sw:next"], "no handover");
    }

    /// #686: what was downloaded says it's an older release, whatever the
    /// registry said of the tag: it's removed, nothing is applied, and the
    /// peer isn't asked.
    #[tokio::test]
    async fn a_refused_download_is_removed() {
        let host = |download| FakeHost {
            refused: Some("it is older"),
            download,
            booted: Some("reg/sw:next@sha256:booted"),
            ..Default::default()
        };
        let old = || hello("reg/sw:next@sha256:old", "ok", "cfg", "BACKUP");
        for pair in [false, true] {
            let p = pair.then(|| peer(vec![old()], Ok(())));
            let (r, log) = upgrade(host(None), p.as_ref()).await;
            assert_eq!(r, Err("it is older. Nothing was applied".into()));
            assert_eq!(
                log,
                ["download reg/sw:next", "discard reg/sw:next@sha256:new"]
            );
            assert!(p.is_none_or(|p| p.log.lock().unwrap().is_empty()));
        }
        // Nothing new here, and a peer that runs something newer.
        let p = peer(vec![old()], Ok(()));
        let (r, log) = upgrade(host(Some(Ok(None))), Some(&p)).await;
        assert_eq!(r, Err("it is older".into()));
        assert_eq!(log, ["download reg/sw:next"]);
        assert!(p.log.lock().unwrap().is_empty());
    }

    /// A peer that ignores the digest gets a reference that has it.
    #[test]
    fn an_old_peer_is_asked_by_digest() {
        let of = |d, v| peer_reference("r/sw:stable", d, v);
        let d = Some("sha256:d");
        for v in [None, Some("0.13.0"), Some("0.14.2"), Some("what")] {
            assert_eq!(of(d, v), "r/sw@sha256:d", "{v:?}");
            assert_eq!(of(None, v), "r/sw:stable");
        }
        for v in ["0.15.0-rc1", "0.15.0", "0.16.0-dev.3+gabc", "1.0.0"] {
            assert_eq!(of(d, Some(v)), "r/sw:stable", "{v}");
        }
    }

    #[test]
    fn at_digest_names_the_image_alone() {
        for t in ["h:5000/sw:stable", "h:5000/sw", "h:5000/sw@sha256:x"] {
            assert_eq!(
                at_digest(t, "h:5000/sw:stable@sha256:d"),
                "h:5000/sw@sha256:d"
            );
            assert_eq!(at_digest(t, "sha256:d"), "h:5000/sw@sha256:d");
        }
    }

    #[test]
    fn an_offer_compares_versions_then_digests() {
        let remote = |v: Option<&str>, d: &str| -> Result<Remote, String> {
            Ok(Remote {
                digest: Some(d.into()),
                version: v.map(String::from),
                ..Remote::default()
            })
        };
        let newer = offer(
            "0.3.1",
            Some("sha256:a"),
            &remote(Some("0.3.2"), "sha256:b"),
        );
        assert_eq!((newer.available, newer.note), (Some(true), None));
        let older = offer(
            "0.3.2",
            Some("sha256:b"),
            &remote(Some("0.3.1"), "sha256:a"),
        );
        assert_eq!(older.available, Some(false));
        assert!(older.note.unwrap().contains("--allow-downgrade"));
        let same = offer(
            "0.3.1",
            Some("sha256:a"),
            &remote(Some("0.3.1"), "sha256:a"),
        );
        assert_eq!((same.available, same.note), (Some(false), None));
        let rebuilt = offer(
            "0.3.1",
            Some("sha256:a"),
            &remote(Some("0.3.1"), "sha256:b"),
        );
        assert_eq!(rebuilt.available, Some(true));
        assert!(rebuilt.note.unwrap().contains("rebuilt"));
        let unlabelled = offer("0.3.1", Some("sha256:a"), &remote(None, "sha256:b"));
        assert_eq!(unlabelled.available, None);
        assert!(
            unlabelled
                .note
                .unwrap()
                .contains("does not say its version")
        );
        let unreachable = offer("0.3.1", None, &Err("no route to host".into()));
        assert_eq!(unreachable.available, None);
        assert!(unreachable.note.unwrap().contains("no route to host"));
    }

    #[test]
    fn target_from_channel() {
        let tracked = "ghcr.io/sparewall/sparewall:testing";
        let ghcr = Some(tracked);
        assert_eq!(
            target_ref(None, Some("stable"), Some("testing"), ghcr),
            "ghcr.io/sparewall/sparewall:stable"
        );
        assert_eq!(
            target_ref(None, None, Some("testing"), None),
            "ghcr.io/sparewall/sparewall:testing"
        );
        assert_eq!(target_ref(None, None, None, ghcr), tracked);
        // A mirror with a port keeps its repository.
        assert_eq!(
            target_ref(
                None,
                Some("stable"),
                None,
                Some("mirror:5000/fw/sparewall:testing")
            ),
            "mirror:5000/fw/sparewall:stable"
        );
        assert_eq!(
            target_ref(None, None, None, Some("mirror:5000/sparewall@sha256:ab")),
            "mirror:5000/sparewall:stable"
        );
        // A build or release tag, as release media leave, is no channel:
        // the default one, stable (#170).
        for t in [
            "sha-fe4180be88fa",
            "0.3.1",
            "v0.2.0",
            "0.4.0-rc1",
            "0.3.3_r2",
        ] {
            assert_eq!(
                target_ref(None, None, None, Some(&format!("{IMAGE_REPO}:{t}"))),
                "ghcr.io/sparewall/sparewall:stable",
                "{t}"
            );
        }
        // A channel that merely contains "_r" is still a channel.
        assert_eq!(
            target_ref(None, None, None, Some("r/sw:lab_rack")),
            "r/sw:lab_rack"
        );
        assert_eq!(
            target_ref(Some("r/x:1"), Some("stable"), None, ghcr),
            "r/x:1"
        );
    }

    #[test]
    fn one_run_at_a_time() {
        let first = claim_run().unwrap();
        assert!(claim_run().unwrap_err().contains("already running"));
        drop(first);
        drop(claim_run().unwrap());
    }

    #[test]
    fn the_last_event_ends_a_relay() {
        for step in ["failed", "done", "reboot"] {
            assert!(ends(&json!({"type": "upgrade", "step": step})), "{step}");
        }
        for step in ["plan", "stage-peer", "peer-ready", "failover", "stage"] {
            assert!(!ends(&json!({"type": "upgrade", "step": step})), "{step}");
        }
    }

    use std::sync::Mutex;

    /// A host whose steps fail as told; logs what ran.
    #[derive(Default)]
    struct FakeHost {
        /// What the image's own version and labels are refused for.
        refused: Option<&'static str>,
        download: Option<Result<Option<String>, String>>,
        /// Downloads that fail before one goes through.
        download_fails: Mutex<usize>,
        apply_fails: bool,
        booted: Option<&'static str>,
        reboot_fails: bool,
        stop_fails: bool,
        /// `keepalived_state` answers, the last repeating.
        states: Vec<&'static str>,
        reads: Mutex<usize>,
        log: Mutex<Vec<String>>,
    }

    impl FakeHost {
        fn note(&self, s: &str) {
            self.log.lock().unwrap().push(s.into());
        }
    }

    impl UpgradeHost for FakeHost {
        fn stage(&self, image: &str) -> Result<Option<String>, String> {
            unreachable!("{image} applied without being checked")
        }
        fn download(&self, image: &str) -> Result<Option<String>, String> {
            self.note(&format!("download {image}"));
            let mut fails = self.download_fails.lock().unwrap();
            if *fails > 0 {
                *fails -= 1;
                return Err("connect: no route to host".into());
            }
            self.download
                .clone()
                .unwrap_or_else(|| Ok(Some(format!("{image}@sha256:new"))))
        }
        fn discard(&self, image: &str) -> Result<(), String> {
            self.note(&format!("discard {image}"));
            Ok(())
        }
        fn booted(&self) -> Option<String> {
            self.booted.map(String::from)
        }
        fn apply_downloaded(&self) -> Result<(), String> {
            self.note("apply downloaded");
            if self.apply_fails {
                return Err("no staged deployment".into());
            }
            Ok(())
        }
        fn reboot_soon(&self) -> Result<(), String> {
            self.note("reboot");
            if self.reboot_fails {
                return Err("systemd-run failed".into());
            }
            Ok(())
        }
        fn stop_keepalived(&self) -> Result<(), String> {
            self.note("stop keepalived");
            if self.stop_fails {
                return Err("D-Bus connection terminated while waiting for jobs".into());
            }
            Ok(())
        }
        fn keepalived_state(&self) -> Result<String, String> {
            let mut n = self.reads.lock().unwrap();
            let states = if self.states.is_empty() {
                &["inactive"][..]
            } else {
                &self.states[..]
            };
            let s = states[(*n).min(states.len() - 1)];
            *n += 1;
            if s == "error" {
                return Err("show failed".into());
            }
            Ok(s.into())
        }
        fn start_keepalived(&self) -> Result<(), String> {
            self.note("start keepalived");
            Ok(())
        }
    }

    fn hello(image: &str, health: &str, desired: &str, role: &str) -> HelloReply {
        HelloReply {
            node: "fw1".into(),
            protocol: PEER_PROTOCOL,
            active: 5,
            desired: desired.into(),
            applied: Some(desired.into()),
            applying: false,
            lineage: vec![],
            pending: false,
            image: match image {
                "" => None,
                "new" => Some("reg/sw:next@sha256:new".into()),
                i => Some(i.into()),
            },
            health: Some(health.into()),
            gate_health: None,
            role: Some(role.into()),
            link_decision: None,
            reach: vec![],
            schema: None,
            delegated: vec![],
            version: Some("0.15.1".into()),
            verified_boot: None,
        }
    }

    struct FakeRules(Option<&'static str>);

    impl Judge for FakeRules {
        async fn check(&self, _: &str) -> Result<(), String> {
            self.0.map_or(Ok(()), |e| Err(e.into()))
        }
    }

    /// A peer answering `hellos` in order (the last repeating).
    struct FakePeer {
        hellos: Vec<HelloReply>,
        upgrade: Result<(), String>,
        calls: Mutex<usize>,
        log: Mutex<Vec<String>>,
    }

    impl UpgradePeer for FakePeer {
        async fn hello(&self) -> Result<HelloReply, String> {
            let mut n = self.calls.lock().unwrap();
            let h = self.hellos[(*n).min(self.hellos.len() - 1)].clone();
            *n += 1;
            Ok(h)
        }
        async fn upgrade(&self, image: &str, digest: Option<&str>) -> Result<(), String> {
            let only = digest.map(|d| format!(" only {d}")).unwrap_or_default();
            self.log
                .lock()
                .unwrap()
                .push(format!("upgrade {image}{only}"));
            self.upgrade.clone()
        }
    }

    fn peer(hellos: Vec<HelloReply>, upgrade: Result<(), String>) -> FakePeer {
        FakePeer {
            hellos,
            upgrade,
            calls: Mutex::new(0),
            log: Mutex::new(vec![]),
        }
    }

    const FAST: Timing = Timing {
        peer_settle: Duration::from_millis(1),
        peer_timeout: Duration::from_millis(50),
        peer_poll: Duration::from_millis(1),
        stop_timeout: Duration::from_millis(20),
        stop_poll: Duration::from_millis(1),
        master_timeout: Duration::from_millis(20),
        master_poll: Duration::from_millis(1),
        download_tries: 3,
        download_retry: Duration::from_millis(1),
    };

    async fn upgrade(host: FakeHost, p: Option<&FakePeer>) -> (Result<(), String>, Vec<String>) {
        upgrade_as(host, p, &|| Local {
            desired: "cfg".into(),
            role: Some("MASTER".into()),
        })
        .await
    }

    async fn upgrade_as(
        host: FakeHost,
        p: Option<&FakePeer>,
        local: &(dyn Fn() -> Local + Sync),
    ) -> (Result<(), String>, Vec<String>) {
        upgrade_to(host, p, local, None).await
    }

    async fn upgrade_to(
        host: FakeHost,
        p: Option<&FakePeer>,
        local: &(dyn Fn() -> Local + Sync),
        digest: Option<&str>,
    ) -> (Result<(), String>, Vec<String>) {
        let rules = FakeRules(host.refused);
        let host = Arc::new(host);
        let h: Arc<dyn UpgradeHost> = host.clone();
        let (tx, _) = broadcast::channel(64);
        let image = Image {
            target: "reg/sw:next",
            digest,
        };
        let r = run_with(&h, p, local, image, &rules, &tx, &FAST).await;
        let log = host.log.lock().unwrap().clone();
        (r, log)
    }

    /// The peer: still rebooting on the old image, then back on the new
    /// one, healthy and in sync, then master once this node lets go.
    fn good_peer() -> FakePeer {
        peer(
            vec![
                hello("old", "ok", "cfg", "BACKUP"),
                hello("old", "ok", "cfg", "BACKUP"),
                hello("new", "ok", "cfg", "BACKUP"),
                hello("new", "ok", "cfg", "MASTER"),
            ],
            Ok(()),
        )
    }

    /// #12: a standalone node stages and reboots, or stops with the
    /// staging error; nothing touches keepalived.
    #[tokio::test]
    async fn standalone_upgrade_gates() {
        let none: Option<&FakePeer> = None;
        let (r, log) = upgrade(FakeHost::default(), none).await;
        assert_eq!(r, Ok(()));
        assert_eq!(log, ["download reg/sw:next", "apply downloaded", "reboot"]);

        let (r, log) = upgrade(
            FakeHost {
                download: Some(Ok(None)),
                ..Default::default()
            },
            none,
        )
        .await;
        assert_eq!(r, Ok(()));
        assert_eq!(log, ["download reg/sw:next"]);

        let (r, log) = upgrade(
            FakeHost {
                download: Some(Err("rejected by policy".into())),
                ..Default::default()
            },
            none,
        )
        .await;
        assert!(r.unwrap_err().contains("rejected by policy"));
        assert_eq!(log, ["download reg/sw:next"; 3]);

        let (r, _) = upgrade(
            FakeHost {
                reboot_fails: true,
                ..Default::default()
            },
            none,
        )
        .await;
        assert!(r.unwrap_err().contains("systemd-run failed"));
    }

    /// #652: whoever follows a run stops at its last step, so there is one,
    /// and `reboot` only when the reboot is on its way.
    #[tokio::test]
    async fn a_run_has_one_last_step() {
        let last_steps = |host: FakeHost, p: Option<FakePeer>| async move {
            let h: Arc<dyn UpgradeHost> = Arc::new(host);
            let (tx, mut rx) = broadcast::channel(64);
            let image = Image {
                target: "reg/sw:next",
                digest: None,
            };
            let local = || Local {
                desired: "cfg".into(),
                role: Some("MASTER".into()),
            };
            let _ = run_with(&h, p.as_ref(), &local, image, &FakeRules(None), &tx, &FAST).await;
            let mut last = vec![];
            while let Ok(e) = rx.try_recv() {
                if ends(&e) {
                    last.push(e["step"].as_str().unwrap().to_string());
                }
            }
            last
        };
        for pair in [false, true] {
            let p = || pair.then(good_peer);
            assert_eq!(last_steps(FakeHost::default(), p()).await, ["reboot"]);
            let host = FakeHost {
                reboot_fails: true,
                ..Default::default()
            };
            assert_eq!(last_steps(host, p()).await, ["failed"], "pair: {pair}");
        }
    }

    /// #439: a run that stopped after the peer upgraded: the peer already
    /// runs what this node downloaded, so it isn't staged again; the run
    /// goes on to the gate and the handover.
    #[tokio::test]
    async fn a_stopped_run_finishes_when_the_peer_is_already_upgraded() {
        let on_it = |role: &str| hello("reg/sw:next@sha256:new", "ok", "cfg", role);
        let p = peer(
            vec![on_it("BACKUP"), on_it("BACKUP"), on_it("MASTER")],
            Ok(()),
        );
        let (r, log) = upgrade(FakeHost::default(), Some(&p)).await;
        assert_eq!(r, Ok(()));
        assert!(p.log.lock().unwrap().is_empty(), "not staged again");
        assert_eq!(
            log,
            [
                "download reg/sw:next",
                "stop keepalived",
                "apply downloaded",
                "reboot"
            ]
        );
    }

    /// #440: a change applied during the run: the peer comes back on the
    /// new hash, which the gate reads as it is now, not at the start.
    #[tokio::test]
    async fn a_change_during_the_run_doesnt_fail_the_gate() {
        let p = peer(
            vec![
                hello("old", "ok", "cfg", "BACKUP"),
                hello("new", "ok", "cfg2", "BACKUP"),
                hello("new", "ok", "cfg2", "MASTER"),
            ],
            Ok(()),
        );
        let (r, _) = upgrade_as(FakeHost::default(), Some(&p), &|| Local {
            desired: "cfg2".into(),
            role: Some("MASTER".into()),
        })
        .await;
        assert_eq!(r, Ok(()));
    }

    /// #454: the roles moved during the download: nothing is rebooted.
    #[tokio::test]
    async fn the_peer_isnt_rebooted_when_the_roles_moved() {
        for (me, them) in [
            ("BACKUP", "MASTER"),
            ("FAULT", "MASTER"),
            ("MASTER", "MASTER"),
        ] {
            let p = peer(vec![hello("old", "ok", "cfg", them)], Ok(()));
            let (r, log) = upgrade_as(FakeHost::default(), Some(&p), &|| Local {
                desired: "cfg".into(),
                role: Some(me.into()),
            })
            .await;
            let e = r.unwrap_err();
            assert!(e.contains("the roles moved"), "{me}/{them}: {e}");
            assert!(p.log.lock().unwrap().is_empty(), "{me}/{them}: staged");
            assert_eq!(log, ["download reg/sw:next"]);
        }
        // A peer with no stated health isn't taken as healthy.
        let p = peer(
            vec![hello("old", "ok", "cfg", "BACKUP"), {
                let mut h = hello("new", "ok", "cfg", "BACKUP");
                h.health = None;
                h
            }],
            Ok(()),
        );
        let e = upgrade(FakeHost::default(), Some(&p)).await.0.unwrap_err();
        assert!(e.contains("its health is unknown"), "{e}");
    }

    /// #542: a rebooted peer whose Kea waits for the clock is the backup and
    /// has the configuration, but states no health: the handover waits for
    /// it. 0.13.0 has this gate too, which a fix on the peer relies on.
    #[tokio::test]
    async fn the_handover_waits_for_a_peer_that_waits_for_the_clock() {
        let mut waiting = hello("new", "degraded", "cfg", "BACKUP");
        waiting.health = None;
        waiting.gate_health = Some("degraded".into());
        let ours = || Local {
            desired: "cfg".into(),
            role: Some("MASTER".into()),
        };
        let started = hello("new", "ok", "cfg", "BACKUP");
        let p = peer(vec![waiting.clone(), waiting.clone(), started], Ok(()));
        let t = Timing {
            peer_timeout: Duration::from_secs(60),
            ..FAST
        };
        assert_eq!(peer_gate(&p, Some("old"), None, &ours, &t).await, Ok(()));
        assert_eq!(*p.calls.lock().unwrap(), 3);
        let p = peer(vec![waiting], Ok(()));
        assert!(
            peer_gate(&p, Some("old"), None, &ours, &FAST)
                .await
                .is_err()
        );
    }

    /// #12, #175: in a pair, the master downloads its own image first, hands
    /// over only once the peer is back healthy and in sync on the new
    /// image, applies the download only once the peer is master, and takes
    /// the addresses back if a later gate fails.
    #[tokio::test]
    async fn pair_upgrade_gates() {
        // All gates pass. A lost wait on the stop does not matter (#29).
        let p = good_peer();
        let (r, log) = upgrade(
            FakeHost {
                stop_fails: true,
                states: vec!["active", "deactivating", "error", "inactive"],
                ..Default::default()
            },
            Some(&p),
        )
        .await;
        assert_eq!(r, Ok(()));
        assert_eq!(
            log,
            [
                "download reg/sw:next",
                "stop keepalived",
                "apply downloaded",
                "reboot"
            ]
        );
        assert_eq!(
            *p.log.lock().unwrap(),
            ["upgrade reg/sw:next only sha256:new"]
        );

        // Gates before the handover: nothing happens here.
        for (case, p) in [
            (
                "no image",
                peer(vec![hello("", "ok", "cfg", "BACKUP")], Ok(())),
            ),
            (
                "peer rejects",
                peer(
                    vec![hello("old", "ok", "cfg", "BACKUP")],
                    Err("rejected by policy".into()),
                ),
            ),
            (
                "never back",
                peer(vec![hello("old", "ok", "cfg", "BACKUP")], Ok(())),
            ),
            (
                "failed health",
                peer(
                    vec![
                        hello("old", "ok", "cfg", "BACKUP"),
                        hello("new", "failed", "cfg", "BACKUP"),
                    ],
                    Ok(()),
                ),
            ),
            (
                "other config",
                peer(
                    vec![hello("old", "ok", "cfg", "BACKUP"), {
                        let mut h = hello("new", "ok", "other", "BACKUP");
                        h.applied = Some("cfg".into());
                        h
                    }],
                    Ok(()),
                ),
            ),
            (
                "still applying",
                peer(
                    vec![hello("old", "ok", "cfg", "BACKUP"), {
                        let mut h = hello("new", "ok", "cfg", "BACKUP");
                        h.applied = None;
                        h
                    }],
                    Ok(()),
                ),
            ),
        ] {
            let (r, log) = upgrade(FakeHost::default(), Some(&p)).await;
            let e = r.expect_err(case);
            assert_eq!(log, ["download reg/sw:next"], "{case}");
            match case {
                "no image" => assert!(e.contains("does not report its image"), "{e}"),
                "peer rejects" => assert!(
                    e.contains("fw1 rejected the upgrade: rejected by policy"),
                    "{e}"
                ),
                "never back" => assert!(e.contains("still runs the old image"), "{case}: {e}"),
                "failed health" => assert!(e.contains("its health is failed"), "{case}: {e}"),
                _ => assert!(
                    e.contains("not running this node's configuration"),
                    "{case}: {e}"
                ),
            }
        }

        // keepalived will not stop: take the addresses back, no staging.
        let (r, log) = upgrade(
            FakeHost {
                stop_fails: true,
                states: vec!["active"],
                ..Default::default()
            },
            Some(&good_peer()),
        )
        .await;
        let e = r.unwrap_err();
        assert!(
            e.contains("keepalived did not stop") && e.contains("D-Bus"),
            "{e}"
        );
        assert_eq!(
            log,
            [
                "download reg/sw:next",
                "stop keepalived",
                "start keepalived"
            ]
        );

        // The peer never becomes master.
        let p = peer(
            vec![
                hello("old", "ok", "cfg", "BACKUP"),
                hello("new", "ok", "cfg", "BACKUP"),
            ],
            Ok(()),
        );
        let (r, log) = upgrade(FakeHost::default(), Some(&p)).await;
        assert_eq!(r, Err("the peer did not become master".into()));
        assert_eq!(
            log,
            [
                "download reg/sw:next",
                "stop keepalived",
                "start keepalived"
            ]
        );

        // Applying the download fails after the handover: take the
        // addresses back.
        let (r, log) = upgrade(
            FakeHost {
                apply_fails: true,
                ..Default::default()
            },
            Some(&good_peer()),
        )
        .await;
        assert_eq!(r, Err("no staged deployment".into()));
        assert_eq!(
            log,
            [
                "download reg/sw:next",
                "stop keepalived",
                "apply downloaded",
                "start keepalived"
            ]
        );
    }

    /// #175: the master downloads its own image before anything moves. A
    /// download that keeps failing stops the run there, with the peer
    /// untouched; one that fails at first is retried.
    #[tokio::test]
    async fn the_master_downloads_before_anything_moves() {
        let p = good_peer();
        let (r, log) = upgrade(
            FakeHost {
                download_fails: Mutex::new(3),
                ..Default::default()
            },
            Some(&p),
        )
        .await;
        let e = r.unwrap_err();
        assert!(
            e.contains("cannot download reg/sw:next on this node: connect: no route to host"),
            "{e}"
        );
        assert_eq!(log, ["download reg/sw:next"; 3]);
        assert!(p.log.lock().unwrap().is_empty());

        let p = good_peer();
        let (r, log) = upgrade(
            FakeHost {
                download_fails: Mutex::new(2),
                ..Default::default()
            },
            Some(&p),
        )
        .await;
        assert_eq!(r, Ok(()));
        assert_eq!(
            log,
            [
                "download reg/sw:next",
                "download reg/sw:next",
                "download reg/sw:next",
                "stop keepalived",
                "apply downloaded",
                "reboot"
            ]
        );
    }

    /// #175: a master already on the target (a run that stopped after
    /// its handover, say) upgrades the peer and keeps the addresses: no
    /// handover, no reboot.
    #[tokio::test]
    async fn a_master_on_the_target_only_upgrades_the_peer() {
        let p = good_peer();
        let (r, log) = upgrade(
            FakeHost {
                download: Some(Ok(None)),
                booted: Some("reg/sw:stable@sha256:new"),
                ..Default::default()
            },
            Some(&p),
        )
        .await;
        assert_eq!(r, Ok(()));
        assert_eq!(log, ["download reg/sw:next"]);
        assert_eq!(
            *p.log.lock().unwrap(),
            ["upgrade reg/sw:next only sha256:new"]
        );

        // Both already run it, under different references: nothing to do.
        let p = peer(
            vec![hello("reg/sw:stable@sha256:new", "ok", "cfg", "BACKUP")],
            Ok(()),
        );
        let (r, log) = upgrade(
            FakeHost {
                download: Some(Ok(None)),
                booted: Some("reg/sw:next@sha256:new"),
                ..Default::default()
            },
            Some(&p),
        )
        .await;
        assert_eq!(r, Ok(()));
        assert_eq!(log, ["download reg/sw:next"]);
        assert!(p.log.lock().unwrap().is_empty());
    }
}
