//! sparewall: the command-line client for the Sparewall coordinator.

mod conn;

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use futures_util::{StreamExt, pin_mut};
use serde_json::{Value, json};
use sparewall_api::{
    ApplyReply, AuthProxy, ClusterProxy, DeviceState, DiagnosticsProxy, DiscoveredDevice,
    FirewallError, FirewallProxy, Generation, HitsReply, LogEntry, MetricsProxy, Neighbour,
    QueryReply, Route, RuleHit, SecretsProxy, UpgradeProxy, VpnProxy,
};
use sparewall_config::{Format, path};

use crate::conn::{Context, Contexts, Target};

/// A failure with its exit code.
#[derive(Debug)]
pub struct Fail {
    code: u8,
    message: String,
}

impl Fail {
    pub fn other(m: impl Into<String>) -> Self {
        Fail {
            code: 1,
            message: m.into(),
        }
    }
    pub fn usage(m: impl Into<String>) -> Self {
        Fail {
            code: 2,
            message: m.into(),
        }
    }
    pub fn invalid(m: impl Into<String>) -> Self {
        Fail {
            code: 3,
            message: m.into(),
        }
    }
    pub fn unreachable(m: impl Into<String>) -> Self {
        Fail {
            code: 5,
            message: m.into(),
        }
    }
}

impl From<zlink::Error> for Fail {
    fn from(e: zlink::Error) -> Self {
        Fail::unreachable(format!("connection: {e}"))
    }
}

impl From<FirewallError> for Fail {
    fn from(e: FirewallError) -> Self {
        let code = match e {
            FirewallError::ValidationFailed { .. } => 3,
            FirewallError::Conflict { .. } => 4,
            FirewallError::PeerUnreachable { .. } => 5,
            FirewallError::PermissionDenied { .. } => 6,
            _ => 1,
        };
        Fail {
            code,
            message: e.to_string(),
        }
    }
}

impl From<sparewall_config::Error> for Fail {
    fn from(e: sparewall_config::Error) -> Self {
        Fail::invalid(e.to_string())
    }
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
enum Output {
    Yaml,
    Json,
    Table,
}

#[derive(Parser)]
#[command(
    name = "sparewall",
    version = sparewall_core::VERSION,
    about = "Manage a Sparewall firewall",
    after_help = "Exit codes: 0 ok, 1 error, 2 usage, 3 validation failed, 4 conflict, 5 unreachable, 6 permission denied, 7 degraded (sparewall health --strict)\n\nWith SPAREWALL_TOKEN set to an API token, the CLI uses the restricted socket (/run/sparewall-api/org.sparewall.Api) with that token's role, so it needs no root."
)]
struct Cli {
    /// Coordinator socket (local use) [default: /run/sparewall/org.sparewall.Firewall].
    #[arg(long, global = true, env = "SPAREWALL_SOCKET")]
    socket: Option<PathBuf>,
    /// Reach a node over SSH (`user@host`), running `sparewall bridge` there.
    #[arg(short = 'H', long, global = true, env = "SPAREWALL_HOST")]
    host: Option<String>,
    /// Use a named context from ~/.config/sparewall/contexts.yaml.
    #[arg(short = 'c', long, global = true, env = "SPAREWALL_CONTEXT")]
    context: Option<String>,
    /// Output format.
    #[arg(short = 'o', long, global = true, value_enum)]
    output: Option<Output>,
    /// Print nothing but errors.
    #[arg(short, long, global = true)]
    quiet: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct ChangeOpts {
    /// Revert unless confirmed within this many seconds (0: no window).
    /// Default 120 over SSH, 0 locally.
    #[arg(long)]
    confirm: Option<u32>,
    /// Validate and show the diff without applying.
    #[arg(long)]
    dry_run: bool,
    /// Don't ask whether to keep the change; leave it pending.
    #[arg(long)]
    no_prompt: bool,
    /// In a pair, accept the change even though the peer is unreachable
    /// (the pair is then diverged until `sparewall sync`).
    #[arg(long)]
    allow_diverge: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the document or a subtree.
    Get {
        path: Option<String>,
        /// Read an older generation.
        #[arg(long)]
        generation: Option<i64>,
    },
    /// Set values by path in one change: `networks.users.vlan=20`.
    Set {
        #[arg(required = true)]
        assignments: Vec<String>,
        #[command(flatten)]
        change: ChangeOpts,
    },
    /// Remove keys or map entries.
    Unset {
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        change: ChangeOpts,
    },
    /// Merge a partial document (JSON Merge Patch).
    Merge {
        #[arg(short, long)]
        file: String,
        #[command(flatten)]
        change: ChangeOpts,
    },
    /// Apply a whole document, replacing the current one.
    Apply {
        #[arg(short, long)]
        file: String,
        #[command(flatten)]
        change: ChangeOpts,
    },
    /// Apply RFC 6902 JSON Patch operations.
    Patch {
        #[arg(long = "type", default_value = "json")]
        kind: String,
        #[arg(short, long)]
        file: String,
        #[command(flatten)]
        change: ChangeOpts,
    },
    /// Show what a merge (or, with --replace, an apply) would change.
    Diff {
        #[arg(short, long)]
        file: String,
        #[arg(long)]
        replace: bool,
    },
    /// Edit the document or a subtree in $EDITOR; validate and apply on save.
    Edit {
        path: Option<String>,
        #[command(flatten)]
        change: ChangeOpts,
    },
    /// Describe a field from the schema.
    Explain { path: Option<String> },
    /// Validate a document without applying it.
    Validate {
        #[arg(short, long)]
        file: String,
    },
    /// Node, generation, links and health.
    Status,
    /// Health level and checks. Exits 1 when failed; with --strict, also
    /// 7 when degraded.
    Health {
        #[arg(short, long)]
        verbose: bool,
        /// Exit 7 when degraded too, not only 1 when failed: for a script
        /// or monitor that wants the node fully ready. (keepalived's track
        /// script doesn't pass it: a degraded node keeps the gateway.)
        #[arg(long)]
        strict: bool,
        #[command(subcommand)]
        cmd: Option<HealthCmd>,
    },
    /// List generations.
    History {
        #[arg(short = 'n', long)]
        limit: Option<i64>,
    },
    /// Keep a change that is waiting for confirmation.
    Confirm { id: Option<i64> },
    /// Return to a generation (default: the previous one).
    Rollback {
        id: Option<i64>,
        /// In a pair, roll back even though the peer is unreachable (the
        /// pair is then diverged until `sparewall sync`).
        #[arg(long)]
        allow_diverge: bool,
    },
    /// Resolve a diverged pair by taking one node's configuration.
    Sync {
        #[arg(long = "from")]
        from_node: String,
    },
    /// Print the canonical document.
    Export {
        #[arg(long)]
        generation: Option<i64>,
    },
    /// Write a backup bundle.
    Backup {
        /// Instead, check a backup password against the newest bundle on
        /// this node: whether it opens the bundle's secrets. Nothing is
        /// written and the repository is not used.
        #[arg(long)]
        check_password: bool,
        /// The bundle to check (default: the newest in the state
        /// directory's `backups`).
        #[arg(short, long, requires = "check_password")]
        file: Option<PathBuf>,
        /// A file holding the password (default: a prompt).
        #[arg(long, requires = "check_password")]
        password_file: Option<PathBuf>,
        #[arg(
            long,
            default_value = "/var/lib/sparewall",
            requires = "check_password"
        )]
        state: PathBuf,
    },
    /// Devices (#365): each with the addresses it is matched by now, or
    /// with --discovered, what the node sees on its inside networks to
    /// name as one (leases, reservations, the neighbour table).
    Devices {
        /// What the node sees, by MAC, rather than the devices named.
        #[arg(long)]
        discovered: bool,
        /// With --discovered: only this network's.
        #[arg(long, requires = "discovered")]
        network: Option<String>,
    },
    /// The neighbour table (ARP and NDP), by network.
    #[command(alias = "neighbors")]
    Neighbours {
        /// Only this network's.
        network: Option<String>,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Routes, from every table but the local one, by network.
    Routes {
        /// Only this network's.
        network: Option<String>,
        /// IPv4 only.
        #[arg(short = '4', conflicts_with = "ipv6")]
        ipv4: bool,
        /// IPv6 only.
        #[arg(short = '6')]
        ipv6: bool,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Ping a host from the node.
    Ping {
        /// An address or host name. (Not `host`: that is the CLI's own
        /// SSH target.)
        #[arg(value_name = "HOST")]
        destination: String,
        /// From the node's own address on this network.
        #[arg(long = "from")]
        network: Option<String>,
        /// How many (default 4, at most 10). (-c is --context.)
        #[arg(short = 'n', long)]
        count: Option<i64>,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Trace the route to a host from the node.
    Traceroute {
        /// An address or host name.
        #[arg(value_name = "HOST")]
        destination: String,
        /// From the node's own address on this network.
        #[arg(long = "from")]
        network: Option<String>,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Look a name (or, in reverse, an address) up from the node.
    Lookup {
        name: String,
        /// A record type: A (the default), AAAA, MX, TXT, NS, SOA, SRV,
        /// CNAME, PTR or CAA.
        record: Option<String>,
        /// Through this server rather than the node's own resolver.
        #[arg(long)]
        server: Option<String>,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Capture packets on a network, as a pcap (admin), until --seconds
    /// or --max-size, whichever comes first. One runs at a time, and each
    /// is recorded in the node's journal.
    Capture {
        network: String,
        /// Only what matches this, in pcap-filter syntax (`icmp`,
        /// `tcp port 443 and host 192.0.2.10`).
        #[arg(long)]
        filter: Option<String>,
        /// For this long (default 30, at most 300).
        #[arg(long)]
        seconds: Option<i64>,
        /// At most this big: bytes, or with K or M (default 8M, at most
        /// 32M). The packet past it is left out.
        #[arg(long, value_name = "SIZE", value_parser = parse_size)]
        max_size: Option<i64>,
        /// The pcap file to write, or `-` for stdout. (-o is the output
        /// format.)
        #[arg(short = 'w', long = "write", value_name = "FILE")]
        file: PathBuf,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Stream coordinator events.
    Events,
    /// Logs of Sparewall's units, oldest first, as journalctl prints them.
    Logs {
        /// A unit, by name or short name (`kea`, `sparewalld`), or
        /// `selinux` for the denials of the coordinator's domain; repeat
        /// for several (default: all of them).
        #[arg(short, long)]
        unit: Vec<String>,
        /// That priority and worse: 0 to 7, or emerg to debug.
        #[arg(short, long)]
        priority: Option<String>,
        /// From this time on (`-1h`, `today`, `2026-11-15 10:00`).
        #[arg(long, allow_hyphen_values = true)]
        since: Option<String>,
        /// Up to this time.
        #[arg(long, allow_hyphen_values = true)]
        until: Option<String>,
        /// Only entries whose message holds this text, in any case.
        #[arg(short, long)]
        grep: Option<String>,
        /// How many of the newest entries (default 100, at most 1000).
        #[arg(short = 'n', long)]
        lines: Option<i64>,
        /// Then keep printing new entries as they are logged.
        #[arg(short, long)]
        follow: bool,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Hits of rules, policy defaults and forwards with `log: true`,
    /// oldest first.
    Hits {
        /// One rule, as hits name it: `users->self:ssh`,
        /// `guests->users:default`, `forward:web`.
        #[arg(short, long)]
        rule: Option<String>,
        /// One zone pair's: `wan->lan`.
        #[arg(long)]
        pair: Option<String>,
        /// To or from this address or prefix.
        #[arg(short, long)]
        addr: Option<String>,
        /// To or from this port.
        #[arg(short, long)]
        port: Option<i64>,
        /// From this time on (`-1h`, `today`, `2026-11-15 10:00`).
        #[arg(long, allow_hyphen_values = true)]
        since: Option<String>,
        /// Up to this time.
        #[arg(long, allow_hyphen_values = true)]
        until: Option<String>,
        /// How many of the newest hits (default 100, at most 1000).
        #[arg(short = 'n', long)]
        lines: Option<i64>,
        /// Then keep printing new hits as they are logged.
        #[arg(short, long)]
        follow: bool,
        /// The peer's, in a pair, through this node.
        #[arg(long, value_name = "PEER")]
        node: Option<String>,
    },
    /// Schema operations.
    #[command(subcommand)]
    Schema(SchemaCmd),
    /// The write-only secret store.
    #[command(subcommand)]
    Secret(SecretCmd),
    /// Set the `admin` account's console password on every node of the
    /// cluster (hashed here; only the hash is sent). SSH stays keys-only.
    Passwd {
        /// Remove the password: the account takes SSH keys only again.
        #[arg(long)]
        lock: bool,
    },
    /// Remote-access VPN.
    #[command(subcommand)]
    Vpn(VpnCmd),
    /// API tokens for scripts, monitoring and front ends.
    #[command(subcommand)]
    Token(TokenCmd),
    /// The node's history, kept with `metrics.mode: local`.
    #[command(subcommand)]
    Metrics(MetricsCmd),
    /// Named users, who log in to the web UI with a password.
    #[command(subcommand)]
    User(UserCmd),
    /// Manage named contexts (deployments reached over SSH).
    #[command(subcommand)]
    Context(ContextCmd),
    /// Record this node's install-time identity, and optionally a first
    /// configuration it applies by itself (run on the node as root).
    Init {
        /// Node name, e.g. fw1.
        #[arg(long, required_unless_present_any = ["from", "config"])]
        node: Option<String>,
        /// Management NIC: permanent MAC address or udev path.
        #[arg(long, required_unless_present_any = ["from", "config"])]
        mgmt_nic: Option<String>,
        #[arg(long)]
        mgmt_vlan: Option<u16>,
        /// Static management address (CIDR); default DHCP.
        #[arg(long)]
        mgmt_address: Option<String>,
        #[arg(long)]
        mgmt_gateway: Option<String>,
        /// Admin SSH public key (repeatable).
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<String>,
        /// Take the whole identity from a JSON or YAML file instead (as on
        /// a seed stick).
        #[arg(long, value_name = "FILE", conflicts_with_all = ["node", "mgmt_nic", "mgmt_vlan", "mgmt_address", "mgmt_gateway", "ssh_keys"])]
        from: Option<PathBuf>,
        /// Where to write the identity.
        #[arg(long, default_value = "/etc/sparewall/identity.json")]
        out: PathBuf,
        /// A configuration document for the node to apply by itself while
        /// it is in bootstrap mode, confirming it once healthy.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Where to write the configuration.
        #[arg(long, default_value = "/etc/sparewall/config.json")]
        config_out: PathBuf,
    },
    /// Restore a backup bundle into the state directory (on the node, as
    /// root, with sparewalld stopped).
    Restore {
        /// The bundle.
        #[arg(short, long, required_unless_present = "repository")]
        file: Option<PathBuf>,
        /// Fetch the newest bundle of `--node` from this restic repository
        /// (repository credentials come from the environment, as for restic).
        #[arg(long, conflicts_with = "file")]
        repository: Option<String>,
        /// The node whose bundle to fetch (default: this node's name).
        #[arg(long, requires = "repository")]
        node: Option<String>,
        /// The private key for an `sftp:` repository (default: ssh's own).
        #[arg(long, requires = "repository")]
        ssh_key: Option<PathBuf>,
        /// A file holding the backup password (default: a prompt).
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Restore without the cluster secrets.
        #[arg(long, conflicts_with = "password_file")]
        no_secrets: bool,
        /// Encrypt secrets as `sparewalld --fake-system` does (tests).
        #[arg(long, hide = true)]
        fake_system: bool,
        #[arg(long, default_value = "/var/lib/sparewall")]
        state: PathBuf,
        /// Where Kea's lease file goes.
        #[arg(
            long,
            default_value = "/var/lib/containers/storage/volumes/sparewall-kea-leases/_data/kea-leases4.csv"
        )]
        leases: PathBuf,
    },
    /// Generate shell completions.
    Completion { shell: clap_complete::Shell },
    /// Connect stdin/stdout to the local socket (used over SSH).
    #[command(hide = true)]
    Bridge,
    /// Move a pair's gateway addresses to one node (from either node).
    ///
    /// The pair never fails back by itself (nopreempt), so after both nodes
    /// restart, or a node is replaced, the smaller one may stay master.
    /// This hands the addresses over, as for a failed node, if the target
    /// is the backup, healthy, in sync and not held.
    Failover {
        /// The node to move them to; default the one with the higher VRRP
        /// priority.
        #[arg(long, value_name = "NODE")]
        to: Option<String>,
        /// Hand over to a peer whose health is degraded (a stale
        /// blocklist, say), not only ok. A failed peer is never taken.
        #[arg(long)]
        allow_degraded: bool,
    },
    /// Rolling, health-gated OS upgrade (the master of a pair runs it).
    Upgrade {
        /// stable or testing; default the document's updates.channel.
        #[arg(long, conflicts_with = "image")]
        channel: Option<String>,
        /// A full image reference instead of a channel (a mirror, a pinned build).
        #[arg(long)]
        image: Option<String>,
        /// Only report whether a newer image is available.
        #[arg(long)]
        check: bool,
        /// Move to an older release than a node runs, or to an image that
        /// doesn't say its version. An older release may not read the
        /// configuration: roll that back to a generation it reads first.
        #[arg(long)]
        allow_downgrade: bool,
        /// Go straight to an image that says to go through another release
        /// first, which may carry a check or a step this node then misses.
        #[arg(long)]
        allow_skip: bool,
    },
}

#[derive(Subcommand)]
enum SchemaCmd {
    /// Print the JSON Schema.
    Show,
}

#[derive(Subcommand)]
enum HealthCmd {
    /// Acknowledge a check that stays degraded until someone has seen it
    /// (selinux: denials for the coordinator).
    Ack { check: String },
}

#[derive(Subcommand)]
enum SecretCmd {
    /// Store a secret, read from stdin (or a prompt). It cannot be read back.
    Set {
        name: String,
        /// Keep it on this node only instead of sharing it with the peer.
        #[arg(long)]
        node: bool,
        /// At a prompt, ask once instead of twice.
        #[arg(long)]
        no_confirm: bool,
        /// Also print a fingerprint of the value: the first 8 hex digits
        /// of its SHA-256, to compare with `printf %s "$value" | sha256sum`.
        /// It narrows the search for a weak value, so use it for keys and
        /// long random passwords.
        #[arg(long)]
        fingerprint: bool,
        /// Store a new random key instead of reading one: 32 bytes in
        /// WireGuard's format, as `wg genpsk` makes, for a VPN peer's
        /// `preshared_key`. It's made here and sent over this command's
        /// connection; the peer's client configuration shows it.
        #[arg(long, conflicts_with = "no_confirm")]
        generate: bool,
    },
    /// List secret names and versions.
    List,
    /// Remove a secret.
    Delete { name: String },
}

#[derive(Subcommand)]
enum MetricsCmd {
    /// Evaluate a PromQL expression: now (or at --time), or over --range.
    Query {
        query: String,
        /// When to evaluate it (RFC 3339 or Unix seconds; default now).
        #[arg(long, conflicts_with = "range")]
        time: Option<String>,
        /// A series over this long a window up to --end: 30m, 6h, 7d.
        #[arg(long)]
        range: Option<String>,
        /// Between points (default: the range / 120, at least 15s).
        #[arg(long, requires = "range")]
        step: Option<String>,
        /// The window's end (RFC 3339 or Unix seconds; default now).
        #[arg(long, requires = "range")]
        end: Option<String>,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token; it is printed once.
    Create {
        name: String,
        /// monitor, viewer, operator or admin.
        #[arg(long, default_value = "viewer")]
        role: String,
        /// Lifetime, e.g. 90d (days).
        #[arg(long)]
        expires: Option<String>,
    },
    /// List tokens (never their values).
    List,
    /// Revoke a token at once.
    Revoke { name: String },
}

#[derive(Subcommand)]
enum UserCmd {
    /// Add a user; asks for its password (only the hash leaves this
    /// machine).
    Add {
        name: String,
        /// monitor, viewer, operator or admin.
        #[arg(long, default_value = "viewer")]
        role: String,
    },
    /// Set a user's password, or lock it.
    Passwd {
        name: String,
        #[arg(long)]
        lock: bool,
    },
    /// Change a user's role (its password stays).
    Role {
        name: String,
        role: String,
    },
    List,
    /// Remove a user and end its sessions.
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
enum VpnCmd {
    /// Print a WireGuard client configuration (and a QR code with
    /// --qr, using qrencode) for one peer; for a site-to-site peer, the
    /// other site's configuration.
    #[command(visible_alias = "peer-config")]
    ClientConfig {
        peer: String,
        #[arg(long)]
        instance: Option<String>,
        /// Connect on this port instead of the listen port: one of the
        /// instance's `extra_ports`, for networks that block the other.
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        qr: bool,
    },
}

#[derive(Subcommand)]
enum ContextCmd {
    /// Add or replace a context.
    Add {
        name: String,
        /// SSH destination, e.g. admin@fw1.
        #[arg(long)]
        host: String,
        #[arg(long)]
        remote_command: Option<String>,
    },
    /// Make a context the default.
    Use { name: String },
    /// List contexts.
    List,
    /// Remove a context.
    Remove { name: String },
}

struct App {
    target: Target,
    output: Option<Output>,
    quiet: bool,
    /// An API token (`SPAREWALL_TOKEN`) each connection is bound to.
    token: Option<String>,
}

fn read_input(file: &str) -> Result<Value, Fail> {
    let text = if file == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| Fail::other(e.to_string()))?;
        s
    } else {
        std::fs::read_to_string(file).map_err(|e| Fail::usage(format!("{file}: {e}")))?
    };
    let format = Format::detect((file != "-").then_some(file), &text);
    Ok(sparewall_config::parse_value(&text, format)?)
}

/// This node's name, from the identity sparewalld recorded.
fn local_node(state: &Path) -> Result<String, Fail> {
    let p = state.join("identity.json");
    let v: serde_json::Value = std::fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| Fail::usage(format!("{}: no identity; pass --node", p.display())))?;
    v["node"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Fail::usage("the identity names no node; pass --node"))
}

/// The newest bundle of `node` from a restic repository.
fn fetch_bundle(
    repository: &str,
    node: &str,
    password: Option<&str>,
    ssh_key: Option<&Path>,
) -> Result<tempfile::NamedTempFile, Fail> {
    let out = tempfile::NamedTempFile::new().map_err(|e| Fail::other(e.to_string()))?;
    let mut cmd = std::process::Command::new("restic");
    cmd.args([
        "-r",
        repository,
        "dump",
        "--host",
        node,
        "--tag",
        "sparewall",
        "latest",
    ])
    .arg(format!("/sparewall-{node}.tar.gz"))
    .stdout(out.reopen().map_err(|e| Fail::other(e.to_string()))?);
    if let Some(pw) = password {
        cmd.env("RESTIC_PASSWORD", pw);
    }
    if let Some(k) = ssh_key {
        let k = k.display().to_string();
        if k.contains(['\'', '"', ',']) {
            return Err(Fail::usage(
                "restic takes no --ssh-key with a quote or a comma in its path",
            ));
        }
        // ssh asks on the terminal whether the server's host key is right.
        cmd.arg("-o")
            .arg(format!("sftp.args=-i '{k}' -o IdentitiesOnly=yes"));
    }
    let st = cmd
        .status()
        .map_err(|e| Fail::other(format!("restic: {e}")))?;
    if !st.success() {
        return Err(Fail::other(format!(
            "restic could not fetch the newest bundle of {node} from {repository}"
        )));
    }
    Ok(out)
}

/// A new password: asked twice without echo on a terminal, or read from
/// stdin.
fn read_new_password(user: &str) -> Result<String, Fail> {
    if !std::io::stdin().is_terminal() {
        return read_secret(&format!("the {user} password"));
    }
    let first = read_secret(&format!("the new {user} password"))?;
    let again = read_secret(&format!("the new {user} password again"))?;
    if first != again {
        return Err(Fail::usage("the passwords do not match"));
    }
    Ok(first)
}

/// A secret's value: asked twice without echo on a terminal (unless
/// `once`), or read from stdin.
fn read_confirmed(name: &str, once: bool) -> Result<String, Fail> {
    let first = read_secret(name)?;
    if once || !std::io::stdin().is_terminal() {
        return Ok(first);
    }
    if read_secret(&format!("{name} again"))? != first {
        return Err(Fail::usage("the values do not match"));
    }
    Ok(first)
}

/// What looks like a slip in a pasted value: a carriage return (a
/// Windows line ending) or whitespace at either end.
fn paste_slip(v: &str) -> Option<&'static str> {
    if v.contains('\r') {
        Some("contains a carriage return")
    } else if v.starts_with(char::is_whitespace) || v.ends_with(char::is_whitespace) {
        Some("begins or ends with whitespace")
    } else {
        None
    }
}

fn warn_paste_slip(what: &str, v: &str) {
    if let Some(slip) = paste_slip(v) {
        eprintln!("warning: {what} {slip}");
    }
}

/// The first 8 hex digits of a value's SHA-256.
/// A new random 32-byte key, base64 as WireGuard writes keys (`wg genpsk`).
fn wireguard_key() -> Result<String, Fail> {
    use base64::Engine;
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).map_err(|e| Fail::other(format!("no random bytes: {e}")))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(k))
}

fn fingerprint(v: &str) -> String {
    use sha2::Digest;
    hex::encode(&sha2::Sha256::digest(v.as_bytes())[..4])
}

/// The backup password, from a file (one line) or a prompt.
/// What the node said of a backup password: success only when it is the
/// stored one and opens the newest bundle (or there is none to open).
fn print_password_check(r: &sparewall_api::CheckBackupPasswordReply) -> Result<(), Fail> {
    for n in &r.notes {
        eprintln!("note: {n}");
    }
    eprintln!(
        "{}",
        if r.matches_stored {
            "It is the backup password stored on the node."
        } else {
            "It is NOT the backup password stored on the node."
        }
    );
    if let Some(b) = &r.bundle {
        match r.opens_bundle {
            Some(true) => eprintln!("It opens the secrets in {b}: {}.", r.secrets.join(", ")),
            Some(false) => eprintln!("It does NOT open the secrets in {b}."),
            None => {}
        }
    }
    if r.matches_stored && r.opens_bundle != Some(false) {
        Ok(())
    } else {
        Err(Fail::other(String::new()))
    }
}

fn backup_password(file: Option<&Path>) -> Result<String, Fail> {
    let pw = match file {
        Some(p) => {
            let s = std::fs::read_to_string(p)
                .map_err(|e| Fail::other(format!("{}: {e}", p.display())))?;
            s.strip_suffix('\n').unwrap_or(&s).to_string()
        }
        None => read_secret("the backup password")?,
    };
    warn_paste_slip("the backup password", &pw);
    Ok(pw)
}

/// A SHA-512 crypt(3) hash, as shadow holds it. The salt is 16
/// characters, the most crypt(3) uses: a longer one would be cut short
/// when PAM re-hashes the password, and never match.
fn hash_password(password: &str) -> Result<String, Fail> {
    // A longer one would be refused at every login.
    let max = sparewall_core::users::MAX_PASSWORD;
    if password.len() > max {
        return Err(Fail::usage(format!(
            "the password is over {max} bytes, the longest a login takes"
        )));
    }
    use sha_crypt::password_hash::CustomizedPasswordHasher;
    let mut salt = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| Fail::other(format!("random salt: {e}")))?;
    sha_crypt::ShaCrypt::SHA512
        .hash_password_customized(
            password.as_bytes(),
            &salt,
            None,
            None,
            sha_crypt::Params::RECOMMENDED,
        )
        .map(|h| h.to_string())
        .map_err(|e| Fail::other(format!("hashing the password: {e}")))
}

/// A secret from stdin, or a prompt without echo on a terminal.
fn read_secret(name: &str) -> Result<String, Fail> {
    let tty = std::io::stdin().is_terminal();
    if tty {
        eprint!("Value for {name}: ");
        let _ = std::process::Command::new("stty").arg("-echo").status();
    }
    let mut s = String::new();
    let r = if tty {
        std::io::stdin().read_line(&mut s).map(|_| ())
    } else {
        std::io::stdin().read_to_string(&mut s).map(|_| ())
    };
    if tty {
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }
    r.map_err(|e| Fail::other(e.to_string()))?;
    let v = s.strip_suffix('\n').unwrap_or(&s).to_string();
    if v.is_empty() {
        return Err(Fail::usage("empty secret"));
    }
    Ok(v)
}

/// The background check's last run, for `upgrade --check`.
fn background_check(u: &Value) -> Option<String> {
    if u["enabled"].as_bool() != Some(true) {
        return Some("background: off (updates.check)".into());
    }
    let checked = u["checked"].as_str()?;
    Some(match u["error"].as_str() {
        Some(e) => format!(
            "background: checked {checked}, failed: {e}{}",
            u["succeeded"]
                .as_str()
                .map(|t| format!(" (last success {t})"))
                .unwrap_or_default()
        ),
        None => format!("background: checked {checked}"),
    })
}

/// Rows as columns, each as wide as its widest cell.
fn columns(rows: &[Vec<String>]) -> String {
    let n = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..n)
        .map(|i| {
            rows.iter()
                .filter_map(|r| r.get(i))
                .map(|c| c.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<w$}", w = widths[i]))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

fn or_dash(v: &Option<String>) -> String {
    v.clone().unwrap_or_else(|| "-".into())
}

/// Whether a node's sync state is ready for `--strict`: on its own, or in
/// sync with its peer.
fn pair_ready(state: &str) -> bool {
    matches!(state, "standalone" | "in-sync")
}

/// `sparewall health`'s exit code for a level, if not 0: 1 when failed,
/// as keepalived's track script needs (a degraded node keeps the gateway
/// addresses). With `strict`, degraded too, with a code of its own so a
/// script or monitor can tell it from ok and from failed.
fn health_exit(level: &str, strict: bool) -> Option<u8> {
    match level {
        "failed" => Some(1),
        "degraded" if strict => Some(7),
        _ => None,
    }
}

/// Bits per second, short: `800k`, `1.2M`, `20M`.
fn bits(v: i64) -> String {
    let v = v as f64;
    let (n, unit) = if v >= 1e9 {
        (v / 1e9, "G")
    } else if v >= 1e6 {
        (v / 1e6, "M")
    } else if v >= 1e3 {
        (v / 1e3, "k")
    } else {
        (v, "")
    };
    let n = if n >= 10.0 || n.fract() < 0.05 {
        format!("{n:.0}")
    } else {
        format!("{n:.1}")
    };
    format!("{n}{unit}")
}

/// A device's caps, each with its recent rate: `down 1.2M/20M up -/5M`.
fn cap_text(d: &DeviceState) -> String {
    let one = |dir: &str, cap: Option<i64>, rate: Option<i64>| {
        cap.map(|c| format!("{dir} {}/{}", rate.map_or("-".into(), bits), bits(c)))
    };
    let parts: Vec<String> = [
        one("down", d.cap_down, d.rate_down),
        one("up", d.cap_up, d.rate_up),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join(" ")
    }
}

fn device_table(ds: &[DeviceState]) -> String {
    let capped = ds
        .iter()
        .any(|d| d.cap_down.is_some() || d.cap_up.is_some());
    let mut head = vec![
        "DEVICE".to_string(),
        "MAC".into(),
        "FIXED".into(),
        "LEARNED".into(),
    ];
    if capped {
        head.push("CAP (RATE/CAP, BIT/S)".into());
    }
    let mut rows = vec![head];
    let list = |v: &[String]| {
        if v.is_empty() {
            "-".to_string()
        } else {
            v.join(" ")
        }
    };
    for d in ds {
        let mut row = vec![
            d.name.clone(),
            list(&d.macs),
            list(&d.fixed),
            list(&d.learned),
        ];
        if capped {
            row.push(cap_text(d));
        }
        rows.push(row);
    }
    columns(&rows)
}

fn discovered_table(ds: &[DiscoveredDevice]) -> String {
    let mut rows = vec![vec![
        "NETWORK".to_string(),
        "MAC".into(),
        "HOSTNAME".into(),
        "ADDRESSES".into(),
        "DEVICE".into(),
        "SEEN IN".into(),
    ]];
    for d in ds {
        let addrs: Vec<String> = d.ipv4.iter().chain(&d.ipv6).cloned().collect();
        rows.push(vec![
            or_dash(&d.network),
            d.mac.clone(),
            or_dash(&d.hostname),
            if addrs.is_empty() {
                "-".into()
            } else {
                addrs.join(" ")
            },
            or_dash(&d.device),
            d.sources.join(","),
        ]);
    }
    columns(&rows)
}

fn neighbour_table(ns: &[Neighbour]) -> String {
    let mut rows = vec![vec![
        "NETWORK".to_string(),
        "INTERFACE".into(),
        "ADDRESS".into(),
        "MAC".into(),
        "STATE".into(),
    ]];
    for n in ns {
        let mut state = n.state.join(",");
        if n.router {
            state.push_str(" router");
        }
        rows.push(vec![
            or_dash(&n.network),
            n.iface.clone(),
            n.address.clone(),
            or_dash(&n.mac),
            state,
        ]);
    }
    columns(&rows)
}

fn route_table(rs: &[Route]) -> String {
    let mut rows = vec![vec![
        "TABLE".to_string(),
        "DESTINATION".into(),
        "GATEWAY".into(),
        "NETWORK".into(),
        "INTERFACE".into(),
        "PROTO".into(),
        "METRIC".into(),
        "NOTE".into(),
    ]];
    for r in rs {
        let mut note: Vec<String> = r.flags.clone();
        if r.kind != "unicast" {
            note.insert(0, r.kind.clone());
        }
        if let Some(e) = r.expires {
            note.push(format!("expires {e}s"));
        }
        let dest = if r.family == "6" && r.destination == "default" {
            "default (v6)".to_string()
        } else {
            r.destination.clone()
        };
        rows.push(vec![
            r.table.clone(),
            dest,
            or_dash(&r.gateway),
            or_dash(&r.network),
            or_dash(&r.iface),
            or_dash(&r.protocol),
            r.metric.map_or("-".into(), |m| m.to_string()),
            note.join(","),
        ]);
    }
    columns(&rows)
}

/// A tool's output as it comes; its failure as this command's.
async fn tool_output(
    what: &str,
    stream: impl futures_util::Stream<
        Item = zlink::Result<Result<sparewall_api::ToolReply, FirewallError>>,
    >,
) -> Result<(), Fail> {
    pin_mut!(stream);
    let mut exit = None;
    while let Some(item) = stream.next().await {
        let r = item??;
        for l in &r.lines {
            println!("{l}");
        }
        if r.exit.is_some() {
            exit = r.exit;
        }
    }
    match exit {
        Some(0) => Ok(()),
        Some(c) => Err(Fail {
            code: 1,
            message: format!("{what} exited with status {c}"),
        }),
        None => Err(Fail {
            code: 1,
            message: format!("{what} did not finish"),
        }),
    }
}

/// A capture's pcap, written as it comes; its last reply.
async fn write_capture(
    stream: impl futures_util::Stream<
        Item = zlink::Result<Result<sparewall_api::CaptureReply, FirewallError>>,
    >,
    out: &mut dyn Write,
) -> Result<sparewall_api::CaptureReply, Fail> {
    use base64::Engine as _;
    pin_mut!(stream);
    let mut last = None;
    while let Some(item) = stream.next().await {
        let r = item??;
        let data = base64::engine::general_purpose::STANDARD
            .decode(&r.data)
            .map_err(|e| Fail::other(format!("the capture's data: {e}")))?;
        out.write_all(&data)
            .and_then(|()| out.flush())
            .map_err(|e| Fail::other(format!("writing the capture: {e}")))?;
        last = Some(r);
    }
    last.filter(|r| r.end.is_some())
        .ok_or_else(|| Fail::other("the capture did not finish"))
}

/// A size: bytes, or with K or M (KiB, MiB).
fn parse_size(s: &str) -> Result<i64, String> {
    let (n, mul) = match s.strip_suffix(['K', 'k']) {
        Some(n) => (n, 1 << 10),
        None => match s.strip_suffix(['M', 'm']) {
            Some(n) => (n, 1 << 20),
            None => (s, 1),
        },
    };
    n.parse::<i64>()
        .ok()
        .and_then(|n| n.checked_mul(mul))
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{s:?}: a size in bytes, or with K or M"))
}

fn structured(output: Option<Output>) -> bool {
    matches!(output, Some(Output::Json | Output::Yaml))
}

/// The commands whose answer is text alone, which `-o json` and `-o yaml`
/// are refused for: ignoring them would leave a script reading text that
/// a later release could no longer change (#567).
fn text_only(cmd: &Cmd) -> Option<&'static str> {
    match cmd {
        Cmd::Explain { .. } => Some("explain"),
        Cmd::Ping { .. } => Some("ping"),
        Cmd::Traceroute { .. } => Some("traceroute"),
        Cmd::Lookup { .. } => Some("lookup"),
        Cmd::Capture { .. } => Some("capture"),
        Cmd::Completion { .. } => Some("completion"),
        Cmd::Context(ContextCmd::List) => Some("context list"),
        Cmd::Vpn(VpnCmd::ClientConfig { .. }) => Some("vpn client-config"),
        Cmd::Upgrade { check: false, .. } => Some("upgrade (without --check)"),
        _ => None,
    }
}

fn print_value(v: &Value, output: Option<Output>) {
    match output {
        Some(Output::Json) => print!("{}", sparewall_config::format_value(v, Format::Json)),
        // Quoted where it has to be, so that the string "true" reads back
        // as one; without -o, a value alone is printed as it is.
        Some(Output::Yaml) => print!("{}", sparewall_config::format_value(v, Format::Yaml)),
        _ => match v {
            Value::String(s) => println!("{s}"),
            Value::Number(_) | Value::Bool(_) | Value::Null => println!("{v}"),
            _ => print!("{}", sparewall_config::format_value(v, Format::Yaml)),
        },
    }
}

const PRIORITY: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

/// One log entry: a JSON line with `-o json` or `-o yaml` (as when
/// following), else a line like journalctl's with its fields after it.
fn print_entry(e: &LogEntry, output: Option<Output>) {
    if matches!(output, Some(Output::Json) | Some(Output::Yaml)) {
        println!("{}", serde_json::to_string(e).unwrap_or_default());
        return;
    }
    println!("{}", entry_line(e));
}

/// One rule hit: a JSON line with `-o json` or `-o yaml`, else its
/// time, rule and packet.
fn print_hit(h: &RuleHit, output: Option<Output>) {
    if matches!(output, Some(Output::Json) | Some(Output::Yaml)) {
        println!("{}", serde_json::to_string(h).unwrap_or_default());
        return;
    }
    println!("{}", hit_line(h));
}

fn hit_line(h: &RuleHit) -> String {
    let when = h.time.get(..19).unwrap_or(&h.time).replacen('T', " ", 1);
    format!("{when} {} {}", h.rule, h.packet)
}

fn entry_line(e: &LogEntry) -> String {
    // 2026-11-15T17:04:49.123456Z as 2026-11-15 17:04:49.
    let when = e.time.get(..19).unwrap_or(&e.time).replacen('T', " ", 1);
    let prio = PRIORITY.get(e.priority as usize).copied().unwrap_or("info");
    let mut line = format!("{when} {} {prio}: {}", e.unit, e.message);
    for (k, v) in &e.fields {
        line.push_str(&format!(" {k}={v}"));
    }
    line
}

/// The longest range a query takes: ten years, longer than any history.
const MAX_RANGE: u64 = 10 * 366 * 86_400;

/// `30s`, `5m`, `6h`, `7d`, `2w`, or plain seconds, as seconds; at most
/// [`MAX_RANGE`].
fn duration_secs(s: &str) -> Option<u64> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().ok()?;
    let m = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    n.checked_mul(m).filter(|v| (1..=MAX_RANGE).contains(v))
}

/// A series' labels as Prometheus writes them: `{device="wan0"}`.
fn labels(metric: &Value) -> String {
    let parts: Vec<String> = metric
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| format!("{k}={}", serde_json::to_string(v).unwrap_or_default()))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

/// A sample `[time, "value"]` as `time  value`, the time in UTC.
fn sample(v: &Value) -> Option<String> {
    let t = v.get(0)?.as_f64()?;
    let value = v.get(1)?.as_str()?;
    let when = jiff::Timestamp::from_second(t as i64)
        .ok()?
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string();
    Some(format!("{when}  {value}"))
}

/// A query's result as text: a vector's series with their value, a
/// matrix's with their points, a scalar or a string.
fn query_table(r: &QueryReply) -> String {
    let mut out = String::new();
    match r.result_type.as_str() {
        "vector" | "matrix" => {
            let rows = r.result.as_array().cloned().unwrap_or_default();
            if rows.is_empty() {
                out.push_str("(no data)\n");
            }
            for s in &rows {
                let l = labels(&s["metric"]);
                if let Some(v) = s.get("value") {
                    out.push_str(&format!("{l}  {}\n", sample(v).unwrap_or_default()));
                } else {
                    out.push_str(&format!("{l}\n"));
                    for v in s["values"].as_array().into_iter().flatten() {
                        if let Some(line) = sample(v) {
                            out.push_str(&format!("  {line}\n"));
                        }
                    }
                }
            }
        }
        _ => out.push_str(&format!(
            "{}\n",
            sample(&r.result).unwrap_or_else(|| r.result.to_string())
        )),
    }
    for w in &r.warnings {
        out.push_str(&format!("warning: {w}\n"));
    }
    out
}

fn short_hash(h: &str) -> &str {
    &h[..h.len().min(12)]
}

/// The newest `lines` hits, over as many calls as that takes: with some
/// filters a node looks through only so many entries a call (#654). Also
/// why it stopped, if a later call failed or can't be made: what was found
/// is still good. `since`: a start time was given.
async fn search_hits(
    lines: Option<i64>,
    since: bool,
    mut ask: impl AsyncFnMut(Option<i64>, Option<String>) -> Result<HitsReply, Fail>,
) -> Result<(Vec<RuleHit>, Option<Fail>), Fail> {
    let wanted = lines.unwrap_or(100);
    let r = ask(Some(wanted), None).await?;
    let (mut hits, mut older) = (r.hits, r.older);
    let t0 = Instant::now();
    let mut said = false;
    while let Some(before) = older.take() {
        let left = wanted - hits.len() as i64;
        if left <= 0 {
            break;
        }
        // Before 0.16.0 a node finds nothing on a later page with a start
        // time, and doesn't say so (#653). One that can has the time in
        // where to go on from.
        let has_since =
            |b: &str| serde_json::from_str::<Value>(b).is_ok_and(|p| p["since"].is_i64());
        if since && !has_since(&before) {
            let why = "with --since that takes a node with 0.16.0 or later";
            return Ok((hits, Some(Fail::other(why))));
        }
        if !said && t0.elapsed() > Duration::from_secs(3) {
            eprintln!("note: searching older entries; --since limits how far back");
            said = true;
        }
        match ask(Some(left), Some(before)).await {
            Ok(r) => {
                hits.extend(r.hits);
                older = r.older;
            }
            Err(e) => return Ok((hits, Some(e))),
        }
    }
    Ok((hits, None))
}

/// Wait for a follow's first reply, which says it has started. It has no
/// entry; one that comes all the same is returned.
async fn started<T>(
    new: &mut Option<impl futures_util::Stream<Item = Result<Option<T>, Fail>> + Unpin>,
) -> Result<Option<T>, Fail> {
    match new {
        Some(s) => s.next().await.transpose().map(Option::flatten),
        None => Ok(None),
    }
}

/// Print what is logged from now on. The follow started before the past
/// (`seen`) was read, so nothing falls between the two (#655), and what is
/// in both is printed once.
async fn follow_on<T: PartialEq>(
    first: Option<T>,
    mut new: impl futures_util::Stream<Item = Result<Option<T>, Fail>> + Unpin,
    mut seen: Vec<T>,
    mut print: impl FnMut(&T),
) -> Result<(), Fail> {
    let mut next = first;
    loop {
        if let Some(e) = next {
            match seen.iter().position(|s| *s == e) {
                Some(i) => {
                    seen.swap_remove(i);
                }
                None => print(&e),
            }
        }
        next = match new.next().await {
            Some(r) => r?,
            None => return Ok(()),
        };
    }
}

/// Print an upgrade's steps up to its last one. A stream that ends before
/// that says nothing about the upgrade, which goes on without us (#652). A
/// pair's standby sends a last step of its own before it reboots.
async fn follow_upgrade(
    events: impl futures_util::Stream<Item = Result<serde_json::Value, String>>,
) -> Result<(), Fail> {
    pin_mut!(events);
    let why = loop {
        let ev = match events.next().await {
            Some(Ok(ev)) => ev,
            Some(Err(e)) => break e,
            None => break "the node closed it".into(),
        };
        if ev["type"] != "upgrade" {
            continue;
        }
        let step = ev["step"].as_str().unwrap_or("");
        println!("[{step}] {}", ev["detail"].as_str().unwrap_or(""));
        match step {
            "failed" => return Err(Fail::other("upgrade stopped")),
            "reboot" | "done" => return Ok(()),
            _ => {}
        }
    };
    Err(Fail::unreachable(format!(
        "lost the connection during the upgrade ({why}), so how it ended isn't known: \
         see sparewall status, or the journal of the node that runs it"
    )))
}

fn generation_line(g: &Generation) -> String {
    format!(
        "{:>5}  {:<12}  {:<20}  {:<9}  {}",
        g.id,
        short_hash(&g.hash),
        g.applied
            .split('.')
            .next()
            .unwrap_or(&g.applied)
            .replace('T', " "),
        if g.reverted == Some(true) {
            "reverted"
        } else if g.confirmed {
            "confirmed"
        } else {
            "pending"
        },
        g.author
    )
}

/// The hash the node gives the document a change request produces from
/// `config` (the active document), or None where the CLI cannot tell.
fn expected_hash(kind: &str, mut config: Value, body: &Value) -> Option<String> {
    match kind {
        "apply" => config = body.clone(),
        "merge" => sparewall_config::merge_patch(&mut config, body),
        "patch" => sparewall_config::json_patch(&mut config, body).ok()?,
        _ => return None,
    }
    sparewall_config::from_value(config)
        .ok()
        .map(|d| sparewall_config::hash(&d))
}

/// How long to keep reconnecting after a change cut the connection.
const RECONNECT_SECONDS: u64 = 60;

impl App {
    async fn conn(&self) -> Result<zlink::Connection<zlink::tokio::unix::Stream>, Fail> {
        let mut c = conn::connect(&self.target).await?;
        if let Some(t) = &self.token {
            c.bind(t).await??;
        }
        Ok(c)
    }

    async fn find_user(&self, name: &str) -> Result<Option<sparewall_api::UserInfo>, Fail> {
        let r = self.conn().await?.list_users().await??;
        Ok(r.users.into_iter().find(|u| u.name == name))
    }

    fn say(&self, s: impl AsRef<str>) {
        if !self.quiet {
            eprintln!("{}", s.as_ref());
        }
    }

    fn default_confirm(&self, c: &ChangeOpts) -> u32 {
        c.confirm.unwrap_or_else(|| {
            if self.target.is_remote() || std::env::var_os("SSH_CONNECTION").is_some() {
                120
            } else {
                0
            }
        })
    }

    async fn current(&self) -> Result<(Value, Generation), Fail> {
        let r = self.conn().await?.get_config(None).await??;
        Ok((r.config, r.generation))
    }

    /// Send a mutation and handle the confirm window.
    async fn change(&self, c: &ChangeOpts, kind: &str, body: Value) -> Result<(), Fail> {
        let (config, current) = self.current().await?;
        let window = if c.dry_run {
            None
        } else {
            Some(i64::from(self.default_confirm(c)))
        };
        let mut conn = self.conn().await?;
        let dry = Some(c.dry_run);
        let div = Some(c.allow_diverge);
        let sent = match kind {
            "apply" => conn.apply(&body, current.id, window, dry, div).await,
            "merge" => conn.merge(&body, current.id, window, dry, div).await,
            "patch" => conn.patch(&body, current.id, window, dry, div).await,
            _ => unreachable!(),
        };
        drop(conn);
        match sent {
            Ok(r) => self.report(&r?, c).await,
            // The connection went down with the change in flight: it may
            // have cut itself off (the first apply renames the management
            // port), and is then pending on the node.
            Err(e) if self.target.is_remote() && window.is_some_and(|w| w > 0) => {
                let expected = expected_hash(kind, config, &body);
                self.recover(e, &current, expected, c).await
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Reconnect after losing the connection mid-change, and find out
    /// whether the change is pending on the node. A generation found
    /// there is this change only if it extends `before` with the document
    /// the request produces (`expected`, its hash).
    async fn recover(
        &self,
        e: zlink::Error,
        before: &Generation,
        expected: Option<String>,
        c: &ChangeOpts,
    ) -> Result<(), Fail> {
        self.say(format!(
            "The connection was lost after the change was sent ({e}); reconnecting..."
        ));
        let lost = |m: String| {
            Fail::unreachable(format!(
                "{m}; the change may be pending on the node: reconnect, check \
                 `sparewall status` and `sparewall history`, and run \
                 `sparewall confirm <generation>` before it reverts"
            ))
        };
        let deadline = Instant::now() + Duration::from_secs(RECONNECT_SECONDS);
        let (s, mut conn) = loop {
            // Over SSH, a node that is not back yet fails the call, not
            // the connect.
            if let Ok(mut conn) = self.conn().await {
                match conn.status().await {
                    Ok(Ok(s)) => break (s, conn),
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => {}
                }
            }
            if Instant::now() >= deadline {
                return Err(lost(format!(
                    "could not reconnect within {RECONNECT_SECONDS}s"
                )));
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        };
        let active = s.sync["active"].as_i64().unwrap_or(0);
        let pending = s
            .sync
            .get("pending")
            .filter(|p| !p.is_null())
            .and_then(|p| Some((p["id"].as_i64()?, p["reverts_in"].as_u64()?)));
        let Some(expected) = expected else {
            return Err(lost(
                "reconnected, but cannot tell which change is this one".into(),
            ));
        };
        if expected == before.hash && pending.is_none() && active == before.id {
            self.say("Reconnected: the node already had this configuration.");
            return Ok(());
        }
        let candidate = match pending {
            Some((id, _)) if id > before.id => id,
            _ if active > before.id => active,
            _ => {
                return Err(Fail::other(format!(
                    "reconnected, but the change did not take effect: generation {active} is active"
                )));
            }
        };
        let g = conn.get_config(Some(candidate)).await??.generation;
        if g.base != Some(before.id) || g.hash != expected {
            return Err(lost(format!(
                "reconnected, but generation {candidate} is not this change (another \
                 change was made meanwhile?)"
            )));
        }
        drop(conn);
        match pending {
            Some((id, reverts_in)) if id == candidate => {
                self.keep(id, reverts_in, "Reconnected: generation", c)
                    .await
            }
            _ => {
                self.say(format!("Reconnected: generation {candidate} is active."));
                Ok(())
            }
        }
    }

    /// Whether the answer is asked for as JSON or YAML.
    fn structured(&self) -> bool {
        structured(self.output)
    }

    async fn report(&self, r: &ApplyReply, c: &ChangeOpts) -> Result<(), Fail> {
        if self.structured() {
            print_value(&serde_json::to_value(r).unwrap_or_default(), self.output);
        }
        for w in &r.warnings {
            self.say(format!("warning: {w}"));
        }
        if r.unchanged {
            self.say(format!(
                "No change: generation {} already has this configuration.",
                r.generation.id
            ));
            return Ok(());
        }
        if !self.structured() && !self.quiet {
            for line in &r.diff {
                println!("{line}");
            }
        }
        if c.dry_run {
            self.say(format!(
                "Dry run: valid; would create generation {} (changes: {}).",
                r.generation.id,
                r.changed.join(", ")
            ));
            return Ok(());
        }
        let id = r.generation.id;
        if r.confirm_seconds == 0 {
            self.say(format!(
                "Applied generation {id} (changes: {}).",
                r.changed.join(", ")
            ));
            return Ok(());
        }
        self.keep(id, r.confirm_seconds.max(0) as u64, "Applied generation", c)
            .await
    }

    /// Generation ID is pending: ask whether to keep it, or say how to.
    async fn keep(&self, id: i64, seconds: u64, what: &str, c: &ChangeOpts) -> Result<(), Fail> {
        let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
        if c.no_prompt || !interactive || self.quiet {
            self.say(format!(
                "{what} {id}; it reverts in {seconds}s unless you run `sparewall confirm {id}`."
            ));
            return Ok(());
        }
        eprint!("{what} {id}. Keep it? It reverts in {seconds}s otherwise. [y/N] ");
        let _ = std::io::stderr().flush();
        let answer = tokio::time::timeout(
            Duration::from_secs(seconds.max(1)),
            tokio::task::spawn_blocking(|| {
                let mut s = String::new();
                let _ = std::io::stdin().read_line(&mut s);
                s
            }),
        )
        .await;
        match answer {
            Ok(Ok(s))
                if s.trim().eq_ignore_ascii_case("y") || s.trim().eq_ignore_ascii_case("yes") =>
            {
                // A fresh connection proves the node is still reachable.
                self.conn().await?.confirm(id).await??;
                self.say(format!("Confirmed generation {id}."));
                Ok(())
            }
            Ok(_) => {
                let g = self.conn().await?.rollback(None, None, Some(id)).await??;
                self.say(format!("Rolled back to generation {}.", g.generation.id));
                Ok(())
            }
            Err(_) => {
                eprintln!();
                Err(Fail::other(format!(
                    "not confirmed in time; generation {id} has been reverted"
                )))
            }
        }
    }

    async fn run(&self, cmd: Cmd) -> Result<(), Fail> {
        match cmd {
            Cmd::Get {
                path: p,
                generation,
            } => {
                let r = self.conn().await?.get_config(generation).await??;
                let segs = path::parse_path(p.as_deref().unwrap_or(""))?;
                let v = path::get(&r.config, &segs)
                    .ok_or_else(|| Fail::usage(format!("{} is not set", p.unwrap_or_default())))?;
                print_value(v, self.output);
            }
            Cmd::Set {
                assignments,
                change,
            } => {
                let mut patches = Vec::new();
                for a in &assignments {
                    let (segs, v) = path::parse_assignment(a)?;
                    patches.push(path::set_patch(&segs, v)?);
                }
                self.change(&change, "merge", path::combine(patches))
                    .await?;
            }
            Cmd::Unset { paths, change } => {
                let (doc, _) = self.current().await?;
                let mut patches = Vec::new();
                for p in &paths {
                    let segs = path::parse_path(p)?;
                    if path::get(&doc, &segs).is_none() {
                        return Err(Fail::usage(format!("{p} is not set")));
                    }
                    patches.push(path::unset_patch(&segs)?);
                }
                self.change(&change, "merge", path::combine(patches))
                    .await?;
            }
            Cmd::Merge { file, change } => {
                self.change(&change, "merge", read_input(&file)?).await?
            }
            Cmd::Apply { file, change } => {
                self.change(&change, "apply", read_input(&file)?).await?
            }
            Cmd::Patch { kind, file, change } => {
                if kind != "json" {
                    return Err(Fail::usage(
                        "only --type json (RFC 6902) is supported; use merge for merge patches",
                    ));
                }
                self.change(&change, "patch", read_input(&file)?).await?;
            }
            Cmd::Diff { file, replace } => {
                let c = ChangeOpts {
                    confirm: None,
                    dry_run: true,
                    no_prompt: true,
                    allow_diverge: true,
                };
                self.change(
                    &c,
                    if replace { "apply" } else { "merge" },
                    read_input(&file)?,
                )
                .await?;
            }
            Cmd::Edit { path: p, change } => self.edit(p, change).await?,
            Cmd::Explain { path: p } => {
                let segs = path::parse_path(p.as_deref().unwrap_or(""))?;
                let text = sparewall_config::schema::explain(&segs).ok_or_else(|| {
                    Fail::usage(format!("no such field: {}", p.unwrap_or_default()))
                })?;
                print!("{text}");
            }
            Cmd::Validate { file } => {
                let v = read_input(&file)?;
                // Local checks first, for a precise path in the message.
                sparewall_config::from_value(v.clone())?;
                let r = self.conn().await?.validate(&v).await??;
                for w in &r.warnings {
                    self.say(format!("warning: {w}"));
                }
                self.say("valid");
            }
            Cmd::Status => {
                let s = self.conn().await?.status().await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => {
                        print_value(&serde_json::to_value(&s).unwrap_or_default(), self.output)
                    }
                    _ => {
                        println!("node:        {}", s.node);
                        println!("role:        {}", s.role);
                        println!("generation:  {}", s.sync["active"]);
                        if let Some(peer) = s.sync["peer"].as_str() {
                            let reach = if s.sync["peer_reachable"].as_bool() == Some(true) {
                                format!("generation {}", s.sync["peer_active"])
                            } else {
                                "unreachable".to_string()
                            };
                            println!(
                                "pair:        {} with {peer} ({reach})",
                                s.sync["state"].as_str().unwrap_or("?")
                            );
                        }
                        if let Some(k) = s.sync["sync_public_key"].as_str() {
                            println!("sync key:    {k}");
                        }
                        if let Some(f) = s.tls["fingerprint"].as_str() {
                            println!("tls:         {f}");
                        }
                        if let Some(p) = s.sync.get("pending").filter(|p| !p.is_null()) {
                            println!(
                                "pending:     generation {} reverts in {}s",
                                p["id"], p["reverts_in"]
                            );
                        }
                        println!(
                            "desired:     {}",
                            short_hash(s.sync["desired_hash"].as_str().unwrap_or(""))
                        );
                        println!(
                            "applied:     {}",
                            short_hash(s.sync["applied_hash"].as_str().unwrap_or("-"))
                        );
                        if let Some(l) = sparewall_api::notice::update(&s) {
                            println!("update:      {l}");
                        }
                        if let Some(l) = sparewall_api::notice::mixed_images(&s) {
                            println!("images:      {l}");
                        }
                        println!("health:      {}", s.health["level"].as_str().unwrap_or("?"));
                        for c in s.health["checks"].as_array().into_iter().flatten() {
                            println!(
                                "  {:<10} {:<9} {}",
                                c["name"].as_str().unwrap_or(""),
                                c["level"].as_str().unwrap_or(""),
                                c["message"].as_str().unwrap_or("")
                            );
                        }
                        if let Some(l) = peer_health_line(&s.sync) {
                            println!("peer health: {l}");
                        }
                        if let Some(ct) = s.conntrack.get("count").filter(|c| !c.is_null()) {
                            println!("conntrack:   {ct} / {}", s.conntrack["max"]);
                        }
                        if let Some(v6) = s.ipv6.as_ref().and_then(|v| v.as_object()) {
                            println!("ipv6:");
                            for (net, st) in v6 {
                                println!("  {net:<10} {}", ipv6_line(st));
                            }
                        }
                        if let Some(d) = s.dynamic_dns.as_ref().and_then(|v| v.as_object()) {
                            let now = jiff::Timestamp::now().as_second();
                            println!("dynamic dns:");
                            for (name, st) in d {
                                println!("  {name:<10} {}", ddns_line(st, now));
                            }
                        }
                        if let Some(d) = s.schedules.as_ref().and_then(|v| v.as_object()) {
                            println!("schedules:");
                            for (name, st) in d {
                                println!("  {name:<10} {}", schedule_line(st));
                            }
                        }
                    }
                }
            }
            Cmd::Health {
                cmd: Some(HealthCmd::Ack { check }),
                ..
            } => {
                self.conn().await?.ack_health(&check).await??;
                self.say(format!("Acknowledged {check}."));
            }
            Cmd::Health {
                verbose,
                strict,
                cmd: None,
            } => {
                // Structured output always carries the checks: -v is for
                // the text alone (#470).
                let structured = matches!(self.output, Some(Output::Json) | Some(Output::Yaml));
                let h = self
                    .conn()
                    .await?
                    .health(Some(verbose || structured))
                    .await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => {
                        print_value(&serde_json::to_value(&h).unwrap_or_default(), self.output)
                    }
                    _ => {
                        println!("{} ({})", h.level, h.role);
                        for c in h.checks.iter().flatten() {
                            println!("  {:<10} {:<9} {}", c.name, c.level, c.message);
                        }
                    }
                }
                if let Some(code) = health_exit(&h.level, strict) {
                    return Err(Fail {
                        code,
                        message: String::new(),
                    });
                }
                // Ready means a pair in sync, too: a change being applied
                // is ok for health, but not ready yet (review of #431).
                if strict {
                    let s = self.conn().await?.status().await??;
                    let state = s.sync["state"].as_str().unwrap_or_default().to_string();
                    if !pair_ready(&state) {
                        return Err(Fail {
                            code: 7,
                            message: format!("the pair is not in sync: {state}"),
                        });
                    }
                }
            }
            Cmd::History { limit } => {
                let h = self.conn().await?.history(limit).await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&h.generations).unwrap_or_default(),
                        self.output,
                    ),
                    _ => {
                        println!(
                            "{:>5}  {:<12}  {:<20}  {:<9}  AUTHOR",
                            "ID", "HASH", "APPLIED (UTC)", "STATE"
                        );
                        for g in &h.generations {
                            println!("{}", generation_line(g));
                            for s in g.summary.iter().take(5) {
                                println!("       {s}");
                            }
                            if g.summary.len() > 5 {
                                println!("       … {} more", g.summary.len() - 5);
                            }
                        }
                    }
                }
            }
            Cmd::Confirm { id } => {
                let id = match id {
                    Some(i) => i,
                    None => self.current().await?.1.id,
                };
                self.conn().await?.confirm(id).await??;
                self.say(format!("Confirmed generation {id}."));
            }
            Cmd::Rollback { id, allow_diverge } => {
                let g = self
                    .conn()
                    .await?
                    .rollback(id, allow_diverge.then_some(true), None)
                    .await??;
                self.say(format!("Now running generation {}.", g.generation.id));
            }
            Cmd::Sync { from_node } => {
                let g = self.conn().await?.sync(&from_node).await??;
                self.say(format!("Now running generation {}.", g.generation.id));
            }
            Cmd::Export { generation } => {
                let r = self.conn().await?.export(generation, None).await??;
                let doc = sparewall_config::from_value(r.config)?;
                let f = if self.output == Some(Output::Json) {
                    Format::Json
                } else {
                    Format::Yaml
                };
                print!("{}", sparewall_config::export(&doc, f));
            }
            Cmd::Backup {
                check_password: true,
                password_file,
                ..
            } => {
                let password = backup_password(password_file.as_deref())?;
                let r = self
                    .conn()
                    .await?
                    .check_backup_password(&password)
                    .await??;
                print_password_check(&r)?;
            }
            Cmd::Backup { .. } => {
                let r = self.conn().await?.backup().await??;
                if self.structured() {
                    print_value(&serde_json::to_value(&r).unwrap_or_default(), self.output);
                }
                if !self.quiet {
                    if !self.structured() {
                        println!("{} {}", r.digest, r.path);
                    }
                    if let Some(s) = &r.snapshot {
                        eprintln!("Sent to the backup repository as snapshot {s}.");
                    }
                    if r.secrets.is_empty() {
                        eprintln!(
                            "The bundle has no cluster secrets: set a backup password with \
                             `sparewall secret set {}`.",
                            sparewall_core::backup::PASSWORD_SECRET
                        );
                    }
                }
            }
            Cmd::Devices {
                discovered: true,
                network,
            } => {
                let r = self.conn().await?.discovered(network.as_deref()).await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&r.devices).unwrap_or_default(),
                        self.output,
                    ),
                    _ => print!("{}", discovered_table(&r.devices)),
                }
            }
            Cmd::Devices { .. } => {
                let r = self.conn().await?.devices().await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&r.devices).unwrap_or_default(),
                        self.output,
                    ),
                    _ => {
                        print!("{}", device_table(&r.devices));
                        for d in &r.devices {
                            if let Some(e) = &d.error {
                                eprintln!("{}: what it learned is unknown: {e}", d.name);
                            }
                        }
                        for d in r.devices.iter().filter(|d| d.full) {
                            eprintln!(
                                "{}: a set is full, so addresses it sends from beyond the limit aren't matched",
                                d.name
                            );
                        }
                    }
                }
            }
            Cmd::Neighbours { network, node } => {
                let r = self
                    .conn()
                    .await?
                    .neighbours(network.as_deref(), node.as_deref())
                    .await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&r.neighbours).unwrap_or_default(),
                        self.output,
                    ),
                    _ => print!("{}", neighbour_table(&r.neighbours)),
                }
                // Whatever the format: a list cut short looks whole.
                if r.cut {
                    eprintln!("(more entries than one reply holds were left out)");
                }
            }
            Cmd::Routes {
                network,
                ipv4,
                ipv6,
                node,
            } => {
                let family = match (ipv4, ipv6) {
                    (true, _) => Some("4"),
                    (_, true) => Some("6"),
                    _ => None,
                };
                let r = self
                    .conn()
                    .await?
                    .routes(network.as_deref(), family, node.as_deref())
                    .await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&r.routes).unwrap_or_default(),
                        self.output,
                    ),
                    _ => print!("{}", route_table(&r.routes)),
                }
                // Whatever the format: a list cut short looks whole.
                if r.cut {
                    eprintln!("(more routes than one reply holds were left out)");
                }
            }
            Cmd::Ping {
                destination,
                network,
                count,
                node,
            } => {
                let mut conn = self.conn().await?;
                let stream = conn
                    .ping(&destination, network.as_deref(), count, node.as_deref())
                    .await?;
                tool_output("ping", stream).await?;
            }
            Cmd::Traceroute {
                destination,
                network,
                node,
            } => {
                let mut conn = self.conn().await?;
                let stream = conn
                    .traceroute(&destination, network.as_deref(), node.as_deref())
                    .await?;
                tool_output("traceroute", stream).await?;
            }
            Cmd::Lookup {
                name,
                record,
                server,
                node,
            } => {
                let mut conn = self.conn().await?;
                let stream = conn
                    .lookup(&name, record.as_deref(), server.as_deref(), node.as_deref())
                    .await?;
                tool_output("lookup", stream).await?;
            }
            Cmd::Capture {
                network,
                filter,
                seconds,
                max_size,
                file,
                node,
            } => {
                // A file is written to a new temporary file beside its
                // target (created there, never through a link) and renamed
                // over it once the capture has run, so a refused or failed
                // one leaves an existing file as it was, and removes only its
                // own. Not a regular file (/dev/null, a FIFO): written as it
                // is.
                let to_file = file != Path::new("-")
                    && std::fs::metadata(&file).map_or(true, |m| m.is_file());
                let mut part = None;
                let mut out: Box<dyn Write> = if file == Path::new("-") {
                    if std::io::stdout().is_terminal() {
                        return Err(Fail::usage("not writing a pcap to a terminal: -w FILE"));
                    }
                    Box::new(std::io::stdout().lock())
                } else if to_file {
                    let dir = file
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    let t = tempfile::Builder::new()
                        .prefix(".capture-")
                        .suffix(".part")
                        .tempfile_in(dir)
                        .map_err(|e| Fail::usage(format!("{}: {e}", dir.display())))?;
                    let f = t
                        .reopen()
                        .map_err(|e| Fail::usage(format!("{}: {e}", t.path().display())))?;
                    part = Some(t);
                    Box::new(f)
                } else {
                    Box::new(
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open(&file)
                            .map_err(|e| Fail::usage(format!("{}: {e}", file.display())))?,
                    )
                };
                let run = async {
                    let mut conn = self.conn().await?;
                    let stream = conn
                        .capture(
                            &network,
                            filter.as_deref(),
                            seconds,
                            max_size,
                            node.as_deref(),
                        )
                        .await?;
                    write_capture(stream, &mut out).await
                };
                // On an error, `part` goes with this scope, and its file with it.
                let end = run.await?;
                drop(out);
                if let Some(t) = part {
                    t.persist(&file)
                        .map_err(|e| Fail::other(format!("{}: {}", file.display(), e.error)))?;
                }
                self.say(format!(
                    "{} packets, {} bytes{}",
                    end.packets,
                    end.bytes,
                    match end.end.as_deref() {
                        Some("time") => ": the time limit",
                        Some("size") => ": the size limit",
                        Some("stopped") => ": tcpdump stopped",
                        _ => "",
                    }
                ));
            }
            Cmd::Events => {
                let mut conn = self.conn().await?;
                let stream = conn.subscribe().await?;
                pin_mut!(stream);
                while let Some(item) = stream.next().await {
                    let ev = item??;
                    println!("{}", ev.event);
                }
            }
            Cmd::Logs {
                unit,
                priority,
                since,
                until,
                grep,
                lines,
                follow,
                node,
            } => {
                let units = (!unit.is_empty()).then_some(unit.as_slice());
                // Followed from before the past is read: see `follow_on`.
                let mut conn = match follow {
                    true => Some(self.conn().await?),
                    false => None,
                };
                let mut new = match &mut conn {
                    Some(c) => Some(Box::pin(
                        c.follow_logs(units, priority.as_deref(), grep.as_deref(), node.as_deref())
                            .await?
                            .map(|r| Ok::<_, Fail>(r??.entry)),
                    )),
                    None => None,
                };
                let first = started(&mut new).await?;
                let r = self
                    .conn()
                    .await?
                    .logs(
                        units,
                        priority.as_deref(),
                        since.as_deref(),
                        until.as_deref(),
                        grep.as_deref(),
                        lines,
                        None,
                        node.as_deref(),
                    )
                    .await??;
                let structured = matches!(self.output, Some(Output::Json) | Some(Output::Yaml));
                if structured && !follow {
                    print_value(
                        &serde_json::to_value(&r.entries).unwrap_or_default(),
                        self.output,
                    );
                } else {
                    for e in r.entries.iter().rev() {
                        print_entry(e, self.output);
                    }
                }
                if let Some(new) = new {
                    follow_on(first, new, r.entries, |e| print_entry(e, self.output)).await?;
                }
            }
            Cmd::Hits {
                rule,
                pair,
                addr,
                port,
                since,
                until,
                lines,
                follow,
                node,
            } => {
                let mut conn = match follow {
                    true => Some(self.conn().await?),
                    false => None,
                };
                let mut new = match &mut conn {
                    Some(c) => Some(Box::pin(
                        c.follow_hits(
                            rule.as_deref(),
                            pair.as_deref(),
                            addr.as_deref(),
                            port,
                            node.as_deref(),
                        )
                        .await?
                        .map(|r| Ok::<_, Fail>(r??.hit)),
                    )),
                    None => None,
                };
                let first = started(&mut new).await?;
                let mut past = self.conn().await?;
                let (hits, stopped) = search_hits(lines, since.is_some(), async |limit, before| {
                    Ok(past
                        .hits(
                            rule.as_deref(),
                            pair.as_deref(),
                            addr.as_deref(),
                            port,
                            since.as_deref(),
                            until.as_deref(),
                            limit,
                            before.as_deref(),
                            node.as_deref(),
                        )
                        .await??)
                })
                .await?;
                if let Some(e) = stopped {
                    eprintln!(
                        "note: older entries weren't searched ({}); --until goes further back",
                        e.message
                    );
                }
                let structured = matches!(self.output, Some(Output::Json) | Some(Output::Yaml));
                if structured && !follow {
                    print_value(
                        &serde_json::to_value(&hits).unwrap_or_default(),
                        self.output,
                    );
                } else {
                    for h in hits.iter().rev() {
                        print_hit(h, self.output);
                    }
                }
                if let Some(new) = new {
                    follow_on(first, new, hits, |h| print_hit(h, self.output)).await?;
                }
            }
            Cmd::Secret(SecretCmd::Set {
                name,
                node,
                no_confirm,
                fingerprint: show,
                generate,
            }) => {
                let value = if generate {
                    wireguard_key()?
                } else {
                    let v = read_confirmed(&name, no_confirm)?;
                    warn_paste_slip(&format!("the value for {name}"), &v);
                    v
                };
                let r = self.conn().await?.set(&name, &value, Some(!node)).await??;
                self.say(format!(
                    "Stored {} (version {}, {}): {} bytes{}.",
                    r.secret.name,
                    r.secret.version,
                    r.secret.class,
                    value.len(),
                    if show {
                        format!(", fingerprint {}", fingerprint(&value))
                    } else {
                        String::new()
                    }
                ));
                if generate {
                    self.say(format!(
                        "A new random key. For a VPN peer: set its preshared_key to secret:{name}, \
                         and give the peer the configuration `sparewall vpn client-config PEER` \
                         shows, over a channel that is itself safe (on screen with --qr, or SSH, \
                         not email)."
                    ));
                }
            }
            Cmd::Passwd { lock } => {
                let value = if lock {
                    "!".to_string()
                } else {
                    hash_password(&read_new_password("admin")?)?
                };
                self.conn()
                    .await?
                    .set("admin-password", &value, Some(true))
                    .await??;
                self.say(if lock {
                    "Locked the admin password on this node; the peer follows."
                } else {
                    "Set the admin password on this node; the peer follows."
                });
            }
            Cmd::Secret(SecretCmd::List) => {
                let r = self.conn().await?.list().await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&r.secrets).unwrap_or_default(),
                        self.output,
                    ),
                    _ => {
                        println!("{:<32} {:<8} {:>7}  UPDATED", "NAME", "CLASS", "VERSION");
                        for x in &r.secrets {
                            println!(
                                "{:<32} {:<8} {:>7}  {}",
                                x.name, x.class, x.version, x.updated
                            );
                        }
                    }
                }
            }
            Cmd::Secret(SecretCmd::Delete { name }) => {
                self.conn().await?.delete(&name).await??;
                self.say(format!("Deleted {name}."));
            }
            Cmd::Token(TokenCmd::Create {
                name,
                role,
                expires,
            }) => {
                let days = match expires.as_deref() {
                    None => None,
                    Some(e) => Some(
                        e.trim_end_matches('d')
                            .parse::<i64>()
                            .map_err(|_| Fail::usage("--expires takes days, e.g. 90d"))?,
                    ),
                };
                let r = self
                    .conn()
                    .await?
                    .create_token(&name, &role, days)
                    .await??;
                if self.structured() {
                    print_value(&serde_json::to_value(&r).unwrap_or_default(), self.output);
                } else {
                    println!("{}", r.token);
                }
                self.say(format!(
                    "Token {} ({}) created. It is shown only once.",
                    r.info.name, r.info.role
                ));
            }
            Cmd::Metrics(MetricsCmd::Query {
                query,
                time,
                range,
                step,
                end,
            }) => {
                let mut conn = self.conn().await?;
                let r = match &range {
                    None => conn.query(&query, time.as_deref()).await?,
                    Some(range) => {
                        let span = duration_secs(range).ok_or_else(|| {
                            Fail::usage(format!("--range: {range:?} is not a duration such as 1h, of at most ten years"))
                        })?;
                        let end_s = match &end {
                            Some(e) => e.clone(),
                            None => std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs())
                                .to_string(),
                        };
                        let start_s = match end_s.parse::<u64>() {
                            Ok(e) => e.saturating_sub(span).to_string(),
                            Err(_) => {
                                let e: jiff::Timestamp = end_s.parse().map_err(|_| {
                                    Fail::usage(format!(
                                        "--end: {end_s:?} is not RFC 3339 or Unix seconds"
                                    ))
                                })?;
                                // A span over ten years is refused by
                                // duration_secs, so this fits an i64.
                                e.checked_sub(jiff::SignedDuration::from_secs(span as i64))
                                    .map_err(|_| {
                                        Fail::usage(format!(
                                            "--range: {range} before {end_s} is out of range"
                                        ))
                                    })?
                                    .to_string()
                            }
                        };
                        let step = match &step {
                            Some(s) => s.clone(),
                            None => format!("{}s", (span / 120).max(15)),
                        };
                        conn.query_range(&query, &start_s, &end_s, &step).await?
                    }
                };
                let r = r.map_err(|e| match e {
                    FirewallError::NotSupported { .. } => Fail {
                        code: 1,
                        message: format!("{e}. History needs metrics.mode: local (sparewall set metrics.mode=local)"),
                    },
                    e => Fail::from(e),
                })?;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => {
                        print_value(&serde_json::to_value(&r).unwrap_or_default(), self.output)
                    }
                    _ => print!("{}", query_table(&r)),
                }
            }
            Cmd::Token(TokenCmd::List) => {
                let r = self.conn().await?.list_tokens().await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&r.tokens).unwrap_or_default(),
                        self.output,
                    ),
                    _ => {
                        println!(
                            "{:<24} {:<9} {:<21} LAST USED",
                            "NAME", "ROLE", "EXPIRES (UNIX)"
                        );
                        for t in &r.tokens {
                            println!(
                                "{:<24} {:<9} {:<21} {}",
                                t.name,
                                t.role,
                                t.expires.map_or("never".into(), |e| e.to_string()),
                                t.last_used.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
            }
            Cmd::Token(TokenCmd::Revoke { name }) => {
                self.conn().await?.revoke_token(&name).await??;
                self.say(format!("Revoked {name}."));
            }
            Cmd::User(UserCmd::Add { name, role }) => {
                if self.find_user(&name).await?.is_some() {
                    return Err(Fail::usage(format!(
                        "{name} exists: sparewall user passwd or sparewall user role"
                    )));
                }
                let hash = hash_password(&read_new_password(&name)?)?;
                self.conn().await?.set_user(&name, &role, &hash).await??;
                self.say(format!("Added {name} ({role}); the peer follows."));
            }
            Cmd::User(UserCmd::Passwd { name, lock }) => {
                let u = self
                    .find_user(&name)
                    .await?
                    .ok_or_else(|| Fail::usage(format!("no user named {name}")))?;
                let hash = if lock {
                    "!".to_string()
                } else {
                    hash_password(&read_new_password(&name)?)?
                };
                self.conn().await?.set_user(&name, &u.role, &hash).await??;
                self.say(format!(
                    "{} {name}'s password; its sessions ended.",
                    if lock { "Locked" } else { "Set" }
                ));
            }
            Cmd::User(UserCmd::Role { name, role }) => {
                if self.find_user(&name).await?.is_none() {
                    return Err(Fail::usage(format!("no user named {name}")));
                }
                // The coordinator keeps the password when given none.
                self.conn().await?.set_user(&name, &role, "").await??;
                self.say(format!("{name} is now {role}; its sessions ended."));
            }
            Cmd::User(UserCmd::List) => {
                let r = self.conn().await?.list_users().await??;
                match self.output {
                    Some(Output::Json) | Some(Output::Yaml) => print_value(
                        &serde_json::to_value(&r.users).unwrap_or_default(),
                        self.output,
                    ),
                    _ => {
                        println!("{:<24} {:<9} {:<7} UPDATED", "NAME", "ROLE", "LOCKED");
                        for u in &r.users {
                            println!(
                                "{:<24} {:<9} {:<7} {}",
                                u.name,
                                u.role,
                                if u.locked { "yes" } else { "no" },
                                u.updated
                            );
                        }
                    }
                }
            }
            Cmd::User(UserCmd::Remove { name }) => {
                self.conn().await?.remove_user(&name).await??;
                self.say(format!("Removed {name}; its sessions ended."));
            }
            Cmd::Vpn(VpnCmd::ClientConfig {
                peer,
                instance,
                port,
                qr,
            }) => {
                let r = self
                    .conn()
                    .await?
                    .vpn_client_config(instance.as_deref(), &peer, port.map(i64::from))
                    .await??;
                print!("{}", r.config);
                if qr {
                    let child = std::process::Command::new("qrencode")
                        .args(["-t", "ansiutf8"])
                        .stdin(std::process::Stdio::piped())
                        .spawn();
                    match child {
                        Ok(mut c) => {
                            if let Some(mut i) = c.stdin.take() {
                                let _ = i.write_all(r.config.as_bytes());
                            }
                            let _ = c.wait();
                        }
                        Err(_) => self.say("qrencode is not installed; no QR code."),
                    }
                }
            }
            Cmd::Schema(SchemaCmd::Show) => {
                print!("{}", sparewall_config::schema::json_schema_text())
            }
            Cmd::Failover { to, allow_degraded } => {
                let r = self
                    .conn()
                    .await?
                    .failover(to.as_deref(), allow_degraded.then_some(true))
                    .await??;
                self.say(&r.message);
            }
            Cmd::Upgrade {
                channel,
                image,
                check,
                allow_downgrade,
                allow_skip,
            } => {
                let r = self
                    .conn()
                    .await?
                    .check(channel.as_deref(), image.as_deref())
                    .await??;
                // Only with --check (text_only). When the node last checked
                // on its own is in `status`.
                if self.structured() {
                    print_value(&serde_json::to_value(&r).unwrap_or_default(), self.output);
                    return Ok(());
                }
                println!("booted:    {}", r.booted.as_deref().unwrap_or("unknown"));
                println!("target:    {}", r.target);
                if let Some(v) = &r.version {
                    println!(
                        "version:   {v}{}",
                        r.running
                            .as_deref()
                            .map(|run| format!(" (this node: {run})"))
                            .unwrap_or_default()
                    );
                }
                println!("available: {}", if r.available { "yes" } else { "no" });
                if let Some(n) = &r.note {
                    println!("note:      {n}");
                }
                if let Some(w) = &r.next_window {
                    println!("window:    next scheduled upgrade window at {w}");
                }
                if check {
                    // When the node last checked on its own (#188); a node
                    // from before 0.4.0 does not say.
                    // Best effort: the check above is the answer, so a
                    // failure here never changes the exit code.
                    if let Ok(mut c) = self.conn().await
                        && let Ok(Ok(s)) = c.status().await
                        && let Some(line) = s.update.as_ref().and_then(background_check)
                    {
                        println!("{line}");
                    }
                    return Ok(());
                }
                let mut events = self.conn().await?;
                let stream = events.subscribe().await?;
                let plan = self
                    .conn()
                    .await?
                    .start(
                        channel.as_deref(),
                        image.as_deref(),
                        // Only when asked: a node from before 0.3.2 does
                        // not take it.
                        allow_downgrade.then_some(true),
                        // Nor does one from before 0.15.0 take this.
                        allow_skip.then_some(true),
                    )
                    .await??;
                for (i, step) in plan.plan.iter().enumerate() {
                    println!("{}. {step}", i + 1);
                }
                follow_upgrade(stream.map(|item| match item {
                    Ok(Ok(ev)) => Ok(ev.event),
                    Ok(Err(e)) => Err(Fail::from(e).message),
                    Err(e) => Err(e.to_string()),
                }))
                .await?;
            }
            Cmd::Context(_)
            | Cmd::Init { .. }
            | Cmd::Restore { .. }
            | Cmd::Completion { .. }
            | Cmd::Bridge => {
                unreachable!("handled before connecting")
            }
        }
        Ok(())
    }

    async fn edit(&self, p: Option<String>, change: ChangeOpts) -> Result<(), Fail> {
        let (doc, _) = self.current().await?;
        let segs = path::parse_path(p.as_deref().unwrap_or(""))?;
        let sub = path::get(&doc, &segs)
            .cloned()
            .ok_or_else(|| Fail::usage(format!("{} is not set", p.clone().unwrap_or_default())))?;
        let mut tmp = tempfile::Builder::new()
            .prefix("sparewall-")
            .suffix(".yaml")
            .tempfile()
            .map_err(|e| Fail::other(e.to_string()))?;
        let original = sparewall_config::format_value(&sub, Format::Yaml);
        tmp.write_all(original.as_bytes())
            .map_err(|e| Fail::other(e.to_string()))?;
        let editor = std::env::var("VISUAL")
            .or_else(|_| std::env::var("EDITOR"))
            .unwrap_or_else(|_| "vi".into());
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{editor} \"$1\""))
            .arg("sh")
            .arg(tmp.path())
            .status()
            .map_err(|e| Fail::other(format!("{editor}: {e}")))?;
        if !status.success() {
            return Err(Fail::other("editor exited with an error; nothing applied"));
        }
        let edited = std::fs::read_to_string(tmp.path()).map_err(|e| Fail::other(e.to_string()))?;
        if edited == original {
            self.say("No changes.");
            return Ok(());
        }
        let v = sparewall_config::parse_value(&edited, Format::Yaml)?;
        if segs.is_empty() {
            self.change(&change, "apply", v).await
        } else {
            let pointer: String = segs
                .iter()
                .map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1")))
                .collect();
            self.change(
                &change,
                "patch",
                json!([{"op": "replace", "path": pointer, "value": v}]),
            )
            .await
        }
    }
}

fn local(cmd: &Cmd, remote: bool) -> Result<bool, Fail> {
    match cmd {
        // Through --host or --context, the node checks it (#142).
        Cmd::Backup {
            check_password: true,
            file: None,
            ..
        } if remote => Ok(false),
        Cmd::Context(c) => {
            let mut ctxs = Contexts::load()?;
            match c {
                ContextCmd::Add {
                    name,
                    host,
                    remote_command,
                } => {
                    ctxs.contexts.insert(
                        name.clone(),
                        Context {
                            host: Some(host.clone()),
                            remote_command: remote_command.clone(),
                            ssh_options: vec![],
                        },
                    );
                    if ctxs.current.is_none() {
                        ctxs.current = Some(name.clone());
                    }
                    ctxs.save()?;
                }
                ContextCmd::Use { name } => {
                    if !ctxs.contexts.contains_key(name) {
                        return Err(Fail::usage(format!("no context named {name}")));
                    }
                    ctxs.current = Some(name.clone());
                    ctxs.save()?;
                }
                ContextCmd::Remove { name } => {
                    ctxs.contexts.remove(name);
                    if ctxs.current.as_deref() == Some(name) {
                        ctxs.current = None;
                    }
                    ctxs.save()?;
                }
                ContextCmd::List => {
                    for (n, c) in &ctxs.contexts {
                        let mark = if ctxs.current.as_deref() == Some(n) {
                            "*"
                        } else {
                            " "
                        };
                        println!("{mark} {n}\t{}", c.host.as_deref().unwrap_or("local"));
                    }
                }
            }
            Ok(true)
        }
        Cmd::Init {
            node,
            mgmt_nic,
            mgmt_vlan,
            mgmt_address,
            mgmt_gateway,
            ssh_keys,
            from,
            out,
            config,
            config_out,
        } => {
            if let Some(f) = config {
                let text = std::fs::read_to_string(f)
                    .map_err(|e| Fail::other(format!("{}: {e}", f.display())))?;
                let doc = sparewall_config::parse_value(&text, Format::detect(f.to_str(), &text))?;
                write_init(config_out, &doc)?;
                eprintln!(
                    "Wrote {}. In bootstrap mode, sparewalld applies it within seconds and \
                     confirms it once healthy.",
                    config_out.display()
                );
                if from.is_none() && node.is_none() {
                    return Ok(true);
                }
            }
            let id = match from {
                Some(f) => {
                    let text = std::fs::read_to_string(f)
                        .map_err(|e| Fail::other(format!("{}: {e}", f.display())))?;
                    sparewall_config::parse_value(&text, Format::detect(f.to_str(), &text))?
                }
                None => json!({
                "node": node,
                "ssh_keys": ssh_keys,
                "management": {
                    "nic": mgmt_nic,
                    "vlan": mgmt_vlan,
                    "address": mgmt_address,
                    "gateway": mgmt_gateway,
                }
                }),
            };
            let mut id = id;
            if let Some(m) = id["management"].as_object_mut() {
                m.retain(|_, v| !v.is_null());
            }
            let parsed: sparewall_config::identity::Identity =
                serde_json::from_value(id.clone()).map_err(|e| Fail::invalid(e.to_string()))?;
            parsed.check().map_err(Fail::invalid)?;
            write_init(out, &id)?;
            eprintln!(
                "Wrote {}. A waiting sparewalld records it within seconds.",
                out.display()
            );
            Ok(true)
        }
        Cmd::Restore {
            file,
            repository,
            node,
            ssh_key,
            password_file,
            no_secrets,
            fake_system,
            state,
            leases,
        } => {
            let active = std::process::Command::new("systemctl")
                .args(["is-active", "--quiet", "sparewalld.service"])
                .status()
                .is_ok_and(|s| s.success());
            if active && !fake_system {
                return Err(Fail::usage(
                    "stop sparewalld first: systemctl stop sparewalld.service sparewalld.socket",
                ));
            }
            let password = if *no_secrets {
                None
            } else {
                Some(backup_password(password_file.as_deref())?)
            };
            let fetched;
            let file = match (file, repository) {
                (Some(f), _) => f.as_path(),
                (None, Some(repo)) => {
                    let node = match node {
                        Some(n) => n.clone(),
                        None => local_node(state)?,
                    };
                    fetched = fetch_bundle(repo, &node, password.as_deref(), ssh_key.as_deref())?;
                    fetched.path()
                }
                (None, None) => unreachable!("clap requires one"),
            };
            let (m, secrets) = sparewall_core::backup::restore(
                file,
                state,
                Some(leases),
                password.as_deref().map(str::as_bytes),
            )
            .map_err(|e| Fail::other(e.to_string()))?;
            if !m.secrets.is_empty() && password.is_none() {
                eprintln!("Skipped the cluster secrets ({}).", m.secrets.join(", "));
            }
            for s in &secrets {
                let blob = if *fake_system {
                    use sparewall_core::System;
                    sparewall_core::system::Fake::default().encrypt(&s.info.name, &s.value)
                } else {
                    sparewall_core::linux::creds_encrypt(&s.info.name, &s.value)
                }
                .map_err(|e| Fail::other(e.to_string()))?;
                sparewall_core::secrets::store_encrypted(state, &s.info, &blob)
                    .map_err(|e| Fail::other(e.to_string()))?;
            }
            eprintln!(
                "Restored node {} at generation {} ({} generations{}{}). Start sparewalld to apply it.",
                m.node,
                m.active,
                m.generations.len(),
                if m.leases { ", leases" } else { "" },
                if secrets.is_empty() {
                    String::new()
                } else {
                    format!(", {} secrets", secrets.len())
                }
            );
            Ok(true)
        }
        Cmd::Backup {
            check_password: true,
            file,
            password_file,
            state,
        } => {
            let dir = state.join("backups");
            let bundle = match file {
                Some(f) => f.clone(),
                None => sparewall_core::backup::newest(&dir).ok_or_else(|| {
                    Fail::other(format!(
                        "no bundles in {}: write one with `sparewall backup`",
                        dir.display()
                    ))
                })?,
            };
            let m = sparewall_core::backup::manifest(&bundle)
                .map_err(|e| Fail::other(format!("{}: {e}", bundle.display())))?;
            let password = backup_password(password_file.as_deref())?;
            let names = sparewall_core::backup::check_password(&bundle, password.as_bytes())
                .map_err(|e| Fail::other(format!("{}: {e}", bundle.display())))?;
            eprintln!(
                "The password opens the secrets in {} (node {}, written {}): {}.",
                bundle.display(),
                m.node,
                m.created,
                names.join(", ")
            );
            Ok(true)
        }
        Cmd::Completion { shell } => {
            clap_complete::generate(
                *shell,
                &mut Cli::command(),
                "sparewall",
                &mut std::io::stdout(),
            );
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Write what `sparewall init` records, as JSON.
fn write_init(out: &Path, v: &Value) -> Result<(), Fail> {
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d).map_err(|e| Fail::other(format!("{}: {e}", d.display())))?;
    }
    std::fs::write(out, sparewall_config::format_value(v, Format::Json))
        .map_err(|e| Fail::other(format!("{}: {e}", out.display())))
}

/// The subcommands that work on a node itself (its state directory, its
/// systemd credentials, its socket), which a build for a workstation OS
/// cannot do, and which never go through `--host` or `--context` (they
/// would work on this machine instead). Elsewhere they say so before
/// trying.
fn node_only(cmd: &Cmd, linux: bool, remote: bool) -> Option<&'static str> {
    if linux && !remote {
        return None;
    }
    match cmd {
        Cmd::Init { .. } => Some("init"),
        Cmd::Restore { .. } => Some("restore"),
        // A bundle copied here can be checked anywhere, and through
        // --host or --context the node checks its own (#142).
        Cmd::Backup {
            check_password: true,
            file: None,
            ..
        } if !remote => Some("backup --check-password"),
        Cmd::Bridge => Some("bridge"),
        _ => None,
    }
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let result = (|| -> Result<(), Fail> {
        if structured(cli.output)
            && let Some(name) = text_only(&cli.cmd)
        {
            return Err(Fail::usage(format!(
                "`sparewall {name}` prints text only: leave out -o"
            )));
        }
        let remote = cli.host.is_some()
            || match &cli.context {
                Some(name) => Contexts::load()?
                    .contexts
                    .get(name)
                    .is_some_and(|c| c.host.is_some()),
                None => false,
            };
        if let Some(name) = node_only(&cli.cmd, cfg!(target_os = "linux"), remote) {
            return Err(Fail::usage(if remote {
                format!(
                    "`sparewall {name}` runs on the node itself, not through --host or \
                     --context: run it there (over ssh)"
                )
            } else {
                format!(
                    "`sparewall {name}` runs on a Sparewall node, not here: run it there (over ssh)"
                )
            }));
        }
        if local(&cli.cmd, remote)? {
            return Ok(());
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Fail::other(e.to_string()))?;
        // Kept out of the arguments, where other users could see it.
        let token = std::env::var("SPAREWALL_TOKEN")
            .ok()
            .filter(|t| !t.is_empty());
        let default_socket = PathBuf::from(if token.is_some() {
            sparewall_api::API_SOCKET
        } else {
            sparewall_api::SOCKET
        });
        if matches!(cli.cmd, Cmd::Bridge) {
            return rt.block_on(conn::bridge(cli.socket.as_ref().unwrap_or(&default_socket)));
        }
        // --host, then --context, then an explicit socket, then the current
        // context, then the local socket.
        let from_context = |name: &str, ctxs: &Contexts| match ctxs.contexts.get(name) {
            Some(c) if c.host.is_some() => Ok(Target::Ssh(c.clone())),
            Some(_) => Ok(Target::Local(default_socket.clone())),
            None => Err(Fail::usage(format!("no context named {name}"))),
        };
        let target = if let Some(h) = &cli.host {
            Target::Ssh(Context {
                host: Some(h.clone()),
                ..Default::default()
            })
        } else if let Some(name) = &cli.context {
            from_context(name, &Contexts::load()?)?
        } else if let Some(s) = &cli.socket {
            Target::Local(s.clone())
        } else {
            let ctxs = Contexts::load()?;
            match &ctxs.current {
                Some(name) => from_context(name, &ctxs)?,
                None => Target::Local(default_socket.clone()),
            }
        };
        let app = App {
            target,
            output: cli.output,
            quiet: cli.quiet,
            token,
        };
        rt.block_on(app.run(cli.cmd))
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(f) => {
            if !f.message.is_empty() {
                eprintln!("sparewall: {}", f.message);
            }
            std::process::ExitCode::from(f.code)
        }
    }
}

/// Seconds as `1h30m`, `45m` or `30s`.
fn duration_short(s: u64) -> String {
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        _ if s % 3600 / 60 == 0 => format!("{}h", s / 3600),
        _ => format!("{}h{}m", s / 3600, s % 3600 / 60),
    }
}

/// One network's line in `sparewall status`'s IPv6 section (#216).
/// One `dns.dynamic` entry for `sparewall status`: its names, the
/// address they get, and when it was last sent, or why not.
fn ddns_line(st: &serde_json::Value, now: i64) -> String {
    let names: Vec<&str> = st["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str())
        .collect();
    let mut out = format!(
        "{} {}",
        st["provider"].as_str().unwrap_or("?"),
        names.join(",")
    );
    let addrs: Vec<&str> = [&st["address"], &st["ipv6"]]
        .into_iter()
        .filter_map(|a| a.as_str())
        .collect();
    if !addrs.is_empty() {
        out.push_str(&format!(" -> {}", addrs.join(" ")));
    }
    if st["active"] == false {
        out.push_str(" (the master updates it)");
    } else if let Some(t) = st["updated"].as_i64() {
        let ago = u64::try_from(now - t).unwrap_or(0);
        out.push_str(&format!(", sent {} ago", duration_short(ago)));
    } else {
        out.push_str(", not sent yet");
    }
    if let Some(e) = st["error"].as_str() {
        out.push_str(&format!(": {e}"));
    }
    out
}

/// A schedule in status (#331): `on until Tue 07:00: kids->wan:bedtime`,
/// the time as the node's zone has it.
fn schedule_line(st: &serde_json::Value) -> String {
    let when = st["until"]
        .as_str()
        .and_then(|u| u.get(..19)?.parse::<jiff::civil::DateTime>().ok())
        .map_or_else(
            || "further notice".to_string(),
            |t| t.strftime("%a %H:%M").to_string(),
        );
    let rules: Vec<&str> = st["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str())
        .collect();
    format!(
        "{} until {when}: {}",
        if st["on"].as_bool() == Some(true) {
            "on"
        } else {
            "off"
        },
        rules.join(", ")
    )
}

/// The peer's health, for `status` (#554): none on a single node, or from
/// a node too old to say.
fn peer_health_line(sync: &Value) -> Option<String> {
    let peer = sync["peer"].as_str()?;
    let up = sync["peer_reachable"] == true;
    Some(match sync.get("peer_level")?.as_str().filter(|_| up) {
        Some("ok") => format!("ok on {peer}"),
        Some(l) => format!("{l} on {peer}: see sparewall status there"),
        None if up => format!("not known: {peer} can't say yet"),
        None => format!("not known: {peer} doesn't answer"),
    })
}

fn ipv6_line(st: &serde_json::Value) -> String {
    let lifetimes = |a: &serde_json::Value| match (
        a["preferred_seconds"].as_u64(),
        a["valid_seconds"].as_u64(),
    ) {
        (Some(p), Some(v)) => format!(
            " (preferred {}, valid {})",
            duration_short(p),
            duration_short(v)
        ),
        (None, Some(v)) => format!(" (valid {})", duration_short(v)),
        _ => String::new(),
    };
    let mut parts = vec![format!(
        "{} {}",
        st["iface"].as_str().unwrap_or("?"),
        st["mode"].as_str().unwrap_or("?")
    )];
    let strs = |k: &str| -> Vec<String> {
        st[k]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p.as_str().map(String::from))
            .collect()
    };
    match st.get("prefixes") {
        Some(_) => {
            let p = strs("prefixes");
            parts.push(if p.is_empty() {
                "advertises no prefix".to_string()
            } else {
                format!("advertises {}", p.join(", "))
            });
        }
        None => {
            for a in st["addresses"].as_array().into_iter().flatten() {
                parts.push(a["address"].as_str().unwrap_or("?").to_string());
            }
            for d in st["delegated"].as_array().into_iter().flatten() {
                parts.push(format!(
                    "delegated {}{}",
                    d["address"].as_str().unwrap_or("?"),
                    lifetimes(d)
                ));
            }
            parts.push(match st["default_gateway"].as_str() {
                Some(g) => format!("default via {g}"),
                None => "no default route".to_string(),
            });
        }
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::{
        Cli, LogEntry, Neighbour, QueryReply, Route, RuleHit, ddns_line, duration_secs, entry_line,
        fingerprint, hash_password, hit_line, neighbour_table, node_only, parse_size, paste_slip,
        peer_health_line, query_table, route_table, schedule_line,
    };

    #[test]
    fn the_peers_health_is_said_or_not_known() {
        use serde_json::{Value, json};
        let line = |v| peer_health_line(&v);
        let peer =
            |up, level: Value| json!({"peer": "fw2", "peer_reachable": up, "peer_level": level});
        assert_eq!(line(peer(true, json!("ok"))).unwrap(), "ok on fw2");
        assert!(
            line(peer(true, json!("degraded")))
                .unwrap()
                .starts_with("degraded on fw2:")
        );
        for up in [true, false] {
            assert!(
                line(peer(up, Value::Null))
                    .unwrap()
                    .starts_with("not known: fw2")
            );
        }
        // A single node, and a node before 0.16.0.
        assert_eq!(line(json!({"peer": null, "peer_level": null})), None);
        assert_eq!(line(json!({"peer": "fw2", "peer_reachable": true})), None);
    }

    /// `sparewall health`'s exit codes, and what `--strict` calls ready.
    #[test]
    fn health_exits_by_level() {
        use super::{health_exit, pair_ready};
        // As before: only failed is non-zero (keepalived's track script).
        assert_eq!(health_exit("ok", false), None);
        assert_eq!(health_exit("degraded", false), None);
        assert_eq!(health_exit("failed", false), Some(1));
        // --strict: degraded too, with its own code.
        assert_eq!(health_exit("ok", true), None);
        assert_eq!(health_exit("degraded", true), Some(7));
        assert_eq!(health_exit("failed", true), Some(1));
        // Ready: on its own, or in sync; not while a change is applied.
        assert!(pair_ready("in-sync") && pair_ready("standalone"));
        for s in [
            "applying",
            "peer-behind",
            "local-behind",
            "diverged",
            "peer-unreachable",
            "",
        ] {
            assert!(!pair_ready(s), "{s}");
        }
    }
    use clap::Parser;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("65536"), Ok(65536));
        assert_eq!(parse_size("512K"), Ok(512 << 10));
        assert_eq!(parse_size("8M"), Ok(8 << 20));
        assert_eq!(parse_size("8m"), Ok(8 << 20));
        for bad in ["", "0", "-1M", "8G", "M", "1.5M"] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
        let c = Cli::try_parse_from([
            "sparewall",
            "capture",
            "users",
            "-w",
            "x.pcap",
            "--max-size",
            "1M",
        ]);
        assert!(c.is_ok());
    }

    /// Every command's arguments are well formed: no two share a short
    /// option (ping's count is not --context's -c) or a name with a
    /// global one (not `host`, the SSH target).
    #[test]
    fn the_commands_are_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let c = Cli::try_parse_from(["sparewall", "ping", "192.0.2.1", "-n", "2", "--from", "lan"]);
        assert!(c.is_ok(), "{:?}", c.err());
    }

    fn a_hit(usec: i64) -> RuleHit {
        serde_json::from_value(serde_json::json!({
            "time": "", "usec": usec, "rule": "users->self:ssh", "packet": "tcp",
        }))
        .unwrap()
    }

    /// #654: a match older than what one call looks through is found.
    #[tokio::test]
    async fn hits_are_searched_past_the_first_page() {
        // Pages as a node gives them: no match, one, then two and more.
        let pages = [vec![], vec![9], vec![8, 7], vec![6]];
        let search = async |lines: Option<i64>, fails_at: usize| {
            let mut asked = vec![];
            let r = super::search_hits(lines, false, async |limit, before: Option<String>| {
                let n: usize = before.map_or(0, |b| b.parse().unwrap());
                asked.push(limit.unwrap());
                if n == fails_at {
                    return Err(super::Fail::other("no"));
                }
                Ok(super::HitsReply {
                    hits: pages[n].iter().map(|u| a_hit(*u)).collect(),
                    older: (n + 1 < pages.len()).then(|| (n + 1).to_string()),
                })
            })
            .await;
            r.map(|(h, e)| {
                let usecs: Vec<i64> = h.iter().map(|h| h.usec).collect();
                (usecs, e.is_some(), asked)
            })
        };
        let all = search(None, 99).await.unwrap();
        assert_eq!(all, (vec![9, 8, 7, 6], false, vec![100, 100, 99, 97]));
        // Only as many as asked for.
        let some = search(Some(3), 99).await.unwrap();
        assert_eq!(some, (vec![9, 8, 7], false, vec![3, 3, 2]));
        // A later page that fails is said; the first one's failure is all.
        assert_eq!(search(None, 2).await.unwrap().0, [9]);
        assert!(search(None, 2).await.unwrap().1);
        assert!(search(None, 0).await.is_err());
    }

    /// An older node ends a search with a start time at its first page
    /// (#653), and says there is nothing more.
    #[tokio::test]
    async fn an_older_nodes_search_that_stops_short_is_said() {
        for (older, since, said) in [
            (r#"{"pos":{"after":"s=1"}}"#, true, true),
            (r#"{"pos":{"after":"s=1"}}"#, false, false),
            (
                r#"{"pos":{"after":"s=1"},"since":1798758336000000}"#,
                true,
                false,
            ),
        ] {
            let (hits, stopped) = super::search_hits(None, since, async |_, before| {
                Ok(super::HitsReply {
                    hits: vec![],
                    older: before.is_none().then(|| older.to_string()),
                })
            })
            .await
            .unwrap();
            assert!(hits.is_empty());
            assert_eq!(stopped.is_some(), said, "{older} {since}");
        }
    }

    /// #655: an entry logged while the past was read comes once, whether
    /// or not the past has it.
    #[tokio::test]
    async fn following_neither_misses_nor_repeats() {
        let mut new = Some(futures_util::stream::iter(
            [None, Some(3), Some(4), Some(5), Some(5)].map(|u| Ok(u.map(a_hit))),
        ));
        let first = super::started(&mut new).await.unwrap();
        assert!(first.is_none());
        // Read after the follow started: 3 is in both, 4 isn't, and one of
        // two entries that look the same.
        let past = vec![a_hit(5), a_hit(3), a_hit(2)];
        let mut printed = vec![];
        super::follow_on(first, new.unwrap(), past, |h| printed.push(h.usec))
            .await
            .unwrap();
        assert_eq!(printed, [4, 5]);
    }

    /// The examples in docs/operations.md, as they are (#657).
    #[test]
    fn times_can_start_with_a_hyphen() {
        for args in [
            "logs -u kea -u unbound -p warning --since -1h",
            "hits -r users->self:ssh --since -1d",
            "logs --since -2h --until -1h -n 5",
            "hits --since -2h --until=-1h -f",
        ] {
            let c = Cli::try_parse_from(["sparewall"].into_iter().chain(args.split(' ')));
            let (since, until) = match c.map(|c| c.cmd) {
                Ok(
                    super::Cmd::Logs { since, until, .. } | super::Cmd::Hits { since, until, .. },
                ) => (since, until),
                Ok(_) => panic!("{args}: another command"),
                Err(e) => panic!("{args}: {e}"),
            };
            assert!(since.unwrap().starts_with('-'), "{args}");
            assert!(until.is_none_or(|u| u == "-1h"), "{args}");
        }
    }

    #[test]
    fn a_generation_says_what_became_of_it() {
        let line = |confirmed, reverted| {
            super::generation_line(&super::Generation {
                id: 7,
                hash: "abc".into(),
                base: Some(6),
                schema: 1,
                author: "admin".into(),
                applied: "2026-12-31T10:00:00Z".into(),
                confirmed,
                reverted,
                summary: vec![],
            })
        };
        assert!(line(true, Some(false)).contains(" confirmed "));
        assert!(line(false, Some(false)).contains(" pending "));
        assert!(line(false, Some(true)).contains(" reverted "));
        // An older node doesn't say.
        assert!(line(false, None).contains(" pending "));
    }

    /// #652: only an upgrade that is known to have worked exits 0.
    #[tokio::test]
    async fn an_upgrades_end_decides_the_exit_code() {
        let run = |items: Vec<Result<&str, &str>>| {
            super::follow_upgrade(futures_util::stream::iter(
                items
                    .into_iter()
                    .map(|i| match i {
                        Ok(step) => {
                            Ok(serde_json::json!({"type": "upgrade", "step": step, "detail": "x"}))
                        }
                        Err(e) => Err(e.to_string()),
                    })
                    .collect::<Vec<_>>(),
            ))
        };
        assert!(run(vec![Ok("stage"), Ok("reboot")]).await.is_ok());
        assert!(run(vec![Ok("done")]).await.is_ok());
        let e = run(vec![Ok("stage"), Ok("failed")]).await.unwrap_err();
        assert_eq!(e.code, 1);
        for items in [
            vec![Ok("stage")],
            vec![],
            vec![Ok("stage"), Err("broken pipe"), Ok("done")],
        ] {
            let e = run(items).await.unwrap_err();
            assert_eq!(e.code, 5);
            assert!(e.message.contains("isn't known"), "{}", e.message);
        }
    }

    #[test]
    fn durations_for_a_range() {
        assert_eq!(duration_secs("90"), Some(90));
        assert_eq!(duration_secs("30s"), Some(30));
        assert_eq!(duration_secs("6h"), Some(21_600));
        assert_eq!(duration_secs("7d"), Some(604_800));
        assert_eq!(duration_secs("0h"), None);
        assert_eq!(duration_secs("1y"), None);
        assert_eq!(duration_secs("h"), None);
        // Past ten years, or past what a u64 holds: refused, not wrapped.
        assert_eq!(duration_secs("520w"), Some(314_496_000));
        assert_eq!(duration_secs("600w"), None);
        assert_eq!(duration_secs("99999999999999999999d"), None);
        assert_eq!(duration_secs("9223372036854775808"), None);
    }

    #[test]
    fn query_results_as_text() {
        let v = QueryReply {
            result_type: "vector".into(),
            result: serde_json::json!([{"metric": {"device": "wan0"}, "value": [1700000000.0, "42"]}]),
            warnings: vec![],
        };
        assert_eq!(
            query_table(&v),
            "{device=\"wan0\"}  2023-11-14 22:13:20  42\n"
        );
        let m = QueryReply {
            result_type: "matrix".into(),
            result: serde_json::json!([{"metric": {}, "values": [[1700000000.0, "1"], [1700000060.0, "2"]]}]),
            warnings: vec!["a warning".into()],
        };
        assert_eq!(
            query_table(&m),
            "{}\n  2023-11-14 22:13:20  1\n  2023-11-14 22:14:20  2\nwarning: a warning\n"
        );
        let e = QueryReply {
            result_type: "vector".into(),
            result: serde_json::json!([]),
            warnings: vec![],
        };
        assert_eq!(query_table(&e), "(no data)\n");
    }

    #[test]
    fn a_hit_reads_as_its_time_rule_and_packet() {
        let h = RuleHit {
            time: "2026-11-15T17:04:49.123456Z".into(),
            usec: 0,
            rule: "wan->lan:https".into(),
            packet: "tcp 192.0.2.7:51234 -> 10.0.0.2:443 in=wan0 out=lan0".into(),
            proto: Some("tcp".into()),
            src: None,
            dst: None,
            sport: None,
            dport: None,
            in_iface: None,
            out_iface: None,
        };
        assert_eq!(
            hit_line(&h),
            "2026-11-15 17:04:49 wan->lan:https tcp 192.0.2.7:51234 -> 10.0.0.2:443 in=wan0 out=lan0"
        );
    }

    #[test]
    fn neighbours_and_routes_as_columns() {
        let n = Neighbour {
            address: "192.168.1.10".into(),
            family: "4".into(),
            iface: "lan0".into(),
            network: Some("lan".into()),
            mac: Some("52:54:00:00:00:10".into()),
            state: vec!["REACHABLE".into()],
            router: false,
        };
        assert_eq!(
            neighbour_table(&[n]),
            "NETWORK  INTERFACE  ADDRESS       MAC                STATE\n\
             lan      lan0       192.168.1.10  52:54:00:00:00:10  REACHABLE\n"
        );
        let r = Route {
            destination: "default".into(),
            family: "4".into(),
            table: "main".into(),
            kind: "unicast".into(),
            gateway: Some("203.0.113.1".into()),
            iface: Some("wan0".into()),
            network: Some("wan".into()),
            source: None,
            protocol: Some("dhcp".into()),
            metric: Some(1024),
            expires: None,
            flags: vec![],
        };
        let t = route_table(&[r]);
        assert!(
            t.lines()
                .nth(1)
                .unwrap()
                .starts_with("main   default      203.0.113.1  wan"),
            "{t}"
        );
    }

    #[test]
    fn a_log_entry_reads_like_journalctl() {
        let e = LogEntry {
            time: "2026-11-15T17:04:49.123456Z".into(),
            usec: 0,
            unit: "sparewalld.service".into(),
            priority: 4,
            identifier: Some("sparewalld".into()),
            message: "upgrade".into(),
            fields: [("F_STEP".to_string(), "staged".to_string())].into(),
        };
        assert_eq!(
            entry_line(&e),
            "2026-11-15 17:04:49 sparewalld.service warning: upgrade F_STEP=staged"
        );
    }

    #[test]
    fn background_check_line() {
        use serde_json::json;
        assert_eq!(
            super::background_check(&json!({"enabled": true, "checked": "2026-11-02T04:00:00Z"})),
            Some("background: checked 2026-11-02T04:00:00Z".into())
        );
        assert_eq!(
            super::background_check(&json!({"enabled": true, "checked": "t2", "succeeded": "t1",
                "error": "no route to host"})),
            Some("background: checked t2, failed: no route to host (last success t1)".into())
        );
        assert_eq!(
            super::background_check(&json!({"enabled": false})),
            Some("background: off (updates.check)".into())
        );
        // Not run yet.
        assert_eq!(super::background_check(&json!({"enabled": true})), None);
    }

    #[test]
    fn node_only_commands_are_refused_off_linux() {
        let cmd = |args: &[&str]| {
            Cli::try_parse_from([&["sparewall"], args].concat())
                .unwrap()
                .cmd
        };
        let init = cmd(&["init", "--node", "fw1", "--mgmt-nic", "52:54:00:12:34:56"]);
        assert_eq!(node_only(&init, false, false), Some("init"));
        assert_eq!(node_only(&init, true, false), None);
        assert_eq!(node_only(&cmd(&["bridge"]), false, false), Some("bridge"));
        assert_eq!(node_only(&cmd(&["status"]), false, false), None);
        let check = cmd(&["backup", "--check-password"]);
        assert_eq!(
            node_only(&check, false, false),
            Some("backup --check-password")
        );
        let copied = cmd(&["backup", "--check-password", "-f", "b.tar.gz"]);
        assert_eq!(node_only(&copied, false, false), None);
        // Through a context they would read this machine's files, on
        // Linux too.
        let restore = cmd(&["restore", "-f", "b.tar.gz"]);
        assert_eq!(node_only(&restore, true, true), Some("restore"));
        // Except the password check, which the node answers (#142), from
        // any workstation.
        assert_eq!(node_only(&check, true, true), None);
        assert_eq!(node_only(&check, false, true), None);
        assert!(!super::local(&check, true).unwrap());
        assert_eq!(node_only(&copied, true, true), None);
        assert_eq!(node_only(&cmd(&["status"]), true, true), None);
        assert!(Cli::try_parse_from(["sparewall", "backup", "-f", "b.tar.gz"]).is_err());
    }

    #[test]
    fn fingerprint_is_what_sha256sum_prints() {
        // printf %s hunter2 | sha256sum
        assert_eq!(fingerprint("hunter2"), "f52fbd32");
    }

    #[test]
    fn paste_slips_are_noticed() {
        assert_eq!(paste_slip("hunter2"), None);
        assert_eq!(paste_slip("KEY=a\nOTHER=b"), None);
        assert_eq!(paste_slip("hunter2\r"), Some("contains a carriage return"));
        assert_eq!(
            paste_slip("hunter2 "),
            Some("begins or ends with whitespace")
        );
        assert_eq!(
            paste_slip("\thunter2"),
            Some("begins or ends with whitespace")
        );
    }

    #[test]
    fn password_hash_is_what_crypt_makes() {
        // `$6$rounds=5000$<16-character salt>$<digest>`: crypt(3) cuts
        // salts at 16, so a longer one would never match at login.
        let h = hash_password("correct horse").unwrap();
        let f: Vec<&str> = h.split('$').collect();
        assert_eq!(f[..3], ["", "6", "rounds=5000"], "{h}");
        assert_eq!(f[3].len(), 16, "{h}");
        assert!(sparewall_config::identity::password_hash_ok(&h), "{h}");
        use sha_crypt::password_hash::PasswordVerifier;
        assert!(
            sha_crypt::ShaCrypt::default()
                .verify_password(b"correct horse", h.as_str())
                .is_ok()
        );
        assert_ne!(h, hash_password("correct horse").unwrap(), "salted");
        // Bytes, not characters: what a login takes, and no more.
        let max = sparewall_core::users::MAX_PASSWORD;
        assert!(hash_password(&"é".repeat(max / 2)).is_ok());
        assert!(hash_password(&format!("{}a", "é".repeat(max / 2))).is_err());
    }

    #[test]
    fn ddns_status_lines() {
        let st = serde_json::json!({
            "names": ["vpn.example.org"], "provider": "cloudflare",
            "address": "203.0.113.7", "ipv6": "2001:db8::1", "updated": 1000, "active": true,
        });
        assert_eq!(
            ddns_line(&st, 1300),
            "cloudflare vpn.example.org -> 203.0.113.7 2001:db8::1, sent 5m ago"
        );
        let st = serde_json::json!({
            "names": ["a.ddns.example", "b.ddns.example"], "provider": "dyndns2",
            "address": "203.0.113.7", "active": true, "error": "a.ddns.example: badauth",
        });
        assert_eq!(
            ddns_line(&st, 0),
            "dyndns2 a.ddns.example,b.ddns.example -> 203.0.113.7, not sent yet: a.ddns.example: badauth"
        );
        let st =
            serde_json::json!({"names": ["x.duckdns.org"], "provider": "duckdns", "active": false});
        assert_eq!(
            ddns_line(&st, 0),
            "duckdns x.duckdns.org (the master updates it)"
        );
    }

    #[test]
    fn schedule_status_line() {
        let st = serde_json::json!({"on": true, "until": "2026-12-08T07:00:00-06:00",
            "rules": ["kids->wan:bedtime", "kids->wan:homework"]});
        assert_eq!(
            schedule_line(&st),
            "on until Tue 07:00: kids->wan:bedtime, kids->wan:homework"
        );
        let st = serde_json::json!({"on": false, "until": null, "rules": ["a->b:c"]});
        assert_eq!(schedule_line(&st), "off until further notice: a->b:c");
    }

    #[test]
    fn ipv6_status_lines() {
        let wan = serde_json::json!({"iface": "wan0", "mode": "dhcpv6",
            "addresses": [{"address": "2001:db8:ffff::100/128"}],
            "delegated": [{"address": "2001:db8:100::/56",
                "preferred_seconds": 1800, "valid_seconds": 5430}],
            "default_gateway": "fe80::1"});
        assert_eq!(
            super::ipv6_line(&wan),
            "wan0 dhcpv6; 2001:db8:ffff::100/128; delegated 2001:db8:100::/56 \
             (preferred 30m, valid 1h30m); default via fe80::1"
        );
        let lan = serde_json::json!({"iface": "lan0", "mode": "delegated",
            "prefixes": ["2001:db8:100:1::/64"]});
        assert_eq!(
            super::ipv6_line(&lan),
            "lan0 delegated; advertises 2001:db8:100:1::/64"
        );
        let bare = serde_json::json!({"iface": "wan0", "mode": "ra"});
        assert_eq!(super::ipv6_line(&bare), "wan0 ra; no default route");
        assert_eq!(super::duration_short(7200), "2h");
        assert_eq!(super::duration_short(59), "59s");
    }
}

#[cfg(test)]
mod cap_tests {
    use super::*;

    #[test]
    fn devices_show_their_caps_and_rates() {
        let d = |name: &str, caps: [Option<i64>; 4]| DeviceState {
            name: name.into(),
            macs: vec![],
            fixed: vec![],
            learned: vec![],
            full: false,
            error: None,
            cap_down: caps[0],
            cap_up: caps[1],
            rate_down: caps[2],
            rate_up: caps[3],
        };
        assert!(!device_table(&[d("nas", [None; 4])]).contains("CAP"));
        let t = device_table(&[
            d(
                "tv",
                [Some(20_000_000), Some(5_000_000), Some(1_234_000), None],
            ),
            d("nas", [None; 4]),
        ]);
        assert!(t.contains("down 1.2M/20M up -/5M"), "{t}");
        assert_eq!(bits(800_000), "800k");
        assert_eq!(bits(1_000_000_000), "1G");
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    #[test]
    fn generated_keys_are_wireguard_keys() {
        use base64::Engine;
        let (a, b) = (wireguard_key().unwrap(), wireguard_key().unwrap());
        assert_eq!(a.len(), 44, "{a}");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&a)
                .unwrap()
                .len(),
            32
        );
        assert_ne!(a, b);
    }
}
