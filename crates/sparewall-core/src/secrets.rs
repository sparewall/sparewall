//! The secret store (design: "Secret storage").
//!
//! Each secret is encrypted at rest for this node with `systemd-creds`
//! (bound to the TPM2 where present) in `<state>/secrets/<name>.cred`,
//! with metadata beside it. Secrets are write-only through the API; the
//! coordinator decrypts them only to hand them to a daemon in tmpfs or to
//! send cluster secrets to the peer, which re-encrypts them with its own
//! key.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sparewall_config::Document;

use crate::Error;
use crate::coordinator::Coordinator;
use crate::store::write_atomic;
use crate::system::System;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretClass {
    /// Never leaves this node.
    Node,
    /// Shared by both nodes of a pair, synced through the tunnel.
    Cluster,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretInfo {
    pub name: String,
    pub class: SecretClass,
    pub version: u64,
    pub updated: String,
}

/// A cluster secret in transit to the peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSecret {
    pub info: SecretInfo,
    pub value: Vec<u8>,
    /// A tombstone (#442): the secret was deleted at `info.version`, and
    /// the peer deletes its older copy rather than sending it back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removed: bool,
}

pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// The cluster secret holding the `admin` account's password hash (or
/// [`sparewall_config::identity::LOCKED_PASSWORD`]). Locking stores a new
/// version rather than deleting it, so the peer follows.
pub const ADMIN_PASSWORD: &str = "admin-password";

/// The secret holding a remote-access instance's server private key.
pub fn vpn_secret(instance: &str) -> String {
    format!("vpn-{instance}")
}

/// The remote-access peers with a preshared key: `(instance, peer,
/// secret name)`.
pub fn vpn_psk_refs(doc: &Document) -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for (name, vpn) in &doc.vpn {
        for (peer, p) in &vpn.peers {
            if let Some(r) = &p.preshared_key {
                let secret = r.strip_prefix("secret:").unwrap_or(r);
                v.push((name.clone(), peer.clone(), secret.to_string()));
            }
        }
    }
    v
}

/// The secrets the VPN clients reference (#149): `(client, file in
/// KEY_DIR, what it is, secret name)`.
pub fn vpn_client_refs(doc: &Document) -> Vec<(String, String, &'static str, String)> {
    let name = |r: &str| r.strip_prefix("secret:").unwrap_or(r).to_string();
    let mut v = Vec::new();
    for (client, c) in &doc.vpn_clients {
        v.push((
            client.clone(),
            sparewall_render::vpn_client_key_file(client),
            "private key",
            name(&c.private_key),
        ));
        if let Some(r) = &c.peer.preshared_key {
            v.push((
                client.clone(),
                sparewall_render::vpn_client_psk_file(client),
                "preshared key",
                name(r),
            ));
        }
    }
    v
}

/// The secret `logging.remote.certificate` names, if the syslog provider
/// forwards with one.
pub fn log_certificate_ref(doc: &Document) -> Option<String> {
    let r = doc.logging.as_ref()?.remote.as_ref()?;
    if sparewall_config::providers::chosen(doc, sparewall_config::providers::Role::LogForwarding)
        != Some("syslog")
    {
        return None;
    }
    let c = r.certificate.as_deref()?;
    Some(c.strip_prefix("secret:").unwrap_or(c).to_string())
}

/// A PEM bundle split into its certificates (in order) and its private
/// key: `(certificates, key)`, or `None` without exactly one key and at
/// least one certificate.
pub fn split_pem(v: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(v).ok()?;
    let (mut certs, mut keys) = (String::new(), Vec::new());
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        let label = &after[..after.find("-----")?];
        let end_marker = format!("-----END {label}-----");
        let end = rest[start..].find(&end_marker)? + start + end_marker.len();
        let block = format!("{}\n", &rest[start..end]);
        if label == "CERTIFICATE" {
            certs.push_str(&block);
        } else if label.ends_with("PRIVATE KEY") {
            keys.push(block);
        }
        rest = &rest[end..];
    }
    (keys.len() == 1 && !certs.is_empty()).then(|| (certs, keys.remove(0)))
}

/// Write an encrypted secret and its metadata into a state directory.
pub fn store_encrypted(state_dir: &Path, info: &SecretInfo, blob: &[u8]) -> Result<(), Error> {
    let dir = state_dir.join("secrets");
    fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let p = dir.join(format!("{}.cred", info.name));
    write_atomic(&p, blob).map_err(|e| Error::io(&p, e))?;
    let m = dir.join(format!("{}.json", info.name));
    write_atomic(&m, &serde_json::to_vec_pretty(info).expect("json")).map_err(|e| Error::io(&m, e))
}

impl<S: System> Coordinator<S> {
    fn secrets_dir(&self) -> PathBuf {
        self.store().root().join("secrets")
    }

    pub fn secret_list(&self) -> Result<Vec<SecretInfo>, Error> {
        let dir = self.secrets_dir();
        let Ok(rd) = fs::read_dir(&dir) else {
            return Ok(vec![]);
        };
        let mut out: Vec<SecretInfo> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn secret_info(&self, name: &str) -> Result<Option<SecretInfo>, Error> {
        let p = self.secrets_dir().join(format!("{name}.json"));
        match fs::read(&p) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| Error::Internal(format!("{}: {e}", p.display()))),
            Err(_) => Ok(None),
        }
    }

    /// Store a secret (a new version if it exists, or over its tombstone:
    /// a secret set again after a delete continues from its version, so it
    /// wins over the peer's older copy, #442).
    pub fn secret_set(
        &mut self,
        name: &str,
        value: &[u8],
        class: SecretClass,
    ) -> Result<SecretInfo, Error> {
        let had = self.secret_info(name)?.map_or(0, |i| i.version);
        let gone = self.secret_tombstone(name)?.map_or(0, |i| i.version);
        let info = self.secret_put(
            SecretInfo {
                name: name.to_string(),
                class,
                version: had.max(gone) + 1,
                updated: jiff::Timestamp::now().to_string(),
            },
            value,
        )?;
        self.drop_tombstone(name);
        Ok(info)
    }

    fn tombstones_dir(&self) -> PathBuf {
        self.secrets_dir().join("removed")
    }

    /// A deleted cluster secret's tombstone, if there is one (#442).
    pub fn secret_tombstone(&self, name: &str) -> Result<Option<SecretInfo>, Error> {
        let p = self.tombstones_dir().join(format!("{name}.json"));
        match fs::read(&p) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| Error::Internal(format!("{}: {e}", p.display()))),
            Err(_) => Ok(None),
        }
    }

    fn secret_tombstones(&self) -> Vec<SecretInfo> {
        let Ok(rd) = fs::read_dir(self.tombstones_dir()) else {
            return vec![];
        };
        let mut out: Vec<SecretInfo> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    fn put_tombstone(&self, info: &SecretInfo) -> Result<(), Error> {
        let dir = self.tombstones_dir();
        fs::create_dir_all(&dir).map_err(|e| Error::Internal(format!("{}: {e}", dir.display())))?;
        crate::store::write_atomic(
            &dir.join(format!("{}.json", info.name)),
            &serde_json::to_vec_pretty(info).expect("json"),
        )
        .map_err(|e| Error::Internal(e.to_string()))
    }

    fn drop_tombstone(&self, name: &str) {
        let _ = fs::remove_file(self.tombstones_dir().join(format!("{name}.json")));
    }

    /// Delete a secret as `sparewall secret delete` does: a cluster secret
    /// leaves a tombstone at the next version, which reaches the peer, so
    /// the peer's copy doesn't come back (#442). Returns whether it existed.
    pub fn secret_remove(&mut self, name: &str) -> Result<bool, Error> {
        let Some(info) = self.secret_info(name)? else {
            return Ok(false);
        };
        if info.class == SecretClass::Cluster {
            self.put_tombstone(&SecretInfo {
                version: info.version + 1,
                updated: jiff::Timestamp::now().to_string(),
                ..info
            })?;
        }
        self.secret_delete(name)
    }

    /// The cluster secrets' names and versions, tombstones included, to
    /// tell when they need sending again.
    pub fn cluster_versions(&self) -> Result<Vec<(String, u64, bool)>, Error> {
        let mut v: Vec<(String, u64, bool)> = self
            .secret_list()?
            .into_iter()
            .filter(|i| i.class == SecretClass::Cluster)
            .map(|i| (i.name, i.version, false))
            .chain(
                self.secret_tombstones()
                    .into_iter()
                    .map(|i| (i.name, i.version, true)),
            )
            .collect();
        v.sort();
        Ok(v)
    }

    fn secret_put(&mut self, info: SecretInfo, value: &[u8]) -> Result<SecretInfo, Error> {
        if !name_ok(&info.name) {
            return Err(Error::invalid(format!(
                "secret names: letters, digits, '-', '_' and '.', at most 64: {:?}",
                info.name
            )));
        }
        let blob = self.system().encrypt(&info.name, value)?;
        store_encrypted(self.store().root(), &info, &blob)?;
        tracing::info!(name = %info.name, version = info.version, "stored secret");
        Ok(info)
    }

    /// Decrypt a secret (never exposed through the API).
    pub fn secret_get(&mut self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let p = self.secrets_dir().join(format!("{name}.cred"));
        match fs::read(&p) {
            Ok(blob) => self.system().decrypt(name, &blob).map(Some),
            Err(_) => Ok(None),
        }
    }

    pub fn secret_delete(&mut self, name: &str) -> Result<bool, Error> {
        let dir = self.secrets_dir();
        let existed = dir.join(format!("{name}.json")).exists();
        let _ = fs::remove_file(dir.join(format!("{name}.cred")));
        let _ = fs::remove_file(dir.join(format!("{name}.json")));
        Ok(existed)
    }

    /// Cluster secrets, decrypted, to send to the peer.
    pub fn cluster_secrets(&mut self) -> Result<Vec<SharedSecret>, Error> {
        let mut out = Vec::new();
        for info in self.secret_list()? {
            if info.class == SecretClass::Cluster
                && let Some(value) = self.secret_get(&info.name)?
            {
                out.push(SharedSecret {
                    info,
                    value,
                    removed: false,
                });
            }
        }
        Ok(out)
    }

    /// Tombstones of deleted cluster secrets, to send to a peer that reads
    /// them (protocol 4, #442).
    pub fn cluster_tombstones(&self) -> Vec<SharedSecret> {
        self.secret_tombstones()
            .into_iter()
            .map(|info| SharedSecret {
                info,
                value: vec![],
                removed: true,
            })
            .collect()
    }

    /// Store cluster secrets from the peer, keeping newer local versions.
    /// When both nodes made the same version independently (each applied
    /// the pairing document), both keep the one created first. Returns the
    /// names that changed.
    pub fn receive_secrets(&mut self, secrets: Vec<SharedSecret>) -> Result<Vec<String>, Error> {
        let mut changed = Vec::new();
        for s in secrets {
            if s.info.class != SecretClass::Cluster {
                continue;
            }
            // One that can't be stored doesn't stop the rest (#442).
            let name = s.info.name.clone();
            match self.receive_secret(s) {
                Ok(true) => changed.push(name),
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(secret = name, error = %e, "cannot store the peer's secret")
                }
            }
        }
        Ok(changed)
    }

    /// One secret from the peer; whether it changed anything here.
    fn receive_secret(&mut self, s: SharedSecret) -> Result<bool, Error> {
        if !name_ok(&s.info.name) {
            return Err(Error::invalid("not a secret's name"));
        }
        let have = self.secret_info(&s.info.name)?;
        let gone = self.secret_tombstone(&s.info.name)?;
        if s.removed {
            // The peer deleted it: delete an older copy here, and keep the
            // newest tombstone either way.
            if gone.as_ref().is_some_and(|g| g.version >= s.info.version) {
                return Ok(false);
            }
            if have.as_ref().is_some_and(|h| h.version >= s.info.version) {
                // Set again here since: this node's value wins.
                return Ok(false);
            }
            self.put_tombstone(&s.info)?;
            return self.secret_delete(&s.info.name);
        }
        // Deleted here at or after this version: it doesn't come back.
        if gone.as_ref().is_some_and(|g| g.version >= s.info.version) {
            return Ok(false);
        }
        {
            // A token's record and an ordinary secret by the same
            // `token.<name>` (#398) never replace each other, whatever
            // their versions: each node keeps its own, and the token's
            // reconciliation leaves the ordinary one alone.
            if s.info.name.starts_with(crate::tokens::TOKEN_PREFIX)
                && let Some(mine) = self.secret_get(&s.info.name)?
                && crate::tokens::is_token_record(&mine) != crate::tokens::is_token_record(&s.value)
            {
                tracing::warn!(
                    secret = s.info.name,
                    "the peer's secret and this node's by that name differ in kind (an API token's record and an ordinary secret): kept this node's"
                );
                return Ok(false);
            }
            let take = match have {
                None => true,
                Some(have) if have.version < s.info.version => true,
                Some(have) if have.version == s.info.version && s.info.updated < have.updated => {
                    self.secret_get(&s.info.name)?.as_deref() != Some(s.value.as_slice())
                }
                _ => false,
            };
            if take {
                let name = s.info.name.clone();
                self.secret_put(s.info, &s.value)?;
                self.drop_tombstone(&name);
            }
            Ok(take)
        }
    }

    /// Store the identity's seeded password hash as the admin password,
    /// at version 1, unless one exists: a later `sparewall passwd` is a
    /// higher version, so a seed never undoes it.
    pub fn seed_admin_password(&mut self) -> Result<(), Error> {
        let Some(hash) = self.identity().password_hash.clone() else {
            return Ok(());
        };
        if self.secret_info(ADMIN_PASSWORD)?.is_some() {
            return Ok(());
        }
        self.secret_set(ADMIN_PASSWORD, hash.as_bytes(), SecretClass::Cluster)?;
        tracing::info!("stored the seeded admin password");
        Ok(())
    }

    /// Set the admin account's password from the secret, if there is one.
    /// Without one the account stays as installed: SSH keys only.
    pub fn apply_admin_password(&mut self) -> Result<(), Error> {
        let Some(v) = self.secret_get(ADMIN_PASSWORD)? else {
            return Ok(());
        };
        let hash = String::from_utf8(v).unwrap_or_default();
        if !sparewall_config::identity::password_hash_ok(&hash) {
            return Err(Error::invalid(format!(
                "the {ADMIN_PASSWORD} secret is not a password hash"
            )));
        }
        self.system().set_admin_password(&hash)?;
        tracing::info!(
            locked = hash == sparewall_config::identity::LOCKED_PASSWORD,
            "set the admin password"
        );
        Ok(())
    }

    /// Generate the server key of every remote-access instance that lacks
    /// one. Only the node accepting a change does this; a pushed
    /// generation never generates keys, so both nodes share one.
    pub fn ensure_vpn_keys(&mut self, doc: &Document) -> Result<(), Error> {
        for name in doc.vpn.keys() {
            let secret = vpn_secret(name);
            if self.secret_info(&secret)?.is_none() {
                let (private, public) = self.system().wg_keypair()?;
                self.secret_set(&secret, private.as_bytes(), SecretClass::Cluster)?;
                tracing::info!(instance = %name, public, "generated the remote-access server key");
            }
        }
        Ok(())
    }

    /// After a remote-access key changed: install it and recreate the
    /// WireGuard interface, since networkd reads keys only at creation.
    pub fn refresh_runtime_secrets(&mut self, changed: &[String]) -> Result<(), Error> {
        let Some(doc) = self.active_document()? else {
            return Ok(());
        };
        self.install_runtime_secrets(&doc)?;
        // rsyslog reads its client certificate only when it starts.
        if log_certificate_ref(&doc).is_some_and(|n| changed.contains(&n)) {
            let meta = self.rendered_for(self.active()?)?.meta;
            self.system()
                .services_apply(&meta, &[sparewall_render::Subsystem::Logging])?;
        }
        // A client's keys too (#149).
        for (client, _, _, secret) in vpn_client_refs(&doc) {
            if changed.contains(&secret) {
                self.system().netdev_recreate(&client)?;
            }
        }
        let psks = vpn_psk_refs(&doc);
        for name in doc.vpn.keys() {
            let psk_changed = psks
                .iter()
                .any(|(i, _, secret)| i == name && changed.contains(secret));
            if changed.contains(&vpn_secret(name)) || psk_changed {
                self.system().netdev_recreate(name)?;
            }
        }
        Ok(())
    }

    /// Preshared keys the document references but the store lacks:
    /// `(instance, peer, secret name)`. Those peers cannot connect.
    pub fn missing_vpn_psks(
        &mut self,
        doc: &Document,
    ) -> Result<Vec<(String, String, String)>, Error> {
        let mut v = Vec::new();
        for r in vpn_psk_refs(doc) {
            if self.secret_info(&r.2)?.is_none() {
                v.push(r);
            }
        }
        Ok(v)
    }

    /// What the VPN clients reference but the store lacks, in words: those
    /// tunnels cannot come up.
    pub fn missing_vpn_client_secrets(&mut self, doc: &Document) -> Result<Vec<String>, Error> {
        let mut v = Vec::new();
        for (client, _, what, secret) in vpn_client_refs(doc) {
            if self.secret_info(&secret)?.is_none() {
                v.push(format!(
                    "vpn_clients.{client}: its {what}, secret {secret:?}, is not set, so the tunnel \
                     cannot come up (sparewall secret set {secret})"
                ));
            }
        }
        Ok(v)
    }

    /// Hand the remote-access server keys to networkd, and rsyslog its
    /// client certificate (in tmpfs).
    pub fn install_runtime_secrets(&mut self, doc: &Document) -> Result<(), Error> {
        self.install_log_certificate(doc)?;
        for name in doc.vpn.keys() {
            match self.secret_get(&vpn_secret(name))? {
                Some(key) => self.system().install_key(
                    &sparewall_render::vpn_key_file(name),
                    &key,
                    "systemd-network",
                )?,
                None => {
                    tracing::warn!(instance = %name, "no server key yet for the remote-access VPN")
                }
            }
        }
        for (client, file, what, secret) in vpn_client_refs(doc) {
            match self.secret_get(&secret)? {
                Some(key) => self.system().install_key(&file, &key, "systemd-network")?,
                None => {
                    tracing::warn!(client, what, secret, "a VPN client's key is not set")
                }
            }
        }
        for (name, peer, secret) in vpn_psk_refs(doc) {
            match self.secret_get(&secret)? {
                Some(key) => self.system().install_key(
                    &sparewall_render::vpn_psk_file(&name, &peer),
                    &key,
                    "systemd-network",
                )?,
                None => {
                    tracing::warn!(instance = %name, peer, secret, "no preshared key yet for the remote-access peer")
                }
            }
        }
        Ok(())
    }

    /// rsyslog's client certificate and key, split from the secret
    /// `logging.remote.certificate` names, or removed when it names none.
    /// A secret not set yet, or without both a key and a certificate, is
    /// left out with a warning (health says so too): rsyslog cannot
    /// connect until it is set.
    fn install_log_certificate(&mut self, doc: &Document) -> Result<(), Error> {
        use sparewall_render::logging::{SYSLOG_CLIENT_CERT, SYSLOG_CLIENT_KEY};
        let pair = match log_certificate_ref(doc) {
            None => None,
            Some(name) => match self.secret_get(&name)? {
                None => {
                    tracing::warn!(secret = name, "the syslog client certificate is not set");
                    None
                }
                Some(v) => match split_pem(&v) {
                    Some(p) => Some(p),
                    None => {
                        tracing::warn!(
                            secret = name,
                            "the syslog client certificate needs a private key and a certificate, PEM"
                        );
                        None
                    }
                },
            },
        };
        let (cert, key) = match &pair {
            Some((c, k)) => (Some(c.as_bytes()), Some(k.as_bytes())),
            None => (None, None),
        };
        self.system().install_secret_file(SYSLOG_CLIENT_KEY, key)?;
        self.system().install_secret_file(SYSLOG_CLIENT_CERT, cert)
    }

    /// Why the syslog client certificate is not usable, if it is not: for
    /// apply's warnings and health.
    pub fn log_certificate_problem(&mut self, doc: &Document) -> Result<Option<String>, Error> {
        let Some(name) = log_certificate_ref(doc) else {
            return Ok(None);
        };
        Ok(match self.secret_get(&name)? {
            None => Some(format!(
                "logging.remote.certificate: secret {name:?} is not set; rsyslog cannot \
                 connect to the collector until it is (sparewall secret set {name})"
            )),
            Some(v) if split_pem(&v).is_none() => Some(format!(
                "logging.remote.certificate: secret {name:?} needs a private key and a \
                 certificate, PEM"
            )),
            Some(_) => None,
        })
    }

    /// The server public key of a remote-access instance.
    pub fn vpn_public_key(&mut self, instance: &str) -> Result<Option<String>, Error> {
        match self.secret_get(&vpn_secret(instance))? {
            Some(k) => {
                let private = String::from_utf8_lossy(&k).to_string();
                self.system().wg_public(&private).map(Some)
            }
            None => Ok(None),
        }
    }

    /// A WireGuard client configuration for one peer. The client keeps its
    /// own private key; the config has a placeholder for it.
    pub fn vpn_client_config(
        &mut self,
        instance: Option<&str>,
        peer: &str,
        port: Option<u16>,
    ) -> Result<String, Error> {
        let doc = self
            .active_document()?
            .ok_or_else(|| Error::invalid("no configuration applied"))?;
        let (name, vpn) = match instance {
            Some(i) => doc
                .vpn
                .get_key_value(i)
                .ok_or_else(|| Error::invalid(format!("no VPN instance {i:?}")))?,
            None => doc
                .vpn
                .iter()
                .find(|(_, v)| v.peers.contains_key(peer))
                .ok_or_else(|| Error::invalid(format!("no VPN instance has a peer {peer:?}")))?,
        };
        let p = vpn
            .peers
            .get(peer)
            .ok_or_else(|| Error::invalid(format!("vpn.{name}.peers has no {peer:?}")))?;
        let server = self
            .vpn_public_key(name)?
            .ok_or_else(|| Error::invalid(format!("vpn {name} has no server key yet")))?;
        // The listen port, or one of the extra ports it is also reached on.
        let port = match port {
            None => vpn.listen_port,
            Some(p) if p == vpn.listen_port || vpn.extra_ports.contains(&p) => p,
            Some(p) => {
                return Err(Error::invalid(format!(
                    "vpn {name} is not reached on port {p}: its listen_port is {}, extra_ports {:?}",
                    vpn.listen_port, vpn.extra_ports
                )));
            }
        };
        let psk = match &p.preshared_key {
            Some(r) => {
                let secret = r.strip_prefix("secret:").unwrap_or(r);
                let k = self.secret_get(secret)?.ok_or_else(|| {
                    Error::invalid(format!(
                        "vpn.{name}.peers.{peer}: its preshared key {secret:?} is not set"
                    ))
                })?;
                format!("PresharedKey = {}\n", String::from_utf8_lossy(&k).trim())
            }
            None => String::new(),
        };
        if p.endpoint.is_some() {
            return Ok(site_config(&doc, name, vpn, peer, p, &server, &psk, port));
        }
        let allowed = if vpn.client_allowed_ips.is_empty() {
            "0.0.0.0/0".to_string()
        } else {
            vpn.client_allowed_ips.join(", ")
        };
        let mut s = format!(
            "# Sparewall remote access: {name}, peer {peer}\n[Interface]\n\
             PrivateKey = <this client's private key: wg genkey>\nAddress = {}\n",
            p.addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
        if !vpn.dns.is_empty() {
            s.push_str(&format!(
                "DNS = {}\n",
                vpn.dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        s.push_str(&format!(
            "\n[Peer]\nPublicKey = {server}\n{psk}Endpoint = {}:{}\nAllowedIPs = {allowed}\n\
             # Keeps NAT mappings open while idle; it does not shorten the outage\n# after a failover (see the operations guide).\nPersistentKeepalive = 25\n",
            vpn.endpoint, port
        ));
        Ok(s)
    }
}

/// The other end of a site-to-site tunnel (#148), for wg-quick: the
/// site's tunnel address, the port its endpoint names, and this side's
/// tunnel and networks as AllowedIPs, which wg-quick routes.
#[allow(clippy::too_many_arguments)]
fn site_config(
    doc: &sparewall_config::Document,
    name: &str,
    vpn: &sparewall_config::model::Vpn,
    peer: &str,
    p: &sparewall_config::model::VpnPeer,
    server: &str,
    psk: &str,
    port: u16,
) -> String {
    let inside: Vec<String> = p
        .addresses
        .iter()
        .filter(|a| {
            vpn.addresses
                .iter()
                .any(|t| t.0.trunc().contains(&a.0.addr()))
        })
        .map(ToString::to_string)
        .collect();
    let mut allowed: Vec<String> = vpn
        .addresses
        .iter()
        .map(|a| a.0.trunc().to_string())
        .collect();
    if vpn.client_allowed_ips.is_empty() {
        // This side's networks but the WAN and the pair's sync network:
        // what the site may reach of them is the policy's to say.
        for (n, net) in &doc.networks {
            if matches!(
                net.role,
                sparewall_config::model::NetworkRole::Wan
                    | sparewall_config::model::NetworkRole::Sync
            ) {
                continue;
            }
            if let Some(s) = doc
                .cluster
                .nodes
                .first()
                .and_then(|node| doc.subnet(n, node))
            {
                allowed.push(s.to_string());
            }
        }
    } else {
        allowed.extend(vpn.client_allowed_ips.iter().cloned());
    }
    allowed.dedup();
    let listen = p
        .endpoint
        .as_deref()
        .and_then(|e| e.rsplit_once(':'))
        .map(|(_, port)| format!("ListenPort = {port}\n"))
        .unwrap_or_default();
    let keepalive = p.keepalive.unwrap_or(25);
    format!(
        "# Sparewall site-to-site: {name}, peer {peer}\n[Interface]\n\
         PrivateKey = <this site's private key: wg genkey>\nAddress = {}\n{listen}\n\
         [Peer]\nPublicKey = {server}\n{psk}Endpoint = {}:{port}\n\
         # wg-quick routes these through the tunnel: the other side's tunnel\n\
         # and networks.\nAllowedIPs = {}\nPersistentKeepalive = {keepalive}\n",
        inside.join(", "),
        vpn.endpoint,
        allowed.join(", ")
    )
}
