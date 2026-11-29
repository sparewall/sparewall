//! API tokens (design: "Authentication" and "Roles").
//!
//! Tokens are random opaque strings, not JWTs, so revocation is immediate.
//! A token is shown once; the coordinator keeps only its SHA-256 with its
//! name, role, expiry and last use.
//!
//! In a pair, API tokens follow the pair (#398): each is also a cluster
//! secret, `token.<name>`, holding its record without the last use, so
//! it reaches the peer (and the encrypted backup) like a user. Revoking
//! one stores a tombstone at a higher version, since secret deletions
//! don't reach the peer. Each node keeps its own `tokens.json`, which
//! bound connections read without the coordinator, and brings it in line
//! with the secrets ([`Coordinator::tokens_from_secrets`]) at start and
//! when the peer's secrets arrive. Last use stays per node, and browser
//! sessions stay with the node that signed the user in.

use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::coordinator::Coordinator;
use crate::store::write_atomic;
use crate::system::System;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Verbose health and metrics only.
    Monitor,
    /// Read configuration and status.
    Viewer,
    /// Change, confirm, roll back and sync configuration.
    Operator,
    /// Everything, including tokens and secrets.
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "monitor" => Some(Role::Monitor),
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Monitor => "monitor",
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    /// Whether this role may do what `needed` may. Monitor is not below
    /// viewer: it sees health and metrics, not configuration.
    pub fn allows(self, needed: Role) -> bool {
        match needed {
            Role::Monitor => true,
            _ => self >= needed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInfo {
    pub name: String,
    pub role: Role,
    pub created: String,
    /// Unix time; `None` never expires.
    pub expires: Option<i64>,
    pub last_used: Option<String>,
    /// SHA-256 of the token.
    pub hash: String,
    /// A browser session's user ([`crate::users`]); `None` for an API
    /// token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// An API token stored as its cluster secret too (#398). One made
    /// before that, by an older release, isn't, and is published at the
    /// next start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
}

/// Secret name prefix of an API token's shared record.
pub const TOKEN_PREFIX: &str = "token.";

/// What the pair shares of an API token: never the token, nor its last
/// use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Shared {
    role: Role,
    created: String,
    expires: Option<i64>,
    hash: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    removed: bool,
}

/// Whether `value` reads as an API token's shared record: the secret API
/// won't store one, so a token is only ever made by `token create`.
pub fn is_token_record(value: &[u8]) -> bool {
    serde_json::from_slice::<Shared>(value).is_ok()
}

impl Shared {
    fn of(t: &TokenInfo) -> Shared {
        Shared {
            role: t.role,
            created: t.created.clone(),
            expires: t.expires,
            hash: t.hash.clone(),
            removed: false,
        }
    }
}

const PREFIX: &str = "swt_";
/// How often, at most, a token's `last_used` is saved.
const LAST_USED_EVERY_S: i64 = 60;
/// Names of session tokens, which API tokens cannot take.
pub const SESSION_PREFIX: &str = "session-";

fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn random_token() -> Result<String, Error> {
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| Error::Internal(format!("random: {e}")))?;
    Ok(format!("{PREFIX}{}", hex::encode(buf)))
}

impl<S: System> Coordinator<S> {
    fn tokens_path(&self) -> std::path::PathBuf {
        self.store().root().join("tokens.json")
    }

    pub fn tokens(&self) -> Result<Vec<TokenInfo>, Error> {
        match std::fs::read(self.tokens_path()) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| Error::Internal(format!("tokens.json: {e}")))
            }
            Err(_) => Ok(vec![]),
        }
    }

    fn save_tokens(&self, t: &[TokenInfo]) -> Result<(), Error> {
        let p = self.tokens_path();
        write_atomic(&p, &serde_json::to_vec_pretty(t).expect("json"))
            .map_err(|e| Error::io(&p, e))?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        Ok(())
    }

    /// Create a token; returns it (shown once) and its record.
    pub fn token_create(
        &mut self,
        name: &str,
        role: Role,
        ttl_days: Option<u32>,
    ) -> Result<(String, TokenInfo), Error> {
        // The name must fit its shared record's secret name too.
        if !crate::secrets::name_ok(name)
            || !crate::secrets::name_ok(&format!("{TOKEN_PREFIX}{name}"))
            || name.starts_with(SESSION_PREFIX)
        {
            return Err(Error::invalid(format!("invalid token name {name:?}")));
        }
        let mut all = self.tokens()?;
        if all.iter().any(|t| t.name == name)
            || self.shared_token(name)?.is_some_and(|r| !r.removed)
        {
            return Err(Error::invalid(format!(
                "a token named {name:?} exists; revoke it first"
            )));
        }
        if self.token_secret_taken(name)? {
            return Err(Error::invalid(format!(
                "the secret {TOKEN_PREFIX}{name} holds something else: choose another token name"
            )));
        }
        let token = random_token()?;
        let now = jiff::Timestamp::now();
        let info = TokenInfo {
            name: name.to_string(),
            role,
            created: now.to_string(),
            expires: ttl_days.map(|d| now.as_second() + i64::from(d) * 86_400),
            last_used: None,
            hash: hash(&token),
            user: None,
            shared: true,
        };
        self.share_token(name, &Shared::of(&info))?;
        all.push(info.clone());
        self.save_tokens(&all)?;
        tracing::info!(name, role = role.as_str(), "created API token");
        Ok((token, info))
    }

    /// A session token for `user`, lasting `ttl_s` seconds.
    pub(crate) fn session_create(
        &mut self,
        user: &str,
        role: Role,
        ttl_s: i64,
    ) -> Result<(String, TokenInfo), Error> {
        let token = random_token()?;
        let now = jiff::Timestamp::now();
        let info = TokenInfo {
            name: format!("{SESSION_PREFIX}{}", &hash(&token)[..12]),
            role,
            created: now.to_string(),
            expires: Some(now.as_second() + ttl_s),
            last_used: None,
            hash: hash(&token),
            user: Some(user.into()),
            shared: false,
        };
        let mut all = self.tokens()?;
        all.push(info.clone());
        self.save_tokens(&all)?;
        Ok((token, info))
    }

    /// End every session of `user`.
    pub(crate) fn end_sessions(&mut self, user: &str) -> Result<(), Error> {
        let mut all = self.tokens()?;
        let before = all.len();
        all.retain(|t| t.user.as_deref() != Some(user));
        if all.len() != before {
            self.save_tokens(&all)?;
            tracing::info!(user, "ended sessions");
        }
        Ok(())
    }

    /// Forget expired sessions (API tokens stay listed, as expired).
    pub(crate) fn prune_tokens(&mut self) -> Result<(), Error> {
        let now = jiff::Timestamp::now().as_second();
        let mut all = self.tokens()?;
        let before = all.len();
        all.retain(|t| t.user.is_none() || t.expires.is_none_or(|e| e > now));
        if all.len() != before {
            self.save_tokens(&all)?;
        }
        Ok(())
    }

    /// Revoke the token with SHA-256 `hash` (logging out a session).
    pub fn token_revoke_hash(&mut self, hash: &str) -> Result<bool, Error> {
        let name = self.tokens()?.into_iter().find(|t| t.hash == hash);
        match name {
            Some(t) => self.revoke(&t),
            None => Ok(false),
        }
    }

    pub fn token_revoke(&mut self, name: &str) -> Result<bool, Error> {
        let found = self.tokens()?.into_iter().find(|t| t.name == name);
        match found {
            Some(t) => self.revoke(&t),
            // Made on the peer and not here yet, say: its tombstone still
            // revokes it there.
            None => self.unshare_token(name),
        }
    }

    /// Remove `t` here, and an API token on the peer too.
    fn revoke(&mut self, t: &TokenInfo) -> Result<bool, Error> {
        if t.user.is_none() {
            self.unshare_token(&t.name)?;
        }
        let mut all = self.tokens()?;
        all.retain(|x| x.hash != t.hash);
        self.save_tokens(&all)?;
        Ok(true)
    }

    fn share_token(&mut self, name: &str, r: &Shared) -> Result<(), Error> {
        self.secret_set(
            &format!("{TOKEN_PREFIX}{name}"),
            &serde_json::to_vec(r).expect("json"),
            crate::secrets::SecretClass::Cluster,
        )?;
        Ok(())
    }

    /// The shared record behind `name`, if its secret holds one. A secret
    /// by that name made before tokens were shared, an ordinary one a
    /// configuration may use, isn't one: see [`Self::token_secret_taken`].
    fn shared_token(&mut self, name: &str) -> Result<Option<Shared>, Error> {
        let Some(v) = self.secret_get(&format!("{TOKEN_PREFIX}{name}"))? else {
            return Ok(None);
        };
        Ok(serde_json::from_slice(&v).ok())
    }

    /// Whether the secret `token.<name>` exists and isn't a token's
    /// record: an ordinary secret, which is left alone.
    fn token_secret_taken(&mut self, name: &str) -> Result<bool, Error> {
        Ok(self
            .secret_info(&format!("{TOKEN_PREFIX}{name}"))?
            .is_some()
            && self.shared_token(name)?.is_none())
    }

    /// Whether the secret `secret` is an API token's shared record, which
    /// only `token create` and `token revoke` change.
    pub fn secret_is_token(&mut self, secret: &str) -> Result<bool, Error> {
        Ok(match secret.strip_prefix(TOKEN_PREFIX) {
            Some(name) => self.shared_token(name)?.is_some(),
            None => false,
        })
    }

    /// A name for this node's token `base` that neither its other tokens
    /// nor the pair use, and that fits a secret name: `<base>-<node>`,
    /// then `-2`, `-3`…, cutting `base` short if need be.
    fn free_token_name(&mut self, base: &str, taken: &[String]) -> Result<String, Error> {
        let node = self.node().to_string();
        for i in 1u32.. {
            let suffix = if i == 1 {
                format!("-{node}")
            } else {
                format!("-{node}-{i}")
            };
            let room = 64usize.saturating_sub(TOKEN_PREFIX.len() + suffix.len());
            let cut: String = base.chars().take(room).collect();
            let name = format!("{}{suffix}", cut.trim_end_matches(['-', '_', '.']));
            if crate::secrets::name_ok(&name)
                && crate::secrets::name_ok(&format!("{TOKEN_PREFIX}{name}"))
                && !taken.contains(&name)
                && self
                    .secret_info(&format!("{TOKEN_PREFIX}{name}"))?
                    .is_none()
            {
                return Ok(name);
            }
        }
        unreachable!("an unbounded search")
    }

    /// Store a tombstone for `name`'s shared record; returns whether
    /// there was a live one.
    fn unshare_token(&mut self, name: &str) -> Result<bool, Error> {
        let Some(mut r) = self.shared_token(name)?.filter(|r| !r.removed) else {
            return Ok(false);
        };
        r.removed = true;
        self.share_token(name, &r)?;
        Ok(true)
    }

    /// Bring this node's API tokens in line with the pair's (#398): at
    /// start, and when cluster secrets arrive from the peer (`changed`
    /// names them; `None` at start, for all). A shared record adds or
    /// updates the token here, keeping its last use, and a tombstone
    /// removes it. At start, a token made before tokens were shared is
    /// published, under `<name>-<node>` if the pair already has another
    /// token by its name. Returns the names published under a new name.
    pub fn tokens_from_secrets(
        &mut self,
        changed: Option<&[String]>,
    ) -> Result<Vec<String>, Error> {
        let names: Vec<String> = match changed {
            Some(c) => c
                .iter()
                .filter_map(|n| n.strip_prefix(TOKEN_PREFIX).map(str::to_string))
                .collect(),
            None => self
                .secret_list()?
                .into_iter()
                .filter_map(|i| i.name.strip_prefix(TOKEN_PREFIX).map(str::to_string))
                .collect(),
        };
        let mut all = self.tokens()?;
        let before = all.clone();
        let mut renamed = Vec::new();
        // An unshared token by a name the pair uses for another token, or
        // an ordinary secret takes: moved aside to a free name first.
        if changed.is_none() {
            for i in 0..all.len() {
                let t = &all[i];
                if t.user.is_some() || t.shared {
                    continue;
                }
                let (name, hash) = (t.name.clone(), t.hash.clone());
                let clash = self
                    .shared_token(&name)?
                    .is_some_and(|r| !r.removed && r.hash != hash)
                    || self.token_secret_taken(&name)?;
                if !clash {
                    continue;
                }
                let taken: Vec<String> = all.iter().map(|t| t.name.clone()).collect();
                let new = self.free_token_name(&name, &taken)?;
                tracing::warn!(
                    token = name,
                    renamed = new,
                    "the pair has another API token, or a secret, by this name: this node's is renamed"
                );
                all[i].name = new.clone();
                renamed.push(new);
            }
        }
        for name in &names {
            let Some(r) = self.shared_token(name)? else {
                continue;
            };
            let at = all.iter().position(|t| t.user.is_none() && t.name == *name);
            match (r.removed, at) {
                // Only the token revoked: not one made here by the name
                // since, which is published below.
                (true, Some(i)) if all[i].hash == r.hash => {
                    all.remove(i);
                }
                (true, _) => {}
                (false, at) => {
                    let last_used = at.and_then(|i| all[i].last_used.clone());
                    let t = TokenInfo {
                        name: name.clone(),
                        role: r.role,
                        created: r.created,
                        expires: r.expires,
                        last_used,
                        hash: r.hash,
                        user: None,
                        shared: true,
                    };
                    match at {
                        Some(i) => all[i] = t,
                        None => all.push(t),
                    }
                }
            }
        }
        // At start: publish what isn't shared yet.
        if changed.is_none() {
            for t in all.iter_mut().filter(|t| t.user.is_none() && !t.shared) {
                // Over a tombstone for the name, at a higher version.
                match self.share_token(&t.name.clone(), &Shared::of(t)) {
                    Ok(()) => t.shared = true,
                    // A name too long for its secret: it stays this
                    // node's.
                    Err(e) => tracing::warn!(
                        token = t.name,
                        error = %e,
                        "cannot share an API token with the pair"
                    ),
                }
            }
        }
        if all != before {
            self.save_tokens(&all)?;
        }
        Ok(renamed)
    }

    /// The role a presented token grants, recording its use.
    pub fn token_check(&mut self, token: &str) -> Result<Option<Role>, Error> {
        Ok(self.token_use(token)?.map(|t| t.role))
    }

    /// The record of a presented, unexpired token, recording its use.
    pub fn token_use(&mut self, token: &str) -> Result<Option<TokenInfo>, Error> {
        if !token.starts_with(PREFIX) {
            return Ok(None);
        }
        let h = hash(token);
        let mut all = self.tokens()?;
        let now = jiff::Timestamp::now();
        let Some(t) = all.iter_mut().find(|t| t.hash == h) else {
            return Ok(None);
        };
        if t.expires.is_some_and(|e| e <= now.as_second()) {
            return Ok(None);
        }
        // Saved at most once a minute: a scraper presents its token on
        // every request, and each save is a synced write under the
        // coordinator's lock. The record returned has the current time.
        let stale = t
            .last_used
            .as_deref()
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
            .is_none_or(|u| now.as_second() - u.as_second() >= LAST_USED_EVERY_S);
        t.last_used = Some(now.to_string());
        let t = t.clone();
        if stale {
            self.save_tokens(&all)?;
        }
        Ok(Some(t))
    }
}

/// The record of the token with SHA-256 `hash` in the store at `root`, if
/// it still exists and has not expired. Reads without the coordinator, so
/// that a bound connection can check its token on every call while a
/// change holds the coordinator.
pub fn current(root: &std::path::Path, hash: &str) -> Result<Option<TokenInfo>, Error> {
    let p = root.join("tokens.json");
    let all: Vec<TokenInfo> = match std::fs::read(&p) {
        Ok(b) => {
            serde_json::from_slice(&b).map_err(|e| Error::Internal(format!("tokens.json: {e}")))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(e) => return Err(Error::io(&p, e)),
    };
    let now = jiff::Timestamp::now().as_second();
    Ok(all
        .into_iter()
        .find(|t| t.hash == hash && t.expires.is_none_or(|e| e > now)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles() {
        assert!(Role::Admin.allows(Role::Operator));
        assert!(Role::Monitor.allows(Role::Monitor));
        assert!(!Role::Monitor.allows(Role::Viewer));
        assert!(Role::Viewer.allows(Role::Monitor));
        assert!(!Role::Operator.allows(Role::Admin));
    }
}
