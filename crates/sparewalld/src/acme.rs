//! ACME certificates (design: "TLS and ACME").
//!
//! DNS-01 is the primary challenge; HTTP-01 is answered on port 80 of the
//! WAN while an order waits ([`crate::acme_http`]). For DNS-01, RFC 2136 dynamic updates with TSIG are
//! built in (through `nsupdate`, behind [`DnsZone`]). Any other DNS
//! provider is a lego provider: lego runs the whole order in its container
//! ([`Lego`]), with the provider's settings and credentials in its
//! environment, and keeps its own account per node. The ACME account and issued certificates
//! are cluster secrets, so in a pair only the active node orders a
//! certificate and the peer receives it through the sync tunnel. Renewal
//! happens at two-thirds of the lifetime. Without a usable certificate the
//! node keeps serving its self-signed one and health reports it.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, ExternalAccountKey,
    Identifier, KeyAuthorization, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sparewall_config::model::{Acme, Certificate};
use sparewall_core::host::{DnsZone, Lego, LegoContainer, Rfc2136};
use sparewall_core::secrets::SecretClass;
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::http::{Served, Tls};
use crate::peer::Pair;
use crate::service::{Core, with_core_raw};

/// The certificate served on the management network, if configured.
pub const MGMT_CERT: &str = "mgmt";

/// An issued certificate, kept as the cluster secret `tls-<name>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issued {
    pub names: Vec<String>,
    pub chain_pem: String,
    pub key_pem: String,
    pub not_before: i64,
    pub not_after: i64,
}

impl Issued {
    /// Renew at two-thirds of the lifetime.
    pub fn due(&self, now: i64) -> bool {
        now >= self.not_before + (self.not_after - self.not_before) * 2 / 3
    }
}

fn secret_name(cert: &str) -> String {
    format!("tls-{cert}")
}

fn account_secret(directory: &str) -> String {
    format!(
        "acme-account-{}",
        &hex::encode(Sha256::digest(directory.as_bytes()))[..16]
    )
}

/// Validity of the first certificate in a PEM chain.
pub fn validity(chain_pem: &str) -> Result<(i64, i64), String> {
    use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
    let der = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()
        .ok_or("no certificate in the chain")?
        .map_err(|e| e.to_string())?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(|e| e.to_string())?;
    Ok((
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    ))
}

/// How long to wait for a challenge record to reach the server.
#[derive(Clone, Copy)]
struct Propagation {
    attempts: u32,
    every: Duration,
}

const PROPAGATION: Propagation = Propagation {
    attempts: 24,
    every: Duration::from_secs(5),
};

/// The dns-01 challenge records of one order. Every record is removed at
/// the end, whatever happened: one whose update failed may have been
/// applied, and an order that fails partway leaves the earlier ones.
struct Challenges {
    dns: Arc<dyn DnsZone>,
    published: Vec<String>,
    wait: Propagation,
}

impl Challenges {
    fn new(dns: Arc<dyn DnsZone>, wait: Propagation) -> Self {
        Challenges {
            dns,
            published: Vec::new(),
            wait,
        }
    }

    /// Publish `value` at `record` and wait until the server answers it.
    async fn publish(&mut self, record: &str, value: &str) -> Result<(), String> {
        self.published.push(record.to_string());
        let (dns, r, v) = (self.dns.clone(), record.to_string(), value.to_string());
        blocking(move || dns.set_txt(&r, &v)).await?;
        for _ in 0..self.wait.attempts {
            let (dns, r) = (self.dns.clone(), record.to_string());
            if blocking(move || dns.txt(&r))
                .await
                .is_ok_and(|vals| vals.iter().any(|x| x == value))
            {
                return Ok(());
            }
            tokio::time::sleep(self.wait.every).await;
        }
        Err(format!("{record} did not appear on {}", self.dns.server()))
    }

    /// Remove every record published; a failure is logged, not fatal.
    async fn remove_all(self) {
        for r in self.published {
            let (dns, rr) = (self.dns.clone(), r.clone());
            if let Err(e) = blocking(move || dns.delete_txt(&rr)).await {
                tracing::warn!(record = %r, error = %e, "cannot remove the challenge record");
            }
        }
    }
}

/// Run `f` with an order's challenges; afterwards every record it
/// published is removed, however `f` ended.
async fn with_challenges<T>(
    dns: Arc<dyn DnsZone>,
    wait: Propagation,
    f: impl AsyncFnOnce(&mut Challenges) -> Result<T, String>,
) -> Result<T, String> {
    let mut challenges = Challenges::new(dns, wait);
    let result = f(&mut challenges).await;
    challenges.remove_all().await;
    result
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

async fn secret(
    core: &Core,
    events: &broadcast::Sender<Value>,
    name: String,
) -> Result<Option<Vec<u8>>, String> {
    with_core_raw(core, events, move |c| c.secret_get(&name))
        .await
        .map_err(|e| e.to_string())
}

fn secret_ref(r: &str) -> Result<String, String> {
    r.strip_prefix("secret:")
        .map(str::to_string)
        .ok_or_else(|| format!("{r:?} is not a secret:<name> reference"))
}

async fn provider(
    core: &Core,
    events: &broadcast::Sender<Value>,
    acme: &Acme,
) -> Result<Arc<dyn DnsZone>, String> {
    let dns = acme.dns.as_ref().ok_or("acme.dns is required for dns-01")?;
    let cred = dns
        .credentials
        .as_deref()
        .ok_or("acme.dns.credentials is required")?;
    let tsig = secret(core, events, secret_ref(cred)?)
        .await?
        .ok_or_else(|| format!("secret {cred} is not set"))?;
    Ok(Arc::new(Rfc2136 {
        server: dns
            .options
            .get("server")
            .cloned()
            .ok_or("acme.dns.options.server is required")?,
        zone: dns.options.get("zone").cloned(),
        tsig: String::from_utf8_lossy(&tsig).trim().to_string(),
    }))
}

async fn account(
    core: &Core,
    events: &broadcast::Sender<Value>,
    acme: &Acme,
) -> Result<Account, String> {
    let name = account_secret(&acme.directory);
    let ca_file = match &acme.ca {
        Some(pem) => {
            let p = std::env::temp_dir().join(format!(
                "sparewall-acme-ca-{}.pem",
                &hex::encode(Sha256::digest(pem.as_bytes()))[..12]
            ));
            std::fs::write(&p, pem).map_err(|e| e.to_string())?;
            Some(p)
        }
        None => None,
    };
    let builder = || match &ca_file {
        Some(p) => Account::builder_with_root(p).map_err(|e| e.to_string()),
        None => Account::builder().map_err(|e| e.to_string()),
    };
    if let Some(creds) = secret(core, events, name.clone()).await? {
        let creds: AccountCredentials =
            serde_json::from_slice(&creds).map_err(|e| e.to_string())?;
        return builder()?
            .from_credentials(creds)
            .await
            .map_err(|e| e.to_string());
    }
    let contact = acme.email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let eab = match &acme.eab {
        Some(e) => {
            let key = secret(core, events, secret_ref(&e.hmac)?)
                .await?
                .ok_or_else(|| format!("secret {} is not set", e.hmac))?;
            Some(ExternalAccountKey::new(e.kid.clone(), &key))
        }
        None => None,
    };
    let (account, creds) = builder()?
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            acme.directory.clone(),
            eab.as_ref(),
        )
        .await
        .map_err(|e| e.to_string())?;
    let json = serde_json::to_vec(&creds).map_err(|e| e.to_string())?;
    with_core_raw(core, events, move |c| {
        c.secret_set(&name, &json, SecretClass::Cluster)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(account)
}

/// Order a certificate.
pub async fn issue(
    core: &Core,
    events: &broadcast::Sender<Value>,
    name: &str,
    cert: &Certificate,
) -> Result<Issued, String> {
    let acme = cert.acme.as_ref().ok_or("no acme settings")?;
    match acme.challenge.as_deref().unwrap_or("dns-01") {
        "dns-01" => {}
        "http-01" => return issue_by_http(core, events, cert, crate::acme_http::PORT).await,
        other => return Err(format!("unknown challenge {other:?}")),
    }
    if acme.dns.as_ref().is_some_and(|d| d.provider != "rfc2136") {
        let lego = Arc::new(LegoContainer::shipped()?);
        return issue_with_lego(core, events, name, cert, lego).await;
    }
    let dns = provider(core, events, acme).await?;
    let account = account(core, events, acme).await?;
    let mut order = order(&account, cert).await?;
    with_challenges(dns, PROPAGATION, async |challenges| {
        complete(
            &mut order,
            cert,
            ChallengeType::Dns01,
            async |name, _, key| {
                challenges
                    .publish(&format!("_acme-challenge.{name}"), &key.dns_value())
                    .await
            },
        )
        .await
    })
    .await
}

/// Order a certificate, answering on `port` (80, but in tests).
async fn issue_by_http(
    core: &Core,
    events: &broadcast::Sender<Value>,
    cert: &Certificate,
    port: u16,
) -> Result<Issued, String> {
    let acme = cert.acme.as_ref().ok_or("no acme settings")?;
    let account = account(core, events, acme).await?;
    let mut order = order(&account, cert).await?;
    crate::acme_http::with_answers(core, events, port, async |answers| {
        complete(
            &mut order,
            cert,
            ChallengeType::Http01,
            async |_, token, key| {
                answers.put(token, key.as_str());
                Ok(())
            },
        )
        .await
    })
    .await
}

async fn order(account: &Account, cert: &Certificate) -> Result<Order, String> {
    let ids: Vec<Identifier> = cert
        .names
        .iter()
        .map(|n| Identifier::Dns(n.clone()))
        .collect();
    account
        .new_order(&NewOrder::new(&ids))
        .await
        .map_err(|e| e.to_string())
}

/// Have `answer` make each of the order's challenges (by name, token and
/// key authorization) ready, and wait for the certificate.
async fn complete(
    order: &mut Order,
    cert: &Certificate,
    kind: ChallengeType,
    mut answer: impl AsyncFnMut(&str, &str, &KeyAuthorization) -> Result<(), String>,
) -> Result<Issued, String> {
    {
        let mut authzs = order.authorizations();
        while let Some(a) = authzs.next().await {
            let mut authz = a.map_err(|e| e.to_string())?;
            if authz.status == AuthorizationStatus::Valid {
                continue;
            }
            let mut ch = authz
                .challenge(kind.clone())
                .ok_or_else(|| format!("the CA offered no {} challenge", challenge_name(&kind)))?;
            let name = match ch.identifier().identifier {
                Identifier::Dns(d) => d.trim_start_matches("*.").to_string(),
                other => return Err(format!("unsupported identifier {other:?}")),
            };
            answer(&name, &ch.token, &ch.key_authorization()).await?;
            ch.set_ready().await.map_err(|e| e.to_string())?;
        }
    }
    let ready = match order.poll_ready(&RetryPolicy::default()).await {
        Ok(OrderStatus::Ready) => Ok(()),
        Ok(status) => Err(format!("order is {status:?}")),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = ready {
        return Err(refusals(order, &kind).await.unwrap_or(e));
    }
    let key_pem = order.finalize().await.map_err(|e| e.to_string())?;
    let chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|e| e.to_string())?;
    let (not_before, not_after) = validity(&chain_pem)?;
    Ok(Issued {
        names: cert.names.clone(),
        chain_pem,
        key_pem,
        not_before,
        not_after,
    })
}

fn challenge_name(kind: &ChallengeType) -> &'static str {
    match kind {
        ChallengeType::Http01 => "http-01",
        _ => "dns-01",
    }
}

/// Why the CA refused the order's names, in its words, if it says: the
/// order itself only says that it's invalid.
async fn refusals(order: &mut Order, kind: &ChallengeType) -> Option<String> {
    let mut why = Vec::new();
    let mut authzs = order.authorizations();
    while let Some(a) = authzs.next().await {
        let Ok(mut authz) = a else { continue };
        if authz.refresh().await.is_err() {
            continue;
        }
        let name = match authz.identifier().identifier {
            Identifier::Dns(d) => d.to_string(),
            _ => continue,
        };
        let problem = authz.challenges.iter().find_map(|c| c.error.as_ref());
        why.extend(problem.map(|p| format!("{name}: {p}")));
    }
    if why.is_empty() {
        return None;
    }
    let mut text = format!(
        "the CA's {} check failed: {}",
        challenge_name(kind),
        why.join(", ")
    );
    if *kind == ChallengeType::Http01 {
        text.push_str(
            ". Each name has to lead to this firewall's WAN address, and port 80 there has to \
             be reachable from the internet",
        );
    }
    Some(text)
}

/// Order certificate `name` through lego. Its data directory (account and
/// certificates) is `lego` in the state directory; the environment file,
/// with the credentials, lives only while lego runs.
async fn issue_with_lego(
    core: &Core,
    events: &broadcast::Sender<Value>,
    name: &str,
    cert: &Certificate,
    lego: Arc<dyn Lego>,
) -> Result<Issued, String> {
    // The name goes into lego's file names; validation already holds it
    // to a plain name, and nothing here relies on that alone.
    if !sparewall_config::validate::cert_name_ok(name) {
        return Err(format!("{name:?} is not a valid certificate name"));
    }
    let acme = cert.acme.as_ref().ok_or("no acme settings")?;
    let dns = acme.dns.as_ref().ok_or("acme.dns is required for dns-01")?;
    let mut env: Vec<(String, String)> = dns
        .options
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(cred) = &dns.credentials {
        let text = secret(core, events, secret_ref(cred)?)
            .await?
            .ok_or_else(|| format!("secret {cred} is not set"))?;
        env.extend(crate::backup::credentials_env(
            &format!("the {cred} credentials"),
            &String::from_utf8_lossy(&text),
        )?);
    }
    if let Some(e) = &acme.eab {
        let hmac = secret(core, events, secret_ref(&e.hmac)?)
            .await?
            .ok_or_else(|| format!("secret {} is not set", e.hmac))?;
        env.push(("LEGO_EAB".into(), "true".into()));
        env.push(("LEGO_EAB_KID".into(), e.kid.clone()));
        env.push((
            "LEGO_EAB_HMAC".into(),
            String::from_utf8_lossy(&hmac).trim().to_string(),
        ));
    }
    let root = with_core_raw(core, events, |c| Ok(c.store().root().to_path_buf()))
        .await
        .map_err(|e| e.to_string())?;
    let data = root.join("lego");
    std::fs::create_dir_all(data.join("certificates")).map_err(|e| e.to_string())?;
    if let Some(pem) = &acme.ca {
        std::fs::write(data.join("ca.pem"), pem).map_err(|e| e.to_string())?;
        env.push(("LEGO_CA_CERTIFICATES".into(), "/data/ca.pem".into()));
    }
    let mut lines = String::new();
    for (k, v) in &env {
        if v.contains('\n') {
            return Err(format!("{k}: a value cannot span lines"));
        }
        lines.push_str(&format!("{k}={v}\n"));
    }
    // Credentials stay off the disk where the runtime directory exists.
    let run = Path::new("/run/sparewall");
    let env_dir = if run.is_dir() {
        run.join("lego")
    } else {
        data.clone()
    };
    std::fs::create_dir_all(&env_dir).map_err(|e| e.to_string())?;
    // A fresh name, created exclusively: never an existing file or link.
    let env_file = {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
        let p = env_dir.join(format!(".env-{}", hex::encode(nonce)));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        f.write_all(lines.as_bytes()).map_err(|e| e.to_string())?;
        p
    };
    let args = lego_args(name, cert, acme, &dns.provider);
    let (d, f) = (data.clone(), env_file.clone());
    let ran = blocking(move || lego.run(&d, &f, &args)).await;
    let _ = std::fs::remove_file(&env_file);
    ran.map_err(|e| format!("lego: {e}"))?;
    let read = |ext: &str| {
        let p = data.join("certificates").join(format!("{name}.{ext}"));
        std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    };
    let chain_pem = read("crt")?;
    let key_pem = read("key")?;
    let (not_before, not_after) = validity(&chain_pem)?;
    Ok(Issued {
        names: cert.names.clone(),
        chain_pem,
        key_pem,
        not_before,
        not_after,
    })
}

/// lego's command line for one order. Called only when the certificate is
/// due, so the renewal is forced; the names are forced too, for a
/// certificate whose names changed.
fn lego_args(name: &str, cert: &Certificate, acme: &Acme, provider: &str) -> Vec<String> {
    // One definition, which sparewall-run@ checks lego's arguments against.
    sparewall_core::hostop::lego_args(
        name,
        &acme.directory,
        provider,
        acme.email.as_deref(),
        &cert.names,
    )
}

async fn stored(core: &Core, events: &broadcast::Sender<Value>, name: &str) -> Option<Issued> {
    stored_or_why(core, events, name).await.ok().flatten()
}

/// The stored certificate: none when there is none, or when what's
/// stored isn't one (a new order replaces it); an error when the secret
/// can't be read, which an order wouldn't fix (#450).
async fn stored_or_why(
    core: &Core,
    events: &broadcast::Sender<Value>,
    name: &str,
) -> Result<Option<Issued>, String> {
    let Some(raw) = secret(core, events, secret_name(name)).await? else {
        return Ok(None);
    };
    Ok(serde_json::from_slice(&raw)
        .inspect_err(
            |e| tracing::warn!(certificate = %name, error = %e, "the stored certificate isn't one"),
        )
        .ok())
}

/// After a failed order, the first wait; it doubles with each failure in
/// a row, up to [`MAX_RETRY`] (#450).
const RETRY: i64 = 15 * 60;
/// After the CA said a limit was reached, the first wait.
const LIMITED_RETRY: i64 = 3600;
/// The longest wait between orders, unless the CA asks for longer.
const MAX_RETRY: i64 = 86_400;
/// The longest the CA's own "retry after" is honoured.
const MAX_CA_RETRY: i64 = 7 * 86_400;
/// Where each certificate's back-off is kept, under the state directory.
const BACKOFF_DIR: &str = "acme";

/// A certificate's failed orders: kept on disk, so a restart doesn't
/// order again at once (#450).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backoff {
    /// Failures in a row.
    pub count: u32,
    /// No order before this (Unix time).
    pub next: i64,
    pub why: String,
    /// The certificate's settings it was for: changed, it no longer holds.
    pub key: String,
}

/// The secrets a certificate's settings name (`secret:<name>`): its
/// credentials, TSIG key, external account binding.
pub fn secret_refs(cert: &Certificate) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => {
                if let Some(n) = s.strip_prefix("secret:") {
                    out.push(n.to_string());
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            Value::Object(o) => o.values().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(&serde_json::to_value(cert).unwrap_or_default(), &mut out);
    out.sort();
    out.dedup();
    out
}

/// A certificate's settings, as a back-off's key: a change to its names,
/// its CA or its DNS provider starts again, and so does a new version of
/// a secret it names (`versions`, by name): new credentials after an
/// authentication failure are tried at once (review of #485). Only the
/// versions count, never a secret's value.
pub fn settings_key(cert: &Certificate, versions: &[(String, u64)]) -> String {
    let mut h = Sha256::new();
    h.update(serde_json::to_vec(cert).unwrap_or_default());
    for (n, v) in versions {
        h.update(format!("\0{n}={v}").as_bytes());
    }
    hex::encode(h.finalize())
}

/// [`settings_key`], with the versions of its secrets as stored now.
async fn settings_key_now(
    core: &Core,
    events: &broadcast::Sender<Value>,
    cert: &Certificate,
) -> String {
    let refs = secret_refs(cert);
    let versions = with_core_raw(core, events, move |c| {
        Ok(refs
            .into_iter()
            .map(|n| {
                let v = c.secret_info(&n).ok().flatten().map_or(0, |i| i.version);
                (n, v)
            })
            .collect::<Vec<_>>())
    })
    .await
    .unwrap_or_default();
    settings_key(cert, &versions)
}

/// When the CA says a limit lifts, from its problem's text: Let's
/// Encrypt's `rateLimited` problems say "retry after 2026-12-03 04:05:06
/// UTC". Whether it was a limit at all.
pub fn rate_limit(why: &str) -> (bool, Option<i64>) {
    let limited = why.contains("rateLimited") || why.contains("too many");
    let at = why.find("retry after ").and_then(|i| {
        let rest = &why[i + "retry after ".len()..];
        let stamp = rest.get(..19)?;
        rest.get(19..)?
            .trim_start()
            .starts_with("UTC")
            .then_some(())?;
        format!("{}Z", stamp.replace(' ', "T"))
            .parse::<jiff::Timestamp>()
            .ok()
            .map(|t| t.as_second())
    });
    (limited || at.is_some(), at)
}

/// The back-off after a failed order, `why`, following `prev`.
pub fn next_backoff(prev: Option<&Backoff>, why: &str, key: &str, now: i64) -> Backoff {
    let count = prev
        .filter(|p| p.key == key)
        .map_or(1, |p| p.count.saturating_add(1));
    let (limited, until) = rate_limit(why);
    let base = if limited { LIMITED_RETRY } else { RETRY };
    let wait = base
        .saturating_mul(1 << (count - 1).min(16))
        .min(MAX_RETRY.max(base));
    let ca = until.map_or(0, |t| (t - now).clamp(0, MAX_CA_RETRY));
    Backoff {
        count,
        next: now + wait.max(ca),
        why: why.to_string(),
        key: key.to_string(),
    }
}

fn backoff_path(root: &Path, name: &str) -> std::path::PathBuf {
    root.join(BACKOFF_DIR).join(format!("{name}.retry"))
}

/// A certificate's back-off, if one is kept for its settings as they are.
pub fn load_backoff(root: &Path, name: &str, key: &str) -> Option<Backoff> {
    let b: Backoff = serde_json::from_slice(&std::fs::read(backoff_path(root, name)).ok()?).ok()?;
    (b.key == key).then_some(b)
}

fn save_backoff(root: &Path, name: &str, b: Option<&Backoff>) {
    let p = backoff_path(root, name);
    let done = match b {
        Some(b) => sparewall_core::store::write_atomic(&p, &serde_json::to_vec(b).expect("json")),
        None => match std::fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    };
    if let Err(e) = done {
        tracing::warn!(certificate = %name, error = %e, "cannot keep the certificate's back-off");
    }
}

/// What to do for a certificate this round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Store the certificate issued earlier that couldn't be stored, and
    /// order nothing.
    Store,
    /// Order one.
    Order,
    /// One is needed, but not before the back-off's time.
    Wait,
    /// Nothing to do.
    Nothing,
}

/// The step for a certificate: `pending`, one issued but not stored;
/// `needs`, the stored one is missing, due or for other names. Only the
/// active node stores or orders: a node no longer the master drops what
/// it holds, which the master's certificate would replace (review of
/// #485).
pub fn step(pending: bool, needs: bool, active: bool, backoff: Option<&Backoff>, now: i64) -> Step {
    if !active {
        Step::Nothing
    } else if pending {
        Step::Store
    } else if !needs {
        Step::Nothing
    } else if backoff.is_some_and(|b| now < b.next) {
        Step::Wait
    } else {
        Step::Order
    }
}

/// Certificates issued but not yet stored, by name, with the settings key
/// they were issued for: stored again each round while those settings
/// hold, and served meanwhile, never ordered again (#450). Only in
/// memory, as it holds the private key; a storage failure also keeps a
/// back-off on disk, so a restart that loses it doesn't order at once.
pub type Pending = std::collections::BTreeMap<String, (String, Issued)>;

/// Keep certificates issued and the management listener serving the
/// right one. Runs every fifteen minutes.
pub async fn acme_loop(core: Core, events: broadcast::Sender<Value>, pair: Pair, tls: Arc<Tls>) {
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut pending = Pending::new();
    crate::acme_http::close(&core, &events).await;
    loop {
        let checks = once(&core, &events, &pair, &tls, &mut pending).await;
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks("tls", checks);
            Ok(())
        })
        .await;
        tokio::time::sleep(Duration::from_secs(15 * 60)).await;
    }
}

async fn once(
    core: &Core,
    events: &broadcast::Sender<Value>,
    pair: &Pair,
    tls: &Tls,
    pending: &mut Pending,
) -> Vec<Check> {
    let doc = match with_core_raw(core, events, |c| c.active_document()).await {
        Ok(Some(d)) => d,
        _ => return vec![],
    };
    let Some(t) = &doc.tls else {
        tls.serve(vec![]);
        return vec![];
    };
    let active = !doc.is_pair()
        || pair
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .role
            .as_deref()
            == Some("MASTER");
    let now = jiff::Timestamp::now().as_second();
    let root = with_core_raw(core, events, |c| Ok(c.store().root().to_path_buf()))
        .await
        .ok();
    let mut problems = Vec::new();
    pending.retain(|n, _| t.certificates.get(n).is_some_and(|c| c.acme.is_some()));
    if !active && !pending.is_empty() {
        tracing::info!(
            "no longer the master: dropping certificates not yet stored; the master's replace them"
        );
        pending.clear();
    }
    for (name, cert) in &t.certificates {
        if cert.acme.is_none() {
            continue;
        }
        let key = settings_key_now(core, events, cert).await;
        if pending.get(name).is_some_and(|(k, _)| *k != key) {
            tracing::info!(certificate = %name, "settings changed: dropping the certificate not yet stored");
            pending.remove(name);
        }
        let backoff = root.as_deref().and_then(|r| load_backoff(r, name, &key));
        let have = match stored_or_why(core, events, name).await {
            Ok(h) => h,
            // Unreadable isn't missing: ordering wouldn't fix it.
            Err(e) => {
                problems.push(format!("{name}: cannot read the stored certificate: {e}"));
                continue;
            }
        };
        let names_changed = have.as_ref().is_some_and(|h| h.names != cert.names);
        let needs = have.as_ref().is_none_or(|h| h.due(now)) || names_changed;
        let fresh = match step(
            pending.contains_key(name),
            needs,
            active,
            backoff.as_ref(),
            now,
        ) {
            Step::Store => pending.remove(name).map(|(_, i)| i),
            Step::Order => match issue(core, events, name, cert).await {
                Ok(i) => {
                    tracing::info!(certificate = %name, not_after = i.not_after, "issued certificate");
                    Some(i)
                }
                Err(e) => {
                    let b = next_backoff(backoff.as_ref(), &e, &key, now);
                    tracing::warn!(
                        certificate = %name,
                        error = %e,
                        failures = b.count,
                        retry_in_min = (b.next - now) / 60,
                        "certificate order failed"
                    );
                    problems.push(format!(
                        "{name}: {e}; next try in {} min",
                        (b.next - now + 59) / 60
                    ));
                    if let Some(r) = &root {
                        save_backoff(r, name, Some(&b));
                    }
                    None
                }
            },
            Step::Wait => {
                let b = backoff.as_ref().expect("waiting on a back-off");
                problems.push(format!(
                    "{name}: {}; next try in {} min",
                    b.why,
                    (b.next - now + 59) / 60
                ));
                None
            }
            Step::Nothing => None,
        };
        if let Some(i) = fresh {
            // A certificate that can't be stored is kept here and stored
            // again next round: never ordered again (#450).
            let json = serde_json::to_vec(&i).expect("json");
            let n = secret_name(name);
            let saved = with_core_raw(core, events, move |c| {
                c.secret_set(&n, &json, SecretClass::Cluster)
            })
            .await;
            match saved {
                Ok(_) => {
                    if let Some(r) = &root {
                        save_backoff(r, name, None);
                    }
                    let _ = events.send(serde_json::json!({"type": "certificate", "name": name, "not_after": i.not_after}));
                }
                Err(e) => {
                    tracing::warn!(certificate = %name, error = %e, "cannot store the issued certificate; trying again next round");
                    problems.push(format!("{name}: issued, but cannot be stored: {e}"));
                    // Should this process lose it (a restart), the next
                    // order still waits (review of #485).
                    if let Some(r) = &root {
                        let why = format!("issued, but couldn't be stored: {e}");
                        save_backoff(
                            r,
                            name,
                            Some(&next_backoff(backoff.as_ref(), &why, &key, now)),
                        );
                    }
                    pending.insert(name.clone(), (key.clone(), i));
                }
            }
        }
        if let Some(i) = pending
            .get(name)
            .map(|(_, i)| i.clone())
            .or(stored(core, events, name).await)
        {
            if i.not_after <= now {
                problems.push(format!("{name} expired"));
            } else if i.not_after - now < 7 * 86_400 {
                problems.push(format!("{name} expires within a week"));
            }
        } else if !active {
            problems.push(format!("{name}: waiting for the peer to issue it"));
        }
    }
    // Every certificate the document names; each connection gets the one
    // for its hostname (#633).
    let mut served = Vec::new();
    for name in t.certificates.keys() {
        let have = match pending.get(name) {
            Some((_, i)) => Some(i.clone()),
            None => stored(core, events, name).await,
        };
        match have.map(|i| Served::new(name, &i)) {
            Some(Ok(s)) => served.push(s),
            Some(Err(e)) => problems.push(format!("{name}: cannot load: {e}")),
            None => {}
        }
    }
    tls.serve(served);
    if problems.is_empty() {
        vec![Check::new("tls", Level::Ok, "certificates valid")]
    } else {
        vec![Check::new("tls", Level::Degraded, problems.join("; "))]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_at_two_thirds() {
        let i = Issued {
            names: vec![],
            chain_pem: String::new(),
            key_pem: String::new(),
            not_before: 0,
            not_after: 90,
        };
        assert!(!i.due(59));
        assert!(i.due(60));
    }

    /// #450: failed orders back off, doubling to a day; a limit the CA
    /// names starts at an hour, and its own "retry after" is honoured.
    #[test]
    fn failed_orders_back_off() {
        let now = 1_800_000_000;
        let a = next_backoff(None, "API error: no such zone", "k", now);
        assert_eq!((a.count, a.next - now), (1, RETRY));
        let b = next_backoff(Some(&a), "again", "k", now);
        assert_eq!((b.count, b.next - now), (2, 2 * RETRY));
        let mut x = b.clone();
        for _ in 0..20 {
            x = next_backoff(Some(&x), "again", "k", now);
        }
        assert_eq!(x.next - now, MAX_RETRY);
        // Other settings: a fresh start.
        assert_eq!(next_backoff(Some(&x), "again", "other", now).count, 1);
        let limited = next_backoff(
            None,
            "API error: too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2027-01-16 08:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/ (urn:ietf:params:acme:error:rateLimited)",
            "k",
            now,
        );
        // 1_800_000_000 is 2027-01-15 08:00:00 UTC: a day later.
        assert_eq!(limited.next, 1_800_086_400);
        let short = next_backoff(
            None,
            "API error: slow down (urn:ietf:params:acme:error:rateLimited)",
            "k",
            now,
        );
        assert_eq!(short.next - now, LIMITED_RETRY);
        // Asked for longer than a week: a week.
        let far = next_backoff(None, "retry after 2030-01-01 00:00:00 UTC", "k", now);
        assert_eq!(far.next - now, MAX_CA_RETRY);
        assert_eq!(rate_limit("no limit here"), (false, None));
        assert_eq!(rate_limit("retry after soon").1, None);
    }

    /// #450: the back-off survives a restart, for the settings it was for.
    #[test]
    fn a_backoff_is_kept_for_its_settings() {
        let dir = tempfile::tempdir().unwrap();
        let b = next_backoff(None, "no zone", "k1", 1_800_000_000);
        save_backoff(dir.path(), "mgmt", Some(&b));
        assert_eq!(load_backoff(dir.path(), "mgmt", "k1"), Some(b));
        assert_eq!(load_backoff(dir.path(), "mgmt", "k2"), None);
        save_backoff(dir.path(), "mgmt", None);
        assert_eq!(load_backoff(dir.path(), "mgmt", "k1"), None);
        // Removing what isn't there is fine.
        save_backoff(dir.path(), "mgmt", None);
    }

    /// #450: one issued but not stored is stored again, never ordered
    /// again; an order waits out its back-off; only the active node orders.
    #[test]
    fn each_round_stores_orders_or_waits() {
        let now = 1_800_000_000;
        let b = Backoff {
            count: 1,
            next: now + 60,
            why: "x".into(),
            key: "k".into(),
        };
        assert_eq!(step(true, true, true, Some(&b), now), Step::Store);
        assert_eq!(step(true, false, true, None, now), Step::Store);
        // No longer the master: never stores what it holds.
        assert_eq!(step(true, false, false, None, now), Step::Nothing);
        assert_eq!(step(false, true, true, None, now), Step::Order);
        assert_eq!(step(false, true, true, Some(&b), now), Step::Wait);
        assert_eq!(step(false, true, true, Some(&b), now + 60), Step::Order);
        assert_eq!(step(false, true, false, None, now), Step::Nothing);
        assert_eq!(step(false, false, true, Some(&b), now), Step::Nothing);
    }

    #[test]
    fn a_settings_change_is_another_key() {
        let c = |names: Value, directory: &str| -> Certificate {
            serde_json::from_value(serde_json::json!({
                "names": names,
                "acme": {"directory": directory, "email": "ops@example.com",
                         "dns": {"provider": "cloudflare", "credentials": "secret:cf-token"}}
            }))
            .unwrap()
        };
        let a = c(
            serde_json::json!(["fw.example.com"]),
            "https://acme.example/dir",
        );
        assert_eq!(secret_refs(&a), ["cf-token"]);
        let v1 = [("cf-token".to_string(), 1)];
        assert_eq!(settings_key(&a, &v1), settings_key(&a.clone(), &v1));
        // Other names, another CA (staging to production), a new version
        // of its credentials: each another key.
        let b = c(
            serde_json::json!(["vpn.example.com"]),
            "https://acme.example/dir",
        );
        let d = c(
            serde_json::json!(["fw.example.com"]),
            "https://acme.example/prod",
        );
        for other in [
            settings_key(&b, &v1),
            settings_key(&d, &v1),
            settings_key(&a, &[("cf-token".to_string(), 2)]),
        ] {
            assert_ne!(settings_key(&a, &v1), other);
        }
    }

    /// A coordinator with no configuration, for issuing certificates.
    fn acme_core(dir: &std::path::Path) -> (Core, broadcast::Sender<Value>) {
        let id = sparewall_config::identity::Identity {
            node: "fw1".into(),
            ssh_keys: vec![],
            password_hash: None,
            management: sparewall_config::identity::BootstrapPort {
                nic: "52:54:00:aa:00:01".into(),
                vlan: None,
                address: None,
                gateway: None,
                dns: vec![],
            },
        };
        let sys: Box<dyn sparewall_core::System> =
            Box::new(sparewall_core::system::Fake::default());
        let c =
            sparewall_core::Coordinator::new(sparewall_core::Store::open(dir).unwrap(), sys, id);
        let (events, _) = broadcast::channel(16);
        (Arc::new(std::sync::Mutex::new(c)), events)
    }

    fn set_secret(core: &Core, name: &str, value: &str) {
        core.lock()
            .unwrap()
            .secret_set(name, value.as_bytes(), SecretClass::Cluster)
            .unwrap();
    }

    fn pebble_cert(provider: &str, credentials: &str, options: Value) -> Certificate {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} not set"));
        serde_json::from_value(serde_json::json!({
            "names": ["fw.example.test", "vpn.example.test"],
            "acme": {
                "directory": env("ACME_DIRECTORY"),
                "ca": std::fs::read_to_string(env("ACME_CA")).unwrap(),
                "dns": {"provider": provider, "credentials": credentials, "options": options}
            }
        }))
        .unwrap()
    }

    fn servable(issued: &Issued) {
        assert!(issued.chain_pem.contains("BEGIN CERTIFICATE"));
        assert!(issued.not_after > issued.not_before);
        Served::new("mgmt", issued).unwrap();
    }

    /// Issue a real certificate from Pebble, with challenges published to
    /// a BIND server by RFC 2136 (tests/acme/run.sh sets this up).
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "needs Pebble and BIND; run by tests/acme/run.sh"]
    async fn against_pebble() {
        let dir = tempfile::tempdir().unwrap();
        let (core, events) = acme_core(dir.path());
        set_secret(&core, "dns-tsig", &std::env::var("ACME_TSIG").unwrap());
        let cert = pebble_cert(
            "rfc2136",
            "secret:dns-tsig",
            serde_json::json!({"server": std::env::var("ACME_DNS").unwrap(), "zone": "example.test"}),
        );
        let issued = issue(&core, &events, "mgmt", &cert).await.unwrap();
        servable(&issued);
        // A second order reuses the stored account.
        issue(&core, &events, "mgmt", &cert).await.unwrap();
    }

    /// Pebble fetches the http-01 answers from port 5002 (`httpPort` in its
    /// shipped configuration), which needs no privileges.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "needs Pebble and BIND; run by tests/acme/run.sh"]
    async fn against_pebble_by_http() {
        let dir = tempfile::tempdir().unwrap();
        let (core, events) = acme_core(dir.path());
        let mut cert = pebble_cert("unused", "secret:unused", serde_json::json!({}));
        let acme = cert.acme.as_mut().unwrap();
        (acme.challenge, acme.dns) = (Some("http-01".into()), None);
        // The port opens for a certificate of the running configuration.
        let e = issue_by_http(&core, &events, &cert, 5002)
            .await
            .unwrap_err();
        assert!(
            e.contains("no certificate of the running configuration"),
            "{e}"
        );
        let yaml = include_str!("../../../examples/standalone.yaml");
        let doc = sparewall_config::parse(yaml, sparewall_config::Format::Yaml).unwrap();
        let mut doc = sparewall_config::to_value(&doc);
        sparewall_config::merge_patch(
            &mut doc,
            &serde_json::json!({"forwards": null, "tls": {"certificates": {"edge": cert}}}),
        );
        core.lock()
            .unwrap()
            .apply(
                doc,
                &sparewall_core::ApplyOptions {
                    author: "test".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let issued = issue_by_http(&core, &events, &cert, 5002).await.unwrap();
        servable(&issued);
        // Nothing listens once it's done.
        std::net::TcpListener::bind(("0.0.0.0", 5002)).unwrap();
        // Names that weren't proven before, and a port the CA doesn't ask.
        cert.names = vec!["elsewhere.example.test".into()];
        let e = issue_by_http(&core, &events, &cert, 5003)
            .await
            .unwrap_err();
        assert!(
            e.contains("http-01 check failed: elsewhere.example.test:"),
            "{e}"
        );
        assert!(e.contains("port 80 there has to be reachable"), "{e}");
        std::net::TcpListener::bind(("0.0.0.0", 5003)).unwrap();
    }

    /// The same through lego (its RFC 2136 provider, `dnsupdate`), in the
    /// image `SPAREWALL_LEGO_IMAGE` names.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "needs Pebble, BIND and the lego image; run by tests/acme/run.sh"]
    async fn against_pebble_with_lego() {
        let dir = tempfile::tempdir().unwrap();
        let (core, events) = acme_core(dir.path());
        let tsig = std::env::var("ACME_TSIG").unwrap();
        let mut parts = tsig.splitn(3, ':');
        let (alg, key, secret) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        set_secret(
            &core,
            "lego-dns",
            &format!(
                "DNSUPDATE_TSIG_KEY={key}\nDNSUPDATE_TSIG_SECRET={secret}\nDNSUPDATE_TSIG_ALGORITHM={alg}.\n"
            ),
        );
        let dns = std::env::var("ACME_DNS").unwrap();
        let cert = pebble_cert(
            "dnsupdate",
            "secret:lego-dns",
            serde_json::json!({
                "DNSUPDATE_NAMESERVER": dns,
                "DNSUPDATE_ZONES": "example.test",
                "LEGO_DNS_RESOLVERS": dns,
                // The zone's NS record names port 53; BIND listens on 5353.
                "LEGO_DNS_PROPAGATION_WAIT": "2s",
            }),
        );
        let issued = issue(&core, &events, "mgmt", &cert).await.unwrap();
        servable(&issued);
        // A renewal reuses lego's account.
        let again = issue(&core, &events, "mgmt", &cert).await.unwrap();
        assert_ne!(again.chain_pem, issued.chain_pem);
        assert!(
            std::fs::read_dir(dir.path().join("lego"))
                .unwrap()
                .all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".env")),
            "the environment file is gone"
        );
    }

    /// lego's command line and environment, with a fake lego.
    #[tokio::test(flavor = "current_thread")]
    async fn lego_gets_settings_and_credentials() {
        struct FakeLego(std::sync::Mutex<Vec<(Vec<String>, String)>>);
        impl Lego for FakeLego {
            fn run(
                &self,
                data: &std::path::Path,
                env_file: &std::path::Path,
                args: &[String],
            ) -> Result<(), String> {
                let env = std::fs::read_to_string(env_file).unwrap();
                self.0.lock().unwrap().push((args.to_vec(), env));
                let key = rcgen::KeyPair::generate().unwrap();
                let p = rcgen::CertificateParams::new(vec!["fw.example.org".into()]).unwrap();
                let certs = data.join("certificates");
                std::fs::write(certs.join("mgmt.crt"), p.self_signed(&key).unwrap().pem()).unwrap();
                std::fs::write(certs.join("mgmt.key"), key.serialize_pem()).unwrap();
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (core, events) = acme_core(dir.path());
        set_secret(
            &core,
            "gcloud",
            "# a service account\nGCE_SERVICE_ACCOUNT={\"k\":1}\n",
        );
        set_secret(&core, "eab", "c2VjcmV0");
        let cert: Certificate = serde_json::from_value(serde_json::json!({
            "names": ["fw.example.org", "*.lan.example.org"],
            "acme": {
                "directory": "https://acme.example/dir",
                "email": "ops@example.org",
                "ca": "-----BEGIN CERTIFICATE-----\n",
                "eab": {"kid": "k1", "hmac": "secret:eab"},
                "dns": {
                    "provider": "gcloud",
                    "credentials": "secret:gcloud",
                    "options": {"GCE_PROJECT": "fw-dns"}
                }
            }
        }))
        .unwrap();
        let lego = Arc::new(FakeLego(Default::default()));
        let issued = issue_with_lego(&core, &events, "mgmt", &cert, lego.clone())
            .await
            .unwrap();
        assert_eq!(issued.names, cert.names);
        let (args, env) = lego.0.lock().unwrap()[0].clone();
        let arg = |flag: &str| {
            args.iter()
                .enumerate()
                .filter(|(_, a)| *a == flag)
                .map(|(i, _)| args[i + 1].as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(arg("--dns"), ["gcloud"]);
        assert_eq!(arg("--server"), ["https://acme.example/dir"]);
        assert_eq!(arg("--cert.name"), ["mgmt"]);
        assert_eq!(arg("--email"), ["ops@example.org"]);
        assert_eq!(arg("--domains"), ["fw.example.org", "*.lan.example.org"]);
        assert!(args.contains(&"--renew-force".to_string()));
        let mut env: Vec<&str> = env.lines().collect();
        env.sort();
        assert_eq!(
            env,
            [
                "GCE_PROJECT=fw-dns",
                "GCE_SERVICE_ACCOUNT={\"k\":1}",
                "LEGO_CA_CERTIFICATES=/data/ca.pem",
                "LEGO_EAB=true",
                "LEGO_EAB_HMAC=c2VjcmV0",
                "LEGO_EAB_KID=k1",
            ]
        );
        // The credentials do not outlive the run.
        let left: Vec<String> = std::fs::read_dir(dir.path().join("lego"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(left.iter().all(|f| !f.starts_with(".env")), "{left:?}");
        // A name that could leave the data directory never reaches a path,
        // even past validation (#38 review).
        let e = issue_with_lego(&core, &events, "../../etc/environment", &cert, lego.clone())
            .await
            .unwrap_err();
        assert!(e.contains("not a valid certificate name"), "{e}");
        assert_eq!(lego.0.lock().unwrap().len(), 1, "lego did not run");
        // A credential that is not KEY=value lines is refused before lego runs.
        set_secret(&core, "gcloud", "just a token");
        let e = issue_with_lego(&core, &events, "mgmt", &cert, lego.clone())
            .await
            .unwrap_err();
        assert!(e.contains("KEY=value"), "{e}");
    }

    #[test]
    fn reads_validity() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["fw.example.org".into()]).unwrap();
        p.not_before = rcgen::date_time_ymd(2026, 1, 1);
        p.not_after = rcgen::date_time_ymd(2026, 4, 1);
        let pem = p.self_signed(&key).unwrap().pem();
        let (a, b) = validity(&pem).unwrap();
        assert_eq!(b - a, 90 * 86_400);
    }

    /// A zone that records every operation. `set_fails`/`delete_fails`
    /// name records whose update errors; a record appears to `txt` only
    /// after `visible_after` reads (never if absent).
    #[derive(Default)]
    struct FakeDns {
        set_fails: Vec<&'static str>,
        delete_fails: Vec<&'static str>,
        visible_after: std::collections::HashMap<&'static str, usize>,
        values: std::sync::Mutex<std::collections::HashMap<String, String>>,
        reads: std::sync::Mutex<std::collections::HashMap<String, usize>>,
        log: std::sync::Mutex<Vec<String>>,
    }

    impl DnsZone for FakeDns {
        fn set_txt(&self, record: &str, value: &str) -> Result<(), String> {
            self.log.lock().unwrap().push(format!("set {record}"));
            // A failed update may still have been applied.
            self.values
                .lock()
                .unwrap()
                .insert(record.into(), value.into());
            if self.set_fails.contains(&record) {
                return Err("nsupdate: SERVFAIL".into());
            }
            Ok(())
        }
        fn delete_txt(&self, record: &str) -> Result<(), String> {
            self.log.lock().unwrap().push(format!("delete {record}"));
            if self.delete_fails.contains(&record) {
                return Err("nsupdate: REFUSED".into());
            }
            self.values.lock().unwrap().remove(record);
            Ok(())
        }
        fn txt(&self, record: &str) -> Result<Vec<String>, String> {
            let mut reads = self.reads.lock().unwrap();
            let n = reads.entry(record.into()).or_default();
            *n += 1;
            match self.visible_after.get(record) {
                Some(after) if *n > *after => Ok(self
                    .values
                    .lock()
                    .unwrap()
                    .get(record)
                    .cloned()
                    .into_iter()
                    .collect()),
                _ => Ok(vec![]),
            }
        }
        fn server(&self) -> &str {
            "ns.example:53"
        }
    }

    const FAST: Propagation = Propagation {
        attempts: 5,
        every: Duration::from_millis(1),
    };

    fn log(d: &FakeDns) -> Vec<String> {
        d.log.lock().unwrap().clone()
    }

    /// #12: every challenge record published is removed afterwards, also
    /// when a later one fails to appear or its update fails, and one
    /// failed removal does not stop the others.
    #[tokio::test]
    async fn challenge_records_are_always_removed() {
        let (a, b) = ("_acme-challenge.a.example", "_acme-challenge.b.example");

        // a appears after two reads; b never does.
        let dns = Arc::new(FakeDns {
            visible_after: [(a, 2)].into(),
            ..Default::default()
        });
        let e = with_challenges(dns.clone(), FAST, async |ch| {
            ch.publish(a, "va").await?;
            ch.publish(b, "vb").await?;
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(e, format!("{b} did not appear on ns.example:53"));
        assert_eq!(dns.reads.lock().unwrap()[b], 5);
        assert_eq!(
            log(&dns)[2..],
            [format!("delete {a}"), format!("delete {b}")]
        );
        assert!(dns.values.lock().unwrap().is_empty());

        // An update that reports failure is removed too.
        let dns = Arc::new(FakeDns {
            set_fails: vec![a],
            ..Default::default()
        });
        let r = with_challenges(dns.clone(), FAST, async |ch| ch.publish(a, "va").await).await;
        assert_eq!(r, Err("nsupdate: SERVFAIL".into()));
        assert_eq!(log(&dns), [format!("set {a}"), format!("delete {a}")]);
        assert!(dns.values.lock().unwrap().is_empty());

        // A removal that fails does not stop the next.
        let dns = Arc::new(FakeDns {
            delete_fails: vec![a],
            visible_after: [(a, 0), (b, 0)].into(),
            ..Default::default()
        });
        // A later step of the order fails (the CA rejects it).
        let r: Result<(), String> = with_challenges(dns.clone(), FAST, async |ch| {
            ch.publish(a, "va").await?;
            ch.publish(b, "vb").await?;
            Err("order is Invalid".into())
        })
        .await;
        assert_eq!(r, Err("order is Invalid".into()));
        assert_eq!(
            log(&dns)[2..],
            [format!("delete {a}"), format!("delete {b}")]
        );
        assert_eq!(dns.values.lock().unwrap().keys().collect::<Vec<_>>(), [a]);
    }
}
