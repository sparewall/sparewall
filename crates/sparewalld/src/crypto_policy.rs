//! The host's crypto policy (#499). Fedora's system-wide policy decides
//! the key exchange of sshd (admin logins, the CLI, pairing), of OpenSSL
//! (the host's own TLS clients) and of GnuTLS (chrony's NTS key
//! exchange). Every policy Fedora ships offers ML-KEM hybrids first, so
//! a recording of that traffic stays safe from a future quantum computer;
//! the `NO-PQ` subpolicy, or a custom one, takes them away. Health says
//! so, by what each library's generated configuration asks for rather
//! than by the policy's name. That the libraries in the image implement
//! what it asks for is checked when the image is built (boot-test).

use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

pub const CHECK: &str = "crypto-policy";
const ROUND: Duration = Duration::from_secs(600);
const DIR: &str = "/etc/crypto-policies";

/// A library the policy configures: its back-end file, how to tell
/// whether that offers an ML-KEM key exchange, and what relies on it.
struct Backend {
    file: &'static str,
    offers: fn(&str) -> bool,
    what: &'static str,
}

/// The value of each line `key<sep>value`, by key, case ignored.
fn values<'a>(text: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    text.lines().filter_map(move |l| {
        let l = l.trim();
        let rest = l.get(..key.len())?;
        if !rest.eq_ignore_ascii_case(key) {
            return None;
        }
        let v = l[key.len()..].trim_start();
        let v = v.strip_prefix('=').unwrap_or(v);
        Some(v.trim())
    })
}

fn mlkem(v: &str) -> bool {
    v.to_ascii_lowercase().contains("mlkem")
}

const BACKENDS: &[Backend] = &[
    Backend {
        file: "opensshserver.config",
        // sshd uses the first KexAlgorithms line.
        offers: |t| {
            values(t, "KexAlgorithms")
                .next()
                .is_some_and(|v| v.split(',').any(mlkem))
        },
        what: "SSH (admin logins, the CLI, pairing)",
    },
    Backend {
        file: "opensslcnf.config",
        // Groups = *?X25519MLKEM768:...; `?` marks one OpenSSL skips if it
        // lacks it. This reads what the policy asks for: that the image's
        // OpenSSL has ML-KEM (OpenSSL 3.5 on) is boot-test's to check,
        // with a handshake under this configuration.
        offers: |t| {
            values(t, "Groups").any(|v| {
                v.split([':', '/'])
                    .any(|g| mlkem(g.trim_start_matches(['*', '?'])))
            })
        },
        what: "the host's OpenSSL clients",
    },
    Backend {
        file: "gnutls.config",
        offers: |t| values(t, "tls-enabled-group").any(mlkem),
        what: "GnuTLS (chrony's NTS key exchange)",
    },
];

/// Health from the policy's name and each back-end's text (None: not
/// readable).
pub fn assess(policy: &str, texts: &[Option<String>]) -> Check {
    let mut lost = Vec::new();
    let mut unread = Vec::new();
    for (b, t) in BACKENDS.iter().zip(texts) {
        match t {
            Some(t) if (b.offers)(t) => {}
            Some(_) => lost.push(b.what),
            None => unread.push(b.file),
        }
    }
    let policy = if policy.is_empty() { "unknown" } else { policy };
    if !lost.is_empty() {
        return Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "the host's crypto policy ({policy}) offers no post-quantum (ML-KEM) key exchange to {}: \
                 traffic recorded now could be decrypted by a future quantum computer. \
                 `update-crypto-policies --set DEFAULT` restores it",
                lost.join(", ")
            ),
        );
    }
    if !unread.is_empty() {
        return Check::new(
            CHECK,
            Level::Degraded,
            format!(
                "cannot read the crypto policy's {} under {DIR}/back-ends",
                unread.join(", ")
            ),
        );
    }
    Check::new(
        CHECK,
        Level::Ok,
        format!("{policy}: post-quantum (ML-KEM) key exchange for SSH, OpenSSL and GnuTLS"),
    )
}

/// The check, or none on a host without system-wide crypto policies.
fn current(dir: &Path) -> Vec<Check> {
    if !dir.is_dir() {
        return vec![];
    }
    let policy = std::fs::read_to_string(dir.join("state/current")).unwrap_or_default();
    let texts: Vec<Option<String>> = BACKENDS
        .iter()
        .map(|b| std::fs::read_to_string(dir.join("back-ends").join(b.file)).ok())
        .collect();
    vec![assess(policy.trim(), &texts)]
}

pub async fn crypto_policy_loop(core: Core, events: broadcast::Sender<Value>) {
    loop {
        let checks = tokio::task::spawn_blocking(|| current(Path::new(DIR)))
            .await
            .unwrap_or_default();
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks(CHECK, checks);
            Ok(())
        })
        .await;
        tokio::time::sleep(ROUND).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fedora 45's DEFAULT, cut down.
    const SSHD: &str = "Ciphers aes256-gcm@openssh.com\n\
        GSSAPIKexAlgorithms gss-curve25519-sha256-\n\
        KexAlgorithms mlkem768x25519-sha256,mlkem768nistp256-sha256,curve25519-sha256\n";
    const OPENSSL: &str = "CipherString = @SECLEVEL=2:kEECDH\n\
        Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768/*?X25519:?secp256r1\n";
    const GNUTLS: &str = "[overrides]\n\
        tls-enabled-group = GROUP-X25519-MLKEM768\n\
        tls-enabled-group = GROUP-X25519\n";
    /// DEFAULT:NO-PQ, as far as it matters.
    const SSHD_NO_PQ: &str = "GSSAPIKexAlgorithms gss-curve25519-sha256-\n\
        KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n";
    const OPENSSL_NO_PQ: &str = "Groups = *?X25519:?secp256r1\n";
    const GNUTLS_NO_PQ: &str = "tls-enabled-group = GROUP-X25519\n";

    fn all(s: &str, o: &str, g: &str) -> Vec<Option<String>> {
        vec![Some(s.into()), Some(o.into()), Some(g.into())]
    }

    #[test]
    fn default_offers_ml_kem_everywhere() {
        let c = assess("DEFAULT", &all(SSHD, OPENSSL, GNUTLS));
        assert_eq!(c.level, Level::Ok, "{}", c.message);
        assert!(c.message.starts_with("DEFAULT:"), "{}", c.message);
    }

    #[test]
    fn no_pq_names_what_it_loses() {
        let c = assess(
            "DEFAULT:NO-PQ",
            &all(SSHD_NO_PQ, OPENSSL_NO_PQ, GNUTLS_NO_PQ),
        );
        assert_eq!(c.level, Level::Degraded);
        for what in [
            "DEFAULT:NO-PQ",
            "SSH (",
            "OpenSSL",
            "chrony",
            "--set DEFAULT",
        ] {
            assert!(c.message.contains(what), "{what}: {}", c.message);
        }
    }

    #[test]
    fn one_library_without_it_is_named_alone() {
        let c = assess("CUSTOM", &all(SSHD, OPENSSL, GNUTLS_NO_PQ));
        assert_eq!(c.level, Level::Degraded);
        assert!(c.message.contains("chrony"), "{}", c.message);
        assert!(!c.message.contains("SSH ("), "{}", c.message);
    }

    #[test]
    fn gssapi_kex_is_not_the_kex() {
        // GSSAPIKexAlgorithms is another option: no ML-KEM there or in
        // KexAlgorithms is no ML-KEM.
        let t = "GSSAPIKexAlgorithms mlkem-lookalike\nKexAlgorithms curve25519-sha256\n";
        assert!(!(BACKENDS[0].offers)(t));
    }

    #[test]
    fn an_unreadable_backend_is_degraded() {
        let c = assess("DEFAULT", &[Some(SSHD.into()), None, Some(GNUTLS.into())]);
        assert_eq!(c.level, Level::Degraded);
        assert!(c.message.contains("opensslcnf.config"), "{}", c.message);
    }

    #[test]
    fn reads_a_policy_directory() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("state")).unwrap();
        std::fs::create_dir_all(d.path().join("back-ends")).unwrap();
        std::fs::write(d.path().join("state/current"), "DEFAULT\n").unwrap();
        for (f, t) in [
            ("opensshserver.config", SSHD),
            ("opensslcnf.config", OPENSSL),
            ("gnutls.config", GNUTLS),
        ] {
            std::fs::write(d.path().join("back-ends").join(f), t).unwrap();
        }
        let c = current(d.path());
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].level, Level::Ok, "{}", c[0].message);
        assert!(current(&d.path().join("absent")).is_empty());
    }
}
