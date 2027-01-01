//! Failed logins by the address they come from (#667): after
//! [`LIMIT`] of them in [`WINDOW`], an address can't log in with a
//! password for [`BLOCK`]. Only logins are refused: the address's open
//! sessions and API tokens go on working. The coordinator, which doesn't
//! see addresses, slows guessing at one user from many of them.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const LIMIT: u32 = 5;
const WINDOW: Duration = Duration::from_secs(15 * 60);
const BLOCK: Duration = Duration::from_secs(15 * 60);
/// Addresses remembered at once. Past it, one is forgotten: one that isn't
/// blocked if there is any, and the one whose failures end first.
const ADDRESSES: usize = 10_000;

#[derive(Debug)]
struct Entry {
    /// Wrong passwords since `since`.
    failed: u32,
    since: Instant,
    /// Logins whose password is being checked.
    checking: u32,
    blocked_until: Option<Instant>,
}

impl Entry {
    /// When its failures no longer count.
    fn ends(&self) -> Instant {
        self.blocked_until.unwrap_or(self.since + WINDOW)
    }
}

type Entries = HashMap<IpAddr, Entry>;

/// The addresses with failed logins, shared by every connection.
#[derive(Clone, Default)]
pub struct Logins(Arc<Mutex<Entries>>);

/// A login whose password is being checked. It counts as failed unless
/// [`Attempt::not_wrong`] says otherwise, also when the client goes away
/// before the answer.
pub struct Attempt {
    logins: Logins,
    from: IpAddr,
    wrong: bool,
}

/// The address as it's counted: IPv6 by /64, since one device can use any
/// address in it.
fn counted(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let net = u128::from(a) >> 64 << 64;
            IpAddr::V6(Ipv6Addr::from(net))
        }
        v4 => v4,
    }
}

fn shown(from: IpAddr) -> String {
    match from {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("{a}/64"),
    }
}

/// The client in the coordinator's `Forwarded` header (RFC 7239), which it
/// puts in place of any the client sent.
pub fn client(forwarded: &str) -> Option<IpAddr> {
    let node = forwarded.split(';').find_map(|p| p.strip_prefix("for="))?;
    node.trim_matches(|c| matches!(c, '"' | '[' | ']'))
        .parse()
        .ok()
}

impl Logins {
    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Start a login from `ip`, or say how long it has to wait. Logins
    /// being checked count too, so many at once can't pass the limit.
    pub fn start(&self, ip: IpAddr) -> Result<Attempt, Duration> {
        self.start_at(ip, Instant::now())
    }

    fn start_at(&self, ip: IpAddr, now: Instant) -> Result<Attempt, Duration> {
        let from = counted(ip);
        let mut m = self.entries();
        if !m.contains_key(&from) && m.len() >= ADDRESSES {
            m.retain(|_, e| e.checking > 0 || e.ends() > now);
            if m.len() >= ADDRESSES {
                // Never one with a login being checked, whose end would be
                // lost, or count for another entry of the same address.
                let k = m
                    .iter()
                    .filter(|(_, e)| e.checking == 0)
                    .min_by_key(|(_, e)| (e.blocked_until.is_some(), e.ends()))
                    .map(|(k, _)| *k);
                match k {
                    Some(k) => m.remove(&k),
                    None => return Err(Duration::from_secs(1)),
                };
            }
        }
        let e = m.entry(from).or_insert(Entry {
            failed: 0,
            since: now,
            checking: 0,
            blocked_until: None,
        });
        if e.ends() <= now {
            (e.failed, e.since, e.blocked_until) = (0, now, None);
        }
        if let Some(until) = e.blocked_until {
            return Err(until - now);
        }
        if e.failed + e.checking >= LIMIT {
            return Err(Duration::from_secs(1));
        }
        e.checking += 1;
        Ok(Attempt {
            logins: self.clone(),
            from,
            wrong: true,
        })
    }

    fn finish_at(&self, from: IpAddr, wrong: bool, now: Instant) {
        let mut m = self.entries();
        let Some(e) = m.get_mut(&from) else { return };
        e.checking = e.checking.saturating_sub(1);
        if wrong {
            e.failed += 1;
            let address = shown(from);
            if e.failed < LIMIT {
                tracing::info!(address, "a failed login");
            } else if e.blocked_until.is_none() {
                e.blocked_until = Some(now + BLOCK);
                tracing::warn!(
                    address,
                    "blocked logins from this address for {} minutes, after {LIMIT} failed ones",
                    BLOCK.as_secs() / 60
                );
            }
        } else if e.failed == 0 && e.checking == 0 {
            m.remove(&from);
        }
    }
}

impl Attempt {
    /// The password was right, or was never checked. Earlier failures
    /// still count: someone with an account of their own can't clear them
    /// by logging in between guesses at another's.
    pub fn not_wrong(mut self) {
        self.wrong = false;
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.logins.finish_at(self.from, self.wrong, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn fail(l: &Logins, from: &str) {
        drop(l.start(ip(from)).unwrap_or_else(|_| panic!("{from}")));
    }

    #[test]
    fn five_failures_block_an_address_for_a_while() {
        let l = Logins::default();
        for _ in 0..LIMIT {
            fail(&l, "192.0.2.7");
        }
        let wait = l.start(ip("192.0.2.7")).err().unwrap();
        assert!(wait <= BLOCK && wait > BLOCK - Duration::from_secs(60));
        // As the listener sees an IPv4 client, and another client.
        assert!(l.start(ip("::ffff:192.0.2.7")).is_err());
        assert!(l.start(ip("192.0.2.8")).is_ok());
        // It ends, and five more are allowed.
        let later = Instant::now() + BLOCK;
        let a: Vec<_> = (0..LIMIT)
            .map(|_| l.start_at(ip("192.0.2.7"), later).ok().unwrap())
            .collect();
        assert!(l.start_at(ip("192.0.2.7"), later).is_err());
        a.into_iter().for_each(Attempt::not_wrong);
    }

    #[test]
    fn failures_count_for_a_quarter_of_an_hour() {
        let l = Logins::default();
        for _ in 0..LIMIT - 1 {
            fail(&l, "192.0.2.7");
        }
        let later = Instant::now() + WINDOW;
        drop(l.start_at(ip("192.0.2.7"), later).ok().unwrap());
        assert!(l.start_at(ip("192.0.2.7"), later).is_ok());
    }

    #[test]
    fn a_login_that_works_leaves_the_failures() {
        let l = Logins::default();
        for _ in 0..LIMIT - 1 {
            fail(&l, "192.0.2.7");
            l.start(ip("192.0.2.7")).ok().unwrap().not_wrong();
        }
        fail(&l, "192.0.2.7");
        assert!(l.start(ip("192.0.2.7")).is_err());
        // One without failures isn't remembered.
        l.start(ip("192.0.2.8")).ok().unwrap().not_wrong();
        assert_eq!(l.entries().len(), 1);
    }

    #[test]
    fn logins_at_once_cannot_pass_the_limit() {
        let l = Logins::default();
        let a: Vec<_> = (0..LIMIT)
            .map(|_| l.start(ip("192.0.2.7")).ok().unwrap())
            .collect();
        assert!(l.start(ip("192.0.2.7")).is_err());
        drop(a);
        assert!(l.start(ip("192.0.2.7")).err().unwrap() > Duration::from_secs(60));
    }

    #[test]
    fn ipv6_counts_by_64() {
        let l = Logins::default();
        for i in 1..=LIMIT {
            fail(&l, &format!("2001:db8:0:1::{i}"));
        }
        assert!(l.start(ip("2001:db8:0:1:ffff::1")).is_err());
        assert!(l.start(ip("2001:db8:0:2::1")).is_ok());
        assert_eq!(shown(counted(ip("2001:db8:0:1::5"))), "2001:db8:0:1::/64");
    }

    /// Failures from many addresses can't use up memory, nor free one
    /// that's blocked: the ones that aren't make room.
    #[test]
    fn many_addresses_are_forgotten_first() {
        let l = Logins::default();
        for _ in 0..LIMIT {
            fail(&l, "192.0.2.7");
        }
        for i in 0..ADDRESSES as u32 + 100 {
            fail(
                &l,
                &IpAddr::from((0x0a00_0000 + i).to_be_bytes()).to_string(),
            );
        }
        assert_eq!(l.entries().len(), ADDRESSES);
        assert!(l.start(ip("192.0.2.7")).is_err());
    }

    /// A login being checked keeps its entry, whatever else comes.
    #[test]
    fn a_login_being_checked_is_not_forgotten() {
        let l = Logins::default();
        let held = l.start(ip("192.0.2.7")).ok().unwrap();
        for i in 0..ADDRESSES as u32 + 100 {
            fail(
                &l,
                &IpAddr::from((0x0a00_0000 + i).to_be_bytes()).to_string(),
            );
        }
        drop(held);
        assert_eq!(l.entries()[&ip("192.0.2.7")].failed, 1);
        // All of them busy: another waits, and nothing is forgotten.
        let l = Logins::default();
        let held: Vec<_> = (0..ADDRESSES as u32)
            .map(|i| l.start(IpAddr::from((0x0a00_0000 + i).to_be_bytes())))
            .collect();
        assert!(l.start(ip("192.0.2.7")).is_err());
        assert!(held.iter().all(Result::is_ok));
        assert_eq!(l.entries().len(), ADDRESSES);
    }

    #[test]
    fn the_client_is_the_coordinators_word() {
        assert_eq!(client("for=192.0.2.7;proto=https"), Some(ip("192.0.2.7")));
        assert_eq!(
            client("for=\"[2001:db8::1]\";proto=https"),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(client("proto=https"), None);
        assert_eq!(client("for=unknown"), None);
    }
}
