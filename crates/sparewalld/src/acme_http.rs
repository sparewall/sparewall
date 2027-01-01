//! Answering ACME http-01 challenges (#610).
//!
//! The CA fetches `http://<name>/.well-known/acme-challenge/<token>` from
//! port 80 of the WAN address. Nothing listens there but while an order
//! waits for it: [`with_answers`] listens, and lets port 80 in from the
//! WAN by an element in an nft set that the ruleset's one rule matches.
//! The element expires unless it's set again, so the port closes by itself
//! should this process end in the middle of an order.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast};

use crate::listeners::{bind, no_ipv6};
use crate::service::{Core, with_core_raw};

/// Where CAs look: fixed by RFC 8555.
pub const PORT: u16 = 80;
const PATH: &str = "/.well-known/acme-challenge/";
/// How often the port is opened again: an apply meanwhile loads a ruleset
/// with the set empty. Well within the element's timeout.
const REOPEN: Duration = Duration::from_secs(10);
/// The longest an order has the port open: a CA that stops answering must
/// not keep it so.
const LONGEST_ORDER: Duration = Duration::from_secs(5 * 60);
/// A CA asks from a few places at once; anyone may while the port is open.
const AT_ONCE: usize = 32;
const PATIENCE: Duration = Duration::from_secs(5);
/// The longest request read.
const LONGEST: usize = 4096;

/// The answers of one order, by token.
#[derive(Clone, Default)]
pub struct Answers(Arc<Mutex<BTreeMap<String, String>>>);

impl Answers {
    pub fn put(&self, token: &str, answer: &str) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(token.to_string(), answer.to_string());
    }

    /// The reply to a request's first line: the answer, or nothing else.
    fn reply(&self, line: &str) -> String {
        let mut w = line.split(' ');
        let found = match (w.next(), w.next()) {
            (Some("GET"), Some(path)) => path.strip_prefix(PATH).and_then(|t| {
                let a = self.0.lock().unwrap_or_else(|p| p.into_inner());
                a.get(t).cloned()
            }),
            _ => None,
        };
        let (status, body) = match &found {
            Some(a) => ("200 OK", a.as_str()),
            None => ("404 Not Found", ""),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    async fn serve(&self, mut s: TcpStream) -> io::Result<()> {
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        // To the end of the headers: closing with some unread would reset
        // the connection, and the answer with it.
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await?;
            if n == 0 || head.len() + n > LONGEST {
                return Ok(());
            }
            head.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&head);
        let reply = self.reply(text.lines().next().unwrap_or_default());
        s.write_all(reply.as_bytes()).await?;
        s.shutdown().await
    }

    async fn listen(self, on: TcpListener) {
        let free = Arc::new(Semaphore::new(AT_ONCE));
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let Ok(permit) = free.clone().acquire_owned().await else {
                return;
            };
            while tasks.try_join_next().is_some() {}
            match on.accept().await {
                Ok((s, _)) => {
                    let me = self.clone();
                    tasks.spawn(async move {
                        let _ = tokio::time::timeout(PATIENCE, me.serve(s)).await;
                        drop(permit);
                    });
                }
                // Out of file descriptors, say: not in a tight loop.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
}

/// Every address, IPv6 too where the node has it: which one a name leads
/// to isn't known here, and the ruleset says from where it's reached.
fn socket(port: u16) -> Result<TcpListener, String> {
    bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))
        .or_else(|e| {
            if no_ipv6(&e) {
                bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            } else {
                Err(e)
            }
        })
        .map_err(|e| format!("cannot listen on port {port} for the challenge: {e}"))
}

async fn set_open(
    core: &Core,
    events: &broadcast::Sender<Value>,
    open: bool,
) -> Result<(), String> {
    with_core_raw(core, events, move |c| c.acme_http(open))
        .await
        .map_err(|e| e.to_string())
}

/// Close the port, should an earlier run have ended with it open.
pub async fn close(core: &Core, events: &broadcast::Sender<Value>) {
    if let Err(e) = set_open(core, events, false).await {
        tracing::warn!(error = %e, "cannot close port 80 after a certificate order; it closes by itself within a minute");
    }
}

/// Run `f` with port `port` listening and open from the WAN, and close it
/// again however `f` ended.
pub async fn with_answers<T>(
    core: &Core,
    events: &broadcast::Sender<Value>,
    port: u16,
    f: impl AsyncFnOnce(&Answers) -> Result<T, String>,
) -> Result<T, String> {
    let answers = Answers::default();
    let on = socket(port)?;
    // Dropped, and so stopped, on every way out.
    let mut listening = tokio::task::JoinSet::new();
    listening.spawn(answers.clone().listen(on));
    let result = match set_open(core, events, true).await {
        Ok(()) => {
            tracing::info!("port 80 is open from the WAN for a certificate order");
            keep_open(async || set_open(core, events, true).await, f(&answers)).await
        }
        Err(e) => Err(format!("cannot open port 80 for the challenge: {e}")),
    };
    close(core, events).await;
    listening.shutdown().await;
    result
}

/// Run `order` to its end, or for [`LONGEST_ORDER`], opening the port again
/// with `open` meanwhile. None of those is still under way when this
/// returns: it runs on a thread of its own, dropped or not, and would open
/// the port after the caller closed it.
async fn keep_open<T>(
    open: impl AsyncFn() -> Result<(), String>,
    order: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let order = tokio::time::timeout(LONGEST_ORDER, order);
    tokio::pin!(order);
    loop {
        tokio::select! {
            r = &mut order => {
                return r.unwrap_or_else(|_| {
                    Err(format!(
                        "the CA did not finish the order within {} minutes",
                        LONGEST_ORDER.as_secs() / 60
                    ))
                });
            }
            () = tokio::time::sleep(REOPEN) => {}
        }
        // Not in the select, which would drop it when the order ends.
        if let Err(e) = open().await {
            tracing::warn!(error = %e, "cannot keep port 80 open for a certificate order");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn ask(port: u16, request: &str) -> String {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut got = String::new();
        s.read_to_string(&mut got).await.unwrap();
        got
    }

    /// An order the CA never finishes ends, and so the port closes.
    #[tokio::test(start_paused = true)]
    async fn an_order_ends_when_the_ca_stalls() {
        let opened = Mutex::new(0);
        let started = tokio::time::Instant::now();
        let e = keep_open(
            async || {
                *opened.lock().unwrap() += 1;
                Ok(())
            },
            std::future::pending::<Result<(), String>>(),
        )
        .await
        .unwrap_err();
        assert!(e.contains("within 5 minutes"), "{e}");
        assert_eq!(started.elapsed(), LONGEST_ORDER);
        assert!((28..=30).contains(&*opened.lock().unwrap()));
    }

    /// Opening the port again, once begun, is over before the order's end
    /// is reported, so that closing comes last, as it does behind a slow
    /// apply that holds the coordinator.
    #[tokio::test(start_paused = true)]
    async fn nothing_opens_the_port_after_the_order() {
        let log = Arc::new(Mutex::new(vec![]));
        let r = keep_open(
            async || {
                let log = log.clone();
                // As with_core_raw does: dropping the wait doesn't stop it.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(7)).await;
                    log.lock().unwrap().push("open");
                })
                .await
                .map_err(|e| e.to_string())
            },
            async {
                tokio::time::sleep(REOPEN + Duration::from_secs(2)).await;
                Ok("issued")
            },
        )
        .await;
        log.lock().unwrap().push("close");
        assert_eq!(r, Ok("issued"));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(*log.lock().unwrap(), ["open", "close"]);
    }

    #[tokio::test]
    async fn only_a_challenge_is_answered() {
        let on = socket(0).unwrap();
        let port = on.local_addr().unwrap().port();
        let a = Answers::default();
        a.put("tok", "tok.thumb");
        let mut t = tokio::task::JoinSet::new();
        t.spawn(a.listen(on));
        let get = |p: &str| format!("GET {p} HTTP/1.1\r\nHost: fw.example.org\r\n\r\n");
        let r = ask(port, &get("/.well-known/acme-challenge/tok")).await;
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
        assert!(r.ends_with("\r\n\r\ntok.thumb"), "{r}");
        for p in [
            "/",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/other",
            "/.well-known/acme-challenge/../acme-challenge/tok",
            "//.well-known/acme-challenge/tok",
        ] {
            let r = ask(port, &get(p)).await;
            assert!(
                r.starts_with("HTTP/1.1 404 ") && r.ends_with("\r\n\r\n"),
                "{p}: {r}"
            );
        }
        let post = "POST /.well-known/acme-challenge/tok HTTP/1.1\r\n\r\n";
        assert!(ask(port, post).await.starts_with("HTTP/1.1 404 "));
        // One too long gets nothing.
        assert_eq!(ask(port, &"x".repeat(LONGEST + 1)).await, "");
    }
}
