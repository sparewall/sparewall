//! Serving Varlink connections side by side.
//!
//! zlink's `Server` handles one method call at a time across all its
//! connections, so a call that waits on the network (a peer push, `sync
//! --from`, an upgrade plan) would hold up every other client. Here each
//! connection gets a server of its own, with its own instance of the
//! service; calls on one connection still run in order.

use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::net::UnixListener;
use zlink::tokio::unix::Stream;

/// How long to wait before accepting again after it failed: out of
/// descriptors (#622), it would only fail again at once.
pub const ACCEPT_RETRY: Duration = Duration::from_secs(1);

/// Accept connections on `listener` and serve each with a service from
/// `service` (a clone of one, or one with per-connection state), `limit`
/// at once. Past that, new ones wait in the listen backlog until one
/// closes. Never returns: a failed accept is logged and tried again.
pub async fn serve<S>(
    listener: UnixListener,
    limit: usize,
    service: impl Fn() -> S,
) -> std::convert::Infallible
where
    S: zlink::Service<Stream>,
{
    // Server::run is not Send, so the connections are driven here
    // rather than spawned.
    let mut conns = FuturesUnordered::new();
    let mut retry_at = None;
    loop {
        tokio::select! {
            r = async {
                // Not a sleep in the handler: that would hold up the
                // connections being served.
                if let Some(at) = retry_at {
                    tokio::time::sleep_until(at).await;
                }
                listener.accept().await
            }, if conns.len() < limit => {
                let stream = match r {
                    Ok((s, _)) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot accept a Varlink connection; trying again");
                        retry_at = Some(tokio::time::Instant::now() + ACCEPT_RETRY);
                        continue;
                    }
                };
                retry_at = None;
                match Stream::try_from(stream) {
                    Ok(s) => conns.push(
                        zlink::Server::new(zlink::ReadyListener::new(s), service()).run(),
                    ),
                    Err(e) => tracing::debug!(error = %e, "dropping a Varlink connection"),
                }
            }
            Some(r) = conns.next(), if !conns.is_empty() => {
                if let Err(e) = r {
                    tracing::debug!(error = %e, "Varlink connection ended");
                }
            }
        }
    }
}

/// A listener for a `zlink::Server` of its own, which any failed accept
/// would end: it's logged and tried again instead (#622), as in [`serve`].
#[derive(Debug)]
pub struct Retrying(pub zlink::tokio::unix::Listener);

impl zlink::Listener for Retrying {
    type Socket = Stream;

    async fn accept(&mut self) -> zlink::Result<Option<zlink::Connection<Stream>>> {
        loop {
            match self.0.accept().await {
                Ok(c) => return Ok(c),
                Err(e) => {
                    tracing::warn!(error = %e, "cannot accept a peer service connection; trying again");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use zlink::introspect::{self, CustomType};

    use super::*;

    #[derive(Debug, Clone, Serialize, Deserialize, CustomType)]
    struct Done {
        ok: bool,
    }

    #[derive(Debug, Clone, PartialEq, zlink::ReplyError, introspect::ReplyError)]
    #[zlink(interface = "org.sparewall.Test")]
    enum TestError {
        Never,
    }

    #[derive(Clone)]
    struct Slow;

    #[zlink::interface("org.sparewall.Test", types = [Done])]
    impl Slow {
        async fn wait(&self) -> Done {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Done { ok: true }
        }
        async fn ping(&self) -> Done {
            Done { ok: true }
        }
    }

    #[derive(Clone, zlink::Service)]
    #[zlink(
        vendor = "Sparewall",
        product = "test",
        version = "0",
        url = "https://sparewall.org"
    )]
    struct SlowService(Slow);

    #[zlink::proxy("org.sparewall.Test")]
    trait TestProxy {
        async fn wait(&mut self) -> zlink::Result<Result<Done, TestError>>;
        async fn ping(&mut self) -> zlink::Result<Result<Done, TestError>>;
    }

    /// A call that waits must not delay another client's call (#36).
    #[tokio::test(flavor = "current_thread")]
    async fn a_waiting_call_does_not_block_another_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve(listener, usize::MAX, || SlowService(Slow));
        let clients = async {
            let mut a = zlink::tokio::unix::connect(&path).await.unwrap();
            let mut b = zlink::tokio::unix::connect(&path).await.unwrap();
            let waiting = a.wait();
            let quick = async {
                // Let the waiting call reach the server first.
                tokio::time::sleep(Duration::from_millis(100)).await;
                tokio::time::timeout(Duration::from_secs(5), b.ping()).await
            };
            tokio::select! {
                _ = waiting => panic!("the waiting call returned early"),
                r = quick => r.expect("ping waited behind the other connection's call"),
            }
        };
        tokio::select! {
            never = server => match never {},
            r = clients => assert!(r.unwrap().unwrap().ok),
        }
    }

    /// #622: past the limit a connection waits, and is served once
    /// another closes.
    #[tokio::test(flavor = "current_thread")]
    async fn connections_past_the_limit_wait() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve(listener, 1, || SlowService(Slow));
        let clients = async {
            let mut a = zlink::tokio::unix::connect(&path).await.unwrap();
            assert!(a.ping().await.unwrap().unwrap().ok);
            let mut b = zlink::tokio::unix::connect(&path).await.unwrap();
            let mut waiting = std::pin::pin!(b.ping());
            tokio::time::timeout(Duration::from_millis(200), &mut waiting)
                .await
                .expect_err("served past the limit");
            assert!(a.ping().await.unwrap().unwrap().ok);
            drop(a);
            let r = tokio::time::timeout(Duration::from_secs(5), waiting).await;
            assert!(r.expect("not served after one closed").unwrap().unwrap().ok);
        };
        tokio::select! {
            never = server => match never {},
            () = clients => {}
        }
    }

    /// A method without parameters takes a call with them empty or left
    /// out: the web API's gateway always sends them.
    #[tokio::test(flavor = "current_thread")]
    async fn empty_or_omitted_parameters() {
        #[derive(Debug, Serialize)]
        struct Raw {
            method: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            parameters: Option<serde_json::Value>,
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = serve(listener, usize::MAX, || SlowService(Slow));
        let clients = async {
            let mut c = zlink::tokio::unix::connect(&path).await.unwrap();
            for parameters in [Some(serde_json::json!({})), None] {
                let call = zlink::Call::new(Raw {
                    method: "org.sparewall.Test.Ping",
                    parameters,
                });
                let (r, _) = c
                    .call_method::<_, Done, TestError>(&call, vec![])
                    .await
                    .unwrap();
                assert!(r.unwrap().into_parameters().unwrap().ok);
            }
        };
        tokio::select! {
            never = server => match never {},
            () = clients => {}
        }
    }
}
