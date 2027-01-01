//! The restricted socket: role checks for unprivileged clients (#11;
//! design: "Roles", "Web UI and HTTP API").
//!
//! A client binds its connection to a token (`org.sparewall.Auth.Bind`)
//! before anything else. [`Guard`] wraps the service on every connection
//! of the socket and checks each call against the role [`needed`] for its
//! method before the service sees it, so a method missing from the table
//! is refused rather than open. The token is looked up again on each
//! call, and every [`RECHECK`] while a reply streams ([`Watched`]), so
//! revoking it or its expiry ends the connection's access.

use std::cell::{OnceCell, RefCell};
use std::fmt;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;

use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeSeed, IntoDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sparewall_api::FirewallError;
use sparewall_core::tokens::{self, Role};
use zlink::connection::{PeerInfo, Socket};
use zlink::service::{HandleResult, MethodReply, ReplyStreamItem};
use zlink::{Call, Service};

/// Who a restricted connection acts as, once bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// The token's name.
    pub name: String,
    pub role: Role,
    /// The token's SHA-256, to look it up again on each call.
    pub hash: String,
    /// A session's user; `None` for an API token.
    pub user: Option<String>,
}

impl Principal {
    pub fn of(t: &tokens::TokenInfo) -> Principal {
        Principal {
            name: t.name.clone(),
            role: t.role,
            hash: t.hash.clone(),
            user: t.user.clone(),
        }
    }

    /// As a generation's author and in the journal.
    pub fn describe(&self) -> String {
        match &self.user {
            Some(u) => u.clone(),
            None => format!("token {}", self.name),
        }
    }
}

/// A restricted connection's principal, shared by its [`Guard`] and the
/// service it wraps (which binds it). One per connection.
pub type Session = Arc<Mutex<Option<Principal>>>;

/// What a method needs on the restricted socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Open before binding: binding itself.
    Nothing,
    /// A bound token whose role allows this one.
    Role(Role),
}

#[cfg(test)]
impl Need {
    /// As the HTTP API's description shows it (`x-sparewall-role`).
    pub fn name(self) -> &'static str {
        match self {
            Need::Nothing => "none",
            Need::Role(r) => r.as_str(),
        }
    }
}

/// The HTTP API description's version: the API's, not a release's, so
/// the committed description changes only with the interfaces.
#[cfg(test)]
pub const OPENAPI_VERSION: &str = "0.1";

/// The role each method needs on the restricted socket; `None` for a
/// method it does not serve. Every method of the coordinator's
/// interfaces is listed (a test holds this to the interface
/// descriptions).
pub fn needed(method: &str) -> Option<Need> {
    use Role::*;
    let role = match method {
        "org.sparewall.Auth.Bind" | "org.sparewall.Auth.Login" => return Some(Need::Nothing),
        "org.sparewall.Auth.Logout" => Monitor,
        "org.varlink.service.GetInfo" | "org.varlink.service.GetInterfaceDescription" => Monitor,
        // History holds what /metrics shows a monitor token.
        "org.sparewall.Firewall.Health"
        | "org.sparewall.Metrics.Query"
        | "org.sparewall.Metrics.QueryRange" => Monitor,
        "org.sparewall.Firewall.Validate"
        | "org.sparewall.Firewall.GetConfig"
        | "org.sparewall.Firewall.Export"
        | "org.sparewall.Firewall.History"
        | "org.sparewall.Firewall.Status"
        | "org.sparewall.Firewall.Subscribe"
        | "org.sparewall.Upgrade.Check"
        // Read-only diagnostics (#181).
        | "org.sparewall.Diagnostics.Logs"
        | "org.sparewall.Diagnostics.FollowLogs"
        | "org.sparewall.Diagnostics.Hits"
        | "org.sparewall.Diagnostics.FollowHits"
        | "org.sparewall.Diagnostics.Neighbours"
        | "org.sparewall.Diagnostics.Discovered"
        | "org.sparewall.Diagnostics.Devices"
        | "org.sparewall.Diagnostics.Routes" => Viewer,
        "org.sparewall.Firewall.Apply"
        | "org.sparewall.Firewall.Merge"
        | "org.sparewall.Firewall.Patch"
        | "org.sparewall.Firewall.Confirm"
        | "org.sparewall.Firewall.Rollback"
        | "org.sparewall.Firewall.Sync"
        | "org.sparewall.Cluster.Failover"
        // Traffic from the node (#264).
        | "org.sparewall.Diagnostics.Ping"
        | "org.sparewall.Diagnostics.Traceroute"
        | "org.sparewall.Diagnostics.Lookup" => Operator,
        // The bundle carries the cluster secrets, and a client
        // configuration a peer's keys. A check that stays degraded until
        // seen (an SELinux denial) is an admin's to acknowledge.
        "org.sparewall.Firewall.Backup"
        // Other people's traffic (#265).
        | "org.sparewall.Diagnostics.Capture"
        | "org.sparewall.Firewall.AckHealth"
        | "org.sparewall.Firewall.VpnClientConfig"
        | "org.sparewall.Upgrade.Start"
        | "org.sparewall.Secrets.Set"
        | "org.sparewall.Secrets.List"
        | "org.sparewall.Secrets.Delete"
        | "org.sparewall.Secrets.CheckBackupPassword"
        | "org.sparewall.Auth.CreateToken"
        | "org.sparewall.Auth.ListTokens"
        | "org.sparewall.Auth.RevokeToken"
        | "org.sparewall.Auth.SetUser"
        | "org.sparewall.Auth.ListUsers"
        | "org.sparewall.Auth.RemoveUser" => Admin,
        _ => return None,
    };
    Some(Need::Role(role))
}

fn denied(role: &str, reason: impl Into<String>) -> FirewallError {
    FirewallError::PermissionDenied {
        role: role.into(),
        reason: Some(reason.into()),
    }
}

/// Wraps a service on one restricted connection.
#[derive(Clone)]
pub struct Guard<S> {
    inner: S,
    session: Session,
    /// The coordinator's state directory, where the tokens are.
    store: PathBuf,
}

impl<S> Guard<S> {
    pub fn new(inner: S, session: Session, store: PathBuf) -> Self {
        Guard {
            inner,
            session,
            store,
        }
    }

    /// Whether the connection may call `method`, logging calls that need
    /// an operator or more with their principal. For a method that needs
    /// a role, what to check again while its reply streams.
    fn check(&self, method: &str) -> Result<Option<Watch>, FirewallError> {
        let Some(need) = needed(method) else {
            return Err(denied(
                "none",
                format!("{method} is not available on this socket"),
            ));
        };
        let Need::Role(need) = need else {
            return Ok(None);
        };
        let mut session = self.session.lock().unwrap_or_else(|p| p.into_inner());
        let Some(p) = session.as_ref() else {
            return Err(denied(
                "none",
                "bind the connection to a token first (org.sparewall.Auth.Bind)",
            ));
        };
        if let Err(e) = still_allowed(&self.store, p, method, need) {
            if matches!(&e, FirewallError::PermissionDenied { role, .. } if role == "none") {
                *session = None;
            }
            return Err(e);
        }
        if need >= Role::Operator {
            tracing::info!(principal = p.describe(), method, "call");
        }
        Ok(Some(Watch {
            store: self.store.clone(),
            principal: p.clone(),
            method: method.into(),
            need,
        }))
    }
}

/// Whether `p`'s token still exists, and its role now allows `need`.
fn still_allowed(
    store: &Path,
    p: &Principal,
    method: &str,
    need: Role,
) -> Result<(), FirewallError> {
    let current = tokens::current(store, &p.hash).map_err(|e| FirewallError::ApplyFailed {
        message: e.to_string(),
    })?;
    let Some(t) = current else {
        tracing::info!(
            principal = p.describe(),
            method,
            "refused a call: the token is gone"
        );
        return Err(denied("none", "the token was revoked or has expired"));
    };
    if !t.role.allows(need) {
        tracing::info!(
            token = p.name,
            role = t.role.as_str(),
            method,
            "refused a call"
        );
        return Err(denied(
            t.role.as_str(),
            format!("{method} needs the {} role", need.as_str()),
        ));
    }
    Ok(())
}

/// How often an open stream's access is checked again.
const RECHECK: Duration = Duration::from_secs(1);

/// Who a streamed reply goes to, and the role it needs.
struct Watch {
    store: PathBuf,
    principal: Principal,
    method: String,
    need: Role,
}

/// A streamed reply that ends with a refusal once its caller loses access
/// (#602): the token revoked or expired, the user logged out, removed or
/// given a lower role. Checked by the clock, not only when there is a
/// reply to send, so that a quiet stream gives up its place too.
pub struct Watched<S> {
    /// `None` once ended: dropping the stream stops what feeds it.
    inner: Option<S>,
    watch: Option<Watch>,
    tick: tokio::time::Interval,
}

impl<S> Watched<S> {
    fn new(inner: S, watch: Option<Watch>) -> Self {
        let mut tick = tokio::time::interval(RECHECK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Watched {
            inner: Some(inner),
            watch,
            tick,
        }
    }
}

impl<S, P, E> Stream for Watched<S>
where
    S: Stream<Item = ReplyStreamItem<P, E>> + Unpin,
{
    type Item = ReplyStreamItem<P, GuardError<E>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(None);
        };
        if let Some(w) = &this.watch {
            // Until the next tick is pending, so that it wakes this task.
            while this.tick.poll_tick(cx).is_ready() {
                if let Err(e) = still_allowed(&w.store, &w.principal, &w.method, w.need) {
                    this.inner = None;
                    return Poll::Ready(Some((Err(GuardError::Denied(e)), vec![])));
                }
            }
        }
        let item = std::task::ready!(Pin::new(inner).poll_next(cx));
        if item.is_none() {
            this.inner = None;
        }
        Poll::Ready(item.map(|(r, fds)| (r.map_err(GuardError::Inner), fds)))
    }
}

impl<S, Sock> Service<Sock> for Guard<S>
where
    S: Service<Sock>,
    Sock: Socket,
{
    type MethodCall<'de> = Guarded<S::MethodCall<'de>>;
    type ReplyParams<'ser>
        = S::ReplyParams<'ser>
    where
        Self: 'ser;
    type ReplyStreamParams = S::ReplyStreamParams;
    type ReplyStreamError = GuardError<S::ReplyStreamError>;
    type ReplyStream = Watched<S::ReplyStream>;
    type ReplyError<'ser>
        = GuardError<S::ReplyError<'ser>>
    where
        Self: 'ser;
    type Upgrade = S::Upgrade;

    async fn handle<'ser>(
        &'ser mut self,
        call: &'ser Call<Self::MethodCall<'_>>,
        peer_info: PeerInfo<'_, Sock>,
        fds: Vec<std::os::fd::OwnedFd>,
    ) -> HandleResult<
        'ser,
        Self::ReplyParams<'ser>,
        Self::ReplyStream,
        Self::ReplyError<'ser>,
        Self::Upgrade,
    > {
        let g = call.method();
        let inner = g.call(call);
        let watch = match self.check(&g.name) {
            Ok(w) => w,
            Err(e) => return (MethodReply::Error(GuardError::Denied(e)), vec![]),
        };
        let (reply, fds) = self.inner.handle(inner, peer_info, fds).await;
        let reply = match reply {
            MethodReply::Single(p) => MethodReply::Single(p),
            MethodReply::Multi(s) => MethodReply::Multi(Watched::new(s, watch)),
            MethodReply::Error(e) => MethodReply::Error(GuardError::Inner(e)),
            MethodReply::Upgrade(p, u) => MethodReply::Upgrade(p, u),
            // A kind of reply a later zlink adds: refuse the call rather
            // than pass on something the guard has not been taught.
            _ => {
                tracing::error!(method = g.name, "unknown kind of reply from the service");
                MethodReply::Error(GuardError::Denied(FirewallError::NotSupported {
                    message: format!("{}: unknown kind of reply", g.name),
                }))
            }
        };
        (reply, fds)
    }
}

/// The wrapped service's errors, or the guard's refusal.
#[derive(Debug)]
pub enum GuardError<E> {
    Inner(E),
    Denied(FirewallError),
}

impl<E: Serialize> Serialize for GuardError<E> {
    fn serialize<Ser: Serializer>(&self, s: Ser) -> Result<Ser::Ok, Ser::Error> {
        match self {
            GuardError::Inner(e) => e.serialize(s),
            GuardError::Denied(e) => e.serialize(s),
        }
    }
}

/// A call as the wrapped service reads it, with its method name, which
/// the guard needs before the service sees the call.
#[derive(Debug)]
pub struct Guarded<M> {
    name: String,
    method: RefCell<Option<M>>,
    call: OnceCell<Call<M>>,
}

impl<M> Guarded<M> {
    /// The call for the wrapped service, with `outer`'s flags.
    fn call(&self, outer: &Call<Guarded<M>>) -> &Call<M> {
        self.call.get_or_init(|| {
            let m = self.method.borrow_mut().take().expect("taken once");
            Call::new(m)
                .set_oneway(outer.oneway())
                .set_more(outer.more())
                .set_upgrade(outer.upgrade())
        })
    }
}

impl<'de, M: Deserialize<'de>> Deserialize<'de> for Guarded<M> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<M>(PhantomData<M>);
        impl<'de, M: Deserialize<'de>> Visitor<'de> for V<M> {
            type Value = Guarded<M>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a method call")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Guarded<M>, A::Error> {
                let name = RefCell::new(None);
                let m = M::deserialize(MapAccessDeserializer::new(Tee {
                    inner: map,
                    name: &name,
                    method_next: false,
                }))?;
                Ok(Guarded {
                    name: name.into_inner().unwrap_or_default(),
                    method: RefCell::new(Some(m)),
                    call: OnceCell::new(),
                })
            }
        }
        d.deserialize_map(V(PhantomData))
    }
}

/// Passes a call's fields through, keeping a copy of `method`.
struct Tee<'a, A> {
    inner: A,
    name: &'a RefCell<Option<String>>,
    method_next: bool,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Tee<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        let Some(key) = self.inner.next_key::<String>()? else {
            return Ok(None);
        };
        self.method_next = key == "method";
        seed.deserialize(IntoDeserializer::<A::Error>::into_deserializer(key))
            .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, A::Error> {
        if !std::mem::take(&mut self.method_next) {
            return self.inner.next_value_seed(seed);
        }
        let name: String = self.inner.next_value()?;
        *self.name.borrow_mut() = Some(name.clone());
        seed.deserialize(IntoDeserializer::<A::Error>::into_deserializer(name))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use serde_json::{Value, json};
    use sparewall_api::{AuthProxy, DiagnosticsProxy, FirewallError, FirewallProxy, SecretsProxy};
    use sparewall_config::identity::{BootstrapPort, Identity};
    use sparewall_core::system::Fake;
    use sparewall_core::{Coordinator, Store, System};
    use tokio::net::UnixListener;

    use super::*;
    use crate::service::{Core, Firewall};
    use crate::varlink;

    #[derive(Debug, Serialize, Deserialize)]
    struct Info {
        vendor: String,
        product: String,
        version: String,
        url: String,
        interfaces: Vec<String>,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct Description {
        description: String,
    }

    /// `org.varlink.service`, with the guard's refusal as its error.
    #[zlink::proxy("org.varlink.service")]
    trait Introspect {
        async fn get_info(&mut self) -> zlink::Result<Result<Info, FirewallError>>;
        async fn get_interface_description(
            &mut self,
            interface: &str,
        ) -> zlink::Result<Result<Description, FirewallError>>;
    }

    fn firewall(dir: &Path) -> (Core, Firewall) {
        let id = Identity {
            node: "fw1".into(),
            ssh_keys: vec![],
            password_hash: None,
            management: BootstrapPort {
                nic: "52:54:00:aa:00:01".into(),
                vlan: None,
                address: None,
                gateway: None,
                dns: vec![],
            },
        };
        let mut c = Coordinator::new(
            Store::open(dir).unwrap(),
            Box::new(Fake::default()) as Box<dyn System>,
            id,
        );
        c.boot(false).unwrap();
        let core: Core = Arc::new(std::sync::Mutex::new(c));
        let (tx, _) = tokio::sync::broadcast::channel(16);
        let f = Firewall::new(
            core.clone(),
            tx,
            Default::default(),
            Default::default(),
            Default::default(),
        );
        (core, f)
    }

    /// Serve `f` on a root socket and a restricted one in `dir`, bound
    /// before this returns.
    fn serve(dir: &Path, f: Firewall) -> impl Future<Output = ()> {
        let state = dir.to_path_buf();
        let root = UnixListener::bind(dir.join("root.sock")).unwrap();
        let api = UnixListener::bind(dir.join("api.sock")).unwrap();
        async move {
            let root = {
                let f = f.clone();
                varlink::serve(root, usize::MAX, move || f.clone())
            };
            let api = varlink::serve(api, usize::MAX, move || {
                let s = Session::default();
                Guard::new(f.restricted(s.clone()), s, state.clone())
            });
            tokio::join!(root, api);
        }
    }

    async fn connect(dir: &Path, name: &str) -> zlink::Connection<zlink::tokio::unix::Stream> {
        zlink::tokio::unix::connect(dir.join(name)).await.unwrap()
    }

    fn doc() -> Value {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/standalone.yaml"
        ))
        .unwrap();
        sparewall_config::parse_value(&text, sparewall_config::Format::Yaml).unwrap()
    }

    fn role_of(e: FirewallError) -> String {
        match e {
            FirewallError::PermissionDenied { role, .. } => role,
            e => panic!("not a refusal: {e}"),
        }
    }

    /// An operator can't say where credentials are sent, though an admin's
    /// stay as they are through an operator's other changes.
    #[tokio::test(flavor = "current_thread")]
    async fn only_an_admin_says_where_credentials_go() {
        let dir = tempfile::tempdir().unwrap();
        let (_core, f) = firewall(dir.path());
        let server = serve(dir.path(), f);
        let test = async {
            let mut root = connect(dir.path(), "root.sock").await;
            let operator = root
                .create_token("ci", "operator", None)
                .await
                .unwrap()
                .unwrap()
                .token;
            let mut c = connect(dir.path(), "api.sock").await;
            c.bind(&operator).await.unwrap().unwrap();
            c.apply(&doc(), 0, None, None, None).await.unwrap().unwrap();
            let mut list = doc();
            list["blocklists"] = json!({"x": {
                "url": "https://lists.example/a", "credentials": "secret:x"}});
            let e = c
                .apply(&list, 1, None, None, None)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(role_of(e), "operator");
            let r = root
                .apply(&list, 1, None, None, None)
                .await
                .unwrap()
                .unwrap();
            let base = r.generation.id;
            let mut moved = list.clone();
            moved["blocklists"]["x"]["url"] = json!("https://other.example/a");
            let e = c
                .apply(&moved, base, None, None, None)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(role_of(e), "operator");
            list["blocklists"]["x"]["refresh"] = json!("2h");
            let r = c
                .apply(&list, base, None, None, None)
                .await
                .unwrap()
                .unwrap();
            let base = r.generation.id;
            // Dropping a use is anyone's; rolling back to it isn't.
            let r = c
                .apply(&doc(), base, None, None, None)
                .await
                .unwrap()
                .unwrap();
            assert!(r.generation.id > base);
            let e = c
                .rollback(Some(base as i64), None, None)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(role_of(e), "operator");
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }

    /// docs/api/openapi.json is the description generated from the
    /// interfaces this socket serves (`SPAREWALL_UPDATE_OPENAPI=1`
    /// rewrites it).
    #[tokio::test(flavor = "current_thread")]
    async fn openapi_description_is_current() {
        let dir = tempfile::tempdir().unwrap();
        let (_core, f) = firewall(dir.path());
        let server = serve(dir.path(), f);
        let test = async {
            let mut c = connect(dir.path(), "root.sock").await;
            let mut idls = vec![];
            for i in c.get_info().await.unwrap().unwrap().interfaces {
                idls.push(
                    c.get_interface_description(&i)
                        .await
                        .unwrap()
                        .unwrap()
                        .description,
                );
            }
            idls
        };
        let idls = tokio::select! {
            () = server => unreachable!(),
            i = test => i,
        };
        let idls: Vec<&str> = idls.iter().map(String::as_str).collect();
        let doc = sparewall_api::openapi::document(
            &idls,
            &sparewall_api::openapi::Options {
                version: OPENAPI_VERSION,
                role: &|m| needed(m).map(Need::name),
                document: Some(sparewall_config::schema::json_schema()),
                fields: &[
                    &[
                        ("org.sparewall.Firewall.Apply", "config", "Document"),
                        ("org.sparewall.Firewall.GetConfig", "config", "Document"),
                        ("org.sparewall.Firewall.Export", "config", "Document"),
                    ],
                    sparewall_api::described::FIELDS,
                ]
                .concat(),
                schemas: &sparewall_api::described::schemas(),
            },
        )
        .unwrap();
        let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
        if std::env::var_os("SPAREWALL_UPDATE_OPENAPI").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            have == text,
            "docs/api/openapi.json is out of date: run SPAREWALL_UPDATE_OPENAPI=1 cargo test -p sparewalld openapi"
        );
    }

    /// `$6$` crypt(3) of "not a password".
    const NOT_A_PASSWORD: &str = "$6$saltsaltsaltsalt$xBi0h9JAwekg0C/DjMgN2QuqkLmpxS6oSlGvlfbpVmNU6BoD2CIlyMob7DONgVGP/f3HoIdRtnZQ3hEVYIRer.";

    /// A change over the root socket, with no user logged in, is credited
    /// from the caller's socket credentials: here, this test process.
    #[tokio::test(flavor = "current_thread")]
    async fn root_socket_changes_are_credited_from_the_callers_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let (_core, f) = firewall(dir.path());
        let server = serve(dir.path(), f);
        let test = async {
            let mut root = connect(dir.path(), "root.sock").await;
            let a = root
                .apply(&doc(), 0, None, None, None)
                .await
                .unwrap()
                .unwrap();
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata("/proc/self").unwrap().uid();
            let me = crate::author::describe(uid, Some(std::process::id()));
            assert_eq!(a.generation.author, me);
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }

    /// A user logs in on the restricted socket, acts with its role and
    /// as itself, and logs out; the session token then binds nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn users_log_in_and_out() {
        let dir = tempfile::tempdir().unwrap();
        let (_core, f) = firewall(dir.path());
        let server = serve(dir.path(), f);
        let test = async {
            let mut root = connect(dir.path(), "root.sock").await;
            root.set_user("alice", "operator", NOT_A_PASSWORD)
                .await
                .unwrap()
                .unwrap();
            let users = root.list_users().await.unwrap().unwrap().users;
            assert_eq!(users.len(), 2, "{users:?}");
            // Users are not secrets to set by hand.
            let e = root
                .set("user.bob", "{}", Some(true))
                .await
                .unwrap()
                .unwrap_err();
            assert!(matches!(e, FirewallError::NotSupported { .. }), "{e}");

            let mut c = connect(dir.path(), "api.sock").await;
            let e = c.login("alice", "wrong").await.unwrap().unwrap_err();
            assert!(e.to_string().contains("wrong user name or password"), "{e}");
            let r = c.login("alice", "not a password").await.unwrap().unwrap();
            assert_eq!((r.user.as_str(), r.role.as_str()), ("alice", "operator"));
            let a = c.apply(&doc(), 0, None, None, None).await.unwrap().unwrap();
            assert_eq!(a.generation.author, "alice");
            let e = c.list_users().await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "operator");
            // Sessions are not API tokens.
            let tokens = root.list_tokens().await.unwrap().unwrap().tokens;
            assert!(tokens.is_empty(), "{tokens:?}");

            // Another connection binds the session's token.
            let mut other = connect(dir.path(), "api.sock").await;
            other.bind(&r.token).await.unwrap().unwrap();
            other.history(None).await.unwrap().unwrap();
            c.logout().await.unwrap().unwrap();
            let e = c.history(None).await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "none");
            let e = other.history(None).await.unwrap().unwrap_err();
            assert!(e.to_string().contains("revoked"), "{e}");
            let e = other.bind(&r.token).await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "none");

            // A new admin password (sparewall passwd) ends admin's sessions.
            root.set("admin-password", NOT_A_PASSWORD, Some(true))
                .await
                .unwrap()
                .unwrap();
            let mut a = connect(dir.path(), "api.sock").await;
            a.login("admin", "not a password").await.unwrap().unwrap();
            a.history(None).await.unwrap().unwrap();
            root.set("admin-password", NOT_A_PASSWORD, Some(true))
                .await
                .unwrap()
                .unwrap();
            let e = a.history(None).await.unwrap().unwrap_err();
            assert!(e.to_string().contains("revoked"), "{e}");
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }

    /// An open stream ends with a refusal, though nothing is sent on it,
    /// once its token is revoked or expires, or its user logs out, is
    /// removed or gets a lower role (#602). One with access goes on.
    #[tokio::test(flavor = "current_thread")]
    async fn open_streams_end_with_their_access() {
        use futures_util::{FutureExt, StreamExt};

        let dir = tempfile::tempdir().unwrap();
        let (core, f) = firewall(dir.path());
        let token = |name: &str| {
            let mut c = core.lock().unwrap();
            c.token_create(name, Role::Viewer, None).unwrap().0
        };
        let (kept, revoked, expired) = (token("kept"), token("revoked"), token("expired"));
        let server = serve(dir.path(), f);
        let test = async {
            let mut root = connect(dir.path(), "root.sock").await;
            let mut sessions = vec![];
            for u in ["out", "removed", "lowered"] {
                root.set_user(u, "viewer", NOT_A_PASSWORD)
                    .await
                    .unwrap()
                    .unwrap();
                let mut c = connect(dir.path(), "api.sock").await;
                sessions.push(c.login(u, "not a password").await.unwrap().unwrap().token);
            }
            let mut conns = vec![];
            for t in [&kept, &revoked, &expired].into_iter().chain(&sessions) {
                let mut c = connect(dir.path(), "api.sock").await;
                c.bind(t).await.unwrap().unwrap();
                conns.push(c);
            }
            let mut streams = vec![];
            for c in &mut conns {
                let mut s = Box::pin(c.subscribe().await.unwrap());
                s.next().await.unwrap().unwrap().unwrap();
                streams.push(s);
            }
            tokio::time::sleep(RECHECK * 2).await;
            for s in &mut streams {
                assert!(s.next().now_or_never().is_none(), "ended with its access");
            }

            root.revoke_token("revoked").await.unwrap().unwrap();
            let path = dir.path().join("tokens.json");
            let mut all: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            for t in all.as_array_mut().unwrap() {
                if t["name"] == "expired" {
                    t["expires"] = json!(1);
                }
            }
            std::fs::write(&path, all.to_string()).unwrap();
            let mut c = connect(dir.path(), "api.sock").await;
            c.bind(&sessions[0]).await.unwrap().unwrap();
            c.logout().await.unwrap().unwrap();
            root.remove_user("removed").await.unwrap().unwrap();
            root.set_user("lowered", "monitor", NOT_A_PASSWORD)
                .await
                .unwrap()
                .unwrap();

            let mut streams = streams.into_iter();
            let mut kept = streams.next().unwrap();
            for (mut s, who) in streams.zip(["revoked", "expired", "out", "removed", "lowered"]) {
                let e = tokio::time::timeout(RECHECK * 3, async {
                    loop {
                        // What came before the check, such as events.
                        if let Err(e) = s.next().await.expect(who).unwrap() {
                            break e;
                        }
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{who}: still open"));
                assert_eq!(role_of(e), "none", "{who}");
            }
            tokio::time::sleep(RECHECK * 2).await;
            while let Some(r) = kept.next().now_or_never() {
                r.expect("still open").unwrap().unwrap();
            }
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }

    /// Past the limit a login waits, and no one is refused (#667).
    #[test]
    fn failed_logins_slow_a_user_down() {
        let l = crate::service::Logins::default();
        for exists in [true, false] {
            for _ in 0..5 {
                assert!(!l.waits("alice", exists));
            }
            assert!(l.waits("alice", exists));
            assert!(!l.waits("bob", exists));
        }
        l.forget("alice");
        assert!(!l.waits("alice", true));
    }

    /// Made-up names cannot fill the table: they make room for each
    /// other, and don't slow users down.
    #[test]
    fn made_up_names_slow_no_one_down() {
        let l = crate::service::Logins::default();
        for round in 0..3 {
            for i in 0..10_000 {
                assert!(!l.waits(&format!("u{round}-{i}"), false));
            }
        }
        assert!(!l.waits("admin", true));
        assert!(!l.waits("alice", true));
        assert!(!l.waits("mallory", false));
    }

    /// A method the role table doesn't name, as a client could call it.
    #[zlink::proxy("org.sparewall.Firewall")]
    trait Unlisted {
        async fn not_a_method(&mut self) -> zlink::Result<Result<(), FirewallError>>;
    }

    /// `GetInfo` says what the coordinator is and serves, its interfaces
    /// in their order (#255), and the restricted socket refuses a method
    /// that the role table doesn't name, before the service sees it.
    #[tokio::test(flavor = "current_thread")]
    async fn the_service_describes_itself_and_the_guard_refuses_the_unlisted() {
        let dir = tempfile::tempdir().unwrap();
        let (core, f) = firewall(dir.path());
        let admin = {
            let mut c = core.lock().unwrap();
            c.token_create("adm", Role::Admin, None).unwrap().0
        };
        let server = serve(dir.path(), f);
        let test = async {
            let mut c = connect(dir.path(), "root.sock").await;
            let info = c.get_info().await.unwrap().unwrap();
            assert_eq!(
                (
                    info.vendor.as_str(),
                    info.product.as_str(),
                    info.version.as_str(),
                    info.url.as_str()
                ),
                (
                    "Sparewall",
                    "sparewalld",
                    sparewall_core::VERSION,
                    "https://sparewall.org"
                )
            );
            assert_eq!(
                info.interfaces,
                [
                    "org.sparewall.Firewall",
                    "org.sparewall.Secrets",
                    "org.sparewall.Upgrade",
                    "org.sparewall.Cluster",
                    "org.sparewall.Auth",
                    "org.sparewall.Metrics",
                    "org.sparewall.Diagnostics",
                    "org.varlink.service",
                ]
            );
            let mut api = connect(dir.path(), "api.sock").await;
            api.bind(&admin).await.unwrap().unwrap();
            match api.not_a_method().await.unwrap().unwrap_err() {
                FirewallError::PermissionDenied { reason, .. } => assert_eq!(
                    reason.as_deref(),
                    Some("org.sparewall.Firewall.NotAMethod is not available on this socket")
                ),
                e => panic!("not a refusal: {e}"),
            }
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }

    /// A diagnostics call names the node to run on (#268): only this one,
    /// or its peer in a pair. Another is refused, a stream's too, before
    /// anything runs.
    #[tokio::test(flavor = "current_thread")]
    async fn diagnostics_run_on_this_node_or_its_peer_only() {
        let dir = tempfile::tempdir().unwrap();
        let (_core, f) = firewall(dir.path());
        let server = serve(dir.path(), f);
        let test = async {
            let mut c = connect(dir.path(), "root.sock").await;
            let refused = |e: FirewallError| match e {
                FirewallError::NotSupported { message } => {
                    assert_eq!(message, "no node \"fw9\" here: fw1 has no peer")
                }
                e => panic!("not refused: {e}"),
            };
            refused(
                c.routes(None, None, Some("fw9"))
                    .await
                    .unwrap()
                    .unwrap_err(),
            );
            {
                use futures_util::StreamExt;
                let s = c
                    .ping("127.0.0.1", None, Some(1), Some("fw9"))
                    .await
                    .unwrap();
                futures_util::pin_mut!(s);
                refused(s.next().await.unwrap().unwrap().unwrap_err());
            }
            // Its own name is this node.
            let mut c = connect(dir.path(), "root.sock").await;
            let e = c
                .ping("not a host", None, Some(1), Some("fw1"))
                .await
                .unwrap();
            futures_util::pin_mut!(e);
            let e = futures_util::StreamExt::next(&mut e)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(!matches!(e, FirewallError::NotSupported { .. }), "{e}");
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }

    /// Every method the coordinator serves has an entry in the table, so
    /// none is open by omission (or refused by it).
    #[tokio::test(flavor = "current_thread")]
    async fn every_method_has_a_role() {
        let dir = tempfile::tempdir().unwrap();
        let (_core, f) = firewall(dir.path());
        let server = serve(dir.path(), f);
        let test = async {
            let mut c = connect(dir.path(), "root.sock").await;
            let interfaces = c.get_info().await.unwrap().unwrap().interfaces;
            let mut methods = vec![];
            for i in &interfaces {
                let d = c.get_interface_description(i).await.unwrap().unwrap();
                for line in d.description.lines() {
                    if let Some(m) = line.trim().strip_prefix("method ") {
                        let m = m.split('(').next().unwrap().trim();
                        methods.push(format!("{i}.{m}"));
                    }
                }
            }
            assert!(methods.len() > 25, "{methods:?}");
            let missing: Vec<_> = methods.iter().filter(|m| needed(m).is_none()).collect();
            assert!(missing.is_empty(), "no role for {missing:?}");
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }

    /// Calls through the restricted socket act with the bound token's
    /// role, and stop when it is revoked.
    #[tokio::test(flavor = "current_thread")]
    async fn calls_are_checked_against_the_role() {
        let dir = tempfile::tempdir().unwrap();
        let (core, f) = firewall(dir.path());
        let (viewer, operator) = {
            let mut c = core.lock().unwrap();
            (
                c.token_create("ro", Role::Viewer, None).unwrap().0,
                c.token_create("ci", Role::Operator, None).unwrap().0,
            )
        };
        let server = serve(dir.path(), f);
        let test = async {
            // Unbound: only Bind is open.
            let mut c = connect(dir.path(), "api.sock").await;
            let e = c.history(None).await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "none");
            let e = c.get_info().await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "none", "introspection needs a token");
            let e = c.bind("swt_nope").await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "none");

            // A viewer reads, and may not change anything.
            let r = c.bind(&viewer).await.unwrap().unwrap();
            assert_eq!((r.name.as_str(), r.role.as_str()), ("ro", "viewer"));
            c.history(None).await.unwrap().unwrap();
            c.validate(&doc()).await.unwrap().unwrap();
            {
                use futures_util::StreamExt;
                let mut sub = connect(dir.path(), "api.sock").await;
                sub.bind(&viewer).await.unwrap().unwrap();
                let events = sub.subscribe().await.unwrap();
                futures_util::pin_mut!(events);
                let first = events.next().await.unwrap().unwrap().unwrap();
                assert_eq!(first.event["type"], "subscribed");
            }
            let e = c
                .apply(&doc(), 0, None, None, None)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(role_of(e), "viewer");
            assert_eq!(core.lock().unwrap().active().unwrap(), 0);

            // An operator changes the configuration, as its author, but
            // may not turn anti-lockout off or manage tokens.
            let mut c = connect(dir.path(), "api.sock").await;
            c.bind(&operator).await.unwrap().unwrap();
            let r = c.apply(&doc(), 0, None, None, None).await.unwrap().unwrap();
            assert_eq!(r.generation.author, "token ci");
            let mut off = doc();
            off["management"]["anti_lockout"] = json!(false);
            let e = c
                .apply(&off, 1, None, None, None)
                .await
                .unwrap()
                .unwrap_err();
            assert!(e.to_string().contains("anti_lockout"), "{e}");
            let e = c.list_tokens().await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "operator");
            let e = c.ack_health("selinux").await.unwrap().unwrap_err();
            assert_eq!(role_of(e), "operator");
            let e = c
                .create_token("mine", "admin", None)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(role_of(e), "operator");

            // Revoked from the root socket: the bound connection stops.
            let mut root = connect(dir.path(), "root.sock").await;
            root.revoke_token("ci").await.unwrap().unwrap();
            let e = c.history(None).await.unwrap().unwrap_err();
            assert!(e.to_string().contains("revoked"), "{e}");

            // The root socket needs no token, and takes none.
            root.list_tokens().await.unwrap().unwrap();
            let e = root.bind(&viewer).await.unwrap().unwrap_err();
            assert!(matches!(e, FirewallError::NotSupported { .. }), "{e}");
        };
        tokio::select! {
            () = server => unreachable!(),
            () = test => {}
        }
    }
}
