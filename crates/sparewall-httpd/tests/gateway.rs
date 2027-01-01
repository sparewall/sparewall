//! sparewall-httpd against a real sparewalld (with its fake system
//! adapter), over HTTP.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sparewall_api::AuthProxy;

/// `$6$` crypt(3) of "not a password".
const NOT_A_PASSWORD: &str = "$6$saltsaltsaltsalt$xBi0h9JAwekg0C/DjMgN2QuqkLmpxS6oSlGvlfbpVmNU6BoD2CIlyMob7DONgVGP/f3HoIdRtnZQ3hEVYIRer.";

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Node {
    dir: tempfile::TempDir,
    http: PathBuf,
    procs: Vec<Kill>,
}

fn wait_for(p: &Path) {
    let t0 = Instant::now();
    while !p.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "{} did not appear",
            p.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start() -> Option<Node> {
    let me = PathBuf::from(env!("CARGO_BIN_EXE_sparewall-httpd"));
    let daemon = me.parent()?.join("sparewalld");
    if !daemon.exists() {
        eprintln!("skipping: build sparewalld first (cargo test --workspace)");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("id.yaml"),
        "node: fw1\nmanagement: { nic: \"52:54:00:aa:00:01\" }\n",
    )
    .unwrap();
    let d = Command::new(daemon)
        .args(["--state", dir.path().join("state").to_str().unwrap()])
        .args(["--socket", dir.path().join("fw.sock").to_str().unwrap()])
        .args([
            "--api-socket",
            dir.path().join("api.sock").to_str().unwrap(),
        ])
        .args(["--identity", dir.path().join("id.yaml").to_str().unwrap()])
        .args(["--motd", dir.path().join("motd").to_str().unwrap()])
        .args(["--https", "off", "--fake-system"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let d = Kill(d);
    wait_for(&dir.path().join("api.sock"));
    // A socket of its own, where a port could go to another test or
    // process before httpd listens on it.
    let http = dir.path().join("http.sock");
    std::fs::create_dir(dir.path().join("ui")).unwrap();
    let h = Command::new(&me)
        .args(["--listen", &format!("unix:{}", http.display())])
        .args([
            "--api-socket",
            dir.path().join("api.sock").to_str().unwrap(),
        ])
        .args(["--ui", dir.path().join("ui").to_str().unwrap()])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let h = Kill(h);
    let t0 = Instant::now();
    while UnixStream::connect(&http).is_err() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "httpd did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(Node {
        dir,
        http,
        procs: vec![d, h],
    })
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

fn request(n: &Node, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    let mut s = UnixStream::connect(&n.http).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: fw1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req += &format!("{k}: {v}\r\n");
    }
    req += "\r\n";
    req += body;
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = vec![];
    let _ = s.read_to_end(&mut raw);
    parse(&raw)
}

fn parse(raw: &[u8]) -> Reply {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a response");
    let head = String::from_utf8_lossy(&raw[..end]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let mut body = raw[end + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v == "chunked");
    if chunked {
        let mut out = vec![];
        let mut rest = &body[..];
        while let Some(i) = rest.windows(2).position(|w| w == b"\r\n") {
            let n = usize::from_str_radix(std::str::from_utf8(&rest[..i]).unwrap().trim(), 16)
                .unwrap_or(0);
            if n == 0 {
                break;
            }
            out.extend_from_slice(&rest[i + 2..i + 2 + n]);
            rest = &rest[i + 4 + n..];
        }
        body = out;
    }
    Reply {
        status,
        headers,
        body,
    }
}

fn call(n: &Node, method: &str, headers: &[(&str, &str)], params: Value) -> Reply {
    request(
        n,
        "POST",
        &format!("/call/{method}"),
        headers,
        &params.to_string(),
    )
}

fn root_call<F, T>(n: &Node, f: F) -> T
where
    F: AsyncFnOnce(&mut zlink::Connection<zlink::tokio::unix::Stream>) -> T,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut c = zlink::tokio::unix::connect(n.dir.path().join("fw.sock"))
            .await
            .unwrap();
        f(&mut c).await
    })
}

fn token(n: &Node, name: &str, role: &str) -> String {
    root_call(n, async |c| {
        c.create_token(name, role, None)
            .await
            .unwrap()
            .unwrap()
            .token
    })
}

/// Plain HTTP stays off the network.
#[test]
fn tcp_is_loopback_only() {
    let out = Command::new(env!("CARGO_BIN_EXE_sparewall-httpd"))
        .args(["--listen", "tcp:0.0.0.0:0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("loopback only"), "{err}");
}

fn document() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/standalone.yaml"
    ))
    .unwrap();
    sparewall_config::parse_value(&text, sparewall_config::Format::Yaml).unwrap()
}

/// Read a stream's records until `enough` of them say so, or it ends.
/// Returns its status, whether it's a JSON text sequence, and the records.
fn records(
    n: &Node,
    path: &str,
    bearer: &str,
    params: &Value,
    mut enough: impl FnMut(&[Value]) -> bool,
) -> (u16, bool, Vec<Value>) {
    let mut s = UnixStream::connect(&n.http).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body = params.to_string();
    write!(
        s,
        "POST /call/{path}?more=true HTTP/1.1\r\nHost: fw1\r\nAuthorization: {bearer}\r\n\
         Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = vec![];
    let mut buf = [0u8; 4096];
    loop {
        let k = s.read(&mut buf).unwrap();
        raw.extend_from_slice(&buf[..k]);
        if !raw.windows(4).any(|w| w == b"\r\n\r\n") {
            assert!(k > 0, "no response");
            continue;
        }
        let r = parse(&raw);
        let text = String::from_utf8_lossy(&r.body).to_string();
        // Whole ones only: RS, JSON, LF.
        let got: Vec<Value> = text
            .split('\u{1e}')
            .filter_map(|t| t.strip_suffix('\n'))
            .map(|t| serde_json::from_str(t).unwrap())
            .collect();
        if k == 0 || enough(&got) {
            let seq = r.header("content-type") == Some("application/json-seq");
            return (r.status, seq, got);
        }
    }
}

/// Whether `v` is as `schema` of the description `d` says, as far as the
/// description goes: more fields are fine.
fn holds(d: &Value, schema: &Value, v: &Value) -> bool {
    if let Some(r) = schema["$ref"].as_str() {
        let s = d.pointer(r.trim_start_matches('#')).expect("a schema");
        return holds(d, s, v);
    }
    let matching = |k: &str| {
        let any = schema[k].as_array()?;
        Some(any.iter().filter(|s| holds(d, s, v)).count())
    };
    let is = |t: &Value| match t.as_str().unwrap() {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_i64(),
        "number" => v.is_number(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        t => panic!("unknown type {t}"),
    };
    matching("oneOf").is_none_or(|n| n == 1)
        && matching("anyOf").is_none_or(|n| n > 0)
        && schema.get("not").is_none_or(|s| !holds(d, s, v))
        && schema.get("const").is_none_or(|c| c == v)
        && schema["enum"].as_array().is_none_or(|e| e.contains(v))
        && match &schema["type"] {
            Value::Null => true,
            Value::Array(ts) => ts.iter().any(is),
            t => is(t),
        }
        && schema["required"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|k| v.get(k.as_str().unwrap()).is_some())
        && schema["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .all(|(k, s)| v.get(k).is_none_or(|x| holds(d, s, x)))
        && v.as_array()
            .into_iter()
            .flatten()
            .all(|x| schema.get("items").is_none_or(|s| holds(d, s, x)))
}

/// #656: what a stream sends, its error included, is what the
/// description has for a record.
#[test]
fn stream_records_are_as_described() {
    let Some(n) = start() else { return };
    let operator = format!("Bearer {}", token(&n, "op", "operator"));
    let monitor = format!("Bearer {}", token(&n, "mon", "monitor"));
    let d = request(&n, "GET", "/openapi.json", &[], "").json();
    let record = |m: &str| {
        let content = &d["paths"][format!("/call/{m}")]["post"]["responses"]["200"]["content"];
        content["application/json-seq"]["schema"].clone()
    };

    // Events, up to one of a change made meanwhile.
    let subscribe = "org.sparewall.Firewall.Subscribe";
    let mut asked = false;
    let (status, seq, got) = records(&n, subscribe, &operator, &json!({}), |got| {
        if !asked && !got.is_empty() {
            asked = true;
            let r = call(
                &n,
                "org.sparewall.Firewall.Apply",
                &[("Authorization", &operator)],
                json!({"config": document(), "base": 0}),
            );
            assert_eq!(r.status, 200, "{}", r.json());
        }
        got.iter().any(|r| r["event"]["type"] == "applied")
    });
    assert_eq!((status, seq), (200, true));
    assert_eq!(got[0], json!({"event": {"type": "subscribed"}}));
    for r in &got {
        assert!(holds(&d, &record(subscribe), r), "{r:#}");
    }

    // Without a stream, the first event only.
    let r = call(&n, subscribe, &[("Authorization", &operator)], json!({}));
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json(), got[0]);
    let plain = "/responses/200/content/application~1json/schema";
    let plain = d["paths"][format!("/call/{subscribe}")]["post"].pointer(plain);
    assert!(holds(&d, plain.unwrap(), &r.json()));

    // A token that's no good has a status; none at all, a record.
    let path = format!("/call/{subscribe}?more=true");
    let bad = [("Authorization", "Bearer swt_nope")];
    assert_eq!(request(&n, "POST", &path, &bad, "").status, 401);
    let r = request(&n, "POST", &path, &[], "");
    assert_eq!(r.status, 200);
    assert!(String::from_utf8_lossy(&r.body).contains("PermissionDenied"));

    // Errors: refused for the role, a parameter the node doesn't know, and
    // one it doesn't like.
    let follow = "org.sparewall.Diagnostics.FollowLogs";
    for (m, who, params, error) in [
        (
            subscribe,
            &monitor,
            json!({}),
            "org.sparewall.Firewall.PermissionDenied",
        ),
        (
            follow,
            &operator,
            json!({"nope": 1}),
            "org.varlink.service.InvalidParameter",
        ),
        (
            follow,
            &operator,
            json!({"units": ["nope"]}),
            "org.sparewall.Firewall.ValidationFailed",
        ),
    ] {
        let (status, seq, got) = records(&n, m, who, &params, |_| false);
        assert_eq!((status, seq, got.len()), (200, true, 1), "{got:?}");
        assert_eq!(got[0]["error"], error, "{}", got[0]);
        assert!(got[0]["message"].is_string(), "{}", got[0]);
        assert!(holds(&d, &record(m), &got[0]), "{:#}", got[0]);
    }
    // The checker tells: neither a reply nor an error.
    assert!(!holds(&d, &record(subscribe), &json!({"evnt": {}})));
}

/// #649: a node refuses a parameter it doesn't know, and does nothing: a
/// misspelt `pending` must not roll back the generation that runs.
#[test]
fn an_unknown_parameter_is_refused() {
    let Some(n) = start() else { return };
    let operator = format!("Bearer {}", token(&n, "op", "operator"));
    let auth = [("Authorization", operator.as_str())];
    let active = || {
        let r = call(&n, "org.sparewall.Firewall.History", &auth, json!({}));
        r.json()["generations"][0]["id"].clone()
    };
    let mut config = document();
    for base in 0..2 {
        config["networks"]["users"]["mtu"] = json!(1500 - base);
        let r = call(
            &n,
            "org.sparewall.Firewall.Apply",
            &auth,
            json!({"config": config, "base": base}),
        );
        assert_eq!(r.status, 200, "{}", r.json());
    }
    assert_eq!(active(), 2);
    let params = json!({"pendng": 2});
    let r = call(&n, "org.sparewall.Firewall.Rollback", &auth, params.clone());
    assert_eq!(r.status, 400, "{}", r.json());
    let refused = "org.varlink.service.InvalidParameter";
    assert_eq!(r.json()["error"], refused);
    assert_eq!(r.json()["parameters"]["parameter"], "pendng");
    assert_eq!(active(), 2);
    // Over Varlink, as `varlinkctl` sends it.
    let mut s = UnixStream::connect(n.dir.path().join("fw.sock")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let msg = json!({"method": "org.sparewall.Firewall.Rollback", "parameters": params});
    s.write_all(format!("{msg}\0").as_bytes()).unwrap();
    let mut got = vec![];
    let mut b = [0u8; 1];
    while s.read(&mut b).unwrap() == 1 && b[0] != 0 {
        got.push(b[0]);
    }
    let got: Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(got["error"], refused, "{got}");
    assert_eq!(active(), 2);
}

#[test]
fn tokens_and_statuses() {
    let Some(n) = start() else { return };
    let viewer = format!("Bearer {}", token(&n, "ro", "viewer"));

    let r = call(&n, "org.sparewall.Firewall.History", &[], json!({}));
    assert_eq!(r.status, 401, "{}", r.json());
    assert_eq!(r.json()["parameters"]["role"], "none");
    assert_eq!(r.header("x-frame-options"), Some("DENY"));

    let r = call(
        &n,
        "org.sparewall.Firewall.History",
        &[("Authorization", &viewer)],
        json!({}),
    );
    assert_eq!(r.status, 200, "{}", r.json());
    assert!(r.json()["generations"].is_array());

    let r = call(
        &n,
        "org.sparewall.Firewall.Apply",
        &[("Authorization", &viewer)],
        json!({"config": {}, "base": 0}),
    );
    assert_eq!(r.status, 403, "{}", r.json());
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("needs the operator role")
    );

    let r = call(
        &n,
        "org.sparewall.Firewall.Validate",
        &[("Authorization", &viewer)],
        json!({"config": {"schema": 1, "networks": 7}}),
    );
    assert_eq!(r.status, 422, "{}", r.json());
    assert!(r.json()["parameters"]["errors"].is_array());

    let r = call(
        &n,
        "org.sparewall.Firewall.History",
        &[("Authorization", "Bearer swt_nope")],
        json!({}),
    );
    assert_eq!(r.status, 401);
    let r = request(&n, "GET", "/call/org.sparewall.Firewall.History", &[], "");
    assert_eq!(r.status, 405);
    let r = request(
        &n,
        "POST",
        "/call/org.sparewall.Firewall.History",
        &[("Authorization", &viewer)],
        "[1]",
    );
    assert_eq!(r.status, 400);
    // The gateway's own refusals carry parameters, as the description's
    // Error has them.
    assert_eq!(r.json()["parameters"]["parameter"], "parameters");
    let r = call(&n, "not-a-method", &[("Authorization", &viewer)], json!({}));
    assert_eq!(r.status, 404, "{}", r.json());
    assert_eq!(r.json()["parameters"]["method"], "not-a-method");
    // One byte over the limit, so the gateway has read it all.
    let r = request(
        &n,
        "POST",
        "/call/org.sparewall.Firewall.History",
        &[("Authorization", &viewer)],
        &" ".repeat((4 << 20) + 1),
    );
    assert_eq!(r.status, 413);
    assert_eq!(r.json()["error"], "org.sparewall.Httpd.TooLarge");
    assert_eq!(r.json()["parameters"], json!({}));
}

/// #667: logins the coordinator never checked don't count.
#[test]
fn an_outage_blocks_no_address() {
    let Some(mut n) = start() else { return };
    // The coordinator goes; httpd stays.
    drop(n.procs.remove(0));
    for _ in 0..8 {
        let r = call(
            &n,
            "org.sparewall.Auth.Login",
            &[
                ("X-Sparewall-Request", "1"),
                ("Forwarded", "for=192.0.2.7;proto=https"),
            ],
            json!({"user": "alice", "password": "not a password"}),
        );
        assert_eq!(r.status, 502, "{}", r.json());
    }
}

/// #667: wrong passwords block the address they come from, not the user.
#[test]
fn failed_logins_block_their_address() {
    let Some(n) = start() else { return };
    let set_user = || {
        root_call(&n, async |c| {
            c.set_user("alice", "operator", NOT_A_PASSWORD)
                .await
                .unwrap()
                .unwrap()
        })
    };
    set_user();
    let login = |from: &str, password: &str| {
        // As the coordinator puts it.
        let from = format!("for={from};proto=https");
        let headers = [("X-Sparewall-Request", "1"), ("Forwarded", from.as_str())];
        let params = json!({"user": "alice", "password": password});
        call(&n, "org.sparewall.Auth.Login", &headers, params)
    };
    let right = "not a password";
    let session = login("192.0.2.7", right);
    assert_eq!(session.status, 200, "{}", session.json());
    let cookie = session.header("set-cookie").unwrap().to_string();
    let cookie = cookie.split(';').next().unwrap();
    // At once, so that the test doesn't take a second for each.
    std::thread::scope(|s| {
        for _ in 0..5 {
            s.spawn(|| assert_eq!(login("192.0.2.7", "no").status, 401));
        }
    });

    let r = login("192.0.2.7", right);
    assert_eq!(r.status, 429, "{}", r.json());
    assert_eq!(r.json()["error"], "org.sparewall.Httpd.TooManyLogins");
    let wait = r.json()["parameters"]["retry_after"].as_u64().unwrap();
    assert!((800..=900).contains(&wait), "{wait}");
    assert_eq!(r.header("retry-after"), Some(wait.to_string().as_str()));

    // The user can log in from elsewhere, if a little later, and what's
    // open at the blocked address goes on.
    let t0 = Instant::now();
    assert_eq!(login("192.0.2.8", right).status, 200);
    assert!(t0.elapsed() >= Duration::from_secs(3));
    let bearer = format!("Bearer {}", token(&n, "op", "operator"));
    let from = ("Forwarded", "for=192.0.2.7;proto=https");
    for auth in [
        vec![("Authorization", bearer.as_str()), from],
        vec![("Cookie", cookie), ("X-Sparewall-Request", "1"), from],
    ] {
        let r = call(&n, "org.sparewall.Firewall.History", &auth, json!({}));
        assert_eq!(r.status, 200, "{}", r.json());
    }

    // A new password ends the user's wait, not the address's block.
    std::thread::scope(|s| {
        for i in 0..5 {
            let from = format!("198.51.100.{i}");
            s.spawn(move || assert_eq!(login(&from, "no").status, 401));
        }
    });
    set_user();
    let t0 = Instant::now();
    assert_eq!(login("192.0.2.9", right).status, 200);
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert_eq!(login("192.0.2.7", right).status, 429);
}

#[test]
fn browser_sessions() {
    let Some(n) = start() else { return };
    root_call(&n, async |c| {
        c.set_user("alice", "operator", NOT_A_PASSWORD)
            .await
            .unwrap()
            .unwrap()
    });
    let csrf = ("X-Sparewall-Request", "1");
    let login = json!({"user": "alice", "password": "not a password"});

    let r = call(&n, "org.sparewall.Auth.Login", &[], login.clone());
    assert_eq!(r.status, 401, "a login needs the CSRF header");
    let r = call(
        &n,
        "org.sparewall.Auth.Login",
        &[csrf],
        json!({"user": "alice", "password": "no"}),
    );
    assert_eq!(r.status, 401);
    let r = call(
        &n,
        "org.sparewall.Auth.Login?more=true",
        &[csrf],
        login.clone(),
    );
    assert_eq!(r.status, 400, "a login does not stream its token");
    assert_eq!(r.json()["parameters"], json!({"parameter": "more"}));
    let r = call(&n, "org.sparewall.Auth.Login", &[csrf], login);
    assert_eq!(r.status, 200, "{}", r.json());
    assert!(
        r.json().get("token").is_none(),
        "the token stays in the cookie"
    );
    assert_eq!(r.json()["role"], "operator");
    let set = r.header("set-cookie").unwrap().to_string();
    assert!(
        set.contains("HttpOnly") && set.contains("Secure") && set.contains("SameSite=Strict"),
        "{set}"
    );
    let cookie = set.split(';').next().unwrap().to_string();

    let r = call(
        &n,
        "org.sparewall.Firewall.History",
        &[("Cookie", &cookie)],
        json!({}),
    );
    assert_eq!(r.status, 401, "the cookie alone is refused");
    let r = call(
        &n,
        "org.sparewall.Firewall.History",
        &[("Cookie", &cookie), csrf],
        json!({}),
    );
    assert_eq!(r.status, 200, "{}", r.json());
    let r = call(
        &n,
        "org.sparewall.Auth.ListUsers",
        &[("Cookie", &cookie), csrf],
        json!({}),
    );
    assert_eq!(r.status, 403);

    let r = call(
        &n,
        "org.sparewall.Auth.Logout",
        &[("Cookie", &cookie), csrf],
        json!({}),
    );
    assert_eq!(r.status, 200, "{}", r.json());
    assert!(r.header("set-cookie").unwrap().contains("Max-Age=0"));
    let r = call(
        &n,
        "org.sparewall.Firewall.History",
        &[("Cookie", &cookie), csrf],
        json!({}),
    );
    assert_eq!(r.status, 401);
    assert!(
        r.header("set-cookie").unwrap().contains("Max-Age=0"),
        "an ended session is forgotten"
    );
}

#[test]
fn files_and_the_description() {
    let Some(n) = start() else { return };
    let r = request(&n, "GET", "/openapi.json", &[], "");
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["openapi"], "3.1.0");
    let r = request(&n, "GET", "/", &[], "");
    assert_eq!(r.status, 404);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("not installed")
    );

    let ui = n.dir.path().join("ui");
    std::fs::write(ui.join("index.html"), "<html>ui</html>").unwrap();
    std::fs::write(ui.join("main.js"), "1").unwrap();
    std::fs::write(n.dir.path().join("secret"), "no").unwrap();
    let r = request(&n, "GET", "/", &[], "");
    assert_eq!(
        (r.status, r.body.as_slice()),
        (200, &b"<html>ui</html>"[..])
    );
    let csp = r.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(
        csp.contains(
            "require-trusted-types-for 'script'; trusted-types angular angular#components"
        ),
        "{csp}"
    );
    let r = request(&n, "GET", "/status/pair", &[], "");
    assert_eq!(
        (r.status, r.body.as_slice()),
        (200, &b"<html>ui</html>"[..]),
        "the page's routes"
    );
    let r = request(&n, "GET", "/main.js", &[], "");
    assert_eq!(
        r.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    let r = request(&n, "GET", "/missing.js", &[], "");
    assert_eq!(r.status, 404);
    let r = request(&n, "GET", "/../secret", &[], "");
    assert_eq!(r.status, 404);
    let r = request(&n, "GET", "/%2e%2e/secret", &[], "");
    assert_ne!(r.body.as_slice(), b"no");
}

/// A stranger's request gets little room, and a long password no work.
#[test]
fn logins_are_small_and_quick_to_refuse() {
    let Some(n) = start() else { return };
    let csrf = [("X-Sparewall-Request", "1")];
    let login = |user: &str, password: &str| {
        let t0 = Instant::now();
        let r = call(
            &n,
            "org.sparewall.Auth.Login",
            &csrf,
            json!({"user": user, "password": password}),
        );
        (r.status, t0.elapsed())
    };
    assert_eq!(login("nobody", &"a".repeat(64 << 10)).0, 413);
    let (status, took) = login("nobody", &"a".repeat(8 << 10));
    assert_eq!(status, 401);
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(login("Not A Name", "x").0, 401);
    // The same without a token for any other call.
    let r = call(
        &n,
        "org.sparewall.Firewall.Validate",
        &[],
        json!({"config": {"x": "a".repeat(64 << 10)}}),
    );
    assert_eq!(r.status, 413);
}
