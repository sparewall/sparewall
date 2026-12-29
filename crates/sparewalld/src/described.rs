//! Holds what this daemon sends to what the API says of it (#579):
//! `sparewall_api::described` types parts of the replies that the Varlink
//! interfaces only call an `object`.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sparewall_core::ipv6::{Lifetimed, LinkIpv6};

/// Where `v` strays from `schema`: a wrong type, a missing field, or one
/// the schema doesn't list.
fn strays(schemas: &Value, schema: &Value, v: &Value, at: &str, out: &mut Vec<String>) {
    if let Some(r) = schema["$ref"].as_str() {
        let name = r.rsplit('/').next().unwrap();
        assert!(schemas[name].is_object(), "no schema {name}");
        return strays(schemas, &schemas[name], v, at, out);
    }
    // One of several: fine if any holds.
    if let Some(any) = schema["anyOf"].as_array() {
        let holds = |s| {
            let mut out = vec![];
            strays(schemas, s, v, at, &mut out);
            out.is_empty()
        };
        if !any.iter().any(holds) {
            out.push(format!("{at}: {v} is none of them"));
        }
        return;
    }
    if let Some(no) = schema["not"]["enum"].as_array()
        && no.contains(v)
    {
        out.push(format!("{at}: {v} is described elsewhere"));
    }
    if let Some(c) = schema.get("const") {
        if c != v {
            out.push(format!("{at}: {v} isn't {c}"));
        }
        return;
    }
    let is = |t: &Value| match t.as_str().unwrap() {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_i64() || v.is_u64(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        t => panic!("{at}: unknown type {t}"),
    };
    let ok = match &schema["type"] {
        Value::Null => return,
        Value::Array(ts) => ts.iter().any(is),
        t => is(t),
    };
    if !ok {
        out.push(format!("{at}: {v} isn't {}", schema["type"]));
        return;
    }
    if let Some(items) = v.as_array() {
        for (i, x) in items.iter().enumerate() {
            strays(schemas, &schema["items"], x, &format!("{at}[{i}]"), out);
        }
    }
    let Some(fields) = v.as_object() else { return };
    for r in schema["required"].as_array().into_iter().flatten() {
        if !fields.contains_key(r.as_str().unwrap()) {
            out.push(format!("{at}: no {r}"));
        }
    }
    for (k, x) in fields {
        let at = format!("{at}.{k}");
        match (schema["properties"].get(k), &schema["additionalProperties"]) {
            (Some(s), _) => strays(schemas, s, x, &at, out),
            (None, s @ Value::Object(_)) => strays(schemas, s, x, &at, out),
            (None, _) => out.push(format!("{at}: not described")),
        }
    }
}

#[track_caller]
fn holds(name: &str, v: &Value) {
    let schemas = sparewall_api::described::schemas();
    let mut out = vec![];
    strays(&schemas, &json!({"$ref": name}), v, name, &mut out);
    assert!(out.is_empty(), "{out:#?}\nin {v:#}");
}

/// Every part of a `Status` reply, against the schema its field names.
#[track_caller]
pub fn status_holds(reply: &sparewall_api::StatusReply) {
    let v = serde_json::to_value(reply).unwrap();
    for (method, field, schema) in sparewall_api::described::FIELDS {
        if method.ends_with(".Status") && v.get(field).is_some() {
            holds(schema, &v[field]);
        }
    }
}

#[test]
fn strays_are_found() {
    let find = |v: Value| {
        let mut out = vec![];
        let schemas = sparewall_api::described::schemas();
        strays(
            &schemas,
            &json!({"$ref": "Event.applied"}),
            &v,
            "e",
            &mut out,
        );
        out
    };
    let good = json!({"type": "applied", "id": 1, "hash": "h", "author": "a", "pending": false});
    assert_eq!(find(good.clone()), Vec::<String>::new());
    for (field, v) in [
        ("id", json!("1")),
        ("more", json!(1)),
        ("type", json!("vrrp")),
    ] {
        let mut bad = good.clone();
        bad[field] = v;
        assert_eq!(find(bad).len(), 1, "{field}");
    }
    assert_eq!(find(json!({"type": "applied"})).len(), 4);
}

/// Events in the description at large: one it knows has to be whole, one
/// it doesn't is fine.
#[test]
fn an_unknown_event_is_fine_but_not_a_broken_one() {
    let ok = |v: Value| {
        let schemas = sparewall_api::described::schemas();
        let mut out = vec![];
        strays(&schemas, &json!({"$ref": "Event"}), &v, "e", &mut out);
        out.is_empty()
    };
    assert!(ok(json!({"type": "confirmed", "id": 1})));
    assert!(!ok(json!({"type": "confirmed"})));
    assert!(!ok(json!({"type": "update"})));
    assert!(!ok(
        json!({"type": "update", "update": {"available": "newer"}})
    ));
    assert!(ok(json!({"type": "from-1.1"})));
    // For diagnosis: its fields may change.
    assert!(ok(json!({"type": "lease"})));
    // The description leaves replies open, which `strays` doesn't.
    let schemas = sparewall_api::described::schemas();
    assert!(
        !schemas
            .to_string()
            .contains("\"additionalProperties\":false")
    );
}

/// Each announcement of the update check, as sent.
#[test]
fn update_events_hold() {
    use crate::update::{Change, State, announce};
    let (tx, mut rx) = tokio::sync::broadcast::channel(4);
    for c in [
        Change::Available("m".into()),
        Change::Failed("why".into()),
        Change::Recovered,
    ] {
        announce(&tx, &State::default(), &c, std::time::Duration::ZERO);
        let v = rx.try_recv().unwrap();
        holds("Event.update", &v);
        holds("Event", &v);
    }
}

/// The parts a test node's status doesn't have.
#[test]
fn optional_status_parts_hold() {
    let update = crate::update::State {
        target: Some("r:stable".into()),
        available: Some(crate::update::Kind::Newer),
        version: Some("1.0.0".into()),
        digest: Some("sha256:0".into()),
        blocked: Some("why".into()),
        first: Some("r:0.16".into()),
        checked: Some("2026-12-29T00:00:00Z".into()),
        succeeded: Some("2026-12-29T00:00:00Z".into()),
        error: Some("why".into()),
    };
    holds("Status.Update", &crate::update::shown(None));
    holds("Status.Update", &crate::update::shown(Some(update)));

    let l = |a: &str| Lifetimed {
        address: a.into(),
        preferred_seconds: Some(60),
        valid_seconds: Some(120),
    };
    let link = LinkIpv6 {
        addresses: vec![l("2001:db8::1/64")],
        delegated: vec![l("2001:db8:1::/56")],
        default_gateway: Some("fe80::1".parse().unwrap()),
    };
    let mut v = serde_json::to_value(link).unwrap();
    v["iface"] = json!("wan0");
    v["mode"] = json!("dhcpv6");
    v["prefixes"] = json!(["2001:db8::/64"]);
    holds("Status.Ipv6", &json!({"wan": v}));

    let x: sparewall_config::model::DynamicDns = serde_json::from_value(json!({
        "provider": "duckdns", "names": ["fw.example.com"], "credentials": "secret:ddns",
    }))
    .unwrap();
    let addrs = crate::ddns::Addrs {
        v4: Some("192.0.2.1".parse().unwrap()),
        v6: Some("2001:db8::1".parse().unwrap()),
    };
    let sent = crate::ddns::Sent {
        key: Default::default(),
        addrs,
        at: 1,
    };
    let why = "why".to_string();
    holds(
        "Status.DynamicDns",
        &json!({
            "a": crate::ddns::entry_status(&x, addrs, Some(&sent), Some(&why), true),
            "b": crate::ddns::entry_status(&x, Default::default(), None, None, false),
        }),
    );
}

#[test]
fn events_hold() {
    use sparewall_core::coordinator::Event;
    let s = || "x".to_string();
    for e in [
        Event::Applied {
            id: 1,
            hash: s(),
            author: s(),
            pending: true,
        },
        Event::Confirmed { id: 1 },
        Event::RolledBack {
            to: 1,
            from: 2,
            reason: s(),
        },
        Event::ApplyFailed { id: 1, error: s() },
    ] {
        let v = serde_json::to_value(&e).unwrap();
        holds(&format!("Event.{}", v["type"].as_str().unwrap()), &v);
    }
    let attempt = crate::schedule::Attempt {
        window: s(),
        at: s(),
        result: crate::schedule::Result_::Skipped,
        detail: s(),
        from_image: Some(s()),
    };
    holds(
        "Event.scheduled-upgrade",
        &json!({"type": "scheduled-upgrade", "attempt": attempt}),
    );
}

/// Each `json!({"type": ...})` handed to the event channel, from the
/// source: its type and field names. An event nobody described, or a
/// field added to one, fails here.
#[test]
fn every_event_sent_is_described() {
    let schemas = sparewall_api::described::schemas();
    let mut sent: BTreeSet<String> = ["applied", "confirmed", "rolled-back", "apply-failed"]
        .map(String::from)
        .into();
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    for f in std::fs::read_dir(src).unwrap() {
        let p = f.unwrap().path();
        if p.file_name().unwrap() == "described.rs" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        for call in ["events.send(", "event: json!("] {
            for (i, _) in text.match_indices(call) {
                let args = &text[i..];
                let end = args.find(';').unwrap_or(args.len());
                // A value built elsewhere: the coordinator's events.
                let Some(from) = args[..end].find("json!({") else {
                    continue;
                };
                let args = &args[from..end];
                let keys: Vec<&str> = args
                    .match_indices("\": ")
                    .map(|(j, _)| args[..j].rsplit('"').next().unwrap())
                    .collect();
                let ty = args.split("\"type\": \"").nth(1).unwrap();
                let ty = ty.split('"').next().unwrap();
                let schema = &schemas[format!("Event.{ty}")];
                assert!(schema.is_object(), "{}: no Event.{ty}", p.display());
                for k in &keys {
                    let known = schema["properties"].get(*k).is_some();
                    assert!(known, "{}: Event.{ty} has no {k}", p.display());
                }
                for r in schema["required"].as_array().unwrap() {
                    let r = r.as_str().unwrap();
                    assert!(keys.contains(&r), "{}: {ty} without {r}", p.display());
                }
                sent.insert(ty.to_string());
            }
        }
    }
    let described: BTreeSet<String> = sparewall_api::described::event_types()
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(sent, described);
}
