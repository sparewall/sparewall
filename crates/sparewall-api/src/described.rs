//! What the Varlink interfaces only call an `object`, described for the
//! OpenAPI description (#579): the parts of `Status`, and the events. The
//! interfaces keep them open, so that the CLI reads a node of another
//! release. sparewalld's tests hold what it sends to these.
//!
//! Every field here stays through 1.x, and may be joined by more; so do
//! the events, except those said to be for diagnosis.

use serde_json::{Value, json};

/// The fields these schemas type: (method, field, schema).
pub const FIELDS: &[(&str, &str, &str)] = &[
    ("org.sparewall.Firewall.Status", "sync", "Status.Sync"),
    ("org.sparewall.Firewall.Status", "links", "Status.Links"),
    ("org.sparewall.Firewall.Status", "vrrp", "Status.Vrrp"),
    (
        "org.sparewall.Firewall.Status",
        "conntrack",
        "Status.Conntrack",
    ),
    (
        "org.sparewall.Firewall.Status",
        "services",
        "Status.Services",
    ),
    ("org.sparewall.Firewall.Status", "tls", "Status.Tls"),
    ("org.sparewall.Firewall.Status", "health", "Status.Health"),
    ("org.sparewall.Firewall.Status", "update", "Status.Update"),
    ("org.sparewall.Firewall.Status", "ipv6", "Status.Ipv6"),
    (
        "org.sparewall.Firewall.Status",
        "dynamic_dns",
        "Status.DynamicDns",
    ),
    (
        "org.sparewall.Firewall.Status",
        "schedules",
        "Status.Schedules",
    ),
    ("org.sparewall.Firewall.Subscribe", "event", "Event"),
];

/// Events for diagnosis: their fields, and whether they're sent at all,
/// may change in any release.
pub const DIAGNOSTIC: &[&str] = &[
    "blocklists",
    "conntrackd",
    "dhcp-handback",
    "dhcp-takeover",
    "dns-filters",
    "ipv6-withdrawn",
    "lease",
];

fn typed(ty: Value, description: &str) -> Value {
    json!({"type": ty, "description": description})
}

fn string(d: &str) -> Value {
    typed(json!("string"), d)
}

fn int(d: &str) -> Value {
    let mut v = typed(json!("integer"), d);
    v["format"] = json!("int64");
    v
}

fn boolean(d: &str) -> Value {
    typed(json!("boolean"), d)
}

fn or_null(mut v: Value) -> Value {
    v["type"] = json!([v["type"], "null"]);
    v
}

fn list(items: Value, d: &str) -> Value {
    json!({"type": "array", "items": items, "description": d})
}

fn map(values: Value, d: &str) -> Value {
    json!({"type": "object", "additionalProperties": values, "description": d})
}

fn reference(name: &str) -> Value {
    json!({"$ref": format!("#/components/schemas/{name}")})
}

/// An object of `required` fields, and `optional` ones it may leave out.
fn object(d: &str, required: &[(&str, Value)], optional: &[(&str, Value)]) -> Value {
    let names: Vec<&str> = required.iter().map(|(n, _)| *n).collect();
    let props: serde_json::Map<String, Value> = required
        .iter()
        .chain(optional)
        .map(|(n, v)| (n.to_string(), v.clone()))
        .collect();
    json!({"type": "object", "description": d, "required": names, "properties": props})
}

/// An event's schema.
fn event(ty: &str, d: &str, required: &[(&str, Value)], optional: &[(&str, Value)]) -> Value {
    let mut fields = vec![("type", json!({"const": ty}))];
    fields.extend(required.iter().cloned());
    object(d, &fields, optional)
}

/// Every event a node sends, by `type`.
fn events() -> Vec<(&'static str, Value)> {
    let id = || int("The generation.");
    let ok = || boolean("Whether networkd did as asked.");
    vec![
        (
            "subscribed",
            event(
                "subscribed",
                "The first reply: the subscription holds.",
                &[],
                &[],
            ),
        ),
        (
            "applied",
            event(
                "applied",
                "A generation was applied.",
                &[
                    ("id", id()),
                    ("hash", string("SHA-256 of the canonical document.")),
                    ("author", string("Who applied it.")),
                    ("pending", boolean("It reverts unless confirmed.")),
                ],
                &[],
            ),
        ),
        (
            "confirmed",
            event(
                "confirmed",
                "A pending generation was confirmed.",
                &[("id", id())],
                &[],
            ),
        ),
        (
            "rolled-back",
            event(
                "rolled-back",
                "The node went back to an earlier generation.",
                &[
                    ("to", int("The generation it runs now.")),
                    ("from", int("The one it left.")),
                    ("reason", string("Why, in words.")),
                ],
                &[],
            ),
        ),
        (
            "apply-failed",
            event(
                "apply-failed",
                "A generation could not be applied.",
                &[("id", id()), ("error", string("Why, in words."))],
                &[],
            ),
        ),
        (
            "vrrp",
            event(
                "vrrp",
                "This node's role in the pair changed.",
                &[
                    ("source", string("keepalived's name for what changed.")),
                    (
                        "state",
                        string(
                            "The new role, as keepalived says it, such as `MASTER`, `BACKUP` or `FAULT`.",
                        ),
                    ),
                ],
                &[],
            ),
        ),
        (
            "upgrade",
            event(
                "upgrade",
                "A step of an upgrade. `failed`, `reboot` and `done` end it on this node; \
                 other steps may come and go between releases.",
                &[
                    ("step", string("The step, in a word.")),
                    ("detail", string("What it does, in words.")),
                ],
                &[],
            ),
        ),
        (
            "scheduled-upgrade",
            event(
                "scheduled-upgrade",
                "A maintenance window's upgrade was decided, started or ended.",
                &[(
                    "attempt",
                    object(
                        "The attempt.",
                        &[
                            ("window", string("When the window opened (RFC 3339).")),
                            ("at", string("When this was decided (RFC 3339).")),
                            (
                                "result",
                                string("`skipped`, `started`, `succeeded` or `failed`."),
                            ),
                            ("detail", string("Why, in words.")),
                        ],
                        &[("from_image", string("The image booted when it started."))],
                    ),
                )],
                &[],
            ),
        ),
        (
            "update",
            event(
                "update",
                "The background update check ran, or was turned on or off.",
                &[("update", reference("Status.Update"))],
                &[(
                    "message",
                    string("What it found, in words, when that changed."),
                )],
            ),
        ),
        (
            "certificate",
            event(
                "certificate",
                "A certificate was issued or renewed.",
                &[
                    ("name", string("Its name in `tls.certificates`.")),
                    ("not_after", int("When it expires (Unix seconds).")),
                ],
                &[],
            ),
        ),
        (
            "ddns",
            event(
                "ddns",
                "A dynamic DNS entry was updated.",
                &[
                    ("name", string("Its name in `dns.dynamic`.")),
                    (
                        "names",
                        list(json!({"type": "string"}), "The names it updates."),
                    ),
                    ("address", or_null(string("The IPv4 address sent."))),
                    ("ipv6", or_null(string("The IPv6 address sent."))),
                ],
                &[],
            ),
        ),
        (
            "blocklists",
            event("blocklists", "The blocklists were fetched again.", &[], &[]),
        ),
        (
            "dns-filters",
            event(
                "dns-filters",
                "The DNS filter lists were fetched again.",
                &[],
                &[],
            ),
        ),
        (
            "lease",
            event(
                "lease",
                "A link that follows the master went up or down.",
                &[
                    ("link", string("The interface.")),
                    ("up", boolean("Up, or down.")),
                    ("ok", ok()),
                ],
                &[],
            ),
        ),
        (
            "conntrackd",
            event(
                "conntrackd",
                "Connection tracking had trouble following a change of role.",
                &[
                    ("state", string("The new role.")),
                    (
                        "failed",
                        list(json!({"type": "object"}), "Each step that failed."),
                    ),
                ],
                &[],
            ),
        ),
        (
            "dhcp-takeover",
            event(
                "dhcp-takeover",
                "This node took over the pair's DHCP.",
                &[("scope", string("Whose clients it took."))],
                &[],
            ),
        ),
        (
            "dhcp-handback",
            event(
                "dhcp-handback",
                "This node gave the peer's DHCP back.",
                &[],
                &[],
            ),
        ),
        (
            "ipv6-withdrawn",
            event(
                "ipv6-withdrawn",
                "The withdrawn IPv6 prefixes announced to hosts changed.",
                &[
                    ("announced", json!({"description": "What is announced."})),
                    ("ok", ok()),
                ],
                &[],
            ),
        ),
    ]
}

/// The types of [`events`].
pub fn event_types() -> Vec<&'static str> {
    events().iter().map(|(t, _)| *t).collect()
}

fn status() -> Vec<(&'static str, Value)> {
    let lifetimed = object(
        "An address or prefix, and what is left of its lifetimes.",
        &[("address", string("As `address/length`."))],
        &[
            (
                "preferred_seconds",
                int("Seconds left of the preferred lifetime. Absent: forever."),
            ),
            (
                "valid_seconds",
                int("Seconds left of the valid lifetime. Absent: forever."),
            ),
        ],
    );
    let sent = json!({
        "type": ["object", "null"],
        "description": "The addresses the provider was last sent.",
        "properties": {
            "v4": {"type": ["string", "null"]},
            "v6": {"type": ["string", "null"]},
        },
    });
    vec![
        (
            "Status.Sync",
            object(
                "The node's configuration, and how it stands with its peer's. The `peer` \
                 fields are null on a standalone node.",
                &[
                    ("active", int("The active generation.")),
                    ("confirmed", int("The last confirmed generation.")),
                    (
                        "pending",
                        json!({
                            "type": ["object", "null"],
                            "description": "The generation that waits to be confirmed.",
                            "required": ["id", "reverts_in"],
                            "properties": {
                                "id": int("The generation."),
                                "reverts_in": int("Seconds until it reverts."),
                            },
                        }),
                    ),
                    (
                        "desired_hash",
                        string("SHA-256 of the active generation's document."),
                    ),
                    (
                        "applied_hash",
                        or_null(string(
                            "The hash of what the firewall runs. Null while it isn't what was \
                             applied.",
                        )),
                    ),
                    (
                        "state",
                        string(
                            "`standalone`, or the pair's: `in-sync`, `applying`, `apply-failed`, \
                             `peer-behind`, `local-behind`, `diverged`, `peer-unreachable`, \
                             `unpaired` or `unknown`.",
                        ),
                    ),
                    ("peer", or_null(string("The peer's name."))),
                    ("peer_reachable", boolean("Whether the peer answers.")),
                    ("peer_active", or_null(int("The peer's active generation."))),
                    (
                        "peer_desired_hash",
                        or_null(string("The peer's `desired_hash`.")),
                    ),
                    (
                        "peer_applied_hash",
                        or_null(string("The peer's `applied_hash`.")),
                    ),
                    (
                        "image",
                        or_null(string("The booted image, as `name@digest`.")),
                    ),
                    ("peer_image", or_null(string("The peer's booted image."))),
                    (
                        "peer_version",
                        or_null(string("The peer's Sparewall version.")),
                    ),
                    (
                        "peer_health",
                        or_null(string(
                            "The peer's health as a failover to it counts it, `ok`, `degraded` or \
                             `failed`: without the checks that don't bear on holding the gateway \
                             addresses. Null while the peer doesn't answer or can't say yet. \
                             Absent from nodes older than 0.15.0.",
                        )),
                    ),
                    (
                        "peer_level",
                        or_null(string(
                            "The peer's health level, `ok`, `degraded` or `failed`, with every \
                             check, as its own `health` has it. Null while the peer doesn't \
                             answer or can't say yet. Absent from nodes older than 0.16.0.",
                        )),
                    ),
                    (
                        "peer_role",
                        or_null(string(
                            "The peer's VRRP role. Null while the peer doesn't answer or doesn't \
                             know it. Absent from nodes older than 0.16.0.",
                        )),
                    ),
                    (
                        "sync_public_key",
                        or_null(string("This node's WireGuard key for the sync tunnel.")),
                    ),
                    (
                        "last_error",
                        or_null(string("The last trouble with the peer, in words.")),
                    ),
                    (
                        "last_apply_ms",
                        or_null(int(
                            "How long the last apply took, in milliseconds. Null before the first \
                             since the coordinator started.",
                        )),
                    ),
                ],
                &[],
            ),
        ),
        (
            "Status.Links",
            map(
                json!({"type": "string"}),
                "Each network interface's state, by name, as the kernel says it, such as `up`, \
                 `down` or `unknown`.",
            ),
        ),
        (
            "Status.Vrrp",
            object(
                "The node's role in a pair.",
                &[(
                    "role",
                    or_null(string(
                        "As keepalived says it, such as `MASTER`, `BACKUP` or `FAULT`. Null on a standalone node, and before \
                         keepalived says.",
                    )),
                )],
                &[],
            ),
        ),
        (
            "Status.Conntrack",
            object(
                "The connection-tracking table. Null where the kernel doesn't say.",
                &[
                    ("count", or_null(int("Connections tracked now."))),
                    ("max", or_null(int("How many it holds."))),
                ],
                &[],
            ),
        ),
        (
            "Status.Services",
            map(
                json!({"type": "string"}),
                "Each service the generation needs, by what it serves (`dhcp`, `dns`, `ntp`, \
                 `vrrp`), and its state: `active` while it runs, or else what it is instead, \
                 in words. Always empty from nodes older than 0.15.0.",
            ),
        ),
        (
            "Status.Tls",
            object(
                "The certificates served on the management network.",
                &[(
                    "fingerprint",
                    or_null(string("SHA-256 of the node's own self-signed certificate.")),
                )],
                &[],
            ),
        ),
        (
            "Status.Health",
            object(
                "The node's health.",
                &[
                    (
                        "level",
                        string("The worst check's: `ok`, `degraded` or `failed`."),
                    ),
                    (
                        "checks",
                        list(
                            object(
                                "One check.",
                                &[
                                    (
                                        "name",
                                        string(
                                            "Stays the same from release to release, for alerts \
                                             to match on.",
                                        ),
                                    ),
                                    ("level", string("`ok`, `degraded` or `failed`.")),
                                    (
                                        "message",
                                        string("For people: the words may change in any release."),
                                    ),
                                ],
                                &[],
                            ),
                            "Each check that applies to this node.",
                        ),
                    ),
                ],
                &[],
            ),
        ),
        (
            "Status.Update",
            object(
                "The background update check. Absent from nodes older than 0.4.0.",
                &[
                    ("enabled", boolean("Whether it is on.")),
                    ("running", string("The version this node runs.")),
                ],
                &[
                    ("target", string("The image it checks.")),
                    (
                        "available",
                        string(
                            "What that offers: `none`, `newer`, `rebuild` or `different`. Absent \
                             until a check succeeds.",
                        ),
                    ),
                    ("version", string("The version offered.")),
                    ("digest", string("The image offered, by digest.")),
                    (
                        "blocked",
                        string("Why this node can't move straight to it, in words."),
                    ),
                    ("first", string("The image to move to first.")),
                    ("checked", string("When the last check ran (RFC 3339).")),
                    (
                        "succeeded",
                        string("When the last one succeeded (RFC 3339)."),
                    ),
                    ("error", string("Why the last check failed, in words.")),
                ],
            ),
        ),
        (
            "Status.Ipv6",
            map(
                object(
                    "One network's IPv6.",
                    &[
                        ("iface", string("The interface.")),
                        ("mode", string("`dhcpv6`, `ra`, `static` or `delegated`.")),
                    ],
                    &[
                        (
                            "addresses",
                            list(
                                reference("Status.Lifetimed"),
                                "The interface's global addresses.",
                            ),
                        ),
                        (
                            "delegated",
                            list(
                                reference("Status.Lifetimed"),
                                "The prefixes DHCPv6 delegated to it.",
                            ),
                        ),
                        (
                            "default_gateway",
                            string("The gateway of its IPv6 default route."),
                        ),
                        (
                            "prefixes",
                            list(
                                json!({"type": "string"}),
                                "An inside network's: the prefixes it advertises.",
                            ),
                        ),
                    ],
                ),
                "Each network with IPv6, by name. Absent when none has it, and from nodes older \
                 than 0.6.0.",
            ),
        ),
        ("Status.Lifetimed", lifetimed),
        (
            "Status.DynamicDns",
            map(
                object(
                    "One entry.",
                    &[
                        (
                            "names",
                            list(json!({"type": "string"}), "The names it updates."),
                        ),
                        ("provider", string("Its DNS provider.")),
                        (
                            "address",
                            or_null(string("The IPv4 address they should have.")),
                        ),
                        (
                            "ipv6",
                            or_null(string("The IPv6 address they should have.")),
                        ),
                        ("sent", sent),
                        ("updated", or_null(int("When it was sent (Unix seconds)."))),
                        (
                            "error",
                            or_null(string("Why the last update failed, in words.")),
                        ),
                        (
                            "active",
                            boolean("Whether this node is the one that updates it."),
                        ),
                    ],
                    &[],
                ),
                "Each `dns.dynamic` entry, by name. Absent without entries, and from nodes older \
                 than 0.8.0.",
            ),
        ),
        (
            "Status.Schedules",
            map(
                object(
                    "One schedule.",
                    &[
                        ("on", boolean("Whether its rules apply now.")),
                        (
                            "until",
                            or_null(string(
                                "When that next changes: RFC 3339, with the offset of the \
                                 document's time zone. Null if it never does.",
                            )),
                        ),
                        (
                            "rules",
                            list(json!({"type": "string"}), "Its rules, as `pair:rule`."),
                        ),
                    ],
                    &[],
                ),
                "Each schedule a rule uses, by name. Absent when no rule has one, and from nodes \
                 older than 0.11.0.",
            ),
        ),
    ]
}

/// Every schema here, by name.
pub fn schemas() -> Value {
    let mut out: serde_json::Map<String, Value> = status()
        .into_iter()
        .map(|(n, v)| (n.to_string(), v))
        .collect();
    let mut any = vec![];
    for (ty, mut v) in events() {
        if DIAGNOSTIC.contains(&ty) {
            let d = v["description"].as_str().unwrap_or_default();
            v["description"] = json!(format!("{d} For diagnosis: may change in any release."));
        }
        let name = format!("Event.{ty}");
        any.push(reference(&name));
        out.insert(name, v);
    }
    // A type this release doesn't have, or one that may change.
    let stable: Vec<&str> = event_types()
        .into_iter()
        .filter(|t| !DIAGNOSTIC.contains(t))
        .collect();
    let mut other = string("Its type.");
    other["not"] = json!({"enum": stable});
    any.push(object("Any other.", &[("type", other)], &[]));
    out.insert(
        "Event".into(),
        json!({
            "description": "Something that happened: its `type`, and the fields of that type. \
                            Skip a type you don't know: a later release may add more.",
            "anyOf": any,
        }),
    );
    Value::Object(out)
}
