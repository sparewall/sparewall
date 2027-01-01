# The HTTP API

`sparewall-httpd` serves the coordinator's Varlink interfaces over HTTPS,
on the management network, once the document enables it
(`management.web`). [`openapi.json`](openapi.json) describes every call:
its parameters, reply, errors, and the role it needs
(`x-sparewall-role`). It is generated from the interfaces themselves, and
a test fails when it falls behind them:

```shell
SPAREWALL_UPDATE_OPENAPI=1 cargo test -p sparewalld openapi
```

The web UI's **API** page lists the same calls, from the node's own
`/openapi.json`: each with its role (greyed out above yours), its
parameters and reply, and a `curl` example for that node.

The conventions follow systemd's
[varlink-http-bridge](https://github.com/systemd/varlink-http-bridge), so
a generic Varlink-over-HTTP client works with a token.

## Calls

`POST /call/<interface>.<Method>` with the method's parameters as a JSON
object (an empty body is `{}`). The reply's parameters come back as a
JSON object with status 200.

```shell
curl -sk -H "Authorization: Bearer $TOKEN" --json '{"limit": 5}' \
    https://fw1/call/org.sparewall.Firewall.History
```

### Streams

With `?more=true`, a method that streams answers with an RFC 7464 JSON
text sequence (`application/json-seq`): each reply is a record (RS, JSON,
LF). There are seven, and any other method refuses `?more=true` with a
400:

| Method | `?more=true` | It ends |
| --- | --- | --- |
| `Firewall.Subscribe` | optional; without it, you only get the first event | when you close the connection |
| `Diagnostics.FollowLogs`, `FollowHits` | needed | when you close the connection |
| `Diagnostics.Capture` | optional | after the record with `end`, which says why |
| `Diagnostics.Ping`, `Traceroute`, `Lookup` | optional | after the record with `exit`, the tool's exit status |

- **The first record** of `Subscribe` is an event of type `subscribed`,
  and that of `FollowLogs` and `FollowHits` has no entry. It says that the
  stream has started: whatever happens from then on is in it.
- **An error comes as the last record,** also when the call is refused at
  once, since the status is 200 by then. It looks like the body of any
  other [error](#errors): a record with `error` is one, and no reply has
  that field. A call refused before the stream starts has a status of
  its own, as for a wrong or expired token. One with no token at all is
  refused in the stream.
- **A connection that closes without a last record** was cut: the node
  went down, or restarted. A stream that ends by itself says so.

## What a later release may add

Within 1.x, a call keeps its parameters and its role, and its reply keeps
its fields, but a release may add to both. So ignore a reply field you
don't know; the description leaves replies open for that. Parameters are
closed: a node refuses one it doesn't know, with `InvalidParameter`, and
does nothing. That holds since 0.15.0; up to 0.14.2, a node ignores one
on any method that takes parameters, and goes on without it. The design
has [everything 1.x promises](../design.md#what-1x-promises).

- **The node's version** is `update.running` in `Status`'s reply. Check
  it before sending a parameter that a later release added.
- **The description's `info.version`** is the API's version, not a
  node's: `0.1` before Sparewall 1.0, then `1` for as long as 1.x lasts.

- **`Status`:** `Status.Sync`, `Status.Health` and the others describe
  its parts.
- **Events:** `Subscribe` sends objects with a `type`, described as
  `Event.<type>`. Skip a type you don't know. The events said to be for
  diagnosis may change in any release.
- **Documents** (`GetConfig`, `Export`): a later release may add fields,
  and new forms of a value: a field that takes text may later take a
  list or a map too.
- **Errors:** a call may answer with an error it didn't before. Over
  HTTP, keep the status even if the body doesn't decode, and go by it
  for an error you don't know. Over Varlink, treat one you don't know as
  a failed call.
- **Words:** a field that lists its values, such as a check's `level`,
  may gain one. Messages, details and errors in words are for people, and
  may change in any release.
- **Health checks:** a check's `name` stays the same, here and as the
  `check` label of `sparewall_health_check_level`, so an alert can match
  on it.

## Errors

An error keeps its Varlink name and parameters, with a message in words:

```json
{
  "error": "org.sparewall.Firewall.ValidationFailed",
  "parameters": {
    "errors": ["networks.users.vlan: expected an integer"],
    "issues": [
      {
        "path": "networks.users.vlan",
        "pointer": "/networks/users/vlan",
        "message": "expected an integer"
      }
    ]
  },
  "message": "validation failed:\n  networks.users.vlan: expected an integer"
}
```

### Where a problem is

`ValidationFailed` lists each problem twice: as a line in `errors`
(`path: message`, as the CLI prints it), and in `issues` with its place
in the document, so a form can mark the field at fault. `Validate`'s
reply does the same for its `warnings`. Nodes before 0.8.0 send no
`issues`.

- **`path`:** the place as the validator names it: names joined by `.`,
  and `[n]` for a list index, as in `networks.lan.dhcp.ranges[0]`. A
  name that would not read back as itself (one holding a `.`, `[`, `]`,
  a quote or a `\`, starting or ending with whitespace, or empty) is quoted
  with `'`, with `\'` and `\\` for a `'` or `\` inside, so a path reads
  one way only:
  `policy.'users->wan'.rules.'allow.web'.action`. Policy keys are always
  quoted, for their `->`.
- **`pointer`:** the same place as an [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901)
  JSON Pointer: `/policy/users->wan/rules/allow.web/action`. It may name
  a field the document leaves out, when that field is required.
- **Neither:** both are null for a problem with no place in the
  document, such as a dry run's failure or a refused password.

Both forms stay as they are through 1.x.

| Status | Errors |
| --- | --- |
| 400 | `NotSupported`, `InvalidParameter`, `ExpectedMore`; a malformed call |
| 401 | `PermissionDenied` with role `none`: no valid credentials |
| 403 | `PermissionDenied`: the role does not allow the call |
| 404 | `NotFound`, `MethodNotFound`, `InterfaceNotFound`; `Httpd.NotFound`: no such path |
| 405 | `Httpd.MethodNotAllowed`: a call that is not a POST |
| 409 | `Conflict`, `NotPending`, `ConfirmTimeout` |
| 413 | `Httpd.TooLarge`: a request body over 4 MiB |
| 422 | `ValidationFailed` |
| 429 | `Httpd.TooManyLogins`: `Login` only, for `retry_after` more seconds (also the `Retry-After` header), after [failed logins](../operations.md#users) from the same address |
| 502 | `Httpd.Unavailable`: the coordinator did not answer |
| 503 | `PeerUnreachable`, `ServiceUnavailable` |
| 500 | Anything else (`ApplyFailed`) |

The `org.sparewall.Httpd` errors are the gateway's own, and have no
parameters.

The bridge answers every service error with 500 and the error as a
string; Sparewall keeps the parameters, which name the fields at fault,
and a status per error. A client that reads only `error` works with both.

## Credentials

- **Scripts** send an API token (`sparewall token create`) as
  `Authorization: Bearer <token>`.
- **Browsers** log in with `org.sparewall.Auth.Login`, which also sets
  the session in the `sparewall_session` cookie (`HttpOnly`, `Secure`,
  `SameSite=Strict`). Every request with the cookie must also carry the
  `X-Sparewall-Request` header, which a cross-site form cannot send.
  `org.sparewall.Auth.Logout` ends the session.

Each call reaches the coordinator's restricted socket bound to the
caller's token or session, and the coordinator checks it against that
role (`Bind` and `Login` need none). `sparewall-httpd` has no authority
of its own.
