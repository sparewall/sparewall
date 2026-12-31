# Running an HA pair

Two nodes run as active/standby: keepalived moves the gateway addresses,
conntrackd moves connection state with them, and Kea runs its own
hot-standby HA. All replication runs inside a WireGuard tunnel between
the nodes, over the sync network.

On two-NIC nodes behind plain switches, the sync network is the LAN,
which is the management network too
([`examples/two-nic-pair.yaml`](../examples/two-nic-pair.yaml)): the WAN
on one port of each node, everything else on the other, no VLANs at all.
The tunnel carries everything the nodes say to each other, and WireGuard
drops anything not authenticated by the peer's key, so a LAN client can
neither read nor inject sync traffic. It can, by spoofing the peer's
address, send the tunnel's port packets that WireGuard rejects, which
costs the nodes some CPU: a flood could slow replication. Sync fails only
with the LAN link itself, which moves the gateway as any lost link does.
Where the LAN's clients are not trusted, or with a VLAN-aware switch
anyway, a `sync` VLAN of its own, which nothing else reaches, is the
stronger choice ([`examples/pair.yaml`](../examples/pair.yaml)).

## Pairing

1. Install and bootstrap both nodes ([getting-started.md](getting-started.md)).
2. Read each node's sync-tunnel public key:
   ```shell
   ssh admin@fw1 sudo sparewall status | grep 'sync key'
   ssh admin@fw2 sudo sparewall status | grep 'sync key'
   ```
3. Put both keys in the document and apply it **on each node**:
   ```yaml
   cluster:
     nodes: [fw1, fw2]
     sync_network: lan        # or a dedicated sync VLAN
     sync_keys:
       fw1: "<fw1's key>"
       fw2: "<fw2's key>"
   ```
4. The tunnel comes up and the nodes find each other. From then on a
   change applied on either node is pushed to the other once confirmed.

Until both keys are in, a node of a pair offers no DHCP leases: Kea's
HA runs through the tunnel, and two unpaired nodes would otherwise hand
out the same pool. To serve DHCP from the first node before the second
is keyed, set `dhcp.ha: off` until then.

Private keys never leave their node; only public keys are in the document.
Cluster secrets (such as the remote-access VPN server key) are sent through
the tunnel and re-encrypted by the receiving node.

### The sync tunnel's post-quantum key

WireGuard's own key exchange is X25519. Someone who records the sync
traffic today could decrypt it once a quantum computer can break X25519,
and everything replication carries is in it, cluster secrets included.
So each node also runs [Rosenpass](https://rosenpass.eu/), a post-quantum
key exchange, in a container with no privileges (#497). Every two minutes
the two nodes agree a fresh WireGuard preshared key with it, and
sparewalld puts the key on the tunnel. A recording of a tunnel with such a
key reveals nothing, even to a quantum computer.

- **Nothing to set up.** Once both sync keys are in the document, the
  nodes swap their Rosenpass public keys through the tunnel and start.
  The first key is there within seconds; the `sync-pq` health check says
  how old the key is. A pair upgraded from an earlier release gets it
  once both nodes run 0.12.0.
- **It never breaks the tunnel.** If Rosenpass stops on either node, or
  can't reach the other, the tunnel keeps the last key: still safe
  against a recording, only no longer fresh. `sync-pq` is degraded after
  10 minutes without an exchange; the pair never fails over for it. Each
  node keeps the last key on disk (`/var/lib/sparewall/rosenpass/`, root
  only), so one that reboots comes back with the key its peer still
  holds.
- **Nor do two different keys.** If both nodes start an exchange at the
  same moment, as they may when the sync network comes back after a cut,
  Rosenpass can give each a different key, and WireGuard's next handshake
  fails ([rosenpass#452](https://github.com/rosenpass/rosenpass/issues/452)).
  When a handshake is overdue since a new key went on, a node restarts
  its Rosenpass for a fresh exchange (#549). WireGuard keeps its session
  for three minutes, so the tunnel usually carries on through it. After
  a longer cut, it can take about half a minute more to come back. If
  handshakes keep failing for another reason, the restarts get further
  apart, up to half an hour.
- **Nor does a peer without it.** If the tunnel has had no handshake
  for 10 minutes and no new key has come in that time (the other node
  rolled back to a release without Rosenpass, say), a node goes back to
  WireGuard's own key exchange, and `sync-pq` says so. The next exchange
  puts a post-quantum key back. Someone who blocks the tunnel for 10
  minutes gets the same, which is no less than the pair had before.
- **Rosenpass's port** is the sync tunnel's plus one (UDP 51872 by
  default), between the nodes' sync addresses. nft admits it from the
  peer's sync address only, as it does the tunnel.
- **A node replaced** (its sync key changed in the document) starts over:
  the tunnel runs on WireGuard's key exchange alone until the first new
  exchange, seconds later.
- **Nothing sensitive crosses before the key is in use** (#512, #601).
  Until a WireGuard handshake has used a post-quantum key, a node sends
  its peer neither cluster secrets nor configuration. With the first
  key, a node restarts the tunnel's session, so that takes seconds, not
  the two minutes to WireGuard's next handshake. `sparewall sync --from`
  waits too. So a node that is rebuilt and paired again gets its
  secrets, and the configuration that uses them, only then. The `pair`
  check says when sync is held. If Rosenpass stays down on either node
  while the tunnel works, sync stays held, and `sync-pq` says why;
  `cluster.sync_post_quantum: false` turns the hold off with the rest. A
  peer on a release without Rosenpass (0.11 or earlier) is sent to as
  before. A peer on 0.12.0 to 0.14.1 still sends its own secrets as soon
  as it has a key, so upgrade both nodes before you rebuild or pair one
  again.
- **Turning it off:** `cluster.sync_post_quantum: false`. Validation warns
  that the tunnel then relies on X25519 alone.

**Secrets that crossed the tunnel before** it used its first post-quantum
key were only protected by X25519. That's so on a pair set up before
0.12.0, and also on one set up, or with a node rebuilt, on 0.12.0 to
0.14.1: those releases waited for the key, not for the tunnel to use it
(#601). If someone may have recorded the sync network's traffic then,
replace the cluster secrets once `sync-pq` is ok on both nodes: the
remote-access VPN server keys and peers' preshared keys, DNS and ACME credentials, the
backup password, API tokens, and the admin password. `sparewall secret
list` shows what the pair holds.

## A gateway on the management network

A management network with its own way out takes a `gateway`: one address
for both nodes, or each node's own. For example, two VMs on different
hypervisors, each routing through its own host:

```yaml
networks:
  mgmt:
    port: uplink
    vlan: 99
    role: management
    addresses: { fw1: 10.0.99.2/24, fw2: 10.0.99.3/24 }
    gateway: { fw1: 10.0.99.1, fw2: 10.0.99.254 }
```

A map names every node, and each address is in the network's subnet. The
WAN's default route is preferred when there is one. A pair's WAN takes a
single `gateway`, since its public address moves between the nodes.

## The WAN

The nodes need no public address of their own. Give them private
addresses on the WAN link, and put the public block (the gateway address,
any extra addresses and the ISP's gateway) in a subnet of its own:

```yaml
networks:
  wan:
    port: uplink
    vlan: 10
    role: wan
    addresses: { fw1: 10.0.10.2/24, fw2: 10.0.10.3/24 }
    vip: 203.0.113.1/29
    extra_vips: [203.0.113.5/29]
    vrid: 10
    gateway: 203.0.113.6
```

The master holds every public address and the default route; the backup
reaches the internet through the master, as the gateway address, so
upgrades, ACME, NTP and backups work on either node. Nothing from the
private addresses reaches the ISP. Public node addresses in the same
subnet as `vip` still work as before.

The public addresses sit on `swwan`, a link with the VRRP virtual MAC
(`00:00:5e:00:01:0a` here), so the ISP sees them behind one MAC whichever
node is the master. Many ISP gateways ignore gratuitous ARP, or ignore it
from a MAC they have not heard from in a while, which a standby's own MAC
always is. If the MAC behind the gateway addresses changed at a handover,
such a gateway would drop the site's traffic until its ARP cache expired,
often for minutes. The upstream sees one more MAC than the nodes' own:
an upstream that limits MACs per port (port security, or a modem in
bridge mode with a CPE limit) must allow it.

Upgrading a pair from a release before 0.3.3 moves the public addresses
from a node's own MAC to the virtual MAC once, at the upgrade's
handover: a gateway that ignores gratuitous ARP may drop traffic then,
once, until its cache expires.

If the upstream cannot learn one more MAC, set `vmac: false` on the WAN
(schema revision 3, read by 0.4.0 and later): the public addresses and
the public route go on the WAN link itself, on the master's own MAC, as
before 0.3.3. The cost is the problem above: every handover changes the
MAC behind the gateway addresses, and a gateway that ignores gratuitous
ARP drops traffic until its cache expires. Only a pair's WAN with
private node addresses and a static block takes `vmac`; a leased WAN
always uses the virtual MAC.

With one public address leased by DHCP, give the nodes private addresses
and a `vrid`, and no `vip`:

```yaml
networks:
  wan:
    port: uplink
    vlan: 10
    role: wan
    dhcp_client: true
    addresses: { fw1: 10.0.10.2/24, fw2: 10.0.10.3/24 }
    vrid: 10
```

The master runs the DHCP client on `swwan`, a link with the VRRP virtual
MAC (`00:00:5e:00:01:0a` here), so the ISP sees one MAC and one client and
the lease moves with the gateway. Another network of the pair must have
a gateway address: the lease follows its VRRP master.

## IPv6

A pair takes IPv6 as a standalone node does ([IPv6 on the
WAN](operations.md#ipv6-on-the-wan), [IPv6 on inside
networks](operations.md#ipv6-on-inside-networks)), with what moves at a
failover held by the master (#215):

- **A leased WAN** (`dhcp_client` and a `vrid`) takes `dhcpv6` or `ra`,
  on `swwan`, which is up on the master only. With `dhcpv6` the master
  alone runs the DHCPv6 client, with a DUID made from the virtual MAC and
  the `vrid` as its IAID, so the ISP sees one client whichever node asks,
  and gives a new master the same address and prefix. The client sends no
  Release when a node stops being the master. With `ra` there is no
  DHCPv6 client: the address comes by SLAAC from the virtual MAC, the
  same on either node, and there is no delegated prefix.
- **A static block** takes `mode: static` with a `vip`, the gateway
  address the ISP routes the block to, which moves with the IPv4 ones:

  ```yaml
  networks:
    wan:
      # ... the static block above
      ipv6:
        mode: static
        prefix: "2001:db8:10::/64"
        vip: "2001:db8:10::1"
        gateway: "2001:db8:10::fffe"
  ```

  The nodes take no IPv6 address of their own on the WAN. The master
  holds the `vip` and the virtual MAC's link-local address
  (`fe80::200:5eff:fe00:1XX`, `XX` the WAN's `vrid` in hex), the source
  of its neighbour solicitations; the backup's `swwan` has neither and
  sends nothing, not even a multicast listener report from the virtual
  MAC.
- **Other WAN shapes are IPv4 only:** IPv6 on a pair's WAN needs it on the
  virtual MAC, either as a static block with private node addresses or as
  the one DHCP lease. A WAN with `vmac: false`, public node addresses in
  the gateway address's subnet, or each node leasing its own address is
  refused with `ipv6` (#247).
- **Inside networks** need a `vrid`. Each network's gateway is `fe80::1`,
  on the IPv6 VRRP virtual MAC (`00:00:5e:00:02:<vrid>`), up on the master
  only: it sends the router advertisements, and names `fe80::1` as the
  resolver where the network's DNS is the node's. The nodes take no
  global address there, so an `ipv6` object with `source: address` on an
  inside network is refused; `source: prefix` holds the network's /64.
  Over IPv6 on the management network, each node is managed at its own
  link-local address ([management over
  IPv6](operations.md#ipv6-on-inside-networks)).
- **At a failover** the new master routes the /64s of the prefix its
  peer last reported, for that prefix's remaining valid lifetime, until
  its own DHCPv6 reply arrives; hosts keep their addresses and
  connections. With the same DUID and IAID the reply is normally the same
  prefix. If the ISP delegates another, the networks renumber as on a
  standalone node, the old prefix advertised as deprecated (#232). The
  backup tracks the master's prefix from its hellos, so a failover in
  that time goes on deprecating it.
- **Health:** the `ipv6` check runs on the master. The backup's is ok
  while it is the backup, as it has no IPv6 on the WAN by design, and
  degraded in FAULT.

## A resolver on each node

By default, DHCP hands out the gateway address as the resolver, and it
moves to the other node at a failover. To give clients a resolver on each
node instead, name the nodes' own addresses:

```yaml
dhcp:
  users:
    options: { dns: [192.0.2.2, 192.0.2.3] }
```

Each node then answers on its own address on that network as well as on
the gateway address, whichever node is the master, and its `dns-listen`
health check covers it. A client that knows both can ask the other when
one doesn't answer. How soon it does is up to the client: some wait a few
seconds on the first address at every lookup while it's down. You can
list the gateway address too.

The addresses must be on the network itself, and the resolver must serve
it (`dns.networks`; by default, every network with DHCP). `validate`
warns when DHCP hands out an address of the firewall's where the resolver
doesn't answer.

## Changing configuration

Apply a change on either node; it runs there first and is pushed to the
other node only once confirmed. Make risky changes on the BACKUP, which
carries no traffic. The full contract, including what happens if a node
fails or restarts midway, is in
[design.md](design.md#configuration-lifecycle).

A change to the sync link itself (the `sync` network's addresses, VLAN or
port, `cluster.sync_port`, or a sync key) goes to the other node first,
through the current tunnel. The node you made it on decides whether both
keep it, once the other node has confirmed it over the new tunnel (and
you have, if you asked for a confirm window). If the new tunnel never
comes up, or you don't confirm, both return to the old tunnel within a
few minutes. Make such a change on its own, with nothing else pending.

## Sync states

`sparewall status` shows the pair's state:

| State | Meaning |
| --- | --- |
| `in-sync` | Both nodes hold and run the same configuration |
| `peer-behind` | The peer lacks newer generations; they are being pushed |
| `local-behind` | This node is behind; it will receive the newer generations |
| `apply-failed` | A node holds the configuration but could not apply it |
| `diverged` | Both nodes changed while apart; you decide which wins |
| `peer-unreachable` | The sync tunnel or the peer is down |

While the peer is unreachable, changes are refused unless you pass
`--allow-diverge`. Resolve divergence with
`sparewall sync --from <node>`: the other node's diverged generation is
kept on disk, not lost. An `operator` runs it on the node that takes the
other's configuration; an `admin`, on either.

## Replacing an existing gateway

To stage a pair (or a standalone node) beside the firewall it replaces,
on the same VLANs, apply the real document with `cluster.hold: true`.
Everything is rendered, applied and paired as usual, but no gateway
address is claimed: keepalived runs with every instance held in FAULT,
a standalone node does not install its gateway addresses, and Kea runs
(HA included) with no pools, reservations or authority, so it neither
offers leases nor NAKs the old server's clients. Health shows a
degraded `held` check, so the pair can be checked in sync, its sync
tunnel and conntrackd up, before cutover.

Cut over with one small change, confirm-or-revert like any other:

```shell
sparewall set cluster.hold=false --confirm 300
```

Take the old gateway's addresses off first (or in the same maintenance
window): until then both would answer for them. Setting
`cluster.hold=true` again hands the addresses back.

What a hold cannot prove: Kea HA serves nothing while held, so leases
are first handed out after the cutover; VRRP elections are first held
then too.

## Rebuilding one node

A node that is lost, or reinstalled on purpose (a new disk, or a new
root filesystem), is rebuilt beside its peer, which keeps the pair in
service and hands the new node everything it needs. Nothing needs to
come from a backup. The examples rebuild fw2 beside fw1; swap the names
to rebuild fw1.

1. If the node still runs, move the gateway addresses off it
   (`sparewall failover --to <peer>`), then shut it down.
2. Install it again with the **same node name**
   ([getting-started.md](getting-started.md)). It comes up in bootstrap
   mode with a new sync key, since a node's keys never leave it.
3. Read its new key:
   ```shell
   ssh admin@fw2 sudo sparewall status | grep 'sync key'
   ```
4. On the peer, replace the old key with it. The peer can't reach the
   node it knew, so the change needs `--allow-diverge`:
   ```shell
   ssh admin@fw1 sudo sparewall set cluster.sync_keys.fw2=<new key> --confirm 0 --allow-diverge
   ```
5. Apply the peer's document on the new node:
   ```shell
   ssh admin@fw1 sudo sparewall export -o json | ssh admin@fw2 'cat > /tmp/pair.json'
   ssh admin@fw2 sudo sparewall apply -f /tmp/pair.json --confirm 0
   ```
6. The tunnel comes up and Rosenpass keys it. Only once the tunnel uses
   that key does the peer
   send the cluster secrets and the configuration (#512), so the
   remote-access keys and preshared keys arrive over a post-quantum
   tunnel. Kea's HA copies the leases, and conntrackd copies the
   connection tracking.
7. Wait until `sparewall status` says `in-sync` on both nodes, and the
   `sync-pq` and `pair` checks are ok. The new node is the backup.
   `sparewall failover --to <rebuilt node>` moves the addresses to it, if you
   want it to be the master.

To rebuild both nodes, do one, then the other: the pair stays in service
throughout. CI rebuilds each node of a pair in turn this way, with a
connection through the pair that never breaks (#513).

## Failover

A node whose health is **failed** puts its VRRP instances into FAULT and
the other node takes over the gateway addresses; *degraded* never causes a
failover. On becoming master, a node commits the connection-tracking state
it received from its peer, so established flows continue.

### Moving the addresses back: `sparewall failover`

The pair does not fail back by itself (`nopreempt`): a node that returns
finds a master and stays the backup, even if it is the larger one. So
the priority you configured decides the master only when both nodes
start together. To move the gateway addresses where you want them, run
on either node:

```shell
sparewall failover             # to the node with the higher priority
sparewall failover --to fw2    # to a named node
```

The master yields and the target takes over as it would from a failed
node, connection tracking included. The old master then returns as
BACKUP and stays there. The command returns once the target is master.
It refuses if the target is not the backup, its health is not `ok`
(degraded, failed, or a required link down; a check degraded for a reason
that says nothing about holding the addresses, such as a stale
blocklist, a certificate the master hasn't issued yet, or the master not
answering ARP, doesn't count, #452), it is not running the same
configuration, or the pair is held or not in sync. If the target does
not take over within a minute, the addresses stay where they were.

A degraded target is still working, and what degrades it may have
nothing to do with holding the addresses: a blocklist the publisher has
refused for a while, say. `sparewall failover --allow-degraded` hands
over to it anyway, after saying so in the journal. A failed target is
never taken.

Use it:

- after a planned upgrade or restart of both nodes, when the smaller one
  came back first;
- after replacing a node;
- before maintenance on the current master, to move the addresses off it
  first.

**Automatic failback.** To have the higher-priority node take the
addresses back by itself, set a delay:

```yaml
cluster:
  vrrp:
    preempt_delay_s: 300
```

The node then takes over once it has been up and eligible for that long.
This gives up the guarantee that the pair never bounces: if the node
flaps, the delay is the only thing between it and the gateway addresses.
`validate` warns while it is set. With it set, a `sparewall failover` to
the lower-priority node lasts only until the delay has passed.
