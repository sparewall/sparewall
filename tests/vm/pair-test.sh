#!/bin/bash
# Two-node suite (design: milestone 3): pairing, push, the gateway address,
# DHCP from the Kea HA pair, a cut sync VLAN with divergence resolved by
# `sync --from`, and failover when the master dies, with an established
# TCP connection (conntrackd) and the client's lease (Kea HA) surviving
# it. With IMAGE set (the image the disk was built from), the failed node
# then returns, an unsigned image is refused, and `sparewall upgrade`
# rolls the pair onto a derived image served from a local registry,
# handing the gateway over between the reboots, then again onto new
# content under the same reference, started on the backup. Remote-access VPN clients
# (vpn.sh) measure tunnel recovery and inner-flow continuity across the
# master loss and the rolling upgrade.
#
#   [IMAGE=localhost/sparewall:ci] tests/vm/pair-test.sh WORKDIR
#       (reuses WORKDIR/output/qcow2/disk.qcow2 from boot-test.sh)
set -euo pipefail
WORK=${1:?usage: pair-test.sh WORKDIR}
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$WORK"
# shellcheck source=vpn.sh
. "$HERE/vpn.sh"

# shellcheck source=pair-lib.sh
. "$HERE/pair-lib.sh"
# shellcheck source=wan-probe.sh
. "$HERE/wan-probe.sh"
pair_taps

cleanup() {
    local rc=$?
    sudo rm -rf "${WG_DIR:-/nonexistent}"
    if [ $rc -ne 0 ]; then
        [ -f flow.log ] && { echo "--- flow.log"; tail -5 flow.log; }
        [ -f fwd.log ] && { echo "--- fwd.log"; tail -5 fwd.log; }
        for c in $VPN_CLIENTS; do
            echo "--- VPN client $c"; ns "$c" wg show wg0 2>/dev/null || true
        done
        for f in vpn-tcp.log vpn-udp.log vpna.ping natc.ping upgrade.log; do
            [ -f "$f" ] && { echo "--- $f"; tail -5 "$f"; }
        done
        [ -f "$VPN_RESULTS" ] && cat "$VPN_RESULTS"
        [ -z "${V6_DUMP:-}" ] || v6_dump
        dump_nodes
    fi
    selinux_reports
    sudo pkill -f "$HERE/echo.py" 2>/dev/null || true
    pkill -f "$HERE/ddns-stub.py" 2>/dev/null || true
    sudo podman rm -f sw-pebble sw-pebble-dns >/dev/null 2>&1 || true
    [ -n "${BL_PID:-}" ] && kill "$BL_PID" 2>/dev/null || true
    sudo pkill -f "ping -D -i 0.2" 2>/dev/null || true
    [ -n "${REGISTRY:-}" ] && sudo podman rm -f "$REGISTRY" >/dev/null 2>&1 || true
    stop_pair
    [ $rc -ne 0 ] || ! declare -F selinux_gate >/dev/null || selinux_gate || exit 1
}
trap cleanup EXIT
v6_dump() {
    set +e
    echo "--- isp"; ns isp ip -6 addr show dev eth0; ns isp ip -6 route; ns isp ip -6 neigh
    echo "--- users"; ns users ip -6 addr show dev eth0; ns users ip -6 route
    ns users sysctl net.ipv6.conf.eth0.accept_ra net.ipv6.conf.eth0.autoconf net.ipv6.conf.eth0.disable_ipv6
    ns users timeout 10 rdisc6 eth0
    echo "--- users pings the vip, then the ISP"
    ns users ping -6 -c 2 -W 2 2001:db8:10::1; ns users ping -6 -c 2 -W 2 2001:db8:10::fffe
    ns users ip -6 neigh
    local n
    for n in fw1 fw2; do
        echo "--- $n"
        at "$n" 'ip -6 addr; ip -6 route; ip -br link
            networkctl status users swgw20 swwan --no-pager -n 0
            cat /run/systemd/network/40-sparewall-swgw20.network 2>/dev/null
            sudo journalctl -b -u systemd-networkd --no-pager | grep -iE "ndisc|radv|swgw|swwan|prefix|ipv6" | tail -40
            sudo journalctl -b -u sparewalld --no-pager | grep -iE "ipv6|link that follows|swgw" | tail -20
            sudo nft list chain inet sparewall input | head -40
            ip -6 neigh; sysctl -a 2>/dev/null | grep -E "ipv6.conf.(all|default|users|swgw20|swwan|wan).forwarding"
            ip -6 route get 2001:db8:10::fffe from 2001:db8:20::ff:fe00:20 iif swgw20
            sudo nft list chain inet sparewall forward
            echo "-- route and address changes"
            sudo journalctl -b -u sw-route-monitor --no-pager -o cat | grep -E "swwan|swgw|default" | tail -60'
    done
    set -e
} 2>&1

log "booting two nodes"
boot "${FW1[@]}"
boot "${FW2[@]}"
wait_for 900 "fw1 SSH" at fw1 true
wait_for 300 "fw2 SSH" at fw2 true

log "pairing"
vpn_keys
pair_doc < "$HERE/site-pair.yaml" | vpn_doc > pair.yaml
pair_up

log "each node is named for itself (#109)"
hostnames() { for n in fw1 fw2; do [ "$(at $n hostname)" = $n ] || return 1; done; }
hostnames || fail "the hostnames are $(at fw1 hostname) and $(at fw2 hostname), not fw1 and fw2"

log "the sync tunnel's post-quantum key, from Rosenpass (#497)"
pq_level() { status "$1" | jq -r '.health.checks[] | select(.name == "sync-pq") | .level'; }
pq_ok() { [ "$(pq_level "$1")" = ok ]; }
wait_for 180 "both nodes to hold the same post-quantum key" pq_keyed
wait_for 30 "fw1's sync-pq check" pq_ok fw1
wait_for 30 "fw2's sync-pq check" pq_ok fw2
first_psk=$(psk fw1)
# Each waits for a handshake that used the key, not for the key (#601).
proved() { at "$1" 'sudo journalctl -b -u sparewalld -o cat' | grep 'the sync tunnel is protected by its post-quantum key' >/dev/null; }
for n in fw1 fw2; do
    wait_for 60 "$n's sync tunnel to use its post-quantum key" proved "$n"
    [ "$(at $n 'sudo stat -c %a /var/lib/sparewall/rosenpass/psk')" = 600 ] \
        || fail "$n keeps its post-quantum key readable by others"
    at $n "sudo nft list chain inet sparewall input" | grep -q 'udp dport 51872 accept comment "infra:sync-pq"' \
        || fail "$n doesn't admit Rosenpass from its peer"
done

log "the post-quantum key: rotated, and kept when Rosenpass stops (#497)"
rotated() { pq_keyed && [ "$(psk fw1)" != "$first_psk" ]; }
wait_for 300 "a new post-quantum key on both nodes" rotated
# Stopped on the backup past the three minutes after which the master's
# Rosenpass writes a stale key: that key is never installed, so the
# tunnel keeps the last good one, and nothing fails over.
kept_psk=$(psk fw1)
if is_backup fw2; then master=fw1 backup=fw2; else master=fw2 backup=fw1; fi
is_master $master || fail "no master before stopping Rosenpass: $(role fw1), $(role fw2)"
at $backup 'sudo systemctl stop sparewall-rosenpass'
sleep 200
at $master 'sudo journalctl -b -u sparewall-rosenpass --no-pager' | grep -q ' stale$' \
    || fail "$master's Rosenpass never reported a stale key with $backup's stopped"
[ "$(psk fw1)" = "$kept_psk" ] && [ "$(psk fw2)" = "$kept_psk" ] \
    || fail "the post-quantum key changed while $backup's Rosenpass was stopped"
is_master $master && is_backup $backup || fail "the pair failed over while $backup's Rosenpass was stopped"
in_sync $backup >/dev/null || fail "$backup fell out of sync while its Rosenpass was stopped"
at $backup 'sudo systemctl start sparewall-rosenpass'
fresh() { pq_keyed && [ "$(psk fw1)" != "$kept_psk" ]; }
wait_for 120 "a fresh post-quantum key once $backup's Rosenpass is back" fresh

log "a change on fw1 reaches fw2"
at fw1 'sudo sparewall set dhcp.users.lease_time=3600 --confirm 0'
gen=$(at fw1 'sudo sparewall status -o json' | jq .sync.active)
fw2_gen() { [ "$(at fw2 'sudo sparewall status -o json' | jq .sync.active)" = "$gen" ]; }
wait_for 120 "fw2 at generation $gen" fw2_gen

log "the admin password reaches the peer (#89)"
printf 'console only\n' | at fw1 'sudo sparewall passwd'
takes_password "$(shadow_hash fw1)" 'console only' || fail "fw1's admin password is not set"
fw2_password() { [ "$(shadow_hash fw2)" = "$(shadow_hash fw1)" ]; }
wait_for 60 "fw2 has fw1's admin password" fw2_password

# A change to the sync link goes to the peer first, through the current
# link; each node keeps it once the peer confirms over the new one (#25).
move_sync() { # fw1-address fw2-address
    log "moving the sync link to $1 and $2"
    at fw1 "sudo sparewall set networks.sync.addresses.fw1=$1/30 networks.sync.addresses.fw2=$2/30 --confirm 0"
    gen=$(at fw1 'sudo sparewall status -o json' | jq .sync.active)
    for n in fw1 fw2; do wait_for 240 "$n settled on generation $gen" settled "$n" "$gen"; done
    at fw2 "ip -br addr show sync" | grep -q "$2/30" || fail "fw2's sync address is not $2"
    at fw1 "sudo wg show swsync endpoints" | grep -q "$2:" || fail "fw1's tunnel does not reach $2"
}
move_sync 10.255.1.1 10.255.1.2
move_sync 10.255.0.1 10.255.0.2

# The admin never confirms: fw1 reverts at its deadline; fw2 confirmed the
# change over the new link but stays in doubt, finds fw1 again on the old
# link, and follows it back (review of #34).
log "an unconfirmed sync-link move reverts on both nodes"
before=$(at fw1 'sudo sparewall status -o json' | jq .sync.active)
at fw1 "sudo sparewall set networks.sync.addresses.fw1=10.255.1.1/30 networks.sync.addresses.fw2=10.255.1.2/30 --confirm 30 --no-prompt"
in_doubt() { at fw2 'sudo sparewall status -o json' | jq -e '.health.checks[] | select(.name == "applied") | .message | test("in doubt")' >/dev/null; }
wait_for 120 "fw2 holds the move in doubt" in_doubt
for n in fw1 fw2; do wait_for 420 "$n back on generation $before" settled "$n" "$before"; done
at fw2 "ip -br addr show sync" | grep -q "10.255.0.2/30" || fail "fw2 is not back on the old sync address"

log "the gateway address and DHCP"
. "$HERE/conformance.sh"
dhcp_script
ns users ip addr flush dev eth0
# After a configuration change Kea HA resynchronizes before serving again.
got_lease() { ns users busybox udhcpc -i eth0 -n -q -t 5 -T 3 -s "$WORK/udhcpc.sh" >/dev/null 2>&1; }
wait_for 120 "a DHCP lease from the pair" got_lease
ns users ping -c 2 -W 2 192.0.2.1 >/dev/null || fail "gateway address unreachable"
client_ip() { ns users ip -4 -br addr show dev eth0 | awk '{print $3}' | cut -d/ -f1; }
LEASE=$(client_ip)
LEASES=/var/lib/containers/storage/volumes/sparewall-kea-leases/_data/kea-leases4.csv
fw2_has_lease() { at fw2 "sudo grep -q '^$LEASE,02:00:00:00:00:20' $LEASES"; }
wait_for 60 "fw2 holds the lease of $LEASE (Kea HA)" fw2_has_lease
# The passthrough class in the document (#143) reaches the client.
cat > "$WORK/udhcpc-tftp.sh" <<SH
#!/bin/sh
[ "\$1" = bound ] && echo "\$tftp" > "$WORK/tftp"
exit 0
SH
chmod +x "$WORK/udhcpc-tftp.sh"
ns users busybox udhcpc -i eth0 -n -q -t 5 -T 3 -s "$WORK/udhcpc-tftp.sh" >/dev/null 2>&1 \
    || fail "no DHCP lease from the pair for the passthrough check"
[ "$(cat "$WORK/tftp")" = tftp.pair.test ] \
    || fail "the pair's passthrough class did not reach the client: '$(cat "$WORK/tftp")'"

log "the WAN: private node addresses, the public ones on the master (#54)"
# sw-isp is the ISP's gateway (203.0.113.254), with an outside address
# behind it answering with the source each connection came from.
wan_ns isp 203.0.113.254
ns isp ip addr add 198.18.0.1/32 dev lo
ns isp python3 "$HERE/echo.py" whoami &
# Like a cable operator's gateway (#176): it ignores ARP that claims the
# gateway addresses from a MAC it no longer knows, and trusts the MAC it
# has cached for minutes. A node's own MAC stands for the unknown one: a
# standby's is silent toward the ISP for as long as it is the standby.
# With the VRRP virtual MAC on the master's public side, no node ever
# claims them from its own MAC, and a handover changes nothing here.
VMAC=00:00:5e:00:01:0a
ns isp sysctl -qw net.ipv4.neigh.eth0.base_reachable_time_ms=600000 \
    net.ipv4.neigh.eth0.delay_first_probe_time=600 net.ipv4.neigh.eth0.gc_stale_time=600
ns isp nft -f - <<EOF
table arp isp {
    chain in {
        type filter hook input priority 0;
        arp saddr ip { 203.0.113.1, 203.0.113.5 } arp saddr ether { ${FW1[3]}, ${FW2[3]} } counter drop comment "own-mac-claims"
    }
}
EOF
public_route() { at "$1" 'ip route show default' | grep -q 'via 203.0.113.254 dev swwan'; }
swwan_tx() { at "$1" 'cat /sys/class/net/swwan/statistics/tx_packets'; }
isp_mac() { ns isp ip -j neigh show 203.0.113.1 dev eth0 | jq -r '.[0].lladdr // empty'; }
check_wan() { # master backup
    public_route "$1" || fail "$1 (master) has no default route via the ISP: $(at "$1" 'ip route show default')"
    ! public_route "$2" || fail "$2 (backup) has the public default route"
    local n src tx mac
    tx=$(swwan_tx "$2") || fail "$2 (backup) has no swwan"
    for n in "$1" "$2"; do
        src=$(egress "$n") || fail "$n cannot reach the outside"
        [ "$src" = 203.0.113.1 ] || fail "$n reached the outside as $src, not 203.0.113.1"
    done
    # The ISP knows the gateway address by the virtual MAC only.
    mac=$(isp_mac)
    [ "$mac" = "$VMAC" ] || fail "the ISP has 203.0.113.1 at ${mac:-no MAC}, not the virtual MAC $VMAC"
    # Read first, then match: with pipefail, `grep -q` exiting at the match
    # can leave nft writing to a closed pipe, and SIGPIPE fails the check.
    claims=$(ns isp nft list chain arp isp in)
    grep -q 'packets 0 ' <<<"$claims" \
        || fail "a node claimed a gateway address from its own MAC: $claims"
    # The backup's macvlan sent nothing while its peer's traffic went out.
    [ "$(swwan_tx "$2")" = "$tx" ] || fail "$2 (backup) sent from the virtual MAC ($tx, then $(swwan_tx "$2") packets)"
    check_wan6 "$1" "$2"
}
# IPv6 with a static block (#215): the ISP routes the users network's
# /64 to the WAN's vip, which keepalived moves with the IPv4 ones, and
# the gateway on users is fe80::1. The backup's swwan stays silent with
# IPv6 on as well (check_wan), sending not even an MLD report.
log "IPv6: a static block on the WAN's vip, fe80::1 on users (#215)"
V6_DUMP=1
ns isp sysctl -qw net.ipv6.conf.all.forwarding=1
ns isp ip -6 addr add 2001:db8:10::fffe/64 dev eth0 nodad
ns isp ip -6 route add 2001:db8:20::/64 via 2001:db8:10::1 dev eth0
at fw1 'sudo sparewall merge -f - --confirm 0' <<'JSON'
{"networks": {"wan": {"ipv6": {"mode": "static", "prefix": "2001:db8:10::/64",
                               "vip": "2001:db8:10::1", "gateway": "2001:db8:10::fffe"}},
              "users": {"ipv6": {"mode": "static", "prefix": "2001:db8:20::/64"}}},
 "policy": {"users->wan": {"action": "accept"}}}
JSON
wait_for 120 "fw1 in sync with IPv6" in_sync fw1
wait_for 60 "fw2 in sync with IPv6" in_sync fw2
# Every route and address change from here, for a failure's log: which
# step takes the master's IPv6 default route away. Until each node's
# next reboot.
for n in fw1 fw2; do
    at "$n" 'sudo systemd-run -q --unit sw-route-monitor ip -ts monitor route address' || true
done
# The client: the flush above took its link-local address too.
ns users ip -6 addr add fe80::20/64 dev eth0 nodad 2>/dev/null || true
client6() {
    # ip prints the address compressed (the client's is 2001:db8:20::ff:fe00:20).
    ns users rdisc6 -1 eth0 >/dev/null 2>&1 || true
    ns users ip -6 -br addr show dev eth0 scope global -tentative | grep -o '2001:db8:20:[0-9a-f:]*' | head -1 | grep .
}
wait_for 60 "the client's SLAAC address in 2001:db8:20::/64" client6
C6=$(client6)
vip6() { at "$1" 'ip -6 -br addr show dev swwan' | grep -q ' 2001:db8:10::1/64'; }
ll6() { at "$1" 'ip -6 -br addr show dev swwan' | grep -q ' fe80::200:5eff:fe00:10a/64'; }
isp_mac6() { ns isp ip -j -6 neigh show 2001:db8:10::1 dev eth0 | jq -r '.[0].lladdr // empty'; }
check_wan6() { # master backup
    vip6 "$1" || fail "$1 (master) does not hold 2001:db8:10::1: $(at "$1" 'ip -6 -br addr show dev swwan')"
    ! vip6 "$2" || fail "$2 (backup) holds 2001:db8:10::1"
    # The virtual MAC's link-local address, the source of the master's
    # neighbour solicitations for forwarded packets: the master's alone.
    ll6 "$1" || fail "$1 (master) has no fe80::200:5eff:fe00:10a on swwan"
    ! ll6 "$2" || fail "$2 (backup) has fe80::200:5eff:fe00:10a on swwan"
    at "$1" 'ip -6 route show default' | grep -q 'via 2001:db8:10::fffe dev swwan' \
        || fail "$1 (master) has no IPv6 default route via the ISP: $(at "$1" 'ip -6 route show default')"
    # The first may be a few seconds after the gateway link came up.
    wait_for 30 "the client reaches the ISP over IPv6 through $1" \
        ns users ping -6 -c 1 -W 2 2001:db8:10::fffe
    [ "$(isp_mac6)" = "$VMAC" ] || fail "the ISP has 2001:db8:10::1 at $(isp_mac6), not the virtual MAC $VMAC"
}

wait_for 30 "fw1 reaches the outside" egress fw1
check_wan fw1 fw2

# keepalived (2.3.4 to 2.4.3 at least) takes the whole sync group out of
# MASTER for a few seconds at a reload that adds an instance to it, and
# comes back without the IPv6 default route, which it still counts as
# set. The master's coordinator reloads keepalived once more, which puts
# the route back and moves no address.
log "the master's IPv6 default route outlives a network added to the pair"
route6() { at "$1" 'ip -6 route show default' | grep 'via 2001:db8:10::fffe dev swwan' >/dev/null; }
at fw1 'sudo sparewall merge -f - --confirm 0' <<'JSON'
{"networks": {"added": {"port": "trunk", "vlan": 40, "vrid": 40, "vip": "10.40.0.1/24",
                        "addresses": {"fw1": "10.40.0.2/24", "fw2": "10.40.0.3/24"}}},
 "zones": {"added": {"networks": ["added"]}}}
JSON
wait_for 120 "fw1 in sync with the added network" in_sync fw1
wait_for 60 "fw2 in sync with the added network" in_sync fw2
wait_for 30 "fw1 is the master with the added network" is_master fw1
wait_for 60 "fw1 (master) has its IPv6 default route again after a network was added" route6 fw1
# The repair takes no address away: none leaves the WAN link after it.
t=$(at fw1 'sudo journalctl -b -u sparewalld --no-pager -o short-unix' \
    | awk '/reloaded keepalived to put it back/ {t = int($1)} END {print t}')
if [ -n "$t" ]; then
    sleep 5 # longer than keepalived takes to become the master again
    gone=$(at fw1 "sudo journalctl -b -u sw-route-monitor --since @$t --no-pager -o cat" \
        | grep 'Deleted.* swwan .*inet' | grep -v 'inet6 fe80:' || true)
    [ -z "$gone" ] || fail "the repair's reload took addresses away: $gone"
else
    echo "keepalived kept the route: nothing to repair"
fi
check_wan fw1 fw2
echo '{"networks": {"added": null}, "zones": {"added": null}}' \
    | at fw1 'sudo sparewall merge -f - --confirm 0'
wait_for 120 "fw1 in sync without the added network" in_sync fw1
wait_for 60 "fw2 in sync without the added network" in_sync fw2
wait_for 30 "fw1 is the master without the added network" is_master fw1
wait_for 60 "fw1 (master) has its IPv6 default route after a network was removed" route6 fw1
check_wan fw1 fw2

log "nothing the pair serves inside answers from the WAN (#363)"
# At the gateway addresses, on the master, and at each node's own WAN
# address, which the ISP reaches from one of the nodes' private subnet.
# UDP 53 at the gateway address is the VPN's extra port, so WireGuard
# takes it, and stays silent too. Kea serves users in HA, and no node
# offers a lease on the WAN.
ns isp ip addr add 10.0.10.250/24 dev eth0
b1=$(wan_drops fw1)
b2=$(wan_drops fw2)
wan_probe isp 203.0.113.1 2001:db8:10::1 10.0.10.2 10.0.10.3
wan_dhcp_probe isp 203.0.113.1 10.0.10.2 10.0.10.3
ns isp ip addr del 10.0.10.250/24 dev eth0
[ "$(wan_drops fw1)" -gt "$b1" ] || fail "fw1's infra:wan-services counted none of the probes"
[ "$(wan_drops fw2)" -gt "$b2" ] || fail "fw2's infra:wan-services counted none of the probes"

log "VRRP adverts are untracked, so the WAN egress SNAT leaves them alone (#174)"
# Rewritten, an advert carries the gateway address as its source, which
# its checksum covers: the standby rejects every one on the WAN instance.
for n in fw1 fw2; do
    # A failed query is a failure, not an empty table.
    tracked=$(at "$n" 'sudo conntrack -L -p 112 2>/dev/null') \
        || fail "cannot list $n's conntrack table"
    [ -z "$tracked" ] || fail "$n tracks VRRP: $tracked"
done
at fw2 'sudo journalctl -b -u keepalived --no-pager' > fw2-keepalived.log \
    || fail "cannot read fw2's keepalived journal"
grep -q 'Entering BACKUP STATE' fw2-keepalived.log \
    || fail "fw2's keepalived journal has no BACKUP transition: $(tail -5 fw2-keepalived.log)"
! grep -q 'Invalid VRRPv3 checksum' fw2-keepalived.log \
    || fail "the standby rejects the master's adverts: $(grep -m3 'Invalid VRRPv3' fw2-keepalived.log)"

# Staging beside another gateway (#51): held, the pair runs and stays in
# sync but claims no gateway address and offers no lease; released, it
# takes over. Twice, so a hold after a release is covered too.
gateway_up() { ns users ping -c 1 -W 1 192.0.2.1 >/dev/null 2>&1; }
gateway_down() { ! gateway_up; }
fw2_backup() { [ "$(role fw2)" = BACKUP ]; }
both_held() {
    [ "$(role fw1)" = FAULT ] && [ "$(role fw2)" = FAULT ] \
        && status fw1 | jq -e '.health.checks[] | select(.name == "held")' >/dev/null \
        && status fw2 | jq -e '.health.checks[] | select(.name == "held")' >/dev/null
}
for round in 1 2; do
    log "held (round $round): no gateway address, no lease"
    at fw1 'sudo sparewall set cluster.hold=true --confirm 0'
    wait_for 120 "both nodes held, in FAULT" both_held
    wait_for 30 "the gateway address gone" gateway_down
    ! public_route fw1 && ! public_route fw2 || fail "a held node has the public default route"
    wait_for 120 "fw1 in sync while held" in_sync fw1
    wait_for 60 "fw2 in sync while held" in_sync fw2
    ! got_lease || fail "DHCP offered a lease while held"
    log "released (round $round)"
    at fw1 'sudo sparewall set cluster.hold=false --confirm 0'
    wait_for 120 "fw1 master again" is_master fw1
    wait_for 30 "the gateway address back" gateway_up
    wait_for 120 "fw1 in sync after the release" in_sync fw1
    wait_for 60 "fw2 BACKUP after the release" fw2_backup
done
check_wan fw1 fw2
wait_for 120 "a DHCP lease again after the release" got_lease
[ "$(client_ip)" = "$LEASE" ] || fail "the client got $(client_ip) after the hold, not its lease $LEASE"

log "echo servers behind the servers VLAN"
# TCP (7000) and UDP (7001) echo servers in sw-guests. A TCP client sends
# a line every half second on one connection, counting the echoes; the
# UDP client sends a datagram every 0.3 s, logging each reply.
ns guests ip addr flush dev eth0
ns guests ip addr add 198.51.100.10/24 dev eth0
ns guests ip route replace default via 198.51.100.1
ns guests python3 "$HERE/echo.py" server &
ns guests python3 "$HERE/echo.py" udpserver &
sleep 1
vpn_setup

log "the peer's diagnostics, through this node (#268)"
# The master's and the backup's routes differ (the gateway addresses), so
# fw2's read through fw1 must be fw2's own.
routes() { jq -S 'map(del(.expires)) | sort_by(.destination, .table, .gateway)'; }
own=$(at fw2 'sudo sparewall routes -4 -o json' | routes)
through=$(at fw1 'sudo sparewall routes -4 -o json --node fw2' | routes)
[ -n "$own" ] && [ "$own" = "$through" ] \
    || fail "fw2's routes through fw1 differ from fw2's own: $(diff <(echo "$own") <(echo "$through") | head -20)"
[ "$own" != "$(at fw1 'sudo sparewall routes -4 -o json' | routes)" ] \
    || fail "fw1's routes are fw2's: the comparison shows nothing"
# A stream, relayed as it comes: ping from fw2, through fw1.
at fw1 'sudo sparewall ping --node fw2 -n 1 127.0.0.1' | grep -q '1 received' \
    || fail "ping through fw1 from fw2 did not run"
at fw1 'sudo sparewall logs --node fw2 -u sparewalld -n 5' | grep -q . \
    || fail "fw2's logs through fw1 are empty"
# The CLI fails, as it should: keep its output rather than its status.
out=$(at fw1 'sudo sparewall routes --node fw9 2>&1' || true)
grep -q 'no node "fw9" here' <<<"$out" \
    || fail "a node outside the pair was not refused: $out"

log "packet captures (#265)"
# A ping from a client on users, captured on each node: fw1's here, and
# fw2's through fw1. The pcap comes to this host, which reads it back.
capture_ping() { # node-to-ask capture-args address file
    local n=$1 args=$2 addr=$3 file=$4 pid
    at "$n" "sudo sparewall capture users --filter 'icmp and host $addr' --seconds 8 -w - $args" \
        > "$file" 2> "$file.err" &
    pid=$!
    sleep 4
    # Started: a second one on that node is refused.
    if [ -z "$args" ]; then
        out=$(at fw1 'sudo sparewall capture users --seconds 2 -w /dev/null 2>&1' || true)
        grep -q 'one at a time' <<<"$out" || fail "a second capture on fw1 was not refused: $out"
        # tcpdump runs in the helper's domain, as its dynamic user.
        at fw1 'ps -eo label,user,comm' | grep -E 'sparewall_capture_t' \
            || fail "no tcpdump in sparewall_capture_t: $(at fw1 'ps -eo label,user,comm' | grep -E 'tcpdump|capture')"
    fi
    ns users ping -c 3 -i 0.3 -W 2 "$addr" >/dev/null || fail "users cannot ping $addr"
    wait "$pid" || fail "the capture on $n failed: $(cat "$file.err")"
    cat "$file.err"
    local got
    got=$(tcpdump -nr "$file" 2>/dev/null | grep -c "ICMP echo request" || true)
    [ "$got" -ge 3 ] || fail "the capture ($args) holds $got of the 3 pings: $(tcpdump -nr "$file" 2>&1 | head)"
}
capture_ping fw1 "" 192.0.2.2 "$WORK/fw1.pcap"
capture_ping fw1 "--node fw2" 192.0.2.3 "$WORK/fw2.pcap"
# Each capture is in the journal of the node it ran on, with who asked
# (sparewalld's fields are F_ ones).
records() { at "$1" "sudo journalctl -b -u sparewalld -o verbose --no-pager -g '^capture $2\$'"; }
records fw1 started | grep -q 'F_NETWORK=users' || fail "fw1's journal has no record of its capture"
records fw2 ended | grep -q 'F_CAPTURE=the peer' \
    || fail "fw2's journal has no record of the capture fw1 asked for: $(records fw2 ended | tail -20)"
records fw1 ended | grep -E 'F_(CAPTURE|BYTES|PACKETS|END)=' | tail -8
# Nothing stays behind: no helper.
! at fw1 'systemctl list-units --no-legend "sparewall-capture@*"' | grep -q . \
    || fail "a capture helper outlived its capture"
# Only an admin may capture.
OP=$(at fw1 'sudo sparewall token create ci-capture --role operator -q')
out=$(at fw1 "SPAREWALL_TOKEN=$OP sparewall capture users -w /dev/null 2>&1" || true)
grep -qi 'permission' <<<"$out" || fail "an operator's capture was not refused: $out"
at fw1 'sudo sparewall token revoke ci-capture' >/dev/null

log "an API token made on one node works on the other (#398)"
# For a scraper or script that uses the gateway address, whichever node
# holds it. Checked again after the failover, and revoked on the other
# node once fw1 is back.
FOLLOW=$(at fw1 'sudo sparewall token create follows-the-pair --role viewer -q')
token_works() { at "$1" "SPAREWALL_TOKEN=$FOLLOW sparewall status -o json" | jq -e .role >/dev/null; }
wait_for 120 "the token made on fw1 to work on fw2" token_works fw2

log "the LAN cannot reach the peer API, even with a permissive policy"
# A client on users routes to the sync-tunnel addresses through fw1 (issue #3).
ns users ip route replace 169.254.77.0/24 via 192.0.2.2
peer_api() { ns users timeout 3 bash -c "exec 3<>/dev/tcp/$1/8649" 2>/dev/null; }
at fw1 "sudo sparewall set 'policy.users->self.action=accept' --confirm 0"
wait_for 120 "fw1 in sync after opening users->self" in_sync fw1
ns users timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.2/22' 2>/dev/null \
    || fail "users->self accept did not open fw1 to the LAN"
for a in 169.254.77.1 169.254.77.2; do
    ! peer_api "$a" || fail "a LAN client reached the peer API at $a"
done
# A rollback restores the original policy on both nodes and stays (#4).
at fw1 'sudo sparewall rollback'
wait_for 120 "fw1 in sync after the rollback" in_sync fw1
wait_for 120 "fw2 in sync after the rollback" in_sync fw2
sleep 15
for n in fw1 fw2; do
    [ "$(at "$n" "sudo sparewall get 'policy.users->self.action'")" = drop ] \
        || fail "$n does not run the rolled-back policy"
done
! peer_api 169.254.77.1 || fail "a LAN client reached the peer API after the rollback"
ns users ip route del 169.254.77.0/24

log "cutting only the sync VLAN"
for t in swtap1s swtap2s; do sudo bridge vlan del dev "$t" vid 4000; done
wait_for 120 "fw1 reports the peer down" unreachable fw1
wait_for 60 "fw2 reports the peer down" unreachable fw2
# VRRP runs on the other VLANs: nothing fails over.
[ "$(role fw1)" = MASTER ] && [ "$(role fw2)" = BACKUP ] \
    || fail "roles changed when only the sync VLAN was cut: fw1 $(role fw1), fw2 $(role fw2)"
for n in fw1 fw2; do
    lvl=$(at "$n" 'sudo sparewall status -o json' | jq -r .health.level)
    [ "$lvl" = degraded ] || fail "$n health is $lvl with the sync VLAN cut, not degraded"
done
if at fw1 'sudo sparewall set dhcp.users.lease_time=1800 --confirm 0' 2>/dev/null; then
    fail "a change was accepted with the peer unreachable and no --allow-diverge"
fi
at fw1 'sudo sparewall set dhcp.users.lease_time=1800 --confirm 0 --allow-diverge'
at fw2 'sudo sparewall set dhcp.users.lease_time=900 --confirm 0 --allow-diverge'
for t in swtap1s swtap2s; do sudo bridge vlan add dev "$t" vid 4000; done
diverged() { [ "$(state "$1")" = diverged ]; }
wait_for 120 "fw1 reports divergence" diverged fw1
wait_for 60 "fw2 reports divergence" diverged fw2
# Nothing merges by itself; an admin picks a side.
at fw2 'sudo sparewall sync --from fw1'
wait_for 120 "fw1 in sync after sync --from" in_sync fw1
wait_for 60 "fw2 in sync after sync --from" in_sync fw2
[ "$(at fw2 'sudo sparewall get dhcp.users.lease_time')" = 1800 ] \
    || fail "fw2 did not take fw1's side: $(at fw2 'sudo sparewall get dhcp.users.lease_time')"
[ "$(role fw1)" = MASTER ] || fail "fw1 is $(role fw1) after the sync VLAN returned"

# Losing a replication-only link locally (issue #6), on the master: health
# degrades, nothing fails over, and replication comes back.
sync_loss() { # description, command that breaks it on fw1, command that restores it
    log "sync loss on the master: $1"
    [ "$(level fw1)" = ok ] || {
        at fw1 'sudo sparewall health --verbose' || true
        fail "fw1 health is $(level fw1) before $1"
    }
    at fw1 "$2"
    wait_for 120 "fw1 reports the peer down ($1)" unreachable fw1
    [ "$(level fw1)" = degraded ] || {
        at fw1 'sudo sparewall health --verbose' || true
        fail "fw1 health is $(level fw1) with $1, not degraded"
    }
    at fw1 'sudo sparewall health --verbose' | grep -q '^ *replication *degraded' \
        || fail "the replication check does not report $1"
    sleep 10   # longer than keepalived's fall/rise hold-down
    [ "$(role fw1)" = MASTER ] && [ "$(role fw2)" = BACKUP ] \
        || fail "roles changed with $1: fw1 $(role fw1), fw2 $(role fw2)"
    ns users ping -c 2 -W 2 192.0.2.1 >/dev/null || fail "gateway unreachable with $1"
    at fw1 "$3"
    wait_for 180 "fw1 in sync after restoring $1" in_sync fw1
    wait_for 60 "fw2 in sync after restoring $1" in_sync fw2
    [ "$(role fw1)" = MASTER ] && [ "$(role fw2)" = BACKUP ] \
        || fail "roles changed after restoring $1: fw1 $(role fw1), fw2 $(role fw2)"
    [ "$(level fw1)" = ok ] || fail "fw1 health is $(level fw1) after restoring $1"
}
sync_loss "the sync port down" 'sudo ip link set syncp down' 'sudo ip link set syncp up'
sync_loss "the sync VLAN deleted" 'sudo ip link delete sync' \
    'sudo networkctl reconfigure syncp; sleep 3; ip link show sync >/dev/null 2>&1 || sudo networkctl reload'

log "a connection through the pair"
ns users python3 "$HERE/echo.py" client 198.51.100.10 > flow.log 2>&1 &
echoes() { tail -1 flow.log | grep -qE '^[0-9]+$' && echo "$(tail -1 flow.log)"; }
sleep 3
before=$(echoes) || fail "no echoes through fw1: $(cat flow.log)"
# Let conntrackd send the entry to fw2.
sleep 3
at fw2 'sudo conntrackd -C /run/sparewall/conntrackd/conntrackd.conf -e' | grep -q 'dport=7000' \
    || fail "fw2's external cache does not hold the connection"

log "an extra gateway address: a forward in, SNAT out"
# From the WAN, a connection to 203.0.113.5 reaches the echo server in
# sw-guests (forwards.echo-in); it must survive the failover below.
wan_ns inet 203.0.113.60
ns inet python3 "$HERE/echo.py" client 203.0.113.5 > fwd.log 2>&1 &
fwd_echoes() { tail -1 fwd.log | grep -qE '^[0-9]+$' && echo "$(tail -1 fwd.log)"; }
sleep 3
fwd_before=$(fwd_echoes) || fail "no echoes through the forward on 203.0.113.5: $(cat fwd.log)"
# A forward without dst (forwards.any-in) takes what is sent to any of the
# firewall's own addresses. That it leaves the backup's own traffic alone
# (#616) is what `egress` checks: it uses the same port.
for a in 203.0.113.1 203.0.113.5; do
    got=$(ns inet timeout 5 bash -c "exec 3<>/dev/tcp/$a/7002; echo hello >&3; head -1 <&3") \
        || fail "the forward without dst does not answer on $a"
    [ "$got" = hello ] || fail "the forward without dst answered '$got' on $a, not the echo server"
done
src=$(egress fw2) || fail "the backup cannot reach the outside on a forwarded port"
[ "$src" = 203.0.113.1 ] || fail "the backup reached the outside as $src, not 203.0.113.1"
# The servers network reaches the WAN as 203.0.113.5 (policy servers->wan).
ns inet python3 -c 'import socket
s = socket.create_server(("0.0.0.0", 7002))
c, a = s.accept()
c.sendall(a[0].encode() + b"\n")' &
sleep 1
seen=$(ns guests python3 -c 'import socket
c = socket.create_connection(("203.0.113.60", 7002), timeout=5)
print(c.makefile().readline().strip())') || fail "the servers network cannot reach the WAN"
[ "$seen" = 203.0.113.5 ] || fail "the servers network reached the WAN as $seen, not 203.0.113.5"

log "dynamic DNS: the master publishes the WAN's address (#316)"
DDNS_LOG=$PWD/ddns.log
: > "$DDNS_LOG"
"$HERE/ddns-stub.py" 8098 "$DDNS_LOG" &
printf 'DYNDNS2_USERNAME=fw\nDYNDNS2_PASSWORD=pw\n' | at fw1 'sudo sparewall secret set ddns-test'
# "gone" names a record the provider doesn't have: it answers nohost,
# and the entry stops (#451).
echo '{"dns": {"enabled": false, "dynamic": {"test": {"names": ["vpn.example.org"], "provider": "dyndns2", "credentials": "secret:ddns-test", "options": {"server": "http://10.0.2.2:8098/nic/update"}}, "gone": {"names": ["missing.example.org"], "provider": "dyndns2", "credentials": "secret:ddns-test", "options": {"server": "http://10.0.2.2:8098/nic/update"}}}}}' \
    | at fw1 'cat > /tmp/ddns.json'
at fw1 'sudo sparewall merge -f /tmp/ddns.json --confirm 0' >/dev/null
ddns_updates() { grep -c 'hostname=vpn.example.org&myip=203.0.113.1$' "$DDNS_LOG"; }
ddns_missing() { grep -c 'hostname=missing.example.org' "$DDNS_LOG"; }
ddns_sent() { [ "$(ddns_updates)" -ge "$1" ]; }
wait_for 120 "fw1 sends the dynamic DNS update" ddns_sent 1
# Unchanged, it isn't sent again; the backup sends nothing. More than a
# round (a minute).
sleep 70
[ "$(ddns_updates)" = 1 ] || fail "dynamic DNS updates for an unchanged address: $(cat "$DDNS_LOG")"
[ "$(ddns_missing)" = 1 ] || fail "a stopped entry was sent again: $(cat "$DDNS_LOG")"
# The stop is the pair's, not fw1's alone: the backup's status shows it.
status fw2 | jq -e '.dynamic_dns.gone.error | test("nohost")' >/dev/null \
    || fail "fw2 doesn't know of the stop fw1 was given: $(status fw2 | jq -c .dynamic_dns)"
status fw1 | jq -e '.dynamic_dns.test.updated > 0 and .dynamic_dns.test.active' >/dev/null \
    || fail "fw1's status has no dynamic DNS update: $(status fw1 | jq -c .dynamic_dns)"
status fw2 | jq -e '.dynamic_dns.test.active == false' >/dev/null \
    || fail "fw2 (backup) says it updates dynamic DNS: $(status fw2 | jq -c .dynamic_dns)"

log "a certificate by http-01: the master answers on port 80 of the vip (#610)"
# A test CA at the ISP, which finds every name at the vip.
PEBBLE_IMAGE=${PEBBLE_IMAGE:-ghcr.io/letsencrypt/pebble:latest}
PEBBLE_DNS_IMAGE=${PEBBLE_DNS_IMAGE:-ghcr.io/letsencrypt/pebble-challtestsrv:latest}
mkdir -p pebble
cat > pebble/config.json <<'JSON'
{"pebble": {"listenAddress": "203.0.113.254:14000", "managementListenAddress": "203.0.113.254:15000",
            "certificate": "test/certs/localhost/cert.pem", "privateKey": "test/certs/localhost/key.pem",
            "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": false}}
JSON
ns isp ip link set lo up
sudo podman run -d --name sw-pebble-dns --network ns:/run/netns/sw-isp "$PEBBLE_DNS_IMAGE" \
    -dnsserver 127.0.0.1:8053 -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management 127.0.0.1:8055 \
    -defaultIPv4 203.0.113.1 -defaultIPv6 "" >/dev/null
sudo podman run -d --name sw-pebble --network ns:/run/netns/sw-isp -v "$PWD/pebble:/conf:ro,Z" \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 "$PEBBLE_IMAGE" \
    -config /conf/config.json -dnsserver 127.0.0.1:8053 >/dev/null
sudo podman cp sw-pebble:/test/certs/pebble.minica.pem pebble/ca.pem
sudo chmod a+r pebble/ca.pem
for n in fw1 fw2; do at "$n" 'echo 203.0.113.254 pebble | sudo tee -a /etc/hosts' >/dev/null; done
jq -n --rawfile ca pebble/ca.pem '{tls: {certificates: {edge: {names: ["edge.example.test"],
    acme: {directory: "https://pebble:14000/dir", challenge: "http-01", ca: $ca}}}}}' \
    | at fw1 'cat > /tmp/edge.json'
at fw1 'sudo sparewall merge -f /tmp/edge.json --confirm 0' > edge.txt 2>&1 || fail "the certificate was refused: $(cat edge.txt)"
grep -q 'opens port 80 to the internet' edge.txt || fail "the apply doesn't say that port 80 opens: $(cat edge.txt)"
wait_for 120 "fw2 in sync with the certificate" in_sync fw2
# When fw1 last issued one, and the port as the WAN sees it, before the
# order and after: closed, with nothing listening.
issued() { at "$1" 'sudo journalctl -b -u sparewalld --no-pager -o cat' > issued.txt && grep -c 'issued certificate' issued.txt; }
port_80_closed() { # node
    local l
    ! ns isp timeout 6 python3 -c "$WAN_PROBE_TCP" 203.0.113.1 80 2>/dev/null || return 1
    l=$(at "$1" 'ss -Hltn "sport = :80"; sudo nft -j list set inet sparewall acme_http | jq -c ".nftables[].set.elem // empty"') || return 1
    [ -z "$l" ]
}
has_cert() { at "$1" 'sudo sparewall secret list' > secrets.txt && grep -q '^tls-edge ' secrets.txt; }
port_80_closed fw1 || fail "port 80 is open before an order"
# The loop looks every fifteen minutes, and soon after a start.
at fw1 'sudo systemctl restart sparewalld'
wait_for 120 "fw1's certificate by http-01" has_cert fw1
port_80_closed fw1 || fail "port 80 is open after an order: $(at fw1 'ss -ltnp "sport = :80"; sudo nft list set inet sparewall acme_http')"
wait_for 120 "fw2 has the certificate from fw1" has_cert fw2
[ "$(issued fw2)" = 0 ] || fail "fw2 (backup) ordered a certificate"

log "the resolver on the pair, for the failover (#402)"
# DHCP hands out the nodes' own addresses too (#561), and the network's
# DNS is intercepted, which must leave queries to those alone.
echo '{"dns": {"enabled": true, "domain": "home.arpa", "records": {"printer": "192.0.2.9"}, "intercept": {"users": {}}},
       "dhcp": {"users": {"options": {"dns": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]}}}}' \
    | at fw1 'cat > /tmp/dns.json'
at fw1 'sudo sparewall merge -f /tmp/dns.json --confirm 0' >/dev/null
wait_for 120 "fw2 in sync with the resolver on" in_sync fw2
printer() { [ "$(ns users dig +short +time=2 +tries=1 "@$1" printer.home.arpa A)" = 192.0.2.9 ]; }
for a in 192.0.2.1 192.0.2.2 192.0.2.3; do
    wait_for 60 "the resolver at $a to answer for printer.home.arpa" printer "$a"
done
listen_ok() {
    status "$1" | jq -e '.health.checks[] | select(.name == "dns-listen") | .level == "ok"' >/dev/null
}
wait_for 60 "fw2's (backup) dns-listen check" listen_ok fw2
# The nodes' own lookups stay with DHCP's servers: here the resolver runs,
# but reaches no public DNS (#659). boot-test.sh has the other case.
for n in fw1 fw2; do
    d=$(at "$n" 'resolvectl dns') || fail "resolvectl on $n"
    grep -q '^Global: 127.0.0.1$' <<<"$d" && fail "$n uses its resolver, which reaches no public DNS: $d"
done

log "a blocklist is fetched once for the pair, and the backup takes the master's copy (#410)"
# A publisher may refuse a second fetch of the same list (CrowdSec's
# answers 429): only the master fetches. The list is served from the
# host, which QEMU's user network shows the nodes at 10.0.2.2.
BL=$WORK/bl
mkdir -p "$BL"
printf '198.18.0.77\n2001:db8:dead::/48\n' > "$BL/list.txt"
python3 -m http.server 8099 --bind 127.0.0.1 --directory "$BL" 2> "$BL/http.log" &
BL_PID=$!
echo '{"blocklists": {"test": {"url": "http://10.0.2.2:8099/list.txt", "refresh": "15m"}}}' \
    | at fw1 'cat > /tmp/bl.json'
at fw1 'sudo sparewall merge -f /tmp/bl.json --confirm 0' >/dev/null
bl_holds() { at "$1" 'sudo nft list set inet sparewall bl_test_4' | grep -q '198\.18\.0\.77'; }
wait_for 120 "fw1 (master) to load the blocklist" bl_holds fw1
wait_for 120 "fw2 (backup) to load the master's copy" bl_holds fw2
bl_from_master() {
    status fw2 | jq -e '.health.checks[] | select(.name == "blocklists")
        | .level == "ok" and (.message | contains("by fw1"))' >/dev/null
}
wait_for 60 "fw2's blocklists check to say it has fw1's copy" bl_from_master
# More than a round of each node's loop: still one fetch.
sleep 75
fetches=$(grep -c 'GET /list.txt' "$BL/http.log" || true)
[ "$fetches" = 1 ] || fail "the list was fetched $fetches times, not once: $(cat "$BL/http.log")"
# A cold start of both coordinators at once, with nothing kept: still one
# fetch, as neither knows its role at first (#410).
# (Each wait names its jobs: the list server and the dynamic DNS stub
# run in the background too.)
pids=()
for n in fw1 fw2; do
    at "$n" 'sudo rm -f /var/lib/sparewall/blocklists/*.list && sudo nft flush set inet sparewall bl_test_4' &
    pids+=($!)
done
wait "${pids[@]}"
pids=()
for n in fw1 fw2; do
    at "$n" 'sudo systemctl restart sparewalld' &
    pids+=($!)
done
wait "${pids[@]}"
wait_for 300 "fw1 to load the blocklist again" bl_holds fw1
wait_for 300 "fw2 to load it again" bl_holds fw2
wait_for 120 "fw1 in sync after the restart" in_sync fw1
wait_for 120 "fw2 in sync after the restart" in_sync fw2
sleep 75
fetches=$(grep -c 'GET /list.txt' "$BL/http.log" || true)
[ "$fetches" = 2 ] || fail "after a cold start the list was fetched $((fetches - 1)) times, not once: $(cat "$BL/http.log")"
# The master with no copy takes its peer's (#432): after a role swap the
# old master may hold the only one. No fetch for it.
# (The glob is root's: the directory isn't readable otherwise.) The copy
# comes back on fw1 with fw2's fetch time, and the list is loaded.
bl_time() { at "$1" "sudo sh -c 'stat -c %Y /var/lib/sparewall/blocklists/*.list'" 2>/dev/null; }
t2=$(bl_time fw2)
[ -n "$t2" ] || fail "fw2 has no copy of the list to give"
at fw1 "sudo sh -c 'rm -f /var/lib/sparewall/blocklists/*.list'"
[ -z "$(bl_time fw1)" ] || fail "fw1's copy wasn't removed"
# fw1 stamps it with its own clock, less the copy's age in whole seconds
# (#449): within a few seconds of fw2's time, not to the second.
taken() {
    local t1
    t1=$(bl_time fw1)
    [ -n "$t1" ] && [ $((t1 > t2 ? t1 - t2 : t2 - t1)) -le 5 ]
}
wait_for 150 "fw1 (master) to take fw2's copy" taken
wait_for 90 "fw1 to load it" bl_holds fw1
fetches=$(grep -c 'GET /list.txt' "$BL/http.log" || true)
[ "$fetches" = 2 ] || fail "the master fetched the list rather than take its peer's copy: $(cat "$BL/http.log")"
# Taken once, not traded back and forth between the two every round.
sleep 130
traded=$(at fw1 "sudo journalctl -u sparewalld --since '-120s' --no-pager" | grep -c "took the peer's newer copy" || true)
[ "$traded" = 0 ] || fail "fw1 took fw2's copy again $traded times in 2 min: the two trade it"

vpn_before_loss
log "failover"
sudo kill "$(sudo cat fw1.pid)"; rm -f fw1.pid
vpn_moved "master loss"
wait_for 60 "fw2 master" is_master fw2
ns users ping -c 3 -W 2 192.0.2.1 >/dev/null || fail "gateway address unreachable after failover"
# DNS at the gateway address answers at once: the standby's resolver
# already listened there (ip-freebind). And its dns-listen check asks
# every IPv4 address it listens on, now that it holds them (#402).
seen=$(ns users dig +short +time=2 +tries=3 @192.0.2.1 printer.home.arpa A || true)
[ "$seen" = 192.0.2.9 ] || fail "the resolver at 192.0.2.1 answered '$seen' after the failover (fw2 is the master)"
v4_listeners=$(at fw2 'sudo grep -cE "^ *interface: [0-9.]+$" /run/sparewall/dns/unbound.conf')
listen_all() {
    status fw2 | jq -e --arg n "$v4_listeners addresses" '.health.checks[]
        | select(.name == "dns-listen") | .level == "ok" and (.message | endswith($n))' >/dev/null
}
wait_for 30 "fw2's dns-listen to ask all $v4_listeners of its IPv4 listen addresses" listen_all
# The same connection keeps going through fw2.
sleep 10
grep -q broken flow.log && fail "the connection broke in the failover: $(tail -5 flow.log)"
after=$(echoes) || fail "the connection stalled: $(tail -5 flow.log)"
sleep 3
[ "$(echoes)" -gt "$after" ] && [ "$after" -gt "$before" ] \
    || fail "the connection stalled after the failover ($before, $after, $(echoes))"
# And the one to the extra gateway address, now held by fw2.
grep -q broken fwd.log && fail "the forwarded connection broke in the failover: $(tail -5 fwd.log)"
fwd_after=$(fwd_echoes) || fail "the forwarded connection stalled: $(tail -5 fwd.log)"
[ "$fwd_after" -gt "$fwd_before" ] \
    || fail "the forwarded connection stalled after the failover ($fwd_before, $fwd_after)"
at fw2 'ip -br addr show swwan' | grep -q '203.0.113.5/24' || fail "fw2 does not hold 203.0.113.5"
public_route fw2 || fail "fw2 has no default route via the ISP after the failover"
src=$(egress fw2) || fail "fw2 cannot reach the outside after the failover"
[ "$src" = 203.0.113.1 ] || fail "fw2 reached the outside as $src after the failover"
mac=$(isp_mac)
[ "$mac" = "$VMAC" ] || fail "after the failover the ISP has 203.0.113.1 at ${mac:-no MAC}, not $VMAC"
# The client keeps its IPv6 address and reaches the ISP through fw2.
ns users ip -6 -br addr show dev eth0 | grep -q "$C6" || fail "the client lost $C6 in the failover"
vip6 fw2 || fail "fw2 does not hold 2001:db8:10::1 after the failover"
ns users ping -6 -c 2 -W 2 2001:db8:10::fffe >/dev/null || fail "the client cannot reach the ISP over IPv6 after the failover"
[ "$(isp_mac6)" = "$VMAC" ] || fail "after the failover the ISP has 2001:db8:10::1 at $(isp_mac6), not $VMAC"
wait_for 60 "fw2 reports the peer down" unreachable fw2
token_works fw2 || fail "the token made on fw1 stopped working on fw2 after the failover"
# The new master kept the copy it took from fw1 (#410).
bl_holds fw2 || fail "fw2 lost the blocklist in the failover"
# The client keeps its address, now from fw2. (Without flushing it first:
# the connection above runs from it.)
wait_for 120 "a DHCP lease from fw2" got_lease
[ "$(client_ip)" = "$LEASE" ] || fail "the client got $(client_ip) from fw2, not its lease $LEASE"
# The new master goes on from what the old one sent (#451): an
# unchanged address isn't sent again, and the stopped entry stays
# stopped. More than a round.
sleep 70
[ "$(ddns_updates)" = 1 ] || fail "fw2 sent an unchanged address again after the handover: $(cat "$DDNS_LOG")"
[ "$(ddns_missing)" = 1 ] || fail "fw2 sent the entry fw1 was told to stop: $(cat "$DDNS_LOG")"
status fw2 | jq -e '.dynamic_dns.test.updated > 0 and .dynamic_dns.test.active' >/dev/null \
    || fail "fw2's status doesn't have fw1's update: $(status fw2 | jq -c .dynamic_dns)"
# Deleting the state record clears the stop: the entry is tried again,
# and stops again, without its settings changing.
at fw2 'sudo sparewall secret delete ddns-state' >/dev/null
retried() { [ "$(ddns_missing)" -ge 2 ]; }
wait_for 120 "the stopped entry tried again once its state was deleted" retried

# The new master orders by itself, and answers at the vip it took (#610).
at fw2 'sudo sparewall secret delete tls-edge' >/dev/null
at fw2 'sudo systemctl restart sparewalld'
wait_for 120 "a certificate by http-01 from fw2" has_cert fw2
port_80_closed fw2 || fail "port 80 is open on fw2 after its order"

vpn_after_move "master loss"
[ -n "${IMAGE:-}" ] || { vpn_summary; log "pair PASS (no IMAGE: rolling upgrade skipped)"; exit 0; }

log "fw1 returns and rejoins as the backup"
# Locked while fw1 is down: it follows when it rejoins.
at fw2 'sudo sparewall passwd --lock'
[ "$(shadow_hash fw2)" = '!' ] || fail "fw2's admin password is not locked"
start "${FW1[@]}"
wait_for 300 "fw1 SSH" at fw1 true
wait_for 300 "fw1 in sync" in_sync fw1
wait_for 120 "fw2 in sync" in_sync fw2
# Powered off and back: the tunnel came up on the key fw1 kept, and they
# go on exchanging.
wait_for 180 "both nodes to hold the same post-quantum key after fw1's return" pq_keyed
wait_for 60 "fw1's sync-pq check" pq_ok fw1
fw1_locked() { [ "$(shadow_hash fw1)" = '!' ]; }
wait_for 60 "fw1 follows the lock made while it was down" fw1_locked
wait_for 60 "fw1 backup" is_backup fw1
# Done with the stopped dynamic DNS entry (#451): it would degrade fw1's
# health once it is the master again. (Not before: a change needs the
# peer, and fw1 was down.)
echo '{"dns": {"dynamic": {"gone": null}}}' | at fw2 'cat > /tmp/ddns-gone.json'
at fw2 'sudo sparewall merge -f /tmp/ddns-gone.json --confirm 0' >/dev/null
is_master fw2 || fail "fw2 gave up the gateway when fw1 returned (nopreempt)"
# Revoked on fw2, the token it learned from fw1: revoked on fw1 too.
at fw2 'sudo sparewall token revoke follows-the-pair' >/dev/null
token_refused() { ! token_works "$1"; }
token_refused fw2 || fail "the revoked token still works on fw2"
wait_for 120 "the token revoked on fw2 to be refused on fw1" token_refused fw1
check_wan fw2 fw1

log "failback on request: sparewall failover (#122)"
! at fw2 'sudo sparewall failover --to fw3' || fail "a failover to a node not in the pair went ahead"
healthy() { [ "$(level "$1")" = ok ]; }
wait_for 120 "fw1 healthy, as a failover to it requires" healthy fw1
before=$(echoes) || fail "the connection is gone before the failback: $(tail -3 flow.log)"
# On the master, to the preferred node (fw1, the higher priority).
out=$(at fw2 'sudo sparewall failover' 2>&1) || fail "the failback failed: $out"
is_master fw1 || fail "fw1 is $(role fw1) after the failback, not MASTER"
wait_for 30 "fw2 back to BACKUP after yielding" is_backup fw2
at fw2 'test ! -e /run/sparewall/failover-yield' || fail "fw2 still yields after the failback"
sleep 10
roles_are MASTER BACKUP "after the failback (nopreempt keeps it there)"
check_wan fw1 fw2
grep -q broken flow.log && fail "the connection broke in the failback: $(tail -5 flow.log)"
after=$(echoes) || fail "the connection stalled in the failback: $(tail -5 flow.log)"
[ "$after" -gt "$before" ] || fail "the connection stalled in the failback ($before, $after)"
# Already there: nothing to do.
at fw1 'sudo sparewall failover --to fw1' 2>&1 | grep -q 'already' || fail "a failover to the master did something"
# On the backup, for itself: the master hands over.
out=$(at fw2 'sudo sparewall failover --to fw2' 2>&1) || fail "the failover asked from the backup failed: $out"
is_master fw2 || fail "fw2 is $(role fw2) after asking for the addresses, not MASTER"
wait_for 30 "fw1 back to BACKUP" is_backup fw1
check_wan fw2 fw1

log "a cut sync VLAN after a role swap: the standby, now master, doesn't take over DHCP (#438)"
# fw2 is the master and Kea's standby; fw1, the primary, still answers on
# the client networks, so its Kea goes on serving and fw2 must not too.
t0=$(at fw2 'date +%s')
for t in swtap1s swtap2s; do sudo bridge vlan del dev "$t" vid 4000; done
wait_for 120 "fw2 reports the peer down" unreachable fw2
sleep 30   # past the takeover's grace time
if at fw2 "sudo journalctl -u sparewalld --since @$t0 --no-pager" | grep -q 'serving all DHCP clients'; then
    fail "fw2 took over DHCP while fw1, the primary, still answered on the client networks"
fi
got_lease || fail "no DHCP lease with only the sync VLAN cut after the swap"
for t in swtap1s swtap2s; do sudo bridge vlan add dev "$t" vid 4000; done
wait_for 120 "fw1 in sync after the sync VLAN returned" in_sync fw1
wait_for 60 "fw2 in sync after the sync VLAN returned" in_sync fw2

log "a derived image in a local registry"
# QEMU user networking reaches the host at 10.0.2.2.
REGISTRY=sw-registry
sudo podman run -d --name "$REGISTRY" -p 5000:5000 quay.io/libpod/registry:2.8.2 >/dev/null
printf 'FROM %s\nRUN echo upgraded > /usr/share/sparewall/upgrade-marker\n' "$IMAGE" \
    | sudo podman build -t localhost/sparewall:next -f - "$(mktemp -d)"
wait_for 30 "the registry" curl -sf http://127.0.0.1:5000/v2/
sudo podman push --tls-verify=false localhost/sparewall:next docker://127.0.0.1:5000/sparewall:next
NEXT=10.0.2.2:5000/sparewall:next
for n in fw1 fw2; do
    at "$n" 'sudo tee /etc/containers/registries.conf.d/50-test.conf >/dev/null' <<'TOML'
[[registry]]
location = "10.0.2.2:5000"
insecure = true
TOML
done

log "an unsigned image is refused"
if AT_TIMEOUT=600 at fw2 "sudo sparewall upgrade --image $NEXT"; then
    fail "the upgrade to an unsigned image went ahead"
fi
for n in fw1 fw2; do
    upgraded() { at "$1" 'test -e /usr/share/sparewall/upgrade-marker'; }
    ! upgraded "$n" || fail "$n runs the unsigned image"
    at "$n" 'sudo bootc status --format=json' | jq -e '.status.staged == null' >/dev/null \
        || fail "$n staged the unsigned image"
done
is_master fw2 || fail "fw2 is $(role fw2) after the refused upgrade"
wait_for 60 "fw1 in sync after the refused upgrade" in_sync fw1
for n in fw1 fw2; do
    # The image's policy rejects anything unsigned; trust this registry.
    at "$n" 'sudo jq ".transports.docker[\"10.0.2.2:5000\"] = [{\"type\": \"insecureAcceptAnything\"}]" /etc/containers/policy.json > /tmp/policy.json && sudo install -m 0644 /tmp/policy.json /etc/containers/policy.json'
done

log "rolling upgrade from fw2"
before=$(echoes) || fail "the connection is gone before the upgrade: $(tail -3 flow.log)"
# The command follows the upgrade until fw2 itself reboots.
AT_TIMEOUT=1800 vpn_through_upgrade at fw2 "sudo sparewall upgrade --image $NEXT" \
    || fail "the upgrade failed"
wait_for 900 "fw1 on the new image" upgraded fw1
wait_for 600 "fw2 on the new image" upgraded fw2
wait_for 300 "fw2 in sync" in_sync fw2
wait_for 120 "fw1 in sync" in_sync fw1
is_master fw1 || fail "fw1 is $(role fw1) after the upgrade, not MASTER"
# These nodes have no time source, so fw1's Kea waited for the clock: the
# handover came after it started, or nobody would have served DHCP (#542).
first_at() { # node unit message: when this boot first logged it, in us
    # jq stops reading at the first match, which pipefail takes for a failure.
    at "$1" "sudo journalctl -b -u $2 -o json" \
        | jq -rn --arg m "$3" 'first(inputs | select((.MESSAGE | strings) | contains($m))) | .__MONOTONIC_TIMESTAMP'
}
kea_at=$(first_at fw1 sparewall-kea "Started sparewall-kea.service") || true
master_at=$(first_at fw1 keepalived "Entering MASTER STATE") || true
echo "  fw1's Kea started at ${kea_at:-?} us, and it became master at ${master_at:-?} us"
[ -n "$kea_at" ] && [ -n "$master_at" ] && [ "$kea_at" -lt "$master_at" ] \
    || fail "fw1 was handed the gateway addresses before its Kea started"
at fw2 'sudo bootc status --format=json' | jq -e --arg i "$NEXT" '.status.booted.image.image.image == $i' >/dev/null \
    || fail "fw2 does not track $NEXT"
ns users ping -c 3 -W 2 192.0.2.1 >/dev/null || fail "gateway address unreachable after the upgrade"
grep -q broken flow.log && fail "the connection broke in the upgrade: $(tail -5 flow.log)"
after=$(echoes) || fail "the connection stalled in the upgrade: $(tail -5 flow.log)"
[ "$after" -gt "$before" ] || fail "the connection stalled in the upgrade ($before, $after)"
check_wan fw1 fw2
vpn_after_move "rolling upgrade"

log "a second rolling upgrade, started on the backup, to the reference the pair already tracks (#116, #117)"
# New content under the same tag: bootc switch would do nothing.
printf 'FROM localhost/sparewall:next\nRUN echo again > /usr/share/sparewall/upgrade-marker-2\n' \
    | sudo podman build -t localhost/sparewall:next -f - "$(mktemp -d)"
sudo podman push --tls-verify=false localhost/sparewall:next docker://127.0.0.1:5000/sparewall:next
upgraded2() { at "$1" 'test -e /usr/share/sparewall/upgrade-marker-2'; }
is_backup fw2 || fail "fw2 is $(role fw2) before the second upgrade, not BACKUP"
# fw1, the master, runs it; fw2's command follows it until fw2 reboots.
out=$(AT_TIMEOUT=1800 at fw2 "sudo sparewall upgrade --image $NEXT") \
    || fail "the second upgrade, started on the backup, failed: $out"
printf '%s\n' "$out"
grep -q '^\[reboot\]' <<<"$out" || fail "fw2's upgrade command did not follow it to fw2's reboot"
wait_for 900 "fw2 on the second image" upgraded2 fw2
wait_for 600 "fw1 on the second image" upgraded2 fw1
wait_for 300 "fw1 in sync" in_sync fw1
wait_for 120 "fw2 in sync" in_sync fw2
is_master fw2 || fail "fw2 is $(role fw2) after the second upgrade, not MASTER"
check_wan fw2 fw1
hostnames || fail "the upgrades changed the hostnames: $(at fw1 hostname), $(at fw2 hostname)"
vpn_summary
log "pair PASS (with two rolling upgrades)"
