#!/bin/bash
# Remote-access VPN across failover (issue #8), sourced by pair-test.sh.
#
# WireGuard keeps per-session state (ephemeral keys, receiver indices):
# the new master shares the static key but none of the old master's
# sessions, so a client's packets are dropped until the client makes a
# new handshake. These clients measure how long that takes:
#
#   vpna    active: pings, plus an inner TCP and an inner UDP flow
#   vpnb    idle, its session older than 120 s when the gateway moves
#   vpnc    idle, its session fresh (at most 100 s old) when it moves
#   natc    active, behind NAT (router sw-nat), PersistentKeepalive 25
#   natk    idle behind NAT, PersistentKeepalive 25: it sends no data
#           until it has a new handshake, which only rekeying can start
#   site    a site-to-site peer (#148) with a network behind it,
#           10.30.0.0/24, that never sends first: the pair starts the
#           tunnel (keepalive 10), and after a move the new master does
#
# All sit on the WAN VLAN 10 and connect to the gateway address
# 203.0.113.1:51820 (vpnb on 53, an extra port). Inner flows go to the
# echo servers in sw-guests (198.51.100.10: TCP 7000, UDP 7001).
# Probing starts the moment the gateway moves (vpn_moved), so each
# session is in its intended age bucket; the results are checked later
# (vpn_after_move).

VPN_SERVER=203.0.113.1
VPN_TARGET=198.51.100.10
VPN_RESULTS=${WORK:-.}/vpn-results.md
VPN_CLIENTS="vpna vpnb vpnc natc natk"
# The longest any client may be cut off. A keepalive-only client waits
# for its session to reach REKEY_AFTER_TIME (120 s) and its next
# keepalive (25 s), plus handshake retries.
VPN_BOUND=60
VPN_KEEPALIVE_BOUND=180
# The site's tunnel, which the pair starts again: the next keepalive or
# handshake retry from the new master.
SITE_ADDR=203.0.113.70  # .60 is pair-test's "inet" host
SITE_LAN=10.30.0.1

# Client keys, before pairing: the document lists their public keys.
vpn_keys() {
    local c
    for c in $VPN_CLIENTS site; do
        wg genkey > "$WORK/$c.key"
        wg pubkey < "$WORK/$c.key" > "$WORK/$c.pub"
    done
    # vpna also uses a preshared key (#49), stored on fw1 only: fw2 gets
    # it as a cluster secret once the pair is up.
    wg genpsk > "$WORK/vpna.psk"
    at fw1 'sudo sparewall secret set psk-vpna' < "$WORK/vpna.psk"
}

# Substitute the client public keys (@VPNA@...) into a document on stdin.
vpn_doc() {
    local args=() c
    for c in $VPN_CLIENTS site; do
        args+=(-e "s|@${c^^}@|$(cat "$WORK/$c.pub")|")
    done
    sed "${args[@]}"
}

# A namespace on the WAN VLAN.
wan_ns() { # name address
    sudo ip netns add "sw-$1"
    sudo ip link add "v-$1" type veth peer name eth0 netns "sw-$1"
    sudo ip link set "v-$1" master swbr up
    sudo bridge vlan del dev "v-$1" vid 1
    sudo bridge vlan add dev "v-$1" vid 10 pvid untagged
    ns "$1" ip link set lo up
    ns "$1" ip addr add "$2/24" dev eth0
    ns "$1" ip link set eth0 up
}

# A namespace behind the NAT router, on its own inside link.
nat_ns() { # name inside-link prefix (172.16.0: router .1, client .2)
    sudo ip netns add "sw-$1"
    sudo ip -n sw-nat link add "$2" type veth peer name eth0 netns "sw-$1"
    ns nat ip addr add "$3.1/24" dev "$2"
    ns nat ip link set "$2" up
    ns "$1" ip link set lo up
    ns "$1" ip addr add "$3.2/24" dev eth0
    ns "$1" ip link set eth0 up
    ns "$1" ip route add default via "$3.1"
}

# vpnb uses the extra port 53, which the gateway address redirects to
# the listen port.
vpn_port() { if [ "$1" = vpnb ]; then echo 53; else echo 51820; fi; }

wg_peer() { # name [keepalive]
    local psk=()
    [ -f "$WORK/$1.psk" ] && psk=(preshared-key "$(wg_file "$WORK/$1.psk")")
    ns "$1" wg set wg0 peer "$VPN_PUB" endpoint "$VPN_SERVER:$(vpn_port "$1")" \
        allowed-ips 10.99.0.0/24,198.51.100.0/24 ${2:+persistent-keepalive $2} "${psk[@]}"
}

# Ubuntu 26.04's AppArmor profile for wg lets it read keys and
# configurations only under /etc/wireguard (#370): a root-owned copy
# there, by the file's name, for wg to read.
# One directory per run, which cleanup removes.
WG_DIR=/etc/wireguard/sparewall-test-$$
wg_file() {
    sudo install -d -m 700 "$WG_DIR" &&
        sudo install -m 600 -o root -g root "$1" "$WG_DIR/$(basename "$1")" &&
        echo "$WG_DIR/$(basename "$1")"
}

wg_client() { # name tunnel-address [keepalive]
    local name=$1 addr=$2 ka=${3:-}
    ns "$name" ip link add wg0 type wireguard
    ns "$name" wg set wg0 private-key "$(wg_file "$WORK/$name.key")"
    wg_peer "$name" "$ka"
    ns "$name" ip addr add "$addr/32" dev wg0
    ns "$name" ip link set wg0 up
    ns "$name" ip route add 10.99.0.0/24 dev wg0
    ns "$name" ip route add 198.51.100.0/24 dev wg0
}

# Time of the client's latest handshake (0 if none).
handshake() { ns "$1" wg show wg0 latest-handshakes | awk '{print $2}'; }

session_age() { echo $(( $(date +%s) - $(handshake "$1") )); }

# Wait until the client's current session is at least $2 seconds old
# (each probe that makes it rekey starts a new one).
age_session() { # client seconds
    local age
    age=$(session_age "$1")
    if [ "$age" -lt "$2" ]; then
        echo "  letting $1's session age ($age s) past $2 s"
        sleep $(($2 - age))
    fi
}

reach() { ns "$1" ping -c 1 -W 1 "$VPN_TARGET" >/dev/null 2>&1; }

# Put an idle client on a new session: forget the peer and its keys, then
# send.
fresh_session() { # client
    ns "$1" wg set wg0 peer "$VPN_PUB" remove
    wg_peer "$1"
    wait_for 30 "$1 reaches $VPN_TARGET on a new session" reach "$1"
}

vpn_setup() {
    log "remote-access VPN clients"
    server_key() { at "$1" 'sudo sparewall vpn client-config vpna' | sed -n 's/^PublicKey = //p'; }
    same_key() { [ -n "$(server_key fw1)" ] && [ "$(server_key fw1)" = "$(server_key fw2)" ]; }
    wait_for 120 "both nodes share the VPN server key" same_key
    psk_of() { at "$1" 'sudo sparewall vpn client-config vpna' | sed -n 's/^PresharedKey = //p'; }
    both_psk() { [ "$(psk_of fw1)" = "$(cat "$WORK/vpna.psk")" ] && [ "$(psk_of fw2)" = "$(cat "$WORK/vpna.psk")" ]; }
    wait_for 120 "both nodes hold vpna's preshared key" both_psk
    # vpnb has none: X25519 alone, which validation points out (#498).
    at fw1 'sudo sparewall get -o json | sudo sparewall validate -f -' > validate.txt 2>&1 \
        || fail "the live document doesn't validate: $(cat validate.txt)"
    grep -q 'vpn.ra.peers.vpnb: no preshared_key' validate.txt \
        || fail "no warning for vpnb's missing preshared key: $(cat validate.txt)"
    grep -q 'vpn.ra.peers.vpna: no preshared_key' validate.txt \
        && fail "a warning for vpna, which has a preshared key"
    VPN_PUB=$(server_key fw1)
    at fw1 'sudo sparewall vpn client-config vpnb --port 53' | grep -qx "Endpoint = .*:53" \
        || fail "client-config --port 53 does not use port 53"
    wan_ns vpna 203.0.113.50
    wan_ns vpnb 203.0.113.51
    # natc and natk sit behind a masquerading router.
    wan_ns nat 203.0.113.53
    ns nat sysctl -qw net.ipv4.ip_forward=1
    ns nat iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
    nat_ns natc in0 172.16.0
    nat_ns natk in1 172.16.1
    wg_client vpna 10.99.0.10
    wg_client vpnb 10.99.0.11
    wg_client natc 10.99.0.13 25
    # natk never sends data: bringing it up sends a keepalive, which
    # starts its first handshake.
    wg_client natk 10.99.0.14 25
    # vpnc is set up just before the master goes, for a fresh session.
    for c in vpna vpnb natc; do
        wait_for 30 "$c reaches $VPN_TARGET through the VPN" reach "$c"
    done
    has_session() { [ "$(handshake "$1")" -gt 0 ]; }
    wait_for 30 "natk has a session from keepalives alone" has_session natk
    # Inner flows from vpna (the echo servers run in sw-guests), and
    # timestamped pings from the active clients.
    ns vpna python3 "$HERE/echo.py" client "$VPN_TARGET" 120 > vpn-tcp.log 2>&1 &
    ns vpna python3 "$HERE/echo.py" udpclient "$VPN_TARGET" > vpn-udp.log 2>&1 &
    ns vpna ping -D -i 0.2 -W 1 "$VPN_TARGET" > vpna.ping 2>&1 &
    ns natc ping -D -i 0.2 -W 1 "$VPN_TARGET" > natc.ping 2>&1 &
    sleep 3
    vpn_tcp_count >/dev/null || fail "no inner TCP echoes: $(cat vpn-tcp.log)"
    grep -q reply vpn-udp.log || fail "no inner UDP echoes: $(cat vpn-udp.log)"
    site_setup
    printf '| Event | Client | Recovery (s) |\n| --- | --- | --- |\n' > "$VPN_RESULTS"
}

# What decides whether the master reaches the site.
site_debug() {
    local n
    for n in fw1 fw2; do
        echo "--- $n: $(role "$n" 2>/dev/null || true)"
        at "$n" "sudo wg show ra; ip rule; echo 'table 5357:'; ip route show table 5357
            ip route get $SITE_ADDR mark 0x5357; ip route get $SITE_ADDR; ip -br addr
            sudo nft list chain inet sparewall output
            sudo grep -B2 -A4 virtual_routes /run/keepalived/keepalived.conf /run/sparewall/keepalived/*.conf 2>/dev/null
            sudo journalctl -b -u keepalived --no-pager | tail -15" 2>&1 || true
    done
    # Where the master's packets go: what crosses its WAN for the site
    # (or ARP), and what the site's stack sees.
    echo "--- fw1: the WAN for 15 s"
    ns site nstat -n >/dev/null 2>&1 || true
    at fw1 "ip neigh show $SITE_ADDR; sudo nft list ruleset | grep -nE 'postrouting|snat|masquerade|notrack|mark'
        sudo timeout 15 tcpdump -eni wan -c 40 'host $SITE_ADDR and udp' 2>&1" || true
    ns site nstat 2>/dev/null | grep -E "Udp|Ip(In|Out)" || true
    ns site ip neigh || true
    ns site ip -s link show eth0 || true
    sudo bridge fdb show br swbr | grep -i '00:00:5e' || true
    echo "--- site"
    ns site wg show || true
    ns site ip route || true
    ns site ip -br addr || true
}

# Evidence for #275, where the site was sometimes cut off for 123 s after
# the rolling upgrade: what crosses the site's side of the wire (from the
# moment its tunnel is up), and each node's view of the site's peer every
# few seconds after a move (site-poll.sh). Printed only when the site is
# cut off for too long.
site_watch() {
    command -v tcpdump >/dev/null || { echo "no tcpdump: the site's wire is not captured"; return 0; }
    ns site tcpdump -l -n -e -tt -i eth0 'udp port 51821 or arp' > site-wire.log 2>&1 &
}

site_poll() { # seconds
    local key end=$((SECONDS + $1)) n
    key=$(cat "$WORK/site.pub")
    while [ $SECONDS -lt "$end" ]; do
        for n in fw1 fw2; do
            AT_TIMEOUT=4 at "$n" "bash -s $key" < "$HERE/site-poll.sh" 2>/dev/null \
                || echo "$(date +%s.%N) $n unreachable"
        done
        sleep 2
    done
}

# What the site watchers saw, from shortly before the move on.
site_evidence() { # since
    echo "--- the site's wire from 30 s before the move ($1)"
    awk -v t="$1" '$1 + 0 >= t - 30' site-wire.log 2>/dev/null | head -400
    echo "--- the nodes' view of the site's peer"
    cat site-poll.log 2>/dev/null
}

# The site, added as a peer of the instance with the other clients. Its
# keepalive needs schema revision 4, so the sync-VLAN cut after it
# changes a revision-4 document with the peer out of reach, which needs
# what the peer last said it reads (#224). It is configured from what the
# pair prints for it, without its keepalive: it only answers, so every
# handshake is the pair's.
site_setup() {
    log "a site-to-site peer"
    jq -n --arg k "$(cat "$WORK/site.pub")" --arg e "$SITE_ADDR:51821" \
        '{vpn: {ra: {peers: {site: {public_key: $k, endpoint: $e,
            addresses: ["10.99.0.30/32", "10.30.0.0/24"], keepalive: 10}}}}}' \
        | at fw1 'cat > /tmp/site.json'
    at fw1 'sudo sparewall merge -f /tmp/site.json --confirm 0' >/dev/null
    site_on_fw2() { at fw2 'sudo sparewall get vpn.ra.peers.site.endpoint' | grep -q "$SITE_ADDR"; }
    wait_for 120 "fw2 has the site's peer" site_on_fw2
    at fw1 'sudo sparewall vpn peer-config site' > site.conf
    grep -q '^# Sparewall site-to-site' site.conf || fail "peer-config is not a site's: $(cat site.conf)"
    grep -qx 'ListenPort = 51821' site.conf || fail "the site's config has no ListenPort: $(cat site.conf)"
    grep -qx 'Endpoint = 203.0.113.1:51820' site.conf || fail "the site's config does not name the gateway address"
    grep -E '^AllowedIPs = ' site.conf | grep -q '198\.51\.100\.0/24' \
        || fail "the site's config does not route the pair's networks: $(grep AllowedIPs site.conf)"
    wan_ns site "$SITE_ADDR"
    ns site ip link add lan0 type dummy
    ns site ip addr add "$SITE_LAN/24" dev lan0
    ns site ip link set lan0 up
    # What wg-quick would strip (Address), and the keepalive.
    (umask 077; sed -e "s|^PrivateKey = .*|PrivateKey = $(cat "$WORK/site.key")|" \
        -e '/^PersistentKeepalive/d' -e '/^Address/d' site.conf > site-wg.conf)
    ns site ip link add wg0 type wireguard
    ns site wg setconf wg0 "$(wg_file "$PWD/site-wg.conf")"
    ns site ip addr add "$(sed -n 's/^Address = //p' site.conf)" dev wg0
    ns site ip link set wg0 up
    local n
    for n in $(sed -n 's/^AllowedIPs = //p' site.conf | tr -d ' ' | tr ',' ' '); do
        ns site ip route add "$n" dev wg0
    done
    has_session() { [ "$(handshake "$1")" -gt 0 ]; }
    local deadline=$((SECONDS + 60))
    until has_session site; do
        if [ $SECONDS -ge $deadline ]; then
            site_debug
            fail "the pair did not start the site's tunnel"
        fi
        sleep 3
    done
    reach_site() { ns site ping -c 1 -W 1 -I "$SITE_LAN" "$VPN_TARGET" >/dev/null 2>&1; }
    wait_for 30 "the site's network reaches $VPN_TARGET" reach_site
    site_watch
    for n in fw1 fw2; do
        at "$n" 'ip route show 10.30.0.0/24' | grep -q 'dev ra' \
            || fail "$n does not route the site's network through the tunnel"
    done
}

vpn_tcp_count() { tail -1 vpn-tcp.log | grep -E '^[0-9]+$'; }

# Make vpnb's session older than WireGuard's REKEY_AFTER_TIME (120 s),
# and give vpnc a fresh one, just before the master goes.
vpn_before_loss() {
    age_session vpnb 125
    wan_ns vpnc 203.0.113.52
    wg_client vpnc 10.99.0.12
    wait_for 30 "vpnc reaches $VPN_TARGET through the VPN" reach vpnc
}

# Run the rolling upgrade command ($@) in the background, keeping vpnc's
# session fresh until the handover, and start probing the moment it
# happens. vpnb's session is renewed by the probes after master loss, so
# it is aged again first. Returns the command's status.
vpn_through_upgrade() {
    age_session vpnb 125
    "$@" > upgrade.log 2>&1 &
    local up=$! t0=$SECONDS rc
    until grep -q '^\[failover\]' upgrade.log; do
        kill -0 "$up" 2>/dev/null || break
        [ $((SECONDS - t0)) -lt 1500 ] || fail "no handover in the upgrade: $(tail -5 upgrade.log)"
        if [ "$(session_age vpnc)" -gt 60 ]; then
            fresh_session vpnc
        fi
        sleep 0.2
    done
    if grep -q '^\[failover\]' upgrade.log; then
        vpn_moved "rolling upgrade"
    fi
    wait "$up"
    rc=$?
    cat upgrade.log
    return $rc
}

# The gateway just moved: check the idle sessions are in their age
# buckets, then probe the idle clients at once, in parallel.
vpn_moved() { # event
    local a
    VPN_MOVED_AT=$(date +%s.%N)
    a=$(session_age vpnb)
    [ "$a" -ge 120 ] || fail "vpnb's session is only $a s old at $1"
    a=$(session_age vpnc)
    [ "$a" -le 100 ] || fail "vpnc's session is already $a s old at $1"
    VPN_PROBES=()
    idle_recovery vpnb > vpnb.recovery &
    VPN_PROBES+=($!)
    idle_recovery vpnc > vpnc.recovery &
    VPN_PROBES+=($!)
    # These two wait for a handshake, which the new master may make
    # before the move is noticed here: they count from the handover.
    # shellcheck disable=SC2046 # "time node", split on purpose
    keepalive_recovery natk $(handover_at "$VPN_MOVED_AT") > natk.recovery &
    VPN_PROBES+=($!)
    # The site sends nothing: only the new master can start its tunnel.
    # shellcheck disable=SC2046
    keepalive_recovery site $(handover_at "$VPN_MOVED_AT") > site.recovery &
    VPN_PROBES+=($!)
    site_poll 160 > site-poll.log 2>&1 &
}

# When the gateway moved, and to which node, by the nodes' journals: the
# first time either node's keepalived entered MASTER on the WAN within
# 30 s of $1 (when this test noticed the move), and that node; or $1 and
# no node if neither says. The first, so that a flap after the takeover
# can only lengthen the count, never shorten it. The test notices a
# handover by polling, and a rolling upgrade's `[failover]` line comes
# as the old master stops, so the takeover lands a few seconds either
# side of the notice. The new master may start the site's tunnel before
# the notice: counted from the notice, that handshake looked older than
# the move, and the wait ran to the next rekey, 120 s on (#275). The
# journals are read 20 s after the notice, for a takeover just after
# it; the probes count handshake times, so they lose nothing by it.
handover_at() { # noticed -> "time node"
    local noticed=$1 n t best="" node=""
    sleep "$(awk -v n="$noticed" -v now="$(date +%s.%N)" 'BEGIN { d = n + 20 - now; print (d > 0 ? d : 0) }')"
    for n in fw1 fw2; do
        # A node that is down (master loss) answers nothing, quickly.
        t=$(AT_TIMEOUT=10 at "$n" "sudo journalctl -u keepalived -o short-unix --no-pager --since -10min -g 'VI_wan\\) Entering MASTER STATE'" 2>/dev/null \
            | awk -v n="$noticed" 'NF && $1 + 0 >= n - 30 && $1 + 0 <= n + 30 { if (t == "") t = $1 } END { printf "%.6f\n", t + 0 }') || t=0
        if awk -v a="$t" -v b="${best:-0}" 'BEGIN { exit !(a > 0 && (b == 0 || a < b)) }'; then
            best=$t node=$n
        fi
    done
    if [ -n "$best" ]; then
        awk -v a="$best" -v n="$noticed" -v w="$node" 'BEGIN { printf "  handover to %s at %.1f, %+.1f s from the notice\n", w, a, a - n }' >&2
        echo "$best $node"
    else
        echo "  no handover in the nodes' journals: counting from the notice" >&2
        echo "$noticed"
    fi
}

# Seconds until an idle client gets through, probing once a second.
idle_recovery() { # client
    local t0 t1 i
    t0=$(date +%s.%N)
    for i in $(seq 1 120); do
        if reach "$1"; then
            t1=$(date +%s.%N)
            awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f\n", b - a }'
            return 0
        fi
    done
    echo "never"
}

# A client's last handshake as a node's own WireGuard sees it, or 0.
node_handshake() { # node client
    local h
    h=$(AT_TIMEOUT=4 at "$1" "sudo wg show ra latest-handshakes" 2>/dev/null \
        | awk -v k="$(cat "$WORK/$2.pub")" '$1 == k { print $2 }')
    echo "${h:-0}"
}

# Seconds until a client sending only keepalives has a handshake with
# the new master, as the new master sees it: its WireGuard holds only
# its own sessions, so the old master's last handshake, even in the
# second of the move, can't pass for it. A handshake in the same second
# as the move counts: the new master often starts the site's tunnel
# within a second of taking the gateway, and wg reports handshake times
# in whole seconds; a strict comparison let that handshake pass for an
# old one, so the wait ran on to the next rekey, 120 s later (#275).
# Without the node (the journals didn't say), the client's own view,
# from the second after the move.
keepalive_recovery() { # client since [node]
    local since=${2%.*} node=${3:-} h i
    for i in $(seq 1 $((VPN_KEEPALIVE_BOUND + 30))); do
        if [ -n "$node" ]; then
            h=$(node_handshake "$node" "$1")
        else
            h=$(( $(handshake "$1") - 1 ))
        fi
        if [ "$h" -ge "$since" ]; then
            echo $((h - since))
            return 0
        fi
        sleep 1
    done
    echo "never"
}

# The longest gap between replies in a timestamped log from $2 until
# now (so replies that stopped for good count too).
gap() { # file since
    python3 - "$1" "$2" <<'PY'
import re, sys, time
since = float(sys.argv[2])
ts = [float(m.group(1)) for line in open(sys.argv[1])
      if (m := re.match(r"\[(\d+\.\d+)\].*(bytes from|reply)", line))]
ts = [t for t in ts if t >= since]
if not ts:
    print("never")
else:
    gaps = [b - a for a, b in zip([since] + ts, ts + [time.time()])]
    print(f"{max(gaps):.1f}")
PY
}

record() { # event client seconds
    echo "| $1 | $2 | $3 |" >> "$VPN_RESULTS"
    echo "  $1: $2 recovered in $3 s"
}

# Record a recovery time; fail if there was none or it exceeds the bound.
check_recovery() { # event client seconds bound
    record "$1" "$2" "$3"
    [ "$3" != never ] || fail "$2 never recovered after $1"
    awk -v s="$3" -v b="$4" 'BEGIN { exit !(s <= b) }' \
        || fail "$2 was cut off for $3 s after $1 (bound $4 s)"
}

# Check every client recovered within its bound after vpn_moved, and the
# inner flows continue.
vpn_after_move() { # event
    local event=$1 since=$VPN_MOVED_AT c s
    log "VPN after $event"
    wait "${VPN_PROBES[@]}"
    # Let the active clients' pings show their recovery.
    s=$(awk -v a="$since" -v b="$(date +%s.%N)" 'BEGIN { printf "%d", 30 - (b - a) }')
    [ "$s" -le 0 ] || sleep "$s"
    for c in vpnb vpnc; do
        check_recovery "$event" "$c (idle)" "$(cat "$c.recovery")" "$VPN_BOUND"
    done
    check_recovery "$event" "natk (idle, keepalives only)" "$(cat natk.recovery)" "$VPN_KEEPALIVE_BOUND"
    count() { local c; c=$(grep -c -- "$1" "$2" 2>/dev/null); echo "${c:-0}"; }
    echo "  site watch: $(count ' IPv4 ' site-wire.log) packets," \
        "$(count ' fw[12] endpoint=' site-poll.log) polls," \
        "$(count ' unreachable$' site-poll.log) unreachable"
    s=$(cat site.recovery)
    if [ "$s" = never ] || awk -v s="$s" -v b="$VPN_BOUND" 'BEGIN { exit !(s > b) }'; then
        site_evidence "$since"
        site_debug
    fi
    check_recovery "$event" "site (site-to-site, started by the pair)" "$s" "$VPN_BOUND"
    s=$(ns site wg show wg0 endpoints | awk '{print $2}')
    [ "$s" = "$VPN_SERVER:51820" ] || fail "the site's peer moved to $s after $event"
    ns site ping -c 3 -W 2 -I "$SITE_LAN" "$VPN_TARGET" >/dev/null \
        || fail "the site's network cannot reach $VPN_TARGET after $event"
    wait_for 30 "natk reaches $VPN_TARGET after $event" reach natk
    for c in vpna natc; do
        check_recovery "$event" "$c (active, longest gap)" "$(gap "$c.ping" "$since")" "$VPN_BOUND"
    done
    # Every client still talks to the gateway address: a reply from a
    # node's own address would have made it roam there.
    for c in $VPN_CLIENTS; do
        s=$(ns "$c" wg show wg0 endpoints | awk '{print $2}')
        [ "$s" = "$VPN_SERVER:$(vpn_port "$c")" ] || fail "$c roamed to $s after $event"
    done
    # Inner flows, separately from the tunnel: the TCP connection
    # survived (conntrackd) and keeps echoing; UDP replies resumed.
    grep -q broken vpn-tcp.log && fail "the inner TCP connection broke after $event: $(tail -3 vpn-tcp.log)"
    local n1 n2
    n1=$(vpn_tcp_count) || fail "the inner TCP connection stalled after $event: $(tail -3 vpn-tcp.log)"
    sleep 3
    n2=$(vpn_tcp_count) || fail "the inner TCP connection stalled after $event"
    [ "$n2" -gt "$n1" ] || fail "the inner TCP connection stopped after $event ($n1, $n2)"
    check_recovery "$event" "vpna inner UDP (longest gap)" "$(gap vpn-udp.log "$since")" "$VPN_BOUND"
    sleep 2
    tail -5 vpn-udp.log | grep -q reply || fail "inner UDP is not flowing after $event: $(tail -3 vpn-udp.log)"
}

vpn_summary() {
    log "VPN recovery"
    cat "$VPN_RESULTS"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        { echo "### Remote-access VPN recovery"; cat "$VPN_RESULTS"; } >> "$GITHUB_STEP_SUMMARY"
    fi
}
