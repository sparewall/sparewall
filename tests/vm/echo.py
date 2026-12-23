#!/usr/bin/python3
# Echo servers and clients for the VM suites.
#
#   echo.py server            TCP echo on 7000 (IPv4 and IPv6), a thread
#                             per connection
#   echo.py udpserver [ADDR]  UDP echo on 7001 (bound to ADDR, so the
#                             replies come from it on a multi-address host)
#   echo.py client HOST [T]   a line every 0.5 s on one connection,
#                             printing the count of echoes ("broken" if
#                             one comes back wrong; T is the read timeout)
#   echo.py udpclient HOST    a datagram every 0.3 s, logging each reply
#   echo.py whoami            TCP on 7002: answers with the address the
#                             connection came from, then closes
#   echo.py ask HOST PORT     connect once and print the answer
#   echo.py udpburst HOST N   N datagrams to HOST's UDP echo, printing the
#                             replies received
#   echo.py bulk              TCP on 7010: sends zeros to each connection
#                             until it closes (a download, #329)
#   echo.py drain HOST S N    N connections to HOST's bulk port, read for
#                             S seconds, then print the bytes read
#   echo.py sink              TCP on 7011: reads a line, S, then counts
#                             what arrives in the S seconds after it and
#                             answers with that (an upload, #330)
#   echo.py upload HOST S     sends to HOST's sink until it answers, and
#                             prints the bytes it counted
#   echo.py ntp               an NTP server on UDP 123, with this host's
#                             clock
import select, socket, struct, sys, threading, time
def serve(c):
    f = c.makefile("rwb", buffering=0)
    for line in f:
        f.write(line)
if sys.argv[1] == "server":
    # One thread per connection: the LAN and VPN clients run at once.
    s = socket.create_server(("::", 7000), family=socket.AF_INET6, dualstack_ipv6=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()
elif sys.argv[1] == "whoami":
    s = socket.create_server(("0.0.0.0", 7002))
    while True:
        c, a = s.accept()
        c.sendall(a[0].encode() + b"\n")
        c.close()
elif sys.argv[1] == "ntp":
    # NTP's epoch is 1900; its timestamps are 32.32 fixed point.
    now = lambda: int((time.time() + 2208988800) * 2**32)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 123))
    while True:
        d, a = s.recvfrom(512)
        rx = now()
        if len(d) < 48:
            continue
        # No leap warning, the client's version, mode 4 (server); stratum
        # 1, its poll, precision 2^-20 s; the client's transmit time is
        # the origin.
        s.sendto(struct.pack("!BBbbII4sQ8sQQ", (d[0] & 0x38) | 4, 1, d[2], -20, 0, 0,
                             b"TEST", rx, d[40:48], rx, now()), a)
elif sys.argv[1] == "udpburst":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    got = 0
    for i in range(int(sys.argv[3])):
        s.sendto(str(i).encode(), (sys.argv[2], 7001))
        try:
            s.recvfrom(64)
            got += 1
        except socket.timeout:
            pass
    print(got, flush=True)
elif sys.argv[1] == "bulk":
    def pour(c):
        chunk = bytes(65536)
        try:
            while True:
                c.sendall(chunk)
        except OSError:
            c.close()
    s = socket.create_server(("::", 7010), family=socket.AF_INET6, dualstack_ipv6=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=pour, args=(c,), daemon=True).start()
elif sys.argv[1] == "drain":
    end = time.time() + float(sys.argv[3])
    total = [0]
    def drink():
        c = socket.create_connection((sys.argv[2], 7010), timeout=5)
        while time.time() < end:
            try:
                n = len(c.recv(65536))
            except socket.timeout:
                continue
            if not n:
                break
            total[0] += n
        c.close()
    ts = [threading.Thread(target=drink) for _ in range(int(sys.argv[4]))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    print(total[0], flush=True)
elif sys.argv[1] == "sink":
    def count(c):
        f = c.makefile("rb")
        secs = float(f.readline())
        c.settimeout(0.5)
        end = time.time() + secs
        n = 0
        while time.time() < end:
            try:
                b = c.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not b:
                break
            n += len(b)
        try:
            c.sendall(f"{n}\n".encode())
        except OSError:
            pass
        c.close()
    s = socket.create_server(("0.0.0.0", 7011))
    while True:
        c, _ = s.accept()
        threading.Thread(target=count, args=(c,), daemon=True).start()
elif sys.argv[1] == "upload":
    c = socket.create_connection((sys.argv[2], 7011), timeout=5)
    c.sendall(f"{sys.argv[3]}\n".encode())
    c.setblocking(False)
    chunk = bytes(16384)
    got = b""
    deadline = time.time() + float(sys.argv[3]) + 30
    while b"\n" not in got and time.time() < deadline:
        r, w, _ = select.select([c], [c], [], 1)
        if r:
            b = c.recv(64)
            if not b:
                break
            got += b
        elif w:
            try:
                c.send(chunk)
            except BlockingIOError:
                pass
    print(got.decode().strip(), flush=True)
elif sys.argv[1] == "ask":
    c = socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=5)
    print(c.makefile().readline().strip(), flush=True)
elif sys.argv[1] == "udpserver":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((sys.argv[2] if len(sys.argv) > 2 else "0.0.0.0", 7001))
    while True:
        d, a = s.recvfrom(64)
        s.sendto(d, a)
elif sys.argv[1] == "udpclient":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    n = 0
    while True:
        n += 1
        s.sendto(str(n).encode(), (sys.argv[2], 7001))
        try:
            s.recvfrom(64)
            print(f"[{time.time():.6f}] reply {n}", flush=True)
        except socket.timeout:
            print(f"[{time.time():.6f}] lost {n}", flush=True)
        time.sleep(0.3)
else:
    c = socket.create_connection((sys.argv[2], 7000), timeout=5)
    c.settimeout(float(sys.argv[3]) if len(sys.argv) > 3 else 30)
    f = c.makefile("rwb", buffering=0)
    n = 0
    while True:
        f.write(b"ping\n")
        if f.readline() != b"ping\n":
            print("broken", flush=True)
            sys.exit(1)
        n += 1
        print(n, flush=True)
        time.sleep(0.5)
