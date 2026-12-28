#!/usr/bin/env python3
"""Does a WebSocket upgrade survive this sandbox's egress proxy?

Dependency-free: raw socket + ssl + hand-rolled RFC 6455 framing, because
anything that runs after the firewall applies cannot reach PyPI.

Usage: ./ws_probe.py <phase-label> [host]
"""
import os
import socket
import ssl
import sys
import time
import base64
import hashlib
import struct
import urllib.parse

HOST = sys.argv[2] if len(sys.argv) > 2 else "echo.websocket.org"
PORT = 443
PATH = "/"
PHASE = sys.argv[1] if len(sys.argv) > 1 else "unlabelled"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def say(t):
    print(f"\n=== {t} ===", flush=True)


def ok(k, v):
    print(f"  {k:<42} {v}", flush=True)


def connect(timeout=20):
    """TLS to HOST:PORT, through an HTTP CONNECT proxy when one is configured.

    A sandbox that blocks raw TCP routes everything through such a proxy. Without
    this the probe never reaches the host, and the result reads as a WebSocket
    failure rather than as the absence of direct TCP.
    """
    ctx = ssl.create_default_context()
    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
    if proxy:
        u = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
        phost, pport = u.hostname, u.port or 8080
        raw = socket.create_connection((phost, pport), timeout=timeout)
        raw.sendall(
            f"CONNECT {HOST}:{PORT} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n\r\n".encode()
        )
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = raw.recv(4096)
            if not chunk:
                raise ConnectionError("proxy closed during CONNECT")
            resp += chunk
        status = resp.split(b"\r\n")[0].decode(errors="replace")
        if " 200" not in status:
            raise ConnectionError(f"proxy refused CONNECT: {status}")
        print(f"  {'via proxy':<42} {phost}:{pport} -> {status}", flush=True)
    else:
        raw = socket.create_connection((HOST, PORT), timeout=timeout)
    return ctx.wrap_socket(raw, server_hostname=HOST)


def handshake(s):
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    s.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n")[0].decode(errors="replace")
    status = head.split("\r\n")[0]
    expect = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    accept_ok = expect.lower() in head.lower()
    return status, accept_ok, head


def send(s, payload, opcode=0x1):
    if isinstance(payload, str):
        payload = payload.encode()
    n = len(payload)
    hdr = bytes([0x80 | opcode])
    if n < 126:
        hdr += bytes([0x80 | n])
    elif n < 65536:
        hdr += bytes([0x80 | 126]) + struct.pack("!H", n)
    else:
        hdr += bytes([0x80 | 127]) + struct.pack("!Q", n)
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    s.sendall(hdr + mask + masked)


def _recv_exact(s, n):
    out = b""
    while len(out) < n:
        c = s.recv(n - len(out))
        if not c:
            raise ConnectionError("closed while reading")
        out += c
    return out


def recv(s):
    b0, b1 = _recv_exact(s, 2)
    opcode = b0 & 0x0F
    masked = b1 & 0x80
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack("!H", _recv_exact(s, 2))[0]
    elif n == 127:
        n = struct.unpack("!Q", _recv_exact(s, 8))[0]
    mask = _recv_exact(s, 4) if masked else None
    data = _recv_exact(s, n) if n else b""
    if mask:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


print("#" * 56)
print(f"# WEBSOCKET PROBE  phase={PHASE}  host={HOST}")
print(f"# {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
print("#" * 56)

say("1. TLS to the host (is this connection intercepted too?)")
try:
    s = connect()
    cert = s.getpeercert()
    issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
    ok("TLS established", "yes")
    ok("cert issuer", issuer.get("organizationName", str(issuer) or "unknown"))
    ok("cert subject CN", dict(x[0] for x in cert.get("subject", ())).get("commonName", "?"))
except Exception as e:
    ok("TLS established", f"FAILED: {type(e).__name__}: {e}")
    print("\nCannot continue without TLS.")
    sys.exit(0)

say("2. THE KEY QUESTION - does the upgrade get a 101?")
try:
    status, accept_ok, head = handshake(s)
    ok("status line", status)
    ok("Sec-WebSocket-Accept valid", "yes" if accept_ok else "NO")
    if "101" not in status:
        print("\n  Upgrade refused. Response head:")
        for ln in head.splitlines()[:12]:
            print(f"    {ln}")
        print("\n  A WebSocket relay transport would not work here.")
        sys.exit(0)
except Exception as e:
    ok("handshake", f"FAILED: {type(e).__name__}: {e}")
    sys.exit(0)

# Some echo servers send a greeting frame on connect. Drain anything pending,
# or every reply below is offset by one and reads as corruption.
drained = 0
s.settimeout(3)
try:
    while True:
        recv(s)
        drained += 1
except Exception:
    pass
s.settimeout(30)
ok("greeting frames drained", drained)

say("3. Round-trips (does data actually flow both ways?)")
lat, lost = [], 0
for i in range(20):
    try:
        t0 = time.time()
        send(s, f"ping-{i}")
        op, data = recv(s)
        lat.append((time.time() - t0) * 1000)
    except Exception:
        lost += 1
        break
if lat:
    ok("round-trips ok", f"{len(lat)}/20")
    ok("latency avg / min / max ms", f"{sum(lat)/len(lat):.0f} / {min(lat):.0f} / {max(lat):.0f}")
else:
    ok("round-trips", "none completed")

say("4. Binary frames (does the proxy mangle or size-limit them?)")
for size in (1024, 64 * 1024, 256 * 1024, 1024 * 1024):
    try:
        payload = os.urandom(size)
        send(s, payload, opcode=0x2)
        op, data = recv(s)
        ok(f"binary {size//1024} KiB", "intact" if data == payload else f"MANGLED (got {len(data)} B)")
    except Exception as e:
        ok(f"binary {size//1024} KiB", f"FAILED: {type(e).__name__}")
        break

say("5. Idle tolerance (Codex dropped idle sockets between 120s and 300s)")
for secs in (30, 60, 120, 300):
    try:
        time.sleep(secs)
        send(s, f"after-{secs}s")
        s.settimeout(30)
        op, data = recv(s)
        ok(f"idle {secs}s", "survived")
    except Exception as e:
        ok(f"idle {secs}s", f"DROPPED: {type(e).__name__}")
        break

say("6. Close")
try:
    send(s, b"\x03\xe8", opcode=0x8)
    ok("close sent", "yes")
except Exception as e:
    ok("close", f"{type(e).__name__}")

print(f"\n########## END phase={PHASE} ##########")
