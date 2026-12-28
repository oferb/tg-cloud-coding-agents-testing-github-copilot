#!/usr/bin/env python3
"""A minimal HTTP CONNECT proxy, listening on localhost.

Why this exists. The Twingate client only takes its WebSocket relay transport
when an outbound HTTP proxy is configured; with none it falls through to a
plain TCP connection to the relay's data port. That is fine in a sandbox that
publishes an explicit proxy in the environment, but this sandbox intercepts
transparently and publishes no proxy variable, so there is nothing to point
the client at -- and the plain TCP path cannot work, because only 443 is
reachable and only through the interceptor.

So: give the client a proxy to talk to. This one does nothing clever. It
accepts CONNECT, opens an ordinary TCP connection to the target, answers 200
and splices the two sockets. The sandbox's own interceptor still terminates
TLS on the way out, which the client accepts by trusting its CA.
"""
import select
import socket
import sys
import threading

LISTEN_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 3128


def splice(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 300)
            if not r:
                return
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def handle(client):
    try:
        request = b""
        while b"\r\n\r\n" not in request:
            chunk = client.recv(4096)
            if not chunk:
                client.close()
                return
            request += chunk
        line = request.split(b"\r\n", 1)[0].decode("latin-1")
        method, target = line.split()[0], line.split()[1]
        if method.upper() != "CONNECT":
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            client.close()
            return
        host, _, port = target.rpartition(":")
        upstream = socket.create_connection((host, int(port)), timeout=30)
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        print(f"CONNECT {host}:{port} established", flush=True)
        splice(client, upstream)
    except Exception as exc:  # noqa: BLE001 - a proxy must not die on one bad client
        print(f"CONNECT {host}:{port} failed: {exc}", flush=True)
        try:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            client.close()
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", LISTEN_PORT))
    srv.listen(64)
    print(f"CONNECT proxy listening on 127.0.0.1:{LISTEN_PORT}", flush=True)
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
