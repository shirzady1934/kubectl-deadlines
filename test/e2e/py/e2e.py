# SPDX-License-Identifier: GPL-3.0-or-later
"""Python side of the kind e2e run: a threaded HTTP/1.1 server that keeps working after its caller leaves, and an
open-loop keep-alive caller with a read timeout (stdlib only). Both print their own measurements every 10 s."""

import argparse
import http.client
import http.server
import json
import math
import random
import socket
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor


class Rec:
    def __init__(self, role):
        self.role, self.lock, self.d, self.n = role, threading.Lock(), {}, {}
        threading.Thread(target=self._loop, daemon=True).start()

    def add(self, kind, sec):
        with self.lock:
            self.d.setdefault(kind, []).append(sec * 1000)

    def count(self, kind):
        with self.lock:
            self.n[kind] = self.n.get(kind, 0) + 1

    def _loop(self):
        while True:
            time.sleep(10)
            with self.lock:
                out = {"role": self.role, "t": time.time_ns()}
                for k, s in self.d.items():
                    c = sorted(s)
                    pick = lambda p: c[max(0, math.ceil(p * len(c)) - 1)]
                    out[k] = {"n": len(c), "p50_ms": pick(0.5), "p99_ms": pick(0.99)}
                for k, v in self.n.items():
                    out[k + "_count"] = v
            print(json.dumps(out), flush=True)


def draw(q, a):
    med = float(q.get("med", [a.median])[0])
    sigma = float(q.get("sigma", [a.sigma])[0])
    tail = float(q.get("tail", [a.tail])[0])
    if tail > 0 and random.random() < tail:
        return random.uniform(a.tail_min, a.tail_max) / 1000
    return med * math.exp(sigma * random.gauss(0, 1)) / 1000


def serve(a):
    rec = Rec("server")

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            start = time.monotonic()
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            time.sleep(draw(q, a))  # keeps working: never checks the connection
            body = b"ok\n"
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                rec.add("served", time.monotonic() - start)
            except OSError:
                rec.count("write_failed")

        def log_message(self, *args):
            pass

    http.server.ThreadingHTTPServer.daemon_threads = True
    http.server.ThreadingHTTPServer(("", a.port), H).serve_forever()


def call(a):
    rec = Rec("client")
    u = urllib.parse.urlparse(a.target)
    local = threading.local()

    def one():
        c = getattr(local, "c", None)
        if c is None:
            c = local.c = http.client.HTTPConnection(u.hostname, u.port, timeout=a.timeout)
        start = time.monotonic()
        try:
            c.request("GET", u.path + ("?" + u.query if u.query else ""))
            r = c.getresponse()
            r.read()
            rec.add("ok", time.monotonic() - start)
        except socket.timeout:
            rec.add("timeout", time.monotonic() - start)
            c.close()  # what requests/urllib3 do with a connection that timed out
            local.c = None
        except OSError:
            rec.count("error")
            c.close()
            local.c = None
        except http.client.HTTPException:
            rec.count("error")
            c.close()
            local.c = None

    pool = ThreadPoolExecutor(max_workers=a.workers)
    gap = 1 / a.rate
    nxt = time.monotonic()
    while True:
        nxt += gap
        pool.submit(one)
        d = nxt - time.monotonic()
        if d > 0:
            time.sleep(d)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["server", "client"])
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--median", type=float, default=50, help="ms")
    p.add_argument("--sigma", type=float, default=0.3)
    p.add_argument("--tail", type=float, default=0)
    p.add_argument("--tail-min", type=float, default=0, help="ms")
    p.add_argument("--tail-max", type=float, default=0, help="ms")
    p.add_argument("--target")
    p.add_argument("--rate", type=float, default=10)
    p.add_argument("--timeout", type=float, default=1.0, help="seconds")
    p.add_argument("--workers", type=int, default=64)
    a = p.parse_args()
    (serve if a.role == "server" else call)(a)


if __name__ == "__main__":
    sys.exit(main())
