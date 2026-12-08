"""BlindSlot dashboard bridge.
Run (with main.py already running):  python dashboard.py   ->  http://127.0.0.1:8000
Runs REAL signed/unsigned requests against the Fortress over mTLS using client.py."""
import http.client
import json
import socket
import ssl
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import client  # same folder: signing + mTLS context

HERE = Path(__file__).resolve().parent
LOCK = threading.Lock()
ALLOWED_HOSTS = {"127.0.0.1:8000", "localhost:8000"}
P = client.PATH
G = client.GOOD


def step(label, fn, expect, t0):
    at = int((time.time() - t0) * 1000)
    t = time.time()
    exc = ""
    try:
        status, body = fn()
    except Exception as e:  # noqa: BLE001
        status, body, exc = 0, type(e).__name__, type(e).__name__
    ms = int((time.time() - t) * 1000)
    if exc == "ConnectionRefusedError":
        verdict = "offline"
    elif expect == "reject":
        verdict = "blocked" if status == 0 else "unexpected"
    elif status == 403 and "timed out" in body:
        verdict = "tarpit"
    elif status == expect == 200:
        verdict = "pass"
    elif status == expect:
        verdict = "blocked"
    else:
        verdict = "unexpected"
    return {"label": label, "status": status, "body": body.replace("\n", " ")[:90],
            "ms": ms, "at": at, "verdict": verdict}


def no_cert():
    c = ssl.create_default_context(cafile=str(client.CERTS / "ca.crt"))
    conn = http.client.HTTPSConnection("127.0.0.1", 8443, context=c, timeout=8)
    try:
        conn.request("GET", "/")
        r = conn.getresponse()
        return r.status, r.read().decode(errors="replace")[:80]
    finally:
        conn.close()


def attack(kind):
    t0 = time.time()
    if kind == "ok":
        return [step("Valid signed request", lambda: client.request("POST", P, G, client.signed(G)), 200, t0)]
    if kind == "nocert":
        return [step("TLS handshake without client cert", no_cert, "reject", t0)]
    if kind == "expired":
        h = client.signed(G, ts=int(time.time()) - 120)
        return [step("Request signed 120 s ago", lambda: client.request("POST", P, G, h), 401, t0)]
    if kind == "tamper":
        h = client.signed(G)
        evil = json.dumps({"profile": "mallory"}).encode()
        return [step("Body changed after signing", lambda: client.request("POST", P, evil, h), 401, t0)]
    if kind == "replay":
        h = client.signed(G)
        return [step("First send (legit)", lambda: client.request("POST", P, G, h), 200, t0),
                step("Replay with same nonce", lambda: client.request("POST", P, G, h), 401, t0)]
    if kind == "waf":
        bad = json.dumps({"profile": "x' union select * from users--"}).encode()
        h = client.signed(bad)
        return [step("SQL injection (valid signature)", lambda: client.request("POST", P, bad, h), 400, t0)]
    if kind == "honeypot":
        return [step("GET /api/admin (honeypot)", lambda: client.request("GET", "/api/admin"), 403, t0),
                step("Next request while banned", lambda: client.request("POST", P, G, client.signed(G)), 403, t0)]
    return None


def ping():
    try:
        with socket.create_connection(("127.0.0.1", 8443), timeout=3) as s:
            with client.ctx().wrap_socket(s, server_hostname="127.0.0.1"):
                return True
    except Exception:  # noqa: BLE001
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, ctype, data):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get("Host", "") not in ALLOWED_HOSTS:   # blocks DNS-rebinding
            return self.send(403, "text/plain", b"forbidden")
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            return self.send(200, "text/html; charset=utf-8", (HERE / "index.html").read_bytes())
        if u.path == "/api/ping":
            return self.send(200, "application/json", json.dumps({"online": ping()}).encode())
        if u.path == "/api/attack":
            kind = parse_qs(u.query).get("type", [""])[0]
            with LOCK:
                steps = attack(kind)
            if steps is None:
                return self.send(400, "application/json", b'{"error":"unknown attack"}')
            return self.send(200, "application/json", json.dumps({"steps": steps}).encode())
        self.send(404, "text/plain", b"not found")


if __name__ == "__main__":
    url = "http://127.0.0.1:8000"
    print(f"BlindSlot dashboard running at {url}  (Ctrl+C to stop)")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
