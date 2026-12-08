"""Usage: python client.py [ok|replay|tamper|expired|waf|honeypot|all]"""
import hashlib, hmac, http.client, json, secrets, ssl, sys, time
from pathlib import Path
from argon2.low_level import Type, hash_secret_raw

HERE = Path(__file__).resolve().parent
CERTS = HERE / "certs"
PATH = "/api/secure-rendezvous"
_raw = bytes.fromhex((HERE.parent / "secrets" / "api.key").read_text().strip())
KEY = hash_secret_raw(secret=_raw, salt=b"BlindSlot-KDF-v1", time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, type=Type.ID)


def ctx():
    c = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(CERTS / "ca.crt"))
    c.load_cert_chain(str(CERTS / "client.crt"), str(CERTS / "client.key"))
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


def request(method, path, body=b"", headers=None, timeout=25):
    conn = http.client.HTTPSConnection("127.0.0.1", 8443, context=ctx(), timeout=timeout)
    try:
        conn.request(method, path, body=body or None, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read().decode(errors="replace")[:120]
    finally:
        conn.close()


def signed(body, ts=None, nonce=None):
    ts = str(int(time.time()) if ts is None else ts)
    nonce = nonce or secrets.token_hex(16)
    msg = f"POST\n{PATH}\n{ts}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
    return {"X-Signature": hmac.new(KEY, msg, hashlib.sha256).hexdigest(), "X-Timestamp": ts, "X-Nonce": nonce, "Content-Type": "application/json"}


def show(label, res):
    print(f"{label:<34} -> HTTP {res[0]}  {res[1]}")


GOOD = json.dumps({"profile": "alice"}).encode()


def t_ok():
    show("valid signed request", request("POST", PATH, GOOD, signed(GOOD)))


def t_replay():
    h = signed(GOOD)
    show("first send", request("POST", PATH, GOOD, h))
    show("REPLAY (same nonce)", request("POST", PATH, GOOD, h))


def t_tamper():
    h = signed(GOOD)
    evil = json.dumps({"profile": "mallory"}).encode()
    show("TAMPERED body", request("POST", PATH, evil, h))


def t_expired():
    show("EXPIRED timestamp (-120s)", request("POST", PATH, GOOD, signed(GOOD, ts=int(time.time()) - 120)))


def t_waf():
    bad = json.dumps({"profile": "x' union select * from users--"}).encode()
    show("SQL injection (valid sig)", request("POST", PATH, bad, signed(bad)))


def t_honeypot():
    show("GET /api/admin (honeypot)", request("GET", "/api/admin"))
    t0 = time.time()
    try:
        show("next request while banned", request("POST", PATH, GOOD, signed(GOOD)))
    except Exception as e:
        print("tarpit timeout:", type(e).__name__)
    print(f"   (held in tarpit for {time.time() - t0:.1f}s)")


TESTS = {"ok": t_ok, "replay": t_replay, "tamper": t_tamper, "expired": t_expired, "waf": t_waf, "honeypot": t_honeypot}

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode == "all":
        for f in TESTS.values():
            f()
    elif mode in TESTS:
        TESTS[mode]()
    else:
        print(__doc__)