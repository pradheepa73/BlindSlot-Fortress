import asyncio
import hashlib
import hmac
import logging
import os
import re
import ssl
import time
from pathlib import Path
import uvicorn
from argon2.low_level import Type, hash_secret_raw
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

logging.basicConfig(level=logging.INFO, format="%(asctime)s - [FORTRESS] - %(message)s")
log = logging.getLogger("Fortress")
BASE = Path(__file__).resolve().parent
CERTS = BASE.parent / "frontend" / "certs"
_raw = bytes.fromhex((BASE.parent / "secrets" / "api.key").read_text().strip())
SIGN_KEY = hash_secret_raw(secret=_raw, salt=b"BlindSlot-KDF-v1", time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, type=Type.ID)
del _raw
WINDOW_S = 30
MAX_BODY = 1024
MAX_NONCES = 50000
MAX_BANS = 10000
FAIL_LIMIT = 5
BAN_S = int(os.getenv("BAN_SECONDS", "60"))
TARPIT_S = int(os.getenv("TARPIT_SECONDS", "10"))
MAX_TARPITS = 50
HONEY = ("admin", "backup", ".env", ".git", "wp-login", "phpmyadmin", "config")
BANNED, FAILS, NONCES = {}, {}, {}
ACTIVE_TARPITS = 0
SIG_RE = re.compile(r"[0-9a-f]{64}")
NONCE_RE = re.compile(r"[0-9a-f]{32}")
TS_RE = re.compile(r"\d{10}")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    profile: str = Field(pattern=r"^[A-Za-z0-9_-]{1,32}$")


def safe(s, n=70):
    return repr(str(s))[:n]


def hardened(resp):
    resp.headers.update({
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000",
    })
    return resp


def reply(code, detail):
    return hardened(JSONResponse(status_code=code, content={"detail": detail}))


def ban(ip, why):
    now = time.time()
    if len(BANNED) >= MAX_BANS:
        for k in [k for k, v in BANNED.items() if v < now]:
            del BANNED[k]
    BANNED[ip] = now + BAN_S
    log.warning("[ALERT] %s from %s -> banned %ss, routing to Tarpit.", why, ip, BAN_S)


def auth_fail(ip, reason):
    now = time.time()
    if len(FAILS) > 10000:
        FAILS.clear()
    hits = [t for t in FAILS.get(ip, []) if now - t < 60] + [now]
    FAILS[ip] = hits
    log.warning("[AUTH FAIL] (%s) from %s [%d/%d]", reason, ip, len(hits), FAIL_LIMIT)
    if len(hits) >= FAIL_LIMIT:
        ban(ip, "BRUTE-FORCE")
    return reply(401, "Unauthorized")


@app.middleware("http")
async def active_defense(request: Request, call_next):
    global ACTIVE_TARPITS
    ip = request.client.host if request.client else "unknown"
    path = request.url.path.lower()
    if BANNED.get(ip, 0) > time.time():
        if ACTIVE_TARPITS >= MAX_TARPITS:
            return reply(429, "Too Many Requests")
        ACTIVE_TARPITS += 1
        try:
            await asyncio.sleep(TARPIT_S)
        finally:
            ACTIVE_TARPITS -= 1
        return reply(403, "Connection timed out")
    if any(h in path for h in HONEY):
        log.warning("[HONEYPOT TRIGGERED] %s requested %s", ip, safe(path))
        ban(ip, "HONEYPOT")
        return reply(403, "Forbidden")
    if "transfer-encoding" in request.headers:
        return reply(400, "Bad request")
    cl = request.headers.get("content-length", "0")
    if not cl.isdigit() or int(cl) > MAX_BODY:
        log.warning("[OVERSIZE] bad length from %s", ip)
        return reply(413, "Payload too large")
    if not (request.method == "POST" and path == "/api/secure-rendezvous"):
        return reply(404, "Not found")
    return hardened(await call_next(request))


@app.post("/api/secure-rendezvous")
async def rendezvous(request: Request, x_signature: str = Header(None), x_timestamp: str = Header(None), x_nonce: str = Header(None)):
    ip = request.client.host if request.client else "unknown"
    if not (x_signature and x_timestamp and x_nonce and SIG_RE.fullmatch(x_signature) and TS_RE.fullmatch(x_timestamp) and NONCE_RE.fullmatch(x_nonce)):
        return auth_fail(ip, "malformed headers")
    now = time.time()
    if abs(now - int(x_timestamp)) > WINDOW_S:
        return auth_fail(ip, "expired timestamp")
    body = await request.body()
    if len(body) > MAX_BODY:
        return auth_fail(ip, "oversize body")
    msg = f"POST\n/api/secure-rendezvous\n{x_timestamp}\n{x_nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
    expected = hmac.new(SIGN_KEY, msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, x_signature):
        return auth_fail(ip, "bad signature / tampered body")
    for n in [n for n, exp in NONCES.items() if exp < now]:
        del NONCES[n]
    if x_nonce in NONCES:
        return auth_fail(ip, "REPLAY ATTACK")
    if len(NONCES) >= MAX_NONCES:
        return reply(503, "Busy")
    NONCES[x_nonce] = now + 2 * WINDOW_S
    try:
        payload = Payload.model_validate_json(body)
    except ValidationError:
        log.warning("[WAF BLOCKED PAYLOAD] from %s: %s", ip, safe(body.decode(errors="replace")))
        return reply(400, "Bad request")
    log.info("[OK] Authorized request for profile=%s. Executing BlindSlot...", payload.profile)
    return {"status": "SECURE", "message": "Protocol executed successfully."}


if __name__ == "__main__":
    log.info("[FORTRESS] listening on https://127.0.0.1:8443 (mTLS REQUIRED)")
    uvicorn.run(app, host="127.0.0.1", port=8443, ssl_certfile=str(CERTS / "server.crt"), ssl_keyfile=str(CERTS / "server.key"), ssl_ca_certs=str(CERTS / "ca.crt"), ssl_cert_reqs=ssl.CERT_REQUIRED, server_header=False, date_header=False, access_log=False, limit_concurrency=100, timeout_keep_alive=5)