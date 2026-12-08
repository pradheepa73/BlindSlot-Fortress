# BlindSlot Fortress v2 - Windows / VS Code setup (run from the VS Code terminal)
$ErrorActionPreference = "Continue"

# Git for Windows ships OpenSSL in these folders
foreach ($p in @("C:\Program Files\Git\usr\bin", "C:\Program Files\Git\mingw64\bin")) {
    if (Test-Path $p) { $env:Path += ";$p" }
}
if (Test-Path "C:\Program Files\Git\usr\ssl\openssl.cnf") {
    $env:OPENSSL_CONF = "C:\Program Files\Git\usr\ssl\openssl.cnf"
}

function Write-Utf8($path, $text) {
    $full = Join-Path (Get-Location) $path
    [System.IO.File]::WriteAllText($full, $text, (New-Object System.Text.UTF8Encoding($false)))
}

Write-Host "Building BlindSlot Fortress v2..." -ForegroundColor Cyan
$dirs = @(
    "BlindSlot_Fortress\proto1_auto\backend",
    "BlindSlot_Fortress\proto1_auto\frontend\certs",
    "BlindSlot_Fortress\proto1_auto\secrets",
    "BlindSlot_Fortress\proto2_hitl\backend",
    "BlindSlot_Fortress\proto2_hitl\frontend\vault"
)
foreach ($d in $dirs) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

# ---------------- secret key (256-bit random)
Write-Host "Generating secret key..." -ForegroundColor Cyan
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$hexKey = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
Write-Utf8 "BlindSlot_Fortress\proto1_auto\secrets\api.key" $hexKey

# ---------------- mTLS certificates
if (Get-Command openssl -ErrorAction SilentlyContinue) {
    Write-Host "Generating mTLS certificates..." -ForegroundColor Cyan
    Push-Location BlindSlot_Fortress\proto1_auto\frontend\certs
    openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -sha256 -days 30 -subj "/CN=BlindSlotCA" -addext "basicConstraints=critical,CA:TRUE" -out ca.crt
    openssl ecparam -name prime256v1 -genkey -noout -out server.key
    openssl req -new -key server.key -subj "/CN=localhost" -out server.csr
    Write-Utf8 "server.ext" "subjectAltName=DNS:localhost,IP:127.0.0.1`nextendedKeyUsage=serverAuth`nbasicConstraints=CA:FALSE`n"
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -sha256 -extfile server.ext -out server.crt
    openssl ecparam -name prime256v1 -genkey -noout -out client.key
    openssl req -new -key client.key -subj "/CN=FrontendClient" -out client.csr
    Write-Utf8 "client.ext" "extendedKeyUsage=clientAuth`nbasicConstraints=CA:FALSE`n"
    openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -sha256 -extfile client.ext -out client.crt
    Remove-Item server.csr, client.csr, server.ext, client.ext, ca.srl -ErrorAction SilentlyContinue
    Pop-Location
} else {
    Write-Host "OpenSSL not found. Install Git for Windows (git-scm.com) and run this script again." -ForegroundColor Red
}

Write-Utf8 "BlindSlot_Fortress\requirements.txt" "fastapi`nuvicorn`nargon2-cffi`ncryptography`npydantic`n"

# ================= PROTO 1 BACKEND
$mainPy = @'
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
'@
Write-Utf8 "BlindSlot_Fortress\proto1_auto\backend\main.py" $mainPy

# ================= PROTO 1 CLIENT / ATTACK DEMO
$clientPy = @'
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
'@
Write-Utf8 "BlindSlot_Fortress\proto1_auto\frontend\client.py" $clientPy

# ================= PROTO 2 VAULT DAEMON
$vaultPy = @'
import base64, getpass, json, os, re, stat, time
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT = Path(__file__).resolve().parent.parent / "frontend" / "vault"
AAD = b"BlindSlot-v1"
ITER = 600_000
MAX_FILE = 8192
MAX_PER_CYCLE = 3
MAX_AGE_S = 900
MAX_CHAFF = 100
STABLE_S = 1.0
CHAFF_TTL_S = 20
ID_RE = re.compile(r"[0-9a-f]{32}")
NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,80}\.json")
SEEN = {}
b64d = lambda s: base64.b64decode(s, validate=True)
b64e = lambda b: base64.b64encode(b).decode()


def secure_delete(path):
    try:
        fd = os.open(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        try:
            size = os.fstat(fd).st_size
            if 0 < size <= MAX_FILE:
                os.write(fd, os.urandom(size))
                os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


def read_small(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    try:
        return os.read(fd, MAX_FILE + 1)
    finally:
        os.close(fd)


def chaff():
    existing = sum(1 for e in os.scandir(VAULT) if e.name.startswith("chaff_"))
    for _ in range(max(0, min(25, MAX_CHAFF - existing))):
        d = {"v": 1, "salt": b64e(os.urandom(16)), "iv": b64e(os.urandom(12)), "ct": b64e(os.urandom(48))}
        (VAULT / f"chaff_{os.urandom(4).hex()}.json").write_text(json.dumps(d))
    print(f"[CHAFF] decoys deployed (cap {MAX_CHAFF} files).")


def process(path, pw):
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        print("[ALERT] Non-regular file removed:", path.name)
        os.unlink(path)
        return
    if st.st_size > MAX_FILE:
        print("[ALERT] Oversized file shredded:", path.name)
        secure_delete(path)
        return
    if time.time() - st.st_mtime < STABLE_S:
        return
    print(f"\n[+] Encrypted file detected: {path.name}")
    try:
        data = json.loads(read_small(path))
        if not isinstance(data, dict) or data.get("v") != 1:
            raise ValueError
        salt, iv, ct = b64d(data["salt"]), b64d(data["iv"]), b64d(data["ct"])
        if len(salt) != 16 or len(iv) != 12 or not 16 <= len(ct) <= 4096:
            raise ValueError
    except Exception:
        print("[WARN] Malformed file. Shredding.")
        secure_delete(path)
        return
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(pw)
    try:
        plain = AESGCM(key).decrypt(iv, ct, AAD)
    except InvalidTag:
        print("[ATTACK DETECTED] AES-GCM authentication FAILED! Tampering or wrong key.")
        print("[CHAFF] Deploying Chaffing Countermeasure...")
        chaff()
        secure_delete(path)
        return
    try:
        obj = json.loads(plain)
        mid, ts, msg = obj["id"], obj["ts"], obj["msg"]
        if not (isinstance(mid, str) and ID_RE.fullmatch(mid) and isinstance(ts, int) and isinstance(msg, str) and len(msg) <= 1024):
            raise ValueError
    except Exception:
        print("[WARN] Bad plaintext structure. Shredding.")
        secure_delete(path)
        return
    now = time.time()
    for k in [k for k, e in SEEN.items() if e < now]:
        del SEEN[k]
    if abs(now * 1000 - ts) > MAX_AGE_S * 1000:
        print("[STALE MESSAGE] outside time window. Rejected.")
    elif mid in SEEN:
        print("[REPLAY BLOCKED] message id already processed.")
    else:
        SEEN[mid] = now + 2 * MAX_AGE_S
        print("[SECURE] AES-256-GCM verified + decrypted.")
        print(f"[PAYLOAD] {msg}")
    secure_delete(path)


def main():
    VAULT.mkdir(parents=True, exist_ok=True)
    pw = getpass.getpass("Vault passphrase (kept in RAM only): ").encode()
    if len(pw) < 8:
        raise SystemExit("Passphrase too short (min 8).")
    print("[VAULT] Air-Gapped Vault Daemon started. Monitoring:", VAULT)
    while True:
        real = []
        for e in os.scandir(VAULT):
            if not NAME_RE.fullmatch(e.name):
                continue
            p = Path(e.path)
            if e.name.startswith("chaff_"):
                try:
                    if time.time() - os.lstat(p).st_mtime > CHAFF_TTL_S:
                        secure_delete(p)
                except OSError:
                    pass
            else:
                real.append(p)
        real.sort(key=lambda p: p.lstat().st_mtime)
        for p in real[:MAX_PER_CYCLE]:
            try:
                process(p, pw)
            except Exception as ex:
                print("[WARN] Unexpected error, shredding:", type(ex).__name__)
                secure_delete(p)
        time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nVault daemon stopped.")
'@
Write-Utf8 "BlindSlot_Fortress\proto2_hitl\backend\vault_daemon.py" $vaultPy

# ================= PROTO 2 WEB PAGE
$p2html = @'
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>HITL Air-Gapped Console</title>
<style>
body{background:#0f172a;color:#0f0;font-family:monospace;padding:20px}
input,button{background:#1e293b;color:#0f0;padding:10px;border:1px solid #0f0;margin:4px 0;width:100%;box-sizing:border-box}
button{cursor:pointer}
pre{white-space:pre-wrap;word-break:break-all}
</style>
</head>
<body>
<h2>Prototype 2: Air-Gapped HITL Console</h2>
<input id="pass" type="password" placeholder="Shared passphrase (never stored)" autocomplete="off">
<input id="msg" value="Noise_Msg1_demo" maxlength="500">
<button id="go">Encrypt (AES-256-GCM) &amp; download</button>
<button id="bad">Download TAMPERED copy (attack demo)</button>
<pre id="out">Awaiting...</pre>
<script>
const enc = new TextEncoder();
const hex = u => [...u].map(b => b.toString(16).padStart(2, '0')).join('');
const b64 = u => btoa(String.fromCharCode(...u));
async function encrypt(pass, msg) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const plain = JSON.stringify({ id: hex(crypto.getRandomValues(new Uint8Array(16))), ts: Date.now(), msg });
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('BlindSlot-v1') }, key, enc.encode(plain)));
  return { v: 1, salt, iv, ct };
}
function save(obj, tamper) {
  if (tamper) obj.ct[0] ^= 1;
  const file = { v: 1, salt: b64(obj.salt), iv: b64(obj.iv), ct: b64(obj.ct) };
  const text = JSON.stringify(file, null, 2);
  document.getElementById('out').innerText = (tamper ? 'TAMPERED file:\n' : 'Encrypted file:\n') + text;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  a.download = (tamper ? 'tampered_' : 'msg_') + hex(obj.iv).slice(0, 8) + '.json';
  a.click();
}
async function run(tamper) {
  const pass = document.getElementById('pass').value;
  if (pass.length < 8) { document.getElementById('out').innerText = 'Passphrase must be 8+ chars.'; return; }
  if (!crypto.subtle) { document.getElementById('out').innerText = 'WebCrypto unavailable: open via http://localhost'; return; }
  save(await encrypt(pass, document.getElementById('msg').value), tamper);
}
document.getElementById('go').addEventListener('click', () => run(false));
document.getElementById('bad').addEventListener('click', () => run(true));
</script>
</body>
</html>
'@
Write-Utf8 "BlindSlot_Fortress\proto2_hitl\frontend\index.html" $p2html

# ---------------- dependencies
Write-Host "Installing Python packages..." -ForegroundColor Cyan
python -m pip install -q -r BlindSlot_Fortress\requirements.txt

Write-Host ""
Write-Host "DONE. Files created in BlindSlot_Fortress\" -ForegroundColor Green
Write-Host "Proto 1 server : cd BlindSlot_Fortress\proto1_auto\backend ; python main.py"
Write-Host "Proto 1 attacks: cd BlindSlot_Fortress\proto1_auto\frontend ; python client.py all"
Write-Host "Proto 2 vault  : cd BlindSlot_Fortress\proto2_hitl\backend ; python vault_daemon.py"
