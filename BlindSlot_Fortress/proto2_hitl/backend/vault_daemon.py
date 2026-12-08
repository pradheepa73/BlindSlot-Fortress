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