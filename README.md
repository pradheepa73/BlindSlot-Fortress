<div align="center">

# 🛡️ BlindSlot Fortress

**Hardened signaling-endpoint and air-gapped vault prototypes for the BlindSlot private-rendezvous protocol**

*Protocol Zero Research Round · IIT Madras · Problem 02 — Private Rendezvous*

![Status](https://img.shields.io/badge/status-research%20prototype-orange)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![mTLS](https://img.shields.io/badge/mTLS-EC%20P--256-0ea5e9)
![Argon2id](https://img.shields.io/badge/KDF-Argon2id-8b5cf6)
![HMAC](https://img.shields.io/badge/auth-HMAC--SHA256-22c55e)
![AES-GCM](https://img.shields.io/badge/vault-AES--256--GCM-ef4444)
![License](https://img.shields.io/badge/license-MIT-blue)

</div>

---

## 📌 Overview

**BlindSlot** is a metadata-minimizing P2P signaling protocol: peers share a single-use secret out-of-band, meet in epoch-rotating DHT slots through AEAD-wrapped Noise handshakes, exchange ICE candidates in unlinkable post-handshake slots, and fall back to an authenticated TURN relay only when direct UDP hole punching fails. The full design is in the accompanying technical report (*BlindSlot: An Encrypted-Slot Rendezvous Protocol with Role-Separated Authentication and Transcript-Bound Relay Fallback*).

This repository is the **implementation companion** to that report. It contains two small, runnable prototypes that exercise the security building blocks the protocol depends on, plus a live red-team dashboard that attacks them in front of you.

> ### ⚠️ Scope — please read
> These prototypes demonstrate **selected hardening mechanisms**, not the complete protocol. They do **not** implement the DHT layer, the Noise `NNpsk0` handshake, ICE, or TURN. See [How this relates to the BlindSlot design](#-how-this-relates-to-the-blindslot-design) for the exact mapping.

<div align="center">

<img width="1920" height="1140" alt="01 Dashboard" src="https://github.com/user-attachments/assets/be056b5a-9d59-4d91-9549-7d4c4e388c81" />

*Live red-team console: every button sends a real request to the running server.*

</div>

---

## ✨ What's inside

| Prototype | Purpose | Key mechanisms |
|---|---|---|
| **Prototype 1 — Automated Fortress** (`proto1_auto`) | Hardened, authenticated signaling endpoint | mTLS (EC P-256, client cert required) · Argon2id key derivation · body-bound HMAC-SHA256 · 30 s freshness window · nonce replay cache · strict allow-list schema · size limits · honeypot + bounded tarpit · brute-force ban |
| **Prototype 2 — Air-Gapped Vault** (`proto2_hitl`) | Human-in-the-loop dead-drop for high-assurance profiles | AES-256-GCM sealed messages · PBKDF2-HMAC-SHA256 (600 000 iter.) key from a passphrase typed at runtime · AAD binding · timestamp window + message-ID replay cache · symlink/oversize rejection · bounded chaffing · best-effort secure delete |
| **Red-team dashboard** (`dashboard.py`) | Demonstration and evidence | Runs 7 real attack scenarios against Prototype 1, shows live results and which defense layer stopped each one |

<div align="center">
<img width="1920" height="1140" alt="02 Attack captured" src="https://github.com/user-attachments/assets/9b250288-0fc7-40b5-b338-f2217333148e" />
</div>

---

## 🏗️ Architecture — Prototype 1 request pipeline

```mermaid
flowchart LR
  C["Client<br/>client cert + signed request"] -->|"mTLS EC P-256"| T{"IP banned?"}
  T -- yes --> TP["Bounded tarpit 10 s, then 403"]
  T -- no --> H{"Honeypot path?"}
  H -- yes --> B["Ban IP 60 s"]
  H -- no --> S{"Size and shape OK?"}
  S -- no --> E1["413 / 400"]
  S -- yes --> F{"Fresh, within 30 s?"}
  F -- no --> U1["401"]
  F -- yes --> M{"HMAC valid over method, path, ts, nonce, body hash?"}
  M -- no --> U2["401"]
  M -- yes --> N{"Nonce unseen?"}
  N -- no --> U3["401 replay"]
  N -- yes --> V{"Allow-list schema?"}
  V -- no --> W["400 WAF"]
  V -- yes --> OK["200 authorized"]
```

Design notes:

- **Argon2id** (t=3, m=64 MiB, p=2) stretches the 256-bit random key **once at startup**, so a flood of unauthenticated requests can never trigger memory-hard hashing. Per-request verification is a cheap HMAC.
- Every authentication failure returns the **same** `401 Unauthorized` (no oracle); the reason is only logged server-side.
- **Fail closed:** when the nonce cache is full the server answers `503` instead of clearing the cache (which would allow replay-by-flush).

### 🔐 Architecture — Prototype 2 vault

```text
 Browser (offline page)                     Vault daemon (air-gapped host)
 ┌───────────────────────┐   .json file    ┌──────────────────────────────┐
 │ passphrase (RAM only) │  ───────────▶   │ size/symlink checks          │
 │ PBKDF2 → AES-256-GCM  │  (USB / drop)   │ PBKDF2 → AES-GCM decrypt+auth│
 │ {id, ts, msg} + AAD   │                 │ ts window + replay-ID cache  │
 └───────────────────────┘                 │ tamper ⇒ alert + chaff       │
                                           └──────────────────────────────┘
```

---

## 🧪 Attack matrix (what the dashboard demonstrates)

**Prototype 1**

| # | Attack | Defense layer | Expected result |
|---|---|---|---|
| 1 | Legitimate signed request | — | `200` accepted |
| 2 | TLS connection without a client certificate | mTLS | handshake rejected |
| 3 | Valid request signed 120 s ago | Freshness window | `401` |
| 4 | Body modified after signing | Body-bound HMAC | `401` |
| 5 | Same signed request sent twice | Nonce replay cache | 1st `200`, 2nd `401` |
| 6 | SQL injection in a *validly signed* body | Allow-list schema | `400` |
| 7 | Probe `/api/admin` | Honeypot → ban → tarpit | `403`, then 10 s tarpit + `403` |

**Prototype 2**

| Scenario | Result |
|---|---|
| Valid encrypted file | `[SECURE]` decrypted |
| One bit of ciphertext flipped | AES-GCM tag failure → `[ATTACK DETECTED]` + chaff deployed |
| Same file dropped again | `[REPLAY BLOCKED]` |
| Message older than 15 min | `[STALE MESSAGE]` |
| Oversized file / symlink / malformed JSON | shredded or removed |

---

## 🚀 Quick start (Windows + VS Code / PowerShell)

**Requirements:** Python 3.10+, [Git for Windows](https://git-scm.com/) (provides OpenSSL).

```powershell
git clone https://github.com/pradheepa73/BlindSlot-Fortress.git
cd BlindSlot-Fortress

# 1) Generate your own secrets, certificates and code, and install dependencies
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

**Prototype 1 — two terminals**

```powershell
# Terminal 1: the Fortress (mTLS server)
cd BlindSlot_Fortress\proto1_auto\backend
python main.py

# Terminal 2: the live dashboard (opens http://127.0.0.1:8000)
cd BlindSlot_Fortress\proto1_auto\frontend
python dashboard.py
```

Click **RUN FULL RED-TEAM SEQUENCE**. Expected final counters: 9 sent · 7 blocked · 2 accepted · 1 IP banned. Server-side logs appear in Terminal 1. Prefer the command line? `python client.py all` runs the same attacks and prints the results.

**Prototype 2**

```powershell
cd BlindSlot_Fortress\proto2_hitl\backend
python vault_daemon.py          # enter a passphrase (8+ chars)
```

Open `BlindSlot_Fortress\proto2_hitl\frontend\index.html` in a browser, enter the **same** passphrase, click **Encrypt & download**, and move the `.json` file into `proto2_hitl\frontend\vault\`. Use **Download TAMPERED copy** to see tamper detection and chaffing.

> Secrets and certificates are generated locally by `setup.ps1` and are listed in `.gitignore`. **Never commit `api.key` or any `*.key` file.**

---

## 🗂️ Repository structure

```text
BlindSlot-Fortress/
├── setup.ps1                         # one-shot setup: keys, certs, code, dependencies
├── docs/dashboard.png                # screenshot used in this README
└── BlindSlot_Fortress/
    ├── requirements.txt
    ├── proto1_auto/
    │   ├── backend/main.py           # mTLS FastAPI server + active defense
    │   ├── frontend/client.py        # signing client + attack simulator (CLI)
    │   ├── frontend/dashboard.py     # local bridge for the live dashboard
    │   ├── frontend/index.html       # dashboard UI
    │   ├── frontend/certs/           # generated, git-ignored
    │   └── secrets/                  # generated, git-ignored
    └── proto2_hitl/
        ├── backend/vault_daemon.py   # AES-GCM vault watcher
        └── frontend/
            ├── index.html            # offline encryption page
            └── vault/                # drop folder (contents git-ignored)
```

---

## 🔗 How this relates to the BlindSlot design

| BlindSlot design element (report section) | Prototype counterpart |
|---|---|
| AEAD-sealed records with metadata bound as associated data (§3.2) | Prototype 2: AES-256-GCM envelope, AAD = protocol version, ≤ 8 KiB |
| Expiry / epoch binding and replay resistance (§5.2) | P1: 30 s window + nonce cache · P2: ±15 min window + message-ID cache |
| Garbage / poisoned records: authenticated verification, size caps, rate limits (§4.2) | Strict parsing, size caps, per-cycle processing cap, ban on repeated failures |
| Active attacker tampering with traffic (A4) | P1: body-bound HMAC · P2: GCM authentication tag |
| Hardened endpoint against an untrusted signaling operator (A2) | P1: mTLS + signed requests *(extra transport hardening, not part of the protocol itself)* |
| Air-gapped, high-assurance profile (§3.5) | P2: file dead-drop with a passphrase delivered out-of-band |

---

## 🧱 Limitations (honest list)

- **Not the full protocol.** No DHT, Noise handshake, ICE or TURN code is included.
- **Argon2id vs. HKDF.** With a uniformly random 256-bit key, HKDF would be equally sound; Argon2id is kept to demonstrate memory-hard derivation for deployments with human-chosen secrets.
- **State is in memory.** Restarting the server clears bans and the nonce cache.
- **IP-based banning** is easy to evade by changing address and can penalize users behind shared NAT.
- **Secure delete is best-effort** on SSDs and journaling file systems; the encryption is the real protection.
- **Passphrase strength** bounds the vault's security (PBKDF2 is not memory-hard; browsers do not expose Argon2).
- **Local demo only:** self-signed CA, 30-day certificates, services bound to `127.0.0.1`.
- **Not audited** and not formally verified. **Do not use in production.**

---

## 🔭 Future work

Implement the Noise `NNpsk0` handshake inside AEAD-wrapped records, a local S/Kademlia-style DHT simulator, ICE/TURN relay-authorization signing, and a ProVerif / Noise Explorer model as described in §6.4 of the report.

---

## 👥 Team & Contributions

**Team Secure Sphere** — Protocol Zero Research Round, IIT Madras (8 December 2026).

| Member | Role |
| :--- | :--- |
| **Pradheepa M** <br> *Team Lead & Solo Developer* <br> [![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/pradheepa-m-051728372) [![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/pradheepa73) | Architected the protocol implementation, developed the full-stack red-team dashboard, hardened the mTLS endpoints, and authored the technical documentation. |
| **Sangeetha Kumari B** | Research Assistant — Assisted with the foundational research and theoretical background for the protocol. |
| **Ayushi Pandey** | Team Member |

---

## 📄 License

Released under the [MIT License](LICENSE). Built for research and education.

## 🏷️ Topics

`cybersecurity` · `mtls` · `fastapi` · `hmac` · `argon2` · `aes-gcm` · `replay-protection` · `honeypot` · `tarpit` · `waf` · `zero-trust` · `privacy` · `p2p` · `noise-protocol` · `red-team` · `python` · `iit-madras`
```
