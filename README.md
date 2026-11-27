# Secure Shared Drive: Cryptography and Network Security with Access Control Matrix

CNS (26ECSC403) team activity — KLE Technological University.
A role-based shared drive for Students, TAs and Faculty where **every file operation is mediated by an
Access Control Matrix**, files are **encrypted at rest (AES-256-GCM, envelope encryption)** and every attempt —
allowed or denied — is written to a **tamper-evident (keyed hash-chain) audit log**.

Cryptography: AES-256-GCM envelope encryption, scrypt key derivation, HMAC digests and a hash-chained audit log. Network security: the drive sits behind a **perimeter**: a **TLS 1.2/1.3 gateway with its own certificate authority**
(optional mutual TLS + revocation), a **stateful application-layer firewall** (default deny, role-aware rules, connection
tracking, rate limits) and a **signature + behavioural + profile-anomaly IDS/IPS** that bans attackers. An attack lab measures it.

Stack: Python 3.10+, Flask, SQLite, PyCryptodome, `cryptography` (X.509). UI in plain HTML + CSS + JavaScript (no framework, no build step).

---

## 1. Run it

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py                                            # -> http://127.0.0.1:5050
```

First start creates `instance/` (SQLite DB, ciphertext blobs, keys) and seeds demo data.
Reset to a clean demo at any time: `python scripts/reset_demo.py`.

| Username    | Role    | Password      |
|-------------|---------|---------------|
| faculty1    | Faculty | `Faculty@123` |
| ta1, ta2    | TA      | `Teach@1234`  |
| student1-3  | Student | `Study@1234`  |

The login page shows these as click-to-fill chips **only in demo mode**. For anything real:

```bash
SDRIVE_DEMO=0 SDRIVE_MASTER_PASSPHRASE='<long secret>' SDRIVE_COOKIE_SECURE=1 python run.py
```
(with demo mode off there are no default accounts — create the first faculty user from a Python shell with
`sdrive.admin.create_user_record`, then manage everyone from the Users page).

Run the tests: `pytest -q` (169 tests, about 35 s).
Optional UI smoke test (drives the real `app.js` in jsdom): start the server, then
`cd tests/ui && npm i && SDRIVE_URL=http://127.0.0.1:5050 node smoke.js`.

---

## 2. Architecture

```
 Browser (HTML/CSS/JS)  --JSON/HTTPS-->  Flask API (api.py)   CSRF token + session + security headers
                                              |
        +-------------------------------------+--------------------------------------+
        |                                     |                                      |
   auth.py                          files.py / admin.py                          audit.py
   scrypt hashes, lockout           business operations                   keyed hash-chain log + head anchor
                                              |
                                          acm.py   <---- reference monitor: enforce(user, object, right)
                                              |
                          +-------------------+--------------------+
                          |                                        |
                    SQLite: users, objects,                crypto.py (AES-256-GCM, scrypt, HMAC)
                    acm (the matrix), audit                instance/storage/<random>.bin  (ciphertext only)
```

| Layer        | Component                      | Responsibility                                                         |
|--------------|--------------------------------|------------------------------------------------------------------------|
| Presentation | `static/` (index.html, app.js) | Login, drive, matrix editor, users, audit; DOM built with `textContent` only (no XSS sink) |
| Application  | `api.py`, `auth.py`            | Routes, CSRF, sessions, authentication, lockout                        |
| Security     | `acm.py`, `crypto.py`          | Authorization decision; encryption, key wrapping, digests              |
| Data         | SQLite + `instance/storage/`   | Matrix, metadata, audit chain; encrypted blobs                         |

**Request flow:** `login -> session -> route -> files.* -> acm.enforce (log ALLOW/DENY) -> decrypt/encrypt -> response`.
There is no code path to a file that does not pass `acm.enforce`, and `tests/test_api.py` proves that every
`/api/*` route rejects anonymous callers.

---

## 3. The Access Control Matrix

Rows = subjects (users), columns = objects (folders and files), cell = subset of `rwx`. **A missing cell means deny.**

| Right | On a file                                                                                   | On a folder                   |
|-------|---------------------------------------------------------------------------------------------|-------------------------------|
| `r`   | preview / download                                                                          | folder is visible in listings |
| `w`   | replace content, delete                                                                     | upload into it                |
| `x`   | **execute** = run integrity verification (authenticates ciphertext + key + digest, releases no data) | open / list it         |

Design decisions (be ready to defend these in the viva):

* **No inheritance.** A folder's rights never flow onto the files inside it. This is what makes `Submissions` a
  *write-only dropbox*: students hold `wx` on the folder but nothing on other students' files.
* **Cells are stamped from role templates** when a folder, file or user is created; the uploader gets `rwx` on their own
  file (`source = owner`); faculty then edit any cell directly (`source = admin`). The matrix stays the single source of
  truth at check time — exactly the textbook ACM.
* **Hidden vs forbidden.** A user with *no* rights on an object gets `404` (existence is not leaked); a user with *some*
  rights but not the requested one gets `403 "'w' permission required"`. Both are logged as `DENY`.
* **Administration is role-gated** (faculty only): editing the matrix, creating folders/users, reading the audit log.
* **Rights changes are immediate** — the matrix is read on every request.
* Reading the matrix by **column** gives an object's ACL; by **row** gives a subject's capability list (ties to the
  "ACLs vs capabilities" review question in the lesson plan).

Seeded matrix (rights per role; the uploader additionally gets `rwx` on their own file):

| Object                   | Student        | TA   | Faculty |
|--------------------------|----------------|------|---------|
| Course Notes (folder)    | rx             | rwx  | rwx     |
| &nbsp;&nbsp;files inside | r              | rw   | rwx     |
| Assignments (folder)     | rx             | rwx  | rwx     |
| &nbsp;&nbsp;files inside | r              | r    | rwx     |
| Submissions (folder)     | wx             | rx   | rwx     |
| &nbsp;&nbsp;files inside | – (owner: rwx) | r    | rwx     |
| Grades (folder)          | –              | rwx  | rwx     |
| &nbsp;&nbsp;files inside | –              | rw   | rwx     |

---

## 4. Cryptography

```
passphrase --scrypt(N=2^15, r=8, p=1)--> enc_key | mac_key | log_key       (3 independent 256-bit keys)

upload:  dek  = random 256-bit
         blob = nonce || tag || AES-256-GCM(dek, aad=blob_id)(plaintext)    -> instance/storage/<blob_id>.bin
         wrap = nonce || tag || AES-256-GCM(enc_key, aad=blob_id)(dek)      -> DB (objects.wrapped_key)
         mac  = HMAC-SHA256(mac_key, blob_id || plaintext)                  -> DB (objects.mac)
```

* **Confidentiality + integrity in one primitive:** GCM — a flipped ciphertext byte fails the tag check.
* **Per-file data keys** (envelope encryption): replacing a file creates a fresh key and blob id; a leaked data key exposes one file.
* **AAD binds ciphertext and key to the blob id**, so blobs cannot be swapped between files.
* **Keyed digest** in the DB detects metadata tampering and avoids the "confirm a known file" weakness of a plain stored hash.
* **Passwords:** scrypt (N=2^14), random 16-byte salt, constant-time comparison.

## 5. Audit log (tamper evident)

`hash_i = HMAC-SHA256(log_key, hash_{i-1} || canonical(entry_i))`. Editing, deleting or re-ordering any row breaks every
later link; because the chain is keyed, someone with only database access cannot recompute it
(`test_rewriting_whole_chain_without_key_fails`). A signed head anchor (`instance/audit_head.json`: count + last hash)
detects removal of the newest rows. Appends are serialised (process lock + `BEGIN IMMEDIATE`) — see the concurrency test.

Logged: logins (success / failure / lockout), list / upload / download / preview / replace / verify / delete (ALLOW and
DENY), unknown object ids, matrix grants and revokes with before→after, user and folder creation, audit verification, logout.

## 6. Security controls

| Threat                           | Control                                                                                           |
|----------------------------------|---------------------------------------------------------------------------------------------------|
| Unauthorised read / write        | ACM reference monitor on every operation, default deny                                            |
| Disk / backup theft              | AES-256-GCM at rest; keys derived from a passphrase that is not stored on disk                    |
| Ciphertext or metadata tampering | GCM tag + AAD binding + keyed digest; `Verify` (x) action                                         |
| Log tampering / repudiation      | Keyed hash chain + signed head anchor                                                             |
| Password guessing                | scrypt, password policy, lockout (5 failures → 5 min), uniform error messages, dummy hash for unknown users |
| CSRF                             | Per-session token in `X-CSRF-Token` on every state-changing request; `SameSite=Lax`                |
| Session theft / fixation         | HttpOnly cookie, session reset on login, 30-minute idle timeout                                   |
| XSS                              | Strict CSP (`script-src 'self'`), UI never uses `innerHTML`, downloads sent as `application/octet-stream` + `nosniff` |
| Path traversal                   | Display names sanitised; storage names are random hex — user input never reaches a file path       |
| Resource abuse                   | 5 MB upload cap, empty-file rejection                                                             |
| Enumeration                      | Hidden objects return 404; duplicate names are auto-renamed instead of rejected                   |

---

## 7. Test plan (maps to the "Testing & Security Analysis" rubric row)

`pytest -q` → **131 passed**. Full verbose output: `docs/TEST_RESULTS.txt`.

| Area      | Test (file)                                                                    | What it proves                                                  |
|-----------|--------------------------------------------------------------------------------|-----------------------------------------------------------------|
| ACM       | `test_acm.py::test_matrix_cell` ×60                                            | every (user, object) cell equals an independently written table |
| ACM       | default deny, no inheritance, new-user stamping, invalid rights rejected       | model semantics                                                 |
| API       | `test_every_protected_route_rejects_anonymous_users`                           | no unauthenticated route                                        |
| API       | `test_student_cannot_read_another_students_file`                               | dropbox isolation; 404 + DENY logged                            |
| API       | `test_visible_but_unauthorised_operation_is_403_and_logged`                    | 403 for replace / delete / verify, logged with right + object   |
| API       | `test_admin_endpoints_are_faculty_only`                                        | students and TAs cannot touch matrix, users, audit, folders     |
| API       | `test_grant_and_revoke_take_effect_immediately`                                | matrix edit → next request reflects it                          |
| Crypto    | roundtrip, randomised ciphertext, bit-flip, truncation, AAD swap, wrong key / passphrase | AES-GCM and envelope properties                       |
| Storage   | `test_upload_download_roundtrip_and_ciphertext_at_rest`                        | the raw file on disk contains no plaintext                      |
| Integrity | `test_tampered_ciphertext_is_detected_on_read_and_verify`, `..._metadata_digest...` | tampering caught and logged                                |
| Audit     | edit / delete / truncate / forged anchor / key-less rewrite / 6-thread concurrency | chain guarantees                                            |
| Auth      | salted hashes, policy, uniform failures, lockout + expiry, unknown-user lockout | brute-force resistance                                         |
| Web       | CSRF required, cookie flags, CSP and headers, traversal names, 5 MB limit      | web hardening                                                   |
| UI        | `tests/ui/smoke.js` (jsdom, optional)                                          | login, role-specific nav, matrix grid, locked actions, deny toast, preview, chain verify |

## 8. Demo script (5 minutes)

1. **student1** signs in → sees 3 folders and **no Grades**. Open *Submissions*: only their own file (others are hidden).
2. In *Course Notes* click a greyed **Delete / Replace** → red "Access denied … attempt logged" toast. Preview a note (allowed).
3. **faculty1** → *Access Matrix*: point out the dropbox pattern (students `wx` on Submissions, `–` on others' files).
   Click student2 × `student1_assignment1.txt`, tick `r`, Save. Sign in as student2 → the file is now readable. Revoke → gone immediately.
4. *Audit Log* → filter **Denied only**, then **Verify chain** (intact).
5. Show ciphertext: `instance/storage/*.bin` is unreadable. Then tamper:
   `python scripts/tamper_demo.py log` → *Verify chain* turns red and names the entry;
   `python scripts/tamper_demo.py blob 4` → *Verify* / *Download* on that file fails the GCM check;
   `python scripts/tamper_demo.py restore` undoes both.

## 9. Mapping to the course

| Course item                                                              | Where                                                                       |
|--------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| Ch.4 Access Control Matrix, ACL vs capability, network access enforcement | `acm.py`, matrix view                                                       |
| Ch.2 AES, block cipher modes (GCM), key management                        | `crypto.py`                                                                 |
| Ch.3 user authentication, password cracking resistance, key distribution  | `auth.py`, envelope keys                                                    |
| CO3 / CO4, PyCryptodome (CSPI 12.1.3.1)                                   | whole project                                                               |

## 10. Limitations and future scope (state these yourselves before the examiner does)

* One server master passphrase protects all data keys — no HSM / KMS and no per-user keys (future: per-user key wrapping, key rotation).
* The demo runs over HTTP; production needs TLS (set `SDRIVE_COOKIE_SECURE=1` behind HTTPS) — ties in with the SSL/TLS and IPSec chapters.
* The matrix lives in the server's database, so the server is a trusted computing base; the audit anchor *detects* tampering by a root attacker, it cannot prevent it.
* Single-process app (the audit lock is per process); lockout is per username, not per IP; no MFA.
* Future work: Bell–LaPadula / Biba labels on top of the matrix, role hierarchies, capability tokens, file versioning.

## 11. Repository layout

```
run.py                  start the server
sdrive/                 acm.py auth.py audit.py crypto.py files.py admin.py api.py seed.py db.py ...
static/                 index.html  css/style.css  js/app.js  favicon.svg
tests/                  test_acm.py test_crypto.py test_auth.py test_audit.py test_api.py  (+ ui/smoke.js)
scripts/                reset_demo.py  tamper_demo.py
docs/TEST_RESULTS.txt   verbose pytest output
```

### Configuration (environment variables)

`SDRIVE_INSTANCE` data directory · `SDRIVE_PORT` / `SDRIVE_HOST` · `SDRIVE_DEMO` (1/0) · `SDRIVE_MASTER_PASSPHRASE` · `SDRIVE_COOKIE_SECURE` (1/0).
Changing the master passphrase after data exists makes existing files undecryptable — keep it with your backups.

---

## 12. Network-security perimeter (Part B)

```
                  untrusted network                                  trusted host (loopback only)
 client ──TLS 1.2/1.3──▶ [ conn-tracking ▸ TLS handshake (+client cert, CRL) ▸ firewall ▸ IDS/IPS ]
 (browser / attacker)           netsec/gateway.py  :8443                    │ X-Gateway-Token
                                                                            ▼
                                                    Flask app 127.0.0.1:5050  ▸  ACM reference monitor ▸ AES-GCM store ▸ audit chain
 http://:8080  ──▶ 301 redirect to https (HSTS afterwards)
```

Defence in depth: the perimeter stops network-level attacks; the ACM stops authorised-network but unauthorised-user
actions; the audit chain records both (IDS alerts and IPS bans are appended to the same tamper-evident log as
`NET_ALERT` / `NET_BLOCK`).

Run: `python run_secure.py` -> **https://localhost:8443** (import `instance/pki/ca.pem` into the browser, or `curl --cacert`).
Flags: `--mtls` (client certificates required), `--ids-only` (alert but never block), `--plain-demo` (UNSAFE clear-text listener for the sniffing demo).
Faculty see everything live under **Network Security** in the UI (alerts, blocklist with Unblock, firewall rules, connection table, IDS/IPS toggle).

### 12.1 PKI and TLS (`netsec/pki.py`, `netsec/gateway.py`) — LP Ch.5

* Own root CA (ECDSA P-256, SHA-256, `pathlen 0`) -> server certificate (SAN `localhost`, `127.0.0.1`, EKU serverAuth) -> optional client certificates (EKU clientAuth).
  `python -m netsec.pki init | client NAME | revoke NAME | show`.
* **Revocation:** signed CRL (`crl.pem`) plus serial list checked by the gateway after the handshake: a revoked client is cut off (`test_client_certificate_and_revocation`).
* TLS 1.2 minimum, TLS 1.3 preferred; TLS 1.2 suites restricted to ECDHE (forward secrecy) + AES-GCM/ChaCha20 (AEAD); compression and session tickets off; HSTS; session cookie `Secure`.
* Attacks covered: passive sniffing, active MITM with a rogue CA, hostname mismatch, protocol downgrade (lab section 4).

### 12.2 Firewall (`netsec/firewall.py`) — LP Ch.4

Decision order per request: blocklist -> connection caps -> token-bucket rate limit (stricter on `/api/login`) -> protocol sanity (method whitelist
GET/POST/PUT/DELETE, body size, `Transfer-Encoding`/`Content-Length` smuggling, Host header) -> ordered rules (source CIDR, method, path glob, **role**) -> **default deny**.
Roles are resolved from the app session through a token-protected internal endpoint, so the management plane (`/api/users`, `/api/audit`, `/api/matrix`, `/api/net`) is closed to non-faculty **before** the app sees the request.

| Firewall type            | Looks at                         | State | This project |
|--------------------------|----------------------------------|-------|--------------|
| Packet filter            | L3/L4 headers                    | none  | `docs/nftables_reference.conf` (stateless rules) |
| Stateful inspection      | + connection table (NEW / ESTABLISHED) | yes | per-IP connection tracking + `ct state` equivalents in the reference ruleset |
| Application proxy / gateway | L7 content, identity           | yes   | the implemented gateway (reverse proxy) |

### 12.3 IDS / IPS (`netsec/ids.py`) — LP Ch.4

| Class | Rules | Response in IPS mode |
|-------|-------|----------------------|
| Signature | `SIG-TRAV` traversal, `SIG-SQLI`, `SIG-XSS`, `SIG-PROBE` (.env, .git, db files), `SIG-UA` (sqlmap, nikto...), `SIG-CMDI` — applied to the multiply-URL-decoded path, query, UA and JSON body (uploads are never inspected) | drop request, ban source 300 s (XSS: alert only) |
| Behavioural | `BEH-BRUTE` 6 failed logins/60 s, `BEH-STUFF` 4 usernames/60 s, `BEH-SCAN` 10 distinct 403/404 paths/30 s, `BEH-FLOOD` 15 rate-limit drops/10 s, `BEH-TLS` 3 handshake-attack errors/60 s | ban source |
| Anomaly (alert only) | `ANOM-PROFILE` per-user folder-frequency profile, flag when share **S < 0.1** after 20 observations; `ANOM-ENUM` 8 denied object accesses/60 s; `ANOM-BULK` 15 downloads/60 s | alert |

IDS mode = alert only; IPS mode = alert + block + ban (switch live in the UI or `--ids-only`).
Anomaly rules never ban because their false-positive risk is higher; an analyst reviews them.

### 12.4 Attack lab and results (`attacks/lab.py`, `docs/ATTACK_LAB_RESULTS.md`)

`python -m attacks.lab` replays traversal, SQLi, XSS, command injection, sensitive-file probes, tool user-agents, scanning, brute force,
credential stuffing, flood, IDOR enumeration, bulk exfiltration, smuggling, management-plane access and **10 evasion attempts the rules are not built to catch**,
plus 36 legitimate user sessions, in IDS mode and IPS mode. Metrics (trial level): detection rate, prevention rate, false-positive rate, precision, accuracy.

| Metric | IDS (alert only) | IPS (alert + block) |
|---|---|---|
| Malicious trials / benign sessions | 59 / 36 | 59 / 36 |
| Detection rate | 83.1% | 83.1% |
| Prevention rate | 30.5% | 78.0% |
| False-positive rate | 0.0% | 0.0% |
| Precision / accuracy | 100.0% / 89.5% | 100.0% / 89.5% |

Misses (10) are all evasion trials: obfuscated SQLi, overlong-UTF-8 / `..;` traversal and uncommon XSS vectors pass the signatures; low-and-slow brute force stays under every window and is stopped only by the app's own lockout. Full per-scenario tables: `docs/ATTACK_LAB_RESULTS.md`.

### 12.5 Limitations (stated honestly)

* **User-space application-layer firewall**, not a kernel packet filter: it cannot see SYN floods or non-HTTP traffic. In deployment pair it with `nftables` (reference file provided) and a real reverse proxy.
* Signature IDS is evadable (the lab shows obfuscated SQLi, overlong UTF-8, uncommon XSS vectors and low-and-slow brute force slip through); detection is windowed per source IP, so a distributed attack from many IPs is weaker.
* Bans by IP: users behind one NAT share a fate; loopback/LAN simulation uses 127.x aliases. Attacker-controlled `X-Forwarded-For` is never trusted (the gateway sees the real peer).
* The app's per-account lockout can be abused to lock `faculty1` out (observed in the lab); the IPS bans the attacker after 6 attempts, limiting but not removing the effect.
* TLS keys are unencrypted files with mode 0600; the CA key lives next to the server. Production would use an HSM / separate offline root and OCSP stapling.
* IPSec/IKE (LP Ch.6) is out of scope; the gateway is an application-layer (TLS) VPN-less design.
* Benign-traffic false-positive rate is measured on synthetic sessions spaced minutes apart; a real user downloading 15 files in a minute would raise `ANOM-BULK`.

Course mapping: Ch.4 (ACM, firewalls, IDS, network access enforcement), Ch.5 (SSL/TLS, PKI), labs 5-7, CSPI 12.1.3.1 (PyCryptodome, OpenSSL, Wireshark).
New layout: `netsec/` (pki, firewall, ids, gateway), `attacks/` (client, lab), `run_secure.py`, `docs/{ATTACK_LAB_RESULTS.md, nftables_reference.conf, WIRESHARK_DEMO.md}`, `tests/test_gateway.py` (38 tests).

