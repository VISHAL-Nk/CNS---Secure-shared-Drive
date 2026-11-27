"""Fire ONE named attack at the running secured deployment (python run_secure.py) for the live demo.

    python scripts/live_attack.py list
    python scripts/live_attack.py sqli          # then watch the Network Security tab (Refresh)

Each scenario uses its own loopback address (127.0.0.x), so the IPS bans the *attacker*, never your browser.
Options: --port 8443 (gateway port)   --reset  (unblock every banned address via the faculty API afterwards: use the
dashboard's Unblock buttons instead if you prefer).
"""
import argparse
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from attacks.client import Client           # noqa: E402
from sdrive.config import default_config    # noqa: E402

CA = Path(default_config()["INSTANCE_DIR"]) / "pki" / "ca.pem"
PW = {"student1": "Study@1234", "student2": "Study@1234", "student3": "Study@1234", "faculty1": "Faculty@123"}


def show(label, r):
    if r.dropped:
        how = "CONNECTION CLOSED" if r.status == 0 else f"DROPPED by gateway ({r.status})"
        print(f"   {label:<58} -> {how}")
    else:
        print(f"   {label:<58} -> HTTP {r.status}")


def mk(args, ip, ua=None):
    kw = {"ua": ua} if ua else {}
    return Client("localhost", args.port, CA, src=ip, **kw)


def traversal(a):
    c = mk(a, "127.0.0.61"); c.login("student1", PW["student1"])
    show("GET /api/me  (normal request first)", c.get("/api/me"))
    show("GET /api/files/../../etc/passwd/download", c.get("/api/files/../../etc/passwd/download"))
    show("GET /api/me  (same attacker, afterwards: banned)", c.get("/api/me"))


def sqli(a):
    c = mk(a, "127.0.0.62"); c.bootstrap()
    show("POST /api/login  username=\"admin' OR 1=1 --\"", c.login("admin' OR 1=1 --", "x"))
    show("GET /api/me  (afterwards: banned)", c.get("/api/me"))


def probe(a):
    c = mk(a, "127.0.0.63")
    show("GET /.env", c.get("/.env"))
    show("GET /api/me  (afterwards: banned)", c.get("/api/me"))


def ua(a):
    c = mk(a, "127.0.0.64", ua="sqlmap/1.7.2")
    show("GET / with User-Agent: sqlmap/1.7.2", c.get("/"))
    show("GET / again", c.get("/"))


def scan(a):
    c = mk(a, "127.0.0.65")
    paths = ["/admin", "/login.php", "/backup.zip", "/config.json", "/api/v1/users", "/console", "/debug",
             "/api/admin", "/test", "/old", "/dev", "/upload"]
    for p in paths:
        show("GET " + p, c.get(p))


def brute(a):
    c = mk(a, "127.0.0.66"); c.bootstrap()   # targets ta2 so faculty1 is never locked out
    for i in range(1, 10):
        show(f"login ta2 / wrong-password-{i}", c.login("ta2", f"wrong-password-{i}"))


def stuffing(a):
    c = mk(a, "127.0.0.67"); c.bootstrap()
    for n in ["admin", "root", "teacher", "professor", "test", "guest", "demo"]:
        show(f"login {n} / Welcome@123", c.login(n, "Welcome@123"))


def mgmt(a):
    c = mk(a, "127.0.0.68"); c.login("student2", PW["student2"])
    for p in ["/api/users", "/api/audit", "/api/matrix", "/api/net/status"]:
        show("student2: GET " + p, c.get(p))
    show("student2: PUT /api/matrix (grant self rwx)", c.request("PUT", "/api/matrix", json={"user_id": 5, "object_id": 4, "perms": "rwx"}))


def idor(a):
    c = mk(a, "127.0.0.69"); c.login("student3", PW["student3"])
    for i in range(1, 16):
        show(f"student3: GET /api/files/{i}/download", c.get(f"/api/files/{i}/download"))


def flood(a):
    c = mk(a, "127.0.0.70"); out = []; lock = threading.Lock()

    def w():
        x = mk(a, "127.0.0.70")
        for _ in range(30):
            r = x.get("/api/me")
            with lock: out.append(r)
    t = [threading.Thread(target=w) for _ in range(8)]; [x.start() for x in t]; [x.join() for x in t]
    ok = sum(1 for r in out if not r.dropped)
    print(f"   {len(out)} requests sent: {ok} answered, {len(out) - ok} dropped (rate limit, then ban)")


def evasion(a):
    c = mk(a, "127.0.0.71"); c.bootstrap()
    show("login username=\"admin'/**/OR/**/1=1#\"  (obfuscated SQLi)", c.login("admin'/**/OR/**/1=1#", "x"))
    show("GET /api/me  (NOT banned: the signature missed it)", c.get("/api/me"))
    print("   -> an honest MISS: the app still rejects the login; ACM + parameterised SQL protect the data.")


def smuggle(a):
    c = mk(a, "127.0.0.72")
    show("GET /api/me with Host: evil.example", c.get("/api/me", headers={"Host": "evil.example"}))
    show("TRACE /", c.request("TRACE", "/"))


SCEN = {
    "traversal": (traversal, "directory traversal  -> SIG-TRAV, source banned"),
    "sqli": (sqli, "SQL injection in login body -> SIG-SQLI, banned"),
    "probe": (probe, "sensitive-file probe (/.env) -> SIG-PROBE, banned"),
    "ua": (ua, "attack-tool user agent -> SIG-UA, banned"),
    "scan": (scan, "path scanner -> BEH-SCAN after 10 distinct 403/404 paths"),
    "brute": (brute, "password brute force -> BEH-BRUTE after 6 failures (app lockout is 5)"),
    "stuffing": (stuffing, "credential stuffing -> BEH-STUFF after 4 usernames"),
    "mgmt": (mgmt, "student -> management plane -> firewall role rules DENY"),
    "idor": (idor, "object-id enumeration -> ACM 404s then ANOM-ENUM"),
    "flood": (flood, "request flood -> rate limiter, then BEH-FLOOD ban"),
    "evasion": (evasion, "obfuscated SQLi -> NOT detected (honest miss)"),
    "smuggle": (smuggle, "Host spoofing / dangerous method -> firewall DROP"),
}

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("scenario"); ap.add_argument("--port", type=int, default=8443)
    a = ap.parse_args()
    if a.scenario == "list" or a.scenario not in SCEN:
        for k, (_, d) in SCEN.items():
            print(f"  {k:<10} {d}")
        sys.exit(0 if a.scenario == "list" else 1)
    if not CA.exists():
        sys.exit(f"CA not found at {CA}: start python run_secure.py first")
    print(f"[{a.scenario}] {SCEN[a.scenario][1]}")
    SCEN[a.scenario][0](a)
    print("   now press Refresh on the Network Security tab")
