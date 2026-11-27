"""Signature + behavioural + profile-anomaly IDS/IPS engine.

  * signature rules  - regex over the URL-decoded request line, query, headers and JSON body
  * behavioural rules - sliding-window counters per source IP (brute force, credential
                        stuffing, scanning, flooding, TLS probing)
  * anomaly rules    - per-user frequency profile of folders browsed: once a user has >= MIN_SAMPLES
                        observations, access to a folder whose historical share S < 0.1 is flagged
                        (profile test from LP Ch.4: a request is anomalous when S < 0.1), plus
                        denial bursts (enumeration of other people's files) and bulk downloads.

IDS mode only raises alerts. IPS mode additionally drops the request and, for rules with
ban=True, pushes the source address into the firewall blocklist.
"""
import json
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from urllib.parse import unquote

HIGH, MED, LOW = "high", "medium", "low"


@dataclass
class Alert:
    ts: float
    ip: str
    user: str
    sig: str
    severity: str
    msg: str
    ban: bool = False

    def dict(self):
        d = asdict(self)
        d["ts"] = time.strftime("%H:%M:%S", time.localtime(self.ts))
        return d


# sig id, severity, ban?, description, regex (applied to decoded target)
SIGNATURES = [
    ("SIG-TRAV", HIGH, True, "directory traversal",
     re.compile(r"(\.\./|\.\.\\|%2e%2e|\.\.%2f|/etc/(passwd|shadow)|\\windows\\system32)", re.I)),
    ("SIG-SQLI", HIGH, True, "SQL injection pattern",
     re.compile(r"(\bunion\b[\s/*]+(all[\s/*]+)?\bselect\b|'\s*or\s*'?\d+'?\s*=\s*'?\d|\bor\b\s+1\s*=\s*1|"
                r";\s*(drop|delete|insert|update)\s+\w+|\bsleep\s*\(\s*\d|benchmark\s*\(|--\s*$|/\*.*\*/\s*(select|union))", re.I)),
    ("SIG-XSS", MED, False, "script injection pattern",
     re.compile(r"(<\s*script|javascript\s*:|onerror\s*=|onload\s*=|<\s*img[^>]+src\s*=\s*x)", re.I)),
    ("SIG-PROBE", HIGH, True, "probe for sensitive files / admin tools",
     re.compile(r"(/\.env\b|/\.git\b|/\.ssh\b|wp-admin|wp-login|phpmyadmin|/cgi-bin/|\bsdrive\.db\b|"
                r"/instance/|master\.salt|secret_key|/server-status|/actuator)", re.I)),
    ("SIG-UA", HIGH, True, "known attack tool user-agent",
     re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|hydra|zgrab|acunetix)", re.I)),
    ("SIG-CMDI", HIGH, True, "command injection pattern",
     re.compile(r"(;|\|\||&&|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b|`[^`]+`", re.I)),
]


class IDS:
    MIN_SAMPLES = 20
    S_THRESHOLD = 0.1

    def __init__(self, mode="ips", sink=None, clock=time.time, *, brute_n=6, brute_window=60,
                 stuff_users=4, scan_n=10, scan_window=30, flood_n=15, flood_window=10,
                 tls_n=3, tls_window=60, deny_n=8, deny_window=60, bulk_n=15, bulk_window=60):
        self.mode = mode                      # 'ips' | 'ids'
        self.sink = sink or (lambda alert, blocked: None)
        self.clock = clock
        self.cfg = dict(brute_n=brute_n, brute_window=brute_window, stuff_users=stuff_users, scan_n=scan_n,
                        scan_window=scan_window, flood_n=flood_n, flood_window=flood_window, tls_n=tls_n,
                        tls_window=tls_window, deny_n=deny_n, deny_window=deny_window, bulk_n=bulk_n,
                        bulk_window=bulk_window)
        self.lock = threading.RLock()
        self.fail_login = defaultdict(deque)      # ip -> deque[(t, username)]
        self.scan = defaultdict(deque)            # ip -> deque[(t, path)]
        self.flood = defaultdict(deque)
        self.tls = defaultdict(deque)
        self.denies = defaultdict(deque)          # user -> deque[t]
        self.downloads = defaultdict(deque)
        self.profile = defaultdict(lambda: defaultdict(int))   # user -> folder -> count
        self.recent = deque(maxlen=300)
        self.counts = defaultdict(int)

    # ---------------------------------------------------------------- helpers
    def _window(self, dq, window, item=None):
        now = self.clock()
        if item is not None:
            dq.append((now, item))
        while dq and now - dq[0][0] > window:
            dq.popleft()
        return dq

    def _raise(self, ip, user, sig, sev, msg, ban=False):
        a = Alert(self.clock(), ip, user or "-", sig, sev, msg, ban)
        with self.lock:
            self.recent.appendleft(a)
            self.counts[sig] += 1
        return a

    @staticmethod
    def _decode(s):
        for _ in range(3):                    # defeat double/triple encoding
            n = unquote(s)
            if n == s:
                break
            s = n
        return s

    # ---------------------------------------------------------------- signature stage
    def inspect_request(self, ip, method, path, query="", ua="", body=b"", ctype="", user=None):
        """Return list[Alert] for a request about to be forwarded."""
        target = self._decode(path) + "?" + self._decode(query) if query else self._decode(path)
        texts = [target, self._decode(ua or "")]
        if body and "json" in (ctype or "").lower():
            try:
                texts.append(self._decode(json.dumps(json.loads(body[:4096]), ensure_ascii=False)))
            except (ValueError, UnicodeDecodeError):
                texts.append(self._decode(body[:2048].decode("utf-8", "ignore")))
        blob = "\n".join(texts)
        out, seen = [], set()
        for sid, sev, ban, desc, rx in SIGNATURES:
            if sid in seen:
                continue
            m = rx.search(blob)
            if m:
                seen.add(sid)
                out.append(self._raise(ip, user, sid, sev, f"{desc}: {m.group(0)[:40]!r}", ban))
        return out

    # ---------------------------------------------------------------- behavioural stage
    def observe_flood(self, ip):
        with self.lock:
            dq = self._window(self.flood[ip], self.cfg["flood_window"], 1)
            if len(dq) >= self.cfg["flood_n"]:
                dq.clear()
                return self._raise(ip, None, "BEH-FLOOD", HIGH,
                                   f">{self.cfg['flood_n']} requests rate-limited in {self.cfg['flood_window']}s", True)

    def observe_tls_failure(self, ip, why):
        with self.lock:
            dq = self._window(self.tls[ip], self.cfg["tls_window"], why)
            if len(dq) >= self.cfg["tls_n"]:
                dq.clear()
                return self._raise(ip, None, "BEH-TLS", MED,
                                   f"{self.cfg['tls_n']} failed TLS handshakes in {self.cfg['tls_window']}s ({why})", True)

    def observe_response(self, ip, method, path, status, user=None, username=None):
        """Feed every proxied response; returns list[Alert]."""
        out = []
        with self.lock:
            if path == "/api/login" and method == "POST" and status in (401, 423, 429):
                dq = self._window(self.fail_login[ip], self.cfg["brute_window"], (username or "").lower())
                users = {u for _, u in dq}
                if len(dq) >= self.cfg["brute_n"]:
                    out.append(self._raise(ip, username, "BEH-BRUTE", HIGH,
                                           f"{len(dq)} failed logins in {self.cfg['brute_window']}s", True))
                    dq.clear()
                elif len(users) >= self.cfg["stuff_users"]:
                    out.append(self._raise(ip, username, "BEH-STUFF", HIGH,
                                           f"{len(users)} different usernames tried in {self.cfg['brute_window']}s", True))
                    dq.clear()
            elif path == "/api/login" and status == 200:
                self.fail_login[ip].clear()
            if status in (404, 403, 405) and not path.startswith("/api/login"):
                dq = self._window(self.scan[ip], self.cfg["scan_window"], path)
                distinct = {p for _, p in dq}
                if len(distinct) >= self.cfg["scan_n"]:
                    out.append(self._raise(ip, user, "BEH-SCAN", HIGH,
                                           f"{len(distinct)} distinct unknown/forbidden paths in {self.cfg['scan_window']}s", True))
                    dq.clear()
            if user and status in (403, 404) and path.startswith(("/api/files", "/api/folders")):
                dq = self._window(self.denies[user], self.cfg["deny_window"], 1)
                if len(dq) >= self.cfg["deny_n"]:
                    out.append(self._raise(ip, user, "ANOM-ENUM", MED,
                                           f"{len(dq)} denied object accesses in {self.cfg['deny_window']}s (enumeration?)"))
                    dq.clear()
            if user and status == 200 and method == "GET" and "/download" in path:
                dq = self._window(self.downloads[user], self.cfg["bulk_window"], 1)
                if len(dq) >= self.cfg["bulk_n"]:
                    out.append(self._raise(ip, user, "ANOM-BULK", MED,
                                           f"{len(dq)} downloads in {self.cfg['bulk_window']}s"))
                    dq.clear()
            if user and status == 200 and method == "GET":
                m = re.fullmatch(r"/api/folders/(\d+)/files", path)
                if m:
                    a = self._profile_check(ip, user, m.group(1))
                    if a:
                        out.append(a)
        return out

    # ---------------------------------------------------------------- anomaly profile
    def _profile_check(self, ip, user, folder):
        prof = self.profile[user]
        total = sum(prof.values())
        alert = None
        if total >= self.MIN_SAMPLES:
            s = prof.get(folder, 0) / total
            if s < self.S_THRESHOLD:
                alert = self._raise(ip, user, "ANOM-PROFILE", LOW,
                                    f"folder {folder} is {s:.0%} of {user}'s history (S<{self.S_THRESHOLD})")
        prof[folder] += 1
        return alert

    def train(self, user, folder, n=1):
        with self.lock:
            self.profile[user][str(folder)] += n

    # ---------------------------------------------------------------- reporting
    def snapshot(self):
        with self.lock:
            return {"mode": self.mode, "counts": dict(self.counts),
                    "alerts": [a.dict() for a in list(self.recent)[:60]],
                    "signatures": [{"id": s[0], "severity": s[1], "ban": s[2], "desc": s[3]} for s in SIGNATURES]
                                  + [{"id": i, "severity": sv, "ban": b, "desc": d} for i, sv, b, d in (
                                      ("BEH-BRUTE", HIGH, True, f"{self.cfg['brute_n']} failed logins/{self.cfg['brute_window']}s per IP"),
                                      ("BEH-STUFF", HIGH, True, f"{self.cfg['stuff_users']} usernames/{self.cfg['brute_window']}s per IP"),
                                      ("BEH-SCAN", HIGH, True, f"{self.cfg['scan_n']} distinct 403/404 paths/{self.cfg['scan_window']}s"),
                                      ("BEH-FLOOD", HIGH, True, f"{self.cfg['flood_n']} rate-limit drops/{self.cfg['flood_window']}s"),
                                      ("BEH-TLS", MED, True, f"{self.cfg['tls_n']} TLS handshake failures/{self.cfg['tls_window']}s"),
                                      ("ANOM-PROFILE", LOW, False, "folder access share S<0.1 of user profile"),
                                      ("ANOM-ENUM", MED, False, f"{self.cfg['deny_n']} denied object accesses/{self.cfg['deny_window']}s"),
                                      ("ANOM-BULK", MED, False, f"{self.cfg['bulk_n']} downloads/{self.cfg['bulk_window']}s"))]}
