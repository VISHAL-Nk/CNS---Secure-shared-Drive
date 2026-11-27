"""Application-layer stateful firewall (user-space reverse-proxy policy engine).

Policy order for every request:
  1. dynamic blocklist (set by the IPS)            -> DROP
  2. connection tracking caps (per-IP, global)     -> DROP
  3. token-bucket rate limit (global per IP + stricter for /api/login) -> DROP (429)
  4. protocol sanity (method whitelist, size, smuggling) -> DROP
  5. ordered rule list, first match wins; no match = default DENY
Rules match on source CIDR, HTTP method, path glob and the caller's role ('*' = anyone,
'auth' = any logged-in user). The role comes from the app's session, resolved by the gateway.
"""
import fnmatch
import ipaddress
import threading
import time
from dataclasses import dataclass, field, asdict

ALLOWED_METHODS = {"GET", "POST", "PUT", "DELETE"}


@dataclass
class Rule:
    action: str                 # ALLOW | DENY
    methods: tuple = ("*",)
    path: str = "*"             # fnmatch glob
    role: str = "*"             # '*', 'auth', or a role name / comma list
    src: str = "0.0.0.0/0"      # CIDR (IPv4/IPv6 loopback handled below)
    comment: str = ""

    def matches(self, ip, method, path, role):
        if "*" not in self.methods and method not in self.methods:
            return False
        if not fnmatch.fnmatchcase(path, self.path):
            return False
        if self.role == "auth":
            if not role:
                return False
        elif self.role != "*" and (role or "") not in self.role.split(","):
            return False
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(self.src, strict=False)
        except ValueError:
            return False


def default_rules():
    return [
        Rule("ALLOW", ("GET",), "/", comment="UI shell"),
        Rule("ALLOW", ("GET",), "/static/*", comment="static assets"),
        Rule("ALLOW", ("GET",), "/favicon.svg"),
        Rule("ALLOW", ("GET",), "/api/config", comment="login page config"),
        Rule("ALLOW", ("GET",), "/api/me", comment="session probe"),
        Rule("ALLOW", ("POST",), "/api/login", comment="authentication (extra rate limit)"),
        Rule("ALLOW", ("POST",), "/api/logout", role="auth"),
        # faculty-only management plane
        Rule("ALLOW", ("GET", "PUT", "POST"), "/api/matrix*", role="faculty", comment="ACM editor"),
        Rule("ALLOW", ("GET", "POST"), "/api/users*", role="faculty"),
        Rule("ALLOW", ("GET",), "/api/audit*", role="faculty"),
        Rule("ALLOW", ("GET", "POST", "PUT"), "/api/net*", role="faculty", comment="network dashboard"),
        Rule("DENY", ("*",), "/api/matrix*", comment="everyone else: management plane closed"),
        Rule("DENY", ("*",), "/api/users*"),
        Rule("DENY", ("*",), "/api/audit*"),
        Rule("DENY", ("*",), "/api/net*"),
        # data plane for authenticated users (fine-grained rights are the ACM's job)
        Rule("ALLOW", ("GET", "POST", "PUT", "DELETE"), "/api/folders*", role="auth"),
        Rule("ALLOW", ("GET", "POST", "PUT", "DELETE"), "/api/files*", role="auth"),
    ]


class Decision:
    __slots__ = ("allow", "reason", "status", "rule")

    def __init__(self, allow, reason="", status=200, rule=None):
        self.allow, self.reason, self.status, self.rule = allow, reason, status, rule

    def __repr__(self):
        return f"Decision({'ALLOW' if self.allow else 'DROP'}, {self.reason!r}, {self.status})"


class TokenBucket:
    def __init__(self, rate, burst, clock):
        self.rate, self.burst, self.clock = rate, burst, clock
        self.tokens, self.t = float(burst), clock()

    def take(self):
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class Firewall:
    def __init__(self, rules=None, *, rate=25.0, burst=60, login_rate=5 / 60.0, login_burst=6,
                 max_conn_per_ip=30, max_conn_total=300, max_body=6 * 1024 * 1024, clock=time.monotonic):
        self.rules = list(rules if rules is not None else default_rules())
        self.rate, self.burst = rate, burst
        self.login_rate, self.login_burst = login_rate, login_burst
        self.max_conn_per_ip, self.max_conn_total, self.max_body = max_conn_per_ip, max_conn_total, max_body
        self.clock = clock
        self.lock = threading.RLock()
        self.blocklist = {}                 # ip -> {"until": monotonic, "reason": str, "since": epoch}
        self.conns = {}                     # ip -> connection-tracking entry
        self.buckets, self.login_buckets = {}, {}
        self.stats = {"allowed": 0, "dropped": 0, "by_reason": {}}

    # ---------------------------------------------------------- blocklist (IPS action)
    def block(self, ip, seconds, reason):
        with self.lock:
            self.blocklist[ip] = {"until": self.clock() + seconds, "reason": reason, "since": time.time()}

    def unblock(self, ip):
        with self.lock:
            return self.blocklist.pop(ip, None) is not None

    def is_blocked(self, ip):
        with self.lock:
            b = self.blocklist.get(ip)
            if b and b["until"] <= self.clock():
                del self.blocklist[ip]
                return False
            return b is not None

    # ---------------------------------------------------------- connection tracking
    def conn_open(self, ip):
        """Register a new TCP connection. Returns False when a cap is exceeded."""
        with self.lock:
            total = sum(c["active"] for c in self.conns.values())
            e = self.conns.setdefault(ip, {"state": "NEW", "active": 0, "total": 0,
                                           "first": time.time(), "last": time.time()})
            if e["active"] >= self.max_conn_per_ip or total >= self.max_conn_total:
                self._count("conn-cap")
                return False
            e["active"] += 1
            e["total"] += 1
            e["last"] = time.time()
            return True

    def conn_close(self, ip):
        with self.lock:
            e = self.conns.get(ip)
            if e and e["active"] > 0:
                e["active"] -= 1

    def _count(self, reason, allowed=False):
        key = "allowed" if allowed else "dropped"
        self.stats[key] += 1
        if not allowed:
            self.stats["by_reason"][reason] = self.stats["by_reason"].get(reason, 0) + 1

    # ---------------------------------------------------------- policy decision
    def inspect(self, ip, method, path, role=None, *, content_length=0, chunked=False, smuggling=False):
        with self.lock:
            if self.is_blocked(ip):
                self._count("blocklist")
                return Decision(False, "source address is blocklisted", 403)
            if smuggling or chunked:
                self._count("protocol")
                return Decision(False, "ambiguous message framing rejected", 400)
            if method not in ALLOWED_METHODS:
                self._count("method")
                return Decision(False, f"method {method} not permitted", 405)
            if content_length > self.max_body:
                self._count("size")
                return Decision(False, "request body too large", 413)
            b = self.buckets.setdefault(ip, TokenBucket(self.rate, self.burst, self.clock))
            if not b.take():
                self._count("rate")
                return Decision(False, "rate limit exceeded", 429)
            if path == "/api/login":
                lb = self.login_buckets.setdefault(ip, TokenBucket(self.login_rate, self.login_burst, self.clock))
                if not lb.take():
                    self._count("login-rate")
                    return Decision(False, "login rate limit exceeded", 429)
            for r in self.rules:
                if r.matches(ip, method, path, role):
                    if r.action == "ALLOW":
                        e = self.conns.get(ip)
                        if e:
                            e["state"] = "ESTABLISHED"
                        self._count("rule", allowed=True)
                        return Decision(True, "allowed by rule", 200, r)
                    self._count("rule-deny")
                    return Decision(False, "denied by rule" + (f" ({r.comment})" if r.comment else ""), 403, r)
            self._count("default-deny")
            return Decision(False, "default deny", 403)

    def needs_role(self, method, path):
        """True if any rule for this request depends on the caller's role (skip lookup otherwise)."""
        for r in self.rules:
            if r.role != "*" and fnmatch.fnmatchcase(path, r.path) and ("*" in r.methods or method in r.methods):
                return True
        return False

    # ---------------------------------------------------------- reporting
    def snapshot(self):
        with self.lock:
            now = self.clock()
            return {
                "rules": [asdict(r) for r in self.rules],
                "blocklist": [{"ip": ip, "reason": b["reason"], "seconds_left": max(0, int(b["until"] - now))}
                              for ip, b in self.blocklist.items() if b["until"] > now],
                "connections": [{"ip": ip, **e} for ip, e in sorted(self.conns.items())][:50],
                "stats": dict(self.stats, by_reason=dict(self.stats["by_reason"])),
                "limits": {"rate_per_s": self.rate, "burst": self.burst, "login_per_min": round(self.login_rate * 60),
                           "max_conn_per_ip": self.max_conn_per_ip, "max_conn_total": self.max_conn_total},
            }
