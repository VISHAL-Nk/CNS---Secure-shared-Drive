"""Tiny HTTPS test client (cookie jar + CSRF) that can bind a chosen source address.

Every 127.x.y.z address is a loopback alias on Linux, so each simulated host gets its own IP,
which lets the firewall/IPS treat attackers and legitimate users as different sources.
"""
import http.client
import json as _json
import ssl


class Resp:
    def __init__(self, status=0, headers=None, body=b"", error=None):
        self.status, self.headers, self.body, self.error = status, headers or {}, body, error

    @property
    def dropped(self):
        """True when the perimeter refused the request (gateway DROP, or connection torn down)."""
        return self.status == 0 or self.headers.get("x-gateway-action") == "DROP"

    def json(self):
        try:
            return _json.loads(self.body or b"{}")
        except ValueError:
            return {}


def tls_context(ca_pem, cert=None, key=None, min_v=None, max_v=None):
    c = ssl.create_default_context(cafile=str(ca_pem))
    if cert:
        c.load_cert_chain(str(cert), str(key))
    if min_v:
        c.minimum_version = min_v
    if max_v:
        c.maximum_version = max_v
    return c


class Client:
    def __init__(self, host, port, ca_pem, src=None, cert=None, key=None, ua="Mozilla/5.0 (sdrive-client)",
                 plain=False, ctx=None):
        self.host, self.port, self.src, self.ua, self.plain = host, port, src, ua, plain
        self.ctx = ctx or (None if plain else tls_context(ca_pem, cert, key))
        self.cookies, self.csrf = {}, ""

    def _conn(self):
        kw = {"timeout": 10}
        if self.src:
            kw["source_address"] = (self.src, 0)
        if self.plain:
            return http.client.HTTPConnection(self.host, self.port, **kw)
        return http.client.HTTPSConnection(self.host, self.port, context=self.ctx, **kw)

    def request(self, method, path, json=None, data=None, headers=None, ctype=None):
        h = {"User-Agent": self.ua, "Accept": "application/json"}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.csrf:
            h["X-CSRF-Token"] = self.csrf
        body = data
        if json is not None:
            body, h["Content-Type"] = _json.dumps(json).encode(), "application/json"
        if ctype:
            h["Content-Type"] = ctype
        h.update(headers or {})
        try:
            c = self._conn()
            c.request(method, path, body=body, headers=h)
            r = c.getresponse()
            raw = r.read()
            hdrs = {k.lower(): v for k, v in r.getheaders()}
            for k, v in r.getheaders():
                if k.lower() == "set-cookie":
                    nv = v.split(";", 1)[0]
                    name, _, val = nv.partition("=")
                    self.cookies[name] = val
            c.close()
            return Resp(r.status, hdrs, raw)
        except (OSError, http.client.HTTPException) as e:
            return Resp(0, error=f"{type(e).__name__}: {e}")

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def bootstrap(self):
        r = self.get("/api/me")
        self.csrf = r.json().get("csrf", "") if r.status == 200 else ""
        return r

    def login(self, username, password):
        if not self.csrf:
            self.bootstrap()
        r = self.post("/api/login", json={"username": username, "password": password})
        if r.status == 200:
            self.csrf = r.json()["csrf"]
        return r
