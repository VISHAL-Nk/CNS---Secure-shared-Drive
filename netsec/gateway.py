"""TLS gateway: terminates TLS, applies firewall + IDS/IPS, then proxies to the app.

    client --TLS1.2/1.3--> [ conn-track -> TLS handshake (optional client cert + CRL)
                              -> firewall rules / rate limits -> IDS signatures ]
           --plain HTTP over loopback + X-Gateway-Token--> Flask app (ACM reference monitor)
           <-- response -> IDS behaviour counters -> HSTS + header scrubbing --> client

The app only accepts requests carrying the secret gateway token, so the perimeter cannot be bypassed
by talking to the backend port directly (from another host it is not even reachable: loopback bind).
"""
import http.client
import json
import socket
import ssl
import threading
import time
from collections import deque
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from cryptography import x509
from werkzeug.serving import make_server

from . import pki
from .firewall import Firewall
from .ids import IDS, HIGH

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "content-length", "server", "date"}
FORWARD_REQ = {"cookie", "content-type", "x-csrf-token", "accept", "user-agent", "accept-language"}
HSTS = "max-age=31536000; includeSubDomains"


# Handshake errors that indicate probing / downgrade / non-TLS traffic. Client-side trust problems
# (CERTIFICATE_UNKNOWN, UNKNOWN_CA: a browser that has not yet imported our CA) and idle-socket
# resets/EOF are NOT counted, otherwise honest users would be banned by their own browser.
TLS_ATTACK_MARKERS = ("WRONG_VERSION_NUMBER", "UNSUPPORTED_PROTOCOL", "NO_SHARED_CIPHER", "NO_PROTOCOLS_AVAILABLE",
                      "HTTP_REQUEST", "HTTPS_PROXY_REQUEST", "BAD_RECORD", "DECRYPTION_FAILED", "VERSION_TOO_LOW",
                      "INAPPROPRIATE_FALLBACK", "NO_CIPHERS", "PEER_DID_NOT_RETURN_A_CERTIFICATE", "revoked",
                      "CERTIFICATE_VERIFY_FAILED", "TLSV1_ALERT_PROTOCOL_VERSION")


def is_tls_attack_error(text):
    return any(m in text for m in TLS_ATTACK_MARKERS)


class NetSec:
    """Shared state of the perimeter: firewall, IDS, event log, settings."""

    def __init__(self, ctx=None, mode="ips", ban_seconds=300, firewall=None, ids=None):
        self.ctx = ctx
        self.firewall = firewall or Firewall()
        self.ids = ids or IDS(mode=mode, sink=self.emit)
        self.ids.mode = mode
        self.ban_seconds = ban_seconds
        self.events = deque(maxlen=500)
        self.tls_info = {}
        self.started = time.time()
        self.lock = threading.Lock()

    @property
    def mode(self):
        return self.ids.mode

    def set_mode(self, mode):
        if mode not in ("ids", "ips"):
            raise ValueError("mode must be 'ids' or 'ips'")
        self.ids.mode = mode

    def emit(self, alert, blocked):
        ev = alert.dict()
        ev["action"] = "BLOCK" if blocked else "ALERT"
        with self.lock:
            self.events.appendleft(ev)
        self._audit(alert, blocked)

    def _audit(self, alert, blocked):
        if self.ctx is None:
            return
        try:
            from sdrive import audit
            from sdrive.db import connect
            db = connect(self.ctx.db_path)
            try:
                audit.append(self.ctx, db, username=alert.user if alert.user != "-" else f"ip:{alert.ip}",
                             action="NET_BLOCK" if blocked else "NET_ALERT", perm="net",
                             decision="DENY" if blocked else "INFO",
                             detail=f"{alert.sig} {alert.severity} from {alert.ip}: {alert.msg}")
            finally:
                db.close()
        except Exception:                       # logging must never break traffic
            pass

    def handle_alerts(self, ip, alerts):
        """Apply IPS policy to a batch of alerts. Returns the alert that triggered blocking, if any."""
        hit = None
        for a in alerts:
            do_block = self.ids.mode == "ips" and a.ban
            self.emit(a, do_block)
            if do_block:
                self.firewall.block(ip, self.ban_seconds, a.sig)
                hit = hit or a
        return hit

    def snapshot(self):
        return {"enabled": True, "uptime_s": int(time.time() - self.started), "tls": self.tls_info,
                "firewall": self.firewall.snapshot(), "ids": self.ids.snapshot(),
                "events": list(self.events)[:60], "ban_seconds": self.ban_seconds}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15

    def version_string(self):
        return "sdrive-gw"

    def log_message(self, *a):
        pass

    # one handler for every method; the firewall decides what is legal
    def _any(self):
        srv = self.server
        ns, fw, ids = srv.ns, srv.ns.firewall, srv.ns.ids
        ip = self.client_address[0]
        if srv.kind == "redirect":
            host = (self.headers.get("Host") or "localhost").split(":")[0]
            return self._reply(301, b"", [("Location", f"https://{host}:{srv.tls_port}{self.path}")], close=True)
        method = self.command
        sp = urlsplit(self.path)
        path, query = sp.path, sp.query
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        if host not in srv.allowed_hosts:
            return self._block(421, "unknown Host header", ip)
        cl, te = self.headers.get("Content-Length"), self.headers.get("Transfer-Encoding")
        try:
            clen = int(cl) if cl is not None else 0
            if clen < 0:
                raise ValueError
        except ValueError:
            return self._block(400, "bad Content-Length", ip)
        role = user = None
        if fw.needs_role(method, path):
            user, role = srv.whoami(self.headers.get("Cookie", ""))
        dec = fw.inspect(ip, method, path, role, content_length=clen, chunked=te is not None,
                         smuggling=(cl is not None and te is not None))
        if not dec.allow:
            if dec.status == 429:
                ns.handle_alerts(ip, [a for a in [ids.observe_flood(ip)] if a])
            elif dec.status in (403, 405) and not dec.reason.startswith("source address"):
                # denied traffic is still intelligence: signature-check the URL and count it for scan detection
                found = ids.inspect_request(ip, method, path, query, self.headers.get("User-Agent", ""), user=user)
                found += ids.observe_response(ip, method, path, dec.status, user)
                if found:
                    ns.handle_alerts(ip, found)
            return self._block(dec.status, dec.reason, ip)
        body = self.rfile.read(clen) if clen else b""
        ctype = self.headers.get("Content-Type", "")
        alerts = ids.inspect_request(ip, method, path, query, self.headers.get("User-Agent", ""),
                                     body, ctype, user)
        if alerts:
            hit = ns.handle_alerts(ip, alerts)
            if ids.mode == "ips" and any(a.severity == HIGH for a in alerts):
                return self._block(403, "blocked by IPS: " + ",".join(a.sig for a in alerts), ip, count=False)
        # ---- forward
        status, headers, data = srv.forward(method, self.path, self.headers, body, ip)
        username = None
        if path == "/api/login":
            try:
                username = json.loads(body or b"{}").get("username")
            except (ValueError, AttributeError):
                pass
        if status == 200 and path == "/api/login":
            try:
                user = json.loads(data)["user"]["username"]
            except (ValueError, KeyError, TypeError):
                pass
        more = ids.observe_response(ip, method, path, status, user, username)
        if more:
            ns.handle_alerts(ip, more)
        self._reply(status, data, headers)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = do_CONNECT = _any

    def _block(self, status, reason, ip, count=True):
        body = json.dumps({"error": f"Blocked by gateway: {reason}"}).encode()
        self._reply(status, body, [("Content-Type", "application/json"),
                                   ("X-Gateway-Action", "DROP")], close=True)

    def _reply(self, status, body, headers, close=False):
        try:
            self.send_response(status)
            names = set()
            for k, v in headers:
                if k.lower() in HOP:
                    continue
                names.add(k.lower())
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            if self.server.kind == "tls":
                self.send_header("Strict-Transport-Security", HSTS)
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionError, ssl.SSLError):
            self.close_connection = True


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, addr, ns, *, kind="tls", ssl_ctx=None, backend=("127.0.0.1", 5050), token=None,
                 pki_dir=None, require_client_cert=False, tls_port=None, allowed_hosts=("localhost", "127.0.0.1", "::1")):
        super().__init__(addr, Handler)
        self.ns, self.kind, self.ssl_ctx, self.backend, self.token = ns, kind, ssl_ctx, backend, token
        self.pki_dir, self.require_client_cert, self.tls_port = pki_dir, require_client_cert, tls_port
        self.allowed_hosts = set(allowed_hosts)

    # ---- connection level: conn-tracking, blocklist, TLS handshake, client cert + CRL
    def process_request_thread(self, request, client_address):
        ip, fw, ids = client_address[0], self.ns.firewall, self.ns.ids
        sock = request
        tracked = False
        try:
            if fw.is_blocked(ip):
                fw._count("blocklist")
                return
            if not fw.conn_open(ip):
                return
            tracked = True
            request.settimeout(10)
            if self.ssl_ctx is not None:
                sock = self.ssl_ctx.wrap_socket(request, server_side=True)
                if self.require_client_cert:
                    cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
                    if pki.is_revoked(self.pki_dir, cert.serial_number):
                        raise ssl.SSLError("client certificate revoked")
            self.finish_request(sock, client_address)
        except (ssl.SSLError, ConnectionError, socket.timeout, OSError) as e:
            if self.ssl_ctx is not None and is_tls_attack_error(str(e)):
                why = type(e).__name__ + ":" + str(e)[:60]
                a = ids.observe_tls_failure(ip, why)
                if a:
                    self.ns.handle_alerts(ip, [a])
        except Exception:
            pass
        finally:
            if tracked:
                fw.conn_close(ip)
            try:
                self.shutdown_request(sock)
            except Exception:
                pass

    def whoami(self, cookie):
        try:
            c = http.client.HTTPConnection(*self.backend, timeout=5)
            c.request("GET", "/_gw/whoami", headers={"Cookie": cookie, "X-Gateway-Token": self.token or ""})
            r = c.getresponse()
            d = json.loads(r.read() or b"{}")
            c.close()
            return d.get("username"), d.get("role")
        except Exception:
            return None, None

    def forward(self, method, target, headers, body, ip):
        h = {k: v for k, v in headers.items() if k.lower() in FORWARD_REQ}
        h.update({"X-Forwarded-For": ip, "X-Forwarded-Proto": "https", "X-Gateway-Token": self.token or ""})
        if body:
            h["Content-Length"] = str(len(body))
        try:
            c = http.client.HTTPConnection(*self.backend, timeout=20)
            c.request(method, target, body=body or None, headers=h)
            r = c.getresponse()
            data = r.read()
            hdrs = r.getheaders()
            c.close()
            return r.status, hdrs, data
        except Exception:
            return 502, [("Content-Type", "application/json")], b'{"error":"Bad gateway"}'


def make_tls_context(pki_dir, require_client_cert=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # SSLv3 / TLS1.0 / TLS1.1 refused
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!RC4:!3DES")   # TLS1.2 suites: PFS + AEAD only
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE | ssl.OP_NO_TICKET
    d = Path(pki_dir)
    ctx.load_cert_chain(d / "server.pem", d / "server.key")
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(d / "ca.pem")
    return ctx


class Perimeter:
    """Starts backend + TLS gateway (+ optional HTTP redirect / plain-demo listener) in threads."""

    def __init__(self, app, *, host="127.0.0.1", tls_port=8443, backend_port=5050, http_port=None,
                 plain_demo=False, pki_dir=None, require_client_cert=False, mode="ips", ban_seconds=300,
                 token=None, firewall=None, ids=None):
        import secrets
        self.token = token or secrets.token_urlsafe(32)
        app.config["GATEWAY_TOKEN"] = self.token
        self.pki_dir = pki.ensure_pki(pki_dir)
        self.ns = NetSec(app.extensions["sdrive"], mode, ban_seconds, firewall, ids)
        app.extensions["netsec"] = self.ns
        self.backend = make_server("127.0.0.1", backend_port, app, threaded=True)
        be = ("127.0.0.1", self.backend.server_port)
        tctx = make_tls_context(self.pki_dir, require_client_cert)
        self.tls = GatewayServer((host, tls_port), self.ns, kind="tls", ssl_ctx=tctx, backend=be,
                                 token=self.token, pki_dir=self.pki_dir, require_client_cert=require_client_cert)
        self.tls.tls_port = self.tls.server_port
        self.http = None
        if http_port is not None:
            self.http = GatewayServer((host, http_port), self.ns, kind="plain-demo" if plain_demo else "redirect",
                                      backend=be, token=self.token, tls_port=self.tls.server_port)
        srv = pki.describe(self.pki_dir / "server.pem")
        self.ns.tls_info = {"min_version": "TLS 1.2", "preferred": "TLS 1.3", "cert_subject": srv["subject"],
                            "issuer": srv["issuer"], "expires": srv["not_after"][:10], "sig": srv["sig"],
                            "mutual_tls": bool(require_client_cert), "hsts": HSTS,
                            "revoked": len(pki._revoked(self.pki_dir))}
        self._threads = [threading.Thread(target=s.serve_forever, daemon=True)
                         for s in (self.backend, self.tls, self.http) if s]
        for t in self._threads:
            t.start()

    @property
    def tls_port(self):
        return self.tls.server_port

    @property
    def http_port(self):
        return self.http.server_port if self.http else None

    def stop(self):
        for s in (self.tls, self.http, self.backend):
            if s:
                s.shutdown()
                s.server_close()
