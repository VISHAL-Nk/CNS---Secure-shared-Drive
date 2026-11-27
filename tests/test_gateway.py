"""End-to-end tests of the network perimeter: TLS, PKI, firewall, IDS/IPS, backend bypass."""
import socket
import ssl
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attacks.client import Client, tls_context                      # noqa: E402
from netsec import pki                                              # noqa: E402
from netsec.gateway import Perimeter                                # noqa: E402
from netsec.firewall import Firewall                                # noqa: E402
from netsec.ids import IDS                                          # noqa: E402
from sdrive import create_app, seed as seedmod                      # noqa: E402
from sdrive.db import connect                                       # noqa: E402

from conftest import FAST, PASSWORDS                                # noqa: E402


def build(tmp_path, **kw):
    app = create_app({**FAST, "INSTANCE_DIR": tmp_path / "inst"})
    c = app.extensions["sdrive"]
    db = connect(c.db_path); seedmod.seed(c, db); db.close()
    pdir = pki.ensure_pki(tmp_path / "pki")
    kw.setdefault("ids", IDS(mode=kw.get("mode", "ips")))
    per = Perimeter(app, tls_port=0, backend_port=0, http_port=0, pki_dir=pdir, **kw)
    return app, per, pdir


@pytest.fixture()
def perim(tmp_path):
    app, per, pdir = build(tmp_path)
    yield per, pdir, app
    per.stop()


def client(per, pdir, src="127.0.0.2", **kw):
    return Client("127.0.0.1", per.tls_port, pdir / "ca.pem", src=src, **kw)


def login(c, user):
    r = c.login(user, PASSWORDS[user])
    assert r.status == 200, (r.status, r.body)
    return c


# ------------------------------------------------------------------ TLS / PKI
def test_tls_negotiates_modern_protocol_and_verifies_chain(perim):
    per, pdir, _ = perim
    ctx = tls_context(pdir / "ca.pem")
    with socket.create_connection(("127.0.0.1", per.tls_port)) as s:
        with ctx.wrap_socket(s, server_hostname="localhost") as t:
            assert t.version() in ("TLSv1.3", "TLSv1.2")
            assert t.cipher()[0].startswith(("TLS_AES", "TLS_CHACHA", "ECDHE"))
            assert t.getpeercert()["subject"]


def test_untrusted_ca_is_rejected_by_client(perim, tmp_path):
    per, _pdir, _ = perim
    other = pki.ensure_pki(tmp_path / "rogue_pki")          # attacker's own CA (MITM)
    r = Client("127.0.0.1", per.tls_port, other / "ca.pem", src="127.0.0.3").get("/api/me")
    assert r.status == 0 and "CERTIFICATE_VERIFY_FAILED" in r.error


def test_old_tls_versions_refused(perim):
    per, pdir, _ = perim
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    except (ssl.SSLError, ValueError):
        pytest.skip("local OpenSSL cannot even offer TLS<1.2 (client side refuses it)")
    with pytest.raises(ssl.SSLError):
        with socket.create_connection(("127.0.0.1", per.tls_port)) as s:
            ctx.wrap_socket(s, server_hostname="localhost")


def test_hsts_and_http_redirect(perim):
    per, pdir, _ = perim
    r = client(per, pdir).get("/api/me")
    assert "max-age" in r.headers["strict-transport-security"]
    pl = Client("127.0.0.1", per.http_port, None, plain=True).get("/api/me")
    assert pl.status == 301 and pl.headers["location"].startswith("https://")


def test_client_certificate_and_revocation(tmp_path):
    app, per, pdir = build(tmp_path, require_client_cert=True)
    try:
        pki.issue_client(pdir, "alice")
        good = client(per, pdir, cert=pdir / "clients/alice.pem", key=pdir / "clients/alice.key")
        assert good.get("/api/me").status == 200
        assert client(per, pdir, src="127.0.0.4").get("/api/me").status == 0      # no cert -> refused
        pki.revoke_client(pdir, "alice")
        assert good.get("/api/me").status == 0                                    # revoked -> refused
        assert b"BEGIN X509 CRL" in (pdir / "crl.pem").read_bytes()
    finally:
        per.stop()


def test_pki_chain_properties(tmp_path):
    d = pki.ensure_pki(tmp_path / "p")
    assert pki.describe(d / "server.pem")["issuer"].count("Root CA") == 1
    pki.issue_client(d, "bob")
    s = pki.revoke_client(d, "bob")
    assert pki.is_revoked(d, int(s, 16)) and not pki.is_revoked(d, 12345)


# ------------------------------------------------------------------ backend bypass
def test_backend_refuses_direct_access(perim):
    per, pdir, _ = perim
    c = Client("127.0.0.1", per.backend.server_port, None, plain=True)
    assert c.get("/api/me").status == 403
    forged = c.get("/api/me", headers={"X-Gateway-Token": "guess"})
    assert forged.status == 403


def test_client_cannot_inject_gateway_token(perim):
    per, pdir, _ = perim
    # whatever the client sends is dropped by the header allow-list and replaced by the real token
    r = client(per, pdir).get("/api/me", headers={"X-Gateway-Token": "x", "X-Forwarded-For": "6.6.6.6"})
    assert r.status == 200


# ------------------------------------------------------------------ firewall
def test_normal_user_flow_passes(perim):
    per, pdir, _ = perim
    c = login(client(per, pdir, "127.0.0.20"), "student1")
    assert c.get("/api/folders").status == 200
    assert c.get("/").status == 200
    assert per.ns.firewall.snapshot()["stats"]["allowed"] >= 3


def test_role_rule_blocks_student_from_management_plane(perim):
    per, pdir, _ = perim
    s = login(client(per, pdir, "127.0.0.21"), "student1")
    r = s.get("/api/users")
    assert r.status == 403 and r.dropped                       # stopped at the firewall
    f = login(client(per, pdir, "127.0.0.22"), "faculty1")
    assert f.get("/api/users").status == 200


def test_unauthenticated_data_plane_denied_and_default_deny(perim):
    per, pdir, _ = perim
    c = client(per, pdir, "127.0.0.23")
    assert c.get("/api/folders").dropped
    assert c.get("/admin").dropped and c.get("/robots.txt").dropped
    assert c.request("TRACE", "/").status == 405
    assert c.request("OPTIONS", "/api/me").status == 405


def test_request_smuggling_and_bad_host_rejected(perim):
    per, pdir, _ = perim
    c = client(per, pdir, "127.0.0.24")
    r = c.get("/api/me", headers={"Host": "evil.example"})
    assert r.status == 421
    r = c.post("/api/login", data=b"0\r\n\r\n", headers={"Transfer-Encoding": "chunked"})
    assert r.status == 400


def test_rate_limit_then_flood_ban(tmp_path):
    fw = Firewall(rate=5, burst=10)
    app, per, pdir = build(tmp_path, firewall=fw)
    try:
        c = client(per, pdir, "127.0.0.25")
        codes = [c.get("/api/me").status for _ in range(60)]
        assert 429 in codes
        assert per.ns.ids.counts["BEH-FLOOD"] >= 1
        assert per.ns.firewall.is_blocked("127.0.0.25")
    finally:
        per.stop()


def test_connection_tracking_caps(tmp_path):
    fw = Firewall(max_conn_per_ip=2)
    assert fw.conn_open("9.9.9.9") and fw.conn_open("9.9.9.9")
    assert not fw.conn_open("9.9.9.9")
    fw.conn_close("9.9.9.9")
    assert fw.conn_open("9.9.9.9")
    assert fw.snapshot()["connections"][0]["state"] == "NEW"


# ------------------------------------------------------------------ IDS / IPS
def test_ips_blocks_traversal_and_bans_source(perim):
    per, pdir, _ = perim
    c = login(client(per, pdir, "127.0.0.30"), "student1")
    r = c.get("/api/files/..%2f..%2fetc%2fpasswd/download")
    assert r.status == 403 and r.dropped
    assert per.ns.firewall.is_blocked("127.0.0.30")
    assert c.get("/api/me").status == 0                       # banned: connection dropped pre-handshake


def test_ips_blocks_sqli_in_login_body(perim):
    per, pdir, _ = perim
    c = client(per, pdir, "127.0.0.31")
    r = c.login("admin' OR 1=1 --", "x")
    assert r.dropped
    assert any(e["sig"] == "SIG-SQLI" for e in per.ns.events)


def test_brute_force_detected_and_banned(perim):
    per, pdir, _ = perim
    c = client(per, pdir, "127.0.0.32")
    c.bootstrap()
    results = [c.login("student1", f"wrong-{i}").status for i in range(12)]
    assert per.ns.firewall.is_blocked("127.0.0.32")
    assert results[-1] in (0, 403, 429)
    assert per.ns.ids.counts["BEH-BRUTE"] >= 1


def test_scanner_detected(perim):
    per, pdir, _ = perim
    c = client(per, pdir, "127.0.0.33")
    for i in range(14):
        c.get(f"/probe{i}")
    assert per.ns.firewall.is_blocked("127.0.0.33")
    assert per.ns.ids.counts["BEH-SCAN"] >= 1


def test_ids_mode_alerts_but_does_not_block(tmp_path):
    app, per, pdir = build(tmp_path, mode="ids")
    try:
        c = login(client(per, pdir, "127.0.0.34"), "student1")
        r = c.get("/api/folders?x=../../etc/passwd")
        assert not r.dropped                                   # passed through
        assert not per.ns.firewall.is_blocked("127.0.0.34")
        assert any(e["sig"] == "SIG-TRAV" and e["action"] == "ALERT" for e in per.ns.events)
    finally:
        per.stop()


def test_alerts_are_written_to_tamper_evident_audit_log(perim):
    per, pdir, app = perim
    client(per, pdir, "127.0.0.35").get("/.env")
    time.sleep(0.2)
    db = connect(app.extensions["sdrive"].db_path)
    rows = db.execute("SELECT action, detail FROM audit WHERE action LIKE 'NET_%'").fetchall()
    db.close()
    assert rows and "SIG-PROBE" in rows[0]["detail"]
    f = login(client(per, pdir, "127.0.0.36"), "faculty1")
    assert f.get("/api/audit/verify").json()["ok"] is True


def test_tls_probe_failures_trigger_alert(perim):
    per, pdir, _ = perim
    for _ in range(4):
        s = socket.create_connection(("127.0.0.1", per.tls_port), source_address=("127.0.0.37", 0))
        s.sendall(b"GET / HTTP/1.1\r\n\r\n")                  # clear text into the TLS port
        s.close()
        time.sleep(0.05)
    time.sleep(0.3)
    assert per.ns.ids.counts["BEH-TLS"] >= 1


def test_browser_without_ca_trust_is_not_banned(perim, tmp_path):
    per, pdir, _ = perim
    other = pki.ensure_pki(tmp_path / "other_ca")
    c = Client("127.0.0.1", per.tls_port, other / "ca.pem", src="127.0.0.38")   # client does not trust our CA
    for _ in range(6):
        assert c.get("/api/me").status == 0
    time.sleep(0.3)
    assert not per.ns.firewall.is_blocked("127.0.0.38")


# ------------------------------------------------------------------ anomaly IDS (unit)
def test_profile_anomaly_s_below_threshold():
    ids = IDS()
    for _ in range(19):
        ids.train("student1", 1)
    ids.train("student1", 2, 1)                                # 20 samples: S(folder2)=5%
    assert [a.sig for a in ids.observe_response("1.1.1.1", "GET", "/api/folders/3/files", 200, "student1")] == ["ANOM-PROFILE"]
    assert ids.observe_response("1.1.1.1", "GET", "/api/folders/1/files", 200, "student1") == []   # S=95%


def test_enumeration_and_bulk_download_anomalies():
    ids = IDS()
    sigs = []
    for i in range(9):
        sigs += [a.sig for a in ids.observe_response("2.2.2.2", "GET", f"/api/files/{i}/download", 404, "student2")]
    assert "ANOM-ENUM" in sigs
    sigs = []
    for i in range(16):
        sigs += [a.sig for a in ids.observe_response("3.3.3.3", "GET", f"/api/files/{i}/download", 200, "ta1")]
    assert "ANOM-BULK" in sigs


@pytest.mark.parametrize("path,query,expect", [
    ("/api/folders", "", []),
    ("/api/files/1/download", "", []),
    ("/api/folders/2/files", "", []),
    ("/static/js/app.js", "", []),
    ("/api/files/%2e%2e/%2e%2e/etc/passwd", "", ["SIG-TRAV"]),
    ("/api/folders", "q=1' UNION SELECT password FROM users--", ["SIG-SQLI"]),
    ("/api/folders", "q=<script>alert(1)</script>", ["SIG-XSS"]),
    ("/.git/config", "", ["SIG-PROBE"]),
    ("/api/folders", "x=;cat /etc/passwd", ["SIG-TRAV", "SIG-CMDI"]),
])
def test_signatures(path, query, expect):
    got = sorted(a.sig for a in IDS().inspect_request("1.1.1.1", "GET", path, query))
    assert got == sorted(expect)


def test_scanner_user_agent():
    assert [a.sig for a in IDS().inspect_request("1.1.1.1", "GET", "/", "", "sqlmap/1.7")] == ["SIG-UA"]


def test_benign_file_upload_content_not_inspected():
    body = b"notes about UNION SELECT and ../ paths"
    assert IDS().inspect_request("1.1.1.1", "POST", "/api/folders/1/files", "", body=body,
                                 ctype="multipart/form-data; boundary=x") == []


def test_firewall_rule_table_unit():
    fw = Firewall()
    assert fw.inspect("1.1.1.1", "GET", "/api/matrix", "student").allow is False
    assert fw.inspect("1.1.1.1", "GET", "/api/matrix", "faculty").allow is True
    assert fw.inspect("1.1.1.1", "DELETE", "/api/files/3", "ta").allow is True
    assert fw.inspect("1.1.1.1", "DELETE", "/api/files/3", None).allow is False
    assert fw.inspect("1.1.1.1", "PUT", "/api/users", "faculty").allow is False   # method not in rule
    fw.block("8.8.8.8", 60, "test")
    assert fw.inspect("8.8.8.8", "GET", "/", None).reason.startswith("source address")
    assert fw.unblock("8.8.8.8")


# ------------------------------------------------------------------ management API
def test_net_api_unblock_and_mode(perim):
    per, pdir, app = perim
    per.ns.firewall.block("10.9.9.9", 60, "test")
    f = login(client(per, pdir, "127.0.0.60"), "faculty1")
    st = f.get("/api/net/status").json()
    assert st["enabled"] and st["tls"]["min_version"] == "TLS 1.2"
    assert any(b["ip"] == "10.9.9.9" for b in st["firewall"]["blocklist"])
    assert f.post("/api/net/unblock", json={"ip": "10.9.9.9"}).json()["unblocked"] is True
    assert f.request("PUT", "/api/net/mode", json={"mode": "ids"}).json()["mode"] == "ids"
    assert f.request("PUT", "/api/net/mode", json={"mode": "bogus"}).status == 400
    s = login(client(per, pdir, "127.0.0.61"), "student1")
    assert s.get("/api/net/status").dropped                      # firewall role rule


def test_net_api_without_perimeter_reports_disabled(app):
    from conftest import login_as
    r = login_as(app, "faculty1").get("/api/net/status")
    assert r.get_json() == {"enabled": False}
    assert login_as(app, "student1").get("/api/net/status").status_code == 403   # ACM role check too
