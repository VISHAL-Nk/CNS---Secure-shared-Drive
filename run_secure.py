"""Start the secured deployment:  python run_secure.py   ->  https://localhost:8443

  browser/client --TLS--> gateway :8443 (firewall + IDS/IPS) --loopback--> app 127.0.0.1:5050
  http://localhost:8080 only redirects to HTTPS (add --plain-demo for the Wireshark clear-text demo)

Options: --mtls (require client certificate) | --ids-only (alert, never block) | --demo-seed
First start creates the CA + server certificate in instance/pki/ (trust ca.pem in your browser).
"""
import argparse
import os
import time

from netsec import pki
from netsec.gateway import Perimeter
from sdrive import create_app


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("SDRIVE_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--backend-port", type=int, default=5050)
    ap.add_argument("--mtls", action="store_true", help="require client certificates (mutual TLS)")
    ap.add_argument("--ids-only", action="store_true", help="IDS mode: alert but do not block/ban")
    ap.add_argument("--plain-demo", action="store_true", help="UNSAFE: serve clear-text HTTP on --http-port for sniffing demos")
    ap.add_argument("--ban-seconds", type=int, default=300)
    a = ap.parse_args()

    app = create_app({"COOKIE_SECURE": True})
    pki_dir = pki.ensure_pki()
    per = Perimeter(app, host=a.host, tls_port=a.port, backend_port=a.backend_port, http_port=a.http_port,
                    plain_demo=a.plain_demo, pki_dir=pki_dir, require_client_cert=a.mtls,
                    mode="ids" if a.ids_only else "ips", ban_seconds=a.ban_seconds)
    print(f"TLS gateway   : https://localhost:{per.tls_port}   (mode={per.ns.mode}, mTLS={a.mtls})")
    print(f"HTTP listener : http://localhost:{per.http_port}   ({'CLEAR-TEXT DEMO' if a.plain_demo else 'redirects to HTTPS'})")
    print(f"Root CA       : {pki_dir / 'ca.pem'}  (import into the browser / pass to curl --cacert)")
    print("Ctrl+C to stop")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        per.stop()


if __name__ == "__main__":
    main()
