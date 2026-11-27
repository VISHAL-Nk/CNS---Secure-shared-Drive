"""Send one real login (student1) over clear HTTP or HTTPS, for the sniffing demo (Part G).

    python scripts/login_demo.py http     # needs: python run_secure.py --plain-demo   (port 8080)
    python scripts/login_demo.py https    # port 8443
Watch it with:  sudo tcpdump -i lo -A -s0 'tcp port 8080 or tcp port 8443'   (or Wireshark)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from attacks.client import Client           # noqa: E402
from sdrive.config import default_config    # noqa: E402

mode = sys.argv[1] if len(sys.argv) > 1 else ""
ca = Path(default_config()["INSTANCE_DIR"]) / "pki" / "ca.pem"
if mode == "http":
    c = Client("localhost", 8080, ca, plain=True)
elif mode == "https":
    c = Client("localhost", 8443, ca)
else:
    sys.exit(__doc__)
r = c.login("student1", "Study@1234")
print(f"{mode}: login -> HTTP {r.status}" + ("" if r.status == 200 else f"  {r.error or r.body[:80]}"))
