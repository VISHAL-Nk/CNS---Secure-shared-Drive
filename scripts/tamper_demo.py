"""Simulate an attacker with direct access to the server's files (for the viva demo).

    python scripts/tamper_demo.py log        # flip a DENY entry to ALLOW in the audit table
    python scripts/tamper_demo.py blob 5     # corrupt one byte of file #5 (Syllabus.txt) ciphertext
    python scripts/tamper_demo.py restore    # undo whatever the two commands above changed

Then, as faculty1:  Audit Log -> "Verify chain"   or   open / verify the corrupted file.
"""
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sdrive.config import default_config   # noqa: E402

inst = Path(default_config()["INSTANCE_DIR"])
db_path, backup = inst / "sdrive.db", inst / "tamper_backup.json"


def load_backup():
    return json.loads(backup.read_text()) if backup.exists() else {}


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    db = sqlite3.connect(db_path)
    state = load_backup()
    if cmd == "log":
        row = db.execute("SELECT id FROM audit WHERE decision='DENY' ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            sys.exit("No DENY entry exists yet - trigger a denied request first.")
        state["audit_id"] = row[0]
        db.execute("UPDATE audit SET decision='ALLOW' WHERE id=?", (row[0],))
        db.commit()
        print(f"Audit entry #{row[0]} rewritten DENY -> ALLOW. Now run 'Verify chain'.")
    elif cmd == "blob" and len(sys.argv) > 2:
        row = db.execute("SELECT blob_id FROM objects WHERE id=? AND type='file'", (int(sys.argv[2]),)).fetchone()
        if not row:
            sys.exit("No such file id.")
        path = inst / "storage" / f"{row[0]}.bin"
        data = bytearray(path.read_bytes())
        state["blob"] = {"path": str(path), "offset": 30, "orig": data[30]}
        data[30] ^= 0x01
        path.write_bytes(bytes(data))
        print(f"Flipped one bit in {path.name}. Download / Verify now fails the GCM tag.")
    elif cmd == "restore":
        if "audit_id" in state:
            db.execute("UPDATE audit SET decision='DENY' WHERE id=?", (state.pop("audit_id"),))
            db.commit()
            print("Audit entry restored.")
        if "blob" in state:
            b = state.pop("blob")
            data = bytearray(Path(b["path"]).read_bytes())
            data[b["offset"]] = b["orig"]
            Path(b["path"]).write_bytes(bytes(data))
            print("Ciphertext restored.")
    else:
        sys.exit(__doc__)
    backup.write_text(json.dumps(state))
    db.close()


main()
