import json
import threading

from sdrive import audit
from sdrive.db import connect


def test_chain_verifies_after_normal_use(ctx, db):
    audit.append(ctx, db, username="x", action="A", decision="INFO")
    result = audit.verify(ctx, db)
    assert result["ok"] and result["checked"] >= 2


def test_editing_an_entry_is_detected(ctx, db):
    audit.append(ctx, db, username="x", action="A", decision="DENY", detail="blocked")
    target = db.execute("SELECT id FROM audit ORDER BY id DESC LIMIT 1").fetchone()["id"]
    db.execute("UPDATE audit SET decision='ALLOW' WHERE id=?", (target,))
    result = audit.verify(ctx, db)
    assert not result["ok"] and result["first_bad_id"] == target


def test_deleting_a_middle_entry_is_detected(ctx, db):
    for i in range(4):
        audit.append(ctx, db, username="x", action="A", decision="INFO", detail=str(i))
    victim = db.execute("SELECT id FROM audit ORDER BY id LIMIT 1 OFFSET 2").fetchone()["id"]
    db.execute("DELETE FROM audit WHERE id=?", (victim,))
    result = audit.verify(ctx, db)
    assert not result["ok"] and result["first_bad_id"] > victim


def test_truncating_newest_entries_is_detected_by_anchor(ctx, db):
    audit.append(ctx, db, username="x", action="A", decision="INFO")
    db.execute("DELETE FROM audit WHERE id=(SELECT MAX(id) FROM audit)")
    result = audit.verify(ctx, db)
    assert not result["ok"] and "truncated" in result["reason"]


def test_forged_anchor_is_detected(ctx, db):
    audit.append(ctx, db, username="x", action="A", decision="INFO")
    db.execute("DELETE FROM audit WHERE id=(SELECT MAX(id) FROM audit)")
    prev = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()["hash"]
    count = db.execute("SELECT COUNT(*) AS c FROM audit").fetchone()["c"]
    ctx.anchor_path.write_text(json.dumps({"count": count, "hash": prev, "sig": "0" * 64}))
    result = audit.verify(ctx, db)
    assert not result["ok"] and "signature" in result["reason"]


def test_rewriting_whole_chain_without_key_fails(ctx, db):
    """An attacker who recomputes plain SHA-256 links still cannot match the keyed chain."""
    import hashlib
    rows = db.execute("SELECT * FROM audit ORDER BY id").fetchall()
    prev = audit.GENESIS
    for r in rows:
        d = dict(r)
        d["prev_hash"] = prev
        fake = hashlib.sha256(prev.encode() + audit._payload(d)).hexdigest()
        db.execute("UPDATE audit SET prev_hash=?, hash=? WHERE id=?", (prev, fake, d["id"]))
        prev = fake
    assert not audit.verify(ctx, db)["ok"]


def test_concurrent_appends_keep_chain_valid(ctx, db):
    def work(n):
        conn = connect(ctx.db_path)
        for j in range(8):
            audit.append(ctx, conn, username=f"t{n}", action="C", decision="INFO", detail=str(j))
        conn.close()

    threads = [threading.Thread(target=work, args=(i,)) for i in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert audit.verify(ctx, db)["ok"]
    assert db.execute("SELECT COUNT(*) AS c FROM audit WHERE action='C'").fetchone()["c"] == 48
