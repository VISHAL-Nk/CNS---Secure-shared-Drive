"""Tamper-evident audit log.

Every entry stores prev_hash and hash, where
    hash_i = HMAC-SHA256(log_key, prev_hash || canonical(entry_i))
so editing, deleting or re-ordering any row breaks every later link. A signed
"head anchor" (count + last hash) is kept outside the database to also catch
truncation of the newest rows. Because the chain is keyed, an attacker who only
has database write access cannot recompute it.
"""
import datetime
import hmac
import json
import os
import threading

from .db import tx

GENESIS = "0" * 64
_LOCK = threading.Lock()

FIELDS = ("ts", "user_id", "username", "action", "object_id", "object_name",
          "perm", "decision", "detail", "prev_hash")


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _payload(row):
    return json.dumps({k: row.get(k) for k in FIELDS}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True).encode()


def _anchor_sig(ctx, count, head):
    return ctx.keys.chain("anchor", f"{count}:{head}".encode())


def _write_anchor(ctx, count, head):
    data = json.dumps({"count": count, "hash": head, "sig": _anchor_sig(ctx, count, head)})
    tmp = ctx.anchor_path.with_suffix(".tmp")
    tmp.write_text(data)
    os.replace(tmp, ctx.anchor_path)


def _read_anchor(ctx):
    try:
        return json.loads(ctx.anchor_path.read_text())
    except (OSError, ValueError):
        return None


def append(ctx, db, *, user=None, username=None, action, obj=None, perm=None,
           decision, detail=None):
    """Append one entry. Must not be called inside an open transaction."""
    if db.in_transaction:
        raise RuntimeError("audit.append must not run inside an open transaction")
    name = user["username"] if user else (username or "anonymous")
    row = {
        "ts": _now(),
        "user_id": user["id"] if user else None,
        "username": str(name)[:64],
        "action": action,
        "object_id": obj["id"] if obj is not None else None,
        "object_name": (str(obj["name"])[:120] if obj is not None and obj["name"] else None),
        "perm": perm,
        "decision": decision,
        "detail": (str(detail)[:300] if detail else None),
    }
    with _LOCK:
        with tx(db):
            last = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else GENESIS
            row["prev_hash"] = prev
            head = ctx.keys.chain(prev, _payload(row))
            db.execute(
                "INSERT INTO audit(ts,user_id,username,action,object_id,object_name,perm,"
                "decision,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (row["ts"], row["user_id"], row["username"], row["action"], row["object_id"],
                 row["object_name"], row["perm"], row["decision"], row["detail"], prev, head))
            count = db.execute("SELECT COUNT(*) AS c FROM audit").fetchone()["c"]
        _write_anchor(ctx, count, head)
    return head


def list_entries(db, limit=200, decision=None):
    q = ("SELECT id,ts,user_id,username,action,object_id,object_name,perm,decision,detail,"
         "prev_hash,hash FROM audit")
    args = []
    if decision:
        q += " WHERE decision=?"
        args.append(decision)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in db.execute(q, args)]


def verify(ctx, db):
    """Recompute the whole chain. Returns {ok, checked, first_bad_id, reason}."""
    prev = GENESIS
    checked = 0
    for r in db.execute("SELECT * FROM audit ORDER BY id"):
        d = dict(r)
        if d["prev_hash"] != prev:
            return {"ok": False, "checked": checked, "first_bad_id": d["id"],
                    "reason": "Chain link broken: an entry was removed, re-ordered or edited"}
        expected = ctx.keys.chain(prev, _payload(d))
        if not hmac.compare_digest(expected, d["hash"]):
            return {"ok": False, "checked": checked, "first_bad_id": d["id"],
                    "reason": "Hash mismatch: the content of this entry was modified"}
        prev = d["hash"]
        checked += 1

    anchor = _read_anchor(ctx)
    if checked == 0 and anchor is None:
        return {"ok": True, "checked": 0, "first_bad_id": None, "reason": None}
    if anchor is None:
        return {"ok": False, "checked": checked, "first_bad_id": None,
                "reason": "Head anchor is missing"}
    sig_ok = hmac.compare_digest(str(anchor.get("sig", "")),
                                 _anchor_sig(ctx, anchor.get("count"), anchor.get("hash")))
    if not sig_ok:
        return {"ok": False, "checked": checked, "first_bad_id": None,
                "reason": "Head anchor signature is invalid"}
    if anchor.get("count") != checked or anchor.get("hash") != prev:
        return {"ok": False, "checked": checked, "first_bad_id": None,
                "reason": "Log was truncated: newest entries are missing"}
    return {"ok": True, "checked": checked, "first_bad_id": None, "reason": None}
