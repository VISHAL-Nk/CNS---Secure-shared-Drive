"""The Access Control Matrix (subjects x objects -> rights) and its reference monitor.

Rights
    r  read     file: download / preview            folder: (visible in listings)
    w  write    file: replace content / delete      folder: upload into it
    x  execute  file: run integrity verification    folder: open / list it

Model
    * Matrix cell = (user, object) -> subset of "rwx". A missing cell means deny.
    * No inheritance: a folder's rights never leak onto the files inside it.
    * Cells are *stamped* from role templates when an object or user is created
      (and the creator of an object gets rwx), then edited directly by faculty.
    * enforce() is the single reference monitor: every object operation calls it,
      it writes the audit entry, and it raises when the right is missing.
"""
import json

from . import audit
from .errors import AccessDenied, NotFound, ValidationError

ORDER = "rwx"


def _now():
    return audit._now()


def normalize(perms):
    if perms is None:
        return ""
    if not isinstance(perms, str):
        raise ValidationError("Permissions must be a string made of r, w, x")
    chars = set(perms.lower())
    if not chars <= set(ORDER):
        raise ValidationError("Permissions may only contain r, w and x")
    return "".join(p for p in ORDER if p in chars)


def get(db, user_id, object_id):
    row = db.execute("SELECT perms FROM acm WHERE user_id=? AND object_id=?",
                     (user_id, object_id)).fetchone()
    return row["perms"] if row else ""


def allowed(db, user_id, object_id, op):
    return op in get(db, user_id, object_id)


def set_cell(db, user_id, object_id, perms, source):
    db.execute(
        "INSERT INTO acm(user_id,object_id,perms,source,updated_at) VALUES(?,?,?,?,?) "
        "ON CONFLICT(user_id,object_id) DO UPDATE SET perms=excluded.perms, "
        "source=excluded.source, updated_at=excluded.updated_at",
        (user_id, object_id, perms, source, _now()))


def stamp_object(db, object_id, role_perms, owner_id=None):
    """Create a matrix cell for every existing user (call inside a transaction)."""
    for u in db.execute("SELECT id, role FROM users").fetchall():
        perms, source = normalize(role_perms.get(u["role"], "")), "template"
        if owner_id is not None and u["id"] == owner_id:
            perms, source = "rwx", "owner"
        set_cell(db, u["id"], object_id, perms, source)


def stamp_user(db, user_id, role):
    """Create a matrix cell for every existing object (call inside a transaction)."""
    for o in db.execute("SELECT id, type, parent_id, folder_tpl FROM objects").fetchall():
        if o["type"] == "folder":
            tpl = json.loads(o["folder_tpl"] or "{}")
        else:
            parent = db.execute("SELECT file_tpl FROM objects WHERE id=?", (o["parent_id"],)).fetchone()
            tpl = json.loads((parent["file_tpl"] if parent else None) or "{}")
        set_cell(db, user_id, o["id"], normalize(tpl.get(role, "")), "template")


def enforce(ctx, db, user, obj, op, action, detail=None):
    """Reference monitor. Logs the attempt, returns the caller's rights or raises."""
    perms = get(db, user["id"], obj["id"])
    ok = op in perms
    audit.append(ctx, db, user=user, action=action, obj=obj, perm=op,
                 decision="ALLOW" if ok else "DENY",
                 detail=detail if ok else (detail or f"needs '{op}', has '{perms or '-'}'"))
    if not ok:
        if not perms:
            raise NotFound("Not found")          # hide existence from users with no rights at all
        raise AccessDenied(f"Access denied: '{op}' permission required (you have '{perms}')")
    return perms


def require_role(ctx, db, user, role, action):
    """Administrative operations are reserved for a role (matrix editing, users, audit)."""
    if user["role"] != role:
        audit.append(ctx, db, user=user, action=action, perm="admin", decision="DENY",
                     detail=f"role '{user['role']}' lacks administrative privilege")
        raise AccessDenied("Administrative privilege required")


def matrix(db):
    users = [dict(r) for r in db.execute(
        "SELECT id, username, display_name, role FROM users "
        "ORDER BY CASE role WHEN 'faculty' THEN 0 WHEN 'ta' THEN 1 ELSE 2 END, username")]
    folders = [dict(r) for r in db.execute(
        "SELECT id, name, type, parent_id FROM objects WHERE type='folder' ORDER BY id")]
    objects = []
    for f in folders:
        objects.append(f)
        objects.extend(dict(r) for r in db.execute(
            "SELECT id, name, type, parent_id FROM objects WHERE parent_id=? ORDER BY id", (f["id"],)))
    cells = {f"{r['user_id']}:{r['object_id']}": {"p": r["perms"], "s": r["source"]}
             for r in db.execute("SELECT user_id, object_id, perms, source FROM acm")}
    return {"users": users, "objects": objects, "cells": cells}
