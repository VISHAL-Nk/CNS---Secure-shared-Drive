"""Faculty-only administration: matrix edits, user management, audit review."""
import sqlite3

from . import acm, audit, auth
from .db import tx
from .errors import Conflict, NotFound, ValidationError

ROLES = ("student", "ta", "faculty")


def create_user_record(ctx, db, username, display_name, role, password):
    """Insert a user and stamp their matrix row from the role templates."""
    username = auth.validate_username(username)
    if role not in ROLES:
        raise ValidationError("Role must be student, ta or faculty")
    auth.validate_password(password)
    display_name = (display_name or "").strip()[:60] or username
    pw_hash = auth.hash_password(password, ctx.cfg["PW_SCRYPT_N"])
    with tx(db):
        try:
            cur = db.execute(
                "INSERT INTO users(username, display_name, role, pw_hash, created_at) VALUES(?,?,?,?,?)",
                (username, display_name, role, pw_hash, audit._now()))
        except sqlite3.IntegrityError:
            raise Conflict("That username is already taken")
        uid = cur.lastrowid
        acm.stamp_user(db, uid, role)
    return uid


def create_user(ctx, db, admin, username, display_name, role, password):
    acm.require_role(ctx, db, admin, "faculty", "CREATE_USER")
    uid = create_user_record(ctx, db, username, display_name, role, password)
    audit.append(ctx, db, user=admin, action="CREATE_USER", perm="admin", decision="ALLOW",
                 detail=f"created '{username}' with role {role}")
    return {"id": uid, "username": username, "role": role}


def list_users(ctx, db, admin):
    acm.require_role(ctx, db, admin, "faculty", "LIST_USERS")
    return [dict(r) for r in db.execute(
        "SELECT id, username, display_name, role, created_at FROM users ORDER BY id")]


def matrix_view(ctx, db, admin):
    acm.require_role(ctx, db, admin, "faculty", "VIEW_MATRIX")
    return acm.matrix(db)


def set_cell(ctx, db, admin, user_id, object_id, perms):
    acm.require_role(ctx, db, admin, "faculty", "SET_ACM")
    perms = acm.normalize(perms)
    target = db.execute("SELECT id, username FROM users WHERE id=?", (user_id,)).fetchone()
    obj = db.execute("SELECT id, name FROM objects WHERE id=?", (object_id,)).fetchone()
    if not target or not obj:
        raise NotFound("User or object not found")
    before = acm.get(db, target["id"], obj["id"])
    with tx(db):
        acm.set_cell(db, target["id"], obj["id"], perms, "admin")
    gained, lost = set(perms) - set(before), set(before) - set(perms)
    action = ("ACM_GRANT" if gained and not lost else "ACM_REVOKE" if lost and not gained
              else "ACM_UPDATE" if gained or lost else "ACM_NOCHANGE")
    audit.append(ctx, db, user=admin, action=action, obj=obj, perm="admin", decision="ALLOW",
                 detail=f"{target['username']}: {before or '-'} -> {perms or '-'}")
    return {"user_id": target["id"], "object_id": obj["id"], "perms": perms}


def audit_entries(ctx, db, admin, limit=200, decision=None):
    acm.require_role(ctx, db, admin, "faculty", "VIEW_AUDIT")
    if decision not in (None, "ALLOW", "DENY", "INFO"):
        raise ValidationError("decision must be ALLOW, DENY or INFO")
    return audit.list_entries(db, limit, decision)


def audit_verify(ctx, db, admin):
    acm.require_role(ctx, db, admin, "faculty", "VERIFY_AUDIT")
    result = audit.verify(ctx, db)
    audit.append(ctx, db, user=admin, action="VERIFY_AUDIT", perm="admin", decision="INFO",
                 detail="chain intact" if result["ok"] else f"TAMPERING: {result['reason']}")
    return result
