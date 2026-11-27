"""File/folder operations. Every public function starts at the reference monitor."""
import hmac
import json
import os
import sqlite3

from . import acm, audit
from .crypto import decrypt_blob, encrypt_blob, new_dek, new_uid
from .db import tx
from .errors import Conflict, IntegrityError, NotFound, ValidationError

ROLES = ("student", "ta", "faculty")
PREVIEW_LIMIT = 64 * 1024


# ---------------------------------------------------------------- helpers
def sanitize_filename(name):
    """Strip any path, control characters and dots-only names. Never used as a storage path."""
    name = (name or "").replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*')
    name = name.strip().strip(".")
    return (name or "unnamed")[:120]


def blob_path(ctx, uid):
    return ctx.storage_dir / f"{uid}.bin"


def _atomic_write(path, data):
    tmp = path.with_suffix(".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def parse_template(tpl):
    if tpl is None:
        tpl = {}
    if not isinstance(tpl, dict) or set(tpl) - set(ROLES):
        raise ValidationError("Template must map student / ta / faculty to rights")
    return {role: acm.normalize(tpl.get(role, "")) for role in ROLES}


def _unique_name(db, folder_id, name):
    taken = {r["name"].lower() for r in db.execute("SELECT name FROM objects WHERE parent_id=?", (folder_id,))}
    if name.lower() not in taken:
        return name
    base, ext = os.path.splitext(name)
    i = 2
    while f"{base} ({i}){ext}".lower() in taken:
        i += 1
    return f"{base} ({i}){ext}"


def load_object(ctx, db, user, object_id, expect, op, action, detail=None):
    """Fetch an object and run the reference monitor. Missing objects look like hidden ones."""
    row = db.execute("SELECT * FROM objects WHERE id=?", (object_id,)).fetchone()
    if row is None or row["type"] != expect:
        audit.append(ctx, db, user=user, action=action, obj={"id": object_id, "name": None},
                     perm=op, decision="DENY", detail="no such object")
        raise NotFound("Not found")
    acm.enforce(ctx, db, user, row, op, action, detail)
    return row


def _decrypt_file(ctx, row):
    uid = row["blob_id"]
    try:
        blob = blob_path(ctx, uid).read_bytes()
    except FileNotFoundError:
        raise IntegrityError("Stored ciphertext is missing")
    dek = ctx.keys.unwrap_key(row["wrapped_key"], uid)
    data = decrypt_blob(dek, uid, blob)
    if not hmac.compare_digest(ctx.keys.mac(uid, data), row["mac"]):
        raise IntegrityError("Plaintext digest does not match the recorded value")
    return data


# ---------------------------------------------------------------- folders
def list_folders(ctx, db, user):
    rows = db.execute(
        "SELECT o.id, o.name, o.type, o.size, o.updated_at, a.perms, u.display_name AS owner "
        "FROM objects o JOIN acm a ON a.object_id=o.id AND a.user_id=? "
        "LEFT JOIN users u ON u.id=o.owner_id "
        "WHERE o.type='folder' AND a.perms<>'' ORDER BY o.id", (user["id"],))
    return [dict(r) for r in rows]


def list_files(ctx, db, user, folder_id):
    folder = load_object(ctx, db, user, folder_id, "folder", "x", "LIST")
    rows = db.execute(
        "SELECT o.id, o.name, o.type, o.size, o.updated_at, a.perms, u.display_name AS owner "
        "FROM objects o JOIN acm a ON a.object_id=o.id AND a.user_id=? "
        "LEFT JOIN users u ON u.id=o.owner_id "
        "WHERE o.parent_id=? AND a.perms<>'' ORDER BY lower(o.name)", (user["id"], folder["id"]))
    return {"folder": {"id": folder["id"], "name": folder["name"],
                       "perms": acm.get(db, user["id"], folder["id"])},
            "files": [dict(r) for r in rows]}


def _create_folder(ctx, db, owner_id, name, folder_tpl, file_tpl):
    name = sanitize_filename(name)
    folder_tpl, file_tpl = parse_template(folder_tpl), parse_template(file_tpl)
    ts = audit._now()
    with tx(db):
        try:
            cur = db.execute(
                "INSERT INTO objects(name,type,parent_id,owner_id,folder_tpl,file_tpl,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (name, "folder", None, owner_id, json.dumps(folder_tpl), json.dumps(file_tpl), ts, ts))
        except sqlite3.IntegrityError:
            raise Conflict("A folder with that name already exists")
        fid = cur.lastrowid
        acm.stamp_object(db, fid, folder_tpl, owner_id)
    return fid


def create_folder(ctx, db, user, name, folder_tpl, file_tpl):
    acm.require_role(ctx, db, user, "faculty", "CREATE_FOLDER")
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("Folder name is required")
    fid = _create_folder(ctx, db, user["id"], name, folder_tpl, file_tpl)
    row = db.execute("SELECT id, name FROM objects WHERE id=?", (fid,)).fetchone()
    audit.append(ctx, db, user=user, action="CREATE_FOLDER", obj=row, perm="admin", decision="ALLOW")
    return {"id": fid, "name": row["name"], "perms": acm.get(db, user["id"], fid)}


# ---------------------------------------------------------------- files
def _store_file(ctx, db, folder, owner, filename, data):
    uid, dek = new_uid(), new_dek()
    blob = encrypt_blob(dek, uid, data)
    wrapped = ctx.keys.wrap_key(dek, uid)
    digest = ctx.keys.mac(uid, data)
    path = blob_path(ctx, uid)
    _atomic_write(path, blob)
    ts = audit._now()
    try:
        with tx(db):
            name = _unique_name(db, folder["id"], sanitize_filename(filename))
            cur = db.execute(
                "INSERT INTO objects(name,type,parent_id,owner_id,size,blob_id,wrapped_key,mac,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (name, "file", folder["id"], owner["id"], len(data), uid, wrapped, digest, ts, ts))
            fid = cur.lastrowid
            acm.stamp_object(db, fid, json.loads(folder["file_tpl"] or "{}"), owner["id"])
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return fid, name


def upload(ctx, db, user, folder_id, filename, data):
    folder = load_object(ctx, db, user, folder_id, "folder", "w", "UPLOAD")
    if not data:
        raise ValidationError("Empty files are not accepted")
    fid, name = _store_file(ctx, db, folder, user, filename, data)
    audit.append(ctx, db, user=user, action="UPLOAD_COMMIT", obj={"id": fid, "name": name},
                 perm="w", decision="INFO", detail=f"{len(data)} bytes encrypted (AES-256-GCM)")
    return {"id": fid, "name": name, "size": len(data), "perms": acm.get(db, user["id"], fid)}


def read_file(ctx, db, user, file_id, action="DOWNLOAD"):
    row = load_object(ctx, db, user, file_id, "file", "r", action)
    try:
        data = _decrypt_file(ctx, row)
    except IntegrityError as e:
        audit.append(ctx, db, user=user, action="INTEGRITY_FAIL", obj=row, perm="r",
                     decision="INFO", detail=e.message)
        raise IntegrityError("File failed its integrity check and was not released")
    return row["name"], data


def preview(ctx, db, user, file_id):
    name, data = read_file(ctx, db, user, file_id, action="PREVIEW")
    chunk = data[:PREVIEW_LIMIT]
    try:
        text = chunk.decode("utf-8")
    except UnicodeDecodeError:
        return {"name": name, "previewable": False, "size": len(data)}
    return {"name": name, "previewable": True, "text": text, "truncated": len(data) > PREVIEW_LIMIT}


def replace(ctx, db, user, file_id, data):
    row = load_object(ctx, db, user, file_id, "file", "w", "REPLACE")
    if not data:
        raise ValidationError("Empty files are not accepted")
    uid, dek = new_uid(), new_dek()
    blob = encrypt_blob(dek, uid, data)
    wrapped = ctx.keys.wrap_key(dek, uid)
    digest = ctx.keys.mac(uid, data)
    path, old = blob_path(ctx, uid), blob_path(ctx, row["blob_id"])
    _atomic_write(path, blob)
    try:
        with tx(db):
            db.execute("UPDATE objects SET blob_id=?, wrapped_key=?, mac=?, size=?, updated_at=? WHERE id=?",
                       (uid, wrapped, digest, len(data), audit._now(), row["id"]))
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    old.unlink(missing_ok=True)
    audit.append(ctx, db, user=user, action="REPLACE_COMMIT", obj=row, perm="w", decision="INFO",
                 detail=f"{len(data)} bytes re-encrypted with a fresh data key")
    return {"id": row["id"], "name": row["name"], "size": len(data)}


def verify(ctx, db, user, file_id):
    """'Execute' right on a file: authenticate ciphertext + key + digest without releasing data."""
    row = load_object(ctx, db, user, file_id, "file", "x", "VERIFY")
    try:
        data = _decrypt_file(ctx, row)
        result = {"ok": True, "name": row["name"], "size": len(data), "algorithm": "AES-256-GCM + HMAC-SHA256"}
        audit.append(ctx, db, user=user, action="VERIFY_RESULT", obj=row, perm="x", decision="INFO",
                     detail="integrity OK")
    except IntegrityError as e:
        result = {"ok": False, "name": row["name"], "reason": e.message}
        audit.append(ctx, db, user=user, action="VERIFY_RESULT", obj=row, perm="x", decision="INFO",
                     detail=f"INTEGRITY FAILURE: {e.message}")
    return result


def delete(ctx, db, user, file_id):
    row = load_object(ctx, db, user, file_id, "file", "w", "DELETE")
    with tx(db):
        db.execute("DELETE FROM objects WHERE id=?", (row["id"],))
    blob_path(ctx, row["blob_id"]).unlink(missing_ok=True)
    audit.append(ctx, db, user=user, action="DELETE_COMMIT", obj=row, perm="w", decision="INFO")
    return {"id": row["id"], "deleted": True}
