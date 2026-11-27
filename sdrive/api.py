"""JSON API. Routes only parse input; all decisions happen in files.py / admin.py via acm.enforce."""
import hmac
import io
import secrets
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request, send_file, session

from . import admin, audit, auth, files
from .db import connect
from .errors import AuthError, ValidationError
from .seed import DEMO_USERS

bp = Blueprint("api", __name__, url_prefix="/api")


def ctx():
    return current_app.extensions["sdrive"]


def get_db():
    if "db" not in g:
        g.db = connect(ctx().db_path)
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    row = get_db().execute("SELECT id, username, display_name, role FROM users WHERE id=?", (uid,)).fetchone()
    return dict(row) if row else None


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = _current_user()
        if not user:
            raise AuthError("Authentication required")
        g.user = user
        return fn(*args, **kwargs)
    return wrapper


@bp.before_request
def _session_and_csrf():
    session.permanent = True                 # idle timeout refreshes on every request
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        token = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(token, session["csrf"]):
            return jsonify(error="CSRF token missing or invalid"), 403
    return None


# ------------------------------------------------------------ session
@bp.get("/config")
def config():
    cfg = ctx().cfg
    out = {"demo": bool(cfg["DEMO_MODE"])}
    if cfg["DEMO_MODE"]:
        out["accounts"] = [{"username": u["username"], "role": u["role"], "password": u["password"]}
                           for u in DEMO_USERS]
    return jsonify(out)


@bp.get("/me")
def me():
    return jsonify(user=_current_user(), csrf=session["csrf"])


@bp.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    user = auth.login(ctx(), get_db(), str(body.get("username", "")), str(body.get("password", "")))
    session.clear()                          # fresh session id/state on privilege change
    session["uid"] = user["id"]
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    safe = {k: user[k] for k in ("id", "username", "display_name", "role")}
    return jsonify(user=safe, csrf=session["csrf"])


@bp.post("/logout")
def logout():
    user = _current_user()
    if user:
        audit.append(ctx(), get_db(), user=user, action="LOGOUT", perm="auth", decision="INFO")
    session.clear()
    return jsonify(ok=True)


# ------------------------------------------------------------ drive
@bp.get("/folders")
@login_required
def folders_list():
    return jsonify(folders=files.list_folders(ctx(), get_db(), g.user))


@bp.post("/folders")
@login_required
def folders_create():
    b = request.get_json(silent=True) or {}
    folder = files.create_folder(ctx(), get_db(), g.user, b.get("name"), b.get("folder_tpl"), b.get("file_tpl"))
    return jsonify(folder=folder), 201


@bp.get("/folders/<int:folder_id>/files")
@login_required
def folder_files(folder_id):
    return jsonify(files.list_files(ctx(), get_db(), g.user, folder_id))


def _uploaded_bytes():
    f = request.files.get("file")
    if f is None:
        raise ValidationError("No file was uploaded")
    return f.filename or "unnamed", f.read()


@bp.post("/folders/<int:folder_id>/files")
@login_required
def file_upload(folder_id):
    filename, data = _uploaded_bytes()
    return jsonify(file=files.upload(ctx(), get_db(), g.user, folder_id, filename, data)), 201


@bp.get("/files/<int:file_id>/download")
@login_required
def file_download(file_id):
    name, data = files.read_file(ctx(), get_db(), g.user, file_id)
    return send_file(io.BytesIO(data), mimetype="application/octet-stream",
                     as_attachment=True, download_name=name)


@bp.get("/files/<int:file_id>/preview")
@login_required
def file_preview(file_id):
    return jsonify(files.preview(ctx(), get_db(), g.user, file_id))


@bp.put("/files/<int:file_id>/content")
@login_required
def file_replace(file_id):
    _name, data = _uploaded_bytes()
    return jsonify(file=files.replace(ctx(), get_db(), g.user, file_id, data))


@bp.post("/files/<int:file_id>/verify")
@login_required
def file_verify(file_id):
    return jsonify(files.verify(ctx(), get_db(), g.user, file_id))


@bp.delete("/files/<int:file_id>")
@login_required
def file_delete(file_id):
    return jsonify(files.delete(ctx(), get_db(), g.user, file_id))


# ------------------------------------------------------------ administration (faculty)
@bp.get("/matrix")
@login_required
def matrix_get():
    return jsonify(admin.matrix_view(ctx(), get_db(), g.user))


@bp.put("/matrix")
@login_required
def matrix_set():
    b = request.get_json(silent=True) or {}
    try:
        uid, oid = int(b.get("user_id")), int(b.get("object_id"))
    except (TypeError, ValueError):
        raise ValidationError("user_id and object_id must be integers")
    return jsonify(admin.set_cell(ctx(), get_db(), g.user, uid, oid, b.get("perms", "")))


@bp.get("/users")
@login_required
def users_list():
    return jsonify(users=admin.list_users(ctx(), get_db(), g.user))


@bp.post("/users")
@login_required
def users_create():
    b = request.get_json(silent=True) or {}
    out = admin.create_user(ctx(), get_db(), g.user, b.get("username"), b.get("display_name"),
                            b.get("role"), b.get("password"))
    return jsonify(user=out), 201


@bp.get("/audit")
@login_required
def audit_list():
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 500))
    except ValueError:
        raise ValidationError("limit must be an integer")
    entries = admin.audit_entries(ctx(), get_db(), g.user, limit, request.args.get("decision") or None)
    return jsonify(entries=entries)


@bp.get("/audit/verify")
@login_required
def audit_check():
    return jsonify(admin.audit_verify(ctx(), get_db(), g.user))


# ------------------------------------------------------------ network perimeter (faculty)
def _netsec():
    return current_app.extensions.get("netsec")


@bp.get("/net/status")
@login_required
def net_status():
    from . import acm
    acm.require_role(ctx(), get_db(), g.user, "faculty", "NET_VIEW")
    ns = _netsec()
    return jsonify(ns.snapshot() if ns else {"enabled": False})


@bp.post("/net/unblock")
@login_required
def net_unblock():
    from . import acm
    acm.require_role(ctx(), get_db(), g.user, "faculty", "NET_UNBLOCK")
    ns = _netsec()
    ip = str((request.get_json(silent=True) or {}).get("ip", ""))
    if not ns:
        raise ValidationError("Network perimeter is not running")
    ok = ns.firewall.unblock(ip)
    audit.append(ctx(), get_db(), user=g.user, action="NET_UNBLOCK", perm="net", decision="INFO", detail=ip)
    return jsonify(unblocked=ok)


@bp.put("/net/mode")
@login_required
def net_mode():
    from . import acm
    acm.require_role(ctx(), get_db(), g.user, "faculty", "NET_MODE")
    ns = _netsec()
    if not ns:
        raise ValidationError("Network perimeter is not running")
    try:
        ns.set_mode(str((request.get_json(silent=True) or {}).get("mode", "")))
    except ValueError as e:
        raise ValidationError(str(e))
    audit.append(ctx(), get_db(), user=g.user, action="NET_MODE", perm="net", decision="INFO", detail=ns.mode)
    return jsonify(mode=ns.mode)


# ------------------------------------------------------------ gateway-internal (token-protected)
internal_bp = Blueprint("internal", __name__, url_prefix="/_gw")


@internal_bp.get("/whoami")
def whoami():
    user = _current_user()
    return jsonify(username=user["username"], role=user["role"]) if user else jsonify()
