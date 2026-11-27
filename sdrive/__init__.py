"""Secure Shared Drive with Access Control Matrix - Flask application factory."""
import hmac
import secrets
from datetime import timedelta
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from .config import BASE_DIR, default_config
from .context import Context
from .db import connect, init_db
from .errors import AppError


def _load_secret(instance: Path) -> bytes:
    path = instance / "secret_key"
    if path.exists():
        data = path.read_bytes()
        if len(data) >= 32:
            return data
    data = secrets.token_bytes(32)
    path.write_bytes(data)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return data


def create_app(overrides=None):
    cfg = default_config()
    if overrides:
        cfg.update(overrides)
    ctx = Context(cfg)

    app = Flask(__name__, static_folder=str(BASE_DIR / "static"), static_url_path="/static")
    app.secret_key = _load_secret(ctx.instance)
    app.config.update(
        MAX_CONTENT_LENGTH=cfg["MAX_CONTENT_LENGTH"],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cfg["COOKIE_SECURE"],
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=cfg["SESSION_MINUTES"]),
    )
    app.extensions["sdrive"] = ctx

    db = connect(ctx.db_path)
    init_db(db)
    if cfg.get("SEED_DEMO", cfg["DEMO_MODE"]):
        from . import seed
        seed.seed(ctx, db)
    db.close()

    from .api import bp, close_db, internal_bp
    app.register_blueprint(bp)
    app.register_blueprint(internal_bp)
    app.teardown_appcontext(close_db)

    @app.before_request
    def gateway_only():
        """When a gateway token is set, requests that did not come through the firewall are refused."""
        token = app.config.get("GATEWAY_TOKEN")
        if token and not hmac.compare_digest(request.headers.get("X-Gateway-Token", ""), token):
            return jsonify(error="Direct access refused: use the TLS gateway"), 403
        return None

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/") or request.path == "/":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(AppError)
    def app_error(e):
        return jsonify(error=e.message), e.status

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify(error="File too large (maximum 5 MB)"), 413

    @app.errorhandler(404)
    def not_found(e):
        if request.path.startswith("/api/"):
            return jsonify(error="Not found"), 404
        return e

    @app.errorhandler(405)
    def bad_method(e):
        if request.path.startswith("/api/"):
            return jsonify(error="Method not allowed"), 405
        return e

    @app.errorhandler(Exception)
    def unhandled(e):
        if isinstance(e, HTTPException):
            return e
        app.logger.exception(e)
        return jsonify(error="Internal server error"), 500

    return app
