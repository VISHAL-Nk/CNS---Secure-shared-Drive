"""Authentication: salted scrypt password hashes, uniform failures, lockout."""
import base64
import hmac
import re
import time

from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

from . import audit
from .errors import AuthError, Locked, ValidationError

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def now():
    return time.time()          # indirection so tests can move the clock


def _b64(b):
    return base64.b64encode(b).decode()


def hash_password(password, n):
    salt = get_random_bytes(16)
    dk = scrypt(password.encode("utf-8"), salt, 32, N=n, r=8, p=1)
    return f"scrypt${n}$8$1${_b64(salt)}${_b64(dk)}"


def verify_password(password, stored):
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        expected = base64.b64decode(dk)
        got = scrypt(password.encode("utf-8"), base64.b64decode(salt), len(expected),
                     N=int(n), r=int(r), p=int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, expected)


def validate_username(username):
    username = (username or "").strip()
    if not USERNAME_RE.match(username):
        raise ValidationError("Username must be 3-32 characters: letters, digits, '.', '_' or '-'")
    return username


def validate_password(password):
    if not isinstance(password, str) or not (8 <= len(password) <= 128):
        raise ValidationError("Password must be 8-128 characters long")
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        raise ValidationError("Password must contain at least one letter and one digit")
    return password


def login(ctx, db, username, password):
    """Returns the user row (dict) or raises AuthError / Locked.

    Failures are uniform for unknown users and wrong passwords, and the lockout
    counter is keyed by the *typed* username, so it behaves identically for both.
    """
    uname = (username or "").strip().lower()[:64]
    cfg = ctx.cfg
    t = now()
    attempt = db.execute("SELECT failed_count, locked_until FROM login_attempts WHERE username=?",
                         (uname,)).fetchone()
    if attempt and attempt["locked_until"] > t:
        audit.append(ctx, db, username=uname, action="LOGIN", perm="auth", decision="DENY",
                     detail="blocked: account temporarily locked")
        raise Locked("Too many failed attempts. Try again in a few minutes.")

    user = db.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
    stored = user["pw_hash"] if user else ctx.dummy_hash
    ok = verify_password(password or "", stored) and user is not None
    if ok:
        db.execute("DELETE FROM login_attempts WHERE username=?", (uname,))
        user = dict(user)
        audit.append(ctx, db, user=user, action="LOGIN", perm="auth", decision="ALLOW")
        return user

    count = (attempt["failed_count"] if attempt else 0) + 1
    locked_until = 0.0
    detail = f"bad credentials ({count}/{cfg['MAX_FAILED_LOGINS']})"
    if count >= cfg["MAX_FAILED_LOGINS"]:
        locked_until = t + cfg["LOCKOUT_SECONDS"]
        count = 0
        detail = f"locked for {cfg['LOCKOUT_SECONDS']}s after repeated failures"
    db.execute(
        "INSERT INTO login_attempts(username, failed_count, locked_until) VALUES(?,?,?) "
        "ON CONFLICT(username) DO UPDATE SET failed_count=excluded.failed_count, "
        "locked_until=excluded.locked_until", (uname, count, locked_until))
    audit.append(ctx, db, username=uname, action="LOGIN", perm="auth", decision="DENY", detail=detail)
    if locked_until:
        raise Locked("Too many failed attempts. Try again in a few minutes.")
    raise AuthError("Invalid username or password")
