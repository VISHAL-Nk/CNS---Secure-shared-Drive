"""SQLite access. Autocommit connections; explicit BEGIN IMMEDIATE transactions via tx()."""
import contextlib
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL CHECK(role IN ('student','ta','faculty')),
    pw_hash      TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts(
    username     TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL,
    locked_until REAL NOT NULL
);

-- Protected objects: folders (parent_id NULL) and files (parent_id = folder).
CREATE TABLE IF NOT EXISTS objects(
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL CHECK(type IN ('folder','file')),
    parent_id   INTEGER REFERENCES objects(id) ON DELETE CASCADE,
    owner_id    INTEGER REFERENCES users(id),
    folder_tpl  TEXT,            -- JSON role -> rights stamped on the folder cell
    file_tpl    TEXT,            -- JSON role -> rights stamped on files created inside
    size        INTEGER NOT NULL DEFAULT 0,
    blob_id     TEXT,            -- storage file name (random hex)
    wrapped_key BLOB,            -- AES-GCM wrapped per-file data key
    mac         TEXT,            -- HMAC-SHA256 of plaintext (integrity check)
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_folder_name ON objects(lower(name)) WHERE parent_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_file_name   ON objects(parent_id, lower(name)) WHERE parent_id IS NOT NULL;

-- The Access Control Matrix: one cell per (subject, object). Missing cell = deny.
CREATE TABLE IF NOT EXISTS acm(
    user_id    INTEGER NOT NULL REFERENCES users(id)   ON DELETE CASCADE,
    object_id  INTEGER NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    perms      TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT 'template',   -- template | owner | admin
    updated_at TEXT NOT NULL,
    PRIMARY KEY(user_id, object_id)
);

-- Tamper-evident audit log (keyed hash chain). Denormalised on purpose.
CREATE TABLE IF NOT EXISTS audit(
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    user_id     INTEGER,
    username    TEXT NOT NULL,
    action      TEXT NOT NULL,
    object_id   INTEGER,
    object_name TEXT,
    perm        TEXT,
    decision    TEXT NOT NULL CHECK(decision IN ('ALLOW','DENY','INFO')),
    detail      TEXT,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL
);
"""


def connect(path):
    db = sqlite3.connect(str(path), isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=10000")
    return db


def init_db(db):
    db.executescript(SCHEMA)


@contextlib.contextmanager
def tx(db):
    """Write transaction (takes the write lock immediately)."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
    except BaseException:
        db.execute("ROLLBACK")
        raise
    else:
        db.execute("COMMIT")
