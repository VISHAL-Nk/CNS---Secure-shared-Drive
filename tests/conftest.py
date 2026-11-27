import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sdrive import create_app, seed as seedmod          # noqa: E402
from sdrive.db import connect                            # noqa: E402

FAST = {"PW_SCRYPT_N": 2 ** 10, "KEY_SCRYPT_N": 2 ** 10, "DEMO_MODE": False,
        "SEED_DEMO": False, "MASTER_PASSPHRASE": "test-passphrase"}
PASSWORDS = {u["username"]: u["password"] for u in seedmod.DEMO_USERS}


@pytest.fixture()
def app(tmp_path):
    app = create_app({**FAST, "INSTANCE_DIR": tmp_path / "inst"})
    c = app.extensions["sdrive"]
    db = connect(c.db_path)
    seedmod.seed(c, db)
    db.close()
    return app


@pytest.fixture()
def ctx(app):
    return app.extensions["sdrive"]


@pytest.fixture()
def db(ctx):
    conn = connect(ctx.db_path)
    yield conn
    conn.close()


class Api:
    """Test client that carries the CSRF token like the real UI does."""

    def __init__(self, app):
        self.c = app.test_client()
        self.csrf = self.c.get("/api/me").get_json()["csrf"]

    def _h(self):
        return {"X-CSRF-Token": self.csrf}

    def login(self, username, password):
        r = self.c.post("/api/login", json={"username": username, "password": password}, headers=self._h())
        if r.status_code == 200:
            self.csrf = r.get_json()["csrf"]
        return r

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, **kw):
        return self.c.post(url, headers=self._h(), **kw)

    def put(self, url, **kw):
        return self.c.put(url, headers=self._h(), **kw)

    def delete(self, url, **kw):
        return self.c.delete(url, headers=self._h(), **kw)


def login_as(app, username):
    api = Api(app)
    assert api.login(username, PASSWORDS[username]).status_code == 200
    return api


@pytest.fixture()
def faculty(app):
    return login_as(app, "faculty1")


@pytest.fixture()
def ta(app):
    return login_as(app, "ta1")


@pytest.fixture()
def student1(app):
    return login_as(app, "student1")


@pytest.fixture()
def student2(app):
    return login_as(app, "student2")


def obj(db, name):
    return db.execute("SELECT * FROM objects WHERE name=?", (name,)).fetchone()


def uid(db, username):
    return db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]


def upload(api, folder_id, filename, data=b"hello world"):
    import io
    return api.post(f"/api/folders/{folder_id}/files",
                    data={"file": (io.BytesIO(data), filename)}, content_type="multipart/form-data")
