"""End-to-end tests through the HTTP API: enforcement, logging, CSRF, tamper detection."""
import io
import re

import pytest

from conftest import Api, login_as, obj, upload
from sdrive import audit
from sdrive.files import blob_path

PUBLIC = {"api.config", "api.me", "api.login", "api.logout"}


def audit_rows(db, **where):
    q, args = "SELECT * FROM audit", []
    if where:
        q += " WHERE " + " AND ".join(f"{k}=?" for k in where)
        args = list(where.values())
    return db.execute(q + " ORDER BY id", args).fetchall()


# ------------------------------------------------------------ authentication / CSRF
def test_login_and_me(app):
    api = Api(app)
    assert api.get("/api/me").get_json()["user"] is None
    assert api.login("student1", "Study@1234").status_code == 200
    assert api.get("/api/me").get_json()["user"]["role"] == "student"


def test_login_requires_csrf_token(app):
    r = app.test_client().post("/api/login", json={"username": "student1", "password": "Study@1234"})
    assert r.status_code == 403


def test_state_changing_requests_require_csrf(app, student1):
    r = student1.c.post("/api/logout")                       # no header
    assert r.status_code == 403
    assert student1.get("/api/me").get_json()["user"] is not None


def test_wrong_password_and_api_lockout(app):
    api = Api(app)
    codes = [api.login("student1", "bad-guess1").status_code for _ in range(5)]
    assert codes == [401, 401, 401, 401, 429]
    assert api.login("student1", "Study@1234").status_code == 429


def test_logout_ends_session(app, student1):
    assert student1.post("/api/logout").status_code == 200
    assert student1.get("/api/folders").status_code == 401


def test_session_cookie_flags(app):
    c = app.test_client()
    c.get("/api/me")
    cookie = c.get_cookie("session")
    assert cookie is not None and cookie.http_only and cookie.same_site == "Lax"


def test_security_headers(app):
    r = app.test_client().get("/")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_every_protected_route_rejects_anonymous_users(app):
    anon = Api(app)
    checked = 0
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/") or rule.endpoint in PUBLIC:
            continue
        path = re.sub(r"<[^>]+>", "1", rule.rule)
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            r = {"GET": anon.get, "POST": anon.post, "PUT": anon.put, "DELETE": anon.delete}[method](path)
            assert r.status_code == 401, f"{method} {rule.rule} -> {r.status_code}"
            checked += 1
    assert checked >= 12


# ------------------------------------------------------------ visibility and enforcement
def test_users_only_see_objects_they_hold_rights_on(student1, ta, faculty):
    names = lambda api: [f["name"] for f in api.get("/api/folders").get_json()["folders"]]
    assert names(student1) == ["Course Notes", "Assignments", "Submissions"]       # no Grades
    assert names(ta) == ["Course Notes", "Assignments", "Submissions", "Grades"]
    assert names(faculty) == names(ta)


def test_submissions_folder_is_a_write_only_dropbox(db, student1, student2, ta):
    sub = obj(db, "Submissions")["id"]
    listing = lambda api: [f["name"] for f in api.get(f"/api/folders/{sub}/files").get_json()["files"]]
    assert listing(student1) == ["student1_assignment1.txt"]
    assert listing(student2) == ["student2_assignment1.txt"]
    assert sorted(listing(ta)) == ["student1_assignment1.txt", "student2_assignment1.txt"]


def test_student_cannot_read_another_students_file(db, student2):
    fid = obj(db, "student1_assignment1.txt")["id"]
    assert student2.get(f"/api/files/{fid}/download").status_code == 404           # hidden, not 403
    deny = audit_rows(db, username="student2", decision="DENY", action="DOWNLOAD")
    assert len(deny) == 1 and deny[0]["object_id"] == fid and deny[0]["perm"] == "r"


def test_student_cannot_list_a_folder_without_rights(db, student1):
    grades = obj(db, "Grades")["id"]
    assert student1.get(f"/api/folders/{grades}/files").status_code == 404
    assert audit_rows(db, username="student1", action="LIST", decision="DENY")


def test_visible_but_unauthorised_operation_is_403_and_logged(db, student1):
    syl = obj(db, "Syllabus.txt")["id"]
    r = student1.put(f"/api/files/{syl}/content", data={"file": (io.BytesIO(b"x"), "a.txt")},
                     content_type="multipart/form-data")
    assert r.status_code == 403 and "'w' permission required" in r.get_json()["error"]
    row = audit_rows(db, username="student1", action="REPLACE", decision="DENY")[0]
    assert row["perm"] == "w" and row["object_name"] == "Syllabus.txt"
    assert student1.delete(f"/api/files/{syl}").status_code == 403
    assert student1.post(f"/api/files/{syl}/verify").status_code == 403           # lacks 'x'


def test_student_can_read_notes_but_not_upload_there(db, student1):
    notes = obj(db, "Course Notes")["id"]
    syl = obj(db, "Syllabus.txt")["id"]
    assert student1.get(f"/api/files/{syl}/download").status_code == 200
    assert upload(student1, notes, "mine.txt").status_code == 403


def test_ta_can_read_submissions_but_cannot_modify_them(db, ta):
    fid = obj(db, "student1_assignment1.txt")["id"]
    assert ta.get(f"/api/files/{fid}/download").status_code == 200
    assert ta.delete(f"/api/files/{fid}").status_code == 403
    sub = obj(db, "Submissions")["id"]
    assert upload(ta, sub, "ta_upload.txt").status_code == 403                     # folder is 'rx'


def test_admin_endpoints_are_faculty_only(db, student1, ta, faculty):
    for api in (student1, ta):
        assert api.get("/api/matrix").status_code == 403
        assert api.put("/api/matrix", json={"user_id": 1, "object_id": 1, "perms": "rwx"}).status_code == 403
        assert api.get("/api/users").status_code == 403
        assert api.get("/api/audit").status_code == 403
        assert api.get("/api/audit/verify").status_code == 403
        assert api.post("/api/folders", json={"name": "Hack"}).status_code == 403
        assert api.post("/api/users", json={"username": "evil1", "password": "Passw0rd1", "role": "faculty"}).status_code == 403
    assert faculty.get("/api/matrix").status_code == 200
    assert audit_rows(db, username="student1", action="SET_ACM", decision="DENY")


def test_grant_and_revoke_take_effect_immediately(db, faculty, student2):
    s1 = obj(db, "student1_assignment1.txt")["id"]
    u2 = db.execute("SELECT id FROM users WHERE username='student2'").fetchone()["id"]
    assert student2.get(f"/api/files/{s1}/download").status_code == 404
    assert faculty.put("/api/matrix", json={"user_id": u2, "object_id": s1, "perms": "r"}).status_code == 200
    assert student2.get(f"/api/files/{s1}/download").status_code == 200
    assert student2.put(f"/api/files/{s1}/content", data={"file": (io.BytesIO(b"x"), "a")},
                        content_type="multipart/form-data").status_code == 403
    assert faculty.put("/api/matrix", json={"user_id": u2, "object_id": s1, "perms": ""}).status_code == 200
    assert student2.get(f"/api/files/{s1}/download").status_code == 404
    actions = [r["action"] for r in audit_rows(db, username="faculty1") if r["action"].startswith("ACM_")]
    assert actions == ["ACM_GRANT", "ACM_REVOKE"]


def test_matrix_edit_validation(db, faculty):
    assert faculty.put("/api/matrix", json={"user_id": 1, "object_id": 1, "perms": "rwz"}).status_code == 400
    assert faculty.put("/api/matrix", json={"user_id": "a", "object_id": 1, "perms": "r"}).status_code == 400
    assert faculty.put("/api/matrix", json={"user_id": 999, "object_id": 1, "perms": "r"}).status_code == 404


def test_faculty_creates_folder_and_new_user_gets_template_rights(db, app, faculty):
    r = faculty.post("/api/folders", json={"name": "Labs", "folder_tpl": {"student": "rx", "ta": "rwx", "faculty": "rwx"},
                                          "file_tpl": {"student": "r", "ta": "rw", "faculty": "rwx"}})
    assert r.status_code == 201
    assert faculty.post("/api/folders", json={"name": "labs"}).status_code == 409   # case-insensitive unique
    assert faculty.post("/api/users", json={"username": "student7", "display_name": "S7",
                                            "password": "Passw0rd1", "role": "student"}).status_code == 201
    s7 = login_as(app, "student1")                      # existing student also sees the new folder
    assert "Labs" in [f["name"] for f in s7.get("/api/folders").get_json()["folders"]]
    api7 = Api(app)
    assert api7.login("student7", "Passw0rd1").status_code == 200
    assert "Labs" in [f["name"] for f in api7.get("/api/folders").get_json()["folders"]]


# ------------------------------------------------------------ files and cryptography
def test_upload_download_roundtrip_and_ciphertext_at_rest(app, ctx, db, student1):
    sub = obj(db, "Submissions")["id"]
    marker = b"TOP-SECRET-MARKER-" + b"z" * 50
    r = upload(student1, sub, "report.txt", marker)
    assert r.status_code == 201
    fid = r.get_json()["file"]["id"]
    assert r.get_json()["file"]["perms"] == "rwx"                                  # owner stamp
    got = student1.get(f"/api/files/{fid}/download")
    assert got.status_code == 200 and got.data == marker
    assert got.mimetype == "application/octet-stream"
    raw = blob_path(ctx, db.execute("SELECT blob_id FROM objects WHERE id=?", (fid,)).fetchone()["blob_id"]).read_bytes()
    assert marker not in raw and b"TOP-SECRET" not in raw


def test_preview_returns_text(db, student1):
    syl = obj(db, "Syllabus.txt")["id"]
    p = student1.get(f"/api/files/{syl}/preview").get_json()
    assert p["previewable"] and "26ECSC403" in p["text"]


def test_replace_reencrypts_with_fresh_blob(app, ctx, db, ta):
    notes = obj(db, "Course Notes")["id"]
    fid = upload(ta, notes, "n.txt", b"v1").get_json()["file"]["id"]
    before = db.execute("SELECT blob_id FROM objects WHERE id=?", (fid,)).fetchone()["blob_id"]
    r = ta.put(f"/api/files/{fid}/content", data={"file": (io.BytesIO(b"version two"), "n.txt")},
               content_type="multipart/form-data")
    assert r.status_code == 200
    after = db.execute("SELECT blob_id FROM objects WHERE id=?", (fid,)).fetchone()["blob_id"]
    assert before != after and not blob_path(ctx, before).exists()
    assert ta.get(f"/api/files/{fid}/download").data == b"version two"


def test_delete_removes_ciphertext_and_matrix_cells(ctx, db, student1):
    sub = obj(db, "Submissions")["id"]
    fid = upload(student1, sub, "gone.txt", b"bye").get_json()["file"]["id"]
    blob = db.execute("SELECT blob_id FROM objects WHERE id=?", (fid,)).fetchone()["blob_id"]
    assert student1.delete(f"/api/files/{fid}").status_code == 200
    assert not blob_path(ctx, blob).exists()
    assert db.execute("SELECT COUNT(*) AS c FROM acm WHERE object_id=?", (fid,)).fetchone()["c"] == 0
    assert student1.get(f"/api/files/{fid}/download").status_code == 404


def test_duplicate_names_are_renamed_without_leaking_existence(db, student2):
    sub = obj(db, "Submissions")["id"]
    r = upload(student2, sub, "student1_assignment1.txt", b"imposter")
    assert r.status_code == 201 and r.get_json()["file"]["name"] == "student1_assignment1 (2).txt"


def test_path_traversal_filename_is_sanitised(app, ctx, db, student1):
    sub = obj(db, "Submissions")["id"]
    r = upload(student1, sub, "../../../etc/passwd", b"x")
    assert r.get_json()["file"]["name"] == "passwd"
    r = upload(student1, sub, "..\\..\\evil.exe", b"x")
    assert r.get_json()["file"]["name"] == "evil.exe"
    stored = {p.name for p in ctx.storage_dir.iterdir()}
    assert all(re.fullmatch(r"[0-9a-f]{32}\.bin", n) for n in stored)


def test_upload_size_limit_and_empty_files(db, student1):
    sub = obj(db, "Submissions")["id"]
    assert upload(student1, sub, "big.bin", b"0" * (5 * 1024 * 1024 + 10)).status_code == 413
    assert upload(student1, sub, "empty.txt", b"").status_code == 400
    assert student1.post(f"/api/folders/{sub}/files", data={}, content_type="multipart/form-data").status_code == 400


def test_tampered_ciphertext_is_detected_on_read_and_verify(ctx, db, faculty):
    syl = obj(db, "Syllabus.txt")
    path = blob_path(ctx, syl["blob_id"])
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0x01
    path.write_bytes(bytes(data))
    r = faculty.get(f"/api/files/{syl['id']}/download")
    assert r.status_code == 500 and "integrity" in r.get_json()["error"].lower()
    v = faculty.post(f"/api/files/{syl['id']}/verify").get_json()
    assert v["ok"] is False
    assert audit_rows(db, action="INTEGRITY_FAIL")


def test_verify_ok_for_untouched_file(db, faculty):
    v = faculty.post(f"/api/files/{obj(db, 'Syllabus.txt')['id']}/verify").get_json()
    assert v["ok"] is True and "GCM" in v["algorithm"]


def test_tampered_metadata_digest_is_detected(db, faculty):
    syl = obj(db, "Syllabus.txt")
    db.execute("UPDATE objects SET mac=? WHERE id=?", ("0" * 64, syl["id"]))
    assert faculty.post(f"/api/files/{syl['id']}/verify").get_json()["ok"] is False


# ------------------------------------------------------------ audit trail through the API
def test_audit_api_filters_and_verifies(db, student1, faculty):
    student1.get(f"/api/files/{obj(db, 'Grades')['id']}/download")                 # denied
    deny = faculty.get("/api/audit?decision=DENY").get_json()["entries"]
    assert deny and all(e["decision"] == "DENY" for e in deny)
    assert faculty.get("/api/audit?decision=BOGUS").status_code == 400
    assert faculty.get("/api/audit/verify").get_json()["ok"] is True


def test_api_reports_tampering_with_the_log(ctx, db, student1, faculty):
    student1.get(f"/api/files/{obj(db, 'Grades')['id']}/download")
    target = db.execute("SELECT id FROM audit WHERE decision='DENY' ORDER BY id DESC LIMIT 1").fetchone()["id"]
    db.execute("UPDATE audit SET decision='ALLOW' WHERE id=?", (target,))
    result = faculty.get("/api/audit/verify").get_json()
    assert result["ok"] is False and result["first_bad_id"] == target


def test_every_attempt_is_logged_including_unknown_ids(db, student1):
    before = len(audit_rows(db))
    student1.get("/api/files/99999/download")
    student1.get("/api/folders/99999/files")
    after = audit_rows(db)
    assert len(after) == before + 2 and all(r["decision"] == "DENY" for r in after[-2:])
