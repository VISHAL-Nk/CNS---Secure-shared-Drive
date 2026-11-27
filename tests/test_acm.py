"""Table-driven check of every (subject, object) cell produced by the seed templates."""
import pytest

from conftest import obj, uid
from sdrive import acm, admin
from sdrive.errors import ValidationError

STUDENTS = ("student1", "student2", "student3")
TAS = ("ta1", "ta2")

# expected rights, written out independently of the code under test
EXPECTED = {
    "Course Notes": {**{s: "rx" for s in STUDENTS}, **{t: "rwx" for t in TAS}, "faculty1": "rwx"},
    "Assignments": {**{s: "rx" for s in STUDENTS}, **{t: "rwx" for t in TAS}, "faculty1": "rwx"},
    "Submissions": {**{s: "wx" for s in STUDENTS}, **{t: "rx" for t in TAS}, "faculty1": "rwx"},
    "Grades": {**{s: "" for s in STUDENTS}, **{t: "rwx" for t in TAS}, "faculty1": "rwx"},
    "Syllabus.txt": {**{s: "r" for s in STUDENTS}, **{t: "rw" for t in TAS}, "faculty1": "rwx"},
    "Lecture1_Notes.md": {**{s: "r" for s in STUDENTS}, "ta1": "rwx", "ta2": "rw", "faculty1": "rwx"},
    "Assignment1.txt": {**{s: "r" for s in STUDENTS}, **{t: "r" for t in TAS}, "faculty1": "rwx"},
    "student1_assignment1.txt": {"student1": "rwx", "student2": "", "student3": "",
                                 **{t: "r" for t in TAS}, "faculty1": "rwx"},
    "student2_assignment1.txt": {"student1": "", "student2": "rwx", "student3": "",
                                 **{t: "r" for t in TAS}, "faculty1": "rwx"},
    "marks_sheet.csv": {**{s: "" for s in STUDENTS}, "ta1": "rwx", "ta2": "rw", "faculty1": "rwx"},
}
CASES = [(o, u, p) for o, row in EXPECTED.items() for u, p in row.items()]


def test_case_table_covers_all_cells():
    assert len(CASES) == 60          # 10 objects x 6 users


@pytest.mark.parametrize("object_name,username,expected", CASES)
def test_matrix_cell(db, object_name, username, expected):
    assert acm.get(db, uid(db, username), obj(db, object_name)["id"]) == expected


def test_default_deny_for_unknown_cells(db):
    assert acm.get(db, 9999, 9999) == ""
    assert not acm.allowed(db, 9999, 1, "r")


def test_normalize_and_reject_invalid_rights():
    assert acm.normalize("xwr") == "rwx"
    assert acm.normalize("RR") == "r"
    assert acm.normalize(None) == ""
    for bad in ("rwz", "rw x", 5, "delete"):
        with pytest.raises(ValidationError):
            acm.normalize(bad)


def test_new_user_is_stamped_from_templates(ctx, db):
    new_id = admin.create_user_record(ctx, db, "student9", "Student Nine", "student", "Newpass123")
    assert acm.get(db, new_id, obj(db, "Course Notes")["id"]) == "rx"
    assert acm.get(db, new_id, obj(db, "Syllabus.txt")["id"]) == "r"
    assert acm.get(db, new_id, obj(db, "Submissions")["id"]) == "wx"
    assert acm.get(db, new_id, obj(db, "student1_assignment1.txt")["id"]) == ""
    assert acm.get(db, new_id, obj(db, "marks_sheet.csv")["id"]) == ""


def test_no_inheritance_folder_rights_do_not_leak_to_files(db):
    # students hold 'wx' on the Submissions folder but nothing on others' files
    assert acm.get(db, uid(db, "student3"), obj(db, "Submissions")["id"]) == "wx"
    assert acm.get(db, uid(db, "student3"), obj(db, "student1_assignment1.txt")["id"]) == ""


def test_matrix_view_matches_cells(ctx, db):
    fac = db.execute("SELECT id, username, role FROM users WHERE username='faculty1'").fetchone()
    view = admin.matrix_view(ctx, db, dict(fac))
    assert len(view["users"]) == 6 and len(view["objects"]) == 10
    for key, cell in view["cells"].items():
        u, o = map(int, key.split(":"))
        assert cell["p"] == acm.get(db, u, o)
    assert len(view["cells"]) == 60
