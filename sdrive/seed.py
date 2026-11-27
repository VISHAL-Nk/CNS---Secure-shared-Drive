"""Demo data: 6 users, 4 folders with role templates, 6 encrypted files.

Rights stamped from the templates below (r/w/x):

                    folder (student/ta/faculty)    new files (student/ta/faculty)
    Course Notes    rx  / rwx / rwx                r   / rw / rwx
    Assignments     rx  / rwx / rwx                r   / r  / rwx
    Submissions     wx  / rx  / rwx                -   / r  / rwx     (write-only dropbox)
    Grades          -   / rwx / rwx                -   / rw / rwx

The uploader of a file additionally receives rwx on that file (source = owner).
"""
from . import admin, audit, files
from .db import connect

DEMO_USERS = [
    {"username": "faculty1", "display_name": "Dr. Faculty One", "role": "faculty", "password": "Faculty@123"},
    {"username": "ta1", "display_name": "TA One", "role": "ta", "password": "Teach@1234"},
    {"username": "ta2", "display_name": "TA Two", "role": "ta", "password": "Teach@1234"},
    {"username": "student1", "display_name": "Student One", "role": "student", "password": "Study@1234"},
    {"username": "student2", "display_name": "Student Two", "role": "student", "password": "Study@1234"},
    {"username": "student3", "display_name": "Student Three", "role": "student", "password": "Study@1234"},
]

FOLDERS = [
    ("Course Notes", {"student": "rx", "ta": "rwx", "faculty": "rwx"}, {"student": "r", "ta": "rw", "faculty": "rwx"}),
    ("Assignments", {"student": "rx", "ta": "rwx", "faculty": "rwx"}, {"student": "r", "ta": "r", "faculty": "rwx"}),
    ("Submissions", {"student": "wx", "ta": "rx", "faculty": "rwx"}, {"student": "", "ta": "r", "faculty": "rwx"}),
    ("Grades", {"student": "", "ta": "rwx", "faculty": "rwx"}, {"student": "", "ta": "rw", "faculty": "rwx"}),
]

FILES = [
    ("Course Notes", "Syllabus.txt", "faculty1",
     b"Cryptography and Network Security - 26ECSC403\nUnit 1: Classical and modern ciphers, key management\n"
     b"Unit 2: Access control, cloud security, transport and wireless protocols\n"),
    ("Course Notes", "Lecture1_Notes.md", "ta1",
     b"# Lecture 1\n- OSI security architecture\n- Security services and mechanisms\n"),
    ("Assignments", "Assignment1.txt", "faculty1",
     b"Assignment 1: Design an access control matrix for a hospital records system.\n"
     b"Submit your answer to the Submissions folder.\n"),
    ("Submissions", "student1_assignment1.txt", "student1",
     b"Student One - Assignment 1\nDoctors: rw on records. Nurses: r. Admin: rwx.\n"),
    ("Submissions", "student2_assignment1.txt", "student2",
     b"Student Two - Assignment 1\nMatrix rows are subjects, columns are objects.\n"),
    ("Grades", "marks_sheet.csv", "ta1",
     b"student,assignment1\nstudent1,18\nstudent2,16\nstudent3,\n"),
]


def seed(ctx, db):
    """Create the demo data. Returns False when the database already has users."""
    if db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]:
        return False
    for u in DEMO_USERS:
        admin.create_user_record(ctx, db, u["username"], u["display_name"], u["role"], u["password"])
    owner = db.execute("SELECT id, username FROM users WHERE username='faculty1'").fetchone()
    for name, folder_tpl, file_tpl in FOLDERS:
        files._create_folder(ctx, db, owner["id"], name, folder_tpl, file_tpl)
    for folder_name, filename, uploader, content in FILES:
        folder = db.execute("SELECT * FROM objects WHERE type='folder' AND name=?", (folder_name,)).fetchone()
        user = db.execute("SELECT id, username FROM users WHERE username=?", (uploader,)).fetchone()
        files._store_file(ctx, db, folder, dict(user), filename, content)
    audit.append(ctx, db, username="system", action="SEED", decision="INFO",
                 detail="demo users, folders and encrypted files created")
    return True


if __name__ == "__main__":      # python -m sdrive.seed
    from . import create_app
    app = create_app({"SEED_DEMO": False})
    c = app.extensions["sdrive"]
    conn = connect(c.db_path)
    print("seeded" if seed(c, conn) else "database already contains users - nothing to do")
    conn.close()
