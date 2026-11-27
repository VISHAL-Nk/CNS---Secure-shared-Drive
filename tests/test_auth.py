import pytest

from sdrive import auth
from sdrive.errors import AuthError, Locked, ValidationError


def test_password_hashes_are_salted_and_verifiable():
    a, b = auth.hash_password("Secret123", 2 ** 10), auth.hash_password("Secret123", 2 ** 10)
    assert a != b
    assert auth.verify_password("Secret123", a) and not auth.verify_password("secret123", a)
    assert "Secret123" not in a


def test_malformed_hash_never_verifies():
    for bad in ("", "plain", "scrypt$x$8$1$aa$bb", "md5$1$2$3$4$5"):
        assert not auth.verify_password("Secret123", bad)


@pytest.mark.parametrize("pw", ["short1", "allletters", "12345678", "x" * 200])
def test_weak_passwords_rejected(pw):
    with pytest.raises(ValidationError):
        auth.validate_password(pw)


@pytest.mark.parametrize("name", ["ab", "has space", "semi;colon", "a" * 40, ""])
def test_bad_usernames_rejected(name):
    with pytest.raises(ValidationError):
        auth.validate_username(name)


def test_successful_login(ctx, db):
    assert auth.login(ctx, db, "Student1", "Study@1234")["username"] == "student1"


def test_failures_are_uniform_for_unknown_and_wrong_password(ctx, db):
    with pytest.raises(AuthError) as a:
        auth.login(ctx, db, "student1", "wrong-pass1")
    with pytest.raises(AuthError) as b:
        auth.login(ctx, db, "nobody", "wrong-pass1")
    assert a.value.message == b.value.message


def test_lockout_after_repeated_failures_and_expiry(ctx, db, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(auth, "now", lambda: clock[0])
    for _ in range(4):
        with pytest.raises(AuthError):
            auth.login(ctx, db, "student1", "bad-guess1")
    with pytest.raises(Locked):                              # 5th failure locks
        auth.login(ctx, db, "student1", "bad-guess1")
    with pytest.raises(Locked):                              # correct password is now refused too
        auth.login(ctx, db, "student1", "Study@1234")
    clock[0] += ctx.cfg["LOCKOUT_SECONDS"] + 1
    assert auth.login(ctx, db, "student1", "Study@1234")["username"] == "student1"


def test_unknown_usernames_get_locked_identically(ctx, db):
    for _ in range(4):
        with pytest.raises(AuthError):
            auth.login(ctx, db, "ghost", "bad-guess1")
    with pytest.raises(Locked):
        auth.login(ctx, db, "ghost", "bad-guess1")


def test_success_resets_failure_counter(ctx, db):
    for _ in range(3):
        with pytest.raises(AuthError):
            auth.login(ctx, db, "student2", "bad-guess1")
    auth.login(ctx, db, "student2", "Study@1234")
    for _ in range(4):                                       # would have locked without the reset
        with pytest.raises(AuthError):
            auth.login(ctx, db, "student2", "bad-guess1")
