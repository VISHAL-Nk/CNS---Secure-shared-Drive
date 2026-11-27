import pytest

from sdrive.crypto import KeyRing, decrypt_blob, encrypt_blob, new_dek, new_uid
from sdrive.errors import IntegrityError

SALT = b"s" * 16


@pytest.fixture()
def keys():
    return KeyRing("pass", SALT, n=2 ** 10)


def test_encrypt_decrypt_roundtrip():
    dek, uid, pt = new_dek(), new_uid(), b"attack at dawn" * 100
    assert decrypt_blob(dek, uid, encrypt_blob(dek, uid, pt)) == pt


def test_ciphertext_is_randomised_and_hides_plaintext():
    dek, uid, pt = new_dek(), new_uid(), b"SECRET-MARKER-123"
    a, b = encrypt_blob(dek, uid, pt), encrypt_blob(dek, uid, pt)
    assert a != b and pt not in a


def test_flipped_ciphertext_byte_is_rejected():
    dek, uid = new_dek(), new_uid()
    blob = bytearray(encrypt_blob(dek, uid, b"hello world"))
    blob[-1] ^= 1
    with pytest.raises(IntegrityError):
        decrypt_blob(dek, uid, bytes(blob))


def test_truncated_ciphertext_is_rejected():
    dek, uid = new_dek(), new_uid()
    with pytest.raises(IntegrityError):
        decrypt_blob(dek, uid, encrypt_blob(dek, uid, b"hello")[:10])


def test_blob_bound_to_its_id_cannot_be_swapped():
    dek = new_dek()
    blob = encrypt_blob(dek, "file-a", b"data")
    with pytest.raises(IntegrityError):
        decrypt_blob(dek, "file-b", blob)


def test_wrong_data_key_is_rejected():
    uid = new_uid()
    blob = encrypt_blob(new_dek(), uid, b"data")
    with pytest.raises(IntegrityError):
        decrypt_blob(new_dek(), uid, blob)


def test_key_wrap_roundtrip_and_binding(keys):
    dek, uid = new_dek(), new_uid()
    wrapped = keys.wrap_key(dek, uid)
    assert keys.unwrap_key(wrapped, uid) == dek
    with pytest.raises(IntegrityError):
        keys.unwrap_key(wrapped, "other-uid")


def test_wrapped_key_unusable_with_different_master_passphrase(keys):
    dek, uid = new_dek(), new_uid()
    wrapped = keys.wrap_key(dek, uid)
    with pytest.raises(IntegrityError):
        KeyRing("different", SALT, n=2 ** 10).unwrap_key(wrapped, uid)


def test_subkeys_are_independent(keys):
    assert len({keys.enc_key, keys.mac_key, keys.log_key}) == 3


def test_mac_depends_on_uid_and_data(keys):
    assert keys.mac("a", b"x") == keys.mac("a", b"x")
    assert keys.mac("a", b"x") != keys.mac("b", b"x")
    assert keys.mac("a", b"x") != keys.mac("a", b"y")
