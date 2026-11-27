"""Cryptographic primitives (PyCryptodome).

Envelope encryption:
    master passphrase --scrypt--> enc_key | mac_key | log_key
    per file:  random 256-bit data key (DEK)
               file bytes  --AES-256-GCM(DEK, aad=blob_id)--> nonce|tag|ciphertext  (on disk)
               DEK         --AES-256-GCM(enc_key, aad=blob_id)--> wrapped key       (in DB)
               HMAC-SHA256(mac_key, blob_id || plaintext)                           (in DB)
"""
import os
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

from .errors import IntegrityError

NONCE_LEN = 12
TAG_LEN = 16


def load_salt(path):
    path = Path(path)
    if path.exists():
        data = path.read_bytes()
        if len(data) == 16:
            return data
    data = os.urandom(16)
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return data


class KeyRing:
    def __init__(self, passphrase, salt, n=2 ** 15):
        material = scrypt(passphrase.encode("utf-8"), salt, 96, N=n, r=8, p=1)
        self.enc_key = material[:32]    # wraps per-file data keys
        self.mac_key = material[32:64]  # file digests
        self.log_key = material[64:96]  # audit hash chain + anchor

    # -- key wrapping -------------------------------------------------
    def wrap_key(self, dek, uid):
        nonce = get_random_bytes(NONCE_LEN)
        c = AES.new(self.enc_key, AES.MODE_GCM, nonce=nonce)
        c.update(uid.encode())
        ct, tag = c.encrypt_and_digest(dek)
        return nonce + tag + ct

    def unwrap_key(self, blob, uid):
        if len(blob) < NONCE_LEN + TAG_LEN + 1:
            raise IntegrityError("Wrapped key is malformed")
        nonce, tag, ct = blob[:NONCE_LEN], blob[NONCE_LEN:NONCE_LEN + TAG_LEN], blob[NONCE_LEN + TAG_LEN:]
        c = AES.new(self.enc_key, AES.MODE_GCM, nonce=nonce)
        c.update(uid.encode())
        try:
            return c.decrypt_and_verify(ct, tag)
        except ValueError:
            raise IntegrityError("File key failed authentication")

    # -- keyed digests -------------------------------------------------
    def mac(self, uid, data):
        h = HMAC.new(self.mac_key, digestmod=SHA256)
        h.update(uid.encode() + b"\0")
        h.update(data)
        return h.hexdigest()

    def chain(self, prev_hash, payload):
        h = HMAC.new(self.log_key, digestmod=SHA256)
        h.update(prev_hash.encode() + b"|")
        h.update(payload)
        return h.hexdigest()


def new_dek():
    return get_random_bytes(32)


def new_uid():
    return os.urandom(16).hex()


def encrypt_blob(dek, uid, plaintext):
    nonce = get_random_bytes(NONCE_LEN)
    c = AES.new(dek, AES.MODE_GCM, nonce=nonce)
    c.update(uid.encode())
    ct, tag = c.encrypt_and_digest(plaintext)
    return nonce + tag + ct


def decrypt_blob(dek, uid, blob):
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise IntegrityError("Ciphertext is truncated")
    nonce, tag, ct = blob[:NONCE_LEN], blob[NONCE_LEN:NONCE_LEN + TAG_LEN], blob[NONCE_LEN + TAG_LEN:]
    c = AES.new(dek, AES.MODE_GCM, nonce=nonce)
    c.update(uid.encode())
    try:
        return c.decrypt_and_verify(ct, tag)
    except ValueError:
        raise IntegrityError("Ciphertext failed authentication (modified or wrong key)")
