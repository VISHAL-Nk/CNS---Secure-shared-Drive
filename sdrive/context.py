"""Per-application shared state (keys, paths, config)."""
import os
from pathlib import Path

from . import auth
from .crypto import KeyRing, load_salt


class Context:
    def __init__(self, cfg):
        self.cfg = cfg
        self.instance = Path(cfg["INSTANCE_DIR"])
        self.instance.mkdir(parents=True, exist_ok=True)
        self.storage_dir = self.instance / "storage"
        self.storage_dir.mkdir(exist_ok=True)
        try:
            os.chmod(self.storage_dir, 0o700)
        except OSError:
            pass
        self.db_path = self.instance / "sdrive.db"
        self.anchor_path = self.instance / "audit_head.json"
        salt = load_salt(self.instance / "master.salt")
        self.keys = KeyRing(cfg["MASTER_PASSPHRASE"], salt, cfg["KEY_SCRYPT_N"])
        # Used to equalise timing when the username does not exist.
        self.dummy_hash = auth.hash_password("dummy-Password-1", cfg["PW_SCRYPT_N"])
