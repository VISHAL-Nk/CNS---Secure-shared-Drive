"""Runtime configuration (overridable through environment variables)."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def default_config():
    return {
        "INSTANCE_DIR": Path(os.environ.get("SDRIVE_INSTANCE", BASE_DIR / "instance")),
        "MAX_CONTENT_LENGTH": 5 * 1024 * 1024,        # 5 MB upload cap
        "SESSION_MINUTES": 30,                        # idle session timeout
        "MAX_FAILED_LOGINS": 5,
        "LOCKOUT_SECONDS": 300,
        "DEMO_MODE": os.environ.get("SDRIVE_DEMO", "1") == "1",
        "MASTER_PASSPHRASE": os.environ.get("SDRIVE_MASTER_PASSPHRASE", "demo-only-passphrase-change-me"),
        "COOKIE_SECURE": os.environ.get("SDRIVE_COOKIE_SECURE", "0") == "1",
        "PW_SCRYPT_N": 2 ** 14,                       # password hashing cost
        "KEY_SCRYPT_N": 2 ** 15,                      # master-key derivation cost
    }
