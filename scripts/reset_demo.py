"""Wipe the instance folder (database, ciphertext, keys) and re-seed the demo data."""
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sdrive import create_app          # noqa: E402
from sdrive.config import default_config   # noqa: E402

inst = Path(default_config()["INSTANCE_DIR"])
if inst.exists():
    shutil.rmtree(inst)
create_app({"DEMO_MODE": True, "SEED_DEMO": True})
print(f"Demo instance recreated at {inst}")
