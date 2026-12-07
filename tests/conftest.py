import os
import tempfile
from pathlib import Path

os.environ.setdefault("IDS_FAST", "1")
os.environ.setdefault("IDS_N_ESTIMATORS", "24")
os.environ.setdefault("IDS_MAX_DEPTH", "8")
os.environ.setdefault("IDS_MAX_ROWS", "1200")
os.environ.setdefault("IDS_ADMIN_PASSWORD", "test-password")
os.environ.setdefault(
    "IDS_DB_PATH", str(Path(tempfile.gettempdir()) / "ids_test_logs.db")
)
