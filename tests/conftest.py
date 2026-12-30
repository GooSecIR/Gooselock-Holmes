import os
import shutil
import sys
import tempfile
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="dfir_test_")
os.environ["DFIR_DATA"] = _TMP
os.environ["DFIR_PLASO_INGEST"] = "0"
os.environ["DFIR_THOR_INGEST"] = "0"
os.environ["DFIR_DISSECT_INGEST"] = "0"
os.environ["DFIR_DISSECT_BUNDLE_INGEST"] = "0"
os.environ["DFIR_TOOL_SUMMARY_ENABLED"] = "0"
os.environ["DFIR_TOOL_INLINE"] = "1"
os.environ["DFIR_SESSION_LLM_ENABLED"] = "0"
os.environ["DFIR_ANALYSIS_REVIEWER_ENABLED"] = "0"
os.environ["DFIR_SCAN_ROOT_LLM"] = "0"
os.environ["DFIR_KNOWLEDGE_AUTO_UPDATE_ON_NEW_CASE"] = "0"
os.environ.setdefault("DFIR_LLM_API_KEY", "test-key")

PLATFORM = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLATFORM))

import pytest  # noqa: E402

from app import config, db, runner  # noqa: E402


@pytest.fixture(autouse=True)
def clean_db():
    config.DATA.mkdir(parents=True, exist_ok=True)
    if config.DB_PATH.exists():
        config.DB_PATH.unlink()
    for suffix in ("-wal", "-shm"):
        p = Path(str(config.DB_PATH) + suffix)
        if p.exists():
            p.unlink()
    shutil.rmtree(config.CASES, ignore_errors=True)
    config.CASES.mkdir(parents=True, exist_ok=True)
    db.init_db()
    yield


@pytest.fixture(scope="session")
def tmpdir_path():
    p = Path(tempfile.mkdtemp(prefix="dfir_work_"))
    yield p
    shutil.rmtree(p, ignore_errors=True)
