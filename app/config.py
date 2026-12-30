import json
import os
from pathlib import Path

ROOT = Path(os.environ.get("DFIR_ROOT", Path(__file__).resolve().parents[2]))
PLATFORM = ROOT / "platform"
DATA = Path(os.environ.get("DFIR_DATA", PLATFORM / "data"))
CASES = DATA / "cases"
DB_PATH = DATA / "platform.db"
TOOLS_DIR = Path(os.environ.get("DFIR_TOOLS", PLATFORM / "tools"))
KNOWLEDGE_DIR = Path(os.environ.get("DFIR_KNOWLEDGE_DIR", DATA / "knowledge"))
KNOWLEDGE_DB = Path(os.environ.get("DFIR_KNOWLEDGE_DB", KNOWLEDGE_DIR / "knowledge.db"))

AUTH_JSON = Path(
    os.environ.get(
        "DFIR_OPENCODE_AUTH",
        Path.home() / ".local/share/opencode/auth.json",
    )
)
LLM_BASE_URL = os.environ.get(
    "DFIR_LLM_BASE_URL", "https://opencode.ai/inference/go/openai/v1"
).rstrip("/")
LLM_MODEL = os.environ.get("DFIR_LLM_MODEL", "qwen3.8-flash")
LLM_SUMMARY_MODEL = os.environ.get("DFIR_LLM_SUMMARY_MODEL", LLM_MODEL)
LLM_SUMMARY_MAX_ATTEMPTS = max(1, int(os.environ.get("DFIR_LLM_SUMMARY_MAX_ATTEMPTS", "2")))
LLM_USER_AGENT = os.environ.get("DFIR_LLM_USER_AGENT", "dfir-agent/1.0")
LLM_MAX_STEPS = int(os.environ.get("DFIR_LLM_MAX_STEPS", "45"))
LLM_IDLE_TIMEOUT = float(os.environ.get("DFIR_LLM_IDLE_TIMEOUT", "90"))
LLM_MAX_RETRIES = int(os.environ.get("DFIR_LLM_MAX_RETRIES", "3"))
LLM_STREAM = os.environ.get("DFIR_LLM_STREAM", "1").strip().lower() in ("1", "true", "yes", "on")

ANALYSIS_STEPS_BASE = 35
ANALYSIS_STEPS_PER_EVIDENCE = 10
ANALYSIS_STEPS_SUGGESTED_MAX = 100


def suggested_analysis_steps(evidence_count):
    try:
        n = int(evidence_count)
    except Exception:
        n = 1
    n = max(1, n)
    return min(ANALYSIS_STEPS_SUGGESTED_MAX, ANALYSIS_STEPS_BASE + ANALYSIS_STEPS_PER_EVIDENCE * n)

# Feature flags (all can be overridden via environment variables)
DEFAULT_TIMELINE_VIEW = os.environ.get("DFIR_DEFAULT_TIMELINE_VIEW", "ai").lower()
if DEFAULT_TIMELINE_VIEW not in ("ai", "all"):
    DEFAULT_TIMELINE_VIEW = "ai"

PLASO_INGEST = os.environ.get("DFIR_PLASO_INGEST", "1") == "1"
THOR_INGEST = os.environ.get("DFIR_THOR_INGEST", "1") == "1"
_THOR_EDITION = os.environ.get("DFIR_THOR_EDITION", "").strip().lower()
_THOR_FULL_FLAG = os.environ.get("DFIR_THOR_FULL", "0").strip().lower() in ("1", "true", "yes", "on", "full", "thor")
THOR_FULL = _THOR_FULL_FLAG or _THOR_EDITION in ("full", "thor", "pro", "1", "true")
THOR_LABEL = os.environ.get("DFIR_THOR_LABEL", "").strip() or ("THOR" if THOR_FULL else "THOR Lite")
THOR_BINARY = os.environ.get("DFIR_THOR_BINARY", "").strip()
DISSECT_INGEST = os.environ.get("DFIR_DISSECT_INGEST", "1") == "1"
DISSECT_BUNDLE_INGEST = os.environ.get("DFIR_DISSECT_BUNDLE_INGEST", "1") == "1"

# All LLM paths default to LLM_MODEL (qwen3.8-flash). Explicit env vars can still override.
TOOL_SUMMARY_ENABLED = os.environ.get("DFIR_TOOL_SUMMARY_ENABLED", "1") == "1"
TOOL_SUMMARY_MODEL = os.environ.get("DFIR_TOOL_SUMMARY_MODEL", LLM_MODEL)
TOOL_SUMMARY_MAX_TOKENS = int(os.environ.get("DFIR_TOOL_SUMMARY_MAX_TOKENS", "400"))

SESSION_LLM_ENABLED = os.environ.get("DFIR_SESSION_LLM_ENABLED", "1") == "1"
SESSION_LLM_MODEL = os.environ.get("DFIR_SESSION_LLM_MODEL", LLM_MODEL)
SESSION_LLM_MAX_TOKENS = int(os.environ.get("DFIR_SESSION_LLM_MAX_TOKENS", "6000"))
SESSION_GAP_MINUTES = int(os.environ.get("DFIR_SESSION_GAP_MINUTES", "30"))
SESSION_FREEFORM_MODEL = os.environ.get("DFIR_SESSION_FREEFORM_MODEL", LLM_MODEL)
SESSION_FREEFORM_MAX_STEPS = int(os.environ.get("DFIR_SESSION_FREEFORM_MAX_STEPS", "60"))
SESSION_FREEFORM_TIMEOUT = int(os.environ.get("DFIR_SESSION_FREEFORM_TIMEOUT", "1800"))
SESSION_FREEFORM_AUTO = os.environ.get("DFIR_SESSION_FREEFORM_AUTO", "0") == "1"
ACTION_NARRATOR_ENABLED = os.environ.get("DFIR_ACTION_NARRATOR_ENABLED", "1") == "1"
ACTION_NARRATOR_MODEL = os.environ.get("DFIR_ACTION_NARRATOR_MODEL", LLM_MODEL)
ACTION_NARRATOR_MAX_TOKENS = int(os.environ.get("DFIR_ACTION_NARRATOR_MAX_TOKENS", "6000"))
ACTION_NARRATOR_BATCH = int(os.environ.get("DFIR_ACTION_NARRATOR_BATCH", "30"))
ACTION_NARRATOR_TIMEOUT = int(os.environ.get("DFIR_ACTION_NARRATOR_TIMEOUT", "90"))
ACTION_NARRATOR_WORKERS = int(os.environ.get("DFIR_ACTION_NARRATOR_WORKERS", "2"))
CHAT_MODEL = os.environ.get("DFIR_CHAT_MODEL", LLM_MODEL)
CHAT_MAX_STEPS = int(os.environ.get("DFIR_CHAT_MAX_STEPS", "24"))
CHAT_MAX_TOKENS = int(os.environ.get("DFIR_CHAT_MAX_TOKENS", "6000"))
CHAT_TIMEOUT = int(os.environ.get("DFIR_CHAT_TIMEOUT", "300"))
AUTO_ANALYZE = os.environ.get("DFIR_AUTO_ANALYZE", "1") == "1"
ANALYSIS_REVIEWER_ENABLED = os.environ.get("DFIR_ANALYSIS_REVIEWER_ENABLED", "1") == "1"
ANALYSIS_REVIEWER_MODEL = os.environ.get("DFIR_ANALYSIS_REVIEWER_MODEL", LLM_MODEL) or LLM_MODEL
ANALYSIS_REVIEWER_MAX_PASSES = max(2, min(3, int(os.environ.get("DFIR_ANALYSIS_REVIEWER_MAX_PASSES", "3"))))
ANALYSIS_REVIEWER_MAX_GAPS = max(1, min(20, int(os.environ.get("DFIR_ANALYSIS_REVIEWER_MAX_GAPS", "10"))))
ANALYSIS_REVIEWER_TOOL_STEPS = max(1, min(20, int(os.environ.get("DFIR_ANALYSIS_REVIEWER_TOOL_STEPS", "4"))))
ANALYSIS_REVIEWER_REVISION_BASE_STEPS = max(1, int(os.environ.get("DFIR_ANALYSIS_REVIEWER_REVISION_BASE_STEPS", "10")))
ANALYSIS_REVIEWER_REVISION_PER_GAP_STEPS = max(0, int(os.environ.get("DFIR_ANALYSIS_REVIEWER_REVISION_PER_GAP_STEPS", "5")))
ANALYSIS_REVIEWER_REVISION_MULTI_EVIDENCE_BONUS = max(0, int(os.environ.get("DFIR_ANALYSIS_REVIEWER_REVISION_MULTI_EVIDENCE_BONUS", "5")))
ANALYSIS_REVIEWER_REVISION_MAX_STEPS = max(1, int(os.environ.get("DFIR_ANALYSIS_REVIEWER_REVISION_MAX_STEPS", "50")))
KNOWLEDGE_AUTO_UPDATE_ON_NEW_CASE = os.environ.get("DFIR_KNOWLEDGE_AUTO_UPDATE_ON_NEW_CASE", "1") == "1"
KNOWLEDGE_STARTUP_UPDATE = os.environ.get("DFIR_KNOWLEDGE_STARTUP_UPDATE", "1") == "1"
KNOWLEDGE_REFRESH_MAX_AGE_HOURS = int(os.environ.get("DFIR_KNOWLEDGE_REFRESH_MAX_AGE_HOURS", "24"))
KNOWLEDGE_UPDATE_TIMEOUT = int(os.environ.get("DFIR_KNOWLEDGE_UPDATE_TIMEOUT", "1800"))
IGNORE_EPOCH_DATES = os.environ.get("DFIR_IGNORE_EPOCH", "1") == "1"
EPOCH_CUTOFF = os.environ.get("DFIR_EPOCH_CUTOFF", "1970-01-02 00:00:00")

# Timezone used for evidence timestamps that carry no offset (local wall-clock).
# This deployment's KAPE host / ZIP evidence is Europe/Berlin (CET/CEST); set
# DFIR_EVIDENCE_TIMEZONE="" to refuse guessing ZIP DOS mtimes.
EVIDENCE_TIMEZONE = os.environ.get("DFIR_EVIDENCE_TIMEZONE", "Europe/Berlin").strip()

# New action-first timeline/sessions UI is being piloted on these cases.
ACTION_TIMELINE_CASES = {
    x.strip() for x in os.environ.get("DFIR_ACTION_TIMELINE_CASES", "000002").split(",") if x.strip()
}


def action_timeline_enabled(case_id):
    return str(case_id) in ACTION_TIMELINE_CASES

JOB_WORKERS = int(os.environ.get("DFIR_JOB_WORKERS", "3"))
JOB_HEARTBEAT_SECONDS = float(os.environ.get("DFIR_JOB_HEARTBEAT_SECONDS", "10"))
JOB_LEASE_SECONDS = int(os.environ.get("DFIR_JOB_LEASE_SECONDS", "90"))
TOOL_INLINE = os.environ.get("DFIR_TOOL_INLINE", "0") == "1"
TOOL_LIGHT_WORKERS = max(1, int(os.environ.get("DFIR_TOOL_LIGHT_WORKERS", "2")))
TOOL_NORMAL_WORKERS = max(1, int(os.environ.get("DFIR_TOOL_NORMAL_WORKERS", "1")))
TOOL_IO_HEAVY_WORKERS = max(1, int(os.environ.get("DFIR_TOOL_IO_HEAVY_WORKERS", "1")))
LIGHT_TOOL_CONCURRENCY = int(os.environ.get("DFIR_LIGHT_TOOL_CONCURRENCY", "4"))
TOOL_WORKER_HEARTBEAT_SECONDS = max(1, int(os.environ.get("DFIR_TOOL_WORKER_HEARTBEAT_SECONDS", "5")))
TOOL_WORKER_STALE_SECONDS = max(5, int(os.environ.get("DFIR_TOOL_WORKER_STALE_SECONDS", "20")))
MAX_LLM_CONCURRENCY = max(1, int(os.environ.get("DFIR_MAX_LLM_CONCURRENCY", "3")))
LLM_CONCURRENCY_WAIT = float(os.environ.get("DFIR_LLM_CONCURRENCY_WAIT", "1800"))
SCAN_ROOT_LLM_ENABLED = os.environ.get("DFIR_SCAN_ROOT_LLM", "1") == "1"
TOOL_SUMMARY_LLM_WAIT = float(os.environ.get("DFIR_TOOL_SUMMARY_LLM_WAIT", "5"))
DEFAULT_MEMORY = os.environ.get("DFIR_DEFAULT_MEMORY", "2g")
DEFAULT_CPUS = float(os.environ.get("DFIR_DEFAULT_CPUS", "2"))
DEFAULT_TIMEOUT = int(os.environ.get("DFIR_DEFAULT_TIMEOUT", "600"))

PORT = int(os.environ.get("DFIR_PORT", "8899"))


def evidence_timezone(default="UTC"):
    from zoneinfo import ZoneInfo
    name = EVIDENCE_TIMEZONE or default
    try:
        return ZoneInfo(name)
    except Exception:
        return ZoneInfo("UTC")


def ensure_dirs():
    DATA.mkdir(parents=True, exist_ok=True)
    CASES.mkdir(parents=True, exist_ok=True)
    KNOWLEDGE_DIR.mkdir(parents=True, exist_ok=True)


def llm_key():
    env = os.environ.get("DFIR_LLM_API_KEY")
    if env:
        return env
    with open(AUTH_JSON, "r", encoding="utf-8") as fh:
        auth = json.load(fh)
    entry = auth.get("opencode-go") or auth.get("opencode") or {}
    key = entry.get("key") if isinstance(entry, dict) else None
    if not key:
        raise RuntimeError(f"No opencode key found in {AUTH_JSON}")
    return key
