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
LLM_SUMMARY_MODEL = os.environ.get("DFIR_LLM_SUMMARY_MODEL", "qwen3.8-max")
LLM_USER_AGENT = os.environ.get("DFIR_LLM_USER_AGENT", "dfir-agent/1.0")
LLM_MAX_STEPS = int(os.environ.get("DFIR_LLM_MAX_STEPS", "45"))
LLM_IDLE_TIMEOUT = float(os.environ.get("DFIR_LLM_IDLE_TIMEOUT", "90"))
LLM_MAX_RETRIES = int(os.environ.get("DFIR_LLM_MAX_RETRIES", "3"))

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
VOLATILITY_INGEST = os.environ.get("DFIR_VOLATILITY_INGEST", "1") == "1"
VOLATILITY_OFFLINE = os.environ.get("DFIR_VOLATILITY_OFFLINE", "1") == "1"
# Dev-only: tools listed here execute on the host via their Python wrapper
# instead of Docker. Intended for local development when Docker is unavailable.
LOCAL_TOOLS = {x.strip() for x in os.environ.get("DFIR_LOCAL_TOOLS", "").split(",") if x.strip()}
VOLATILITY_SYMBOLS_DIR = Path(
    os.environ.get("DFIR_VOLATILITY_SYMBOLS", DATA / "volatility_symbols")
)
VOLATILITY_MAX_FILESCAN_EVENTS = int(os.environ.get("DFIR_VOLATILITY_MAX_FILESCAN_EVENTS", "2000"))
VOLATILITY_MAX_DLL_EVENTS = int(os.environ.get("DFIR_VOLATILITY_MAX_DLL_EVENTS", "1500"))
VOLATILITY_MAX_FILE_EVENTS = int(os.environ.get("DFIR_VOLATILITY_MAX_FILE_EVENTS", "2000"))

# Free models are NOT used by default (Go rejects deepseek-v4.1-flash-free for API clients).
# Change these two env vars to experiment with other models available to the account.
TOOL_SUMMARY_ENABLED = os.environ.get("DFIR_TOOL_SUMMARY_ENABLED", "1") == "1"
TOOL_SUMMARY_MODEL = os.environ.get("DFIR_TOOL_SUMMARY_MODEL", "deepseek-v4.1-flash")
TOOL_SUMMARY_MAX_TOKENS = int(os.environ.get("DFIR_TOOL_SUMMARY_MAX_TOKENS", "400"))

SESSION_LLM_ENABLED = os.environ.get("DFIR_SESSION_LLM_ENABLED", "1") == "1"
SESSION_LLM_MODEL = os.environ.get("DFIR_SESSION_LLM_MODEL", "deepseek-v4.1-flash")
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
ACTION_NARRATOR_WORKERS = int(os.environ.get("DFIR_ACTION_NARRATOR_WORKERS", "4"))
CHAT_MODEL = os.environ.get("DFIR_CHAT_MODEL", LLM_MODEL)
CHAT_MAX_STEPS = int(os.environ.get("DFIR_CHAT_MAX_STEPS", "24"))
CHAT_MAX_TOKENS = int(os.environ.get("DFIR_CHAT_MAX_TOKENS", "6000"))
CHAT_TIMEOUT = int(os.environ.get("DFIR_CHAT_TIMEOUT", "300"))
AUTO_ANALYZE = os.environ.get("DFIR_AUTO_ANALYZE", "1") == "1"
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

MAX_TOOL_CONCURRENCY = int(os.environ.get("DFIR_MAX_TOOL_CONCURRENCY", "2"))
TOOL_USER = os.environ.get("DFIR_TOOL_USER", "1000:1000")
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
    VOLATILITY_SYMBOLS_DIR.mkdir(parents=True, exist_ok=True)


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
