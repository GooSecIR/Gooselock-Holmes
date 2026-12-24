import sqlite3
from datetime import datetime, timezone

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'created',
    summary TEXT,
    analysis_max_steps INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dropzones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    name TEXT NOT NULL,
    statement TEXT NOT NULL DEFAULT '',
    ingest_status TEXT NOT NULL DEFAULT 'created',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    dropzone_id INTEGER NOT NULL REFERENCES dropzones(id),
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'unknown',
    sha256 TEXT NOT NULL DEFAULT '',
    size INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'upload',
    parent_id INTEGER,
    evidence_id INTEGER,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_dz ON artifacts(dropzone_id);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    dropzone_id INTEGER NOT NULL REFERENCES dropzones(id),
    evidence_id INTEGER,
    origin TEXT NOT NULL DEFAULT 'manual',
    job_id INTEGER,
    tool TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    inputs_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'running',
    exit_code INTEGER,
    stdout_path TEXT,
    error TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    duration_s REAL,
    action_summary TEXT,
    result_summary TEXT
);

CREATE TABLE IF NOT EXISTS run_outputs (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    artifact_id INTEGER NOT NULL REFERENCES artifacts(id),
    PRIMARY KEY (run_id, artifact_id)
);

CREATE TABLE IF NOT EXISTS context_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    evidence_id INTEGER,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_context_notes_case ON context_notes(case_id);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    run_id INTEGER,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    description TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    events_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    job_id INTEGER,
    role TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    extra_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session_build_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    job_id INTEGER,
    role TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    extra_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    dropzone_id INTEGER,
    type TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'queued',
    created_at TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS chats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    title TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chats_case ON chats(case_id);

CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL REFERENCES chats(id),
    case_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    extra_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_chat ON chat_messages(chat_id);

CREATE TABLE IF NOT EXISTS chat_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    chat_id INTEGER,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    description TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    event_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_findings_case ON chat_findings(case_id);

CREATE TABLE IF NOT EXISTS chat_tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL,
    job_id INTEGER,
    step INTEGER,
    name TEXT NOT NULL DEFAULT '',
    args_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'running',
    summary TEXT NOT NULL DEFAULT '',
    result_preview TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_tool_calls_chat ON chat_tool_calls(chat_id);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect():
    config.ensure_dirs()
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    with connect() as conn:
        conn.executescript(SCHEMA)
        run_cols = {r[1] for r in conn.execute("PRAGMA table_info(runs)").fetchall()}
        for col in ("action_summary", "result_summary"):
            if col not in run_cols:
                conn.execute(f"ALTER TABLE runs ADD COLUMN {col} TEXT")
        if "job_id" not in run_cols:
            conn.execute("ALTER TABLE runs ADD COLUMN job_id INTEGER")
        case_cols = {r[1] for r in conn.execute("PRAGMA table_info(cases)").fetchall()}
        if "analysis_max_steps" not in case_cols:
            conn.execute("ALTER TABLE cases ADD COLUMN analysis_max_steps INTEGER")
        art_cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()}
        if "evidence_id" not in art_cols:
            conn.execute("ALTER TABLE artifacts ADD COLUMN evidence_id INTEGER")
        if "evidence_id" not in run_cols:
            conn.execute("ALTER TABLE runs ADD COLUMN evidence_id INTEGER")
        # Backfill legacy provenance: every uploaded top-level artifact is an
        # evidence root, and descendants inherit their ancestor's root id.
        rows = conn.execute("SELECT id,parent_id,source,evidence_id FROM artifacts").fetchall()
        ev = {r[0]: r[3] for r in rows}
        for r in rows:
            if ev.get(r[0]) is None and r[1] is None and (r[2] or "") == "upload":
                ev[r[0]] = r[0]
        changed = True
        while changed:
            changed = False
            for r in rows:
                aid, pid = r[0], r[1]
                if ev.get(aid) is None and pid in ev and ev[pid] is not None:
                    ev[aid] = ev[pid]
                    changed = True
        for aid, eid in ev.items():
            if eid is not None:
                conn.execute("UPDATE artifacts SET evidence_id=? WHERE id=? AND (evidence_id IS NULL OR evidence_id!=?)", (eid, aid, eid))
        # Backfill runs when all explicit inputs share one evidence root.
        import json as _json
        for r in conn.execute("SELECT id,inputs_json,evidence_id FROM runs WHERE evidence_id IS NULL").fetchall():
            try:
                ids = [int(x) for x in _json.loads(r[1] or "[]")]
            except Exception:
                ids = []
            eids = {ev.get(i) for i in ids if ev.get(i) is not None}
            if len(eids) == 1:
                conn.execute("UPDATE runs SET evidence_id=? WHERE id=?", (next(iter(eids)), r[0]))
        msg_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_messages)").fetchall()}
        if "job_id" not in msg_cols:
            conn.execute("ALTER TABLE agent_messages ADD COLUMN job_id INTEGER")
        conn.commit()


def query(sql, params=()):
    with connect() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def one(sql, params=()):
    with connect() as conn:
        row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None


def execute(sql, params=()):
    with connect() as conn:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid


def get_meta(key, default=None):
    row = one("SELECT value FROM meta WHERE key=?", (key,))
    return row["value"] if row else default


def set_meta(key, value):
    execute(
        "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def create_case(title, statement="", dropzone_name="dz-001", analysis_max_steps=None):
    ts = now()
    if analysis_max_steps is None:
        analysis_max_steps = getattr(config, "LLM_MAX_STEPS", 45)
    try:
        analysis_max_steps = max(1, min(1000, int(analysis_max_steps)))
    except Exception:
        analysis_max_steps = int(getattr(config, "LLM_MAX_STEPS", 45))
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT id FROM cases ORDER BY id DESC LIMIT 1").fetchone()
        n = (int(row["id"]) + 1) if row else 1
        cid = f"{n:06d}"
        conn.execute(
            "INSERT INTO cases(id,title,status,analysis_max_steps,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            (cid, title.strip() or "Untitled case", "created", analysis_max_steps, ts, ts),
        )
        cur = conn.execute(
            "INSERT INTO dropzones(case_id,name,statement,ingest_status,created_at) VALUES(?,?,?,?,?)",
            (cid, dropzone_name, statement.strip(), "created", ts),
        )
        dz_id = cur.lastrowid
        conn.commit()
    dz_dir = dropzone_dir(cid, dropzone_name)
    (dz_dir / "evidence").mkdir(parents=True, exist_ok=True)
    (dz_dir / "output").mkdir(parents=True, exist_ok=True)
    return cid, dz_id


def case_dir(case_id):
    return config.CASES / str(case_id)


def dropzone_dir(case_id, dropzone_name):
    return case_dir(case_id) / "dropzones" / dropzone_name


def get_case(case_id):
    return one("SELECT * FROM cases WHERE id=?", (case_id,))


def add_context_note(case_id, note, evidence_id=None):
    return execute(
        "INSERT INTO context_notes(case_id,evidence_id,note,created_at) VALUES(?,?,?,?)",
        (case_id, evidence_id, note, now()),
    )


def list_context_notes(case_id, after_id=0, before_id=None, limit=200, newest_first=False):
    clauses = ["cn.case_id=?", "cn.id>?"]
    params = [case_id, int(after_id or 0)]
    if before_id is not None:
        clauses.append("cn.id<=?")
        params.append(int(before_id))
    order = "DESC" if newest_first else "ASC"
    params.append(max(1, min(int(limit or 200), 1000)))
    return query(
        "SELECT cn.*, a.name AS evidence_name, a.kind AS evidence_kind "
        "FROM context_notes cn LEFT JOIN artifacts a ON a.id=cn.evidence_id "
        f"WHERE {' AND '.join(clauses)} ORDER BY cn.id {order} LIMIT ?",
        tuple(params),
    )


def latest_context_note_id(case_id):
    row = one("SELECT COALESCE(MAX(id),0) AS m FROM context_notes WHERE case_id=?", (case_id,))
    return int(row["m"]) if row else 0


def get_dropzone(dropzone_id):
    return one("SELECT * FROM dropzones WHERE id=?", (dropzone_id,))


def list_dropzones(case_id):
    return query("SELECT * FROM dropzones WHERE case_id=? ORDER BY id", (case_id,))


def list_artifacts(dropzone_id):
    return query(
        "SELECT * FROM artifacts WHERE dropzone_id=? ORDER BY id", (dropzone_id,)
    )


def get_artifact(artifact_id):
    return one("SELECT * FROM artifacts WHERE id=?", (artifact_id,))


def list_evidence_roots(case_id, dropzone_id):
    return query(
        "SELECT * FROM artifacts WHERE case_id=? AND dropzone_id=? AND evidence_id=id ORDER BY id",
        (case_id, dropzone_id),
    )


def list_evidence_artifacts(dropzone_id, evidence_id):
    return query(
        "SELECT * FROM artifacts WHERE dropzone_id=? AND evidence_id=? ORDER BY id",
        (dropzone_id, evidence_id),
    )


def list_evidence_runs(dropzone_id, evidence_id):
    return query(
        "SELECT * FROM runs WHERE dropzone_id=? AND evidence_id=? ORDER BY id",
        (dropzone_id, evidence_id),
    )


def update_case(case_id, **fields):
    fields["updated_at"] = now()
    cols = ", ".join(f"{k}=?" for k in fields)
    execute(f"UPDATE cases SET {cols} WHERE id=?", (*fields.values(), case_id))


def update_dropzone(dropzone_id, **fields):
    cols = ", ".join(f"{k}=?" for k in fields)
    execute(f"UPDATE dropzones SET {cols} WHERE id=?", (*fields.values(), dropzone_id))


def enqueue_job(case_id, dropzone_id, job_type, payload=None):
    import json

    return execute(
        "INSERT INTO jobs(case_id,dropzone_id,type,payload_json,status,created_at) VALUES(?,?,?,?,?,?)",
        (case_id, dropzone_id, job_type, json.dumps(payload or {}), "queued", now()),
    )
