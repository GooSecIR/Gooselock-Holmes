import json
import random
import re
import threading
from collections import Counter, OrderedDict
from datetime import timedelta
from pathlib import Path

import duckdb
import pandas as pd

from . import config, db, llm

COLUMNS = [
    "id", "timestamp", "timestamp_raw", "source", "tool", "host", "user",
    "event_id", "level", "message", "raw", "artifact_id", "run_id", "dropzone_id", "src_ip",
]

DDL = """
CREATE TABLE IF NOT EXISTS events (
    id BIGINT,
    timestamp TIMESTAMP,
    timestamp_raw VARCHAR,
    source VARCHAR,
    tool VARCHAR,
    host VARCHAR,
    user VARCHAR,
    event_id VARCHAR,
    level VARCHAR,
    message VARCHAR,
    raw VARCHAR,
    artifact_id BIGINT,
    run_id BIGINT,
    dropzone_id BIGINT,
    src_ip VARCHAR
);
"""


def db_path(case_id):
    return db.case_dir(case_id) / "timeline.duckdb"


_ENSURE_LOCK = threading.RLock()
_ENSURED_DBS = set()


def ensure_db(case_id):
    p = db_path(case_id)
    key = str(p)
    if key in _ENSURED_DBS and p.exists():
        return p
    with _ENSURE_LOCK:
        if key in _ENSURED_DBS and p.exists():
            return p
        p.parent.mkdir(parents=True, exist_ok=True)
        con = duckdb.connect(str(p))
        try:
            con.execute(DDL)
            for stmt in (
                "ALTER TABLE events ADD COLUMN src_ip VARCHAR",
                "ALTER TABLE sessions ADD COLUMN llm_actions VARCHAR",
                "ALTER TABLE sessions ADD COLUMN users VARCHAR",
                "ALTER TABLE llm_sessions ADD COLUMN description VARCHAR",
            ):
                try:
                    con.execute(stmt)
                except Exception:
                    pass
            for ddl in (
                "CREATE TABLE IF NOT EXISTS event_flags (flag_id BIGINT, session_id BIGINT, event_id BIGINT, "
                "severity VARCHAR, title VARCHAR, rationale VARCHAR, method VARCHAR, created_at VARCHAR)",
                "CREATE TABLE IF NOT EXISTS llm_sessions (session_id BIGINT, dropzone_id BIGINT, user VARCHAR, users VARCHAR, "
                "host VARCHAR, start_ts TIMESTAMP, end_ts TIMESTAMP, duration_s DOUBLE, event_count BIGINT, "
                "source_ips VARCHAR, tools VARCHAR, sources VARCHAR, flagged_count BIGINT, llm_label VARCHAR, "
                "description VARCHAR, llm_summary VARCHAR, llm_actions VARCHAR, sort_order BIGINT, created_at VARCHAR)",
                "CREATE TABLE IF NOT EXISTS llm_session_events (session_id BIGINT, event_id BIGINT)",
                "CREATE TABLE IF NOT EXISTS actions (action_id BIGINT, dropzone_id BIGINT, start_ts TIMESTAMP, "
                "end_ts TIMESTAMP, action_type VARCHAR, title VARCHAR, summary VARCHAR, host VARCHAR, user VARCHAR, "
                "target VARCHAR, severity VARCHAR, benign BOOLEAN, sources VARCHAR, tools VARCHAR, evidence_count BIGINT, "
                "session_id BIGINT, details VARCHAR, sort_order BIGINT, created_at VARCHAR)",
                "CREATE TABLE IF NOT EXISTS action_evidence (action_id BIGINT, event_id BIGINT, role VARCHAR)",
                "CREATE TABLE IF NOT EXISTS action_sessions (session_id BIGINT, dropzone_id BIGINT, title VARCHAR, "
                "host VARCHAR, user VARCHAR, start_ts TIMESTAMP, end_ts TIMESTAMP, duration_s DOUBLE, "
                "action_count BIGINT, flagged_count BIGINT, benign_count BIGINT, summary VARCHAR, created_at VARCHAR)",
                "CREATE TABLE IF NOT EXISTS action_session_actions (session_id BIGINT, action_id BIGINT, sort_order BIGINT)",
                "CREATE TABLE IF NOT EXISTS action_narrations (action_id BIGINT, title VARCHAR, summary VARCHAR, model VARCHAR, created_at VARCHAR)",
                "CREATE TABLE IF NOT EXISTS action_session_summaries (session_id BIGINT, summary VARCHAR, model VARCHAR, created_at VARCHAR)",
            ):
                try:
                    con.execute(ddl)
                except Exception:
                    pass
            _ENSURED_DBS.add(key)
        finally:
            con.close()
    return p


def _ts_valid_sql(col="timestamp"):
    """SQL predicate excluding epoch dates (1970-01-01 and earlier) when configured."""
    if getattr(config, "IGNORE_EPOCH_DATES", True):
        cutoff = str(getattr(config, "EPOCH_CUTOFF", "1970-01-02 00:00:00")).replace("'", "")
        return f"{col} > CAST('{cutoff}' AS TIMESTAMP)"
    return f"{col} IS NOT NULL"


def _clean_ts(series):
    # ISO8601 handles mixed fractional-second precision; pandas' default inference
    # can otherwise turn some valid timestamps (e.g. no microseconds) into NaT.
    return pd.to_datetime(series, errors="coerce", utc=True, format="ISO8601").dt.tz_convert(None)


def insert_events(case_id, events, tool, artifact_id=None, run_id=None, dropzone_id=None):
    if not events:
        return 0
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)))
    try:
        start = con.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchall()[0][0] + 1
        df = pd.DataFrame(events)
        for col in ("timestamp_raw", "source", "host", "user", "event_id", "level", "message", "raw", "src_ip"):
            if col not in df.columns:
                df[col] = ""
            df[col] = df[col].fillna("").astype(str)
        df["timestamp"] = _clean_ts(df["timestamp"]) if "timestamp" in df.columns else pd.NaT
        n = len(df)
        df["id"] = range(start, start + n)
        df["tool"] = tool
        df["artifact_id"] = artifact_id
        df["run_id"] = run_id
        df["dropzone_id"] = dropzone_id
        df = df[COLUMNS]
        con.register("_df", df)
        con.execute("INSERT INTO events SELECT * FROM _df")
        con.unregister("_df")
        return n
    finally:
        con.close()


def _ts_bound(value):
    if not value:
        return None
    s = str(value).strip().replace("T", " ")
    if len(s) > 26:
        s = s[:26]
    return s


def _where(q, flagged=None, host=None, user=None, start=None, end=None, ignore_epoch=False):
    clauses = []
    params = []
    if q:
        like = f"%{q}%"
        clauses.append(
            "(COALESCE(message,'') ILIKE ? OR COALESCE(source,'') ILIKE ? OR COALESCE(host,'') ILIKE ? OR COALESCE(user,'') ILIKE ? OR COALESCE(level,'') ILIKE ? OR COALESCE(src_ip,'') ILIKE ?)"
        )
        params.extend([like] * 6)
    if host:
        clauses.append("lower(COALESCE(host,'')) = lower(?)")
        params.append(host)
    if user:
        clauses.append(
            "(lower(COALESCE(user,'')) = lower(?) "
            "OR lower(split_part(COALESCE(user,''), chr(92), -1)) = lower(?))"
        )
        params.extend([user, user])
    if start:
        clauses.append("timestamp >= CAST(? AS TIMESTAMP)")
        params.append(_ts_bound(start))
    if end:
        clauses.append("timestamp <= CAST(? AS TIMESTAMP)")
        params.append(_ts_bound(end))
    if ignore_epoch and getattr(config, "IGNORE_EPOCH_DATES", True):
        clauses.append("(timestamp IS NULL OR timestamp > CAST(? AS TIMESTAMP))")
        params.append(getattr(config, "EPOCH_CUTOFF", "1970-01-02 00:00:00"))
    if flagged is not None:
        if not flagged:
            clauses.append("FALSE")
        else:
            ph = ",".join("?" for _ in flagged)
            clauses.append(f"id IN ({ph})")
            params.extend(list(flagged))
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def query_events(case_id, q="", flagged=None, page=1, page_size=100, host=None, user=None, start=None, end=None):
    if not db_path(case_id).exists():
        return {"rows": [], "total": 0, "page": page, "pages": 0}
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        where, params = _where(q, flagged, host, user, start, end)
        total = con.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchall()[0][0]
        pages = max(1, (total + page_size - 1) // page_size)
        page = max(1, min(page, pages))
        offset = (page - 1) * page_size
        rows = con.execute(
            f"SELECT id,timestamp,timestamp_raw,source,tool,host,user,src_ip,event_id,level,message,artifact_id,run_id "
            f"FROM events{where} ORDER BY timestamp NULLS LAST, id LIMIT ? OFFSET ?",
            params + [page_size, offset],
        ).fetchall()
        cols = [d[0] for d in con.description]
        out = []
        for r in rows:
            d = dict(zip(cols, r))
            if d.get("timestamp") is not None:
                d["timestamp"] = str(d["timestamp"])
            out.append(d)
        return {"rows": out, "total": total, "page": page, "pages": pages}
    finally:
        con.close()


def flagged_map(case_id):
    """Map event id -> finding annotation for AI-flagged timeline / session counts."""
    if not db_path(case_id).exists():
        return {}
    ensure_db(case_id)
    findings = db.query(
        "SELECT title, rationale, severity, events_json FROM findings "
        "WHERE case_id=? AND COALESCE(status,'active')='active' ORDER BY id",
        (case_id,),
    )
    parsed = []
    ids = set()
    for f in findings:
        try:
            raw_ids = json.loads(f["events_json"] or "[]")
        except Exception:
            raw_ids = []
        fids = []
        for eid in raw_ids:
            try:
                eid = int(eid)
            except Exception:
                continue
            fids.append(eid)
            ids.add(eid)
        parsed.append((f, fids))
    agent_flags = []
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        try:
            agent_flags = con.execute(
                "SELECT event_id, session_id, severity, title, rationale, method, created_at FROM event_flags ORDER BY flag_id"
            ).fetchall()
        except Exception:
            agent_flags = []
        valid = set()
        if ids:
            id_list = list(ids)
            ph = ",".join("?" for _ in id_list)
            try:
                valid = {r[0] for r in con.execute(f"SELECT id FROM events WHERE id IN ({ph})", id_list).fetchall()}
            except Exception:
                valid = set()
        if agent_flags:
            fids = sorted({int(r[0]) for r in agent_flags})
            ph = ",".join("?" for _ in fids)
            try:
                valid.update(r[0] for r in con.execute(f"SELECT id FROM events WHERE id IN ({ph})", fids).fetchall())
            except Exception:
                pass
    finally:
        con.close()
    flags_by_event = {}
    for f, fids in parsed:
        for eid in fids:
            if eid in valid:
                flags_by_event.setdefault(eid, []).append({
                    "source": "finding", "severity": f["severity"], "title": f["title"],
                    "rationale": f["rationale"],
                })
    for r in agent_flags:
        eid = int(r[0] or 0)
        if eid not in valid:
            continue
        flags_by_event.setdefault(eid, []).append({
            "source": "session_agent", "method": r[5] or "llm_freeform", "session_id": r[1],
            "severity": r[2] or "info", "title": r[3] or "Session agent flag",
            "rationale": r[4] or "", "created_at": str(r[6] or ""),
        })
    out = {}
    for eid, flags in flags_by_event.items():
        primary = next((x for x in flags if x.get("source") == "finding"), flags[0])
        out[eid] = {
            "title": primary.get("title") or "", "rationale": primary.get("rationale") or "",
            "severity": primary.get("severity") or "info", "flags": flags,
        }
    return out


def run_sql(case_id, sql, max_rows=200):
    ensure_db(case_id)
    stmt = (sql or "").strip().rstrip(";").strip()
    if not stmt:
        raise ValueError("Empty SQL")
    if not re.match(r"(?is)^(select|with|describe|show|summarize|pragma)\b", stmt):
        raise ValueError("Only read-only queries (SELECT/WITH/DESCRIBE/SHOW) are allowed")
    if ";" in stmt:
        raise ValueError("Only a single statement is allowed")
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        cur = con.execute(stmt)
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchmany(min(max_rows, 1000))
        return {"columns": cols, "rows": [[_jsonable(v) for v in r] for r in rows], "row_count": len(rows)}
    finally:
        con.close()


def _jsonable(v):
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    return str(v)


SESSION_ANCHOR_SOURCES = (
    "windows:prefetch:execution", "hayabusa", "chainsaw", "windows:evtx:record",
    "windows:lnk:link", "windows:registry:service",
    "windows:registry:task_scheduler:task_cache:entry", "windows:registry:run",
    "windows:shell_item:file_entry", "windows:registry:appcompatcache",
)


def _primary_hosts(case_id, dropzone_id=None):
    """Find the dominant non-empty host per dropzone for blank-host attribution."""
    if not db_path(case_id).exists():
        return {}
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        dzf = " AND dropzone_id=?" if dropzone_id is not None else ""
        params = (int(dropzone_id),) if dropzone_id is not None else ()
        rows = con.execute(
            "SELECT dropzone_id, TRIM(host) AS h, COUNT(*) AS c FROM events "
            "WHERE timestamp IS NOT NULL AND TRIM(COALESCE(host,''))<>'' "
            "AND lower(TRIM(host)) NOT IN ('(unknown)','unknown','(no host)')" + dzf +
            " GROUP BY 1,2 ORDER BY 1,3 DESC", params
        ).fetchall()
        out = {}
        for dz, h, _c in rows:
            out.setdefault(int(dz), str(h))
        return out
    finally:
        con.close()


def _primary_user(users, fallback=""):
    names = [str(u).strip() for u in (users or []) if str(u).strip()]

    def sysish(u):
        ul = u.lower().replace("_", " ")
        return (
            ul in ("system", "local service", "network service", "systemprofile", "anonymous logon", "defaultaccount")
            or u.endswith("$") or ul.startswith("umfd-") or ul.startswith("dwm-")
        )

    for u in names:
        if not sysish(u):
            return u
    return names[0] if names else (fallback or "")


def _standard_segments(case_id, dropzone_id=None, with_samples=True):
    """Build host+time micro-segments over anchor events (users, flags, browser/process/network/logs)."""
    if not db_path(case_id).exists():
        return []
    ensure_db(case_id)
    gap = max(1, int(config.SESSION_GAP_MINUTES))
    fmap = flagged_map(case_id)
    flag_ids = sorted(int(x) for x in fmap.keys()) or [-1]
    primary = _primary_hosts(case_id, dropzone_id)
    ph_rows = [{"dropzone_id": int(k), "primary_host": v} for k, v in primary.items()]
    ph_df = pd.DataFrame(ph_rows) if ph_rows else pd.DataFrame([{"dropzone_id": 0, "primary_host": ""}])
    flag_df = pd.DataFrame({"id": flag_ids})
    con = duckdb.connect(str(db_path(case_id)))
    try:
        con.register("_flag_df", flag_df)
        con.register("_ph_df", ph_df)
        con.execute("CREATE OR REPLACE TEMP TABLE _flag_ids AS SELECT DISTINCT id FROM _flag_df")
        con.execute("CREATE OR REPLACE TEMP TABLE _ph AS SELECT DISTINCT dropzone_id, primary_host FROM _ph_df")
        dzf = f" AND e.dropzone_id = {int(dropzone_id)}" if dropzone_id is not None else ""
        src_sql = ", ".join("'" + x + "'" for x in SESSION_ANCHOR_SOURCES)
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE _seg_ev AS
            WITH base AS (
                SELECT e.id, e.dropzone_id, e.timestamp,
                    COALESCE(NULLIF(TRIM(e.host),''), NULLIF(TRIM(ph.primary_host),''), '') AS host_res,
                    COALESCE(NULLIF(TRIM(split_part(e.user, chr(92), -1)),''),'') AS user_norm,
                    COALESCE(e.source,'') AS source, COALESCE(e.tool,'') AS tool,
                    COALESCE(e.src_ip,'') AS src_ip, COALESCE(e.message,'') AS message,
                    CASE WHEN f.id IS NOT NULL THEN 1 ELSE 0 END AS is_flagged
                FROM events e
                LEFT JOIN _ph ph ON e.dropzone_id=ph.dropzone_id
                LEFT JOIN _flag_ids f ON f.id=e.id
                WHERE e.timestamp IS NOT NULL AND {_ts_valid_sql("e.timestamp")} AND COALESCE(e.tool,'') <> 'thor-lite'{dzf}
            ),
            anchors AS (
                SELECT * FROM base WHERE TRIM(user_norm) <> '' OR is_flagged=1
                    OR source LIKE 'chrome:history%' OR source LIKE 'msie:webcache%'
                    OR source LIKE 'windows:srum:%' OR source LIKE 'web%' OR source LIKE 'http%'
                    OR source IN ({src_sql})
            ),
            units AS (
                SELECT *, CASE WHEN host_res <> '' THEN 'H' ELSE 'U' END AS unit_kind,
                       CASE WHEN host_res <> '' THEN host_res ELSE user_norm END AS unit_key
                FROM anchors
            ),
            b AS (
                SELECT *, CASE WHEN LAG(timestamp) OVER (PARTITION BY dropzone_id, unit_kind, unit_key ORDER BY timestamp, id) IS NULL
                    OR timestamp - LAG(timestamp) OVER (PARTITION BY dropzone_id, unit_kind, unit_key ORDER BY timestamp, id) > INTERVAL '{gap} minutes'
                    THEN 1 ELSE 0 END AS new_seg FROM units
            ),
            g AS (
                SELECT *, SUM(new_seg) OVER (PARTITION BY dropzone_id, unit_kind, unit_key ORDER BY timestamp, id ROWS UNBOUNDED PRECEDING) AS seg_num FROM b
            )
            SELECT dropzone_id, unit_kind, unit_key, seg_num, id, timestamp, host_res, user_norm,
                   source, tool, src_ip, message, is_flagged
            FROM g
        """)
        agg = con.execute("""
            SELECT dropzone_id, unit_kind, unit_key, seg_num,
                MIN(timestamp) AS start_ts, MAX(timestamp) AS end_ts, COUNT(*) AS event_count,
                COALESCE(string_agg(DISTINCT NULLIF(user_norm,''), ', '), '') AS users,
                COALESCE(string_agg(DISTINCT NULLIF(source,''), ', '), '') AS sources,
                COALESCE(string_agg(DISTINCT NULLIF(tool,''), ', '), '') AS tools,
                COALESCE(string_agg(DISTINCT NULLIF(src_ip,''), ', '), '') AS ips,
                SUM(is_flagged) AS flagged_count
            FROM _seg_ev GROUP BY 1,2,3,4
            ORDER BY dropzone_id, unit_kind, lower(unit_key), start_ts
        """).fetchall()
        if not agg:
            return []
        segments = []
        seg_map = []
        for i, r in enumerate(agg, 1):
            dzid, ukind, ukey, seg_num, start, end, cnt, users_s, src_s, tool_s, ips_s, fl = r
            users = [x.strip() for x in str(users_s or '').split(',') if x.strip()]
            host = ukey if ukind == 'H' else ''
            user = _primary_user(users, ukey if ukind == 'U' else '')
            if not user and ukind == 'U':
                user = ukey or "(unattributed)"
            segments.append({
                "seg_id": i, "dropzone_id": int(dzid), "user": user, "users": users, "host": host,
                "unit_kind": ukind, "unit_key": ukey,
                "start": start, "end": end, "event_count": int(cnt),
                "sources": [x.strip() for x in str(src_s or '').split(',') if x.strip()],
                "tools": {x.strip() for x in str(tool_s or '').split(',') if x.strip()},
                "ips": {x.strip() for x in str(ips_s or '').split(',') if x.strip()},
                "flagged_count": int(fl or 0), "samples": [],
            })
            seg_map.append({
                "dropzone_id": int(dzid), "unit_kind": ukind, "unit_key": ukey,
                "seg_num": int(seg_num), "seg_id": i,
            })
        if with_samples:
            map_df = pd.DataFrame(seg_map)
            con.register("_seg_map_df", map_df)
            con.execute("CREATE OR REPLACE TEMP TABLE _seg_map AS SELECT * FROM _seg_map_df")
            smp = con.execute("""
                WITH smp AS (
                    SELECT m.seg_id, e.timestamp, e.message,
                        row_number() OVER (PARTITION BY m.seg_id ORDER BY e.timestamp, e.id) rn,
                        count(*) OVER (PARTITION BY m.seg_id) n
                    FROM _seg_ev e JOIN _seg_map m
                      ON e.dropzone_id=m.dropzone_id AND e.unit_kind=m.unit_kind
                     AND e.unit_key=m.unit_key AND e.seg_num=m.seg_num
                    WHERE TRIM(COALESCE(e.message,'')) <> ''
                )
                SELECT seg_id, timestamp, message FROM smp
                WHERE n <= 24 OR rn = 1 OR rn = n
                   OR (rn % GREATEST(1, CAST(FLOOR(n / 12.0) AS BIGINT))) = 0
                ORDER BY seg_id, timestamp
            """).fetchall()
            byseg = {}
            for sid, _ts, msg in smp:
                byseg.setdefault(int(sid), []).append(str(msg or '')[:180])
            for seg in segments:
                uniq, seen = [], set()
                for m in byseg.get(seg["seg_id"], []):
                    mk = m[:80]
                    if mk not in seen:
                        seen.add(mk)
                        uniq.append(m)
                if len(uniq) > 6:
                    idxs = []
                    for k in range(6):
                        j = round(k * (len(uniq) - 1) / 5)
                        if j not in idxs:
                            idxs.append(j)
                    uniq = [uniq[j] for j in idxs]
                seg["samples"] = uniq
        return segments
    finally:
        try:
            con.unregister("_flag_df")
            con.unregister("_ph_df")
        except Exception:
            pass
        try:
            con.close()
        except Exception:
            pass


def _build_sessions_sql_impl(case_id, dropzone_id=None, user_only=False):
    """Deterministic fallback: host+time micro-segments over anchor events, one session per segment."""
    segs = _standard_segments(case_id, dropzone_id, with_samples=False)
    rows = [_compose_session([s], "", "", []) for s in segs]
    return _write_sessions_rows(case_id, rows)


def _seg_llm_payload(s):
    return {
        "id": s["seg_id"],
        "start": str(s["start"]),
        "end": str(s["end"]),
        "events": s["event_count"],
        "users": sorted(set(s.get("users") or []))[:5],
        "sources": [k for k, _ in Counter(s["sources"]).most_common(5)],
        "tools": sorted(s["tools"])[:5],
        "ips": sorted(s["ips"])[:5],
        "flagged": s["flagged_count"],
        "samples": s["samples"][:6],
    }


def _compose_session(segs, label, summary, actions):
    segs = sorted(segs, key=lambda s: s["start"])
    start = min(s["start"] for s in segs)
    end = max(s["end"] for s in segs)
    src_counts = Counter()
    tools = set()
    ips = set()
    users = set()
    flagged = 0
    event_count = 0
    for s in segs:
        event_count += s["event_count"]
        flagged += s["flagged_count"]
        src_counts.update(s["sources"])
        tools.update(s["tools"])
        ips.update(s["ips"])
        users.update(s.get("users") or [])
        if not s.get("users") and s.get("user"):
            users.add(s["user"])
    acts = []
    if isinstance(actions, list):
        acts = [str(a).strip()[:160] for a in actions if str(a).strip()][:6]
    dur = round((end - start).total_seconds(), 3)
    user_list = sorted(u for u in users if u and u != "(unattributed)")
    primary = _primary_user(user_list) or segs[0].get("user") or "(unattributed)"
    return {
        "dropzone_id": segs[0]["dropzone_id"],
        "user": primary,
        "users": ", ".join(user_list),
        "host": segs[0].get("host") or "",
        "start_ts": start,
        "end_ts": end,
        "duration_s": dur,
        "event_count": event_count,
        "source_ips": ", ".join(sorted(ips)),
        "tools": ", ".join(sorted(tools)),
        "sources": ", ".join(name for name, _ in src_counts.most_common(12)),
        "flagged_count": flagged,
        "llm_label": str(label or "")[:200],
        "llm_summary": str(summary or "")[:1000],
        "llm_actions": json.dumps(acts),
    }


def _write_sessions_rows(case_id, rows):
    con = duckdb.connect(str(db_path(case_id)))
    try:
        if not rows:
            con.execute(
                "CREATE OR REPLACE TABLE sessions (session_id BIGINT, dropzone_id BIGINT, user VARCHAR, users VARCHAR, "
                "host VARCHAR, start_ts TIMESTAMP, end_ts TIMESTAMP, duration_s DOUBLE, event_count BIGINT, "
                "source_ips VARCHAR, tools VARCHAR, sources VARCHAR, flagged_count BIGINT, llm_label VARCHAR, "
                "llm_summary VARCHAR, llm_actions VARCHAR)"
            )
            return 0
        for r in rows:
            r.setdefault("users", r.get("user") or "")
            r.setdefault("host", "")
        rows = sorted(rows, key=lambda r: (
            str(r.get("host") or r.get("user") or "").lower(),
            str(r.get("user") or "").lower(), r["start_ts"],
        ))
        for i, r in enumerate(rows, 1):
            r["session_id"] = i
        cols = ["session_id", "dropzone_id", "user", "users", "host", "start_ts", "end_ts",
                "duration_s", "event_count", "source_ips", "tools", "sources", "flagged_count",
                "llm_label", "llm_summary", "llm_actions"]
        df = pd.DataFrame(rows)[cols]
        con.register("_sess_df", df)
        con.execute("CREATE OR REPLACE TABLE sessions AS SELECT * FROM _sess_df")
        con.unregister("_sess_df")
        return len(df)
    finally:
        con.close()


def _build_sessions_llm(case_id, dropzone_id=None):
    """LLM grouping over host+time micro-segments (users are attributes, not the partition key)."""
    if not config.SESSION_LLM_ENABLED:
        return 0
    segments = _standard_segments(case_id, dropzone_id, with_samples=True)
    if not segments:
        return 0
    unit_map = OrderedDict()
    for s in segments:
        key = (s["dropzone_id"], (s["host"] or s["user"]).lower())
        unit_map.setdefault(key, {
            "user": s["user"], "host": s["host"], "users": set(),
            "dropzone_id": s["dropzone_id"], "segments": [],
        })
        unit_map[key]["segments"].append(s)
        unit_map[key]["users"].update(s.get("users") or [])
    units = list(unit_map.values())
    for u in units:
        u["users"] = sorted(u["users"])

    batches = []
    cur_batch = []
    cur_segs = 0
    cur_chars = 0
    for unit in units:
        upayload = {
            "user": unit["user"], "host": unit["host"], "users": unit["users"],
            "segments": [_seg_llm_payload(s) for s in unit["segments"]],
        }
        ulen = len(json.dumps(upayload, default=str))
        if cur_batch and (cur_segs + len(unit["segments"]) > 10 or cur_chars + ulen > 9000):
            batches.append(cur_batch)
            cur_batch, cur_segs, cur_chars = [], 0, 0
        cur_batch.append(unit)
        cur_segs += len(unit["segments"])
        cur_chars += ulen
    if cur_batch:
        batches.append(cur_batch)

    seg_by_id = {s["seg_id"]: s for s in segments}
    sessions_out = []
    covered = set()
    llm_ok = False

    def process_batch(batch):
        nonlocal llm_ok
        payload = []
        for unit in batch:
            payload.append({
                "user": unit["user"], "host": unit["host"], "users": unit["users"],
                "segments": [_seg_llm_payload(s) for s in unit["segments"]],
            })
        prompt = (
            "You are grouping forensic activity segments into meaningful investigation sessions. "
            "Each item in the JSON array is one fixed host/unit (users are actors seen on that host); NEVER merge segments from different units. "
            "Within a unit, group the segment IDs into coherent activity sessions (merge segments that belong to the same "
            "activity episode; keep separate episodes separate). Every segment id in every unit must be assigned to exactly one session. "
            "For each resulting session return: segment_ids (array of ints), label (3-8 word title), summary (1-2 factual sentences "
            "including duration, key users, source IP if present, and key outcome), actions (array of 2-4 short concrete action bullets). "
            "Use only supplied data; do not invent facts. Reply ONLY with a JSON array of objects: "
            "[{\"segment_ids\": [<int>, ...], \"label\": \"...\", \"summary\": \"...\", \"actions\": [\"...\"]}].\n"
            f"Case: {case_id}\nUnits:\n{json.dumps(payload, default=str)}"
        )
        parsed = None
        try:
            resp = llm.chat(
                case_id,
                [{"role": "system", "content": "You group forensic activity segments into sessions. Output strict JSON only."},
                 {"role": "user", "content": prompt}],
                model=config.SESSION_LLM_MODEL, max_tokens=config.SESSION_LLM_MAX_TOKENS,
                timeout=120, retries=1,
            )
            text = llm.text_of(resp).strip()
            if not text:
                raise ValueError("empty content")
            try:
                parsed = json.loads(text)
            except Exception:
                m = re.search(r"\[.*\]", text, re.S)
                if not m:
                    raise
                parsed = json.loads(m.group(0))
            if isinstance(parsed, dict):
                parsed = parsed.get("sessions") or parsed.get("results") or []
            if not isinstance(parsed, list):
                raise ValueError("not a list")
            llm_ok = True
        except Exception:
            if len(batch) > 1:
                mid = len(batch) // 2
                process_batch(batch[:mid])
                process_batch(batch[mid:])
            return
        batch_keys = {(u["dropzone_id"], (u["host"] or u["user"]).lower()) for u in batch}
        batch_ids = {s["seg_id"] for u in batch for s in u["segments"]}
        for item in parsed:
            if not isinstance(item, dict):
                continue
            raw_ids = item.get("segment_ids") or item.get("segments") or []
            ids = []
            try:
                for x in raw_ids:
                    xi = int(x)
                    if xi in seg_by_id and xi in batch_ids and xi not in covered:
                        ids.append(xi)
            except Exception:
                continue
            if not ids:
                continue
            segs = [seg_by_id[i] for i in ids]
            if len({(s["dropzone_id"], (s["host"] or s["user"]).lower()) for s in segs}) != 1:
                continue
            if next(iter({(s["dropzone_id"], (s["host"] or s["user"]).lower()) for s in segs})) not in batch_keys:
                continue
            for i in ids:
                covered.add(i)
            sessions_out.append(_compose_session(segs, item.get("label"), item.get("summary"), item.get("actions")))

    for batch in batches:
        process_batch(batch)
    if not llm_ok:
        raise RuntimeError("LLM session grouping failed")
    for s in segments:
        if s["seg_id"] not in covered:
            sessions_out.append(_compose_session([s], "", "", []))
    return _write_sessions_rows(case_id, sessions_out)


def dedupe_events(case_id):
    """Remove duplicate timeline rows created when Plaso emits one event per timestamp_desc (equal timestamp)
    or duplicates identical rows. Keeps every finding-flagged event id valid."""
    if not db_path(case_id).exists():
        return 0
    ensure_db(case_id)
    findings = db.query(
        "SELECT events_json FROM findings WHERE case_id=? AND COALESCE(status,'active')='active'",
        (case_id,),
    )
    flagged_ids = set()
    for f in findings:
        try:
            for eid in json.loads(f.get("events_json") or "[]"):
                flagged_ids.add(int(eid))
        except Exception:
            pass
    con = duckdb.connect(str(db_path(case_id)))
    try:
        try:
            con.execute("SET memory_limit='1500MB'")
            Path("/tmp/opencode/duck_tmp").mkdir(parents=True, exist_ok=True)
            con.execute("SET temp_directory='/tmp/opencode/duck_tmp'")
        except Exception:
            pass
        con.execute("CREATE OR REPLACE TEMP TABLE _f (id BIGINT)")
        if flagged_ids:
            con.executemany("INSERT INTO _f VALUES (?)", [(i,) for i in flagged_ids])
        key_cols = ("e.timestamp, e.source, e.message, COALESCE(e.tool,''), COALESCE(e.host,''), "
                    "COALESCE(e.user,''), COALESCE(e.event_id,''), COALESCE(e.src_ip,'')")
        con.execute(f"""
            CREATE OR REPLACE TABLE events AS
            SELECT * EXCLUDE (rn, fc, fid) FROM (
                SELECT e.*, f.id AS fid,
                    COUNT(f.id) OVER (PARTITION BY {key_cols}) AS fc,
                    ROW_NUMBER() OVER (PARTITION BY {key_cols} ORDER BY e.id) AS rn
                FROM events e LEFT JOIN _f f ON f.id = e.id
            )
            WHERE fid IS NOT NULL OR (fc = 0 AND rn = 1) OR timestamp IS NULL
        """)
        n = con.execute("SELECT COUNT(*) FROM events").fetchall()[0][0]
        con.close()
        return n
    finally:
        try:
            con.close()
        except Exception:
            pass


def build_sessions(case_id, dropzone_id=None, use_llm=None):
    """Build sessions. With SESSION_LLM_ENABLED the LLM groups micro-segments; deterministic fallback otherwise."""
    if not db_path(case_id).exists():
        return 0
    ensure_db(case_id)
    if config.SESSION_LLM_ENABLED and use_llm is not False:
        try:
            n = _build_sessions_llm(case_id, dropzone_id)
            if n > 0:
                return n
        except Exception:
            pass
    return _build_sessions_sql_impl(case_id, dropzone_id)


def _sessions_df_rows(case_id, dropzone_id=None, only_missing=False):
    if not db_path(case_id).exists():
        return []
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        where = []
        params = []
        if dropzone_id is not None:
            where.append("dropzone_id = ?")
            params.append(int(dropzone_id))
        if only_missing:
            where.append("(llm_summary IS NULL OR llm_summary = '')")
        w = (" WHERE " + " AND ".join(where)) if where else ""
        rows = con.execute(
            f"SELECT session_id, dropzone_id, user, users, host, start_ts, end_ts, duration_s, event_count, "
            f"source_ips, tools, sources, flagged_count, llm_label, llm_summary, llm_actions FROM sessions{w} "
            f"ORDER BY session_id", params
        ).fetchall()
        cols = [d[0] for d in con.description]
        out = []
        for r in rows:
            d = dict(zip(cols, r))
            for k in ("start_ts", "end_ts"):
                if d.get(k) is not None:
                    d[k] = str(d[k])
            d["users"] = d.get("users") or d.get("user") or ""
            out.append(d)
        return out
    except Exception:
        return []
    finally:
        con.close()


def get_sessions(case_id, dropzone_id=None):
    return _sessions_df_rows(case_id, dropzone_id)


def enrich_sessions(case_id, dropzone_id=None, force=False, max_sessions=120):
    """LLM labels/summaries sessions from sample events (cached in sessions table)."""
    if not config.SESSION_LLM_ENABLED:
        return 0
    if db_path(case_id).exists():
        ensure_db(case_id)
    rows = _sessions_df_rows(case_id, dropzone_id, only_missing=not force)
    if not rows:
        return 0
    # Filesystem-only sessions (archive mtime noise) are hidden by default and not worth LLM calls.
    rows = [s for s in rows if (s.get("sources") or "").strip() != "fs"]
    if not rows:
        return 0
    case = db.get_case(case_id) or {}
    rows = sorted(
        rows,
        key=lambda s: (-int(s.get("flagged_count") or 0), -int(s.get("event_count") or 0)),
    )[:max_sessions]
    updated = 0
    primary_hosts = _primary_hosts(case_id, dropzone_id)
    con_r = duckdb.connect(str(db_path(case_id)), read_only=True)
    samples = {}
    try:
        for s in rows:
            try:
                host = str(s.get("host") or "").strip()
                is_host_session = bool(host and host.lower() not in ("(unknown)", "unknown", "(no host)"))
                with_sql = (
                    "WITH se AS ("
                    "  SELECT timestamp, tool, source, event_id, level, user, host, src_ip, message, "
                    "         row_number() OVER (ORDER BY timestamp, id) rn, "
                    "         count(*) OVER () n "
                    "  FROM events WHERE dropzone_id=? AND timestamp >= CAST(? AS TIMESTAMP) "
                    "  AND timestamp <= CAST(? AS TIMESTAMP) "
                )
                if is_host_session:
                    phost = primary_hosts.get(int(s["dropzone_id"]), "") or ""
                    q = with_sql + (
                        "  AND lower(COALESCE(NULLIF(TRIM(host),''), ?)) = lower(?)"
                        ") "
                        "SELECT timestamp, tool, source, event_id, level, user, host, src_ip, message "
                        "FROM se WHERE n <= 24 OR rn = 1 OR rn = n "
                        "OR (rn % GREATEST(1, CAST(FLOOR(n / 12.0) AS BIGINT))) = 0 "
                        "ORDER BY timestamp, rn LIMIT 16"
                    )
                    params = [s["dropzone_id"], s["start_ts"], s["end_ts"], phost, host]
                else:
                    q = with_sql + (
                        "  AND lower(split_part(COALESCE(NULLIF(TRIM(user),''),'(unknown)'), chr(92), -1)) = lower(?)"
                        ") "
                        "SELECT timestamp, tool, source, event_id, level, user, host, src_ip, message "
                        "FROM se WHERE n <= 24 OR rn = 1 OR rn = n "
                        "OR (rn % GREATEST(1, CAST(FLOOR(n / 12.0) AS BIGINT))) = 0 "
                        "ORDER BY timestamp, rn LIMIT 16"
                    )
                    params = [s["dropzone_id"], s["start_ts"], s["end_ts"], s["user"]]
                rs = con_r.execute(q, params).fetchall()
                cols = [d[0] for d in con_r.description]
                evs = []
                for r in rs:
                    d = dict(zip(cols, r))
                    d["timestamp"] = str(d.get("timestamp"))
                    d["message"] = str(d.get("message") or "")[:300]
                    evs.append(d)
                samples[s["session_id"]] = evs
            except Exception:
                samples[s["session_id"]] = []
    finally:
        con_r.close()

    for start in range(0, len(rows), 8):
        batch = rows[start:start + 8]
        payload = []
        for s in batch:
            payload.append({
                "session_id": s["session_id"],
                "user": s["user"],
                "users": s.get("users") or s.get("user"),
                "host": s["host"],
                "start": s["start_ts"],
                "end": s["end_ts"],
                "event_count": s["event_count"],
                "source_ips": s["source_ips"],
                "sources": (s["sources"] or "")[:200],
                "sample_events": [
                    {"ts": e.get("timestamp"), "source": e.get("source"), "event_id": e.get("event_id"),
                     "level": e.get("level"), "message": e.get("message")}
                    for e in samples.get(s["session_id"], [])
                ],
            })
        prompt = (
            "You are labeling activity sessions extracted from a forensic timeline. For each session in the JSON array, "
            "return: 'label' (short 3-8 word title), 'summary' (1-2 sentence factual description of what happened in that time range "
            "on that host, including duration/source IP/key outcome), and 'actions' (array of 2-4 short concrete action bullets "
            "such as 'Logged in from 203.0.113.5', 'Created inbox rule', 'Downloaded fake installer.exe'; use only what the events support, "
            "empty array if truly none). Do not invent facts; if events are sparse say so. Reply ONLY with a JSON array of objects: "
            "[{\"session_id\": <int>, \"label\": \"...\", \"summary\": \"...\", \"actions\": [\"...\", \"...\"]}].\n"
            f"Case: {case.get('id')} - {case.get('title')}\nSessions:\n{json.dumps(payload, default=str)[:18000]}"
        )
        try:
            resp = llm.chat(
                case_id,
                [{"role": "system", "content": "You label forensic timeline sessions. Output strict JSON only."},
                 {"role": "user", "content": prompt}],
                model=config.SESSION_LLM_MODEL,
                max_tokens=config.SESSION_LLM_MAX_TOKENS,
                timeout=90,
                retries=1,
            )
            text = llm.text_of(resp).strip()
            m = re.search(r"\[.*\]", text, re.S)
            if not m:
                continue
            parsed = json.loads(m.group(0))
            for item in parsed:
                try:
                    sid = int(item.get("session_id"))
                    label = str(item.get("label") or "")[:200]
                    summ = str(item.get("summary") or "")[:1000]
                    acts = item.get("actions")
                    if isinstance(acts, list):
                        acts = [str(a)[:160] for a in acts if str(a).strip()][:6]
                    else:
                        acts = []
                    db_con = duckdb.connect(str(db_path(case_id)))
                    try:
                        db_con.execute(
                            "UPDATE sessions SET llm_label=?, llm_summary=?, llm_actions=? WHERE session_id=?",
                            [label, summ, json.dumps(acts), sid],
                        )
                        updated += 1
                    finally:
                        db_con.close()
                except Exception:
                    continue
        except Exception:
            continue
    return updated


# ---------------------------------------------------------------------------
# Freeform LLM session builder storage / flags
# ---------------------------------------------------------------------------

SEVERITIES = ("info", "low", "medium", "high", "critical")


def reset_freeform_sessions(case_id, dropzone_id=None):
    if not db_path(case_id).exists():
        return
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)))
    try:
        if dropzone_id is not None:
            con.execute(
                "DELETE FROM llm_session_events WHERE session_id IN "
                "(SELECT session_id FROM llm_sessions WHERE dropzone_id=?)", [int(dropzone_id)]
            )
            con.execute("DELETE FROM llm_sessions WHERE dropzone_id=?", [int(dropzone_id)])
        else:
            con.execute("DELETE FROM llm_session_events")
            con.execute("DELETE FROM llm_sessions")
        con.execute("DELETE FROM event_flags WHERE method='llm_freeform'")
    finally:
        con.close()


def _freeform_criteria_sql(criteria, flagged_keys=None):
    criteria = criteria if isinstance(criteria, dict) else {}
    clauses = []
    params = []
    if getattr(config, "IGNORE_EPOCH_DATES", True) and not criteria.get("include_epoch"):
        clauses.append(_ts_valid_sql("timestamp"))
    if criteria.get("start"):
        clauses.append("timestamp >= CAST(? AS TIMESTAMP)")
        params.append(_ts_bound(criteria.get("start")))
    if criteria.get("end"):
        clauses.append("timestamp <= CAST(? AS TIMESTAMP)")
        params.append(_ts_bound(criteria.get("end")))
    if criteria.get("host"):
        clauses.append("lower(COALESCE(NULLIF(TRIM(host),''),'(unknown)')) = lower(?)")
        params.append(str(criteria["host"]).strip())
    if criteria.get("user"):
        u = str(criteria["user"]).strip()
        clauses.append(
            "(lower(COALESCE(user,'')) = lower(?) "
            "OR lower(split_part(COALESCE(user,''), chr(92), -1)) = lower(?))"
        )
        params.extend([u, u])
    if criteria.get("q"):
        like = f"%{criteria['q']}%"
        clauses.append(
            "(COALESCE(message,'') ILIKE ? OR COALESCE(source,'') ILIKE ? OR "
            "COALESCE(host,'') ILIKE ? OR COALESCE(user,'') ILIKE ? OR "
            "COALESCE(src_ip,'') ILIKE ? OR COALESCE(event_id,'') ILIKE ?)"
        )
        params.extend([like] * 6)
    if criteria.get("source"):
        clauses.append("lower(COALESCE(source,'')) LIKE lower(?)")
        params.append(str(criteria["source"]).strip())
    if criteria.get("tool"):
        clauses.append("lower(COALESCE(tool,'')) = lower(?)")
        params.append(str(criteria["tool"]).strip())
    if criteria.get("event_id"):
        clauses.append("lower(COALESCE(event_id,'')) = lower(?)")
        params.append(str(criteria["event_id"]).strip())
    if criteria.get("level"):
        clauses.append("lower(COALESCE(level,'')) = lower(?)")
        params.append(str(criteria["level"]).strip())
    if criteria.get("flagged") in (True, "1", 1, "true", "yes"):
        ids = sorted(int(x) for x in (flagged_keys or {}).keys())
        if not ids:
            clauses.append("FALSE")
        else:
            ph = ",".join("?" for _ in ids)
            clauses.append(f"id IN ({ph})")
            params.extend(ids)
    return (" AND ".join(clauses) if clauses else "TRUE"), params


def freeform_resolve_event_ids(case_id, event_ids=None, criteria=None, max_events=50000):
    ensure_db(case_id)
    max_events = max(1, min(int(max_events or 50000), 200000))
    if event_ids is not None:
        try:
            ids = [int(x) for x in event_ids][:5000]
        except Exception:
            ids = []
        if not ids:
            return []
        con = duckdb.connect(str(db_path(case_id)), read_only=True)
        try:
            ph = ",".join("?" for _ in ids)
            extra = " AND " + _ts_valid_sql("timestamp") if getattr(config, "IGNORE_EPOCH_DATES", True) else ""
            return [int(r[0]) for r in con.execute(
                f"SELECT id FROM events WHERE id IN ({ph}){extra} ORDER BY timestamp NULLS LAST, id", ids
            ).fetchall()]
        finally:
            con.close()
    where, params = _freeform_criteria_sql(criteria, flagged_keys=flagged_map(case_id))
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        return [int(r[0]) for r in con.execute(
            f"SELECT id FROM events WHERE {where} ORDER BY timestamp NULLS LAST, id LIMIT ?",
            params + [max_events],
        ).fetchall()]
    finally:
        con.close()


def _freeform_insert_membership(con, session_id, event_ids):
    ids = [int(x) for x in event_ids]
    if not ids:
        return 0
    existing = {int(r[0]) for r in con.execute(
        "SELECT event_id FROM llm_session_events WHERE session_id=?", [int(session_id)]
    ).fetchall()}
    ph = ",".join("?" for _ in ids)
    valid = {int(r[0]) for r in con.execute(
        f"SELECT id FROM events WHERE id IN ({ph})", ids
    ).fetchall()}
    new_ids = sorted(valid - existing)
    if new_ids:
        df = pd.DataFrame({"session_id": [int(session_id)] * len(new_ids), "event_id": new_ids})
        con.register("_new_sess_events", df)
        con.execute("INSERT INTO llm_session_events SELECT session_id, event_id FROM _new_sess_events")
        con.unregister("_new_sess_events")
    return len(new_ids)


def freeform_create_session(case_id, label="", description="", dropzone_id=None):
    ensure_db(case_id)
    if dropzone_id is None:
        dzs = db.list_dropzones(case_id)
        dropzone_id = dzs[0]["id"] if dzs else 0
    con = duckdb.connect(str(db_path(case_id)))
    try:
        sid = int(con.execute("SELECT COALESCE(MAX(session_id),0)+1 FROM llm_sessions").fetchall()[0][0])
        con.execute(
            "INSERT INTO llm_sessions(session_id, dropzone_id, user, users, host, event_count, source_ips, tools, "
            "sources, flagged_count, llm_label, description, llm_summary, llm_actions, sort_order, created_at) "
            "VALUES (?, ?, '', '', '', 0, '', '', '', 0, ?, ?, '', '[]', ?, ?)",
            [sid, int(dropzone_id), str(label or "")[:200], str(description or "")[:1000], sid, db.now()],
        )
        return sid
    finally:
        con.close()


def freeform_session_exists(case_id, session_id):
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        return bool(con.execute("SELECT 1 FROM llm_sessions WHERE session_id=?", [int(session_id)]).fetchall())
    finally:
        con.close()


def freeform_add_event_ids(case_id, session_id, event_ids):
    ensure_db(case_id)
    if not freeform_session_exists(case_id, session_id):
        raise ValueError(f"Session {session_id} not found")
    con = duckdb.connect(str(db_path(case_id)))
    try:
        n = _freeform_insert_membership(con, session_id, event_ids)
        total = int(con.execute(
            "SELECT COUNT(*) FROM llm_session_events WHERE session_id=?", [int(session_id)]
        ).fetchall()[0][0])
        return {"session_id": int(session_id), "added": n, "total_events": total}
    finally:
        con.close()


def freeform_add_filter(case_id, session_id, criteria, max_events=50000):
    ids = freeform_resolve_event_ids(case_id, criteria=criteria, max_events=max_events)
    res = freeform_add_event_ids(case_id, session_id, ids)
    res["matched"] = len(ids)
    return res


def freeform_remove_events(case_id, session_id, event_ids):
    ensure_db(case_id)
    ids = [int(x) for x in (event_ids or [])]
    if not ids:
        return {"session_id": int(session_id), "removed": 0}
    con = duckdb.connect(str(db_path(case_id)))
    try:
        ph = ",".join("?" for _ in ids)
        con.execute(f"DELETE FROM llm_session_events WHERE session_id=? AND event_id IN ({ph})",
                    [int(session_id)] + ids)
        total = int(con.execute(
            "SELECT COUNT(*) FROM llm_session_events WHERE session_id=?", [int(session_id)]
        ).fetchall()[0][0])
        return {"session_id": int(session_id), "removed": len(ids), "total_events": total}
    finally:
        con.close()


def freeform_delete_session(case_id, session_id):
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)))
    try:
        con.execute("DELETE FROM llm_session_events WHERE session_id=?", [int(session_id)])
        con.execute("DELETE FROM llm_sessions WHERE session_id=?", [int(session_id)])
        return {"session_id": int(session_id), "deleted": True}
    finally:
        con.close()


def freeform_update_session(case_id, session_id, label=None, summary=None, actions=None):
    ensure_db(case_id)
    if not freeform_session_exists(case_id, session_id):
        raise ValueError(f"Session {session_id} not found")
    con = duckdb.connect(str(db_path(case_id)))
    try:
        sets = []
        params = []
        if label is not None:
            sets.append("llm_label=?"); params.append(str(label)[:200])
        if summary is not None:
            sets.append("llm_summary=?"); params.append(str(summary)[:1000])
        if actions is not None:
            if isinstance(actions, list):
                acts = [str(a).strip()[:160] for a in actions if str(a).strip()][:6]
            else:
                acts = []
            sets.append("llm_actions=?"); params.append(json.dumps(acts))
        if sets:
            params.append(int(session_id))
            con.execute(f"UPDATE llm_sessions SET {', '.join(sets)} WHERE session_id=?", params)
        return {"session_id": int(session_id), "updated": True}
    finally:
        con.close()


def freeform_list_sessions(case_id):
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        cols = "session_id, llm_label, event_count"
        rows = con.execute(
            "SELECT s.session_id, s.llm_label, COUNT(m.event_id) AS event_count "
            "FROM llm_sessions s LEFT JOIN llm_session_events m ON m.session_id=s.session_id "
            "GROUP BY s.session_id, s.llm_label ORDER BY s.session_id"
        ).fetchall()
        return [{"session_id": int(r[0]), "label": r[1] or "", "event_count": int(r[2] or 0)} for r in rows]
    finally:
        con.close()


def freeform_flag_events(case_id, event_ids=None, criteria=None, severity="medium",
                         title="Session agent flag", rationale="", session_id=None, max_events=50000):
    ensure_db(case_id)
    sev = str(severity or "medium").lower()
    if sev not in SEVERITIES:
        raise ValueError(f"severity must be one of {list(SEVERITIES)}")
    ids = freeform_resolve_event_ids(case_id, event_ids=event_ids, criteria=criteria, max_events=max_events)
    if not ids:
        return {"flagged": 0, "reason": "no matching events"}
    con = duckdb.connect(str(db_path(case_id)))
    try:
        existing = set()
        ph = ",".join("?" for _ in ids)
        rows = con.execute(
            f"SELECT event_id FROM event_flags WHERE method='llm_freeform' AND lower(title)=lower(?) "
            f"AND event_id IN ({ph})", [str(title)[:200]] + ids
        ).fetchall()
        existing = {int(r[0]) for r in rows}
        new_ids = [i for i in ids if i not in existing]
        if not new_ids:
            return {"flagged": 0, "existing": len(existing), "session_id": session_id}
        base = int(con.execute("SELECT COALESCE(MAX(flag_id),0) FROM event_flags").fetchall()[0][0])
        now = db.now()
        df = pd.DataFrame({
            "flag_id": [base + i + 1 for i in range(len(new_ids))],
            "session_id": [int(session_id) if session_id is not None else None] * len(new_ids),
            "event_id": new_ids,
            "severity": [sev] * len(new_ids),
            "title": [str(title)[:200]] * len(new_ids),
            "rationale": [str(rationale)[:1000]] * len(new_ids),
            "method": ["llm_freeform"] * len(new_ids),
            "created_at": [now] * len(new_ids),
        })
        con.register("_new_flags", df)
        con.execute("INSERT INTO event_flags SELECT * FROM _new_flags")
        con.unregister("_new_flags")
        return {"flagged": len(new_ids), "existing": len(existing), "session_id": session_id, "severity": sev}
    finally:
        con.close()


def get_freeform_sessions(case_id, dropzone_id=None):
    if not db_path(case_id).exists():
        return []
    ensure_db(case_id)
    con = duckdb.connect(str(db_path(case_id)), read_only=True)
    try:
        where, params = "", []
        if dropzone_id is not None:
            where = " WHERE dropzone_id=?"
            params = [int(dropzone_id)]
        rows = con.execute(
            "SELECT session_id, dropzone_id, user, users, host, start_ts, end_ts, duration_s, event_count, "
            "source_ips, tools, sources, flagged_count, llm_label, llm_summary, llm_actions "
            "FROM llm_sessions" + where + " ORDER BY start_ts NULLS LAST, session_id", params
        ).fetchall()
        cols = [d[0] for d in con.description]
        out = []
        for r in rows:
            d = dict(zip(cols, r))
            for k in ("start_ts", "end_ts"):
                if d.get(k) is not None:
                    d[k] = str(d[k])
            d["users"] = d.get("users") or d.get("user") or ""
            out.append(d)
        return out
    finally:
        con.close()


def freeform_finalize(case_id, dropzone_id=None):
    """Compute aggregates from membership, then LLM-summarize all freeform sessions."""
    if not db_path(case_id).exists():
        return 0
    ensure_db(case_id)
    fmap = flagged_map(case_id)
    flag_ids = sorted(int(x) for x in fmap.keys()) or [-1]
    primary = _primary_hosts(case_id, dropzone_id)
    ph_rows = [{"dropzone_id": int(k), "primary_host": v} for k, v in primary.items()]
    ph_df = pd.DataFrame(ph_rows) if ph_rows else pd.DataFrame([{"dropzone_id": 0, "primary_host": ""}])
    con = duckdb.connect(str(db_path(case_id)))
    try:
        con.register("_flag_df", pd.DataFrame({"id": flag_ids}))
        con.register("_ph_df", ph_df)
        con.execute("CREATE OR REPLACE TEMP TABLE _flag_ids AS SELECT DISTINCT id FROM _flag_df")
        con.execute("CREATE OR REPLACE TEMP TABLE _ph AS SELECT DISTINCT dropzone_id, primary_host FROM _ph_df")
        rows = con.execute(f"""
            SELECT s.session_id, s.dropzone_id, s.llm_label, s.description, s.llm_summary, s.llm_actions,
                   COUNT(e.id) AS event_count, MIN(e.timestamp) AS start_ts, MAX(e.timestamp) AS end_ts,
                   COALESCE(string_agg(DISTINCT NULLIF(TRIM(split_part(e.user, chr(92), -1)),''), ', '), '') AS users,
                   COALESCE(string_agg(DISTINCT NULLIF(COALESCE(NULLIF(TRIM(e.host),''), NULLIF(TRIM(ph.primary_host),''), ''),''), ', '), '') AS hosts,
                   COALESCE(string_agg(DISTINCT NULLIF(e.source,''), ', '), '') AS sources,
                   COALESCE(string_agg(DISTINCT NULLIF(e.tool,''), ', '), '') AS tools,
                   COALESCE(string_agg(DISTINCT NULLIF(e.src_ip,''), ', '), '') AS ips,
                   SUM(CASE WHEN f.id IS NOT NULL THEN 1 ELSE 0 END) AS flagged_count
            FROM llm_sessions s
            LEFT JOIN llm_session_events m ON m.session_id=s.session_id
            LEFT JOIN events e ON e.id=m.event_id AND {_ts_valid_sql("e.timestamp")}
            LEFT JOIN _ph ph ON e.dropzone_id=ph.dropzone_id
            LEFT JOIN _flag_ids f ON f.id=e.id
            GROUP BY s.session_id, s.dropzone_id, s.llm_label, s.description, s.llm_summary, s.llm_actions
            ORDER BY start_ts NULLS LAST, s.session_id
        """).fetchall()
        cols = [d[0] for d in con.description]
        sessions = []
        for r in rows:
            d = dict(zip(cols, r))
            if not d.get("event_count"):
                con.execute("DELETE FROM llm_session_events WHERE session_id=?", [int(d["session_id"])])
                con.execute("DELETE FROM llm_sessions WHERE session_id=?", [int(d["session_id"])])
                continue
            users = [x.strip() for x in str(d.get("users") or "").split(",") if x.strip()]
            user = _primary_user(users) or (users[0] if users else "")
            start, end = d.get("start_ts"), d.get("end_ts")
            dur = round((end - start).total_seconds(), 3) if start and end else 0.0
            d.update({
                "user": user, "users": ", ".join(sorted(users)), "host": str(d.get("hosts") or ""),
                "users_list": users, "start": str(start) if start else "",
                "duration_s": dur, "event_count": int(d.get("event_count") or 0),
                "flagged_count": int(d.get("flagged_count") or 0),
            })
            con.execute(
                "UPDATE llm_sessions SET user=?, users=?, host=?, start_ts=CAST(? AS TIMESTAMP), end_ts=CAST(? AS TIMESTAMP), "
                "duration_s=?, event_count=?, source_ips=?, tools=?, sources=?, flagged_count=?, sort_order=? "
                "WHERE session_id=?",
                [d["user"], d["users"], d["host"],
                 str(start)[:26] if start else None, str(end)[:26] if end else None,
                 dur, d["event_count"], d.get("ips") or "", d.get("tools") or "", d.get("sources") or "",
                 d["flagged_count"], int(d["session_id"]), int(d["session_id"])],
            )
            sessions.append(d)
        con.unregister("_flag_df")
        con.unregister("_ph_df")
    finally:
        con.close()

    # Summarize every final freeform session from its membership events.
    todo = list(sessions)
    if todo:
        # Load sample events per session.
        con = duckdb.connect(str(db_path(case_id)), read_only=True)
        samples = {}
        try:
            for s in todo:
                try:
                    rs = con.execute(f"""
                        WITH x AS (
                            SELECT e.timestamp, e.tool, e.source, e.event_id, e.level, e.user, e.host,
                                   e.src_ip, e.message,
                                   row_number() OVER (ORDER BY e.timestamp, e.id) rn,
                                   count(*) OVER () n
                            FROM llm_session_events m JOIN events e ON e.id=m.event_id
                            WHERE m.session_id=? AND {_ts_valid_sql("e.timestamp")}
                        )
                        SELECT timestamp, tool, source, event_id, level, user, host, src_ip, message
                        FROM x WHERE n <= 24 OR rn = 1 OR rn = n
                           OR (rn % GREATEST(1, CAST(FLOOR(n / 12.0) AS BIGINT))) = 0
                        ORDER BY timestamp, rn LIMIT 16
                    """, [int(s["session_id"])]).fetchall()
                    cols = [d[0] for d in con.description]
                    evs = []
                    for r in rs:
                        ed = dict(zip(cols, r))
                        ed["timestamp"] = str(ed.get("timestamp"))
                        ed["message"] = str(ed.get("message") or "")[:300]
                        evs.append(ed)
                    samples[s["session_id"]] = evs
                except Exception:
                    samples[s["session_id"]] = []
        finally:
            con.close()
        case = db.get_case(case_id) or {}
        for start in range(0, len(todo), 8):
            batch = todo[start:start + 8]
            payload = []
            for s in batch:
                payload.append({
                    "session_id": s["session_id"], "label_hint": s.get("llm_label") or "",
                    "description_hint": s.get("description") or "",
                    "user": s.get("user") or "", "users": s.get("users") or "", "host": s.get("host") or "",
                    "start": s.get("start") or "", "end": str(s.get("end_ts") or ""),
                    "event_count": s.get("event_count"), "flagged_count": s.get("flagged_count"),
                    "source_ips": s.get("ips") or "", "sources": (s.get("sources") or "")[:200],
                    "sample_events": [
                        {"ts": e.get("timestamp"), "source": e.get("source"), "event_id": e.get("event_id"),
                         "level": e.get("level"), "message": e.get("message")}
                        for e in samples.get(s["session_id"], [])
                    ],
                })
            prompt = (
                "You are writing the final summary of a freeform forensic session timeline. For each session in the JSON array, "
                "return: 'label' (short 3-8 word title; keep label_hint if it is already good), 'summary' (1-2 factual sentences "
                "describing what happened, including users/hosts/duration and key outcome; description_hint is only an initial note, "
                "verify it against sample_events), and 'actions' (array of 2-4 short concrete action bullets). "
                "Use only supplied data; do not invent facts. Reply ONLY with a JSON array: "
                "[{\"session_id\": <int>, \"label\": \"...\", \"summary\": \"...\", \"actions\": [\"...\"]}].\n"
                f"Case: {case.get('id')} - {case.get('title')}\nSessions:\n{json.dumps(payload, default=str)[:18000]}"
            )
            try:
                resp = llm.chat(
                    case_id,
                    [{"role": "system", "content": "You summarize forensic session timelines. Output strict JSON only."},
                     {"role": "user", "content": prompt}],
                    model=config.SESSION_LLM_MODEL, max_tokens=config.SESSION_LLM_MAX_TOKENS,
                    timeout=120, retries=1,
                )
                text = llm.text_of(resp).strip()
                m = re.search(r"\[.*\]", text, re.S)
                if not m:
                    continue
                parsed = json.loads(m.group(0))
                con = duckdb.connect(str(db_path(case_id)))
                try:
                    for item in parsed:
                        try:
                            sid = int(item.get("session_id"))
                            label = str(item.get("label") or "")[:200]
                            summ = str(item.get("summary") or "")[:1000]
                            acts = item.get("actions") if isinstance(item.get("actions"), list) else []
                            acts = [str(a).strip()[:160] for a in acts if str(a).strip()][:6]
                            con.execute(
                                "UPDATE llm_sessions SET llm_label=COALESCE(NULLIF(llm_label,''), ?), "
                                "llm_summary=?, llm_actions=? WHERE session_id=?",
                                [label, summ, json.dumps(acts), sid],
                            )
                        except Exception:
                            continue
                finally:
                    con.close()
            except Exception:
                continue
    return len(sessions)
