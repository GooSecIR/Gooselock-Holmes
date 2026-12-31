import fcntl
import hashlib
import json
import re
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import bleach
import markdown as md
from markupsafe import Markup

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import actions, agent_calls, chat, config, db, process_graph, runner, timeline

app = FastAPI(
    title="Gooselock Holmes",
    description="Honk-driven LLM-first DFIR orchestration platform with agent chats, action timelines, and Docker tool runs.",
)
APP_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


def human_size(n):
    try:
        n = float(n or 0)
    except Exception:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def short_hash(s):
    return (s or "")[:12]


def pretty_json(value):
    """Pretty-print JSON strings for human display (like `| jq`). Falls back to raw text."""
    if value is None:
        return ""
    if isinstance(value, (dict, list, int, float, bool)):
        try:
            return json.dumps(value, indent=2, ensure_ascii=False)
        except Exception:
            return str(value)
    s = str(value).strip()
    if not s:
        return ""
    try:
        return json.dumps(json.loads(s), indent=2, ensure_ascii=False)
    except Exception:
        return str(value)


def parse_json(value, default=None):
    try:
        return json.loads(value) if value else (default if default is not None else {})
    except Exception:
        return default if default is not None else {}


MD_TAGS = [
    "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6",
    "ul", "ol", "li", "strong", "em", "b", "i", "del", "code", "pre", "blockquote",
    "table", "thead", "tbody", "tr", "th", "td", "a", "span",
]
MD_ATTRS = {"a": ["href", "title"], "th": ["align"], "td": ["align"], "code": ["class"]}


def compact_markdown(text):
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = "\n".join(line.rstrip() for line in text.split("\n"))
    text = re.sub(r"\n{3,}", "\n\n", text)
    item = r"(?m)(^[ \t]*(?:[-*+]|\d+\.)[^\n]*)\n[ \t]*\n(?=[ \t]*(?:[-*+]|\d+\.))"
    for _ in range(4):
        text, n = re.subn(item, r"\1\n", text)
        if not n:
            break
    return text.strip()


def render_markdown(value, preserve_lines=False):
    if not value:
        return ""
    text = compact_markdown(value)
    try:
        exts = ["extra", "sane_lists"] + (["nl2br"] if preserve_lines else [])
        html = md.markdown(text, extensions=exts)
        html = bleach.clean(html, tags=MD_TAGS, attributes=MD_ATTRS,
                            protocols=["http", "https", "mailto"], strip=True)
        return Markup(html)
    except Exception:
        return Markup(bleach.clean(f"<p>{bleach.linkify(text)}</p>", tags=MD_TAGS, attributes=MD_ATTRS))


def render_finding_markdown(value):
    return render_markdown(value, preserve_lines=True)


templates.env.filters["pretty_json"] = pretty_json
templates.env.filters["parse_json"] = parse_json
templates.env.filters["markdown"] = render_markdown
templates.env.filters["finding_markdown"] = render_finding_markdown
templates.env.globals["human_size"] = human_size
templates.env.globals["short_hash"] = short_hash
templates.env.globals["llm_model"] = config.LLM_MODEL
templates.env.globals["session_gap"] = config.SESSION_GAP_MINUTES
templates.env.globals["freeform_max_steps"] = config.SESSION_FREEFORM_MAX_STEPS
templates.env.globals["thor_label"] = config.THOR_LABEL


# ---------------------------------------------------------------------------
# Tabulator remote table helpers / JSON APIs
# ---------------------------------------------------------------------------

def _qint(request, name, default, minimum=1, maximum=1000):
    try:
        val = int(request.query_params.get(name, default))
    except Exception:
        return default
    return max(minimum, min(maximum, val))


def _parse_sorters(request, allowed, default):
    raw = request.query_params.get("sorters")
    out = []
    if raw:
        try:
            arr = json.loads(raw)
        except Exception:
            arr = []
        if isinstance(arr, dict):
            arr = [arr]
        if isinstance(arr, list):
            for s in arr:
                if not isinstance(s, dict):
                    continue
                f = s.get("field")
                d = str(s.get("dir") or s.get("direction") or "asc").lower()
                if f in allowed:
                    out.append(f"{allowed[f]} {'DESC' if d.startswith('desc') else 'ASC'}")
    if not out:
        for f, d in default:
            if f in allowed:
                out.append(f"{allowed[f]} {'DESC' if str(d).lower().startswith('desc') else 'ASC'}")
    return out


def _parse_filters(request):
    raw = request.query_params.get("filters")
    if not raw:
        return []
    try:
        arr = json.loads(raw)
    except Exception:
        return []
    if isinstance(arr, dict):
        arr = [arr]
    out = []
    if isinstance(arr, list):
        for f in arr:
            if isinstance(f, dict) and f.get("field") and f.get("value") not in (None, ""):
                out.append({"field": str(f["field"]),
                            "type": str(f.get("type") or "like").lower(),
                            "value": str(f.get("value"))})
    return out


def _filter_sql(filters, colmap):
    clauses = []
    params = []
    for f in filters:
        spec = colmap.get(f["field"])
        if not spec:
            continue
        col, kind = spec if isinstance(spec, tuple) else (spec, "text")
        typ = f["type"]
        val = f["value"]
        if typ in ("like", "contains", "search"):
            clauses.append(f"LOWER(CAST({col} AS VARCHAR)) LIKE LOWER(?)")
            params.append(f"%{val}%")
        elif typ == "starts":
            clauses.append(f"LOWER(CAST({col} AS VARCHAR)) LIKE LOWER(?)")
            params.append(f"{val}%")
        elif typ == "ends":
            clauses.append(f"LOWER(CAST({col} AS VARCHAR)) LIKE LOWER(?)")
            params.append(f"%{val}")
        elif typ in ("=", "=="):
            clauses.append(f"CAST({col} AS VARCHAR) = ?")
            params.append(val)
        elif typ == "!=":
            clauses.append(f"CAST({col} AS VARCHAR) <> ?")
            params.append(val)
        elif typ in ("<", ">", "<=", ">="):
            if kind == "num":
                try:
                    fv = float(val)
                    clauses.append(f"{col} {typ} ?")
                    params.append(fv)
                except Exception:
                    pass
            else:
                clauses.append(f"CAST({col} AS VARCHAR) {typ} ?")
                params.append(val)
        else:
            clauses.append(f"LOWER(CAST({col} AS VARCHAR)) LIKE LOWER(?)")
            params.append(f"%{val}%")
    return clauses, params


def _table_response(rows, total, page, size):
    pages = max(1, (total + size - 1) // size) if size else 1
    return JSONResponse({"data": rows, "last_page": pages, "last_row": total, "total": total,
                         "page": page, "size": size})


@app.get("/api/cases")
def api_cases(request: Request):
    page = _qint(request, "page", 1)
    size = _qint(request, "size", 50, 1, 500)
    filters = _parse_filters(request)
    base = (
        "SELECT c.id, c.title, c.status, c.created_at, "
        "(SELECT COUNT(*) FROM dropzones d WHERE d.case_id=c.id) AS dz_count, "
        "(SELECT COUNT(*) FROM findings f WHERE f.case_id=c.id AND COALESCE(f.status,'active')='active') AS finding_count, "
        "(SELECT r.tool FROM runs r WHERE r.case_id=c.id AND r.status='running' ORDER BY r.id DESC LIMIT 1) AS current_tool, "
        "(SELECT r.origin FROM runs r WHERE r.case_id=c.id AND r.status='running' ORDER BY r.id DESC LIMIT 1) AS current_origin, "
        "(SELECT j.type FROM jobs j WHERE j.case_id=c.id AND j.status='running' ORDER BY j.id DESC LIMIT 1) AS active_job "
        "FROM cases c"
    )
    colmap = {
        "id": ("t.id", "num"), "title": ("t.title", "text"), "status": ("t.status", "text"),
        "dz_count": ("t.dz_count", "num"), "finding_count": ("t.finding_count", "num"),
        "created_at": ("t.created_at", "text"),
    }
    clauses, params = _filter_sql(filters, colmap)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sortmap = {"id": "t.id", "title": "t.title", "status": "t.status", "created_at": "t.created_at",
               "dz_count": "t.dz_count", "finding_count": "t.finding_count"}
    order = ", ".join(_parse_sorters(request, sortmap, [("id", "DESC")]))
    with db.connect() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM ({base}) t{where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT t.id, t.title, t.status, t.created_at, t.dz_count, t.finding_count, "
            f"t.current_tool, t.current_origin, t.active_job "
            f"FROM ({base}) t{where} ORDER BY {order} LIMIT ? OFFSET ?",
            params + [size, (page - 1) * size],
        ).fetchall()
    return _table_response([dict(r) for r in rows], total, page, size)


def _evidence_scope(case_id, scope):
    run7 = [r["id"] for r in db.query("SELECT id FROM runs WHERE case_id=? AND tool IN ('7z','wpress')", (case_id,))]
    clauses = ["case_id = ?"]
    params = [case_id]
    ext_vals = [f"run:{rid}" for rid in run7]
    src_vals = ["upload"] + ext_vals
    ph = ",".join("?" for _ in src_vals)
    if scope == "extracted":
        if ext_vals:
            eph = ",".join("?" for _ in ext_vals)
            clauses.append(f"source IN ({eph})")
            params.extend(ext_vals)
        else:
            clauses.append("FALSE")
    elif scope == "source":
        clauses.append(f"source IN ({ph})")
        params.extend(src_vals)
    elif scope == "derived":
        clauses.append(f"NOT (source IN ({ph}))")
        params.extend(src_vals)
    return clauses, params


@app.get("/api/cases/{case_id}/evidence/summary")
def api_evidence_summary(case_id: str, request: Request):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    scope = (request.query_params.get("scope") or "source").lower()
    if scope not in ("extracted", "source", "derived", "all"):
        scope = "source"
    clauses, params = _evidence_scope(case_id, scope)
    with db.connect() as conn:
        rows = conn.execute(
            f"SELECT kind, COUNT(*) AS c, COALESCE(SUM(size),0) AS sz FROM artifacts "
            f"WHERE {' AND '.join(clauses)} GROUP BY kind ORDER BY c DESC", params
        ).fetchall()
    kinds = [{"kind": r["kind"] or "unknown", "count": r["c"], "size": r["sz"]} for r in rows]
    return JSONResponse({"scope": scope, "total": sum(k["count"] for k in kinds), "kinds": kinds})


@app.get("/api/cases/{case_id}/evidence")
def api_evidence(case_id: str, request: Request):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    page = _qint(request, "page", 1)
    size = _qint(request, "size", 50, 1, 500)
    scope = (request.query_params.get("scope") or "source").lower()
    if scope not in ("extracted", "source", "derived", "all"):
        scope = "source"
    kind = (request.query_params.get("kind") or "").strip()
    include_unknown = str(request.query_params.get("include_unknown", "0")).lower() in ("1", "true", "yes", "on")
    filters = _parse_filters(request)
    clauses, params = _evidence_scope(case_id, scope)
    if kind and kind != "__all__":
        clauses.append("kind = ?")
        params.append(kind)
    elif not include_unknown:
        clauses.append("COALESCE(kind,'') <> ?")
        params.append("unknown")
    colmap = {
        "id": ("id", "num"),
        "kind": ("kind", "text"),
        "path": ("COALESCE(path,'') || ' ' || COALESCE(name,'')", "text"),
        "size": ("size", "num"),
        "source": ("source", "text"),
        "sha256": ("sha256", "text"),
    }
    fclauses, fparams = _filter_sql(filters, colmap)
    clauses.extend(fclauses)
    params.extend(fparams)
    where = " WHERE " + " AND ".join(clauses)
    sortmap = {"id": "id", "kind": "kind", "path": "path || ' ' || name", "size": "size",
               "source": "source", "sha256": "sha256"}
    order = ", ".join(_parse_sorters(request, sortmap, [("path", "ASC"), ("id", "ASC")]))
    with db.connect() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM artifacts{where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT id, case_id, dropzone_id, path, name, kind, sha256, size, source, parent_id, created_at "
            f"FROM artifacts{where} ORDER BY {order} LIMIT ? OFFSET ?",
            params + [size, (page - 1) * size],
        ).fetchall()
    run_tools = {r["id"]: r["tool"] for r in db.query("SELECT id, tool FROM runs WHERE case_id=?", (case_id,))}

    def origin_label(src):
        src = src or ""
        if src == "upload":
            return "upload"
        if src.startswith("run:"):
            try:
                rid = int(src.split(":", 1)[1])
            except Exception:
                return src
            return f"{run_tools.get(rid, 'run')} run {rid}"
        return src

    out = []
    for r in rows:
        d = dict(r)
        src = d.get("source") or ""
        d["origin"] = origin_label(src)
        path = d.get("path") or ""
        m = re.match(r"^output/run_\d+/extracted/(.*)$", path)
        d["display_path"] = m.group(1) if m else path
        out.append(d)
    return _table_response(out, total, page, size)


@app.get("/api/cases/{case_id}/timeline")
def api_timeline(case_id: str, request: Request):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    page = _qint(request, "page", 1)
    size = _qint(request, "size", 100, 1, 500)
    view = (request.query_params.get("view") or config.DEFAULT_TIMELINE_VIEW).lower()
    if view not in ("ai", "detections", "all"):
        view = config.DEFAULT_TIMELINE_VIEW
    if view not in ("ai", "detections", "all"):
        view = "ai"
    q = request.query_params.get("q") or ""
    host = request.query_params.get("host") or None
    user = request.query_params.get("user") or None
    start = request.query_params.get("start") or None
    end = request.query_params.get("end") or None
    tool = (request.query_params.get("tool") or "").strip() or None
    session_set = (request.query_params.get("session_set") or "").strip().lower()
    session_id_raw = (request.query_params.get("session_id") or "").strip()
    ignore_epoch = str(request.query_params.get("ignore_epoch", "0")).lower() in ("1", "true", "yes", "on")
    if not timeline.db_path(case_id).exists():
        return _table_response([], 0, page, size)
    timeline.ensure_db(case_id)
    fmap = timeline.flagged_map(case_id)
    flagged = set(fmap.keys()) if view == "ai" else None
    filters = _parse_filters(request)
    where, params = timeline._where(q, flagged, host, user, start, end, ignore_epoch=ignore_epoch)
    if view == "detections":
        clause = ("(lower(coalesce(tool,'')) IN ('chainsaw','hayabusa','thor-lite') "
                  "OR lower(coalesce(level,'')) IN ('high','critical'))")
        where = (where + " AND " + clause) if where else " WHERE " + clause
    if tool:
        clause = "lower(coalesce(tool,'')) = lower(?)"
        where = (where + " AND " + clause) if where else " WHERE " + clause
        params = params + [tool]
    if session_set == "freeform" and session_id_raw:
        try:
            sid = int(session_id_raw)
            clause = "id IN (SELECT event_id FROM llm_session_events WHERE session_id = ?)"
            where = (where + " AND " + clause) if where else " WHERE " + clause
            params = params + [sid]
        except Exception:
            pass
    colmap = {
        "id": ("id", "num"), "timestamp": ("timestamp", "text"), "source": ("source", "text"),
        "tool": ("tool", "text"), "host": ("host", "text"), "user": ("user", "text"),
        "src_ip": ("src_ip", "text"), "event_id": ("event_id", "text"), "level": ("level", "text"),
        "message": ("message", "text"),
    }
    fclauses, fparams = _filter_sql(filters, colmap)
    if fclauses:
        where = (where + " AND " + " AND ".join(fclauses)) if where else " WHERE " + " AND ".join(fclauses)
        params = params + fparams
    sortmap = {"id": "id", "timestamp": "timestamp", "source": "source", "tool": "tool", "host": "host",
               "user": "user", "src_ip": "src_ip", "event_id": "event_id", "level": "level",
               "message": "message"}
    order = ", ".join(_parse_sorters(request, sortmap, [("timestamp", "ASC"), ("id", "ASC")]))
    import duckdb
    con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
    try:
        total = con.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchall()[0][0]
        rows = con.execute(
            f"SELECT id, timestamp, timestamp_raw, source, tool, host, user, src_ip, event_id, level, "
            f"message, artifact_id, run_id FROM events{where} ORDER BY {order} LIMIT ? OFFSET ?",
            params + [size, (page - 1) * size],
        ).fetchall()
        cols = [d[0] for d in con.description]
    finally:
        con.close()
    out = []
    for r in rows:
        d = dict(zip(cols, r))
        if d.get("timestamp") is not None:
            d["timestamp"] = str(d["timestamp"])
        fd = fmap.get(d["id"])
        d["flags"] = fd.get("flags", []) if fd else []
        if fd:
            d["finding"] = f"{fd['severity'].upper()} — {fd['title']}"
            d["finding_severity"] = fd["severity"]
            d["finding_title"] = fd["title"]
            d["finding_rationale"] = fd.get("rationale") or ""
        else:
            d["finding"] = ""
            d["finding_severity"] = ""
            d["finding_title"] = ""
            d["finding_rationale"] = ""
        out.append(d)
    return _table_response(out, total, page, size)


@app.get("/api/cases/{case_id}/events/{event_id}")
def api_event_detail(case_id: str, event_id: int):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not timeline.db_path(case_id).exists():
        return JSONResponse({"error": "Event not found"}, status_code=404)
    timeline.ensure_db(case_id)
    import duckdb
    con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
    try:
        rows = con.execute(
            "SELECT id, timestamp, timestamp_raw, source, tool, host, user, src_ip, event_id, level, "
            "message, raw, artifact_id, run_id, dropzone_id FROM events WHERE id=?", [int(event_id)]
        ).fetchall()
        cols = [d[0] for d in con.description]
    finally:
        con.close()
    if not rows:
        return JSONResponse({"error": "Event not found"}, status_code=404)
    d = dict(zip(cols, rows[0]))
    if d.get("timestamp") is not None:
        d["timestamp"] = str(d["timestamp"])
    return JSONResponse(d)


@app.get("/api/cases/{case_id}/sessions")
def api_sessions(case_id: str, request: Request):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    page = _qint(request, "page", 1)
    size = _qint(request, "size", 100, 1, 500)
    session_set = (request.query_params.get("set") or "standard").lower()
    flagged_only = str(request.query_params.get("flagged_only", "0")).lower() in ("1", "true", "yes", "on")
    hide_fs = str(request.query_params.get("hide_fs_only", "1")).lower() in ("1", "true", "yes", "on")
    q = (request.query_params.get("q") or "").strip()
    if not timeline.db_path(case_id).exists():
        return _table_response([], 0, page, size)
    timeline.ensure_db(case_id)

    def to_api_row(d):
        for k in ("start_ts", "end_ts"):
            if d.get(k) is not None:
                d[k] = str(d[k])
        d["llm_label"] = d.get("llm_label") or ""
        d["llm_summary"] = d.get("llm_summary") or ""
        d["users"] = d.get("users") or d.get("user") or ""
        try:
            acts = json.loads(d.get("llm_actions") or "[]")
        except Exception:
            acts = []
        d["actions"] = [str(a) for a in acts if str(a).strip()] if isinstance(acts, list) else []
        d.pop("llm_actions", None)
        return d

    if session_set == "freeform":
        rows = [to_api_row(dict(r)) for r in timeline.get_freeform_sessions(case_id)]
        if flagged_only:
            rows = [d for d in rows if int(d.get("flagged_count") or 0) > 0]
        if q:
            ql = q.lower()
            def hay(d):
                return " ".join(str(d.get(k) or "") for k in (
                    "user", "users", "host", "llm_label", "llm_summary", "llm_actions",
                    "tools", "sources", "source_ips",
                ) + ("actions",)).lower()
            rows = [d for d in rows if ql in hay({**d, "llm_actions": " ".join(d.get("actions") or [])})]
        total = len(rows)
        start_i = (page - 1) * size
        return _table_response(rows[start_i:start_i + size], total, page, size)

    if hide_fs:
        hide_fs_clause = "COALESCE(TRIM(sources), '') <> 'fs'"
    filters = _parse_filters(request)
    import duckdb
    con = None
    try:
        con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
        con.execute("SELECT COUNT(*) FROM sessions").fetchall()
    except Exception:
        if con:
            con.close()
        return _table_response([], 0, page, size)
    clauses = []
    params = []
    if hide_fs:
        clauses.append("COALESCE(TRIM(sources), '') <> 'fs'")
    if flagged_only:
        clauses.append("flagged_count > 0")
    if q:
        like = f"%{q}%"
        clauses.append(
            "(lower(coalesce(user,'')) LIKE lower(?) OR lower(coalesce(users,'')) LIKE lower(?) "
            "OR lower(coalesce(host,'')) LIKE lower(?) "
            "OR lower(coalesce(llm_label,'')) LIKE lower(?) OR lower(coalesce(llm_summary,'')) LIKE lower(?) "
            "OR lower(coalesce(llm_actions,'')) LIKE lower(?) OR lower(coalesce(tools,'')) LIKE lower(?) "
            "OR lower(coalesce(sources,'')) LIKE lower(?) OR lower(coalesce(source_ips,'')) LIKE lower(?))"
        )
        params.extend([like] * 9)
    colmap = {
        "session_id": ("session_id", "num"), "user": ("user", "text"), "users": ("users", "text"),
        "host": ("host", "text"), "start_ts": ("start_ts", "text"), "end_ts": ("end_ts", "text"),
        "duration_s": ("duration_s", "num"), "event_count": ("event_count", "num"),
        "flagged_count": ("flagged_count", "num"), "llm_label": ("llm_label", "text"),
        "llm_summary": ("llm_summary", "text"), "sources": ("sources", "text"),
        "tools": ("tools", "text"), "source_ips": ("source_ips", "text"),
    }
    fclauses, fparams = _filter_sql(filters, colmap)
    clauses.extend(fclauses)
    params.extend(fparams)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sortmap = {"session_id": "session_id", "user": "user", "users": "users", "host": "host",
               "start_ts": "start_ts", "end_ts": "end_ts", "duration_s": "duration_s",
               "event_count": "event_count", "flagged_count": "flagged_count",
               "llm_label": "llm_label", "llm_summary": "llm_summary", "sources": "sources",
               "tools": "tools", "source_ips": "source_ips"}
    raw_sorters = request.query_params.get("sorters")
    if raw_sorters:
        order = ", ".join(_parse_sorters(request, sortmap, [("session_id", "ASC")]))
    else:
        order = ("CASE WHEN COALESCE(llm_summary,'') <> '' THEN 0 ELSE 1 END, "
                 "lower(host), lower(user), start_ts")
    try:
        total = con.execute(f"SELECT COUNT(*) FROM sessions{where}", params).fetchall()[0][0]
        rows = con.execute(
            f"SELECT session_id, dropzone_id, user, users, host, start_ts, end_ts, duration_s, event_count, "
            f"source_ips, tools, sources, flagged_count, llm_label, llm_summary, llm_actions FROM sessions{where} "
            f"ORDER BY {order} LIMIT ? OFFSET ?",
            params + [size, (page - 1) * size],
        ).fetchall()
        cols = [d[0] for d in con.description]
    finally:
        if con:
            con.close()
    out = [to_api_row(dict(zip(cols, r))) for r in rows]
    return _table_response(out, total, page, size)


@app.post("/cases/{case_id}/sessions/build")
def build_freeform_sessions_endpoint(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return JSONResponse({"error": "Case not found"}, status_code=404)
    existing = db.one(
        "SELECT * FROM jobs WHERE case_id=? AND type='session_build' AND status IN ('queued','running') "
        "ORDER BY id DESC LIMIT 1", (case_id,)
    )
    if existing:
        return JSONResponse({"job_id": existing["id"], "status": existing["status"], "already": True})
    dzs = db.list_dropzones(case_id)
    if not dzs:
        return JSONResponse({"error": "No dropzone for case"}, status_code=404)
    jid = db.enqueue_job(case_id, dzs[0]["id"], "session_build")
    return JSONResponse({"job_id": jid, "status": "queued", "already": False})


@app.get("/api/cases/{case_id}/sessions/freeform/status")
def freeform_sessions_status(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return JSONResponse({"error": "Case not found"}, status_code=404)
    job = db.one(
        "SELECT * FROM jobs WHERE case_id=? AND type='session_build' ORDER BY id DESC LIMIT 1", (case_id,)
    )
    try:
        n_sessions = len(timeline.get_freeform_sessions(case_id)) if timeline.db_path(case_id).exists() else 0
    except Exception:
        n_sessions = 0
    if not job:
        return JSONResponse({"status": "none", "job_id": None, "steps": 0, "sessions": n_sessions, "elapsed": ""})
    elapsed = _job_elapsed(job)
    steps = 0
    if job["status"] == "running":
        m = db.one(
            "SELECT extra_json FROM session_build_messages WHERE case_id=? AND job_id=? AND role='assistant' "
            "ORDER BY id DESC LIMIT 1", (case_id, job["id"])
        )
        if m:
            try:
                steps = int((json.loads(m["extra_json"] or "{}")).get("step") or 0)
            except Exception:
                steps = 0
    return JSONResponse({
        "status": job["status"], "job_id": job["id"], "steps": steps,
        "queued_at": job.get("created_at"), "started_at": job.get("started_at"),
        "ended_at": job.get("ended_at"), "error": job.get("error") or "",
        "elapsed": elapsed, "sessions": n_sessions,
    })


@app.on_event("startup")
def startup():
    db.init_db()
    config.ensure_dirs()


@app.get("/", response_class=RedirectResponse)
def root():
    return RedirectResponse("/cases")


@app.get("/cases", response_class=HTMLResponse)
def cases_page(request: Request):
    return templates.TemplateResponse(request, "cases.html", {})


def _duration_between(started_at, ended_at):
    try:
        t0 = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(str(ended_at).replace("Z", "+00:00"))
        if t0.tzinfo is None:
            t0 = t0.replace(tzinfo=timezone.utc)
        if t1.tzinfo is None:
            t1 = t1.replace(tzinfo=timezone.utc)
        sec = max(0, int((t1 - t0).total_seconds()))
        return f"{sec}s" if sec < 60 else f"{sec // 60}m {sec % 60}s"
    except Exception:
        return ""


def _planned_ingest_steps(case_id, dz_id):
    """Planned/remaining per-evidence ingest steps for a dropzone."""
    if not dz_id:
        return []
    try:
        from . import ingest as ingest_mod
        archive_suffixes = ingest_mod.ARCHIVE_SUFFIXES
        windows_kinds = ingest_mod.WINDOWS_KINDS
        evidence_kinds = ingest_mod.EVIDENCE_KINDS
        thor_kinds = ingest_mod.THOR_AUTO_KINDS
    except Exception:
        archive_suffixes = (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz", ".cab", ".wpress")
        windows_kinds = {"evtx", "evtx_legacy", "registry", "mft", "prefetch", "lnk", "ese", "ntds"}
        evidence_kinds = windows_kinds
        thor_kinds = evidence_kinds | {"executable", "web_script", "webshell_candidate", "script"}
    roots = db.list_evidence_roots(case_id, dz_id)
    if not roots:
        return []
    all_runs = db.query(
        "SELECT id,tool,status,evidence_id,params_json FROM runs WHERE case_id=? AND dropzone_id=? AND origin='ingest' ORDER BY id",
        (case_id, dz_id),
    )
    steps = []
    for root in roots:
        eid = root.get("evidence_id") or root["id"]
        ename = root.get("name") or f"evidence #{eid}"
        arts = db.list_evidence_artifacts(dz_id, eid)
        runs = [r for r in all_runs if r.get("evidence_id") == eid]
        by_tool = {}
        for r in runs:
            by_tool.setdefault(r["tool"], []).append(r)

        def has_tool(tool, statuses=("done", "running", "error")):
            return any(r.get("status") in statuses for r in by_tool.get(tool, []))

        def has_extractor():
            return any(has_tool(t) for t in ("7z", "wpress"))


        def has_dissect_op(op, path_substr=None):
            for r in by_tool.get("dissect-fs", []):
                if r.get("status") not in ("done", "running", "error"):
                    continue
                try:
                    prm = json.loads(r.get("params_json") or "{}")
                except Exception:
                    prm = {}
                if prm.get("operation") == op and (path_substr is None or path_substr in str(prm.get("path", "")).lower()):
                    return True
            return False

        content_arts = []
        for a in arts:
            src = a.get("source") or ""
            if src == "upload":
                content_arts.append(a)
            elif src.startswith("run:"):
                try:
                    rid = int(src.split(":", 1)[1])
                except Exception:
                    rid = -1
                run = db.one("SELECT tool FROM runs WHERE id=?", (rid,))
                if run and run["tool"] in ("7z", "wpress"):
                    content_arts.append(a)
        kinds = {a["kind"] for a in content_arts if a["kind"] not in ("archive", "unknown")}
        images = [a for a in arts if a.get("kind") == "disk_image"]
        note = f"evidence #{eid} · {ename}"

        extractor_tool = "wpress" if str(ename).lower().endswith(".wpress") else "7z"
        if root.get("kind") == "archive" and not has_extractor():
            steps.append({"tool": extractor_tool, "label": f"Extract archive ({extractor_tool}) — {ename}", "note": note})

        if images:
            if config.DISSECT_INGEST and not has_dissect_op("tree"):
                steps.append({"tool": "dissect-fs", "label": "Dissect tree summary (image)", "note": note})
            if config.DISSECT_INGEST and not has_tool("dissect-bundle") and not has_tool("dissect"):
                steps.append({"tool": "dissect", "label": "Dissect direct artifact queries", "note": note})
            if config.DISSECT_INGEST and not has_dissect_op("extract", "winevt"):
                steps.append({"tool": "dissect-fs", "label": "Dissect extract EVTX (if Windows image)", "note": note})
            if ((kinds & {"evtx", "evtx_legacy"}) or any(a.get("kind") in ("evtx", "evtx_legacy") for a in arts)) and not has_tool("chainsaw"):
                steps.append({"tool": "chainsaw", "label": "Chainsaw EVTX hunt (scoped)", "note": note})
            if ((kinds & {"evtx", "evtx_legacy"}) or any(a.get("kind") in ("evtx", "evtx_legacy") for a in arts)) and not has_tool("hayabusa"):
                steps.append({"tool": "hayabusa", "label": "Hayabusa EVTX timeline (scoped)", "note": note})
            if config.PLASO_INGEST and not has_tool("plaso"):
                steps.append({"tool": "plaso", "label": "Plaso supertimeline (direct on image)", "note": note})
            if config.THOR_INGEST and not has_tool("thor-lite"):
                steps.append({"tool": "thor-lite", "label": f"{config.THOR_LABEL} over extracted image filesystem", "note": note})
        elif root.get("kind") != "archive" or has_extractor():
            if config.DISSECT_INGEST and not has_dissect_op("tree") and (root.get("kind") == "archive" or has_extractor()):
                steps.append({"tool": "dissect-fs", "label": "Dissect tree summary (directory)", "note": note})
            if (kinds & {"evtx", "evtx_legacy"}) and not has_tool("chainsaw"):
                steps.append({"tool": "chainsaw", "label": "Chainsaw EVTX hunt (scoped)", "note": note})
            if (kinds & {"evtx", "evtx_legacy"}) and not has_tool("hayabusa"):
                steps.append({"tool": "hayabusa", "label": "Hayabusa EVTX timeline (scoped)", "note": note})
            if config.DISSECT_INGEST and config.DISSECT_BUNDLE_INGEST and (kinds & windows_kinds) and not has_tool("dissect-bundle"):
                steps.append({"tool": "dissect-bundle", "label": "Dissect bundle (scoped)", "note": note})
            if config.PLASO_INGEST and (kinds & evidence_kinds) and not has_tool("plaso"):
                steps.append({"tool": "plaso", "label": "Plaso supertimeline (scoped)", "note": note})
            if config.THOR_INGEST and kinds and not has_tool("thor-lite"):
                steps.append({"tool": "thor-lite", "label": f"{config.THOR_LABEL} over detected scan roots", "note": note})
    return steps

def _build_tool_queue(running, queued):
    items = []
    for j in running:
        current = j.get("current_run")
        cur_tool = current["tool"] if current else None
        if j["type"] == "ingest":
            for s in _planned_ingest_steps(j["case_id"], j.get("dropzone_id")):
                if cur_tool and s["tool"] == cur_tool:
                    continue
                items.append({**s, "case_id": j["case_id"], "case_title": j.get("case_title"),
                              "job_id": j["id"], "job_type": "ingest", "source": "running job"})
        elif j["type"] == "session_build":
            items.append({"tool": "session_agent", "label": "LLM freeform session builder (dynamic)",
                          "note": "agent builds sessions and flags events; see job detail",
                          "case_id": j["case_id"], "case_title": j.get("case_title"),
                          "job_id": j["id"], "job_type": "session_build", "source": "running job"})
        else:
            items.append({"tool": "agent", "label": "LLM agent next tool calls (dynamic)",
                          "note": "chosen by the agent from tool catalog; current tool shown above",
                          "case_id": j["case_id"], "case_title": j.get("case_title"),
                          "job_id": j["id"], "job_type": "analysis", "source": "running job"})
    for j in queued:
        if j["type"] == "ingest":
            for s in _planned_ingest_steps(j["case_id"], j.get("dropzone_id")):
                items.append({**s, "case_id": j["case_id"], "case_title": j.get("case_title"),
                              "job_id": j["id"], "job_type": "ingest", "source": "queued job"})
        elif j["type"] == "session_build":
            items.append({"tool": "session_agent", "label": "LLM freeform session builder (dynamic)",
                          "note": "agent will inspect timeline and author sessions/flags",
                          "case_id": j["case_id"], "case_title": j.get("case_title"),
                          "job_id": j["id"], "job_type": "session_build", "source": "queued job"})
        else:
            items.append({"tool": "agent", "label": "LLM agent analysis loop (tools chosen dynamically)",
                          "note": "agent will pick tools after ingestion completes",
                          "case_id": j["case_id"], "case_title": j.get("case_title"),
                          "job_id": j["id"], "job_type": "analysis", "source": "queued job"})
    return items


def _llm_gate_usage():
    cap = max(1, int(getattr(config, "MAX_LLM_CONCURRENCY", 3) or 3))
    lock_dir = Path(config.DATA) / "locks"
    used = 0
    for i in range(cap):
        path = lock_dir / f"llm-{i:02d}.lock"
        if not path.exists():
            continue
        fh = None
        try:
            fh = open(path, "a+")
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except BlockingIOError:
            used += 1
        except Exception:
            pass
        finally:
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
    return {"used": used, "cap": cap, "free": max(0, cap - used)}


TOOL_QUEUE_DEFS = (
    {
        "resource_class": "light",
        "label": "Light",
        "badge": "light",
        "description": "knowledge · cve-research · cyberchef · db-reader · duckdb · pandas",
        "cap_attr": "TOOL_LIGHT_WORKERS",
        "default_cap": 2,
    },
    {
        "resource_class": "normal",
        "label": "Normal",
        "badge": "normal",
        "description": "all Dissect modules and everything else except plaso and thor-lite",
        "cap_attr": "TOOL_NORMAL_WORKERS",
        "default_cap": 1,
    },
    {
        "resource_class": "io-heavy",
        "label": "IO heavy",
        "badge": "io-heavy",
        "description": "plaso · thor-lite",
        "cap_attr": "TOOL_IO_HEAVY_WORKERS",
        "default_cap": 1,
    },
)
TOOL_QUEUE_BY_CLASS = {q["resource_class"]: q for q in TOOL_QUEUE_DEFS}


def _queue_class(resource_class):
    cls = str(resource_class or "normal")
    return cls if cls in TOOL_QUEUE_BY_CLASS else "normal"


def _queue_cap(resource_class):
    meta = TOOL_QUEUE_BY_CLASS[resource_class]
    return max(1, int(getattr(config, meta["cap_attr"], meta["default_cap"]) or meta["default_cap"]))


def _annotate_run_queue(run):
    cls = _queue_class(run.get("resource_class"))
    meta = TOOL_QUEUE_BY_CLASS[cls]
    run["resource_class"] = cls
    run["lane_label"] = meta["label"]
    run["lane_badge"] = meta["badge"]
    return run


def _tool_worker_health():
    hb = db.get_meta("tool_worker_heartbeat")
    lanes = []
    try:
        lanes = json.loads(db.get_meta("tool_worker_lanes") or "[]")
        if not isinstance(lanes, list):
            lanes = []
    except Exception:
        lanes = []
    stale_seconds = max(5, int(getattr(config, "TOOL_WORKER_STALE_SECONDS", 20) or 20))
    age_seconds = None
    if hb:
        try:
            hb_dt = datetime.fromisoformat(str(hb).replace("Z", "+00:00"))
            if hb_dt.tzinfo is None:
                hb_dt = hb_dt.replace(tzinfo=timezone.utc)
            age_seconds = max(0.0, (datetime.now(timezone.utc) - hb_dt).total_seconds())
        except Exception:
            age_seconds = None
    by_class = {}
    for lane in lanes:
        if isinstance(lane, dict):
            by_class.setdefault(str(lane.get("resource_class") or "other"), []).append(lane)
    order = [q["resource_class"] for q in TOOL_QUEUE_DEFS]
    for cls in by_class:
        if cls not in order:
            order.append(cls)
    lane_groups = []
    for cls in order:
        group_lanes = sorted(by_class.get(cls, []), key=lambda x: (
            int(x.get("slot") or 0) if str(x.get("slot") or "").isdigit() else 0,
            str(x.get("name") or ""),
        ))
        if group_lanes:
            lane_groups.append({
                "resource_class": cls,
                "label": (TOOL_QUEUE_BY_CLASS.get(cls) or {}).get("label") or cls,
                "lanes": group_lanes,
            })
    return {
        "heartbeat": hb,
        "age_seconds": age_seconds,
        "age_label": _elapsed_str(hb) if hb else "",
        "alive": bool(hb and age_seconds is not None and age_seconds <= stale_seconds),
        "lanes": lanes,
        "lane_groups": lane_groups,
        "stale_seconds": stale_seconds,
    }


def _queue_context():
    running = db.query(
        "SELECT j.*, c.title AS case_title FROM jobs j LEFT JOIN cases c ON c.id=j.case_id "
        "WHERE j.status='running' ORDER BY j.id"
    )
    queued = db.query(
        "SELECT j.*, c.title AS case_title FROM jobs j LEFT JOIN cases c ON c.id=j.case_id "
        "WHERE j.status='queued' ORDER BY j.id"
    )
    history = db.query(
        "SELECT j.*, c.title AS case_title FROM jobs j LEFT JOIN cases c ON c.id=j.case_id "
        "WHERE j.status IN ('done','error') ORDER BY j.id DESC LIMIT 50"
    )
    job_worker_cap = max(1, int(getattr(config, "JOB_WORKERS", 3) or 3))
    active_writers = {}
    active_refresh = None
    for j in running:
        if j["type"] in db.CASE_WRITER_JOB_TYPES:
            active_writers.setdefault(j["case_id"], j)
        if j["type"] in db.GLOBAL_SINGLETON_JOB_TYPES:
            active_refresh = j
    for j in running:
        j["elapsed"] = _elapsed_str(j.get("started_at"))
        run = db.one(
            "SELECT id, tool, origin, status, started_at, action_summary, dropzone_id, resource_class, memory_mb, worker_id "
            "FROM runs WHERE status='running' AND job_id=? ORDER BY id DESC LIMIT 1", (j["id"],)
        )
        j["current_run"] = _annotate_run_queue(run) if run else None
        j["current_run_elapsed"] = _elapsed_str(run["started_at"]) if run else ""
        j["current_run_progress"] = _run_progress(j["case_id"], run) if run else None
        j["queued_run"] = None
        j["queued_runs_count"] = 0
        j["blocked_reason"] = ""
    for j in queued:
        if j["type"] in db.CASE_WRITER_JOB_TYPES and j["case_id"] in active_writers:
            w = active_writers[j["case_id"]]
            j["blocked_reason"] = f"waiting for case writer job #{w['id']} ({w['type']})"
        elif j["type"] in db.GLOBAL_SINGLETON_JOB_TYPES and active_refresh:
            j["blocked_reason"] = f"waiting for active {active_refresh['type']} job #{active_refresh['id']}"
        elif len(running) >= job_worker_cap:
            j["blocked_reason"] = "all job workers are busy"
        else:
            j["blocked_reason"] = "ready for next free job worker"
    for j in history:
        j["elapsed"] = _duration_between(j.get("started_at"), j.get("ended_at"))

    run_sql = (
        "SELECT r.*, c.title AS case_title, j.type AS job_type, j.worker_id AS job_worker_id "
        "FROM runs r LEFT JOIN cases c ON c.id=r.case_id LEFT JOIN jobs j ON j.id=r.job_id "
    )
    running_runs = db.query(run_sql + "WHERE r.status='running' ORDER BY r.id")
    queued_runs = db.query(run_sql + "WHERE r.status='queued' ORDER BY r.id")
    history_runs = db.query(run_sql + "WHERE r.status IN ('done','error','timeout') ORDER BY r.id DESC LIMIT 30")
    lane_caps = {q["resource_class"]: _queue_cap(q["resource_class"]) for q in TOOL_QUEUE_DEFS}
    running_by_class = {cls: [] for cls in lane_caps}
    queued_by_class = {cls: [] for cls in lane_caps}
    for r in running_runs:
        r["elapsed"] = _elapsed_str(r.get("started_at"))
        _annotate_run_queue(r)
        running_by_class[r["resource_class"]].append(r)
    for r in history_runs:
        r["duration_label"] = _duration_between(r.get("started_at"), r.get("ended_at"))
        _annotate_run_queue(r)
    for r in queued_runs:
        _annotate_run_queue(r)
        cls = r["resource_class"]
        meta = TOOL_QUEUE_BY_CLASS[cls]
        queued_by_class[cls].append(r)
        r["queued_elapsed"] = _elapsed_str(r.get("queued_at") or r.get("started_at"))
        running_count = len(running_by_class[cls])
        parent_type = r.get("job_type") or ""
        case_active_writer = active_writers.get(r.get("case_id"))
        if parent_type and parent_type not in db.CASE_WRITER_JOB_TYPES and case_active_writer:
            r["blocked_reason"] = f"case writer job #{case_active_writer['id']} active — will fail fast"
        elif running_count >= lane_caps[cls]:
            r["blocked_reason"] = f"waiting for {meta['label'].lower()} queue ({running_count}/{lane_caps[cls]} running)"
        else:
            r["blocked_reason"] = f"ready for next {meta['label'].lower()} queue slot"

    lane_states = []
    for meta in TOOL_QUEUE_DEFS:
        cls = meta["resource_class"]
        running_for_lane = running_by_class[cls]
        lane_states.append({
            **meta,
            "cap": lane_caps[cls],
            "running": running_for_lane,
            "running_count": len(running_for_lane),
            "queued_count": len(queued_by_class[cls]),
            "idle_count": max(0, lane_caps[cls] - len(running_for_lane)),
        })

    queued_by_job = {}
    for r in queued_runs:
        if r.get("job_id") is not None:
            queued_by_job.setdefault(int(r["job_id"]), []).append(r)
    for j in running:
        waiting = queued_by_job.get(int(j["id"]), [])
        j["queued_runs_count"] = len(waiting)
        j["queued_run"] = waiting[0] if waiting else None

    tool_queue = _build_tool_queue(running, queued)
    return {
        "running_jobs": running, "queued_jobs": queued, "history_jobs": history,
        "tool_queue": tool_queue,
        "running_runs": running_runs, "queued_runs": queued_runs, "history_runs": history_runs,
        "lane_states": lane_states,
        "job_workers": {"busy": len(running), "cap": job_worker_cap, "idle": max(0, job_worker_cap - len(running))},
        "llm_gate": _llm_gate_usage(),
        "worker_health": {"tool_worker": _tool_worker_health()},
        "has_work": bool(running or queued or running_runs or queued_runs),
    }

@app.get("/queue", response_class=HTMLResponse)
def queue_page(request: Request):
    return templates.TemplateResponse(request, "queue.html", _queue_context())


@app.get("/queue/fragments", response_class=HTMLResponse)
def queue_fragment(request: Request):
    return _render_fragment("_queue_region.html", _queue_context())


@app.get("/status", response_class=HTMLResponse)
def status_page(request: Request):
    return templates.TemplateResponse(request, "status.html", _queue_context())


@app.get("/status/fragments", response_class=HTMLResponse)
def status_fragment(request: Request):
    return _render_fragment("_status_region.html", _queue_context())


@app.get("/tools", response_class=HTMLResponse)
def tools_page(request: Request):
    manifests = runner.all_manifests()
    tools = []
    for t in runner.tool_catalog():
        m = manifests.get(t["name"], {})
        timeout = m.get("timeout", config.DEFAULT_TIMEOUT)
        tools.append({
            **t,
            "memory": m.get("memory", config.DEFAULT_MEMORY),
            "cpus": m.get("cpus", config.DEFAULT_CPUS),
            "timeout_label": "no timeout" if timeout in (0, None, "0", "") else f"{timeout}s",
            "network": m.get("network", "none"),
            "mount_evidence": m.get("mount_evidence", True),
        })
    available = sum(1 for t in tools if t["available"])
    return templates.TemplateResponse(request, "tools.html", {
        "tools": tools, "available": available, "total_tools": len(tools),
    })


STAGED_UPLOAD_ID_RE = re.compile(r"^[0-9a-f]{32}$")
STAGED_UPLOAD_MAX_AGE_S = 24 * 60 * 60


def _staging_root():
    root = config.DATA / "upload_staging"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _cleanup_staging():
    root = _staging_root()
    cutoff = time.time() - STAGED_UPLOAD_MAX_AGE_S
    try:
        for child in root.iterdir():
            if child.is_dir() and STAGED_UPLOAD_ID_RE.fullmatch(child.name):
                try:
                    if child.stat().st_mtime < cutoff:
                        shutil.rmtree(child, ignore_errors=True)
                except Exception:
                    pass
    except Exception:
        pass


def _safe_upload_name(filename):
    name = Path(filename or "").name
    return re.sub(r"[^A-Za-z0-9._ -]", "_", name).strip(".") or "upload.bin"


def _next_upload_target(ev_dir, filename):
    name = _safe_upload_name(filename)
    target = ev_dir / name
    i = 1
    while target.exists():
        target = ev_dir / f"{Path(name).stem}-{i}{Path(name).suffix}"
        i += 1
    return target


def _load_staged_upload(upload_id):
    if not STAGED_UPLOAD_ID_RE.fullmatch(str(upload_id or "")):
        raise HTTPException(status_code=400, detail="Invalid staged upload id")
    d = _staging_root() / upload_id
    meta_p = d / "meta.json"
    blob_p = d / "blob"
    if not meta_p.is_file() or not blob_p.is_file():
        raise HTTPException(status_code=400, detail="Staged upload is missing or expired")
    try:
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Staged upload metadata is invalid")
    return d, blob_p, meta


@app.post("/cases/new/uploads")
def stage_upload(file: UploadFile = File(...)):
    if not file or not file.filename:
        return JSONResponse({"error": "file is required"}, status_code=400)
    _cleanup_staging()
    uid = uuid.uuid4().hex
    d = _staging_root() / uid
    d.mkdir(parents=True, exist_ok=False)
    blob = d / "blob"
    started = time.monotonic()
    size = 0
    try:
        with open(blob, "wb") as out:
            while True:
                chunk = file.file.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                size += len(chunk)
        meta = {
            "id": uid,
            "filename": Path(file.filename).name or "upload.bin",
            "size": size,
            "created_at": db.now(),
            "duration_s": round(time.monotonic() - started, 3),
        }
        (d / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        return JSONResponse(meta)
    except Exception as exc:
        shutil.rmtree(d, ignore_errors=True)
        return JSONResponse({"error": str(exc)[:500]}, status_code=500)


@app.delete("/cases/new/uploads/{upload_id}")
def discard_staged_upload(upload_id: str):
    if not STAGED_UPLOAD_ID_RE.fullmatch(str(upload_id or "")):
        raise HTTPException(status_code=400, detail="Invalid staged upload id")
    d = _staging_root() / upload_id
    existed = d.exists()
    shutil.rmtree(d, ignore_errors=True)
    return JSONResponse({"deleted": existed})


@app.get("/cases/new", response_class=HTMLResponse)
def new_case_page(request: Request):
    return templates.TemplateResponse(request, "new_case.html", {
        "auto_analyze": getattr(config, "AUTO_ANALYZE", True),
        "analysis_max_steps": config.suggested_analysis_steps(1),
        "ignore_tool_timeout": True,
        "disable_tool_memory_limit": True,
    })


@app.post("/cases/new")
def create_case_route(
    title: str = Form(""),
    statement: str = Form(""),
    files: list[UploadFile] | None = File(default=None),
    staged_upload_ids: str = Form(default=""),
    auto_analyze: str | None = Form(default=None),
    auto_analyze_submitted: str | None = Form(default=None),
    ignore_tool_timeout: str | None = Form(default=None),
    ignore_tool_timeout_submitted: str | None = Form(default=None),
    disable_tool_memory_limit: str | None = Form(default=None),
    disable_tool_memory_limit_submitted: str | None = Form(default=None),
    analysis_max_steps: str | None = Form(default=None),
):
    staged_entries = []
    seen_staged = set()
    for uid in [x.strip() for x in str(staged_upload_ids or "").split(",") if x.strip()]:
        if uid in seen_staged:
            continue
        seen_staged.add(uid)
        staged_entries.append(_load_staged_upload(uid))
    upload_count = sum(1 for uf in (files or []) if uf and uf.filename) + len(staged_entries)
    if analysis_max_steps in (None, ""):
        analysis_max_steps = config.suggested_analysis_steps(upload_count)
    try:
        analysis_max_steps = int(analysis_max_steps)
    except Exception:
        analysis_max_steps = config.suggested_analysis_steps(upload_count)
    analysis_max_steps = max(1, min(1000, int(analysis_max_steps)))
    if ignore_tool_timeout_submitted is not None:
        ignore_timeout_on = str(ignore_tool_timeout or "").strip().lower() in ("1", "true", "yes", "on")
    else:
        ignore_timeout_on = True
    if disable_tool_memory_limit_submitted is not None:
        disable_memory_on = str(disable_tool_memory_limit or "").strip().lower() in ("1", "true", "yes", "on")
    else:
        disable_memory_on = True
    case_id, dz_id = db.create_case(
        title, statement, analysis_max_steps=analysis_max_steps,
        ignore_tool_timeout=ignore_timeout_on,
        disable_tool_memory_limit=disable_memory_on,
    )
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(case_id, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    for uf in files or []:
        if not uf or not uf.filename:
            continue
        target = _next_upload_target(ev, uf.filename)
        with open(target, "wb") as out:
            shutil.copyfileobj(uf.file, out)
        rel = str(target.relative_to(dz_dir)).replace("\\", "/")
        runner.register_artifact(case_id, dz_id, dz_dir, target, source="upload", rel_path=rel)
    for staged_dir, blob_p, meta in staged_entries:
        target = _next_upload_target(ev, meta.get("filename") or "upload.bin")
        shutil.move(str(blob_p), target)
        shutil.rmtree(staged_dir, ignore_errors=True)
        rel = str(target.relative_to(dz_dir)).replace("\\", "/")
        runner.register_artifact(case_id, dz_id, dz_dir, target, source="upload", rel_path=rel)
    if auto_analyze_submitted is not None:
        auto_analyze_on = str(auto_analyze or "").strip().lower() in ("1", "true", "yes", "on")
    else:
        auto_analyze_on = getattr(config, "AUTO_ANALYZE", True)
    db.enqueue_job(case_id, dz_id, "ingest", {
        "auto_analyze": bool(auto_analyze_on),
        "analysis_max_steps": analysis_max_steps,
    })
    if getattr(config, "KNOWLEDGE_AUTO_UPDATE_ON_NEW_CASE", True):
        db.enqueue_job(case_id, dz_id, "knowledge_refresh", {})
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


def _context_notes(case_id):
    return db.list_context_notes(case_id, limit=200, newest_first=True)


def _context_evidence_choices(case_id):
    return db.query(
        "SELECT id, name, kind, dropzone_id FROM artifacts "
        "WHERE case_id=? AND evidence_id=id ORDER BY id",
        (case_id,),
    )


@app.post("/cases/{case_id}/context")
def add_case_context(
    case_id: str,
    note: str = Form(""),
    evidence_id: str = Form(""),
):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    text = (note or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Context note cannot be empty")
    eid = None
    if str(evidence_id or "").strip():
        try:
            eid = int(str(evidence_id).strip())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid evidence id")
        art = db.get_artifact(eid)
        if not art or art.get("case_id") != case_id:
            raise HTTPException(status_code=400, detail="Evidence unit not found in this case")
        eid = art.get("evidence_id") or art["id"]
    db.add_context_note(case_id, text[:8000], eid)
    return RedirectResponse(f"/cases/{case_id}?tab=overview#analyst-context", status_code=303)


@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail(request: Request, case_id: str, tab: str = "overview", spage: int = 1):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    dzs = db.list_dropzones(case_id)
    dropzones = []
    artifact_total = 0
    for d in dzs:
        d = dict(d)
        d["artifact_count"] = db.one("SELECT COUNT(*) AS c FROM artifacts WHERE dropzone_id=?", (d["id"],))["c"]
        d["uploads"] = db.query(
            "SELECT id, path, name, kind, size, sha256, source, created_at FROM artifacts "
            "WHERE dropzone_id=? AND source='upload' ORDER BY id", (d["id"],)
        )
        artifact_total += d["artifact_count"]
        dropzones.append(d)
    runs = db.query("SELECT * FROM runs WHERE case_id=? ORDER BY id DESC", (case_id,))
    for r in runs:
        try:
            r["params"] = json.loads(r["params_json"] or "{}")
        except Exception:
            r["params"] = {}
    findings = db.query(
        "SELECT * FROM findings WHERE case_id=? AND COALESCE(status,'active')='active' ORDER BY id",
        (case_id,),
    )
    for f in findings:
        try:
            f["events"] = json.loads(f["events_json"] or "[]")
        except Exception:
            f["events"] = []
    chat_findings = db.query(
        "SELECT cf.*, c.title AS chat_title FROM chat_findings cf "
        "LEFT JOIN chats c ON c.id=cf.chat_id WHERE cf.case_id=? ORDER BY cf.id DESC", (case_id,)
    )
    for f in chat_findings:
        try:
            f["events"] = json.loads(f["event_ids_json"] or "[]")
        except Exception:
            f["events"] = []
    header_ctx = _case_header_context(case)
    valid_tabs = {"overview", "evidence", "runs", "sessions"}
    tab = tab if tab in valid_tabs else "overview"
    agent_call_list, agent_steps = agent_calls.collect_agent_calls(case_id)
    agent_tool_summary = agent_calls.summarize_calls(agent_call_list)
    return templates.TemplateResponse(request, "case_detail.html", {
        **header_ctx,
        "dropzones": dropzones, "runs": runs, "findings": findings,
        "chat_findings": chat_findings,
        "context_notes": _context_notes(case_id),
        "context_evidence_choices": _context_evidence_choices(case_id),
        "tab": tab, "artifact_total": artifact_total,
        "agent_calls": agent_call_list, "agent_steps": agent_steps,
        "agent_tool_summary": agent_tool_summary,
    })


def _elapsed_str(started_at):
    try:
        t0 = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
        if t0.tzinfo is None:
            t0 = t0.replace(tzinfo=timezone.utc)
        sec = max(0, int((datetime.now(timezone.utc) - t0).total_seconds()))
        if sec >= 3600:
            return f"{sec // 3600}h {(sec % 3600) // 60}m"
        if sec >= 60:
            return f"{sec // 60}m {sec % 60}s"
        return f"{sec}s"
    except Exception:
        return ""


def _run_progress(case_id, run):
    """Read optional live progress files from a running container's /output dir."""
    if not run:
        return None
    try:
        dz = db.get_dropzone(run.get("dropzone_id"))
        if not dz:
            return None
        run_out = db.dropzone_dir(case_id, dz["name"]) / "output" / f"run_{run['id']}"
        phase_file = run_out / "_plaso_phase.txt"
        ext_file = run_out / "_plaso_extract_status.txt"
        psort_file = run_out / "_plaso_psort_status.txt"
        phase = phase_file.read_text(encoding="utf-8", errors="replace").strip() if phase_file.exists() else ""
        detail = ""
        if phase == "extract" and ext_file.exists():
            detail = ext_file.read_text(encoding="utf-8", errors="replace").strip()
        elif phase == "psort" and psort_file.exists():
            detail = psort_file.read_text(encoding="utf-8", errors="replace").strip()
        if not phase and not detail:
            return None
        label = {
            "extract": "log2timeline: extracting events",
            "psort": "psort: writing timeline",
        }.get(phase, phase or "plaso")
        if detail:
            detail = " ".join(detail.split())[:320]
        return {
            "label": label,
            "detail": detail,
            "elapsed": _elapsed_str(run.get("started_at")),
        }
    except Exception:
        return None


def _event_counts(case_id):
    event_count = 0
    flagged_count = 0
    try:
        if timeline.db_path(case_id).exists():
            timeline.ensure_db(case_id)
            import duckdb
            con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
            event_count = con.execute("SELECT COUNT(*) FROM events").fetchall()[0][0]
            con.close()
            if event_count:
                flagged_count = len(timeline.flagged_map(case_id))
    except Exception:
        pass
    return event_count, flagged_count


def _job_elapsed(job):
    if not job:
        return ""
    status = job.get("status")
    if status in ("done", "error", "timeout"):
        return _duration_between(job.get("started_at"), job.get("ended_at"))
    if status == "running":
        return _elapsed_str(job.get("started_at"))
    return ""


def _case_status_bits(case):
    jobs = db.query("SELECT * FROM jobs WHERE case_id=? ORDER BY id DESC", (case["id"],))
    for j in jobs:
        j["elapsed"] = _job_elapsed(j)
    active_job = next((j for j in jobs if j["status"] == "running"), None)
    if active_job is None:
        active_job = next((j for j in jobs if j["status"] == "queued"), None)
    busy = any(j["status"] in ("queued", "running") for j in jobs) or case.get("status") in ("ingesting", "analyzing")
    current_run = db.one(
        "SELECT id, tool, origin, status, started_at, action_summary, dropzone_id FROM runs "
        "WHERE case_id=? AND status='running' ORDER BY id DESC LIMIT 1", (case["id"],)
    )
    return jobs, busy, active_job, current_run


def _case_header_context(case, include_events=True):
    jobs, busy, active_job, current_run = _case_status_bits(case)
    event_count = flagged_count = 0
    if include_events:
        event_count, flagged_count = _event_counts(case["id"])
    ingest_jobs = [j for j in jobs if j.get("type") == "ingest"]
    analysis_jobs = [j for j in jobs if j.get("type") == "analysis"]
    latest_ingest = ingest_jobs[0] if ingest_jobs else None
    latest_analysis = analysis_jobs[0] if analysis_jobs else None
    selected = {j["id"] for j in (latest_ingest, latest_analysis) if j}
    extra_jobs = [j for j in jobs if j["id"] not in selected]
    analysis_active = any(j.get("type") == "analysis" and j.get("status") in ("queued", "running") for j in jobs)
    ingest_active = any(j.get("type") == "ingest" and j.get("status") in ("queued", "running") for j in jobs)
    ingest_auto = None
    if latest_ingest:
        try:
            ingest_payload = json.loads(latest_ingest.get("payload_json") or "{}")
        except Exception:
            ingest_payload = {}
        if "auto_analyze" in ingest_payload:
            ingest_auto = bool(ingest_payload.get("auto_analyze"))
    if analysis_active:
        button_label = "Analyzing…"
        button_disabled = True
        analysis_hint = "LLM analysis is queued or running."
    elif ingest_active:
        button_label = "Analyze after ingest"
        button_disabled = False
        if ingest_auto is True:
            analysis_hint = "Auto-analysis is enabled and starts after ingest; you can queue analysis now."
        elif ingest_auto is False:
            analysis_hint = "Auto-analysis is disabled for this case; clicking queues analysis after ingest."
        else:
            analysis_hint = "Ingest is running; clicking queues analysis after ingest completes."
    elif latest_analysis and latest_analysis.get("status") == "error":
        button_label = "Retry full analysis"
        button_disabled = False
        err = str(latest_analysis.get("error") or "unknown error")[:200]
        analysis_hint = f"Last analysis failed: {err}. Retry full analysis restarts the complete LLM investigation from scratch."
    elif case.get("summary"):
        button_label = "Re-analyze"
        button_disabled = False
        analysis_hint = "Analysis complete. Re-analyze starts a complete fresh LLM analysis."
    else:
        button_label = "Analyze"
        button_disabled = False
        if ingest_auto is True:
            analysis_hint = "Auto-analysis is enabled, but no analysis is queued yet; click Analyze to start one."
        elif ingest_auto is False:
            analysis_hint = "Auto-analysis is disabled for this case; click Analyze to start."
        else:
            analysis_hint = "Click Analyze to start a complete LLM analysis."
    return {
        "case": case, "jobs": jobs, "busy": busy, "active_job": active_job,
        "current_run": current_run,
        "current_progress": _run_progress(case["id"], current_run) if current_run else None,
        "latest_ingest": latest_ingest, "latest_analysis": latest_analysis,
        "analysis_active": analysis_active, "ingest_active": ingest_active,
        "ingest_auto_analyze": ingest_auto,
        "analysis_button_label": button_label, "analysis_button_disabled": button_disabled,
        "analysis_hint": analysis_hint,
        "extra_jobs": extra_jobs, "event_count": event_count, "flagged_count": flagged_count,
        "action_timeline_enabled": config.action_timeline_enabled(case["id"]),
    }


def _job_runs(job):
    runs = db.query("SELECT * FROM runs WHERE job_id=? ORDER BY id", (job["id"],))
    if runs:
        return runs
    all_runs = db.query("SELECT * FROM runs WHERE case_id=? ORDER BY id", (job["case_id"],))
    start = job.get("started_at") or ""
    end = job.get("ended_at") or ""
    out = []
    for r in all_runs:
        if r.get("job_id") not in (None, ""):
            continue
        if job.get("type") == "ingest":
            if r.get("origin") != "ingest":
                continue
            if job.get("dropzone_id") and r.get("dropzone_id") != job.get("dropzone_id"):
                continue
        elif job.get("type") == "analysis":
            if r.get("origin") not in ("agent", "manual"):
                continue
        st = r.get("started_at") or ""
        if start and st and st < start:
            continue
        if end and st and st > end:
            continue
        out.append(r)
    return out


def _job_agent_messages(job):
    if job.get("type") == "session_build":
        return db.query(
            "SELECT * FROM session_build_messages WHERE case_id=? AND job_id=? ORDER BY id",
            (job["case_id"], job["id"]),
        )
    if job.get("type") != "analysis":
        return []
    msgs = db.query(
        "SELECT * FROM agent_messages WHERE case_id=? AND job_id=? ORDER BY id",
        (job["case_id"], job["id"]),
    )
    if msgs:
        return msgs
    allm = db.query("SELECT * FROM agent_messages WHERE case_id=? ORDER BY id", (job["case_id"],))
    start = job.get("started_at") or ""
    end = job.get("ended_at") or ""
    out = []
    for m in allm:
        if m.get("job_id") not in (None, ""):
            continue
        ts = m.get("created_at") or ""
        if start and ts and ts < start:
            continue
        if end and ts and ts > end:
            continue
        out.append(m)
    return out


def _job_queue_position(job):
    if job.get("status") != "queued":
        return None
    running = db.one("SELECT COUNT(*) AS c FROM jobs WHERE status='running'")["c"]
    queued_before = db.one(
        "SELECT COUNT(*) AS c FROM jobs WHERE status='queued' AND id<?", (job["id"],)
    )["c"]
    return {"running": running, "queued_before": queued_before, "position": running + queued_before + 1}


def _job_detail_context(job, include_header=True):
    case = db.get_case(job["case_id"]) or {
        "id": job["case_id"], "title": job["case_id"], "status": "unknown",
        "created_at": "", "updated_at": "", "summary": "",
    }
    dz = db.get_dropzone(job["dropzone_id"]) if job.get("dropzone_id") else None
    job["elapsed"] = _job_elapsed(job)
    runs = _job_runs(job)
    job_current_run = next((r for r in runs if r.get("status") == "running"), None)
    if not job_current_run and job.get("status") == "running":
        job_current_run = db.one(
            "SELECT * FROM runs WHERE case_id=? AND status='running' ORDER BY id DESC LIMIT 1",
            (job["case_id"],),
        )
    job_progress = _run_progress(job["case_id"], job_current_run) if job_current_run else None
    planned_steps = []
    if job.get("type") == "ingest" and job.get("status") in ("queued", "running", "error"):
        planned_steps = _planned_ingest_steps(job["case_id"], job.get("dropzone_id"))
        if job_current_run:
            planned_steps = [s for s in planned_steps if s.get("tool") != job_current_run.get("tool")]
    job_agent_calls = []
    job_agent_summary = []
    job_agent_steps = 0
    if job.get("type") in ("analysis", "session_build"):
        msgs = _job_agent_messages(job)
        job_agent_calls, job_agent_steps = agent_calls.collect_agent_calls(job["case_id"], messages=msgs)
        job_agent_summary = agent_calls.summarize_calls(job_agent_calls)
    findings_count = db.one(
        "SELECT COUNT(*) AS c FROM findings WHERE case_id=? AND COALESCE(status,'active')='active'",
        (job["case_id"],),
    )["c"]
    ctx = _case_header_context(case) if include_header else {"case": case}
    ctx.update({
        "job": job, "dz": dz, "job_runs": runs, "job_current_run": job_current_run,
        "job_progress": job_progress, "planned_steps": planned_steps,
        "job_agent_calls": job_agent_calls, "job_agent_summary": job_agent_summary,
        "job_agent_steps": job_agent_steps, "job_queue_position": _job_queue_position(job),
        "job_findings_count": findings_count,
    })
    return ctx


def _render_fragment(template_name, context, extra_headers=None):
    html = templates.get_template(template_name).render(context)
    headers = {
        "Cache-Control": "no-store",
        "X-DFIR-Fragment-Hash": hashlib.sha256(html.encode("utf-8")).hexdigest(),
    }
    if extra_headers:
        headers.update(extra_headers)
    return HTMLResponse(html, headers=headers)


@app.get("/cases/{case_id}/fragments/head", response_class=HTMLResponse)
def fragment_head(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    ctx = _case_header_context(case)
    headers = {"HX-Trigger": "dfirPipelineDone"} if not ctx["busy"] else None
    return _render_fragment("_case_head_region.html", ctx, headers)


@app.get("/cases/{case_id}/fragments/pipeline", response_class=HTMLResponse)
def fragment_pipeline(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    return _render_fragment("_pipeline_status.html", _case_header_context(case, include_events=False))


@app.get("/cases/{case_id}/fragments/banner", response_class=HTMLResponse)
def fragment_banner(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    return _render_fragment("_pipeline_banner.html", _case_header_context(case, include_events=False))


@app.get("/cases/{case_id}/fragments/overview", response_class=HTMLResponse)
def fragment_overview(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    dzs = db.list_dropzones(case_id)
    dropzones = [dict(d) for d in dzs]
    jobs, busy, _active_job, _current_run = _case_status_bits(case)
    findings = db.query(
        "SELECT * FROM findings WHERE case_id=? AND COALESCE(status,'active')='active' ORDER BY id",
        (case_id,),
    )
    for f in findings:
        try:
            f["events"] = json.loads(f["events_json"] or "[]")
        except Exception:
            f["events"] = []
    return _render_fragment("_overview_region.html", {
        "case": case, "dropzones": dropzones, "findings": findings, "jobs": jobs, "busy": busy,
        "context_notes": _context_notes(case_id),
        "context_evidence_choices": _context_evidence_choices(case_id),
    })


@app.get("/cases/{case_id}/fragments/runs", response_class=HTMLResponse)
def fragment_runs(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    _jobs, busy, _active_job, _current_run = _case_status_bits(case)
    runs = db.query("SELECT * FROM runs WHERE case_id=? ORDER BY id DESC", (case_id,))
    agent_call_list, agent_steps = agent_calls.collect_agent_calls(case_id)
    agent_tool_summary = agent_calls.summarize_calls(agent_call_list)
    return _render_fragment("_runs_region.html", {
        "case": case, "runs": runs, "busy": busy,
        "agent_calls": agent_call_list, "agent_steps": agent_steps,
        "agent_tool_summary": agent_tool_summary,
    })


@app.get("/cases/{case_id}/fragments/evidence-count", response_class=HTMLResponse)
def fragment_evidence_count(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    _jobs, busy, _active_job, _current_run = _case_status_bits(case)
    count = db.one("SELECT COUNT(*) AS c FROM artifacts WHERE case_id=?", (case_id,))["c"]
    attrs = ""
    if busy:
        cid = case["id"]
        attrs = (f' hx-get="/cases/{cid}/fragments/evidence-count" '
                 f'hx-trigger="every 5s" hx-swap="outerHTML show:none focus-scroll:false"')
    html = f'<span id="evidence-total-count"{attrs}>{count}</span>'
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@app.post("/cases/{case_id}/analyze")
def analyze_case(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    dzs = db.list_dropzones(case_id)
    if not dzs:
        return HTMLResponse("No dropzone", status_code=400)
    active = db.one(
        "SELECT id FROM jobs WHERE case_id=? AND type='analysis' AND status IN ('queued','running')",
        (case_id,),
    )
    if not active:
        payload = {}
        if case.get("analysis_max_steps"):
            payload["max_steps"] = int(case["analysis_max_steps"])
        db.enqueue_job(case_id, dzs[0]["id"], "analysis", payload)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@app.get("/cases/{case_id}/chat", response_class=HTMLResponse)
def chat_page(request: Request, case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    return templates.TemplateResponse(request, "chat.html", {
        **_case_header_context(case), "active_tab": "chat",
    })


@app.get("/api/cases/{case_id}/chats")
def api_chats(case_id: str):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    rows = db.query("SELECT * FROM chats WHERE case_id=? ORDER BY updated_at DESC, id DESC", (case_id,))
    out = []
    for c in rows:
        last = db.one(
            "SELECT role,content,created_at FROM chat_messages WHERE chat_id=? ORDER BY id DESC LIMIT 1",
            (c["id"],),
        )
        active = chat.active_job(c["id"])
        out.append({
            "id": c["id"], "case_id": c["case_id"], "title": c["title"] or "New chat",
            "created_at": c["created_at"], "updated_at": c["updated_at"],
            "last_role": last["role"] if last else "", "last_message": last["content"] if last else "",
            "last_at": last["created_at"] if last else c["updated_at"],
            "busy": bool(active), "job_status": active["status"] if active else "",
        })
    return JSONResponse({"chats": out, "total": len(out)})


@app.post("/api/cases/{case_id}/chats")
async def api_chat_create(case_id: str, request: Request):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    try:
        data = await request.json()
    except Exception:
        data = {}
    title = str((data or {}).get("title") or "New chat").strip()[:100] or "New chat"
    ts = db.now()
    cid = db.execute("INSERT INTO chats(case_id,title,created_at,updated_at) VALUES(?,?,?,?)",
                     (case_id, title, ts, ts))
    return JSONResponse({"id": cid, "title": title, "created_at": ts, "updated_at": ts})


def _get_chat(case_id, chat_id):
    return db.one("SELECT * FROM chats WHERE id=? AND case_id=?", (int(chat_id), case_id))


@app.get("/api/cases/{case_id}/chats/{chat_id}")
def api_chat_detail(case_id: str, chat_id: int):
    row = _get_chat(case_id, chat_id)
    if not row:
        return JSONResponse({"error": "Chat not found"}, status_code=404)
    messages = db.query(
        "SELECT id,role,content,extra_json,created_at FROM chat_messages WHERE chat_id=? ORDER BY id",
        (chat_id,),
    )
    for m in messages:
        m["extra"] = parse_json(m.pop("extra_json", "{}"), {}) or {}
        if m.get("role") == "assistant":
            try:
                m["content_html"] = str(render_markdown(m.get("content") or ""))
            except Exception:
                m["content_html"] = ""
    live_trace = db.query(
        "SELECT id,step,name,args_json,status,summary,result_preview,created_at,updated_at "
        "FROM chat_tool_calls WHERE chat_id=? ORDER BY id", (chat_id,)
    )
    for t in live_trace:
        t["args"] = parse_json(t.pop("args_json", "{}"), {}) or {}
        t["max_steps"] = max(1, int(getattr(config, "CHAT_MAX_STEPS", 24) or 24))
    findings = db.query(
        "SELECT id,title,severity,description,rationale,event_ids_json,created_at FROM chat_findings WHERE chat_id=? ORDER BY id",
        (chat_id,),
    )
    for f in findings:
        f["events"] = parse_json(f.pop("event_ids_json", "[]"), []) or []
    active = chat.active_job(chat_id)
    return JSONResponse({
        "chat": row, "messages": messages, "findings": findings,
        "busy": bool(active), "job_id": active["id"] if active else None,
        "job_status": active["status"] if active else "",
        "live_trace": live_trace,
    })


@app.post("/api/cases/{case_id}/chats/{chat_id}/messages")
async def api_chat_message(case_id: str, chat_id: int, request: Request):
    row = _get_chat(case_id, chat_id)
    if not row:
        return JSONResponse({"error": "Chat not found"}, status_code=404)
    if chat.active_job(chat_id):
        return JSONResponse({"error": "The agent is already working on this chat."}, status_code=409)
    try:
        data = await request.json()
    except Exception:
        data = {}
    content = str((data or {}).get("content") or "").strip()
    if not content:
        return JSONResponse({"error": "Message is empty"}, status_code=400)
    ts = db.now()
    mid = db.execute(
        "INSERT INTO chat_messages(chat_id,case_id,role,content,extra_json,created_at) VALUES(?,?,?,?,?,?)",
        (chat_id, case_id, "user", content, "{}", ts),
    )
    title = row["title"] or "New chat"
    if title == "New chat":
        title = " ".join(content.split())[:80]
    db.execute("UPDATE chats SET title=?, updated_at=? WHERE id=?", (title, ts, chat_id))
    dzs = db.list_dropzones(case_id)
    dz_id = dzs[0]["id"] if dzs else None
    jid = db.enqueue_job(case_id, dz_id, "chat_turn", {"chat_id": chat_id})
    msg = db.one("SELECT id,role,content,created_at FROM chat_messages WHERE id=?", (mid,))
    return JSONResponse({"job_id": jid, "chat_id": chat_id, "title": title, "message": msg})


@app.delete("/api/cases/{case_id}/chats/{chat_id}")
def api_chat_delete(case_id: str, chat_id: int):
    row = _get_chat(case_id, chat_id)
    if not row:
        return JSONResponse({"error": "Chat not found"}, status_code=404)
    if chat.active_job(chat_id):
        return JSONResponse({"error": "Agent is working on this chat; wait before deleting."}, status_code=409)
    db.execute("DELETE FROM chat_messages WHERE chat_id=?", (chat_id,))
    db.execute("DELETE FROM chat_findings WHERE chat_id=?", (chat_id,))
    db.execute("DELETE FROM chats WHERE id=?", (chat_id,))
    return JSONResponse({"deleted": True})


@app.get("/cases/{case_id}/actions", response_class=HTMLResponse)
def actions_page(request: Request, case_id: str, view: str = "actions", mode: str = "condensed",
                 q: str = "", host: str = "", user: str = "", focus: str = ""):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    if not config.action_timeline_enabled(case_id):
        return RedirectResponse(f"/cases/{case_id}/timeline", status_code=303)
    if view not in ("actions", "evidence", "flags", "detections"):
        view = "actions"
    if mode not in ("all", "condensed"):
        mode = "condensed"
    ctx = _case_header_context(case)
    return templates.TemplateResponse(request, "actions.html", {
        **ctx, "active_tab": "timeline", "view": view, "mode": mode,
        "q": q, "host": host, "user": user, "focus": focus,
        "action_narrator_enabled": config.ACTION_NARRATOR_ENABLED,
    })


@app.get("/cases/{case_id}/action-sessions", response_class=HTMLResponse)
def action_sessions_page(request: Request, case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    if not config.action_timeline_enabled(case_id):
        return RedirectResponse(f"/cases/{case_id}?tab=sessions", status_code=303)
    ctx = _case_header_context(case)
    return templates.TemplateResponse(request, "action_sessions.html", {
        **ctx, "active_tab": "sessions",
    })


@app.get("/cases/{case_id}/deprecated", response_class=HTMLResponse)
def deprecated_page(request: Request, case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    ctx = _case_header_context(case)
    return templates.TemplateResponse(request, "deprecated.html", {
        **ctx, "active_tab": "deprecated",
    })


@app.get("/api/cases/{case_id}/actions")
def api_actions(case_id: str, request: Request):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not config.action_timeline_enabled(case_id):
        return JSONResponse({"error": "Action timeline not enabled for this case"}, status_code=404)
    mode = (request.query_params.get("mode") or "condensed").lower()
    view = (request.query_params.get("view") or "actions").lower()
    q = request.query_params.get("q") or ""
    host = request.query_params.get("host") or ""
    user = request.query_params.get("user") or ""
    try:
        items = actions.get_actions(case_id, mode=mode, q=q, host=host, user=user,
                                    flagged=(view == "flags"), detections=(view == "detections"))
    except Exception as exc:
        return JSONResponse({"items": [], "total": 0, "error": str(exc)}, status_code=200)
    return JSONResponse({"items": items, "total": len(items), "mode": mode, "view": view})


@app.get("/api/cases/{case_id}/actions/status")
def api_actions_status(case_id: str):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not config.action_timeline_enabled(case_id):
        return JSONResponse({"error": "Action timeline not enabled for this case"}, status_code=404)
    return JSONResponse(actions.action_status(case_id))


@app.post("/cases/{case_id}/actions/build")
def build_actions_endpoint(case_id: str):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not config.action_timeline_enabled(case_id):
        return JSONResponse({"error": "Action timeline not enabled for this case"}, status_code=403)
    dzs = db.list_dropzones(case_id)
    if not dzs:
        return JSONResponse({"error": "No dropzone"}, status_code=400)
    active = db.one(
        "SELECT * FROM jobs WHERE case_id=? AND type='action_build' AND status IN ('queued','running') ORDER BY id DESC LIMIT 1",
        (case_id,),
    )
    jid = active["id"] if active else db.enqueue_job(case_id, dzs[0]["id"], "action_build")
    return JSONResponse({"job_id": jid})


@app.post("/cases/{case_id}/actions/narrate")
def narrate_actions_endpoint(case_id: str):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not config.action_timeline_enabled(case_id):
        return JSONResponse({"error": "Action timeline not enabled for this case"}, status_code=403)
    if not config.ACTION_NARRATOR_ENABLED:
        return JSONResponse({"error": "Action narrator is disabled"}, status_code=403)
    n_actions = actions.action_status(case_id).get("actions") or 0
    if not n_actions:
        return JSONResponse({"error": "Build actions first"}, status_code=400)
    dzs = db.list_dropzones(case_id)
    if not dzs:
        return JSONResponse({"error": "No dropzone"}, status_code=400)
    active = db.one(
        "SELECT * FROM jobs WHERE case_id=? AND type='action_narrate' AND status IN ('queued','running') ORDER BY id DESC LIMIT 1",
        (case_id,),
    )
    jid = active["id"] if active else db.enqueue_job(case_id, dzs[0]["id"], "action_narrate")
    return JSONResponse({"job_id": jid})


@app.get("/api/cases/{case_id}/actions/evidence")
def api_action_evidence(case_id: str, request: Request):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not config.action_timeline_enabled(case_id):
        return JSONResponse({"error": "Action timeline not enabled for this case"}, status_code=404)
    show_mft = str(request.query_params.get("show_mft", "0")).lower() in ("1", "true", "yes", "on")
    groups = actions.get_action_evidence_groups(case_id, show_mft=show_mft)
    ev_count = sum(len(g.get("evidence") or []) for g in groups)
    return JSONResponse({"groups": groups, "total_groups": len(groups), "total_evidence": ev_count, "show_mft": show_mft})


@app.get("/api/cases/{case_id}/actions/{action_id}")
def api_action_detail(case_id: str, action_id: int):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not config.action_timeline_enabled(case_id):
        return JSONResponse({"error": "Action timeline not enabled for this case"}, status_code=404)
    detail = actions.get_action_detail(case_id, action_id)
    if not detail:
        return JSONResponse({"error": "Action not found"}, status_code=404)
    return JSONResponse(detail)


@app.get("/api/cases/{case_id}/action-sessions")
def api_action_sessions(case_id: str):
    if not db.get_case(case_id):
        return JSONResponse({"error": "Case not found"}, status_code=404)
    if not config.action_timeline_enabled(case_id):
        return JSONResponse({"error": "Action timeline not enabled for this case"}, status_code=404)
    sessions = actions.get_action_sessions(case_id)
    return JSONResponse({"sessions": sessions, "total": len(sessions)})


@app.get("/cases/{case_id}/timeline", response_class=HTMLResponse)
def timeline_page(request: Request, case_id: str, view: str | None = None, mode: str = "stream",
                  q: str = "", page: int = 1, host: str = "", user: str = "",
                  start: str = "", end: str = "", tool: str = "",
                  session_set: str = "", session_id: str = "", show_epoch: str = ""):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    if view not in ("ai", "detections", "all"):
        view = config.DEFAULT_TIMELINE_VIEW
    if view not in ("ai", "detections", "all"):
        view = "ai"
    mode = "table" if str(mode).lower() == "table" else "stream"
    fmap = timeline.flagged_map(case_id)
    ctx = _case_header_context(case)
    ctx["flagged_count"] = len(fmap)
    ignore_epoch = str(show_epoch).lower() not in ("1", "true", "yes", "on")
    return templates.TemplateResponse(request, "timeline.html", {
        **ctx, "view": view, "mode": mode, "q": q,
        "host": host, "user": user, "start": start, "end": end, "tool": tool,
        "session_set": session_set, "session_id": session_id, "ignore_epoch": ignore_epoch,
    })


def _artifact_origin(case_id, src):
    src = src or ""
    if src == "upload":
        return "upload"
    if src.startswith("run:"):
        try:
            rid = int(src.split(":", 1)[1])
        except Exception:
            return src
        r = db.one("SELECT tool FROM runs WHERE id=? AND case_id=?", (rid, case_id))
        return f"{r['tool'] if r else 'run'} run {rid}"
    return src


@app.get("/cases/{case_id}/artifacts/{artifact_id}", response_class=HTMLResponse)
def artifact_detail(request: Request, case_id: str, artifact_id: int):
    case = db.get_case(case_id)
    art = db.get_artifact(artifact_id)
    if not case or not art or art["case_id"] != case_id:
        return HTMLResponse("Artifact not found", status_code=404)
    dz = db.get_dropzone(art["dropzone_id"])
    if not dz:
        return HTMLResponse("Dropzone not found", status_code=404)
    dz_dir = db.dropzone_dir(case_id, dz["name"])
    path = (dz_dir / art["path"]).resolve()
    base = dz_dir.resolve()
    if not path.is_relative_to(base):
        return HTMLResponse("Invalid artifact path", status_code=404)
    preview_kind = "missing"
    preview_text = ""
    hex_preview = ""
    truncated = False
    file_size = art.get("size")
    if path.exists() and path.is_file():
        st = path.stat()
        file_size = st.st_size
        max_bytes = 150 * 1024
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
        truncated = len(raw) > max_bytes
        raw = raw[:max_bytes]
        sample = raw[:4096]
        nontext = sum(1 for b in sample if b < 9 or (13 < b < 32) or b == 127)
        is_binary = (b"\x00" in sample) or (bool(sample) and nontext / len(sample) > 0.2)
        if is_binary:
            preview_kind = "hex"
            lines = []
            for off in range(0, min(len(raw), 4096), 16):
                chunk = raw[off:off + 16]
                hexs = " ".join(f"{b:02x}" for b in chunk)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                lines.append(f"{off:08x}  {hexs:<47}  {asc}")
            hex_preview = "\n".join(lines)
        else:
            preview_kind = "text"
            try:
                text = raw.decode("utf-8")
            except Exception:
                text = raw.decode("latin-1", errors="replace")
            if art["kind"] == "json" or art["name"].lower().endswith(".json"):
                try:
                    text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
                except Exception:
                    pass
            preview_text = text
    src = art.get("source") or ""
    m = re.match(r"^output/run_\d+/extracted/(.*)$", art["path"] or "")
    display_path = m.group(1) if m else (art["path"] or "")
    return templates.TemplateResponse(request, "artifact_detail.html", {
        **_case_header_context(case),
        "art": art, "dz": dz, "origin": _artifact_origin(case_id, src),
        "display_path": display_path, "preview_kind": preview_kind, "preview_text": preview_text,
        "hex_preview": hex_preview, "truncated": truncated, "file_size": file_size,
        "file_exists": path.exists(),
    })


@app.get("/cases/{case_id}/artifacts/{artifact_id}/download")
def artifact_download(case_id: str, artifact_id: int):
    case = db.get_case(case_id)
    art = db.get_artifact(artifact_id)
    if not case or not art or art["case_id"] != case_id:
        return HTMLResponse("Artifact not found", status_code=404)
    dz = db.get_dropzone(art["dropzone_id"])
    if not dz:
        return HTMLResponse("Dropzone not found", status_code=404)
    dz_dir = db.dropzone_dir(case_id, dz["name"])
    path = (dz_dir / art["path"]).resolve()
    if not path.is_relative_to(dz_dir.resolve()) or not path.is_file():
        return HTMLResponse("Artifact file missing", status_code=404)
    return FileResponse(str(path), filename=art["name"], media_type="application/octet-stream")


@app.get("/runs/{run_id}", response_class=HTMLResponse)
def run_detail(request: Request, run_id: int):
    run = db.one("SELECT * FROM runs WHERE id=?", (run_id,))
    if not run:
        return HTMLResponse("Run not found", status_code=404)
    dz = db.get_dropzone(run["dropzone_id"])
    outputs = db.query(
        "SELECT a.* FROM artifacts a JOIN run_outputs ro ON ro.artifact_id=a.id WHERE ro.run_id=? ORDER BY a.id",
        (run_id,),
    )
    try:
        params = json.loads(run["params_json"] or "{}")
    except Exception:
        params = {}
    try:
        input_ids = json.loads(run["inputs_json"] or "[]")
    except Exception:
        input_ids = []
    inputs = []
    for aid in input_ids:
        a = db.get_artifact(aid)
        if a:
            inputs.append(a)
    log_text = ""
    if run["stdout_path"] and dz:
        p = db.dropzone_dir(run["case_id"], dz["name"]) / run["stdout_path"]
        if p.exists():
            log_text = p.read_text(encoding="utf-8", errors="replace")[-100000:]
    case = db.get_case(run["case_id"]) or {
        "id": run["case_id"], "title": run["case_id"], "status": "unknown",
        "created_at": "", "updated_at": "", "summary": "",
    }
    ctx = _case_header_context(case) if db.get_case(run["case_id"]) else {
        "case": case, "busy": False, "jobs": [], "active_job": None, "current_run": None,
        "current_progress": None, "latest_ingest": None, "latest_analysis": None,
        "extra_jobs": [], "event_count": 0, "flagged_count": 0,
    }
    return templates.TemplateResponse(request, "run_detail.html", {
        **ctx, "run": run, "dz": dz, "outputs": outputs, "params": json.dumps(params, indent=2),
        "inputs": inputs, "log_text": log_text, "run_progress": _run_progress(run["case_id"], run),
    })


@app.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_detail_page(request: Request, job_id: int):
    job = db.one("SELECT * FROM jobs WHERE id=?", (job_id,))
    if not job:
        return HTMLResponse("Job not found", status_code=404)
    return templates.TemplateResponse(request, "job_detail.html", _job_detail_context(job))


@app.get("/jobs/{job_id}/fragment", response_class=HTMLResponse)
def job_detail_fragment(job_id: int):
    job = db.one("SELECT * FROM jobs WHERE id=?", (job_id,))
    if not job:
        return HTMLResponse("Job not found", status_code=404)
    return _render_fragment("_job_detail_region.html", _job_detail_context(job, include_header=False))


@app.get("/cases/{case_id}/process", response_class=HTMLResponse)
def process_page(request: Request, case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    ctx = _case_header_context(case)
    return templates.TemplateResponse(request, "process.html", {
        **ctx, "mermaid_def": process_graph.build_process_graph(case_id),
    })


@app.get("/cases/{case_id}/fragments/process", response_class=HTMLResponse)
def fragment_process(case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    _jobs, busy, _active_job, _current_run = _case_status_bits(case)
    return _render_fragment("_process_graph_region.html", {
        "case": case, "busy": busy, "mermaid_def": process_graph.build_process_graph(case_id),
    })


@app.get("/cases/{case_id}/agent-log", response_class=HTMLResponse)
def agent_log_page(request: Request, case_id: str):
    case = db.get_case(case_id)
    if not case:
        return HTMLResponse("Case not found", status_code=404)
    msgs = db.query("SELECT * FROM agent_messages WHERE case_id=? ORDER BY id DESC LIMIT 200", (case_id,))
    msgs = list(reversed(msgs))
    for m in msgs:
        m["extra"] = parse_json(m.get("extra_json"), {}) or {}
    return templates.TemplateResponse(request, "agent_log.html", {
        **_case_header_context(case), "messages": msgs,
    })
