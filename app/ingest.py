import csv
import io
import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from . import config, db, documents, runner, scan_roots, timeline

log = logging.getLogger("dfir.ingest")

ARCHIVE_SUFFIXES = (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz", ".cab", ".wpress")
ARCHIVE_EXTRACTOR_TOOLS = ("7z", "wpress")

EVIDENCE_KINDS = {
    "evtx", "evtx_legacy", "registry", "mft", "prefetch", "lnk", "ese", "ntds",
}
WINDOWS_KINDS = EVIDENCE_KINDS

MAX_CONTENT_BYTES = 200 * 1024 * 1024
MAX_TABLE_ROWS = 200000
MAX_TEXT_LINES = 200000
EVENT_CHUNK = 5000

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_KEYS = {
    "targetusername", "subjectusername", "username", "user", "accountname",
    "userid", "user_name", "samaccountname", "account", "actor", "owner",
    "targetuser", "subjectuser", "userprincipalname",
}
IP_KEYS = {
    "ipaddress", "sourceip", "srcip", "clientip", "ip", "remoteip", "src_ip",
    "client_ip", "source_address", "ip_address",
}
TS_CANDIDATES = [
    "creationdate", "creationtime", "timestamp", "time", "datetime", "date",
    "_time", "@timestamp", "eventtime", "activitydatetime", "createddatetime",
    "timegenerated", "starttime", "lastmodified", "published", "eventdate",
]
USER_CANDIDATES = [
    "userid", "userids", "user", "username", "account", "accountname",
    "targetusername", "subjectusername", "user_name", "actor", "identity",
]
IP_CANDIDATES = [
    "clientip", "ip", "ipaddress", "sourceip", "src_ip", "remoteip", "client_ip",
]
HOST_CANDIDATES = [
    "workload", "host", "hostname", "computer", "computername", "device",
]
OP_CANDIDATES = [
    "operations", "operation", "eventid", "event_id", "recordtype", "eventtype",
    "type", "activity", "action",
]


def _truncate(s, n):
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def _to_ts(value, assume_tz=None):
    """Normalize a timestamp to naive UTC.

    Explicit numeric epochs and offsets are honored. Naive wall-clock values use
    assume_tz when supplied, otherwise the configured evidence timezone (UTC by
    default for source-specific parsers passed below).
    """
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            av = abs(value)
            if av > 1e17:
                unit = "ns"
            elif av > 1e14:
                unit = "us"
            elif av > 1e11:
                unit = "ms"
            else:
                unit = "s"
            ts = pd.to_datetime(value, unit=unit, utc=True, errors="coerce")
        else:
            ts = pd.to_datetime(value, errors="coerce")
            if pd.isna(ts):
                return None
            if getattr(ts, "tzinfo", None) is None:
                tz = assume_tz if assume_tz is not None else config.evidence_timezone("UTC")
                ts = ts.tz_localize(tz)
            ts = ts.tz_convert("UTC")
        if pd.isna(ts):
            return None
        return ts.tz_convert(None).to_pydatetime()
    except Exception:
        return None


def _plaso_ts(ev):
    ts = ev.get("timestamp")
    if ts not in (None, ""):
        return _to_ts(ts, assume_tz="UTC")
    dt = ev.get("date_time")
    if isinstance(dt, dict) and dt.get("timestamp") is not None:
        raw = dt["timestamp"]
        if dt.get("__class_name__") == "Filetime" and isinstance(raw, (int, float)):
            return _to_ts((raw - 116444736000000000) / 10.0, assume_tz="UTC")
        return _to_ts(raw, assume_tz="UTC")
    return None


def _find_key_values(obj, keys, out=None, depth=0):
    if out is None:
        out = []
    if depth > 6:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in keys and not isinstance(v, (dict, list)) and v not in (None, ""):
                s = str(v).strip()
                if s and s not in ("-", "null", "None"):
                    out.append(s)
            if isinstance(v, (dict, list)):
                _find_key_values(v, keys, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:50]:
            if isinstance(v, (dict, list)):
                _find_key_values(v, keys, out, depth + 1)
    return out


def _first_ip(candidates):
    for c in candidates:
        m = IPV4_RE.search(c)
        if m:
            try:
                parts = [int(x) for x in m.group(0).split(".")]
                if all(0 <= p <= 255 for p in parts) and not m.group(0).startswith("0."):
                    return m.group(0)
            except Exception:
                continue
    return ""


def _extract_user_ip(obj):
    user = ""
    ips = []
    try:
        u = _find_key_values(obj, USER_KEYS)
        if u:
            user = u[0]
        ips = _find_key_values(obj, IP_KEYS)
    except Exception:
        pass
    src_ip = ""
    for c in ips:
        src_ip = _first_ip([c])
        if src_ip:
            break
    return _truncate(user, 200), src_ip


def _iter_json_records(path):
    """Yield dict records from JSONL, a JSON array, or a JSON object."""
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        return
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        head = fh.read(4096).lstrip()
    if not head:
        return
    if head[0] in "[{":
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        yield item
                return
            if isinstance(data, dict):
                for key in ("detections", "events", "records", "items", "value", "Records"):
                    if isinstance(data.get(key), list):
                        for item in data[key]:
                            if isinstance(item, dict):
                                yield item
                        return
                yield data
                return
        except json.JSONDecodeError:
            pass
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                yield obj


def parse_chainsaw(path):
    events = []
    for rec in _iter_json_records(path):
        det = rec.get("detection") if isinstance(rec.get("detection"), dict) else {}
        doc = rec.get("document") if isinstance(rec.get("document"), dict) else {}
        data = doc.get("data") if isinstance(doc.get("data"), dict) else {}
        ev = rec.get("event") if isinstance(rec.get("event"), dict) else {}
        if not ev and isinstance(rec.get("Event"), dict):
            ev = rec["Event"]
        if not ev and isinstance(data.get("Event"), dict):
            ev = data["Event"]
        name = det.get("name") or det.get("rule") or rec.get("rule") or rec.get("name") or "chainsaw detection"
        level = str(det.get("level") or rec.get("level") or "info").lower()
        eid = ev.get("EventID") or ev.get("EventId") or ev.get("event_id")
        if eid is None and isinstance(ev.get("System"), dict):
            eid = ev["System"].get("EventID")
        ts = rec.get("timestamp") or ev.get("timestamp") or ev.get("TimeCreated")
        comp = (rec.get("computer") or rec.get("host") or ev.get("Computer") or ev.get("computer")
                or (ev.get("System") or {}).get("Computer") or "")
        user, src_ip = _extract_user_ip(ev)
        detail = ""
        if isinstance(ev.get("EventData"), dict):
            detail = json.dumps(ev["EventData"], ensure_ascii=False)
        elif ev:
            detail = json.dumps(ev, ensure_ascii=False)
        message = f"{name}"
        if detail:
            message += f" | {_truncate(detail, 1800)}"
        events.append({
            "timestamp": _to_ts(ts, assume_tz="UTC"),
            "timestamp_raw": str(ts or ""),
            "source": "chainsaw",
            "host": str(comp),
            "user": user,
            "src_ip": src_ip,
            "event_id": str(eid if eid is not None else ""),
            "level": level,
            "message": _truncate(message, 4000),
            "raw": _truncate(json.dumps(rec, ensure_ascii=False), 8000),
        })
    return events


def parse_hayabusa(path):
    events = []
    for ev in _iter_json_records(path):
        ts = ev.get("Timestamp") or ev.get("timestamp")
        rule = ev.get("RuleTitle") or ev.get("RuleName") or "hayabusa detection"
        details = ev.get("Details") or ev.get("DetailsJson") or ""
        details_txt = details if isinstance(details, str) else json.dumps(details, ensure_ascii=False)
        message = rule
        if details_txt:
            message += f" | {_truncate(details_txt, 1800)}"
        event_id = ev.get("EventID") if ev.get("EventID") is not None else ev.get("EventId")
        user, src_ip = _extract_user_ip(ev)
        if not user:
            user = str(ev.get("User") or ev.get("UserName") or ev.get("SubjectUserName") or "")
        events.append({
            "timestamp": _to_ts(ts, assume_tz="UTC"),
            "timestamp_raw": str(ts or ""),
            "source": "hayabusa",
            "host": str(ev.get("Computer") or ev.get("ComputerName") or ""),
            "user": user,
            "src_ip": src_ip,
            "event_id": str(event_id if event_id is not None else ""),
            "level": str(ev.get("Level") or "").lower(),
            "message": _truncate(message, 4000),
            "raw": _truncate(json.dumps(ev, ensure_ascii=False), 8000),
        })
    return events


def parse_thor(path):
    events = []
    for rec in _iter_json_records(path):
        rtype = str(rec.get("type") or "")
        meta = rec.get("meta") if isinstance(rec.get("meta"), dict) else {}
        level = str(meta.get("level") or "").lower()
        module = str(meta.get("module") or "")
        msg = rec.get("message") or ""
        fields = rec.get("fields") or {}
        is_assessment = rtype == "THOR assessment"
        is_msg_det = rtype == "THOR message" and level in ("warning", "alert", "error") and module not in (
            "Startup", "Init", "CPULimit", "Report"
        ) and "should be started" not in str(msg)
        if not (is_assessment or is_msg_det):
            continue
        text = str(msg)
        if fields:
            try:
                text += " | " + json.dumps(fields, ensure_ascii=False)
            except Exception:
                text += " | " + str(fields)
        ts = meta.get("time")
        # THOR runs in a tool container against evidence; its meta.hostname is the container hostname
        # and fields.owner is a file owner (e.g. 1000) — neither is the investigated host/user.
        events.append({
            "timestamp": _to_ts(ts, assume_tz="UTC"),
            "timestamp_raw": str(ts or ""),
            "source": "thor",
            "host": "",
            "user": "",
            "src_ip": "",
            "event_id": module,
            "level": level or ("warning" if is_assessment else "info"),
            "message": _truncate(text, 4000),
            "raw": _truncate(json.dumps(rec, ensure_ascii=False), 8000),
        })
    return events


def parse_plaso(path):
    events = []
    grp = []
    grp_desc = []
    grp_seen = {}
    last_ts_key = object()
    first_line = True

    def flush_group():
        nonlocal grp, grp_desc, grp_seen
        for ev_obj, descs in zip(grp, grp_desc):
            base = ev_obj.pop("_base_message", ev_obj.get("message") or "")
            desc_txt = " / ".join(sorted(d for d in descs if d))
            ev_obj["message"] = _truncate(f"{base} [{desc_txt}]" if desc_txt else base, 4000)
            events.append(ev_obj)
        grp = []
        grp_desc = []
        grp_seen = {}

    def make_event(ev):
        ts = _plaso_ts(ev)
        message = ev.get("message") or ev.get("desc") or ev.get("data_type") or ""
        eid = ev.get("event_identifier")
        if eid is None:
            eid = ev.get("event_id")
        src_ip = ""
        for k in ("ip_address", "source_ip", "src_ip", "client_ip", "ip"):
            v = ev.get(k)
            if v:
                m = IPV4_RE.search(str(v))
                if m:
                    src_ip = m.group(0)
                    break
        return {
            "timestamp": ts,
            "timestamp_raw": str(ev.get("timestamp") or ""),
            "source": str(ev.get("data_type") or ev.get("parser") or "plaso"),
            "host": str(ev.get("hostname") or ev.get("host") or ""),
            "user": str(ev.get("username") or ev.get("user") or ""),
            "src_ip": src_ip,
            "event_id": str(eid if eid is not None else ""),
            "level": str(ev.get("event_level") if ev.get("event_level") is not None else ""),
            "message": message,
            "raw": _truncate(json.dumps(ev, ensure_ascii=False), 2000),
        }

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                if first_line and line.startswith("["):
                    first_line = False
                first_line = False
                continue
            first_line = False
            if not isinstance(ev, dict):
                continue
            ev_obj = make_event(ev)
            ts_key = ev_obj["timestamp"]
            if ts_key is None:
                ts_key = str(ev.get("timestamp") or ev.get("date_time") or "")
            if ts_key != last_ts_key:
                flush_group()
                if len(events) >= EVENT_CHUNK:
                    yield events
                    events = []
                last_ts_key = ts_key
            desc = str(ev.get("timestamp_desc") or "").strip()
            base = ev_obj["message"]
            key = (ev_obj["source"], base, ev_obj["host"], ev_obj["user"], ev_obj["event_id"], ev_obj["src_ip"])
            if key in grp_seen:
                idx = grp_seen[key]
                if desc:
                    grp_desc[idx].add(desc)
                continue
            ev_obj["_base_message"] = base
            grp_seen[key] = len(grp)
            grp.append(ev_obj)
            grp_desc.append(set([desc]) if desc else set())
    flush_group()
    if events:
        yield events


def _output_artifacts(run_id):
    return db.query(
        "SELECT a.* FROM artifacts a JOIN run_outputs ro ON ro.artifact_id=a.id WHERE ro.run_id=? ORDER BY a.id",
        (run_id,),
    )


def _parse_chunked(tool, path):
    if tool == "plaso":
        return parse_plaso(path)
    if tool == "thor-lite":
        return [parse_thor(path)]
    events = parse_chainsaw(path) if tool == "chainsaw" else parse_hayabusa(path)
    return [events]


def normalize_run(run):
    run_id = run["id"]
    key = f"normalized_run_{run_id}"
    if db.get_meta(key):
        return 0
    if run["status"] != "done":
        db.set_meta(key, "skipped")
        return 0
    tool = run["tool"]
    if tool not in ("chainsaw", "hayabusa", "plaso", "thor-lite"):
        db.set_meta(key, "skipped")
        return 0
    dz = db.get_dropzone(run["dropzone_id"])
    if not dz:
        db.set_meta(key, "skipped")
        return 0
    dz_dir = db.dropzone_dir(run["case_id"], dz["name"])
    total = 0
    for art in _output_artifacts(run_id):
        name = art["name"].lower()
        if tool == "chainsaw" and not (name.endswith(".json") or name.endswith(".jsonl")):
            continue
        if tool == "hayabusa" and not (name.endswith(".jsonl") or name.endswith(".json")):
            continue
        if tool == "plaso" and not name.endswith(".jsonl"):
            continue
        if tool == "thor-lite" and not (name.endswith(".json") or name.endswith(".jsonl")):
            continue
        path = dz_dir / art["path"]
        if not path.exists():
            continue
        for chunk in _parse_chunked(tool, path):
            if chunk:
                total += timeline.insert_events(
                    run["case_id"], chunk, tool=tool, artifact_id=art["id"],
                    run_id=run_id, dropzone_id=run["dropzone_id"],
                )
    db.set_meta(key, f"ok:{total}")
    return total


# ---------------------------------------------------------------------------
# Generic content normalizers (make every case timeline complete)
# ---------------------------------------------------------------------------

def _lower_map(row):
    return {str(k).strip().lower(): v for k, v in row.items() if k is not None}


def _pick(row_l, candidates):
    for c in candidates:
        if c in row_l and row_l[c] not in (None, ""):
            return row_l[c]
    return None


def _row_to_event(row, artifact_name, source_hint="", assume_tz=None):
    """Convert a tabular row (dict) to a normalized event dict, or None."""
    row_l = _lower_map(row)
    audit = None
    if isinstance(row_l.get("auditdata"), str) and row_l["auditdata"].strip().startswith("{"):
        try:
            audit = json.loads(row_l["auditdata"])
        except Exception:
            audit = None
    if isinstance(row_l.get("auditdata"), dict):
        audit = row_l["auditdata"]

    ts_raw = None
    user = ""
    src_ip = ""
    host = ""
    event_id = ""
    level = "info"
    source = source_hint or artifact_name
    op = ""
    message = ""

    if isinstance(audit, dict):
        ts_raw = audit.get("CreationTime")
        user = str(audit.get("UserId") or audit.get("UserKey") or "")
        src_ip = str(audit.get("ClientIP") or "")
        host = str(audit.get("Workload") or "Office365")
        op = str(audit.get("Operation") or "")
        event_id = str(audit.get("RecordType") or "")
        result = audit.get("ResultStatus")
        if str(result).lower() in ("false", "0", "failure", "failed"):
            level = "warning"
        source = op or str(audit.get("Workload") or source_hint or "ual")
        params = audit.get("Parameters")
        msg = f"{op or 'UAL record'} | user={user or '-'} ip={src_ip or '-'} workload={host or '-'} status={result}"
        if params:
            msg += " | params=" + _truncate(json.dumps(params, ensure_ascii=False), 300)
        message = msg
    else:
        ts_raw = _pick(row_l, TS_CANDIDATES)
        if ts_raw is None:
            for k, v in row_l.items():
                if v not in (None, "") and ("timestamp" in k or k.endswith("_time") or k.endswith("date")):
                    ts_raw = v
                    break
        user = str(_pick(row_l, USER_CANDIDATES) or "")
        src_ip = str(_pick(row_l, IP_CANDIDATES) or "")
        host = str(_pick(row_l, HOST_CANDIDATES) or "")
        op = str(_pick(row_l, OP_CANDIDATES) or "")
        event_id = str(_pick(row_l, ["eventid", "event_id", "recordtype", "id", "code", "status"]) or "")
        lvl = _pick(row_l, ["level", "severity", "loglevel"])
        if lvl:
            level = str(lvl).lower()
        source = op or source_hint or artifact_name
        # concise message from operation + a few meaningful fields
        parts = []
        if op:
            parts.append(op)
        skip = {"auditdata", "_raw", "raw", "punct", "meta"}
        shown = 0
        for k, v in row_l.items():
            if v in (None, "") or k in ("creationdate", "creationtime", "timestamp", "time", "date", "_time"):
                continue
            if any(x in k for x in ("splunk", "date_", "punct", "linecount", "timestartpos", "timeendpos")):
                continue
            if k in skip:
                continue
            s = _truncate(str(v).replace("\n", " "), 160)
            parts.append(f"{k}={s}")
            shown += 1
            if shown >= 5:
                break
        message = " | ".join(parts) or json.dumps(row, default=str)[:400]
        if not ts_raw:
            # check auditdata even if present in non-JSON row
            pass

    ts = _to_ts(ts_raw, assume_tz="UTC" if isinstance(audit, dict) else assume_tz)
    if ts is None:
        return None
    if not src_ip:
        m = IPV4_RE.search(str(_pick(row_l, IP_CANDIDATES) or ""))
        src_ip = m.group(0) if m else ""
    return {
        "timestamp": ts,
        "timestamp_raw": str(ts_raw),
        "source": _truncate(source, 200),
        "host": _truncate(host, 200),
        "user": _truncate(user, 200),
        "src_ip": _truncate(src_ip, 64),
        "event_id": _truncate(event_id, 100),
        "level": level,
        "message": _truncate(message, 4000),
        "raw": _truncate(json.dumps(row, ensure_ascii=False, default=str), 2000),
    }


def _insert_rows(case_id, dropzone_id, artifact_id, events):
    total = 0
    buf = []
    for ev in events:
        if ev is None:
            continue
        buf.append(ev)
        if len(buf) >= EVENT_CHUNK:
            total += timeline.insert_events(case_id, buf, tool="ingest", artifact_id=artifact_id,
                                            run_id=None, dropzone_id=dropzone_id)
            buf = []
    if buf:
        total += timeline.insert_events(case_id, buf, tool="ingest", artifact_id=artifact_id,
                                        run_id=None, dropzone_id=dropzone_id)
    return total


def _normalize_csv(path, artifact_name, assume_tz=None):
    size = path.stat().st_size
    if size > MAX_CONTENT_BYTES:
        return
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        sample = fh.read(16384)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        except Exception:
            dialect = csv.excel
        reader = csv.reader(fh, dialect)
        try:
            header = next(reader)
        except StopIteration:
            return
        header = [str(h).strip() for h in header]
        if not header or len(header) < 2:
            return
        lower = [h.lower() for h in header]
        if not (any(h in TS_CANDIDATES for h in lower) or "auditdata" in lower):
            # maybe header has a timestamp-like col
            if not any(("timestamp" in h or "date" in h or "time" in h) for h in lower):
                return
        events = []
        for i, row in enumerate(reader):
            if i >= MAX_TABLE_ROWS:
                break
            if not row:
                continue
            if len(row) < len(header):
                row = row + [""] * (len(header) - len(row))
            elif len(row) > len(header):
                row = row[:len(header)]
            d = dict(zip(header, row))
            ev = _row_to_event(d, artifact_name, source_hint=Path(artifact_name).stem, assume_tz=assume_tz)
            if ev:
                events.append(ev)
                if len(events) >= EVENT_CHUNK:
                    yield events
                    events = []
        if events:
            yield events


def _normalize_spreadsheet(path, artifact_name, assume_tz=None):
    if path.stat().st_size > MAX_CONTENT_BYTES:
        return
    try:
        sheets = pd.read_excel(path, sheet_name=None, dtype=str)
    except Exception:
        return
    for sheet_name, df in sheets.items():
        if df is None or df.empty:
            continue
        lower = [str(c).strip().lower() for c in df.columns]
        if not (any(h in TS_CANDIDATES for h in lower) or any(
            ("timestamp" in h or "date" in h or "time" in h) for h in lower
        )):
            continue
        source_hint = Path(artifact_name).stem + (f" [{sheet_name}]" if sheet_name not in (None, "Sheet1") else "")
        events = []
        for i, rec in enumerate(df.to_dict(orient="records")):
            if i >= MAX_TABLE_ROWS:
                break
            ev = _row_to_event(rec, artifact_name, source_hint=source_hint, assume_tz=assume_tz)
            if ev:
                events.append(ev)
                if len(events) >= EVENT_CHUNK:
                    yield events
                    events = []
        if events:
            yield events


def _normalize_json_file(path, artifact_name, assume_tz=None):
    if path.stat().st_size > MAX_CONTENT_BYTES:
        return
    events = []
    recs = 0
    for rec in _iter_json_records(path):
        recs += 1
        if recs > MAX_TABLE_ROWS:
            break
        # only dict records with timestamp-like or auditdata fields
        row_l = _lower_map(rec)
        if isinstance(rec.get("AuditData"), str) or isinstance(row_l.get("auditdata"), (dict, str)):
            pass
        if not (any(k in row_l for k in TS_CANDIDATES) or "auditdata" in row_l):
            continue
        ev = _row_to_event(rec, artifact_name, source_hint=Path(artifact_name).stem, assume_tz=assume_tz)
        if ev:
            events.append(ev)
            if len(events) >= EVENT_CHUNK:
                yield events
                events = []
    if events:
        yield events


ACCESS_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)
GENERIC_TS_RE = re.compile(
    r'^\s*\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?[\s:\-]+(.*)$'
)


def _normalize_text_log(path, artifact_name, assume_tz=None):
    if path.stat().st_size > MAX_CONTENT_BYTES:
        return
    events = []
    parsed_access = 0
    parsed_generic = 0
    lines_seen = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            lines_seen += 1
            if lines_seen > MAX_TEXT_LINES:
                break
            line = line.rstrip("\n\r")
            if not line:
                continue
            m = ACCESS_RE.match(line)
            if m:
                ip, ts_raw, req, status, size_raw, referer, ua = m.groups()
                try:
                    dt = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S %z")
                    ts_iso = dt.astimezone(timezone.utc).replace(tzinfo=None).isoformat(sep=" ")
                    ts_assume = "UTC"
                except Exception:
                    ts_iso = ts_raw
                    ts_assume = assume_tz
                parts = req.split()
                method = parts[0] if parts else ""
                target = parts[1] if len(parts) > 1 else req
                lvl = "warning" if str(status).isdigit() and int(status) >= 400 else "info"
                msg = f"{method} {target} -> {status} ({size_raw} bytes)"
                if ua:
                    msg += f" UA={ua}"
                if referer and referer != "-":
                    msg += f" ref={referer}"
                events.append({
                    "timestamp": _to_ts(ts_iso, assume_tz=ts_assume),
                    "timestamp_raw": ts_raw,
                    "source": "web_access",
                    "host": "",
                    "user": "",
                    "src_ip": ip,
                    "event_id": str(status),
                    "level": lvl,
                    "message": _truncate(msg, 1500),
                    "raw": _truncate(line, 2000),
                })
                parsed_access += 1
                if len(events) >= EVENT_CHUNK:
                    yield events
                    events = []
                continue
            m2 = GENERIC_TS_RE.match(line)
            if m2:
                ts_raw, rest = m2.groups()
                lvl = "info"
                low = rest.lower()
                if "error" in low or "fail" in low or "denied" in low:
                    lvl = "warning"
                ipm = IPV4_RE.search(line)
                events.append({
                    "timestamp": _to_ts(ts_raw, assume_tz=assume_tz),
                    "timestamp_raw": ts_raw,
                    "source": artifact_name,
                    "host": "",
                    "user": "",
                    "src_ip": ipm.group(0) if ipm else "",
                    "event_id": "",
                    "level": lvl,
                    "message": _truncate(rest or line, 1500),
                    "raw": _truncate(line, 2000),
                })
                parsed_generic += 1
                if len(events) >= EVENT_CHUNK:
                    yield events
                    events = []
    if events:
        yield events


def _evidence_artifacts(case_id, dropzone_id, evidence_id=None):
    arts = db.list_evidence_artifacts(dropzone_id, evidence_id) if evidence_id is not None else db.list_artifacts(dropzone_id)
    run_tools = {r["id"]: r["tool"] for r in db.query(
        "SELECT id, tool FROM runs WHERE case_id=?", (case_id,)
    )}
    out = []
    for a in arts:
        src = a.get("source") or ""
        if src == "upload":
            out.append(a)
        elif src.startswith("run:"):
            try:
                rid = int(src.split(":", 1)[1])
            except Exception:
                continue
            if run_tools.get(rid) in ("7z", "wpress"):
                out.append(a)
    return out


def _artifact_naive_tz(artifact_name):
    """Default timezone for naive tabular/text timestamps.

    Known UTC exports (O365/UAL/audit files) stay UTC; other local wall-clock
    files use the configured evidence timezone.
    """
    n = (artifact_name or "").lower()
    if any(k in n for k in ("o365", "office365", "ual", "audit")):
        return "UTC"
    return config.evidence_timezone("UTC")


def _is_zip_derived(art, arts_by_id):
    """True when the artifact was extracted from a .zip archive (DOS local mtimes)."""
    pid = art.get("parent_id")
    seen = set()
    while pid and pid in arts_by_id and pid not in seen:
        seen.add(pid)
        parent = arts_by_id[pid]
        if str(parent.get("name") or "").lower().endswith(".zip"):
            return True
        pid = parent.get("parent_id")
    return False


def normalize_content(case_id, dropzone_id, evidence_id=None):
    """Guarantee timeline content by extracting tabular/log/JSON records and file events."""
    dz = db.get_dropzone(dropzone_id)
    if not dz:
        return 0
    dz_dir = db.dropzone_dir(case_id, dz["name"])
    arts = _evidence_artifacts(case_id, dropzone_id, evidence_id=evidence_id)
    arts_by_id = {a["id"]: a for a in db.list_artifacts(dropzone_id)}
    total = 0
    fs_events = []
    for art in arts:
        ckey = f"content_norm_{art['id']}"
        fkey = f"fs_norm_{art['id']}"
        path = dz_dir / art["path"]
        name = art["name"]
        kind = art["kind"]
        assume_tz = _artifact_naive_tz(name)
        if not path.exists() or not path.is_file():
            db.set_meta(ckey, "missing")
            continue
        if not db.get_meta(ckey):
            if kind in documents.DOCUMENT_KINDS:
                try:
                    documents.extract_document(case_id, dropzone_id, dz_dir, art)
                    db.set_meta(ckey, "ok:document")
                except Exception as exc:
                    db.set_meta(ckey, f"error:{str(exc)[:150]}")
            else:
             try:
                chunks = []
                if kind == "table" or name.lower().endswith((".csv", ".tsv")):
                    chunks = list(_normalize_csv(path, name, assume_tz=assume_tz))
                elif kind == "spreadsheet" or name.lower().endswith((".xlsx", ".xls", ".xlsm", ".ods")):
                    chunks = list(_normalize_spreadsheet(path, name, assume_tz=assume_tz))
                elif kind == "json" or name.lower().endswith((".json", ".jsonl", ".ndjson")):
                    chunks = list(_normalize_json_file(path, name, assume_tz=assume_tz))
                elif kind == "text" or name.lower().endswith((".log", ".txt")):
                    chunks = list(_normalize_text_log(path, name, assume_tz=assume_tz))
                if chunks:
                    n = 0
                    for ch in chunks:
                        if ch:
                            n += timeline.insert_events(
                                case_id, ch, tool="ingest", artifact_id=art["id"],
                                run_id=None, dropzone_id=dropzone_id,
                            )
                    total += n
                    db.set_meta(ckey, f"ok:{n}")
                else:
                    db.set_meta(ckey, "ok:0")
             except Exception as exc:
                db.set_meta(ckey, f"error:{str(exc)[:150]}")
        if not db.get_meta(fkey) and kind not in ("archive",):
            try:
                st = path.stat()
                is_zip = _is_zip_derived(art, arts_by_id)
                if is_zip:
                    zip_tz_name = config.EVIDENCE_TIMEZONE
                    if not zip_tz_name:
                        # DOS/ZIP timestamps are local wall-clock with no timezone;
                        # refuse to present them as UTC when no zone is configured.
                        db.set_meta(fkey, "skipped:zip-timezone-not-configured")
                        continue
                    zinfo = config.evidence_timezone("UTC")
                    wall_naive = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).replace(tzinfo=None)
                    mt = wall_naive.replace(tzinfo=zinfo).astimezone(timezone.utc)
                    tz_note = str(zip_tz_name)
                else:
                    mt = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                    tz_note = "UTC"
                msg = f"File modified: {art['path']} ({kind}, {st.st_size} bytes)"
                if is_zip:
                    msg += f" [ZIP local wall time interpreted as {tz_note}]"
                fs_events.append({
                    "timestamp": mt.isoformat(),
                    "timestamp_raw": mt.isoformat(),
                    "source": "fs",
                    "host": "",
                    "user": "",
                    "src_ip": "",
                    "event_id": "",
                    "level": "info",
                    "message": _truncate(msg, 1000),
                    "raw": _truncate(json.dumps({
                        "artifact_id": art["id"], "path": art["path"], "kind": kind,
                        "size": st.st_size, "sha256": art.get("sha256", ""),
                        "zip_dos_local_time": is_zip, "source_timezone": tz_note,
                    }), 1000),
                })
                db.set_meta(fkey, "ok")
            except Exception:
                db.set_meta(fkey, "error")
    if fs_events:
        # insert fs events in one batch per dropzone
        total += _insert_rows(case_id, dropzone_id, None, fs_events)
    return total


THOR_AUTO_KINDS = EVIDENCE_KINDS | {"executable", "web_script", "webshell_candidate", "script"}


def _archive_artifacts(dz_id, evidence_id=None):
    arts = db.list_evidence_artifacts(dz_id, evidence_id) if evidence_id is not None else db.list_artifacts(dz_id)
    return [a for a in arts if a["name"].lower().endswith(ARCHIVE_SUFFIXES)]


def _archive_tool_for(art, dz_dir):
    try:
        return scan_roots.archive_tool_for_path(dz_dir / art["path"])
    except Exception:
        return "7z"


def _already_extracted(dz_id, evidence_id=None):
    ids = set()
    if evidence_id is None:
        rows = db.query(
            "SELECT inputs_json FROM runs WHERE dropzone_id=? AND tool IN ('7z','wpress') AND status IN ('done','error')",
            (dz_id,),
        )
    else:
        rows = db.query(
            "SELECT inputs_json FROM runs WHERE dropzone_id=? AND evidence_id=? AND tool IN ('7z','wpress') "
            "AND status IN ('done','error')",
            (dz_id, evidence_id),
        )
    for r in rows:
        try:
            ids.update(int(x) for x in json.loads(r["inputs_json"] or "[]"))
        except Exception:
            pass
    return ids


def _rebuild_sessions(case_id, dropzone_id):
    try:
        n = timeline.build_sessions(case_id, dropzone_id)
        if n and config.SESSION_LLM_ENABLED:
            timeline.enrich_sessions(case_id, dropzone_id)
    except Exception:
        pass


def _run_jobs(case_id, dropzone_id, jobs, origin="ingest"):
    """Queue all jobs first, then wait, so the tool lanes can run them concurrently."""
    queued = []
    for idx, job in enumerate(jobs or []):
        tool = job.get("tool")
        try:
            run_id = runner.submit_tool(
                tool, job.get("params") or {}, job.get("inputs") or [],
                origin=origin, case_id=case_id, dropzone_id=dropzone_id,
                evidence_id=job.get("evidence_id"), scope_path=job.get("scope_path"),
            )
            queued.append((idx, job, run_id))
        except Exception as exc:
            log.warning("ingest queue failed for %s: %s", tool, exc)
            try:
                db.set_meta(f"ingest_queue_error_{case_id}_{tool}_{idx}", str(exc)[:1000])
            except Exception:
                pass
    results = {}
    for idx, job, run_id in queued:
        try:
            if getattr(config, "TOOL_INLINE", False):
                res = runner.execute_queued_run(run_id, worker_id="inline")
            else:
                res = runner.wait_tool(run_id)
        except Exception as exc:
            log.warning("ingest tool %s (%s) failed: %s", job.get("tool"), run_id, exc)
            res = None
        key = job.get("key")
        results[key if key is not None else idx] = res
    return results


def _safe_run(tool, params=None, inputs=None, case_id=None, dropzone_id=None, evidence_id=None, scope_path=None, origin="ingest"):
    job = {
        "tool": tool, "params": params or {}, "inputs": inputs or [],
        "evidence_id": evidence_id, "scope_path": scope_path,
    }
    return _run_jobs(case_id, dropzone_id, [job], origin=origin).get(0)


def _latest_output_dir(dz_dir, run_result, suffix="extracted"):
    if not run_result:
        return None
    rid = run_result.get("run_id")
    if not rid:
        return None
    d = dz_dir / "output" / f"run_{rid}" / suffix
    return d if d.exists() and d.is_dir() else None


def _tree_summary(case_id, dropzone_id, dz_dir, evidence_id, target_art=None, scope_dir=None):
    if not config.DISSECT_INGEST:
        return None
    inputs = [target_art["id"]] if target_art else []
    res = _safe_run(
        "dissect-fs", {"operation": "tree", "path": "*"}, inputs,
        case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id,
        scope_path=scope_dir,
    )
    if not res or res.get("status") != "done":
        return None
    for o in res.get("outputs") or []:
        if o.get("name") == "tree.json":
            try:
                return json.loads((dz_dir / o["path"]).read_text(encoding="utf-8"))
            except Exception:
                return None
    return None


def _queue_archive_extractions(case_id, dropzone_id, dz_dir, targets):
    """Queue all pending archive runs before waiting so the normal lane can run them in parallel."""
    queued = []
    for eid, art in targets:
        tool = _archive_tool_for(art, dz_dir)
        manifest = runner.load_manifest(tool) or {}
        if not runner.image_available(manifest.get("image", "")):
            continue
        try:
            run_id = runner.submit_tool(
                tool, {}, [art["id"]], origin="ingest", case_id=case_id,
                dropzone_id=dropzone_id, evidence_id=eid,
            )
            queued.append((run_id, tool, art))
        except Exception as exc:
            log.warning("archive queue failed for artifact #%s (%s): %s", art.get("id"), tool, exc)
            try:
                db.set_meta(f"archive_extract_error_{art.get('id')}", str(exc)[:1000])
            except Exception:
                pass
    results = []
    for run_id, tool, art in queued:
        try:
            if getattr(config, "TOOL_INLINE", False):
                res = runner.execute_queued_run(run_id, worker_id="inline")
            else:
                res = runner.wait_tool(run_id)
            results.append(res)
        except Exception as exc:
            log.warning("archive extraction %s (artifact #%s) failed: %s", run_id, art.get("id"), exc)
            try:
                db.set_meta(f"archive_extract_error_{art.get('id')}", str(exc)[:1000])
            except Exception:
                pass
    return results


def _pending_archive_targets(dropzone_id, evidence_ids):
    targets = []
    seen = set()
    for eid in evidence_ids:
        extracted = _already_extracted(dropzone_id, eid)
        for art in _archive_artifacts(dropzone_id, eid):
            if art["id"] in extracted or art["id"] in seen:
                continue
            seen.add(art["id"])
            targets.append((art.get("evidence_id") or eid, art))
    return targets


def _extract_archives(case_id, dropzone_id, dz_dir, evidence_id):
    for _ in range(4):
        targets = _pending_archive_targets(dropzone_id, [evidence_id])
        if not targets:
            break
        _queue_archive_extractions(case_id, dropzone_id, dz_dir, targets)


def _pre_extract_archives(case_id, dropzone_id, dz_dir, evidence_ids):
    for _ in range(4):
        targets = _pending_archive_targets(dropzone_id, evidence_ids)
        if not targets:
            break
        _queue_archive_extractions(case_id, dropzone_id, dz_dir, targets)


def _extracted_scopes(dz_dir, dropzone_id, evidence_id):
    rows = db.query(
        "SELECT id, tool FROM runs WHERE dropzone_id=? AND evidence_id=? AND tool IN ('7z','wpress') "
        "AND status='done' ORDER BY id",
        (dropzone_id, evidence_id),
    )
    scopes = []
    seen = set()
    for r in rows:
        d = dz_dir / "output" / f"run_{r['id']}" / "extracted"
        if d.exists() and d.is_dir():
            key = str(d.resolve())
            if key not in seen:
                seen.add(key)
                scopes.append((r["id"], r["tool"], d))
    return scopes


def _thor_scope_exists(dropzone_id, evidence_id, scope_path):
    return bool(db.one(
        "SELECT id FROM runs WHERE dropzone_id=? AND evidence_id=? AND tool='thor-lite' "
        "AND scope_path=? AND status IN ('queued','running','done') ORDER BY id DESC LIMIT 1",
        (dropzone_id, evidence_id, str(scope_path)),
    ))


def _scan_root_jobs(case_id, dropzone_id, dz_dir, evidence_id, scope_dir):
    if not config.THOR_INGEST or not scan_roots.has_regular_files(scope_dir):
        return []
    roots = scan_roots.detect_scan_roots(scope_dir)
    if not roots:
        roots = scan_roots.classify_roots_with_llm(case_id, scope_dir)
    if not roots:
        log.warning("automatic THOR skipped for evidence #%s %s: no filesystem/webroot/KAPE scan root detected", evidence_id, scope_dir)
        try:
            db.set_meta(
                f"scan_root_none_{dropzone_id}_{evidence_id}_{Path(scope_dir).name}",
                "No filesystem/webroot/KAPE scan root detected; automatic THOR skipped",
            )
        except Exception:
            pass
        return []
    jobs = []
    for item in roots:
        try:
            scan_path = scan_roots.resolve_scan_root(scope_dir, item.get("path", "."))
        except Exception:
            continue
        if _thor_scope_exists(dropzone_id, evidence_id, scan_path):
            continue
        jobs.append({
            "key": f"thor:{scan_path}",
            "tool": "thor-lite", "params": {}, "inputs": [],
            "evidence_id": evidence_id, "scope_path": scan_path,
        })
    return jobs


def _auto_thor_scan(case_id, dropzone_id, dz_dir, evidence_id, scope_dir):
    jobs = _scan_root_jobs(case_id, dropzone_id, dz_dir, evidence_id, scope_dir)
    if not jobs:
        return []
    results = _run_jobs(case_id, dropzone_id, jobs)
    return [res for res in results.values() if res]


def _ingest_directory_scope(case_id, dropzone_id, dz_dir, evidence_id, scope_dir):
    arts = db.list_evidence_artifacts(dropzone_id, evidence_id)
    kinds = {a["kind"] for a in arts if a["kind"] not in ("archive",)}
    jobs = []
    if config.DISSECT_INGEST:
        jobs.append({
            "key": "tree", "tool": "dissect-fs",
            "params": {"operation": "tree", "path": "*"}, "inputs": [],
            "evidence_id": evidence_id, "scope_path": scope_dir,
        })
    if kinds & {"evtx", "evtx_legacy"}:
        for tool in ("chainsaw", "hayabusa"):
            jobs.append({
                "key": f"tu:{tool}", "tool": tool, "params": {}, "inputs": [],
                "evidence_id": evidence_id, "scope_path": scope_dir,
            })
    if (kinds & WINDOWS_KINDS) and config.DISSECT_INGEST and config.DISSECT_BUNDLE_INGEST:
        jobs.append({
            "key": "tu:dissect-bundle", "tool": "dissect-bundle", "params": {}, "inputs": [],
            "evidence_id": evidence_id, "scope_path": scope_dir,
        })
    if (kinds & EVIDENCE_KINDS) and config.PLASO_INGEST:
        jobs.append({
            "key": "tu:plaso", "tool": "plaso", "params": {}, "inputs": [],
            "evidence_id": evidence_id, "scope_path": scope_dir,
        })
    jobs.extend(_scan_root_jobs(case_id, dropzone_id, dz_dir, evidence_id, scope_dir))
    if jobs:
        _run_jobs(case_id, dropzone_id, jobs)


def _ingest_image_artifact(case_id, dropzone_id, dz_dir, evidence_id, image_art):
    summary = _tree_summary(case_id, dropzone_id, dz_dir, evidence_id, target_art=image_art) or {}
    os_guess = summary.get("os_guess")
    has_evtx = bool(summary.get("has_windows_evtx"))
    img_inputs = [image_art["id"]]

    jobs = []
    if config.DISSECT_INGEST:
        if os_guess == "windows" and config.DISSECT_BUNDLE_INGEST:
            jobs.append({
                "key": "os", "tool": "dissect-bundle", "params": {}, "inputs": img_inputs,
                "evidence_id": evidence_id,
            })
        elif os_guess == "linux":
            jobs.append({
                "key": "os", "tool": "dissect",
                "params": {"function": "osinfo,hostname,version,users"}, "inputs": img_inputs,
                "evidence_id": evidence_id,
            })
    if has_evtx and config.DISSECT_INGEST:
        jobs.append({
            "key": "evtx_extract", "tool": "dissect-fs",
            "params": {"operation": "extract", "path": "c:/Windows/System32/winevt/Logs/*"},
            "inputs": img_inputs, "evidence_id": evidence_id,
        })
    if config.PLASO_INGEST:
        jobs.append({
            "key": "plaso", "tool": "plaso", "params": {}, "inputs": img_inputs,
            "evidence_id": evidence_id,
        })
    if config.THOR_INGEST:
        jobs.append({
            "key": "thor_extract", "tool": "dissect-fs", "params": {"operation": "extract-all"},
            "inputs": img_inputs, "evidence_id": evidence_id,
        })
    results = _run_jobs(case_id, dropzone_id, jobs)

    next_jobs = []
    evtx_res = results.get("evtx_extract")
    evtx_scope = _latest_output_dir(dz_dir, evtx_res, "extracted")
    evtx_outputs = [o for o in (evtx_res or {}).get("outputs") or [] if o.get("name", "").lower().endswith(".evtx")]
    if evtx_scope and evtx_outputs:
        for tool in ("chainsaw", "hayabusa"):
            next_jobs.append({
                "key": f"evtx:{tool}", "tool": tool, "params": {}, "inputs": [],
                "evidence_id": evidence_id, "scope_path": evtx_scope,
            })
    if config.THOR_INGEST:
        image_scope = _latest_output_dir(dz_dir, results.get("thor_extract"), "extracted")
        if image_scope:
            next_jobs.append({
                "key": "thor", "tool": "thor-lite", "params": {}, "inputs": [],
                "evidence_id": evidence_id, "scope_path": image_scope,
            })
        else:
            next_jobs.append({
                "key": "thor", "tool": "thor-lite", "params": {}, "inputs": img_inputs,
                "evidence_id": evidence_id,
            })
    if next_jobs:
        _run_jobs(case_id, dropzone_id, next_jobs)


def _normalize_unit_runs(case_id, dropzone_id, evidence_id):
    """Normalize completed ingest tool runs for one evidence unit into timeline events."""
    runs = db.query(
        "SELECT * FROM runs WHERE dropzone_id=? AND evidence_id=? AND origin='ingest' "
        "AND status='done' AND tool IN ('chainsaw','hayabusa','plaso','thor-lite') ORDER BY id",
        (dropzone_id, evidence_id),
    )
    total = 0
    for run in runs:
        try:
            total += normalize_run(run)
        except Exception as exc:
            db.set_meta(f"normalize_error_{run['id']}", str(exc)[:1000])
    return total


def _ingest_evidence_unit(case_id, dropzone_id, dz_dir, evidence_id):
    root = db.get_artifact(evidence_id)
    if not root:
        return
    db.update_dropzone(dropzone_id, ingest_status="scanning")
    kind = root.get("kind") or "unknown"

    if kind == "archive":
        _extract_archives(case_id, dropzone_id, dz_dir, evidence_id)
        normalize_content(case_id, dropzone_id, evidence_id=evidence_id)
        arts = db.list_evidence_artifacts(dropzone_id, evidence_id)
        images = [a for a in arts if a.get("kind") == "disk_image"]
        for img in images:
            _ingest_image_artifact(case_id, dropzone_id, dz_dir, evidence_id, img)
        for _run_id, _tool, scope in _extracted_scopes(dz_dir, dropzone_id, evidence_id):
            _ingest_directory_scope(case_id, dropzone_id, dz_dir, evidence_id, scope)
        return

    if kind == "disk_image":
        normalize_content(case_id, dropzone_id, evidence_id=evidence_id)
        _ingest_image_artifact(case_id, dropzone_id, dz_dir, evidence_id, root)
        return

    normalize_content(case_id, dropzone_id, evidence_id=evidence_id)
    jobs = []
    if kind in ("evtx", "evtx_legacy"):
        for tool in ("chainsaw", "hayabusa"):
            jobs.append({
                "key": tool, "tool": tool, "params": {}, "inputs": [root["id"]],
                "evidence_id": evidence_id,
            })
    elif kind in THOR_AUTO_KINDS and config.THOR_INGEST:
        jobs.append({
            "key": "thor", "tool": "thor-lite", "params": {}, "inputs": [root["id"]],
            "evidence_id": evidence_id,
        })
    if jobs:
        _run_jobs(case_id, dropzone_id, jobs)


def ingest_dropzone(case_id, dropzone_id):
    dz = db.get_dropzone(dropzone_id)
    if not dz:
        raise RuntimeError("Dropzone not found")
    db.update_dropzone(dropzone_id, ingest_status="extracting")
    db.update_case(case_id, status="ingesting")
    dz_dir = db.dropzone_dir(case_id, dz["name"])
    try:
        roots = db.list_evidence_roots(case_id, dropzone_id)
        archive_eids = [
            root.get("evidence_id") or root["id"]
            for root in roots
            if root.get("kind") == "archive"
        ]
        if archive_eids:
            _pre_extract_archives(case_id, dropzone_id, dz_dir, archive_eids)
        errors = []
        for root in roots:
            eid = root.get("evidence_id") or root["id"]
            try:
                _ingest_evidence_unit(case_id, dropzone_id, dz_dir, eid)
            except Exception as exc:
                errors.append(f"evidence {eid}: {exc}")
                db.set_meta(f"ingest_error_{case_id}_{dropzone_id}_{eid}", str(exc)[:1000])
            finally:
                _normalize_unit_runs(case_id, dropzone_id, eid)
        if errors and len(errors) == len(roots):
            raise RuntimeError("; ".join(errors)[:2000])
        db.update_dropzone(dropzone_id, ingest_status="done")
        db.update_case(case_id, status="ready")
    except Exception:
        db.update_dropzone(dropzone_id, ingest_status="error")
        db.update_case(case_id, status="error")
        raise
