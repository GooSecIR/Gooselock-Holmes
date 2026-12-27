import csv
import io
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from . import config, db, documents, runner, timeline

ARCHIVE_SUFFIXES = (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz", ".cab")

EVIDENCE_KINDS = {
    "evtx", "evtx_legacy", "registry", "mft", "prefetch", "lnk", "ese", "ntds",
}
WINDOWS_KINDS = EVIDENCE_KINDS
MEMORY_KINDS = {"memory_image"}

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


# ---------------------------------------------------------------------------
# Volatility 3 memory-image normalization
# ---------------------------------------------------------------------------

_HIGH_RISK_CMD_RE = re.compile(
    r"(?i)(-enc(?:odedcommand)?\b|frombase64string|downloadstring|invoke-expression|"
    r"\biex\b|mimikatz|procdump[^\n]*lsass|comsvcs\.dll[^\n]*minidump|"
    r"certutil[^\n]*(?:-urlcache|-decode)|bitsadmin[^\n]*/transfer|"
    r"mshta[^\n]*https?://|regsvr32[^\n]*scrobj|rundll32[^\n]*(?:javascript:|http)|"
    r"wmic[^\n]*process[^\n]*call[^\n]*create|/dev/tcp/|nc\s+-e\b|bash\s+-i\b|"
    r"sliver|cobalt\s*strike|meterpreter|rubeus|safetykatz|vssadmin[^\n]*delete|"
    r"wevtutil[^\n]*cl\b|fsutil[^\n]*usn)"
)


def _vol_key(k):
    return re.sub(r"[^a-z0-9]+", "", str(k or "").lower())


def _vol_get(row, *names):
    if not isinstance(row, dict):
        return ""
    lowered = {_vol_key(k): v for k, v in row.items()}
    for name in names:
        val = lowered.get(_vol_key(name))
        if val not in (None, ""):
            return val
    return ""


def _vol_str(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _vol_bool(value):
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _vol_raw_obj(row):
    if not isinstance(row, dict):
        return {}
    return {k: v for k, v in row.items() if str(k).lower() not in ("hexdump", "disasm")}


def _vol_iter_records(path):
    """Yield flattened row dicts from Volatility JSON/JSONL output including __children."""
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        return

    def walk(obj):
        if isinstance(obj, list):
            for item in obj:
                yield from walk(item)
            return
        if not isinstance(obj, dict):
            return
        children = obj.get("__children")
        keys = [k for k in obj if k != "__children"]
        has_scalar = any(not isinstance(obj[k], (dict, list)) for k in keys)
        if "__children" in obj or has_scalar:
            row = {k: v for k, v in obj.items() if k != "__children"}
            if row:
                yield row
            if isinstance(children, list):
                for child in children:
                    yield from walk(child)
            return
        for k in keys:
            v = obj[k]
            if isinstance(v, (dict, list)):
                yield from walk(v)

    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            yield from walk(obj)


def _vol_cmdline_level(text):
    try:
        if _HIGH_RISK_CMD_RE.search(str(text or "")):
            return "high"
    except Exception:
        pass
    return "info"


def _vol_user_path(path):
    pl = str(path or "").lower().replace("/", "\\")
    return any(tok in pl for tok in (
        "\\users\\", "\\temp\\", "\\appdata\\", "\\downloads\\",
        "\\programdata\\", "\\$recycle.bin\\", "\\windows\\temp\\",
    ))


def _vol_file_level(path):
    pl = str(path or "").lower()
    ext = Path(pl.replace("\\", "/")).suffix.lower()
    executable_ext = {
        ".exe", ".dll", ".sys", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js",
        ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".com", ".pif", ".cpl", ".msi",
        ".jar", ".py", ".sh", ".elf",
    }
    if _vol_user_path(path) and ext in executable_ext:
        return "warning"
    if any(tok in pl for tok in ("/tmp/", "/dev/shm/", "/var/tmp/")) and (
        ext in executable_ext or pl.endswith("(deleted)")
    ):
        return "warning"
    return "info"


def _vol_event(source, message, *, timestamp=None, host="", user="", src_ip="",
               event_id="", level="info", raw_obj=None):
    ts = _to_ts(timestamp, assume_tz="UTC") if timestamp not in (None, "") else None
    return {
        "timestamp": ts,
        "timestamp_raw": _vol_str(timestamp),
        "source": source,
        "host": _truncate(_vol_str(host), 200),
        "user": _truncate(_vol_str(user), 200),
        "src_ip": _truncate(_vol_str(src_ip), 64),
        "event_id": _truncate(_vol_str(event_id), 100),
        "level": level or "info",
        "message": _truncate(message or "", 4000),
        "raw": _truncate(json.dumps(raw_obj if raw_obj is not None else {}, ensure_ascii=False, default=str), 8000),
    }


def parse_volatility3_output(plugin, path, host="", pid_users=None, pslist_pids=None):
    """Convert one Volatility 3 JSONL output file into normalized timeline events."""
    plugin = str(plugin or "").lower()
    pid_users = pid_users or {}
    events = []
    if not Path(path).exists():
        return events

    def emit(*args, **kwargs):
        events.append(_vol_event(*args, **kwargs))

    if plugin == "info":
        vals = {}
        for row in _vol_iter_records(path):
            var = _vol_str(_vol_get(row, "Variable", "Name", "Key"))
            val = _vol_str(_vol_get(row, "Value", "Data"))
            if var:
                vals[var] = val
        if vals:
            parts = []
            for key in ("NTBuildLab", "Major/Minor", "Is64Bit", "NtSystemRoot",
                        "NtMajorVersion", "NtMinorVersion", "PE Machine", "MachineType",
                        "KeNumberProcessors"):
                if vals.get(key):
                    parts.append(f"{key}={vals[key]}")
            emit("memory:info", "Memory image OS info: " + (", ".join(parts) or str(vals)[:400]),
                 timestamp=vals.get("SystemTime"), host=host, event_id=vals.get("NTBuildLab", ""),
                 raw_obj=vals)
        return events

    if plugin in ("pslist", "pstree"):
        if plugin == "pstree":
            # The process tree is preserved in the vol_pstree artifact; pslist
            # events carry the same process inventory in the timeline.
            return events
        for row in _vol_iter_records(path):
            if len(events) >= 5000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            ppid = _vol_str(_vol_get(row, "PPID", "Ppid"))
            name = _vol_str(_vol_get(row, "ImageFileName", "COMM", "Process", "Name"))
            create = _vol_get(row, "CreateTime", "CREATION TIME", "Creation Time", "Create Time")
            exit_t = _vol_get(row, "ExitTime", "Exit Time")
            extras = []
            for label, keys in (
                ("threads", ("Threads",)), ("handles", ("Handles",)),
                ("session", ("SessionId", "Session ID")), ("wow64", ("Wow64",)),
                ("uid", ("UID",)), ("tids", ("TID",)),
            ):
                val = _vol_str(_vol_get(row, *keys))
                if val:
                    extras.append(f"{label}={val}")
            if create:
                extras.append(f"created={_vol_str(create)}")
            if exit_t:
                extras.append(f"exited={_vol_str(exit_t)}")
            msg = f"Process {name or '(unknown)'} (PID {pid or '?'}, PPID {ppid or '?'})"
            if extras:
                msg += " " + ", ".join(extras)
            emit("memory:pslist", msg, timestamp=create, host=host,
                 user=pid_users.get(pid, ""), event_id=pid, raw_obj=row)
        return events

    if plugin == "psscan":
        for row in _vol_iter_records(path):
            if len(events) >= 5000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            if pslist_pids and pid in pslist_pids:
                continue
            ppid = _vol_str(_vol_get(row, "PPID", "Ppid"))
            name = _vol_str(_vol_get(row, "ImageFileName", "Process", "Name"))
            create = _vol_get(row, "CreateTime", "Create Time")
            exit_t = _vol_get(row, "ExitTime", "Exit Time")
            msg = f"Process found only by pool scan (hidden/terminated): {name or '(unknown)'} (PID {pid or '?'}, PPID {ppid or '?'})"
            if create:
                msg += f", created={_vol_str(create)}"
            if exit_t:
                msg += f", exited={_vol_str(exit_t)}"
            emit("memory:psscan", msg, timestamp=create or exit_t, host=host,
                 user=pid_users.get(pid, ""), event_id=pid, level="warning", raw_obj=row)
        return events

    if plugin == "cmdline":
        for row in _vol_iter_records(path):
            if len(events) >= 5000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            name = _vol_str(_vol_get(row, "Process", "COMM", "ImageFileName", "Name"))
            args = _vol_str(_vol_get(row, "Args", "ARGS", "CommandLine", "Cmdline", "Cmd"))
            if not args or args in ("-", "N/A"):
                continue
            lvl = _vol_cmdline_level(args)
            msg = f"Command line for {name or '(unknown)'} (PID {pid or '?'}): {args}"
            emit("memory:cmdline", msg, host=host, user=pid_users.get(pid, ""),
                 event_id=pid, level=lvl, raw_obj=row)
        return events

    if plugin in ("netscan", "sockstat"):
        for row in _vol_iter_records(path):
            if len(events) >= 5000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            if plugin == "sockstat":
                proto = _vol_str(_vol_get(row, "Proto", "Protocol", "Family"))
                laddr = _vol_str(_vol_get(row, "Source Addr", "SourceAddr", "LocalAddr"))
                lport = _vol_str(_vol_get(row, "Source Port", "SourcePort", "LocalPort"))
                faddr = _vol_str(_vol_get(row, "Destination Addr", "DestinationAddr", "ForeignAddr"))
                fport = _vol_str(_vol_get(row, "Destination Port", "DestinationPort", "ForeignPort"))
                owner = _vol_str(_vol_get(row, "Process Name", "Process", "Owner"))
                state = _vol_str(_vol_get(row, "State"))
                created = _vol_get(row, "Created", "CreateTime")
                source = "memory:sockstat"
            else:
                proto = _vol_str(_vol_get(row, "Proto", "Protocol"))
                laddr = _vol_str(_vol_get(row, "LocalAddr", "Local Address"))
                lport = _vol_str(_vol_get(row, "LocalPort", "Local Port"))
                faddr = _vol_str(_vol_get(row, "ForeignAddr", "Foreign Address"))
                fport = _vol_str(_vol_get(row, "ForeignPort", "Foreign Port"))
                owner = _vol_str(_vol_get(row, "Owner", "Process"))
                state = _vol_str(_vol_get(row, "State"))
                created = _vol_get(row, "Created", "CreateTime")
                source = "memory:netscan"
            src_ip = faddr if faddr not in ("", "*", "0.0.0.0", "::") else (
                laddr if laddr not in ("", "*", "0.0.0.0", "::") else ""
            )
            msg = (f"Network {proto or 'socket'} {laddr or '*'}:{lport or '*'} -> "
                   f"{faddr or '*'}:{fport or '*'} state={state or '-'} "
                   f"PID={pid or '?'} owner={owner or '-'}")
            emit(source, msg, timestamp=created, host=host, user=pid_users.get(pid, ""),
                 src_ip=src_ip, event_id=pid, raw_obj=row)
        return events

    if plugin == "filescan":
        cap = max(50, getattr(config, "VOLATILITY_MAX_FILESCAN_EVENTS", 2000))
        suspicious, normal = [], []
        for row in _vol_iter_records(path):
            name = _vol_str(_vol_get(row, "Name", "FileName", "File Name", "Path"))
            if not name:
                continue
            lvl = _vol_file_level(name)
            ev = _vol_event(
                "memory:filescan", f"File object in memory: {name}", host=host,
                event_id=_vol_get(row, "Offset", "Offset(V)"), level=lvl, raw_obj=row,
            )
            if lvl != "info":
                if len(suspicious) < cap:
                    suspicious.append(ev)
            elif len(normal) < cap:
                normal.append(ev)
            if len(suspicious) >= cap and len(normal) >= cap:
                break
        events.extend((suspicious + normal)[:cap])
        return events

    if plugin == "lsof":
        cap = max(50, getattr(config, "VOLATILITY_MAX_FILE_EVENTS", 2000))
        suspicious, normal = [], []
        for row in _vol_iter_records(path):
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            proc = _vol_str(_vol_get(row, "Process", "COMM"))
            path_v = _vol_str(_vol_get(row, "Path", "File Path", "Name"))
            if not path_v:
                continue
            low = path_v.lower()
            lvl = "warning" if (
                low.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "/run/"))
                or "(deleted)" in low
            ) else "info"
            fd = _vol_str(_vol_get(row, "FD", "Fd"))
            msg = f"Open file {path_v} by {proc or '(unknown)'} (PID {pid or '?'}"
            if fd:
                msg += f", FD {fd}"
            msg += ")"
            ev = _vol_event("memory:lsof", msg, host=host, user=pid_users.get(pid, ""),
                            event_id=pid, level=lvl, raw_obj=row)
            if lvl != "info":
                if len(suspicious) < cap:
                    suspicious.append(ev)
            elif len(normal) < cap:
                normal.append(ev)
            if len(suspicious) >= cap and len(normal) >= cap:
                break
        events.extend((suspicious + normal)[:cap])
        return events

    if plugin == "dlllist":
        cap = max(50, getattr(config, "VOLATILITY_MAX_DLL_EVENTS", 1500))
        suspicious, normal = [], []
        for row in _vol_iter_records(path):
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            proc = _vol_str(_vol_get(row, "Process", "COMM"))
            name = _vol_str(_vol_get(row, "Name", "BaseDllName"))
            path_v = _vol_str(_vol_get(row, "Path", "FullDllName"))
            if not name and not path_v:
                continue
            lvl = "warning" if _vol_user_path(path_v) else "info"
            load_time = _vol_get(row, "LoadTime", "Load Time")
            msg = f"DLL {name or '(unnamed)'} loaded in {proc or '(unknown)'} (PID {pid or '?'})"
            msg += f" from {path_v or '(unknown path)'}"
            ev = _vol_event("memory:dlllist", msg, timestamp=load_time, host=host,
                            user=pid_users.get(pid, ""), event_id=pid, level=lvl, raw_obj=row)
            if lvl != "info":
                if len(suspicious) < cap:
                    suspicious.append(ev)
            elif len(normal) < cap:
                normal.append(ev)
            if len(suspicious) >= cap and len(normal) >= cap:
                break
        events.extend((suspicious + normal)[:cap])
        return events

    if plugin == "elfs":
        cap = max(50, getattr(config, "VOLATILITY_MAX_DLL_EVENTS", 1500))
        suspicious, normal = [], []
        for row in _vol_iter_records(path):
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            proc = _vol_str(_vol_get(row, "Process", "COMM"))
            path_v = _vol_str(_vol_get(row, "File Path", "Path", "File"))
            low = path_v.lower()
            lvl = "warning" if (
                not path_v or path_v in ("-", "N/A")
                or low.startswith(("/tmp/", "/dev/shm/", "/var/tmp/"))
                or "(deleted)" in low or "/memfd" in low
            ) else "info"
            start = _vol_str(_vol_get(row, "Start"))
            end = _vol_str(_vol_get(row, "End"))
            msg = f"Mapped ELF {path_v or '(anonymous)'} in {proc or '(unknown)'} (PID {pid or '?'})"
            if start or end:
                msg += f" [{start or '?'}-{end or '?'}]"
            ev = _vol_event("memory:elfs", msg, host=host, user=pid_users.get(pid, ""),
                            event_id=pid, level=lvl, raw_obj=row)
            if lvl != "info":
                if len(suspicious) < cap:
                    suspicious.append(ev)
            elif len(normal) < cap:
                normal.append(ev)
            if len(suspicious) >= cap and len(normal) >= cap:
                break
        events.extend((suspicious + normal)[:cap])
        return events

    if plugin == "bash":
        for row in _vol_iter_records(path):
            if len(events) >= 2000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            proc = _vol_str(_vol_get(row, "Process", "COMM"))
            cmd = _vol_str(_vol_get(row, "Command", "Cmd", "Args"))
            if not cmd or cmd in ("-", "N/A"):
                continue
            lvl = _vol_cmdline_level(cmd)
            ts = _vol_get(row, "CommandTime", "Command Time", "Time")
            msg = f"Bash history ({proc or 'shell'} PID {pid or '?'}): {cmd}"
            emit("memory:bash", msg, timestamp=ts, host=host,
                 user=pid_users.get(pid, ""), event_id=pid, level=lvl, raw_obj=row)
        return events

    if plugin == "lsmod":
        for row in _vol_iter_records(path):
            if len(events) >= 1000:
                break
            name = _vol_str(_vol_get(row, "Name", "Module", "Mod"))
            if not name:
                continue
            extra = []
            for k in ("Size", "LoadTime", "Load Address", "Address", "Refcount", "Module"):
                v = _vol_str(_vol_get(row, k))
                if v:
                    extra.append(f"{k}={v}")
            msg = f"Kernel module: {name}" + (f" ({', '.join(extra)})" if extra else "")
            emit("memory:lsmod", msg, host=host, event_id=name, raw_obj=row)
        return events

    if plugin == "malfind":
        for row in _vol_iter_records(path):
            if len(events) >= 5000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            proc = _vol_str(_vol_get(row, "Process", "ImageFileName", "Name"))
            start = _vol_str(_vol_get(row, "Start VPN", "StartVPN", "Start"))
            end = _vol_str(_vol_get(row, "End VPN", "EndVPN", "End"))
            tag = _vol_str(_vol_get(row, "Tag"))
            prot = _vol_str(_vol_get(row, "Protection"))
            notes = _vol_str(_vol_get(row, "Notes"))
            file_out = _vol_str(_vol_get(row, "File output", "Dump"))
            lvl = "critical" if any(x in notes.lower() for x in ("mz header", "pe header")) else "high"
            msg = (f"Code injection candidate in {proc or '(unknown)'} (PID {pid or '?'}): "
                   f"VAD {start or '?'}-{end or '?'} protection={prot or '?'} "
                   f"tag={tag or '?'} notes={notes or '-'}")
            if file_out and file_out not in ("Disabled", "N/A", "-"):
                msg += f" dumped={file_out}"
            emit("memory:malfind", msg, host=host, user=pid_users.get(pid, ""),
                 event_id=pid, level=lvl, raw_obj=_vol_raw_obj(row))
        return events

    if plugin == "ldrmodules":
        for row in _vol_iter_records(path):
            if len(events) >= 5000:
                break
            pid = _vol_str(_vol_get(row, "Pid", "PID"))
            proc = _vol_str(_vol_get(row, "Process", "ImageFileName"))
            mapped = _vol_str(_vol_get(row, "MappedPath", "Mapped Path", "Path"))
            base = _vol_str(_vol_get(row, "Base", "BaseAddress"))
            in_load = _vol_bool(_vol_get(row, "InLoad", "In Load"))
            in_init = _vol_bool(_vol_get(row, "InInit", "In Init"))
            in_mem = _vol_bool(_vol_get(row, "InMem", "In Mem"))
            if in_load and in_init and in_mem:
                continue
            # The process executable itself is normally absent from InInit.
            if in_load and in_mem and not in_init:
                continue
            all_missing = not (in_load or in_init or in_mem)
            lvl = "high" if all_missing else "warning"
            msg = (f"Suspicious module mapping in {proc or '(unknown)'} (PID {pid or '?'}): "
                   f"{mapped or '(no path)'} base={base or '?'} "
                   f"InLoad={str(in_load).lower()} InInit={str(in_init).lower()} "
                   f"InMem={str(in_mem).lower()}")
            emit("memory:ldrmodules", msg, host=host, user=pid_users.get(pid, ""),
                 event_id=pid, level=lvl, raw_obj=row)
        return events

    if plugin == "hollowprocesses":
        for row in _vol_iter_records(path):
            if len(events) >= 3000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            proc = _vol_str(_vol_get(row, "Process", "ImageFileName"))
            notes = _vol_str(_vol_get(row, "Notes", "Note", "Reason"))
            msg = f"Process hollowing indicator in {proc or '(unknown)'} (PID {pid or '?'}): {notes}"
            emit("memory:hollowprocesses", msg, host=host, user=pid_users.get(pid, ""),
                 event_id=pid, level="high", raw_obj=row)
        return events

    if plugin == "suspicious_threads":
        for row in _vol_iter_records(path):
            if len(events) >= 5000:
                break
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            proc = _vol_str(_vol_get(row, "Process", "ImageFileName"))
            tid = _vol_str(_vol_get(row, "TID", "Tid"))
            context = _vol_str(_vol_get(row, "Context"))
            address = _vol_str(_vol_get(row, "Address"))
            vad = _vol_str(_vol_get(row, "VAD Path", "VADPath", "Path"))
            note = _vol_str(_vol_get(row, "Note", "Notes"))
            msg = (f"Suspicious thread in {proc or '(unknown)'} (PID {pid or '?'}, "
                   f"TID {tid or '?'}) {context or 'start'} addr={address or '?'} "
                   f"VAD={vad or '?'}: {note}")
            emit("memory:suspicious_threads", msg, host=host, user=pid_users.get(pid, ""),
                 event_id=pid, level="high", raw_obj=row)
        return events

    return events


def _vol_identity(plugin_files):
    host = ""
    pid_users = {}
    path = plugin_files.get("envars")
    if path:
        for row in _vol_iter_records(path):
            var = _vol_str(_vol_get(row, "Variable", "Name")).upper()
            val = _vol_str(_vol_get(row, "Value", "Data"))
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            if not val:
                continue
            if var in ("COMPUTERNAME", "HOSTNAME") and not host:
                host = val
            elif var in ("USERNAME", "USER") and pid and pid not in pid_users:
                pid_users[pid] = val
    return host, pid_users


def _normalize_volatility3_run(run, dz, dz_dir):
    artifacts = _output_artifacts(run["id"])
    plugin_arts = {}
    summary_art = None
    for art in artifacts:
        name = art.get("name") or ""
        if name == "vol_summary.json":
            summary_art = art
        elif name.startswith("vol_") and name.endswith(".jsonl"):
            plugin_arts[name[4:-6]] = art
    plugin_files = {k: dz_dir / a["path"] for k, a in plugin_arts.items()}
    host, pid_users = _vol_identity(plugin_files)
    pslist_pids = set()
    pslist_path = plugin_files.get("pslist")
    if pslist_path:
        for row in _vol_iter_records(pslist_path):
            pid = _vol_str(_vol_get(row, "PID", "Pid"))
            if pid:
                pslist_pids.add(pid)
    preferred = [
        "info", "pslist", "psscan", "cmdline", "netscan", "sockstat", "filescan",
        "lsof", "dlllist", "elfs", "bash", "lsmod", "malfind", "ldrmodules",
        "hollowprocesses", "suspicious_threads",
    ]
    order = [k for k in preferred if k in plugin_arts] + [
        k for k in sorted(plugin_arts) if k not in preferred
    ]
    total = 0
    for key in order:
        art = plugin_arts[key]
        try:
            events = parse_volatility3_output(
                key, dz_dir / art["path"], host=host, pid_users=pid_users,
                pslist_pids=pslist_pids,
            )
        except Exception as exc:
            db.set_meta(f"vol_parse_error_{run['id']}_{key}", str(exc)[:500])
            continue
        for i in range(0, len(events), EVENT_CHUNK):
            total += timeline.insert_events(
                run["case_id"], events[i:i + EVENT_CHUNK], tool="volatility3",
                artifact_id=art["id"], run_id=run["id"],
                dropzone_id=run["dropzone_id"],
            )

    # Surface Volatility/symbol/plugin failures as a timeline warning event.
    errors = []
    warnings = []
    if summary_art:
        try:
            summary = json.loads((dz_dir / summary_art["path"]).read_text(encoding="utf-8"))
            warnings = [str(w) for w in (summary.get("warnings") or []) if w]
            if summary.get("error"):
                errors.append(str(summary["error"]))
            for key, info in (summary.get("plugins") or {}).items():
                status = (info or {}).get("status")
                if status in ("error", "timeout"):
                    errors.append(f"{key}: {(info or {}).get('error') or status}")
            if errors or (total == 0 and warnings):
                msg = "Volatility 3 memory analysis issues: " + "; ".join((errors + warnings)[:8])
                ev = _vol_event(
                    "memory:volatility3", msg, host=host, event_id="volatility3",
                    level="high" if total == 0 else "warning", raw_obj={
                        "os": summary.get("os"), "errors": errors, "warnings": warnings,
                    },
                )
                total += timeline.insert_events(
                    run["case_id"], [ev], tool="volatility3",
                    artifact_id=summary_art["id"], run_id=run["id"],
                    dropzone_id=run["dropzone_id"],
                )
        except Exception:
            pass
    return total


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
    if tool not in ("chainsaw", "hayabusa", "plaso", "thor-lite", "volatility3"):
        db.set_meta(key, "skipped")
        return 0
    dz = db.get_dropzone(run["dropzone_id"])
    if not dz:
        db.set_meta(key, "skipped")
        return 0
    dz_dir = db.dropzone_dir(run["case_id"], dz["name"])
    if tool == "volatility3":
        total = _normalize_volatility3_run(run, dz, dz_dir)
        db.set_meta(key, f"ok:{total}")
        return total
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
            if run_tools.get(rid) == "7z":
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


def _already_extracted(dz_id, evidence_id=None):
    ids = set()
    if evidence_id is None:
        rows = db.query("SELECT inputs_json FROM runs WHERE dropzone_id=? AND tool='7z' AND status IN ('done','error')", (dz_id,))
    else:
        rows = db.query(
            "SELECT inputs_json FROM runs WHERE dropzone_id=? AND evidence_id=? AND tool='7z' AND status IN ('done','error')",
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


def _safe_run(tool, params=None, inputs=None, case_id=None, dropzone_id=None, evidence_id=None, scope_path=None, origin="ingest"):
    try:
        return runner.run_tool(
            tool, params or {}, inputs or [], origin=origin, case_id=case_id,
            dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=scope_path,
        )
    except runner.RunnerError:
        return None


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


def _extract_archives(case_id, dropzone_id, dz_dir, evidence_id):
    if not runner.image_available("dfir-tool-7z:latest"):
        return
    for _ in range(4):
        extracted = _already_extracted(dropzone_id, evidence_id)
        pending = [a for a in _archive_artifacts(dropzone_id, evidence_id) if a["id"] not in extracted]
        if not pending:
            break
        for art in pending:
            _safe_run("7z", {}, [art["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id)


def _ingest_directory_scope(case_id, dropzone_id, dz_dir, evidence_id, scope_dir):
    summary = _tree_summary(case_id, dropzone_id, dz_dir, evidence_id, scope_dir=scope_dir)
    arts = db.list_evidence_artifacts(dropzone_id, evidence_id)
    kinds = {a["kind"] for a in arts if a["kind"] not in ("archive",)}

    if kinds & {"evtx", "evtx_legacy"}:
        _safe_run("chainsaw", {}, [], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=scope_dir)
        _safe_run("hayabusa", {}, [], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=scope_dir)

    if (kinds & WINDOWS_KINDS) and config.DISSECT_INGEST and config.DISSECT_BUNDLE_INGEST:
        _safe_run("dissect-bundle", {}, [], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=scope_dir)

    if (kinds & EVIDENCE_KINDS) and config.PLASO_INGEST:
        _safe_run("plaso", {}, [], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=scope_dir)

    if (kinds & THOR_AUTO_KINDS) and config.THOR_INGEST:
        _safe_run("thor-lite", {}, [], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=scope_dir)


def _ingest_image_artifact(case_id, dropzone_id, dz_dir, evidence_id, image_art):
    summary = _tree_summary(case_id, dropzone_id, dz_dir, evidence_id, target_art=image_art) or {}
    os_guess = summary.get("os_guess")
    has_evtx = bool(summary.get("has_windows_evtx"))

    if config.DISSECT_INGEST:
        if os_guess == "windows" and config.DISSECT_BUNDLE_INGEST:
            _safe_run("dissect-bundle", {}, [image_art["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id)
        elif os_guess == "linux":
            _safe_run("dissect", {"function": "osinfo,hostname,version,users"}, [image_art["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id)

    if has_evtx and config.DISSECT_INGEST:
        res = _safe_run(
            "dissect-fs", {"operation": "extract", "path": "c:/Windows/System32/winevt/Logs/*"},
            [image_art["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id,
        )
        evtx_scope = _latest_output_dir(dz_dir, res, "extracted")
        evtx_outputs = [o for o in (res or {}).get("outputs") or [] if o.get("name", "").lower().endswith(".evtx")]
        if evtx_scope and evtx_outputs:
            _safe_run("chainsaw", {}, [], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=evtx_scope)
            _safe_run("hayabusa", {}, [], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=evtx_scope)

    if config.PLASO_INGEST:
        _safe_run("plaso", {}, [image_art["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id)


def _ingest_memory_artifact(case_id, dropzone_id, dz_dir, evidence_id, mem_art):
    if not config.VOLATILITY_INGEST:
        return
    _safe_run(
        "volatility3", {"dump_injections": True}, [mem_art["id"]],
        case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id,
    )


def _normalize_unit_runs(case_id, dropzone_id, evidence_id):
    """Normalize completed ingest tool runs for one evidence unit into timeline events."""
    runs = db.query(
        "SELECT * FROM runs WHERE dropzone_id=? AND evidence_id=? AND origin='ingest' "
        "AND status='done' AND tool IN ('chainsaw','hayabusa','plaso','thor-lite','volatility3') ORDER BY id",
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

    if kind == "memory_image":
        _ingest_memory_artifact(case_id, dropzone_id, dz_dir, evidence_id, root)
        return

    if kind == "archive":
        _extract_archives(case_id, dropzone_id, dz_dir, evidence_id)
        normalize_content(case_id, dropzone_id, evidence_id=evidence_id)
        arts = db.list_evidence_artifacts(dropzone_id, evidence_id)
        images = [a for a in arts if a.get("kind") == "disk_image"]
        memories = [a for a in arts if a.get("kind") == "memory_image"]
        if images or memories:
            for img in images:
                _ingest_image_artifact(case_id, dropzone_id, dz_dir, evidence_id, img)
            for mem in memories:
                _ingest_memory_artifact(case_id, dropzone_id, dz_dir, evidence_id, mem)
            return
        scope = None
        runs = db.query(
            "SELECT id FROM runs WHERE dropzone_id=? AND evidence_id=? AND tool='7z' AND status='done' ORDER BY id DESC",
            (dropzone_id, evidence_id),
        )
        for r in runs:
            d = dz_dir / "output" / f"run_{r['id']}" / "extracted"
            if d.exists() and d.is_dir():
                scope = d
                break
        if scope:
            _ingest_directory_scope(case_id, dropzone_id, dz_dir, evidence_id, scope)
        return

    if kind == "disk_image":
        normalize_content(case_id, dropzone_id, evidence_id=evidence_id)
        _ingest_image_artifact(case_id, dropzone_id, dz_dir, evidence_id, root)
        return

    normalize_content(case_id, dropzone_id, evidence_id=evidence_id)
    if kind in ("evtx", "evtx_legacy"):
        _safe_run("chainsaw", {}, [root["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id)
        _safe_run("hayabusa", {}, [root["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id)
    elif kind in THOR_AUTO_KINDS and config.THOR_INGEST:
        _safe_run("thor-lite", {}, [root["id"]], case_id=case_id, dropzone_id=dropzone_id, evidence_id=evidence_id)


def ingest_dropzone(case_id, dropzone_id):
    dz = db.get_dropzone(dropzone_id)
    if not dz:
        raise RuntimeError("Dropzone not found")
    db.update_dropzone(dropzone_id, ingest_status="extracting")
    db.update_case(case_id, status="ingesting")
    dz_dir = db.dropzone_dir(case_id, dz["name"])
    try:
        roots = db.list_evidence_roots(case_id, dropzone_id)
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
