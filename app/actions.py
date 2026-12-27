"""Deterministic action-layer extraction for the human-readable timeline.

Actions are built from high-signal normalized evidence events (browser history,
process execution, prefetch, detections, logons, security changes, etc.).
Raw evidence stays in the `events` table; MFT noise is only linked as supporting
evidence for an existing action and never emitted as an action on its own.
"""
import json
import re
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import duckdb

from . import config, db, llm, timeline

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
BENIGN_LEVELS = ("info", "low")
SUSPICIOUS_BROWSER_DOMAINS = {"content-accelerator.net"}

PROCESS_NAMES_INTERESTING = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "rundll32.exe",
    "regsvr32.exe", "notepad.exe", "kape.exe", "asana.exe", "asanasetup.exe",
    "update.exe", "squirrel.exe",
}
BENIGN_PROCESS_NAMES = {
    "conhost.exe", "msedge.exe", "msedgewebview2.exe", "svchost.exe", "sihost.exe",
    "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe",
    "runtimebroker.exe", "dllhost.exe", "taskhostw.exe", "explorer.exe",
    "msmpeng.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe",
    "securityhealthsystray.exe", "wmiprvse.exe", "wmiapsrv.exe", "smss.exe",
    "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "fontdrvhost.exe", "dwm.exe", "spoolsv.exe", "unsecapp.exe",
    "microsoftedgeupdate.exe", "microsoftedgeupdatem.exe", "edgeupdate.exe",
    "googleupdate.exe", "taskmgr.exe",
}
ASANA_OFFICIAL_NAMES = {"asana.exe", "asanasetup.exe", "squirrel.exe", "update.exe"}


def _sev_max(*values):
    best = "info"
    for v in values:
        s = str(v or "info").lower()
        if SEVERITY_ORDER.get(s, 0) > SEVERITY_ORDER.get(best, 0):
            best = s
    return best


def _json_dumps(value):
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return "{}"


def _dt(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).replace(tzinfo=None)
    except Exception:
        try:
            return datetime.fromisoformat(str(value)).replace(tzinfo=None)
        except Exception:
            return None


def _ts(value):
    return value.strftime("%Y-%m-%d %H:%M:%S.%f") if isinstance(value, datetime) else (str(value or ""))


def _basename(path):
    s = str(path or "").strip().strip('"').replace("/", "\\")
    return s.rsplit("\\", 1)[-1]


def _pretty_user(value):
    s = str(value or "").strip().strip('"')
    if not s or s in ("-", "None", "null"):
        return ""
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if s.lower().startswith(("s-1-", "0x")):
        return ""
    return s


def _is_machine_or_system_user(value):
    s = _pretty_user(value)
    sl = s.lower()
    if not s:
        return True
    if s.endswith("$") or sl in ("system", "local service", "network service", "anonymous logon", "localsystem"):
        return True
    if sl.startswith("sshd_"):
        return True
    if sl.startswith(("dwm-", "umfd-", "font driver host", "window manager")):
        return True
    return False


def _user_from_path(path):
    m = re.search(r"(?i)\\users\\([^\\]+)\\", str(path or ""))
    if m:
        u = m.group(1).strip()
        if u.lower() not in ("public", "default", "default user", "all users"):
            return u
    return ""


def _host_primary(case_id, dropzone_id):
    try:
        hosts = timeline._primary_hosts(case_id, dropzone_id)
        if isinstance(hosts, dict):
            for k, v in hosts.items():
                if str(k) == str(dropzone_id) and v:
                    return str(v)
            if hosts:
                return str(next(iter(hosts.values())))
    except Exception:
        pass
    return ""


def _details_from_message(message):
    text = str(message or "")
    rule, sep, rest = text.partition(" | ")
    if sep and rest.strip().startswith("{"):
        try:
            obj = json.loads(rest)
            if isinstance(obj, dict):
                return rule.strip(), obj
        except Exception:
            pass
    return rule.strip(), {}


def _parse_page_message(message):
    text = str(message or "")
    m = re.match(r"^(?P<url>\S+)\s+\((?P<title>.*)\)\s+\[count:\s*(?P<count>\d+)\]", text)
    if not m:
        return None
    url = m.group("url").strip()
    if not url.lower().startswith(("http://", "https://")):
        return None
    title = m.group("title").strip()
    try:
        parsed = urlparse(url)
        domain = (parsed.netloc or "").lower()
        if parsed.path.lower().endswith("/search"):
            q = parse_qs(parsed.query).get("q") or []
            if q:
                title = f"Search: {q[0]}"
    except Exception:
        domain = ""
    domain = domain[4:] if domain.startswith("www.") else domain
    if not domain:
        return None
    return url, title, domain


def _parse_download_message(message):
    text = str(message or "")
    m = re.match(r"^(?P<url>\S+)\s+\((?P<path>.*)\)\.\s+State:\s*(?P<state>.*?)\.\s+Received\s+(?P<rec>\d+)\s+of\s+(?P<total>\d+)", text)
    if not m:
        return None
    danger = ""
    dm = re.search(r"Danger Type:\s*(.*?)(?:\.|$)", text)
    if dm:
        danger = dm.group(1).strip()
    return {
        "url": m.group("url"),
        "path": m.group("path"),
        "state": m.group("state").strip(),
        "received": int(m.group("rec")), "total": int(m.group("total")),
        "danger": danger,
    }


def _parse_prefetch_message(message):
    text = str(message or "")
    m = re.match(r"Prefetch \[(?P<name>[^\]]+)\]\s+was executed.*?path hints:\s*(?P<paths>.*?)\s+hash:\s*(?P<hash>0x[0-9A-Fa-f]+)", text)
    if not m:
        return None
    paths = [p.strip() for p in m.group("paths").split(";") if p.strip()]
    name = m.group("name").strip()
    for p in paths:
        if p.lower().endswith(".exe"):
            name = _basename(p)
            break
    return {
        "name": name,
        "paths": paths,
        "hash": m.group("hash").strip(),
    }


def _bucket(dt, minutes):
    if not isinstance(dt, datetime):
        return "0"
    return str(int(dt.timestamp() // max(1, minutes * 60)))


class _Collector:
    def __init__(self):
        self.actions = []
        self.by_key = {}

    def add(self, *, action_type, title, summary="", start=None, end=None, host="", user="",
            target="", severity="info", benign=None, details=None, eids=(), merge_key=None,
            tolerance_s=0):
        start = _dt(start)
        end = _dt(end) or start
        details = details if isinstance(details, dict) else {}
        if benign is None:
            benign = severity in BENIGN_LEVELS
        eids = {int(x) for x in eids if x is not None}
        if merge_key and merge_key in self.by_key:
            a = self.by_key[merge_key]
            if tolerance_s and start and a.get("_start"):
                if abs((start - a["_start"]).total_seconds()) > tolerance_s:
                    merge_key = None
            if merge_key and merge_key in self.by_key:
                a["_eids"].update(eids)
                if start and (not a.get("_start") or start < a["_start"]):
                    a["_start"] = start
                if end and (not a.get("_end") or end > a["_end"]):
                    a["_end"] = end
                a["severity"] = _sev_max(a.get("severity"), severity)
                a["benign"] = bool(a.get("benign")) and bool(benign)
                # merge list-valued detail keys
                for k, v in details.items():
                    if isinstance(v, list):
                        old = a["details"].get(k)
                        if isinstance(old, list):
                            old.extend(v)
                        else:
                            a["details"][k] = list(v)
                    elif k not in a["details"] or a["details"][k] in (None, ""):
                        a["details"][k] = v
                return a
        action = {
            "_eids": set(eids), "_start": start, "_end": end, "_merge_key": merge_key,
            "action_type": action_type, "title": title, "summary": summary,
            "host": host or "", "user": user or "", "target": target or "",
            "severity": severity or "info", "benign": bool(benign),
            "details": dict(details),
        }
        self.actions.append(action)
        if merge_key:
            self.by_key[merge_key] = action
        return action


def _flag_map(case_id):
    try:
        return timeline.flagged_map(case_id)
    except Exception:
        return {}


def _is_context_flag(flag):
    title = str((flag or {}).get("title") or "").strip().lower()
    return title.startswith("case context:")


def _action_process_name(path):
    return _basename(path).lower()


def _interesting_process(proc, cmdline, parent, row_user):
    base = _action_process_name(proc)
    pl = str(proc or "").lower()
    cl = str(cmdline or "").lower()
    par = str(parent or "").lower()
    if not base or base == "registry":
        return False
    if base in ("conhost.exe",):
        return False
    if base == "mpcmdrun.exe":
        return False
    if base == "kape.exe":
        return True
    if base in ("asana.exe", "update.exe", "squirrel.exe"):
        if "--type=" in cl or "--utility" in cl or "--checkforupdate" in cl:
            return False
        if base == "asana.exe" and "--squirrel-firstrun" in cl:
            return True
        return True
    if base in PROCESS_NAMES_INTERESTING:
        if base == "notepad.exe":
            return any(x in par for x in ("asana-chrome", "powershell", "cmd.exe"))
        if base in ("rundll32.exe", "regsvr32.exe"):
            return any(x in cl for x in (".js", ".vbs", ".hta", "scrobj", "http", "javascript"))
        return True
    if base in BENIGN_PROCESS_NAMES:
        return False
    if any(x in pl for x in ("\\users\\", "\\programdata\\", "\\temp\\", "\\downloads\\")):
        # Skip obvious background/helper binaries in user paths.
        if base.endswith((".dll", ".sys")):
            return False
        return True
    return False


def _title_for_process(base, cmdline, host, flag_sev):
    b = base.lower()
    if b == "kape.exe":
        return "KAPE collection executed", "collection", False
    if b == "asana-chrome-v3.2_3.2.0.0_x64__394sxvy696qbt.exe" or "asana-chrome" in b:
        return f"Executed fake installer {base}", "process_exec", False
    if b in ASANA_OFFICIAL_NAMES:
        return f"Executed {base}", "process_exec", True
    if b in ("powershell.exe", "pwsh.exe"):
        return "PowerShell background execution", "process_exec", False
    if b == "notepad.exe":
        return "Fake installer spawned notepad.exe", "process_exec", False
    return f"Executed {base}", "process_exec", True


def _parse_hayabusa_rule(message):
    rule, details = _details_from_message(message)
    return rule.strip(), details


def _rule_severity(row_level, rule):
    lvl = str(row_level or "").lower()
    rl = str(rule or "").lower()
    if "hacktool" in rl or "sliver" in rl:
        return "critical"
    if "defender real-time protection disabled" in rl or "threat detection disabled" in rl:
        return "high"
    if "explicit logon" in rl or "mimikatz" in rl:
        return "high"
    if lvl in SEVERITY_ORDER:
        return lvl
    return "info"


def _canonical_rule_action(rule, details, row):
    r = str(rule or "").strip().lower()
    host = str(row.get("host") or "").strip()
    ts = _dt(row.get("timestamp"))
    row_user = _pretty_user(row.get("user"))
    if "admin logon" in r:
        user = _pretty_user(details.get("TgtUser") or row.get("user"))
        if not user or _is_machine_or_system_user(user):
            return None
        key = f"logon|{host}|{user.lower()}|{_bucket(ts, 5)}"
        return dict(action_type="logon", title=f"User {user} logged on", summary="Admin/interactive logon",
                    start=ts, host=host, user=user, target=user, severity="info", benign=True,
                    details={"rule": rule, "details": details, "type": "admin logon"}, merge_key=key, tolerance_s=300)
    if r.startswith("rdp logon"):
        user = _pretty_user(details.get("TgtUser") or row.get("user"))
        if not user or _is_machine_or_system_user(user):
            return None
        key = f"logon|{host}|{user.lower()}|{_bucket(ts, 5)}"
        src = details.get("SrcIP") or ""
        return dict(action_type="logon", title=f"User {user} logged on via RDP", summary=f"RDP logon from {src or 'local'}",
                    start=ts, host=host, user=user, target=user, severity="info", benign=True,
                    details={"rule": rule, "details": details, "type": "rdp logon", "src_ip": src},
                    merge_key=key, tolerance_s=300)
    if r.startswith("logon (interactive)") or r.startswith("logon (networkcleartext)"):
        user = _pretty_user(details.get("TgtUser") or row.get("user"))
        if not user or _is_machine_or_system_user(user):
            return None
        key = f"logon|{host}|{user.lower()}|{_bucket(ts, 5)}"
        src = details.get("SrcIP") or ""
        return dict(action_type="logon", title=f"User {user} logged on", summary="Interactive logon",
                    start=ts, host=host, user=user, target=user, severity="info", benign=True,
                    details={"rule": rule, "details": details, "type": "interactive logon", "src_ip": src},
                    merge_key=key, tolerance_s=300)
    if r in ("logoff", "logoff (user initiated)", "rdp logoff", "rdp disconnect", "user logoff event"):
        user = _pretty_user(details.get("User") or details.get("TgtUser") or row.get("user"))
        if not user or _is_machine_or_system_user(user):
            return None
        key = f"logoff|{host}|{user.lower()}|{_bucket(ts, 5)}"
        return dict(action_type="logoff", title=f"User {user} logged off", summary="",
                    start=ts, host=host, user=user, target=user, severity="info", benign=True,
                    details={"rule": rule, "details": details}, merge_key=key, tolerance_s=300)
    if r.startswith("logon failure"):
        user = _pretty_user(details.get("TgtUser") or row.get("user"))
        if not user or _is_machine_or_system_user(user):
            return None
        key = f"logon_fail|{host}|{user.lower()}|{_bucket(ts, 5)}"
        return dict(action_type="logon_failure", title=f"Failed logon for {user}", summary="Wrong password",
                    start=ts, host=host, user=user, target=user, severity="low", benign=False,
                    details={"rule": rule, "details": details}, merge_key=key, tolerance_s=300)
    if "sysmon config" in r:
        key = f"sysmon_config|{host}|{_bucket(ts, 5)}"
        return dict(action_type="security_config", title="Sysmon configuration changed", summary="",
                    start=ts, host=host, user=row_user, target="Sysmon", severity="info", benign=True,
                    details={"rule": rule, "details": details}, merge_key=key, tolerance_s=300)
    if "defender" in r and ("real-time protection disabled" in r or "threat detection disabled" in r or "malware detection history deletion" in r):
        title = "Windows Defender real-time protection disabled"
        if "threat detection" in r:
            title = "Windows Defender threat detection disabled"
        elif "history deletion" in r:
            title = "Windows Defender detection history deletion"
        key = f"defender|{host}|{_bucket(ts, 2)}"
        return dict(action_type="security_change", title=title,
                    summary="Defender protection/configuration change", start=ts, host=host, user=row_user,
                    target="Microsoft Defender Antivirus", severity="high", benign=False,
                    details={"rule": rule, "details": details}, merge_key=key, tolerance_s=120)
    if "user added to local admin" in r or "a member was added to a security-enabled global group" in r:
        key = f"admin_group|{host}|{_bucket(ts, 2)}"
        grp = details.get("TgtGrp") or "Administrators"
        return dict(action_type="account_change", title="User added to local Administrators group",
                    summary=f"Group: {grp}", start=ts, host=host, user=row_user, target=str(grp),
                    severity="medium", benign=False, details={"rule": rule, "details": details},
                    merge_key=key, tolerance_s=120)
    if r == "svc installed":
        svc = str(details.get("Svc") or "").strip()
        if not svc:
            return None
        key = f"service|{host}|{svc.lower()}|{_bucket(ts, 5)}"
        return dict(action_type="service_install", title=f"Installed service {svc}",
                    summary=str(details.get("Path") or ""), start=ts, host=host, user=row_user,
                    target=svc, severity="info", benign=True, details={"rule": rule, "details": details},
                    merge_key=key, tolerance_s=300)
    if "credential manager enumerated" in r or "credential manager accessed" in r:
        user = _pretty_user(details.get("SrcUser") or row.get("user"))
        if _is_machine_or_system_user(user):
            user = ""
        key = f"credmgr|{host}|{user.lower()}|{_bucket(ts, 30)}"
        return dict(action_type="credential_access",
                    title="Credential Manager enumerated" if "enumerated" in r else "Credential Manager accessed",
                    summary=f"Target: {details.get('Tgt') or '-'}", start=ts, host=host, user=user,
                    target=str(details.get("Tgt") or "Windows Credentials"), severity="high", benign=False,
                    details={"rule": rule, "details": details}, merge_key=key, tolerance_s=1800)
    if "volume shadow copy mount" in r or "vssaudit security event source registration" in r:
        key = f"vss|{host}|{_bucket(ts, 10)}"
        title = "Volume Shadow Copy mounted" if "mount" in r else "VSS audit source registered"
        return dict(action_type="shadow_copy", title=title, summary=str(details.get("Device") or ""),
                    start=ts, host=host, user=row_user, target="Volume Shadow Copy", severity="info",
                    benign=True, details={"rule": rule, "details": details}, merge_key=key, tolerance_s=600)
    if "local user creation" in r or "local user account created" in r:
        key = f"user_create|{host}|{_bucket(ts, 2)}"
        return dict(action_type="account_change", title="Local user account created",
                    summary=str(details.get("TgtUser") or details.get("TargetUserName") or ""),
                    start=ts, host=host, user=row_user, target=str(details.get("TgtUser") or details.get("TargetUserName") or ""),
                    severity="medium", benign=False, details={"rule": rule, "details": details},
                    merge_key=key, tolerance_s=120)
    return None


def _action_matches_rule_action(a, cand, tolerance_s=10):
    if a.get("action_type") != cand.get("action_type"):
        return False
    if (a.get("host") or "").lower() != (cand.get("host") or "").lower():
        return False
    if tolerance_s and a.get("_start") and cand.get("start"):
        diff = abs((a["_start"] - cand["start"]).total_seconds())
        if diff > tolerance_s:
            return False
    # Prefer matching target/title for safety
    if cand.get("action_type") in ("account_change", "service_install", "security_change", "security_config", "shadow_copy"):
        return True
    if cand.get("action_type") in ("logon", "logoff"):
        return (a.get("user") or "").lower() == (cand.get("user") or "").lower()
    return True


def _add_rule_action(col, rule, details, row, flagged=None):
    r = str(rule or "").strip().lower()
    host = str(row.get("host") or "").strip()
    ts = _dt(row.get("timestamp"))
    # Sliver detections merge into the matching process execution action.
    if "hacktool" in r or "sliver" in r:
        match = None
        for a in col.actions:
            if a.get("action_type") == "process_exec" and (a.get("host") or "").lower() == host.lower() and a.get("_start"):
                if abs((a["_start"] - ts).total_seconds()) <= 5:
                    match = a
                    break
        if match:
            match["_eids"].add(int(row["id"]))
            match["severity"] = "critical"
            match["benign"] = False
            if match["title"].lower().startswith("executed powershell") or "powershell" in match["title"].lower():
                match["title"] = "PowerShell executed (Sliver C2 pattern)"
            match["details"].setdefault("detections", []).append({"rule": rule, "event_id": int(row["id"])})
            return match
        cand = dict(action_type="detection", title="Detected: HackTool - Sliver C2 Implant pattern",
                    summary=str(details.get("Cmdline") or ""), start=ts, host=host,
                    user=_pretty_user(row.get("user")), target="PowerShell", severity="critical",
                    benign=False, details={"rule": rule, "details": details},
                    merge_key=f"det|{host}|sliver|{_bucket(ts, 10)}", tolerance_s=600)
        return col.add(eids=[row["id"]], **cand)
    cand = _canonical_rule_action(rule, details, row)
    if cand:
        tolerance = cand.pop("tolerance_s", 10)
        merge_key = cand.pop("merge_key", None)
        # Try to merge into an existing semantically matching action even when bucket/rule differs.
        existing = None
        for a in col.actions:
            if _action_matches_rule_action(a, cand, tolerance_s=max(2, tolerance)):
                existing = a
                break
        if existing:
            existing["_eids"].add(int(row["id"]))
            existing["severity"] = _sev_max(existing.get("severity"), cand.get("severity"))
            existing["benign"] = bool(existing.get("benign")) and bool(cand.get("benign", True))
            for k, v in (cand.get("details") or {}).items():
                if isinstance(v, list):
                    existing["details"].setdefault(k, []).extend(v)
                elif k not in existing["details"] or existing["details"][k] in (None, ""):
                    existing["details"][k] = v
            # merge nested details into a list of rules
            nested = cand["details"].get("details")
            if nested:
                existing["details"].setdefault("observed", []).append({"rule": rule, "details": nested})
            return existing
        return col.add(eids=[row["id"]], merge_key=merge_key, **cand)
    # Generic high/critical detections are grouped per rule/host/user/time bucket.
    lvl = _rule_severity(row.get("level"), rule)
    if lvl in ("high", "critical"):
        user = _pretty_user(row.get("user"))
        key = f"det|{host}|{user.lower()}|{r}|{_bucket(ts, 60)}"
        return col.add(action_type="detection", title=f"Detected: {rule}",
                       summary=str(details.get("Cmdline") or details.get("Proc") or ""),
                       start=ts, host=host, user=user, target=str(details.get("Proc") or details.get("TgtUser") or ""),
                       severity=lvl, benign=False, details={"rule": rule, "details": details, "observed": []},
                       eids=[row["id"]], merge_key=key, tolerance_s=3600)
    return None


def _build_sessions(actions):
    """Group ordered actions into host/time sessions with gaps > 30 min."""
    if not actions:
        return []
    gap = max(1, int(getattr(config, "SESSION_GAP_MINUTES", 30)))
    by_host = defaultdict(list)
    for idx, a in enumerate(actions):
        host = (a.get("host") or "").strip() or "(unknown host)"
        by_host[host].append((idx, a))
    sessions = []
    for host, pairs in by_host.items():
        pairs.sort(key=lambda p: (p[1].get("_start") or datetime.max, p[0]))
        current = []
        last = None
        def flush():
            if current:
                sessions.append((host, list(current)))
        for idx, a in pairs:
            ts = a.get("_start") or a.get("_end")
            if last and ts and (ts - last).total_seconds() > gap * 60:
                flush()
                current = []
            current.append(idx)
            if ts:
                last = ts if not last else max(last, ts)
        flush()
    return sessions


def build_actions(case_id, dropzone_id=None):
    """Rebuild the deterministic action layer for a case."""
    timeline.ensure_db(case_id)
    dzs = db.list_dropzones(case_id) or []
    if dropzone_id is None:
        if not dzs:
            return {"actions": 0, "sessions": 0}
        dropzone_id = dzs[0]["id"]
    dz_id = int(dropzone_id)
    primary_host = _host_primary(case_id, dz_id)
    fmap = _flag_map(case_id)

    def flag_sev(eids):
        s = "info"
        for eid in eids:
            fd = fmap.get(int(eid))
            if not fd:
                continue
            for f in fd.get("flags") or []:
                if _is_context_flag(f):
                    continue
                s = _sev_max(s, f.get("severity"))
        return s

    col = _Collector()
    dbp = str(timeline.db_path(case_id))
    con = duckdb.connect(dbp, read_only=True)
    try:
        page_rows = [dict(zip(("id", "timestamp", "source", "tool", "host", "user", "event_id", "level", "message"), r))
                     for r in con.execute(
                         "SELECT id,timestamp,source,tool,host,user,event_id,level,message FROM events "
                         "WHERE source='chrome:history:page_visited' ORDER BY timestamp,id").fetchall()]
        dl_rows = [dict(zip(("id", "timestamp", "source", "tool", "host", "user", "event_id", "level", "message"), r))
                   for r in con.execute(
                       "SELECT id,timestamp,source,tool,host,user,event_id,level,message FROM events "
                       "WHERE source='chrome:history:file_downloaded' ORDER BY timestamp,id").fetchall()]
        prefetch_rows = [dict(zip(("id", "timestamp", "source", "tool", "host", "user", "event_id", "level", "message"), r))
                         for r in con.execute(
                             "SELECT id,timestamp,source,tool,host,user,event_id,level,message FROM events "
                             "WHERE source='windows:prefetch:execution' ORDER BY timestamp,id").fetchall()]
        hay_rows = [dict(zip(("id", "timestamp", "source", "tool", "host", "user", "event_id", "level", "message"), r))
                    for r in con.execute(
                        "SELECT id,timestamp,source,tool,host,user,event_id,level,message FROM events "
                        "WHERE tool='hayabusa' ORDER BY timestamp,id").fetchall()]
        chain_rows = [dict(zip(("id", "timestamp", "source", "tool", "host", "user", "event_id", "level", "message"), r))
                      for r in con.execute(
                          "SELECT id,timestamp,source,tool,host,user,event_id,level,message FROM events "
                          "WHERE tool='chainsaw' ORDER BY timestamp,id").fetchall()]
        mem_rows = [dict(zip(("id", "timestamp", "source", "tool", "host", "user", "event_id", "level", "message", "raw"), r))
                    for r in con.execute(
                        "SELECT id,timestamp,source,tool,host,user,event_id,level,message,raw FROM events "
                        "WHERE tool='volatility3' AND source IN ('memory:malfind','memory:ldrmodules',"
                        "'memory:hollowprocesses','memory:suspicious_threads') ORDER BY timestamp,id").fetchall()]
    finally:
        con.close()

    # ---------------------------------------------------------------
    # 1. Browser history -> site-level browsing actions (Option C).
    # ---------------------------------------------------------------
    page_groups = defaultdict(list)
    domain_last = {}
    for row in page_rows:
        parsed = _parse_page_message(row["message"])
        if not parsed:
            continue
        url, title, domain = parsed
        ts = _dt(row["timestamp"])
        last = domain_last.get(domain)
        # group key uses bucket based on time gap start; store last group key
        gkey = domain_last.get(domain + "|key")
        if not gkey or (last and ts and (ts - last).total_seconds() > 45 * 60):
            gkey = f"{domain}#{_bucket(ts, 60)}"
            domain_last[domain + "|key"] = gkey
        page_groups[gkey].append({"event_id": int(row["id"]), "timestamp": _ts(ts), "url": url, "title": title, "domain": domain})
        if ts:
            domain_last[domain] = ts
    for gkey, pages in page_groups.items():
        pages.sort(key=lambda p: p["timestamp"])
        domain = pages[0]["domain"]
        eids = [p["event_id"] for p in pages]
        sev = flag_sev(eids)
        if domain in SUSPICIOUS_BROWSER_DOMAINS:
            sev = _sev_max(sev, "high")
        title = f"Browsed {domain} ({len(pages)} page{'s' if len(pages) != 1 else ''})"
        summary = f"Visited {len(pages)} page(s) on {domain}"
        start = _dt(pages[0]["timestamp"])
        end = _dt(pages[-1]["timestamp"])
        col.add(action_type="web_browse", title=title, summary=summary, start=start, end=end,
                host=primary_host, user="", target=domain, severity=sev,
                benign=(sev in BENIGN_LEVELS), details={"domain": domain, "pages": pages},
                eids=eids, merge_key=f"web|{domain}|{_bucket(start, 60)}")

    # ---------------------------------------------------------------
    # 2. Browser downloads -> one action per file/time cluster.
    # ---------------------------------------------------------------
    dl_groups = {}
    for row in dl_rows:
        info = _parse_download_message(row["message"])
        if not info:
            continue
        ts = _dt(row["timestamp"])
        path = info["path"]
        key = f"{path.lower()}|{_bucket(ts, 15)}"
        if key not in dl_groups:
            dl_groups[key] = {"info": info, "eids": [], "first": ts, "last": ts, "path": path, "url": info["url"]}
        dl_groups[key]["eids"].append(int(row["id"]))
        dl_groups[key]["last"] = max(dl_groups[key]["last"], ts)
    for g in dl_groups.values():
        info = g["info"]
        path = g["path"]
        base = _basename(path)
        eids = g["eids"]
        sev = flag_sev(eids)
        if "asana-chrome" in base.lower():
            sev = _sev_max(sev, "high")
        user = _user_from_path(path)
        title = f"Downloaded {base}"
        summary = f"From {urlparse(info['url']).netloc or 'web'} ({info['total']} bytes)"
        col.add(action_type="file_download", title=title, summary=summary, start=g["first"], end=g["last"],
                host=primary_host, user=user, target=path, severity=sev,
                benign=(sev in BENIGN_LEVELS), details=info, eids=eids,
                merge_key=f"download|{path.lower()}|{_bucket(g['first'], 15)}")

    # ---------------------------------------------------------------
    # 3. Hayabusa process executions -> action-worthy process actions.
    # ---------------------------------------------------------------
    for row in hay_rows:
        rule, details = _parse_hayabusa_rule(row["message"])
        if rule.strip().lower() != "proc exec":
            continue
        proc = str(details.get("Proc") or details.get("Image") or "").strip()
        cmdline = str(details.get("Cmdline") or details.get("CommandLine") or "").strip()
        parent = str(details.get("ParentCmdline") or details.get("ParentCommandLine") or "").strip()
        user_raw = details.get("User") or row.get("user") or ""
        if not _interesting_process(proc, cmdline, parent, user_raw):
            continue
        ts = _dt(row["timestamp"])
        host = str(row.get("host") or "").strip() or primary_host
        base = _basename(proc)
        base_l = base.lower()
        user = _pretty_user(user_raw)
        flag_s = flag_sev([row["id"]])
        title, action_type, default_benign = _title_for_process(base, cmdline, host, flag_s)
        sev = flag_s
        # Suspicious context heuristics for known chains.
        suspicious_parent = any(x in parent.lower() for x in ("asana-chrome", "powershell", "cmd.exe"))
        if base_l in ("powershell.exe", "pwsh.exe") and ("sliver" in str(row.get("message", "")).lower() or suspicious_parent):
            sev = _sev_max(sev, "high")
        if "asana-chrome" in base_l:
            sev = _sev_max(sev, "critical")
        if base_l == "notepad.exe" and suspicious_parent:
            sev = _sev_max(sev, "medium")
        benign = default_benign and sev in BENIGN_LEVELS
        key = f"proc|{host}|{base_l}|{_bucket(ts, 5)}"
        run = {"event_id": int(row["id"]), "timestamp": _ts(ts), "proc": proc, "cmdline": cmdline,
               "parent": parent, "user": user, "pid": details.get("PID"), "host": host, "rule": rule}
        details_out = {"proc": proc, "path": proc, "cmdline": cmdline, "parent": parent,
                       "user": user, "runs": [run], "hash": ""}
        if base_l == "kape.exe":
            title = "KAPE collection executed"
            action_type = "collection"
            sev = "info"
            benign = False
            details_out["command"] = cmdline
        a = col.add(action_type=action_type, title=title, summary=cmdline[:240], start=ts,
                    host=host, user=user, target=proc, severity=sev, benign=benign,
                    details=details_out, eids=[row["id"]], merge_key=key, tolerance_s=300)
        a["_base_name"] = base_l

    # ---------------------------------------------------------------
    # 4. Prefetch: corroborate process actions / add interesting execs.
    # ---------------------------------------------------------------
    for row in prefetch_rows:
        info = _parse_prefetch_message(row["message"])
        if not info:
            continue
        name = info["name"]
        base = _basename(name)
        base_l = base.lower()
        paths = info["paths"] or [name]
        path = paths[0]
        path_l = path.lower()
        # Only inspect potentially relevant/user-writable execs.
        if base_l in BENIGN_PROCESS_NAMES or base_l not in PROCESS_NAMES_INTERESTING and not any(
                x in path_l for x in ("\\users\\", "\\appdata\\", "\\downloads\\", "\\temp\\", "\\programdata\\")):
            continue
        if base_l in ("conhost.exe",):
            continue
        ts = _dt(row["timestamp"])
        host = str(row.get("host") or "").strip() or primary_host
        # Find matching process action by basename/time.
        match = None
        for a in col.actions:
            if a.get("action_type") in ("process_exec", "collection") and a.get("_start"):
                if (a.get("_base_name") or _basename(a.get("target") or "").lower()) == base_l:
                    if abs((a["_start"] - ts).total_seconds()) <= 300:
                        match = a
                        break
        eid = int(row["id"])
        if match:
            match["_eids"].add(eid)
            match["details"].setdefault("prefetch", []).append({"event_id": eid, "name": name, "hash": info["hash"], "paths": paths})
        else:
            title, action_type, default_benign = _title_for_process(base, "", host, "info")
            sev = flag_sev([eid])
            benign = default_benign and sev in BENIGN_LEVELS
            user = _user_from_path(path) or _pretty_user(row.get("user"))
            col.add(action_type=action_type, title=title, summary=f"Prefetch run count evidence: {name}",
                    start=ts, host=host, user=user, target=path, severity=sev, benign=benign,
                    details={"proc": path, "path": path, "prefetch": [{"event_id": eid, "name": name,
                             "hash": info["hash"], "paths": paths}]},
                    eids=[eid], merge_key=f"prefetch|{host}|{base_l}|{_bucket(ts, 5)}", tolerance_s=300)

    # ---------------------------------------------------------------
    # 5. Other Hayabusa rules -> logons/security/credential/detection actions.
    # ---------------------------------------------------------------
    for row in hay_rows:
        rule, details = _parse_hayabusa_rule(row["message"])
        if rule.strip().lower() in ("proc exec", "proc terminated"):
            continue
        _add_rule_action(col, rule, details, row, fmap)

    # ---------------------------------------------------------------
    # 6. Chainsaw detections -> merge into matching Hayabusa actions or add.
    # ---------------------------------------------------------------
    for row in chain_rows:
        rule, details = _parse_hayabusa_rule(row["message"])
        _add_rule_action(col, rule, details, row, fmap)

    # ---------------------------------------------------------------
    # 6b. Volatility 3 memory code-injection indicators -> high-signal actions.
    # ---------------------------------------------------------------
    def _vol_row_obj(raw):
        try:
            obj = json.loads(raw or "{}")
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _vol_id(row, obj, *keys):
        for k in keys:
            if obj.get(k) not in (None, ""):
                return str(obj.get(k)).strip()
            low = {str(x).lower(): v for x, v in obj.items()}
            if str(k).lower() in low and low[str(k).lower()] not in (None, ""):
                return str(low[str(k).lower()]).strip()
        return str(row.get("event_id") or "").strip()

    def _vol_val(obj, *keys):
        low = {re.sub(r"[^a-z0-9]+", "", str(k).lower()): v for k, v in obj.items()}
        for k in keys:
            key = re.sub(r"[^a-z0-9]+", "", str(k).lower())
            if low.get(key) not in (None, ""):
                return low[key]
        return ""

    def _vol_flag_bool(obj, *keys):
        val = _vol_val(obj, *keys)
        if isinstance(val, bool):
            return val
        return str(val or "").strip().lower() in ("1", "true", "yes", "on")

    for row in mem_rows:
        raw_obj = _vol_row_obj(row.get("raw"))
        src = str(row.get("source") or "")
        pid = _vol_id(row, raw_obj, "PID", "Pid")
        host = str(row.get("host") or "").strip() or primary_host
        ts = _dt(row.get("timestamp"))
        ev_user = _pretty_user(row.get("user"))
        flag_s = flag_sev([row["id"]])
        eid = int(row["id"])

        if src == "memory:malfind":
            proc = str(_vol_val(raw_obj, "Process", "ImageFileName", "Name") or "").strip()
            protection = str(_vol_val(raw_obj, "Protection") or "").strip()
            notes = str(_vol_val(raw_obj, "Notes") or "").strip()
            start_vpn = str(_vol_val(raw_obj, "Start VPN", "Start") or "").strip()
            end_vpn = str(_vol_val(raw_obj, "End VPN", "End") or "").strip()
            tag = str(_vol_val(raw_obj, "Tag") or "").strip()
            file_out = str(_vol_val(raw_obj, "File output") or "").strip()
            sev = "critical" if any(x in notes.lower() for x in ("mz header", "pe header")) else "high"
            sev = _sev_max(sev, flag_s)
            subject = proc or f"PID {pid or '?'}"
            title = f"Injected code in {subject}" + (f" (PID {pid})" if pid and proc else "")
            summary_bits = []
            if protection:
                summary_bits.append(protection)
            if start_vpn or end_vpn:
                summary_bits.append(f"{start_vpn or '?'}-{end_vpn or '?'}")
            if notes:
                summary_bits.append(notes)
            region = {
                "event_id": eid, "pid": pid, "process": proc, "protection": protection,
                "start": start_vpn, "end": end_vpn, "tag": tag, "notes": notes,
                "dump": "" if file_out.lower() in ("disabled", "n/a", "-") else file_out,
            }
            col.add(
                action_type="code_injection", title=title, summary=" · ".join(summary_bits),
                start=ts, end=ts, host=host, user=ev_user, target=proc or f"PID {pid}",
                severity=sev, benign=False,
                details={"pid": pid, "process": proc, "regions": [region]},
                eids=[eid],
                merge_key=f"malfind|{host.lower()}|{pid}|{_bucket(ts, 60)}",
                tolerance_s=3600,
            )
            continue

        if src == "memory:ldrmodules":
            proc = str(_vol_val(raw_obj, "Process", "ImageFileName") or "").strip()
            mapped = str(_vol_val(raw_obj, "MappedPath", "Path") or "").strip()
            base = str(_vol_val(raw_obj, "Base", "BaseAddress") or "").strip()
            in_load = _vol_flag_bool(raw_obj, "InLoad")
            in_init = _vol_flag_bool(raw_obj, "InInit")
            in_mem = _vol_flag_bool(raw_obj, "InMem")
            all_missing = not (in_load or in_init or in_mem)
            sev = _sev_max("high" if all_missing else "medium", flag_s)
            subject = proc or f"PID {pid or '?'}"
            title = f"Suspicious module mapping in {subject}" + (f" (PID {pid})" if pid and proc else "")
            mod = {
                "event_id": eid, "pid": pid, "process": proc, "path": mapped,
                "base": base, "InLoad": in_load, "InInit": in_init, "InMem": in_mem,
            }
            col.add(
                action_type="code_injection", title=title,
                summary=mapped or "(no mapped path)",
                start=ts, end=ts, host=host, user=ev_user, target=mapped or proc,
                severity=sev, benign=False,
                details={"pid": pid, "process": proc, "modules": [mod]},
                eids=[eid],
                merge_key=f"ldrmodules|{host.lower()}|{pid}|{_bucket(ts, 60)}",
                tolerance_s=3600,
            )
            continue

        if src == "memory:hollowprocesses":
            proc = str(_vol_val(raw_obj, "Process", "ImageFileName") or "").strip()
            notes = str(_vol_val(raw_obj, "Notes", "Note", "Reason") or "").strip()
            sev = _sev_max("high", flag_s)
            subject = proc or f"PID {pid or '?'}"
            title = f"Process hollowing indicator in {subject}" + (f" (PID {pid})" if pid and proc else "")
            col.add(
                action_type="code_injection", title=title, summary=notes,
                start=ts, end=ts, host=host, user=ev_user, target=proc or f"PID {pid}",
                severity=sev, benign=False,
                details={"pid": pid, "process": proc, "indicators": [{"event_id": eid, "note": notes}]},
                eids=[eid],
                merge_key=f"hollow|{host.lower()}|{pid}|{_bucket(ts, 60)}",
                tolerance_s=3600,
            )
            continue

        if src == "memory:suspicious_threads":
            proc = str(_vol_val(raw_obj, "Process", "ImageFileName") or "").strip()
            tid = str(_vol_val(raw_obj, "TID", "Tid") or "").strip()
            context = str(_vol_val(raw_obj, "Context") or "").strip()
            address = str(_vol_val(raw_obj, "Address") or "").strip()
            vad = str(_vol_val(raw_obj, "VAD Path", "VADPath", "Path") or "").strip()
            note = str(_vol_val(raw_obj, "Note", "Notes") or "").strip()
            sev = _sev_max("high", flag_s)
            subject = proc or f"PID {pid or '?'}"
            title = f"Suspicious thread in {subject}" + (f" (PID {pid})" if pid and proc else "")
            thread = {
                "event_id": eid, "pid": pid, "tid": tid, "context": context,
                "address": address, "vad_path": vad, "note": note,
            }
            col.add(
                action_type="code_injection", title=title,
                summary=f"TID {tid or '?'} {context or 'start'} {address or ''}".strip() + (f" · {note}" if note else ""),
                start=ts, end=ts, host=host, user=ev_user, target=vad or proc or f"PID {pid}",
                severity=sev, benign=False,
                details={"pid": pid, "process": proc, "threads": [thread]},
                eids=[eid],
                merge_key=f"threads|{host.lower()}|{pid}|{_bucket(ts, 60)}",
                tolerance_s=3600,
            )
            continue

    # ---------------------------------------------------------------
    # 8. Link duplicate Plaso EVTX evidence + MFT/registry/THOR evidence.
    # ---------------------------------------------------------------
    def fetch_meta(ids):
        ids = sorted({int(x) for x in ids})
        out = {}
        if not ids:
            return out
        c = duckdb.connect(dbp, read_only=True)
        try:
            for i in range(0, len(ids), 1000):
                chunk = ids[i:i + 1000]
                ph = ",".join("?" for _ in chunk)
                for r in c.execute(
                    f"SELECT id,timestamp,source,tool,host,user,event_id,level,substr(message,1,400) FROM events WHERE id IN ({ph})",
                    chunk,
                ).fetchall():
                    out[int(r[0])] = {"id": int(r[0]), "timestamp": _dt(r[1]), "source": r[2], "tool": r[3],
                                      "host": r[4] or "", "user": r[5] or "", "event_id": r[6] or "",
                                      "level": r[7] or "", "message": r[8] or ""}
        finally:
            c.close()
        return out

    all_eids = set()
    for a in col.actions:
        all_eids.update(a["_eids"])
    evmeta = fetch_meta(all_eids)

    # Plaso EVTX duplicates for evtx-derived actions.
    con = duckdb.connect(dbp, read_only=True)
    try:
        plaso_evtx = con.execute(
            "SELECT id,timestamp,host,user,event_id,substr(message,1,300) FROM events "
            "WHERE source='windows:evtx:record' AND tool='plaso' ORDER BY timestamp"
        ).fetchall()
    finally:
        con.close()
    evtx_index = defaultdict(list)
    for pid, pts, phost, puser, peid, pmsg in plaso_evtx:
        if peid is None:
            continue
        evtx_index[(str(phost or "").lower(), str(peid))].append((_dt(pts), int(pid), str(puser or ""), str(pmsg or "")))
    for a in col.actions:
        # Determine if action has hayabusa/chainsaw evidence with event_id + time.
        for eid in list(a["_eids"]):
            m = evmeta.get(eid)
            if not m or m.get("tool") not in ("hayabusa", "chainsaw") or not m.get("event_id"):
                continue
            key = (str(m.get("host") or "").lower(), str(m.get("event_id")))
            for pts, pid, puser, pmsg in evtx_index.get(key, []):
                if not m.get("timestamp") or not pts:
                    continue
                if abs((m["timestamp"] - pts).total_seconds()) <= 1.0:
                    a["_eids"].add(pid)
                    evmeta[pid] = {"id": pid, "timestamp": pts, "source": "windows:evtx:record", "tool": "plaso",
                                   "host": m.get("host") or "", "user": puser, "event_id": str(m.get("event_id") or ""),
                                   "level": m.get("level") or "", "message": pmsg}
                    break

    # MFT / AmCache / AppCompat / THOR evidence for download targets.
    dl_actions = [a for a in col.actions if a.get("action_type") == "file_download" and a.get("target")]
    if dl_actions:
        bases = sorted({_basename(a["target"]) for a in dl_actions if _basename(a["target"])})
        if bases:
            clauses = " OR ".join("lower(message) LIKE ?" for _ in bases)
            params = [f"%{b.lower()}%" for b in bases]
            con = duckdb.connect(dbp, read_only=True)
            try:
                link_rows = con.execute(
                    f"SELECT id,timestamp,source,tool,host,user,event_id,level,substr(message,1,400) FROM events "
                    f"WHERE source IN ('fs:stat:ntfs','windows:registry:amcache','windows:registry:appcompatcache') "
                    f"AND ({clauses}) LIMIT 4000",
                    params,
                ).fetchall()
            finally:
                con.close()
            for r in link_rows:
                eid = int(r[0]); ts = _dt(r[1]); src = r[2]; msg = str(r[8] or "")
                ml = msg.lower()
                for a in dl_actions:
                    base = _basename(a["target"])
                    if not base or base.lower() not in ml:
                        continue
                    if a.get("_start") and ts and src == "fs:stat:ntfs":
                        if abs((ts - a["_start"]).total_seconds()) > 2 * 3600:
                            continue
                    if "\\kape\\kape\\" in ml or "kape_out" in ml:
                        continue
                    a["_eids"].add(eid)
                    evmeta[eid] = {"id": eid, "timestamp": ts, "source": src, "tool": r[3], "host": r[4] or "",
                                   "user": r[5] or "", "event_id": r[6] or "", "level": r[7] or "", "message": msg}
                    break

    # ---------------------------------------------------------------
    # 8b. Fold uncovered flagged events into nearby actions; only create a
    # flag action when no semantically related action exists nearby.
    # ---------------------------------------------------------------
    covered = set()
    for a in col.actions:
        covered.update(a["_eids"])
    uncovered = [int(eid) for eid in fmap.keys() if int(eid) not in covered]
    if uncovered:
        con = duckdb.connect(dbp, read_only=True)
        try:
            ev_rows = {}
            for i in range(0, len(uncovered), 500):
                chunk = uncovered[i:i + 500]
                ph = ",".join("?" for _ in chunk)
                for r in con.execute(
                    f"SELECT id,timestamp,source,tool,host,user,event_id,level,substr(message,1,500) FROM events WHERE id IN ({ph})",
                    chunk,
                ).fetchall():
                    ev_rows[int(r[0])] = {"id": int(r[0]), "timestamp": _dt(r[1]), "source": r[2], "tool": r[3],
                                          "host": r[4] or "", "user": r[5] or "", "event_id": r[6] or "", "level": r[7] or "",
                                          "message": r[8] or ""}
        finally:
            con.close()
        attach_types = {"process_exec", "file_download", "security_change", "security_config", "account_change",
                        "collection", "logon", "logoff", "service_install", "credential_access"}
        for eid in uncovered:
            ev = ev_rows.get(eid)
            if not ev:
                continue
            fd = fmap.get(eid) or {}
            flags = fd.get("flags") or []
            primary = next(
                (x for x in flags if x.get("source") == "session_agent" and
                 any(k in str(x.get("title") or "").lower() for k in ("srum", "network usage", "add-type"))),
                None,
            )
            if primary is None:
                primary = next((x for x in flags if x.get("source") == "finding"), flags[0] if flags else {})
            title = str(primary.get("title") or "Flagged activity").strip()
            sev = fd.get("severity") or primary.get("severity") or "info"
            host = (ev.get("host") or "").strip() or primary_host
            ts = ev.get("timestamp")
            if sev in BENIGN_LEVELS:
                continue
            matched = None
            for a in col.actions:
                if a.get("action_type") not in attach_types:
                    continue
                if (a.get("host") or "").lower() != host.lower():
                    continue
                ast = a.get("_start") or a.get("_end")
                if not ast or not ts:
                    continue
                if abs((ts - ast).total_seconds()) <= 900:
                    matched = a
                    break
            if matched:
                matched["_eids"].add(eid)
                evmeta[eid] = ev
                matched["severity"] = _sev_max(matched.get("severity"), sev)
                matched["benign"] = bool(matched.get("benign")) and sev in BENIGN_LEVELS
                matched["details"].setdefault("flag_events", []).append({"event_id": eid, "title": title[:180]})
                continue
            key = f"flag|{host}|{title.lower()[:90]}|{_bucket(ts, 60)}"
            col.add(action_type="flag", title=title[:180], summary=str(primary.get("rationale") or "")[:500],
                    start=ts, host=host, user=_pretty_user(ev.get("user")), target=ev.get("source") or "",
                    severity=sev, benign=(sev in BENIGN_LEVELS),
                    details={"flags": flags, "event_source": ev.get("source"), "event_id": ev.get("event_id")},
                    eids=[eid], merge_key=key, tolerance_s=3600)

    # Refresh meta for newly linked IDs.
    new_ids = {eid for a in col.actions for eid in a["_eids"]} - set(evmeta)
    if new_ids:
        evmeta.update(fetch_meta(new_ids))

    # ---------------------------------------------------------------
    # 9. Finalize metadata / severity / filters and write tables.
    # ---------------------------------------------------------------
    final = []
    for a in col.actions:
        eids = sorted({int(x) for x in a["_eids"] if int(x) in evmeta})
        if not eids:
            continue
        rows = [evmeta[eid] for eid in eids]
        times = [r["timestamp"] for r in rows if r["timestamp"] is not None]
        start = a.get("_start") or (min(times) if times else None)
        end = a.get("_end") or (max(times) if times else start)
        sources = sorted({str(r.get("source") or "") for r in rows if r.get("source")})
        tools = sorted({str(r.get("tool") or "") for r in rows if r.get("tool")})
        host = a.get("host") or ""
        if not host:
            hc = Counter(str(r.get("host") or "") for r in rows if r.get("host"))
            host = hc.most_common(1)[0][0] if hc else primary_host
        user = a.get("user") or ""
        if not user:
            uc = Counter(_pretty_user(r.get("user")) for r in rows if _pretty_user(r.get("user")))
            user = uc.most_common(1)[0][0] if uc else ""
        sev = a.get("severity") or "info"
        for r in rows:
            sev = _sev_max(sev, flag_sev([r["id"]]))
        benign = bool(a.get("benign")) and sev in BENIGN_LEVELS
        final.append({
            "dropzone_id": dz_id, "start_ts": start, "end_ts": end,
            "action_type": a.get("action_type") or "activity", "title": a.get("title") or "Activity",
            "summary": a.get("summary") or "", "host": host, "user": user,
            "target": a.get("target") or "", "severity": sev, "benign": benign,
            "sources": ", ".join(sources), "tools": ", ".join(tools),
            "evidence_count": len(eids), "session_id": None,
            "details": _json_dumps(a.get("details") or {}),
            "eids": eids,
        })
    final.sort(key=lambda x: (x["start_ts"] or datetime.max, x["title"].lower()))

    # Assign action IDs and build sessions.
    for i, a in enumerate(final, 1):
        a["action_id"] = i
    sessions = _build_sessions([{"_start": a["start_ts"], "_end": a["end_ts"], "host": a["host"], "user": a["user"],
                                 "severity": a["severity"], "benign": a["benign"]} for a in final])
    # map final index -> session info
    session_rows = []
    session_members = []
    for sid, (host, idxs) in enumerate(sessions, 1):
        members = [final[i] for i in idxs]
        if not members:
            continue
        for m in members:
            m["session_id"] = sid
        start = min((m["start_ts"] for m in members if m["start_ts"]), default=None)
        end = max((m["end_ts"] for m in members if m["end_ts"]), default=None)
        display_users = {}
        for m in members:
            u = _pretty_user(m.get("user") or "")
            if not u or _is_machine_or_system_user(u):
                continue
            key = u.lower()
            if key not in display_users or (u.islower() and not display_users[key].islower()):
                display_users[key] = u
        users = [display_users[k] for k in sorted(display_users)]
        flagged = sum(1 for m in members if m["severity"] in ("high", "critical") or m["action_type"] in ("detection", "flag") and m["severity"] not in BENIGN_LEVELS)
        benign_n = sum(1 for m in members if m["benign"])
        top_types = Counter(m["action_type"] for m in members).most_common(3)
        title_user = " / ".join(users[:2]) if users else "Session"
        title = f"{title_user} / {host or 'unknown host'}"
        if start:
            title += f" — {start.strftime('%Y-%m-%d %H:%M')}"
        summary = f"{len(members)} actions · {flagged} flagged · {benign_n} benign · " + ", ".join(f"{k} ({v})" for k, v in top_types)
        session_rows.append((sid, dz_id, title, host, ", ".join(users), start, end,
                             float((end - start).total_seconds()) if start and end else 0.0,
                             len(members), flagged, benign_n, summary, db.now()))
        for sort_i, m in enumerate(members, 1):
            session_members.append((sid, m["action_id"], sort_i))

    # Write action tables (new schema; no old-data migration needed).
    con = duckdb.connect(dbp)
    try:
        con.execute("CREATE OR REPLACE TABLE actions (action_id BIGINT, dropzone_id BIGINT, start_ts TIMESTAMP, "
                    "end_ts TIMESTAMP, action_type VARCHAR, title VARCHAR, summary VARCHAR, host VARCHAR, user VARCHAR, "
                    "target VARCHAR, severity VARCHAR, benign BOOLEAN, sources VARCHAR, tools VARCHAR, evidence_count BIGINT, "
                    "session_id BIGINT, details VARCHAR, sort_order BIGINT, created_at VARCHAR)")
        con.execute("CREATE OR REPLACE TABLE action_evidence (action_id BIGINT, event_id BIGINT, role VARCHAR)")
        con.execute("CREATE OR REPLACE TABLE action_sessions (session_id BIGINT, dropzone_id BIGINT, title VARCHAR, "
                    "host VARCHAR, user VARCHAR, start_ts TIMESTAMP, end_ts TIMESTAMP, duration_s DOUBLE, "
                    "action_count BIGINT, flagged_count BIGINT, benign_count BIGINT, summary VARCHAR, created_at VARCHAR)")
        con.execute("CREATE OR REPLACE TABLE action_session_actions (session_id BIGINT, action_id BIGINT, sort_order BIGINT)")
        con.execute("CREATE OR REPLACE TABLE action_narrations (action_id BIGINT, title VARCHAR, summary VARCHAR, model VARCHAR, created_at VARCHAR)")
        con.execute("CREATE OR REPLACE TABLE action_session_summaries (session_id BIGINT, summary VARCHAR, model VARCHAR, created_at VARCHAR)")
        now = db.now()
        for i, a in enumerate(final, 1):
            con.execute(
                "INSERT INTO actions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (a["action_id"], a["dropzone_id"], a["start_ts"], a["end_ts"], a["action_type"], a["title"],
                 a["summary"], a["host"], a["user"], a["target"], a["severity"], a["benign"], a["sources"],
                 a["tools"], a["evidence_count"], a["session_id"], a["details"], i, now),
            )
            for eid in a["eids"]:
                con.execute("INSERT INTO action_evidence VALUES (?,?,?)", (a["action_id"], eid, "supporting"))
        for r in session_rows:
            con.execute("INSERT INTO action_sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", r)
        for r in session_members:
            con.execute("INSERT INTO action_session_actions VALUES (?,?,?)", r)
    finally:
        con.close()
    return {"actions": len(final), "sessions": len(session_rows)}


def get_actions(case_id, mode="all", q="", host="", user="", flagged=False, detections=False):
    """Return actions (or condensed groups) from the action layer."""
    if not timeline.db_path(case_id).exists():
        return []
    timeline.ensure_db(case_id)
    con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
    try:
        try:
            rows = con.execute(
                "SELECT action_id,dropzone_id,start_ts,end_ts,action_type,title,summary,host,user,target,severity,"
                "benign,sources,tools,evidence_count,session_id,details FROM actions ORDER BY start_ts, sort_order, action_id"
            ).fetchall()
        except Exception:
            rows = []
        eids_by_action = defaultdict(list)
        if rows:
            for aid, eid in con.execute("SELECT action_id,event_id FROM action_evidence ORDER BY action_id,event_id").fetchall():
                eids_by_action[int(aid)].append(int(eid))
        narrations = {}
        try:
            for aid, ntitle, nsummary in con.execute("SELECT action_id,title,summary FROM action_narrations").fetchall():
                narrations[int(aid)] = (ntitle or "", nsummary or "")
        except Exception:
            narrations = {}
    finally:
        con.close()
    fmap = _flag_map(case_id)
    actions = []
    ql = (q or "").lower()
    hostl = (host or "").lower()
    userl = (user or "").lower()
    for r in rows:
        d = dict(zip(("action_id", "dropzone_id", "start_ts", "end_ts", "action_type", "title", "summary", "host",
                      "user", "target", "severity", "benign", "sources", "tools", "evidence_count", "session_id",
                      "details"), r))
        try:
            d["details"] = json.loads(d.get("details") or "{}")
        except Exception:
            d["details"] = {}
        eids = eids_by_action.get(int(d["action_id"]), [])
        flags = []
        for eid in eids:
            fd = fmap.get(eid)
            if fd:
                for f in fd.get("flags") or []:
                    if _is_context_flag(f):
                        continue
                    flags.append(f)
        # dedupe flags by source/title/severity
        seen = set()
        uniq_flags = []
        for f in flags:
            k = (f.get("source"), f.get("severity"), f.get("title"))
            if k in seen:
                continue
            seen.add(k)
            uniq_flags.append(f)
        d["flags"] = uniq_flags
        ntitle, nsum = narrations.get(int(d["action_id"]), ("", ""))
        d["llm_title"] = ntitle
        d["llm_summary"] = nsum
        d["narrated"] = bool(ntitle)
        d["start_ts"] = str(d.get("start_ts") or "")
        d["end_ts"] = str(d.get("end_ts") or "")
        d["benign"] = bool(d.get("benign"))
        if flagged and not d["flags"] and d.get("severity") in ("info", "low"):
            continue
        if detections and d.get("action_type") not in ("detection", "flag", "credential_access") and d.get("severity") not in ("high", "critical"):
            continue
        if ql:
            hay = " ".join(str(d.get(k) or "") for k in ("title", "summary", "host", "user", "target", "action_type", "sources", "tools")).lower()
            if ql not in hay:
                continue
        if hostl and hostl not in str(d.get("host") or "").lower():
            continue
        if userl and userl not in str(d.get("user") or "").lower():
            continue
        actions.append(d)
    if mode != "condensed":
        return actions
    # Condensed view: group consecutive benign actions within 15 min into expandable groups.
    cond = []
    i = 0
    while i < len(actions):
        a = actions[i]
        if a["benign"]:
            group = [a]
            j = i + 1
            while j < len(actions) and actions[j]["benign"]:
                prev = group[-1]
                try:
                    t0 = datetime.fromisoformat(str(prev.get("end_ts") or prev.get("start_ts")).replace("T", " "))
                    t1 = datetime.fromisoformat(str(actions[j].get("start_ts")).replace("T", " "))
                except Exception:
                    break
                if (t1 - t0).total_seconds() > 15 * 60:
                    break
                group.append(actions[j]); j += 1
            if len(group) >= 2:
                cond.append({
                    "is_group": True, "action_type": "routine", "group_kind": "routine",
                    "title": f"Routine activity — {len(group)} actions",
                    "summary": "; ".join(g["title"] for g in group[:4]) + ("…" if len(group) > 4 else ""),
                    "start_ts": group[0]["start_ts"], "end_ts": group[-1]["end_ts"],
                    "host": group[0].get("host"), "user": group[0].get("user"),
                    "severity": "info", "benign": True, "children": group,
                    "evidence_count": sum(int(g.get("evidence_count") or 0) for g in group),
                    "flags": [],
                })
                i = j
                continue
        cond.append(a)
        i += 1
    return cond


def get_action_detail(case_id, action_id):
    if not timeline.db_path(case_id).exists():
        return None
    timeline.ensure_db(case_id)
    con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
    try:
        row = con.execute("SELECT * FROM actions WHERE action_id=?", (int(action_id),)).fetchone()
        if not row:
            return None
        cols = [d[0] for d in con.description]
        d = dict(zip(cols, row))
        try:
            d["details"] = json.loads(d.get("details") or "{}")
        except Exception:
            d["details"] = {}
        d["start_ts"] = str(d.get("start_ts") or "")
        d["end_ts"] = str(d.get("end_ts") or "")
        ev_rows = con.execute(
            "SELECT e.id,e.timestamp,e.source,e.tool,e.host,e.user,e.event_id,e.level,substr(e.message,1,900) "
            "FROM action_evidence ae JOIN events e ON e.id=ae.event_id WHERE ae.action_id=? ORDER BY e.timestamp,e.id",
            (int(action_id),),
        ).fetchall()
        d["evidence"] = [
            {"id": r[0], "timestamp": str(r[1] or ""), "source": r[2], "tool": r[3], "host": r[4] or "",
             "user": r[5] or "", "event_id": r[6] or "", "level": r[7] or "", "message": r[8] or ""}
            for r in ev_rows
        ]
        try:
            nr = con.execute("SELECT title,summary FROM action_narrations WHERE action_id=? ORDER BY created_at DESC LIMIT 1", (int(action_id),)).fetchone()
        except Exception:
            nr = None
        d["llm_title"] = (nr[0] if nr else "") or ""
        d["llm_summary"] = (nr[1] if nr else "") or ""
        d["narrated"] = bool(d["llm_title"])
    finally:
        con.close()
    fmap = _flag_map(case_id)
    flags = []
    for ev in d.get("evidence", []):
        fd = fmap.get(int(ev["id"]))
        if fd:
            flags.extend(f for f in (fd.get("flags") or []) if not _is_context_flag(f))
    seen = set(); uniq = []
    for f in flags:
        k = (f.get("source"), f.get("severity"), f.get("title"))
        if k not in seen:
            seen.add(k); uniq.append(f)
    d["flags"] = uniq
    return d


def get_action_evidence_groups(case_id, show_mft=False):
    """Detailed evidence view: action groups with their linked raw events."""
    if not timeline.db_path(case_id).exists():
        return []
    timeline.ensure_db(case_id)
    con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
    try:
        try:
            rows = con.execute(
                "SELECT a.action_id,a.start_ts,a.title,a.severity,a.host,a.user,e.id,e.timestamp,e.source,e.tool,"
                "e.host,e.user,e.event_id,e.level,substr(e.message,1,900) "
                "FROM actions a JOIN action_evidence ae ON ae.action_id=a.action_id "
                "JOIN events e ON e.id=ae.event_id ORDER BY a.start_ts,a.action_id,e.timestamp,e.id LIMIT 6000"
            ).fetchall()
        except Exception:
            return []
    finally:
        con.close()
    groups = {}
    order = []
    for r in rows:
        aid = int(r[0]); src = r[8] or ""
        if not show_mft and src == "fs:stat:ntfs":
            continue
        if aid not in groups:
            groups[aid] = {
                "action_id": aid, "start_ts": str(r[1] or ""), "title": r[2], "severity": r[3],
                "host": r[4] or "", "user": r[5] or "", "evidence": [], "sources": set(), "tools": set(),
            }
            order.append(aid)
        g = groups[aid]
        g["evidence"].append({
            "id": r[6], "timestamp": str(r[7] or ""), "source": src, "tool": r[9] or "",
            "host": r[10] or "", "user": r[11] or "", "event_id": r[12] or "", "level": r[13] or "",
            "message": r[14] or "",
        })
        g["sources"].add(src); g["tools"].add(r[9] or "")
    out = []
    for aid in order:
        g = groups[aid]
        g["sources"] = ", ".join(sorted(x for x in g["sources"] if x))
        g["tools"] = ", ".join(sorted(x for x in g["tools"] if x))
        out.append(g)
    return out


def _parse_session_summary(raw):
    raw = str(raw or "").strip()
    if not raw:
        return [], [], "", False
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict) and ("suspicious" in obj or "benign" in obj):
            def clean(v):
                if not isinstance(v, list):
                    return []
                out = []
                for x in v:
                    t = str(x or "").strip().lstrip("-•* ").strip()[:160]
                    tl = t.lower()
                    if not t or tl.startswith(("no ", "none", "n/a", "nothing", "not observed")):
                        continue
                    out.append(t)
                return out[:6]
            return clean(obj.get("suspicious")), clean(obj.get("benign")), "", True
    except Exception:
        pass
    return [], [], raw, True


def get_action_sessions(case_id):
    if not timeline.db_path(case_id).exists():
        return []
    timeline.ensure_db(case_id)
    con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
    try:
        try:
            srows = con.execute(
                "SELECT session_id,dropzone_id,title,host,user,start_ts,end_ts,duration_s,action_count,"
                "flagged_count,benign_count,summary FROM action_sessions ORDER BY start_ts,session_id"
            ).fetchall()
        except Exception:
            return []
        session_summaries = {}
        try:
            for sid, summ in con.execute("SELECT session_id,summary FROM action_session_summaries").fetchall():
                session_summaries[int(sid)] = summ or ""
        except Exception:
            session_summaries = {}
        action_titles = {}
        try:
            for aid, ntitle in con.execute("SELECT action_id,title FROM action_narrations").fetchall():
                if ntitle:
                    action_titles[int(aid)] = ntitle
        except Exception:
            action_titles = {}
        sessions = []
        smap = {}
        for r in srows:
            d = dict(zip(("session_id", "dropzone_id", "title", "host", "user", "start_ts", "end_ts", "duration_s",
                          "action_count", "flagged_count", "benign_count", "summary"), r))
            d["start_ts"] = str(d.get("start_ts") or "")
            d["end_ts"] = str(d.get("end_ts") or "")
            susp, ben, plain, narrated = _parse_session_summary(session_summaries.get(int(d["session_id"]), ""))
            d["llm_suspicious"] = susp
            d["llm_benign"] = ben
            d["llm_summary"] = plain
            d["narrated"] = narrated
            d["actions"] = []
            smap[int(d["session_id"])] = d
            sessions.append(d)
        arows = con.execute(
            "SELECT sa.session_id,a.action_id,a.start_ts,a.action_type,a.title,a.severity,a.benign,a.evidence_count,"
            "a.host,a.user FROM action_session_actions sa JOIN actions a ON a.action_id=sa.action_id "
            "ORDER BY sa.session_id,sa.sort_order"
        ).fetchall()
        for r in arows:
            sid = int(r[0])
            if sid in smap:
                smap[sid]["actions"].append({
                    "action_id": r[1], "start_ts": str(r[2] or ""), "action_type": r[3], "title": r[4],
                    "llm_title": action_titles.get(int(r[1]), ""),
                    "severity": r[5], "benign": bool(r[6]), "evidence_count": r[7], "host": r[8] or "", "user": r[9] or "",
                })
        return sessions
    finally:
        con.close()


def _parse_narrator_json(text):
    text = str(text or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
    except Exception:
        m = re.search(r"\[.*\]", text, re.S)
        if not m:
            return None
        try:
            obj = json.loads(m.group(0))
        except Exception:
            return None
    if isinstance(obj, dict):
        obj = obj.get("actions") or obj.get("results") or obj.get("items")
    return obj if isinstance(obj, list) else None


def narrate_actions(case_id, dropzone_id=None, model=None, include_actions=True, include_sessions=True):
    """Optional LLM pass that only rewrites deterministic action wording.

    The LLM receives structured action records (never raw events) and may not
    add actions. Results are stored separately in action_narrations so the
    deterministic action layer remains intact and can be rebuilt/narrated again.
    """
    if not config.ACTION_NARRATOR_ENABLED:
        return {"narrated": 0, "error": "Action narrator disabled"}
    model = model or config.ACTION_NARRATOR_MODEL
    items = get_actions(case_id, mode="all") if include_actions else []
    if include_actions and not items:
        return {"narrated": 0, "error": "No actions to narrate"}
    payload = []
    for a in items:
        payload.append({
            "action_id": a["action_id"],
            "time": (a.get("start_ts") or "")[:19],
            "action_type": a.get("action_type") or "",
            "title": a.get("title") or "",
            "summary": (a.get("summary") or "")[:300],
            "host": a.get("host") or "",
            "user": a.get("user") or "",
            "target": (a.get("target") or "")[:240],
            "severity": a.get("severity") or "info",
            "benign": bool(a.get("benign")),
        })
    batch_size = max(10, int(config.ACTION_NARRATOR_BATCH or 40))
    batches = [payload[i:i + batch_size] for i in range(0, len(payload), batch_size)]
    by_id = {int(x["action_id"]): x for x in payload}
    results = {}
    failed_batches = 0

    def process_batch(batch):
        nonlocal failed_batches
        prompt = (
            "You are editing the wording of a deterministic forensic action timeline. "
            "For every action in the JSON array, rewrite its title and optional summary as a concise, natural, "
            "human-readable sentence. You may clarify grammar and make it concise, but MUST NOT add facts, intent, "
            "timestamps, locations, or claims not present in that action's supplied fields. "
            "Do not merge, drop, or invent actions; return exactly one object per action_id. "
            "title must be <= 160 characters; summary must be <= 400 characters and may be an empty string. "
            "Reply ONLY with a JSON array of objects: "
            "[{\"action_id\": <int>, \"title\": \"...\", \"summary\": \"...\"}].\n"
            f"Case: {case_id}\nActions:\n{json.dumps(batch, ensure_ascii=False)}"
        )
        try:
            resp = llm.chat(
                case_id,
                [{"role": "system", "content": "You polish forensic action wording. Output strict JSON only."},
                 {"role": "user", "content": prompt}],
                model=model, max_tokens=config.ACTION_NARRATOR_MAX_TOKENS,
                timeout=config.ACTION_NARRATOR_TIMEOUT, retries=1,
            )
            parsed = _parse_narrator_json(llm.text_of(resp))
            if not parsed:
                raise ValueError("empty or invalid narrator JSON")
        except Exception:
            if len(batch) > 1:
                mid = len(batch) // 2
                process_batch(batch[:mid])
                process_batch(batch[mid:])
            else:
                failed_batches += 1
            return
        batch_ids = {int(x["action_id"]) for x in batch}
        for item in parsed:
            if not isinstance(item, dict):
                continue
            try:
                aid = int(item.get("action_id"))
            except Exception:
                continue
            if aid not in batch_ids or aid in results:
                continue
            title = str(item.get("title") or "").strip()[:160]
            summary = str(item.get("summary") or "").strip()[:400]
            if not title:
                continue
            results[aid] = {"title": title, "summary": summary}

    if include_actions and batches:
        workers = max(1, min(int(getattr(config, "ACTION_NARRATOR_WORKERS", 4) or 4), len(batches)))
        if workers <= 1 or len(batches) <= 1:
            for batch in batches:
                process_batch(batch)
        else:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(process_batch, batches))
        if not results:
            return {"narrated": 0, "error": "Narrator returned no valid actions"}
        timeline.ensure_db(case_id)
        con = duckdb.connect(str(timeline.db_path(case_id)))
        try:
            con.execute("CREATE TABLE IF NOT EXISTS action_narrations (action_id BIGINT, title VARCHAR, summary VARCHAR, model VARCHAR, created_at VARCHAR)")
            con.execute("DELETE FROM action_narrations")
            now = db.now()
            for aid, r in sorted(results.items()):
                if aid in by_id:
                    con.execute("INSERT INTO action_narrations VALUES (?,?,?,?,?)",
                                (aid, r["title"], r["summary"], model, now))
        finally:
            con.close()

    session_summaries = {}
    if not include_sessions:
        return {"narrated": len(results), "model": model, "failed_batches": failed_batches,
                "narrated_sessions": 0}

    # Short suspicious/benign bullet summaries for the Sessions page (left-hand column).
    sessions = get_action_sessions(case_id)
    spayload = []
    for sess in sessions:
        acts = sess.get("actions") or []
        spayload.append({
            "session_id": sess["session_id"],
            "title": sess.get("title") or "",
            "host": sess.get("host") or "",
            "user": sess.get("user") or "",
            "start": sess.get("start_ts") or "",
            "end": sess.get("end_ts") or "",
            "action_count": sess.get("action_count") or 0,
            "flagged_count": sess.get("flagged_count") or 0,
            "benign_count": sess.get("benign_count") or 0,
            "actions": [
                {"time": a.get("start_ts") or "", "type": a.get("action_type") or "",
                 "title": a.get("llm_title") or a.get("title") or "",
                 "severity": a.get("severity") or "info", "benign": bool(a.get("benign"))}
                for a in acts[:45]
            ],
        })
    if spayload:
        sbatches = [spayload[i:i + 15] for i in range(0, len(spayload), 15)]
        s_results = {}

        def process_session_batch(batch):
            prompt = (
                "You are writing very short bullet summaries for forensic activity sessions. "
                "For each session in the JSON array, return two arrays:\n"
                "- suspicious: 1-4 short bullets (<= 110 characters each) describing suspicious, flagged, "
                "high/critical severity, security-relevant, or notable actions.\n"
                "- benign: 1-3 short bullets (<= 110 characters each) describing routine benign actions.\n"
                "Use only the supplied actions; do not invent facts, intent, or details. "
                "Use the supplied benign/severity fields as guidance. Bullets should be concise plain text "
                "without leading dashes. If there is no suspicious or no benign activity, return an empty array [] "
                "for that field — do not write placeholder bullets like 'No suspicious activity'. "
                "Return exactly one object per session_id. "
                "Reply ONLY with a JSON array of objects: "
                "[{\"session_id\": <int>, \"suspicious\": [\"...\"], \"benign\": [\"...\"]}].\n"
                f"Case: {case_id}\nSessions:\n{json.dumps(batch, ensure_ascii=False)}"
            )
            try:
                resp = llm.chat(
                    case_id,
                    [{"role": "system", "content": "You write concise suspicious/benign forensic session bullets. Output strict JSON only."},
                     {"role": "user", "content": prompt}],
                    model=model, max_tokens=min(3000, config.ACTION_NARRATOR_MAX_TOKENS),
                    timeout=config.ACTION_NARRATOR_TIMEOUT, retries=1,
                )
                parsed = _parse_narrator_json(llm.text_of(resp))
                if not parsed:
                    raise ValueError("empty session bullet JSON")
            except Exception:
                if len(batch) > 1:
                    mid = len(batch) // 2
                    process_session_batch(batch[:mid])
                    process_session_batch(batch[mid:])
                return
            bids = {int(x["session_id"]) for x in batch}
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                try:
                    sid = int(item.get("session_id"))
                except Exception:
                    continue
                if sid not in bids or sid in s_results:
                    continue
                def clean_bullets(v):
                    if not isinstance(v, list):
                        return []
                    out = []
                    for x in v:
                        t = str(x or "").strip().lstrip("-•* ").strip()[:140]
                        tl = t.lower()
                        if not t or tl.startswith(("no ", "none", "n/a", "nothing", "not observed")):
                            continue
                        out.append(t)
                    return out[:6]
                susp = clean_bullets(item.get("suspicious"))
                ben = clean_bullets(item.get("benign"))
                if not susp and not ben:
                    continue
                s_results[sid] = {"suspicious": susp, "benign": ben}

        for b in sbatches:
            process_session_batch(b)
        if s_results:
            timeline.ensure_db(case_id)
            con = duckdb.connect(str(timeline.db_path(case_id)))
            try:
                con.execute("CREATE TABLE IF NOT EXISTS action_session_summaries (session_id BIGINT, summary VARCHAR, model VARCHAR, created_at VARCHAR)")
                con.execute("DELETE FROM action_session_summaries")
                now = db.now()
                for sid, obj in sorted(s_results.items()):
                    con.execute("INSERT INTO action_session_summaries VALUES (?,?,?,?)",
                                (sid, json.dumps(obj, ensure_ascii=False), model, now))
                session_summaries = s_results
            finally:
                con.close()
    return {"narrated": len(results), "model": model, "failed_batches": failed_batches,
            "narrated_sessions": len(session_summaries)}

def action_status(case_id):
    try:
        job = db.one(
            "SELECT * FROM jobs WHERE case_id=? AND type='action_build' ORDER BY id DESC LIMIT 1", (case_id,)
        )
    except Exception:
        job = None
    try:
        nj = db.one(
            "SELECT * FROM jobs WHERE case_id=? AND type='action_narrate' ORDER BY id DESC LIMIT 1", (case_id,)
        )
    except Exception:
        nj = None
    n_actions = n_sessions = n_narr = n_narr_sessions = 0
    try:
        if timeline.db_path(case_id).exists():
            timeline.ensure_db(case_id)
            con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
            try:
                n_actions = con.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
                n_sessions = con.execute("SELECT COUNT(*) FROM action_sessions").fetchone()[0]
                n_narr = con.execute("SELECT COUNT(*) FROM action_narrations").fetchone()[0]
                n_narr_sessions = con.execute("SELECT COUNT(*) FROM action_session_summaries").fetchone()[0]
            except Exception:
                pass
            finally:
                con.close()
    except Exception:
        pass
    def elapsed_of(j):
        if not j:
            return ""
        try:
            from .main import _elapsed_str, _duration_between  # local import to avoid cycle at import time
            if j["status"] in ("done", "error") and j.get("ended_at"):
                return _duration_between(j.get("started_at"), j.get("ended_at"))
            if j["status"] == "running":
                return _elapsed_str(j.get("started_at"))
        except Exception:
            pass
        return ""
    out = {"status": "none", "job_id": None, "actions": n_actions, "sessions": n_sessions,
           "elapsed": "", "error": "", "narrated": n_narr, "narrated_sessions": n_narr_sessions,
           "narrator_status": "none", "narrator_job_id": None, "narrator_elapsed": "", "narrator_error": ""}
    if job:
        out.update({"status": job["status"], "job_id": job["id"], "elapsed": elapsed_of(job),
                    "error": job.get("error") or ""})
    if nj:
        out.update({"narrator_status": nj["status"], "narrator_job_id": nj["id"],
                    "narrator_elapsed": elapsed_of(nj), "narrator_error": nj.get("error") or ""})
    return out
