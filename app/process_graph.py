"""Build a Mermaid flowchart describing the analysis process for a case:
per-evidence ingest groups (source -> extraction -> forensic tools) -> combined
timeline/context -> agent loop -> coverage scan/reviewer/revision -> outputs.
Nodes reflect actual runs (statuses/durations/timestamps), reviewer rounds, and
planned future steps.
"""
import json
import re
from collections import OrderedDict
from datetime import datetime, timezone

from . import agent_calls, config, db, timeline

KIND_LABELS = {
    "evtx": "EVTX logs",
    "evtx_legacy": "EVT logs",
    "registry": "Registry hives",
    "mft": "$MFT",
    "prefetch": "Prefetch",
    "lnk": "LNK files",
    "ese": "ESE/EDB",
    "ntds": "NTDS",
    "sqlite": "SQLite DBs",
    "table": "CSV/table logs",
    "spreadsheet": "Spreadsheets",
    "json": "JSON files",
    "text": "Text/log files",
    "script": "Scripts",
    "web_script": "PHP/web scripts",
    "webshell_candidate": "Uploads PHP (candidates)",
    "wordpress_config": "wp-config.php",
    "executable": "Executables",
    "archive": "Archives",
    "disk_image": "Disk image",
    "pdf": "PDF documents",
    "docx": "Word documents",
    "pptx": "PowerPoint presentations",
    "odt": "ODF documents",
    "odp": "ODF presentations",
    "email": "Email messages (.eml/.msg)",
    "sql_dump": "SQL dump",
}

WINDOWS_KINDS = {"evtx", "evtx_legacy", "registry", "mft", "prefetch", "lnk", "ese", "ntds"}
EVIDENCE_KINDS = WINDOWS_KINDS
TIMELINE_TOOLS = ("chainsaw", "hayabusa", "plaso", "thor-lite")
THOR_AUTO_KINDS = EVIDENCE_KINDS | {"executable", "web_script", "webshell_candidate", "script"}


def _esc(s, n=64):
    s = "" if s is None else str(s)
    s = (s.replace("&", "&amp;").replace('"', "'").replace("<", "&lt;").replace(">", "&gt;")
         .replace("|", "/").replace("\n", " ").strip())
    return s if len(s) <= n else s[: n - 1] + "…"


def _breakable_tokens(text):
    """Add zero-width break opportunities inside long path-like tokens only."""
    def _wrap(match):
        token = match.group(0)
        if len(token) >= 14 and any(ch in token for ch in "/._:-"):
            return re.sub(r"([/._:\-])", r"\1&#8203;", token)
        return token
    return re.sub(r"[^\s<>]+", _wrap, text)


def _diagram_label(label, line_max=64, max_lines=4):
    """Keep Mermaid node text compact and wrappable inside its box."""
    parts = str(label or "").split("<br/>")
    clipped = parts[:max_lines]
    if len(parts) > max_lines:
        clipped[-1] = clipped[-1][: max(0, line_max - 2)].rstrip() + " …"
    lines = []
    for line in clipped:
        if len(line) > line_max:
            line = line[: line_max - 1].rstrip() + "…"
        lines.append(_breakable_tokens(line))
    return "<br/>".join(lines)


def _nid(prefix, *parts):
    raw = "_".join([prefix] + [str(p) for p in parts])
    return "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in raw)


def _ts_short(ts):
    s = str(ts or "").replace("T", " ")
    return s[5:16] if len(s) >= 16 else s[:16]


def _dur(d):
    try:
        d = float(d or 0)
    except Exception:
        d = 0
    if d >= 60:
        return f"{int(d // 60)}m{int(d % 60):02d}s"
    return f"{d:.1f}s"


def _duration_between(start, end):
    try:
        s = datetime.fromisoformat(str(start or "").replace("Z", "+00:00"))
        e = datetime.fromisoformat(str(end or "").replace("Z", "+00:00"))
        if s.tzinfo is None:
            s = s.replace(tzinfo=timezone.utc)
        if e.tzinfo is None:
            e = e.replace(tzinfo=timezone.utc)
        return max(0.0, (e - s).total_seconds())
    except Exception:
        return 0.0


def _run_brief(run):
    if not run:
        return "planned"
    st = run["status"]
    if st == "done":
        return f"done · {_dur(run.get('duration_s'))} · run #{run['id']}"
    if st == "running":
        return f"running · started {_ts_short(run.get('started_at'))} UTC · run #{run['id']}"
    if st == "error":
        return f"failed · run #{run['id']}"
    return f"{st} · run #{run['id']}"


def _status_class(run):
    if not run:
        return "planned"
    return {"done": "done", "running": "running", "error": "error"}.get(run["status"], "planned")


def build_process_graph(case_id):
    case = db.get_case(case_id)
    if not case:
        return "flowchart TD\n    EMPTY[Case not found]"
    dzs = db.list_dropzones(case_id)
    runs = db.query("SELECT * FROM runs WHERE case_id=? ORDER BY id", (case_id,))
    jobs = db.query("SELECT * FROM jobs WHERE case_id=? ORDER BY id", (case_id,))
    artifacts = db.query("SELECT * FROM artifacts WHERE case_id=? ORDER BY id", (case_id,))
    findings = db.query(
        "SELECT * FROM findings WHERE case_id=? AND COALESCE(status,'active')='active' ORDER BY id",
        (case_id,),
    )
    agent_call_list, agent_steps = agent_calls.collect_agent_calls(case_id)
    agent_call_groups = agent_calls.summarize_calls(agent_call_list)
    review_records = []
    for m in db.query(
        "SELECT extra_json FROM agent_messages WHERE case_id=? AND role='user' ORDER BY id",
        (case_id,),
    ):
        try:
            extra = json.loads(m.get("extra_json") or "{}")
        except Exception:
            extra = {}
        if isinstance(extra, dict) and extra.get("reviewer"):
            review_records.append(extra)
    runs_by_id = {r["id"]: r for r in runs}
    run_tools = {r["id"]: r["tool"] for r in runs}
    runs_per_dz = {}
    for r in runs:
        runs_per_dz.setdefault(r["dropzone_id"], []).append(r)

    # Timeline/session counters (best-effort read-only)
    event_count = 0
    flagged_count = 0
    event_sources = []
    session_count = 0
    try:
        if timeline.db_path(case_id).exists():
            timeline.ensure_db(case_id)
            import duckdb
            con = duckdb.connect(str(timeline.db_path(case_id)), read_only=True)
            event_count = con.execute("SELECT COUNT(*) FROM events").fetchall()[0][0]
            if event_count:
                event_sources = [r[0] for r in con.execute(
                    "SELECT tool, COUNT(*) c FROM events GROUP BY tool ORDER BY c DESC").fetchall()]
            try:
                session_count = con.execute("SELECT COUNT(*) FROM sessions").fetchall()[0][0]
            except Exception:
                session_count = 0
            con.close()
            if event_count:
                flagged_count = len(timeline.flagged_map(case_id))
    except Exception:
        pass

    analysis_jobs = [j for j in jobs if j["type"] == "analysis"]
    latest_analysis = analysis_jobs[-1] if analysis_jobs else None
    try:
        attempt_rows = db.query("SELECT * FROM analysis_attempts WHERE case_id=?", (case_id,))
    except Exception:
        attempt_rows = []
    attempts_by_job = {int(r["job_id"]): r for r in attempt_rows if r.get("job_id") is not None}
    if case["status"] == "analyzed" and (not latest_analysis or latest_analysis["status"] == "done"):
        analysis_state = "done"
    elif latest_analysis and latest_analysis["status"] == "running":
        analysis_state = "running"
    elif latest_analysis and latest_analysis["status"] == "queued":
        analysis_state = "planned"
    elif case["status"] == "analyzing":
        analysis_state = "running"
    else:
        analysis_state = "planned"
    any_busy = any(j["status"] in ("queued", "running") for j in jobs) or case["status"] in ("ingesting", "analyzing")

    lines = []
    node_defs = []          # (subgraph, group, id, label, cls)
    edges = []              # (a, b, dotted)
    subgraphs = OrderedDict()
    ingest_groups = OrderedDict()
    current_group = [None]

    def add_node(sg, nid, label, cls="done"):
        group = current_group[0] if sg == "INGEST" else None
        node_defs.append((sg, group, nid, _diagram_label(label), cls))

    def ingest_group(group_id, title):
        ingest_groups[group_id] = title

    def add_edge(a, b, dotted=False):
        for i, (ea, eb, ed) in enumerate(edges):
            if ea == a and eb == b:
                if ed and not dotted:
                    edges[i] = (ea, eb, False)
                return
        edges.append((a, b, dotted))

    def sg(name, title):
        subgraphs[name] = title

    def latest_tool_run(dz_runs, tool):
        for r in reversed(dz_runs):
            if r["origin"] == "ingest" and r["tool"] == tool:
                return r
        return None

    # ---------------- Phase 1: Ingest by evidence ----------------
    sg("INGEST", "1. Ingest by evidence")
    unit_specs = []

    def _tree_run(dz_runs, eid):
        for r in reversed(dz_runs):
            if r["tool"] == "dissect-fs" and r.get("evidence_id") == eid:
                try:
                    p = json.loads(r.get("params_json") or "{}")
                except Exception:
                    p = {}
                if p.get("operation") == "tree":
                    return r
        return None

    def _evtx_extract_run(dz_runs, eid):
        for r in reversed(dz_runs):
            if r["tool"] == "dissect-fs" and r.get("evidence_id") == eid:
                try:
                    p = json.loads(r.get("params_json") or "{}")
                except Exception:
                    p = {}
                if p.get("operation") == "extract" and "winevt" in str(p.get("path", "")).lower():
                    return r
        return None

    def _read_tree_summary(unit_arts, dz_dir):
        for a in unit_arts:
            if a.get("name") == "tree.json":
                try:
                    return json.loads((dz_dir / a["path"]).read_text(encoding="utf-8"))
                except Exception:
                    return None
        return None

    def _unit_run(dz_runs, eid, tool):
        for r in reversed(dz_runs):
            if r.get("origin") == "ingest" and r.get("tool") == tool and r.get("evidence_id") == eid:
                return r
        return None

    def _unit_tool_run(dz_runs, eid, tools):
        for r in reversed(dz_runs):
            if r.get("origin") == "ingest" and r.get("tool") in tools and r.get("evidence_id") == eid:
                return r
        return None

    for dz in dzs:
        dzid = dz["id"]
        dz_dir = db.dropzone_dir(case_id, dz["name"])
        dz_arts = [a for a in artifacts if a["dropzone_id"] == dzid]
        uploads = [a for a in dz_arts if a["source"] == "upload"]
        roots = [a for a in uploads if (a.get("evidence_id") or a["id"]) == a["id"]]
        dz_runs = runs_per_dz.get(dzid, [])
        if not roots:
            current_group[0] = None
            nid = _nid("NOEV", dzid)
            add_node("INGEST", nid, f"Dropzone {_esc(dz['name'])}<br/>no uploaded evidence", "planned")
            continue
        for root in roots:
            eid = root.get("evidence_id") or root["id"]
            unit_arts = [a for a in dz_arts if a.get("evidence_id") == eid]
            size_s = f"{root['size'] / (1024*1024):.1f} MB" if (root.get("size") or 0) >= 1024 * 1024 else f"{root.get('size') or 0} B"
            unit_id = _nid("EVU", dzid, eid)
            group_id = _nid("EVG", dzid, eid)
            group_title = f"Evidence #{eid} · {_esc(root['name'], 55)}"
            if len(dzs) > 1:
                group_title += f" · {_esc(dz['name'], 25)}"
            ingest_group(group_id, group_title)
            current_group[0] = group_id
            add_node(
                "INGEST", unit_id,
                f"Evidence unit #{eid}<br/>{_esc(root['name'], 70)}<br/>{_esc(KIND_LABELS.get(root['kind'], root['kind']))} · {size_s}",
                "evidence",
            )
            anchor = unit_id
            image_nodes = []
            if root.get("kind") == "archive":
                ex_id = _nid("EX", dzid, eid)
                ex_run = _unit_tool_run(dz_runs, eid, ("wpress", "7z"))
                ex_tool = ex_run.get("tool") if ex_run else ("wpress" if str(root.get("name") or "").lower().endswith(".wpress") else "7z")
                if ex_run:
                    ex_label = f"Archive extraction ({ex_tool})<br/>{_esc(_run_brief(ex_run))}"
                    ex_cls = _status_class(ex_run)
                else:
                    ex_label = f"Archive extraction ({ex_tool})<br/>planned"
                    ex_cls = "planned"
                add_node("INGEST", ex_id, ex_label, ex_cls)
                add_edge(unit_id, ex_id, dotted=(ex_cls == "planned"))
                anchor = ex_id
                images = [a for a in unit_arts if a.get("kind") == "disk_image" and a["id"] != root["id"]]
                for img in images:
                    img_id = _nid("IMG", dzid, img["id"])
                    add_node(
                        "INGEST", img_id,
                        f"Extracted image<br/>{_esc(img['name'], 70)}<br/>{_esc(KIND_LABELS.get(img['kind'], img['kind']))} · artifact #{img['id']}",
                        "evidence",
                    )
                    add_edge(ex_id, img_id)
                    image_nodes.append((img, img_id))
            elif root.get("kind") == "disk_image":
                image_nodes.append((root, unit_id))
            unit_specs.append({
                "dz": dz, "dzid": dzid, "dz_dir": dz_dir, "eid": eid,
                "root": root, "unit_arts": unit_arts, "unit_id": unit_id,
                "anchor": anchor, "image_nodes": image_nodes, "dz_runs": dz_runs,
                "group": group_id,
            })

    # ---------------- Phase 2: Forensic tools per evidence unit ----------------
    dissect_nodes = []
    tool_nodes_created = 0

    def _attach_timeline(nid, anchor_id, run, label, extra_line=""):
        nonlocal tool_nodes_created
        cls = _status_class(run)
        add_node("INGEST", nid, f"{label}<br/>{extra_line}{_esc(_run_brief(run))}", cls)
        add_edge(anchor_id, nid, dotted=(cls == "planned"))
        add_edge(nid, "TIMELINE", dotted=(cls == "planned"))
        tool_nodes_created += 1

    for spec in unit_specs:
        current_group[0] = spec["group"]
        dz = spec["dz"]
        dzid = spec["dzid"]
        dz_dir = spec["dz_dir"]
        eid = spec["eid"]
        root = spec["root"]
        unit_arts = spec["unit_arts"]
        dz_runs = spec["dz_runs"]
        tree_data = _read_tree_summary(unit_arts, dz_dir)

        content_arts = []
        for a in unit_arts:
            src = a.get("source") or ""
            if src == "upload":
                content_arts.append(a)
            elif src.startswith("run:"):
                try:
                    rid = int(src.split(":", 1)[1])
                except Exception:
                    rid = -1
                if run_tools.get(rid) in ("7z", "wpress"):
                    content_arts.append(a)
        kinds = {a["kind"] for a in content_arts if a["kind"] not in ("archive", "unknown")}
        all_evtx = any(a.get("kind") in ("evtx", "evtx_legacy") for a in unit_arts)

        # Directory/archive evidence flow (no derived or root disk image).
        if not spec["image_nodes"]:
            anchor = spec["anchor"]
            tree_run = _tree_run(dz_runs, eid)
            if tree_run or config.DISSECT_INGEST:
                tree_id = _nid("TREE", dzid, eid)
                cls = _status_class(tree_run)
                add_node("INGEST", tree_id, f"Dissect tree summary<br/>compact LLM-readable evidence map<br/>{_esc(_run_brief(tree_run))}", cls)
                add_edge(anchor, tree_id, dotted=(cls == "planned"))
                dissect_nodes.append(tree_id)
                tool_nodes_created += 1

            if kinds & {"evtx", "evtx_legacy"} or all_evtx:
                for tool, label in (("chainsaw", "chainsaw · EVTX Sigma hunt"), ("hayabusa", "hayabusa · EVTX DFIR timeline")):
                    run = _unit_run(dz_runs, eid, tool)
                    nid = _nid("T", dzid, eid, tool)
                    _attach_timeline(nid, anchor, run, label, "scoped to this evidence unit · ")

            if (kinds & WINDOWS_KINDS and config.DISSECT_INGEST and config.DISSECT_BUNDLE_INGEST) or _unit_run(dz_runs, eid, "dissect-bundle"):
                run = _unit_run(dz_runs, eid, "dissect-bundle")
                nid = _nid("T", dzid, eid, "dissect_bundle")
                cls = _status_class(run)
                add_node("INGEST", nid, f"Dissect bundle (scoped)<br/>host · users · apps · services · persistence<br/>{_esc(_run_brief(run))}", cls)
                add_edge(anchor, nid, dotted=(cls == "planned"))
                dissect_nodes.append(nid)
                tool_nodes_created += 1

            if (kinds & EVIDENCE_KINDS and config.PLASO_INGEST) or _unit_run(dz_runs, eid, "plaso"):
                run = _unit_run(dz_runs, eid, "plaso")
                nid = _nid("T", dzid, eid, "plaso")
                _attach_timeline(nid, anchor, run, "Plaso supertimeline (scoped)<br/>log2timeline + psort", "")

            thor_expected = ((kinds & THOR_AUTO_KINDS) or root.get("kind") == "archive") and config.THOR_INGEST
            if thor_expected or _unit_run(dz_runs, eid, "thor-lite"):
                run = _unit_run(dz_runs, eid, "thor-lite")
                if root.get("kind") != "disk_image":
                    nid = _nid("T", dzid, eid, "thor_lite")
                    _attach_timeline(nid, anchor, run, f"{_esc(config.THOR_LABEL)} over detected scan roots<br/>YARA / Sigma / IOC detections", "")

            if kinds & {"table", "spreadsheet", "json", "text"}:
                nid = _nid("CN", dzid, eid)
                if event_count > 0:
                    cls, stat = "done", "completed"
                elif any_busy:
                    cls, stat = "running", "running / pending finalize"
                else:
                    cls, stat = "planned", "pending"
                add_node("INGEST", nid, f"Built-in timeline extractors (scoped)<br/>CSV / JSON / logs / file mtimes<br/>{stat}", cls)
                add_edge(anchor, nid, dotted=(cls == "planned"))
                add_edge(nid, "TIMELINE", dotted=(cls == "planned"))
                tool_nodes_created += 1

        # Disk/filesystem image flow.
        for img, img_node in spec["image_nodes"]:
            tree_run = _tree_run(dz_runs, eid)
            tree_id = _nid("TREE", dzid, eid, img["id"])
            if tree_run or config.DISSECT_INGEST:
                cls = _status_class(tree_run)
                add_node("INGEST", tree_id, f"Dissect image tree summary<br/>compact LLM-readable filesystem map<br/>{_esc(_run_brief(tree_run))}", cls)
                add_edge(img_node, tree_id, dotted=(cls == "planned"))
                dissect_nodes.append(tree_id)
                tool_nodes_created += 1

            os_guess = (tree_data or {}).get("os_guess")
            dissect_expected = config.DISSECT_INGEST and (os_guess in ("windows", "linux") or not tree_data)
            if dissect_expected or _unit_tool_run(dz_runs, eid, ("dissect-bundle", "dissect")):
                run = _unit_tool_run(dz_runs, eid, ("dissect-bundle", "dissect"))
                nid = _nid("T", dzid, eid, img["id"], "dissect")
                cls = _status_class(run)
                add_node("INGEST", nid, f"Dissect direct artifact queries<br/>image parsed without persistent extraction<br/>{_esc(_run_brief(run))}", cls)
                add_edge(img_node, nid, dotted=(cls == "planned"))
                dissect_nodes.append(nid)
                tool_nodes_created += 1

            has_evtx = bool((tree_data or {}).get("has_windows_evtx")) or all_evtx
            evtx_run = _evtx_extract_run(dz_runs, eid)
            evtx_anchor = img_node
            if has_evtx or evtx_run:
                evtx_id = _nid("EVTX", dzid, eid, img["id"])
                cls = _status_class(evtx_run)
                add_node("INGEST", evtx_id, f"Dissect extract Windows EVTX<br/>c:/Windows/System32/winevt/Logs/*<br/>{_esc(_run_brief(evtx_run))}", cls)
                add_edge(img_node, evtx_id, dotted=(cls == "planned"))
                evtx_anchor = evtx_id
                tool_nodes_created += 1
                for tool, label in (("chainsaw", "chainsaw · EVTX Sigma hunt"), ("hayabusa", "hayabusa · EVTX DFIR timeline")):
                    run = _unit_run(dz_runs, eid, tool)
                    nid = _nid("T", dzid, eid, img["id"], tool)
                    _attach_timeline(nid, evtx_anchor, run, label, "extracted-evidence scope · ")

            if config.PLASO_INGEST or _unit_run(dz_runs, eid, "plaso"):
                run = _unit_run(dz_runs, eid, "plaso")
                nid = _nid("T", dzid, eid, img["id"], "plaso")
                _attach_timeline(nid, img_node, run, "Plaso supertimeline (direct on image)<br/>partitions/filesystems", "")

            if config.THOR_INGEST or _unit_run(dz_runs, eid, "thor-lite"):
                run = _unit_run(dz_runs, eid, "thor-lite")
                nid = _nid("T", dzid, eid, img["id"], "thor_lite")
                _attach_timeline(
                    nid, img_node, run,
                    f"{_esc(config.THOR_LABEL)} over extracted filesystem<br/>Dissect image extraction → whole-tree scan",
                    "",
                )
            else:
                nid = _nid("OPT", dzid, eid, img["id"], "thor")
                add_node(
                    "INGEST", nid,
                    f"Optional: {_esc(config.THOR_LABEL)} via LLM/agent only<br/>Dissect filesystem extraction → scan tree",
                    "planned",
                )
                add_edge(img_node, nid, dotted=True)

    if tool_nodes_created == 0:
        current_group[0] = None
        add_node("INGEST", "TOOLS_PENDING", "Per-evidence tools selected after extraction<br/>Chainsaw · Hayabusa · Dissect · Plaso · THOR", "planned")
        first_anchor = unit_specs[0]["anchor"] if unit_specs else "TIMELINE"
        add_edge(first_anchor, "TOOLS_PENDING", dotted=True)
        add_edge("TOOLS_PENDING", "TIMELINE", dotted=True)

    # ---------------- Phase 2: Correlation / combined evidence ----------------
    current_group[0] = None
    sg("P3", "2. Combined timeline and analysis context")
    tl_cls = "done" if event_count > 0 else ("running" if any_busy and not analysis_state == "planned" else "planned")
    src_txt = f" · sources: {', '.join(event_sources[:6])}" if event_sources else ""
    add_node("P3", "TIMELINE", f"Combined timeline (DuckDB)<br/>{event_count} events {_esc(src_txt)}<br/>{flagged_count} AI-flagged events", tl_cls)
    # Combine timeline + Dissect + evidence context
    ctx_cls = "done" if event_count > 0 else ("running" if any_busy else "planned")
    add_node("P3", "CONTEXT", "Combined analysis context<br/>timeline + extracted evidence + Dissect outputs", "join")
    add_edge("TIMELINE", "CONTEXT", dotted=(event_count == 0))
    for nid in dissect_nodes:
        add_edge(nid, "CONTEXT", dotted=False)
    # ---------------- Phase 3: Agent investigation ----------------
    historical_jobs = analysis_jobs[:-1] if len(analysis_jobs) > 1 else []
    historical_nodes = []
    for idx, old_job in enumerate(historical_jobs, start=1):
        old_id = old_job.get("id")
        hist_key = _nid("P4_RUN", old_id)
        status = str(old_job.get("status") or "unknown")
        status_txt = {
            "done": "done · superseded",
            "error": "failed · superseded",
            "running": "running · superseded",
            "queued": "queued · superseded",
        }.get(status, f"{status} · superseded")
        dur = _duration_between(old_job.get("started_at"), old_job.get("ended_at"))
        dur_txt = f" · {_dur(dur)}" if dur else ""
        sg(hist_key, f"3.{idx} Analysis run #{old_id} — {status_txt}{dur_txt}")
        attempt = attempts_by_job.get(int(old_id)) if old_id is not None else None
        groups = []
        steps = None
        findings_count = None
        if attempt:
            try:
                groups = json.loads(attempt.get("calls_json") or "[]")
            except Exception:
                groups = []
            try:
                steps = int(attempt.get("steps") or 0) or None
            except Exception:
                steps = None
            try:
                findings_count = len(json.loads(attempt.get("findings_json") or "[]"))
            except Exception:
                findings_count = None
        if not groups:
            old_runs = [r for r in runs if r.get("job_id") == old_id]
            grouped = OrderedDict()
            for r in old_runs:
                g = grouped.setdefault(r.get("tool") or "tool", {"tool": r.get("tool") or "tool", "count": 0, "done": 0, "error": 0, "pending": 0})
                g["count"] += 1
                st = r.get("status")
                if st == "done":
                    g["done"] += 1
                elif st == "error":
                    g["error"] += 1
                elif st == "running":
                    g["pending"] += 1
            groups = list(grouped.values())
        call_bits = []
        if steps:
            call_bits.append(f"{steps} steps")
        if groups:
            call_bits.append(f"{sum(int(g.get('count') or 0) for g in groups)} tool call(s)")
        if findings_count is not None:
            call_bits.append(f"{findings_count} finding(s)")
        call_txt = " · ".join(call_bits) or "full agent log not archived"
        loop_id = _nid("RUN", old_id, "LOOP")
        add_node(
            hist_key, loop_id,
            f"LLM analyst loop<br/>{_esc(status_txt)} · {_esc(_ts_short(old_job.get('started_at')))} UTC<br/>{_esc(call_txt)}",
            "superseded",
        )
        tool_parts = []
        for g in groups[:6]:
            tool = g.get("tool") or g.get("name") or "?"
            count = g.get("count")
            if count is not None:
                tool_parts.append(f"{tool} ×{count}")
        tools_id = None
        if tool_parts:
            tools_id = _nid("RUN", old_id, "TOOLS")
            add_node(hist_key, tools_id, "Tool calls<br/>" + _esc(" · ".join(tool_parts)), "superseded")
            add_edge(loop_id, tools_id)
        add_edge("CONTEXT", loop_id, dotted=True)
        historical_nodes.append((loop_id, tools_id))

    for idx, (loop_id, _tools_id) in enumerate(historical_nodes):
        next_target = historical_nodes[idx + 1][0] if idx + 1 < len(historical_nodes) else "AGENT_LOOP"
        add_edge(loop_id, next_target, dotted=True)

    current_title = "3. Agent investigation and sessions (chronological)"
    if len(analysis_jobs) > 1 and latest_analysis:
        current_title = f"3. Agent investigation and sessions — current run #{latest_analysis.get('id')}"
    sg("P4", current_title)
    agent_tool_nodes = []

    def _add_agent_call_node(tool, total, done, errs, pending, first_at, min_step, max_step):
        if running := (pending and not done and not errs):
            cls = "running"
            stat = f"{pending} pending" + (f" · {done} done" if done else "")
        elif errs and not done:
            cls = "error"
            stat = f"{errs} failed"
        elif done:
            cls = "done"
            stat = f"{done} done" + (f" · {errs} failed" if errs else "") + (f" · {pending} pending" if pending else "")
        else:
            cls = "planned"
            stat = "planned"
        if min_step is not None and max_step is not None:
            step_txt = f"steps {min_step}–{max_step}" if min_step != max_step else f"step {min_step}"
        else:
            step_txt = "steps —"
        nid = _nid("AG", tool)
        add_node("P4", nid, f"{_esc(tool)} ×{total}<br/>{stat} · {step_txt}<br/>first {_ts_short(first_at)} UTC", cls)
        add_edge("CONTEXT", nid, dotted=(cls == "planned"))
        agent_tool_nodes.append(nid)

    if agent_call_groups:
        for g in agent_call_groups:
            _add_agent_call_node(
                g["tool"], g["count"], g["done"], g["error"], g["pending"],
                g["first_at"], g["min_step"], g["max_step"],
            )
    else:
        # Fallback for older cases without agent_messages: use agent/manual runs.
        agent_runs = [r for r in runs if r["origin"] in ("agent", "manual")]
        grouped = OrderedDict()
        for r in sorted(agent_runs, key=lambda x: (str(x.get("started_at") or ""), x["id"])):
            grouped.setdefault(r["tool"], []).append(r)
        for tool, rlist in grouped.items():
            first = rlist[0]
            done = sum(1 for r in rlist if r["status"] == "done")
            errs = sum(1 for r in rlist if r["status"] == "error")
            pending = sum(1 for r in rlist if r["status"] == "running")
            _add_agent_call_node(
                tool, len(rlist), done, errs, pending,
                first.get("started_at"), None, None,
            )

    loop_cls = {"done": "done", "running": "running", "planned": "planned"}[analysis_state]
    if agent_call_list:
        call_txt = f"{agent_steps} steps · {len(agent_call_list)} tool calls"
        loop_state_txt = {
            "done": f"completed · {call_txt} · findings + summary",
            "running": f"running · {call_txt}",
            "planned": f"planned · {call_txt}",
        }[analysis_state]
    else:
        loop_state_txt = {"done": "completed · findings + summary", "running": "running · LLM / between tool calls",
                          "planned": "planned · agent chooses tools next"}[analysis_state]
    add_node("P4", "AGENT_LOOP", f"LLM analyst loop<br/>{loop_state_txt}", loop_cls)
    add_edge("CONTEXT", "AGENT_LOOP", dotted=(loop_cls == "planned"))
    for nid in agent_tool_nodes:
        add_edge(nid, "AGENT_LOOP")
    sess_cls = "done" if analysis_state == "done" and session_count > 0 else ("running" if analysis_state == "running" else "planned")
    add_node("P4", "SESSIONS_BUILD", f"Post-analysis sessions<br/>grouping + LLM labels + actions<br/>{session_count} sessions", sess_cls)
    add_edge("TIMELINE", "SESSIONS_BUILD", dotted=(sess_cls == "planned"))
    add_edge("AGENT_LOOP", "SESSIONS_BUILD", dotted=(sess_cls == "planned"))

    # ---------------- Phase 4: Reviewer and revision ----------------
    sg("P_REVIEW", "4. Analysis review and revision")
    review_cls = "done" if review_records else ("running" if analysis_state == "running" else "planned")
    add_node(
        "P_REVIEW", "COVERAGE",
        "Deterministic coverage scan<br/>timeline events vs finding citations",
        review_cls,
    )
    add_edge("AGENT_LOOP", "COVERAGE", dotted=(review_cls == "planned"))
    last_review_node = "COVERAGE"
    if review_records:
        for idx, extra in enumerate(review_records, 1):
            round_no = int(extra.get("round") or idx)
            gaps = extra.get("gaps") or []
            crit = sum(1 for g in gaps if g.get("severity") == "critical")
            imp = sum(1 for g in gaps if g.get("severity") == "important")
            minor = sum(1 for g in gaps if g.get("severity") == "minor")
            verdict = extra.get("verdict") or ("revise" if crit + imp else "ok")
            nid = _nid("REVIEW", round_no)
            label = f"Reviewer pass {round_no}<br/>verdict: {_esc(verdict)}"
            if gaps:
                label += f" · {len(gaps)} gap(s)"
            if crit or imp:
                label += f"<br/>{crit} critical · {imp} important · {minor} minor"
            if extra.get("unresolved"):
                label += "<br/>unresolved gaps reported"
            add_node("P_REVIEW", nid, label, "error" if extra.get("unresolved") else "done")
            add_edge(last_review_node, nid)
            last_review_node = nid
            budget = int(extra.get("revision_budget") or 0)
            if budget:
                rid = _nid("REVISION", round_no)
                add_node("P_REVIEW", rid, f"Analyst revision<br/>up to {budget} total steps", "done")
                add_edge(nid, rid)
                last_review_node = rid
    else:
        nid = _nid("REVIEW", 1)
        add_node(
            "P_REVIEW", nid,
            "Reviewer pass 1<br/>" + ("pending" if review_cls == "running" else "not recorded"),
            review_cls,
        )
        add_edge(last_review_node, nid)
        last_review_node = nid

    # ---------------- Phase 5: Outputs ----------------
    sg("P5", "5. Outputs")
    out_tl_cls = "done" if event_count > 0 else "planned"
    add_node("P5", "OUT_TIMELINE", f"Timeline view<br/>{event_count} events · {flagged_count} flagged", out_tl_cls)
    add_edge("TIMELINE", "OUT_TIMELINE", dotted=(out_tl_cls == "planned"))
    out_sess_cls = "done" if analysis_state == "done" and session_count > 0 else "planned"
    add_node("P5", "OUT_SESSIONS", f"Sessions cards<br/>{session_count} sessions", out_sess_cls)
    add_edge("SESSIONS_BUILD", "OUT_SESSIONS", dotted=(out_sess_cls == "planned"))
    out_find_cls = "done" if findings else "planned"
    sev = {}
    for f in findings:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    sev_txt = " · ".join(f"{k} {v}" for k, v in sorted(sev.items())) if sev else "pending"
    add_node("P5", "OUT_FINDINGS", f"Findings<br/>{len(findings)} recorded ({_esc(sev_txt)})", out_find_cls)
    add_edge("AGENT_LOOP", "OUT_FINDINGS", dotted=(out_find_cls == "planned"))
    out_sum_cls = "done" if case.get("summary") else ("planned")
    add_node("P5", "OUT_SUMMARY", f"AI summary<br/>{'ready' if case.get('summary') else 'pending'}", out_sum_cls)
    add_edge(last_review_node, "OUT_SUMMARY", dotted=(out_sum_cls == "planned"))
    add_edge("OUT_FINDINGS", "OUT_SUMMARY", dotted=(out_sum_cls == "planned"))

    # ---------------- emit mermaid ----------------
    out = ["flowchart TD"]
    by_class = {}

    def emit_node(nid, label, cls, indent):
        out.append(f'{indent}{nid}["{label}"]')
        by_class.setdefault(cls, []).append(nid)

    for sg_key, title in subgraphs.items():
        out.append(f'    subgraph {sg_key}["{title}"]')
        if sg_key == "INGEST":
            for group_id, group_title in ingest_groups.items():
                out.append(f'        subgraph {group_id}["{group_title}"]')
                for nsg, group, nid, label, cls in node_defs:
                    if nsg == sg_key and group == group_id:
                        emit_node(nid, label, cls, "            ")
                out.append("        end")
            for nsg, group, nid, label, cls in node_defs:
                if nsg == sg_key and group is None:
                    emit_node(nid, label, cls, "        ")
        else:
            for nsg, group, nid, label, cls in node_defs:
                if nsg == sg_key:
                    emit_node(nid, label, cls, "        ")
        out.append("    end")
    for a, b, dotted in edges:
        out.append(f"    {a} {'-.->' if dotted else '-->'} {b}")
    out.extend([
        "    classDef evidence fill:#FFFFFF,stroke:#6B778C,color:#172b4d;",
        "    classDef done fill:#E3FCEF,stroke:#006644,color:#172b4d;",
        "    classDef running fill:#DEEBFF,stroke:#0747A6,color:#172b4d;",
        "    classDef planned fill:#F4F5F7,stroke:#8993A4,stroke-dasharray:4 3,color:#42526E;",
        "    classDef error fill:#FFEBE6,stroke:#BF2600,color:#172b4d;",
        "    classDef superseded fill:#F4F5F7,stroke:#8993A4,stroke-dasharray:4 3,color:#42526E;",
        "    classDef join fill:#EAE6FF,stroke:#403294,color:#172b4d;",
    ])
    for cls, ids in by_class.items():
        if ids:
            out.append(f"    class {','.join(dict.fromkeys(ids))} {cls}")
    return "\n".join(out)
