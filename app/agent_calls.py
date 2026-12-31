"""Normalize LLM analyst tool calls from agent_messages for display in Runs/process views.

Every assistant turn can request multiple tool calls. Container tools (run_tool) also
create rows in the runs table, while in-process tools (sql_query, read_artifact,
list_evidence, read_run_log, add_finding) only exist in agent_messages. This module
combines both into one chronological call list keyed by assistant step.
"""
import json
import re
from collections import OrderedDict

from . import db


def _loads(value, default):
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value or "")
    except Exception:
        return default


def _one_line(value, limit=140):
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _status_and_summary(name, result, raw):
    if isinstance(result, dict):
        if result.get("error"):
            return "error", _one_line(result.get("error"), 180)
        if name == "run_tool" or "run_id" in result:
            status = str(result.get("status") or "done").lower()
            outs = result.get("outputs") or []
            bits = [f"run #{result.get('run_id')} {result.get('tool') or ''} {status}".strip()]
            if outs:
                bits.append(f"{len(outs)} output(s)")
            if result.get("exit_code") not in (None, 0):
                bits.append(f"exit {result['exit_code']}")
            st = "error" if status in ("error", "timeout") else "done"
            return st, _one_line(" · ".join(bits), 180)
        if "row_count" in result:
            rc = result.get("row_count")
            cols = result.get("columns") or []
            return "done", f"{rc} row(s)" + (f", columns: {', '.join(map(str, cols[:6]))}" if cols else "")
        if "finding_id" in result:
            if result.get("status") == "retracted":
                return "done", f"finding #{result.get('finding_id')} retracted"
            if result.get("updated") is False or name == "update_finding":
                return "done", f"finding #{result.get('finding_id')} updated"
            return "done", f"finding #{result.get('finding_id')} recorded"
        if "artifact_id" in result and "content" in result:
            return "done", f"artifact #{result.get('artifact_id')} · {len(str(result.get('content') or ''))} chars"
        if "total_artifacts" in result:
            return "done", f"{result.get('total_artifacts')} artifacts, {len(result.get('runs') or [])} runs"
        return "done", _one_line(json.dumps(result, default=str, ensure_ascii=False), 180)
    if isinstance(result, list):
        return "done", f"{len(result)} item(s)"
    text = str(result or raw or "").strip()
    if text.startswith("{"):
        m = re.search(r'"row_count"\s*:\s*(\d+)', text)
        if m:
            return "done", f"{m.group(1)} row(s)"
        if len(text) >= 19000 or '"columns"' in text[:200]:
            return "done", "large JSON result (truncated in log; see Agent log)"
    return "done", _one_line(text, 180)


def _action(name, args, resolved_tool=""):
    args = args if isinstance(args, dict) else {}
    if name == "sql_query":
        return _one_line(args.get("sql", ""), 160)
    if name == "run_tool":
        tool = args.get("tool") or resolved_tool or "?"
        params = args.get("params")
        if params:
            return _one_line(f"{tool} {json.dumps(params, ensure_ascii=False, default=str)}", 150)
        return str(tool)
    if name == "read_artifact":
        bits = [f"artifact #{args.get('artifact_id')}"]
        if args.get("grep"):
            bits.append(f"grep /{args.get('grep')}/")
        if args.get("tail"):
            bits.append("tail")
        return " ".join(bits)
    if name == "read_run_log":
        return f"run #{args.get('run_id')} log tail"
    if name == "list_evidence":
        bits = []
        if args.get("kind"):
            bits.append(f"kind={args.get('kind')}")
        if args.get("limit"):
            bits.append(f"limit={args.get('limit')}")
        return "evidence list" + (" " + " ".join(bits) if bits else "")
    if name == "add_finding":
        return f"[{args.get('severity', 'info')}] {_one_line(args.get('title', ''), 120)}"
    if name == "update_finding":
        return f"update finding #{args.get('finding_id')}" + (
            f": {_one_line(args.get('title', ''), 80)}" if args.get("title") else ""
        )
    if name == "retract_finding":
        return f"retract finding #{args.get('finding_id')}: {_one_line(args.get('reason', ''), 100)}"
    return _one_line(json.dumps(args, ensure_ascii=False, default=str), 150)


def collect_agent_calls(case_id, messages=None):
    """Return (calls, steps_used) for a case from agent_messages."""
    if messages is None:
        messages = db.query("SELECT * FROM agent_messages WHERE case_id=? ORDER BY id", (case_id,))
    results = {}
    for m in messages:
        if m["role"] != "tool":
            continue
        extra = _loads(m["extra_json"], {})
        cid = extra.get("tool_call_id") or f"msg-{m['id']}"
        results[cid] = dict(m)
    calls = []
    seq = 0
    steps_used = 0
    for m in messages:
        extra = _loads(m["extra_json"], {})
        if m["role"] == "assistant":
            step = extra.get("step")
            try:
                step = int(step) if step is not None else None
            except Exception:
                step = None
            if extra.get("final") and extra.get("steps"):
                try:
                    steps_used = max(steps_used, int(extra["steps"]))
                except Exception:
                    pass
            tcs = extra.get("tool_calls") or []
            if not tcs:
                continue
            seq += 1
            if step is None:
                step = seq
            steps_used = max(steps_used, step)
            for idx, tc in enumerate(tcs):
                name = (tc.get("name") or "").strip()
                raw_args = tc.get("arguments")
                args = _loads(raw_args, None)
                if not isinstance(args, dict):
                    args = {}
                call_id = tc.get("id") or f"m{m['id']}-c{idx}"
                res_msg = results.get(call_id, {})
                res_extra = _loads(res_msg.get("extra_json"), {}) if res_msg else {}
                result_raw = res_msg.get("content", "") if res_msg else ""
                result = _loads(result_raw, result_raw)
                resolved_tool = ""
                run_id = None
                if name == "run_tool":
                    resolved_tool = str(args.get("tool") or "")
                    if isinstance(result, dict):
                        resolved_tool = str(result.get("tool") or resolved_tool)
                        run_id = result.get("run_id")
                if res_msg:
                    status, summary = _status_and_summary(name, result, result_raw)
                else:
                    status, summary = "pending", "no result recorded"
                if status == "done" and name != "run_tool" and res_extra.get("name") == "run_tool":
                    status = "error"
                label = f"run_tool → {resolved_tool}" if (name == "run_tool" and resolved_tool) else name
                result_detail = ""
                if result_raw:
                    result_detail = str(result_raw)
                    if len(result_detail) > 1600:
                        result_detail = result_detail[:1600] + "\n… truncated in Runs view (see Agent log for full result)"
                args_pretty = json.dumps(args, indent=2, ensure_ascii=False, default=str) if args else str(raw_args or "{}")
                if len(args_pretty) > 2200:
                    args_pretty = args_pretty[:2200] + "\n… truncated"
                calls.append({
                    "call_id": call_id,
                    "step": step,
                    "max_steps": extra.get("max_steps"),
                    "created_at": m["created_at"],
                    "name": name,
                    "resolved_tool": resolved_tool,
                    "tool_label": label,
                    "action": _action(name, args, resolved_tool),
                    "args_pretty": args_pretty,
                    "status": status,
                    "result_summary": summary,
                    "result_detail": result_detail,
                    "run_id": run_id,
                })
    if calls:
        steps_used = max(steps_used, max(c["step"] for c in calls))
    return calls, steps_used


def summarize_calls(calls):
    groups = OrderedDict()
    for c in calls:
        key = c.get("resolved_tool") if c.get("name") == "run_tool" and c.get("resolved_tool") else c["name"]
        g = groups.setdefault(key, {
            "tool": key, "count": 0, "done": 0, "error": 0, "pending": 0,
            "first_at": c["created_at"], "min_step": c["step"], "max_step": c["step"],
        })
        g["count"] += 1
        g[c["status"]] = g.get(c["status"], 0) + 1
        g["min_step"] = min(g["min_step"], c["step"])
        g["max_step"] = max(g["max_step"], c["step"])
    return list(groups.values())
