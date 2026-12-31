import hashlib
import json
import logging
import os
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path

import pytest

from app import agent, classify, config, db, ingest, runner, scan_roots, timeline


def test_case_numbering_and_dropzone(tmp_path):
    c1, d1 = db.create_case("First case", "Analyze the Asana user activity")
    c2, d2 = db.create_case("Second", "other")
    assert c1 == "000001"
    assert c2 == "000002"
    dz = db.get_dropzone(d1)
    assert dz["case_id"] == c1 and dz["name"] == "dz-001"
    assert (db.dropzone_dir(c1, "dz-001") / "evidence").is_dir()
    assert db.get_case(c1)["title"] == "First case"


def test_classify_kinds(tmp_path):
    cases = {
        "a.evtx": "evtx",
        "SYSTEM": "registry",
        "NTUSER.DAT": "registry",
        "$MFT": "mft",
        "x.pf": "prefetch",
        "x.lnk": "lnk",
        "wordpress/wp-content/uploads/shell.php": "webshell_candidate",
        "wordpress/wp-content/plugins/old-gallery/upload.php": "web_script",
        "wordpress/wp-includes/option.php": "web_script",
        "wordpress/index.php": "web_script",
        "users/UAl.edb": "ese",
        "wp.db": "sqlite",
        "data.xlsx": "spreadsheet",
        "logs.csv": "table",
        "tool.exe": "executable",
        "source.zip": "archive",
        "source.bz": "archive",
        "source.tbz": "archive",
        "report.pdf": "pdf",
        "report.docx": "docx",
        "slides.pptx": "pptx",
        "letter.odt": "odt",
        "deck.odp": "odp",
        "mail.eml": "email",
        "outlook.msg": "email",
        "C/Windows/System32/winevt/Logs/Security.evtx": "evtx",
        "C/Windows/System32/config/SYSTEM": "registry",
    }
    for name, expected in cases.items():
        assert classify.classify(name, name) == expected, name


def test_timeline_insert_query_and_flags():
    cid, dz_id = db.create_case("Timeline test", "test")
    events = [
        {"timestamp": "2025-11-15T10:00:00Z", "timestamp_raw": "2025-11-15T10:00:00Z",
         "source": "evtx", "host": "WB-1", "user": "alice", "event_id": "4624",
         "level": "info", "message": "logon success", "raw": "{}"},
        {"timestamp": "2025-11-15T11:00:00Z", "timestamp_raw": "2025-11-15T11:00:00Z",
         "source": "evtx", "host": "WB-1", "user": "bob", "event_id": "4688",
         "level": "high", "message": "powershell encoded command", "raw": "{}"},
    ]
    n = timeline.insert_events(cid, events, tool="plaso", artifact_id=1, run_id=1, dropzone_id=dz_id)
    assert n == 2
    res = timeline.query_events(cid, q="powershell")
    assert res["total"] == 1 and res["rows"][0]["user"] == "bob"

    sql_res = timeline.run_sql(cid, "SELECT user, count(*) AS c FROM events GROUP BY user ORDER BY user")
    assert sql_res["columns"] == ["user", "c"]
    assert sql_res["rows"] == [["alice", 1], ["bob", 1]]
    with pytest.raises(ValueError):
        timeline.run_sql(cid, "DROP TABLE events")
    with pytest.raises(ValueError):
        timeline.run_sql(cid, "SELECT 1; SELECT 2")

    # add finding flagging event 2
    db.execute(
        "INSERT INTO findings(case_id,title,severity,description,rationale,events_json,created_at) VALUES(?,?,?,?,?,?,?)",
        (cid, "Encoded PowerShell", "high", "desc", "event 2", "[2]", db.now()),
    )
    fmap = timeline.flagged_map(cid)
    assert set(fmap.keys()) == {2}
    flagged = timeline.query_events(cid, flagged=set(fmap.keys()))
    assert flagged["total"] == 1 and flagged["rows"][0]["event_id"] == "4688"


def test_validate_params_and_unknown_tool():
    m = runner.load_manifest("ripgrep")
    p = runner._validate_params(m, {"pattern": "abc"})
    assert p["pattern"] == "abc" and p["max_count"] == 200
    with pytest.raises(runner.RunnerError):
        runner._validate_params(m, {})
    with pytest.raises(runner.RunnerError):
        runner.run_tool("does-not-exist", {}, [], case_id="000001", dropzone_id=1)


def test_manifest_catalog_all_tools():
    cat = {t["name"]: t for t in runner.tool_catalog()}
    for expected in ["7z", "ripgrep", "strings", "duckdb", "pandas", "dissect",
                     "chainsaw", "hayabusa", "plaso", "capa", "floss",
                     "mftecmd", "recmd", "amcacheparser", "pecmd", "appcompatcacheparser"]:
        assert expected in cat, expected
    assert "thor-lite" in cat


def _docker_ok():
    try:
        runner.client().images.get("dfir-tool-7z:latest")
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _docker_ok(), reason="docker tool images not built")
def test_integration_ingest_and_tools(tmp_path):
    cid, dz_id = db.create_case("Integration", "test evidence")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)

    # build a small zip with a php webshell and a csv
    zip_path = ev / "sample.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("site/wp-content/uploads/shell.php", "<?php eval($_POST['x']); ?>")
        zf.writestr("site/users.csv", "user,email\nalice,alice@example.com\nbob,bob@example.com\n")
    runner.register_artifact(cid, dz_id, dz_dir, zip_path)

    ingest.ingest_dropzone(cid, dz_id)
    assert db.get_dropzone(dz_id)["ingest_status"] == "done"
    arts = db.list_artifacts(dz_id)
    kinds = {a["kind"] for a in arts}
    assert "webshell_candidate" in kinds
    assert "table" in kinds
    extracted_php = [a for a in arts if a["kind"] == "webshell_candidate"][0]
    extracted_csv = [a for a in arts if a["kind"] == "table"][0]
    assert extracted_php["sha256"] and extracted_csv["sha256"]
    runs = db.query("SELECT * FROM runs WHERE dropzone_id=?", (dz_id,))
    assert any(r["tool"] == "7z" and r["status"] == "done" for r in runs)

    # ripgrep over the extracted tree
    res = runner.run_tool("ripgrep", {"pattern": "eval\\("}, [], origin="agent", case_id=cid, dropzone_id=dz_id)
    assert res["status"] == "done", res
    assert "shell.php" in res["stdout_tail"]
    assert any(o["name"] == "output.txt" for o in res["outputs"])

    # duckdb over the extracted csv
    res2 = runner.run_tool("duckdb", {"sql": "SELECT user FROM users WHERE email LIKE '%example.com' ORDER BY user"},
                           [extracted_csv["id"]], origin="agent", case_id=cid, dropzone_id=dz_id)
    assert res2["status"] == "done", res2
    out_json = [o for o in res2["outputs"] if o["name"] == "result.json"][0]
    data = json.loads((dz_dir / out_json["path"]).read_text())
    assert data["rows"] == [["alice"], ["bob"]]

    # pandas over csv
    res3 = runner.run_tool("pandas", {"script": "result = df[df['user']=='bob'][['email']]"},
                           [extracted_csv["id"]], origin="agent", case_id=cid, dropzone_id=dz_id)
    assert res3["status"] == "done", res3
    assert any(o["name"] == "result.csv" for o in res3["outputs"])

    # strings on php
    res4 = runner.run_tool("strings", {}, [extracted_php["id"]], origin="agent", case_id=cid, dropzone_id=dz_id)
    assert res4["status"] == "done" and "eval" in res4["stdout_tail"]


@pytest.mark.skipif(not _docker_ok(), reason="docker tool images not built")
def test_integration_duckdb_xlsx_and_sqlite(tmp_path):
    import pandas as pd
    import sqlite3

    cid, dz_id = db.create_case("Tables", "xlsx and sqlite")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)

    xlsx = ev / "mail.xlsx"
    pd.DataFrame({"sender": ["a@x.com", "b@x.com"], "subject": ["hello", "invoice"]}).to_excel(xlsx, index=False)
    xa = runner.register_artifact(cid, dz_id, dz_dir, xlsx)

    res = runner.run_tool("duckdb", {"sql": "SELECT subject FROM mail WHERE sender='b@x.com'"},
                          [xa["id"]], origin="agent", case_id=cid, dropzone_id=dz_id)
    assert res["status"] == "done", res
    dj = [o for o in res["outputs"] if o["name"] == "result.json"][0]
    assert json.loads((dz_dir / dj["path"]).read_text())["rows"] == [["invoice"]]

    dbp = ev / "hist.db"
    con = sqlite3.connect(dbp)
    con.execute("CREATE TABLE visits(url TEXT)")
    con.execute("INSERT INTO visits VALUES('https://example.com/a')")
    con.commit()
    con.close()
    da = runner.register_artifact(cid, dz_id, dz_dir, dbp)

    res2 = runner.run_tool("db-reader", {"sql": "SELECT url FROM visits"}, [da["id"]],
                           origin="agent", case_id=cid, dropzone_id=dz_id)
    assert res2["status"] == "done", res2
    rj = [o for o in res2["outputs"] if o["name"] == "result.json"][0]
    out = json.loads((dz_dir / rj["path"]).read_text())
    assert out["rows"][0]["url"] == "https://example.com/a"

    res3 = runner.run_tool("duckdb", {"sql": "SELECT url FROM hist__visits"}, [da["id"]],
                           origin="agent", case_id=cid, dropzone_id=dz_id)
    assert res3["status"] == "done", res3


@pytest.mark.skipif(not _docker_ok(), reason="docker tool images not built")
def test_agent_loop_with_fake_llm(monkeypatch):
    cid, dz_id = db.create_case("Agent test", "Analyze what happened")
    dz = db.get_dropzone(dz_id)

    steps = []

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192):
        steps.append(model)
        if len(steps) == 1:
            return {"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "list_evidence", "arguments": "{}"}},
                {"id": "c2", "type": "function", "function": {"name": "add_finding", "arguments": json.dumps({
                    "title": "Suspicious script", "severity": "high", "description": "found", "rationale": "evidence",
                    "event_ids": []})}},
            ]}}]}
        if len(steps) == 2:
            return {"choices": [{"message": {"role": "assistant", "content": "Draft: nothing malicious found."}}]}
        return {"choices": [{"message": {"role": "assistant", "content": "## Overview\nNothing malicious found."}}]}

    monkeypatch.setattr(agent, "chat", fake_chat)
    summary = agent.run_analysis(cid, dz_id)
    assert "Overview" in summary
    assert db.get_case(cid)["status"] == "analyzed"
    assert db.get_case(cid)["summary"].startswith("## Overview")
    findings = db.query("SELECT * FROM findings WHERE case_id=?", (cid,))
    assert len(findings) == 1 and findings[0]["severity"] == "high"
    msgs = db.query("SELECT * FROM agent_messages WHERE case_id=? ORDER BY id", (cid,))
    assert {m["role"] for m in msgs} >= {"system", "user", "assistant", "tool"}
    # main loop model then summary model
    assert steps[0] == config.LLM_MODEL and steps[-1] == config.LLM_SUMMARY_MODEL


def test_generic_tabular_log_and_session_timeline(tmp_path):
    """Every case gets timeline content even without tool output (CSV/JSON + text logs)."""
    cid, dz_id = db.create_case("Generic timeline", "statement")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    (ev / "audit.csv").write_text(
        "CreationDate,UserId,Operations,ClientIP,Workload,RecordType\n"
        "5/18/2021 9:13:33 PM,alice@example.com,UserLoggedIn,203.0.113.9,AzureActiveDirectory,15\n"
        "5/18/2021 9:14:00 PM,alice@example.com,New-InboxRule,203.0.113.9,Exchange,1\n"
        "5/18/2021 9:30:00 PM,bob@example.com,UserLoggedIn,198.51.100.4,AzureActiveDirectory,15\n"
    )
    (ev / "access.log").write_text(
        '192.0.2.5 - - [01/Nov/2026:00:00:00 +0000] "GET /index.php HTTP/1.1" 200 512 "-" "UA"\n'
        '192.0.2.5 - - [01/Nov/2026:00:01:00 +0000] "GET /uploads/shell.php?cmd=id HTTP/1.1" 200 99 "-" "UA"\n'
    )
    a1 = runner.register_artifact(cid, dz_id, dz_dir, ev / "audit.csv")
    a2 = runner.register_artifact(cid, dz_id, dz_dir, ev / "access.log")
    n = ingest.normalize_content(cid, dz_id)
    assert n >= 5
    res = timeline.query_events(cid, page_size=50)
    assert res["total"] >= 5
    # assert idempotent
    ingest.normalize_content(cid, dz_id)
    assert timeline.query_events(cid, page_size=50)["total"] == res["total"]
    assert timeline.run_sql(cid, "SELECT count(*) FROM events WHERE user='alice@example.com'")["rows"] == [[2]]
    assert timeline.run_sql(cid, "SELECT count(*) FROM events WHERE source='web_access'")["rows"] == [[2]]

    # sessions: deterministic grouping + split by gap
    n_s = timeline.build_sessions(cid, dz_id)
    assert n_s >= 1
    sessions = timeline.get_sessions(cid)
    # host+time grouping keeps alice's events within sessions (users is metadata; bob may share a host session)
    alice = [s for s in sessions if "alice@example.com" in (s.get("users") or s.get("user") or "").split(", ")]
    assert alice and sum(s["event_count"] for s in alice) >= 2


def test_web_pages_tabs_and_default_ai_timeline():
    from fastapi.testclient import TestClient
    from app.main import app

    cid, dz_id = db.create_case("Web test", "statement here")
    ev = [
        {"timestamp": "2025-11-15T10:00:00Z", "timestamp_raw": "t", "source": "evtx",
         "host": "h", "user": "u", "event_id": "4624", "level": "info",
         "message": "normal event", "raw": "{}", "src_ip": ""},
        {"timestamp": "2025-11-15T11:00:00Z", "timestamp_raw": "t", "source": "evtx",
         "host": "h", "user": "u", "event_id": "4688", "level": "high",
         "message": "flagged event", "raw": "{}", "src_ip": ""},
    ]
    timeline.insert_events(cid, ev, tool="plaso", dropzone_id=dz_id)
    db.execute(
        "INSERT INTO findings(case_id,title,severity,description,rationale,events_json,created_at) VALUES(?,?,?,?,?,?,?)",
        (cid, "Flagged", "high", "d", "r", "[2]", db.now()),
    )
    client = TestClient(app)
    rc = client.get("/cases")
    assert rc.status_code == 200 and "cases-table" in rc.text
    titles = [c["title"] for c in client.get("/api/cases").json()["data"]]
    assert "Web test" in titles
    assert client.get("/cases/new").status_code == 200
    r = client.get(f"/cases/{cid}")
    assert r.status_code == 200 and "AI Summary" in r.text
    for tab in ("overview", "evidence", "runs", "sessions"):
        rt = client.get(f"/cases/{cid}?tab={tab}")
        assert rt.status_code == 200
    assert "evidence-table" in client.get(f"/cases/{cid}?tab=evidence").text
    assert "sessions-feed" in client.get(f"/cases/{cid}?tab=sessions").text
    # default timeline page is stream view using the AI-flagged API; table mode remains available
    r2 = client.get(f"/cases/{cid}/timeline")
    assert r2.status_code == 200 and "timeline-stream" in r2.text
    r2t = client.get(f"/cases/{cid}/timeline?mode=table")
    assert r2t.status_code == 200 and "timeline-table" in r2t.text
    r2d = client.get(f"/cases/{cid}/timeline?view=detections&mode=stream")
    assert r2d.status_code == 200 and "Detections" in r2d.text
    api_default = client.get(f"/api/cases/{cid}/timeline").json()
    msgs = [r["message"] for r in api_default["data"]]
    assert "flagged event" in msgs and "normal event" not in msgs
    api_all = client.get(f"/api/cases/{cid}/timeline?view=all").json()
    msgs_all = [r["message"] for r in api_all["data"]]
    assert "normal event" in msgs_all and "flagged event" in msgs_all
    # server-side filter + sorter through Tabulator params
    import json as _json
    api_filtered = client.get(
        f"/api/cases/{cid}/timeline",
        params={"view": "all", "filters": _json.dumps([{"field": "message", "type": "like", "value": "normal"}])},
    ).json()
    assert [r["message"] for r in api_filtered["data"]] == ["normal event"]
    api_sorted = client.get(
        f"/api/cases/{cid}/timeline",
        params={"view": "all", "sorters": _json.dumps([{"field": "message", "dir": "desc"}])},
    ).json()
    assert api_sorted["data"][0]["message"] == "normal event"
    r3 = client.get(f"/cases/{cid}/agent-log")
    assert r3.status_code == 200
    rtools = client.get("/tools")
    assert rtools.status_code == 200 and "cyberchef" in rtools.text and "knowledge" in rtools.text
    rproc = client.get(f"/cases/{cid}/process")
    assert rproc.status_code == 200 and "flowchart TD" in rproc.text and "process-graph" in rproc.text
    assert "preserveOpen" in rproc.text and "htmx:beforeSwap" in rproc.text
    assert 'data-graph-zoom="in"' in rproc.text and "process-graph-canvas" in rproc.text
    rqueue = client.get("/queue")
    assert rqueue.status_code == 200 and "Running now" in rqueue.text and "Upcoming tools" in rqueue.text
    assert "Job workers" in rqueue.text and "Tool execution queues" in rqueue.text and "LLM gate" in rqueue.text
    assert "Queued tool calls" in rqueue.text and "Tool queues" in rqueue.text
    assert "knowledge · cve-research · cyberchef · db-reader · duckdb · pandas" in rqueue.text
    assert "plaso · thor-lite" in rqueue.text and "optimistic" not in rqueue.text.lower()


def test_table_api_default_filters_and_sorts():
    from fastapi.testclient import TestClient
    from app.main import app
    import json as _json

    cid, dz_id = db.create_case("API tables case", "statement")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    (ev / "a.csv").write_text("Timestamp,User,Message\n2025-01-01 00:00:00,alice,hello\n")
    a_src = runner.register_artifact(cid, dz_id, dz_dir, ev / "a.csv", source="upload")
    # simulated 7z-extracted evidence and derived tool output
    rid7 = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,tool,status,started_at) VALUES(?,?,?,?,?,?)",
        (cid, dz_id, "ingest", "7z", "done", db.now()),
    )
    ridch = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,tool,status,started_at) VALUES(?,?,?,?,?,?)",
        (cid, dz_id, "agent", "chainsaw", "done", db.now()),
    )
    xfile = ev / "extracted.bin"; xfile.write_bytes(b"12345")
    a_ext = db.execute(
        "INSERT INTO artifacts(case_id,dropzone_id,path,name,kind,sha256,size,source,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, "evidence/extracted.bin", "extracted.bin", "unknown", "aa", 5, f"run:{rid7}", db.now()),
    )
    a_der = db.execute(
        "INSERT INTO artifacts(case_id,dropzone_id,path,name,kind,sha256,size,source,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, "output/run_x/out.txt", "out.txt", "text", "bb", 10, f"run:{ridch}", db.now()),
    )

    client = TestClient(app)
    # default evidence scope: uploads + 7z-extracted, and unknown kind hidden
    ev_default = client.get(f"/api/cases/{cid}/evidence").json()
    ids = [r["id"] for r in ev_default["data"]]
    assert a_src["id"] in ids and a_ext not in ids and a_der not in ids
    assert ev_default["data"][0]["display_path"].startswith("evidence/")
    ev_unknown = client.get(f"/api/cases/{cid}/evidence", params={"include_unknown": "1"}).json()
    assert a_ext in [r["id"] for r in ev_unknown["data"]]
    ev_kind = client.get(f"/api/cases/{cid}/evidence", params={"kind": "unknown"}).json()
    assert [r["id"] for r in ev_kind["data"]] == [a_ext]
    ev_ext = client.get(f"/api/cases/{cid}/evidence", params={"scope": "extracted", "include_unknown": "1"}).json()
    assert [r["id"] for r in ev_ext["data"]] == [a_ext]
    summ = client.get(f"/api/cases/{cid}/evidence/summary").json()
    assert summ["total"] == 2 and {k["kind"] for k in summ["kinds"]} == {"table", "unknown"}
    ev_all = client.get(f"/api/cases/{cid}/evidence", params={"scope": "all", "include_unknown": "1"}).json()
    assert a_der in [r["id"] for r in ev_all["data"]] and a_ext in [r["id"] for r in ev_all["data"]]
    ev_der = client.get(f"/api/cases/{cid}/evidence", params={"scope": "derived"}).json()
    assert [r["id"] for r in ev_der["data"]] == [a_der]
    assert ev_der["data"][0]["origin"].startswith("chainsaw run ")
    ev_sorted = client.get(
        f"/api/cases/{cid}/evidence",
        params={"scope": "all", "include_unknown": "1", "sorters": _json.dumps([{"field": "size", "dir": "desc"}])},
    ).json()
    assert ev_sorted["data"][0]["size"] >= ev_sorted["data"][-1]["size"]
    # clicking an evidence row opens the artifact viewer; download returns original bytes
    av = client.get(f"/cases/{cid}/artifacts/{a_src['id']}")
    assert av.status_code == 200 and "a.csv" in av.text and "hello" in av.text
    dl = client.get(f"/cases/{cid}/artifacts/{a_src['id']}/download")
    assert dl.status_code == 200 and "Timestamp,User,Message" in dl.text

    events = [
        {"timestamp": "2025-11-15T10:00:00Z", "source": "evtx", "tool": "x", "host": "h1",
         "user": "u1", "event_id": "1", "level": "info", "message": "web thing", "raw": "{}", "src_ip": ""},
        {"timestamp": "2025-11-15T10:05:00Z", "source": "fs", "tool": "ingest", "host": "h2",
         "user": "u2", "event_id": "", "level": "info", "message": "file modified", "raw": "{}", "src_ip": ""},
    ]
    timeline.insert_events(cid, events, tool="ingest", dropzone_id=dz_id)
    timeline.build_sessions(cid, dz_id)
    s_default = client.get(f"/api/cases/{cid}/sessions").json()
    assert all(r["sources"] != "fs" for r in s_default["data"])
    s_all = client.get(f"/api/cases/{cid}/sessions", params={"hide_fs_only": "0"}).json()
    assert any(r["sources"] == "fs" for r in s_all["data"])
    s_sorted = client.get(
        f"/api/cases/{cid}/sessions",
        params={"hide_fs_only": "0", "sorters": _json.dumps([{"field": "event_count", "dir": "desc"}])},
    ).json()
    assert s_sorted["data"][0]["event_count"] >= s_sorted["data"][-1]["event_count"]
    s_filtered = client.get(
        f"/api/cases/{cid}/sessions",
        params={"hide_fs_only": "0", "filters": _json.dumps([{"field": "user", "type": "like", "value": "u1"}])},
    ).json()
    assert [r["user"] for r in s_filtered["data"]] == ["u1"]

    cases = client.get(
        "/api/cases",
        params={"filters": _json.dumps([{"field": "title", "type": "like", "value": "API tables"}])},
    ).json()
    assert [c["id"] for c in cases["data"]] == [cid]
    assert cases["data"][0]["dz_count"] == 1


def test_manifest_includes_new_tools():
    cat = {t["name"]: t for t in runner.tool_catalog()}
    for expected in ("knowledge", "cve-research", "dissect-bundle", "cyberchef"):
        assert expected in cat, expected
    assert runner.load_manifest("plaso")["timeout"] == 0
    assert runner.load_manifest("cve-research").get("mount_evidence") is False
    assert runner.load_manifest("thor-lite")["image"] == "dfir-tool-thor-lite:latest"
    m7z = runner.load_manifest("7z")
    assert m7z["params"]["password"]["default"] == ""
    assert "infected" in m7z["params"]["password"]["description"]
    assert "-p{password}" in m7z["args"]
    assert "password" in m7z["params"]
    mocr = runner.load_manifest("ocr")
    assert mocr["params"]["language"]["default"] == "eng+deu"
    assert mocr["memory"] == "2g" and mocr["timeout"] == 900


def test_new_case_multiple_files_upload_and_sha_copy():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    r = client.post(
        "/cases/new",
        data={"title": "Multi upload case", "statement": "inspect both files"},
        files=[
            ("files", ("alpha.txt", b"alpha-data", "text/plain")),
            ("files", ("beta.txt", b"beta-data", "text/plain")),
        ],
        follow_redirects=False,
    )
    assert r.status_code in (303, 307)
    cid = db.one("SELECT id FROM cases ORDER BY id DESC LIMIT 1")["id"]
    arts = db.query("SELECT * FROM artifacts WHERE case_id=? AND source='upload' ORDER BY name", (cid,))
    assert [a["name"] for a in arts] == ["alpha.txt", "beta.txt"]
    dz_dir = db.dropzone_dir(cid, "dz-001")
    for a in arts:
        p = dz_dir / a["path"]
        assert p.exists() and p.read_bytes() in (b"alpha-data", b"beta-data")
    jobs = db.query("SELECT * FROM jobs WHERE case_id=?", (cid,))
    assert len(jobs) == 1 and jobs[0]["type"] == "ingest"
    payload = json.loads(jobs[0]["payload_json"])
    assert payload.get("auto_analyze") is True
    assert payload.get("analysis_max_steps") == 55
    assert db.get_case(cid)["analysis_max_steps"] == 55
    page = client.get(f"/cases/{cid}?tab=evidence")
    assert page.status_code == 200
    assert 'class="sha-copy"' in page.text
    assert arts[0]["sha256"][:12] in page.text
    new_page = client.get("/cases/new")
    assert 'id="file-list"' in new_page.text
    assert 'id="files" multiple' in new_page.text and 'name="files"' not in new_page.text
    assert 'id="staged_upload_ids"' in new_page.text
    assert '/cases/new/uploads' in new_page.text and 'Uploading ' in new_page.text
    assert 'id="auto_analyze"' in new_page.text and 'checked' in new_page.text
    assert 'id="analysis_max_steps"' in new_page.text and 'value="45"' in new_page.text
    assert 'min="1" max="1000" step="1"' in new_page.text


def test_case_header_pipeline_and_job_detail():
    from fastapi.testclient import TestClient
    from app.main import app

    cid, dz_id = db.create_case("Header test", "statement")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence" / "note.txt"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text("hello")
    art = runner.register_artifact(cid, dz_id, dz_dir, ev, source="upload")
    jid = db.enqueue_job(cid, dz_id, "ingest")
    db.execute("UPDATE jobs SET status='done', started_at=?, ended_at=? WHERE id=?", (db.now(), db.now(), jid))
    rid = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,job_id,tool,status,started_at,duration_s) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (cid, dz_id, "ingest", jid, "7z", "done", db.now(), 1.2),
    )
    client = TestClient(app)
    for path in (
        f"/cases/{cid}", f"/cases/{cid}?tab=runs", f"/cases/{cid}/timeline",
        f"/cases/{cid}/process", f"/cases/{cid}/agent-log",
        f"/cases/{cid}/artifacts/{art['id']}", f"/runs/{rid}", f"/jobs/{jid}",
    ):
        resp = client.get(path)
        assert resp.status_code == 200, (path, resp.text[:200])
        assert 'id="case-head-region"' in resp.text
        assert 'id="pipeline-status-region"' in resp.text
        assert f'href="/cases/{cid}/timeline"' in resp.text
        assert "Analyze" in resp.text
    runs_page = client.get(f"/cases/{cid}?tab=runs").text
    assert "runs-columns" in runs_page and "Agent tool calls" in runs_page
    overview = client.get(f"/cases/{cid}?tab=overview").text
    assert "<h2>Jobs</h2>" not in overview
    assert f'href="/jobs/{jid}"' in overview
    jp = client.get(f"/jobs/{jid}")
    assert "What this job did" in jp.text
    assert f'href="/runs/{rid}"' in jp.text and "7z" in jp.text
    frag = client.get(f"/cases/{cid}/fragments/pipeline")
    assert frag.status_code == 200 and "pipeline-stage" in frag.text

    cid2, dz2 = db.create_case("Queued job test", "statement")
    jid2 = db.enqueue_job(cid2, dz2, "ingest")
    queued = client.get(f"/jobs/{jid2}")
    assert queued.status_code == 200
    assert "Waiting for the worker" in queued.text
    assert f"/jobs/{jid2}/fragment" in queued.text


def test_session_generation_normalizes_user_and_samples_later_events(monkeypatch):
    monkeypatch.setattr(config, "SESSION_LLM_ENABLED", True)
    cid, dz_id = db.create_case("Session normalization test", "test")
    events = []
    for i in range(15):
        events.append({
            "timestamp": f"2025-11-25T09:{i:02d}:00Z", "timestamp_raw": "", "source": "hayabusa",
            "host": "HOST1", "user": "CORP\\alice", "event_id": "1", "level": "info",
            "message": f"Proc Exec | runtime-{i}.exe", "raw": "{}",
        })
    events.append({
        "timestamp": "2025-11-25T09:20:00Z", "timestamp_raw": "", "source": "hayabusa",
        "host": "HOST1", "user": "CORP\\alice", "event_id": "1", "level": "info",
        "message": "Proc Exec | C:\\Users\\Alice\\Downloads\\AsanaSetup.exe", "raw": "{}",
    })
    timeline.insert_events(cid, events, tool="hayabusa", artifact_id=1, run_id=1, dropzone_id=dz_id)
    captured = []

    def fake_chat(case_id, messages, *args, **kwargs):
        system = (messages[0].get("content") or "") if messages else ""
        user = (messages[-1].get("content") or "") if messages else ""
        captured.append(user)
        if "You group forensic activity segments" in system:
            content = json.dumps([{
                "segment_ids": [1], "label": "Alice Asana activity",
                "summary": "Downloaded and ran AsanaSetup.exe on HOST1.",
                "actions": ["Ran AsanaSetup.exe"],
            }])
        else:
            content = json.dumps([{
                "session_id": 1, "label": "Alice Asana activity",
                "summary": "Downloaded and ran AsanaSetup.exe on HOST1.",
                "actions": ["Ran AsanaSetup.exe"],
            }])
        return {"choices": [{"message": {"content": content}}]}

    monkeypatch.setattr(timeline.llm, "chat", fake_chat)
    n = timeline.build_sessions(cid, dz_id)
    assert n == 1
    assert "AsanaSetup.exe" in captured[0]
    sessions = timeline.get_sessions(cid)
    assert len(sessions) == 1 and sessions[0]["user"] == "alice"
    assert sessions[0]["host"] == "HOST1"

    updated = timeline.enrich_sessions(cid, dz_id, force=True, max_sessions=1)
    assert updated == 1
    assert "AsanaSetup.exe" in captured[-1]
    sessions = timeline.get_sessions(cid)
    assert "AsanaSetup.exe" in sessions[0]["llm_summary"]

    res = timeline.query_events(cid, user="alice")
    assert res["total"] == len(events)

    fallback_n = timeline.build_sessions(cid, dz_id, use_llm=False)
    assert fallback_n == 1
    assert timeline.get_sessions(cid)[0]["user"] == "alice"


def test_freeform_session_agent_flags_and_sessions_ui(monkeypatch):
    from fastapi.testclient import TestClient
    from app import session_agent
    from app.main import app

    cid, dz_id = db.create_case("Freeform session test", "find Asana activity")
    events = [
        {"timestamp": "2025-11-25T09:00:00Z", "source": "evtx", "host": "HOST1",
         "user": "CORP\\alice", "event_id": "1", "level": "info", "message": "normal logon", "raw": "{}"},
        {"timestamp": "2025-11-25T09:10:00Z", "source": "chrome:history:page_visited", "host": "",
         "user": "", "event_id": "", "level": "info", "message": "visited Asana download page", "raw": "{}"},
        {"timestamp": "2025-11-25T09:11:00Z", "source": "hayabusa", "host": "HOST1",
         "user": "CORP\\alice", "event_id": "1", "level": "high", "message": "Proc Exec | AsanaSetup.exe", "raw": "{}"},
        {"timestamp": "2025-11-26T12:00:00Z", "source": "evtx", "host": "HOST2",
         "user": "CORP\\bob", "event_id": "1", "level": "info", "message": "unrelated event", "raw": "{}"},
        {"timestamp": "1970-01-01T00:00:00Z", "source": "windows:registry:amcache", "host": "",
         "user": "", "event_id": "", "level": "info", "message": "Asana epoch amcache artifact", "raw": "{}"},
    ]
    timeline.insert_events(cid, events, tool="plaso", artifact_id=1, run_id=1, dropzone_id=dz_id)

    state = {"agent_calls": 0}

    def tc(cid_, idx, name, args):
        return {"id": f"call_{idx}", "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)}}

    def fake_chat(case_id, messages, *args, **kwargs):
        system = (messages[0].get("content") or "") if messages else ""
        if "freeform DFIR session-builder" in system:
            state["agent_calls"] += 1
            n = state["agent_calls"]
            calls = []
            if n == 1:
                calls = [tc(case_id, 1, "session_create", {"label": "Alice Asana activity"})]
            elif n == 2:
                calls = [
                    tc(case_id, 2, "session_add_filter", {"session_id": 1, "filter": {"q": "Asana"}}),
                    tc(case_id, 3, "flag_events", {"session_id": 1, "filter": {"q": "Asana"},
                                                    "severity": "high", "title": "Asana installer execution",
                                                    "rationale": "Proc Exec AsanaSetup.exe"}),
                ]
            else:
                calls = [tc(case_id, 4, "session_finish", {})]
            return {"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": calls}}]}
        if "summarize forensic session timelines" in system:
            return {"choices": [{"message": {"role": "assistant", "content": json.dumps([{
                "session_id": 1, "label": "Alice Asana activity",
                "summary": "Alice ran AsanaSetup.exe after visiting an Asana download page.",
                "actions": ["Ran AsanaSetup.exe"],
            }])}}]}
        return {"choices": [{"message": {"role": "assistant", "content": "[]"}}]}

    monkeypatch.setattr(timeline.llm, "chat", fake_chat)
    assert session_agent.llm is timeline.llm
    res = session_agent.run_freeform_session_build(cid, dz_id)
    assert res["sessions"] == 1 and res["finished"] is True

    fs = timeline.get_freeform_sessions(cid)
    assert len(fs) == 1
    sess = fs[0]
    assert sess["llm_label"] == "Alice Asana activity"
    assert "AsanaSetup.exe" in sess["llm_summary"]
    assert sess["event_count"] >= 2
    assert "Alice" not in sess["users"] or "alice" in sess["users"].lower()
    assert sess["start_ts"].startswith("2025-11-25")
    assert int(sess["flagged_count"]) >= 1

    fmap = timeline.flagged_map(cid)
    agent_flag_ids = [eid for eid, fd in fmap.items()
                      if any(f.get("source") == "session_agent" for f in fd.get("flags", []))]
    assert agent_flag_ids

    client = TestClient(app)
    page = client.get(f"/cases/{cid}?tab=sessions")
    assert page.status_code == 200
    for marker in ("sessions-compare", "pane-standard", "pane-freeform", "freeform-build-btn", "sessions-view-tabs"):
        assert marker in page.text
    api = client.get(f"/api/cases/{cid}/sessions?set=freeform").json()
    assert api["total"] == 1 and api["data"][0]["llm_label"] == "Alice Asana activity"
    api_ai = client.get(f"/api/cases/{cid}/timeline?view=ai&size=50").json()
    assert any(f.get("source") == "session_agent" for row in api_ai["data"] for f in row.get("flags", []))
    api_member = client.get(
        f"/api/cases/{cid}/timeline?view=all&size=50&session_set=freeform&session_id=1"
    ).json()
    assert api_member["total"] >= 2
    assert all("Asana" in row["message"] for row in api_member["data"])
    tpage = client.get(f"/cases/{cid}/timeline?session_set=freeform&session_id=1")
    assert tpage.status_code == 200 and "LLM freeform session #1" in tpage.text
    ep0 = client.get(f"/api/cases/{cid}/timeline?view=all&size=50&q=epoch").json()
    assert ep0["total"] == 1
    ep1 = client.get(f"/api/cases/{cid}/timeline?view=all&size=50&q=epoch&ignore_epoch=1").json()
    assert ep1["total"] == 0
    tpage_default = client.get(f"/cases/{cid}/timeline?q=epoch")
    assert tpage_default.status_code == 200 and "Show epoch (1970) dates" in tpage_default.text
    status = client.get(f"/api/cases/{cid}/sessions/freeform/status").json()
    assert status["status"] in ("none", "done", "queued", "running")


def test_ensure_db_concurrent_requests_and_nonempty_sessions():
    from concurrent.futures import ThreadPoolExecutor
    from fastapi.testclient import TestClient
    from app.main import app

    cid, dz_id = db.create_case("Concurrent session API test", "test")
    timeline.insert_events(cid, [
        {"timestamp": "2025-11-25T09:00:00Z", "source": "evtx", "host": "HOST1",
         "user": "alice", "event_id": "4624", "level": "info", "message": "logon", "raw": "{}"},
    ], tool="plaso", artifact_id=1, run_id=1, dropzone_id=dz_id)
    timeline.build_sessions(cid, dz_id, use_llm=False)
    timeline._ENSURED_DBS.discard(str(timeline.db_path(cid)))

    def call_standard(_):
        c = TestClient(app)
        r = c.get(f"/api/cases/{cid}/sessions?set=standard&page=1&size=20&hide_fs_only=1&flagged_only=0")
        return "std", r.status_code, r.json().get("total", 0)

    def call_freeform(_):
        c = TestClient(app)
        r = c.get(f"/api/cases/{cid}/sessions?set=freeform&page=1&size=20")
        return "free", r.status_code, r.json().get("total", 0)

    def call_status(_):
        c = TestClient(app)
        r = c.get(f"/api/cases/{cid}/sessions/freeform/status")
        return "status", r.status_code, r.json().get("sessions", 0)

    jobs = [call_standard, call_freeform, call_status] * 2
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda fn: fn(None), jobs))
    assert all(code == 200 for _, code, _ in results)
    assert [total for name, _, total in results if name == "std"] == [1, 1]


def test_action_timeline_extracts_groups_and_mft_noise(monkeypatch):
    from fastapi.testclient import TestClient
    from app import actions
    from app.main import app

    cid, dz_id = db.create_case("Action timeline test", "test")
    page_msg = "https://asana.com/de/pricing (Asana Pricing) [count: 0] Visit from:  Visit count: 1 Type: [LINK - User clicked a link] (URL not typed directly)"
    dl_msg = (
        "https://example.test/Asana-Chrome.exe (C:\\Users\\bob\\Downloads\\Asana-Chrome.exe). "
        "State: Complete. Received 100 of 100 bytes. Interrupt Reason: No Interrupt - Success. "
        "Danger Type: Dangerous But User Validated - evaluated."
    )
    mft_msg = (
        "OS:/dz/output/run_1/extracted/$MFT File reference: 1-1 Attribute name: $STANDARD_INFORMATION "
        "Path hints: \\Users\\bob\\Downloads\\Asana-Chrome.exe"
    )
    prefetch_msg = (
        "Prefetch [ASANA-CHROME.EXE] was executed - run count 1 path hints: "
        "\\USERS\\BOB\\DOWNLOADS\\ASANA-CHROME.EXE hash: 0x1234 volume: 1"
    )
    kape_noise = (
        "OS:/dz/output/run_1/extracted/$MFT File reference: 2-1 Attribute name: $STANDARD_INFORMATION "
        "Path hints: \\Users\\bob\\kape\\KAPE\\kape_out\\20251203T124107\\Users\\Default\\NTUSER.DAT"
    )
    events = [
        {"timestamp": "2025-11-25T10:00:00Z", "source": "chrome:history:page_visited", "host": "",
         "user": "", "event_id": "", "level": "info", "message": page_msg, "raw": "{}"},
        {"timestamp": "2025-11-25T10:01:00Z", "source": "chrome:history:page_visited", "host": "",
         "user": "", "event_id": "", "level": "info",
         "message": "https://bing.com/ (Bing) [count: 0] Visit from:  Visit count: 1 Type: [TYPED]", "raw": "{}"},
        {"timestamp": "2025-11-25T10:02:00Z", "source": "chrome:history:file_downloaded", "host": "",
         "user": "", "event_id": "", "level": "info", "message": dl_msg, "raw": "{}"},
        {"timestamp": "2025-11-25T10:02:01Z", "source": "fs:stat:ntfs", "host": "", "user": "",
         "event_id": "", "level": "info", "message": mft_msg, "raw": "{}"},
        {"timestamp": "2025-11-25T10:02:05Z", "source": "windows:prefetch:execution", "host": "",
         "user": "", "event_id": "", "level": "info", "message": prefetch_msg, "raw": "{}"},
        {"timestamp": "2025-11-25T10:02:06Z", "source": "fs:stat:ntfs", "host": "", "user": "",
         "event_id": "", "level": "info", "message": kape_noise, "raw": "{}"},
    ]
    timeline.insert_events(cid, events, tool="plaso", artifact_id=1, run_id=1, dropzone_id=dz_id)
    hay_events = [
        {"timestamp": "2025-11-25T10:02:00Z", "source": "hayabusa", "host": "HOST1", "user": "HOST1\\bob",
         "event_id": "1", "level": "info",
         "message": "Proc Exec | " + json.dumps({
             "Proc": "C:\\Users\\bob\\Downloads\\Asana-Chrome.exe",
             "Cmdline": "\"C:\\Users\\bob\\Downloads\\Asana-Chrome.exe\"",
             "User": "HOST1\\bob", "PID": 123}), "raw": "{}"},
        {"timestamp": "2025-11-25T10:03:00Z", "source": "hayabusa", "host": "HOST1", "user": "HOST1\\bob",
         "event_id": "1", "level": "info",
         "message": "Proc Exec | " + json.dumps({
             "Proc": "C:\\Users\\bob\\kape\\kape.exe",
             "Cmdline": "kape.exe --tsource C: --tdest kape_out", "User": "HOST1\\bob", "PID": 7}), "raw": "{}"},
    ]
    timeline.insert_events(cid, hay_events, tool="hayabusa", artifact_id=1, run_id=2, dropzone_id=dz_id)
    res = actions.build_actions(cid, dz_id)
    assert res["actions"] >= 4 and res["sessions"] >= 1

    items = actions.get_actions(cid, mode="all")
    dl = [a for a in items if a["action_type"] == "file_download"]
    assert len(dl) == 1 and "Asana-Chrome.exe" in dl[0]["title"]
    detail = actions.get_action_detail(cid, dl[0]["action_id"])
    srcs = {e["source"] for e in detail["evidence"]}
    assert "chrome:history:file_downloaded" in srcs and "fs:stat:ntfs" in srcs

    browser = [a for a in items if a["action_type"] == "web_browse" and a["target"] == "asana.com"]
    assert len(browser) == 1 and len(browser[0]["details"]["pages"]) == 1

    proc = [a for a in items if a["action_type"] == "process_exec" and "fake installer" in a["title"]]
    assert len(proc) == 1
    pev = {e["source"] for e in actions.get_action_detail(cid, proc[0]["action_id"])["evidence"]}
    assert "hayabusa" in pev and "windows:prefetch:execution" in pev

    kape_actions = [a for a in items if "kape" in (a["title"] + " " + a["target"]).lower()]
    assert len(kape_actions) == 1 and kape_actions[0]["action_type"] == "collection"
    assert not any("kape_out" in (a["title"] + " " + a["target"]).lower() for a in items)

    # Condensed view groups consecutive benign actions and preserves children.
    condensed = actions.get_actions(cid, mode="condensed")
    groups = [a for a in condensed if a.get("is_group")]
    assert groups and all(len(g.get("children") or []) >= 2 for g in groups)

    monkeypatch.setattr(config, "ACTION_TIMELINE_CASES", {cid})
    client = TestClient(app)
    page = client.get(f"/cases/{cid}/actions")
    assert page.status_code == 200 and 'id="actions-feed"' in page.text
    assert "Deprecated" in page.text and "Rebuild actions" in page.text
    api = client.get(f"/api/cases/{cid}/actions?mode=all").json()
    assert api["total"] == len(items)
    condensed_api = client.get(f"/api/cases/{cid}/actions?mode=condensed").json()
    assert condensed_api["total"] < len(items)
    assert "tab-condensed active" in page.text
    assert client.get(f"/api/cases/{cid}/actions/evidence").status_code == 200
    sess_api = client.get(f"/api/cases/{cid}/action-sessions").json()
    assert sess_api["total"] >= 1
    assert "as-feed" in client.get(f"/cases/{cid}/action-sessions").text
    assert "Legacy AI-flagged timeline" in client.get(f"/cases/{cid}/deprecated").text
    assert client.get(f"/cases/{cid}?tab=sessions").status_code == 200


def test_timezone_naive_and_zip_mtime_handling(tmp_path):
    from datetime import datetime, timezone

    cid, dz_id = db.create_case("Timezone test", "test")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)

    # Naive local wall-clock CSV (Europe/Berlin, November = CET +01:00) -> 02:14Z
    local_csv = ev / "local_log.csv"
    local_csv.write_text("CreationDate,UserId,Operations\n2026-11-09 03:14:00,alice,Action\n")
    # O365 / audit export: naive CreationTime is UTC -> stays 03:14Z
    o365_json = ev / "o365_audit.json"
    o365_json.write_text(json.dumps([{"AuditData": json.dumps({
        "CreationTime": "2026-11-09T03:14:00", "UserId": "alice@example.com",
        "Operation": "UserLoggedIn", "Workload": "AzureActiveDirectory", "RecordType": 15,
    })}]))
    # Access log with explicit +0100 -> 02:14Z
    access_log = ev / "access.log"
    access_log.write_text('192.0.2.5 - - [09/Nov/2026:03:14:00 +0100] "GET / HTTP/1.1" 200 5 "-" "UA"\n')
    for p in (local_csv, o365_json, access_log):
        runner.register_artifact(cid, dz_id, dz_dir, p)

    # Simulate 7z extracting a ZIP under UTC container timezone: extracted file
    # mtime becomes wall-clock 03:14 with no zone -> must be interpreted Berlin => 02:14Z.
    zip_path = ev / "source.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("site/index.php", "<?php echo 1; ?>")
    zip_art = runner.register_artifact(cid, dz_id, dz_dir, zip_path)
    run_id = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,tool,params_json,inputs_json,status,started_at) VALUES(?,?,?,?,?,?,?,?)",
        (cid, dz_id, "ingest", "7z", "{}", json.dumps([zip_art["id"]]), "done", db.now()),
    )
    extracted = dz_dir / "output" / f"run_{run_id}" / "extracted" / "site" / "index.php"
    extracted.parent.mkdir(parents=True, exist_ok=True)
    extracted.write_text("<?php echo 1; ?>")
    wall_epoch = datetime(2026, 11, 9, 3, 14, 0, tzinfo=timezone.utc).timestamp()
    os.utime(extracted, (wall_epoch, wall_epoch))
    runner.register_artifact(cid, dz_id, dz_dir, extracted, source=f"run:{run_id}",
                             parent_id=zip_art["id"])

    ingest.normalize_content(cid, dz_id)
    rows = timeline.run_sql(cid, "SELECT CAST(timestamp AS VARCHAR), source, message FROM events ORDER BY timestamp")["rows"]
    by_msg = {r[2]: r[0] for r in rows}
    assert any(ts.startswith("2026-11-09 02:14:00") and "Action" in msg for ts, src, msg in rows)
    assert any(ts.startswith("2026-11-09 02:14:00") and "GET /" in msg for ts, src, msg in rows)
    assert any(ts.startswith("2026-11-09 03:14:00") and "UserLoggedIn" in msg for ts, src, msg in rows)
    zip_fs = [r for r in rows if r[1] == "fs" and "site/index.php" in r[2]]
    assert zip_fs and zip_fs[0][0].startswith("2026-11-09 02:14:00")
    assert "ZIP local wall time interpreted as Europe/Berlin" in zip_fs[0][2]


def test_action_narrator_optional_job(monkeypatch):
    from fastapi.testclient import TestClient
    from app import actions
    from app.main import app

    cid, dz_id = db.create_case("Narrator test", "test")
    timeline.insert_events(cid, [
        {"timestamp": "2025-11-25T09:00:00Z", "source": "hayabusa", "host": "HOST1", "user": "HOST1\\bob",
         "event_id": "1", "level": "info", "message": "Proc Exec | " + json.dumps({
             "Proc": "C:\\Users\\bob\\Downloads\\installer.exe", "Cmdline": "installer.exe", "User": "HOST1\\bob", "PID": 5}), "raw": "{}"},
    ], tool="hayabusa", artifact_id=1, run_id=1, dropzone_id=dz_id)
    actions.build_actions(cid, dz_id)
    items = actions.get_actions(cid)
    aid = items[0]["action_id"]

    def fake_chat(case_id, messages, *args, **kwargs):
        content = messages[-1]["content"]
        if "Sessions:\n" in content:
            payload = json.loads(content.split("Sessions:\n", 1)[1])
            out = [{"session_id": x["session_id"],
                    "suspicious": ["Bob executed an installer"],
                    "benign": ["User logged on"]} for x in payload]
        else:
            payload = json.loads(content.split("Actions:\n", 1)[1])
            out = [{"action_id": x["action_id"], "title": "Installer was executed by bob",
                    "summary": "A natural sentence."} for x in payload]
        return {"choices": [{"message": {"role": "assistant", "content": json.dumps(out)}}]}

    monkeypatch.setattr(actions.llm, "chat", fake_chat)
    res = actions.narrate_actions(cid, dz_id)
    assert res["narrated"] == 1 and res["narrated_sessions"] == 1
    items2 = actions.get_actions(cid)
    assert items2[0]["llm_title"] == "Installer was executed by bob"
    assert items2[0]["llm_summary"] == "A natural sentence."
    detail = actions.get_action_detail(cid, aid)
    assert detail["llm_title"] == "Installer was executed by bob"
    sess = actions.get_action_sessions(cid)
    assert sess and sess[0]["llm_suspicious"] == ["Bob executed an installer"]
    assert sess[0]["llm_benign"] == ["User logged on"]
    assert sess[0]["narrated"] is True
    assert sess[0]["actions"][0]["llm_title"] == "Installer was executed by bob"

    monkeypatch.setattr(config, "ACTION_TIMELINE_CASES", {cid})
    client = TestClient(app)
    page = client.get(f"/cases/{cid}/actions")
    assert page.status_code == 200
    assert "Narrate actions" in page.text
    st = client.get(f"/api/cases/{cid}/actions/status").json()
    assert st["narrated"] >= 1 and st["narrated_sessions"] >= 1
    ss = client.get(f"/api/cases/{cid}/action-sessions").json()
    assert ss["sessions"][0]["llm_suspicious"] == ["Bob executed an installer"]
    assert ss["sessions"][0]["llm_benign"] == ["User logged on"]


def test_chat_threads_agent_tools_and_overview_findings(monkeypatch):
    from fastapi.testclient import TestClient
    from app import agent, chat, worker
    from app.main import app

    cid, dz_id = db.create_case("Chat test", "Investigate data exfiltration")
    timeline.insert_events(cid, [
        {"timestamp": "2025-11-25T09:00:00Z", "source": "evtx", "host": "HOST1",
         "user": "alice", "event_id": "4624", "level": "info", "message": "logon", "raw": "{}"},
    ], tool="plaso", artifact_id=1, run_id=1, dropzone_id=dz_id)

    state = {"calls": 0, "tool_names": []}

    def fake_chat(case_id, messages, tools=None, model=None, max_tokens=8192):
        state["calls"] += 1
        state["tool_names"] = [((t.get("function") or {}).get("name")) for t in (tools or [])]
        if state["calls"] == 1:
            assert "add_chat_finding" in state["tool_names"]
            assert "add_finding" not in state["tool_names"]
            args = {"sql": "SELECT COUNT(*) AS c FROM events"}
            msg = {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "sql_query", "arguments": json.dumps(args)}}]}
        elif state["calls"] == 2:
            assert any(m.get("role") == "tool" and "row_count" in str(m.get("content")) for m in messages)
            args = {"title": "Possible data exfil", "severity": "high",
                    "description": "A test chat finding", "rationale": "event 1", "event_ids": [1]}
            msg = {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_2", "type": "function",
                 "function": {"name": "add_chat_finding", "arguments": json.dumps(args)}}]}
        else:
            msg = {"role": "assistant",
                   "content": "## Result\n\n- No clear signs of data exfiltration in this synthetic test."}
        return {"choices": [{"message": msg}]}

    monkeypatch.setattr(agent.llm, "chat", fake_chat)
    client = TestClient(app)
    page = client.get(f"/cases/{cid}/chat")
    assert page.status_code == 200 and 'class="chat-shell"' in page.text

    c1 = client.post(f"/api/cases/{cid}/chats", json={"title": "New chat"}).json()["id"]
    c2 = client.post(f"/api/cases/{cid}/chats", json={"title": "Second chat"}).json()["id"]
    chats = client.get(f"/api/cases/{cid}/chats").json()
    assert chats["total"] == 2 and {c["id"] for c in chats["chats"]} == {c1, c2}

    sent = client.post(f"/api/cases/{cid}/chats/{c1}/messages",
                       json={"content": "Are there signs of data exfil?"})
    assert sent.status_code == 200
    sent = sent.json()
    assert sent["title"] == "Are there signs of data exfil?"
    job = db.one("SELECT * FROM jobs WHERE id=?", (sent["job_id"],))
    assert job["type"] == "chat_turn" and json.loads(job["payload_json"])["chat_id"] == c1
    assert worker.run_once() is True

    detail = client.get(f"/api/cases/{cid}/chats/{c1}").json()
    assert detail["busy"] is False
    roles = [m["role"] for m in detail["messages"]]
    assert roles == ["user", "assistant"]
    assistant = detail["messages"][1]
    assert "no clear signs" in assistant["content"].lower()
    assert "<h2>Result</h2>" in assistant["content_html"] and "<li>" in assistant["content_html"]
    trace_names = [t["name"] for t in assistant["extra"]["trace"]]
    assert "sql_query" in trace_names and "add_chat_finding" in trace_names
    assert len(detail["live_trace"]) == 2
    assert {t["name"] for t in detail["live_trace"]} == {"sql_query", "add_chat_finding"}
    assert all(t["status"] == "done" for t in detail["live_trace"])
    assert len(detail["findings"]) == 1
    assert detail["findings"][0]["title"] == "Possible data exfil"
    assert detail["findings"][0]["severity"] == "high"

    overview = client.get(f"/cases/{cid}?tab=overview").text
    assert "Chat findings (1)" in overview and "Possible data exfil" in overview
    assert f"/cases/{cid}/chat?chat={c1}" in overview

    assert client.delete(f"/api/cases/{cid}/chats/{c2}").status_code == 200
    assert client.get(f"/api/cases/{cid}/chats").json()["total"] == 1


def test_chat_forces_final_answer_at_step_limit(monkeypatch):
    from app import agent, chat, config

    cid, dz_id = db.create_case("Chat limit test", "test")
    ts = db.now()
    chat_id = db.execute("INSERT INTO chats(case_id,title,created_at,updated_at) VALUES(?,?,?,?)",
                         (cid, "Limit chat", ts, ts))
    db.execute(
        "INSERT INTO chat_messages(chat_id,case_id,role,content,extra_json,created_at) VALUES(?,?,?,?,?,?)",
        (chat_id, cid, "user", "Do a broad investigation", "{}", ts),
    )
    monkeypatch.setattr(config, "CHAT_MAX_STEPS", 2)
    calls = []

    def fake_chat(case_id, messages, tools=None, model=None, max_tokens=8192):
        calls.append({"has_tools": bool(tools), "last": str(messages[-1].get("content") or "")})
        if tools:
            return {"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_limit", "type": "function",
                 "function": {"name": "sql_query", "arguments": json.dumps({"sql": "SELECT COUNT(*) AS c FROM events"})}}
            ]}}]}
        return {"choices": [{"message": {"role": "assistant", "content": "Final answer with evidence gathered."}}]}

    monkeypatch.setattr(agent.llm, "chat", fake_chat)
    final = chat.run_chat_turn(chat_id)
    assert "Final answer" in final and "step limit" not in final
    assert calls and calls[-1]["has_tools"] is False
    assert "do not call any tools" in calls[-1]["last"].lower()


def test_image_extension_classification(tmp_path):
    for name in (
        "disk.ext4", "disk.ext3", "disk.xfs", "disk.btrfs", "disk.raw", "disk.dd",
        "disk.img", "disk.vhd", "disk.vhdx", "disk.vmdk", "disk.qcow2", "disk.iso",
        "image.e01", "image.ex01", "image.ad1", "image.aff4",
    ):
        assert classify.classify(str(tmp_path / name), name) == "disk_image", name
    assert classify.classify(str(tmp_path / "disk.ext4.gz"), "disk.ext4.gz") == "archive"
    assert classify.classify(str(tmp_path / "disk.tar.gz"), "disk.tar.gz") == "archive"
    raw_bin = tmp_path / "raw.bin"
    raw_bin.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 64)
    assert classify.classify(raw_bin, "raw.bin") == "disk_image"
    trace = tmp_path / "trace.etl.001"
    trace.write_bytes(b"not a disk image")
    assert classify.classify(trace, "trace.etl.001") != "disk_image"


def test_evidence_units_scope_and_process_graph(tmp_path):
    cid, dz_id = db.create_case("Evidence units", "scope test")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    csv_p = ev / "Security.evtx"
    csv_p.write_text("timestamp,user\n2026-01-01T00:00:00Z,alice\n", encoding="utf-8")
    img_p = ev / "disk.ext4"
    img_p.write_bytes(b"placeholder")
    a_csv = runner.register_artifact(cid, dz_id, dz_dir, csv_p)
    a_img = runner.register_artifact(cid, dz_id, dz_dir, img_p)
    assert a_csv["evidence_id"] == a_csv["id"]
    assert a_img["evidence_id"] == a_img["id"]
    assert {r["id"] for r in db.list_evidence_roots(cid, dz_id)} == {a_csv["id"], a_img["id"]}

    child_dir = dz_dir / "output" / "run_99" / "extracted"
    child_dir.mkdir(parents=True, exist_ok=True)
    child = child_dir / "child.txt"
    child.write_text("derived", encoding="utf-8")
    a_child = runner.register_artifact(
        cid, dz_id, dz_dir, child, parent_id=a_img["id"], source="run:99",
        rel_path=str(child.relative_to(dz_dir)),
    )
    assert a_child["evidence_id"] == a_img["id"]

    manifest = runner.load_manifest("thor-lite")
    with pytest.raises(runner.RunnerError):
        runner._resolve_scope(dz_dir, manifest, "thor-lite", cid, dz_id, [], None)
    scope_host, eid, _ = runner._resolve_scope(
        dz_dir, manifest, "thor-lite", cid, dz_id, [], a_img["id"]
    )
    assert eid == a_img["id"] and scope_host == img_p.resolve()

    db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,"
        "started_at,ended_at,duration_s) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, a_csv["evidence_id"], "ingest", None, "chainsaw", "{}", "[]", "done",
         db.now(), db.now(), 1.0),
    )

    from app import process_graph
    graph = process_graph.build_process_graph(cid)
    assert "Evidence unit #" in graph
    assert "Optional: THOR Lite" in graph
    assert 'subgraph INGEST["1. Ingest by evidence"]' in graph
    assert "subgraph P1" not in graph and "subgraph P2" not in graph
    lines = graph.splitlines()
    group_starts = [i for i, line in enumerate(lines) if line.strip().startswith("subgraph EVG_")]
    assert len(group_starts) == 2
    csv_group = next(
        i for i, line in enumerate(lines)
        if line.strip().startswith("subgraph EVG_") and "Security.evtx" in line
    )
    csv_end = next(
        i for i in range(csv_group + 1, len(lines))
        if lines[i] == "        end"
    )
    csv_block = "\n".join(lines[csv_group:csv_end])
    assert "Evidence unit #" in csv_block
    assert "chainsaw" in csv_block
    chain_line = next(line for line in lines[csv_group:csv_end] if "chainsaw" in line)
    assert chain_line.startswith("            ")


def test_per_evidence_ingest_routing(monkeypatch, tmp_path):
    cid, dz_id = db.create_case("Per evidence routing", "routing")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    csv_p = ev / "records.csv"
    csv_p.write_text("timestamp,user\n2026-01-01T00:00:00Z,alice\n", encoding="utf-8")
    img_p = ev / "disk.ext4"
    img_p.write_bytes(b"placeholder")
    arc_p = ev / "collection.7z"
    arc_p.write_bytes(b"placeholder")
    a_csv = runner.register_artifact(cid, dz_id, dz_dir, csv_p)
    a_img = runner.register_artifact(cid, dz_id, dz_dir, img_p)
    a_arc = runner.register_artifact(cid, dz_id, dz_dir, arc_p)

    rid = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,started_at,ended_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, a_arc["evidence_id"], "ingest", None, "7z", "{}", json.dumps([a_arc["id"]]), "done", db.now(), db.now()),
    )
    extracted = dz_dir / "output" / f"run_{rid}" / "extracted"
    (extracted / "Windows" / "System32" / "winevt" / "Logs").mkdir(parents=True, exist_ok=True)
    evtx = extracted / "Windows" / "System32" / "winevt" / "Logs" / "Security.evtx"
    evtx.write_bytes(b"fake evtx")
    a_evtx = runner.register_artifact(
        cid, dz_id, dz_dir, evtx, source=f"run:{rid}", parent_id=a_arc["id"],
        rel_path=str(evtx.relative_to(dz_dir)),
    )
    assert a_evtx["evidence_id"] == a_arc["id"]
    assert a_evtx["kind"] == "evtx"

    calls = []
    pending = {}
    next_id = [500]

    def fake_submit(tool, params=None, input_artifact_ids=None, origin="manual", case_id=None, dropzone_id=None, evidence_id=None, scope_path=None):
        next_id[0] += 1
        rid = next_id[0]
        calls.append({
            "tool": tool, "params": params or {}, "inputs": list(input_artifact_ids or []),
            "evidence_id": evidence_id, "scope_path": Path(scope_path) if scope_path else None,
            "origin": origin,
        })
        pending[rid] = {"status": "done", "run_id": rid, "outputs": []}
        return rid

    def fake_execute(run_id, worker_id="inline"):
        return pending[run_id]

    monkeypatch.setattr(config, "TOOL_INLINE", True)
    monkeypatch.setattr(ingest.runner, "submit_tool", fake_submit)
    monkeypatch.setattr(ingest.runner, "execute_queued_run", fake_execute)
    monkeypatch.setattr(ingest.runner, "image_available", lambda image: True)
    for flag in ("DISSECT_INGEST", "DISSECT_BUNDLE_INGEST", "PLASO_INGEST", "THOR_INGEST"):
        monkeypatch.setattr(config, flag, True)
    normalized = []
    monkeypatch.setattr(ingest, "_normalize_unit_runs", lambda case_id, dz_id, eid: normalized.append(eid) or 0)

    ingest.ingest_dropzone(cid, dz_id)
    assert set(normalized) == {a_csv["evidence_id"], a_img["evidence_id"], a_arc["evidence_id"]}

    by_ev = {}
    for c in calls:
        by_ev.setdefault(c["evidence_id"], []).append(c)

    assert a_csv["evidence_id"] not in by_ev
    img_calls = by_ev[a_img["evidence_id"]]
    assert [c["tool"] for c in img_calls] == ["dissect-fs", "plaso", "dissect-fs", "thor-lite"]
    assert all(c["inputs"] == [a_img["id"]] for c in img_calls)
    assert img_calls[2]["params"].get("operation") == "extract-all"
    assert img_calls[3]["tool"] == "thor-lite" and img_calls[3]["inputs"] == [a_img["id"]]

    arc_calls = by_ev[a_arc["evidence_id"]]
    tools = [c["tool"] for c in arc_calls]
    assert tools[0] == "dissect-fs"
    for expected in ("chainsaw", "hayabusa", "dissect-bundle", "plaso", "thor-lite"):
        assert expected in tools
    assert all(c["scope_path"] == extracted.resolve() for c in arc_calls if c["tool"] != "dissect-fs")
    assert db.get_case(cid)["status"] == "ready"


def test_e01_auto_evtx_and_optional_thor(monkeypatch):
    cid, dz_id = db.create_case("E01 routing", "e01")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    img_p = ev / "host.E01"
    img_p.write_bytes(b"placeholder e01")
    a_img = runner.register_artifact(cid, dz_id, dz_dir, img_p)
    tree_path = dz_dir / "output" / "fake_tree.json"
    tree_path.parent.mkdir(parents=True, exist_ok=True)
    tree_path.write_text(json.dumps({"os_guess": "windows", "has_windows_evtx": True}), encoding="utf-8")
    extract_dir = dz_dir / "output" / "run_999" / "extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)

    calls = []
    pending = {}
    next_id = [700]

    def fake_submit(tool, params=None, input_artifact_ids=None, origin="manual", case_id=None, dropzone_id=None, evidence_id=None, scope_path=None):
        params = params or {}
        next_id[0] += 1
        rid = next_id[0]
        calls.append({"tool": tool, "params": params, "inputs": list(input_artifact_ids or []),
                      "evidence_id": evidence_id, "scope_path": Path(scope_path) if scope_path else None})
        if tool == "dissect-fs" and params.get("operation") == "tree":
            pending[rid] = {"status": "done", "run_id": 1, "outputs": [{"name": "tree.json", "path": "output/fake_tree.json"}]}
        elif tool == "dissect-fs" and params.get("operation") == "extract":
            pending[rid] = {"status": "done", "run_id": 999, "outputs": [{"name": "Security.evtx"}]}
        else:
            pending[rid] = {"status": "done", "run_id": rid, "outputs": []}
        return rid

    def fake_execute(run_id, worker_id="inline"):
        return pending[run_id]

    monkeypatch.setattr(config, "TOOL_INLINE", True)
    monkeypatch.setattr(ingest.runner, "submit_tool", fake_submit)
    monkeypatch.setattr(ingest.runner, "execute_queued_run", fake_execute)
    monkeypatch.setattr(ingest.runner, "image_available", lambda image: True)
    for flag in ("DISSECT_INGEST", "DISSECT_BUNDLE_INGEST", "PLASO_INGEST", "THOR_INGEST"):
        monkeypatch.setattr(config, flag, True)
    ingest.ingest_dropzone(cid, dz_id)
    tools_ops = [(c["tool"], c["params"].get("operation")) for c in calls]
    assert ("dissect-fs", "tree") in tools_ops
    assert ("dissect-bundle", None) in tools_ops
    assert ("dissect-fs", "extract") in tools_ops
    assert any(t == "chainsaw" for t, _ in tools_ops)
    assert any(t == "hayabusa" for t, _ in tools_ops)
    assert any(t == "plaso" for t, _ in tools_ops)
    assert any(t == "thor-lite" for t, _ in tools_ops)
    assert ("dissect-fs", "extract-all") in tools_ops
    assert all(c["evidence_id"] == a_img["evidence_id"] for c in calls)
    evtx_tools = [c for c in calls if c["tool"] in ("chainsaw", "hayabusa")]
    assert all(c["scope_path"] == extract_dir.resolve() for c in evtx_tools)


def test_auto_analyze_checkbox_and_worker_enqueue(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from app import worker

    client = TestClient(app)
    # Unchecked checkbox: hidden submitted marker is present, checkbox value absent.
    r = client.post(
        "/cases/new",
        data={"title": "No auto analysis", "statement": "", "auto_analyze_submitted": "1", "analysis_max_steps": "90"},
        follow_redirects=False,
    )
    assert r.status_code in (303, 307)
    cid = db.one("SELECT id FROM cases ORDER BY id DESC LIMIT 1")["id"]
    assert db.get_case(cid)["analysis_max_steps"] == 90
    ingest_job = db.one("SELECT * FROM jobs WHERE case_id=? AND type='ingest'", (cid,))
    ingest_payload = json.loads(ingest_job["payload_json"])
    assert ingest_payload.get("auto_analyze") is False
    assert ingest_payload.get("analysis_max_steps") == 90

    def fake_ingest(case_id, dz_id):
        db.update_case(case_id, status="ready")

    monkeypatch.setattr(worker.ingest, "ingest_dropzone", fake_ingest)
    worker.process_job(ingest_job)
    assert db.one("SELECT id FROM jobs WHERE case_id=? AND type='analysis'", (cid,)) is None

    cid2, dz2 = db.create_case("Auto analysis", "", analysis_max_steps=75)
    assert db.get_case(cid2)["analysis_max_steps"] == 75
    jid = db.enqueue_job(cid2, dz2, "ingest", {"auto_analyze": True, "analysis_max_steps": 75})
    job = db.one("SELECT * FROM jobs WHERE id=?", (jid,))
    worker.process_job(job)
    analysis = db.one("SELECT * FROM jobs WHERE case_id=? AND type='analysis'", (cid2,))
    assert analysis is not None and analysis["status"] == "queued"
    assert json.loads(analysis["payload_json"]).get("max_steps") == 75


def test_suggested_analysis_steps_formula():
    assert config.suggested_analysis_steps(0) == 45
    assert config.suggested_analysis_steps(1) == 45
    assert config.suggested_analysis_steps(2) == 55
    assert config.suggested_analysis_steps(3) == 65
    assert config.suggested_analysis_steps(6) == 95
    assert config.suggested_analysis_steps(7) == 100
    assert config.suggested_analysis_steps(100) == 100


def test_reconcile_interrupted_runs_marks_stale_run_error():
    from app import worker
    cid, dz_id = db.create_case("Interrupted run", "test")
    rid = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,job_id,tool,params_json,inputs_json,status,started_at) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, "agent", None, "cyberchef", "{}", "[]", "running", db.now()),
    )
    n = worker.reconcile_interrupted_runs(kill_containers=False)
    assert n >= 1
    run = db.one("SELECT status,error,ended_at,duration_s FROM runs WHERE id=?", (rid,))
    assert run["status"] == "error"
    assert "Interrupted: worker restarted" in run["error"]
    assert run["ended_at"] and run["duration_s"] is not None


def test_normalize_unit_runs_calls_supported_tools(monkeypatch):
    cid, dz_id = db.create_case("Normalize selection", "test")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    root = ev / "collection.7z"
    root.write_bytes(b"dummy")
    a_root = runner.register_artifact(cid, dz_id, dz_dir, root)
    eid = a_root["evidence_id"]
    other = db.execute(
        "INSERT INTO artifacts(case_id,dropzone_id,path,name,kind,sha256,size,source,parent_id,evidence_id,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, "evidence/other.7z", "other.7z", "archive", "", 1, "upload", None, None, db.now()),
    )
    db.execute("UPDATE artifacts SET evidence_id=? WHERE id=?", (other, other))
    wanted = []
    for tool in ("chainsaw", "hayabusa", "plaso", "thor-lite"):
        rid = db.execute(
            "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,started_at,ended_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (cid, dz_id, eid, "ingest", None, tool, "{}", "[]", "done", db.now(), db.now()),
        )
        wanted.append(rid)
    # Error run and other-evidence run must not be normalized here.
    db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,started_at,ended_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, eid, "ingest", None, "chainsaw", "{}", "[]", "error", db.now(), db.now()),
    )
    db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,started_at,ended_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, other, "ingest", None, "plaso", "{}", "[]", "done", db.now(), db.now()),
    )
    seen = []
    monkeypatch.setattr(ingest, "normalize_run", lambda run: seen.append(run["id"]) or 1)
    n = ingest._normalize_unit_runs(cid, dz_id, eid)
    assert n == 4 and seen == wanted


def test_normalize_unit_runs_inserts_chainsaw_timeline_event():
    cid, dz_id = db.create_case("Normalize timeline", "test")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    root = ev / "collection.7z"
    root.write_bytes(b"dummy")
    a_root = runner.register_artifact(cid, dz_id, dz_dir, root)
    eid = a_root["evidence_id"]
    rid = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,started_at,ended_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, eid, "ingest", None, "chainsaw", "{}", "[]", "done", db.now(), db.now()),
    )
    out = dz_dir / "output" / f"run_{rid}" / "chainsaw.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "timestamp": "2025-11-25T09:00:00Z",
        "computer": "HOST1",
        "detection": {"name": "Normalized Test Rule", "level": "high"},
        "event": {"EventID": 4688, "EventData": {"TargetUserName": "alice"}},
    }) + "\n", encoding="utf-8")
    out_art = runner.register_artifact(cid, dz_id, dz_dir, out, source=f"run:{rid}", parent_id=a_root["id"],
                                       rel_path=str(out.relative_to(dz_dir)))
    db.execute("INSERT INTO run_outputs(run_id,artifact_id) VALUES(?,?)", (rid, out_art["id"]))
    n = ingest._normalize_unit_runs(cid, dz_id, eid)
    assert n == 1
    rows = timeline.run_sql(cid, "SELECT tool, source, host, user, event_id, level, message FROM events")
    assert rows["rows"] == [["chainsaw", "chainsaw", "HOST1", "alice", "4688", "high", "Normalized Test Rule | {\"TargetUserName\": \"alice\"}"]]
    # Idempotent on second pass.
    assert ingest._normalize_unit_runs(cid, dz_id, eid) == 0


def test_staged_upload_auto_upload_and_create_case():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    up = client.post(
        "/cases/new/uploads",
        files={"file": ("staged evidence.txt", b"staged-payload", "text/plain")},
    )
    assert up.status_code == 200, up.text
    data = up.json()
    assert data["id"] and data["filename"] == "staged evidence.txt"
    assert data["size"] == len(b"staged-payload") and data["duration_s"] >= 0
    upload_id = data["id"]
    staged_dir = config.DATA / "upload_staging" / upload_id
    assert staged_dir.is_dir()

    resp = client.post(
        "/cases/new",
        data={
            "title": "Staged upload case",
            "statement": "inspect staged file",
            "staged_upload_ids": upload_id,
            "auto_analyze_submitted": "1",
        },
        follow_redirects=False,
    )
    assert resp.status_code in (303, 307), resp.text
    cid = db.one("SELECT id FROM cases ORDER BY id DESC LIMIT 1")["id"]
    art = db.one("SELECT * FROM artifacts WHERE case_id=? AND source='upload'", (cid,))
    assert art["name"] == "staged evidence.txt" and art["evidence_id"] == art["id"]
    assert (db.dropzone_dir(cid, "dz-001") / art["path"]).read_bytes() == b"staged-payload"
    assert not staged_dir.exists()

    # Discarded/missing staged ids must not create a case.
    bad = client.post(
        "/cases/new",
        data={"title": "Bad staged", "staged_upload_ids": upload_id},
        follow_redirects=False,
    )
    assert bad.status_code == 400
    assert db.one("SELECT id FROM cases WHERE title='Bad staged'") is None

    up2 = client.post(
        "/cases/new/uploads",
        files={"file": ("discard-me.bin", b"x", "application/octet-stream")},
    ).json()
    door = client.delete(f"/cases/new/uploads/{up2['id']}")
    assert door.status_code == 200 and door.json()["deleted"] is True
    assert not (config.DATA / "upload_staging" / up2["id"]).exists()


def test_analysis_status_waits_for_sessions_and_survives_summary_error(monkeypatch):
    cid, dz_id = db.create_case("Analysis state", "test")
    seen = []

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192):
        if messages and "DFIR report writer" in str(messages[0].get("content", "")):
            raise RuntimeError("summary model unavailable")
        return {"choices": [{"message": {"role": "assistant", "content": "Draft analysis summary."}}]}

    def fake_build(case_id_arg, dz_arg):
        seen.append((case_id_arg, dz_arg, db.get_case(cid)["status"]))
        return 0

    monkeypatch.setattr(agent, "chat", fake_chat)
    monkeypatch.setattr(agent.timeline, "build_sessions", fake_build)
    summary = agent.run_analysis(cid, dz_id)
    assert summary == "Draft analysis summary."
    assert seen == [(cid, dz_id, "analyzing")]
    case = db.get_case(cid)
    assert case["status"] == "analyzed" and case["summary"] == "Draft analysis summary."


def test_summary_stage_retries_and_strips_preamble(monkeypatch):
    cid, dz_id = db.create_case("Summary retry", "test")
    summary_calls = []

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192):
        if messages and "DFIR report writer" in str(messages[0].get("content", "")):
            summary_calls.append(model)
            if len(summary_calls) == 1:
                raise RuntimeError("summary gateway 502")
            return {"choices": [{"message": {"role": "assistant", "content":
                    "Here is the report.\n\n## Overview\nConcrete summary."}}]}
        return {"choices": [{"message": {"role": "assistant", "content": "Raw draft."}}]}

    monkeypatch.setattr(agent, "chat", fake_chat)
    out = agent.run_analysis(cid, dz_id)
    assert len(summary_calls) == 2
    assert out == "## Overview\nConcrete summary."
    assert db.get_case(cid)["summary"] == out
    rows = db.query(
        "SELECT extra_json FROM agent_messages WHERE case_id=? AND role='assistant' ORDER BY id DESC",
        (cid,),
    )
    final = next(json.loads(r["extra_json"]) for r in rows if json.loads(r["extra_json"]).get("final"))
    assert final["summary_stage"] == "ok" and final["summary_attempts"] == 2
    assert final["draft"] == "Raw draft."


def test_summary_stage_failure_falls_back_to_cleaned_draft(monkeypatch, caplog):
    cid, dz_id = db.create_case("Summary fallback", "test")
    draft = "Here is my summary.\n\n## Overview\nDraft facts.\n\n### Confidence & gaps\n- Low"
    summary_calls = []

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192):
        if messages and "DFIR report writer" in str(messages[0].get("content", "")):
            summary_calls.append(model)
            raise RuntimeError("summary gateway down")
        return {"choices": [{"message": {"role": "assistant", "content": draft}}]}

    monkeypatch.setattr(agent, "chat", fake_chat)
    with caplog.at_level(logging.WARNING):
        out = agent.run_analysis(cid, dz_id)
    assert len(summary_calls) == 2
    assert out == "## Overview\nDraft facts.\n\n### Confidence & gaps\n- Low"
    assert db.get_case(cid)["summary"] == out
    rows = db.query(
        "SELECT extra_json FROM agent_messages WHERE case_id=? AND role='assistant' ORDER BY id DESC",
        (cid,),
    )
    final = next(json.loads(r["extra_json"]) for r in rows if json.loads(r["extra_json"]).get("final"))
    assert final["summary_stage"] == "failed"
    assert final["summary_attempts"] == 2
    assert "RuntimeError: summary gateway down" in final["summary_error"]
    assert final["draft"] == draft
    assert sum("summary stage attempt" in r.getMessage() for r in caplog.records) == 2


def test_strip_summary_preamble_keeps_headingless_text():
    assert agent._strip_summary_preamble("Here you go.\n\n## Overview\nOk") == "## Overview\nOk"
    assert agent._strip_summary_preamble("Plain headingless summary") == "Plain headingless summary"


def test_worker_analysis_success_guarantees_analyzed_state(monkeypatch):
    from app import worker
    cid, dz_id = db.create_case("Worker success", "test")
    db.update_case(cid, status="analyzing")
    jid = db.enqueue_job(cid, dz_id, "analysis")
    monkeypatch.setattr(worker.agent, "run_analysis", lambda *a, **k: "done")
    assert worker.run_once() is True
    job = db.one("SELECT * FROM jobs WHERE id=?", (jid,))
    assert job["status"] == "done" and job["error"] is None
    assert db.get_case(cid)["status"] == "analyzed"


def test_worker_analysis_failure_sets_error_state(monkeypatch):
    from app import worker
    cid, dz_id = db.create_case("Worker failure", "test")
    db.update_case(cid, status="analyzing")
    jid = db.enqueue_job(cid, dz_id, "analysis")

    def boom(*args, **kwargs):
        raise RuntimeError("analysis failed")

    monkeypatch.setattr(worker.agent, "run_analysis", boom)
    assert worker.run_once() is True
    job = db.one("SELECT * FROM jobs WHERE id=?", (jid,))
    assert job["status"] == "error" and "analysis failed" in job["error"]
    assert db.get_case(cid)["status"] == "error"


def test_case_context_note_endpoint_and_overview():
    from fastapi.testclient import TestClient
    from app.main import app

    cid, dz_id = db.create_case("Context UI", "test context")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    f = ev / "collection.zip"
    f.write_bytes(b"zip placeholder")
    root = runner.register_artifact(cid, dz_id, dz_dir, f)
    client = TestClient(app)
    page = client.get(f"/cases/{cid}?tab=overview")
    assert page.status_code == 200
    assert "Analyst context (0)" in page.text and 'id="context-note"' in page.text
    assert f"Evidence #{root['id']} — collection.zip" in page.text

    r = client.post(
        f"/cases/{cid}/context",
        data={"note": "The ZIP password is swordfish.", "evidence_id": str(root["id"])},
        follow_redirects=False,
    )
    assert r.status_code in (303, 307)
    notes = db.list_context_notes(cid)
    assert len(notes) == 1 and notes[0]["evidence_id"] == root["id"]
    assert notes[0]["evidence_name"] == "collection.zip"
    page2 = client.get(f"/cases/{cid}?tab=overview")
    assert "The ZIP password is swordfish." in page2.text
    assert f"Evidence #{root['id']} · collection.zip" in page2.text

    assert client.post(f"/cases/{cid}/context", data={"note": "  "}).status_code == 400
    assert client.post(
        f"/cases/{cid}/context", data={"note": "bad", "evidence_id": "999999"}
    ).status_code == 400


def test_analysis_delivers_live_injected_context_between_steps(monkeypatch):
    cid, dz_id = db.create_case("Live context", "test live notes")
    calls = []

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192):
        is_summary = bool(messages and "DFIR report writer" in str(messages[0].get("content", "")))
        calls.append((model, [dict(m) for m in messages], is_summary))
        if is_summary:
            return {"choices": [{"message": {"role": "assistant", "content": "Final summary."}}]}
        agent_turns = [c for c in calls if not c[2]]
        if len(agent_turns) == 1:
            db.add_context_note(case_id, "The ZIP password is swordfish.")
            return {"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
                {"id": "ctx1", "type": "function", "function": {"name": "list_evidence", "arguments": "{}"}},
            ]}}]}
        return {"choices": [{"message": {"role": "assistant", "content": "Draft with context."}}]}

    monkeypatch.setattr(agent, "chat", fake_chat)
    summary = agent.run_analysis(cid, dz_id)
    assert summary == "Final summary."
    assert len(calls) >= 3
    second_agent_msgs = calls[1][1]
    assert any(
        m.get("role") == "user" and "swordfish" in str(m.get("content", ""))
        and "Analyst-injected context received during analysis" in str(m.get("content", ""))
        for m in second_agent_msgs
    )
    rows = db.query("SELECT role, content, extra_json FROM agent_messages WHERE case_id=? ORDER BY id", (cid,))
    assert any("swordfish" in (r["content"] or "") for r in rows)
    assert any("injected_context_id" in (r["extra_json"] or "") for r in rows)
    assert db.get_case(cid)["status"] == "analyzed"
    ctx = agent._context_text(db.get_case(cid), [db.get_dropzone(dz_id)], db.get_dropzone(dz_id))
    assert "The ZIP password is swordfish." in ctx


def test_thor_label_parameterized_ui_and_prompt(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main

    cid, dz_id = db.create_case("THOR label", "label test")
    monkeypatch.setattr(config, "THOR_LABEL", "THOR")
    monkeypatch.setitem(main.templates.env.globals, "thor_label", "THOR")
    assert runner._action_summary("thor-lite", {"name": "thor-lite"}, {}, []) == \
        "Scan evidence tree with THOR (YARA/IOC/signature scanner)"
    assert "- THOR is a tree/filesystem scanner" in agent._system_prompt("ctx")
    page = TestClient(main.app).get("/tools")
    assert page.status_code == 200
    assert "<strong class=\"mono\">THOR</strong>" in page.text
    assert "tool id: thor-lite" in page.text
    wrap = Path(__file__).resolve().parents[1] / "tools/thor-lite/thor_wrap.sh"
    txt = wrap.read_text()
    assert "/opt/thor/thor-linux-64" in txt and "/opt/thor/thor-lite-linux-64" in txt


def _minimal_pdf(text):
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode()
    for off in offsets[1:]:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def test_document_extraction_pdf_office_email(monkeypatch):
    import io
    import sys
    import types
    import docx
    from email.message import EmailMessage
    import pptx

    cid, dz_id = db.create_case("Doc extraction", "documents")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)

    (ev / "report.pdf").write_bytes(_minimal_pdf("Hello PDF"))
    doc = docx.Document()
    doc.add_paragraph("DOCX secret text")
    doc.save(ev / "report.docx")
    prs = pptx.Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    box = slide.shapes.add_textbox(0, 0, 400, 100)
    box.text_frame.text = "PPTX slide text"
    prs.save(ev / "slides.pptx")

    from zipfile import ZipFile
    odt_xml = """<?xml version="1.0"?><office:document-content
      xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
      xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
      <office:body><office:text><text:p>ODT sample text</text:p></office:text></office:body>
    </office:document-content>"""
    with ZipFile(ev / "letter.odt", "w") as z:
        z.writestr("content.xml", odt_xml)
    odp_xml = """<?xml version="1.0"?><office:document-content
      xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
      xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
      xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0">
      <office:body><office:presentation><draw:page><text:p>ODP slide text</text:p></draw:page></office:presentation></office:body>
    </office:document-content>"""
    with ZipFile(ev / "deck.odp", "w") as z:
        z.writestr("content.xml", odp_xml)

    msg = EmailMessage()
    msg["From"] = "alice@example.com"
    msg["To"] = "bob@example.com"
    msg["Subject"] = "EML Test Subject"
    msg.set_content("EML body text")
    msg.add_attachment(b"EML attachment payload", maintype="text", subtype="plain", filename="mail-attachment.txt")
    (ev / "mail.eml").write_bytes(msg.as_bytes())

    class FakeAttachment:
        longFilename = "msg-attachment.bin"
        shortFilename = "msg-attachment.bin"
        data = b"MSG attachment payload"

    class FakeMsg:
        sender = "sender@example.com"
        to = "recipient@example.com"
        cc = None
        bcc = None
        subject = "MSG Test Subject"
        date = "2026-01-01"
        messageId = "<msg1@example.com>"
        body = "MSG body text"
        htmlBody = None
        attachments = [FakeAttachment()]
        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "extract_msg", types.SimpleNamespace(Message=lambda path: FakeMsg()))
    (ev / "outlook.msg").write_bytes(b"dummy msg bytes")

    for p in ev.iterdir():
        runner.register_artifact(cid, dz_id, dz_dir, p)
    ingest.normalize_content(cid, dz_id)
    arts = db.query("SELECT * FROM artifacts WHERE case_id=? AND source='document' ORDER BY id", (cid,))
    texts = {}
    attachments = {}
    for a in arts:
        data = (dz_dir / a["path"]).read_bytes()
        if a["parent_id"]:
            parent = db.get_artifact(a["parent_id"])
            if a["kind"] == "text" and a["name"].endswith(".txt") and not a["path"].split("/")[-2:-1] == ["attachments"]:
                texts[parent["name"]] = data.decode("utf-8", errors="replace")
            else:
                attachments[(parent["name"], a["name"])] = data
    assert "Hello PDF" in texts["report.pdf"]
    assert "DOCX secret text" in texts["report.docx"]
    assert "PPTX slide text" in texts["slides.pptx"]
    assert "ODT sample text" in texts["letter.odt"]
    assert "ODP slide text" in texts["deck.odp"]
    assert "EML Test Subject" in texts["mail.eml"] and "EML body text" in texts["mail.eml"]
    assert attachments[("mail.eml", "mail-attachment.txt")] == b"EML attachment payload"
    assert "MSG Test Subject" in texts["outlook.msg"] and "MSG body text" in texts["outlook.msg"]
    assert attachments[("outlook.msg", "msg-attachment.bin")] == b"MSG attachment payload"


def test_llm_idle_timeout_retries_then_succeeds(monkeypatch):
    import httpx
    from app import llm

    monkeypatch.setattr(config, "llm_key", lambda: "test-key")
    monkeypatch.setattr(llm.time, "sleep", lambda _s: None)
    timeouts = []
    calls = []

    class FakeStream:
        status_code = 200
        headers = {"content-type": "text/event-stream"}
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def iter_lines(self):
            yield 'data: {"choices":[{"delta":{"content":"ok"}}]}'
            yield 'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}'
            yield "data: [DONE]"
        def read(self):
            return b""

    class FakeClient:
        def __init__(self, timeout=None):
            self.timeout = timeout
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def stream(self, method, url, headers=None, json=None):
            calls.append((url, json))
            timeouts.append(self.timeout)
            if len(calls) == 1:
                raise httpx.ReadTimeout("stalled")
            return FakeStream()

    monkeypatch.setattr(llm.httpx, "Client", FakeClient)
    res = llm.chat("case-x", [{"role": "user", "content": "hi"}], retries=3, idle_timeout=90)
    assert res["choices"][0]["message"]["content"] == "ok"
    assert len(calls) == 2
    assert timeouts[0].read == 90
    assert calls[1][1]["stream"] is True
    assert calls[1][1] == calls[0][1]

    class AlwaysTimeout(FakeClient):
        def stream(self, method, url, headers=None, json=None):
            calls.append((url, json))
            raise httpx.ReadTimeout("stalled")

    calls.clear()
    monkeypatch.setattr(llm.httpx, "Client", AlwaysTimeout)
    with pytest.raises(RuntimeError, match="idle timeout after 90s"):
        llm.chat("case-x", [{"role": "user", "content": "hi"}], retries=2, idle_timeout=90)
    assert len(calls) == 2


def test_llm_streaming_assembles_content_and_tool_call_deltas(monkeypatch):
    from app import llm
    monkeypatch.setattr(config, "llm_key", lambda: "test-key")
    seen = {}
    chunks = [
        {"choices": [{"delta": {"role": "assistant", "content": "Hel"}}]},
        {"choices": [{"delta": {"content": "lo"}}]},
        {"choices": [{"delta": {"tool_calls": [{
            "index": 0, "id": "call_1", "type": "function",
            "function": {"name": "sql_query", "arguments": '{"sql":'},
        }]}}]},
        {"choices": [{"delta": {"tool_calls": [{
            "index": 0, "function": {"arguments": ' "SELECT 1"}'},
        }]}}]},
        {"choices": [{"delta": {}, "finish_reason": "tool_calls"}], "usage": {"total_tokens": 12}},
    ]
    lines = [f"data: {json.dumps(c)}" for c in chunks] + ["data: [DONE]"]

    class StreamResp:
        status_code = 200
        headers = {"content-type": "text/event-stream"}
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def iter_lines(self):
            yield from lines

    class FakeClient:
        def __init__(self, *a, **k):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def stream(self, method, url, headers=None, json=None):
            seen["payload"] = json
            return StreamResp()

    monkeypatch.setattr(llm.httpx, "Client", FakeClient)
    tools = [{"type": "function", "function": {"name": "sql_query", "parameters": {}}}]
    res = llm.chat("case-x", [{"role": "user", "content": "hi"}], tools=tools, retries=1)
    assert seen["payload"]["stream"] is True
    msg = res["choices"][0]["message"]
    assert msg["content"] == "Hello"
    tc = msg["tool_calls"][0]
    assert tc["id"] == "call_1" and tc["function"]["name"] == "sql_query"
    assert json.loads(tc["function"]["arguments"]) == {"sql": "SELECT 1"}
    assert res["choices"][0]["finish_reason"] == "tool_calls"
    assert res["usage"] == {"total_tokens": 12}


def test_llm_stream_discards_partial_response_and_retries(monkeypatch):
    import httpx
    from app import llm
    monkeypatch.setattr(config, "llm_key", lambda: "test-key")
    monkeypatch.setattr(llm.time, "sleep", lambda _s: None)
    calls = []

    class BadStream:
        status_code = 200
        headers = {"content-type": "text/event-stream"}
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def iter_lines(self):
            yield 'data: {"choices":[{"delta":{"content":"PARTIAL"}}]}'
            raise httpx.ReadTimeout("stalled midstream")

    class GoodStream:
        status_code = 200
        headers = {"content-type": "text/event-stream"}
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def iter_lines(self):
            yield 'data: {"choices":[{"delta":{"content":"COMPLETE"}}]}'
            yield 'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}'
            yield "data: [DONE]"

    class FakeClient:
        def __init__(self, *a, **k):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def stream(self, *a, **k):
            calls.append(1)
            return BadStream() if len(calls) == 1 else GoodStream()

    monkeypatch.setattr(llm.httpx, "Client", FakeClient)
    res = llm.chat("case-x", [{"role": "user", "content": "hi"}], retries=2, idle_timeout=90)
    assert len(calls) == 2
    assert res["choices"][0]["message"]["content"] == "COMPLETE"


def test_case_header_analysis_hints_and_retry_button(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main

    cid, dz_id = db.create_case("Analysis UI hints", "hint test")
    ingest_id = db.enqueue_job(cid, dz_id, "ingest", {"auto_analyze": True})
    db.execute("UPDATE jobs SET status='done', started_at=?, ended_at=? WHERE id=?", (db.now(), db.now(), ingest_id))
    ctx = main._case_header_context(db.get_case(cid))
    assert ctx["analysis_button_label"] == "Analyze"
    assert ctx["analysis_button_disabled"] is False
    assert "Auto-analysis is enabled" in ctx["analysis_hint"]

    # Ingest active, auto-analysis enabled: button is clickable and queues analysis after ingest.
    cid2, dz2 = db.create_case("Analysis clickable during ingest", "")
    jid_ing = db.enqueue_job(cid2, dz2, "ingest", {"auto_analyze": True})
    db.execute("UPDATE jobs SET status='running', started_at=? WHERE id=?", (db.now(), jid_ing))
    db.update_case(cid2, status="ingesting")
    ctx2 = main._case_header_context(db.get_case(cid2))
    assert ctx2["analysis_button_label"] == "Analyze after ingest"
    assert ctx2["analysis_button_disabled"] is False
    assert "Auto-analysis is enabled" in ctx2["analysis_hint"]
    client = TestClient(main.app)
    r = client.post(f"/cases/{cid2}/analyze", follow_redirects=False)
    assert r.status_code in (303, 307)
    assert db.one("SELECT id FROM jobs WHERE case_id=? AND type='analysis'", (cid2,)) is not None

    # Active analysis disables button.
    ctx3 = main._case_header_context(db.get_case(cid2))
    assert ctx3["analysis_button_label"] == "Analyzing…"
    assert ctx3["analysis_button_disabled"] is True

    # Failed analysis shows complete-retry action and error hint.
    cid4, dz4 = db.create_case("Analysis failed UI", "")
    ji = db.enqueue_job(cid4, dz4, "ingest", {"auto_analyze": False})
    db.execute("UPDATE jobs SET status='done', started_at=?, ended_at=? WHERE id=?", (db.now(), db.now(), ji))
    ja = db.enqueue_job(cid4, dz4, "analysis")
    db.execute(
        "UPDATE jobs SET status='error', started_at=?, ended_at=?, error=? WHERE id=?",
        (db.now(), db.now(), "LLM idle timeout after 90s (no response/tokens)", ja),
    )
    db.update_case(cid4, status="error")
    ctx4 = main._case_header_context(db.get_case(cid4))
    assert ctx4["analysis_button_label"] == "Retry full analysis"
    assert ctx4["analysis_button_disabled"] is False
    assert "LLM idle timeout after 90s" in ctx4["analysis_hint"]
    page = TestClient(main.app).get(f"/cases/{cid4}")
    assert page.status_code == 200 and "Retry full analysis" in page.text


def test_process_graph_has_no_duplicate_edges():
    from app import process_graph
    import re
    from collections import Counter

    cid, dz_id = db.create_case("Graph duplicates", "test")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    evtx = ev / "Security.evtx"
    evtx.write_bytes(b"fake evtx")
    root = runner.register_artifact(cid, dz_id, dz_dir, evtx)
    db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,started_at,ended_at,duration_s) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, root["evidence_id"], "ingest", None, "chainsaw", "{}", "[]", "done", db.now(), db.now(), 1.0),
    )
    g = process_graph.build_process_graph(cid)
    assert 'subgraph INGEST["1. Ingest by evidence"]' in g
    assert "subgraph EVG_" in g
    edges = []
    for line in g.splitlines():
        m = re.match(r"\s*([A-Za-z0-9_]+)\s+-\.?->\s*([A-Za-z0-9_]+)\s*$", line)
        if m:
            edges.append((m.group(1), m.group(2)))
    dupes = [k for k, n in Counter(edges).items() if n > 1]
    assert not dupes, dupes
    assert any(b == "TIMELINE" for _, b in edges)


def test_sql_dump_tool_manifests_and_classification():
    for name in ("mysql-dump", "pg-dump"):
        m = runner.load_manifest(name)
        assert m and m["scratch"] is True
        assert "sql" in m["params"] and "database" in m["params"]
        assert m["params"]["persist"]["type"] == "boolean" and m["params"]["persist"]["default"] is False
        assert m["timeout"] == 900 and m["memory"] == "2g"
    assert classify.classify("export.sql", "export.sql") == "sql_dump"
    assert runner._action_summary("mysql-dump", {"name": "mysql-dump"}, {}, []) == "Import/query MySQL/MariaDB dump dropzone"
    assert runner._action_summary("pg-dump", {"name": "pg-dump"}, {}, []) == "Import/query PostgreSQL dump dropzone"


def test_fragment_hashes_banner_and_gentle_refresh_markup():
    from fastapi.testclient import TestClient
    from app.main import app
    from pathlib import Path

    cid, dz_id = db.create_case("Gentle refresh", "test")
    client = TestClient(app)
    frag = client.get(f"/cases/{cid}/fragments/overview")
    assert frag.status_code == 200
    assert frag.headers.get("X-DFIR-Fragment-Hash")
    assert frag.headers.get("Cache-Control") == "no-store"
    banner = client.get(f"/cases/{cid}/fragments/banner")
    assert banner.status_code == 200 and 'id="pipeline-banner"' in banner.text
    assert 'id="pipeline-status-region"' not in banner.text
    queue_tpl = (Path(__file__).resolve().parents[1] / "app/templates/_queue_region.html").read_text()
    assert 'data-preserve-open="queue-history"' in queue_tpl
    pipe_tpl = (Path(__file__).resolve().parents[1] / "app/templates/_pipeline_status.html").read_text()
    assert 'data-preserve-open="pipeline-more"' in pipe_tpl
    base = (Path(__file__).resolve().parents[1] / "app/templates/base.html").read_text()
    assert "X-DFIR-Fragment-Hash" in base and "dfirPageScroll" in base and "shouldSwap = false" in base
    chat = client.get(f"/cases/{cid}/chat").text
    assert "chat-tools-msg-" in chat and "dfirRestoreDetails" in chat
    actions_tpl = (Path(__file__).resolve().parents[1] / "app/templates/actions.html").read_text()
    assert "captureActionExpansion" in actions_tpl and "dfirPageScroll" in actions_tpl
    tables = (Path(__file__).resolve().parents[1] / "app/static/tables.js").read_text()
    assert "opts.resetPage === false" in tables


def test_job_claim_atomic_and_case_writer_rules():
    c1, d1 = db.create_case("Claim A", "test")
    c2, d2 = db.create_case("Claim B", "test")
    j_ing = db.enqueue_job(c1, d1, "ingest")
    j_analysis = db.enqueue_job(c1, d1, "analysis")
    j_chat = db.enqueue_job(c1, d1, "chat_turn")
    j_other = db.enqueue_job(c2, d2, "ingest")

    a = db.claim_job("worker-a", 90)
    assert a["id"] == j_ing and a["status"] == "running"
    # Next same-case writer is blocked, but read-only chat is allowed.
    b = db.claim_job("worker-b", 90)
    assert b["id"] == j_chat and b["status"] == "running"
    # Other case's writer is eligible.
    c = db.claim_job("worker-c", 90)
    assert c["id"] == j_other and c["status"] == "running"
    # Remaining analysis is still blocked by the case writer.
    assert db.claim_job("worker-d", 90) is None
    db.finish_job(j_ing, "worker-a", "done")
    d = db.claim_job("worker-d", 90)
    assert d["id"] == j_analysis

    # Concurrent claimers never receive the same job.
    db.execute("DELETE FROM jobs")
    ids = []
    for i in range(6):
        cid, dz = db.create_case(f"Concurrent {i}", "test")
        ids.append(db.enqueue_job(cid, dz, "ingest"))
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=6) as ex:
        claimed = list(ex.map(lambda i: db.claim_job(f"w-{i}", 90), range(6)))
    got = [j["id"] for j in claimed if j]
    assert sorted(got) == sorted(ids)


def test_tool_worker_three_fixed_queues_claim_exact_class():
    from app import tool_worker
    light = {"knowledge", "cve-research", "cyberchef", "db-reader", "duckdb", "pandas"}
    assert {t for t in light if runner.tool_resource_class(t) == "light"} == light
    for tool in ("dissect", "dissect-fs", "dissect-bundle", "chainsaw", "hayabusa", "ripgrep", "7z"):
        assert runner.tool_resource_class(tool) == "normal", tool
    assert runner.tool_resource_class("plaso") == "io-heavy"
    assert runner.tool_resource_class("thor-lite") == "io-heavy"
    assert not hasattr(tool_worker, "MemoryBudget")

    cid, dz_id = db.create_case("Tool queues", "test")

    def add_run(tool, cls, mem):
        return db.execute(
            "INSERT INTO runs(case_id,dropzone_id,origin,tool,params_json,inputs_json,status,started_at,"
            "queued_at,resource_class,memory_mb) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (cid, dz_id, "agent", tool, "{}", "[]", "queued", db.now(), db.now(), cls, mem),
        )

    light_id = add_run("duckdb", "light", 2048)
    normal_id = add_run("dissect-bundle", "normal", 3072)
    heavy_id = add_run("plaso", "io-heavy", 3072)

    assert tool_worker._claim_lane_run("light", "test-light")["id"] == light_id
    assert tool_worker._claim_lane_run("normal", "test-normal")["id"] == normal_id
    assert tool_worker._claim_lane_run("io-heavy", "test-heavy")["id"] == heavy_id

    add_run("pandas", "light", 2048)
    assert tool_worker._claim_lane_run("normal", "test-normal") is None
    assert tool_worker._claim_lane_run("io-heavy", "test-heavy") is None
    assert tool_worker._claim_lane_run("light", "test-light")["tool"] == "pandas"

    counts = dict(tool_worker.tool_lane_workers())
    assert set(counts) == {"light", "normal", "io-heavy"}
    assert all(v >= 1 for v in counts.values())


def test_light_tool_batch_runs_parallel_with_heavy_and_preserves_order(monkeypatch):
    cid, dz_id = db.create_case("Light batch", "test")
    dz = db.get_dropzone(dz_id)
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor

    state = {"active": 0, "max": 0}
    lock = threading.Lock()
    light_done = threading.Event()

    def fake_execute(fn, args):
        with lock:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
        try:
            if fn in runner.LOCAL_LIGHT_TOOLS:
                time.sleep(0.15)
                light_done.set()
            return {"fn": fn, "args": args, "ok": True}
        finally:
            with lock:
                state["active"] -= 1

    monkeypatch.setattr(config, "TOOL_INLINE", False)
    monkeypatch.setattr(runner, "submit_tool",
                        lambda *a, **k: 4242)
    monkeypatch.setattr(runner, "wait_tool",
                        lambda run_id, **k: (light_done.wait(2.0), {"run_id": run_id, "tool": "thor-lite", "status": "done"})[1])

    calls = [
        {"tool_call_id": "h", "name": "run_tool", "args": {"tool": "thor-lite"}},
        {"tool_call_id": "q1", "name": "sql_query", "args": {"sql": "SELECT 1"}},
        {"tool_call_id": "q2", "name": "list_evidence", "args": {}},
        {"tool_call_id": "w", "name": "add_finding", "args": {"title": "x"}},
    ]
    results = agent.execute_tool_call_batch(cid, dz, calls, execute_fn=fake_execute, max_light=2)
    assert [r["status"] for r in results] == ["done", "done", "done", "done"]
    assert results[0]["result"]["run_id"] == 4242
    assert results[1]["result"]["fn"] == "sql_query"
    assert results[2]["result"]["fn"] == "list_evidence"
    assert results[3]["result"]["fn"] == "add_finding"
    assert state["max"] >= 2, state


def test_llm_concurrency_gate_limits_inflight_requests(monkeypatch):
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    from app import llm

    monkeypatch.setattr(config, "MAX_LLM_CONCURRENCY", 2)
    monkeypatch.setattr(config, "LLM_CONCURRENCY_WAIT", 5)

    class StreamResp:
        status_code = 200
        headers = {"content-type": "text/event-stream"}
        def __enter__(self):
            return self
        def __exit__(self, *a):
            pass
        def iter_lines(self):
            yield 'data: {"choices":[{"delta":{"content":"OK"}}]}'
            yield 'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}'
            yield "data: [DONE]"

    lock = threading.Lock()
    state = {"active": 0, "max": 0}

    class FakeClient:
        def __init__(self, *a, **k):
            pass
        def __enter__(self):
            with lock:
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
            return self
        def __exit__(self, *a):
            with lock:
                state["active"] -= 1
        def stream(self, *a, **k):
            time.sleep(0.12)
            return StreamResp()

    monkeypatch.setattr(llm.httpx, "Client", FakeClient)

    def call(i):
        return llm.chat("000001", [{"role": "user", "content": "hi"}], model=config.LLM_MODEL,
                        retries=1, timeout=5, gate_wait=5)

    with ThreadPoolExecutor(max_workers=5) as ex:
        out = list(ex.map(call, range(5)))
    assert all(o["choices"] for o in out)
    assert state["max"] == 2, state

    # Gate waits are bounded when all slots are held.
    monkeypatch.setattr(config, "MAX_LLM_CONCURRENCY", 1)
    held = threading.Event()
    release = threading.Event()
    def hold():
        with llm.llm_permit("000001"):
            held.set()
            release.wait(2)
    t = threading.Thread(target=hold)
    t.start()
    held.wait(2)
    with pytest.raises(RuntimeError):
        llm.chat("000001", [{"role": "user", "content": "hi"}], model=config.LLM_MODEL,
                 retries=1, timeout=2, gate_wait=0.2)
    release.set()
    t.join(2)


def test_queue_page_shows_waiting_tool_for_running_chat_job(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    monkeypatch.setattr(config, "TOOL_LIGHT_WORKERS", 1)
    cid, dz_id = db.create_case("Queue wait", "test")
    jid = db.enqueue_job(cid, dz_id, "chat_turn", {"chat_id": 1})
    db.execute(
        "UPDATE jobs SET status='running', worker_id='w-q', started_at=?, heartbeat_at=?, lease_expires_at=? WHERE id=?",
        (db.now(), db.now(), db.now(), jid),
    )
    busy_rid = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,job_id,tool,params_json,inputs_json,status,started_at,"
        "queued_at,resource_class,memory_mb,worker_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, "ingest", None, "duckdb", "{}", "[]", "running", db.now(), db.now(), "light", 2048, "w-tool"),
    )
    rid = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,job_id,tool,params_json,inputs_json,status,started_at,"
        "queued_at,resource_class,memory_mb,worker_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, "agent", jid, "pandas", "{}", "[]", "queued", db.now(), db.now(), "light", 2048, "w-other"),
    )
    page = TestClient(app).get("/queue").text
    assert "waiting for tool slot" in page
    assert "pandas" in page and f"#{rid}" in page and f"#{busy_rid}" in page
    assert "waiting for light queue (1/1 running)" in page
    assert "light queue" in page and "normal queue" in page and "io heavy queue" in page
    assert "Agent working (LLM / waiting for its tool call)" not in page


def test_no_optimistic_retry_or_memory_budget():
    assert not hasattr(runner, "OPTIMISTIC_LIGHT_TOOLS")
    assert not hasattr(runner, "_requeue_optimistic_light")
    assert not hasattr(config, "TOOL_MEMORY_BUDGET_MB")
    assert not hasattr(config, "OPTIMISTIC_TOOL_MEMORY_MB")
    for tool, cls in (
        ("duckdb", "light"), ("pandas", "light"), ("dissect", "normal"),
        ("dissect-bundle", "normal"), ("plaso", "io-heavy"),
    ):
        assert runner.tool_resource_class(tool) == cls
        assert runner.submission_resources(tool, {"resource_class": cls, "memory_mb": 2048}) == (cls, 2048)


def test_duckdb_filtered_export_and_sql_prompt_guidance():
    manifest = runner.load_manifest("duckdb")
    assert manifest["params"]["save_format"]["default"] == "none"
    desc = manifest["params"]["save_format"]["description"]
    assert "csv" in desc and "parquet" in desc
    prompt = agent._system_prompt("ctx")
    assert "save_format=csv" in prompt
    assert "db-reader" in prompt and "sql_query" in prompt


def test_chat_warning_before_initial_analysis_complete():
    from fastapi.testclient import TestClient
    from app.main import app
    cid, dz_id = db.create_case("Chat analysis warning", "test")
    client = TestClient(app)
    page = client.get(f"/cases/{cid}/chat")
    assert page.status_code == 200
    assert 'id="chat-initial-analysis-warning"' in page.text
    assert 'id="chat-analysis-warning-close"' in page.text
    assert 'aria-label="Dismiss warning"' in page.text
    assert "dfir-dismissed-chat-analysis-warning-" in page.text
    assert "localStorage.setItem(warningKey" in page.text
    assert "Chat functionality is incomplete." in page.text
    assert "The initial full analysis has not finished yet" in page.text
    assert "Run <strong>Analyze</strong> from the case Overview" in page.text

    jid = db.enqueue_job(cid, dz_id, "analysis")
    page2 = client.get(f"/cases/{cid}/chat")
    assert "Analysis is currently queued or running" in page2.text

    db.execute("UPDATE jobs SET status='done', started_at=?, ended_at=? WHERE id=?", (db.now(), db.now(), jid))
    db.update_case(cid, summary="Final summary", status="analyzed")
    page3 = client.get(f"/cases/{cid}/chat")
    assert 'id="chat-initial-analysis-warning"' not in page3.text
    assert "Chat functionality is incomplete." not in page3.text

    cid2, dz2 = db.create_case("Chat failed analysis warning", "test")
    jid2 = db.enqueue_job(cid2, dz2, "analysis")
    db.execute("UPDATE jobs SET status='error', started_at=?, ended_at=?, error=? WHERE id=?",
               (db.now(), db.now(), "LLM failed", jid2))
    page4 = client.get(f"/cases/{cid2}/chat")
    assert "The last analysis failed; retry it from the case Overview." in page4.text


def test_process_graph_renders_previous_analysis_attempts():
    from app import process_graph
    cid, dz_id = db.create_case("Graph attempts", "test")
    db.update_case(cid, status="analyzing")
    j1 = db.enqueue_job(cid, dz_id, "analysis")
    db.execute(
        "UPDATE jobs SET status='done', started_at=?, ended_at=? WHERE id=?",
        ("2026-12-28T12:10:00+00:00", "2026-12-28T12:12:30+00:00", j1),
    )
    j2 = db.enqueue_job(cid, dz_id, "analysis")
    db.execute(
        "UPDATE jobs SET status='running', started_at=? WHERE id=?",
        ("2026-12-28T12:15:00+00:00", j2),
    )
    db.execute(
        "INSERT INTO analysis_attempts(job_id,case_id,steps,calls_json,findings_json,summary,created_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (j1, cid, 7, json.dumps([
            {"tool": "sql_query", "count": 3},
            {"tool": "thor-lite", "count": 1},
        ]), json.dumps([{"severity": "high", "title": "Old finding"}]), "old summary", db.now()),
    )
    g = process_graph.build_process_graph(cid)
    assert "subgraph P4_RUN_" in g
    assert f"Analysis run #{j1} — done · superseded · 2m30s" in g
    assert "sql_query ×3" in g and "thor-lite ×1" in g
    assert "7 steps · 4 tool call(s) · 1 finding(s)" in g
    assert f"current run #{j2}" in g
    assert "classDef superseded" in g
    # The old attempt is connected to the current run, not duplicated as output state.
    assert f"RUN_{j1}_LOOP -.-> AGENT_LOOP" in g


def test_analysis_snapshot_is_persisted_for_retry_history(monkeypatch):
    from app import agent, jobctx
    cid, dz_id = db.create_case("Snapshot attempt", "test")
    jid = db.enqueue_job(cid, dz_id, "analysis")
    monkeypatch.setattr(config, "SESSION_FREEFORM_AUTO", False)

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192):
        if messages and "DFIR report writer" in str(messages[0].get("content", "")):
            return {"choices": [{"message": {"role": "assistant", "content": "Final summary."}}]}
        return {"choices": [{"message": {"role": "assistant", "content": "Draft."}}]}

    monkeypatch.setattr(agent, "chat", fake_chat)
    monkeypatch.setattr(agent.timeline, "build_sessions", lambda *a, **k: 0)
    token = jobctx.current_job_id.set(jid)
    try:
        agent.run_analysis(cid, dz_id)
    finally:
        jobctx.current_job_id.reset(token)
    row = db.one("SELECT * FROM analysis_attempts WHERE job_id=?", (jid,))
    assert row is not None and row["case_id"] == cid
    assert row["steps"] == 1
    assert row["summary"] == "Final summary."
    assert json.loads(row["calls_json"]) == []
    assert json.loads(row["findings_json"]) == []


def test_tool_worker_lane_survives_transient_claim_error(monkeypatch):
    import sqlite3
    import threading
    import time
    from app import tool_worker
    monkeypatch.setattr(tool_worker, "CLAIM_RETRY_SECONDS", 0.01)
    calls = []

    def claim(resource_class, lane_name):
        calls.append(resource_class)
        if len(calls) == 1:
            raise sqlite3.OperationalError("unable to open database file")
        return None

    monkeypatch.setattr(tool_worker, "_claim_lane_run", claim)
    stop = threading.Event()
    t = threading.Thread(target=tool_worker.lane_loop, args=("light", "test-lane", stop), daemon=True)
    t.start()
    deadline = time.time() + 2.0
    while len(calls) < 2 and time.time() < deadline:
        time.sleep(0.02)
    stop.set()
    t.join(timeout=2.0)
    assert len(calls) >= 2
    assert not t.is_alive()


def test_db_connect_retries_transient_open_failure(monkeypatch):
    import sqlite3
    from app import db
    real_connect = db.sqlite3.connect
    calls = {"n": 0}

    def flaky_connect(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise sqlite3.OperationalError("unable to open database file")
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(db, "_DB_CONNECT_RETRY_SECONDS", 0.01)
    monkeypatch.setattr(db.sqlite3, "connect", flaky_connect)
    row = db.one("SELECT 1 AS value")
    assert row["value"] == 1
    assert calls["n"] >= 2


def test_worker_safety_manifests_and_timeout_normalization():
    from app import runner
    dissect = runner.load_manifest("dissect-fs")
    thor = runner.load_manifest("thor-lite")
    assert dissect["timeout"] == 1800
    assert runner._memory_mb(thor["memory"]) == 3 * 1024


def test_new_case_tool_limit_checkboxes_default_and_submit():
    from fastapi.testclient import TestClient
    from app.main import app
    cid_default, _dz = db.create_case("Default limits", "test")
    default_case = db.get_case(cid_default)
    assert default_case["ignore_tool_timeout"] == 1
    assert default_case["disable_tool_memory_limit"] == 1
    client = TestClient(app)
    html = client.get("/cases/new").text
    assert 'id="ignore_tool_timeout" name="ignore_tool_timeout" value="1" checked' in html
    assert 'id="disable_tool_memory_limit" name="disable_tool_memory_limit" value="1" checked' in html
    r = client.post("/cases/new", data={
        "title": "Limits off", "statement": "",
        "ignore_tool_timeout_submitted": "1",
        "disable_tool_memory_limit_submitted": "1",
        "auto_analyze_submitted": "1",
    }, follow_redirects=False)
    assert r.status_code in (303, 307)
    cid_off = r.headers["location"].rstrip("/").split("/")[-1]
    case_off = db.get_case(cid_off)
    assert case_off["ignore_tool_timeout"] == 0
    assert case_off["disable_tool_memory_limit"] == 0
    from app import runner
    assert runner._case_tool_limits(cid_default) == (True, True)
    assert runner._case_tool_limits(cid_off) == (False, False)


def test_status_page_shows_tool_worker_heartbeat_and_lanes():
    import json
    from fastapi.testclient import TestClient
    from app.main import app
    db.set_meta("tool_worker_heartbeat", db.now())
    db.set_meta("tool_worker_lanes", json.dumps([
        {"name": "tool-light-1", "resource_class": "light", "slot": 1, "alive": True},
        {"name": "tool-normal-1", "resource_class": "normal", "slot": 1, "alive": False},
    ]))
    client = TestClient(app)
    page = client.get("/status")
    assert page.status_code == 200
    assert 'id="tool-worker-status"' in page.text
    assert "Tool worker process" in page.text
    assert "Light queue" in page.text and "Normal queue" in page.text
    assert "tool-light-1" in page.text
    assert "tool-normal-1" in page.text
    assert 'class="worker-lane-line"' in page.text
    assert "Read-only worker status." in page.text
    assert "no restart or container-kill controls" in page.text
    assert 'id="tool-worker-status"' not in client.get("/queue").text
    frag = client.get("/status/fragments")
    assert frag.status_code == 200 and 'id="status-region"' in frag.text


def test_existing_cases_migrate_tool_limit_flags_false(tmp_path, monkeypatch):
    import sqlite3
    old_db = tmp_path / "old-platform.db"
    con = sqlite3.connect(old_db)
    con.execute(
        "CREATE TABLE cases (id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'created', "
        "summary TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
    )
    con.execute(
        "INSERT INTO cases(id,title,status,summary,created_at,updated_at) VALUES(?,?,?,?,?,?)",
        ("000009", "Old case", "analyzed", "old", db.now(), db.now()),
    )
    con.commit()
    con.close()
    monkeypatch.setattr(config, "DB_PATH", old_db)
    db.init_db()
    row = db.one("SELECT ignore_tool_timeout, disable_tool_memory_limit FROM cases WHERE id='000009'")
    assert row["ignore_tool_timeout"] == 0
    assert row["disable_tool_memory_limit"] == 0


def test_plaso_and_thor_wrappers_enforce_manifest_cpu_limits():
    root = Path(__file__).resolve().parents[1]
    runner_src = (root / "app/runner.py").read_text()
    assert 'env["TOOL_CPUS"] = str(cpus)' in runner_src
    plaso = (root / "tools/plaso/run.sh").read_text()
    assert "TOOL_CPUS" in plaso
    assert "--workers" in plaso and "--single_process" in plaso
    assert "worker_memory_limit" not in plaso and "process_memory_limit" not in plaso
    thor = (root / "tools/thor-lite/thor_wrap.sh").read_text()
    assert "TOOL_CPUS" in thor
    assert "--threads" in thor and "--cpu-limit 100" in thor
    assert "filtered_args" in thor and "--cpu-limit|--cpulimit|-c" in thor
    assert '--path' in thor and '-p' in thor
    manifest = json.loads((root / "tools/thor-lite/manifest.json").read_text())
    assert "--path" in manifest["args"] and "--timestamp-utc" in manifest["args"]
    assert "--utc" not in manifest["args"] and "-p" not in manifest["args"]


def test_long_case_text_sections_are_collapsible():
    from fastapi.testclient import TestClient
    from app.main import app
    cid, _dz = db.create_case("Collapsible case", "x" * 4000)
    db.add_context_note(cid, "context note " + "y" * 4000)
    client = TestClient(app)
    overview = client.get(f"/cases/{cid}?tab=overview").text
    assert 'class="statement-details"' in overview
    assert f'data-preserve-open="statement-overview-' in overview
    assert 'class="context-summary"' in overview
    assert 'data-preserve-open="analyst-context"' in overview
    evidence = client.get(f"/cases/{cid}?tab=evidence").text
    assert 'class="statement-details"' in evidence
    assert 'data-preserve-open="statement-evidence-' in evidence


def test_evidence_table_filter_handles_tabulator6_remote_params():
    root = Path(__file__).resolve().parents[1]
    tables = (root / "app/static/tables.js").read_text()
    assert "params.filter || []" in tables and "params.sort || []" in tables
    assert "tbl.replaceData()" in tables and "setPage(1) is a no-op" in tables
    detail = (root / "app/templates/case_detail.html").read_text()
    assert detail.count('title: "ID", field: "id"') == 1
    assert "tables.js?v=3" in detail
    dockerfile = (root / "tools/thor-lite/Dockerfile").read_text()
    final_stage = dockerfile.split("FROM python:3.12-slim-trixie", 1)[1]
    assert "ca-certificates" in final_stage

def _write_wpress_fixture(path, entries, compression=None, password=None):
    """Create a minimal WPress archive fixture (plain or gzip-compressed)."""
    chunks = []
    for name, data in entries:
        if isinstance(data, str):
            data = data.encode("utf-8")
        stored = data
        if compression and name not in ("package.json", "multisite.json"):
            payload = zlib.compress(data, 9) if compression == "gzip" else data
            if compression == "gzip":
                stored = struct.pack(">I", len(payload)) + payload
        normalized = name.replace("\\", "/")
        basename = normalized.rsplit("/", 1)[-1]
        prefix = normalized.rsplit("/", 1)[0] if "/" in normalized else "."
        header = bytearray(4377)
        header[0:len(basename.encode())] = basename.encode()
        header[255:255 + len(str(len(stored)))] = str(len(stored)).encode()
        header[269:279] = b"1700000000"
        header[281:281 + len(prefix.encode())] = prefix.encode()
        header[4369:4377] = f"{zlib.crc32(data) & 0xffffffff:08x}".encode()
        chunks.append(bytes(header) + stored)
    chunks.append(bytes(4377))
    Path(path).write_bytes(b"".join(chunks))


def test_wpress_tool_manifest_notices_and_routing(tmp_path):
    root = Path(__file__).resolve().parents[1]
    manifest = runner.load_manifest("wpress")
    assert manifest["image"] == "dfir-tool-wpress:latest"
    assert "password" in manifest["params"]
    assert any("{input}" in str(x) for x in manifest["args"])
    cat = {t["name"]: t for t in runner.tool_catalog()}
    assert "wpress" in cat
    notices = (root / "THIRD_PARTY_NOTICES.md").read_text()
    assert "WPress Explorer" in notices and "GPL-3.0-or-later" in notices
    assert (root / "licenses" / "WPress-Explorer-GPL-3.0.txt").exists()
    assert "34c7dfbc2a486f0d4de7e62722b11a0cfaf28ec0" in (root / "tools/wpress/LICENSE").read_text()
    dockerfile = (root / "tools/wpress/Dockerfile").read_text()
    assert "/licenses/wpress" in dockerfile and "bzip2" in dockerfile
    wrap = (root / "tools/wpress/wpress_wrap.sh").read_text()
    assert "WPRESS_PASSWORD" in wrap and "wpress-explorer.js" in wrap

    wpress_file = tmp_path / "backup.wpress"
    _write_wpress_fixture(wpress_file, [("package.json", "{}")])
    zip_named = tmp_path / "renamed.wpress"
    with zipfile.ZipFile(zip_named, "w") as zf:
        zf.writestr("a.txt", "x")
    assert scan_roots.archive_tool_for_path(wpress_file) == "wpress"
    assert scan_roots.archive_tool_for_path(zip_named) == "7z"
    assert classify.classify(str(wpress_file), "backup.wpress") == "archive"


def test_wpress_extractor_cli_extracts_full_tree(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    root = Path(__file__).resolve().parents[1]
    archive = tmp_path / "backup.wpress"
    _write_wpress_fixture(archive, [
        ("package.json", '{"SiteURL":"https://example.test"}'),
        ("wp-content/plugins/demo/demo.php", "<?php echo 'ok'; ?>"),
        ("database.sql", "CREATE TABLE wp_posts (ID int);"),
    ])
    out = tmp_path / "out"
    res = subprocess.run(
        [node, str(root / "tools/wpress/vendor/wpress-explorer/bin/wpress-explorer.js"),
         "extract", str(archive), str(out)],
        capture_output=True, text=True, timeout=30,
    )
    assert res.returncode == 0, res.stderr
    assert (out / "wp-content/plugins/demo/demo.php").read_text() == "<?php echo 'ok'; ?>"
    assert (out / "database.sql").is_file()

    compressed = tmp_path / "compressed.wpress"
    _write_wpress_fixture(compressed, [
        ("package.json", '{"Compression":{"Enabled":true,"Type":"gzip"}}'),
        ("wp-content/theme/style.css", "body { color: #111; }\n"),
    ], compression="gzip")
    out2 = tmp_path / "out2"
    res2 = subprocess.run(
        [node, str(root / "tools/wpress/vendor/wpress-explorer/bin/wpress-explorer.js"),
         "extract", str(compressed), str(out2)],
        capture_output=True, text=True, timeout=30,
    )
    assert res2.returncode == 0, res2.stderr
    assert (out2 / "wp-content/theme/style.css").read_text() == "body { color: #111; }\n"


def test_scan_root_detection_and_llm_fallback(tmp_path, monkeypatch):
    win = tmp_path / "windows_backup"
    (win / "Windows" / "System32").mkdir(parents=True)
    assert scan_roots.detect_scan_roots(win)[0]["kind"] == "windows_fs"

    kape = tmp_path / "kape"
    (kape / "C" / "Windows").mkdir(parents=True)
    (kape / "C" / "Users").mkdir(parents=True)
    assert scan_roots.detect_scan_roots(kape)[0]["kind"] == "kape"

    site = tmp_path / "backup"
    (site / "site" / "wp-content" / "plugins").mkdir(parents=True)
    (site / "site" / "wp-config.php").write_text("<?php")
    roots = scan_roots.detect_scan_roots(site)
    assert [(r["path"], r["kind"]) for r in roots] == [("site", "webroot_wordpress")]

    joomla = tmp_path / "joomla"
    (joomla / "administrator").mkdir(parents=True)
    (joomla / "components").mkdir(parents=True)
    (joomla / "plugins").mkdir(parents=True)
    (joomla / "configuration.php").write_text("<?php")
    assert scan_roots.detect_scan_roots(joomla)[0]["kind"] == "webroot_joomla"

    generic = tmp_path / "generic"
    (generic / "docs").mkdir(parents=True)
    (generic / "docs" / "readme.txt").write_text("nothing")
    assert scan_roots.detect_scan_roots(generic) == []

    monkeypatch.setattr(config, "SCAN_ROOT_LLM_ENABLED", True)
    from app import llm
    monkeypatch.setattr(llm, "chat", lambda *a, **k: {"choices": [{"message": {
        "content": '{"roots":[{"path":"docs","kind":"other","reason":"test"}]}'}}]})
    monkeypatch.setattr(llm, "text_of", lambda r: r["choices"][0]["message"]["content"])
    roots = scan_roots.classify_roots_with_llm("000001", generic)
    assert roots and roots[0]["path"] == "docs"


def test_auto_thor_scan_uses_detected_scan_root(monkeypatch, tmp_path):
    cid, dz_id = db.create_case("Auto thor", "root")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    scope = dz_dir / "output" / "run_1" / "extracted"
    (scope / "site" / "wp-content").mkdir(parents=True)
    (scope / "site" / "wp-config.php").write_text("<?php")
    calls = []
    monkeypatch.setattr(config, "THOR_INGEST", True)
    monkeypatch.setattr(ingest, "_run_jobs", lambda case_id, dz_id, jobs, **kw: calls.extend(jobs) or {j.get("key"): {"run_id": 1} for j in jobs})
    roots = ingest._auto_thor_scan(cid, dz_id, dz_dir, 1, scope)
    assert roots and len(calls) == 1
    assert calls[0]["tool"] == "thor-lite"
    assert Path(calls[0]["scope_path"]) == (scope / "site").resolve()


def test_thor_scope_normalizes_files_and_rejects_unextracted_archive(monkeypatch, tmp_path):
    cid, dz_id = db.create_case("THOR scope", "scope")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    archive = ev / "backup.7z"
    archive.write_bytes(b"archive")
    a_root = runner.register_artifact(cid, dz_id, dz_dir, archive)
    monkeypatch.setattr(runner, "image_available", lambda image: True)
    with pytest.raises(runner.RunnerError, match="has not been extracted"):
        runner._prepare_tool_call("thor-lite", {}, [], cid, dz_id, a_root["id"], None)

    rid = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,status,started_at,ended_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (cid, dz_id, a_root["evidence_id"], "ingest", None, "7z", "{}", json.dumps([a_root["id"]]), "done", db.now(), db.now()),
    )
    extracted = dz_dir / "output" / f"run_{rid}" / "extracted"
    (extracted / "wp-content").mkdir(parents=True)
    child_path = extracted / "wp-content" / "x.php"
    child_path.write_text("<?php")
    a_child = runner.register_artifact(
        cid, dz_id, dz_dir, child_path, source=f"run:{rid}", parent_id=a_root["id"],
        rel_path=str(child_path.relative_to(dz_dir)),
    )
    prepared = runner._prepare_tool_call("thor-lite", {}, [a_child["id"]], cid, dz_id, None, None)
    assert prepared["evidence_id"] == a_root["evidence_id"]
    assert prepared["input_artifact_ids"] == []
    assert prepared["scope_host"] == extracted.resolve()
    assert "/dz" in prepared["args"]

    other = ev / "other.txt"
    other.write_text("x")
    a_other = runner.register_artifact(cid, dz_id, dz_dir, other)
    with pytest.raises(runner.RunnerError, match="one evidence unit"):
        runner._prepare_tool_call("thor-lite", {}, [a_child["id"], a_other["id"]], cid, dz_id, None, None)


def test_runner_warns_when_multi_input_collapses_to_first(monkeypatch, tmp_path):
    cid, dz_id = db.create_case("Multi input warning", "x")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    a1p = ev / "a.zip"
    a1p.write_bytes(b"PK\x03\x04")
    a1 = runner.register_artifact(cid, dz_id, dz_dir, a1p)
    a2p = dz_dir / "output" / "run_1" / "extracted" / "b.zip"
    a2p.parent.mkdir(parents=True, exist_ok=True)
    a2p.write_bytes(b"PK\x03\x04")
    a2 = runner.register_artifact(
        cid, dz_id, dz_dir, a2p, parent_id=a1["id"], source="run:1",
        rel_path=str(a2p.relative_to(dz_dir)),
    )
    assert a1["evidence_id"] == a2["evidence_id"]
    monkeypatch.setattr(runner, "image_available", lambda image: True)
    prepared = runner._prepare_tool_call("7z", {}, [a1["id"], a2["id"]], cid, dz_id, None, None)
    assert prepared["input_warning"] and "only the first of 2 input paths" in prepared["input_warning"]


def test_thor_assessment_guard_and_concurrency_defaults(tmp_path):
    from app import runner as r
    dz_dir = tmp_path
    (dz_dir / "output" / "run_1").mkdir(parents=True)
    thor = dz_dir / "output" / "run_1" / "thor.json"
    thor.write_text(json.dumps([{"type": "THOR message", "message": "x"}]))
    outputs = [{"name": "thor.json", "path": "output/run_1/thor.json"}]
    note = r._thor_assessment_note(dz_dir, outputs)
    assert note and "0 'THOR assessment' records" in note
    thor.write_text(json.dumps([{"type": "THOR assessment", "message": "hit"}]))
    assert r._thor_assessment_note(dz_dir, outputs) is None
    assert r._thor_assessment_note(dz_dir, []) and "no JSON output" in r._thor_assessment_note(dz_dir, [])
    assert config.MAX_LLM_CONCURRENCY == 3
    assert config.LLM_CONCURRENCY_WAIT == 1800



def test_process_graph_fit_view_max_zoom_and_bounded_labels():
    from app import process_graph

    root = Path(__file__).resolve().parents[1]
    process = (root / "app/templates/process.html").read_text()
    style = (root / "app/static/style.css").read_text()
    region = (root / "app/templates/_process_graph_region.html").read_text()
    assert "MAX_SCALE = 10" in process and "MIN_SCALE = 0.25" in process
    assert "function fitView()" in process and "useMaxWidth: false" in process
    assert 'window.addEventListener("resize"' in process
    assert 'data-graph-zoom="reset"' in region and ">Fit<" in region
    assert "height: calc(100vh - 180px)" in style and "max-height: 92vh" in style
    assert "overflow-wrap: anywhere" in style and "max-width: 260px" in style

    long_line = "C:/Windows/System32/winevt/Logs/" + "A" * 120
    label = process_graph._diagram_label(
        long_line + "<br/>two<br/>three<br/>four<br/>five<br/>six"
    )
    lines = label.split("<br/>")
    assert len(lines) == 4
    assert "&#8203;" in lines[0]
    assert lines[0].count("&#8203;") >= 2
    assert len(lines[1]) <= 64
    raw_long = process_graph._diagram_label("X" * 200)
    assert len(raw_long) <= 64


def test_archive_extractions_are_queued_before_waiting(monkeypatch, tmp_path):
    cid, dz_id = db.create_case("Parallel archive queue", "test")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    ev = dz_dir / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    p1 = ev / "one.zip"
    p2 = ev / "two.zip"
    p1.write_bytes(b"PK\x03\x04one")
    p2.write_bytes(b"PK\x03\x04two")
    a1 = runner.register_artifact(cid, dz_id, dz_dir, p1)
    a2 = runner.register_artifact(cid, dz_id, dz_dir, p2)

    events = []
    next_id = [100]

    def fake_submit(tool, params=None, input_artifact_ids=None, origin="manual", case_id=None,
                    dropzone_id=None, evidence_id=None, scope_path=None):
        next_id[0] += 1
        rid = next_id[0]
        events.append(("submit", rid, input_artifact_ids[0]))
        return rid

    def fake_execute(run_id, worker_id="inline"):
        events.append(("wait", run_id, None))
        if run_id == 101:
            raise RuntimeError("boom")
        return {"run_id": run_id, "status": "done"}

    monkeypatch.setattr(config, "TOOL_INLINE", True)
    monkeypatch.setattr(ingest.runner, "image_available", lambda image: True)
    monkeypatch.setattr(ingest.runner, "submit_tool", fake_submit)
    monkeypatch.setattr(ingest.runner, "execute_queued_run", fake_execute)
    targets = [(a1["evidence_id"], a1), (a2["evidence_id"], a2)]
    results = ingest._queue_archive_extractions(cid, dz_id, dz_dir, targets)
    assert [e[0] for e in events[:2]] == ["submit", "submit"]
    assert [e[0] for e in events[2:]] == ["wait", "wait"]
    assert [e[2] for e in events[:2]] == [a1["id"], a2["id"]]
    assert len(results) == 1
    assert db.get_meta(f"archive_extract_error_{a1['id']}")


def test_ingest_directory_tools_queue_before_wait(monkeypatch, tmp_path):
    cid, dz_id = db.create_case("Ingest parallel directory", "test")
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    scope = dz_dir / "output" / "run_1" / "extracted"
    scope.mkdir(parents=True)
    (scope / "site").mkdir()
    (scope / "site" / "wp-config.php").write_text("<?php")

    events = []
    next_id = [500]

    def fake_submit(tool, params=None, input_artifact_ids=None, origin="manual", case_id=None,
                    dropzone_id=None, evidence_id=None, scope_path=None):
        next_id[0] += 1
        rid = next_id[0]
        events.append(("submit", tool, (params or {}).get("operation")))
        return rid

    def fake_execute(run_id, worker_id="inline"):
        events.append(("wait", run_id, None))
        return {"run_id": run_id, "status": "done", "outputs": []}

    monkeypatch.setattr(config, "TOOL_INLINE", True)
    monkeypatch.setattr(config, "DISSECT_INGEST", True)
    monkeypatch.setattr(config, "DISSECT_BUNDLE_INGEST", True)
    monkeypatch.setattr(config, "PLASO_INGEST", True)
    monkeypatch.setattr(config, "THOR_INGEST", True)
    monkeypatch.setattr(ingest.db, "list_evidence_artifacts", lambda dz, eid: [{"kind": "evtx"}])
    monkeypatch.setattr(ingest.scan_roots, "has_regular_files", lambda p: True)
    monkeypatch.setattr(ingest.scan_roots, "detect_scan_roots", lambda p: [{"path": ".", "kind": "windows_fs"}])
    monkeypatch.setattr(ingest, "_thor_scope_exists", lambda *a: False)
    monkeypatch.setattr(ingest.runner, "submit_tool", fake_submit)
    monkeypatch.setattr(ingest.runner, "execute_queued_run", fake_execute)

    ingest._ingest_directory_scope(cid, dz_id, dz_dir, 1, scope)
    submit_idx = [i for i, e in enumerate(events) if e[0] == "submit"]
    wait_idx = [i for i, e in enumerate(events) if e[0] == "wait"]
    assert max(submit_idx) < min(wait_idx)
    tools = {e[1] for e in events if e[0] == "submit"}
    assert {"dissect-fs", "chainsaw", "hayabusa", "dissect-bundle", "plaso", "thor-lite"} <= tools


def test_llm_step_metadata_includes_max_steps(monkeypatch):
    from app import agent
    cid, dz_id = db.create_case("Step denominator", "test")

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192):
        return {"choices": [{"message": {"role": "assistant", "content": "## Overview\nDone."}}]}

    monkeypatch.setattr(agent, "chat", fake_chat)
    out = agent.run_analysis(cid, dz_id, max_steps=7)
    assert out.startswith("## Overview")
    rows = db.query(
        "SELECT extra_json FROM agent_messages WHERE case_id=? AND role='assistant' ORDER BY id",
        (cid,),
    )
    extras = [json.loads(r["extra_json"]) for r in rows]
    stepped = [e for e in extras if e.get("step")]
    assert stepped and stepped[0]["step"] == 1 and stepped[0]["max_steps"] == 7
    root = Path(__file__).resolve().parents[1]
    log_tpl = (root / "app/templates/agent_log.html").read_text()
    runs_tpl = (root / "app/templates/_runs_region.html").read_text()
    chat_tpl = (root / "app/templates/chat.html").read_text()
    assert "m.extra.max_steps" in log_tpl
    assert "c.max_steps" in runs_tpl
    assert "t.max_steps" in chat_tpl


def test_db_operations_do_not_leak_file_descriptors():
    cid, dz_id = db.create_case("DB fd leak", "test")
    for _ in range(10):
        db.query("SELECT 1")
        db.set_meta("fd_test", "x")
    def open_db_fds():
        n = 0
        for name in os.listdir("/proc/self/fd"):
            try:
                target = os.readlink(f"/proc/self/fd/{name}")
            except OSError:
                continue
            if str(config.DB_PATH) in target:
                n += 1
        return n
    before = open_db_fds()
    for i in range(150):
        db.query("SELECT * FROM cases WHERE id=?", (cid,))
        db.one("SELECT value FROM meta WHERE key=?", ("fd_test",))
        db.execute("UPDATE cases SET updated_at=? WHERE id=?", (db.now(), cid))
    after = open_db_fds()
    assert after <= before + 2


def test_ulimits_raised_for_app_and_tool_containers():
    root = Path(__file__).resolve().parents[1]
    compose = (root / "docker-compose.yml").read_text()
    assert compose.count("soft: 65536") >= 3
    assert compose.count("hard: 65536") >= 3
    runner_src = (root / "app/runner.py").read_text()
    assert '"Name": "nofile"' in runner_src and "65536" in runner_src
