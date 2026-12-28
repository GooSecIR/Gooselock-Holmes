import json

import pytest

from app import agent, analysis_review, chat, config, db, runner, timeline


def _add_evidence(cid, dz_id, name="evidence.txt"):
    dz = db.get_dropzone(dz_id)
    dz_dir = db.dropzone_dir(cid, dz["name"])
    p = dz_dir / "evidence" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("evidence\n", encoding="utf-8")
    return runner.register_artifact(cid, dz_id, dz_dir, p, source="upload")


def _reply(content="", tool_calls=None):
    return {"choices": [{"message": {"role": "assistant", "content": content, "tool_calls": tool_calls or []}}]}


def _tool_call(call_id, name, args):
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def test_coverage_report_finds_uncited_events_counts_and_summary_entities():
    cid, dz_id = db.create_case("Coverage case", "Investigate mailbox abuse")
    events = [
        {"timestamp": "2021-06-15T09:00:00Z", "source": "UserLoginFailed", "user": "alice", "src_ip": "80.114.221.214", "message": "failed"},
        {"timestamp": "2021-06-15T09:01:00Z", "source": "UserLoginFailed", "user": "bob", "src_ip": "80.114.221.214", "message": "failed"},
        {"timestamp": "2021-06-15T09:02:00Z", "source": "UserLoginFailed", "user": "alice", "src_ip": "80.114.221.214", "message": "failed"},
        {"timestamp": "2021-06-15T12:33:49Z", "source": "Set-InboxRule", "user": "GradyA", "message": "Move meetings to junk"},
        {"timestamp": "2021-06-15T12:35:00Z", "source": "FileUploaded", "user": "GradyA", "message": "Book.xlsx"},
        {"timestamp": "2021-06-15T12:40:00Z", "source": "Send", "user": "JoniS", "message": "send mail"},
        {"timestamp": "2021-06-15T12:41:00Z", "source": "Set-Mailbox", "user": "admin", "message": "benign config"},
    ]
    timeline.insert_events(cid, events, tool="ingest", dropzone_id=dz_id)
    fid = agent._execute_tool(cid, db.get_dropzone(dz_id), "add_finding", {
        "title": "Login failures", "severity": "medium", "description": "Some failed logins",
        "rationale": "event 1", "event_ids": [1],
    })["finding_id"]
    findings = analysis_review.active_findings(cid)
    report = analysis_review.build_coverage_report(cid, findings, "Summary mentions JoniS activity.")
    assert report["events_total"] == 7
    assert report["cited_event_ids"] == 1 and report["cited_existing"] == 1
    high = {g["source"]: g["uncited"] for g in report["high_signal_uncited"]}
    assert high["Set-InboxRule"] == 1 and high["FileUploaded"] == 1 and high["Send"] == 1
    assert report["login_fail_clusters"][0]["src_ip"] == "80.114.221.214"
    assert report["login_fail_clusters"][0]["rows"] == 3
    assert report["login_fail_clusters"][0]["user_count"] == 2
    assert "JoniS" in report["summary_entities_not_in_findings"]
    assert any(s["source"] == "Set-InboxRule" for s in report["high_signal_samples"])
    assert fid


def test_revision_budget_formula(monkeypatch):
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_REVISION_BASE_STEPS", 10)
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_REVISION_PER_GAP_STEPS", 5)
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_REVISION_MULTI_EVIDENCE_BONUS", 5)
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_REVISION_MAX_STEPS", 50)

    def gaps(critical=0, important=0, minor=0):
        return (
            [{"severity": "critical"}] * critical
            + [{"severity": "important"}] * important
            + [{"severity": "minor"}] * minor
        )

    assert analysis_review.revision_budget(1, gaps(minor=3)) == 0
    assert analysis_review.revision_budget(1, gaps(important=1)) == 15
    assert analysis_review.revision_budget(1, gaps(critical=3, important=1)) == 30
    assert analysis_review.revision_budget(2, gaps(critical=2)) == 25
    assert analysis_review.revision_budget(1, gaps(critical=10, important=5)) == 50


def test_update_and_retract_finding_tools_are_case_scoped_and_update_flags():
    cid, dz_id = db.create_case("Finding edits", "test")
    other_cid, other_dz_id = db.create_case("Other", "test")
    timeline.insert_events(cid, [
        {"timestamp": "2021-01-01T00:00:00Z", "source": "Send", "user": "a", "message": "one"},
        {"timestamp": "2021-01-01T00:01:00Z", "source": "Send", "user": "a", "message": "two"},
    ], tool="ingest", dropzone_id=dz_id)
    dz = db.get_dropzone(dz_id)
    fid = agent._execute_tool(cid, dz, "add_finding", {
        "title": "Rough finding", "severity": "medium", "description": "unclear",
        "rationale": "event 1", "event_ids": [1],
    })["finding_id"]
    upd = agent._execute_tool(cid, dz, "update_finding", {
        "finding_id": fid, "title": "Precise finding", "severity": "high",
        "description": "clear now", "rationale": "events 1 and 2", "event_ids": [1, 2],
    })
    assert upd["updated"] is True
    row = db.one("SELECT * FROM findings WHERE id=?", (fid,))
    assert row["title"] == "Precise finding" and row["severity"] == "high"
    assert json.loads(row["events_json"]) == [1, 2]
    assert set(timeline.flagged_map(cid)) == {1, 2}

    with pytest.raises(ValueError):
        agent._execute_tool(other_cid, db.get_dropzone(other_dz_id), "retract_finding", {
            "finding_id": fid, "reason": "cross-case",
        })

    ret = agent._execute_tool(cid, dz, "retract_finding", {"finding_id": fid, "reason": "duplicate"})
    assert ret["status"] == "retracted"
    row = db.one("SELECT * FROM findings WHERE id=?", (fid,))
    assert row["status"] == "retracted" and row["retracted_reason"] == "duplicate"
    assert timeline.flagged_map(cid) == {}
    listing = agent._execute_tool(cid, dz, "list_evidence", {})
    assert listing["findings"] == []

    assert "update_finding" not in [t["function"]["name"] for t in chat._chat_tools()]
    assert "retract_finding" not in [t["function"]["name"] for t in chat._chat_tools()]
    with pytest.raises(ValueError):
        chat._execute_chat_tool(cid, dz, 1, "retract_finding", {"finding_id": fid, "reason": "no"})


def test_reviewer_disabled_preserves_analysis_without_review(monkeypatch):
    cid, dz_id = db.create_case("Reviewer off", "test")
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_ENABLED", False)
    called = {"review": 0}

    def fake_review(*args, **kwargs):
        called["review"] += 1
        raise AssertionError("reviewer should not run")

    def fake_chat(case_id, messages, tools, model=None, max_tokens=8192, **kwargs):
        if "DFIR report writer" in messages[0]["content"]:
            return _reply("Final summary.")
        return _reply("Draft summary.")

    monkeypatch.setattr(analysis_review, "review_case", fake_review)
    monkeypatch.setattr(agent, "chat", fake_chat)
    assert agent.run_analysis(cid, dz_id) == "Final summary."
    assert called["review"] == 0


def test_reviewer_no_gaps_runs_once_and_records_audit(monkeypatch):
    cid, dz_id = db.create_case("Reviewer ok", "test")
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_ENABLED", True)
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_MAX_PASSES", 2)
    calls = {"review": 0, "main": 0, "report": 0}

    def fake_chat(case_id, messages, tools=None, model=None, max_tokens=8192, **kwargs):
        system = messages[0]["content"]
        if "independent DFIR quality reviewer" in system:
            calls["review"] += 1
            return _reply(json.dumps({"verdict": "ok", "summary": "No blocking gaps.", "gaps": []}))
        if "DFIR report writer" in system:
            calls["report"] += 1
            return _reply("Final summary.")
        calls["main"] += 1
        return _reply("Draft summary.")

    monkeypatch.setattr(agent.llm, "chat", fake_chat)
    assert agent.run_analysis(cid, dz_id) == "Final summary."
    assert calls == {"review": 1, "main": 1, "report": 1}
    audits = [m for m in db.query("SELECT * FROM agent_messages WHERE case_id=? ORDER BY id", (cid,))
              if json.loads(m["extra_json"] or "{}").get("reviewer")]
    assert len(audits) == 1
    assert json.loads(audits[0]["extra_json"])["verdict"] == "ok"


def test_reviewer_gap_triggers_revision_then_verification(monkeypatch):
    cid, dz_id = db.create_case("Reviewer revise", "Investigate mailbox abuse")
    _add_evidence(cid, dz_id)
    timeline.insert_events(cid, [
        {"timestamp": "2021-06-15T09:00:00Z", "source": "Set-InboxRule", "user": "GradyA", "message": "rule"},
        {"timestamp": "2021-06-15T09:01:00Z", "source": "Send", "user": "JoniS", "message": "send"},
    ], tool="ingest", dropzone_id=dz_id)
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_ENABLED", True)
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_MAX_PASSES", 2)
    state = {"review": 0, "initial": 0, "revision": 0, "feedback_seen": False, "report_prompt": ""}

    def fake_chat(case_id, messages, tools=None, model=None, max_tokens=8192, **kwargs):
        system = messages[0]["content"]
        if "independent DFIR quality reviewer" in system:
            state["review"] += 1
            if state["review"] == 1:
                return _reply(json.dumps({
                    "verdict": "revise", "summary": "Missing coverage.",
                    "coverage_review": [
                        {"key": "cov:set-inboxrule", "status": "documented", "finding_ids": [1], "note": "covered"},
                        {"key": "cov:send", "status": "documented", "finding_ids": [1], "note": "covered"},
                    ],
                    "gaps": [{
                        "id": "G1", "key": "coverage:jonis-send", "severity": "critical", "category": "coverage",
                        "where": "summary", "issue": "JoniS send activity is not documented",
                        "why": "summary implies abuse", "suggested_check": "query Send events",
                    }],
                }))
            return _reply(json.dumps({
                "verdict": "ok", "summary": "Resolved.",
                "coverage_review": [
                    {"key": "cov:set-inboxrule", "status": "documented", "finding_ids": [1], "note": "covered"},
                    {"key": "cov:send", "status": "documented", "finding_ids": [1], "note": "covered"},
                ],
                "gaps": [],
            }))
        if "DFIR report writer" in system:
            state["report_prompt"] = messages[1]["content"]
            return _reply("Final revised summary.")
        if any("Independent reviewer pass 1" in str(m.get("content") or "") for m in messages):
            state["feedback_seen"] = True
            state["revision"] += 1
            if state["revision"] == 1:
                fid = db.one("SELECT id FROM findings WHERE case_id=? ORDER BY id LIMIT 1", (case_id,))["id"]
                return _reply("", [_tool_call("u1", "update_finding", {
                    "finding_id": fid, "description": "JoniS Send event documented",
                    "rationale": "event 2", "event_ids": [2],
                })])
            return _reply("Revised draft with JoniS activity.")
        state["initial"] += 1
        if state["initial"] == 1:
            return _reply("", [_tool_call("f1", "add_finding", {
                "title": "Initial finding", "severity": "high",
                "description": "needs revision", "rationale": "event 1", "event_ids": [1],
            })])
        return _reply("Initial draft.")

    monkeypatch.setattr(agent.llm, "chat", fake_chat)
    assert agent.run_analysis(cid, dz_id) == "Final revised summary."
    assert state["review"] == 2
    assert state["feedback_seen"] is True
    assert "JoniS Send event documented" in state["report_prompt"]
    finding = db.one("SELECT * FROM findings WHERE case_id=? ORDER BY id LIMIT 1", (cid,))
    assert finding["description"] == "JoniS Send event documented"
    assert json.loads(finding["events_json"]) == [2]
    assert "Initial draft" not in state["report_prompt"] and "Revised draft" in state["report_prompt"]
    audits = [m for m in db.query("SELECT * FROM agent_messages WHERE case_id=? ORDER BY id", (cid,))
              if json.loads(m["extra_json"] or "{}").get("reviewer")]
    assert len(audits) >= 2


def test_reviewer_unresolved_gaps_after_pass2_go_to_report_writer(monkeypatch):
    cid, dz_id = db.create_case("Reviewer unresolved", "test")
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_ENABLED", True)
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_MAX_PASSES", 3)
    state = {"review": 0, "revising": False, "report_prompt": ""}

    def fake_chat(case_id, messages, tools=None, model=None, max_tokens=8192, **kwargs):
        system = messages[0]["content"]
        if "independent DFIR quality reviewer" in system:
            state["review"] += 1
            return _reply(json.dumps({
                "verdict": "revise", "summary": "Still missing.",
                "gaps": [{
                    "id": "G1", "severity": "important", "category": "proof",
                    "where": "summary", "issue": "Unsupported admin setup claim",
                    "why": "no evidence cited", "suggested_check": "cite admin events",
                }],
            }))
        if "DFIR report writer" in system:
            state["report_prompt"] = messages[1]["content"]
            return _reply("Final with unresolved gap.")
        if any("Independent reviewer pass 1" in str(m.get("content") or "") for m in messages):
            state["revising"] = True
            return _reply("Revised draft.")
        return _reply("Initial draft.")

    monkeypatch.setattr(agent.llm, "chat", fake_chat)
    summary = agent.run_analysis(cid, dz_id)
    assert "Final with unresolved gap." in summary
    assert "### Unresolved reviewer gaps" in summary
    assert "Unsupported admin setup claim" in summary
    assert state["review"] == 2 and state["revising"] is True
    assert "Reviewer gaps still unresolved" in state["report_prompt"]
    assert "Unsupported admin setup claim" in state["report_prompt"]


def test_reviewer_invalid_json_fails_open(monkeypatch):
    cid, dz_id = db.create_case("Reviewer invalid", "test")
    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_ENABLED", True)
    state = {"review": 0}

    def fake_chat(case_id, messages, tools=None, model=None, max_tokens=8192, **kwargs):
        system = messages[0]["content"]
        if "independent DFIR quality reviewer" in system:
            state["review"] += 1
            return _reply("not json at all")
        if "DFIR report writer" in system:
            return _reply("Final summary.")
        return _reply("Draft summary.")

    monkeypatch.setattr(agent.llm, "chat", fake_chat)
    assert agent.run_analysis(cid, dz_id) == "Final summary."
    assert state["review"] == 2
    assert db.get_case(cid)["status"] == "analyzed"
    error_audits = [m for m in db.query("SELECT * FROM agent_messages WHERE case_id=? ORDER BY id", (cid,))
                    if json.loads(m["extra_json"] or "{}").get("reviewer")]
    assert error_audits and json.loads(error_audits[0]["extra_json"])["verdict"] == "error"


def test_parse_review_json_with_surrounding_text():
    raw = 'Here is the review:\n{"verdict": "ok", "summary": "fine", "gaps": []}\nDone.'
    parsed = analysis_review._parse_review_json(raw)
    assert parsed and parsed["verdict"] == "ok"


def test_coverage_checklist_missing_classification_adds_mandatory_gap():
    coverage = {"high_signal_uncited": [{
        "key": "cov:set-inboxrule", "source": "Set-InboxRule", "uncited": 2,
        "sample_event_ids": [10, 11],
    }]}
    review = analysis_review._normalize_review({"verdict": "ok", "summary": "looks fine", "gaps": []}, coverage)
    assert review["verdict"] == "revise"
    gaps = review["gaps"]
    assert len(gaps) == 1
    assert gaps[0]["key"] == "cov:set-inboxrule" and gaps[0]["severity"] == "important"
    assert review["coverage_review"][0]["status"] == "missing"


def test_process_graph_shows_reviewer_and_revision():
    from app import process_graph
    cid, dz_id = db.create_case("Graph reviewer", "test")
    db.execute(
        "INSERT INTO agent_messages(case_id,role,content,extra_json,created_at) VALUES(?,?,?,?,?)",
        (cid, "user", "feedback", json.dumps({
            "reviewer": True, "round": 1, "verdict": "revise", "revision_budget": 25,
            "gaps": [{"severity": "critical"}, {"severity": "important"}],
        }), db.now()),
    )
    db.execute(
        "INSERT INTO agent_messages(case_id,role,content,extra_json,created_at) VALUES(?,?,?,?,?)",
        (cid, "user", "verified", json.dumps({
            "reviewer": True, "round": 2, "verdict": "ok", "gaps": [],
        }), db.now()),
    )
    graph = process_graph.build_process_graph(cid)
    assert 'subgraph P_REVIEW["4. Analysis review and revision"]' in graph
    assert "Deterministic coverage scan" in graph
    assert "Reviewer pass 1" in graph and "verdict: revise" in graph
    assert "Analyst revision" in graph and "up to 25 total steps" in graph
    assert "Reviewer pass 2" in graph and "verdict: ok" in graph
    assert 'subgraph P5["5. Outputs"]' in graph
    edges = [line for line in graph.splitlines() if line.strip().startswith(("REVIEW_", "REVISION_", "COVERAGE"))]
    assert any("COVERAGE" in line and "REVIEW_1" in line for line in edges)
    assert any("REVIEW_1" in line and "REVISION_1" in line for line in edges)
    assert any("REVISION_1" in line and "REVIEW_2" in line for line in edges)


def test_reviewer_tool_whitelist_and_read_only_tools(monkeypatch):
    cid, dz_id = db.create_case("Reviewer tools", "test")
    art = _add_evidence(cid, dz_id)
    timeline.insert_events(cid, [
        {"timestamp": "2021-01-01T00:00:00Z", "source": "Send", "user": "JoniS", "src_ip": "1.2.3.4", "message": "x"},
    ], tool="ingest", dropzone_id=dz_id)
    with pytest.raises(ValueError):
        analysis_review._execute_review_tool(cid, "update_finding", {"finding_id": 1})
    with pytest.raises(ValueError):
        analysis_review._execute_review_tool(cid, "run_tool", {"tool": "plaso"})
    sql = analysis_review._execute_review_tool(cid, "sql_query", {"sql": "SELECT count(*) FROM events"})
    assert sql["rows"] == [[1]]
    listing = analysis_review._execute_review_tool(cid, "list_evidence", {})
    assert listing["total_artifacts"] == 1 and listing["artifacts"][0]["id"] == art["id"]
    read = analysis_review._execute_review_tool(cid, "read_artifact", {"artifact_id": art["id"]})
    assert "evidence" in read["content"]

    monkeypatch.setattr(config, "ANALYSIS_REVIEWER_TOOL_STEPS", 3)
    calls = {"review": 0}

    def fake_chat(case_id, messages, tools=None, model=None, max_tokens=8192, **kwargs):
        calls["review"] += 1
        if calls["review"] == 1:
            return _reply("", [_tool_call("q1", "sql_query", {"sql": "SELECT count(*) FROM events"})])
        return _reply(json.dumps({"verdict": "ok", "summary": "verified", "gaps": []}))

    monkeypatch.setattr(analysis_review.llm, "chat", fake_chat)
    review = analysis_review.review_case(cid, [], "draft", {"events_total": 1}, round_no=1)
    assert review["verdict"] == "ok" and calls["review"] == 2
