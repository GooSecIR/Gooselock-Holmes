import json
import os
import sqlite3
import sys
from pathlib import Path

DB = os.environ.get("KNOWLEDGE_DB", "/knowledge/knowledge.db")


def emit(obj, code=0):
    text = json.dumps(obj, indent=1, default=str)
    try:
        Path("/output/result.json").write_text(text, encoding="utf-8")
    except Exception:
        pass
    print(text)
    return code


def main():
    params = json.loads(os.environ.get("TOOL_PARAMS_JSON", "{}"))
    dataset = str(params.get("dataset") or "search").strip().lower()
    query = str(params.get("query") or "").strip()
    limit = max(1, min(int(params.get("limit") or 20), 100))
    if not os.path.exists(DB):
        return emit({"error": "offline knowledge database is not built"}, 1)
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    like = f"%{query}%"
    try:
        if dataset == "kev":
            if query:
                rows = con.execute(
                    "SELECT cve_id, vendor, product, name, date_added, due_date, short_description, "
                    "required_action, known_ransomware, notes, cwes FROM kev WHERE cve_id = ? OR vendor LIKE ? "
                    "OR product LIKE ? OR name LIKE ? OR short_description LIKE ? ORDER BY date_added DESC LIMIT ?",
                    (query.upper(), like, like, like, like, limit),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT cve_id, vendor, product, name, date_added, due_date, short_description, "
                    "required_action, known_ransomware, notes, cwes FROM kev ORDER BY date_added DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            res = [dict(r) for r in rows]
            return emit({"dataset": "kev", "query": query, "count": len(res), "results": res})

        if dataset == "attack":
            if query:
                rows = con.execute(
                    "SELECT stix_id, type, attack_id, name, description, tactics, platforms, aliases "
                    "FROM attack_objects WHERE is_revoked = 0 AND is_deprecated = 0 AND (upper(attack_id) = ? "
                    "OR name LIKE ? OR attack_id LIKE ? OR description LIKE ? OR aliases LIKE ?) "
                    "ORDER BY CASE WHEN upper(attack_id) = ? THEN 0 ELSE 1 END, type, name LIMIT ?",
                    (query.upper(), like, like, like, like, query.upper(), limit),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT stix_id, type, attack_id, name, description, tactics, platforms, aliases "
                    "FROM attack_objects WHERE is_revoked = 0 AND is_deprecated = 0 ORDER BY type, name LIMIT ?",
                    (limit,),
                ).fetchall()
            res = []
            for r in rows:
                d = dict(r)
                d["description"] = (d.get("description") or "")[:2000]
                if query and query.upper().startswith(("T", "G", "S", "M")) and d.get("attack_id"):
                    rels = con.execute(
                        "SELECT target_ref, relationship_type FROM attack_relationships WHERE source_ref=? LIMIT 15",
                        (d["stix_id"],),
                    ).fetchall()
                    d["relationships"] = [dict(x) for x in rels]
                res.append(d)
            return emit({"dataset": "attack", "query": query, "count": len(res), "results": res})

        if dataset == "nvd":
            if query:
                rows = con.execute(
                    "SELECT cve_id, published, last_modified, vuln_status, description, cvss_version, "
                    "base_score, base_severity, vector, cwe_ids, references_json, source_year FROM nvd "
                    "WHERE upper(cve_id) = ? OR description LIKE ? ORDER BY CASE WHEN upper(cve_id) = ? THEN 0 ELSE 1 END, "
                    "published DESC LIMIT ?",
                    (query.upper(), like, query.upper(), limit),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT cve_id, published, last_modified, vuln_status, description, cvss_version, "
                    "base_score, base_severity, vector, cwe_ids, references_json, source_year FROM nvd "
                    "ORDER BY published DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            res = []
            for r in rows:
                d = dict(r)
                try:
                    d["references"] = json.loads(d.pop("references_json") or "[]")[:8]
                except Exception:
                    d["references"] = []
                res.append(d)
            out = {"dataset": "nvd", "query": query, "count": len(res), "results": res}
            if not res and query:
                out["note"] = ("Not found in bundled NVD subset (2024-2026). Use the cve-research tool with "
                               "action=cve to query NVD online and fetch references.")
            return emit(out)

        # search across all
        out = {"dataset": "search", "query": query, "results": {}}
        if query.upper().startswith("CVE-"):
            out["results"]["kev"] = [dict(r) for r in con.execute(
                "SELECT * FROM kev WHERE upper(cve_id)=? LIMIT ?", (query.upper(), limit)
            ).fetchall()]
            out["results"]["nvd"] = [dict(r) for r in con.execute(
                "SELECT cve_id, published, base_score, base_severity, description, cwe_ids, references_json "
                "FROM nvd WHERE upper(cve_id)=? LIMIT ?", (query.upper(), limit)
            ).fetchall()]
            for n in out["results"]["nvd"]:
                try:
                    n["references"] = json.loads(n.pop("references_json") or "[]")[:8]
                except Exception:
                    n["references"] = []
            out["results"]["attack"] = []
            return emit(out)
        out["results"]["kev"] = [dict(r) for r in con.execute(
            "SELECT cve_id, vendor, product, name, date_added, short_description FROM kev WHERE vendor LIKE ? "
            "OR product LIKE ? OR name LIKE ? OR short_description LIKE ? ORDER BY date_added DESC LIMIT ?",
            (like, like, like, like, min(limit, 10)),
        ).fetchall()]
        out["results"]["attack"] = [dict(r) for r in con.execute(
            "SELECT attack_id, type, name, description, tactics, platforms FROM attack_objects WHERE is_revoked=0 "
            "AND is_deprecated=0 AND (name LIKE ? OR attack_id LIKE ? OR description LIKE ?) LIMIT ?",
            (like, like, like, min(limit, 15)),
        ).fetchall()]
        for a in out["results"]["attack"]:
            a["description"] = (a.get("description") or "")[:600]
        out["results"]["nvd"] = [dict(r) for r in con.execute(
            "SELECT cve_id, published, base_score, base_severity, description, cwe_ids FROM nvd "
            "WHERE description LIKE ? ORDER BY published DESC LIMIT ?",
            (like, min(limit, 10)),
        ).fetchall()]
        return emit(out)
    except sqlite3.Error as exc:
        return emit({"error": str(exc)}, 1)
    finally:
        con.close()


if __name__ == "__main__":
    sys.exit(main())
