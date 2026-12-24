import json
import os
import re
import sqlite3
import sys
from pathlib import Path


def emit(obj, code=0):
    text = json.dumps(obj, indent=1, default=str)
    try:
        Path("/output/result.json").write_text(text, encoding="utf-8")
    except Exception:
        pass
    print(text)
    return code


def sanitize_output(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        return f"<blob {len(bytes(v))} bytes>"
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    return str(v)


def main():
    params = json.loads(os.environ.get("TOOL_PARAMS_JSON", "{}"))
    inputs = json.loads(os.environ.get("TOOL_INPUTS_JSON", "[]"))
    if not inputs:
        return emit({"error": "pass a sqlite database artifact as input_artifact_ids"}, 1)
    path = inputs[0]
    p = Path(path)
    ext = p.suffix.lower()
    if not p.exists():
        return emit({"error": f"file not found: {path}"}, 1)
    if ext in (".edb", ".ese"):
        return emit({"error": "ESE/EDB databases are not supported by db-reader; use the dissect tool instead"}, 1)
    if ext not in (".sqlite", ".sqlite3", ".db", ".db3", ""):
        return emit({"error": f"unsupported database type: {ext}"}, 1)
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        return emit({"error": f"cannot open sqlite database: {exc}"}, 1)
    con.row_factory = sqlite3.Row
    sql = (params.get("sql") or "").strip()
    limit = max(1, min(int(params.get("limit") or 100), 1000))
    try:
        if not sql:
            tables = []
            rows = con.execute(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            for r in rows:
                name = r["name"]
                try:
                    cnt = con.execute(f'SELECT COUNT(*) FROM "{name.replace(chr(34), chr(34)*2)}"').fetchone()[0]
                except sqlite3.Error:
                    cnt = None
                cols = con.execute(f'PRAGMA table_info("{name.replace(chr(34), chr(34)*2)}")').fetchall()
                tables.append({
                    "name": name, "type": r["type"], "rows": cnt,
                    "columns": [{"name": c["name"], "type": c["type"]} for c in cols],
                })
            return emit({"database": path, "tables": tables}, 0)
        stmt = sql.rstrip(";").strip()
        if not re.match(r"(?is)^(select|with|pragma|explain|describe)\b", stmt):
            return emit({"error": "Only read-only queries (SELECT/WITH/PRAGMA/EXPLAIN) are allowed"}, 1)
        if ";" in stmt:
            return emit({"error": "Only a single SQL statement is allowed"}, 1)
        cur = con.execute(stmt)
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchmany(limit)
        out = [{c: sanitize_output(r[c]) for c in cols} for r in rows]
        return emit({"database": path, "columns": cols, "rows": out, "row_count": len(out)}, 0)
    except sqlite3.Error as exc:
        return emit({"error": str(exc)}, 1)
    finally:
        con.close()


if __name__ == "__main__":
    sys.exit(main())
