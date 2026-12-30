import json
import os
import re
import sqlite3
import sys
from pathlib import Path

import duckdb
import pandas as pd


def qid(name):
    return '"' + str(name).replace('"', '""') + '"'


def lit(value):
    return "'" + str(value).replace("'", "''") + "'"


def sanitize(stem):
    s = re.sub(r"\W+", "_", str(stem)).strip("_")
    if not s:
        s = "v"
    if s[0].isdigit():
        s = "_" + s
    return s


def jsonable(v):
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    try:
        import datetime
        import decimal
        if isinstance(v, (datetime.datetime, datetime.date)):
            return v.isoformat()
        if isinstance(v, decimal.Decimal):
            return float(v)
    except Exception:
        pass
    return str(v)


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
    inputs = json.loads(os.environ.get("TOOL_INPUTS_JSON", "[]"))
    sql = (params.get("sql") or "").strip()
    max_rows = max(1, min(int(params.get("max_rows") or 200), 1000))
    save_format = str(params.get("save_format") or "none").strip().lower()
    if not sql:
        return emit({"error": "sql parameter is required"}, 1)
    if save_format not in ("none", "csv", "parquet"):
        return emit({"error": "save_format must be one of: none, csv, parquet"}, 1)

    con = duckdb.connect(":memory:")
    used = set()
    views = []
    notes = []
    registered = []

    reg_counter = [0]

    def register_df(view_name, df, source):
        reg_counter[0] += 1
        tmp = f"_df_reg_{reg_counter[0]}"
        con.register(tmp, df)
        registered.append(df)
        con.execute(f"CREATE VIEW {qid(view_name)} AS SELECT * FROM {tmp}")
        views.append({"name": view_name, "source": source, "rows": int(len(df))})

    for path in inputs:
        p = Path(path)
        ext = p.suffix.lower()
        base = sanitize(p.stem)
        name = base
        n = 1
        while name in used:
            n += 1
            name = f"{base}_{n}"
        used.add(name)
        if not p.exists():
            notes.append(f"{path}: missing")
            continue
        try:
            if ext == ".parquet":
                con.execute(f"CREATE VIEW {qid(name)} AS SELECT * FROM read_parquet({lit(path)})")
                views.append({"name": name, "source": path})
            elif ext in (".csv", ".tsv"):
                delim = ", delim='\\t'" if ext == ".tsv" else ""
                con.execute(f"CREATE VIEW {qid(name)} AS SELECT * FROM read_csv_auto({lit(path)}{delim})")
                views.append({"name": name, "source": path})
            elif ext in (".json", ".jsonl", ".ndjson"):
                con.execute(f"CREATE VIEW {qid(name)} AS SELECT * FROM read_json_auto({lit(path)})")
                views.append({"name": name, "source": path})
            elif ext in (".xlsx", ".xls", ".xlsm", ".xlsb", ".ods"):
                sheets = pd.read_excel(p, sheet_name=None)
                for sheet, df in sheets.items():
                    vname = name if len(sheets) == 1 else f"{name}__{sanitize(sheet)}"
                    if vname in used and vname != name:
                        vname = f"{vname}_{n}"
                    used.add(vname)
                    register_df(vname, df, f"{path} [sheet {sheet}]")
            elif ext in (".sqlite", ".sqlite3", ".db", ".db3"):
                con_sqlite = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                tables = [r[0] for r in con_sqlite.execute(
                    "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()]
                if not tables:
                    notes.append(f"{path}: no tables")
                for table in tables:
                    df = pd.read_sql_query(f'SELECT * FROM "{table.replace(chr(34), chr(34)*2)}" LIMIT 500000', con_sqlite)
                    vbase = f"{name}__{sanitize(table)}"
                    vname = vbase
                    while vname in used:
                        n += 1
                        vname = f"{vbase}_{n}"
                    used.add(vname)
                    register_df(vname, df, f"{path} [table {table}]")
                    if len(tables) == 1 and name not in used:
                        used.add(name)
                        register_df(name, df, f"{path} [table {table}]")
                con_sqlite.close()
            else:
                notes.append(f"{path}: unsupported type for duckdb tool ({ext})")
        except Exception as exc:
            notes.append(f"{path}: {exc}")

    stmt = sql.rstrip(";").strip()
    if not re.match(r"(?is)^(select|with|describe|show|summarize|pragma|explain)\b", stmt):
        return emit({"error": "Only read-only queries (SELECT/WITH/DESCRIBE/SHOW) are allowed", "views": views, "notes": notes}, 1)
    if ";" in stmt:
        return emit({"error": "Only a single SQL statement is allowed", "views": views, "notes": notes}, 1)
    if save_format != "none" and not re.match(r"(?is)^(select|with)\b", stmt):
        return emit({"error": "save_format requires a SELECT/WITH query", "views": views, "notes": notes}, 1)
    try:
        saved = None
        if save_format != "none":
            con.execute(f"CREATE OR REPLACE TEMP TABLE _filtered_export AS {stmt}")
            filename = f"filtered.{save_format}"
            target = f"/output/{filename}"
            if save_format == "csv":
                con.execute(f"COPY _filtered_export TO {lit(target)} (FORMAT CSV, HEADER TRUE)")
            else:
                con.execute(f"COPY _filtered_export TO {lit(target)} (FORMAT PARQUET)")
            saved = {
                "file": filename,
                "path": target,
                "format": save_format,
                "rows": int(con.execute("SELECT COUNT(*) FROM _filtered_export").fetchone()[0]),
            }
            cur = con.execute("SELECT * FROM _filtered_export")
        else:
            cur = con.execute(stmt)
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchmany(max_rows)
        out_rows = [[jsonable(v) for v in r] for r in rows]
        payload = {"columns": cols, "rows": out_rows, "row_count": len(out_rows), "views": views, "notes": notes}
        if saved:
            payload["saved_file"] = saved
        return emit(payload, 0)
    except Exception as exc:
        return emit({"error": str(exc), "views": views, "notes": notes}, 1)


if __name__ == "__main__":
    sys.exit(main())
