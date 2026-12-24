#!/usr/bin/env python3
"""Ephemeral PostgreSQL dump importer + read-only query tool."""
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
from datetime import date, datetime, time as dtime
from decimal import Decimal
from pathlib import Path


def jsonable(v):
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return f"<blob {len(bytes(v))} bytes>"
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, (datetime, date, dtime)):
        return v.isoformat()
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    return str(v)


def emit(obj, code=0):
    out = json.dumps(obj, indent=1, default=str)
    try:
        Path("/output/result.json").write_text(out, encoding="utf-8")
    except Exception:
        pass
    print(out)
    return code


def which_any(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def pg_bindir():
    try:
        out = subprocess.check_output(["pg_config", "--bindir"], text=True, timeout=10).strip()
        if out and Path(out).is_dir():
            return Path(out)
    except Exception:
        pass
    candidates = sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True) if Path("/usr/lib/postgresql").exists() else []
    return candidates[0] if candidates else Path("/usr/bin")


def run(cmd, *, input_text=None, timeout=600, env=None):
    return subprocess.run(
        cmd, input=input_text, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=timeout, env=env,
    )




def _snap_sanitize(name):
    s = re.sub(r"[^A-Za-z0-9_]", "_", str(name or "table"))
    s = re.sub(r"_+", "_", s).strip("_") or "table"
    if s[0].isdigit():
        s = "_" + s
    return s


def _sqlite_type(dtype):
    t = str(dtype or "").lower()
    if "int" in t:
        return "INTEGER"
    if any(x in t for x in ("numeric", "decimal", "real", "double", "float", "money")):
        return "REAL"
    if "bytea" in t or "binary" in t:
        return "BLOB"
    return "TEXT"


def _sqlite_val(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, bool) or v is None or isinstance(v, (int, float, str)):
        return v
    if isinstance(v, Decimal):
        return str(v)
    if isinstance(v, (datetime, date, dtime)):
        return v.isoformat()
    if isinstance(v, (list, tuple, dict)):
        return json.dumps(v, ensure_ascii=False, default=str)
    if hasattr(v, "isoformat"):
        try:
            return v.isoformat()
        except Exception:
            pass
    return str(v)


def _quote_sqlite_ident(name):
    return '"' + str(name).replace('"', '""') + '"'


def persist_sqlite_snapshot_pg(sockdir, dbs, database_param):
    import psycopg2

    selected = [database_param] if database_param else list(dbs)
    multi_db = len(selected) > 1
    out_path = Path("/output/dump_snapshot.sqlite")
    meta_path = Path("/output/dump_snapshot.json")
    for p in (out_path, meta_path):
        try:
            p.unlink()
        except Exception:
            pass
    sq = sqlite3.connect(str(out_path))
    sq.execute("PRAGMA synchronous=OFF")
    sq.execute("PRAGMA journal_mode=MEMORY")
    mapping = []
    errors = []
    try:
        for db in selected:
            con = psycopg2.connect(host=str(sockdir), user="app", dbname=db)
            try:
                cur = con.cursor()
                cur.execute(
                    "SELECT table_schema, table_name FROM information_schema.tables "
                    "WHERE table_schema NOT IN ('pg_catalog','information_schema') "
                    "AND table_type='BASE TABLE' ORDER BY table_schema, table_name"
                )
                tables = cur.fetchall()
                cur.close()
                for schema, tname in tables:
                    cur = con.cursor()
                    try:
                        cur.execute(
                            "SELECT column_name, data_type FROM information_schema.columns "
                            "WHERE table_schema=%s AND table_name=%s ORDER BY ordinal_position",
                            (schema, tname),
                        )
                        cols = cur.fetchall()
                        if not cols:
                            continue
                        parts = []
                        if multi_db:
                            parts.append(_snap_sanitize(db))
                        if str(schema) != "public":
                            parts.append(_snap_sanitize(schema))
                        parts.append(_snap_sanitize(tname))
                        sname = _snap_sanitize("__".join(parts))
                        existing = {m["snapshot_table"] for m in mapping}
                        if sname in existing:
                            i = 1
                            while f"{sname}_{i}" in existing:
                                i += 1
                            sname = f"{sname}_{i}"
                        defs = ", ".join(f"{_quote_sqlite_ident(c[0])} {_sqlite_type(c[1])}" for c in cols)
                        sq.execute(f"CREATE TABLE {_quote_sqlite_ident(sname)} ({defs})")
                        qs = '"' + str(schema).replace('"', '""') + '"'
                        qt = '"' + str(tname).replace('"', '""') + '"'
                        cur.execute(f"SELECT * FROM {qs}.{qt}")
                        placeholders = ",".join("?" for _ in cols)
                        ins = f"INSERT INTO {_quote_sqlite_ident(sname)} VALUES ({placeholders})"
                        while True:
                            batch = cur.fetchmany(1000)
                            if not batch:
                                break
                            sq.executemany(ins, [[_sqlite_val(v) for v in row] for row in batch])
                        mapping.append({"snapshot_table": sname, "database": db,
                                        "schema": schema, "table": tname})
                    except Exception as exc:
                        errors.append(f"{db}.{schema}.{tname}: {str(exc)[:200]}")
                    finally:
                        cur.close()
            finally:
                con.close()
        sq.commit()
    finally:
        sq.close()
    meta = {
        "engine": "postgresql",
        "snapshot": "/output/dump_snapshot.sqlite",
        "tables": mapping,
        "errors": errors,
    }
    meta_path.write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    return {"path": "/output/dump_snapshot.sqlite", "metadata_path": "/output/dump_snapshot.json",
            "tables": mapping, "errors": errors}


def main():
    params = json.loads(os.environ.get("TOOL_PARAMS_JSON", "{}") or "{}")
    inputs = json.loads(os.environ.get("TOOL_INPUTS_JSON", "[]") or "[]")
    src = Path(sys.argv[1] if len(sys.argv) > 1 else (inputs[0] if inputs else ""))
    if not src.is_file():
        return emit({"error": f"input not found: {src}"}, 1)
    max_rows = max(1, min(int(params.get("max_rows") or 200), 1000))
    database_param = str(params.get("database") or "").strip()
    persist = str(params.get("persist", "")).strip().lower() in ("1", "true", "yes", "on")
    sql = str(params.get("sql") or "").strip()
    if sql:
        stmt = sql.rstrip(";").strip()
        if ";" in stmt:
            return emit({"error": "Only a single SQL statement is allowed"}, 1)
        if not re.match(r"(?is)^(select|with|show|describe|desc|explain|table)\b", stmt):
            return emit({"error": "Only read-only SELECT/WITH/SHOW/DESCRIBE/EXPLAIN/TABLE queries are allowed"}, 1)

    bindir = pg_bindir()
    initdb = bindir / "initdb"
    pg_ctl = bindir / "pg_ctl"
    psql = bindir / "psql"
    pg_restore = bindir / "pg_restore"
    for b in (initdb, pg_ctl, psql):
        if not b.exists():
            return emit({"error": f"PostgreSQL binary missing: {b}"}, 1)

    scratch = Path("/scratch")
    scratch.mkdir(parents=True, exist_ok=True)
    datadir = scratch / "pgdata"
    shutil.rmtree(datadir, ignore_errors=True)
    sockdir = scratch / "pgsock"
    if sockdir.exists():
        shutil.rmtree(sockdir, ignore_errors=True)
    sockdir.mkdir(parents=True, exist_ok=True)
    logfile = scratch / "postgres.log"
    started = False
    try:
        init = run([str(initdb), "-D", str(datadir), "-U", "app", "--auth=trust",
                    "--no-locale", "--encoding=UTF8"], timeout=180)
        if init.returncode != 0:
            return emit({"error": "initdb failed", "log": (init.stderr or init.stdout)[-4000:]}, 1)
        options = (
            f"-c listen_addresses='' -k {sockdir} -c fsync=off -c synchronous_commit=off "
            "-c full_page_writes=off -c shared_buffers=128MB -c max_connections=10 "
            "-c statement_timeout=120000"
        )
        start = run([str(pg_ctl), "-D", str(datadir), "-l", str(logfile), "-o", options, "-w", "start"], timeout=120)
        if start.returncode != 0:
            log = logfile.read_text(errors="replace")[-4000:] if logfile.exists() else ""
            return emit({"error": "pg_ctl start failed", "log": (start.stderr or "") + "\n" + log}, 1)
        started = True
        env = os.environ.copy()
        env["PGHOST"] = str(sockdir)
        env["PGUSER"] = "app"
        psql_cmd = [str(psql), "-h", str(sockdir), "-U", "app", "-v", "ON_ERROR_STOP=0"]
        createdb = run(psql_cmd + ["-d", "postgres", "-c", "CREATE DATABASE forensic"], timeout=60, env=env)
        if createdb.returncode != 0:
            return emit({"error": "could not create forensic database", "log": createdb.stderr[-4000:]}, 1)

        with open(src, "rb") as fh:
            magic = fh.read(5)
        if magic == b"PGDMP" and pg_restore.exists():
            imp = run(
                [str(pg_restore), "-h", str(sockdir), "-U", "app", "-d", "forensic",
                 "--no-owner", "--no-privileges", str(src)],
                timeout=600, env=env,
            )
        else:
            imp = run(
                psql_cmd + ["-d", "forensic", "-f", str(src)],
                timeout=600, env=env,
            )
        import_log = (imp.stderr or "")[-4000:]

        dbs_out = run(
            psql_cmd + ["-d", "postgres", "-At", "-c",
                        "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname NOT IN ('postgres') ORDER BY datname"],
            timeout=60, env=env,
        )
        dbs = [x.strip() for x in (dbs_out.stdout or "").splitlines() if x.strip()] or ["forensic"]

        ro_user = "ro_" + secrets.token_hex(6)
        ro_pw = secrets.token_hex(16)
        admin_setup = (
            f"CREATE ROLE \"{ro_user}\" LOGIN PASSWORD '{ro_pw}'; "
            f"ALTER ROLE \"{ro_user}\" SET default_transaction_read_only = on; "
            f"ALTER ROLE \"{ro_user}\" SET statement_timeout = '120s';"
        )
        setup = run(psql_cmd + ["-d", "postgres", "-c", admin_setup], timeout=60, env=env)
        if setup.returncode != 0:
            return emit({"error": "could not create read-only role", "log": setup.stderr[-4000:]}, 1)
        for db in dbs:
            q = run(psql_cmd + ["-d", db, "-c", f'GRANT CONNECT ON DATABASE "{db}" TO "{ro_user}"'], timeout=60, env=env)
            grant_sql = f"""
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema' LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', r.nspname, '{ro_user}');
    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', r.nspname, '{ro_user}');
  END LOOP;
END $$;
"""
            run(psql_cmd + ["-d", db, "-c", grant_sql], timeout=60, env=env)

        snapshot = None
        if persist:
            try:
                snapshot = persist_sqlite_snapshot_pg(sockdir, dbs, database_param)
            except Exception as exc:
                snapshot = {"error": str(exc)[:500]}
        import psycopg2
        target_db = database_param or (dbs[0] if len(dbs) == 1 else "forensic")
        if sql and database_param and database_param not in dbs:
            return emit({"error": f"database not found; available: {', '.join(dbs)}"}, 1)
        con = psycopg2.connect(
            host=str(sockdir), user=ro_user, password=ro_pw, dbname=target_db,
            connect_timeout=10, options="-c default_transaction_read_only=on -c statement_timeout=120000",
        )
        try:
            con.autocommit = True
            cur = con.cursor()
            if not sql:
                dbs_info = []
                target_dbs = [database_param] if database_param else dbs
                for db in target_dbs:
                    if db not in dbs:
                        continue
                    c2 = con if db == target_db else psycopg2.connect(
                        host=str(sockdir), user=ro_user, password=ro_pw, dbname=db,
                        connect_timeout=10, options="-c default_transaction_read_only=on -c statement_timeout=120000",
                    )
                    try:
                        cur2 = c2.cursor()
                        cur2.execute(
                            "SELECT n.nspname, c.relname, c.relkind, c.reltuples "
                            "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                            "WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname NOT LIKE 'pg_%' "
                            "AND n.nspname <> 'information_schema' ORDER BY 1,2"
                        )
                        tables = []
                        for schema, name, relkind, approx in cur2.fetchall():
                            cur2.execute(
                                "SELECT column_name, data_type FROM information_schema.columns "
                                "WHERE table_schema=%s AND table_name=%s ORDER BY ordinal_position", (schema, name)
                            )
                            cols = [{"name": c[0], "type": c[1]} for c in cur2.fetchall()]
                            tables.append({"schema": schema, "name": name, "type": relkind,
                                           "estimated_rows": float(approx) if approx is not None and approx >= 0 else None,
                                           "columns": cols})
                        dbs_info.append({"name": db, "tables": tables})
                    finally:
                        if c2 is not con:
                            c2.close()
                out = {
                    "engine": "postgresql",
                    "import_exit_code": imp.returncode,
                    "import_log": import_log,
                    "databases": dbs_info,
                }
                if snapshot is not None:
                    out["snapshot"] = snapshot
                return emit(out)
            cur.execute(stmt)
            cols = [d[0] for d in (cur.description or [])]
            rows = cur.fetchmany(max_rows) if cur.description else []
            out = {
                "engine": "postgresql",
                "import_exit_code": imp.returncode,
                "import_log": import_log,
                "columns": cols,
                "rows": [{c: jsonable(v) for c, v in zip(cols, r)} for r in rows],
                "row_count": len(rows),
            }
            if snapshot is not None:
                out["snapshot"] = snapshot
            return emit(out)
        finally:
            con.close()
    except Exception as exc:
        return emit({"error": str(exc)}, 1)
    finally:
        if started:
            try:
                run([str(pg_ctl), "-D", str(datadir), "-m", "fast", "-w", "stop"], timeout=60)
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
