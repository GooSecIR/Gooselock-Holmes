#!/usr/bin/env python3
"""Ephemeral MariaDB/MySQL dump importer + read-only query tool."""
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path


def jsonable(v):
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return f"<blob {len(bytes(v))} bytes>"
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    if hasattr(v, "isoformat"):
        try:
            return v.isoformat()
        except Exception:
            pass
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


def stop_server(proc):
    if not proc:
        return
    try:
        proc.terminate()
        proc.wait(timeout=15)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass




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
    if any(x in t for x in ("decimal", "numeric", "float", "double", "real")):
        return "REAL"
    if any(x in t for x in ("blob", "binary", "bytea")):
        return "BLOB"
    return "TEXT"


def _sqlite_val(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, bool) or v is None or isinstance(v, (int, float, str)):
        return v
    if isinstance(v, Decimal):
        return str(v)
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


def persist_sqlite_snapshot(conn, dbs, database_param):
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
            cur = conn.cursor()
            try:
                cur.execute(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema=%s AND table_type='BASE TABLE' ORDER BY table_name", (db,)
                )
                tables = [r[0] for r in cur.fetchall()]
            finally:
                cur.close()
            for tname in tables:
                cur = conn.cursor()
                try:
                    cur.execute(
                        "SELECT column_name, data_type FROM information_schema.columns "
                        "WHERE table_schema=%s AND table_name=%s ORDER BY ordinal_position",
                        (db, tname),
                    )
                    cols = cur.fetchall()
                    if not cols:
                        continue
                    base = tname if not multi_db else f"{_snap_sanitize(db)}__{_snap_sanitize(tname)}"
                    sname = _snap_sanitize(base)
                    existing = {m["snapshot_table"] for m in mapping}
                    if sname in existing:
                        i = 1
                        while f"{sname}_{i}" in existing:
                            i += 1
                        sname = f"{sname}_{i}"
                    defs = ", ".join(f"{_quote_sqlite_ident(c[0])} {_sqlite_type(c[1])}" for c in cols)
                    sq.execute(f"CREATE TABLE {_quote_sqlite_ident(sname)} ({defs})")
                    qdb = "`" + str(db).replace("`", "``") + "`"
                    qt = "`" + str(tname).replace("`", "``") + "`"
                    cur.execute(f"SELECT * FROM {qdb}.{qt}")
                    placeholders = ",".join("?" for _ in cols)
                    ins = f"INSERT INTO {_quote_sqlite_ident(sname)} VALUES ({placeholders})"
                    while True:
                        batch = cur.fetchmany(1000)
                        if not batch:
                            break
                        sq.executemany(ins, [[_sqlite_val(v) for v in row] for row in batch])
                    mapping.append({"snapshot_table": sname, "database": db, "table": tname})
                except Exception as exc:
                    errors.append(f"{db}.{tname}: {str(exc)[:200]}")
                finally:
                    cur.close()
        sq.commit()
    finally:
        sq.close()
    meta = {
        "engine": "mariadb",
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
        if not re.match(r"(?is)^(select|with|show|describe|desc|explain)\b", stmt):
            return emit({"error": "Only read-only SELECT/WITH/SHOW/DESCRIBE/DESC/EXPLAIN queries are allowed"}, 1)

    install_db = which_any(["mariadb-install-db", "mysql_install_db"])
    server_bin = which_any(["mariadbd", "mysqld"])
    client_bin = which_any(["mariadb", "mysql"])
    if not (install_db and server_bin and client_bin):
        return emit({"error": "MariaDB/MySQL binaries are not installed"}, 1)

    scratch = Path("/scratch")
    scratch.mkdir(parents=True, exist_ok=True)
    datadir = scratch / "mysql_data"
    shutil.rmtree(datadir, ignore_errors=True)
    sock = scratch / "mysql.sock"
    pidfile = scratch / "mysql.pid"
    errlog = scratch / "mysql.err"
    for stale in (sock, pidfile):
        try:
            stale.unlink()
        except Exception:
            pass
    secure_dir = scratch / "mysql_secure"
    if secure_dir.exists():
        shutil.rmtree(secure_dir, ignore_errors=True)
    secure_dir.mkdir(parents=True, exist_ok=True)
    proc = None
    try:
        init = subprocess.run(
            [install_db, f"--datadir={datadir}", "--auth-root-authentication-method=normal", "--skip-test-db"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120,
        )
        if init.returncode != 0:
            return emit({"error": "mariadb-install-db failed", "log": init.stdout[-4000:]}, 1)
        cmd = [
            server_bin, "--no-defaults", f"--datadir={datadir}", f"--socket={sock}",
            "--skip-networking", "--skip-log-bin", "--performance-schema=OFF",
            "--max-connections=10", "--max-allowed-packet=1073741824",
            f"--secure-file-priv={secure_dir}", f"--pid-file={pidfile}",
            f"--log-error={errlog}", "--innodb-buffer-pool-size=64M",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 40
        while time.time() < deadline and not sock.exists():
            if proc.poll() is not None:
                err = errlog.read_text(errors="replace")[-4000:] if errlog.exists() else ""
                return emit({"error": "MariaDB server exited during startup", "log": err}, 1)
            time.sleep(0.25)
        if not sock.exists():
            return emit({"error": "Timed out waiting for MariaDB socket"}, 1)

        import pymysql
        root = pymysql.connect(unix_socket=str(sock), user="root", password="", autocommit=True, charset="utf8mb4")
        try:
            with root.cursor() as cur:
                cur.execute("CREATE DATABASE IF NOT EXISTS forensic CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
            with open(src, "rb") as fh:
                imp = subprocess.run(
                    [client_bin, "--no-defaults", "--protocol=socket", f"--socket={sock}", "-u", "root",
                     "--force", "--local-infile=0", "--default-character-set=utf8mb4", "--database=forensic"],
                    stdin=fh, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600,
                )
            import_log = (imp.stderr or b"").decode("utf-8", errors="replace")[-4000:]
            with root.cursor() as cur:
                cur.execute("SHOW DATABASES")
                system = {"information_schema", "mysql", "performance_schema", "sys"}
                dbs = [r[0] for r in cur.fetchall() if str(r[0]).lower() not in system]
            if not dbs:
                dbs = ["forensic"]
            snapshot = None
            if persist:
                try:
                    snapshot = persist_sqlite_snapshot(root, dbs, database_param)
                except Exception as exc:
                    snapshot = {"error": str(exc)[:500]}
            ro_user = "ro_" + secrets.token_hex(6)
            ro_pw = secrets.token_hex(16)
            with root.cursor() as cur:
                cur.execute("DROP USER IF EXISTS %s@'localhost'", (ro_user,))
                cur.execute(f"CREATE USER '{ro_user}'@'localhost' IDENTIFIED BY '{ro_pw}'")
                for db in dbs:
                    qdb = "`" + db.replace("`", "``") + "`"
                    cur.execute(f"GRANT SELECT ON {qdb}.* TO '{ro_user}'@'localhost'")
            root.commit()
        finally:
            root.close()

        conn = pymysql.connect(
            unix_socket=str(sock), user=ro_user, password=ro_pw, database=database_param or (dbs[0] if len(dbs) == 1 else "forensic"),
            autocommit=True, charset="utf8mb4", connect_timeout=10, read_timeout=120, write_timeout=30,
        )
        try:
            with conn.cursor() as cur:
                try:
                    cur.execute("SET SESSION TRANSACTION READ ONLY")
                except Exception:
                    pass
                if not sql:
                    dbs_info = []
                    target_dbs = [database_param] if database_param else dbs
                    for db in target_dbs:
                        if db not in dbs:
                            continue
                        cur.execute(
                            "SELECT table_name, table_type, table_rows FROM information_schema.tables "
                            "WHERE table_schema=%s ORDER BY table_name", (db,)
                        )
                        tables = []
                        for name, ttype, approx in cur.fetchall():
                            cur.execute(
                                "SELECT column_name, column_type FROM information_schema.columns "
                                "WHERE table_schema=%s AND table_name=%s ORDER BY ordinal_position", (db, name)
                            )
                            cols = [{"name": c[0], "type": c[1]} for c in cur.fetchall()]
                            tables.append({"name": name, "type": ttype, "estimated_rows": approx, "columns": cols})
                        dbs_info.append({"name": db, "tables": tables})
                    out = {
                        "engine": "mariadb",
                        "import_exit_code": imp.returncode,
                        "import_log": import_log,
                        "databases": dbs_info,
                    }
                    if snapshot is not None:
                        out["snapshot"] = snapshot
                    return emit(out)
                if database_param and database_param not in dbs:
                    return emit({"error": f"database not found; available: {', '.join(dbs)}"}, 1)
                if database_param:
                    cur.execute(f"USE `{database_param.replace('`', '``')}`")
                cur.execute(stmt)
                cols = [d[0] for d in (cur.description or [])]
                rows = cur.fetchmany(max_rows) if cur.description else []
                out = {
                    "engine": "mariadb",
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
            conn.close()
    except Exception as exc:
        return emit({"error": str(exc)}, 1)
    finally:
        stop_server(proc)


if __name__ == "__main__":
    sys.exit(main())
