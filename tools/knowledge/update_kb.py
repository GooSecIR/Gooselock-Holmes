#!/usr/bin/env python3
"""Download/refresh the offline KEV, MITRE ATT&CK, and NVD knowledge database.

This script is safe to run while other cases/tools are reading the database:
it downloads into a cache directory and then rebuilds into a temporary SQLite
file, atomically replacing `/knowledge/knowledge.db` via os.replace().
"""
import fcntl
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

KB_DIR = Path(os.environ.get("KB_DIR", "/knowledge/raw"))
KEV_PATH = Path(os.environ.get("KB_KEV", KB_DIR / "known_exploited_vulnerabilities.json"))
ATTACK_PATH = Path(os.environ.get("KB_ATTACK", KB_DIR / "enterprise-attack.json"))
DB_PATH = Path(os.environ.get("KB_OUT", os.environ.get("KNOWLEDGE_DB", "/knowledge/knowledge.db")))
LOCK_PATH = Path(os.environ.get("KB_LOCK", DB_PATH.parent / ".update.lock"))
BUILD_SCRIPT = Path(__file__).with_name("build_db.py")

KEV_URL = os.environ.get("KB_KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
ATTACK_URL = os.environ.get("KB_ATTACK_URL", "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json")
NVD_URL_TEMPLATE = os.environ.get("KB_NVD_URL_TEMPLATE", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz")
NVD_YEARS = [x.strip() for x in os.environ.get("KB_NVD_YEARS", "2024,2025,2026").split(",") if x.strip()]
MAX_AGE_HOURS = float(os.environ.get("KB_MAX_AGE_HOURS", "24") or "24")
FORCE = os.environ.get("KB_FORCE_DOWNLOAD", "0") == "1"
ALWAYS_BUILD = os.environ.get("KB_ALWAYS_BUILD", "0") == "1"
LOCK_WAIT_SECONDS = int(os.environ.get("KB_LOCK_WAIT_SECONDS", "900") or "900")
TIMEOUT = int(os.environ.get("KB_DOWNLOAD_TIMEOUT", "300") or "300")


def log(msg):
    print(f"[knowledge] {datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}", flush=True)


def age_hours(p: Path):
    try:
        return (time.time() - p.stat().st_mtime) / 3600.0
    except Exception:
        return None


def needs_download(dest: Path, min_bytes=1024):
    if not dest.exists() or dest.stat().st_size < min_bytes:
        return True
    if FORCE:
        return True
    age = age_hours(dest)
    return age is None or age >= MAX_AGE_HOURS


def download(url, dest: Path, min_bytes=1024):
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Gooselock Holmes knowledge updater"})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp, open(tmp, "wb") as out:
            shutil.copyfileobj(resp, out, 1024 * 1024)
        if not tmp.exists() or tmp.stat().st_size < min_bytes:
            raise RuntimeError(f"downloaded file too small: {tmp}")
        os.replace(tmp, dest)
        log(f"downloaded {url} -> {dest} ({dest.stat().st_size} bytes)")
        return True
    except Exception as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except Exception:
            pass
        if dest.exists() and dest.stat().st_size >= min_bytes:
            log(f"download failed but existing cache is usable: {url}: {exc}")
            return False
        log(f"download failed: {url}: {exc}")
        raise


def acquire_lock():
    try:
        LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        fd = open(LOCK_PATH, "a+", encoding="utf-8")
        fd.write(f"pid={os.getpid()}\n")
        fd.flush()
    except Exception as exc:
        log(f"could not create update lock ({exc}); continuing without lock")
        return None
    deadline = time.time() + LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError:
            if DB_PATH.exists() and DB_PATH.stat().st_size > 1024:
                log("another knowledge updater is running; using existing DB")
                fd.close()
                return None
            if time.time() > deadline:
                if DB_PATH.exists() and DB_PATH.stat().st_size > 1024:
                    log("lock wait timed out but existing DB is usable")
                    fd.close()
                    return None
                log("lock wait timed out; continuing without lock to create fallback DB")
                return fd
            time.sleep(2)


def release_lock(fd):
    if fd is None:
        return
    try:
        fcntl.flock(fd.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass
    try:
        fd.close()
    except Exception:
        pass


def run_build_db():
    env = os.environ.copy()
    env["KB_DIR"] = str(KB_DIR)
    env["KB_KEV"] = str(KEV_PATH)
    env["KB_ATTACK"] = str(ATTACK_PATH)
    env["KB_OUT"] = str(DB_PATH)
    env["KB_NVD_YEARS"] = ",".join(NVD_YEARS)
    log(f"building {DB_PATH} from {KB_DIR}")
    subprocess.run([sys.executable, str(BUILD_SCRIPT)], check=True, env=env)


def ensure_existing_db():
    if DB_PATH.exists() and DB_PATH.stat().st_size > 1024:
        return
    try:
        run_build_db()
    except Exception as exc:
        log(f"fallback DB build failed: {exc}")
        # Last resort: create an empty valid SQLite DB so tool.py does not crash.
        try:
            DB_PATH.parent.mkdir(parents=True, exist_ok=True)
            tmp = DB_PATH.with_suffix(DB_PATH.suffix + ".empty.tmp")
            con = sqlite3.connect(tmp)
            con.executescript("""
            CREATE TABLE IF NOT EXISTS kev (
                cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT,
                date_added TEXT, due_date TEXT, short_description TEXT,
                required_action TEXT, known_ransomware TEXT, notes TEXT, cwes TEXT
            );
            CREATE TABLE IF NOT EXISTS attack_objects (
                stix_id TEXT PRIMARY KEY, type TEXT, attack_id TEXT, name TEXT, description TEXT,
                tactics TEXT, platforms TEXT, aliases TEXT, is_revoked INTEGER, is_deprecated INTEGER
            );
            CREATE TABLE IF NOT EXISTS attack_relationships (
                source_ref TEXT, target_ref TEXT, relationship_type TEXT, description TEXT
            );
            CREATE TABLE IF NOT EXISTS nvd (
                cve_id TEXT PRIMARY KEY, published TEXT, last_modified TEXT, vuln_status TEXT,
                description TEXT, cvss_version TEXT, base_score REAL, base_severity TEXT,
                vector TEXT, cwe_ids TEXT, references_json TEXT, source_year TEXT
            );
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
            INSERT OR REPLACE INTO meta(key,value) VALUES ('unavailable_reason','downloads_failed_or_offline');
            INSERT OR REPLACE INTO meta(key,value) VALUES ('built_at', datetime('now'));
            """)
            con.commit()
            con.close()
            os.replace(tmp, DB_PATH)
            log(f"created fallback empty knowledge DB at {DB_PATH}")
        except Exception as exc2:
            log(f"could not create fallback empty DB: {exc2}")


def main():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    KB_DIR.mkdir(parents=True, exist_ok=True)
    lock_fd = acquire_lock()
    if lock_fd is None:
        ensure_existing_db()
        return 0
    downloaded_any = False
    failures = []
    try:
        for dest, url, min_bytes in [
            (KEV_PATH, KEV_URL, 1024),
            (ATTACK_PATH, ATTACK_URL, 1024),
        ]:
            if needs_download(dest, min_bytes):
                try:
                    if download(url, dest, min_bytes):
                        downloaded_any = True
                except Exception as exc:
                    failures.append(str(exc))

        for year in NVD_YEARS:
            dest = KB_DIR / f"nvdcve-2.0-{year}.json.gz"
            url = NVD_URL_TEMPLATE.format(year=year)
            if needs_download(dest, 512 * 1024):
                try:
                    if download(url, dest, 512 * 1024):
                        downloaded_any = True
                except Exception as exc:
                    failures.append(str(exc))

        if ALWAYS_BUILD or downloaded_any or failures or not DB_PATH.exists() or DB_PATH.stat().st_size < 1024:
            run_build_db()
        else:
            log("cached feeds are fresh enough; skipped rebuild")
    except Exception as exc:
        log(f"update failed: {exc}")
        ensure_existing_db()
        return 1
    finally:
        release_lock(lock_fd)
    if failures:
        log(f"completed with warnings: {len(failures)} download(s) failed; existing cache/DB retained where possible")
    log("knowledge update finished")
    return 0


if __name__ == "__main__":
    sys.exit(main())
