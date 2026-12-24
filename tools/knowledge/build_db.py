import gzip
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

import ijson

KB_DIR = Path(os.environ.get("KB_DIR", "/tmp/opencode/kb"))
KEV_PATH = Path(os.environ.get("KB_KEV", KB_DIR / "known_exploited_vulnerabilities.json"))
ATTACK_PATH = Path(os.environ.get("KB_ATTACK", KB_DIR / "enterprise-attack.json"))
NVD_YEARS = [x.strip() for x in os.environ.get("KB_NVD_YEARS", "2024,2025,2026").split(",") if x.strip()]
OUT = Path(os.environ.get("KB_OUT", Path(__file__).resolve().parent / "data" / "knowledge.db"))


def init_schema(con):
    con.executescript("""
    CREATE TABLE kev (
        cve_id TEXT PRIMARY KEY,
        vendor TEXT, product TEXT, name TEXT,
        date_added TEXT, due_date TEXT, short_description TEXT,
        required_action TEXT, known_ransomware TEXT, notes TEXT, cwes TEXT
    );
    CREATE TABLE attack_objects (
        stix_id TEXT PRIMARY KEY,
        type TEXT, attack_id TEXT, name TEXT, description TEXT,
        tactics TEXT, platforms TEXT, aliases TEXT,
        is_revoked INTEGER, is_deprecated INTEGER
    );
    CREATE INDEX idx_attack_id ON attack_objects(attack_id);
    CREATE INDEX idx_attack_type ON attack_objects(type);
    CREATE TABLE attack_relationships (
        source_ref TEXT, target_ref TEXT, relationship_type TEXT, description TEXT
    );
    CREATE INDEX idx_rel_source ON attack_relationships(source_ref);
    CREATE INDEX idx_rel_target ON attack_relationships(target_ref);
    CREATE TABLE nvd (
        cve_id TEXT PRIMARY KEY,
        published TEXT, last_modified TEXT, vuln_status TEXT,
        description TEXT, cvss_version TEXT, base_score REAL, base_severity TEXT,
        vector TEXT, cwe_ids TEXT, references_json TEXT, source_year TEXT
    );
    CREATE INDEX idx_nvd_severity ON nvd(base_severity);
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
    """)


def build_kev(con):
    if not KEV_PATH.exists():
        print("KEV file missing, skipping:", KEV_PATH, flush=True)
        con.execute("INSERT OR REPLACE INTO meta VALUES ('kev_count', '0')")
        return 0
    data = json.loads(KEV_PATH.read_text(encoding="utf-8"))
    rows = []
    for v in data.get("vulnerabilities", []):
        rows.append((
            v.get("cveID"), v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
            v.get("dateAdded"), v.get("dueDate"), v.get("shortDescription"),
            v.get("requiredAction"), v.get("knownRansomwareCampaignUse"), v.get("notes"),
            ",".join(v.get("cwes") or []),
        ))
    con.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
    con.execute("INSERT OR REPLACE INTO meta VALUES ('kev_count', ?)", (str(len(rows)),))
    con.execute("INSERT OR REPLACE INTO meta VALUES ('kev_released', ?)", (str(data.get("dateReleased")),))
    print("KEV rows:", len(rows), flush=True)


def build_attack(con):
    if not ATTACK_PATH.exists():
        print("ATT&CK file missing, skipping:", ATTACK_PATH, flush=True)
        con.execute("INSERT OR REPLACE INTO meta VALUES ('attack_objects', '0')")
        con.execute("INSERT OR REPLACE INTO meta VALUES ('attack_relationships', '0')")
        return 0
    data = json.loads(ATTACK_PATH.read_text(encoding="utf-8"))
    objs = []
    rels = []
    for o in data.get("objects", []):
        if o.get("type") == "relationship":
            rels.append((o.get("source_ref"), o.get("target_ref"), o.get("relationship_type"), o.get("description")))
            continue
        ext = o.get("external_references") or []
        attack_id = ""
        for e in ext:
            if isinstance(e, dict) and e.get("source_name") in (
                "mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"
            ):
                attack_id = e.get("external_id") or ""
                break
        tactics = ""
        kcp = o.get("kill_chain_phases") or []
        if isinstance(kcp, list):
            tactics = ",".join(str(x.get("phase_name")) for x in kcp if isinstance(x, dict) and x.get("phase_name"))
        platforms = o.get("x_mitre_platforms") or o.get("x_mitre_system_requirements") or []
        if isinstance(platforms, list):
            platforms = ",".join(str(x) for x in platforms)
        else:
            platforms = str(platforms)[:200]
        aliases = o.get("aliases") or o.get("x_mitre_aliases") or []
        if isinstance(aliases, list):
            aliases = ",".join(str(x) for x in aliases if isinstance(x, str))
        else:
            aliases = ""
        objs.append((
            o.get("id"), o.get("type"), attack_id, o.get("name"),
            (o.get("description") or "")[:6000], tactics[:500], platforms[:500], aliases[:500],
            1 if o.get("revoked") else 0, 1 if o.get("x_mitre_deprecated") else 0,
        ))
    con.executemany("INSERT OR REPLACE INTO attack_objects VALUES (?,?,?,?,?,?,?,?,?,?)", objs)
    con.executemany("INSERT INTO attack_relationships VALUES (?,?,?,?)",
                     [(a, b, c, (d or "")[:1000]) for a, b, c, d in rels])
    con.execute("INSERT OR REPLACE INTO meta VALUES ('attack_objects', ?)", (str(len(objs)),))
    con.execute("INSERT OR REPLACE INTO meta VALUES ('attack_relationships', ?)", (str(len(rels)),))
    print("ATT&CK objects:", len(objs), "relationships:", len(rels), flush=True)


def _pick_cvss(metrics):
    if not isinstance(metrics, dict):
        return None, None, None, None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if isinstance(arr, list) and arr:
            first = arr[0] or {}
            cd = first.get("cvssData") or {}
            return (cd.get("version"), cd.get("baseScore"),
                    cd.get("baseSeverity") or first.get("baseSeverity"),
                    cd.get("vectorString") or first.get("vectorString"))
    return None, None, None, None


def build_nvd(con):
    total = 0
    for year in NVD_YEARS:
        p = KB_DIR / f"nvdcve-2.0-{year}.json.gz"
        if not p.exists():
            print("missing", p, flush=True)
            continue
        t0 = time.time()
        cnt = 0
        batch = []
        with gzip.open(p, "rb") as fh:
            for item in ijson.items(fh, "vulnerabilities.item"):
                cve = (item or {}).get("cve") or {}
                cid = cve.get("id")
                if not cid:
                    continue
                desc = ""
                for d in cve.get("descriptions") or []:
                    if isinstance(d, dict) and d.get("lang") == "en":
                        desc = d.get("value") or ""
                        break
                ver, score, sev, vector = _pick_cvss(cve.get("metrics"))
                cwes = []
                for w in cve.get("weaknesses") or []:
                    for d in (w or {}).get("description") or []:
                        v = d.get("value") if isinstance(d, dict) else None
                        if v and v.startswith("CWE-") and v not in cwes:
                            cwes.append(v)
                refs = []
                for r in (cve.get("references") or [])[:10]:
                    if isinstance(r, dict) and r.get("url"):
                        refs.append({"url": r.get("url"), "source": r.get("source"),
                                     "tags": r.get("tags") or []})
                batch.append((
                    cid, cve.get("published"), cve.get("lastModified"), cve.get("vulnStatus"),
                    (desc or "")[:4000], ver, float(score) if isinstance(score, (int, float)) else None,
                    sev, vector, ",".join(cwes), json.dumps(refs), year,
                ))
                cnt += 1
                if len(batch) >= 3000:
                    con.executemany("INSERT OR REPLACE INTO nvd VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                    batch = []
                    con.commit()
        if batch:
            con.executemany("INSERT OR REPLACE INTO nvd VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", batch)
            con.commit()
        total += cnt
        print(f"NVD {year}: {cnt} rows in {time.time()-t0:.1f}s", flush=True)
    con.execute("INSERT OR REPLACE INTO meta VALUES ('nvd_count', ?)", (str(total),))
    con.execute("INSERT OR REPLACE INTO meta VALUES ('nvd_years', ?)", (",".join(NVD_YEARS),))


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".db.tmp")
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(str(tmp))
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA journal_mode=MEMORY")
    init_schema(con)
    build_kev(con)
    build_attack(con)
    build_nvd(con)
    con.execute("INSERT OR REPLACE INTO meta VALUES ('built_at', ?)", (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),))
    con.commit()
    con.execute("VACUUM")
    con.close()
    # Atomic POSIX replace: readers keep the previous inode until close, and the
    # path never becomes missing while another case/tool is using it.
    os.replace(tmp, OUT)
    print("knowledge db written:", OUT, OUT.stat().st_size, "bytes", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
