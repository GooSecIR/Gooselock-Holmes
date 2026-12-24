# Offline Knowledge Bundle

Data sources bundled into `data/knowledge.db` by `build_db.py`:
- **CISA Known Exploited Vulnerabilities (KEV)** catalog JSON (`known_exploited_vulnerabilities.json`), public domain.
- **MITRE ATT&CK Enterprise** STIX data (`enterprise-attack.json`), Apache-2.0 / CC BY 4.0 per MITRE terms.
- **NVD CVE 2.0 JSON feeds** for 2024, 2025, 2026 (`nvdcve-2.0-<year>.json.gz`), NVD public data; subset fields only.

Rebuild (needs internet + `ijson`):
```bash
KB_DIR=/tmp/opencode/kb KB_KEV=/tmp/opencode/kev.json \
  /mnt/vm/forensics/.venv/bin/python build_db.py
docker build -t dfir-tool-knowledge:latest .
```
