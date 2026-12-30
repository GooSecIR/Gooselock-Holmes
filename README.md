# Gooselock Holmes — honk-driven LLM-first DFIR platform

Repository: https://github.com/GooSecIR/Gooselock-Holmes

Gooselock Holmes honks through forensic evidence like an agentic analyst: cases (6-digit IDs, e.g. `000001`)
have dropzones with evidence and an analyst statement, ingest builds a normalized timeline, Tier-1 tools run
in isolated Docker containers, findings and action-first timelines are surfaced, and an interactive agent chat
can investigate follow-up questions such as “are there signs of data exfil?”.

## Quick start

```bash
cd /mnt/vm/forensics/platform
./start.sh                     # starts 3 job workers + tool worker + web UI on http://127.0.0.1:8899
```

Or separately:
```bash
export PYTHONPATH=$PWD
../.venv/bin/python -m app.worker --init-only
../.venv/bin/python -m app.worker --worker-id job-manual-1
../.venv/bin/python -m app.tool_worker
../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8899
```

Tests:
```bash
PYTHONPATH=$PWD ../.venv/bin/pytest -q tests/test_platform.py
```

## Docker container UI

Run the UI + 3 job workers + 1 tool worker as a single container. The app delegates forensic tool runs to the host Docker daemon, so you must mount:

- `/var/run/docker.sock`
- the project/workspace host path at the **same absolute path** inside the UI container
- any evidence/tool paths referenced by manifests (normally under the workspace root)
- optionally the OpenCode auth file, or set `DFIR_LLM_API_KEY`

```bash
# Example for this VM layout: /mnt/vm/forensics/platform
docker build -t gooselock-holmes:latest .

docker run --rm -d --name gooselock-holmes \
  -p 8899:8899 \
  -e DFIR_ROOT=/mnt/vm/forensics \
  -e DFIR_DATA=/mnt/vm/forensics/platform/data \
  -e DFIR_TOOLS=/mnt/vm/forensics/platform/tools \
  -e DFIR_OPENCODE_AUTH=/home/jy/.local/share/opencode/auth.json \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /mnt/vm/forensics:/mnt/vm/forensics \
  -v /home/jy/.local/share/opencode/auth.json:/home/jy/.local/share/opencode/auth.json:ro \
  gooselock-holmes:latest web
```

A Compose file is provided:

```bash
DFIR_HOST_PORT=8899 DFIR_HOST_ROOT=/mnt/vm/forensics AUTH_FILE=/home/jy/.local/share/opencode/auth.json docker compose up -d --build
```

Entrypoint commands:

- `web` — start worker + FastAPI server in one container (default)
- `server` — API/UI only, no worker
- `worker` — background worker only
- `test` — run pytest inside the image
- `shell` — bash

Security notes: the container binds `0.0.0.0` inside the Docker network by default; expose only on loopback/firewall-controlled interface unless authenticated/reverse-proxied. Mounting `/var/run/docker.sock` gives the container root-equivalent control of the host Docker daemon.

## Pages / UX
- `/cases` — list of cases (Tabulator remote table: server-side paging/sort/filter; default newest first).
- `/cases/new` — title, statement, evidence upload with **immediate staged uploading**, per-file progress/elapsed time and retry/remove controls (Create Case stays disabled until uploads complete), **auto-analysis checkbox** (checked by default; queues analysis after successful ingest), and **LLM analysis step budget** (suggested default `min(100, 35 + 10 × evidence_count)`; editable); auto case ID + dropzone `dz-001`. Staging endpoints: `POST /cases/new/uploads`, `DELETE /cases/new/uploads/<id>`; `POST /cases/new` consumes validated `staged_upload_ids` and removes staging after moving files into the case.
- `/tools` — page listing all registered tools available to the server: availability badge (Docker image present), image, description,
  parameters, memory/CPU/timeout limits, network and evidence-mount flags.
- **Gentle refreshes:** htmx fragment swaps now preserve page/container scroll, focus/selection, form drafts, and open `<details>`; identical fragments are skipped via `X-DFIR-Fragment-Hash`. Chat/actions/sessions refresh functions preserve message/card scroll and expanded tool/action details. Polls pause while the tab is hidden.
- `/queue` — live execution dashboard: job-worker occupancy, three fixed tool queues (light/normal/io-heavy) with slot capacity, actual queued/running tool calls and wait reasons, shared LLM gate usage, queued jobs, planned forecast, and collapsible job/tool history;
  includes a collapsible "Job history" of the last 50 completed/failed jobs. Auto-refreshes (htmx, `show:none`) only while work exists.
  All htmx swaps use `outerHTML show:none focus-scroll:false` so polling never scrolls the page/jumps to the top.
- `/cases/<id>` — **tabs** persist across case pages (Overview, Evidence, Runs, Sessions, Timeline, Agent log). Header includes an Analyze/Re-analyze/Retry full analysis control with a state hint: auto-analysis enabled, clickable queue after ingest, active analysis disabled, and complete fresh retry after gateway/analysis failure:
  - Overview: AI summary, statement, **analyst context notes** (whole-case or evidence-unit scoped; can be injected during a running analysis and are delivered to the LLM between steps), findings, jobs.
  - Evidence: uploaded originals card (filename/size/SHA-256) + extracted evidence table with clickable rows opening the **artifact viewer**
    (`/cases/<id>/artifacts/<id>`: metadata, text/JSON or hex preview, download). Scope defaults to **Extracted evidence (from archives)**
    followed by Uploads + extracted, Tool outputs only, All artifacts; kind dropdown with counts; unknown/unclassified files hidden by
    default; paths relative to archive root; origin column (`7z run N`, `chainsaw run N`). Clicking a row opens the viewer.
  - Runs: expandable entries with short action/result summaries (LLM one-liners; flags `DFIR_TOOL_SUMMARY_*`), params, error, full-run link.
  - Sessions: lazy-loaded user-grouped **cards** (not a table) with prominent LLM label/summary, duration chip, start–end/host/IP/events/flags,
    LLM **Key actions** chips, and View events link. Filters: hide filesystem-only sessions (default on), flagged only, search; Load more.
  - Case-scoped tables use vendored Tabulator v6.3.1 (no CDN/build) via JSON APIs (`/api/cases`, `/api/cases/<id>/evidence`,
    `/api/cases/<id>/timeline`, `/api/cases/<id>/sessions`), responsive column hiding for laptop widths, server-side paging/sort/filter.
- `/cases/<id>/process` — **Process tab**: Mermaid flowchart (vendored `static/vendor/mermaid.min.js`, no CDN) generated server-side
  (`app/process_graph.py`) in 5 phase subgraphs: 1. **Ingest by evidence**, with one nested sub-box per evidence unit containing its
  source/extraction and tools (tree summaries, Dissect/EVTX extraction, Chainsaw/Hayabusa, Plaso, automatic scoped THOR for applicable
  non-image evidence, optional THOR scratch path for images), 2. Combined timeline + analysis context joins, 3. Agent investigation
  (distinct agent/manual tools grouped chronologically), 4. **Analysis review and revision** (deterministic coverage scan, reviewer
  passes, revision budgets, unresolved gaps), 5. Outputs. Drag to pan, wheel/buttons to zoom, double-click/Reset to fit; nodes
  styled done/running/planned(dashed)/error/combined and auto-refresh while the pipeline is busy.
- `/cases/<id>/timeline` — **defaults to AI-flagged** stream view; tabs: AI-flagged / Detections (chainsaw, hayabusa, thor-lite or
  high/critical levels) / All events; filter row: search, host, user, tool dropdown, session time range. **Stream** view groups events by
  UTC day with a time rail, compact badges (tool/level/source/host/user/IP/event), finding highlight, truncated message, and lazy
  **Details** expansion (full message + raw JSON fetched from `/api/cases/<id>/events/<event_id>`); Load more appends 100 events per page.
  **Table** toggle preserves the compact Tabulator grid (server paging/sort/column filters).
- Artifact viewer `/cases/<id>/artifacts/<id>` — metadata, text/JSON or hex preview, download link; linked from Evidence rows.
- Evidence classifier: PHP/script files under `uploads/` paths are `webshell_candidate`; other WordPress/plugin PHP is `web_script`
  (avoids flagging wp-includes core as webshells). Disk/filesystem images (E01/Ex01/L01, raw/dd/img, VMDK/VHD/VHDX/VHDI/QCOW,
  AFF/AD1, ISO/DMG, EXT2/3/4/XFS/Btrfs/squashfs/etc.) are classified `disk_image`, not archives; ambiguous `.bin`/`.001` require
  image magic. `*.ext4.gz`/`*.tar.gz` remain archives and extracted payloads are reclassified.
- **Document extraction:** automatic built-in extraction for PDF (`pypdf` page text/meta), DOCX (`python-docx`), PPTX (`python-pptx`), ODT/ODP (OOXML/ODF XML), `.xls`/`.ods` via `xlrd`/`odfpy`, and email `.eml` (stdlib MIME) / `.msg` (`extract-msg`) creates reviewable text artifacts; email attachments become child artifacts. Legacy `.doc`/`.ppt` are intentionally skipped. OCR is an **LLM-decided optional tool** (`ocr`, Tesseract `eng+deu`), never automatic.
- **Per-evidence ingest:** each top-level upload is an evidence unit (`artifacts.evidence_id`). Disk images get a compact Dissect
  tree summary, direct Dissect queries, EVTX extraction for Chainsaw/Hayabusa when Windows EVTX exists, and Plaso directly on the
  image. Extracted directories (KAPE, WordPress, archives) get scoped tree/Dissect/Chainsaw/Hayabusa/Plaso/automatic THOR where
  applicable; table/log-only archives use built-in normalizers only. Heavy tools require evidence scope and never scan all evidence
  together. THOR on disk images is **optional via the agent**: it extracts to ephemeral scratch inside the THOR container, writes
  only results, and discards scratch.
- `/cases/<id>/agent-log` — full LLM/tool transcript audit trail.
- `/runs/<id>` — full run details, action/result summaries, outputs, log tail.

## Feature flags (environment variables)
| Flag | Default | Meaning |
|---|---|---|
| `DFIR_LLM_MODEL` | `qwen3.8-flash` | Main agent loop model |
| `DFIR_LLM_SUMMARY_MODEL` | `qwen3.8-flash` | Final case summary model (defaults to `DFIR_LLM_MODEL`) |
| `DFIR_LLM_BASE_URL` | `https://opencode.ai/inference/go/openai/v1` | OpenAI-compatible endpoint (later vLLM/Spark) |
| `DFIR_LLM_MAX_STEPS` | `45` | Default case LLM analysis step budget; overridable per case at creation |
| `DFIR_LLM_IDLE_TIMEOUT` | `90` | Retry an LLM request when no response/chunk arrives for this many seconds |
| `DFIR_LLM_MAX_RETRIES` | `3` | Maximum attempts per LLM request on idle timeout/transient HTTP errors |
| `DFIR_LLM_STREAM` | `1` | Use SSE streaming for `/chat/completions`; reassembles content/tool-call deltas into the normal response shape |
| `DFIR_JOB_WORKERS` | `3` | Number of parallel durable workflow/job workers started by `start.sh` |
| `DFIR_JOB_LEASE_SECONDS` | `90` | Job worker lease; stale jobs are recovered only after lease expiry |
| `DFIR_JOB_HEARTBEAT_SECONDS` | `10` | How often an active job worker renews its lease |
| `DFIR_MAX_LLM_CONCURRENCY` | `3` | Global cross-process limit on simultaneous in-flight LLM HTTP requests |
| `DFIR_ACTION_NARRATOR_WORKERS` | `2` | Parallel narrator LLM batches per narration job (shares the global LLM gate) |
| `DFIR_TOOL_LIGHT_WORKERS` | `2` | Fixed Light queue slots in the single tool-worker process |
| `DFIR_TOOL_NORMAL_WORKERS` | `1` | Fixed Normal queue slots in the single tool-worker process |
| `DFIR_TOOL_IO_HEAVY_WORKERS` | `1` | Fixed IO-heavy queue slots (Plaso + THOR); raise to 2 to let both run concurrently |
| `DFIR_LIGHT_TOOL_CONCURRENCY` | `4` | Max parallel local read-only tool calls within one agent turn (not Docker queue slots) |
| `DFIR_TOOL_SUMMARY_ENABLED` | `1` | One-line action/result summary per tool run |
| `DFIR_TOOL_SUMMARY_MODEL` | `qwen3.8-flash` | Model for tool result one-liners (defaults to `DFIR_LLM_MODEL`) |
| `DFIR_SESSION_LLM_ENABLED` | `1` | LLM labels/summaries for sessions |
| `DFIR_AUTO_ANALYZE` | `1` | Default state of the new-case auto-analysis checkbox; if checked, queue `analysis` after ingest succeeds |
| `DFIR_ANALYSIS_REVIEWER_ENABLED` | `1` | Run deterministic coverage scan + read-only reviewer + revision loop after the main analysis draft |
| `DFIR_ANALYSIS_REVIEWER_MODEL` | `DFIR_LLM_MODEL` | Model for the reviewer passes |
| `DFIR_ANALYSIS_REVIEWER_MAX_PASSES` | `3` | Maximum reviewer passes (review → revise → verify; stops early if blocking gap count does not decrease) |
| `DFIR_ANALYSIS_REVIEWER_MAX_GAPS` | `10` | Maximum reviewer gaps per pass |
| `DFIR_ANALYSIS_REVIEWER_TOOL_STEPS` | `4` | Read-only reviewer tool steps per pass |
| `DFIR_ANALYSIS_REVIEWER_REVISION_BASE_STEPS` | `10` | Base revision steps when critical/important gaps exist |
| `DFIR_ANALYSIS_REVIEWER_REVISION_PER_GAP_STEPS` | `5` | Extra revision steps per critical/important gap |
| `DFIR_ANALYSIS_REVIEWER_REVISION_MULTI_EVIDENCE_BONUS` | `5` | Extra revision steps when the case has multiple evidence units |
| `DFIR_ANALYSIS_REVIEWER_REVISION_MAX_STEPS` | `50` | Maximum total revision steps across all reviewer rounds |
| `DFIR_KNOWLEDGE_AUTO_UPDATE_ON_NEW_CASE` | `1` | Queue a `knowledge_refresh` job when a new case is created |
| `DFIR_KNOWLEDGE_REFRESH_MAX_AGE_HOURS` | `24` | Only re-download feeds older than this |
| `DFIR_SESSION_LLM_MODEL` | `qwen3.8-flash` | Model for session labels/summaries (defaults to `DFIR_LLM_MODEL`) |
| `DFIR_SESSION_GAP_MINUTES` | `30` | Idle gap used to split sessions |
| `DFIR_DEFAULT_TIMELINE_VIEW` | `ai` | Default timeline view (`ai` or `all`) |
| `DFIR_PLASO_INGEST` | `1` | Auto-run Plaso during ingest (no timeout; can take a long time) |
| `DFIR_THOR_INGEST` | `1` | Auto-run scoped THOR/THOR Lite for applicable non-image evidence during ingest (never automatically for disk images) |
| `DFIR_THOR_FULL` / `DFIR_THOR_EDITION` | `0` / `lite` | Set to `1` or `full` when the THOR image contains full THOR instead of THOR Lite; changes UI/agent label to `THOR` while keeping tool/image ID `thor-lite` |
| `DFIR_THOR_LABEL` | derived | Optional explicit UI/agent label override (`THOR` / `THOR Lite`) |
| `DFIR_THOR_BINARY` | unset | Optional explicit binary path inside the THOR container (wrapper otherwise auto-detects full then Lite binary) |
| `DFIR_DISSECT_INGEST` / `DFIR_DISSECT_BUNDLE_INGEST` | `1` | Auto-run `dissect-bundle` during ingest for Windows/KAPE evidence |
| `DFIR_LLM_API_KEY` | unset | If unset, key loaded at runtime from `~/.local/share/opencode/auth.json` (`opencode-go.key`) |
| `DFIR_DATA` | `platform/data` | Data directory (SQLite + cases + DuckDB timelines) |
| `DFIR_PORT` | `8899` | Web UI port |

All LLM paths default to `DFIR_LLM_MODEL` (`qwen3.8-flash`). The separate model flags remain optional
environment overrides if a deployment wants a different model for summaries or narration later.

Concurrency model: durable `jobs` run on parallel job workers; jobs enqueue Docker tool calls in the
`runs` table for a single tool-worker process with **three fixed queues** and no borrowing:

- **Light:** `knowledge`, `cve-research`, `cyberchef`, `db-reader`, `duckdb`, `pandas`
- **Normal:** all Dissect modules (`dissect`, `dissect-fs`, `dissect-bundle`) and all other tools except `plaso` and `thor-lite`
- **IO-heavy:** `plaso` and `thor-lite`

Each queue claims only its exact `resource_class`, oldest-first; an empty queue leaves its slots idle. Default
slots are `2 / 1 / 1`; set `DFIR_TOOL_IO_HEAVY_WORKERS=2` on a large-memory host to let THOR and Plaso coexist, and the 40-core deployment can use `DFIR_TOOL_LIGHT_WORKERS=10`,
`DFIR_TOOL_NORMAL_WORKERS=5`, and `DFIR_TOOL_IO_HEAVY_WORKERS=3`. There is **no global memory budget** and
no optimistic OOM retry. By default, container memory limits use each manifest `memory` as the hard `mem_limit`; exceeding
it fails the run with an out-of-memory error. The per-case New Case checkboxes can instead ignore timeouts and disable Docker memory limits for all tools (including THOR and Plaso) on large-memory hosts. Local read-only tools (`sql_query`, `list_evidence`,
`read_artifact`, `read_run_log`) run directly in the job and can run in parallel within one LLM turn.
Same-case writer jobs serialize; `chat_turn` remains read-only while analysis runs and fails its Docker tool
call fast with "case busy" if it would mutate an actively-written case. Test runs use `DFIR_TOOL_INLINE=1`
only to execute tools synchronously without a separate tool-worker process.

Analysis reviewer: after the main analyst produces a draft, a **non-LLM deterministic coverage scan** compares
findings citations against the case timeline (uncited high-signal events, counts by source/user/IP/date,
failed-login clusters, and summary entities not present in findings). A **read-only reviewer** then checks the
coverage report, findings, draft, and evidence/run summary; it may use only `sql_query`, `list_evidence`,
`read_artifact`, and `read_run_log`, and returns structured `critical`/`important`/`minor` gaps. The reviewer
must classify every deterministic coverage-checklist key in `coverage_review` as `documented`, `benign`,
`out_of_scope`, or `missing`; missing/unclassified items become mandatory coverage gaps with stable keys.
If critical/important gaps exist, the main analyst gets a revision loop whose budget is
`min(50, 10 + 5 × critical_or_important_gaps + (5 if multiple evidence units))` total steps. Up to three
reviewer passes run; an additional revision pass stops early when the blocking-gap count does not decrease,
and previous gaps are supplied to the next pass with stable keys. Minor or unresolved gaps are reported in
the final summary's **Confidence & gaps**.
Findings can be corrected with analysis-only `update_finding` and `retract_finding`; retracted findings are
excluded from active lists, timeline flags, and summaries. Reviewer rounds are recorded in `agent_messages`
under `/agent-log`. Reviewer failures or invalid JSON fail open and do not fail the analysis.

## Architecture / Layout
```
platform/
  app/
    main.py       FastAPI routes/templates (tabs, sessions, timeline filters)
    db.py         SQLite: cases, dropzones, artifacts/runs (+evidence_id provenance, summaries), findings, messages, jobs, meta
    runner.py     Docker runner: manifest tools, r/o evidence, r/w output, none-network unless manifest network=bridge,
                  non-root/read-only/caps dropped/mem-cpu caps, optional no-timeout, lineage hashing, action/result summaries
    ingest.py     Tier-1: 7z extraction, generic timeline extractors (CSV/TSV/XLSX/JSON/JSONL/tabular AAP, web access logs,
                  text logs, filesystem mtimes), chainsaw/hayabusa/plaso/thor normalization, dissect-bundle, sessions rebuild
    timeline.py   per-case DuckDB events (incl. src_ip), filters, read-only SQL, flagged_map, sessions + LLM enrichment
    agent.py      LLM loop + tools; findings-aware summary; revision loop; sessions rebuild at end
    analysis_review.py Deterministic coverage scan + read-only reviewer + gap/revision helpers
    llm.py        OpenAI-compatible streaming client (SSE reassembly, OpenCode Go headers, per-chunk idle timeout, retries)
    worker.py     Parallel SQLite job worker (atomic claim, heartbeat, case writer rules)
    tool_worker.py Tool executor with fixed light/normal/io-heavy queue slots
    templates/, static/
  tools/<tool>/   Dockerfile + manifest.json (+ scripts); shared eztools, dissect, knowledge images etc.
  tools/knowledge/  build_db.py + data/knowledge.db + README (offline KEV/ATT&CK/NVD build)
  tools/cve-research/  network-scoped CVE advisory/IOC research tool
  data/           platform.db + cases/<id>/timeline.duckdb + dropzones/.../evidence, output/run_N
```

Container defaults: `/dz` is the selected evidence scope (file or extracted tree) read-only; `/output` run output rw; `/tmp` tmpfs;
heavy tools require explicit scope. Optional THOR image runs add an ephemeral `/scratch` mount. Env `TOOL_PARAMS_JSON`,
`TOOL_INPUTS_JSON`, `TOOL_INPUT_ARTIFACTS_JSON`. `network: bridge` only for `cve-research` (which has
`mount_evidence: false`); every other tool has no network.

## Tools
| Tool | Image | Purpose |
|---|---|---|
| 7z | dfir-tool-7z | standard archive extraction (auto in ingest); optional `password` parameter for encrypted archives (KAPE/collection archives often use password `infected`, which users may forget to pass). Not for `.wpress` |
| wpress | dfir-tool-wpress | All-in-One WP Migration `.wpress` extraction using bundled WPress Explorer (plain, gzip/bzip2, optional password); auto in ingest, output tree feeds automatic THOR webroot scan |
| ripgrep / strings | dfir-tool-ripgrep / strings | content regex search / printable strings |
| duckdb | dfir-tool-duckdb | SQL over xlsx/csv/tsv/json/parquet/sqlite evidence files as views; optional `save_format=csv|parquet` exports the full filtered result as an artifact |
| pandas | dfir-tool-pandas | custom pandas/numpy script over csv/xlsx/json |
| db-reader | dfir-tool-db-reader | SQLite schema/list/read-only SELECT |
| dissect / dissect-bundle | dfir-tool-dissect | single target-query function / curated KAPE bundle of ~19 functions (host, users, applications, services, runkeys, startupinfo, shimcache, userassist, prefetch, recentdocs, powershell history, browser history/downloads, amcache, webserver logs); reads E01/raw disk images directly |
| dissect-fs | dfir-tool-dissect | tree summary, browse/list/walk/stat/cat, `extract-all` full filesystem tree, or extract matching files from disk/filesystem images (E01, ext4, XFS, raw, VHDX, VMDK, etc.) or KAPE/host directories using Dissect target-fs |
| chainsaw / hayabusa | dfir-tool-chainsaw / hayabusa | Sigma/DFIR EVTX hunting + timeline (auto in ingest) |
| plaso | dfir-tool-plaso | supertimeline via log2timeline + psort; **no timeout**, auto in ingest (flag) |
| thor-lite | dfir-tool-thor-lite | THOR / THOR Lite folder/tree scanner with read-only license mount; automatic ingest scans detected filesystem/KAPE/webroot roots (archives, `.wpress`, and disk images via Dissect extraction) and mandates a warning on 0-assessment runs; THOR is not a single-file scanner and does not extract archives itself |
| ocr | dfir-tool-ocr | Tesseract OCR (`eng+deu` default) for one image or scanned PDF artifact; LLM-decided optional tool; sequential pages, `ocr.txt`/`ocr.json` outputs, 2 CPU/2 GiB/900s/200-page defaults |
| mysql-dump | dfir-tool-mysql-dump | Ephemeral MariaDB/MySQL import of plain `.sql` dumps; schema/table listing or one read-only query; optional `persist=true` outputs reusable SQLite snapshot; Unix socket only, no network, scratch cleaned |
| pg-dump | dfir-tool-pg-dump | Ephemeral PostgreSQL import of plain `.sql` or `PGDMP` custom dumps; schema/table listing or one read-only query; optional `persist=true` outputs reusable SQLite snapshot; Unix socket only, no network, scratch cleaned |
| capa / floss | dfir-tool-capa / floss | capability detection / FLOSS strings |
| cyberchef | dfir-tool-cyberchef | LLM-only CyberChef tool (official Node API, no web UI): run a CyberChef recipe JSON over text/artifact input; full output `/output/output.txt` + JSON summary |
| mftecmd, recmd, amcacheparser, pecmd, appcompatcacheparser | dfir-tool-eztools | EZ Tools parsers |
| knowledge | dfir-tool-knowledge | KEV/NVD/ATT&CK lookup/search; DB auto-refreshes and is not committed |
| cve-research | dfir-tool-cve-research | CVE-keyed NVD/KEV lookup + advisory reference page fetch + IOC extraction + bounded follow of links found on advisory pages (not free web search) |

Add a tool by creating `platform/tools/<name>/manifest.json` + Dockerfile and building the image; the agent
sees it automatically when the image exists.

## Timeline & Sessions
- **Every case gets a timeline.** Ingest combines: 7z extraction classification, tool outputs (chainsaw/hayabusa/plaso/THOR),
  generic tabular extractors (CSV/TSV/XLSX/JSON incl. O365 UAL `AuditData`/CreationDate mapping, user/IP/operation columns),
  Apache/Nginx combined access logs + generic ISO-timestamp text logs, and filesystem mtime events for extracted evidence.
  This does not hinge on a single tool output; O365 UAL and WordPress logs now populate events too.
- **Sessions are built after agent analysis** (not during ingestion): the analysis job rebuilds sessions from the complete timeline +
  findings, then runs LLM label/summary/actions enrichment.
- **Sessions**: grouped deterministically per `(user, host)` and split on idle gaps (`DFIR_SESSION_GAP_MINUTES`, default 30).
  Stored in DuckDB `sessions` with start/end/duration/event count/flags/source IPs/tools/sources. LLM enrichment produces
  label, 1–2 sentence summary and structured `actions` bullets (`qwen3.8-flash` by default; disable via flag).
  UI is a lazy-loaded card feed grouped by user (LLM label/summary, duration chip, host/time/IP/events/flags, key-action chips,
  View events link); filters hide filesystem-only (default) and flagged-only; search; Load more. Filesystem-only archive-mtime
  sessions are excluded from LLM enrichment.
- **Gentle live refresh**: vendored htmx (`static/vendor/htmx.min.js`) polls lightweight fragment endpoints
  (`/cases/<id>/fragments/head|banner|runs|overview|evidence-count`) only while a job is busy, swaps only those bits
  (no full-page reload/scroll jump), preserves open Run entries, and fires `dfirPipelineDone` to refresh Evidence/Sessions content.
- **Plaso resource friendliness + progress**: runs under `nice -n 19` + `ionice -c 3` (when permitted) inside the container, with Docker
  `cpu_shares: 256` and `blkio_weight: 100`, memory cap 3g, 2 CPUs, and no timeout (`timeout: 0`). While running it writes
  `_plaso_phase.txt` (`extract` / `psort`) plus Plaso's file-mode status (`_plaso_extract_status.txt` / `_plaso_psort_status.txt`)
  into the run output dir; the live pipeline banner and Run detail page show phase, live task/event counters, and elapsed time.

## Knowledge & CVE research
- **Shared knowledge DB** `data/knowledge/knowledge.db` (not committed): CISA KEV, MITRE ATT&CK Enterprise,
  and NVD CVE 2.0 feeds (default years 2024,2025,2026). The `knowledge` image is query-only; the main
  `gooselock-holmes` app image owns the updater code and binds `data/knowledge` into query containers at
  `/knowledge:ro`. The DB is refreshed when the app container starts and when a **new case is created** via a
  `knowledge_refresh` job (disable with `DFIR_KNOWLEDGE_STARTUP_UPDATE=0` or
  `DFIR_KNOWLEDGE_AUTO_UPDATE_ON_NEW_CASE=0`). Downloads are cached under `data/knowledge/raw/`. Rebuild is atomic:
  SQLite readers keep the old inode until close, and the updater uses an exclusive lock to avoid concurrent rebuild
  races. Manual refresh: `python tools/knowledge/update_kb.py` from the app container/host.
  Query via `knowledge` tool (`dataset=kev|nvd|attack|search`, `query=...`).
- **CVE research / reference-following**: `cve-research` tool takes a CVE ID (`action=cve`), pulls NVD API + shared KEV
  record, fetches NVD/KEV reference/advisory pages, extracts IOCs (CVE IDs, IPs, domains, URLs, md5/sha1/sha256) and snippets,
  and returns links found on those advisory pages. `action=fetch_link` follows a URL that is a CVE reference or linked from
  one of those reference pages (one hop); arbitrary URLs/queries are rejected and private IPs/asset links filtered. This
  tool never mounts evidence (`mount_evidence:false`) and only receives CVE IDs/URLs.
- Network is allowed only for `cve-research` and the main app container's knowledge refresh code. The app container only
  accesses fixed CISA/ATT&CK/NVD feed URLs for database refresh; `knowledge` query containers remain `--network none`
  and never mount case evidence. All other tool containers are also `--network none`.

## Security notes
- `secret.key` and the THOR `.lic` are never read by the app/logged; `.lic` is mounted read-only only into the THOR container.
- Evidence mounts are read-only; output only per run output dir; containers no network (except scoped cve-research), non-root,
  read-only rootfs, caps dropped. App redacts the LLM key from stored messages/tool outputs.
- UI is unauthenticated local-only (binds 127.0.0.1 by default). Case data on `/mnt/vm`; Docker images on `/`.

## Known limitations
- Plaso is heavy: on the ~1 GB KAPE tree it accumulates many CPU minutes (host suspend interrupted the initial test at ~12 min CPU).
  It is auto-run by default now (flag `DFIR_PLASO_INGEST=0` disables) and has no timeout.
- NVD offline subset is 2024–2026 only; older CVEs can be looked up via `cve-research` (NVD API). KEV covers all years.
- THOR/THOR Lite runs as uid 1000 (not root) so some system checks warn, but file/YARA scanning works.
- `cve-research` link-following is bounded to links discovered on NVD/KEV reference pages (one hop), not unrestricted browsing.
- Existing OpenRelik containers on this host are untouched.


Third-party components and licenses are listed in `THIRD_PARTY_NOTICES.md`.
