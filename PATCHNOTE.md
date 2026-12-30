# PATCHNOTE — Per-evidence ingest, image support, optional THOR scratch, UI zoom, and auto-analysis

Date: 2026-12-22
Repository root: `/mnt/vm/forensics/platform`
Implementation commit: `274a82b` — `Implement per-evidence ingest and image-aware analysis tooling`
Baseline commit: `4946884` — `Move knowledge database refresh into app container`
Status: implementation, normalization, staged-upload/analysis-state, and trixie commits pushed to `origin/main`; QoL batch (analyst context injection, 7z password/hint, THOR edition label, bz archives) committed locally at `81bbfc4`; document/OCR/email support is currently uncommitted.

## Intent and reasoning

The previous ingest pipeline treated the whole dropzone (`/dz`) as one scan target. That meant THOR/Plaso/Chainsaw/Hayabusa could see all uploaded and extracted evidence together, which obscured provenance and risked mixing unrelated systems. The redesign makes each top-level upload an independent **evidence unit** and scopes heavy tool execution to that unit.

For disk/filesystem images, persistent full extraction was rejected as a default because it duplicates evidence and can consume large disk space. The compromise is:

- always build a compact, LLM-readable tree summary;
- parse image artifacts directly with Dissect where possible;
- extract only Windows EVTX needed for Chainsaw/Hayabusa;
- run Plaso directly on the image;
- keep THOR optional for images, using an ephemeral scratch extraction inside the THOR container when requested.

Automatic THOR remains enabled for scope-appropriate non-image evidence (for example KAPE directories and web source trees), but is not automatic for disk images.

## 1. Disk/filesystem image support

### Changed behavior

- `app/classify.py`
  - Expanded `DISK_IMAGE_EXT` to cover EWF-family, raw, virtual disk, ISO/DMG, and Linux/other filesystem image extensions:
    - E01/Ex01/L01/LX01/S01, AFF/AFF4/AFD/AD1
    - raw/dd/img/dsk
    - VMDK/VHD/VHDX/AVHDX/VDI/QCOW/QCOW2/HDD
    - ISO/DMG/sparseimage
    - ext2/3/4, XFS, Btrfs, squashfs, jffs2, cramfs, APFS, QNX6, VMFS, FAT/VFAT/exFAT/NTFS/fs
  - `.iso` moved out of `ARCHIVE_EXT` into `DISK_IMAGE_EXT`.
  - `.bin` and `.001` are handled as **ambiguous** extensions: they classify as `disk_image` only if the file header looks like a disk/filesystem image (EWF header, MBR `55 AA`, GPT, NTFS, ext superblock, ISO `CD001`, QCOW/VMDK/XFS magic).
  - Reason: during live KAPE testing, ordinary `.bin` files (Windows Defender/WDI traces) and `.etl.001` were falsely classified as disk images, causing repeated Plaso runs. Header validation fixes this while retaining support for real raw/split images.

### Dissect image wrappers

- `tools/dissect/Dockerfile` and `tools/dissect-fs/Dockerfile`
  - Install `dissect.target[full]` plus `dissect.esedb`, providing ext4/XFS/Btrfs/squashfs/etc. backends that were previously absent.
- `tools/dissect/detect_target.sh`, `tools/dissect-fs/detect_target.sh`
  - Added shared `is_image_path()` using the expanded image extension set.
  - Fixed `detect_target()` so an explicit directory/path is returned as-is instead of taking its `dirname`.
- `tools/dissect/run.sh`, `tools/dissect/fs.sh`, `tools/dissect-fs/fs.sh`
  - Use shared image detection.
  - `fs.sh` now detects Windows vs non-Windows images; non-Windows images (e.g. ext4) are not forced into `c:` paths.
- `tools/dissect/bundle.sh`
  - Supports explicit image inputs (runs `target-query` without `-L dir`), and scoped directory inputs.

### Plaso wrapper

- `tools/plaso/run.sh`
  - Expanded image suffix detection for container/partitioned image types so `--partitions=all` is applied to the wider set of disk image formats. ext2/3/4-style filesystem images are passed directly to Plaso without the partition flag.

## 2. Dissect tree summary module

- Added `tools/dissect/tree.py` (also copied to `tools/dissect-fs/tree.py`).
- Added `tree` operation to `tools/dissect/fs.sh`.
- `dissect-fs` manifest documents `tree`.
- Purpose:
  - Produce a compact JSON (`/output/tree.json`) and human/LLM-readable text (`/output/tree.txt`) summary of a disk/filesystem image or extracted directory.
  - Reports filesystem mounts, depth-limited tree, file/dir counts, bytes, notable paths, OS guess (`windows`/`linux`/`unknown`), and whether Windows EVTX logs are present.
  - Bounds traversal by node count and time to avoid runaway scans.
- Ingest uses `tree.json` to decide whether a Windows image has EVTX and to choose direct Dissect/EVTX extraction paths.
- Verified against `2020JimmyWilson.E01` and a synthetic ext4 image.

## 3. Evidence-unit provenance and scoped execution

### Database

- `app/db.py`
  - Added `artifacts.evidence_id` and `runs.evidence_id`.
  - Added migration/backfill for existing databases:
    - top-level uploads become their own evidence root;
    - descendants inherit the ancestor evidence id;
    - runs with inputs from one evidence unit inherit that id.
  - Added helpers:
    - `list_evidence_roots(case_id, dropzone_id)`
    - `list_evidence_artifacts(dropzone_id, evidence_id)`
    - `list_evidence_runs(dropzone_id, evidence_id)`

### Runner

- `app/runner.py`
  - `register_artifact(..., evidence_id=None)` records provenance and inherits from parent artifacts.
  - `run_tool(..., evidence_id=None, scope_path=None)` now:
    - resolves and validates one evidence scope;
    - mounts only the selected evidence directory/file at `/dz` (file mounts as `/dz/<filename>`);
    - maps explicit input artifacts relative to that scope;
    - rejects inputs outside the selected evidence scope;
    - records `evidence_id` on runs and outputs;
    - supports an optional writable `/scratch` mount for tools with `manifest.scratch: true`, deleted before output registration;
    - enforces scope for heavy tools (`thor-lite`, `plaso`, `chainsaw`, `hayabusa`, `dissect`, `dissect-fs`, `dissect-bundle`), refusing whole-dropzone scans;
    - keeps legacy whole-dropzone fallback for non-scope-heavy tools without evidence context (used by existing generic tools/tests).

## 4. Per-evidence ingest orchestration

- `app/ingest.py` rewritten from a single dropzone-wide pipeline to per-evidence units:
  - `ingest_dropzone()` iterates `db.list_evidence_roots()`.
  - Archive units:
    - recursive `7z` extraction (up to 4 passes, scoped evidence id);
    - if extraction yields a disk image (e.g. `ext4.gz` → `.ext4`), process image flow for that image;
    - otherwise build tree summary for the extracted directory, normalize content, and run applicable scoped tools.
  - Directory/archive evidence matrix (automatic):
    - Windows kinds → Dissect bundle.
    - EVTX present → Chainsaw + Hayabusa.
    - Windows evidence kinds → Plaso.
    - Windows/executable/script/web evidence → THOR Lite (automatic remains for these non-image cases).
    - table/log/JSON only (e.g. O365 CSV) → built-in normalizers only.
  - Disk-image units:
    - automatic tree summary;
    - direct Dissect queries (Windows bundle, Linux generic query);
    - if tree reports Windows EVTX: `dissect-fs extract c:/Windows/System32/winevt/Logs/*`, then Chainsaw + Hayabusa on the extracted EVTX scope;
    - Plaso directly on original image artifact;
    - **no automatic THOR**;
    - optional THOR only through agent/manual tool invocation.
  - `normalize_content()` accepts `evidence_id` so built-in tabular/log/file-mtime extraction is also unit-scoped.
  - Added `_normalize_unit_runs(case_id, dropzone_id, evidence_id)` and invoke it in the per-unit `finally` after ingest. It calls `normalize_run()` for completed scoped `chainsaw`, `hayabusa`, `plaso`, and `thor-lite` runs (idempotent via existing normalized-run metadata), so their detections/events enter the normalized DuckDB timeline. Normalize failures are recorded in `meta` without aborting the case.
  - Preserved feature flags: `DFIR_THOR_INGEST`, `DFIR_PLASO_INGEST`, `DFIR_DISSECT_INGEST`, `DFIR_DISSECT_BUNDLE_INGEST`.
  - Per-unit failures are recorded in `meta` (`ingest_error_<case>_<dz>_<evidence_id>`); the whole case only errors if all units fail.

## 5. Optional THOR scratch extraction

- `tools/thor-lite/thor_wrap.sh` added as image entrypoint.
- `tools/thor-lite/extract_image.py` added.
- `tools/thor-lite/Dockerfile`
  - Installs `dissect.target[full]` inside the THOR image.
  - Copies wrapper and extraction helper.
  - Entry point is now the wrapper.
- `tools/thor-lite/manifest.json`
  - Added `"scratch": true`.
  - Updated description for scoped behavior and ephemeral image extraction.
- Behavior:
  - If `-p` target is an image file, wrapper extracts the filesystem via Dissect into `/scratch/fs`, scans that temporary directory with THOR, writes only `/output/thor.json` and `/output/thor.html`, then the runner deletes the scratch directory.
  - For normal scoped directories/files, scans directly with no scratch extraction.
  - Verified manually against `2020JimmyWilson.E01`: scratch ~760 MB for the duration of the run; output persisted; scratch not part of case artifacts.

## 6. Agent/chat prompt and tooling

- `app/agent.py`
  - `run_tool` tool schema now includes `evidence_id`.
  - `list_evidence` returns `evidence_id`; case context lists evidence units with artifact/kind counts.
  - Prompt tells the agent:
    - evidence is organized into independent units;
    - heavy tools require one evidence unit via `evidence_id`/explicit artifact ids;
    - use prepared tree summaries before heavy extraction;
    - never use 7z on disk/filesystem images;
    - THOR is an optional valid deep scanner (not required, not disfavored), and for disk images uses ephemeral scratch via the image artifact.
  - `chat.py` prompt updated with the same scoping/THOR/disk guidance.

## 7. Process graph, queue plan, and UI zoom

- `app/process_graph.py`
  - Rebuilt Phase 1 and Phase 2 around evidence units:
    - evidence unit node per top-level upload;
    - archive extraction node per unit;
    - derived image nodes from extracted images;
    - per-unit tree-summary nodes;
    - scoped Dissect, Chainsaw/Hayabusa, Plaso, automatic THOR nodes;
    - E01/Windows image path shows tree summary, direct Dissect, EVTX extraction, Chainsaw/Hayabusa, Plaso;
    - disk images show an explicitly planned/optional THOR node labeled as LLM-only ephemeral scratch (no automatic run);
    - timeline/context links preserved.
- `app/main.py`
  - `_planned_ingest_steps()` rewritten per evidence unit, with evidence name/id in notes, operation-aware tree/EVTX detection, and flag-aware THOR/Plaso/Dissect logic.
- Process graph zoom/pan UI:
  - `app/templates/_process_graph_region.html`: toolbar with −, percentage, +, Reset, and hint; wrapped canvas.
  - `app/templates/process.html`: added pan/zoom JS with wheel zoom-at-pointer, drag pan, reset/double-click, and state preservation across htmx refreshes; render callbacks wait for Mermaid completion.
  - `app/static/style.css`: styles for toolbar, bounded viewport (`max-height: 78vh`), grab/grabbing cursor, transform canvas.
- `app/templates/base.html`: added general htmx-aware `<details>` open-state preservation keyed by `data-preserve-open`, id, `data-run-id`, or `data-call-id`; state survives live fragment refreshes.
- `app/templates/_job_detail_region.html`: agent tool-call list `<details>` tagged with `data-preserve-open="job-agent-calls-<job id>"` so an expanded call list stays expanded across 5s job refreshes.
- Tests updated to assert zoom controls, open-state preservation script, and new-case controls.

## 8. Auto-analysis on new case

- `app/config.py`
  - Added `DFIR_AUTO_ANALYZE` (default `1`).
- `app/db.py`
  - Added `cases.analysis_max_steps` with migration for existing DBs; `create_case` accepts/validates a per-case budget (1..1000, default `DFIR_LLM_MAX_STEPS`).
- `app/templates/new_case.html`
  - Added checkbox `auto_analyze`, checked by default when config true, plus hidden `auto_analyze_submitted=1` marker so an unchecked box is distinguishable from a programmatic default.
  - Added numeric `analysis_max_steps` field with dynamic suggestion hint. Suggested formula: `min(100, 35 + 10 × evidence_count)` (1 evidence = 45, 2 = 55, 3 = 65, capped at 100), while remaining manually editable; a "Use suggested" button reapplies it.
- `app/main.py`
  - `/cases/new` passes config defaults into template (auto-analysis and step budget).
  - `POST /cases/new` parses/persists `analysis_max_steps`; if omitted computes the suggested value from uploaded evidence count (`min(100, 35 + 10 × max(1, n))`), computes `auto_analyze_on` from submitted form or config, and stores `{"auto_analyze": ..., "analysis_max_steps": ...}` in the ingest job payload.
  - Manual `/cases/{id}/analyze` passes the case's stored `analysis_max_steps` in the analysis job payload.
- `app/agent.py`
  - `run_analysis(..., max_steps=None)` uses the case's stored budget or explicit payload value, clamped 1..1000; loop and nudge thresholds use this value instead of global config.
  - User prompt includes the investigation step budget.
- `app/worker.py`
  - After successful ingest, if payload `auto_analyze` is true and case status is `ready` and no active analysis job exists, enqueues an `analysis` job with `max_steps` from the case/ingest payload.
  - Processing an analysis job passes `payload.max_steps` to `agent.run_analysis`.
  - Ingest failure does not queue analysis because the exception path bypasses the post-ingest enqueue.
  - Added `reconcile_interrupted_runs()` on worker startup: any run still `running` from a prior worker process is marked `error` (`Interrupted: worker restarted`) with duration/ended_at, and any matching Docker container labelled `dfir.run=<run id>` is force-removed when possible. This fixes stale UI entries such as the orphaned CyberChef run after a worker restart.
- Existing case `000001` was created before this feature and remains `ready` without an analysis job.
- `app/agent.py` / `app/worker.py` analysis state hardening: `run_analysis()` keeps the case `analyzing` until summary generation/fallback, final-message persistence, deterministic session build, optional session enrichment, and optional freeform session-builder queueing all finish; only then writes `summary` + `status='analyzed'`. The worker also enforces `status='analyzed'` when an analysis job completes successfully, and the existing error path sets `status='error'` on failure. This prevents the case from being marked analyzed while post-processing is still running or left in `analyzing` after a successful job.

## 8a. Staged auto-upload on case creation

- `app/main.py`
  - Added `POST /cases/new/uploads` to stream one selected file into `data/upload_staging/<uuid>/blob` with `meta.json`, returning upload id/name/size/server duration.
  - Added `DELETE /cases/new/uploads/<id>` for removing staged files before case creation.
  - Staging uses UUID-only directories, sanitized filenames, 24-hour age cleanup on new uploads, and validation before case creation.
  - `POST /cases/new` accepts `staged_upload_ids` (comma-separated), validates/loads all staged files before creating the case, moves them into the case evidence directory with duplicate-name handling, registers artifacts, and removes staging directories.
  - Legacy direct multipart `files` upload remains supported for API/backward compatibility.
- `app/templates/new_case.html` + `app/static/style.css`
  - File selection/drag-drop now starts immediate AJAX uploads per file using `XMLHttpRequest` upload progress.
  - Each row shows filename, size, progress bar, live elapsed duration, status (`Uploading`, `Saving`, `Uploaded`, `Failed`), Retry, and Remove.
  - Create Case is disabled while uploads are active or failed; after all complete, hidden `staged_upload_ids` is populated and Create Case becomes enabled.
  - Visible file input no longer has `name="files"` so selected files are not uploaded a second time on form submission.
  - Removing a completed upload calls the DELETE staging endpoint.

## 8b. Analyst context injection

- `app/db.py`
  - Added `context_notes` table/index (`id`, `case_id`, optional `evidence_id`, `note`, `created_at`) and helpers `add_context_note`, `list_context_notes`, `latest_context_note_id`.
- `app/main.py`
  - Added `POST /cases/{case_id}/context` with optional evidence-unit scope validation; redirects back to overview section `#analyst-context`.
  - Case overview and overview fragment now render persistent analyst context notes and evidence-unit scoping choices.
- `app/templates/_case_context_region.html` (included by `case_detail.html` and `_overview_region.html`)
  - Form to add context, whole-case or scoped to one evidence unit; displays newest notes with IDs, timestamps, scope badges, and full note text.
- `app/agent.py`
  - Case context prompt now includes persistent analyst context (scoped labels, latest up to 200 notes).
  - `_drain_context_notes()` polls new notes before each LLM step while an analysis is running and injects them as analyst messages (saved in `agent_messages` with `injected_context_id`); a new note received while a no-tool-call final response is pending triggers another agent step if budget remains.
  - Before final summary generation, late-arriving notes are drained and appended to the summary prompt.
- `app/static/style.css`: context form/select and note list styling.

## 8c. 7z password support

- `tools/7z/manifest.json`
  - Added optional `password` string param (default empty) and inserted `-p{password}` into the `7z x` command. Empty default yields `-p`, verified to behave as no password for normal archives; encrypted archives accept the supplied password.
  - Added hint that KAPE/collection archives are often protected with password `infected` and users may forget to supply it.
  - Note: the password is passed as a run parameter and is therefore visible in run params/DB/UI; treat run metadata accordingly.

## 8d. Parameterized THOR edition label

- `app/config.py`
  - Added `DFIR_THOR_FULL` (or `DFIR_THOR_EDITION=full`) -> `THOR_FULL`; `THOR_LABEL` defaults to `THOR` for full edition and `THOR Lite` otherwise; optional `DFIR_THOR_LABEL` override and `DFIR_THOR_BINARY` path override.
- `app/runner.py`
  - Passes `THOR_LABEL` and optional `THOR_BIN` to the THOR container env; action summaries use configured label.
- `tools/thor-lite/thor_wrap.sh`
  - Auto-selects `/opt/thor/thor-linux-64` (full) before `/opt/thor/thor-lite-linux-64`, supports `THOR_BIN` override, logs selected label/binary, and runs from `/opt/thor` so license/signature lookup is stable.
  - Internal tool name (`thor-lite`) and image name (`dfir-tool-thor-lite:latest`) remain unchanged; upstream can replace the binary in the image without changing manifests/pipeline IDs.
- `app/main.py`, `app/process_graph.py`, `app/agent.py`, `app/chat.py`, `app/templates/tools.html`, `app/templates/timeline.html`
  - THOR labels in Tools page, timeline filter, planned steps, process graph, and agent/chat prompts now follow `config.THOR_LABEL`; tool ID stays `thor-lite`.
- `tools/thor-lite/manifest.json` / `README.txt`
  - Description generalized from hardcoded THOR Lite 11 to THOR (full or Lite depending image/config); documented env flags.

## 8e. Document / OCR / PDF / email support (implemented)

- **PDF text:** approved; classify `.pdf`, extract text/layout/page metadata automatically into reviewable artifacts and normalize useful text. Prefer MIT/BSD-style parsers (`pypdf`/`pdfplumber`/`pdfminer.six`) rather than AGPL PyMuPDF if rendering can use `poppler-utils` (`pdftoppm`).
- **OCR:** LLM-decided optional tool only (never automatic). Use page rendering (`pdftoppm`) + Tesseract. Proposed bounded defaults: 2 CPUs, 2 GiB RAM, sequential pages, ~900s timeout, ~2 GiB temporary scratch, max ~200 pages per run, `eng` + `deu` language packs installed by default (`-l eng+deu`, extras optional). Typical cost: 1-3s/page simple text, 5-15s/page complex; 100 pages ~5-20 min. Single run consumes one OCR worker; LLM explicitly chooses when needed.
- **Office:** add missing spreadsheet engines (`xlrd` for `.xls`, `odfpy` for `.ods`); add modern OOXML/ODF extraction (DOCX, PPTX, XLSX, ODT, ODP) and ODT/ODP text handling. **Legacy `.doc`/`.ppt` are explicitly skipped** (no LibreOffice headless).
- **Email message files (`.eml`, `.msg`) — approved:** `.eml` parsed with Python stdlib `email`; `.msg` parsed with `extract-msg`. Extract headers, sender/recipients, timestamps, text/HTML body, and attachments as artifacts; distinct from `.pst`/`.ost` mailbox stores.
- **Full THOR:** not installed/visible on this system; only upstream deployment is expected to supply the full binary + set the edition flag.
- **Integration:** document text/email/OCR outputs become reviewable artifacts; OCR/document tools remain per-evidence scoped, no-network, resource-limited, and LLM/agent-invoked (except automatic PDF text extraction and spreadsheet/text normalization).

## 8f. LLM idle-timeout guard and analysis action UX

- `app/config.py`
  - Added `DFIR_LLM_IDLE_TIMEOUT` (default 90s) and `DFIR_LLM_MAX_RETRIES` (default 3).
- `app/llm.py`
  - Chat requests use an httpx timeout with `read = min(timeout, LLM_IDLE_TIMEOUT)`; if no response bytes/tokens arrive for 90s (`ReadTimeout`), the same prompt/payload is retried up to the configured attempts with backoff.
  - Retries transient read errors and invalid/empty response bodies; final error clearly reports `LLM idle timeout after 90s (no response/tokens)`.
  - Existing status-code retry behavior preserved.
- `app/main.py` / `app/templates/_case_head_region.html`
  - Header computes analysis button label/disabled state/hint:
    - active/queued analysis → `Analyzing…` disabled;
    - ingest active auto-enabled → `Analyze after ingest` clickable, can queue analysis now (worker deduplicates when auto stage runs);
    - ingest active auto-disabled → explains disabled auto-analysis and queues after ingest;
    - latest analysis error → `Retry full analysis`, displays truncated error, starts a complete fresh analysis;
    - completed summary → `Re-analyze`;
    - otherwise → `Analyze`.
  - Shows whether auto-analysis is enabled/disabled for the case based on ingest payload.
- Suggested default after gateway shutdown: 90s idle timeout × 3 request attempts, then job/error state is set and the header exposes a one-click complete `Retry full analysis`.

## 8g. Process graph duplicate-edge fix

- `app/process_graph.py`
  - `add_edge()` now deduplicates `(from, to)` pairs (preferring solid over dotted) so a node cannot render parallel arrows.
  - Removed the leftover Phase-3 loop that re-added every `timeline_inputs` edge to `TIMELINE`; Phase-2 nodes already add their timeline edge with correct planned/done styling.
  - Verified case `000001`: 62 edges, 0 duplicate pairs.
- `tests/test_platform.py`: `test_process_graph_has_no_duplicate_edges`.

## 8h. MariaDB/MySQL and PostgreSQL dump import tools

- Added `tools/mysql-dump` (`dfir-tool-mysql-dump:latest`): installs `mariadb-server`/`mariadb-client` + `pymysql`; initializes a fresh datadir under `/scratch`, starts MariaDB with `--skip-networking` on a Unix socket, imports a plain SQL dump via `mariadb --force --local-infile=0`, restricts `secure-file-priv` to scratch, creates a SELECT-only random user, lists DB/table/column metadata or runs one validated read-only query with row cap, then stops server/cleans scratch.
- Added `tools/pg-dump` (`dfir-tool-pg-dump:latest`): installs `postgresql`/`postgresql-client` + `psycopg2-binary`; runs `initdb` + PostgreSQL with `listen_addresses=''` on Unix socket, imports plain SQL via `psql` or `PGDMP` custom dump via `pg_restore --no-owner --no-privileges`, grants SELECT/usage to a read-only role with `default_transaction_read_only=on`, lists metadata or runs one validated read-only query, stops server/cleans scratch.
- Both use `/scratch`, no network, 2 CPU/2 GiB/900s limits; SQL dump `.sql` classified `sql_dump`; prompts mention tool usage.
- Manually verified with sample dumps: both tools listed `users` (columns id/name) and returned `alice`, `bob` for `SELECT name FROM users ORDER BY id`.
- Discovers arbitrary dumps; `database` parameter selects schema for multi-db dumps.
- Optional persistence: `persist=true` writes `/output/dump_snapshot.sqlite` plus `/output/dump_snapshot.json` (engine → snapshot table mapping including source db/schema/table and any skipped/error tables). SQLite tables preserve basic column affinities and convert complex values to text/JSON/blob; constraints, views, functions, triggers, and engine-specific semantics are not reproduced. The snapshot is a reusable convenience for repeated read-only queries via `db-reader`/`duckdb`; native MariaDB/PostgreSQL scratch is still removed. Default remains `persist=false` to avoid unexpected disk use.

## 8i. Gentle refresh behavior

- `app/main.py`: `_render_fragment()` returns `X-DFIR-Fragment-Hash` (SHA-256 of rendered HTML) alongside no-store headers; fixed `/fragments/banner` to render `_pipeline_banner.html` instead of the pipeline status fragment.
- `app/templates/base.html`: shared htmx state manager captures/restores window scroll, keyed scroll containers, input/textarea/select values, focused element + selection range, and keyed `<details>` open state; skips identical fragment swaps using response hash; pauses `every` polls while `document.hidden`; exposes `dfirPageScroll/Restore` and detail helpers.
- Stable open-state keys added for queue history (`data-preserve-open=queue-history`) and pipeline-more details; removed duplicate queue state JS and duplicate runs preservation JS in `case_detail.html`.
- `app/static/tables.js` + `case_detail.html`: Tabulator `dfirRefresh({resetPage:false})` preserves current page/scroll on pipeline events; explicit filters still reset to page 1.
- `app/templates/chat.html`: tool/live-trace `<details>` get stable keys and open state is restored across message DOM refresh; existing near-bottom/scroll preservation retained.
- `app/templates/actions.html`: action/group expansion IDs and page scroll restored after action/evidence feed reloads.
- `app/templates/case_detail.html`: standard/freeform session feed refreshes preserve page scroll.
- `app/templates/process.html`: Mermaid graph swaps skip when fragment hash is unchanged, avoiding unnecessary rerenders/flicker while preserving zoom/pan when changed.
- Added `test_fragment_hashes_banner_and_gentle_refresh_markup`; JS syntax checks passed for all rendered page scripts with Node `--check`.

## 9. Tests and verification

Test file: `tests/test_platform.py`

Added/changed tests:
- `test_image_extension_classification` — expanded image extensions, archive wrappers (`ext4.gz`, `tar.gz`), and ambiguous `.bin` magic vs non-image `.etl.001`.
- `test_evidence_units_scope_and_process_graph` — evidence root/id inheritance, scope resolution, rejection of unscoped heavy tools, process graph evidence-unit/optional-THOR labels.
- `test_per_evidence_ingest_routing` — fake runner routing per evidence: CSV none; disk image tree+Plaso (no THOR); archive directory tree/Dissect/Chainsaw/Hayabusa/Plaso/THOR scoped.
- `test_e01_auto_evtx_and_optional_thor` — mocked E01 tree/EVTX flow, no automatic THOR, scoped EVTX extraction feeding Chainsaw/Hayabusa.
- `test_auto_analyze_checkbox_and_worker_enqueue` — unchecked vs default job payload; custom step budget persisted; worker enqueues analysis with configured steps only when enabled.
- `test_suggested_analysis_steps_formula` — verifies `min(100, 35 + 10 × evidence_count)` scaling (0/1=45, 2=55, 3=65, 6=95, 7+=100).
- `test_reconcile_interrupted_runs_marks_stale_run_error` — verifies orphaned running container runs are marked interrupted on worker startup.
- `test_normalize_unit_runs_calls_supported_tools` — verifies only done Chainsaw/Hayabusa/Plaso/THOR runs for the selected evidence unit are normalized.
- `test_normalize_unit_runs_inserts_chainsaw_timeline_event` — verifies a Chainsaw JSONL output becomes a normalized timeline event and normalization is idempotent.
- `test_staged_upload_auto_upload_and_create_case` — uploads to staging, checks metadata/file, creates a case from the staged id, verifies artifact bytes/destination, staging removal, rejection of missing staged ids, and DELETE cleanup.
- `test_analysis_status_waits_for_sessions_and_survives_summary_error` — verifies case remains `analyzing` during session build, survives summary-model failure, and ends `analyzed` with draft summary.
- `test_worker_analysis_success_guarantees_analyzed_state` — verifies successful job completion enforces `analyzed`.
- `test_worker_analysis_failure_sets_error_state` — verifies failed analysis sets job + case `error`.
- `test_case_context_note_endpoint_and_overview` — verifies case context form, evidence-unit scoping, persistence/display, empty-note validation, and invalid-evidence rejection.
- `test_analysis_delivers_live_injected_context_between_steps` — verifies a note inserted while analysis is running is injected before the next LLM step, appears in agent transcript/context, and analysis completes analyzed.
- `test_manifest_includes_new_tools` — asserts the 7z `password` parameter and `-p{password}` arg.
- `test_thor_label_parameterized_ui_and_prompt` — verifies configured label appears in runner summaries/UI/agent prompt and wrapper detects full before Lite binary.
- `test_document_extraction_pdf_office_email` — verifies automatic extraction of PDF, DOCX, PPTX, ODT, ODP, EML, MSG text plus EML/MSG attachments (MSG library mocked).
- `test_llm_idle_timeout_retries_then_succeeds` — verifies 90s read timeout retry/resend and final idle-timeout error.
- `test_case_header_analysis_hints_and_retry_button` — verifies auto-analysis hints, clickable queueing during ingest, disabled active state, and Retry full analysis after failure.
- `test_process_graph_has_no_duplicate_edges` — verifies no duplicate directed Mermaid edges after the Phase-2/Phase-3 timeline-link fix.
- `test_sql_dump_tool_manifests` — verifies both dump tools exist with scratch/read-only-query parameters and SQL classification.
- Updated existing process page assertion for zoom controls and new-case upload test for checked default + payload.

Final test result:
- `44 passed` via `/mnt/vm/forensics/.venv/bin/python -m pytest -q tests/test_platform.py` (3 deprecation warnings only).

Live verification:
- Rebuilt images:
  - `dfir-tool-dissect:latest` (full Dissect install + tree/wrapper fixes)
  - `dfir-tool-thor-lite:latest` (wrapper + Dissect scratch extraction)
  - `dfir-tool-plaso:latest` (updated wrapper)
  - `gooselock-holmes:latest` (final app)
- Reset `/mnt/vm/forensics/platform/data` (preserved knowledge cache) and recreated case `000001` with the four evidence files; evidence backup copied to `/tmp/opencode/reset_case_000001_evidence`.
- Completed per-evidence runs:
  - Evidence 1 (`2020JimmyWilson.E01`): `dissect-fs` tree, `dissect-bundle`, `dissect-fs` EVTX extract, `chainsaw`, `hayabusa`, `plaso`; **no automatic THOR**.
  - Evidence 2 (`2025-12-03T...NB-987.7z`, KAPE): `7z`, `dissect-fs` tree, `chainsaw`, `hayabusa`, `dissect-bundle`, `plaso`, `thor-lite` (automatic, scoped).
  - Evidence 3 (`source__o365_auditrecords.7z`): `7z`, `dissect-fs` tree only.
  - Evidence 4 (`source__wp-compromised.zip`): `7z`, `dissect-fs` tree, `thor-lite` (automatic, scoped).
  - Knowledge refresh completed; case status `ready`.
- Verified tree artifacts exist for each evidence unit and all runs reference `evidence_id`.

## 10. Operational actions

- Cloudflare quick tunnel was stopped; `cloudflared` is no longer running.
- Removed public handover copy at `app/static/handoff/gooselock-holmes-handover.zip`; local handover archive remains at `/mnt/vm/forensics/gooselock-holmes-handover.zip`.
- Database and case directory were reset to validate the new ingest; prior case data was intentionally discarded per user approval. Evidence files were preserved/backed up and reuploaded.
- Local app/worker restarted and serving on `127.0.0.1:8899` with updated code.
- Optional cleanup removed temporary test extraction files under `/tmp/opencode`.

## 11. Known limitations / follow-ups

- Base-image updates to Debian 13 trixie made by another session are committed separately from the implementation commit.
- `app/static/handoff` remains ignored and absent; the handover zip is not publicly served.
- Full filesystem extraction remains intentionally non-persistent and only inside the optional THOR image wrapper; it requires enough host scratch disk for the image during the run.
- Test coverage is focused unit/mocked-flow; full live evidence validation was performed manually on case `000001`.


## 12. Simplified parallel execution model

> Superseded by §13 for tool queues: the optimistic retry and global memory budget described here were removed.

- Added durable `jobs` concurrency for 3 job workers with atomic `claim_job()` (`BEGIN IMMEDIATE` + conditional update), per-job worker ID/heartbeat/lease, stale-lease reaping, and per-case writer serialization.
- Added `runs` as the Docker tool queue (`queued → running → done/error/timeout`) with a dedicated single `app/tool_worker.py` process:
  - **light lane:** `knowledge`, `cve-research`, `cyberchef`, `db-reader`, `dissect`, plus optimistic first attempts for `duckdb` and `pandas`;
  - **normal lane:** all other container tools, at most one normal container at a time (renamed from “normal/heavy”); `duckdb` and `pandas` start optimistically in the light lane with a 1 GiB reservation/limit and, on OOM/SIGKILL (exit 137), are cleaned up and requeued once in the normal lane at full manifest memory without restarting the job;
  - global memory reservation budget (default `DFIR_TOOL_MEMORY_BUDGET_MB=4096`) permits light containers to run alongside a normal tool when they fit; `dissect` (2 GiB) therefore waits if a 3 GiB tool is running, while `knowledge` (512 MiB) may proceed.
- `runner.run_tool()` now validates and submits a `runs` row, then waits for the tool worker (`DFIR_TOOL_INLINE=1` is test-only synchronous execution). Container labels include `dfir.job` for job-level cleanup.
- Same-case writer jobs (`ingest`, `analysis`, `action_build`, `session_build`, `action_narrate`) serialize. `chat_turn` can run read-only alongside analysis; its Docker `run_tool` call fails fast with “case busy; use existing evidence” while a same-case writer is active. Different cases run concurrently.
- Added parallel local light-tool dispatch for one LLM turn in analysis/chat: `sql_query`, `list_evidence`, `read_artifact`, `read_run_log` run in a thread pool; heavy `run_tool` calls submit to the tool queue and light work continues while they wait; writes remain serialized; results preserve original tool-call order. Chat trace rows are created in call order and updated after completion.
- Added a cross-process LLM gate in `app/llm.py` using file-lock slots under `data/locks/` (default `DFIR_MAX_LLM_CONCURRENCY=3`); every LLM path (analysis/chat/summary/sessions/narrator/tool summaries) shares it, permits are released during retry backoff, and tool summaries use a short wait with deterministic fallback. Action narrator default workers reduced to 2 to leave capacity for interactive chat.
- `start.sh` now initializes/migrates/reconciles once, starts `DFIR_JOB_WORKERS` (default 3) job workers, one tool worker, and the web app.
- Added tests for atomic/unique job claims, case-writer exclusion and concurrent chat read-only admission, light/normal lane memory budgeting, parallel light-call ordering while heavy calls wait, and global LLM concurrency/timeout behavior.
- Verification: `50 passed` in `tests/test_platform.py`; live stack restarted with 3 job workers + 1 tool worker; `/queue` returned 200.
- Rebuilt `/queue` as a live execution dashboard: job-worker occupancy, tool worker memory usage and light/normal lane state, actual `runs` queue with per-call lane/memory/wait reason, shared LLM gate usage, queued-job wait reasons, planned forecast, and collapsible tool/job history. Running job cards distinguish an active tool from a queued tool wait: they show `waiting for tool slot`, the queued tool/run ID, lane, memory, elapsed wait and scheduler reason instead of the generic “agent working” text.

## 13. Fixed three-queue execution, filtered DuckDB exports, and per-evidence ingest graph

- Replaced the previous light/normal lanes and optimistic OOM retry with **three fixed, independent queues**:
  - `light`: `knowledge`, `cve-research`, `cyberchef`, `db-reader`, `duckdb`, `pandas`;
  - `normal`: all Dissect modules (`dissect`, `dissect-fs`, `dissect-bundle`) and all other tools except `plaso`;
  - `io-heavy`: `plaso` only.
- No cross-queue borrowing or fallback. Added `DFIR_TOOL_LIGHT_WORKERS` (default `2`), `DFIR_TOOL_NORMAL_WORKERS` (default `1`), `DFIR_TOOL_IO_HEAVY_WORKERS` (default `1`); documented the 40-core example `10/5/3`.
- Removed optimistic light→normal retry and all `DFIR_OPTIMISTIC_TOOL_MEMORY_MB` behavior. Removed the global `MemoryBudget` / `DFIR_TOOL_MEMORY_BUDGET_MB` admission logic; container `mem_limit` remains the hard per-run cap from each manifest, and OOM now fails the run with a clear memory-limit error.
- Deferred the 2.5× manifest memory-cap increase to a production deployment change; this change keeps existing manifest memory values.
- Rebuilt `/queue` for three queues: per-queue slot capacities, all running runs per queue, queued counts and reasons (`waiting for <queue> (n/cap running)`), plus `io-heavy` badges; removed the global memory meter and optimistic/retry labels.
- Added optional `save_format=none|csv|parquet` to the `duckdb` tool. `csv` writes the complete filtered query result to `/output/filtered.csv` for pandas; `parquet` writes `/output/filtered.parquet` for DuckDB reuse. `max_rows` limits only the returned preview. Agent/chat prompts now direct large tabular work to `duckdb`/`db-reader`/`sql_query`, with `save_format=csv` when pandas needs a narrowed artifact.
- Reworked `app/process_graph.py` into 4 phases: **1. Ingest by evidence** (nested `EVG_*` per-evidence subgraphs containing the evidence source, extraction, and tools), 2. Combined timeline/context, 3. Agent investigation/sessions, 4. Outputs. Updated the process page and README accordingly.
- Tests updated/added for three-queue exact-class isolation, queue page three-queue UI, removed optimistic/budget behavior, DuckDB export/prompt guidance, and nested ingest graph grouping. Verification: `51 passed` in `tests/test_platform.py`.

## 14. Evidence-aware analysis reviewer and finding revision loop

- Added `app/analysis_review.py`:
  - Deterministic (no-LLM) coverage scan compares active findings' cited `events_json` IDs with timeline event groups. It reports uncited high-signal operations, source-level totals, high-signal event samples, failed-login clusters by IP/user/date, and summary entities not mentioned in findings. Each high-signal uncited operation gets a stable `cov:*` key and sample event IDs as a mandatory coverage checklist.
  - Read-only reviewer pass uses only `sql_query`, `list_evidence`, `read_artifact`, and `read_run_log`; it cannot run Docker tools or edit findings. It must classify every coverage checklist key as `documented`, `benign`, `out_of_scope`, or `missing`; missing/unclassified keys become mandatory coverage gaps with stable keys. Output is strict JSON with `critical`/`important`/`minor` gaps, capped at 10 regular gaps.
  - Reviewer failures/invalid JSON fail open; analysis continues to the report writer.
- Integrated reviewer passes into `agent.run_analysis()`:
  - Main analyst draft → reviewer pass 1 → optional revision loop → reviewer pass 2 verification; default max 3 passes. Subsequent passes receive previous gaps with stable keys and stop early if the blocking-gap count does not decrease.
  - Only critical/important gaps trigger revision. Revision budget is `min(50, 10 + 5 × (critical + important) + (5 if multiple evidence units))` total steps across revision rounds.
  - Revision feedback is appended to the main analyst messages; revision uses the normal tool-enabled loop and stops early on final answer/no tool calls.
  - Unresolved/minor gaps are passed to the report writer for the final **Confidence & gaps** section.
  - Reviewer audit rounds are saved in `agent_messages` with `reviewer: true` metadata.
- Added analysis-only {`update_finding`, `retract_finding`} tools and findings migration columns (`status`, `retracted_reason`, `updated_at`). Active finding queries, timeline flags/dedupe, chat context, process graph, and UI counts now exclude retracted findings.
- Process graph now shows a fifth phase, **4. Analysis review and revision**: deterministic coverage scan, each reviewer pass with verdict/gap counts, revision budget nodes, and unresolved-gap/error states; Outputs becomes phase 5.
- Reviewer JSON parsing scans for the first valid JSON object with `verdict`/`gaps`; one repair prompt is attempted before failing open, and reviewer failures are recorded as `reviewer: true` audit messages.
- Added `tests/test_analysis_review.py` and test env disabling reviewer by default; coverage includes deterministic coverage findings, budget formula, finding edit/retract isolation, no-gap single pass, gap→revision→verify, unresolved gaps in report, invalid JSON fail-open, reviewer tool whitelist, JSON parsing with surrounding prose, and process-graph reviewer/revision nodes.
- Updated README, `.env.example`, process page text, and analysis prompts. Verification: `63 passed`.

## 15. Streaming LLM completions

- `app/llm.py:chat()` now sends `"stream": true` by default (`DFIR_LLM_STREAM=1`) and consumes SSE chunks with `httpx.Client.stream(...)`.
- Reassembles `delta.content` and indexed `delta.tool_calls` fragments into the existing non-streaming response shape (`choices[0].message.content`, `message.tool_calls`, `finish_reason`, optional `usage`), so all callers remain unchanged.
- Streaming idle timeout is per-chunk (`read` timeout resets on each chunk); a separate wall-clock total timeout is enforced while consuming the stream. Mid-stream stalls/disconnects/incomplete streams discard partial output and retry the full request from scratch.
- Supports `DFIR_LLM_STREAM=0` fallback to the previous non-streaming POST path; updated tests for SSE content/tool-call assembly, midstream retry discard, timeout retry, and concurrency gate. Verification: `65 passed`.
