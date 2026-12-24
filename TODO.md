# TODOs

- **Adversarial `add_finding` checks** — verify findings before trusting them.
  - Deterministic: validate cited event/artifact/run IDs and indicators.
  - LLM verifier: post-analysis pass flags unsupported or overstated findings for review.

- **Large uploads** — keep browser uploads smooth at ~5 GB and support 50 GB via SFTP/SCP.
  - Resumable chunked browser uploads with progress/retry and atomic handoff.
  - SFTP/SCP incoming folder with explicit import, disk-space guardrails, and partial-file cleanup.

- **Runs tab explanation and layout** — replace the long intro text with one short bullet + max 2 sub-bullets; show Runs and Agent tool calls side by side when space allows, otherwise Agent tool calls directly below Runs.
  - `Runs — isolated container tool executions (ingest + run_tool).`
  - `Each run has a run ID, inputs/outputs, status, duration, and log.` / `In-process LLM calls (sql_query, read_artifact, etc.) appear under Agent tool calls.`

- **Sessions redesign (longer)** — rework sessions into user logon sessions.
  - Pair logon/logoff events per user/host and summarize “logged in from X to Y” with actions in between; fall back to LLM activity grouping when logon telemetry is unavailable.
  - Redesign the Sessions tab and rebuild existing cases.

- **Action timeline rollout** — deterministic action layer + action-first Timeline/Sessions UI are implemented for case 000002 only (`DFIR_ACTION_TIMELINE_CASES`).
  - After case 000002 review, enable for cases 000001/000003/000004 and new cases; keep legacy timeline/sessions in Deprecated for comparison.
  - Optional LLM narrator is implemented on the Actions page (`action_narrate` job, `qwen3.8-flash`): per-action wording and short per-session summaries; deterministic actions remain the source of truth and evidence links are unchanged.

- **Clarify Timeline tabs — Flags vs Detections** — current filtering overlaps and is confusing.
  - Flags should mean actions annotated by findings/session-agent flags; remove severity-only inclusion unless explicitly flagged (or define clearly).
  - Detections currently mixes detection/flag/credential actions and high/critical severity actions; decide whether it should show explicit tool rule detections (Chainsaw/Hayabusa/THOR) or be renamed “Suspicious”/“High severity”, and align labels/help.

- **Timezone-aware ingestion (follow-ups)** — implemented `DFIR_EVIDENCE_TIMEZONE` (default `Europe/Berlin`) for:
  - ZIP/DOS local mtimes: converted from local wall time to UTC (skipped if `DFIR_EVIDENCE_TIMEZONE` is set empty); case 000001 fs mtimes re-parsed and now align with access logs.
  - Naive generic CSV/JSON/text timestamps: localized with configured evidence timezone; O365/UAL/audit artifacts remain UTC; explicit offsets honored.
  - Remaining: per-artifact timezone override in import UI/API for mixed-timezone local logs; document env config in user docs.
