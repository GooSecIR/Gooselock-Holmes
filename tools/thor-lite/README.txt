THOR Lite is integrated into this platform (no manual opt-in required).

Source: `thor-lite-linux_11.0.0.zip` (THOR Lite 11.0.0) stored in this directory; the Dockerfile extracts
the full package (binary, signatures, config, plugins, util) into `/opt/thor` in `dfir-tool-thor-lite:latest`.

Build:
```bash
docker build -t dfir-tool-thor-lite:latest /mnt/vm/forensics/platform/tools/thor-lite
```

Runtime:
- The license file in the evidence root (`*.lic`) is mounted read-only into `/opt/thor/` at run time by
  `manifest.json` `secrets`; it is never read by the app/logged or copied into the image.
- The wrapper auto-selects `/opt/thor/thor-linux-64` (full THOR) when present, otherwise
  `/opt/thor/thor-lite-linux-64`; `DFIR_THOR_BINARY` can force an explicit binary path.
- Expected binary/config location is `/opt/thor`, so an upstream full-THOR image can keep the same
  image/tool ID (`dfir-tool-thor-lite:latest`, tool `thor-lite`) and simply install the full binary.
- UI/agent label is controlled by the app env: `DFIR_THOR_FULL=1` or `DFIR_THOR_EDITION=full` -> `THOR`,
  otherwise `THOR Lite`; `DFIR_THOR_LABEL` overrides the label directly.
- Manifest invokes `--path {input} --timestamp-utc --json /output/thor.json --html /output/thor.html`.
- THOR is a folder/tree scanner, not a single-file scanner. Manifest/runner scopes it to an evidence unit or
  detected scan root; never pass individual extracted files. The wrapper rejects archive arguments and tells
  callers to extract first with 7z/wpress.
- Disk/filesystem images are supported via Dissect extraction to ephemeral `/scratch/fs` inside the wrapper;
  normal ingest uses Dissect `extract-all` first and points THOR at the persistent extracted tree.
- THOR detections from `thor.json` (THOR assessment records / warning/alert messages) are normalized into the
  case timeline (source=thor). Completed runs with zero `THOR assessment` records get a mandatory warning in
  `result_summary` after any LLM summary; zero assessments are not proof of clean.
- Ingest runs THOR automatically when `DFIR_THOR_INGEST=1` (default) over detected filesystem/KAPE/webroot
  scan roots from archives, WPress backups, extracted directories and disk images; disable with
  `DFIR_THOR_INGEST=0`. The agent can also invoke `run_tool("thor-lite", ...)` with `evidence_id` only.
