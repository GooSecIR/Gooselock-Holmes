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
- Manifest invokes `-p {input} --utc --json /output/thor.json --html /output/thor.html`.
- THOR detections from `thor.json` (THOR assessment records / warning/alert messages) are normalized into the
  case timeline (source=thor).
- Ingest runs THOR automatically when `DFIR_THOR_INGEST=1` (default); disable with `DFIR_THOR_INGEST=0`.
  The agent can also invoke `run_tool("thor-lite", ...)` on any artifact/dropzone.
