# Third-Party Notices

This file inventories third-party tools and dependencies bundled with or invoked by Gooselock Holmes. It is not a license for the Gooselock Holmes project itself.

## Bundled tool images and components

| Component | Where used | Source / version | License | Notes |
| --- | --- | --- | --- | --- |
| WPress Explorer | `tools/wpress` / `dfir-tool-wpress:latest` | https://github.com/ozeppo/wpress-explorer · commit `34c7dfbc2a486f0d4de7e62722b11a0cfaf28ec0` (v0.1.0) | GPL-3.0-or-later | Vendored under `tools/wpress/vendor/wpress-explorer`; used via its `extract` CLI. License text: `licenses/WPress-Explorer-GPL-3.0.txt`; image path: `/licenses/wpress/LICENSE`. |
| 7-Zip / p7zip | `tools/7z` / `dfir-tool-7z:latest` | Debian package `p7zip-full` | LGPL-2.1-or-later / unRAR restriction for RAR code | Used for ordinary archive extraction. |
| THOR Lite | `tools/thor-lite` / `dfir-tool-thor-lite:latest` | THOR Lite 11.0.0 package in `tools/thor-lite` | Proprietary / license-controlled | Bundled with the deployment's personal license file mounted read-only at runtime. |
| Dissect | `tools/dissect`, `tools/dissect-fs`, `tools/dissect-bundle` / `dfir-tool-dissect:latest` | Python package `dissect.target[full]` plus `dissect.esedb` | AGPL-3.0-or-later (upstream project) | Used for disk-image filesystem parsing/extraction. |
| Plaso | `tools/plaso` / `dfir-tool-plaso:latest` | Plaso package in tool image | Apache-2.0 | Super timeline tool. |
| Chainsaw | `tools/chainsaw` / `dfir-tool-chainsaw:latest` | Chainsaw package in tool image | Apache-2.0 / MIT (upstream components) | EVTX Sigma hunting. |
| Hayabusa | `tools/hayabusa` / `dfir-tool-hayabusa:latest` | Hayabusa package in tool image | AGPL-3.0 | EVTX timeline tool. |
| Node.js | `tools/wpress` and other Node-based tool images | `node:20-bookworm-slim` | MIT-style / Node.js license | Runtime dependency in images. |
| Python | Python-based tool images | `python:3.12-slim-trixie` | PSF-2.0 | Runtime dependency in images. |
| Debian packages | Tool images | Debian Trixie/Bookworm packages | Varies per package (e.g. GPL, LGPL, MIT, BSD) | Includes `ca-certificates`, `bzip2`, `p7zip-full`, and image build dependencies. |

## Notes

- Verify package versions from the built image or `apt`/pip metadata when publishing an image.
- WPress Explorer is GPL-3.0-or-later. The image carries its license text and notices at `/licenses/wpress/`.
- Do not add a project-level `LICENSE.md` unless the project owner explicitly chooses one; this notice file only documents third-party components.
