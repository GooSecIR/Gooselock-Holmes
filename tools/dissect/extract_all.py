#!/usr/bin/env python3
"""Extract all files from a Dissect-supported disk/filesystem image or directory."""
import re
import shutil
import sys
from pathlib import Path


def safe_alias(alias):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(alias).strip("/")) or "root"
    return s[:80]


def main():
    image = Path(sys.argv[1])
    out_root = Path(sys.argv[2])
    out_root.mkdir(parents=True, exist_ok=True)
    from dissect.target import Target

    target = Target.open(str(image))
    raw_mounts = getattr(target.fs, "mounts", None) or {}
    seen = set()
    mounts = []
    for alias, fs in raw_mounts.items():
        if id(fs) in seen:
            continue
        seen.add(id(fs))
        chosen = alias
        for cand, cfs in raw_mounts.items():
            if id(cfs) == id(fs) and str(cand).lower() == "c:":
                chosen = cand
                break
        if str(chosen) == "/":
            root = target.fs.path("/")
        else:
            root = target.fs.path("/" + str(chosen).strip("/"))
        mounts.append((chosen, root))
    if not mounts:
        mounts = [("/", target.fs.path("/"))]

    files = dirs = skipped = 0
    for alias, root in mounts:
        base = out_root / safe_alias(alias)
        base.mkdir(parents=True, exist_ok=True)
        prefix = "/" + str(alias).strip("/") if str(alias) != "/" else "/"
        for p in root.rglob("*"):
            try:
                if p.is_dir():
                    rel = str(p)[len(prefix):] if str(alias) != "/" and str(p).startswith(prefix) else str(p).lstrip("/")
                    parts = [x for x in rel.split("/") if x and x not in (".", "..")]
                    if parts:
                        (base.joinpath(*parts)).mkdir(parents=True, exist_ok=True)
                    dirs += 1
                    continue
                if not p.is_file():
                    continue
                rel = str(p)[len(prefix):] if str(alias) != "/" and str(p).startswith(prefix) else str(p).lstrip("/")
                parts = [x for x in rel.split("/") if x and x not in (".", "..")]
                if not parts:
                    skipped += 1
                    continue
                dest = base.joinpath(*parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                with p.open("rb") as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                files += 1
            except Exception as exc:
                skipped += 1
                if skipped <= 5:
                    print(f"[dissect-extract] skip {p}: {exc}", file=sys.stderr, flush=True)
    print(f"[dissect-extract] extracted {files} files, {dirs} dirs, skipped {skipped} entries", flush=True)
    if files == 0:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
