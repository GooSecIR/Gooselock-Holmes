import json
import logging
import os
import re
from pathlib import Path

from . import config

log = logging.getLogger("dfir.scan_roots")

STANDARD_ARCHIVE_MAGIC = (
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"7z\xbc\xaf\x27\x1c",
    b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"Rar!\x1a\x07",
)


def _read(path, n=4377):
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except Exception:
        return b""


def is_wpress_file(path):
    p = Path(path)
    if not p.is_file():
        return False
    head = _read(p, 4377)
    if len(head) >= 4 and any(head.startswith(m) for m in STANDARD_ARCHIVE_MAGIC):
        return False
    name = head[:255].split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
    if p.suffix.lower() == ".wpress":
        return True
    return name in ("package.json", "multisite.json") and len(head) == 4377


def archive_tool_for_path(path):
    return "wpress" if is_wpress_file(path) else "7z"


def has_regular_files(root):
    root = Path(root)
    if not root.exists():
        return False
    if root.is_file():
        return True
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if not name.startswith("."):
                return True
    return False


def _has_wp(d):
    return (
        (d / "wp-config.php").is_file()
        or (d / "wp-content").is_dir()
        or (d / "wp-includes").is_dir()
        or (d / "wp-admin").is_dir()
    )


def _has_joomla(d):
    if (d / "configuration.php").is_file() and any(
        (d / x).is_dir() for x in ("administrator", "components", "modules", "plugins", "templates")
    ):
        return True
    return (d / "administrator").is_dir() and (d / "components").is_dir() and (
        (d / "plugins").is_dir() or (d / "modules").is_dir()
    )


def _has_windows_fs(d):
    win = d / "Windows"
    if not win.is_dir():
        return False
    return (win / "System32").is_dir() or (d / "Users").is_dir() or (d / "$MFT").is_file()


def _has_kape(d):
    c = d / "C"
    if not c.is_dir():
        return False
    return any((c / x).exists() for x in ("Windows", "Users", "$MFT", "Program Files", "Program Files (x86)"))


def _has_linux_fs(d):
    etc = d / "etc"
    if not etc.is_dir():
        return False
    return (etc / "passwd").is_file() or any((d / x).is_dir() for x in ("var", "usr", "home", "bin", "sbin"))


def _candidate_kind(d):
    if _has_kape(d):
        return "kape"
    if _has_windows_fs(d):
        return "windows_fs"
    if _has_linux_fs(d):
        return "linux_fs"
    if _has_wp(d):
        return "webroot_wordpress"
    if _has_joomla(d):
        return "webroot_joomla"
    return None


def detect_scan_roots(root):
    """Detect filesystem/KAPE/webroot trees inside an extracted directory."""
    root = Path(root).resolve()
    if not root.is_dir():
        return []
    candidates = []
    for dirpath, dirnames, _filenames in os.walk(root):
        d = Path(dirpath)
        try:
            rel = d.relative_to(root)
        except ValueError:
            continue
        depth = len(rel.parts)
        if depth > 4:
            dirnames[:] = []
            continue
        kind = _candidate_kind(d)
        if kind:
            candidates.append({
                "path": "." if rel == Path(".") else rel.as_posix(),
                "kind": kind,
                "depth": depth,
                "reason": f"detected {kind} markers",
            })
        dirnames[:] = [n for n in dirnames if not (d / n).is_symlink()]
    candidates.sort(key=lambda c: (c["depth"], c["path"].count("/"), c["path"]))
    selected = []
    selected_paths = []
    for cand in candidates:
        rel = cand["path"]
        if any(rel == p or p == "." or rel.startswith(p + "/") for p in selected_paths):
            continue
        selected.append({k: cand[k] for k in ("path", "kind", "reason")})
        selected_paths.append(rel)
    return selected


def resolve_scan_root(root, rel_path):
    root = Path(root).resolve()
    candidate = (root / str(rel_path or ".")).resolve()
    if candidate != root and root not in candidate.parents:
        raise ValueError("scan root must stay inside the extracted tree")
    if not candidate.is_dir():
        raise ValueError(f"scan root is not a directory: {rel_path}")
    return candidate


def _tree_outline(root, max_depth=3, max_entries=180):
    root = Path(root)
    lines = []
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        rel = d.relative_to(root)
        depth = len(rel.parts)
        if depth >= max_depth:
            dirnames[:] = []
        dirnames.sort()
        filenames.sort()
        prefix = "./" if rel == Path(".") else rel.as_posix() + "/"
        for name in dirnames[:20]:
            lines.append(f"D {prefix}{name}/")
            count += 1
            if count >= max_entries:
                return "\n".join(lines)
        for name in filenames[:20]:
            lines.append(f"F {prefix}{name}")
            count += 1
            if count >= max_entries:
                return "\n".join(lines)
    return "\n".join(lines)


def classify_roots_with_llm(case_id, root):
    """Ask the LLM only when deterministic scan-root detection is inconclusive."""
    if not getattr(config, "SCAN_ROOT_LLM_ENABLED", True):
        return []
    root = Path(root)
    outline = _tree_outline(root)
    if not outline:
        return []
    try:
        from . import llm

        prompt = (
            "Classify this extracted archive tree for DFIR scanning. Identify directories that are a real filesystem "
            "root (Windows/Linux/KAPE/host backup) or a webroot (WordPress/Joomla/application tree). Do not pick random "
            "folders or individual files. Return ONLY JSON like "
            '{"roots":[{"path":"relative/dir or .","kind":"windows_fs|linux_fs|kape|webroot_wordpress|webroot_joomla|other","reason":"..."}]}. '
            'Return {"roots":[]} if no filesystem/webroot tree is recognizable.\n\nTree outline:\n' + outline
        )
        resp = llm.chat(
            case_id,
            [
                {"role": "system", "content": "You classify extracted archive trees. Return JSON only."},
                {"role": "user", "content": prompt},
            ],
            [],
            model=config.LLM_SUMMARY_MODEL,
            max_tokens=700,
        )
        text = llm.text_of(resp)
        match = re.search(r"\{.*\}", text or "", re.S)
        if not match:
            return []
        data = json.loads(match.group(0))
        out = []
        for item in data.get("roots") or []:
            if not isinstance(item, dict):
                continue
            rel = str(item.get("path") or "").strip() or "."
            try:
                resolved = resolve_scan_root(root, rel)
            except Exception:
                continue
            out.append({
                "path": "." if resolved == root.resolve() else resolved.relative_to(root.resolve()).as_posix(),
                "kind": str(item.get("kind") or "other")[:60],
                "reason": str(item.get("reason") or "LLM classified as scan root")[:240],
            })
        return out
    except Exception as exc:
        log.warning("LLM scan-root classification failed for %s: %s", root, exc)
        return []
