#!/usr/bin/env python3
"""Create a compact, LLM-oriented evidence tree summary.

Handles both Dissect-supported disk/filesystem images and ordinary directories.
Writes JSON to the requested path and a short text rendering next to it.
"""
import json
import os
import sys
import time
from pathlib import Path

MAX_NODES = 50000
MAX_SECONDS = 25.0
MAX_TREE_DEPTH = 3
MAX_CHILDREN = 40


def human_size(n):
    n = float(n or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024.0 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TiB"


def _entry_stats(path, is_dir):
    try:
        if is_dir:
            return 0
        return int(path.lstat().st_size)
    except Exception:
        return 0


def _list_children(path):
    try:
        return list(path.iterdir())
    except Exception:
        return []


def _walk_summary(root, root_name, max_nodes=MAX_NODES, max_seconds=MAX_SECONDS):
    started = time.monotonic()
    counts = {"files": 0, "dirs": 0, "other": 0, "bytes": 0}
    truncated = False
    seen_nodes = 0

    def describe(path, name, depth):
        nonlocal truncated, seen_nodes
        if time.monotonic() - started > max_seconds or seen_nodes >= max_nodes:
            truncated = True
            return {"name": name, "type": "dir", "truncated": True}
        seen_nodes += 1
        node = {"name": name, "type": "dir", "files": 0, "dirs": 0, "bytes": 0}
        children = _list_children(path)
        child_nodes = []
        for child in children:
            if truncated:
                break
            try:
                is_dir = child.is_dir()
            except Exception:
                is_dir = False
            cname = getattr(child, "name", None) or str(child).rstrip("/").split("/")[-1]
            if is_dir:
                counts["dirs"] += 1
                node["dirs"] += 1
                if depth < MAX_TREE_DEPTH:
                    sub = describe(child, cname, depth + 1)
                    child_nodes.append(sub)
                    node["files"] += sub.get("files", 0)
                    node["dirs"] += sub.get("dirs", 0)
                    node["bytes"] += sub.get("bytes", 0)
                else:
                    # Still count recursively without expanding the tree.
                    sub = count_only(child)
                    node["files"] += sub[0]
                    node["dirs"] += sub[1]
                    node["bytes"] += sub[2]
            else:
                size = _entry_stats(child, False)
                counts["files"] += 1
                node["files"] += 1
                node["bytes"] += size
                if depth < MAX_TREE_DEPTH and len(child_nodes) < MAX_CHILDREN:
                    child_nodes.append({
                        "name": cname,
                        "type": "file",
                        "bytes": size,
                        "size": human_size(size),
                    })
        if len(child_nodes) > MAX_CHILDREN:
            child_nodes = child_nodes[:MAX_CHILDREN] + [{"name": "...", "type": "truncated"}]
        elif children and len(children) > len(child_nodes) and depth >= MAX_TREE_DEPTH:
            child_nodes.append({"name": "...", "type": "truncated"})
        if child_nodes:
            node["children"] = child_nodes
        counts["bytes"] += 0
        # Accumulate bytes in caller for top-level; child totals are in node.
        return node

    def count_only(path):
        nonlocal truncated, seen_nodes
        f = d = b = 0
        stack = [path]
        while stack:
            p = stack.pop()
            if time.monotonic() - started > max_seconds or seen_nodes >= max_nodes:
                truncated = True
                break
            seen_nodes += 1
            for child in _list_children(p):
                try:
                    if child.is_dir():
                        d += 1
                        stack.append(child)
                    else:
                        f += 1
                        b += _entry_stats(child, False)
                except Exception:
                    counts["other"] += 1
        return f, d, b

    tree = describe(root, root_name, 0)
    counts["files"] = tree.get("files", 0)
    counts["dirs"] = tree.get("dirs", 0)
    counts["bytes"] = tree.get("bytes", 0)
    return tree, counts, truncated


class DissectSource:
    def __init__(self, image_path):
        from dissect.target import Target
        self.target = Target.open(image_path)
        self.mounts = {}
        raw_mounts = getattr(self.target.fs, "mounts", None) or {}
        seen = set()
        for alias, fs in raw_mounts.items():
            if id(fs) in seen:
                continue
            seen.add(id(fs))
            # Prefer the conventional c: alias for Windows system volumes.
            chosen = alias
            for cand, cfs in raw_mounts.items():
                if id(cfs) == id(fs) and str(cand).lower() == "c:":
                    chosen = cand
                    break
            if str(chosen) == "/":
                path = self.target.fs.path("/")
            else:
                path = self.target.fs.path("/" + str(chosen).strip("/"))
            self.mounts[str(chosen)] = path
        if not self.mounts:
            self.mounts["/"] = self.target.fs.path("/")

    def roots(self):
        return list(self.mounts.items())

    def fs_path(self, alias, rel):
        base = self.mounts.get(alias)
        if base is None:
            return None
        rel = str(rel or "").strip("/")
        try:
            return base if not rel else base.joinpath(rel)
        except Exception:
            return None


class DirectorySource:
    def __init__(self, directory):
        self.directory = Path(directory)

    def roots(self):
        return [(".", self.directory)]

    def fs_path(self, alias, rel):
        rel = str(rel or "").strip("/")
        return self.directory if not rel else self.directory / rel


def _exists(path):
    try:
        return bool(path is not None and path.exists())
    except Exception:
        return False


def _summarize_source(source, image_path=None):
    result = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "input": str(image_path) if image_path else "directory",
        "filesystems": [],
        "counts": {"files": 0, "dirs": 0, "other": 0, "bytes": 0},
        "notable": {},
        "os_guess": "unknown",
        "has_windows_evtx": False,
        "truncated": False,
    }
    for alias, root in source.roots():
        label = str(alias).strip("/") or "/"
        tree, counts, truncated = _walk_summary(root, label)
        fs_info = {
            "mount": str(alias),
            "tree": tree,
            "counts": counts,
            "truncated": truncated,
        }
        result["filesystems"].append(fs_info)
        for k in ("files", "dirs", "other"):
            result["counts"][k] += counts.get(k, 0)
        result["counts"]["bytes"] += counts.get("bytes", 0)
        result["truncated"] = result["truncated"] or truncated

        # Locate likely Windows/Linux paths for this filesystem.
        candidates = {
            "windows": ("Windows", "$MFT", "Users"),
            "linux": ("etc", "var/log", "home", "usr"),
        }
        for os_name, names in candidates.items():
            present = []
            for name in names:
                p = source.fs_path(alias, name)
                if _exists(p):
                    present.append(name)
            if len(present) >= 2:
                result["notable"][label] = {"os": os_name, "present": present}
                if result["os_guess"] == "unknown":
                    result["os_guess"] = os_name
        evtx_paths = [
            ("Windows/System32/winevt/Logs", "Windows/System32/winevt/Logs"),
            ("Windows/System32/winevt/Logs", "windows/system32/winevt/logs"),
        ]
        for rel, _ in evtx_paths:
            p = source.fs_path(alias, rel)
            if _exists(p) and getattr(p, "is_dir", lambda: False)():
                result["has_windows_evtx"] = True
                result["notable"].setdefault(label, {})["evtx_logs_dir"] = rel
                break
    return result


def _render_text(result):
    lines = [
        f"OS guess: {result.get('os_guess')}",
        f"Has Windows EVTX logs: {result.get('has_windows_evtx')}",
        f"Total: {result['counts']['files']} files, {result['counts']['dirs']} dirs, "
        f"{human_size(result['counts']['bytes'])}",
    ]
    if result.get("truncated"):
        lines.append("(tree summary was truncated by size/time limits)")

    def add_node(node, indent=0, branch=""):
        pad = "  " * indent
        if node.get("type") == "file":
            lines.append(f"{pad}{branch}{node.get('name')} ({node.get('size', human_size(node.get('bytes', 0)))})")
            return
        if node.get("type") == "truncated":
            return
        suffix = f" [{node.get('files', 0)} files, {human_size(node.get('bytes', 0))}]"
        lines.append(f"{pad}{branch}{node.get('name')}/{suffix}")
        children = node.get("children") or []
        for child in children[:MAX_CHILDREN]:
            if child.get("type") == "truncated":
                lines.append(f"{'  ' * (indent + 1)}...")
                continue
            add_node(child, indent + 1, "")

    for fs in result.get("filesystems", []):
        lines.append(f"Mount {fs.get('mount')}:")
        add_node(fs.get("tree") or {}, 1, "")
    notable = result.get("notable") or {}
    if notable:
        lines.append("Notable paths:")
        for mount, info in notable.items():
            lines.append(f"  {mount}: {info}")
    return "\n".join(lines) + "\n"


def main():
    input_path = sys.argv[1] if len(sys.argv) > 1 else "/dz"
    out_json = Path(sys.argv[2] if len(sys.argv) > 2 else "/output/tree.json")
    out_txt = out_json.with_suffix(".txt")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    path = Path(input_path)
    if not path.exists():
        result = {"error": f"Input does not exist: {input_path}"}
        out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
        out_txt.write_text("Input does not exist\n", encoding="utf-8")
        print(out_txt.read_text(), end="")
        return 1
    try:
        if path.is_dir():
            source = DirectorySource(path)
            result = _summarize_source(source)
        else:
            source = DissectSource(str(path))
            result = _summarize_source(source, image_path=str(path))
            result["image_type"] = "disk_or_filesystem_image"
        out_json.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
        text = _render_text(result)
        out_txt.write_text(text, encoding="utf-8")
        print(text, end="")
        return 0
    except Exception as exc:
        result = {"error": str(exc)}
        out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
        out_txt.write_text(f"Tree summary failed: {exc}\n", encoding="utf-8")
        print(out_txt.read_text(), end="")
        return 1


if __name__ == "__main__":
    sys.exit(main())
