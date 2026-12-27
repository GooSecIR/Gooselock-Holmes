#!/usr/bin/env python3
"""Run a scoped Volatility 3 memory-forensics profile over one memory image.

Outputs:
  /output/vol_<key>.jsonl   plugin rows (JSON lines)
  /output/vol_summary.json  OS detection, per-plugin status/counts/errors, dumps
  /output/malfind/*.dmp     capped injected-memory region dumps (optional)
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

OUT = Path(os.environ.get("VOLATILITY_OUTPUT_DIR", "/output"))
TMP = Path(os.environ.get("VOLATILITY_TMP_DIR", "/tmp"))
MAX_DUMP_DEFAULT_MB = 256
DEFAULT_PLUGIN_TIMEOUT = 600
TOTAL_BUDGET_S = 1500

WINDOWS_PLUGINS = {
    "info": ["windows.info.Info", "windows.info"],
    "pslist": ["windows.pslist.PsList"],
    "pstree": ["windows.pstree.PsTree"],
    "psscan": ["windows.psscan.Psscan"],
    "cmdline": ["windows.cmdline.CmdLine"],
    "envars": ["windows.envars.Envars"],
    "netscan": ["windows.netscan.NetScan"],
    "filescan": ["windows.filescan.FileScan"],
    "dlllist": ["windows.dlllist.DllList"],
    "malfind": ["windows.malware.malfind.Malfind", "windows.malfind.Malfind"],
    "ldrmodules": ["windows.malware.ldrmodules.LdrModules", "windows.ldrmodules.LdrModules"],
    "hollowprocesses": [
        "windows.malware.hollowprocesses.HollowProcesses",
        "windows.hollowfind.HollowFind",
    ],
    "suspicious_threads": [
        "windows.malware.suspicious_threads.SuspiciousThreads",
        "windows.suspicious_threads.SuspiciousThreads",
    ],
}
WINDOWS_DEFAULT = [
    "info", "pslist", "pstree", "psscan", "cmdline", "envars", "netscan",
    "filescan", "dlllist", "malfind", "ldrmodules", "hollowprocesses",
    "suspicious_threads",
]

LINUX_PLUGINS = {
    "pslist": ["linux.pslist.PsList"],
    "pstree": ["linux.pstree.PsTree"],
    "cmdline": ["linux.psaux.PsAux"],
    "sockstat": ["linux.sockstat.Sockstat"],
    "lsof": ["linux.lsof.Lsof"],
    "elfs": ["linux.elfs.ELFs"],
    "bash": ["linux.bash.Bash"],
    "lsmod": ["linux.lsmod.Lsmod"],
    "malfind": ["linux.malware.malfind.Malfind", "linux.malfind.Malfind"],
}
LINUX_DEFAULT = ["pslist", "pstree", "cmdline", "sockstat", "lsof", "elfs", "bash", "lsmod", "malfind"]

MAC_PLUGINS = {
    "pslist": ["mac.pslist.PsList"],
    "pstree": ["mac.pstree.PsTree"],
    "cmdline": ["mac.psaux.PsAux"],
    "netscan": ["mac.netstat.NetStat"],
    "lsmod": ["mac.lsmod.Lsmod"],
}
MAC_DEFAULT = ["pslist", "cmdline", "lsmod"]

ALIASES = {
    "network": {
        "windows": ["netscan"],
        "linux": ["sockstat"],
        "mac": ["netscan"],
    },
    "files": {
        "windows": ["filescan"],
        "linux": ["lsof", "bash"],
        "mac": [],
    },
    "dlls": {
        "windows": ["dlllist"],
        "linux": ["elfs"],
        "mac": [],
    },
    "injections": {
        "windows": ["malfind", "ldrmodules", "hollowprocesses", "suspicious_threads"],
        "linux": ["malfind"],
        "mac": [],
    },
}


def log(msg):
    print(f"[volatility3] {msg}", flush=True)


def load_params():
    try:
        return json.loads(os.environ.get("TOOL_PARAMS_JSON", "{}") or "{}")
    except Exception:
        return {}


def as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def clamp_int(value, default, low, high):
    try:
        n = int(value)
    except Exception:
        n = default
    return max(low, min(high, n))


def vol_executable():
    py_bin = Path(sys.executable).resolve().parent
    for candidate in (py_bin / "vol", py_bin / "volatility3"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return [str(candidate)]
    for name in ("vol", "volatility3"):
        exe = shutil.which(name)
        if exe:
            return [exe]
    # The pip package exposes volatility3.cli:main; this module invocation
    # works without the console script being on PATH.
    return [sys.executable, "-c", "from volatility3.cli import main; main()"]


def base_env():
    env = os.environ.copy()
    env["HOME"] = "/tmp"
    env["XDG_CACHE_HOME"] = "/tmp/vol-cache"
    return env


def run_capture(cmd, timeout=60):
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, timeout=timeout, env=base_env())
        return proc.returncode, proc.stdout or ""
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except Exception as exc:
        return 1, str(exc)


def discover_available_plugins(exe):
    rc, out = run_capture(exe + ["--help"], timeout=90)
    if rc != 0 and not out:
        return None
    names = set(re.findall(r"\b(?:windows|linux|mac|banners)\.[A-Za-z0-9_.]+", out))
    return names or None


def pick_plugin(candidates, available):
    for cand in candidates:
        if available is None or cand in available:
            return cand
    return None


def output_candidates(available, prefix):
    if available is None:
        return None
    return {n for n in available if n.startswith(prefix)}


def symbolize_base(exe, image, symbols_dir):
    base = exe + ["-f", str(image), "-q", "-r", "jsonl"]
    if symbols_dir:
        try:
            p = Path(symbols_dir)
            if p.is_dir() and any(p.iterdir()):
                base += ["-s", str(p)]
        except Exception:
            pass
    if as_bool(os.environ.get("VOLATILITY_OFFLINE"), True):
        base.append("--offline")
    return base


def count_output_rows(path):
    if not path.exists():
        return 0
    n = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    n += 1
    except Exception:
        return 0
    return n


def collect_text_fields(obj, out, depth=0):
    if depth > 5:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "__children":
                continue
            if isinstance(v, (dict, list)):
                collect_text_fields(v, out, depth + 1)
            elif v not in (None, ""):
                out.append(str(v))
    elif isinstance(obj, list):
        for item in obj[:200]:
            collect_text_fields(item, out, depth + 1)


def detect_os_from_banners(path):
    if not path.exists():
        return "unknown"
    texts = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i > 500:
                    break
                try:
                    collect_text_fields(json.loads(line), texts)
                except Exception:
                    continue
    except Exception:
        return "unknown"
    joined = " ".join(texts)
    low = joined.lower()
    if "linux version" in low:
        return "linux"
    if "darwin kernel version" in low or "mac os x" in low or "xnu" in low:
        return "mac"
    if ".pdb|" in joined or "ntoskrnl" in low or "ntkrnl" in low:
        return "windows"
    return "unknown"


def run_plugin_once(exe, image, symbols_dir, plugin, out_path, timeout,
                    global_extra=None, plugin_extra=None):
    if out_path.exists():
        try:
            out_path.unlink()
        except Exception:
            pass
    cmd = symbolize_base(exe, image, symbols_dir) + list(global_extra or []) + [plugin] + list(plugin_extra or [])
    err_path = TMP / f"vol_err_{out_path.stem}.log"
    t0 = time.time()
    try:
        with open(out_path, "wb") as out_fh, open(err_path, "wb") as err_fh:
            proc = subprocess.run(cmd, stdout=out_fh, stderr=err_fh,
                                  timeout=max(5, int(timeout)), env=base_env())
        rc = proc.returncode
        status = "done" if rc == 0 else "error"
        err = ""
        if rc != 0:
            try:
                err = err_path.read_text(encoding="utf-8", errors="replace")[-1200:]
            except Exception:
                err = f"plugin exited with code {rc}"
        elif err_path.exists():
            # Volatility writes warnings to stderr even on success; keep a short tail.
            try:
                tail = err_path.read_text(encoding="utf-8", errors="replace").strip()
                if tail:
                    err = tail[-600:]
            except Exception:
                pass
        return {
            "status": status,
            "returncode": rc,
            "duration_s": round(time.time() - t0, 2),
            "error": err,
            "output": str(out_path),
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "returncode": None,
            "duration_s": round(time.time() - t0, 2),
            "error": f"Timed out after {int(timeout)}s",
            "output": str(out_path),
        }
    except Exception as exc:
        return {
            "status": "error",
            "returncode": None,
            "duration_s": round(time.time() - t0, 2),
            "error": str(exc),
            "output": str(out_path),
        }
    finally:
        try:
            err_path.unlink(missing_ok=True)
        except Exception:
            pass


def dir_size(path):
    total = 0
    try:
        for f in Path(path).rglob("*"):
            if f.is_file():
                try:
                    total += f.stat().st_size
                except Exception:
                    pass
    except Exception:
        pass
    return total


def run_malfind_dump(exe, image, symbols_dir, plugin, dumps_dir, timeout, max_bytes):
    dumps_dir.mkdir(parents=True, exist_ok=True)
    tmp_json = TMP / "malfind_dump.jsonl"
    err_path = TMP / "malfind_dump.err"
    cmd = symbolize_base(exe, image, symbols_dir) + ["-o", str(dumps_dir), plugin, "--dump"]
    t0 = time.time()
    capped = False
    timed_out = False
    proc = None
    try:
        with open(tmp_json, "wb") as out_fh, open(err_path, "wb") as err_fh:
            proc = subprocess.Popen(cmd, stdout=out_fh, stderr=err_fh, env=base_env(),
                                    start_new_session=True)
            while proc.poll() is None:
                if time.time() - t0 > max(5, int(timeout)):
                    timed_out = True
                    break
                if dir_size(dumps_dir) > max_bytes:
                    capped = True
                    break
                time.sleep(0.5)
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except Exception:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=10)
                except Exception:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
        status = "done"
        if capped:
            status = "partial"
        elif timed_out:
            status = "timeout"
        elif proc.returncode not in (0, None):
            status = "error"
        error = ""
        if capped:
            error = f"Injected-region dump stopped at cap ({max_bytes // (1024 * 1024)} MB)"
        elif timed_out:
            error = f"Dump phase timed out after {int(timeout)}s"
        elif status == "error":
            try:
                error = err_path.read_text(encoding="utf-8", errors="replace")[-800:]
            except Exception:
                error = f"dump phase exited with code {proc.returncode}"
        return {"status": status, "error": error, "duration_s": round(time.time() - t0, 2)}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "duration_s": round(time.time() - t0, 2)}
    finally:
        for p in (tmp_json, err_path):
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass
        try:
            for leftover in dumps_dir.glob("tmp_*.vol3"):
                leftover.unlink(missing_ok=True)
        except Exception:
            pass


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    TMP.mkdir(parents=True, exist_ok=True)
    params = load_params()
    inputs = []
    try:
        inputs = json.loads(os.environ.get("TOOL_INPUTS_JSON", "[]") or "[]")
    except Exception:
        inputs = []
    src = Path(sys.argv[1] if len(sys.argv) > 1 else (inputs[0] if inputs else ""))
    summary_path = OUT / "vol_summary.json"
    started = time.time()
    warnings = []
    summary = {
        "input": str(src),
        "os": "unknown",
        "symbols_dir": os.environ.get("VOLATILITY_SYMBOLS_DIR", "/symbols"),
        "offline": as_bool(os.environ.get("VOLATILITY_OFFLINE"), True),
        "params": params,
        "plugins": {},
        "dumps": [],
        "warnings": warnings,
    }

    if not src.is_file() or not os.access(src, os.R_OK):
        summary["error"] = f"input memory image not found: {src}"
        summary_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
        log(summary["error"])
        return 1

    dump_injections = as_bool(params.get("dump_injections"), True)
    max_dump_mb = clamp_int(params.get("max_dump_mb"), MAX_DUMP_DEFAULT_MB, 1, 4096)
    max_dump_bytes = max_dump_mb * 1024 * 1024
    plugin_timeout = clamp_int(params.get("plugin_timeout"), DEFAULT_PLUGIN_TIMEOUT, 30, 1800)
    symbols_dir = os.environ.get("VOLATILITY_SYMBOLS_DIR", "/symbols")
    exe = vol_executable()
    available = discover_available_plugins(exe)
    if available is not None:
        summary["available_plugin_count"] = len(available)

    # Banner/OS detection (also saved as an artifact).
    banners_path = OUT / "vol_banners.jsonl"
    banners_plugin = pick_plugin(["banners.Banners"], available)
    banners_ok = False
    if banners_plugin:
        res = run_plugin_once(exe, src, symbols_dir, banners_plugin, banners_path, 120)
        summary["plugins"]["banners"] = {
            "plugin": banners_plugin,
            "status": res["status"],
            "rows": count_output_rows(banners_path),
            "output": banners_path.name if banners_path.exists() else None,
            "duration_s": res["duration_s"],
            "error": res["error"],
        }
        if res["status"] == "done":
            banners_ok = True
            summary["os"] = detect_os_from_banners(banners_path)
        else:
            warnings.append(f"banner detection failed: {res['error'][:300]}")
    else:
        summary["plugins"]["banners"] = {
            "plugin": None, "status": "skipped", "rows": 0, "output": None,
            "error": "banners.Banners plugin not found",
        }

    if summary["os"] == "unknown" and available is not None:
        # Probe windows.info then linux.pslist to resolve OS when banners are absent.
        for os_name, probe in (("windows", ["windows.info.Info", "windows.info"]),
                               ("linux", ["linux.pslist.PsList"])):
            cand = pick_plugin(probe, available)
            if not cand:
                continue
            probe_path = TMP / f"vol_probe_{os_name}.jsonl"
            res = run_plugin_once(exe, src, symbols_dir, cand, probe_path, 90)
            if res["status"] == "done":
                summary["os"] = os_name
                try:
                    probe_path.unlink(missing_ok=True)
                except Exception:
                    pass
                break
    os_name = summary["os"] if summary["os"] in ("windows", "linux", "mac") else "windows"
    if summary["os"] not in ("windows", "linux", "mac"):
        # Leave unknown in the summary, but still attempt the Windows profile.
        warnings.append("OS not positively identified; attempting Windows profile")

    profiles = {"windows": WINDOWS_PLUGINS, "linux": LINUX_PLUGINS, "mac": MAC_PLUGINS}
    defaults = {"windows": WINDOWS_DEFAULT, "linux": LINUX_DEFAULT, "mac": MAC_DEFAULT}
    profile = profiles[os_name]
    default_keys = defaults[os_name]

    requested_raw = str(params.get("plugins") or "").strip()
    requested_keys = []
    if requested_raw:
        for tok in [t.strip().lower() for t in re.split(r"[,;\s]+", requested_raw) if t.strip()]:
            if tok in ALIASES:
                for k in ALIASES[tok].get(os_name, []):
                    if k in profile and k not in requested_keys:
                        requested_keys.append(k)
            elif tok in profile:
                if tok not in requested_keys:
                    requested_keys.append(tok)
            elif available and tok in available:
                # Allow an explicit Volatility plugin name; output under a safe key.
                key = "custom_" + re.sub(r"[^a-z0-9]+", "_", tok.lower()).strip("_")
                profile[key] = [tok]
                if key not in requested_keys:
                    requested_keys.append(key)
            else:
                warnings.append(f"unknown/unavailable plugin requested: {tok}")
    else:
        requested_keys = list(default_keys)

    log(f"image={src.name} os={summary['os']} plugins={','.join(requested_keys)}")
    deadline = started + TOTAL_BUDGET_S
    succeeded = 0
    for key in requested_keys:
        if key == "banners":
            continue
        remaining = deadline - time.time()
        if remaining < 10:
            summary["plugins"][key] = {
                "plugin": None, "status": "skipped", "rows": 0, "output": None,
                "error": "overall runtime budget exhausted",
            }
            warnings.append(f"skipped {key}: overall runtime budget exhausted")
            continue
        cands = profile.get(key) or []
        plugin = pick_plugin(cands, available)
        if not plugin:
            summary["plugins"][key] = {
                "plugin": None, "status": "skipped", "rows": 0, "output": None,
                "error": f"no available plugin among: {', '.join(cands)}",
            }
            continue
        out_path = OUT / f"vol_{key}.jsonl"
        timeout = min(plugin_timeout, max(10, int(remaining)))
        res = run_plugin_once(exe, src, symbols_dir, plugin, out_path, timeout)
        rows = count_output_rows(out_path) if res["status"] == "done" else 0
        entry = {
            "plugin": plugin,
            "status": res["status"],
            "rows": rows,
            "output": out_path.name if (res["status"] == "done" and rows > 0) else None,
            "duration_s": res["duration_s"],
            "error": res["error"],
        }
        if (res["status"] != "done" or rows == 0) and out_path.exists():
            try:
                out_path.unlink()
            except Exception:
                pass
        summary["plugins"][key] = entry
        if res["status"] == "done":
            succeeded += 1
            log(f"{key}: {plugin} done ({rows} rows, {res['duration_s']}s)")
        else:
            log(f"{key}: {plugin} {res['status']}: {res['error'][:300]}")
        if key == "malfind" and res["status"] == "done" and rows > 0 and dump_injections:
            dumps_dir = OUT / "malfind"
            if dumps_dir.exists():
                shutil.rmtree(dumps_dir, ignore_errors=True)
            remaining = deadline - time.time()
            if remaining > 10:
                dres = run_malfind_dump(
                    exe, src, symbols_dir, plugin, dumps_dir,
                    min(plugin_timeout, max(10, int(remaining))), max_dump_bytes,
                )
                entry["dump_status"] = dres["status"]
                entry["dump_error"] = dres["error"]
                if dres["status"] == "partial":
                    warnings.append(dres["error"])
                elif dres["status"] in ("error", "timeout"):
                    warnings.append(f"malfind dump phase {dres['status']}: {dres['error'][:300]}")
                for f in sorted(dumps_dir.rglob("*")):
                    if f.is_file() and f.stat().st_size > 0:
                        pid = None
                        m = re.match(r"pid\.(\d+)\.", f.name)
                        if m:
                            pid = int(m.group(1))
                        summary["dumps"].append({
                            "path": str(f.relative_to(OUT)).replace("\\", "/"),
                            "name": f.name,
                            "size": f.stat().st_size,
                            "pid": pid,
                        })
                log(f"malfind dumps: {len(summary['dumps'])} file(s)")

    summary["duration_s"] = round(time.time() - started, 2)
    summary["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summary_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    log(f"finished in {summary['duration_s']}s (os={summary['os']}, succeeded={succeeded})")
    return 0 if (succeeded > 0 or banners_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
