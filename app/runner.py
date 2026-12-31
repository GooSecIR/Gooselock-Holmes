import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import docker
import requests
from docker.errors import DockerException, ImageNotFound

from . import jobctx, classify, config, db

log = logging.getLogger("dfir.runner")


class RunnerError(Exception):
    pass


LIGHT_TOOL_NAMES = frozenset({"knowledge", "cve-research", "cyberchef", "db-reader", "duckdb", "pandas"})
IO_HEAVY_TOOL_NAMES = frozenset({"plaso", "thor-lite"})
LOCAL_LIGHT_TOOLS = frozenset({"list_evidence", "sql_query", "read_artifact", "read_run_log"})


def _case_tool_limits(case_id):
    """Return (ignore_timeout, disable_memory_limit) for a case; both default on."""
    try:
        row = db.one(
            "SELECT ignore_tool_timeout, disable_tool_memory_limit FROM cases WHERE id=?",
            (case_id,),
        )
    except Exception:
        row = None
    if not row:
        return True, True

    def _flag(name):
        value = row.get(name)
        if value is None:
            return True
        try:
            return bool(int(value))
        except Exception:
            return bool(value)

    return _flag("ignore_tool_timeout"), _flag("disable_tool_memory_limit")
_CLIENT = None
_AVAIL_CACHE = {}
_MANIFEST_CACHE = {}


def client():
    global _CLIENT
    if _CLIENT is None:
        _CLIENT = docker.from_env()
    return _CLIENT


def load_manifest(name):
    path = config.TOOLS_DIR / name / "manifest.json"
    if not path.exists():
        return None
    mtime = path.stat().st_mtime
    cached = _MANIFEST_CACHE.get(name)
    if cached and cached[0] == mtime:
        return cached[1]
    with open(path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    manifest.setdefault("name", name)
    _MANIFEST_CACHE[name] = (mtime, manifest)
    return manifest


def all_manifests():
    out = {}
    if not config.TOOLS_DIR.exists():
        return out
    for d in sorted(config.TOOLS_DIR.iterdir()):
        if d.is_dir():
            m = load_manifest(d.name)
            if m:
                out[m.get("name", d.name)] = m
    return out


def image_available(image):
    now = time.time()
    cached = _AVAIL_CACHE.get(image)
    if cached and now - cached[0] < 30:
        return cached[1]
    try:
        client().images.get(image)
        ok = True
    except (ImageNotFound, DockerException):
        ok = False
    _AVAIL_CACHE[image] = (now, ok)
    return ok


def tool_catalog():
    out = []
    for name, m in all_manifests().items():
        params = []
        for pname, spec in (m.get("params") or {}).items():
            req = "required" if spec.get("required") else f"default={spec.get('default', '')!r}"
            params.append(f"{pname}:{spec.get('type', 'string')} ({req}) - {spec.get('description', '')}")
        out.append({
            "name": name,
            "description": m.get("description", ""),
            "params": params,
            "available": image_available(m.get("image", "")),
            "image": m.get("image", ""),
        })
    return out


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def register_artifact(case_id, dropzone_id, dz_dir, host_path, kind=None, source="upload", parent_id=None, rel_path=None, evidence_id=None):
    host_path = Path(host_path)
    rel = rel_path or str(host_path.relative_to(dz_dir))
    rel = rel.replace("\\", "/")
    name = host_path.name
    k = kind or classify.classify(host_path, rel)
    sha = _sha256(host_path)
    if evidence_id is None and parent_id:
        parent = db.get_artifact(parent_id)
        if parent:
            evidence_id = parent.get("evidence_id")
    aid = db.execute(
        "INSERT INTO artifacts(case_id,dropzone_id,path,name,kind,sha256,size,source,parent_id,evidence_id,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (case_id, dropzone_id, rel, name, k, sha, host_path.stat().st_size, source, parent_id, evidence_id, db.now()),
    )
    if evidence_id is None and parent_id is None and source == "upload":
        db.execute("UPDATE artifacts SET evidence_id=? WHERE id=?", (aid, aid))
    return db.get_artifact(aid)


def _validate_params(manifest, params):
    params = dict(params or {})
    out = {}
    for pname, spec in (manifest.get("params") or {}).items():
        if pname in params and params[pname] is not None:
            val = params[pname]
        elif "default" in spec:
            val = spec["default"]
        elif spec.get("required"):
            raise RunnerError(f"Missing required parameter '{pname}' for tool {manifest['name']}")
        else:
            continue
        typ = spec.get("type", "string")
        try:
            if typ == "integer":
                val = int(val)
            elif typ == "number":
                val = float(val)
            elif typ == "boolean":
                if isinstance(val, str):
                    val = val.strip().lower() in ("1", "true", "yes", "on")
                else:
                    val = bool(val)
            elif typ == "string":
                val = str(val)
        except (TypeError, ValueError) as exc:
            raise RunnerError(f"Invalid value for parameter '{pname}': {exc}")
        out[pname] = val
    for k, v in params.items():
        if k not in out and k not in (manifest.get("params") or {}):
            out[k] = v
    return out


SCOPE_REQUIRED_TOOLS = {
    "thor-lite", "plaso", "chainsaw", "hayabusa", "dissect", "dissect-fs", "dissect-bundle",
}


def _is_under(path, root):
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def _latest_extracted_scope(dz_dir, evidence_id):
    rows = db.query(
        "SELECT id, tool FROM runs WHERE evidence_id=? AND tool IN ('7z','wpress','dissect-fs') AND status='done' ORDER BY id DESC",
        (evidence_id,),
    )
    for row in rows:
        d = dz_dir / "output" / f"run_{row['id']}" / "extracted"
        if d.exists() and d.is_dir():
            return d
    return None


def _resolve_scope(dz_dir, manifest, tool, case_id, dropzone_id, inputs, evidence_id, scope_path=None):
    root_art = None
    if evidence_id is not None:
        root_art = db.get_artifact(int(evidence_id))
        if not root_art or root_art.get("case_id") != case_id or root_art.get("dropzone_id") != dropzone_id:
            raise RunnerError(f"Evidence unit {evidence_id} not found in this dropzone")
        if root_art.get("evidence_id") not in (None, root_art["id"]):
            # Allow passing an actual unit root id; if a descendant was passed, use its root.
            root_id = root_art.get("evidence_id")
            root_art = db.get_artifact(root_id) or root_art
            evidence_id = root_art["id"]
    if inputs:
        eids = {a.get("evidence_id") for a in inputs if a.get("evidence_id") is not None}
        if len(eids) > 1:
            raise RunnerError("All input artifacts must belong to one evidence unit")
        if evidence_id is None and eids:
            evidence_id = next(iter(eids))
        if evidence_id is not None and eids and eids != {evidence_id}:
            raise RunnerError("Input artifacts do not belong to the selected evidence unit")
    if not manifest.get("mount_evidence", True):
        return None, evidence_id, "/dz"

    if scope_path is not None:
        scope_host = Path(scope_path).resolve()
    elif inputs:
        if len(inputs) == 1:
            scope_host = (dz_dir / inputs[0]["path"]).resolve()
        else:
            parents = [str((dz_dir / a["path"]).resolve().parent) for a in inputs]
            scope_host = Path(os.path.commonpath(parents)).resolve()
    elif evidence_id is not None and root_art is not None:
        if root_art.get("kind") == "archive" and tool in ("7z", "wpress"):
            scope_host = (dz_dir / root_art["path"]).resolve()
        elif root_art.get("kind") == "archive":
            extracted = _latest_extracted_scope(dz_dir, evidence_id)
            if tool == "thor-lite" and not extracted:
                raise RunnerError(
                    f"Evidence unit #{evidence_id} is an archive and has not been extracted; "
                    "extract it with the archive extractor first, then scan the extracted folder with THOR"
                )
            scope_host = extracted or (dz_dir / root_art["path"]).resolve()
        else:
            scope_host = (dz_dir / root_art["path"]).resolve()
    else:
        if tool in SCOPE_REQUIRED_TOOLS:
            raise RunnerError(f"Tool '{tool}' requires an evidence scope (pass evidence_id or input_artifact_ids)")
        scope_host = dz_dir.resolve()

    if not _is_under(scope_host, dz_dir.resolve()):
        raise RunnerError("Evidence scope must be inside the dropzone")
    if not scope_host.exists():
        raise RunnerError(f"Evidence scope does not exist: {scope_host.name}")
    if tool in SCOPE_REQUIRED_TOOLS and scope_host == dz_dir.resolve():
        raise RunnerError(f"Tool '{tool}' cannot scan the whole dropzone; select one evidence unit")
    return scope_host, evidence_id, None


def tool_resource_class(tool):
    if tool in LIGHT_TOOL_NAMES:
        return "light"
    if tool in IO_HEAVY_TOOL_NAMES:
        return "io-heavy"
    return "normal"


def is_light_tool(tool):
    return tool in LIGHT_TOOL_NAMES


def submission_resources(tool, prepared):
    return prepared.get("resource_class") or "normal", int(prepared.get("memory_mb") or 0)


def _memory_mb(value):
    s = str(value or "").strip().lower()
    if not s:
        return 0
    try:
        if s.endswith("g"):
            return int(float(s[:-1]) * 1024)
        if s.endswith("m"):
            return int(float(s[:-1]))
        if s.endswith("k"):
            return max(1, int(float(s[:-1]) / 1024))
        return int(float(s))
    except Exception:
        return 0


def _prepare_tool_call(tool, params, input_artifact_ids, case_id, dropzone_id, evidence_id, scope_path):
    manifest = load_manifest(tool)
    if not manifest:
        raise RunnerError(f"Unknown tool: {tool}")
    image = manifest.get("image")
    if not image_available(image):
        raise RunnerError(f"Tool '{tool}' image '{image}' is not built/available")

    input_artifact_ids = list(input_artifact_ids or [])
    inputs = []
    for aid in input_artifact_ids:
        art = db.get_artifact(aid)
        if not art:
            raise RunnerError(f"Artifact {aid} not found")
        inputs.append(art)
    if inputs:
        if not case_id:
            case_id = inputs[0]["case_id"]
        if not dropzone_id:
            dropzone_id = inputs[0]["dropzone_id"]
        for art in inputs:
            if art["case_id"] != case_id or art["dropzone_id"] != dropzone_id:
                raise RunnerError("All input artifacts must belong to the same case and dropzone")
    if not case_id or not dropzone_id:
        raise RunnerError("case_id and dropzone_id are required when no input artifacts are given")
    dz = db.get_dropzone(dropzone_id)
    if not dz or dz["case_id"] != case_id:
        raise RunnerError("Dropzone not found for case")
    if tool == "thor-lite" and inputs and scope_path is None:
        # THOR is a folder/tree scanner. Never scan a handful of extracted files;
        # collapse file inputs to their evidence unit unless the input itself is a
        # disk image (the wrapper handles filesystem extraction for images).
        if not (len(inputs) == 1 and inputs[0].get("kind") == "disk_image"):
            eids = {a.get("evidence_id") or a["id"] for a in inputs}
            if len(eids) > 1:
                raise RunnerError("THOR scans one evidence unit at a time; pass a single evidence_id")
            inferred = int(next(iter(eids)))
            if evidence_id is not None and int(evidence_id) != inferred:
                raise RunnerError("Input artifacts do not belong to the selected evidence unit")
            evidence_id = inferred
            input_artifact_ids = []
            inputs = []
    dz_dir = db.dropzone_dir(case_id, dz["name"])
    dz_dir.mkdir(parents=True, exist_ok=True)
    mount_evidence = manifest.get("mount_evidence", True)
    if not mount_evidence and inputs:
        raise RunnerError(f"Tool '{tool}' does not accept evidence inputs")

    scope_host, evidence_id, default_input = _resolve_scope(
        dz_dir, manifest, tool, case_id, dropzone_id, inputs, evidence_id, scope_path=scope_path
    )

    container_inputs = []
    input_artifacts_env = []
    if mount_evidence and scope_host is not None:
        scope_is_dir = scope_host.is_dir()
        for art in inputs:
            full = (dz_dir / art["path"]).resolve()
            if not _is_under(full, dz_dir.resolve()):
                raise RunnerError("Invalid artifact path")
            if not full.exists():
                raise RunnerError(f"Input artifact file missing: {art['path']}")
            if scope_is_dir:
                if not _is_under(full, scope_host):
                    raise RunnerError(f"Input artifact {art['id']} is outside the selected evidence scope")
                rel_in_scope = full.relative_to(scope_host).as_posix()
                cpath = "/dz/" + rel_in_scope
            else:
                if full != scope_host:
                    raise RunnerError(f"Input artifact {art['id']} is outside the selected evidence file scope")
                cpath = "/dz/" + scope_host.name
            container_inputs.append(cpath)
            input_artifacts_env.append({"id": art["id"], "path": cpath, "name": art["name"], "kind": art["kind"]})
    else:
        for art in inputs:
            full = (dz_dir / art["path"]).resolve()
            if not _is_under(full, dz_dir.resolve()):
                raise RunnerError("Invalid artifact path")
            if not full.exists():
                raise RunnerError(f"Input artifact file missing: {art['path']}")
            cpath = "/dz/" + art["path"].replace("\\", "/")
            container_inputs.append(cpath)
            input_artifacts_env.append({"id": art["id"], "path": cpath, "name": art["name"], "kind": art["kind"]})

    if scope_host is not None and mount_evidence and not scope_host.is_dir():
        default_input = "/dz/" + scope_host.name
        if not container_inputs:
            container_inputs = [default_input]

    p = _validate_params(manifest, params)
    fmt = {k: v for k, v in p.items()}
    fmt["input"] = container_inputs[0] if container_inputs else (default_input or "/dz")
    fmt["inputs"] = container_inputs
    args = []
    try:
        for item in manifest.get("args", []):
            if item == "{inputs}":
                args.extend(container_inputs)
            else:
                args.append(str(item).format(**fmt))
    except KeyError as exc:
        raise RunnerError(f"Missing parameter referenced in manifest args: {exc}")
    input_warning = None
    if len(container_inputs) > 1 and any(str(item) == "{input}" for item in (manifest.get("args") or [])):
        input_warning = (
            f"WARNING: only the first of {len(container_inputs)} input paths was used by {tool}; "
            "pass a single folder/evidence scope or use a manifest with {inputs}."
        )

    return {
        "manifest": manifest, "image": image, "inputs": inputs,
        "input_warning": input_warning,
        "input_artifact_ids": input_artifact_ids,
        "case_id": case_id, "dropzone_id": dropzone_id, "dz": dz,
        "dz_dir": dz_dir, "mount_evidence": mount_evidence,
        "scope_host": scope_host, "evidence_id": evidence_id,
        "container_inputs": container_inputs, "input_artifacts_env": input_artifacts_env,
        "p": p, "args": args, "memory": manifest.get("memory", config.DEFAULT_MEMORY),
        "memory_mb": _memory_mb(manifest.get("memory", config.DEFAULT_MEMORY)),
        "resource_class": tool_resource_class(tool),
    }


def submit_tool(tool, params=None, input_artifact_ids=None, origin="manual", case_id=None, dropzone_id=None, evidence_id=None, scope_path=None):
    prepared = _prepare_tool_call(
        tool, params, input_artifact_ids, case_id, dropzone_id, evidence_id, scope_path
    )
    ts = db.now()
    resource_class, memory_mb = submission_resources(tool, prepared)
    _ignore_timeout, disable_mem = _case_tool_limits(prepared["case_id"])
    if disable_mem:
        memory_mb = 0
    run_id = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,evidence_id,origin,job_id,tool,params_json,inputs_json,"
        "status,started_at,queued_at,resource_class,memory_mb,scope_path) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            prepared["case_id"], prepared["dropzone_id"], prepared["evidence_id"], origin,
            jobctx.get_current_job_id(), tool, json.dumps(prepared["p"], default=str),
            json.dumps(prepared["input_artifact_ids"]), "queued", ts, ts,
            resource_class, memory_mb,
            str(scope_path) if scope_path is not None else None,
        ),
    )
    return run_id


def _error_result(run_id, tool, case_id, error, evidence_id=None, action_summary=None):
    msg = str(error or "Tool run failed")[:2000]
    result = {
        "run_id": run_id, "tool": tool, "status": "error", "exit_code": None,
        "error": msg, "duration_s": 0, "action_summary": action_summary or f"{tool} failed",
        "result_summary": f"Failed (error): {_short(msg, 180)}", "evidence_id": evidence_id,
        "outputs": [], "stdout_tail": "", "log_path": "",
    }
    db.execute(
        "UPDATE runs SET status='error', error=?, ended_at=?, duration_s=0, "
        "action_summary=?, result_summary=?, result_json=? WHERE id=?",
        (msg, db.now(), result["action_summary"], result["result_summary"],
         json.dumps(result, default=str), run_id),
    )
    return result


def _execute_queued_run_once(run_id, worker_id="tool-worker"):
    row = db.one("SELECT * FROM runs WHERE id=?", (int(run_id),))
    if not row:
        raise RunnerError(f"Tool run {run_id} not found")
    tool = row.get("tool") or ""
    case_id = row.get("case_id")
    evidence_id = row.get("evidence_id")
    if row.get("status") == "queued":
        db.execute(
            "UPDATE runs SET status='running', worker_id=?, started_at=? WHERE id=? AND status='queued'",
            (str(worker_id), db.now(), int(run_id)),
        )
        row = db.one("SELECT * FROM runs WHERE id=?", (int(run_id),)) or row
    elif row.get("status") != "running":
        try:
            parsed = json.loads(row.get("result_json") or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    try:
        if db.case_has_active_writer(case_id, exclude_job_id=row.get("job_id")):
            return _error_result(run_id, tool, case_id, "Case is busy with an active writer job; use existing evidence", evidence_id)
        params = json.loads(row.get("params_json") or "{}")
        input_ids = json.loads(row.get("inputs_json") or "[]")
        prepared = _prepare_tool_call(
            tool, params, input_ids, case_id, row.get("dropzone_id"), evidence_id, row.get("scope_path")
        )
        manifest = prepared["manifest"]
        image = prepared["image"]
        inputs = prepared["inputs"]
        dz_dir = prepared["dz_dir"]
        evidence_id = prepared["evidence_id"]
        mount_evidence = prepared["mount_evidence"]
        scope_host = prepared["scope_host"]
        input_artifacts_env = prepared["input_artifacts_env"]
        container_inputs = prepared["container_inputs"]
        p = prepared["p"]
        args = prepared["args"]
        case_id = prepared["case_id"]
        if evidence_id != row.get("evidence_id"):
            db.execute("UPDATE runs SET evidence_id=? WHERE id=?", (evidence_id, int(run_id)))

        run_out = dz_dir / "output" / f"run_{run_id}"
        run_out.mkdir(parents=True, exist_ok=True)
        volumes = {str(run_out): {"bind": "/output", "mode": "rw"}}
        if mount_evidence:
            if scope_host is None:
                volumes[str(dz_dir)] = {"bind": "/dz", "mode": "ro"}
            elif scope_host.is_dir():
                volumes[str(scope_host)] = {"bind": "/dz", "mode": "ro"}
            else:
                volumes[str(scope_host)] = {"bind": "/dz/" + scope_host.name, "mode": "ro"}
        for sec in manifest.get("secrets", []):
            host = Path(sec["path"])
            if not host.is_absolute():
                host = config.ROOT / host
            if not host.exists():
                raise RunnerError(f"Secret file missing: {host}")
            volumes[str(host)] = {"bind": sec["target"], "mode": "ro"}
        if tool == "knowledge":
            config.KNOWLEDGE_DIR.mkdir(parents=True, exist_ok=True)
            volumes[str(config.KNOWLEDGE_DIR)] = {"bind": "/knowledge", "mode": "ro"}
        scratch_dir = None
        if manifest.get("scratch"):
            scratch_dir = run_out / "_scratch"
            scratch_dir.mkdir(parents=True, exist_ok=True)
            volumes[str(scratch_dir)] = {"bind": "/scratch", "mode": "rw"}

        cpus = float(manifest.get("cpus", config.DEFAULT_CPUS))
        env = {
            "HOME": "/tmp", "TMPDIR": "/tmp", "PYTHONDONTWRITEBYTECODE": "1",
            "LANG": "C.UTF-8", "TOOL_PARAMS_JSON": json.dumps(p, default=str),
            "TOOL_INPUTS_JSON": json.dumps(container_inputs),
            "TOOL_INPUT_ARTIFACTS_JSON": json.dumps(input_artifacts_env),
        }
        if tool == "knowledge":
            env.update({"KNOWLEDGE_DB": "/knowledge/knowledge.db", "TZ": os.environ.get("TZ", "UTC")})
        if tool == "thor-lite":
            env.update({
                "THOR_LABEL": getattr(config, "THOR_LABEL", "THOR Lite"),
                "THOR_BIN": getattr(config, "THOR_BINARY", ""),
            })
        env.update({str(k): str(v) for k, v in (manifest.get("env") or {}).items()})
        # Resource policy is enforced by the runner, not tool-specific env.
        env["TOOL_CPUS"] = str(cpus)

        ignore_timeout, disable_mem = _case_tool_limits(case_id)
        stored_memory_mb = int(row.get("memory_mb") or 0)
        manifest_memory_mb = _memory_mb(manifest.get("memory", config.DEFAULT_MEMORY))
        # Resolve memory from the current manifest at execution time so a queued
        # run picks up manifest changes before launch. The per-case checkbox can
        # disable Docker memory caps for every tool, including THOR and Plaso.
        if disable_mem:
            run_memory_mb = 0
            memory = None
        else:
            run_memory_mb = manifest_memory_mb or stored_memory_mb
            memory = f"{run_memory_mb}m" if run_memory_mb > 0 else manifest.get("memory", config.DEFAULT_MEMORY)
        if run_memory_mb != stored_memory_mb:
            try:
                db.execute("UPDATE runs SET memory_mb=? WHERE id=?", (run_memory_mb, int(run_id)))
            except Exception:
                pass
        memory_label = memory or "unlimited"
        timeout_raw = manifest.get("timeout", config.DEFAULT_TIMEOUT)
        timeout = 0 if (ignore_timeout or timeout_raw in (None, 0, "0", "")) else int(timeout_raw)
        tmpfs_size = manifest.get("tmpfs", "1g")
        network_mode = "bridge" if manifest.get("network") == "bridge" else "none"
        cpu_shares = manifest.get("cpu_shares")
        blkio_weight = manifest.get("blkio_weight")
        action_summary = _action_summary(tool, manifest, p, inputs)

        exit_code = None
        error = None
        log_text = ""
        status = "done"
        t0 = time.time()
        container = None
        oom_killed = False
        try:
            cli = client().api
            hc = dict(
                binds=volumes,
                tmpfs={"/tmp": f"rw,size={tmpfs_size},uid=1000,gid=1000,exec"},
                nano_cpus=int(cpus * 1e9),
                network_mode=network_mode,
                read_only=True,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges"],
                pids_limit=256,
                shm_size=256 * 1024 * 1024,
                ulimits=[{"Name": "nofile", "Soft": 65536, "Hard": 65536}],
            )
            if memory:
                hc["mem_limit"] = memory
            if cpu_shares:
                hc["cpu_shares"] = int(cpu_shares)
            if blkio_weight:
                hc["blkio_weight"] = int(blkio_weight)
            labels = {"dfir.tool": tool, "dfir.case": str(case_id), "dfir.run": str(run_id)}
            if row.get("job_id") is not None:
                labels["dfir.job"] = str(row["job_id"])
            code = cli.create_container(
                image=image,
                command=args if args else None,
                volumes=list(volumes.keys()),
                host_config=cli.create_host_config(**hc),
                user="1000:1000",
                working_dir="/output",
                environment=env,
                labels=labels,
            )
            container = cli.inspect_container(code["Id"])
            cid = code["Id"]
            cli.start(cid)
            wait_timed_out = False
            try:
                if timeout > 0:
                    res = cli.wait(cid, timeout=timeout)
                else:
                    res = cli.wait(cid)
                exit_code = res.get("StatusCode", 1)
            except requests.exceptions.Timeout:
                wait_timed_out = True
                exit_code = 124
                status = "timeout"
                error = f"Timed out after {timeout}s"
            if wait_timed_out:
                try:
                    cli.kill(cid)
                except Exception:
                    pass
            try:
                inspected = cli.inspect_container(cid) or {}
                oom_killed = bool((inspected.get("State") or {}).get("OOMKilled"))
            except Exception:
                oom_killed = False
            try:
                logs = cli.logs(cid, stdout=True, stderr=True)
                log_text = logs.decode("utf-8", errors="replace") if isinstance(logs, bytes) else str(logs)
            except Exception as exc:
                log_text = f"[runner] failed to read container logs: {exc}"
                if status != "timeout" and error is None:
                    error = f"Failed to read container logs: {exc}"
        except ImageNotFound:
            exit_code = None
            status = "error"
            error = f"Image not found: {image}"
        except DockerException as exc:
            exit_code = None
            status = "error"
            error = f"Docker error: {exc}"
        except Exception as exc:
            exit_code = None
            status = "error"
            error = str(exc)
        finally:
            if container is not None:
                try:
                    client().api.remove_container(container["Id"], force=True)
                except Exception:
                    pass
            if scratch_dir is not None:
                shutil.rmtree(scratch_dir, ignore_errors=True)

        if status == "done" and exit_code not in (0, None):
            status = "error"
            if oom_killed or exit_code == 137:
                error = f"Out of memory: exceeded container memory limit ({memory_label})"
            elif not error:
                error = f"Tool exited with code {exit_code}"

        log_path = run_out / "_stdout.log"
        try:
            log_path.write_text(log_text or "", encoding="utf-8", errors="replace")
        except Exception:
            pass

        duration = round(time.time() - t0, 2)
        stdout_rel = f"output/run_{run_id}/_stdout.log"
        outputs = []
        if status == "done":
            for f in sorted(run_out.rglob("*")):
                if not f.is_file() or f.name == "_stdout.log":
                    continue
                try:
                    rel = str(f.relative_to(dz_dir)).replace("\\", "/")
                    art = register_artifact(
                        case_id, prepared["dropzone_id"], dz_dir, f,
                        source=f"run:{run_id}", parent_id=inputs[0]["id"] if inputs else evidence_id,
                        rel_path=rel, evidence_id=evidence_id,
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO run_outputs(run_id,artifact_id) VALUES(?,?)",
                        (run_id, art["id"]),
                    )
                    outputs.append(art)
                except Exception as exc:
                    error = (error + "; " if error else "") + f"register output failed: {exc}"

        deterministic_result = _deterministic_result(status, exit_code, error, duration, outputs)
        result_summary = deterministic_result
        if config.TOOL_SUMMARY_ENABLED:
            result_summary = _llm_result_summary(
                case_id, tool, action_summary, status, exit_code, error, duration, outputs,
                log_text or "", deterministic_result,
            )
        warnings = []
        if prepared.get("input_warning"):
            warnings.append(prepared["input_warning"])
        if tool == "thor-lite" and status == "done":
            thor_note = _thor_assessment_note(dz_dir, outputs)
            if thor_note:
                warnings.append(thor_note)
        if warnings:
            result_summary = (result_summary + " " + " ".join(warnings)).strip()
        result = {
            "run_id": run_id, "tool": tool, "status": status, "exit_code": exit_code,
            "error": error, "duration_s": duration, "action_summary": action_summary,
            "result_summary": result_summary, "warnings": warnings, "evidence_id": evidence_id,
            "outputs": [
                {"artifact_id": a["id"], "kind": a["kind"], "path": a["path"], "name": a["name"], "size": a["size"]}
                for a in outputs
            ],
            "stdout_tail": (log_text or "")[-3000:], "log_path": stdout_rel,
        }
        db.execute(
            "UPDATE runs SET status=?, exit_code=?, stdout_path=?, error=?, ended_at=?, duration_s=?, "
            "action_summary=?, result_summary=?, result_json=? WHERE id=?",
            (status, exit_code, stdout_rel, error, db.now(), duration,
             action_summary, result_summary, json.dumps(result, default=str), run_id),
        )
        return result
    except Exception as exc:
        return _error_result(run_id, tool, case_id, exc, evidence_id)


def execute_queued_run(run_id, worker_id="tool-worker"):
    while True:
        result = _execute_queued_run_once(run_id, worker_id=worker_id)
        if not getattr(config, "TOOL_INLINE", False):
            return result
        row = db.one("SELECT status FROM runs WHERE id=?", (int(run_id),))
        if row and row.get("status") == "queued":
            continue
        return result


def wait_tool(run_id, timeout=None, poll_interval=0.2):
    deadline = time.time() + timeout if timeout is not None else None
    while True:
        row = db.one("SELECT * FROM runs WHERE id=?", (int(run_id),))
        if not row:
            raise RunnerError(f"Tool run {run_id} not found")
        if row.get("status") in ("done", "error", "timeout"):
            try:
                parsed = json.loads(row.get("result_json") or "{}")
                if isinstance(parsed, dict) and parsed:
                    return parsed
            except Exception:
                pass
            outs = db.query(
                "SELECT a.id, a.kind, a.path, a.name, a.size FROM artifacts a "
                "JOIN run_outputs ro ON ro.artifact_id=a.id WHERE ro.run_id=? ORDER BY a.id",
                (int(run_id),),
            )
            return {
                "run_id": run_id, "tool": row.get("tool"), "status": row.get("status"),
                "exit_code": row.get("exit_code"), "error": row.get("error"),
                "duration_s": row.get("duration_s"), "action_summary": row.get("action_summary"),
                "result_summary": row.get("result_summary"), "evidence_id": row.get("evidence_id"),
                "outputs": [
                    {"artifact_id": o["id"], "kind": o["kind"], "path": o["path"], "name": o["name"], "size": o["size"]}
                    for o in outs
                ],
                "stdout_tail": "", "log_path": row.get("stdout_path") or "",
            }
        if deadline is not None and time.time() > deadline:
            transition_run_to_error(run_id, f"Timed out waiting for tool run after {timeout}s")
            raise RunnerError(f"Timed out waiting for tool run {run_id}")
        time.sleep(poll_interval)


def transition_run_to_error(run_id, error):
    row = db.one("SELECT * FROM runs WHERE id=?", (int(run_id),)) or {}
    return _error_result(int(run_id), row.get("tool") or "", row.get("case_id") or "", error, row.get("evidence_id"))


def run_tool(tool, params=None, input_artifact_ids=None, origin="manual", case_id=None, dropzone_id=None, evidence_id=None, scope_path=None):
    run_id = submit_tool(
        tool, params, input_artifact_ids, origin=origin, case_id=case_id,
        dropzone_id=dropzone_id, evidence_id=evidence_id, scope_path=scope_path,
    )
    if getattr(config, "TOOL_INLINE", False):
        return execute_queued_run(run_id, worker_id="inline")
    return wait_tool(run_id)

def _short(s, n=120):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def update_knowledge_direct(force=False):
    """Download/rebuild KEV/NVD/ATT&CK feeds in the app container."""
    script = Path(__file__).resolve().parents[1] / "tools" / "knowledge" / "update_kb.py"
    if not script.exists():
        return {"returncode": 127, "stdout_tail": f"Knowledge updater script missing: {script}"}

    config.KNOWLEDGE_DIR.mkdir(parents=True, exist_ok=True)
    raw_dir = config.KNOWLEDGE_DIR / "raw"
    db_path = config.KNOWLEDGE_DIR / "knowledge.db"
    env = os.environ.copy()
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "KB_DIR": str(raw_dir),
        "KB_KEV": str(raw_dir / "known_exploited_vulnerabilities.json"),
        "KB_ATTACK": str(raw_dir / "enterprise-attack.json"),
        "KB_OUT": str(db_path),
        "KNOWLEDGE_DB": str(db_path),
        "KB_FORCE_DOWNLOAD": "1" if force else "0",
        "KB_MAX_AGE_HOURS": str(getattr(config, "KNOWLEDGE_REFRESH_MAX_AGE_HOURS", 24)),
        "KB_NVD_YEARS": os.environ.get("KB_NVD_YEARS", "2024,2025,2026"),
    })
    timeout = int(getattr(config, "KNOWLEDGE_UPDATE_TIMEOUT", 1800))
    try:
        proc = subprocess.run(
            [sys.executable, str(script)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {"returncode": proc.returncode, "stdout_tail": (proc.stdout or "")[-4000:]}
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or exc.stderr or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        return {"returncode": 124, "stdout_tail": f"Knowledge update timed out after {timeout}s\n{output}"[-4000:]}
    except Exception as exc:
        return {"returncode": 1, "stdout_tail": str(exc)[-4000:]}


def refresh_knowledge_db(force=False, case_id=None, dropzone_id=None, job_id=None):
    """Refresh the shared knowledge DB in-process, recording one knowledge run."""
    config.KNOWLEDGE_DIR.mkdir(parents=True, exist_ok=True)
    if job_id is None:
        job_id = jobctx.get_current_job_id()
    if not case_id or not dropzone_id:
        job = db.one("SELECT case_id, dropzone_id FROM jobs WHERE id=?", (job_id,)) if job_id else None
        case_id = case_id or (job["case_id"] if job else None)
        dropzone_id = dropzone_id or (job["dropzone_id"] if job else None)
    if not case_id or not dropzone_id:
        return {"status": "error", "error": "refresh_knowledge_db requires a case/dropzone context"}
    params = {"action": "refresh", "force": bool(force)}
    run_id = db.execute(
        "INSERT INTO runs(case_id,dropzone_id,origin,job_id,tool,params_json,inputs_json,status,started_at,"
        "action_summary,resource_class,memory_mb) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (case_id, dropzone_id, "knowledge", job_id, "knowledge", json.dumps(params, default=str),
         "[]", "running", db.now(), "Refresh offline knowledge database (KEV/NVD/ATT&CK)", "light", 0),
    )
    t0 = time.time()
    result = update_knowledge_direct(force=force)
    exit_code = int(result.get("returncode", 1))
    log_text = result.get("stdout_tail", "")
    status = "done" if exit_code == 0 else "error"
    error = None if exit_code == 0 else f"Knowledge updater exited with code {exit_code}"
    duration = round(time.time() - t0, 2)
    result_summary = ("Offline knowledge DB refreshed" if status == "done" else f"Knowledge refresh failed: {error or ''}")[:1000]
    db.execute(
        "UPDATE runs SET status=?, exit_code=?, error=?, ended_at=?, duration_s=?, action_summary=?, result_summary=? WHERE id=?",
        (status, exit_code, error, db.now(), duration, "Refresh offline knowledge database (KEV/NVD/ATT&CK)", result_summary, run_id),
    )
    return {"run_id": run_id, "status": status, "exit_code": exit_code, "error": error, "log_tail": log_text[-4000:]}


def _action_summary(tool, manifest, params, inputs):
    names = [a["name"] for a in inputs]
    target = names[0] if len(names) == 1 else (f"{len(names)} artifacts" if names else "dropzone")
    p = params or {}
    if tool == "7z":
        return f"Extract archive {target}"
    if tool == "wpress":
        return f"Extract WPress backup {target}"
    if tool == "ripgrep":
        return f"Search {target} for /{_short(p.get('pattern', ''), 80)}/"
    if tool == "strings":
        return f"Extract printable strings from {target}"
    if tool == "duckdb":
        return f"Run DuckDB SQL over {target}"
    if tool == "pandas":
        return f"Run pandas/numpy script over {target}"
    if tool == "db-reader":
        return f"Inspect SQLite database {target}" + (" with SQL" if p.get("sql") else "")
    if tool == "mysql-dump":
        return f"Import/query MySQL/MariaDB dump {target}"
    if tool == "pg-dump":
        return f"Import/query PostgreSQL dump {target}"
    if tool == "dissect":
        return f"Query Dissect ({p.get('function', '?')}) over {target}"
    if tool == "dissect-bundle":
        return "Run Dissect KAPE bundle (host, users, apps, services, persistence, prefetch, browsers)"
    if tool == "dissect-fs":
        return f"Dissect filesystem {p.get('operation', 'list')} {_short(p.get('path', '*'), 80)} on {target}"
    if tool == "chainsaw":
        return "Hunt EVTX with Chainsaw Sigma rules"
    if tool == "hayabusa":
        return "Build Hayabusa DFIR timeline from EVTX"
    if tool == "plaso":
        return f"Generate Plaso supertimeline for {target}"
    if tool == "capa":
        return f"Identify capabilities in {target} with capa"
    if tool == "floss":
        return f"Extract obfuscated strings from {target} with FLOSS"
    if tool == "mftecmd":
        return f"Parse $MFT {target} with MFTECmd"
    if tool == "recmd":
        return f"Parse registry hive {target} with RECmd ({p.get('batch', 'DFIRBatch.reb')})"
    if tool == "amcacheparser":
        return f"Parse Amcache {target} with AmcacheParser"
    if tool == "pecmd":
        return f"Parse prefetch {target} with PECmd"
    if tool == "appcompatcacheparser":
        return f"Parse ShimCache {target} with AppCompatCacheParser"
    if tool == "thor-lite":
        return f"Scan evidence tree with {getattr(config, 'THOR_LABEL', 'THOR')} (YARA/IOC/signature scanner)"
    if tool == "knowledge":
        return f"Look up offline knowledge ({p.get('dataset', 'search')}: {_short(p.get('query', ''), 80)})"
    if tool == "cve-research":
        act = p.get("action") or "cve"
        return f"CVE research ({act}: {_short(p.get('cve', ''), 30)})"
    if tool == "cyberchef":
        return f"Run CyberChef recipe on {target}"
    if tool == "ocr":
        return f"OCR {target} ({p.get('language', 'eng+deu')})"
    desc = manifest.get("description", "")
    extra = ", ".join(f"{k}={_short(v, 40)}" for k, v in p.items() if k in (manifest.get("params") or {}))
    return f"{tool} on {target}" + (f" [{extra}]" if extra else "") or _short(desc, 100)


def _thor_assessment_note(dz_dir, outputs):
    """Return a mandatory warning when a completed THOR run has zero assessments."""
    try:
        from .ingest import _iter_json_records

        count = 0
        found_output = False
        for art in outputs or []:
            name = str(art.get("name") or "").lower()
            if not (name.endswith(".json") or name.endswith(".jsonl")):
                continue
            path = Path(dz_dir) / str(art.get("path") or "")
            if not path.exists():
                continue
            found_output = True
            for rec in _iter_json_records(path):
                if isinstance(rec, dict) and str(rec.get("type") or "") == "THOR assessment":
                    count += 1
        if count > 0:
            return None
        if not found_output:
            return ("WARNING: THOR completed with no JSON output; no scan result can be trusted "
                    "(verify scope/path and run log).")
        return (f"WARNING: THOR produced 0 'THOR assessment' records; verify the scan target and log "
                "(empty result is not proof of clean).")
    except Exception as exc:
        log.warning("THOR assessment guard failed: %s", exc)
        return "WARNING: could not verify THOR assessment output; inspect the run log."


def _deterministic_result(status, exit_code, error, duration, outputs):
    if status == "done":
        if outputs:
            names = ", ".join(o["name"] for o in outputs[:3])
            more = f" (+{len(outputs) - 3} more)" if len(outputs) > 3 else ""
            return f"Completed in {duration}s — {len(outputs)} output(s): {names}{more}"
        return f"Completed in {duration}s — no output files"
    if status == "timeout":
        return f"Timed out after {duration}s"
    msg = error or f"exit code {exit_code}"
    return f"Failed ({status}): {_short(msg, 180)}"


def _llm_result_summary(case_id, tool, action, status, exit_code, error, duration, outputs, log_text, fallback):
    try:
        from . import llm

        out_names = ", ".join(o["name"] for o in outputs[:8])
        prompt = (
            "Summarize the result of this forensic tool run in one short factual sentence (max 25 words). "
            "Do not invent facts. Mention key counts/findings only if present in the data.\n"
            f"Action: {action}\n"
            f"Tool: {tool}\n"
            f"Status: {status} (exit {exit_code}), duration {duration}s, error: {error or 'none'}\n"
            f"Output files ({len(outputs)}): {out_names or 'none'}\n"
            f"Tool output tail:\n{(log_text or '')[-900:]}\n"
        )
        resp = llm.chat(
            case_id,
            [
                {"role": "system", "content": "You write terse tool-result summaries for a DFIR analyst. Output one sentence only."},
                {"role": "user", "content": prompt},
            ],
            model=config.TOOL_SUMMARY_MODEL,
            max_tokens=config.TOOL_SUMMARY_MAX_TOKENS,
            timeout=25,
            retries=1,
            gate_wait=getattr(config, "TOOL_SUMMARY_LLM_WAIT", 5),
        )
        text = llm.text_of(resp).strip().replace("\n", " ")
        if text:
            return _short(text, 400)
    except Exception:
        pass
    return fallback
