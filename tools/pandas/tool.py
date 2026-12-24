import json
import os
import re
import sys
import traceback
from pathlib import Path

import numpy as np
import pandas as pd


def sanitize(stem):
    s = re.sub(r"\W+", "_", str(stem)).strip("_")
    if not s:
        s = "df"
    if s[0].isdigit():
        s = "_" + s
    return s


def main():
    params = json.loads(os.environ.get("TOOL_PARAMS_JSON", "{}"))
    inputs = json.loads(os.environ.get("TOOL_INPUTS_JSON", "[]"))
    script = params.get("script") or ""
    if not script.strip():
        print(json.dumps({"error": "script parameter is required"}))
        return 1
    dfs = {}
    used = set()
    for i, path in enumerate(inputs):
        p = Path(path)
        ext = p.suffix.lower()
        base = sanitize(p.stem)
        name = base
        n = 1
        while name in used:
            n += 1
            name = f"{base}_{n}"
        used.add(name)
        try:
            if ext == ".csv":
                df = pd.read_csv(p, on_bad_lines="skip")
            elif ext == ".tsv":
                df = pd.read_csv(p, sep="\t", on_bad_lines="skip")
            elif ext in (".xlsx", ".xls", ".xlsm", ".xlsb", ".ods"):
                df = pd.read_excel(p)
            elif ext in (".jsonl", ".ndjson"):
                df = pd.read_json(p, lines=True)
            elif ext == ".json":
                df = pd.read_json(p)
            else:
                print(f"WARNING: unsupported file type for pandas tool: {p.name}", file=sys.stderr)
                continue
            dfs[name] = df
        except Exception as exc:
            print(f"WARNING: could not load {p}: {exc}", file=sys.stderr)
    os.chdir("/output")
    ns = {
        "pd": pd, "np": np, "dfs": dfs,
        "df": next(iter(dfs.values())) if len(dfs) == 1 else None,
        "inputs": inputs, "output_dir": Path("/output"),
    }
    try:
        exec(compile(script, "<script>", "exec"), ns)
    except Exception:
        traceback.print_exc()
        return 1
    result = ns.get("result")
    if isinstance(result, pd.DataFrame):
        out = Path("/output/result.csv")
        result.to_csv(out, index=False)
        print(f"\nRESULT SAVED: {out} ({len(result)} rows)")
    elif result is not None:
        print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
