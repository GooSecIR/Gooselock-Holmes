import fcntl
import time
from contextlib import contextmanager
from pathlib import Path

import httpx

from . import config


class LLMConcurrencyTimeout(RuntimeError):
    pass


def _acquire_slot():
    lock_dir = Path(config.DATA) / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    cap = max(1, int(getattr(config, "MAX_LLM_CONCURRENCY", 3) or 3))
    for i in range(cap):
        fh = open(lock_dir / f"llm-{i:02d}.lock", "a+")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fh
        except BlockingIOError:
            fh.close()
        except Exception:
            fh.close()
            raise
    return None


@contextmanager
def llm_permit(case_id=None, wait_timeout=None):
    """Cross-process gate: at most MAX_LLM_CONCURRENCY in-flight LLM requests."""
    cap = max(1, int(getattr(config, "MAX_LLM_CONCURRENCY", 3) or 3))
    wait = float(wait_timeout if wait_timeout is not None
                 else getattr(config, "LLM_CONCURRENCY_WAIT", 300))
    deadline = time.time() + max(0.0, wait)
    fh = None
    while True:
        fh = _acquire_slot()
        if fh is not None:
            break
        if time.time() >= deadline:
            raise LLMConcurrencyTimeout(
                f"No LLM concurrency slot available within {wait:g}s (cap={cap})"
            )
        time.sleep(0.1)
    try:
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


def headers(case_id):
    return {
        "Authorization": f"Bearer {config.llm_key()}",
        "User-Agent": config.LLM_USER_AGENT,
        "x-opencode-session": f"dfir-case-{case_id}",
        "Content-Type": "application/json",
    }


def chat(case_id, messages, tools=None, model=None, max_tokens=8192, temperature=0.2,
         top_p=0.9, timeout=300, retries=None, idle_timeout=None, gate_wait=None):
    model = model or config.LLM_MODEL
    url = config.LLM_BASE_URL + "/chat/completions"
    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "top_p": top_p,
        "max_tokens": max_tokens,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    last = None
    attempts = max(1, int(retries if retries is not None else getattr(config, "LLM_MAX_RETRIES", 3)))
    idle = float(idle_timeout if idle_timeout is not None else getattr(config, "LLM_IDLE_TIMEOUT", 90))
    total = float(timeout or 300)
    read_timeout = max(1.0, min(total, idle)) if idle > 0 else total
    request_timeout = httpx.Timeout(
        total,
        connect=min(20.0, total),
        read=read_timeout,
        write=min(20.0, total),
        pool=min(20.0, total),
    )
    for attempt in range(attempts):
        try:
            with llm_permit(case_id, wait_timeout=gate_wait):
                with httpx.Client(timeout=request_timeout) as cl:
                    r = cl.post(url, headers=headers(case_id), json=payload)
            if r.status_code == 200:
                try:
                    data = r.json()
                except Exception as exc:
                    last = f"Invalid JSON response: {exc}"
                    if attempt + 1 < attempts:
                        time.sleep(1.5 * (attempt + 1))
                        continue
                    raise RuntimeError(last)
                if not isinstance(data, dict) or not data.get("choices"):
                    last = "LLM returned no choices"
                    if attempt + 1 < attempts:
                        time.sleep(1.5 * (attempt + 1))
                        continue
                    raise RuntimeError(last)
                return data
            last = f"HTTP {r.status_code}: {r.text[:500]}"
            if r.status_code in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise RuntimeError(last)
        except httpx.ReadTimeout:
            last = f"LLM idle timeout after {read_timeout:g}s (no response/tokens)"
            if attempt + 1 < attempts:
                time.sleep(1.5 * (attempt + 1))
                continue
        except httpx.HTTPError as exc:
            last = f"HTTP error: {exc}"
            if attempt + 1 < attempts:
                time.sleep(1.5 * (attempt + 1))
                continue
    raise RuntimeError(last or "LLM request failed")


def text_of(resp):
    try:
        return ((resp.get("choices") or [])[0].get("message") or {}).get("content") or ""
    except Exception:
        return ""
