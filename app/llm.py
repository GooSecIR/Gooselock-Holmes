import fcntl
import json
import time
from contextlib import contextmanager
from pathlib import Path

import httpx

from . import config


class LLMConcurrencyTimeout(RuntimeError):
    pass


class _StreamError(RuntimeError):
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


def _content_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = []
        for item in value:
            if isinstance(item, dict):
                parts.append(str(item.get("text") or item.get("content") or ""))
            elif item is not None:
                parts.append(str(item))
        return "".join(parts)
    return str(value)


def _merge_tool_delta(tool_calls, tc):
    if not isinstance(tc, dict):
        return
    raw_index = tc.get("index", 0)
    try:
        index = int(raw_index if raw_index is not None else 0)
    except Exception:
        index = 0
    entry = tool_calls.setdefault(index, {
        "id": "",
        "type": "function",
        "function": {"name": "", "arguments": ""},
    })
    if tc.get("id"):
        if not entry["id"]:
            entry["id"] = str(tc["id"])
    if tc.get("type"):
        entry["type"] = str(tc["type"])
    fn = tc.get("function")
    if not isinstance(fn, dict):
        return
    name = fn.get("name")
    if name:
        name = str(name)
        if not entry["function"]["name"]:
            entry["function"]["name"] = name
        elif name != entry["function"]["name"] and not entry["function"]["name"].endswith(name):
            entry["function"]["name"] += name
    args = fn.get("arguments")
    if args is not None:
        if isinstance(args, str):
            entry["function"]["arguments"] += args
        elif isinstance(args, (dict, list)):
            entry["function"]["arguments"] = json.dumps(args, ensure_ascii=False)


def _consume_sse(lines, idle_timeout, overall_deadline):
    content = []
    tool_calls = {}
    finish_reason = None
    usage = None
    saw_data = False
    saw_done = False
    last_activity = time.monotonic()
    for raw in lines:
        now = time.monotonic()
        if overall_deadline is not None and now > overall_deadline:
            raise _StreamError("LLM total response timeout")
        if idle_timeout and now - last_activity > idle_timeout:
            raise httpx.ReadTimeout("LLM stream idle timeout")
        if isinstance(raw, bytes):
            line = raw.decode("utf-8", errors="replace")
        else:
            line = str(raw)
        line = line.rstrip("\r\n")
        if not line or line.startswith(":"):
            continue
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload:
            continue
        saw_data = True
        last_activity = now
        if payload == "[DONE]":
            saw_done = True
            break
        try:
            chunk = json.loads(payload)
        except Exception as exc:
            raise _StreamError(f"invalid SSE JSON: {exc}")
        if not isinstance(chunk, dict):
            continue
        if chunk.get("error"):
            raise _StreamError(f"provider error: {chunk.get('error')}")
        if chunk.get("usage"):
            usage = chunk.get("usage")
        for choice in chunk.get("choices") or []:
            if not isinstance(choice, dict):
                continue
            index = choice.get("index")
            if index not in (None, 0):
                continue
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                delta = choice.get("message") if isinstance(choice.get("message"), dict) else {}
            text = _content_text(delta.get("content"))
            if text:
                content.append(text)
            for tc in delta.get("tool_calls") or []:
                _merge_tool_delta(tool_calls, tc)
            if choice.get("finish_reason"):
                finish_reason = choice.get("finish_reason")
        if saw_done:
            break
    if not saw_data and finish_reason is None:
        raise _StreamError("empty stream")
    if not saw_done and finish_reason is None:
        raise _StreamError("incomplete stream (no finish_reason or [DONE])")
    message = {"role": "assistant", "content": "".join(content)}
    if tool_calls:
        assembled = []
        for index in sorted(tool_calls):
            entry = tool_calls[index]
            if not entry.get("id"):
                entry["id"] = f"call_stream_{index}"
            assembled.append(entry)
        message["tool_calls"] = assembled
    data = {
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason or "stop",
        }]
    }
    if usage is not None:
        data["usage"] = usage
    return data


def _read_stream_response(response, total_timeout, idle_timeout):
    content_type = (response.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            data = response.json()
        except Exception as exc:
            raise _StreamError(f"invalid JSON response: {exc}")
        if not isinstance(data, dict) or not data.get("choices"):
            raise _StreamError("LLM returned no choices")
        return data
    deadline = time.monotonic() + total_timeout if total_timeout else None
    return _consume_sse(response.iter_lines(), idle_timeout, deadline)


def chat(case_id, messages, tools=None, model=None, max_tokens=8192, temperature=0.2,
         top_p=0.9, timeout=300, retries=None, idle_timeout=None, gate_wait=None,
         stream=None):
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
    use_stream = bool(getattr(config, "LLM_STREAM", True) if stream is None else stream)
    if use_stream:
        payload["stream"] = True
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
            retry_sleep = None
            with llm_permit(case_id, wait_timeout=gate_wait):
                with httpx.Client(timeout=request_timeout) as cl:
                    if use_stream:
                        with cl.stream("POST", url, headers=headers(case_id), json=payload) as r:
                            if r.status_code == 200:
                                data = _read_stream_response(r, total, idle)
                            else:
                                body = r.read().decode("utf-8", errors="replace")
                                last = f"HTTP {r.status_code}: {body[:500]}"
                                if r.status_code in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                                    retry_sleep = 1.5 * (attempt + 1)
                                    data = None
                                else:
                                    raise RuntimeError(last)
                    else:
                        r = cl.post(url, headers=headers(case_id), json=payload)
                        if r.status_code == 200:
                            try:
                                data = r.json()
                            except Exception as exc:
                                last = f"Invalid JSON response: {exc}"
                                data = None
                                if attempt + 1 < attempts:
                                    retry_sleep = 1.5 * (attempt + 1)
                                else:
                                    raise RuntimeError(last)
                        else:
                            last = f"HTTP {r.status_code}: {r.text[:500]}"
                            if r.status_code in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                                retry_sleep = 1.5 * (attempt + 1)
                                data = None
                            else:
                                raise RuntimeError(last)
            if retry_sleep is not None:
                time.sleep(retry_sleep)
                continue
            if not isinstance(data, dict) or not data.get("choices"):
                last = "LLM returned no choices"
                if attempt + 1 < attempts:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise RuntimeError(last)
            return data
        except httpx.ReadTimeout:
            last = f"LLM idle timeout after {read_timeout:g}s (no response/tokens)"
            if attempt + 1 < attempts:
                time.sleep(1.5 * (attempt + 1))
                continue
        except _StreamError as exc:
            last = f"LLM stream error: {exc}"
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
