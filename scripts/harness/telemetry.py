"""Token telemetry ledger, O(1) transcript budget scanner, persistent repair counter, and active marker state."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import DEFAULT_ROOT, acquire_lock, atomic_write_text, load_config

TASK_TAG_RE = re.compile(r"\[TASK:([A-Za-z0-9_-]+)\](?:\[ROLE:([A-Za-z0-9_-]+)\])?")
LEDGER_REL = Path(".cache") / "telemetry" / "ledger.jsonl"
EVENTS_REL = Path(".cache") / "telemetry" / "events.jsonl"
ACTIVE_REL = Path(".cache") / "telemetry" / "active-task.json"
RUNS_REL = Path(".cache") / "harness" / "runs"

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_NOISE_LINE_RE = re.compile(
    r"^(?:-{3,}|={3,}|Found \d+ errors?\.?|Checked \d+ files?\.?|Ran \d+ tests? in .*|(?:OK|FAILED)(?: \(.*\))?)$"
)
_SECRET_SUB_PATTERNS = (
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_task_id(task_id: str) -> str:
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id) or task_id in {".", ".."}:
        raise ValueError(f"Invalid task_id: {task_id!r}")
    return task_id


def _parse_nonneg_int(val: Any, *, default: int | None = None) -> int:
    if val is None:
        if default is not None:
            return default
        raise ValueError("missing integer field")
    if isinstance(val, bool) or isinstance(val, float):
        raise ValueError(f"invalid integer field: {val!r}")
    if isinstance(val, str):
        s = val.strip()
        if not s or not re.fullmatch(r"-?\d+", s):
            raise ValueError(f"invalid integer string: {val!r}")
        num = int(s)
    elif isinstance(val, int):
        num = val
    else:
        raise ValueError(f"unsupported integer type: {type(val).__name__}")
    if num < 0:
        raise ValueError(f"negative integer not allowed: {num}")
    return num


def _redact_secrets(text: str) -> str:
    cleaned = str(text or "")
    for pat in _SECRET_SUB_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


def read_active_task(root: Path) -> dict[str, Any] | None:
    path = root / ACTIVE_REL
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("task_id") else None
    except (OSError, ValueError):
        return None


def set_active_task(root: Path, task_id: str, role: str = "main") -> None:
    atomic_write_text(
        root / ACTIVE_REL,
        json.dumps(
            {"task_id": task_id, "role": role, "started_at": datetime.now(timezone.utc).isoformat()},
            ensure_ascii=True,
            indent=2,
        ) + "\n",
    )


def clear_active_task(root: Path) -> None:
    path = root / ACTIVE_REL
    if path.is_file():
        path.unlink()


def record_event(
    root: Path,
    event_type: str,
    *,
    task_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> Path:
    """Append a structured harness telemetry event to .cache/telemetry/events.jsonl."""
    active = read_active_task(root)
    eff_task = task_id or (str(active["task_id"]) if active else "unassigned")
    row: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "event": str(event_type),
        "task_id": eff_task,
    }
    if details:
        row["details"] = dict(details)
    out = root / EVENTS_REL
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return out


def load_events(root: Path) -> list[dict[str, Any]]:
    path = root / EVENTS_REL
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict) and "event" in obj:
            rows.append(obj)
    return rows


def _read_tail_lines(transcript_path: Path, tail_bytes: int) -> tuple[list[str], str | None]:
    try:
        with transcript_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size == 0:
                return [], "transcript_empty"
            window = max(1, int(tail_bytes))
            for attempt in range(2):
                start_offset = max(0, size - window)
                fh.seek(start_offset, os.SEEK_SET)
                raw = fh.read().decode("utf-8-sig", errors="replace")
                if start_offset == 0:
                    return raw.splitlines(), None
                if "\n" in raw:
                    # Drop potentially mid-line partial prefix when seeking into middle of file.
                    return raw.split("\n", 1)[1].splitlines(), None
                if attempt == 0:
                    window = min(size, max(window * 4, 1_048_576))
                else:
                    return [], "transcript_line_too_large"
    except OSError:
        return [], "transcript_unreadable"
    return [], "transcript_unreadable"


def extract_transcript_task_id(transcript_path: Path | None, *, head_bytes: int = 16_384) -> str | None:
    """Read head of transcript in O(1) to extract [TASK:<ID>] tag if present."""
    if transcript_path is None or not str(transcript_path).strip() or not transcript_path.is_file():
        return None
    try:
        with transcript_path.open("rb") as fh:
            raw = fh.read(head_bytes).decode("utf-8-sig", errors="replace")
    except OSError:
        return None
    for line in raw.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            item = json.loads(s)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        if item.get("type") in {"USER_INPUT", "SYSTEM_MESSAGE"}:
            content = item.get("content", "")
            text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=True)
            m = TASK_TAG_RE.search(text)
            if m:
                return m.group(1)
    return None


def inspect_transcript_budget(
    transcript_path: Path | None,
    *,
    tail_bytes: int = 262_144,
    warn_ctx: int = 150_000,
    warn_turns: int = 38,
    critical_ctx: int = 180_000,
    max_turns: int = 45,
) -> dict[str, Any]:
    """Read tail of transcript JSONL in O(1), deduplicating step_index and detecting UNKNOWN state."""
    base: dict[str, Any] = {
        "status": "UNKNOWN",
        "reason": "",
        "turns": 0,
        "step": 0,
        "unique_steps": 0,
        "ctx_tokens": 0,
        "input_tokens": 0,
        "cache_read_tokens": 0,
        "parse_errors": 0,
        "task_id": None,
    }
    if transcript_path is None or not str(transcript_path).strip():
        base["reason"] = "transcript_path_missing"
        return base
    if not transcript_path.is_file():
        base["reason"] = "transcript_file_missing"
        return base

    lines, read_err = _read_tail_lines(transcript_path, tail_bytes)
    if read_err:
        base["reason"] = read_err
        return base

    by_step: dict[int, dict[str, Any]] = {}
    parse_errors = 0
    task_id_from_tag: str | None = None

    for line in lines:
        s = line.strip()
        if not s:
            continue
        try:
            item = json.loads(s)
        except ValueError:
            parse_errors += 1
            continue
        if not isinstance(item, dict):
            parse_errors += 1
            continue

        itype = str(item.get("type") or "")
        if itype in {"USER_INPUT", "SYSTEM_MESSAGE"} and not task_id_from_tag:
            content = item.get("content", "")
            text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=True)
            m = TASK_TAG_RE.search(text)
            if m:
                task_id_from_tag = m.group(1)
        elif itype == "PLANNER_RESPONSE":
            status_val = str(item.get("status") or "DONE").upper()
            if "input_tokens" not in item:
                if status_val == "DONE":
                    parse_errors += 1
                continue
            try:
                step_idx = _parse_nonneg_int(item.get("step_index"), default=0)
                inp = _parse_nonneg_int(item.get("input_tokens"))
                crd = _parse_nonneg_int(item.get("cache_read_tokens"), default=0)
            except (TypeError, ValueError):
                parse_errors += 1
                continue
            prev = by_step.get(step_idx)
            if prev is None or prev["status"] != "DONE" or status_val == "DONE":
                by_step[step_idx] = {
                    "step": step_idx,
                    "input_tokens": inp,
                    "cache_read_tokens": crd,
                    "ctx_tokens": inp + crd,
                    "status": status_val,
                }

    base["parse_errors"] = parse_errors
    base["task_id"] = task_id_from_tag
    if parse_errors > 0:
        base["reason"] = f"transcript_parse_error ({parse_errors} invalid line(s))"
        return base
    if not by_step:
        base["reason"] = "no_planner_response"
        return base

    latest_step = max(by_step.keys())
    latest = by_step[latest_step]
    turns = max(latest_step, len(by_step))
    ctx_tokens = latest["ctx_tokens"]

    if ctx_tokens >= critical_ctx or turns >= max_turns:
        status = "CRITICAL"
    elif ctx_tokens >= warn_ctx or turns >= warn_turns:
        status = "WARN"
    else:
        status = "OK"

    return {
        "status": status,
        "reason": "",
        "turns": turns,
        "step": latest_step,
        "unique_steps": len(by_step),
        "ctx_tokens": ctx_tokens,
        "input_tokens": latest["input_tokens"],
        "cache_read_tokens": latest["cache_read_tokens"],
        "parse_errors": 0,
        "task_id": task_id_from_tag,
    }


def tail_transcript_budget(transcript_path: Path, *, tail_bytes: int = 262_144) -> tuple[int, int]:
    """Read tail of transcript JSONL in O(1) and return (latest_step_or_turns, latest_context_tokens)."""
    info = inspect_transcript_budget(transcript_path, tail_bytes=tail_bytes)
    if info["status"] == "UNKNOWN":
        return 0, 0
    return int(info["turns"]), int(info["ctx_tokens"])


def normalize_error_signature(error_text: str, *, root: Path | None = None) -> str:
    """Normalize compiler/test/lint failure output into a stable cross-run error fingerprint."""
    cleaned = _ANSI_RE.sub("", str(error_text or ""))
    cleaned = _redact_secrets(cleaned)
    if root is not None:
        root_posix = root.resolve().as_posix().rstrip("/")
        root_win = str(root.resolve()).rstrip("\\/")
        for prefix in (root_posix + "/", root_win + "\\", root_win + "/"):
            if os.name == "nt":
                cleaned = re.sub(re.escape(prefix), "", cleaned, flags=re.IGNORECASE)
            else:
                cleaned = cleaned.replace(prefix, "")

    norm_lines: list[str] = []
    for raw_line in cleaned.splitlines():
        s = raw_line.strip()
        if not s or _NOISE_LINE_RE.match(s):
            continue
        s = s.replace("\\", "/")
        s = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", "TIMESTAMP", s)
        s = re.sub(r"\b0x[0-9a-fA-F]+\b", "0xADDR", s)
        s = re.sub(r"\(\d+,\s*\d+\)(?=:|\s|$)", "(LINE)", s)
        s = re.sub(r"(?i)\bline\s+\d+\b", "line LINE", s)
        s = re.sub(r"(?<![A-Za-z]):\d+(?::\d+)?(?=:|\s|$)", ":LINE", s)
        s = re.sub(r"(?<=[A-Za-z0-9_./-]):\d+(?::\d+)?(?=:|\s|$)", ":LINE", s)
        s = re.sub(r"\b\d+(?:\.\d+)?(?:ms|s)\b", "TIME", s)
        s = re.sub(r"\s+", " ", s).strip()
        if s:
            norm_lines.append(s)
        if len(norm_lines) >= 6:
            break

    sig = " | ".join(norm_lines).strip()
    if len(sig) > 240:
        sig = sig[:237] + "..."
    return sig or "unknown-error"


def repair_state_path(root: Path, task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return root / RUNS_REL / tid / "repair-state.json"


def repair_lock_path(root: Path, task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return root / RUNS_REL / tid / "repair-state.lock"


def _default_repair_state(task_id: str, max_attempts: int) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "task_id": task_id,
        "max_repair_attempts": max_attempts,
        "tripped": False,
        "tripped_signature": None,
        "tripped_signature_key": None,
        "tripped_reason": "",
        "updated_at": _utc_now_iso(),
        "signatures": {},
    }


def read_repair_state(root: Path, task_id: str, *, max_attempts: int | None = None) -> dict[str, Any]:
    tid = _validate_task_id(task_id)
    eff_max = int(max_attempts if max_attempts is not None else (load_config(root).get("budget") or {}).get("maxRepairAttempts", 2))
    path = repair_state_path(root, tid)
    if not path.is_file():
        return _default_repair_state(tid, eff_max)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Corrupt repair-state.json for '{tid}': {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("signatures"), dict):
        raise ValueError(f"Invalid repair-state.json structure for '{tid}'")
    if data.get("task_id") and data.get("task_id") != tid:
        raise ValueError(f"Task mismatch in repair-state.json: expected {tid!r}, got {data.get('task_id')!r}")
    return data


def inspect_repair_breaker(root: Path, task_id: str, *, max_attempts: int | None = None) -> dict[str, Any]:
    """Read persisted repair-state.json and fail closed if tripped or corrupt."""
    tid = _validate_task_id(task_id)
    eff_max = int(max_attempts if max_attempts is not None else (load_config(root).get("budget") or {}).get("maxRepairAttempts", 2))
    path = repair_state_path(root, tid)
    if not path.is_file():
        return {"tripped": False, "task_id": tid, "max_attempts": eff_max, "max_count": 0, "signature": None, "reason": ""}
    try:
        state = read_repair_state(root, tid, max_attempts=eff_max)
    except ValueError as exc:
        return {
            "tripped": True,
            "task_id": tid,
            "max_attempts": eff_max,
            "max_count": eff_max,
            "signature": None,
            "reason": f"{exc} (fail-closed)",
        }

    max_count = 0
    tripped_sig = state.get("tripped_signature")
    for entry in (state.get("signatures") or {}).values():
        if not isinstance(entry, dict):
            return {
                "tripped": True,
                "task_id": tid,
                "max_attempts": eff_max,
                "max_count": eff_max,
                "signature": None,
                "reason": "corrupt signature entry in repair-state.json (fail-closed)",
            }
        cnt = int(entry.get("count") or 0)
        if cnt > max_count:
            max_count = cnt
        if cnt >= eff_max and not tripped_sig:
            tripped_sig = entry.get("signature")

    tripped = bool(state.get("tripped")) or (max_count >= eff_max)
    reason = str(state.get("tripped_reason") or "")
    if tripped and not reason:
        reason = f"repair attempts {max_count}/{eff_max} reached for '{tripped_sig or 'unknown'}'"
    return {
        "tripped": tripped,
        "task_id": tid,
        "max_attempts": eff_max,
        "max_count": max_count,
        "signature": tripped_sig,
        "reason": reason,
    }


def record_repair_attempt(
    root: Path,
    task_id: str,
    error_text: str,
    *,
    max_attempts: int | None = None,
    signature: str | None = None,
    lock_timeout: float = 10.0,
) -> dict[str, Any]:
    """Persistently increment repair failure count for (task_id, normalized_error_signature)."""
    tid = _validate_task_id(task_id)
    eff_max = int(max_attempts if max_attempts is not None else (load_config(root).get("budget") or {}).get("maxRepairAttempts", 2))
    if eff_max < 1:
        raise ValueError("max_attempts must be >= 1")
    sig = signature.strip() if isinstance(signature, str) and signature.strip() else normalize_error_signature(error_text, root=root)
    sig_key = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:16]
    sample = _redact_secrets(_ANSI_RE.sub("", str(error_text or "")).strip())[:300]

    with acquire_lock(repair_lock_path(root, tid), timeout=lock_timeout):
        state = read_repair_state(root, tid, max_attempts=eff_max)
        was_tripped = bool(state.get("tripped"))
        sigs: dict[str, Any] = dict(state.get("signatures") or {})
        now = _utc_now_iso()
        prev = sigs.get(sig_key) if isinstance(sigs.get(sig_key), dict) else {}
        new_count = int(prev.get("count") or 0) + 1
        sigs[sig_key] = {
            "signature": sig,
            "count": new_count,
            "first_seen_at": str(prev.get("first_seen_at") or now),
            "last_seen_at": now,
            "last_sample": sample,
        }
        state["schema_version"] = 1
        state["task_id"] = tid
        state["max_repair_attempts"] = eff_max
        state["updated_at"] = now
        state["signatures"] = sigs

        if new_count >= eff_max:
            state["tripped"] = True
            state["tripped_signature"] = sig
            state["tripped_signature_key"] = sig_key
            state["tripped_reason"] = f"Repair limit reached ({new_count}/{eff_max}) for '{sig}'"

        out_path = repair_state_path(root, tid)
        atomic_write_text(out_path, json.dumps(state, ensure_ascii=False, indent=2) + "\n")

    tripped_now = bool(state.get("tripped"))
    newly_tripped = (not was_tripped) and tripped_now
    record_event(
        root,
        "repair_attempt",
        task_id=tid,
        details={
            "signature": sig,
            "signature_key": sig_key,
            "count": new_count,
            "max_attempts": eff_max,
            "tripped": tripped_now,
        },
    )
    if newly_tripped:
        record_event(
            root,
            "breaker_trip",
            task_id=tid,
            details={
                "trigger": "max_repair_attempts",
                "signature": sig,
                "signature_key": sig_key,
                "count": new_count,
                "max_attempts": eff_max,
            },
        )
    return {
        "task_id": tid,
        "signature": sig,
        "signature_key": sig_key,
        "count": new_count,
        "max_attempts": eff_max,
        "tripped": tripped_now,
        "newly_tripped": newly_tripped,
        "state_path": str(out_path),
    }


def reset_repair_state(root: Path, task_id: str, *, reason: str = "", lock_timeout: float = 10.0) -> dict[str, Any]:
    """Reset persisted repair circuit breaker for human recovery."""
    tid = _validate_task_id(task_id)
    eff_max = int((load_config(root).get("budget") or {}).get("maxRepairAttempts", 2))
    with acquire_lock(repair_lock_path(root, tid), timeout=lock_timeout):
        fresh = _default_repair_state(tid, eff_max)
        if reason:
            fresh["reset_reason"] = reason
        out_path = repair_state_path(root, tid)
        atomic_write_text(out_path, json.dumps(fresh, ensure_ascii=False, indent=2) + "\n")
    record_event(root, "breaker_reset", task_id=tid, details={"reason": reason or "manual reset"})
    return fresh


def load_entries(root: Path) -> list[dict[str, Any]]:
    path = root / LEDGER_REL
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict) and "conversation_id" in obj and "step_index" in obj:
                rows.append(obj)
        except ValueError:
            continue
    return rows


def ingest_transcript(
    root: Path,
    *,
    transcript_path: Path,
    conversation_id: str,
    model_hint: str = "",
    explicit_task: str | None = None,
    explicit_role: str | None = None,
) -> dict[str, Any]:
    """Idempotently append unseen (conversation_id, step_index) token rows."""
    if not transcript_path.is_file():
        return {"added": 0, "skipped": 0, "task_id": "unassigned"}

    tagged_prompt = ""
    by_step: dict[int, dict[str, Any]] = {}
    dup_skipped = 0
    for line in transcript_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            item = json.loads(s)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        itype = str(item.get("type") or "")
        if itype in {"USER_INPUT", "SYSTEM_MESSAGE"} and not tagged_prompt:
            content = item.get("content", "")
            text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=True)
            if TASK_TAG_RE.search(text):
                tagged_prompt = text
        elif itype == "PLANNER_RESPONSE" and "input_tokens" in item:
            try:
                step_idx = _parse_nonneg_int(item.get("step_index"))
                inp = _parse_nonneg_int(item.get("input_tokens"))
                crd = _parse_nonneg_int(item.get("cache_read_tokens"), default=0)
                out_tok = _parse_nonneg_int(item.get("output_tokens"), default=0)
            except (TypeError, ValueError):
                dup_skipped += 1
                continue
            status_val = str(item.get("status") or "DONE").upper()
            row_data = {
                "step_index": step_idx,
                "ts": str(item.get("created_at") or datetime.now(timezone.utc).isoformat()),
                "model": str(item.get("model") or model_hint or "unknown"),
                "input_tokens": inp,
                "cache_read_tokens": crd,
                "output_tokens": out_tok,
                "_status": status_val,
            }
            if step_idx in by_step:
                dup_skipped += 1
                prev = by_step[step_idx]
                if prev["_status"] != "DONE" or status_val == "DONE":
                    by_step[step_idx] = row_data
            else:
                by_step[step_idx] = row_data

    steps = [{k: v for k, v in st.items() if k != "_status"} for _, st in sorted(by_step.items())]
    if not steps:
        return {"added": 0, "skipped": dup_skipped, "task_id": explicit_task or "unassigned"}

    m = TASK_TAG_RE.search(tagged_prompt) if tagged_prompt else None
    active = read_active_task(root)
    task_id = explicit_task or (m.group(1) if m else None) or (active["task_id"] if active else "unassigned")
    role = (explicit_role or (m.group(2) if m and m.group(2) else None) or (active.get("role") if active else None) or "main").lower()

    seen = {(str(e["conversation_id"]), int(e["step_index"])) for e in load_entries(root)}
    new_rows = []
    skipped = dup_skipped
    for st in steps:
        key = (conversation_id, st["step_index"])
        if key in seen or st["step_index"] < 0:
            skipped += 1
            continue
        seen.add(key)
        new_rows.append({"conversation_id": conversation_id, "task_id": task_id, "role": role, **st})

    if new_rows:
        out = root / LEDGER_REL
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("a", encoding="utf-8") as fh:
            for row in new_rows:
                fh.write(json.dumps(row, ensure_ascii=True) + "\n")
    return {"added": len(new_rows), "skipped": skipped, "task_id": task_id, "role": role}


def _fmt(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.2f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}k"
    return str(n)


def summarize(entries: list[dict[str, Any]], *, warn_ctx: int = 150_000, critical_ctx: int = 180_000) -> str:
    if not entries:
        return "No telemetry entries recorded."
    deduped: list[dict[str, Any]] = []
    seen_steps: set[tuple[str, int]] = set()
    for row in entries:
        cid = str(row.get("conversation_id") or "")
        step_raw = row.get("step_index")
        if cid and isinstance(step_raw, int) and not isinstance(step_raw, bool):
            key = (cid, step_raw)
            if key in seen_steps:
                continue
            seen_steps.add(key)
        deduped.append(row)

    by_task: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"turns": 0, "in": 0, "cache": 0, "out": 0, "max_ctx": 0, "sessions": set()}
    )
    for row in deduped:
        b = by_task[str(row.get("task_id") or "unassigned")]
        inp = int(row.get("input_tokens", 0))
        crd = int(row.get("cache_read_tokens", 0))
        b["turns"] += 1
        b["in"] += inp
        b["cache"] += crd
        b["out"] += int(row.get("output_tokens", 0))
        b["max_ctx"] = max(b["max_ctx"], inp + crd)
        b["sessions"].add(str(row.get("conversation_id", "")))

    lines = ["TASK           TURNS  SESS  MAX_CTX  IN(NEW)  CACHE_RD  HIT%   OUT     ALERT"]
    lines.append("-------------  -----  ----  -------  -------  --------  -----  ------  --------")
    for tid, b in sorted(by_task.items()):
        tot = b["in"] + b["cache"]
        hit = (b["cache"] / tot * 100.0) if tot else 0.0
        alert = "HIGH_CTX" if b["max_ctx"] >= critical_ctx else ("WARN_CTX" if b["max_ctx"] >= warn_ctx else "-")
        lines.append(
            f"{tid:<13}  {b['turns']:<5}  {len(b['sessions']):<4}  {_fmt(b['max_ctx']):<7}  "
            f"{_fmt(b['in']):<7}  {_fmt(b['cache']):<8}  {hit:>4.1f}%  {_fmt(b['out']):<6}  {alert}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("summary")
    p_start = sub.add_parser("start")
    p_start.add_argument("task_id")
    p_start.add_argument("--role", default="main")
    sub.add_parser("stop")

    p_budget = sub.add_parser("budget")
    p_budget.add_argument("transcript_path", type=Path)
    p_budget.add_argument("--json", action="store_true")

    p_rec = sub.add_parser("record-repair")
    p_rec.add_argument("task_id")
    p_rec.add_argument("--error", required=True)
    p_rec.add_argument("--signature", default="")
    p_rec.add_argument("--max-attempts", type=int, default=None)
    p_rec.add_argument("--json", action="store_true")

    p_rst = sub.add_parser("repair-status")
    p_rst.add_argument("task_id")
    p_rst.add_argument("--json", action="store_true")

    p_reset = sub.add_parser("reset-repair")
    p_reset.add_argument("task_id")
    p_reset.add_argument("--reason", default="")
    p_reset.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    budget_cfg = load_config(args.root).get("budget") or {}
    warn_ctx = int(budget_cfg.get("warnCtxTokens", 150_000))
    warn_turns = int(budget_cfg.get("warnTurns", 38))
    critical_ctx = int(budget_cfg.get("criticalCtxTokens", 180_000))
    max_turns = int(budget_cfg.get("maxTurns", 45))

    try:
        if args.cmd == "start":
            set_active_task(args.root, args.task_id, args.role)
            print(f"Started telemetry marker: {args.task_id} ({args.role})")
            return 0
        if args.cmd == "stop":
            clear_active_task(args.root)
            print("Cleared telemetry marker.")
            return 0
        if args.cmd == "budget":
            info = inspect_transcript_budget(
                args.transcript_path,
                warn_ctx=warn_ctx,
                warn_turns=warn_turns,
                critical_ctx=critical_ctx,
                max_turns=max_turns,
            )
            if args.json:
                print(json.dumps(info, ensure_ascii=False, indent=2))
            else:
                print(f"budget={info['status']} turns={info['turns']} ctx={info['ctx_tokens']} reason={info['reason'] or 'ok'}")
            return 0
        if args.cmd == "record-repair":
            res = record_repair_attempt(
                args.root,
                args.task_id,
                args.error,
                max_attempts=args.max_attempts,
                signature=args.signature or None,
            )
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(f"{res['task_id']} count={res['count']}/{res['max_attempts']} tripped={res['tripped']} sig={res['signature']}")
            return 0
        if args.cmd == "repair-status":
            st = inspect_repair_breaker(args.root, args.task_id)
            if args.json:
                print(json.dumps(st, ensure_ascii=False, indent=2))
            else:
                print(f"{st['task_id']} tripped={st['tripped']} count={st['max_count']}/{st['max_attempts']} reason={st['reason'] or 'ok'}")
            return 0
        if args.cmd == "reset-repair":
            st = reset_repair_state(args.root, args.task_id, reason=args.reason)
            if args.json:
                print(json.dumps(st, ensure_ascii=False, indent=2))
            else:
                print(f"Reset repair breaker for {args.task_id}")
            return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(summarize(load_entries(args.root), warn_ctx=warn_ctx, critical_ctx=critical_ctx))
    return 0


if __name__ == "__main__":
    sys.exit(main())
