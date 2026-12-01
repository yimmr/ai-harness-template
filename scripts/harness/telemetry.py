"""Token telemetry ledger, O(1) transcript budget scanner, persistent repair counter, and active marker state."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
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

TASK_TAG_RE = re.compile(r"\[TASK:([A-Za-z0-9][A-Za-z0-9_.-]{0,127})\](?:\s*\[ROLE:([A-Za-z0-9_-]+)\])?")
ROLE_TAG_RE = re.compile(r"\[ROLE:([A-Za-z0-9_-]+)\]")
LEDGER_REL = Path(".cache") / "telemetry" / "ledger.jsonl"
EVENTS_REL = Path(".cache") / "telemetry" / "events.jsonl"
ACTIVE_REL = Path(".cache") / "telemetry" / "active-task.json"
SESSION_MAP_REL = Path(".cache") / "telemetry" / "session-map.json"
SESSION_MAP_LOCK_REL = Path(".cache") / "telemetry" / "session-map.lock"
TOKEN_LEDGER_LOCK_REL = Path(".cache") / "telemetry" / "token-ledger.lock"
EVENTS_LOCK_REL = Path(".cache") / "telemetry" / "events.lock"
RUNS_REL = Path(".cache") / "harness" / "runs"
TASKS_REL = Path(".ai") / "tasks.json"
ARCHIVE_REL = Path(".ai") / "archive" / "tasks-done.jsonl"

DORA_EVENT_TYPES = frozenset({
    "gate_pass",
    "gate_fail",
    "repair_attempt",
    "breaker_trip",
    "review_return",
    "task_completed",
    "escaped_defect",
})
KNOWN_EVENT_TYPES = DORA_EVENT_TYPES | frozenset({"breaker_reset", "review_pass"})
VALID_GROUP_BY = frozenset({"task", "domain", "risk", "all"})
ROOT_CAUSES = (
    "spec_gap",
    "contract_gap",
    "env_issue",
    "context_rot",
    "impl_bug",
    "gate_gap",
    "eval_blindspot",
    "review_miss",
)
VALID_ROOT_CAUSES = frozenset(ROOT_CAUSES)
VALID_FAILURE_STAGES = frozenset({"gate", "review", "repair"})
ROOT_CAUSE_RECOMMENDATIONS: dict[str, str] = {
    "spec_gap": "Tighten task Spec boundaries/negative constraints before implementation",
    "contract_gap": "Lock schema/API contract first and regenerate bindings + contract fixtures",
    "env_issue": "Harden doctor/Devbox toolchain checks and deterministic env configuration",
    "context_rot": "Enforce brief.py focused loading, 150k/180k handoff, and smaller slices",
    "impl_bug": "Add targeted regression tests before patching implementation logic",
    "gate_gap": "Extend verify_router.py / Semgrep deterministic completion gate checks",
    "eval_blindspot": "Add adversarial offline eval cases in evals/suites/ to close blindspot",
    "review_miss": "Update isolated Reviewer checklist and review-packet diff coverage",
}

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


def _redact_obj(val: Any) -> Any:
    if isinstance(val, str):
        return _redact_secrets(val)
    if isinstance(val, dict):
        return {k: _redact_obj(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_redact_obj(v) for v in val]
    return val


def _parse_iso_dt(val: Any) -> datetime | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s or ("T" not in s and " " not in s):
        return None
    norm = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_task_and_role_tags(text: str) -> tuple[str | None, str | None]:
    if not text:
        return None, None
    m = TASK_TAG_RE.search(text)
    if not m:
        return None, None
    task_id = m.group(1)
    role = m.group(2)
    if not role:
        rm = ROLE_TAG_RE.search(text)
        if rm:
            role = rm.group(1)
    return task_id, (role.lower() if role else None)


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


def _read_session_map_unlocked(root: Path) -> dict[str, dict[str, Any]]:
    path = root / SESSION_MAP_REL
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    raw_convs = data.get("conversations") if isinstance(data, dict) else None
    if not isinstance(raw_convs, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for cid, entry in raw_convs.items():
        if isinstance(cid, str) and cid.strip() and isinstance(entry, dict) and entry.get("task_id"):
            out[cid] = dict(entry)
    return out


def load_session_map(root: Path) -> dict[str, dict[str, Any]]:
    """Load persisted conversation_id -> {task_id, role, source, updated_at} map."""
    return _read_session_map_unlocked(root)


def _write_session_map_entry_unlocked(
    root: Path,
    conversation_id: str,
    task_id: str,
    role: str,
    *,
    source: str,
) -> dict[str, Any]:
    convs = _read_session_map_unlocked(root)
    entry = {
        "task_id": task_id,
        "role": role,
        "source": source,
        "updated_at": _utc_now_iso(),
    }
    convs[conversation_id] = entry
    payload = {
        "schema_version": 1,
        "updated_at": _utc_now_iso(),
        "conversations": convs,
    }
    atomic_write_text(root / SESSION_MAP_REL, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return entry


def register_conversation(
    root: Path,
    conversation_id: str,
    task_id: str,
    role: str = "main",
    *,
    source: str = "explicit",
    lock_timeout: float = 10.0,
) -> dict[str, Any]:
    """Bind a conversation_id to a specific task_id and role for parallel L3 attribution."""
    cid = str(conversation_id or "").strip()
    if not cid:
        raise ValueError("conversation_id must be non-empty")
    tid = _validate_task_id(task_id)
    eff_role = str(role or "main").strip().lower() or "main"
    with acquire_lock(root / SESSION_MAP_LOCK_REL, timeout=lock_timeout):
        return _write_session_map_entry_unlocked(root, cid, tid, eff_role, source=source)


def resolve_conversation_attribution(
    root: Path,
    conversation_id: str,
    *,
    explicit_task: str | None = None,
    explicit_role: str | None = None,
    tag_task: str | None = None,
    tag_role: str | None = None,
    session_map: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str, str]:
    """Resolve (task_id, role, source) prioritizing explicit -> [TASK:][ROLE:] -> session_map -> active_task."""
    smap = session_map if session_map is not None else _read_session_map_unlocked(root)
    mapped = smap.get(conversation_id) if conversation_id else None
    active = read_active_task(root)

    exp_t = str(explicit_task).strip() if explicit_task else ""
    exp_r = str(explicit_role).strip().lower() if explicit_role else ""
    t_task = str(tag_task).strip() if tag_task else ""
    t_role = str(tag_role).strip().lower() if tag_role else ""

    if exp_t:
        task_id = exp_t
        source = "explicit"
    elif t_task:
        task_id = t_task
        source = "transcript_tag"
    elif mapped and mapped.get("task_id"):
        task_id = str(mapped["task_id"])
        source = "session_map"
    elif active and active.get("task_id"):
        task_id = str(active["task_id"])
        source = "active_task"
    else:
        task_id = "unassigned"
        source = "unassigned"

    mapped_role = str(mapped.get("role") or "").lower() if (mapped and mapped.get("task_id") == task_id) else ""
    active_role = str(active.get("role") or "").lower() if (active and active.get("task_id") == task_id) else ""
    role = exp_r or t_role or mapped_role or active_role or "main"
    return task_id, role, source


def validate_root_cause(root_cause: str) -> str:
    """Validate and normalize one of the 8 canonical root-cause classes."""
    rc = str(root_cause or "").strip().lower()
    if rc not in VALID_ROOT_CAUSES:
        raise ValueError(f"Invalid root_cause {root_cause!r}; expected one of: {', '.join(ROOT_CAUSES)}")
    return rc


def record_event(
    root: Path,
    event_type: str,
    *,
    task_id: str | None = None,
    details: dict[str, Any] | None = None,
    root_cause: str | None = None,
    lock_timeout: float = 10.0,
) -> Path:
    """Append a structured harness telemetry event to .cache/telemetry/events.jsonl."""
    active = read_active_task(root)
    eff_task = task_id or (str(active["task_id"]) if active else "unassigned")
    eff_details = dict(details) if details else {}
    if root_cause is not None:
        eff_details["root_cause"] = validate_root_cause(root_cause)
    elif "root_cause" in eff_details and eff_details["root_cause"] is not None:
        eff_details["root_cause"] = validate_root_cause(str(eff_details["root_cause"]))

    row: dict[str, Any] = {
        "ts": _utc_now_iso(),
        "event": str(event_type),
        "task_id": eff_task,
    }
    if eff_details:
        row["details"] = _redact_obj(eff_details)
    out = root / EVENTS_REL
    out.parent.mkdir(parents=True, exist_ok=True)
    with acquire_lock(root / EVENTS_LOCK_REL, timeout=lock_timeout):
        with out.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return out


def record_defect(
    root: Path,
    task_id: str,
    *,
    category: str = "",
    root_cause: str | None = None,
    note: str = "",
    severity: str = "",
    commit_sha: str = "",
    domain: str = "",
    risk_level: str = "",
) -> dict[str, Any]:
    """Record an escaped_defect event linked to task_id and optional 8-class root_cause."""
    tid = _validate_task_id(task_id)
    eff_rc: str | None = None
    if root_cause is not None:
        eff_rc = validate_root_cause(root_cause)
    cat = str(category or "").strip()
    if not cat and eff_rc:
        cat = eff_rc
    if not cat:
        raise ValueError("defect category or root_cause must be non-empty")
    if eff_rc is None and cat.lower() in VALID_ROOT_CAUSES:
        eff_rc = cat.lower()
    clean_note = _redact_secrets(str(note or "").strip())

    final_path = root / RUNS_REL / tid / "final.json"
    final_rel: str | None = None
    eff_commit = str(commit_sha or "").strip()
    eff_risk = str(risk_level or "").strip()
    if final_path.is_file():
        final_rel = final_path.relative_to(root).as_posix()
        try:
            fdata = json.loads(final_path.read_text(encoding="utf-8-sig"))
            if isinstance(fdata, dict):
                eff_commit = eff_commit or str(fdata.get("commit_sha") or "").strip()
                eff_risk = eff_risk or str(fdata.get("risk_level") or "").strip()
        except (OSError, ValueError):
            pass

    details: dict[str, Any] = {"category": cat, "note": clean_note}
    if eff_rc:
        details["root_cause"] = eff_rc
    if severity.strip():
        details["severity"] = severity.strip()
    if domain.strip():
        details["domain"] = domain.strip()
    if eff_risk:
        details["risk_level"] = eff_risk
    if eff_commit:
        details["commit_sha"] = eff_commit
    if final_rel:
        details["final_evidence_path"] = final_rel

    events_path = record_event(root, "escaped_defect", task_id=tid, details=details)
    res: dict[str, Any] = {
        "ok": True,
        "task_id": tid,
        "event": "escaped_defect",
        "category": cat,
        "note": clean_note,
        "events_path": events_path.relative_to(root).as_posix(),
        "final_evidence_path": final_rel,
    }
    if eff_rc:
        res["root_cause"] = eff_rc
    return res


def record_failure(
    root: Path,
    task_id: str,
    *,
    stage: str = "gate",
    root_cause: str,
    note: str = "",
    domain: str = "",
    risk_level: str = "",
    verdict: str = "FAIL",
    findings: int = 0,
) -> dict[str, Any]:
    """Record a gate/review/repair failure tagged with one of the 8 canonical root causes."""
    tid = _validate_task_id(task_id)
    eff_stage = str(stage or "").strip().lower()
    if eff_stage not in VALID_FAILURE_STAGES:
        raise ValueError(f"Invalid failure stage {stage!r}; expected one of: {', '.join(sorted(VALID_FAILURE_STAGES))}")
    eff_rc = validate_root_cause(root_cause)
    clean_note = _redact_secrets(str(note or "").strip())

    event_map = {"gate": "gate_fail", "review": "review_return", "repair": "repair_attempt"}
    event_type = event_map[eff_stage]
    details: dict[str, Any] = {
        "stage": eff_stage,
        "root_cause": eff_rc,
        "note": clean_note,
    }
    if domain.strip():
        details["domain"] = domain.strip()
        details["domains"] = [domain.strip()]
    if risk_level.strip():
        details["risk_level"] = risk_level.strip()
    if eff_stage == "review":
        details["verdict"] = str(verdict or "FAIL").strip().upper() or "FAIL"
        details["findings"] = max(0, int(findings))

    events_path = record_event(root, event_type, task_id=tid, details=details)
    return {
        "ok": True,
        "task_id": tid,
        "event": event_type,
        "stage": eff_stage,
        "root_cause": eff_rc,
        "note": clean_note,
        "events_path": events_path.relative_to(root).as_posix(),
    }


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
        return {"added": 0, "skipped": 0, "task_id": explicit_task or "unassigned", "role": (explicit_role or "main").lower()}

    tag_task: str | None = None
    tag_role: str | None = None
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
        if itype in {"USER_INPUT", "SYSTEM_MESSAGE"} and not tag_task:
            content = item.get("content", "")
            text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=True)
            t_id, t_role = _extract_task_and_role_tags(text)
            if t_id:
                tag_task = t_id
                tag_role = t_role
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

    with acquire_lock(root / TOKEN_LEDGER_LOCK_REL):
        with acquire_lock(root / SESSION_MAP_LOCK_REL):
            smap = _read_session_map_unlocked(root)
            task_id, role, attr_source = resolve_conversation_attribution(
                root,
                conversation_id,
                explicit_task=explicit_task,
                explicit_role=explicit_role,
                tag_task=tag_task,
                tag_role=tag_role,
                session_map=smap,
            )
            if conversation_id and attr_source in {"explicit", "transcript_tag"} and task_id != "unassigned":
                _write_session_map_entry_unlocked(root, conversation_id, task_id, role, source=attr_source)

        if not steps:
            return {
                "added": 0,
                "skipped": dup_skipped,
                "task_id": task_id,
                "role": role,
                "attribution_source": attr_source,
            }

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

    return {
        "added": len(new_rows),
        "skipped": skipped,
        "task_id": task_id,
        "role": role,
        "attribution_source": attr_source,
    }


def _is_valid_rate(val: Any) -> bool:
    return (not isinstance(val, bool)) and isinstance(val, (int, float)) and math.isfinite(float(val)) and float(val) >= 0.0


def load_model_pricing(root: Path | None = None, config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Load optional versioned modelPricing table from harness.config.json."""
    cfg = config if config is not None else (load_config(root) if root is not None else {})
    raw_pricing = cfg.get("modelPricing") if isinstance(cfg, dict) else None
    if not isinstance(raw_pricing, dict):
        return {"version": None, "effective_date": None, "currency": "USD", "models": {}, "models_lower": {}}

    raw_models = raw_pricing.get("models")
    models: dict[str, dict[str, float | None]] = {}
    models_lower: dict[str, dict[str, float | None]] = {}
    if isinstance(raw_models, dict):
        for name, spec in raw_models.items():
            mname = str(name or "").strip()
            if not mname or not isinstance(spec, dict):
                continue
            inp = spec.get("inputPer1M", spec.get("input_per_1m"))
            out = spec.get("outputPer1M", spec.get("output_per_1m"))
            has_crd = ("cacheReadPer1M" in spec) or ("cache_read_per_1m" in spec)
            crd = spec.get("cacheReadPer1M", spec.get("cache_read_per_1m"))
            if not (_is_valid_rate(inp) and _is_valid_rate(out)):
                continue
            if has_crd and not _is_valid_rate(crd):
                continue
            normalized = {
                "inputPer1M": float(inp),
                "cacheReadPer1M": float(crd) if has_crd else None,
                "outputPer1M": float(out),
            }
            models[mname] = normalized
            models_lower[mname.lower()] = normalized

    return {
        "version": raw_pricing.get("version"),
        "effective_date": raw_pricing.get("effectiveDate") or raw_pricing.get("effective_date"),
        "currency": str(raw_pricing.get("currency") or "USD"),
        "models": models,
        "models_lower": models_lower,
    }


def estimate_entry_cost(entry: dict[str, Any], pricing: dict[str, Any]) -> float | None:
    """Return USD cost for a single token row, or None when pricing is unknown (never $0)."""
    model_name = str(entry.get("model") or "").strip()
    if not model_name or model_name.lower() == "unknown":
        return None
    models = pricing.get("models") or {}
    models_lower = pricing.get("models_lower") or {}
    rates = models.get(model_name) or models_lower.get(model_name.lower())
    if not isinstance(rates, dict):
        return None

    inp = int(entry.get("input_tokens") or 0)
    crd = int(entry.get("cache_read_tokens") or 0)
    out = int(entry.get("output_tokens") or 0)
    crd_rate = rates.get("cacheReadPer1M")
    if crd > 0 and crd_rate is None:
        return None
    eff_crd_rate = float(crd_rate) if crd_rate is not None else 0.0
    return (inp * float(rates["inputPer1M"]) + crd * eff_crd_rate + out * float(rates["outputPer1M"])) / 1_000_000.0


def estimate_entries_cost(entries: list[dict[str, Any]], pricing: dict[str, Any]) -> float | str:
    """Return total USD cost across entries, or 'UNKNOWN' if empty or any entry lacks known pricing."""
    if not entries:
        return "UNKNOWN"
    total = 0.0
    for row in entries:
        c = estimate_entry_cost(row, pricing)
        if c is None:
            return "UNKNOWN"
        total += c
    return round(total, 6)


def _fmt(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.2f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}k"
    return str(n)


def _fmt_pct(val: float | None) -> str:
    return f"{val:.1f}%" if val is not None else "N/A"


def _fmt_cost(val: float | str) -> str:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return f"${float(val):.4f}"
    return "UNKNOWN"


def _fmt_duration(seconds: float | None) -> str:
    if seconds is None:
        return "N/A"
    s = max(0.0, float(seconds))
    if s < 60.0:
        return f"{s:.0f}s"
    if s < 3600.0:
        return f"{s / 60.0:.1f}m"
    return f"{s / 3600.0:.2f}h"


def _domains_for_boundaries(boundaries: list[str], config: dict[str, Any]) -> list[str]:
    domains_cfg = config.get("domains") if isinstance(config, dict) else None
    if not isinstance(domains_cfg, dict) or not boundaries:
        return []
    matched: list[str] = []
    for dname, dcfg in domains_cfg.items():
        if not isinstance(dcfg, dict):
            continue
        prefixes = [str(p).replace("\\", "/") for p in (dcfg.get("prefixes") or []) if p]
        exact = {str(e).replace("\\", "/") for e in (dcfg.get("exact") or []) if e}
        hit = False
        for raw_b in boundaries:
            b = str(raw_b or "").replace("\\", "/").lstrip("./")
            if not b:
                continue
            if b in exact or any(b.startswith(p) or p.startswith(b.rstrip("/") + "/") for p in prefixes):
                hit = True
                break
        if hit:
            matched.append(str(dname))
    return sorted(set(matched))


def _load_task_metadata(root: Path | None, config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if root is None:
        return {}
    meta: dict[str, dict[str, Any]] = {}

    def ingest_record(rec: dict[str, Any]) -> None:
        tid = str(rec.get("id") or "").strip()
        if not tid:
            return
        cur = dict(meta.get(tid) or {})
        cur.update(rec)
        if not cur.get("domains"):
            bounds = [str(b) for b in (cur.get("boundaries") or []) if b]
            inferred = _domains_for_boundaries(bounds, config)
            if inferred:
                cur["domains"] = inferred
        meta[tid] = cur

    arch_path = root / ARCHIVE_REL
    if arch_path.is_file():
        try:
            for line in arch_path.read_text(encoding="utf-8-sig").splitlines():
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    ingest_record(obj)
        except OSError:
            pass

    tasks_path = root / TASKS_REL
    if tasks_path.is_file():
        try:
            doc = json.loads(tasks_path.read_text(encoding="utf-8-sig"))
            if isinstance(doc, dict) and isinstance(doc.get("tasks"), list):
                for rec in doc["tasks"]:
                    if isinstance(rec, dict):
                        ingest_record(rec)
        except (OSError, ValueError):
            pass
    return meta


def _load_run_artifacts(root: Path | None, task_id: str) -> dict[str, Any]:
    if root is None:
        return {"run_dir": None, "final_path": None, "artifacts": {}}
    run_dir = root / RUNS_REL / task_id
    if not run_dir.is_dir():
        return {"run_dir": None, "final_path": None, "artifacts": {}}
    artifacts: dict[str, dict[str, Any]] = {}
    for kind in ("task", "gate", "review", "final"):
        fpath = run_dir / f"{kind}.json"
        if fpath.is_file():
            try:
                data = json.loads(fpath.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict):
                    artifacts[kind] = data
            except (OSError, ValueError):
                pass
    final_file = run_dir / "final.json"
    return {
        "run_dir": run_dir.relative_to(root).as_posix(),
        "final_path": final_file.relative_to(root).as_posix() if final_file.is_file() else None,
        "artifacts": artifacts,
    }


def _dedupe_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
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
    return deduped


def _aggregate_group(group_name: str, rows: list[dict[str, Any]], *, warn_ctx: int, critical_ctx: int) -> dict[str, Any]:
    turns = sum(int(r["turns"]) for r in rows)
    sessions_set: set[str] = set()
    for r in rows:
        sessions_set.update(r.get("_sessions") or set())
    sessions = len(sessions_set) if sessions_set else sum(int(r["sessions"]) for r in rows)
    max_ctx = max((int(r["max_ctx"]) for r in rows), default=0)
    in_tok = sum(int(r["in_tokens"]) for r in rows)
    crd_tok = sum(int(r["cache_read_tokens"]) for r in rows)
    out_tok = sum(int(r["out_tokens"]) for r in rows)
    tot_in = in_tok + crd_tok
    hit_pct = round((crd_tok / tot_in * 100.0), 2) if tot_in else 0.0

    fp_rows = [r for r in rows if r["first_pass"] is not None]
    first_pass_pct = round((sum(1 for r in fp_rows if r["first_pass"]) / len(fp_rows) * 100.0), 2) if fp_rows else None

    repairs = sum(int(r["repairs"]) for r in rows)
    breakers = sum(int(r["breakers"]) for r in rows)
    rev_returns = sum(int(r["_review_returns"]) for r in rows)
    rev_total = sum(int(r["_total_reviews"]) for r in rows)
    review_return_pct = round((rev_returns / rev_total * 100.0), 2) if rev_total > 0 else None

    if not rows or any(r["est_cost"] == "UNKNOWN" for r in rows):
        est_cost: float | str = "UNKNOWN"
    else:
        est_cost = round(sum(float(r["est_cost"]) for r in rows), 6)

    defects = sum(int(r["defects"]) for r in rows)
    ct_vals = [float(r["cycle_time_seconds"]) for r in rows if r["cycle_time_seconds"] is not None]
    cycle_time_seconds = round(sum(ct_vals) / len(ct_vals), 2) if ct_vals else None
    alert = "HIGH_CTX" if max_ctx >= critical_ctx else ("WARN_CTX" if max_ctx >= warn_ctx else "-")
    final_paths = sorted({str(r["final_evidence_path"]) for r in rows if r.get("final_evidence_path")})

    return {
        "group": group_name,
        "tasks": len(rows),
        "task_ids": sorted(str(r["task_id"]) for r in rows),
        "turns": turns,
        "sessions": sessions,
        "max_ctx": max_ctx,
        "in_tokens": in_tok,
        "cache_read_tokens": crd_tok,
        "hit_pct": hit_pct,
        "out_tokens": out_tok,
        "first_pass_pct": first_pass_pct,
        "repairs": repairs,
        "breakers": breakers,
        "review_return_pct": review_return_pct,
        "est_cost": est_cost,
        "est_cost_display": _fmt_cost(est_cost),
        "defects": defects,
        "cycle_time_seconds": cycle_time_seconds,
        "alert": alert,
        "final_evidence_paths": final_paths,
    }


def compute_dora_summary(
    root: Path | None = None,
    *,
    entries: list[dict[str, Any]] | None = None,
    events: list[dict[str, Any]] | None = None,
    pricing: dict[str, Any] | None = None,
    warn_ctx: int = 150_000,
    critical_ctx: int = 180_000,
    task_filter: str | None = None,
) -> dict[str, Any]:
    """Compute per-task, per-domain, per-risk, and overall DORA + token/cost telemetry metrics."""
    config = load_config(root) if root is not None else {}
    eff_pricing = pricing if pricing is not None else load_model_pricing(root, config=config)
    raw_entries = entries if entries is not None else (load_entries(root) if root is not None else [])
    deduped = _dedupe_entries(raw_entries)
    raw_events = events if events is not None else (load_events(root) if root is not None else [])
    tasks_meta = _load_task_metadata(root, config)

    entries_by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in deduped:
        entries_by_task[str(row.get("task_id") or "unassigned")].append(row)

    events_by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in raw_events:
        events_by_task[str(ev.get("task_id") or "unassigned")].append(ev)

    task_ids: set[str] = set(entries_by_task.keys()) | set(events_by_task.keys())
    if root is not None and (root / RUNS_REL).is_dir():
        for run_dir in (root / RUNS_REL).iterdir():
            if run_dir.is_dir() and (run_dir / "final.json").is_file():
                task_ids.add(run_dir.name)

    if task_filter:
        tf = task_filter.strip()
        task_ids = {tid for tid in task_ids if tid == tf}

    by_task_rows: list[dict[str, Any]] = []
    for tid in sorted(task_ids):
        t_entries = entries_by_task.get(tid, [])
        t_events = events_by_task.get(tid, [])
        meta = tasks_meta.get(tid, {})
        run_info = _load_run_artifacts(root, tid)
        arts = run_info["artifacts"]
        final_art = arts.get("final") or {}
        gate_art = arts.get("gate") or {}
        review_art = arts.get("review") or {}
        task_art = arts.get("task") or {}
        final_telem = final_art.get("telemetry") if isinstance(final_art.get("telemetry"), dict) else {}

        in_tok = sum(int(r.get("input_tokens") or 0) for r in t_entries)
        crd_tok = sum(int(r.get("cache_read_tokens") or 0) for r in t_entries)
        out_tok = sum(int(r.get("output_tokens") or 0) for r in t_entries)
        max_ctx = max(((int(r.get("input_tokens") or 0) + int(r.get("cache_read_tokens") or 0)) for r in t_entries), default=0)
        sessions_set = {str(r.get("conversation_id") or "") for r in t_entries if str(r.get("conversation_id") or "")}
        tot_in = in_tok + crd_tok
        hit_pct = round((crd_tok / tot_in * 100.0), 2) if tot_in else 0.0
        est_cost = estimate_entries_cost(t_entries, eff_pricing)

        gate_pass = 0
        gate_fail = 0
        repair_events = 0
        breakers = 0
        review_returns = 0
        review_passes = 0
        defect_events = 0
        completed_events = 0
        ev_domains: list[str] = []
        ev_risk = ""
        ev_commit = ""
        ev_repair_max = 0
        ev_completed_dt: datetime | None = None
        all_dts: list[datetime] = []

        for ev in t_events:
            ename = str(ev.get("event") or "")
            det = ev.get("details") if isinstance(ev.get("details"), dict) else {}
            dt = _parse_iso_dt(ev.get("ts"))
            if dt is not None:
                all_dts.append(dt)
            if ename == "gate_pass":
                gate_pass += 1
            elif ename == "gate_fail":
                gate_fail += 1
            elif ename == "repair_attempt":
                repair_events += 1
            elif ename == "breaker_trip":
                breakers += 1
            elif ename == "review_return":
                review_returns += 1
            elif ename == "review_pass":
                review_passes += 1
            elif ename == "escaped_defect":
                defect_events += 1
            elif ename == "task_completed":
                completed_events += 1
                if dt is not None:
                    ev_completed_dt = dt
                ev_risk = ev_risk or str(det.get("risk_level") or "")
                ev_commit = ev_commit or str(det.get("commit_sha") or "")
                if isinstance(det.get("repair_attempts"), int):
                    ev_repair_max = max(ev_repair_max, int(det["repair_attempts"]))
            if isinstance(det.get("domains"), list):
                for d in det["domains"]:
                    ds = str(d or "").strip()
                    if ds and ds not in ev_domains:
                        ev_domains.append(ds)
            if isinstance(det.get("domain"), str) and det["domain"].strip():
                ds = det["domain"].strip()
                if ds not in ev_domains:
                    ev_domains.append(ds)
            if not ev_risk and isinstance(det.get("risk_level"), str) and det["risk_level"].strip():
                ev_risk = det["risk_level"].strip()

        for r in t_entries:
            dt = _parse_iso_dt(r.get("ts"))
            if dt is not None:
                all_dts.append(dt)

        repairs = max(
            repair_events,
            ev_repair_max,
            int(final_telem.get("repair_attempts") or 0),
        )
        defects = max(defect_events, int(final_telem.get("escaped_defects") or 0))

        risk_level = (
            ev_risk
            or str(final_art.get("risk_level") or "")
            or str(task_art.get("risk_level") or "")
            or str(meta.get("riskLevel") or "")
            or "UNKNOWN"
        )

        domains: list[str] = []
        for candidate_list in (ev_domains, gate_art.get("domains") or [], meta.get("domains") or []):
            if isinstance(candidate_list, list):
                for d in candidate_list:
                    ds = str(d or "").strip()
                    if ds and ds not in domains:
                        domains.append(ds)
        if not domains and isinstance(task_art.get("boundaries"), list):
            domains = _domains_for_boundaries([str(b) for b in task_art["boundaries"]], config)
        if not domains:
            domains = ["UNKNOWN"]

        # Review return calculation
        eff_review_passes = review_passes
        if eff_review_passes == 0:
            rv_status = str(review_art.get("status") or "").upper()
            rv_verdict = str(review_art.get("verdict") or "").upper()
            if rv_verdict in {"PASS", "NEEDS_HUMAN"} and rv_status != "NOT_APPLICABLE":
                eff_review_passes = 1
            elif completed_events > 0 and risk_level in {"L2", "L3"} and rv_status != "NOT_APPLICABLE":
                eff_review_passes = 1
        total_reviews = review_returns + eff_review_passes
        review_return_pct = round((review_returns / total_reviews * 100.0), 2) if total_reviews > 0 else None

        is_completed = bool(completed_events > 0 or final_art.get("status") == "PASS" or meta.get("status") == "DONE")
        has_eval_signal = bool((gate_pass + gate_fail) > 0 or is_completed or repairs > 0 or review_returns > 0 or breakers > 0)
        if has_eval_signal:
            fp = (gate_fail == 0) and (repairs == 0) and (review_returns == 0) and (breakers == 0)
            if final_telem.get("first_pass") is False:
                fp = False
            first_pass: bool | None = fp
            first_pass_pct: float | None = 100.0 if fp else 0.0
        else:
            first_pass = None
            first_pass_pct = None

        # Cycle Time calculation
        start_dt = (
            _parse_iso_dt(meta.get("startedAt"))
            or _parse_iso_dt(meta.get("claimedAt"))
            or _parse_iso_dt(task_art.get("created_at"))
            or (min(all_dts) if all_dts else None)
        )
        end_dt = (
            _parse_iso_dt(meta.get("completedAt"))
            or ev_completed_dt
            or (_parse_iso_dt(final_art.get("created_at")) if is_completed else None)
        )
        if start_dt is not None and end_dt is not None and end_dt >= start_dt:
            cycle_time_seconds: float | None = round((end_dt - start_dt).total_seconds(), 2)
        else:
            cycle_time_seconds = None

        alert = "HIGH_CTX" if max_ctx >= critical_ctx else ("WARN_CTX" if max_ctx >= warn_ctx else "-")
        commit_sha = (
            ev_commit
            or str(final_art.get("commit_sha") or "")
            or str(meta.get("commit") or "")
            or None
        )

        by_task_rows.append(
            {
                "task_id": tid,
                "turns": len(t_entries),
                "sessions": len(sessions_set) if sessions_set else (1 if t_entries else 0),
                "_sessions": sessions_set,
                "max_ctx": max_ctx,
                "in_tokens": in_tok,
                "cache_read_tokens": crd_tok,
                "hit_pct": hit_pct,
                "out_tokens": out_tok,
                "first_pass": first_pass,
                "first_pass_pct": first_pass_pct,
                "repairs": repairs,
                "breakers": breakers,
                "_review_returns": review_returns,
                "_total_reviews": total_reviews,
                "review_return_pct": review_return_pct,
                "est_cost": est_cost,
                "est_cost_display": _fmt_cost(est_cost),
                "defects": defects,
                "cycle_time_seconds": cycle_time_seconds,
                "alert": alert,
                "risk_level": risk_level,
                "domains": domains,
                "models": sorted({str(r.get("model") or "unknown") for r in t_entries}),
                "commit_sha": commit_sha,
                "run_dir": run_info["run_dir"],
                "final_evidence_path": run_info["final_path"],
            }
        )

    # Group by domain and risk
    domain_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    risk_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in by_task_rows:
        for d in row["domains"]:
            domain_buckets[d].append(row)
        risk_buckets[row["risk_level"]].append(row)

    by_domain = [
        _aggregate_group(d, domain_buckets[d], warn_ctx=warn_ctx, critical_ctx=critical_ctx)
        for d in sorted(domain_buckets.keys())
    ]
    by_risk = [
        _aggregate_group(rk, risk_buckets[rk], warn_ctx=warn_ctx, critical_ctx=critical_ctx)
        for rk in sorted(risk_buckets.keys())
    ]
    overall = _aggregate_group("ALL", by_task_rows, warn_ctx=warn_ctx, critical_ctx=critical_ctx)

    # Strip internal scratch keys from returned rows
    clean_tasks = [{k: v for k, v in r.items() if not k.startswith("_")} for r in by_task_rows]
    hotspots = compute_root_cause_hotspots(root=root, events=raw_events, task_filter=task_filter)
    return {
        "pricing": {
            "version": eff_pricing.get("version"),
            "effective_date": eff_pricing.get("effective_date"),
            "currency": eff_pricing.get("currency", "USD"),
        },
        "by_task": clean_tasks,
        "by_domain": by_domain,
        "by_risk": by_risk,
        "overall": overall,
        "root_cause_hotspots": hotspots,
    }


def compute_root_cause_hotspots(
    root: Path | None = None,
    *,
    events: list[dict[str, Any]] | None = None,
    threshold: int = 2,
    task_filter: str | None = None,
) -> dict[str, Any]:
    """Rank the 8 canonical root-cause classes across gate/review/repair/defect events."""
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise ValueError(f"threshold must be an integer >= 1 (got {threshold!r})")
    raw_events = events if events is not None else (load_events(root) if root is not None else [])
    tf = task_filter.strip() if task_filter else ""

    buckets: dict[str, dict[str, Any]] = {
        rc: {
            "count": 0,
            "by_event": defaultdict(int),
            "task_ids": set(),
            "domains": set(),
            "latest_ts": "",
            "notes": [],
        }
        for rc in ROOT_CAUSES
    }
    unclassified = 0
    unclassified_event_types = {"gate_fail", "review_return", "escaped_defect"}

    for ev in raw_events:
        if not isinstance(ev, dict):
            continue
        tid = str(ev.get("task_id") or "unassigned")
        if tf and tid != tf:
            continue
        ename = str(ev.get("event") or "")
        det = ev.get("details") if isinstance(ev.get("details"), dict) else {}

        raw_rc = str(det.get("root_cause") or "").strip().lower()
        if not raw_rc and ename == "escaped_defect":
            cat = str(det.get("category") or "").strip().lower()
            if cat in VALID_ROOT_CAUSES:
                raw_rc = cat

        if raw_rc in VALID_ROOT_CAUSES:
            b = buckets[raw_rc]
            b["count"] += 1
            b["by_event"][ename] += 1
            b["task_ids"].add(tid)
            if isinstance(det.get("domain"), str) and det["domain"].strip():
                b["domains"].add(det["domain"].strip())
            if isinstance(det.get("domains"), list):
                for d in det["domains"]:
                    ds = str(d or "").strip()
                    if ds:
                        b["domains"].add(ds)
            ts = str(ev.get("ts") or "")
            if ts > b["latest_ts"]:
                b["latest_ts"] = ts
            note = str(det.get("note") or "").strip()
            if note and note not in b["notes"] and len(b["notes"]) < 5:
                b["notes"].append(note)
        elif ename in unclassified_event_types:
            unclassified += 1

    ranked = sorted(
        ((rc, b) for rc, b in buckets.items() if b["count"] > 0),
        key=lambda item: (-item[1]["count"], item[0]),
    )
    hotspots: list[dict[str, Any]] = []
    for idx, (rc, b) in enumerate(ranked, start=1):
        cnt = int(b["count"])
        hotspots.append(
            {
                "rank": idx,
                "root_cause": rc,
                "count": cnt,
                "recurring": cnt >= threshold,
                "by_event": dict(sorted(b["by_event"].items())),
                "task_ids": sorted(b["task_ids"]),
                "domains": sorted(b["domains"]),
                "latest_ts": b["latest_ts"] or None,
                "notes": list(b["notes"]),
                "recommended_action": ROOT_CAUSE_RECOMMENDATIONS[rc],
            }
        )

    return {
        "threshold": threshold,
        "total_classified_failures": sum(b["count"] for b in buckets.values()),
        "unclassified_failures": unclassified,
        "recurring_classes": [h["root_cause"] for h in hotspots if h["recurring"]],
        "hotspots": hotspots,
        "counts_by_class": {rc: int(buckets[rc]["count"]) for rc in ROOT_CAUSES},
    }


def format_root_cause_hotspots(report: dict[str, Any]) -> str:
    """Format the 8-class root-cause hotspot ranking as a compact CLI table."""
    rows = report.get("hotspots") or []
    if not rows:
        return (
            f"No classified root-cause failures recorded "
            f"(unclassified={int(report.get('unclassified_failures') or 0)})."
        )
    lines = [
        "RANK  ROOT_CAUSE       COUNT  RECURRING  EVENTS                        TASKS               ACTION",
        "----  ---------------  -----  ---------  ----------------------------  ------------------  ----------------------------------------",
    ]
    for r in rows:
        ev_str = ", ".join(f"{k}:{v}" for k, v in (r.get("by_event") or {}).items()) or "-"
        tasks_str = ", ".join(r.get("task_ids") or []) or "-"
        if len(ev_str) > 28:
            ev_str = ev_str[:25] + "..."
        if len(tasks_str) > 18:
            tasks_str = tasks_str[:15] + "..."
        lines.append(
            f"{int(r['rank']):<4}  {str(r['root_cause']):<15}  {int(r['count']):<5}  "
            f"{('YES' if r.get('recurring') else 'no'):<9}  {ev_str:<28}  {tasks_str:<18}  "
            f"{str(r.get('recommended_action') or '-')}"
        )
    lines.append(
        f"\nTOTAL_CLASSIFIED={int(report.get('total_classified_failures') or 0)} "
        f"UNCLASSIFIED={int(report.get('unclassified_failures') or 0)} "
        f"RECURRING(>= {int(report.get('threshold') or 2)})={','.join(report.get('recurring_classes') or []) or 'none'}"
    )
    return "\n".join(lines)


def create_recurring_root_cause_tasks(
    root: Path,
    *,
    threshold: int = 2,
    events: list[dict[str, Any]] | None = None,
    hotspots_report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Create deduplicated L1 engineering-fix tasks in .ai/tasks.json for recurring root causes."""
    report = hotspots_report or compute_root_cause_hotspots(root, events=events, threshold=threshold)
    recurring = [h for h in (report.get("hotspots") or []) if h.get("recurring")]
    if not recurring:
        return []

    import task_ledger  # local import avoids circular dependency with task_ledger

    created: list[dict[str, Any]] = []
    with acquire_lock(root / task_ledger.LOCK_REL):
        doc = task_ledger.load_tasks_doc(root)
        existing_tasks = doc["tasks"]
        archived_rows = task_ledger._read_archive_rows(root)

        active_ids = {str(t.get("id") or "").lower() for t in existing_tasks if t.get("status") != "ABORTED"}
        archived_ids = {str(r.get("id") or "").lower() for r in archived_rows}
        existing_rc = {
            str(t.get("rootCause") or "").lower()
            for t in existing_tasks
            if t.get("source") == "root_cause_hotspot" and t.get("status") != "ABORTED"
        }

        for h in recurring:
            rc = str(h["root_cause"])
            tid = f"HARNESS-RC-{rc.upper().replace('_', '-')}"
            if tid.lower() in active_ids or tid.lower() in archived_ids or rc.lower() in existing_rc:
                continue
            action = str(h.get("recommended_action") or ROOT_CAUSE_RECOMMENDATIONS[rc])
            new_task: dict[str, Any] = {
                "id": tid,
                "title": f"L1 Harness Fix: remediate recurring {rc} ({h['count']}x)",
                "riskLevel": "L1",
                "status": "TODO",
                "deps": [],
                "boundaries": ["scripts/harness/", ".agents/"],
                "specPath": f".ai/specs/{tid}.md",
                "acceptance": f"{action}; root-cause regression test passes without prompt bloat.",
                "owner": None,
                "baseCommit": None,
                "specHash": None,
                "repairAttempts": 0,
                "source": "root_cause_hotspot",
                "rootCause": rc,
                "occurrences": int(h["count"]),
            }
            existing_tasks.append(new_task)
            created.append(new_task)
            active_ids.add(tid.lower())
            existing_rc.add(rc.lower())

        if created:
            task_ledger.save_tasks_doc(root, doc)
    return created


def _render_task_table(rows: list[dict[str, Any]]) -> list[str]:
    lines = [
        "TASK           TURNS  SESS  MAX_CTX  IN(NEW)  CACHE_RD  HIT%   OUT     First-Pass%  Repairs  Breakers  Review Return%  Est.Cost  Defects  Cycle Time  ALERT     FINAL_JSON",
        "-------------  -----  ----  -------  -------  --------  -----  ------  -----------  -------  --------  --------------  --------  -------  ----------  --------  ----------",
    ]
    for r in rows:
        lines.append(
            f"{str(r['task_id']):<13}  {int(r['turns']):<5}  {int(r['sessions']):<4}  {_fmt(int(r['max_ctx'])):<7}  "
            f"{_fmt(int(r['in_tokens'])):<7}  {_fmt(int(r['cache_read_tokens'])):<8}  {float(r['hit_pct']):>4.1f}%  "
            f"{_fmt(int(r['out_tokens'])):<6}  {_fmt_pct(r['first_pass_pct']):<11}  {int(r['repairs']):<7}  "
            f"{int(r['breakers']):<8}  {_fmt_pct(r['review_return_pct']):<14}  {str(r['est_cost_display']):<8}  "
            f"{int(r['defects']):<7}  {_fmt_duration(r['cycle_time_seconds']):<10}  {str(r['alert']):<8}  "
            f"{str(r.get('final_evidence_path') or '-')}"
        )
    return lines


def _render_group_table(label: str, rows: list[dict[str, Any]]) -> list[str]:
    lines = [
        f"{label:<13}  TASKS  TURNS  SESS  MAX_CTX  IN(NEW)  CACHE_RD  HIT%   OUT     First-Pass%  Repairs  Breakers  Review Return%  Est.Cost  Defects  Cycle Time  FINAL_JSON",
        "-------------  -----  -----  ----  -------  -------  --------  -----  ------  -----------  -------  --------  --------------  --------  -------  ----------  ----------",
    ]
    for r in rows:
        ev_list = r.get("final_evidence_paths") or []
        ev_str = ", ".join(ev_list) if ev_list else "-"
        lines.append(
            f"{str(r['group']):<13}  {int(r['tasks']):<5}  {int(r['turns']):<5}  {int(r['sessions']):<4}  {_fmt(int(r['max_ctx'])):<7}  "
            f"{_fmt(int(r['in_tokens'])):<7}  {_fmt(int(r['cache_read_tokens'])):<8}  {float(r['hit_pct']):>4.1f}%  "
            f"{_fmt(int(r['out_tokens'])):<6}  {_fmt_pct(r['first_pass_pct']):<11}  {int(r['repairs']):<7}  "
            f"{int(r['breakers']):<8}  {_fmt_pct(r['review_return_pct']):<14}  {str(r['est_cost_display']):<8}  "
            f"{int(r['defects']):<7}  {_fmt_duration(r['cycle_time_seconds']):<10}  {ev_str}"
        )
    return lines


def format_dora_summary(report: dict[str, Any], *, group_by: str = "task") -> str:
    mode = str(group_by or "task").strip().lower()
    if mode not in VALID_GROUP_BY:
        raise ValueError(f"Unsupported group_by: {group_by!r}; expected one of {sorted(VALID_GROUP_BY)}")
    tasks = report.get("by_task") or []
    if not tasks:
        return "No telemetry entries recorded."

    sections: list[str] = []
    if mode in {"task", "all"}:
        sections.extend(_render_task_table(tasks))
    if mode in {"domain", "all"}:
        if sections:
            sections.append("")
        sections.extend(_render_group_table("DOMAIN", report.get("by_domain") or []))
    if mode in {"risk", "all"}:
        if sections:
            sections.append("")
        sections.extend(_render_group_table("RISK", report.get("by_risk") or []))

    overall = report.get("overall") or {}
    sections.append(
        f"\nTOTAL: tasks={overall.get('tasks', 0)} turns={overall.get('turns', 0)} "
        f"First-Pass%={_fmt_pct(overall.get('first_pass_pct'))} Repairs={overall.get('repairs', 0)} "
        f"Breakers={overall.get('breakers', 0)} Review Return%={_fmt_pct(overall.get('review_return_pct'))} "
        f"Est.Cost={overall.get('est_cost_display', 'UNKNOWN')} Defects={overall.get('defects', 0)} "
        f"Cycle Time={_fmt_duration(overall.get('cycle_time_seconds'))}"
    )
    return "\n".join(sections)


def summarize(
    entries: list[dict[str, Any]],
    *,
    warn_ctx: int = 150_000,
    critical_ctx: int = 180_000,
    root: Path | None = None,
    events: list[dict[str, Any]] | None = None,
    group_by: str = "task",
    task_filter: str | None = None,
) -> str:
    if not entries and not events and root is None:
        return "No telemetry entries recorded."
    report = compute_dora_summary(
        root=root,
        entries=entries,
        events=events,
        warn_ctx=warn_ctx,
        critical_ctx=critical_ctx,
        task_filter=task_filter,
    )
    return format_dora_summary(report, group_by=group_by)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="cmd")

    p_sum = sub.add_parser("summary")
    p_sum.add_argument("--group-by", choices=sorted(VALID_GROUP_BY), default="task")
    p_sum.add_argument("--task", default="")
    p_sum.add_argument("--json", action="store_true")

    p_start = sub.add_parser("start")
    p_start.add_argument("task_id")
    p_start.add_argument("--role", default="main")
    p_start.add_argument("--conversation-id", default="")

    p_bind = sub.add_parser("bind-session")
    p_bind.add_argument("conversation_id")
    p_bind.add_argument("--task", required=True)
    p_bind.add_argument("--role", default="main")
    p_bind.add_argument("--json", action="store_true")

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

    p_def = sub.add_parser("record-defect")
    p_def.add_argument("task_pos", nargs="?", default="")
    p_def.add_argument("--task", default="")
    p_def.add_argument("--category", default="")
    p_def.add_argument("--root-cause", default=None)
    p_def.add_argument("--note", default="")
    p_def.add_argument("--severity", default="")
    p_def.add_argument("--domain", default="")
    p_def.add_argument("--risk", default="")
    p_def.add_argument("--commit", default="")
    p_def.add_argument("--json", action="store_true")

    p_fail = sub.add_parser("record-failure")
    p_fail.add_argument("task_pos", nargs="?", default="")
    p_fail.add_argument("--task", default="")
    p_fail.add_argument("--stage", default="gate")
    p_fail.add_argument("--root-cause", required=True)
    p_fail.add_argument("--note", default="")
    p_fail.add_argument("--domain", default="")
    p_fail.add_argument("--risk", default="")
    p_fail.add_argument("--verdict", default="FAIL")
    p_fail.add_argument("--findings", type=int, default=0)
    p_fail.add_argument("--json", action="store_true")

    p_hot = sub.add_parser("hotspots")
    p_hot.add_argument("--threshold", type=int, default=2)
    p_hot.add_argument("--task", default="")
    p_hot.add_argument("--create-tasks", action="store_true")
    p_hot.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    budget_cfg = load_config(args.root).get("budget") or {}
    warn_ctx = int(budget_cfg.get("warnCtxTokens", 150_000))
    warn_turns = int(budget_cfg.get("warnTurns", 38))
    critical_ctx = int(budget_cfg.get("criticalCtxTokens", 180_000))
    max_turns = int(budget_cfg.get("maxTurns", 45))

    try:
        if args.cmd == "start":
            set_active_task(args.root, args.task_id, args.role)
            if args.conversation_id.strip():
                register_conversation(args.root, args.conversation_id.strip(), args.task_id, args.role, source="start")
            print(f"Started telemetry marker: {args.task_id} ({args.role})")
            return 0
        if args.cmd == "bind-session":
            entry = register_conversation(args.root, args.conversation_id, args.task, args.role, source="bind-session")
            if args.json:
                print(json.dumps({"conversation_id": args.conversation_id, **entry}, ensure_ascii=False, indent=2))
            else:
                print(f"Bound session {args.conversation_id} -> {entry['task_id']} ({entry['role']})")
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
        if args.cmd == "record-defect":
            eff_task = (args.task or args.task_pos or "").strip()
            if not eff_task:
                raise ValueError("Missing required --task <ID> for record-defect")
            res = record_defect(
                args.root,
                eff_task,
                category=args.category,
                root_cause=args.root_cause,
                note=args.note,
                severity=args.severity,
                commit_sha=args.commit,
                domain=args.domain,
                risk_level=args.risk,
            )
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                rc_tag = f" root_cause={res['root_cause']}" if res.get("root_cause") else ""
                print(f"Recorded defect for {res['task_id']} [{res['category']}]{rc_tag}: {res['note'] or '-'}")
            return 0
        if args.cmd == "record-failure":
            eff_task = (args.task or args.task_pos or "").strip()
            if not eff_task:
                raise ValueError("Missing required --task <ID> for record-failure")
            res = record_failure(
                args.root,
                eff_task,
                stage=args.stage,
                root_cause=args.root_cause,
                note=args.note,
                domain=args.domain,
                risk_level=args.risk,
                verdict=args.verdict,
                findings=args.findings,
            )
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(f"Recorded {res['event']} for {res['task_id']} [{res['root_cause']}]: {res['note'] or '-'}")
            return 0
        if args.cmd == "hotspots":
            report = compute_root_cause_hotspots(
                args.root,
                threshold=args.threshold,
                task_filter=args.task.strip() or None,
            )
            created: list[dict[str, Any]] = []
            if args.create_tasks:
                created = create_recurring_root_cause_tasks(
                    args.root,
                    threshold=args.threshold,
                    hotspots_report=report,
                )
            if args.json:
                out_payload = dict(report)
                if args.create_tasks:
                    out_payload["created_tasks"] = created
                print(json.dumps(out_payload, ensure_ascii=False, indent=2))
            else:
                print(format_root_cause_hotspots(report))
                if created:
                    print(f"Created {len(created)} recurring root-cause task(s): {', '.join(t['id'] for t in created)}")
            return 0
        if args.cmd == "summary":
            report = compute_dora_summary(
                args.root,
                warn_ctx=warn_ctx,
                critical_ctx=critical_ctx,
                task_filter=args.task.strip() or None,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, indent=2))
            else:
                print(format_dora_summary(report, group_by=args.group_by))
            return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    report = compute_dora_summary(args.root, warn_ctx=warn_ctx, critical_ctx=critical_ctx)
    print(format_dora_summary(report, group_by="task"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
