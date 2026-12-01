"""Token telemetry ledger, O(1) transcript budget scanner, and active marker state."""
from __future__ import annotations

import argparse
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

from harness_common import DEFAULT_ROOT, atomic_write_text  # noqa: E402

TASK_TAG_RE = re.compile(r"\[TASK:([A-Za-z0-9_-]+)\](?:\[ROLE:([A-Za-z0-9_-]+)\])?")
LEDGER_REL = Path(".cache") / "telemetry" / "ledger.jsonl"
EVENTS_REL = Path(".cache") / "telemetry" / "events.jsonl"
ACTIVE_REL = Path(".cache") / "telemetry" / "active-task.json"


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


def tail_transcript_budget(transcript_path: Path, *, tail_bytes: int = 262_144) -> tuple[int, int]:
    """Read tail of transcript JSONL in O(1) and return (latest_step, latest_context_tokens)."""
    if not transcript_path.is_file():
        return 0, 0
    try:
        with transcript_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - tail_bytes), os.SEEK_SET)
            raw = fh.read().decode("utf-8-sig", errors="replace")
    except OSError:
        return 0, 0
    latest_step = 0
    latest_ctx = 0
    for line in raw.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            item = json.loads(s)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("type") == "PLANNER_RESPONSE" and "input_tokens" in item:
            latest_step = max(latest_step, int(item.get("step_index", 0) or 0))
            latest_ctx = max(0, int(item.get("input_tokens") or 0)) + max(0, int(item.get("cache_read_tokens") or 0))
    return latest_step, latest_ctx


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
    steps: list[dict[str, Any]] = []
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
            steps.append({
                "step_index": int(item.get("step_index", -1)),
                "ts": str(item.get("created_at") or datetime.now(timezone.utc).isoformat()),
                "model": str(item.get("model") or model_hint or "unknown"),
                "input_tokens": max(0, int(item.get("input_tokens") or 0)),
                "cache_read_tokens": max(0, int(item.get("cache_read_tokens") or 0)),
                "output_tokens": max(0, int(item.get("output_tokens") or 0)),
            })

    if not steps:
        return {"added": 0, "skipped": 0, "task_id": explicit_task or "unassigned"}

    m = TASK_TAG_RE.search(tagged_prompt) if tagged_prompt else None
    active = read_active_task(root)
    task_id = explicit_task or (m.group(1) if m else None) or (active["task_id"] if active else "unassigned")
    role = (explicit_role or (m.group(2) if m and m.group(2) else None) or (active.get("role") if active else None) or "main").lower()

    seen = {(str(e["conversation_id"]), int(e["step_index"])) for e in load_entries(root)}
    new_rows = []
    skipped = 0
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


def summarize(entries: list[dict[str, Any]], *, warn_ctx: int = 180_000, critical_ctx: int = 300_000) -> str:
    if not entries:
        return "No telemetry entries recorded."
    by_task: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"turns": 0, "in": 0, "cache": 0, "out": 0, "max_ctx": 0, "sessions": set()}
    )
    for row in entries:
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
    args = parser.parse_args(argv)

    if args.cmd == "start":
        set_active_task(args.root, args.task_id, args.role)
        print(f"Started telemetry marker: {args.task_id} ({args.role})")
        return 0
    if args.cmd == "stop":
        clear_active_task(args.root)
        print("Cleared telemetry marker.")
        return 0
    print(summarize(load_entries(args.root)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
