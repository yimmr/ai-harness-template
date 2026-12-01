"""Structured task graph state machine backed by .ai/tasks.json."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import telemetry  # noqa: E402
from harness_common import DEFAULT_ROOT, atomic_write_text  # noqa: E402

TASKS_REL = Path(".ai") / "tasks.json"
ARCHIVE_REL = Path(".ai") / "archive" / "tasks-done.jsonl"
HANDOFF_REL = Path(".ai") / "handoff.md"


def load_tasks_doc(root: Path) -> dict[str, Any]:
    path = root / TASKS_REL
    if not path.is_file():
        return {"version": 1, "tasks": []}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        raise ValueError("Invalid .ai/tasks.json format: expected object with 'tasks' list")
    return data


def save_tasks_doc(root: Path, doc: dict[str, Any]) -> None:
    atomic_write_text(root / TASKS_REL, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")


def load_done_ids(root: Path, tasks: list[dict[str, Any]]) -> set[str]:
    done = {str(t["id"]) for t in tasks if t.get("status") == "DONE"}
    arch = root / ARCHIVE_REL
    if arch.is_file():
        for line in arch.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict) and obj.get("id"):
                    done.add(str(obj["id"]))
            except ValueError:
                continue
    return done


def unlocked_todos(root: Path, doc: dict[str, Any]) -> list[dict[str, Any]]:
    tasks = doc["tasks"]
    done = load_done_ids(root, tasks)
    return [
        t for t in tasks
        if t.get("status") == "TODO" and all(dep in done for dep in (t.get("deps") or []))
    ]


def refresh_handoff(root: Path, doc: dict[str, Any], note: str = "") -> None:
    in_prog = [t["id"] for t in doc["tasks"] if t.get("status") in {"IN_PROGRESS", "WIP"}]
    unlocked = [t["id"] for t in unlocked_todos(root, doc)]
    lines = [
        "# 当前交接（热状态 · 上限 <= 40 行 / 2.5 KB）",
        "",
        "> 由 `task_ledger.py` 自动维护；已完成任务详录归档于 `.ai/archive/tasks-done.jsonl`。",
        "",
        f"- **进行中任务**：{', '.join(in_prog) if in_prog else '无'}",
        f"- **已解锁 TODO**：{', '.join(unlocked) if unlocked else '无'}",
    ]
    if note:
        lines.append(f"- **最近交接**：{note}")
    atomic_write_text(root / HANDOFF_REL, "\n".join(lines) + "\n")


def claim_task(root: Path, task_id: str, owner: str = "main") -> dict[str, Any]:
    doc = load_tasks_doc(root)
    done = load_done_ids(root, doc["tasks"])
    target = next((t for t in doc["tasks"] if str(t.get("id")).lower() == task_id.lower()), None)
    if not target:
        raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json")
    if target.get("status") != "TODO":
        raise ValueError(f"Task '{task_id}' cannot be claimed from status '{target.get('status')}'")
    missing = [d for d in (target.get("deps") or []) if d not in done]
    if missing:
        raise ValueError(f"Task '{task_id}' is blocked by unfinished deps: {', '.join(missing)}")
    target["status"] = "IN_PROGRESS"
    target["owner"] = owner
    target["startedAt"] = datetime.now(timezone.utc).isoformat()
    save_tasks_doc(root, doc)
    telemetry.set_active_task(root, str(target["id"]), role=owner)
    refresh_handoff(root, doc, f"Claimed {target['id']} ({owner})")
    return target


def complete_task(root: Path, task_id: str, *, commit_sha: str = "", archive: bool = True) -> dict[str, Any]:
    doc = load_tasks_doc(root)
    idx = next((i for i, t in enumerate(doc["tasks"]) if str(t.get("id")).lower() == task_id.lower()), None)
    if idx is None:
        raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json")
    target = doc["tasks"][idx]
    if target.get("status") not in {"IN_PROGRESS", "WIP", "TODO"}:
        raise ValueError(f"Task '{task_id}' already in status '{target.get('status')}'")

    target["status"] = "DONE"
    target["completedAt"] = datetime.now(timezone.utc).isoformat()
    if commit_sha:
        target["commit"] = commit_sha

    if archive:
        arch_path = root / ARCHIVE_REL
        arch_path.parent.mkdir(parents=True, exist_ok=True)
        with arch_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(target, ensure_ascii=False) + "\n")
        doc["tasks"].pop(idx)

    save_tasks_doc(root, doc)
    telemetry.clear_active_task(root)
    refresh_handoff(root, doc, f"Completed {target['id']}" + (f" @ {commit_sha}" if commit_sha else ""))
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("next")
    sub.add_parser("list")

    p_claim = sub.add_parser("claim")
    p_claim.add_argument("task_id")
    p_claim.add_argument("--owner", default="main")

    p_done = sub.add_parser("complete")
    p_done.add_argument("task_id")
    p_done.add_argument("--commit", default="")
    p_done.add_argument("--keep", action="store_true", help="Keep DONE row in tasks.json instead of archiving")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "next":
            doc = load_tasks_doc(args.root)
            ready = unlocked_todos(args.root, doc)
            if not ready:
                print("No unlocked TODO tasks.")
                return 0
            for t in ready:
                print(f"{t['id']} [{t.get('riskLevel', 'L2')}] - {t.get('title', '')}")
            return 0
        if args.cmd == "list":
            doc = load_tasks_doc(args.root)
            for t in doc["tasks"]:
                print(f"{t['id']} | {t.get('status')} | {t.get('riskLevel', 'L2')} | {t.get('title', '')}")
            return 0
        if args.cmd == "claim":
            t = claim_task(args.root, args.task_id, owner=args.owner)
            print(f"Claimed {t['id']} -> IN_PROGRESS")
            return 0
        if args.cmd == "complete":
            t = complete_task(args.root, args.task_id, commit_sha=args.commit, archive=not args.keep)
            print(f"Completed {t['id']} -> DONE")
            return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
