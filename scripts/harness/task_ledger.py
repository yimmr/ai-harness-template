"""Enforced task graph state machine backed by .ai/tasks.json, atomic locks, and evidence verification."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evidence  # noqa: E402
import telemetry  # noqa: E402
from harness_common import (  # noqa: E402
    DEFAULT_ROOT,
    acquire_lock,
    atomic_write_text,
    load_config,
    run_git,
)

TASKS_SCHEMA_VERSION = 2

TASKS_REL = Path(".ai") / "tasks.json"
ARCHIVE_REL = Path(".ai") / "archive" / "tasks-done.jsonl"
HANDOFF_REL = Path(".ai") / "handoff.md"
LOCK_REL = Path(".cache") / "telemetry" / "ledger.lock"

HANDOFF_STATUS_START = "<!-- HARNESS:STATUS_START -->"
HANDOFF_STATUS_END = "<!-- HARNESS:STATUS_END -->"

VALID_STATES = frozenset({
    "TODO",
    "CLAIMED",
    "IMPLEMENTING",
    "VERIFYING",
    "REVIEWING",
    "WAITING_HUMAN",
    "READY_TO_COMMIT",
    "DONE",
    "BLOCKED",
    "NEEDS_REBASE",
    "ABORTED",
})
TERMINAL_STATES = frozenset({"DONE", "ABORTED"})
ACTIVE_STATES = frozenset({
    "CLAIMED",
    "IMPLEMENTING",
    "VERIFYING",
    "REVIEWING",
    "WAITING_HUMAN",
    "READY_TO_COMMIT",
    "BLOCKED",
    "NEEDS_REBASE",
    "IN_PROGRESS",
    "WIP",
})
LEGACY_STATUS_MAP = {
    "IN_PROGRESS": "IMPLEMENTING",
    "WIP": "IMPLEMENTING",
}

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "TODO": frozenset({"CLAIMED", "ABORTED"}),
    "CLAIMED": frozenset({"IMPLEMENTING", "BLOCKED", "NEEDS_REBASE", "ABORTED"}),
    "IMPLEMENTING": frozenset({"VERIFYING", "BLOCKED", "NEEDS_REBASE", "ABORTED"}),
    "VERIFYING": frozenset({"IMPLEMENTING", "REVIEWING", "WAITING_HUMAN", "READY_TO_COMMIT", "BLOCKED", "NEEDS_REBASE", "ABORTED"}),
    "REVIEWING": frozenset({"IMPLEMENTING", "WAITING_HUMAN", "READY_TO_COMMIT", "BLOCKED", "NEEDS_REBASE", "ABORTED"}),
    "WAITING_HUMAN": frozenset({"IMPLEMENTING", "READY_TO_COMMIT", "BLOCKED", "NEEDS_REBASE", "ABORTED"}),
    "READY_TO_COMMIT": frozenset({"DONE", "IMPLEMENTING", "BLOCKED", "NEEDS_REBASE", "ABORTED"}),
    "BLOCKED": frozenset({"IMPLEMENTING", "NEEDS_REBASE", "ABORTED"}),
    "NEEDS_REBASE": frozenset({"IMPLEMENTING", "BLOCKED", "ABORTED"}),
    "DONE": frozenset(),
    "ABORTED": frozenset(),
}

_TEMPLATE_PLACEHOLDERS = (
    "<TASK_ID>",
    "<一句话目标>",
    "<精确模块/文件范围>",
    "<明确禁止触碰的边界或模块>",
)

_AUTO_HANDOFF_PREFIXES = (
    "- **进行中任务**：",
    "- **进行中任务**:",
    "- **已解锁 TODO**：",
    "- **已解锁 TODO**:",
    "- **异常/阻塞任务**：",
    "- **异常/阻塞任务**:",
    "- **最近交接**：",
    "- **最近交接**:",
    "- **当前分支 / 基线**：",
    "- **当前分支 / 基线**:",
    "- **下一步可认领**：",
    "- **下一步可认领**:",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_iso_datetime(val: str) -> bool:
    if "T" not in val and " " not in val:
        return False
    norm = val[:-1] + "+00:00" if val.endswith("Z") else val
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return False
    return dt.tzinfo is not None


def _normalize_task_record(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict) or not str(raw.get("id") or "").strip():
        raise ValueError("Invalid task record in .ai/tasks.json: expected object with non-empty 'id'")
    task = copy.deepcopy(raw)
    raw_status = str(task.get("status") or "TODO").strip().upper()
    norm_status = LEGACY_STATUS_MAP.get(raw_status, raw_status)
    if norm_status not in VALID_STATES:
        raise ValueError(f"Task '{task['id']}' has invalid status '{raw.get('status')}'")
    task["status"] = norm_status
    if task.get("deps") is None:
        task["deps"] = []
    if task.get("boundaries") is None:
        task["boundaries"] = []
    if not task.get("riskLevel"):
        task["riskLevel"] = "L2"
    if "owner" not in task:
        task["owner"] = None
    if task.get("repairAttempts") is None:
        task["repairAttempts"] = 0
    return task


def migrate_tasks_doc(doc: dict[str, Any]) -> dict[str, Any]:
    """Migrate a v1/v2 .ai/tasks.json document to TASKS_SCHEMA_VERSION without losing tasks or fields."""
    if not isinstance(doc, dict) or not isinstance(doc.get("tasks"), list):
        raise ValueError("Invalid .ai/tasks.json format: expected object with 'tasks' list")
    raw_ver = doc.get("version", 1)
    if isinstance(raw_ver, bool) or not isinstance(raw_ver, int) or raw_ver < 1 or raw_ver > TASKS_SCHEMA_VERSION:
        raise ValueError(f"Unsupported .ai/tasks.json schema version: {raw_ver!r}")

    migrated = copy.deepcopy(doc)
    migrated["version"] = TASKS_SCHEMA_VERSION
    migrated["tasks"] = [_normalize_task_record(t) for t in migrated["tasks"]]
    return migrated


def load_tasks_doc(root: Path) -> dict[str, Any]:
    path = root / TASKS_REL
    if not path.is_file():
        return {"version": TASKS_SCHEMA_VERSION, "tasks": []}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    return migrate_tasks_doc(data)


def save_tasks_doc(root: Path, doc: dict[str, Any]) -> None:
    migrated = migrate_tasks_doc(doc)
    atomic_write_text(root / TASKS_REL, json.dumps(migrated, ensure_ascii=False, indent=2) + "\n")


def _read_archive_rows(root: Path) -> list[dict[str, Any]]:
    arch = root / ARCHIVE_REL
    if not arch.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in arch.read_text(encoding="utf-8-sig").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("id"):
            rows.append(obj)
    return rows


def load_done_ids(root: Path, tasks: list[dict[str, Any]]) -> set[str]:
    done = {str(t["id"]) for t in tasks if t.get("status") == "DONE"}
    for obj in _read_archive_rows(root):
        done.add(str(obj["id"]))
    return done


def unlocked_todos(root: Path, doc: dict[str, Any]) -> list[dict[str, Any]]:
    tasks = doc["tasks"]
    done = load_done_ids(root, tasks)
    return [
        t for t in tasks
        if t.get("status") == "TODO" and all(dep in done for dep in (t.get("deps") or []))
    ]


def _extract_manual_handoff_lines(existing: str) -> list[str]:
    lines = existing.splitlines()
    kept: list[str] = []
    skipped_h1 = False
    skipped_quote = False
    for line in lines:
        stripped = line.strip()
        if not skipped_h1 and stripped.startswith("# ") and ("交接" in stripped or "Handoff" in stripped):
            skipped_h1 = True
            continue
        if not skipped_quote and stripped.startswith(">") and (
            "task_ledger.py" in stripped or ".ai/archive/" in stripped
        ):
            skipped_quote = True
            continue
        if any(stripped.startswith(pfx) for pfx in _AUTO_HANDOFF_PREFIXES):
            continue
        kept.append(line)

    while kept and not kept[0].strip():
        kept.pop(0)
    while kept and not kept[-1].strip():
        kept.pop()
    return kept


def _validate_handoff_caps(root: Path, rendered: str) -> None:
    caps = (load_config(root).get("hotDocCaps") or {}).get(".ai/handoff.md") or {}
    max_lines = caps.get("maxLines")
    max_bytes = caps.get("maxBytes")
    n_lines = len(rendered.splitlines())
    n_bytes = len(rendered.encode("utf-8"))
    if isinstance(max_lines, int) and n_lines > max_lines:
        raise ValueError(
            f".ai/handoff.md exceeds hotDocCaps line limit ({n_lines} > {max_lines}); trim manual notes first"
        )
    if isinstance(max_bytes, int) and n_bytes > max_bytes:
        raise ValueError(
            f".ai/handoff.md exceeds hotDocCaps byte limit ({n_bytes} > {max_bytes}); trim manual notes first"
        )


def render_handoff(root: Path, doc: dict[str, Any], note: str = "") -> str:
    """Render updated .ai/handoff.md preserving manual sections and checking hotDocCaps."""
    active_rows = [
        f"{t['id']} ({t.get('status')})"
        for t in doc["tasks"]
        if t.get("status") in ACTIVE_STATES and t.get("status") not in {"BLOCKED", "NEEDS_REBASE"}
    ]
    blocked_rows = [
        f"{t['id']} ({t.get('status')})"
        for t in doc["tasks"]
        if t.get("status") in {"BLOCKED", "NEEDS_REBASE"}
    ]
    unlocked = [t["id"] for t in unlocked_todos(root, doc)]

    status_lines = [
        HANDOFF_STATUS_START,
        f"- **进行中任务**：{', '.join(active_rows) if active_rows else '无'}",
        f"- **已解锁 TODO**：{', '.join(unlocked) if unlocked else '无'}",
    ]
    if blocked_rows:
        status_lines.append(f"- **异常/阻塞任务**：{', '.join(blocked_rows)}")
    if note:
        status_lines.append(f"- **最近交接**：{note}")
    status_lines.append(HANDOFF_STATUS_END)
    status_block = "\n".join(status_lines)

    handoff_path = root / HANDOFF_REL
    existing = handoff_path.read_text(encoding="utf-8-sig") if handoff_path.is_file() else ""

    if HANDOFF_STATUS_START in existing and HANDOFF_STATUS_END in existing:
        s_idx = existing.index(HANDOFF_STATUS_START)
        e_idx = existing.index(HANDOFF_STATUS_END, s_idx) + len(HANDOFF_STATUS_END)
        rendered = existing[:s_idx] + status_block + existing[e_idx:]
        if not rendered.endswith("\n"):
            rendered += "\n"
    else:
        manual_lines = _extract_manual_handoff_lines(existing) if existing else []
        parts = [
            "# 当前交接（热状态 · 上限 <= 40 行 / 2.5 KB）",
            "",
            "> 由 `task_ledger.py` 自动维护；已完成任务详录归档于 `.ai/archive/tasks-done.jsonl`。",
            "",
            status_block,
        ]
        if manual_lines:
            parts.extend(["", *manual_lines])
        rendered = "\n".join(parts) + "\n"

    _validate_handoff_caps(root, rendered)
    return rendered


def refresh_handoff(root: Path, doc: dict[str, Any], note: str = "") -> None:
    rendered = render_handoff(root, doc, note)
    atomic_write_text(root / HANDOFF_REL, rendered)


def _find_task_index(tasks: list[dict[str, Any]], task_id: str) -> int | None:
    needle = task_id.strip().lower()
    for idx, t in enumerate(tasks):
        if str(t.get("id") or "").lower() == needle:
            return idx
    return None


def _validate_task_spec(root: Path, task: dict[str, Any], *, allow_template: bool = False) -> tuple[str, str]:
    spec_rel = str(task.get("specPath") or "").strip()
    if not spec_rel:
        raise ValueError(f"Task '{task['id']}' is missing specPath")
    base = root.resolve()
    raw = Path(spec_rel)
    spec_file = raw.resolve() if raw.is_absolute() else (base / raw).resolve()
    if not spec_file.is_relative_to(base):
        raise ValueError(f"Spec path escapes workspace root: {spec_rel}")
    if not spec_file.is_file():
        raise ValueError(f"Spec file not found for '{task['id']}': {spec_rel}")

    text = spec_file.read_text(encoding="utf-8-sig")
    if not allow_template:
        if Path(spec_rel).name.lower() == "template.md" or any(p in text for p in _TEMPLATE_PLACEHOLDERS):
            raise ValueError(
                f"Task '{task['id']}' uses unfilled template spec '{spec_rel}'; "
                "create a dedicated spec or pass --allow-template"
            )
    spec_hash = hashlib.sha256(spec_file.read_bytes()).hexdigest()
    return spec_rel, spec_hash


def _is_git_worktree(root: Path) -> bool:
    return run_git(root, "rev-parse", "--is-inside-work-tree").strip() == "true"


def _approval_config(root: Path) -> tuple[str, str, bool]:
    cfg = load_config(root)
    approval_cfg = cfg.get("approval") if isinstance(cfg.get("approval"), dict) else {}
    env_name = str(approval_cfg.get("externalDirEnv") or "HARNESS_APPROVAL_DIR").strip() or "HARNESS_APPROVAL_DIR"
    default_subdir = str(approval_cfg.get("defaultRootSubdir") or ".ai-harness-approvals").strip() or ".ai-harness-approvals"
    require_spec_match = bool(approval_cfg.get("requireSpecHashMatch", True))
    return env_name, default_subdir, require_spec_match


def _safe_project_name(root: Path) -> str:
    project_name = str(load_config(root).get("projectName") or root.name or "default").strip() or "default"
    if project_name in {".", ".."} or "/" in project_name or "\\" in project_name:
        raise ValueError(f"Invalid projectName for external approval path: {project_name!r}")
    return project_name


def external_approval_base(root: Path) -> Path:
    env_name, default_subdir, _req_spec = _approval_config(root)
    env_dir = os.environ.get(env_name, "").strip()
    return Path(env_dir).expanduser().resolve() if env_dir else (Path.home() / default_subdir).resolve()


def external_approval_path(root: Path, task_id: str) -> Path:
    tid = evidence._validate_task_id(task_id)
    return external_approval_base(root) / _safe_project_name(root) / f"{tid}.json"


def _external_approval_candidates(root: Path, task_id: str) -> list[Path]:
    tid = evidence._validate_task_id(task_id)
    base = external_approval_base(root)
    return [
        base / _safe_project_name(root) / f"{tid}.json",
        base / f"{tid}.json",
    ]


def _validate_external_receipt(
    receipt_path: Path,
    *,
    task_id: str,
    expected_tree_hash: str,
    expected_spec_hash: str,
    require_spec_hash: bool = True,
) -> dict[str, Any]:
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Invalid external approval receipt '{receipt_path}': {exc}") from exc
    if not isinstance(receipt, dict):
        raise ValueError(f"External approval receipt '{receipt_path}' must be a JSON object")
    leaks = evidence.find_secret_leaks(receipt)
    if leaks:
        raise ValueError(f"External approval receipt '{receipt_path}' contains forbidden secrets/PII")
    if receipt.get("task_id") != task_id:
        raise ValueError(f"Approval receipt task_id mismatch in '{receipt_path}': expected {task_id!r}")
    if receipt.get("decision") != "APPROVED":
        raise ValueError(f"Approval receipt in '{receipt_path}' is not APPROVED (got {receipt.get('decision')!r})")
    if "status" in receipt and receipt.get("status") != "PASS":
        raise ValueError(f"Approval receipt status in '{receipt_path}' must be 'PASS'")
    approver = str(receipt.get("approver") or "").strip()
    scope = str(receipt.get("scope") or "").strip()
    approved_at = str(receipt.get("approved_at") or "").strip()
    if not approver:
        raise ValueError(f"Approval receipt '{receipt_path}' missing 'approver'")
    if not scope:
        raise ValueError(f"Approval receipt '{receipt_path}' missing 'scope'")
    if not _is_iso_datetime(approved_at):
        raise ValueError(f"Approval receipt '{receipt_path}' has invalid 'approved_at'")
    if receipt.get("worktree_tree_hash") != expected_tree_hash:
        raise ValueError(
            f"Stale approval receipt '{receipt_path}': tree_hash {receipt.get('worktree_tree_hash')} != {expected_tree_hash}"
        )
    rec_spec = str(receipt.get("spec_hash") or "").strip()
    if require_spec_hash and not rec_spec:
        raise ValueError(f"Approval receipt '{receipt_path}' missing 'spec_hash'")
    if rec_spec and rec_spec != expected_spec_hash:
        raise ValueError(
            f"Stale approval receipt '{receipt_path}': spec_hash {rec_spec} != {expected_spec_hash}"
        )
    return receipt


def _verify_human_approval(
    root: Path,
    task_id: str,
    *,
    expected_spec_hash: str,
    expected_tree_hash: str,
) -> dict[str, Any]:
    env_name, _default_subdir, require_spec_match = _approval_config(root)
    ext_path = next((p for p in _external_approval_candidates(root, task_id) if p.is_file()), None)
    if ext_path is not None:
        receipt = _validate_external_receipt(
            ext_path,
            task_id=task_id,
            expected_tree_hash=expected_tree_hash,
            expected_spec_hash=expected_spec_hash,
            require_spec_hash=require_spec_match,
        )
        evidence.record_approval_evidence(
            root,
            task_id,
            spec_hash=expected_spec_hash,
            worktree_tree_hash=expected_tree_hash,
            decision="APPROVED",
            approver=str(receipt["approver"]),
            scope=str(receipt["scope"]),
            approved_at=str(receipt["approved_at"]),
            notes=str(receipt.get("notes") or ""),
            receipt_path=str(ext_path),
            required=True,
        )
        return evidence.read_evidence(
            root,
            task_id,
            "approval",
            expected_spec_hash=expected_spec_hash,
            expected_tree_hash=expected_tree_hash,
        )

    approval_data = evidence.read_evidence(
        root,
        task_id,
        "approval",
        expected_spec_hash=expected_spec_hash,
        expected_tree_hash=expected_tree_hash,
    )
    raw_ref = str(approval_data.get("receipt_path") or "").strip()
    if not raw_ref:
        raise ValueError(
            f"Local approval.json for '{task_id}' lacks an out-of-workspace 'receipt_path'; "
            "run human approval command in an external terminal"
        )
    ref = Path(raw_ref).resolve()
    runs_dir = (root / evidence.RUNS_REL).resolve()
    if ref.is_relative_to(runs_dir):
        raise ValueError(f"Approval receipt_path cannot reside inside evidence runs directory: {ref}")
    if not os.environ.get(env_name, "").strip() and ref.is_relative_to(root.resolve()):
        raise ValueError(f"Approval receipt_path cannot reside inside workspace root: {ref}")
    if not ref.is_file():
        raise ValueError(f"Referenced approval receipt_path missing: {ref}")
    _validate_external_receipt(
        ref,
        task_id=task_id,
        expected_tree_hash=expected_tree_hash,
        expected_spec_hash=expected_spec_hash,
        require_spec_hash=require_spec_match,
    )
    if approval_data.get("decision") != "APPROVED" or evidence.effective_status(approval_data) != "PASS":
        raise ValueError(
            f"Human approval for '{task_id}' is not APPROVED/PASS "
            f"(decision={approval_data.get('decision')!r}, status={evidence.effective_status(approval_data)!r})"
        )
    return approval_data


def approve_task(
    root: Path,
    task_id: str,
    *,
    approver: str,
    decision: str = "APPROVED",
    scope: str = "",
    notes: str = "",
    approved_at: str = "",
) -> dict[str, Any]:
    """Generate an out-of-workspace human approval receipt bound to current tree_hash and spec_hash."""
    eff_approver = str(approver or "").strip()
    if not eff_approver:
        raise ValueError("Approver identity is required (--approver)")
    eff_decision = str(decision or "APPROVED").strip().upper()
    if eff_decision not in {"APPROVED", "REJECTED"}:
        raise ValueError(f"Approval decision must be APPROVED or REJECTED (got {decision!r})")

    doc = load_tasks_doc(root)
    idx = _find_task_index(doc["tasks"], task_id)
    if idx is None:
        raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json")
    target = doc["tasks"][idx]
    canonical_id = str(target["id"])
    risk_level = str(target.get("riskLevel") or "L2")

    dest = external_approval_path(root, canonical_id)
    if dest.resolve().is_relative_to(root.resolve()):
        raise ValueError(
            f"Refusing to write human approval receipt inside workspace root ({dest}); "
            "set HARNESS_APPROVAL_DIR outside the repository or unset it to use ~/.ai-harness-approvals"
        )

    spec_hash = _effective_spec_hash_for_task(root, target)
    tree_hash = evidence.compute_worktree_tree_hash(root)
    eff_scope = str(scope or "").strip() or f"{risk_level}:{canonical_id}"
    eff_time = approved_at.strip() or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if not _is_iso_datetime(eff_time):
        raise ValueError(f"Invalid ISO-8601 timestamp for approved_at: {eff_time!r}")

    receipt: dict[str, Any] = {
        "schema_version": 1,
        "task_id": canonical_id,
        "project": _safe_project_name(root),
        "decision": eff_decision,
        "status": "PASS" if eff_decision == "APPROVED" else "FAIL",
        "approver": eff_approver,
        "scope": eff_scope,
        "approved_at": eff_time,
        "worktree_tree_hash": tree_hash,
        "spec_hash": spec_hash,
        "notes": str(notes or "").strip(),
    }
    leaks = evidence.find_secret_leaks(receipt)
    if leaks:
        raise ValueError(f"Approval receipt contains forbidden secrets/PII: {'; '.join(leaks)}")

    atomic_write_text(dest, json.dumps(receipt, ensure_ascii=False, indent=2) + "\n")
    return {"receipt_path": str(dest), "receipt": receipt}


def _effective_spec_hash_for_task(root: Path, task: dict[str, Any]) -> str:
    spec_rel = str(task.get("specPath") or "").strip()
    if spec_rel:
        current = evidence.compute_spec_hash(root, spec_rel)
        recorded = task.get("specHash")
        if recorded and recorded != current:
            raise ValueError(f"Spec '{spec_rel}' changed after claim ({recorded} != {current})")
        return current
    recorded = str(task.get("specHash") or "").strip()
    if not recorded:
        raise ValueError(f"Task '{task['id']}' has no specPath or specHash")
    return recorded


def _verify_transition_guards(
    root: Path,
    task: dict[str, Any],
    from_state: str,
    to_state: str,
) -> None:
    tid = str(task["id"])
    risk_level = str(task.get("riskLevel") or "L2")

    if to_state == "CLAIMED":
        raise ValueError(f"Use 'claim {tid} --owner <ROLE>' to claim a TODO task")
    if to_state == "DONE":
        raise ValueError(f"Cannot transition directly to DONE; use 'complete {tid} --commit <SHA>'")

    if to_state not in {"REVIEWING", "WAITING_HUMAN", "READY_TO_COMMIT"}:
        return

    spec_hash = _effective_spec_hash_for_task(root, task)
    current_tree = evidence.compute_worktree_tree_hash(root)

    gate_data = evidence.read_evidence(
        root,
        tid,
        "gate",
        verify_worktree=True,
        expected_spec_hash=spec_hash,
        expected_tree_hash=current_tree,
    )
    if not evidence.is_passing_evidence(gate_data):
        raise ValueError(f"Cannot enter {to_state}: gate.json is not passing ({evidence.effective_status(gate_data)})")

    if to_state == "REVIEWING":
        return

    req = evidence.resolve_risk_requirements(root, risk_level, gate_data=gate_data)
    human_required = bool(req["require_human_approval"])

    if to_state == "WAITING_HUMAN":
        review_path = evidence.evidence_path(root, tid, "review")
        if from_state == "REVIEWING":
            if req["require_review"] and not review_path.is_file():
                raise ValueError(f"Cannot advance {tid} ({risk_level}) from REVIEWING to WAITING_HUMAN without review.json")
            if review_path.is_file():
                rv = evidence.read_evidence(
                    root,
                    tid,
                    "review",
                    verify_worktree=True,
                    expected_spec_hash=spec_hash,
                    expected_tree_hash=current_tree,
                )
                if rv.get("verdict") not in {"PASS", "NEEDS_HUMAN"}:
                    raise ValueError(f"Review verdict '{rv.get('verdict')}' must return to IMPLEMENTING or BLOCKED")
        return

    # to_state == "READY_TO_COMMIT"
    if from_state == "VERIFYING":
        if req["require_review"]:
            raise ValueError(f"Task '{tid}' ({risk_level}) requires REVIEWING before READY_TO_COMMIT")
        if req["require_eval"]:
            raise ValueError(f"Task '{tid}' ({risk_level}) requires eval.json before READY_TO_COMMIT")
        if human_required:
            raise ValueError(f"Task '{tid}' requires WAITING_HUMAN approval before READY_TO_COMMIT")

    review_path = evidence.evidence_path(root, tid, "review")
    if req["require_review"] or review_path.is_file():
        rv = evidence.read_evidence(
            root,
            tid,
            "review",
            verify_worktree=True,
            expected_spec_hash=spec_hash,
            expected_tree_hash=current_tree,
        )
        if rv.get("verdict") != "PASS" or not evidence.is_passing_evidence(rv):
            raise ValueError(f"Cannot enter READY_TO_COMMIT: review verdict is {rv.get('verdict')!r}")

    eval_path = evidence.evidence_path(root, tid, "eval")
    if req["require_eval"] or eval_path.is_file():
        ev = evidence.read_evidence(
            root,
            tid,
            "eval",
            verify_worktree=True,
            expected_spec_hash=spec_hash,
            expected_tree_hash=current_tree,
        )
        if not evidence.is_passing_evidence(ev):
            raise ValueError(f"Cannot enter READY_TO_COMMIT: eval.json is {evidence.effective_status(ev)}")

    if human_required:
        if from_state != "WAITING_HUMAN":
            raise ValueError(f"Task '{tid}' ({risk_level}) must pass through WAITING_HUMAN before READY_TO_COMMIT")
        _verify_human_approval(root, tid, expected_spec_hash=spec_hash, expected_tree_hash=current_tree)


def claim_task(
    root: Path,
    task_id: str,
    owner: str = "main",
    *,
    force: bool = False,
    allow_template: bool = False,
    lock_timeout: float = 10.0,
) -> dict[str, Any]:
    with acquire_lock(root / LOCK_REL, timeout=lock_timeout):
        doc = load_tasks_doc(root)
        done = load_done_ids(root, doc["tasks"])
        idx = _find_task_index(doc["tasks"], task_id)
        if idx is None:
            raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json")
        target = doc["tasks"][idx]
        canonical_id = str(target["id"])

        if target.get("status") != "TODO":
            raise ValueError(f"Task '{canonical_id}' cannot be claimed from status '{target.get('status')}'")

        missing = [d for d in (target.get("deps") or []) if d not in done]
        if missing:
            raise ValueError(f"Task '{canonical_id}' is blocked by unfinished deps: {', '.join(missing)}")

        if not force:
            active_others = [
                f"{t['id']} ({t.get('status')})"
                for t in doc["tasks"]
                if str(t.get("id")) != canonical_id and t.get("status") in ACTIVE_STATES
            ]
            if active_others:
                raise ValueError(
                    f"Single-slice lock: active non-terminal task(s) already in progress: {', '.join(active_others)}. "
                    "Pass --force to override."
                )

        spec_rel, spec_hash = _validate_task_spec(root, target, allow_template=allow_template)
        now = _utc_now_iso()
        base_commit = run_git(root, "rev-parse", "HEAD").strip() if _is_git_worktree(root) else ""

        target["status"] = "CLAIMED"
        target["owner"] = owner
        target["startedAt"] = now
        target["claimedAt"] = now
        target["updatedAt"] = now
        target["specHash"] = spec_hash
        target.setdefault("repairAttempts", 0)
        if base_commit:
            target["baseCommit"] = base_commit

        handoff_text = render_handoff(root, doc, f"Claimed {canonical_id} ({owner})")

        if _is_git_worktree(root) and base_commit:
            tree_hash = evidence.compute_worktree_tree_hash(root)
            evidence.record_task_evidence(
                root,
                canonical_id,
                title=str(target.get("title") or canonical_id),
                risk_level=str(target.get("riskLevel") or "L2"),
                owner=owner,
                spec_path=spec_rel,
                spec_hash=spec_hash,
                base_commit=base_commit,
                boundaries=[str(b) for b in (target.get("boundaries") or []) if b],
                worktree_tree_hash=tree_hash,
            )

        save_tasks_doc(root, doc)
        telemetry.set_active_task(root, canonical_id, role=owner)
        atomic_write_text(root / HANDOFF_REL, handoff_text)
        return target


def transition_task(
    root: Path,
    task_id: str,
    target_state: str,
    *,
    reason: str = "",
    lock_timeout: float = 10.0,
) -> dict[str, Any]:
    to_state = str(target_state or "").strip().upper()
    if to_state not in VALID_STATES:
        raise ValueError(f"Invalid target state '{target_state}'. Expected one of: {', '.join(sorted(VALID_STATES))}")

    with acquire_lock(root / LOCK_REL, timeout=lock_timeout):
        doc = load_tasks_doc(root)
        idx = _find_task_index(doc["tasks"], task_id)
        if idx is None:
            raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json")
        target = doc["tasks"][idx]
        canonical_id = str(target["id"])
        from_state = str(target.get("status") or "")

        allowed = ALLOWED_TRANSITIONS.get(from_state, frozenset())
        if to_state not in allowed:
            raise ValueError(f"Illegal state transition for '{canonical_id}': {from_state} -> {to_state}")

        _verify_transition_guards(root, target, from_state, to_state)

        now = _utc_now_iso()
        target["status"] = to_state
        target["updatedAt"] = now
        if from_state == "VERIFYING" and to_state == "IMPLEMENTING":
            target["repairAttempts"] = int(target.get("repairAttempts") or 0) + 1
        if reason:
            target["lastTransitionReason"] = reason

        note = f"{canonical_id}: {from_state} -> {to_state}" + (f" ({reason})" if reason else "")
        handoff_text = render_handoff(root, doc, note)

        save_tasks_doc(root, doc)
        if to_state in TERMINAL_STATES:
            active = telemetry.read_active_task(root)
            if active and active.get("task_id") == canonical_id:
                telemetry.clear_active_task(root)
        elif to_state == "IMPLEMENTING":
            telemetry.set_active_task(root, canonical_id, role=str(target.get("owner") or "main"))
        atomic_write_text(root / HANDOFF_REL, handoff_text)
        return target


def _write_archive_dedup(root: Path, completed_task: dict[str, Any]) -> None:
    arch_path = root / ARCHIVE_REL
    existing_rows = _read_archive_rows(root)
    tid = str(completed_task["id"])
    sha = str(completed_task.get("commit") or "")

    updated_rows: list[dict[str, Any]] = []
    replaced = False
    for row in existing_rows:
        if str(row.get("id")) == tid and str(row.get("commit") or "") == sha:
            if not replaced:
                updated_rows.append(completed_task)
                replaced = True
        else:
            updated_rows.append(row)
    if not replaced:
        updated_rows.append(completed_task)

    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in updated_rows)
    atomic_write_text(arch_path, payload)


def complete_task(
    root: Path,
    task_id: str,
    *,
    commit_sha: str = "",
    archive: bool = True,
    lock_timeout: float = 10.0,
) -> dict[str, Any]:
    if not isinstance(commit_sha, str) or not commit_sha.strip():
        raise ValueError("Commit SHA is required to complete a task (--commit <SHA>)")

    with acquire_lock(root / LOCK_REL, timeout=lock_timeout):
        resolved_sha = evidence.resolve_commit_sha(root, commit_sha)
        commit_tree = evidence.compute_commit_tree_hash(root, resolved_sha)

        doc = load_tasks_doc(root)
        idx = _find_task_index(doc["tasks"], task_id)

        if idx is None:
            archived_matches = [r for r in _read_archive_rows(root) if str(r.get("id") or "").lower() == task_id.strip().lower()]
            if archived_matches:
                latest = archived_matches[-1]
                prev_sha = str(latest.get("commit") or "")
                if prev_sha == resolved_sha:
                    evidence.trace_final_evidence(root, str(latest["id"]))
                    _write_archive_dedup(root, latest)
                    active = telemetry.read_active_task(root)
                    if active and active.get("task_id") == str(latest["id"]):
                        telemetry.clear_active_task(root)
                    return latest
                raise ValueError(
                    f"Task '{latest['id']}' already completed and archived with commit '{prev_sha}', "
                    f"cannot re-complete with '{resolved_sha}'"
                )
            raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json")

        target = doc["tasks"][idx]
        canonical_id = str(target["id"])
        status = str(target.get("status") or "")

        if status == "DONE":
            prev_sha = str(target.get("commit") or "")
            if prev_sha and prev_sha != resolved_sha:
                raise ValueError(
                    f"Task '{canonical_id}' already DONE with commit '{prev_sha}', cannot complete with '{resolved_sha}'"
                )
            evidence.trace_final_evidence(root, canonical_id)
            if archive:
                handoff_preview = copy.deepcopy(doc)
                handoff_preview["tasks"].pop(idx)
                handoff_text = render_handoff(root, handoff_preview, f"Completed {canonical_id} @ {resolved_sha[:12]}")
                _write_archive_dedup(root, target)
                doc["tasks"].pop(idx)
                save_tasks_doc(root, doc)
                atomic_write_text(root / HANDOFF_REL, handoff_text)
            return target

        if status != "READY_TO_COMMIT":
            raise ValueError(
                f"Task '{canonical_id}' cannot be completed from status '{status}'; must be 'READY_TO_COMMIT'"
            )

        risk_level = str(target.get("riskLevel") or "L2")
        spec_hash = _effective_spec_hash_for_task(root, target)

        gate_data = evidence.read_evidence(
            root,
            canonical_id,
            "gate",
            expected_spec_hash=spec_hash,
            expected_tree_hash=commit_tree,
        )
        req = evidence.resolve_risk_requirements(root, risk_level, gate_data=gate_data)
        if req["require_human_approval"]:
            _verify_human_approval(root, canonical_id, expected_spec_hash=spec_hash, expected_tree_hash=commit_tree)

        evidence.record_final_evidence(
            root,
            canonical_id,
            commit_sha=resolved_sha,
            risk_level=risk_level,
            spec_hash=spec_hash,
        )

        now = _utc_now_iso()
        target["status"] = "DONE"
        target["completedAt"] = now
        target["updatedAt"] = now
        target["commit"] = resolved_sha
        target["commitTreeHash"] = commit_tree
        target["specHash"] = spec_hash

        handoff_preview = copy.deepcopy(doc)
        if archive:
            handoff_preview["tasks"].pop(idx)
        handoff_text = render_handoff(root, handoff_preview, f"Completed {canonical_id} @ {resolved_sha[:12]}")

        if archive:
            _write_archive_dedup(root, copy.deepcopy(target))
            doc["tasks"].pop(idx)

        save_tasks_doc(root, doc)
        active = telemetry.read_active_task(root)
        if active and active.get("task_id") == canonical_id:
            telemetry.clear_active_task(root)
        atomic_write_text(root / HANDOFF_REL, handoff_text)
        return target


def recover_task(
    root: Path,
    task_id: str,
    *,
    to_state: str = "IMPLEMENTING",
    reason: str = "",
    lock_timeout: float = 10.0,
) -> dict[str, Any]:
    target_to = str(to_state or "IMPLEMENTING").strip().upper()
    if target_to not in {"IMPLEMENTING", "CLAIMED", "TODO"}:
        raise ValueError(f"recover can only roll back to IMPLEMENTING, CLAIMED, or TODO (got {to_state!r})")

    with acquire_lock(root / LOCK_REL, timeout=lock_timeout):
        doc = load_tasks_doc(root)
        idx = _find_task_index(doc["tasks"], task_id)
        if idx is None:
            archived = [r for r in _read_archive_rows(root) if str(r.get("id") or "").lower() == task_id.strip().lower()]
            if archived:
                raise ValueError(f"Task '{archived[-1]['id']}' is already DONE (terminal) and cannot be recovered")
            raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json")

        target = doc["tasks"][idx]
        canonical_id = str(target["id"])
        from_state = str(target.get("status") or "")

        if from_state == "TODO":
            raise ValueError(f"Task '{canonical_id}' is already TODO; nothing to recover")
        if from_state in TERMINAL_STATES:
            raise ValueError(f"Task '{canonical_id}' is in terminal state '{from_state}' and cannot be recovered")

        now = _utc_now_iso()
        target["status"] = target_to
        target["updatedAt"] = now
        if reason:
            target["recoveryNote"] = reason

        if target_to == "TODO":
            target["owner"] = None
            target.pop("startedAt", None)
            target.pop("claimedAt", None)
            target.pop("baseCommit", None)
            target.pop("specHash", None)
            target["repairAttempts"] = 0
        elif from_state == "NEEDS_REBASE" and _is_git_worktree(root):
            head_sha = run_git(root, "rev-parse", "HEAD").strip()
            if head_sha:
                target["baseCommit"] = head_sha

        note = f"Recovered {canonical_id}: {from_state} -> {target_to}" + (f" ({reason})" if reason else "")
        handoff_text = render_handoff(root, doc, note)

        save_tasks_doc(root, doc)
        if target_to == "TODO":
            active = telemetry.read_active_task(root)
            if active and active.get("task_id") == canonical_id:
                telemetry.clear_active_task(root)
        else:
            telemetry.set_active_task(root, canonical_id, role=str(target.get("owner") or "main"))
        atomic_write_text(root / HANDOFF_REL, handoff_text)
        return target


def get_task_status(root: Path, task_id: str) -> dict[str, Any]:
    doc = load_tasks_doc(root)
    done = load_done_ids(root, doc["tasks"])
    idx = _find_task_index(doc["tasks"], task_id)
    archived = False
    if idx is not None:
        task = doc["tasks"][idx]
    else:
        arch_rows = [r for r in _read_archive_rows(root) if str(r.get("id") or "").lower() == task_id.strip().lower()]
        if not arch_rows:
            raise ValueError(f"Task '{task_id}' not found in .ai/tasks.json or archive")
        task = arch_rows[-1]
        archived = True

    tid = str(task["id"])
    status = str(task.get("status") or "TODO")
    missing_deps = [d for d in (task.get("deps") or []) if d not in done]

    evidence_summary: dict[str, str] = {}
    for kind in evidence.EVIDENCE_KINDS:
        ep = evidence.evidence_path(root, tid, kind)
        if ep.is_file():
            try:
                ev = evidence.read_evidence(root, tid, kind)
                evidence_summary[kind] = evidence.effective_status(ev)
            except evidence.EvidenceError:
                evidence_summary[kind] = "INVALID"

    return {
        **task,
        "archived": archived,
        "missingDeps": missing_deps,
        "unlocked": status == "TODO" and len(missing_deps) == 0,
        "allowedNextStates": sorted(ALLOWED_TRANSITIONS.get(status, frozenset())),
        "evidence": evidence_summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_next = sub.add_parser("next")
    p_next.add_argument("--json", action="store_true")

    p_list = sub.add_parser("list")
    p_list.add_argument("--json", action="store_true")

    p_status = sub.add_parser("status")
    p_status.add_argument("task_id")
    p_status.add_argument("--json", action="store_true")

    p_claim = sub.add_parser("claim")
    p_claim.add_argument("task_id")
    p_claim.add_argument("--owner", default="main")
    p_claim.add_argument("--force", action="store_true", help="Override single-slice lock when another task is active")
    p_claim.add_argument("--allow-template", action="store_true", help="Allow template specPath for demo/testing")
    p_claim.add_argument("--json", action="store_true")

    p_trans = sub.add_parser("transition")
    p_trans.add_argument("task_id")
    p_trans.add_argument("state")
    p_trans.add_argument("--reason", default="")
    p_trans.add_argument("--json", action="store_true")

    p_done = sub.add_parser("complete")
    p_done.add_argument("task_id")
    p_done.add_argument("--commit", required=True, help="Git commit SHA whose business subtree matches evidence")
    p_done.add_argument("--keep", action="store_true", help="Keep DONE row in tasks.json instead of archiving")
    p_done.add_argument("--json", action="store_true")

    p_rec = sub.add_parser("recover")
    p_rec.add_argument("task_id")
    p_rec.add_argument("--to", choices=("IMPLEMENTING", "CLAIMED", "TODO"), default="IMPLEMENTING")
    p_rec.add_argument("--reason", default="")
    p_rec.add_argument("--json", action="store_true")

    p_app = sub.add_parser("approve", help="Human-only external approval receipt generator (blocked for AI agents)")
    p_app.add_argument("task_id")
    p_app.add_argument("--approver", required=True)
    p_app.add_argument("--decision", choices=("APPROVED", "REJECTED"), default="APPROVED")
    p_app.add_argument("--scope", default="")
    p_app.add_argument("--notes", default="")
    p_app.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "next":
            doc = load_tasks_doc(args.root)
            ready = unlocked_todos(args.root, doc)
            if args.json:
                print(json.dumps(ready, ensure_ascii=False, indent=2))
                return 0
            if not ready:
                print("No unlocked TODO tasks.")
                return 0
            for t in ready:
                print(f"{t['id']} [{t.get('riskLevel', 'L2')}] - {t.get('title', '')}")
            return 0

        if args.cmd == "list":
            doc = load_tasks_doc(args.root)
            if args.json:
                print(json.dumps(doc["tasks"], ensure_ascii=False, indent=2))
                return 0
            for t in doc["tasks"]:
                print(f"{t['id']} | {t.get('status')} | {t.get('riskLevel', 'L2')} | {t.get('title', '')}")
            return 0

        if args.cmd == "status":
            info = get_task_status(args.root, args.task_id)
            if args.json:
                print(json.dumps(info, ensure_ascii=False, indent=2))
            else:
                ev_str = ", ".join(f"{k}={v}" for k, v in sorted(info["evidence"].items())) or "none"
                nxt_str = ", ".join(info["allowedNextStates"]) or "none"
                print(
                    f"{info['id']} | status={info['status']} | risk={info.get('riskLevel', 'L2')} "
                    f"| owner={info.get('owner') or 'none'} | next=[{nxt_str}] | evidence=[{ev_str}]"
                )
            return 0

        if args.cmd == "claim":
            t = claim_task(
                args.root,
                args.task_id,
                owner=args.owner,
                force=args.force,
                allow_template=args.allow_template,
            )
            if args.json:
                print(json.dumps(t, ensure_ascii=False, indent=2))
            else:
                print(f"Claimed {t['id']} -> {t['status']}")
            return 0

        if args.cmd == "transition":
            t = transition_task(args.root, args.task_id, args.state, reason=args.reason)
            if args.json:
                print(json.dumps(t, ensure_ascii=False, indent=2))
            else:
                print(f"Transitioned {t['id']} -> {t['status']}")
            return 0

        if args.cmd == "complete":
            t = complete_task(args.root, args.task_id, commit_sha=args.commit, archive=not args.keep)
            if args.json:
                print(json.dumps(t, ensure_ascii=False, indent=2))
            else:
                print(f"Completed {t['id']} -> DONE")
            return 0

        if args.cmd == "recover":
            t = recover_task(args.root, args.task_id, to_state=args.to, reason=args.reason)
            if args.json:
                print(json.dumps(t, ensure_ascii=False, indent=2))
            else:
                print(f"Recovered {t['id']} -> {t['status']}")
            return 0

        if args.cmd == "approve":
            res = approve_task(
                args.root,
                args.task_id,
                approver=args.approver,
                decision=args.decision,
                scope=args.scope,
                notes=args.notes,
            )
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                r = res["receipt"]
                print(f"Recorded {r['decision']} receipt for {r['task_id']} at {res['receipt_path']}")
            return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
