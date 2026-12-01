"""Deterministic Blueprint finite state machine driver with role isolation and crash recovery."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import brief
import evidence
import task_ledger
import telemetry
import verify_router
from harness_common import (
    DEFAULT_ROOT,
    acquire_lock,
    atomic_write_text,
    changed_paths,
    detect_manifests,
    git_has_head,
    load_config,
    run_git,
    run_logged_command,
)

STATE_FILENAME = "blueprint-state.json"
LOCK_FILENAME = "blueprint.lock"
REVIEW_PACKET_FILENAME = "review-packet.md"
CONTEXT_REL_DIR = Path(".cache") / "context"

VALID_ROLES = ("Builder", "Verifier", "Reviewer", "Human")
_ROLE_MAP = {r.lower(): r for r in VALID_ROLES}
_GENERIC_ACTORS = frozenset({"", "main", "builder", "verifier", "reviewer", "human"})
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

_DOMAIN_CHECKLISTS: dict[str, list[str]] = {
    "frontend": [
        "UI layer avoids direct device/filesystem calls outside sanctioned bridge/IPC.",
        "Form validation, error handling, and E2E/Playwright coverage match Spec.",
    ],
    "rust": [
        "Realtime audio/video callbacks stay lock-free with zero heap allocation.",
        "Error propagation, boundary checks, and cargo-deny licenses are clean.",
    ],
    "python": [
        "Harness/adapter modules respect boundaries and negative error paths are tested.",
        "No secrets/PII written to logs, evidence, or persistent telemetry.",
    ],
    "contracts": [
        "Schema changes precede caller changes; generated bindings are synchronized.",
        "Breaking wire changes are explicitly accounted for or rejected.",
    ],
    "go": [
        "Context cancellation, error wrapping, and go vet/test assertions are intact.",
    ],
    "persistence": [
        "Historical SQLite migrations remain immutable; foreign keys and WAL constraints hold.",
    ],
}


class BlueprintError(ValueError):
    """Fail-closed exception for illegal state transitions, role violations, or breaker locks."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_task_id(task_id: str) -> str:
    raw = str(task_id or "").strip()
    if not raw or not _TASK_ID_RE.fullmatch(raw) or raw in {".", ".."}:
        raise BlueprintError(f"Invalid task_id: {task_id!r}")
    return raw


def normalize_role(role: str | None, *, default: str) -> str:
    raw = str(role or "").strip()
    if not raw:
        return default
    norm = _ROLE_MAP.get(raw.lower())
    if norm is None:
        raise BlueprintError(f"Invalid role {role!r}. Expected one of: {', '.join(VALID_ROLES)}")
    return norm


def _enforce_role(step: str, role: str, *, risk_level: str = "L2", packet_only: bool = False) -> None:
    if step == "start":
        allowed = {"Builder"}
    elif step == "verify":
        allowed = {"Builder"}
    elif step == "gate":
        allowed = {"Verifier"} if risk_level == "L3" else {"Verifier", "Builder"}
    elif step == "review":
        allowed = {"Reviewer", "Builder", "Verifier"} if packet_only else {"Reviewer"}
    elif step == "finish":
        allowed = {"Builder", "Human"}
    elif step == "recover":
        allowed = {"Builder", "Human"}
    elif step == "reset-breaker":
        allowed = {"Human"}
    else:
        allowed = set(VALID_ROLES)

    if role not in allowed:
        raise BlueprintError(
            f"Role isolation violation: role '{role}' cannot execute '{step}' "
            f"(risk={risk_level}; allowed={', '.join(sorted(allowed))})"
        )


def blueprint_state_path(root: Path, task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return evidence.run_dir_for_task(root, tid) / STATE_FILENAME


def blueprint_lock_path(root: Path, task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return evidence.run_dir_for_task(root, tid) / LOCK_FILENAME


def context_packet_path(root: Path, task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return root / CONTEXT_REL_DIR / f"{tid}.md"


def review_packet_path(root: Path, task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return evidence.run_dir_for_task(root, tid) / REVIEW_PACKET_FILENAME


def _resolve_task_record(root: Path, task_id: str) -> tuple[dict[str, Any], bool]:
    tid_probe = _validate_task_id(task_id)
    doc = task_ledger.load_tasks_doc(root)
    for t in doc.get("tasks") or []:
        if str(t.get("id") or "").lower() == tid_probe.lower():
            return t, False
    for row in reversed(task_ledger._read_archive_rows(root)):
        if str(row.get("id") or "").lower() == tid_probe.lower():
            return row, True
    raise BlueprintError(f"Task '{task_id}' not found in .ai/tasks.json or archive")


def _default_state(
    task: dict[str, Any],
    *,
    base_commit: str = "",
    spec_hash: str = "",
    stage: str | None = None,
) -> dict[str, Any]:
    tid = str(task["id"])
    now = _utc_now_iso()
    eff_stage = stage or str(task.get("status") or "TODO")
    return {
        "schema_version": 1,
        "task_id": tid,
        "stage": eff_stage,
        "risk_level": str(task.get("riskLevel") or "L2"),
        "base_commit": base_commit or str(task.get("baseCommit") or ""),
        "spec_path": str(task.get("specPath") or ""),
        "spec_hash": spec_hash or str(task.get("specHash") or ""),
        "context_packet_path": (CONTEXT_REL_DIR / f"{tid}.md").as_posix(),
        "review_packet_path": f".cache/harness/runs/{tid}/{REVIEW_PACKET_FILENAME}",
        "breaker_tripped": eff_stage == "BLOCKED",
        "repair_attempts": int(task.get("repairAttempts") or 0),
        "in_flight": None,
        "last_verify": None,
        "last_gate": None,
        "last_review": None,
        "actors": {},
        "history": [],
        "created_at": now,
        "updated_at": now,
    }


def read_blueprint_state(root: Path, task_id: str) -> dict[str, Any]:
    path = blueprint_state_path(root, task_id)
    if not path.is_file():
        raise BlueprintError(f"Missing blueprint state file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise BlueprintError(f"Corrupt blueprint-state.json '{path}': {exc}") from exc
    if not isinstance(data, dict) or data.get("task_id") != task_id:
        raise BlueprintError(f"Invalid blueprint-state.json structure or task_id mismatch in '{path}'")
    if not isinstance(data.get("history"), list):
        raise BlueprintError(f"Invalid blueprint-state.json history in '{path}'")
    return data


def write_blueprint_state(root: Path, task_id: str, state: dict[str, Any]) -> Path:
    tid = _validate_task_id(task_id)
    payload = dict(state)
    payload["schema_version"] = 1
    payload["task_id"] = tid
    payload["updated_at"] = _utc_now_iso()
    dest = blueprint_state_path(root, tid)
    atomic_write_text(dest, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return dest


def _load_existing_state(root: Path, task: dict[str, Any]) -> dict[str, Any]:
    tid = str(task["id"])
    path = blueprint_state_path(root, tid)
    if not path.is_file():
        return _default_state(task)
    return read_blueprint_state(root, tid)


def _append_history(
    state: dict[str, Any],
    *,
    step: str,
    role: str,
    actor: str,
    from_stage: str,
    to_stage: str,
    status: str,
    details: dict[str, Any] | None = None,
) -> None:
    entry: dict[str, Any] = {
        "step": step,
        "role": role,
        "actor": actor or role,
        "from_stage": from_stage,
        "to_stage": to_stage,
        "status": status,
        "at": _utc_now_iso(),
    }
    if details:
        entry["details"] = details
    hist = list(state.get("history") or [])
    hist.append(entry)
    state["history"] = hist


def _record_actor(state: dict[str, Any], role: str, actor: str) -> None:
    actors = dict(state.get("actors") or {})
    if actor and actor.strip():
        actors[role] = actor.strip()
    elif role not in actors:
        actors[role] = role
    state["actors"] = actors


def _dirty_worktree_paths(root: Path) -> list[str]:
    try:
        raw = subprocess.check_output(
            ["git", "-c", "core.quotepath=false", "status", "--porcelain", "-z"],
            cwd=root,
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise BlueprintError(f"Failed to inspect git status in '{root}': {exc}") from exc

    dirty: list[str] = []
    tokens = raw.split(b"\0")
    i = 0
    while i < len(tokens):
        rec = tokens[i]
        i += 1
        if not rec or len(rec) < 4:
            continue
        code = rec[:2].decode("ascii", errors="replace")
        path = rec[3:].decode("utf-8", errors="replace").replace("\\", "/")
        if code[0] in {"R", "C"} and i < len(tokens):
            # Consume original path in rename/copy NUL record.
            i += 1
        if path == ".cache" or path.startswith((".cache/", ".git/")):
            continue
        dirty.append(path)
    return sorted(set(dirty))


def _check_base_commit_ancestor(root: Path, base_commit: str) -> None:
    if not base_commit or not git_has_head(root):
        return
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", base_commit, "HEAD"],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise BlueprintError(
            f"Base commit '{base_commit}' is no longer an ancestor of HEAD; task requires rebase/recovery."
        )


def _spec_hash_for_task(root: Path, task: dict[str, Any]) -> str:
    spec_rel = str(task.get("specPath") or "").strip()
    if spec_rel:
        try:
            return evidence.compute_spec_hash(root, spec_rel)
        except evidence.EvidenceError as exc:
            raise BlueprintError(str(exc)) from exc
    recorded = str(task.get("specHash") or "").strip()
    if not recorded:
        raise BlueprintError(f"Task '{task['id']}' has no specPath or specHash")
    return recorded


def _assert_breaker_clear(root: Path, task_id: str, task: dict[str, Any]) -> None:
    max_repair = int((load_config(root).get("budget") or {}).get("maxRepairAttempts", 2))
    rb = telemetry.inspect_repair_breaker(root, task_id, max_attempts=max_repair)
    if rb.get("tripped"):
        raise BlueprintError(
            f"Repair circuit breaker is tripped for '{task_id}': {rb.get('reason')}. "
            f"Human must run `python scripts/harness/blueprint.py reset-breaker {task_id} --role Human --reason \"...\"`."
        )
    if str(task.get("status") or "") == "BLOCKED":
        raise BlueprintError(
            f"Task '{task_id}' is BLOCKED. Resolve the blocker or run human reset/recover before continuing."
        )


def _compile_context_packet(
    root: Path,
    task_id: str,
    *,
    base_commit: str,
    spec_hash: str,
) -> Path:
    tb = brief.build_task_brief(root, task_id)
    if not tb:
        raise BlueprintError(f"Task '{task_id}' not found when compiling context packet")

    cfg = load_config(root)
    budget = cfg.get("budget") or {}
    branch = run_git(root, "rev-parse", "--abbrev-ref", "HEAD").strip() or "no-git"

    spec_rel = str(tb.get("specPath") or "").strip()
    spec_body = ""
    if spec_rel and (root / spec_rel).is_file():
        spec_body = (root / spec_rel).read_text(encoding="utf-8-sig", errors="replace").strip()

    rule_sections: list[str] = []
    for rel_rule in tb.get("recommendedRules") or []:
        rule_path = root / rel_rule
        if rule_path.is_file():
            rule_text = rule_path.read_text(encoding="utf-8-sig", errors="replace").strip()
            rule_sections.append(f"### Rule: {rel_rule}\n{rule_text}")

    handoff_path = root / task_ledger.HANDOFF_REL
    handoff_text = handoff_path.read_text(encoding="utf-8-sig", errors="replace").strip() if handoff_path.is_file() else "(none)"

    parts = [
        f"# Task Context Packet: {tb['id']}",
        f"- Title: {tb.get('title', '')}",
        f"- Risk: {tb.get('riskLevel', 'L2')} | Branch: {branch} | BaseCommit: {base_commit or 'none'}",
        f"- Spec: {spec_rel} (sha256: {spec_hash})",
        f"- Boundaries: {', '.join(tb.get('boundaries') or []) or 'none'}",
        f"- Acceptance: {tb.get('acceptance', '')}",
        (
            f"- Budget Caps: warn={budget.get('warnCtxTokens', 150000)}/{budget.get('warnTurns', 38)} | "
            f"critical={budget.get('criticalCtxTokens', 180000)}/{budget.get('maxTurns', 45)} | "
            f"maxRepairAttempts={budget.get('maxRepairAttempts', 2)}"
        ),
        "## Spec Content\n" + (spec_body or "(empty)"),
        "## Recommended Rules\n" + ("\n\n".join(rule_sections) if rule_sections else "(none)"),
        "## Current Handoff\n" + handoff_text,
    ]
    out_path = context_packet_path(root, task_id)
    atomic_write_text(out_path, "\n\n".join(parts) + "\n")
    return out_path


def _build_domain_checklist(domains: list[str], risk_level: str, gate_data: dict[str, Any] | None) -> list[str]:
    checklist = [
        "Verify implementation strictly satisfies Spec boundaries and negative acceptance constraints.",
        "Confirm no anti-cheat bypasses, suppressed lints, or unverified test dilutions exist.",
        "Confirm no secrets, raw credentials, or unredacted PII appear in code or evidence.",
    ]
    for d in domains:
        checklist.extend(_DOMAIN_CHECKLISTS.get(d, []))
    if risk_level == "L3" or (gate_data and gate_data.get("human_gates_required")):
        checklist.append("L3/Human-Gate: confirm Verifier gate + runtime evals pass and flag human confirmation items.")
    for w in (gate_data or {}).get("warnings") or []:
        if "assertion-net-decrease" in str(w):
            checklist.append(f"Assertion Net-Decrease Warning: {w}")
    return checklist


def _compile_review_packet(
    root: Path,
    task: dict[str, Any],
    *,
    base_commit: str,
    spec_hash: str,
    tree_hash: str,
    gate_data: dict[str, Any] | None = None,
    eval_data: dict[str, Any] | None = None,
) -> Path:
    tid = str(task["id"])
    risk_level = str(task.get("riskLevel") or "L2")
    spec_rel = str(task.get("specPath") or "").strip()
    spec_body = ""
    if spec_rel and (root / spec_rel).is_file():
        spec_body = (root / spec_rel).read_text(encoding="utf-8-sig", errors="replace").strip()

    domains = list((gate_data or {}).get("domains") or [])
    if not domains:
        paths = changed_paths(root, base_commit or None)
        domains = verify_router.select_domains(root, paths)

    checklist = _build_domain_checklist(domains, risk_level, gate_data)
    checklist_md = "\n".join(f"- [ ] {item}" for item in checklist)
    gate_summary = (
        f"status={gate_data.get('status')} | domains={', '.join(domains) or 'none'} "
        f"| human_gates_required={bool(gate_data.get('human_gates_required', False))}"
        if gate_data
        else "missing"
    )
    eval_summary = (
        f"status={eval_data.get('status')} | scope={eval_data.get('scope')} "
        f"| passed={eval_data.get('passed_cases')}/{eval_data.get('total_cases')}"
        if eval_data
        else "not-recorded"
    )
    diff_packet = brief.build_review_packet(root, base_ref=base_commit or None)

    parts = [
        f"# Adversarial Review Packet: {tid} ({risk_level})",
        f"- BaseCommit: {base_commit or 'HEAD'}",
        f"- Spec: {spec_rel} (spec_hash={spec_hash})",
        f"- WorktreeTreeHash: {tree_hash}",
        f"- Gate: {gate_summary}",
        f"- Eval: {eval_summary}",
        f"- Acceptance: {task.get('acceptance', '')}",
        "## Adversarial Review Checklist\n" + checklist_md,
        "## Spec Excerpt\n" + (spec_body or "(none)"),
        (
            "## Required Review Output Schema\n"
            f"Write JSON conforming to `.ai/schemas/review-report.schema.json` to "
            f"`.cache/harness/runs/{tid}/review.json` with:\n"
            f"- `task_id`: `{tid}`\n"
            f"- `worktree_tree_hash`: `{tree_hash}`\n"
            f"- `spec_hash`: `{spec_hash}`\n"
            "- `reviewer_role`: `Reviewer` (never `Builder` or `Verifier`)\n"
            "- `verdict`: `PASS` | `FAIL` | `NEEDS_HUMAN` | `BLOCKED`\n"
            "- `findings`, `checked_areas`, `unchecked_areas`"
        ),
        diff_packet,
    ]
    dest = review_packet_path(root, tid)
    atomic_write_text(dest, "\n\n".join(parts) + "\n")
    return dest


def _record_failure_and_maybe_block(
    root: Path,
    task_id: str,
    state: dict[str, Any],
    *,
    step: str,
    role: str,
    actor: str,
    error_text: str,
    checks: list[dict[str, Any]],
    current_tree: str,
) -> dict[str, Any]:
    cfg = load_config(root)
    max_repair = int((cfg.get("budget") or {}).get("maxRepairAttempts", 2))
    sig = telemetry.normalize_error_signature(error_text, root=root)
    rep = telemetry.record_repair_attempt(root, task_id, error_text, max_attempts=max_repair, signature=sig)

    task_now, _ = _resolve_task_record(root, task_id)
    cur_status = str(task_now.get("status") or "")
    if cur_status == "VERIFYING":
        task_now = task_ledger.transition_task(root, task_id, "IMPLEMENTING", reason=f"{step} failed: {sig[:80]}")

    tripped = bool(rep.get("tripped"))
    if tripped and str(task_now.get("status") or "") != "BLOCKED":
        task_now = task_ledger.transition_task(root, task_id, "BLOCKED", reason=f"repair limit reached: {sig[:80]}")

    new_stage = "BLOCKED" if tripped else "IMPLEMENTING"
    compressed = evidence.sanitize_summary(error_text, max_chars=800)
    state["stage"] = new_stage
    state["breaker_tripped"] = tripped
    state["repair_attempts"] = int(task_now.get("repairAttempts") or rep["count"])
    state["in_flight"] = None
    record_info = {
        "status": "FAIL",
        "tree_hash": current_tree,
        "error_signature": sig,
        "repair_count": rep["count"],
        "max_attempts": rep["max_attempts"],
        "tripped": tripped,
        "summary": compressed,
        "checks": checks,
        "at": _utc_now_iso(),
    }
    if step == "verify":
        state["last_verify"] = record_info
    else:
        state["last_gate"] = record_info
        state["last_verify"] = None

    _append_history(
        state,
        step=step,
        role=role,
        actor=actor,
        from_stage="VERIFYING",
        to_stage=new_stage,
        status="FAIL",
        details={"signature": sig, "repair_count": rep["count"], "tripped": tripped},
    )
    write_blueprint_state(root, task_id, state)
    return {
        "ok": False,
        "task_id": task_id,
        "stage": new_stage,
        "role": role,
        "error_signature": sig,
        "repair_count": rep["count"],
        "max_attempts": rep["max_attempts"],
        "breaker_tripped": tripped,
        "summary": compressed,
        "checks": checks,
    }


def start_slice(
    root: Path,
    task_id: str,
    *,
    role: str = "Builder",
    actor: str = "",
    force: bool = False,
    allow_template: bool = False,
) -> dict[str, Any]:
    eff_role = normalize_role(role, default="Builder")
    _enforce_role("start", eff_role)

    task, archived = _resolve_task_record(root, task_id)
    if archived:
        raise BlueprintError(f"Task '{task['id']}' is already archived as DONE")
    tid = str(task["id"])

    with acquire_lock(blueprint_lock_path(root, tid)):
        task, _ = _resolve_task_record(root, tid)
        if str(task.get("status") or "") != "TODO":
            raise BlueprintError(
                f"Cannot start '{tid}' from status '{task.get('status')}'; task must be TODO (use recover/status instead)"
            )

        dirty = _dirty_worktree_paths(root)
        if dirty:
            sample = ", ".join(dirty[:8])
            raise BlueprintError(f"Workspace must be clean before starting '{tid}'; dirty file(s): {sample}")

        eff_actor = actor.strip() or eff_role
        claimed = task_ledger.claim_task(
            root,
            tid,
            owner=eff_actor,
            force=force,
            allow_template=allow_template,
        )
        base_commit = str(claimed.get("baseCommit") or run_git(root, "rev-parse", "HEAD").strip())
        spec_hash = str(claimed.get("specHash") or _spec_hash_for_task(root, claimed))

        implementing = task_ledger.transition_task(root, tid, "IMPLEMENTING", reason="blueprint start")
        ctx_path = _compile_context_packet(root, tid, base_commit=base_commit, spec_hash=spec_hash)

        state = _default_state(implementing, base_commit=base_commit, spec_hash=spec_hash, stage="IMPLEMENTING")
        _record_actor(state, eff_role, eff_actor)
        _append_history(
            state,
            step="start",
            role=eff_role,
            actor=eff_actor,
            from_stage="TODO",
            to_stage="IMPLEMENTING",
            status="PASS",
            details={"base_commit": base_commit, "context_packet_path": state["context_packet_path"]},
        )
        state_path = write_blueprint_state(root, tid, state)

    return {
        "ok": True,
        "task_id": tid,
        "stage": "IMPLEMENTING",
        "role": eff_role,
        "base_commit": base_commit,
        "spec_hash": spec_hash,
        "context_packet_path": ctx_path.relative_to(root).as_posix(),
        "state_path": state_path.relative_to(root).as_posix(),
    }


def verify_slice(
    root: Path,
    task_id: str,
    *,
    role: str = "Builder",
    actor: str = "",
    strict_domains: bool = False,
) -> dict[str, Any]:
    eff_role = normalize_role(role, default="Builder")
    _enforce_role("verify", eff_role)

    task, archived = _resolve_task_record(root, task_id)
    if archived:
        raise BlueprintError(f"Task '{task['id']}' is already DONE")
    tid = str(task["id"])

    with acquire_lock(blueprint_lock_path(root, tid)):
        task, _ = _resolve_task_record(root, tid)
        _assert_breaker_clear(root, tid, task)
        state = _load_existing_state(root, task)

        cur_status = str(task.get("status") or "")
        if cur_status not in {"IMPLEMENTING", "VERIFYING"}:
            raise BlueprintError(f"Cannot run verify on '{tid}' from status '{cur_status}'")
        if state.get("stage") == "BLOCKED":
            raise BlueprintError(f"Blueprint state for '{tid}' is BLOCKED; run reset-breaker first")

        base_commit = str(state.get("base_commit") or task.get("baseCommit") or "")
        _check_base_commit_ancestor(root, base_commit)

        eff_actor = actor.strip() or eff_role
        _record_actor(state, eff_role, eff_actor)
        state["in_flight"] = {"step": "verify", "role": eff_role, "actor": eff_actor, "started_at": _utc_now_iso()}
        write_blueprint_state(root, tid, state)

        if cur_status == "IMPLEMENTING":
            task = task_ledger.transition_task(root, tid, "VERIFYING", reason="blueprint verify")

        cfg = load_config(root)
        paths = changed_paths(root, base_commit or None)
        selected_domains, _unknown = verify_router.select_domains_and_unknown(root, paths)
        manifest_map = detect_manifests(root, cfg)
        domains_cfg: dict[str, Any] = cfg.get("domains") or {}

        checks_out: list[dict[str, Any]] = []
        failures: list[str] = []

        changed_py = [p for p in paths if p.endswith(".py") and (root / p).is_file()]
        if changed_py:
            syntax_prog = (
                "import pathlib, sys; "
                "[compile(pathlib.Path(p).read_text(encoding='utf-8-sig'), p, 'exec') for p in sys.argv[1:]]"
            )
            res_py = run_logged_command(
                [sys.executable, "-B", "-c", syntax_prog, *changed_py],
                root,
                f"verify-{tid}-pysyntax",
                tail_lines=30,
                timeout=60,
            )
            checks_out.append({
                "name": "core:py_syntax",
                "status": "PASS" if res_py["ok"] else "FAIL",
                "returncode": res_py["returncode"],
                "duration_ms": res_py["duration_ms"],
                "log_relpath": res_py["log_relpath"],
                "tail": evidence.sanitize_summary(res_py["tail"], max_chars=400),
            })
            if not res_py["ok"]:
                failures.append(res_py["tail"] or f"py_syntax failed (exit={res_py['returncode']})")

        for dname in selected_domains:
            dcfg = domains_cfg.get(dname) or {}
            m_info = manifest_map.get(dname) or {}
            if not m_info.get("active"):
                if strict_domains:
                    msg = f"domain-missing-manifest: '{dname}' has no manifest under --strict-domains"
                    failures.append(msg)
                    checks_out.append({"name": f"domain:{dname}", "status": "FAIL", "returncode": 2, "duration_ms": 0, "log_relpath": "", "tail": msg})
                else:
                    checks_out.append({"name": f"domain:{dname}", "status": "SKIPPED_NO_MANIFEST", "returncode": 0, "duration_ms": 0, "log_relpath": "", "tail": ""})
                continue

            raw_checks = dcfg.get("fastChecks") or dcfg.get("checks") or []
            timeout = int(dcfg.get("timeoutSeconds") or 180)
            for idx, cmd_spec in enumerate(raw_checks):
                cmd_label = " ".join(cmd_spec) if isinstance(cmd_spec, list) else str(cmd_spec)
                chk_name = f"{dname}:{cmd_label}"
                try:
                    argv = verify_router._parse_check_command(cmd_spec)
                except ValueError as exc:
                    failures.append(f"{chk_name}: {exc}")
                    checks_out.append({"name": chk_name, "status": "FAIL", "returncode": 2, "duration_ms": 0, "log_relpath": "", "tail": str(exc)})
                    continue

                res = run_logged_command(argv, root, f"verify-{tid}-{dname}-{idx}", tail_lines=30, timeout=timeout)
                checks_out.append({
                    "name": chk_name,
                    "status": "PASS" if res["ok"] else "FAIL",
                    "returncode": res["returncode"],
                    "duration_ms": res["duration_ms"],
                    "log_relpath": res["log_relpath"],
                    "tail": evidence.sanitize_summary(res["tail"], max_chars=400),
                })
                if not res["ok"]:
                    body = verify_router._read_log_body(res["log_path"]) or res["tail"]
                    failures.append(body or f"{chk_name} failed (exit={res['returncode']})")

        current_tree = evidence.compute_worktree_tree_hash(root)
        if failures:
            return _record_failure_and_maybe_block(
                root,
                tid,
                state,
                step="verify",
                role=eff_role,
                actor=eff_actor,
                error_text="\n".join(failures),
                checks=checks_out,
                current_tree=current_tree,
            )

        state["stage"] = "VERIFYING"
        state["breaker_tripped"] = False
        state["in_flight"] = None
        state["last_verify"] = {
            "status": "PASS",
            "tree_hash": current_tree,
            "domains": selected_domains,
            "paths": paths,
            "checks": checks_out,
            "summary": f"verify passed ({len(checks_out)} check(s))",
            "at": _utc_now_iso(),
        }
        _append_history(
            state,
            step="verify",
            role=eff_role,
            actor=eff_actor,
            from_stage=cur_status,
            to_stage="VERIFYING",
            status="PASS",
            details={"tree_hash": current_tree, "domains": selected_domains},
        )
        write_blueprint_state(root, tid, state)

    return {
        "ok": True,
        "task_id": tid,
        "stage": "VERIFYING",
        "role": eff_role,
        "tree_hash": current_tree,
        "domains": selected_domains,
        "checks": checks_out,
    }


def _run_runtime_profiles(
    root: Path,
    cfg: dict[str, Any],
    task_id: str,
    *,
    spec_hash: str,
    tree_hash: str,
) -> dict[str, Any]:
    profiles = cfg.get("profiles") or {}
    items: list[dict[str, Any]] = []
    failures: list[str] = []
    any_enabled = False
    total_cases = 0
    passed_cases = 0
    failed_cases = 0

    for pname in ("evals", "webview", "mediaRealtime", "windowsDesktop"):
        pcfg = profiles.get(pname)
        if not isinstance(pcfg, dict) or not bool(pcfg.get("enabled", False)):
            items.append({
                "name": f"profile:{pname}",
                "status": "NOT_APPLICABLE",
                "required": False,
                "summary": f"profile '{pname}' disabled (NOT_APPLICABLE)",
            })
            continue

        any_enabled = True
        total_cases += 1
        cmd_spec = pcfg.get("command")
        argv: list[str] | None = None
        if cmd_spec:
            try:
                argv = verify_router._parse_check_command(cmd_spec)
            except ValueError as exc:
                failed_cases += 1
                msg = f"profile:{pname} invalid command: {exc}"
                failures.append(msg)
                items.append({"name": f"profile:{pname}", "status": "FAIL", "required": True, "summary": msg})
                continue
        elif pname == "evals":
            offline_test = root / "evals" / "providers" / "test_offline_guard.py"
            cfg_file = root / str(pcfg.get("configPath") or "evals/promptfooconfig.yaml")
            if offline_test.is_file():
                argv = [sys.executable, "-m", "unittest", "evals/providers/test_offline_guard.py"]
            elif cfg_file.is_file() and shutil.which("npx"):
                argv = ["npx", "promptfoo", "eval", "-c", cfg_file.relative_to(root).as_posix(), "--no-progress-bar"]
        elif pname == "webview":
            if (root / "playwright.config.ts").is_file() and shutil.which("npx"):
                argv = ["npx", "playwright", "test"]
        elif pname == "mediaRealtime":
            if (root / "scripts" / "harness" / "bench_gate.py").is_file():
                argv = [sys.executable, "scripts/harness/bench_gate.py", "--gate"]
        elif pname == "windowsDesktop":
            if (root / "src-tauri" / "Cargo.toml").is_file() and shutil.which("cargo"):
                argv = ["cargo", "test", "--manifest-path", "src-tauri/Cargo.toml"]

        if not argv:
            failed_cases += 1
            msg = f"profile:{pname} enabled but required runner/suite is missing (fail-closed)"
            failures.append(msg)
            items.append({"name": f"profile:{pname}", "status": "FAIL", "required": True, "summary": msg})
            continue

        res = run_logged_command(argv, root, f"eval-{task_id}-{pname}", tail_lines=30, timeout=180)
        if res["ok"]:
            passed_cases += 1
            items.append({
                "name": f"profile:{pname}",
                "status": "PASS",
                "required": True,
                "log_relpath": res["log_relpath"][:512],
                "duration_ms": int(res["duration_ms"]),
                "summary": f"exit=0 ({res['duration_ms']}ms)",
            })
        else:
            failed_cases += 1
            tail_s = evidence.sanitize_summary(res["tail"] or f"exit={res['returncode']}", max_chars=400)
            failures.append(f"profile:{pname} failed: {tail_s}")
            items.append({
                "name": f"profile:{pname}",
                "status": "FAIL",
                "required": True,
                "log_relpath": res["log_relpath"][:512],
                "duration_ms": int(res["duration_ms"]),
                "summary": tail_s,
            })

    eval_status = "NOT_APPLICABLE" if not any_enabled else ("PASS" if not failures else "FAIL")
    evidence.record_eval_evidence(
        root,
        task_id,
        spec_hash=spec_hash,
        worktree_tree_hash=tree_hash,
        scope="runtime-profiles",
        total_cases=total_cases,
        passed_cases=passed_cases,
        failed_cases=failed_cases,
        critical_failures=failed_cases,
        items=items,
        required=any_enabled,
        status=eval_status,
        summary="; ".join(failures) if failures else f"runtime evals: {eval_status}",
    )
    return {
        "ok": len(failures) == 0,
        "status": eval_status,
        "required": any_enabled,
        "failures": failures,
        "items": items,
    }


def gate_slice(
    root: Path,
    task_id: str,
    *,
    role: str = "Verifier",
    actor: str = "",
    strict_domains: bool = False,
    run_oss: bool = False,
    require_oss: bool = False,
    baseline_path: Path | None = None,
) -> dict[str, Any]:
    eff_role = normalize_role(role, default="Verifier")
    task, archived = _resolve_task_record(root, task_id)
    if archived:
        raise BlueprintError(f"Task '{task['id']}' is already DONE")
    tid = str(task["id"])
    risk_level = str(task.get("riskLevel") or "L2")
    _enforce_role("gate", eff_role, risk_level=risk_level)

    with acquire_lock(blueprint_lock_path(root, tid)):
        task, _ = _resolve_task_record(root, tid)
        _assert_breaker_clear(root, tid, task)
        state = _load_existing_state(root, task)

        cur_status = str(task.get("status") or "")
        if cur_status != "VERIFYING":
            raise BlueprintError(
                f"Cannot run gate on '{tid}' from status '{cur_status}'; must pass `verify` first (VERIFYING)"
            )
        if state.get("stage") in {"REVIEWING", "WAITING_HUMAN", "READY_TO_COMMIT", "DONE", "BLOCKED"}:
            raise BlueprintError(f"Blueprint stage mismatch: task={cur_status}, blueprint_stage={state.get('stage')}")

        eff_actor = actor.strip() or eff_role
        if risk_level == "L3" and eff_actor.lower() not in _GENERIC_ACTORS:
            builder_actor = str((state.get("actors") or {}).get("Builder") or "").strip().lower()
            if builder_actor and builder_actor == eff_actor.lower():
                raise BlueprintError("Role isolation violation: L3 Verifier actor must be distinct from Builder actor")

        tree_before = evidence.compute_worktree_tree_hash(root)
        last_v = state.get("last_verify")
        if not isinstance(last_v, dict) or last_v.get("status") != "PASS":
            raise BlueprintError(f"Cannot run gate on '{tid}': no passing verify record found")
        if last_v.get("tree_hash") != tree_before:
            raise BlueprintError(
                f"Worktree changed since last passing verify ({last_v.get('tree_hash')} != {tree_before}); "
                "re-run `verify` before `gate`"
            )

        base_commit = str(state.get("base_commit") or task.get("baseCommit") or "")
        _check_base_commit_ancestor(root, base_commit)
        spec_hash = _spec_hash_for_task(root, task)

        _record_actor(state, eff_role, eff_actor)
        state["in_flight"] = {"step": "gate", "role": eff_role, "actor": eff_actor, "started_at": _utc_now_iso()}
        write_blueprint_state(root, tid, state)

        gate_report = verify_router.evaluate_completion_gate(
            root,
            base_ref=base_commit or None,
            strict_domains=strict_domains,
            run_oss=run_oss,
            require_oss=require_oss,
            baseline_path=baseline_path,
            task_id=tid,
        )
        tree_after_gate = evidence.compute_worktree_tree_hash(root)
        if tree_after_gate != tree_before:
            state["in_flight"] = None
            write_blueprint_state(root, tid, state)
            raise BlueprintError(
                "Role isolation violation: Verifier/gate mutated business worktree during gate execution"
            )

        verify_router._persist_gate_artifacts(root, gate_report)
        cfg = load_config(root)
        eval_res = _run_runtime_profiles(root, cfg, tid, spec_hash=spec_hash, tree_hash=tree_before)

        tree_after_eval = evidence.compute_worktree_tree_hash(root)
        if tree_after_eval != tree_before:
            state["in_flight"] = None
            write_blueprint_state(root, tid, state)
            raise BlueprintError(
                "Role isolation violation: Verifier/eval mutated business worktree during gate execution"
            )

        all_issues = list(gate_report.get("issues") or []) + list(eval_res.get("failures") or [])
        if all_issues:
            return _record_failure_and_maybe_block(
                root,
                tid,
                state,
                step="gate",
                role=eff_role,
                actor=eff_actor,
                error_text="\n".join(all_issues),
                checks=list(gate_report.get("items") or []) + list(eval_res.get("items") or []),
                current_tree=tree_before,
            )

        gate_data = evidence.read_evidence(root, tid, "gate", verify_worktree=True, expected_spec_hash=spec_hash, expected_tree_hash=tree_before)
        eval_data = evidence.read_evidence(root, tid, "eval", verify_worktree=True, expected_spec_hash=spec_hash, expected_tree_hash=tree_before)
        pkt_path = _compile_review_packet(
            root,
            task,
            base_commit=base_commit,
            spec_hash=spec_hash,
            tree_hash=tree_before,
            gate_data=gate_data,
            eval_data=eval_data,
        )

        task_ledger.transition_task(root, tid, "REVIEWING", reason="blueprint gate passed")
        state["stage"] = "REVIEWING"
        state["in_flight"] = None
        state["last_gate"] = {
            "status": "PASS",
            "tree_hash": tree_before,
            "eval_status": eval_res["status"],
            "human_gates_required": bool(gate_report.get("humanGatesRequired", False)),
            "domains": list(gate_report.get("domains") or []),
            "at": _utc_now_iso(),
        }
        _append_history(
            state,
            step="gate",
            role=eff_role,
            actor=eff_actor,
            from_stage="VERIFYING",
            to_stage="REVIEWING",
            status="PASS",
            details={"tree_hash": tree_before, "eval_status": eval_res["status"]},
        )
        write_blueprint_state(root, tid, state)

    return {
        "ok": True,
        "task_id": tid,
        "stage": "REVIEWING",
        "role": eff_role,
        "tree_hash": tree_before,
        "eval_status": eval_res["status"],
        "human_gates_required": bool(gate_report.get("humanGatesRequired", False)),
        "review_packet_path": pkt_path.relative_to(root).as_posix(),
    }


def _ingest_review_report(
    root: Path,
    task_id: str,
    *,
    spec_hash: str,
    tree_hash: str,
    report_path: Path | None,
) -> dict[str, Any]:
    src = report_path if report_path is not None else evidence.evidence_path(root, task_id, "review")
    if not src.is_file():
        raise BlueprintError(
            f"Missing review report '{src}'. Generate packet with `review --packet-only` and run isolated Reviewer first."
        )
    try:
        raw = json.loads(src.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise BlueprintError(f"Invalid JSON in review report '{src}': {exc}") from exc
    if not isinstance(raw, dict):
        raise BlueprintError(f"Review report '{src}' must be a JSON object")

    rep_role = str(raw.get("reviewer_role") or "").strip().lower()
    if rep_role in {"builder", "verifier"}:
        raise BlueprintError(
            f"Role isolation violation: review report '{src}' was authored by '{raw.get('reviewer_role')}', not Reviewer"
        )

    # Normalize standalone review-report.schema.json payloads into full evidence.json if envelope keys absent.
    if raw.get("kind") != "review" or "status" not in raw or "required" not in raw or "created_at" not in raw:
        errs = evidence.validate_review_report(root, raw)
        if errs:
            raise BlueprintError(f"Invalid review report '{src}': {'; '.join(errs)}")
        if raw.get("task_id") != task_id:
            raise BlueprintError(f"Review report task_id mismatch: expected {task_id!r}, got {raw.get('task_id')!r}")
        if raw.get("spec_hash") != spec_hash:
            raise BlueprintError(f"Stale review report spec_hash: {raw.get('spec_hash')} != {spec_hash}")
        if raw.get("worktree_tree_hash") != tree_hash:
            raise BlueprintError(f"Stale review report worktree_tree_hash: {raw.get('worktree_tree_hash')} != {tree_hash}")
        evidence.record_review_evidence(
            root,
            task_id,
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            verdict=str(raw["verdict"]),
            findings=list(raw["findings"]),
            checked_areas=list(raw["checked_areas"]),
            unchecked_areas=list(raw["unchecked_areas"]),
            reviewer_role=str(raw.get("reviewer_role") or "Reviewer"),
            summary=str(raw.get("summary") or ""),
            items=list(raw.get("items") or ()),
        )

    data = evidence.read_evidence(
        root,
        task_id,
        "review",
        verify_worktree=True,
        expected_spec_hash=spec_hash,
        expected_tree_hash=tree_hash,
    )
    persisted_role = str(data.get("reviewer_role") or "").strip().lower()
    if persisted_role in {"builder", "verifier"}:
        raise BlueprintError(f"Role isolation violation: persisted review.json has reviewer_role='{data.get('reviewer_role')}'")
    return data


def review_slice(
    root: Path,
    task_id: str,
    *,
    role: str = "Reviewer",
    actor: str = "",
    packet_only: bool = False,
    report_path: Path | None = None,
) -> dict[str, Any]:
    eff_role = normalize_role(role, default="Reviewer")
    task, archived = _resolve_task_record(root, task_id)
    if archived:
        raise BlueprintError(f"Task '{task['id']}' is already DONE")
    tid = str(task["id"])
    risk_level = str(task.get("riskLevel") or "L2")
    _enforce_role("review", eff_role, risk_level=risk_level, packet_only=packet_only)

    with acquire_lock(blueprint_lock_path(root, tid)):
        task, _ = _resolve_task_record(root, tid)
        _assert_breaker_clear(root, tid, task)
        state = _load_existing_state(root, task)

        cur_status = str(task.get("status") or "")
        if cur_status != "REVIEWING":
            raise BlueprintError(
                f"Cannot run review on '{tid}' from status '{cur_status}'; must pass `gate` first (REVIEWING)"
            )

        tree_before = evidence.compute_worktree_tree_hash(root)
        spec_hash = _spec_hash_for_task(root, task)
        gate_data = evidence.read_evidence(
            root,
            tid,
            "gate",
            verify_worktree=True,
            expected_spec_hash=spec_hash,
            expected_tree_hash=tree_before,
        )
        if not evidence.is_passing_evidence(gate_data):
            raise BlueprintError(f"Cannot run review on '{tid}': gate.json is not passing")

        eval_path = evidence.evidence_path(root, tid, "eval")
        eval_data = (
            evidence.read_evidence(root, tid, "eval", verify_worktree=True, expected_spec_hash=spec_hash, expected_tree_hash=tree_before)
            if eval_path.is_file()
            else None
        )
        base_commit = str(state.get("base_commit") or task.get("baseCommit") or "")
        pkt_path = _compile_review_packet(
            root,
            task,
            base_commit=base_commit,
            spec_hash=spec_hash,
            tree_hash=tree_before,
            gate_data=gate_data,
            eval_data=eval_data,
        )

        if packet_only:
            return {
                "ok": True,
                "task_id": tid,
                "stage": "REVIEWING",
                "role": eff_role,
                "packet_only": True,
                "tree_hash": tree_before,
                "review_packet_path": pkt_path.relative_to(root).as_posix(),
            }

        eff_actor = actor.strip() or eff_role
        builder_actor = str((state.get("actors") or {}).get("Builder") or "").strip().lower()
        if eff_actor.lower() not in _GENERIC_ACTORS and builder_actor and builder_actor == eff_actor.lower():
            raise BlueprintError("Role isolation violation: Reviewer actor cannot match Builder actor")

        _record_actor(state, eff_role, eff_actor)
        state["in_flight"] = {"step": "review", "role": eff_role, "actor": eff_actor, "started_at": _utc_now_iso()}
        write_blueprint_state(root, tid, state)

        rev = _ingest_review_report(root, tid, spec_hash=spec_hash, tree_hash=tree_before, report_path=report_path)
        tree_after = evidence.compute_worktree_tree_hash(root)
        if tree_after != tree_before:
            state["in_flight"] = None
            write_blueprint_state(root, tid, state)
            raise BlueprintError("Role isolation violation: business worktree changed during review")

        verdict = str(rev.get("verdict") or "")
        human_required = (risk_level == "L3") or bool(gate_data.get("human_gates_required", False))
        if verdict == "PASS":
            target_state = "WAITING_HUMAN" if human_required else "READY_TO_COMMIT"
        elif verdict == "NEEDS_HUMAN":
            target_state = "WAITING_HUMAN"
        elif verdict == "FAIL":
            target_state = "IMPLEMENTING"
        elif verdict == "BLOCKED":
            target_state = "BLOCKED"
        else:
            raise BlueprintError(f"Unsupported review verdict: {verdict!r}")

        task_ledger.transition_task(root, tid, target_state, reason=f"blueprint review verdict={verdict}")
        if verdict in {"FAIL", "BLOCKED"}:
            telemetry.record_event(
                root,
                "review_return",
                task_id=tid,
                details={"verdict": verdict, "findings": len(rev.get("findings") or [])},
            )
            # Invalidate verify/gate so Builder must re-verify after fixing review issues.
            state["last_verify"] = None
            state["last_gate"] = None

        state["stage"] = target_state
        state["breaker_tripped"] = target_state == "BLOCKED"
        state["in_flight"] = None
        state["last_review"] = {
            "verdict": verdict,
            "tree_hash": tree_before,
            "reviewer_role": str(rev.get("reviewer_role") or "Reviewer"),
            "findings_count": len(rev.get("findings") or []),
            "at": _utc_now_iso(),
        }
        _append_history(
            state,
            step="review",
            role=eff_role,
            actor=eff_actor,
            from_stage="REVIEWING",
            to_stage=target_state,
            status="PASS" if verdict in {"PASS", "NEEDS_HUMAN"} else "FAIL",
            details={"verdict": verdict, "tree_hash": tree_before},
        )
        write_blueprint_state(root, tid, state)

    return {
        "ok": verdict in {"PASS", "NEEDS_HUMAN"},
        "task_id": tid,
        "stage": target_state,
        "verdict": verdict,
        "role": eff_role,
        "tree_hash": tree_before,
        "human_gates_required": human_required or verdict == "NEEDS_HUMAN",
        "review_packet_path": pkt_path.relative_to(root).as_posix(),
    }


def finish_slice(
    root: Path,
    task_id: str,
    *,
    commit_sha: str,
    role: str = "Builder",
    actor: str = "",
    archive: bool = True,
) -> dict[str, Any]:
    eff_role = normalize_role(role, default="Builder")
    _enforce_role("finish", eff_role)

    task, archived = _resolve_task_record(root, task_id)
    tid = str(task["id"])

    with acquire_lock(blueprint_lock_path(root, tid)):
        task, archived = _resolve_task_record(root, tid)
        if not archived:
            _assert_breaker_clear(root, tid, task)

        resolved_sha = evidence.resolve_commit_sha(root, commit_sha)
        commit_tree = evidence.compute_commit_tree_hash(root, resolved_sha)

        if archived:
            completed = task_ledger.complete_task(root, tid, commit_sha=resolved_sha, archive=archive)
            traced = evidence.trace_final_evidence(root, tid)
            return {
                "ok": True,
                "task_id": tid,
                "stage": "DONE",
                "commit_sha": resolved_sha,
                "commit_tree_hash": traced["worktree_tree_hash"],
                "role": eff_role,
                "archived": True,
                "status": completed.get("status", "DONE"),
            }

        state = _load_existing_state(root, task)
        cur_status = str(task.get("status") or "")
        if cur_status == "WAITING_HUMAN":
            # Verify out-of-band human receipt before advancing WAITING_HUMAN -> READY_TO_COMMIT.
            task = task_ledger.transition_task(root, tid, "READY_TO_COMMIT", reason="human approval verified")
            cur_status = "READY_TO_COMMIT"

        if cur_status not in {"READY_TO_COMMIT", "DONE"}:
            raise BlueprintError(
                f"Cannot finish '{tid}' from status '{cur_status}'; must pass review/human approval first"
            )

        eff_actor = actor.strip() or eff_role
        _record_actor(state, eff_role, eff_actor)
        state["in_flight"] = {"step": "finish", "role": eff_role, "actor": eff_actor, "started_at": _utc_now_iso()}
        write_blueprint_state(root, tid, state)

        completed = task_ledger.complete_task(root, tid, commit_sha=resolved_sha, archive=archive)
        traced = evidence.trace_final_evidence(root, tid)
        telemetry.record_event(
            root,
            "task_completed",
            task_id=tid,
            details={
                "commit_sha": resolved_sha,
                "commit_tree_hash": commit_tree,
                "risk_level": str(task.get("riskLevel") or "L2"),
                "repair_attempts": int(completed.get("repairAttempts") or 0),
            },
        )

        state["stage"] = "DONE"
        state["in_flight"] = None
        state["commit_sha"] = resolved_sha
        state["commit_tree_hash"] = commit_tree
        _append_history(
            state,
            step="finish",
            role=eff_role,
            actor=eff_actor,
            from_stage=cur_status,
            to_stage="DONE",
            status="PASS",
            details={"commit_sha": resolved_sha, "commit_tree_hash": commit_tree},
        )
        write_blueprint_state(root, tid, state)

    return {
        "ok": True,
        "task_id": tid,
        "stage": "DONE",
        "commit_sha": resolved_sha,
        "commit_tree_hash": commit_tree,
        "role": eff_role,
        "traced_refs": sorted(traced["refs"].keys()),
    }


def reset_breaker(
    root: Path,
    task_id: str,
    *,
    role: str = "Human",
    actor: str = "",
    reason: str = "",
) -> dict[str, Any]:
    eff_role = normalize_role(role, default="Human")
    _enforce_role("reset-breaker", eff_role)

    task, archived = _resolve_task_record(root, task_id)
    if archived:
        raise BlueprintError(f"Task '{task['id']}' is already DONE and cannot reset breaker")
    tid = str(task["id"])

    with acquire_lock(blueprint_lock_path(root, tid)):
        task, _ = _resolve_task_record(root, tid)
        state = _load_existing_state(root, task)
        from_stage = str(task.get("status") or state.get("stage") or "BLOCKED")

        telemetry.reset_repair_state(root, tid, reason=reason or "human reset-breaker")
        if str(task.get("status") or "") == "BLOCKED":
            task = task_ledger.transition_task(root, tid, "IMPLEMENTING", reason=reason or "human reset-breaker")

        eff_actor = actor.strip() or eff_role
        _record_actor(state, eff_role, eff_actor)
        state["stage"] = str(task.get("status") or "IMPLEMENTING")
        state["breaker_tripped"] = False
        state["in_flight"] = None
        state["last_verify"] = None
        _append_history(
            state,
            step="reset-breaker",
            role=eff_role,
            actor=eff_actor,
            from_stage=from_stage,
            to_stage=state["stage"],
            status="PASS",
            details={"reason": reason or "manual reset"},
        )
        write_blueprint_state(root, tid, state)

    return {
        "ok": True,
        "task_id": tid,
        "stage": state["stage"],
        "breaker_tripped": False,
        "role": eff_role,
    }


def _reconcile_stage(root: Path, task: dict[str, Any], state: dict[str, Any]) -> tuple[str, str, bool]:
    """Verify actual ledger + evidence integrity and return (verified_stage, next_step, needs_rollback)."""
    tid = str(task["id"])
    t_status = str(task.get("status") or "TODO")
    max_repair = int((load_config(root).get("budget") or {}).get("maxRepairAttempts", 2))
    rb = telemetry.inspect_repair_breaker(root, tid, max_attempts=max_repair)
    if rb.get("tripped") or t_status == "BLOCKED":
        return "BLOCKED", "reset-breaker", False
    if t_status == "DONE":
        return "DONE", "none", False
    if t_status in {"ABORTED", "NEEDS_REBASE"}:
        return t_status, "recover", False
    if t_status == "TODO":
        return "TODO", "start", False
    if t_status == "CLAIMED":
        return "IMPLEMENTING", "verify", False

    current_tree = evidence.compute_worktree_tree_hash(root)
    spec_hash = _spec_hash_for_task(root, task)
    risk_level = str(task.get("riskLevel") or "L2")

    def _valid_gate() -> dict[str, Any] | None:
        try:
            gd = evidence.read_evidence(
                root, tid, "gate", verify_worktree=True, expected_spec_hash=spec_hash, expected_tree_hash=current_tree
            )
            return gd if evidence.is_passing_evidence(gd) else None
        except evidence.EvidenceError:
            return None

    def _valid_review(require_pass: bool) -> bool:
        rp = evidence.evidence_path(root, tid, "review")
        if risk_level not in {"L2", "L3"} and not rp.is_file():
            return True
        try:
            rv = evidence.read_evidence(
                root, tid, "review", verify_worktree=True, expected_spec_hash=spec_hash, expected_tree_hash=current_tree
            )
        except evidence.EvidenceError:
            return False
        if require_pass:
            return rv.get("verdict") == "PASS" and evidence.is_passing_evidence(rv)
        return rv.get("verdict") in {"PASS", "NEEDS_HUMAN"}

    def _valid_eval() -> bool:
        ep = evidence.evidence_path(root, tid, "eval")
        if risk_level != "L3" and not ep.is_file():
            return True
        try:
            ev = evidence.read_evidence(
                root, tid, "eval", verify_worktree=True, expected_spec_hash=spec_hash, expected_tree_hash=current_tree
            )
            return evidence.is_passing_evidence(ev)
        except evidence.EvidenceError:
            return False

    if t_status == "READY_TO_COMMIT":
        gd = _valid_gate()
        if gd and _valid_review(require_pass=True) and _valid_eval():
            human_req = risk_level == "L3" or bool(gd.get("human_gates_required", False))
            if not human_req:
                return "READY_TO_COMMIT", "finish", False
            try:
                task_ledger._verify_human_approval(root, tid, expected_spec_hash=spec_hash, expected_tree_hash=current_tree)
                return "READY_TO_COMMIT", "finish", False
            except (OSError, ValueError):
                pass
        return "IMPLEMENTING", "verify", True

    if t_status == "WAITING_HUMAN":
        gd = _valid_gate()
        if gd and _valid_review(require_pass=False) and _valid_eval():
            return "WAITING_HUMAN", "finish", False
        return "IMPLEMENTING", "verify", True

    if t_status == "REVIEWING":
        if _valid_gate():
            return "REVIEWING", "review", False
        return "IMPLEMENTING", "verify", True

    if t_status == "VERIFYING":
        in_flight = state.get("in_flight")
        last_v = state.get("last_verify")
        if (
            not (isinstance(in_flight, dict) and in_flight.get("step") == "verify")
            and isinstance(last_v, dict)
            and last_v.get("status") == "PASS"
            and last_v.get("tree_hash") == current_tree
        ):
            return "VERIFYING", "gate", False
        return "IMPLEMENTING", "verify", True

    return "IMPLEMENTING", "verify", False


def recover_slice(
    root: Path,
    task_id: str,
    *,
    role: str = "Builder",
    actor: str = "",
    reason: str = "",
) -> dict[str, Any]:
    eff_role = normalize_role(role, default="Builder")
    _enforce_role("recover", eff_role)

    task, archived = _resolve_task_record(root, task_id)
    if archived:
        raise BlueprintError(f"Task '{task['id']}' is already DONE and cannot be recovered")
    tid = str(task["id"])

    with acquire_lock(blueprint_lock_path(root, tid)):
        task, _ = _resolve_task_record(root, tid)
        _assert_breaker_clear(root, tid, task)

        path = blueprint_state_path(root, tid)
        corrupt = False
        if path.is_file():
            try:
                state = read_blueprint_state(root, tid)
            except BlueprintError:
                corrupt = True
                state = _default_state(task)
        else:
            state = _default_state(task)

        prev_in_flight = state.get("in_flight")
        t_status = str(task.get("status") or "TODO")
        if t_status == "CLAIMED":
            task = task_ledger.transition_task(root, tid, "IMPLEMENTING", reason=reason or "recover claimed start")
            base_commit = str(task.get("baseCommit") or run_git(root, "rev-parse", "HEAD").strip())
            spec_hash = _spec_hash_for_task(root, task)
            _compile_context_packet(root, tid, base_commit=base_commit, spec_hash=spec_hash)
            state["base_commit"] = base_commit
            state["spec_hash"] = spec_hash

        verified_stage, next_step, needs_rollback = _reconcile_stage(root, task, state)
        if needs_rollback and str(task.get("status") or "") not in {"TODO", "IMPLEMENTING"}:
            task = task_ledger.recover_task(
                root,
                tid,
                to_state="IMPLEMENTING",
                reason=reason or "reconcile interrupted blueprint stage",
            )
            state["last_verify"] = None
            state["last_gate"] = None
            verified_stage, next_step = "IMPLEMENTING", "verify"

        if verified_stage == "REVIEWING":
            base_commit = str(state.get("base_commit") or task.get("baseCommit") or "")
            spec_hash = _spec_hash_for_task(root, task)
            current_tree = evidence.compute_worktree_tree_hash(root)
            gate_data = evidence.read_evidence(root, tid, "gate")
            _compile_review_packet(root, task, base_commit=base_commit, spec_hash=spec_hash, tree_hash=current_tree, gate_data=gate_data)

        eff_actor = actor.strip() or eff_role
        _record_actor(state, eff_role, eff_actor)
        state["stage"] = verified_stage
        state["breaker_tripped"] = verified_stage == "BLOCKED"
        state["in_flight"] = None
        state["repair_attempts"] = int(task.get("repairAttempts") or 0)
        _append_history(
            state,
            step="recover",
            role=eff_role,
            actor=eff_actor,
            from_stage=t_status,
            to_stage=verified_stage,
            status="PASS",
            details={
                "reason": reason or "recover interrupted state",
                "cleared_in_flight": prev_in_flight,
                "rebuilt_corrupt_state": corrupt,
                "next_step": next_step,
            },
        )
        write_blueprint_state(root, tid, state)

    return {
        "ok": True,
        "task_id": tid,
        "stage": verified_stage,
        "next_step": next_step,
        "in_flight": None,
        "repair_attempts": state["repair_attempts"],
        "role": eff_role,
    }


def get_blueprint_status(root: Path, task_id: str) -> dict[str, Any]:
    task, archived = _resolve_task_record(root, task_id)
    tid = str(task["id"])
    path = blueprint_state_path(root, tid)
    state_corrupt = False
    if path.is_file():
        try:
            state = read_blueprint_state(root, tid)
        except BlueprintError:
            state_corrupt = True
            state = _default_state(task)
    else:
        state = _default_state(task)

    max_repair = int((load_config(root).get("budget") or {}).get("maxRepairAttempts", 2))
    rb = telemetry.inspect_repair_breaker(root, tid, max_attempts=max_repair)
    return {
        "task_id": tid,
        "archived": archived,
        "ledger_status": str(task.get("status") or "TODO"),
        "stage": str(state.get("stage") or task.get("status") or "TODO"),
        "risk_level": str(task.get("riskLevel") or "L2"),
        "base_commit": str(state.get("base_commit") or task.get("baseCommit") or ""),
        "breaker_tripped": bool(rb.get("tripped") or state.get("breaker_tripped")),
        "repair_breaker": rb,
        "in_flight": state.get("in_flight"),
        "state_corrupt": state_corrupt,
        "last_verify": state.get("last_verify"),
        "last_gate": state.get("last_gate"),
        "last_review": state.get("last_review"),
        "history_len": len(state.get("history") or []),
    }


def handoff_slice(root: Path, task_id: str, *, note: str = "") -> dict[str, Any]:
    task, _ = _resolve_task_record(root, task_id)
    tid = str(task["id"])
    doc = task_ledger.load_tasks_doc(root)
    st = get_blueprint_status(root, tid)
    eff_note = note.strip() or f"{tid} stage={st['stage']} breaker={st['breaker_tripped']}"
    task_ledger.refresh_handoff(root, doc, note=eff_note)
    return {"ok": True, "task_id": tid, "stage": st["stage"], "note": eff_note}


def _add_common_flags(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--root", type=Path, default=argparse.SUPPRESS)
    sub.add_argument("--json", action="store_true", default=argparse.SUPPRESS)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--json", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start", help="Check clean worktree, claim slice, compile context packet")
    p_start.add_argument("task_id")
    p_start.add_argument("--role", default="Builder")
    p_start.add_argument("--actor", default="")
    p_start.add_argument("--force", action="store_true")
    p_start.add_argument("--allow-template", action="store_true")
    _add_common_flags(p_start)

    p_verify = sub.add_parser("verify", help="Run incremental domain checks with bounded repair counting")
    p_verify.add_argument("task_id")
    p_verify.add_argument("--role", default="Builder")
    p_verify.add_argument("--actor", default="")
    p_verify.add_argument("--strict-domains", action="store_true")
    _add_common_flags(p_verify)

    p_gate = sub.add_parser("gate", help="Run completion gate + runtime evals and advance to REVIEWING")
    p_gate.add_argument("task_id")
    p_gate.add_argument("--role", default="Verifier")
    p_gate.add_argument("--actor", default="")
    p_gate.add_argument("--strict-domains", action="store_true")
    p_gate.add_argument("--run-oss", action="store_true")
    p_gate.add_argument("--require-oss", action="store_true")
    p_gate.add_argument("--baseline", type=Path, default=None)
    _add_common_flags(p_gate)

    p_rev = sub.add_parser("review", help="Build checklist review packet and verify review.json")
    p_rev.add_argument("task_id")
    p_rev.add_argument("--role", default="Reviewer")
    p_rev.add_argument("--actor", default="")
    p_rev.add_argument("--packet-only", action="store_true")
    p_rev.add_argument("--report", type=Path, default=None)
    _add_common_flags(p_rev)

    p_fin = sub.add_parser("finish", help="Verify evidence tree_hash against commit and complete task")
    p_fin.add_argument("task_id")
    p_fin.add_argument("--commit", required=True)
    p_fin.add_argument("--role", default="Builder")
    p_fin.add_argument("--actor", default="")
    p_fin.add_argument("--keep", action="store_true")
    _add_common_flags(p_fin)

    p_rst = sub.add_parser("reset-breaker", help="Human-only unlock of tripped repair circuit breaker")
    p_rst.add_argument("task_id")
    p_rst.add_argument("--role", default="Human")
    p_rst.add_argument("--actor", default="")
    p_rst.add_argument("--reason", default="")
    _add_common_flags(p_rst)

    p_rec = sub.add_parser("recover", help="Recover from interrupted execution without skipping gates")
    p_rec.add_argument("task_id")
    p_rec.add_argument("--role", default="Builder")
    p_rec.add_argument("--actor", default="")
    p_rec.add_argument("--reason", default="")
    _add_common_flags(p_rec)

    p_st = sub.add_parser("status", help="Show current blueprint and ledger state")
    p_st.add_argument("task_id")
    _add_common_flags(p_st)

    p_ho = sub.add_parser("handoff", help="Update .ai/handoff.md status block for current blueprint state")
    p_ho.add_argument("task_id")
    p_ho.add_argument("--note", default="")
    _add_common_flags(p_ho)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "start":
            res = start_slice(
                args.root,
                args.task_id,
                role=args.role,
                actor=args.actor,
                force=args.force,
                allow_template=args.allow_template,
            )
            exit_code = 0
        elif args.cmd == "verify":
            res = verify_slice(
                args.root,
                args.task_id,
                role=args.role,
                actor=args.actor,
                strict_domains=args.strict_domains,
            )
            exit_code = 0 if res["ok"] else (3 if res.get("breaker_tripped") else 2)
        elif args.cmd == "gate":
            res = gate_slice(
                args.root,
                args.task_id,
                role=args.role,
                actor=args.actor,
                strict_domains=args.strict_domains,
                run_oss=args.run_oss,
                require_oss=args.require_oss,
                baseline_path=args.baseline,
            )
            exit_code = 0 if res["ok"] else (3 if res.get("breaker_tripped") else 2)
        elif args.cmd == "review":
            res = review_slice(
                args.root,
                args.task_id,
                role=args.role,
                actor=args.actor,
                packet_only=args.packet_only,
                report_path=args.report,
            )
            exit_code = 0 if res["ok"] else 2
        elif args.cmd == "finish":
            res = finish_slice(
                args.root,
                args.task_id,
                commit_sha=args.commit,
                role=args.role,
                actor=args.actor,
                archive=not args.keep,
            )
            exit_code = 0
        elif args.cmd == "reset-breaker":
            res = reset_breaker(
                args.root,
                args.task_id,
                role=args.role,
                actor=args.actor,
                reason=args.reason,
            )
            exit_code = 0
        elif args.cmd == "recover":
            res = recover_slice(
                args.root,
                args.task_id,
                role=args.role,
                actor=args.actor,
                reason=args.reason,
            )
            exit_code = 0
        elif args.cmd == "status":
            res = get_blueprint_status(args.root, args.task_id)
            exit_code = 0
        elif args.cmd == "handoff":
            res = handoff_slice(args.root, args.task_id, note=args.note)
            exit_code = 0
        else:
            raise BlueprintError(f"Unknown subcommand: {args.cmd}")
    except (OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"{res['task_id']} | stage={res['stage']} | ok={res.get('ok', True)}")
        if not res.get("ok", True) and res.get("summary"):
            print(res["summary"], file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
