"""Deterministic context compiler: startup brief, single-task brief, review packet, and repo map."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import task_ledger  # noqa: E402
import telemetry  # noqa: E402
import verify_router  # noqa: E402
from harness_common import DEFAULT_ROOT, changed_paths, git_has_head, load_config, run_git  # noqa: E402


def build_startup_brief(root: Path) -> dict[str, Any]:
    branch = run_git(root, "rev-parse", "--abbrev-ref", "HEAD").strip() or "no-git"
    head = run_git(root, "log", "-n", "1", "--oneline").strip() or "no-commits"
    dirty = [l for l in run_git(root, "status", "--short").splitlines() if l.strip()]
    doc = task_ledger.load_tasks_doc(root)
    in_prog = [t["id"] for t in doc["tasks"] if t.get("status") in {"IN_PROGRESS", "WIP"}]
    unlocked = [t["id"] for t in task_ledger.unlocked_todos(root, doc)]
    active = telemetry.read_active_task(root)
    return {
        "branch": branch,
        "head": head,
        "dirtyCount": len(dirty),
        "dirtySample": dirty[:6],
        "activeMarker": active.get("task_id") if active else None,
        "inProgress": in_prog,
        "unlockedTodo": unlocked,
    }


def format_startup_brief(brief: dict[str, Any]) -> str:
    lines = [
        f"# Harness Brief ({brief['branch']} @ {brief['head']})",
        f"- Dirty: {brief['dirtyCount']}" + (f" ({', '.join(brief['dirtySample'][:3])})" if brief["dirtySample"] else ""),
        f"- Active marker: {brief['activeMarker'] or 'none'} | IN_PROGRESS: {', '.join(brief['inProgress']) or 'none'}",
        f"- Unlocked TODO: {', '.join(brief['unlockedTodo']) or 'none'}",
        "- Next: run `brief.py --task <ID>` before editing, or `brief.py --review` before merge.",
    ]
    return "\n".join(lines)


def build_task_brief(root: Path, task_id: str) -> dict[str, Any] | None:
    cfg = load_config(root)
    doc = task_ledger.load_tasks_doc(root)
    done = task_ledger.load_done_ids(root, doc["tasks"])
    task = next((t for t in doc["tasks"] if str(t.get("id")).lower() == task_id.lower()), None)
    if not task:
        return None
    missing = [d for d in (task.get("deps") or []) if d not in done]
    boundaries = task.get("boundaries") or []

    matched_rules: list[str] = []
    domains = cfg.get("domains") or {}
    for dcfg in domains.values():
        prefixes = dcfg.get("prefixes") or []
        if any(any(b.startswith(p) or p.startswith(b) for p in prefixes) for b in boundaries):
            for rule in dcfg.get("rules") or []:
                if rule not in matched_rules:
                    matched_rules.append(rule)

    return {
        **task,
        "unlocked": len(missing) == 0,
        "missingDeps": missing,
        "recommendedRules": matched_rules,
    }


def build_review_packet(root: Path, *, base_ref: str | None = None, max_diff_bytes: int = 24_000) -> str:
    effective_base = base_ref or ("HEAD" if git_has_head(root) else None)
    stat_args = ["diff", "--stat"] + ([effective_base] if effective_base else [])
    diff_args = ["diff", "--no-color", "-U3"] + ([effective_base] if effective_base else [])

    status_out = run_git(root, "status", "--short").strip() or "(clean)"
    stat_out = run_git(root, *stat_args).strip() or "(empty)"
    diff_out = run_git(root, *diff_args) or ""
    if len(diff_out) > max_diff_bytes:
        diff_out = diff_out[:max_diff_bytes] + f"\n... [TRUNCATED at {max_diff_bytes} chars]"

    paths = changed_paths(root, base_ref)
    gate = verify_router.evaluate_completion_gate(root, base_ref=base_ref, staged_only=False)
    domains = verify_router.select_domains(root, paths)

    return "\n\n".join([
        f"# Review Packet (base={effective_base or 'WORKTREE'})",
        f"- Changed paths ({len(paths)}): {', '.join(paths[:25]) or 'none'}",
        f"- Affected domains: {', '.join(domains) or 'docs/harness-only'}",
        f"- Completion Gate precheck: passed={gate['passed']}, issues={len(gate['issues'])}, warnings={len(gate['warnings'])}",
        "## Git Status\n```\n" + status_out + "\n```",
        "## Diff Stat\n```\n" + stat_out + "\n```",
        "## Unified Diff\n```diff\n" + (diff_out.strip() or "(empty)") + "\n```",
    ])


def generate_repo_map(root: Path) -> str:
    """Use repomix --compress if installed, else produce a lightweight rg/directory outline."""
    if shutil.which("repomix") and (root / "repomix.config.json").is_file():
        proc = subprocess.run(
            ["repomix", "--compress", "-c", "repomix.config.json"],
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0:
            out_file = root / ".cache" / "repo-map.md"
            return f"Generated compressed Tree-sitter map at {out_file}"
    tracked = [l for l in run_git(root, "ls-files").splitlines() if l.strip()]
    if not tracked:
        tracked = [p.relative_to(root).as_posix() for p in sorted(root.rglob("*")) if p.is_file() and ".git" not in p.parts]
    return "# Lightweight Repo Map (repomix not installed)\n" + "\n".join(f"- {p}" for p in tracked[:120])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--task", help="Show focused context packet for a task ID")
    parser.add_argument("--review", action="store_true", help="Emit bounded diff bundle for single-pass review")
    parser.add_argument("--base", help="Base ref for --review")
    parser.add_argument("--max-diff-bytes", type=int, default=24_000)
    parser.add_argument("--repo-map", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.review:
        print(build_review_packet(args.root, base_ref=args.base, max_diff_bytes=args.max_diff_bytes))
        return 0
    if args.repo_map:
        print(generate_repo_map(args.root))
        return 0
    if args.task:
        tb = build_task_brief(args.root, args.task)
        if not tb:
            print(f"Task '{args.task}' not found.", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(tb, ensure_ascii=False, indent=2))
        else:
            print(f"# Task {tb['id']} [{tb.get('status')}] ({tb.get('riskLevel', 'L2')})")
            print(f"- Unlocked: {tb['unlocked']}" + (f" (missing: {', '.join(tb['missingDeps'])})" if tb["missingDeps"] else ""))
            print(f"- Title: {tb.get('title', '')}")
            print(f"- Boundaries: {', '.join(tb.get('boundaries') or [])}")
            print(f"- Acceptance: {tb.get('acceptance', '')}")
            print(f"- Spec: {tb.get('specPath', 'none')} | Rules: {', '.join(tb['recommendedRules']) or 'none'}")
        return 0

    brief = build_startup_brief(args.root)
    print(json.dumps(brief, ensure_ascii=False, indent=2) if args.json else format_startup_brief(brief))
    return 0


if __name__ == "__main__":
    sys.exit(main())
