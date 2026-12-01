"""Change-domain router and deterministic anti-cheat completion gate."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import DEFAULT_ROOT, changed_paths, git_has_head, load_config, run_git  # noqa: E402

SKIP_ADDED_RE = re.compile(r"^\+(?!\+\+).*(?:\.(?:skip|only)\(|#\[ignore\]|@unittest\.skip)")


def select_domains(root: Path, paths: list[str]) -> list[str]:
    cfg = load_config(root)
    domains_cfg: dict[str, Any] = cfg.get("domains") or {}
    all_domains = list(domains_cfg.keys())
    if not paths:
        return all_domains

    ignored_prefixes = tuple(cfg.get("ignoreDomainPrefixes") or ())
    selected: set[str] = set()
    for p in paths:
        matched = False
        for dname, dcfg in domains_cfg.items():
            prefixes = tuple(dcfg.get("prefixes") or ())
            exact = set(dcfg.get("exact") or ())
            if p in exact or p.startswith(prefixes):
                selected.add(dname)
                matched = True
        if not matched and not p.startswith(ignored_prefixes):
            selected.update(all_domains)
    return [d for d in all_domains if d in selected]


def _staged_paths(root: Path) -> list[str]:
    args = ["diff", "--cached", "--name-only", "--no-renames"]
    if git_has_head(root):
        args.append("HEAD")
    return [p for p in run_git(root, *args).splitlines() if p.strip()]


def evaluate_completion_gate(
    root: Path, *, base_ref: str | None = None, staged_only: bool = False
) -> dict[str, Any]:
    cfg = load_config(root)
    issues: list[str] = []
    warnings: list[str] = []

    paths = _staged_paths(root) if staged_only else changed_paths(root, base_ref)

    # 1. Hot-doc budget guard
    for rel_doc, caps in (cfg.get("hotDocCaps") or {}).items():
        doc_path = root / rel_doc
        if not doc_path.is_file():
            continue
        text = doc_path.read_text(encoding="utf-8", errors="replace")
        n_lines = len(text.splitlines())
        n_bytes = len(text.encode("utf-8"))
        max_l = caps.get("maxLines")
        max_b = caps.get("maxBytes")
        if isinstance(max_l, int) and n_lines > max_l:
            issues.append(f"hot-doc-bloat: {rel_doc} has {n_lines} lines (limit {max_l})")
        elif isinstance(max_b, int) and n_bytes > max_b:
            issues.append(f"hot-doc-bloat: {rel_doc} is {n_bytes} bytes (limit {max_b})")

    # 2. Schema-first contract sync check
    for rule in cfg.get("contractSync") or []:
        watch = str(rule.get("watchPrefix") or "")
        req_any = tuple(rule.get("requiredAnyPrefix") or ())
        if watch and any(p.startswith(watch) for p in paths):
            if req_any and not any(p.startswith(req_any) for p in paths):
                warnings.append(f"contract-sync: '{watch}' changed without regenerated outputs ({', '.join(req_any)})")

    # 3. Anti-cheat diff inspection (deleted tests or newly added skip/ignore markers)
    diff_args = ["diff", "--cached" if staged_only else (base_ref or ("HEAD" if git_has_head(root) else ""))]
    diff_args = [a for a in diff_args if a]
    if diff_args:
        del_out = run_git(root, *diff_args, "--name-only", "--diff-filter=D")
        for deleted in [d.strip() for d in del_out.splitlines() if d.strip()]:
            if "test" in deleted.lower() or "spec" in deleted.lower():
                issues.append(f"anti-cheat: test file deleted ({deleted})")
        patch = run_git(root, *diff_args, "-U0")
        current_file = ""
        for line in patch.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:]
            elif SKIP_ADDED_RE.match(line) and "verify_router.py" not in current_file and "test_harness.py" not in current_file:
                issues.append(f"anti-cheat: newly added test skip/ignore in {current_file or 'diff'}: {line[1:].strip()[:80]}")

    return {
        "passed": len(issues) == 0,
        "paths": paths,
        "domains": select_domains(root, paths),
        "issues": issues,
        "warnings": warnings,
    }


def run_optional_oss_scanners(root: Path, staged_only: bool, paths: list[str] | None = None) -> list[str]:
    failures: list[str] = []
    if shutil.which("gitleaks"):
        cfg_args = ["-c", ".gitleaks.toml"] if (root / ".gitleaks.toml").is_file() else []
        if staged_only:
            proc = subprocess.run(
                ["gitleaks", "protect", "--staged", "--no-banner", *cfg_args],
                cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
            )
            if proc.returncode != 0:
                failures.append(f"gitleaks failed:\n{proc.stdout}\n{proc.stderr}".strip())
        else:
            for t in [p for p in (paths or []) if (root / p).is_file()]:
                proc = subprocess.run(
                    ["gitleaks", "dir", t, "--no-banner", *cfg_args],
                    cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
                )
                if proc.returncode != 0:
                    failures.append(f"gitleaks failed on {t}:\n{proc.stdout}\n{proc.stderr}".strip())
                    break
    if shutil.which("semgrep") and (root / ".semgrep" / "project-rules.yml").is_file():
        scan_targets = [p for p in (paths or []) if (root / p).is_file() and Path(p).suffix in {".ts", ".tsx", ".js", ".mjs", ".rs", ".py", ".go"}]
        if scan_targets:
            proc = subprocess.run(
                ["semgrep", "--config", ".semgrep/project-rules.yml", "--error", "--quiet", *scan_targets],
                cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
                env={**os.environ, "PYTHONUTF8": "1"},
            )
            if proc.returncode != 0:
                failures.append(f"semgrep failed:\n{proc.stdout}\n{proc.stderr}".strip())
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--base", help="Base git ref for diff calculation")
    parser.add_argument("--plan-only", action="store_true", help="Print selected domains JSON and exit")
    parser.add_argument("--gate", action="store_true", help="Run completion gate across working tree changes")
    parser.add_argument("--staged-gate", action="store_true", help="Run completion gate on staged index")
    parser.add_argument("--run-oss", action="store_true", help="Also run installed gitleaks/semgrep scanners")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.plan_only:
        paths = changed_paths(args.root, args.base)
        print(json.dumps({"paths": paths, "domains": select_domains(args.root, paths)}, ensure_ascii=True))
        return 0

    report = evaluate_completion_gate(args.root, base_ref=args.base, staged_only=args.staged_gate)
    if args.run_oss:
        report["issues"].extend(run_optional_oss_scanners(args.root, args.staged_gate, report["paths"]))
        report["passed"] = len(report["issues"]) == 0

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"Gate passed={report['passed']} | domains={','.join(report['domains']) or 'none'} | files={len(report['paths'])}")
        for w in report["warnings"]:
            print(f"  [WARN] {w}")
        for err in report["issues"]:
            print(f"  [BLOCK] {err}", file=sys.stderr)
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
