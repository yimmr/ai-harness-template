"""Smoothly migrate an existing repository to the AI Harness template.

Supports conflict-free asset merging, multi-language tech stack auto-detection
(Rust, TypeScript/Frontend, Go, Python, Protobuf Contracts, SQLite Persistence),
`harness.config.json` generation, and initial `.ai/legacy-baseline.json` capture
for baseline-ratchet verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import (  # noqa: E402
    DEFAULT_ROOT,
    atomic_write_text,
    detect_manifests,
    load_config,
    run_logged_command,
)
import verify_router  # noqa: E402

SKIP_DIR_NAMES = {
    ".git",
    ".cache",
    ".tmp",
    ".venv",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
}

TEMPLATE_FILE_ASSETS = (
    ".gitleaks.toml",
    ".gitattributes",
    "AGENTS.md",
    "deny.toml",
    "lefthook.yml",
    "playwright.config.ts",
    "repomix.config.json",
    ".ai/handoff.md",
    ".ai/tasks.json",
    ".ai/specs/TEMPLATE.md",
)

CONTRACT_TEMPLATE_FILES = (
    "protocols/buf.yaml",
    "protocols/buf.gen.yaml",
)

TEMPLATE_DIR_ASSETS = (
    ".agents",
    ".ai/schemas",
    ".devcontainer",
    ".semgrep",
    "scripts/harness",
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _iter_files_with_suffix(root: Path, suffixes: tuple[str, ...], *, exclude_prefixes: tuple[str, ...] = ()) -> list[str]:
    """Walk root excluding build/vendor dirs and return sorted POSIX relative paths."""
    matched: list[str] = []
    if not root.is_dir():
        return matched
    for current, dirnames, filenames in os_walk_filtered(root):
        rel_dir = current.relative_to(root).as_posix()
        rel_dir_prefix = "" if rel_dir == "." else f"{rel_dir}/"
        if any(rel_dir_prefix.startswith(ep) for ep in exclude_prefixes):
            dirnames[:] = []
            continue
        for fname in filenames:
            if any(fname.endswith(suf) for suf in suffixes):
                rel_path = f"{rel_dir_prefix}{fname}"
                if not any(rel_path.startswith(ep) for ep in exclude_prefixes):
                    matched.append(rel_path)
    return sorted(matched)


def os_walk_filtered(root: Path):
    import os

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
        yield Path(dirpath), dirnames, sorted(filenames)


def _top_prefixes(paths: list[str], fallback: list[str]) -> list[str]:
    prefixes: list[str] = []
    for rel in paths:
        parts = PurePosixPath(rel).parts
        if len(parts) > 1:
            pref = f"{parts[0]}/"
            if pref not in prefixes:
                prefixes.append(pref)
    for item in fallback:
        if item not in prefixes:
            pass
    return prefixes or list(fallback)


def _detect_rust(root: Path) -> dict[str, Any] | None:
    manifests: list[str] = []
    for candidate in ("Cargo.toml", "src-tauri/Cargo.toml"):
        if (root / candidate).is_file():
            manifests.append(candidate)
    if not manifests:
        cargo_files = _iter_files_with_suffix(root, ("Cargo.toml",))
        manifests = [p for p in cargo_files if PurePosixPath(p).name == "Cargo.toml"][:5]

    rs_files = _iter_files_with_suffix(root, (".rs",))
    if not manifests and not rs_files:
        return None

    prefixes = _top_prefixes(rs_files, ["crates/", "src-tauri/"])
    if (root / "crates").is_dir() and "crates/" not in prefixes:
        prefixes.append("crates/")
    if (root / "src-tauri").is_dir() and "src-tauri/" not in prefixes:
        prefixes.append("src-tauri/")

    exact = [f for f in ("Cargo.toml", "Cargo.lock", "deny.toml") if (root / f).is_file()]
    if "Cargo.toml" not in exact:
        exact.append("Cargo.toml")

    checks = [
        "cargo check --workspace --all-targets",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo test --workspace",
    ]
    if (root / "deny.toml").is_file():
        checks.append("cargo deny check licenses")

    return {
        "prefixes": prefixes,
        "exact": exact,
        "manifests": manifests or ["Cargo.toml"],
        "testDirs": [p for p in prefixes if p in ("crates/", "src-tauri/", "tests/")] or prefixes,
        "rules": [".agents/rules/native-rust.md"],
        "checks": checks,
        "timeoutSeconds": 300,
        "required": True,
    }


def _detect_frontend(root: Path) -> dict[str, Any] | None:
    pkg_path = root / "package.json"
    ts_files = _iter_files_with_suffix(root, (".ts", ".tsx", ".mts", ".cts"), exclude_prefixes=("scripts/harness/",))
    tsconfig_exists = (root / "tsconfig.json").is_file()
    if not pkg_path.is_file() and not tsconfig_exists and not ts_files:
        return None

    pm = "pnpm"
    if (root / "pnpm-lock.yaml").is_file():
        pm = "pnpm"
    elif (root / "yarn.lock").is_file():
        pm = "yarn"
    elif (root / "package-lock.json").is_file():
        pm = "npm"

    pkg_scripts: dict[str, Any] = {}
    if pkg_path.is_file():
        try:
            pkg_data = json.loads(pkg_path.read_text(encoding="utf-8-sig"))
            if isinstance(pkg_data, dict):
                pm_field = str(pkg_data.get("packageManager") or "")
                if pm_field.startswith("pnpm"):
                    pm = "pnpm"
                elif pm_field.startswith("yarn"):
                    pm = "yarn"
                elif pm_field.startswith("npm"):
                    pm = "npm"
                if isinstance(pkg_data.get("scripts"), dict):
                    pkg_scripts = pkg_data["scripts"]
        except (OSError, ValueError):
            pass

    checks: list[str] = []
    if tsconfig_exists:
        checks.append(f"{pm} exec tsc --noEmit" if pm != "npm" else "npm exec -- tsc --noEmit")
    if "check" in pkg_scripts:
        checks.append(f"{pm} check" if pm == "pnpm" else f"{pm} run check")
    elif "lint" in pkg_scripts:
        checks.append(f"{pm} run lint")
    if "test" in pkg_scripts:
        checks.append(f"{pm} test")
    if not checks:
        checks = ["pnpm exec tsc --noEmit", "pnpm check", "pnpm test"]

    prefixes = _top_prefixes(ts_files, ["apps/", "packages/ui/", "src/", "tests/e2e/"])
    exact = [f for f in ("package.json", "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "tsconfig.json", "playwright.config.ts") if (root / f).is_file()]
    if "package.json" not in exact:
        exact.append("package.json")

    test_dirs = [p for p in ("tests/e2e/", "tests/", "e2e/") if (root / p.rstrip("/")).is_dir()] or ["tests/e2e/"]

    return {
        "prefixes": prefixes,
        "exact": exact,
        "manifests": ["package.json"] if pkg_path.is_file() else ["tsconfig.json"],
        "testDirs": test_dirs,
        "rules": [".agents/rules/frontend-ui.md"],
        "checks": checks,
        "timeoutSeconds": 180,
        "required": True,
    }


def _detect_go(root: Path) -> dict[str, Any] | None:
    go_mods = [p for p in _iter_files_with_suffix(root, ("go.mod",)) if PurePosixPath(p).name == "go.mod"]
    go_files = _iter_files_with_suffix(root, (".go",))
    if not go_mods and not go_files:
        return None

    prefixes = _top_prefixes(go_files, ["services/gateway/", "cmd/", "internal/"])
    for mod in go_mods:
        parent = PurePosixPath(mod).parent.as_posix()
        if parent != ".":
            pref = f"{parent}/"
            if pref not in prefixes:
                prefixes.append(pref)

    exact = [f for f in ("go.mod", "go.sum") if (root / f).is_file()] or ["go.mod"]
    return {
        "prefixes": prefixes,
        "exact": exact,
        "manifests": go_mods or ["go.mod"],
        "testDirs": list(prefixes),
        "rules": [".agents/rules/contracts-and-services.md"],
        "checks": ["go vet ./...", "go test ./..."],
        "timeoutSeconds": 180,
        "required": True,
    }


def _detect_python(root: Path) -> dict[str, Any] | None:
    manifests = [f for f in ("pyproject.toml", "requirements.txt", "setup.py") if (root / f).is_file()]
    py_files = _iter_files_with_suffix(root, (".py",), exclude_prefixes=("scripts/harness/",))
    if not manifests and not py_files:
        return None

    prefixes = _top_prefixes(py_files, ["services/model-adapters/", "src/", "app/", "tests/"])
    test_dirs: list[str] = []
    for candidate in ("tests/", "services/model-adapters/tests/", "evals/providers/"):
        if (root / candidate.rstrip("/")).is_dir():
            test_dirs.append(candidate)
    if not test_dirs:
        test_dirs = [p for p in prefixes if "test" in p] or ["tests/"]

    use_pytest = False
    pyproject_path = root / "pyproject.toml"
    if pyproject_path.is_file():
        try:
            if "pytest" in pyproject_path.read_text(encoding="utf-8", errors="ignore"):
                use_pytest = True
        except OSError:
            pass
    if (root / "pytest.ini").is_file() or (root / "conftest.py").is_file():
        use_pytest = True

    checks = ["ruff check ."]
    if use_pytest:
        checks.append("pytest")
    elif (root / "tests").is_dir():
        checks.append('python -m unittest discover -s tests -p "test_*.py"')

    exact = [f for f in ("pyproject.toml", "uv.lock", "requirements.txt", "setup.py") if (root / f).is_file()]
    return {
        "prefixes": prefixes,
        "exact": exact or ["pyproject.toml"],
        "manifests": manifests or [prefixes[0]],
        "testDirs": test_dirs,
        "harnessTestDir": "scripts/harness/",
        "rules": [".agents/rules/contracts-and-services.md"],
        "checks": checks,
        "timeoutSeconds": 180,
        "required": True,
    }


def _detect_contracts(root: Path) -> dict[str, Any] | None:
    manifests = [f for f in ("protocols/buf.yaml", "buf.yaml") if (root / f).is_file()]
    proto_files = _iter_files_with_suffix(root, (".proto",))
    if not manifests and not proto_files:
        return None

    prefixes = _top_prefixes(proto_files, ["protocols/"])
    exact = [f for f in ("protocols/buf.yaml", "protocols/buf.gen.yaml", "buf.yaml") if (root / f).is_file()]
    return {
        "prefixes": prefixes,
        "exact": exact or ["protocols/buf.yaml"],
        "manifests": manifests or [prefixes[0]],
        "testDirs": ["tests/fixtures/contracts/"],
        "rules": [".agents/rules/contracts-and-services.md"],
        "checks": ["buf lint", "python scripts/harness/verify_contracts.py"],
        "timeoutSeconds": 120,
        "required": True,
    }


def _find_migration_dirs(root: Path) -> list[str]:
    dirs: list[str] = []
    for candidate in ("db/migrations", "migrations", "sql/migrations"):
        cpath = root / candidate
        if cpath.is_dir() and any(cpath.glob("*.sql")):
            dirs.append(f"{candidate}/")
    if not dirs:
        sql_files = _iter_files_with_suffix(root, (".sql",))
        for rel in sql_files:
            parent = PurePosixPath(rel).parent.as_posix()
            if "migration" in parent.lower():
                pref = f"{parent}/"
                if pref not in dirs:
                    dirs.append(pref)
    return dirs


def _detect_persistence(root: Path) -> dict[str, Any] | None:
    mig_dirs = _find_migration_dirs(root)
    storage_dir = "crates/storage/" if (root / "crates" / "storage").is_dir() else None
    if not mig_dirs and not storage_dir:
        return None

    prefixes = list(mig_dirs)
    if storage_dir and storage_dir not in prefixes:
        prefixes.append(storage_dir)

    manifests = list(mig_dirs) if mig_dirs else [storage_dir]  # type: ignore[list-item]
    return {
        "prefixes": prefixes,
        "exact": [],
        "manifests": manifests,
        "testDirs": ["tests/fixtures/migrations/", *mig_dirs] if mig_dirs else ["tests/fixtures/migrations/"],
        "rules": [".agents/rules/contracts-and-services.md"],
        "checks": ["python scripts/harness/verify_persistence.py"],
        "timeoutSeconds": 120,
        "required": True,
    }


def detect_tech_stacks(root: Path) -> dict[str, dict[str, Any]]:
    """Auto-detect existing tech stacks in target repository and return domain configs."""
    detectors = (
        ("rust", _detect_rust),
        ("frontend", _detect_frontend),
        ("go", _detect_go),
        ("python", _detect_python),
        ("contracts", _detect_contracts),
        ("persistence", _detect_persistence),
    )
    domains: dict[str, dict[str, Any]] = {}
    for name, fn in detectors:
        cfg = fn(root)
        if cfg is not None:
            domains[name] = cfg
    return domains


def _merge_gitignore(template_gi: Path, target_gi: Path, *, dry_run: bool) -> str:
    if not template_gi.is_file():
        return "skipped_missing_template"
    template_lines = [ln.rstrip("\r\n") for ln in template_gi.read_text(encoding="utf-8").splitlines()]
    if not target_gi.exists():
        if not dry_run:
            atomic_write_text(target_gi, "\n".join(template_lines) + "\n")
        return "copied"

    existing_text = target_gi.read_text(encoding="utf-8-sig")
    existing_lines = [ln.rstrip("\r\n") for ln in existing_text.splitlines()]
    existing_set = {ln.strip() for ln in existing_lines if ln.strip()}
    missing = [ln for ln in template_lines if ln.strip() and ln.strip() not in existing_set]
    if not missing:
        return "unchanged"

    if not dry_run:
        suffix = "\n" if existing_text and not existing_text.endswith("\n") else ""
        merged = f"{existing_text}{suffix}\n# AI Harness ignores\n" + "\n".join(missing) + "\n"
        atomic_write_text(target_gi, merged)
    return "merged"


def _iter_template_files(template_root: Path, *, include_contracts: bool = False) -> list[str]:
    files: list[str] = []
    candidates = list(TEMPLATE_FILE_ASSETS)
    if include_contracts:
        candidates.extend(CONTRACT_TEMPLATE_FILES)
    for rel in candidates:
        if (template_root / rel).is_file():
            files.append(rel)

    for rel_dir in TEMPLATE_DIR_ASSETS:
        base = template_root / rel_dir
        if not base.is_dir():
            continue
        for current, _dirs, filenames in os_walk_filtered(base):
            for fname in filenames:
                if fname.endswith(".pyc"):
                    continue
                if rel_dir == "scripts/harness" and fname.startswith("test_") and fname.endswith(".py"):
                    continue
                rel = (current / fname).relative_to(template_root).as_posix()
                if rel not in files:
                    files.append(rel)
    return sorted(files)


def build_harness_config(
    target_root: Path,
    template_root: Path,
    *,
    project_name: str | None = None,
    force: bool = False,
    detected_domains: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], str]:
    """Build or merge harness.config.json for target_root based on detected stacks."""
    template_cfg_path = template_root / "harness.config.json"
    base_cfg = json.loads(template_cfg_path.read_text(encoding="utf-8-sig")) if template_cfg_path.is_file() else {}
    if not isinstance(base_cfg, dict):
        base_cfg = {}

    if detected_domains is None:
        detected_domains = detect_tech_stacks(target_root)
    target_cfg_path = target_root / "harness.config.json"

    if target_cfg_path.is_file() and not force:
        try:
            existing_cfg = json.loads(target_cfg_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            existing_cfg = {}
        if isinstance(existing_cfg, dict) and existing_cfg:
            merged = dict(base_cfg)
            for k, v in existing_cfg.items():
                if k == "domains" and isinstance(v, dict):
                    merged_domains = dict(v)
                    for dname, dcfg in detected_domains.items():
                        if dname not in merged_domains:
                            merged_domains[dname] = dcfg
                    merged["domains"] = merged_domains
                else:
                    merged[k] = v
            if project_name:
                merged["projectName"] = project_name
            elif not merged.get("projectName"):
                merged["projectName"] = target_root.resolve().name
            return merged, detected_domains, "merged"

    generated = dict(base_cfg)
    generated["projectName"] = project_name or target_root.resolve().name
    generated["domains"] = detected_domains
    status = "overwritten" if (target_cfg_path.is_file() and force) else "generated"
    return generated, detected_domains, status


def _collect_migration_snapshot(root: Path) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for mig_dir in _find_migration_dirs(root):
        dir_path = root / mig_dir.rstrip("/")
        for sql_file in sorted(dir_path.glob("*.sql")):
            if sql_file.is_file():
                entries.append({
                    "path": sql_file.relative_to(root).as_posix(),
                    "sha256": _sha256_file(sql_file),
                })
    return entries


def capture_legacy_baseline(
    root: Path,
    output_path: Path,
    *,
    run_oss: bool = False,
    strict: bool = False,
) -> dict[str, Any]:
    """Capture legacy lint/type/test/migration snapshot into .ai/legacy-baseline.json."""
    cfg = load_config(root)
    domains_cfg: dict[str, Any] = cfg.get("domains") or {}
    manifest_map = detect_manifests(root, cfg)
    checks_out: dict[str, dict[str, Any]] = {}
    skipped_checks: list[dict[str, str]] = []

    for dname, dcfg in domains_cfg.items():
        if not isinstance(dcfg, dict):
            continue
        m_info = manifest_map.get(dname) or {}
        if not m_info.get("active"):
            continue
        timeout = int(dcfg.get("timeoutSeconds") or 180)
        for idx, cmd_spec in enumerate(dcfg.get("checks") or []):
            cmd_label = " ".join(cmd_spec) if isinstance(cmd_spec, list) else str(cmd_spec)
            check_key = f"{dname}:{cmd_label}"
            argv = verify_router._parse_check_command(cmd_spec)
            res = run_logged_command(argv, root, f"migrate-baseline-{dname}-{idx}", tail_lines=40, timeout=timeout)
            if res["timed_out"] or res["returncode"] == 127:
                reason = "timeout" if res["timed_out"] else f"missing executable '{argv[0]}'"
                if strict:
                    raise RuntimeError(f"Cannot capture baseline for '{check_key}': {reason}")
                skipped_checks.append({"check": check_key, "reason": reason})
                continue
            if not res["ok"]:
                body = verify_router._read_log_body(res["log_path"]) or res["tail"]
                sigs = verify_router._extract_diagnostic_signatures(body, root)
                checks_out[check_key] = {"count": len(sigs), "signatures": sigs}
            else:
                checks_out[check_key] = {"count": 0, "signatures": []}

    if run_oss and shutil.which("semgrep") and (root / ".semgrep" / "project-rules.yml").is_file():
        src_files = _iter_files_with_suffix(root, (".ts", ".tsx", ".rs", ".py", ".go"))
        if src_files:
            res = run_logged_command(
                ["semgrep", "--config", ".semgrep/project-rules.yml", "--error", "--quiet", *src_files],
                root,
                "migrate-baseline-oss-semgrep",
                tail_lines=40,
                timeout=180,
                env={"PYTHONUTF8": "1"},
            )
            if res["timed_out"] or res["returncode"] == 127:
                if strict:
                    raise RuntimeError("Cannot capture baseline for 'oss:semgrep': missing executable or timeout")
                skipped_checks.append({"check": "oss:semgrep", "reason": "missing executable or timeout"})
            elif not res["ok"]:
                body = verify_router._read_log_body(res["log_path"]) or res["tail"]
                sigs = verify_router._extract_diagnostic_signatures(body, root)
                checks_out["oss:semgrep"] = {"count": len(sigs), "signatures": sigs}
            else:
                checks_out["oss:semgrep"] = {"count": 0, "signatures": []}

    migrations = _collect_migration_snapshot(root)
    doc = {
        "version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "detectedStacks": sorted(domains_cfg.keys()),
        "checks": checks_out,
        "skippedChecks": skipped_checks,
        "migrations": migrations,
    }
    atomic_write_text(output_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return doc


def migrate_repository(
    target_root: Path,
    *,
    template_root: Path = DEFAULT_ROOT,
    project_name: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    skip_baseline: bool = False,
    run_oss: bool = False,
    strict_baseline: bool = False,
    baseline_relpath: str = ".ai/legacy-baseline.json",
) -> dict[str, Any]:
    """Merge AI Harness template into target_root without overwriting existing business files."""
    target = Path(target_root).resolve()
    tmpl = Path(template_root).resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"Target repository directory does not exist: {target}")
    if not tmpl.is_dir():
        raise FileNotFoundError(f"Template root directory does not exist: {tmpl}")

    detected_domains = detect_tech_stacks(target)
    include_contracts = "contracts" in detected_domains or (target / "protocols").is_dir()

    copied: list[str] = []
    unchanged: list[str] = []
    overwritten: list[str] = []
    conflicts: list[str] = []

    for rel in _iter_template_files(tmpl, include_contracts=include_contracts):
        src = tmpl / rel
        dst = target / rel
        src_bytes = src.read_bytes()
        if not dst.exists():
            copied.append(rel)
            if not dry_run:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
        else:
            if dst.read_bytes() == src_bytes:
                unchanged.append(rel)
            elif force:
                overwritten.append(rel)
                if not dry_run:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
            else:
                conflicts.append(rel)

    gi_status = _merge_gitignore(tmpl / ".gitignore", target / ".gitignore", dry_run=dry_run)

    cfg_doc, detected_domains, cfg_status = build_harness_config(
        target,
        tmpl,
        project_name=project_name,
        force=force,
        detected_domains=detected_domains,
    )
    cfg_path = target / "harness.config.json"
    if not dry_run:
        atomic_write_text(cfg_path, json.dumps(cfg_doc, ensure_ascii=False, indent=2) + "\n")

    baseline_path = target / baseline_relpath
    baseline_summary: dict[str, Any] | None = None
    if not skip_baseline and not dry_run:
        snap = capture_legacy_baseline(
            target,
            baseline_path,
            run_oss=run_oss,
            strict=strict_baseline,
        )
        baseline_summary = {
            "path": baseline_path.as_posix(),
            "checks_captured": len(snap["checks"]),
            "skipped_checks": snap["skippedChecks"],
            "migrations_count": len(snap["migrations"]),
        }

    return {
        "target": target.as_posix(),
        "dry_run": dry_run,
        "detected_stacks": sorted(detected_domains.keys()),
        "config_path": cfg_path.as_posix(),
        "config_status": cfg_status,
        "gitignore_status": gi_status,
        "copied": copied,
        "unchanged": unchanged,
        "overwritten": overwritten,
        "conflicts": conflicts,
        "baseline": baseline_summary,
    }


def _format_human_summary(report: dict[str, Any]) -> str:
    lines = [
        f"Migrate target: {report['target']} (dry_run={report['dry_run']})",
        f"Detected stacks: {', '.join(report['detected_stacks']) or 'none'}",
        f"Config: {report['config_path']} ({report['config_status']}) | .gitignore: {report['gitignore_status']}",
        f"Assets: copied={len(report['copied'])}, unchanged={len(report['unchanged'])}, "
        f"overwritten={len(report['overwritten'])}, conflicts={len(report['conflicts'])}",
    ]
    if report["conflicts"]:
        lines.append(f"Preserved existing conflicting files (use --force to overwrite): {', '.join(report['conflicts'])}")
    if report["baseline"] is not None:
        b = report["baseline"]
        lines.append(
            f"Baseline: {b['path']} (checks={b['checks_captured']}, "
            f"skipped={len(b['skipped_checks'])}, migrations={b['migrations_count']})"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True, help="Existing business repository root to migrate")
    parser.add_argument("--template-root", type=Path, default=DEFAULT_ROOT, help="AI Harness template root")
    parser.add_argument("--project-name", type=str, default=None, help="Override projectName in harness.config.json")
    parser.add_argument("--force", action="store_true", help="Overwrite conflicting template files in target")
    parser.add_argument("--dry-run", action="store_true", help="Preview migration without writing files")
    parser.add_argument("--skip-baseline", action="store_true", help="Skip capturing .ai/legacy-baseline.json")
    parser.add_argument("--run-oss", action="store_true", help="Include semgrep in initial baseline snapshot")
    parser.add_argument(
        "--strict-baseline",
        action="store_true",
        help="Fail non-zero if any active domain check executable is missing during baseline capture",
    )
    parser.add_argument("--baseline-output", type=str, default=".ai/legacy-baseline.json", help="Relative baseline path")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    args = parser.parse_args(argv)

    try:
        report = migrate_repository(
            args.target,
            template_root=args.template_root,
            project_name=args.project_name,
            force=args.force,
            dry_run=args.dry_run,
            skip_baseline=args.skip_baseline,
            run_oss=args.run_oss,
            strict_baseline=args.strict_baseline,
            baseline_relpath=args.baseline_output,
        )
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(_format_human_summary(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
