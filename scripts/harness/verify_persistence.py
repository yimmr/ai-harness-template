"""Deterministic SQLite schema-first migration and immutability verifier."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import DEFAULT_ROOT, git_has_head, run_git  # noqa: E402

DEFAULT_MIGRATIONS_DIR = Path("db") / "migrations"
FIXTURE_MIGRATIONS_DIR = Path("tests") / "fixtures" / "migrations" / "valid"
_VERSION_RE = re.compile(r"^(?:[Vv])?(\d+)(?:[_.-]|$)")


def _norm_bytes_for_hash(raw: bytes) -> bytes:
    if b"\x00" not in raw:
        return raw.replace(b"\r\n", b"\n")
    return raw


def _sha256_norm(raw: bytes) -> str:
    return hashlib.sha256(_norm_bytes_for_hash(raw)).hexdigest()


def _parse_migration_version(filename: str) -> int | None:
    match = _VERSION_RE.match(filename)
    if not match:
        return None
    return int(match.group(1))


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _collect_migrations(
    mig_dir: Path,
) -> tuple[list[tuple[int, str, Path]], list[str]]:
    """Discover, validate version prefixes, and sort .sql migrations."""
    issues: list[str] = []
    entries: list[tuple[int, str, Path]] = []
    seen_versions: dict[int, str] = {}

    for sql_path in sorted(mig_dir.rglob("*.sql")):
        if not sql_path.is_file():
            continue
        rel = sql_path.relative_to(mig_dir).as_posix()
        ver = _parse_migration_version(sql_path.name)
        if ver is None:
            issues.append(
                f"unversioned-migration: '{rel}' must start with a numeric version prefix (e.g. 0001_init.sql)"
            )
            continue
        if ver in seen_versions:
            issues.append(
                f"duplicate-migration-version: version {ver} shared by '{seen_versions[ver]}' and '{rel}'"
            )
            continue
        seen_versions[ver] = rel
        entries.append((ver, rel, sql_path))

    entries.sort(key=lambda item: (item[0], item[1]))
    return entries, issues


def _git_nul(root: Path, *args: str) -> list[str]:
    try:
        raw = subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)
        return [p.decode("utf-8", errors="strict") for p in raw.split(b"\0") if p]
    except (OSError, subprocess.CalledProcessError):
        return []


def _git_cat_blob(root: Path, spec: str) -> bytes | None:
    try:
        return subprocess.check_output(["git", "cat-file", "blob", spec], cwd=root, stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError):
        return None


def _check_migration_history(
    root: Path,
    mig_dir: Path,
    entries: list[tuple[int, str, Path]],
    *,
    base_ref: str,
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Enforce immutability of committed historical migrations and append-only ordering."""
    issues: list[str] = []
    warnings: list[str] = []

    try:
        mig_rel = mig_dir.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return (
            {
                "status": "SKIPPED_OUTSIDE_REPO",
                "base_ref": base_ref,
                "modified": [],
                "deleted": [],
                "out_of_order": [],
            },
            issues,
            ["migrations directory is outside repository root; git history immutability check skipped"],
        )

    if not git_has_head(root):
        return (
            {
                "status": "SKIPPED_NO_HEAD",
                "base_ref": base_ref,
                "modified": [],
                "deleted": [],
                "out_of_order": [],
            },
            issues,
            ["git HEAD unavailable; historical migration immutability check skipped"],
        )

    commit = run_git(root, "rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}").strip()
    if not commit:
        issues.append(f"invalid-base-ref: unable to resolve git commit for '{base_ref}'")
        return (
            {
                "status": "FAIL",
                "base_ref": base_ref,
                "modified": [],
                "deleted": [],
                "out_of_order": [],
            },
            issues,
            warnings,
        )

    committed_paths = [
        p for p in _git_nul(root, "ls-tree", "-r", "-z", "--name-only", commit, "--", mig_rel)
        if p.lower().endswith(".sql")
    ]

    modified: list[str] = []
    deleted: list[str] = []
    out_of_order: list[str] = []
    committed_versions: list[int] = []

    for rel_path in committed_paths:
        ver = _parse_migration_version(Path(rel_path).name)
        if ver is not None:
            committed_versions.append(ver)
        disk_path = root / rel_path
        if not disk_path.is_file():
            deleted.append(rel_path)
            continue
        committed_bytes = _git_cat_blob(root, f"{commit}:{rel_path}")
        if committed_bytes is None:
            issues.append(f"git-blob-read-failed: unable to read '{commit}:{rel_path}'")
            continue
        if _sha256_norm(committed_bytes) != _sha256_norm(disk_path.read_bytes()):
            modified.append(rel_path)

    max_committed = max(committed_versions) if committed_versions else None
    committed_set = set(committed_paths)
    if max_committed is not None:
        for ver, _rel, sql_path in entries:
            repo_rel = f"{mig_rel}/{_rel}" if mig_rel != "." else _rel
            if repo_rel not in committed_set and ver <= max_committed:
                out_of_order.append(repo_rel)

    if deleted:
        issues.append(f"historical-migration-deleted: {', '.join(deleted)}")
    if modified:
        issues.append(f"historical-migration-modified: {', '.join(modified)}")
    if out_of_order:
        issues.append(
            f"out-of-order-migration: new migration version <= committed max ({max_committed}): "
            f"{', '.join(out_of_order)}"
        )

    status = "FAIL" if (deleted or modified or out_of_order or issues) else "PASS"
    return (
        {
            "status": status,
            "base_ref": base_ref,
            "modified": modified,
            "deleted": deleted,
            "out_of_order": out_of_order,
        },
        issues,
        warnings,
    )


def _execute_sqlite_migrations(
    entries: list[tuple[int, str, Path]],
) -> tuple[list[str], str, list[dict[str, Any]], list[str]]:
    """Execute SQL migrations inside an isolated temp SQLite database and run PRAGMA checks."""
    applied: list[str] = []
    fk_violations: list[dict[str, Any]] = []
    issues: list[str] = []
    integrity_status = "SKIPPED"

    with tempfile.TemporaryDirectory() as tmp_dir:
        db_path = Path(tmp_dir) / "verify_persistence.sqlite3"
        conn = sqlite3.connect(str(db_path))
        try:
            for _ver, rel, sql_path in entries:
                sql_text = sql_path.read_text(encoding="utf-8-sig")
                try:
                    conn.execute("PRAGMA foreign_keys = ON;")
                    conn.executescript(sql_text)
                except sqlite3.Error as exc:
                    issues.append(f"migration-sql-error ({rel}): {exc}")
                    break
                applied.append(rel)

                fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
                if fk_rows:
                    for row in fk_rows:
                        fk_violations.append({
                            "migration": rel,
                            "table": row[0],
                            "rowid": row[1],
                            "parent": row[2],
                            "fkid": row[3],
                        })
                    issues.append(
                        f"foreign-key-check-failed ({rel}): {len(fk_rows)} violation(s) detected"
                    )
                    break

            if not issues:
                ic_rows = conn.execute("PRAGMA integrity_check;").fetchall()
                if ic_rows == [("ok",)]:
                    integrity_status = "ok"
                else:
                    integrity_status = "; ".join(str(r[0]) for r in ic_rows) or "unknown"
                    issues.append(f"integrity-check-failed: {integrity_status}")

                final_fk = conn.execute("PRAGMA foreign_key_check;").fetchall()
                if final_fk:
                    for row in final_fk:
                        fk_violations.append({
                            "migration": applied[-1] if applied else "",
                            "table": row[0],
                            "rowid": row[1],
                            "parent": row[2],
                            "fkid": row[3],
                        })
                    issues.append(f"foreign-key-check-failed: {len(final_fk)} violation(s) detected")
        finally:
            conn.close()

    return applied, integrity_status, fk_violations, issues


def verify_persistence(
    root: Path = DEFAULT_ROOT,
    *,
    migrations_dir: Path | str | None = None,
    base_ref: str = "HEAD",
    strict: bool = False,
    require_git: bool = False,
    fixture: bool = False,
) -> dict[str, Any]:
    """Verify SQLite migrations, integrity/FK pragmas, and git history immutability."""
    t0 = time.monotonic()
    resolved_root = Path(root).resolve()

    if fixture and migrations_dir is None:
        target_dir = resolved_root / FIXTURE_MIGRATIONS_DIR
        mode = "fixture"
        explicit = True
    elif migrations_dir is not None:
        raw_dir = Path(migrations_dir)
        target_dir = raw_dir if raw_dir.is_absolute() else (resolved_root / raw_dir)
        mode = "fixture" if fixture else "domain"
        explicit = True
    else:
        target_dir = resolved_root / DEFAULT_MIGRATIONS_DIR
        mode = "domain"
        explicit = False

    target_rel = _rel_posix(target_dir, resolved_root)
    if not target_dir.is_dir():
        if strict or explicit:
            return {
                "ok": False,
                "status": "FAIL",
                "mode": mode,
                "migrations_dir": target_rel,
                "applied_migrations": [],
                "duration_ms": int(round((time.monotonic() - t0) * 1000)),
                "integrity_check": "SKIPPED",
                "foreign_key_violations": [],
                "history_check": {
                    "status": "SKIPPED",
                    "base_ref": base_ref,
                    "modified": [],
                    "deleted": [],
                    "out_of_order": [],
                },
                "issues": [f"migrations-dir-missing: '{target_rel}' does not exist"],
                "warnings": [],
            }
        return {
            "ok": True,
            "status": "NOT_APPLICABLE",
            "mode": mode,
            "migrations_dir": target_rel,
            "applied_migrations": [],
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
            "integrity_check": "SKIPPED",
            "foreign_key_violations": [],
            "history_check": {
                "status": "SKIPPED",
                "base_ref": base_ref,
                "modified": [],
                "deleted": [],
                "out_of_order": [],
            },
            "issues": [],
            "warnings": [f"'{target_rel}' not present; persistence domain inactive"],
        }

    entries, collect_issues = _collect_migrations(target_dir)
    issues = list(collect_issues)
    warnings: list[str] = []

    if not entries and not issues:
        issues.append(f"no-migrations-found: '{target_rel}' contains no .sql files")

    history_rep, hist_issues, hist_warnings = _check_migration_history(
        resolved_root,
        target_dir,
        entries,
        base_ref=base_ref,
    )
    issues.extend(hist_issues)
    warnings.extend(hist_warnings)
    if require_git and history_rep["status"].startswith("SKIPPED"):
        issues.append(f"git-history-required: history check status is {history_rep['status']}")

    applied: list[str] = []
    integrity_status = "SKIPPED"
    fk_violations: list[dict[str, Any]] = []
    if entries and not collect_issues:
        applied, integrity_status, fk_violations, exec_issues = _execute_sqlite_migrations(entries)
        issues.extend(exec_issues)

    ok = len(issues) == 0
    return {
        "ok": ok,
        "status": "PASS" if ok else "FAIL",
        "mode": mode,
        "migrations_dir": target_rel,
        "applied_migrations": applied,
        "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        "integrity_check": integrity_status,
        "foreign_key_violations": fk_violations,
        "history_check": history_rep,
        "issues": issues,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--migrations-dir", default=None, help="Path to SQL migration directory")
    parser.add_argument("--base-ref", default="HEAD", help="Git ref used to verify historical immutability")
    parser.add_argument("--fixture", action="store_true", help="Verify built-in tests/fixtures/migrations/valid")
    parser.add_argument("--strict", action="store_true", help="Fail if default db/migrations/ directory is absent")
    parser.add_argument("--require-git", action="store_true", help="Fail if git HEAD is unavailable")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    rep = verify_persistence(
        root=args.root,
        migrations_dir=args.migrations_dir,
        base_ref=args.base_ref,
        strict=args.strict,
        require_git=args.require_git,
        fixture=args.fixture,
    )
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(
            f"[verify_persistence] status={rep['status']} mode={rep['mode']} "
            f"dir={rep['migrations_dir']} applied={len(rep['applied_migrations'])} "
            f"integrity={rep['integrity_check']} history={rep['history_check']['status']} "
            f"({rep['duration_ms']}ms)"
        )
        for warn in rep["warnings"]:
            print(f"  WARN: {warn}")
        for issue in rep["issues"]:
            print(f"  FAIL: {issue}")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
