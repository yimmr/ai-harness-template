"""Shared stdlib helpers for the AI harness modules."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[2]


def load_config(root: Path) -> dict[str, Any]:
    """Load harness.config.json from root, returning safe defaults if absent."""
    cfg_path = root / "harness.config.json"
    defaults: dict[str, Any] = {
        "budget": {
            "warnCtxTokens": 180_000,
            "criticalCtxTokens": 300_000,
            "maxTurns": 45,
            "maxRepairAttempts": 2,
        },
        "hotDocCaps": {},
        "protectedPaths": [],
        "hugeReadGuard": [".ai/archive/", "dist/", "target/"],
        "contractSync": [],
        "domains": {},
        "ignoreDomainPrefixes": [".ai/", ".agents/", "docs/", "scripts/harness/"],
    }
    if not cfg_path.is_file():
        return defaults
    try:
        loaded = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return defaults
    if not isinstance(loaded, dict):
        return defaults
    for key, val in defaults.items():
        if key not in loaded:
            loaded[key] = val
    return loaded


def atomic_write_text(path: Path, text: str) -> None:
    """Write UTF-8 text atomically within the target directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def run_git(root: Path, *args: str) -> str:
    """Run a git command inside root and return decoded stdout, or '' on failure."""
    try:
        return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE, text=True)
    except (OSError, subprocess.CalledProcessError):
        return ""


def git_has_head(root: Path) -> bool:
    return bool(run_git(root, "rev-parse", "--verify", "HEAD").strip())


def changed_paths(root: Path, base_ref: str | None = None) -> list[str]:
    """Return sorted changed + staged + untracked repo-relative paths inside root."""
    def nul_git(*args: str) -> list[str]:
        try:
            raw = subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)
            return [p.decode("utf-8", errors="strict") for p in raw.split(b"\0") if p]
        except (OSError, subprocess.CalledProcessError):
            return []

    paths = nul_git("diff", "--name-only", "-z", "--no-renames", "--")
    if git_has_head(root):
        paths += nul_git("diff", "--cached", "--name-only", "-z", "--no-renames", "HEAD", "--")
    else:
        paths += nul_git("diff", "--cached", "--name-only", "-z", "--no-renames", "--")
    paths += nul_git("ls-files", "--others", "--exclude-standard", "-z")
    if base_ref:
        commit = run_git(root, "rev-parse", "--verify", "--end-of-options", base_ref + "^{commit}").strip()
        if commit:
            paths += nul_git("diff", "--name-only", "-z", "--no-renames", commit, "HEAD", "--")
    return sorted({p for p in paths if p})
