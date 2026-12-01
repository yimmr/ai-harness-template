"""Shared stdlib helpers for the AI harness modules."""
from __future__ import annotations

import contextlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

DEFAULT_ROOT = Path(__file__).resolve().parents[2]
_LOG_SEQ = itertools.count(1)


def load_config(root: Path) -> dict[str, Any]:
    """Load harness.config.json from root, returning safe defaults if absent."""
    cfg_path = root / "harness.config.json"
    defaults: dict[str, Any] = {
        "budget": {
            "warnCtxTokens": 150_000,
            "warnTurns": 38,
            "criticalCtxTokens": 180_000,
            "maxTurns": 45,
            "maxRepairAttempts": 2,
            "strictUnknownBudget": False,
        },
        "hotDocCaps": {},
        "protectedPaths": [".env", ".env.*", "!.env.example", "**/.ssh/**", "**/.aws/**"],
        "hugeReadGuard": [".ai/archive/", "dist/", "target/"],
        "tools": {"allowedMcpServers": []},
        "contractSync": [],
        "profiles": {},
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
    if isinstance(loaded.get("budget"), dict):
        merged_budget = dict(defaults["budget"])
        merged_budget.update(loaded["budget"])
        loaded["budget"] = merged_budget
    else:
        loaded["budget"] = dict(defaults["budget"])
    return loaded


def atomic_write_text(path: Path, text: str) -> None:
    """Write UTF-8 text atomically within the target directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{next(_LOG_SEQ)}")
    try:
        tmp.write_text(text, encoding="utf-8")
        for attempt in range(5):
            try:
                tmp.replace(path)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.005 * (attempt + 1))
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


@contextlib.contextmanager
def acquire_lock(
    lock_path: Path,
    *,
    timeout: float = 10.0,
    poll_interval: float = 0.02,
    stale_seconds: float = 300.0,
) -> Iterator[Path]:
    """Acquire an exclusive atomic file lock using O_CREAT | O_EXCL with stale recovery."""
    if timeout < 0:
        raise ValueError("timeout must be >= 0")
    if poll_interval <= 0:
        raise ValueError("poll_interval must be > 0")

    lock_file = Path(lock_path)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    token = f"{os.getpid()}:{threading.get_ident()}:{next(_LOG_SEQ)}:{time.monotonic_ns()}"
    deadline = time.monotonic() + timeout

    while True:
        try:
            fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, (token + "\n").encode("ascii"))
            finally:
                os.close(fd)
            break
        except FileExistsError:
            if stale_seconds > 0:
                try:
                    st = lock_file.stat()
                    if (time.time() - st.st_mtime) > stale_seconds:
                        stale_tmp = lock_file.with_name(
                            f"{lock_file.name}.stale.{os.getpid()}.{threading.get_ident()}.{next(_LOG_SEQ)}"
                        )
                        try:
                            os.rename(lock_file, stale_tmp)
                            stale_tmp.unlink(missing_ok=True)
                            continue
                        except OSError:
                            pass
                except OSError:
                    pass
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for atomic lock: {lock_file}")
            time.sleep(min(poll_interval, remaining))

    try:
        yield lock_file
    finally:
        try:
            current = lock_file.read_text(encoding="ascii", errors="ignore").strip()
        except OSError:
            current = ""
        if not current or current == token:
            try:
                lock_file.unlink(missing_ok=True)
            except OSError:
                pass


def run_git(root: Path, *args: str) -> str:
    """Run a git command inside root and return decoded stdout, or '' on failure."""
    try:
        return (
            subprocess.check_output(
                ["git", *args],
                cwd=root,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            or ""
        )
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


def detect_manifests(root: Path, cfg: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """Probe domain manifests (files or directories) under root."""
    loaded = cfg if cfg is not None else load_config(root)
    domains_cfg = loaded.get("domains") or {}
    results: dict[str, dict[str, Any]] = {}
    for dname, dcfg in domains_cfg.items():
        if not isinstance(dcfg, dict):
            continue
        manifests = [str(m) for m in (dcfg.get("manifests") or []) if m]
        matched: list[str] = []
        for entry in manifests:
            if entry.endswith("/"):
                if (root / entry.rstrip("/")).is_dir():
                    matched.append(entry)
            elif (root / entry).exists():
                matched.append(entry)
        results[str(dname)] = {
            "manifests": manifests,
            "matched": matched,
            "active": bool(matched),
            "required": bool(dcfg.get("required", False)),
            "timeoutSeconds": int(dcfg.get("timeoutSeconds") or 180),
        }
    return results


def _decode_partial(raw: str | bytes | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def _resolve_argv0(exe: str) -> str:
    if os.path.sep in exe or "/" in exe:
        return exe
    resolved = shutil.which(exe)
    if resolved:
        return resolved
    if exe in {"python", "python3"}:
        return sys.executable
    return exe


def run_logged_command(
    cmd: Sequence[str],
    cwd: Path | str,
    tag: str,
    tail_lines: int = 40,
    timeout: int | float = 180,
    log_root: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run argv command without shell=True, persist full log to .cache/logs/, and return tail summary."""
    if isinstance(cmd, (str, bytes)) or not isinstance(cmd, Sequence):
        raise ValueError("cmd must be a non-empty argv sequence of strings; shell strings are forbidden")
    argv = list(cmd)
    if not argv or any(not isinstance(a, str) for a in argv) or not argv[0].strip():
        raise ValueError("cmd must contain non-empty string executable and string arguments")
    if tail_lines < 0:
        raise ValueError("tail_lines must be >= 0")
    if timeout <= 0:
        raise ValueError("timeout must be > 0")

    cwd_path = Path(cwd)
    base_root = Path(log_root) if log_root is not None else cwd_path
    logs_dir = base_root / ".cache" / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", tag.strip() or "cmd").strip("_") or "cmd"
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = logs_dir / f"{safe_tag}-{ts}-{os.getpid()}-{next(_LOG_SEQ)}.log"

    exec_argv = [_resolve_argv0(argv[0]), *argv[1:]]
    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.monotonic()
    timed_out = False
    returncode = 1
    output = ""

    try:
        proc_env = {**os.environ, **env} if env else None
        proc = subprocess.run(
            exec_argv,
            cwd=cwd_path,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=proc_env,
        )
        returncode = proc.returncode
        output = proc.stdout or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = 124
        partial = _decode_partial(exc.output)
        output = f"{partial}\n[TIMEOUT] Command exceeded {timeout}s limit.\n".lstrip("\n")
    except OSError as exc:
        returncode = 127
        output = f"[EXEC_ERROR] Failed to execute '{argv[0]}': {exc}\n"

    elapsed = time.monotonic() - t0
    header = "\n".join([
        f"# tag: {tag}",
        f"# started_at: {started_at}",
        f"# cwd: {cwd_path}",
        f"# command: {json.dumps(argv, ensure_ascii=False)}",
        f"# returncode: {returncode} | timed_out: {timed_out} | duration_seconds: {elapsed:.3f}",
        "-" * 72,
    ])
    full_log = f"{header}\n{output}"
    if not full_log.endswith("\n"):
        full_log += "\n"
    log_path.write_text(full_log, encoding="utf-8")

    all_lines = output.splitlines()
    tail_slice = all_lines[-tail_lines:] if tail_lines > 0 else []
    try:
        log_relpath = log_path.resolve().relative_to(base_root.resolve()).as_posix()
    except ValueError:
        log_relpath = str(log_path)

    return {
        "ok": returncode == 0 and not timed_out,
        "returncode": returncode,
        "timed_out": timed_out,
        "duration_seconds": round(elapsed, 3),
        "duration_ms": int(round(elapsed * 1000)),
        "command": argv,
        "tag": tag,
        "log_path": str(log_path),
        "log_relpath": log_relpath,
        "tail": "\n".join(tail_slice),
        "tail_lines": tail_slice,
        "total_lines": len(all_lines),
        "truncated": len(all_lines) > tail_lines if tail_lines > 0 else bool(all_lines),
    }


def _compile_gitignore_glob(raw_pattern: str, *, case_insensitive: bool) -> tuple[bool, re.Pattern[str]] | None:
    pat = str(raw_pattern or "").strip()
    if not pat or pat.startswith("#"):
        return None
    negated = False
    if pat.startswith("\\!") or pat.startswith("\\#"):
        pat = pat[1:]
    elif pat.startswith("!"):
        negated = True
        pat = pat[1:].strip()

    pat = pat.replace("\\", "/")
    if pat.endswith("/"):
        pat = pat.rstrip("/")
    if not pat:
        return None

    if pat.startswith("/"):
        anchored = True
        pat = pat.lstrip("/")
    elif "/" in pat:
        anchored = True
    else:
        anchored = False

    if not pat:
        return None

    parts: list[str] = []
    i = 0
    n = len(pat)
    while i < n:
        if pat.startswith("**/", i):
            parts.append("(?:.+/)?")
            i += 3
        elif pat.startswith("/**", i) and (i + 3 == n or pat[i + 3] == "/"):
            if i + 3 == n:
                parts.append("(?:/.*)?")
                i += 3
            else:
                parts.append("/(?:.+/)?")
                i += 4
        elif pat[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pat[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            parts.append("[^/]")
            i += 1
        elif pat[i] == "[":
            j = i + 1
            if j < n and pat[j] == "!":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                parts.append(re.escape("["))
                i += 1
            else:
                cls_body = pat[i + 1 : j]
                if cls_body.startswith("!"):
                    cls_body = "^" + cls_body[1:]
                parts.append(f"[{cls_body}]")
                i = j + 1
        elif pat[i] == "\\" and i + 1 < n:
            parts.append(re.escape(pat[i + 1]))
            i += 2
        else:
            parts.append(re.escape(pat[i]))
            i += 1

    body = "".join(parts)
    if body == ".*":
        regex_str = "^.*$"
    else:
        tail = "" if body.endswith("(?:/.*)?") else "(?:/.*)?"
        regex_str = f"^{body}{tail}$" if anchored else f"^(?:.+/)?{body}{tail}$"

    flags = re.IGNORECASE if case_insensitive else 0
    return negated, re.compile(regex_str, flags)


def match_gitignore_patterns(
    rel_path: str,
    patterns: Sequence[str],
    *,
    case_insensitive: bool | None = None,
) -> bool:
    """Evaluate gitignore-style glob patterns (supports ! negation and **/) in order."""
    norm = str(rel_path or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.strip("/")
    if not norm or not patterns:
        return False

    ci = (os.name == "nt") if case_insensitive is None else case_insensitive
    matched = False
    for pat in patterns:
        compiled = _compile_gitignore_glob(pat, case_insensitive=ci)
        if compiled is None:
            continue
        negated, regex = compiled
        if regex.match(norm):
            matched = not negated
    return matched
