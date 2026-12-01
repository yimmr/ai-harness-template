"""Change-domain router and deterministic anti-cheat completion gate."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Sequence

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evidence  # noqa: E402
import task_ledger  # noqa: E402
import telemetry  # noqa: E402
from harness_common import (  # noqa: E402
    DEFAULT_ROOT,
    atomic_write_text,
    changed_paths,
    detect_manifests,
    git_has_head,
    load_config,
    run_git,
    run_logged_command,
)

SKIP_ADDED_RE = re.compile(
    r"^\+(?!\+\+).*(?:"
    r"\.(?:skip|only)\("
    r"|#\[ignore\]"
    r"|@unittest\.skip\b"
    r"|pytest\.mark\.skip\b"
    r"|#\[cfg\(any\(\)\)\]"
    r"|eslint-disable\b"
    r"|@ts-ignore\b"
    r"|@ts-expect-error\b"
    r"|#\s*noqa\b"
    r"|#\[allow\("
    r")"
)
SKIP_RAW_RE = re.compile(
    r"(?:"
    r"\.(?:skip|only)\("
    r"|#\[ignore\]"
    r"|@unittest\.skip\b"
    r"|pytest\.mark\.skip\b"
    r"|#\[cfg\(any\(\)\)\]"
    r"|eslint-disable\b"
    r"|@ts-ignore\b"
    r"|@ts-expect-error\b"
    r"|#\s*noqa\b"
    r"|#\[allow\("
    r")"
)

ASSERTION_RE = re.compile(
    r"(?:"
    r"\bassert\b"
    r"|self\.assert[A-Z]\w*\("
    r"|pytest\.raises\("
    r"|\bexpect\s*\("
    r"|\bassert(?:\.\w+)?\s*\("
    r"|\b(?:debug_)?assert(?:_eq|_ne|_matches)?!\s*\("
    r"|\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\b"
    r"|\b(?:assert|require)\.\w+\("
    r")"
)

TEST_EXEMPT_RE = re.compile(
    r"(?im)^\s*(?:[-*]\s*)?(?:\*\*)?Test-Exempt-Reason(?:\*\*)?\s*[:：]\s*(.+?)\s*$"
)
_EMPTY_EXEMPT_VALUES = frozenset({"", "none", "n/a", "na", "无", "null", "false", "-"})

SELF_TEST_FIXTURE_FILES = frozenset({
    "scripts/harness/verify_router.py",
    "scripts/harness/test_harness.py",
})

PROD_CODE_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".py", ".go"})
SCAN_SOURCE_SUFFIXES = PROD_CODE_SUFFIXES
TEST_DIR_NAMES = frozenset({"tests", "__tests__", "test"})
SHELL_META_TOKENS = frozenset({"&&", "||", ";", "|", ">", ">>", "<"})
GENERATED_CONTRACT_PREFIXES = (
    "packages/protocol/",
    "services/gateway/gen/",
    "crates/protocol/",
    "services/model-adapters/gen/",
)

_DIAG_COLON_RE = re.compile(r"^(?P<file>[^\n:()]+?):(?P<line>\d+)(?::(?P<col>\d+))?:\s*(?P<msg>.+)$")
_DIAG_PAREN_RE = re.compile(r"^(?P<file>[^\n:()]+?)\((?P<line>\d+),\s*(?P<col>\d+)\):\s*(?P<msg>.+)$")
_DIAG_RUST_LOC_RE = re.compile(r"^\s*-->\s*(?P<file>[^\n:]+?):(?P<line>\d+)(?::(?P<col>\d+))?$")
_DIAG_NOISE_RE = re.compile(
    r"^(?:"
    r"-{3,}|={3,}|"
    r"Found \d+ errors?\.?|"
    r"Checked \d+ files?\.?|"
    r"\d+ (?:error|warning)s? generated\.?|"
    r"Ran \d+ tests? in .*|"
    r"(?:OK|FAILED)(?: \(.*\))?|"
    r"error: could not compile .*|"
    r"error: aborting due to .*"
    r")$"
)


def _norm_rel(rel: str) -> str:
    s = rel.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _git_nul(root: Path, *args: str) -> list[str]:
    try:
        raw = subprocess.check_output(
            ["git", "-c", "core.quotepath=false", *args],
            cwd=root,
            stderr=subprocess.PIPE,
        )
        return [_norm_rel(p.decode("utf-8", errors="strict")) for p in raw.split(b"\0") if p]
    except (OSError, subprocess.CalledProcessError):
        return []


def _git_diff_text(root: Path, *args: str) -> str:
    try:
        return subprocess.check_output(
            ["git", "-c", "core.quotepath=false", *args],
            cwd=root,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.CalledProcessError):
        return ""


def is_test_path(rel_path: str) -> bool:
    """Strictly determine whether a repo-relative path is a test file (avoids 'spec' substring bug)."""
    p = _norm_rel(rel_path)
    if not p or p.startswith(".ai/") or "/.ai/" in p:
        return False
    pure = PurePosixPath(p)
    name = pure.name.lower()
    if name.endswith(".md"):
        return False
    if ".test." in name or ".spec." in name:
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith(("_test.py", "_test.go", "_test.rs")):
        return True
    dir_parts = {seg.lower() for seg in pure.parts[:-1]}
    return bool(dir_parts & TEST_DIR_NAMES)


def select_domains_and_unknown(root: Path, paths: list[str]) -> tuple[list[str], list[str]]:
    """Return (selected_domains, unknown_non_ignored_paths)."""
    cfg = load_config(root)
    domains_cfg: dict[str, Any] = cfg.get("domains") or {}
    all_domains = list(domains_cfg.keys())
    if not paths:
        return all_domains, []

    ignored_prefixes = tuple(cfg.get("ignoreDomainPrefixes") or ())
    selected: set[str] = set()
    unknown: list[str] = []
    for raw_p in paths:
        p = _norm_rel(raw_p)
        matched = False
        for dname, dcfg in domains_cfg.items():
            prefixes = tuple(dcfg.get("prefixes") or ())
            exact = set(dcfg.get("exact") or ())
            if p in exact or p.startswith(prefixes):
                selected.add(dname)
                matched = True
        if not matched and not p.startswith(ignored_prefixes):
            unknown.append(p)
            selected.update(all_domains)
    return [d for d in all_domains if d in selected], unknown


def select_domains(root: Path, paths: list[str]) -> list[str]:
    domains, _unknown = select_domains_and_unknown(root, paths)
    return domains


def _staged_paths(root: Path) -> list[str]:
    args = ["diff", "--cached", "--name-only", "--no-renames", "-z"]
    if git_has_head(root):
        args.append("HEAD")
    args.append("--")
    return sorted(set(_git_nul(root, *args)))


def _untracked_paths(root: Path) -> list[str]:
    return sorted(set(_git_nul(root, "ls-files", "--others", "--exclude-standard", "-z")))


def _matches_human_gate_watch(rel_path: str, patterns: Sequence[str]) -> bool:
    p = _norm_rel(rel_path)
    name = PurePosixPath(p).name
    for raw_pat in patterns:
        pat = _norm_rel(str(raw_pat or ""))
        if not pat:
            continue
        if pat.endswith("/"):
            if p.startswith(pat) or f"/{pat}" in f"/{p}":
                return True
        elif "/" in pat:
            if p == pat:
                return True
        else:
            if p == pat or name == pat:
                return True
    return False


def _resolve_task_id(root: Path, explicit_task_id: str | None = None) -> str | None:
    if explicit_task_id and explicit_task_id.strip():
        return explicit_task_id.strip()
    active = telemetry.read_active_task(root)
    if active and active.get("task_id"):
        return str(active["task_id"])
    try:
        doc = task_ledger.load_tasks_doc(root)
        active_tasks = [t for t in doc.get("tasks") or [] if t.get("status") in task_ledger.ACTIVE_STATES]
        if len(active_tasks) == 1:
            return str(active_tasks[0]["id"])
    except (OSError, ValueError):
        pass
    return None


def _resolve_task_spec_rel(root: Path, task_id: str | None) -> str | None:
    if task_id:
        try:
            doc = task_ledger.load_tasks_doc(root)
            for t in doc.get("tasks") or []:
                if str(t.get("id") or "").lower() == task_id.lower():
                    sp = str(t.get("specPath") or "").strip()
                    if sp and (root / sp).is_file():
                        return _norm_rel(sp)
        except (OSError, ValueError):
            pass
        candidate = root / ".ai" / "specs" / f"{task_id}.md"
        if candidate.is_file():
            return f".ai/specs/{task_id}.md"
    return None


def _read_test_exempt_reason(root: Path, task_id: str | None) -> str:
    spec_rel = _resolve_task_spec_rel(root, task_id)
    if not spec_rel or PurePosixPath(spec_rel).name.lower() == "template.md":
        return ""
    spec_file = (root / spec_rel).resolve()
    try:
        spec_file.relative_to(root.resolve())
    except ValueError:
        return ""
    if not spec_file.is_file():
        return ""
    text = spec_file.read_text(encoding="utf-8-sig", errors="replace")
    m = TEST_EXEMPT_RE.search(text)
    if not m:
        return ""
    val = m.group(1).strip().strip("`").strip()
    if not val or (val.startswith("<") and val.endswith(">")):
        return ""
    if val.lower() in _EMPTY_EXEMPT_VALUES:
        return ""
    return val


def _parse_check_command(cmd_spec: Any) -> list[str]:
    if isinstance(cmd_spec, list):
        argv = [str(a) for a in cmd_spec]
    elif isinstance(cmd_spec, str):
        stripped = cmd_spec.strip()
        if not stripped:
            raise ValueError("Empty domain check command")
        argv = shlex.split(stripped, posix=True)
    else:
        raise ValueError(f"Unsupported check command type: {type(cmd_spec).__name__}")

    if not argv or not argv[0].strip():
        raise ValueError("Empty argv in domain check command")
    for tok in argv:
        if tok in SHELL_META_TOKENS:
            raise ValueError(f"Shell operator '{tok}' is forbidden in domain check command: {argv}")
    return argv


def _read_log_body(log_path: str | Path) -> str:
    p = Path(log_path)
    if not p.is_file():
        return ""
    raw = p.read_text(encoding="utf-8", errors="replace")
    sep = "\n" + ("-" * 72) + "\n"
    if sep in raw:
        return raw.split(sep, 1)[1]
    return raw


def _normalize_diag_file(raw_file: str, root: Path) -> str:
    cleaned = raw_file.strip().replace("\\", "/")
    root_posix = root.resolve().as_posix().rstrip("/")
    if os.name == "nt":
        if cleaned.lower().startswith(root_posix.lower() + "/"):
            cleaned = cleaned[len(root_posix) + 1 :]
    elif cleaned.startswith(root_posix + "/"):
        cleaned = cleaned[len(root_posix) + 1 :]
    return _norm_rel(cleaned)


def _extract_diagnostic_signatures(output: str, root: Path) -> list[str]:
    lines = output.splitlines()
    sigs: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        stripped = line.strip()
        i += 1
        if not stripped or _DIAG_NOISE_RE.match(stripped):
            continue

        m_rust = _DIAG_RUST_LOC_RE.match(line)
        if m_rust:
            loc_file = _normalize_diag_file(m_rust.group("file"), root)
            if sigs and (sigs[-1].startswith("error") or sigs[-1].startswith("warning")):
                sigs[-1] = f"{loc_file}:{sigs[-1]}"
            else:
                sigs.append(f"{loc_file}:-->")
            continue

        m_colon = _DIAG_COLON_RE.match(stripped)
        if m_colon and not stripped.startswith(("http:", "https:", "ERROR:", "FAIL:", "WARN:")):
            f_norm = _normalize_diag_file(m_colon.group("file"), root)
            sigs.append(f"{f_norm}:{m_colon.group('msg').strip()}")
            continue

        m_paren = _DIAG_PAREN_RE.match(stripped)
        if m_paren:
            f_norm = _normalize_diag_file(m_paren.group("file"), root)
            sigs.append(f"{f_norm}:{m_paren.group('msg').strip()}")
            continue

        normalized = re.sub(r"\b0x[0-9a-fA-F]+\b", "0xADDR", stripped)
        normalized = re.sub(r"\bin \d+\.\d+s\b", "in Ts", normalized)
        sigs.append(normalized)
    return sigs


def _load_baseline(baseline_path: Path) -> dict[str, dict[str, Any]]:
    if not baseline_path.is_file():
        raise ValueError(f"Baseline file not found: {baseline_path}")
    try:
        doc = json.loads(baseline_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Invalid baseline JSON '{baseline_path}': {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("checks"), dict):
        raise ValueError(f"Invalid baseline schema in '{baseline_path}': expected object with 'checks' map")

    parsed: dict[str, dict[str, Any]] = {}
    for key, entry in doc["checks"].items():
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid baseline check entry for '{key}'")
        raw_sigs = entry.get("signatures")
        if raw_sigs is None and isinstance(entry.get("issues"), list):
            raw_sigs = [
                str(it.get("signature") or it.get("message") or it) if isinstance(it, dict) else str(it)
                for it in entry["issues"]
            ]
        if not isinstance(raw_sigs, list) or any(not isinstance(s, str) for s in raw_sigs):
            raise ValueError(f"Baseline entry '{key}' must define a string list 'signatures'")
        count = entry.get("count", len(raw_sigs))
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError(f"Baseline entry '{key}' has invalid 'count'")
        parsed[str(key)] = {
            "count": count,
            "signatures": list(raw_sigs),
            "counter": Counter(raw_sigs),
        }
    return parsed


def _evaluate_against_baseline(
    check_key: str,
    res: dict[str, Any],
    baseline_checks: dict[str, dict[str, Any]],
    root: Path,
) -> tuple[bool, str]:
    if res.get("timed_out") or res.get("returncode") == 127:
        return False, "missing executable or timeout cannot be waived by baseline"

    body = _read_log_body(res.get("log_path") or "")
    if not body:
        body = str(res.get("tail") or "")
    current_sigs = _extract_diagnostic_signatures(body, root)
    entry = baseline_checks.get(check_key)
    if entry is None:
        return False, f"no baseline entry for '{check_key}' ({len(current_sigs)} error(s))"

    cur_counter = Counter(current_sigs)
    base_counter: Counter[str] = entry["counter"]
    base_count = int(entry["count"])
    new_sigs = list((cur_counter - base_counter).elements())
    if new_sigs:
        sample = "; ".join(new_sigs[:3])
        return False, f"{len(new_sigs)} new issue(s) not in baseline: {sample}"
    if len(current_sigs) > base_count:
        return False, f"legacy issue count increased ({len(current_sigs)} > {base_count})"
    return True, f"baseline-ratchet: {check_key} matched {len(current_sigs)}/{base_count} legacy issues (0 new)"


def _inspect_diff_and_untracked(
    root: Path,
    *,
    base_ref: str | None,
    staged_only: bool,
    paths: list[str],
) -> dict[str, Any]:
    issues: list[str] = []
    warnings: list[str] = []
    review_notes: list[str] = []
    rust_diff_has_tests: set[str] = set()

    has_head = git_has_head(root)
    if staged_only:
        diff_batches = [["diff", "--cached"]]
    elif base_ref:
        diff_batches = [["diff", base_ref]]
    elif has_head:
        diff_batches = [["diff", "HEAD"]]
    else:
        diff_batches = [["diff", "--cached"], ["diff"]]

    deleted_seen: set[str] = set()
    added_asserts: dict[str, int] = Counter()
    removed_asserts: dict[str, int] = Counter()

    for d_args in diff_batches:
        for deleted in _git_nul(root, *d_args, "--name-only", "--diff-filter=D", "-z"):
            if deleted in deleted_seen:
                continue
            deleted_seen.add(deleted)
            if is_test_path(deleted):
                issues.append(f"anti-cheat: test file deleted ({deleted})")

        patch = _git_diff_text(root, *d_args, "-U0", "--no-color")
        current_file = ""
        for line in patch.splitlines():
            if line.startswith("+++ "):
                raw_target = line[4:].strip()
                current_file = _norm_rel(raw_target[2:]) if raw_target.startswith("b/") else ""
                continue
            if line.startswith("--- ") or line.startswith("@@"):
                continue
            if not current_file:
                continue

            if line.startswith("+"):
                body = line[1:]
                if current_file not in SELF_TEST_FIXTURE_FILES and SKIP_ADDED_RE.match(line):
                    issues.append(
                        f"anti-cheat: newly added test skip/suppression in {current_file}: {body.strip()[:80]}"
                    )
                if current_file.endswith(".rs") and ("#[test]" in body or "#[cfg(test)]" in body):
                    rust_diff_has_tests.add(current_file)
                if is_test_path(current_file) and ASSERTION_RE.search(body):
                    added_asserts[current_file] += 1
            elif line.startswith("-"):
                body = line[1:]
                if is_test_path(current_file) and current_file not in deleted_seen and ASSERTION_RE.search(body):
                    removed_asserts[current_file] += 1

    # Scan untracked files when not in staged_only mode (catches untracked test.skip / # noqa etc.)
    if not staged_only:
        untracked = _untracked_paths(root)
        untracked_set = set(untracked)
        for rel in paths:
            if rel not in untracked_set:
                continue
            full = root / rel
            if not full.is_file():
                continue
            ext = PurePosixPath(rel).suffix.lower()
            if not (is_test_path(rel) or ext in SCAN_SOURCE_SUFFIXES):
                continue
            if rel in SELF_TEST_FIXTURE_FILES:
                continue
            try:
                if full.stat().st_size > 2_000_000:
                    continue
                content = full.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            for idx, raw_line in enumerate(content.splitlines(), start=1):
                if SKIP_RAW_RE.search(raw_line):
                    issues.append(
                        f"anti-cheat: test skip/suppression in untracked file {rel}:{idx}: {raw_line.strip()[:80]}"
                    )
                if rel.endswith(".rs") and ("#[test]" in raw_line or "#[cfg(test)]" in raw_line):
                    rust_diff_has_tests.add(rel)

    for tfile, rem in sorted(removed_asserts.items()):
        add = added_asserts.get(tfile, 0)
        if rem > add:
            delta = rem - add
            note = (
                f"assertion-net-decrease: {tfile} assertions decreased by {delta} "
                f"(-{rem}/+{add}); Reviewer should verify semantic equivalence"
            )
            warnings.append(note)
            review_notes.append(note)

    return {
        "issues": issues,
        "warnings": warnings,
        "review_notes": review_notes,
        "rust_diff_has_tests": rust_diff_has_tests,
    }


def _is_prod_code_file(rel_path: str) -> bool:
    p = _norm_rel(rel_path)
    if p.startswith(GENERATED_CONTRACT_PREFIXES):
        return False
    if is_test_path(p):
        return False
    return PurePosixPath(p).suffix.lower() in PROD_CODE_SUFFIXES


def _check_prod_requires_tests(
    root: Path,
    cfg: dict[str, Any],
    paths: list[str],
    *,
    rust_diff_has_tests: set[str],
    task_id: str | None,
) -> tuple[list[str], list[str]]:
    issues: list[str] = []
    warnings: list[str] = []
    if not paths:
        return issues, warnings

    domains_cfg: dict[str, Any] = cfg.get("domains") or {}
    ignored_prefixes = tuple(cfg.get("ignoreDomainPrefixes") or ())
    test_paths = [p for p in paths if is_test_path(p)]

    domain_prod: dict[str, list[str]] = {}
    harness_prod: list[str] = []
    harness_test_dir = str((domains_cfg.get("python") or {}).get("harnessTestDir") or "")

    for raw_p in paths:
        p = _norm_rel(raw_p)
        if not (root / p).exists():
            continue
        if harness_test_dir and p.startswith(harness_test_dir):
            if PurePosixPath(p).suffix.lower() == ".py" and not is_test_path(p):
                harness_prod.append(p)
            continue
        if p.startswith(ignored_prefixes):
            continue
        if not _is_prod_code_file(p):
            continue
        if p.endswith(".rs") and p in rust_diff_has_tests:
            continue
        for dname, dcfg in domains_cfg.items():
            prefixes = tuple(dcfg.get("prefixes") or ())
            if p.startswith(prefixes):
                domain_prod.setdefault(dname, []).append(p)

    if not domain_prod and not harness_prod:
        return issues, warnings

    exempt_reason = _read_test_exempt_reason(root, task_id)

    def _has_test_for_domain(dname: str, dcfg: dict[str, Any]) -> bool:
        t_dirs = tuple(dcfg.get("testDirs") or ())
        if dname == "frontend":
            return any(
                tp.startswith(t_dirs) or PurePosixPath(tp).suffix.lower() in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
                for tp in test_paths
            )
        if dname == "python":
            return any(
                tp.startswith(t_dirs) or PurePosixPath(tp).suffix.lower() == ".py"
                for tp in test_paths
            )
        if dname == "rust":
            return bool(rust_diff_has_tests) or any(
                PurePosixPath(tp).suffix.lower() == ".rs" for tp in test_paths
            )
        if dname == "go":
            return any(PurePosixPath(tp).suffix.lower() == ".go" for tp in test_paths)
        return any(tp.startswith(t_dirs) for tp in test_paths)

    for dname, pfiles in sorted(domain_prod.items()):
        dcfg = domains_cfg.get(dname) or {}
        if _has_test_for_domain(dname, dcfg):
            continue
        if exempt_reason:
            warnings.append(f"test-exempt ({dname}): {exempt_reason}")
        else:
            expected_dirs = ", ".join(dcfg.get("testDirs") or ["tests/"])
            issues.append(
                f"missing-tests: production code changed in '{dname}' ({', '.join(pfiles[:3])}) "
                f"without accompanying tests ({expected_dirs}) or Spec 'Test-Exempt-Reason'"
            )

    if harness_prod:
        has_harness_test = any(tp.startswith(harness_test_dir) and is_test_path(tp) for tp in test_paths)
        if not has_harness_test:
            if exempt_reason:
                warnings.append(f"test-exempt (harness): {exempt_reason}")
            else:
                issues.append(
                    f"missing-tests: harness code changed ({', '.join(harness_prod[:3])}) "
                    f"without accompanying tests in '{harness_test_dir}' or Spec 'Test-Exempt-Reason'"
                )

    return issues, warnings


def _run_domain_checks(
    root: Path,
    cfg: dict[str, Any],
    selected_domains: list[str],
    *,
    skip_domain_checks: bool,
    strict_domains: bool,
    baseline_checks: dict[str, dict[str, Any]] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str], list[str]]:
    domains_cfg: dict[str, Any] = cfg.get("domains") or {}
    manifest_map = detect_manifests(root, cfg)
    domain_results: dict[str, Any] = {}
    items: list[dict[str, Any]] = []
    issues: list[str] = []
    warnings: list[str] = []

    for dname in selected_domains:
        dcfg = domains_cfg.get(dname) or {}
        m_info = manifest_map.get(dname) or {}
        active = bool(m_info.get("active", False))
        matched = list(m_info.get("matched") or [])
        timeout = int(dcfg.get("timeoutSeconds") or 180)
        d_req = bool(dcfg.get("required", True))

        if skip_domain_checks:
            domain_results[dname] = {
                "status": "SKIPPED",
                "active": active,
                "matched_manifests": matched,
                "checks": [],
            }
            items.append({
                "name": f"domain:{dname}",
                "status": "SKIPPED",
                "required": False,
                "summary": "skipped via --skip-domain-checks",
            })
            continue

        if not active:
            if strict_domains:
                domain_results[dname] = {
                    "status": "FAIL",
                    "active": False,
                    "matched_manifests": [],
                    "checks": [],
                }
                req_manifests = ", ".join(dcfg.get("manifests") or []) or "(none configured)"
                msg = f"domain-missing-manifest: '{dname}' has no manifest ({req_manifests}) under --strict-domains"
                issues.append(msg)
                items.append({
                    "name": f"domain:{dname}",
                    "status": "FAIL",
                    "required": True,
                    "summary": msg,
                })
            else:
                domain_results[dname] = {
                    "status": "SKIPPED_NO_MANIFEST",
                    "active": False,
                    "matched_manifests": [],
                    "checks": [],
                }
                items.append({
                    "name": f"domain:{dname}",
                    "status": "SKIPPED",
                    "required": False,
                    "summary": "SKIPPED_NO_MANIFEST",
                })
            continue

        raw_checks = dcfg.get("checks")
        if not isinstance(raw_checks, list) or not raw_checks:
            msg = f"domain-empty-checks: '{dname}' has active manifest ({', '.join(matched)}) but empty checks"
            issues.append(msg)
            domain_results[dname] = {
                "status": "FAIL",
                "active": True,
                "matched_manifests": matched,
                "checks": [],
            }
            items.append({
                "name": f"domain:{dname}",
                "status": "FAIL",
                "required": d_req,
                "summary": msg,
            })
            continue

        check_rows: list[dict[str, Any]] = []
        domain_failed = False
        for idx, cmd_spec in enumerate(raw_checks):
            cmd_label = " ".join(cmd_spec) if isinstance(cmd_spec, list) else str(cmd_spec)
            check_key = f"{dname}:{cmd_label}"
            try:
                argv = _parse_check_command(cmd_spec)
            except ValueError as exc:
                domain_failed = True
                err_msg = f"domain-check-invalid ({check_key}): {exc}"
                issues.append(err_msg)
                check_rows.append({
                    "name": check_key,
                    "command": cmd_spec,
                    "ok": False,
                    "status": "FAIL",
                    "returncode": 2,
                    "timed_out": False,
                    "duration_ms": 0,
                    "duration_seconds": 0.0,
                    "log_relpath": "",
                    "tail": str(exc),
                })
                items.append({
                    "name": check_key[:200],
                    "status": "FAIL",
                    "required": d_req,
                    "summary": evidence.sanitize_summary(err_msg, max_chars=500),
                })
                continue

            res = run_logged_command(
                argv,
                root,
                f"domain-{dname}-{idx}",
                tail_lines=30,
                timeout=timeout,
            )
            row_status = "PASS"
            ratchet_note = ""
            if not res["ok"]:
                if baseline_checks is not None:
                    waived, r_msg = _evaluate_against_baseline(check_key, res, baseline_checks, root)
                    if waived:
                        row_status = "PASS"
                        ratchet_note = r_msg
                        warnings.append(r_msg)
                    else:
                        row_status = "FAIL"
                        domain_failed = True
                        issues.append(
                            f"domain-check-failed ({check_key}): exit={res['returncode']} "
                            f"log={res['log_relpath']} | {r_msg}"
                        )
                else:
                    row_status = "FAIL"
                    domain_failed = True
                    tail_hint = res["tail"].splitlines()[-1] if res["tail"] else "no output"
                    issues.append(
                        f"domain-check-failed ({check_key}): exit={res['returncode']} "
                        f"log={res['log_relpath']} | {tail_hint}"
                    )

            check_rows.append({
                "name": check_key,
                "command": res["command"],
                "ok": row_status == "PASS",
                "status": row_status,
                "returncode": res["returncode"],
                "timed_out": res["timed_out"],
                "duration_ms": res["duration_ms"],
                "duration_seconds": res["duration_seconds"],
                "log_relpath": res["log_relpath"],
                "tail": res["tail"],
            })
            item_summary = ratchet_note or (res["tail"] if row_status == "FAIL" else f"exit=0 ({res['duration_ms']}ms)")
            items.append({
                "name": check_key[:200],
                "status": row_status,
                "required": d_req,
                "summary": evidence.sanitize_summary(item_summary, max_chars=500),
                "log_relpath": res["log_relpath"][:512],
                "duration_ms": int(res["duration_ms"]),
            })

        domain_results[dname] = {
            "status": "FAIL" if domain_failed else "PASS",
            "active": True,
            "matched_manifests": matched,
            "checks": check_rows,
        }

    return domain_results, items, issues, warnings


def _summarize_gitleaks_batch_failure(report_path: Path, body: str) -> str:
    parts: list[str] = []
    if report_path.is_file():
        try:
            findings = json.loads(report_path.read_text(encoding="utf-8-sig"))
            if isinstance(findings, list) and findings:
                for idx, f in enumerate(findings, start=1):
                    if not isinstance(f, dict):
                        continue
                    f_file = str(f.get("File") or f.get("file") or "unknown")
                    rule = str(f.get("RuleID") or f.get("Rule") or "secret")
                    line_no = f.get("StartLine") or f.get("Line") or "?"
                    parts.append(f"[{idx}] {f_file}:{line_no} ({rule})")
        except (OSError, ValueError):
            pass

    if not parts and body.strip():
        lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
        parts.extend(lines[:20])

    summary = "; ".join(parts) if parts else "gitleaks detected potential secret(s)"
    return evidence.sanitize_summary(f"gitleaks batch failed: {summary}", max_chars=1500)


def run_oss_scanners(
    root: Path,
    staged_only: bool,
    paths: list[str] | None = None,
    *,
    require_oss: bool = False,
    baseline_checks: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run gitleaks (batch in non-staged mode) and semgrep, enforcing --require-oss fail-closed."""
    issues: list[str] = []
    warnings: list[str] = []
    items: list[dict[str, Any]] = []

    # 1. gitleaks
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        if require_oss:
            msg = "oss-missing: required scanner 'gitleaks' is not installed"
            issues.append(msg)
            items.append({"name": "oss:gitleaks", "status": "FAIL", "required": True, "summary": msg})
        else:
            msg = "oss-skipped: 'gitleaks' is not installed"
            warnings.append(msg)
            items.append({"name": "oss:gitleaks", "status": "SKIPPED", "required": False, "summary": msg})
    else:
        cfg_file = (root / ".gitleaks.toml").resolve()
        cfg_args = ["-c", str(cfg_file)] if cfg_file.is_file() else []
        if staged_only:
            res = run_logged_command(
                ["gitleaks", "protect", "--staged", "--no-banner", "--redact", *cfg_args],
                root,
                "oss-gitleaks-staged",
                tail_lines=40,
                timeout=120,
            )
            if res["ok"]:
                items.append({
                    "name": "oss:gitleaks",
                    "status": "PASS",
                    "required": True,
                    "log_relpath": res["log_relpath"][:512],
                    "duration_ms": int(res["duration_ms"]),
                    "summary": "staged gitleaks scan passed",
                })
            else:
                body = _read_log_body(res["log_path"]) or res["tail"]
                msg = evidence.sanitize_summary(f"gitleaks staged failed (log={res['log_relpath']}): {body}", max_chars=1500)
                issues.append(msg)
                items.append({
                    "name": "oss:gitleaks",
                    "status": "FAIL",
                    "required": True,
                    "log_relpath": res["log_relpath"][:512],
                    "duration_ms": int(res["duration_ms"]),
                    "summary": msg,
                })
        else:
            targets = [p for p in (paths or []) if (root / p).is_file()]
            if not targets:
                items.append({"name": "oss:gitleaks", "status": "NOT_APPLICABLE", "required": False, "summary": "no target files"})
            else:
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = Path(tmp_dir)
                    scan_dir = tmp_root / "scan"
                    scan_dir.mkdir(parents=True, exist_ok=True)
                    report_path = tmp_root / "gitleaks-report.json"
                    for rel in targets:
                        src_file = root / rel
                        dst_file = scan_dir / rel
                        dst_file.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src_file, dst_file)
                    res = run_logged_command(
                        [
                            "gitleaks",
                            "dir",
                            ".",
                            "--no-banner",
                            "--redact",
                            "--report-format",
                            "json",
                            "--report-path",
                            str(report_path),
                            *cfg_args,
                        ],
                        scan_dir,
                        "oss-gitleaks-batch",
                        tail_lines=60,
                        timeout=180,
                        log_root=root,
                    )
                    if res["ok"]:
                        items.append({
                            "name": "oss:gitleaks",
                            "status": "PASS",
                            "required": True,
                            "log_relpath": res["log_relpath"][:512],
                            "duration_ms": int(res["duration_ms"]),
                            "summary": f"batch gitleaks scan passed ({len(targets)} file(s))",
                        })
                    else:
                        body = _read_log_body(res["log_path"]) or res["tail"]
                        msg = _summarize_gitleaks_batch_failure(report_path, body)
                        issues.append(f"{msg} (log={res['log_relpath']})")
                        items.append({
                            "name": "oss:gitleaks",
                            "status": "FAIL",
                            "required": True,
                            "log_relpath": res["log_relpath"][:512],
                            "duration_ms": int(res["duration_ms"]),
                            "summary": msg,
                        })

    # 2. semgrep
    semgrep_bin = shutil.which("semgrep")
    semgrep_cfg = root / ".semgrep" / "project-rules.yml"
    if not semgrep_bin:
        if require_oss:
            msg = "oss-missing: required scanner 'semgrep' is not installed"
            issues.append(msg)
            items.append({"name": "oss:semgrep", "status": "FAIL", "required": True, "summary": msg})
        else:
            msg = "oss-skipped: 'semgrep' is not installed"
            warnings.append(msg)
            items.append({"name": "oss:semgrep", "status": "SKIPPED", "required": False, "summary": msg})
    elif not semgrep_cfg.is_file():
        if require_oss:
            msg = "oss-missing: .semgrep/project-rules.yml not found"
            issues.append(msg)
            items.append({"name": "oss:semgrep", "status": "FAIL", "required": True, "summary": msg})
        else:
            items.append({"name": "oss:semgrep", "status": "SKIPPED", "required": False, "summary": "missing .semgrep/project-rules.yml"})
    else:
        scan_targets = [
            p for p in (paths or [])
            if (root / p).is_file() and PurePosixPath(p).suffix.lower() in SCAN_SOURCE_SUFFIXES
        ]
        if not scan_targets:
            items.append({"name": "oss:semgrep", "status": "NOT_APPLICABLE", "required": False, "summary": "no source targets"})
        else:
            res = run_logged_command(
                ["semgrep", "--config", ".semgrep/project-rules.yml", "--error", "--quiet", *scan_targets],
                root,
                "oss-semgrep",
                tail_lines=40,
                timeout=180,
                env={"PYTHONUTF8": "1"},
            )
            if res["ok"]:
                items.append({
                    "name": "oss:semgrep",
                    "status": "PASS",
                    "required": True,
                    "log_relpath": res["log_relpath"][:512],
                    "duration_ms": int(res["duration_ms"]),
                    "summary": f"semgrep passed ({len(scan_targets)} file(s))",
                })
            elif baseline_checks is not None:
                waived, r_msg = _evaluate_against_baseline("oss:semgrep", res, baseline_checks, root)
                if waived:
                    warnings.append(r_msg)
                    items.append({
                        "name": "oss:semgrep",
                        "status": "PASS",
                        "required": True,
                        "log_relpath": res["log_relpath"][:512],
                        "duration_ms": int(res["duration_ms"]),
                        "summary": evidence.sanitize_summary(r_msg, max_chars=500),
                    })
                else:
                    msg = evidence.sanitize_summary(f"semgrep failed (log={res['log_relpath']}): {r_msg}", max_chars=1500)
                    issues.append(msg)
                    items.append({
                        "name": "oss:semgrep",
                        "status": "FAIL",
                        "required": True,
                        "log_relpath": res["log_relpath"][:512],
                        "duration_ms": int(res["duration_ms"]),
                        "summary": msg,
                    })
            else:
                body = _read_log_body(res["log_path"]) or res["tail"]
                msg = evidence.sanitize_summary(f"semgrep failed (log={res['log_relpath']}): {body}", max_chars=1500)
                issues.append(msg)
                items.append({
                    "name": "oss:semgrep",
                    "status": "FAIL",
                    "required": True,
                    "log_relpath": res["log_relpath"][:512],
                    "duration_ms": int(res["duration_ms"]),
                    "summary": msg,
                })

    return {"issues": issues, "warnings": warnings, "items": items}


def run_optional_oss_scanners(
    root: Path,
    staged_only: bool,
    paths: list[str] | None = None,
    *,
    require_oss: bool = False,
) -> list[str]:
    return run_oss_scanners(root, staged_only, paths, require_oss=require_oss)["issues"]


def capture_baseline(root: Path, output_path: Path, *, run_oss: bool = False) -> dict[str, Any]:
    """Capture current domain check (and optional semgrep) diagnostic baseline to JSON."""
    cfg = load_config(root)
    domains_cfg: dict[str, Any] = cfg.get("domains") or {}
    manifest_map = detect_manifests(root, cfg)
    checks_out: dict[str, dict[str, Any]] = {}

    for dname, dcfg in domains_cfg.items():
        m_info = manifest_map.get(dname) or {}
        if not m_info.get("active"):
            continue
        timeout = int(dcfg.get("timeoutSeconds") or 180)
        for idx, cmd_spec in enumerate(dcfg.get("checks") or []):
            cmd_label = " ".join(cmd_spec) if isinstance(cmd_spec, list) else str(cmd_spec)
            check_key = f"{dname}:{cmd_label}"
            argv = _parse_check_command(cmd_spec)
            res = run_logged_command(argv, root, f"baseline-{dname}-{idx}", tail_lines=40, timeout=timeout)
            if res["timed_out"] or res["returncode"] == 127:
                raise RuntimeError(f"Cannot capture baseline for '{check_key}': missing executable or timeout")
            if not res["ok"]:
                body = _read_log_body(res["log_path"]) or res["tail"]
                sigs = _extract_diagnostic_signatures(body, root)
                checks_out[check_key] = {"count": len(sigs), "signatures": sigs}
            else:
                checks_out[check_key] = {"count": 0, "signatures": []}

    if run_oss and shutil.which("semgrep") and (root / ".semgrep" / "project-rules.yml").is_file():
        tracked = _git_nul(root, "ls-files", "-z")
        targets = [p for p in tracked if PurePosixPath(p).suffix.lower() in SCAN_SOURCE_SUFFIXES]
        if targets:
            res = run_logged_command(
                ["semgrep", "--config", ".semgrep/project-rules.yml", "--error", "--quiet", *targets],
                root,
                "baseline-oss-semgrep",
                tail_lines=40,
                timeout=180,
                env={"PYTHONUTF8": "1"},
            )
            if not res["ok"]:
                body = _read_log_body(res["log_path"]) or res["tail"]
                sigs = _extract_diagnostic_signatures(body, root)
                checks_out["oss:semgrep"] = {"count": len(sigs), "signatures": sigs}
            else:
                checks_out["oss:semgrep"] = {"count": 0, "signatures": []}

    doc = {
        "version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "checks": checks_out,
    }
    atomic_write_text(output_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return doc


def evaluate_completion_gate(
    root: Path,
    *,
    base_ref: str | None = None,
    staged_only: bool = False,
    skip_domain_checks: bool = False,
    strict_domains: bool = False,
    run_oss: bool = False,
    require_oss: bool = False,
    baseline_path: Path | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    cfg = load_config(root)
    issues: list[str] = []
    warnings: list[str] = []
    review_notes: list[str] = []
    items: list[dict[str, Any]] = []

    eff_task_id = _resolve_task_id(root, task_id)
    paths = _staged_paths(root) if staged_only else changed_paths(root, base_ref)
    selected_domains, unknown_paths = select_domains_and_unknown(root, paths)

    if unknown_paths:
        warnings.append(
            f"unknown-path: unclassified path(s) triggered full domain fan-out: {', '.join(unknown_paths[:10])}"
        )

    baseline_checks: dict[str, dict[str, Any]] | None = None
    if baseline_path is not None:
        try:
            baseline_checks = _load_baseline(baseline_path)
        except ValueError as exc:
            issues.append(f"baseline-error: {exc}")
            items.append({
                "name": "core:baseline",
                "status": "FAIL",
                "required": True,
                "summary": evidence.sanitize_summary(str(exc), max_chars=500),
            })

    core_issues: list[str] = []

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
            core_issues.append(f"hot-doc-bloat: {rel_doc} has {n_lines} lines (limit {max_l})")
        elif isinstance(max_b, int) and n_bytes > max_b:
            core_issues.append(f"hot-doc-bloat: {rel_doc} is {n_bytes} bytes (limit {max_b})")

    # 2. Schema-first contract sync check (hard block)
    for rule in cfg.get("contractSync") or []:
        watch = str(rule.get("watchPrefix") or "")
        req_any = tuple(rule.get("requiredAnyPrefix") or ())
        if watch and any(p.startswith(watch) for p in paths):
            if req_any and not any(p.startswith(req_any) for p in paths):
                core_issues.append(
                    f"contract-sync: '{watch}' changed without regenerated outputs ({', '.join(req_any)})"
                )

    # 3. Anti-cheat diff + untracked scan + assertion net-decrease warning
    anti = _inspect_diff_and_untracked(root, base_ref=base_ref, staged_only=staged_only, paths=paths)
    core_issues.extend(anti["issues"])
    warnings.extend(anti["warnings"])
    review_notes.extend(anti["review_notes"])

    # 4. Production code requires accompanying tests (or Spec Test-Exempt-Reason)
    prod_issues, prod_warnings = _check_prod_requires_tests(
        root,
        cfg,
        paths,
        rust_diff_has_tests=anti["rust_diff_has_tests"],
        task_id=eff_task_id,
    )
    core_issues.extend(prod_issues)
    warnings.extend(prod_warnings)

    # 5. Human gate watch paths
    watch_patterns = cfg.get("humanGateWatchPaths") or []
    human_gate_paths = [p for p in paths if _matches_human_gate_watch(p, watch_patterns)]
    human_gates_required = bool(human_gate_paths)
    if human_gates_required:
        warnings.append(
            f"human-gate: sensitive manifest/ADR path(s) changed ({', '.join(human_gate_paths)}); WAITING_HUMAN required"
        )

    issues.extend(core_issues)
    items.append({
        "name": "core:anti-cheat-and-contracts",
        "status": "FAIL" if core_issues else "PASS",
        "required": True,
        "summary": evidence.sanitize_summary(
            "; ".join(core_issues) if core_issues else "hot-doc, contractSync, and anti-cheat checks passed",
            max_chars=500,
        ),
    })

    # 6. Execute domain checks (unless --skip-domain-checks)
    domain_results, dom_items, dom_issues, dom_warnings = _run_domain_checks(
        root,
        cfg,
        selected_domains,
        skip_domain_checks=skip_domain_checks,
        strict_domains=strict_domains,
        baseline_checks=baseline_checks,
    )
    items.extend(dom_items)
    issues.extend(dom_issues)
    warnings.extend(dom_warnings)

    # 7. Optional/Required OSS scanners
    if run_oss or require_oss:
        oss_rep = run_oss_scanners(
            root,
            staged_only,
            paths,
            require_oss=require_oss,
            baseline_checks=baseline_checks,
        )
        items.extend(oss_rep["items"])
        issues.extend(oss_rep["issues"])
        warnings.extend(oss_rep["warnings"])

    passed = len(issues) == 0
    return {
        "passed": passed,
        "status": "PASS" if passed else "FAIL",
        "mode": "staged-gate" if staged_only else "gate",
        "task_id": eff_task_id,
        "paths": paths,
        "unknown_paths": unknown_paths,
        "domains": selected_domains,
        "domain_results": domain_results,
        "humanGatesRequired": human_gates_required,
        "humanGatePaths": human_gate_paths,
        "reviewNotes": review_notes,
        "issues": issues,
        "warnings": warnings,
        "items": items,
    }


def _persist_gate_artifacts(root: Path, report: dict[str, Any]) -> None:
    task_id = str(report.get("task_id") or "unassigned")
    try:
        tree_hash = evidence.compute_worktree_tree_hash(root)
    except evidence.EvidenceError:
        return

    spec_rel = _resolve_task_spec_rel(root, task_id)
    if spec_rel:
        spec_hash = evidence.compute_spec_hash(root, spec_rel)
    elif (root / ".ai" / "specs" / "TEMPLATE.md").is_file():
        spec_hash = evidence.compute_spec_hash(root, ".ai/specs/TEMPLATE.md")
    else:
        spec_hash = hashlib.sha256(b"").hexdigest()

    sanitized_issues = [evidence.sanitize_summary(i, max_chars=1800) for i in report.get("issues") or []]
    sanitized_warnings = [evidence.sanitize_summary(w, max_chars=1800) for w in report.get("warnings") or []]
    sanitized_items: list[dict[str, Any]] = []
    for it in report.get("items") or []:
        row = dict(it)
        if "summary" in row:
            row["summary"] = evidence.sanitize_summary(str(row["summary"]), max_chars=1800)
        sanitized_items.append(row)

    review_notes = report.get("reviewNotes") or []
    summary_parts: list[str] = []
    if review_notes:
        summary_parts.append("Review notes: " + "; ".join(review_notes))
    if sanitized_issues:
        summary_parts.append(f"Blocked by {len(sanitized_issues)} issue(s)")
    if not summary_parts:
        summary_parts.append(f"Gate {report['status']} across {len(report.get('domains') or [])} domain(s)")
    summary = evidence.sanitize_summary(" | ".join(summary_parts), max_chars=1800)

    evidence.record_gate_evidence(
        root,
        task_id,
        spec_hash=spec_hash,
        worktree_tree_hash=tree_hash,
        domains=list(report.get("domains") or []),
        changed_paths=list(report.get("paths") or []),
        items=sanitized_items,
        issues=sanitized_issues,
        warnings=sanitized_warnings,
        human_gates_required=bool(report.get("humanGatesRequired", False)),
        mode=str(report.get("mode") or "gate"),
        required=True,
        status="PASS" if report.get("passed") else "FAIL",
        summary=summary,
    )

    telemetry.record_event(
        root,
        "gate_pass" if report.get("passed") else "gate_fail",
        task_id=task_id,
        details={
            "mode": report.get("mode"),
            "domains": report.get("domains") or [],
            "files": len(report.get("paths") or []),
            "issues_count": len(sanitized_issues),
            "warnings_count": len(sanitized_warnings),
            "human_gates_required": bool(report.get("humanGatesRequired", False)),
            "worktree_tree_hash": tree_hash,
        },
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--base", help="Base git ref for diff calculation")
    parser.add_argument("--task", help="Task ID for Spec Test-Exempt-Reason, gate.json, and telemetry")
    parser.add_argument("--plan-only", action="store_true", help="Print selected domains JSON and exit without writing evidence")
    parser.add_argument("--gate", action="store_true", help="Run completion gate across working tree changes")
    parser.add_argument("--staged-gate", action="store_true", help="Run completion gate on staged index")
    parser.add_argument("--skip-domain-checks", action="store_true", help="Skip executing domain checks (used by check-only pre-commit)")
    parser.add_argument("--strict-domains", action="store_true", help="Fail if any selected domain has no manifest on disk")
    parser.add_argument("--run-oss", action="store_true", help="Run gitleaks/semgrep scanners")
    parser.add_argument("--require-oss", action="store_true", help="Fail closed if gitleaks/semgrep are missing (implies --run-oss)")
    parser.add_argument("--baseline", type=Path, help="Path to .ai/legacy-baseline.json for ratchet mode")
    parser.add_argument("--write-baseline", type=Path, help="Capture current check diagnostics to baseline JSON and exit")
    parser.add_argument("--no-evidence", action="store_true", help="Skip persisting gate.json and telemetry event")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.plan_only:
        paths = _staged_paths(args.root) if args.staged_gate else changed_paths(args.root, args.base)
        domains, unknown = select_domains_and_unknown(args.root, paths)
        print(json.dumps({"paths": paths, "domains": domains, "unknown_paths": unknown}, ensure_ascii=True))
        return 0

    if args.write_baseline is not None:
        try:
            doc = capture_baseline(args.root, args.write_baseline, run_oss=(args.run_oss or args.require_oss))
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(doc, ensure_ascii=False, indent=2))
        else:
            print(f"Wrote baseline snapshot ({len(doc['checks'])} check(s)) -> {args.write_baseline}")
        return 0

    report = evaluate_completion_gate(
        args.root,
        base_ref=args.base,
        staged_only=args.staged_gate,
        skip_domain_checks=args.skip_domain_checks,
        strict_domains=args.strict_domains,
        run_oss=args.run_oss,
        require_oss=args.require_oss,
        baseline_path=args.baseline,
        task_id=args.task,
    )

    if not args.no_evidence:
        _persist_gate_artifacts(args.root, report)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"Gate passed={report['passed']} | status={report['status']} | "
            f"domains={','.join(report['domains']) or 'none'} | files={len(report['paths'])} | "
            f"human_gates_required={report['humanGatesRequired']}"
        )
        for dname, dinfo in (report.get("domain_results") or {}).items():
            matched = ", ".join(dinfo.get("matched_manifests") or []) or "none"
            print(f"  [DOMAIN] {dname} status={dinfo['status']} manifests={matched}")
            for chk in dinfo.get("checks") or []:
                print(
                    f"    [{chk['status']}] {chk['name']} | exit={chk['returncode']} "
                    f"| {chk['duration_ms']}ms | log={chk['log_relpath']}"
                )
        for w in report["warnings"]:
            print(f"  [WARN] {w}")
        for err in report["issues"]:
            print(f"  [BLOCK] {err}", file=sys.stderr)
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
