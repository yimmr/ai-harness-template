"""Structured evidence ledger, business-subtree tree_hash, and stdlib schema validator."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import DEFAULT_ROOT, atomic_write_text, load_config  # noqa: E402

EVIDENCE_SCHEMA_REL = Path(".ai") / "schemas" / "evidence.schema.json"
REVIEW_SCHEMA_REL = Path(".ai") / "schemas" / "review-report.schema.json"
RUNS_REL = Path(".cache") / "harness" / "runs"

EVIDENCE_KINDS = ("task", "gate", "eval", "review", "approval", "final")
PRIOR_KINDS = ("task", "gate", "eval", "review", "approval")
VALID_STATUSES = ("PASS", "FAIL", "SKIPPED", "NOT_APPLICABLE", "BLOCKED")
VALID_REVIEW_VERDICTS = ("PASS", "FAIL", "NEEDS_HUMAN", "BLOCKED")
VALID_RISK_LEVELS = ("L0", "L1", "L2", "L3")

DEFAULT_RISK_MATRIX: dict[str, dict[str, bool]] = {
    "L0": {
        "requireGate": True,
        "requireEval": False,
        "requireReview": False,
        "requireHumanApproval": False,
    },
    "L1": {
        "requireGate": True,
        "requireEval": False,
        "requireReview": False,
        "requireHumanApproval": False,
    },
    "L2": {
        "requireGate": True,
        "requireEval": False,
        "requireReview": True,
        "requireHumanApproval": False,
    },
    "L3": {
        "requireGate": True,
        "requireEval": True,
        "requireReview": True,
        "requireHumanApproval": True,
    },
}

DEFAULT_EXCLUDED_TREE_PATHS = (".ai/tasks.json", ".ai/handoff.md")
ALWAYS_IGNORED_TREE_PREFIXES = (".cache/", ".git/")

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_PRIVACY_KEYS = frozenset({
    "raw_prompt",
    "raw_transcript",
    "full_transcript",
    "raw_response",
    "private_text",
    "pii_dump",
})

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api-key-prefix", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key-header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt-token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer-token", re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._-]{12,}")),
    (
        "credential-assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|private[_-]?key)\b"
            r"\s*[:=]\s*[\"']?[A-Za-z0-9/+_=-]{10,}[\"']?"
        ),
    ),
    ("ssn-pattern", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_SAFE_EMAIL_SUFFIXES = (".invalid", ".local", ".test", "@example.com", "@example.org", "@example.net")


class EvidenceError(ValueError):
    """Fail-closed exception for evidence integrity, schema, or tree_hash errors."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_task_id(task_id: str) -> str:
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id) or task_id in {".", ".."}:
        raise EvidenceError(f"Invalid task_id: {task_id!r}")
    return task_id


def _resolve_within(root: Path, rel_or_path: str | Path) -> Path:
    base = root.resolve()
    raw = Path(rel_or_path)
    candidate = raw.resolve() if raw.is_absolute() else (base / raw).resolve()
    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise EvidenceError(f"Path escapes workspace root: {rel_or_path}") from exc
    return candidate


def _normalize_rel(rel: str) -> str:
    s = rel.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _build_exclude_set(exclude_paths: Sequence[str] | None) -> set[str]:
    items = DEFAULT_EXCLUDED_TREE_PATHS if exclude_paths is None else exclude_paths
    return {_normalize_rel(p) for p in items if p}


def _is_excluded_tree_path(rel_path: str, exclude_set: set[str]) -> bool:
    norm = _normalize_rel(rel_path)
    if norm in exclude_set:
        return True
    if norm in {".cache", ".git"} or norm.startswith(ALWAYS_IGNORED_TREE_PREFIXES):
        return True
    return False


def _git_bytes(root: Path, *args: str, stdin_bytes: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", *args],
            cwd=root,
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise EvidenceError(f"Failed to execute git: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise EvidenceError(f"git {' '.join(args)} failed: {err or f'exit {proc.returncode}'}")
    return proc.stdout


def _ensure_git_worktree(root: Path) -> None:
    if not root.is_dir():
        raise EvidenceError(f"Workspace root does not exist: {root}")
    out = _git_bytes(root, "rev-parse", "--is-inside-work-tree").decode("utf-8", errors="replace").strip()
    if out != "true":
        raise EvidenceError(f"Not inside a Git worktree: {root}")
    toplevel = _git_bytes(root, "rev-parse", "--show-toplevel").decode("utf-8", errors="replace").strip()
    if os.path.normcase(str(Path(toplevel).resolve())) != os.path.normcase(str(root.resolve())):
        raise EvidenceError(f"Path is not a Git repository root: {root} (toplevel: {toplevel})")


def _hash_canonical_tree_entries(entries: list[tuple[str, str, str]]) -> str:
    entries.sort(key=lambda item: item[1].encode("utf-8"))
    payload = "\n".join(f"{mode} {rel} {oid}" for mode, rel, oid in entries).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _hash_worktree_blobs(root: Path, file_paths: list[str]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    batch: list[str] = []
    for rel in file_paths:
        if '"' in rel or "\n" in rel or "\r" in rel:
            raw = (root / rel).read_bytes()
            oid = _git_bytes(root, "hash-object", "--path", rel, "--stdin", stdin_bytes=raw).decode("utf-8").strip()
            hashes[rel] = oid
        else:
            batch.append(rel)

    chunk_size = 400
    for idx in range(0, len(batch), chunk_size):
        chunk = batch[idx : idx + chunk_size]
        stdin_data = ("\n".join(chunk) + "\n").encode("utf-8")
        out = _git_bytes(root, "hash-object", "--stdin-paths", stdin_bytes=stdin_data).decode("utf-8").splitlines()
        if len(out) != len(chunk):
            raise EvidenceError("git hash-object output count mismatch")
        for rel, oid in zip(chunk, out):
            hashes[rel] = oid.strip()
    return hashes


def compute_worktree_tree_hash(root: Path, *, exclude_paths: Sequence[str] | None = None) -> str:
    """Compute canonical SHA-256 business-subtree tree hash excluding status metadata files."""
    _ensure_git_worktree(root)
    exclude_set = _build_exclude_set(exclude_paths)

    try:
        filemode_raw = _git_bytes(root, "config", "--bool", "core.filemode").decode("utf-8").strip().lower()
        respect_filemode = filemode_raw != "false"
    except EvidenceError:
        respect_filemode = os.name != "nt"

    staged_modes: dict[str, str] = {}
    staged_oids: dict[str, str] = {}
    stage_out = _git_bytes(root, "ls-files", "--stage", "-z")
    for rec in stage_out.split(b"\0"):
        if not rec or b"\t" not in rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        meta = meta_b.decode("utf-8", errors="strict").split()
        if len(meta) < 2:
            continue
        rel = _normalize_rel(path_b.decode("utf-8", errors="strict"))
        if _is_excluded_tree_path(rel, exclude_set):
            continue
        staged_modes[rel] = meta[0]
        staged_oids[rel] = meta[1]

    untracked_out = _git_bytes(root, "ls-files", "--others", "--exclude-standard", "-z")
    candidates: set[str] = set(staged_modes.keys())
    for path_b in untracked_out.split(b"\0"):
        if not path_b:
            continue
        rel = _normalize_rel(path_b.decode("utf-8", errors="strict"))
        if not _is_excluded_tree_path(rel, exclude_set):
            candidates.add(rel)

    regular_files: list[str] = []
    entries: list[tuple[str, str, str]] = []
    pending_regular: list[tuple[str, str]] = []

    for rel in sorted(candidates):
        full = root / rel
        if not os.path.lexists(full):
            continue
        staged_mode = staged_modes.get(rel)
        if staged_mode == "160000" or (full.is_dir() and (full / ".git").exists()):
            try:
                sub_oid = _git_bytes(full, "rev-parse", "HEAD").decode("utf-8").strip()
            except EvidenceError:
                sub_oid = staged_oids.get(rel, "")
            if sub_oid:
                entries.append(("160000", rel, sub_oid))
            continue
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            target_bytes = os.readlink(full).encode("utf-8")
            oid = _git_bytes(root, "hash-object", "-t", "blob", "--stdin", stdin_bytes=target_bytes).decode("utf-8").strip()
            entries.append(("120000", rel, oid))
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if respect_filemode:
            mode = "100755" if (st.st_mode & 0o111) else "100644"
        else:
            mode = staged_mode if staged_mode in {"100644", "100755"} else "100644"
        regular_files.append(rel)
        pending_regular.append((mode, rel))

    blob_hashes = _hash_worktree_blobs(root, regular_files) if regular_files else {}
    for mode, rel in pending_regular:
        entries.append((mode, rel, blob_hashes[rel]))
    return _hash_canonical_tree_entries(entries)


def resolve_commit_sha(root: Path, commit_sha: str) -> str:
    _ensure_git_worktree(root)
    if not isinstance(commit_sha, str) or not commit_sha.strip():
        raise EvidenceError("commit_sha must be a non-empty string")
    return _git_bytes(root, "rev-parse", "--verify", "--end-of-options", f"{commit_sha.strip()}^{{commit}}").decode("utf-8").strip()


def compute_commit_tree_hash(root: Path, commit_sha: str, *, exclude_paths: Sequence[str] | None = None) -> str:
    """Compute canonical SHA-256 business-subtree tree hash for a Git commit SHA."""
    resolved = resolve_commit_sha(root, commit_sha)
    exclude_set = _build_exclude_set(exclude_paths)
    raw = _git_bytes(root, "ls-tree", "-r", "-z", resolved)
    entries: list[tuple[str, str, str]] = []
    for rec in raw.split(b"\0"):
        if not rec or b"\t" not in rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        parts = meta_b.decode("utf-8", errors="strict").split()
        if len(parts) < 3:
            continue
        mode, _obj_type, oid = parts[0], parts[1], parts[2]
        rel = _normalize_rel(path_b.decode("utf-8", errors="strict"))
        if _is_excluded_tree_path(rel, exclude_set):
            continue
        entries.append((mode, rel, oid))
    return _hash_canonical_tree_entries(entries)


def compute_spec_hash(root: Path, spec_path: str | Path) -> str:
    """Compute SHA-256 hex digest of a spec file inside root (Fail-Closed if missing)."""
    target = _resolve_within(root, spec_path)
    if not target.is_file():
        raise EvidenceError(f"Spec file not found: {spec_path}")
    return hashlib.sha256(target.read_bytes()).hexdigest()


def _is_sensitive_email(email: str) -> bool:
    low = email.lower()
    if low.startswith("noreply@"):
        return False
    return not any(low.endswith(sfx) for sfx in _SAFE_EMAIL_SUFFIXES)


def find_secret_leaks(payload: Any, *, path: str = "$") -> list[str]:
    """Scan a JSON-like structure for secrets, private keys, or forbidden raw privacy fields."""
    leaks: list[str] = []
    if isinstance(payload, dict):
        for key, val in payload.items():
            if str(key) in FORBIDDEN_PRIVACY_KEYS:
                leaks.append(f"{path}.{key}: forbidden raw privacy key '{key}'")
            leaks.extend(find_secret_leaks(val, path=f"{path}.{key}"))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            leaks.extend(find_secret_leaks(item, path=f"{path}[{idx}]"))
    elif isinstance(payload, str):
        for label, pattern in _SECRET_PATTERNS:
            if pattern.search(payload):
                leaks.append(f"{path}: contains secret/sensitive pattern ({label})")
        for m in _EMAIL_RE.finditer(payload):
            if _is_sensitive_email(m.group(1)):
                leaks.append(f"{path}: contains unredacted personal email address")
                break
    return leaks


def sanitize_summary(text: str, *, max_chars: int = 500) -> str:
    """Redact secret/PII patterns and truncate summary text before persisting evidence."""
    cleaned = str(text or "")
    for _label, pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    cleaned = _EMAIL_RE.sub(lambda m: "[REDACTED]" if _is_sensitive_email(m.group(1)) else m.group(0), cleaned)
    if max_chars > 0 and len(cleaned) > max_chars:
        suffix = "...[TRUNCATED]"
        keep = max(0, max_chars - len(suffix))
        cleaned = cleaned[:keep] + suffix
    return cleaned


def _resolve_schema_path(root: Path, schema_rel: Path) -> Path:
    local_dir = root / ".ai" / "schemas"
    if local_dir.exists():
        candidate = root / schema_rel
        if not candidate.is_file():
            raise EvidenceError(f"Schema file missing in workspace: {candidate}")
        return candidate
    fallback = DEFAULT_ROOT / schema_rel
    if not fallback.is_file():
        raise EvidenceError(f"Default schema file missing: {fallback}")
    return fallback


def load_schema(root: Path, schema_name: str) -> dict[str, Any]:
    rel = EVIDENCE_SCHEMA_REL if schema_name == "evidence" else REVIEW_SCHEMA_REL if schema_name == "review-report" else (Path(".ai") / "schemas" / schema_name)
    schema_path = _resolve_schema_path(root, rel)
    try:
        obj = json.loads(schema_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise EvidenceError(f"Failed to load JSON schema '{schema_path}': {exc}") from exc
    if not isinstance(obj, dict):
        raise EvidenceError(f"Schema '{schema_path}' must be a JSON object")
    return obj


def _matches_type(val: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(val, dict)
    if expected == "array":
        return isinstance(val, list)
    if expected == "string":
        return isinstance(val, str)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "null":
        return val is None
    return False


def _is_iso_datetime(val: str) -> bool:
    if "T" not in val and " " not in val:
        return False
    norm = val[:-1] + "+00:00" if val.endswith("Z") else val
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return False
    return dt.tzinfo is not None


def _resolve_ref(root_schema: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise EvidenceError(f"Unsupported external schema $ref: {ref}")
    cur: Any = root_schema
    for part in ref[2:].split("/"):
        if not isinstance(cur, dict) or part not in cur:
            raise EvidenceError(f"Unresolvable schema $ref: {ref}")
        cur = cur[part]
    if not isinstance(cur, dict):
        raise EvidenceError(f"Schema $ref target is not an object: {ref}")
    return cur


def validate_against_schema(
    data: Any,
    schema: dict[str, Any],
    *,
    root_schema: dict[str, Any] | None = None,
    path: str = "$",
) -> list[str]:
    """Validate JSON data against a Draft 2020-12 subset JSON Schema using stdlib only."""
    root_s = schema if root_schema is None else root_schema
    errors: list[str] = []

    if "$ref" in schema:
        target = _resolve_ref(root_s, str(schema["$ref"]))
        errors.extend(validate_against_schema(data, target, root_schema=root_s, path=path))

    if "type" in schema:
        expected = schema["type"]
        allowed = [expected] if isinstance(expected, str) else list(expected)
        if not any(_matches_type(data, t) for t in allowed):
            errors.append(f"{path}: expected type {expected}, got {type(data).__name__}")
            return errors

    if "const" in schema and data != schema["const"]:
        errors.append(f"{path}: expected constant {schema['const']!r}, got {data!r}")

    if "enum" in schema and data not in schema["enum"]:
        errors.append(f"{path}: value {data!r} not in enum {schema['enum']!r}")

    if isinstance(data, str):
        if "minLength" in schema and len(data) < int(schema["minLength"]):
            errors.append(f"{path}: string length {len(data)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(data) > int(schema["maxLength"]):
            errors.append(f"{path}: string length {len(data)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.search(str(schema["pattern"]), data):
            errors.append(f"{path}: string does not match pattern {schema['pattern']!r}")
        if schema.get("format") == "date-time" and not _is_iso_datetime(data):
            errors.append(f"{path}: invalid ISO-8601 date-time {data!r}")

    if isinstance(data, (int, float)) and not isinstance(data, bool):
        if "minimum" in schema and data < schema["minimum"]:
            errors.append(f"{path}: value {data} < minimum {schema['minimum']}")
        if "maximum" in schema and data > schema["maximum"]:
            errors.append(f"{path}: value {data} > maximum {schema['maximum']}")

    if isinstance(data, list):
        if "minItems" in schema and len(data) < int(schema["minItems"]):
            errors.append(f"{path}: array length {len(data)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(data) > int(schema["maxItems"]):
            errors.append(f"{path}: array length {len(data)} > maxItems {schema['maxItems']}")
        if isinstance(schema.get("items"), dict):
            for idx, item in enumerate(data):
                errors.extend(validate_against_schema(item, schema["items"], root_schema=root_s, path=f"{path}[{idx}]"))

    if isinstance(data, dict):
        for req_key in schema.get("required") or []:
            if req_key not in data:
                errors.append(f"{path}: missing required field '{req_key}'")
        props = schema.get("properties") or {}
        add_props = schema.get("additionalProperties", True)
        for key, val in data.items():
            if key in props:
                errors.extend(validate_against_schema(val, props[key], root_schema=root_s, path=f"{path}.{key}"))
            elif add_props is False:
                errors.append(f"{path}: unexpected additional property '{key}'")
            elif isinstance(add_props, dict):
                errors.extend(validate_against_schema(val, add_props, root_schema=root_s, path=f"{path}.{key}"))

    for sub in schema.get("allOf") or []:
        errors.extend(validate_against_schema(data, sub, root_schema=root_s, path=path))

    if "anyOf" in schema:
        if not any(not validate_against_schema(data, sub, root_schema=root_s, path=path) for sub in schema["anyOf"]):
            errors.append(f"{path}: did not match anyOf branches")

    if "oneOf" in schema:
        matches = sum(1 for sub in schema["oneOf"] if not validate_against_schema(data, sub, root_schema=root_s, path=path))
        if matches != 1:
            errors.append(f"{path}: matched {matches} oneOf branches (expected 1)")

    if "if" in schema:
        cond_ok = not validate_against_schema(data, schema["if"], root_schema=root_s, path=path)
        branch = schema.get("then") if cond_ok else schema.get("else")
        if isinstance(branch, dict):
            errors.extend(validate_against_schema(data, branch, root_schema=root_s, path=path))

    return errors


def compute_overall_status(items: Sequence[dict[str, Any]], *, default_status: str = "PASS") -> str:
    """Aggregate item statuses; any Required=SKIPPED item forces overall FAIL."""
    if not items:
        return default_status
    statuses = [str(it.get("status") or "") for it in items]
    if any(s == "FAIL" for s in statuses):
        return "FAIL"
    if any(bool(it.get("required", True)) and str(it.get("status") or "") == "SKIPPED" for it in items):
        return "FAIL"
    if any(s == "BLOCKED" for s in statuses):
        return "BLOCKED"
    if all(s == "NOT_APPLICABLE" for s in statuses):
        return "NOT_APPLICABLE"
    if all(s in {"SKIPPED", "NOT_APPLICABLE"} for s in statuses):
        return "SKIPPED"
    return "PASS"


def effective_status(payload: dict[str, Any]) -> str:
    """Compute effective status enforcing Required=SKIPPED -> FAIL."""
    top_status = str(payload.get("status") or "FAIL")
    if bool(payload.get("required", True)) and top_status == "SKIPPED":
        return "FAIL"
    items = payload.get("items") or []
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict):
                st = str(it.get("status") or "")
                if st == "FAIL" or (bool(it.get("required", True)) and st == "SKIPPED"):
                    return "FAIL"
        if top_status == "PASS" and any(isinstance(it, dict) and it.get("status") == "BLOCKED" for it in items):
            return "BLOCKED"
    return top_status


def is_passing_evidence(payload: dict[str, Any], *, allow_not_applicable: bool = True) -> bool:
    eff = effective_status(payload)
    if eff == "PASS":
        return True
    if allow_not_applicable and eff == "NOT_APPLICABLE" and not bool(payload.get("required", True)):
        return True
    return False


def _unresolved_high_findings(findings: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    bad: list[dict[str, Any]] = []
    for f in findings:
        if isinstance(f, dict) and str(f.get("severity") or "") in {"CRITICAL", "HIGH"} and not bool(f.get("resolved", False)):
            bad.append(f)
    return bad


def validate_review_report(root: Path, report: Any) -> list[str]:
    """Validate standalone Reviewer JSON against review-report.schema.json and semantic rules."""
    schema = load_schema(root, "review-report")
    errors = validate_against_schema(report, schema)
    if not isinstance(report, dict):
        return errors
    errors.extend(find_secret_leaks(report))
    verdict = report.get("verdict")
    findings = report.get("findings")
    if isinstance(findings, list) and verdict == "PASS":
        unresolved = _unresolved_high_findings(findings)
        if unresolved:
            errors.append(f"review verdict 'PASS' forbidden with {len(unresolved)} unresolved CRITICAL/HIGH finding(s)")
    checked = report.get("checked_areas")
    if verdict == "PASS" and isinstance(checked, list) and len(checked) == 0:
        errors.append("review verdict 'PASS' requires at least one entry in checked_areas")
    items = report.get("items")
    if verdict == "PASS" and isinstance(items, list):
        for idx, it in enumerate(items):
            if not isinstance(it, dict):
                continue
            it_st = it.get("status")
            if it_st in {"FAIL", "BLOCKED"} or (bool(it.get("required", True)) and it_st == "SKIPPED"):
                errors.append(f"$.items[{idx}]: review verdict 'PASS' contradicts item '{it.get('name')}' status '{it_st}'")
    if "status" in report:
        st = report.get("status")
        if verdict == "PASS" and st != "PASS":
            errors.append(f"review status '{st}' contradicts verdict 'PASS'")
        elif verdict == "FAIL" and st != "FAIL":
            errors.append(f"review status '{st}' contradicts verdict 'FAIL'")
        elif verdict in {"NEEDS_HUMAN", "BLOCKED"} and st not in {"BLOCKED", "FAIL"}:
            errors.append(f"review status '{st}' contradicts verdict '{verdict}'")
    return errors


def validate_evidence_payload(root: Path, payload: Any, *, expected_kind: str | None = None) -> list[str]:
    """Validate evidence dict against evidence.schema.json (plus review-report schema) and Fail-Closed rules."""
    schema = load_schema(root, "evidence")
    errors = validate_against_schema(payload, schema)
    if not isinstance(payload, dict):
        return errors

    kind = payload.get("kind")
    if expected_kind is not None and kind != expected_kind:
        errors.append(f"$.kind: expected '{expected_kind}', got {kind!r}")

    errors.extend(find_secret_leaks(payload))

    top_status = payload.get("status")
    top_req = payload.get("required")
    if top_req is True and top_status == "SKIPPED":
        errors.append("$.status: required evidence has status 'SKIPPED' (treated as FAIL)")

    items = payload.get("items")
    if isinstance(items, list):
        for idx, it in enumerate(items):
            if not isinstance(it, dict):
                continue
            it_status = it.get("status")
            it_req = it.get("required")
            if it_req is True and it_status == "SKIPPED" and top_status == "PASS":
                errors.append(f"$.items[{idx}]: status 'PASS' contradicts required item '{it.get('name')}' with status 'SKIPPED'")
            if it_status == "FAIL" and top_status == "PASS":
                errors.append(f"$.items[{idx}]: status 'PASS' contradicts failed item '{it.get('name')}'")
            if it_status == "BLOCKED" and top_status == "PASS":
                errors.append(f"$.items[{idx}]: status 'PASS' contradicts blocked item '{it.get('name')}'")

    if kind == "gate":
        if payload.get("issues") and top_status == "PASS":
            errors.append("$.status: cannot be 'PASS' when gate issues are non-empty")

    if kind == "eval":
        counts = [payload.get(k) for k in ("total_cases", "passed_cases", "failed_cases", "critical_failures")]
        if all(_matches_type(v, "integer") for v in counts):
            total_c, passed_c, failed_c, crit_c = counts
            if passed_c + failed_c > total_c:
                errors.append("$.total_cases: passed_cases + failed_cases exceeds total_cases")
            if (failed_c > 0 or crit_c > 0) and top_status == "PASS":
                errors.append("$.status: cannot be 'PASS' with failed_cases or critical_failures > 0")

    if kind == "review":
        errors.extend(validate_review_report(root, payload))

    if kind == "approval":
        decision = payload.get("decision")
        if top_status == "PASS":
            if decision != "APPROVED":
                errors.append(f"$.decision: approval status 'PASS' requires decision 'APPROVED', got {decision!r}")
            if not str(payload.get("approver") or "").strip():
                errors.append("$.approver: required when decision is 'APPROVED'")
            if not str(payload.get("scope") or "").strip():
                errors.append("$.scope: required when decision is 'APPROVED'")
            if not _is_iso_datetime(str(payload.get("approved_at") or "")):
                errors.append("$.approved_at: valid ISO-8601 timestamp required when decision is 'APPROVED'")
        elif decision == "REJECTED" and top_status not in {"FAIL", "BLOCKED"}:
            errors.append(f"$.status: decision 'REJECTED' requires status 'FAIL' or 'BLOCKED', got {top_status!r}")

    if kind == "final":
        if payload.get("commit_tree_hash") != payload.get("worktree_tree_hash"):
            errors.append("$.commit_tree_hash: must equal worktree_tree_hash")

    return errors


def run_dir_for_task(root: Path, task_id: str) -> Path:
    tid = _validate_task_id(task_id)
    return root / RUNS_REL / tid


def evidence_path(root: Path, task_id: str, kind: str) -> Path:
    if kind not in EVIDENCE_KINDS:
        raise EvidenceError(f"Unknown evidence kind: {kind!r}")
    return run_dir_for_task(root, task_id) / f"{kind}.json"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_evidence(root: Path, task_id: str, kind: str, payload: dict[str, Any]) -> Path:
    """Validate payload against schemas & fail-closed rules, then persist atomically."""
    if not isinstance(payload, dict):
        raise EvidenceError("Evidence payload must be a JSON object")
    if kind not in EVIDENCE_KINDS:
        raise EvidenceError(f"Unknown evidence kind: {kind!r}")
    tid = _validate_task_id(task_id)
    if payload.get("task_id") and payload.get("task_id") != tid:
        raise EvidenceError(f"Payload task_id {payload.get('task_id')!r} does not match {tid!r}")

    doc = dict(payload)
    doc.setdefault("schema_version", 1)
    doc.setdefault("kind", kind)
    doc.setdefault("task_id", tid)
    doc.setdefault("created_at", _utc_now_iso())
    doc.setdefault("items", [])

    errors = validate_evidence_payload(root, doc, expected_kind=kind)
    if errors:
        raise EvidenceError("; ".join(errors))

    dest = evidence_path(root, tid, kind)
    atomic_write_text(dest, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return dest


def read_evidence(
    root: Path,
    task_id: str,
    kind: str,
    *,
    verify_worktree: bool = False,
    expected_spec_hash: str | None = None,
    expected_tree_hash: str | None = None,
) -> dict[str, Any]:
    """Read and strictly validate an evidence file (Fail-Closed on missing/corrupt/stale)."""
    path = evidence_path(root, task_id, kind)
    if not path.is_file():
        raise EvidenceError(f"Missing evidence file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise EvidenceError(f"Corrupt evidence JSON '{path}': {exc}") from exc

    errors = validate_evidence_payload(root, data, expected_kind=kind)
    if errors:
        raise EvidenceError(f"Invalid evidence '{path}': {'; '.join(errors)}")
    if data.get("task_id") != task_id:
        raise EvidenceError(f"Task ID mismatch in '{path}': expected {task_id!r}, got {data.get('task_id')!r}")
    if expected_spec_hash is not None and data.get("spec_hash") != expected_spec_hash:
        raise EvidenceError(f"spec_hash mismatch in '{path}': expected {expected_spec_hash}, got {data.get('spec_hash')}")
    if expected_tree_hash is not None and data.get("worktree_tree_hash") != expected_tree_hash:
        raise EvidenceError(f"worktree_tree_hash mismatch in '{path}': expected {expected_tree_hash}, got {data.get('worktree_tree_hash')}")
    if verify_worktree:
        current = compute_worktree_tree_hash(root)
        if data.get("worktree_tree_hash") != current:
            raise EvidenceError(f"Stale evidence '{path}': recorded tree_hash {data.get('worktree_tree_hash')} != current worktree {current}")
    return data


def record_task_evidence(
    root: Path,
    task_id: str,
    *,
    title: str,
    risk_level: str,
    owner: str,
    spec_path: str,
    spec_hash: str,
    base_commit: str,
    boundaries: Sequence[str],
    worktree_tree_hash: str,
    status: str = "PASS",
    items: Sequence[dict[str, Any]] = (),
) -> Path:
    return write_evidence(
        root,
        task_id,
        "task",
        {
            "schema_version": 1,
            "kind": "task",
            "task_id": task_id,
            "status": status,
            "required": True,
            "spec_path": spec_path,
            "spec_hash": spec_hash,
            "worktree_tree_hash": worktree_tree_hash,
            "created_at": _utc_now_iso(),
            "items": list(items),
            "title": title,
            "risk_level": risk_level,
            "owner": owner,
            "base_commit": base_commit,
            "boundaries": list(boundaries),
        },
    )


def record_gate_evidence(
    root: Path,
    task_id: str,
    *,
    spec_hash: str,
    worktree_tree_hash: str,
    domains: Sequence[str],
    changed_paths: Sequence[str],
    items: Sequence[dict[str, Any]] = (),
    issues: Sequence[str] = (),
    warnings: Sequence[str] = (),
    human_gates_required: bool = False,
    mode: str = "gate",
    required: bool = True,
    status: str | None = None,
    summary: str = "",
) -> Path:
    item_list = list(items)
    computed = status if status is not None else ("FAIL" if issues else compute_overall_status(item_list, default_status="PASS"))
    payload: dict[str, Any] = {
        "schema_version": 1,
        "kind": "gate",
        "task_id": task_id,
        "status": computed,
        "required": required,
        "spec_hash": spec_hash,
        "worktree_tree_hash": worktree_tree_hash,
        "created_at": _utc_now_iso(),
        "items": item_list,
        "domains": list(domains),
        "changed_paths": list(changed_paths),
        "issues": list(issues),
        "warnings": list(warnings),
        "human_gates_required": bool(human_gates_required),
        "mode": mode,
    }
    if summary:
        payload["summary"] = summary
    return write_evidence(root, task_id, "gate", payload)


def record_eval_evidence(
    root: Path,
    task_id: str,
    *,
    spec_hash: str,
    worktree_tree_hash: str,
    scope: str,
    total_cases: int = 0,
    passed_cases: int = 0,
    failed_cases: int = 0,
    critical_failures: int = 0,
    items: Sequence[dict[str, Any]] = (),
    metrics: dict[str, Any] | None = None,
    required: bool = True,
    status: str | None = None,
    summary: str = "",
) -> Path:
    item_list = list(items)
    if status is not None:
        computed = status
    elif critical_failures > 0 or failed_cases > 0:
        computed = "FAIL"
    else:
        computed = compute_overall_status(item_list, default_status="PASS")
    payload: dict[str, Any] = {
        "schema_version": 1,
        "kind": "eval",
        "task_id": task_id,
        "status": computed,
        "required": required,
        "spec_hash": spec_hash,
        "worktree_tree_hash": worktree_tree_hash,
        "created_at": _utc_now_iso(),
        "items": item_list,
        "scope": scope,
        "total_cases": total_cases,
        "passed_cases": passed_cases,
        "failed_cases": failed_cases,
        "critical_failures": critical_failures,
    }
    if metrics is not None:
        payload["metrics"] = dict(metrics)
    if summary:
        payload["summary"] = summary
    return write_evidence(root, task_id, "eval", payload)


def record_review_evidence(
    root: Path,
    task_id: str,
    *,
    spec_hash: str,
    worktree_tree_hash: str,
    verdict: str,
    findings: Sequence[dict[str, Any]],
    checked_areas: Sequence[str],
    unchecked_areas: Sequence[str],
    reviewer_role: str = "Reviewer",
    required: bool = True,
    summary: str = "",
    items: Sequence[dict[str, Any]] = (),
) -> Path:
    status_map = {"PASS": "PASS", "FAIL": "FAIL", "NEEDS_HUMAN": "BLOCKED", "BLOCKED": "BLOCKED"}
    if verdict not in status_map:
        raise EvidenceError(f"Invalid review verdict: {verdict!r}")
    payload: dict[str, Any] = {
        "schema_version": 1,
        "kind": "review",
        "task_id": task_id,
        "status": status_map[verdict],
        "required": required,
        "spec_hash": spec_hash,
        "worktree_tree_hash": worktree_tree_hash,
        "created_at": _utc_now_iso(),
        "items": list(items),
        "verdict": verdict,
        "findings": list(findings),
        "checked_areas": list(checked_areas),
        "unchecked_areas": list(unchecked_areas),
        "reviewer_role": reviewer_role,
    }
    if summary:
        payload["summary"] = summary
    return write_evidence(root, task_id, "review", payload)


def ingest_review_report(
    root: Path,
    task_id: str,
    report: dict[str, Any] | Path,
    *,
    expected_spec_hash: str | None = None,
    verify_worktree: bool = True,
    reject_non_reviewer_role: bool = True,
) -> Path:
    """Strictly validate a Reviewer report (file or dict) and persist normalized review.json."""
    tid = _validate_task_id(task_id)
    if isinstance(report, Path):
        if not report.is_file():
            raise EvidenceError(f"Review report file not found: {report}")
        try:
            raw = json.loads(report.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise EvidenceError(f"Invalid JSON in review report '{report}': {exc}") from exc
    else:
        raw = report

    if not isinstance(raw, dict):
        raise EvidenceError("Review report must be a JSON object")

    errors = validate_review_report(root, raw)
    if errors:
        raise EvidenceError(f"Invalid review report: {'; '.join(errors)}")
    if raw.get("task_id") != tid:
        raise EvidenceError(f"Review report task_id mismatch: expected {tid!r}, got {raw.get('task_id')!r}")

    role = str(raw.get("reviewer_role") or "Reviewer").strip()
    if reject_non_reviewer_role and "reviewer" not in role.lower():
        raise EvidenceError(f"Role isolation violation: reviewer_role must be Reviewer, got {role!r}")

    if expected_spec_hash is not None and raw.get("spec_hash") != expected_spec_hash:
        raise EvidenceError(
            f"Stale review report spec_hash: {raw.get('spec_hash')} != {expected_spec_hash}"
        )

    if verify_worktree:
        current_tree = compute_worktree_tree_hash(root)
        if raw.get("worktree_tree_hash") != current_tree:
            raise EvidenceError(
                f"Stale review report worktree_tree_hash: {raw.get('worktree_tree_hash')} != current {current_tree}"
            )

    return record_review_evidence(
        root,
        tid,
        spec_hash=str(raw["spec_hash"]),
        worktree_tree_hash=str(raw["worktree_tree_hash"]),
        verdict=str(raw["verdict"]),
        findings=list(raw["findings"]),
        checked_areas=list(raw["checked_areas"]),
        unchecked_areas=list(raw["unchecked_areas"]),
        reviewer_role=role or "Reviewer",
        required=bool(raw.get("required", True)),
        summary=str(raw.get("summary") or ""),
        items=list(raw.get("items") or ()),
    )


def record_approval_evidence(
    root: Path,
    task_id: str,
    *,
    spec_hash: str,
    worktree_tree_hash: str,
    decision: str,
    approver: str = "",
    scope: str = "",
    approved_at: str = "",
    notes: str = "",
    receipt_path: str = "",
    required: bool | None = None,
) -> Path:
    decision_status = {
        "APPROVED": "PASS",
        "REJECTED": "FAIL",
        "NOT_REQUIRED": "NOT_APPLICABLE",
        "PENDING": "BLOCKED",
    }
    if decision not in decision_status:
        raise EvidenceError(f"Invalid approval decision: {decision!r}")
    req = (decision != "NOT_REQUIRED") if required is None else required
    eff_approved_at = approved_at or (_utc_now_iso() if decision == "APPROVED" else "")
    payload: dict[str, Any] = {
        "schema_version": 1,
        "kind": "approval",
        "task_id": task_id,
        "status": decision_status[decision],
        "required": req,
        "spec_hash": spec_hash,
        "worktree_tree_hash": worktree_tree_hash,
        "created_at": _utc_now_iso(),
        "items": [],
        "decision": decision,
        "approver": approver,
        "scope": scope,
        "approved_at": eff_approved_at,
    }
    if notes:
        payload["notes"] = notes
    if receipt_path:
        payload["receipt_path"] = receipt_path
    return write_evidence(root, task_id, "approval", payload)


def resolve_risk_requirements(
    root: Path | None,
    risk_level: str,
    *,
    gate_data: dict[str, Any] | None = None,
    human_gates_required: bool | None = None,
) -> dict[str, Any]:
    """Resolve fail-closed risk-tier gate/eval/review/human-approval requirements."""
    tier = str(risk_level or "").strip().upper()
    if tier not in VALID_RISK_LEVELS:
        raise EvidenceError(f"Invalid risk_level {risk_level!r}; expected one of {', '.join(VALID_RISK_LEVELS)}")

    base = dict(DEFAULT_RISK_MATRIX[tier])
    if root is not None:
        cfg = load_config(root)
        cfg_matrix = cfg.get("riskMatrix")
        if isinstance(cfg_matrix, dict) and isinstance(cfg_matrix.get(tier), dict):
            tier_cfg = cfg_matrix[tier]
            for key in ("requireGate", "requireEval", "requireReview", "requireHumanApproval"):
                if key in tier_cfg:
                    # Fail-closed floor: config may tighten requirements, never weaken mandatory defaults.
                    base[key] = bool(base[key]) or bool(tier_cfg[key])

    escalated = bool((gate_data or {}).get("human_gates_required", False))
    if human_gates_required is not None:
        escalated = escalated or bool(human_gates_required)

    req_gate = True
    req_eval = bool(base["requireEval"])
    req_review = bool(base["requireReview"])
    req_human = bool(base["requireHumanApproval"]) or escalated

    required_kinds = {"task", "gate"}
    if req_review:
        required_kinds.add("review")
    if req_eval:
        required_kinds.add("eval")
    if req_human:
        required_kinds.add("approval")

    return {
        "risk_level": tier,
        "require_gate": req_gate,
        "require_eval": req_eval,
        "require_review": req_review,
        "require_human_approval": req_human,
        "escalated_by_watch_paths": escalated,
        "required_kinds": required_kinds,
    }


def _required_prior_kinds(
    risk_level: str,
    gate_data: dict[str, Any],
    *,
    root: Path | None = None,
) -> set[str]:
    return resolve_risk_requirements(root, risk_level, gate_data=gate_data)["required_kinds"]


def record_final_evidence(
    root: Path,
    task_id: str,
    *,
    commit_sha: str,
    risk_level: str,
    spec_hash: str | None = None,
    telemetry: dict[str, Any] | None = None,
) -> Path:
    """Verify all upstream evidence against commit_sha business tree_hash and write final.json."""
    tid = _validate_task_id(task_id)
    resolved_sha = resolve_commit_sha(root, commit_sha)
    commit_tree = compute_commit_tree_hash(root, resolved_sha)

    task_data = read_evidence(root, tid, "task", expected_spec_hash=spec_hash)
    eff_spec_hash = spec_hash or str(task_data["spec_hash"])
    gate_data = read_evidence(root, tid, "gate", expected_spec_hash=eff_spec_hash, expected_tree_hash=commit_tree)

    req_info = resolve_risk_requirements(root, risk_level, gate_data=gate_data)
    req_kinds = req_info["required_kinds"]
    loaded: dict[str, dict[str, Any]] = {"task": task_data, "gate": gate_data}

    for kind in ("eval", "review", "approval"):
        path = evidence_path(root, tid, kind)
        if path.is_file():
            loaded[kind] = read_evidence(root, tid, kind, expected_spec_hash=eff_spec_hash, expected_tree_hash=commit_tree)
        elif kind in req_kinds:
            raise EvidenceError(f"Missing required '{kind}' evidence for {tid} ({risk_level})")

    for kind, data in loaded.items():
        if kind == "approval" and req_info["require_human_approval"]:
            if effective_status(data) != "PASS":
                raise EvidenceError(f"Human approval must be PASS for {tid}, got {effective_status(data)}")
        elif not is_passing_evidence(data):
            raise EvidenceError(f"Upstream evidence '{kind}' is not passing: {effective_status(data)}")

    evidence_refs: dict[str, dict[str, Any]] = {}
    for kind in PRIOR_KINDS:
        if kind not in loaded:
            continue
        p = evidence_path(root, tid, kind)
        data = loaded[kind]
        evidence_refs[kind] = {
            "path": p.relative_to(root).as_posix(),
            "sha256": _file_sha256(p),
            "status": effective_status(data),
            "required": bool(data["required"]),
            "worktree_tree_hash": str(data["worktree_tree_hash"]),
        }

    payload: dict[str, Any] = {
        "schema_version": 1,
        "kind": "final",
        "task_id": tid,
        "status": "PASS",
        "required": True,
        "spec_hash": eff_spec_hash,
        "worktree_tree_hash": commit_tree,
        "commit_sha": resolved_sha,
        "commit_tree_hash": commit_tree,
        "risk_level": risk_level,
        "created_at": _utc_now_iso(),
        "items": [],
        "evidence_refs": evidence_refs,
    }
    if telemetry is not None:
        payload["telemetry"] = dict(telemetry)
    return write_evidence(root, tid, "final", payload)


def trace_final_evidence(root: Path, task_id: str, *, verify_commit_tree: bool = True) -> dict[str, Any]:
    """Reversely trace final.json to every upstream evidence file and verify sha256 + tree hashes."""
    tid = _validate_task_id(task_id)
    final_data = read_evidence(root, tid, "final")
    if not is_passing_evidence(final_data, allow_not_applicable=False):
        raise EvidenceError(f"final.json for {tid} is not PASS: {effective_status(final_data)}")

    if verify_commit_tree:
        actual_commit_tree = compute_commit_tree_hash(root, str(final_data["commit_sha"]))
        if actual_commit_tree != final_data["commit_tree_hash"]:
            raise EvidenceError(
                f"Commit tree mismatch for {tid}: {actual_commit_tree} != {final_data['commit_tree_hash']}"
            )

    run_dir = run_dir_for_task(root, tid).resolve()
    refs_meta = final_data["evidence_refs"]
    traced: dict[str, dict[str, Any]] = {}

    for kind, ref in refs_meta.items():
        ref_path = _resolve_within(root, str(ref["path"]))
        try:
            ref_path.relative_to(run_dir)
        except ValueError as exc:
            raise EvidenceError(f"Referenced '{kind}' evidence outside task run dir: {ref['path']}") from exc
        if not ref_path.is_file():
            raise EvidenceError(f"Referenced '{kind}' evidence missing: {ref['path']}")
        actual_sha = _file_sha256(ref_path)
        if actual_sha != ref["sha256"]:
            raise EvidenceError(f"Digest mismatch for '{kind}' evidence ({ref['path']}): {actual_sha} != {ref['sha256']}")

        expected_tree = None if kind == "task" else str(final_data["worktree_tree_hash"])
        upstream = read_evidence(
            root,
            tid,
            kind,
            expected_spec_hash=str(final_data["spec_hash"]),
            expected_tree_hash=expected_tree,
        )
        if effective_status(upstream) != ref["status"]:
            raise EvidenceError(f"Status mismatch in traced '{kind}': {effective_status(upstream)} != {ref['status']}")
        if not is_passing_evidence(upstream):
            raise EvidenceError(f"Traced '{kind}' evidence is not passing: {effective_status(upstream)}")
        traced[kind] = upstream

    gate_data = traced.get("gate")
    if not gate_data:
        raise EvidenceError(f"final.json for {tid} missing 'gate' trace ref")
    req_info = resolve_risk_requirements(root, str(final_data["risk_level"]), gate_data=gate_data)
    for req_kind in req_info["required_kinds"]:
        if req_kind not in traced:
            raise EvidenceError(f"final.json for {tid} missing required '{req_kind}' trace ref")
    if req_info["require_human_approval"] and effective_status(traced["approval"]) != "PASS":
        raise EvidenceError(f"final.json for {tid} requires PASS human approval")

    return {
        "task_id": tid,
        "commit_sha": final_data["commit_sha"],
        "worktree_tree_hash": final_data["worktree_tree_hash"],
        "final": final_data,
        "refs": traced,
    }


def verify_evidence_file(
    root: Path,
    file_path: Path,
    *,
    expected_kind: str | None = None,
    review_report_only: bool = False,
    verify_worktree: bool = False,
    expected_task_id: str | None = None,
    expected_spec_hash: str | None = None,
    expected_tree_hash: str | None = None,
) -> dict[str, Any]:
    """Validate an arbitrary evidence or review-report JSON file and return structured diagnostics."""
    errors: list[str] = []
    data: Any = None
    if not file_path.is_file():
        errors.append(f"File not found: {file_path}")
    else:
        try:
            data = json.loads(file_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            errors.append(f"Invalid JSON: {exc}")

    if not errors:
        try:
            if review_report_only:
                errors.extend(validate_review_report(root, data))
            else:
                errors.extend(validate_evidence_payload(root, data, expected_kind=expected_kind))
        except EvidenceError as exc:
            errors.append(str(exc))

    if not errors and isinstance(data, dict):
        if expected_task_id is not None and data.get("task_id") != expected_task_id:
            errors.append(f"task_id mismatch: expected {expected_task_id!r}, got {data.get('task_id')!r}")
        if expected_spec_hash is not None and data.get("spec_hash") != expected_spec_hash:
            errors.append(f"spec_hash mismatch: expected {expected_spec_hash}, got {data.get('spec_hash')}")
        if expected_tree_hash is not None and data.get("worktree_tree_hash") != expected_tree_hash:
            errors.append(
                f"worktree_tree_hash mismatch: expected {expected_tree_hash}, got {data.get('worktree_tree_hash')}"
            )

    if not errors and verify_worktree and isinstance(data, dict):
        try:
            current = compute_worktree_tree_hash(root)
            if data.get("worktree_tree_hash") != current:
                errors.append(
                    f"Stale worktree_tree_hash: {data.get('worktree_tree_hash')} != current {current}"
                )
        except EvidenceError as exc:
            errors.append(str(exc))

    if review_report_only and isinstance(data, dict) and "status" not in data:
        verdict = str(data.get("verdict") or "FAIL")
        eff = "BLOCKED" if verdict == "NEEDS_HUMAN" else verdict
    else:
        eff = effective_status(data) if isinstance(data, dict) else "FAIL"
    passing = (not errors) and (
        (data.get("verdict") == "PASS")
        if (review_report_only and isinstance(data, dict))
        else (isinstance(data, dict) and is_passing_evidence(data))
    )
    return {
        "ok": len(errors) == 0,
        "passing": passing,
        "effective_status": eff,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tree = sub.add_parser("tree-hash", help="Print business-subtree worktree or commit tree_hash")
    p_tree.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    p_tree.add_argument("--commit", default="")
    p_tree.add_argument("--json", action="store_true")

    p_spec = sub.add_parser("spec-hash", help="Print SHA-256 of a spec file")
    p_spec.add_argument("spec_path")
    p_spec.add_argument("--root", type=Path, default=DEFAULT_ROOT)

    p_val = sub.add_parser("validate", help="Validate an evidence or review-report JSON file")
    p_val.add_argument("file_path", type=Path)
    p_val.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    p_val.add_argument("--kind", choices=EVIDENCE_KINDS, default=None)
    p_val.add_argument("--review-report", action="store_true")
    p_val.add_argument("--verify-worktree", action="store_true")
    p_val.add_argument("--task", default=None)
    p_val.add_argument("--spec-hash", default=None)
    p_val.add_argument("--tree-hash", default=None)
    p_val.add_argument("--json", action="store_true")

    p_ing = sub.add_parser("ingest-review", help="Validate a Reviewer JSON report and write normalized review.json")
    p_ing.add_argument("task_id")
    p_ing.add_argument("file_path", type=Path)
    p_ing.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    p_ing.add_argument("--spec-hash", default=None)
    p_ing.add_argument("--no-verify-worktree", action="store_true")
    p_ing.add_argument("--json", action="store_true")

    p_trace = sub.add_parser("trace", help="Verify final.json and reversely trace all upstream evidence")
    p_trace.add_argument("task_id")
    p_trace.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    p_trace.add_argument("--no-commit-check", action="store_true")
    p_trace.add_argument("--json", action="store_true")

    p_show = sub.add_parser("show", help="Read and validate a task's evidence file")
    p_show.add_argument("task_id")
    p_show.add_argument("--kind", choices=EVIDENCE_KINDS, default="gate")
    p_show.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    p_show.add_argument("--verify-worktree", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "tree-hash":
            if args.commit:
                h = compute_commit_tree_hash(args.root, args.commit)
                out = {"commit": args.commit, "commit_tree_hash": h}
            else:
                h = compute_worktree_tree_hash(args.root)
                out = {"worktree_tree_hash": h}
            print(json.dumps(out, ensure_ascii=False) if args.json else h)
            return 0

        if args.cmd == "spec-hash":
            print(compute_spec_hash(args.root, args.spec_path))
            return 0

        if args.cmd == "validate":
            rep = verify_evidence_file(
                args.root,
                args.file_path,
                expected_kind=args.kind,
                review_report_only=args.review_report,
                verify_worktree=args.verify_worktree,
                expected_task_id=args.task,
                expected_spec_hash=args.spec_hash,
                expected_tree_hash=args.tree_hash,
            )
            if args.json:
                print(json.dumps(rep, ensure_ascii=False, indent=2))
            else:
                print(f"ok={rep['ok']} passing={rep['passing']} status={rep['effective_status']}")
                for err in rep["errors"]:
                    print(f"  [ERROR] {err}", file=sys.stderr)
            return 0 if rep["ok"] else 1

        if args.cmd == "ingest-review":
            dest = ingest_review_report(
                args.root,
                args.task_id,
                args.file_path,
                expected_spec_hash=args.spec_hash,
                verify_worktree=not args.no_verify_worktree,
            )
            if args.json:
                print(json.dumps({"ok": True, "path": dest.as_posix()}, ensure_ascii=False, indent=2))
            else:
                print(f"Ingested review -> {dest}")
            return 0

        if args.cmd == "trace":
            traced = trace_final_evidence(args.root, args.task_id, verify_commit_tree=not args.no_commit_check)
            if args.json:
                print(json.dumps(traced, ensure_ascii=False, indent=2))
            else:
                refs = ", ".join(sorted(traced["refs"].keys()))
                print(f"Traced {traced['task_id']} @ {traced['commit_sha'][:12]} | tree={traced['worktree_tree_hash'][:12]} | refs=[{refs}]")
            return 0

        if args.cmd == "show":
            data = read_evidence(args.root, args.task_id, args.kind, verify_worktree=args.verify_worktree)
            print(json.dumps(data, ensure_ascii=False, indent=2))
            return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
