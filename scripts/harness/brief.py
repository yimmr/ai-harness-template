"""Deterministic context compiler: startup brief, single-task context compilation, review packet, and repo map."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import bench_gate  # noqa: E402
import evidence  # noqa: E402
import task_ledger  # noqa: E402
import telemetry  # noqa: E402
import verify_router  # noqa: E402
from harness_common import (  # noqa: E402
    DEFAULT_ROOT,
    atomic_write_text,
    changed_paths,
    git_has_head,
    load_config,
    match_gitignore_patterns,
    run_git,
)

CONTEXT_REL_DIR = Path(".cache") / "context"
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_TEMPLATE_PLACEHOLDERS = (
    "<TASK_ID>",
    "<一句话目标>",
    "<精确模块/文件范围>",
    "<明确禁止触碰的边界或模块>",
)

_SPEC_META_RE = re.compile(
    r"(?im)^\s*(?:[-*]\s*)?(?:\*\*)?(Spec-Status|Schema-Impact|Test-Exempt-Reason|Human-Gates)(?:\*\*)?\s*[:：]\s*(.+?)\s*$"
)
_SPEC_META_KEYS = {
    "spec-status": "specStatus",
    "schema-impact": "schemaImpact",
    "test-exempt-reason": "testExemptReason",
    "human-gates": "humanGates",
}

_UNTESTED_LINE_RE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?(?:\*\*)?(?:已知未测项|untested(?:\s*items?)?)(?:\*\*)?\s*[:：]\s*(.+?)\s*$"
)
_BLOCKER_LINE_RE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?(?:\*\*)?(?:当前阻塞|blockers?)(?:\*\*)?\s*[:：]\s*(.+?)\s*$"
)

_SCHEMA_SUFFIXES = (".proto", ".sql", ".graphql", ".gql", ".avsc")
_SCHEMA_NAMES = frozenset({"openapi.yaml", "openapi.yml", "openapi.json"})
_DEFAULT_IGNORES = (
    ".git/**",
    ".cache/**",
    ".ai/archive/**",
    "**/node_modules/**",
    "**/dist/**",
    "**/target/**",
    "**/.venv/**",
    "**/__pycache__/**",
)

_RG_INTERFACE_PATTERN = (
    r"^\s*(?:"
    r"export\s+(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|const|enum)\b"
    r"|pub(?:\([^)]*\))?\s+(?:async\s+)?(?:fn|struct|enum|trait|type|mod|const)\b"
    r"|func\s+[A-Z]\w*"
    r"|type\s+[A-Z]\w*\s+(?:struct|interface)\b"
    r"|(?:async\s+)?def\s+[A-Za-z][A-Za-z0-9_]*\b"
    r"|class\s+[A-Za-z][A-Za-z0-9_]*\b"
    r"|service\s+"
    r"|message\s+"
    r"|rpc\s+"
    r"|CREATE\s+TABLE\b"
    r"|ALTER\s+TABLE\b"
    r")"
)
_STDLIB_INTERFACE_RE = re.compile(_RG_INTERFACE_PATTERN)

KV_CACHE_POLICY: dict[str, Any] = {
    "injectionPolicy": "USER_PROMPT_TAIL_OR_PATH_POINTER_ONLY",
    "forbidSystemPromptInjection": True,
    "forbidAgentsMdMutation": True,
    "forbidToolDefinitionMutation": True,
}


class BriefError(ValueError):
    """Fail-closed exception for context compilation, spec validation, or KV-Cache policy errors."""


def _validate_task_id(task_id: str) -> str:
    raw = str(task_id or "").strip()
    if not raw or not _TASK_ID_RE.fullmatch(raw) or raw in {".", ".."}:
        raise BriefError(f"Invalid task_id: {task_id!r}")
    return raw


def _resolve_within(root: Path, rel_or_path: str | Path) -> Path:
    base = root.resolve()
    raw = Path(rel_or_path)
    candidate = raw.resolve() if raw.is_absolute() else (base / raw).resolve()
    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise BriefError(f"Path escapes workspace root: {rel_or_path}") from exc
    return candidate


def _match_task_domains(cfg: dict[str, Any], boundaries: Sequence[str]) -> tuple[list[str], list[str]]:
    norm_bounds = [str(b).replace("\\", "/").strip() for b in boundaries if str(b).strip()]
    matched_domains: list[str] = []
    matched_rules: list[str] = []
    domains = cfg.get("domains") or {}
    if not isinstance(domains, dict):
        return matched_domains, matched_rules

    for dname, dcfg in domains.items():
        if not isinstance(dcfg, dict):
            continue
        prefixes = [str(p).replace("\\", "/") for p in (dcfg.get("prefixes") or []) if p]
        exact = {str(e).replace("\\", "/").rstrip("/") for e in (dcfg.get("exact") or []) if e}
        hit = any(
            any(b.startswith(p) or p.startswith(b) for p in prefixes) or b.rstrip("/") in exact
            for b in norm_bounds
        )
        if hit:
            matched_domains.append(str(dname))
            for rule in dcfg.get("rules") or []:
                rule_s = str(rule).strip()
                if rule_s and rule_s not in matched_rules:
                    matched_rules.append(rule_s)
    return matched_domains, matched_rules


def parse_spec_metadata(text: str) -> dict[str, str]:
    """Parse compact Spec metadata headers (Spec-Status, Schema-Impact, Test-Exempt-Reason, Human-Gates)."""
    meta: dict[str, str] = {}
    for line in text.splitlines():
        m = _SPEC_META_RE.match(line)
        if not m:
            continue
        raw_key = m.group(1).strip().lower()
        key = _SPEC_META_KEYS.get(raw_key)
        if not key:
            continue
        val = m.group(2).strip().strip("`").strip()
        if key == "specStatus" and val.upper() in {"DRAFT", "LOCKED"}:
            val = val.upper()
        meta[key] = val
    return meta


def validate_task_spec(root: Path, task: dict[str, Any], *, allow_template: bool = False) -> dict[str, Any]:
    """Validate task specPath and specialization from TEMPLATE.md, returning content, metadata, and SHA-256."""
    tid = str(task.get("id") or "<unknown>")
    spec_rel = str(task.get("specPath") or "").strip()
    if not spec_rel:
        raise BriefError(f"Task '{tid}' is missing specPath; refuse to compile context.")

    spec_file = _resolve_within(root, spec_rel)
    if not spec_file.is_file():
        raise BriefError(f"Spec file not found for '{tid}': {spec_rel}")

    raw_bytes = spec_file.read_bytes()
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    meta = parse_spec_metadata(text)

    if not allow_template:
        if Path(spec_rel).name.lower() == "template.md":
            raise BriefError(
                f"Task '{tid}' points to unfilled template '{spec_rel}'; "
                "create a dedicated spec or pass --allow-template."
            )
        if any(ph in text for ph in _TEMPLATE_PLACEHOLDERS):
            raise BriefError(
                f"Task '{tid}' spec '{spec_rel}' still contains template placeholders; "
                "specialize it from TEMPLATE.md or pass --allow-template."
            )
        raw_status = meta.get("specStatus", "").strip()
        if raw_status:
            if "|" in raw_status or (raw_status.startswith("<") and raw_status.endswith(">")):
                raise BriefError(
                    f"Task '{tid}' spec '{spec_rel}' has unfilled Spec-Status '{raw_status}'; "
                    "set DRAFT or LOCKED or pass --allow-template."
                )
            if raw_status not in {"DRAFT", "LOCKED"}:
                raise BriefError(
                    f"Task '{tid}' spec '{spec_rel}' has invalid Spec-Status '{raw_status}' (expected DRAFT or LOCKED)."
                )

    spec_hash = hashlib.sha256(raw_bytes).hexdigest()
    return {
        "specPath": spec_rel.replace("\\", "/"),
        "specHash": spec_hash,
        "specText": text.strip(),
        "specMeta": meta,
    }


def parse_handoff_notes(root: Path) -> dict[str, Any]:
    """Extract blockers, known untested items, and bounded excerpt from .ai/handoff.md."""
    handoff_path = root / task_ledger.HANDOFF_REL
    if not handoff_path.is_file():
        return {"present": False, "knownUntested": [], "blockers": [], "excerpt": "(missing .ai/handoff.md)"}

    raw = handoff_path.read_text(encoding="utf-8-sig", errors="replace")
    lines = raw.splitlines()
    known_untested: list[str] = []
    blockers: list[str] = []
    in_untested_heading = False

    for line in lines:
        s = line.strip()
        if s.startswith("#"):
            low = s.lower()
            in_untested_heading = ("已知未测" in s or "untested" in low) and ("阻塞" not in s and "blocker" not in low)
            continue

        m_unt = _UNTESTED_LINE_RE.match(s)
        if m_unt:
            val = m_unt.group(1).strip()
            if val and val not in known_untested:
                known_untested.append(val)
            continue

        m_blk = _BLOCKER_LINE_RE.match(s)
        if m_blk:
            val = m_blk.group(1).strip()
            if val and val not in blockers:
                blockers.append(val)
            continue

        if in_untested_heading and s.startswith(("-", "*")):
            item = s.lstrip("-* ").strip()
            if item and item not in known_untested:
                known_untested.append(item)

    excerpt_lines = lines[:40]
    return {
        "present": True,
        "knownUntested": known_untested,
        "blockers": blockers,
        "excerpt": "\n".join(excerpt_lines).strip() or "(empty)",
    }


def _load_repomix_ignores(root: Path) -> list[str]:
    patterns = list(_DEFAULT_IGNORES)
    rmx_path = root / "repomix.config.json"
    if not rmx_path.is_file():
        return patterns
    try:
        cfg = json.loads(rmx_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return patterns
    custom = ((cfg.get("ignore") or {}).get("customPatterns") or []) if isinstance(cfg, dict) else []
    for pat in custom:
        pat_s = str(pat).strip()
        if pat_s and pat_s not in patterns:
            patterns.append(pat_s)
    return patterns


def _is_schema_file(rel_path: str) -> bool:
    low = rel_path.lower()
    name = Path(low).name
    return low.endswith(_SCHEMA_SUFFIXES) or low.endswith(".schema.json") or name in _SCHEMA_NAMES


def _collect_scoped_targets(
    root: Path,
    boundaries: Sequence[str],
    ignores: Sequence[str],
) -> tuple[list[Path], list[str], list[str]]:
    existing: list[Path] = []
    seen_rel: set[str] = set()
    include_globs: list[str] = []
    schema_files: set[str] = set()

    for raw_b in sorted({str(b).replace("\\", "/").strip() for b in boundaries if str(b).strip()}):
        norm = raw_b.lstrip("./")
        rel_clean = norm.rstrip("/")
        if not rel_clean:
            continue
        try:
            target = _resolve_within(root, rel_clean)
        except BriefError:
            continue

        glob_pat = f"{rel_clean}/**" if (raw_b.endswith("/") or target.is_dir()) else rel_clean
        if glob_pat not in include_globs:
            include_globs.append(glob_pat)

        if not target.exists():
            continue

        rel_posix = target.resolve().relative_to(root.resolve()).as_posix()
        if rel_posix not in seen_rel:
            seen_rel.add(rel_posix)
            existing.append(target)

        if target.is_file():
            if not match_gitignore_patterns(rel_posix, ignores) and _is_schema_file(rel_posix):
                schema_files.add(rel_posix)
        elif target.is_dir():
            for p in sorted(target.rglob("*")):
                if not p.is_file():
                    continue
                p_rel = p.resolve().relative_to(root.resolve()).as_posix()
                if match_gitignore_patterns(p_rel, ignores):
                    continue
                if _is_schema_file(p_rel):
                    schema_files.add(p_rel)

    return existing, include_globs, sorted(schema_files)


def _bound_entries(entries: Sequence[str], *, max_entries: int, max_bytes: int) -> tuple[list[str], bool]:
    kept: list[str] = []
    used_bytes = 0
    truncated = False
    for raw in entries:
        item = raw.strip()
        if not item:
            continue
        item_bytes = len(item.encode("utf-8")) + 1
        if len(kept) >= max_entries or (used_bytes + item_bytes) > max_bytes:
            truncated = True
            break
        kept.append(item)
        used_bytes += item_bytes
    return kept, truncated


def _index_via_repomix(
    root: Path,
    include_globs: Sequence[str],
    *,
    max_entries: int,
    max_bytes: int,
) -> list[str] | None:
    if not shutil.which("repomix"):
        return None
    if not (root / "repomix.config.json").is_file() or not include_globs:
        return None

    with tempfile.TemporaryDirectory() as td:
        out_file = Path(td) / "repomix-scoped.md"
        try:
            proc = subprocess.run(
                [
                    "repomix",
                    "--compress",
                    "-c",
                    "repomix.config.json",
                    "--include",
                    ",".join(include_globs),
                    "-o",
                    str(out_file),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0 or not out_file.is_file():
            return None

        raw_lines = out_file.read_text(encoding="utf-8", errors="replace").splitlines()

    entries: list[str] = []
    cur_file = ""
    for line in raw_lines:
        s = line.strip()
        if not s or s.startswith("```") or s.startswith("This file is a merged representation"):
            continue
        if s.startswith(("# File:", "## File:")):
            cur_file = s.split(":", 1)[1].strip().replace("\\", "/")
            entries.append(f"file: {cur_file}")
            continue
        if s.startswith("#") or s.startswith("====") or s.startswith("----"):
            continue
        if cur_file:
            entries.append(f"{cur_file}: {s[:160]}")
        else:
            entries.append(s[:160])

    return entries if entries else None


def _index_via_rg(
    root: Path,
    existing_targets: Sequence[Path],
    ignores: Sequence[str],
) -> list[str] | None:
    rg_bin = shutil.which("rg")
    if not rg_bin or not existing_targets:
        return None

    rel_targets = sorted({p.resolve().relative_to(root.resolve()).as_posix() for p in existing_targets})
    cmd: list[str] = [
        rg_bin,
        "--no-heading",
        "--line-number",
        "--color",
        "never",
        "--sort",
        "path",
        "--max-count",
        "25",
    ]
    for pat in ignores:
        if not pat.startswith("!"):
            cmd.extend(["--glob", f"!{pat}"])
    cmd.extend(["--regexp", _RG_INTERFACE_PATTERN, "--", *rel_targets])

    try:
        proc = subprocess.run(
            cmd,
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode not in {0, 1}:
        return None

    entries: list[str] = []
    for line in (proc.stdout or "").splitlines():
        m = re.match(r"^(.+?):(\d+):(.*)$", line)
        if not m:
            continue
        rel = m.group(1).replace("\\", "/")
        lineno = m.group(2)
        snippet = " ".join(m.group(3).strip().split())
        if snippet:
            entries.append(f"{rel}:{lineno}: {snippet[:160]}")
    return entries


def _index_via_stdlib(
    root: Path,
    existing_targets: Sequence[Path],
    ignores: Sequence[str],
) -> list[str]:
    base = root.resolve()
    files: list[Path] = []
    for target in existing_targets:
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            files.extend(p for p in target.rglob("*") if p.is_file())

    seen: set[str] = set()
    entries: list[str] = []
    for path in sorted(files, key=lambda p: p.resolve().relative_to(base).as_posix()):
        rel = path.resolve().relative_to(base).as_posix()
        if rel in seen or match_gitignore_patterns(rel, ignores):
            continue
        seen.add(rel)
        try:
            if path.stat().st_size > 512 * 1024:
                continue
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        matched = 0
        for idx, line in enumerate(text.splitlines(), start=1):
            if _STDLIB_INTERFACE_RE.match(line):
                snippet = " ".join(line.strip().split())
                if snippet:
                    entries.append(f"{rel}:{idx}: {snippet[:160]}")
                    matched += 1
                    if matched >= 25:
                        break
    return entries


def extract_scoped_interface_index(
    root: Path,
    boundaries: Sequence[str],
    *,
    max_entries: int = 80,
    max_bytes: int = 6000,
) -> dict[str, Any]:
    """Extract deterministic interface & schema index scoped strictly to task.boundaries via repomix or rg."""
    norm_bounds = [str(b).replace("\\", "/").strip() for b in boundaries if str(b).strip()]
    if not norm_bounds:
        return {
            "source": "none",
            "boundaries": [],
            "schemaFiles": [],
            "entries": [],
            "truncated": False,
        }

    ignores = _load_repomix_ignores(root)
    existing_targets, include_globs, schema_files = _collect_scoped_targets(root, norm_bounds, ignores)
    if not existing_targets:
        return {
            "source": "none",
            "boundaries": norm_bounds,
            "schemaFiles": [],
            "entries": [],
            "truncated": False,
            "note": "No existing files under task boundaries.",
        }

    source = "stdlib-outline"
    raw_entries = _index_via_repomix(root, include_globs, max_entries=max_entries, max_bytes=max_bytes)
    if raw_entries is not None:
        source = "repomix"
    else:
        rg_entries = _index_via_rg(root, existing_targets, ignores)
        if rg_entries is not None:
            source = "rg"
            raw_entries = rg_entries
        else:
            raw_entries = _index_via_stdlib(root, existing_targets, ignores)

    bounded, truncated = _bound_entries(raw_entries, max_entries=max_entries, max_bytes=max_bytes)
    return {
        "source": source,
        "boundaries": norm_bounds,
        "schemaFiles": schema_files,
        "entries": bounded,
        "truncated": truncated,
    }


def _estimate_tokens(text: str) -> int:
    byte_len = len(text.encode("utf-8"))
    return max(1, (byte_len + 3) // 4) if byte_len else 0


def _render_context_markdown(
    *,
    task: dict[str, Any],
    unlocked: bool,
    missing_deps: list[str],
    branch: str,
    head: str,
    spec_info: dict[str, Any],
    matched_domains: list[str],
    rule_sections: list[str],
    iface: dict[str, Any],
    handoff: dict[str, Any],
    budget_cfg: dict[str, Any],
    estimated_tokens: int,
    packet_bytes: int,
) -> str:
    tid = str(task["id"])
    meta = spec_info["specMeta"]
    boundaries_str = ", ".join(str(b) for b in (task.get("boundaries") or [])) or "none"
    domains_str = ", ".join(matched_domains) or "none"
    schema_files = iface.get("schemaFiles") or []
    entries = iface.get("entries") or []

    iface_lines: list[str] = []
    if schema_files:
        iface_lines.append("### Schema / Contract Files")
        iface_lines.extend(f"- `{sf}`" for sf in schema_files)
    if entries:
        iface_lines.append("### Extracted Signatures / Declarations")
        iface_lines.extend(f"- `{e}`" for e in entries)
    if iface.get("truncated"):
        iface_lines.append("- `... [INDEX TRUNCATED FOR BOUNDED CONTEXT]`")
    if not iface_lines:
        note = str(iface.get("note") or "No matching interface declarations found within task boundaries.")
        iface_lines.append(f"- {note}")

    known_untested = handoff.get("knownUntested") or []
    blockers = handoff.get("blockers") or []
    handoff_lines = [
        f"- Blockers: {'; '.join(blockers) if blockers else 'none'}",
        f"- Known Untested: {'; '.join(known_untested) if known_untested else 'none'}",
        "```markdown\n" + str(handoff.get("excerpt") or "(empty)") + "\n```",
    ]

    parts = [
        f"# Compiled Task Context: {tid}",
        "\n".join([
            f"- Title: {task.get('title', '')}",
            f"- Status: {task.get('status', 'TODO')} | Risk: {task.get('riskLevel', 'L2')} | Unlocked: {unlocked}"
            + (f" (missing: {', '.join(missing_deps)})" if missing_deps else ""),
            f"- Branch: {branch} | HEAD: {head}",
            f"- Boundaries: {boundaries_str}",
            f"- Matched Domains: {domains_str}",
            f"- Acceptance: {task.get('acceptance', '')}",
            f"- Spec-Path: {spec_info['specPath']} | Spec-Hash: `{spec_info['specHash']}`",
            (
                f"- Spec-Meta: Spec-Status={meta.get('specStatus', 'UNSPECIFIED')} | "
                f"Schema-Impact={meta.get('schemaImpact', '无')} | "
                f"Test-Exempt-Reason={meta.get('testExemptReason', '无')} | "
                f"Human-Gates={meta.get('humanGates', '无')}"
            ),
            (
                f"- Estimated Context Budget: ~{estimated_tokens} tokens ({packet_bytes} bytes) | "
                f"warnCtxTokens={budget_cfg.get('warnCtxTokens', 150000)} | "
                f"criticalCtxTokens={budget_cfg.get('criticalCtxTokens', 180000)} | "
                f"warnTurns={budget_cfg.get('warnTurns', 38)} | "
                f"maxTurns={budget_cfg.get('maxTurns', 45)} | "
                f"maxRepairAttempts={budget_cfg.get('maxRepairAttempts', 2)}"
            ),
        ]),
        (
            "## KV-Cache Prefix Protection\n"
            f"- Policy: `{KV_CACHE_POLICY['injectionPolicy']}`\n"
            "- Injection Rule: Append ONLY at the tail of the first-turn User Prompt or pass `.cache/context/"
            f"{tid}.md` as a path pointer.\n"
            "- Forbidden: NEVER inject dynamic task packets into the System Prompt, and NEVER mutate `AGENTS.md` "
            "or tool definitions."
        ),
        "## Spec Content\n" + (spec_info["specText"] or "(empty)"),
        "## Matched Domain Rules\n" + ("\n\n".join(rule_sections) if rule_sections else "(none)"),
        f"## Scoped Interface & Schema Index (source={iface.get('source', 'none')})\n" + "\n".join(iface_lines),
        "## Handoff & Known Untested Items\n" + "\n".join(handoff_lines),
    ]
    return "\n\n".join(parts) + "\n"


def compile_task_context(
    root: Path,
    task_id: str,
    *,
    allow_template: bool = False,
    max_interface_entries: int = 80,
) -> dict[str, Any]:
    """Compile a deterministic, KV-Cache-safe context packet to .cache/context/<ID>.md."""
    _validate_task_id(task_id)
    cfg = load_config(root)
    doc = task_ledger.load_tasks_doc(root)
    done = task_ledger.load_done_ids(root, doc["tasks"])
    task = next((t for t in doc["tasks"] if str(t.get("id")).lower() == task_id.lower()), None)
    if not task:
        raise BriefError(f"Task '{task_id}' not found in .ai/tasks.json")

    canonical_id = _validate_task_id(str(task["id"]))
    spec_info = validate_task_spec(root, task, allow_template=allow_template)

    missing = [d for d in (task.get("deps") or []) if d not in done]
    boundaries = [str(b) for b in (task.get("boundaries") or []) if str(b).strip()]
    matched_domains, matched_rules = _match_task_domains(cfg, boundaries)

    rule_sections: list[str] = []
    for rel_rule in matched_rules:
        try:
            rule_path = _resolve_within(root, rel_rule)
        except BriefError:
            rule_sections.append(f"### Rule: {rel_rule}\n(blocked: path escapes workspace root)")
            continue
        if rule_path.is_file():
            rule_text = rule_path.read_text(encoding="utf-8-sig", errors="replace").strip()
            rule_sections.append(f"### Rule: {rel_rule}\n{rule_text}")
        else:
            rule_sections.append(f"### Rule: {rel_rule}\n(missing rule file)")

    iface = extract_scoped_interface_index(root, boundaries, max_entries=max_interface_entries)
    branch = run_git(root, "rev-parse", "--abbrev-ref", "HEAD").strip() or "no-git"
    head = run_git(root, "log", "-n", "1", "--oneline").strip() or "no-commits"
    handoff = parse_handoff_notes(root)
    budget_cfg = cfg.get("budget") or {}

    est_tokens = 0
    packet_bytes = 0
    rendered = ""
    for _ in range(3):
        rendered = _render_context_markdown(
            task=task,
            unlocked=len(missing) == 0,
            missing_deps=missing,
            branch=branch,
            head=head,
            spec_info=spec_info,
            matched_domains=matched_domains,
            rule_sections=rule_sections,
            iface=iface,
            handoff=handoff,
            budget_cfg=budget_cfg,
            estimated_tokens=est_tokens,
            packet_bytes=packet_bytes,
        )
        new_bytes = len(rendered.encode("utf-8"))
        new_tokens = _estimate_tokens(rendered)
        if new_bytes == packet_bytes and new_tokens == est_tokens:
            break
        packet_bytes = new_bytes
        est_tokens = new_tokens

    packet_hash = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    context_rel = (CONTEXT_REL_DIR / f"{canonical_id}.md").as_posix()
    atomic_write_text(root / context_rel, rendered)

    return {
        "id": canonical_id,
        "title": task.get("title", ""),
        "status": task.get("status", "TODO"),
        "riskLevel": task.get("riskLevel", "L2"),
        "unlocked": len(missing) == 0,
        "missingDeps": missing,
        "boundaries": boundaries,
        "acceptance": task.get("acceptance", ""),
        "matchedDomains": matched_domains,
        "recommendedRules": matched_rules,
        "specPath": spec_info["specPath"],
        "specHash": spec_info["specHash"],
        "specMeta": spec_info["specMeta"],
        "branch": branch,
        "head": head,
        "contextPath": context_rel,
        "packetHash": packet_hash,
        "packetBytes": packet_bytes,
        "estimatedPacketTokens": est_tokens,
        "budget": {
            "warnCtxTokens": int(budget_cfg.get("warnCtxTokens", 150_000)),
            "criticalCtxTokens": int(budget_cfg.get("criticalCtxTokens", 180_000)),
            "warnTurns": int(budget_cfg.get("warnTurns", 38)),
            "maxTurns": int(budget_cfg.get("maxTurns", 45)),
            "maxRepairAttempts": int(budget_cfg.get("maxRepairAttempts", 2)),
        },
        "handoff": {
            "knownUntested": handoff["knownUntested"],
            "blockers": handoff["blockers"],
        },
        "interfaceIndex": iface,
        "kvCachePolicy": dict(KV_CACHE_POLICY),
    }


def format_user_prompt_injection(
    root: Path,
    task_id: str,
    user_prompt: str,
    *,
    mode: str = "pointer",
    target: str = "user_tail",
) -> str:
    """Append compiled task context ONLY at the tail of the first-turn User Prompt to preserve KV-Cache prefix."""
    if target != "user_tail":
        raise BriefError(
            f"KV-Cache prefix violation: target={target!r} is forbidden; "
            "context may only be appended at the first-turn user_tail or passed as a path pointer."
        )
    tid = _validate_task_id(task_id)
    context_rel = (CONTEXT_REL_DIR / f"{tid}.md").as_posix()
    ctx_file = root / context_rel
    if not ctx_file.is_file():
        compiled = compile_task_context(root, tid)
        packet_hash = compiled["packetHash"]
        content = ctx_file.read_text(encoding="utf-8")
    else:
        content = ctx_file.read_text(encoding="utf-8")
        packet_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

    base = user_prompt.rstrip()
    if mode == "pointer":
        return f"{base}\n\n[task-context] Read `{context_rel}` (packetHash={packet_hash})"
    if mode == "inline":
        return f"{base}\n\n<!-- TASK_CONTEXT_TAIL:{tid} -->\n{content.rstrip()}"
    raise BriefError(f"Unsupported user prompt injection mode: {mode!r}")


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
    """Return lightweight task brief dict (non-failing when spec file is absent in minimal sandboxes)."""
    cfg = load_config(root)
    doc = task_ledger.load_tasks_doc(root)
    done = task_ledger.load_done_ids(root, doc["tasks"])
    task = next((t for t in doc["tasks"] if str(t.get("id")).lower() == task_id.lower()), None)
    if not task:
        return None
    missing = [d for d in (task.get("deps") or []) if d not in done]
    boundaries = task.get("boundaries") or []
    matched_domains, matched_rules = _match_task_domains(cfg, boundaries)

    spec_meta: dict[str, str] = {}
    spec_hash: str | None = task.get("specHash")
    spec_rel = str(task.get("specPath") or "").strip()
    if spec_rel:
        try:
            spec_file = _resolve_within(root, spec_rel)
            if spec_file.is_file():
                raw = spec_file.read_bytes()
                spec_hash = hashlib.sha256(raw).hexdigest()
                spec_meta = parse_spec_metadata(raw.decode("utf-8-sig", errors="replace"))
        except BriefError:
            pass

    return {
        **task,
        "unlocked": len(missing) == 0,
        "missingDeps": missing,
        "matchedDomains": matched_domains,
        "recommendedRules": matched_rules,
        "specMeta": spec_meta,
        "specHash": spec_hash,
    }


_LOCKFILE_NAMES = frozenset({
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "cargo.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
    "pipfile.lock",
    "composer.lock",
    "gemfile.lock",
})
_SNAPSHOT_SUFFIXES = (".snap", ".snap.json", ".min.js", ".min.css", ".map", ".svg")
_GENERATED_DIFF_PREFIXES = (
    "packages/protocol/",
    "services/gateway/gen/",
    "services/model-adapters/gen/",
    "crates/protocol/",
)
_SECURITY_CONTRACT_PREFIXES = (
    ".agents/",
    ".semgrep/",
    "scripts/harness/",
    "evals/",
    "protocols/",
    "db/migrations/",
)
_SECURITY_CONTRACT_EXACT = frozenset({"deny.toml", "harness.config.json", ".env.example", "buf.yaml"})
_PROD_PREFIXES = (
    ".ai/specs/",
    "docs/adr/",
    "src/",
    "apps/",
    "packages/",
    "crates/",
    "src-tauri/",
    "services/",
    "cmd/",
    "internal/",
)
_PROD_CODE_SUFFIXES = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".go", ".c", ".cpp", ".h", ".hpp"})

_ADVERSARIAL_DOMAIN_CHECKS: dict[str, tuple[str, ...]] = {
    "rust": (
        "Rust/Realtime: confirm audio/video callbacks remain lock-free with zero heap allocation and no synchronous log flush or network I/O.",
        "Rust/Credentials: confirm sensitive credentials use the OS credential store (no plaintext disk writes), IPC is strongly typed, and cargo-deny licenses pass.",
    ),
    "frontend": (
        "Frontend/Boundary: confirm UI layer does NOT directly access native devices, raw filesystem (`fs`), or unwrapped model services (typed Bridge only).",
        "Frontend/Validation: confirm form validation, error handling, and Playwright/E2E coverage pass with zero `console.error`/`pageerror`.",
    ),
    "persistence": (
        "Persistence/SQLite: confirm historical migrations remain immutable (append-only higher versions), `PRAGMA integrity_check` / `foreign_key_check` pass, and WAL safety holds.",
    ),
    "contracts": (
        "Contracts/Schema-First: confirm wire/version compatibility (`buf lint` / `buf breaking`) holds and generated bindings match `.proto` with zero manual edits.",
    ),
    "python": (
        "Python/Services: confirm boundary isolation, negative/error path tests, stdlib-only harness rules, and zero secrets/PII in logs or telemetry.",
    ),
    "go": (
        "Go/Gateway: confirm explicit error wrapping, context cancellation propagation, and `go vet` / `go test` assertions remain intact.",
    ),
}


def _resolve_review_task(root: Path, task_id: str | None) -> dict[str, Any] | None:
    tasks_file = root / task_ledger.TASKS_REL
    if task_id is not None:
        tid = _validate_task_id(task_id)
        doc = task_ledger.load_tasks_doc(root)
        task = next((t for t in doc["tasks"] if str(t.get("id")).lower() == tid.lower()), None)
        if not task:
            raise BriefError(f"Task '{tid}' not found in .ai/tasks.json")
        return task

    if not tasks_file.is_file():
        return None
    try:
        doc = task_ledger.load_tasks_doc(root)
    except (OSError, ValueError):
        return None
    tasks = doc.get("tasks") or []
    active = telemetry.read_active_task(root)
    if active and active.get("task_id"):
        aid = str(active["task_id"]).lower()
        found = next((t for t in tasks if str(t.get("id")).lower() == aid), None)
        if found:
            return found
    active_states = {"CLAIMED", "IMPLEMENTING", "VERIFYING", "REVIEWING", "WAITING_HUMAN", "IN_PROGRESS", "WIP"}
    candidates = [t for t in tasks if str(t.get("status") or "") in active_states]
    return candidates[0] if len(candidates) == 1 else None


def _load_task_evidence_json(root: Path, task_id: str, kind: str) -> dict[str, Any] | None:
    try:
        path = evidence.evidence_path(root, task_id, kind)
    except evidence.EvidenceError:
        return None
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _summarize_bench_status(root: Path, eval_data: dict[str, Any] | None) -> str:
    cfg = load_config(root)
    media_cfg = (cfg.get("profiles") or {}).get("mediaRealtime") or {}
    enabled = bool(media_cfg.get("enabled", False))
    eval_items = (eval_data or {}).get("items") or []
    bench_item = next(
        (it for it in eval_items if isinstance(it, dict) and it.get("name") == "profile:mediaRealtime"),
        None,
    )
    if not enabled:
        if bench_item:
            return f"{bench_item.get('status')} ({bench_item.get('summary', 'disabled')})"
        return "NOT_APPLICABLE (profiles.mediaRealtime.enabled=false)"
    try:
        rep = bench_gate.evaluate_bench_gate(root=root, gate=True)
    except (OSError, ValueError) as exc:
        return f"FAIL (bench_gate error: {exc})"
    failed_m = [m.get("metric") for m in (rep.get("metrics") or []) if isinstance(m, dict) and m.get("status") == "FAIL"]
    base_s = f"status={rep.get('status')} | passed={rep.get('passed')}"
    if failed_m:
        base_s += f" | failedMetrics={', '.join(str(x) for x in failed_m)}"
    elif rep.get("issues"):
        base_s += f" | issues={len(rep['issues'])}"
    return base_s


def _build_adversarial_checklist(
    domains: Sequence[str],
    *,
    risk_level: str,
    gate_report: dict[str, Any],
    gate_data: dict[str, Any] | None,
) -> list[str]:
    checklist = [
        "Spec & Negative Acceptance: verify changes stay within Spec boundaries (`改什么`/`不改什么`) and satisfy all `What Must NOT Happen` clauses. Skip code style nitpicking.",
        "Anti-Cheat & Security: verify no deleted tests, added skips/suppressions, secrets, credentials, or unredacted PII exist.",
    ]
    seen_domains: set[str] = set()
    for dom in domains:
        d = str(dom).strip().lower()
        if not d or d in seen_domains:
            continue
        seen_domains.add(d)
        checklist.extend(_ADVERSARIAL_DOMAIN_CHECKS.get(d, ()))

    if risk_level == "L3" or gate_report.get("humanGatesRequired") or (gate_data or {}).get("human_gates_required"):
        checklist.append(
            "L3/Human-Gate: confirm independent Verifier gate and runtime evals pass, and flag any human confirmation items."
        )

    seen_warnings: set[str] = set()
    for warn in [*(gate_report.get("warnings") or []), *((gate_data or {}).get("warnings") or [])]:
        w_str = str(warn).strip()
        if "assertion-net-decrease" in w_str and w_str not in seen_warnings:
            seen_warnings.add(w_str)
            checklist.append(f"Assertion Net-Decrease Warning (verify semantic equivalence): {w_str}")
    return checklist


def _extract_diff_file_path(chunk: str) -> str:
    lines = chunk.splitlines()
    for line in lines:
        if line.startswith("+++ "):
            raw = line[4:].strip().strip('"')
            if raw != "/dev/null":
                return raw[2:] if raw.startswith("b/") else raw
    for line in lines:
        if line.startswith("--- "):
            raw = line[4:].strip().strip('"')
            if raw != "/dev/null":
                return raw[2:] if raw.startswith("a/") else raw
    first = lines[0] if lines else ""
    m = re.match(r'^diff --git (?:"a/(.+?)"|a/(\S+)) (?:"b/(.+?)"|b/(\S+))$', first)
    if m:
        return next((g for g in m.groups() if g), "unknown")
    return "unknown"


def _classify_diff_file(rel_path: str) -> tuple[int, str, bool]:
    norm = rel_path.replace("\\", "/").lstrip("./")
    low = norm.lower()
    name = Path(low).name
    if name in _LOCKFILE_NAMES:
        return (3, "lockfile", True)
    if low.endswith(_SNAPSHOT_SUFFIXES) or low.startswith(_GENERATED_DIFF_PREFIXES):
        return (3, "snapshot/generated", True)
    if low.startswith(_SECURITY_CONTRACT_PREFIXES) or low in _SECURITY_CONTRACT_EXACT or _is_schema_file(norm):
        return (0, "security/contract", False)
    if not verify_router.is_test_path(norm) and (
        low.startswith(_PROD_PREFIXES) or Path(low).suffix in _PROD_CODE_SUFFIXES
    ):
        return (1, "prod/spec", False)
    return (2, "tests/docs", False)


def _count_diff_changes(chunk: str) -> tuple[int, int]:
    added = 0
    removed = 0
    for line in chunk.splitlines():
        if line.startswith(("+++ ", "--- ", "@@ ", "diff --git ")):
            continue
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    return added, removed


def _prioritize_and_bound_diff(diff_out: str, *, max_diff_bytes: int) -> tuple[str, list[str]]:
    raw = diff_out.strip()
    if not raw:
        return "(empty)", []

    chunks: list[str] = []
    cur: list[str] = []
    for line in diff_out.splitlines(keepends=True):
        if line.startswith("diff --git ") and cur:
            chunks.append("".join(cur).rstrip("\n"))
            cur = [line]
        else:
            cur.append(line)
    if cur:
        chunks.append("".join(cur).rstrip("\n"))

    if not chunks or not chunks[0].startswith("diff --git "):
        raw_bytes = raw.encode("utf-8")
        if len(raw_bytes) <= max_diff_bytes:
            return raw, []
        clipped = raw_bytes[: max(0, max_diff_bytes)].decode("utf-8", errors="ignore")
        return clipped + f"\n... [TRUNCATED at {max_diff_bytes} bytes]", [f"- `(raw diff)`: truncated (kept {len(clipped.encode('utf-8'))}/{len(raw_bytes)} bytes)"]

    classified: list[tuple[int, int, str, str, bool, str, int, int, int]] = []
    for idx, chunk in enumerate(chunks):
        rel = _extract_diff_file_path(chunk)
        tier, category, auto_fold = _classify_diff_file(rel)
        added, removed = _count_diff_changes(chunk)
        c_bytes = len(chunk.encode("utf-8"))
        classified.append((tier, idx, rel, category, auto_fold, chunk, added, removed, c_bytes))

    manifest: list[str] = []
    kept_chunks: list[str] = []
    for _tier, _idx, rel, category, auto_fold, _chunk, added, removed, c_bytes in classified:
        if auto_fold:
            manifest.append(f"- `{rel}`: auto-folded ({category}, +{added}/-{removed} lines, {c_bytes} bytes)")

    candidates = sorted((row for row in classified if not row[4]), key=lambda r: (r[0], r[1]))
    budget = max(0, int(max_diff_bytes))
    used_bytes = 0
    budget_exhausted = budget == 0

    for _tier, _idx, rel, category, _auto_fold, chunk, added, removed, c_bytes in candidates:
        sep_bytes = 1 if kept_chunks else 0
        if not budget_exhausted and (used_bytes + sep_bytes + c_bytes) <= budget:
            kept_chunks.append(chunk)
            used_bytes += sep_bytes + c_bytes
            continue

        remaining = budget - used_bytes - sep_bytes
        if not budget_exhausted and remaining >= 200:
            clipped = chunk.encode("utf-8")[:remaining].decode("utf-8", errors="ignore").rstrip("\n")
            kept_b = len(clipped.encode("utf-8"))
            kept_chunks.append(clipped + f"\n... [TRUNCATED file diff: kept {kept_b}/{c_bytes} bytes]")
            used_bytes = budget
            budget_exhausted = True
            manifest.append(
                f"- `{rel}`: truncated ({category}, kept {kept_b}/{c_bytes} bytes, +{added}/-{removed} lines)"
            )
        else:
            budget_exhausted = True
            manifest.append(
                f"- `{rel}`: omitted ({category}, budget exhausted, +{added}/-{removed} lines, {c_bytes} bytes)"
            )

    body = "\n".join(kept_chunks).strip() if kept_chunks else "(all changed files folded or omitted by diff budget; see manifest above)"
    return body, manifest


def build_review_packet(
    root: Path,
    *,
    base_ref: str | None = None,
    max_diff_bytes: int = 24_000,
    task_id: str | None = None,
) -> str:
    task = _resolve_review_task(root, task_id)
    effective_base = base_ref or ("HEAD" if git_has_head(root) else None)
    stat_args = ["diff", "--stat"] + ([effective_base] if effective_base else [])
    diff_args = ["diff", "--no-color", "-U3"] + ([effective_base] if effective_base else [])

    status_out = run_git(root, "status", "--short").strip() or "(clean)"
    stat_out = run_git(root, *stat_args).strip() or "(empty)"
    diff_out = run_git(root, *diff_args) or ""

    paths = changed_paths(root, base_ref)
    resolved_tid = str(task["id"]) if task else None
    gate = verify_router.evaluate_completion_gate(root, base_ref=base_ref, staged_only=False, task_id=resolved_tid)
    domains = list(gate.get("domains") or verify_router.select_domains(root, paths))

    tree_hash = "unavailable"
    try:
        tree_hash = evidence.compute_worktree_tree_hash(root)
    except evidence.EvidenceError:
        pass

    cfg = load_config(root)
    header_lines = [
        f"# Review Packet (base={effective_base or 'WORKTREE'})",
        f"- WorktreeTreeHash: `{tree_hash}`",
        f"- Changed paths ({len(paths)}): {', '.join(paths[:25]) or 'none'}",
        f"- Affected domains: {', '.join(domains) or 'docs/harness-only'}",
        f"- Completion Gate precheck: passed={gate['passed']}, issues={len(gate['issues'])}, warnings={len(gate['warnings'])}",
        "- Review Scope Rule: Focus strictly on Spec boundaries, correctness, security, contracts, and assertion-decrease warnings. Skip code style nitpicking.",
    ]

    gate_data: dict[str, Any] | None = None
    eval_data: dict[str, Any] | None = None
    spec_section: str | None = None
    risk_level = "L2"

    if task is not None:
        tid = str(task["id"])
        risk_level = str(task.get("riskLevel") or "L2")
        boundaries = [str(b) for b in (task.get("boundaries") or []) if str(b).strip()]
        bound_domains, _ = _match_task_domains(cfg, boundaries)
        for bd in bound_domains:
            if bd not in domains:
                domains.append(bd)

        gate_data = _load_task_evidence_json(root, tid, "gate")
        eval_data = _load_task_evidence_json(root, tid, "eval")
        for gd_dom in (gate_data or {}).get("domains") or []:
            if gd_dom not in domains:
                domains.append(str(gd_dom))

        spec_rel = str(task.get("specPath") or "").strip()
        spec_hash = str(task.get("specHash") or "missing")
        spec_body = ""
        if spec_rel:
            try:
                spec_path = _resolve_within(root, spec_rel)
                if spec_path.is_file():
                    raw_spec = spec_path.read_bytes()
                    spec_hash = hashlib.sha256(raw_spec).hexdigest()
                    spec_body = raw_spec.decode("utf-8-sig", errors="replace").strip()
            except BriefError:
                pass

        gate_summary = (
            f"status={gate_data.get('status')} | domains={', '.join(gate_data.get('domains') or []) or 'none'} "
            f"| issues={len(gate_data.get('issues') or [])} | warnings={len(gate_data.get('warnings') or [])} "
            f"| human_gates_required={bool(gate_data.get('human_gates_required', False))}"
            if gate_data
            else "not-recorded"
        )
        eval_summary = (
            f"status={eval_data.get('status')} | scope={eval_data.get('scope')} "
            f"| passed={eval_data.get('passed_cases')}/{eval_data.get('total_cases')} "
            f"| critical_failures={eval_data.get('critical_failures', 0)}"
            if eval_data
            else "not-recorded"
        )
        header_lines[1:1] = [
            f"- Task: {tid} ({risk_level}) | Status: {task.get('status', 'TODO')}",
            f"- Boundaries: {', '.join(boundaries) or 'none'}",
            f"- Acceptance: {task.get('acceptance', '')}",
            f"- Spec-Path: {spec_rel or 'none'} | Spec-Hash: `{spec_hash}`",
        ]
        header_lines.append(f"- Gate Evidence (gate.json): {gate_summary}")
        header_lines.append(f"- Eval Evidence (eval.json): {eval_summary}")
        if spec_body:
            bounded_spec = spec_body if len(spec_body) <= 4000 else spec_body[:4000] + "\n... [SPEC TRUNCATED]"
            spec_section = "## Spec Content\n" + bounded_spec

    header_lines.append(f"- Bench Summary: {_summarize_bench_status(root, eval_data)}")

    checklist = _build_adversarial_checklist(domains, risk_level=risk_level, gate_report=gate, gate_data=gate_data)
    checklist_section = "## Adversarial Review Checklist\n" + "\n".join(f"- [ ] {item}" for item in checklist)

    bounded_diff, manifest = _prioritize_and_bound_diff(diff_out, max_diff_bytes=max_diff_bytes)
    manifest_section = "## Folded & Truncated Diff Manifest\n" + ("\n".join(manifest) if manifest else "- (none)")

    sections = ["\n".join(header_lines), checklist_section]
    if spec_section:
        sections.append(spec_section)
    sections.extend([
        "## Git Status\n```\n" + status_out + "\n```",
        "## Diff Stat\n```\n" + stat_out + "\n```",
        manifest_section,
        "## Unified Diff\n```diff\n" + bounded_diff + "\n```",
    ])
    return "\n\n".join(sections)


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
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--task", help="Compile focused context packet to .cache/context/<ID>.md")
    parser.add_argument(
        "--allow-template",
        action="store_true",
        help="Allow compiling tasks backed by TEMPLATE.md or unfilled placeholders (explicit test flag)",
    )
    parser.add_argument("--review", action="store_true", help="Emit bounded diff bundle for single-pass review")
    parser.add_argument("--base", help="Base ref for --review")
    parser.add_argument("--max-diff-bytes", type=int, default=24_000)
    parser.add_argument("--repo-map", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.review:
        try:
            print(
                build_review_packet(
                    args.root,
                    base_ref=args.base,
                    max_diff_bytes=args.max_diff_bytes,
                    task_id=args.task,
                )
            )
        except BriefError as exc:
            print(f"[brief] {exc}", file=sys.stderr)
            return 1
        return 0
    if args.repo_map:
        print(generate_repo_map(args.root))
        return 0
    if args.task:
        try:
            compiled = compile_task_context(args.root, args.task, allow_template=args.allow_template)
        except BriefError as exc:
            print(f"[brief] {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(compiled, ensure_ascii=False, indent=2))
        else:
            iface = compiled["interfaceIndex"]
            untested = compiled["handoff"]["knownUntested"]
            print(f"# Task {compiled['id']} [{compiled['status']}] ({compiled['riskLevel']})")
            print(
                f"- Unlocked: {compiled['unlocked']}"
                + (f" (missing: {', '.join(compiled['missingDeps'])})" if compiled["missingDeps"] else "")
            )
            print(f"- Branch: {compiled['branch']} | HEAD: {compiled['head']}")
            print(f"- Spec: {compiled['specPath']} (sha256: {compiled['specHash'][:12]}...)")
            print(f"- Rules: {', '.join(compiled['recommendedRules']) or 'none'}")
            print(
                f"- Interface Index: {len(iface['entries'])} entries, "
                f"{len(iface['schemaFiles'])} schema file(s) via {iface['source']}"
            )
            print(f"- Known Untested: {'; '.join(untested) if untested else 'none'}")
            print(
                f"- Compiled Context: {compiled['contextPath']} "
                f"(~{compiled['estimatedPacketTokens']} tokens, packetHash={compiled['packetHash'][:12]}...)"
            )
            print(
                "- KV-Cache Guard: append at first-turn User Prompt tail or pass path pointer only; "
                "never inject into System Prompt or mutate AGENTS.md/tools."
            )
        return 0

    brief = build_startup_brief(args.root)
    print(json.dumps(brief, ensure_ascii=False, indent=2) if args.json else format_startup_brief(brief))
    return 0


if __name__ == "__main__":
    sys.exit(main())
