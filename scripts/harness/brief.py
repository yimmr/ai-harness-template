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
        print(build_review_packet(args.root, base_ref=args.base, max_diff_bytes=args.max_diff_bytes))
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
