"""Lifecycle hook guardrails: workspace boundary, command policy, MCP/task gates, O(1) context circuit breaker, and stop telemetry."""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import brief  # noqa: E402
import task_ledger
import telemetry  # noqa: E402
from harness_common import (
    DEFAULT_ROOT,
    atomic_write_text,
    load_config,
    match_gitignore_patterns,
)

FILE_WRITE_TOOLS = {"edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content"}
FILE_READ_TOOLS = {"read_file", "view_file"}
SENSITIVE_PARTS = (".ssh", ".aws", ".gnupg", ".kube", ".gemini\\config", ".ai-harness-approvals")
APPROVAL_SUBCOMMANDS = frozenset({"approve", "human-approve", "reject", "record-approval"})
APPROVAL_FORGERY_RE = re.compile(
    r"(?:\.ai-harness-approvals|HARNESS_APPROVAL_DIR|record_approval_evidence|approve_task|approval\.json)",
    re.IGNORECASE,
)
EXEMPT_MAINT_PREFIXES = (".ai/", ".agents/", "scripts/harness/", ".cache/")
EXEMPT_MAINT_EXACT = frozenset({"AGENTS.md"})
CLAIMED_WORK_STATES = task_ledger.ACTIVE_STATES - frozenset({"BLOCKED", "NEEDS_REBASE"})
HIGH_RISK_OPAQUE_COMMANDS = frozenset({"eval", "exec", "invoke-expression", "iex", "sudo", "doas", "su", "runas"})
PIPE_TO_SHELL_EXES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell", "iex", "invoke-expression"})
URL_PREFIXES = ("http://", "https://", "ftp://", "ssh://", "git://", "file://")

ESCAPE_HATCH_HANDOFF_REL = Path(".ai") / "handoff.md"
ESCAPE_HATCH_GIT_SUBS = frozenset({"status", "diff", "add", "commit", "log", "show", "rev-parse", "branch"})
ESCAPE_HATCH_BLOCKED_GIT_CONFIG_PREFIXES = (
    "alias.",
    "core.editor",
    "core.fsmonitor",
    "core.pager",
    "sequence.editor",
    "credential.helper",
)
ESCAPE_HATCH_HARNESS_SCRIPTS = frozenset({"task_ledger.py", "telemetry.py", "blueprint.py"})
ESCAPE_HATCH_TASK_LEDGER_SUBS = frozenset({"next", "list", "status", "complete", "transition"})
ESCAPE_HATCH_TRANSITION_STATES = frozenset({"BLOCKED", "NEEDS_REBASE", "ABORTED"})
ESCAPE_HATCH_TELEMETRY_SUBS = frozenset(
    {"", "summary", "start", "stop", "budget", "repair-status", "record-event", "record-defect"}
)
ESCAPE_HATCH_BLUEPRINT_SUBS = frozenset({"status", "handoff", "finish"})
PYTHON_SAFE_FLAGS = frozenset({"-u", "-B", "-E", "-s", "-S", "-O", "-OO"})

_ENV_HOME_RE = re.compile(
    r"(?:\$\{?HOME\}?|\$env:(?:HOME|USERPROFILE)|%(?:USERPROFILE|APPDATA|HOME)%)",
    re.IGNORECASE,
)
_INLINE_PATH_RE = re.compile(
    r"""(?<![A-Za-z0-9_])("""
    r"""(?:~|\$\{?HOME\}?|\$env:(?:HOME|USERPROFILE)|%(?:USERPROFILE|APPDATA|HOME)%)(?:[\\/][^\s'"` );,]*)?"""
    r"""|[A-Za-z]:[\\/][^\s'"` );,]+"""
    r"""|\\\\[^\s'"` );,]+"""
    r"""|(?:\.\.[\\/])+[^\s'"` );,]*"""
    r"""|/(?!dev/null\b)(?:[A-Za-z0-9_.~-]{2,}|[A-Za-z0-9_.~-]+/[^\s'"` );,]*)"""
    r"""|(?:[A-Za-z0-9_.-]+[\\/])*\.env(?:\.[A-Za-z0-9_.-]+)?"""
    r"""|(?:[A-Za-z0-9_.-]+[\\/])*\.(?:ssh|aws|gnupg|kube)(?:[\\/][^\s'"` );,]*)?"""
    r""")""",
    re.IGNORECASE,
)


def _split_segments_checked(cmd: str) -> tuple[list[tuple[str, list[str]]], str | None]:
    if not isinstance(cmd, str) or not cmd.strip():
        return [], "Blocked: empty or invalid command."
    segments: list[tuple[str, list[str]]] = []
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    next_sep = ""
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            if quote == '"' and (ch == "`" or (ch == "$" and i + 1 < n and cmd[i + 1] == "(")):
                return [], "Blocked: command substitution ($() or backticks) is prohibited."
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "`" or (ch == "$" and i + 1 < n and cmd[i + 1] == "("):
            return [], "Blocked: command substitution ($() or backticks) is prohibited."
        elif ch in (";", "\n", "\r", "&", "|"):
            if buf:
                tokens.append("".join(buf))
                buf.clear()
            sep = ch
            if ch in ("&", "|") and i + 1 < n and cmd[i + 1] == ch:
                sep = ch * 2
                i += 1
            if tokens:
                segments.append((next_sep, list(tokens)))
                tokens.clear()
            next_sep = sep
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf.clear()
        else:
            buf.append(ch)
        i += 1

    if quote is not None:
        return [], "Blocked: unparseable command (unterminated quote)."
    if buf:
        tokens.append("".join(buf))
    if tokens:
        segments.append((next_sep, tokens))
    return segments, None


def _split_segments(cmd: str) -> list[list[str]]:
    segs, _err = _split_segments_checked(cmd)
    return [toks for _sep, toks in segs]


def _exe_name(tok: str) -> str:
    name = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for sfx in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(sfx):
            return name[: -len(sfx)]
    return name


def _is_env_assign(tok: str) -> bool:
    return bool(re.match(r"^(?:\$env:)?[A-Za-z_][A-Za-z0-9_]*=", tok, re.IGNORECASE))


def _check_bypass_env_assign(tok: str) -> str | None:
    if not _is_env_assign(tok):
        return None
    cleaned = tok[5:] if tok.lower().startswith("$env:") else tok
    name, val = cleaned.split("=", 1)
    val_clean = val.strip().strip("'\"").lower()
    upper = name.upper()
    if upper in {"LEFTHOOK", "HUSKY"} and val_clean in {"0", "false", "no", "off"}:
        return f"Blocked: hook bypass via environment variable '{name}={val}' is prohibited."
    if upper == "HUSKY_SKIP_HOOKS" and val_clean in {"1", "true", "yes", "on"}:
        return f"Blocked: hook bypass via environment variable '{name}={val}' is prohibited."
    if upper == "HARNESS_APPROVAL_DIR":
        return f"Blocked: overriding '{name}' in agent commands is prohibited."
    return None


def _extract_tool_path(args: dict[str, Any]) -> str:
    for key in ("Path", "path", "TargetFile", "AbsolutePath", "file_path", "target_file"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _resolve_tool_path(raw: str, payload: dict[str, Any], root: Path) -> Path:
    target = Path(os.path.expanduser(raw))
    if not target.is_absolute():
        cwd = payload.get("cwd")
        base = Path(str(cwd)) if isinstance(cwd, str) and cwd.strip() else root
        target = base / target
    return target.resolve()


def _is_within(target: Path, base: Path) -> bool:
    try:
        return target.resolve().is_relative_to(base.resolve())
    except OSError:
        return False


def _anchorless_posix(target: Path) -> str:
    posix = target.as_posix()
    if len(posix) >= 2 and posix[1] == ":" and posix[0].isalpha():
        posix = posix[2:]
    return posix.lstrip("/")


def _check_target_protected(
    target: Path,
    root: Path,
    cfg: dict[str, Any],
    workspaces: list[Path],
) -> str | None:
    resolved = target.resolve()
    norm = str(resolved).replace("/", "\\").lower()
    for part in SENSITIVE_PARTS:
        if f"\\{part}\\" in norm or norm.endswith(f"\\{part}"):
            return f"Blocked: access to sensitive path '{part}' is prohibited."

    approval_cfg = cfg.get("approval") if isinstance(cfg.get("approval"), dict) else {}
    ext_env = str(approval_cfg.get("externalDirEnv") or "HARNESS_APPROVAL_DIR").strip() or "HARNESS_APPROVAL_DIR"
    ext_dir = os.environ.get(ext_env, "").strip()
    if ext_dir:
        try:
            ext_base = Path(ext_dir).expanduser().resolve()
            if _is_within(resolved, ext_base):
                return "Blocked: direct access to out-of-workspace human approval directory is prohibited."
        except OSError:
            pass
    default_subdir = str(approval_cfg.get("defaultRootSubdir") or ".ai-harness-approvals").strip()
    if default_subdir and default_subdir.lower() in {p.lower() for p in resolved.parts}:
        return f"Blocked: access to human approval directory '{default_subdir}' is prohibited."

    patterns = [str(p) for p in (cfg.get("protectedPaths") or []) if p]
    if not patterns:
        return None

    rel_candidates: list[str] = []
    for base in [root, *workspaces]:
        if _is_within(resolved, base):
            rel = resolved.relative_to(base.resolve()).as_posix()
            if rel and rel not in rel_candidates:
                rel_candidates.append(rel)
    if rel_candidates:
        if any(match_gitignore_patterns(rel, patterns) for rel in rel_candidates):
            return f"Blocked: reading or writing '{rel_candidates[0]}' is prohibited by protectedPaths."
        return None

    anchorless = _anchorless_posix(resolved)
    if anchorless and match_gitignore_patterns(anchorless, patterns):
        return f"Blocked: reading or writing '{resolved.name}' is prohibited by protectedPaths."
    return None


def _git_subcommand(rest: list[str]) -> tuple[str, int]:
    skip_next = False
    for idx, tok in enumerate(rest):
        if skip_next:
            skip_next = False
            continue
        if tok in {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        return tok.lower(), idx
    return "", -1


def _extract_inline_candidates(tok: str) -> list[str]:
    found: list[str] = []
    for qm in re.finditer(r"""'([^']+)'|"([^"]+)\"""", tok):
        inner = qm.group(1) or qm.group(2) or ""
        if inner:
            found.append(inner)
    for pm in _INLINE_PATH_RE.finditer(tok):
        val = pm.group(1)
        if val:
            found.append(val)
    return found


def _should_check_as_path(cand: str, *, is_exe: bool) -> bool:
    if not cand or cand == "--":
        return False
    low = cand.lower()
    if low.startswith(URL_PREFIXES) or low in {"/dev/null", "nul", "./..."}:
        return False
    if re.match(r"^/[A-Za-z]$", cand):
        return False
    if ".." in cand and ".." not in cand.replace("\\", "/").split("/"):
        return False
    if is_exe:
        parts = cand.replace("\\", "/").split("/")
        if ".." in parts:
            return True
        if _ENV_HOME_RE.search(cand) or cand == "~" or cand.startswith(("~/", "~\\")):
            return True
        if ".env" in low or any(p.strip("\\") in low for p in SENSITIVE_PARTS):
            return True
        return False
    if cand.startswith("-") and not re.match(r"^--?[A-Za-z0-9_.-]+=(.+)$", cand):
        return False
    return True


def _check_path_candidate(
    cand: str,
    *,
    is_exe: bool,
    root: Path | None,
    cfg: dict[str, Any] | None,
    workspaces: list[Path],
    cwd_base: Path | None,
    artifact_dir: str | None,
) -> str | None:
    if not _should_check_as_path(cand, is_exe=is_exe):
        return None

    low = cand.lower()
    if _ENV_HOME_RE.search(cand):
        return f"Blocked: command references protected/external home path '{cand}'."
    if cand == "~" or cand.startswith(("~/", "~\\")):
        return f"Blocked: path '{cand}' escapes workspace boundary via home directory."

    for part in SENSITIVE_PARTS:
        p_norm = part.replace("\\", "/")
        if re.search(rf"(?:^|/){re.escape(p_norm)}(?:/|$)", cand.replace("\\", "/"), re.IGNORECASE):
            return f"Blocked: access to sensitive path '{part}' is prohibited."

    patterns = [str(p) for p in ((cfg or {}).get("protectedPaths") or []) if p]
    if not patterns and root is None:
        patterns = [".env", ".env.*", "!.env.example", "**/.ssh/**", "**/.aws/**"]

    norm_cand = cand.replace("\\", "/")
    if patterns and not is_exe and match_gitignore_patterns(norm_cand, patterns):
        return f"Blocked: command targets protected path '{cand}'."

    if not is_exe and re.search(r"(?:^|/)\.cache/harness/runs/[^/]+/approval\.json$", norm_cand, re.IGNORECASE):
        return f"Blocked: direct shell access to local approval artifact '{cand}' is prohibited."

    if root is None or cfg is None or cwd_base is None:
        if ".." in norm_cand.split("/"):
            return f"Blocked: parent directory traversal '{cand}' is prohibited."
        return None

    raw_path = Path(os.path.expanduser(cand))
    is_explicit_abs_or_rel_escape = (
        raw_path.is_absolute()
        or bool(re.match(r"^[A-Za-z]:[\\/]", cand))
        or cand.startswith("\\\\")
        or bool(re.match(r"^/(?!dev/null$)(?:[A-Za-z0-9_.~-]{2,}|[A-Za-z0-9_.~-]+/.+)$", cand))
        or ".." in norm_cand.split("/")
    )
    resolved = raw_path.resolve() if raw_path.is_absolute() else (cwd_base / raw_path).resolve()

    prot_err = _check_target_protected(resolved, root, cfg, workspaces)
    if prot_err:
        return prot_err

    if is_explicit_abs_or_rel_escape and not is_exe:
        in_ws = any(_is_within(resolved, ws) for ws in workspaces)
        in_art = bool(artifact_dir and _is_within(resolved, Path(str(artifact_dir))))
        if not in_ws and not in_art:
            return f"Blocked: command path escapes workspace boundary ({resolved})."
    return None


def _check_command_paths(
    seg: list[str],
    exe: str,
    rest: list[str],
    *,
    root: Path | None,
    payload: dict[str, Any] | None,
) -> str | None:
    cfg = load_config(root) if root is not None else None
    workspaces = [Path(w) for w in (payload or {}).get("workspacePaths") or ([root] if root is not None else [])]
    cwd_raw = (payload or {}).get("cwd")
    cwd_base = Path(str(cwd_raw)) if isinstance(cwd_raw, str) and cwd_raw.strip() else root
    artifact_dir = (payload or {}).get("artifactDirectoryPath")

    skip_indices: set[int] = set()
    if exe == "git":
        sub, sub_idx = _git_subcommand(rest)
        if sub in {"commit", "tag", "notes"} and sub_idx >= 0:
            j = sub_idx + 1
            while j < len(rest):
                t = rest[j]
                if t in {"-m", "--message"} and j + 1 < len(rest):
                    skip_indices.add(j + 1)
                    j += 2
                    continue
                if t.startswith("--message="):
                    skip_indices.add(j)
                j += 1

    # Check executable token for protected/traversal references only.
    for cand in [seg[0], *_extract_inline_candidates(seg[0])]:
        err = _check_path_candidate(
            cand,
            is_exe=True,
            root=root,
            cfg=cfg,
            workspaces=workspaces,
            cwd_base=cwd_base,
            artifact_dir=artifact_dir,
        )
        if err:
            return err

    for idx, tok in enumerate(rest):
        if idx in skip_indices:
            continue
        candidates: list[str] = []
        stripped_redir = re.sub(r"^[0-9]*(?:>>?|<)", "", tok)
        if stripped_redir and stripped_redir != tok:
            candidates.append(stripped_redir)
        eq_m = re.match(r"^--?[A-Za-z0-9_.-]+=(.+)$", tok)
        if eq_m:
            candidates.append(eq_m.group(1))
        else:
            candidates.append(tok)
        candidates.extend(_extract_inline_candidates(tok))

        seen: set[str] = set()
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            err = _check_path_candidate(
                cand,
                is_exe=False,
                root=root,
                cfg=cfg,
                workspaces=workspaces,
                cwd_base=cwd_base,
                artifact_dir=artifact_dir,
            )
            if err:
                return err
    return None


def _check_python_self_approval(rest: list[str]) -> str | None:
    """Block `python ... task_ledger.py approve`, `-m task_ledger approve`, or inline `-c` approval forgery."""
    py_val_flags = {"-W", "-X", "-Q", "--check-hash-based-pycs"}
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok in py_val_flags:
            idx += 2
            continue
        if tok == "-c" or tok.startswith("-c"):
            inline = tok[2:] if len(tok) > 2 else " ".join(rest[idx + 1 :])
            if APPROVAL_FORGERY_RE.search(inline):
                return "Blocked: inline python attempting to access or forge human approval artifacts is prohibited."
            return None
        if tok == "-":
            return "Blocked: opaque stdin python execution is prohibited."
        if tok == "-m" and idx + 1 < len(rest):
            mod = rest[idx + 1].lower()
            if mod in {"task_ledger", "scripts.harness.task_ledger", "evidence", "scripts.harness.evidence"}:
                pos = _extract_script_positionals(
                    rest[idx + 2 :],
                    value_flags={"--root", "--approver", "--decision", "--scope", "--notes", "--reason", "--commit", "--owner", "--kind", "--task", "--to"},
                )
                if pos and pos[0].lower() in APPROVAL_SUBCOMMANDS:
                    return "Blocked: self-approval via harness CLI is prohibited; human approval must be run by a human outside the agent session."
            return None
        if tok.startswith("-"):
            idx += 1
            continue
        script_base = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if script_base in {"task_ledger.py", "evidence.py"}:
            pos = _extract_script_positionals(
                rest[idx + 1 :],
                value_flags={"--root", "--approver", "--decision", "--scope", "--notes", "--reason", "--commit", "--owner", "--kind", "--task", "--to"},
            )
            if pos and pos[0].lower() in APPROVAL_SUBCOMMANDS:
                return "Blocked: self-approval via harness CLI is prohibited; human approval must be run by a human outside the agent session."
        return None
    return None


def check_command_policy(
    cmd_line: str,
    *,
    root: Path | None = None,
    payload: dict[str, Any] | None = None,
) -> str | None:
    segs, parse_err = _split_segments_checked(cmd_line)
    if parse_err:
        return parse_err

    for sep, raw_seg in segs:
        seg = list(raw_seg)
        # Scan leading VAR=val and $env:VAR=val BEFORE stripping prefixes.
        while seg and _is_env_assign(seg[0]):
            env_err = _check_bypass_env_assign(seg[0])
            if env_err:
                return env_err
            seg = seg[1:]
        if not seg:
            continue

        exe = _exe_name(seg[0])
        rest = seg[1:]

        if exe in HIGH_RISK_OPAQUE_COMMANDS:
            return f"Blocked: high-risk or unparseable command '{exe}' is prohibited."
        if sep == "|" and exe in PIPE_TO_SHELL_EXES:
            return f"Blocked: piping output directly into '{exe}' is prohibited."

        if exe in {"env", "export", "set"}:
            for tok in rest:
                env_err = _check_bypass_env_assign(tok)
                if env_err:
                    return env_err

        # Inspect nested shell invocations recursively; fail closed on encoded/opaque commands.
        if exe in {"powershell", "pwsh"}:
            for tok in rest:
                if re.match(r"^-e(?:nc(?:odedcommand)?)?$", tok, re.IGNORECASE):
                    return "Blocked: encoded PowerShell commands are opaque and prohibited."
            for idx, tok in enumerate(rest):
                if tok.lower() in {"-c", "-command"}:
                    if idx + 1 >= len(rest):
                        return "Blocked: empty shell -Command invocation."
                    inner = " ".join(rest[idx + 1 :])
                    nested = check_command_policy(inner, root=root, payload=payload)
                    if nested:
                        return nested
                    break
        elif exe in {"bash", "sh", "zsh", "dash", "ksh"}:
            for idx, tok in enumerate(rest):
                if re.match(r"^-[A-Za-z]*c$", tok):
                    if idx + 1 >= len(rest):
                        return "Blocked: empty shell -c invocation."
                    nested = check_command_policy(rest[idx + 1], root=root, payload=payload)
                    if nested:
                        return nested
                    break
        elif exe == "cmd":
            for idx, tok in enumerate(rest):
                if tok.lower() in {"/c", "/k"}:
                    if idx + 1 >= len(rest):
                        return "Blocked: empty cmd /c invocation."
                    inner = " ".join(rest[idx + 1 :])
                    nested = check_command_policy(inner, root=root, payload=payload)
                    if nested:
                        return nested
                    break

        if exe == "git" and rest:
            for idx, tok in enumerate(rest):
                if tok.lower() == "-c" and idx + 1 < len(rest) and "core.hookspath" in rest[idx + 1].lower():
                    return "Blocked: overriding git core.hooksPath is prohibited."
                if tok.lower().startswith("-ccore.hookspath"):
                    return "Blocked: overriding git core.hooksPath is prohibited."
            sub, sub_idx = _git_subcommand(rest)
            if sub == "push":
                return "Blocked: git push requires explicit human action."
            if sub == "add" and any(t in {"-A", "--all", ".", "./", ".\\"} for t in rest[sub_idx + 1 :]):
                return "Blocked: stage exact file paths instead of git add -A or '.'."
            if sub in {"commit", "merge", "cherry-pick", "am"}:
                j = sub_idx + 1
                while j < len(rest):
                    tok = rest[j]
                    if tok == "--":
                        break
                    if tok in {"-m", "--message", "-F", "--file", "-C", "-c", "--author", "--date"}:
                        j += 2
                        continue
                    if tok == "--no-verify" or tok.startswith("--no-verify="):
                        return "Blocked: git --no-verify hook bypass is prohibited."
                    if re.match(r"^-[A-Za-z]+$", tok) and "n" in tok[1:].split("m", 1)[0]:
                        return "Blocked: git -n (--no-verify) hook bypass is prohibited."
                    j += 1
        elif exe in {"npm", "pnpm", "yarn"}:
            lower = [t.lower() for t in rest]
            if any(op in lower for op in ("install", "add", "i")) and ("-g" in lower or "--global" in lower):
                return "Blocked: global package installation is prohibited."
        elif exe in {"pip", "pip3"} and rest and "install" in [t.lower() for t in rest]:
            return "Blocked: install Python dependencies inside project venv/uv lockfile, not global pip."
        elif exe in {"python", "python3", "py"} and rest:
            lower = [t.lower() for t in rest]
            is_pip_mod = False
            after_idx = -1
            for idx, tok in enumerate(lower):
                if tok == "-m" and idx + 1 < len(lower) and lower[idx + 1] in {"pip", "pip3"}:
                    is_pip_mod = True
                    after_idx = idx + 2
                    break
                if tok in {"-mpip", "-mpip3"}:
                    is_pip_mod = True
                    after_idx = idx + 1
                    break
            if is_pip_mod and "install" in [t for t in lower[after_idx:] if not t.startswith("-")][:1]:
                return "Blocked: python -m pip install is prohibited; use project venv/uv lockfile."
            app_err = _check_python_self_approval(rest)
            if app_err:
                return app_err
        elif exe == "uv" and rest:
            lower = [t.lower() for t in rest]
            pos = [t for t in lower if not t.startswith("-")]
            if pos[:2] == ["pip", "install"] and "--system" in lower:
                return "Blocked: uv pip install --system is prohibited; install inside project venv."
        elif exe == "cargo" and rest:
            sub = next((t.lower() for t in rest if not t.startswith(("-", "+"))), "")
            if sub == "install":
                return "Blocked: cargo install modifies global toolchain state and is prohibited."

        path_err = _check_command_paths(seg, exe, rest, root=root, payload=payload)
        if path_err:
            return path_err
    return None


def check_file_policy(tool_name: str, args: dict[str, Any], payload: dict[str, Any], root: Path) -> str | None:
    raw = _extract_tool_path(args)
    if not raw:
        return None
    target = _resolve_tool_path(raw, payload, root)
    cfg = load_config(root)
    workspaces = [Path(w) for w in payload.get("workspacePaths") or [root]]

    prot_err = _check_target_protected(target, root, cfg, workspaces)
    if prot_err:
        return prot_err

    if tool_name in FILE_WRITE_TOOLS:
        runs_dir = (root / ".cache" / "harness" / "runs").resolve()
        if _is_within(target, runs_dir) and target.name.lower() == "approval.json":
            return (
                "Blocked: direct modification of local approval.json is prohibited; "
                "human approval must come from an out-of-workspace terminal receipt."
            )

    if any(_is_within(target, ws) for ws in workspaces):
        return None

    artifact_dir = payload.get("artifactDirectoryPath")
    if artifact_dir and _is_within(target, Path(str(artifact_dir))):
        return None

    return f"Blocked: path escapes workspace boundary ({target})."


def _repo_rel_posix(target: Path, root: Path, workspaces: list[Path]) -> str | None:
    resolved = target.resolve()
    for base in [root, *workspaces]:
        if _is_within(resolved, base):
            return resolved.relative_to(base.resolve()).as_posix()
    return None


def check_huge_read_guard(args: dict[str, Any], payload: dict[str, Any], root: Path) -> str | None:
    raw = _extract_tool_path(args)
    if not raw:
        return None
    target = _resolve_tool_path(raw, payload, root)
    workspaces = [Path(w) for w in payload.get("workspacePaths") or [root]]
    rel = _repo_rel_posix(target, root, workspaces)
    if not rel:
        return None

    cfg = load_config(root)
    guards = [str(g) for g in (cfg.get("hugeReadGuard") or []) if g]
    rel_cmp = rel.lower() if os.name == "nt" else rel
    matched_guard = False
    for g in guards:
        g_norm = g.replace("\\", "/")
        while g_norm.startswith("./"):
            g_norm = g_norm[2:]
        g_norm = g_norm.lstrip("/")
        g_cmp = g_norm.lower() if os.name == "nt" else g_norm
        g_dir = g_cmp.rstrip("/")
        if rel_cmp == g_dir or rel_cmp.startswith(g_dir + "/"):
            matched_guard = True
            break
    if not matched_guard:
        return None

    raw_start = args.get("StartLine") if "StartLine" in args else args.get("start_line")
    raw_end = args.get("EndLine") if "EndLine" in args else args.get("end_line")
    try:
        start = int(raw_start) if raw_start is not None else 1
        end = int(raw_end) if raw_end is not None else None
    except (TypeError, ValueError):
        end = None
        start = 1

    if end is None or end < start or (end - start) > 250:
        return (
            f"Blocked: unbounded read of hugeReadGuard path '{rel}' is prohibited; "
            "use `rg -n` to locate lines and pass narrow StartLine/EndLine (<= 250 lines)."
        )
    return None


def _has_claimed_active_task(root: Path) -> bool:
    tasks_path = root / task_ledger.TASKS_REL
    if not tasks_path.is_file():
        return False
    try:
        doc = task_ledger.load_tasks_doc(root)
    except (OSError, ValueError):
        return False
    return any(str(t.get("status") or "") in CLAIMED_WORK_STATES for t in (doc.get("tasks") or []))


def check_active_task_write_policy(args: dict[str, Any], payload: dict[str, Any], root: Path) -> str | None:
    raw = _extract_tool_path(args)
    if not raw:
        return None
    target = _resolve_tool_path(raw, payload, root)
    if not _is_within(target, root):
        return None

    rel = target.resolve().relative_to(root.resolve()).as_posix()
    rel_cmp = rel.lower() if os.name == "nt" else rel
    exact_cmp = {e.lower() for e in EXEMPT_MAINT_EXACT} if os.name == "nt" else EXEMPT_MAINT_EXACT
    prefix_cmp = tuple(p.lower() for p in EXEMPT_MAINT_PREFIXES) if os.name == "nt" else EXEMPT_MAINT_PREFIXES
    if rel_cmp in exact_cmp or rel_cmp.startswith(prefix_cmp):
        return None

    if not _has_claimed_active_task(root):
        return (
            f"Blocked: business code write to '{rel}' requires an active claimed task "
            "(run `python scripts/harness/task_ledger.py claim <ID>`)."
        )
    return None


def check_mcp_policy(args: dict[str, Any], root: Path) -> str | None:
    cfg = load_config(root)
    tools_cfg = cfg.get("tools") if isinstance(cfg.get("tools"), dict) else {}
    raw_allowed = tools_cfg.get("allowedMcpServers") if isinstance(tools_cfg, dict) else []
    allowed = {str(s).strip() for s in raw_allowed if isinstance(s, str) and s.strip()} if isinstance(raw_allowed, list) else set()

    server = ""
    for key in ("ServerName", "serverName", "server_name", "server"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            server = val.strip()
            break

    if not server or server not in allowed:
        return (
            f"Blocked: MCP server '{server or '<missing>'}' is not permitted by "
            "harness.config.json tools.allowedMcpServers."
        )
    return None


def _resolve_active_task_context(
    payload: dict[str, Any],
    root: Path,
    transcript_path: Path | None,
) -> tuple[str | None, str, dict[str, Any]]:
    tasks_doc: dict[str, Any] = {"version": task_ledger.TASKS_SCHEMA_VERSION, "tasks": []}
    try:
        if (root / task_ledger.TASKS_REL).is_file():
            tasks_doc = task_ledger.load_tasks_doc(root)
    except (OSError, ValueError):
        pass

    explicit = str(payload.get("taskId") or payload.get("task_id") or "").strip()
    task_id: str | None = explicit or None

    if not task_id:
        active = telemetry.read_active_task(root)
        if active and active.get("task_id"):
            task_id = str(active["task_id"])

    if not task_id:
        active_tasks = [t for t in (tasks_doc.get("tasks") or []) if t.get("status") in task_ledger.ACTIVE_STATES]
        if len(active_tasks) == 1:
            task_id = str(active_tasks[0]["id"])

    if not task_id and transcript_path is not None:
        task_id = telemetry.extract_transcript_task_id(transcript_path)

    risk_level = ""
    if task_id:
        for t in tasks_doc.get("tasks") or []:
            if str(t.get("id") or "").lower() == task_id.lower():
                risk_level = str(t.get("riskLevel") or "").upper()
                break
    return task_id, risk_level, tasks_doc


def _candidate_repair_task_ids(root: Path, task_id: str | None, tasks_doc: dict[str, Any]) -> list[str]:
    if task_id:
        return [task_id]
    runs_dir = root / telemetry.RUNS_REL
    if not runs_dir.is_dir():
        return []
    terminal_ids = {
        str(t.get("id") or "").lower()
        for t in (tasks_doc.get("tasks") or [])
        if str(t.get("status") or "") in task_ledger.TERMINAL_STATES
    }
    try:
        for done_id in task_ledger.load_done_ids(root, tasks_doc.get("tasks") or []):
            terminal_ids.add(done_id.lower())
    except (OSError, ValueError):
        pass

    candidates: list[str] = []
    for child in sorted(runs_dir.iterdir()):
        if not child.is_dir():
            continue
        if not (child / "repair-state.json").is_file():
            continue
        if child.name.lower() in terminal_ids:
            continue
        candidates.append(child.name)
    return candidates


def _is_escape_hatch_handoff_write(args: dict[str, Any], payload: dict[str, Any], root: Path) -> bool:
    raw = _extract_tool_path(args)
    if not raw:
        return False
    target = _resolve_tool_path(raw, payload, root)
    handoff = (root / ESCAPE_HATCH_HANDOFF_REL).resolve()
    return os.path.normcase(str(target)) == os.path.normcase(str(handoff))


def _has_output_redirection(tokens: list[str], *, value_flags: set[str]) -> bool:
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in value_flags:
            skip_next = True
            continue
        if any(tok.startswith(f"{vf}=") for vf in value_flags if vf.startswith("--")):
            continue
        if tok in {"2>&1", "1>&2"}:
            continue
        if re.match(r"^(?:[0-9]*>>?|&>>?)", tok):
            return True
    return False


def _extract_script_positionals(tokens: list[str], *, value_flags: set[str]) -> list[str]:
    pos: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in value_flags:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        pos.append(tok)
    return pos


def _is_escape_hatch_command(cmd_line: str, root: Path, payload: dict[str, Any]) -> bool:
    segs, parse_err = _split_segments_checked(cmd_line)
    if parse_err or not segs:
        return False

    cwd_raw = payload.get("cwd")
    cwd_base = Path(str(cwd_raw)) if isinstance(cwd_raw, str) and cwd_raw.strip() else root
    allowed_script_norm = {
        os.path.normcase(str((base / "scripts" / "harness" / name).resolve()))
        for base in (root, DEFAULT_ROOT)
        for name in ESCAPE_HATCH_HARNESS_SCRIPTS
    }

    for sep, raw_seg in segs:
        if sep == "|":
            return False
        seg = list(raw_seg)
        while seg and _is_env_assign(seg[0]):
            seg = seg[1:]
        if not seg:
            continue

        exe = _exe_name(seg[0])
        rest = seg[1:]

        if exe == "git":
            if _has_output_redirection(
                rest,
                value_flags={"-m", "--message", "-F", "--file", "-C", "-c", "--author", "--date"},
            ):
                return False
            for idx, tok in enumerate(rest):
                cfg_val = ""
                if tok == "-c" and idx + 1 < len(rest):
                    cfg_val = rest[idx + 1].lower()
                elif tok.startswith("-c") and len(tok) > 2:
                    cfg_val = tok[2:].lower()
                if cfg_val and cfg_val.startswith(ESCAPE_HATCH_BLOCKED_GIT_CONFIG_PREFIXES):
                    return False
            sub, sub_idx = _git_subcommand(rest)
            if sub not in ESCAPE_HATCH_GIT_SUBS:
                return False
            if sub == "add" and any(t in {"-p", "--patch", "-i", "--interactive"} for t in rest[sub_idx + 1 :]):
                return False
        elif exe in {"python", "python3", "py"}:
            idx = 0
            while idx < len(rest) and rest[idx] in PYTHON_SAFE_FLAGS:
                idx += 1
            if idx >= len(rest) or rest[idx].startswith("-"):
                return False
            raw_script = Path(rest[idx])
            resolved_script = raw_script.resolve() if raw_script.is_absolute() else (cwd_base / raw_script).resolve()
            if os.path.normcase(str(resolved_script)) not in allowed_script_norm:
                return False

            script_name = resolved_script.name.lower()
            script_args = rest[idx + 1 :]
            val_flags = {
                "--root",
                "--reason",
                "--note",
                "--error",
                "--signature",
                "--owner",
                "--commit",
                "--role",
                "--task",
                "--category",
                "--max-attempts",
                "--to",
            }
            if _has_output_redirection(script_args, value_flags=val_flags):
                return False
            pos = _extract_script_positionals(script_args, value_flags=val_flags)
            sub = pos[0].lower() if pos else ""

            if script_name == "task_ledger.py":
                if sub not in ESCAPE_HATCH_TASK_LEDGER_SUBS:
                    return False
                if sub == "transition":
                    if len(pos) < 3 or pos[2].upper() not in ESCAPE_HATCH_TRANSITION_STATES:
                        return False
            elif script_name == "telemetry.py":
                if sub not in ESCAPE_HATCH_TELEMETRY_SUBS:
                    return False
            elif script_name == "blueprint.py":
                if sub not in ESCAPE_HATCH_BLUEPRINT_SUBS:
                    return False
            else:
                return False
        else:
            return False

    return True


def handle_pre_tool(payload: dict[str, Any], root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    tool_call = payload.get("toolCall") or {}
    tname = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    if not isinstance(args, dict):
        return {"decision": "allow"}

    if tname == "run_command":
        reason = check_command_policy(
            str(args.get("CommandLine") or args.get("commandLine") or ""),
            root=root,
            payload=payload,
        )
        if reason:
            return {"decision": "deny", "reason": reason}
    elif tname == "call_mcp_tool":
        reason = check_mcp_policy(args, root)
        if reason:
            return {"decision": "deny", "reason": reason}
    elif tname in FILE_WRITE_TOOLS or tname in FILE_READ_TOOLS:
        reason = check_file_policy(tname, args, payload, root)
        if reason:
            return {"decision": "deny", "reason": reason}
        if tname in FILE_READ_TOOLS:
            guard_reason = check_huge_read_guard(args, payload, root)
            if guard_reason:
                return {"decision": "deny", "reason": guard_reason}
        if tname in FILE_WRITE_TOOLS:
            task_reason = check_active_task_write_policy(args, payload, root)
            if task_reason:
                return {"decision": "deny", "reason": task_reason}

    cfg = load_config(root)
    budget = cfg.get("budget") or {}
    warn_ctx = int(budget.get("warnCtxTokens", 150_000))
    warn_turns = int(budget.get("warnTurns", 38))
    critical_ctx = int(budget.get("criticalCtxTokens", 180_000))
    max_turns = int(budget.get("maxTurns", 45))
    max_repair = int(budget.get("maxRepairAttempts", 2))
    strict_unknown = bool(budget.get("strictUnknownBudget", False) or budget.get("failClosedOnUnknown", False))

    transcript_raw = payload.get("transcriptPath")
    transcript_path = Path(str(transcript_raw)) if transcript_raw else None
    task_id, risk_level, tasks_doc = _resolve_active_task_context(payload, root, transcript_path)

    breaker_reasons: list[str] = []

    if transcript_path is not None:
        b_info = telemetry.inspect_transcript_budget(
            transcript_path,
            warn_ctx=warn_ctx,
            warn_turns=warn_turns,
            critical_ctx=critical_ctx,
            max_turns=max_turns,
        )
        b_status = b_info["status"]
        if b_status == "UNKNOWN":
            print(
                f"[PreToolUse budget UNKNOWN] {b_info['reason']} "
                f"(task={task_id or 'none'}, risk={risk_level or 'unknown'}).",
                file=sys.stderr,
            )
            if strict_unknown:
                breaker_reasons.append(f"budget: UNKNOWN ({b_info['reason']})")
        elif b_status == "CRITICAL":
            print(
                f"[PreToolUse budget CRITICAL] ctx={b_info['ctx_tokens']:,}/{critical_ctx:,}, "
                f"turns={b_info['turns']}/{max_turns}. Handoff via .ai/handoff.md and git commit.",
                file=sys.stderr,
            )
            breaker_reasons.append(
                f"budget limit reached (ctx={b_info['ctx_tokens']:,}/{critical_ctx:,}, "
                f"turns={b_info['turns']}/{max_turns})"
            )
        elif b_status == "WARN":
            print(
                f"[PreToolUse budget WARN] ctx={b_info['ctx_tokens']:,}/{warn_ctx:,}, "
                f"turns={b_info['turns']}/{warn_turns}. Wrap up slice soon.",
                file=sys.stderr,
            )
    else:
        if strict_unknown:
            print("[PreToolUse budget UNKNOWN] transcriptPath omitted (strictUnknownBudget=true).", file=sys.stderr)
            breaker_reasons.append("budget: UNKNOWN (transcriptPath omitted)")
        elif risk_level in {"L2", "L3"}:
            print(
                f"[PreToolUse budget UNKNOWN] transcriptPath omitted for {risk_level} task '{task_id}'.",
                file=sys.stderr,
            )

    for cand_tid in _candidate_repair_task_ids(root, task_id, tasks_doc):
        try:
            rb = telemetry.inspect_repair_breaker(root, cand_tid, max_attempts=max_repair)
        except ValueError as exc:
            rb = {"tripped": True, "max_count": max_repair, "reason": str(exc)}
        if rb.get("tripped"):
            print(
                f"[PreToolUse repair CRITICAL] task={cand_tid} count={rb.get('max_count')}/{max_repair}: "
                f"{rb.get('reason')}. Handoff via .ai/handoff.md and git commit.",
                file=sys.stderr,
            )
            breaker_reasons.append(f"repair breaker tripped for {cand_tid}: {rb.get('reason')}")

    if breaker_reasons:
        summary_reason = "; ".join(breaker_reasons)
        if tname in FILE_READ_TOOLS:
            return {"decision": "allow"}
        if tname in FILE_WRITE_TOOLS:
            if _is_escape_hatch_handoff_write(args, payload, root):
                return {"decision": "allow"}
            return {
                "decision": "deny",
                "reason": (
                    f"Blocked by circuit breaker ({summary_reason}). "
                    "Escape hatch permits only .ai/handoff.md writes, safe reads, "
                    "git status/diff/add/commit, and task_ledger/telemetry/blueprint handoff commands."
                ),
            }
        if tname == "run_command":
            cmd_line = str(args.get("CommandLine") or args.get("commandLine") or "")
            if _is_escape_hatch_command(cmd_line, root, payload):
                return {"decision": "allow"}
            return {
                "decision": "deny",
                "reason": (
                    f"Blocked by circuit breaker ({summary_reason}). "
                    "Command not in handoff escape hatch (.ai/handoff.md, git status/diff/add/commit, "
                    "task_ledger/telemetry/blueprint)."
                ),
            }
        return {
            "decision": "deny",
            "reason": f"Blocked by circuit breaker ({summary_reason}): tool '{tname}' disabled in handoff-only mode.",
        }

    return {"decision": "allow"}


def handle_post_tool(payload: dict[str, Any], root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    if payload.get("error"):
        return {}
    tool_call = payload.get("toolCall") or {}
    if str(tool_call.get("name") or "") not in FILE_WRITE_TOOLS:
        return {}
    args = tool_call.get("args") or {}
    if not isinstance(args, dict):
        return {}
    raw = _extract_tool_path(args)
    if not raw:
        return {}
    target = _resolve_tool_path(raw, payload, root)
    if target.is_file() and target.suffix == ".py":
        try:
            compile(target.read_text(encoding="utf-8-sig"), str(target), "exec")
        except SyntaxError as exc:
            print(f"[PostToolUse python syntax] {target.name}:{exc.lineno}: {exc.msg}", file=sys.stderr)
    return {}


def handle_stop(payload: dict[str, Any], root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    tpath = payload.get("transcriptPath")
    cid = str(payload.get("conversationId") or "")
    if tpath and cid:
        telemetry.ingest_transcript(
            root,
            transcript_path=Path(str(tpath)),
            conversation_id=cid,
            model_hint=str(payload.get("modelName") or ""),
        )
    return {}


def handle_session_start(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    b = brief.build_startup_brief(root)
    dynamic_msg = (
        f"[harness brief] {b['branch']} @ {b['head']} | dirty={b['dirtyCount']} | "
        f"IN_PROGRESS={','.join(b['inProgress']) or 'none'} | "
        f"unlocked_TODO={','.join(b['unlockedTodo']) or 'none'} | "
        f"Run brief.py --task <ID> for scoped context."
    )
    try:
        atomic_write_text(
            root / ".cache" / "context" / "startup-brief.md",
            brief.format_startup_brief(b) + "\n",
        )
    except OSError:
        pass
    static_sys = (
        "[harness brief] Guardrails active. Read .cache/context/startup-brief.md "
        "or run `python scripts/harness/brief.py --task <ID>` for scoped task context."
    )
    return {
        "injectSteps": [
            {"systemMessage": {"systemMessage": static_sys}},
            {"userMessage": dynamic_msg},
        ]
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    event = args[0] if args else ""
    raw = ""
    try:
        if sys.stdin and not sys.stdin.isatty() and event != "session-start":
            raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except (OSError, ValueError):
        payload = {}

    if event == "session-start":
        out = handle_session_start(DEFAULT_ROOT)
    elif event == "pre-tool":
        out = handle_pre_tool(payload, DEFAULT_ROOT)
    elif event == "post-tool":
        out = handle_post_tool(payload, DEFAULT_ROOT)
    elif event == "stop":
        out = handle_stop(payload, DEFAULT_ROOT)
    else:
        out = {}

    print(json.dumps(out, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
