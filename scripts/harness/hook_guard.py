"""Lifecycle hook guardrails: workspace boundary, command policy, O(1) context circuit breaker, and stop telemetry."""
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
import telemetry  # noqa: E402
from harness_common import DEFAULT_ROOT, load_config  # noqa: E402

FILE_WRITE_TOOLS = {"edit_file", "write_file", "replace_file_content", "multi_replace_file_content"}
FILE_READ_TOOLS = {"read_file", "view_file"}
SENSITIVE_PARTS = (".ssh", ".aws", ".gnupg", ".kube", ".gemini\\config")


def _split_segments(cmd: str) -> list[list[str]]:
    segments: list[list[str]] = []
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < len(cmd):
                buf.append(cmd[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch in (";", "\n", "\r", "&", "|"):
            if buf:
                tokens.append("".join(buf))
                buf.clear()
            if tokens:
                segments.append(list(tokens))
                tokens.clear()
            if ch in ("&", "|") and i + 1 < len(cmd) and cmd[i + 1] == ch:
                i += 1
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf.clear()
        else:
            buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    if tokens:
        segments.append(tokens)
    return segments


def _exe_name(tok: str) -> str:
    name = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for sfx in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(sfx):
            return name[: -len(sfx)]
    return name


def check_command_policy(cmd_line: str) -> str | None:
    for seg in _split_segments(cmd_line):
        while seg and "=" in seg[0] and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[0]):
            seg = seg[1:]
        if not seg:
            continue
        exe = _exe_name(seg[0])
        rest = seg[1:]
        if exe == "git" and rest:
            sub = next((t.lower() for t in rest if not t.startswith("-")), "")
            if sub == "push":
                return "Blocked: git push requires explicit human action."
            if sub == "add" and any(t in {"-A", "--all", ".", "./", ".\\"} for t in rest):
                return "Blocked: stage exact file paths instead of git add -A or '.'."
        elif exe in {"npm", "pnpm", "yarn"}:
            lower = [t.lower() for t in rest]
            if any(op in lower for op in ("install", "add", "i")) and ("-g" in lower or "--global" in lower):
                return "Blocked: global package installation is prohibited."
        elif exe in {"pip", "pip3"} and rest and rest[0].lower() == "install":
            return "Blocked: install Python dependencies inside project venv/uv lockfile, not global pip."
    return None


def _is_within(target: Path, base: Path) -> bool:
    try:
        return target.resolve().is_relative_to(base.resolve())
    except OSError:
        return False


def check_file_policy(tool_name: str, args: dict[str, Any], payload: dict[str, Any], root: Path) -> str | None:
    raw = args.get("Path") or args.get("path") or args.get("TargetFile") or args.get("AbsolutePath")
    if not raw or not isinstance(raw, str):
        return None
    target = Path(os.path.expanduser(raw))
    if not target.is_absolute():
        target = Path(payload.get("cwd") or root) / target
    target = target.resolve()
    norm = str(target).replace("/", "\\").lower()

    for part in SENSITIVE_PARTS:
        if f"\\{part}\\" in norm or norm.endswith(f"\\{part}"):
            return f"Blocked: access to sensitive path '{part}' is prohibited."

    name_lower = target.name.lower()
    if (name_lower == ".env" or name_lower.startswith(".env.")) and name_lower != ".env.example":
        return f"Blocked: reading or writing '{target.name}' is prohibited by protectedPaths."

    workspaces = [Path(w) for w in payload.get("workspacePaths") or [root]]
    if any(_is_within(target, ws) for ws in workspaces):
        return None

    artifact_dir = payload.get("artifactDirectoryPath")
    if artifact_dir and _is_within(target, Path(artifact_dir)):
        return None

    return f"Blocked: path escapes workspace boundary ({target})."


def handle_pre_tool(payload: dict[str, Any], root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    tool_call = payload.get("toolCall") or {}
    tname = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    if not isinstance(args, dict):
        return {"decision": "allow"}

    if tname == "run_command":
        reason = check_command_policy(str(args.get("CommandLine") or args.get("commandLine") or ""))
        if reason:
            return {"decision": "deny", "reason": reason}
    elif tname in FILE_WRITE_TOOLS or tname in FILE_READ_TOOLS:
        reason = check_file_policy(tname, args, payload, root)
        if reason:
            return {"decision": "deny", "reason": reason}
        if tname in FILE_READ_TOOLS:
            cfg = load_config(root)
            raw = str(args.get("Path") or args.get("path") or args.get("TargetFile") or "")
            norm = raw.replace("\\", "/")
            if any(p in norm for p in (cfg.get("hugeReadGuard") or [])):
                start = int(args.get("StartLine") or 1)
                end = args.get("EndLine")
                if end is None or (int(end) - start) > 250:
                    print("[PreToolUse advisory] Large archive/generated path; prefer rg -n + narrow line range.", file=sys.stderr)

    transcript_raw = payload.get("transcriptPath")
    if transcript_raw:
        cfg = load_config(root)
        budget = cfg.get("budget") or {}
        step, ctx = telemetry.tail_transcript_budget(Path(str(transcript_raw)))
        if ctx >= int(budget.get("criticalCtxTokens", 300_000)):
            print(f"[PreToolUse budget CRITICAL] ctx={ctx:,} (step {step}). Handoff/commit and start fresh session.", file=sys.stderr)
        elif ctx >= int(budget.get("warnCtxTokens", 180_000)) or step >= int(budget.get("maxTurns", 45)):
            print(f"[PreToolUse budget WARN] ctx={ctx:,}, step={step}. Wrap up slice soon.", file=sys.stderr)

    return {"decision": "allow"}


def handle_post_tool(payload: dict[str, Any], root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    if payload.get("error"):
        return {}
    tool_call = payload.get("toolCall") or {}
    if str(tool_call.get("name") or "") not in FILE_WRITE_TOOLS:
        return {}
    args = tool_call.get("args") or {}
    raw = args.get("Path") or args.get("path") or args.get("TargetFile") or ""
    if not raw or not isinstance(raw, str):
        return {}
    target = Path(raw) if Path(raw).is_absolute() else (root / raw)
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
    msg = (
        f"[harness brief] {b['branch']} @ {b['head']} | dirty={b['dirtyCount']} | "
        f"IN_PROGRESS={','.join(b['inProgress']) or 'none'} | "
        f"unlocked_TODO={','.join(b['unlockedTodo']) or 'none'} | "
        f"Run brief.py --task <ID> for scoped context."
    )
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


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
