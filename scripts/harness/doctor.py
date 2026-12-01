"""Probe required core tools, optional OSS/toolchain binaries, and profile readiness."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import DEFAULT_ROOT, detect_manifests, load_config  # noqa: E402

REQUIRED = ("git", "python")
OPTIONAL_OSS = ("rg", "lefthook", "gitleaks", "semgrep", "repomix", "buf", "npx", "docker")
DOMAIN_TOOLS = ("pnpm", "uv", "ruff", "cargo", "cargo-deny", "go")

PROFILE_TOOLS: dict[str, tuple[str, ...]] = {
    "core": ("git", "python"),
    "devbox": (
        "git",
        "python",
        "rg",
        "lefthook",
        "gitleaks",
        "semgrep",
        "repomix",
        "buf",
        "pnpm",
        "uv",
        "ruff",
        "cargo",
        "cargo-deny",
        "go",
        "npx",
    ),
    "ci": ("git", "python", "rg", "gitleaks", "semgrep", "buf"),
    "full": (
        "git",
        "python",
        "rg",
        "lefthook",
        "gitleaks",
        "semgrep",
        "repomix",
        "buf",
        "npx",
        "docker",
        "pnpm",
        "uv",
        "ruff",
        "cargo",
        "cargo-deny",
        "go",
    ),
}

TOOL_FIX_HINTS: dict[str, str] = {
    "git": "Install Git (https://git-scm.com/) and ensure 'git' is on PATH.",
    "python": "Install Python 3.11+ and ensure 'python' is on PATH.",
    "rg": "Install ripgrep (winget install BurntSushi.ripgrep.MSVC / brew install ripgrep).",
    "lefthook": "Install lefthook (https://github.com/evilmartians/lefthook).",
    "gitleaks": "Install gitleaks (https://github.com/gitleaks/gitleaks).",
    "semgrep": "Install semgrep (uv tool install semgrep / pipx install semgrep).",
    "repomix": "Install repomix (npm install -g repomix or run via npx repomix).",
    "buf": "Install Buf CLI (https://buf.build/docs/installation).",
    "npx": "Install Node.js 22+ (includes npm/npx).",
    "docker": "Install Docker Desktop or Docker Engine.",
    "pnpm": "Install pnpm (corepack enable && corepack prepare pnpm@latest --activate).",
    "uv": "Install uv (https://docs.astral.sh/uv/getting-started/installation/).",
    "ruff": "Install ruff (uv tool install ruff / pipx install ruff).",
    "cargo": "Install Rust toolchain via rustup (https://rustup.rs/).",
    "cargo-deny": "Install cargo-deny (cargo install --locked cargo-deny).",
    "go": "Install Go 1.23+ (https://go.dev/dl/).",
}


def _probe_tool(name: str) -> str | None:
    found = shutil.which(name)
    if not found and name == "python" and sys.executable:
        return sys.executable
    return found


def _build_fix_hint(profile_name: str, missing: list[str], configured_hint: str = "", *, enabled: bool = True) -> str:
    if not missing:
        if not enabled and configured_hint:
            return configured_hint
        return f"All required tools for '{profile_name}' are available."
    tool_hints = [f"{t}: {TOOL_FIX_HINTS.get(t, f'Install {t} and add it to PATH.')}" for t in missing]
    if configured_hint:
        return f"{configured_hint} Missing -> {'; '.join(tool_hints)}"
    return "; ".join(tool_hints)


def inspect_environment(profile: str = "core", root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    if profile not in PROFILE_TOOLS:
        raise ValueError(f"Unknown doctor profile '{profile}'. Expected one of: {', '.join(PROFILE_TOOLS)}")

    cfg = load_config(root)
    cfg_profiles = cfg.get("profiles") or {}

    all_tool_names: list[str] = list(dict.fromkeys([*REQUIRED, *OPTIONAL_OSS, *DOMAIN_TOOLS, *PROFILE_TOOLS[profile]]))
    for pcfg in cfg_profiles.values():
        if isinstance(pcfg, dict):
            for t in pcfg.get("requiredTools") or []:
                if t and str(t) not in all_tool_names:
                    all_tool_names.append(str(t))

    tools = {name: _probe_tool(name) for name in all_tool_names}
    core = {name: tools.get(name) for name in REQUIRED}
    optional = {name: tools.get(name) for name in OPTIONAL_OSS}
    core_ready = all(bool(v) for v in core.values())

    profile_reports: dict[str, dict[str, Any]] = {}
    selected_req = list(PROFILE_TOOLS[profile])
    selected_missing = [t for t in selected_req if not tools.get(t)]
    profile_reports[profile] = {
        "enabled": True,
        "status": "enabled",
        "effective_status": "READY" if not selected_missing else "MISSING_TOOLS",
        "required_tools": selected_req,
        "missing": selected_missing,
        "fix_hint": _build_fix_hint(profile, selected_missing),
    }

    missing_required: list[str] = list(selected_missing)
    for pname, pcfg in cfg_profiles.items():
        if not isinstance(pcfg, dict):
            continue
        enabled = bool(pcfg.get("enabled", False))
        req_tools = [str(t) for t in (pcfg.get("requiredTools") or []) if t]
        missing = [t for t in req_tools if not tools.get(t)]
        disabled_status = str(pcfg.get("statusWhenDisabled") or "NOT_APPLICABLE")
        eff_status = ("READY" if not missing else "MISSING_TOOLS") if enabled else disabled_status
        fix_hint = _build_fix_hint(str(pname), missing, str(pcfg.get("fixHint") or ""), enabled=enabled)
        profile_reports[str(pname)] = {
            "enabled": enabled,
            "status": "enabled" if enabled else "disabled",
            "effective_status": eff_status,
            "required_tools": req_tools,
            "missing": missing,
            "fix_hint": fix_hint,
        }
        if enabled:
            for t in missing:
                if t not in missing_required:
                    missing_required.append(t)

    domains_status = detect_manifests(root, cfg)
    fix_hints = {t: TOOL_FIX_HINTS.get(t, f"Install '{t}' and add it to PATH.") for t in missing_required}

    return {
        "profile": profile,
        "coreReady": core_ready,
        "profileReady": len(missing_required) == 0,
        "core": core,
        "optional": optional,
        "tools": tools,
        "profiles": profile_reports,
        "domains": domains_status,
        "missingRequired": missing_required,
        "fixHints": fix_hints,
    }


def _format_report(rep: dict[str, Any], *, strict: bool) -> str:
    lines = [
        f"Core ready: {rep['coreReady']} | Profile: {rep['profile']} (ready={rep['profileReady']}, strict={strict})"
    ]
    for k, v in rep["core"].items():
        lines.append(f"  [CORE] {k:<10} -> {v or 'MISSING'}")
    for k, v in rep["optional"].items():
        lines.append(f"  [OSS ] {k:<10} -> {v or 'not installed (optional)'}")
    lines.append("Profiles:")
    for pname, pinfo in rep["profiles"].items():
        req_s = ", ".join(pinfo["required_tools"]) or "none"
        miss_s = ", ".join(pinfo["missing"]) or "none"
        lines.append(
            f"  [PROFILE] {pname:<15} status={pinfo['status']} ({pinfo['effective_status']}) "
            f"| required_tools=[{req_s}] | missing=[{miss_s}] | fix_hint={pinfo['fix_hint']}"
        )
    if rep["domains"]:
        lines.append("Domain manifests:")
        for dname, dinfo in rep["domains"].items():
            matched = ", ".join(dinfo["matched"]) or "none"
            state = "active" if dinfo["active"] else "inactive"
            lines.append(
                f"  [DOMAIN] {dname:<12} {state} (required={dinfo['required']}, timeout={dinfo['timeoutSeconds']}s) "
                f"| manifests={matched}"
            )
    if rep["missingRequired"]:
        lines.append(f"Missing required tools: {', '.join(rep['missingRequired'])}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=tuple(PROFILE_TOOLS.keys()), default="core")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero when required tools are missing")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    rep = inspect_environment(profile=args.profile, root=args.root)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(_format_report(rep, strict=args.strict))

    if args.strict:
        return 0 if rep["profileReady"] else 1
    return 0 if rep["coreReady"] else 1


if __name__ == "__main__":
    sys.exit(main())
