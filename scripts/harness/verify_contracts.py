"""Schema-first Protobuf contract verifier wrapping buf lint, breaking, and generate diff."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import DEFAULT_ROOT, git_has_head, run_git, run_logged_command  # noqa: E402

FIXTURE_CONTRACTS_DIR = Path("tests") / "fixtures" / "contracts" / "valid"
_OUT_LINE_RE = re.compile(r"^\s*out:\s*(.+?)\s*$")
_VERSION_LINE_RE = re.compile(r"^\s*version:\s*(\S+)\s*$")
_CLEAN_LINE_RE = re.compile(r"^\s*clean:\s*(true|false)\s*$", re.IGNORECASE)


def _norm_bytes_for_hash(raw: bytes) -> bytes:
    if b"\x00" not in raw:
        return raw.replace(b"\r\n", b"\n")
    return raw


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(_norm_bytes_for_hash(path.read_bytes())).hexdigest()


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _resolve_buf_bin(explicit: str | None) -> str | None:
    if explicit is not None:
        cleaned = explicit.strip()
        if not cleaned:
            return None
        cand = Path(cleaned)
        if cand.is_file():
            return str(cand)
        return shutil.which(cleaned)
    env_bin = os.environ.get("HARNESS_BUF_BIN", "").strip()
    if env_bin:
        cand = Path(env_bin)
        if cand.is_file():
            return str(cand)
        found = shutil.which(env_bin)
        if found:
            return found
    return shutil.which("buf")


def _parse_buf_yaml(path: Path) -> tuple[dict[str, Any], list[str]]:
    issues: list[str] = []
    if not path.is_file():
        return {}, [f"buf-yaml-missing: '{path.as_posix()}' does not exist"]
    text = path.read_text(encoding="utf-8-sig")
    version = ""
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        mv = _VERSION_LINE_RE.match(stripped)
        if mv:
            version = mv.group(1).strip("\"'")
            break
    if not version:
        issues.append(f"buf-yaml-invalid: missing 'version' in '{path.name}'")
    return {"version": version}, issues


def _parse_buf_gen_yaml(path: Path) -> tuple[dict[str, Any], list[str]]:
    issues: list[str] = []
    if not path.is_file():
        return {"version": "", "clean": False, "out_dirs": []}, [
            f"buf-gen-yaml-missing: '{path.as_posix()}' does not exist"
        ]
    text = path.read_text(encoding="utf-8-sig")
    version = ""
    clean = False
    out_dirs: list[str] = []

    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if not version:
            mv = _VERSION_LINE_RE.match(stripped)
            if mv:
                version = mv.group(1).strip("\"'")
                continue
        mc = _CLEAN_LINE_RE.match(stripped)
        if mc:
            clean = mc.group(1).lower() == "true"
            continue
        mo = _OUT_LINE_RE.match(stripped)
        if mo:
            raw_out = mo.group(1).strip().strip("\"'")
            norm_out = raw_out.replace("\\", "/").strip("/")
            pure = PurePosixPath(norm_out)
            if not norm_out or pure.is_absolute() or ".." in pure.parts:
                issues.append(f"buf-gen-invalid-out: unsafe output directory '{raw_out}'")
            elif norm_out not in out_dirs:
                out_dirs.append(norm_out)

    if not version:
        issues.append(f"buf-gen-invalid: missing 'version' in '{path.name}'")
    if not out_dirs:
        issues.append(f"buf-gen-invalid: no plugin 'out:' directories found in '{path.name}'")
    return {"version": version, "clean": clean, "out_dirs": out_dirs}, issues


def _snapshot_tree(base_dir: Path) -> dict[str, str]:
    if not base_dir.is_dir():
        return {}
    result: dict[str, str] = {}
    for p in sorted(base_dir.rglob("*")):
        if p.is_file():
            rel = p.relative_to(base_dir).as_posix()
            result[rel] = _sha256_file(p)
    return result


def _compare_generated_trees(
    expected_root: Path,
    actual_root: Path,
    out_dirs: list[str],
) -> dict[str, list[str]]:
    missing: list[str] = []
    extra: list[str] = []
    modified: list[str] = []

    for out_dir in out_dirs:
        exp_map = _snapshot_tree(expected_root / out_dir)
        act_map = _snapshot_tree(actual_root / out_dir)
        for rel in sorted(exp_map):
            full_rel = f"{out_dir}/{rel}"
            if rel not in act_map:
                missing.append(full_rel)
            elif act_map[rel] != exp_map[rel]:
                modified.append(full_rel)
        for rel in sorted(act_map):
            if rel not in exp_map:
                extra.append(f"{out_dir}/{rel}")

    return {"missing": missing, "extra": extra, "modified": modified}


def _git_head_has_protos(root: Path, contracts_rel: str, base_ref: str) -> tuple[bool, str]:
    if not git_has_head(root):
        return False, ""
    commit = run_git(root, "rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}").strip()
    if not commit:
        return False, ""
    args = ["git", "ls-tree", "-r", "-z", "--name-only", commit, "--"]
    if contracts_rel not in ("", "."):
        args.append(contracts_rel)
    try:
        raw = subprocess.check_output(args, cwd=root, stderr=subprocess.PIPE)
        paths = [p.decode("utf-8", errors="strict") for p in raw.split(b"\0") if p]
    except (OSError, subprocess.CalledProcessError):
        return False, ""
    if any(p.lower().endswith(".proto") for p in paths):
        return True, commit
    return False, commit


def _verify_fixture_offline(
    contracts_dir: Path,
    out_dirs: list[str],
    proto_files: list[str],
) -> tuple[dict[str, list[str]], list[str]]:
    """Verify fixture .proto files and golden-manifest.json when buf CLI is absent."""
    issues: list[str] = []
    diff: dict[str, list[str]] = {"missing": [], "extra": [], "modified": []}

    if not proto_files:
        issues.append("fixture-missing-protos: no .proto files found in contracts fixture")
        return diff, issues

    for rel_proto in proto_files:
        text = (contracts_dir / rel_proto).read_text(encoding="utf-8-sig")
        if 'syntax = "proto3";' not in text and "syntax = 'proto3';" not in text:
            issues.append(f"fixture-proto-invalid: '{rel_proto}' missing proto3 syntax declaration")
        if not re.search(r"(?m)^\s*package\s+[A-Za-z0-9_.]+\s*;", text):
            issues.append(f"fixture-proto-invalid: '{rel_proto}' missing package declaration")

    manifest_path = contracts_dir / "golden-manifest.json"
    if not manifest_path.is_file():
        issues.append("fixture-golden-manifest-missing: 'golden-manifest.json' not found")
        return diff, issues

    try:
        manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        issues.append(f"fixture-golden-manifest-invalid: {exc}")
        return diff, issues

    expected_files = manifest_doc.get("files")
    if not isinstance(expected_files, dict) or not expected_files:
        issues.append("fixture-golden-manifest-invalid: 'files' mapping missing or empty")
        return diff, issues

    actual_files: dict[str, str] = {}
    for p in sorted(contracts_dir.rglob("*")):
        if p.is_file() and p.name != "golden-manifest.json":
            rel = p.relative_to(contracts_dir).as_posix()
            actual_files[rel] = _sha256_file(p)

    for rel, exp_hash in sorted(expected_files.items()):
        if rel not in actual_files:
            diff["missing"].append(rel)
        elif actual_files[rel] != exp_hash:
            diff["modified"].append(rel)

    for rel in sorted(actual_files):
        if rel not in expected_files:
            if any(rel == d or rel.startswith(f"{d}/") for d in out_dirs) or rel.endswith(".proto"):
                diff["extra"].append(rel)

    if diff["missing"] or diff["modified"] or diff["extra"]:
        issues.append(
            "contract-fixture-drift: "
            f"missing={len(diff['missing'])}, modified={len(diff['modified'])}, extra={len(diff['extra'])}"
        )
    return diff, issues


def _run_buf_pipeline(
    resolved_root: Path,
    contracts_dir: Path,
    gen_cfg_path: Path,
    gen_base_dir: Path,
    out_dirs: list[str],
    buf_bin: str,
    *,
    mode: str,
    against: str | None,
    base_ref: str,
    skip_breaking: bool,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]], list[str], list[str]]:
    steps: dict[str, dict[str, Any]] = {}
    diff: dict[str, list[str]] = {"missing": [], "extra": [], "modified": []}
    issues: list[str] = []
    warnings: list[str] = []

    contracts_rel = _rel_posix(contracts_dir, gen_base_dir)
    gen_cfg_rel = _rel_posix(gen_cfg_path, gen_base_dir)

    # 1. buf lint
    lint_res = run_logged_command(
        [buf_bin, "lint"],
        contracts_dir,
        "contracts-buf-lint",
        tail_lines=40,
        timeout=120,
        log_root=resolved_root,
    )
    steps["lint"] = {
        "status": "PASS" if lint_res["ok"] else "FAIL",
        "returncode": lint_res["returncode"],
        "log_relpath": lint_res["log_relpath"],
    }
    if not lint_res["ok"]:
        hint = lint_res["tail"].splitlines()[-1] if lint_res["tail"] else "buf lint failed"
        issues.append(f"buf-lint-failed: {hint}")

    # 2. buf breaking
    eff_against = against
    if not skip_breaking and not eff_against and mode == "domain":
        has_base, _commit = _git_head_has_protos(resolved_root, _rel_posix(contracts_dir, resolved_root), base_ref)
        if has_base:
            c_rel_repo = _rel_posix(contracts_dir, resolved_root)
            subdir_part = f",subdir={c_rel_repo}" if c_rel_repo not in ("", ".") else ""
            eff_against = f".git#ref={base_ref}{subdir_part}"

    if skip_breaking:
        steps["breaking"] = {"status": "SKIPPED", "against": ""}
    elif not eff_against:
        steps["breaking"] = {"status": "SKIPPED_NO_BASELINE", "against": ""}
        warnings.append(f"no baseline .proto files in '{base_ref}'; buf breaking skipped")
    else:
        brk_res = run_logged_command(
            [buf_bin, "breaking", "--against", eff_against],
            contracts_dir,
            "contracts-buf-breaking",
            tail_lines=40,
            timeout=120,
            log_root=resolved_root,
        )
        steps["breaking"] = {
            "status": "PASS" if brk_res["ok"] else "FAIL",
            "against": eff_against,
            "returncode": brk_res["returncode"],
            "log_relpath": brk_res["log_relpath"],
        }
        if not brk_res["ok"]:
            hint = brk_res["tail"].splitlines()[-1] if brk_res["tail"] else "breaking change detected"
            issues.append(f"buf-breaking-failed: {hint}")

    # 3. buf generate into isolated temp dir & compare against checked-in generated directories
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_gen = Path(tmp_dir)
        target_arg = "." if contracts_rel in ("", ".") else contracts_rel
        gen_res = run_logged_command(
            [buf_bin, "generate", target_arg, "--template", gen_cfg_rel, "--output", str(tmp_gen)],
            gen_base_dir,
            "contracts-buf-generate",
            tail_lines=40,
            timeout=120,
            log_root=resolved_root,
        )
        if not gen_res["ok"]:
            hint = gen_res["tail"].splitlines()[-1] if gen_res["tail"] else "buf generate failed"
            issues.append(f"buf-generate-failed: {hint}")
            steps["generate"] = {
                "status": "FAIL",
                "returncode": gen_res["returncode"],
                "log_relpath": gen_res["log_relpath"],
            }
        else:
            diff = _compare_generated_trees(tmp_gen, gen_base_dir, out_dirs)
            has_drift = bool(diff["missing"] or diff["extra"] or diff["modified"])
            steps["generate"] = {
                "status": "FAIL" if has_drift else "PASS",
                "returncode": gen_res["returncode"],
                "log_relpath": gen_res["log_relpath"],
            }
            if has_drift:
                parts: list[str] = []
                if diff["missing"]:
                    parts.append(f"missing={', '.join(diff['missing'][:5])}")
                if diff["modified"]:
                    parts.append(f"modified={', '.join(diff['modified'][:5])}")
                if diff["extra"]:
                    parts.append(f"extra={', '.join(diff['extra'][:5])}")
                issues.append(f"contract-generate-drift: {'; '.join(parts)}")

    return steps, diff, issues, warnings


def _detect_domain_paths(
    resolved_root: Path,
    contracts_dir: Path | str | None,
    gen_config: Path | str | None,
    *,
    fixture: bool,
) -> tuple[str, Path | None, Path | None, Path]:
    if fixture:
        c_dir = (
            Path(contracts_dir)
            if contracts_dir is not None and Path(contracts_dir).is_absolute()
            else (resolved_root / contracts_dir if contracts_dir is not None else resolved_root / FIXTURE_CONTRACTS_DIR)
        )
        g_cfg = (
            Path(gen_config)
            if gen_config is not None and Path(gen_config).is_absolute()
            else (resolved_root / gen_config if gen_config is not None else c_dir / "buf.gen.yaml")
        )
        return "fixture", c_dir, g_cfg, c_dir

    if contracts_dir is not None:
        raw_c = Path(contracts_dir)
        c_dir = raw_c if raw_c.is_absolute() else (resolved_root / raw_c)
    elif (resolved_root / "protocols" / "buf.yaml").is_file():
        c_dir = resolved_root / "protocols"
    elif (resolved_root / "buf.yaml").is_file():
        c_dir = resolved_root
    else:
        return "domain", None, None, resolved_root

    if gen_config is not None:
        raw_g = Path(gen_config)
        g_cfg = raw_g if raw_g.is_absolute() else (resolved_root / raw_g)
    elif (resolved_root / "protocols" / "buf.gen.yaml").is_file():
        g_cfg = resolved_root / "protocols" / "buf.gen.yaml"
    else:
        g_cfg = resolved_root / "buf.gen.yaml"
    return "domain", c_dir, g_cfg, resolved_root


def verify_contracts(
    root: Path = DEFAULT_ROOT,
    *,
    contracts_dir: Path | str | None = None,
    gen_config: Path | str | None = None,
    against: str | None = None,
    base_ref: str = "HEAD",
    buf_bin: str | None = None,
    fixture: bool = False,
    strict_env: bool = False,
    skip_breaking: bool = False,
) -> dict[str, Any]:
    """Verify Protobuf lint, breaking compatibility, and generated output consistency."""
    t0 = time.monotonic()
    resolved_root = Path(root).resolve()
    mode, c_dir, g_cfg, gen_base_dir = _detect_domain_paths(
        resolved_root,
        contracts_dir,
        gen_config,
        fixture=fixture,
    )

    if c_dir is None or g_cfg is None:
        return {
            "ok": True,
            "status": "NOT_APPLICABLE",
            "mode": mode,
            "buf_installed": _resolve_buf_bin(buf_bin) is not None,
            "environment_dependency": "",
            "contracts_dir": "",
            "gen_config": "",
            "proto_files": [],
            "out_dirs": [],
            "steps": {},
            "generate_diff": {"missing": [], "extra": [], "modified": []},
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
            "issues": [],
            "warnings": ["no buf.yaml manifest present; contracts domain inactive"],
        }

    issues: list[str] = []
    warnings: list[str] = []
    steps: dict[str, dict[str, Any]] = {}
    diff: dict[str, list[str]] = {"missing": [], "extra": [], "modified": []}

    c_rel = _rel_posix(c_dir, resolved_root)
    g_rel = _rel_posix(g_cfg, resolved_root)

    if not c_dir.is_dir():
        issues.append(f"contracts-dir-missing: '{c_rel}' does not exist")
        return {
            "ok": False,
            "status": "FAIL",
            "mode": mode,
            "buf_installed": False,
            "environment_dependency": "",
            "contracts_dir": c_rel,
            "gen_config": g_rel,
            "proto_files": [],
            "out_dirs": [],
            "steps": steps,
            "generate_diff": diff,
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
            "issues": issues,
            "warnings": warnings,
        }

    _buf_cfg, buf_yaml_issues = _parse_buf_yaml(c_dir / "buf.yaml")
    gen_cfg, gen_yaml_issues = _parse_buf_gen_yaml(g_cfg)
    issues.extend(buf_yaml_issues)
    issues.extend(gen_yaml_issues)
    out_dirs = list(gen_cfg["out_dirs"])

    proto_files = sorted(p.relative_to(c_dir).as_posix() for p in c_dir.rglob("*.proto") if p.is_file())
    resolved_buf = _resolve_buf_bin(buf_bin)
    buf_installed = resolved_buf is not None
    env_dep = ""

    if not buf_installed:
        if mode == "domain" or strict_env:
            env_dep = "missing:buf"
            issues.append(
                "buf-missing: 'buf' CLI is not installed while contracts domain is active. "
                "Install Buf CLI (https://buf.build/docs/installation)."
            )
        else:
            env_dep = "buf_cli_missing: ran fixture structural & golden-manifest verification; live buf skipped"
            warnings.append(
                "environment-dependency: 'buf' CLI not installed; ran fixture structural & golden-manifest check only"
            )
            if not issues:
                diff, fix_issues = _verify_fixture_offline(c_dir, out_dirs, proto_files)
                issues.extend(fix_issues)
                steps["fixture_golden"] = {"status": "FAIL" if fix_issues else "PASS"}
    elif not issues:
        if not proto_files:
            if mode == "fixture":
                issues.append("fixture-missing-protos: no .proto files found in fixture")
            else:
                warnings.append(f"no .proto files under '{c_rel}'; buf lint/breaking/generate skipped")
                steps["lint"] = {"status": "SKIPPED_NO_PROTOS"}
                steps["breaking"] = {"status": "SKIPPED_NO_PROTOS"}
                steps["generate"] = {"status": "SKIPPED_NO_PROTOS"}
        else:
            steps, diff, run_issues, run_warnings = _run_buf_pipeline(
                resolved_root,
                c_dir,
                g_cfg,
                gen_base_dir,
                out_dirs,
                resolved_buf,
                mode=mode,
                against=against,
                base_ref=base_ref,
                skip_breaking=skip_breaking,
            )
            issues.extend(run_issues)
            warnings.extend(run_warnings)

    ok = len(issues) == 0
    return {
        "ok": ok,
        "status": "PASS" if ok else "FAIL",
        "mode": mode,
        "buf_installed": buf_installed,
        "environment_dependency": env_dep,
        "contracts_dir": c_rel,
        "gen_config": g_rel,
        "proto_files": proto_files,
        "out_dirs": out_dirs,
        "steps": steps,
        "generate_diff": diff,
        "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        "issues": issues,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--contracts-dir", default=None, help="Directory containing buf.yaml and .proto files")
    parser.add_argument("--gen-config", default=None, help="Path to buf.gen.yaml")
    parser.add_argument("--against", default=None, help="Explicit buf breaking --against target")
    parser.add_argument("--base-ref", default="HEAD", help="Git ref for buf breaking baseline")
    parser.add_argument("--buf-bin", default=None, help="Explicit path to buf executable")
    parser.add_argument("--fixture", action="store_true", help="Verify built-in tests/fixtures/contracts/valid")
    parser.add_argument("--strict-env", action="store_true", help="Fail even in fixture mode when buf CLI is missing")
    parser.add_argument("--skip-breaking", action="store_true", help="Skip buf breaking check")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    rep = verify_contracts(
        root=args.root,
        contracts_dir=args.contracts_dir,
        gen_config=args.gen_config,
        against=args.against,
        base_ref=args.base_ref,
        buf_bin=args.buf_bin,
        fixture=args.fixture,
        strict_env=args.strict_env,
        skip_breaking=args.skip_breaking,
    )
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(
            f"[verify_contracts] status={rep['status']} mode={rep['mode']} "
            f"buf_installed={rep['buf_installed']} protos={len(rep['proto_files'])} "
            f"({rep['duration_ms']}ms)"
        )
        if rep["environment_dependency"]:
            print(f"  ENV: {rep['environment_dependency']}")
        for warn in rep["warnings"]:
            print(f"  WARN: {warn}")
        for issue in rep["issues"]:
            print(f"  FAIL: {issue}")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
