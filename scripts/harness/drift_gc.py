"""Local on-demand deterministic Drift GC scanner and L1 debt-slice proposal generator."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tomllib
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import task_ledger
from harness_common import DEFAULT_ROOT, acquire_lock, load_config

LEGACY_BASELINE_REL = Path(".ai") / "legacy-baseline.json"
IGNORED_DIRS = frozenset({
    ".git",
    ".cache",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
})
SKIP_SCAN_PREFIXES = ("tests/fixtures/",)
JS_TS_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
UI_LAYER_PREFIXES = ("apps/", "packages/ui/", "src/")
BACKEND_PREFIXES = ("services/", "crates/", "cmd/", "internal/")
HOME_PATH_PREFIXES = ("apps/", "packages/", "crates/", "services/", "tests/e2e/")

_JS_NAMED_IMPORT_RE = re.compile(
    r"^\s*import\s+(?:type\s+)?\{(?P<names>[^}]+)\}\s+from\s+['\"](?P<mod>[^'\"]+)['\"]\s*;?",
    re.MULTILINE,
)
_JS_IMPORT_FROM_RE = re.compile(r"(?:from|import)\s*\(?\s*['\"](?P<mod>[^'\"]+)['\"]")
_JS_REQUIRE_RE = re.compile(r"\brequire\s*\(\s*['\"](?P<mod>[^'\"]+)['\"]\s*\)")
_JS_FS_IMPORT_RE = re.compile(r"""(?:from\s+|require\s*\(\s*)['"](?:node:)?(?:fs|child_process)(?:/[^'"]*)?['"]""")
_UI_DEVICE_RE = re.compile(r"\bnavigator\.mediaDevices\.getUserMedia\s*\(")
_HOME_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/|/home/)[A-Za-z0-9._-]+")
_SECRET_RE = re.compile(
    r"(?:-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    r"|\bsk-(?:live|proj)-[A-Za-z0-9_-]{12,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{16,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b)"
)
_RUST_CRATE_USE_RE = re.compile(r"\b(?:use|extern\s+crate)\s+([A-Za-z_][A-Za-z0-9_]*)|\b([A-Za-z_][A-Za-z0-9_]*)::")
_GO_IMPORT_RE = re.compile(r'"([^"\s]+)"')
_SIG_FILE_COLON_RE = re.compile(r"^(?P<file>[A-Za-z0-9_./\\-]+\.[A-Za-z0-9]+)(?::\d+|\(\d+,\s*\d+\)|:)")
_TWO_SEG_CONTAINERS = frozenset({"apps", "packages", "services", "crates", "scripts", "db", "tests"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _norm_rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _is_test_file(rel: str) -> bool:
    pure = PurePosixPath(rel)
    name = pure.name.lower()
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith(("_test.py", "_test.go", "_test.rs")) or ".test." in name or ".spec." in name:
        return True
    return any(part.lower() in {"tests", "__tests__", "test"} for part in pure.parts[:-1])


def _iter_repo_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        dp = Path(dirpath)
        for fname in sorted(filenames):
            fpath = dp / fname
            rel = _norm_rel(fpath, root)
            if rel.startswith(SKIP_SCAN_PREFIXES):
                continue
            files.append(fpath)
    return files


def infer_module(rel_path: str, config: dict[str, Any] | None = None) -> str:
    """Map a repo-relative path to a deterministic module boundary prefix."""
    norm = str(rel_path or "").replace("\\", "/").lstrip("./")
    if not norm or "/" not in norm:
        return "root"
    parts = [p for p in norm.split("/") if p]
    if len(parts) >= 2 and parts[0] in _TWO_SEG_CONTAINERS:
        return f"{parts[0]}/{parts[1]}/"
    if parts[0]:
        return f"{parts[0]}/"
    return "root"


def _module_for_domain(domain_name: str, config: dict[str, Any]) -> str:
    dcfg = (config.get("domains") or {}).get(domain_name)
    if isinstance(dcfg, dict):
        prefixes = [str(p) for p in (dcfg.get("prefixes") or []) if p]
        if prefixes:
            return infer_module(prefixes[0] + "index", config)
    return "root"


def _strip_js_comments_and_strings(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = text.find("\n", i)
            i = n if end == -1 else end + 1
            out.append("\n")
        elif ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
        elif ch in {"'", '"', "`"}:
            q = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            out.append(" ")
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_py_all(tree: ast.Module) -> set[str]:
    exported: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            exported.add(elt.value)
    return exported


def _collect_py_used_names(tree: ast.AST) -> set[str]:
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used.add(node.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # Capture forward-reference string type hints such as "MyType".
            for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", node.value):
                used.add(tok)
    return used


def _find_unreachable_stmts(stmts: list[ast.stmt]) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    terminated = False
    for stmt in stmts:
        if terminated:
            hits.append((int(getattr(stmt, "lineno", 0) or 0), type(stmt).__name__))
            break
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            terminated = True
            continue
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list) and sub:
                hits.extend(_find_unreachable_stmts(sub))
        if isinstance(stmt, ast.Try):
            for handler in stmt.handlers:
                hits.extend(_find_unreachable_stmts(handler.body))
    return hits


def _scan_python_dead_code(fpath: Path, rel: str, config: dict[str, Any], errors: list[str]) -> list[dict[str, Any]]:
    try:
        src = fpath.read_text(encoding="utf-8-sig")
        tree = ast.parse(src, filename=rel)
    except (OSError, SyntaxError, ValueError) as exc:
        errors.append(f"python-parse-error ({rel}): {exc}")
        return []

    findings: list[dict[str, Any]] = []
    module = infer_module(rel, config)
    lines = src.splitlines()
    exported = _extract_py_all(tree)
    used_names = _collect_py_used_names(tree)
    is_init = PurePosixPath(rel).name == "__init__.py"

    if not is_init:
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                    continue
                lineno = int(getattr(node, "lineno", 0) or 0)
                line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                if "noqa" in line_txt:
                    continue
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    if bound.startswith("_") or bound in exported:
                        continue
                    if bound not in used_names:
                        findings.append({
                            "category": "dead_code",
                            "kind": "unused_import",
                            "module": module,
                            "file": rel,
                            "line": lineno,
                            "symbol": bound,
                            "summary": f"Unused Python import '{bound}' in {rel}:{lineno}",
                        })

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for lineno, stmt_kind in _find_unreachable_stmts(node.body):
                findings.append({
                    "category": "dead_code",
                    "kind": "unreachable_code",
                    "module": module,
                    "file": rel,
                    "line": lineno,
                    "symbol": node.name,
                    "summary": f"Unreachable {stmt_kind} in {node.name}() at {rel}:{lineno}",
                })

    return findings


def _scan_js_dead_code(fpath: Path, rel: str, config: dict[str, Any], errors: list[str]) -> list[dict[str, Any]]:
    if rel.endswith(".d.ts"):
        return []
    try:
        src = fpath.read_text(encoding="utf-8-sig")
    except OSError as exc:
        errors.append(f"js-read-error ({rel}): {exc}")
        return []

    findings: list[dict[str, Any]] = []
    module = infer_module(rel, config)
    imported: list[tuple[str, int]] = []

    line_offsets: list[int] = [0]
    for ln in src.splitlines(keepends=True):
        line_offsets.append(line_offsets[-1] + len(ln))

    def offset_to_line(off: int) -> int:
        for idx, start in enumerate(line_offsets, start=1):
            if idx < len(line_offsets) and line_offsets[idx] > off:
                return idx
        return max(1, len(line_offsets) - 1)

    spans_to_blank: list[tuple[int, int]] = []
    for m in _JS_NAMED_IMPORT_RE.finditer(src):
        lineno = offset_to_line(m.start())
        spans_to_blank.append((m.start(), m.end()))
        for raw_spec in m.group("names").split(","):
            spec = raw_spec.strip()
            if not spec:
                continue
            if spec.startswith("type "):
                spec = spec[5:].strip()
            parts = re.split(r"\s+as\s+", spec)
            local_name = parts[-1].strip()
            if local_name and not local_name.startswith("_"):
                imported.append((local_name, lineno))

    if not imported:
        return []

    buf = list(src)
    for st, en in spans_to_blank:
        for idx in range(st, en):
            if buf[idx] != "\n":
                buf[idx] = " "
    body_clean = _strip_js_comments_and_strings("".join(buf))
    for name, lineno in imported:
        if not re.search(rf"\b{re.escape(name)}\b", body_clean):
            findings.append({
                "category": "dead_code",
                "kind": "unused_import",
                "module": module,
                "file": rel,
                "line": lineno,
                "symbol": name,
                "summary": f"Unused JS/TS import '{name}' in {rel}:{lineno}",
            })
    return findings


def _scan_unused_deps(root: Path, repo_files: list[Path], config: dict[str, Any], errors: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    rel_map = {_norm_rel(p, root): p for p in repo_files}

    # 1. package.json
    js_texts: list[str] = []
    for rel, fp in rel_map.items():
        if PurePosixPath(rel).suffix.lower() in JS_TS_SUFFIXES:
            try:
                js_texts.append(fp.read_text(encoding="utf-8-sig", errors="replace"))
            except OSError:
                pass
    if js_texts:
        imported_js_pkgs: set[str] = set()
        for txt in js_texts:
            for m in _JS_IMPORT_FROM_RE.finditer(txt):
                mod = m.group("mod")
                if not mod.startswith((".", "/")):
                    parts = mod.split("/")
                    pkg = "/".join(parts[:2]) if mod.startswith("@") and len(parts) >= 2 else parts[0]
                    imported_js_pkgs.add(pkg)
            for m in _JS_REQUIRE_RE.finditer(txt):
                mod = m.group("mod")
                if not mod.startswith((".", "/")):
                    parts = mod.split("/")
                    pkg = "/".join(parts[:2]) if mod.startswith("@") and len(parts) >= 2 else parts[0]
                    imported_js_pkgs.add(pkg)

        for rel, fp in rel_map.items():
            if PurePosixPath(rel).name != "package.json":
                continue
            try:
                pkg_doc = json.loads(fp.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError) as exc:
                errors.append(f"package-json-error ({rel}): {exc}")
                continue
            if not isinstance(pkg_doc, dict):
                continue
            deps = pkg_doc.get("dependencies")
            scripts_blob = json.dumps(pkg_doc.get("scripts") or {}, ensure_ascii=False)
            if isinstance(deps, dict):
                for dep_name in sorted(deps.keys()):
                    if dep_name.startswith("@types/"):
                        continue
                    if dep_name not in imported_js_pkgs and dep_name not in scripts_blob:
                        findings.append({
                            "category": "unused_deps",
                            "kind": "unused_npm_dependency",
                            "module": infer_module(rel, config),
                            "file": rel,
                            "line": 1,
                            "symbol": dep_name,
                            "summary": f"Unused dependency '{dep_name}' in {rel}",
                        })

    # 2. pyproject.toml
    py_texts = []
    for rel, fp in rel_map.items():
        if PurePosixPath(rel).suffix.lower() == ".py" and not rel.startswith("scripts/harness/"):
            try:
                py_texts.append(fp.read_text(encoding="utf-8-sig", errors="replace"))
            except OSError:
                pass
    py_imported: set[str] = set()
    for txt in py_texts:
        try:
            tree = ast.parse(txt)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for al in node.names:
                    py_imported.add(al.name.split(".", 1)[0].lower().replace("-", "_"))
            elif isinstance(node, ast.ImportFrom) and node.module:
                py_imported.add(node.module.split(".", 1)[0].lower().replace("-", "_"))

    for rel, fp in rel_map.items():
        if PurePosixPath(rel).name != "pyproject.toml":
            continue
        try:
            py_doc = tomllib.loads(fp.read_text(encoding="utf-8-sig"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"pyproject-toml-error ({rel}): {exc}")
            continue
        proj = py_doc.get("project") if isinstance(py_doc, dict) else None
        raw_deps = proj.get("dependencies") if isinstance(proj, dict) else None
        if isinstance(raw_deps, list) and raw_deps:
            for spec in raw_deps:
                if not isinstance(spec, str):
                    continue
                raw_name = re.split(r"[<>=!~;\[\s]", spec, maxsplit=1)[0].strip()
                norm_name = raw_name.lower().replace("-", "_")
                if norm_name and norm_name not in py_imported:
                    findings.append({
                        "category": "unused_deps",
                        "kind": "unused_python_dependency",
                        "module": infer_module(rel, config),
                        "file": rel,
                        "line": 1,
                        "symbol": raw_name,
                        "summary": f"Unused Python dependency '{raw_name}' in {rel}",
                    })

    # 3. Cargo.toml
    rs_files = [fp for rel, fp in rel_map.items() if PurePosixPath(rel).suffix.lower() == ".rs"]
    if rs_files:
        rs_crates: set[str] = set()
        for fp in rs_files:
            try:
                txt = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            for m in _RUST_CRATE_USE_RE.finditer(txt):
                crate = m.group(1) or m.group(2)
                if crate:
                    rs_crates.add(crate.lower())
        for rel, fp in rel_map.items():
            if PurePosixPath(rel).name != "Cargo.toml":
                continue
            try:
                cargo_doc = tomllib.loads(fp.read_text(encoding="utf-8-sig"))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                errors.append(f"cargo-toml-error ({rel}): {exc}")
                continue
            deps = cargo_doc.get("dependencies") if isinstance(cargo_doc, dict) else None
            if isinstance(deps, dict):
                for crate_name in sorted(deps.keys()):
                    norm_crate = crate_name.lower().replace("-", "_")
                    if norm_crate not in rs_crates:
                        findings.append({
                            "category": "unused_deps",
                            "kind": "unused_rust_dependency",
                            "module": infer_module(rel, config),
                            "file": rel,
                            "line": 1,
                            "symbol": crate_name,
                            "summary": f"Unused Rust dependency '{crate_name}' in {rel}",
                        })

    # 4. go.mod
    go_files = [fp for rel, fp in rel_map.items() if PurePosixPath(rel).suffix.lower() == ".go"]
    if go_files:
        go_imports: set[str] = set()
        for fp in go_files:
            try:
                txt = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            for m in _GO_IMPORT_RE.finditer(txt):
                go_imports.add(m.group(1))
        for rel, fp in rel_map.items():
            if PurePosixPath(rel).name != "go.mod":
                continue
            try:
                lines = fp.read_text(encoding="utf-8-sig").splitlines()
            except OSError as exc:
                errors.append(f"go-mod-error ({rel}): {exc}")
                continue
            in_require = False
            for idx, ln in enumerate(lines, start=1):
                s = ln.strip()
                if s.startswith("require ("):
                    in_require = True
                    continue
                if in_require and s == ")":
                    in_require = False
                    continue
                if "// indirect" in s:
                    continue
                mod_cand = ""
                if in_require and s and not s.startswith("//"):
                    mod_cand = s.split()[0]
                elif s.startswith("require ") and "(" not in s:
                    parts = s.split()
                    if len(parts) >= 2:
                        mod_cand = parts[1]
                if mod_cand and not any(imp == mod_cand or imp.startswith(mod_cand + "/") for imp in go_imports):
                    findings.append({
                        "category": "unused_deps",
                        "kind": "unused_go_dependency",
                        "module": infer_module(rel, config),
                        "file": rel,
                        "line": idx,
                        "symbol": mod_cand,
                        "summary": f"Unused Go dependency '{mod_cand}' in {rel}:{idx}",
                    })

    return findings


def _scan_legacy_baseline(root: Path, config: dict[str, Any], errors: list[str]) -> list[dict[str, Any]]:
    bpath = root / LEGACY_BASELINE_REL
    if not bpath.is_file():
        return []
    try:
        doc = json.loads(bpath.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        errors.append(f"legacy-baseline-error ({LEGACY_BASELINE_REL.as_posix()}): {exc}")
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("checks"), dict):
        errors.append(f"legacy-baseline-error ({LEGACY_BASELINE_REL.as_posix()}): invalid schema, expected 'checks' object")
        return []

    findings: list[dict[str, Any]] = []
    for check_key, entry in sorted(doc["checks"].items()):
        if not isinstance(entry, dict):
            errors.append(f"legacy-baseline-error: invalid check entry '{check_key}'")
            continue
        sigs = [str(s) for s in (entry.get("signatures") or []) if str(s).strip()]
        count = int(entry.get("count") or len(sigs) or 0)
        if count <= 0 and not sigs:
            continue

        domain_name = str(check_key).split(":", 1)[0]
        by_module: dict[str, list[str]] = defaultdict(list)
        if sigs:
            for sig in sigs:
                m = _SIG_FILE_COLON_RE.match(sig.strip())
                if m:
                    f_rel = m.group("file").replace("\\", "/").lstrip("./")
                    mod = infer_module(f_rel, config)
                else:
                    mod = _module_for_domain(domain_name, config)
                by_module[mod].append(sig)
        else:
            mod = _module_for_domain(domain_name, config)
            by_module[mod] = [f"{check_key} ({count} baseline issue(s))"]

        for mod, mod_sigs in sorted(by_module.items()):
            findings.append({
                "category": "legacy_debt",
                "kind": "legacy_baseline_debt",
                "module": mod,
                "file": LEGACY_BASELINE_REL.as_posix(),
                "line": 1,
                "symbol": str(check_key),
                "count": len(mod_sigs) if sigs else count,
                "signatures": mod_sigs[:10],
                "summary": f"Legacy debt in {mod} from '{check_key}' ({len(mod_sigs) if sigs else count} item(s))",
            })
    return findings


def _scan_boundary_violations(root: Path, repo_files: list[Path], config: dict[str, Any], errors: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    # 1. Hot-doc budget caps
    for rel_doc, caps in (config.get("hotDocCaps") or {}).items():
        dpath = root / rel_doc
        if not dpath.is_file():
            continue
        try:
            raw = dpath.read_bytes()
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        n_lines = len(text.splitlines())
        n_bytes = len(raw)
        max_l = caps.get("maxLines")
        max_b = caps.get("maxBytes")
        if (isinstance(max_l, int) and n_lines > max_l) or (isinstance(max_b, int) and n_bytes > max_b):
            findings.append({
                "category": "boundary_violation",
                "kind": "hot_doc_bloat",
                "module": "root",
                "file": rel_doc,
                "line": 1,
                "symbol": rel_doc,
                "summary": f"Hot-doc budget exceeded for {rel_doc} ({n_lines} lines / {n_bytes} bytes)",
            })

    for fp in repo_files:
        rel = _norm_rel(fp, root)
        suffix = PurePosixPath(rel).suffix.lower()
        mod = infer_module(rel, config)
        is_test = _is_test_file(rel)

        # 2. UI boundary checks (apps/, packages/ui/, src/)
        if rel.startswith(UI_LAYER_PREFIXES) and suffix in JS_TS_SUFFIXES and not is_test:
            try:
                text = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError as exc:
                errors.append(f"boundary-read-error ({rel}): {exc}")
                continue
            for idx, ln in enumerate(text.splitlines(), start=1):
                if _JS_FS_IMPORT_RE.search(ln):
                    findings.append({
                        "category": "boundary_violation",
                        "kind": "ui_direct_fs_or_process_import",
                        "module": mod,
                        "file": rel,
                        "line": idx,
                        "symbol": "fs/child_process",
                        "summary": f"UI layer imports node fs/child_process directly at {rel}:{idx}",
                    })
                if _UI_DEVICE_RE.search(ln):
                    findings.append({
                        "category": "boundary_violation",
                        "kind": "ui_direct_device_access",
                        "module": mod,
                        "file": rel,
                        "line": idx,
                        "symbol": "getUserMedia",
                        "summary": f"UI layer accesses raw media device directly at {rel}:{idx}",
                    })

        # 3. Backend importing UI layers
        if rel.startswith(BACKEND_PREFIXES) and not is_test and suffix in (JS_TS_SUFFIXES | {".py", ".rs", ".go"}):
            try:
                text = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                text = ""
            if re.search(r"""(?:from|import|require)\s*[\(\s'"`]*[^'"`\n]*(?:apps/|packages/ui/)""", text):
                findings.append({
                    "category": "boundary_violation",
                    "kind": "backend_imports_ui",
                    "module": mod,
                    "file": rel,
                    "line": 1,
                    "symbol": "ui_import",
                    "summary": f"Backend module imports UI layer in {rel}",
                })

        # 4. Python subprocess(..., shell=True) via AST (avoids regex/comment false positives)
        if suffix == ".py" and not is_test and (rel.startswith("services/") or rel.startswith("scripts/")):
            try:
                src = fp.read_text(encoding="utf-8-sig")
                tree = ast.parse(src, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        func = node.func
                        is_subproc = (
                            isinstance(func, ast.Attribute)
                            and isinstance(func.value, ast.Name)
                            and func.value.id == "subprocess"
                        )
                        if is_subproc:
                            for kw in node.keywords:
                                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                    findings.append({
                                        "category": "boundary_violation",
                                        "kind": "python_subprocess_shell_true",
                                        "module": mod,
                                        "file": rel,
                                        "line": int(getattr(node, "lineno", 1) or 1),
                                        "symbol": "shell=True",
                                        "summary": f"subprocess(..., shell=True) boundary violation at {rel}:{getattr(node, 'lineno', 1)}",
                                    })
            except (OSError, SyntaxError, ValueError):
                pass

        # 5. Hardcoded developer home paths
        if rel.startswith(HOME_PATH_PREFIXES) and suffix in (JS_TS_SUFFIXES | {".py", ".rs", ".go"}):
            try:
                text = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                text = ""
            for idx, ln in enumerate(text.splitlines(), start=1):
                if _HOME_PATH_RE.search(ln):
                    findings.append({
                        "category": "boundary_violation",
                        "kind": "hardcoded_developer_home_path",
                        "module": mod,
                        "file": rel,
                        "line": idx,
                        "symbol": "home_path",
                        "summary": f"Hardcoded personal developer home path at {rel}:{idx}",
                    })

        # 6. Plaintext private key / secret literals in non-test source (aligned with .gitleaks.toml allowlist)
        if (
            not is_test
            and not rel.startswith(("scripts/harness/", "evals/", "tests/"))
            and rel != ".env.example"
            and suffix in (JS_TS_SUFFIXES | {".py", ".rs", ".go", ".json", ".toml", ".yaml", ".yml"})
        ):
            try:
                text = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                text = ""
            for idx, ln in enumerate(text.splitlines(), start=1):
                if _SECRET_RE.search(ln):
                    findings.append({
                        "category": "boundary_violation",
                        "kind": "secret_in_source",
                        "module": mod,
                        "file": rel,
                        "line": idx,
                        "symbol": "secret",
                        "summary": f"Potential hardcoded secret/private key at {rel}:{idx}",
                    })

    return findings


def build_l1_proposals(
    findings: list[dict[str, Any]],
    *,
    max_proposals: int | None = None,
) -> list[dict[str, Any]]:
    """Group deterministic drift findings by module into L1 TODO slice proposals."""
    by_mod: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in findings:
        by_mod[str(item.get("module") or "root")].append(item)

    proposals: list[dict[str, Any]] = []
    for mod in sorted(by_mod.keys()):
        items = sorted(by_mod[mod], key=lambda x: (str(x.get("category")), str(x.get("file")), int(x.get("line") or 0), str(x.get("symbol") or "")))
        cats = sorted({str(it["category"]) for it in items})
        files = sorted({str(it["file"]) for it in items if it.get("file")})
        fp_basis = json.dumps(
            [{"c": it.get("category"), "k": it.get("kind"), "f": it.get("file"), "s": it.get("symbol")} for it in items],
            sort_keys=True,
        )
        fp = hashlib.sha256(f"{mod}:{fp_basis}".encode("utf-8")).hexdigest()[:12]
        slug = re.sub(r"[^A-Za-z0-9]+", "-", mod.strip("/")).strip("-").upper() or "ROOT"
        slug = slug[:24]
        tid = f"GC-{slug}-{fp[:6].upper()}"
        boundaries = [mod] if mod != "root" else (files or ["harness.config.json"])
        proposals.append({
            "id": tid,
            "title": f"L1 Drift GC: clean {mod} ({', '.join(cats)})",
            "riskLevel": "L1",
            "status": "TODO",
            "deps": [],
            "boundaries": boundaries,
            "specPath": f".ai/specs/{tid}.md",
            "acceptance": (
                f"Resolve {len(items)} Drift GC finding(s) in {mod} [{', '.join(cats)}] "
                f"and pass verify_router.py --gate."
            ),
            "owner": None,
            "baseCommit": None,
            "specHash": None,
            "repairAttempts": 0,
            "source": "drift_gc",
            "gcModule": mod,
            "gcFingerprint": fp,
            "gcCategories": cats,
            "gcFindingsCount": len(items),
        })

    if max_proposals is not None and max_proposals >= 0:
        proposals = proposals[:max_proposals]
    return proposals


def persist_proposals(root: Path, proposals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Idempotently append unseen L1 Drift GC proposals into .ai/tasks.json."""
    if not proposals:
        return []
    created: list[dict[str, Any]] = []
    with acquire_lock(root / task_ledger.LOCK_REL):
        doc = task_ledger.load_tasks_doc(root)
        tasks = doc["tasks"]
        archived = task_ledger._read_archive_rows(root)

        existing_ids = {str(t.get("id") or "").lower() for t in tasks if t.get("status") != "ABORTED"}
        existing_ids |= {str(r.get("id") or "").lower() for r in archived}
        existing_fps = {
            (str(t.get("gcModule") or ""), str(t.get("gcFingerprint") or ""))
            for t in tasks
            if t.get("source") == "drift_gc" and t.get("status") != "ABORTED"
        }

        for prop in proposals:
            tid_low = str(prop["id"]).lower()
            fp_key = (str(prop.get("gcModule") or ""), str(prop.get("gcFingerprint") or ""))
            if tid_low in existing_ids or fp_key in existing_fps:
                continue
            tasks.append(prop)
            created.append(prop)
            existing_ids.add(tid_low)
            existing_fps.add(fp_key)

        if created:
            task_ledger.save_tasks_doc(root, doc)
    return created


def run_drift_gc(
    root: Path,
    *,
    write_tasks: bool = True,
    strict: bool = False,
    module_filter: str | None = None,
    max_proposals: int | None = None,
) -> dict[str, Any]:
    """Run deterministic Drift GC scan across dead code, unused deps, legacy debt, and boundaries."""
    resolved_root = Path(root).resolve()
    config = load_config(resolved_root)
    repo_files = _iter_repo_files(resolved_root)
    errors: list[str] = []
    findings: list[dict[str, Any]] = []

    for fp in repo_files:
        rel = _norm_rel(fp, resolved_root)
        suffix = PurePosixPath(rel).suffix.lower()
        if suffix == ".py" and not _is_test_file(rel):
            findings.extend(_scan_python_dead_code(fp, rel, config, errors))
        elif suffix in JS_TS_SUFFIXES and not _is_test_file(rel):
            findings.extend(_scan_js_dead_code(fp, rel, config, errors))

    findings.extend(_scan_unused_deps(resolved_root, repo_files, config, errors))
    findings.extend(_scan_legacy_baseline(resolved_root, config, errors))
    findings.extend(_scan_boundary_violations(resolved_root, repo_files, config, errors))

    if module_filter:
        mf = module_filter.strip().replace("\\", "/")
        findings = [f for f in findings if str(f.get("module") or "").startswith(mf)]

    if strict and errors:
        raise ValueError("; ".join(errors))

    proposals = build_l1_proposals(findings, max_proposals=max_proposals)
    created_tasks = persist_proposals(resolved_root, proposals) if write_tasks else []

    by_cat: dict[str, int] = defaultdict(int)
    for f in findings:
        by_cat[str(f["category"])] += 1

    return {
        "ok": len(errors) == 0,
        "generated_at": _utc_now_iso(),
        "root": str(resolved_root),
        "write_tasks": write_tasks,
        "findings_count": len(findings),
        "counts_by_category": dict(sorted(by_cat.items())),
        "findings": findings,
        "proposals": proposals,
        "created_tasks": created_tasks,
        "errors": errors,
    }


def format_drift_gc_report(report: dict[str, Any]) -> str:
    """Format a concise CLI summary of Drift GC findings and generated L1 task proposals."""
    findings = report.get("findings") or []
    proposals = report.get("proposals") or []
    created = report.get("created_tasks") or []
    errors = report.get("errors") or []
    if not findings and not errors:
        return "Drift GC: clean (0 findings, 0 proposals)."

    lines = [
        f"Drift GC: {len(findings)} finding(s) across {len(proposals)} module(s) "
        f"(created={len(created)}, dry_run={not report.get('write_tasks')})"
    ]
    for f in findings[:30]:
        lines.append(f"  - [{f['category']}] ({f['module']}) {f['summary']}")
    if len(findings) > 30:
        lines.append(f"  ... ({len(findings) - 30} more finding(s))")
    for p in proposals:
        lines.append(f"  * Proposal {p['id']} [{p['riskLevel']}]: {p['title']}")
    for err in errors:
        lines.append(f"  ! Error: {err}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--dry-run", action="store_true", help="Scan and emit proposals without writing .ai/tasks.json")
    parser.add_argument("--strict", action="store_true", help="Fail closed on parse/baseline errors")
    parser.add_argument("--module", default="", help="Filter findings to modules starting with this prefix")
    parser.add_argument("--max-proposals", type=int, default=None, help="Cap number of L1 slice proposals emitted")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        report = run_drift_gc(
            args.root,
            write_tasks=not args.dry_run,
            strict=args.strict,
            module_filter=args.module.strip() or None,
            max_proposals=args.max_proposals,
        )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_drift_gc_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
