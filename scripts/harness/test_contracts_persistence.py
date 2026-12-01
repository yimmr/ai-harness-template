"""Unit and integration tests for H3-02 (verify_contracts.py & verify_persistence.py)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = SCRIPTS_DIR.parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", *args],
        cwd=cwd,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-q")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "commit.gpgsign", "false")


def _commit_all(root: Path, message: str) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", message)


def _create_buf_shim(shim_dir: Path) -> Path:
    """Create a deterministic cross-platform buf CLI shim for testing lint/breaking/generate."""
    shim_py = shim_dir / "buf_shim.py"
    shim_py.write_text(
        '''import hashlib
import json
import re
import sys
from pathlib import Path

def main() -> int:
    args = sys.argv[1:]
    if not args:
        print("missing subcommand", file=sys.stderr)
        return 2
    sub = args[0]
    cwd = Path.cwd()

    if sub == "lint":
        protos = sorted(cwd.rglob("*.proto"))
        if not protos:
            print("no .proto files found", file=sys.stderr)
            return 1
        for p in protos:
            txt = p.read_text(encoding="utf-8")
            if "LINT_ERROR" in txt:
                print(f"{p.relative_to(cwd).as_posix()}:1:1: lint error triggered", file=sys.stderr)
                return 1
        return 0

    if sub == "breaking":
        against = ""
        for i, a in enumerate(args):
            if a == "--against" and i + 1 < len(args):
                against = args[i + 1]
        for p in sorted(cwd.rglob("*.proto")):
            txt = p.read_text(encoding="utf-8")
            if "BREAKING_CHANGE" in txt:
                print(f"{p.relative_to(cwd).as_posix()}:1:1: breaking change vs {against}", file=sys.stderr)
                return 1
        return 0

    if sub == "generate":
        target = "."
        template = None
        output = cwd
        i = 1
        while i < len(args):
            a = args[i]
            if a == "--template" and i + 1 < len(args):
                template = Path(args[i + 1])
                i += 2
            elif a in ("--output", "-o") and i + 1 < len(args):
                output = Path(args[i + 1])
                i += 2
            elif not a.startswith("-"):
                target = a
                i += 1
            else:
                i += 1
        if template is None:
            template = cwd / "buf.gen.yaml"
        if not template.is_absolute():
            template = cwd / template
        tpl_text = template.read_text(encoding="utf-8")
        outs = re.findall(r"^\\s*out:\\s*(\\S+)\\s*$", tpl_text, flags=re.MULTILINE)
        proto_root = Path(target)
        if not proto_root.is_absolute():
            proto_root = cwd / proto_root
        protos = sorted(proto_root.rglob("*.proto"))
        for p in protos:
            rel = p.relative_to(proto_root)
            digest = hashlib.sha256(p.read_bytes().replace(b"\\r\\n", b"\\n")).hexdigest()[:16]
            stem = rel.with_suffix("")
            for out_dir in outs:
                if out_dir.endswith("/go") or out_dir.endswith("gateway/gen"):
                    dst = output / out_dir / stem.parent / f"{stem.name}.pb.go"
                elif out_dir.endswith("/ts") or out_dir.endswith("protocol/ts"):
                    dst = output / out_dir / stem.parent / f"{stem.name}_pb.ts"
                else:
                    dst = output / out_dir / stem.parent / f"{stem.name}_pb2.py"
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(f"// generated from {rel.as_posix()} sha={digest}\\n", encoding="utf-8")
        return 0

    print(f"unknown subcommand: {sub}", file=sys.stderr)
    return 2

if __name__ == "__main__":
    sys.exit(main())
''',
        encoding="utf-8",
    )
    if os.name == "nt":
        wrapper = shim_dir / "buf.cmd"
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n', encoding="utf-8")
        return wrapper
    wrapper = shim_dir / "buf"
    wrapper.write_text(f'#!/usr/bin/env sh\nexec "{sys.executable}" "{shim_py}" "$@"\n', encoding="utf-8")
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrapper


class PersistenceVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        import verify_persistence  # noqa: F401
        self.verify_persistence = verify_persistence
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_migrations_fixture_passes(self) -> None:
        rep = self.verify_persistence.verify_persistence(TEMPLATE_ROOT, fixture=True)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["mode"], "fixture")
        self.assertEqual(rep["integrity_check"], "ok")
        self.assertEqual(rep["foreign_key_violations"], [])
        self.assertEqual(rep["applied_migrations"], ["0001_init.sql", "0002_add_messages.sql"])

    def test_invalid_foreign_key_fixture_fails(self) -> None:
        rep = self.verify_persistence.verify_persistence(
            TEMPLATE_ROOT,
            migrations_dir="tests/fixtures/migrations/invalid_fk",
        )
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["status"], "FAIL")
        self.assertTrue(rep["foreign_key_violations"])
        self.assertTrue(any("foreign" in i.lower() for i in rep["issues"]))

    def test_immediate_foreign_key_error_fails_closed(self) -> None:
        mig_dir = self.root / "db" / "migrations"
        mig_dir.mkdir(parents=True)
        (mig_dir / "0001_init.sql").write_text(
            "CREATE TABLE p (id INTEGER PRIMARY KEY);\n"
            "CREATE TABLE c (id INTEGER PRIMARY KEY, pid INTEGER NOT NULL REFERENCES p(id));\n",
            encoding="utf-8",
        )
        (mig_dir / "0002_bad_insert.sql").write_text(
            "INSERT INTO c (id, pid) VALUES (1, 42);\n",
            encoding="utf-8",
        )
        rep = self.verify_persistence.verify_persistence(self.root)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["status"], "FAIL")
        self.assertTrue(any("0002_bad_insert.sql" in i for i in rep["issues"]))

    def test_duplicate_version_and_sql_syntax_error_fail(self) -> None:
        mig_dir = self.root / "db" / "migrations"
        mig_dir.mkdir(parents=True)
        (mig_dir / "0001_first.sql").write_text("CREATE TABLE a (id INTEGER PRIMARY KEY);\n", encoding="utf-8")
        (mig_dir / "0001_dup.sql").write_text("CREATE TABLE b (id INTEGER PRIMARY KEY);\n", encoding="utf-8")
        rep_dup = self.verify_persistence.verify_persistence(self.root)
        self.assertFalse(rep_dup["ok"])
        self.assertTrue(any("duplicate" in i.lower() for i in rep_dup["issues"]))

        (mig_dir / "0001_dup.sql").unlink()
        (mig_dir / "0002_syntax.sql").write_text("CREAT TABL broken (\n", encoding="utf-8")
        rep_syn = self.verify_persistence.verify_persistence(self.root)
        self.assertFalse(rep_syn["ok"])
        self.assertTrue(any("0002_syntax.sql" in i for i in rep_syn["issues"]))

    def test_historical_migration_tamper_delete_and_backdate_blocked_while_append_allowed(self) -> None:
        _init_git_repo(self.root)
        mig_dir = self.root / "db" / "migrations"
        mig_dir.mkdir(parents=True)
        (mig_dir / "0001_init.sql").write_text(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL);\n",
            encoding="utf-8",
        )
        (mig_dir / "0002_items.sql").write_text(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));\n",
            encoding="utf-8",
        )
        _commit_all(self.root, "init migrations")

        rep_clean = self.verify_persistence.verify_persistence(self.root)
        self.assertTrue(rep_clean["ok"], rep_clean)
        self.assertEqual(rep_clean["history_check"]["status"], "PASS")

        # Appending a strictly newer migration version MUST succeed.
        (mig_dir / "0003_tags.sql").write_text(
            "CREATE TABLE tags (id INTEGER PRIMARY KEY, label TEXT NOT NULL);\n",
            encoding="utf-8",
        )
        rep_append = self.verify_persistence.verify_persistence(self.root)
        self.assertTrue(rep_append["ok"], rep_append)

        # Out-of-order backdated migration (0000 <= max committed 2) MUST fail.
        (mig_dir / "0000_backdate.sql").write_text(
            "CREATE TABLE backdate (id INTEGER PRIMARY KEY);\n",
            encoding="utf-8",
        )
        rep_backdate = self.verify_persistence.verify_persistence(self.root)
        self.assertFalse(rep_backdate["ok"])
        self.assertIn("db/migrations/0000_backdate.sql", rep_backdate["history_check"]["out_of_order"])
        (mig_dir / "0000_backdate.sql").unlink()

        # Silently editing historical 0001_init.sql MUST fail.
        (mig_dir / "0001_init.sql").write_text(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, extra TEXT);\n",
            encoding="utf-8",
        )
        rep_mod = self.verify_persistence.verify_persistence(self.root)
        self.assertFalse(rep_mod["ok"])
        self.assertIn("db/migrations/0001_init.sql", rep_mod["history_check"]["modified"])
        _git(self.root, "checkout", "--", "db/migrations/0001_init.sql")

        # Deleting committed 0002_items.sql MUST fail.
        (mig_dir / "0002_items.sql").unlink()
        rep_del = self.verify_persistence.verify_persistence(self.root)
        self.assertFalse(rep_del["ok"])
        self.assertIn("db/migrations/0002_items.sql", rep_del["history_check"]["deleted"])

    def test_missing_migrations_dir_not_applicable_unless_strict(self) -> None:
        rep = self.verify_persistence.verify_persistence(self.root)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["status"], "NOT_APPLICABLE")

        rep_strict = self.verify_persistence.verify_persistence(self.root, strict=True)
        self.assertFalse(rep_strict["ok"])
        self.assertEqual(rep_strict["status"], "FAIL")

    def test_cli_json_exit_codes(self) -> None:
        buf_ok = io.StringIO()
        with contextlib.redirect_stdout(buf_ok):
            rc_ok = self.verify_persistence.main(["--root", str(TEMPLATE_ROOT), "--fixture", "--json"])
        self.assertEqual(rc_ok, 0)
        self.assertEqual(json.loads(buf_ok.getvalue())["status"], "PASS")

        buf_bad = io.StringIO()
        with contextlib.redirect_stdout(buf_bad):
            rc_bad = self.verify_persistence.main(
                ["--root", str(TEMPLATE_ROOT), "--migrations-dir", "tests/fixtures/migrations/invalid_fk", "--json"]
            )
        self.assertEqual(rc_bad, 1)
        self.assertEqual(json.loads(buf_bad.getvalue())["status"], "FAIL")


class ContractsVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        import verify_contracts  # noqa: F401
        self.verify_contracts = verify_contracts
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_missing_buf_in_active_domain_fails_closed(self) -> None:
        (self.root / "protocols").mkdir(parents=True)
        shutil.copy2(TEMPLATE_ROOT / "protocols" / "buf.yaml", self.root / "protocols" / "buf.yaml")
        shutil.copy2(TEMPLATE_ROOT / "protocols" / "buf.gen.yaml", self.root / "protocols" / "buf.gen.yaml")
        (self.root / "protocols" / "demo.proto").write_text('syntax = "proto3";\npackage demo.v1;\n', encoding="utf-8")

        rep = self.verify_contracts.verify_contracts(self.root, buf_bin="")
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["status"], "FAIL")
        self.assertFalse(rep["buf_installed"])
        self.assertTrue(any("buf" in i.lower() for i in rep["issues"]))

    def test_fixture_mode_without_buf_marks_env_dependency_and_detects_tampering(self) -> None:
        rep = self.verify_contracts.verify_contracts(TEMPLATE_ROOT, fixture=True, buf_bin="")
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["mode"], "fixture")
        self.assertFalse(rep["buf_installed"])
        self.assertTrue(rep["environment_dependency"])
        self.assertTrue(any("buf" in w.lower() for w in rep["warnings"]))

        # Strict-env mode must fail when buf is absent even in fixture mode.
        rep_strict = self.verify_contracts.verify_contracts(TEMPLATE_ROOT, fixture=True, buf_bin="", strict_env=True)
        self.assertFalse(rep_strict["ok"])
        self.assertEqual(rep_strict["status"], "FAIL")

        # Tampering with a golden generated fixture file must fail even without buf CLI.
        sandbox_fixture = self.root / "tests" / "fixtures" / "contracts" / "valid"
        shutil.copytree(TEMPLATE_ROOT / "tests" / "fixtures" / "contracts" / "valid", sandbox_fixture)
        tampered_ts = sandbox_fixture / "gen" / "ts" / "harness" / "v1" / "echo_pb.ts"
        tampered_ts.write_text(tampered_ts.read_text(encoding="utf-8") + "\n// hand edit\n", encoding="utf-8")
        rep_tampered = self.verify_contracts.verify_contracts(self.root, fixture=True, buf_bin="")
        self.assertFalse(rep_tampered["ok"])
        self.assertEqual(rep_tampered["status"], "FAIL")

    def test_with_buf_shim_lint_breaking_and_generate_sync(self) -> None:
        shim_dir = self.root / "_bin"
        shim_dir.mkdir()
        buf_shim = _create_buf_shim(shim_dir)

        _init_git_repo(self.root)
        proto_dir = self.root / "protocols"
        (proto_dir / "harness" / "v1").mkdir(parents=True)
        shutil.copy2(TEMPLATE_ROOT / "protocols" / "buf.yaml", proto_dir / "buf.yaml")
        shutil.copy2(TEMPLATE_ROOT / "protocols" / "buf.gen.yaml", proto_dir / "buf.gen.yaml")
        proto_file = proto_dir / "harness" / "v1" / "echo.proto"
        proto_file.write_text(
            (TEMPLATE_ROOT / "tests" / "fixtures" / "contracts" / "valid" / "harness" / "v1" / "echo.proto").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        subprocess.check_call(
            [str(buf_shim), "generate", "protocols", "--template", "protocols/buf.gen.yaml"],
            cwd=self.root,
        )
        _commit_all(self.root, "base contracts")

        # 1. Clean synced state passes.
        rep_ok = self.verify_contracts.verify_contracts(self.root, buf_bin=str(buf_shim))
        self.assertTrue(rep_ok["ok"], rep_ok)
        self.assertEqual(rep_ok["status"], "PASS")
        self.assertTrue(rep_ok["buf_installed"])

        # 2. Tampering a generated file without re-running buf generate MUST fail.
        gen_ts = self.root / "packages" / "protocol" / "ts" / "harness" / "v1" / "echo_pb.ts"
        orig_ts = gen_ts.read_text(encoding="utf-8")
        gen_ts.write_text(orig_ts + "// manual tamper\n", encoding="utf-8")
        rep_mod = self.verify_contracts.verify_contracts(self.root, buf_bin=str(buf_shim))
        self.assertFalse(rep_mod["ok"])
        self.assertTrue(rep_mod["generate_diff"]["modified"])
        gen_ts.write_text(orig_ts, encoding="utf-8")

        # 3. Extra hand-written file in generated dir MUST fail.
        extra_go = self.root / "services" / "gateway" / "gen" / "manual.go"
        extra_go.write_text("package gen\n", encoding="utf-8")
        rep_extra = self.verify_contracts.verify_contracts(self.root, buf_bin=str(buf_shim))
        self.assertFalse(rep_extra["ok"])
        self.assertTrue(rep_extra["generate_diff"]["extra"])
        extra_go.unlink()

        # 4. Missing generated file MUST fail.
        gen_py = self.root / "services" / "model-adapters" / "gen" / "harness" / "v1" / "echo_pb2.py"
        orig_py = gen_py.read_text(encoding="utf-8")
        gen_py.unlink()
        rep_missing = self.verify_contracts.verify_contracts(self.root, buf_bin=str(buf_shim))
        self.assertFalse(rep_missing["ok"])
        self.assertTrue(rep_missing["generate_diff"]["missing"])
        gen_py.write_text(orig_py, encoding="utf-8")

        # 5. Breaking change against git HEAD MUST fail even if generated files are re-synced.
        orig_proto = proto_file.read_text(encoding="utf-8")
        proto_file.write_text(orig_proto + "\n// BREAKING_CHANGE\n", encoding="utf-8")
        subprocess.check_call(
            [str(buf_shim), "generate", "protocols", "--template", "protocols/buf.gen.yaml"],
            cwd=self.root,
        )
        rep_brk = self.verify_contracts.verify_contracts(self.root, buf_bin=str(buf_shim))
        self.assertFalse(rep_brk["ok"])
        self.assertEqual(rep_brk["steps"]["breaking"]["status"], "FAIL")

        # 6. Lint failure MUST fail.
        proto_file.write_text(orig_proto + "\n// LINT_ERROR\n", encoding="utf-8")
        rep_lint = self.verify_contracts.verify_contracts(self.root, buf_bin=str(buf_shim))
        self.assertFalse(rep_lint["ok"])
        self.assertEqual(rep_lint["steps"]["lint"]["status"], "FAIL")

    def test_buf_gen_yaml_and_rules_alignment(self) -> None:
        buf_gen = (TEMPLATE_ROOT / "protocols" / "buf.gen.yaml").read_text(encoding="utf-8")
        self.assertIn("version: v2", buf_gen)
        self.assertIn("services/gateway/gen", buf_gen)
        self.assertIn("packages/protocol/ts", buf_gen)
        self.assertIn("services/model-adapters/gen", buf_gen)

        rules = (TEMPLATE_ROOT / ".agents" / "rules" / "contracts-and-services.md").read_text(encoding="utf-8")
        self.assertIn("verify_contracts.py", rules)
        self.assertIn("verify_persistence.py", rules)


if __name__ == "__main__":
    unittest.main()
