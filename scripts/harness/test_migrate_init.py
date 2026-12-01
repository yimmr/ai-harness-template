"""Unit tests for H3-03 devbox configuration and scripts/harness/migrate_init.py."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import migrate_init  # noqa: E402
import verify_router  # noqa: E402


class TestDevboxConfig(unittest.TestCase):
    def test_devcontainer_includes_go_and_devbox_post_create(self) -> None:
        dc_path = REPO_ROOT / ".devcontainer" / "devcontainer.json"
        self.assertTrue(dc_path.is_file(), "Missing .devcontainer/devcontainer.json")
        cfg = json.loads(dc_path.read_text(encoding="utf-8"))
        features = cfg.get("features") or {}
        self.assertTrue(
            any("features/go" in key for key in features),
            f"devcontainer.json must include Go feature, got {list(features.keys())}",
        )
        post_create = cfg.get("postCreateCommand")
        post_str = " ".join(post_create) if isinstance(post_create, list) else str(post_create or "")
        self.assertIn("setup-tools.sh", post_str)
        self.assertIn("doctor.py --profile devbox --strict", post_str)
        self.assertIn("lefthook install", post_str)

    def test_setup_tools_script_pins_required_tools(self) -> None:
        script_path = REPO_ROOT / ".devcontainer" / "setup-tools.sh"
        self.assertTrue(script_path.is_file(), "Missing .devcontainer/setup-tools.sh")
        raw_bytes = script_path.read_bytes()
        self.assertNotIn(b"\r\n", raw_bytes, "setup-tools.sh must use LF line endings for Linux devcontainer")
        text = raw_bytes.decode("utf-8")
        for needle in (
            "set -euo pipefail",
            "BUF_VERSION=",
            "LEFTHOOK_VERSION=",
            "GITLEAKS_VERSION=",
            "SEMGREP_VERSION=",
            "REPOMIX_VERSION=",
            "PNPM_VERSION=",
            "UV_VERSION=",
            "RUFF_VERSION=",
            "CARGO_DENY_VERSION=",
            "playwright",
            "install-deps",
        ):
            self.assertIn(needle, text, f"setup-tools.sh missing expected pinned setup token: {needle}")

        bash = shutil.which("bash")
        if bash:
            proc = subprocess.run([bash, "-n"], input=raw_bytes, capture_output=True)
            self.assertEqual(proc.returncode, 0, f"bash -n failed: {proc.stderr.decode('utf-8', errors='replace')}")

    def test_readme_documents_doctor_gate_and_migrate_init(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for required in (
            "doctor.py --profile core --strict",
            "doctor.py --profile devbox --strict",
            "verify_router.py --gate",
            "migrate_init.py",
            "lefthook install",
        ):
            self.assertIn(required, readme)


class TestMigrateInit(unittest.TestCase):
    def _create_polyglot_repo(self, root: Path) -> None:
        (root / "crates" / "core" / "src").mkdir(parents=True)
        (root / "crates" / "core" / "src" / "lib.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")
        (root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/core"]\n', encoding="utf-8")

        (root / "apps" / "web" / "src").mkdir(parents=True)
        (root / "apps" / "web" / "src" / "index.ts").write_text("export const v = 1;\n", encoding="utf-8")
        (root / "tsconfig.json").write_text('{"compilerOptions": {"strict": true}}\n', encoding="utf-8")
        (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
        (root / "package.json").write_text(
            json.dumps({"name": "legacy-app", "scripts": {"check": "tsc --noEmit", "test": "vitest run"}}),
            encoding="utf-8",
        )

        (root / "cmd" / "server").mkdir(parents=True)
        (root / "cmd" / "server" / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
        (root / "go.mod").write_text("module example.com/legacy\n\ngo 1.23\n", encoding="utf-8")

        (root / "services" / "ml").mkdir(parents=True)
        (root / "services" / "ml" / "app.py").write_text("def infer() -> int:\n    return 1\n", encoding="utf-8")
        (root / "pyproject.toml").write_text('[project]\nname = "ml"\nversion = "0.1.0"\n', encoding="utf-8")

        (root / "db" / "migrations").mkdir(parents=True)
        (root / "db" / "migrations" / "001_init.sql").write_text(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);\n",
            encoding="utf-8",
        )

        (root / "README.md").write_text("# Legacy Business Repo\n", encoding="utf-8")
        (root / ".gitignore").write_text("custom_build/\n.env\n", encoding="utf-8")

    def test_detect_tech_stacks_polyglot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "polyglot"
            self._create_polyglot_repo(target)

            detected = migrate_init.detect_tech_stacks(target)
            self.assertEqual(set(detected.keys()), {"rust", "frontend", "go", "python", "persistence"})
            self.assertIn("Cargo.toml", detected["rust"]["manifests"])
            self.assertIn("crates/", detected["rust"]["prefixes"])
            self.assertIn("package.json", detected["frontend"]["manifests"])
            self.assertIn("apps/", detected["frontend"]["prefixes"])
            self.assertIn("go.mod", detected["go"]["manifests"])
            self.assertIn("cmd/", detected["go"]["prefixes"])
            self.assertIn("pyproject.toml", detected["python"]["manifests"])
            self.assertIn("services/", detected["python"]["prefixes"])
            self.assertIn("db/migrations/", detected["persistence"]["manifests"])

    def test_conflict_free_merge_preserves_existing_files_and_merges_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "legacy-biz"
            self._create_polyglot_repo(target)
            custom_agents = "# Existing Business AGENTS\nDo not clobber.\n"
            (target / "AGENTS.md").write_text(custom_agents, encoding="utf-8")

            report = migrate_init.migrate_repository(
                target,
                template_root=REPO_ROOT,
                skip_baseline=True,
            )

            # Existing business files and conflicting AGENTS.md must remain untouched
            self.assertEqual((target / "README.md").read_text(encoding="utf-8"), "# Legacy Business Repo\n")
            self.assertEqual((target / "AGENTS.md").read_text(encoding="utf-8"), custom_agents)
            self.assertIn("AGENTS.md", report["conflicts"])

            # .gitignore should be merged without losing custom_build/ and without duplicating .env
            gi = (target / ".gitignore").read_text(encoding="utf-8")
            self.assertIn("custom_build/", gi)
            self.assertIn(".cache/", gi)
            self.assertEqual(gi.splitlines().count(".env"), 1)

            # Harness core assets should be merged in
            self.assertTrue((target / "scripts" / "harness" / "verify_router.py").is_file())
            self.assertTrue((target / ".devcontainer" / "devcontainer.json").is_file())
            self.assertTrue((target / "lefthook.yml").is_file())

            # Generated harness.config.json should reflect detected stacks
            cfg = json.loads((target / "harness.config.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg["projectName"], "legacy-biz")
            self.assertIn("rust", cfg["domains"])
            self.assertIn("frontend", cfg["domains"])
            self.assertIn("go", cfg["domains"])
            self.assertIn("python", cfg["domains"])
            self.assertIn("persistence", cfg["domains"])

    def test_baseline_snapshot_compatible_with_verify_router_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "py-legacy"
            (target / "app").mkdir(parents=True)
            (target / "app" / "broken.py").write_text("def bad():\n    return 1\n", encoding="utf-8")
            (target / "app" / "test_app.py").write_text(
                "import unittest\n\nclass T(unittest.TestCase):\n    def test_fail(self):\n        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            (target / "pyproject.toml").write_text('[project]\nname = "py-legacy"\nversion = "0.1.0"\n', encoding="utf-8")
            (target / "db" / "migrations").mkdir(parents=True)
            (target / "db" / "migrations" / "001.sql").write_text("CREATE TABLE t (id INT PRIMARY KEY);\n", encoding="utf-8")

            report = migrate_init.migrate_repository(
                target,
                template_root=REPO_ROOT,
                skip_baseline=False,
            )

            # Override python domain checks to deterministic stdlib unittest failure to test ratchet snapshot
            cfg_path = target / "harness.config.json"
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg["domains"]["python"]["checks"] = [
                f'"{sys.executable}" -m unittest discover -s app -p "test_*.py"'
            ]
            cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

            baseline_path = target / ".ai" / "legacy-baseline.json"
            snap = migrate_init.capture_legacy_baseline(target, baseline_path)

            self.assertTrue(baseline_path.is_file())
            self.assertEqual(snap["version"], 1)
            self.assertIn("migrations", snap)
            self.assertEqual(len(snap["migrations"]), 1)
            self.assertEqual(snap["migrations"][0]["path"], "db/migrations/001.sql")

            parsed = verify_router._load_baseline(baseline_path)
            check_key = f"python:{cfg['domains']['python']['checks'][0]}"
            self.assertIn(check_key, parsed)
            self.assertGreater(parsed[check_key]["count"], 0)
            self.assertTrue(report["config_path"].endswith("harness.config.json"))

    def test_negative_missing_target_or_strict_baseline_missing_tool_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            with self.assertRaises(FileNotFoundError):
                migrate_init.migrate_repository(missing, template_root=REPO_ROOT)

            target = Path(tmp) / "broken-tool-repo"
            target.mkdir(parents=True)
            (target / "go.mod").write_text("module example.com/x\n\ngo 1.23\n", encoding="utf-8")
            migrate_init.migrate_repository(target, template_root=REPO_ROOT, skip_baseline=True)

            cfg_path = target / "harness.config.json"
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg["domains"]["go"]["checks"] = ["__nonexistent_harness_tool_xyz__ --check"]
            cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

            # Strict baseline must fail-closed when required check executable is missing
            with self.assertRaises(RuntimeError):
                migrate_init.capture_legacy_baseline(
                    target,
                    target / ".ai" / "legacy-baseline.json",
                    strict=True,
                )

            # Non-strict baseline records skipped check instead of silently forging count=0
            snap = migrate_init.capture_legacy_baseline(
                target,
                target / ".ai" / "legacy-baseline.json",
                strict=False,
            )
            self.assertNotIn("go:__nonexistent_harness_tool_xyz__ --check", snap["checks"])
            self.assertEqual(len(snap["skippedChecks"]), 1)

    def test_cli_dry_run_makes_no_changes_and_outputs_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "dry-run-repo"
            target.mkdir(parents=True)
            (target / "go.mod").write_text("module example.com/dry\n\ngo 1.23\n", encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "migrate_init.py"),
                    "--target",
                    str(target),
                    "--dry-run",
                    "--skip-baseline",
                    "--json",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONUTF8": "1"},
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertTrue(out["dry_run"])
            self.assertIn("go", out["detected_stacks"])
            self.assertFalse((target / "harness.config.json").exists())
            self.assertFalse((target / "scripts").exists())


if __name__ == "__main__":
    unittest.main()
