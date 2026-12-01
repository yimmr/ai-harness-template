"""Unit and integration tests for H6-02 (8-class root-cause hotspot ranking, drift_gc.py, and bootstrap guard)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = SCRIPTS_DIR.parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import drift_gc
import task_ledger
import telemetry
import verify_router


def _write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _write_json(path: Path, payload: Any) -> Path:
    return _write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


class RootCauseAndDriftGcTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        cfg = json.loads((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"))
        _write_json(self.root / "harness.config.json", cfg)
        _write_json(
            self.root / ".ai" / "tasks.json",
            {
                "version": 2,
                "tasks": [
                    {
                        "id": "EXISTING-01",
                        "title": "Existing active baseline task",
                        "riskLevel": "L2",
                        "status": "TODO",
                        "deps": [],
                        "boundaries": ["apps/"],
                        "specPath": ".ai/specs/EXISTING-01.md",
                        "acceptance": "Passes checks.",
                        "owner": None,
                        "baseCommit": None,
                        "specHash": None,
                        "repairAttempts": 0,
                    }
                ],
            },
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, script_name: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / script_name), "--root", str(cwd or self.root), *args],
            cwd=cwd or self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    def test_root_cause_8_classes_and_hotspot_ranking(self) -> None:
        expected_classes = (
            "spec_gap",
            "contract_gap",
            "env_issue",
            "context_rot",
            "impl_bug",
            "gate_gap",
            "eval_blindspot",
            "review_miss",
        )
        self.assertEqual(tuple(telemetry.ROOT_CAUSES), expected_classes)

        # Record escaped defects and gate/review failures across the 8 classes.
        for idx, rc in enumerate(expected_classes, start=1):
            p = self._run_cli(
                "telemetry.py",
                "record-defect",
                "--task",
                f"T-{idx}",
                "--root-cause",
                rc,
                "--note",
                f"defect for {rc} token=sk-live-secret1234567890",
                "--json",
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            res = json.loads(p.stdout)
            self.assertEqual(res["root_cause"], rc)
            self.assertNotIn("sk-live-secret1234567890", res["note"])

        # Add extra gate_fail & review_return tags to create clear hotspot ranking:
        # gate_gap (3 total), impl_bug (2 total), review_miss (2 total), others (1 total).
        for stage, rc, task_id in (
            ("gate", "gate_gap", "T-G1"),
            ("review", "gate_gap", "T-G2"),
            ("review", "review_miss", "T-R1"),
            ("repair", "impl_bug", "T-I1"),
        ):
            p = self._run_cli(
                "telemetry.py",
                "record-failure",
                "--task",
                task_id,
                "--stage",
                stage,
                "--root-cause",
                rc,
                "--domain",
                "python",
                "--note",
                f"{stage} failure on {rc}",
                "--json",
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            payload = json.loads(p.stdout)
            self.assertEqual(payload["root_cause"], rc)

        # Also log an unclassified gate_fail (H6-01 backward compatibility) — must NOT enter the 8 classes.
        telemetry.record_event(self.root, "gate_fail", task_id="T-UNCL", details={"domains": ["python"]})

        p_hot = self._run_cli("telemetry.py", "hotspots", "--threshold", "2", "--json")
        self.assertEqual(p_hot.returncode, 0, p_hot.stderr)
        hot = json.loads(p_hot.stdout)
        self.assertEqual(hot["total_classified_failures"], 12)
        self.assertEqual(hot["unclassified_failures"], 1)
        self.assertEqual(hot["hotspots"][0]["root_cause"], "gate_gap")
        self.assertEqual(hot["hotspots"][0]["count"], 3)
        self.assertTrue(hot["hotspots"][0]["recurring"])
        self.assertEqual(set(hot["recurring_classes"]), {"gate_gap", "impl_bug", "review_miss"})

        # Text hotspot output shows ranked table and recommended engineering actions.
        p_txt = self._run_cli("telemetry.py", "hotspots", "--threshold", "2")
        self.assertEqual(p_txt.returncode, 0, p_txt.stderr)
        self.assertIn("gate_gap", p_txt.stdout)
        self.assertIn("review_miss", p_txt.stdout)

        # Negative cases: invalid root_cause, invalid stage, empty root_cause, missing task.
        self.assertNotEqual(
            self._run_cli("telemetry.py", "record-defect", "--task", "T-1", "--root-cause", "unknown_cause").returncode,
            0,
        )
        self.assertNotEqual(
            self._run_cli("telemetry.py", "record-defect", "--task", "T-1", "--category", "bug", "--root-cause", "  ").returncode,
            0,
        )
        self.assertNotEqual(
            self._run_cli("telemetry.py", "record-failure", "--task", "T-1", "--stage", "gate", "--root-cause", "bad").returncode,
            0,
        )
        self.assertNotEqual(
            self._run_cli("telemetry.py", "record-failure", "--task", "T-1", "--stage", "deploy", "--root-cause", "impl_bug").returncode,
            0,
        )
        self.assertNotEqual(
            self._run_cli("telemetry.py", "record-failure", "--stage", "gate", "--root-cause", "impl_bug").returncode,
            0,
        )

    def test_recurring_root_cause_creates_tasks_idempotently(self) -> None:
        telemetry.record_failure(self.root, "A-1", stage="gate", root_cause="contract_gap", domain="contracts", note="drift 1")
        telemetry.record_failure(self.root, "A-2", stage="review", root_cause="contract_gap", domain="contracts", note="drift 2")
        telemetry.record_defect(self.root, "A-3", category="spec_gap", note="single spec gap")

        p_create = self._run_cli("telemetry.py", "hotspots", "--threshold", "2", "--create-tasks", "--json")
        self.assertEqual(p_create.returncode, 0, p_create.stderr)
        res = json.loads(p_create.stdout)
        self.assertEqual(len(res["created_tasks"]), 1)
        created = res["created_tasks"][0]
        self.assertEqual(created["riskLevel"], "L1")
        self.assertEqual(created["status"], "TODO")
        self.assertEqual(created["rootCause"], "contract_gap")

        # Existing task preserved and below-threshold spec_gap not turned into task.
        doc = task_ledger.load_tasks_doc(self.root)
        ids = [t["id"] for t in doc["tasks"]]
        self.assertIn("EXISTING-01", ids)
        self.assertEqual(len([t for t in doc["tasks"] if t.get("rootCause") == "contract_gap"]), 1)
        self.assertEqual(len([t for t in doc["tasks"] if t.get("rootCause") == "spec_gap"]), 0)

        # Second invocation is idempotent (no duplicate task).
        p_again = self._run_cli("telemetry.py", "hotspots", "--threshold", "2", "--create-tasks", "--json")
        self.assertEqual(p_again.returncode, 0, p_again.stderr)
        res2 = json.loads(p_again.stdout)
        self.assertEqual(res2["created_tasks"], [])
        self.assertEqual(len(task_ledger.load_tasks_doc(self.root)["tasks"]), 2)

        # Invalid threshold fails closed.
        self.assertNotEqual(self._run_cli("telemetry.py", "hotspots", "--threshold", "0").returncode, 0)

    def test_drift_gc_scans_all_4_categories_and_writes_l1_slices(self) -> None:
        # 1. Dead code (Python unused import + unreachable return; TS unused named import; clean __init__.py)
        _write_text(
            self.root / "services" / "api" / "worker.py",
            "import json\nimport os\n\n\ndef compute(val: int) -> int:\n    return val + 1\n    dead_var = os.getpid()\n    return dead_var\n",
        )
        _write_text(
            self.root / "services" / "api" / "__init__.py",
            "from .worker import compute\n__all__ = ['compute']\n",
        )
        _write_text(
            self.root / "apps" / "web" / "src" / "Panel.tsx",
            "import React from 'react';\nimport { useMemo, unusedHelper } from './utils';\nexport function Panel() {\n  return useMemo(() => <div />, []);\n}\n",
        )
        _write_text(
            self.root / "apps" / "web" / "src" / "utils.ts",
            "export const useMemo = (fn: any) => fn();\nexport const unusedHelper = () => 1;\n",
        )

        # 2. Unused dependencies (package.json + pyproject.toml)
        _write_json(
            self.root / "package.json",
            {
                "name": "sample-web",
                "dependencies": {
                    "react": "^19.0.0",
                    "left-pad": "^1.3.0",
                },
            },
        )
        _write_text(
            self.root / "pyproject.toml",
            '[project]\nname = "sample-py"\ndependencies = [\n  "unused-py-dep>=1.0",\n]\n',
        )

        # 3. Legacy debt baseline (.ai/legacy-baseline.json)
        _write_json(
            self.root / ".ai" / "legacy-baseline.json",
            {
                "version": 1,
                "generated_at": "2026-12-01T00:00:00Z",
                "checks": {
                    "frontend:pnpm check": {
                        "count": 2,
                        "signatures": [
                            "apps/web/src/Legacy.tsx:TS2322 type mismatch",
                            "apps/web/src/OldForm.tsx:TS6133 unused variable",
                        ],
                    },
                    "python:ruff check .": {
                        "count": 1,
                        "signatures": [
                            "services/api/legacy.py:E501 line too long",
                        ],
                    },
                },
            },
        )

        # 4. Architecture boundary violations
        _write_text(
            self.root / "apps" / "web" / "src" / "bad_bridge.ts",
            "import fs from 'node:fs';\nexport const leak = () => navigator.mediaDevices.getUserMedia({ audio: true });\n",
        )
        _write_text(
            self.root / "services" / "api" / "shell_runner.py",
            "import subprocess\n\ndef run_it():\n    return subprocess.run('echo hi', shell=True)\n",
        )
        _write_text(
            self.root / "apps" / "web" / "src" / "dev_path.ts",
            "export const HOME_DIR = '/Users/alice/workspace/secret';\n",
        )

        # Dry-run first: finds issues & builds proposals without modifying .ai/tasks.json.
        p_dry = self._run_cli("drift_gc.py", "--dry-run", "--json")
        self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
        dry_rep = json.loads(p_dry.stdout)
        cats = {f["category"] for f in dry_rep["findings"]}
        self.assertEqual(cats, {"dead_code", "unused_deps", "legacy_debt", "boundary_violation"})
        self.assertEqual(len(task_ledger.load_tasks_doc(self.root)["tasks"]), 1)

        # Actual run writes L1 TODO slices per module into .ai/tasks.json.
        p_run = self._run_cli("drift_gc.py", "--json")
        self.assertEqual(p_run.returncode, 0, p_run.stderr)
        rep = json.loads(p_run.stdout)
        self.assertGreaterEqual(len(rep["created_tasks"]), 3)
        for task in rep["created_tasks"]:
            self.assertEqual(task["riskLevel"], "L1")
            self.assertEqual(task["status"], "TODO")
            self.assertEqual(task["source"], "drift_gc")

        modules_created = {t["gcModule"] for t in rep["created_tasks"]}
        self.assertIn("apps/web/", modules_created)
        self.assertIn("services/api/", modules_created)

        # Running again is idempotent (no duplicate tasks created).
        p_run2 = self._run_cli("drift_gc.py", "--json")
        self.assertEqual(p_run2.returncode, 0, p_run2.stderr)
        rep2 = json.loads(p_run2.stdout)
        self.assertEqual(rep2["created_tasks"], [])

        # Confirm task_ledger.next sees the new unlocked L1 TODO proposals cleanly.
        ready = task_ledger.unlocked_todos(self.root, task_ledger.load_tasks_doc(self.root))
        self.assertTrue(any(t.get("source") == "drift_gc" and t.get("riskLevel") == "L1" for t in ready))

    def test_drift_gc_negative_corrupt_inputs_and_clean_template_repo(self) -> None:
        # Corrupt .ai/legacy-baseline.json fails closed under --strict and safely under non-strict without corrupting tasks.json.
        _write_text(self.root / ".ai" / "legacy-baseline.json", "{not-json")
        p_strict = self._run_cli("drift_gc.py", "--strict", "--json")
        self.assertNotEqual(p_strict.returncode, 0)

        p_safe = self._run_cli("drift_gc.py", "--dry-run", "--json")
        self.assertEqual(p_safe.returncode, 0, p_safe.stderr)
        safe_rep = json.loads(p_safe.stdout)
        self.assertTrue(safe_rep["errors"])

        # Clean template repository should produce zero findings on --dry-run (no false positives on scripts/harness/).
        rep_tmpl = drift_gc.run_drift_gc(TEMPLATE_ROOT, write_tasks=False)
        self.assertEqual(rep_tmpl["errors"], [])
        self.assertEqual(rep_tmpl["findings"], [], f"Unexpected findings on clean template: {rep_tmpl['findings']}")

    def test_bootstrap_protection_and_hot_doc_caps(self) -> None:
        agents_path = TEMPLATE_ROOT / "AGENTS.md"
        raw = agents_path.read_bytes()
        text = raw.decode("utf-8")
        lines = text.splitlines()
        self.assertLessEqual(len(lines), 60, f"AGENTS.md exceeds 60 lines: {len(lines)}")
        self.assertLessEqual(len(raw), 3072, f"AGENTS.md exceeds 3072 bytes: {len(raw)}")
        self.assertIn("scripts/harness/", text)
        self.assertIn("基线", text)
        self.assertIn(".ai/tasks.json", text)

        skill_text = (TEMPLATE_ROOT / ".agents" / "skills" / "auto-slice" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("scripts/harness/", skill_text)
        self.assertIn("drift_gc.py", skill_text)
        for rc in telemetry.ROOT_CAUSES:
            self.assertIn(rc, skill_text)

        # verify_router hot-doc guard on template root must pass without hot-doc-bloat.
        gate = verify_router.evaluate_completion_gate(TEMPLATE_ROOT, skip_domain_checks=True)
        hot_issues = [iss for iss in gate["issues"] if "hot-doc-bloat" in iss]
        self.assertEqual(hot_issues, [], f"Hot-doc bloat detected: {hot_issues}")


if __name__ == "__main__":
    unittest.main()
