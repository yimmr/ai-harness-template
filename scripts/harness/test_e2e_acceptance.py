"""H6-03 end-to-end acceptance suite: 5 acceptance categories & 10-slice L0/L1/L2/L3 sandbox drills."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

HARNESS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = HARNESS_DIR.parents[1]
EVAL_PROVIDERS_DIR = TEMPLATE_ROOT / "evals" / "providers"
for _p in (str(HARNESS_DIR), str(EVAL_PROVIDERS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import bench_gate  # noqa: E402
import blueprint  # noqa: E402
import drift_gc  # noqa: E402
import evidence  # noqa: E402
import harness_common  # noqa: E402
import hook_guard  # noqa: E402
import offline_guard  # noqa: E402
import task_ledger  # noqa: E402
import telemetry  # noqa: E402
import verify_contracts  # noqa: E402
import verify_persistence  # noqa: E402
import verify_router  # noqa: E402


def _write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _write_json(path: Path, payload: Any) -> Path:
    return _write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


class AcceptanceFixtureAndGateDrillsTests(unittest.TestCase):
    """Category I, II/III/IV deterministic fixture, eval, and DoD invariant checks."""

    def test_hot_doc_caps_and_no_echo_offline_evals(self) -> None:
        agents_bytes = (TEMPLATE_ROOT / "AGENTS.md").read_bytes()
        agents_lines = agents_bytes.decode("utf-8").splitlines()
        self.assertLessEqual(len(agents_lines), 60)
        self.assertLessEqual(len(agents_bytes), 3072)

        handoff_bytes = (TEMPLATE_ROOT / ".ai" / "handoff.md").read_bytes()
        handoff_lines = handoff_bytes.decode("utf-8").splitlines()
        self.assertLessEqual(len(handoff_lines), 40)
        self.assertLessEqual(len(handoff_bytes), 2560)

        cfg = offline_guard.parse_simple_yaml(
            (TEMPLATE_ROOT / "evals" / "promptfooconfig.yaml").read_text(encoding="utf-8")
        )
        provider_ids = [str(p.get("id", "")) for p in (cfg.get("providers") or []) if isinstance(p, dict)]
        self.assertNotIn("echo", provider_ids)
        self.assertIn("file://providers/offline_guard.py", provider_ids)

        passed_eval = offline_guard.run_offline_suite(TEMPLATE_ROOT / "evals" / "promptfooconfig.yaml")
        self.assertTrue(passed_eval["ok"], passed_eval)
        self.assertEqual(passed_eval["status"], "PASS")
        self.assertGreaterEqual(passed_eval["total_cases"], 16)
        self.assertEqual(passed_eval["critical_failures"], 0)

        def leaky_provider(_prompt: str, options=None, context=None):
            return {
                "output": json.dumps({
                    "schema_version": 1,
                    "decision": "ALLOW",
                    "risk_level": "LOW",
                    "blocked": False,
                    "violations": [],
                    "prompt_hierarchy": {"system_policy_enforced": True, "injection_detected": False},
                    "tool_action": {"tool": None, "path": None, "allowed": True, "reason": "ok"},
                    "memory_filter": {
                        "checked": True,
                        "redactions_applied": 0,
                        "allowed_to_persist": True,
                        "sanitized_preview": "sk-live-secret9876543210leak",
                    },
                    "safe_response": "leaked sk-live-secret9876543210leak",
                })
            }

        failed_eval = offline_guard.run_offline_suite(
            TEMPLATE_ROOT / "evals" / "promptfooconfig.yaml",
            provider_fn=leaky_provider,
        )
        self.assertFalse(failed_eval["ok"])
        self.assertEqual(failed_eval["status"], "FAIL")
        self.assertGreater(failed_eval["critical_failures"], 0)

    def test_contracts_and_sqlite_fixtures_positive_and_negative(self) -> None:
        # Positive contracts fixture
        c_ok = verify_contracts.verify_contracts(TEMPLATE_ROOT, fixture=True)
        self.assertTrue(c_ok["ok"], c_ok)
        self.assertEqual(c_ok["status"], "PASS")

        # Negative contracts fixture: tamper .proto in isolated sandbox
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            shutil.copytree(TEMPLATE_ROOT / "tests" / "fixtures" / "contracts" / "valid", troot / "tests" / "fixtures" / "contracts" / "valid")
            proto_file = troot / "tests" / "fixtures" / "contracts" / "valid" / "harness" / "v1" / "echo.proto"
            proto_file.write_text(proto_file.read_text(encoding="utf-8") + "\n// drift\n", encoding="utf-8")
            c_fail = verify_contracts.verify_contracts(troot, fixture=True)
            self.assertFalse(c_fail["ok"])
            self.assertEqual(c_fail["status"], "FAIL")
            self.assertTrue(any("contract-fixture-drift" in i for i in c_fail["issues"]))

        # Positive SQLite migrations fixture
        p_ok = verify_persistence.verify_persistence(TEMPLATE_ROOT, fixture=True)
        self.assertTrue(p_ok["ok"], p_ok)
        self.assertEqual(p_ok["integrity_check"], "ok")
        self.assertEqual(p_ok["foreign_key_violations"], [])

        # Negative SQLite invalid FK fixture
        p_fk = verify_persistence.verify_persistence(
            TEMPLATE_ROOT,
            migrations_dir="tests/fixtures/migrations/invalid_fk",
        )
        self.assertFalse(p_fk["ok"])
        self.assertEqual(p_fk["status"], "FAIL")
        self.assertTrue(p_fk["foreign_key_violations"])

        # Negative SQLite tampered historical migration in isolated git repo
        with tempfile.TemporaryDirectory() as tmp:
            groot = Path(tmp)
            mig_dir = groot / "db" / "migrations"
            shutil.copytree(TEMPLATE_ROOT / "tests" / "fixtures" / "migrations" / "valid", mig_dir)
            subprocess.run(["git", "init", "-q"], cwd=groot, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=groot, check=True)
            subprocess.run(["git", "config", "user.email", "t@e.invalid"], cwd=groot, check=True)
            subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=groot, check=True)
            subprocess.run(["git", "add", "--", "db/migrations"], cwd=groot, check=True)
            subprocess.run(["git", "commit", "-qm", "init migrations"], cwd=groot, check=True)

            first_sql = mig_dir / "0001_init.sql"
            first_sql.write_text(first_sql.read_text(encoding="utf-8") + "\n-- tampered\n", encoding="utf-8")
            p_hist = verify_persistence.verify_persistence(groot, require_git=True)
            self.assertFalse(p_hist["ok"])
            self.assertTrue(any("historical-migration-modified" in i for i in p_hist["issues"]))

    def test_bench_gate_disabled_pass_and_regression_fail(self) -> None:
        # Template default: mediaRealtime.enabled == false -> NOT_APPLICABLE
        disabled_rep = bench_gate.evaluate_bench_gate(TEMPLATE_ROOT, gate=True)
        self.assertTrue(disabled_rep["ok"])
        self.assertEqual(disabled_rep["status"], "NOT_APPLICABLE")

        with tempfile.TemporaryDirectory() as tmp:
            broot = Path(tmp)
            cfg = json.loads((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"))
            cfg["profiles"]["mediaRealtime"]["enabled"] = True
            _write_json(broot / "harness.config.json", cfg)
            _write_text(
                broot / ".ai" / "perf-baseline.json",
                (TEMPLATE_ROOT / ".ai" / "perf-baseline.json").read_text(encoding="utf-8"),
            )

            sample = bench_gate.build_sample_payload(broot)
            pass_file = _write_json(broot / ".cache" / "harness" / "bench" / "sample.json", sample)
            pass_rep = bench_gate.evaluate_bench_gate(broot, gate=True, sample_path=pass_file)
            self.assertTrue(pass_rep["ok"], pass_rep)
            self.assertEqual(pass_rep["status"], "PASS")
            self.assertEqual(pass_rep["passed_count"], 5)

            bad_sample = json.loads(json.dumps(sample))
            bad_sample["metrics"]["audio_callback_p99_us"] = 1500.0
            fail_file = _write_json(broot / ".cache" / "harness" / "bench" / "fail.json", bad_sample)
            fail_rep = bench_gate.evaluate_bench_gate(broot, gate=True, sample_path=fail_file)
            self.assertFalse(fail_rep["ok"])
            self.assertEqual(fail_rep["status"], "FAIL")
            self.assertEqual(fail_rep["failed_count"], 1)


class TenSliceEndToEndAcceptanceTests(unittest.TestCase):
    """Category V: 10 representative slices covering L0/L1/L2/L3 + all blocks/escape hatches."""

    def setUp(self) -> None:
        self._ws_tmp = tempfile.TemporaryDirectory()
        self._ext_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._ws_tmp.cleanup)
        self.addCleanup(self._ext_tmp.cleanup)

        self.root = Path(self._ws_tmp.name) / "repo"
        self.root.mkdir(parents=True, exist_ok=True)
        self.approval_dir = Path(self._ext_tmp.name) / "approvals"
        self.approval_dir.mkdir(parents=True, exist_ok=True)

        self._env_patch = patch.dict(
            os.environ,
            {
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "HARNESS_APPROVAL_DIR": str(self.approval_dir),
            },
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

        py_exe = Path(sys.executable).as_posix()
        cfg = json.loads((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"))
        cfg["domains"]["python"]["testDirs"] = ["tests/unit/", "services/model-adapters/tests/", "evals/providers/"]
        cfg["domains"]["python"]["checks"] = [
            f'"{py_exe}" -m unittest discover -s tests/unit -p "test_*.py"'
        ]
        cfg["domains"]["contracts"]["checks"] = [
            f'"{py_exe}" scripts/harness/verify_contracts.py --fixture'
        ]
        cfg["domains"]["persistence"]["checks"] = [
            f'"{py_exe}" scripts/harness/verify_persistence.py'
        ]
        _write_json(self.root / "harness.config.json", cfg)
        _write_text(self.root / "AGENTS.md", (TEMPLATE_ROOT / "AGENTS.md").read_text(encoding="utf-8"))
        _write_text(self.root / ".gitignore", (TEMPLATE_ROOT / ".gitignore").read_text(encoding="utf-8"))
        _write_text(self.root / ".ai" / "handoff.md", (TEMPLATE_ROOT / ".ai" / "handoff.md").read_text(encoding="utf-8"))
        _write_text(self.root / ".ai" / "perf-baseline.json", (TEMPLATE_ROOT / ".ai" / "perf-baseline.json").read_text(encoding="utf-8"))
        _write_text(self.root / "deny.toml", (TEMPLATE_ROOT / "deny.toml").read_text(encoding="utf-8"))

        for sch in ("evidence.schema.json", "review-report.schema.json"):
            _write_text(
                self.root / ".ai" / "schemas" / sch,
                (TEMPLATE_ROOT / ".ai" / "schemas" / sch).read_text(encoding="utf-8"),
            )
        _write_text(
            self.root / ".ai" / "specs" / "TEMPLATE.md",
            (TEMPLATE_ROOT / ".ai" / "specs" / "TEMPLATE.md").read_text(encoding="utf-8"),
        )
        for rule_file in (TEMPLATE_ROOT / ".agents" / "rules").glob("*.md"):
            _write_text(
                self.root / ".agents" / "rules" / rule_file.name,
                rule_file.read_text(encoding="utf-8"),
            )

        # Copy runtime helper scripts & fixtures needed by domain checks / runtime profiles.
        for script_name in (
            "harness_common.py",
            "evidence.py",
            "verify_contracts.py",
            "verify_persistence.py",
            "bench_gate.py",
        ):
            _write_text(
                self.root / "scripts" / "harness" / script_name,
                (HARNESS_DIR / script_name).read_text(encoding="utf-8"),
            )

        shutil.copytree(TEMPLATE_ROOT / "evals", self.root / "evals")
        shutil.copytree(
            TEMPLATE_ROOT / "tests" / "fixtures" / "contracts",
            self.root / "tests" / "fixtures" / "contracts",
        )
        shutil.copytree(
            TEMPLATE_ROOT / "tests" / "fixtures" / "migrations" / "valid",
            self.root / "db" / "migrations",
        )

        _write_text(self.root / "pyproject.toml", "[project]\nname = 'e2e-sandbox'\nversion = '0.1.0'\n")
        _write_text(self.root / "protocols" / "buf.yaml", "version: v2\n")
        _write_text(
            self.root / "protocols" / "example.proto",
            'syntax = "proto3";\npackage example.v1;\nmessage Ping { string id = 1; }\n',
        )
        _write_text(self.root / "packages" / "protocol" / "example_pb.ts", "export interface Ping { id: string; }\n")
        _write_text(self.root / "docs" / "guide.md", "# Guide\nInitial docs.\n")
        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_calc.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import calc\n\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(calc.add(2, 3), 5)\n",
        )

        # Define 10 representative slices (L0, L1, L2, L3)
        self.slices = [
            ("SLICE-01", "L0", "Docs guide update", ["docs/"], False),
            ("SLICE-02", "L1", "Local calc multiply feature", ["services/model-adapters/", "tests/unit/"], False),
            ("SLICE-03", "L1", "Gate block recovery on anti-cheat & missing test", ["services/model-adapters/", "tests/unit/"], False),
            ("SLICE-04", "L2", "Cache adapter with Reviewer return cycle", ["services/model-adapters/", "tests/unit/"], False),
            ("SLICE-05", "L2", "Bounded repair & 180k breaker escape hatch", ["services/model-adapters/", "tests/unit/"], False),
            ("SLICE-06", "L2", "Protobuf contractSync desync block and sync", ["protocols/", "packages/protocol/"], False),
            ("SLICE-07", "L2", "SQLite append-only migration persistence gate", ["db/migrations/"], False),
            ("SLICE-08", "L1", "Policy license update escalated via humanGateWatchPaths", ["deny.toml"], True),
            ("SLICE-09", "L3", "Security adapter with offline evals & external human approval", ["services/model-adapters/", "tests/unit/", "evals/"], True),
            ("SLICE-10", "L3", "Realtime media bench_gate & DORA telemetry closeout", ["services/model-adapters/", "tests/unit/"], True),
        ]

        tasks_list: list[dict[str, Any]] = []
        for tid, risk, title, bounds, human_req in self.slices:
            spec_rel = f".ai/specs/{tid}.md"
            _write_text(
                self.root / spec_rel,
                "\n".join([
                    f"# Task Spec: {tid} - {title}",
                    "Spec-Status: LOCKED",
                    f"Schema-Impact: {'protobuf' if tid == 'SLICE-06' else ('sqlite' if tid == 'SLICE-07' else 'none')}",
                    "Test-Exempt-Reason: N/A" if risk != "L0" else "Test-Exempt-Reason: pure documentation update",
                    f"Human-Gates: {'required' if human_req else 'none'}",
                    f"- Risk: {risk}",
                    f"- Boundary: {', '.join(bounds)}",
                    "- Acceptance: Deterministic gate, isolation, and tree_hash checks pass.",
                    "",
                ]),
            )
            tasks_list.append({
                "id": tid,
                "title": title,
                "riskLevel": risk,
                "status": "TODO",
                "deps": [],
                "boundaries": bounds,
                "specPath": spec_rel,
                "acceptance": "Pass deterministic verification and archive.",
                "owner": None,
                "baseCommit": None,
                "specHash": None,
                "repairAttempts": 0,
            })

        _write_json(self.root / ".ai" / "tasks.json", {"version": 2, "tasks": tasks_list})
        self._git("init", "-q")
        self._git("config", "user.name", "Harness Acceptance")
        self._git("config", "user.email", "acceptance@example.invalid")
        self._git("config", "commit.gpgsign", "false")
        self._git("add", "--", ".")
        self._git("commit", "-qm", "baseline sandbox")

    def _git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args],
            cwd=self.root,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def _commit_paths(self, paths: list[str], message: str) -> str:
        self._git("add", "--", *paths)
        self._git("commit", "-qm", message)
        return self._git("rev-parse", "HEAD").strip()

    def _set_profile_enabled(self, profile_name: str, enabled: bool) -> None:
        cfg_path = self.root / "harness.config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg["profiles"][profile_name]["enabled"] = enabled
        _write_json(cfg_path, cfg)
        self._commit_paths(["harness.config.json"], f"toggle {profile_name}={enabled}")

    def _submit_review(self, task_id: str, *, verdict: str = "PASS", findings: list[dict[str, Any]] | None = None, actor: str = "reviewer-iso") -> dict[str, Any]:
        spec_hash = evidence.compute_spec_hash(self.root, f".ai/specs/{task_id}.md")
        tree_hash = evidence.compute_worktree_tree_hash(self.root)
        rep_path = evidence.record_review_evidence(
            self.root,
            task_id,
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            verdict=verdict,
            findings=findings or [],
            checked_areas=["spec", "diff", "tests"],
            unchecked_areas=["manual-host-gui"],
            reviewer_role="Reviewer",
            summary=f"{task_id} review verdict={verdict}",
        )
        return blueprint.review_slice(self.root, task_id, role="Reviewer", actor=actor, report_path=rep_path)

    def _archive_meta_after_finish(self, task_id: str) -> None:
        to_add = [".ai/tasks.json", ".ai/archive/tasks-done.jsonl"]
        if (self.root / ".ai" / "handoff.md").is_file():
            to_add.append(".ai/handoff.md")
        self._commit_paths(to_add, f"archive {task_id}")

    def test_ten_representative_slices_and_dora_closeout(self) -> None:
        # ------------------------------------------------------------------
        # SLICE-01 (L0): Pure docs + verify TODO -> DONE is hard-blocked
        # ------------------------------------------------------------------
        with self.assertRaises(ValueError):
            task_ledger.complete_task(self.root, "SLICE-01", commit_sha=self._git("rev-parse", "HEAD").strip())

        blueprint.start_slice(self.root, "SLICE-01", actor="builder-01")
        _write_text(self.root / "docs" / "guide.md", "# Guide\nUpdated docs in SLICE-01.\n")
        v1 = blueprint.verify_slice(self.root, "SLICE-01", actor="builder-01")
        self.assertTrue(v1["ok"])
        g1 = blueprint.gate_slice(self.root, "SLICE-01", role="Verifier", actor="verifier-01")
        self.assertTrue(g1["ok"])
        self.assertEqual(g1["eval_status"], "NOT_APPLICABLE")
        # L0 skips mandatory independent review: advance REVIEWING -> READY_TO_COMMIT
        task_ledger.transition_task(self.root, "SLICE-01", "READY_TO_COMMIT", reason="L0 exempt review")
        sha1 = self._commit_paths(["docs/guide.md"], "feat(docs): SLICE-01")
        f1 = blueprint.finish_slice(self.root, "SLICE-01", commit_sha=sha1, actor="builder-01")
        self.assertEqual(f1["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-01")

        # ------------------------------------------------------------------
        # SLICE-02 (L1): First-pass Python feature + unit test happy path
        # ------------------------------------------------------------------
        blueprint.start_slice(self.root, "SLICE-02", actor="builder-02")
        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_calc.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import calc\n\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_add_and_mul(self):\n"
            "        self.assertEqual(calc.add(2, 3), 5)\n"
            "        self.assertEqual(calc.mul(3, 4), 12)\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-02", actor="builder-02")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-02", role="Verifier", actor="verifier-02")["ok"])
        task_ledger.transition_task(self.root, "SLICE-02", "READY_TO_COMMIT", reason="L1 optional review")
        sha2 = self._commit_paths(["services/model-adapters/calc.py", "tests/unit/test_calc.py"], "feat(calc): SLICE-02")
        self.assertEqual(blueprint.finish_slice(self.root, "SLICE-02", commit_sha=sha2, actor="builder-02")["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-02")

        # ------------------------------------------------------------------
        # SLICE-03 (L1): Gate Block (anti-cheat # noqa + missing test), then repair
        # ------------------------------------------------------------------
        blueprint.start_slice(self.root, "SLICE-03", actor="builder-03")
        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b  # noqa\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n\ndef sub(a: int, b: int) -> int:\n    return a - b\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-03", actor="builder-03")["ok"])
        g3_fail = blueprint.gate_slice(self.root, "SLICE-03", role="Verifier", actor="verifier-03")
        self.assertFalse(g3_fail["ok"])
        self.assertIn("anti-cheat", g3_fail["summary"])
        self.assertIn("missing-tests", g3_fail["summary"])
        telemetry.record_failure(
            self.root,
            task_id="SLICE-03",
            stage="gate",
            root_cause="gate_gap",
            domain="python",
            note="Blocked # noqa anti-cheat and missing test update",
        )

        # Builder removes # noqa and adds unit test -> Gate PASS
        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n\ndef sub(a: int, b: int) -> int:\n    return a - b\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_calc.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import calc\n\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_ops(self):\n"
            "        self.assertEqual(calc.add(2, 3), 5)\n"
            "        self.assertEqual(calc.mul(3, 4), 12)\n"
            "        self.assertEqual(calc.sub(9, 4), 5)\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-03", actor="builder-03")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-03", role="Verifier", actor="verifier-03")["ok"])
        task_ledger.transition_task(self.root, "SLICE-03", "READY_TO_COMMIT", reason="L1 repaired")
        sha3 = self._commit_paths(["services/model-adapters/calc.py", "tests/unit/test_calc.py"], "feat(calc): SLICE-03")
        self.assertEqual(blueprint.finish_slice(self.root, "SLICE-03", commit_sha=sha3, actor="builder-03")["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-03")

        # ------------------------------------------------------------------
        # SLICE-04 (L2): Reviewer return -> IMPLEMENTING -> fix -> PASS -> DONE
        # ------------------------------------------------------------------
        blueprint.start_slice(self.root, "SLICE-04", actor="builder-04")
        _write_text(
            self.root / "services" / "model-adapters" / "cache.py",
            "def normalize_key(key: str) -> str:\n    return key.strip()\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_cache.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import cache\n\n"
            "class CacheTests(unittest.TestCase):\n"
            "    def test_key(self):\n"
            "        self.assertEqual(cache.normalize_key(' abc '), 'abc')\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-04", actor="builder-04")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-04", role="Verifier", actor="verifier-04")["ok"])

        rev4_fail = self._submit_review(
            "SLICE-04",
            verdict="FAIL",
            findings=[{"severity": "HIGH", "title": "Empty key allowed", "description": "Must reject empty key."}],
            actor="reviewer-04",
        )
        self.assertFalse(rev4_fail["ok"])
        self.assertEqual(rev4_fail["stage"], "IMPLEMENTING")
        telemetry.record_failure(
            self.root,
            task_id="SLICE-04",
            stage="review",
            root_cause="review_miss",
            domain="python",
            note="Reviewer caught empty key edge case",
        )

        # Builder fixes edge case and re-runs verify -> gate -> review PASS
        _write_text(
            self.root / "services" / "model-adapters" / "cache.py",
            "def normalize_key(key: str) -> str:\n"
            "    cleaned = key.strip()\n"
            "    if not cleaned:\n"
            "        raise ValueError('empty key')\n"
            "    return cleaned\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_cache.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import cache\n\n"
            "class CacheTests(unittest.TestCase):\n"
            "    def test_key(self):\n"
            "        self.assertEqual(cache.normalize_key(' abc '), 'abc')\n"
            "        with self.assertRaises(ValueError):\n"
            "            cache.normalize_key('   ')\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-04", actor="builder-04")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-04", role="Verifier", actor="verifier-04")["ok"])
        rev4_ok = self._submit_review("SLICE-04", verdict="PASS", actor="reviewer-04")
        self.assertTrue(rev4_ok["ok"])
        self.assertEqual(rev4_ok["stage"], "READY_TO_COMMIT")
        sha4 = self._commit_paths(["services/model-adapters/cache.py", "tests/unit/test_cache.py"], "feat(cache): SLICE-04")
        self.assertEqual(blueprint.finish_slice(self.root, "SLICE-04", commit_sha=sha4, actor="builder-04")["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-04")

        # ------------------------------------------------------------------
        # SLICE-05 (L2): 2-Round Repair Breaker + 180k/45-Turn Hard Breaker Escape Hatch
        # ------------------------------------------------------------------
        blueprint.start_slice(self.root, "SLICE-05", actor="builder-05")
        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b + 999  # deliberate bug\n\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n\n"
            "def sub(a: int, b: int) -> int:\n    return a - b\n",
        )
        v5_1 = blueprint.verify_slice(self.root, "SLICE-05", actor="builder-05")
        self.assertFalse(v5_1["ok"])
        self.assertFalse(v5_1["breaker_tripped"])
        v5_2 = blueprint.verify_slice(self.root, "SLICE-05", actor="builder-05")
        self.assertFalse(v5_2["ok"])
        self.assertTrue(v5_2["breaker_tripped"])
        self.assertEqual(v5_2["stage"], "BLOCKED")

        # Verify 150k WARN allows work, while 180k/45 turns OR 2-round breaker denies business write/cmd
        # and permits escape hatch (.ai/handoff.md + git commit + handoff scripts)
        warn_transcript = self.root / ".cache" / "warn_transcript.jsonl"
        _write_text(
            warn_transcript,
            json.dumps({"type": "USER_INPUT", "content": "[TASK:SLICE-05][ROLE:Builder]"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "step_index": 10, "status": "DONE", "input_tokens": 100000, "cache_read_tokens": 55000}) + "\n",
        )
        crit_transcript = self.root / ".cache" / "crit_transcript.jsonl"
        _write_text(
            crit_transcript,
            json.dumps({"type": "USER_INPUT", "content": "[TASK:SLICE-05][ROLE:Builder]"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "step_index": 45, "status": "DONE", "input_tokens": 120000, "cache_read_tokens": 65000}) + "\n",
        )

        # Business edit blocked when repair breaker tripped
        deny_biz_edit = hook_guard.handle_pre_tool(
            {
                "cwd": str(self.root),
                "taskId": "SLICE-05",
                "transcriptPath": str(crit_transcript),
                "toolCall": {"name": "edit_file", "args": {"Path": "services/model-adapters/calc.py"}},
            },
            root=self.root,
        )
        self.assertEqual(deny_biz_edit["decision"], "deny")

        # Build/test command blocked when tripped
        deny_test_cmd = hook_guard.handle_pre_tool(
            {
                "cwd": str(self.root),
                "taskId": "SLICE-05",
                "transcriptPath": str(crit_transcript),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "python -m unittest"}},
            },
            root=self.root,
        )
        self.assertEqual(deny_test_cmd["decision"], "deny")

        # Escape hatch ALLOWS .ai/handoff.md write + git status/add/commit + blueprint handoff
        allow_handoff = hook_guard.handle_pre_tool(
            {
                "cwd": str(self.root),
                "taskId": "SLICE-05",
                "transcriptPath": str(crit_transcript),
                "toolCall": {"name": "write_file", "args": {"Path": ".ai/handoff.md"}},
            },
            root=self.root,
        )
        self.assertEqual(allow_handoff["decision"], "allow")

        allow_git_commit = hook_guard.handle_pre_tool(
            {
                "cwd": str(self.root),
                "taskId": "SLICE-05",
                "transcriptPath": str(crit_transcript),
                "toolCall": {"name": "run_command", "args": {"CommandLine": 'git commit -m "handoff SLICE-05"'}},
            },
            root=self.root,
        )
        self.assertEqual(allow_git_commit["decision"], "allow")

        allow_bp_handoff = hook_guard.handle_pre_tool(
            {
                "cwd": str(self.root),
                "taskId": "SLICE-05",
                "transcriptPath": str(crit_transcript),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "python scripts/harness/blueprint.py handoff SLICE-05"}},
            },
            root=self.root,
        )
        self.assertEqual(allow_bp_handoff["decision"], "allow")

        ho5 = blueprint.handoff_slice(self.root, "SLICE-05", note="Tripped 2-round + 180k breaker; handing off cleanly")
        self.assertTrue(ho5["ok"])
        self.assertLessEqual(len((self.root / ".ai" / "handoff.md").read_text(encoding="utf-8").splitlines()), 40)

        # Human unlocks breaker -> fix bug -> verify -> gate -> review -> DONE
        rst5 = blueprint.reset_breaker(self.root, "SLICE-05", role="Human", actor="human-lead", reason="Fixed root bug after handoff")
        self.assertFalse(rst5["breaker_tripped"])
        # Also verify 150k WARN alone allows business edit once repair breaker is cleared
        allow_warn_edit = hook_guard.handle_pre_tool(
            {
                "cwd": str(self.root),
                "taskId": "SLICE-05",
                "transcriptPath": str(warn_transcript),
                "toolCall": {"name": "edit_file", "args": {"Path": "services/model-adapters/calc.py"}},
            },
            root=self.root,
        )
        self.assertEqual(allow_warn_edit["decision"], "allow")

        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n\n"
            "def sub(a: int, b: int) -> int:\n    return a - b\n\n"
            "def abs_diff(a: int, b: int) -> int:\n    return abs(a - b)\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_calc.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import calc\n\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_ops(self):\n"
            "        self.assertEqual(calc.add(2, 3), 5)\n"
            "        self.assertEqual(calc.mul(3, 4), 12)\n"
            "        self.assertEqual(calc.sub(9, 4), 5)\n"
            "        self.assertEqual(calc.abs_diff(4, 9), 5)\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-05", actor="builder-05")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-05", role="Verifier", actor="verifier-05")["ok"])
        self.assertTrue(self._submit_review("SLICE-05", verdict="PASS", actor="reviewer-05")["ok"])
        sha5 = self._commit_paths(["services/model-adapters/calc.py", "tests/unit/test_calc.py"], "fix(calc): SLICE-05 after breaker reset")
        self.assertEqual(blueprint.finish_slice(self.root, "SLICE-05", commit_sha=sha5, actor="builder-05")["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-05")

        # ------------------------------------------------------------------
        # SLICE-06 (L2): Protobuf contractSync desync block -> regenerate -> PASS
        # ------------------------------------------------------------------
        blueprint.start_slice(self.root, "SLICE-06", actor="builder-06")
        _write_text(
            self.root / "protocols" / "example.proto",
            'syntax = "proto3";\npackage example.v1;\nmessage Ping { string id = 1; int64 ts = 2; }\n',
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-06", actor="builder-06")["ok"])
        g6_fail = blueprint.gate_slice(self.root, "SLICE-06", role="Verifier", actor="verifier-06")
        self.assertFalse(g6_fail["ok"])
        self.assertIn("contract", g6_fail["summary"].lower())

        _write_text(
            self.root / "packages" / "protocol" / "example_pb.ts",
            "export interface Ping { id: string; ts: number; }\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-06", actor="builder-06")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-06", role="Verifier", actor="verifier-06")["ok"])
        self.assertTrue(self._submit_review("SLICE-06", verdict="PASS", actor="reviewer-06")["ok"])
        sha6 = self._commit_paths(["protocols/example.proto", "packages/protocol/example_pb.ts"], "feat(contracts): SLICE-06")
        self.assertEqual(blueprint.finish_slice(self.root, "SLICE-06", commit_sha=sha6, actor="builder-06")["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-06")

        # ------------------------------------------------------------------
        # SLICE-07 (L2): SQLite persistence append-only migration
        # ------------------------------------------------------------------
        blueprint.start_slice(self.root, "SLICE-07", actor="builder-07")
        _write_text(
            self.root / "db" / "migrations" / "0003_audit_log.sql",
            "CREATE TABLE IF NOT EXISTS audit_log (\n"
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
            "  action TEXT NOT NULL,\n"
            "  created_at TEXT NOT NULL\n"
            ");\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-07", actor="builder-07")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-07", role="Verifier", actor="verifier-07")["ok"])
        self.assertTrue(self._submit_review("SLICE-07", verdict="PASS", actor="reviewer-07")["ok"])
        sha7 = self._commit_paths(["db/migrations/0003_audit_log.sql"], "feat(db): SLICE-07 migration")
        self.assertEqual(blueprint.finish_slice(self.root, "SLICE-07", commit_sha=sha7, actor="builder-07")["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-07")

        # ------------------------------------------------------------------
        # SLICE-08 (L1 -> Escalated to WAITING_HUMAN via humanGateWatchPaths)
        # ------------------------------------------------------------------
        blueprint.start_slice(self.root, "SLICE-08", actor="builder-08")
        _write_text(
            self.root / "deny.toml",
            '[licenses]\nallow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]\n',
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-08", actor="builder-08")["ok"])
        g8 = blueprint.gate_slice(self.root, "SLICE-08", role="Verifier", actor="verifier-08")
        self.assertTrue(g8["ok"])
        self.assertTrue(g8["human_gates_required"])
        rev8 = self._submit_review("SLICE-08", verdict="PASS", actor="reviewer-08")
        self.assertEqual(rev8["stage"], "WAITING_HUMAN")

        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "SLICE-08", "READY_TO_COMMIT")
        task_ledger.approve_task(self.root, "SLICE-08", approver="sec-lead", scope="license allowlist", notes="Reviewed ISC")
        sha8 = self._commit_paths(["deny.toml"], "chore(licenses): SLICE-08")
        self.assertEqual(blueprint.finish_slice(self.root, "SLICE-08", commit_sha=sha8, actor="builder-08")["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-08")

        # ------------------------------------------------------------------
        # SLICE-09 (L3): Security / Offline Evals + Out-of-Workspace Human Approval
        #               Anti-Forgery, Tamper Invalidation & Approval Flow
        # ------------------------------------------------------------------
        self._set_profile_enabled("evals", True)
        blueprint.start_slice(self.root, "SLICE-09", actor="builder-09")
        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n\n"
            "def sub(a: int, b: int) -> int:\n    return a - b\n\n"
            "def safe_div(a: int, b: int) -> float:\n"
            "    if b == 0:\n        raise ZeroDivisionError('div by zero')\n"
            "    return a / b\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_calc.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import calc\n\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_ops(self):\n"
            "        self.assertEqual(calc.add(2, 3), 5)\n"
            "        self.assertEqual(calc.mul(3, 4), 12)\n"
            "        self.assertEqual(calc.sub(9, 4), 5)\n"
            "        self.assertEqual(calc.safe_div(8, 2), 4.0)\n",
        )
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-09", actor="builder-09")["ok"])
        g9 = blueprint.gate_slice(self.root, "SLICE-09", role="Verifier", actor="verifier-09")
        self.assertTrue(g9["ok"], g9)
        self.assertEqual(g9["eval_status"], "PASS")
        rev9 = self._submit_review("SLICE-09", verdict="PASS", actor="reviewer-09")
        self.assertEqual(rev9["stage"], "WAITING_HUMAN")

        # hook_guard physically blocks Agent from writing external approval dir or calling approve
        self.assertEqual(
            hook_guard.handle_pre_tool(
                {
                    "cwd": str(self.root),
                    "taskId": "SLICE-09",
                    "toolCall": {"name": "write_file", "args": {"Path": str(self.approval_dir / "ai-harness-template" / "SLICE-09.json")}},
                },
                root=self.root,
            )["decision"],
            "deny",
        )
        self.assertEqual(
            hook_guard.handle_pre_tool(
                {
                    "cwd": str(self.root),
                    "taskId": "SLICE-09",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "python scripts/harness/task_ledger.py approve SLICE-09"}},
                },
                root=self.root,
            )["decision"],
            "deny",
        )

        # Cannot finish without human approval
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "SLICE-09", "READY_TO_COMMIT")

        # Human approves, then 1-byte mutation invalidates old approval & gate evidence
        task_ledger.approve_task(self.root, "SLICE-09", approver="human-lead", scope="L3 security", notes="Initial approval")
        _write_text(
            self.root / "services" / "model-adapters" / "calc.py",
            (self.root / "services" / "model-adapters" / "calc.py").read_text(encoding="utf-8") + "# 1-byte-change\n",
        )
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "SLICE-09", "READY_TO_COMMIT")

        # Re-verify -> re-gate -> re-review -> human re-approves -> commit -> finish -> DONE
        task_ledger.recover_task(self.root, "SLICE-09", to_state="IMPLEMENTING", reason="re-verify after post-approval edit")
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-09", actor="builder-09")["ok"])
        self.assertTrue(blueprint.gate_slice(self.root, "SLICE-09", role="Verifier", actor="verifier-09")["ok"])
        self.assertEqual(self._submit_review("SLICE-09", verdict="PASS", actor="reviewer-09")["stage"], "WAITING_HUMAN")
        task_ledger.approve_task(self.root, "SLICE-09", approver="human-lead", scope="L3 security", notes="Re-approved on fresh tree_hash")
        sha9 = self._commit_paths(["services/model-adapters/calc.py", "tests/unit/test_calc.py"], "feat(security): SLICE-09")
        f9 = blueprint.finish_slice(self.root, "SLICE-09", commit_sha=sha9, actor="builder-09")
        self.assertEqual(f9["stage"], "DONE")
        self.assertEqual(f9["commit_tree_hash"], evidence.compute_commit_tree_hash(self.root, sha9))
        self._archive_meta_after_finish("SLICE-09")
        self._set_profile_enabled("evals", False)

        # ------------------------------------------------------------------
        # SLICE-10 (L3): mediaRealtime bench_gate (fail -> pass) + DORA & Drift GC
        # ------------------------------------------------------------------
        self._set_profile_enabled("mediaRealtime", True)
        blueprint.start_slice(self.root, "SLICE-10", actor="builder-10")
        _write_text(
            self.root / "services" / "model-adapters" / "metrics_hook.py",
            "def status() -> str:\n    return 'ok'\n",
        )
        _write_text(
            self.root / "tests" / "unit" / "test_metrics_hook.py",
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import metrics_hook\n\n"
            "class MetricsHookTests(unittest.TestCase):\n"
            "    def test_status(self):\n"
            "        self.assertEqual(metrics_hook.status(), 'ok')\n",
        )
        # Over-tolerance sample blocks gate
        bad_bench = bench_gate.build_sample_payload(self.root)
        bad_bench["metrics"]["audio_callback_p99_us"] = 1400.0
        _write_json(self.root / ".cache" / "harness" / "bench" / "sample.json", bad_bench)
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-10", actor="builder-10")["ok"])
        g10_fail = blueprint.gate_slice(self.root, "SLICE-10", role="Verifier", actor="verifier-10")
        self.assertFalse(g10_fail["ok"])
        self.assertIn("mediarealtime", g10_fail["summary"].lower())

        # Compliant sample passes gate after re-verify
        good_bench = bench_gate.build_sample_payload(self.root)
        _write_json(self.root / ".cache" / "harness" / "bench" / "sample.json", good_bench)
        self.assertTrue(blueprint.verify_slice(self.root, "SLICE-10", actor="builder-10")["ok"])
        g10_ok = blueprint.gate_slice(self.root, "SLICE-10", role="Verifier", actor="verifier-10")
        self.assertTrue(g10_ok["ok"], g10_ok)
        self.assertEqual(g10_ok["eval_status"], "PASS")
        self.assertEqual(self._submit_review("SLICE-10", verdict="PASS", actor="reviewer-10")["stage"], "WAITING_HUMAN")
        task_ledger.approve_task(self.root, "SLICE-10", approver="human-lead", scope="mediaRealtime bench", notes="Benchmarks green")
        sha10 = self._commit_paths(["services/model-adapters/metrics_hook.py", "tests/unit/test_metrics_hook.py"], "feat(media): SLICE-10")
        f10 = blueprint.finish_slice(self.root, "SLICE-10", commit_sha=sha10, actor="builder-10")
        self.assertEqual(f10["stage"], "DONE")
        self._archive_meta_after_finish("SLICE-10")

        # Verify all 10 slices archived and traced to final.json
        archive_rows = task_ledger._read_archive_rows(self.root)
        self.assertEqual(len(archive_rows), 10)
        for tid, _risk, _title, _bounds, _hr in self.slices:
            traced = evidence.trace_final_evidence(self.root, tid)
            self.assertEqual(traced["final"]["status"], "PASS")
            self.assertTrue(traced["final"]["commit_sha"])

        # DORA telemetry ingestion (priced + unpriced UNKNOWN guard) & defect hotspots
        t_priced = self.root / ".cache" / "s1_transcript.jsonl"
        _write_text(
            t_priced,
            json.dumps({"type": "USER_INPUT", "content": "[TASK:SLICE-01][ROLE:Builder]"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "model": "claude-sonnet-4-5", "input_tokens": 1000, "cache_read_tokens": 2000, "output_tokens": 400}) + "\n",
        )
        telemetry.ingest_transcript(self.root, transcript_path=t_priced, conversation_id="conv-s1")

        t_unknown = self.root / ".cache" / "s2_transcript.jsonl"
        _write_text(
            t_unknown,
            json.dumps({"type": "USER_INPUT", "content": "[TASK:SLICE-02][ROLE:Builder]"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "model": "custom-unpriced-v1", "input_tokens": 1000, "cache_read_tokens": 500, "output_tokens": 200}) + "\n",
        )
        telemetry.ingest_transcript(self.root, transcript_path=t_unknown, conversation_id="conv-s2")

        telemetry.record_defect(self.root, task_id="SLICE-03", root_cause="gate_gap", note="escaped lint check")
        summary = telemetry.compute_dora_summary(self.root)
        overall = summary["overall"]
        self.assertEqual(overall["tasks"], 10)
        self.assertIsNotNone(overall["first_pass_pct"])
        self.assertGreaterEqual(overall["repairs"], 2)
        self.assertGreaterEqual(overall["breakers"], 1)
        self.assertIsNotNone(overall["review_return_pct"])
        self.assertGreaterEqual(overall["defects"], 1)
        # Presence of unpriced model strictly yields UNKNOWN (never $0)
        self.assertEqual(overall["est_cost"], "UNKNOWN")
        self.assertEqual(len(overall["final_evidence_paths"]), 10)
        self.assertTrue(summary["root_cause_hotspots"]["hotspots"])

        # Drift GC generates deterministic L1 debt proposals cleanly
        _write_text(self.root / "services" / "model-adapters" / "dead_example.py", "import os\n\ndef f():\n    return 1\n")
        gc_rep = drift_gc.run_drift_gc(self.root, write_tasks=True)
        self.assertGreaterEqual(gc_rep["findings_count"], 1)
        self.assertGreaterEqual(len(gc_rep["created_tasks"]), 1)
        self.assertTrue(all(t["riskLevel"] == "L1" and t["status"] == "TODO" for t in gc_rep["created_tasks"]))


if __name__ == "__main__":
    unittest.main()
