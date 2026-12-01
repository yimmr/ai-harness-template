"""TDD unit & integration tests for scripts/harness/blueprint.py (H2-03)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

HARNESS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = HARNESS_DIR.parents[1]
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import blueprint
import evidence
import task_ledger
import telemetry


class _BlueprintSandboxMixin:
    def setUp(self):
        cache = TEMPLATE_ROOT / ".cache"
        cache.mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=cache)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

        self.approval_tmp = tempfile.TemporaryDirectory(dir=cache)
        self.addCleanup(self.approval_tmp.cleanup)
        self.approval_dir = Path(self.approval_tmp.name)

        self.env = patch.dict(
            os.environ,
            {
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "HARNESS_APPROVAL_DIR": str(self.approval_dir),
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)

        self._git("init", "-q")
        cfg = json.loads((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"))
        # Configure python domain check using stdlib unittest (no ruff dependency required in sandbox).
        py_exe = Path(sys.executable).as_posix()
        cfg["domains"]["python"]["checks"] = [
            f'"{py_exe}" -m unittest discover -s evals/providers -p "test_*.py"'
        ]
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        (self.root / "AGENTS.md").write_text("# Agents\nKeep concise.\n", encoding="utf-8")
        (self.root / ".gitignore").write_text(
            (TEMPLATE_ROOT / ".gitignore").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        (self.root / ".agents" / "rules").mkdir(parents=True, exist_ok=True)
        (self.root / ".agents" / "rules" / "contracts-and-services.md").write_text(
            "# Contracts and Services\n- Always verify Python services with unit tests.\n",
            encoding="utf-8",
        )
        (self.root / ".ai" / "specs").mkdir(parents=True, exist_ok=True)
        (self.root / ".ai" / "schemas").mkdir(parents=True, exist_ok=True)
        for sch in ("evidence.schema.json", "review-report.schema.json"):
            (self.root / ".ai" / "schemas" / sch).write_text(
                (TEMPLATE_ROOT / ".ai" / "schemas" / sch).read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        (self.root / ".ai" / "specs" / "TEMPLATE.md").write_text(
            (TEMPLATE_ROOT / ".ai" / "specs" / "TEMPLATE.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / ".ai" / "specs" / "DEMO-01.md").write_text(
            "# Task Spec: DEMO-01 - Python adapter slice\n\n"
            "## 1. Boundary\n- Modify `services/model-adapters/` and `evals/providers/`.\n",
            encoding="utf-8",
        )
        (self.root / ".ai" / "specs" / "DEMO-02.md").write_text(
            "# Task Spec: DEMO-02 - L3 critical adapter slice\n\n"
            "## 1. Boundary\n- Modify `services/model-adapters/` and `evals/providers/`.\n",
            encoding="utf-8",
        )
        (self.root / ".ai" / "handoff.md").write_text(
            "# 当前交接（热状态 · 上限 <= 40 行 / 2.5 KB）\n\n"
            "- **当前阻塞**：无\n",
            encoding="utf-8",
        )
        tasks_doc = {
            "version": 2,
            "tasks": [
                {
                    "id": "DEMO-01",
                    "title": "Implement L2 python adapter",
                    "riskLevel": "L2",
                    "status": "TODO",
                    "deps": [],
                    "boundaries": ["services/model-adapters/", "evals/"],
                    "specPath": ".ai/specs/DEMO-01.md",
                    "acceptance": "Unit tests and completion gate pass.",
                    "owner": None,
                    "baseCommit": None,
                    "specHash": None,
                    "repairAttempts": 0,
                },
                {
                    "id": "DEMO-02",
                    "title": "Implement L3 guarded adapter",
                    "riskLevel": "L3",
                    "status": "TODO",
                    "deps": ["DEMO-01"],
                    "boundaries": ["services/model-adapters/", "evals/"],
                    "specPath": ".ai/specs/DEMO-02.md",
                    "acceptance": "Independent verifier, reviewer, and human approval pass.",
                    "owner": None,
                    "baseCommit": None,
                    "specHash": None,
                    "repairAttempts": 0,
                },
            ],
        }
        (self.root / ".ai" / "tasks.json").write_text(json.dumps(tasks_doc, indent=2) + "\n", encoding="utf-8")

        (self.root / "pyproject.toml").write_text("[project]\nname = 'sandbox'\nversion = '0.1.0'\n", encoding="utf-8")
        (self.root / "services" / "model-adapters").mkdir(parents=True, exist_ok=True)
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (self.root / "evals" / "providers").mkdir(parents=True, exist_ok=True)
        (self.root / "evals" / "providers" / "test_adapter.py").write_text(
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import adapter\n\n"
            "class AdapterTest(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(adapter.add(1, 2), 3)\n",
            encoding="utf-8",
        )
        self._git(
            "add",
            "--",
            "harness.config.json",
            "AGENTS.md",
            ".gitignore",
            ".agents/rules/contracts-and-services.md",
            ".ai/schemas/evidence.schema.json",
            ".ai/schemas/review-report.schema.json",
            ".ai/specs/TEMPLATE.md",
            ".ai/specs/DEMO-01.md",
            ".ai/specs/DEMO-02.md",
            ".ai/handoff.md",
            ".ai/tasks.json",
            "pyproject.toml",
            "services/model-adapters/adapter.py",
            "evals/providers/test_adapter.py",
        )
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "base")

    def _git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args],
            cwd=self.root,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def _commit_all(self, paths: list[str], msg: str) -> str:
        self._git("add", "--", *paths)
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", msg)
        return self._git("rev-parse", "HEAD").strip()

    def _write_review_report(self, task_id: str, *, verdict: str = "PASS", reviewer_role: str = "Reviewer") -> Path:
        spec_rel = f".ai/specs/{task_id}.md"
        spec_hash = evidence.compute_spec_hash(self.root, spec_rel)
        tree_hash = evidence.compute_worktree_tree_hash(self.root)
        return evidence.record_review_evidence(
            self.root,
            task_id,
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            verdict=verdict,
            findings=[],
            checked_areas=["services/model-adapters/adapter.py", "evals/providers/test_adapter.py"],
            unchecked_areas=["live-network"],
            reviewer_role=reviewer_role,
            summary=f"Reviewed {task_id}: {verdict}",
        )

    def _write_external_approval(self, task_id: str, *, decision: str = "APPROVED") -> Path:
        spec_hash = evidence.compute_spec_hash(self.root, f".ai/specs/{task_id}.md")
        tree_hash = evidence.compute_worktree_tree_hash(self.root)
        receipt = {
            "task_id": task_id,
            "decision": decision,
            "approver": "human-lead",
            "approved_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "worktree_tree_hash": tree_hash,
            "spec_hash": spec_hash,
            "scope": f"L3 approval for {task_id}",
        }
        dest = self.approval_dir / "ai-harness-template" / f"{task_id}.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        return dest


class BlueprintStateMachineTests(_BlueprintSandboxMixin, unittest.TestCase):
    def test_start_requires_clean_worktree_enforces_lock_and_compiles_context(self):
        # Dirty worktree must block start.
        (self.root / "services" / "model-adapters" / "dirty.py").write_text("x = 1\n", encoding="utf-8")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.start_slice(self.root, "DEMO-01")
        self.assertEqual(task_ledger.get_task_status(self.root, "DEMO-01")["status"], "TODO")

        # Clean dirty file, create ignored .cache noise -> start should succeed.
        (self.root / "services" / "model-adapters" / "dirty.py").unlink()
        (self.root / ".cache" / "ignored-temp.txt").parent.mkdir(parents=True, exist_ok=True)
        (self.root / ".cache" / "ignored-temp.txt").write_text("ok", encoding="utf-8")

        head_sha = self._git("rev-parse", "HEAD").strip()
        res = blueprint.start_slice(self.root, "DEMO-01", actor="builder-1")
        self.assertEqual(res["stage"], "IMPLEMENTING")
        self.assertEqual(res["base_commit"], head_sha)
        ctx_path = self.root / res["context_packet_path"]
        self.assertTrue(ctx_path.is_file())
        ctx_text = ctx_path.read_text(encoding="utf-8")
        self.assertIn("DEMO-01", ctx_text)
        self.assertIn("Python adapter slice", ctx_text)
        self.assertIn("Always verify Python services with unit tests", ctx_text)

        st = blueprint.read_blueprint_state(self.root, "DEMO-01")
        self.assertEqual(st["stage"], "IMPLEMENTING")
        self.assertEqual(st["base_commit"], head_sha)
        self.assertEqual(st["history"][-1]["role"], "Builder")

        # Dependency / single-slice lock prevents starting DEMO-02 while DEMO-01 is active.
        with self.assertRaises((blueprint.BlueprintError, ValueError)):
            blueprint.start_slice(self.root, "DEMO-02")

    def test_full_l2_and_l3_lifecycle_and_cli_execution(self):
        # 1. L2 happy path via Python API
        blueprint.start_slice(self.root, "DEMO-01", actor="builder-main")
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n",
            encoding="utf-8",
        )
        (self.root / "evals" / "providers" / "test_adapter.py").write_text(
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import adapter\n\n"
            "class AdapterTest(unittest.TestCase):\n"
            "    def test_add_and_mul(self):\n"
            "        self.assertEqual(adapter.add(1, 2), 3)\n"
            "        self.assertEqual(adapter.mul(2, 4), 8)\n",
            encoding="utf-8",
        )

        v_res = blueprint.verify_slice(self.root, "DEMO-01")
        self.assertTrue(v_res["ok"])
        self.assertEqual(v_res["stage"], "VERIFYING")

        g_res = blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")
        self.assertTrue(g_res["ok"])
        self.assertEqual(g_res["stage"], "REVIEWING")
        self.assertTrue((self.root / g_res["review_packet_path"]).is_file())
        packet_text = (self.root / g_res["review_packet_path"]).read_text(encoding="utf-8")
        self.assertIn("Checklist", packet_text)

        self._write_review_report("DEMO-01", verdict="PASS", reviewer_role="Reviewer")
        r_res = blueprint.review_slice(self.root, "DEMO-01", role="Reviewer", actor="reviewer-1")
        self.assertTrue(r_res["ok"])
        self.assertEqual(r_res["stage"], "READY_TO_COMMIT")

        sha1 = self._commit_all(
            ["services/model-adapters/adapter.py", "evals/providers/test_adapter.py"],
            "feat: implement DEMO-01",
        )
        f_res = blueprint.finish_slice(self.root, "DEMO-01", commit_sha=sha1)
        self.assertEqual(f_res["stage"], "DONE")
        self.assertEqual(f_res["commit_sha"], sha1)
        traced = evidence.trace_final_evidence(self.root, "DEMO-01")
        self.assertEqual(traced["commit_sha"], sha1)

        # Persist archived ledger/handoff changes before starting next slice cleanly.
        self._commit_all(
            [".ai/tasks.json", ".ai/handoff.md", ".ai/archive/tasks-done.jsonl"],
            "chore(ledger): archive DEMO-01",
        )

        # 2. L3 path via real CLI subprocesses: review PASS -> WAITING_HUMAN -> human receipt -> finish
        def run_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(HARNESS_DIR / "blueprint.py"), "--root", str(self.root), *cli_args],
                cwd=self.root,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )

        p_start = run_cli("start", "DEMO-02", "--json")
        self.assertEqual(p_start.returncode, 0, p_start.stderr)

        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n\n"
            "def sub(a: int, b: int) -> int:\n    return a - b\n",
            encoding="utf-8",
        )
        (self.root / "evals" / "providers" / "test_adapter.py").write_text(
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import adapter\n\n"
            "class AdapterTest(unittest.TestCase):\n"
            "    def test_ops(self):\n"
            "        self.assertEqual(adapter.add(1, 2), 3)\n"
            "        self.assertEqual(adapter.mul(2, 4), 8)\n"
            "        self.assertEqual(adapter.sub(5, 2), 3)\n",
            encoding="utf-8",
        )

        p_verify = run_cli("verify", "DEMO-02", "--json")
        self.assertEqual(p_verify.returncode, 0, p_verify.stderr)

        p_gate = run_cli("gate", "DEMO-02", "--role", "Verifier", "--json")
        self.assertEqual(p_gate.returncode, 0, p_gate.stderr)

        self._write_review_report("DEMO-02", verdict="PASS", reviewer_role="Reviewer")
        p_rev = run_cli("review", "DEMO-02", "--role", "Reviewer", "--json")
        self.assertEqual(p_rev.returncode, 0, p_rev.stderr)
        rev_data = json.loads(p_rev.stdout)
        self.assertEqual(rev_data["stage"], "WAITING_HUMAN")

        sha2 = self._commit_all(
            ["services/model-adapters/adapter.py", "evals/providers/test_adapter.py"],
            "feat: implement DEMO-02",
        )
        # Missing human approval must FAIL CLOSED.
        p_fin_fail = run_cli("finish", "DEMO-02", "--commit", sha2, "--json")
        self.assertNotEqual(p_fin_fail.returncode, 0)

        # Write external human approval matching committed tree_hash, then finish succeeds.
        self._write_external_approval("DEMO-02", decision="APPROVED")
        p_fin_ok = run_cli("finish", "DEMO-02", "--commit", sha2, "--json")
        self.assertEqual(p_fin_ok.returncode, 0, p_fin_ok.stderr)
        self.assertEqual(json.loads(p_fin_ok.stdout)["stage"], "DONE")
        traced2 = evidence.trace_final_evidence(self.root, "DEMO-02")
        self.assertIn("approval", traced2["refs"])

    def test_illegal_state_jumps_and_stale_tree_rejected(self):
        # Cannot verify/gate/review/finish TODO task.
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.verify_slice(self.root, "DEMO-01")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.gate_slice(self.root, "DEMO-01")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.review_slice(self.root, "DEMO-01")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.finish_slice(self.root, "DEMO-01", commit_sha=self._git("rev-parse", "HEAD").strip())

        blueprint.start_slice(self.root, "DEMO-01")
        # Cannot jump from IMPLEMENTING straight to gate, review, or finish without verify.
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.gate_slice(self.root, "DEMO-01")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.review_slice(self.root, "DEMO-01")

        # Edit after verify -> stale verify tree_hash -> gate must reject.
        blueprint.verify_slice(self.root, "DEMO-01")
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b + 0\n",
            encoding="utf-8",
        )
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.gate_slice(self.root, "DEMO-01")

        # Re-verify -> gate -> edit post-gate -> review must reject stale gate.
        blueprint.verify_slice(self.root, "DEMO-01")
        blueprint.gate_slice(self.root, "DEMO-01")
        self._write_review_report("DEMO-01", verdict="PASS")
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b + 1 - 1\n",
            encoding="utf-8",
        )
        with self.assertRaises((blueprint.BlueprintError, evidence.EvidenceError)):
            blueprint.review_slice(self.root, "DEMO-01")

    def test_verify_repair_breaker_blocks_at_2_and_requires_human_reset(self):
        blueprint.start_slice(self.root, "DEMO-01")
        # Introduce failing test (wrong return value).
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a - b\n",
            encoding="utf-8",
        )

        r1 = blueprint.verify_slice(self.root, "DEMO-01")
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["stage"], "IMPLEMENTING")
        self.assertEqual(r1["repair_count"], 1)
        self.assertFalse(r1["breaker_tripped"])
        self.assertIn("FAIL: test_add", r1["error_signature"])

        # Same logical failure on a different line -> 2nd repair trips breaker & enters BLOCKED.
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "\n# comment shifting lines\ndef add(a: int, b: int) -> int:\n    return a - b\n",
            encoding="utf-8",
        )
        r2 = blueprint.verify_slice(self.root, "DEMO-01")
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["stage"], "BLOCKED")
        self.assertEqual(r2["repair_count"], 2)
        self.assertTrue(r2["breaker_tripped"])
        self.assertEqual(task_ledger.get_task_status(self.root, "DEMO-01")["status"], "BLOCKED")

        # 3rd repair attempt MUST be rejected immediately.
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.verify_slice(self.root, "DEMO-01")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.recover_slice(self.root, "DEMO-01")

        # Non-human roles cannot reset breaker.
        for bad_role in ("Builder", "Verifier", "Reviewer"):
            with self.assertRaises(blueprint.BlueprintError):
                blueprint.reset_breaker(self.root, "DEMO-01", role=bad_role, reason="self-unlock")

        # Human reset-breaker unlocks task back to IMPLEMENTING.
        rst = blueprint.reset_breaker(self.root, "DEMO-01", role="Human", reason="human inspected logs")
        self.assertEqual(rst["stage"], "IMPLEMENTING")
        self.assertFalse(rst["breaker_tripped"])
        self.assertEqual(task_ledger.get_task_status(self.root, "DEMO-01")["status"], "IMPLEMENTING")

        # Fix bug and verify succeeds.
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        r3 = blueprint.verify_slice(self.root, "DEMO-01")
        self.assertTrue(r3["ok"])
        self.assertEqual(r3["stage"], "VERIFYING")

    def test_role_isolation_enforced_across_builder_verifier_reviewer(self):
        # Verifier and Reviewer cannot start a slice.
        for bad_role in ("Verifier", "Reviewer"):
            with self.assertRaises(blueprint.BlueprintError):
                blueprint.start_slice(self.root, "DEMO-01", role=bad_role)

        blueprint.start_slice(self.root, "DEMO-01", role="Builder", actor="agent-builder")

        # Verifier and Reviewer cannot run Builder verify.
        for bad_role in ("Verifier", "Reviewer"):
            with self.assertRaises(blueprint.BlueprintError):
                blueprint.verify_slice(self.root, "DEMO-01", role=bad_role)

        blueprint.verify_slice(self.root, "DEMO-01", role="Builder", actor="agent-builder")

        # Reviewer cannot run gate; L3 gate rejects Builder.
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.gate_slice(self.root, "DEMO-01", role="Reviewer")

        # Simulate Verifier/command mutating business worktree during gate -> MUST fail closed.
        def mutating_eval(root_arg, **kwargs):
            (root_arg / "services" / "model-adapters" / "adapter.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b + 999\n",
                encoding="utf-8",
            )
            return {
                "passed": True,
                "status": "PASS",
                "mode": "gate",
                "task_id": "DEMO-01",
                "paths": ["services/model-adapters/adapter.py"],
                "unknown_paths": [],
                "domains": ["python"],
                "domain_results": {},
                "humanGatesRequired": False,
                "humanGatePaths": [],
                "reviewNotes": [],
                "issues": [],
                "warnings": [],
                "items": [],
            }

        with patch("blueprint.verify_router.evaluate_completion_gate", side_effect=mutating_eval):
            with self.assertRaises(blueprint.BlueprintError):
                blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")

        # Restore file, re-verify, and advance gate normally.
        (self.root / "services" / "model-adapters" / "adapter.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        blueprint.verify_slice(self.root, "DEMO-01", role="Builder", actor="agent-builder")
        blueprint.gate_slice(self.root, "DEMO-01", role="Verifier", actor="agent-verifier")

        # Write a forged review report authored by Builder -> rejected.
        self._write_review_report("DEMO-01", verdict="PASS", reviewer_role="Builder")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.review_slice(self.root, "DEMO-01", role="Builder", actor="agent-builder")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.review_slice(self.root, "DEMO-01", role="Reviewer", actor="agent-reviewer")

        # Proper Reviewer report with same actor ID as Builder -> rejected.
        self._write_review_report("DEMO-01", verdict="PASS", reviewer_role="Reviewer")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.review_slice(self.root, "DEMO-01", role="Reviewer", actor="agent-builder")

        # Proper isolated Reviewer advances to READY_TO_COMMIT.
        res = blueprint.review_slice(self.root, "DEMO-01", role="Reviewer", actor="agent-reviewer")
        self.assertEqual(res["stage"], "READY_TO_COMMIT")

        # Verifier and Reviewer cannot call finish.
        sha = self._git("rev-parse", "HEAD").strip()
        for bad_role in ("Verifier", "Reviewer"):
            with self.assertRaises(blueprint.BlueprintError):
                blueprint.finish_slice(self.root, "DEMO-01", commit_sha=sha, role=bad_role)

    def test_l3_gate_rejects_builder_role(self):
        # Complete DEMO-01 quickly or reset deps in sandbox to test DEMO-02 L3 role check.
        doc = task_ledger.load_tasks_doc(self.root)
        doc["tasks"][1]["deps"] = []
        task_ledger.save_tasks_doc(self.root, doc)
        self._commit_all([".ai/tasks.json"], "unlock demo-02")

        blueprint.start_slice(self.root, "DEMO-02", role="Builder")
        blueprint.verify_slice(self.root, "DEMO-02", role="Builder")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.gate_slice(self.root, "DEMO-02", role="Builder")

    def test_interruption_recovery_never_skips_gates_or_loses_repair_state(self):
        blueprint.start_slice(self.root, "DEMO-01")
        # Simulate crash mid-verify: task in VERIFYING, in_flight=verify, no passing last_verify.
        task_ledger.transition_task(self.root, "DEMO-01", "VERIFYING", reason="simulated mid-verify start")
        st = blueprint.read_blueprint_state(self.root, "DEMO-01")
        st["stage"] = "VERIFYING"
        st["in_flight"] = {"step": "verify", "role": "Builder", "started_at": "2026-12-01T00:00:00Z"}
        st["last_verify"] = None
        blueprint.write_blueprint_state(self.root, "DEMO-01", st)

        # Cannot skip verify via gate or review.
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.gate_slice(self.root, "DEMO-01")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.review_slice(self.root, "DEMO-01")

        # Recover rolls back cleanly to IMPLEMENTING without incrementing repairAttempts.
        rec = blueprint.recover_slice(self.root, "DEMO-01")
        self.assertEqual(rec["stage"], "IMPLEMENTING")
        self.assertIsNone(rec["in_flight"])
        self.assertEqual(task_ledger.get_task_status(self.root, "DEMO-01")["repairAttempts"], 0)

        # Now pass verify, then simulate crash mid-gate (before gate.json written).
        blueprint.verify_slice(self.root, "DEMO-01")
        st2 = blueprint.read_blueprint_state(self.root, "DEMO-01")
        st2["in_flight"] = {"step": "gate", "role": "Verifier", "started_at": "2026-12-01T00:01:00Z"}
        blueprint.write_blueprint_state(self.root, "DEMO-01", st2)

        with self.assertRaises(blueprint.BlueprintError):
            blueprint.review_slice(self.root, "DEMO-01")

        rec2 = blueprint.recover_slice(self.root, "DEMO-01")
        self.assertEqual(rec2["stage"], "VERIFYING")
        self.assertEqual(rec2["next_step"], "gate")

        # Re-running gate succeeds without skipping gate.json.
        g_res = blueprint.gate_slice(self.root, "DEMO-01")
        self.assertTrue(g_res["ok"])
        self.assertEqual(g_res["stage"], "REVIEWING")

        # Tampering blueprint-state.json to claim READY_TO_COMMIT without review.json must fail closed.
        st3 = blueprint.read_blueprint_state(self.root, "DEMO-01")
        st3["stage"] = "READY_TO_COMMIT"
        blueprint.write_blueprint_state(self.root, "DEMO-01", st3)
        with self.assertRaises((blueprint.BlueprintError, ValueError)):
            blueprint.finish_slice(self.root, "DEMO-01", commit_sha=self._git("rev-parse", "HEAD").strip())

        rec3 = blueprint.recover_slice(self.root, "DEMO-01")
        self.assertEqual(rec3["stage"], "REVIEWING")
        self.assertEqual(rec3["next_step"], "review")

    def test_gate_runtime_evals_enabled_pass_and_fail_closed(self):
        # Enable evals profile with custom passing command -> eval.json must be PASS & required=True.
        cfg = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg["profiles"]["evals"]["enabled"] = True
        cfg["profiles"]["evals"]["requiredTools"] = ["python"]
        cfg["profiles"]["evals"]["command"] = [sys.executable, "-c", "print('eval ok')"]
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        self._commit_all(["harness.config.json"], "enable evals profile")

        blueprint.start_slice(self.root, "DEMO-01")
        blueprint.verify_slice(self.root, "DEMO-01")
        g_ok = blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")
        self.assertTrue(g_ok["ok"])
        eval_data = evidence.read_evidence(self.root, "DEMO-01", "eval", verify_worktree=True)
        self.assertEqual(eval_data["status"], "PASS")
        self.assertTrue(eval_data["required"])

        # Now configure failing eval command (worktree changes -> stale gate) -> recover rolls back to IMPLEMENTING.
        cfg["profiles"]["evals"]["command"] = [sys.executable, "-c", "import sys; print('eval fail'); sys.exit(1)"]
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        rec = blueprint.recover_slice(self.root, "DEMO-01")
        self.assertEqual(rec["stage"], "IMPLEMENTING")
        blueprint.verify_slice(self.root, "DEMO-01")
        g_fail = blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")
        self.assertFalse(g_fail["ok"])
        self.assertEqual(g_fail["stage"], "IMPLEMENTING")
        eval_bad = evidence.read_evidence(self.root, "DEMO-01", "eval")
        self.assertEqual(eval_bad["status"], "FAIL")

    def test_review_outcomes_packet_only_and_escape_subcommands(self):
        blueprint.start_slice(self.root, "DEMO-01")
        blueprint.verify_slice(self.root, "DEMO-01")
        blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")

        # Missing review.json fails closed.
        with self.assertRaises((blueprint.BlueprintError, evidence.EvidenceError)):
            blueprint.review_slice(self.root, "DEMO-01", role="Reviewer")

        # --packet-only refreshes packet without advancing state (even by Builder).
        pkt = blueprint.review_slice(self.root, "DEMO-01", role="Builder", packet_only=True)
        self.assertEqual(pkt["stage"], "REVIEWING")
        self.assertTrue((self.root / pkt["review_packet_path"]).is_file())

        # Reviewer verdict FAIL returns task to IMPLEMENTING and invalidates verify/gate.
        self._write_review_report("DEMO-01", verdict="FAIL", reviewer_role="Reviewer")
        r_fail = blueprint.review_slice(self.root, "DEMO-01", role="Reviewer", actor="rev-a")
        self.assertFalse(r_fail["ok"])
        self.assertEqual(r_fail["stage"], "IMPLEMENTING")
        with self.assertRaises(blueprint.BlueprintError):
            blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")

        # Re-verify -> gate -> Reviewer NEEDS_HUMAN advances to WAITING_HUMAN.
        blueprint.verify_slice(self.root, "DEMO-01")
        blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")
        self._write_review_report("DEMO-01", verdict="NEEDS_HUMAN", reviewer_role="Reviewer")
        r_nh = blueprint.review_slice(self.root, "DEMO-01", role="Reviewer", actor="rev-a")
        self.assertTrue(r_nh["ok"])
        self.assertEqual(r_nh["stage"], "WAITING_HUMAN")

        # CLI status and handoff subcommands succeed and preserve handoff caps.
        p_st = subprocess.run(
            [sys.executable, str(HARNESS_DIR / "blueprint.py"), "status", "DEMO-01", "--root", str(self.root), "--json"],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(p_st.returncode, 0, p_st.stderr)
        st_json = json.loads(p_st.stdout)
        self.assertEqual(st_json["stage"], "WAITING_HUMAN")

        p_ho = subprocess.run(
            [
                sys.executable,
                str(HARNESS_DIR / "blueprint.py"),
                "--root",
                str(self.root),
                "handoff",
                "DEMO-01",
                "--note",
                "awaiting human decision",
                "--json",
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(p_ho.returncode, 0, p_ho.stderr)
        self.assertIn("awaiting human decision", (self.root / ".ai" / "handoff.md").read_text(encoding="utf-8"))

    def test_gate_failure_feeds_repair_breaker_to_blocked(self):
        blueprint.start_slice(self.root, "DEMO-01")
        # Write a test suppression marker so verify passes domain test, but gate anti-cheat fails.
        marker = "# " + "noqa"
        (self.root / "evals" / "providers" / "test_adapter.py").write_text(
            "import sys\nimport unittest\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'services' / 'model-adapters'))\n"
            "import adapter\n\n"
            "class AdapterTest(unittest.TestCase):\n"
            "    def test_add(self):\n"
            f"        x = 1  {marker}\n"
            "        self.assertEqual(adapter.add(1, 2), 3)\n",
            encoding="utf-8",
        )
        blueprint.verify_slice(self.root, "DEMO-01")
        g1 = blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")
        self.assertFalse(g1["ok"])
        self.assertEqual(g1["stage"], "IMPLEMENTING")
        self.assertEqual(g1["repair_count"], 1)

        blueprint.verify_slice(self.root, "DEMO-01")
        g2 = blueprint.gate_slice(self.root, "DEMO-01", role="Verifier")
        self.assertFalse(g2["ok"])
        self.assertEqual(g2["stage"], "BLOCKED")
        self.assertTrue(g2["breaker_tripped"])


if __name__ == "__main__":
    unittest.main()
