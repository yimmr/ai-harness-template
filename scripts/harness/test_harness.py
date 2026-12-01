"""Standalone unit tests for the 8-stage AI harness core modules.

H0-01 Frozen Baseline Audit (2026-12-01, HEAD 14a59c68d9a3ddc9d5d5541f884af327e79aedb8):
- git status -s: only untracked docs/AI_HARNESS_CLOSED_LOOP_IMPLEMENTATION_PLAN.md (no other dirty files).
- python -m unittest discover -s scripts/harness -p "test_*.py" -v: 5/5 tests passed.
- python scripts/harness/test_harness.py -v: 5/5 tests passed.
- python -m unittest (at repo root): Ran 0 tests (exit 5; NO TESTS RAN).
- python scripts/harness/doctor.py: coreReady=True (git, python); optional installed: rg, npx, docker;
  optional missing: lefthook, gitleaks, semgrep, repomix, buf.
- python scripts/harness/verify_router.py --gate: Gate passed=True | domains=none | files=1.
- .gitignore: verified .cache/, test-results/, and *.sqlite are ignored.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HARNESS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = HARNESS_DIR.parents[1]
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import brief  # noqa: E402
import doctor  # noqa: E402
import hook_guard  # noqa: E402
import task_ledger  # noqa: E402
import telemetry  # noqa: E402
import verify_router  # noqa: E402

BASELINE_AUDIT_RECORD = {
    "work_package": "H0-01",
    "baseline_head": "14a59c68d9a3ddc9d5d5541f884af327e79aedb8",
    "baseline_unit_tests": 5,
    "root_unittest_discovered": 0,
    "doctor_core_ready": True,
    "doctor_optional_missing": ["lefthook", "gitleaks", "semgrep", "repomix", "buf"],
    "gitignore_verified": [".cache/", "test-results/", "*.sqlite"],
}


class _SandboxMixin:
    def setUp(self):
        cache = TEMPLATE_ROOT / ".cache"
        cache.mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=cache)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)

        self._git("init", "-q")
        (self.root / "harness.config.json").write_text(
            (TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / "AGENTS.md").write_text("# Agents\nKeep concise.\n", encoding="utf-8")
        (self.root / ".ai" / "specs").mkdir(parents=True, exist_ok=True)
        (self.root / ".ai" / "handoff.md").write_text("# Handoff\n- Ready\n", encoding="utf-8")
        (self.root / ".ai" / "tasks.json").write_text(
            (TEMPLATE_ROOT / ".ai" / "tasks.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / "tests").mkdir(exist_ok=True)
        (self.root / "tests" / "sample.test.ts").write_text("test('ok', () => {});\n", encoding="utf-8")
        self._git("add", "--", "harness.config.json", "AGENTS.md", ".ai/handoff.md", ".ai/tasks.json", "tests/sample.test.ts")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "base")

    def _git(self, *args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.PIPE, text=True)


class HarnessTemplateTests(_SandboxMixin, unittest.TestCase):

    def test_task_ledger_dependency_lock_claim_and_complete(self):
        with self.assertRaises(ValueError):
            task_ledger.claim_task(self.root, "DEMO-02")

        claimed = task_ledger.claim_task(self.root, "DEMO-01", owner="main")
        self.assertEqual(claimed["status"], "IN_PROGRESS")
        self.assertEqual(telemetry.read_active_task(self.root)["task_id"], "DEMO-01")

        done = task_ledger.complete_task(self.root, "DEMO-01", commit_sha="abc1234")
        self.assertEqual(done["status"], "DONE")
        self.assertIsNone(telemetry.read_active_task(self.root))

        ready = task_ledger.unlocked_todos(self.root, task_ledger.load_tasks_doc(self.root))
        self.assertEqual([t["id"] for t in ready], ["DEMO-02"])

    def test_brief_startup_task_and_review_packet(self):
        tb = brief.build_task_brief(self.root, "DEMO-01")
        self.assertIsNotNone(tb)
        self.assertTrue(tb["unlocked"])
        self.assertIn(".agents/rules/frontend-ui.md", tb["recommendedRules"])

        (self.root / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (self.root / "apps" / "web" / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
        self._git("add", "--", "apps/web/app.ts")
        pkt = brief.build_review_packet(self.root)
        self.assertIn("apps/web/app.ts", pkt)
        self.assertIn("Affected domains: frontend", pkt)

    def test_verify_router_anti_cheat_and_hot_doc_caps(self):
        # Adding test.skip should be blocked by anti-cheat gate.
        (self.root / "tests" / "sample.test.ts").write_text("test.skip('ok', () => {});\n", encoding="utf-8")
        rep = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep["passed"])
        self.assertTrue(any("anti-cheat" in i for i in rep["issues"]))

        # Reset test file and test hot-doc byte budget enforcement.
        self._git("checkout", "--", "tests/sample.test.ts")
        (self.root / ".ai" / "handoff.md").write_text("x" * 3000 + "\n", encoding="utf-8")
        rep2 = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep2["passed"])
        self.assertTrue(any("hot-doc-bloat" in i for i in rep2["issues"]))

    def test_hook_guard_boundaries_circuit_breaker_and_telemetry(self):
        self.assertEqual(hook_guard.handle_pre_tool({"toolCall": {"name": "run_command", "args": {"CommandLine": "git push"}}, "workspacePaths": [str(self.root)]}, self.root)["decision"], "deny")
        self.assertEqual(hook_guard.handle_pre_tool({"toolCall": {"name": "run_command", "args": {"CommandLine": "git add -A"}}, "workspacePaths": [str(self.root)]}, self.root)["decision"], "deny")
        self.assertEqual(hook_guard.handle_pre_tool({"toolCall": {"name": "read_file", "args": {"Path": str(self.root.parent / "secret.txt")}}, "workspacePaths": [str(self.root)]}, self.root)["decision"], "deny")

        tpath = self.root / ".cache" / "transcript.jsonl"
        tpath.parent.mkdir(parents=True, exist_ok=True)
        tpath.write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "[TASK:DEMO-01][ROLE:Builder] go"}) + "\n"
            + json.dumps({"step_index": 50, "type": "PLANNER_RESPONSE", "input_tokens": 6000, "cache_read_tokens": 310000, "output_tokens": 120}) + "\n",
            encoding="utf-8",
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            res = hook_guard.handle_pre_tool({
                "toolCall": {"name": "read_file", "args": {"Path": str(self.root / "AGENTS.md")}},
                "workspacePaths": [str(self.root)],
                "transcriptPath": str(tpath),
            }, self.root)
        self.assertEqual(res["decision"], "allow")
        self.assertIn("CRITICAL", err.getvalue())

        hook_guard.handle_stop({"transcriptPath": str(tpath), "conversationId": "c1"}, self.root)
        hook_guard.handle_stop({"transcriptPath": str(tpath), "conversationId": "c1"}, self.root)
        entries = telemetry.load_entries(self.root)
        self.assertEqual(len(entries), 1)
        self.assertIn("HIGH_CTX", telemetry.summarize(entries))

    def test_doctor_reports_core_ready(self):
        rep = doctor.inspect_environment()
        self.assertTrue(rep["coreReady"])


class BaselineKnownDefectBoundariesTests(_SandboxMixin, unittest.TestCase):
    """Reproducible baseline boundary records for H0-01 (no functional code fixes here).

    Each test captures an audited H0-01 baseline behavior and notes the downstream
    work package responsible for replacing the defect with enforced behavior.
    """

    def test_gitignore_covers_cache_test_results_and_sqlite(self):
        gitignore_text = (TEMPLATE_ROOT / ".gitignore").read_text(encoding="utf-8")
        for required_pattern in (".cache/", "test-results/", "*.sqlite", "!.env.example"):
            self.assertIn(required_pattern, gitignore_text)

        (self.root / ".gitignore").write_text(gitignore_text, encoding="utf-8")
        for ignored_rel in (".cache/probe.txt", "test-results/out.xml", "data/state.sqlite"):
            proc = subprocess.run(
                ["git", "check-ignore", "-q", ignored_rel],
                cwd=self.root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"Expected .gitignore to ignore {ignored_rel}")

        not_ignored = subprocess.run(
            ["git", "check-ignore", "-q", ".env.example"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(not_ignored.returncode, 0)

        # Baseline root unittest discovery finds 0 tests without `-s scripts/harness -p "test_*.py"`.
        root_unittest = subprocess.run(
            [sys.executable, "-m", "unittest"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(root_unittest.returncode, 5)
        self.assertIn("Ran 0 tests", root_unittest.stderr)

    def test_baseline_verify_router_known_defects(self):
        """Pin verify_router baseline gaps scheduled for H1-03."""
        # 1. Domain checks are selected but not executed (fake completion gate).
        (self.root / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (self.root / "apps" / "web" / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
        rep_domain = verify_router.evaluate_completion_gate(self.root)
        self.assertEqual(rep_domain["domains"], ["frontend"])
        self.assertTrue(rep_domain["passed"])
        self.assertEqual(rep_domain["issues"], [])

        # 2. contractSync mismatch emits a warning only; gate still passes.
        (self.root / "protocols").mkdir(parents=True, exist_ok=True)
        (self.root / "protocols" / "demo.proto").write_text('syntax = "proto3";\n', encoding="utf-8")
        rep_contract = verify_router.evaluate_completion_gate(self.root)
        self.assertTrue(rep_contract["passed"])
        self.assertTrue(any(w.startswith("contract-sync:") for w in rep_contract["warnings"]))

        # 3. Substring '"spec" in deleted.lower()' false-flags non-test files like inspector.ts.
        (self.root / "src").mkdir(parents=True, exist_ok=True)
        inspector = self.root / "src" / "inspector.ts"
        inspector.write_text("export const inspect = () => true;\n", encoding="utf-8")
        self._git("add", "--", "src/inspector.ts")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "add inspector")
        inspector.unlink()
        rep_spec = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_spec["passed"])
        self.assertIn("anti-cheat: test file deleted (src/inspector.ts)", rep_spec["issues"])

        # 4. Untracked new test files with test.skip are missed by git diff anti-cheat scan.
        self._git("checkout", "--", "src/inspector.ts")
        (self.root / "apps" / "web" / "app.ts").unlink()
        (self.root / "protocols" / "demo.proto").unlink()
        (self.root / "tests" / "untracked_new.test.ts").write_text("test.skip('hidden', () => {});\n", encoding="utf-8")
        rep_untracked = verify_router.evaluate_completion_gate(self.root)
        self.assertTrue(rep_untracked["passed"])
        self.assertEqual(rep_untracked["issues"], [])

    def test_baseline_task_ledger_known_defects(self):
        """Pin task_ledger baseline gaps scheduled for H1-01."""
        # 1. TODO -> DONE bypass succeeds without claim, READY_TO_COMMIT, evidence, or real commit.
        done = task_ledger.complete_task(self.root, "DEMO-01", commit_sha="deadbeef0000")
        self.assertEqual(done["status"], "DONE")
        archive_text = (self.root / ".ai" / "archive" / "tasks-done.jsonl").read_text(encoding="utf-8")
        self.assertIn("DEMO-01", archive_text)

        # 2. Missing single-slice lock allows multiple tasks to enter IN_PROGRESS concurrently.
        tasks_doc = {
            "version": 1,
            "tasks": [
                {"id": "SLICE-A", "title": "A", "status": "TODO", "deps": []},
                {"id": "SLICE-B", "title": "B", "status": "TODO", "deps": []},
            ],
        }
        task_ledger.save_tasks_doc(self.root, tasks_doc)
        a = task_ledger.claim_task(self.root, "SLICE-A", owner="builder-a")
        b = task_ledger.claim_task(self.root, "SLICE-B", owner="builder-b")
        self.assertEqual(a["status"], "IN_PROGRESS")
        self.assertEqual(b["status"], "IN_PROGRESS")

    def test_baseline_hook_guard_known_defects_and_hooks_cwd(self):
        """Pin hook_guard and .agents/hooks.json baseline gaps scheduled for H2-01 and H2-02."""
        # 1. Env prefix stripping hides LEFTHOOK=0 and --no-verify is not blocked.
        self.assertIsNone(hook_guard.check_command_policy("LEFTHOOK=0 git commit --no-verify -m wip"))
        # run_command does not enforce protectedPaths on shell commands.
        res_cmd = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat .env"}}, "workspacePaths": [str(self.root)]},
            self.root,
        )
        self.assertEqual(res_cmd["decision"], "allow")

        # 2. AbsolutePath misses hugeReadGuard advisory and PostToolUse syntax check.
        err_read = io.StringIO()
        with contextlib.redirect_stderr(err_read):
            res_read = hook_guard.handle_pre_tool(
                {
                    "toolCall": {"name": "view_file", "args": {"AbsolutePath": str(self.root / ".ai" / "archive" / "tasks-done.jsonl")}},
                    "workspacePaths": [str(self.root)],
                },
                self.root,
            )
        self.assertEqual(res_read["decision"], "allow")
        self.assertEqual(err_read.getvalue(), "")

        bad_py = self.root / "bad_syntax.py"
        bad_py.write_text("def broken(:\n", encoding="utf-8")
        err_post = io.StringIO()
        with contextlib.redirect_stderr(err_post):
            hook_guard.handle_post_tool(
                {"toolCall": {"name": "edit_file", "args": {"AbsolutePath": str(bad_py)}}},
                self.root,
            )
        self.assertEqual(err_post.getvalue(), "")

        # 3. Turn threshold >= maxTurns warns only and still allows edits.
        tpath = self.root / ".cache" / "turns.jsonl"
        tpath.parent.mkdir(parents=True, exist_ok=True)
        tpath.write_text(
            json.dumps({"step_index": 45, "type": "PLANNER_RESPONSE", "input_tokens": 1000, "cache_read_tokens": 0}) + "\n",
            encoding="utf-8",
        )
        err_turn = io.StringIO()
        with contextlib.redirect_stderr(err_turn):
            res_turn = hook_guard.handle_pre_tool(
                {
                    "toolCall": {"name": "edit_file", "args": {"Path": str(self.root / "AGENTS.md")}},
                    "workspacePaths": [str(self.root)],
                    "transcriptPath": str(tpath),
                },
                self.root,
            )
        self.assertEqual(res_turn["decision"], "allow")
        self.assertIn("WARN", err_turn.getvalue())

        # 4. .agents/hooks.json uses ../scripts/harness/hook_guard.py (succeeds in .agents/, fails at repo root).
        hooks_cfg = json.loads((TEMPLATE_ROOT / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        session_cmd = hooks_cfg["ai-harness-guardrails"]["SessionStart"][0]["command"]
        tokens = shlex.split(session_cmd, posix=True)
        self.assertEqual(tokens[1], "../scripts/harness/hook_guard.py")

        ok_proc = subprocess.run([sys.executable, *tokens[1:]], cwd=TEMPLATE_ROOT / ".agents", capture_output=True, text=True)
        self.assertEqual(ok_proc.returncode, 0)
        self.assertIn("injectSteps", ok_proc.stdout)

        bad_proc = subprocess.run([sys.executable, *tokens[1:]], cwd=TEMPLATE_ROOT, capture_output=True, text=True)
        self.assertNotEqual(bad_proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
