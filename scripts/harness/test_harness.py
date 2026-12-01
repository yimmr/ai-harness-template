"""Standalone unit tests for the 8-stage AI harness core modules."""
from __future__ import annotations

import contextlib
import io
import json
import os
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


class HarnessTemplateTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
