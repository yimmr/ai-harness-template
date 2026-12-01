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
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

HARNESS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = HARNESS_DIR.parents[1]
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import brief  # noqa: E402
import doctor  # noqa: E402
import evidence  # noqa: E402
import harness_common  # noqa: E402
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


class ProfileMatrixAndDoctorTests(_SandboxMixin, unittest.TestCase):
    """H0-02 tests for domain/profile matrix, manifest probing, run_logged_command, and strict doctor."""

    def test_config_domains_profiles_and_scaffold_files(self):
        cfg = harness_common.load_config(TEMPLATE_ROOT)
        domains = cfg.get("domains") or {}
        for name in ("frontend", "rust", "python", "contracts", "go", "persistence"):
            self.assertIn(name, domains, f"Missing domain '{name}' in harness.config.json")
            dcfg = domains[name]
            self.assertIsInstance(dcfg.get("manifests"), list)
            self.assertTrue(dcfg["manifests"], f"Domain '{name}' must define manifests")
            self.assertIsInstance(dcfg.get("timeoutSeconds"), int)
            self.assertGreater(dcfg["timeoutSeconds"], 0)
            self.assertIsInstance(dcfg.get("required"), bool)
            self.assertIsInstance(dcfg.get("checks"), list)
            self.assertTrue(dcfg["checks"], f"Domain '{name}' must define checks")

        self.assertIn("pnpm exec tsc --noEmit", domains["frontend"]["checks"])
        self.assertIn("cargo clippy --workspace --all-targets -- -D warnings", domains["rust"]["checks"])
        self.assertIn("cargo deny check licenses", domains["rust"]["checks"])
        self.assertIn(
            'python -m unittest discover -s scripts/harness -p "test_*.py"',
            domains["python"]["checks"],
        )
        self.assertTrue(domains["python"].get("testDirs"))
        self.assertEqual(domains["python"].get("harnessTestDir"), "scripts/harness/")
        self.assertIn("buf lint", domains["contracts"]["checks"])
        self.assertIn("python scripts/harness/verify_contracts.py", domains["contracts"]["checks"])
        self.assertEqual(domains["go"]["prefixes"], ["services/gateway/", "cmd/", "internal/"])
        self.assertEqual(domains["go"]["manifests"], ["go.mod"])
        self.assertEqual(domains["go"]["checks"], ["go vet ./...", "go test ./..."])
        self.assertEqual(domains["persistence"]["prefixes"], ["db/migrations/", "crates/storage/"])
        self.assertEqual(domains["persistence"]["manifests"], ["db/migrations/"])
        self.assertEqual(domains["persistence"]["checks"], ["python scripts/harness/verify_persistence.py"])

        profiles = cfg.get("profiles") or {}
        for pname in ("windowsDesktop", "webview", "mediaRealtime", "evals"):
            self.assertIn(pname, profiles, f"Missing profile '{pname}' in harness.config.json")
            self.assertFalse(profiles[pname]["enabled"])
            self.assertEqual(profiles[pname].get("statusWhenDisabled"), "NOT_APPLICABLE")

        # Fallback defaults when harness.config.json is absent.
        missing_dir = self.root / "no-config-dir"
        missing_dir.mkdir()
        fallback = harness_common.load_config(missing_dir)
        self.assertIn("profiles", fallback)

        # deny.toml exists, parses cleanly, and allows MIT/Apache-2.0/BSD/ISC.
        deny_path = TEMPLATE_ROOT / "deny.toml"
        self.assertTrue(deny_path.is_file())
        deny_doc = tomllib.loads(deny_path.read_text(encoding="utf-8"))
        allowed_licenses = set((deny_doc.get("licenses") or {}).get("allow") or [])
        for lic in ("MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"):
            self.assertIn(lic, allowed_licenses)

        # protocols/buf.gen.yaml exists and targets contractSync prefixes.
        buf_gen_path = TEMPLATE_ROOT / "protocols" / "buf.gen.yaml"
        self.assertTrue(buf_gen_path.is_file())
        buf_gen_text = buf_gen_path.read_text(encoding="utf-8")
        self.assertIn("version: v2", buf_gen_text)
        self.assertIn("plugins:", buf_gen_text)
        self.assertIn("services/gateway/gen", buf_gen_text)
        self.assertIn("packages/protocol/ts", buf_gen_text)

    def test_detect_manifests_handles_files_and_directories(self):
        detected_template = harness_common.detect_manifests(TEMPLATE_ROOT)
        self.assertTrue(detected_template["contracts"]["active"])
        self.assertIn("protocols/buf.yaml", detected_template["contracts"]["matched"])
        self.assertFalse(detected_template["go"]["active"])
        self.assertFalse(detected_template["persistence"]["active"])

        detected_before = harness_common.detect_manifests(self.root)
        self.assertFalse(detected_before["go"]["active"])
        self.assertFalse(detected_before["persistence"]["active"])

        (self.root / "go.mod").write_text("module example.com/gateway\n", encoding="utf-8")
        (self.root / "db" / "migrations").mkdir(parents=True, exist_ok=True)
        detected_after = harness_common.detect_manifests(self.root)
        self.assertTrue(detected_after["go"]["active"])
        self.assertEqual(detected_after["go"]["matched"], ["go.mod"])
        self.assertTrue(detected_after["persistence"]["active"])
        self.assertEqual(detected_after["persistence"]["matched"], ["db/migrations/"])

    def test_run_logged_command_success_failure_timeout_and_validation(self):
        # 1. Success with output > tail_lines: full log on disk, compressed tail returned.
        res_ok = harness_common.run_logged_command(
            [sys.executable, "-c", "for i in range(1, 26): print(f'line-{i}')"],
            self.root,
            "ok-cmd",
            tail_lines=5,
            timeout=30,
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["returncode"], 0)
        self.assertFalse(res_ok["timed_out"])
        log_file = Path(res_ok["log_path"])
        self.assertTrue(log_file.is_file())
        self.assertIn(".cache/logs/", res_ok["log_relpath"])
        log_text = log_file.read_text(encoding="utf-8")
        self.assertIn("line-1", log_text)
        self.assertIn("line-25", log_text)
        self.assertEqual(len(res_ok["tail_lines"]), 5)
        self.assertIn("line-25", res_ok["tail"])
        self.assertNotIn("line-1\n", res_ok["tail"])
        self.assertTrue(res_ok["truncated"])

        # 2. Non-zero exit writes stderr and returns ok=False + non-zero returncode.
        res_fail = harness_common.run_logged_command(
            [sys.executable, "-c", "import sys; print('boom-err', file=sys.stderr); sys.exit(3)"],
            self.root,
            "fail-cmd",
            tail_lines=10,
            timeout=30,
        )
        self.assertFalse(res_fail["ok"])
        self.assertEqual(res_fail["returncode"], 3)
        self.assertIn("boom-err", res_fail["tail"])
        self.assertIn("boom-err", Path(res_fail["log_path"]).read_text(encoding="utf-8"))

        # 3. Timeout returns timed_out=True and non-zero returncode while logging.
        res_to = harness_common.run_logged_command(
            [sys.executable, "-c", "import time; print('starting', flush=True); time.sleep(5)"],
            self.root,
            "timeout-cmd",
            tail_lines=10,
            timeout=0.2,
        )
        self.assertFalse(res_to["ok"])
        self.assertTrue(res_to["timed_out"])
        self.assertNotEqual(res_to["returncode"], 0)
        self.assertTrue(Path(res_to["log_path"]).is_file())

        # 4. Missing executable returns ok=False cleanly and writes log.
        res_missing = harness_common.run_logged_command(
            ["definitely_missing_harness_binary_xyz_123"],
            self.root,
            "missing-bin",
            tail_lines=5,
            timeout=10,
        )
        self.assertFalse(res_missing["ok"])
        self.assertNotEqual(res_missing["returncode"], 0)
        self.assertTrue(Path(res_missing["log_path"]).is_file())

        # 5. Boundary: tail_lines=0 returns empty tail while still writing full log.
        res_zero = harness_common.run_logged_command(
            [sys.executable, "-c", "print('hello-zero')"],
            self.root,
            "zero-tail",
            tail_lines=0,
            timeout=10,
        )
        self.assertTrue(res_zero["ok"])
        self.assertEqual(res_zero["tail"], "")
        self.assertEqual(res_zero["tail_lines"], [])
        self.assertIn("hello-zero", Path(res_zero["log_path"]).read_text(encoding="utf-8"))

        # 6. Negative: string commands (shell=True style) or empty argv are rejected.
        with self.assertRaises(ValueError):
            harness_common.run_logged_command("echo forbidden", self.root, "bad-str")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            harness_common.run_logged_command([], self.root, "bad-empty")

    def test_doctor_profiles_and_strict_mode(self):
        # Core strict passes on template root even when optional OSS tools are missing.
        with patch("shutil.which", side_effect=lambda name: f"/bin/{name}" if name in {"git", "python"} else None):
            out_core = io.StringIO()
            with contextlib.redirect_stdout(out_core):
                rc_core = doctor.main(["--profile", "core", "--strict", "--root", str(TEMPLATE_ROOT), "--json"])
            self.assertEqual(rc_core, 0)
            rep_core = json.loads(out_core.getvalue())
            self.assertTrue(rep_core["coreReady"])
            self.assertTrue(rep_core["profileReady"])
            self.assertEqual(rep_core["profiles"]["core"]["status"], "enabled")
            self.assertEqual(rep_core["profiles"]["core"]["missing"], [])
            self.assertEqual(rep_core["profiles"]["windowsDesktop"]["status"], "disabled")
            self.assertEqual(rep_core["profiles"]["windowsDesktop"]["effective_status"], "NOT_APPLICABLE")
            self.assertIn("fix_hint", rep_core["profiles"]["windowsDesktop"])

            # Full non-strict succeeds when core is ready, while reporting missing tools.
            out_full_non = io.StringIO()
            with contextlib.redirect_stdout(out_full_non):
                rc_full_non = doctor.main(["--profile", "full", "--root", str(TEMPLATE_ROOT), "--json"])
            self.assertEqual(rc_full_non, 0)
            rep_full_non = json.loads(out_full_non.getvalue())
            self.assertFalse(rep_full_non["profileReady"])
            self.assertIn("gitleaks", rep_full_non["profiles"]["full"]["missing"])
            self.assertIn("buf", rep_full_non["profiles"]["full"]["missing"])

            # Full strict fails non-zero and prints missing tools + fix_hint.
            out_full_strict = io.StringIO()
            with contextlib.redirect_stdout(out_full_strict):
                rc_full_strict = doctor.main(["--profile", "full", "--strict", "--root", str(TEMPLATE_ROOT)])
            self.assertNotEqual(rc_full_strict, 0)
            txt = out_full_strict.getvalue()
            self.assertIn("gitleaks", txt)
            self.assertIn("buf", txt)
            self.assertIn("fix_hint", txt)
            self.assertIn("disabled", txt)

            # Devbox and CI strict also fail when required tools are missing.
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(doctor.main(["--profile", "devbox", "--strict", "--root", str(TEMPLATE_ROOT)]), 0)
                self.assertNotEqual(doctor.main(["--profile", "ci", "--strict", "--root", str(TEMPLATE_ROOT)]), 0)

        # Full strict passes when all required tools are available.
        with patch("shutil.which", side_effect=lambda name: f"/bin/{name}"):
            out_all = io.StringIO()
            with contextlib.redirect_stdout(out_all):
                rc_all = doctor.main(["--profile", "full", "--strict", "--root", str(TEMPLATE_ROOT), "--json"])
            self.assertEqual(rc_all, 0)
            rep_all = json.loads(out_all.getvalue())
            self.assertTrue(rep_all["profileReady"])
            self.assertEqual(rep_all["profiles"]["full"]["missing"], [])

        # Enabled host profile in sandbox fails core --strict if its required tool is missing.
        cfg = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg["profiles"]["evals"]["enabled"] = True
        cfg["profiles"]["evals"]["requiredTools"] = ["missing_eval_tool_abc"]
        cfg["profiles"]["evals"]["fixHint"] = "Install eval runner."
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")

        out_host = io.StringIO()
        with contextlib.redirect_stdout(out_host):
            rc_host = doctor.main(["--profile", "core", "--strict", "--root", str(self.root), "--json"])
        self.assertNotEqual(rc_host, 0)
        rep_host = json.loads(out_host.getvalue())
        self.assertFalse(rep_host["profileReady"])
        self.assertEqual(rep_host["profiles"]["evals"]["status"], "enabled")
        self.assertIn("missing_eval_tool_abc", rep_host["profiles"]["evals"]["missing"])
        self.assertIn("missing_eval_tool_abc", rep_host["missingRequired"])


class EvidenceLedgerTests(_SandboxMixin, unittest.TestCase):
    """H1-02 tests for evidence.py, .ai/schemas/*.json, subtree tree_hash, and fail-closed validation."""

    def _spec_file(self, rel: str = ".ai/specs/H1-02-TEST.md", content: str = "# Spec\n- Boundary: src/\n") -> str:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return rel

    def _copy_schemas_to_sandbox(self) -> None:
        dst = self.root / ".ai" / "schemas"
        dst.mkdir(parents=True, exist_ok=True)
        for name in ("evidence.schema.json", "review-report.schema.json"):
            (dst / name).write_text((TEMPLATE_ROOT / ".ai" / "schemas" / name).read_text(encoding="utf-8"), encoding="utf-8")

    def test_schemas_exist_and_define_required_enums_and_kinds(self):
        ev_schema_path = TEMPLATE_ROOT / ".ai" / "schemas" / "evidence.schema.json"
        rv_schema_path = TEMPLATE_ROOT / ".ai" / "schemas" / "review-report.schema.json"
        self.assertTrue(ev_schema_path.is_file())
        self.assertTrue(rv_schema_path.is_file())

        ev_schema = json.loads(ev_schema_path.read_text(encoding="utf-8"))
        rv_schema = json.loads(rv_schema_path.read_text(encoding="utf-8"))
        self.assertEqual(
            set(ev_schema["properties"]["kind"]["enum"]),
            {"task", "gate", "eval", "review", "approval", "final"},
        )
        self.assertEqual(
            set(ev_schema["properties"]["status"]["enum"]),
            {"PASS", "FAIL", "SKIPPED", "NOT_APPLICABLE", "BLOCKED"},
        )
        for key in ("task_id", "verdict", "findings", "checked_areas", "unchecked_areas", "worktree_tree_hash", "spec_hash"):
            self.assertIn(key, rv_schema["required"])

    def test_worktree_tree_hash_excludes_meta_files_and_tracks_business_mutations(self):
        h0 = evidence.compute_worktree_tree_hash(self.root)
        self.assertRegex(h0, r"^[0-9a-f]{64}$")

        # Modifying .ai/tasks.json, .ai/handoff.md, and .cache/ must NOT change business subtree tree_hash.
        (self.root / ".ai" / "tasks.json").write_text('{"version": 1, "tasks": [{"id": "X"}]}\n', encoding="utf-8")
        (self.root / ".ai" / "handoff.md").write_text("# Handoff\n- Updated status\n", encoding="utf-8")
        (self.root / ".cache" / "ephemeral.log").parent.mkdir(parents=True, exist_ok=True)
        (self.root / ".cache" / "ephemeral.log").write_text("noise\n", encoding="utf-8")
        self.assertEqual(evidence.compute_worktree_tree_hash(self.root), h0)

        # Adding an untracked business file immediately changes tree_hash.
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "src" / "feature.py").write_text("def run():\n    return 1\n", encoding="utf-8")
        h_added = evidence.compute_worktree_tree_hash(self.root)
        self.assertNotEqual(h_added, h0)

        # Modifying 1 byte in a tracked file changes tree_hash.
        (self.root / "AGENTS.md").write_text("# Agents\nKeep concise!\n", encoding="utf-8")
        h_mod = evidence.compute_worktree_tree_hash(self.root)
        self.assertNotEqual(h_mod, h_added)

        # Deleting a tracked file changes tree_hash.
        (self.root / "tests" / "sample.test.ts").unlink()
        h_del = evidence.compute_worktree_tree_hash(self.root)
        self.assertNotEqual(h_del, h_mod)

        # Committing business files (while leaving .ai/tasks.json & .ai/handoff.md dirty) yields identical commit tree_hash.
        self._git("add", "--", "src/feature.py", "AGENTS.md")
        self._git("rm", "-q", "--", "tests/sample.test.ts")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "biz")
        sha = self._git("rev-parse", "HEAD").strip()
        self.assertEqual(evidence.compute_commit_tree_hash(self.root, sha), h_del)

        # Fail-closed on non-git dir or invalid commit SHA.
        non_git = self.root / ".cache" / "not-git"
        non_git.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(evidence.EvidenceError):
            evidence.compute_worktree_tree_hash(non_git)
        with self.assertRaises(evidence.EvidenceError):
            evidence.compute_commit_tree_hash(self.root, "0000000deadbeef")

    def test_required_skipped_rule_and_status_semantics(self):
        self._copy_schemas_to_sandbox()
        spec_rel = self._spec_file()
        spec_hash = evidence.compute_spec_hash(self.root, spec_rel)
        tree_hash = evidence.compute_worktree_tree_hash(self.root)

        self.assertEqual(
            evidence.compute_overall_status([
                {"name": "lint", "status": "PASS", "required": True},
                {"name": "unit", "status": "SKIPPED", "required": True},
            ]),
            "FAIL",
        )
        self.assertEqual(
            evidence.compute_overall_status([
                {"name": "lint", "status": "PASS", "required": True},
                {"name": "opt", "status": "SKIPPED", "required": False},
                {"name": "host", "status": "NOT_APPLICABLE", "required": False},
            ]),
            "PASS",
        )

        # Writing gate evidence with Required=SKIPPED item produces status=FAIL and non-passing.
        gate_path = evidence.record_gate_evidence(
            self.root,
            "TASK-REQ-SKIP",
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            domains=["python"],
            changed_paths=["src/app.py"],
            items=[
                {"name": "python:unittest", "status": "SKIPPED", "required": True, "summary": "skipped unexpectedly"},
            ],
        )
        gate_data = evidence.read_evidence(self.root, "TASK-REQ-SKIP", "gate")
        self.assertEqual(gate_data["status"], "FAIL")
        self.assertEqual(evidence.effective_status(gate_data), "FAIL")
        self.assertFalse(evidence.is_passing_evidence(gate_data))

        # Forging status=PASS on disk when a required item is SKIPPED must fail closed.
        forged = dict(gate_data)
        forged["status"] = "PASS"
        gate_path.write_text(json.dumps(forged, indent=2), encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError):
            evidence.read_evidence(self.root, "TASK-REQ-SKIP", "gate")

        # Top-level required=True with status=SKIPPED must evaluate as FAIL and fail closed.
        top_skip = dict(gate_data)
        top_skip["required"] = True
        top_skip["status"] = "SKIPPED"
        top_skip["items"] = []
        self.assertEqual(evidence.effective_status(top_skip), "FAIL")
        self.assertFalse(evidence.is_passing_evidence(top_skip))
        gate_path.write_text(json.dumps(top_skip, indent=2), encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError):
            evidence.read_evidence(self.root, "TASK-REQ-SKIP", "gate")

        # Non-required NOT_APPLICABLE eval passes, whereas required NOT_APPLICABLE does not pass.
        evidence.record_eval_evidence(
            self.root,
            "TASK-REQ-SKIP",
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            scope="none",
            status="NOT_APPLICABLE",
            required=False,
        )
        eval_na = evidence.read_evidence(self.root, "TASK-REQ-SKIP", "eval")
        self.assertTrue(evidence.is_passing_evidence(eval_na))
        eval_req_na = {**eval_na, "required": True}
        self.assertFalse(evidence.is_passing_evidence(eval_req_na))

    def test_schema_validation_rejects_missing_fields_bad_types_and_corrupt_files(self):
        self._copy_schemas_to_sandbox()
        spec_rel = self._spec_file()
        spec_hash = evidence.compute_spec_hash(self.root, spec_rel)
        tree_hash = evidence.compute_worktree_tree_hash(self.root)

        # Missing required fields & bad hash format & boolean-as-integer trap.
        bad_payloads = [
            {"kind": "gate", "task_id": "T1"},  # missing fields
            {
                "schema_version": True,  # bool is subclass of int in Python!
                "kind": "gate",
                "task_id": "T1",
                "status": "PASS",
                "required": True,
                "spec_hash": spec_hash,
                "worktree_tree_hash": tree_hash,
                "created_at": "2026-12-01T12:00:00Z",
                "items": [],
                "domains": [],
                "changed_paths": [],
                "issues": [],
                "warnings": [],
                "human_gates_required": False,
            },
            {
                "schema_version": 1,
                "kind": "gate",
                "task_id": "T1",
                "status": "BOGUS",
                "required": True,
                "spec_hash": "not-a-sha256",
                "worktree_tree_hash": tree_hash,
                "created_at": "2026-12-01T12:00:00Z",
                "items": [],
                "domains": [],
                "changed_paths": [],
                "issues": [],
                "warnings": [],
                "human_gates_required": False,
                "unexpected_extra_key": 1,
            },
        ]
        for bad in bad_payloads:
            errs = evidence.validate_evidence_payload(self.root, bad)
            self.assertTrue(errs, f"Expected validation errors for {bad}")
            with self.assertRaises(evidence.EvidenceError):
                evidence.write_evidence(self.root, "T1", "gate", bad)

        # Review report validation: unresolved CRITICAL/HIGH finding cannot pass.
        bad_review = {
            "task_id": "T1",
            "verdict": "PASS",
            "findings": [
                {"severity": "CRITICAL", "title": "Auth bypass", "description": "Missing check", "resolved": False}
            ],
            "checked_areas": ["auth"],
            "unchecked_areas": [],
            "worktree_tree_hash": tree_hash,
            "spec_hash": spec_hash,
        }
        self.assertTrue(evidence.validate_review_report(self.root, bad_review))
        with self.assertRaises(evidence.EvidenceError):
            evidence.record_review_evidence(
                self.root,
                "T1",
                spec_hash=spec_hash,
                worktree_tree_hash=tree_hash,
                verdict="PASS",
                findings=bad_review["findings"],
                checked_areas=["auth"],
                unchecked_areas=[],
            )

        # Corrupt JSON on disk fails closed.
        corrupt_path = evidence.evidence_path(self.root, "T1", "gate")
        corrupt_path.parent.mkdir(parents=True, exist_ok=True)
        corrupt_path.write_text("{corrupt json", encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError):
            evidence.read_evidence(self.root, "T1", "gate")

        # Corrupt schema file in sandbox fails closed.
        (self.root / ".ai" / "schemas" / "evidence.schema.json").write_text("{broken", encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError):
            evidence.validate_evidence_payload(self.root, bad_payloads[0])

    def test_secret_and_privacy_prohibition_and_sanitization(self):
        self._copy_schemas_to_sandbox()
        spec_rel = self._spec_file()
        spec_hash = evidence.compute_spec_hash(self.root, spec_rel)
        tree_hash = evidence.compute_worktree_tree_hash(self.root)

        # Writing raw secret into summary must be rejected before disk write.
        with self.assertRaises(evidence.EvidenceError):
            evidence.record_gate_evidence(
                self.root,
                "TASK-SEC",
                spec_hash=spec_hash,
                worktree_tree_hash=tree_hash,
                domains=["python"],
                changed_paths=["src/app.py"],
                items=[
                    {"name": "scan", "status": "FAIL", "required": True, "summary": "leaked key sk-live-abcdef1234567890abcd"}
                ],
            )
        self.assertFalse(evidence.evidence_path(self.root, "TASK-SEC", "gate").exists())

        # Sanitizer strips secrets & PII cleanly, allowing safe persistence.
        clean_summary = evidence.sanitize_summary(
            "Found sk-live-abcdef1234567890abcd and email alice@gmail.com in ghp_1234567890abcdef12345678"
        )
        self.assertNotIn("sk-live-", clean_summary)
        self.assertNotIn("alice@gmail.com", clean_summary)
        self.assertNotIn("ghp_1234567890", clean_summary)
        self.assertIn("[REDACTED]", clean_summary)

        path = evidence.record_gate_evidence(
            self.root,
            "TASK-SEC",
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            domains=["python"],
            changed_paths=["src/app.py"],
            items=[{"name": "scan", "status": "FAIL", "required": True, "summary": clean_summary}],
        )
        loaded = evidence.read_evidence(self.root, "TASK-SEC", "gate")
        self.assertEqual(loaded["status"], "FAIL")

        # Tampering file on disk to re-inject a secret fails closed on read.
        tampered = dict(loaded)
        tampered["summary"] = "-----BEGIN RSA PRIVATE KEY-----"
        path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError):
            evidence.read_evidence(self.root, "TASK-SEC", "gate")

    def test_six_evidence_lifecycle_and_final_reverse_traceability(self):
        self._copy_schemas_to_sandbox()
        spec_rel = self._spec_file(".ai/specs/TASK-101.md", "# Spec TASK-101\n- Only touch src/\n")
        self._git(
            "add",
            "--",
            spec_rel,
            ".ai/schemas/evidence.schema.json",
            ".ai/schemas/review-report.schema.json",
        )
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "add spec")
        base_sha = self._git("rev-parse", "HEAD").strip()
        spec_hash = evidence.compute_spec_hash(self.root, spec_rel)

        # 1. Task claim evidence at T0.
        t0_hash = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_task_evidence(
            self.root,
            "TASK-101",
            title="Implement feature",
            risk_level="L3",
            owner="Builder",
            spec_path=spec_rel,
            spec_hash=spec_hash,
            base_commit=base_sha,
            boundaries=["src/"],
            worktree_tree_hash=t0_hash,
        )

        # 2. Implement business code (T1 != T0).
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "src" / "feature.py").write_text("VALUE = 42\n", encoding="utf-8")
        t1_hash = evidence.compute_worktree_tree_hash(self.root)
        self.assertNotEqual(t1_hash, t0_hash)

        # 3. Record gate, eval, review, approval at T1.
        evidence.record_gate_evidence(
            self.root,
            "TASK-101",
            spec_hash=spec_hash,
            worktree_tree_hash=t1_hash,
            domains=["python"],
            changed_paths=["src/feature.py"],
            items=[{"name": "python:unittest", "status": "PASS", "required": True, "summary": "1/1 ok"}],
        )
        evidence.record_eval_evidence(
            self.root,
            "TASK-101",
            spec_hash=spec_hash,
            worktree_tree_hash=t1_hash,
            scope="offline-evals",
            total_cases=5,
            passed_cases=5,
            failed_cases=0,
            critical_failures=0,
            items=[{"name": "prompt-injection", "status": "PASS", "required": True}],
        )
        evidence.record_review_evidence(
            self.root,
            "TASK-101",
            spec_hash=spec_hash,
            worktree_tree_hash=t1_hash,
            verdict="PASS",
            findings=[],
            checked_areas=["spec", "src/feature.py"],
            unchecked_areas=[],
        )

        # Missing L3 approval must fail record_final_evidence before commit/approval!
        self._git("add", "--", "src/feature.py")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "feat")
        feat_sha = self._git("rev-parse", "HEAD").strip()

        with self.assertRaises(evidence.EvidenceError):
            evidence.record_final_evidence(
                self.root,
                "TASK-101",
                commit_sha=feat_sha,
                risk_level="L3",
                spec_hash=spec_hash,
            )

        # Record L3 approval bound to T1.
        evidence.record_approval_evidence(
            self.root,
            "TASK-101",
            spec_hash=spec_hash,
            worktree_tree_hash=t1_hash,
            decision="APPROVED",
            approver="human-lead",
            scope="L3:offline-evals",
            approved_at="2026-12-01T13:00:00Z",
        )

        # Tampering worktree after gate must fail verify_worktree check!
        (self.root / "src" / "feature.py").write_text("VALUE = 99\n", encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError):
            evidence.read_evidence(self.root, "TASK-101", "gate", verify_worktree=True)
        # Restore committed state; meta edits to tasks.json/handoff.md remain allowed.
        self._git("checkout", "--", "src/feature.py")
        (self.root / ".ai" / "tasks.json").write_text('{"version": 1, "tasks": []}\n', encoding="utf-8")
        gate_ok = evidence.read_evidence(self.root, "TASK-101", "gate", verify_worktree=True)
        self.assertEqual(gate_ok["worktree_tree_hash"], t1_hash)

        # 4. Finalize & reverse-trace all 5 upstream artifacts from final.json.
        final_path = evidence.record_final_evidence(
            self.root,
            "TASK-101",
            commit_sha=feat_sha,
            risk_level="L3",
            spec_hash=spec_hash,
            telemetry={"turns": 8, "max_ctx_tokens": 42000, "repair_attempts": 0, "first_pass": True, "estimated_cost": "UNKNOWN", "escaped_defects": 0},
        )
        self.assertTrue(final_path.is_file())
        traced = evidence.trace_final_evidence(self.root, "TASK-101")
        self.assertEqual(set(traced["refs"].keys()), {"task", "gate", "eval", "review", "approval"})
        self.assertEqual(traced["commit_sha"], feat_sha)
        self.assertEqual(traced["worktree_tree_hash"], t1_hash)

        # Tampering an upstream evidence file breaks sha256 trace verification!
        gate_file = evidence.evidence_path(self.root, "TASK-101", "gate")
        gate_obj = json.loads(gate_file.read_text(encoding="utf-8"))
        gate_obj["summary"] = "altered-after-final"
        gate_file.write_text(json.dumps(gate_obj, indent=2), encoding="utf-8")
        with self.assertRaises(evidence.EvidenceError):
            evidence.trace_final_evidence(self.root, "TASK-101")

        # Path traversal task_id is rejected.
        with self.assertRaises(evidence.EvidenceError):
            evidence.evidence_path(self.root, "../escape", "gate")

    def test_evidence_cli_commands(self):
        self._copy_schemas_to_sandbox()
        spec_rel = self._spec_file()
        spec_hash = evidence.compute_spec_hash(self.root, spec_rel)
        tree_hash = evidence.compute_worktree_tree_hash(self.root)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = evidence.main(["tree-hash", "--root", str(self.root), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["worktree_tree_hash"], tree_hash)

        gate_path = evidence.record_gate_evidence(
            self.root,
            "CLI-01",
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            domains=["python"],
            changed_paths=[],
            items=[{"name": "unit", "status": "PASS", "required": True}],
        )
        out_val = io.StringIO()
        with contextlib.redirect_stdout(out_val):
            rc_val = evidence.main(["validate", str(gate_path), "--kind", "gate", "--verify-worktree", "--root", str(self.root), "--json"])
        self.assertEqual(rc_val, 0)
        self.assertTrue(json.loads(out_val.getvalue())["ok"])

        # Modify worktree -> validate --verify-worktree fails non-zero.
        (self.root / "AGENTS.md").write_text("# Modified\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_stale = evidence.main(["validate", str(gate_path), "--kind", "gate", "--verify-worktree", "--root", str(self.root)])
        self.assertNotEqual(rc_stale, 0)

        # Standalone review-report CLI validation.
        standalone_rv = self.root / ".cache" / "standalone-review.json"
        standalone_rv.write_text(
            json.dumps({
                "task_id": "CLI-01",
                "verdict": "PASS",
                "findings": [],
                "checked_areas": ["diff"],
                "unchecked_areas": [],
                "worktree_tree_hash": tree_hash,
                "spec_hash": spec_hash,
            }),
            encoding="utf-8",
        )
        out_rv = io.StringIO()
        with contextlib.redirect_stdout(out_rv):
            rc_rv = evidence.main(["validate", str(standalone_rv), "--review-report", "--root", str(self.root), "--json"])
        self.assertEqual(rc_rv, 0)
        rv_rep = json.loads(out_rv.getvalue())
        self.assertTrue(rv_rep["ok"])
        self.assertTrue(rv_rep["passing"])
        self.assertEqual(rv_rep["effective_status"], "PASS")


if __name__ == "__main__":
    unittest.main()
