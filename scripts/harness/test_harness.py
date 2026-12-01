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
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from concurrent.futures import ThreadPoolExecutor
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
        return subprocess.check_output(
            ["git", *args],
            cwd=self.root,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )


class HarnessTemplateTests(_SandboxMixin, unittest.TestCase):

    def test_task_ledger_dependency_lock_claim_and_complete(self):
        # Write a concrete spec for DEMO-01 and update tasks.json in sandbox.
        spec_rel = ".ai/specs/DEMO-01.md"
        (self.root / spec_rel).write_text("# Task Spec: DEMO-01\n- Boundary: src/\n", encoding="utf-8")
        doc = task_ledger.load_tasks_doc(self.root)
        doc["tasks"][0]["specPath"] = spec_rel
        task_ledger.save_tasks_doc(self.root, doc)
        self._git("add", "--", spec_rel, ".ai/tasks.json")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "spec")

        with self.assertRaises(ValueError):
            task_ledger.claim_task(self.root, "DEMO-02", allow_template=True)

        claimed = task_ledger.claim_task(self.root, "DEMO-01", owner="main")
        self.assertEqual(claimed["status"], "CLAIMED")
        self.assertEqual(telemetry.read_active_task(self.root)["task_id"], "DEMO-01")

        task_ledger.transition_task(self.root, "DEMO-01", "IMPLEMENTING")
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "src" / "panel.ts").write_text("export const ok = true;\n", encoding="utf-8")
        task_ledger.transition_task(self.root, "DEMO-01", "VERIFYING")

        spec_hash = evidence.compute_spec_hash(self.root, spec_rel)
        t1_hash = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_gate_evidence(
            self.root,
            "DEMO-01",
            spec_hash=spec_hash,
            worktree_tree_hash=t1_hash,
            domains=["frontend"],
            changed_paths=["src/panel.ts"],
            items=[{"name": "frontend:check", "status": "PASS", "required": True}],
        )
        task_ledger.transition_task(self.root, "DEMO-01", "REVIEWING")
        evidence.record_review_evidence(
            self.root,
            "DEMO-01",
            spec_hash=spec_hash,
            worktree_tree_hash=t1_hash,
            verdict="PASS",
            findings=[],
            checked_areas=["src/panel.ts"],
            unchecked_areas=[],
        )
        task_ledger.transition_task(self.root, "DEMO-01", "READY_TO_COMMIT")
        self._git("add", "--", "src/panel.ts")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "demo01")
        sha = self._git("rev-parse", "HEAD").strip()

        done = task_ledger.complete_task(self.root, "DEMO-01", commit_sha=sha)
        self.assertEqual(done["status"], "DONE")
        self.assertEqual(done["commit"], sha)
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

    # Note: H1-03 resolved the baseline verify_router defects; see CompletionGateAndRouterTests below.

    # Note: H1-01 resolved the baseline task_ledger defects; see TaskLedgerStateMachineTests below.

    # Note: H2-01 resolved env-prefix bypass, protectedPaths on run_command, AbsolutePath extraction,
    # hugeReadGuard strict deny, and cross-cwd .agents/hooks.json; see HookGuardSecurityTests below.

    # Note: H2-02 resolved warn/critical budget thresholds (150k/38 warn, 180k/45 hard deny),
    # persistent repair-state.json counter, and handoff/git escape hatch; see CircuitBreakerAndRepairCounterTests below.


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

    def test_run_git_and_review_packet_handle_utf8_without_pythonutf8(self):
        # UTF-8 diff containing non-ASCII characters (including byte 0x80) must decode safely even when PYTHONUTF8 is unset.
        (self.root / ".ai" / "handoff.md").write_text("# 交接\n- 当前阻塞：无\n", encoding="utf-8")
        child_env = {k: v for k, v in os.environ.items() if k != "PYTHONUTF8"}
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; sys.path.insert(0, sys.argv[1]); "
                    "import pathlib, brief, harness_common; "
                    "r = pathlib.Path(sys.argv[2]); "
                    "d = harness_common.run_git(r, 'diff', '--no-color', '-U3', 'HEAD'); "
                    "assert isinstance(d, str) and '当前阻塞' in d, repr(d); "
                    "pkt = brief.build_review_packet(r, base_ref='HEAD'); "
                    "assert '当前阻塞' in pkt"
                ),
                str(HARNESS_DIR),
                str(self.root),
            ],
            cwd=self.root,
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")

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


class TaskLedgerStateMachineTests(_SandboxMixin, unittest.TestCase):
    """H1-01 tests for enforced task state machine, atomic lock, spec check, tree_hash, and idempotent archive."""

    def _setup_tasks(self, tasks: list[dict[str, object]], *, version: int = 2) -> None:
        (self.root / ".ai" / "schemas").mkdir(parents=True, exist_ok=True)
        for name in ("evidence.schema.json", "review-report.schema.json"):
            (self.root / ".ai" / "schemas" / name).write_text(
                (TEMPLATE_ROOT / ".ai" / "schemas" / name).read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        for t in tasks:
            sp = t.get("specPath")
            if isinstance(sp, str) and sp != ".ai/specs/TEMPLATE.md":
                p = self.root / sp
                p.parent.mkdir(parents=True, exist_ok=True)
                if not p.exists():
                    p.write_text(f"# Spec {t['id']}\n- Boundary: src/\n", encoding="utf-8")
        (self.root / ".ai" / "specs" / "TEMPLATE.md").write_text(
            (TEMPLATE_ROOT / ".ai" / "specs" / "TEMPLATE.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / ".ai" / "tasks.json").write_text(
            json.dumps({"version": version, "tasks": tasks}, indent=2) + "\n",
            encoding="utf-8",
        )
        self._git("add", "--", ".ai/tasks.json", ".ai/specs", ".ai/schemas")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "setup tasks")

    def _write_biz_and_commit(self, rel: str, content: str, msg: str) -> str:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        self._git("add", "--", rel)
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", msg)
        return self._git("rev-parse", "HEAD").strip()

    def test_forbidden_transitions_and_todo_to_done_blocked(self):
        self._setup_tasks([
            {"id": "T-L2", "title": "L2 task", "riskLevel": "L2", "status": "TODO", "deps": [], "boundaries": ["src/"], "specPath": ".ai/specs/T-L2.md", "owner": None},
            {"id": "T-L1", "title": "L1 task", "riskLevel": "L1", "status": "TODO", "deps": [], "boundaries": ["src/"], "specPath": ".ai/specs/T-L1.md", "owner": None},
        ])
        head_sha = self._git("rev-parse", "HEAD").strip()

        # TODO -> DONE hard-rejected via both complete_task and transition_task.
        with self.assertRaises(ValueError):
            task_ledger.complete_task(self.root, "T-L2", commit_sha=head_sha)
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "DONE")
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "IMPLEMENTING")

        # CLAIMED -> DONE and IMPLEMENTING -> DONE hard-rejected.
        task_ledger.claim_task(self.root, "T-L2", owner="Builder")
        with self.assertRaises(ValueError):
            task_ledger.complete_task(self.root, "T-L2", commit_sha=head_sha)
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "REVIEWING")

        task_ledger.transition_task(self.root, "T-L2", "IMPLEMENTING")
        with self.assertRaises(ValueError):
            task_ledger.complete_task(self.root, "T-L2", commit_sha=head_sha)
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")

        # VERIFYING without gate.json -> REVIEWING fails; failed/SKIPPED gate -> REVIEWING fails.
        task_ledger.transition_task(self.root, "T-L2", "VERIFYING")
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "REVIEWING")

        spec_hash = evidence.compute_spec_hash(self.root, ".ai/specs/T-L2.md")
        t_hash = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_gate_evidence(
            self.root,
            "T-L2",
            spec_hash=spec_hash,
            worktree_tree_hash=t_hash,
            domains=["python"],
            changed_paths=["src/a.py"],
            items=[{"name": "unit", "status": "SKIPPED", "required": True}],
        )
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "REVIEWING")

        # Valid gate PASS allows VERIFYING -> REVIEWING, but L2 cannot jump VERIFYING -> READY_TO_COMMIT without review.
        evidence.record_gate_evidence(
            self.root,
            "T-L2",
            spec_hash=spec_hash,
            worktree_tree_hash=t_hash,
            domains=["python"],
            changed_paths=["src/a.py"],
            items=[{"name": "unit", "status": "PASS", "required": True}],
        )
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")

        task_ledger.transition_task(self.root, "T-L2", "REVIEWING")
        # REVIEWING without review.json or with verdict=FAIL -> READY_TO_COMMIT fails.
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")
        evidence.record_review_evidence(
            self.root,
            "T-L2",
            spec_hash=spec_hash,
            worktree_tree_hash=t_hash,
            verdict="FAIL",
            findings=[{"severity": "HIGH", "title": "Bug", "description": "Broken edge"}],
            checked_areas=["src/a.py"],
            unchecked_areas=[],
        )
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "WAITING_HUMAN")

        # Repair loop: REVIEWING -> IMPLEMENTING -> VERIFYING -> REVIEWING -> READY_TO_COMMIT.
        task_ledger.transition_task(self.root, "T-L2", "IMPLEMENTING")
        task_ledger.transition_task(self.root, "T-L2", "VERIFYING")
        task_ledger.transition_task(self.root, "T-L2", "REVIEWING")
        evidence.record_review_evidence(
            self.root,
            "T-L2",
            spec_hash=spec_hash,
            worktree_tree_hash=t_hash,
            verdict="PASS",
            findings=[],
            checked_areas=["src/a.py"],
            unchecked_areas=[],
        )
        task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")
        # Transitioning READY_TO_COMMIT -> DONE via transition_task (without complete --commit) must fail!
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "DONE")

        # Missing/non-existent commit fails; valid commit completes.
        with self.assertRaises(ValueError):
            task_ledger.complete_task(self.root, "T-L2", commit_sha="")
        with self.assertRaises(ValueError):
            task_ledger.complete_task(self.root, "T-L2", commit_sha="0000000deadbeef")

        done = task_ledger.complete_task(self.root, "T-L2", commit_sha=head_sha)
        self.assertEqual(done["status"], "DONE")
        traced = evidence.trace_final_evidence(self.root, "T-L2")
        self.assertEqual(traced["commit_sha"], head_sha)
        # Commit archived tasks-done.jsonl from T-L2 before starting T-L1 so worktree matches commit_tree.
        self._git("add", "--", ".ai/archive/tasks-done.jsonl")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "archive t-l2")

        # L1 task can advance VERIFYING -> READY_TO_COMMIT with passing gate (human_gates_required=False).
        task_ledger.claim_task(self.root, "T-L1", owner="Builder")
        task_ledger.transition_task(self.root, "T-L1", "IMPLEMENTING")
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "src" / "l1.py").write_text("X = 1\n", encoding="utf-8")
        task_ledger.transition_task(self.root, "T-L1", "VERIFYING")
        l1_spec = evidence.compute_spec_hash(self.root, ".ai/specs/T-L1.md")
        l1_tree = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_gate_evidence(
            self.root,
            "T-L1",
            spec_hash=l1_spec,
            worktree_tree_hash=l1_tree,
            domains=["python"],
            changed_paths=["src/l1.py"],
            items=[{"name": "unit", "status": "PASS", "required": True}],
        )
        task_ledger.transition_task(self.root, "T-L1", "READY_TO_COMMIT")
        self._git("add", "--", "src/l1.py")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "l1")
        l1_sha = self._git("rev-parse", "HEAD").strip()
        l1_done = task_ledger.complete_task(self.root, "T-L1", commit_sha=l1_sha)
        self.assertEqual(l1_done["status"], "DONE")

    def test_single_slice_lock_and_spec_template_enforcement(self):
        self._setup_tasks([
            {"id": "S-TPL", "title": "Template task", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/TEMPLATE.md"},
            {"id": "S-MISS", "title": "Missing spec", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/NONEXISTENT.md"},
            {"id": "S-UNFILLED", "title": "Copied template", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/S-UNFILLED.md"},
            {"id": "S-A", "title": "Slice A", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/S-A.md"},
            {"id": "S-B", "title": "Slice B", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/S-B.md"},
        ])
        (self.root / ".ai" / "specs" / "S-UNFILLED.md").write_text(
            (TEMPLATE_ROOT / ".ai" / "specs" / "TEMPLATE.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        missing_spec = self.root / ".ai" / "specs" / "NONEXISTENT.md"
        if missing_spec.exists():
            self._git("rm", "-qf", "--", ".ai/specs/NONEXISTENT.md")
            self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "remove nonexistent spec")

        # TEMPLATE.md rejected unless allow_template=True; missing & unfilled specs rejected.
        with self.assertRaises(ValueError):
            task_ledger.claim_task(self.root, "S-TPL", owner="Builder")
        with self.assertRaises(ValueError):
            task_ledger.claim_task(self.root, "S-MISS", owner="Builder")
        with self.assertRaises(ValueError):
            task_ledger.claim_task(self.root, "S-UNFILLED", owner="Builder")

        # Claiming S-A activates single-slice lock; S-B rejected without force=True.
        a = task_ledger.claim_task(self.root, "S-A", owner="Builder")
        self.assertEqual(a["status"], "CLAIMED")
        with self.assertRaises(ValueError):
            task_ledger.claim_task(self.root, "S-B", owner="Builder")

        # --force overrides single-slice lock; --allow-template overrides template guard.
        b = task_ledger.claim_task(self.root, "S-B", owner="Builder", force=True)
        self.assertEqual(b["status"], "CLAIMED")
        tpl = task_ledger.claim_task(self.root, "S-TPL", owner="Builder", force=True, allow_template=True)
        self.assertEqual(tpl["status"], "CLAIMED")

    def test_l3_approval_tree_hash_mismatch_and_meta_file_exemption(self):
        self._setup_tasks([
            {"id": "T-L3", "title": "L3 security", "riskLevel": "L3", "status": "TODO", "deps": [], "boundaries": ["src/"], "specPath": ".ai/specs/T-L3.md"},
        ])
        approval_dir = self.root / ".cache" / "external-approvals"
        with patch.dict(os.environ, {"HARNESS_APPROVAL_DIR": str(approval_dir)}):
            task_ledger.claim_task(self.root, "T-L3", owner="Builder")
            task_ledger.transition_task(self.root, "T-L3", "IMPLEMENTING")
            (self.root / "src").mkdir(exist_ok=True)
            (self.root / "src" / "auth.py").write_text("TOKEN_TTL = 60\n", encoding="utf-8")
            task_ledger.transition_task(self.root, "T-L3", "VERIFYING")

            spec_hash = evidence.compute_spec_hash(self.root, ".ai/specs/T-L3.md")
            t1_hash = evidence.compute_worktree_tree_hash(self.root)
            evidence.record_gate_evidence(
                self.root,
                "T-L3",
                spec_hash=spec_hash,
                worktree_tree_hash=t1_hash,
                domains=["python"],
                changed_paths=["src/auth.py"],
                items=[{"name": "unit", "status": "PASS", "required": True}],
            )
            evidence.record_eval_evidence(
                self.root,
                "T-L3",
                spec_hash=spec_hash,
                worktree_tree_hash=t1_hash,
                scope="security-evals",
                total_cases=3,
                passed_cases=3,
                failed_cases=0,
                critical_failures=0,
                items=[{"name": "guard", "status": "PASS", "required": True}],
            )
            task_ledger.transition_task(self.root, "T-L3", "REVIEWING")
            evidence.record_review_evidence(
                self.root,
                "T-L3",
                spec_hash=spec_hash,
                worktree_tree_hash=t1_hash,
                verdict="PASS",
                findings=[],
                checked_areas=["src/auth.py"],
                unchecked_areas=[],
            )

            # L3 cannot bypass WAITING_HUMAN / approval to READY_TO_COMMIT.
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")

            task_ledger.transition_task(self.root, "T-L3", "WAITING_HUMAN")
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")

            # External approval with mismatched tree_hash fails; matching approval succeeds.
            ext_path = approval_dir / "ai-harness-template" / "T-L3.json"
            ext_path.parent.mkdir(parents=True, exist_ok=True)
            ext_path.write_text(json.dumps({
                "task_id": "T-L3",
                "decision": "APPROVED",
                "approver": "human-sec",
                "scope": "L3:auth",
                "approved_at": "2026-12-01T14:00:00Z",
                "worktree_tree_hash": "0" * 64,
                "spec_hash": spec_hash,
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")

            ext_path.write_text(json.dumps({
                "task_id": "T-L3",
                "decision": "APPROVED",
                "approver": "human-sec",
                "scope": "L3:auth",
                "approved_at": "2026-12-01T14:00:00Z",
                "worktree_tree_hash": t1_hash,
                "spec_hash": spec_hash,
            }), encoding="utf-8")
            task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")

            # Mutating business code by 1 byte after READY_TO_COMMIT and committing creates a tree_hash mismatch -> complete fails!
            (self.root / "src" / "auth.py").write_text("TOKEN_TTL = 61\n", encoding="utf-8")
            self._git("add", "--", "src/auth.py")
            self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "tampered")
            bad_sha = self._git("rev-parse", "HEAD").strip()
            with self.assertRaises(ValueError):
                task_ledger.complete_task(self.root, "T-L3", commit_sha=bad_sha)

            # Restoring exact verified business content and committing passes even with dirty handoff/tasks.json.
            (self.root / "src" / "auth.py").write_text("TOKEN_TTL = 60\n", encoding="utf-8")
            self._git("add", "--", "src/auth.py")
            self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "restored")
            good_sha = self._git("rev-parse", "HEAD").strip()

            done = task_ledger.complete_task(self.root, "T-L3", commit_sha=good_sha)
            self.assertEqual(done["status"], "DONE")
            traced = evidence.trace_final_evidence(self.root, "T-L3")
            self.assertEqual(set(traced["refs"].keys()), {"task", "gate", "eval", "review", "approval"})

    def test_concurrent_claims_atomic_lock_and_contention(self):
        self._setup_tasks([
            {"id": "RACE-1", "title": "Race 1", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/RACE-1.md"},
            {"id": "RACE-2", "title": "Race 2", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/RACE-2.md"},
        ])

        # 1. Multi-thread concurrent claim across two tasks (single-slice lock allows exactly 1 winner).
        barrier = threading.Barrier(4)
        outcomes: list[tuple[str, bool, str]] = []

        def worker(idx: int, tid: str) -> None:
            barrier.wait(timeout=5.0)
            try:
                res = task_ledger.claim_task(self.root, tid, owner=f"w-{idx}")
                outcomes.append((tid, True, str(res["status"])))
            except (OSError, ValueError) as exc:
                outcomes.append((tid, False, str(exc)))

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(worker, 0, "RACE-1"),
                pool.submit(worker, 1, "RACE-1"),
                pool.submit(worker, 2, "RACE-2"),
                pool.submit(worker, 3, "RACE-2"),
            ]
            for f in futs:
                f.result(timeout=15.0)

        successes = [o for o in outcomes if o[1]]
        self.assertEqual(len(successes), 1, f"Expected exactly 1 concurrent winner, got {outcomes}")
        doc = task_ledger.load_tasks_doc(self.root)
        claimed_rows = [t for t in doc["tasks"] if t.get("status") == "CLAIMED"]
        self.assertEqual(len(claimed_rows), 1)
        self.assertFalse((self.root / ".cache" / "telemetry" / "ledger.lock").exists())

        # 2. Multi-process concurrent CLI claim on another clean task pair.
        self._setup_tasks([
            {"id": "PROC-1", "title": "Proc 1", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/PROC-1.md"},
        ])
        p1 = subprocess.Popen(
            [sys.executable, str(HARNESS_DIR / "task_ledger.py"), "--root", str(self.root), "claim", "PROC-1", "--owner", "p1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = subprocess.Popen(
            [sys.executable, str(HARNESS_DIR / "task_ledger.py"), "--root", str(self.root), "claim", "PROC-1", "--owner", "p2"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out1, err1 = p1.communicate(timeout=15)
        out2, err2 = p2.communicate(timeout=15)
        rcs = sorted([p1.returncode, p2.returncode])
        self.assertEqual(rcs, [0, 1], f"Expected 1 success & 1 failure: {(p1.returncode, out1, err1)} vs {(p2.returncode, out2, err2)}")

        # 3. Active lock timeout fails closed without corrupting tasks.json.
        self._setup_tasks([
            {"id": "LOCKED-1", "title": "Locked", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/LOCKED-1.md"},
        ])
        lock_file = self.root / ".cache" / "telemetry" / "ledger.lock"
        with harness_common.acquire_lock(lock_file, timeout=1.0):
            with self.assertRaises(TimeoutError):
                task_ledger.claim_task(self.root, "LOCKED-1", owner="blocked", lock_timeout=0.1)
        self.assertEqual(task_ledger.load_tasks_doc(self.root)["tasks"][0]["status"], "TODO")

        # 4. Stale lock older than stale_seconds is recovered cleanly.
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        lock_file.write_text("999999:0:0\n", encoding="utf-8")
        old_ts = time.time() - 600.0
        os.utime(lock_file, (old_ts, old_ts))
        claimed_after_stale = task_ledger.claim_task(self.root, "LOCKED-1", owner="recovered", lock_timeout=1.0)
        self.assertEqual(claimed_after_stale["status"], "CLAIMED")

    def test_schema_migration_idempotent_complete_handoff_preservation_and_cli(self):
        # 1. Legacy v1 tasks.json migrates smoothly to v2 without losing tasks or custom fields.
        self._setup_tasks([
            {"id": "MIG-DONE", "title": "Already done", "status": "DONE", "deps": [], "customTag": "keep-me"},
            {"id": "MIG-WIP", "title": "Legacy wip", "status": "IN_PROGRESS", "deps": ["MIG-DONE"], "specPath": ".ai/specs/MIG-WIP.md", "owner": "old"},
            {"id": "MIG-TODO", "title": "Next todo", "riskLevel": "L1", "status": "TODO", "deps": ["MIG-DONE"], "specPath": ".ai/specs/MIG-TODO.md"},
        ], version=1)
        migrated = task_ledger.load_tasks_doc(self.root)
        self.assertEqual(migrated["version"], task_ledger.TASKS_SCHEMA_VERSION)
        by_id = {t["id"]: t for t in migrated["tasks"]}
        self.assertEqual(set(by_id.keys()), {"MIG-DONE", "MIG-WIP", "MIG-TODO"})
        self.assertEqual(by_id["MIG-DONE"]["customTag"], "keep-me")
        self.assertEqual(by_id["MIG-WIP"]["status"], "IMPLEMENTING")

        # Unknown future schema version fails closed.
        (self.root / ".ai" / "tasks.json").write_text('{"version": 99, "tasks": []}\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            task_ledger.load_tasks_doc(self.root)

        # 2. Prepare clean v2 ledger with handwritten handoff blocking notes.
        self._setup_tasks([
            {"id": "IDEM-01", "title": "Idempotent slice", "riskLevel": "L1", "status": "TODO", "deps": [], "specPath": ".ai/specs/IDEM-01.md"},
            {"id": "REC-01", "title": "Recoverable slice", "riskLevel": "L1", "status": "TODO", "deps": ["IDEM-01"], "specPath": ".ai/specs/REC-01.md"},
        ], version=2)
        handoff_path = self.root / ".ai" / "handoff.md"
        handoff_path.write_text(
            "# 当前交接（热状态 · 上限 <= 40 行 / 2.5 KB）\n\n"
            "> 由 `task_ledger.py` 自动维护。\n\n"
            "- **进行中任务**：无\n"
            "- **已解锁 TODO**：IDEM-01\n\n"
            "## 已知未测项 / 当前阻塞\n"
            "- **当前阻塞**：等待真机声卡压测设备接入\n"
            "- 已知未测项：WebView2 真机渲染\n",
            encoding="utf-8",
        )

        # Drive IDEM-01 to READY_TO_COMMIT and complete twice (full SHA + short SHA) -> single archive row.
        task_ledger.claim_task(self.root, "IDEM-01", owner="Builder")
        handoff_after_claim = handoff_path.read_text(encoding="utf-8")
        self.assertIn("等待真机声卡压测设备接入", handoff_after_claim)
        self.assertIn("已知未测项：WebView2 真机渲染", handoff_after_claim)
        self.assertIn("IDEM-01 (CLAIMED)", handoff_after_claim)

        task_ledger.transition_task(self.root, "IDEM-01", "IMPLEMENTING")
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "src" / "idem.py").write_text("OK = True\n", encoding="utf-8")
        task_ledger.transition_task(self.root, "IDEM-01", "VERIFYING")
        spec_hash = evidence.compute_spec_hash(self.root, ".ai/specs/IDEM-01.md")
        t_hash = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_gate_evidence(
            self.root,
            "IDEM-01",
            spec_hash=spec_hash,
            worktree_tree_hash=t_hash,
            domains=["python"],
            changed_paths=["src/idem.py"],
            items=[{"name": "unit", "status": "PASS", "required": True}],
        )
        task_ledger.transition_task(self.root, "IDEM-01", "READY_TO_COMMIT")
        self._git("add", "--", "src/idem.py")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "idem")
        full_sha = self._git("rev-parse", "HEAD").strip()

        # Pre-seed a crashed partial archive line before complete to test atomic dedup recovery.
        arch_path = self.root / ".ai" / "archive" / "tasks-done.jsonl"
        arch_path.parent.mkdir(parents=True, exist_ok=True)
        arch_path.write_text(json.dumps({"id": "IDEM-01", "status": "DONE", "commit": full_sha}) + "\n", encoding="utf-8")

        task_ledger.complete_task(self.root, "IDEM-01", commit_sha=full_sha)
        task_ledger.complete_task(self.root, "IDEM-01", commit_sha=full_sha[:10])
        arch_lines = [l for l in arch_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(arch_lines), 1, f"Expected deduplicated single archive record, got {arch_lines}")
        self.assertEqual(json.loads(arch_lines[0])["commit"], full_sha)

        # Completing an already archived task with a DIFFERENT commit fails.
        base_sha = self._git("rev-parse", "HEAD~1").strip()
        with self.assertRaises(ValueError):
            task_ledger.complete_task(self.root, "IDEM-01", commit_sha=base_sha)

        # Handoff preserved manual lines through complete, and hotDocCaps rejects bloated handoff.
        handoff_after_done = handoff_path.read_text(encoding="utf-8")
        self.assertIn("等待真机声卡压测设备接入", handoff_after_done)
        self.assertIn("REC-01", handoff_after_done)

        handoff_path.write_text("# Bloat\n" + ("- line\n" * 45), encoding="utf-8")
        with self.assertRaises(ValueError):
            task_ledger.claim_task(self.root, "REC-01", owner="Builder")
        # Tasks doc must remain untouched when hotDocCaps fails!
        self.assertEqual(task_ledger.load_tasks_doc(self.root)["tasks"][0]["status"], "TODO")

        # Restore compact handoff and test CLI status / transition / recover.
        handoff_path.write_text("# Handoff\n- **当前阻塞**：无\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(task_ledger.main(["--root", str(self.root), "claim", "REC-01", "--owner", "Builder"]), 0)
            self.assertEqual(task_ledger.main(["--root", str(self.root), "transition", "REC-01", "IMPLEMENTING"]), 0)
            self.assertEqual(task_ledger.main(["--root", str(self.root), "transition", "REC-01", "BLOCKED", "--reason", "breaker"]), 0)

        out_status = io.StringIO()
        with contextlib.redirect_stdout(out_status):
            self.assertEqual(task_ledger.main(["--root", str(self.root), "status", "REC-01", "--json"]), 0)
        st_json = json.loads(out_status.getvalue())
        self.assertEqual(st_json["status"], "BLOCKED")

        # CLI recover BLOCKED -> IMPLEMENTING succeeds; cannot recover directly to DONE/READY_TO_COMMIT.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(task_ledger.main(["--root", str(self.root), "recover", "REC-01", "--reason", "unblocked"]), 0)
        self.assertEqual(task_ledger.get_task_status(self.root, "REC-01")["status"], "IMPLEMENTING")

        # Transition NEEDS_REBASE -> recover updates baseCommit after an upstream commit.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(task_ledger.main(["--root", str(self.root), "transition", "REC-01", "NEEDS_REBASE"]), 0)
        new_head = self._write_biz_and_commit("docs/upstream.md", "# Upstream\n", "upstream")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(task_ledger.main(["--root", str(self.root), "recover", "REC-01"]), 0)
        rec_info = task_ledger.get_task_status(self.root, "REC-01")
        self.assertEqual(rec_info["status"], "IMPLEMENTING")
        self.assertEqual(rec_info["baseCommit"], new_head)

        # Recover --to TODO releases single-slice lock; archived task status works, recovering DONE fails.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(task_ledger.main(["--root", str(self.root), "recover", "REC-01", "--to", "TODO"]), 0)
        self.assertEqual(task_ledger.get_task_status(self.root, "REC-01")["status"], "TODO")
        self.assertIsNone(telemetry.read_active_task(self.root))
        self.assertEqual(task_ledger.get_task_status(self.root, "IDEM-01")["status"], "DONE")
        with self.assertRaises(ValueError):
            task_ledger.recover_task(self.root, "IDEM-01")


class CompletionGateAndRouterTests(_SandboxMixin, unittest.TestCase):
    """H1-03 tests for real domain check execution, contractSync hard block, anti-cheat, baseline ratchet, humanGateWatchPaths, and OSS batching."""

    def _copy_schemas(self) -> None:
        dst = self.root / ".ai" / "schemas"
        dst.mkdir(parents=True, exist_ok=True)
        for name in ("evidence.schema.json", "review-report.schema.json"):
            (dst / name).write_text(
                (TEMPLATE_ROOT / ".ai" / "schemas" / name).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

    def _set_domain_checks(self, domain: str, checks: list[object]) -> None:
        cfg = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg["domains"][domain]["checks"] = checks
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    def test_domain_checks_real_execution_multi_language_and_strict_domains(self):
        self._copy_schemas()
        # 1. Python domain with real unittest check (fail -> gate FAIL + gate.json + telemetry; pass -> gate PASS + telemetry).
        (self.root / "pyproject.toml").write_text("[project]\nname='sandbox'\nversion='0.1.0'\n", encoding="utf-8")
        (self.root / "services" / "model-adapters" / "tests").mkdir(parents=True, exist_ok=True)
        (self.root / "services" / "model-adapters" / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
        (self.root / "services" / "model-adapters" / "tests" / "test_app.py").write_text(
            "import sys, unittest\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))\n"
            "import app\n"
            "class T(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(app.add(1, 2), 3)\n",
            encoding="utf-8",
        )
        self._set_domain_checks(
            "python",
            ['python -m unittest discover -s services/model-adapters/tests -p "test_*.py"'],
        )
        self._git("add", "--", "pyproject.toml", "harness.config.json")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "py setup")

        out_fail = io.StringIO()
        err_fail = io.StringIO()
        with contextlib.redirect_stdout(out_fail), contextlib.redirect_stderr(err_fail):
            rc_fail = verify_router.main(["--root", str(self.root), "--gate", "--task", "PY-01", "--json"])
        self.assertNotEqual(rc_fail, 0)
        rep_fail = json.loads(out_fail.getvalue())
        self.assertFalse(rep_fail["passed"])
        self.assertEqual(rep_fail["domains"], ["python"])
        py_checks = rep_fail["domain_results"]["python"]["checks"]
        self.assertEqual(len(py_checks), 1)
        self.assertEqual(py_checks[0]["returncode"], 1)
        self.assertIn(".cache/logs/", py_checks[0]["log_relpath"])
        self.assertTrue((self.root / py_checks[0]["log_relpath"]).is_file())
        gate_ev_fail = evidence.read_evidence(self.root, "PY-01", "gate")
        self.assertEqual(gate_ev_fail["status"], "FAIL")

        # Fix Python production code -> gate PASS + telemetry gate_pass event.
        # Note: vary byte length from the 29-byte failing version to avoid same-second .pyc mtime/size cache hits.
        (self.root / "services" / "model-adapters" / "app.py").write_text(
            "def add(a, b):\n    return a + b  # fixed\n",
            encoding="utf-8",
        )
        out_pass = io.StringIO()
        with contextlib.redirect_stdout(out_pass):
            rc_pass = verify_router.main(["--root", str(self.root), "--gate", "--task", "PY-01", "--json"])
        self.assertEqual(rc_pass, 0)
        rep_pass = json.loads(out_pass.getvalue())
        self.assertTrue(rep_pass["passed"])
        gate_ev_pass = evidence.read_evidence(self.root, "PY-01", "gate", verify_worktree=True)
        self.assertEqual(gate_ev_pass["status"], "PASS")
        ev_rows = telemetry.load_events(self.root)
        self.assertEqual([r["event"] for r in ev_rows], ["gate_fail", "gate_pass"])

        # 2. Simulated TS type error and Rust compile error via active domain checks fail closed.
        (self.root / "package.json").write_text('{"name":"sandbox"}\n', encoding="utf-8")
        (self.root / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (self.root / "apps" / "web" / "app.ts").write_text("export const x: number = 'bad';\n", encoding="utf-8")
        (self.root / "tests" / "e2e").mkdir(parents=True, exist_ok=True)
        (self.root / "tests" / "e2e" / "app.spec.ts").write_text("test('x', () => { expect(1).toBe(1); });\n", encoding="utf-8")
        self._set_domain_checks(
            "frontend",
            [[sys.executable, "-c", "import sys; print('apps/web/app.ts(1,14): error TS2322: Type string is not assignable to number'); sys.exit(2)"]],
        )
        rep_ts = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_ts["passed"])
        self.assertTrue(any("frontend" in i for i in rep_ts["issues"]))

        (self.root / "apps" / "web" / "app.ts").unlink()
        (self.root / "tests" / "e2e" / "app.spec.ts").unlink()
        (self.root / "package.json").unlink()

        (self.root / "Cargo.toml").write_text("[package]\nname='sandbox'\nversion='0.1.0'\n", encoding="utf-8")
        (self.root / "crates" / "core" / "src").mkdir(parents=True, exist_ok=True)
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text("pub fn bad() -> i32 { \"nope\" }\n#[test]\nfn ok() { assert_eq!(1, 1); }\n", encoding="utf-8")
        self._set_domain_checks(
            "rust",
            [[sys.executable, "-c", "import sys; print('error[E0308]: mismatched types'); sys.exit(101)"]],
        )
        rep_rs = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_rs["passed"])
        self.assertTrue(any("rust" in i for i in rep_rs["issues"]))
        (self.root / "crates" / "core" / "src" / "lib.rs").unlink()
        (self.root / "Cargo.toml").unlink()

        # 3. Domain without manifest reports SKIPPED_NO_MANIFEST, and fails under strict_domains=True.
        (self.root / "go_only_marker.txt").unlink(missing_ok=True)
        (self.root / "services" / "gateway").mkdir(parents=True, exist_ok=True)
        (self.root / "services" / "gateway" / "srv.go").write_text("package main\n", encoding="utf-8")
        (self.root / "services" / "gateway" / "srv_test.go").write_text("package main\n", encoding="utf-8")
        rep_noman = verify_router.evaluate_completion_gate(self.root)
        self.assertEqual(rep_noman["domain_results"]["go"]["status"], "SKIPPED_NO_MANIFEST")
        rep_strict = verify_router.evaluate_completion_gate(self.root, strict_domains=True)
        self.assertFalse(rep_strict["passed"])
        self.assertTrue(any("go" in i and "manifest" in i for i in rep_strict["issues"]))

        # 4. Unknown path is NOT silently ignored (fans out to all domains and records unknown_paths).
        (self.root / "services" / "gateway" / "srv.go").unlink()
        (self.root / "services" / "gateway" / "srv_test.go").unlink()
        (self.root / "mystery.custom").write_text("hello\n", encoding="utf-8")
        rep_unk = verify_router.evaluate_completion_gate(self.root)
        self.assertIn("mystery.custom", rep_unk["unknown_paths"])
        self.assertEqual(set(rep_unk["domains"]), {"frontend", "rust", "python", "contracts", "go", "persistence"})

        # 5. Active domain with empty checks or shell operators fails closed.
        (self.root / "mystery.custom").unlink()
        self._set_domain_checks("python", [])
        rep_empty = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_empty["passed"])
        self._set_domain_checks("python", ["echo ok && echo bad"])
        rep_shell = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_shell["passed"])

    def test_contract_sync_hard_block_and_human_gate_watch_paths(self):
        self._copy_schemas()
        tpl_cfg = harness_common.load_config(TEMPLATE_ROOT)
        watch_paths = tpl_cfg.get("humanGateWatchPaths") or []
        for expected in ("deny.toml", "docs/adr/", "Cargo.toml", "package.json", "go.mod"):
            self.assertIn(expected, watch_paths)

        # Changing protocols/*.proto without generated bindings MUST hard-block (issues, exit != 0).
        (self.root / "protocols").mkdir(parents=True, exist_ok=True)
        (self.root / "protocols" / "demo.proto").write_text('syntax = "proto3";\n', encoding="utf-8")
        rep_bad = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_bad["passed"])
        self.assertTrue(any("contract-sync" in i for i in rep_bad["issues"]))

        # Regenerating protocol bindings satisfies contractSync.
        (self.root / "packages" / "protocol").mkdir(parents=True, exist_ok=True)
        (self.root / "packages" / "protocol" / "demo.ts").write_text("export const PROTO = 1;\n", encoding="utf-8")
        rep_ok = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(any("contract-sync" in i for i in rep_ok["issues"]))
        self.assertFalse(rep_ok["humanGatesRequired"])

        # Modifying docs/notes.md does NOT trigger humanGatesRequired.
        (self.root / "docs").mkdir(exist_ok=True)
        (self.root / "docs" / "notes.md").write_text("# Notes\n", encoding="utf-8")
        self.assertFalse(verify_router.evaluate_completion_gate(self.root)["humanGatesRequired"])

        # Modifying deny.toml / docs/adr/* / Cargo.toml triggers humanGatesRequired=True in report & gate.json.
        (self.root / "docs" / "adr").mkdir(parents=True, exist_ok=True)
        (self.root / "docs" / "adr" / "0001-storage.md").write_text("# ADR 1\n", encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = verify_router.main(["--root", str(self.root), "--gate", "--task", "HG-01", "--json"])
        self.assertEqual(rc, 0)
        rep_hg = json.loads(out.getvalue())
        self.assertTrue(rep_hg["humanGatesRequired"])
        self.assertIn("docs/adr/0001-storage.md", rep_hg["humanGatePaths"])
        gate_ev = evidence.read_evidence(self.root, "HG-01", "gate")
        self.assertTrue(gate_ev["human_gates_required"])

    def test_anti_cheat_precise_test_matching_untracked_and_suppression_markers(self):
        # 1. Deleting non-test files with 'spec' substring MUST NOT trigger deleted-test anti-cheat.
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "crates" / "core" / "src").mkdir(parents=True, exist_ok=True)
        (self.root / "src" / "inspector.ts").write_text("export const inspect = () => true;\n", encoding="utf-8")
        (self.root / "crates" / "core" / "src" / "perspective.rs").write_text("pub fn p() {}\n", encoding="utf-8")
        (self.root / ".ai" / "specs" / "DEMO-01.md").write_text("# Spec DEMO-01\n", encoding="utf-8")
        self._git("add", "--", "src/inspector.ts", "crates/core/src/perspective.rs", ".ai/specs/DEMO-01.md")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "spec-substr files")

        (self.root / "src" / "inspector.ts").unlink()
        (self.root / "crates" / "core" / "src" / "perspective.rs").unlink()
        (self.root / ".ai" / "specs" / "DEMO-01.md").unlink()
        rep_non_test = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(any("test file deleted" in i for i in rep_non_test["issues"]))

        self._git("checkout", "--", "src/inspector.ts", "crates/core/src/perspective.rs", ".ai/specs/DEMO-01.md")

        # 2. Deleting real test files MUST fail closed.
        (self.root / "tests" / "sample.test.ts").unlink()
        rep_del_ts = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_del_ts["passed"])
        self.assertTrue(any("test file deleted (tests/sample.test.ts)" in i for i in rep_del_ts["issues"]))
        self._git("checkout", "--", "tests/sample.test.ts")

        # 3. Untracked new test file with test.skip & untracked source file with # noqa MUST fail closed.
        (self.root / "tests" / "untracked_new.test.ts").write_text("test.skip('hidden', () => {});\n", encoding="utf-8")
        rep_untr_test = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_untr_test["passed"])
        self.assertTrue(any("untracked_new.test.ts" in i for i in rep_untr_test["issues"]))
        (self.root / "tests" / "untracked_new.test.ts").unlink()

        (self.root / "src" / "untracked_bad.py").write_text("x = 1  # noqa\n", encoding="utf-8")
        rep_untr_src = verify_router.evaluate_completion_gate(self.root)
        self.assertFalse(rep_untr_src["passed"])
        self.assertTrue(any("untracked_bad.py" in i for i in rep_untr_src["issues"]))
        (self.root / "src" / "untracked_bad.py").unlink()

        # 4. Every new suppression/skip marker in diff is blocked.
        bad_cases = [
            ("tests/test_py.py", "@pytest.mark.skip(reason='later')\ndef test_x():\n    assert True\n"),
            ("crates/core/src/lib.rs", "#[cfg(any())]\n#[test]\nfn disabled() { assert!(true); }\n"),
            ("src/bad_eslint.ts", "// eslint-disable-next-line no-console\nexport const a = 1;\n"),
            ("src/bad_ts_ignore.ts", "// @ts-ignore\nexport const b = 1;\n"),
            ("src/bad_ts_expect.ts", "// @ts-expect-error\nexport const c = 1;\n"),
            ("src/bad_noqa.py", "import os  # noqa: F401\n"),
            ("crates/core/src/warn.rs", "#[allow(dead_code)]\npub fn unused() {}\n"),
        ]
        for idx, (rel, content) in enumerate(bad_cases):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            self._git("add", "--", rel)
            rep = verify_router.evaluate_completion_gate(self.root, staged_only=True)
            self.assertFalse(rep["passed"], f"Expected marker in {rel} ({idx}) to be blocked: {rep}")
            self.assertTrue(any("anti-cheat" in i for i in rep["issues"]), f"Expected anti-cheat issue for {rel}")
            self._git("reset", "-q", "HEAD", "--", rel)
            p.unlink()

    def test_assertion_net_decrease_warns_and_injects_review_summary(self):
        self._copy_schemas()
        test_file = self.root / "tests" / "sample.test.ts"
        test_file.write_text(
            "test('ok', () => {\n"
            "  expect(1).toBe(1);\n"
            "  expect(2).toBe(2);\n"
            "  expect(3).toBe(3);\n"
            "});\n",
            encoding="utf-8",
        )
        self._git("add", "--", "tests/sample.test.ts")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "3 assertions")

        # Parameterized refactor reduces explicit expect() count from 3 to 1 -> WARNING (not FAIL!) + review summary injection.
        test_file.write_text(
            "test('ok', () => {\n"
            "  for (const n of [1, 2, 3]) expect(n).toBe(n);\n"
            "});\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = verify_router.main(["--root", str(self.root), "--gate", "--task", "ASSERT-01", "--json"])
        self.assertEqual(rc, 0)
        rep = json.loads(out.getvalue())
        self.assertTrue(rep["passed"])
        self.assertTrue(any("assertion-net-decrease" in w for w in rep["warnings"]))
        self.assertTrue(any("assertion-net-decrease" in r for r in rep["reviewNotes"]))
        gate_ev = evidence.read_evidence(self.root, "ASSERT-01", "gate")
        self.assertEqual(gate_ev["status"], "PASS")
        self.assertTrue(any("assertion-net-decrease" in w for w in gate_ev["warnings"]))
        self.assertIn("assertion-net-decrease", gate_ev.get("summary", ""))

    def test_baseline_ratchet_zero_new_errors_and_no_regression(self):
        self._copy_schemas()
        (self.root / "pyproject.toml").write_text("[project]\nname='ratchet'\nversion='0.1.0'\n", encoding="utf-8")
        (self.root / "services" / "model-adapters" / "tests").mkdir(parents=True, exist_ok=True)
        (self.root / "services" / "model-adapters" / "app.py").write_text("x = 1\n", encoding="utf-8")
        (self.root / "services" / "model-adapters" / "tests" / "test_app.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        lint_script = self.root / "scripts" / "fake_lint.py"
        lint_script.parent.mkdir(parents=True, exist_ok=True)
        lint_script.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "lines = Path('lint_issues.txt').read_text(encoding='utf-8').splitlines()\n"
            "for l in lines:\n"
            "    if l.strip():\n"
            "        print(l)\n"
            "sys.exit(1 if any(l.strip() for l in lines) else 0)\n",
            encoding="utf-8",
        )
        (self.root / "lint_issues.txt").write_text(
            "src/legacy.py:10:1: F401 unused os\n"
            "src/legacy.py:20:1: E501 line too long\n"
            "Found 2 errors.\n",
            encoding="utf-8",
        )
        self._set_domain_checks("python", [[sys.executable, "scripts/fake_lint.py"]])
        self._git("add", "--", "pyproject.toml", "harness.config.json", "scripts/fake_lint.py", "lint_issues.txt", "services")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "ratchet base")

        # Write baseline snapshot.
        baseline_file = self.root / ".ai" / "legacy-baseline.json"
        with contextlib.redirect_stdout(io.StringIO()):
            rc_wb = verify_router.main(["--root", str(self.root), "--write-baseline", str(baseline_file), "--json"])
        self.assertEqual(rc_wb, 0)
        self.assertTrue(baseline_file.is_file())

        # Touch a python file + test file so python domain triggers cleanly.
        (self.root / "services" / "model-adapters" / "app.py").write_text("x = 2\n", encoding="utf-8")
        (self.root / "services" / "model-adapters" / "tests" / "test_app.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
            encoding="utf-8",
        )

        # Without --baseline, legacy lint failures fail the gate.
        self.assertFalse(verify_router.evaluate_completion_gate(self.root)["passed"])

        # Same legacy issues (even shifted line numbers) pass under --baseline.
        (self.root / "lint_issues.txt").write_text(
            "src/legacy.py:15:1: F401 unused os\n"
            "src/legacy.py:25:1: E501 line too long\n"
            "Found 2 errors.\n",
            encoding="utf-8",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            rc_same = verify_router.main(["--root", str(self.root), "--gate", "--baseline", str(baseline_file), "--task", "RAT-01", "--json"])
        self.assertEqual(rc_same, 0)

        # Debt reduced (2 -> 1) passes under --baseline.
        (self.root / "lint_issues.txt").write_text("src/legacy.py:15:1: F401 unused os\nFound 1 error.\n", encoding="utf-8")
        self.assertTrue(verify_router.evaluate_completion_gate(self.root, baseline_path=baseline_file)["passed"])

        # Swapping 1 old error for 1 NEW error (count still 2!) MUST FAIL.
        (self.root / "lint_issues.txt").write_text(
            "src/legacy.py:15:1: F401 unused os\n"
            "src/new.py:5:1: F841 unused var\n"
            "Found 2 errors.\n",
            encoding="utf-8",
        )
        self.assertFalse(verify_router.evaluate_completion_gate(self.root, baseline_path=baseline_file)["passed"])

        # Adding duplicate occurrence of existing legacy error (2 -> 3) MUST FAIL.
        (self.root / "lint_issues.txt").write_text(
            "src/legacy.py:15:1: F401 unused os\n"
            "src/legacy.py:19:1: F401 unused os\n"
            "src/legacy.py:25:1: E501 line too long\n"
            "Found 3 errors.\n",
            encoding="utf-8",
        )
        self.assertFalse(verify_router.evaluate_completion_gate(self.root, baseline_path=baseline_file)["passed"])

        # Missing or corrupt baseline file fails closed.
        self.assertFalse(verify_router.evaluate_completion_gate(self.root, baseline_path=self.root / ".ai" / "missing.json")["passed"])
        baseline_file.write_text("{corrupt", encoding="utf-8")
        self.assertFalse(verify_router.evaluate_completion_gate(self.root, baseline_path=baseline_file)["passed"])

    def test_prod_code_requires_tests_or_spec_test_exempt_reason(self):
        spec_path = self.root / ".ai" / "specs" / "PROD-01.md"
        spec_path.write_text("# Task Spec: PROD-01\n- Boundary: apps/\n", encoding="utf-8")
        doc = task_ledger.load_tasks_doc(self.root)
        doc["tasks"] = [{
            "id": "PROD-01",
            "title": "Prod test mapping",
            "riskLevel": "L1",
            "status": "TODO",
            "deps": [],
            "boundaries": ["apps/"],
            "specPath": ".ai/specs/PROD-01.md",
        }]
        task_ledger.save_tasks_doc(self.root, doc)
        self._git("add", "--", ".ai/specs/PROD-01.md", ".ai/tasks.json")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "prod task")
        task_ledger.claim_task(self.root, "PROD-01", owner="Builder")

        # Modifying frontend production code without any test file fails.
        (self.root / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (self.root / "apps" / "web" / "panel.ts").write_text("export const x = 1;\n", encoding="utf-8")
        rep_no_test = verify_router.evaluate_completion_gate(self.root, task_id="PROD-01")
        self.assertFalse(rep_no_test["passed"])
        self.assertTrue(any("missing-tests" in i for i in rep_no_test["issues"]))

        # Placeholder Test-Exempt-Reason: 无 or N/A still fails.
        spec_path.write_text("# Task Spec: PROD-01\nTest-Exempt-Reason: 无\n", encoding="utf-8")
        self.assertFalse(verify_router.evaluate_completion_gate(self.root, task_id="PROD-01")["passed"])

        # Explicit non-empty Test-Exempt-Reason in Spec exempts production code change.
        spec_path.write_text("# Task Spec: PROD-01\nTest-Exempt-Reason: Pure constant rename covered by existing suite\n", encoding="utf-8")
        rep_exempt = verify_router.evaluate_completion_gate(self.root, task_id="PROD-01")
        self.assertTrue(rep_exempt["passed"])
        self.assertTrue(any("test-exempt" in w for w in rep_exempt["warnings"]))

        # Without exemption, adding matching test in frontend testDirs passes.
        spec_path.write_text("# Task Spec: PROD-01\n- Boundary: apps/\n", encoding="utf-8")
        (self.root / "tests" / "e2e").mkdir(parents=True, exist_ok=True)
        (self.root / "tests" / "e2e" / "panel.spec.ts").write_text("test('p', () => { expect(1).toBe(1); });\n", encoding="utf-8")
        self.assertTrue(verify_router.evaluate_completion_gate(self.root, task_id="PROD-01")["passed"])

    def test_oss_scanners_require_oss_gitleaks_batch_plan_only_and_lefthook(self):
        self._copy_schemas()
        # 1. --plan-only never writes gate.json or telemetry events.
        (self.root / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (self.root / "apps" / "web" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
        out_plan = io.StringIO()
        with contextlib.redirect_stdout(out_plan):
            rc_plan = verify_router.main(["--root", str(self.root), "--plan-only", "--task", "PLAN-01"])
        self.assertEqual(rc_plan, 0)
        plan_obj = json.loads(out_plan.getvalue())
        self.assertIn("frontend", plan_obj["domains"])
        self.assertFalse(evidence.evidence_path(self.root, "PLAN-01", "gate").exists())
        self.assertEqual(telemetry.load_events(self.root), [])

        # 2. --require-oss fails directly when gitleaks/semgrep are missing.
        (self.root / "tests" / "e2e").mkdir(parents=True, exist_ok=True)
        (self.root / "tests" / "e2e" / "a.spec.ts").write_text("test('a', () => { expect(1).toBe(1); });\n", encoding="utf-8")
        with patch("shutil.which", return_value=None):
            out_req = io.StringIO()
            err_req = io.StringIO()
            with contextlib.redirect_stdout(out_req), contextlib.redirect_stderr(err_req):
                rc_req = verify_router.main(["--root", str(self.root), "--gate", "--require-oss", "--task", "OSS-01", "--json"])
            self.assertNotEqual(rc_req, 0)
            rep_req = json.loads(out_req.getvalue())
            self.assertFalse(rep_req["passed"])
            self.assertTrue(any("gitleaks" in i for i in rep_req["issues"]))
            self.assertTrue(any("semgrep" in i for i in rep_req["issues"]))
            self.assertEqual(evidence.read_evidence(self.root, "OSS-01", "gate")["status"], "FAIL")

        # 3. Non-staged gitleaks batch runs once and aggregates ALL leaks across multiple files, sanitizing secrets in gate.json.
        (self.root / "apps" / "web" / "b.ts").write_text("export const k1 = 'sk-live-abcdef1234567890abcd';\n", encoding="utf-8")
        (self.root / "apps" / "web" / "a.ts").write_text("export const k2 = 'ghp_1234567890abcdef1234567890';\n", encoding="utf-8")
        (self.root / ".semgrep").mkdir(exist_ok=True)
        (self.root / ".semgrep" / "project-rules.yml").write_text("rules: []\n", encoding="utf-8")

        gitleaks_calls: list[list[str]] = []
        real_which = shutil.which
        real_subproc_run = subprocess.run

        def fake_which(name: str) -> str | None:
            if name in {"gitleaks", "semgrep"}:
                return f"/usr/bin/{name}"
            return real_which(name)

        def fake_subproc_run(cmd: list[str], **kwargs):
            exe_base = Path(cmd[0]).name.lower() if cmd else ""
            if "gitleaks" in exe_base:
                gitleaks_calls.append(list(cmd))
                if "--report-path" in cmd:
                    rpath = Path(cmd[cmd.index("--report-path") + 1])
                    rpath.write_text(
                        json.dumps([
                            {"File": "apps/web/a.ts", "RuleID": "github-pat", "Match": "ghp_1234567890abcdef1234567890"},
                            {"File": "apps/web/b.ts", "RuleID": "openai-key", "Match": "sk-live-abcdef1234567890abcd"},
                        ]),
                        encoding="utf-8",
                    )
                return subprocess.CompletedProcess(cmd, 1, stdout="apps/web/a.ts leak\napps/web/b.ts leak\n", stderr="")
            if "semgrep" in exe_base:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return real_subproc_run(cmd, **kwargs)

        with patch("harness_common.shutil.which", side_effect=fake_which), \
             patch("verify_router.shutil.which", side_effect=fake_which), \
             patch("harness_common.subprocess.run", side_effect=fake_subproc_run):
            out_batch = io.StringIO()
            with contextlib.redirect_stdout(out_batch):
                rc_batch = verify_router.main(["--root", str(self.root), "--gate", "--run-oss", "--require-oss", "--task", "OSS-02", "--json"])

        self.assertNotEqual(rc_batch, 0)
        self.assertEqual(len(gitleaks_calls), 1, f"Expected single batch gitleaks process, got {gitleaks_calls}")
        rep_batch = json.loads(out_batch.getvalue())
        joined_issues = "\n".join(rep_batch["issues"])
        self.assertIn("apps/web/a.ts", joined_issues)
        self.assertIn("apps/web/b.ts", joined_issues)
        gate_oss = evidence.read_evidence(self.root, "OSS-02", "gate")
        self.assertEqual(gate_oss["status"], "FAIL")
        gate_raw = evidence.evidence_path(self.root, "OSS-02", "gate").read_text(encoding="utf-8")
        self.assertNotIn("sk-live-abcdef1234567890abcd", gate_raw)
        self.assertNotIn("ghp_1234567890abcdef1234567890", gate_raw)

        # 4. lefthook.yml pre-commit is strictly check-only and pre-push runs --gate --run-oss --require-oss.
        lefthook_text = (TEMPLATE_ROOT / "lefthook.yml").read_text(encoding="utf-8")
        self.assertIn("--staged-gate --skip-domain-checks", lefthook_text)
        self.assertIn("--gate --run-oss --require-oss", lefthook_text)
        self.assertNotIn("stage_fixed", lefthook_text)


class HookGuardSecurityTests(_SandboxMixin, unittest.TestCase):
    """H2-01 tests for cross-cwd hooks.json, protectedPaths globbing, command bypasses, hugeReadGuard, MCP gateway, and subprocess integration."""

    def _claim_demo_task(self) -> None:
        spec_rel = ".ai/specs/DEMO-01.md"
        (self.root / spec_rel).write_text("# Task Spec: DEMO-01\n- Boundary: src/\n", encoding="utf-8")
        doc = task_ledger.load_tasks_doc(self.root)
        doc["tasks"][0]["specPath"] = spec_rel
        task_ledger.save_tasks_doc(self.root, doc)
        self._git("add", "--", spec_rel, ".ai/tasks.json")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "claim prep")
        task_ledger.claim_task(self.root, "DEMO-01", owner="Builder")

    def test_protected_paths_gitignore_glob_and_file_tools(self):
        patterns = [".env", ".env.*", "!.env.example", "**/.ssh/**", "**/.aws/**", "secrets/*.json", "config/**/*.key"]
        self.assertTrue(harness_common.match_gitignore_patterns(".env", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns("apps/web/.env", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns(".env.local", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns("apps/web/.env.production", patterns))
        self.assertFalse(harness_common.match_gitignore_patterns(".env.example", patterns))
        self.assertFalse(harness_common.match_gitignore_patterns("apps/web/.env.example", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns(".ssh/id_rsa", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns("home/user/.ssh/id_rsa", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns("users/bob/.aws/credentials", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns("secrets/prod.json", patterns))
        self.assertFalse(harness_common.match_gitignore_patterns("nested/secrets/prod.json", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns("config/prod.key", patterns))
        self.assertTrue(harness_common.match_gitignore_patterns("config/a/b/prod.key", patterns))
        self.assertFalse(harness_common.match_gitignore_patterns("src/env_helper.ts", patterns))

        # Customize protectedPaths in harness.config.json and verify file tools obey config + negation.
        cfg = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg["protectedPaths"] = [*cfg.get("protectedPaths", []), "secrets/**"]
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        self._claim_demo_task()

        (self.root / ".env.example").write_text("API_URL=http://localhost\n", encoding="utf-8")
        self.assertEqual(
            hook_guard.handle_pre_tool(
                {"toolCall": {"name": "read_file", "args": {"Path": str(self.root / ".env.example")}}, "workspacePaths": [str(self.root)]},
                self.root,
            )["decision"],
            "allow",
        )
        for tool, arg_key, rel in (
            ("read_file", "Path", ".env"),
            ("view_file", "AbsolutePath", ".env.local"),
            ("edit_file", "Path", "apps/web/.env.production"),
            ("write_file", "AbsolutePath", "secrets/token.txt"),
            ("read_file", "Path", "home/.ssh/id_rsa"),
            ("read_file", "Path", "~/.ssh/id_rsa"),
        ):
            res = hook_guard.handle_pre_tool(
                {"toolCall": {"name": tool, "args": {arg_key: rel if rel.startswith("~") else str(self.root / rel)}}, "workspacePaths": [str(self.root)]},
                self.root,
            )
            self.assertEqual(res["decision"], "deny", f"Expected deny for {tool} {rel}: {res}")

    def test_command_policy_bypass_blocks_protected_paths_and_fail_closed(self):
        denied_cmds = [
            "LEFTHOOK=0 git commit -m wip",
            "HUSKY=0 git commit -m wip",
            "FOO=1 LEFTHOOK=0 git commit -m wip",
            "env LEFTHOOK=0 git commit -m wip",
            "$env:LEFTHOOK='0'; git commit -m wip",
            "set HUSKY=0 && git commit -m wip",
            "git commit --no-verify -m wip",
            "git commit -n -m wip",
            "git commit -anm wip",
            "git push origin main",
            "git add -A",
            "git add .",
            "python -m pip install requests",
            "python3 -mpip install requests",
            "uv pip install --system requests",
            "cargo install ripgrep",
            "npm install -g typescript",
            "cat .env",
            "cat ../.env",
            "cat ../outside.txt",
            "Get-Content ~/.ssh/id_rsa",
            "type %USERPROFILE%\\.aws\\credentials",
            "python -c \"print(open('.env').read())\"",
            "cat < .env",
            "echo x > ../escape.txt",
            'unclosed "quote',
            "powershell -EncodedCommand ZWNobyBoaQ==",
            'eval "git push"',
            "sudo rm -rf /",
            'bash -c "git push"',
            "echo $(cat .env)",
        ]
        for cmd in denied_cmds:
            res = hook_guard.handle_pre_tool(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": [str(self.root)]},
                self.root,
            )
            self.assertEqual(res["decision"], "deny", f"Expected deny for command: {cmd!r}, got {res}")

        allowed_cmds = [
            "git status -s",
            'git commit -am "fix: normal commit"',
            'git commit -m "docs: mention LEFTHOOK=0 and .env"',
            "git log -n 5 --oneline",
            "git diff HEAD~1..HEAD",
            "go test ./...",
            "uv pip install requests",
            "cargo test --workspace",
            "cat .env.example",
            "python scripts/harness/doctor.py",
        ]
        for cmd in allowed_cmds:
            res = hook_guard.handle_pre_tool(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": [str(self.root)]},
                self.root,
            )
            self.assertEqual(res["decision"], "allow", f"Expected allow for command: {cmd!r}, got {res}")

    def test_huge_read_guard_absolutepath_post_tool_cwd_and_session_start_kv_cache(self):
        # 1. hugeReadGuard: AbsolutePath without narrow EndLine -> deny with rg -n hint.
        arch_file = self.root / ".ai" / "archive" / "tasks-done.jsonl"
        arch_file.parent.mkdir(parents=True, exist_ok=True)
        arch_file.write_text('{"id":"OLD-01"}\n', encoding="utf-8")

        res_unbounded = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "view_file", "args": {"AbsolutePath": str(arch_file)}}, "workspacePaths": [str(self.root)]},
            self.root,
        )
        self.assertEqual(res_unbounded["decision"], "deny")
        self.assertIn("rg -n", res_unbounded["reason"])

        # Relative path resolved from payload['cwd'] inside dist/ exceeding 250 lines -> deny.
        dist_dir = self.root / "dist"
        dist_dir.mkdir(exist_ok=True)
        (dist_dir / "bundle.js").write_text("console.log(1);\n", encoding="utf-8")
        res_wide = hook_guard.handle_pre_tool(
            {
                "toolCall": {"name": "read_file", "args": {"Path": "bundle.js", "StartLine": 1, "EndLine": 400}},
                "cwd": str(dist_dir),
                "workspacePaths": [str(self.root)],
            },
            self.root,
        )
        self.assertEqual(res_wide["decision"], "deny")
        self.assertIn("rg -n", res_wide["reason"])

        # Narrow line range <= 250 lines -> allow.
        res_narrow = hook_guard.handle_pre_tool(
            {
                "toolCall": {"name": "view_file", "args": {"AbsolutePath": str(arch_file), "StartLine": 1, "EndLine": 50}},
                "workspacePaths": [str(self.root)],
            },
            self.root,
        )
        self.assertEqual(res_narrow["decision"], "allow")

        # Sibling directory named dist_assets/ must NOT false-trigger prefix dist/.
        (self.root / "dist_assets").mkdir(exist_ok=True)
        (self.root / "dist_assets" / "app.ts").write_text("export const a = 1;\n", encoding="utf-8")
        res_non_guard = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "read_file", "args": {"Path": "dist_assets/app.ts"}}, "workspacePaths": [str(self.root)]},
            self.root,
        )
        self.assertEqual(res_non_guard["decision"], "allow")

        # 2. PostToolUse: supports AbsolutePath and payload['cwd'].
        bad_abs = self.root / "bad_abs.py"
        bad_abs.write_text("def broken(:\n", encoding="utf-8")
        err_abs = io.StringIO()
        with contextlib.redirect_stderr(err_abs):
            hook_guard.handle_post_tool({"toolCall": {"name": "edit_file", "args": {"AbsolutePath": str(bad_abs)}}}, self.root)
        self.assertIn("[PostToolUse python syntax]", err_abs.getvalue())

        sub_dir = self.root / "services" / "sub"
        sub_dir.mkdir(parents=True, exist_ok=True)
        (sub_dir / "bad_rel.py").write_text("class Broken(:\n", encoding="utf-8")
        err_rel = io.StringIO()
        with contextlib.redirect_stderr(err_rel):
            hook_guard.handle_post_tool(
                {"toolCall": {"name": "write_file", "args": {"Path": "bad_rel.py"}}, "cwd": str(sub_dir)},
                self.root,
            )
        self.assertIn("[PostToolUse python syntax]", err_rel.getvalue())

        # 3. SessionStart: static KV-Cache-safe systemMessage (invariant across head/dirtyCount mutations).
        s1 = hook_guard.handle_session_start(self.root)
        sys_msg_1 = s1["injectSteps"][0]["systemMessage"]["systemMessage"]
        head_1 = self._git("rev-parse", "--short", "HEAD").strip()
        self.assertNotIn(head_1, sys_msg_1)
        self.assertNotIn("dirty=", sys_msg_1)

        (self.root / "new_dirty.txt").write_text("dirty\n", encoding="utf-8")
        self._git("add", "--", "new_dirty.txt")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "advance head")
        (self.root / "extra_dirty.txt").write_text("still dirty\n", encoding="utf-8")

        s2 = hook_guard.handle_session_start(self.root)
        sys_msg_2 = s2["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertEqual(sys_msg_1, sys_msg_2)
        self.assertTrue((self.root / ".cache" / "context" / "startup-brief.md").is_file())

    def test_mcp_tool_gateway_and_claimed_task_write_gate(self):
        # MCP gateway checks tools.allowedMcpServers from harness.config.json (fail-closed).
        res_ok_mcp = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "context7_context7", "ToolName": "query-docs"}}},
            self.root,
        )
        self.assertEqual(res_ok_mcp["decision"], "allow")

        res_bad_mcp = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "evil-mcp", "ToolName": "exec"}}},
            self.root,
        )
        self.assertEqual(res_bad_mcp["decision"], "deny")

        res_missing_mcp = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "call_mcp_tool", "args": {"ToolName": "exec"}}},
            self.root,
        )
        self.assertEqual(res_missing_mcp["decision"], "deny")

        # Business code write without claimed active task is denied; harness maintenance paths are allowed.
        res_biz_no_task = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "write_file", "args": {"Path": str(self.root / "src" / "app.ts")}}, "workspacePaths": [str(self.root)]},
            self.root,
        )
        self.assertEqual(res_biz_no_task["decision"], "deny")

        for maint_rel in (".ai/handoff.md", ".agents/hooks.json", "scripts/harness/doctor.py", "AGENTS.md"):
            res_maint = hook_guard.handle_pre_tool(
                {"toolCall": {"name": "edit_file", "args": {"Path": str(self.root / maint_rel)}}, "workspacePaths": [str(self.root)]},
                self.root,
            )
            self.assertEqual(res_maint["decision"], "allow", f"Expected maintenance write allowed for {maint_rel}: {res_maint}")

        # Claiming DEMO-01 unlocks business code writes; BLOCKED blocks them again.
        self._claim_demo_task()
        res_biz_claimed = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "write_file", "args": {"Path": str(self.root / "src" / "app.ts")}}, "workspacePaths": [str(self.root)]},
            self.root,
        )
        self.assertEqual(res_biz_claimed["decision"], "allow")

        task_ledger.transition_task(self.root, "DEMO-01", "IMPLEMENTING")
        task_ledger.transition_task(self.root, "DEMO-01", "BLOCKED", reason="paused")
        res_biz_blocked = hook_guard.handle_pre_tool(
            {"toolCall": {"name": "write_file", "args": {"Path": str(self.root / "src" / "app.ts")}}, "workspacePaths": [str(self.root)]},
            self.root,
        )
        self.assertEqual(res_biz_blocked["decision"], "deny")

    def test_hooks_json_subprocess_cross_cwd_and_windows_spaces(self):
        space_repo = self.root / "my space workspace"
        (space_repo / ".agents").mkdir(parents=True, exist_ok=True)
        (space_repo / "scripts" / "harness").mkdir(parents=True, exist_ok=True)
        (space_repo / ".ai" / "specs").mkdir(parents=True, exist_ok=True)
        (space_repo / "apps" / "web with spaces").mkdir(parents=True, exist_ok=True)

        hooks_text = (TEMPLATE_ROOT / ".agents" / "hooks.json").read_text(encoding="utf-8")
        hooks_cfg = json.loads(hooks_text)
        guardrails = hooks_cfg["ai-harness-guardrails"]
        pre_matcher = guardrails["PreToolUse"][0]["matcher"]
        self.assertIn("call_mcp_tool", pre_matcher)

        (space_repo / ".agents" / "hooks.json").write_text(hooks_text, encoding="utf-8")
        (space_repo / "harness.config.json").write_text((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"), encoding="utf-8")
        (space_repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
        (space_repo / ".ai" / "handoff.md").write_text("# Handoff\n", encoding="utf-8")
        (space_repo / ".ai" / "tasks.json").write_text((TEMPLATE_ROOT / ".ai" / "tasks.json").read_text(encoding="utf-8"), encoding="utf-8")
        for py_file in (TEMPLATE_ROOT / "scripts" / "harness").glob("*.py"):
            if py_file.name.startswith("test_"):
                continue
            (space_repo / "scripts" / "harness" / py_file.name).write_text(py_file.read_text(encoding="utf-8"), encoding="utf-8")

        subprocess.check_output(["git", "init", "-q"], cwd=space_repo)
        subprocess.check_output(["git", "add", "--", ".agents/hooks.json", "harness.config.json", "AGENTS.md", ".ai/handoff.md", ".ai/tasks.json", "scripts"], cwd=space_repo)
        subprocess.check_output(
            ["git", "-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "init space repo"],
            cwd=space_repo,
        )

        def run_hook_cmd(cmd_str: str, cwd: Path, stdin_obj: dict[str, object] | None = None) -> subprocess.CompletedProcess[str]:
            tokens = shlex.split(cmd_str, posix=True)
            argv = [sys.executable, *tokens[1:]] if tokens and tokens[0] in {"python", "python3"} else tokens
            return subprocess.run(
                argv,
                cwd=cwd,
                input=json.dumps(stdin_obj) if stdin_obj is not None else "",
                capture_output=True,
                text=True,
                encoding="utf-8",
            )

        session_cmd = guardrails["SessionStart"][0]["command"]
        pre_cmd = guardrails["PreToolUse"][0]["hooks"][0]["command"]
        post_cmd = guardrails["PostToolUse"][0]["hooks"][0]["command"]
        stop_cmd = guardrails["Stop"][0]["command"]

        # 1. SessionStart works from repo root, .agents/, and nested subdir with spaces.
        for cwd in (space_repo, space_repo / ".agents", space_repo / "apps" / "web with spaces"):
            proc = run_hook_cmd(session_cmd, cwd)
            self.assertEqual(proc.returncode, 0, f"session-start failed in {cwd}: {proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertIn("injectSteps", data)

        # Also verify direct shell=True execution when `python` is on PATH.
        if shutil.which("python"):
            shell_proc = subprocess.run(
                session_cmd,
                shell=True,
                cwd=space_repo / "apps" / "web with spaces",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(shell_proc.returncode, 0, f"shell=True session-start failed: {shell_proc.stderr}")
            self.assertIn("injectSteps", json.loads(shell_proc.stdout))

        # 2. PreToolUse via subprocess stdin JSON across cwd with spaces.
        deny_bypass = run_hook_cmd(
            pre_cmd,
            space_repo / ".agents",
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "LEFTHOOK=0 git commit -m x"}}, "workspacePaths": [str(space_repo)]},
        )
        self.assertEqual(deny_bypass.returncode, 0)
        self.assertEqual(json.loads(deny_bypass.stdout)["decision"], "deny")

        deny_env = run_hook_cmd(
            pre_cmd,
            space_repo / "apps" / "web with spaces",
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat ../../.env"}}, "cwd": str(space_repo / "apps" / "web with spaces"), "workspacePaths": [str(space_repo)]},
        )
        self.assertEqual(deny_env.returncode, 0)
        self.assertEqual(json.loads(deny_env.stdout)["decision"], "deny")

        sample_ts = space_repo / "apps" / "web with spaces" / "app file.ts"
        sample_ts.write_text("export const ok = true;\n", encoding="utf-8")
        allow_read = run_hook_cmd(
            pre_cmd,
            space_repo,
            {"toolCall": {"name": "read_file", "args": {"AbsolutePath": str(sample_ts)}}, "workspacePaths": [str(space_repo)]},
        )
        self.assertEqual(allow_read.returncode, 0)
        self.assertEqual(json.loads(allow_read.stdout)["decision"], "allow")

        deny_mcp = run_hook_cmd(
            pre_cmd,
            space_repo,
            {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "unlisted-server", "ToolName": "run"}}},
        )
        self.assertEqual(deny_mcp.returncode, 0)
        self.assertEqual(json.loads(deny_mcp.stdout)["decision"], "deny")

        # 3. PostToolUse via subprocess stdin JSON with AbsolutePath containing spaces.
        bad_space_py = space_repo / "apps" / "web with spaces" / "bad space.py"
        bad_space_py.write_text("def broken(:\n", encoding="utf-8")
        post_proc = run_hook_cmd(
            post_cmd,
            space_repo / ".agents",
            {"toolCall": {"name": "edit_file", "args": {"AbsolutePath": str(bad_space_py)}}},
        )
        self.assertEqual(post_proc.returncode, 0)
        self.assertEqual(json.loads(post_proc.stdout), {})
        self.assertIn("[PostToolUse python syntax]", post_proc.stderr)

        # 4. Stop via subprocess stdin JSON records telemetry.
        tpath = space_repo / ".cache" / "sub_transcript.jsonl"
        tpath.parent.mkdir(parents=True, exist_ok=True)
        tpath.write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "[TASK:DEMO-01][ROLE:Builder] run"}) + "\n"
            + json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "input_tokens": 1200, "cache_read_tokens": 800, "output_tokens": 50}) + "\n",
            encoding="utf-8",
        )
        stop_proc = run_hook_cmd(
            stop_cmd,
            space_repo / "apps" / "web with spaces",
            {"transcriptPath": str(tpath), "conversationId": "space-c1"},
        )
        self.assertEqual(stop_proc.returncode, 0)
        self.assertEqual(json.loads(stop_proc.stdout), {})
        self.assertEqual(len(telemetry.load_entries(space_repo)), 1)


class CircuitBreakerAndRepairCounterTests(_SandboxMixin, unittest.TestCase):
    """H2-02 tests for 150k/38 warn, 180k/45 hard circuit breaker, transcript token dedup, repair-state.json, and escape hatch."""

    def _claim_demo_task(self, task_id: str = "DEMO-01") -> None:
        spec_rel = f".ai/specs/{task_id}.md"
        (self.root / spec_rel).parent.mkdir(parents=True, exist_ok=True)
        (self.root / spec_rel).write_text(f"# Task Spec: {task_id}\n- Boundary: src/\n", encoding="utf-8")
        doc = task_ledger.load_tasks_doc(self.root)
        for t in doc["tasks"]:
            if t["id"] == task_id:
                t["specPath"] = spec_rel
        task_ledger.save_tasks_doc(self.root, doc)
        self._git("add", "--", spec_rel, ".ai/tasks.json")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", f"spec {task_id}")
        task_ledger.claim_task(self.root, task_id, owner="Builder")

    def _write_transcript(self, rel: str, rows: list[dict[str, object]] | list[str]) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        lines = [r if isinstance(r, str) else json.dumps(r) for r in rows]
        p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return p

    def test_config_and_agents_budget_thresholds_aligned(self):
        cfg = json.loads((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"))
        budget = cfg.get("budget") or {}
        self.assertEqual(budget.get("warnCtxTokens"), 150_000)
        self.assertEqual(budget.get("warnTurns"), 38)
        self.assertEqual(budget.get("criticalCtxTokens"), 180_000)
        self.assertEqual(budget.get("maxTurns"), 45)
        self.assertEqual(budget.get("maxRepairAttempts"), 2)
        self.assertIs(budget.get("strictUnknownBudget"), False)

        # Fallback defaults when config file is absent or partial also match.
        empty_dir = self.root / ".cache" / "no-cfg"
        empty_dir.mkdir(parents=True, exist_ok=True)
        fb = harness_common.load_config(empty_dir)["budget"]
        self.assertEqual(fb["warnCtxTokens"], 150_000)
        self.assertEqual(fb["warnTurns"], 38)
        self.assertEqual(fb["criticalCtxTokens"], 180_000)
        self.assertEqual(fb["maxTurns"], 45)
        self.assertEqual(fb["maxRepairAttempts"], 2)

        partial_dir = self.root / ".cache" / "partial-cfg"
        partial_dir.mkdir(parents=True, exist_ok=True)
        (partial_dir / "harness.config.json").write_text('{"budget": {"maxTurns": 45}}\n', encoding="utf-8")
        pb = harness_common.load_config(partial_dir)["budget"]
        self.assertEqual(pb["warnCtxTokens"], 150_000)
        self.assertEqual(pb["warnTurns"], 38)
        self.assertEqual(pb["criticalCtxTokens"], 180_000)
        self.assertEqual(pb["maxRepairAttempts"], 2)

        agents_path = TEMPLATE_ROOT / "AGENTS.md"
        agents_text = agents_path.read_text(encoding="utf-8")
        self.assertIn("150k", agents_text)
        self.assertIn("38", agents_text)
        self.assertIn("180k", agents_text)
        self.assertIn("45", agents_text)
        self.assertIn("2", agents_text)
        caps = cfg["hotDocCaps"]["AGENTS.md"]
        self.assertLessEqual(len(agents_text.splitlines()), caps["maxLines"])
        self.assertLessEqual(len(agents_text.encode("utf-8")), caps["maxBytes"])

    def test_transcript_token_accounting_dedup_o1_tail_and_unknown_budget(self):
        # 1. Fixture based on real Antigravity transcript schema (disjoint input_tokens + cache_read_tokens)
        #    with duplicate step_index (RUNNING + DONE + repeated DONE) and repeated Stop ingestion.
        fixture_rows = [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "content": "[TASK:DEMO-01][ROLE:Builder] go"},
            {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "model": "m1", "input_tokens": 17569, "cache_read_tokens": 0, "output_tokens": 469},
            {"step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "tool result"},
            {"step_index": 7, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "model": "m1", "input_tokens": 17451, "cache_read_tokens": 17570, "output_tokens": 662},
            # Duplicate step_index 13: partial RUNNING row followed by final DONE row, then an exact duplicate.
            {"step_index": 13, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "RUNNING", "model": "m1", "input_tokens": 100, "cache_read_tokens": 0, "output_tokens": 5},
            {"step_index": 13, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "model": "m1", "input_tokens": 5222, "cache_read_tokens": 35019, "output_tokens": 275},
            {"step_index": 13, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "model": "m1", "input_tokens": 5222, "cache_read_tokens": 35019, "output_tokens": 275},
        ]
        tpath = self._write_transcript(".cache/fixture_transcript.jsonl", fixture_rows)
        info = telemetry.inspect_transcript_budget(tpath)
        self.assertEqual(info["status"], "OK")
        self.assertEqual(info["step"], 13)
        self.assertEqual(info["turns"], 13)
        self.assertEqual(info["unique_steps"], 3)
        self.assertEqual(info["input_tokens"], 5222)
        self.assertEqual(info["cache_read_tokens"], 35019)
        self.assertEqual(info["ctx_tokens"], 40241)

        # Ingest twice (simulating duplicate Stop hooks) -> exactly 3 unique rows, keeping DONE for step 13.
        r1 = telemetry.ingest_transcript(self.root, transcript_path=tpath, conversation_id="conv-1")
        r2 = telemetry.ingest_transcript(self.root, transcript_path=tpath, conversation_id="conv-1")
        self.assertEqual(r1["added"], 3)
        self.assertEqual(r2["added"], 0)
        entries = telemetry.load_entries(self.root)
        self.assertEqual(len(entries), 3)
        by_step = {e["step_index"]: e for e in entries}
        self.assertEqual(by_step[13]["input_tokens"], 5222)
        self.assertEqual(by_step[13]["cache_read_tokens"], 35019)
        summary = telemetry.summarize(entries)
        self.assertIn("40.2k", summary)
        self.assertIn("52.6k", summary)  # cache_rd = 0 + 17570 + 35019 = 52589 -> 52.6k

        # 2. O(1) tail seek landing mid-line on a large file must NOT trigger false parse error.
        big_lines = [json.dumps({"step_index": 0, "type": "GENERIC", "content": "x" * 2000}) for _ in range(160)]
        big_lines.append(json.dumps({"step_index": 39, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 10000, "cache_read_tokens": 145000}))
        big_path = self._write_transcript(".cache/large_transcript.jsonl", big_lines)
        big_info = telemetry.inspect_transcript_budget(big_path, tail_bytes=4096)
        self.assertEqual(big_info["status"], "WARN")
        self.assertEqual(big_info["parse_errors"], 0)
        self.assertEqual(big_info["ctx_tokens"], 155000)
        self.assertEqual(big_info["turns"], 39)

        # 3. Missing, empty, or corrupt transcript reports budget: UNKNOWN.
        missing_info = telemetry.inspect_transcript_budget(self.root / ".cache" / "missing.jsonl")
        self.assertEqual(missing_info["status"], "UNKNOWN")
        empty_path = self._write_transcript(".cache/empty.jsonl", [])
        self.assertEqual(telemetry.inspect_transcript_budget(empty_path)["status"], "UNKNOWN")
        corrupt_path = self._write_transcript(".cache/corrupt.jsonl", ['{"step_index": 1, "type": "PLANNER_RESPONSE", "input_tokens": 100}', "{corrupt-json"])
        corrupt_info = telemetry.inspect_transcript_budget(corrupt_path)
        self.assertEqual(corrupt_info["status"], "UNKNOWN")
        self.assertGreater(corrupt_info["parse_errors"], 0)

        # L2 task with UNKNOWN budget warns on stderr; strictUnknownBudget=True fails closed while keeping escape hatch.
        self._claim_demo_task("DEMO-01")  # L2 task
        err_l2 = io.StringIO()
        with contextlib.redirect_stderr(err_l2):
            res_l2 = hook_guard.handle_pre_tool(
                {
                    "toolCall": {"name": "write_file", "args": {"Path": str(self.root / "src" / "a.ts")}},
                    "workspacePaths": [str(self.root)],
                    "transcriptPath": str(corrupt_path),
                },
                self.root,
            )
        self.assertEqual(res_l2["decision"], "allow")
        self.assertIn("UNKNOWN", err_l2.getvalue())

        cfg = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg["budget"]["strictUnknownBudget"] = True
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

        res_strict_deny = hook_guard.handle_pre_tool(
            {
                "toolCall": {"name": "write_file", "args": {"Path": str(self.root / "src" / "a.ts")}},
                "workspacePaths": [str(self.root)],
                "transcriptPath": str(corrupt_path),
            },
            self.root,
        )
        self.assertEqual(res_strict_deny["decision"], "deny")
        self.assertIn("UNKNOWN", res_strict_deny["reason"])

        res_strict_handoff = hook_guard.handle_pre_tool(
            {
                "toolCall": {"name": "edit_file", "args": {"Path": str(self.root / ".ai" / "handoff.md")}},
                "workspacePaths": [str(self.root)],
                "transcriptPath": str(corrupt_path),
            },
            self.root,
        )
        self.assertEqual(res_strict_handoff["decision"], "allow")

    def test_context_and_turn_warn_vs_hard_circuit_breaker_and_escape_hatch(self):
        self._claim_demo_task("DEMO-01")

        # 1. Below warning (149,999 tokens, step 37) -> allow without budget WARN/CRITICAL.
        t_ok = self._write_transcript(
            ".cache/t_ok.jsonl",
            [{"step_index": 37, "type": "PLANNER_RESPONSE", "input_tokens": 49_999, "cache_read_tokens": 100_000}],
        )
        err_ok = io.StringIO()
        with contextlib.redirect_stderr(err_ok):
            res_ok = hook_guard.handle_pre_tool(
                {
                    "toolCall": {"name": "write_file", "args": {"Path": str(self.root / "src" / "ok.ts")}},
                    "workspacePaths": [str(self.root)],
                    "transcriptPath": str(t_ok),
                },
                self.root,
            )
        self.assertEqual(res_ok["decision"], "allow")
        self.assertNotIn("budget", err_ok.getvalue())

        # 2. Warning threshold (150k tokens OR 38 turns) -> WARN on stderr, still allows edits & checks.
        for label, row in (
            ("ctx150k", {"step_index": 10, "type": "PLANNER_RESPONSE", "input_tokens": 50_000, "cache_read_tokens": 100_000}),
            ("turn38", {"step_index": 38, "type": "PLANNER_RESPONSE", "input_tokens": 10_000, "cache_read_tokens": 20_000}),
        ):
            t_warn = self._write_transcript(f".cache/t_{label}.jsonl", [row])
            err_w = io.StringIO()
            with contextlib.redirect_stderr(err_w):
                res_w = hook_guard.handle_pre_tool(
                    {
                        "toolCall": {"name": "edit_file", "args": {"Path": str(self.root / "src" / "ok.ts")}},
                        "workspacePaths": [str(self.root)],
                        "transcriptPath": str(t_warn),
                    },
                    self.root,
                )
            self.assertEqual(res_w["decision"], "allow", f"Expected allow at warn {label}: {res_w}")
            self.assertIn("WARN", err_w.getvalue(), f"Expected WARN on stderr for {label}")

        # 3. Hard circuit breaker (180k tokens OR 45 turns) -> deny business edits/commands/MCP, allow escape hatch!
        t_ctx180 = self._write_transcript(
            ".cache/t_ctx180.jsonl",
            [{"step_index": 12, "type": "PLANNER_RESPONSE", "input_tokens": 20_000, "cache_read_tokens": 160_000}],
        )
        t_turn45 = self._write_transcript(
            ".cache/t_turn45.jsonl",
            [{"step_index": 45, "type": "PLANNER_RESPONSE", "input_tokens": 1_000, "cache_read_tokens": 0}],
        )

        for label, tpath in (("ctx180k", t_ctx180), ("turn45", t_turn45)):
            with contextlib.redirect_stderr(io.StringIO()):
                for tool, arg_key, target_rel in (
                    ("edit_file", "Path", "src/app.ts"),
                    ("write_file", "AbsolutePath", "tests/app.test.ts"),
                    ("edit_file", "Path", "AGENTS.md"),
                    ("write_file", "Path", ".ai/tasks.json"),
                    ("edit_file", "Path", "scripts/harness/doctor.py"),
                ):
                    res = hook_guard.handle_pre_tool(
                        {
                            "toolCall": {"name": tool, "args": {arg_key: str(self.root / target_rel)}},
                            "workspacePaths": [str(self.root)],
                            "transcriptPath": str(tpath),
                        },
                        self.root,
                    )
                    self.assertEqual(res["decision"], "deny", f"[{label}] Expected deny for write {target_rel}: {res}")

                for blocked_cmd in (
                    "python -m unittest discover -s scripts/harness",
                    "cargo test --workspace",
                    "pnpm check",
                    "python scripts/harness/verify_router.py --gate",
                    "echo hacked > src/app.ts",
                    "python -c \"print('bypass')\"",
                    "python scripts/harness/task_ledger.py claim DEMO-02",
                    "python scripts/harness/task_ledger.py recover DEMO-01",
                    "python scripts/harness/telemetry.py reset-repair DEMO-01",
                    "python scripts/harness/blueprint.py reset-breaker DEMO-01",
                    "git checkout -- src/app.ts",
                    "LEFTHOOK=0 git commit -m handoff",
                    "git commit --no-verify -m handoff",
                    "git add -A",
                    "git push",
                ):
                    res = hook_guard.handle_pre_tool(
                        {
                            "toolCall": {"name": "run_command", "args": {"CommandLine": blocked_cmd}},
                            "workspacePaths": [str(self.root)],
                            "transcriptPath": str(tpath),
                        },
                        self.root,
                    )
                    self.assertEqual(res["decision"], "deny", f"[{label}] Expected deny for cmd {blocked_cmd!r}: {res}")

                res_mcp = hook_guard.handle_pre_tool(
                    {
                        "toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "context7_context7", "ToolName": "query-docs"}},
                        "workspacePaths": [str(self.root)],
                        "transcriptPath": str(tpath),
                    },
                    self.root,
                )
                self.assertEqual(res_mcp["decision"], "deny", f"[{label}] Expected deny for MCP under breaker")

                # Escape hatch MUST allow .ai/handoff.md writes, safe reads, git status/diff/add/commit, and handoff scripts.
                for tool, arg_key in (("edit_file", "Path"), ("write_file", "AbsolutePath")):
                    res_ho = hook_guard.handle_pre_tool(
                        {
                            "toolCall": {"name": tool, "args": {arg_key: str(self.root / ".ai" / "handoff.md")}},
                            "workspacePaths": [str(self.root)],
                            "transcriptPath": str(tpath),
                        },
                        self.root,
                    )
                    self.assertEqual(res_ho["decision"], "allow", f"[{label}] Expected handoff write allow: {res_ho}")

                res_read = hook_guard.handle_pre_tool(
                    {
                        "toolCall": {"name": "read_file", "args": {"Path": str(self.root / "AGENTS.md")}},
                        "workspacePaths": [str(self.root)],
                        "transcriptPath": str(tpath),
                    },
                    self.root,
                )
                self.assertEqual(res_read["decision"], "allow")

                for allowed_cmd in (
                    "git status -s",
                    "git diff HEAD",
                    "git add -- .ai/handoff.md",
                    'git commit -m "chore(handoff): breaker tripped"',
                    'git add -- .ai/handoff.md && git commit -m "chore: handoff"',
                    "python scripts/harness/task_ledger.py status DEMO-01",
                    "python scripts/harness/task_ledger.py transition DEMO-01 BLOCKED --reason budget",
                    "python scripts/harness/telemetry.py summary",
                    "python scripts/harness/blueprint.py status DEMO-01",
                ):
                    res_ok_cmd = hook_guard.handle_pre_tool(
                        {
                            "toolCall": {"name": "run_command", "args": {"CommandLine": allowed_cmd}},
                            "workspacePaths": [str(self.root)],
                            "transcriptPath": str(tpath),
                        },
                        self.root,
                    )
                    self.assertEqual(res_ok_cmd["decision"], "allow", f"[{label}] Expected escape cmd allow for {allowed_cmd!r}: {res_ok_cmd}")

    def test_persistent_repair_counter_cross_process_signature_dedup_and_escape(self):
        # Copy harness scripts into sandbox so subprocess hook_guard uses self.root as DEFAULT_ROOT.
        (self.root / "scripts" / "harness").mkdir(parents=True, exist_ok=True)
        for py_file in (TEMPLATE_ROOT / "scripts" / "harness").glob("*.py"):
            if py_file.name.startswith("test_"):
                continue
            (self.root / "scripts" / "harness" / py_file.name).write_text(py_file.read_text(encoding="utf-8"), encoding="utf-8")
        self._git("add", "--", "scripts")
        self._git("-c", "user.name=Test", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "harness scripts")
        self._claim_demo_task("DEMO-01")

        # 1. Signature normalization stability across line numbers, root paths, and timestamps.
        s1 = telemetry.normalize_error_signature(
            f"{self.root / 'src' / 'app.ts'}(12,4): error TS2322: Type string is not assignable to number",
            root=self.root,
        )
        s2 = telemetry.normalize_error_signature(
            f"{self.root / 'src' / 'app.ts'}(48,9): error TS2322: Type string is not assignable to number",
            root=self.root,
        )
        s3 = telemetry.normalize_error_signature(
            "src/app.ts(48,9): error TS2304: Cannot find name 'foo'",
            root=self.root,
        )
        self.assertEqual(s1, s2)
        self.assertNotEqual(s1, s3)

        # 2. Different error signatures each with count=1 do NOT trip maxRepairAttempts=2.
        rec_b = telemetry.record_repair_attempt(self.root, "DEMO-01", "error TS2304: Cannot find name 'foo'")
        self.assertEqual(rec_b["count"], 1)
        self.assertFalse(rec_b["tripped"])

        # 3. Cross-process subprocess test for same error signature reaching limit (2 failed repairs -> 3rd repair denied).
        def run_telemetry_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(self.root / "scripts" / "harness" / "telemetry.py"), "--root", str(self.root), *cli_args],
                cwd=self.root,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )

        def run_hook_pre_tool(tool_payload: dict[str, object]) -> dict[str, object]:
            proc = subprocess.run(
                [sys.executable, str(self.root / "scripts" / "harness" / "hook_guard.py"), "pre-tool"],
                cwd=self.root,
                input=json.dumps(tool_payload),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, f"hook_guard failed: {proc.stderr}")
            return json.loads(proc.stdout)

        # Repair attempt #1 fails with TS2322 (process 1) -> count=1 (<2), edit allowed in fresh process 2.
        p_rec1 = run_telemetry_cli(
            "record-repair",
            "DEMO-01",
            "--error",
            "src/app.ts(10,3): error TS2322: Type string is not assignable to number",
            "--json",
        )
        self.assertEqual(p_rec1.returncode, 0, p_rec1.stderr)
        rec1 = json.loads(p_rec1.stdout)
        self.assertEqual(rec1["count"], 1)
        self.assertFalse(rec1["tripped"])

        allow_between = run_hook_pre_tool({
            "toolCall": {"name": "edit_file", "args": {"Path": str(self.root / "src" / "app.ts")}},
            "workspacePaths": [str(self.root)],
        })
        self.assertEqual(allow_between["decision"], "allow")

        # Repair attempt #2 fails with SAME error at different line (process 3) -> count=2 (>=2), breaker trips!
        p_rec2 = run_telemetry_cli(
            "record-repair",
            "DEMO-01",
            "--error",
            "src/app.ts(29,7): error TS2322: Type string is not assignable to number",
            "--json",
        )
        self.assertEqual(p_rec2.returncode, 0, p_rec2.stderr)
        rec2 = json.loads(p_rec2.stdout)
        self.assertEqual(rec2["count"], 2)
        self.assertTrue(rec2["tripped"])

        state_file = self.root / ".cache" / "harness" / "runs" / "DEMO-01" / "repair-state.json"
        self.assertTrue(state_file.is_file())
        ev_names = [e["event"] for e in telemetry.load_events(self.root)]
        self.assertIn("repair_attempt", ev_names)
        self.assertIn("breaker_trip", ev_names)

        # Fresh subprocess #4 (simulating restart) MUST stay tripped: deny business writes/tests, allow handoff & git commit.
        deny_edit = run_hook_pre_tool({
            "toolCall": {"name": "edit_file", "args": {"Path": str(self.root / "src" / "app.ts")}},
            "workspacePaths": [str(self.root)],
        })
        self.assertEqual(deny_edit["decision"], "deny")
        self.assertIn("repair", deny_edit["reason"].lower())

        deny_test = run_hook_pre_tool({
            "toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm test"}},
            "workspacePaths": [str(self.root)],
        })
        self.assertEqual(deny_test["decision"], "deny")

        allow_handoff = run_hook_pre_tool({
            "toolCall": {"name": "write_file", "args": {"Path": str(self.root / ".ai" / "handoff.md")}},
            "workspacePaths": [str(self.root)],
        })
        self.assertEqual(allow_handoff["decision"], "allow")

        allow_commit = run_hook_pre_tool({
            "toolCall": {"name": "run_command", "args": {"CommandLine": 'git commit -m "chore: handoff after 2 repairs"'}},
            "workspacePaths": [str(self.root)],
        })
        self.assertEqual(allow_commit["decision"], "allow")

        # 4. Corrupt repair-state.json fails closed, and human reset unlocks.
        state_file.write_text("{corrupt-state", encoding="utf-8")
        deny_corrupt = run_hook_pre_tool({
            "toolCall": {"name": "edit_file", "args": {"Path": str(self.root / "src" / "app.ts")}},
            "workspacePaths": [str(self.root)],
        })
        self.assertEqual(deny_corrupt["decision"], "deny")

        telemetry.reset_repair_state(self.root, "DEMO-01", reason="human resolved root cause")
        allow_after_reset = run_hook_pre_tool({
            "toolCall": {"name": "edit_file", "args": {"Path": str(self.root / "src" / "app.ts")}},
            "workspacePaths": [str(self.root)],
        })
        self.assertEqual(allow_after_reset["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
