"""H5-02 tests for risk-tiered approval matrix, humanGateWatchPaths escalation, out-of-workspace human approval, and hook_guard anti-forgery."""
from __future__ import annotations

import json
import os
import shutil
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

import evidence  # noqa: E402
import harness_common  # noqa: E402
import hook_guard  # noqa: E402
import task_ledger  # noqa: E402
import verify_router  # noqa: E402


class _ApprovalSandboxMixin:
    def setUp(self) -> None:
        self._ws_tmp = tempfile.TemporaryDirectory()
        self._ext_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._ws_tmp.cleanup)
        self.addCleanup(self._ext_tmp.cleanup)

        self.root = Path(self._ws_tmp.name) / "repo"
        self.root.mkdir(parents=True, exist_ok=True)
        self.approval_dir = Path(self._ext_tmp.name) / "approvals"
        self.approval_dir.mkdir(parents=True, exist_ok=True)

        shutil.copy2(TEMPLATE_ROOT / "harness.config.json", self.root / "harness.config.json")
        shutil.copy2(TEMPLATE_ROOT / "AGENTS.md", self.root / "AGENTS.md")
        (self.root / ".ai" / "schemas").mkdir(parents=True, exist_ok=True)
        shutil.copy2(TEMPLATE_ROOT / ".ai" / "schemas" / "evidence.schema.json", self.root / ".ai" / "schemas" / "evidence.schema.json")
        shutil.copy2(TEMPLATE_ROOT / ".ai" / "schemas" / "review-report.schema.json", self.root / ".ai" / "schemas" / "review-report.schema.json")
        (self.root / ".ai" / "specs").mkdir(parents=True, exist_ok=True)
        (self.root / ".ai" / "handoff.md").write_text("# Handoff\n", encoding="utf-8")
        (self.root / ".gitignore").write_text(".cache/\n", encoding="utf-8")
        (self.root / "src").mkdir(exist_ok=True)
        (self.root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

        self._git("init", "-q")
        self._git("config", "user.name", "Harness Test")
        self._git("config", "user.email", "test@example.invalid")
        self._git("config", "commit.gpgsign", "false")
        self._git("add", "--", ".gitignore", "harness.config.json", "AGENTS.md", ".ai/schemas/evidence.schema.json", ".ai/schemas/review-report.schema.json", ".ai/handoff.md", "src/app.py")
        self._git("commit", "-qm", "init")

    def _git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            check=True,
        )
        return proc.stdout

    def _commit_all(self, paths: list[str], message: str) -> str:
        self._git("add", "--", *paths)
        self._git("commit", "-qm", message)
        return self._git("rev-parse", "HEAD").strip()

    def _setup_task(self, task_id: str, risk_level: str, *, boundaries: list[str] | None = None) -> str:
        spec_rel = f".ai/specs/{task_id}.md"
        (self.root / spec_rel).write_text(
            "\n".join([
                f"# Task Spec: {task_id}",
                "Spec-Status: LOCKED",
                "Schema-Impact: none",
                "Test-Exempt-Reason: N/A",
                f"Human-Gates: {'required' if risk_level == 'L3' else 'none'}",
                f"- Risk: {risk_level}",
                "- Boundary: src/, docs/, Cargo.toml, deny.toml",
                "- Acceptance: Pass all gates.",
                "",
            ]),
            encoding="utf-8",
        )
        doc = task_ledger.load_tasks_doc(self.root) if (self.root / ".ai" / "tasks.json").is_file() else {"version": 2, "tasks": []}
        doc["tasks"] = [t for t in doc["tasks"] if t["id"] != task_id]
        doc["tasks"].append({
            "id": task_id,
            "title": f"Task {task_id}",
            "riskLevel": risk_level,
            "status": "TODO",
            "deps": [],
            "boundaries": boundaries or ["src/"],
            "specPath": spec_rel,
            "owner": None,
        })
        task_ledger.save_tasks_doc(self.root, doc)
        self._commit_all([spec_rel, ".ai/tasks.json"], f"add {task_id}")
        return evidence.compute_spec_hash(self.root, spec_rel)

    def _record_gate(self, task_id: str, spec_hash: str, *, human_gates_required: bool = False, changed_paths: list[str] | None = None) -> str:
        tree_hash = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_gate_evidence(
            self.root,
            task_id,
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            domains=["python"],
            changed_paths=changed_paths or ["src/app.py"],
            items=[{"name": "unit", "status": "PASS", "required": True}],
            human_gates_required=human_gates_required,
        )
        return tree_hash

    def _record_eval(self, task_id: str, spec_hash: str, tree_hash: str) -> None:
        evidence.record_eval_evidence(
            self.root,
            task_id,
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            scope="security-evals",
            total_cases=2,
            passed_cases=2,
            failed_cases=0,
            critical_failures=0,
            items=[{"name": "offline_guard", "status": "PASS", "required": True}],
        )

    def _record_review(self, task_id: str, spec_hash: str, tree_hash: str, *, verdict: str = "PASS") -> None:
        findings = [] if verdict == "PASS" else [{"severity": "HIGH", "title": "Issue", "description": "Needs fix"}]
        evidence.record_review_evidence(
            self.root,
            task_id,
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            verdict=verdict,
            findings=findings,
            checked_areas=["src/app.py"],
            unchecked_areas=["none"],
        )


class RiskMatrixAndApprovalTests(_ApprovalSandboxMixin, unittest.TestCase):
    def test_risk_matrix_config_and_tier_enforcement(self):
        cfg = harness_common.load_config(TEMPLATE_ROOT)
        matrix = cfg.get("riskMatrix")
        self.assertIsInstance(matrix, dict)
        for tier in ("L0", "L1", "L2", "L3"):
            self.assertIn(tier, matrix)
        self.assertFalse(matrix["L0"]["requireReview"])
        self.assertFalse(matrix["L0"]["requireHumanApproval"])
        self.assertFalse(matrix["L1"]["requireHumanApproval"])
        self.assertTrue(matrix["L2"]["requireReview"])
        self.assertFalse(matrix["L2"]["requireHumanApproval"])
        self.assertTrue(matrix["L3"]["requireEval"])
        self.assertTrue(matrix["L3"]["requireReview"])
        self.assertTrue(matrix["L3"]["requireHumanApproval"])
        self.assertEqual(cfg.get("approval", {}).get("externalDirEnv"), "HARNESS_APPROVAL_DIR")

        # Invalid risk level must fail closed.
        with self.assertRaises(evidence.EvidenceError):
            evidence.resolve_risk_requirements(self.root, "L9")

        # L0: Gate PASS only (no review/eval/approval required).
        s_l0 = self._setup_task("T-L0", "L0")
        task_ledger.claim_task(self.root, "T-L0", owner="Builder")
        task_ledger.transition_task(self.root, "T-L0", "IMPLEMENTING")
        (self.root / "docs").mkdir(exist_ok=True)
        (self.root / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
        task_ledger.transition_task(self.root, "T-L0", "VERIFYING")
        self._record_gate("T-L0", s_l0, changed_paths=["docs/guide.md"])
        task_ledger.transition_task(self.root, "T-L0", "READY_TO_COMMIT")
        sha_l0 = self._commit_all(["docs/guide.md"], "l0 docs")
        done_l0 = task_ledger.complete_task(self.root, "T-L0", commit_sha=sha_l0)
        self.assertEqual(done_l0["status"], "DONE")
        self._commit_all([".ai/archive/tasks-done.jsonl"], "archive l0")

        # L1: Gate PASS allows READY_TO_COMMIT when review absent; if review FAIL, blocked.
        s_l1 = self._setup_task("T-L1", "L1")
        task_ledger.claim_task(self.root, "T-L1", owner="Builder")
        task_ledger.transition_task(self.root, "T-L1", "IMPLEMENTING")
        (self.root / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
        task_ledger.transition_task(self.root, "T-L1", "VERIFYING")
        t_l1 = self._record_gate("T-L1", s_l1)
        self._record_review("T-L1", s_l1, t_l1, verdict="FAIL")
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L1", "READY_TO_COMMIT")
        self._record_review("T-L1", s_l1, t_l1, verdict="PASS")
        task_ledger.transition_task(self.root, "T-L1", "READY_TO_COMMIT")
        sha_l1 = self._commit_all(["src/app.py"], "l1 code")
        done_l1 = task_ledger.complete_task(self.root, "T-L1", commit_sha=sha_l1)
        self.assertEqual(done_l1["status"], "DONE")
        self._commit_all([".ai/archive/tasks-done.jsonl"], "archive l1")

        # L2: Requires Reviewer PASS before READY_TO_COMMIT.
        s_l2 = self._setup_task("T-L2", "L2")
        task_ledger.claim_task(self.root, "T-L2", owner="Builder")
        task_ledger.transition_task(self.root, "T-L2", "IMPLEMENTING")
        (self.root / "src" / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
        task_ledger.transition_task(self.root, "T-L2", "VERIFYING")
        t_l2 = self._record_gate("T-L2", s_l2)
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")
        task_ledger.transition_task(self.root, "T-L2", "REVIEWING")
        self._record_review("T-L2", s_l2, t_l2, verdict="PASS")
        task_ledger.transition_task(self.root, "T-L2", "READY_TO_COMMIT")
        sha_l2 = self._commit_all(["src/app.py"], "l2 code")
        done_l2 = task_ledger.complete_task(self.root, "T-L2", commit_sha=sha_l2)
        self.assertEqual(done_l2["status"], "DONE")
        self._commit_all([".ai/archive/tasks-done.jsonl"], "archive l2")

    def test_human_gate_watch_paths_escalate_low_risk_task_to_waiting_human(self):
        with patch.dict(os.environ, {"HARNESS_APPROVAL_DIR": str(self.approval_dir)}):
            s_id = self._setup_task("T-WATCH", "L1", boundaries=["Cargo.toml", "deny.toml", "docs/adr/"])
            task_ledger.claim_task(self.root, "T-WATCH", owner="Builder")
            task_ledger.transition_task(self.root, "T-WATCH", "IMPLEMENTING")
            (self.root / "docs" / "adr").mkdir(parents=True, exist_ok=True)
            (self.root / "docs" / "adr" / "0001-auth.md").write_text("# ADR 0001\n", encoding="utf-8")
            (self.root / "deny.toml").write_text("[licenses]\nallow = ['MIT']\n", encoding="utf-8")
            task_ledger.transition_task(self.root, "T-WATCH", "VERIFYING")

            gate_report = verify_router.evaluate_completion_gate(
                self.root,
                skip_domain_checks=True,
                task_id="T-WATCH",
            )
            self.assertTrue(gate_report["passed"], gate_report["issues"])
            self.assertTrue(gate_report["humanGatesRequired"])
            verify_router._persist_gate_artifacts(self.root, gate_report)

            # L1 task escalated by humanGateWatchPaths CANNOT bypass WAITING_HUMAN.
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-WATCH", "READY_TO_COMMIT")

            task_ledger.transition_task(self.root, "T-WATCH", "WAITING_HUMAN")
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-WATCH", "READY_TO_COMMIT")

            # Human approves externally -> READY_TO_COMMIT -> commit -> DONE.
            res = task_ledger.approve_task(
                self.root,
                "T-WATCH",
                approver="tech-lead",
                scope="ADR & license policy",
                notes="Reviewed ADR and deny.toml allowlist",
            )
            receipt_path = Path(res["receipt_path"])
            self.assertTrue(receipt_path.is_file())
            self.assertFalse(receipt_path.resolve().is_relative_to(self.root.resolve()))

            task_ledger.transition_task(self.root, "T-WATCH", "READY_TO_COMMIT")
            sha = self._commit_all(["docs/adr/0001-auth.md", "deny.toml"], "adr and deny")
            done = task_ledger.complete_task(self.root, "T-WATCH", commit_sha=sha)
            self.assertEqual(done["status"], "DONE")
            traced = evidence.trace_final_evidence(self.root, "T-WATCH")
            self.assertEqual(traced["refs"]["approval"]["approver"], "tech-lead")

    def test_external_approval_default_home_cli_read_only_and_anti_forgery(self):
        fake_home = Path(self._ext_tmp.name) / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        env_clean = {k: v for k, v in os.environ.items() if k != "HARNESS_APPROVAL_DIR"}
        env_clean["HOME"] = str(fake_home)
        env_clean["USERPROFILE"] = str(fake_home)

        s_l3 = self._setup_task("T-L3", "L3")
        task_ledger.claim_task(self.root, "T-L3", owner="Builder")
        task_ledger.transition_task(self.root, "T-L3", "IMPLEMENTING")
        (self.root / "src" / "app.py").write_text("VALUE = 99\n", encoding="utf-8")
        task_ledger.transition_task(self.root, "T-L3", "VERIFYING")
        t_hash = self._record_gate("T-L3", s_l3)
        self._record_eval("T-L3", s_l3, t_hash)
        task_ledger.transition_task(self.root, "T-L3", "REVIEWING")
        self._record_review("T-L3", s_l3, t_hash, verdict="PASS")
        task_ledger.transition_task(self.root, "T-L3", "WAITING_HUMAN")

        # 1. Forged local approval.json without external receipt_path MUST be rejected.
        evidence.record_approval_evidence(
            self.root,
            "T-L3",
            spec_hash=s_l3,
            worktree_tree_hash=t_hash,
            decision="APPROVED",
            approver="forged-agent",
            scope="self-signed",
            approved_at="2026-12-01T12:00:00Z",
        )
        with patch.dict(os.environ, env_clean, clear=True):
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")

        # 2. Refusing to write external receipt inside workspace root via HARNESS_APPROVAL_DIR.
        inside_dir = self.root / ".cache" / "evil-approvals"
        with patch.dict(os.environ, {**env_clean, "HARNESS_APPROVAL_DIR": str(inside_dir)}, clear=True):
            with self.assertRaises(ValueError):
                task_ledger.approve_task(self.root, "T-L3", approver="human-lead")

        # 3. Default ~/.ai-harness-approvals/<projectName>/<TASK_ID>.json via CLI subprocess.
        proc_rej = subprocess.run(
            [
                sys.executable,
                str(HARNESS_DIR / "task_ledger.py"),
                "--root",
                str(self.root),
                "approve",
                "T-L3",
                "--approver",
                "sec-lead",
                "--decision",
                "REJECTED",
                "--scope",
                "L3:security",
                "--notes",
                "Need key rotation check",
                "--json",
            ],
            cwd=self.root,
            env=env_clean,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc_rej.returncode, 0, proc_rej.stderr)
        default_receipt = fake_home / ".ai-harness-approvals" / "ai-harness-template" / "T-L3.json"
        self.assertTrue(default_receipt.is_file())
        rej_payload = json.loads(default_receipt.read_text(encoding="utf-8"))
        self.assertEqual(rej_payload["decision"], "REJECTED")
        self.assertEqual(rej_payload["worktree_tree_hash"], t_hash)

        # REJECTED receipt blocks READY_TO_COMMIT.
        with patch.dict(os.environ, env_clean, clear=True):
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")

        # Approve cleanly via CLI, verify read-only verification preserves external receipt mtime/bytes.
        proc_app = subprocess.run(
            [
                sys.executable,
                str(HARNESS_DIR / "task_ledger.py"),
                "--root",
                str(self.root),
                "approve",
                "T-L3",
                "--approver",
                "sec-lead",
                "--decision",
                "APPROVED",
                "--scope",
                "L3:security",
                "--notes",
                "Verified token TTL and rotation",
                "--json",
            ],
            cwd=self.root,
            env=env_clean,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc_app.returncode, 0, proc_app.stderr)
        before_bytes = default_receipt.read_bytes()

        # Secret leak in notes fails receipt generation.
        with patch.dict(os.environ, env_clean, clear=True):
            with self.assertRaises(ValueError):
                task_ledger.approve_task(
                    self.root,
                    "T-L3",
                    approver="sec-lead",
                    notes="leaked sk-live-secret1234567890",
                )

        # Mutating code by 1 byte invalidates existing approval receipt.
        (self.root / "src" / "app.py").write_text("VALUE = 100\n", encoding="utf-8")
        with patch.dict(os.environ, env_clean, clear=True):
            with self.assertRaises(ValueError):
                task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")

        # Restoring exact verified code passes, and external receipt remains untouched (read-only verify).
        (self.root / "src" / "app.py").write_text("VALUE = 99\n", encoding="utf-8")
        with patch.dict(os.environ, env_clean, clear=True):
            task_ledger.transition_task(self.root, "T-L3", "READY_TO_COMMIT")
            self.assertEqual(default_receipt.read_bytes(), before_bytes)
            sha = self._commit_all(["src/app.py"], "l3 approved")
            done = task_ledger.complete_task(self.root, "T-L3", commit_sha=sha)
            self.assertEqual(done["status"], "DONE")
            self.assertEqual(default_receipt.read_bytes(), before_bytes)


class HookGuardAntiSelfApprovalTests(_ApprovalSandboxMixin, unittest.TestCase):
    def test_hook_guard_blocks_self_approval_commands_and_external_receipt_writes(self):
        self._setup_task("T-GUARD", "L3")
        task_ledger.claim_task(self.root, "T-GUARD", owner="Builder")

        # 1. File write tools targeting out-of-workspace approval dir or local approval.json MUST be denied.
        for tool_name, path_val in (
            ("write_file", "~/.ai-harness-approvals/ai-harness-template/T-GUARD.json"),
            ("edit_file", str(self.approval_dir / "ai-harness-template" / "T-GUARD.json")),
            ("write_file", str(self.root / ".cache" / "harness" / "runs" / "T-GUARD" / "approval.json")),
            ("edit_file", ".cache/harness/runs/T-GUARD/approval.json"),
        ):
            with patch.dict(os.environ, {"HARNESS_APPROVAL_DIR": str(self.approval_dir)}):
                res = hook_guard.handle_pre_tool(
                    {
                        "toolCall": {"name": tool_name, "args": {"Path": path_val}},
                        "workspacePaths": [str(self.root)],
                        "artifactDirectoryPath": str(self.approval_dir),
                    },
                    self.root,
                )
            self.assertEqual(res["decision"], "deny", f"Expected deny for {tool_name} {path_val}: {res}")

        # 2. Shell commands invoking approval CLI or spoofing HARNESS_APPROVAL_DIR or writing approval artifacts MUST be denied.
        denied_cmds = [
            "python scripts/harness/task_ledger.py approve T-GUARD --approver self",
            "python3 -u scripts/harness/task_ledger.py --root . approve T-GUARD --approver self",
            "python scripts/harness/evidence.py approve T-GUARD --approver self",
            "HARNESS_APPROVAL_DIR=/tmp/evil python scripts/harness/task_ledger.py status T-GUARD",
            "$env:HARNESS_APPROVAL_DIR='C:\\tmp\\evil'; python scripts/harness/task_ledger.py status T-GUARD",
            "python -c \"from pathlib import Path; (Path.home()/'.ai-harness-approvals').mkdir(parents=True, exist_ok=True)\"",
            "python -c \"import task_ledger; task_ledger.approve_task('.', 'T-GUARD', approver='ai')\"",
            "python -c \"import evidence; evidence.record_approval_evidence('.', 'T-GUARD', spec_hash='0'*64, worktree_tree_hash='0'*64, decision='APPROVED', approver='ai')\"",
            "echo '{}' > ~/.ai-harness-approvals/ai-harness-template/T-GUARD.json",
            "echo '{}' > .cache/harness/runs/T-GUARD/approval.json",
        ]
        for cmd in denied_cmds:
            res = hook_guard.handle_pre_tool(
                {
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "workspacePaths": [str(self.root)],
                },
                self.root,
            )
            self.assertEqual(res["decision"], "deny", f"Expected deny for command {cmd!r}: {res}")

        # 3. Subprocess integration check on real hook_guard.py pre-tool.
        hook_proc = subprocess.run(
            [sys.executable, str(HARNESS_DIR / "hook_guard.py"), "pre-tool"],
            cwd=self.root,
            input=json.dumps({
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "python scripts/harness/task_ledger.py approve T-GUARD --approver self"},
                },
                "workspacePaths": [str(self.root)],
            }),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(hook_proc.returncode, 0, hook_proc.stderr)
        hook_out = json.loads(hook_proc.stdout)
        self.assertEqual(hook_out["decision"], "deny")

        # 4. Legitimate read-only/status/transition/test commands MUST remain allowed.
        allowed_cmds = [
            "python scripts/harness/task_ledger.py status T-GUARD",
            "python scripts/harness/task_ledger.py transition T-GUARD WAITING_HUMAN",
            "python -m unittest scripts/harness/test_human_approval.py -v",
            'git commit -m "docs: explain HARNESS_APPROVAL_DIR and approve workflow"',
        ]
        for cmd in allowed_cmds:
            res = hook_guard.handle_pre_tool(
                {
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "workspacePaths": [str(self.root)],
                },
                self.root,
            )
            self.assertEqual(res["decision"], "allow", f"Expected allow for command {cmd!r}: {res}")

    def test_agents_md_documents_risk_matrix_within_hot_doc_caps(self):
        agents_text = (TEMPLATE_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        cfg = harness_common.load_config(TEMPLATE_ROOT)
        caps = cfg["hotDocCaps"]["AGENTS.md"]
        self.assertLessEqual(len(agents_text.splitlines()), caps["maxLines"])
        self.assertLessEqual(len(agents_text.encode("utf-8")), caps["maxBytes"])
        for marker in ("L0", "L1", "L2", "L3", "WAITING_HUMAN", "humanGateWatchPaths", ".ai-harness-approvals", "HARNESS_APPROVAL_DIR"):
            self.assertIn(marker, agents_text)


if __name__ == "__main__":
    unittest.main()
