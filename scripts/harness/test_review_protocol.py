"""Dedicated unit and integration tests for H5-01 adversarial review protocol."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
TEMPLATE_ROOT = HARNESS_DIR.parents[1]
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import bench_gate  # noqa: E402
import brief  # noqa: E402
import evidence  # noqa: E402
import task_ledger  # noqa: E402


class ReviewProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._init_sandbox()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args],
            cwd=self.root,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def _commit_all(self, msg: str = "init") -> str:
        self._git("add", "-A")
        self._git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            msg,
        )
        return self._git("rev-parse", "HEAD").strip()

    def _init_sandbox(self) -> None:
        self._git("init", "-q")
        for rel in (".gitignore", "harness.config.json", "repomix.config.json", "AGENTS.md"):
            src = TEMPLATE_ROOT / rel
            if src.is_file():
                (self.root / rel).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

        (self.root / ".ai" / "schemas").mkdir(parents=True, exist_ok=True)
        for name in ("evidence.schema.json", "review-report.schema.json"):
            (self.root / ".ai" / "schemas" / name).write_text(
                (TEMPLATE_ROOT / ".ai" / "schemas" / name).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

        (self.root / ".ai" / "specs").mkdir(parents=True, exist_ok=True)
        (self.root / ".ai" / "specs" / "TEMPLATE.md").write_text(
            (TEMPLATE_ROOT / ".ai" / "specs" / "TEMPLATE.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (self.root / ".ai" / "specs" / "REV-01.md").write_text(
            "# Task Spec: REV-01 — Secure review test\n\n"
            "- Spec-Status: LOCKED\n"
            "- Schema-Impact: protocols/auth.proto\n"
            "- Test-Exempt-Reason: 无\n"
            "- Human-Gates: 无\n\n"
            "## 1. 目标与边界\n"
            "- **改什么**：`protocols/`、`crates/core/`、`apps/web/`、`db/migrations/`。\n"
            "- **不改什么**：禁止在 UI 层直连原生设备或写入明文凭据。\n\n"
            "## 3. 负向验收（What Must NOT Happen）\n"
            "- [ ] 不得删除断言或绕过门禁。\n",
            encoding="utf-8",
        )
        (self.root / ".ai" / "handoff.md").write_text("# Handoff\n- 当前阻塞：无\n", encoding="utf-8")
        (self.root / ".ai" / "tasks.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "tasks": [
                        {
                            "id": "REV-01",
                            "title": "H5-01 protocol verification slice",
                            "riskLevel": "L2",
                            "status": "TODO",
                            "deps": [],
                            "boundaries": ["protocols/", "crates/", "apps/", "db/migrations/"],
                            "specPath": ".ai/specs/REV-01.md",
                            "acceptance": "All domain checks pass and adversarial reviewer approves.",
                            "owner": None,
                            "baseCommit": None,
                            "specHash": None,
                            "repairAttempts": 0,
                        }
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        (self.root / ".agents" / "rules").mkdir(parents=True, exist_ok=True)
        for rule_name in ("frontend-ui.md", "native-rust.md", "contracts-and-services.md"):
            (self.root / ".agents" / "rules" / rule_name).write_text(
                (TEMPLATE_ROOT / ".agents" / "rules" / rule_name).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

        (self.root / ".ai" / "perf-baseline.json").write_text(
            (TEMPLATE_ROOT / ".ai" / "perf-baseline.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        # Baseline repo files so diffs are tracked cleanly.
        (self.root / "protocols").mkdir(parents=True, exist_ok=True)
        (self.root / "protocols" / "auth.proto").write_text(
            'syntax = "proto3";\nmessage AuthReq { string token = 1; }\n',
            encoding="utf-8",
        )
        (self.root / "crates" / "core" / "src").mkdir(parents=True, exist_ok=True)
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text(
            "pub fn process_frame() -> i32 { 1 }\n",
            encoding="utf-8",
        )
        (self.root / "apps" / "web").mkdir(parents=True, exist_ok=True)
        (self.root / "apps" / "web" / "panel.ts").write_text(
            "export function renderPanel(): string { return 'ok'; }\n",
            encoding="utf-8",
        )
        (self.root / "db" / "migrations").mkdir(parents=True, exist_ok=True)
        (self.root / "db" / "migrations" / "001_init.sql").write_text(
            "CREATE TABLE settings (id INTEGER PRIMARY KEY, val TEXT NOT NULL);\n",
            encoding="utf-8",
        )
        (self.root / "tests").mkdir(parents=True, exist_ok=True)
        (self.root / "tests" / "panel.test.ts").write_text(
            "expect(1).toBe(1);\nexpect(2).toBe(2);\nexpect(3).toBe(3);\n",
            encoding="utf-8",
        )
        (self.root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
        (self.root / "tests" / "panel.snap").write_text("// snapshot\n", encoding="utf-8")
        self._commit_all("baseline")

    def test_agent_templates_and_review_schema_exist_with_required_constraints(self) -> None:
        reviewer_md = TEMPLATE_ROOT / ".agents" / "agents" / "reviewer.md"
        verifier_md = TEMPLATE_ROOT / ".agents" / "agents" / "verifier.md"
        schema_path = TEMPLATE_ROOT / ".ai" / "schemas" / "review-report.schema.json"

        self.assertTrue(reviewer_md.is_file(), ".agents/agents/reviewer.md must exist")
        self.assertTrue(verifier_md.is_file(), ".agents/agents/verifier.md must exist")
        self.assertTrue(schema_path.is_file(), ".ai/schemas/review-report.schema.json must exist")

        rev_text = reviewer_md.read_text(encoding="utf-8")
        self.assertIn("review-report.schema.json", rev_text)
        for field in ("verdict", "findings", "checked_areas", "unchecked_areas", "task_id", "worktree_tree_hash", "spec_hash"):
            self.assertIn(field, rev_text)
        self.assertTrue(
            ("跳过代码风格" in rev_text) or ("skip code style" in rev_text.lower()),
            "reviewer.md must explicitly skip code style nitpicking",
        )

        ver_text = verifier_md.read_text(encoding="utf-8")
        self.assertIn("flash", ver_text.lower())
        self.assertIn("L3", ver_text)
        self.assertIn("Verifier", ver_text)

        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        for key in ("task_id", "verdict", "findings", "checked_areas", "unchecked_areas", "worktree_tree_hash", "spec_hash"):
            self.assertIn(key, schema["required"])
        self.assertIn("pattern", schema["properties"]["task_id"])

    def test_brief_review_injects_spec_evidence_bench_and_domain_checklists(self) -> None:
        task_ledger.claim_task(self.root, "REV-01", owner="Builder")
        task_ledger.transition_task(self.root, "REV-01", "IMPLEMENTING")

        # Modify all 4 specialized domains + remove assertions to trigger assertion-net-decrease.
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text(
            "pub fn process_frame() -> i32 { 42 }\n",
            encoding="utf-8",
        )
        (self.root / "apps" / "web" / "panel.ts").write_text(
            "export function renderPanel(): string { return 'v2'; }\n",
            encoding="utf-8",
        )
        (self.root / "db" / "migrations" / "002_add_idx.sql").write_text(
            "CREATE INDEX idx_val ON settings(val);\n",
            encoding="utf-8",
        )
        (self.root / "protocols" / "auth.proto").write_text(
            'syntax = "proto3";\nmessage AuthReq { string token = 1; int32 ver = 2; }\n',
            encoding="utf-8",
        )
        (self.root / "tests" / "panel.test.ts").write_text(
            "expect(1).toBe(1);\n",
            encoding="utf-8",
        )

        spec_hash = evidence.compute_spec_hash(self.root, ".ai/specs/REV-01.md")
        tree_hash = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_gate_evidence(
            self.root,
            "REV-01",
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            domains=["rust", "frontend", "persistence", "contracts"],
            changed_paths=[
                "crates/core/src/lib.rs",
                "apps/web/panel.ts",
                "db/migrations/002_add_idx.sql",
                "protocols/auth.proto",
                "tests/panel.test.ts",
            ],
            warnings=["assertion-net-decrease: tests/panel.test.ts assertions decreased by 2 (-3/+1)"],
            items=[{"name": "core:anti-cheat", "status": "PASS", "required": True}],
        )
        evidence.record_eval_evidence(
            self.root,
            "REV-01",
            spec_hash=spec_hash,
            worktree_tree_hash=tree_hash,
            scope="security-evals",
            total_cases=5,
            passed_cases=5,
            failed_cases=0,
            critical_failures=0,
            items=[{"name": "offline_guard", "status": "PASS", "required": True}],
        )

        # Enable mediaRealtime profile with valid sample so bench summary is injected as PASS.
        cfg = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg["profiles"]["mediaRealtime"]["enabled"] = True
        (self.root / "harness.config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        sample = bench_gate.build_sample_payload(self.root)
        sample_path = self.root / ".cache" / "harness" / "bench" / "sample.json"
        sample_path.parent.mkdir(parents=True, exist_ok=True)
        sample_path.write_text(json.dumps(sample, indent=2), encoding="utf-8")

        pkt = brief.build_review_packet(self.root, task_id="REV-01")
        self.assertIn("REV-01", pkt)
        self.assertIn(spec_hash, pkt)
        self.assertIn("All domain checks pass and adversarial reviewer approves.", pkt)
        self.assertIn("不得删除断言或绕过门禁", pkt)
        self.assertIn("Gate Evidence (gate.json):", pkt)
        self.assertIn("Eval Evidence (eval.json):", pkt)
        self.assertIn("security-evals", pkt)
        self.assertIn("Bench Summary:", pkt)
        self.assertIn("PASS", pkt)
        self.assertIn("Adversarial Review Checklist", pkt)
        # Domain-specific adversarial checks.
        self.assertIn("lock-free", pkt.lower())
        self.assertIn("heap allocation", pkt.lower())
        self.assertIn("fs", pkt.lower())
        self.assertIn("wal", pkt.lower())
        self.assertIn("immutable", pkt.lower())
        self.assertIn("compatibility", pkt.lower())
        self.assertIn("assertion-net-decrease", pkt)
        self.assertIn("skip code style", pkt.lower())

        # CLI invocation with --review --task.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = brief.main(["--root", str(self.root), "--review", "--task", "REV-01"])
        self.assertEqual(rc, 0)
        self.assertIn("Adversarial Review Checklist", out.getvalue())

        # Unknown --task fails closed.
        with contextlib.redirect_stderr(io.StringIO()):
            rc_bad = brief.main(["--root", str(self.root), "--review", "--task", "NO-SUCH-TASK"])
        self.assertNotEqual(rc_bad, 0)

    def test_brief_review_priority_diff_truncation_and_lockfile_folding(self) -> None:
        # Alphabetically pnpm-lock.yaml and tests/panel.snap would otherwise risk crowding out tail prod code.
        big_lock = "\n".join(f"  pkg-{i}: 1.0.{i}" for i in range(400)) + "\n"
        (self.root / "pnpm-lock.yaml").write_text(big_lock, encoding="utf-8")
        (self.root / "tests" / "panel.snap").write_text("snap\n" * 200, encoding="utf-8")
        (self.root / "protocols" / "auth.proto").write_text(
            'syntax = "proto3";\nmessage AuthReq { string token = 1; string nonce = 2; }\n',
            encoding="utf-8",
        )
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text(
            "pub fn process_frame() -> i32 { 999 }\n",
            encoding="utf-8",
        )
        (self.root / "docs_note.md").write_text("trailing doc " * 120 + "\n", encoding="utf-8")
        self._git("add", "docs_note.md")

        pkt = brief.build_review_packet(self.root, max_diff_bytes=600)
        self.assertIn("Folded & Truncated Diff Manifest", pkt)
        self.assertIn("pnpm-lock.yaml", pkt)
        self.assertIn("auto-folded", pkt)
        self.assertIn("tests/panel.snap", pkt)
        # Priority 0/1 code diffs must be preserved before lower-priority docs/omitted files.
        self.assertIn("nonce = 2", pkt)
        self.assertIn("999", pkt)
        diff_section = pkt.split("## Unified Diff", 1)[1]
        self.assertLess(diff_section.index("protocols/auth.proto"), diff_section.index("crates/core/src/lib.rs"))
        self.assertIn("`docs_note.md`: omitted", pkt)
        self.assertNotIn("trailing doc trailing doc trailing doc", pkt)

        # Slightly larger budget keeps Priority 0/1 full and truncates Priority 2 with explicit manifest entry.
        pkt_trunc = brief.build_review_packet(self.root, max_diff_bytes=1200)
        self.assertIn("`docs_note.md`: truncated", pkt_trunc)
        self.assertIn("TRUNCATED file diff", pkt_trunc)

    def test_evidence_and_state_machine_block_invalid_fail_needs_human_and_stale_tree_hash(self) -> None:
        task_ledger.claim_task(self.root, "REV-01", owner="Builder")
        task_ledger.transition_task(self.root, "REV-01", "IMPLEMENTING")
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text(
            "pub fn process_frame() -> i32 { 7 }\n",
            encoding="utf-8",
        )
        task_ledger.transition_task(self.root, "REV-01", "VERIFYING")

        spec_hash = evidence.compute_spec_hash(self.root, ".ai/specs/REV-01.md")
        t_hash = evidence.compute_worktree_tree_hash(self.root)
        evidence.record_gate_evidence(
            self.root,
            "REV-01",
            spec_hash=spec_hash,
            worktree_tree_hash=t_hash,
            domains=["rust"],
            changed_paths=["crates/core/src/lib.rs"],
            items=[{"name": "cargo_test", "status": "PASS", "required": True}],
        )
        task_ledger.transition_task(self.root, "REV-01", "REVIEWING")

        # 1. Invalid JSON in review.json -> blocked from READY_TO_COMMIT.
        rev_path = evidence.evidence_path(self.root, "REV-01", "review")
        rev_path.parent.mkdir(parents=True, exist_ok=True)
        rev_path.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "REV-01", "READY_TO_COMMIT")

        # 2. Standalone invalid reports rejected by validate_review_report / ingest_review_report.
        # 2a. PASS with empty checked_areas -> rejected.
        empty_checked = {
            "task_id": "REV-01",
            "verdict": "PASS",
            "findings": [],
            "checked_areas": [],
            "unchecked_areas": ["none"],
            "worktree_tree_hash": t_hash,
            "spec_hash": spec_hash,
            "reviewer_role": "Reviewer",
        }
        self.assertTrue(evidence.validate_review_report(self.root, empty_checked))
        with self.assertRaises(evidence.EvidenceError):
            evidence.ingest_review_report(self.root, "REV-01", empty_checked)

        # 2b. PASS with unresolved HIGH finding -> rejected.
        unresolved_high = {
            "task_id": "REV-01",
            "verdict": "PASS",
            "findings": [
                {"severity": "HIGH", "title": "Heap alloc in callback", "description": "Vec::new in audio loop"}
            ],
            "checked_areas": ["crates/core/src/lib.rs"],
            "unchecked_areas": [],
            "worktree_tree_hash": t_hash,
            "spec_hash": spec_hash,
            "reviewer_role": "Reviewer",
        }
        self.assertTrue(evidence.validate_review_report(self.root, unresolved_high))
        with self.assertRaises(evidence.EvidenceError):
            evidence.ingest_review_report(self.root, "REV-01", unresolved_high)

        # 2c. Non-Reviewer role (Builder/Verifier) -> rejected by ingest_review_report.
        forged = dict(unresolved_high, verdict="PASS", findings=[], reviewer_role="Builder")
        with self.assertRaises(evidence.EvidenceError):
            evidence.ingest_review_report(self.root, "REV-01", forged)

        # 3. FAIL verdict -> blocked from READY_TO_COMMIT.
        fail_report = {
            "task_id": "REV-01",
            "verdict": "FAIL",
            "findings": [
                {"severity": "CRITICAL", "title": "Lock in callback", "description": "Mutex used", "resolved": False}
            ],
            "checked_areas": ["crates/core/src/lib.rs"],
            "unchecked_areas": [],
            "worktree_tree_hash": t_hash,
            "spec_hash": spec_hash,
            "reviewer_role": "Reviewer",
        }
        evidence.ingest_review_report(self.root, "REV-01", fail_report)
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "REV-01", "READY_TO_COMMIT")

        # 4. NEEDS_HUMAN verdict -> blocked from READY_TO_COMMIT.
        needs_human = dict(fail_report, verdict="NEEDS_HUMAN", findings=[])
        evidence.ingest_review_report(self.root, "REV-01", needs_human)
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "REV-01", "READY_TO_COMMIT")

        # 5. Stale tree_hash -> PASS recorded for t_hash, then business file edited -> READY_TO_COMMIT blocked.
        pass_stale = {
            "task_id": "REV-01",
            "verdict": "PASS",
            "findings": [
                {"severity": "HIGH", "title": "Old issue", "description": "Fixed", "resolved": True}
            ],
            "checked_areas": ["crates/core/src/lib.rs"],
            "unchecked_areas": [],
            "worktree_tree_hash": t_hash,
            "spec_hash": spec_hash,
            "reviewer_role": "Reviewer",
        }
        evidence.ingest_review_report(self.root, "REV-01", pass_stale)
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text(
            "pub fn process_frame() -> i32 { 8 }\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            task_ledger.transition_task(self.root, "REV-01", "READY_TO_COMMIT")

        # ingest_review_report also rejects stale tree_hash directly.
        with self.assertRaises(evidence.EvidenceError):
            evidence.ingest_review_report(self.root, "REV-01", pass_stale, verify_worktree=True)

        # 6. Refresh gate + Reviewer PASS with new tree_hash -> advances to READY_TO_COMMIT!
        t_hash_new = evidence.compute_worktree_tree_hash(self.root)
        self.assertNotEqual(t_hash_new, t_hash)
        task_ledger.transition_task(self.root, "REV-01", "IMPLEMENTING")
        task_ledger.transition_task(self.root, "REV-01", "VERIFYING")
        evidence.record_gate_evidence(
            self.root,
            "REV-01",
            spec_hash=spec_hash,
            worktree_tree_hash=t_hash_new,
            domains=["rust"],
            changed_paths=["crates/core/src/lib.rs"],
            items=[{"name": "cargo_test", "status": "PASS", "required": True}],
        )
        task_ledger.transition_task(self.root, "REV-01", "REVIEWING")
        pass_fresh = dict(pass_stale, worktree_tree_hash=t_hash_new)
        evidence.ingest_review_report(self.root, "REV-01", pass_fresh)

        # CLI validate --review-report --verify-worktree --task REV-01 passes on refreshed review.json.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = evidence.main([
                "validate",
                str(rev_path),
                "--kind",
                "review",
                "--task",
                "REV-01",
                "--spec-hash",
                spec_hash,
                "--verify-worktree",
                "--root",
                str(self.root),
                "--json",
            ])
        self.assertEqual(rc, 0)
        rep = json.loads(out.getvalue())
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["passing"])

        updated = task_ledger.transition_task(self.root, "REV-01", "READY_TO_COMMIT")
        self.assertEqual(updated["status"], "READY_TO_COMMIT")


if __name__ == "__main__":
    unittest.main()
