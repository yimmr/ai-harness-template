"""Unit and integration tests for H6-01 (DORA telemetry ledger, modelPricing UNKNOWN guard, record-defect, and session attribution)."""
from __future__ import annotations

import hashlib
import json
import shutil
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

import hook_guard
import telemetry


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def _write_jsonl(path: Path, rows: list[dict[str, Any] | str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [r if isinstance(r, str) else json.dumps(r, ensure_ascii=False) for r in rows]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return path


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class TelemetryDoraTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        cfg = json.loads((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"))
        _write_json(self.root / "harness.config.json", cfg)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_telemetry_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "telemetry.py"), "--root", str(self.root), *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    def _make_final_evidence(
        self,
        task_id: str,
        *,
        risk_level: str = "L2",
        domains: list[str] | None = None,
        commit_sha: str = "a" * 40,
        created_at: str = "2026-12-02T01:00:00Z",
        review_verdict: str | None = "PASS",
    ) -> Path:
        run_dir = self.root / ".cache" / "harness" / "runs" / task_id
        spec_hash = _sha256_hex(f"spec:{task_id}")
        tree_hash = _sha256_hex(f"tree:{task_id}")
        _write_json(
            run_dir / "task.json",
            {
                "schema_version": 1,
                "kind": "task",
                "task_id": task_id,
                "status": "PASS",
                "required": True,
                "spec_hash": spec_hash,
                "worktree_tree_hash": tree_hash,
                "created_at": "2026-12-02T00:00:00Z",
                "items": [],
                "title": f"Task {task_id}",
                "risk_level": risk_level,
                "owner": "Builder",
                "spec_path": f".ai/specs/{task_id}.md",
                "base_commit": "b" * 40,
                "boundaries": ["src/"],
            },
        )
        _write_json(
            run_dir / "gate.json",
            {
                "schema_version": 1,
                "kind": "gate",
                "task_id": task_id,
                "status": "PASS",
                "required": True,
                "spec_hash": spec_hash,
                "worktree_tree_hash": tree_hash,
                "created_at": "2026-12-02T00:30:00Z",
                "items": [],
                "domains": domains or ["python"],
                "changed_paths": ["src/app.py"],
                "issues": [],
                "warnings": [],
                "human_gates_required": risk_level == "L3",
            },
        )
        if review_verdict is not None:
            _write_json(
                run_dir / "review.json",
                {
                    "schema_version": 1,
                    "kind": "review",
                    "task_id": task_id,
                    "status": "PASS" if review_verdict in {"PASS", "NEEDS_HUMAN"} else "FAIL",
                    "required": risk_level in {"L2", "L3"},
                    "spec_hash": spec_hash,
                    "worktree_tree_hash": tree_hash,
                    "created_at": "2026-12-02T00:45:00Z",
                    "items": [],
                    "verdict": review_verdict,
                    "findings": [],
                    "checked_areas": ["logic"],
                    "unchecked_areas": [],
                    "reviewer_role": "Reviewer",
                },
            )
        final_path = _write_json(
            run_dir / "final.json",
            {
                "schema_version": 1,
                "kind": "final",
                "task_id": task_id,
                "status": "PASS",
                "required": True,
                "spec_hash": spec_hash,
                "worktree_tree_hash": tree_hash,
                "commit_sha": commit_sha,
                "commit_tree_hash": tree_hash,
                "risk_level": risk_level,
                "created_at": created_at,
                "items": [],
                "evidence_refs": {
                    "task": {
                        "path": f".cache/harness/runs/{task_id}/task.json",
                        "sha256": _sha256_hex("t"),
                        "status": "PASS",
                        "required": True,
                        "worktree_tree_hash": tree_hash,
                    },
                    "gate": {
                        "path": f".cache/harness/runs/{task_id}/gate.json",
                        "sha256": _sha256_hex("g"),
                        "status": "PASS",
                        "required": True,
                        "worktree_tree_hash": tree_hash,
                    },
                },
            },
        )
        return final_path

    def test_template_config_has_versioned_model_pricing_and_unknown_guard(self) -> None:
        cfg = json.loads((TEMPLATE_ROOT / "harness.config.json").read_text(encoding="utf-8"))
        pricing_cfg = cfg.get("modelPricing")
        self.assertIsInstance(pricing_cfg, dict, "harness.config.json must define optional modelPricing")
        self.assertIn("version", pricing_cfg)
        self.assertIn("effectiveDate", pricing_cfg)
        self.assertIsInstance(pricing_cfg["models"], dict)
        self.assertGreater(len(pricing_cfg["models"]), 0)

        # Known model calculates positive USD cost accurately.
        known_model = next(iter(pricing_cfg["models"].keys()))
        rates = pricing_cfg["models"][known_model]
        expected_cost = (
            100_000 * rates["inputPer1M"]
            + 500_000 * rates["cacheReadPer1M"]
            + 10_000 * rates["outputPer1M"]
        ) / 1_000_000.0

        t_known = _write_jsonl(
            self.root / ".cache" / "known.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "[TASK:COST-OK][ROLE:Builder] go"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": known_model,
                    "input_tokens": 100_000,
                    "cache_read_tokens": 500_000,
                    "output_tokens": 10_000,
                },
            ],
        )
        telemetry.ingest_transcript(self.root, transcript_path=t_known, conversation_id="c-known")

        # Unknown model MUST report UNKNOWN and NEVER $0.
        t_unknown = _write_jsonl(
            self.root / ".cache" / "unknown.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "[TASK:COST-UNK][ROLE:Builder] go"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "mystery-unpriced-model-99",
                    "input_tokens": 100_000,
                    "cache_read_tokens": 0,
                    "output_tokens": 10_000,
                },
            ],
        )
        telemetry.ingest_transcript(self.root, transcript_path=t_unknown, conversation_id="c-unknown")

        # Mixed known + unknown within the same task MUST still report UNKNOWN (never partial + $0).
        t_mixed = _write_jsonl(
            self.root / ".cache" / "mixed.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "[TASK:COST-MIX][ROLE:Builder] go"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": known_model,
                    "input_tokens": 10_000,
                    "cache_read_tokens": 0,
                    "output_tokens": 1_000,
                },
                {
                    "step_index": 2,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "unknown-subagent-model",
                    "input_tokens": 5_000,
                    "cache_read_tokens": 0,
                    "output_tokens": 500,
                },
            ],
        )
        telemetry.ingest_transcript(self.root, transcript_path=t_mixed, conversation_id="c-mixed")

        p_json = self._run_telemetry_cli("summary", "--json")
        self.assertEqual(p_json.returncode, 0, p_json.stderr)
        report = json.loads(p_json.stdout)
        by_task = {row["task_id"]: row for row in report["by_task"]}
        self.assertAlmostEqual(by_task["COST-OK"]["est_cost"], expected_cost, places=6)
        self.assertEqual(by_task["COST-UNK"]["est_cost"], "UNKNOWN")
        self.assertEqual(by_task["COST-MIX"]["est_cost"], "UNKNOWN")
        # Overall includes unknown tasks, so overall Est.Cost MUST be UNKNOWN too.
        self.assertEqual(report["overall"]["est_cost"], "UNKNOWN")

        # Removing optional modelPricing from harness.config.json makes known model UNKNOWN as well.
        cfg_no_price = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg_no_price.pop("modelPricing", None)
        _write_json(self.root / "harness.config.json", cfg_no_price)
        p_no_price = self._run_telemetry_cli("summary", "--task", "COST-OK", "--json")
        self.assertEqual(p_no_price.returncode, 0, p_no_price.stderr)
        report_no_price = json.loads(p_no_price.stdout)
        self.assertEqual(report_no_price["by_task"][0]["est_cost"], "UNKNOWN")

    def test_parallel_l3_attribution_and_duplicate_stop_idempotency(self) -> None:
        # Global active-task marker is pointed to TASK-OTHER to verify it does NOT hijack tagged/mapped sessions.
        telemetry.set_active_task(self.root, "TASK-OTHER", role="main")

        # 1. Transcript with [TASK:L3-A][ROLE:Builder] attributes to L3-A / builder and updates session-map.
        t_a = _write_jsonl(
            self.root / ".cache" / "t_a.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "[TASK:L3-A][ROLE:Builder] implement slice"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gpt-5",
                    "input_tokens": 2000,
                    "cache_read_tokens": 1000,
                    "output_tokens": 300,
                },
            ],
        )
        hook_guard.handle_stop({"transcriptPath": str(t_a), "conversationId": "conv-a"}, self.root)
        # Repeat Stop hook on same transcript & conversation -> MUST NOT double count.
        hook_guard.handle_stop({"transcriptPath": str(t_a), "conversationId": "conv-a"}, self.root)

        # Follow-up transcript chunk for conv-a WITHOUT tag (e.g. rotated/tail) MUST still resolve via conversation_id map.
        t_a_cont = _write_jsonl(
            self.root / ".cache" / "t_a_cont.jsonl",
            [
                {
                    "step_index": 2,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gpt-5",
                    "input_tokens": 1500,
                    "cache_read_tokens": 2500,
                    "output_tokens": 200,
                },
            ],
        )
        hook_guard.handle_stop({"transcriptPath": str(t_a_cont), "conversationId": "conv-a"}, self.root)

        # 2. Pre-bound conversation via CLI `bind-session` without transcript tag MUST resolve to L3-B / reviewer.
        p_bind = self._run_telemetry_cli("bind-session", "conv-b", "--task", "L3-B", "--role", "Reviewer")
        self.assertEqual(p_bind.returncode, 0, p_bind.stderr)
        t_b = _write_jsonl(
            self.root / ".cache" / "t_b.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "review worktree"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "claude-sonnet-4-5",
                    "input_tokens": 4000,
                    "cache_read_tokens": 0,
                    "output_tokens": 500,
                },
            ],
        )
        hook_guard.handle_stop({"transcriptPath": str(t_b), "conversationId": "conv-b"}, self.root)
        hook_guard.handle_stop({"transcriptPath": str(t_b), "conversationId": "conv-b"}, self.root)

        entries = telemetry.load_entries(self.root)
        self.assertEqual(len(entries), 3)
        by_cid_step = {(e["conversation_id"], e["step_index"]): e for e in entries}
        self.assertEqual(by_cid_step[("conv-a", 1)]["task_id"], "L3-A")
        self.assertEqual(by_cid_step[("conv-a", 1)]["role"], "builder")
        self.assertEqual(by_cid_step[("conv-a", 2)]["task_id"], "L3-A")
        self.assertEqual(by_cid_step[("conv-a", 2)]["role"], "builder")
        self.assertEqual(by_cid_step[("conv-b", 1)]["task_id"], "L3-B")
        self.assertEqual(by_cid_step[("conv-b", 1)]["role"], "reviewer")

        smap = telemetry.load_session_map(self.root)
        self.assertEqual(smap["conv-a"]["task_id"], "L3-A")
        self.assertEqual(smap["conv-b"]["task_id"], "L3-B")

    def test_record_defect_cli_positive_and_negative_validation(self) -> None:
        self._make_final_evidence("T-DEF-1", risk_level="L2", domains=["python"])
        p_ok = self._run_telemetry_cli(
            "record-defect",
            "--task",
            "T-DEF-1",
            "--category",
            "regression",
            "--note",
            "missed null check sk-live-secret1234567890",
            "--json",
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        res = json.loads(p_ok.stdout)
        self.assertEqual(res["task_id"], "T-DEF-1")
        self.assertEqual(res["event"], "escaped_defect")
        self.assertEqual(res["category"], "regression")
        self.assertNotIn("sk-live-secret1234567890", res["note"])
        self.assertIn("[REDACTED]", res["note"])
        self.assertEqual(res["final_evidence_path"], ".cache/harness/runs/T-DEF-1/final.json")

        events = telemetry.load_events(self.root)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event"], "escaped_defect")
        self.assertEqual(events[0]["task_id"], "T-DEF-1")
        self.assertEqual(events[0]["details"]["category"], "regression")

        # Negative cases: missing/invalid task or empty category fail closed.
        p_bad_task = self._run_telemetry_cli("record-defect", "--task", "../evil", "--category", "bug")
        self.assertNotEqual(p_bad_task.returncode, 0)

        p_no_task = self._run_telemetry_cli("record-defect", "--category", "bug")
        self.assertNotEqual(p_no_task.returncode, 0)

        p_empty_cat = self._run_telemetry_cli("record-defect", "--task", "T-DEF-1", "--category", "   ")
        self.assertNotEqual(p_empty_cat.returncode, 0)

    def test_dora_summary_metrics_aggregation_and_final_evidence_trace(self) -> None:
        # Prepare .ai/tasks.json and .ai/archive/tasks-done.jsonl with timestamps, risk levels, and domains.
        _write_json(
            self.root / ".ai" / "tasks.json",
            {
                "version": 2,
                "tasks": [
                    {
                        "id": "TASK-2",
                        "title": "Retried Python task",
                        "riskLevel": "L3",
                        "status": "DONE",
                        "deps": [],
                        "boundaries": ["services/model-adapters/"],
                        "startedAt": "2026-12-02T00:00:00Z",
                        "completedAt": "2026-12-02T01:30:00Z",
                    }
                ],
            },
        )
        _write_jsonl(
            self.root / ".ai" / "archive" / "tasks-done.jsonl",
            [
                {
                    "id": "TASK-1",
                    "title": "Clean Frontend task",
                    "riskLevel": "L2",
                    "status": "DONE",
                    "deps": [],
                    "boundaries": ["apps/web/"],
                    "startedAt": "2026-12-02T00:00:00Z",
                    "completedAt": "2026-12-02T00:30:00Z",
                }
            ],
        )

        self._make_final_evidence("TASK-1", risk_level="L2", domains=["frontend"], commit_sha="1" * 40)
        self._make_final_evidence("TASK-2", risk_level="L3", domains=["python"], commit_sha="2" * 40)

        # Ingest token telemetry for TASK-1 and TASK-2.
        t1 = _write_jsonl(
            self.root / ".cache" / "t1.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "[TASK:TASK-1][ROLE:Builder] go"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gpt-5",
                    "input_tokens": 10000,
                    "cache_read_tokens": 40000,
                    "output_tokens": 2000,
                },
            ],
        )
        t2 = _write_jsonl(
            self.root / ".cache" / "t2.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "[TASK:TASK-2][ROLE:Builder] go"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "claude-sonnet-4-5",
                    "input_tokens": 20000,
                    "cache_read_tokens": 80000,
                    "output_tokens": 4000,
                },
            ],
        )
        telemetry.ingest_transcript(self.root, transcript_path=t1, conversation_id="conv-t1")
        telemetry.ingest_transcript(self.root, transcript_path=t2, conversation_id="conv-t2")

        # Record full DORA event lifecycle in events.jsonl.
        telemetry.record_event(self.root, "gate_pass", task_id="TASK-1", details={"domains": ["frontend"]})
        telemetry.record_event(self.root, "task_completed", task_id="TASK-1", details={"risk_level": "L2", "commit_sha": "1" * 40})

        telemetry.record_event(self.root, "gate_fail", task_id="TASK-2", details={"domains": ["python"]})
        telemetry.record_repair_attempt(self.root, "TASK-2", "src/app.py:10: AssertionError: boom", max_attempts=2)
        telemetry.record_repair_attempt(self.root, "TASK-2", "src/app.py:25: AssertionError: boom", max_attempts=2)
        telemetry.record_event(self.root, "review_return", task_id="TASK-2", details={"verdict": "FAIL", "findings": 1})
        telemetry.record_event(self.root, "gate_pass", task_id="TASK-2", details={"domains": ["python"]})
        telemetry.record_event(self.root, "task_completed", task_id="TASK-2", details={"risk_level": "L3", "commit_sha": "2" * 40})
        telemetry.record_defect(self.root, "TASK-2", category="edge_case", note="post-merge bug")

        # 1. Text summary includes all DORA columns and final.json traceability.
        p_txt = self._run_telemetry_cli("summary")
        self.assertEqual(p_txt.returncode, 0, p_txt.stderr)
        for col in ("First-Pass%", "Repairs", "Breakers", "Review Return%", "Est.Cost", "Defects", "Cycle Time"):
            self.assertIn(col, p_txt.stdout)
        self.assertIn(".cache/harness/runs/TASK-1/final.json", p_txt.stdout)
        self.assertIn(".cache/harness/runs/TASK-2/final.json", p_txt.stdout)

        # 2. JSON summary validates exact numbers & aggregations by task, domain, and risk.
        p_json = self._run_telemetry_cli("summary", "--group-by", "all", "--json")
        self.assertEqual(p_json.returncode, 0, p_json.stderr)
        data = json.loads(p_json.stdout)

        tasks = {r["task_id"]: r for r in data["by_task"]}
        self.assertEqual(tasks["TASK-1"]["first_pass_pct"], 100.0)
        self.assertEqual(tasks["TASK-1"]["repairs"], 0)
        self.assertEqual(tasks["TASK-1"]["breakers"], 0)
        self.assertEqual(tasks["TASK-1"]["review_return_pct"], 0.0)
        self.assertEqual(tasks["TASK-1"]["defects"], 0)
        self.assertAlmostEqual(tasks["TASK-1"]["cycle_time_seconds"], 1800.0, places=1)
        self.assertEqual(tasks["TASK-1"]["final_evidence_path"], ".cache/harness/runs/TASK-1/final.json")

        self.assertEqual(tasks["TASK-2"]["first_pass_pct"], 0.0)
        self.assertEqual(tasks["TASK-2"]["repairs"], 2)
        self.assertEqual(tasks["TASK-2"]["breakers"], 1)
        # 1 review_return + 1 passed review.json -> 1/2 = 50.0%
        self.assertEqual(tasks["TASK-2"]["review_return_pct"], 50.0)
        self.assertEqual(tasks["TASK-2"]["defects"], 1)
        self.assertAlmostEqual(tasks["TASK-2"]["cycle_time_seconds"], 5400.0, places=1)
        self.assertEqual(tasks["TASK-2"]["final_evidence_path"], ".cache/harness/runs/TASK-2/final.json")

        # Overall aggregation
        overall = data["overall"]
        self.assertEqual(overall["first_pass_pct"], 50.0)
        self.assertEqual(overall["repairs"], 2)
        self.assertEqual(overall["breakers"], 1)
        self.assertAlmostEqual(overall["review_return_pct"], 33.33, places=1)
        self.assertEqual(overall["defects"], 1)
        self.assertAlmostEqual(overall["cycle_time_seconds"], 3600.0, places=1)
        self.assertIsInstance(overall["est_cost"], float)

        # Group by domain
        domains = {r["group"]: r for r in data["by_domain"]}
        self.assertIn("frontend", domains)
        self.assertIn("python", domains)
        self.assertEqual(domains["frontend"]["first_pass_pct"], 100.0)
        self.assertEqual(domains["python"]["repairs"], 2)
        self.assertIn(".cache/harness/runs/TASK-2/final.json", domains["python"]["final_evidence_paths"])

        # Group by risk
        risks = {r["group"]: r for r in data["by_risk"]}
        self.assertIn("L2", risks)
        self.assertIn("L3", risks)
        self.assertEqual(risks["L2"]["first_pass_pct"], 100.0)
        self.assertEqual(risks["L3"]["breakers"], 1)

        # CLI --group-by domain & --group-by risk text outputs work cleanly
        p_dom = self._run_telemetry_cli("summary", "--group-by", "domain")
        self.assertEqual(p_dom.returncode, 0, p_dom.stderr)
        self.assertIn("frontend", p_dom.stdout)
        self.assertIn("python", p_dom.stdout)

        p_risk = self._run_telemetry_cli("summary", "--group-by", "risk")
        self.assertEqual(p_risk.returncode, 0, p_risk.stderr)
        self.assertIn("L2", p_risk.stdout)
        self.assertIn("L3", p_risk.stdout)

    def test_negative_edge_cases_corrupt_files_invalid_pricing_and_events_only(self) -> None:
        # 1. Invalid --group-by rejected by CLI
        p_bad_group = self._run_telemetry_cli("summary", "--group-by", "bogus")
        self.assertNotEqual(p_bad_group.returncode, 0)

        # 2. Invalid/negative pricing rate MUST NOT compute negative or $0 cost -> UNKNOWN
        cfg = json.loads((self.root / "harness.config.json").read_text(encoding="utf-8"))
        cfg["modelPricing"]["models"]["bad-model"] = {
            "inputPer1M": -1.0,
            "cacheReadPer1M": 0.1,
            "outputPer1M": 2.0,
        }
        _write_json(self.root / "harness.config.json", cfg)
        t_bad = _write_jsonl(
            self.root / ".cache" / "t_bad.jsonl",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "[TASK:T-BAD][ROLE:Builder] go"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "bad-model",
                    "input_tokens": 1000,
                    "cache_read_tokens": 0,
                    "output_tokens": 100,
                },
            ],
        )
        telemetry.ingest_transcript(self.root, transcript_path=t_bad, conversation_id="conv-bad")
        rep_bad = telemetry.compute_dora_summary(self.root, task_filter="T-BAD")
        self.assertEqual(rep_bad["by_task"][0]["est_cost"], "UNKNOWN")

        # 3. Corrupt events.jsonl line and corrupt session-map.json fail safely in summary/attribution
        _write_jsonl(
            self.root / ".cache" / "telemetry" / "events.jsonl",
            [
                "{not-valid-json",
                {"ts": "2026-12-02T00:00:00Z", "event": "gate_pass", "task_id": "T-EV", "details": {"domains": ["rust"]}},
                {"ts": "2026-12-02T00:10:00Z", "event": "task_completed", "task_id": "T-EV", "details": {"risk_level": "L1"}},
            ],
        )
        (self.root / ".cache" / "telemetry" / "session-map.json").write_text("{corrupt", encoding="utf-8")
        self.assertEqual(telemetry.load_session_map(self.root), {})

        # start --conversation-id binds session
        p_start = self._run_telemetry_cli("start", "T-EV", "--role", "Verifier", "--conversation-id", "conv-start")
        self.assertEqual(p_start.returncode, 0, p_start.stderr)
        smap = telemetry.load_session_map(self.root)
        self.assertEqual(smap["conv-start"]["task_id"], "T-EV")
        self.assertEqual(smap["conv-start"]["role"], "verifier")

        # review.json with NOT_APPLICABLE does not count as reviewed
        _write_json(
            self.root / ".cache" / "harness" / "runs" / "T-EV" / "review.json",
            {"kind": "review", "status": "NOT_APPLICABLE", "verdict": "PASS"},
        )
        p_ev = self._run_telemetry_cli("summary", "--task", "T-EV", "--json")
        self.assertEqual(p_ev.returncode, 0, p_ev.stderr)
        ev_data = json.loads(p_ev.stdout)
        self.assertEqual(len(ev_data["by_task"]), 1)
        self.assertEqual(ev_data["by_task"][0]["first_pass_pct"], 100.0)
        self.assertIsNone(ev_data["by_task"][0]["review_return_pct"])
        self.assertEqual(ev_data["by_task"][0]["est_cost"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
