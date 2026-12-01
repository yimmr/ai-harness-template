"""Unit and integration tests for H4-04 (bench_gate.py & .ai/perf-baseline.json)."""
from __future__ import annotations

import contextlib
import io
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

REQUIRED_METRICS = (
    "audio_callback_p99_us",
    "frame_time_p95_ms",
    "working_set_mb",
    "sqlite_migration_ms",
    "window_startup_ms",
)


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def _make_sandbox(
    root: Path,
    *,
    enabled: bool = True,
    sample_path: str | None = None,
    baseline_override: dict[str, Any] | None = None,
) -> Path:
    baseline = json.loads((TEMPLATE_ROOT / ".ai" / "perf-baseline.json").read_text(encoding="utf-8"))
    if baseline_override:
        baseline.update(baseline_override)
    _write_json(root / ".ai" / "perf-baseline.json", baseline)

    media_cfg: dict[str, Any] = {
        "enabled": enabled,
        "statusWhenDisabled": "NOT_APPLICABLE",
        "perfBaselinePath": ".ai/perf-baseline.json",
    }
    if sample_path is not None:
        media_cfg["samplePath"] = sample_path
    _write_json(
        root / "harness.config.json",
        {
            "version": 1,
            "projectName": "sandbox-bench",
            "profiles": {
                "mediaRealtime": media_cfg,
            },
        },
    )
    return root


class TestBenchGate(unittest.TestCase):
    def test_repo_perf_baseline_schema_and_metrics(self) -> None:
        baseline_path = TEMPLATE_ROOT / ".ai" / "perf-baseline.json"
        self.assertTrue(baseline_path.is_file(), ".ai/perf-baseline.json must exist")
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
        self.assertIsInstance(data.get("environment"), dict)
        for env_key in ("os", "cpu", "audio_backend", "build_profile"):
            self.assertIn(env_key, data["environment"])
            self.assertTrue(str(data["environment"][env_key]).strip())
        metrics = data.get("metrics") or {}
        for name in REQUIRED_METRICS:
            self.assertIn(name, metrics, f"missing required baseline metric: {name}")
            m = metrics[name]
            self.assertIn("unit", m)
            self.assertIn("baseline", m)
            self.assertGreater(float(m["baseline"]), 0.0)
            self.assertIn("max_regression_pct", m)
            self.assertGreaterEqual(float(m["max_regression_pct"]), 0.0)

    def test_native_rust_rule_references_perf_baseline_and_bench_gate(self) -> None:
        rule_path = TEMPLATE_ROOT / ".agents" / "rules" / "native-rust.md"
        text = rule_path.read_text(encoding="utf-8")
        self.assertIn("trigger: glob", text)
        self.assertIn(".ai/perf-baseline.json", text)
        self.assertIn("bench_gate.py", text)

    def test_disabled_profile_returns_not_applicable(self) -> None:
        import bench_gate

        rep = bench_gate.evaluate_bench_gate(root=TEMPLATE_ROOT, gate=True)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["status"], "NOT_APPLICABLE")
        self.assertFalse(rep["profile_enabled"])

        proc = subprocess.run(
            [sys.executable, "scripts/harness/bench_gate.py", "--gate", "--json"],
            cwd=TEMPLATE_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_rep = json.loads(proc.stdout)
        self.assertEqual(cli_rep["status"], "NOT_APPLICABLE")
        self.assertTrue(cli_rep["ok"])

    def test_disabled_profile_ignores_stale_default_sample_in_gate_mode(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=False)
            _write_json(
                root / ".cache" / "harness" / "bench" / "sample.json",
                {"metrics": {"audio_callback_p99_us": 999999.0}},
            )
            rep = bench_gate.evaluate_bench_gate(root=root, gate=True)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["status"], "NOT_APPLICABLE")

    def test_emit_sample_stdout_and_file_and_pass(self) -> None:
        import bench_gate

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bench_gate.main(["--root", str(TEMPLATE_ROOT), "--emit-sample"])
        self.assertEqual(rc, 0)
        sample_obj = json.loads(buf.getvalue())
        self.assertIn("environment", sample_obj)
        self.assertIn("metrics", sample_obj)
        for name in REQUIRED_METRICS:
            self.assertIn(name, sample_obj["metrics"])

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=True, sample_path=".cache/bench/out.json")
            out_file = root / ".cache" / "bench" / "out.json"
            rc_emit = bench_gate.main(
                ["--root", str(root), "--emit-sample", str(out_file)]
            )
            self.assertEqual(rc_emit, 0)
            self.assertTrue(out_file.is_file())

            rep = bench_gate.evaluate_bench_gate(root=root, gate=True)
            self.assertTrue(rep["ok"], rep.get("issues"))
            self.assertEqual(rep["status"], "PASS")
            self.assertEqual(rep["failed_count"], 0)
            self.assertEqual(rep["passed_count"], len(REQUIRED_METRICS))

    def test_within_tolerance_passes_and_over_tolerance_fails(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=True)
            sample = bench_gate.build_sample_payload(root)

            # audio_callback_p99_us baseline=800.0, max_regression_pct=15.0 -> limit=920.0
            sample["metrics"]["audio_callback_p99_us"] = 910.0
            sample_file = _write_json(root / ".cache" / "harness" / "bench" / "sample.json", sample)

            pass_rep = bench_gate.evaluate_bench_gate(root=root, gate=True)
            self.assertTrue(pass_rep["ok"], pass_rep.get("issues"))
            self.assertEqual(pass_rep["status"], "PASS")
            self.assertEqual(pass_rep["metrics"]["audio_callback_p99_us"]["status"], "PASS")

            # Push audio_callback_p99_us over 15% tolerance (920.0) -> FAIL
            sample["metrics"]["audio_callback_p99_us"] = 925.0
            _write_json(sample_file, sample)

            fail_rep = bench_gate.evaluate_bench_gate(root=root, gate=True)
            self.assertFalse(fail_rep["ok"])
            self.assertEqual(fail_rep["status"], "FAIL")
            self.assertEqual(fail_rep["metrics"]["audio_callback_p99_us"]["status"], "FAIL")
            self.assertGreaterEqual(fail_rep["failed_count"], 1)
            self.assertTrue(any("audio_callback_p99_us" in i for i in fail_rep["issues"]))

            # CLI must exit non-zero on regression
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "bench_gate.py"),
                    "--root",
                    str(root),
                    "--gate",
                    "--json",
                ],
                cwd=TEMPLATE_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            cli_fail = json.loads(proc.stdout)
            self.assertEqual(cli_fail["status"], "FAIL")

    def test_each_required_metric_regression_blocks_gate(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=True)
            base_sample = bench_gate.build_sample_payload(root)
            for metric_name, bad_val in (
                ("frame_time_p95_ms", 12.0),
                ("working_set_mb", 230.0),
                ("sqlite_migration_ms", 65.0),
                ("window_startup_ms", 850.0),
            ):
                mutated = json.loads(json.dumps(base_sample))
                mutated["metrics"][metric_name] = bad_val
                p = _write_json(root / f"{metric_name}.json", mutated)
                rep = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p), gate=True)
                self.assertFalse(rep["ok"], f"{metric_name}={bad_val} should fail")
                self.assertEqual(rep["status"], "FAIL")
                self.assertEqual(rep["metrics"][metric_name]["status"], "FAIL")

    def test_enabled_profile_missing_sample_fails_closed(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=True)
            rep = bench_gate.evaluate_bench_gate(root=root, gate=True)
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["status"], "FAIL")
            self.assertTrue(any("sample-missing" in i for i in rep["issues"]))

    def test_missing_metric_invalid_values_and_malformed_json_fail_closed(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=True)

            # 1. Missing required metric
            incomplete = bench_gate.build_sample_payload(root)
            del incomplete["metrics"]["window_startup_ms"]
            p_inc = _write_json(root / "incomplete.json", incomplete)
            rep_inc = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p_inc), gate=True)
            self.assertFalse(rep_inc["ok"])
            self.assertEqual(rep_inc["status"], "FAIL")
            self.assertTrue(any("window_startup_ms" in i for i in rep_inc["issues"]))

            # 2. Negative and boolean metric values
            bad_vals = bench_gate.build_sample_payload(root)
            bad_vals["metrics"]["audio_callback_p99_us"] = -1.0
            bad_vals["metrics"]["frame_time_p95_ms"] = True
            p_bad = _write_json(root / "bad_vals.json", bad_vals)
            rep_bad = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p_bad), gate=True)
            self.assertFalse(rep_bad["ok"])
            self.assertEqual(rep_bad["status"], "FAIL")

            # 3. Malformed JSON
            p_mal = root / "malformed.json"
            p_mal.write_text("{not valid json", encoding="utf-8")
            rep_mal = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p_mal), gate=True)
            self.assertFalse(rep_mal["ok"])
            self.assertEqual(rep_mal["status"], "FAIL")

    def test_criterion_and_unit_conversion_support(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=True)
            # Criterion-like array with ns and bytes units
            criterion_like = {
                "source": "rust-criterion",
                "benchmarks": [
                    {"name": "audio_callback_p99_us", "mean": {"point_estimate": 750_000.0}, "unit": "ns"},
                    {"name": "frame_time_p95_ms", "value": 7.5, "unit": "ms"},
                    {"name": "working_set_mb", "value": 170 * 1024 * 1024, "unit": "bytes"},
                    {"name": "sqlite_migration_ms", "value": 0.035, "unit": "s"},
                    {"name": "window_startup_ms", "value": 600.0, "unit": "ms"},
                ],
            }
            p = _write_json(root / "criterion.json", criterion_like)
            rep = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p), gate=True)
            self.assertTrue(rep["ok"], rep.get("issues"))
            self.assertEqual(rep["status"], "PASS")
            self.assertAlmostEqual(rep["metrics"]["audio_callback_p99_us"]["actual"], 750.0)
            self.assertAlmostEqual(rep["metrics"]["working_set_mb"]["actual"], 170.0)
            self.assertAlmostEqual(rep["metrics"]["sqlite_migration_ms"]["actual"], 35.0)

            # Incompatible unit must fail closed
            bad_unit = {
                "metrics": {
                    "audio_callback_p99_us": {"value": 750.0, "unit": "MB"},
                    "frame_time_p95_ms": 7.5,
                    "working_set_mb": 170.0,
                    "sqlite_migration_ms": 35.0,
                    "window_startup_ms": 600.0,
                }
            }
            p_bu = _write_json(root / "bad_unit.json", bad_unit)
            rep_bu = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p_bu), gate=True)
            self.assertFalse(rep_bu["ok"])
            self.assertEqual(rep_bu["status"], "FAIL")

    def test_explicit_sample_without_gate_evaluates_even_when_profile_disabled(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(Path(td), enabled=False)
            sample = bench_gate.build_sample_payload(root)
            p = _write_json(root / "manual.json", sample)
            rep = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p), gate=False)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["status"], "PASS")

            sample["metrics"]["frame_time_p95_ms"] = 25.0
            _write_json(p, sample)
            rep_fail = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p), gate=False)
            self.assertFalse(rep_fail["ok"])
            self.assertEqual(rep_fail["status"], "FAIL")

    def test_higher_is_better_direction_and_hard_max(self) -> None:
        import bench_gate

        with tempfile.TemporaryDirectory() as td:
            root = _make_sandbox(
                Path(td),
                enabled=True,
                baseline_override={
                    "metrics": {
                        "throughput_fps": {
                            "unit": "fps",
                            "direction": "higher_is_better",
                            "baseline": 60.0,
                            "max_regression_pct": 10.0,
                            "required": True,
                        },
                        "audio_callback_p99_us": {
                            "unit": "us",
                            "direction": "lower_is_better",
                            "baseline": 1150.0,
                            "max_regression_pct": 20.0,
                            "hard_max": 1200.0,
                            "required": True,
                        },
                    }
                },
            )
            p = _write_json(
                root / "custom.json",
                {"metrics": {"throughput_fps": 55.0, "audio_callback_p99_us": 1180.0}},
            )
            rep_ok = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p), gate=True)
            self.assertTrue(rep_ok["ok"], rep_ok.get("issues"))

            # throughput drops below 54.0 -> FAIL
            _write_json(
                p,
                {"metrics": {"throughput_fps": 50.0, "audio_callback_p99_us": 1180.0}},
            )
            rep_low = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p), gate=True)
            self.assertFalse(rep_low["ok"])
            self.assertEqual(rep_low["metrics"]["throughput_fps"]["status"], "FAIL")

            # hard_max=1200.0 breached even though 1150 * 1.2 = 1380 -> FAIL
            _write_json(
                p,
                {"metrics": {"throughput_fps": 60.0, "audio_callback_p99_us": 1250.0}},
            )
            rep_hard = bench_gate.evaluate_bench_gate(root=root, sample_path=str(p), gate=True)
            self.assertFalse(rep_hard["ok"])
            self.assertEqual(rep_hard["metrics"]["audio_callback_p99_us"]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
