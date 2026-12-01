"""Deterministic native realtime audio/video and persistence benchmark gate."""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from harness_common import DEFAULT_ROOT, atomic_write_text, load_config  # noqa: E402

DEFAULT_BASELINE_REL = Path(".ai") / "perf-baseline.json"
DEFAULT_SAMPLE_PATHS: tuple[str, ...] = (
    ".cache/harness/bench/sample.json",
    ".cache/bench-results.json",
    "target/criterion/bench-summary.json",
)

_TIME_TO_US: dict[str, float] = {
    "ns": 1e-3,
    "nanosecond": 1e-3,
    "nanoseconds": 1e-3,
    "us": 1.0,
    "µs": 1.0,
    "μs": 1.0,
    "microsecond": 1.0,
    "microseconds": 1.0,
    "ms": 1e3,
    "millisecond": 1e3,
    "milliseconds": 1e3,
    "s": 1e6,
    "sec": 1e6,
    "secs": 1e6,
    "second": 1e6,
    "seconds": 1e6,
}

_MEM_TO_BYTES: dict[str, float] = {
    "b": 1.0,
    "byte": 1.0,
    "bytes": 1.0,
    "kb": 1024.0,
    "kib": 1024.0,
    "mb": 1024.0 * 1024.0,
    "mib": 1024.0 * 1024.0,
    "gb": 1024.0 * 1024.0 * 1024.0,
    "gib": 1024.0 * 1024.0 * 1024.0,
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _resolve_within(root: Path, rel_or_path: str | Path) -> Path:
    base = root.resolve()
    raw = Path(rel_or_path)
    candidate = raw.resolve() if raw.is_absolute() else (base / raw).resolve()
    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"path escapes workspace root: {rel_or_path}") from exc
    return candidate


def _resolve_cli_path(root: Path, raw_path: str | Path) -> Path:
    p = Path(raw_path)
    return p.resolve() if p.is_absolute() else (root.resolve() / p).resolve()


def _is_valid_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    fval = float(value)
    return math.isfinite(fval) and fval >= 0.0


def _convert_unit(value: float, from_unit: str | None, to_unit: str) -> float:
    if not from_unit:
        return value
    src = from_unit.strip().lower()
    dst = to_unit.strip().lower()
    if src == dst:
        return value
    if src in _TIME_TO_US and dst in _TIME_TO_US:
        return value * (_TIME_TO_US[src] / _TIME_TO_US[dst])
    if src in _MEM_TO_BYTES and dst in _MEM_TO_BYTES:
        return value * (_MEM_TO_BYTES[src] / _MEM_TO_BYTES[dst])
    raise ValueError(f"incompatible unit '{from_unit}' for expected unit '{to_unit}'")


def _load_baseline(path: Path) -> tuple[dict[str, Any], list[str]]:
    if not path.is_file():
        return {}, [f"baseline-missing: '{path.as_posix()}' does not exist"]
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return {}, [f"baseline-invalid-json: failed to parse '{path.as_posix()}': {exc}"]
    if not isinstance(data, dict):
        return {}, ["baseline-invalid: top-level JSON must be an object"]
    metrics = data.get("metrics")
    if not isinstance(metrics, dict) or not metrics:
        return {}, ["baseline-invalid: missing non-empty 'metrics' object"]
    issues: list[str] = []
    for name, spec in metrics.items():
        if not isinstance(spec, dict):
            issues.append(f"baseline-invalid-metric: '{name}' spec must be an object")
            continue
        if not _is_valid_number(spec.get("baseline")):
            issues.append(f"baseline-invalid-metric: '{name}' baseline must be a finite number >= 0")
        direction = str(spec.get("direction") or "lower_is_better")
        if direction not in ("lower_is_better", "higher_is_better"):
            issues.append(f"baseline-invalid-metric: '{name}' unsupported direction '{direction}'")
        for tol_key in ("max_regression_pct", "max_regression_abs", "hard_max", "hard_min"):
            if spec.get(tol_key) is not None and not _is_valid_number(spec.get(tol_key)):
                issues.append(f"baseline-invalid-metric: '{name}' {tol_key} must be a finite number >= 0")
    return data, issues


def _extract_entry_value(entry: Any) -> tuple[float | None, str | None, str | None]:
    """Extract (numeric_value, unit, error_reason) from a metric entry."""
    if _is_valid_number(entry):
        return float(entry), None, None
    if isinstance(entry, dict):
        unit = str(entry["unit"]).strip() if entry.get("unit") is not None else None
        if "value" in entry:
            raw = entry["value"]
            if not _is_valid_number(raw):
                return None, unit, f"invalid numeric 'value': {raw!r}"
            return float(raw), unit, None
        for stat_key in ("median", "mean", "typical"):
            sub = entry.get(stat_key)
            if isinstance(sub, dict):
                est = sub.get("point_estimate", sub.get("estimate"))
                if est is not None:
                    if not _is_valid_number(est):
                        return None, unit, f"invalid numeric '{stat_key}.point_estimate': {est!r}"
                    sub_unit = str(sub["unit"]).strip() if sub.get("unit") is not None else unit
                    return float(est), sub_unit, None
        return None, unit, "metric object missing 'value' or Criterion estimate field"
    return None, None, f"invalid metric value {entry!r} (must be non-negative finite number or object)"


def _extract_sample_metrics(payload: Any) -> tuple[dict[str, tuple[float | None, str | None, str | None]], dict[str, Any], list[str]]:
    """Parse sample JSON payload supporting standard metrics dict, benchmarks dict, or Criterion array."""
    if not isinstance(payload, dict):
        return {}, {}, ["sample-invalid: top-level JSON must be an object"]

    env = payload.get("environment") if isinstance(payload.get("environment"), dict) else {}
    extracted: dict[str, tuple[float | None, str | None, str | None]] = {}

    if "metrics" in payload:
        raw_metrics = payload["metrics"]
        if not isinstance(raw_metrics, dict):
            return {}, env, ["sample-invalid: 'metrics' must be an object"]
        for name, entry in raw_metrics.items():
            extracted[str(name)] = _extract_entry_value(entry)
        return extracted, env, []

    if "benchmarks" in payload:
        raw_bench = payload["benchmarks"]
        if isinstance(raw_bench, dict):
            for name, entry in raw_bench.items():
                extracted[str(name)] = _extract_entry_value(entry)
            return extracted, env, []
        if isinstance(raw_bench, list):
            for idx, item in enumerate(raw_bench):
                if not isinstance(item, dict):
                    return {}, env, [f"sample-invalid: benchmarks[{idx}] must be an object"]
                name = item.get("name") or item.get("id")
                if not name:
                    return {}, env, [f"sample-invalid: benchmarks[{idx}] missing 'name' or 'id'"]
                extracted[str(name)] = _extract_entry_value(item)
            return extracted, env, []
        return {}, env, ["sample-invalid: 'benchmarks' must be an object or array"]

    reserved = {"schema_version", "version", "generated_at", "source", "environment", "notes"}
    for key, val in payload.items():
        if key not in reserved:
            extracted[str(key)] = _extract_entry_value(val)
    if not extracted:
        return {}, env, ["sample-invalid: payload contains neither 'metrics' nor 'benchmarks'"]
    return extracted, env, []


def _compute_bounds(spec: dict[str, Any]) -> tuple[str, float, float]:
    """Return (direction, limit_value, baseline)."""
    direction = str(spec.get("direction") or "lower_is_better")
    baseline = float(spec["baseline"])
    pct = spec.get("max_regression_pct")
    abs_tol = spec.get("max_regression_abs")

    if direction == "lower_is_better":
        limit: float | None = None
        if pct is not None:
            limit = baseline * (1.0 + float(pct) / 100.0)
        if abs_tol is not None:
            abs_limit = baseline + float(abs_tol)
            limit = abs_limit if limit is None else min(limit, abs_limit)
        if limit is None:
            limit = baseline
        if spec.get("hard_max") is not None:
            limit = min(limit, float(spec["hard_max"]))
        return direction, round(limit, 6), baseline

    limit = None
    if pct is not None:
        limit = baseline * (1.0 - float(pct) / 100.0)
    if abs_tol is not None:
        abs_limit = baseline - float(abs_tol)
        limit = abs_limit if limit is None else max(limit, abs_limit)
    if limit is None:
        limit = baseline
    if spec.get("hard_min") is not None:
        limit = max(limit, float(spec["hard_min"]))
    return direction, round(limit, 6), baseline


def build_sample_payload(root: Path = DEFAULT_ROOT, *, baseline_path: str | Path | None = None) -> dict[str, Any]:
    """Build a deterministic passing benchmark sample matching .ai/perf-baseline.json."""
    resolved_root = Path(root).resolve()
    cfg = load_config(resolved_root)
    media_cfg = (cfg.get("profiles") or {}).get("mediaRealtime") or {}
    if baseline_path is not None:
        b_path = _resolve_cli_path(resolved_root, baseline_path)
    else:
        rel = str(media_cfg.get("perfBaselinePath") or DEFAULT_BASELINE_REL.as_posix())
        b_path = _resolve_within(resolved_root, rel)

    baseline_data, issues = _load_baseline(b_path)
    if issues:
        raise ValueError("; ".join(issues))

    sample_metrics: dict[str, float] = {}
    for name, spec in (baseline_data.get("metrics") or {}).items():
        base = float(spec["baseline"])
        direction = str(spec.get("direction") or "lower_is_better")
        val = round(base * 0.95, 3) if direction == "lower_is_better" else round(base * 1.05, 3)
        sample_metrics[str(name)] = val

    return {
        "schema_version": 1,
        "generated_at": _utc_now_iso(),
        "source": "bench-gate-sample",
        "environment": dict(baseline_data.get("environment") or {}),
        "metrics": sample_metrics,
    }


def _resolve_sample_file(
    resolved_root: Path,
    media_cfg: dict[str, Any],
    baseline_data: dict[str, Any],
    sample_path: str | Path | None,
) -> tuple[Path | None, list[str]]:
    if sample_path is not None:
        cand = _resolve_cli_path(resolved_root, sample_path)
        if not cand.is_file():
            return cand, [f"sample-missing: '{_rel_posix(cand, resolved_root)}' does not exist"]
        return cand, []

    cfg_sample = media_cfg.get("samplePath")
    if cfg_sample:
        try:
            cand = _resolve_within(resolved_root, str(cfg_sample))
        except ValueError as exc:
            return None, [f"sample-config-invalid: {exc}"]
        if not cand.is_file():
            return cand, [f"sample-missing: configured sample '{_rel_posix(cand, resolved_root)}' does not exist"]
        return cand, []

    raw_defaults = baseline_data.get("defaultSamplePaths") or list(DEFAULT_SAMPLE_PATHS)
    checked: list[str] = []
    for rel in raw_defaults:
        try:
            cand = _resolve_within(resolved_root, str(rel))
        except ValueError as exc:
            return None, [f"baseline-invalid-sample-path: {exc}"]
        checked.append(_rel_posix(cand, resolved_root))
        if cand.is_file():
            return cand, []

    return None, [f"sample-missing: no benchmark sample found in {', '.join(checked)}"]


def evaluate_bench_gate(
    root: Path = DEFAULT_ROOT,
    *,
    baseline_path: str | Path | None = None,
    sample_path: str | Path | None = None,
    gate: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Evaluate native realtime benchmark sample JSON against baseline and tolerances."""
    t0 = time.monotonic()
    resolved_root = Path(root).resolve()
    cfg = load_config(resolved_root)
    media_cfg = (cfg.get("profiles") or {}).get("mediaRealtime")
    if not isinstance(media_cfg, dict):
        media_cfg = {}

    profile_enabled = bool(media_cfg.get("enabled", False))
    disabled_status = str(media_cfg.get("statusWhenDisabled") or "NOT_APPLICABLE")

    try:
        if baseline_path is not None:
            b_file = _resolve_cli_path(resolved_root, baseline_path)
        else:
            b_rel_cfg = str(media_cfg.get("perfBaselinePath") or DEFAULT_BASELINE_REL.as_posix())
            b_file = _resolve_within(resolved_root, b_rel_cfg)
    except ValueError as exc:
        return {
            "ok": False,
            "status": "FAIL",
            "profile": "mediaRealtime",
            "profile_enabled": profile_enabled,
            "baseline_path": str(baseline_path or media_cfg.get("perfBaselinePath") or DEFAULT_BASELINE_REL.as_posix()),
            "sample_path": None,
            "environment": {},
            "baseline_environment": {},
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "metrics": {},
            "issues": [f"baseline-config-invalid: {exc}"],
            "warnings": [],
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        }

    b_rel = _rel_posix(b_file, resolved_root)
    if not profile_enabled and not force and (gate or sample_path is None):
        return {
            "ok": True,
            "status": disabled_status,
            "profile": "mediaRealtime",
            "profile_enabled": False,
            "baseline_path": b_rel,
            "sample_path": None,
            "environment": {},
            "baseline_environment": {},
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "metrics": {},
            "issues": [],
            "warnings": ["profiles.mediaRealtime.enabled is false; benchmark gate marked NOT_APPLICABLE"],
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        }

    baseline_data, issues = _load_baseline(b_file)
    baseline_env = dict(baseline_data.get("environment") or {}) if baseline_data else {}
    if issues:
        return {
            "ok": False,
            "status": "FAIL",
            "profile": "mediaRealtime",
            "profile_enabled": profile_enabled,
            "baseline_path": b_rel,
            "sample_path": None,
            "environment": {},
            "baseline_environment": baseline_env,
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "metrics": {},
            "issues": issues,
            "warnings": [],
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        }

    s_file, s_issues = _resolve_sample_file(resolved_root, media_cfg, baseline_data, sample_path)
    s_rel = _rel_posix(s_file, resolved_root) if s_file is not None else None
    if s_issues:
        return {
            "ok": False,
            "status": "FAIL",
            "profile": "mediaRealtime",
            "profile_enabled": profile_enabled,
            "baseline_path": b_rel,
            "sample_path": s_rel,
            "environment": {},
            "baseline_environment": baseline_env,
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "metrics": {},
            "issues": s_issues,
            "warnings": [],
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        }

    assert s_file is not None
    try:
        raw_sample = json.loads(s_file.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return {
            "ok": False,
            "status": "FAIL",
            "profile": "mediaRealtime",
            "profile_enabled": profile_enabled,
            "baseline_path": b_rel,
            "sample_path": s_rel,
            "environment": {},
            "baseline_environment": baseline_env,
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "metrics": {},
            "issues": [f"sample-invalid-json: failed to parse '{s_rel}': {exc}"],
            "warnings": [],
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        }

    extracted, sample_env, parse_issues = _extract_sample_metrics(raw_sample)
    if parse_issues:
        return {
            "ok": False,
            "status": "FAIL",
            "profile": "mediaRealtime",
            "profile_enabled": profile_enabled,
            "baseline_path": b_rel,
            "sample_path": s_rel,
            "environment": sample_env,
            "baseline_environment": baseline_env,
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "metrics": {},
            "issues": parse_issues,
            "warnings": [],
            "duration_ms": int(round((time.monotonic() - t0) * 1000)),
        }

    results: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    passed_count = 0
    failed_count = 0
    skipped_count = 0

    for name, spec in (baseline_data.get("metrics") or {}).items():
        unit = str(spec.get("unit") or "")
        required = bool(spec.get("required", True))
        direction, limit, base_val = _compute_bounds(spec)

        if name not in extracted:
            if required:
                failed_count += 1
                msg = f"metric-missing: required metric '{name}' absent from '{s_rel}'"
                issues.append(msg)
                results[name] = {
                    "status": "FAIL",
                    "unit": unit,
                    "direction": direction,
                    "baseline": base_val,
                    "limit": limit,
                    "actual": None,
                    "required": required,
                    "reason": msg,
                }
            else:
                skipped_count += 1
                warnings.append(f"optional metric '{name}' absent from '{s_rel}'")
                results[name] = {
                    "status": "SKIPPED",
                    "unit": unit,
                    "direction": direction,
                    "baseline": base_val,
                    "limit": limit,
                    "actual": None,
                    "required": required,
                }
            continue

        raw_val, raw_unit, err = extracted[name]
        if err is not None or raw_val is None:
            failed_count += 1
            msg = f"metric-invalid: '{name}' {err or 'missing numeric value'}"
            issues.append(msg)
            results[name] = {
                "status": "FAIL",
                "unit": unit,
                "direction": direction,
                "baseline": base_val,
                "limit": limit,
                "actual": None,
                "required": required,
                "reason": msg,
            }
            continue

        try:
            actual = _convert_unit(raw_val, raw_unit, unit) if unit else raw_val
        except ValueError as exc:
            failed_count += 1
            msg = f"metric-unit-invalid: '{name}' {exc}"
            issues.append(msg)
            results[name] = {
                "status": "FAIL",
                "unit": unit,
                "direction": direction,
                "baseline": base_val,
                "limit": limit,
                "actual": None,
                "required": required,
                "reason": msg,
            }
            continue

        actual_round = round(actual, 6)
        delta_pct = round(((actual - base_val) / base_val) * 100.0, 3) if base_val > 0 else 0.0
        within = actual <= limit if direction == "lower_is_better" else actual >= limit

        if within:
            passed_count += 1
            results[name] = {
                "status": "PASS",
                "unit": unit,
                "direction": direction,
                "baseline": base_val,
                "limit": limit,
                "actual": actual_round,
                "delta_pct": delta_pct,
                "required": required,
            }
        else:
            failed_count += 1
            cmp_op = "<=" if direction == "lower_is_better" else ">="
            msg = (
                f"metric-regression: '{name}' actual={actual_round}{unit} "
                f"violates limit {cmp_op} {limit}{unit} (baseline={base_val}{unit}, delta={delta_pct:+.2f}%)"
            )
            issues.append(msg)
            results[name] = {
                "status": "FAIL",
                "unit": unit,
                "direction": direction,
                "baseline": base_val,
                "limit": limit,
                "actual": actual_round,
                "delta_pct": delta_pct,
                "required": required,
                "reason": msg,
            }

    ok = len(issues) == 0
    return {
        "ok": ok,
        "status": "PASS" if ok else "FAIL",
        "profile": "mediaRealtime",
        "profile_enabled": profile_enabled,
        "baseline_path": b_rel,
        "sample_path": s_rel,
        "environment": sample_env,
        "baseline_environment": baseline_env,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "skipped_count": skipped_count,
        "metrics": results,
        "issues": issues,
        "warnings": warnings,
        "duration_ms": int(round((time.monotonic() - t0) * 1000)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--baseline", default=None, help="Path to perf-baseline.json")
    parser.add_argument("--sample", default=None, help="Path to benchmark sample JSON")
    parser.add_argument(
        "--gate",
        action="store_true",
        help="Run in profile gate mode (returns NOT_APPLICABLE when profiles.mediaRealtime.enabled is false)",
    )
    parser.add_argument("--force", action="store_true", help="Evaluate even when profiles.mediaRealtime.enabled is false")
    parser.add_argument(
        "--emit-sample",
        nargs="?",
        const="-",
        default=None,
        help="Emit a valid sample benchmark JSON to stdout (or to the given file path)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    if args.emit_sample is not None:
        try:
            payload = build_sample_payload(root=args.root, baseline_path=args.baseline)
        except ValueError as exc:
            print(f"[bench_gate] FAIL: {exc}", file=sys.stderr)
            return 1
        rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        if args.emit_sample == "-":
            print(rendered, end="")
            return 0
        out_path = _resolve_cli_path(args.root, args.emit_sample)
        atomic_write_text(out_path, rendered)
        if args.json:
            print(json.dumps({"ok": True, "emitted_sample": _rel_posix(out_path, args.root.resolve())}, indent=2))
        else:
            print(f"[bench_gate] emitted sample -> {_rel_posix(out_path, args.root.resolve())}")
        return 0

    rep = evaluate_bench_gate(
        root=args.root,
        baseline_path=args.baseline,
        sample_path=args.sample,
        gate=args.gate,
        force=args.force,
    )
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(
            f"[bench_gate] status={rep['status']} enabled={rep['profile_enabled']} "
            f"passed={rep['passed_count']} failed={rep['failed_count']} "
            f"baseline={rep['baseline_path']} sample={rep['sample_path'] or 'none'} "
            f"({rep['duration_ms']}ms)"
        )
        for warn in rep["warnings"]:
            print(f"  WARN: {warn}")
        for issue in rep["issues"]:
            print(f"  FAIL: {issue}")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
