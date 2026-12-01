"""Probe required core tools and optional OSS quality/security/UI binaries."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

REQUIRED = ("git", "python")
OPTIONAL_OSS = ("rg", "lefthook", "gitleaks", "semgrep", "repomix", "buf", "npx", "docker")


def inspect_environment() -> dict[str, object]:
    core = {name: shutil.which(name) for name in REQUIRED}
    if not core["python"] and sys.executable:
        core["python"] = sys.executable
    optional = {name: shutil.which(name) for name in OPTIONAL_OSS}
    return {
        "coreReady": all(bool(v) for v in core.values()),
        "core": core,
        "optional": optional,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    rep = inspect_environment()
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep["coreReady"] else 1
    print(f"Core ready: {rep['coreReady']}")
    for k, v in rep["core"].items():
        print(f"  [CORE] {k:<10} -> {v or 'MISSING'}")
    for k, v in rep["optional"].items():
        print(f"  [OSS ] {k:<10} -> {v or 'not installed (optional)'}")
    return 0 if rep["coreReady"] else 1


if __name__ == "__main__":
    sys.exit(main())
