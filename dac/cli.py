"""Command-line entry point: validate detection files."""

from __future__ import annotations

import argparse
from pathlib import Path

from dac.detection import validate_paths


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Splunk detection YAML files.")
    parser.add_argument("paths", nargs="*", default=["detections"], help="files or directories")
    parser.add_argument("--strict", action="store_true", help="fail on warnings too")
    parser.add_argument("--format", choices=["text", "github"], default="text")
    args = parser.parse_args(argv)

    results = validate_paths(Path(p) for p in args.paths)
    if not results:
        print("no detection files found in: " + ", ".join(args.paths))
        return 1

    errors = warnings = 0
    for path, findings in results.items():
        for f in findings:
            if f.level == "error":
                errors += 1
            else:
                warnings += 1
            if args.format == "github":
                print(f"::{f.level} file={path},title={f.rule}::{f.message}")
            else:
                print(f"{path}: {f.level} {f.rule} {f.message}")

    print(
        f"{_plural(len(results), 'file')}, {_plural(errors, 'error')}, "
        f"{_plural(warnings, 'warning')}"
    )
    return 1 if errors or (args.strict and warnings) else 0
