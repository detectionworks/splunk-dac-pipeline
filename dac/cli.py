"""Command-line entry points: validate and deploy detection files."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from dac.compile import DEFAULT_PREFIX, saved_search_name, to_saved_search
from dac.deploy import SavedSearchAPI, apply, format_plan, plan
from dac.detection import load, validate_paths
from dac.spl_lint import Finding
from dac.splunk_client import SplunkError, SplunkSavedSearches


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _report(results: dict[Path, list[Finding]], fmt: str = "text") -> tuple[int, int]:
    """Print findings; return (errors, warnings)."""
    errors = warnings = 0
    for path, findings in results.items():
        for f in findings:
            if f.level == "error":
                errors += 1
            else:
                warnings += 1
            if fmt == "github":
                print(f"::{f.level} file={path},title={f.rule}::{f.message}")
            else:
                print(f"{path}: {f.level} {f.rule} {f.message}")
    return errors, warnings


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

    errors, warnings = _report(results, args.format)
    print(
        f"{_plural(len(results), 'file')}, {_plural(errors, 'error')}, "
        f"{_plural(warnings, 'warning')}"
    )
    return 1 if errors or (args.strict and warnings) else 0


def _api_from_env(args: argparse.Namespace) -> SavedSearchAPI:
    url = args.url or os.environ.get("SPLUNK_URL")
    if not url:
        raise ValueError("give --url or set SPLUNK_URL (e.g. https://splunk.example.com:8089)")
    token = os.environ.get("SPLUNK_TOKEN")
    username = os.environ.get("SPLUNK_USERNAME")
    password = os.environ.get("SPLUNK_PASSWORD")
    if not token and not (username and password):
        raise ValueError("set SPLUNK_TOKEN, or SPLUNK_USERNAME and SPLUNK_PASSWORD")
    return SplunkSavedSearches(
        url,
        app=args.app,
        owner=args.owner,
        token=token,
        username=username,
        password=password,
        verify_tls=not args.insecure,
    )


def deploy_main(argv: list[str] | None = None, api: SavedSearchAPI | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deploy detections to Splunk as saved searches. Dry run unless --apply.",
        epilog="Credentials come from SPLUNK_TOKEN, or SPLUNK_USERNAME and SPLUNK_PASSWORD.",
    )
    parser.add_argument("paths", nargs="*", default=["detections"], help="files or directories")
    parser.add_argument("--url", help="management URL, e.g. https://splunk:8089 (or SPLUNK_URL)")
    parser.add_argument("--app", default="search", help="Splunk app to deploy into")
    parser.add_argument("--owner", default="nobody", help="owner namespace (nobody = app-shared)")
    parser.add_argument("--prefix", default=DEFAULT_PREFIX, help="saved-search name prefix")
    parser.add_argument("--apply", action="store_true", help="make the changes")
    parser.add_argument(
        "--prune", action="store_true", help="delete managed searches no longer in the repo"
    )
    parser.add_argument("--insecure", action="store_true", help="skip TLS verification (labs)")
    args = parser.parse_args(argv)

    results = validate_paths(Path(p) for p in args.paths)
    if not results:
        print("no detection files found in: " + ", ".join(args.paths))
        return 1
    errors, _ = _report(results)
    if errors:
        print(f"{_plural(errors, 'error')}: fix them before deploying. Nothing was changed.")
        return 1

    desired: dict[str, dict[str, str]] = {}
    sources: dict[str, Path] = {}
    for path in results:
        detection = load(path)
        name = saved_search_name(detection, args.prefix)
        if name in desired:
            print(f"more than one detection is named '{name}': {sources[name]} and {path}")
            return 1
        desired[name] = to_saved_search(detection)
        sources[name] = path

    try:
        api = api or _api_from_env(args)
        changes = plan(desired, api.list(args.prefix), prune=args.prune)
        print(format_plan(changes))
        if args.apply:
            apply(changes, api)
            print("Applied.")
        else:
            print("Dry run: nothing changed. Re-run with --apply to make these changes.")
    except (ValueError, SplunkError) as exc:
        print(f"error: {exc}")
        return 1
    return 0
