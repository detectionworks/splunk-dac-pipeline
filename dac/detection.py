"""Load and validate detection YAML files."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from dac.spl_lint import Finding, lint

SCHEMA_PATH = Path(__file__).parent / "schema" / "detection.schema.json"
_validator = Draft202012Validator(json.loads(SCHEMA_PATH.read_text()))


def slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _list_at(data: dict, section: str, key: str) -> list:
    """Return data[section][key] if it is a list, else [] (the schema reports bad shapes)."""
    value = data.get(section)
    value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, list) else []


def validate_detection(data: dict) -> list[Finding]:
    """Validate one parsed detection: schema, SPL guardrails and alert fields."""
    findings = []
    for e in sorted(_validator.iter_errors(data), key=lambda e: [str(p) for p in e.absolute_path]):
        where = ".".join(map(str, e.absolute_path)) or "(root)"
        findings.append(Finding("SCHEMA", "error", f"{where}: {e.message}"))

    search = data.get("search")
    if isinstance(search, str):
        findings.extend(lint(search))

        alert_fields = _list_at(data, "alert", "fields")
        for field in alert_fields:
            if isinstance(field, str) and not re.search(rf"\b{re.escape(field)}\b", search):
                findings.append(
                    Finding(
                        "ALERT001", "error", f"alert field '{field}' does not appear in the search"
                    )
                )

        # Only cross-check when alert.fields is usable; otherwise the schema error says enough.
        throttle_fields = _list_at(data, "throttle", "fields") if alert_fields else []
        for field in throttle_fields:
            if field not in alert_fields:
                findings.append(
                    Finding(
                        "ALERT002",
                        "error",
                        f"throttle field '{field}' must also be listed in alert.fields",
                    )
                )

    return findings


def _expand(paths: Iterable[Path]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")]))
        else:
            files.append(p)
    return files


def load(path: Path) -> dict:
    data = yaml.safe_load(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError("file must contain a single YAML mapping")
    return data


def validate_paths(paths: Iterable[Path]) -> dict[Path, list[Finding]]:
    """Validate every detection file under the given files or directories."""
    results: dict[Path, list[Finding]] = {}
    seen_ids: dict[str, Path] = {}

    for path in _expand(paths):
        try:
            data = load(path)
        except (yaml.YAMLError, ValueError) as exc:
            results[path] = [Finding("YAML", "error", f"cannot parse: {exc}".splitlines()[0])]
            continue

        findings = validate_detection(data)

        name = data.get("name")
        if isinstance(name, str) and path.stem != slugify(name):
            findings.append(
                Finding("NAME001", "error", f"file name should be {slugify(name)}{path.suffix}")
            )

        det_id = data.get("id")
        if isinstance(det_id, str):
            if det_id in seen_ids:
                findings.append(
                    Finding("DUP001", "error", f"id {det_id} is already used by {seen_ids[det_id]}")
                )
            else:
                seen_ids[det_id] = path

        results[path] = findings
    return results
