"""Work out and apply the changes that bring Splunk in line with the repo."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from dac.compile import MANAGED_MARKER


class SavedSearchAPI(Protocol):
    def list(self, prefix: str) -> dict[str, dict]: ...
    def create(self, name: str, params: dict[str, str]) -> None: ...
    def update(self, name: str, params: dict[str, str]) -> None: ...
    def delete(self, name: str) -> None: ...


@dataclass
class Change:
    action: str  # create | update | delete | unchanged
    name: str
    params: dict[str, str] = field(default_factory=dict)
    diffs: dict[str, tuple[str, str]] = field(default_factory=dict)


def normalize(value: object) -> str:
    """Splunk's JSON returns booleans and numbers; the repo compiles to strings."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if value is None:
        return ""
    return str(value)


def plan(
    desired: dict[str, dict[str, str]],
    current: dict[str, dict],
    prune: bool = False,
) -> list[Change]:
    """Compare desired saved searches with the managed ones currently in Splunk.

    Only the settings the repo manages are compared; anything else on the saved
    search (e.g. alert actions added by the SOC) is left alone.
    """
    changes: list[Change] = []
    for name, params in desired.items():
        if name not in current:
            changes.append(Change("create", name, dict(params)))
            continue
        existing = current[name]
        diffs = {
            key: (normalize(existing.get(key)), value)
            for key, value in params.items()
            if normalize(existing.get(key)) != value
        }
        if diffs:
            changes.append(Change("update", name, {k: new for k, (_, new) in diffs.items()}, diffs))
        else:
            changes.append(Change("unchanged", name))

    if prune:
        # Only delete searches this pipeline created, never one made by hand with the prefix.
        changes.extend(
            Change("delete", name)
            for name, existing in current.items()
            if name not in desired and MANAGED_MARKER in normalize(existing.get("description"))
        )

    return sorted(changes, key=lambda c: c.name)


def apply(changes: list[Change], api: SavedSearchAPI) -> None:
    for change in changes:
        if change.action == "create":
            api.create(change.name, change.params)
        elif change.action == "update":
            api.update(change.name, change.params)
        elif change.action == "delete":
            api.delete(change.name)


def format_plan(changes: list[Change]) -> str:
    lines: list[str] = []
    counts = {"create": 0, "update": 0, "delete": 0, "unchanged": 0}
    for change in changes:
        counts[change.action] += 1
        if change.action == "create":
            lines.append(f"+ create {change.name}")
        elif change.action == "update":
            lines.append(f"~ update {change.name}")
            for key, (old, new) in change.diffs.items():
                lines.append(f"    {key}: {_short(old)!r} -> {_short(new)!r}")
        elif change.action == "delete":
            lines.append(f"- delete {change.name}")
    lines.append(
        f"Plan: {counts['create']} to create, {counts['update']} to update, "
        f"{counts['delete']} to delete, {counts['unchanged']} unchanged."
    )
    return "\n".join(lines)


def _short(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."
