"""Static guardrails for SPL searches.

The checks are deliberately simple, string-based heuristics: they catch the
mistakes that make a scheduled search expensive or unreviewable, without
trying to be a full SPL parser. Subsearches (``[ ... ]``) are ignored, so a
constraint inside a subsearch never satisfies a rule for the outer search.

Rules
-----
SPL001 error    no index constraint
SPL002 error    wildcard index (index=*)
SPL003 error    no sourcetype constraint (not needed for tstats on a data model)
SPL004 warning  field value with a leading wildcard (e.g. CommandLine="*-enc*")
SPL005 warning  expensive command (join, transaction)
SPL006 error    time range inside the search (earliest=/latest=); set it in the schedule
"""

from __future__ import annotations

import re
from dataclasses import dataclass

EXPENSIVE_COMMANDS = {"join", "transaction"}


@dataclass(frozen=True)
class Finding:
    rule: str
    level: str  # "error" or "warning"
    message: str


def _strip_subsearches(search: str) -> str:
    """Return the search with every [ ... ] subsearch removed (quote-aware)."""
    out: list[str] = []
    depth = 0
    in_quote = False
    escaped = False
    for ch in search:
        if in_quote:
            if depth == 0:
                out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
            if depth == 0:
                out.append(ch)
        elif ch == "[":
            depth += 1
        elif ch == "]" and depth:
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


_QUOTED = re.compile(r'"(?:\\.|[^"\\])*"')


def _mask_quotes(search: str) -> str:
    """Replace the contents of every quoted string with nothing: "abc" -> ""."""
    return _QUOTED.sub('""', search)


def _outside_quotes(pattern: re.Pattern, text: str) -> list[re.Match]:
    """Matches of pattern that start outside any quoted string."""
    spans = [(m.start(), m.end()) for m in _QUOTED.finditer(text)]
    return [m for m in pattern.finditer(text) if not any(a < m.start() < b for a, b in spans)]


def _commands(masked: str) -> list[str]:
    """Split a quote-masked search on pipes and return each segment, stripped."""
    return [seg.strip() for seg in masked.split("|")]


_INDEX = re.compile(r'\bindex\s*=\s*("(?:\\.|[^"\\])*"|[^\s|)]+)', re.I)
_INDEX_IN = re.compile(r"\bindex\s+IN\s*\(", re.I)
_SOURCETYPE = re.compile(r"\bsourcetype\s*(=|\s+IN\s*\()", re.I)
_DATAMODEL = re.compile(r"\bdatamodel\s*=", re.I)
_TIME_RANGE = re.compile(r"\b(earliest|latest)\s*=", re.I)
_LEADING_WILDCARD = re.compile(r'\b(\w+)\s*=\s*"?\*[^\s"|)*]')


def lint(search: str) -> list[Finding]:
    findings: list[Finding] = []
    outer = _strip_subsearches(search).strip()
    masked = _mask_quotes(outer)
    segments = _commands(masked)

    generating = masked.startswith("|")
    first_command = segments[1].split()[0].lower() if generating and segments[1:] else ""
    datamodel_tstats = first_command == "tstats" and bool(_DATAMODEL.search(masked))

    if not datamodel_tstats:
        index_values = [m.group(1).strip('"') for m in _outside_quotes(_INDEX, outer)]
        if not index_values and not _INDEX_IN.search(masked):
            findings.append(Finding("SPL001", "error", "search has no index constraint"))
        if any(v == "*" for v in index_values):
            findings.append(
                Finding("SPL002", "error", "index=* searches every index; name the index")
            )
        if not _SOURCETYPE.search(masked):
            findings.append(Finding("SPL003", "error", "search has no sourcetype constraint"))

    for m in _outside_quotes(_LEADING_WILDCARD, outer):
        if m.group(1).lower() != "index":
            findings.append(
                Finding(
                    "SPL004",
                    "warning",
                    f"{m.group(1)} has a leading wildcard, which cannot use the index",
                )
            )

    for seg in segments[1:]:
        name = seg.split()[0].lower() if seg.split() else ""
        if name in EXPENSIVE_COMMANDS:
            findings.append(
                Finding("SPL005", "warning", f"'{name}' is expensive; prefer stats where possible")
            )

    if _TIME_RANGE.search(masked):
        findings.append(
            Finding(
                "SPL006",
                "error",
                "time range set inside the search; set earliest/latest in the schedule instead",
            )
        )

    return findings
