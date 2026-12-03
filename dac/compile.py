"""Compile a detection into Splunk saved-search parameters (savedsearches.conf keys)."""

from __future__ import annotations

DEFAULT_PREFIX = "DaC - "
MANAGED_MARKER = "Managed by splunk-dac-pipeline"

# Splunk alert.severity: 1 debug, 2 info, 3 warn, 4 error, 5 severe, 6 fatal
SEVERITY_LEVELS = {"informational": "2", "low": "3", "medium": "4", "high": "5", "critical": "6"}


def saved_search_name(detection: dict, prefix: str = DEFAULT_PREFIX) -> str:
    return f"{prefix}{detection['name']}"


def to_saved_search(detection: dict) -> dict[str, str]:
    """Return the saved-search settings this pipeline manages, all as strings."""
    schedule = detection["schedule"]
    throttle = detection["throttle"]
    description = (
        f"{detection['description']}\n\n"
        f"ATT&CK: {', '.join(detection['mitre_attack'])}\n"
        f"{MANAGED_MARKER}. id: {detection['id']}"
    )
    return {
        "search": detection["search"],
        "description": description,
        "is_scheduled": "1",
        "cron_schedule": schedule["cron"],
        "dispatch.earliest_time": schedule["earliest"],
        "dispatch.latest_time": schedule["latest"],
        "disabled": "1" if detection["status"] == "deprecated" else "0",
        # Fire once per result whenever the search returns anything.
        "alert_type": "number of events",
        "alert_comparator": "greater than",
        "alert_threshold": "0",
        "alert.digest_mode": "0",
        "alert.track": "1",
        "alert.severity": SEVERITY_LEVELS[detection["severity"]],
        "alert.suppress": "1",
        "alert.suppress.period": throttle["window"],
        "alert.suppress.fields": ",".join(throttle["fields"]),
    }
