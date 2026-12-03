import copy

from dac.compile import MANAGED_MARKER, saved_search_name, to_saved_search
from tests.test_detection import VALID


def test_name_gets_prefix():
    assert saved_search_name(VALID) == "DaC - Brute Force Against Single Account"
    assert saved_search_name(VALID, prefix="") == "Brute Force Against Single Account"


def test_scheduling_and_search():
    p = to_saved_search(VALID)
    assert p["search"] == VALID["search"]
    assert p["cron_schedule"] == "*/15 * * * *"
    assert p["dispatch.earliest_time"] == "-15m"
    assert p["dispatch.latest_time"] == "now"
    assert p["is_scheduled"] == "1"
    assert p["disabled"] == "0"


def test_alert_fires_per_result_when_there_are_results():
    p = to_saved_search(VALID)
    assert p["alert_type"] == "number of events"
    assert p["alert_comparator"] == "greater than"
    assert p["alert_threshold"] == "0"
    assert p["alert.digest_mode"] == "0"
    assert p["alert.track"] == "1"


def test_throttle_maps_to_suppression():
    p = to_saved_search(VALID)
    assert p["alert.suppress"] == "1"
    assert p["alert.suppress.period"] == "1h"
    assert p["alert.suppress.fields"] == "user,src"


def test_severity_maps_to_splunk_levels():
    expected = {"informational": "2", "low": "3", "medium": "4", "high": "5", "critical": "6"}
    for severity, level in expected.items():
        d = copy.deepcopy(VALID)
        d["severity"] = severity
        assert to_saved_search(d)["alert.severity"] == level


def test_deprecated_detection_is_disabled():
    d = copy.deepcopy(VALID)
    d["status"] = "deprecated"
    assert to_saved_search(d)["disabled"] == "1"


def test_description_carries_id_attack_and_marker():
    desc = to_saved_search(VALID)["description"]
    assert desc.startswith(VALID["description"])
    assert VALID["id"] in desc
    assert "T1110.001" in desc
    assert MANAGED_MARKER in desc


def test_all_values_are_strings():
    assert all(isinstance(v, str) for v in to_saved_search(VALID).values())
