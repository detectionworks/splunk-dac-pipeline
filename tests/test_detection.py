import copy
from pathlib import Path

import yaml

from dac.detection import slugify, validate_detection, validate_paths

VALID = {
    "id": "6f1d1c9e-2b8a-4f39-9d5e-0a7e3c1b2d44",
    "name": "Brute Force Against Single Account",
    "description": "Many failed logons for one account from one source in a short window.",
    "status": "production",
    "severity": "medium",
    "mitre_attack": ["T1110.001"],
    "search": (
        "index=wineventlog sourcetype=XmlWinEventLog EventCode=4625 "
        "| stats count by user, src | where count > 20"
    ),
    "schedule": {"cron": "*/15 * * * *", "earliest": "-15m", "latest": "now"},
    "throttle": {"window": "1h", "fields": ["user", "src"]},
    "alert": {"fields": ["user", "src", "count"]},
}


def rules(findings):
    return {f.rule for f in findings}


def det(**changes):
    d = copy.deepcopy(VALID)
    for key, value in changes.items():
        if value is None:
            d.pop(key, None)
        else:
            d[key] = value
    return d


def write(directory: Path, data, name=None) -> Path:
    path = directory / f"{name or slugify(data['name'])}.yml"
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return path


def test_valid_detection_has_no_findings():
    assert validate_detection(VALID) == []


def test_slugify():
    assert slugify("Brute Force Against Single Account") == "brute_force_against_single_account"
    assert slugify("AWS: Root Login (Console)") == "aws_root_login_console"


def test_missing_required_field_is_schema_error():
    findings = validate_detection(det(severity=None))
    assert rules(findings) == {"SCHEMA"}
    assert "severity" in findings[0].message


def test_unknown_field_is_schema_error():
    assert rules(validate_detection(det(owner="someone"))) == {"SCHEMA"}


def test_bad_severity_is_schema_error():
    assert rules(validate_detection(det(severity="urgent"))) == {"SCHEMA"}


def test_bad_attack_id_is_schema_error():
    assert rules(validate_detection(det(mitre_attack=["T1110.1"]))) == {"SCHEMA"}


def test_attack_ids_required():
    assert rules(validate_detection(det(mitre_attack=[]))) == {"SCHEMA"}


def test_bad_cron_is_schema_error():
    schedule = {"cron": "every 15 minutes", "earliest": "-15m", "latest": "now"}
    assert rules(validate_detection(det(schedule=schedule))) == {"SCHEMA"}


def test_bad_throttle_window_is_schema_error():
    assert rules(validate_detection(det(throttle={"window": "1 hour", "fields": ["user"]}))) == {
        "SCHEMA"
    }


def test_spl_findings_are_included():
    search = "sourcetype=XmlWinEventLog EventCode=4625 | stats count by user, src"
    assert rules(validate_detection(det(search=search))) == {"SPL001"}


def test_alert_field_missing_from_search():
    findings = validate_detection(det(alert={"fields": ["user", "src", "dest"]}))
    assert rules(findings) == {"ALERT001"}
    assert "dest" in findings[0].message


def test_throttle_field_must_be_an_alert_field():
    findings = validate_detection(det(throttle={"window": "1h", "fields": ["host"]}))
    assert "ALERT002" in rules(findings)


def test_file_name_must_match_detection_name(tmp_path):
    path = write(tmp_path, VALID, name="brute_force")
    assert rules(validate_paths([path])[path]) == {"NAME001"}


def test_validate_paths_accepts_directories(tmp_path):
    path = write(tmp_path, VALID)
    assert validate_paths([tmp_path]) == {path: []}


def test_duplicate_ids_are_flagged(tmp_path):
    first = write(tmp_path, VALID)
    second = write(tmp_path, det(name="Brute Force Copy"))
    results = validate_paths([tmp_path])
    assert rules(results[first]) == set()
    assert rules(results[second]) == {"DUP001"}


def test_invalid_yaml_is_reported(tmp_path):
    path = tmp_path / "broken.yml"
    path.write_text("name: [unclosed\n")
    assert rules(validate_paths([path])[path]) == {"YAML"}


def test_yaml_that_is_not_a_mapping_is_reported(tmp_path):
    path = tmp_path / "list.yml"
    path.write_text("- a\n- b\n")
    assert rules(validate_paths([path])[path]) == {"YAML"}


def test_alert_that_is_not_a_mapping_is_schema_error_not_crash():
    assert rules(validate_detection(det(alert="user"))) == {"SCHEMA"}


def test_throttle_that_is_not_a_mapping_is_schema_error_not_crash():
    assert rules(validate_detection(det(throttle=["user"]))) == {"SCHEMA"}
