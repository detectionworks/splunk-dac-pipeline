import copy

import yaml

from dac.cli import deploy_main
from dac.compile import to_saved_search
from tests.fake_splunk import TOKEN, FakeSplunk
from tests.fakes import FakeSavedSearches
from tests.test_detection import VALID

NAME = "DaC - Brute Force Against Single Account"


def write(directory, data, name="brute_force_against_single_account.yml"):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(yaml.safe_dump(data, sort_keys=False))


def test_dry_run_prints_plan_and_changes_nothing(tmp_path, capsys):
    write(tmp_path, VALID)
    api = FakeSavedSearches()
    assert deploy_main([str(tmp_path)], api=api) == 0
    out = capsys.readouterr().out
    assert f"+ create {NAME}" in out
    assert "Dry run" in out
    assert api.searches == {}


def test_apply_creates_saved_search(tmp_path, capsys):
    write(tmp_path, VALID)
    api = FakeSavedSearches()
    assert deploy_main(["--apply", str(tmp_path)], api=api) == 0
    assert api.searches == {NAME: to_saved_search(VALID)}
    assert "Applied" in capsys.readouterr().out


def test_custom_prefix(tmp_path):
    write(tmp_path, VALID)
    api = FakeSavedSearches()
    deploy_main(["--apply", "--prefix", "SOC - ", str(tmp_path)], api=api)
    assert set(api.searches) == {"SOC - Brute Force Against Single Account"}


def test_invalid_detections_block_deploy(tmp_path, capsys):
    bad = copy.deepcopy(VALID)
    bad["search"] = "sourcetype=XmlWinEventLog | stats count by user, src"
    write(tmp_path, bad)
    api = FakeSavedSearches()
    assert deploy_main(["--apply", str(tmp_path)], api=api) == 1
    assert "SPL001" in capsys.readouterr().out
    assert api.calls == []


def test_duplicate_names_block_deploy(tmp_path, capsys):
    write(tmp_path / "windows", VALID)
    other = copy.deepcopy(VALID)
    other["id"] = "11111111-2222-4333-8444-555555555555"
    write(tmp_path / "aws", other)
    api = FakeSavedSearches()
    assert deploy_main(["--apply", str(tmp_path)], api=api) == 1
    assert "more than one detection is named" in capsys.readouterr().out
    assert api.calls == []


def test_missing_credentials_is_a_clear_error(tmp_path, capsys, monkeypatch):
    for var in ("SPLUNK_TOKEN", "SPLUNK_USERNAME", "SPLUNK_PASSWORD"):
        monkeypatch.delenv(var, raising=False)
    write(tmp_path, VALID)
    assert deploy_main(["--url", "https://splunk.example:8089", str(tmp_path)]) == 1
    assert "SPLUNK_TOKEN" in capsys.readouterr().out


def test_end_to_end_against_rest_api(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SPLUNK_TOKEN", TOKEN)
    write(tmp_path, VALID)
    with FakeSplunk() as splunk:
        assert deploy_main(["--url", splunk.url, "--apply", str(tmp_path)]) == 0
        assert splunk.searches[NAME]["content"] == to_saved_search(VALID)
        capsys.readouterr()

        # A second run finds nothing to do.
        assert deploy_main(["--url", splunk.url, str(tmp_path)]) == 0
        assert "0 to create, 0 to update, 0 to delete, 1 unchanged" in capsys.readouterr().out


def test_splunk_errors_exit_one(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SPLUNK_TOKEN", "wrong")
    write(tmp_path, VALID)
    with FakeSplunk() as splunk:
        assert deploy_main(["--url", splunk.url, str(tmp_path)]) == 1
    assert "401" in capsys.readouterr().out
