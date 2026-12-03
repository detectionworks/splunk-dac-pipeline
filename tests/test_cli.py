import copy

import yaml

from dac.cli import main
from tests.test_detection import VALID


def write(tmp_path, data, name):
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return path


def test_clean_files_exit_zero(tmp_path, capsys):
    write(tmp_path, VALID, "brute_force_against_single_account.yml")
    assert main([str(tmp_path)]) == 0
    assert "1 file, 0 errors, 0 warnings" in capsys.readouterr().out


def test_errors_exit_one_and_are_printed(tmp_path, capsys):
    bad = copy.deepcopy(VALID)
    bad["search"] = "sourcetype=XmlWinEventLog | stats count by user, src"
    path = write(tmp_path, bad, "brute_force_against_single_account.yml")
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert f"{path}: error SPL001 search has no index constraint" in out
    assert "1 file, 1 error, 0 warnings" in out


def test_warnings_pass_unless_strict(tmp_path):
    warn = copy.deepcopy(VALID)
    warn["search"] = VALID["search"].replace("EventCode=4625", 'EventCode=4625 user="*svc"')
    write(tmp_path, warn, "brute_force_against_single_account.yml")
    assert main([str(tmp_path)]) == 0
    assert main(["--strict", str(tmp_path)]) == 1


def test_github_format_emits_annotations(tmp_path, capsys):
    bad = copy.deepcopy(VALID)
    bad["search"] = "sourcetype=XmlWinEventLog | stats count by user, src"
    path = write(tmp_path, bad, "brute_force_against_single_account.yml")
    main(["--format", "github", str(tmp_path)])
    assert f"::error file={path},title=SPL001::search has no index constraint" in (
        capsys.readouterr().out
    )


def test_no_detection_files_is_an_error(tmp_path, capsys):
    assert main([str(tmp_path)]) == 1
    assert "no detection files found" in capsys.readouterr().out
