"""Every detection in the repo must pass validation (warnings allowed)."""

from pathlib import Path

from dac.detection import validate_paths

DETECTIONS = Path(__file__).resolve().parent.parent / "detections"


def test_repo_has_detections():
    assert len(validate_paths([DETECTIONS])) >= 10


def test_shipped_detections_have_no_errors():
    errors = {
        str(path.name): [f"{f.rule} {f.message}" for f in findings if f.level == "error"]
        for path, findings in validate_paths([DETECTIONS]).items()
    }
    assert {name: e for name, e in errors.items() if e} == {}
