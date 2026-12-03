#!/usr/bin/env python3
"""Deploy detections to Splunk. Dry run unless --apply. See --help."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dac.cli import deploy_main  # noqa: E402

if __name__ == "__main__":
    sys.exit(deploy_main())
