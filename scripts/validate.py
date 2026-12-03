#!/usr/bin/env python3
"""Validate detection YAML files. Usage: python scripts/validate.py [paths...] [--strict]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dac.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
