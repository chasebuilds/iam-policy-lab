"""Run the synthetic-account eval and the AWS-doc conformance set from anywhere.

Usage: python scripts/run_eval.py [--seeds 1 2 3] [--format md|json] [-o FILE]
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from iam_policy_lab.cli import main  # noqa: E402

if __name__ == "__main__":
    args = sys.argv[1:]
    if "--conformance" not in args:
        args += ["--conformance", str(REPO / "conformance" / "cases.json")]
    sys.exit(main(["bench", *args]))
