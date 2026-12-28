"""Run from the trusted checkout with python3.12 -m drift_sentinel check."""

import argparse
import sys
from pathlib import Path

from . import reports
from .verify import evaluate


def main():
    parser = argparse.ArgumentParser(prog="drift_sentinel", allow_abbrev=False)
    parser.add_argument("command", choices=["check"])
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    report = evaluate(args.bundle)
    try:
        reports.write(report, args.out, args.bundle)
    except (OSError, RuntimeError, ValueError):
        print(
            "Cannot write reports safely. Choose a writable directory outside inputs.",
            file=sys.stderr,
        )
        return 2
    print(reports.headline(report))
    for finding in report["findings"]:
        print(finding["rule_id"], reports.message(finding))
    print("Reports in", args.out)
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
