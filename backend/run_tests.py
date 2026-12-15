"""Execute generated pytest tests and save verification results to data/test_results.json.

From the flaglens folder:

    python backend/run_tests.py
"""

import sys
from pathlib import Path

from app.verification.verifier import format_report, run_verification, save_results


def main():
    project_root = Path(__file__).resolve().parents[1]
    metadata_path = project_root / "data" / "generated_tests.json"
    source_dir = project_root / "sample_app"
    output_path = project_root / "data" / "test_results.json"

    try:
        report = run_verification(
            metadata_path=metadata_path,
            project_root=project_root,
            source_dir=source_dir,
        )
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    print(format_report(report))
    saved = save_results(report, output_path)
    print(f"\nSaved test results to {saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
