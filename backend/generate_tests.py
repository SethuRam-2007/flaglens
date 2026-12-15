"""Generate targeted pytest files from data/risks.json.

From the flaglens folder:

    python backend/generate_tests.py
"""

import sys
from pathlib import Path

from app.testgen.generator import format_summary, generate_tests, save_metadata


def main():
    project_root = Path(__file__).resolve().parents[1]
    risks_path = project_root / "data" / "risks.json"
    source_dir = project_root / "sample_app"
    output_dir = project_root / "generated_tests"
    metadata_path = project_root / "data" / "generated_tests.json"

    try:
        result = generate_tests(
            risks_path=risks_path,
            source_dir=source_dir,
            output_dir=output_dir,
            project_root=project_root,
        )
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    print(format_summary(result))
    saved = save_metadata(result, metadata_path)
    print(f"\nSaved metadata to {saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
