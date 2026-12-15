"""Generate human-readable risk explanations and save to data/explanations.json.

From the flaglens folder:

    python backend/explain_risks.py
"""

import sys
from pathlib import Path

from app.explainability.explainer import (
    format_report,
    generate_explanations,
    save_explanations,
)


def main():
    project_root = Path(__file__).resolve().parents[1]
    risks_path = project_root / "data" / "risks.json"
    results_path = project_root / "data" / "test_results.json"
    output_path = project_root / "data" / "explanations.json"

    try:
        report = generate_explanations(
            risks_path=risks_path,
            results_path=results_path,
            project_root=project_root,
        )
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    print(format_report(report))
    saved = save_explanations(report, output_path)
    print(f"\nSaved explanations to {saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
