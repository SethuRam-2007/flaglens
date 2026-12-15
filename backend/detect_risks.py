"""Analyze pairwise feature-flag risks and save results to data/risks.json.

From the flaglens folder:

    python backend/detect_risks.py
"""

import sys
from pathlib import Path

from app.risk.detector import detect_risks, format_report, save_risks


def main():
    project_root = Path(__file__).resolve().parents[1]
    if len(sys.argv) > 1:
        source_dir = Path(sys.argv[1])
        if not source_dir.is_absolute():
            source_dir = Path.cwd() / source_dir
    else:
        source_dir = project_root / "sample_app"

    if len(sys.argv) > 2:
        graph_path = Path(sys.argv[2])
        if not graph_path.is_absolute():
            graph_path = Path.cwd() / graph_path
    else:
        graph_path = project_root / "data" / "graph.json"

    if len(sys.argv) > 3:
        output_path = Path(sys.argv[3])
        if not output_path.is_absolute():
            output_path = Path.cwd() / output_path
    else:
        output_path = project_root / "data" / "risks.json"

    try:
        report = detect_risks(source_dir, graph_path=graph_path)
    except (FileNotFoundError, SyntaxError) as exc:
        print(exc, file=sys.stderr)
        return 1

    print(format_report(report))
    saved = save_risks(report, output_path)
    print(f"\nSaved risk report to {saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
