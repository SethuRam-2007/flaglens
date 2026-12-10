"""Print the dependency graph for a Python project and save it as JSON.

From the flaglens folder:

    python backend/analyze_dependencies.py

The report is printed in the terminal. The same graph is written to
data/graph.json.
"""

import sys
from pathlib import Path

from app.dependencies.analyzer import build_graph, format_report, save_graph


def main():
    project_root = Path(__file__).resolve().parents[1]
    if len(sys.argv) > 1:
        source_dir = Path(sys.argv[1])
        if not source_dir.is_absolute():
            source_dir = Path.cwd() / source_dir
    else:
        source_dir = project_root / "sample_app"

    if len(sys.argv) > 2:
        output_path = Path(sys.argv[2])
        if not output_path.is_absolute():
            output_path = Path.cwd() / output_path
    else:
        output_path = project_root / "data" / "graph.json"

    try:
        graph = build_graph(source_dir)
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1
    except SyntaxError as exc:
        print(exc, file=sys.stderr)
        return 1

    print(format_report(graph))
    saved = save_graph(graph, output_path)
    print(f"\nSaved graph to {saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
