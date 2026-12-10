"""Print feature flags discovered in a Python project.

From the flaglens folder:

    python backend/discover_flags.py

To scan a different folder, pass its path:

    python backend/discover_flags.py sample_app
"""

import sys
from pathlib import Path

from app.discovery.scanner import discover_flags, format_report


def main():
    if len(sys.argv) > 1:
        source_dir = Path(sys.argv[1])
        if not source_dir.is_absolute():
            source_dir = Path.cwd() / source_dir
    else:
        source_dir = Path(__file__).resolve().parents[1] / "sample_app"

    try:
        usages = discover_flags(source_dir)
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1
    except SyntaxError as exc:
        print(exc, file=sys.stderr)
        return 1

    print(format_report(usages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
