"""Show that flag discovery works on sample_app.

From the flaglens folder:

    python backend/test_discovery.py

The script prints the report, checks the four real flag checks, and checks
that comments and ordinary strings are ignored.
"""

import sys
import tempfile
from pathlib import Path

from app.discovery.scanner import discover_flags, format_report

SAMPLE_APP = Path(__file__).resolve().parents[1] / "sample_app"

# The only real checks in the demo store. Other mentions are comments,
# docstrings, labels, or the flag definitions themselves.
EXPECTED = [
    ("NEW_PAYMENT", "payment.py", "charge"),
    ("NEW_ORDER_FLOW", "orders.py", "place_order"),
    ("DISCOUNT_ENGINE", "discount.py", "apply_discount"),
    ("INVENTORY_SYNC", "inventory.py", "sync_inventory"),
]


def _as_tuples(usages):
    return [(item.flag_name, item.file_name, item.function_name) for item in usages]


def check_sample_app():
    usages = discover_flags(SAMPLE_APP)
    print(format_report(usages))
    print()
    found = _as_tuples(usages)
    if found != EXPECTED:
        print("sample_app did not match the expected flag checks.")
        print(f"Expected: {EXPECTED}")
        print(f"Found:    {found}")
        return False
    print("sample_app: found the four real flag checks.")
    return True


def check_comments_and_strings_are_ignored():
    """A tiny fake project where the same names appear in several ways."""
    source = '''
NEW_PAYMENT = "NEW_PAYMENT"
NEW_ORDER_FLOW = "NEW_ORDER_FLOW"
DISCOUNT_ENGINE = "DISCOUNT_ENGINE"
INVENTORY_SYNC = "INVENTORY_SYNC"

# NEW_PAYMENT is mentioned in this comment and must be ignored.
MESSAGE = "NEW_ORDER_FLOW is only a string here"

def checkout():
    """Docstring mentions DISCOUNT_ENGINE but is not a flag check."""
    note = "INVENTORY_SYNC"
    if is_enabled(NEW_PAYMENT):
        return note

def charge():
    # A string passed into is_enabled is a real check.
    return is_enabled("NEW_ORDER_FLOW")

def label_only():
    return "NEW_PAYMENT"
'''
    with tempfile.TemporaryDirectory() as folder:
        decoy = Path(folder) / "decoy.py"
        decoy.write_text(source, encoding="utf-8")
        found = _as_tuples(discover_flags(folder))

    expected = [
        ("NEW_PAYMENT", "decoy.py", "checkout"),
        ("NEW_ORDER_FLOW", "decoy.py", "charge"),
    ]
    if found != expected:
        print("Comments or plain strings were treated as flag checks.")
        print(f"Expected: {expected}")
        print(f"Found:    {found}")
        return False
    print("comments and plain strings: ignored.")
    print("is_enabled(NEW_PAYMENT) and is_enabled(\"NEW_ORDER_FLOW\"): found.")
    return True


def main():
    sample_ok = check_sample_app()
    ignore_ok = check_comments_and_strings_are_ignored()
    if sample_ok and ignore_ok:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
