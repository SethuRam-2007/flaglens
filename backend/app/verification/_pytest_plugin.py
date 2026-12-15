"""Pytest plugin used by Module 5 to capture structured outcomes and tracebacks."""

import json
import os
from pathlib import Path

import pytest


_RESULTS: list[dict] = []


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()

    if report.when == "call" or (report.when == "setup" and report.failed):
        exc_type = None
        exc_message = None
        tb_text = None
        if call.excinfo is not None:
            exc_type = call.excinfo.type.__name__
            exc_message = str(call.excinfo.value)
            tb_text = report.longreprtext or None

        _RESULTS.append(
            {
                "nodeid": report.nodeid,
                "name": item.name,
                "when": report.when,
                "outcome": report.outcome.upper(),
                "duration": round(report.duration, 6),
                "exception_type": exc_type,
                "exception_message": exc_message,
                "traceback": tb_text,
            }
        )


def pytest_sessionfinish(session, exitstatus):
    report_path = os.environ.get("FLAGLENS_PYTEST_REPORT")
    if not report_path:
        return
    target = Path(report_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"exit_status": exitstatus, "tests": _RESULTS}, indent=2),
        encoding="utf-8",
    )
