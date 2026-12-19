# FlagLens CI/CD Integration Guide

## 1. What CI/CD Means

**Continuous Integration (CI)** automatically verifies code changes (running tests, linters, and static checks) whenever developers push commits or open pull requests. **Continuous Deployment (CD)** promotes verified builds toward staging or production environments only after automated quality checks succeed.

Integrating FlagLens into CI lets teams inspect feature-flag interactions statically on every change **before** broken or conflicting flag combinations reach deployment.

---

## 2. How FlagLens Integrates with GitHub Actions

FlagLens uses a native GitHub Actions workflow at [`.github/workflows/flaglens-ci.yml`](../.github/workflows/flaglens-ci.yml) powered by [`backend/flaglens_ci.py`](../backend/flaglens_ci.py).

```text
Developer Push / PR (main) or Manual Dispatch
                   │
                   ▼
     GitHub Actions (ubuntu-latest, Python 3.12)
       │  Permissions: contents: read (no secrets)
       │
       ├──► 1. Trusted Backend Test Suite (test_*.py)
       │         └─ Failure -> Fail CI Job immediately
       │
       └──► 2. FlagLens Static CLI (backend/flaglens_ci.py)
                 │  (AST-only, zero code execution)
                 ├──► Generates flaglens-report.json & flaglens-report.md
                 ├──► Evaluates --fail-on policy (default: none)
                 │      ├─ Exit 0: Pass / Informational
                 │      ├─ Exit 1: Analyzer / Path Error
                 │      └─ Exit 2: Blocked by medium/high Policy
                 │
                 └──► 3. Upload Reports Artifact (if: !cancelled())
                           └─ flaglens-ci-reports (.json & .md, 30 days)
```

---

## 3. When Analysis Runs

The workflow runs automatically or on demand:
1. **`push` to `main`**: Validates merged changes and generates updated baseline reports.
2. **`pull_request` targeting `main`**: Analyzes proposed changes early during code review.
3. **`workflow_dispatch`**: Allows manual runs from the GitHub **Actions** UI with custom `project` (default: `sample_app`) and `fail_on` (`none`, `medium`, `high`) inputs.

---

## 4. What the Quality Gate Checks

`backend/flaglens_ci.py` invokes FlagLens's existing modules cleanly in **static-analysis-only mode**:
- **Feature-Flag Discovery**: AST detection of `is_enabled(...)` checks and unsupported pattern warnings.
- **Dependency Graph Analysis**: NetworkX graph across flags, functions, class methods, files, and shared variables/attributes.
- **Branch- & Class-Aware Risk Scoring**: Evaluates pairwise interactions, nested branch ownership, defensive presence guards, `if/elif` precedence (`CONDITIONAL_PRECEDENCE`), and guarded exception paths.
- **Explainability**: Produces human-readable explanations, source locations, and confidence caveats.

Runtime execution is never invoked on analyzed target projects (`Runtime Verification: Not Executed`).

---

## 5. Configuring `--fail-on` Policies

| Policy (`--fail-on`) | Threshold Triggered | Exit Code When Triggered | Use Case |
| --- | --- | :---: | --- |
| **`none`** *(default)* | None (**Informational**) | `0` | Surfaces findings in JSON/Markdown reports for developer review without failing CI on static heuristics alone. |
| **`medium`** | `MEDIUM` or `HIGH` (`risk_score >= 35`) | `2` | Strict pre-merge review gate blocking on moderate precedence/state hazards and critical conflicts. |
| **`high`** | `HIGH` only (`risk_score >= 70`) | `2` | Blocks only high-severity interactions (typically conditional state omission + exception path). |

> **Important Heuristic Note**: By default (`--fail-on none`), FlagLens is **informational**. A `HIGH` static heuristic score (0–100) indicates structural risk evidence rather than proven production failure. Automated blocking is opt-in and does **not** deploy production builds.

---

## 6. Downloading CI Reports

After every run—including runs blocked by `--fail-on medium` or `--fail-on high`—GitHub Actions uploads `flaglens-ci-reports` (`retention-days: 30`):
1. Open the repository on GitHub and click **Actions**.
2. Select the **FlagLens CI Quality Gate** workflow run.
3. Scroll to **Artifacts** and download **`flaglens-ci-reports`**.
4. Inspect **`flaglens-report.md`** (human-readable summary) or **`flaglens-report.json`** (structured machine-readable report).

Only the two sanitized report files are uploaded. Arbitrary ZIP archives, temporary workspaces, credentials, and environment files are never uploaded.

---

## 7. Practical Flag Interaction Examples

### Risky Example (`HIGH`, Score 90/100)
In `sample_app`, enabling `NEW_ORDER_FLOW` skips generating `payment_token`, while enabling `NEW_PAYMENT` requires `payment_token` and raises `RuntimeError("Payment token missing")` (`SHARED_FUNCTION + SHARED_STATE + CONDITIONAL_PATH + EXCEPTION_PATH`).
- `--fail-on none` → exits `0` (reported in HIGH section).
- `--fail-on high` → exits `2` (blocks CI gate).

### Moderate Precedence Example (`MEDIUM`, Score 40–50/100)
When an `if is_enabled("USE_CACHE_DECISION"):` branch precedes `elif is_enabled("FORCE_MANUAL_REVIEW"):`, enabling both suppresses manual review without raising an error (`CONDITIONAL_PRECEDENCE`).
- `--fail-on high` → exits `0` (not HIGH).
- `--fail-on medium` → exits `2` (blocks CI gate).

### Safe Example (`LOW`, Score 10–30/100)
- `DISCOUNT_ENGINE + INVENTORY_SYNC` share the `checkout` orchestrator without conflicting shared state (`10 LOW`).
- Nested safe flags (`if A: if B: state["k"] = 1`) or non-raising defensive guards (`if ctx.get("canary_url"): use(ctx["canary_url"])`) remain `LOW` (`exit 0` under all policies).

---

## 8. Running Locally (Windows & Linux)

Run from the `flaglens` repository root:

```bash
# Install dependencies
pip install -r backend/requirements.txt

# 1. Informational scan (default)
python backend/flaglens_ci.py --project sample_app --output-dir flaglens-reports --fail-on none --format both

# 2. Strict MEDIUM+ gate
python backend/flaglens_ci.py --project sample_app --output-dir flaglens-reports --fail-on medium

# 3. HIGH-only gate, JSON output only
python backend/flaglens_ci.py --project benchmark/held_out/loan_underwriting --output-dir flaglens-reports --fail-on high --format json
```

---

## 9. Troubleshooting Failed Jobs

- **Exit Code `1` (`[FlagLens CI Error]`)**: Missing `--project` directory, non-directory path, invalid CLI argument, or internal analyzer failure. Fix the workflow `--project` path or inspect stderr logs.
- **Exit Code `2` (`Blocked by --fail-on ... policy`)**: Static analysis succeeded and uploaded reports, and one or more pairs exceeded your configured threshold. Download `flaglens-ci-reports` and review the flagged pairs and code locations.
- **Backend Regression Step Failure**: One of the `backend/test_*.py` scripts failed before the CLI step; check the test output in the Actions log.

---

## 10. Security Design & Limitations

- **Zero Arbitrary Code Execution**: Target projects supplied via `--project` are parsed strictly with `ast.parse(...)`; FlagLens never imports analyzed code, runs analyzed tests, or executes `eval`/`exec`/shell hooks from analyzed files. *(Only FlagLens's own trusted regression suite runs in the workflow test step.)*
- **Untrusted Pull Requests**: The workflow sets minimal `permissions: contents: read`, triggers only on `push` / `pull_request` / `workflow_dispatch` (never `pull_request_target`), and avoids exposing repository secrets.
- **Static Limitations**: Heuristic scores (0–100) do not guarantee runtime safety or failure; unsupported SDK checks (e.g. `os.getenv`), inheritance/`super()`, dynamic dispatch (`getattr`), and $k \ge 3$ multi-flag interactions are surfaced via warnings/limitations rather than runtime proof.
