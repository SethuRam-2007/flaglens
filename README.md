# FlagLens v2: Feature Flag Interaction Analyzer

FlagLens discovers feature flags from Python source code via static AST parsing, builds a NetworkX dependency graph across flags, functions, files, and shared state, computes explainable heuristic interaction risk scores, and generates evidence-backed explanations.

- **Trusted Bundled Demo (`sample_app`)**: Supports end-to-end static analysis plus targeted pytest generation and runtime verification.
- **Uploaded Python Projects (`.zip`)**: Analyzed strictly in **static-analysis-only mode** inside isolated per-upload workspaces (`%TEMP%/flaglens_workspaces`). Uploaded Python code is **never** imported or executed.

---

## Supported Feature-Flag Patterns

FlagLens static discovery (`backend/app/discovery/scanner.py`) recognizes:

1. **Flag Declarations**:
   - Module/function string constants where identifier matches string literal: `MY_FLAG = "MY_FLAG"`
   - Direct string literal checks: `is_enabled("MY_FLAG")`
2. **Imports & Aliases**:
   - `from flags import MY_FLAG`
   - `from flags import MY_FLAG as alias`
   - Local assignment aliases: `alias = MY_FLAG` or `alias = "MY_FLAG"`
3. **Check Call Patterns**:
   - `is_enabled(MY_FLAG)` / `is_enabled("MY_FLAG")`
   - `is_enabled(flag=MY_FLAG)`
   - `flags.is_enabled(MY_FLAG)` / `is_enabled(flags.MY_FLAG)`
4. **Non-flag Strings & Comments**:
   - Comments, docstrings, and plain string literals outside `is_enabled(...)` are ignored.

Common alternative patterns (e.g., `os.getenv(...)`, `is_feature_enabled(...)`, `feature_enabled(...)`, `flag_enabled(...)`) are reported as **unsupported pattern warnings** rather than silently inventing flags.

---

## Upload Security Safeguards (`backend/app/projects/archive.py`)

All uploaded archives are treated as untrusted input:

- **Accepted file type**: `.zip` archive containing `.py` UTF-8 text files only.
- **Size limits**: `5 MB` max compressed upload, `10 MB` max total decompressed bytes (enforced both on headers and streaming decompression to block zip bombs).
- **Entry & depth limits**: `200` max archive entries, `10` max directory depth levels.
- **Path & symlink protection**: Rejects `..` traversal, absolute Unix/Windows paths, drive letters, null bytes, and symbolic links (`S_IFLNK`).
- **Archive & binary rejections**: Rejects encrypted archives, nested archives (`.zip`, `.tar`, `.gz`, `.7z`, `.rar`, `.whl`, `.egg`, etc.), and executable/compiled/script files (`.exe`, `.dll`, `.so`, `.sh`, `.bat`, `.ps1`, `.pyc`, etc.).
- **Zero execution guarantee**: Uploaded files are stored outside application source directories and parsed solely via `ast.parse(...)`.

---

## Running Locally (Windows)

### 1. Backend (`C:\Users\aseth\OneDrive\Desktop\flaglens`)

```powershell
python -m pip install -r backend/requirements.txt
python backend/run_server.py
```

Backend runs at `http://127.0.0.1:8000`.

### 2. Frontend (`C:\Users\aseth\OneDrive\Desktop\pixel-perfect-recreation-2453`)

Ensure `.env` contains `VITE_API_BASE_URL=http://127.0.0.1:8000`, then run:

```powershell
npm install
npm run dev
```

Frontend runs at `http://localhost:8080`.

### 3. Running Automated Tests

```powershell
# Backend v1 regression + integration tests
python backend/test_discovery.py
python backend/test_dependencies.py
python backend/test_risks.py
python backend/test_explainability.py
python backend/test_integration.py

# Backend v2 upload, security, isolation, and independent evaluation tests
python backend/test_v2_upload_and_isolation.py
```

```powershell
# Frontend typecheck, unit tests, and build (in pixel-perfect-recreation-2453)
npx tsc --noEmit
npm test
npm run build
```

---

## Independent Evaluation Results (First Predictions, Unmodified Scoring)

Evaluated on two independent Python projects under `test_fixtures/` without modifying risk scoring weights:

| Project | Files / Lines | Size (B) | Flags | Pairs | Graph (Nodes / Edges) | Analysis Time | Risk Summary |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `doc_processor` | 5 / 78 | 2,369 | 4 | 6 | 14 / 15 | ~100 ms | 1 HIGH, 1 MEDIUM, 4 LOW |
| `booking_service` | 8 / 104 | 3,179 | 4 | 6 | 19 / 20 | ~152 ms | 1 HIGH, 0 MEDIUM, 5 LOW |

### Observed Findings (v2 Baseline vs v3 Branch-Aware)

| Project | Flag Pair | v2 Score | v3 Score | Ground Truth |
| --- | --- | --- | --- | --- |
| `sample_app` | `NEW_PAYMENT + NEW_ORDER_FLOW` | 90 (HIGH) | 90 (HIGH) | True Positive |
| `sample_app` | `DISCOUNT_ENGINE + NEW_PAYMENT` | 20 (LOW) | 20 (LOW) | True Negative |
| `doc_processor` | `OCR_FAST_PATH + STRICT_PII_REDACTION` | 90 (HIGH) | 90 (HIGH) | True Positive |
| `doc_processor` | `COMPRESS_ARCHIVE + OCR_FAST_PATH` | 65 (MEDIUM) | **10 (LOW)** | False Positive eliminated |
| `booking_service` | `INSTANT_HOLD_RELEASE + REQUIRE_HOLD_TOKEN` | 90 (HIGH) | 90 (HIGH) | True Positive |
| `booking_service` | `DYNAMIC_PRICING + REQUIRE_HOLD_TOKEN` | 20 (LOW) | 20 (LOW) | True Negative |

- **Why v3 Fixed the False Positive**: `detector.py` now tracks canonical `BranchContext` stacks (including `if/elif/else`, early returns, nested `if`, and compound `and` conditions), defers hoisted local variable reads (`x = doc.get("k")`) to the branch contexts that actually consume them with Boolean resolution (`_simplify_branch_contexts`), collapses flag-invariant writes, and filters branch-gated callees inside multi-flag functions.
- **Observed Unsupported Patterns / False Negatives**:
  - `booking_service`: `availability.py` defines `class CalendarAdapter` with `os.getenv("LEGACY_CALENDAR_SYNC")`; FlagLens properly flagged both the unsupported `getenv(...)` pattern and the class definition in warnings/limitations, while not modeling class methods or env-var flags in the dependency graph.

---

## Remaining Limitations

- Only `is_enabled(...)` feature-flag checks and top-level Python functions/async functions are modeled statically; class methods, decorators, dynamic dispatch (`getattr`/`eval`), and third-party flag SDKs are not resolved.
- Shared-state tracking models module-level variables and dictionary string keys (`d["k"]`, `d.get("k")`, `del d["k"]`, dict returns), not object attributes (`obj.attr`) or inter-procedural pointer aliasing.
- Compound `or` flag conditions (`is_enabled(A) or is_enabled(B)`) and loop-carried flag mutations are not modeled precisely.
- Risk scores (`0–100`) are static heuristic rankings, not proven probabilities of failure; a `LOW` score does not guarantee runtime safety.
- Uploaded projects do not run generated tests or execute runtime verification (`Runtime Verification: Not Executed`).
