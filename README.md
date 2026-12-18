# FlagLens v5: Feature Flag Interaction Analyzer & Benchmark Suite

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

# Backend v3 branch-aware & v4 class-aware risk tests
python backend/test_v3_branch_aware_risks.py
python backend/test_v4_class_aware.py

# Backend v5 independent benchmark evaluation & tests
python backend/evaluate_benchmark.py
python backend/test_v5_benchmark.py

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
  - `booking_service`: `availability.py` defines `class CalendarAdapter` with `os.getenv("LEGACY_CALENDAR_SYNC")`; FlagLens flags the unsupported `getenv(...)` pattern while modeling `CalendarAdapter`'s methods statically.

### Class-Aware OOP Evaluation (v4 Baseline vs v4 Class-Aware)

Evaluated on `test_fixtures/oop_services` (5 files, 123 lines, 3,651 B; 5 flags, 10 pairs, 28 nodes / 38 edges, ~106 ms total analysis time) plus synthetic OOP edge-case suites in `backend/test_v4_class_aware.py`:

| Pattern / Flag Pair | Before v4 Detector | After v4 Detector | Ground Truth |
| --- | --- | --- | --- |
| `DEFER_TOKEN_INIT + STRICT_SESSION_CHECK` (`CheckoutService.setup_session` / `confirm_payment` sharing `CheckoutService.session_token` via `CheckoutService.process`) | 0 (LOW) *(False Negative)* | **90 (HIGH)** | True Positive (flag-dependent init + guarded `RuntimeError`) |
| `COMPACT_RECEIPT + DEFER_TOKEN_INIT` (independent flags in same class `CheckoutService`) | 0 (LOW) | **10 (LOW)** | True Negative (same-class isolation preserved) |
| `PRIMARY_GATEWAY_V2 + BACKUP_GATEWAY_V2` (`PrimaryAdapter.execute` vs `BackupAdapter.execute`, isolated `self.token`) | 0 (LOW) | **10 (LOW)** | True Negative (same method/attr names in separate classes isolated) |
| `@classmethod` (`cls.prepare`, `cls.verify`) + `@staticmethod` (`cls.normalize`) interaction (`SKIP_CLS_SECRET + ENFORCE_CLS_SECRET`) | Not modeled | **HIGH** | True Positive |
| Intra-method disjoint `self.alpha_channel` vs `self.beta_format` (`ALPHA_ROUTE + BETA_LAYOUT`) | 40 (MEDIUM) *(False Positive via intra-fn return read)* | **LOW** | True Negative (`WRITE_READ_UNCONDITIONAL` scoped cross-function) |
| `AuditHook(BaseHook)` / `super()` / `getattr(self, ...)` in `dispatcher.py` | Flagged as unsupported | Flagged as unsupported, **0** fabricated call edges | Correctly excluded unsupported constructs |

- **Newly Supported OOP Patterns (v4)**:
  - Qualified class/instance/static/class method discovery (`ClassName.method_name`).
  - Statically resolvable method calls (`self.method()`, `cls.method()`, `ClassName.method()`, `mod.ClassName.method()`, annotated/locally instantiated `var.method()`).
  - Class-scoped instance and class attribute state tracking (`ClassName.attr`) with branch-aware reads, writes, conditional omission, deferred local reads, and exception guards.

---

## Independent Benchmark Evaluation (v5)

A reproducible evaluation framework separates the 4 development projects (`28` pairs) from 4 held-out Python benchmark projects (`benchmark/held_out/`, `58` pairs + `2` unsupported cases + `2` 3-flag cases), using unmodified v4 risk scoring rules against a function-overlap baseline:

| Split | Model | Pairs | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Avg Latency |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `dev` | **FlagLens (`MEDIUM+ >=35`)** | 28 | 4 | 0 | 24 | 0 | 1.0000 | 1.0000 | **1.0000** | 0.0000 | 29.83 ms |
| `dev` | Function-Overlap Baseline | 28 | 4 | 24 | 0 | 0 | 0.1429 | 1.0000 | 0.2500 | 1.0000 | — |
| `held_out` | **FlagLens (`MEDIUM+ >=35`)** | 58 | 6 | 5 | 46 | 1 | 0.5455 | 0.8571 | **0.6667** | 0.0980 | 16.02 ms |
| `held_out` | Function-Overlap Baseline | 58 | 7 | 51 | 0 | 0 | 0.1207 | 1.0000 | 0.2154 | 1.0000 | — |
| `combined` | **FlagLens (`MEDIUM+ >=35`)** | 86 | 10 | 5 | 70 | 1 | 0.6667 | 0.9091 | **0.7692** | 0.0667 | 22.93 ms |
| `combined` | Function-Overlap Baseline | 86 | 11 | 75 | 0 | 0 | 0.1279 | 1.0000 | 0.2268 | 1.0000 | — |

See [`benchmark/GROUND_TRUTH.md`](benchmark/GROUND_TRUTH.md) and [`benchmark/RESEARCH_REPORT.md`](benchmark/RESEARCH_REPORT.md) for confusion matrices, root-cause error analysis (nested conditional self-conflict, `if/elif` shadowing FN, defensive guards, unsupported SDK patterns, and 3-flag interactions), and threats to validity.

---

## Remaining Limitations

- Only `is_enabled(...)` feature-flag checks, top-level functions/async functions, and direct methods inside top-level classes (`self`/`cls`/`ClassName`/local-typed instances) are modeled statically.
- Inheritance / MRO resolution (`BaseClass` method lookup, `super()`), dynamic dispatch (`getattr(...)`, `eval(...)`, `exec(...)`), nested classes, decorators altering control flow, and third-party flag SDKs are not resolved statically and are reported in warnings/limitations where detected.
- Shared-state tracking scopes attributes by class (`ClassName.attr`) rather than distinguishing separate object instances of the same class (`a = Foo(); b = Foo()`), and models module-level variables and string dictionary keys (`d["k"]`, `d.get("k")`, `del d["k"]`).
- Compound `or` flag conditions (`is_enabled(A) or is_enabled(B)`) and loop-carried flag mutations are not modeled precisely.
- Risk scores (`0–100`) are static heuristic rankings, not proven probabilities of failure; a `LOW` score does not guarantee runtime safety.
- Uploaded projects do not run generated tests or execute runtime verification (`Runtime Verification: Not Executed`).
