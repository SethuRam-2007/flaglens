# FlagLens: AST Parsing & Discovery Reuse Design (`AST_REUSE_DESIGN`)

**Scope & Constraints**: Read-only architectural design study based on source inspection of the FlagLens backend and existing profiling measurements recorded in [`benchmark/PERFORMANCE_INVESTIGATION.md`](./PERFORMANCE_INVESTIGATION.md). No source files, risk-scoring logic, or historical benchmarks were modified.

---

## 1. Current Parsing & Orchestration Architecture

### 1.1 Every `ast.parse(...)` Call Site in `backend/app/`

Across the production backend package (`backend/app/`), target-repository Python parsing happens in **four separate helpers** spread across three modules, plus one unrelated post-generation syntax check:

| Module & Line | Function | Reader Behavior (`SyntaxError` / I/O) | Security & Path Filtering | Consumers |
| :--- | :--- | :--- | :--- | :--- |
| [`scanner.py:249`](../backend/app/discovery/scanner.py#L249) | `_parse_python_files_safe(source_dir, unreadable_files=None)` | Catches `(PermissionError, OSError, UnicodeDecodeError)` and `SyntaxError`; records diagnostics & sums `total_lines`. | Skips `__pycache__`, symlinks (`path.is_symlink()`), non-files, paths outside `source_dir.resolve()`. | `discover_flags_with_diagnostics` (`scanner.py:56`) |
| [`scanner.py:273`](../backend/app/discovery/scanner.py#L273) | `_parse_python_files(source_dir)` | **Strict**: lets `OSError`/`UnicodeDecodeError` propagate; wraps and re-raises `SyntaxError`. | Skips `__pycache__`, symlinks, non-files, paths outside `source_dir.resolve()`. | `discover_flags` (`scanner.py:154`) |
| [`analyzer.py:139`](../backend/app/dependencies/analyzer.py#L139) | `_parse_python_files(source_dir, skip_syntax_errors=False)` | Conditional: catches `(PermissionError, OSError, UnicodeDecodeError, SyntaxError)` iff `skip_syntax_errors=True`. | Skips `__pycache__`, symlinks, non-files, paths outside `source_dir.resolve()`. | `build_graph` (`analyzer.py:36`), `collect_unsupported_constructs` (`analyzer.py:495`, always `True`) |
| [`detector.py:352`](../backend/app/risk/detector.py#L352) | `_parse_python_files(source_dir, skip_syntax_errors=False)` | Conditional: catches `(PermissionError, OSError, UnicodeDecodeError, SyntaxError)` iff `skip_syntax_errors=True`. | Skips `__pycache__`, symlinks, non-files, paths outside `source_dir.resolve()`. | `detect_risks` (`detector.py:152`), `evaluate_benchmark._compute_baseline_overlap` (`evaluate_benchmark.py:115`) |
| [`generator.py:419`](../backend/app/testgen/generator.py#L419) | `_validate_generated_source` *(non-scan)* | Validates generated pytest module syntax from an in-memory string. | Not part of target repository parsing. | Test generation only (`sample_app`) |

### 1.2 Every Pipeline Entry Point & Nested Re-Invocation

A standard full-pipeline run executes **4 top-level calls**, which internally expand into **6 full `ast.parse` sweeps** and **3 full flag-discovery runs** over every `.py` file in `source_dir`:

```mermaid
flowchart TD
    O["Orchestrator: manager.analyze_project / flaglens_ci.run_ci_analysis"]
    O --> S1["1. discover_flags_with_diagnostics(source_dir)"]
    S1 --> P1["AST Sweep #1: scanner._parse_python_files_safe"]
    O --> S2["2. collect_unsupported_constructs(source_dir)"]
    S2 --> P2["AST Sweep #2: analyzer._parse_python_files(skip=True)"]
    O --> S3["3. build_graph(source_dir, skip_syntax_errors=...)"]
    S3 --> P3["AST Sweep #3: analyzer._parse_python_files"]
    S3 --> S3F["_add_flag_edges -> discover_flags* (Discovery #2)"]
    S3F --> P4["AST Sweep #4: scanner._parse_python_files*"]
    O --> S4["4. detect_risks(source_dir, graph_path=..., skip_syntax_errors=...)"]
    S4 --> P5["AST Sweep #5: detector._parse_python_files"]
    S4 --> S4F["_extract_flags -> discover_flags* (Discovery #3)"]
    S4F --> P6["AST Sweep #6: scanner._parse_python_files*"]
```

Verified orchestration and evaluation call sites:

1. **Web API Full Analysis** — [`ProjectManager.analyze_project`](../backend/app/projects/manager.py#L184-L270) (invoked by `POST /analyze` in [`main.py:194`](../backend/app/api/main.py#L194)):
   - Calls `discover_flags_with_diagnostics(source_dir)` (`manager.py:205`) $\rightarrow$ **AST #1, Discovery #1**
   - Calls `collect_unsupported_constructs(source_dir)` (`manager.py:206`) $\rightarrow$ **AST #2**
   - Calls `build_graph(source_dir, skip_syntax_errors=is_uploaded)` (`manager.py:208`) $\rightarrow$ **AST #3**, plus nested `_add_flag_edges` (`analyzer.py:42, 225-230`) $\rightarrow$ **AST #4, Discovery #2**
   - Calls `detect_risks(source_dir, graph_path=graph_path, skip_syntax_errors=is_uploaded, ...)` (`manager.py:225`) $\rightarrow$ **AST #5**, plus nested `_extract_flags` (`detector.py:153, 366-371`) $\rightarrow$ **AST #6, Discovery #3**
   - Also performs an extra `source_dir.rglob("*.py")` filesystem walk at `manager.py:265-269` solely to compute `project_size_bytes`.
2. **CI CLI Analysis** — [`run_ci_analysis`](../backend/flaglens_ci.py#L154-L202):
   - Identical 4-stage sequence (`flaglens_ci.py:178, 179, 181, 189`), always passing `skip_syntax_errors=True` $\rightarrow$ **6 `ast.parse` sweeps, 3 discovery passes**.
3. **Standalone & Lazy Endpoint Fallbacks**:
   - `GET /flags` $\rightarrow$ `manager.get_flags_payload` (`manager.py:350`) calls `discover_flags_with_diagnostics(source_dir)` (`sample_app` cache miss only; uploaded projects require `flags.json`).
   - `GET /graph` $\rightarrow$ `manager.get_graph_payload` (`manager.py:379`) calls `build_graph(source_dir)` on `sample_app` cache miss (**2 AST passes**).
   - `GET /risks` / `POST /generate-tests` $\rightarrow$ `manager.get_risks_payload` (`manager.py:393`) and `main.py:242` call `detect_risks` on cache miss (**2 AST passes** when `graph.json` exists, **4 AST passes** if `graph.json` is absent).
4. **Benchmark Evaluation Scripts**:
   - [`evaluate_benchmark.py:161-164`](../backend/evaluate_benchmark.py#L161-L164) and [`evaluate_v6.py:57-59`](../backend/evaluate_v6.py#L57-L59) call `detect_risks(project_dir)` **without** `graph_path`, triggering `_load_or_build_graph` $\rightarrow$ `build_graph` inside `detect_risks` (`detector.py:320`), resulting in **8 AST sweeps** for FlagLens itself (plus **4 additional sweeps** inside `_compute_baseline_overlap` at `evaluate_benchmark.py:114-116`).

---

## 2. Repeated-Work Evidence & Downstream Mutation Analysis

### 2.1 Measured Repeated Operations (Observed in Source & [`PERFORMANCE_INVESTIGATION.md`](./PERFORMANCE_INVESTIGATION.md))

The profiling study on frozen commit `9046af5` documented the following measured costs across 3 real-world Python repositories (`hypothesis/h`: `929` scanned files / `110,931` lines; `mozilla/kitsune`: `1,130` files / `193,122` lines; `readthedocs.org`: `996` files / `147,912` lines):

| Repeated Operation | Observed Multiplier | Profiled `cProfile` Measurement *(with ~4.29x–5.18x call overhead)* | Files / Lines Involved |
| :--- | :---: | :--- | :--- |
| **File I/O + `ast.parse(...)`** (`_parse_python_files*`) | **6x** (`8x–12x` in benchmarks) | `5,574` calls / `13.52s` (`h`), `6,780` calls / `32.91s` (`kitsune`), `5,976` calls / `20.18s` (`readthedocs.org`) | All `.py` files under `source_dir` |
| **Full `discover_flags_with_diagnostics` execution** | **3x** per pipeline run | `63.69s` (`h`), `171.84s` (`kitsune`), `99.81s` (`readthedocs.org`) *(pre-`scanner.py` binding-reuse measurement)* | `scanner.py:45`, `analyzer.py:228`, `detector.py:369` |
| **Standalone `collect_unsupported_constructs` scan** | **1x** separate full parse + `2x ast.walk` per file | `6.41s` (`h`), `14.11s` (`kitsune`), `8.43s` (`readthedocs.org`) | `analyzer.py:492-531` |
| **Per-file / per-project metadata re-derivation** | **2x–4x** across modules | `build_feature_registry` runs 3x in discovery + 1x in `detector._analyze_functions` (`detector.py:500`); `collect_waffle_bindings` & `collect_file_feature_bindings` run in `scanner.py` and again in `detector.py:504-505`; `_index_classes` runs in `analyzer.py:261`, `analyzer.py:343`, and `detector.py:491`; `_module_level_names`, `_class_aliases`, and `_module_aliases` run in both `analyzer.py` and `detector.py`. | `scanner.py`, `analyzer.py`, `detector.py` |

*Unprofiled baseline runtimes (commit `9046af5`, pre-`scanner.py` / pre-`detector.py` optimizations): `hypothesis/h` = `23,002.32 ms` (Peak RSS `280.73 MB`), `mozilla/kitsune` = `56,854.69 ms` (`606.83 MB`), `readthedocs.org` = `36,978.52 ms` (`379.06 MB`).*

### 2.2 Duplicated Intermediate Structures & Memory Retention

Currently, each stage materializes all parsed ASTs simultaneously in memory:
- `parsed_files: list[tuple[str, ast.Module]]` holds every parsed `ast.Module` for all `929–1,130` files concurrently inside `scanner`, `analyzer`, and `detector` until that function returns (`280.73–606.83 MB` peak interpreter RSS across the 3 external repositories).
- Because `build_graph` calls `discover_flags*` *while already holding* its own `parsed_files`, and `detect_risks` calls `_extract_flags -> discover_flags*` *while already holding* its own `parsed_files`, **two full-repo lists of `ast.Module` trees coexist in RAM transiently** during both `build_graph` and `detect_risks`!
- Furthermore, `detect_risks` receives `graph_path` as a JSON file path from `manager.py` and `flaglens_ci.py`, writes `graph.json`, and immediately re-deserializes it via `_graph_from_dict(json.loads(...))` (`detector.py:318-319`), discarding the live `nx.DiGraph` that the orchestrator already built in memory.

### 2.3 AST Immutability Verification

A repository-wide search across `backend/app/` for AST-mutating APIs (`ast.NodeTransformer`, `ast.fix_missing_locations`, `ast.increment_lineno`, `ast.copy_location`, `.parent`, and `setattr(`) returned **zero matches**. Inspection of all AST visitors (`_FlagCheckVisitor`, `_CallVisitor`, `_FunctionBodyAnalyzer`, `collect_unsupported_constructs`, binding collectors, and alias collectors) confirms every stage treats `ast.Module` nodes strictly read-only. Reusing parsed `ast.Module` objects within a single analysis run cannot corrupt downstream visitors.

---

## 3. Subtle Semantic Contracts That Must Be Preserved

Inspecting the four `_parse_python_files*` implementations revealed subtle behavioral differences that an AST reuse layer must not accidentally alter:

1. **`skip_syntax_errors` & Unreadable-File Semantics (`manager.py:205-231` vs. `scanner.py:56, 154`)**:
   - `discover_flags_with_diagnostics` and `collect_unsupported_constructs` **always** skip unreadable files (`PermissionError`, `OSError`, `UnicodeDecodeError`) and `SyntaxError`, logging them in `DiscoveryDiagnostics`.
   - `build_graph(source_dir, skip_syntax_errors=False)` and `detect_risks(source_dir, ..., skip_syntax_errors=False)` **raise** on syntax or read errors—and their internal `_add_flag_edges` / `_extract_flags` switch between `discover_flags` (raises) and `discover_flags_with_diagnostics` (skips) based on `skip_syntax_errors`.
   - Note that in `manager.py:208, 228`, `is_uploaded` is `False` for `sample_app` (`skip_syntax_errors=False`) and `True` for uploaded projects (`skip_syntax_errors=True`). Any shared parse cache must record encountered syntax/read failures on the snapshot so a strict consumer (`skip_syntax_errors=False`) raises cleanly if any file failed, rather than silently returning partial data.
2. **Symlink & Root-Containment Boundary**:
   - All four parsers filter out `__pycache__`, `path.is_symlink()`, non-files, and `not path.resolve().is_relative_to(source_dir.resolve())`. A shared snapshot builder must preserve this exact security check once per file.
3. **Usage Sort Order Difference (`scanner.py:101-108` vs. `184-191`)**:
   - `discover_flags_with_diagnostics` sorts `FlagUsage` by `(definition_order, file_name, function_name, line_number or 0)`.
   - `discover_flags` sorts by `(definition_order, file_name, function_name)` without explicit `line_number` (relying on Timsort stability over visitor order). Keeping `usages` sorted identically when returning cached diagnostics-derived vs. strict usages must be verified by parity tests.
4. **Graph Serialization Normalization (`analyzer.graph_to_dict` vs. live `nx.DiGraph`)**:
   - When `graph_path` is passed to `detect_risks`, `_load_or_build_graph` loads `graph.json` via `_graph_from_dict`. Passing an in-memory `nx.DiGraph` directly preserves nodes, edges, and `graph.graph["shared_variables"]`; only `Report.source_graph` (`"in-memory"` vs. `graph.json` path string) changes unless an optional label/graph parameter is kept explicit.

---

## 4. Candidate Reuse Designs & Trade-Off Comparison

### Option A (Recommended): Request-Scoped `AnalysisContext` / Optional Precomputed Injection
Create a lightweight, strictly request-scoped (ephemeral, non-global) dataclass in a shared helper (e.g., `app/discovery/context.py` or `app/projects/context.py`):

- **`ParsedProject`**: holds `source_dir: Path`, `parsed_files: tuple[tuple[str, ast.Module], ...]`, `syntax_errors`, `unreadable_files`, `total_lines`, and `total_py_bytes`.
- **`DiscoverySnapshot`** *(optional extension)*: holds `usages`, `diagnostics`, `feature_registry`, `waffle_bindings_by_file`, and `feature_bindings_by_file`.
- **Backward-Compatible API**: Add optional keyword arguments (defaulting to `None`) to `discover_flags_with_diagnostics(..., parsed_project=None)`, `collect_unsupported_constructs(..., parsed_project=None)`, `build_graph(..., parsed_project=None, discovery_result=None)`, and `detect_risks(..., parsed_project=None, discovery_result=None, precomputed_graph=None)`.
- **Orchestrator Lifetime**: `ProjectManager.analyze_project` and `run_ci_analysis` parse each `.py` file **once** at entry, thread `parsed_project` and `discovery_result` through Stages 1–4, compute `project_size_bytes` from the same file scan, and drop `parsed_project` (and its `ast.Module` references) immediately after `detect_risks` returns—before `generate_explanations` or response serialization.

### Option B (Minimal Incremental Step): Stage-Output Reuse Only (Zero AST Threading)
Pass already-computed `usages` into `build_graph` and `detect_risks` so `_add_flag_edges` and `_extract_flags` do not re-invoke `discover_flags*`, without sharing `parsed_files` across `scanner`, `analyzer`, and `detector`.
- Reduces `ast.parse` from `6x` to `4x` and discovery walks from `3x` to `1x`, but still parses every file 4 separate times (`scanner`, `collect_unsupported_constructs`, `build_graph`, `detect_risks`) and recomputes `feature_registry` and bindings in `detector._analyze_functions`.

### Option C (Not Recommended): Process-Global or Disk-MTime AST Cache
Cache `parsed_files` in a module-level LRU dictionary keyed by `(source_dir, mtime)`.
- **Rejected**: creates cross-project state risk between uploaded workspaces, risks serving stale ASTs if workspace files change within filesystem timestamp granularity, and pins hundreds of megabytes of `ast.Module` graphs in worker RAM across idle API requests.

### Design Ranking Summary

| Design | Expected Runtime Benefit *(Predicted)* | Peak Memory Impact | Implementation Complexity | Risk of Changing Analysis | Required Testing |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **1. Option A — Scoped `ParsedProject` + Discovery/Binding Reuse** | **Highest**: eliminates **5 of 6** `ast.parse` + file I/O sweeps, **2 of 3** discovery passes, and redundant binding/registry scans in `detector`. | **Positive (Lower Peak)**: eliminates transient dual `ast.Module` lists inside `build_graph` & `detect_risks`; zero retention after request completes. | **Low–Moderate** (~80–120 lines across orchestrators + optional kwargs). | **Low** (zero AST mutations observed; must preserve strict `skip_syntax_errors` parity). | Full parity + strict-mode error tests + `ast.parse` count (`1x/file`) assertion. |
| **2. Option B — Stage-Output Reuse (`usages` only)** | **Moderate–High**: eliminates **2 of 6** `ast.parse` sweeps and **2 of 3** discovery passes. | **Slight improvement**: avoids nested `scanner` parse inside `build_graph`/`detect_risks`. | **Low** (~30–50 lines). | **Very Low** (no AST object sharing across modules). | Output parity + `skip_syntax_errors` tests. |
| **3. Option C — Global Cross-Request Cache** | Similar per-run speed on warm cache only. | **Negative**: pins `ast.Module` trees in long-lived server RSS. | **Moderate–High** (eviction + invalidation + isolation). | **High** (stale reads, isolation bugs). | Concurrency, eviction, isolation tests. |

---

## 5. Performance Estimate: Measured Costs vs. Predicted Savings

> **Important Distinction**: Measured numbers below come from [`benchmark/PERFORMANCE_INVESTIGATION.md`](./PERFORMANCE_INVESTIGATION.md) (`9046af5`, using `cProfile` at `4.29x–5.18x` instrumentation overhead and prior to subsequent `scanner.py` / `detector.py` improvements). All projected savings are **predictions** requiring controlled unprofiled A/B verification after implementation.

- **Measured Cost of Repeated AST Parsing (`cProfile`)**:
  - `_parse_python_files*` alone (`6x` sweeps total) accounted for **`13.52s`** (`h`), **`32.91s`** (`kitsune`), and **`20.18s`** (`readthedocs.org`) under `cProfile`. Because `ast.parse` (`builtins.compile` in C) and file I/O are *less* inflated by Python call-tracing than pure-Python `ast.walk`, parsing and disk I/O typically represent an even larger share of **unprofiled** wall time (~`15%–25%` estimated from unprofiled vs. C-call behavior).
  - Full `discover_flags_with_diagnostics` (`3x` executions) plus `collect_unsupported_constructs` (`1x` standalone AST sweep) accounted for **`~49.2s`** (`2/3` of `63.69s` + `6.41s`) on `h`, **`~128.7s`** (`2/3` of `171.84s` + `14.11s`) on `kitsune`, and **`~75.0s`** (`2/3` of `99.81s` + `8.43s`) on `readthedocs.org` in profiled time before `scanner.py` binding reuse.
- **Predicted Savings Under Option A**:
  - **AST Parsing & File I/O**: Cuts `ast.parse` calls and full-tree file reads by **`~83.3%`** (`6x` $\rightarrow$ `1x` in API/CI analysis, and `8x–12x` $\rightarrow$ `1x` in benchmark runners that share the context).
  - **Repeated Discovery & Binding Walks**: Cuts redundant `discover_flags*` execution by **`~66.7%`** (`3x` $\rightarrow$ `1x`) and eliminates the `4th` recomputation of `feature_registry`, `waffle_bindings`, and `feature_bindings` in `detector._analyze_functions` (plus optional sharing of `classes_by_file`).
  - **Net Effect**: Together with per-file binding reuse in `scanner.py` and reachability memoization in `detector.py`, Option A leaves AST parsing at the theoretical `1x`-per-file minimum while reducing transient peak RSS overhead when `build_graph` or `detect_risks` invokes discovery.

---

## 6. Recommended Implementation Plan & Required Regression Tests

### Recommended Incremental Rollout
1. Introduce an immutable `ParsedProject` dataclass (strictly scoped to one `source_dir`, recording `parsed_files`, `syntax_errors`, `unreadable_files`, `total_lines`, and `total_py_bytes`) in [`scanner.py`](../backend/app/discovery/scanner.py) or a shared `app/discovery/` helper, keeping `_parse_python_files_safe` logic as the single canonical parser + security filter.
2. Add a small helper `ensure_strict_ok(parsed_project)` that raises the first recorded `OSError`/`SyntaxError` if `skip_syntax_errors=False` is requested, preserving exact error-raising contracts of `discover_flags`, `build_graph(..., skip_syntax_errors=False)`, and `detect_risks(..., skip_syntax_errors=False)`.
3. Extend `discover_flags_with_diagnostics` (and a small wrapper returning a `DiscoveryBundle` including `feature_registry`, `waffle_bindings_by_file`, `feature_bindings_by_file`), `collect_unsupported_constructs`, `build_graph`, and `detect_risks` with optional `parsed_project=None` / `discovery_bundle=None` parameters (100% backward compatible when omitted).
4. Wire `ProjectManager.analyze_project` and `flaglens_ci.run_ci_analysis` (and benchmark evaluators if desired) to build `ParsedProject` once at start, pass it through all 4 stages, pass the resulting `DiscoveryBundle` into `build_graph` and `detect_risks`, and explicitly release references once `detect_risks` finishes.

### Required Regression Test Matrix
Before retaining any AST-reuse change, regression suites must verify:
1. **Call-Count Reduction (`<= 1x` parse per file)**: Patch `ast.parse` with `wraps=ast.parse` across a full `ProjectManager.analyze_project` and `run_ci_analysis` invocation and assert each valid `.py` file is parsed **at most once**.
2. **Full Output Parity**: Exact match of all `flags`, `usages`, `diagnostics`, `unsupported_constructs`, `graph` (`nodes`, `edges`, `shared_variables`), `risks` (scores, breakdowns, evidence lists, ordering), and `explanations` across `sample_app` and real-world repositories (`hypothesis/h`, `mozilla/kitsune`, `readthedocs.org`).
3. **Error-Mode Parity (`skip_syntax_errors=False` vs. `True`)**: Verify that a project containing a `SyntaxError` or unreadable `.py` file still succeeds gracefully in `discover_flags_with_diagnostics` / `skip_syntax_errors=True`, and still raises cleanly in `build_graph(..., skip_syntax_errors=False)` / `detect_risks(..., skip_syntax_errors=False)`.
4. **Security & Isolation Boundaries**: Verify symlinks and out-of-root paths remain excluded, uploaded projects remain isolated from `sample_app` and other uploaded projects (no global cross-request cache), and external code is never imported or executed.
5. **Backward Compatibility of Public APIs**: Calling `discover_flags(dir)`, `build_graph(dir)`, and `detect_risks(dir)` with zero optional context parameters continues to behave identically.
6. **Controlled Unprofiled A/B Benchmark**: Measure actual end-to-end runtime and Windows/Linux Peak RSS differences across alternating trials before locking in claims.
