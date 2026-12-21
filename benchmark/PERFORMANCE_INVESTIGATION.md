# FlagLens Read-Only Performance Investigation

**Objective**: Identify and quantify performance and memory bottlenecks in FlagLens's static analysis pipeline using `cProfile` and Windows working-set measurements across three pinned real-world Python repositories, without modifying analyzer code, risk-scoring logic, dependencies, or historical benchmarks.

---

## 1. Environment & Frozen Git Commit

- **FlagLens Git Commit SHA**: `9046af561713e76789e2500bb2f58e2eec2d7b5f` (`Add Read the Docs feature flag recognition`)
- **Analyzer / Code Modification State**: Unmodified (`0` source, test, API, or scoring changes).
- **Operating System & Python**: `Windows-11-10.0.26300-SP0`, `Python 3.14.7` (`64 bit (AMD64)`)
- **Dependencies**: `fastapi==0.168.1`, `networkx==3.7`, `pydantic==2.14.4`, `pytest==9.2.0`, `uvicorn==0.57.0`, `httpx==0.29.0`, `python-multipart==0.0.36`
- **Pinned External Repositories Evaluated (Static AST Only, Never Imported or Executed)**:
  - `hypothesis/h` (`30ef997a35b1570748e4b015cecba707727a1f15`, `931` `.py` files, `929` scanned, `110,931` lines)
  - `mozilla/kitsune` (`b17e2457a9e6e875f7524dbd0605a2880a3b7a23`, `1,130` `.py` files, `1,130` scanned, `193,122` lines)
  - `readthedocs/readthedocs.org` (`6bf287910ec97e59e3afed4451555150bd8c28c1`, `996` `.py` files, `996` scanned, `147,912` lines)

---

## 2. Profiling Methodology & Unprofiled vs. Profiled Distinction

Each repository was executed sequentially in an isolated Python subprocess running FlagLens's 4-stage static analysis flow (mirroring [`ProjectManager.analyze_project`](../backend/app/projects/manager.py#L205-L231)):
1. `discover_flags_with_diagnostics(repo_dir)`
2. `collect_unsupported_constructs(repo_dir)`
3. `build_graph(repo_dir, skip_syntax_errors=True)` + `save_graph(...)`
4. `detect_risks(repo_dir, graph_path=..., skip_syntax_errors=True, warnings=...)`

**Important Measurement Distinction**:
- **Unprofiled timings** come from isolated non-profiled runs (`task-1776`) on the identical frozen commit `9046af5`.
- **Profiled (`cProfile`) timings** (`task-1817`) carry **`4.29x–5.18x` Python call-tracing overhead** because every AST node/visitor call (`20M–166M` calls per repository) is intercepted by `cProfile`. Cumulative seconds (`cumtime_s`) and self seconds (`tottime_s`) from `cProfile` are valid for **proportional hotspot attribution and exact call-count verification (`ncalls`)**, not as production wall-clock latency.

---

## 3. Per-Repository Runtime, Memory & Graph Measurements

| Repository | Unprofiled Total (ms) | Profiled Total (ms) | Profiled Stage Breakdown (`Disc / Unsup / Graph / Risk` ms) | Peak RSS (Unprofiled / Profiled) | Graph (`Nodes / Edges / Shared Vars`) | Flags / Pairs |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: |
| **`hypothesis/h`** | `23,002.32` | `98,651.17` | `21,752.85 / 6,408.02 / 28,194.99 / 42,287.17` | `280.73 MB` / `280.04 MB` | `7,599 / 9,233 / 849` | `10` / `45` |
| **`mozilla/kitsune`** | `56,854.69` | `294,677.69` | `54,737.68 / 14,111.91 / 68,317.83 / 157,501.62` | `606.83 MB` / `606.16 MB` | `9,981 / 16,897 / 3,140` | `13` / `78` |
| **`readthedocs.org`** | `36,978.52` | `170,976.34` | `32,226.75 / 8,429.87 / 47,552.45 / 82,758.37` | `379.06 MB` / `377.64 MB` | `6,412 / 7,961 / 1,688` | `18` / `153` |

*Unprofiled stage shares across all three repositories consistently place `risk_detection` at `47.0%–50.5%` and `dependency_graph` at `26.2%–30.8%` (~`77%–78%` combined).*

---

## 4. Top Five Most Expensive FlagLens Functions (`cProfile` Evidence)

Ranked by cumulative execution time (`cumtime_s`) across FlagLens's application functions (excluding generic stdlib/builtin dispatcher frames `ast.walk`, `ast.iter_child_nodes`, `ast.NodeVisitor.visit`, `ast.iter_fields`, `collections.deque.extend`, `isinstance`, and `getattr`, which are driven by the FlagLens callers below):

| Rank | Function (Location) | `hypothesis/h` (`ncalls` / `cumtime`) | `mozilla/kitsune` (`ncalls` / `cumtime`) | `readthedocs.org` (`ncalls` / `cumtime`) | Why It Dominates |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **1** | `discover_flags_with_diagnostics` ([scanner.py:45](../backend/app/discovery/scanner.py#L45)) | `3` / `63.69s` (`64.6%`) | `3` / `171.84s` (`58.3%`) | `3` / `99.81s` (`58.4%`) | Executed **3 full times** per pipeline run (directly, inside `build_graph`, and inside `detect_risks`). |
| **2** | `detect_risks` ([detector.py:137](../backend/app/risk/detector.py#L137)) | `1` / `42.24s` (`42.8%`) | `1` / `157.31s` (`53.4%`) | `1` / `82.56s` (`48.3%`) | Triggers Discovery #3 (`_extract_flags`), AST parse #5 (`_parse_python_files`), whole-repo `_analyze_functions`, and $O(P \times N)$ orchestrator graph BFS. |
| **3** | `build_graph` ([analyzer.py:30](../backend/app/dependencies/analyzer.py#L30)) | `1` / `28.05s` (`28.4%`) | `1` / `67.99s` (`23.1%`) | `1` / `47.33s` (`27.7%`) | Triggers Discovery #2 (`_add_flag_edges`), AST parse #3 (`_parse_python_files`), and full-repo node/edge construction (`6,412–9,981` nodes). |
| **4** | `_find_common_orchestrators` / `_evaluate_pair` ([detector.py:2292](../backend/app/risk/detector.py#L2292)) | `45` / `9.54s` (`9.7%`) | `78` / `59.83s` (`20.3%`) | `153` / `34.68s` (`20.3%`) | Accounts for `99.8%` of `_evaluate_pair` runtime; scans all graph nodes per pair and calls `_earliest_call_line` $\rightarrow$ `nx.descendants` millions of times. |
| **5** | `collect_waffle_bindings` ([scanner.py:381](../backend/app/discovery/scanner.py#L381)) *(+ `collect_file_feature_bindings`)* | `9,290` / `22.44s` (`22.7%`) *(+`6,503` / `15.43s`)* | `11,300` / `59.81s` (`20.3%`) *(+`7,910` / `41.95s`)* | `9,960` / `34.24s` (`20.0%`) *(+`6,972` / `24.19s`)* | Runs **`10x`** per file (`Waffle`) and **`7x`** per file (`Feature`), each running full `ast.walk(tree)` (`11.8M–20.0M` `ast.walk` calls on `readthedocs`/`kitsune`). |

---

## 5. Evidence of Repeated & Unnecessary Work (Hypothesis Verification)

| Bottleneck Hypothesis | Status | Measured `cProfile` Evidence |
| :--- | :---: | :--- |
| **1. Repeated `ast.parse` of identical files** | **CONFIRMED** | Every file is read and parsed **`6x`** (`5,574` calls on `929` files in `h`; `6,780` on `1,130` in `kitsune`; `5,976` on `996` in `readthedocs`). Passes occur in: (1) Stage 1 `discover_flags_with_diagnostics`, (2) `collect_unsupported_constructs`, (3) `build_graph`, (4) `build_graph -> _add_flag_edges`, (5) `detect_risks`, (6) `detect_risks -> _extract_flags`. Combined parse + I/O (`_parse_python_files*`): `13.52s` (`h`), `32.91s` (`kitsune`), `20.18s` (`readthedocs`). |
| **2. Repeated `discover_flags_with_diagnostics` & `10x`/`7x` binding walks** | **CONFIRMED (Largest Scanner Waste)** | `discover_flags_with_diagnostics` executes **3 times**. Furthermore, per run across $F$ files, `collect_waffle_bindings` runs **$10 \times F$** (`3x` in `_collect_flag_names`, `3x` in `_FlagCheckVisitor.visit_Module` because bindings aren't passed to `_FlagCheckVisitor`, `3x` in `_detect_unsupported_patterns`, `1x` in `detector._analyze_functions`) and `collect_file_feature_bindings` runs **$7 \times F$**. Each call runs a full `ast.walk(tree)`. |
| **3. Expensive repeated graph traversals (`nx.descendants`)** | **CONFIRMED (Largest Detector Waste)** | Initial flag reachability (`_compute_flag_reachability`) takes only **`0.015s–0.045s`**. However, `_find_common_orchestrators` runs `_earliest_call_line` **`1,378,728` times** (`kitsune`) and **`1,651,788` times** (`readthedocs`), invoking `nx.descendants(graph, callee)` **`1,585,428` times** (`9,025,140` `bfs_edges` calls = `43.39s`) on `kitsune` and **`887,332` times** (`3,174,954` `bfs_edges` calls = `18.23s`) on `readthedocs`. It runs even on pairs that never meet in any orchestrator (`78` pairs in `kitsune`, `153` in `readthedocs`). |
| **4. Unnecessary processing of unrelated files/callables in `detect_risks`** | **CONFIRMED (Moderate)** | `_analyze_functions` inspects every callable in the repository (`6,663` in `h`; `8,842` in `kitsune`; `5,399` in `readthedocs`), taking `6.79s` (`6.9%`), `20.53s` (`7.0%`), and `11.28s` (`6.6%`) under `cProfile` even when callables have no static path to any flag. |
| **5. Expensive shared-variable computation (`_find_shared_variables`)** | **REFUTED AS PRIMARY BOTTLENECK** | `_find_shared_variables` takes only **`2.26s` (`2.3%`)** on `h`, **`5.17s` (`1.75%`)** on `kitsune`, and **`2.89s` (`1.69%`)** on `readthedocs`. `_add_call_edges` likewise takes only `2.19s / 5.02s / 3.62s` (`1.7%–2.2%`). |

---

## 6. Memory Usage Summary

- **Measured Peak Process RSS**: `280.73 MB` (`hypothesis/h`, `110.9k` LOC), `379.06 MB` (`readthedocs.org`, `147.9k` LOC), and `606.83 MB` (`mozilla/kitsune`, `193.1k` LOC).
- **Primary Memory Drivers**:
  1. `parsed_files = _parse_python_files(...)` materializes all `929–1,130` `ast.Module` trees in RAM simultaneously (`list[tuple[str, ast.Module]]`), holding the entire codebase AST while building the graph (`build_graph`) and again while analyzing every callable (`detect_risks`).
  2. `nx.DiGraph` (`9,981` nodes, `16,897` edges on `kitsune`) plus `graph.graph["shared_variables"]` (`3,140` symbol entries with function lists) and `_FunctionFacts` across `8,842` callables in `kitsune` accumulate substantial Python object overhead.
  3. Re-parsing all files `6x` creates repeated temporary AST allocation churn, though garbage collection prevents peak RSS from compounding `6x` linearly.

---

## 7. Ranked Optimization Opportunities

| Rank | Optimization | Expected Speedup / Benefit | Implementation Complexity | Risk of Changing Results | Memory Impact |
| :---: | :--- | :--- | :---: | :---: | :--- |
| **1** | **Reuse per-file `WaffleBindings` & `FileFeatureBindings` inside `scanner.py`** (pass precomputed `waffle_bindings` to `_FlagCheckVisitor`, cache per file between `_collect_flag_names`, `_FlagCheckVisitor`, and `_detect_unsupported_patterns`) | **High** (`~20%–30%` total profiled reduction; cuts `10x`/`7x` `ast.walk` binding scans to `1x–2x`) | **Very Low** (~15 lines inside `scanner.py`) | **None** (exact same immutable binding objects, same traversal order) | Neutral (`+~0.1 MB` temporary dict) |
| **2** | **Cache `nx.descendants(graph, callee)` / precompute per-flag ancestor sets inside `detect_risks`** (`_find_common_orchestrators` & `_earliest_call_line`) | **High** (`~20%–35%` of unprofiled `detect_risks` time; replaces `1.58M` BFS traversals with at most $\le V$ traversals total, eliminating quadratic pair growth) | **Low** (~15–25 lines in `detector.py`) | **Very Low** (`graph` is read-only inside `_find_common_orchestrators`; mathematically identical reachability sets) | Small (`~1–5 MB` temporary set cache) |
| **3** | **Share single parsed AST list & discovery result across Stages 1–4** (`manager.py`, `analyzer.py`, `detector.py` accept optional precomputed `parsed_files` & `usages`, preserving defaults when omitted) | **Very High** (eliminates `5` of `6` `ast.parse` passes and `2` of `3` `discover_flags_with_diagnostics` passes — saving `>50%` of redundant discovery/I/O work) | **Low–Moderate** (plumbing optional parameters cleanly without breaking public APIs) | **Low** (must preserve `skip_syntax_errors` parity between `discover_flags` and `discover_flags_with_diagnostics`) | Neutral to Slight Improvement (avoids `6x` AST allocation churn; ASTs can be released after `_analyze_functions`) |
| **4** | **Consolidate `collect_waffle_bindings`, `collect_file_feature_bindings`, `_collect_flag_names`, and `_detect_unsupported_patterns` into fewer AST passes** | **Moderate–High** (cuts remaining redundant `ast.walk` / `_iter_nodes_with_param_scopes` calls in `scanner.py`) | **Moderate** (unifying visitor passes while preserving exact flag definition ordering) | **Low–Moderate** (definition order affects sorted `FlagUsage` / `flag_order`; requires regression verification) | Neutral |
| **5** | **Early-exit / filter `_analyze_functions` on zero-flag or flag-unreachable callables** | **Moderate** (saves `~7%` profiled `detect_risks` time on `h`/`kitsune`/`readthedocs`, and skips full graph/risk AST work when `<2` flags exist) | **Moderate–High** (graph call edges still determine reachability, so call indexing cannot simply be skipped arbitrarily) | **Moderate** (risks omitting `unresolved_scopes` or caller-mediated symbol/reachability interactions if filtered too aggressively) | **Positive** (avoids storing `_FunctionFacts` for dead/unflagged subtrees) |

---

## 8. Recommended Safest First Optimization

**Recommendation**: Implement **Rank #1** first (*reuse precomputed `waffle_bindings` and `feature_bindings` per file inside [`scanner.py`](../backend/app/discovery/scanner.py)*), followed immediately by **Rank #2** (*precompute/memoize `nx.descendants` reachability in [`_find_common_orchestrators`](../backend/app/risk/detector.py#L2292)*).

Why **Rank #1** is the safest starting point:
- It touches **only** [`scanner.py`](../backend/app/discovery/scanner.py), requires no API signature changes across [`manager.py`](../backend/app/projects/manager.py), [`analyzer.py`](../backend/app/dependencies/analyzer.py), or [`detector.py`](../backend/app/risk/detector.py), and preserves AST traversal order (`_collect_flag_names` BFS order) and all scoring/risk outputs identically.
- Notice `discover_flags_with_diagnostics` ALREADY computes `feature_bindings` per file and passes it to `_FlagCheckVisitor` and `_detect_unsupported_patterns`, yet omits caching `waffle_bindings` across `_collect_flag_names`, `_FlagCheckVisitor.visit_Module`, and `_detect_unsupported_patterns`—causing `collect_waffle_bindings` alone to run `11,300` times across `1,130` files in `kitsune`. Passing a per-file binding map cleanly eliminates that redundant `ast.walk` multiplier with zero semantic risk.

---

## 9. Measurement Limitations

- `cProfile` distorts short pure-Python functions (`ast.walk`, `isinstance`, `iter_child_nodes`) more than C/I/O operations (`builtins.compile`, `_io.open`), which is why unprofiled timings (`task-1776`) and profiled timings (`task-1817`) are reported separately.
- Subprocess peak RSS (`GetProcessMemoryInfo.PeakWorkingSetSize`) captures whole-interpreter high-water mark (including CPython interpreter, NetworkX, Pydantic/FastAPI imports, and AST trees), rather than per-function heap allocations (`tracemalloc` was not enabled concurrently to avoid adding another ~2–3x slowdown on top of `cProfile`).
- All three external repositories have `HIGH=0, MEDIUM=0` pairs (`45–153` `LOW` pairs); repositories with dense `HIGH`-risk shared-state graphs and large `_SymbolEvent` cross-products per pair were not stressed in this external sample.
- Single Windows 11 host (`Python 3.14.7`) measurements reflect local filesystem caching (`OS` page cache) across sequential runs.
