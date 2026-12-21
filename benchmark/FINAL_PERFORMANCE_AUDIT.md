# FlagLens Final Performance & Stability Audit

**Scope**: Read-only post-optimization audit verifying correctness, external compatibility, controlled A/B runtime and memory measurements, security boundaries, benchmark integrity, and CI readiness of all accepted FlagLens performance improvements relative to `HEAD`. Zero source modifications, API additions, scoring changes, benchmark edits, or Git commits/pushes were made during this audit.

---

## 0. Recorded Audit Environment

- **Git `HEAD` Commit**: `6f3c41bf0253f258a39f73293358f0e1feecfeec` (`6f3c41b Document FlagLens performance bottlenecks`)
- **Uncommitted Source & Test Changes Evaluated**:
  - `M backend/app/discovery/scanner.py` (`+61 / -12` lines) — per-file `waffle_bindings_by_file` / `feature_bindings_by_file` reuse
  - `M backend/app/risk/detector.py` (`+31 / -7` lines) — invocation-scoped `nx.descendants` reachability memoization
  - `M backend/test_risks.py` (`+217 / -3` lines) — reachability & graph-mutation regression checks (`check_reachability_optimization_regressions`)
- **Other Uncommitted Workspace Entries**:
  - Documentation/reports: `benchmark/AST_REUSE_DESIGN.md`, `benchmark/CONTROLLED_PERFORMANCE_COMPARISON.md`, `benchmark/FINAL_PERFORMANCE_AUDIT.md`
  - Runtime test artifacts (dirty from running backend suites, excluded from commits): `data/evaluation.json`, `data/explanations.json`, `data/flags.json`, `data/generated_tests.json`, `data/risks.json`, `data/test_results.json`
- **Operating System**: `Windows-11-10.0.26300-SP0`
- **Python Version**: `3.14.7 (tags/v3.14.7:823f032, Aug  5 2026, 10:51:32) [MSC v.1944 64 bit (AMD64)]`
- **Key Installed Dependencies (`pip list --format=freeze`)**:
  - `fastapi==0.168.1`, `networkx==3.7`, `pydantic==2.14.4`, `pytest==9.2.0`, `uvicorn==0.57.0`, `httpx==0.29.0`, `python-multipart==0.0.36`, `starlette==1.10.0`, `anyio==4.16.0`, `pydantic_core==2.50.5`

---

## 1. Accepted Optimizations

1. **Per-File Feature Binding Reuse in [`backend/app/discovery/scanner.py`](../backend/app/discovery/scanner.py)** (`+61 / -12` lines):
   - Computes `waffle_bindings_by_file` (`collect_waffle_bindings`) and `feature_bindings_by_file` (`collect_file_feature_bindings`) once per file per `discover_flags` / `discover_flags_with_diagnostics` call, and passes those immutable per-file bindings into `_collect_flag_names`, `_FlagCheckVisitor`, and `_detect_unsupported_patterns`.
   - Eliminates redundant `10x`/`7x` `ast.walk(tree)` binding scans inside a single discovery pass while preserving exact import shadowing, source-file isolation, and output order.
2. **Invocation-Scoped `nx.descendants` Reachability Memoization in [`backend/app/risk/detector.py`](../backend/app/risk/detector.py)** (`+31 / -7` lines):
   - Allocates a fresh local `descendants_cache: dict[str, frozenset[str]] = {}` per `detect_risks(...)` invocation (and locally inside standalone `_find_common_orchestrators(...)` calls) and passes it through `_evaluate_pair` $\rightarrow$ `_find_common_orchestrators` $\rightarrow$ `_earliest_call_line`.
   - Avoids recomputing identical `nx.descendants(graph, callee)` traversals across $O(F^2)$ flag pairs (`-92.11%` to `-99.90%` fewer `nx.descendants` calls) while preserving exact directed graph semantics, call-order tie-breaking, and fresh evaluation across distinct graphs or post-mutation calls.

---

## 2. Rejected / Deferred Optimizations

- **Process-Global / Cross-Request Mutable Caches (Rejected)**: Explicitly rejected for ASTs, discovery bindings, and reachability sets to guarantee strict project isolation across untrusted uploads, prevent stale cache hits after graph mutations, and avoid retaining hundreds of megabytes of AST objects in server RSS between requests.
- **Cross-Stage Single-Parse AST Reuse (`AST_REUSE_DESIGN.md`) (Deferred / Not Implemented)**: Investigated and documented as a read-only architectural proposal (`Option A` in [`AST_REUSE_DESIGN.md`](./AST_REUSE_DESIGN.md)), intentionally left unimplemented to avoid architectural surface changes before auditing current gains.

---

## 3. Configured Backend Regression Suite Results

Determined configured suite count directly from `backend/test_*.py`: **19 test scripts** (matching lines `53–71` of [`.github/workflows/flaglens-ci.yml`](../.github/workflows/flaglens-ci.yml)).

All **19 / 19** suites were executed sequentially after the final code state and passed (`passed=19`, `failed=0`, `execution_errors=0`, `skipped=1 internal host check`):

| # | Test Script | Status | Host / Notes |
| :---: | :--- | :---: | :--- |
| 1 | `test_dependencies.py` | **PASS** | Graph nodes, edges, shared variables |
| 2 | `test_discovery.py` | **PASS** | Discovery, filtering, unreadable path warning skips |
| 3 | `test_explainability.py` | **PASS** | Evidence-backed explanation generation |
| 4 | `test_generator_tests.py` | **PASS** | Generated `sample_app` targeted tests |
| 5 | `test_integration.py` | **PASS** | End-to-end API pipeline (`9` routes) |
| 6 | `test_readthedocs_recognition.py` | **PASS** | `project.has_feature(Feature.X)` recognition |
| 7 | `test_request_feature_recognition.py` | **PASS** | Pyramid `request.feature(...)` recognition |
| 8 | `test_risks.py` | **PASS** | `sample_app` (`HIGH=90`, `LOW=10`) + 8 reachability/mutation checks |
| 9 | `test_v2_upload_and_isolation.py` | **PASS** | Upload rejection rules & workspace isolation |
| 10 | `test_v3_branch_aware_risks.py` | **PASS** | Branch-aware risk regression suite |
| 11 | `test_v4_class_aware.py` | **PASS** | Class/method/attribute risk regression suite |
| 12 | `test_v5_benchmark.py` | **PASS** | Historical v5 benchmark reproducibility |
| 13 | `test_v6_risk_accuracy.py` | **PASS** | Precedence, defensive guards, v5 immutability |
| 14 | `test_v7_ci.py` | **PASS** | CLI quality gate & CI workflow consistency (`19` scripts) |
| 15 | `test_v8_docker.py` | **PASS** *(1 check SKIPPED)* | Container config & runtime API smoke passed; `docker` container build/run **SKIPPED** (`Docker CLI` not installed locally on Windows) |
| 16 | `test_v8_module_scope.py` | **PASS** | `<module>` scope & unresolved scope handling |
| 17 | `test_v8_security.py` | **PASS** | Source dir lock, UNC paths, symlinks, AST test-gen safety, 5 MiB chunked 413 checks |
| 18 | `test_verification.py` | **PASS** | `4` baselines pass + `1` interaction `RuntimeError` confirmed |
| 19 | `test_waffle_recognition.py` | **PASS** | Django Waffle switch/sample/flag recognition |

---

## 4. External Compatibility & Output Equivalence Results

Evaluated statically (without importing or executing external code) against pinned clones at verified commits and compared structurally field-for-field against pre-optimization snapshots (`sample_app` + external repositories):

| Target (Verified Commit SHA) | Flags / Usages (`Coverage Note`) | Graph (`Nodes / Edges / Shared Vars`) | Pairs (`H / M / L`) | Unsupported Constructs / Warnings | Snapshot Equivalence |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`sample_app`** *(bundled)* | `4` flags / `4` usages | `24 / 34 / 10` | `6` (`1 / 0 / 5`) | `0` / `0` | **EXACT MATCH** (`6` explanations identical) |
| **`hypothesis/h`** (`30ef997a35b1570748e4b015cecba707727a1f15`) | `10` flags / `12` usages (`12/16` full, `12/15` core per [`FINAL_COMPATIBILITY_REPORT.md`](./FINAL_COMPATIBILITY_REPORT.md)) | `7,599 / 9,233 / 849` | `45` (`0 / 0 / 45`) | `196` / `2` | **EXACT MATCH** (`45` explanations identical) |
| **`mozilla/kitsune`** (`b17e2457a9e6e875f7524dbd0605a2880a3b7a23`) | `13` flags / `16` usages (`16/17` full & core) | `9,981 / 16,897 / 3,140` | `78` (`0 / 0 / 78`) | `980` / `1` | **EXACT MATCH** (`78` explanations identical) |
| **`readthedocs/readthedocs.org`** (`6bf287910ec97e59e3afed4451555150bd8c28c1`) | `18` flags / `31` usages (`31/40` full, `28/31` core) | `6,412 / 7,961 / 1,688` | `153` (`0 / 0 / 153`) | `847` / `1` | **EXACT MATCH** (`153` explanations identical) |

Programmatic diff verified identical discovered flag identities, call-site locations, dependency graphs, pair orderings, risk scores (`0–100`), full evidence lists, unsupported constructs, warnings, and explanations across every target.

---

## 5. Controlled A/B Runtime Comparisons

Because Windows laptop thermal/background CPU load drifts across separate sessions, **each optimization was evaluated with same-session alternating `A-B / B-A / A-B` unprofiled subprocess trials (`3` trials per variant per repository = `18` trials per study)**.

### Stage 1 Optimization (`HEAD 6f3c41b` vs. `scanner.py` Binding Reuse)
*(From [`CONTROLLED_PERFORMANCE_COMPARISON.md`](./CONTROLLED_PERFORMANCE_COMPARISON.md); all `18` trials succeeded)*

| Repository | Total Runtime Median (`A -> B`) | Discovery Median Change | Graph Construction Median Change | Risk Detection Median Change |
| :--- | :---: | :---: | :---: | :---: |
| **`hypothesis/h`** | `32,817.74 ms -> 27,059.34 ms` (**`-17.55%`**) | **`-27.63%`** | **`-21.55%`** | `-18.69%` |
| **`mozilla/kitsune`** | `86,485.05 ms -> 80,281.00 ms` (**`-7.17%`**) | **`-18.43%`** | **`-10.80%`** | `-2.37%` |
| **`readthedocs/readthedocs.org`** | `51,337.40 ms -> 50,757.92 ms` (**`-1.13%`**) | **`-8.12%`** | **`-10.37%`** | `+6.86%` *(noise)* |

### Stage 2 Optimization (`scanner.py` Opt Only = `A` vs. `+ detector.py` Reachability Cache = `B`)
*(Measured in isolated alternating trials with `nx.descendants` call counts verified in separate instrumented pass)*

#### Traversal Call-Count Reduction (`nx.descendants`)
- `sample_app`: `114 -> 9` (**`-92.11%`**)
- `hypothesis/h`: `234,045 -> 894` (**`-99.62%`**)
- `mozilla/kitsune`: `1,585,428 -> 1,560` (**`-99.90%`**)
- `readthedocs/readthedocs.org`: `887,332 -> 938` (**`-99.89%`**)

#### Median Runtime & Per-Stage Breakdown (`ms`, `3` trials per variant per repo)

| Repository | Variant A Median (`min–max`, `stdev`) | Variant B Median (`min–max`, `stdev`) | Median Change (`B` vs `A`) | Per-Stage Median Change (`Disc / Unsup / Graph / Risk`) |
| :--- | :--- | :--- | :---: | :--- |
| **`hypothesis/h`** | Total: `43,978.86` (`41,023.10–46,410.78`, `2,698.08`)<br>Risk: `20,130.16` (`16,902.87–21,319.18`, `2,285.20`) | Total: `37,714.40` (`37,593.62–39,097.78`, `835.75`)<br>Risk: `15,872.49` (`14,393.65–16,062.88`, `913.74`) | Total: **`-14.24%`**<br>Risk: **`-21.15%`** (`1.27x`) | `+1.13% / -3.92% / -15.44% / -21.15%` |
| **`mozilla/kitsune`** | Total: `110,390.15` (`109,262.25–113,126.61`, `1,987.19`)<br>Risk: `60,462.27` (`54,666.68–60,847.88`, `3,462.77`) | Total: `90,446.50` (`84,500.96–101,308.36`, `8,522.70`)<br>Risk: `36,197.99` (`34,965.58–41,653.89`, `3,559.47`) | Total: **`-18.07%`**<br>Risk: **`-40.13%`** (`1.67x`) | `+4.53% / +5.34% / -10.00% / -40.13%` |
| **`readthedocs.org`** | Total: `73,382.29` (`57,139.95–76,940.05`, `10,555.53`)<br>Risk: `40,888.27` (`29,357.25–41,889.05`, `6,964.34`) | Total: `51,106.55` (`50,996.96–60,042.67`, `5,191.20`)<br>Risk: `24,857.01` (`21,414.41–26,186.71`, `2,462.87`) | Total: **`-30.36%`**<br>Risk: **`-39.21%`** (`1.64x`) | `-6.62% / -8.02% / +2.05% / -39.21%` |

**Interpretation**: Every `Variant B` `risk_ms` trial was faster than every `Variant A` `risk_ms` trial across all three repositories, delivering repeatable `1.27x–1.67x` speedups in risk detection (`-21.15%`, `-40.13%`, `-39.21%`) and `-14.24%` to `-30.36%` end-to-end runtime reductions.

---

## 6. Memory Comparisons (`PeakWorkingSetSize` RSS)

| Optimization Stage | Repository | Variant A Median RSS | Variant B Median RSS | Difference |
| :--- | :--- | :---: | :---: | :---: |
| **Stage 1 (`scanner.py`)** | `hypothesis/h` | `280.60 MB` | `281.11 MB` | `+0.51 MB` (`+0.18%`) |
| **Stage 1 (`scanner.py`)** | `mozilla/kitsune` | `606.62 MB` | `607.07 MB` | `+0.45 MB` (`+0.07%`) |
| **Stage 1 (`scanner.py`)** | `readthedocs.org` | `379.31 MB` | `378.82 MB` | `-0.49 MB` (`-0.13%`) |
| **Stage 2 (`detector.py`)** | `hypothesis/h` | `285.97 MB` | `285.93 MB` | `-0.04 MB` (`-0.01%`) |
| **Stage 2 (`detector.py`)** | `mozilla/kitsune` | `612.24 MB` | `612.54 MB` | `+0.30 MB` (`+0.05%`) |
| **Stage 2 (`detector.py`)** | `readthedocs.org` | `382.88 MB` | `384.28 MB` | `+1.40 MB` (`+0.37%`) |

Peak memory impact is negligible (`<= 0.37%` / `<= 1.40 MB` across `280–613 MB` working sets), confirming that bounded per-invocation dictionaries/frozensets do not meaningfully increase heap demand.

---

## 7. Security Regression Status

Verified via inspection of [`backend/app/projects/archive.py`](../backend/app/projects/archive.py) (`lines 10–45`), [`backend/app/api/main.py`](../backend/app/api/main.py) (`lines 105–180`), [`backend/app/projects/manager.py`](../backend/app/projects/manager.py), and passing runs of `test_v2_upload_and_isolation.py` and `test_v8_security.py`:

- **Static-only enforcement**: `ProjectManager.ensure_execution_allowed` rejects `/generate-tests` and `/run-tests` for uploaded projects (`HTTP 400`). Generated pytest execution in `test_v8_security.py` blocks path-escaping or tampered test files (`SecurityError`) and AST-validates generated test code.
- **Upload size & stream limits**: `POST /projects/upload` streams chunks via `_read_bounded_upload(..., max_bytes=MAX_UPLOAD_BYTES)` (`5 MiB`), rejecting exact `+1 byte` overages, spoofed `Content-Length`, and chunked streams with `HTTP 413` without creating workspaces.
- **Archive & path containment**: `MAX_EXTRACTED_BYTES` (`10 MiB`), `MAX_FILE_COUNT` (`200`), `MAX_DIR_DEPTH` (`10`), `.py`-only whitelist, blocked nested archives/executables, UNC/backslash/reserved-name rejection, `source_dir` override lockdown on `/analyze`, and parser-level symlink/root containment (`is_symlink()`, `is_relative_to(resolved_root)`) all passed cleanly.
- **Remaining multipart caveat**: Upload chunk capping runs inside the FastAPI upload handler after ASGI multipart parsing; bounded memory during raw request buffering still depends on ASGI/reverse-proxy body limits in production.

---

## 8. Benchmark, Frontend & CI Integrity

### Historical Benchmark SHA-256 Verification (Canonical LF)
All 6 protected benchmark artifacts matched their baseline hashes byte-for-byte (`0` modifications):
- `benchmark/ground_truth.json`: `25A12D155D11E41E0A04CF9497B6B610BA0E0194C5019C35E31F768DC31A5EAB`
- `benchmark/results/benchmark_results.json`: `7EC4FDF0195839255339C027382096292235C47BB741D0822619DF35DCDF92AF`
- `benchmark/results/confusion_matrix.json`: `91153CB9D188B6AF793070E2C56F0D37FDE333E2B06B960C784F43DC37FE1BAB`
- `benchmark/results/pair_predictions.csv`: `8F17788727578C0A3821EC15C4B81F6A8D1427C1B7DEB7BA78D6463904279BFE`
- `benchmark/results/summary_metrics.csv`: `19C494DD1A2230114E10545910425D96BDC530E9BCB61C539855490B50FB1737`
- `benchmark/results/v6_evaluation_summary.json`: `40EB9B710206B41735DC42382ECC763E065F91B88CA064D71AEB8C70324E30E8`

### Repository Hygiene & Frontend Check
- `git status --short -- frontend`: empty (`0` frontend modifications).
- `git diff --cached --name-only`: empty (`0` staged files; no runtime JSON staged).

### GitHub Actions CI & Hosted Status
- [`.github/workflows/flaglens-ci.yml`](../.github/workflows/flaglens-ci.yml) (`lines 1–142`) includes all **19** `backend/test_*.py` suites (`lines 53–71`), runs `backend/flaglens_ci.py` with default informational `--fail-on none`, retains least-privilege `permissions: contents: read`, and runs `docker-smoke` on `ubuntu-latest`.
- **Hosted status**: `gh` CLI and `docker` CLI are unavailable locally and pushes were prohibited, so **GitHub-hosted Linux CI and `docker-smoke` for these uncommitted changes are NOT VERIFIED** until committed and pushed to GitHub.

---

## 9. Remaining Performance Limitations

1. **6x Repeated File I/O & `ast.parse(...)` + 3x Discovery**: Full pipeline runs (`manager.analyze_project`, `run_ci_analysis`) still parse every `.py` file 6 times and run `discover_flags*` 3 times (`discover`, `build_graph`, `detect_risks`). Design documented in [`AST_REUSE_DESIGN.md`](./AST_REUSE_DESIGN.md).
2. **Whole-Repo `_analyze_functions` & `build_graph` Scope**: Non-flagged/unrelated functions (`5,399–8,842` callables, `6,412–9,981` graph nodes) are still indexed and AST-analyzed across the whole repository, sustaining `285–613 MB` peak RSS on `110k–193k` LOC projects.
3. **$O(F^2)$ Pairwise Evaluation**: Risk pair generation grows quadratically with discovered flag count, though per-pair graph reachability overhead is now amortized.
4. **Windows Host Measurement Variance**: Noticeable session-to-session baseline drift (`kitsune A`: `86.49s` vs `110.39s` across sessions) reflects host CPU/thermal state, underscoring why within-session alternating trials remain essential.

---

## 10. Exact Files Recommended for Commit

**Commit ONLY source, test, and audit/design documentation files** *(explicitly exclude runtime-generated `data/*.json` files)*:

- `backend/app/discovery/scanner.py`
- `backend/app/risk/detector.py`
- `backend/test_risks.py`
- `benchmark/CONTROLLED_PERFORMANCE_COMPARISON.md`
- `benchmark/AST_REUSE_DESIGN.md`
- `benchmark/FINAL_PERFORMANCE_AUDIT.md`

**Exclude from commit** *(restore or leave untracked outside commit)*:
- `data/evaluation.json`, `data/explanations.json`, `data/flags.json`, `data/generated_tests.json`, `data/risks.json`, `data/test_results.json`
