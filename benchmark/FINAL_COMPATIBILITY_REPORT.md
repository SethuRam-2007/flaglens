# FlagLens Final Real-World Compatibility Evaluation Report

**Purpose**: Read-only empirical compatibility, regression, performance, and CI readiness evaluation of FlagLens against three pinned real-world open-source Python consumer applications after implementing conservative static recognition for Pyramid `request.feature(...)`, Django Waffle (`waffle.switch_is_active`, `waffle.sample_is_active`, `waffle.flag_is_active`), Read the Docs `project.has_feature(Feature.<MEMBER>)`, and resilient file-access error handling.  
**Scope Notice**: No analyzer code, scoring weights, historical benchmark artifacts, or frontend files were modified. External repositories were analyzed strictly statically via AST parsing without importing or executing any external code. Generated pairs and `0–100` heuristic scores do **not** represent confirmed runtime bugs, and interaction precision, recall, and F1 are intentionally **not** calculated because human-verified interaction labels in [`external_review_template.csv`](./external_review_template.csv) remain unpopulated per [`EXTERNAL_EVALUATION_PROTOCOL.md`](./EXTERNAL_EVALUATION_PROTOCOL.md).

---

## 1. Evaluation Methodology

Each target repository was evaluated in a sequential, isolated subprocess (avoiding sibling CPU contention) using FlagLens's unmodified frozen static pipeline:
1. `discover_flags_with_diagnostics(repo_dir)` ([scanner.py](../backend/app/discovery/scanner.py))
2. `collect_unsupported_constructs(repo_dir)` ([analyzer.py](../backend/app/dependencies/analyzer.py))
3. `build_graph(repo_dir, skip_syntax_errors=True)` ([analyzer.py](../backend/app/dependencies/analyzer.py))
4. `detect_risks(repo_dir, graph_path=..., skip_syntax_errors=True, warnings=...)` ([detector.py](../backend/app/risk/detector.py))

Recognition coverage is measured against the static reference inventory of `73` previously identified feature-flag call sites (`63` core non-test + `10` in repository test suites) and the `11` candidate flag pairs documented in [`external_review_template.csv`](./external_review_template.csv). Note that these `73` call sites form a bounded reference inventory for pattern recognition coverage—not independent interaction ground truth.

---

## 2. Frozen Environment & Git Versions

- **FlagLens Git Commit SHA**: `9046af561713e76789e2500bb2f58e2eec2d7b5f` (`Add Read the Docs feature flag recognition`)
- **Uncommitted Workspace Changes Before This Report**: Zero uncommitted source, test, benchmark, frontend, or CI workflow modifications; only runtime-generated test artifacts (`data/explanations.json`, `data/generated_tests.json`, `data/risks.json`, `data/test_results.json`, `data/evaluation.json`, `data/flags.json`) were dirty from test execution.
- **Operating System & Runtime**: `Windows-11-10.0.26300-SP0`, `Python 3.14.7` (`64 bit (AMD64)`)
- **Installed Key Dependencies**: `fastapi==0.168.1`, `networkx==3.7`, `pydantic==2.14.4`, `pytest==9.2.0`, `uvicorn==0.57.0`, `httpx==0.29.0`, `python-multipart==0.0.36`
- **Analyzer Configuration**: Unmodified `skip_syntax_errors=True` static-only mode; default heuristic thresholds (`MEDIUM >= 35`, `HIGH >= 70`); zero execution or importing of external modules.

### Verified External Repositories

| Repository | URL | Verified Commit SHA | License | `.py` Files (Total / Scanned) | Primary Flag Mechanism |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **`hypothesis/h`** | `https://github.com/hypothesis/h` | `30ef997a35b1570748e4b015cecba707727a1f15` | BSD-2-Clause | `931` / `929` | Pyramid `request.feature(...)` / `self.request.feature(...)` |
| **`mozilla/kitsune`** | `https://github.com/mozilla/kitsune` | `b17e2457a9e6e875f7524dbd0605a2880a3b7a23` | BSD-3-Clause | `1,130` / `1,130` | Django Waffle (`switch_is_active`, `sample_is_active`, `flag_is_active`) |
| **`readthedocs/readthedocs.org`** | `https://github.com/readthedocs/readthedocs.org` | `6bf287910ec97e59e3afed4451555150bd8c28c1` | MIT | `996` / `996` | Django model `project.has_feature(Feature.<MEMBER>)` |

### Backend Regression Suites (`19 / 19` Passed on `9046af5`)

All **19 / 19** backend suites executed sequentially in `task-1771` passed (`19` passed, `0` failed, `0` execution errors):

| Suite | Outcome | Notes |
| :--- | :---: | :--- |
| `test_discovery.py` | **PASS** | Discovery, comment/string filtering, unreadable `.py` warning handling |
| `test_dependencies.py` | **PASS** | NetworkX graph nodes, calls, shared variables |
| `test_risks.py` | **PASS** | `sample_app` HIGH 90 / LOW 10, synthetic conflict |
| `test_generator_tests.py` | **PASS** | 1 interaction test + 4 baseline tests |
| `test_verification.py` | **PASS** | 4 baselines PASS; 1 interaction FAIL (`RuntimeError`) |
| `test_explainability.py` | **PASS** | Evidence-backed explanations |
| `test_integration.py` | **PASS** | End-to-end pipeline + 9 FastAPI endpoints |
| `test_v2_upload_and_isolation.py` | **PASS** | 14 invalid/unsafe archives rejected; upload isolation |
| `test_v3_branch_aware_risks.py` | **PASS** | 5 generalized branch-aware risk checks |
| `test_v4_class_aware.py` | **PASS** | 6 class/method/attribute checks |
| `test_v5_benchmark.py` | **PASS** | Historical v5 benchmark integrity & evaluation |
| `test_v6_risk_accuracy.py` | **PASS** | Precedence, defensive guards, v5 immutability, API |
| `test_v7_ci.py` | **PASS** | CLI quality gates, reports, workflow checks |
| `test_v8_docker.py` | **PASS** | Container config & runtime smoke passed (`docker` CLI container check **SKIPPED** locally on Windows) |
| `test_v8_security.py` | **PASS** | Path traversal, upload size, code-injection boundaries |
| `test_v8_module_scope.py` | **PASS** | `<module>` scope & unresolved-scope handling |
| `test_request_feature_recognition.py` | **PASS** | All 9 `request.feature(...)` recognition checks |
| `test_waffle_recognition.py` | **PASS** | All 7 Django Waffle recognition groups |
| `test_readthedocs_recognition.py` | **PASS** | All 7 Read the Docs `has_feature(Feature.X)` groups |

### Historical Benchmark Integrity (Canonical LF SHA-256)

All six protected historical benchmark files remain byte-identical (`git diff -- benchmark/` empty):
- `benchmark/ground_truth.json`: `25A12D155D11E41E0A04CF9497B6B610BA0E0194C5019C35E31F768DC31A5EAB`
- `benchmark/results/benchmark_results.json`: `7EC4FDF0195839255339C027382096292235C47BB741D0822619DF35DCDF92AF`
- `benchmark/results/confusion_matrix.json`: `91153CB9D188B6AF793070E2C56F0D37FDE333E2B06B960C784F43DC37FE1BAB`
- `benchmark/results/pair_predictions.csv`: `8F17788727578C0A3821EC15C4B81F6A8D1427C1B7DEB7BA78D6463904279BFE`
- `benchmark/results/summary_metrics.csv`: `19C494DD1A2230114E10545910425D96BDC530E9BCB61C539855490B50FB1737`
- `benchmark/results/v6_evaluation_summary.json`: `40EB9B710206B41735DC42382ECC763E065F91B88CA064D71AEB8C70324E30E8`

---

## 3. Per-Repository Compatibility Results

### A. `hypothesis/h` (`30ef997a35b1570748e4b015cecba707727a1f15`)
- **Execution status**: `success` (`929` parsed `.py` files, `110,931` lines, `0` syntax errors; `2` `.cookiecutter/includes/conf/*.py` directory entries cleanly skipped with warning)
- **Call sites recognized**: **`12 / 16` (`75.0%`) full repo**, **`12 / 15` (`80.0%`) core non-test** (`h/session.py`, `h/schemas/api/group.py`, `h/views/accounts.py`, `h/views/client.py`, `h/views/groups.py`)
- **Missed call sites (`4`)**:
  - `3` dynamic `request.feature(...)` calls (`h/viewpredicates.py:16` `request.feature(self.feature)`, `h/views/accounts.py:513`, `h/views/account_signup.py:650` f-strings) — all `3` surfaced in `unsupported_patterns` as `request.feature(<dynamic>)`
  - `1` test-fixture helper call with non-`request` variable (`tests/unit/h/services/feature_test.py:17` `pyramid_request.feature("foo")`) — excluded by conservative receiver check
- **Unique flags detected**: `10` (`pre_moderation`, `instructor_survey`, `instructor_survey_ask_again`, `log_in_with_orcid`, `log_in_with_google`, `log_in_with_facebook`, `embed_cachebuster`, `group_type`, `group_members`, `group_moderation`) across `12` usages
- **Graph & generated pairs**: `7,599` nodes, `9,233` edges, `849` shared variables; **`45` pairs generated (`HIGH=0, MEDIUM=0, LOW=45, test_candidates=0`)**
- **Candidate template pairs (`4/4` covered)**:
  - `instructor_survey+instructor_survey_ask_again` (`LOW`, score `20`)
  - `group_members+group_type` (`LOW`, score `30`)
  - `group_moderation+pre_moderation` (`LOW`, score `30`)
  - `log_in_with_google+log_in_with_orcid` (`LOW`, score `30`)
- **Warnings**: `2` discovery warnings (`2` unreadable `.py` directories skipped; `3` `request.feature(<dynamic>)` warnings); `196` structural `unsupported_constructs` (inheritance MRO and `super()`).

### B. `mozilla/kitsune` (`b17e2457a9e6e875f7524dbd0605a2880a3b7a23`)
- **Execution status**: `success` (`1,130` `.py` files, `193,122` lines, `0` syntax errors)
- **Call sites recognized**: **`16 / 17` (`94.1%`) full repo & core non-test** (`15/15` `switch_is_active`, `1/1` `sample_is_active`, `0/1` `flag_is_active`)
- **Missed call sites (`1`)**:
  - `kitsune/sumo/theme.py:7` — `waffle.flag_is_active(request, DARK_MODE_FLAG)` passes module constant `DARK_MODE_FLAG` instead of a string literal; surfaced in `unsupported_patterns` as `waffle.flag_is_active(<dynamic>)`.
- **Unique flags detected**: `13` (`zendesk-chat`, `zendesk-spam-classifier`, `record-chat-token-issuance`, `inproduct-https`, `auto-question-classifier`, `flagit-spam-autoflag`, `retrieval-hybrid-search`, `matomo-mzla`, `cleanup-expired-users`, `enable-account-deletion`, `log-login-failure`, `hide-voting`, `wiki-rebuild-on-demand`) across `16` usages
- **Graph & generated pairs**: `9,981` nodes, `16,897` edges, `3,140` shared variables; **`78` pairs generated (`HIGH=0, MEDIUM=0, LOW=78, test_candidates=0`)**
- **Candidate template pairs (`2/2` covered)**:
  - `auto-question-classifier+flagit-spam-autoflag` (`LOW`, score `30`)
  - `cleanup-expired-users+enable-account-deletion` (`LOW`, score `20`)
- **Warnings**: `12` `unsupported_patterns` (`1` `waffle.flag_is_active(<dynamic>)` at `kitsune/sumo/theme.py:7` + `11` pre-existing `getenv(...)` calls in `wsgi/config.py:6-24`); `980` structural `unsupported_constructs`.

### C. `readthedocs/readthedocs.org` (`6bf287910ec97e59e3afed4451555150bd8c28c1`)
- **Execution status**: `success` (`996` `.py` files, `147,912` lines, `0` syntax errors)
- **Call sites recognized**: **`31 / 40` (`77.5%`) full repo**, **`28 / 31` (`90.3%`) core non-test** (`3 / 9` recognized in `rtd_tests/tests/`)
- **Missed call sites (`9`)**:
  - `7` dynamic references: `readthedocs/projects/models.py:1505` (`self.has_feature(feature)`) and `6` calls in `readthedocs/rtd_tests/tests/test_project_querysets.py:228,248,249,269,270,281` (`*.has_feature(feature.feature_id)`), of which the `4` `project`/`Project.self` receiver calls are flagged as `project.has_feature(<dynamic>)`
  - `2` Django `ModelForm` receiver calls: `readthedocs/projects/forms.py:595,650` (`self.instance.has_feature(Feature.ALLOW_VERSION_WARNING_BANNER)` and `Feature.DONT_SYNC_WITH_REMOTE_REPO`), missed because `self.instance` is not statically typed to `Project`
- **Unique flags detected**: `18` (`Feature.DISABLE_PAGEVIEWS`, `Feature.USE_BUILD_ISOLATED`, `Feature.KEEP_BUILD_ISOLATED_INSTANCE`, `Feature.BUILD_NO_ACKS_LATE`, `Feature.SKIP_SYNC_VERSIONS`, `Feature.BUILD_IN_PARALLEL`, `Feature.USE_GVISOR_RUNTIME`, `Feature.BUILD_HEALTHCHECK`, `Feature.PIP_ALWAYS_UPGRADE`, `Feature.DONT_SYNC_WITH_REMOTE_REPO`, `Feature.USE_PROXIED_APIS_WITH_PREFIX`, `Feature.ALLOW_DIRECT_ARTIFACTS_UPLOAD`, `Feature.BUILD_FULL_CLEAN`, `Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH`, `Feature.SKIP_SYNC_TAGS`, `Feature.SKIP_SYNC_BRANCHES`, `Feature.ALLOW_SLASHES_IN_SUBPROJECT_ALIAS`, `Feature.DEFAULT_TO_FUZZY_SEARCH`) across `31` usages
- **Graph & generated pairs**: `6,412` nodes, `7,961` edges, `1,688` shared variables; **`153` pairs generated (`HIGH=0, MEDIUM=0, LOW=153, test_candidates=0`)**
- **Candidate template pairs (`5/5` covered)**:
  - `Feature.BUILD_NO_ACKS_LATE+Feature.USE_BUILD_ISOLATED` (`LOW`, score `30`)
  - `Feature.KEEP_BUILD_ISOLATED_INSTANCE+Feature.USE_BUILD_ISOLATED` (`LOW`, score `20`)
  - `Feature.BUILD_FULL_CLEAN+Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH` (`LOW`, score `30`)
  - `Feature.SKIP_SYNC_BRANCHES+Feature.SKIP_SYNC_TAGS` (`LOW`, score `30`)
  - `Feature.SKIP_SYNC_VERSIONS+Feature.USE_BUILD_ISOLATED` (`LOW`, score `30`)
- **Warnings**: `4` `unsupported_patterns` (`project.has_feature(<dynamic>)`); `847` structural `unsupported_constructs`.

---

## 4. Overall Compatibility Coverage (`73` Reference Sites & `11` Candidate Pairs)

| Repository | Core Non-Test Recognized | Full Repo Recognized | Unique Flags | Pairs Generated (`H/M/L`) | Candidate Template Pairs Covered |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `hypothesis/h` | `12 / 15` (`80.0%`) | `12 / 16` (`75.0%`) | `10` | `45` (`0/0/45`) | `4 / 4` (`100.0%`) |
| `mozilla/kitsune` | `16 / 17` (`94.1%`) | `16 / 17` (`94.1%`) | `13` | `78` (`0/0/78`) | `2 / 2` (`100.0%`) |
| `readthedocs/readthedocs.org` | `28 / 31` (`90.3%`) | `31 / 40` (`77.5%`) | `18` | `153` (`0/0/153`) | `5 / 5` (`100.0%`) |
| **Combined Totals** | **`56 / 63` (`88.9%`)** | **`59 / 73` (`80.8%`)** | **`41`** | **`276` (`0/0/276`)** | **`11 / 11` (`100.0%`)** |

---

## 5. Before / After Comparison (`v8` Baseline vs. Commit `9046af5`)

| Metric | Baseline (`60e1dfc`) | Current (`9046af5`) | Change |
| :--- | :---: | :---: | :---: |
| Pipeline completion (full repos) | `2 / 3` (`hypothesis/h` crashed at discovery) | **`3 / 3`** | Crash resolved |
| Full-repo call sites recognized | `0 / 73` (`0.0%`) | **`59 / 73` (`80.8%`)** | `+59` sites |
| Core non-test sites recognized | `0 / 63` (`0.0%`) | **`56 / 63` (`88.9%`)** | `+56` sites |
| Candidate template pairs generated | `0 / 11` (`0.0%`) | **`11 / 11` (`100.0%`)** | `+11` pairs |
| Total pairs evaluated | `0` | **`276`** | `+276` pairs |
| Dynamic flag call sites surfaced | `0` (silent misses) | **`8`** framework-specific warnings | Explicit diagnostics |

---

## 6. Runtime, Peak Memory & Performance Bottlenecks

| Target | Baseline Runtime / RSS (`60e1dfc`) | Current Runtime (`9046af5`) | Stage Breakdown (`Disc / Unsup / Graph / Risk` ms) | Peak RSS |
| :--- | :---: | :---: | :--- | :---: |
| `hypothesis/h` *(full)* | Failed in `73.24 ms` / `53.75 MB` | **`23,002.32 ms`** | `3,309.59 / 1,778.99 / 7,085.62 / 10,806.41` | `280.73 MB` |
| `mozilla/kitsune` *(full)* | `80,375.02 ms` / `606.84 MB` | **`56,854.69 ms`** | `8,535.47 / 4,857.54 / 14,940.93 / 28,498.40` | `606.83 MB` |
| `readthedocs.org` *(full)* | `34,468.23 ms` / `378.58 MB` | **`36,978.52 ms`** | `5,953.42 / 2,646.38 / 9,683.22 / 18,673.63` | `379.06 MB` |

### Observed Bottlenecks (No Optimizations Applied)
1. **Slowest stages**: `risk_detection` accounts for **`47.0%–50.5%`** of total runtime (`10.8–28.5 s`), followed by `dependency_graph` at **`26.2%–30.8%`** (`7.1–14.9 s`). Together these two stages represent **`77%–78%`** of execution time.
2. **Repeated full-repository AST parsing**: `discover_flags_with_diagnostics`, `collect_unsupported_constructs`, `build_graph`, and `detect_risks` each re-read and re-run `ast.parse(...)` across all `929–1,130` `.py` files (roughly `5–6` full parses per pipeline invocation, including internal discovery calls inside `build_graph` and `detect_risks`).
3. **Unnecessary whole-repo graph & callable fact construction**: `build_graph` indexes every callable, call edge, and shared variable across the entire repository (`6,412–9,981` nodes, `7,961–16,897` edges, `849–3,140` shared variables) and `detect_risks` runs `_FunctionBodyAnalyzer` on every function rather than scoping facts to flag-reachable subgraphs.
4. **Memory footprint**: Holding `1,130` parsed `ast.Module` trees simultaneously plus the full NetworkX `DiGraph` and per-callable `_FunctionFacts` drives peak working set to **`606.83 MB`** on `kitsune` (`193,122` LOC).
5. **Scalability limits**: Pairwise `combinations(flag_order, 2)` scales $O(F^2)$ (`18` flags $\rightarrow$ `153` pairs); repositories with hundreds of feature flags or multi-million LOC codebases would face multi-minute single-process CPU times and higher memory pressure.

---

## 7. Remaining Technical Limitations

- **All `276` generated pairs scored `LOW` (`0` `MEDIUM`/`HIGH`)**: FlagLens currently tracks intra-procedural / statically direct Python calls (`func_a -> func_b`), shared module globals, dict keys, and direct `self.attr` mutations. Real-world web/task architectures frequently interact asynchronously across HTTP endpoints, Celery `.apply_async`/`.delay` tasks, Django ORM tables, Pyramid request properties, and JS frontend feature config exports (`_js_config`), which static Python call-graph edges do not bridge.
- **Missed static constructs**:
  - Framework decorators (`@waffle_switch`, `@waffle_flag`), templates (Jinja/Django templates), and helper wrappers (`Project.get_feature_value`).
  - Dynamic expressions (`f"log_in_with_{provider}"`, `feature.feature_id`) and indirect constants (`DARK_MODE_FLAG`).
  - Aliased/unannotated receivers (`pyramid_request.feature`, `self.instance.has_feature`) excluded by conservative rules to prevent false positives.
- **No ground-truth accuracy metric yet**: Precision, recall, and F1 on these external repos cannot be reported honestly until independent human reviewers populate [`external_review_template.csv`](./external_review_template.csv).

---

## 8. CI & Docker Verification Status

- **GitHub Actions workflow** ([`.github/workflows/flaglens-ci.yml`](../.github/workflows/flaglens-ci.yml)): Inspected lines `1–142`. Confirmed it runs `python backend/test_*.py` for **all `19` backend test suites** (`lines 53–71`), runs `backend/flaglens_ci.py`, uploads artifact reports under least-privilege `contents: read`, and defines the `docker-smoke` Ubuntu job (`docker build`, non-root UID check, `/health`, `/docs`, `/analyze`, cleanup).
- **Local vs. Hosted Verification**:
  - All `19` backend Python test suites passed locally on Windows (`test_v8_docker.py` passed config & runtime smoke assertions with live `docker` CLI execution skipped because Docker Desktop/CLI is unavailable on this Windows host).
  - `gh` CLI is not installed locally and pushes are prohibited during this task, so GitHub-hosted execution of commit `9046af5` (both Linux regression and `docker-smoke`) is **NOT VERIFIED locally** and must be confirmed in GitHub Actions after pushing.

---

## 9. Reproducibility Instructions

1. Check out FlagLens commit `9046af561713e76789e2500bb2f58e2eec2d7b5f` and clone the pinned external commits:
   ```powershell
   git clone https://github.com/hypothesis/h.git h
   git -C h checkout 30ef997a35b1570748e4b015cecba707727a1f15
   git clone https://github.com/mozilla/kitsune.git kitsune
   git -C kitsune checkout b17e2457a9e6e875f7524dbd0605a2880a3b7a23
   git clone https://github.com/readthedocs/readthedocs.org.git readthedocs.org
   git -C readthedocs.org checkout 6bf287910ec97e59e3afed4451555150bd8c28c1
   ```
2. Run FlagLens read-only via the static CI runner against each cloned directory (storing output outside repositories):
   ```powershell
   python backend/flaglens_ci.py --project <path-to-repo> --output-dir <tmp-out> --fail-on none --format json
   ```

---

## 10. Honest Final Conclusions

- Flag recognition on three unfamiliar production Python codebases jumped from **`0 / 73` (`0.0%`)** in `v8` to **`59 / 73` (`80.8%`) full repo** and **`56 / 63` (`88.9%`) core non-test**, with **`11 / 11` (`100.0%`) candidate template pairs** generated across `41` unique flags (`276` total pairs) and **`0` crashes**.
- Conservative rules avoided false positives from test mocks (`pyramid_request.feature`, `@mock.patch` parameters) and unrelated methods (`has_feature`, `.feature`), while surfacing `8` framework-specific dynamic/constant calls (`request.feature(<dynamic>)`, `waffle.flag_is_active(<dynamic>)`, `project.has_feature(<dynamic>)`) explicitly as limitations.
- Cross-task, ORM, and async web boundaries still keep cross-module real-world interaction scores low (`0` `MEDIUM`/`HIGH` across `276` pairs), confirming that FlagLens reliably discovers and structurally links multi-framework flags today while deeper async/ORM semantic coupling and human-annotated external interaction accuracy remain future work.

---

## 11. Workspace Git Status & Commit Scope

- **Exact `git status --short`** (after creating this report; zero source, test, CI, frontend, or historical benchmark modifications):
  - `M data/explanations.json` *(runtime test output)*
  - `M data/generated_tests.json` *(runtime test output)*
  - `M data/risks.json` *(runtime test output)*
  - `M data/test_results.json` *(runtime test output)*
  - `?? benchmark/FINAL_COMPATIBILITY_REPORT.md` *(documentation report)*
  - `?? data/evaluation.json` *(runtime test output)*
  - `?? data/flags.json` *(runtime test output)*
- **Files requiring commit**:
  - `benchmark/FINAL_COMPATIBILITY_REPORT.md` only *(exclude runtime-generated files under `data/`)*.
