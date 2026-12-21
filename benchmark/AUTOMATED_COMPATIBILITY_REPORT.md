# FlagLens Automated Real-World Compatibility Evaluation Report

**Purpose**: Measure compatibility, flag-discovery coverage, candidate-pair generation coverage, runtime, peak memory, and failure modes of the unmodified FlagLens `v8` static analyzer across three real-world open-source Python consumer applications.  
**Scope Notice**: This is a purely empirical compatibility and evidence-gathering study. No analyzer code was changed, no external code was imported or executed, no generated tests were run, and **no ground-truth interaction labels, precision, recall, or F1 scores for interaction correctness** are claimed here.

---

## 1. Evaluation Methodology

Each repository was analyzed in an isolated subprocess directly by FlagLens's frozen static pipeline:
1. `discover_flags_with_diagnostics(repo_dir)` ([scanner.py](file:///C:/Users/aseth/OneDrive/Desktop/flaglens/backend/app/discovery/scanner.py))
2. `collect_unsupported_constructs(repo_dir)` ([analyzer.py](file:///C:/Users/aseth/OneDrive/Desktop/flaglens/backend/app/dependencies/analyzer.py))
3. `build_graph(repo_dir, skip_syntax_errors=True)` ([analyzer.py](file:///C:/Users/aseth/OneDrive/Desktop/flaglens/backend/app/dependencies/analyzer.py))
4. `detect_risks(repo_dir, graph_path=..., skip_syntax_errors=True, warnings=...)` ([detector.py](file:///C:/Users/aseth/OneDrive/Desktop/flaglens/backend/app/risk/detector.py))

A separate read-only AST reference scan counted known non-`is_enabled` feature-flag call sites (`request.feature(...)`, `waffle.switch_is_active(...)`, `waffle.flag_is_active(...)`, `waffle.sample_is_active(...)`, and `project.has_feature(...)`) across each repository.  
**Important Caveat**: The manually identified call sites and the `11` rows in [`external_review_template.csv`](./external_review_template.csv) constitute a **limited reference inventory**, **not** independent human-verified ground truth of risky/safe interactions (still pending dual human review per [`EXTERNAL_EVALUATION_PROTOCOL.md`](./EXTERNAL_EVALUATION_PROTOCOL.md)).

---

## 2. Repositories & Exact Pinned Commits

| Repository | URL | Exact Git Commit SHA | License | `.py` Files (Full / Core Non-Test) | Primary Flag Mechanism |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **`hypothesis/h`** | `https://github.com/hypothesis/h` | `30ef997a35b1570748e4b015cecba707727a1f15` | BSD-2-Clause | `931` / `348` (`h/` package total: `526`) | Pyramid `request.feature(...)` |
| **`mozilla/kitsune`** | `https://github.com/mozilla/kitsune` | `b17e2457a9e6e875f7524dbd0605a2880a3b7a23` | BSD-3-Clause | `1130` / `732` | `django-waffle` (`switch_is_active`, `flag_is_active`, `sample_is_active`) |
| **`readthedocs/readthedocs.org`** | `https://github.com/readthedocs/readthedocs.org` | `6bf287910ec97e59e3afed4451555150bd8c28c1` | MIT | `996` / `614` | Django model `project.has_feature(Feature.X)` |

---

## 3. Frozen Analyzer & Environment Details

- **FlagLens Commit SHA**: `60e1dfc49fa1cff5fdf208d9acd088efb520c913`
- **Source Modification State**: Zero uncommitted modifications to Python analyzer, scoring, API, or test files; only pre-existing runtime outputs (`data/*.json`) and the two benchmark-prep docs (`EXTERNAL_EVALUATION_PROTOCOL.md`, `external_review_template.csv`) were present before this run.
- **Runtime**: `Python 3.14.7` on Windows (per-repo isolated subprocesses, `90s` default timeout; `readthedocs.org` re-run standalone after a contended timeout).
- **Key Dependency Versions**:
  - `fastapi==0.168.1`, `networkx==3.7`, `pydantic==2.14.4`, `pytest==9.2.0`, `uvicorn==0.57.0`, `httpx==0.29.0`, `python-multipart==0.0.36`.
- **Analyzer Configuration**: Unmodified `skip_syntax_errors=True` static mode; default risk scoring thresholds (`MEDIUM >= 35`, `HIGH >= 70`); zero execution or importing of external modules.

---

## 4. Pipeline Execution, Runtime, Memory & Flag Discovery Coverage

| Target Evaluated | Pipeline Status | Total Runtime (ms) | Stage Breakdown (ms: Disc / Unsup / Graph / Risk) | Peak Process RSS (MB) | Lines Scanned | Known Call Sites (Core / Full Repo) | Recognized by FlagLens | Missed Sites | Recognition Coverage |
| :--- | :--- | ---: | :--- | ---: | ---: | :---: | :---: | :---: | :---: |
| **`hypothesis/h`** *(full repo)* | **FAILED at `discovery`** (`PermissionError`) | `73.24` | `—` | `53.75` | `—` | `15` / `16` (`feature`) | `0` | `16` | **0.0%** |
| **`hypothesis/h`** *(`h/` package diagnostic scope)* | `success` | `7,648.86` | `1322.68 / 958.92 / 2483.29 / 2865.75` | `137.02` | `53,896` | `15` / `15` (`feature`) | `0` | `15` | **0.0%** |
| **`mozilla/kitsune`** *(full repo)* | `success` | `80,375.02` | `7590.67 / 6218.02 / 16262.77 / 50270.75` | `606.84` | `193,122` | `17` / `17` (`15` `switch_is_active`, `1` `sample_is_active`, `1` `flag_is_active`) | `0` | `17` | **0.0%** |
| **`readthedocs/readthedocs.org`** *(full repo, standalone)* | `success` | `34,468.23` | `4955.06 / 4671.33 / 13254.66 / 11556.92` | `378.58` | `147,912` | `31` / `40` (`has_feature`) | `0` | `40` | **0.0%** |
| **Totals Across 3 Repositories (Full Repo)** | `2/3` succeeded (`1/3` crashed at discovery) | `—` | `—` | max `606.84` | `—` | **`63` core / `73` full** | **`0`** | **`73`** | **0.0%** |

> *Note on `readthedocs/readthedocs.org`*: In an earlier contended multi-subprocess batch run it hit the `90s` subprocess timeout during `detect_risks` (`15.7s` discovery, `13.7s` unsupported, `34.7s` graph); when executed standalone with zero sibling contention it completed all four stages in `34,468.23 ms` (`378.58 MB` peak RSS). An earlier uncontended run in `task-1412` also completed `kitsune` in `41,848.63 ms`.

---

## 5. Candidate-Pair Generation Coverage (`11` Template Pairs)

Comparing FlagLens output against all `11` candidate pairs listed in [`external_review_template.csv`](./external_review_template.csv):

| Repository | Candidate Flag Pair | Both Flags Recognized? | Pair Generated? | Risk Classification |
| :--- | :--- | :---: | :---: | :---: |
| `hypothesis/h` | `instructor_survey+instructor_survey_ask_again` | No (`0/2`) | No | `None` *(missed)* |
| `hypothesis/h` | `group_members+group_type` | No (`0/2`) | No | `None` *(missed)* |
| `hypothesis/h` | `group_moderation+pre_moderation` | No (`0/2`) | No | `None` *(missed)* |
| `hypothesis/h` | `log_in_with_google+log_in_with_orcid` | No (`0/2`) | No | `None` *(missed)* |
| `mozilla/kitsune` | `auto-question-classifier+flagit-spam-autoflag` | No (`0/2`) | No | `None` *(missed)* |
| `mozilla/kitsune` | `cleanup-expired-users+enable-account-deletion` | No (`0/2`) | No | `None` *(missed)* |
| `readthedocs/readthedocs.org` | `Feature.BUILD_NO_ACKS_LATE+Feature.USE_BUILD_ISOLATED` | No (`0/2`) | No | `None` *(missed)* |
| `readthedocs/readthedocs.org` | `Feature.KEEP_BUILD_ISOLATED_INSTANCE+Feature.USE_BUILD_ISOLATED` | No (`0/2`) | No | `None` *(missed)* |
| `readthedocs/readthedocs.org` | `Feature.BUILD_FULL_CLEAN+Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH` | No (`0/2`) | No | `None` *(missed)* |
| `readthedocs/readthedocs.org` | `Feature.SKIP_SYNC_BRANCHES+Feature.SKIP_SYNC_TAGS` | No (`0/2`) | No | `None` *(missed)* |
| `readthedocs/readthedocs.org` | `Feature.SKIP_SYNC_VERSIONS+Feature.USE_BUILD_ISOLATED` | No (`0/2`) | No | `None` *(missed)* |

**Candidate-Pair Coverage**: **`0 / 11` (`0.0%`)** recognized or evaluated.

---

## 6. Risk Classification & Graph Outputs

Because FlagLens discovered `0` `is_enabled(...)` flags in all evaluated runs, **zero** flag pairs reached risk scoring:
- **`hypothesis/h` (full)**: Aborted at Stage 1 (`discovery`).
- **`hypothesis/h` (`h/` subtree)**: `2,464` graph nodes, `2,505` edges, `554` shared variables, `0` pairs (`HIGH=0, MEDIUM=0, LOW=0, test_candidates=0`).
- **`mozilla/kitsune`**: `9,968` graph nodes, `16,881` edges, `3,140` shared variables, `0` pairs (`HIGH=0, MEDIUM=0, LOW=0, test_candidates=0`).
- **`readthedocs/readthedocs.org`**: `6,394` graph nodes, `7,930` edges, `1,688` shared variables, `0` pairs (`HIGH=0, MEDIUM=0, LOW=0, test_candidates=0`).

---

## 7. Unsupported Patterns & Diagnostic Warnings

- **`hypothesis/h` (`h/` subtree)**:
  - `syntax_errors`: `0`
  - `unsupported_patterns`: `0` *(neither `request.feature(...)` nor dynamic `f"log_in_with_{...}"` triggered an unsupported flag-pattern warning)*
  - `warnings`: `["No supported is_enabled(...) feature-flag checks were found in the analyzed Python files."]`
  - `unsupported_constructs`: `147` structural warnings (SQLAlchemy/Pyramid class inheritance, `super()` calls).
- **`mozilla/kitsune`**:
  - `syntax_errors`: `0`
  - `unsupported_patterns`: `11` — all `11` were `getenv(...)` calls in `wsgi/config.py:6-24` (server environment config, **not** feature flags). Zero unsupported-pattern warnings were emitted for the `17` `waffle.switch_is_active` / `flag_is_active` / `sample_is_active` calls.
  - `warnings`: `2` (both `11` `getenv(...)` warning and `No supported is_enabled(...)` notice).
  - `unsupported_constructs`: `980` structural warnings (Django model/migration/test class inheritance and `super()`).
- **`readthedocs/readthedocs.org`**:
  - `syntax_errors`: `0`
  - `unsupported_patterns`: **`0`** — zero warnings emitted despite `40` `project.has_feature(...)` calls across the repository (`_UNSUPPORTED_CALL_NAMES` in `scanner.py:355-362` only checks `getenv`, `is_feature_enabled`, `feature_enabled`, `flag_enabled`, `has_flag`, `get_flag`).
  - `warnings`: `["No supported is_enabled(...) feature-flag checks were found in the analyzed Python files."]`
  - `unsupported_constructs`: `847` structural warnings (Django inheritance, `super()`, dynamic `getattr/eval/exec` in `readthedocs/acl/utils.py`).

---

## 8. Confirmed Crashes, Bottlenecks & Technical Limitations

1. **Discovery Crash on Unreadable / Special Checked-Out Files (`hypothesis/h`)**:
   - `_parse_python_files_safe` ([scanner.py:162](file:///C:/Users/aseth/OneDrive/Desktop/flaglens/backend/app/discovery/scanner.py#L162)) catches `SyntaxError`, but calls `path.read_text(encoding="utf-8")` without catching `PermissionError` / `OSError` / `UnicodeDecodeError`. On Windows, `hypothesis/h`'s `.cookiecutter/includes/conf/gunicorn-dev.conf.py` raised `PermissionError`, crashing the entire pipeline at Stage 1 before scanning `h/`.
2. **Narrow Flag-Check Signature (`is_enabled(...)` Only)**:
   - None of the three real production Python applications uses bare `is_enabled(...)`. FlagLens misses `request.feature(...)`, `waffle.switch_is_active(...)`, `waffle.flag_is_active(...)`, `waffle.sample_is_active(...)`, and `project.has_feature(Feature.X)` cleanly at `0.0%` coverage—and fails to even warn on `.feature(...)`, `*_is_active(...)`, or `has_feature(...)` in `unsupported_patterns`.
3. **Unnecessary Full-Repo Graph & Fact Computation When Zero Flags Exist**:
   - Even after `discover_flags_with_diagnostics` finds `0` flags in `kitsune` and `readthedocs.org`, the pipeline still builds full NetworkX graphs (`6,394–9,968` nodes) and parses every AST function in `detect_risks` (consuming `34–80 s` and up to `606.84 MB` RAM) only to output `0` pairs.
4. **Framework Semantics Beyond Static File Calls**:
   - Real applications tie flags to Celery `@shared_task` queues, Django ORM settings, Pyramid request objects, and enum/constant attributes (`Feature.USE_BUILD_ISOLATED`), none of which are tracked statically today.

---

## 9. Reproducibility Instructions

1. Verify FlagLens commit `60e1dfc49fa1cff5fdf208d9acd088efb520c913` and clone the three pinned upstream commits:
   ```powershell
   git clone --depth 1 https://github.com/hypothesis/h.git h
   git clone --depth 1 https://github.com/mozilla/kitsune.git kitsune
   git clone --depth 1 https://github.com/readthedocs/readthedocs.org.git readthedocs.org
   ```
   (Verify `git rev-parse HEAD` matches `30ef997a35b1570748e4b015cecba707727a1f15`, `b17e2457a9e6e875f7524dbd0605a2880a3b7a23`, and `6bf287910ec97e59e3afed4451555150bd8c28c1`.)
2. Run FlagLens read-only via `flaglens_ci.py` (informational `--fail-on none`, outputting reports outside any repository):
   ```powershell
   python backend/flaglens_ci.py --project <path-to-kitsune> --output-dir <tmp-out> --fail-on none --format json
   ```
   *(Note: running `flaglens_ci.py` against full-repo `hypothesis/h` on Windows will hit the `PermissionError` documented in Section 8 unless scoped to `<path-to-h>\h`.)*

---

## 10. Honest Conclusions

- **Real-world compatibility today**: Out-of-the-box FlagLens `v8` achieved **`0.0%` flag recognition (`0 / 73` known sites)** and **`0.0%` candidate-pair coverage (`0 / 11` pairs)** across `hypothesis/h`, `mozilla/kitsune`, and `readthedocs/readthedocs.org`.
- **Why v5/v6 accuracy numbers do not transfer yet**: High F1 scores on FlagLens's internal synthetic fixtures (`v5`/`v6`) assumed projects follow `is_enabled(...)`. In real Python web applications, teams overwhelmingly use framework-specific toggle APIs (`django-waffle`, `request.feature`, `has_feature`), and `hypothesis/h` additionally exposed an unhandled `PermissionError` crash in AST file discovery.
- **No interaction accuracy claimed**: Because `0` pairs were generated and human ground-truth labels remain intentionally uncollected/blinded in `external_review_template.csv`, interaction precision, recall, and F1 on these real repositories remain unmeasured.
