# FlagLens v5 Research Evaluation Report

**Experimental Evaluation of Branch-Aware & Class-Aware Static Feature-Flag Interaction Detection**

---

## 1. Experimental Setup & Methodology

- **Objective**: Measure how accurately FlagLens v4 detects potentially conflicting Python feature-flag pairs compared to a simple function-overlap baseline across both previously seen development applications (`dev`) and unseen benchmark applications (`held_out`).
- **Scoring Rules Unmodified**: Zero risk-scoring rules, discovery patterns, or dependency heuristics were tuned on the held-out set (`scoring_rules_modified = false`).
- **Independent Ground Truth**: Every pair (`86` total supported pairs), unsupported case (`5` cases), and 3-flag interaction (`2` cases) was labeled from behavioral execution semantics in [GROUND_TRUTH.md](./GROUND_TRUTH.md) and [ground_truth.json](./ground_truth.json) **before** evaluating FlagLens on held-out projects.
- **Decision Thresholds**:
  - **FlagLens Actionable Alert (`MEDIUM+`)**: `risk_score >= 35` (`MEDIUM` or `HIGH`, matching `should_generate_tests = True` in `detector.py`).
  - **FlagLens High-Confidence Alert (`HIGH`)**: `risk_score >= 70`.
  - **Function-Overlap Baseline**: Predicts `POSITIVE (1)` whenever two flags share a reachable function (`reach_a & reach_b`) OR co-execute inside at least one common caller/orchestrator pipeline, without branch or state-conflict filtering.
- **Unsupported Pattern Policy**: Cases relying on `os.getenv(...)`, custom client SDK `.enabled(...)`, class inheritance/`super()`, or dynamic dispatch (`getattr`) are **excluded** from pairwise true-positive credit and evaluated separately for diagnostic warning coverage.
- **Static-Only Execution**: All 8 applications (`37` supported flags) were parsed strictly via `ast.parse(...)` with zero uploaded/benchmark code execution.

---

## 2. Benchmark Dataset Overview

| Project | Split | Files | Flags | Nodes / Edges | Pairs (Pos / Neg) | Latency (ms) | Focus Patterns |
| --- | --- | ---: | ---: | --- | --- | ---: | --- |
| `sample_app` | `dev` | 7 | 4 | 24 / 34 | 6 (1 / 5) | 36.54 | Cross-module dict/module-var omission & exception |
| `doc_processor` | `dev` | 5 | 4 | 14 / 15 | 6 (1 / 5) | 31.60 | Hoisted reads, branch polarity (`COMPRESS_ARCHIVE + OCR_FAST_PATH`) |
| `booking_service` | `dev` | 8 | 4 | 20 / 21 | 6 (1 / 5) | 23.31 | Pipeline holds + 1 unsupported `os.getenv` check |
| `oop_services` | `dev` | 5 | 5 | 28 / 38 | 10 (1 / 9) | 27.87 | OOP classes/methods, `self.attr` isolation + unsupported MRO/`getattr` |
| `telemetry_ingest` | `held_out` | 4 | 7 | 17 / 21 | 21 (2 / 19) | 16.66 | `del d["k"]`, nested safe conditionals, shared non-conflicting fn |
| `loan_underwriting` | `held_out` | 4 | 7 | 20 / 26 | 21 (3 / 18) | 16.42 | OOP omission, OOP `WRITE_WRITE`, `if/elif` precedence shadowing, nested trace |
| `inventory_allocator` | `held_out` | 4 | 4 | 19 / 23 | 6 (1 / 5) | 17.74 | OOP allocator/notifier + 2 unsupported cases (`getenv`/SDK/`super`/`getattr`) |
| `release_orchestrator` | `held_out` | 3 | 5 | 15 / 22 | 10 (1 / 9) | 13.27 | Canary dict pipeline + 2 explicit 3-flag interaction cases |

---

## 3. Quantitative Results & Confusion Matrices

*Values below match [`benchmark/results/summary_metrics.csv`](./results/summary_metrics.csv) and [`benchmark/results/confusion_matrix.json`](./results/confusion_matrix.json).*

| Split | Model | Pairs | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Accuracy | Avg Latency (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `dev` | **FlagLens (`MEDIUM+ >=35`)** | 28 | 4 | 0 | 24 | 0 | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **1.0000** | 29.83 |
| `dev` | FlagLens (`HIGH >=70`) | 28 | 4 | 0 | 24 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 29.83 |
| `dev` | Function-Overlap Baseline | 28 | 4 | 24 | 0 | 0 | 0.1429 | 1.0000 | 0.2500 | 1.0000 | 0.1429 | — |
| `held_out` | **FlagLens (`MEDIUM+ >=35`)** | 58 | 6 | 5 | 46 | 1 | **0.5455** | **0.8571** | **0.6667** | **0.0980** | **0.8966** | 16.02 |
| `held_out` | FlagLens (`HIGH >=70`) | 58 | 5 | 3 | 48 | 2 | 0.6250 | 0.7143 | 0.6667 | 0.0588 | 0.9138 | 16.02 |
| `held_out` | Function-Overlap Baseline | 58 | 7 | 51 | 0 | 0 | 0.1207 | 1.0000 | 0.2154 | 1.0000 | 0.1207 | — |
| `combined` | **FlagLens (`MEDIUM+ >=35`)** | 86 | 10 | 5 | 70 | 1 | **0.6667** | **0.9091** | **0.7692** | **0.0667** | **0.9302** | 22.93 |
| `combined` | FlagLens (`HIGH >=70`) | 86 | 9 | 3 | 72 | 2 | 0.7500 | 0.8182 | 0.7826 | 0.0400 | 0.9419 | 22.93 |
| `combined` | Function-Overlap Baseline | 86 | 11 | 75 | 0 | 0 | 0.1279 | 1.0000 | 0.2268 | 1.0000 | 0.1279 | — |

### Key Comparison Findings
1. **Substantial False-Positive Reduction vs. Baseline**: On the held-out set, the function-overlap baseline flags every co-orchestrated pair (`51/51` negatives misclassified as FP, **100.0% FPR**, **0.2154 F1**). FlagLens cuts held-out FPR to **9.80%** (`46/51` safe combinations correctly kept `LOW`) and raises held-out F1 to **0.6667** (**3.09x** higher than baseline).
2. **Dev vs. Held-Out Generalization Gap**: FlagLens scored `1.0000` F1 on the 28 dev pairs (whose structure shaped v1–v4 design) vs `0.6667` F1 on the 58 unseen held-out pairs. Measuring on held-out projects exposed concrete structural edge cases that dev tests alone hid.
3. **Sub-40 ms Static Latency**: Even with class/branch AST analysis and NetworkX graph construction, full per-project analysis stays between **13.27 ms** and **36.54 ms** locally on Windows CPU (combined mean **22.93 ms**).

---

## 4. Detailed Error & Limitation Analysis (Held-Out Set)

### A. Held-Out False Positives (5 cases) — Two Distinct Causes

1. **Nested Conditional Self-Conflict (`3 FPs`)**:
   - `telemetry_ingest::ANNOTATE_HOST+ATTACH_REGION` (`65 MEDIUM`, symbol `region`)
   - `loan_underwriting::LOG_SCORE_TRACE+STRICT_DTI_GATE` (`80 HIGH`, symbol `CreditScorer.last_trace`)
   - `inventory_allocator::BATCH_SMS_ALERTS+INCLUDE_PICK_LIST` (`65 MEDIUM`, symbol `Notifier.pick_list`)
   - **Root Cause**: When flag $B$ sits inside `if is_enabled(A):`, an inner write (`self.last_trace = ...` or `event["region"] = ...`) gets `branch_context = ((A, True), (B, True))`. Because both flags appear in that single event's context, `_collect_symbol_events` includes the exact same write AST event in *both* `events_a` and `events_b`. `_classify_symbol_conflict` then treats that single write as two conflicting writes (`WRITE_WRITE +25`), and in `STRICT_DTI_GATE` also adds exception points (`80 HIGH`) even though `LOG_SCORE_TRACE` does not write or guard `self.debt_ratio`.
   - **Research Takeaway**: Event ownership attribution must distinguish the *innermost controlling flag* of a statement from outer enclosing flags so a single statement inside nested conditionals is never self-paired as a `WRITE_WRITE` conflict.

2. **Pairwise Over-Approximation & Defensive Truthiness Guards (`2 FPs`)**:
   - `release_orchestrator::AUTO_PROMOTE+CANARY_SPLIT` (`80 HIGH`, symbol `canary_url`): `CANARY_SPLIT=False` explicitly sets `ctx["canary_url"] = None`, while `AUTO_PROMOTE` uses `if ctx.get("canary_url"):` as a **defensive guard** to skip promotion when no canary exists—NOT a failing dependency. FlagLens currently does not distinguish truthiness guards that safely bypass execution from required reads feeding exceptions/mutations.
   - `release_orchestrator::AUTO_PROMOTE+SKIP_HEALTH_PROBE` (`90 HIGH`, symbol `health_verified`): `SKIP_HEALTH_PROBE` omits `health_verified` and `AUTO_PROMOTE` raises `RuntimeError` when `health_verified` is missing, but only if `ctx.get("canary_url")` (`CANARY_SPLIT=True`) also holds. Evaluating the pair `(AUTO_PROMOTE, SKIP_HEALTH_PROBE)` in isolation cannot represent the outer `CANARY_SPLIT` precondition.

### B. Held-Out False Negative (`1 case`)

- `loan_underwriting::FORCE_MANUAL_REVIEW+USE_CACHE_DECISION` (`30 LOW`, `FN`):
  - In `DecisionRouter.route`, `if is_enabled("USE_CACHE_DECISION"): ... elif is_enabled("FORCE_MANUAL_REVIEW"): ...` creates a semantic **precedence-shadowing conflict**: enabling `USE_CACHE_DECISION` silently prevents `FORCE_MANUAL_REVIEW` from ever executing.
  - Because `_event_compatible_with_both_enabled` checks reachability when `USE_CACHE_DECISION=True` (seeing that the `elif` branch has `(USE_CACHE_DECISION, False)`), it treats the two branches as non-interacting rather than detecting mutual exclusion / priority shadowing across `if`/`elif` branches.

### C. Unsupported Patterns (`5 cases across Dev + Held-Out`)

All 5 unsupported cases are tracked separately in `benchmark/results/benchmark_results.json` (`detected_as_risk = false`):

| Split | Project | Case ID | Pattern | Diagnostic Warning Emitted? |
| --- | --- | --- | --- | --- |
| `dev` | `booking_service` | `LEGACY_CALENDAR_SYNC` | `os.getenv` | Yes (`discovery:getenv_warning`) |
| `dev` | `oop_services` | `AuditHook_inheritance_super` | `inheritance / super()` | Yes (`analyzer:inheritance_warning`, `super_warning`) |
| `dev` | `oop_services` | `DynamicRouter_getattr` | `getattr` | Yes (`analyzer:getattr_warning`) |
| `held_out` | `inventory_allocator` | `DYNAMIC_OVERBOOK_GUARD+REQUIRE_HARD_LOCK` | `os.getenv` + inheritance + `super()` | Yes (`discovery:getenv_warning`, `analyzer:inheritance_warning`, `super_warning`) |
| `held_out` | `inventory_allocator` | `DYNAMIC_SPLIT_SHIP` | Custom `FeatureClient.enabled` + `getattr` | Partial (`analyzer:getattr_warning` emitted; custom `.enabled(...)` SDK method not yet matched by discovery pattern heuristics) |

### D. Three-Flag Interaction Evaluation (`2 cases`)

- **`AUTO_PROMOTE + CANARY_SPLIT + SKIP_HEALTH_PROBE` (`POSITIVE` 3-way conflict)**:
  - At runtime, all three pairs `(CANARY_SPLIT, SKIP_HEALTH_PROBE)`, `(CANARY_SPLIT, AUTO_PROMOTE)`, and `(SKIP_HEALTH_PROBE, AUTO_PROMOTE)` pass when the third flag is disabled. Enabling all three simultaneously raises `RuntimeError("Cannot auto-promote unverified canary")`.
  - Pairwise static analysis flags 2 of the 3 sub-pairs (`AUTO_PROMOTE+SKIP_HEALTH_PROBE = 90 HIGH`, `AUTO_PROMOTE+CANARY_SPLIT = 80 HIGH`) individually, demonstrating that pairwise scoring cannot attribute conjunction preconditions (`CANARY_SPLIT AND SKIP_HEALTH_PROBE AND AUTO_PROMOTE`) without $k \ge 3$ path constraints.
- **`AUTO_PROMOTE + CANARY_SPLIT + DISABLE_SHADOW_BUCKET` (`NEGATIVE` 3-way safe)**:
  - `AUTO_PROMOTE+DISABLE_SHADOW_BUCKET` and `CANARY_SPLIT+DISABLE_SHADOW_BUCKET` both remain `10 (LOW)`, while sub-pair `AUTO_PROMOTE+CANARY_SPLIT` inherits the defensive-guard FP (`80 HIGH`).

---

## 5. Threats to Validity & Future Work

1. **Benchmark Size & Construction Bias**: All 8 projects (`86` pairs total) are compact synthetic/fixture Python apps (`3–8` files each), not large production monoliths with external libraries or deep call chains. Larger multi-module repositories with mixed frameworks (Django/FastAPI settings, Pydantic models, async tasks) may exhibit different failure modes.
2. **Pairwise Heuristic Assumptions**: Current scoring (`0–100`) rewards `SHARED_FUNCTION +20` even when a pair has `0` conflicting state; tuning or calibrating confidence vs. severity is deferred to future work (**v6**).
3. **Actionable Next Improvements Identified by v5** (without having touched v4 scoring rules here):
   - Fix nested conditional event attribution so a single write inside `if A: if B: write(x)` is never matched against itself as `WRITE_WRITE`.
   - Model `if/elif` precedence shadowing between distinct flags as an explicit warning/signal.
   - Recognize defensive truthiness guards (`if ctx.get("k"): ...` with no `else: raise`) vs. required exception checks (`if not k: raise`).
   - Expand discovery diagnostics to flag `.enabled("FLAG")` custom SDK calls cleanly.
   - Support pre-deployment **GitHub Actions CI/CD gating** (planned next) using `MEDIUM+` / `HIGH` findings and diagnostic confidence.

---

## 6. Reproducing Benchmark Results

```powershell
# Re-run benchmark evaluation & regenerate JSON/CSV reports
python backend/evaluate_benchmark.py

# Verify dataset split separation, artifact integrity, and full regression suite
python backend/test_v5_benchmark.py
```

Generated artifacts in `benchmark/results/`:
- [benchmark_results.json](./results/benchmark_results.json)
- [confusion_matrix.json](./results/confusion_matrix.json)
- [pair_predictions.csv](./results/pair_predictions.csv)
- [summary_metrics.csv](./results/summary_metrics.csv)
