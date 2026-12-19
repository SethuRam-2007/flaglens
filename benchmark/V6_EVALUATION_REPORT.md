# FlagLens v6 Evaluation Report

**Static Feature-Flag Risk Accuracy Improvements: Nested Attribution, Defensive Guards, and `if/elif` Precedence**

---

## 1. Problems Addressed (from v5 Findings)

The v5 held-out benchmark exposed three concrete reasoning gaps in static feature-flag analysis (`detector.py`):

1. **Nested Conditional Self-Conflict (`3 FPs` in v5)**: When flag `B` is checked inside `if is_enabled("A"):`, a single physical AST write inside the inner block received `(A=True, B=True)` context and was collected for both flags, causing `_classify_symbol_conflict` to match that single write against itself as a competing `WRITE_WRITE`.
2. **Defensive Presence Guards Treated as Missing-State Failures**: Checks such as `if ctx.get("canary_url"):`, `if value is not None:`, and `if "key" in mapping:` (when no missing-value `raise` exists in the `else` branch) safely skip optional execution rather than triggering failures.
3. **`if/elif` Precedence Suppression (`1 FN` in v5)**: Mutually exclusive chains (`if is_enabled("A"): ... elif is_enabled("B"): ...`) were excluded by branch-compatibility checks when both flags are enabled simultaneously, missing cases where the earlier branch silently overrides/suppresses a later branch (such as `USE_CACHE_DECISION` suppressing `FORCE_MANUAL_REVIEW`).

---

## 2. Algorithmic & Explainability Changes

- **Stable Source-Event Identities & Innermost Flag Ownership (`detector.py`)**:
  - Added unique per-operation `event_id` and insertion-ordered `branch_path` (`controlling_flag`) to `_SymbolEvent`.
  - `_classify_symbol_conflict` now prevents any single physical write from conflicting with itself (`ea.event_id != eb.event_id`), and filters intra-block `WRITE_READ` pairs sharing identical `branch_context` and `controlling_flag`.
- **Conservative Defensive Guard Tracking (`detector.py`)**:
  - `_FunctionBodyAnalyzer` extracts positive guards (`if val:`, `if val is not None`, `if "k" in d`, `if d.get("k")`, and non-raising early-exit `if not val: return`) when `else` does not raise, propagating `guarded_by` per symbol (including pending local aliases) without letting one guarded variable suppress unguarded reads/exceptions on another variable.
  - Propagated `next_guards` into non-flag `else` blocks so `if val: ... else: raise ...` retains exception guard attribution.
- **`CONDITIONAL_PRECEDENCE` Evidence & Priority/Uncertainty Distinction (`detector.py`, `explainer.py`)**:
  - Added `_PrecedenceEvent` tracking across flag-controlled `if/elif` chains, scoring `MEDIUM` (`+20` conditional pts -> `40–50 MEDIUM`, never `HIGH` alone) when branches compete over shared outcomes or an earlier shortcut overrides a later safety/review/audit action.
  - Classifies explicit fallback/legacy patterns (`intentional_priority`, `+0`) and ambiguous chains (`uncertain_precedence`, `LOW`) with explicit uncertainty metadata (`confidence_limitation`) rather than claiming a confirmed bug.
  - Updated `explainer.py` to surface involved flags, source file/function/line, suppressing flag assignment, rationale, and confidence limitations.

---

## 3. Historical v5 Artifacts & Integrity Check

Per research integrity rules, the original v5 benchmark outputs (`benchmark/ground_truth.json`, `benchmark/results/benchmark_results.json`, `confusion_matrix.json`, `pair_predictions.csv`, `summary_metrics.csv`) remain **byte-for-byte unchanged** (verified via SHA-256 in `test_v6_risk_accuracy.py`). Previously examined v5 held-out cases are separated cleanly as **diagnostic** comparisons, distinct from fresh blind fixtures.

---

## 4. Quantitative Results & Comparisons

*Exact metrics recorded in [`benchmark/results/v6_evaluation_summary.json`](./results/v6_evaluation_summary.json).*

### A. Historical v5 vs. v6 on v5 Cases (Diagnostic Comparison — Not Fresh Independent Evidence)

| Metric | Historical v5 (`held_out`, 58 pairs) | v6 on v5 `held_out` (Diagnostic, 58 pairs) | v6 on v5 `dev` (28 pairs) |
| --- | ---: | ---: | ---: |
| **TP / FP / TN / FN** | 6 / 5 / 46 / 1 | **7 / 2 / 49 / 0** | **4 / 0 / 24 / 0** |
| **Precision** | 0.5455 | **0.7778** | 1.0000 |
| **Recall** | 0.8571 | **1.0000** | 1.0000 |
| **F1-Score** | 0.6667 | **0.8750** | 1.0000 |
| **False-Positive Rate** | 0.0980 | **0.0392** | 0.0000 |

**Changed v5 Held-Out Pairs (v5 → v6)**:
- `telemetry_ingest::ANNOTATE_HOST+ATTACH_REGION`: `65 MEDIUM (FP)` → **`30 LOW (TN)`** (nested write eliminated)
- `loan_underwriting::LOG_SCORE_TRACE+STRICT_DTI_GATE`: `80 HIGH (FP)` → **`30 LOW (TN)`** (nested OOP attribute write eliminated)
- `inventory_allocator::BATCH_SMS_ALERTS+INCLUDE_PICK_LIST`: `65 MEDIUM (FP)` → **`30 LOW (TN)`** (nested OOP attribute write eliminated)
- `loan_underwriting::FORCE_MANUAL_REVIEW+USE_CACHE_DECISION`: `30 LOW (FN)` → **`50 MEDIUM (TP)`** (`CONDITIONAL_PRECEDENCE` detected)

### B. Fresh Blind Independent Evaluation (`benchmark/v6_independent/`, 56 Pairs)

Two new applications (`webhook_router`: 3 files, 8 flags, 28 pairs, 18 nodes / 22 edges; `cache_coordinator`: 2 files, 8 flags, 28 pairs, 20 nodes / 32 edges) labeled independently prior to running v6:

| Model / Project | Pairs | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Latency (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`webhook_router` — FlagLens v6** | 28 | 2 | 0 | 26 | 0 | **1.0000** | **1.0000** | **1.0000** | **0.0000** | 12.23 ms |
| `webhook_router` — Overlap Baseline | 28 | 2 | 14 | 12 | 0 | 0.1250 | 1.0000 | 0.2222 | 0.5385 | — |
| **`cache_coordinator` — FlagLens v6** | 28 | 2 | 0 | 26 | 0 | **1.0000** | **1.0000** | **1.0000** | **0.0000** | 18.30 ms |
| `cache_coordinator` — Overlap Baseline | 28 | 2 | 26 | 0 | 0 | 0.0714 | 1.0000 | 0.1333 | 1.0000 | — |
| **Blind Total — FlagLens v6 (`MEDIUM+`)** | **56** | **4** | **0** | **52** | **0** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | avg **18.93 ms** |
| Blind Total — Overlap Baseline | 56 | 4 | 40 | 12 | 0 | 0.0909 | 1.0000 | 0.1667 | 0.7692 | — |

Key blind checks passed accurately:
- `webhook_router::ENFORCE_AUDIT_SINK+ROUTE_FAST_BYPASS`: `40 MEDIUM (TP)` (`CONDITIONAL_PRECEDENCE`) while `AUTO_FLUSH_DLQ+USE_EPHEMERAL_DLQ` (defensive `if payload.get("dlq_url"):`) and `ATTACH_RETRY_JITTER+ENABLE_WEBHOOK_RETRY` (nested write) stayed `LOW`.
- `cache_coordinator::DISABLE_LOCK_TOKEN+STRICT_CAS_WRITE`: `90 HIGH (TP)` (guard on `"cas_id"` did not suppress unguarded `self.lock_token`), `FORCE_LRU_EVICTION+PIN_CRITICAL_KEYS`: `60 MEDIUM (TP)`, while `BYPASS_WARMUP+SOFT_PREFETCH` (`is not None`) and `ENABLE_METRICS+TAG_SHARD_LATENCY` stayed `LOW`.

---

## 5. Remaining Limitations & Unresolved Error Cases

1. **Remaining False Positives on 3-Flag Path Guards (`2 FPs` in diagnostic `release_orchestrator`)**:
   - `AUTO_PROMOTE+CANARY_SPLIT` (`80 HIGH`) and `AUTO_PROMOTE+SKIP_HEALTH_PROBE` (`90 HIGH`) remain `HIGH` under pairwise analysis because the outer `if ctx.get("canary_url"):` block contains `if not ctx.get("health_verified"): raise RuntimeError(...)`, whose reachability depends simultaneously on a third flag (`SKIP_HEALTH_PROBE` vs `CANARY_SPLIT`). Solving this without over-suppressing single-guard failures requires $k \ge 3$ path conjunction modeling.
2. **Heuristic Precedence Intent Cues**: Distinguishing `intentional_priority` vs `potentially_harmful_suppression` inside `if/elif` chains relies on syntactic state-competition checks and general naming cues (`FALLBACK`, `AUDIT`, `REVIEW`, `CACHE`), which can miss domain-specific enforcement names without explicit annotations (`uncertain_precedence` reports `LOW` with uncertainty instead of guessing).
3. **Unsupported Language & SDK Constructs**: Non-`is_enabled(...)` flags (`os.getenv`, custom SDK methods), MRO/`super()` inheritance, dynamic `getattr`/`eval`, multi-instance aliasing (`a = Foo(); b = Foo()`), and compound `or` flag expressions remain outside static resolution and are reported via diagnostics rather than silently ignored.
4. **Heuristic Scoring vs. Runtime Proof**: Static scores (`0–100`) prioritize investigation and are not probabilities; uploaded projects remain static-analysis-only (`Runtime Verification: Not Executed`).

---

## 6. Verification Suite Summary

All `12` backend test suites passed (`exit code 0`):
- `python backend/test_v6_risk_accuracy.py` (nested attribution, defensive guards, `if/elif` precedence + explainability, v5 hash immutability, blind evaluation, ZIP static-only API)
- `python backend/test_v5_benchmark.py` (with temp output dir preserving committed v5 files)
- `python backend/test_v4_class_aware.py` (`6/6` checks)
- `python backend/test_v3_branch_aware_risks.py` (`5/5` checks, including mutually exclusive non-harmful `elif`)
- `python backend/test_v2_upload_and_isolation.py`
- `python backend/test_discovery.py`, `test_dependencies.py`, `test_risks.py`, `test_generator_tests.py`, `test_verification.py`, `test_explainability.py`, `test_integration.py`
