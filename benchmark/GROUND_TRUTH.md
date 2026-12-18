# FlagLens v5 Benchmark Ground Truth

This document defines independent ground-truth labels **before** running FlagLens on the held-out applications. No scoring weights or detection heuristics were adjusted after evaluating held-out projects.

## Labeling Policy

- **Supported Pairwise Positive (`1`)**: Enabling both `is_enabled(...)` flags simultaneously causes a runtime failure (uncaught exception / missing required state), a conflicting mutation of the same shared state (`WRITE_WRITE`), or silent suppression of an enabled branch's guarantee (`if / elif` precedence shadowing).
- **Supported Pairwise Negative (`0`)**: Enabling both flags does not cause missing state, conflicting mutations, or branch suppression—even when both flags execute in the same function, class, or orchestrator pipeline.
- **Unsupported Cases (Reported Separately)**: Interactions involving `os.getenv(...)`, custom client SDK checks (`.enabled(...)`), class inheritance / `super()`, or dynamic dispatch (`getattr(...)`). These are **excluded** from true-positive credit and evaluated separately for unsupported-construct warning coverage.
- **Three-Flag Cases (Reported Separately)**: Triplets evaluated to test interactions that do not fail when only two flags are active.

## Dataset Partition

### Development Split (4 apps, 28 supported pairs: 4 positive, 24 negative)
1. `sample_app`: `NEW_ORDER_FLOW + NEW_PAYMENT` (Positive) | 5 pairs (Negative)
2. `doc_processor`: `OCR_FAST_PATH + STRICT_PII_REDACTION` (Positive) | 5 pairs (Negative, including `COMPRESS_ARCHIVE + OCR_FAST_PATH`)
3. `booking_service`: `INSTANT_HOLD_RELEASE + REQUIRE_HOLD_TOKEN` (Positive) | 5 pairs (Negative) + 1 unsupported (`os.getenv("LEGACY_CALENDAR_SYNC")`)
4. `oop_services`: `DEFER_TOKEN_INIT + STRICT_SESSION_CHECK` (Positive) | 9 pairs (Negative) + unsupported inheritance/`super()`/`getattr`

### Held-Out Evaluation Split (4 new apps, 58 supported pairs: 7 positive, 51 negative)
1. `benchmark/held_out/telemetry_ingest` (7 flags, 21 pairs: 2 positive, 19 negative)
   - `SCHEMA_V2_PARSER + STRICT_SCHEMA_AUDIT` (**Positive**): `parse_envelope` sets `envelope_id` instead of `trace_id`; `audit_and_hash` raises `ValueError`.
   - `CHECKSUM_RAW_BYTES + COMPRESS_BATCH` (**Positive**): `prepare_payload` executes `del event["raw_bytes"]` on metric path; `audit_and_hash` raises `RuntimeError`.
   - `ANNOTATE_HOST + ATTACH_REGION` (**Negative**, nested conditional + shared function) and `MASK_USER_AGENT` combinations (**Negative**, shared function without conflict).
2. `benchmark/held_out/loan_underwriting` (7 flags, 21 pairs: 3 positive, 18 negative)
   - `FAST_SCORE_MODE + STRICT_DTI_GATE` (**Positive**): OOP omission of `CreditScorer.debt_ratio` + guarded `RuntimeError`.
   - `PROMO_APR_CAP + RISK_APR_FLOOR` (**Positive**): OOP write-write conflict mutating `CreditScorer.apr_cap`.
   - `FORCE_MANUAL_REVIEW + USE_CACHE_DECISION` (**Positive**): Control-flow `if / elif` precedence shadowing in `DecisionRouter.route`.
   - `LOG_SCORE_TRACE + STRICT_DTI_GATE` (**Negative**): Nested conditional writing independent `CreditScorer.last_trace`.
3. `benchmark/held_out/inventory_allocator` (4 supported flags, 6 pairs: 1 positive, 5 negative + 2 unsupported cases)
   - `REQUIRE_HARD_LOCK + RESERVE_SOFT_LOCK` (**Positive**): OOP `StockAllocator.hard_lock_id` omission + guarded `RuntimeError`.
   - Unsupported cases tracked separately: `DYNAMIC_OVERBOOK_GUARD` (`os.getenv` + inheritance + `super()`), `DYNAMIC_SPLIT_SHIP` (`FeatureClient.enabled` + `getattr`).
4. `benchmark/held_out/release_orchestrator` (5 flags, 10 pairs: 1 positive, 9 negative + 2 three-flag cases)
   - `DISABLE_SHADOW_BUCKET + REQUIRE_SHADOW_DIFF` (**Positive**): `shadow_bucket` omitted + `ValueError`.
   - **Pairwise labels for `{AUTO_PROMOTE, CANARY_SPLIT, SKIP_HEALTH_PROBE}`**: Every 2-flag pair is **Negative** because activating any 2 of the 3 passes cleanly at runtime (`SKIP_HEALTH_PROBE + AUTO_PROMOTE` without `CANARY_SPLIT` skips the `canary_url` branch).
   - **3-Flag Positive**: `AUTO_PROMOTE + CANARY_SPLIT + SKIP_HEALTH_PROBE` raises `RuntimeError` ONLY when all 3 are enabled together.
   - **3-Flag Negative**: `AUTO_PROMOTE + CANARY_SPLIT + DISABLE_SHADOW_BUCKET` does not raise or conflict.
