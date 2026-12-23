# FlagLens Independent External Ground-Truth Labeling Protocol

**Status**: Active Protocol for External Benchmark (`external_held_out`)  
**Scope**: Blinded source-level interaction review across pinned open-source Python consumer applications ([`external_review_blind.csv`](./external_review_blind.csv)).  
**Complementarity**: Operationalizes the blinding rules and dataset partitioning introduced in [`EXTERNAL_EVALUATION_PROTOCOL.md`](./EXTERNAL_EVALUATION_PROTOCOL.md).

---

## 1. Label Definitions

Each candidate flag pair (`Flag A`, `Flag B`) must be assigned **one** of four mutually exclusive labels based strictly on verifiable source code at the pinned commit SHA:

1. **`POSITIVE`**
   - Independent source-code evidence supports a potentially harmful interaction between the two feature flags when both flags (or an interacting enable/disable configuration) are active along a reachable execution path.
   - Examples: conflicting state writes, flag-dependent omission causing a downstream exception or corrupted invariant, silent suppression of a safety/moderation/cleanup branch in an `if/elif` chain, or contradictory configuration arguments passed to shared infrastructure.
   - **Important distinction**: A `POSITIVE` static label records a **plausible structural/behavioral interaction supported by source code**, **not** a demonstrated production runtime failure (no external application code or live infrastructure is executed).

2. **`NEGATIVE`**
   - Available source-code evidence supports **no harmful interaction** between the two flags under the defined scope.
   - Examples: the two flags read independent context keys, export disjoint UI capability booleans without conflicting downstream side effects, or handle mutually isolated resources/tasks.

3. **`AMBIGUOUS`**
   - Available source evidence in the inspected repository is **insufficient** to determine whether an interaction is `POSITIVE` or `NEGATIVE`.
   - Common causes: key runtime semantics live in an external repository (e.g., builder/runner service or frontend JS bundle), database-driven flag configuration, dynamic runtime inputs, or complex asynchronous task ordering that cannot be resolved confidently by reading static Python files.

4. **`UNSUPPORTED`**
   - Required behavior or one/both flag checks rely on constructs **outside the evaluated static-analysis scope** (e.g., dynamic flag expressions, framework decorators, database ORM triggers, template-level enforcement, or runtime IPC) such that the interaction cannot be evaluated cleanly within the defined static scope.

---

## 2. Plausible Static Interaction vs. Demonstrated Runtime Failure

| Property | Plausible Interaction (`POSITIVE`) | Demonstrated Runtime Failure |
| :--- | :--- | :--- |
| **Evidence Basis** | Static source code (`file:line`, caller/callee, shared state, branch order) | Reproducible test/execution trace or production incident |
| **External Execution** | Forbidden (`ast` / human reading only) | Requires running external app, DB, Celery/Redis, or mocks |
| **Claim Scope** | Structural/semantic risk hypothesis backed by code citations | Proven runtime crash or wrong output |

Reviewers must **never** claim a demonstrated runtime failure unless an upstream issue/test already proves it in the pinned repository; otherwise label based on static evidence and state clearly in `reviewer_explanation` that runtime execution was not performed.

---

## 3. Required Record Fields

Every completed row in [`external_review_blind.csv`](./external_review_blind.csv) must capture:

| Field | Requirement |
| :--- | :--- |
| **Pair ID** (`pair_id`) | Stable unique candidate identifier (e.g., `ext_h_01`). |
| **Repository** (`repository`) | Upstream `owner/repo` name (`hypothesis/h`, `mozilla/kitsune`, `readthedocs/readthedocs.org`). |
| **Commit SHA** (`commit_sha`) | Full 40-character pinned Git commit SHA. |
| **Flag A & Flag B** (`flag_a`, `flag_b`) | Canonical pair members. |
| **Exact File Path, Function/Class, & Lines** (`relevant_source_locations`) | Exact relative path(s), enclosing function/class/method, and line numbers. |
| **Evidence & Context** (`source_code_context_reference`) | Neutral pointer to source-code behavior (no analyzer hints). |
| **Final Label** (`reviewer_label`) | One of `POSITIVE`, `NEGATIVE`, `AMBIGUOUS`, `UNSUPPORTED`. |
| **Reasoning** (`reviewer_explanation`) | Concise source-grounded rationale citing exact state/control flow checked. |
| **Confidence** (`reviewer_confidence`) | Reviewer confidence (`HIGH`, `MEDIUM`, `LOW`) and any missing cross-repo context. |
| **Reviewer Identity** (`reviewer_identity`) | Reviewer name or anonymous ID (e.g., `R1`, `R2`, or `adjudicated_R1_R2`). |
| **Review Date** (`review_date`) | ISO-8601 date (`YYYY-MM-DD`). |

---

## 4. Dual-Review & Adjudication Workflow

1. **Reviewer Examines Source Evidence (Blinded)**: Reviewer inspects only the pinned repository source at `commit_sha`, starting from `relevant_source_locations` and tracing local callers/callees. FlagLens scores, warnings, and graph outputs **must remain hidden**.
2. **Reviewer Assigns Initial Label**: Reviewer selects `POSITIVE`, `NEGATIVE`, `AMBIGUOUS`, or `UNSUPPORTED`.
3. **Reviewer Records Reasoning**: Reviewer fills `reviewer_explanation`, `reviewer_confidence`, `reviewer_identity`, and `review_date` in an independent copy of the blind CSV.
4. **Independent Second Reviewer**: When available, a second reviewer (`R2`) independently evaluates the exact same pairs without seeing `R1`'s labels or reasoning.
5. **Record Disagreements**: Compare `R1` and `R2` CSVs and log every pair where labels differ (plus raw agreement and Cohen's kappa).
6. **Discuss Disagreements**: Both reviewers examine the disputed source files together, checking missed callers, guards, or external boundaries.
7. **Freeze Adjudicated Labels**: Produce a final frozen CSV with consensus labels and adjudication notes in `reviewer_explanation` (e.g., `reviewer_identity = R1+R2`).
8. **Compare Predictions Last**: Only after ground truth is frozen, run `python backend/evaluate_external.py --labels-csv <frozen_csv>` to join labels against [`external_existing_predictions.json`](./external_existing_predictions.json) and compute confusion-matrix metrics. **Never** retune FlagLens rules or thresholds against these external labels.
