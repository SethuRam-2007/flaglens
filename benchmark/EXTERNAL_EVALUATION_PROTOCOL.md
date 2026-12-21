# FlagLens External Benchmark Preparation & Evaluation Protocol

**Status**: Benchmark Preparation Complete — **Awaiting Independent Human Ground-Truth Annotation**  
**Strict Blinding Rule**: FlagLens has **not** been executed on these candidate interaction pairs, and **no ground-truth labels have been assigned** in this document or in [`external_review_template.csv`](./external_review_template.csv).

---

## 1. Real-World Open-Source Consumer Repository Survey (Static Inspection Only)

All repositories below are real Python applications (SDK-only libraries such as `microsoft/FeatureManagement-Python` and `Flaggle/flaggle-python` were excluded from this benchmark). Code was inspected purely statically; no external code was executed.

| Repository | Commit SHA | License | Total `.py` / App Core `.py` | Flag Detection Patterns Observed | Candidate Multi-Flag Call Sites (Static) | Unsupported Constructs for Current FlagLens (`v8`) | Suitability Verdict |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| [`hypothesis/h`](https://github.com/hypothesis/h) | `30ef997a35b1570748e4b015cecba707727a1f15` | BSD-2-Clause | `931` / `348` | `request.feature("name")`, `self.request.feature("name")` (`15` sites) | `h/session.py:168,216`; `h/views/groups.py:25,77-80`; `h/views/accounts.py:118-120` | Custom `request.feature(...)` signature; dynamic f-string flag `f"log_in_with_{...}"` (`accounts.py:513`); Pyramid view dispatch | **Suitable for Human Annotation** *(tests real app interaction behavior & unsupported-SDK gap)* |
| [`mozilla/kitsune`](https://github.com/mozilla/kitsune) | `b17e2457a9e6e875f7524dbd0605a2880a3b7a23` | BSD-3-Clause | `1130` / `732` | `django-waffle`: `waffle.switch_is_active("slug")` (`15`), `sample_is_active` (`1`), `flag_is_active` (`1`) | `kitsune/llm/tasks.py:26-38`; `kitsune/users/tasks.py:49,182` | `waffle.*_is_active(...)` API; Celery `@shared_task`; Django ORM queries; hyphenated flag slugs | **Suitable for Human Annotation** *(tests real `if/elif` & Celery task interactions)* |
| [`readthedocs/readthedocs.org`](https://github.com/readthedocs/readthedocs.org) | `6bf287910ec97e59e3afed4451555150bd8c28c1` | MIT | `996` / `614` | `project.has_feature(Feature.FLAG)` (`40` sites) | `readthedocs/core/utils/__init__.py:177,257,371`; `readthedocs/projects/tasks/builds.py:836-856`; `readthedocs/projects/tasks/mixins.py:45-51`; `readthedocs/core/views/hooks.py:114-124` | `has_feature(Feature.ENUM)` pattern; dynamic `has_feature(feature)` (`models.py:1505`); Celery queues; EC2/builder RPC | **Suitable for Human Annotation** *(richest real multi-flag build pipeline; 8 co-occurring files)* |
| [`Azure/AppConfiguration`](https://github.com/Azure/AppConfiguration) (`examples/Python`) | `0c754c1eb368f8769a5116bc78c112e1ed7aed23` | MIT | `16` / `15` | `feature_manager.is_enabled("Beta")` (`2` files) | None (`python-django-webapp-sample/hello_azure/views.py:14` and `python-flask-webapp-sample/app.py:48` each check only 1 flag) | Django/Flask framework wiring | **Unsuitable for Pairwise Benchmark** *(only 1 flag per sample app → 0 pairs)* |

---

## 2. Dataset Partition & Leakage Prevention Policy

To prevent circular tuning or cross-split leakage, repositories are partitioned strictly at the **whole-repository level**:

1. **Development / Design Fixtures (`dev`)** — *frozen from v1–v4*:
   - `sample_app`, `test_fixtures/doc_processor`, `test_fixtures/booking_service`, `test_fixtures/oop_services`.
   - Used for regression tests and feature engineering; **never** reported as generalization accuracy.
2. **Internal Synthetic Diagnostic / Held-Out Sets** — *frozen historical v5/v6 baselines*:
   - `benchmark/held_out/` (`telemetry_ingest`, `loan_underwriting`, `inventory_allocator`, `release_orchestrator`) and `benchmark/v6_independent/` (`webhook_router`, `cache_coordinator`).
   - Preserved byte-for-byte via SHA-256; treated as synthetic reference sets rather than real-world generalization proof.
3. **External SDK Stress Fixtures** — *bug-finding & negative checks*:
   - `microsoft/FeatureManagement-Python` (`dda4f072...`) and `Flaggle/flaggle-python` (`7522c2df...`).
   - Excluded from consumer-app interaction recall because both are SDK libraries with `0` business-logic flag pairs.
4. **Final Independent External Evaluation Set (`external_held_out`)** — *pending human review*:
   - `hypothesis/h` (`30ef997a...`), `mozilla/kitsune` (`b17e2457...`), `readthedocs/readthedocs.org` (`6bf28791...`).
   - Analyzer changes, flag-discovery extensions, or risk-scoring weights **must be frozen** before running FlagLens on any project in this split.

---

## 3. Blinded Human Annotation Protocol

Human reviewers must complete [`external_review_template.csv`](./external_review_template.csv) **before** any automated analyzer output is generated or shown.

### Reviewer Workflow
1. **Strict Blinding**: Reviewers receive only the pinned commit SHA, repository source path/files, flag pair identifiers, and neutral line-level `factual_code_context` in `external_review_template.csv`. FlagLens predictions, scores, and evidence logs **must not** be shared until Step 5 locks the labels.
2. **Static Code Inspection Only**: Reviewers trace callers, callees, shared state (DB models, Celery options, request dictionaries, external dispatch), and control-flow exclusivity directly from source without executing external services.
3. **Allowed Labels** (`label_risky_safe_ambiguous_unsupported`):
   - `Risky`: Enabling both flags simultaneously creates a documented behavioral failure, contradictory option/state mutation, or silent suppression (`if/elif` overriding a non-fallback action).
   - `Safe`: Both flags operate on disjoint state or compose safely across combined execution paths.
   - `Ambiguous`: Static source context alone is insufficient (e.g., hidden in external worker repo such as `readthedocs-builder` or dynamic DB configuration) to decide `Risky` vs `Safe`.
   - `Unsupported`: Relies on flag constructs or dynamic dispatch explicitly outside the target evaluation task (note whether assessing **end-to-end semantic ground truth** vs **supported-pattern subset**).
4. **Dual Review & Inter-Rater Agreement**:
   - Assign **at least two independent reviewers** (`reviewer_identity`, e.g., `R1`, `R2`) who do not share answers prior to submission.
   - Record raw agreement and Cohen's kappa ($\kappa$) across non-blank annotations.
   - Resolve disagreements through a documented adjudication pass with recorded rationale (`reviewer_reasoning`).
5. **Lock & Freeze Ground Truth**:
   - Commit hashed ground-truth JSON/CSV **before** executing FlagLens on `hypothesis/h`, `mozilla/kitsune`, or `readthedocs/readthedocs.org`.

---

## 4. Reproducible Post-Annotation Evaluation Rules

Once human ground truth is frozen:
- Run FlagLens (`v8` or frozen candidate version) **strictly in static-only mode** (no importing/running target apps).
- Report metrics **separately** for:
  1. **Supported-pattern subset** vs. **Full real-world consumer apps** (so unsupported flag APIs like `waffle.switch_is_active`, `request.feature`, and `project.has_feature` are transparently measured as missed flags rather than hidden).
  2. **Per-repository confusion counts (`TP`, `FP`, `TN`, `FN`)**, precision, recall, and F1—noting explicitly that multiple pairs sampled from the same repository are **clustered (not i.i.d.)**, so repository count ($k = 3$) limits statistical generalization claims.
- Track `Ambiguous` rows separately in a sensitivity table rather than discarding them silently.
