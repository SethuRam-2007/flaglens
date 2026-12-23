# FlagLens External Evaluation Status

**Overall Status**: **`PENDING`** *(Human ground-truth labels unavailable — exploratory AI-assisted stage closed)*  
**Last Verified**: `2026-12-23`  
**Evaluation Gate Check**: `python backend/evaluate_external.py` prints `Independent external evaluation pending: human ground-truth labels required.` (`completed_reviews = 0 / 11`).

> **Research Stage Notice**: No human review is planned for this stage. The `11` candidate pairs below were investigated exclusively through an **AI-Assisted Exploratory External Evaluation** ([`AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md`](./AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md) and [`independent_ai_source_review.csv`](./independent_ai_source_review.csv)). Because independent human ground-truth labels are unavailable, **quantitative external accuracy (precision, recall, F1-score) is unverified** and remains uncomputed. Synthetic `v5`/`v6` benchmark artifacts and historical SHA-256 hashes remain completely separate and unchanged.

---

## 1. Candidate Inventory & Evidence Verification (`11 / 11` Verified)

All `11` candidate pairs across the `3` pinned external open-source consumer applications were audited against local pinned repository checkouts:

| Repo & Pinned Commit SHA | Candidate IDs (`Pair ID`) | Flag Pair | Verified File, Scope & Line Range | Cross-Boundary / Missing Context Notes | Human Review Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `hypothesis/h`<br/>`30ef997a35b1570748e4b015cecba707727a1f15` | `ext_h_01` | `instructor_survey` + `instructor_survey_ask_again` | `h/session.py:168`, `h/session.py:198-216` (`can_answer_edu_role_survey`, `show_edu_role_survey`) | Full Python logic visible in `h/session.py`; runtime depends on `request.user.survey_responses` DB records | `PENDING` |
| `hypothesis/h`<br/>`30ef997a35b1570748e4b015cecba707727a1f15` | `ext_h_02` | `group_members` + `group_type` | `h/views/groups.py:25,77-78` (`GroupCreateEditController.create`, `_js_config`) | Python export verified; downstream client behavior lives in frontend JS templates/assets | `PENDING` |
| `hypothesis/h`<br/>`30ef997a35b1570748e4b015cecba707727a1f15` | `ext_h_03` | `group_moderation` + `pre_moderation` | `h/views/groups.py:79-80` (`GroupCreateEditController._js_config`) | Python export verified; downstream frontend moderation UX lives outside static Python snippet | `PENDING` |
| `hypothesis/h`<br/>`30ef997a35b1570748e4b015cecba707727a1f15` | `ext_h_04` | `log_in_with_google` + `log_in_with_orcid` | `h/views/accounts.py:118-119` (`_js_config`) | Python export verified; OAuth template/UI behavior resides in client JS/templates | `PENDING` |
| `mozilla/kitsune`<br/>`b17e2457a9e6e875f7524dbd0605a2880a3b7a23` | `ext_kitsune_01` | `auto-question-classifier` + `flagit-spam-autoflag` | `kitsune/llm/tasks.py:26-38` (`question_classifier`) | Exact `if/elif` branch verified in file; external LLM/moderation queue effects depend on Celery/ORM runtime | `PENDING` |
| `mozilla/kitsune`<br/>`b17e2457a9e6e875f7524dbd0605a2880a3b7a23` | `ext_kitsune_02` | `cleanup-expired-users` + `enable-account-deletion` | `kitsune/users/tasks.py:49,182-193` (`process_event_delete_user`, `cleanup_expired_users`) | Exact switch checks verified; `delete_user_pipeline` vs `anonymize_user` and async task dispatch require inspecting callees/ORM | `PENDING` |
| `readthedocs/readthedocs.org`<br/>`6bf287910ec97e59e3afed4451555150bd8c28c1` | `ext_readthedocs_01` | `Feature.BUILD_NO_ACKS_LATE` + `Feature.USE_BUILD_ISOLATED` | `readthedocs/core/utils/__init__.py:177,257` (`prepare_build`, `trigger_build`) | Exact lines verified; isolated builder vs Celery queue semantics involve async dispatch & external runner behavior | `PENDING` |
| `readthedocs/readthedocs.org`<br/>`6bf287910ec97e59e3afed4451555150bd8c28c1` | `ext_readthedocs_02` | `Feature.KEEP_BUILD_ISOLATED_INSTANCE` + `Feature.USE_BUILD_ISOLATED` | `readthedocs/core/utils/__init__.py:257,371` (`trigger_build`, `submit_to_build_isolated`) | Exact lines verified; instance retention behavior spans isolated builder service/API boundary | `PENDING` |
| `readthedocs/readthedocs.org`<br/>`6bf287910ec97e59e3afed4451555150bd8c28c1` | `ext_readthedocs_03` | `Feature.BUILD_FULL_CLEAN` + `Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH` | `readthedocs/projects/tasks/builds.py:836-856` (`BuildTask` cleanup) | Exact boolean guard (`not is_clean or ...`) verified in Python source | `PENDING` |
| `readthedocs/readthedocs.org`<br/>`6bf287910ec97e59e3afed4451555150bd8c28c1` | `ext_readthedocs_04` | `Feature.SKIP_SYNC_BRANCHES` + `Feature.SKIP_SYNC_TAGS` | `readthedocs/projects/tasks/mixins.py:45-51` (`SyncRepositoryMixin.sync_versions`) | Exact Python argument construction verified; downstream effect depends on `vcs_repository.lsremote(...)` | `PENDING` |
| `readthedocs/readthedocs.org`<br/>`6bf287910ec97e59e3afed4451555150bd8c28c1` | `ext_readthedocs_05` | `Feature.SKIP_SYNC_VERSIONS` + `Feature.USE_BUILD_ISOLATED` | `readthedocs/core/views/hooks.py:114,124` | Exact early-return guard before `USE_BUILD_ISOLATED` verified in Python source | `PENDING` |

---

## 2. Review Readiness & Exploratory Closure Summary

- **Candidate pairs investigated (AI-assisted exploratory stage)**: `11 / 11` (`ext_h_01`–`ext_h_04`, `ext_kitsune_01`–`ext_kitsune_02`, `ext_readthedocs_01`–`ext_readthedocs_05`) across `3` pinned external repositories plus companion frontends/builders; consolidated findings and Review A vs. Review B comparison are documented in [`AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md`](./AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md).
- **Verified evidence coverage**: `11 / 11` pinned commit SHAs, file paths, function/class scopes, and exact source line numbers verified against real checkouts.
- **Completed independent human reviews**: `0 / 11` (human ground truth is unavailable, and **no human review is planned for this stage**).
- **Prepared labeling artifacts (preserved)**: Blind review sheet ([`external_review_blind.csv`](./external_review_blind.csv)), protocol ([`EXTERNAL_LABELING_PROTOCOL.md`](./EXTERNAL_LABELING_PROTOCOL.md)), frozen pre-existing predictions ([`external_existing_predictions.json`](./external_existing_predictions.json)), separate AI-assisted CSV ([`independent_ai_source_review.csv`](./independent_ai_source_review.csv)), comparison CLI ([`backend/evaluate_external.py`](../backend/evaluate_external.py)), and automated script tests ([`backend/test_external_evaluation.py`](../backend/test_external_evaluation.py)).
- **Accuracy metrics status**: Intentionally **unverified and uncomputed (`None`)** because human ground-truth labels are unavailable; AI-assisted reviews do not substitute for human ground truth, and existing synthetic `v5` / `v6` benchmarks remain strictly separate.

---

## 3. Known External Detection Limitations

- Pre-existing static FlagLens predictions recorded in [`FINAL_COMPATIBILITY_REPORT.md`](./FINAL_COMPATIBILITY_REPORT.md) and [`external_existing_predictions.json`](./external_existing_predictions.json) assigned `LOW` (`20–30 / 100`) to all `11 / 11` candidate pairs (and `0 / 276` `MEDIUM` or `HIGH` across the three repositories overall).
- Primary technical barriers observed on real-world web architectures:
  1. Cross-boundary flows via frontend JSON config exports (`_js_config`), Celery task dispatch (`.delay()` / `.apply_async()`), Django ORM persistence, and remote builder RPCs are not bridged by intra-Python call graphs.
  2. Dynamic flag expressions, unannotated model-form receivers, and inheritance/MRO remain unresolved statically.
  3. Because sample size is `11` pairs clustered across `3` repositories, even post-annotation metrics will serve as diagnostic external evidence rather than broad statistical generalization.
