# AI-Assisted Exploratory External Evaluation

> **Stage Designation**: **AI-Assisted Exploratory External Evaluation** *(No independent human ground-truth validation exists; quantitative external precision, recall, and F1 are unverified and intentionally uncomputed.)*  
> **Companion Status & Artifacts**: [`EXTERNAL_EVALUATION_STATUS.md`](./EXTERNAL_EVALUATION_STATUS.md) | [`independent_ai_source_review.csv`](./independent_ai_source_review.csv) | [`external_review_blind.csv`](./external_review_blind.csv) | [`external_existing_predictions.json`](./external_existing_predictions.json) | [`FINAL_COMPATIBILITY_REPORT.md`](./FINAL_COMPATIBILITY_REPORT.md)

---

## 1. Purpose, Scope, and Explicit Disclaimers

This report consolidates an **AI-Assisted Exploratory External Evaluation** across `11` candidate feature-flag pairs drawn from `3` real-world open-source Python applications, audited statically against pinned repository commits:

| Repository | Pinned Commit SHA | Companion Checkout Inspected (Static Only) | Candidate Pairs |
| :--- | :--- | :--- | :--- |
| `hypothesis/h` | `30ef997a35b1570748e4b015cecba707727a1f15` | `hypothesis/client` @ `1c9d82c8beed244d42cb2f685ae17fdf4824ad70` | `ext_h_01` – `ext_h_04` |
| `mozilla/kitsune` | `b17e2457a9e6e875f7524dbd0605a2880a3b7a23` | — | `ext_kitsune_01` – `ext_kitsune_02` |
| `readthedocs/readthedocs.org` | `6bf287910ec97e59e3afed4451555150bd8c28c1` | `readthedocs/readthedocs-builder` @ `179ee8025980ae9748e35190b0c112d1667032a1` | `ext_readthedocs_01` – `ext_readthedocs_05` |

### Critical Research Boundaries

1. **No Independent Human Ground Truth**: Both assessments compared here—**Review A** ([`independent_ai_source_review.csv`](./independent_ai_source_review.csv)) and **Review B** (the deeper multi-file & companion-repo static audit)—are **AI-assisted static reviews**. Neither represents independent human annotation under [`EXTERNAL_LABELING_PROTOCOL.md`](./EXTERNAL_LABELING_PROTOCOL.md).
2. **No Human Review Planned for This Stage**: `benchmark/external_review_blind.csv` remains unpopulated (`0 / 11` human labels), and no human labeling stage is planned for this exploratory phase.
3. **External Accuracy Unverified**: Because verified ground-truth labels do not exist, external precision, recall, F1-score, and confusion matrices **cannot be established** and remain uncomputed (`None` in [`backend/evaluate_external.py`](../backend/evaluate_external.py)).
4. **Strict Separation from Synthetic Benchmarks**: Existing `v5` and `v6` synthetic benchmark datasets, results (`benchmark/results/*`), and pre-existing static FlagLens predictions ([`external_existing_predictions.json`](./external_existing_predictions.json)) remain completely untouched and must not be conflated with this exploratory audit.
5. **No External Code Execution**: All repositories were inspected strictly statically on disk; no external application or test code was executed.

---

## 2. Comparison of Two AI-Assisted Reviews (`11` Candidate Pairs)

Review A primarily audited the initial pinned Python files and noted cross-boundary gaps where frontend or remote builder behavior lived outside those files. Review B extended the static trace into in-repo TypeScript/React modules (`hypothesis/h` TSX assets and `hypothesis/client`), downstream ORM/sync helpers (`delete_versions_from_db`, `anonymize_user`, `delete_user_pipeline`), and the companion `readthedocs/readthedocs-builder` repository.

- **Exact Matches (`5 / 11`)**: `ext_h_01` (`NEGATIVE`), `ext_kitsune_01` (`NEGATIVE`), `ext_readthedocs_01` (`AMBIGUOUS`), `ext_readthedocs_03` (`NEGATIVE`), `ext_readthedocs_05` (`NEGATIVE`).
- **Disagreements (`6 / 11`)**: `ext_h_02`, `ext_h_03`, `ext_h_04`, `ext_kitsune_02`, `ext_readthedocs_02`, `ext_readthedocs_04`.

| Pair ID | Repository & Flags | Review A | Review B (Deep Trace) | Pre-Existing FlagLens Prediction | Status / Core Difference |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `ext_h_01` | `hypothesis/h`<br/>`instructor_survey` + `instructor_survey_ask_again` | `NEGATIVE` (`HIGH`) | `NEGATIVE` *(with residual UI edge case)* | `LOW` (`20`) | **Agree** — Intentional prerequisite; companion client trace shows `inert` trap only on single-flag mid-session kill-switch toggle (`OFF`). |
| `ext_h_02` | `hypothesis/h`<br/>`group_members` + `group_type` | `UNSUPPORTED` (`MEDIUM`) | `NEGATIVE` | `LOW` (`20`) | **Disagree** — Review A inspected only Python (`h/views/groups.py`); Review B traced in-repo React/TSX components showing disjoint UI & API fields. |
| `ext_h_03` | `hypothesis/h`<br/>`group_moderation` + `pre_moderation` | `UNSUPPORTED` (`LOW`) | `NEGATIVE` | `LOW` (`20`) | **Disagree** — Review A stopped at Python `_js_config`; Review B traced group settings & `hypothesis/client` sidebar inline moderation UI, finding separate controls (one subtle settings-tab hiding UX asymmetry under `OFF/ON`). |
| `ext_h_04` | `hypothesis/h`<br/>`log_in_with_google` + `log_in_with_orcid` | `UNSUPPORTED` (`MEDIUM`) | `NEGATIVE` | `LOW` (`20`) | **Disagree** — Review A stopped at Python `_js_config`; Review B verified additive `||` UI rendering and disjoint OIDC backend routes. |
| `ext_kitsune_01` | `mozilla/kitsune`<br/>`auto-question-classifier` + `flagit-spam-autoflag` | `NEGATIVE` (`MEDIUM`) | `NEGATIVE` | `LOW` (`30`) | **Agree** — Explicit `if/elif` branch + `process_moderation_queue` backlog handoff; non-overlapping execution per classifier run. |
| `ext_kitsune_02` | `mozilla/kitsune`<br/>`cleanup-expired-users` + `enable-account-deletion` | `POSITIVE` (`HIGH`) | `AMBIGUOUS` *(policy intent unknown)* | `LOW` (`20`) | **Disagree** — Both confirm `cleanup_expired_users` hard-deletes regardless of `enable-account-deletion=OFF`; Review B marks `AMBIGUOUS` because git history (`5a42181a`) scoped `enable-account-deletion` to FxA webhooks. |
| `ext_readthedocs_01` | `readthedocs/readthedocs.org`<br/>`Feature.BUILD_NO_ACKS_LATE` + `Feature.USE_BUILD_ISOLATED` | `AMBIGUOUS` (`MEDIUM`) | `AMBIGUOUS` | `LOW` (`30`) | **Agree** — `trigger_build` drops `acks_late=False` before `submit_to_build_isolated`, and `readthedocs-builder` hardcodes `task_acks_late = True` (`TASK_TIME_LIMIT = 7200`, `visibility_timeout = 18000`); retry/lock behavior under redelivery cannot be proven harmful purely statically. |
| `ext_readthedocs_02` | `readthedocs/readthedocs.org`<br/>`Feature.KEEP_BUILD_ISOLATED_INSTANCE` + `Feature.USE_BUILD_ISOLATED` | `AMBIGUOUS` (`MEDIUM`) | `NEGATIVE` | `LOW` (`30`) | **Disagree** — Review A lacked `readthedocs-builder` worker code; Review B inspected `worker/worker/tasks.py` & `instance.py` and confirmed clean `no_self_terminate` handling and queue cancellation. |
| `ext_readthedocs_03` | `readthedocs/readthedocs.org`<br/>`Feature.BUILD_FULL_CLEAN` + `Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH` | `NEGATIVE` (`HIGH`) | `NEGATIVE` | `LOW` (`30`) | **Agree** — `UpdateDocsTask.after_return` runs `clean_build()` synchronously before `retire_builder()`. |
| `ext_readthedocs_04` | `readthedocs/readthedocs.org`<br/>`Feature.SKIP_SYNC_BRANCHES` + `Feature.SKIP_SYNC_TAGS` | `NEGATIVE` (`MEDIUM`) | `POSITIVE` *(legacy path)* | `LOW` (`20`) | **Disagree** — Review A stopped at `mixins.py` kwargs; Review B traced `sync_versions_task` -> `delete_versions_from_db`, finding missing both-skip early guard on the legacy path vs. `readthedocs-builder`. |
| `ext_readthedocs_05` | `readthedocs/readthedocs.org`<br/>`Feature.SKIP_SYNC_VERSIONS` + `Feature.USE_BUILD_ISOLATED` | `NEGATIVE` (`HIGH`) | `NEGATIVE` | `LOW` (`20`) | **Agree** — `trigger_sync_versions` exits early on `SKIP_SYNC_VERSIONS` before checking `USE_BUILD_ISOLATED`. |

---

## 3. Detailed Source-Supported Interaction Findings & Evidence

### A. Disagreement Resolutions & Notable Cross-Boundary Mechanisms

1. **`ext_readthedocs_04` (`Feature.SKIP_SYNC_BRANCHES` + `Feature.SKIP_SYNC_TAGS`) — Legacy Path Missing Guard vs. Isolated Worker**:
   - **Verified source behavior**: `SyncRepositoryMixin.sync_versions` (`readthedocs/projects/tasks/mixins.py:32-87`) translates `SKIP_SYNC_TAGS` / `SKIP_SYNC_BRANCHES` into `include_tags` / `include_branches` passed to `vcs_repository.lsremote` and then invokes `sync_versions_task(..., tags_data, branches_data)` (`readthedocs/projects/tasks/mixins.py` / `git.py:423-424`).
   - **Independent flag risk (`ON/OFF`, `OFF/ON`)**: `delete_versions_from_db` (`readthedocs/api/v2/utils.py:169-266`) treats empty tag or branch payloads as absent remote refs, deleting inactive versions of whichever type was skipped (tags or branches).
   - **Combined amplification on `ON/ON`**: In companion `readthedocs/readthedocs-builder` (`worker/worker/tasks.py:369-370`), the worker explicitly short-circuits with `if not include_tags and not include_branches: return`. The legacy in-repo path in `readthedocs/readthedocs.org` lacks that combined guard and passes `tags_data=[]` and `branches_data=[]` together into `sync_versions_task`, purging **all** inactive versions across both branches and tags and queueing `DELETE_VERSION_ACTION` for active versions.
   - **Why Review A & B disagreed**: Review A stopped at `mixins.py:30-47` (`NEGATIVE`); tracing `delete_versions_from_db` and the builder guard surfaced a source-supported **combined legacy-path failure (`POSITIVE`)**, though production trigger frequency on `USE_BUILD_ISOLATED=True` deployments remains unexecuted.

2. **`ext_kitsune_02` (`cleanup-expired-users` + `enable-account-deletion`) — Deletion Policy Split + `last_login` Exposure**:
   - **Verified source behavior**: `process_event_delete_user` (`kitsune/users/tasks.py:49` range) checks `enable-account-deletion`; when `OFF`, it calls `anonymize_user` (`kitsune/users/utils.py:171-192`) instead of `delete_user_pipeline`. Independently, `cleanup_expired_users` (`kitsune/users/tasks.py:178-196`) checks `cleanup-expired-users` and directly schedules `delete_user_pipeline` for users with `last_login < USER_INACTIVITY_DAYS` (`1095`), without consulting `enable-account-deletion`. Additionally, `anonymize_user` preserves `User.last_login`.
   - **Combined consequence (`ON/OFF`)**: Enabling inactivity cleanup while keeping `enable-account-deletion` `OFF` still executes `delete_user_pipeline` on expired users—including accounts previously anonymized by FxA deletion requests once their preserved `last_login` crosses `1095` days.
   - **Why Review A & B disagreed**: Both reviews confirm the exact code behavior; Review A labeled it `POSITIVE` as an apparent kill-switch bypass, whereas Review B flagged `AMBIGUOUS` because commit `5a42181a` introduced `enable-account-deletion` specifically for FxA webhook deletions before `cleanup-expired-users` was written, leaving intended cross-feature policy unconfirmed without maintainer specification.

3. **`ext_readthedocs_01` (`Feature.BUILD_NO_ACKS_LATE` + `Feature.USE_BUILD_ISOLATED`) — Dropped Task Option Across Boundary**:
   - **Verified source behavior**: `prepare_build` (`readthedocs/core/utils/__init__.py:176-182`) sets `options["acks_late"] = False` on the legacy `update_docs_task` signature. When `USE_BUILD_ISOLATED` is active, `trigger_build` (`readthedocs/core/utils/__init__.py:257-260`) discards `options` and calls `submit_to_build_isolated` (`readthedocs/core/utils/__init__.py:386-396`) without propagating `acks_late=False`.
   - **Companion builder confirmation**: `readthedocs/readthedocs-builder` (`worker/worker/celery.py:81,102-108`) configures `task_acks_late = True` with `TASK_TIME_LIMIT = 7200` and `visibility_timeout = 18000` (`5h`).
   - **Remaining ambiguity**: Both reviews agree (`AMBIGUOUS`): the override is demonstrably dropped on isolated builds, while actual redelivery/timeout duplication consequences depend on Celery broker visibility timing and builder runtime behavior not exercised statically.

4. **`ext_readthedocs_02` (`Feature.KEEP_BUILD_ISOLATED_INSTANCE` + `Feature.USE_BUILD_ISOLATED`) — Resolved by Companion Repository**:
   - **Verified source behavior**: `instance_release` (`model_views.py:439-442`, `ec2.py:231-256`) returns `KEPT` and clears autoscaling protection; `readthedocs-builder` (`worker/worker/tasks.py:555,577-605`, `instance.py:50-87`) cancels queue consumption (`cancel_task_queue`) and checks `no_self_terminate` to skip `poweroff()`.
   - **Why Review A & B disagreed**: Review A lacked `readthedocs-builder` visibility (`AMBIGUOUS`); inspecting the pinned companion repo confirmed coordinated parent/child retention (`NEGATIVE`). AWS EC2 teardown guarantees remain unexecuted.

5. **`ext_h_02`, `ext_h_03`, `ext_h_04` (`hypothesis/h` + `hypothesis/client`) — Frontend TSX Verification**:
   - **Why Review A & B disagreed**: Review A audited only Python view exports (`h/views/groups.py`, `h/views/accounts.py`) and marked all three `UNSUPPORTED`. Because `hypothesis/h` embeds its React/TSX admin & auth components in the same repository (plus `hypothesis/client` for the annotation sidebar), Review B verified each pair directly:
     - `ext_h_02` (`group_members` + `group_type`): Independent UI controls and API schema fields (`h/views/groups.py:25-33,77-78`, `CreateEditGroupForm.tsx:109-111,228-232,272-302`, `GroupFormHeader.tsx:22,57-66`, `EditGroupMembersForm.tsx:192-428`, `h/schemas/api/group.py:15-25`) -> `NEGATIVE`.
     - `ext_h_03` (`group_moderation` + `pre_moderation`): `pre_moderation` gates creation checkbox & API write (`h/schemas/api/group.py:72-75`); `group_moderation` gates the **Moderation** tab in `GroupFormHeader.tsx:23,67-71` and `GroupModeration.tsx`. Under `OFF/ON`, pre-moderated groups can be created while the Group Settings Moderation tab stays hidden, though direct `/moderation` URL access and `hypothesis/client` inline sidebar moderation (`src/sidebar/components/moderation/ModerationControl.tsx:31,84-99`) remain functional -> `NEGATIVE` *(minor settings-tab UX asymmetry under `OFF/ON`)*.
     - `ext_h_04` (`log_in_with_google` + `log_in_with_orcid`): Additive `||` conditionals in UI (`LoginAppRoot.tsx:38-58`, `LoginForm.tsx:95-116`, `SignupSelectForm.tsx:42-57`, `AccountSettingsForms.tsx:214-243`) backed by separate routes (`h/views/accounts.py:118-119,510-545`, `h/views/account_signup.py:160-165,503-508,647-657`, `h/views/oidc.py:321-345`) -> `NEGATIVE`.

### B. Pairs With Review Agreement on Benign Control Structures

- **`ext_h_01` (`instructor_survey` + `instructor_survey_ask_again`)**: Both reviews classify as `NEGATIVE` (`h/models/feature.py:30-40`, `h/session.py:120-121,168-222`, `h/views/api/profile.py:72-125`, `h/services/user.py:211-239`). `ask_again=OFF` returns HTTP 200 and unmounts `<InstructorSurveyPanel />`. Companion `hypothesis/client` inspection (`HypothesisApp.tsx:185-201`, `session.ts:315-328`) shows a single-flag kill-switch UI hazard if an operator disables `instructor_survey` mid-session while a user submits the already-open form (`HTTP 400` leaves `<main inert={surveyShown}>` locked until reload or `session-change`), which does not depend on `instructor_survey_ask_again`.
- **`ext_kitsune_01` (`auto-question-classifier` + `flagit-spam-autoflag`)**: Explicit `if/elif` priority branch (`kitsune/questions/models.py:211-212`, `kitsune/llm/tasks.py:17-38,43-98`) plus `process_moderation_queue` (`kitsune/questions/utils.py:156-164,222-272`). No concurrent conflict found.
- **`ext_readthedocs_03` (`Feature.BUILD_FULL_CLEAN` + `Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH`)**: Synchronous `clean_build()` finishes prior to `retire_builder()` in `UpdateDocsTask.after_return` (`builds.py:475-490,797-856`, `utils.py:43-90,146-160,372-398`).
- **`ext_readthedocs_05` (`Feature.SKIP_SYNC_VERSIONS` + `Feature.USE_BUILD_ISOLATED`)**: Early-return guard on `SKIP_SYNC_VERSIONS` executes before checking `USE_BUILD_ISOLATED` (`hooks.py:114-126`, `test_trigger_sync_versions.py:82-88`).

---

## 4. Methodological Limitations & Remaining Uncertainty

1. **Both Reviews Are AI-Assisted**: Review A and Review B reflect automated static reading only; neither replaces domain-expert human annotation, maintainer confirmation, or dynamic tests.
2. **Pre-Existing FlagLens Coverage vs. Deep Source Semantics**: All `11` pairs scored `LOW` (`20–30 / 100`) under FlagLens's frozen static analyzer because the meaningful interactions observed in `ext_readthedocs_04`, `ext_kitsune_02`, and `ext_readthedocs_01` cross Celery task boundaries, ORM tables (`delete_versions_from_db`, `User.last_login`), external service boundaries (`readthedocs-builder`), or frontend JSON exports (`_js_config`).
3. **Unresolved Runtime Semantics**:
   - Real Celery redelivery rates and visibility-timeout races under `ext_readthedocs_01`.
   - Maintainer policy intent for `ext_kitsune_02` (`enable-account-deletion` scope vs. inactivity cleanup).
   - Deployment prevalence of legacy vs. isolated `sync_versions` execution for `ext_readthedocs_04`.
4. **Why Quantitative Metrics Are Withheld**: Without adjudicated human ground-truth labels in [`external_review_blind.csv`](./external_review_blind.csv), computing precision, recall, or F1 against AI-generated labels would introduce circularity and overstate scientific validation.
