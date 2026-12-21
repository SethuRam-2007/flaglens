# FlagLens Controlled A/B Performance Comparison

**Objective**: Determine through controlled alternating unprofiled trials whether local per-file binding reuse in [`backend/app/discovery/scanner.py`](../backend/app/discovery/scanner.py) improves execution performance without changing outputs or memory behavior.

---

## 1. Environment & Methodology

- **Operating System**: `Windows-11-10.0.26300-SP0`
- **Python Interpreter**: `Python 3.14.7` (`64 bit (AMD64)`)
- **Pinned Dependencies**: `fastapi==0.168.1`, `networkx==3.7`, `pydantic==2.14.4`, `pytest==9.2.0`, `uvicorn==0.57.0`, `httpx==0.29.0`, `python-multipart==0.0.36`
- **Analyzer Configuration**: Sequential unprofiled subprocesses (`skip_syntax_errors=True`, 4 stages: `discover_flags_with_diagnostics` $\rightarrow$ `collect_unsupported_constructs` $\rightarrow$ `build_graph` + `save_graph` $\rightarrow$ `detect_risks`); zero external application execution.
- **Schedule**: 3 trials per variant per repository (`18` trials total) in alternating order **`A, B, B, A, A, B`** (`A-B`, `B-A`, `A-B`) to control for OS page cache warmup and background CPU/thermal drift.

---

## 2. Git Revisions & Variant Isolation

- **Base Committed SHA (`HEAD`)**: `6f3c41bf0253f258a39f73293358f0e1feecfeec`
- **Variant A (Baseline)**: Isolated copy of `backend/` at `HEAD` (`6f3c41bf0253f258a39f73293358f0e1feecfeec`).
- **Variant B (Optimized)**: Isolated copy of working tree `backend/` with local per-file `waffle_bindings_by_file` / `feature_bindings_by_file` reuse in `app/discovery/scanner.py`.
- **Snapshot Diff Verification**: `git diff --no-index --stat A/backend B/backend` confirmed **exact single-file difference**:
  `app/discovery/scanner.py | 73 +++++++++++++++++++++---------` (`1 file changed, 61 insertions(+), 12 deletions(-)`).
- **Evaluated Pinned Repositories**:
  - `hypothesis/h`: `30ef997a35b1570748e4b015cecba707727a1f15`
  - `mozilla/kitsune`: `b17e2457a9e6e875f7524dbd0605a2880a3b7a23`
  - `readthedocs/readthedocs.org`: `6bf287910ec97e59e3afed4451555150bd8c28c1`

---

## 3. Individual Trial Results (`18 / 18` Succeeded)

*(Executed in alternating `A-B`, `B-A`, `A-B` order per repository; all durations in `ms`, RSS in `MB`.)*

### `hypothesis/h` (`929` scanned files, `10` flags, `45` pairs)

| Order | Variant | Trial | Status | Total (ms) | Discovery (ms) | Graph (ms) | Risk (ms) | Peak RSS (MB) |
| :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| 1 | **A** | 1 | `success` | `35,517.86` | `7,024.63` | `10,863.96` | `14,059.11` | `280.60` |
| 2 | **B** | 1 | `success` | `25,311.75` | `4,748.11` | `7,643.61` | `10,430.55` | `281.67` |
| 3 | **B** | 2 | `success` | `27,148.59` | `4,849.99` | `7,940.91` | `11,431.10` | `280.46` |
| 4 | **A** | 2 | `success` | `32,817.74` | `5,694.79` | `10,122.56` | `14,299.79` | `280.48` |
| 5 | **A** | 3 | `success` | `30,100.00` | `6,560.91` | `8,692.17` | `11,960.18` | `281.23` |
| 6 | **B** | 3 | `success` | `27,059.34` | `4,120.49` | `7,991.63` | `12,342.49` | `281.11` |

### `mozilla/kitsune` (`1,130` scanned files, `13` flags, `78` pairs)

| Order | Variant | Trial | Status | Total (ms) | Discovery (ms) | Graph (ms) | Risk (ms) | Peak RSS (MB) |
| :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| 1 | **A** | 1 | `success` | `86,485.05` | `15,149.35` | `23,545.55` | `41,393.26` | `605.28` |
| 2 | **B** | 1 | `success` | `73,163.34` | `10,568.39` | `18,880.95` | `37,788.18` | `607.26` |
| 3 | **B** | 2 | `success` | `86,581.08` | `9,567.56` | `21,003.69` | `50,328.87` | `606.84` |
| 4 | **A** | 2 | `success` | `84,287.93` | `12,952.10` | `23,328.32` | `42,114.69` | `606.93` |
| 5 | **A** | 3 | `success` | `90,400.48` | `12,956.00` | `26,920.42` | `44,572.80` | `606.62` |
| 6 | **B** | 3 | `success` | `80,281.00` | `10,644.58` | `21,629.35` | `41,117.21` | `607.07` |

### `readthedocs/readthedocs.org` (`996` scanned files, `18` flags, `153` pairs)

| Order | Variant | Trial | Status | Total (ms) | Discovery (ms) | Graph (ms) | Risk (ms) | Peak RSS (MB) |
| :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| 1 | **A** | 1 | `success` | `59,082.26` | `10,395.79` | `18,038.55` | `25,056.63` | `379.18` |
| 2 | **B** | 1 | `success` | `53,663.51` | `8,426.97` | `12,582.61` | `28,701.49` | `378.82` |
| 3 | **B** | 2 | `success` | `50,757.92` | `8,813.97` | `12,093.78` | `26,127.64` | `379.47` |
| 4 | **A** | 2 | `success` | `50,129.24` | `9,171.47` | `12,731.98` | `24,143.62` | `379.42` |
| 5 | **A** | 3 | `success` | `51,337.40` | `7,487.90` | `13,493.51` | `27,021.19` | `379.31` |
| 6 | **B** | 3 | `success` | `49,707.13` | `7,389.62` | `11,855.83` | `26,774.61` | `378.47` |

---

## 4. Median Measurements & Variability

| Repository | Metric | Variant A Median (`min–max`, `stdev`) | Variant B Median (`min–max`, `stdev`) |
| :--- | :--- | :--- | :--- |
| **`hypothesis/h`** | Total Runtime | `32,817.74 ms` (`30,100.00–35,517.86`, `2,708.93`) | **`27,059.34 ms`** (`25,311.75–27,148.59`, `1,035.70`) |
| **`hypothesis/h`** | Discovery | `6,560.91 ms` (`5,694.79–7,024.63`, `674.99`) | **`4,748.11 ms`** (`4,120.49–4,849.99`, `395.06`) |
| **`hypothesis/h`** | Graph Construction | `10,122.56 ms` (`8,692.17–10,863.96`, `1,103.96`) | **`7,940.91 ms`** (`7,643.61–7,991.63`, `188.01`) |
| **`hypothesis/h`** | Risk Detection | `14,059.11 ms` (`11,960.18–14,299.79`, `1,286.93`) | **`11,431.10 ms`** (`10,430.55–12,342.49`, `956.32`) |
| **`mozilla/kitsune`** | Total Runtime | `86,485.05 ms` (`84,287.93–90,400.48`, `3,096.27`) | **`80,281.00 ms`** (`73,163.34–86,581.08`, `6,713.02`) |
| **`mozilla/kitsune`** | Discovery | `12,956.00 ms` (`12,952.10–15,149.35`, `1,267.46`) | **`10,568.39 ms`** (`9,567.56–10,644.58`, `601.03`) |
| **`mozilla/kitsune`** | Graph Construction | `23,545.55 ms` (`23,328.32–26,920.42`, `2,014.12`) | **`21,003.69 ms`** (`18,880.95–21,629.35`, `1,440.55`) |
| **`mozilla/kitsune`** | Risk Detection | `42,114.69 ms` (`41,393.26–44,572.80`, `1,666.95`) | **`41,117.21 ms`** (`37,788.18–50,328.87`, `6,496.23`) |
| **`readthedocs.org`** | Total Runtime | `51,337.40 ms` (`50,129.24–59,082.26`, `4,857.97`) | **`50,757.92 ms`** (`49,707.13–53,663.51`, `2,049.37`) |
| **`readthedocs.org`** | Discovery | `9,171.47 ms` (`7,487.90–10,395.79`, `1,459.98`) | **`8,426.97 ms`** (`7,389.62–8,813.97`, `736.50`) |
| **`readthedocs.org`** | Graph Construction | `13,493.51 ms` (`12,731.98–18,038.55`, `2,869.29`) | **`12,093.78 ms`** (`11,855.83–12,582.61`, `370.54`) |
| **`readthedocs.org`** | Risk Detection | **`25,056.63 ms`** (`24,143.62–27,021.19`, `1,470.46`) | `26,774.61 ms` (`26,127.64–28,701.49`, `1,338.91`) |

---

## 5. Percentage Differences (`B` vs. `A`, `(B - A) / A`)

| Repository | Discovery Median Change | Graph Construction Median Change | Risk Detection Median Change | **Total Runtime Median Change** |
| :--- | :---: | :---: | :---: | :---: |
| **`hypothesis/h`** | **`-27.63%`** | **`-21.55%`** | `-18.69%` | **`-17.55%`** |
| **`mozilla/kitsune`** | **`-18.43%`** | **`-10.80%`** | `-2.37%` | **`-7.17%`** |
| **`readthedocs/readthedocs.org`** | **`-8.12%`** | **`-10.37%`** | `+6.86%` | **`-1.13%`** |

### Analysis of Results
- **Where Variant B helps cleanly**: In both stages that invoke `scanner.py` (`Discovery` and `build_graph`, which calls `discover_flags_with_diagnostics` inside `_add_flag_edges`), **Variant B improved median runtime across every single repository**: `-27.63% / -21.55%` on `hypothesis/h`, `-18.43% / -10.80%` on `kitsune`, and `-8.12% / -10.37%` on `readthedocs.org`. Notice on `hypothesis/h` and `kitsune`, *every* Variant B discovery trial outperformed *every* Variant A discovery trial, and on `readthedocs.org` Variant B outperformed Variant A in all 3 matched alternating pairs (`A1>B1`, `A2>B2`, `A3>B3`).
- **Why end-to-end speedup shrinks on `readthedocs.org` (`-1.13%`) and `kitsune` (`-7.17%`)**: As identified in [`PERFORMANCE_INVESTIGATION.md`](./PERFORMANCE_INVESTIGATION.md), `detect_risks` (`47%–53%` of total time) still spends most of its time in unchanged `_find_common_orchestrators` / `nx.descendants` (`78` pairs on `kitsune`, `153` pairs on `readthedocs.org`), where Windows thermal/CPU boost variance (`kitsune B2` `risk_ms = 50,328.87 ms`; `readthedocs` `risk_ms` `+6.86%`) partially offsets discovery gains.
- **Why the earlier single-shot non-controlled comparison (`task-1776` vs `task-1874`) misled**: Comparing unaligned single runs separated by hours reflected background host state drift rather than `scanner.py` code changes. Alternating `A-B / B-A / A-B` in the same session isolated the actual improvement.

---

## 6. Memory Comparison (Median Peak RSS)

| Repository | Variant A Median (`min–max`, `stdev`) | Variant B Median (`min–max`, `stdev`) | Diff (`B - A`) |
| :--- | :---: | :---: | :---: |
| **`hypothesis/h`** | `280.60 MB` (`280.48–281.23`, `0.40`) | `281.11 MB` (`280.46–281.67`, `0.61`) | `+0.51 MB` (`+0.18%`) |
| **`mozilla/kitsune`** | `606.62 MB` (`605.28–606.93`, `0.88`) | `607.07 MB` (`606.84–607.26`, `0.21`) | `+0.45 MB` (`+0.07%`) |
| **`readthedocs/readthedocs.org`** | `379.31 MB` (`379.18–379.42`, `0.12`) | `378.82 MB` (`378.47–379.47`, `0.51`) | `-0.49 MB` (`-0.13%`) |

Peak memory consumption is **virtually identical** (`< 0.2%` variation) across both variants.

---

## 7. Output Equivalence Verification

Exact programmatic comparison across all `18` trials (`6` per repository) confirmed **`output_equivalent = True`** for every repository:
- Identical discovered `flags` (`10`, `13`, `18`) and exact `usages` (`flag_name`, `file_name`, `function_name`, `line_number`).
- Identical `warnings` and `unsupported_patterns`.
- Identical `unsupported_constructs_count` (`196`, `980`, `847`).
- Identical dependency graph counts (`7,599 / 9,233 / 849`; `9,981 / 16,897 / 3,140`; `6,412 / 7,961 / 1,688`).
- Identical `risk_summary` and every `(pair_id, risk_level, risk_score)` across all `45`, `78`, and `153` generated pairs.

---

## 8. Keep-or-Revert Recommendation

**Recommendation: KEEP Variant B (`backend/app/discovery/scanner.py`).**

1. **Measurable stage-level gain**: Under controlled alternating trials, local binding reuse reduced discovery median latency across all 3 real repositories (`-27.63%`, `-18.43%`, `-8.12%`) and graph-stage latency across all 3 (`-21.55%`, `-10.80%`, `-10.37%`), yielding consistent positive end-to-end median gains (`-17.55%`, `-7.17%`, `-1.13%`).
2. **Zero behavioral or memory regression**: Peak RSS changed by less than `±0.5 MB` (`< 0.2%`), all 19 backend regression suites pass, and outputs match Variant A identically across all 18 runs.
3. **Next optimization target**: To unlock larger end-to-end speedups (`>20%–40%` on `kitsune` and `readthedocs.org`), proceed to **Rank #2** from `PERFORMANCE_INVESTIGATION.md` (memoizing `nx.descendants` reachability inside `detector.py:_find_common_orchestrators`).
