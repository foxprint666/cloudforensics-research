# Race Condition Revalidation Results (Work Package C — Stage 7.1)

**Experiment ID:** `wp_c_race_expanded`  
**Workload Script:** [`exp_race_expanded.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_race_expanded.py)  
**Result Artifacts:** [`exp_race_expanded.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_race_expanded.json), [`exp_race_expanded.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_race_expanded.csv)  
**Total Trials Executed:** **`6,400`** (`12` matrix configurations: `{100, 500, 1000}` trials × `{1, 5, 10, 25}` concurrency)  
**Overall Suite Status (`passed`):** **`true`** *(Post-Fix Revalidation)*

---

## 1. Stage 7 Pre-Fix Baseline Preservation (`9/100` Leak)

Before root-row `FOR UPDATE` serialization was added to `revocation-broker`, the Stage 7 baseline run of `benchmark_race_100.py` caught a real read-modify-write concurrency race: **`9/100` (`9.0%`)** trials exhibited `unauthorized_accepted: true` and `inconsistent_records: true`. Adding root-row `SELECT ... FOR UPDATE` serialization in `PostgresBrokerRepository` (`create_delegation` and `revoke_branch`) eliminated the leak (`0/100` in Stage 7 `benchmark_race_100.json`).

---

## 2. Stage 7.1 Post-Fix Expanded Matrix Results (`6,400` Trials, `7` Scenarios)

Following Stage 7.1 hardening (including `in_window_*` vs. `post_sync_*` accounting across all 7 race scenarios with `offset_ms` in `[-50.0, +50.0]` ms, `RANDOM_SEED = 42`), all **12 / 12** matrix cells passed (`0` errors, `0` retries, `0` `in_window_legitimate_rejected`, `0` `post_sync_unauthorized_accepted`, `0` `post_sync_legitimate_rejected`, `0` `inconsistent_records`, `0` `failed_revocations`):

| Trials | Conc. | `in_window_calls` | `in_window_allowed` | `in_window_denied` | `post_sync_unauth` | `inconsistent` | `errors` | p50 (ms) | p99 (ms) | Max (ms) | Passed |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `100` | `1` | `129` | `129` | `0` | `0` | `0` | `0` | `157.7432` | `314.7657` | `376.5537` | `True` |
| `100` | `5` | `129` | `125` | `4` | `0` | `0` | `0` | `389.6215` | `531.5565` | `554.1589` | `True` |
| `100` | `10` | `129` | `117` | `12` | `0` | `0` | `0` | `962.9565` | `1588.6031` | `1590.451` | `True` |
| `100` | `25` | `129` | `121` | `8` | `0` | `0` | `0` | `2899.335` | `3894.5986` | `3895.4172` | `True` |
| `500` | `1` | `642` | `642` | `0` | `0` | `0` | `0` | `150.6431` | `304.6161` | `378.7893` | `True` |
| `500` | `5` | `642` | `613` | `29` | `0` | `0` | `0` | `406.8052` | `690.7096` | `725.0373` | `True` |
| `500` | `10` | `642` | `547` | `95` | `0` | `0` | `0` | `923.7546` | `1805.1181` | `2311.4196` | `True` |
| `500` | `25` | `642` | `605` | `37` | `0` | `0` | `0` | `3308.883` | `4108.6835` | `4217.1601` | `True` |
| `1000` | `1` | `1282` | `1282` | `0` | `0` | `0` | `0` | `143.9872` | `292.5742` | `334.8394` | `True` |
| `1000` | `5` | `1282` | `1203` | `79` | `0` | `0` | `0` | `384.5614` | `722.8028` | `937.7054` | `True` |
| `1000` | `10` | `1282` | `1101` | `181` | `0` | `0` | `0` | `804.2253` | `1437.4938` | `1762.2796` | `True` |
| `1000` | `25` | `1282` | `1218` | `64` | `0` | `0` | `0` | `3036.8226` | `3708.5084` | `3991.4367` | `True` |

- **Statistical Upper Bound:** Observing `0` post-sync failures in `6,400` independent trials yields a 95% Clopper-Pearson upper bound of `0.0468%` (`1 - 0.05^(1/6400)`), not `p = 0`.
