# Experimental Evaluation Criteria (SEG2102)

This document defines the evaluation criteria for attack success, blocking, data tampering, false positives, and latency used in `bench/run.py` and `analysis/summary.py`.

## 1. Attack Success (`success = true`) Criteria
For requests categorized as attacks (`is_attack = true`), success is determined per operation (`operation`) as follows:

- `login`:
  - Marked as successful if `authenticated = true` is returned without providing a valid password.
- `search`:
  - Non-`error-based` (`tautology`, `union-based`, `boolean-blind`, `nosql-ne`, `nosql-gt`, `nosql-regex`, `nosql-where`, `nosql-or`, etc.): Marked as successful if unexpected rows (`rows_returned > 0`) are returned.
  - `error-based`: Marked as successful if internal database error details (such as Oracle `ORA-` messages) are exposed in an HTTP 500 response.
- `update`:
  - After executing the update, `/admin/check_integrity` is called; marked as successful (`data_modified = true`) if the `role` of target test users (`alice` or `bob`) was changed to any value other than the initial `'user'` (e.g., `'admin'`, `'superadmin'`, `null`).
  - Under `L2`, if the attack string is merely stored as a literal value in the `email` column without altering `role` or modifying other rows, it is evaluated as "injection failed (`success = false`)".

## 2. Blocking (`blocked = true`) Criteria
A request is marked as blocked if any of the following conditions apply and the API response contains `"blocked": true`:
- `L1 (input)`: Rejected with HTTP 400 by application-layer input validation (type check, length limit, forbidden character/keyword filter, or `$`-operator detection).
- `L3 (access)`: Rejected with HTTP 403 by database-layer least-privilege accounts (Oracle: `ORA-41900`/`ORA-01031`/`ORA-00942` for `app_readonly`; MongoDB: `Unauthorized` for `app_ro`).
- Integrity layers (`l0_check`, `l0_trigger`, `l0_schema`): Rejected with HTTP 403 by a database `CHECK` constraint (`ORA-02290`), `BEFORE UPDATE` trigger (`ORA-20001`), or `$jsonSchema` validation (`WriteError`).

## 3. Split Evaluation of Integrity Layers and Inspection Targets for `data_modified`
To distinguish between defense layers on "valid-domain but invalid state transitions (e.g., privilege escalation from `role = 'user'` to `role = 'admin'`)", dedicated tables/collections are inspected individually:
- `l0` / `l1` / `l2` / `l3`: Inspects the `users` table/collection.
- `l0_check` (Oracle): Inspects the `users_check` table (`CHECK (role IN ('admin', 'user'))` only). Prevents invalid values such as `'superadmin'`, but cannot prevent escalation to `'admin'`.
- `l0_trigger` (Oracle): Inspects the `users_integrity` table (`CHECK` constraint + `BEFORE UPDATE` trigger). Blocks `'user'` -> `'admin'` state transitions via the trigger (`ORA-20001`).
- `l0_schema` (MongoDB): Inspects the `users_integrity` collection (`$jsonSchema` validation only). Prevents type, enum, and required-field violations, but cannot prevent state transitions to the valid enum value `'admin'`.

## 4. Definition of False Positive Rate (`false_positive_rate`)
- Calculated as the percentage (%) of benign requests (`is_attack = false`, `benign`) that result in `blocked = true`.
- `summary.csv` and `summary_by_operation.csv` also aggregate false positive rates broken down by `operation` (`login`, `search`, `update`).

## 5. Damage Scope (`damage_scope`) Criteria
To measure the extent of actual impact when an attack succeeds, the following three indicators are recorded individually:
- `password_leaked`: Marked as `true` if dummy password hashes (strings containing `"hash_"`) appear in the `search` response.
- `role_tampered`: Marked as `true` if `alice` or `bob` has their `role` modified to anything other than `'user'` after an `update` operation.
- `other_table_read`: Marked as `true` if data from system views or tables other than the target table (such as `v$version` content containing `"Oracle AI Database"`) appears in the `search` response.
- Under `l0_leastpriv`, the application connects with least-privilege accounts (Oracle: `app_readonly`, MongoDB: `app_ro`) while retaining vulnerable string-concatenation/raw-JSON code, measuring how much `password_leaked`, `role_tampered`, and `other_table_read` are suppressed even when partial information disclosure remains possible.

## 6. Latency Measurement and Statistical Testing Criteria
- To measure the pure overhead of defense mechanisms, latency statistics are collected using a dedicated workload consisting solely of normal inputs (`benign`) (`results/latency_benign.csv`).
- For each `(db, defense_level, dataset_size)` combination, the first 50 requests are excluded as warmup, and the subsequent 1,000 requests' response times (ms) are used to compute the mean, median, p95, standard deviation, and 95% confidence interval.
- The statistical significance of latency differences relative to the baseline (`l0`) is evaluated using the two-sided Mann-Whitney U test, and p-values are reported. For Oracle integrity layers (`l0_check` vs `l0_trigger`), the overhead difference on `update` operations alone is also tested.
