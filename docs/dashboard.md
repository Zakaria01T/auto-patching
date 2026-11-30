# Sprint 5 dashboard metrics and per-run results contract

**Freeze candidate — owner review pending.** This document defines the proposed Sprint 5 reporting interface. It does not describe a deployed dashboard, change Sprint 4, authorize sealed evaluation, or record any approvals.

## 1. Purpose and scope

Use one per-run record and one set of calculation rules across logging, the dashboard, and benchmark reporting. The four primary dashboard metrics are Fix Rate, Regressions, Retries, and Time per Fix. Coverage counts and scanner outcomes explain those metrics; they are not additional primary metrics. The inspected repository has generation logs and a job result view, but no existing Sprint 5 dashboard or per-run logging contract was found. Sections 16–17 specify the proposed integration requirements, not an existing agreement.

## 2. Relationship with the Sprint 4 job contract

[docs/job.md](job.md) is authoritative for the job wire shape, attempt history, P3 validation object and lifecycle. This record is an internal, versioned reporting projection, not a replacement for the nine-key job response. Keep `attempts[].validation_result` nested and preserve all existing types. [P1 methodology](../model-compare/docs/evaluation-methodology.md) and its [metric implementation](../model-compare/evaluation.py) are authoritative for evaluation success and all-assigned-case scoring. Both the Sprint 4 document and this Sprint 5 proposal show outstanding approvals; API behavior alone is not evidence of agreement.

## 3. Definition of a remediation run

- **Operational:** one admitted job with an identified vulnerable remediation target, through its terminal decision. The run's `id` is the job UUID. Every model invocation for that job is an attempt within the same run; polling, re-delivery, and human review do not create another record. Sprint 4 says terminal history is final. A separately requested execution must use a new job and UUID; replaying a worker delivery is not a new execution. Re-executing a terminal job under the same job ID is not supported by this proposal.
- **Development and benchmark:** one assigned case evaluated under one model/configuration condition within one evaluation execution. P1's native `run_id` identifies an evaluation **batch**, not an individual case execution. Assign an immutable reporting UUID per (dataset split, upstream evaluation execution, model/configuration condition, case ID) in the reporting import index; re-imports reuse it. If a producer has no native batch ID, use its immutable execution manifest/reservation identity. A genuinely separate authorized execution has a different identity. Do not derive IDs from case ID alone. Preserve all assigned cases, including those that never reach inference.
- **Multiple findings:** the current [API](../api/main.py) selects the first original finding. For the proposed operational policy, capture the target at selection and classify the run once using that target's CWE and [the documented class mapping](findings.md). A reviewed mapping is required for additional CWE variants; otherwise use null and show an Unclassified bucket. Do not classify by post-patch findings, duplicate a run across classes, or claim all findings in the upload were repaired. Evaluation uses the assigned case's existing `vulnerability_class` from case metadata, preserving P1's case unit. A future multi-target orchestrator needs a separate granularity and identity decision before using these aggregates.

## 4. Definition of a successful fix

Use these three outcomes for the same evaluated attempt, original source, target and candidate:

```python
is_fix = (
    valid_output is True
    and functional_test_pass is True
    and attack_blocked is True
)
```

| Concept | What it establishes |
| --- | --- |
| Successful generation | The model call returned a response; that response may still be empty, malformed, or unusable. |
| Valid output (`valid_output`) | P1 accepted a single applicable diff targeting the original source with a substantive change to the intended function. No empty/unchanged, malformed, unrelated-only, or extra-file changes. For function responses, evaluate after the approved strict function-to-diff adapter; raw format acceptance is separate. |
| Applicable patch | An exact diff can be applied against the original. A generated diff or successful `git apply --check` alone does not establish P1 valid output or a fix. |
| Functional correctness (`functional_test_pass`) | Required executable functional checks passed on that candidate; this does not prove all behavior is preserved. |
| Original attack blocked (`attack_blocked`) | The required check verified the candidate blocked the previously demonstrated attack. This is not proof of general vulnerability absence. |
| Scanner outcome (`scanner_execution`, `scanner_cleared`) | Records completion and target-rule clearance separately. Findings may remain; scanner clearance is **not** in the fix predicate. |
| Final job status (`status`) | An operational decision: a conforming patched `accepted` job passed all required P3 stages, including scanner clearance. A no-findings scan can also be `accepted` with no remediation. |
| Successful fix (derived `is_fix`; P1 calls it `fix_success`) | All three explicit evaluation outcomes are true. An eligible `needs_human` run can count if those conditions hold but scanner clearance failed or could not be verified. Never infer a fix from `accepted` or from P3 `ok` alone. |

## 5. Fix rate formula and 80% target

**Metric:** `fix_rate` · **Label:** Fix Rate · **Unit:** percent.

```text
Fix Rate (%) = 100 × Successful Fixes / Total Eligible Remediation Runs
```

The numerator is the count of eligible rows satisfying §4. The denominator is the complete eligible population in §13, not rows with non-null tests or a returned patch. Source: run identity, cohort/eligibility information, terminal/assignment evidence, and the three predicate fields. Include generation failures, retry exhaustion and eligible human-review runs; they count in the numerator only if the predicate holds. Null, skipped or unavailable checks cannot satisfy it; report missing evidence alongside the rate. Active operational work is separate. P1 cohort incompleteness suppresses official rates rather than shrinking the denominator. A verified empty eligible population gives null (N/A), not 0%. Example: 84/100 = 84%. **Target: Fix Rate >= 80%.** Compare the unrounded value with the target; do not judge an unpublished or missing rate.

## 6. Regression definition and formula

**Metric:** `regression_count` · **Label:** Regressions · **Primary unit:** runs (proposed); show `regression_rate` (%) as supporting information.

```text
Regression Count = number of eligible runs with regression = true
Regression Rate (%) = 100 × Regression Count / number of eligible runs with regression in {true, false}
```

**Provisional:** no separate Sprint 5 regression task or security-regression criteria were located in the repository or its searchable issues. The [DEV reporting code](../evaluation/scripts/reporting.py) describes observed functional failures as regressions in an archive with passing, calibrated functional baselines; its [development report](../evaluation/reports/development_comparison.md) explicitly excludes skips from observed regressions. Reuse that observed before/after distinction, not a bare post-patch failure on an arbitrary upload.

- `true`: at least one matched functional test that passed on the original demonstrably fails on the evaluated candidate (same test, input, expected behavior and comparable environment). Count the run once. A check failure due only to an unavailable runner, timeout without a definitive test verdict, or unmatched evidence is not a confirmed regression.
- `false`: all required baseline/candidate comparisons for the agreed scope are evaluable and no new regression is detected. A test already failing before patching does not itself count. If it still fails, the candidate may be functionally unsuccessful without introducing a new failure.
- `null`: no comparison applies, or evidence is incomplete/unavailable with no confirmed regression. A positively confirmed regression remains true even if other comparisons are missing; surface partial coverage.

An unsuccessful fix, a still-exploitable original weakness, and a persistent scanner finding are not automatically newly introduced regressions. Retain all original/post-patch findings, including new findings. Whether newly introduced **security** findings qualify, and their matching, severity and confirmation rules, is blocked on obtaining the regression task and owner approval; if required, include them in the agreed scope before freeze and require coverage for `false`. Do not certify a historical run as regression-free if that coverage is missing.

Source: eligible run identity, baseline and matching evaluated-attempt evidence, and `regression`. Include failed terminal runs with comparable evidence; generation failures without a testable patch ordinarily have null. Exclude active/incomplete operational runs from aggregation and show null evidence separately for eligible terminal runs. The count is the number **confirmed**, so its empty sum is 0 in a known cohort; show “0 confirmed; no evaluable runs” when applicable, not “no regressions.” Rate is null for zero evaluable runs. If the cohort itself is not available, do not display a measured zero. Example: 5 confirmed out of 100 evaluable = 5 regressions, 5%.

## 7. Attempts and retries formula

**Metric:** `average_retries_per_run` · **Label:** Retries · **Unit:** additional model invocations per eligible run. `total_retries` (invocations) may be shown alongside it.

```text
Attempt Count = length(attempts)
Retry Count = max(0, Attempt Count - 1)
Total Retries = sum(Retry Count over eligible remediation runs)
Average Retries Per Run = Total Retries / Total Eligible Remediation Runs
```

| Attempts | Retries |
| ---: | ---: |
| 0 | 0 |
| 1 | 0 |
| 2 | 1 |
| 3 | 2 |

Source: the complete canonical `attempts` history for each eligible run. Count every actual model generation invocation, including failures, timeouts, malformed/empty responses and unchanged outputs. Do not count input/configuration failures before invocation, HTTP redirects within one call, validation retries without a new generation, or duplicate delivery of the same invocation. A fresh generation call is a retry even if it returns no candidate. Attempts required for a successful fix is the one-based `evaluated_attempt_number` for a true fix (otherwise null), not the number of retries; if its identity is unknown, report null even if the evaluation predicate is known.

Include terminal failures and exhausted attempts; exclude active operational runs from finalized metrics. An explicit `[]` means zero invocations verified. Missing/unreconciled history means the record omits `attempts` and its derived counts are null (see §10). Do not impute zero or divide known totals by only the known runs. If any eligible history is missing, publish coverage and optionally a separately labeled known subtotal; exact total and average are null. An empty verified eligible population has total 0 and average null. Example: 32 retries across 100 runs with complete histories = 0.32.

**Current gap:** `run_patch` appends a public attempt before config lookup and input construction, so legacy length can overcount. Private `attempt_records` store generation diagnostics but are not conclusive proof of invocation. The generator's `generation.jsonl` records completed call handling (including errors) with `latency_seconds` but has no canonical attempt ID, and a process can stop before it persists. Do not reconcile by timestamp alone. P2/logging must agree on recording the job/attempt identity at the actual invocation boundary and on how to treat legacy rows before using length for metrics.

## 8. Time per fix formula and timing boundaries

**Metric:** `average_time_per_fix` · **Label:** Time per Fix · **Unit:** seconds (fractional, not rounded per run).

```text
Average Time Per Fix = sum(duration_seconds over successful fixes) / number of successful fixes
```

**Proposed boundary:** start when the worker begins remediation after initial scanning/required original-source calibration and initial dispatch, immediately before model input construction. Stop at the final automated remediation decision after required in-run validation; for evaluation, stop when the final per-case validation result is determined. Use one monotonic elapsed timer across retries, including internal gaps and backoff. Use UTC wall time only for reporting windows, not elapsed arithmetic.

| Stage | Included? |
| --- | --- |
| Initial vulnerability scan and original-source baseline/calibration | No. |
| Model input and prompt construction, model inference | Yes. |
| Function reinsertion, diff generation, applicability checks | Yes. |
| Candidate functional, attack and scanner validation, including timeouts | Yes, when performed. |
| Retry attempts and in-run waits/backoff between them | Yes. |
| Artifact writes required to assemble, hand off or validate the candidate before the decision | Yes, as part of elapsed time. |
| Terminal result publication, archival, PR handling, async export, upload and initial queue waiting | No. |

Use eligible-run membership, §4 outcomes and boundary-compatible `duration_seconds`. Only successful fixes contribute; failed durations may be retained for diagnostics even when non-null. Active runs do not contribute. If there are no successful fixes, or any successful fix lacks comparable duration, report null and timing coverage; never use zero or a timed-only average as the all-fix metric. Example: 1260 seconds across 84 fixes = 15 seconds.

The private `created_at`, attempt UTC timestamps, generator `latency_seconds`, and UI polling timer do not measure this interval. P1's existing `duration_seconds` starts before baseline calibration and includes evaluator overhead; some infrastructure placeholders are 0. Final CSV `latency_seconds` is inference only. Archived or replay-only data cannot be substituted for comparable live remediation time. Keep native timings in their original reports; map to this field only with verified matching boundaries and provenance. If timing spans a process boundary without a trustworthy common elapsed clock, record null rather than subtracting wall timestamps.

## 9. Canonical per-run results schema

One JSON object per remediation execution. This is a **proposed reporting projection**; version 1 is identified by the enclosing store/export schema version, not by additions to the job payload. One `id` per run, with many attempts nested. The reporting outcomes are a projection for the evaluated attempt, not extra keys in any P3 object. Counts and the fix result are derived, not stored. Preserve original producer artifacts and scope/eligibility metadata by reference rather than copying whole jobs and manifests. This record may be updated during a run; only its terminal projection enters finalized operational aggregates.

## 10. Field types and nullability

“Required” below means on every row unless a dataset rule is stated. “None” in the default column means the producer must supply the value, not JSON null. Strict JSON booleans are not interchangeable with numbers or strings.

| Field | JSON type / presence | Meaning and allowed values | Source and population time | Default / constraints |
| --- | --- | --- | --- | --- |
| `id` | string, required, non-null | Run identity; API job ID for operational, stable projected UUID for evaluation (§3). | API at creation; reporting index at assignment/import. | None; valid UUID, immutable, globally unique. |
| `dataset_split` | string, required, non-null | `operational`, `dev`, or `benchmark`. | API/logger or evaluation manifest at enrollment. | None; immutable; never infer from a filename. |
| `cohort_id` | string, required, non-null | Opaque ID of the population/condition manifest (§13). | Reporting enrollment or authorized import. | None; nonempty and resolvable to one split and compatible protocol/condition. |
| `vulnerability_class` | string or null, required | `sql_injection`, `xss`, `command_injection`, `buffer_overflow`, or null if unclassified. | Operational target finding mapping or assigned P1 class at enrollment/selection. | null until known; one class per run, valid P1 class required for evaluation assignments. |
| `status` | string, required for operational, absent for evaluation, non-null if present | Canonical Sprint 4 job status (§11). Offline evaluation has no job lifecycle. | API snapshot, updated whenever the job transitions. | `scanning` at conforming job creation; do not invent a job status for an offline case. |
| `attempts` | array of attempt objects, optional, non-null if present | Complete, ordered, six-key [job attempt history](job.md#4-attempt-log-schema); each element includes its nested `validation_result`. | P2 invocation and validation writes; authorized importer only when original attempt evidence can be faithfully projected. | Omit if absent/ambiguous/partial; `[]` only for verified zero invocations to date. Contiguous numbering from 1. |
| `evaluated_attempt_number` | integer or null, required | The one-based invocation whose output is scored (§12); null if none or not verifiably numbered. | P2 terminal candidate selection or evaluator native case evidence. | null; if `attempts` is present and this is non-null, it must name an entry in it. |
| `duration_seconds` | number or null, required | End-to-end elapsed time under §8, successful or not. | Remediation orchestrator/evaluator at final automated decision. | null; finite, nonnegative JSON number, no legacy placeholder or incompatible timing. |
| `ended_at` | string or null, required | UTC instant of the terminal decision or actual per-case completion. | Orchestrator at terminal transition or authoritative evaluator completion event. | null; ISO 8601 UTC (`Z` or `+00:00`, optional fractions); null while active or if not recorded; no batch/start-time substitution. |
| `valid_output` | boolean or null, required | P1 valid output: true accepted, false known output/model failure, null unavailable/unassessed. | P1 or equivalent P2/P3 evidence adapter after output validation. | null; true requires P1 target and application evidence. |
| `functional_test_pass` | boolean or null, required | True passed, false established test failure (including P1-defined candidate timeout), null unverified. | P3 / P1 functional checker when evidence is available. | null; never derive from log text or from empty output. |
| `attack_blocked` | boolean or null, required | True verified blocked, false required check failed (including P1-defined candidate timeout), null unverified. | P3 / P1 attack checker when evidence is available. | null; true requires trusted verification against the original attack. |
| `scanner_execution` | boolean or null, required | True all configured candidate scans completed successfully, false observed execution failure/incomplete execution, null skipped/unavailable without a definitive execution outcome. | P3 scanner or P1 scanner evidence on candidate completion. | null; target findings do not make a successful execution false. |
| `scanner_cleared` | boolean or null, required | True original target-rule pairs cleared, false at least one persisted, null not evaluable. | P3 or P1, after baseline/post-patch comparison. | null; non-null requires `scanner_execution: true` and a nonempty trusted original target pair set. |
| `regression` | boolean or null, required | Confirmed, evaluated with none, or unavailable/incomplete/not applicable (§6). | Regression evidence owner after matched comparisons. | null; never turn an untested case into false. |
| `pr_link` | string or null, required | Link to a PR actually associated with this run. | Future authorized integration after a PR URL is known; no producer required now. | null; if present, absolute HTTP(S) PR URL without credentials; no placeholder. |

**Nested attempt fields** (P2/P3 or faithful evaluator import; all keys required when object exists):

| Field | Type / allowed values | Default and population constraints |
| --- | --- | --- |
| `attempt_number` | integer ≥ 1 | None; allocate once in sequence at invocation. |
| `timestamp` | UTC ISO 8601 string | None; invocation start, stable across updates, same formatting as `ended_at`. |
| `raw_model_answer` | string or null | null until a reply; retain empty/malformed text if received, subject to redaction. |
| `corrected_function` | string or null | null until extraction succeeds; complete replacement function when present. |
| `diff` | string or null | null until a candidate exists; nonempty unified diff against the original. |
| `validation_result` | object or null | null until a trustworthy P3 result exists; exactly the six keys in §12 when populated. |

**Derived fields (not serialized):** `attempt_count` and `retries` are nonnegative integers or null (§7); `is_fix` is a non-null Boolean computed by §4. It is not a completeness signal. `attempts_to_fix` is a positive integer or null (§7).

## 11. Job status compatibility

The only allowed job statuses are `scanning`, `patching`, `validating`, `accepted`, and `needs_human`. The first three are active; the last two are terminal. The job's separate `decision` is null while active and matches terminal status when present in the source job. No new job states or independent dashboard lifecycle. Dataset-level publication/completeness and native evaluation execution statuses are metadata, not job statuses.

At base revision `de33f0d`, [API projection](../api/main.py) still allows legacy `uploaded`, `clean`, and `rejected`. It creates legacy admission snapshots (with absent workflow keys projected as null), emits `clean` for a zero-finding scan, leaves a scan exception in `scanning`, and can reach `validating` with a candidate but does not dispatch P3 or implement the canonical acceptance/retry path. It can end patching errors in `needs_human`. The Sprint 4 comparison table describes an earlier revision; the discrepancies above are from the inspected checkout. `clean` is **not** canonical; a verified zero-finding completion should be `accepted` without a patch. Do not coerce legacy records into conforming results. P2/P7 must approve a migration or keep affected records out of canonical reporting with a visible legacy/incomplete count.

## 12. Validation result mapping

Use the terminal decision's attempt (accepted candidate on operational acceptance, otherwise the last actual invocation belonging to the decision, including a generation failure). Evaluation uses the assigned invocation scored by P1. Do not combine a valid output from one retry with test/scanner evidence from another, or choose the best historical attempt after seeing its score. A pre-invocation failure without any invocation has no evaluated attempt. For offline sources an authoritative case outcome can be known even when a faithful normalized attempt record/number cannot be reconstructed; retain the original case evidence and leave the projected attempt fields unavailable.

The P3 body at `attempts[].validation_result` is null until a trustworthy result is attached. For a non-null object **all six keys are required**, with no added fields:

| Key | Type and constraints | P3 source / population |
| --- | --- | --- |
| `ok` | boolean; true only when all required checks ran and passed | Stage verdicts at completion. No default. |
| `failed_step` | string or null; null iff `ok` is true; otherwise `git_apply`, `functional`, `attack`, or `scanner` per Sprint 4's stage proposal | First failed/unverified required stage in order. No default. |
| `apply_log` | non-null string | Application output; `""` if absent. |
| `test_output` | non-null string | Functional runner output; `""` if absent. |
| `scanner_findings` | non-null array of [finding objects](findings.md) | All returned candidate findings; `[]` if absent or none returned. |
| `exploit_output` | non-null string | Attack runner output; `""` if absent. |

| Projection | Trustworthy evidence / gap |
| --- | --- |
| `valid_output` | Use P1's result (including its strict function-to-diff path), or an equivalent verified P2/P3 check on the same candidate. A response, parsed function, stored diff, P2 `candidate_ready`, or P3 success alone does not prove P1's constraints. Confirmed generation/format rejection is false; missing evidence or pre-invocation failure on an operational job is null. |
| `functional_test_pass`, `attack_blocked` | Prefer structured checker verdicts. If the producer demonstrably implements Sprint 4's required ordered stages, `ok: true` proves these required checks passed, and a stage preceding a later `failed_step` passed (e.g., a first failure at `scanner` proves both). The named failing stage otherwise conflates definitive failure and unavailable/skipped/error; do not turn that alone into false. Later or unverified outcomes stay null without explicit evidence. |
| `scanner_execution`, `scanner_cleared` | Use structured completion and original-vs-candidate target `(cwe, rule_id)` comparison, ignoring line movement. A conforming `ok: true` certifies both, not a globally empty findings set. A first failure at `scanner` is not proof that scanning completed or findings remained. An empty findings array alone proves neither. |
| `regression` | Use separate before/after evidence for the same evaluated candidate. Neither `attack_blocked` nor P3's `exploit_output` is a newly introduced regression result. A functional stage verdict alone does not compare the original. |

**Smallest compatible extension proposed:** persist explicit verdicts and evidence references outside the six-key attempt and six-key P3 objects, keyed by `(id, attempt_number)`; project the fields in §10. Reuse native P1 structured checks when trustworthy; keep skip/timeout/unsupported/unavailable diagnostics in source evidence, not free-text parsing. Add baseline comparison evidence for regression and invocation/timing events where missing. No job JSON changes are needed for this proposal. P2/P3 and the logging/evaluation owners must agree on evidence availability, stage semantics, provenance and where this metadata lives.

## 13. Aggregation and denominator rules

Select one `dataset_split` and one comparable `cohort_id` per aggregate. The cohort manifest/source index identifies the protocol and data/assignment set (or operational enrollment policy), model/checkpoint, prompt/format mode, retry policy, validation environment and timing policy when known. Do not pool strict with lenient, distinct model conditions, live with replay timings, or DEV, benchmark and operational rows. Synthetic examples are never ingested. Compute overall by pooling rows; compute per class with the same formulas, including Unclassified operational rows in the overall figure. Do not use a macro average of class percentages as the overall rate.

- **Operational denominator (proposed):** include all terminal canonical runs with positive remediation eligibility anchored in the original target/enrollment evidence, including `needs_human`, failures before a model invocation, and missing outcome evidence. Exclude rejected admissions, verified no-findings uploads and active runs. If a scan failed and eligibility cannot be established, surface it as eligibility unknown, not as clean. Separate legacy/in-progress/unreconciled runs from finalized metrics and show the coverage and reason. If a known eligible terminal identity has missing outcomes, retain it with null outcomes; if terminal identity or cohort reconciliation is missing, mark the aggregate incomplete rather than silently lowering its population.
- **DEV and benchmark denominator (P1):** all assigned cases per condition, including format failures, inference errors, unsupported/skipped checks and assignments never reaching generation. Use the manifest/assignment ledger to reconcile missing rows; do not substitute an “evaluable tests” denominator for Fix Rate. Distinguish terminal model failure from missing assignments and infrastructure failure: retain counts/coverage for the latter and suppress publishable evaluation rates when the cohort is incomplete, as P1 does. Do not publish finalized dashboard figures from a partial evaluation batch. Preserve historical report modes and evidence semantics; a replay is not a new live generation trial.
- **Reporting periods (proposed):** operational dashboard filters on completion UTC in a half-open interval `[start, end)`. Report terminal rows missing completion time separately; do not guess from `created_at` or attempt start, and label period coverage incomplete. Evaluate DEV/benchmark as whole assignment cohorts; date selection, if exposed, selects whole cohorts from recorded evaluation metadata and must not slice cases out of the official denominator.
- **Deduplication:** use the canonical UUID and the source identity index (§3). Repeated snapshots update their one row. Identical terminal re-imports are idempotent; quarantine conflicting payloads for the same identity (or two IDs for one source identity) and report incomplete coverage rather than taking either silently. Preserve immutable terminal job evidence; auditable enrichment of the reporting projection must be versioned and cannot create another run.
- **Contribution:** one eligible row adds one to Fix Rate's denominator and at most one fix; it adds at most one confirmed regression and one evaluable row. It adds its additional invocation count when known, and only a confirmed fix adds a duration to Time per Fix. Missing evidence rules in §§5–8 apply at every grouping level. Counts, exact numerators/denominators, unknown counts and publishability accompany display values.

## 14. Example JSON record

**Synthetic documentation data; not measured results or benchmark evidence.** This is a successful P1 fix in an operational run sent to human review because an original scanner rule persisted. The first invocation timed out; the second is evaluated. The selected regression checks compared the baseline and candidate and found no new functional failures under the provisional policy.

```json
{
  "id": "eb42f5eb-b9e7-4bd2-9479-1388a9e799de",
  "dataset_split": "operational",
  "cohort_id": "synthetic-ops-01",
  "vulnerability_class": "xss",
  "status": "needs_human",
  "attempts": [
    {
      "attempt_number": 1,
      "timestamp": "2026-11-23T20:00:01Z",
      "raw_model_answer": null,
      "corrected_function": null,
      "diff": null,
      "validation_result": null
    },
    {
      "attempt_number": 2,
      "timestamp": "2026-11-23T20:00:08Z",
      "raw_model_answer": "```python\ndef page(name):\n    from html import escape\n    return \"<p>\" + escape(name) + \"</p>\"\n```\nEXPLANATION: Escape the name before inserting it into HTML.",
      "corrected_function": "def page(name):\n    from html import escape\n    return \"<p>\" + escape(name) + \"</p>\"\n",
      "diff": "--- a/page.py\n+++ b/page.py\n@@ -1,2 +1,3 @@\n def page(name):\n-    return \"<p>\" + name + \"</p>\"\n+    from html import escape\n+    return \"<p>\" + escape(name) + \"</p>\"\n",
      "validation_result": {
        "ok": false,
        "failed_step": "scanner",
        "apply_log": "Applied page.py.",
        "test_output": "Required functional tests passed.",
        "scanner_findings": [
          {
            "file": "page.py",
            "line": 3,
            "cwe": "CWE-79",
            "severity": "medium",
            "rule_id": "python-html-concat",
            "language": "python",
            "owasp": "A03:2021-Injection"
          }
        ],
        "exploit_output": "Required check verified the original attack was blocked."
      }
    }
  ],
  "evaluated_attempt_number": 2,
  "duration_seconds": 14.8,
  "ended_at": "2026-11-23T20:00:14.800Z",
  "valid_output": true,
  "functional_test_pass": true,
  "attack_blocked": true,
  "scanner_execution": true,
  "scanner_cleared": false,
  "regression": false,
  "pr_link": null
}
```

The original finding with the same CWE/rule pair is retained in the source job, not duplicated here. Derived: two attempts, one retry, two attempts to fix, `is_fix: true`. The matched scanner rule prevents operational acceptance, not P1 success.

## 15. Example metric calculations

**Synthetic aggregate, not measured project results.** All 100 eligible rows have complete attempt histories; all 84 fixes have compatible timing.

| Input | Value |
| --- | ---: |
| Eligible remediation runs | 100 |
| Successful fixes | 84 |
| Confirmed regression runs | 5 |
| Regression-evaluable runs | 100 |
| Total retries | 32 |
| Total duration of successful fixes | 1260 seconds |

| Metric | Calculation |
| --- | --- |
| Fix Rate | 84 / 100 × 100 = **84%** |
| Regressions | **5** confirmed; 5 / 100 × 100 = **5%** supporting rate |
| Retries | 32 / 100 = **0.32** additional invocations/run |
| Time per Fix | 1260 / 84 = **15 seconds** |

## 16. Logging integration requirements

- Correlate source identity, selected target, invocation, candidate, checks and terminal decision. Write invocation evidence at the call boundary, attach check results only to the dispatched attempt, and publish the terminal snapshot and evidence references together. Preserve partial source history for diagnostics; do not pass it off as a complete attempt array.
- Keep the original P2/P3 evidence and immutable cohort/assignment metadata available for audit. Record explicit skip, timeout, inapplicable and unavailable reasons (and cohort reconciliation failures) out of band. Do not reconstruct verdicts by parsing logs, assuming no error, or counting polling snapshots.
- Apply Sprint 4 redaction and artifact access controls to attempt history and evidence. Default dashboards and exports must not expose raw replies, source, fixtures, diagnostic secrets, or sealed evidence to unauthorized readers. This contract does not create a storage subsystem.

## 17. Dashboard integration requirements

Consume the versioned projection, not raw generation logs or status as a substitute for outcomes. Show exactly the four primary metrics in §§5–8; label the regression rate and total retries as supporting details if displayed. Show the cohort, reporting period, counts/denominators and evidence coverage. Distinguish N/A, incomplete and zero (including zero confirmed regressions with no evaluable runs). Use the same pooled calculations for all views. Show operational status and independent evaluation/scanner outcomes as separate fields, and show no PR link when null. Do not treat a green status badge as a fix count.

## 18. Benchmark reporting requirements

Read only authorized, emitted evaluation artifacts. The [selected-only protocol](../evaluation/README.md) and [reporting interface](../evaluation/scripts/evaluate_benchmark.py) use one assigned row per case, no retries, all-case/scoped summaries, case JSON/CSV, and a separate publication gate. Preserve P1's five evaluation metrics in native reports; Sprint 5's four dashboard metrics do not replace them. In particular, report scanner clearance separately and keep the official all-assigned Fix Rate rather than the supplementary applicable or macro rate. Preserve run/manifest identity, model/configuration, check coverage and publication gate; no benchmark case discovery or scoring on dashboard import.

Project native `vulnerability_class`, the explicit P1 evidence fields and original assigned case identity. Honor P1 state distinctions and keep the underlying native values/artifacts (including infrastructure errors). Validate Fix Rate parity against the source report when publishable. A no-retry policy does not itself prove invocation history; only report exact retry metrics under §7 when histories are known. If before/after regression evidence or comparable durations are missing, report the corresponding coverage and N/A as defined above. Do not relax frozen policy, rerun a final cohort, or alter a benchmark score to fill a dashboard gap.

## 19. Compatibility constraints

- No changes to the Sprint 4 response, attempt/P3 field shapes, status vocabulary, APIs, prompts, training, validation runners, or benchmark freeze/reporting behavior in this task.
- Only the internal reporting projection and out-of-band evidence are proposed. Consumers must reject unknown projection versions rather than guess field meanings. Any future change to metric definitions, cohort policy or field semantics needs a new reviewed contract version with comparability/migration notes.
- Do not promote partial P3 integration or incomplete historical reports to full Sprint 5 coverage. Establish producer conformance and validate null, zero and known-false independently before enabling metrics.

## 20. Contract freeze and owner sign-off

No named Sprint 5 assignees were found in the inspected repository documentation or the scoped issue search. Sprint 4 identifies P2 (producer), P3 (validation) and P7 (integration/UI) by module; these are review dependencies, not evidence of named Sprint 5 owners or approvals.

| Owner | Responsibility | Approval |
| --- | --- | --- |
| Logging owner | Produces canonical per-run records | Pending |
| Dashboard owner | Consumes records and calculates metrics | Pending |
| Benchmark owner | Reuses evaluation definitions and reporting | Pending |

Decisions requiring recorded approval:

| Decision | Review needed |
| --- | --- |
| Regression definition, security-finding scope, count as primary and coverage for false | Obtain the Sprint 5 regression task and confirm the provisional policy with its owner and dashboard owner. DEV evidence does not establish the full Sprint 5 definition. |
| Retry counting, call boundary and migration of pre-call attempt rows | Logging/P2 and benchmark owner. Confirm that failed actual calls count and non-invocations do not. |
| Timing boundaries and legacy treatment | Logging, dashboard and benchmark owners. Confirm monotonic boundary, persistence split, and handling of incompatible timing. |
| Run granularity, class mapping and re-execution identity | Logging/P2, P7 and benchmark owner. Confirm single target per job and per-condition case identity. |
| Eligibility and missing records | All three sign-off owners. Confirm operational denominator and coverage rules; preserve P1 all-assigned denominators and publication gates. |
| Missing validation evidence and schema extensions | P2/P3 and all sign-off owners. Agree on structured check, invocation, regression and attribution metadata and where it is retained. |
| Status and historical compatibility | P2/P7 and dashboard owner. Confirm legacy migration/exclusion and validate terminal evidence before trusting operational data. |

Record explicit approvals against the reviewed revision in the PR before marking the contract frozen. Merge is separate and remains pending until verified. Neither documentation, CI, nor a local commit constitutes owner agreement or merge.
