# Sprint 5 dashboard metrics and per-run results contract

**Freeze candidate — owner review pending.** This reporting projection does not alter the [Sprint 4 job contract](job.md), authorize sealed evaluation, or imply that operational checks exist.

## 1. Scope and successful fix

Use one record per remediation execution, not per retry: one eligible production job or one assigned evaluation case under one condition. Logging, dashboard, and benchmark reporting use the same formulas. See [Appendix A](#appendix-a-run-identity-and-job-mapping) for identities and mappings.

[P1 methodology](../model-compare/docs/evaluation-methodology.md) and its [implementation](../model-compare/evaluation.py) define fix success (`fix_success` in native reports). All three outcomes must refer to the same evaluated candidate:

```python
is_fix = (
    valid_output is True
    and functional_test_pass is True
    and attack_blocked is True
)
```

- **Confirmed fix:** all three outcomes are true. **Known unsuccessful remediation:** at least one outcome is definitively false (e.g. an observed generation failure, invalid patch, or failed required test). **Indeterminate remediation:** no outcome is definitively false and at least one is null. Both latter cases derive `is_fix: false`; only the known failure is an observed negative result. A fixture pass confirms only the behavior exercised, not general correctness or absence of vulnerabilities.
- Generation can return an unusable response. A generated diff or successful `git apply --check` alone proves neither P1-valid output nor a fix. P1 valid output is a single applicable diff for the original source that substantively changes the target function, after the approved strict function-to-diff adapter where applicable. Empty, unchanged, malformed, unrelated-only and extra-file changes are not valid output.
- Scanner execution and target-rule clearance are separate from fix success. An eligible `needs_human` run can be a confirmed fix when trusted evidence establishes all three outcomes even though operational acceptance was withheld. Neither `accepted` nor P3 `ok` alone proves a fix.

> Fix Rate measures valid output, functional correctness, and attack blocking. Product acceptance may require additional validation conditions.

**Proposed supporting statistic, pending team agreement:** Product Acceptance Rate (%) = 100 × eligible completed operational remediation runs with `status: accepted` ÷ all eligible completed operational remediation runs. Use the same operational eligibility rules, exclude no-findings acceptances, return N/A for an empty denominator, and keep it separate from Fix Rate. Stub acceptance is not evidence of real validation and must not be presented as production performance.

## 2. Primary metrics

There are exactly four primary metrics. Supporting statistics do not add primary metrics.

### Fix Rate

**`fix_rate` (percent)** = 100 × successful fixes ÷ total eligible remediation runs. **Target: ≥80%** on the unrounded publishable value. Source: the three §1 outcomes and the eligible cohort.

**Operational Fix Rate: “Not measurable yet.”** Ordinary uploads do not provide the functional and exploit test fixtures required by P1. `functional_test_pass` and `attack_blocked` may remain null; a generated patch is not proof. A numerical rate from these incomplete results must not be presented as measured model performance, including as 0%. Enable the operational rate only once P3 supplies real functional and exploit checks for uploads and the cohort meets the evidence and publication rules below. Show confirmed, known unsuccessful, and indeterminate counts separately when available.

DEV, holdout and benchmark Fix Rate are measurable using the existing P1 methodology on publishable cohorts. Failed generations, difficult cases and missing case-level results cannot improve a score by being dropped.

### Regressions

**`regression_count` (runs, proposed primary display)** = number of eligible runs with `regression: true`. Supporting **`regression_rate` (%)** = 100 × that count ÷ eligible runs with a non-null regression flag.

**Provisional functional scope:** `true` if a matched test that passed on the original definitively fails on the evaluated candidate (same test, input, expectations and comparable environment). Count each run once, even if other checks are missing; show partial coverage. `false` only if all required comparisons are evaluable and no new regression is found. An existing baseline failure is not new. `null` means unavailable, incomplete or inapplicable without a confirmed regression, including a skipped check or a timeout without a definitive verdict. A failed remediation, persisting original weakness, or scanner finding is not automatically a new regression. Retain original and candidate findings; whether newly introduced security findings qualify, and how to confirm them, requires the regression tracking contract and owner approval. See [DEV reporting code](../evaluation/scripts/reporting.py) and the [development report](../evaluation/reports/development_comparison.md) for the existing calibrated-baseline precedent.

**Operational Regression Rate: “Not measurable yet”** when ordinary uploads lack a comparable passing baseline and post-patch test evidence. Do not show a missing result as regression-free. P3 needs real upload baseline and candidate regression checks before publishing this rate. In a known, measurable cohort the count is confirmed only: zero evaluable runs gives a null rate, and any displayed count of zero must say “0 confirmed; no evaluable runs.” An unavailable cohort is not a measured zero.

### Retries

**`average_retries_per_run` (additional invocations per eligible run):**

```text
Attempt Count = length(attempts)
Retry Count = max(0, Attempt Count - 1)
Total Retries = sum(Retry Count over eligible remediation runs)
Average Retries Per Run = Total Retries / Total Eligible Remediation Runs
```

Count actual invocations including failures, timeouts, malformed/empty replies and unchanged outputs. Exclude pre-call failures, redirects within a call, validation-only retries and duplicate deliveries. Verified lengths 0, 1, 2, 3 yield 0, 0, 1, 2 retries. Omit `attempts` when history is missing or unreconciled, not when verified empty. If any eligible history is missing, total and mean are null; label any known subtotal and show coverage. For a verified empty population the total is 0 and the average is null. Failed terminal runs remain eligible. For a successful fix, attempts to fix is the one-based `evaluated_attempt_number` if known; otherwise null.

### Time per Fix

**`average_time_per_fix` (seconds)** is the mean; `median_time_per_fix` is supporting, not a fifth metric.

```text
Mean Time per Fix = sum(duration_seconds for successful fixes) / number of successful fixes
Median Time per Fix = median(duration_seconds for successful fixes)
```

Use the same eligible successful-fix population for both. Sort the durations: for odd counts use the middle value; for even counts average the two middle values. With no successful fixes or any successful fix missing a comparable duration, both statistics are null (N/A); show timing coverage and do not calculate on a timed-only subset. Retain failed-run timings for diagnostics, not either statistic.

Measure monotonic elapsed time from just before model-input construction after initial scanning, original-source calibration and dispatch, through the final automated remediation decision (for evaluation, the final per-case result). Include prompt construction, inference, reinsertion, diff and applicability checks, candidate functional/attack/scanner validation, all retries, in-run waits/backoff, and pre-decision artifact writes required for assembly, handoff or validation. Exclude upload, initial scan/calibration and queue time, terminal publication, archival, PR handling and async export. Wall times are for reporting windows, not elapsed arithmetic. See [Appendix C](#appendix-c-aggregation-and-timing-compatibility) for legacy timing.

Keep Modal cold-start latency when it occurs inside the interval. P6 reported calls of about 172 and 301 seconds versus 4–6 seconds warm; these are observations, not benchmark results or representative full-run durations. **Synthetic full-run durations:** `[4, 5, 5, 6, 172, 301]` seconds give **mean 82.17 seconds**, **median 5.5 seconds**. The mean reflects actual average end-to-end latency; the median describes the typical successful run. Do not discard cold starts or subtract an assumed warm duration. Separate cold-start or queue measurements may be added only with reliable instrumentation.

## 3. Eligibility and publication

- **Operational (proposed):** include eligible terminal jobs with positive target/enrollment evidence, including `needs_human`, exhausted retries, pre-invocation failures and missing outcome evidence. Exclude rejected admissions, verified no-findings uploads and active jobs. Report unknown eligibility, missing records and legacy/unreconciled rows separately; do not call an incomplete scan clean.
- **DEV, holdout and benchmark (P1):** include every assigned case per condition, including failed generations, unsupported/skipped checks and cases that never invoke a model. Reconcile with the assignment ledger. Suppress official rates for incomplete assignment or infrastructure failure; retain counts and coverage. Never substitute an evaluable-only denominator for Fix Rate.
- Use one split and compatible cohort per comparison. Count each eligible run once. A verified empty denominator gives N/A; missing evidence never becomes a pass or silently changes a denominator. Cohort exclusions concern compatibility, not remediation eligibility; show excluded/unattributed counts and withhold a finalized aggregate when its eligible population cannot be reconciled. See [Appendix C](#appendix-c-aggregation-and-timing-compatibility) for filters and deduplication.

**Synthetic aggregate:** 100 eligible runs, 84 fixes, 5 confirmed regressions out of 100 evaluable, 32 retries and 1,260 seconds across the 84 fixes yield **84% Fix Rate, 5 regressions (5%), 0.32 retries/run, and a 15-second mean Time per Fix**. A median cannot be recovered from the sum alone.

## 4. Canonical per-run results record

The producer writes `schema_version: 1` at record creation. It versions the reporting projection only, not the Sprint 4 API. Consumers must validate it before interpreting other fields and reject or explicitly report missing/unsupported versions. Update a single row as evidence arrives; finalize operational metrics only from terminal rows. Reference source evidence and enrollment metadata rather than copying entire jobs or manifests.

All fields are required unless noted. Nullable fields start at null until known; null is not false. Booleans must be JSON booleans, not numbers or strings. `attempt_count`, `retries`, `attempts_to_fix` and the non-null boolean `is_fix` are derived, not serialized.

| Field | Type and constraints | Producer and timing |
| --- | --- | --- |
| `schema_version` | Positive integer, non-null; current value `1`. | Results producer at creation. |
| `id` | Non-null UUID string; stable and globally unique. | API at job creation; reporting index at evaluation assignment/import (Appendix A). |
| `dataset_split` | Non-null string: `operational`, `dev`, `holdout`, `benchmark`; immutable. `holdout` is the held-out evaluation set: never used to choose prompts, adapters or thresholds, and never pooled with `dev` or the sealed `benchmark`. | Logger/evaluation manifest at enrollment. |
| `cohort_id` | String or null; resolvable compatibility ID (§5). | Evaluation runner/manifest before execution; operational logger at effective config resolution. |
| `model_tag` | Nonempty string or null; identifier used for generation, not an inferred display label. | Logger from `generate()` invocation evidence, or evaluator from native generation provenance (§5). |
| `api` | String or null: `ollama` or `openai`; Modal’s OpenAI-compatible transport is `openai`. Null for offline generation with no such API. | Same invocation evidence as `model_tag` (§5). |
| `model_config_hash` | String or null; 64 lowercase hex digits (SHA-256). | Logger/evaluation producer from the effective non-secret invocation configuration (§5). |
| `vulnerability_class` | String or null: `sql_injection`, `xss`, `command_injection`, `buffer_overflow`; non-null on evaluation assignments. | Target selection or assigned P1 class. |
| `status` | Non-null canonical job status for operational; absent for evaluation. | API snapshot; `scanning` at conforming job creation, updated on transition (Appendix A). |
| `attempts` | Optional, non-null array when present; complete, ordered, unchanged six-key attempt objects. `[]` only for verified zero invocations; omit if partial or unknown. | P2 at invocation and validation writes, or faithful evaluation import. |
| `evaluated_attempt_number` | Positive integer or null; must identify an entry if `attempts` is present. | Orchestrator or evaluator when the scored attempt is known (Appendix B). |
| `duration_seconds` | Finite nonnegative JSON number or null; §2 boundary, including for failed runs. | Orchestrator/evaluator at the final decision. |
| `ended_at` | ISO 8601 UTC string or null; `Z` or `+00:00` with optional fractions; no start/batch-time substitution. | Orchestrator at terminal transition or authoritative per-case completion event. |
| `valid_output` | Boolean or null; P1-valid output, known invalid output/model failure, or unavailable. | P1 or equivalent P2/P3 evidence adapter after checking the candidate. |
| `functional_test_pass`, `attack_blocked` | Each boolean or null; pass, established check failure (including P1-defined candidate timeout), or unverified. | P1/P3 checker evidence when available (Appendix B). |
| `scanner_execution` | Boolean or null; all required candidate scans completed, observed execution failure/incompletion, or skipped/unverified. | P1/P3 scanner when execution evidence is available. |
| `scanner_cleared` | Boolean or null; target rules cleared, a target rule persisted, or not evaluable. Non-null requires verified scan completion and a nonempty trusted original target pair set. | P1/P3 after comparing original and candidate findings. |
| `regression` | Boolean or null per §2. | Regression evidence producer after matched before/after checks. |
| `pr_link` | String or null; real associated absolute HTTP(S) PR URL, no credentials or placeholder. | Future authorized integration once a PR URL is known. |

## 5. Model identity and cohort ownership

**Capture, do not reconstruct.** [`generate()`](../patcher/generate.py) resolves the explicit config path, else `MODEL_CONFIG`, else `configs/model.yaml`; the explicit base URL, else `MODEL_BASE_URL`, else the Ollama default. Its transport log already records strings `model_tag` and `api` and effective `generation_parameters`. Modal base and adapter deployments can both use `openai`; API and tag alone are not enough to identify the configuration. The [model configuration guide](model.md) describes both transports. The logger must bind the resolved configuration at the actual invocation boundary (including failed calls), outside the six-key job attempt, using `(id, attempt_number)`. For evaluation, use native generation and locked manifest provenance, including original generation evidence for replay. Do not read current environment variables or trust `run_patch()`’s early config read to attribute an old attempt. If no invocation occurred (including configuration-load failure), all three run-level model fields stay null; a known assigned cohort is not proof of invocation.

**Fingerprint.** Hash the UTF-8 bytes of the allowlisted effective configuration using SHA-256 and [RFC 8785 JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785.html); encode digests as lowercase hex. The version-1 object contains `model_tag`, `api`, `endpoint`, `base_revision`, `checkpoint_identity`, `adapter_identity`, `generation_parameters` and `timeout_seconds`. Use typed, resolved settings (including temperature and effective generation options); the last value is the effective inference timeout or null if not applicable.

For HTTP use the resolved `scheme://host[:port][/path]` base URL with no trailing slash, lowercased scheme/host and omitted default port, only if the retained components are approved non-secret. Use a verified non-secret deployment ID instead if the route cannot be represented safely. For offline execution use the verified evaluator runtime/profile ID as `endpoint` and `api: null`. Use trusted serving/artifact metadata for model revisions and checkpoint/adapter IDs or digests, not inferred names; use `adapter_identity: "none"` only for a known base model. Use null for unavailable or inapplicable revision/checkpoint/adapter details; if missing material information prevents distinguishing configurations (e.g. a route could silently switch adapters), the **hash is null** and the row is not a comparable model identity.

Never hash raw config files, a raw environment/URL, request bodies, credentials, API keys, auth headers, tokens, signed URL parts, query strings, fragments, prompts or user data. If an excluded value controls routing, require a verified non-secret deployment identifier to distinguish it; never hash or derive that identifier from the secret. Use a non-null hash only when the retained evidence can discriminate relevant configurations.

**Mixed or unverified identity.** Retain the source attribution evidence. If actual attempts use different model identities, set all three run-level model fields and the comparable `cohort_id` to null, preserve any original assignment reference out of band, and exclude and flag the run in single-model comparisons. With incomplete evidence, preserve only independently verified fields; if comparability cannot be established, flag the row and do not publish it as single-model evidence. A failed call can still have a known routing identity; contradictory evidence about the model that served it must not be reported as a verified identity.

**Cohort ID.** The manifest/source index stores the cohort compatibility descriptor. For both producers below, hash the descriptor with the same canonical serialization as above. Its keys are `dataset_split`, `execution_environment`, `model_config_hash`, `prompt_version` (include format mode in the protocol where relevant), `validation_protocol_version`, `retry_policy_version`, and `timing_policy_version`. Use stable, versioned non-secret identifiers; do not substitute placeholders for unknown required dimensions.

- **DEV/holdout/benchmark:** the runner or cohort manifest assigns `eval-v1:<digest>` **before execution**, adding `dataset_identity` (pinned dataset/assignment revision) and `evaluation_execution_id` (batch/manifest or reservation ID) to the descriptor. One cohort per assigned condition. The results producer copies that ID into every row, including cases that never invoke the model. Native `run_id` and freeze manifests are provenance, not per-case/cohort aliases. For legacy imports, derive this ID only from sufficient authoritative pre-execution provenance; otherwise retain the source report and mark projection attribution unavailable. Never open sealed data to recover an ID.
- **Operational:** the logging/results producer assigns `ops-v1:<digest>` when effective configuration and other required dimensions are known. The descriptor excludes job IDs, timestamps and upload identity. Persist the assignment and reconcile actual invocations to it at finalization. Compatible uploads share the same ID; model, prompt or validation-policy changes change it. A pre-call failure after a proven assignment can retain that cohort with null model fields. Without resolved assignment data (for example, an early config-load failure), store `cohort_id: null` and the reason for audit, never a guessed or per-upload cohort.

Consumers must split or reject incompatible, mixed or unidentified configurations. Keep eligible failures in reconciled assigned denominators; do not prune official P1 populations when historical projection metadata is missing.

## 6. Example run

**Synthetic documentation data, not operational or benchmark results.** Both calls used the same pinned Ollama base configuration. The first returned an empty reply (not a timeout; `generate()` defaults to 300 seconds). The second received genuine functional and baseline checks in this synthetic fixture. Scanner clearance blocked acceptance; P3 stopped before attack, so its `exploit_output` is empty. For this example only, a separate authorized evaluator supplied trustworthy attack evidence for the exact same candidate. This is not a capability of ordinary uploads.

```json
{
  "schema_version": 1,
  "id": "eb42f5eb-b9e7-4bd2-9479-1388a9e799de",
  "dataset_split": "operational",
  "cohort_id": "ops-v1:e14116f835919047d2350f33f6bb41beb0a2dd68b6ba652cbcb29d7d1ea303ca",
  "model_tag": "qwen2.5-coder:7b",
  "api": "ollama",
  "model_config_hash": "96cb6d538fa1ad2efd3024bf08d89e7d2de1964138493128c7ee8d9e1c21e2c4",
  "vulnerability_class": "xss",
  "status": "needs_human",
  "attempts": [
    {
      "attempt_number": 1,
      "timestamp": "2026-11-23T20:00:01Z",
      "raw_model_answer": "",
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
        "exploit_output": ""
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

Derived: **2 attempts, 1 retry, 2 attempts to fix, `is_fix: true`**. A fixture preserving the original target-rule pair and matched before/after tests backs the scanner and regression outcomes; this evidence is not duplicated in the projection.

## 7. Freeze and owner sign-off

| Owner | Responsibility | Approval |
| --- | --- | --- |
| Logging owner | Produces canonical per-run records | Pending |
| Dashboard owner | Consumes records and calculates metrics | Pending |
| Benchmark owner | Reuses evaluation definitions and reporting | Pending |

Before freeze, obtain agreement on:
- Operational “Not measurable yet” presentation, real P3 upload checks, regression tracking scope (including new security findings), and the proposed Acceptance Rate.
- Invocation boundary, retry history migration, run/target granularity and classification, eligibility and missing-evidence treatment.
- Schema version and producer ownership, fingerprint inputs and attribution, cohort grouping and legacy migration; structured outcome and baseline evidence from P2/P3.
- Mean and median presentation, existing timing boundary, persistence split and incompatible historical timings.

P2, P3 and P7 are Sprint 4 integration dependencies. Record explicit owner approvals on the reviewed revision and request P6 re-review; an approval on a prior revision is not approval of these changes. Freeze and merge are separate.

## Appendix A. Run identity and job mapping

- **Operational:** retain the admitted job UUID for the execution and every retry. Polls, duplicate worker deliveries and human review do not create another run. Terminal job history is final; a separately requested execution requires a new job and UUID. Select and persist one target: [the API](../api/main.py) chooses the first finding with a prompt example, falling back to the first finding. Classify once from the selected target CWE using the [findings mapping](findings.md), or report Unclassified for unmapped variants pending approval. Do not count one run across classes or claim all upload findings were repaired. Multi-target orchestration requires an explicit granularity decision.
- **Evaluation:** use one persistent reporting UUID per (split, upstream execution/batch or immutable reservation identity, condition, case ID), not P1's batch `run_id` or case ID alone. Re-imports reuse that UUID. Project the assigned `vulnerability_class`.
- **Status:** only `scanning`, `patching`, `validating`, `accepted`, and `needs_human`. The last two are terminal; the separate wire `decision` is null while active and matches terminal status at the decision. Preserve the nine-key job response; the dashboard has no independent job lifecycle. Evaluation execution state and publication state are not job statuses.
- **Migration:** legacy `uploaded`, `clean` and `rejected`, missing workflow keys, and exceptions left in `scanning` are not conforming terminal results. Canonical no-findings completion is `accepted` without a diff. Every job now runs git_apply, a functional test and the scanner re-run before it can be `accepted`; the attack step is not required, and validation wiring does not implement the retry loop. Require P2/P7 migration approval rather than coercing legacy rows into canonical outcomes, and show coverage.
- **Attempt objects:** preserve the [six-key job shape](job.md#4-attempt-log-schema) exactly: `attempt_number` (contiguous integer from 1), `timestamp` (stable ISO 8601 UTC invocation start, optional fractional seconds; `Z` or `+00:00`), `raw_model_answer`, `corrected_function`, and `diff` (strings or null), and `validation_result` (object or null). Null means no response/extraction/candidate/result as applicable; preserve empty/malformed replies subject to redaction. A populated function is complete and a populated diff is nonempty and relative to the original.

## Appendix B. P3 validation mapping

Score the terminal decision's candidate (or the last actual invocation belonging to an unsuccessful terminal decision, including generation failure). No invocation means no evaluated attempt. P1 scores the assigned invocation. Never combine evidence across attempts or choose the best prior retry. A trustworthy native result can be known even if history or numbering cannot be reconstructed; preserve native evidence and leave unverified attempt fields unavailable.

Keep `attempts[].validation_result` null until a trustworthy result is attached. When present, all six keys are required, with no extras. Use [the current Sprint 4 stage order](job.md#5-validation-result-schema): `git_apply → functional → scanner → attack`.

| Key | Type and constraints | P3 source / population |
| --- | --- | --- |
| `ok` | boolean; true only when all required checks ran and passed | Stage verdicts at completion. No default. |
| `failed_step` | string or null; null iff `ok` is true; otherwise `git_apply`, `functional`, `attack`, or `scanner` per Sprint 4's stage proposal | First failed/unverified required stage in order. No default. |
| `apply_log` | non-null string | Application output; `""` if absent. |
| `test_output` | non-null string | Functional runner output; `""` if absent. |
| `scanner_findings` | non-null array of [finding objects](findings.md) | All returned candidate findings; `[]` if absent or none returned. |
| `exploit_output` | non-null string | Attack runner output; `""` if absent. |

- **`valid_output`:** use the native P1 check or equivalent substantive target and application evidence for the exact candidate. A confirmed model/format rejection is false; an operational pre-invocation failure or unavailable validity assessment is null.
- **`functional_test_pass`, `attack_blocked`:** prefer structured verdicts. Only a producer proven to run real, ordered checks can certify passing stages via `ok: true` or a later first `failed_step`. A real first failure at `scanner` can establish functional pass, but not attack blocking; stages at or after a first failure need independent evidence to produce a definitive verdict. The failing step alone conflates check failure, skip, timeout and unavailable evidence. Never infer a pass from empty text.
- **Scanner:** verify completion, then compare original and candidate target `(cwe, rule_id)` pairs, ignoring line moves. Keep all findings, including newly reported ones. Empty `scanner_findings` alone proves neither execution nor clearance; a scanner failure can mean unavailable execution rather than persisting findings.
- **Regression:** use separate matched baseline/candidate evidence. `exploit_output`/attack blocking is not a new-regression flag, and a functional stage verdict alone has no baseline.

The [P3 runner](../validation/runner.py) really applies the patch but currently stubs functional, scanner and attack stages ([P3 interface](validation.md)); stub logs or `ok` cannot establish those verdicts or a regression baseline. The proposed compatible extension stores explicit verdicts and evidence references outside the job/P3 wire bodies by `(id, attempt_number)`; agree on this with P2/P3 and logging/evaluation owners.

## Appendix C. Aggregation and timing compatibility

- Report overall by pooling eligible rows, never averaging class percentages; use the same formulas per class and include Unclassified operational rows in the overall. Never mix splits, incompatible cohort/model conditions, format modes, or live and replay timings. Preserve native publication states and report coverage and exact numerators/denominators. One eligible row adds at most one fix and one confirmed regression; it adds retries only when known and duration only for a confirmed fix.
- Operational period filters use completion UTC `[start, end)`. Report terminal runs without a completion instant separately and mark coverage incomplete. Evaluation period filters select whole assignment cohorts, never slices of official case denominators.
- Deduplicate by source identity and UUID. Repeated snapshots update one row; identical re-imports are idempotent. Quarantine conflicting terminal payloads or multiple IDs for one source identity; surface incomplete coverage rather than picking a winner. Version auditable enrichment without rewriting original job evidence or creating another run.
- Private `created_at`, attempt timestamps, UI polling and generator/CSV `latency_seconds` are not end-to-end timings. [P1's existing duration](../model-compare/run.py) starts before baseline calibration and can include evaluator overhead or use a zero infrastructure placeholder. Preserve native values but project a duration only with verified matching boundaries and provenance. Replay-only timings are not comparable to live execution. If no common monotonic interval is trustworthy, use null rather than a wall-clock difference.

## Appendix D. Integration and compatibility

**Logging.** `run_patch()` appends an attempt before `read_config` and input construction. Private `attempt_records` are not invocation proof; `generation.jsonl` is written after call handling without a canonical attempt ID and can be absent after interruption. Do not join by timestamps alone. Correlate invocation identity, resolved config, exact candidate, target, checks and decision, and publish the terminal snapshot with evidence references. Preserve partial source history and record skip, timeout, inapplicable, unavailable and reconciliation reasons out of band. Maintain Sprint 4 redaction and access controls; never expose raw replies, source, fixtures, secrets or sealed evidence by default.

**Operational producer (P6).** [results_log/](../results_log/README.md) appends one record per eligible terminal job to `data/results/runs.jsonl` (`DASHBOARD_RESULTS_PATH`), with the field-by-field sources and the null rules.

**Holdout producer (P6).** [evaluation/holdout/](../evaluation/holdout/README.md) runs every holdout case through the pipeline and appends one `holdout` record per assigned case to the same store, including failed and crashed cases, with an `eval-v1:` cohort fixed before the batch starts.

**Dashboard.** Use the versioned projection, not status or log parsing as metric evidence. Show cohort, period, counts/denominators, outcome and attribution coverage. Distinguish “Not measurable yet,” N/A, incomplete and measured zero. Show job status, evaluation and scanner outcomes independently; hide a null PR link.

The Streamlit page reads a read-only JSONL projection at `data/results/runs.jsonl`
by default. `DASHBOARD_RESULTS_PATH` overrides that path. It validates each
nonblank line as one schema-v1 record, skips and counts invalid lines, and never
repairs or writes the file. This is the P6-owned results store projection; the
dashboard does not read `data/uploads/<job-id>/meta.json`. The current checkout
does not yet contain the P6 producer, so a missing file is shown as an empty
state. The path and loader are centralized in `ui/dashboard_metrics.py` for
alignment with P6's final location and format.

Run the existing app and select **Metrics Dashboard** in Streamlit's
multipage navigation:

```sh
streamlit run ui/app.py
```

`.streamlit/config.toml` binds to `0.0.0.0:8501`; from another reachable
machine, open `http://<machine-ip>:8501` (and allow the port through the host
firewall when needed). For a demo only, the clearly synthetic fixture can be
loaded with:

```sh
DASHBOARD_RESULTS_PATH=tests/fixtures/dashboard_sample.jsonl streamlit run ui/app.py
```

Before aggregation, select one `dataset_split` and one non-null `cohort_id`;
the page never pools splits or incompatible cohorts. Rows without a cohort are
counted as unattributed and excluded. Evaluation rows have no job status;
operational eligibility is limited to terminal canonical statuses. On
operational cohorts, a fix-rate percentage remains N/A while any eligible row
lacks valid-output, functional-test, or attack evidence. A null value is never
treated as a pass. The class view always shows the four named classes; rows
with a null class remain in overall results but not a named class. Since schema
v1 has no explicit target-enrollment field, P6 must write only eligible
remediation rows to the operational projection and omit no-finding uploads.

**Benchmark.** Import only authorized emitted artifacts from the [selected-only protocol](../evaluation/README.md) and its [reporting interface](../evaluation/scripts/evaluate_benchmark.py). Keep one row per assigned case, no evaluation retries, and preserve locks, model/condition provenance, check states, CSV/JSON and the publication gate. Keep P1's five native metrics (including scanner clearance) and check parity with the official all-assigned Fix Rate, not supplementary applicable or macro rates. A no-retry policy is not invocation evidence. Do not rediscover cases, rerun the evaluation, or change scoring to fill dashboard gaps.

**Compatibility.** No changes to APIs, the Sprint 4 wire shapes, prompts, training, validation or benchmark execution are specified here. Require verified producer conformance before enabling metrics. Changes to projection semantics, cohort policy or field definitions require a reviewed version and migration/comparability notes.
