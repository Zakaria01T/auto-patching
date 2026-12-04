# Result logging (P6)

This folder writes the run records the metrics dashboard reads. The format is
schema v1 from [docs/dashboard.md](../docs/dashboard.md), section 4.

## Where and when

- **File:** `data/results/runs.jsonl`, one JSON object per line, one line per run.
  `DASHBOARD_RESULTS_PATH` moves it. The dashboard reads the same variable, so
  one setting points both at the same file.
- **When:** once per job, when the job ends as `accepted` or `needs_human`
  (`log_result` in `api/main.py`). A job with no finding (`clean`), a rejected
  upload and a job that is still running write nothing. A copy of each record
  is kept in `data/results/records/<id>.json`, created exclusively before the
  append, so a run is never written twice. The job's files are not changed.
- **How:** append only. Each record is one complete line written in a single
  call, under a file lock (POSIX), so two jobs that end together never mix
  their lines. A logging error is logged and never changes the job.

To look at the records in the dashboard:

```bash
streamlit run ui/app.py
```

Then open **Metrics Dashboard**. With another file:
`DASHBOARD_RESULTS_PATH=<file> streamlit run ui/app.py`.

## Why JSON Lines, not SQLite

- **It is the agreed format.** The dashboard contract and the dashboard's
  loader already read JSON Lines, so the producer writes exactly what is read,
  with no conversion step.
- **Nothing to install or migrate.** Appending a line needs only the standard
  library: no database file, no schema migrations, no new dependency in the API
  or in CI.
- **Readable by anyone.** One run is one line of JSON. A second person can open
  the file in any editor, `grep` it or load it with `jq` or pandas.
- **Safe enough for this load.** Each record is one write under a lock, so a
  reader never sees half a record. There is one API process and a few jobs at a
  time, far from what a file can handle.
- **When SQLite would be worth it:** many processes writing at once, records
  that must be updated in place, or queries over a large history. None of these
  applies today; the records are append-only and the dashboard reads them all.

## Where each field comes from

| Field | Source |
| --- | --- |
| `id` | the job id |
| `dataset_split`, `status` | `operational`, and the job's terminal status |
| `model_tag`, `api`, `model_config_hash` | resolved once in `run_patch`, just before the model calls, and passed to every call (`model_identity`). Null if the job stopped before calling the model, or if its attempts used different models |
| `cohort_id` | `ops-v1:<sha256>` of: split, `RESULTS_ENVIRONMENT` (default `local-api`), `model_config_hash`, prompt version, validation policy (required steps and sandbox on or off), retry policy, timing policy. Null when `model_config_hash` is null |
| `vulnerability_class` | from the CWEs the model was asked to fix (89, 79, 78, 120). Null (Unclassified) when one job fixed functions of different classes |
| `attempts` | the job's attempts, unchanged (six keys each) |
| `evaluated_attempt_number` | the last attempt, or null when the model was never called |
| `duration_seconds` | monotonic time from just after the scan to the final decision (patching and validation) |
| `ended_at` | UTC time the record was built, at the end of the job |
| `valid_output` | false when the reply could not be used (malformed, empty, unchanged, not re-insertable) or the diff did not apply; true when it applied; null after a timeout, a model error or a validator crash |
| `functional_test_pass` | true when validation passed the functional step; false when it failed it; null when no usable test could run |
| `scanner_execution`, `scanner_cleared` | true/true when the scanner step passed; true/false when the finding persisted; null when the scanner could not run or was not reached |
| `attack_blocked` | from the attack test: `passed` gives true, `failed` gives false, not run or `not_tested` gives null |
| `regression` | always null for now: no matched before/after evidence is stored |
| `pr_link` | always null: there is no PR integration |

Missing evidence is always null, never a pass. With the attack test absent or
`not_tested`, `attack_blocked` is null, so the dashboard shows the operational
Fix Rate as N/A, as the contract asks.

## Model identity without the Modal URL

The Modal endpoint answers without a key, so its URL is never stored or hashed.
A local server (Ollama, the mock model) is named by its URL. A remote one is
named by `MODEL_DEPLOYMENT`, a non-secret name you choose for each deployment
(for example `qlora-v1`):

```bash
export MODEL_BASE_URL=<the Modal URL, shared privately>
export MODEL_CONFIG=configs/model.modal.yaml
export MODEL_DEPLOYMENT=qlora-v1
```

Without `MODEL_DEPLOYMENT`, a remote run gets `model_config_hash: null` and
`cohort_id: null`. The dashboard then counts it as unattributed, and never
mixes it with another model.

## Limits

- No retry loop yet, so every job has one attempt and 0 retries.
- `regression` and `pr_link` are always null.
- Evaluation records (`dev` and the held-out set) come with the benchmark
  scorer, which will reuse `results_log.store` and the same fields.
