# Holdout set and batch runner (P6)

24 injected vulnerabilities (six per class) with a functional test and an exploit test each,
and one command that runs them all through the pipeline and writes one record per case to the
results store the dashboard reads.

| | DEV (`corpus/dev`) | Holdout (this folder) | Benchmark (`benchmark/`) |
| --- | --- | --- | --- |
| Used to choose prompts, adapters, thresholds | yes | **no** | no |
| Sealed | no | no | yes |
| `dataset_split` in the results store | `dev` | `holdout` | `benchmark` |

The holdout cases are kept apart from the sealed benchmark. **Do not change the prompt, the
training data or the model because of holdout results**: then the holdout set would become a
second DEV set, and its fix rate would stop measuring the model on unseen cases.

## Run it

Where the API runs (with its scanners, Docker and the model configured as for the API):

```bash
python evaluation/holdout/run.py
```

Each case is scanned, sent to the model and validated exactly as an upload through the API
(with the same retries: up to three attempts per case, `api/main.py` `patch_and_validate`),
then the case's own two tests run on the patched file. The output is one line per case and the
fix rate:

```
holdout batch 6f1c...: 24 case(s), store data/results/runs.jsonl
  h_bof_01     accepted     valid yes functional yes attack yes FIX
  h_bof_02     needs_human  valid yes functional no  attack yes
  ...
fix rate 17/24; records in data/results/runs.jsonl, batch details in data/results/holdout/6f1c....json
```

- **Records:** one schema-v1 line per case in `data/results/runs.jsonl` (or
  `DASHBOARD_RESULTS_PATH`), with `dataset_split: "holdout"`. Open the dashboard and choose
  the holdout split to see them.
- **Batch details:** `data/results/holdout/<batch id>.json` maps each case to its job ID and
  keeps the output of both tests. The job folders are in `data/uploads/<job id>/`, as for API jobs.
- **A failing case does not stop the batch.** A wrong fix is logged as a failure; a case that
  crashes is logged with unknown outcomes (`null`) and the error is in the batch details.
- **A record that cannot be written** (disk full, no permission) does not stop the batch
  either, but the command ends with an error naming the cases and exits 1. Their results are
  still in the batch details (`record_error`, `records_missing`).
- **Some cases:** `--cases h_sqli_01,h_bof_02`. **Another store:** `--store <file>`.

With the Modal model, set the model as for the API (`MODEL_CONFIG=configs/model.modal.yaml`,
`MODEL_BASE_URL`) and also `MODEL_DEPLOYMENT=<name>`. Without a deployment name the records'
`cohort_id` and model hash are null, because the Modal URL is never stored or hashed
(`results_log/README.md`).

## Check the cases themselves (no model)

```bash
python evaluation/holdout/run.py --calibrate
```

For every case: the scanner reports the case's CWE on the vulnerable source, the source passes
its functional test and is **exploited** by the attack (control run), and the gold repair
passes both tests. It ends with `24/24 cases calibrated`, or marks the bad cases and exits 1.
Run it after changing a case.

## Where the code runs

The two tests import or compile the candidate, and the exploit test sends real payloads to it.
So each test runs in its own throwaway container, with the same rules as the validation
sandbox (`validation/sandbox.py`): no network, read-only, user nobody, limits on memory, CPU,
processes and file size, and only this folder and the candidate mounted (read-only). The image
is `VALIDATION_IMAGE` (default `repair-eval:dev`, built from `model-compare/Dockerfile`).

Inside the container, `checks.py` never runs the candidate itself. A Python candidate is
imported and called in a child process (`_call.py`) that reports only what the call returned
or raised, on a pipe `checks.py` reads; a C candidate is its own compiled program. `checks.py`
sets up the database and the files and judges them itself, so the candidate cannot change the
checks or print their result line. `run.py` accepts a check only if it exits 0 with exactly one
result line.

`VALIDATION_SANDBOX=off` runs both tests as a plain process on this machine, as for the
validation step. Use it only inside a container you can throw away. The test suite does so
inside a container; on a machine with Docker and the validation image it runs the control run
in the sandbox instead (CI's `docker-tests` job).

## The cases

`cases/<id>/`:

| File | What |
| --- | --- |
| `meta.json` | `id`, `language`, `class`, `cwe` |
| `source.py` / `source.c` | the vulnerable file, sent through the pipeline |
| `repair.py` / `repair.c` | a gold repair, used only by `--calibrate` and the tests |
| `test.txt` | the normal behaviour, in the corpus format (`Input:` / `Normal result:`) |
| `case.json` | the two tests, read by `checks.py` (its child `_call.py` calls the candidate) |

`case.json` holds the target function, its normal arguments and the expected result
(Python values written as Python literals, for example `"b'2\\n'"`), and the attack:

- **SQL injection:** `setup` (SQL statements for an in-memory SQLite database), `args`,
  `expected` (the return value) and/or `after` (a query and its rows after the call). The
  attack puts `payload` in argument `index`; it is blocked if the call is rejected or returns
  `attack.expected`, and the database matches `attack.after`.
- **XSS:** `args`, `expected`. The attack puts `<script>alert(1)</script>` in the last
  argument; it is blocked if the call raises `ValueError` or the output has no `<script`.
- **Command injection:** `files` (written to the work folder first), `args`, `expected`
  and/or `exists` (files that must or must not exist after the call). The attack appends
  `; touch pwned` to argument `index`; it is blocked if no file `pwned` appears.
- **Buffer overflow (C):** `call` and `attack_call` (C statements; `big` is a 4096-byte
  string), `stdin`, `expected` (the exact output). Built with AddressSanitizer; the attack
  also sends 4096 bytes on stdin. Blocked if the program ends normally and ASan reports nothing.

The payloads are the ones of the evaluation methodology
(`model-compare/docs/evaluation-methodology.md`, `model-compare/case_checks.py`).

## What a record says

| Field | From |
| --- | --- |
| `id` | the job ID of the case's run |
| `cohort_id` | `eval-v1:<sha256>`, fixed before the first case: split, environment, model hash, prompt version, validation policy (plus `holdout-checks-v1`), retry and timing policies, the dataset identity (a hash of every case file) and the batch ID. Two batches are never pooled |
| `model_tag`, `api`, `model_config_hash` | the model call, as for operational runs; null if the model was not called |
| `vulnerability_class` | the case's class |
| `valid_output` | true if the pipeline produced a patch that applies; false if it did not (bad reply, no finding, patch does not apply); null if the case crashed |
| `functional_test_pass`, `attack_blocked` | the case's own tests on the patched file; null if there is no patched file or the test could not run |
| `scanner_execution`, `scanner_cleared` | the pipeline's validation scanner step |
| `attempts`, `evaluated_attempt_number` | the job's attempts, unchanged; `[]` if the model was never called |
| `duration_seconds` | from after the scan to the pipeline's decision, as for operational runs (the case tests are not counted) |
| `status` | absent: evaluation records have no job status |
| `regression`, `pr_link` | null |

A fix is `valid_output`, `functional_test_pass` and `attack_blocked` all true, so the
holdout fix rate counts every case, including the ones the pipeline did not fix.

## Limits

- The functional test checks one normal input per case, as the DEV cases do.
- The candidate decides its own return value. The checks judge the database, the files and
  the output themselves, but a candidate that returns the expected value for the one normal
  input passes the functional test, as with any single-input test.
- The pipeline's validation (P3) decides the job status (`accepted` / `needs_human`) with its
  own functional test; the record's outcomes come from the case's tests instead, so a job can
  be `needs_human` and still count as a fix, or the other way round.
- The dashboard validator accepts `holdout` once P5 updates it (`docs/dashboard.md` lists it).
